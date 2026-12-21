// =============================================================================
// VENUE LOCK v2 — ESP-01S Relay + fechadura eletroímã (energizado = trancado)
//
// Placa: "Generic ESP8266 Module" | Flash 1MB (FS: none ou 64KB) | Crystal 26MHz
// Bibliotecas: ESP8266 core >= 3.1 | WebSockets (Markus Sattler) >= 2.4.1
//              ArduinoJson >= 7.0
//
// Canais de comando (todos funcionam sem internet, exceto o 1):
//   1) Servidor  : wss persistente, mensagens assinadas HMAC (sem TLS novo a cada comando)
//   2) Rede local: http://<uuid>.local  (PIN, desafio HMAC, anti força-bruta)
//   3) AP próprio: "VENUE-<uuid>" (senha = PIN) quando o roteador cai > 60 s
//   4) Botão GPIO2: toque = libera | segurar 4 s = portal de configuração
// Atualização remota (OTA): o servidor manda a ordem assinada; o ESP baixa o .bin
// pelo HTTPS e confere o MD5 recebido pelo canal autenticado antes de gravar.
// (comprimido em gzip desde o servidor 3.1.5: o bootloader do núcleo 3.x descompacta ao instalar,
// então só o arquivo comprimido, ~70% do tamanho, precisa caber ao lado da versão em uso)
// Arduino IDE -> Flash Size: "1MB (FS:none OTA:~502KB)" (obrigatório para OTA).
// =============================================================================
#include <ESP8266WiFi.h>
#include <ESP8266WebServer.h>
#include <ESP8266mDNS.h>
#include <DNSServer.h>
#include <EEPROM.h>
#include <WebSocketsClient.h>
#include <ArduinoJson.h>
#include <bearssl/bearssl.h>
#include <ESP8266HTTPClient.h>
#include <WiFiClientSecure.h>
#include <memory>
extern "C" {
#include <user_interface.h>
}

#define FW_VERSION      "2.7.0"     // mude a cada nova versão antes de exportar o .bin

// ============================ CONFIGURAÇÃO FIXA ==============================
// Gravada no firmware: o instalador NÃO vê nem altera. No portal do ESP só
// aparecem Wi-Fi e nome do ponto. Cole o secret (app -> Conta -> Secret do ESP)
// antes de compilar. NUNCA envie este arquivo com o secret para o GitHub.
#define VL_SERVER_HOST    "lock.venuemarket.com.br"
#define VL_SERVER_PORT    443
#define VL_ACCOUNT_USER   "venue"
#define VL_ACCOUNT_SECRET "COLE_O_SECRET_AQUI"
#define VL_ADMIN_PASSWORD "TROQUE_ESTA_SENHA"   // senha para abrir a configuração no ESP (mín. 8)
#define RELAY_ACTIVE_HIGH 0          // padrão de fábrica: os módulos ESP-01S Relay usados acionam com nível BAIXO.
                                     // Ajustável no painel (Hardware e rede) e no portal. Teste: "Trancado" = LED aceso.
static_assert(sizeof(VL_ACCOUNT_SECRET) - 1 >= 20,
              "Cole o secret da conta em VL_ACCOUNT_SECRET (app VENUE -> Conta -> Secret do ESP)");
// =============================================================================
#define RELAY_GPIO      0
#define BUTTON_GPIO     2        // botão para GND (INPUT_PULLUP). Não pressionar no boot.
#define BUTTON_ENABLED  1
#ifndef SERIAL_DEBUG
#define SERIAL_DEBUG    1   // a VPS compila com 0: firmware menor e mais memória livre (diagnóstico vai pelos Registros)
#endif

static const uint32_t CFG_MAGIC          = 0x564C4B34;  // "VLK4" (VLK3 é migrado no boot)
static const uint32_t CFG_MAGIC_V3       = 0x564C4B33;  // "VLK3"
static const uint32_t WIFI_AP_FALLBACK_MS= 60000;       // roteador fora > 60 s abre AP de emergência
static const uint32_t AP_IDLE_CLOSE_MS   = 30000;       // AP fecha 30 s após Wi-Fi voltar e sem clientes
static const uint32_t PORTAL_IDLE_MS     = 300000;      // portal de configuração: 5 min sem uso
static const uint32_t NONCE_TTL_MS       = 30000;
static const uint32_t PORTAL_SESSION_MS  = 600000;      // login do portal vale 10 min sem uso
static const uint8_t  LOCAL_MAX_FAILS    = 5;
static const uint32_t LOCAL_LOCKOUT_MS   = 60000;
static const uint32_t PING_MS            = 60000;
static const uint32_t BTN_LONG_MS        = 4000;
static const uint32_t BTN_DEBOUNCE_MS    = 40;

// Console remoto: com o console aberto pelo painel, as mesmas mensagens do cabo USB vão para o
// servidor. Fechado, não formata nada (custo zero); o buffer só existe enquanto está aberto.
char* conBuf = nullptr;
void consoleLogf(PGM_P fmt, ...) __attribute__((format(printf, 1, 2)));  // o compilador confere cada mensagem
#if SERIAL_DEBUG
  // PSTR: o texto das mensagens fica na flash, não ocupa RAM
  #define LOGF(fmt, ...) do { Serial.printf_P(PSTR(fmt), ##__VA_ARGS__); Serial.println(); \
                              if (conBuf) consoleLogf(PSTR(fmt), ##__VA_ARGS__); } while (0)
#else
  #define LOGF(fmt, ...) do { if (conBuf) consoleLogf(PSTR(fmt), ##__VA_ARGS__); } while (0)
#endif

// Marca lida pelo servidor no upload: identifica o firmware VENUE e a versão.
const char FW_TAG[] = "VLFW:" FW_VERSION ":END";

enum Policy : uint8_t { POLICY_RELEASE = 0, POLICY_HOLD = 1 };

struct Config {
  uint32_t magic;
  char ssid[33], pass[65], host[64];
  uint16_t port;
  char user[33], secret[65], uuid[33], name[33], pin[17];
  char ap[33];            // nome da rede de configuração (vazio = VENUE_Lock-<nome> ou código do chip)
  uint8_t policy, armed, activeHigh, egress;
  uint16_t graceS, releaseMs;
  uint8_t lcfgDirty;      // ajuste feito no portal local ainda não enviado ao servidor
  uint8_t blocked;        // modo bloqueado: recusa abrir
  uint32_t crc;
} cfg;

// Layout anterior (firmware até 2.5.3): só para migrar no primeiro boot sem perder Wi-Fi e ajustes
struct ConfigV3 {
  uint32_t magic;
  char ssid[33], pass[65], host[64];
  uint16_t port;
  char user[33], secret[65], uuid[33], name[33], pin[17];
  uint8_t policy, armed, activeHigh, egress;
  uint16_t graceS, releaseMs;
  uint8_t lcfgDirty, blocked;
  uint32_t crc;
};
// Chave própria da trava (2.7.0+): fica no fim da EEPROM, fora do Config, então o reset de
// fábrica (que apaga Wi-Fi e ajustes) não apaga a identidade. Vale só para o uuid gravado junto.
struct KeyBox {
  uint32_t magic, gen;
  uint8_t key[32];
  char uuid[33];
  uint8_t pad[3];
  uint32_t crc;
};
static const uint32_t KEY_MAGIC = 0x564C4B59;  // "VLKY"
static const int KEYBOX_ADDR = 512 - sizeof(KeyBox);
static_assert(sizeof(Config) <= (size_t)KEYBOX_ADDR, "Config invade a área da chave própria");
static_assert(sizeof(ConfigV3) == 364, "ConfigV3 precisa ser idêntico ao layout gravado pelo firmware 2.5.3");

struct Ev { uint32_t at; char k[14]; char src[8]; char d[56]; };
static const uint8_t EVQ = 24;
Ev evq[EVQ];
uint8_t evHead = 0, evLen = 0;

// Checagem em tempo de compilação (fica depois dos structs: o Arduino IDE gera os
// protótipos das funções antes da primeira função do arquivo)
constexpr bool cstrEq(const char* a, const char* b) { return *a == *b && (*a == 0 || cstrEq(a + 1, b + 1)); }
static_assert(!cstrEq(VL_ADMIN_PASSWORD, "TROQUE_ESTA_SENHA") && sizeof(VL_ADMIN_PASSWORD) - 1 >= 8,
              "Defina VL_ADMIN_PASSWORD (mínimo 8 caracteres): é a senha do portal de configuração do ESP");

ESP8266WebServer web(80);
DNSServer dns;
WebSocketsClient ws;

uint8_t dkey[32];
char serverNonce[33] = "", clientNonce[33] = "";
// Até 4 desafios locais válidos ao mesmo tempo (duas abas/toques seguidos não se atropelam)
static const uint8_t NONCE_SLOTS = 4;
char localNonces[NONCE_SLOTS][33];
uint32_t localNonceAts[NONCE_SLOTS];
uint8_t localNonceNext = 0;
uint32_t localLockUntil = 0;
// Enquanto alguém usa a página local sem servidor, o ESP não tenta reconectar
// (cada tentativa sem internet trava o ESP alguns segundos e a página para de responder)
uint32_t localActiveUntil = 0;
uint32_t wsRetryMs = 5000;
uint8_t localFails = 0;
bool wsAuthed = false;
uint32_t lastQ = 0, lastLinkMs = 0, lastPingMs = 0;
uint32_t otaGraceUntil = 0;  // depois de uma tentativa de atualização: 60 s extras antes de liberar por queda
bool offlineFree = false, localLockOverride = false;
bool pulseActive = false;
uint32_t pulseStart = 0;
uint32_t pulseMs = 0;        // duração da liberação em andamento
uint32_t nextPulseMs = 0;    // "liberar por X min" pedido pelo painel (0 = tempo padrão)
bool factoryPending = false;
String scanCache;           // lista de redes (portal, emergência e pedido do painel) // reset de fábrica pedido pelo painel: aplica antes de reiniciar

// Troca de Wi-Fi pelo painel: testa a rede nova e volta sozinho para a antiga se não conectar
enum RwState : uint8_t { RW_IDLE, RW_START, RW_TRY };
RwState rwState = RW_IDLE;
char rwSsid[33], rwPass[65];
uint32_t rwStart = 0;
static const uint32_t RW_TRY_MS = 25000;
bool relayOn = false;
bool portalMode = false;
bool portalRemote = false;  // aberto pelo app: a porta mantém o estado (ninguém no local)
bool portalReq = false;     // pedido do app: abre no próximo loop, depois de enviar o ACK
uint32_t portalActivity = 0;
bool apFallback = false;
uint32_t wifiDownSince = 0, apIdleSince = 0;
// Com o AP de emergência aberto, a busca contínua pelo roteador troca de canal e derruba
// quem tenta conectar no AP. Por isso a busca fica parada e só tenta de tempos em tempos,
// e apenas quando ninguém está conectado no AP de emergência.
static const uint32_t STA_RETRY_EVERY_MS = 45000, STA_TRY_FOR_MS = 12000;
bool staTrying = false;
uint32_t staTryStart = 0, staRetryAt = 0;
bool mdnsUp = false;
uint32_t restartAt = 0;
enum WifiTest : uint8_t { T_IDLE, T_TEST, T_OK, T_FAIL };
WifiTest tState = T_IDLE;
String tSsid, tPass, tMsg;
uint32_t tStart = 0;
bool firstSetup = false;
uint32_t relayTestUntil = 0;
uint8_t relayTestAh = 1;
char portalSession[33] = "";
uint32_t portalSessionAt = 0, portalLockUntil = 0;
uint8_t portalFails = 0;
uint32_t heapMin = 0xFFFFFFFF, heapCheckAt = 0;
bool otaPending = false;
String otaPath, otaMd5, otaVer;

// ------------------------------------------------------------------ utils
uint32_t cfgCrc(const uint8_t* d, size_t n) {
  uint32_t c = 0xFFFFFFFF;
  while (n--) { c ^= *d++; for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320 & (0 - (c & 1))); }
  return ~c;
}

void toHex(const uint8_t* in, size_t n, char* out) {
  static const char* h = "0123456789abcdef";
  for (size_t i = 0; i < n; i++) { out[2 * i] = h[in[i] >> 4]; out[2 * i + 1] = h[in[i] & 15]; }
  out[2 * n] = 0;
}

void hmacSha256(const uint8_t* key, size_t klen, const char* msg, size_t mlen, uint8_t out[32]) {
  br_hmac_key_context kc;
  br_hmac_key_init(&kc, &br_sha256_vtable, key, klen);
  br_hmac_context hc;
  br_hmac_init(&hc, &kc, 0);
  br_hmac_update(&hc, msg, mlen);
  br_hmac_out(&hc, out);
}

String hmacHex(const uint8_t* key, size_t klen, const String& msg) {
  uint8_t mac[32]; char hex[65];
  hmacSha256(key, klen, msg.c_str(), msg.length(), mac);
  toHex(mac, 32, hex);
  return String(hex);
}

// Comparação exata em tempo constante (senhas)
bool ctEqualExact(const String& a, const String& b) {
  size_t n = max(a.length(), b.length());
  uint8_t r = a.length() != b.length();
  for (size_t i = 0; i < n; i++) r |= (uint8_t)(i < a.length() ? a[i] : 0) ^ (uint8_t)(i < b.length() ? b[i] : 0);
  return r == 0;
}

bool ctEqual(const String& a, const String& b) {
  if (a.length() != b.length()) return false;
  uint8_t r = 0;
  for (size_t i = 0; i < a.length(); i++) r |= (uint8_t)(a[i] ^ tolower(b[i]));
  return r == 0;
}

void randomHex(char out[33]) {
  uint8_t b[16];
  for (int i = 0; i < 16; i += 4) { uint32_t r = ESP.random(); memcpy(b + i, &r, 4); }
  toHex(b, 16, out);
}

bool validUuid(const char* s) {
  size_t n = strlen(s);
  if (n < 2 || n > 32 || !isalnum(s[0])) return false;
  for (size_t i = 0; i < n; i++) if (!(islower(s[i]) || isdigit(s[i]) || s[i] == '_' || s[i] == '-')) return false;
  return true;
}

String htmlEsc(const char* s) {
  String o;
  for (; *s; s++) {
    if (*s == '&') o += F("&amp;"); else if (*s == '<') o += F("&lt;");
    else if (*s == '>') o += F("&gt;"); else if (*s == '"') o += F("&quot;"); else o += *s;
  }
  return o;
}

// Endereço local segue o NOME do app (ex.: "Geovani Casa" -> geovani-casa.local).
// Mesma regra do servidor (host_slug): acentos viram letras simples, resto vira "-".
String mdnsName() {
  String out;
  bool sep = false;
  const uint8_t* b = (const uint8_t*)cfg.name;
  size_t n = strlen(cfg.name);
  auto push = [&](char c) { if (sep && out.length()) out += '-'; sep = false; out += c; };
  for (size_t i = 0; i < n && out.length() < 32;) {
    uint8_t c = b[i];
    if (c < 0x80) {
      if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z')) push((char)c);
      else if (c >= 'A' && c <= 'Z') push((char)(c + 32));
      else sep = true;
      i++;
      continue;
    }
    if (c == 0xC3 && i + 1 < n) {
      uint8_t d = b[i + 1], o = d & 0x1F;
      char m = 0;
      if (d == 0xBF) m = 'y';
      else if (o <= 5) m = 'a';
      else if (o == 7) m = 'c';
      else if (o >= 8 && o <= 11) m = 'e';
      else if (o >= 12 && o <= 15) m = 'i';
      else if (o == 17) m = 'n';
      else if (o >= 18 && o <= 22) m = 'o';
      else if (o >= 25 && o <= 28) m = 'u';
      else if (o == 29) m = 'y';
      if (m) push(m);
      i += 2;
      continue;
    }
    i++;  // outros caracteres: ignorados
  }
  if (out.length() > 32) out = out.substring(0, 32);
  while (out.endsWith("-")) out.remove(out.length() - 1);
  if (!out.length()) { out = cfg.uuid; out.replace('_', '-'); }
  return out;
}

bool provisioned() {
  return cfg.ssid[0] && validUuid(cfg.uuid);
}

// ------------------------------------------------------------------ config
void cfgDefaults() {
  memset(&cfg, 0, sizeof(cfg));
  cfg.magic = CFG_MAGIC;
  cfg.port = 443;
  snprintf(cfg.uuid, sizeof(cfg.uuid), "vl-%06x", ESP.getChipId());
  strlcpy(cfg.name, cfg.uuid, sizeof(cfg.name));
  cfg.policy = POLICY_RELEASE;
  cfg.armed = 1;
  cfg.activeHigh = RELAY_ACTIVE_HIGH;
  cfg.graceS = 60;
  cfg.releaseMs = 5000;
}

void cfgSave() {
  cfg.magic = CFG_MAGIC;
  cfg.crc = cfgCrc((const uint8_t*)&cfg, offsetof(Config, crc));
  EEPROM.put(0, cfg);
  if (!EEPROM.commit()) LOGF("[cfg] ERRO ao gravar EEPROM");
}

// Padrão: ESP configurado usa o nome do ponto; ESP novo usa o código do chip (único)
String apDefaultName() {
  String n = provisioned() ? String("VENUE_Lock-") + mdnsName() : String("VENUE_Lock-") + String(ESP.getChipId(), HEX);
  if (n.length() > 32) n.remove(32);
  return n;
}

String setupApName() { return cfg.ap[0] ? String(cfg.ap) : apDefaultName(); }

// Converte a configuração do firmware anterior (VLK3) para o layout atual. true se migrou.
bool cfgMigrateV3() {
  ConfigV3 o;
  EEPROM.get(0, o);
  if (o.magic != CFG_MAGIC_V3 || o.crc != cfgCrc((const uint8_t*)&o, offsetof(ConfigV3, crc))) return false;
  cfgDefaults();
  memcpy(cfg.ssid, o.ssid, sizeof(cfg.ssid)); memcpy(cfg.pass, o.pass, sizeof(cfg.pass));
  memcpy(cfg.host, o.host, sizeof(cfg.host)); cfg.port = o.port;
  memcpy(cfg.user, o.user, sizeof(cfg.user)); memcpy(cfg.secret, o.secret, sizeof(cfg.secret));
  memcpy(cfg.uuid, o.uuid, sizeof(cfg.uuid)); memcpy(cfg.name, o.name, sizeof(cfg.name));
  memcpy(cfg.pin, o.pin, sizeof(cfg.pin));
  cfg.policy = o.policy; cfg.armed = o.armed; cfg.activeHigh = o.activeHigh; cfg.egress = o.egress;
  cfg.graceS = o.graceS; cfg.releaseMs = o.releaseMs; cfg.lcfgDirty = o.lcfgDirty; cfg.blocked = o.blocked;
  cfgSave();
  LOGF("[cfg] configuração VLK3 migrada para VLK4");
  return true;
}

void cfgLoad() {
  EEPROM.get(0, cfg);
  if ((cfg.magic != CFG_MAGIC || cfg.crc != cfgCrc((const uint8_t*)&cfg, offsetof(Config, crc))) && !cfgMigrateV3()) {
    LOGF("[cfg] EEPROM vazia/corrompida: padrões de fábrica");
    cfgDefaults();
    cfgSave();
  }
  cfg.ssid[32] = cfg.pass[64] = cfg.host[63] = cfg.user[32] = cfg.secret[64] = 0;
  cfg.uuid[32] = cfg.name[32] = cfg.pin[16] = cfg.ap[32] = 0;
  if (cfg.graceS < 10) cfg.graceS = 60;
  if (cfg.releaseMs < 1000 || cfg.releaseMs > 60000) cfg.releaseMs = 5000;
  // Servidor, conta, secret e polaridade vêm sempre do firmware (não editáveis no campo)
  strlcpy(cfg.host, VL_SERVER_HOST, sizeof(cfg.host));
  cfg.port = VL_SERVER_PORT;
  strlcpy(cfg.user, VL_ACCOUNT_USER, sizeof(cfg.user));
  strlcpy(cfg.secret, VL_ACCOUNT_SECRET, sizeof(cfg.secret));
  cfg.activeHigh = cfg.activeHigh ? 1 : 0;
}

KeyBox kbox;
bool keyOwn = false;
uint8_t rekeyNew[32];
uint32_t rekeyApplyAt = 0;

uint32_t kboxCrc() { return cfgCrc((const uint8_t*)&kbox, offsetof(KeyBox, crc)); }

void deriveDeviceKey() {
  EEPROM.get(KEYBOX_ADDR, kbox);
  kbox.uuid[32] = 0;
  keyOwn = kbox.magic == KEY_MAGIC && kbox.crc == kboxCrc() && !strcmp(kbox.uuid, cfg.uuid);
  if (keyOwn) { memcpy(dkey, kbox.key, 32); return; }  // chave própria: o secret da conta não é usado
  String m = String("dev:") + cfg.uuid;  // chave de fábrica: derivada do secret gravado no firmware
  hmacSha256((const uint8_t*)cfg.secret, strlen(cfg.secret), m.c_str(), m.length(), dkey);
}

// Recebe a chave nova cifrada com a atual: chave = e XOR HMAC(atual, "rekey|" + n).
// Confere com c = HMAC(nova, "rekey-ok") antes de gravar, para nunca gravar lixo.
String startRekey(const char* n, const char* e, const char* c) {
  if (strlen(n) != 32 || strlen(e) != 64 || strlen(c) != 16) return "rekey_invalido";
  uint8_t stream[32];
  String m = String("rekey|") + n;
  hmacSha256(dkey, 32, m.c_str(), m.length(), stream);
  for (int i = 0; i < 32; i++) {
    auto hv = [](char ch) -> int { return ch >= '0' && ch <= '9' ? ch - '0' : ch >= 'a' && ch <= 'f' ? ch - 'a' + 10 : -1; };
    int hi = hv(e[2 * i]), lo = hv(e[2 * i + 1]);
    if (hi < 0 || lo < 0) return "rekey_invalido";
    rekeyNew[i] = (uint8_t)((hi << 4) | lo) ^ stream[i];
  }
  if (!ctEqualExact(hmacHex(rekeyNew, 32, "rekey-ok").substring(0, 16), String(c))) return "rekey_invalido";
  KeyBox nb; memset(&nb, 0, sizeof(nb));
  nb.magic = KEY_MAGIC; nb.gen = (keyOwn ? kbox.gen : 0) + 1;
  memcpy(nb.key, rekeyNew, 32); strlcpy(nb.uuid, cfg.uuid, sizeof(nb.uuid));
  kbox = nb; kbox.crc = kboxCrc();
  EEPROM.put(KEYBOX_ADDR, kbox);
  if (!EEPROM.commit()) { deriveDeviceKey(); return "eeprom"; }
  LOGF("[chave] chave própria nº %u gravada: reconectando com ela", (unsigned)kbox.gen);
  rekeyApplyAt = millis() + 600; if (!rekeyApplyAt) rekeyApplyAt = 1;  // depois do ACK sair
  return "";
}

// ------------------------------------------------------------------ relay
// Energizado = eletroímã segurando = TRANCADO. Qualquer falha do ESP = porta livre.
bool effectivePolicyHold() { return cfg.policy == POLICY_HOLD && cfg.egress; }

void sendState();

// ------------------------------------------------------------------ caixa-preta (memória RTC)
// Sobrevive a travamento, watchdog e reinício (não a falta de energia). Guarda as últimas
// 8 vidas do ESP: motivo do reinício, exceção, quanto tempo ficou ligado, até onde chegou
// (Wi-Fi, servidor...) e se o relé tinha acabado de mudar. Vai para o servidor no hello,
// então mesmo um ESP que reinicia em looping sem conectar mostra o que aconteceu ao voltar.
// Os primeiros 128 bytes da RTC do usuário são do eboot (OTA): usamos a partir do bloco 32.
enum : uint8_t { ST_BOOT = 0, ST_WIFI = 1, ST_SRV = 2, ST_PORTAL = 3, ST_EMERG = 4, ST_OTA = 5 };
struct BootRec { uint8_t reason, exc, stage, dRel; uint32_t epc, upS; uint16_t vcc, pad; };
struct RtcBox {
  uint32_t magic, crc;
  uint32_t seq;            // reinícios desde a última falta de energia
  uint8_t head, n, quick, relay;  // quick: reinícios seguidos com menos de 60 s ligado
  uint32_t upS, relUpS;    // vida atual: segundos ligado e quando o relé mudou pela última vez
  uint8_t stage, pad;
  uint16_t vcc;            // menor tensão (mV) medida perto do fim da vida atual
  BootRec r[8];
};
static_assert(sizeof(RtcBox) <= 384, "caixa-preta maior que a RTC livre");
RtcBox rtc;
const uint32_t RTC_MAGIC = 0x564C4232;  // "VLB2" (VLB1 sem tensão: recomeça vazia)
const uint32_t RTC_OFF = 32;
uint32_t rtcSavedAt = 0;

uint32_t rtcCrc() {
  uint32_t c = 2166136261u; const uint8_t* b = (const uint8_t*)&rtc + 8;
  for (size_t i = 0; i < sizeof(rtc) - 8; i++) { c ^= b[i]; c *= 16777619u; }
  return c;
}
void rtcSave() { rtc.upS = millis() / 1000; rtc.crc = rtcCrc(); ESP.rtcUserMemoryWrite(RTC_OFF, (uint32_t*)&rtc, sizeof(rtc)); rtcSavedAt = millis(); }
void rtcStage(uint8_t st) { if (rtc.stage < st || st == ST_BOOT) { rtc.stage = st; rtcSave(); } }
void rtcBoot() {
  bool ok = ESP.rtcUserMemoryRead(RTC_OFF, (uint32_t*)&rtc, sizeof(rtc)) && rtc.magic == RTC_MAGIC && rtc.crc == rtcCrc();
  if (!ok) { memset(&rtc, 0, sizeof(rtc)); rtc.magic = RTC_MAGIC; }
  rst_info* ri = ESP.getResetInfoPtr();
  BootRec b; memset(&b, 0, sizeof(b));
  b.reason = ri->reason; b.exc = ri->exccause; b.epc = ri->epc1;
  if (ok) {  // a vida anterior foi registrada: tempo ligado, etapa e relé
    b.upS = rtc.upS; b.stage = rtc.stage;
    uint32_t d = rtc.upS >= rtc.relUpS ? rtc.upS - rtc.relUpS : 255;
    b.dRel = rtc.relUpS ? (d > 254 ? 254 : d) : 255;
    b.vcc = rtc.vcc;
    bool asked = ri->reason == REASON_SOFT_RESTART || ri->reason == REASON_DEEP_SLEEP_AWAKE;
    rtc.quick = (!asked && rtc.upS < 60) ? rtc.quick + 1 : 0;
  } else {
    b.upS = 0xFFFFFFFF; b.dRel = 255; b.stage = 255;  // sem registro: faltou energia (ou primeira vez)
    rtc.quick = 0;
  }
  rtc.r[(rtc.head + rtc.n) % 8] = b;
  if (rtc.n < 8) rtc.n++; else rtc.head = (rtc.head + 1) % 8;
  rtc.seq++; rtc.relUpS = 0; rtc.stage = ST_BOOT; rtc.vcc = 0;
  rtcSave();
}

// ------------------------------------------------------------------ tensão da fonte
// ADC_MODE vira uma função: fica aqui (depois dos tipos) para o Arduino não gerar os protótipos cedo demais
ADC_MODE(ADC_VCC);  // o ADC mede a própria alimentação (3,3 V): diagnóstico de fonte e pico do ímã
// Mede a cada 1 s e, depois de cada mudança do relé, a cada 10 ms por 1,2 s (amostrar mais
// rápido que isso atrapalha o Wi-Fi). Pega a queda sustentada que o ímã causa na fonte;
// picos de microssegundos passam entre as amostras e aparecem pela caixa-preta.
uint16_t vccNow = 0, vccMinBoot = 0xFFFF, vccBase = 0, vccWinMin = 0xFFFF;
uint32_t vccWinUntil = 0, vccAt = 0;
bool vccWinOn = false, vccReport = false;
void vccWindow(bool on) { vccBase = vccNow ? vccNow : ESP.getVcc(); vccWinMin = vccBase; vccWinOn = on; vccWinUntil = millis() + 1200; if (!vccWinUntil) vccWinUntil = 1; }
void vccTick(uint32_t now) {
  if (vccWinUntil) {
    if (now - vccAt < 10) return;
    vccAt = now;
    uint16_t v = ESP.getVcc();
    if (v < vccWinMin) {
      vccWinMin = v;
      if (!rtc.vcc || v + 50 < rtc.vcc) { rtc.vcc = v; rtcSave(); }  // registra antes de um possível reinício
    }
    if (v < vccMinBoot) vccMinBoot = v;
    if ((int32_t)(now - vccWinUntil) >= 0) { vccWinUntil = 0; vccReport = true; }
    return;
  }
  if (now - vccAt < 1000) return;
  vccAt = now;
  vccNow = ESP.getVcc();
  if (vccNow < vccMinBoot) vccMinBoot = vccNow;
  rtc.vcc = vccNow;
}

// ------------------------------------------------------------------ quedas de Wi-Fi
WiFiEventHandler wifiDiscH, wifiIpH;
bool staUp = false;
uint16_t wifiDrops = 0;
uint8_t wifiLostReason = 0;
int8_t wifiLostRssi = 0;
uint32_t wifiLostAt = 0, wifiBackS = 0;
void wifiWatchBegin() {
  wifiDiscH = WiFi.onStationModeDisconnected([](const WiFiEventStationModeDisconnected& e) {
    // troca de rede pedida (portal, teste de Wi-Fi) não conta como queda
    if (staUp && !portalMode && rwState == RW_IDLE) { wifiDrops++; wifiLostAt = millis(); if (!wifiLostAt) wifiLostAt = 1; wifiLostReason = e.reason; }
    staUp = false;
  });
  wifiIpH = WiFi.onStationModeGotIP([](const WiFiEventStationModeGotIP&) {
    if (wifiLostAt) { wifiBackS = (millis() - wifiLostAt + 500) / 1000; if (!wifiBackS) wifiBackS = 1; wifiLostAt = 0; }
    staUp = true;
  });
}

void applyRelay() {
  bool on = cfg.armed && !pulseActive && !offlineFree && !(portalMode && !portalRemote);
  if (on == relayOn) return;
  relayOn = on;
  digitalWrite(RELAY_GPIO, (on == (bool)cfg.activeHigh) ? HIGH : LOW);
  rtc.relay = on; rtc.relUpS = millis() / 1000; if (!rtc.relUpS) rtc.relUpS = 1; rtcSave();
  vccWindow(on);
  LOGF("[rele] %s (armed=%d pulso=%d queda=%d portal=%d)", on ? "TRANCADO" : "LIVRE",
       cfg.armed, pulseActive, offlineFree, portalMode);
  sendState();
}

// ------------------------------------------------------------------ events
void sendJson(JsonDocument& d) {
  if (!wsAuthed) return;
  String out; serializeJson(d, out); ws.sendTXT(out);
}

static const uint16_t CON_CAP = 1024;
uint16_t conLen = 0, conDrop = 0;
uint32_t conUntil = 0, conSentAt = 0;
void consoleLogf(PGM_P fmt, ...) {
  if (!conBuf) return;
  char line[150];
  va_list ap; va_start(ap, fmt); vsnprintf_P(line, sizeof(line), fmt, ap); va_end(ap);
  char* l = line; while (*l == '\n') l++;  // algumas mensagens começam com quebra de linha
  int n = snprintf(nullptr, 0, "%lu.%lu %s\n", millis() / 1000, (millis() / 100) % 10, l);
  if (n <= 0 || conLen + n >= CON_CAP) { conDrop++; return; }
  conLen += snprintf(conBuf + conLen, CON_CAP - conLen, "%lu.%lu %s\n", millis() / 1000, (millis() / 100) % 10, l);
}
String consoleStart(uint32_t ms) {
  if (!ms) { conUntil = 1; return ""; }  // fecha na próxima volta do loop (depois de enviar o que tem)
  if (ms > 600000UL) return "duracao_invalida";
  if (!conBuf) {
    if (ESP.getFreeHeap() < 9000) return "memoria";
    conBuf = (char*)malloc(CON_CAP);
    if (!conBuf) return "memoria";
    conLen = 0; conDrop = 0;
  }
  conUntil = millis() + ms; if (!conUntil) conUntil = 1;
  LOGF("[console] aberto: fw %s | ligado há %lus | heap %u (menor %u, bloco %u) | sinal %d dBm | "
       "Wi-Fi caiu %u vez(es) | fonte %u mV (menor %u) | relé %s", FW_VERSION, millis() / 1000,
       ESP.getFreeHeap(), heapMin, ESP.getMaxFreeBlockSize(), WiFi.RSSI(), wifiDrops, vccNow, vccMinBoot,
       relayOn ? "TRANCADO" : "LIVRE");
  return "";
}
void consoleTick(uint32_t now) {
  if (!conBuf) return;
  bool closing = (int32_t)(now - conUntil) >= 0;
  if (wsAuthed && (conLen || conDrop) && (closing || now - conSentAt >= 700)) {
    conSentAt = now;
    JsonDocument d; d["t"] = "log"; d["l"] = (const char*)conBuf; if (conDrop) d["drop"] = conDrop;
    sendJson(d);
    conLen = 0; conDrop = 0; conBuf[0] = 0;
  }
  if (closing && (!conLen || !wsAuthed)) { free(conBuf); conBuf = nullptr; conLen = 0; }
}

void sendEventNow(const Ev& e) {
  JsonDocument d;
  d["t"] = "ev"; d["ago"] = millis() - e.at; d["k"] = e.k; d["src"] = e.src; d["d"] = e.d;
  sendJson(d);
}

void logEvent(const char* k, const char* src, const char* detail = "") {
  Ev e; e.at = millis();
  strlcpy(e.k, k, sizeof(e.k)); strlcpy(e.src, src, sizeof(e.src)); strlcpy(e.d, detail, sizeof(e.d));
  LOGF("[ev] %s via %s %s", k, src, detail);
  if (wsAuthed) { sendEventNow(e); return; }
  if (evLen == EVQ) { evHead = (evHead + 1) % EVQ; evLen--; }
  evq[(evHead + evLen) % EVQ] = e; evLen++;
}

void flushEvents() {
  while (evLen && wsAuthed) { sendEventNow(evq[evHead]); evHead = (evHead + 1) % EVQ; evLen--; }
}

void sendState() {
  JsonDocument d;
  d["t"] = "st"; d["armed"] = (bool)cfg.armed; d["relay"] = relayOn; d["free"] = offlineFree;
  sendJson(d);
}

// ------------------------------------------------------------------ actions
// Retorna "" se ok, ou o motivo da recusa.
String doAction(const String& a, const char* src) {
  if (portalMode) return "portal_ativo";
  // Bloqueado: nenhum comando remoto/local abre. O botão físico de dentro continua (saída).
  if (cfg.blocked && (a == "release" || a == "unlock") && strcmp(src, "botao") != 0) {
    logEvent("recusado_blq", src, a.c_str());
    return "bloqueado";
  }
  if (a == "release") {
    uint32_t want = nextPulseMs ? nextPulseMs : cfg.releaseMs;
    nextPulseMs = 0;
    uint32_t el = millis() - pulseStart;
    bool longerRunning = pulseActive && pulseMs > el && pulseMs - el > want;  // não encurta "liberar por 30 min"
    if (!longerRunning) { pulseStart = millis(); pulseMs = want; }
    pulseActive = true;
    if (want != cfg.releaseMs) { char d[20]; snprintf(d, sizeof(d), "por %u min", (unsigned)(want / 60000)); logEvent("release", src, d); }
    else logEvent("release", src);
  } else if (a == "lock") {
    if (!cfg.armed) { cfg.armed = 1; cfgSave(); }
    if (offlineFree) { offlineFree = false; localLockOverride = true; }
    pulseActive = false;
    logEvent("lock", src);
  } else if (a == "unlock") {
    if (cfg.armed) { cfg.armed = 0; cfgSave(); }
    pulseActive = false;
    logEvent("unlock", src);
  } else if (a == "portal") {
    // Configuração à distância: abre o Wi-Fi VENUE_Lock-xxxxxx por até 5 min sem uso.
    // A porta continua como está e o botão de dentro segue liberando (ver buttonTick).
    portalReq = true;
    return "";
  } else if (a == "reboot") {
    logEvent("reboot", src);
    restartAt = millis() + 600;
  } else if (a != "status") {
    return "acao_invalida";
  }
  applyRelay();
  sendState();
  return "";
}

// ------------------------------------------------------------------ websocket (servidor)
// Ajustes de hardware pelo painel (aplicam na hora)
String applySet(JsonDocument& d) {
  bool ch = false;
  if (!d["ah"].isNull()) {
    uint8_t ah = d["ah"].as<int>() ? 1 : 0;
    if (ah != cfg.activeHigh) {
      cfg.activeHigh = ah; ch = true;
      digitalWrite(RELAY_GPIO, (relayOn == (bool)cfg.activeHigh) ? HIGH : LOW);  // mesmo estado, nova polaridade
      LOGF("[cfg] polaridade pelo painel: ativo %s", ah ? "ALTO" : "BAIXO");
    }
  }
  if (!d["ap"].isNull()) {
    String ap = d["ap"].as<String>(); ap.trim();
    if (ap.length() > 32) return "ap_invalido";
    for (size_t i = 0; i < ap.length(); i++) if (ap[i] < 0x20 || ap[i] > 0x7e) return "ap_invalido";
    if (strcmp(ap.c_str(), cfg.ap)) { strlcpy(cfg.ap, ap.c_str(), sizeof(cfg.ap)); ch = true; }
  }
  if (ch) cfgSave();
  return "";
}

String startRemoteWifi(const char* s, const char* p, bool noTest) {
  if (rwState != RW_IDLE) return "wifi_em_teste";
  size_t ls = strlen(s), lp = strlen(p);
  if (!ls || ls > 32) return "ssid_invalido";
  if (lp && (lp < 8 || lp > 63)) return "senha_invalida";
  if (noTest) {
    // Para levar a outro local (ex.: configurado em casa, instalado na loja): a rede nova não
    // está ao alcance aqui, então só salva e reinicia. Se não conectar lá, abre o Wi-Fi de
    // emergência (senha = PIN) e o botão de 5 s continua abrindo a configuração.
    strlcpy(cfg.ssid, s, sizeof(cfg.ssid)); strlcpy(cfg.pass, p, sizeof(cfg.pass)); cfgSave();
    LOGF("[wifi] painel: \"%s\" salva sem teste, reiniciando", cfg.ssid);
    restartAt = millis() + 1500;
    return "";
  }
  strlcpy(rwSsid, s, sizeof(rwSsid)); strlcpy(rwPass, p, sizeof(rwPass));
  rwState = RW_START; rwStart = millis() + 1500;  // dá tempo do ACK sair antes de largar a rede atual
  return "";
}

void handleSigned(const char* p, const char* s) {
  String expect = hmacHex(dkey, 32, String(clientNonce) + "|" + p);
  if (!ctEqual(expect, String(s))) { LOGF("[ws] assinatura inválida: descartado"); return; }
  JsonDocument d;
  if (deserializeJson(d, p)) return;
  uint32_t q = d["q"] | 0;
  if (q <= lastQ) { LOGF("[ws] replay q=%u descartado", q); return; }
  lastQ = q;
  const char* k = d["k"] | "";
  if (!strcmp(k, "cfg")) {
    bool changed = false;
    const char* name = d["name"] | cfg.name; const char* pin = d["pin"] | cfg.pin;
    const char* pol = d["policy"] | "release";
    uint8_t policy = !strcmp(pol, "hold") ? POLICY_HOLD : POLICY_RELEASE;
    uint32_t grace32 = d["grace"] | (uint32_t)cfg.graceS;
    uint16_t grace = grace32 > 65535 ? 65535 : grace32, rel = d["rel"] | cfg.releaseMs;
    uint8_t egress = (d["egress"] | 0) ? 1 : 0;
    if (strcmp(name, cfg.name)) {
      strlcpy(cfg.name, name, sizeof(cfg.name)); changed = true;
      if (mdnsUp) { MDNS.close(); mdnsUp = false; }  // wifiTick anuncia o novo nome.local
    }
    if (strcmp(pin, cfg.pin) && strlen(pin) >= 8) { strlcpy(cfg.pin, pin, sizeof(cfg.pin)); changed = true; }
    if (policy != cfg.policy || grace != cfg.graceS || rel != cfg.releaseMs || egress != cfg.egress) {
      cfg.policy = policy; cfg.graceS = max<uint16_t>(grace, 10);
      cfg.releaseMs = constrain(rel, 1000, 60000); cfg.egress = egress; changed = true;
    }
    uint8_t blk = (d["blk"] | 0) ? 1 : 0;
    if (blk != cfg.blocked) {
      cfg.blocked = blk; changed = true;
      if (blk) { cfg.armed = 1; pulseActive = false; offlineFree = false; applyRelay(); }
      logEvent(blk ? "bloqueado" : "desbloqueado", "esp");
    }
    if (changed) { cfgSave(); LOGF("[cfg] atualizado pelo servidor: policy=%d grace=%u rel=%u egress=%d",
                               cfg.policy, cfg.graceS, cfg.releaseMs, cfg.egress); }
  } else if (!strcmp(k, "ota")) {
    String path = d["path"] | "", md5 = d["md5"] | "", ver = d["ver"] | "";
    uint32_t size = d["size"] | 0;
    // Confere o espaço ANTES de desconectar: sem espaço, avisa e continua online
    if (size && size > ESP.getFreeSketchSpace()) {
      char e[56];
      snprintf(e, sizeof(e), "%s sem espaco %u/%u: regrave USB FS:none", ver.c_str(), size, ESP.getFreeSketchSpace());
      logEvent("ota_falha", "esp", e);
      return;
    }
    if (path.startsWith("/fw/") && md5.length() == 32 && ver.length() && ver != FW_VERSION) {
      otaPath = path; otaMd5 = md5; otaVer = ver; otaPending = true;
      LOGF("[ota] agendado %s -> %s", FW_VERSION, ver.c_str());
    }
  } else if (!strcmp(k, "cmd")) {
    uint32_t id = d["id"] | 0;
    String a = d["a"] | "";
    JsonDocument r;
    String err;
    if (a == "status") err = "acao_invalida";
    else if (a == "console") err = consoleStart(d["ms"] | 0);
    else if (a == "rekey") err = startRekey(d["n"] | "", d["e"] | "", d["c"] | "");
    else if (portalMode) err = "portal_ativo";
    else if (a == "set") err = applySet(d);
    else if (a == "wifi") err = startRemoteWifi(d["s"] | "", d["p"] | "", (d["nt"] | 0) != 0);
    else if (a == "scan") { buildScanCache(WiFi.scanNetworks(false, false)); r["nets"] = serialized(scanCache); }
    else if (a == "factory") { factoryPending = true; restartAt = millis() + 1500; }
    else {
      uint32_t ms = d["ms"] | 0;
      if (ms && (a != "release" || ms < 60000UL || ms > 14400000UL)) err = "duracao_invalida";
      else { nextPulseMs = ms; err = doAction(a, "app"); nextPulseMs = 0; }
    }
    r["t"] = "ack"; r["id"] = id; r["ok"] = err.length() == 0; r["e"] = err;
    sendJson(r);
    scanCache = "";
  }
}

void wsEvent(WStype_t type, uint8_t* payload, size_t len) {
  switch (type) {
    case WStype_CONNECTED:
      LOGF("[ws] conectado, aguardando desafio");
      wsAuthed = false; lastQ = 0;
      break;
    case WStype_DISCONNECTED:
      if (wsAuthed) { LOGF("[ws] desconectado"); logEvent("srv_off", "esp"); }
      wsAuthed = false;
      break;
    case WStype_TEXT: {
      JsonDocument d;
      if (deserializeJson(d, (const char*)payload, len)) return;
      const char* t = d["t"] | "";
      if (!strcmp(t, "auth")) {
        strlcpy(serverNonce, d["n"] | "", sizeof(serverNonce));
        randomHex(clientNonce);
        JsonDocument h;
        h["t"] = "hello"; h["uuid"] = cfg.uuid; h["cn"] = clientNonce;
        h["m"] = hmacHex(dkey, 32, String("hello|") + serverNonce + "|" + clientNonce);
        h["fw"] = FW_VERSION; h["ip"] = WiFi.localIP().toString(); h["host"] = mdnsName();
        h["rssi"] = WiFi.RSSI(); h["armed"] = (bool)cfg.armed; h["relay"] = relayOn; h["free"] = offlineFree;
        h["boot"] = ESP.getResetInfo(); h["tag"] = FW_TAG;  // inclui exceção/endereço se travou
        h["bq"] = rtc.quick; h["bs"] = rtc.seq; h["kg"] = keyOwn ? kbox.gen : 0;
        JsonArray bh = h["bh"].to<JsonArray>();  // caixa-preta: da mais antiga para a atual
        for (uint8_t i = 0; i < rtc.n; i++) {
          const BootRec& b = rtc.r[(rtc.head + i) % 8];
          JsonArray a = bh.add<JsonArray>();
          a.add(b.reason); a.add(b.exc); a.add(b.epc); a.add((int32_t)b.upS); a.add(b.stage); a.add(b.dRel); a.add(b.vcc);
        }
        h["heap"] = ESP.getFreeHeap(); h["maxblk"] = ESP.getMaxFreeBlockSize();
        h["vcc"] = vccNow; h["vmin"] = vccMinBoot == 0xFFFF ? 0 : vccMinBoot; h["wd"] = wifiDrops;
        h["otafree"] = ESP.getFreeSketchSpace();  // espaço para a próxima atualização
        h["ah"] = cfg.activeHigh; h["ap"] = cfg.ap; h["ssid"] = cfg.ssid;  // o painel mostra e altera
        if (cfg.lcfgDirty) {
          JsonObject l = h["lcfg"].to<JsonObject>();
          l["policy"] = cfg.policy == POLICY_HOLD ? "hold" : "release";
          l["grace"] = cfg.graceS; l["rel"] = cfg.releaseMs; l["egress"] = cfg.egress;
        }
        String out; serializeJson(h, out); ws.sendTXT(out);
      } else if (!strcmp(t, "ok")) {
        String expect = hmacHex(dkey, 32, String("srv|") + clientNonce + "|" + serverNonce);
        if (!ctEqual(expect, String(d["m"] | ""))) {
          LOGF("[ws] servidor NÃO provou identidade: desconectando");
          ws.disconnect();
          return;
        }
        wsAuthed = true; lastLinkMs = millis(); rtcStage(ST_SRV);
        if (cfg.lcfgDirty) { cfg.lcfgDirty = 0; cfgSave(); }
        LOGF("[ws] autenticado nos dois sentidos");
        flushEvents();
        sendState();
      } else if (!strcmp(t, "x") && wsAuthed) {
        handleSigned(d["p"] | "", d["s"] | "");
      }
      break;
    }
    case WStype_ERROR:
      LOGF("[ws] erro: %.*s", (int)len, payload ? (const char*)payload : "");
      break;
    default:
      break;
  }
}

void wsStart() {
  String path = String("/ws/esp?u=") + cfg.user;
  bool tls = cfg.port == 443 || cfg.port == 8443;
  if (tls) ws.beginSSL(cfg.host, cfg.port, path.c_str());
  else ws.begin(cfg.host, cfg.port, path.c_str());
  ws.onEvent(wsEvent);
  ws.setReconnectInterval(5000);
  ws.enableHeartbeat(20000, 6000, 2);
  LOGF("[ws] %s://%s:%u%s", tls ? "wss" : "ws", cfg.host, cfg.port, path.c_str());
}

// ------------------------------------------------------------------ página local
static const char LOCAL_HTML_A[] PROGMEM = R"HTML(<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="apple-mobile-web-app-capable" content="yes">
<title>VENUE Local</title><style>body{margin:0;background:#0b0e13;color:#e9edf3;font:16px -apple-system,system-ui,sans-serif;padding:20px}
.c{background:#151a22;border-radius:18px;padding:18px;margin:12px 0}h1{color:#4fd1b5;margin:6px 0}.m{color:#8b94a5;font-size:14px}
button,input{font:inherit;width:100%;border:0;border-radius:14px;padding:15px;margin-top:10px;background:#1e2430;color:#e9edf3;font-weight:600}
.a{background:#1d3a35;color:#4fd1b5;font-size:20px}.s{font-size:26px;font-weight:700;margin:8px 0}.h{display:none}</style></head><body>
<h1>VENUE Local</h1><div class="m" id="nm">Acesso direto, sem internet</div>
<div class="c" id="lg"><div class="m">PIN do dispositivo</div><input id="pin" type="password" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false">
<label class="m" style="display:flex;gap:8px;align-items:center;margin-top:8px"><input type="checkbox" style="width:auto;margin:0" onchange="$('pin').type=this.checked?'text':'password'">mostrar PIN</label><button class="a" onclick="login()">Entrar</button></div>
<div class="c h" id="ap"><div class="m">Estado</div><div class="s" id="st">—</div><div class="m" id="inf"></div>
<button class="a" onclick="act('release')">Liberar porta</button><button onclick="act('lock')">Trancar</button><button onclick="act('unlock')">Destrancar</button>
<a id="cfg" href="/config" class="h"><button>⚙ Trocar Wi-Fi</button></a>
<button onclick="localStorage.removeItem('vlpin');location.reload()">Sair</button></div><div class="m" id="msg"></div>
<script>)HTML";

// (o SHA_JS é enviado entre as duas partes: a página vai em pedaços direto da flash)
static const char LOCAL_HTML_B[] PROGMEM = R"HTML(
const $=i=>document.getElementById(i);let PIN="";try{PIN=localStorage.getItem("vlpin")||""}catch(e){}
let BUSY=false;
async function act(a,retry){if(BUSY&&!retry)return false;BUSY=true;document.querySelectorAll("#ap button").forEach(b=>b.disabled=true);$("msg").textContent="Enviando…";
try{const n=(await(await fetch("/l/nonce")).json()).n;const b=new URLSearchParams({a,n,m:hmac(PIN,"loc|"+n+"|"+a)});
const r=await fetch("/l/cmd",{method:"POST",body:b});const d=await r.json();if(!r.ok&&d.e=="nonce"&&!retry){BUSY=false;return act(a,1)}if(!r.ok){$("msg").textContent=d.e=="bloqueado"?"Porta BLOQUEADA no app: aberturas desativadas":(d.e||"erro");if(r.status==401&&d.e=="pin"){PIN="";show(false)}return false}
show(true);$("nm").textContent=d.name;$("cfg").className=d.ap?"":"h";$("st").textContent=d.blk?"BLOQUEADO":d.free?"LIVRE (queda)":d.relay?"TRANCADO":(d.armed?"LIBERANDO":"DESTRANCADO");
$("inf").textContent=(d.online?"Servidor online":"Servidor offline")+" · liberação "+d.rel/1000+"s";$("msg").textContent=a=="release"?"Liberado":"";
if(a=="release")setTimeout(()=>act("status"),d.rel+400);return true}catch(e){$("msg").textContent="Sem resposta do dispositivo. Tente de novo."}
finally{BUSY=false;document.querySelectorAll("#ap button").forEach(b=>b.disabled=false)}}
function show(on){$("lg").className=on?"c h":"c";$("ap").className=on?"c":"c h"}
async function login(){PIN=$("pin").value.trim();if(await act("status")){try{localStorage.setItem("vlpin",PIN)}catch(e){}}}
if(PIN)act("status");</script></body></html>)HTML";

static const char SHA_JS[] PROGMEM = R"JS(function sha256(m){const K=[],H=[];let n=2,c=0;const f=x=>(x-Math.floor(x))*4294967296|0;while(c<64){let p=1;for(let i=2;i*i<=n;i++)if(n%i==0){p=0;break}if(p){if(c<8)H[c]=f(Math.pow(n,.5));K[c++]=f(Math.cbrt(n))}n++}
const l=m.length,b=new Uint8Array(((l+72)>>6)<<6);b.set(m);b[l]=128;const v=new DataView(b.buffer);v.setUint32(b.length-4,l*8);const w=new Int32Array(64);
for(let o=0;o<b.length;o+=64){for(let i=0;i<16;i++)w[i]=v.getInt32(o+i*4);for(let i=16;i<64;i++){const a=w[i-15],d=w[i-2];w[i]=((a>>>7|a<<25)^(a>>>18|a<<14)^(a>>>3))+w[i-7]+((d>>>17|d<<15)^(d>>>19|d<<13)^(d>>>10))+w[i-16]|0}
let[A,B,C,D,E,F,G,I]=H;for(let i=0;i<64;i++){const t=I+((E>>>6|E<<26)^(E>>>11|E<<21)^(E>>>25|E<<7))+(E&F^~E&G)+K[i]+w[i]|0,u=((A>>>2|A<<30)^(A>>>13|A<<19)^(A>>>22|A<<10))+(A&B^A&C^B&C)|0;I=G;G=F;F=E;E=D+t|0;D=C;C=B;B=A;A=t+u|0}
H[0]=H[0]+A|0;H[1]=H[1]+B|0;H[2]=H[2]+C|0;H[3]=H[3]+D|0;H[4]=H[4]+E|0;H[5]=H[5]+F|0;H[6]=H[6]+G|0;H[7]=H[7]+I|0}
const r=new Uint8Array(32),rv=new DataView(r.buffer);H.forEach((h,i)=>rv.setInt32(i*4,h));return r}
function hmac(k,m){const e=new TextEncoder();k=e.encode(k);m=e.encode(m);if(k.length>64)k=sha256(k);const p=new Uint8Array(64);p.set(k);const ip=p.map(x=>x^54),op=p.map(x=>x^92);const a=new Uint8Array(64+m.length);a.set(ip);a.set(m,64);const h=sha256(a),o=new Uint8Array(96);o.set(op);o.set(h,64);return[...sha256(o)].map(x=>x.toString(16).padStart(2,"0")).join("")})JS";

void sendNoCache() { web.sendHeader(F("Cache-Control"), F("no-store")); }

void markLocalActive();

// Envia a página direto da flash em 3 pedaços: sem montar ~10 KB na RAM
void handleLocalPage() {
  markLocalActive();
  web.setContentLength(strlen_P(LOCAL_HTML_A) + strlen_P(SHA_JS) + strlen_P(LOCAL_HTML_B));
  sendNoCache();
  web.send(200, F("text/html"), "");
  web.sendContent_P(LOCAL_HTML_A);
  web.sendContent_P(SHA_JS);
  web.sendContent_P(LOCAL_HTML_B);
}

void markLocalActive() { localActiveUntil = (millis() + 120000) | 1; }

void handleNonce() {
  markLocalActive();
  uint8_t i = localNonceNext++ % NONCE_SLOTS;
  randomHex(localNonces[i]);
  localNonceAts[i] = millis();
  sendNoCache();
  web.send(200, F("application/json"), String("{\"n\":\"") + localNonces[i] + "\"}");
}

bool takeNonce(const String& n) {
  for (uint8_t i = 0; i < NONCE_SLOTS; i++) {
    if (localNonces[i][0] && n == localNonces[i] && millis() - localNonceAts[i] < NONCE_TTL_MS) {
      localNonces[i][0] = 0;  // uso único
      return true;
    }
  }
  return false;
}

void localStatusJson(String& out) {
  JsonDocument d;
  d["name"] = cfg.name; d["armed"] = (bool)cfg.armed; d["relay"] = relayOn; d["free"] = offlineFree;
  d["online"] = wsAuthed; d["rel"] = cfg.releaseMs; d["blk"] = (bool)cfg.blocked;
  d["ap"] = apFallback && viaSoftAP();
  serializeJson(d, out);
}

void localErr(int code, const char* e) {
  sendNoCache();
  web.send(code, F("application/json"), String("{\"e\":\"") + e + "\"}");
}

void handleLocalCmd() {
  if (localLockUntil && (int32_t)(millis() - localLockUntil) < 0) return localErr(429, "bloqueado_1min");
  localLockUntil = 0;
  if (strlen(cfg.pin) < 8) return localErr(503, "pin_nao_configurado");
  markLocalActive();
  String a = web.arg("a"), n = web.arg("n"), m = web.arg("m");
  if (!takeNonce(n)) return localErr(401, "nonce");
  String expect = hmacHex((const uint8_t*)cfg.pin, strlen(cfg.pin), String("loc|") + n + "|" + a);
  if (!ctEqual(expect, m)) {
    if (++localFails >= LOCAL_MAX_FAILS) { localFails = 0; localLockUntil = millis() + LOCAL_LOCKOUT_MS; logEvent("pin_bloq", "local"); }
    return localErr(401, "pin");
  }
  localFails = 0;
  bool viaAp = web.client().localIP() == WiFi.softAPIP();
  if (a == "reboot" || a == "portal") return localErr(400, "acao_invalida");
  String err = doAction(a, viaAp ? "ap" : "local");
  if (err.length()) return localErr(409, err.c_str());
  String out; localStatusJson(out);
  sendNoCache();
  web.send(200, F("application/json"), out);
}

// ------------------------------------------------------------------ portal de configuração
// Nível 1 (sem senha): escolher Wi-Fi da lista, testar a senha antes de salvar e,
// na primeira instalação, o nome do ponto.
// Nível 2 (senha de administrador): polaridade, tempos, política de queda, nome,
// teste do relé, reinício e reset de fábrica.
static const char PORTAL_HTML[] PROGMEM = R"HTML(<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>VENUE Lock</title><style>
body{margin:0;background:#0b0e13;color:#e9edf3;font:16px -apple-system,system-ui,sans-serif;padding:16px}
h1{color:#4fd1b5;margin:4px 0;font-size:24px}.c{background:#151a22;border-radius:16px;padding:14px;margin:12px 0}
.m{color:#8b94a5;font-size:14px}.e{color:#f06a6a}.ok{color:#46d483;font-weight:600}.h{display:none}
button,input,select{font:inherit;width:100%;box-sizing:border-box;border:0;border-radius:12px;padding:13px;margin-top:8px;background:#1e2430;color:#e9edf3}
button{font-weight:600}.a{background:#1d3a35;color:#4fd1b5}.d{background:#3a1f22;color:#f06a6a}
.net{display:flex;justify-content:space-between;text-align:left}.row{display:flex;justify-content:space-between;align-items:center}
.sm{width:auto;padding:8px 12px;margin:0}label{display:block;margin-top:10px;color:#8b94a5;font-size:13px}
.ck{display:flex;gap:8px;align-items:center}.ck input{width:auto;margin:0}</style></head><body>
<h1>VENUE Lock</h1><div class="m" id="sub">carregando…</div><div class="m" id="cd" style="margin-top:4px"></div>
<div id="vWifi" class="c"><div class="row"><b>Escolha a rede Wi-Fi</b><button class="sm" onclick="scan(1)">Atualizar</button></div>
<div id="nets" class="m">Procurando redes…</div><button onclick="pick('',1,1)">Rede oculta / digitar nome</button>
<div class="m" style="margin-top:8px">Só aparecem redes 2,4 GHz (o ESP não usa 5 GHz).</div></div>
<div id="vPass" class="c h"><b id="pNet"></b><input id="pSsid" class="h" placeholder="Nome da rede" maxlength="32">
<input id="pPass" type="password" placeholder="Senha do Wi-Fi" maxlength="63" autocomplete="off">
<label class="ck"><input type="checkbox" onchange="$('pPass').type=this.checked?'text':'password'">mostrar senha</label>
<button class="a" id="bTest" onclick="test()">Conectar</button><button onclick="show('vWifi')">Voltar</button><div id="tMsg" class="m" style="margin-top:10px"></div></div>
<div id="vSave" class="c h"><div class="ok" id="okMsg"></div><div id="nameBox"><label>Nome do ponto (o mesmo do sistema: a-z, 0-9, _ ou -)</label>
<input id="uuid" autocapitalize="none" maxlength="32"></div><button class="a" onclick="save()">Salvar e reiniciar</button></div>
<div id="vLogin" class="c h"><b>Configurações avançadas</b><label>Senha de administrador</label><input id="lp" type="password" autocomplete="off">
<button class="a" onclick="login()">Entrar</button><button onclick="show('vWifi')">Voltar</button></div>
<div id="vAdv" class="c h"><b>Configurações avançadas</b>
<label>Nome do ponto</label><input id="aUuid" autocapitalize="none" maxlength="32">
<label>Nome da rede de configuração (vazio = padrão; vale na próxima vez que abrir)</label><input id="aAp" autocapitalize="none" maxlength="32">
<label>Polaridade do relé</label><select id="aAh"><option value="0">Ativo em nível BAIXO (padrão dos nossos módulos)</option><option value="1">Ativo em nível ALTO</option></select>
<button onclick="relayTest()">Testar relé (1,5 s)</button>
<label>Tempo de liberação (ms)</label><input id="aRel" type="number" min="1000" max="60000">
<label>Na queda de internet</label><select id="aPol"><option value="release">Liberar a porta após o tempo abaixo</option><option value="hold">Manter trancado (exige saída livre)</option></select>
<label>Tempo sem servidor antes de aplicar (s)</label><input id="aGrace" type="number" min="10" max="65535">
<label class="ck"><input id="aEg" type="checkbox">Botão de saída e emergência instalados na alimentação da fechadura</label>
<div class="m" id="aPin" style="margin-top:10px"></div>
<button class="a" onclick="saveAdv()">Salvar avançado</button><button onclick="post('/p/exit',{}).then(()=>bye('Reiniciando…'))">Reiniciar ESP</button>
<button class="d" onclick="factory()">Reset de fábrica</button><button onclick="show('vWifi')">Voltar</button></div>
<div class="c"><button onclick="adv()">Configurações avançadas</button><button onclick="INFO.emerg?location.href='/':post('/p/exit',{}).then(()=>bye('Saindo sem alterar. O ESP volta ao normal.'))">Sair sem alterar</button></div>
<div id="msg" class="m"></div>
<script>
const $=i=>document.getElementById(i);let INFO={},NETS=[],DL=0;
setInterval(()=>{if(!DL)return;const l=Math.max(0,Math.round((DL-Date.now())/1000));$('cd').className=l>60?'m':'e';$('cd').textContent=l?'⏱ Fecha sozinho em '+Math.floor(l/60)+':'+String(l%60).padStart(2,'0')+' sem uso (cada toque reinicia a contagem)':'Tempo esgotado: o ESP voltou para a rede salva. Abra de novo pelo app ou segurando o botão 5 s.'},1000);
const wait=ms=>new Promise(r=>setTimeout(r,ms));
async function j(u,o){const r=await fetch(u,o);if(INFO.idle)DL=Date.now()+INFO.idle*1000;let d={};try{d=await r.json()}catch(e){}if(!r.ok)throw new Error(d.e||('Erro '+r.status));return d}
function post(u,d){return j(u,{method:'POST',body:new URLSearchParams(d)})}
function show(v){['vWifi','vPass','vSave','vLogin','vAdv'].forEach(x=>$(x).classList.toggle('h',x!==v));msg('')}
function msg(t,bad){$('msg').textContent=t;$('msg').className=bad?'e':'ok'}
function bye(t){document.body.innerHTML='<h1>VENUE Lock</h1><p>'+t+'</p><p class="m">Pode fechar esta página.</p>'}
function bars(r){return r>-60?'▂▄▆█':r>-70?'▂▄▆':r>-80?'▂▄':'▂'}
let AFTER='adv';
async function info(){try{INFO=await j('/p/info');if(INFO.idle)DL=Date.now()+INFO.idle*1000;$('sub').textContent='fw '+INFO.fw+' · '+INFO.uuid+(INFO.ssid?' · rede atual: '+INFO.ssid:' · primeira instalação');$('uuid').value=INFO.uuid}catch(e){$('sub').textContent='sem resposta do ESP'}}
async function scan(force){$('nets').textContent='Procurando redes…';for(let i=0;i<25;i++){let d={};try{d=await j('/p/scan'+(force&&!i?'?r=1':''))}catch(e){}
 if(d.nets){NETS=d.nets;render();return}await wait(800)}$('nets').textContent='Não foi possível listar as redes. Toque em Atualizar.'}
function render(){const b=$('nets');b.innerHTML='';if(!NETS.length){b.textContent='Nenhuma rede 2,4 GHz encontrada.';return}
 NETS.forEach(n=>{const e=document.createElement('button');e.className='net';const a=document.createElement('span'),c=document.createElement('span');
 a.textContent=n.s;c.textContent=(n.e?'🔒 ':'')+bars(n.r);e.append(a,c);e.onclick=()=>pick(n.s,0,n.e);b.append(e)})}
function pick(s,manual,enc){$('pNet').textContent=manual?'Rede oculta':s;$('pSsid').classList.toggle('h',!manual);$('pSsid').value=s;
 $('pPass').value='';$('pPass').classList.toggle('h',!enc);$('tMsg').textContent='';$('tMsg').className='m';show('vPass');if(enc&&!manual)$('pPass').focus()}
async function test(){const s=$('pSsid').value.trim(),p=$('pPass').value;if(!s){$('tMsg').textContent='Informe o nome da rede';return}
 $('bTest').disabled=true;$('tMsg').className='m';$('tMsg').textContent='Testando a conexão (até 20 s). O celular pode desconectar por alguns segundos: se acontecer, conecte de novo no Wi-Fi VENUE_Lock.';
 try{await post('/p/wifi',{ssid:s,pass:p});for(let i=0;i<45;i++){await wait(1000);let d;try{d=await j('/p/wifi')}catch(e){continue}
  if(d.st==='ok'){$('okMsg').textContent='✓ Conectado em '+s+' (sinal '+d.rssi+' dBm)';$('nameBox').classList.toggle('h',!(INFO.first||INFO.admin));show('vSave');return}
  if(d.st==='fail'){$('tMsg').className='e';$('tMsg').textContent='✗ '+d.msg;return}}
  $('tMsg').className='e';$('tMsg').textContent='Sem resposta do ESP. Conecte de novo no Wi-Fi VENUE_Lock e tente outra vez.'}
 catch(e){$('tMsg').className='e';$('tMsg').textContent=e.message}finally{$('bTest').disabled=false}}
async function save(){try{await post('/p/save',{uuid:$('uuid').value.trim().toLowerCase()});bye('Salvo! O ESP está reiniciando e vai conectar na rede escolhida. Em até 1 minuto ele aparece online no app.')}catch(e){msg(e.message,1)}}
async function adv(){if(INFO.admin)return loadAdv();show('vLogin');$('lp').focus()}
async function login(){try{await post('/p/login',{p:$('lp').value});$('lp').value='';INFO.admin=true;if(AFTER==='wifi'){AFTER='adv';show('vWifi');scan(0)}else await loadAdv()}catch(e){msg(e.message,1)}}
async function loadAdv(){try{const a=await j('/p/adv');$('aUuid').value=a.uuid;$('aAh').value=a.ah;$('aRel').value=a.rel;$('aPol').value=a.pol;$('aGrace').value=a.grace;$('aEg').checked=!!a.eg;$('aAp').value=a.ap||'';$('aAp').placeholder=a.apdef||'';
 $('aPin').textContent='PIN local (Wi-Fi de emergência e acesso .local): '+(a.pin||'ainda não recebido do servidor');show('vAdv')}catch(e){INFO.admin=false;msg(e.message,1);show('vLogin')}}
async function saveAdv(){try{await post('/p/adv',{uuid:$('aUuid').value.trim().toLowerCase(),ah:$('aAh').value,rel:$('aRel').value,pol:$('aPol').value,grace:$('aGrace').value,eg:$('aEg').checked?1:0,ap:$('aAp').value.trim()});
 INFO.uuid=$('aUuid').value.trim().toLowerCase();msg('Salvo. Os ajustes sobem para o servidor quando o ESP reconectar. O nome da rede muda na próxima vez que a configuração abrir.')}catch(e){msg(e.message,1)}}
async function relayTest(){try{await post('/p/relay',{ah:$('aAh').value});msg('Relé acionado por 1,5 s: a fechadura deve TRAVAR e depois soltar. Se fez o contrário, troque a polaridade.')}catch(e){msg(e.message,1)}}
async function factory(){if(!confirm('Apagar Wi-Fi, nome e ajustes deste ESP?'))return;try{await post('/p/factory',{});bye('Reset de fábrica feito. O ESP reinicia no modo de primeira instalação.')}catch(e){msg(e.message,1)}}
info().then(()=>{scan(0);if(INFO.emerg)msg('Wi-Fi de emergência: escolha a rede da loja e digite a senha dela. Ajustes avançados pedem a senha de administrador.')});
</script></body></html>)HTML";

bool portalAuthed() {
  if (!portalSession[0] || millis() - portalSessionAt > PORTAL_SESSION_MS) { portalSession[0] = 0; return false; }
  String c = web.header("Cookie");
  int i = c.indexOf("vls=");
  if (i < 0 || !ctEqualExact(c.substring(i + 4, i + 36), String(portalSession))) return false;
  portalSessionAt = millis();
  return true;
}

void jsonReply(int code, JsonDocument& d) {
  String o; serializeJson(d, o);
  sendNoCache();
  web.send(code, F("application/json"), o);
}

void jsonErr(int code, const char* e) {
  JsonDocument d; d["e"] = e;
  jsonReply(code, d);
}

void jsonOk() {
  JsonDocument d; d["ok"] = true;
  jsonReply(200, d);
}

bool requireAdmin() {
  if (portalAuthed()) return true;
  jsonErr(401, "Entre com a senha de administrador");
  return false;
}

void pPage() {
  portalActivity = millis();
  sendNoCache();
  web.send_P(200, PSTR("text/html"), PORTAL_HTML);
}

void pInfo() {
  portalActivity = millis();
  JsonDocument d;
  d["fw"] = FW_VERSION; d["chip"] = String(ESP.getChipId(), HEX); d["uuid"] = cfg.uuid;
  d["ssid"] = cfg.ssid; d["first"] = firstSetup; d["admin"] = portalAuthed(); d["emerg"] = !portalMode;
  d["idle"] = (portalMode && provisioned()) ? PORTAL_IDLE_MS / 1000 : 0;  // contagem regressiva na página
  jsonReply(200, d);
}

// Lista de redes guardada: a busca é feita ANTES de abrir o AP, assim o canal não fica
// pulando enquanto o celular conecta (era o que impedia a janela de login de abrir sozinha).

void buildScanCache(int n) {
  // ordena por sinal e remove duplicadas (mesma rede em vários roteadores/repetidores)
  int idx[48]; int m = 0;
  for (int i = 0; i < n && m < 48; i++) if (WiFi.SSID(i).length()) idx[m++] = i;
  for (int a = 0; a < m; a++) for (int b = a + 1; b < m; b++) if (WiFi.RSSI(idx[b]) > WiFi.RSSI(idx[a])) { int t = idx[a]; idx[a] = idx[b]; idx[b] = t; }
  JsonDocument d;
  JsonArray arr = d["nets"].to<JsonArray>();
  for (int a = 0; a < m && arr.size() < 25; a++) {
    String ss = WiFi.SSID(idx[a]);
    bool dup = false;
    for (JsonObject o : arr) if (ss == o["s"].as<const char*>()) { dup = true; break; }
    if (dup) continue;
    JsonObject o = arr.add<JsonObject>();
    o["s"] = ss; o["r"] = WiFi.RSSI(idx[a]); o["e"] = WiFi.encryptionType(idx[a]) != ENC_TYPE_NONE;
  }
  scanCache = "";
  serializeJson(d, scanCache);
  WiFi.scanDelete();
}

void pScan() {
  portalActivity = millis();
  if (web.hasArg("r")) {  // "Atualizar": nova busca (o celular pode cair 1-2 s)
    if (WiFi.scanComplete() != WIFI_SCAN_RUNNING) { WiFi.scanDelete(); WiFi.scanNetworks(true, false); }
    scanCache = "";
  }
  int n = WiFi.scanComplete();
  if (!scanCache.length() && n >= 0) buildScanCache(n);
  if (scanCache.length()) { sendNoCache(); web.send(200, F("application/json"), scanCache); return; }
  if (n == WIFI_SCAN_FAILED) WiFi.scanNetworks(true, false);
  JsonDocument d; d["scanning"] = true;
  jsonReply(200, d);
}

void pWifiStart() {
  portalActivity = millis();
  String ssid = web.arg("ssid"), pass = web.arg("pass");
  ssid.trim();
  if (ssid.isEmpty() || ssid.length() > 32) return jsonErr(400, "Nome da rede invalido");
  if (pass.length() && (pass.length() < 8 || pass.length() > 63)) return jsonErr(400, "A senha do Wi-Fi precisa ter de 8 a 63 caracteres");
  tSsid = ssid; tPass = pass; tMsg = ""; tState = T_TEST; tStart = millis();
  WiFi.scanDelete();
  WiFi.mode(WIFI_AP_STA);
  WiFi.begin(tSsid.c_str(), tPass.c_str());
  LOGF("[portal] testando Wi-Fi \"%s\"", tSsid.c_str());
  jsonOk();
}

void pWifiStatus() {
  portalActivity = millis();
  JsonDocument d;
  d["st"] = tState == T_TEST ? "testing" : tState == T_OK ? "ok" : tState == T_FAIL ? "fail" : "idle";
  d["msg"] = tMsg;
  if (tState == T_OK) d["rssi"] = WiFi.RSSI();
  jsonReply(200, d);
}

void wifiTestTick() {
  if (tState != T_TEST) return;
  wl_status_t st = WiFi.status();
  uint32_t el = millis() - tStart;
  const char* fail = nullptr;
  if (st == WL_CONNECTED) {
    tState = T_OK;
    LOGF("[portal] Wi-Fi OK: %s RSSI %d", WiFi.localIP().toString().c_str(), WiFi.RSSI());
    return;
  }
  if (st == WL_WRONG_PASSWORD) fail = "Senha incorreta. Confira maiusculas/minusculas e tente de novo.";
  else if (st == WL_CONNECT_FAILED && el > 3000) fail = "O roteador recusou a conexao. Confira a senha.";
  else if (st == WL_NO_SSID_AVAIL && el > 8000) fail = "Rede nao encontrada: sinal fraco, nome errado ou rede so 5 GHz.";
  else if (el > 20000) fail = "O roteador nao respondeu em 20 s. Aproxime o ESP do roteador e tente de novo.";
  if (fail) {
    tState = T_FAIL; tMsg = fail;
    WiFi.disconnect(false);  // para de tentar: mantém o AP do portal estável
    LOGF("[portal] Wi-Fi falhou: %s (status %d)", fail, (int)st);
  }
}

void pSave() {
  portalActivity = millis();
  if (tState != T_OK) return jsonErr(409, "Teste a conexao Wi-Fi antes de salvar");
  String uuid = web.arg("uuid"); uuid.trim(); uuid.toLowerCase();
  bool canName = firstSetup || portalAuthed();
  if (canName && uuid.length()) {
    if (!validUuid(uuid.c_str())) return jsonErr(400, "Nome do ponto invalido: use a-z, 0-9, _ ou - (2 a 32)");
    if (strcmp(cfg.uuid, uuid.c_str())) {
      strlcpy(cfg.uuid, uuid.c_str(), sizeof(cfg.uuid));
      strlcpy(cfg.name, cfg.uuid, sizeof(cfg.name));
      cfg.pin[0] = 0;
    }
  }
  strlcpy(cfg.ssid, tSsid.c_str(), sizeof(cfg.ssid));
  strlcpy(cfg.pass, tPass.c_str(), sizeof(cfg.pass));
  cfgSave();
  logEvent("wifi_config", "portal", cfg.ssid);
  LOGF("[portal] salvo: rede \"%s\", ponto %s", cfg.ssid, cfg.uuid);
  jsonOk();
  restartAt = millis() + 1200;
}

void pLogin() {
  portalActivity = millis();
  if (portalLockUntil && (int32_t)(millis() - portalLockUntil) < 0) return jsonErr(429, "Muitas tentativas. Aguarde 1 minuto.");
  portalLockUntil = 0;
  if (!ctEqualExact(web.arg("p"), String(VL_ADMIN_PASSWORD))) {
    if (++portalFails >= LOCAL_MAX_FAILS) { portalFails = 0; portalLockUntil = millis() + LOCAL_LOCKOUT_MS; logEvent("portal_bloq", "local"); }
    LOGF("[portal] senha de admin incorreta");
    return jsonErr(401, "Senha incorreta");
  }
  portalFails = 0;
  randomHex(portalSession);
  portalSessionAt = millis();
  logEvent("portal_login", "local");
  web.sendHeader(F("Set-Cookie"), String("vls=") + portalSession + "; Path=/; HttpOnly; Max-Age=600");
  jsonOk();
}

void pAdvGet() {
  portalActivity = millis();
  if (!requireAdmin()) return;
  JsonDocument d;
  d["uuid"] = cfg.uuid; d["ah"] = cfg.activeHigh; d["rel"] = cfg.releaseMs;
  d["pol"] = cfg.policy == POLICY_HOLD ? "hold" : "release"; d["grace"] = cfg.graceS;
  d["eg"] = cfg.egress; d["pin"] = cfg.pin;
  d["ap"] = cfg.ap; d["apdef"] = apDefaultName();
  jsonReply(200, d);
}

void pAdvSave() {
  portalActivity = millis();
  if (!requireAdmin()) return;
  String uuid = web.arg("uuid"); uuid.trim(); uuid.toLowerCase();
  long rel = web.arg("rel").toInt(), grace = web.arg("grace").toInt();
  String pol = web.arg("pol");
  uint8_t eg = web.arg("eg") == "1", ah = web.arg("ah") == "0" ? 0 : 1;
  if (!validUuid(uuid.c_str())) return jsonErr(400, "Nome do ponto invalido: use a-z, 0-9, _ ou - (2 a 32)");
  if (rel < 1000 || rel > 60000) return jsonErr(400, "Tempo de liberacao: 1000 a 60000 ms");
  if (grace < 10 || grace > 65535) return jsonErr(400, "Tempo sem servidor: 10 a 65535 s");
  if (pol != "release" && pol != "hold") return jsonErr(400, "Politica invalida");
  if (pol == "hold" && !eg) return jsonErr(409, "Manter trancado na queda exige saida livre por hardware instalada");
  String ap = web.arg("ap"); ap.trim();
  if (ap.length() > 32) return jsonErr(400, "Nome da rede: maximo 32 caracteres");
  for (size_t i = 0; i < ap.length(); i++)
    if (ap[i] < 0x20 || ap[i] > 0x7e) return jsonErr(400, "Nome da rede: use letras sem acento, numeros, espaco, _ ou -");
  if (web.hasArg("ap")) strlcpy(cfg.ap, ap.c_str(), sizeof(cfg.ap));
  if (strcmp(cfg.uuid, uuid.c_str())) {
    strlcpy(cfg.uuid, uuid.c_str(), sizeof(cfg.uuid));
    strlcpy(cfg.name, cfg.uuid, sizeof(cfg.name));
    cfg.pin[0] = 0;
  }
  cfg.activeHigh = ah; cfg.releaseMs = rel; cfg.graceS = grace; cfg.egress = eg;
  cfg.policy = pol == "hold" ? POLICY_HOLD : POLICY_RELEASE;
  cfg.lcfgDirty = 1;
  cfgSave();
  logEvent("config_local", "portal");
  LOGF("[portal] avançado salvo: ah=%d rel=%u grace=%u pol=%d eg=%d", ah, cfg.releaseMs, cfg.graceS, cfg.policy, eg);
  jsonOk();
}

void pRelayTest() {
  portalActivity = millis();
  if (!requireAdmin()) return;
  if (!portalMode || portalRemote) return jsonErr(409, "Teste do rele so pelo portal do botao (porta em uso)");
  relayTestAh = web.arg("ah") == "0" ? 0 : 1;
  digitalWrite(RELAY_GPIO, relayTestAh ? HIGH : LOW);  // energiza
  relayTestUntil = (millis() + 1500) | 1;
  LOGF("[portal] teste do relé (ativo %s)", relayTestAh ? "ALTO" : "BAIXO");
  jsonOk();
}

void pFactory() {
  portalActivity = millis();
  if (!requireAdmin()) return;
  cfgDefaults(); cfgSave();
  LOGF("[portal] reset de fábrica");
  jsonOk();
  restartAt = millis() + 1200;
}

void pExit() {
  portalActivity = millis();
  jsonOk();
  restartAt = millis() + 800;
}

void startPortal(bool remote) {
  portalMode = true; rtcStage(ST_PORTAL);
  portalRemote = remote;
  portalActivity = millis();
  firstSetup = !cfg.ssid[0];
  tState = T_IDLE;
  applyRelay();  // porta livre enquanto alguém configura no local (igual ao firmware antigo)
  ws.disconnect();
  wsAuthed = false;
  WiFi.setAutoReconnect(false);
  WiFi.disconnect(false);  // para tentativas antigas: mantém o AP estável
  if (apFallback) {        // derruba a rede de emergência (com PIN) antes de abrir a de configuração
    dns.stop();
    WiFi.softAPdisconnect(true);
    apFallback = false;
    delay(300);            // dá tempo do celular perceber que a rede antiga sumiu
  }
  WiFi.mode(WIFI_STA);
  buildScanCache(WiFi.scanNetworks(false, false));  // busca agora, antes do AP existir
  WiFi.mode(WIFI_AP_STA);
  String apName = setupApName();
  const char* ap = apName.c_str();
  WiFi.softAP(ap);  // aberto: primeira instalação, botão físico ou "Abrir configuração" no app
  dns.setErrorReplyCode(DNSReplyCode::NoError);
  dns.start(53, "*", WiFi.softAPIP());
  LOGF("[portal] AP %s em http://%s", ap, WiFi.softAPIP().toString().c_str());
  logEvent("portal", remote ? "app" : "botao");
}

// ------------------------------------------------------------------ roteamento web
void routeRoot() { portalMode ? pPage() : handleLocalPage(); }

void routeNotFound() {
  // Qualquer endereço desconhecido no AP (portal ou emergência) leva à página: é isso que faz o
  // iPhone e o Android abrirem a janela de login sozinhos (captive portal)
  if (portalMode || (apFallback && viaSoftAP())) {
    web.sendHeader(F("Location"), String("http://") + WiFi.softAPIP().toString() + "/");
    web.send(302, F("text/plain"), "");
  } else {
    web.send(404, F("text/plain"), F("404"));
  }
}

bool viaSoftAP() { return web.client().localIP() == WiFi.softAPIP(); }
// Configuração pelo Wi-Fi de emergência (senha = PIN): Wi-Fi liberado; ajustes avançados exigem administrador
bool emergencyConfig() { return !portalMode && apFallback && viaSoftAP(); }

// rotas /p/*: PORTAL_OPEN = portal do botão ou emergência; PORTAL_ONLY = na emergência só com administrador
#define PORTAL_OPEN(fn) []() { if (portalMode || emergencyConfig()) fn(); else web.send(403, F("text/plain"), F("403")); }
#define PORTAL_ONLY(fn) []() { \
  if (portalMode) fn(); \
  else if (emergencyConfig()) { if (portalAuthed()) fn(); else jsonErr(401, "Entre com a senha de administrador"); } \
  else web.send(403, F("text/plain"), F("403")); }

void setupWeb() {
  web.on("/", HTTP_GET, routeRoot);
  web.on("/config", HTTP_GET, PORTAL_OPEN(pPage));
  web.on("/p/info", HTTP_GET, PORTAL_OPEN(pInfo));
  // Wi-Fi: no portal do botão (livre) e na emergência só com o PIN (quem tem o PIN já abre a porta).
  // Nome do ponto em pSave continua exigindo administrador (exceto na primeira instalação).
  web.on("/p/scan", HTTP_GET, PORTAL_OPEN(pScan));
  web.on("/p/wifi", HTTP_POST, PORTAL_OPEN(pWifiStart));
  web.on("/p/wifi", HTTP_GET, PORTAL_OPEN(pWifiStatus));
  web.on("/p/save", HTTP_POST, PORTAL_OPEN(pSave));
  web.on("/p/login", HTTP_POST, PORTAL_OPEN(pLogin));
  web.on("/p/adv", HTTP_GET, PORTAL_ONLY(pAdvGet));
  web.on("/p/adv", HTTP_POST, PORTAL_ONLY(pAdvSave));
  web.on("/p/relay", HTTP_POST, PORTAL_ONLY(pRelayTest));
  web.on("/p/factory", HTTP_POST, PORTAL_ONLY(pFactory));
  web.on("/p/exit", HTTP_POST, PORTAL_ONLY(pExit));
  web.on("/l/nonce", HTTP_GET, []() { if (portalMode) web.send(403); else handleNonce(); });
  web.on("/l/cmd", HTTP_POST, []() { if (portalMode) web.send(403); else handleLocalCmd(); });
  web.onNotFound(routeNotFound);
  web.collectHeaders("Cookie");  // core ESP8266 3.x: lista variádica
  web.begin();
}

// ------------------------------------------------------------------ Wi-Fi / AP de emergência
const char* wifiReason(wl_status_t st) {
  switch (st) {
    case WL_NO_SSID_AVAIL:   return "rede nao encontrada (nome errado, longe ou so 5 GHz)";
    case WL_CONNECT_FAILED:  return "falha ao conectar (senha errada?)";
    case WL_WRONG_PASSWORD:  return "senha do Wi-Fi errada";
    case WL_DISCONNECTED:    return "tentando conectar";
    case WL_IDLE_STATUS:     return "aguardando";
    case WL_CONNECTION_LOST: return "conexao perdida";
    default:                 return "outro";
  }
}

void remoteWifiTick() {
  if (rwState == RW_IDLE) return;
  lastLinkMs = millis();  // o teste não conta como queda de internet (porta não libera)
  if (rwState == RW_START) {
    if ((int32_t)(millis() - rwStart) < 0) return;
    LOGF("[wifi] painel: testando \"%s\"", rwSsid);
    if (mdnsUp) { MDNS.close(); mdnsUp = false; }
    WiFi.disconnect(false);
    WiFi.begin(rwSsid, rwPass);
    rwStart = millis(); rwState = RW_TRY;
    return;
  }
  wl_status_t st = WiFi.status();
  uint32_t el = millis() - rwStart;
  if (st == WL_CONNECTED) {
    strlcpy(cfg.ssid, rwSsid, sizeof(cfg.ssid)); strlcpy(cfg.pass, rwPass, sizeof(cfg.pass)); cfgSave();
    LOGF("[wifi] painel: rede nova ok");
    logEvent("wifi_ok", "painel", rwSsid);
  } else if (el > RW_TRY_MS || (el > 6000 && (st == WL_WRONG_PASSWORD || st == WL_NO_SSID_AVAIL || st == WL_CONNECT_FAILED))) {
    char e[56]; snprintf(e, sizeof(e), "%.24s: %s", rwSsid, wifiReason(st));
    LOGF("[wifi] painel: falhou (%s), voltando para \"%s\"", wifiReason(st), cfg.ssid);
    logEvent("wifi_falha", "painel", e);
    WiFi.disconnect(false);
    WiFi.begin(cfg.ssid, cfg.pass);
  } else {
    return;
  }
  memset(rwPass, 0, sizeof(rwPass));
  rwState = RW_IDLE;
}

void wifiTick() {
  uint32_t now = millis();
  wl_status_t st = WiFi.status();
  bool up = st == WL_CONNECTED;
  static wl_status_t lastSt = WL_IDLE_STATUS;
  static uint32_t lastLog = 0;
  static bool wasUp = false;
  if (up && !wasUp) LOGF("[wifi] conectado em \"%s\" IP %s RSSI %d dBm", cfg.ssid, WiFi.localIP().toString().c_str(), WiFi.RSSI());
  if (!up && (st != lastSt || now - lastLog > 10000)) {
    LOGF("[wifi] sem conexao com \"%s\": %s (status %d)", cfg.ssid, wifiReason(st), (int)st);
    lastLog = now;
  }
  lastSt = st; wasUp = up;
  if (up) {
    wifiDownSince = 0;
    if (!mdnsUp) {
      String h = mdnsName();
      mdnsUp = MDNS.begin(h.c_str());
      if (mdnsUp) { MDNS.addService("http", "tcp", 80); LOGF("[wifi] %s  http://%s.local", WiFi.localIP().toString().c_str(), h.c_str()); }
    }
    if (apFallback) {
      staTrying = false;
      WiFi.setAutoReconnect(true);
      if (WiFi.softAPgetStationNum() > 0) apIdleSince = 0;
      else if (!apIdleSince) apIdleSince = now;
      else if (now - apIdleSince > AP_IDLE_CLOSE_MS) {
        dns.stop(); scanCache = "";
        WiFi.softAPdisconnect(true); WiFi.mode(WIFI_STA); apFallback = false;
        LOGF("[ap] emergência encerrado (Wi-Fi voltou)");
      }
    }
  } else {
    if (mdnsUp) { MDNS.close(); mdnsUp = false; }
    if (!wifiDownSince) wifiDownSince = now ? now : 1;
    if (!apFallback && now - wifiDownSince > WIFI_AP_FALLBACK_MS && strlen(cfg.pin) >= 8) {
      // Nome próprio da rede (painel/admin) vale também aqui; senão VENUE-<nome do ponto>
      String ap = cfg.ap[0] ? String(cfg.ap) : String("VENUE-") + mdnsName();
      if (ap.length() > 32) ap.remove(32);
      WiFi.setAutoReconnect(false);
      WiFi.disconnect(false);
      buildScanCache(WiFi.scanNetworks(false, false));  // lista de redes pronta antes do AP existir
      WiFi.mode(WIFI_AP_STA);
      WiFi.softAP(ap.c_str(), cfg.pin);
      dns.setErrorReplyCode(DNSReplyCode::NoError);
      dns.start(53, "*", WiFi.softAPIP());
      apFallback = true; apIdleSince = 0; rtcStage(ST_EMERG);
      WiFi.setAutoReconnect(false);
      WiFi.disconnect(false);  // para a busca contínua: AP estável para o celular conectar
      staTrying = false; staRetryAt = now + STA_RETRY_EVERY_MS;
      LOGF("[ap] roteador fora: AP de emergência %s em http://%s", ap.c_str(), WiFi.softAPIP().toString().c_str());
      logEvent("ap_emerg", "esp");
    }
    if (apFallback) {
      if (staTrying) {
        if (now - staTryStart > STA_TRY_FOR_MS) {  // roteador ainda fora: volta a deixar o AP quieto
          WiFi.disconnect(false);
          staTrying = false; staRetryAt = now + STA_RETRY_EVERY_MS;
        }
      } else if (tState != T_TEST && WiFi.softAPgetStationNum() == 0 && (int32_t)(now - staRetryAt) >= 0) {
        LOGF("[ap] tentando o roteador \"%s\" de novo", cfg.ssid);
        WiFi.begin(cfg.ssid, cfg.pass);
        staTrying = true; staTryStart = now;
      }
    }
  }
}

// ------------------------------------------------------------------ política de queda
void offlineTick() {
  uint32_t now = millis();
  if (wsAuthed) {
    lastLinkMs = now;
    if (offlineFree || localLockOverride) {
      if (offlineFree) logEvent("queda_fim", "esp");
      offlineFree = false; localLockOverride = false;
      applyRelay();
    }
    return;
  }
  if (otaGraceUntil && (int32_t)(now - otaGraceUntil) >= 0) otaGraceUntil = 0;
  if (!offlineFree && !localLockOverride && !effectivePolicyHold() && cfg.armed && !otaGraceUntil &&
      now - lastLinkMs >= (uint32_t)cfg.graceS * 1000UL) {
    offlineFree = true;
    char d[24]; snprintf(d, sizeof(d), "%us sem servidor", cfg.graceS);
    logEvent("queda_libera", "esp", d);
    applyRelay();
  }
}

// ------------------------------------------------------------------ botão
void buttonTick() {
#if BUTTON_ENABLED
  static bool stable = false, last = false, longFired = false;
  static uint32_t changedAt = 0, pressedAt = 0;
  bool down = digitalRead(BUTTON_GPIO) == LOW;
  uint32_t now = millis();
  if (down != last) { last = down; changedAt = now; }
  if (now - changedAt < BTN_DEBOUNCE_MS || down == stable) {
    if (stable && !longFired && now - pressedAt >= BTN_LONG_MS) { longFired = true; if (!portalMode) startPortal(false); }
    return;
  }
  stable = down;
  if (down) { pressedAt = now; longFired = false; }
  else if (!longFired && now - pressedAt < 1500) {
    if (!portalMode) doAction("release", "botao");
    else if (portalRemote) { pulseActive = true; pulseStart = millis(); pulseMs = cfg.releaseMs; applyRelay(); }  // saída continua com o portal remoto
  }
#endif
}

// ------------------------------------------------------------------ OTA
bool doOta(String& err) {
  bool tls = cfg.port == 443 || cfg.port == 8443;
  std::unique_ptr<WiFiClient> client;
  if (tls) {
    BearSSL::WiFiClientSecure* sc = new BearSSL::WiFiClientSecure();
    sc->setInsecure();  // integridade garantida pelo MD5 recebido no canal assinado
    client.reset(sc);
  } else {
    client.reset(new WiFiClient());
  }
  HTTPClient http;
  http.setTimeout(20000);
  // Download autenticado: o servidor só entrega o .bin a um ESP com o secret correto
  String q = otaPath + "?u=" + cfg.user + "&d=" + cfg.uuid + "&t=" + hmacHex(dkey, 32, String("fw|") + otaVer);
  size_t total = 0, done = 0;
  uint8_t buf[512];
  // Wi-Fi fraco: se o download parar, reconecta e continua de onde parou (Range), até 6 tentativas
  for (uint8_t attempt = 0; attempt < 6 && (total == 0 || done < total); attempt++) {
    if (attempt) {
      http.end(); client->stop();
      LOGF("[ota] retomando em %u/%u bytes (tentativa %u)", (unsigned)done, (unsigned)total, attempt + 1);
      delay(3000);
      if (WiFi.status() != WL_CONNECTED) { delay(5000); continue; }
    }
    if (!http.begin(*client, String(cfg.host), cfg.port, q, tls)) { err = "begin"; continue; }
    if (done) http.addHeader("Range", "bytes=" + String(done) + "-");
    int code = http.GET();
    if (code != (done ? HTTP_CODE_PARTIAL_CONTENT : HTTP_CODE_OK)) {
      err = "http " + String(code);
      if (code > 0) break;  // resposta do servidor (404, 500...): não adianta repetir agora
      continue;             // conexão caiu antes da resposta: tenta de novo
    }
    int len = http.getSize();
    if (!total) {
      if (len <= 0 || (uint32_t)len > ESP.getFreeSketchSpace()) {
        err = "sem espaco " + String(len) + "/" + String(ESP.getFreeSketchSpace());
        http.end(); return false;
      }
      if (!Update.begin(len)) { err = "update.begin " + String(Update.getError()); http.end(); return false; }
      Update.setMD5(otaMd5.c_str());
      total = len;
    } else if (len != (int)(total - done)) {
      err = "range " + String(len) + "/" + String(total - done); break;
    }
    WiFiClient* st = http.getStreamPtr();
    uint32_t last = millis();
    while (done < total) {
      size_t av = st->available();
      if (av) {
        size_t n = st->readBytes(buf, av < sizeof(buf) ? av : sizeof(buf));
        if (n && Update.write(buf, n) != n) {
          err = "grava " + String(Update.getError()); http.end(); Update.end(); return false;
        }
        done += n; last = millis();
      } else if (!st->connected() || millis() - last > 15000) {
        break;  // conexão caiu ou parou de chegar dado: próxima tentativa continua daqui
      } else {
        delay(2);
      }
    }
    if (done < total) err = "incompleto " + String(done) + "/" + String(total);
  }
  http.end();
  if (!total || done < total) { if (total) Update.end(); return false; }
  if (!Update.end()) { err = "md5/fim " + String(Update.getError()); return false; }
  return true;
}

void runOta() {
  otaPending = false;
  if (portalMode) return;
  LOGF("[ota] iniciando %s -> %s (heap %u)", FW_VERSION, otaVer.c_str(), ESP.getFreeHeap());
  rtcStage(ST_OTA);
  ws.disconnect();  // libera a sessão TLS do WebSocket para caber a do download
  wsAuthed = false;
  delay(200);
  String err;
  if (ESP.getFreeHeap() < 24000) err = "heap " + String(ESP.getFreeHeap());
  else if (doOta(err)) {
    LOGF("[ota] OK, reiniciando na versão %s", otaVer.c_str());
    delay(200);
    ESP.restart();
  }
  LOGF("[ota] falhou: %s", err.c_str());
  String d = otaVer + " " + err;
  logEvent("ota_falha", "esp", d.c_str());  // sobe quando o WebSocket reconectar
  // A desconexão foi provocada pela atualização: não conta como queda de internet, e o
  // servidor ganha 60 s a mais para reconectar antes de a porta liberar por queda
  lastLinkMs = millis();
  otaGraceUntil = millis() + 60000; if (!otaGraceUntil) otaGraceUntil = 1;
}

// ------------------------------------------------------------------ setup / loop
void setup() {
  rtcBoot();
  EEPROM.begin(512);
  cfgLoad();
  // Relé no estado salvo ANTES de qualquer outra coisa: queda de energia não destranca
  // por mais tempo que o boot (~100 ms) e não destranca se estava trancado.
  relayOn = !cfg.armed;  // força applyRelay a escrever o pino
  pinMode(RELAY_GPIO, OUTPUT);
  applyRelay();
#if BUTTON_ENABLED
  pinMode(BUTTON_GPIO, INPUT_PULLUP);
#endif
#if SERIAL_DEBUG
  Serial.begin(115200);
  delay(200);
  Serial.println();
#endif
  LOGF("\n[boot] VENUE Lock fw %s | reset: %s | heap %u", FW_VERSION, ESP.getResetReason().c_str(), ESP.getFreeHeap());
  logEvent("boot", "esp", ESP.getResetReason().c_str());

  WiFi.persistent(false);
  wifiWatchBegin();
  WiFi.setSleepMode(WIFI_NONE_SLEEP);
  // Brasil: canais 1 a 13 (o padrão do SDK pode limitar a 1-11 e esconder redes nos canais 12/13)
  wifi_country_t country = {"BR", 1, 13, WIFI_COUNTRY_POLICY_MANUAL};
  if (!wifi_set_country(&country)) LOGF("[wifi] aviso: nao foi possivel ajustar canais 1-13");
  setupWeb();
  if (!provisioned()) {
    LOGF("[boot] sem configuração: portal aberto");
    startPortal(false);
    return;
  }
  deriveDeviceKey();
  WiFi.mode(WIFI_STA);
  WiFi.hostname(mdnsName());
  WiFi.setAutoReconnect(true);
  WiFi.begin(cfg.ssid, cfg.pass);
  LOGF("[wifi] conectando em \"%s\" (senha com %u caracteres)", cfg.ssid, (unsigned)strlen(cfg.pass));
  wsStart();
  lastLinkMs = millis();  // tolerância de queda conta a partir do boot
}

void loop() {
  uint32_t now = millis();
  if (now - heapCheckAt >= 1000) {  // menor memória livre desde o boot (telemetria)
    heapCheckAt = now;
    if (now - rtcSavedAt >= 5000) { if (WiFi.status() == WL_CONNECTED) rtcStage(ST_WIFI); rtcSave(); }
    uint32_t h = ESP.getFreeHeap();
    if (h < heapMin) heapMin = h;
  }
  vccTick(now);
  if (vccReport && !vccWinUntil) {  // resultado da medição feita durante a mudança do relé
    vccReport = false;
    LOGF("[fonte] relé %s: %u mV antes, mínimo %u mV", vccWinOn ? "ligou" : "desligou", vccBase, vccWinMin);
    if (wsAuthed) { JsonDocument v; v["t"] = "vcc"; v["b"] = vccBase; v["m"] = vccWinMin; v["on"] = vccWinOn; sendJson(v); }
  }
  if (wifiBackS) {  // Wi-Fi voltou depois de cair: registra quanto tempo ficou fora e o motivo
    char d[40]; snprintf(d, sizeof(d), "%lus r%u %ddBm", (unsigned long)wifiBackS, wifiLostReason, (int)wifiLostRssi);
    LOGF("[wifi] voltou após %lus (motivo %u)", (unsigned long)wifiBackS, wifiLostReason);
    wifiBackS = 0;
    logEvent("wifi_caiu", "esp", d);
  }
  if (staUp) { static uint32_t rssiAt = 0; if (now - rssiAt >= 2000) { rssiAt = now; wifiLostRssi = WiFi.RSSI(); } }
  consoleTick(now);
  web.handleClient();
  buttonTick();

  if (pulseActive && millis() - pulseStart >= pulseMs) {  // millis() atual: o comando pode ter chegado depois de 'now'
    pulseActive = false;
    applyRelay();
    if (relayOn) {  // só registra se voltou a trancar de fato (não no modo destrancado/queda)
      char d[20];
      if (pulseMs >= 120000) snprintf(d, sizeof(d), "após %u min", (unsigned)((pulseMs + 30000) / 60000));
      else snprintf(d, sizeof(d), "após %us", (unsigned)((pulseMs + 500) / 1000));
      logEvent("relock", "auto", d);
    }
  }
  if (restartAt && (int32_t)(now - restartAt) >= 0) {
    LOGF("[boot] reiniciando");
    if (factoryPending) { cfgDefaults(); cfgSave(); LOGF("[cfg] reset de fábrica pelo painel"); }
    delay(50);
    ESP.restart();
  }

  if (portalReq && !portalMode) { portalReq = false; startPortal(true); }
  if (rekeyApplyAt && (int32_t)(now - rekeyApplyAt) >= 0) {  // passa a usar a chave nova e reconecta
    rekeyApplyAt = 0;
    deriveDeviceKey();
    ws.disconnect(); wsAuthed = false;
    lastLinkMs = millis();  // reconexão provocada: não conta como queda
  }

  if (portalMode) {
    dns.processNextRequest();
    wifiTestTick();
    if (relayTestUntil && (int32_t)(now - relayTestUntil) >= 0) {
      relayTestUntil = 0;
      digitalWrite(RELAY_GPIO, relayTestAh ? LOW : HIGH);  // desenergiza
      relayOn = false;
    }
    // millis() atual: o botão e as páginas do portal atualizam portalActivity depois de "now"
    // (com "now" a conta dava negativo e o ESP reiniciava na hora, voltando para a rede antiga)
    if (provisioned() && millis() - portalActivity > PORTAL_IDLE_MS) { LOGF("[portal] ocioso: reiniciando"); ESP.restart(); }
    return;
  }

  remoteWifiTick();
  if (rwState == RW_IDLE) wifiTick();
  if (apFallback) { dns.processNextRequest(); wifiTestTick(); }
  if (mdnsUp) MDNS.update();
  if (!wsAuthed) {
    // Sem servidor: tentativas cada vez mais espaçadas (5 s -> 15 s -> 30 s)
    uint32_t off = millis() - lastLinkMs, want = off < 60000 ? 5000 : off < 300000 ? 15000 : 30000;
    if (want != wsRetryMs) { wsRetryMs = want; ws.setReconnectInterval(want); }
  } else if (wsRetryMs != 5000) { wsRetryMs = 5000; ws.setReconnectInterval(5000); }
  bool localPriority = !wsAuthed && localActiveUntil && (int32_t)(localActiveUntil - now) > 0;
  if (!localPriority && rwState == RW_IDLE) ws.loop();  // alguém usando a página local: não trava o ESP tentando o servidor
  offlineTick();

  // OTA só com porta em repouso (sem pulso de liberação em andamento)
  if (otaPending && wsAuthed && !pulseActive) runOta();

  if (wsAuthed && now - lastPingMs >= PING_MS) {
    lastPingMs = now;
    JsonDocument d; d["t"] = "ping"; d["rssi"] = WiFi.RSSI(); d["heap"] = ESP.getFreeHeap();
    d["heapmin"] = heapMin; d["maxblk"] = ESP.getMaxFreeBlockSize(); d["up"] = millis() / 1000;
    d["vcc"] = vccNow; d["vmin"] = vccMinBoot == 0xFFFF ? 0 : vccMinBoot; d["wd"] = wifiDrops;
    sendJson(d);
  }
}
