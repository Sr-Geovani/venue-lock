# VENUE LOCK

Controle de fechaduras eletroímã com ESP-01S Relay. Substitui o Blynk e o gateway Java antigo.

```
server/      servidor (Python + aiohttp + SQLite) com o app PWA para iPhone
firmware/    firmware do ESP-01S (Arduino IDE)
install.sh   instalador/atualizador para a VPS (Caddy em Docker)
```

## Instalar na VPS

Pré-requisitos: registro DNS `A` do subdomínio apontando para a VPS, Docker, e o Caddy
do outro projeto rodando (`deploy-caddy-1`). O instalador só acrescenta um bloco no
Caddyfile (com backup e validação) e sobe o container `venuelock`.

```bash
cd /opt && git clone https://github.com/Sr-Geovani/venue-lock.git && cd venue-lock && ./install.sh lock.venuemarket.com.br
```

Atualizar depois: `cd /opt/venue-lock && git pull && ./install.sh lock.venuemarket.com.br`

## Gravar o ESP-01S (primeira vez, por USB)

1. Arduino IDE → Preferências → URLs adicionais: `https://arduino.esp8266.com/stable/package_esp8266com_index.json`
2. Gerenciador de placas: **esp8266** ≥ 3.1. Bibliotecas: **WebSockets** (Markus Sattler) ≥ 2.4.1, **ArduinoJson** 7.x.
3. Placa **Generic ESP8266 Module**, Flash Size **1MB (FS:none OTA:~502KB)**, Erase Flash **All Flash Contents**.
4. Abra `firmware/VENUE_Lock_v2/VENUE_Lock_v2.ino` e, no bloco **CONFIGURAÇÃO FIXA** do topo,
   troque `COLE_O_SECRET_AQUI` pelo secret do app (Conta → Secret do ESP) e `TROQUE_ESTA_SENHA`
   pela senha de administrador do portal (mínimo 8 caracteres). Servidor, usuário e
   polaridade do relé já vêm preenchidos. Sem essas duas trocas o Arduino IDE não compila. **Nunca envie o `.ino` com o secret para o GitHub.**
5. Grave com o adaptador USB do ESP-01 (modo PROG).
6. Ligue no módulo: ele abre o Wi-Fi aberto `VENUE_Lock-xxxxxx` (também abre segurando o botão 5 s ou em App → Ajustes → Abrir configuração). Depois de configurado, a rede passa a se chamar `VENUE_Lock-<nome do ponto>`; um nome próprio pode ser definido em Configurações avançadas.
   - **Sem senha:** escolha a rede na lista, digite a senha do Wi-Fi e toque em Conectar. O ESP
     testa antes de salvar e avisa "senha incorreta" ou "rede não encontrada". Na primeira
     instalação, informe o nome do ponto (o mesmo do sistema).
   - **Configurações avançadas (senha de administrador):** nome do ponto, polaridade do relé com
     botão de teste, tempo de liberação, política de queda, saída livre, PIN, reinício e reset.
     Esses ajustes sobem para o servidor quando o ESP reconectar.
   - Durante o portal a porta fica livre (igual ao firmware antigo): o botão deve ficar do lado
     de dentro.

O secret fica gravado no firmware: não use "Gerar novo secret" no app sem necessidade,
porque todos os ESPs precisariam ser regravados por USB. O `.bin` publicado para atualização
só é entregue a ESPs que provam conhecer o secret.

## Atualizações seguintes (automáticas, sem Arduino IDE)

A VPS compila e publica o firmware sozinha:

```bash
cd /opt/venue-lock && git pull && ./install.sh lock.venuemarket.com.br
```

Se a versão do firmware (`FW_VERSION`) mudou, o instalador compila com o secret do banco e a
senha do portal guardada em `data/firmware.conf` (pedida só na primeira vez) e publica. Os ESPs
online com "atualização automática" instalam em até 1 minuto; os offline atualizam ao voltar.
Só o firmware: `./firmware.sh` (ou `./firmware.sh --force`).

Também dá para publicar manualmente um `.bin` exportado do Arduino IDE em App → Conta →
Firmware dos ESPs.

## Diagnóstico a distância (firmware 2.6.8+)

Em Ajustes → Manutenção de cada trava:

- **Fonte**: tensão de 3,3 V medida pelo próprio ESP, a menor desde que ligou e a queda ao trancar/liberar.
  Queda abaixo de 2,95 V ou maior que 0,3 V gera o alerta 🔋 (fonte fraca, mau contato ou falta de diodo).
- **Sinal**: média do Wi-Fi, quedas nas últimas 24 h e tempo de resposta do último comando.
  Sinal médio abaixo de -80 dBm por 30 min ou 4 quedas na mesma hora geram o alerta 📶.
- **Disponibilidade**: % do tempo online nos últimos 30 dias e número de quedas.
- **Caixa-preta**: últimos 8 reinícios (motivo, tempo ligado, até onde chegou, tensão, relé). Detecta looping 🔁 e pico ⚡.
- **Console ao vivo**: as mensagens que sairiam no cabo USB, por 5 min, pelo painel.

Atualizações vão comprimidas (gzip) e pausam sozinhas se 2 ou mais travas falharem na mesma versão
(Conta → Firmware → Retomar para todos).

## Chaves das travas e secret da conta (firmware 2.7.0+)

- Cada trava recebe uma **chave própria**, aleatória, entregue cifrada pelo canal já autenticado
  (Ajustes → Segurança mostra "Chave própria nº N"). Ela fica numa área da EEPROM que o reset de
  fábrica não apaga.
- Depois disso o **secret da conta** só serve para cadastrar travas novas. Trocá-lo (Conta → Zona de
  perigo) não desliga as travas com chave própria; as que ainda não migraram seguem com o secret
  antigo por 30 dias. O `install.sh` recompila o firmware com o secret novo.
- Quem tiver o secret antigo não consegue se passar pelo servidor nem por uma trava com chave própria.
- As chaves também ficam em `data/keyring.jsonl` (só acréscimo): restaurar um backup antigo do banco
  não deixa nenhuma trava de fora. **Guarde a pasta `data/` inteira no backup.**
- Trava regravada por USB perde a chave própria e aparece como "Chave recusada": em Ajustes →
  Segurança → "Trava regravada por USB" (pede a senha) ela é aceita por 24 h e ganha chave nova.

## Segurança da porta (hardware)

Eletroímã energizado = trancado. Ligue no contato **NA** do relé, com **botão de saída NF** e
**quebra-vidro NF em série** na alimentação do eletroímã: a saída funciona mesmo sem ESP,
internet ou firmware. Só marque "saída livre instalada" no app depois disso.

Ligação no módulo ESP-01S Relay:

```
5V ──► COM ──[relé]──► NO ──► botão de saída NF ──► vermelho (+) ELETROÍMÃ preto (−) ──► GND
```

- Diodo 1N4007 direto nos fios do ímã (faixa no vermelho +), se a fechadura não tiver um interno:
  evita que o pico ao soltar o ímã reinicie o ESP. Fonte de pelo menos 2 A.
- Polaridade padrão do firmware: **Ativo BAIXO** (os nossos módulos). Teste: com "Trancado" no
  app, o LED do relé fica aceso e o ímã segura. Se não, troque em Ajustes → Hardware e rede.

## Funcionamento sem internet

| Situação | Como comandar |
|---|---|
| Internet ok | App / sistema |
| Sem internet, Wi-Fi ok | `http://<nome>.local` com o PIN |
| Roteador desligado | Wi-Fi `VENUE-<nome>` (senha = PIN) → `http://192.168.4.1` (abre a porta e troca o Wi-Fi; ajustes avançados pedem a senha de administrador) |
| Sempre | Botão GPIO2: toque libera, 4 s abre a configuração |

Na queda de internet a porta é liberada após o tempo configurado, a menos que a saída livre
por hardware esteja confirmada e a política "manter trancado" escolhida.
