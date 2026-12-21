#!/usr/bin/env python3
"""
VENUE LOCK - servidor (substitui Blynk / gateway Java).

  GET  /                         PWA (Início, Dispositivos, Conta)
  WS   /ws/esp?u=<usuario>       ESP-01S (auth HMAC com o secret da conta)
  WS   /ws/ui?s=<sessao>         eventos ao vivo do PWA
  POST /api/login                {username, password} -> {token}
  *    /api/...                  Authorization: Bearer <token>

Dependência: aiohttp>=3.9   (pip install aiohttp)
"""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import getpass
import hashlib
import hmac
import ipaddress
import itertools
import json
import logging
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
import unicodedata
import collections
import csv
import gzip
import io
import shutil
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo
from typing import Any

try:
    from aiohttp import WSCloseCode, WSMsgType, web
except ImportError:
    sys.stderr.write("aiohttp não instalado: pip install 'aiohttp>=3.9'\n")
    sys.exit(2)

VERSION = "3.3.0"
LOG = logging.getLogger("venuelock")

USER_RE = re.compile(r"^[a-z0-9_.-]{3,32}$")
UUID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
FWVER_RE = re.compile(r"^[0-9A-Za-z._-]{1,20}$")
FW_TAG_RE = re.compile(rb"VLFW:([0-9A-Za-z._-]{1,20}):END")
OTA_RETRY_S = 3600
MAX_FW_BYTES = 1024 * 1024
ACTIONS = ("release", "lock", "unlock", "reboot", "portal")
PORTAL_IDLE_S = 300  # igual ao PORTAL_IDLE_MS do firmware
POLICIES = ("release", "hold")
SESSION_TTL = 30 * 86400
CMD_TIMEOUT = 6.0
CMD_IDS = itertools.count(1)
TZ = ZoneInfo(os.environ.get("VENUELOCK_TZ", "America/Sao_Paulo"))
TELEGRAM_API = os.environ.get("VENUELOCK_TELEGRAM_API", "https://api.telegram.org")
ROLES = ("admin", "owner", "operator")
SCHED_ACTIONS = ("block", "unblock", "lock", "unlock")
DEFAULT_ALERTS = {"offline_min": 5, "unlocked_min": 30, "refused": True, "ota_fail": True,
                  "memory": True, "reboot": True, "server": True, "power": True, "network": True}

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, pw_hash TEXT NOT NULL,
  is_admin INTEGER NOT NULL DEFAULT 0, secret TEXT NOT NULL UNIQUE, created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS devices (
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  uuid TEXT NOT NULL, name TEXT NOT NULL, policy TEXT NOT NULL DEFAULT 'release',
  grace_s INTEGER NOT NULL DEFAULT 60, release_ms INTEGER NOT NULL DEFAULT 5000,
  pin TEXT NOT NULL, egress_ok INTEGER NOT NULL DEFAULT 0, armed INTEGER NOT NULL DEFAULT 1,
  fw TEXT, ip TEXT, host TEXT, rssi INTEGER, boot TEXT, created_at REAL NOT NULL, last_seen REAL,
  UNIQUE(user_id, uuid));
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  ts REAL NOT NULL, kind TEXT NOT NULL, source TEXT NOT NULL, detail TEXT);
CREATE INDEX IF NOT EXISTS ix_events ON events(device_id, ts DESC);
CREATE TABLE IF NOT EXISTS outages (
  id INTEGER PRIMARY KEY AUTOINCREMENT, device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  started REAL NOT NULL, ended REAL, reason TEXT);
CREATE INDEX IF NOT EXISTS ix_outages ON outages(device_id, started DESC);
CREATE TABLE IF NOT EXISTS user_devices (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  PRIMARY KEY (user_id, device_id));
CREATE TABLE IF NOT EXISTS schedules (
  id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id INTEGER REFERENCES devices(id) ON DELETE CASCADE, action TEXT NOT NULL, hhmm TEXT NOT NULL,
  days INTEGER NOT NULL DEFAULT 127, enabled INTEGER NOT NULL DEFAULT 1, last_run TEXT, created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS firmware (
  version TEXT PRIMARY KEY, md5 TEXT NOT NULL, size INTEGER NOT NULL, created_at REAL NOT NULL,
  published INTEGER NOT NULL DEFAULT 0);
"""

# colunas adicionadas após a v2.0.0 (migração automática de bancos antigos)
DEVICE_MIGRATIONS = [
    ("api_token", "TEXT"),
    ("open_value", "TEXT NOT NULL DEFAULT '1'"),
    ("auto_update", "INTEGER NOT NULL DEFAULT 1"),
    ("ota_ver", "TEXT"),
    ("ota_gz", "INTEGER NOT NULL DEFAULT 0"),    # 1 = a última atualização enviada foi a comprimida
    ("ota_nogz", "INTEGER NOT NULL DEFAULT 0"),  # 1 = a comprimida falhou neste ESP: usa o .bin normal
    ("ota_at", "REAL"),
    ("blocked", "INTEGER NOT NULL DEFAULT 0"),
    ("heap", "INTEGER"),
    ("heap_min", "INTEGER"),
    ("maxblk", "INTEGER"),
    ("uptime", "INTEGER"),
    ("beta", "INTEGER NOT NULL DEFAULT 0"),
    ("active_high", "INTEGER"),  # informados pelo ESP ao conectar (firmware 2.6.0+)
    ("ap_name", "TEXT"),
    ("wifi_ssid", "TEXT"),
    ("notes", "TEXT"),           # endereço, contato, observações do ponto
    ("boot_hist", "TEXT"),       # caixa-preta do ESP (firmware 2.6.6+): últimos reinícios, JSON
    ("boot_quick", "INTEGER"),   # reinícios seguidos com menos de 60 s ligado
    ("boot_seq", "INTEGER"),     # reinícios desde a última falta de energia
    ("vcc", "INTEGER"),          # tensão da fonte em mV (firmware 2.6.8+)
    ("vcc_min", "INTEGER"),      # menor tensão desde que ligou
    ("vcc_relay", "TEXT"),       # última medição ao mudar o relé: {"b":antes,"m":mínimo,"on":ligou,"ts":quando}
    ("wifi_drops", "INTEGER"),   # quedas de Wi-Fi desde que ligou
    ("rssi_avg", "REAL"),        # média móvel do sinal
    ("weak_since", "REAL"),      # sinal fraco (média < -80 dBm) desde
    ("lat_ms", "INTEGER"),       # tempo até o ESP confirmar o último comando
    ("dkey", "TEXT"),            # chave própria da trava (hex, firmware 2.7.0+): não depende do secret da conta
    ("dkey_pending", "TEXT"),    # chave enviada, aguardando a trava confirmar
    ("dkey_gen", "INTEGER NOT NULL DEFAULT 0"),
    ("dkey_at", "REAL"),
    ("factory_ok_until", "REAL"),  # até quando aceita a chave de fábrica numa trava que já tem chave própria
    ("armed_at", "REAL"),
    ("unlock_alerted", "INTEGER NOT NULL DEFAULT 0"),
    ("mem_alerted", "INTEGER NOT NULL DEFAULT 0"),
]
USER_MIGRATIONS = [
    ("secret_prev", "TEXT"),         # secret anterior, aceito até secret_prev_until (transição sem parar travas)
    ("secret_prev_until", "REAL"),
    ("role", "TEXT"),
    ("parent_id", "INTEGER"),
    ("telegram_token", "TEXT"),
    ("telegram_chat", "TEXT"),
    ("alert_cfg", "TEXT"),
]
OUTAGE_MIGRATIONS = [("alerted", "INTEGER NOT NULL DEFAULT 0")]
FIRMWARE_MIGRATIONS = [
    ("stage", "TEXT NOT NULL DEFAULT 'todos'"),   # 'teste' = só dispositivos de teste recebem
    ("rollback", "INTEGER NOT NULL DEFAULT 0"),   # 1 = volta de versão autorizada (permite versão menor)
    ("gz_md5", "TEXT"),                           # atualização comprimida (gzip): o ESP descompacta ao instalar
    ("gz_size", "INTEGER"),
]


# ----------------------------------------------------------------------------- utils
def fail(cls: type[web.HTTPException], msg: str) -> web.HTTPException:
    return cls(text=json.dumps({"error": msg}), content_type="application/json")


def role_of(user: dict) -> str:
    return user.get("role") or ("admin" if user.get("is_admin") else "owner")


def hmac_hex(key: bytes, msg: str) -> str:
    return hmac.new(key, msg.encode(), hashlib.sha256).hexdigest()


def device_key(secret: str, uuid: str) -> bytes:
    return hmac.new(secret.encode(), f"dev:{uuid}".encode(), hashlib.sha256).digest()


# ----------------------------------------------------------------------------- chaves por trava
# Cada trava (firmware 2.7.0+) recebe uma chave própria, aleatória, entregue cifrada pelo canal já
# autenticado. A partir daí o secret da conta só serve para cadastrar travas novas: trocá-lo não
# derruba as que já migraram, e quem souber o secret não consegue se passar pelo servidor para elas.
KEY_MIN_FW = (2, 7, 0)
SECRET_GRACE_S = 30 * 86400  # depois de trocar o secret, o anterior vale 30 dias para quem não migrou


def keyring_path(st: "Store") -> str:
    return os.path.join(os.path.dirname(st.path), "keyring.jsonl")


def keyring_add(st: "Store", user_id: int, uuid: str, key_hex: str, gen: int) -> None:
    """Cópia só de acréscimo das chaves (fora do banco): restaurar um backup antigo do banco não
    deixa nenhuma trava sem chave conhecida."""
    path = keyring_path(st)
    line = json.dumps({"u": user_id, "d": uuid, "k": key_hex, "g": gen, "ts": int(time.time())}) + "\n"
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(fd, line.encode())
        os.fsync(fd)
    finally:
        os.close(fd)


def keyring_keys(st: "Store", user_id: int, uuid: str) -> list[str]:
    try:
        with open(keyring_path(st)) as f:
            out = []
            for line in f:
                with contextlib.suppress(ValueError):
                    r = json.loads(line)
                    if r.get("u") == user_id and r.get("d") == uuid:
                        out.append(r["k"])
            return out[::-1]  # mais nova primeiro
    except OSError:
        return []


def device_key_candidates(st: "Store", user: dict, d: dict | None, uuid: str) -> list[tuple[str, bytes]]:
    """Chaves que a trava pode estar usando, em ordem: própria, pendente, de fábrica (secret atual e
    anterior em transição) e, por último, o histórico do keyring (restauração de backup)."""
    c: list[tuple[str, bytes]] = []
    if d is not None:
        for kind, col in (("propria", "dkey"), ("pendente", "dkey_pending")):
            if d.get(col):
                c.append((kind, bytes.fromhex(d[col])))
    c.append(("fabrica", device_key(user["secret"], uuid)))
    if user.get("secret_prev") and (user.get("secret_prev_until") or 0) > time.time():
        c.append(("fabrica_antiga", device_key(user["secret_prev"], uuid)))
    if d is not None:
        known = {k for _, k in c}
        for kh in keyring_keys(st, user["id"], uuid):
            k = bytes.fromhex(kh)
            if k not in known:
                c.append(("historico", k))
                known.add(k)
    return c


def hash_pw(pw: str) -> str:
    salt = os.urandom(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${h.hex()}"


def check_pw(pw: str, stored: str) -> bool:
    try:
        _, salt, h = stored.split("$")
        calc = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1, dklen=32)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(calc.hex(), h)


def new_api_token() -> str:
    return secrets.token_urlsafe(24)  # 32 caracteres, mesmo formato do token Blynk


def host_slug(name: str, uuid: str) -> str:
    """Endereço local do ESP (<slug>.local). Mesma regra do firmware (mdnsName)."""
    t = unicodedata.normalize("NFKD", name or "").encode("ascii", "ignore").decode().lower()
    t = re.sub(r"[^a-z0-9]+", "-", t).strip("-")[:32].strip("-")
    return t or uuid.replace("_", "-")


def new_pin() -> str:
    return f"{secrets.randbelow(10**8):08d}"


def validate_pw(pw: Any) -> str:
    if not isinstance(pw, str) or not 6 <= len(pw) <= 128:
        raise ValueError("senha deve ter entre 6 e 128 caracteres")
    return pw


def setup_logging(verbosity: int, as_json: bool) -> None:
    class J(logging.Formatter):
        def format(self, r):
            d = {"ts": round(r.created, 3), "level": r.levelname, "msg": r.getMessage()}
            if r.exc_info:
                d["exc"] = self.formatException(r.exc_info)
            return json.dumps(d, ensure_ascii=False)

    h = logging.StreamHandler(sys.stderr)
    h.setFormatter(J() if as_json else logging.Formatter("%(asctime)s %(levelname)-7s %(message)s"))
    logging.basicConfig(level=logging.DEBUG if verbosity > 0 else logging.INFO, handlers=[h], force=True)
    logging.getLogger("aiohttp.access").setLevel(logging.INFO if verbosity > 1 else logging.WARNING)


# ----------------------------------------------------------------------------- storage
class Store:
    def __init__(self, path: str) -> None:
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.path = os.path.abspath(path)
        self._lock = threading.Lock()
        self._c: sqlite3.Connection | None = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._c.row_factory = sqlite3.Row
        self._c.execute("PRAGMA journal_mode=WAL")
        self._c.execute("PRAGMA foreign_keys=ON")
        self._c.executescript(SCHEMA)
        self._migrate()

    def _migrate(self) -> None:
        self._migrate_cols()
        if self.one("SELECT 1 FROM sqlite_master WHERE name='meta'") and not self.one(
                "SELECT 1 FROM meta WHERE key='mig_gz_reset_321'"):
            # 3.1.5 a 3.2.0 desligavam a comprimida quando o download caía (erro de rede, não de compressão)
            self.x("UPDATE devices SET ota_nogz=0")
            self.x("INSERT INTO meta(key,value) VALUES('mig_gz_reset_321','1')")

    def _migrate_cols(self) -> None:
        cols = {r["name"] for r in self.q("PRAGMA table_info(devices)")}
        for col, ddl in DEVICE_MIGRATIONS:
            if col not in cols:
                self.x(f"ALTER TABLE devices ADD COLUMN {col} {ddl}")
                LOG.info("banco migrado: devices.%s", col)
        for table, migs in (("firmware", FIRMWARE_MIGRATIONS), ("users", USER_MIGRATIONS), ("outages", OUTAGE_MIGRATIONS)):
            tcols = {r["name"] for r in self.q(f"PRAGMA table_info({table})")}
            for col, ddl in migs:
                if col not in tcols:
                    self.x(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")
                    LOG.info("banco migrado: %s.%s", table, col)
        self.x("UPDATE users SET role = CASE WHEN is_admin=1 THEN 'admin' ELSE 'owner' END WHERE role IS NULL")
        for r in self.q("SELECT id FROM devices WHERE api_token IS NULL"):
            self.x("UPDATE devices SET api_token=? WHERE id=?", (new_api_token(), r["id"]))
        self.x("CREATE UNIQUE INDEX IF NOT EXISTS ix_api_token ON devices(api_token)")

    def q(self, sql: str, p: tuple = ()) -> list[dict]:
        with self._lock:
            if self._c is None:
                raise RuntimeError("banco fechado")
            return [dict(r) for r in self._c.execute(sql, p).fetchall()]

    def one(self, sql: str, p: tuple = ()) -> dict | None:
        r = self.q(sql, p)
        return r[0] if r else None

    def x(self, sql: str, p: tuple = ()) -> tuple[int, int]:
        with self._lock:
            if self._c is None:
                raise RuntimeError("banco fechado")
            cur = self._c.execute(sql, p)
            return cur.lastrowid or 0, cur.rowcount

    def close(self) -> None:
        with self._lock:
            if self._c is not None:
                self._c.close()
                self._c = None

    # users / sessions
    def create_user(self, username: str, pw: str, is_admin: bool) -> dict:
        uid, _ = self.x("INSERT INTO users(username,pw_hash,is_admin,secret,created_at) VALUES(?,?,?,?,?)",
                        (username, hash_pw(pw), int(is_admin), secrets.token_urlsafe(30), time.time()))
        return self.one("SELECT * FROM users WHERE id=?", (uid,))

    def user_by_name(self, name: str) -> dict | None:
        return self.one("SELECT * FROM users WHERE username=?", (name,))

    def new_session(self, uid: int) -> str:
        tok = secrets.token_urlsafe(32)
        self.x("INSERT INTO sessions(token,user_id,expires_at) VALUES(?,?,?)", (tok, uid, time.time() + SESSION_TTL))
        self.x("DELETE FROM sessions WHERE expires_at < ?", (time.time(),))
        return tok

    def session_user(self, tok: str) -> dict | None:
        return self.one("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id "
                        "WHERE s.token=? AND s.expires_at>?", (tok, time.time()))

    # devices
    def device(self, did: int) -> dict | None:
        return self.one("SELECT * FROM devices WHERE id=?", (did,))

    def device_by_uuid(self, uid: int, uuid: str) -> dict | None:
        return self.one("SELECT * FROM devices WHERE user_id=? AND uuid=?", (uid, uuid))

    def create_device(self, uid: int, uuid: str, armed: int) -> dict:
        did, _ = self.x("INSERT INTO devices(user_id,uuid,name,pin,armed,created_at,api_token) VALUES(?,?,?,?,?,?,?)",
                        (uid, uuid, uuid, new_pin(), armed, time.time(), new_api_token()))
        return self.device(did)

    def device_by_api_token(self, tok: str) -> dict | None:
        return self.one("SELECT * FROM devices WHERE api_token=?", (tok,))

    def devices_for(self, user: dict) -> list[dict]:
        base = "SELECT d.*, u.username AS owner FROM devices d JOIN users u ON u.id=d.user_id"
        r = role_of(user)
        if r == "admin":
            return self.q(base + " ORDER BY d.name")
        if r == "operator":
            return self.q(base + " JOIN user_devices ud ON ud.device_id=d.id WHERE ud.user_id=? ORDER BY d.name",
                          (user["id"],))
        return self.q(base + " WHERE d.user_id=? ORDER BY d.name", (user["id"],))

    def sees(self, user: dict, d: dict) -> bool:
        r = role_of(user)
        if r == "admin" or d["user_id"] == user["id"]:
            return True
        return r == "operator" and bool(self.one("SELECT 1 FROM user_devices WHERE user_id=? AND device_id=?",
                                                 (user["id"], d["id"])))

    def get_meta(self, key: str, default: str = "") -> str:
        r = self.one("SELECT value FROM meta WHERE key=?", (key,))
        return r["value"] if r else default

    def set_meta(self, key: str, value: str) -> None:
        self.x("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))

    def set_armed(self, did: int, armed: int) -> None:
        """Atualiza o estado trancado/destrancado e marca quando mudou (alerta de 'destrancada há X min')."""
        d = self.device(did)
        if d is None:
            return
        if d["armed"] != armed or d["armed_at"] is None:
            self.update_device(did, armed=armed, armed_at=time.time(), unlock_alerted=0)

    def update_device(self, did: int, **f: Any) -> None:
        allowed = {"name", "policy", "grace_s", "release_ms", "pin", "egress_ok", "armed",
                   "fw", "ip", "host", "rssi", "boot", "last_seen",
                   "api_token", "open_value", "auto_update", "ota_ver", "ota_at", "blocked", "ota_gz", "ota_nogz",
                   "heap", "heap_min", "maxblk", "uptime", "beta",
                   "armed_at", "unlock_alerted", "mem_alerted",
                   "active_high", "ap_name", "wifi_ssid", "notes", "boot_hist", "boot_quick", "boot_seq",
                   "vcc", "vcc_min", "vcc_relay", "wifi_drops", "rssi_avg", "weak_since", "lat_ms",
                   "dkey", "dkey_pending", "dkey_gen", "dkey_at", "factory_ok_until"}
        if set(f) - allowed:
            raise ValueError(f"campos inválidos: {set(f) - allowed}")
        if f:
            self.x(f"UPDATE devices SET {', '.join(k + '=?' for k in f)} WHERE id=?", (*f.values(), did))

    def event(self, did: int, kind: str, source: str, detail: str | None = None, ts: float | None = None) -> None:
        self.x("INSERT INTO events(device_id,ts,kind,source,detail) VALUES(?,?,?,?,?)",
               (did, ts or time.time(), kind, source, detail))

    def open_outage(self, did: int, reason: str) -> None:
        if not self.one("SELECT id FROM outages WHERE device_id=? AND ended IS NULL", (did,)):
            self.x("INSERT INTO outages(device_id,started,reason) VALUES(?,?,?)", (did, time.time(), reason))

    def close_outage(self, did: int) -> float | None:
        """Fecha a queda aberta e devolve quanto tempo durou (s)."""
        o = self.one("SELECT started FROM outages WHERE device_id=? AND ended IS NULL", (did,))
        self.x("UPDATE outages SET ended=? WHERE device_id=? AND ended IS NULL", (time.time(), did))
        return time.time() - o["started"] if o else None


def availability(st: "Store | None", d: dict, days: int = 30) -> dict:
    """% do tempo online nos últimos N dias (desde o cadastro, se mais novo) e quantas quedas."""
    if st is None:
        return {}
    now = time.time()
    start = max(now - days * 86400, d.get("created_at") or now)
    span = now - start
    if span < 600:
        return {"avail": None, "drops30": 0}
    rows = st.q("SELECT started, ended FROM outages WHERE device_id=? AND (ended IS NULL OR ended>?)", (d["id"], start))
    down = sum(min(r["ended"] or now, now) - max(r["started"], start) for r in rows)
    wifi = st.one("SELECT COUNT(*) n FROM events WHERE device_id=? AND kind='wifi_caiu' AND ts>?", (d["id"], now - 86400))
    return {"avail": round(max(0.0, 100 * (1 - down / span)), 2), "drops30": len(rows),
            "avail_days": round(span / 86400, 1), "wifi_day": wifi["n"] if wifi else 0}


# ----------------------------------------------------------------------------- live hub
class DevConn:
    def __init__(self, ws: web.WebSocketResponse, did: int, dkey: bytes, cn: str) -> None:
        self.ws, self.did, self.dkey, self.cn = ws, did, dkey, cn
        self.q = 0
        self.pending: dict[int, asyncio.Future] = {}
        self.live: dict[str, Any] = {}
        self.since = time.time()
        self.key_kind = ""

    async def send_signed(self, payload: dict) -> None:
        self.q += 1
        p = json.dumps({"q": self.q, **payload}, separators=(",", ":"), ensure_ascii=False)
        await self.ws.send_json({"t": "x", "p": p, "s": hmac_hex(self.dkey, f"{self.cn}|{p}")})


class Hub:
    def __init__(self, st: "Store | None" = None) -> None:
        self.st = st
        self.console: dict[int, collections.deque] = {}  # console remoto: id -> (seq, ts, linha)
        self.con_seq = itertools.count(1)
        self.conns: dict[int, DevConn] = {}
        self.uis: dict[web.WebSocketResponse, dict] = {}
        self.portal: dict[int, float] = {}  # configuração aberta pelo app: id -> quando fecha sozinha

    def view(self, d: dict) -> dict:
        v = {k: d[k] for k in ("id", "uuid", "name", "policy", "grace_s", "release_ms", "pin", "egress_ok",
                               "armed", "fw", "ip", "host", "rssi", "boot", "last_seen", "created_at",
                               "api_token", "open_value", "auto_update", "blocked",
                               "heap", "heap_min", "maxblk", "uptime", "beta",
                               "active_high", "ap_name", "wifi_ssid", "notes", "boot_quick", "boot_seq",
                               "vcc", "vcc_min", "wifi_drops", "rssi_avg", "lat_ms")}
        try:
            v["vcc_relay"] = json.loads(d["vcc_relay"]) if d.get("vcc_relay") else None
        except ValueError:
            v["vcc_relay"] = None
        v.update(availability(self.st, d))
        v["key_own"] = bool(d.get("dkey"))
        v["key_gen"] = d.get("dkey_gen") or 0
        v["key_at"] = d.get("dkey_at")
        v["factory_ok_until"] = d.get("factory_ok_until")
        try:
            v["boot_hist"] = json.loads(d["boot_hist"]) if d.get("boot_hist") else []
        except ValueError:
            v["boot_hist"] = []
        v["owner"] = d.get("owner")
        v["host"] = host_slug(d["name"], d["uuid"])  # nome.local acompanha o nome do app
        c = self.conns.get(d["id"])
        v["online"] = c is not None
        v["online_since"] = c.since if c else None
        v["relay"] = c.live.get("relay") if c else None
        v["free"] = c.live.get("free") if c else None
        pu = self.portal.get(d["id"])
        v["portal_until"] = pu if pu and not c and pu > time.time() else None
        return v

    async def push(self, store: Store, did: int) -> None:
        d = store.one("SELECT d.*, u.username AS owner FROM devices d JOIN users u ON u.id=d.user_id WHERE d.id=?", (did,))
        if d is None:
            return
        msg = {"type": "device", "device": self.view(d)}
        for ws, user in list(self.uis.items()):
            if store.sees(user, d):
                with contextlib.suppress(ConnectionError, RuntimeError):
                    await ws.send_json(msg)

    async def push_removed(self, did: int) -> None:
        for ws in list(self.uis):
            with contextlib.suppress(ConnectionError, RuntimeError):
                await ws.send_json({"type": "removed", "id": did})


STORE = web.AppKey("store", Store)
HUB = web.AppKey("hub", Hub)
FAILS = web.AppKey("fails", dict)
FWDIR = web.AppKey("fwdir", str)


def cfg_payload(d: dict) -> dict:
    return {"k": "cfg", "name": d["name"], "policy": d["policy"], "grace": d["grace_s"],
            "rel": d["release_ms"], "pin": d["pin"], "egress": d["egress_ok"], "blk": d["blocked"]}


# ----------------------------------------------------------------------------- auth
def current_user(request: web.Request) -> dict:
    auth = request.headers.get("Authorization", "")
    tok = auth[7:].strip() if auth.startswith("Bearer ") else ""
    user = request.app[STORE].session_user(tok) if tok else None
    if user is None:
        raise fail(web.HTTPUnauthorized, "sessão inválida")
    return user


def owned_device(request: web.Request, manage: bool = True) -> tuple[dict, dict]:
    """manage=True: só admin/dono (ajustes). manage=False: operador da loja também (comandos e registros)."""
    user = current_user(request)
    st = request.app[STORE]
    d = st.device(int(request.match_info["id"]))
    if d is None or not st.sees(user, d):
        raise fail(web.HTTPNotFound, "dispositivo não encontrado")
    if manage and role_of(user) == "operator":
        raise fail(web.HTTPForbidden, "operador não pode alterar ajustes")
    return user, d


def require_manager(request: web.Request) -> dict:
    u = current_user(request)
    if role_of(u) == "operator":
        raise fail(web.HTTPForbidden, "apenas administrador ou dono da conta")
    return u


async def body_json(request: web.Request) -> dict:
    if not request.can_read_body:
        return {}
    try:
        b = await request.json()
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise fail(web.HTTPBadRequest, "JSON inválido") from None
    if not isinstance(b, dict):
        raise fail(web.HTTPBadRequest, "corpo deve ser objeto JSON")
    return b


def client_ip(request: web.Request) -> str:
    remote = request.remote or ""
    fwd = request.headers.get("X-Forwarded-For", "")
    try:
        ip = ipaddress.ip_address(remote)
        trusted = ip.is_private or ip.is_loopback
    except ValueError:
        trusted = False
    return fwd.split(",")[0].strip() if fwd and trusted else remote


@web.middleware
async def errors_mw(request: web.Request, handler):
    try:
        return await handler(request)
    except web.HTTPException:
        raise
    except ValueError as exc:
        raise fail(web.HTTPBadRequest, str(exc)) from None
    except Exception:
        LOG.exception("erro em %s %s", request.method, request.path)
        raise fail(web.HTTPInternalServerError, "erro interno") from None


# ----------------------------------------------------------------------------- account API
async def h_login(request: web.Request) -> web.Response:
    ip = client_ip(request)
    fails: dict = request.app[FAILS]
    now = time.time()
    fails[ip] = [t for t in fails.get(ip, []) if now - t < 600]
    if len(fails[ip]) >= 10:
        raise fail(web.HTTPTooManyRequests, "muitas tentativas; aguarde 10 minutos")
    b = await body_json(request)
    user = request.app[STORE].user_by_name(str(b.get("username", "")).strip().lower())
    if user is None or not check_pw(str(b.get("password", "")), user["pw_hash"]):
        fails[ip].append(now)
        LOG.warning("login falhou para %r de %s", b.get("username"), ip)
        raise fail(web.HTTPUnauthorized, "usuário ou senha inválidos")
    fails.pop(ip, None)
    return web.json_response({"token": request.app[STORE].new_session(user["id"])})


async def h_logout(request: web.Request) -> web.Response:
    current_user(request)
    request.app[STORE].x("DELETE FROM sessions WHERE token=?", (request.headers["Authorization"][7:].strip(),))
    return web.json_response({"ok": True})


async def h_me(request: web.Request) -> web.Response:
    u = current_user(request)
    r = role_of(u)
    # O secret não vai inteiro para o app: só as pontas, para reconhecer. Copiar exige a senha.
    sec = None if r == "operator" else u["secret"]
    k = request.app[STORE].one("SELECT COUNT(*) n, SUM(dkey IS NOT NULL) own FROM devices WHERE user_id=?", (u["id"],))
    prev_until = u.get("secret_prev_until") if u.get("secret_prev") and (u.get("secret_prev_until") or 0) > time.time() else None
    return web.json_response({"username": u["username"], "is_admin": r == "admin", "role": r,
                              "secret_hint": f"{sec[:4]}…{sec[-4:]}" if sec else None, "esp_count": k["n"],
                              "esp_own_key": k["own"] or 0, "secret_prev_until": prev_until})


def secret_guard(request: web.Request, u: dict, pw: str) -> None:
    """Senha da conta, com limite de 5 erros em 15 min por usuário (também bloqueia por IP)."""
    fails: dict = request.app[FAILS]
    key, now = f"secret:{u['id']}", time.time()
    fails[key] = [t for t in fails.get(key, []) if now - t < 900]
    if len(fails[key]) >= 5:
        raise fail(web.HTTPTooManyRequests, "muitas senhas erradas: aguarde 15 minutos")
    if not check_pw(pw, u["pw_hash"]):
        fails[key].append(now)
        LOG.warning("secret: senha errada de %s (%s)", u["username"], client_ip(request))
        raise fail(web.HTTPForbidden, "senha incorreta")
    fails.pop(key, None)


async def h_secret_reveal(request: web.Request) -> web.Response:
    u = require_manager(request)
    b = await body_json(request)
    secret_guard(request, u, str(b.get("password", "")))
    LOG.warning("secret de %s copiado no app de %s", u["username"], client_ip(request))
    return web.json_response({"secret": u["secret"]})


async def h_password(request: web.Request) -> web.Response:
    u = current_user(request)
    b = await body_json(request)
    if not check_pw(str(b.get("old", "")), u["pw_hash"]):
        raise fail(web.HTTPForbidden, "senha atual incorreta")
    request.app[STORE].x("UPDATE users SET pw_hash=? WHERE id=?", (hash_pw(validate_pw(b.get("new"))), u["id"]))
    return web.json_response({"ok": True})


SECRET_CONFIRM = "TROCAR O SECRET"


async def h_rotate_secret(request: web.Request) -> web.Response:
    """Troca o secret: TODOS os ESPs da conta param até serem regravados por USB.
    Exige a senha, um motivo escrito e a frase de confirmação; fica registrado e avisa no Telegram."""
    u = require_manager(request)
    b = await body_json(request)
    reason = " ".join(str(b.get("reason", "")).split())
    if str(b.get("confirm", "")).strip().upper() != SECRET_CONFIRM:
        raise ValueError(f'digite exatamente "{SECRET_CONFIRM}" para confirmar')
    if len(reason) < 15:
        raise ValueError("escreva o motivo da troca (mínimo 15 caracteres)")
    secret_guard(request, u, str(b.get("password", "")))
    st = request.app[STORE]
    cut = bool(b.get("cut_now"))
    devs = st.q("SELECT * FROM devices WHERE user_id=?", (u["id"],))
    waiting = [d for d in devs if not d["dkey"]]
    sec = secrets.token_urlsafe(30)
    if cut:
        st.x("UPDATE users SET secret=?, secret_prev=NULL, secret_prev_until=NULL WHERE id=?", (sec, u["id"]))
    else:  # o anterior continua valendo 30 dias para as travas que ainda não têm chave própria
        st.x("UPDATE users SET secret=?, secret_prev=?, secret_prev_until=? WHERE id=?",
             (sec, u["secret"], time.time() + SECRET_GRACE_S, u["id"]))
    effect = (f"{len(devs) - len(waiting)} trava(s) com chave própria não são afetadas. " +
              (f"{len(waiting)} sem chave própria PARAM AGORA (corte imediato)." if cut else
               f"{len(waiting)} sem chave própria seguem com o secret antigo por 30 dias e migram ao conectar."))
    for d in devs:
        st.event(d["id"], "secret_trocado", f"app:{u['username']}", f"motivo: {reason[:200]}")
    await notify(request.app, None, "secret",
                 f"🔐 <b>Secret da conta {html_esc(u['username'])} TROCADO</b> por {html_esc(u['username'])} "
                 f"({html_esc(client_ip(request))}).\nMotivo: {html_esc(reason[:300])}\n{html_esc(effect)}")
    hub = request.app[HUB]
    if cut:
        for d in waiting:
            c = hub.conns.get(d["id"])
            if c:
                await c.ws.close(code=4004, message=b"secret trocado")
    LOG.warning("SECRET TROCADO para %s por %s (%s): %s", u["username"], client_ip(request),
                "corte imediato" if cut else "transição 30 dias", reason)
    return web.json_response({"secret_hint": f"{sec[:4]}…{sec[-4:]}", "esp_count": len(devs), "effect": effect})


def user_view(st: Store, u: dict) -> dict:
    devs = [r["device_id"] for r in st.q("SELECT device_id FROM user_devices WHERE user_id=?", (u["id"],))]
    return {"id": u["id"], "username": u["username"], "role": role_of(u), "created_at": u["created_at"],
            "parent_id": u.get("parent_id"), "devices": devs}


def manageable_user(request: web.Request, me: dict) -> dict:
    st = request.app[STORE]
    t = st.one("SELECT * FROM users WHERE id=?", (int(request.match_info["uid"]),))
    if t is None or t["id"] == me["id"] or (role_of(me) != "admin" and t.get("parent_id") != me["id"]):
        raise fail(web.HTTPNotFound, "usuário não encontrado")
    return t


def check_device_ids(st: Store, me: dict, ids: Any) -> list[int]:
    if not isinstance(ids, list):
        raise ValueError("devices deve ser uma lista")
    allowed = {d["id"] for d in st.devices_for(me)}
    out = []
    for i in ids:
        if not isinstance(i, int) or i not in allowed:
            raise ValueError(f"dispositivo {i} não pertence à sua conta")
        out.append(i)
    return out


async def h_users(request: web.Request) -> web.Response:
    """Admin vê/cria todos; dono cria operadores (funcionários) só com as portas dele."""
    me = require_manager(request)
    st = request.app[STORE]
    if request.method == "GET":
        rows = st.q("SELECT * FROM users ORDER BY username") if role_of(me) == "admin" else \
            st.q("SELECT * FROM users WHERE parent_id=? ORDER BY username", (me["id"],))
        return web.json_response({"users": [user_view(st, u) for u in rows if u["id"] != me["id"]]})
    b = await body_json(request)
    name = str(b.get("username", "")).strip().lower()
    if not USER_RE.match(name):
        raise ValueError("usuário: 3-32 caracteres a-z 0-9 _ . -")
    if st.user_by_name(name):
        raise fail(web.HTTPConflict, "usuário já existe")
    role = b.get("role", "operator")
    if role not in ROLES or (role != "operator" and role_of(me) != "admin"):
        raise fail(web.HTTPForbidden, "você só pode criar operadores")
    devs = check_device_ids(st, me, b.get("devices", [])) if role == "operator" else []
    nu = st.create_user(name, validate_pw(b.get("password")), role == "admin")
    st.x("UPDATE users SET role=?, parent_id=? WHERE id=?", (role, me["id"] if role == "operator" else None, nu["id"]))
    for d in devs:
        st.x("INSERT OR IGNORE INTO user_devices(user_id,device_id) VALUES(?,?)", (nu["id"], d))
    LOG.info("usuário %s (%s) criado por %s", name, role, me["username"])
    return web.json_response(user_view(st, st.one("SELECT * FROM users WHERE id=?", (nu["id"],))), status=201)


async def h_user_patch(request: web.Request) -> web.Response:
    me = require_manager(request)
    st = request.app[STORE]
    t = manageable_user(request, me)
    b = await body_json(request)
    if "password" in b:
        st.x("UPDATE users SET pw_hash=? WHERE id=?", (hash_pw(validate_pw(b["password"])), t["id"]))
        st.x("DELETE FROM sessions WHERE user_id=?", (t["id"],))
    if "devices" in b:
        devs = check_device_ids(st, me, b["devices"])
        st.x("DELETE FROM user_devices WHERE user_id=?", (t["id"],))
        for d in devs:
            st.x("INSERT OR IGNORE INTO user_devices(user_id,device_id) VALUES(?,?)", (t["id"], d))
    return web.json_response(user_view(st, st.one("SELECT * FROM users WHERE id=?", (t["id"],))))


async def h_user_delete(request: web.Request) -> web.Response:
    me = require_manager(request)
    st = request.app[STORE]
    t = manageable_user(request, me)
    if st.one("SELECT 1 FROM devices WHERE user_id=? LIMIT 1", (t["id"],)):
        raise fail(web.HTTPConflict, "este usuário é dono de dispositivos: remova-os antes")
    st.x("DELETE FROM users WHERE id=?", (t["id"],))
    return web.json_response({"deleted": t["id"]})


# ----------------------------------------------------------------------------- device API
async def h_devices(request: web.Request) -> web.Response:
    u = current_user(request)
    hub = request.app[HUB]
    return web.json_response({"devices": [hub.view(d) for d in request.app[STORE].devices_for(u)]})


async def h_device_patch(request: web.Request) -> web.Response:
    _, d = owned_device(request)
    b = await body_json(request)
    f: dict[str, Any] = {}
    if "name" in b:
        name = str(b["name"]).strip()
        if not 1 <= len(name) <= 32:
            raise ValueError("nome: 1-32 caracteres")
        f["name"] = name
    if "egress_ok" in b:
        f["egress_ok"] = 1 if b["egress_ok"] else 0
    if "auto_update" in b:
        f["auto_update"] = 1 if b["auto_update"] else 0
    if "beta" in b:
        f["beta"] = 1 if b["beta"] else 0
    if "blocked" in b:
        f["blocked"] = 1 if b["blocked"] else 0
    if "open_value" in b:
        if str(b["open_value"]) not in ("0", "1"):
            raise ValueError("open_value deve ser 0 ou 1")
        f["open_value"] = str(b["open_value"])
    if "policy" in b:
        if b["policy"] not in POLICIES:
            raise ValueError(f"policy deve ser {POLICIES}")
        f["policy"] = b["policy"]
    if "grace_s" in b:
        g = int(b["grace_s"])
        if not 10 <= g <= 65535:
            raise ValueError("grace_s: 10 a 65535")
        f["grace_s"] = g
    if "release_ms" in b:
        r = int(b["release_ms"])
        if not 1000 <= r <= 60000:
            raise ValueError("release_ms: 1000 a 60000")
        f["release_ms"] = r
    if "notes" in b:
        notes = str(b["notes"] or "").strip()
        if len(notes) > 300:
            raise ValueError("observações: até 300 caracteres")
        f["notes"] = notes
    hw: dict[str, Any] = {}  # vai direto para o ESP (precisa estar online)
    if "active_high" in b and b["active_high"] is not None:
        hw["ah"] = 1 if int(b["active_high"]) else 0
    if "ap_name" in b and b["ap_name"] is not None:
        ap = str(b["ap_name"]).strip()
        if len(ap) > 32 or not all(0x20 <= ord(ch) <= 0x7E for ch in ap):
            raise ValueError("nome da rede de configuração: até 32 caracteres, sem acentos")
        hw["ap"] = ap
    hw = {k: v for k, v in hw.items() if v != d[{"ah": "active_high", "ap": "ap_name"}[k]]}
    if hw:
        err, _ = await esp_request(request.app, d, "set", hw)
        if err:
            raise esp_fail(err)
        f.update({"active_high": hw["ah"]} if "ah" in hw else {})
        f.update({"ap_name": hw["ap"]} if "ap" in hw else {})
    if "pin" in b:
        pin = str(b["pin"]).strip()
        if not re.fullmatch(r"[0-9A-Za-z]{8,16}", pin):
            raise ValueError("PIN: 8 a 16 letras/números (também é a senha do Wi-Fi local)")
        f["pin"] = pin
    if not f:
        raise ValueError("nada para atualizar")
    egress = f.get("egress_ok", d["egress_ok"])
    if f.get("policy", d["policy"]) == "hold" and not egress:
        raise fail(web.HTTPConflict, "política 'manter trancado offline' exige saída livre por hardware confirmada")
    st, hub = request.app[STORE], request.app[HUB]
    st.update_device(d["id"], **f)
    if "blocked" in f and f["blocked"] != d["blocked"]:
        st.event(d["id"], "bloqueado" if f["blocked"] else "desbloqueado", "painel")
        f_log = {k: v for k, v in f.items() if k not in ("pin", "blocked")}
    else:
        f_log = {k: v for k, v in f.items() if k != "pin"}
    if f_log:
        st.event(d["id"], "config", "painel", json.dumps(f_log, ensure_ascii=False))
    nd = st.device(d["id"])
    c = hub.conns.get(d["id"])
    if c:
        await c.send_signed(cfg_payload(nd))
        if f.get("auto_update"):
            await maybe_ota(request.app, nd)
    await hub.push(st, d["id"])
    return web.json_response({"ok": True, "delivered": c is not None})


async def h_device_delete(request: web.Request) -> web.Response:
    _, d = owned_device(request)
    hub = request.app[HUB]
    c = hub.conns.get(d["id"])
    if c:
        await c.ws.close(code=4005, message=b"removido")
    request.app[STORE].x("DELETE FROM devices WHERE id=?", (d["id"],))
    await hub.push_removed(d["id"])
    return web.json_response({"deleted": d["id"]})


async def esp_request(app: web.Application, d: dict, a: str, extra: dict | None = None,
                      timeout: float = CMD_TIMEOUT) -> tuple[str, dict]:
    """Pedido assinado ao ESP com resposta. ('', resposta) se ok; senão (motivo, {})."""
    c = app[HUB].conns.get(d["id"])
    if c is None:
        return "offline", {}
    cid = next(CMD_IDS)
    fut = asyncio.get_running_loop().create_future()
    c.pending[cid] = fut
    try:
        await c.send_signed({"k": "cmd", "id": cid, "a": a, **(extra or {})})
        res = await asyncio.wait_for(fut, timeout)
    except (asyncio.TimeoutError, ConnectionError, RuntimeError):
        return "timeout", {}
    finally:
        c.pending.pop(cid, None)
    return ("" if res.get("ok") else str(res.get("e") or "erro")), res


ESP_ERRORS = {
    "offline": "dispositivo offline: precisa estar online para isso",
    "timeout": "o dispositivo não respondeu a tempo",
    "memoria": "pouca memória livre no dispositivo agora: tente de novo em instantes",
    "acao_invalida": "este dispositivo precisa do firmware 2.6.0 ou mais novo (Atualizar fw)",
    "portal_ativo": "o dispositivo está em modo configuração",
    "wifi_em_teste": "já existe uma troca de Wi-Fi em andamento",
    "ssid_invalido": "nome da rede inválido (1 a 32 caracteres)",
    "senha_invalida": "senha do Wi-Fi: 8 a 63 caracteres (ou vazia para rede aberta)",
    "ap_invalido": "nome da rede de configuração: até 32 caracteres, sem acentos",
    "duracao_invalida": "tempo de liberação inválido (1 a 240 min)",
}


def esp_fail(err: str) -> web.HTTPException:
    return fail(web.HTTPConflict, ESP_ERRORS.get(err, f"recusado pelo dispositivo: {err}"))


async def send_cmd(app: web.Application, d: dict, a: str, source: str, detail: str = "",
                   extra: dict | None = None) -> str:
    """Envia comando assinado e espera o ACK. Retorna '' se ok, senão o motivo (offline/timeout/recusa)."""
    st, hub = app[STORE], app[HUB]
    c = hub.conns.get(d["id"])
    suffix = f" [{detail}]" if detail else ""
    if d.get("blocked") and a in ("release", "unlock"):
        st.event(d["id"], a, source, "recusado: bloqueado" + suffix)
        return "bloqueado"
    if c is None:
        st.event(d["id"], a, source, "recusado: offline" + suffix)
        return "offline"
    t0 = time.time()  # hora do registro = quando o comando saiu (não quando a confirmação chegou)
    err, _ = await esp_request(app, d, a, extra)
    if err == "timeout":
        st.event(d["id"], a, source, "sem confirmação" + suffix, ts=t0)
        return "timeout"
    lat = time.time() - t0
    st.update_device(d["id"], lat_ms=int(lat * 1000))
    slow = f" · confirmou em {lat:.1f} s".replace(".", ",") if lat >= 1.5 else ""
    st.event(d["id"], a, source, ("ok" if not err else f"recusado: {err}") + slow + suffix, ts=t0)
    LOG.info("cmd %s -> %s (%s): %s", a, d["uuid"], source, err or "ok")
    return err


async def h_cmd(request: web.Request) -> web.Response:
    u, d = owned_device(request, manage=False)
    b = await body_json(request)
    a = b.get("a")
    if a not in ACTIONS:
        raise ValueError(f"a deve ser um de {ACTIONS}")
    if a == "portal" and role_of(u) == "operator":
        raise fail(web.HTTPForbidden, "apenas administrador ou dono abre a configuração")
    extra, detail = None, ""
    if b.get("min") is not None:
        mins = int(b["min"])
        if a != "release" or not 1 <= mins <= 240:
            raise ValueError("min: só para liberar, de 1 a 240")
        if ver_tuple(d.get("fw")) < (2, 6, 0):
            # firmware antigo confirma o comando mas ignora o tempo (liberaria só pelo tempo padrão)
            raise fail(web.HTTPConflict, "liberar por tempo precisa do firmware 2.6.0 ou mais novo (Atualizar fw)")
        extra, detail = {"ms": mins * 60000}, f"por {mins} min"
    err = await send_cmd(request.app, d, a, f"app:{u['username']}", detail, extra)
    if err == "offline":
        raise fail(web.HTTPConflict, "dispositivo offline: use o acesso local (mesma rede Wi-Fi)")
    if err == "timeout":
        raise fail(web.HTTPGatewayTimeout, "dispositivo não confirmou o comando")
    if err == "bloqueado":
        raise fail(web.HTTPConflict, "porta bloqueada: desbloqueie para abrir")
    if not err and a == "portal":
        # ESP fecha a configuração sozinho após PORTAL_IDLE_S sem uso (+ ~5 s para subir o Wi-Fi)
        request.app[HUB].portal[d["id"]] = time.time() + PORTAL_IDLE_S + 5
        await request.app[HUB].push(request.app[STORE], d["id"])
    if err == "acao_invalida" and a == "portal":
        raise fail(web.HTTPConflict, "este dispositivo precisa do firmware 2.5.2 ou mais novo (Atualizar fw)")
    if err:
        raise esp_fail(err)
    return web.json_response({"ok": True})


async def h_device_wifi(request: web.Request) -> web.Response:
    """Troca o Wi-Fi pelo painel. O ESP testa a rede nova e volta para a antiga se não conectar.
    A senha só passa pelo canal assinado do ESP: não fica gravada no servidor."""
    u, d = owned_device(request)
    b = await body_json(request)
    ssid, pw = str(b.get("ssid", "")).strip(), str(b.get("pass", ""))
    if not 1 <= len(ssid.encode()) <= 32:
        raise ValueError("nome da rede: 1 a 32 caracteres")
    if pw and not 8 <= len(pw) <= 63:
        raise ValueError("senha do Wi-Fi: 8 a 63 caracteres (ou vazia para rede aberta)")
    no_test = bool(b.get("no_test"))
    err, _ = await esp_request(request.app, d, "wifi", {"s": ssid, "p": pw, **({"nt": 1} if no_test else {})})
    if err:
        raise esp_fail(err)
    request.app[STORE].event(d["id"], "config", f"app:{u['username']}",
                             f"Wi-Fi: {ssid} salva sem testar (outro local)" if no_test else f"Wi-Fi: testando {ssid}")
    return web.json_response({"ok": True})


async def h_device_scan(request: web.Request) -> web.Response:
    _, d = owned_device(request)
    err, res = await esp_request(request.app, d, "scan", timeout=15)
    if err:
        raise esp_fail(err)
    nets = res.get("nets") if isinstance(res.get("nets"), dict) else {}
    return web.json_response({"nets": nets.get("nets", []) if isinstance(nets, dict) else []})


async def h_device_console(request: web.Request) -> web.Response:
    """POST {on: bool}: abre (5 min) ou fecha o console remoto. GET ?after=N: linhas novas."""
    hub = request.app[HUB]
    if request.method == "GET":
        _, d = owned_device(request, manage=False)
        try:
            after = int(request.query.get("after", "0"))
        except ValueError:
            after = 0
        lines = [{"n": n, "ts": ts, "l": l} for n, ts, l in hub.console.get(d["id"], ()) if n > after]
        return web.json_response({"lines": lines[-300:], "online": d["id"] in hub.conns})
    u, d = owned_device(request)
    if ver_tuple(d.get("fw")) < (2, 6, 8):
        raise fail(web.HTTPConflict, "console remoto precisa do firmware 2.6.8 ou mais novo")
    on = bool((await body_json(request)).get("on", True))
    q = hub.console.setdefault(d["id"], collections.deque(maxlen=400))
    if on:  # antes do pedido: as linhas do ESP chegam logo depois e ficam na ordem certa
        q.append((next(hub.con_seq), time.time(), f"— console aberto por {u['username']} (fecha sozinho em 5 min) —"))
    err, _ = await esp_request(request.app, d, "console", {"ms": 300000 if on else 0})
    if err:
        q.append((next(hub.con_seq), time.time(), f"✖ {ESP_ERRORS.get(err, err)}"))
        raise esp_fail(err)
    return web.json_response({"ok": True, "until": time.time() + 300 if on else 0})


async def h_device_rekey(request: web.Request) -> web.Response:
    """Troca a chave própria desta trava pelo ar (senha da conta)."""
    u, d = owned_device(request)
    secret_guard(request, u, str((await body_json(request)).get("password", "")))
    if ver_tuple(d.get("fw")) < KEY_MIN_FW:
        raise fail(web.HTTPConflict, "chave própria precisa do firmware 2.7.0 ou mais novo (Atualizar fw)")
    err = await rekey(request.app, d["id"], f"pedido por {u['username']}")
    if err:
        raise esp_fail(err) if err in ESP_ERRORS else fail(web.HTTPConflict, err)
    return web.json_response({"ok": True})


async def h_device_factory_key(request: web.Request) -> web.Response:
    """Aceita por 24 h a chave de fábrica numa trava que já tinha chave própria (regravada por USB)."""
    u, d = owned_device(request)
    secret_guard(request, u, str((await body_json(request)).get("password", "")))
    until = time.time() + 86400
    request.app[STORE].update_device(d["id"], factory_ok_until=until)
    request.app[STORE].event(d["id"], "config", f"app:{u['username']}",
                             "chave de fábrica aceita por 24 h (trava regravada): ao conectar ganha chave nova")
    return web.json_response({"ok": True, "until": until})


async def h_rekey_all(request: web.Request) -> web.Response:
    """Troca a chave de todas as travas online da conta (2.7.0+). As offline mantêm a chave atual,
    que continua válida: repita depois para elas."""
    u = require_manager(request)
    secret_guard(request, u, str((await body_json(request)).get("password", "")))
    st, hub = request.app[STORE], request.app[HUB]
    done, skipped = 0, []
    for d in st.q("SELECT * FROM devices WHERE user_id=?", (u["id"],)):
        if d["id"] not in hub.conns or ver_tuple(d["fw"]) < KEY_MIN_FW:
            skipped.append(d["name"])
            continue
        if not await rekey(request.app, d["id"], f"todas, por {u['username']}"):
            done += 1
        else:
            skipped.append(d["name"])
    return web.json_response({"done": done, "skipped": skipped})


async def h_device_factory(request: web.Request) -> web.Response:
    u, d = owned_device(request)
    err, _ = await esp_request(request.app, d, "factory")
    if err:
        raise esp_fail(err)
    request.app[STORE].event(d["id"], "factory", f"app:{u['username']}", "Wi-Fi e ajustes apagados")
    LOG.warning("reset de fábrica de %s por %s", d["uuid"], u["username"])
    return web.json_response({"ok": True})


async def set_blocked_many(app: web.Application, devs: list[dict], on: bool, source: str) -> None:
    st, hub = app[STORE], app[HUB]
    val = 1 if on else 0
    for d in devs:
        if d["blocked"] != val:
            st.update_device(d["id"], blocked=val)
            st.event(d["id"], "bloqueado" if val else "desbloqueado", source)
        c = hub.conns.get(d["id"])
        if c:
            await c.send_signed(cfg_payload(st.device(d["id"])))
        await hub.push(st, d["id"])


async def h_bulk(request: web.Request) -> web.Response:
    """Comando geral: trancar/destrancar/liberar todas as portas do usuário de uma vez."""
    u = current_user(request)
    b = await body_json(request)
    a = b.get("a")
    if a not in ("lock", "unlock", "release", "block", "unblock"):
        raise ValueError("a deve ser lock, unlock, release, block ou unblock")
    st, hub = request.app[STORE], request.app[HUB]
    devs = st.devices_for(u)
    if a in ("block", "unblock"):
        await set_blocked_many(request.app, devs, a == "block", f"app:{u['username']} (geral)")
        online = [d["name"] for d in devs if d["id"] in hub.conns]
        LOG.warning("comando geral %s por %s (%d portas)", a, u["username"], len(devs))
        return web.json_response({"ok": len(devs), "total": len(devs),
                                  "offline": [d["name"] for d in devs if d["name"] not in online], "failed": []})
    results = await asyncio.gather(*(send_cmd(request.app, d, a, f"app:{u['username']} (geral)") for d in devs))
    out = [{"id": d["id"], "name": d["name"], "error": e} for d, e in zip(devs, results)]
    ok = sum(1 for r in out if not r["error"])
    LOG.warning("comando geral %s por %s: %d/%d ok", a, u["username"], ok, len(out))
    return web.json_response({"ok": ok, "total": len(out),
                              "offline": [r["name"] for r in out if r["error"] == "offline"],
                              "failed": [r["name"] for r in out if r["error"] and r["error"] != "offline"]})


async def h_regen_api_token(request: web.Request) -> web.Response:
    _, d = owned_device(request)
    st = request.app[STORE]
    st.update_device(d["id"], api_token=new_api_token())
    st.event(d["id"], "token_api", "painel", "token de integração regenerado")
    await request.app[HUB].push(st, d["id"])
    return web.json_response({"ok": True})


# ----------------------------------------------------------------------------- API compatível com Blynk
# O sistema (sistema.venuemarket.com.br) usa os campos "Host Verificação" e "Host Ativação".
# Basta trocar ny3.blynk.cloud pelo domínio do VENUE e o token pelo token de integração.
def blynk_err(msg: str) -> web.Response:
    return web.json_response({"error": {"message": msg}}, status=400)


def blynk_device(request: web.Request) -> dict | None:
    tok = request.query.get("token", "")
    return request.app[STORE].device_by_api_token(tok) if tok else None


SYS_DEDUP = web.AppKey("sys_dedup", dict)
SYS_DEDUP_S = 3.0


async def release_once(app: web.Application, d: dict, raw: str) -> str:
    """O sistema às vezes manda a mesma liberação 2x no mesmo segundo: junta numa só.
    Pedido repetido em até SYS_DEDUP_S recebe o resultado do primeiro, sem novo comando nem novo registro."""
    pend = app[SYS_DEDUP]
    now = time.monotonic()
    for k in [k for k, (t, _) in pend.items() if now - t > SYS_DEDUP_S]:
        pend.pop(k, None)
    hit = pend.get(d["id"])
    if hit is not None:
        LOG.info("blynk-api update duplicado em %.1fs ignorado: %s", now - hit[0], d["uuid"])
        return await asyncio.shield(hit[1])
    fut = asyncio.ensure_future(send_cmd(app, d, "release", "sistema", raw))
    pend[d["id"]] = (now, fut)
    return await asyncio.shield(fut)


async def h_blynk_update(request: web.Request) -> web.Response:
    d = blynk_device(request)
    if d is None:
        LOG.warning("blynk-api update: token inválido de %s", client_ip(request))
        return blynk_err("Invalid token.")
    params = [(k, v) for k, v in request.query.items() if k != "token"]
    raw = "&".join(f"{k}={v}" for k, v in params)[:80] or "sem parametro"
    opens = not params or any(v.strip().lower() in (d["open_value"], "true" if d["open_value"] == "1" else "false")
                              for _, v in params)
    if not opens:
        # O sistema veio do Blynk: depois de abrir manda o "desligar" (valor oposto). Aqui quem tranca
        # é o próprio ESP ao fim do tempo de liberação, então esse comando não muda nada: não polui o log.
        close = "0" if d["open_value"] == "1" else "1"
        if all(v.strip().lower() in (close, "true" if close == "1" else "false") for _, v in params):
            LOG.debug("blynk-api update %s: desligar ignorado (%s)", d["uuid"], raw)
            return web.Response(text="")
        request.app[STORE].event(d["id"], "ignorado", "sistema", f"{raw} (libera com valor {d['open_value']})")
        return web.Response(text="")
    err = await release_once(request.app, d, raw)
    if err == "offline":
        return blynk_err("Device is offline.")
    if err == "bloqueado":
        return blynk_err("Device is blocked.")
    if err:
        return blynk_err(f"Device error: {err}")
    return web.Response(text="")


async def h_blynk_get(request: web.Request) -> web.Response:
    d = blynk_device(request)
    if d is None:
        return blynk_err("Invalid token.")
    c = request.app[HUB].conns.get(d["id"])
    if c is None:
        return blynk_err("Device is offline.")
    closed = "0" if d["open_value"] == "1" else "1"
    return web.Response(text=closed if c.live.get("relay") else d["open_value"])


async def h_blynk_connected(request: web.Request) -> web.Response:
    d = blynk_device(request)
    if d is None:
        return blynk_err("Invalid token.")
    return web.Response(text="true" if d["id"] in request.app[HUB].conns else "false")


# ----------------------------------------------------------------------------- firmware OTA
def ver_tuple(v: str | None) -> tuple:
    """'2.4.10' -> (2, 4, 10); partes não numéricas valem 0."""
    out = []
    for part in str(v or "").split("."):
        num = "".join(ch for ch in part if ch.isdigit())
        out.append(int(num) if num else 0)
    return tuple(out)


def published_fw(st: Store) -> dict | None:
    return st.one("SELECT * FROM firmware WHERE published=1")


async def maybe_ota(app: web.Application, d: dict, force: bool = False) -> str:
    """Envia ordem de atualização se o ESP estiver com versão diferente da publicada."""
    st, hub = app[STORE], app[HUB]
    c = hub.conns.get(d["id"])
    fw = published_fw(st)
    if c is None:
        return "offline"
    if fw is None:
        return "nenhum firmware publicado"
    if d["fw"] == fw["version"]:
        return "já atualizado"
    if ver_tuple(d["fw"]) > ver_tuple(fw["version"]) and not fw["rollback"]:
        return f"dispositivo já tem versão mais nova ({d['fw']})"
    if fw["stage"] == "pausado" and not force:
        return "atualização pausada depois de falhas (Conta -> Firmware -> Retomar)"
    if fw["stage"] == "teste" and not d["beta"] and not force:
        return "versão em teste: aguardando 'Liberar para todos'"
    if not force:
        if not d["auto_update"]:
            return "atualização automática desligada"
        if d["ota_ver"] == fw["version"] and d["ota_at"] and time.time() - d["ota_at"] < OTA_RETRY_S:
            return "aguardando nova tentativa"
    gz = None if d["ota_nogz"] else ensure_gz(st, app[FWDIR], fw["version"])
    if gz:  # comprimida: ocupa ~70% e cabe com folga ao lado da versão atual
        await c.send_signed({"k": "ota", "path": f"/fw/{fw['version']}.gz", "md5": gz[0], "ver": fw["version"],
                             "size": gz[1]})
    else:
        await c.send_signed({"k": "ota", "path": f"/fw/{fw['version']}.bin", "md5": fw["md5"], "ver": fw["version"],
                             "size": fw["size"]})
    st.update_device(d["id"], ota_ver=fw["version"], ota_at=time.time(), ota_gz=1 if gz else 0)
    st.event(d["id"], "ota_enviado", "servidor", f"{d['fw'] or '?'} -> {fw['version']}" +
             (f" (comprimida {gz[1] // 1024} KB)" if gz else ""))
    LOG.info("ota %s: %s -> %s", d["uuid"], d["fw"], fw["version"])
    return ""


async def h_fw_list(request: web.Request) -> web.Response:
    u = current_user(request)
    if not u["is_admin"]:
        raise fail(web.HTTPForbidden, "apenas administradores")
    return web.json_response({"firmware": request.app[STORE].q(
        "SELECT version, md5, size, created_at, published, stage, rollback, gz_size FROM firmware ORDER BY created_at DESC LIMIT 20")})


async def push_ota_all(app: web.Application) -> int:
    sent = 0
    for did in list(app[HUB].conns):
        d = app[STORE].device(did)
        if d and await maybe_ota(app, d) == "":
            sent += 1
    return sent


async def h_fw_publish(request: web.Request) -> web.Response:
    """Promove a versão em teste para todos, ou volta para uma versão anterior (rollback)."""
    u = current_user(request)
    if not u["is_admin"]:
        raise fail(web.HTTPForbidden, "apenas administradores")
    ver = request.match_info["ver"]
    st = request.app[STORE]
    fw = st.one("SELECT * FROM firmware WHERE version=?", (ver,))
    if fw is None or not os.path.isfile(os.path.join(request.app[FWDIR], f"{ver}.bin")):
        raise fail(web.HTTPNotFound, "versão não encontrada")
    b = await body_json(request)
    stage = b.get("stage", "todos")
    if stage not in ("teste", "todos"):
        raise ValueError("stage deve ser teste ou todos")  # "pausado" só o servidor coloca
    cur = published_fw(st)
    rollback = 1 if cur and ver_tuple(ver) < ver_tuple(cur["version"]) else 0
    st.x("UPDATE firmware SET stage=?, rollback=? WHERE version=?", (stage, rollback, ver))
    st.x("UPDATE firmware SET published=(version=?)", (ver,))
    LOG.warning("firmware %s publicado (%s%s) por %s", ver, stage, ", VOLTA DE VERSÃO" if rollback else "", u["username"])
    sent = await push_ota_all(request.app)
    return web.json_response({"version": ver, "stage": stage, "rollback": bool(rollback), "sent": sent})


def store_firmware(st: Store, fwdir: str, data: bytes, stage: str | None = None) -> tuple[str, str]:
    """Valida, grava e publica um .bin do VENUE Lock. Retorna (versão, md5)."""
    if not 1024 < len(data) <= MAX_FW_BYTES or data[0] != 0xE9:
        raise ValueError("arquivo não é um firmware ESP8266 (.bin) válido")
    m = FW_TAG_RE.search(data)
    if m is None:
        raise ValueError("firmware sem a marca VLFW: não é o VENUE Lock (exporte o .bin do VENUE_Lock_v2)")
    ver = m.group(1).decode()
    md5 = hashlib.md5(data).hexdigest()
    os.makedirs(fwdir, exist_ok=True)
    path = os.path.join(fwdir, f"{ver}.bin")
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)
    st.x("INSERT INTO firmware(version,md5,size,created_at,published) VALUES(?,?,?,?,0) "
         "ON CONFLICT(version) DO UPDATE SET md5=excluded.md5, size=excluded.size, created_at=excluded.created_at, "
         "gz_md5=NULL, gz_size=NULL",
         (ver, md5, len(data), time.time()))
    ensure_gz(st, fwdir, ver)
    prev = st.one("SELECT stage FROM firmware WHERE version=? AND published=1", (ver,))
    if stage is None and prev:  # mesma versão recompilada (ex.: secret novo): mantém a etapa atual
        stage = prev["stage"] if prev["stage"] in ("teste", "todos") else "todos"
    if stage not in ("teste", "todos"):
        # Com algum dispositivo de teste marcado, a versão nova vai primeiro só para ele
        stage = "teste" if st.one("SELECT id FROM devices WHERE beta=1 LIMIT 1") else "todos"
    st.x("UPDATE firmware SET stage=?, rollback=0 WHERE version=?", (stage, ver))
    st.x("UPDATE firmware SET published=(version=?)", (ver,))
    return ver, md5


async def ota_loop(app: web.Application) -> None:
    """A cada minuto, oferece a versão publicada aos ESPs online que estão desatualizados.
    Cobre firmware publicado pelo terminal (publish-fw) e novas tentativas após falha."""
    while True:
        await asyncio.sleep(60)
        try:
            st = app[STORE]
            for did in list(app[HUB].conns):
                d = st.device(did)
                if d:
                    await maybe_ota(app, d)
        except RuntimeError:
            return
        except Exception:
            LOG.exception("ota_loop")


async def h_fw_upload(request: web.Request) -> web.Response:
    u = current_user(request)
    if not u["is_admin"]:
        raise fail(web.HTTPForbidden, "apenas administradores")
    data = await request.read()
    st = request.app[STORE]
    ver, md5 = store_firmware(st, request.app[FWDIR], data)
    LOG.warning("firmware %s publicado por %s (%d bytes, md5 %s)", ver, u["username"], len(data), md5)
    sent = 0
    for did in list(request.app[HUB].conns):
        d = st.device(did)
        if d and await maybe_ota(request.app, d) == "":
            sent += 1
    return web.json_response({"version": ver, "md5": md5, "size": len(data), "sent": sent})


def ensure_gz(st: Store, fwdir: str, ver: str) -> tuple[str, int] | None:
    """Gera (uma vez) a versão gzip do firmware. O bootloader do núcleo ESP8266 3.x descompacta ao
    instalar, então a atualização só precisa caber comprimida ao lado da versão em uso."""
    row = st.one("SELECT md5, gz_md5, gz_size FROM firmware WHERE version=?", (ver,))
    src, dst = os.path.join(fwdir, f"{ver}.bin"), os.path.join(fwdir, f"{ver}.gzbin")
    if row is None or not os.path.isfile(src):
        return None
    if row["gz_md5"] and os.path.isfile(dst):
        return row["gz_md5"], row["gz_size"]
    try:
        with open(src, "rb") as f:
            data = f.read()
        if hashlib.md5(data).hexdigest() != row["md5"]:
            LOG.error("firmware %s: .bin não confere com o md5 do banco; sem versão comprimida", ver)
            return None
        gz = gzip.compress(data, compresslevel=9, mtime=0)
        if gzip.decompress(gz) != data:
            raise ValueError("gzip não confere")
        with open(dst + ".tmp", "wb") as f:
            f.write(gz)
        os.replace(dst + ".tmp", dst)
    except (OSError, ValueError) as e:
        LOG.error("firmware %s: falha ao comprimir (%s); usando o .bin normal", ver, e)
        return None
    md5 = hashlib.md5(gz).hexdigest()
    st.x("UPDATE firmware SET gz_md5=?, gz_size=? WHERE version=?", (md5, len(gz), ver))
    LOG.info("firmware %s comprimido: %d -> %d bytes", ver, len(data), len(gz))
    return md5, len(gz)


def promote_key(st: "Store", did: int, by: str) -> None:
    d = st.device(did)
    if not d or not d["dkey_pending"]:
        return
    gen = (d["dkey_gen"] or 0) + 1
    st.update_device(did, dkey=d["dkey_pending"], dkey_pending=None, dkey_gen=gen, dkey_at=time.time(),
                     factory_ok_until=None)
    st.event(did, "chave_trocada", "servidor", f"chave própria nº {gen} ativa ({by}): o secret da conta não "
             "controla mais esta trava")
    LOG.warning("device %s: chave própria %d ativa (%s)", did, gen, by)


REKEYING: set[int] = set()


async def rekey(app: web.Application, did: int, by: str) -> str:
    """Gera uma chave nova para a trava e entrega cifrada com a chave atual da conexão.
    A nova só vale depois que a trava confirma (e o hello seguinte prova que ela a usa)."""
    st, hub = app[STORE], app[HUB]
    c = hub.conns.get(did)
    d = st.device(did)
    if c is None or d is None:
        return "offline"
    if did in REKEYING:
        return "troca_em_andamento"
    REKEYING.add(did)
    try:
        new = secrets.token_bytes(32)
        st.update_device(did, dkey_pending=new.hex())
        keyring_add(st, d["user_id"], d["uuid"], new.hex(), (d["dkey_gen"] or 0) + 1)
        nonce = secrets.token_hex(16)
        stream = hmac.new(c.dkey, f"rekey|{nonce}".encode(), hashlib.sha256).digest()
        enc = bytes(a ^ b for a, b in zip(new, stream)).hex()
        chk = hmac.new(new, b"rekey-ok", hashlib.sha256).hexdigest()[:16]
        err, _ = await esp_request(app, d, "rekey", {"n": nonce, "e": enc, "c": chk})
        if err:
            LOG.warning("rekey %s falhou: %s", d["uuid"], err)
            return err
        promote_key(st, did, by)
        return ""
    finally:
        REKEYING.discard(did)


async def h_fw_file(request: web.Request) -> web.StreamResponse:
    ver = request.match_info["ver"]
    path = os.path.join(request.app[FWDIR], f"{ver}.gzbin" if request.path.endswith(".gz") else f"{ver}.bin")
    if not FWVER_RE.match(ver) or not os.path.isfile(path):
        raise web.HTTPNotFound()
    # O .bin contém o secret da conta: só entrega a um ESP que prove conhecê-lo.
    st = request.app[STORE]
    user = st.user_by_name(request.query.get("u", "").lower())
    uuid, tok = request.query.get("d", ""), request.query.get("t", "").lower()
    ok = user is not None and UUID_RE.match(uuid) and any(
        hmac.compare_digest(hmac_hex(k, f"fw|{ver}"), tok)
        for _, k in device_key_candidates(st, user, st.device_by_uuid(user["id"], uuid), uuid))
    if not ok:
        LOG.warning("download de firmware %s negado para %s", ver, client_ip(request))
        raise web.HTTPNotFound()
    return web.FileResponse(path, headers={"Content-Type": "application/octet-stream"})


async def h_device_ota(request: web.Request) -> web.Response:
    _, d = owned_device(request)
    why = await maybe_ota(request.app, d, force=True)
    if why:
        raise fail(web.HTTPConflict, why)
    return web.json_response({"ok": True})


# Categorias do log (filtro do app)
EVENT_CATS = {
    "acesso": ("release", "relock", "lock", "unlock", "ignorado"),
    "conexao": ("online", "offline", "srv_off", "queda_libera", "queda_fim", "ap_emerg", "boot", "pico", "loop", "wifi_ok", "wifi_falha",
                "wifi_caiu", "sinal_fraco", "wifi_instavel", "tensao"),
}


def period_args(request: web.Request) -> tuple[float, float, float | None, int]:
    """from/to (epoch, calculados no fuso do celular), before (cursor) e limit."""
    def num(name: str, default: float | None) -> float | None:
        v = request.query.get(name)
        if v in (None, ""):
            return default
        try:
            return float(v)
        except ValueError:
            raise ValueError(f"{name} inválido") from None
    lim = max(1, min(200, int(num("limit", 50))))
    return num("from", 0.0), num("to", 4102444800.0), num("before", None), lim


async def h_events(request: web.Request) -> web.Response:
    _, d = owned_device(request, manage=False)
    t_from, t_to, before, lim = period_args(request)
    sql = "SELECT ts, kind, source, detail FROM events WHERE device_id=? AND ts>=? AND ts<?"
    p: list[Any] = [d["id"], t_from, t_to]
    if before is not None:
        sql += " AND ts<?"
        p.append(before)
    cat = request.query.get("cat", "")
    if cat in EVENT_CATS:
        sql += f" AND kind IN ({','.join('?' * len(EVENT_CATS[cat]))})"
        p += EVENT_CATS[cat]
    elif cat == "sistema":
        kinds = EVENT_CATS["acesso"] + EVENT_CATS["conexao"]
        sql += f" AND kind NOT IN ({','.join('?' * len(kinds))})"
        p += kinds
    sql += " AND source != 'esp:app' ORDER BY ts DESC LIMIT ?"  # 'esp:app' = eco do ESP de um comando já registrado
    p.append(lim + 1)
    rows = request.app[STORE].q(sql, tuple(p))
    return web.json_response({"events": rows[:lim], "has_more": len(rows) > lim})


async def h_outages(request: web.Request) -> web.Response:
    u = current_user(request)
    t_from, t_to, before, lim = period_args(request)
    sql = ("SELECT o.device_id, d.name, o.started, o.ended, o.reason FROM outages o JOIN devices d ON d.id=o.device_id "
           "WHERE o.started>=? AND o.started<?")
    p: list[Any] = [t_from, t_to]
    ids = [d["id"] for d in request.app[STORE].devices_for(u)] or [-1]
    sql += f" AND o.device_id IN ({','.join('?' * len(ids))})"
    p += ids
    if request.query.get("device", "").isdigit():
        sql += " AND o.device_id=?"
        p.append(int(request.query["device"]))
    if before is not None:
        sql += " AND o.started<?"
        p.append(before)
    sql += " ORDER BY o.started DESC LIMIT ?"
    p.append(lim + 1)
    rows = request.app[STORE].q(sql, tuple(p))
    return web.json_response({"outages": rows[:lim], "has_more": len(rows) > lim})


# ----------------------------------------------------------------------------- ESP websocket
async def handle_esp_msg(app: web.Application, c: DevConn, m: dict) -> None:
    st, hub = app[STORE], app[HUB]
    t = m.get("t")
    if t == "ack":
        fut = c.pending.get(m.get("id"))
        if fut and not fut.done():
            fut.set_result(m)
    elif t == "st":
        c.live.update(relay=bool(m.get("relay")), free=bool(m.get("free")))
        st.set_armed(c.did, 1 if m.get("armed") else 0)
        st.update_device(c.did, last_seen=time.time())
        await hub.push(st, c.did)
    elif t == "ev":
        if m.get("src") == "app":
            return  # o servidor já registrou esse comando (evita linha duplicada no log)
        ago = max(0, min(int(m.get("ago", 0)), 30 * 86400 * 1000))
        det = str(m.get("d", ""))[:120]
        if m.get("k") == "wifi_caiu":
            det = wifi_drop_text(det)
        st.event(c.did, str(m.get("k", "?"))[:24], f"esp:{str(m.get('src', '?'))[:16]}",
                 det or None, ts=time.time() - ago / 1000)
        if m.get("k") == "boot":
            check_spike(st, c.did, str(m.get("d", "")), time.time() - ago / 1000)
        if m.get("k") == "ota_falha":
            ota_gz_failed(st, c.did, str(m.get("d", "")))
            if any(k in str(m.get("d", "")) for k in ("incompleto", "begin", "http -")):
                st.update_device(c.did, ota_at=time.time() - OTA_RETRY_S + 600)  # rede caiu: tenta de novo em 10 min
            ota_maybe_pause(st, str(m.get("d", "")).split(" ")[0])
        if m.get("k") == "ota_falha" and "sem espaco" in str(m.get("d", "")):
            # Memória gravada com FS:64KB: OTA nunca vai caber. Para de tentar (cada tentativa desconecta).
            st.update_device(c.did, auto_update=0)
            st.event(c.did, "config", "servidor",
                     "atualização automática desligada: regrave por USB com Flash Size 1MB (FS:none)")
            LOG.warning("device %s sem espaço para OTA: atualização automática desligada", c.did)
            await hub.push(st, c.did)
    elif t == "otaerr":
        st.event(c.did, "ota_falha", "esp", str(m.get("e", ""))[:120])
    elif t == "ping":
        f: dict[str, Any] = {"last_seen": time.time(), "rssi": int(m.get("rssi", 0))}
        for key, col in (("heap", "heap"), ("heapmin", "heap_min"), ("maxblk", "maxblk"), ("up", "uptime"),
                         ("vcc", "vcc"), ("vmin", "vcc_min"), ("wd", "wifi_drops")):
            if isinstance(m.get(key), int):
                f[col] = m[key]
        d = st.device(c.did)
        if d and f["rssi"] < 0:  # média móvel do sinal (pings a cada 1 min): ~10 min de memória
            avg = f["rssi"] if d["rssi_avg"] is None else d["rssi_avg"] * 0.8 + f["rssi"] * 0.2
            f["rssi_avg"] = round(avg, 1)
            if avg < WEAK_RSSI:
                if not d["weak_since"]:
                    f["weak_since"] = time.time()
            elif avg > WEAK_RSSI + 3 and d["weak_since"]:  # histerese: não fica alternando no limite
                f["weak_since"] = None
        st.update_device(c.did, **f)
    elif t == "vcc":  # tensão medida durante a mudança do relé (firmware 2.6.8+)
        b, mn = m.get("b"), m.get("m")
        if isinstance(b, int) and isinstance(mn, int) and 1500 < b < 4500 and 1500 < mn < 4500:
            now = time.time()
            st.update_device(c.did, vcc_relay=json.dumps({"b": b, "m": mn, "on": bool(m.get("on")), "ts": now}))
            if (mn < VCC_LOW or b - mn > VCC_DROP) and not st.one(
                    "SELECT 1 FROM events WHERE device_id=? AND kind='tensao' AND ts>?", (c.did, now - 3600)):
                st.event(c.did, "tensao", "esp",
                         f"fonte caiu de {b / 1000:.2f} V para {mn / 1000:.2f} V ao "
                         f"{'trancar' if m.get('on') else 'liberar'}".replace(".", ",") +
                         ". Fonte fraca, mau contato ou ímã puxando demais: confira a fonte (5 V, 1 A ou mais) e o diodo")
    elif t == "log":  # console remoto
        txt = str(m.get("l", ""))[:4000]
        q = hub.console.setdefault(c.did, collections.deque(maxlen=400))
        now = time.time()
        if isinstance(m.get("drop"), int) and m["drop"]:
            q.append((next(hub.con_seq), now, f"… {m['drop']} mensagem(ns) perdida(s) (buffer cheio)"))
        for line in txt.splitlines():
            if line.strip():
                q.append((next(hub.con_seq), now, line[:200]))


WEAK_RSSI = -80       # dBm: abaixo disso (média) o Wi-Fi do ponto é considerado fraco
VCC_LOW, VCC_DROP = 2950, 300  # mV: fonte abaixo de 2,95 V ou queda maior que 0,3 V ao mudar o relé
WIFI_REASONS = {1: "não especificado", 2: "autenticação expirou", 4: "inatividade", 8: "roteador desconectou",
                15: "senha/handshake", 200: "sinal perdido (beacon)", 201: "rede sumiu", 202: "falha de autenticação",
                203: "falha de associação", 204: "handshake expirou"}


def wifi_drop_text(raw: str) -> str:
    """'14s r200 -79dBm' (do ESP) -> texto legível."""
    m = re.match(r"(\d+)s r(\d+) (-?\d+)dBm", raw)
    if not m:
        return raw
    secs, reason, rssi = int(m.group(1)), int(m.group(2)), int(m.group(3))
    return (f"ficou {fmt_dur(secs)} sem Wi-Fi · {WIFI_REASONS.get(reason, f'motivo {reason}')}"
            + (f" · sinal antes {rssi} dBm" if rssi else ""))


def ota_maybe_pause(st: Store, ver: str) -> None:
    """Para a liberação geral se 2+ dispositivos falharam 2 vezes cada na mesma versão
    (a 1ª falha de cada um pode ser só a comprimida, que já tem volta automática)."""
    fw = st.one("SELECT version, stage, created_at FROM firmware WHERE version=? AND published=1", (ver,))
    if not fw or fw["stage"] != "todos":
        return
    bad = st.q("SELECT device_id, COUNT(*) n FROM events WHERE kind='ota_falha' AND detail LIKE ? AND ts>? "
               "AND detail NOT LIKE '%sem espaco%' AND detail NOT LIKE '%heap%' AND detail NOT LIKE '%incompleto%' "
               "AND detail NOT LIKE '% begin%' AND detail NOT LIKE '%http -%' GROUP BY device_id HAVING n>=2",
               (ver + " %", fw["created_at"]))
    ok = st.one("SELECT COUNT(DISTINCT device_id) n FROM events WHERE kind='ota_ok' AND detail LIKE ? AND ts>?",
                ("% -> " + ver + "%", fw["created_at"]))["n"]
    if len(bad) >= 2 and len(bad) > ok:
        st.x("UPDATE firmware SET stage='pausado' WHERE version=?", (ver,))
        msg = (f"atualização {ver} PAUSADA: {len(bad)} dispositivo(s) falharam e {ok} atualizaram. "
               "Os demais continuam na versão atual. Confira e retome em Conta -> Firmware")
        for r in bad[:1]:
            st.event(r["device_id"], "ota_pausada", "servidor", msg)
        LOG.warning(msg)


def ota_gz_failed(st: Store, did: int, why: str, rebooted: bool = False) -> None:
    """A comprimida falhou na gravação (ou o ESP voltou na versão antiga): as próximas vão no .bin normal."""
    d = st.device(did)
    if not d or not d["ota_gz"] or d["ota_nogz"]:
        return
    # "incompleto"/"http"/"begin" são rede (o download caiu), não a compressão: só conta erro de gravação
    if rebooted or any(k in why for k in ("update.begin", "md5/fim")):
        st.update_device(did, ota_nogz=1, ota_at=None)
        st.event(did, "config", "servidor", "atualização comprimida falhou neste dispositivo: "
                 "as próximas vão sem compressão")
        LOG.warning("device %s: OTA comprimida falhou (%s); voltando ao .bin", did, why[:80])


def check_spike(st: Store, did: int, reason: str, bts: float) -> None:
    """Reinício logo depois de liberar/trancar: sinal típico do pico do eletroímã (sem diodo,
    fonte fraca ou compartilhada). Reinício pedido (OTA, Reiniciar, portal) não conta."""
    if not reason or reason.startswith(("Software/System restart", "Deep-Sleep")):
        return
    if st.one("SELECT 1 FROM events WHERE device_id=? AND kind='pico' AND ts>?", (did, bts - 90)):
        return  # a caixa-preta do ESP já apontou
    acc = st.one("SELECT ts, kind FROM events WHERE device_id=? AND kind IN ('release','relock','lock','unlock') "
                 "AND ts BETWEEN ? AND ? ORDER BY ts DESC LIMIT 1", (did, bts - 45, bts + 1))
    if acc:
        st.event(did, "pico", "servidor",
                 f"reiniciou {max(0, int(bts - acc['ts']))} s depois de "
                 f"{'liberar' if acc['kind'] in ('release', 'unlock') else 'trancar'} ({reason[:40]}). "
                 "Possível pico do eletroímã: instale diodo 1N4007 no ímã ou confira a fonte", ts=bts + 0.001)


RESET_REASONS = {0: "Falta de energia", 1: "Watchdog de hardware", 2: "Exceção (travou)",
                 3: "Watchdog de software", 4: "Reinício pedido", 5: "Deep sleep", 6: "Reset externo"}
BOOT_STAGES = {0: "início", 1: "Wi-Fi", 2: "servidor", 3: "configuração", 4: "emergência", 5: "atualização"}


def check_blackbox(st: Store, did: int, hello: dict) -> None:
    """Caixa-preta do ESP (2.6.6+): grava o histórico e aponta looping e pico do relé."""
    bh = hello.get("bh")
    if not isinstance(bh, list):
        return
    recs = []
    for r in bh[-8:]:
        if isinstance(r, list) and len(r) >= 6 and all(isinstance(x, int) for x in r[:6]):
            recs.append({"reason": r[0], "exc": r[1], "epc": r[2] & 0xFFFFFFFF,
                         "up": None if r[3] < 0 else r[3], "stage": None if r[4] == 255 else r[4],
                         "drel": None if r[5] == 255 else r[5],
                         "vcc": r[6] if len(r) > 6 and isinstance(r[6], int) and r[6] > 0 else None})
    quick = hello.get("bq") if isinstance(hello.get("bq"), int) else 0
    prev = st.one("SELECT boot_seq FROM devices WHERE id=?", (did,))
    new_life = not prev or prev["boot_seq"] != hello.get("bs")  # reconexão sem reiniciar repete o mesmo hello
    st.update_device(did, boot_hist=json.dumps(recs), boot_quick=quick,
                     boot_seq=hello.get("bs") if isinstance(hello.get("bs"), int) else None)
    if not recs or not new_life:
        return
    cur, now = recs[-1], time.time()
    if cur["reason"] not in (4, 5) and cur["drel"] is not None and cur["drel"] <= 5 \
            and not st.one("SELECT 1 FROM events WHERE device_id=? AND kind='pico' AND ts>?", (did, now - 90)):
        st.event(did, "pico", "esp:caixa-preta",
                 f"reiniciou {cur['drel']} s depois de o relé mudar ({RESET_REASONS.get(cur['reason'], cur['reason'])}). "
                 "Possível pico do eletroímã: instale diodo 1N4007 no ímã ou confira a fonte")
    if quick >= 3 and not st.one("SELECT 1 FROM events WHERE device_id=? AND kind='loop' AND ts>?",
                                 (did, now - 1800)):
        tail = recs[-min(quick, len(recs)):]
        stages = {BOOT_STAGES.get(r["stage"], "?") for r in tail if r["stage"] is not None}
        why = ", ".join(sorted({RESET_REASONS.get(r["reason"], str(r["reason"])) for r in tail}))
        st.event(did, "loop", "esp:caixa-preta",
                 f"reiniciou {quick} vezes seguidas com menos de 1 min ligado ({why}; "
                 f"chegava até: {', '.join(sorted(stages)) or '?'})")


def apply_local_cfg(st: Store, did: int, lcfg: dict) -> dict:
    """Ajustes feitos no portal do ESP (Configurações avançadas) sobem para o servidor."""
    f: dict[str, Any] = {}
    try:
        if lcfg.get("policy") in POLICIES:
            f["policy"] = lcfg["policy"]
        if "grace" in lcfg and 10 <= int(lcfg["grace"]) <= 65535:
            f["grace_s"] = int(lcfg["grace"])
        if "rel" in lcfg and 1000 <= int(lcfg["rel"]) <= 60000:
            f["release_ms"] = int(lcfg["rel"])
        if "egress" in lcfg:
            f["egress_ok"] = 1 if lcfg["egress"] else 0
    except (TypeError, ValueError):
        return {}
    if f.get("policy") == "hold" and not f.get("egress_ok"):
        f["policy"] = "release"  # nunca aceita manter trancado sem saída livre
    if f:
        st.update_device(did, **f)
    return f


async def ws_esp(request: web.Request) -> web.WebSocketResponse:
    app = request.app
    st, hub = app[STORE], app[HUB]
    user = st.user_by_name(request.query.get("u", "").lower())
    if user is not None and role_of(user) == "operator":
        user = None
    if user is None:
        LOG.warning("esp: usuário desconhecido %r de %s", request.query.get("u"), client_ip(request))
        raise fail(web.HTTPUnauthorized, "usuário desconhecido")
    ws = web.WebSocketResponse(heartbeat=25, max_msg_size=8192)
    await ws.prepare(request)
    n = secrets.token_hex(16)
    await ws.send_json({"t": "auth", "n": n, "v": 1})
    try:
        first = await asyncio.wait_for(ws.receive(), timeout=15)
        hello = json.loads(first.data) if first.type == WSMsgType.TEXT else {}
    except (asyncio.TimeoutError, json.JSONDecodeError):
        hello = {}
    uuid, cn, mac = str(hello.get("uuid", "")), str(hello.get("cn", "")), str(hello.get("m", "")).lower()
    if hello.get("t") != "hello" or not UUID_RE.match(uuid) or not HEX32_RE.match(cn):
        await ws.close(code=4002, message=b"hello invalido")
        return ws
    d = st.device_by_uuid(user["id"], uuid)
    key_kind, dkey = "", b""
    for kind, k in device_key_candidates(st, user, d, uuid):
        if hmac.compare_digest(hmac_hex(k, f"hello|{n}|{cn}"), mac):
            key_kind, dkey = kind, k
            break
    if not key_kind:
        LOG.warning("esp %s/%s: assinatura inválida de %s (secret errado?)", user["username"], uuid, client_ip(request))
        await ws.close(code=4003, message=b"auth")
        return ws
    had_own = d is not None and (bool(d.get("dkey")) or bool(keyring_keys(st, user["id"], uuid)))
    if had_own and key_kind in ("fabrica", "fabrica_antiga") and (d.get("factory_ok_until") or 0) < time.time():
        # Já tem chave própria e apareceu com a de fábrica: regravada por USB / memória apagada,
        # ou alguém com o secret tentando se passar por ela. Só aceita se o dono liberar.
        if not st.one("SELECT 1 FROM events WHERE device_id=? AND kind='chave_recusada' AND ts>?",
                      (d["id"], time.time() - 3600)):
            st.event(d["id"], "chave_recusada", "servidor",
                     f"tentou conectar com a chave de fábrica de {client_ip(request)}, mas a trava já tem chave "
                     "própria. Se ela foi regravada por USB, libere em Ajustes → Segurança → Aceitar chave de fábrica")
        await ws.close(code=4003, message=b"auth")
        return ws
    if key_kind == "historico":
        LOG.warning("esp %s/%s: entrou com chave do keyring (banco restaurado?)", user["username"], uuid)
    if d is None:
        d = st.create_device(user["id"], uuid, 1 if hello.get("armed", True) else 0)
        st.event(d["id"], "registrado", "esp", f"conta {user['username']}")
        LOG.info("esp novo registrado: %s/%s", user["username"], uuid)
    did = d["id"]
    c = DevConn(ws, did, dkey, cn)
    c.key_kind = key_kind
    old = hub.conns.get(did)
    hub.conns[did] = c
    hub.portal.pop(did, None)  # voltou: a configuração terminou
    if old:
        await old.ws.close(code=4000, message=b"substituido")
    await ws.send_json({"t": "ok", "m": hmac_hex(dkey, f"srv|{cn}|{n}"), "now": int(time.time())})
    c.live.update(relay=bool(hello.get("relay")), free=bool(hello.get("free")))
    ip = client_ip(request)
    st.update_device(did, fw=str(hello.get("fw", ""))[:24], ip=str(hello.get("ip", ip))[:45],
                     host=str(hello.get("host", ""))[:40], rssi=int(hello.get("rssi", 0)),
                     boot=str(hello.get("boot", ""))[:160], last_seen=time.time(), mem_alerted=0)
    if "ah" in hello:  # firmware 2.6.0+: o ESP é a fonte da polaridade, do nome da rede e do Wi-Fi atual
        st.update_device(did, active_high=1 if hello.get("ah") else 0, ap_name=str(hello.get("ap") or "")[:32],
                         wifi_ssid=str(hello.get("ssid") or "")[:32])
    st.set_armed(did, 1 if hello.get("armed") else 0)
    lcfg = hello.get("lcfg")
    if isinstance(lcfg, dict):
        applied = apply_local_cfg(st, did, lcfg)
        if applied:
            st.event(did, "config", "esp:portal", json.dumps(applied, ensure_ascii=False))
            LOG.info("esp %s/%s: ajustes do portal local aplicados %s", user["username"], uuid, applied)
    was_out = st.close_outage(did)
    new_life = not isinstance(hello.get("bs"), int) or hello["bs"] != d.get("boot_seq")
    check_blackbox(st, did, hello)
    f_net: dict[str, Any] = {}
    for key, col in (("vcc", "vcc"), ("vmin", "vcc_min"), ("wd", "wifi_drops")):
        if isinstance(hello.get(key), int):
            f_net[col] = hello[key]
    if f_net:
        st.update_device(did, **f_net)
    if isinstance(hello.get("heap"), int):
        st.update_device(did, heap=hello["heap"], heap_min=hello["heap"], uptime=0,
                         maxblk=hello["maxblk"] if isinstance(hello.get("maxblk"), int) else None)
    otafree = hello.get("otafree")
    ota_txt = f" ota {int(otafree) // 1024} KB livres" if isinstance(otafree, int) else ""
    away = f"após {fmt_dur(was_out)} fora · " if was_out and was_out >= 2 else ""
    if new_life:
        how = f"ligou ({str(hello.get('boot', ''))[:60]})"
    else:
        how = "reconectou sem reiniciar"
    vtxt = f" · fonte {hello['vcc'] / 1000:.2f} V".replace(".", ",") if isinstance(hello.get("vcc"), int) and hello["vcc"] else ""
    st.event(did, "online", "esp", f"{away}{how} · fw {hello.get('fw', '?')} · sinal {hello.get('rssi', '?')} dBm"
             f"{vtxt} · heap {hello.get('heap', '?')}{ota_txt} · ip {ip}")
    if d["ota_ver"] and d["ota_ver"] == hello.get("fw") and d["fw"] != hello.get("fw"):
        st.event(did, "ota_ok", "esp", f"{d['fw']} -> {hello.get('fw')}" + (" (comprimida)" if d["ota_gz"] else ""))
    elif d["ota_gz"] and d["ota_ver"] and d["ota_ver"] != hello.get("fw") and d["ota_at"] \
            and time.time() - d["ota_at"] < 600 and str(hello.get("boot", "")).startswith("Software/System restart") \
            and (not isinstance(hello.get("bs"), int) or hello["bs"] != d["boot_seq"]):  # reiniciou de fato
        ota_gz_failed(st, did, "reiniciou na versão antiga", rebooted=True)
    LOG.info("esp %s/%s online de %s", user["username"], uuid, ip)
    await c.send_signed(cfg_payload(st.device(did)))
    if key_kind == "pendente":  # a troca anterior chegou mas a confirmação se perdeu
        promote_key(st, did, user["username"])
    elif key_kind == "historico":
        st.update_device(did, dkey=dkey.hex(), dkey_pending=None)
        st.event(did, "chave_trocada", "servidor", "chave própria recuperada do histórico (banco restaurado)")
    if key_kind != "propria" and key_kind != "pendente" and key_kind != "historico" \
            and ver_tuple(hello.get("fw")) >= KEY_MIN_FW:
        asyncio.ensure_future(rekey(app, did, "automático"))
    await maybe_ota(app, st.device(did))
    await hub.push(st, did)
    try:
        async for msg in ws:
            if msg.type == WSMsgType.TEXT:
                try:
                    m = json.loads(msg.data)
                except json.JSONDecodeError:
                    continue
                if isinstance(m, dict):
                    await handle_esp_msg(app, c, m)
    finally:
        for fut in c.pending.values():
            if not fut.done():
                fut.set_exception(ConnectionError("desconectado"))
        if hub.conns.get(did) is c:
            del hub.conns[did]
            with contextlib.suppress(RuntimeError):
                if st.device(did):
                    st.update_device(did, last_seen=time.time())
                    st.open_outage(did, f"ws code={ws.close_code}")
                    st.event(did, "offline", "servidor", f"code={ws.close_code}")
                    await hub.push(st, did)
        LOG.info("esp %s/%s offline (code=%s)", user["username"], uuid, ws.close_code)
    return ws


async def ws_ui(request: web.Request) -> web.WebSocketResponse:
    user = request.app[STORE].session_user(request.query.get("s", ""))
    if user is None:
        raise fail(web.HTTPUnauthorized, "sessão inválida")
    ws = web.WebSocketResponse(heartbeat=25)
    await ws.prepare(request)
    hub = request.app[HUB]
    hub.uis[ws] = user
    try:
        await ws.send_json({"type": "snapshot", "devices": [hub.view(d) for d in request.app[STORE].devices_for(user)]})
        async for _ in ws:
            pass
    finally:
        hub.uis.pop(ws, None)
    return ws


# ----------------------------------------------------------------------------- agenda
DAY_NAMES = ("seg", "ter", "qua", "qui", "sex", "sáb", "dom")


def sched_view(st: Store, r: dict) -> dict:
    d = st.device(r["device_id"]) if r["device_id"] else None
    return {**r, "device_name": d["name"] if d else None, "days_list": [i for i in range(7) if r["days"] >> i & 1]}


async def h_schedules(request: web.Request) -> web.Response:
    me = require_manager(request)
    st = request.app[STORE]
    if request.method == "GET":
        rows = st.q("SELECT * FROM schedules ORDER BY hhmm") if role_of(me) == "admin" else \
            st.q("SELECT * FROM schedules WHERE owner_id=? ORDER BY hhmm", (me["id"],))
        return web.json_response({"schedules": [sched_view(st, r) for r in rows], "tz": str(TZ)})
    b = await body_json(request)
    action = b.get("action")
    if action not in SCHED_ACTIONS:
        raise ValueError(f"ação deve ser {SCHED_ACTIONS}")
    hhmm = str(b.get("hhmm", ""))
    if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", hhmm):
        raise ValueError("horário no formato HH:MM")
    days = b.get("days", list(range(7)))
    if not isinstance(days, list) or not days or any(not isinstance(x, int) or not 0 <= x <= 6 for x in days):
        raise ValueError("dias: lista de 0 (seg) a 6 (dom)")
    dev = b.get("device_id")
    if dev is not None:
        check_device_ids(st, me, [dev])
    mask = sum(1 << x for x in set(days))
    sid, _ = st.x("INSERT INTO schedules(owner_id,device_id,action,hhmm,days,enabled,created_at) VALUES(?,?,?,?,?,1,?)",
                  (me["id"], dev, action, hhmm, mask, time.time()))
    return web.json_response(sched_view(st, st.one("SELECT * FROM schedules WHERE id=?", (sid,))), status=201)


def own_schedule(request: web.Request, me: dict) -> dict:
    r = request.app[STORE].one("SELECT * FROM schedules WHERE id=?", (int(request.match_info["sid"]),))
    if r is None or (role_of(me) != "admin" and r["owner_id"] != me["id"]):
        raise fail(web.HTTPNotFound, "agendamento não encontrado")
    return r


async def h_schedule_patch(request: web.Request) -> web.Response:
    me = require_manager(request)
    r = own_schedule(request, me)
    b = await body_json(request)
    if "enabled" in b:
        request.app[STORE].x("UPDATE schedules SET enabled=? WHERE id=?", (1 if b["enabled"] else 0, r["id"]))
    return web.json_response({"ok": True})


async def h_schedule_delete(request: web.Request) -> web.Response:
    me = require_manager(request)
    r = own_schedule(request, me)
    request.app[STORE].x("DELETE FROM schedules WHERE id=?", (r["id"],))
    return web.json_response({"deleted": r["id"]})


async def run_schedule(app: web.Application, r: dict) -> None:
    st = app[STORE]
    owner = st.one("SELECT * FROM users WHERE id=?", (r["owner_id"],))
    if owner is None:
        return
    devs = [st.device(r["device_id"])] if r["device_id"] else st.devices_for(owner)
    devs = [d for d in devs if d]
    label = f"agenda {r['hhmm']}"
    if r["action"] in ("block", "unblock"):
        await set_blocked_many(app, devs, r["action"] == "block", label)
    else:
        for d in devs:
            await send_cmd(app, d, r["action"], label)
    LOG.info("agenda %s %s executada em %d porta(s)", r["hhmm"], r["action"], len(devs))


async def schedule_loop(app: web.Application) -> None:
    """Confere a agenda a cada 20 s. Se o servidor estava fora no horário exato, executa em até 10 min."""
    while True:
        try:
            now = datetime.now(TZ)
            today = now.strftime("%Y-%m-%d")
            st = app[STORE]
            for r in st.q("SELECT * FROM schedules WHERE enabled=1 AND (last_run IS NULL OR last_run<>?)", (today,)):
                if not r["days"] >> now.weekday() & 1:
                    continue
                h, m = map(int, r["hhmm"].split(":"))
                at = now.replace(hour=h, minute=m, second=0, microsecond=0)
                if at <= now < at + timedelta(minutes=10):
                    st.x("UPDATE schedules SET last_run=? WHERE id=?", (today, r["id"]))
                    await run_schedule(app, r)
        except RuntimeError:
            return
        except Exception:
            LOG.exception("schedule_loop")
        await asyncio.sleep(20)


# ----------------------------------------------------------------------------- alertas (Telegram)
def alert_cfg(u: dict) -> dict:
    try:
        return {**DEFAULT_ALERTS, **json.loads(u.get("alert_cfg") or "{}")}
    except (TypeError, ValueError):
        return dict(DEFAULT_ALERTS)


def html_esc(t: str) -> str:
    return str(t).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


async def telegram_send(app: web.Application, token: str, chat: str, text: str) -> str:
    """Retorna '' se enviou, senão o motivo."""
    try:
        async with app[HTTP].post(f"{TELEGRAM_API}/bot{token}/sendMessage",
                                  json={"chat_id": chat, "text": text, "parse_mode": "HTML",
                                        "disable_web_page_preview": True}) as r:
            if r.status == 200:
                return ""
            d = await r.json(content_type=None)
            return str(d.get("description", f"HTTP {r.status}"))
    except Exception as exc:
        return f"{type(exc).__name__}: {exc}"


def recipients(st: Store, d: dict | None) -> list[dict]:
    """Quem recebe alerta de um dispositivo: o dono e os administradores com Telegram configurado."""
    rows = st.q("SELECT * FROM users WHERE telegram_token IS NOT NULL AND telegram_token<>'' "
                "AND telegram_chat IS NOT NULL AND telegram_chat<>''")
    out = []
    for u in rows:
        r = role_of(u)
        if r == "admin" or (d is not None and r == "owner" and d["user_id"] == u["id"]):
            out.append(u)
    return out


async def notify(app: web.Application, d: dict | None, key: str, text: str) -> None:
    st = app[STORE]
    for u in recipients(st, d):
        cfg = alert_cfg(u)
        if key in cfg and not cfg[key]:
            continue
        err = await telegram_send(app, u["telegram_token"], u["telegram_chat"], text)
        if err:
            LOG.warning("alerta para %s falhou: %s", u["username"], err)


def fmt_dur(sec: float) -> str:
    sec = int(sec)
    if sec < 60:
        return f"{sec} s"
    if sec < 600:
        return f"{sec // 60} min {sec % 60} s"
    if sec < 3600:
        return f"{sec // 60} min"
    if sec < 86400:
        return f"{sec // 3600} h {sec % 3600 // 60} min"
    return f"{sec // 86400} d {sec % 86400 // 3600} h"


NORMAL_BOOTS = ("Power On", "Software/System restart", "External System", "Deep-Sleep Wake")


async def alert_loop(app: web.Application) -> None:
    await asyncio.sleep(30)
    while True:
        try:
            await alert_tick(app)
        except RuntimeError:
            return
        except Exception:
            LOG.exception("alert_loop")
        await asyncio.sleep(20)


async def alert_tick(app: web.Application) -> None:
    st, hub = app[STORE], app[HUB]
    now = time.time()
    owners = {u["id"]: u for u in st.q("SELECT * FROM users")}

    def threshold(d: dict, key: str) -> float:
        u = owners.get(d["user_id"]) or {}
        return float(alert_cfg(u).get(key) or DEFAULT_ALERTS[key]) * 60

    # 1) porta offline há mais de X min / voltou
    for o in st.q("SELECT o.*, d.name, d.user_id FROM outages o JOIN devices d ON d.id=o.device_id "
                  "WHERE (o.ended IS NULL AND o.alerted=0) OR (o.ended IS NOT NULL AND o.alerted=1)"):
        d = st.device(o["device_id"])
        if d is None:
            continue
        if o["ended"] is None and now - o["started"] >= threshold(d, "offline_min"):
            st.x("UPDATE outages SET alerted=1 WHERE id=?", (o["id"],))
            await notify(app, d, "offline_min", f"🔴 <b>{html_esc(d['name'])}</b> está <b>offline</b> há "
                         f"{fmt_dur(now - o['started'])}.\nNo local: página .local, Wi-Fi VENUE-… ou botão físico.")
        elif o["ended"] is not None and o["alerted"] == 1:
            st.x("UPDATE outages SET alerted=2 WHERE id=?", (o["id"],))
            await notify(app, d, "offline_min", f"🟢 <b>{html_esc(d['name'])}</b> voltou após {fmt_dur(o['ended'] - o['started'])} offline.")
    # 2) destrancada há mais de X min
    for d in st.q("SELECT * FROM devices WHERE armed=0 AND unlock_alerted=0 AND armed_at IS NOT NULL"):
        if d["id"] in hub.conns and now - d["armed_at"] >= threshold(d, "unlocked_min"):
            st.update_device(d["id"], unlock_alerted=1)
            await notify(app, d, "unlocked_min", f"🟡 <b>{html_esc(d['name'])}</b> está <b>destrancada</b> há "
                         f"{fmt_dur(now - d['armed_at'])}.")
    # 3) memória baixa no ESP
    for d in st.q("SELECT * FROM devices WHERE heap_min IS NOT NULL AND heap_min<6000 AND mem_alerted=0"):
        st.update_device(d["id"], mem_alerted=1)
        await notify(app, d, "memory", f"🟠 <b>{html_esc(d['name'])}</b> com memória baixa ({d['heap_min']} bytes). "
                     "Se reiniciar sozinho, avise o suporte.")
    # 4) rede: sinal fraco por 30 min seguidos, Wi-Fi caindo várias vezes na mesma hora
    for d in st.q("SELECT * FROM devices WHERE weak_since IS NOT NULL AND weak_since<?", (now - 1800,)):
        if d["id"] in hub.conns and not st.one(
                "SELECT 1 FROM events WHERE device_id=? AND kind='sinal_fraco' AND ts>?", (d["id"], now - 12 * 3600)):
            st.event(d["id"], "sinal_fraco", "servidor",
                     f"sinal médio {d['rssi_avg']:.0f} dBm há {fmt_dur(now - d['weak_since'])} (bom: acima de -70). "
                     "Aproxime o roteador, use um repetidor ou mude a trava de posição")
    for r in st.q("SELECT device_id, COUNT(*) n FROM events WHERE kind='wifi_caiu' AND ts>? GROUP BY device_id HAVING n>=4",
                  (now - 3600,)):
        if not st.one("SELECT 1 FROM events WHERE device_id=? AND kind='wifi_instavel' AND ts>?",
                      (r["device_id"], now - 6 * 3600)):
            st.event(r["device_id"], "wifi_instavel", "servidor",
                     f"o Wi-Fi caiu {r['n']} vezes na última hora. Com a tolerância de queda curta, a porta pode "
                     "liberar a cada queda: confira o sinal e considere aumentar o tempo sem servidor")
    # 5) eventos: abertura recusada, falha de atualização, reinício inesperado
    last = int(st.get_meta("alert_last_event", "0") or 0)
    if last == 0:
        r = st.one("SELECT MAX(id) AS m FROM events")
        st.set_meta("alert_last_event", str(r["m"] or 0))
        return
    rows = st.q("SELECT * FROM events WHERE id>? ORDER BY id LIMIT 200", (last,))
    for e in rows:
        d = st.device(e["device_id"])
        if d is None:
            continue
        det = e["detail"] or ""
        if e["kind"] == "recusado_blq" or det.startswith("recusado: bloqueado"):
            await notify(app, d, "refused", f"🚫 Abertura <b>recusada</b> em <b>{html_esc(d['name'])}</b> (bloqueada). "
                         f"Origem: {html_esc(e['source'])}.")
        elif e["kind"] == "ota_falha":
            await notify(app, d, "ota_fail", f"⚠️ Atualização falhou em <b>{html_esc(d['name'])}</b>: {html_esc(det)}")
        elif e["kind"] == "tensao":
            await notify(app, d, "power", f"🔋 <b>{html_esc(d['name'])}</b>: {html_esc(det[:220])}")
        elif e["kind"] in ("sinal_fraco", "wifi_instavel"):
            await notify(app, d, "network", f"📶 <b>{html_esc(d['name'])}</b>: {html_esc(det[:220])}")
        elif e["kind"] == "ota_pausada":
            await notify(app, d, "ota_fail", f"⏸ {html_esc(det[:220])}")
        elif e["kind"] == "loop":
            await notify(app, d, "reboot", f"🔁 <b>{html_esc(d['name'])}</b> {html_esc(det[:200])}")
        elif e["kind"] == "pico":
            await notify(app, d, "reboot", f"⚡ <b>{html_esc(d['name'])}</b> {html_esc(det[:200])}")
        elif e["kind"] == "boot" and det and not any(det.startswith(b) for b in NORMAL_BOOTS) \
                and not st.one("SELECT 1 FROM events WHERE device_id=? AND kind='pico' AND id>?", (d["id"], e["id"])):
            await notify(app, d, "reboot", f"⚠️ <b>{html_esc(d['name'])}</b> reiniciou sozinho: {html_esc(det[:120])}")
    if rows:
        st.set_meta("alert_last_event", str(rows[-1]["id"]))
    # 5) saúde do servidor (1 aviso por dia por problema)
    today = datetime.now(TZ).strftime("%Y-%m-%d")
    for prob in server_problems(app):
        k = "srv_alert_" + prob["key"]
        if st.get_meta(k) != today:
            st.set_meta(k, today)
            await notify(app, None, "server", f"🖥️ Servidor VENUE: {html_esc(prob['msg'])}")


async def h_alerts(request: web.Request) -> web.Response:
    me = require_manager(request)
    st = request.app[STORE]
    if request.method == "GET":
        tok = me.get("telegram_token") or ""
        return web.json_response({"telegram_chat": me.get("telegram_chat") or "",
                                  "telegram_token_set": bool(tok), "telegram_token_hint": tok[-4:] if tok else "",
                                  "cfg": alert_cfg(me)})
    b = await body_json(request)
    if "telegram_token" in b and b["telegram_token"] is not None:
        tok = str(b["telegram_token"]).strip()
        if tok and not re.fullmatch(r"\d{5,15}:[A-Za-z0-9_-]{30,50}", tok):
            raise ValueError("token do bot inválido (formato 123456:ABC…)")
        st.x("UPDATE users SET telegram_token=? WHERE id=?", (tok or None, me["id"]))
    if "telegram_chat" in b:
        chat = str(b["telegram_chat"]).strip()
        if chat and not re.fullmatch(r"-?\d{3,20}|@[A-Za-z0-9_]{5,32}", chat):
            raise ValueError("chat id inválido (número, ex.: 123456789 ou -100…)")
        st.x("UPDATE users SET telegram_chat=? WHERE id=?", (chat or None, me["id"]))
    if isinstance(b.get("cfg"), dict):
        cfg = alert_cfg(me)
        for k, v in b["cfg"].items():
            if k in ("offline_min", "unlocked_min"):
                v = int(v)
                if not 1 <= v <= 1440:
                    raise ValueError(f"{k}: 1 a 1440 minutos")
                cfg[k] = v
            elif k in DEFAULT_ALERTS:
                cfg[k] = bool(v)
        st.x("UPDATE users SET alert_cfg=? WHERE id=?", (json.dumps(cfg), me["id"]))
    return web.json_response({"ok": True})


async def h_alerts_test(request: web.Request) -> web.Response:
    me = require_manager(request)
    u = request.app[STORE].one("SELECT * FROM users WHERE id=?", (me["id"],))
    if not u.get("telegram_token") or not u.get("telegram_chat"):
        raise fail(web.HTTPConflict, "configure o token do bot e o chat id")
    err = await telegram_send(request.app, u["telegram_token"], u["telegram_chat"],
                              "✅ VENUE LOCK: alertas configurados. Você vai receber os avisos aqui.")
    if err:
        raise fail(web.HTTPBadGateway, f"Telegram recusou: {err}")
    return web.json_response({"ok": True})


# ----------------------------------------------------------------------------- relatórios
SRC_GROUP = (("sistema", "sistema"), ("app:", "app"), ("esp:botao", "botao"), ("esp:local", "local"),
             ("esp:ap", "local"), ("agenda", "agenda"))


def src_group(src: str) -> str:
    for prefix, g in SRC_GROUP:
        if src.startswith(prefix):
            return g
    return "outro"


async def h_reports(request: web.Request) -> web.Response:
    u = current_user(request)
    st = request.app[STORE]
    t_from, t_to, _, _ = period_args(request)
    now = time.time()
    t_to = min(t_to, now)
    out = []
    for d in st.devices_for(u):
        start = max(t_from, d["created_at"])
        span = max(1.0, t_to - start)
        rel = {"sistema": 0, "app": 0, "botao": 0, "local": 0, "agenda": 0, "outro": 0}
        refused = locks = unlocks = 0
        for e in st.q("SELECT kind, source, detail FROM events WHERE device_id=? AND ts>=? AND ts<? "
                      "AND kind IN ('release','lock','unlock','recusado_blq') AND source<>'esp:app'",
                      (d["id"], start, t_to)):
            det = e["detail"] or ""
            if e["kind"] == "recusado_blq" or det.startswith("recusado"):
                refused += 1
            elif e["kind"] == "release" and not det.startswith("sem confirma"):
                rel[src_group(e["source"])] += 1
            elif e["kind"] == "lock":
                locks += 1
            elif e["kind"] == "unlock":
                unlocks += 1
        off = 0.0
        n_out = 0
        for o in st.q("SELECT started, ended FROM outages WHERE device_id=? AND (ended IS NULL OR ended>?) AND started<?",
                      (d["id"], start, t_to)):
            a, b2 = max(o["started"], start), min(o["ended"] or now, t_to)
            if b2 > a:
                off += b2 - a
                n_out += 1
        out.append({"id": d["id"], "name": d["name"], "releases": rel, "releases_total": sum(rel.values()),
                    "refused": refused, "locks": locks, "unlocks": unlocks, "outages": n_out,
                    "offline_s": round(off), "availability": round(100 * (1 - off / span), 2)})
    return web.json_response({"from": t_from, "to": t_to, "devices": out})


async def h_export_csv(request: web.Request) -> web.Response:
    u = current_user(request)
    st = request.app[STORE]
    t_from, t_to, _, _ = period_args(request)
    devs = {d["id"]: d for d in st.devices_for(u)}
    if request.query.get("device", "").isdigit():
        devs = {k: v for k, v in devs.items() if k == int(request.query["device"])}
    ids = list(devs) or [-1]
    rows = st.q(f"SELECT device_id, ts, kind, source, detail FROM events WHERE device_id IN ({','.join('?' * len(ids))}) "
                "AND ts>=? AND ts<? AND source<>'esp:app' ORDER BY ts", (*ids, t_from, t_to))
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";")
    w.writerow(["data", "hora", "dispositivo", "evento", "origem", "detalhe"])
    for r in rows[:100000]:
        dt = datetime.fromtimestamp(r["ts"], TZ)
        w.writerow([dt.strftime("%d/%m/%Y"), dt.strftime("%H:%M:%S"), devs[r["device_id"]]["name"],
                    r["kind"], r["source"], r["detail"] or ""])
    name = f"venue-registros-{datetime.now(TZ).strftime('%Y%m%d-%H%M')}.csv"
    return web.Response(body=("﻿" + buf.getvalue()).encode("utf-8"), content_type="text/csv",
                        headers={"Content-Disposition": f'attachment; filename="{name}"'})


# ----------------------------------------------------------------------------- saúde / disponibilidade
STARTED_AT = time.time()


def server_status(app: web.Application) -> dict:
    st = app[STORE]
    data_dir = os.path.dirname(st.path)
    du = shutil.disk_usage(data_dir)
    backups = [os.path.join(data_dir, f) for f in os.listdir(data_dir) if f.startswith("backup-") and f.endswith(".db")]
    last_backup = max((os.path.getmtime(b) for b in backups), default=None)
    db_path = st.path
    devs = st.q("SELECT id, heap_min FROM devices")
    online = sum(1 for d in devs if d["id"] in app[HUB].conns)
    heaps = [d["heap_min"] for d in devs if d["heap_min"]]
    return {"version": VERSION, "uptime_s": round(time.time() - STARTED_AT),
            "disk_free_pct": round(100 * du.free / du.total, 1), "disk_free_gb": round(du.free / 2**30, 1),
            "db_mb": round(os.path.getsize(db_path) / 2**20, 2) if os.path.exists(db_path) else 0,
            "last_backup": last_backup, "devices": len(devs), "online": online,
            "lowest_heap": min(heaps) if heaps else None}


def server_problems(app: web.Application) -> list[dict]:
    s = server_status(app)
    out = []
    if s["disk_free_pct"] < 10:
        out.append({"key": "disk", "msg": f"disco quase cheio ({s['disk_free_pct']}% livre)"})
    if s["last_backup"] is None and time.time() - STARTED_AT > 26 * 3600:
        out.append({"key": "backup", "msg": "nenhum backup do banco encontrado"})
    elif s["last_backup"] and time.time() - s["last_backup"] > 26 * 3600:
        out.append({"key": "backup", "msg": f"último backup há {fmt_dur(time.time() - s['last_backup'])}"})
    return out


async def h_status(request: web.Request) -> web.Response:
    require_manager(request)
    return web.json_response({**server_status(request.app), "problems": server_problems(request.app)})


# ----------------------------------------------------------------------------- gravação pelo navegador
FLASH = web.AppKey("flash", dict)


async def h_flash_link(request: web.Request) -> web.Response:
    u = current_user(request)
    if role_of(u) != "admin":
        raise fail(web.HTTPForbidden, "apenas administradores")
    fw = published_fw(request.app[STORE])
    if fw is None:
        raise fail(web.HTTPConflict, "nenhum firmware publicado (rode o install.sh na VPS)")
    k = secrets.token_urlsafe(24)
    links = request.app[FLASH]
    for old in [x for x, v in links.items() if v["exp"] < time.time()]:
        links.pop(old, None)
    links[k] = {"ver": fw["version"], "exp": time.time() + 900}
    LOG.warning("link de gravação do firmware %s gerado por %s", fw["version"], u["username"])
    return web.json_response({"manifest": f"/flash/{k}/manifest.json", "version": fw["version"]})


def flash_entry(request: web.Request) -> dict:
    e = request.app[FLASH].get(request.match_info["k"])
    if e is None or e["exp"] < time.time():
        raise web.HTTPNotFound()
    return e


async def h_flash_manifest(request: web.Request) -> web.Response:
    e = flash_entry(request)
    return web.json_response({"name": "VENUE Lock", "version": e["ver"], "new_install_prompt_erase": True,
                              "builds": [{"chipFamily": "ESP8266", "parts": [{"path": "fw.bin", "offset": 0}]}]})


async def h_flash_bin(request: web.Request) -> web.StreamResponse:
    e = flash_entry(request)
    path = os.path.join(request.app[FWDIR], f"{e['ver']}.bin")
    if not os.path.isfile(path):
        raise web.HTTPNotFound()
    return web.FileResponse(path, headers={"Content-Type": "application/octet-stream", "Cache-Control": "no-store"})


# ----------------------------------------------------------------------------- static / app
PWA_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pwa.html")


async def h_index(_: web.Request) -> web.Response:
    with open(PWA_PATH, encoding="utf-8") as f:
        return web.Response(text=f.read(), content_type="text/html", headers={"Cache-Control": "no-cache"})


async def h_manifest(_: web.Request) -> web.Response:
    return web.json_response({"name": "VENUE LOCK", "short_name": "VENUE", "start_url": "/", "display": "standalone",
                              "background_color": "#0b0e13", "theme_color": "#0b0e13",
                              "icons": [{"src": "/icon.svg", "sizes": "any", "type": "image/svg+xml"}]})


async def h_icon(_: web.Request) -> web.Response:
    svg = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#0b0e13"/>'
           '<path d="M22 28v-6a10 10 0 0 1 20 0v6" fill="none" stroke="#4fd1b5" stroke-width="5"/>'
           '<rect x="16" y="28" width="32" height="24" rx="5" fill="#4fd1b5"/></svg>')
    return web.Response(text=svg, content_type="image/svg+xml")


# Service worker: o app abre mesmo sem internet e mostra o acesso local das portas
SW_JS = """
const C = "venue-v1";
self.addEventListener("install", e => { e.waitUntil(caches.open(C).then(c => c.addAll(["/", "/manifest.json", "/icon.svg"]))); self.skipWaiting(); });
self.addEventListener("activate", e => { e.waitUntil(caches.keys().then(k => Promise.all(k.filter(x => x !== C).map(x => caches.delete(x))))); self.clients.claim(); });
self.addEventListener("fetch", e => {
  const u = new URL(e.request.url);
  if (e.request.method !== "GET" || u.origin !== location.origin || u.pathname.startsWith("/api/") || u.pathname.startsWith("/ws/")) return;
  e.respondWith(fetch(e.request).then(r => { if (r.ok) { const cp = r.clone(); caches.open(C).then(c => c.put(e.request, cp)); } return r; })
    .catch(() => caches.match(e.request).then(r => r || caches.match("/"))));
});
"""


async def h_sw(_: web.Request) -> web.Response:
    return web.Response(text=SW_JS, content_type="application/javascript", headers={"Cache-Control": "no-cache"})


async def h_health(request: web.Request) -> web.Response:
    probs = server_problems(request.app)
    return web.json_response({"ok": True, "version": VERSION, "esp_online": len(request.app[HUB].conns),
                              "warnings": len(probs)})


OTA_TASK = web.AppKey("ota_task", asyncio.Task)
BG_TASKS = web.AppKey("bg_tasks", list)
HTTP = web.AppKey("http", object)


async def on_startup(app: web.Application) -> None:
    import aiohttp
    app[HTTP] = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=15))
    app[OTA_TASK] = asyncio.create_task(ota_loop(app))
    app[BG_TASKS] = [asyncio.create_task(schedule_loop(app)), asyncio.create_task(alert_loop(app))]


async def on_shutdown(app: web.Application) -> None:
    app[OTA_TASK].cancel()
    for t in app[BG_TASKS]:
        t.cancel()
    with contextlib.suppress(Exception):
        await app[HTTP].close()
    hub = app[HUB]
    for ws in [c.ws for c in hub.conns.values()] + list(hub.uis):
        with contextlib.suppress(Exception):
            await ws.close(code=WSCloseCode.GOING_AWAY, message=b"servidor reiniciando")


async def on_cleanup(app: web.Application) -> None:
    app[STORE].close()


def build_app(store: Store, fwdir: str) -> web.Application:
    os.makedirs(fwdir, exist_ok=True)
    app = web.Application(middlewares=[errors_mw], client_max_size=MAX_FW_BYTES + 65536)
    app[STORE], app[HUB], app[FAILS], app[FWDIR], app[FLASH] = store, Hub(store), {}, fwdir, {}
    app[SYS_DEDUP] = {}
    app.on_startup.append(on_startup)
    app.on_shutdown.append(on_shutdown)
    app.on_cleanup.append(on_cleanup)
    r = app.router
    r.add_get("/", h_index)
    r.add_get("/manifest.json", h_manifest)
    r.add_get("/icon.svg", h_icon)
    r.add_get("/sw.js", h_sw)
    r.add_get("/health", h_health)
    r.add_get("/ws/esp", ws_esp)
    r.add_get("/ws/ui", ws_ui)
    r.add_post("/api/login", h_login)
    r.add_post("/api/logout", h_logout)
    r.add_get("/api/me", h_me)
    r.add_post("/api/me/password", h_password)
    r.add_post("/api/me/secret", h_rotate_secret)
    r.add_post("/api/me/secret/reveal", h_secret_reveal)
    r.add_post("/api/me/rekey-all", h_rekey_all)
    r.add_post(r"/api/devices/{id:\d+}/rekey", h_device_rekey)
    r.add_post(r"/api/devices/{id:\d+}/factory-key", h_device_factory_key)
    r.add_route("GET", "/api/users", h_users)
    r.add_route("POST", "/api/users", h_users)
    r.add_get("/api/devices", h_devices)
    r.add_patch(r"/api/devices/{id:\d+}", h_device_patch)
    r.add_delete(r"/api/devices/{id:\d+}", h_device_delete)
    r.add_post(r"/api/devices/{id:\d+}/cmd", h_cmd)
    r.add_post(r"/api/devices/{id:\d+}/wifi", h_device_wifi)
    r.add_get(r"/api/devices/{id:\d+}/scan", h_device_scan)
    r.add_post(r"/api/devices/{id:\d+}/factory", h_device_factory)
    r.add_post(r"/api/devices/{id:\d+}/console", h_device_console)
    r.add_get(r"/api/devices/{id:\d+}/console", h_device_console)
    r.add_post("/api/devices/bulk", h_bulk)
    r.add_get(r"/api/devices/{id:\d+}/events", h_events)
    r.add_get("/api/outages", h_outages)
    r.add_route("PATCH", r"/api/users/{uid:\d+}", h_user_patch)
    r.add_route("DELETE", r"/api/users/{uid:\d+}", h_user_delete)
    r.add_route("GET", "/api/schedules", h_schedules)
    r.add_route("POST", "/api/schedules", h_schedules)
    r.add_route("PATCH", r"/api/schedules/{sid:\d+}", h_schedule_patch)
    r.add_route("DELETE", r"/api/schedules/{sid:\d+}", h_schedule_delete)
    r.add_route("GET", "/api/alerts", h_alerts)
    r.add_route("PUT", "/api/alerts", h_alerts)
    r.add_post("/api/alerts/test", h_alerts_test)
    r.add_get("/api/reports", h_reports)
    r.add_get("/api/export.csv", h_export_csv)
    r.add_get("/api/status", h_status)
    r.add_post("/api/firmware/flashlink", h_flash_link)
    r.add_get("/flash/{k}/manifest.json", h_flash_manifest)
    r.add_get("/flash/{k}/fw.bin", h_flash_bin)
    r.add_post(r"/api/devices/{id:\d+}/apitoken", h_regen_api_token)
    r.add_post(r"/api/devices/{id:\d+}/ota", h_device_ota)
    r.add_get("/api/firmware", h_fw_list)
    r.add_post("/api/firmware", h_fw_upload)
    r.add_post("/api/firmware/{ver}/publish", h_fw_publish)
    r.add_get("/fw/{ver}.bin", h_fw_file)
    r.add_get("/fw/{ver}.gz", h_fw_file)
    for path, handler in (("update", h_blynk_update), ("get", h_blynk_get), ("isHardwareConnected", h_blynk_connected)):
        r.add_route("GET", f"/external/api/{path}", handler)
        r.add_route("POST", f"/external/api/{path}", handler)
    return app


# ----------------------------------------------------------------------------- CLI
def cmd_serve(a: argparse.Namespace) -> int:
    st = Store(a.db)
    if not st.one("SELECT id FROM users LIMIT 1"):
        LOG.warning("nenhum usuário: crie com  python3 venuelock.py --db %s create-user <nome> --admin", a.db)
    LOG.info("VENUE LOCK %s em http://%s:%d (db=%s)", VERSION, a.host, a.port, a.db)
    try:
        web.run_app(build_app(st, os.path.join(os.path.dirname(os.path.abspath(a.db)), "fw")), host=a.host, port=a.port, print=None, access_log=logging.getLogger("aiohttp.access"))
    except OSError as exc:
        LOG.error("falha ao abrir %s:%d: %s", a.host, a.port, exc)
        return 1
    return 0


def read_password(given: str | None) -> str:
    if given:
        return validate_pw(given)
    p1 = getpass.getpass("Senha: ")
    if p1 != getpass.getpass("Repita: "):
        raise ValueError("senhas não conferem")
    return validate_pw(p1)


def cmd_create_user(a: argparse.Namespace) -> int:
    name = a.username.strip().lower()
    if not USER_RE.match(name):
        raise ValueError("usuário: 3-32 caracteres a-z 0-9 _ . -")
    st = Store(a.db)
    try:
        if st.user_by_name(name):
            raise ValueError("usuário já existe")
        u = st.create_user(name, read_password(a.password), a.admin)
        print(f"usuário={u['username']} admin={bool(u['is_admin'])} secret={u['secret']}")
    finally:
        st.close()
    return 0


def cmd_reset_password(a: argparse.Namespace) -> int:
    st = Store(a.db)
    try:
        u = st.user_by_name(a.username.lower())
        if not u:
            raise ValueError("usuário não encontrado")
        st.x("UPDATE users SET pw_hash=? WHERE id=?", (hash_pw(read_password(a.password)), u["id"]))
        st.x("DELETE FROM sessions WHERE user_id=?", (u["id"],))
        print("senha redefinida; sessões encerradas")
    finally:
        st.close()
    return 0


def cmd_publish_fw(a: argparse.Namespace) -> int:
    with open(a.path, "rb") as f:
        data = f.read()
    st = Store(a.db)
    try:
        ver, md5 = store_firmware(st, os.path.join(os.path.dirname(os.path.abspath(a.db)), "fw"), data)
    finally:
        st.close()
    st = Store(a.db)
    try:
        stage = st.one("SELECT stage FROM firmware WHERE version=?", (ver,))["stage"]
    finally:
        st.close()
    if stage == "teste":
        print(f"firmware {ver} publicado EM TESTE ({len(data)} bytes, md5 {md5}): só os dispositivos de teste "
              f"atualizam agora. Confira e depois toque em 'Liberar para todos' (app -> Conta -> Firmware).")
    else:
        print(f"firmware {ver} publicado ({len(data)} bytes, md5 {md5}); os ESPs online atualizam em até 1 minuto")
    return 0


def cmd_fw_known(a: argparse.Namespace) -> int:
    st = Store(a.db)
    try:
        return 0 if st.one("SELECT version FROM firmware WHERE version=?", (a.ver,)) else 1
    finally:
        st.close()


def cmd_fw_version(a: argparse.Namespace) -> int:
    st = Store(a.db)
    try:
        fw = published_fw(st)
    finally:
        st.close()
    print(fw["version"] if fw else "")
    return 0


def cmd_list(a: argparse.Namespace) -> int:
    st = Store(a.db)
    try:
        rows = st.q("SELECT d.id, u.username, d.uuid, d.name, d.policy, d.armed, d.ip, d.last_seen, d.pin "
                    "FROM devices d JOIN users u ON u.id=d.user_id ORDER BY u.username, d.name")
    finally:
        st.close()
    print(f"{'ID':>4} {'CONTA':<12} {'UUID':<20} {'NOME':<20} {'QUEDA':<8} {'ARM':>3} {'IP':<15} {'VISTO':<19} PIN")
    for r in rows:
        seen = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["last_seen"])) if r["last_seen"] else "-"
        print(f"{r['id']:>4} {r['username']:<12} {r['uuid']:<20} {r['name'][:20]:<20} {r['policy']:<8} "
              f"{r['armed']:>3} {r['ip'] or '-':<15} {seen:<19} {r['pin']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="venuelock", description="VENUE LOCK - servidor")
    p.add_argument("--db", default=os.environ.get("VENUELOCK_DB", "venuelock.db"))
    p.add_argument("-v", "--verbose", action="count", default=0)
    p.add_argument("--log-json", action="store_true")
    p.add_argument("--version", action="version", version=VERSION)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--host", default=os.environ.get("VENUELOCK_HOST", "127.0.0.1"))
    s.add_argument("--port", type=int, default=int(os.environ.get("VENUELOCK_PORT", "8080")))
    s.set_defaults(fn=cmd_serve)
    c = sub.add_parser("create-user")
    c.add_argument("username")
    c.add_argument("--admin", action="store_true")
    c.add_argument("--password", help="omita para digitar sem eco")
    c.set_defaults(fn=cmd_create_user)
    r = sub.add_parser("reset-password")
    r.add_argument("username")
    r.add_argument("--password")
    r.set_defaults(fn=cmd_reset_password)
    sub.add_parser("list").set_defaults(fn=cmd_list)
    pf = sub.add_parser("publish-fw", help="publica um .bin do VENUE Lock")
    pf.add_argument("path")
    pf.set_defaults(fn=cmd_publish_fw)
    sub.add_parser("fw-version", help="versão de firmware publicada").set_defaults(fn=cmd_fw_version)
    fk = sub.add_parser("fw-known", help="sai com 0 se a versão já foi compilada/publicada antes")
    fk.add_argument("ver")
    fk.set_defaults(fn=cmd_fw_known)
    a = p.parse_args(argv)
    setup_logging(a.verbose, a.log_json)
    try:
        return a.fn(a)
    except ValueError as exc:
        LOG.error("%s", exc)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
