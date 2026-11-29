"""The MQTT link of event publishing (3.9, docs/design/EVENT-PUBLISHING.md §8, §10).

Phase 1 of §18: the transport, its supervisor and the hold gate (retained `status` with its Last
Will, `events/test`). Phase 2: the retained **snapshot** (`mqttevents.build`, QoS 1, Message Expiry =
the 180 s lease) right after status and then on change (≤ 1/s, ≤ 1/5 s above 64 KiB) and every 60 s;
the lineage commit before the first connect; the **retirement handoff** (§11.3) run as its own
operation before the new route connects. The events queue arrives in phase 3.

- **One supervisor task** (`Link._run`) owns the state machine; routes and saves only send it a
  wake-up (`kick`). Every connection attempt is a new `_PinnedClient` with a new **generation**: the
  old client and its in-flight QoS 1 state are discarded, so paho never replays across reconnects,
  and a callback of another generation is ignored (§8.3).
- **One connect worker** (`threading.Thread(daemon=True, name="mqtt-connect")`) runs the blocking
  part of an attempt — getaddrinfo, the address policy on every candidate, TCP to the validated
  numeric address, the TLS handshake — inside the attempt's 15 s deadline. A worker still busy at
  the deadline marks the attempt abandoned (it closes its own late socket, never hands it over) and
  no new attempt starts until it returns (§10.2).
- **Pinned dial, one TLS owner: paho** (T-M1). The hook returns a plain TCP socket to the pinned
  address; paho's own `_create_socket()` wraps it once in `_ssl_wrap_socket()` with
  `server_hostname` = the configured name. CONNECT (the only packet with credentials) is queued by
  `reconnect()` on the loop, after the verified handshake. `tests/mqtt_link_test.py` pins each of
  these paho 2.2.0 behaviours.
- `mqtts://` only, verification always on, an optional CA bundle that REPLACES the system store
  (§10.3); the broker address policy before every connect (§10.4); CONNACK capability checks and
  PUBACK reason codes, one in-flight slot reserved for status / snapshot, a 30 s PUBACK deadline
  (§8.1, §8.3); the collision latch persisted per route (§8.2); the clean stop (offline + PUBACK,
  else DISCONNECT 0x04).

INV-15 (docs/design/INVARIANTS.md): `_may_connect()` is consulted before ANY socket is opened, on
every path (supervisor, test, reconnect); a held instance never connects, not even for a test.
"""
from __future__ import annotations

import asyncio
import collections
import hashlib
import contextlib
import functools
import ipaddress
import json
import logging
import os
import queue
import random
import re
import socket
import ssl
import stat
import threading
import time
import unicodedata
import urllib.parse
from dataclasses import dataclass, field

import paho.mqtt.client as paho
from cryptography import x509
from paho.mqtt.packettypes import PacketTypes
from paho.mqtt.properties import Properties
from paho.mqtt.reasoncodes import ReasonCode

from . import config, db, mqttevents, mqtthold, mqttqueue, security

log = logging.getLogger("webterm")

PAHO_VERSION = "2.2.0"               # tests/mqtt_link_test.py: contractul privat e fixat pe versiunea asta
DEFAULT_PORT = 8883
CONNECT_DEADLINE = 15.0              # DNS + TCP + TLS + CONNACK (§10.2)
PUBACK_DEADLINE = 30.0               # §8.3
KEEPALIVE = 30
MAX_PACKET_IN = 16 * 1024            # Maximum Packet Size anunţat în CONNECT (§8.1)
INFLIGHT_MAX = 20
BACKOFF_CAP = 300.0
BACKOFF_RESET = 60.0
TAKEOVER_WINDOW = 600.0
TAKEOVER_LIMIT = 3
STOP_WAIT = 3.0
TEST_WAIT = 5.0
TEST_INTERVAL = 5.0
STUCK_WARN = 60.0
CERT_WARN_DAYS = 30
STATUS_MAX = 1024
EVENT_MAX = 4096
SNAPSHOT_MAX = mqttevents.SNAPSHOT_MAX
RETIRE_WAIT = 5.0                    # §11.3: ≤ 5 s pentru PUBACK-urile snapshot-ului retras + status
EVENT_EXPIRY = 86400
# CONNACK care nu se repară singur (§8.1): direct la 5 min + alerts.mqtt critical
PERMANENT_CONNACK = frozenset({0x85, 0x86, 0x87, 0x8C})
PERMANENT_ERRORS = frozenset({"managed_missing", "managed_moved", "connack_refused", "tls_verify", "address_refused", "broker_retain", "broker_qos",
                              "broker_limit", "config_invalid", "credentials_missing", "lineage_failed"})

_PREFIX_RE = re.compile(r"^[a-z0-9_-]{1,32}(/[a-z0-9_-]{1,32}){0,2}$")
_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_NAME_DROP = re.compile(r"[^A-Za-z0-9 ._:@/+-]")
_PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+?)-----END CERTIFICATE-----")
CA_MAX = 64 * 1024
CA_BLOCKS_MAX = 16
URL_MAX = 255
USERNAME_MAX = 128
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_THIS_NET = ipaddress.ip_network("0.0.0.0/8")
_EXPLICIT_REFUSED = frozenset({ipaddress.ip_address("fd00:ec2::254"), ipaddress.ip_address("255.255.255.255")})


class LinkError(Exception):
    """A refused configuration or operation; `code` is an i18n error code (`err.<code>`), mapped to
    an ApiError by mqtt_api with the code written there as a literal."""

    def __init__(self, status: int, code: str, detail: str):
        super().__init__(detail)
        self.status, self.code, self.detail = status, code, detail


# ── validation (save and env share it, §11.1) ──────────────────────────────


def parse_url(url: str) -> tuple:
    """`mqtts://host[:port]` → (host, port). No userinfo, path, query or fragment; ≤ 255."""
    url = (url or "").strip()
    if not url or len(url) > URL_MAX or any(ord(c) < 33 or ord(c) == 127 for c in url):
        raise LinkError(400, "settings.mqttUrlInvalid", "the broker URL must be mqtts://host[:port]")
    scheme = url.split(":", 1)[0].lower()
    if scheme in ("mqtt", "tcp", "ws", "wss"):
        raise LinkError(400, "settings.mqttTlsRequired", "only mqtts:// is supported (TLS with verification)")
    if scheme != "mqtts":
        raise LinkError(400, "settings.mqttUrlInvalid", "the broker URL must be mqtts://host[:port]")
    u = urllib.parse.urlsplit(url)
    try:
        port = u.port
    except ValueError:
        port = -1
    netloc = u.netloc
    if ("@" in netloc or u.path not in ("",) or u.query or u.fragment or "?" in url or "#" in url
            or port == -1 or port == 0):
        raise LinkError(400, "settings.mqttUrlInvalid", "the broker URL must be mqtts://host[:port]")
    host = (u.hostname or "").lower()
    if not host or "%" in netloc:
        raise LinkError(400, "settings.mqttUrlInvalid", "the broker URL must be mqtts://host[:port]")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if len(host) > 253 or not all(_LABEL_RE.match(lab) for lab in host.split(".")):
            raise LinkError(400, "settings.mqttUrlInvalid", "the broker host is not a valid name") from None
    return host, (port or DEFAULT_PORT)


def validate_username(v: str) -> str:
    v = v or ""
    if len(v) > USERNAME_MAX or any(unicodedata.category(c).startswith("C") for c in v):
        raise LinkError(400, "settings.mqttUsernameInvalid", "the username is too long or has control characters")
    return v


def validate_prefix(v: str) -> str:
    v = (v or "").strip() or "evershell"
    if not _PREFIX_RE.match(v):
        raise LinkError(400, "settings.mqttPrefixInvalid", "the prefix is 1-3 segments of a-z 0-9 _ -")
    return v


def clean_name(v: str) -> str:
    """The `name` field kind (§5.2): cut to 256, characters outside the set dropped, ≤ 64."""
    return _NAME_DROP.sub("", (v or "")[:256])[:64]


def validate_ca(pem: str) -> str:
    """'' (system store) or 1–16 PEM CERTIFICATE blocks and nothing else, ≤ 64 KiB (§10.3)."""
    if len((pem or "").encode("utf-8", "replace")) > CA_MAX:
        raise LinkError(400, "settings.mqttCaInvalid", "the CA bundle is larger than 64 KiB")
    pem = (pem or "").strip()
    if not pem:
        return ""
    blocks = _PEM_RE.findall(pem)
    rest = _PEM_RE.sub("", pem)
    if not blocks or len(blocks) > CA_BLOCKS_MAX or rest.strip():
        raise LinkError(400, "settings.mqttCaInvalid", "the CA bundle must hold 1-16 PEM certificates and nothing else")
    try:
        for b in blocks:
            x509.load_pem_x509_certificate(("-----BEGIN CERTIFICATE-----\n%s-----END CERTIFICATE-----\n" % b).encode())
        tls_context(pem)
    except (ValueError, ssl.SSLError):
        raise LinkError(400, "settings.mqttCaInvalid", "the CA bundle holds an invalid certificate") from None
    return pem + "\n"


def tls_context(ca_pem: str = "") -> ssl.SSLContext:
    """CERT_REQUIRED + check_hostname + TLS ≥ 1.2; the CA bundle REPLACES the system store."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    if ca_pem:
        ctx.load_verify_locations(cadata=ca_pem)
    else:
        ctx.load_default_certs()
    return ctx


def address_refused(addr: str, scope_id: int = 0) -> str:
    """'' when the broker may be dialled at `addr`, else the refused class (§10.4). Embedded IPv4
    (mapped, 6to4, NAT64, Teredo, compatible) is classified too; the dialled address is never
    rewritten, so a valid NAT64 endpoint stays usable."""
    if scope_id or "%" in (addr or ""):
        return "scoped"
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return "invalid"
    cands = [ip]
    if ip.version == 6:
        if ip.ipv4_mapped:
            cands.append(ip.ipv4_mapped)
        if ip.sixtofour:
            cands.append(ip.sixtofour)
        if ip.teredo:
            cands.extend(ip.teredo)
        if ip in _NAT64:
            cands.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
        if int(ip) >> 32 == 0 and int(ip) > 1:          # ::a.b.c.d (IPv4-compatible, depreciat)
            cands.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    for c in cands:
        if c in _EXPLICIT_REFUSED:
            return "metadata" if c.version == 6 else "broadcast"
        if c.is_loopback:
            return "loopback"
        if c.is_link_local:
            return "link_local"
        if c.is_unspecified or (c.version == 4 and c in _THIS_NET):
            return "unspecified"
        if c.is_multicast:
            return "multicast"
    return ""


async def check_resolves_allowed(host: str, port: int) -> None:
    """At save: when the name resolves, every candidate must pass the policy (§10.4)."""
    try:
        infos = await asyncio.wait_for(asyncio.to_thread(_getaddrinfo, host, port), 5.0)
    except (OSError, asyncio.TimeoutError, UnicodeError):
        return                                   # nu se rezolvă acum: se verifică la fiecare conectare
    for fam, _t, _p, _c, sa in infos:
        if fam not in (socket.AF_INET, socket.AF_INET6):
            continue
        if address_refused(sa[0], sa[3] if fam == socket.AF_INET6 else 0):
            raise LinkError(400, "settings.mqttAddressRefused",
                            "the broker address is loopback, link-local, multicast or otherwise refused")


def _getaddrinfo(host, port):
    return socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)


# ── the route (§11.1) ────────────────────────────────────────────────────────


@dataclass
class Route:
    rev: int
    enabled: bool
    source: str
    url: str
    host: str
    port: int
    username: str
    password_encrypted: str | None
    ca_pem: str
    prefix: str
    name: str
    collision_rev: int | None
    env: bool = False
    password_file: str = ""
    env_password: bool = False
    managed: bool = False
    managed_error: str = ""               # "" | managed_missing | managed_moved: nicio conexiune
    managed_dest: str = ""

    def latched(self) -> bool:
        return self.collision_rev is not None and self.collision_rev == self.rev


ENV = {"route": None, "error": "", "present": False, "password_in_env": False}


def _env(name: str) -> str:
    return (os.environ.get(name) or "").strip()


def load_env() -> None:
    """WEBTERM_MQTT_* validated at boot by the save's functions (§11.1); an invalid value is not
    used (ENV["error"] → alerts.mqtt critical). The password is never kept here: `_FILE` is re-read
    at each connect, the variable itself read at connect."""
    # review L9: WEBTERM_MQTT_PASSWORD (nu _FILE) stă în Config.Env, citibil prin docker-socket-proxy
    ENV.update(route=None, error="", present=False, password_in_env=bool(_env("WEBTERM_MQTT_PASSWORD")))
    names = ("ENABLED", "URL", "USERNAME", "PASSWORD", "PASSWORD_FILE", "CA_FILE", "PREFIX", "NAME")
    if not any(_env("WEBTERM_MQTT_" + n) for n in names):
        return
    ENV["present"] = True
    try:
        url = _env("WEBTERM_MQTT_URL")
        host, port = parse_url(url)
        ca = ""
        if _env("WEBTERM_MQTT_CA_FILE"):
            try:
                with open(_env("WEBTERM_MQTT_CA_FILE"), "rb") as f:
                    raw = f.read(CA_MAX + 1)
            except OSError:
                raise LinkError(400, "settings.mqttCaInvalid", "WEBTERM_MQTT_CA_FILE cannot be read") from None
            ca = validate_ca(raw.decode("utf-8", "replace"))
        ENV["route"] = Route(rev=0, enabled=_env("WEBTERM_MQTT_ENABLED").lower() in ("1", "true", "yes", "on"),
                             source="stored", url=url, host=host, port=port,
                             username=validate_username(_env("WEBTERM_MQTT_USERNAME")), password_encrypted=None,
                             ca_pem=ca, prefix=validate_prefix(_env("WEBTERM_MQTT_PREFIX")),
                             name=clean_name(_env("WEBTERM_MQTT_NAME")), collision_rev=None, env=True,
                             password_file=_env("WEBTERM_MQTT_PASSWORD_FILE"),
                             env_password=bool(_env("WEBTERM_MQTT_PASSWORD")))
    except LinkError as e:
        ENV["error"] = e.code
        log.error("mqtt: the WEBTERM_MQTT_* configuration is invalid (%s); it is not used", e.code)


K_ENV_COLLISION = "mqtt_env_collision"


def env_digest(r: Route) -> str:
    """Zăvorul de coliziune al rutei din env e legat de VALORILE ei (L5): altă destinaţie sau alte
    credenţiale în env = o rută nouă, zăvorul vechi nu se mai aplică."""
    raw = json.dumps([r.url, r.username, r.prefix, r.ca_pem, r.password_file, r.env_password], sort_keys=True)
    return hashlib.sha256(raw.encode()).hexdigest()[:32]
K_CLEAN_STOP = "mqtt_clean_stop"


# ── the managed source (§11.1, §14.3) ────────────────────────────────────────
# Fişierele scrise de `app.admin mqtt-provision` (install.sh / deploy.sh --with-mqtt) în
# secrets/mqtt-client/, montate read-only aici. Salvarea „use the bundled broker" NU copiază
# valorile: fiecare conectare le recitește, deci o rotație (--rotate) schimbă credențialul folosit
# și după ce un Owner a pornit publicarea. Un director gol / lipsă = nicio sursă gestionată.
MANAGED_DIR = "/run/webterm-mqtt"
MANAGED_FILES = ("url", "username", "password", "ca.pem", "id")
_MANAGED_CAP = {"url": URL_MAX + 2, "username": USERNAME_MAX + 2, "password": 4097, "ca.pem": CA_MAX, "id": 64}


def _read_managed(name: str) -> str:
    """One managed file: O_NOFOLLOW, a regular file, bounded. Raises OSError/ValueError."""
    fd = os.open(os.path.join(MANAGED_DIR, name), os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("not a regular file")
        cap = _MANAGED_CAP[name]
        chunks, n = [], 0
        while n <= cap:
            b = os.read(fd, cap + 1 - n)
            if not b:
                break
            chunks.append(b)
            n += len(b)
        if n > cap:
            raise ValueError("too large")
        return b"".join(chunks).decode("utf-8").strip()
    finally:
        os.close(fd)


def managed_present() -> bool:
    """Settings offers "use the bundled broker" only when the provisioned files are there."""
    try:
        return os.path.isfile(os.path.join(MANAGED_DIR, "url"))
    except OSError:
        return False


def managed_dest_of(host: str, port: int) -> str:
    return "%s:%d" % (host, port)


def read_managed(with_password: bool = False) -> dict:
    """INV-15 (docs/design/INVARIANTS.md): the managed source is re-read at every connect, never copied.
    The managed values, validated like a save. Raises LinkError `settings.mqttManagedMissing`
    for a missing, unreadable or invalid file (fail closed: no connection, alerts.mqtt critical).
    The password is read only when asked for (the connect that uses it, or a handoff freezing it)."""
    try:
        url = _read_managed("url")
        host, port = parse_url(url)
        username = validate_username(_read_managed("username"))
        ca = validate_ca(_read_managed("ca.pem"))
        mqtt_id = _read_managed("id").lower()
        if not mqtthold.valid_mqtt_id(mqtt_id):
            raise ValueError("id")
        out = {"url": url, "host": host, "port": port, "username": username, "ca_pem": ca, "id": mqtt_id,
               "dest": managed_dest_of(host, port)}
        if with_password:
            out["password"] = _read_managed("password")
        return out
    except (OSError, ValueError, UnicodeDecodeError, LinkError):
        raise LinkError(409, "settings.mqttManagedMissing",
                        "the bundled broker's client files are missing or invalid") from None


def managed_public() -> dict:
    """What Settings shows of the managed source: never the password, only that it is set."""
    if not managed_present():
        return {"present": False}
    try:
        m = read_managed()
    except LinkError:
        return {"present": True, "valid": False}
    try:
        has_pw = bool(_read_managed("password"))
    except (OSError, ValueError, UnicodeDecodeError):
        has_pw = False
    return {"present": True, "valid": True, "url": m["url"], "username": m["username"], "has_password": has_pw,
            "has_ca": bool(m["ca_pem"]), "id": m["id"]}


async def load_route() -> Route | None:
    """Settings win over env as a whole (§11.1): with a row, only the row; without one, env."""
    row = await db.fetchone("SELECT * FROM mqtt_broker WHERE id=1")
    if row is not None and row["source"] == "managed":
        # INV-15 (docs/design/INVARIANTS.md): §11.1: sursa gestionată se recitește la fiecare decizie; o destinație din fișiere diferită
        # de cea salvată (`managed_dest`) e o MUTARE, nu o schimbare de credențiale: nicio conexiune
        # până când un Owner resalvează sursa (§11.3, `managed_moved`)
        base = dict(rev=int(row["rev"]), enabled=bool(row["enabled"]), source="managed",
                    password_encrypted=None, prefix=row["prefix"] or "evershell", name=row["name"] or "",
                    collision_rev=row["collision_rev"], managed=True, managed_dest=row["managed_dest"] or "",
                    password_file=os.path.join(MANAGED_DIR, "password"))
        try:
            m = read_managed()
        except LinkError:
            return Route(url="", host="", port=0, username="", ca_pem="", managed_error="managed_missing", **base)
        err = "" if m["dest"] == base["managed_dest"] else "managed_moved"
        return Route(url=m["url"], host=m["host"], port=m["port"], username=m["username"], ca_pem=m["ca_pem"],
                     managed_error=err, **base)
    if row is not None:
        try:
            host, port = parse_url(row["url"])
        except LinkError:
            host, port = "", 0
        return Route(rev=int(row["rev"]), enabled=bool(row["enabled"]) and bool(host), source=row["source"],
                     url=row["url"], host=host, port=port, username=row["username"] or "",
                     password_encrypted=row["password_encrypted"], ca_pem=row["ca_pem"] or "",
                     prefix=row["prefix"] or "evershell", name=row["name"] or "", collision_rev=row["collision_rev"])
    r = ENV["route"]
    if r is None:
        return None
    latch = await db.get_setting(K_ENV_COLLISION)
    return Route(**{**r.__dict__, "collision_rev": 0 if latch and latch == env_digest(r) else None})


def _password_of(route: Route) -> str | None:
    """The credential, decrypted only for the connect that uses it. None = configured but missing."""
    if route.managed:
        # INV-15 (docs/design/INVARIANTS.md): recitit la FIECARE conectare (§11.1): rotația schimbă credențialul folosit
        try:
            return _read_managed("password")
        except (OSError, ValueError, UnicodeDecodeError):
            return None
    if route.env:
        if route.env_password:
            return _env("WEBTERM_MQTT_PASSWORD")
        if route.password_file:
            try:
                with open(route.password_file, "rb") as f:
                    return f.read(4097).decode("utf-8").strip()
            except (OSError, UnicodeDecodeError):
                return None
        return ""
    if not route.password_encrypted:
        return ""
    try:
        return security.decrypt_secret(route.password_encrypted)
    except Exception:                             # noqa: BLE001 — fără detaliu (nicio valoare în log)
        return None


# ── the gate ─────────────────────────────────────────────────────────────────


def _may_connect() -> tuple:
    """INV-15 (docs/design/INVARIANTS.md): the ONE gate before any socket to a broker. The hold must
    have been derived in this process and must not be in force; there is no bypass, tests included."""
    st = mqtthold.STATE
    if not st.get("derived"):
        return False, "not_derived"
    if st.get("held"):
        return False, "held"
    return True, ""


# ── packets ──────────────────────────────────────────────────────────────────


def _varint_len(n: int) -> int:
    k = 1
    while n >= 128:
        n //= 128
        k += 1
    return k


def publish_packet_size(topic: str, payload: bytes, props: Properties | None) -> int:
    """The whole encoded PUBLISH (QoS 1): fixed header, topic, packet id, properties, payload (§10.2)."""
    pp = props.pack() if props is not None else b"\x00"
    rem = 2 + len(topic.encode("utf-8")) + 2 + len(pp) + len(payload)
    return 1 + _varint_len(rem) + rem


def canon(doc) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


ulid = mqttqueue.ulid                   # o singură sursă pentru `eid` (§5.1)


def topic(prefix: str, mqtt_id: str, *rest: str) -> str:
    t = "/".join((prefix, mqtt_id) + rest)
    if len(t.encode()) > 256 or any(c in t for c in "+#$\x00"):
        raise ValueError("topic outside the grammar")
    return t


def status_payload(mqtt_id: str, status: str, since: int = 0, name: str = "", reason: str = "") -> bytes:
    doc = {"v": 1, "src": mqtt_id, "type": "status", "status": status}
    if status == "online":
        doc.update(since=int(since), ts=int(time.time() * 1000), version=config.GATEWAY_VERSION, name=name)
    else:
        doc["reason"] = reason
        if reason != "lwt":
            doc["ts"] = int(time.time() * 1000)
    return canon(doc)


def will_payload(mqtt_id: str) -> bytes:
    # built once per connection: no name, no ts (§5.1)
    return canon({"v": 1, "src": mqtt_id, "type": "status", "status": "offline", "reason": "lwt"})


def test_payload(mqtt_id: str, user_id: int = 0) -> bytes:
    # §6.2: `test` carries `user_id` (who pressed Test publish); the golden fixture event-test.json
    return canon({"v": 1, "src": mqtt_id, "type": "event", "eid": ulid(), "kind": "test", "group": "system",
                  "severity": "info", "ts": int(time.time() * 1000), "title": "Test event", "link": "",
                  "fields": {"user_id": int(user_id or 0)}})


def _rc(v) -> int:
    try:
        return int(getattr(v, "value", v))
    except (TypeError, ValueError):
        return 0x80


# ── the pinned client (§10.2) ────────────────────────────────────────────────


class _PinnedClient(paho.Client):
    """One per attempt. The worker calls `_wt_build()`; the loop calls `reconnect()`."""

    def __init__(self, client_id: str, gen: int):
        super().__init__(callback_api_version=paho.CallbackAPIVersion.VERSION2, client_id=client_id,
                         protocol=paho.MQTTv5, transport="tcp", reconnect_on_failure=False)
        self.wt_gen = gen
        self.wt_dial = None                       # (family, numeric sockaddr) validat de worker
        self.wt_deadline = 0.0
        self.wt_inbound_refused = False
        self.wt_raw = None
        self._wt_prebuilt = None

    def _get_proxy(self):
        # niciun proxy, niciodată (§10.2): override-ul de mai jos nici nu-l cheamă
        return None

    def _create_socket_connection(self):
        """A plain TCP socket to the validated numeric address (no lookup, no proxy)."""
        fam, sa = self.wt_dial
        s = socket.socket(fam, socket.SOCK_STREAM)
        self.wt_raw = s
        try:
            s.settimeout(max(0.05, self.wt_deadline - time.monotonic()))
            s.connect(sa)
        except BaseException:
            s.close()
            raise
        # handshake-ul TLS primeşte restul termenului, nu termenul de la început
        self._connect_timeout = max(0.05, self.wt_deadline - time.monotonic())
        return s

    def _wt_build(self, deadline: float):
        """Worker: paho's own _create_socket() → our TCP hook → _ssl_wrap_socket() once."""
        self.wt_deadline = deadline
        # Atributul paho (`_connect_timeout`), nu proprietatea publică: setter-ul `connect_timeout`
        # refuză după connect_async() (starea CONNECT_ASYNC nu e „închisă”). Contractul din
        # tests/mqtt_link_test.py fixează că _ssl_wrap_socket foloseşte exact atributul ăsta.
        self._connect_timeout = max(0.05, deadline - time.monotonic())
        # Termen TOTAL (L2): settimeout limitează fiecare recv al handshake-ului, nu suma lor; la termen
        # un ceas de gardă închide socketul brut (shutdown deblochează orice citire în curs).
        self.wt_raw = None
        timer = threading.Timer(max(0.0, deadline - time.monotonic()), self._wt_watchdog)
        timer.daemon = True
        timer.start()
        try:
            out = paho.Client._create_socket(self)
        finally:
            timer.cancel()
        if time.monotonic() > deadline:
            out.close()
            raise TimeoutError("the attempt deadline passed during the handshake")
        return out

    def _wt_watchdog(self):
        s = self.wt_raw
        if s is not None:
            with contextlib.suppress(OSError):
                s.shutdown(socket.SHUT_RDWR)

    def _create_socket(self):
        """Loop (inside reconnect()): the socket the worker verified, exactly once."""
        s, self._wt_prebuilt = self._wt_prebuilt, None
        if s is None:
            raise ConnectionError("no verified socket for this attempt")
        return s

    def _sock_recv(self, bufsize: int) -> bytes:
        # Garda de recepţie (§10.2): paho 2.2.0 NU aplică Maximum Packet Size la intrare şi citeşte
        # restul pachetului cu _sock_recv(remaining_length) — o cerere peste plafon = un pachet anunţat
        # peste 16 KiB → închidem conexiunea (OSError → MQTT_ERR_CONN_LOST) înainte de a aloca ceva.
        # pachetul ÎNTREG (L3): antetul fix (1 + lungimea varint) + restul cerut acum
        if 1 + _varint_len(bufsize) + bufsize > MAX_PACKET_IN:
            self.wt_inbound_refused = True
            raise OSError("inbound packet over the announced Maximum Packet Size")
        return super()._sock_recv(bufsize)


# ── the connect worker (§10.2) ───────────────────────────────────────────────


class _Attempt:
    def __init__(self, client: _PinnedClient, host: str, port: int, deadline: float, loop, fut):
        self.client, self.host, self.port, self.deadline = client, host, port, deadline
        self.loop, self.fut = loop, fut
        self.abandoned = False
        self.sock = None


class _Refusal(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class ConnectWorker:
    """One daemon thread, one attempt at a time. `busy_since` is set while an attempt runs."""

    def __init__(self):
        self.lock = threading.Lock()             # predarea socketului ↔ marcarea abandonului
        self._q: queue.Queue = queue.Queue()
        self._thread = None
        self.busy_since = None
        self.sockets_opened = 0                   # pentru teste: câte socketuri TCP a deschis worker-ul

    @property
    def busy(self) -> bool:
        return self.busy_since is not None

    def submit(self, a: _Attempt) -> None:
        if self.busy:
            raise RuntimeError("the connect worker is still busy")
        if self._thread is None or not self._thread.is_alive():
            self._thread = threading.Thread(target=self._loop, daemon=True, name="mqtt-connect")
            self._thread.start()
        self.busy_since = time.monotonic()
        self._q.put(a)

    def _loop(self):
        while True:
            a = self._q.get()
            try:
                self._do(a)
            except BaseException:                 # noqa: BLE001 — worker-ul nu moare niciodată
                pass
            finally:
                self.busy_since = None

    def _post(self, a: _Attempt, result) -> None:
        def done():
            if not a.fut.done():
                a.fut.set_result(result)
        try:
            a.loop.call_soon_threadsafe(done)
        except RuntimeError:
            pass                                  # bucla s-a închis (ieşirea procesului)

    def _do(self, a: _Attempt) -> None:
        sock = None
        try:
            try:
                infos = _getaddrinfo(a.host, a.port)
            except (OSError, UnicodeError):
                raise _Refusal("dns") from None
            targets = []
            for fam, _t, _p, _c, sa in infos:
                if fam not in (socket.AF_INET, socket.AF_INET6):
                    continue
                if address_refused(sa[0], sa[3] if fam == socket.AF_INET6 else 0):
                    raise _Refusal("address_refused")       # tot răspunsul e refuzat
                t = (fam, (sa[0], sa[1]) if fam == socket.AF_INET else (sa[0], sa[1], 0, 0))
                if t not in targets:
                    targets.append(t)
            if not targets:
                raise _Refusal("dns")
            last = "connect"
            for t in targets:
                if time.monotonic() >= a.deadline:
                    raise _Refusal("timeout")
                a.client.wt_dial = t
                self.sockets_opened += 1
                try:
                    sock = a.client._wt_build(a.deadline)
                    break
                except ssl.SSLCertVerificationError:
                    raise _Refusal("tls_verify") from None
                except ssl.CertificateError:
                    raise _Refusal("tls_verify") from None
                except ValueError:
                    raise _Refusal("tls_verify") from None   # fără SNI cu check_hostname → refuz, nu neverificat
                except ssl.SSLError:
                    last = "tls"
                except (socket.timeout, TimeoutError):
                    last = "timeout"
                except OSError:
                    last = "connect"
            else:
                raise _Refusal(last)
            not_after = None
            try:
                cert = sock.getpeercert()
                if cert and cert.get("notAfter"):
                    not_after = ssl.cert_time_to_seconds(cert["notAfter"])
            except (ValueError, OSError):
                not_after = None
            with self.lock:
                if a.abandoned:
                    sock.close()                  # o încercare abandonată nu predă niciodată socketul
                    return
                a.sock = sock
            sock = None
            self._post(a, ("ok", not_after))
        except _Refusal as e:
            if sock is not None:
                sock.close()
            self._post(a, ("error", e.code))
        except BaseException:                     # noqa: BLE001
            if sock is not None:
                sock.close()
            self._post(a, ("error", "connect"))


# ── one connection generation ─────────────────────────────────────────────────


@dataclass
class _Conn:
    gen: int
    client: _PinnedClient
    route: Route
    mqtt_id: str
    sock: object = None
    connack: asyncio.Future | None = None
    closed: asyncio.Future | None = None
    ready: bool = False
    cap: int = 1
    max_packet: int = 256 * 1024
    inflight: dict = field(default_factory=dict)        # mid → (future, kind, t0)
    connected_at: float = 0.0
    connected_wall: int = 0
    close_reason: str = ""
    op_id: str = ""                                    # §11.3: generaţia unei retrageri (op_id, gen, mid)
    snap_fut: asyncio.Future | None = None             # PUBACK-ul snapshot-ului în zbor (cel mult unul)
    snap_wants: bool = False                           # §8.3: snapshot-ul e datorat şi aşteaptă un loc
    ev_tokens: float = mqttqueue.SEND_PER_S            # §9: evenimentele ≤ 2/s pe conexiune
    ev_at: float = 0.0


class Link:
    """The supervisor (§10.2). `LINK` is the process's one instance."""

    def __init__(self):
        self.worker = ConnectWorker()
        self._task = None
        self._wake = None
        self._stopping = False
        self._gen = 0
        self._conn: _Conn | None = None
        self._attempt: _Attempt | None = None
        self._takeovers: collections.deque = collections.deque(maxlen=16)
        self._takeover_route = None
        self._latch_unsaved = None
        self._latch_task = None
        self.progress_at = 0.0
        self._test_last: dict = {}
        self._backoff_n = 0
        self.state = "idle"
        self.route_rev = None
        self.last_error = ""
        self.last_error_at = 0.0
        self.down_since = None
        self.connected_since = 0
        self.cert_not_after = None
        self.status_refused = False
        self.connect_stuck = False
        self.prev_stop_unclean = False
        self.connect_paths = collections.Counter()   # teste: fiecare cale care a cerut o conexiune
        # §4.3 / §4.4: cadenţa snapshot-ului (pe proces; un snapshot nu se reîncearcă niciodată ca atare)
        self.snap = {"pub_at": 0.0, "built_at": 0.0, "digest": "", "size": 0, "seq": 0, "rc": None,
                     "acked_at": 0, "conditions": 0, "unknown": 0, "truncated": False}
        self.snapshot_refused = False
        self.snapshot_limit = False
        self.handoff_blocked = ""
        self.handoff_blocked_reason = ""
        self.handoff_last = {}
        self._ev = None

    # ── lifecycle ──
    async def start(self) -> None:
        load_env()
        prev = await db.get_setting(K_CLEAN_STOP)
        self.prev_stop_unclean = prev is not None and prev != "1"
        await db.set_setting(K_CLEAN_STOP, "0")
        self._ev = asyncio.Event()
        mqttqueue.Q.notify = self._ev.set
        try:
            # §9 `shutdown`: pierderile lăsate la oprirea curată de dinainte, doar pentru acelaşi id
            await mqttqueue.load_losses(await db.get_setting(mqtthold.K_ID) or "")
        except Exception as e:                    # noqa: BLE001
            log.warning("mqtt: the saved event losses could not be read (%s)", type(e).__name__)
        self._wake = asyncio.Event()
        self._stopping = False
        self._task = asyncio.create_task(self._run(), name="mqtt-link")

    def kick(self) -> None:
        if self._wake is not None:
            self._wake.set()

    async def stop(self) -> None:
        """Clean stop (§8.2): `offline, reason shutdown` + its PUBACK ≤ 3 s, then DISCONNECT 0x00;
        without that PUBACK, DISCONNECT 0x04 so the broker still publishes the Will."""
        self._stopping = True
        # întâi supervizorul (fără să închidă conexiunea: o anulare nu trece prin _drop), apoi
        # oprirea curată pe conexiunea care a rămas deschisă
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):     # noqa: BLE001
                pass
            self._task = None
        conn = self._conn
        if conn is not None and conn.ready and not conn.closed.done():
            end = time.monotonic() + STOP_WAIT
            # §8.2: evenimentele din coadă pleacă întâi (cel mult jumătate din cele 3 s), apoi
            # `offline, shutdown` cu ce a rămas
            await self._drain_events(conn, time.monotonic() + STOP_WAIT / 2)
            await self._clean_disconnect(conn, "shutdown", wait=max(0.2, end - time.monotonic()))
        if self._conn is not None:
            self._drop(self._conn, "shutdown")
        mqttqueue.Q.shutdown()
        try:
            await mqttqueue.save_losses(await db.get_setting(mqtthold.K_ID) or "")
        except Exception as e:                    # noqa: BLE001
            log.warning("mqtt: the event losses could not be saved (%s)", type(e).__name__)
        try:
            await db.set_setting(K_CLEAN_STOP, "1")
        except Exception:                         # noqa: BLE001 — oprirea nu cade pentru un marcaj
            pass

    # ── the state machine ──
    async def _run(self) -> None:
        while not self._stopping:
            self._wake.clear()
            self.progress_at = time.monotonic()
            try:
                delay = await self._step()
            except asyncio.CancelledError:
                raise
            except Exception as e:                # noqa: BLE001 — M2: supervizorul nu moare în tăcere
                # doar tipul: un mesaj de excepţie poate purta date (santinele, §13)
                log.error("mqtt: the supervisor step failed (%s); retrying", type(e).__name__)
                if self._conn is not None:
                    self._drop(self._conn, "internal")
                if self.down_since is None:
                    self.down_since = time.monotonic()
                self.state = "backoff"
                self._error("internal")
                delay = self._backoff()
            self.progress_at = time.monotonic()
            if self._stopping:
                break
            if delay is None:
                await self._wake.wait()
            else:
                try:
                    await asyncio.wait_for(self._wake.wait(), delay)
                except asyncio.TimeoutError:
                    pass

    async def _step(self):
        """One decision of the supervisor; returns how long to wait (None = until kicked)."""
        try:
            route = await load_route()
        except Exception:                         # noqa: BLE001
            self._error("config_invalid")
            return 5.0
        new_rev = (route.rev, env_digest(route) if route.env else "") if route else None
        if new_rev != self._takeover_route:
            # L5: preluările numărate pentru o rută veche nu se adună la cea nouă
            self._takeovers.clear()
            self._takeover_route = new_rev
        self.route_rev = route.rev if route else None
        await self._bind_queue(route, new_rev)
        # §11.3: o retragere în aşteptare rulează ÎNAINTEA rutei noi, chiar cu publicarea oprită
        try:
            h = await pending_handoff()
        except Exception:                         # noqa: BLE001 — fără să ştim, nimic nu se conectează
            self._error("config_invalid")
            return 5.0
        if h is not None:
            return await self._handoff_step(h, route)
        self.handoff_blocked = self.handoff_blocked_reason = ""
        if route is None or not route.enabled:
            self.state, self.down_since = "disabled", None
            return None
        ok, why = _may_connect()
        if not ok:
            self.state = "held"
            return None
        if route.managed_error:
            # §11.1 / §11.3: fișierele gestionate lipsesc sau numesc altă destinație → nicio conexiune
            self.state = "managed_error"
            self._error(route.managed_error)
            return BACKOFF_CAP if route.managed_error == "managed_moved" else 30.0
        if route.latched() or (self._latch_unsaved is not None and self._latch_unsaved == new_rev):
            # zăvorul persistat, sau (L5) unul care nu s-a putut scrie: tot coliziune (fail closed)
            self.state = "collision"
            return None
        if self.worker.busy:
            # o încercare abandonată încă blocată în worker: nicio încercare nouă până se întoarce
            self.state = "connect_stuck_wait"
            if time.monotonic() - (self.worker.busy_since or time.monotonic()) > STUCK_WARN:
                self.connect_stuck = True
            return 1.0
        self.connect_stuck = False
        if self.down_since is None:
            self.down_since = time.monotonic()
        mqtt_id = await db.get_setting(mqtthold.K_ID) or ""
        if not mqtt_id and route.env:
            # activarea din env (§11.4): id-ul se naşte la prima pornire, doar fără oprire (ensure_identity
            # refuză sub hold), cu legătura lui, prin scriitorul FULL
            try:
                mqtt_id = await mqtthold.ensure_identity()
            except mqtthold.HoldError:
                self.state = "held"
                return None
            except Exception:                     # noqa: BLE001 — fără identitate durabilă, nicio conexiune
                self._error("config_invalid")
                return BACKOFF_CAP
        if not mqtthold.valid_mqtt_id(mqtt_id):
            self._error("config_invalid")
            return BACKOFF_CAP
        ok, delay = await self._lineage()
        if not ok:
            return delay
        conn = await self._connect(route, mqtt_id, path="supervisor")
        if conn is None:
            return self._backoff()
        await self._session(conn)
        return 0.0 if self._stopping else self._backoff()

    async def _bind_queue(self, route, new_rev) -> None:
        """§9: the event queue follows this decision: a destination move drops it (`route_changed`),
        nothing is queued while disabled, held or in collision."""
        q = mqttqueue.Q
        if route is None or not route.enabled:
            q.bind(None, "disabled")
            return
        if not _may_connect()[0]:
            q.bind(None, "held")
            return
        if route.latched() or (self._latch_unsaved is not None and self._latch_unsaved == new_rev):
            q.bind(None, "collision")
            return
        if route.managed_error == "managed_moved":
            # §11.3: o destinație gestionată mutată = o mutare: coada legată de cea veche se aruncă
            if q.q:
                q.drop_all("route_changed")
            q.bind(None, "held")
            return
        if route.managed_error:
            q.bind(None, "held")
            return
        mqtt_id = await db.get_setting(mqtthold.K_ID) or ""
        q.bind((route.host, route.port, route.prefix, mqtt_id), "open")

    async def _lineage(self) -> tuple:
        """§4.2: the new incarnation, committed FULL before the first connect of this process.
        (True, _) = go on; (False, delay) = no connection (held, or the commit failed)."""
        try:
            await mqttevents.ensure_incarnation()
        except mqtthold.HoldError:
            self.state = "held"
            return False, None
        except Exception as e:                    # noqa: BLE001
            log.error("mqtt: the incarnation could not be committed (%s); no connection", type(e).__name__)
            self._error("lineage_failed")
            return False, BACKOFF_CAP
        return True, None

    # ── the retirement handoff (§11.3) ──
    async def _handoff_step(self, h, route=None):
        # INV-15 (docs/design/INVARIANTS.md): o retragere trece prin aceeaşi poartă; niciuna sub oprire
        # sau sub alt id de deployment; rezultatul + ştergerea credenţialelor se comit FULL înaintea rutei noi
        ok, _why = _may_connect()
        if not ok:
            # sub oprire nicio retragere nu rulează; decizia o pune în carantină (§12.2)
            self.state = "held"
            return None
        cur_id = await db.get_setting(mqtthold.K_ID) or ""
        if h["mqtt_id"] != cur_id or not mqtthold.valid_mqtt_id(cur_id):
            # T-H3: o retragere creată sub alt id de deployment nu rulează niciodată; nici ruta nouă
            self.state, self.handoff_blocked, self.handoff_blocked_reason = "handoff_blocked", h["op_id"], "foreign_id"
            return None
        if route is not None and (route.latched() or (self._latch_unsaved is not None and self._latch_unsaved == (
                route.rev, env_digest(route) if route.env else ""))):
            # L2: sub zăvorul de coliziune nicio conexiune, nici pentru o retragere (acelaşi client id)
            self.state, self.handoff_blocked, self.handoff_blocked_reason = "handoff_blocked", h["op_id"], "collision"
            return None
        if self.worker.busy:
            self.state = "connect_stuck_wait"
            return 1.0
        ok, delay = await self._lineage()
        if not ok:
            return delay
        result, code = await self._retire(h)
        try:
            async with mqtthold.WRITER.lock:
                # pasul 2: rezultatul + ştergerea credenţialelor, FULL, ÎNAINTE de ruta nouă
                await mqtthold.WRITER.commit([
                    ("UPDATE mqtt_handoff SET state=?, code=?, finished_at=?, old_username_encrypted=NULL, "
                     "old_password_encrypted=NULL WHERE op_id=? AND state='pending'",
                     (result, code, time.time(), h["op_id"])),
                    mqtthold.PRUNE_HANDOFFS_SQL])
        except Exception as e:                    # noqa: BLE001 — rămâne pending: se repetă (inofensiv)
            log.error("mqtt: the retirement result could not be committed (%s)", type(e).__name__)
            self._error("handoff_commit")
            return self._backoff()
        # pasul 3: coada de evenimente legată de ruta veche se aruncă şi generaţia creşte
        mqttqueue.Q.drop_all("route_changed")
        self._gen += 1
        self.handoff_last = {"op_id": h["op_id"], "state": result, "code": code}
        if result == "failed":
            log.warning("mqtt: the old destination was not retired (%s); Settings shows the manual clean-up", code)
        return 0.0

    async def _retire(self, h) -> tuple:
        """Step 1: connect to the frozen old route (its own operation), publish the retired
        snapshot and `offline, reason retired`, ≤ 5 s for both PUBACKs, DISCONNECT 0x00."""
        self.state = "retiring"
        try:
            host, port = parse_url(h["old_url"])
            prefix = validate_prefix(h["old_prefix"])
        except LinkError:
            return "failed", "config_invalid"
        try:
            username = security.decrypt_secret(h["old_username_encrypted"]) if h["old_username_encrypted"] else ""
        except Exception:                         # noqa: BLE001 — fără detaliu
            return "failed", "credentials_missing"
        route = Route(rev=-1, enabled=True, source="stored", url=h["old_url"], host=host, port=port,
                      username=username, password_encrypted=h["old_password_encrypted"], ca_pem=h["old_ca_pem"] or "",
                      prefix=prefix, name="", collision_rev=None)
        # L4: conexiunea retragerii nu suprascrie starea rutei active (eroare, certificatul brokerului)
        kept = (self.last_error, self.last_error_at, self.cert_not_after)
        self.last_error = ""
        try:
            conn = await self._connect(route, h["mqtt_id"], path="retirement", op_id=h["op_id"])
            err = self.last_error
        finally:
            self.last_error, self.last_error_at, self.cert_not_after = kept
        if conn is None:
            return "failed", err or "connect"
        rc1 = rc2 = -1
        try:
            conn.ready = True
            end = time.monotonic() + RETIRE_WAIT
            seq = mqttevents.next_seq()
            pay = mqttevents.retired_payload(h["mqtt_id"], mqttevents.INC["inc"], seq, mqttevents.supersedes())
            rc1 = await self._publish_wait(conn, topic(prefix, h["mqtt_id"], "snapshot"), pay, retain=True,
                                           kind="snapshot", wait=max(0.05, end - time.monotonic()))
            rc2 = await self._publish_wait(conn, topic(prefix, h["mqtt_id"], "status"),
                                           status_payload(h["mqtt_id"], "offline", reason="retired"), retain=True,
                                           kind="status", wait=max(0.05, end - time.monotonic()))
        finally:
            self._disconnect(conn, 0 if rc2 in (0x00, 0x10) else 4, "retired")
        for rc in (rc1, rc2):
            if rc not in (0x00, 0x10):
                return "failed", ("retire_timeout" if rc == -2 else "connection_lost" if rc == -1
                                  else "retire_too_large" if rc == -3 else "retire_refused_%02x" % rc)
        return "done", ""

    def _disconnect(self, conn: _Conn, code: int, reason: str) -> None:
        conn.close_reason = reason
        client = conn.client
        try:
            client.disconnect(reasoncode=ReasonCode(PacketTypes.DISCONNECT, identifier=code))
            for _ in range(20):
                if client.socket() is None or not client.want_write():
                    break
                client.loop_write()
        except Exception:                         # noqa: BLE001
            pass
        self._drop(conn, reason)

    def _backoff(self) -> float:
        if self.last_error in PERMANENT_ERRORS:
            return BACKOFF_CAP
        self._backoff_n += 1
        return max(0.2, random.uniform(0, min(BACKOFF_CAP, 2.0 ** (self._backoff_n - 1))))

    def _error(self, code: str) -> None:
        self.last_error, self.last_error_at = code, time.time()
        if code in PERMANENT_ERRORS:
            log.error("mqtt: the broker connection is refused (%s); retrying in 5 minutes", code)
        else:
            log.warning("mqtt: the broker connection failed (%s)", code)

    # ── connect ──
    async def _connect(self, route: Route, mqtt_id: str, path: str, op_id: str = ""):
        """One attempt: the gate, the worker (DNS, policy, TCP, TLS), then CONNECT/CONNACK on the
        loop within the remainder of the 15 s deadline. Returns the ready _Conn or None."""
        self.connect_paths[path] += 1
        ok, why = _may_connect()
        if not ok:
            self.state = "held"
            return None
        password = _password_of(route)
        if password is None:
            self._error("credentials_missing")
            return None
        try:
            ctx = tls_context(route.ca_pem)
        except (ssl.SSLError, ValueError):
            self._error("config_invalid")
            return None
        self._gen += 1
        gen = self._gen
        client = _PinnedClient("evershell-" + mqtt_id, gen)
        if route.username:
            client.username_pw_set(route.username, password or None)
        wp = Properties(PacketTypes.WILLMESSAGE)
        wp.WillDelayInterval = 0
        client.will_set(topic(route.prefix, mqtt_id, "status"), will_payload(mqtt_id), qos=1, retain=True,
                        properties=wp)
        del password
        client.tls_set_context(ctx)
        cp = Properties(PacketTypes.CONNECT)
        cp.SessionExpiryInterval = 0
        cp.ReceiveMaximum = 1
        cp.MaximumPacketSize = MAX_PACKET_IN
        client.connect_async(route.host, route.port, keepalive=KEEPALIVE, clean_start=True, properties=cp)
        loop = asyncio.get_running_loop()
        conn = _Conn(gen=gen, client=client, route=route, mqtt_id=mqtt_id,
                     connack=loop.create_future(), closed=loop.create_future(), op_id=op_id)
        self._wire(conn, loop)
        deadline = time.monotonic() + CONNECT_DEADLINE
        fut = loop.create_future()
        a = _Attempt(client, route.host, route.port, deadline, loop, fut)
        self._attempt = a
        self.state = "connecting"
        self.worker.submit(a)
        try:
            res = await asyncio.wait_for(asyncio.shield(fut), max(0.0, deadline - time.monotonic()))
        except asyncio.TimeoutError:
            self._abandon(a)
            self._error("timeout")
            return None
        except BaseException:
            # L1: o anulare (oprire) în timpul încercării o abandonează la fel: worker-ul îşi închide
            # singur socketul târziu, niciodată nu-l predă
            self._abandon(a)
            raise
        finally:
            self._attempt = None
        if res[0] != "ok":
            with self.worker.lock:
                s, a.sock = a.sock, None
            if s is not None:
                s.close()
            self._error(res[1])
            return None
        self.cert_not_after = res[1]
        with self.worker.lock:
            sock, a.sock = a.sock, None
        if sock is None or self._stopping:
            if sock is not None:
                sock.close()
            return None
        ok, why = _may_connect()                  # din nou: între timp un restore/hold nu se poate fi schimbat,
        if not ok:                                # dar poarta e ieftină şi fail-closed
            sock.close()
            self.state = "held"
            return None
        client._wt_prebuilt = sock
        conn.sock = sock
        self._conn = conn
        try:
            rc = client.reconnect()
        except Exception:                         # noqa: BLE001
            self._drop(conn, "connect")
            self._error("connect")
            return None
        if rc != paho.MQTT_ERR_SUCCESS:
            self._drop(conn, "connect")
            self._error("connect")
            return None
        try:
            await asyncio.wait_for(asyncio.shield(conn.connack), max(0.05, deadline - time.monotonic()))
        except asyncio.TimeoutError:
            self._drop(conn, "connack_timeout")
            self._error("connack_timeout")
            return None
        code = conn.connack.result()
        if code:
            self._drop(conn, code)
            self._error(code)
            return None
        return conn

    def _abandon(self, a: _Attempt) -> None:
        with self.worker.lock:
            a.abandoned = True
            late, a.sock = a.sock, None
        if late is not None:
            with contextlib.suppress(OSError):
                late.close()

    def _wire(self, conn: _Conn, loop) -> None:
        """paho callbacks → this generation's futures; another generation's callback does nothing."""
        client, gen = conn.client, conn.gen

        def current():
            return self._conn is conn and conn.gen == gen

        def on_readable():
            try:
                client.loop_read()
                n = 0
                s = conn.sock
                while s is not None and client.socket() is s and getattr(s, "pending", lambda: 0)() and n < 64:
                    client.loop_read()
                    n += 1
            except Exception as e:                # noqa: BLE001 — doar tipul (un mesaj poate purta date)
                log.debug("mqtt: read failed (%s)", type(e).__name__)
                self._drop(conn, "connection_lost")

        def on_writable():
            try:
                client.loop_write()
            except Exception:                     # noqa: BLE001
                self._drop(conn, "connection_lost")

        def on_socket_open(_c, _u, sock):
            loop.add_reader(sock, on_readable)

        def on_socket_close(_c, _u, sock):
            with contextlib.suppress(Exception):
                loop.remove_reader(sock)
            with contextlib.suppress(Exception):
                loop.remove_writer(sock)

        def on_register_write(_c, _u, sock):
            loop.add_writer(sock, on_writable)

        def on_unregister_write(_c, _u, sock):
            with contextlib.suppress(Exception):
                loop.remove_writer(sock)

        def on_connect(_c, _u, flags, reason, props):
            if not current() or conn.connack.done():
                return
            rc = _rc(reason)
            if rc != 0:
                conn.connack.set_result("connack_refused" if rc in PERMANENT_CONNACK else "connack_%02x" % rc)
                return
            if getattr(props, "RetainAvailable", 1) == 0:
                conn.connack.set_result("broker_retain")
                return
            if getattr(props, "MaximumQoS", 1) == 0:
                conn.connack.set_result("broker_qos")
                return
            mp = getattr(props, "MaximumPacketSize", None)
            # §4.4 / §8.1: sub cel mai mare snapshot posibil fără nicio condiţie, brokerul nu poate
            # ţine starea deloc → refuz explicit (calculat exact, pe topicul rutei)
            if mp is not None and int(mp) < mqttevents.min_snapshot_packet(
                    topic(conn.route.prefix, conn.mqtt_id, "snapshot")):
                conn.connack.set_result("broker_limit")
                return
            conn.max_packet = min(256 * 1024, int(mp)) if mp is not None else 256 * 1024
            conn.cap = max(1, min(INFLIGHT_MAX, int(getattr(props, "ReceiveMaximum", 65535))))
            # paho îşi păstrează plafonul implicit (20 = INFLIGHT_MAX; setter-ul refuză pe o conexiune
            # deschisă): creditul îl împarte _credit(), care nu trece niciodată de `cap`
            conn.connack.set_result("")

        def on_disconnect(_c, _u, flags, reason, props):
            if conn.gen != gen:
                return
            rc = _rc(reason)
            from_server = bool(getattr(flags, "is_disconnect_packet_from_server", False))
            if from_server and rc == 0x8E:
                self._takeover(conn)
            if client.wt_inbound_refused:
                why = "inbound_too_large"
            elif from_server:
                why = "server_disconnect_%02x" % rc
            else:
                why = conn.close_reason or "connection_lost"
            self._finish(conn, why)

        def on_publish(_c, _u, mid, reason, props):
            if not current():
                return
            ent = conn.inflight.pop(mid, None)
            if ent is not None and not ent[0].done():
                ent[0].set_result(_rc(reason))

        client.on_socket_open = on_socket_open
        client.on_socket_close = on_socket_close
        client.on_socket_register_write = on_register_write
        client.on_socket_unregister_write = on_unregister_write
        client.on_connect = on_connect
        client.on_disconnect = on_disconnect
        client.on_publish = on_publish

    def _finish(self, conn: _Conn, why: str) -> None:
        conn.ready = False
        if not conn.close_reason:
            conn.close_reason = why
        for fut, _k, _t in list(conn.inflight.values()):
            if not fut.done():
                fut.set_result(-1)
        conn.inflight.clear()
        if conn.connack is not None and not conn.connack.done():
            conn.connack.set_result(why if why.startswith("server_disconnect") else "connection_lost")
        if conn.closed is not None and not conn.closed.done():
            conn.closed.set_result(why)

    def _drop(self, conn: _Conn, why: str) -> None:
        """Closes this generation's socket at once (no packet), and forgets it."""
        conn.close_reason = conn.close_reason or why
        s = conn.client.socket() or conn.sock
        loop = asyncio.get_event_loop()
        if s is not None:
            with contextlib.suppress(Exception):
                loop.remove_reader(s)
            with contextlib.suppress(Exception):
                loop.remove_writer(s)
            with contextlib.suppress(Exception):
                s.close()
        conn.sock = None
        self._finish(conn, why)
        if self._conn is conn:
            self._conn = None

    def _takeover(self, conn: _Conn) -> None:
        now = time.monotonic()
        self._takeovers.append(now)
        recent = [t for t in self._takeovers if now - t <= TAKEOVER_WINDOW]
        if len(recent) >= TAKEOVER_LIMIT and (self._latch_task is None or self._latch_task.done()):
            self._latch_task = asyncio.get_event_loop().create_task(self._latch(conn.route))

    async def _latch(self, route: Route) -> None:
        """§8.2: three takeovers in 10 minutes = collision, persisted per route."""
        try:
            if route.env:
                await db.set_setting(K_ENV_COLLISION, env_digest(route))
            else:
                await db.execute("UPDATE mqtt_broker SET collision_rev=rev WHERE id=1 AND rev=?", route.rev)
        except Exception as e:                    # noqa: BLE001
            # L5: zăvorul rămâne în memorie pentru ruta asta (fail closed); un restart l-ar pierde,
            # deci alerts.mqtt rămâne critic prin starea „collision”
            self._latch_unsaved = (route.rev, env_digest(route) if route.env else "")
            log.error("mqtt: the collision latch could not be stored (%s)", type(e).__name__)
        self._error("collision")
        log.error("mqtt: another EverShell publishes as this deployment (client id taken over %d times); "
                  "reconnecting stops until an Owner clicks Reconnect", TAKEOVER_LIMIT)
        self.kick()

    # ── the session ──
    async def _session(self, conn: _Conn) -> None:
        conn.ready = True
        conn.connected_at = time.monotonic()
        conn.connected_wall = int(time.time())
        self.state, self.connected_since, self.down_since = "connected", conn.connected_wall, None
        self.last_error = ""
        loop = asyncio.get_running_loop()
        # §5.3 / §5.4: comutatoarele proaspete înaintea a ce se randează pe conexiunea asta (status,
        # snapshot, evenimente); dacă nu se pot citi, toate metadatele oprite (fail closed)
        try:
            await mqttevents.load_switches()
        except Exception as e:                    # noqa: BLE001
            log.warning("mqtt: the publishing switches could not be read (%s); metadata off", type(e).__name__)
            mqttevents.SWITCHES.update(names=False, emails=False, ips=False)
        # ordinea după CONNACK (§8.1): status online → snapshot → evenimente
        rc = await self._publish_wait(conn, topic(conn.route.prefix, conn.mqtt_id, "status"),
                                      status_payload(conn.mqtt_id, "online", conn.connected_wall,
                                                     self._status_name(conn.route)),
                                      retain=True, kind="status", wait=PUBACK_DEADLINE)
        # L4: orice cod de refuz (≥ 0x80) pe status / snapshot e critic, nu doar 0x87
        self.status_refused = rc >= 0x80
        if rc >= 0x80:
            log.error("mqtt: the broker refused the status publish (reason 0x%02x)", rc)
        self._snapshot_tick(conn, force=True)
        if self._ev is None:                      # un pas rulat fără start() (teste)
            self._ev = asyncio.Event()
        mqttqueue.Q.on_connect()
        self._events_tick(conn)
        while not self._stopping and not conn.closed.done():
            self._wake.clear()
            self._ev.clear()
            tick = loop.create_task(asyncio.sleep(1.0))
            wake = loop.create_task(self._wake.wait())
            evw = loop.create_task(self._ev.wait())
            done, pending = await asyncio.wait({tick, wake, evw, conn.closed}, return_when=asyncio.FIRST_COMPLETED)
            for t in pending:
                if t is not conn.closed:
                    t.cancel()
            if conn.closed.done():
                break
            if wake in done and not self._stopping:
                route = await load_route()
                ok, _why = _may_connect()
                if (route is None or not route.enabled or route.rev != conn.route.rev or not ok
                        or route.latched()):
                    await self._clean_disconnect(conn, "shutdown")
                    break
            self._tick(conn)
            if not conn.closed.done():
                self._snapshot_tick(conn)
            if not conn.closed.done():
                self._events_tick(conn)
        if conn.connected_at and time.monotonic() - conn.connected_at >= BACKOFF_RESET:
            self._backoff_n = 0
        why = conn.closed.result() if conn.closed.done() else conn.close_reason
        if self._conn is conn:
            self._drop(conn, why or "closed")
        if not self._stopping:
            self.state = "backoff"
            self.down_since = self.down_since or time.monotonic()
            if why and why not in ("shutdown",):
                self._error(why)

    def _tick(self, conn: _Conn) -> None:
        self.progress_at = time.monotonic()
        try:
            conn.client.loop_misc()               # keepalive (PINGREQ / lipsa PINGRESP)
        except Exception:                         # noqa: BLE001
            self._drop(conn, "connection_lost")
            return
        now = time.monotonic()
        if any(now - t0 > PUBACK_DEADLINE for _f, _k, t0 in conn.inflight.values()):
            self._drop(conn, "puback_timeout")

    def _snapshot_tick(self, conn: _Conn, force: bool = False) -> None:
        """§4.3: on every change of the stable content, coalesced (≤ 1/s, ≤ 1/5 s above 64 KiB), and
        every 60 s as a heartbeat; `force` after CONNACK. One snapshot in flight at a time; it is never
        retried as such (the next one carries a new seq)."""
        sn = self.snap
        now = time.monotonic()
        conn.snap_wants = False
        f = conn.snap_fut
        if f is not None:
            if not f.done():
                return
            rc = f.result()
            conn.snap_fut = None
            sn["rc"] = rc
            if rc >= 0x80:
                if not self.snapshot_refused:
                    log.error("mqtt: the broker refused the snapshot publish (reason 0x%02x)", rc)
                self.snapshot_refused = True
            elif rc in (0x00, 0x10):
                self.snapshot_refused = False
                sn["acked_at"] = int(time.time())
        inc = mqttevents.INC["inc"]
        if not inc:
            return
        since = now - sn["pub_at"] if sn["pub_at"] else 1e9
        heartbeat = force or since >= mqttevents.HEARTBEAT_S
        if not heartbeat:
            gap = mqttevents.COALESCE_BIG_S if sn["size"] > mqttevents.BIG_PAYLOAD else mqttevents.COALESCE_S
            if since < gap:
                return
            # M3: fără o schimbare semnalată, nimic de reconstruit până îmbătrâneşte următoarea
            # observaţie sau trecere (momentul calculat de sweep-ul anterior)
            if not mqttevents.STATE["dirty"] and now < mqttevents.STATE.get("next_age", 0.0):
                return
        mqttevents.STATE["dirty"] = False
        t = topic(conn.route.prefix, conn.mqtt_id, "snapshot")
        seq = mqttevents.INC["seq"] + 1
        b = mqttevents.build(conn.mqtt_id, inc, seq, mqttevents.supersedes(), t, conn.max_packet)
        sn["built_at"] = now
        if b is None:
            # §4.4: nici snapshot-ul gol nu încape → nimic publicat, alerts.mqtt critic; lease-ul expiră
            if not self.snapshot_limit:
                log.error("mqtt: the broker's Maximum Packet Size (%d) cannot hold the snapshot", conn.max_packet)
            self.snapshot_limit = True
            return
        self.snapshot_limit = False
        mqttevents.note_built(b)
        if not heartbeat and b.digest == sn["digest"]:
            return
        fut, why = self._publish(conn, t, b.payload, retain=True, kind="snapshot", expiry=mqttevents.LEASE_S)
        if fut is None:
            mqttevents.STATE["dirty"] = True      # fără credit acum: la următorul tic
            if why == "too_large":
                self.snapshot_limit = True
            elif why == "no_credit":
                conn.snap_wants = True            # §8.3: următorul loc liber e al snapshot-ului
            return
        mqttevents.next_seq()
        conn.snap_fut = fut
        sn.update(pub_at=now, digest=b.digest, size=b.size, seq=seq, conditions=b.conditions, unknown=b.unknown,
                  truncated=b.truncated)

    def _status_name(self, route: Route) -> str:
        if not mqttevents.SWITCHES.get("names"):
            return ""                             # §5.3: numele oprite → status fără nume
        if route.name:
            return route.name
        return clean_name((urllib.parse.urlsplit(config.PUBLIC_URL).hostname or ""))

    # ── events (§8.3, §9) ──
    def _events_tick(self, conn: _Conn) -> None:
        """Sends queued events within the credit (one slot always left for snapshot / status; with
        Receive Maximum 1 a due snapshot goes first) and ≤ 2/s; each is rendered now, under the
        current switches, and keeps its eid and its remaining expiry on every retry."""
        q = mqttqueue.Q
        if not conn.ready or conn.closed.done() or conn.op_id or self._conn is not conn:
            return
        if q.mode != "open" or q.dest != (conn.route.host, conn.route.port, conn.route.prefix, conn.mqtt_id):
            return                                # ruta conexiunii nu e cea a cozii: nimic nu pleacă aici
        now = time.monotonic()
        q.maybe_report(now)
        conn.ev_tokens = min(mqttqueue.SEND_PER_S, conn.ev_tokens + (now - (conn.ev_at or now)) * mqttqueue.SEND_PER_S)
        conn.ev_at = now
        while q.q:
            if conn.cap == 1 and conn.snap_wants:
                return                            # §8.3: cu Receive Maximum 1, locul liber e al snapshot-ului
            if not self._credit(conn, "event") or conn.ev_tokens < 1.0:
                return
            e = q.take(now)
            if e is None:
                return
            payload, extra = mqttqueue.render(e, conn.mqtt_id, now=now)
            if payload is None:
                q.unsend(e, extra)
                continue
            try:
                t = topic(conn.route.prefix, conn.mqtt_id, "events", e.kind)
            except ValueError:
                q.unsend(e, "too_large")
                continue
            fut, why = self._publish(conn, t, payload, retain=False, kind="event", expiry=extra)
            if fut is None:
                if why == "too_large":
                    q.unsend(e, "too_large")      # §8.1: peste Maximum Packet Size al brokerului
                    continue
                q.requeue(e)
                return
            conn.ev_tokens -= 1.0
            q.sent(e)
            fut.add_done_callback(functools.partial(self._event_done, e))

    def _event_done(self, e, fut) -> None:
        try:
            rc = fut.result()
        except Exception:                         # noqa: BLE001
            rc = -1
        mqttqueue.Q.result(e, rc)
        # un loc s-a eliberat: bucla sesiunii decide imediat (întâi snapshot-ul datorat, apoi coada)
        if self._ev is not None and mqttqueue.Q.q:
            self._ev.set()

    async def _drain_events(self, conn: _Conn, until: float) -> None:
        """Clean stop: what the budget allows still leaves; the rest is counted `shutdown`."""
        q = mqttqueue.Q
        while time.monotonic() < until and not conn.closed.done():
            self._events_tick(conn)
            if not q.q and not q.inflight:
                return
            await asyncio.sleep(0.05)

    # ── publish ──
    def _credit(self, conn: _Conn, kind: str) -> bool:
        n = len(conn.inflight)
        if kind in ("status", "snapshot"):
            return n < conn.cap
        # evenimentele lasă mereu un loc liber pentru snapshot / status (§8.3); cu Receive Maximum 1
        # locul liber merge întâi la snapshot (faza 2 îl cere înaintea evenimentelor)
        return n < conn.cap - 1 or (conn.cap == 1 and n == 0)

    def _publish(self, conn: _Conn, t: str, payload: bytes, retain: bool, kind: str, expiry=None):
        """Queues one QoS 1 PUBLISH; returns (future of the PUBACK reason, "") or (None, code)."""
        cap = {"status": STATUS_MAX, "snapshot": SNAPSHOT_MAX}.get(kind, EVENT_MAX)
        props = Properties(PacketTypes.PUBLISH)
        if expiry is not None:
            props.MessageExpiryInterval = int(expiry)
        if len(payload) > cap or publish_packet_size(t, payload, props) > conn.max_packet:
            return None, "too_large"
        if not conn.ready or conn.closed.done():
            return None, "not_connected"
        if not self._credit(conn, kind):
            return None, "no_credit"
        info = conn.client.publish(t, payload, qos=1, retain=retain, properties=props)
        if info.rc != paho.MQTT_ERR_SUCCESS:
            return None, "not_connected"
        fut = asyncio.get_running_loop().create_future()
        conn.inflight[info.mid] = (fut, kind, time.monotonic())
        return fut, ""

    async def _publish_wait(self, conn, t, payload, retain, kind, wait, expiry=None) -> int:
        """PUBACK reason code, -1 when the connection went away, -2 on timeout, -3 refused locally."""
        end = time.monotonic() + wait
        while True:
            fut, why = self._publish(conn, t, payload, retain, kind, expiry)
            if fut is not None:
                break
            if why != "no_credit" or time.monotonic() >= end:
                return -3 if why == "too_large" else -1
            await asyncio.sleep(0.05)
        try:
            return await asyncio.wait_for(asyncio.shield(fut), max(0.05, end - time.monotonic()))
        except asyncio.TimeoutError:
            return -2

    async def _clean_disconnect(self, conn: _Conn, reason: str, wait: float = STOP_WAIT) -> None:
        rc = await self._publish_wait(conn, topic(conn.route.prefix, conn.mqtt_id, "status"),
                                      status_payload(conn.mqtt_id, "offline", reason=reason),
                                      retain=True, kind="status", wait=wait)
        # fără PUBACK-ul lui offline → 0x04: brokerul publică totuşi Will-ul (§8.2)
        code = 0 if rc in (0x00, 0x10) else 4
        conn.close_reason = reason
        client = conn.client
        try:
            client.disconnect(reasoncode=ReasonCode(PacketTypes.DISCONNECT, identifier=code))
            for _ in range(20):
                if client.socket() is None or not client.want_write():
                    break
                client.loop_write()
        except Exception:                         # noqa: BLE001
            pass
        self._drop(conn, reason)

    # ── routes ──
    async def test_publish(self, user_id: int) -> str:
        """One `events/test`, ≤ 5 s for its PUBACK (§11.4)."""
        self.connect_paths["test"] += 1
        ok, why = _may_connect()
        if not ok:
            raise LinkError(409, "settings.mqttHeld", "publishing is held after a restore or a move")
        now = time.monotonic()
        last = self._test_last.get(user_id, -1e9)
        if now - last < TEST_INTERVAL:
            raise LinkError(429, "settings.mqttTestRate", "one test every 5 seconds")
        self._test_last[user_id] = now
        conn = self._conn
        if conn is None or not conn.ready or conn.closed.done():
            return "not_connected"
        rc = await self._publish_wait(conn, topic(conn.route.prefix, conn.mqtt_id, "events", "test"),
                                      test_payload(conn.mqtt_id, user_id), retain=False, kind="event", wait=TEST_WAIT,
                                      expiry=EVENT_EXPIRY)
        if rc in (0x00, 0x10):
            return "ok"
        if rc == 0x87:
            return "not_authorized"
        if rc == -2:
            return "timeout"
        if rc == -3:
            return "too_large"
        if rc == -1:
            return "not_connected"
        return "rejected"

    async def clear_collision(self, rev: int) -> bool:
        """Reconnect (§8.2, §11.4): clears the persisted latch of route `rev`."""
        self.connect_paths["reconnect"] += 1
        route = await load_route()
        if route is None or route.rev != rev:
            return False
        if route.env:
            await db.execute("DELETE FROM app_settings WHERE key=?", K_ENV_COLLISION)
        else:
            await db.execute("UPDATE mqtt_broker SET collision_rev=NULL WHERE id=1 AND rev=?", rev)
        self._takeovers.clear()
        self._latch_unsaved = None
        self._backoff_n = 0
        if self.last_error == "collision":
            self.last_error = ""
        self.kick()
        return True

    def supervisor_ok(self) -> bool:
        """M2: the supervisor task runs and makes progress. Waiting while disabled, held or in collision
        is legitimate idling; anything else must step at least every backoff cap + deadline."""
        if self._task is None or self._task.done():
            return False
        if self.state in ("disabled", "held", "collision", "idle", "managed_error") or (self._conn is not None and self._conn.ready):
            return True
        return time.monotonic() - self.progress_at <= BACKOFF_CAP + CONNECT_DEADLINE + 30

    def status(self) -> dict:
        conn = self._conn
        return {"state": self.state, "connected": bool(conn and conn.ready),
                "connected_since": self.connected_since if conn and conn.ready else 0,
                "last_error": self.last_error, "last_error_at": int(self.last_error_at),
                "down_for": int(time.monotonic() - self.down_since) if self.down_since else 0,
                "collision": self.state == "collision", "connect_stuck": self.connect_stuck,
                "supervisor_ok": self.supervisor_ok(),
                "cert_not_after": int(self.cert_not_after) if self.cert_not_after else 0,
                "status_refused": self.status_refused, "generation": self._gen,
                "inflight": len(conn.inflight) if conn else 0, "receive_maximum": conn.cap if conn else 0,
                "prev_stop_unclean": self.prev_stop_unclean, "env_error": ENV["error"],
                "incarnation": mqttevents.INC["inc"] or "", "lineage_failed": bool(mqttevents.INC["failed"]),
                "snapshot": {"seq": self.snap["seq"], "size": self.snap["size"], "last_puback": self.snap["rc"],
                             "acked_at": self.snap["acked_at"], "conditions": self.snap["conditions"],
                             "unknown": self.snap["unknown"], "truncated": self.snap["truncated"],
                             "refused": self.snapshot_refused, "broker_limit": self.snapshot_limit,
                             "families": mqttevents.coverage()},
                "handoff_blocked": self.handoff_blocked, "handoff_blocked_reason": self.handoff_blocked_reason,
                "events": mqttqueue.Q.status()}


async def pending_handoff():
    """The one `pending` retirement (§11.3: one operation at a time), or None."""
    return await db.fetchone("SELECT * FROM mqtt_handoff WHERE state='pending' ORDER BY created_at LIMIT 1")


LINK = Link()
