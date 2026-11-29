"""The MQTT snapshot: observations, coverage and the atomic sweep (3.9, EVENT-PUBLISHING.md §4, §7).

Phase 2 of §18. Producers (`core.sweep_hosts_offline`, `syshealth._apply`, the backup tick,
`certmon.check_all`) call `observe()` with what they just measured, BEFORE their own mute / dedup
gates, and `pass_done()` at the end of a full pass. Nothing here touches the network: `mqttlink`
asks `build()` for the current snapshot and publishes it (retained, QoS 1, Message Expiry = the
lease) on its own cadence.

- **Observations** (§7.1): per family a bounded map subject → (state, severity, typed producer
  arguments, monotonic time). `observe()` never blocks, never raises into the producer; a value it
  cannot store (cap, subject grammar, internal error) sets the family's `overflow_at`.
- **Authority cache** (§7.2): per family the subjects it must account for, from a provider the
  producer module registers (`register_authority`). Refreshed every 10 minutes, on request (an
  unlisted observation, a deleted host, a schedule change) and at start. Each success is a new
  membership generation; an error invalidates the cache (the family is `unknown` until a later
  success). An observation of a subject the cache does not list is kept as `unlisted` (the family is
  not complete) and dropped only by a refresh that STARTED after it.
- **The sweep** (`build`) is one synchronous function (no await): for each family and each subject
  of its authority, a fresh `bad` observation → `conditions`, `good` → absent, anything else →
  `unknown`. Coverage per §7.3; bounds per §4.4 (1 000 conditions + 1 000 unknown keys, ≤ 2 KiB per
  condition, the whole PUBLISH ≤ min(256 KiB, the broker's Maximum Packet Size)).
- **Lineage** (§4.2): `rev = {inc, seq}`; `app_settings.mqtt_lineage` holds `[current, ≤ 8
  predecessors]`, the new `inc` prepended through the FULL writer before the first connect of this
  process (`ensure_incarnation`); a failed commit means no connection.
- **Privacy** (§5.3): the metadata switches are applied to the typed arguments BEFORE title, link
  and fields are rendered; `alert_history.scrub` runs over each encoded condition as a second
  control (a hit = the condition becomes `unknown`, the family incomplete, nothing of it is sent).

INV-15 (docs/design/INVARIANTS.md): the snapshot is built only from observations of this process
(and the producers' own last-result records); absence means healthy only in a family that is
`observed` and `complete`, and nothing previously published is ever replayed.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import secrets
import time
from dataclasses import dataclass, field

from . import alert_history, config, db, mqtthold

log = logging.getLogger("webterm")

FAMILIES = ("backup", "cert", "health", "host_offline")
K_KINDS = "mqtt_kinds"                # {familie / tip de eveniment: bool} = abaterile de la §6
K_META = "mqtt_meta"                  # {names, emails, ips}
LEASE_S = 180
HEARTBEAT_S = 60.0
COALESCE_S = 1.0
COALESCE_BIG_S = 5.0
BIG_PAYLOAD = 64 * 1024
MAX_CONDITIONS = 1000
MAX_UNKNOWN = 1000
CONDITION_MAX = 2048
SNAPSHOT_MAX = 256 * 1024
MAP_CAP = 10000                       # §7.3-3: observaţii per familie
REFRESH_EVERY = 600.0                 # §7.2: cache-ul autorităţii
REFRESH_TIMEOUT = 30.0
INCOMPLETE_WARN = 600.0               # §11.5: o familie observată dar incompletă > 10 min
TITLE_MAX = 160
LINK_MAX = 512
STATES = ("bad", "good", "unknown", "gone")
SEVERITIES = ("info", "warning", "critical")
_SEV_RANK = {"info": 0, "warning": 1, "critical": 2}

SUBJECT_RE = {
    "host_offline": re.compile(r"^[1-9][0-9]{0,18}$"),
    "health": re.compile(r"^[a-z0-9._-]{1,40}$"),
    "backup": re.compile(r"^(local|offhost)$"),
    "cert": re.compile(r"^[0-9a-f]{32}$"),
}
KINDS = {"host_offline": ("host_offline",), "health": ("health", "gateway_disk", "alert_delivery"),
         "backup": ("backup_failed",), "cert": ("tls_cert",)}
# Cadenţa unei treceri complete (§7.3-1: ultima în cel mult 3× intervalul) şi fereastra de
# prospeţime a unei observaţii (§6.1, coloana „In unknown”), în secunde.
PASS_INTERVAL = {"host_offline": 60.0, "health": 60.0, "backup": 3600.0, "cert": 86400.0}
WINDOW = {"host_offline": 180.0, "health": 120.0, "backup": 3 * 3600.0, "cert": 2 * 86400.0}

# Câmpurile de tip enum (§5.2): orice altă valoare devine "" şi e numărată (field_rejected)
BACKUP_CODES = ("no_space", "auth", "network", "timeout", "integrity", "other")
PROVIDERS = ("gdrive", "dropbox", "sftp", "ftps")
CERT_STATES = ("expiring", "expiring_soon", "expired", "default", "mismatch")
CERT_SCOPES = ("main", "forward", "authentik")
HOST_REASONS = ("silent", "uninstalled")
_NAME_DROP = re.compile(r"[^A-Za-z0-9 ._:@/+-]")
_EVKIND_RE = re.compile(r"^[a-z0-9_]{1,32}$")

PROCESS_START = time.monotonic()      # §7.2: perioada de graţie a hosturilor numără de aici
PROCESS_START_WALL = time.time()

COUNTERS: dict = {"field_rejected": 0, "scrub_hit": 0, "too_large": 0, "lost": 0, "unlisted": 0}


@dataclass
class Obs:
    state: str
    at: float                         # time.monotonic() al observaţiei
    window: float
    severity: str = ""
    kind: str = ""
    muted: bool = False
    since: int = 0
    args: dict = field(default_factory=dict)
    ver: int = 0                      # identitatea observaţiei (cheia cache-ului de randare, M3)


class _Family:
    def __init__(self, name: str):
        self.name = name
        self.obs: dict = {}
        self.since: dict = {}         # subiect → începutul episodului rău (păstrat peste unknown)
        self.auth = None              # frozenset de subiecte, sau None = necunoscută / invalidată
        self.gen = 0                  # generaţia de membri (creşte la fiecare reîmprospătare reuşită)
        self.refreshed_at = 0.0
        self.refresh_error = ""
        self.last_pass = None
        self.overflow_at = None
        self.incomplete_since = None


FAM: dict = {}
PROVIDERS_FN: dict = {}
SWITCHES: dict = {"families": {}, "events": {}, "kinds_unreadable": False, "names": True, "emails": False, "ips": False}
STATE: dict = {"dirty": True, "changed_at": 0.0, "next_age": 0.0}
_VER = [0]
_RCACHE: dict = {}                    # family → {subject: ((ver, names, PUBLIC_URL), rendered)}
INC: dict = {"inc": None, "seq": 0, "lineage": [], "failed": False}
_RUN: dict = {"task": None, "wake": None, "wanted": set()}


def reset_for_tests() -> None:
    FAM.clear()
    for f in FAMILIES:
        FAM[f] = _Family(f)
    SWITCHES.update(families={}, events={}, kinds_unreadable=False, names=True, emails=False, ips=False)
    STATE.update(dirty=True, changed_at=0.0, next_age=0.0)
    _RCACHE.clear()
    INC.update(inc=None, seq=0, lineage=[], failed=False)
    for k in COUNTERS:
        COUNTERS[k] = 0


reset_for_tests()


def _mark_dirty() -> None:
    STATE["dirty"] = True
    STATE["changed_at"] = time.monotonic()


# ── producers (§7.1) ───────────────────────────────────────────────────────────


def observe(family: str, subject, state: str, severity: str = "", args=None, muted: bool = False,
            since: int = 0, kind: str = "", window: float | None = None) -> None:
    """Records what a producer just measured. Never raises, never blocks, no network."""
    f = FAM.get(family)
    if f is None:
        return
    now = time.monotonic()
    try:
        subject = str(subject)
        if state not in STATES or not SUBJECT_RE[family].match(subject):
            # o observaţie care nu se poate păstra = pierdută: familia nu mai e completă (§7.3-3)
            f.overflow_at = now
            COUNTERS["lost"] += 1
            _mark_dirty()
            return
        if subject not in f.obs and len(f.obs) >= MAP_CAP:
            f.overflow_at = now
            COUNTERS["lost"] += 1
            _mark_dirty()
            return
        if state == "bad":
            if severity not in SEVERITIES:
                severity = "warning"
            s = int(since or f.since.get(subject) or time.time())
            f.since[subject] = s
        elif state in ("good", "gone"):
            f.since.pop(subject, None)
        kinds = KINDS[family]
        _VER[0] += 1
        f.obs[subject] = Obs(state=state, at=now, window=float(window or WINDOW[family]), severity=severity,
                             kind=kind if kind in kinds else kinds[0], muted=bool(muted),
                             since=f.since.get(subject, 0), args=dict(args or {}), ver=_VER[0])
        if state == "gone" or f.auth is None or subject not in f.auth:
            # nelistat (sau dispărut, sau autoritatea invalidată — L9): păstrat, familia incompletă,
            # o reîmprospătare imediată (§7.2)
            if state != "gone" and f.auth is not None:
                COUNTERS["unlisted"] += 1
            request_refresh(family)
        _mark_dirty()
    except Exception:                         # noqa: BLE001 — producătorul nu cade din cauza noastră
        f.overflow_at = now
        COUNTERS["lost"] += 1
        _mark_dirty()


def pass_done(family: str) -> None:
    """The producer finished a full pass over its subjects (§7.2, §7.3-1)."""
    f = FAM.get(family)
    if f is not None:
        f.last_pass = time.monotonic()
        _mark_dirty()


def generation(family: str) -> int:
    f = FAM.get(family)
    return f.gen if f is not None else 0


def startup_grace_over() -> bool:
    """host_offline (§7.2): a host is judged only HEARTBEAT_STALE after this process started."""
    return time.monotonic() - PROCESS_START >= config.HEARTBEAT_STALE


# ── the authority cache (§7.2) ──────────────────────────────────────────────────


def register_authority(family: str, fn) -> None:
    """`fn` = async () → iterable of subjects. Registered by the producer module at import."""
    if family in FAMILIES:
        PROVIDERS_FN[family] = fn


def request_refresh(family: str) -> None:
    _RUN["wanted"].add(family)
    w = _RUN["wake"]
    if w is not None:
        w.set()


async def refresh(family: str) -> bool:
    """One refresh of a family's authority. An error invalidates the cache (fail closed)."""
    f = FAM[family]
    fn = PROVIDERS_FN.get(family)
    t0 = time.monotonic()
    try:
        if fn is None:
            raise RuntimeError("no authority provider")
        raw = await asyncio.wait_for(fn(), REFRESH_TIMEOUT)
        members, bad = set(), False
        for m in raw:
            m = str(m)
            if SUBJECT_RE[family].match(m):
                members.add(m)
            else:
                bad = True
    except Exception as e:                    # noqa: BLE001 — doar tipul (un mesaj poate purta date)
        if f.auth is not None or not f.refresh_error:
            log.warning("mqtt: the %s authority could not be refreshed (%s); the family is unknown",
                        family, type(e).__name__)
        f.auth, f.refresh_error = None, type(e).__name__
        _mark_dirty()
        return False
    if bad:
        # un membru pe care nu-l putem numi pe fir: nu poate fi socotit → familia nu e completă
        f.overflow_at = time.monotonic()
    f.auth, f.refresh_error = frozenset(members), ""
    f.gen += 1
    f.refreshed_at = time.monotonic()
    for s, o in list(f.obs.items()):
        # aruncată doar dacă o reîmprospătare ÎNCEPUTĂ după observaţie confirmă că subiectul a plecat
        if s not in members and o.at < t0:
            del f.obs[s]
            f.since.pop(s, None)
    fc = _RCACHE.get(family) or {}
    for s in [x for x in fc if x not in f.obs]:
        del fc[s]
    _mark_dirty()
    return True


async def load_switches() -> None:
    """`app_settings.mqtt_kinds` ({family: false} = off) and `mqtt_meta` ({names, emails, ips}).
    An unreadable metadata value fails closed (every name off)."""
    fam, ev, unreadable = {}, {}, False
    try:
        raw = await db.get_setting(K_KINDS)
        doc = json.loads(raw) if raw else {}
        if not isinstance(doc, dict):
            raise ValueError("mqtt_kinds")
        fam = {k: bool(v) for k, v in doc.items() if k in FAMILIES}
        # faza 3: comutatoarele pe tip de eveniment (§6.2 „Default"); doar valori booleene
        ev = {k: v for k, v in doc.items()
              if k not in FAMILIES and isinstance(v, bool) and isinstance(k, str) and _EVKIND_RE.match(k)}
    except (ValueError, TypeError):
        # review L6 (faza 3): ilizibil → niciun tip de eveniment (fail closed) + avertisment în alerts.mqtt;
        # familiile snapshot-ului rămân ca în faza 2
        fam, ev, unreadable = {}, {}, True
    meta = {"names": True, "emails": False, "ips": False}
    try:
        raw = await db.get_setting(K_META)
        doc = json.loads(raw) if raw else {}
        if not isinstance(doc, dict):
            raise ValueError("mqtt_meta")
        for k in meta:
            if k in doc:
                meta[k] = doc[k] is True
    except (ValueError, TypeError):
        meta = {"names": False, "emails": False, "ips": False}
    if fam != SWITCHES["families"] or any(SWITCHES[k] != v for k, v in meta.items()):
        _mark_dirty()
    SWITCHES.update(families=fam, events=ev, kinds_unreadable=unreadable, **meta)


def switches_fail_closed() -> None:
    """Review L4: switches saved but not re-read → every personal-data switch off in memory until a
    reload succeeds (`load_switches` puts back the stored values)."""
    SWITCHES.update(names=False, emails=False, ips=False)
    _mark_dirty()


async def refresh_all() -> None:
    """L1: each family on its own; comutatoarele care nu se pot citi invalidează TOATE familiile
    (fără ele nu ştim ce e `off` şi ce nume are voie să plece)."""
    try:
        await load_switches()
    except Exception as e:                    # noqa: BLE001
        log.warning("mqtt: the publishing switches could not be read (%s); every family is unknown",
                    type(e).__name__)
        for f in FAM.values():
            f.auth, f.refresh_error = None, "switches"
        _mark_dirty()
        return
    for fam in FAMILIES:
        try:
            await refresh(fam)
        except Exception as e:                # noqa: BLE001
            FAM[fam].auth, FAM[fam].refresh_error = None, type(e).__name__
            _mark_dirty()


async def _refresh_loop() -> None:
    wake = _RUN["wake"]
    next_full = 0.0
    while True:
        try:
            if time.monotonic() >= next_full:
                _RUN["wanted"].clear()
                await refresh_all()
                next_full = time.monotonic() + REFRESH_EVERY
            else:
                wanted, _RUN["wanted"] = set(_RUN["wanted"]), set()
                for fam in FAMILIES:
                    if fam in wanted:
                        await refresh(fam)
        except asyncio.CancelledError:
            raise
        except Exception as e:                # noqa: BLE001 — bucla nu moare
            log.error("mqtt: the authority refresh failed (%s)", type(e).__name__)
        wake.clear()
        if _RUN["wanted"]:
            await asyncio.sleep(1.0)          # cereri noi în timpul reîmprospătării: cel mult una pe secundă
            continue
        try:
            await asyncio.wait_for(wake.wait(), max(1.0, next_full - time.monotonic()))
        except asyncio.TimeoutError:
            pass
        await asyncio.sleep(0.2)              # coalesce: mai multe cereri într-o rafală = o reîmprospătare


async def start() -> None:
    _RUN["wake"] = asyncio.Event()
    _RUN["task"] = asyncio.create_task(_refresh_loop(), name="mqtt-authority")


async def stop() -> None:
    t = _RUN["task"]
    _RUN["task"] = None
    if t is not None:
        t.cancel()
        try:
            await t
        except (asyncio.CancelledError, Exception):     # noqa: BLE001
            pass


# ── lineage (§4.2) ──────────────────────────────────────────────────────────────


_INC_RE = re.compile(r"^[0-9a-f]{16}$")


def _clean_lineage(v) -> list:
    out = []
    for x in v if isinstance(v, list) else []:
        if isinstance(x, str) and _INC_RE.match(x) and x not in out:
            out.append(x)
    return out


async def ensure_incarnation() -> str:
    """This process's incarnation, prepended to `mqtt_lineage` and committed through the FULL
    writer BEFORE the first connect (§4.2). Raises when held or when the commit fails: then this
    process does not connect (`alerts.mqtt` critical)."""
    if INC["inc"]:
        return INC["inc"]
    async with mqtthold.WRITER.lock:
        if INC["inc"]:
            return INC["inc"]
        st = mqtthold.STATE
        if not st.get("derived") or st.get("held"):
            raise mqtthold.HoldError(409, "settings.mqttHeld", "publishing is held after a restore or a move")
        try:
            raw = await db.get_setting(mqtthold.K_LINEAGE)
            try:
                lineage = _clean_lineage(json.loads(raw) if raw else [])
            except ValueError:
                lineage = []
            inc = secrets.token_hex(8)
            while inc in lineage:
                inc = secrets.token_hex(8)
            new = [inc] + lineage[:mqtthold.LINEAGE_MAX - 1]
            await mqtthold.WRITER.commit([mqtthold.set_setting_sql(mqtthold.K_LINEAGE, canon(new).decode())])
        except Exception:
            INC["failed"] = True
            raise
        INC.update(inc=inc, seq=0, lineage=new, failed=False)
        log.info("mqtt: this process publishes as incarnation %s", inc)
        return inc


def supersedes() -> list:
    """Entries 2–9 of the lineage; never the current incarnation (Klopot rejects that)."""
    cur = INC["inc"]
    return [x for x in INC["lineage"][1:mqtthold.LINEAGE_MAX] if x != cur][:mqtthold.LINEAGE_MAX - 1]


def next_seq() -> int:
    INC["seq"] += 1
    return INC["seq"]


# ── identities of the backup result records (§7.2) ─────────────────────────────


def backup_schedule_identity(schedule: str) -> str:
    """`local`: the schedule a result record belongs to (a record of another schedule is unknown)."""
    return hashlib.sha256(("local|%s" % (schedule or "")).encode()).hexdigest()[:16]


def backup_target_identity(provider, host="", port=0, path="", folder="") -> str:
    """`offhost`: a hash of provider, host / bucket and path, never a secret."""
    raw = json.dumps([provider or "", (host or "").lower(), int(port or 0), path or "", folder or ""])
    return hashlib.sha256(("offhost|" + raw).encode()).hexdigest()[:16]


def backup_code(error: str) -> str:
    """A backup / provider error becomes a code (§5.2): never the remote text itself."""
    e = (error or "").lower()
    if any(w in e for w in ("no space", "enospc", "disk full", "quota")):
        return "no_space"
    if any(w in e for w in ("timed out", "timeout")):
        return "timeout"
    if any(w in e for w in ("auth", "401", "403", "permission denied", "password", "passphrase", "token",
                            "credential", "forbidden", "login")):
        return "auth"
    if any(w in e for w in ("connect", "network", "resolve", "unreachable", "refused", "dns", "host key",
                            "ssl", "tls", "reset")):
        return "network"
    if any(w in e for w in ("integrity", "checksum", "verify", "corrupt", "mismatch", "crc")):
        return "integrity"
    return "other"


def cert_subject(name: str) -> str:
    """First 128 bits of sha256(certificate name), lower-case hex (§6.1)."""
    return hashlib.sha256((name or "").encode("utf-8")).hexdigest()[:32]


# ── rendering (§5.2, §5.3) ──────────────────────────────────────────────────────


def canon(doc) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _k_int(v, lo=0, hi=10 ** 15) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        if isinstance(v, float) and v == v and lo <= int(v) <= hi:
            return int(v)
        COUNTERS["field_rejected"] += 1
        return 0
    return v


def _k_enum(v, allowed) -> str:
    if v in allowed:
        return v
    COUNTERS["field_rejected"] += 1
    return ""


def _k_name(v) -> str:
    if not isinstance(v, str):
        COUNTERS["field_rejected"] += 1
        return ""
    return _NAME_DROP.sub("", v[:256])[:64]


def _base_link(path: str) -> str:
    if not SWITCHES["names"]:
        return ""                             # §5.3: numele oprite → nici linkul (poartă domeniul)
    origin = mqtthold.canonical_origin(config.PUBLIC_URL)
    if not origin.startswith(("https://", "http://")) or "@" in origin:
        return ""
    link = origin + "/#/" + path
    return link if len(link) <= LINK_MAX else ""


def base_link(path: str) -> str:
    """The `link` of a payload: `PUBLIC_URL/#/<path>` while host names are on, else "" (§5.3)."""
    return _base_link(path)


def _render_host(subject: str, o: Obs) -> tuple:
    names = SWITCHES["names"]
    hid = _k_int(o.args.get("host_id"), 1, 10 ** 19)
    host = _k_name(o.args.get("host")) if names else ""
    reason = _k_enum(o.args.get("reason", "silent"), HOST_REASONS)
    label = host or ("host %s" % subject)
    title = "%s is offline" % label if reason != "uninstalled" else "%s is offline (agent removal reported)" % label
    return title, _base_link("h/%s" % subject), {"host_id": hid, "host": host, "reason": reason}


def _render_health(subject: str, o: Obs) -> tuple:
    params = {}
    raw = o.args.get("params") if isinstance(o.args.get("params"), dict) else {}
    for k in sorted(raw):
        v = raw[k]
        if isinstance(v, bool) or not isinstance(v, int) or not re.match(r"^[a-z][a-z0-9_]{0,31}$", str(k)):
            continue                          # doar parametri întregi: niciun text liber (§5.2)
        if len(params) >= 8:
            COUNTERS["field_rejected"] += 1
            break
        params[k] = _k_int(v, -(10 ** 12), 10 ** 12)
    title = o.args.get("title") if isinstance(o.args.get("title"), str) else ""
    title = title or "System health check %s reports a problem" % subject
    return title, _base_link("settings/health"), {"check": subject, "params": params}


def _render_backup(subject: str, o: Obs) -> tuple:
    fields = {"target": subject, "code": _k_enum(o.args.get("code", "other"), BACKUP_CODES),
              "last_ok": _k_int(int(o.args.get("last_ok") or 0))}
    if subject == "offhost":
        fields["provider"] = _k_enum(o.args.get("provider"), PROVIDERS)
        fields["fails"] = _k_int(o.args.get("fails") or 0, 0, 10 ** 6)
        title = "The off-host backup copy failed %d times in a row" % fields["fails"]
    else:
        title = "The scheduled backup failed"
    return title, _base_link("settings/backup"), fields


def _render_cert(subject: str, o: Obs) -> tuple:
    names = SWITCHES["names"]
    name = _k_name(o.args.get("name")) if names else ""
    st = _k_enum(o.args.get("cert_state"), CERT_STATES)
    days = _k_int(int(o.args.get("days_left") or 0), -(10 ** 6), 10 ** 6)
    what = ("The TLS certificate for %s" % name) if name else "A monitored TLS certificate"
    text = {"expiring": "expires in %d day(s)" % days, "expiring_soon": "expires in %d day(s)" % days,
            "expired": "has expired", "default": "is Traefik's default certificate",
            "mismatch": "does not cover its name"}.get(st, "has a problem")
    return ("%s %s" % (what, text)), _base_link("settings/certificates"), {
        "name": name, "scope": _k_enum(o.args.get("scope"), CERT_SCOPES), "cert_state": st, "days_left": days}


_RENDER = {"host_offline": _render_host, "health": _render_health, "backup": _render_backup, "cert": _render_cert}


def _render(family: str, subject: str, o: Obs):
    """One condition as (dict, its canonical bytes), or None when it fails encoding (scrub hit, too
    large, internal error)."""
    try:
        title, link, fields = _RENDER[family](subject, o)
        cond = {"key": "%s/%s" % (family, subject), "family": family, "subject": subject, "kind": o.kind,
                "severity": o.severity if o.severity in SEVERITIES else "warning",
                "since": max(0, min(int(o.since or 0), 4102444800)), "muted": bool(o.muted),
                "title": title[:TITLE_MAX], "link": link, "fields": fields}
        enc = canon(cond)
        if len(enc) > CONDITION_MAX:
            COUNTERS["too_large"] += 1
            return None
        txt = enc.decode("utf-8")
        if alert_history.scrub(txt, limit=10 ** 6) != txt:
            COUNTERS["scrub_hit"] += 1
            return None
        return cond, enc
    except Exception:                         # noqa: BLE001
        COUNTERS["too_large"] += 1
        return None


# M3 (review faza 2): o condiţie randată + verificată de scrub e păstrată per (subiect, observaţie,
# comutatoare, PUBLIC_URL): construcţia la 1 s / la îmbătrânire nu mai randează şi nu mai rulează
# regex-urile de scrub pe mii de condiţii neschimbate, pe bucla de evenimente (_RCACHE, sus).


def _render_cached(family: str, subject: str, o: Obs):
    key = (o.ver, SWITCHES["names"], config.PUBLIC_URL)
    fc = _RCACHE.setdefault(family, {})
    hit = fc.get(subject)
    if hit is not None and hit[0] == key:
        return hit[1]
    r = _render(family, subject, o)
    fc[subject] = (key, r)
    return r


# ── the sweep (§7.2, §7.3) ──────────────────────────────────────────────────────


def _fresh(o, now: float) -> bool:
    return o is not None and now - o.at <= o.window


def _pass_ok(f: _Family, now: float) -> bool:
    if f.auth is None:
        return False
    if f.name == "health":
        # §7.2: fiecare verificare e propriul producător — trecerea familiei e completă când FIECARE
        # verificare a autorităţii are un rezultat în procesul ăsta, în fereastra lui
        return all(_fresh(f.obs.get(s), now) for s in f.auth)
    return f.last_pass is not None and now - f.last_pass <= 3 * PASS_INTERVAL[f.name]


def _sweep(now: float) -> dict:
    """{family: {"state", "base_complete", "bad": [(sort key, key, subject, obs)], "unknown": [...]}}.
    Nothing is rendered here (build renders in keep order and stops at the cap). Also records in
    STATE["next_age"] when the next observation or pass ages out, so nothing needs rebuilding before."""
    out = {}
    next_age = float("inf")
    for name in FAMILIES:
        f = FAM[name]
        if SWITCHES["families"].get(name) is False:
            out[name] = {"state": "off", "base_complete": False, "bad": [], "unknown": []}
            continue
        auth_ok = f.auth is not None
        subjects = f.auth if auth_ok else frozenset()
        unlisted = [s for s, o in f.obs.items() if s not in subjects and o.state != "gone"]
        bad, unknown = [], []
        for s in list(subjects) + unlisted:
            o = f.obs.get(s)
            if o is not None and now - o.at <= o.window:
                next_age = min(next_age, o.at + o.window)
                if o.state == "unknown":
                    unknown.append("%s/%s" % (name, s))
                elif o.state == "bad":
                    k = "%s/%s" % (name, s)
                    bad.append(((-_SEV_RANK.get(o.severity, 1), int(o.since or 0), k), k, s, o))
            else:
                unknown.append("%s/%s" % (name, s))
        if f.overflow_at is not None and auth_ok and len(f.obs) < MAP_CAP and all(
                s in f.obs and f.obs[s].at > f.overflow_at for s in subjects):
            # §7.3-3: libertate doar după o rescanare completă, niciodată pentru că s-a eliberat un loc
            f.overflow_at = None
        if f.last_pass is not None and name != "health":
            next_age = min(next_age, f.last_pass + 3 * PASS_INTERVAL[name])
        state = "observed" if (auth_ok and _pass_ok(f, now)) else "unknown"
        base = (state == "observed" and f.overflow_at is None and not unlisted)
        out[name] = {"state": state, "base_complete": base, "bad": bad, "unknown": unknown}
    STATE["next_age"] = next_age
    return out


@dataclass
class Built:
    payload: bytes
    size: int
    digest: str
    families: dict
    conditions: int
    unknown: int
    truncated: bool


def _varint_len(n: int) -> int:
    k = 1
    while n >= 128:
        n //= 128
        k += 1
    return k


def packet_size(topic: str, payload_len: int, expiry: bool) -> int:
    """The whole encoded PUBLISH (QoS 1): fixed header, topic, packet id, properties (Message Expiry
    = 1 + 5 bytes, or the empty property length), payload (§4.4). mqttlink's paho-based count agrees
    (tests/mqtt_events_test.py)."""
    rem = 2 + len(topic.encode("utf-8")) + 2 + (6 if expiry else 1) + payload_len
    return 1 + _varint_len(rem) + rem


def _doc(src, inc, seq, sup, ts_ms, valid_until, families, truncated, unknown, conditions, retired=False) -> dict:
    return {"v": 1, "src": src, "type": "snapshot", "rev": {"inc": inc, "seq": int(seq)}, "supersedes": list(sup),
            "ts": int(ts_ms), "valid_until": int(valid_until), "lease_s": LEASE_S, "retired": bool(retired),
            "families": families, "truncated": bool(truncated), "unknown": list(unknown),
            "conditions": list(conditions)}


def digest_of(doc: dict) -> str:
    """The stable content (§4.3): families, conditions, unknown, truncated, retired — never ts,
    rev or valid_until."""
    return hashlib.sha256(canon({k: doc[k] for k in ("families", "conditions", "unknown", "truncated",
                                                     "retired")})).hexdigest()


def build(src: str, inc: str, seq: int, sup: list, topic: str, limit: int, now: float | None = None,
          wall: float | None = None) -> Built | None:
    """The snapshot of this instant, bounded (§4.4). None when even a snapshot with no condition and
    no unknown key does not fit the broker's limit (then nothing is published, §4.4).

    Bad subjects are rendered (cached) in keep order — critical first, oldest `since`, key — and
    rendering stops at MAX_CONDITIONS: the rest count as bad and are dropped (truncated). A condition
    that fails encoding becomes an unknown key and its family is not complete (§7.3-4). The size is
    computed from the cached encodings; the payload is encoded once."""
    now = time.monotonic() if now is None else now
    wall = time.time() if wall is None else wall
    limit = min(int(limit), SNAPSHOT_MAX)
    sw = _sweep(now)
    cands = sorted((e for v in sw.values() for e in v["bad"]), key=lambda e: e[0])
    keep_c, enc_fail, extra_u = [], set(), []
    rendered = 0
    for _sk, k, subj, o in cands:
        if len(keep_c) >= MAX_CONDITIONS:
            break
        fam = k.split("/", 1)[0]
        r = _render_cached(fam, subj, o)
        rendered += 1
        if r is None:
            enc_fail.add(fam)
            extra_u.append(k)
        else:
            keep_c.append((k, fam, r[1]))
    n_bad = {n: len(sw[n]["bad"]) - sum(1 for k in extra_u if k.startswith(n + "/")) for n in FAMILIES}
    n_unk = {n: len(sw[n]["unknown"]) + sum(1 for k in extra_u if k.startswith(n + "/")) for n in FAMILIES}
    keep_u = sorted([k for v in sw.values() for k in v["unknown"]] + extra_u)[:MAX_UNKNOWN]
    ts_ms, valid_until = int(wall * 1000), int(wall) + LEASE_S
    while True:
        cnt_c = dict.fromkeys(FAMILIES, 0)
        for _k, fam, _e in keep_c:
            cnt_c[fam] += 1
        cnt_u = dict.fromkeys(FAMILIES, 0)
        for k in keep_u:
            cnt_u[k.split("/", 1)[0]] += 1
        fams, truncated = {}, False
        for name in FAMILIES:
            v = sw[name]
            lost = (n_bad[name] - cnt_c[name]) + (n_unk[name] - cnt_u[name])
            if lost:
                truncated = True
            if v["state"] == "off":
                fams[name] = {"state": "off", "complete": False, "bad": 0, "unknown": 0, "included": 0}
            else:
                fams[name] = {"state": v["state"], "complete": bool(v["base_complete"] and not lost
                                                                    and name not in enc_fail),
                              "bad": n_bad[name], "unknown": n_unk[name], "included": cnt_c[name] + cnt_u[name]}
        base = canon(_doc(src, inc, seq, sup, ts_ms, valid_until, fams, truncated, [], []))
        enc_u = [canon(k) for k in keep_u]
        len_c = sum(len(e) for _k, _f, e in keep_c) + max(0, len(keep_c) - 1)
        len_u = sum(len(e) for e in enc_u) + max(0, len(enc_u) - 1)
        size = packet_size(topic, len(base) + len_c + len_u, True)
        if size <= limit:
            conds = sorted(keep_c, key=lambda x: x[0])
            body_c = b",".join(e for _k, _f, e in conds)
            body_u = b",".join(enc_u)
            # cheile sunt sortate: "conditions" e prima, "unknown" are o singură apariţie în schelet
            payload = base.replace(b'{"conditions":[]', b'{"conditions":[' + body_c + b']', 1)
            payload = payload.replace(b'"unknown":[]', b'"unknown":[' + body_u + b']', 1)
            digest = hashlib.sha256(canon(fams) + b"|" + body_c + b"|" + body_u + b"|" +
                                    (b"t" if truncated else b"f")).hexdigest()
            return Built(payload, packet_size(topic, len(payload), True), digest, fams, len(keep_c),
                         len(keep_u), truncated)
        if not keep_c and not keep_u:
            return None
        over = max(size - limit, 1)
        # întâi cheile unknown (o familie incompletă oricum nu închide nimic), apoi condiţiile, de la
        # coada ordinii de păstrare (§4.4)
        while over > 0 and keep_u:
            over -= len(canon(keep_u.pop())) + 1
        while over > 0 and keep_c:
            over -= len(keep_c.pop()[2]) + 1


def retired_payload(src: str, inc: str, seq: int, sup: list, wall: float | None = None) -> bytes:
    """The final snapshot to an abandoned destination (§4.1, §11.3): no conditions, no unknown keys,
    every family `unknown`; published WITHOUT Message Expiry (it authorizes nothing)."""
    wall = time.time() if wall is None else wall
    fams = {f: {"state": "unknown", "complete": False, "bad": 0, "unknown": 0, "included": 0} for f in FAMILIES}
    return canon(_doc(src, inc, seq, sup, int(wall * 1000), int(wall) + LEASE_S, fams, False, [], [], retired=True))


def min_snapshot_packet(topic: str) -> int:
    """The largest possible snapshot with no condition and no unknown key (worst-case header:
    8 predecessors, the largest seq, 7-digit counts): a broker limit below it cannot hold the state."""
    fams = {f: {"state": "observed", "complete": False, "bad": MAP_CAP, "unknown": MAP_CAP, "included": 0}
            for f in FAMILIES}
    doc = _doc("a" * 26, "f" * 16, 2 ** 53 - 1, ["f" * 16] * 8, 10 ** 13, 10 ** 10, fams, True, [], [])
    return packet_size(topic, len(canon(doc)), True)


def coverage() -> dict:
    """Per family: state / complete / counts of the last build (for Settings and alerts.mqtt)."""
    return dict(LAST.get("families") or {})


LAST: dict = {"families": {}, "at": 0.0}


def note_built(b: Built) -> None:
    """mqttlink calls this after every build: tracks families observed-but-incomplete (§11.5)."""
    now = time.monotonic()
    LAST.update(families=b.families, at=now)
    for name, v in b.families.items():
        f = FAM[name]
        if v["state"] == "observed" and not v["complete"]:
            f.incomplete_since = f.incomplete_since or now
        else:
            f.incomplete_since = None


def incomplete_too_long(now: float | None = None) -> list:
    now = time.monotonic() if now is None else now
    return sorted(n for n, f in FAM.items() if f.incomplete_since and now - f.incomplete_since > INCOMPLETE_WARN)
