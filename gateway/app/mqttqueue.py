"""MQTT events: dispatch, typed fields, privacy gates and the event queue (3.9, EVENT-PUBLISHING.md
§5.2–§5.4, §6.2, §9).

Phase 3 of §18. `email_alerts._fire` calls `capture()` for every alert, BEFORE the in-app history
and independent of its success and of per-user preferences. `capture` maps (kind, message key,
severity, `what_key`) to an event kind of §6.2 (`dispatch`); a tuple that is not in the table is
not sent and counted `unmapped`; message keys owned by a snapshot family, `resource`,
`session_idle`, `system` and anything about MQTT itself are explicitly not events (`not_event`).

- **Typed producer arguments:** each producer passes the fields of its kind as typed values
  (`email_alerts` builds them, never from the email text). Only the kind's field names are kept.
- **The queue** (§9): in memory, ≤ 1 000 events / 2 MiB, drop-oldest; rate limits before enqueue
  (60/min, burst 120, 20/min per kind); every entry carries its `eid` (a ULID, reused on every
  retry), its monotonic creation time (Message Expiry = 86 400 s − age, never renewed) and the
  destination generation it was captured under (a destination move drops it: `route_changed`).
- **Rendering at send time** (`render`): typed arguments → the §5.3 gates → fields (§5.2 kinds) →
  title / link → canonical JSON → size → `alert_history.scrub` as a second control. A switch
  change applies to everything still queued; a kind switched off is dropped (`disabled`).
- **Loss accounting** by reason, the 24 h window for Settings and `alerts.mqtt`, and one
  `events_lost` event after the next connect (and, while connected, at most once a minute).
  The reasons left at a clean stop (`shutdown`) are saved for the next boot of the same deployment.

The network side (credit, the reserved snapshot slot, PUBACKs, retries) is `mqttlink.Link`;
nothing here touches a socket.

INV-15 (docs/design/INVARIANTS.md): an event payload carries only the allowlisted typed fields of
its kind, gated by the metadata switches BEFORE title, link and fields are rendered; never a
secret, a credential, remote error text or terminal content (session titles, replay labels,
commands), never a raw User-Agent; the scrub over the encoded payload refuses it otherwise.
"""
from __future__ import annotations

import collections
import ipaddress
import json
import logging
import re
import secrets
import time
from dataclasses import dataclass, field

from . import alert_history, db, mqttevents

log = logging.getLogger("webterm")

QUEUE_MAX = 1000
QUEUE_BYTES = 2 * 1024 * 1024
EVENT_MAX = 4096
TTL = 86400
RATE_BURST = 120.0
RATE_PER_S = 60.0 / 60.0
KIND_BURST = 20.0
KIND_PER_S = 20.0 / 60.0
SEND_PER_S = 2.0                      # §9: evenimentele ≤ 2/s pe conexiune
REPORT_EVERY = 60.0                   # events_lost cât timp suntem conectaţi: cel mult unul pe minut
STR_MAX = 512                         # un argument text păstrat în coadă (mărginit înainte de randare)
WINDOW_24H = 86400.0
TITLE_MAX = 160
K_LOST = "mqtt_events_lost"           # = mqtthold.K_EVENTS_LOST (o copie îl şterge la decizie)
REASONS = ("queue_full", "rate_limited", "rejected", "too_large", "scrub_hit", "field_rejected", "held",
           "disabled", "route_changed", "expired", "shutdown")
REASONS_MAX = 8                       # schema: `fields.reasons` are cel mult 8 chei

# ── enumerările câmpurilor (§5.2) ─────────────────────────────────────────────────

SSH_ACTIONS = ("deployed", "revoked")
UPDATE_CODES = ("signature", "signature_missing", "downgrade", "bad_code", "bad_version", "gateway_version", "other")
BROWSERS = ("", "chrome", "edge", "firefox", "opera", "safari", "other")
OSES = ("", "android", "chromeos", "ios", "linux", "macos", "windows", "other")
_ENUMS = {"action": SSH_ACTIONS, "update": UPDATE_CODES, "browser": BROWSERS, "os": OSES}
_UPDATE_MAP = {"update_unsigned": "signature", "signature_missing": "signature_missing",
               "signature missing": "signature_missing", "update_downgrade": "downgrade",
               "update_badcode": "bad_code", "update_badversion": "bad_version",
               "gateway_badversion": "gateway_version"}

_NAME_DROP = re.compile(r"[^A-Za-z0-9 ._:@/+-]")
_EMAIL_RE = re.compile(r"^[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,189}$")
_FP_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")
_TOKEN_RE = re.compile(r"^[0-9A-Za-z]{1,16}$")
_WHAT_KEY_RE = re.compile(r"^[a-z0-9_]{1,40}$")
_CROS_RE = re.compile(r"\bcros\b")             # „CrOS" ca token (nu „miCROSoft")


def update_code(code: str) -> str:
    """The agent's / gateway's refusal code → the `update_refused.code` enum (never the hint text)."""
    return _UPDATE_MAP.get(str(code or "").strip(), "other")


def ua_class(user_agent: str) -> tuple:
    """(browser, os) enums from a User-Agent, locally; the raw string never reaches a payload (§5.2)."""
    s = str(user_agent or "").lower()[:512]
    if not s:
        return "", ""
    if "edg/" in s or "edga/" in s or "edgios/" in s:
        b = "edge"
    elif "opr/" in s or "opera" in s:
        b = "opera"
    elif "firefox/" in s or "fxios/" in s:
        b = "firefox"
    elif "chrome/" in s or "crios/" in s or "chromium/" in s:
        b = "chrome"
    elif "safari/" in s:
        b = "safari"
    else:
        b = "other"
    if "windows" in s:
        o = "windows"
    elif "iphone" in s or "ipad" in s or "ipod" in s:
        o = "ios"
    elif "android" in s:
        o = "android"
    elif _CROS_RE.search(s):
        o = "chromeos"
    elif "mac os x" in s or "macintosh" in s:
        o = "macos"
    elif "linux" in s:
        o = "linux"
    else:
        o = "other"
    return b, o


# ── the `what` catalogue (§5.2 `text(<key>)`) ─────────────────────────────────────
# Textul `what` e FIX, ales după `what_key`: descrierea liberă a producătorului (emailuri, nume de
# roluri, id-uri de sesiune) nu trece niciodată pe fir. Tot aici, severităţile pe care le poate
# trimite fiecare loc de apel (tuplul de dispatch, §6.2); orice altă combinaţie = `unmapped`.
_W, _C, _WC = ("warning",), ("critical",), ("warning", "critical")
ADMIN_WHAT = {
    "smtp_relay_changed": ("The SMTP relay changed", _W),
    "account_created": ("An account was created", _W),
    "account_reenabled": ("An account was re-enabled", _W),
    "api_token_created": ("An automation token was created", _W),
    "api_token_expiring": ("An automation token expires soon", _W),
    "backup_deleted": ("A stored backup was deleted", _W),
    "backup_destination_changed": ("The off-host backup destination was set or changed", _W),
    "backup_destination_removed": ("The off-host backup destination was removed", _W),
    "backup_schedule_reduced": ("The backup schedule was turned off or reduced", _W),
    "crown_jewel_changed": ("A crown-jewel host mark changed", _W),
    "enroll_token_created": ("A group enrollment token was created", _W),
    "erasure_conflict_resolved": ("An erasure-journal conflict was resolved", _W),
    "erasure_dest_retired": ("An erasure destination was retired", _W),
    "host_key_repinned": ("An SSH host key was re-pinned", _W),
    "owner_granted": ("An Owner role was granted", _C),
    "plaintext_discarded": ("Unmigrated recording plaintext was discarded", _W),
    "recording_erased": ("A recording was erased", _W),
    "recording_recovered": ("A recording was recovered without erasure proof", _W),
    "recording_recovered_journal": ("A recording was recovered from a damaged erasure journal", _W),
    "recording_released": ("A recovered recording was released", _W),
    "role_changed": ("A role was changed", _W),
    "role_created": ("A role was created", _W),
    "role_deleted": ("A role was deleted", _W),
    "role_granted": ("A role was granted", _W),
    "role_removed": ("A role was removed", _W),
    "scim_account_adopted": ("The identity provider took over an existing account", _C),
    "scim_account_created": ("The identity provider created an account", _W),
    "scim_account_disabled": ("The identity provider disabled an account", _W),
    "scim_disabled": ("SCIM provisioning was turned off", _W),
    "scim_disabled_unlinked": ("An account was disabled after an SCIM identity mismatch", _C),
    "scim_enabled": ("SCIM provisioning was turned on", _W),
    "scim_identity_ignored": ("An SCIM identity change was refused", _W),
    "scim_last_break_glass_refused": ("Disabling the last break-glass Owner was refused", _C),
    "scim_last_owner_refused": ("Disabling the last Owner was refused", _C),
    "scim_local_refused": ("An SCIM takeover of a local account was refused", _C),
    "scim_lockout": ("SCIM authentication is locked out after failed attempts", _W),
    "scim_owner_refused": ("An SCIM change to an Owner account was refused", _C),
    "scim_token_created": ("An SCIM provisioning token was created", _C),
    "scim_token_revoked": ("The SCIM provisioning token was revoked", _W),
    "scim_token_rotated": ("The SCIM provisioning token was rotated", _C),
    "shares_revoked": ("All share links were revoked", _W),
    "sso_config_invalid": ("Invalid SSO role mappings were skipped", _W),
    "sso_config_mappings_changed": ("The configured SSO role mappings changed", _W),
    "sso_config_owner_refused": ("An SSO mapping to Owner was refused", _C),
    "sso_last_owner_kept": ("The last Owner kept its role after leaving its SSO group", _C),
    "sso_mapping_added": ("An SSO group mapping was added", _WC),
    "sso_mapping_removed": ("An SSO group mapping was removed", _W),
    "sso_roles_synced": ("SSO roles of an account changed", _W),
}
ACCOUNT_WHAT = {
    "access_changed": ("The account's access changed", _W),
    "access_expired": ("A time-bound role ended", _W),
    "email_changed": ("The account email was changed", _W),
    "launch_linked": ("A sign-in from another system was linked", _W),
    "launch_unlinked": ("A sign-in from another system was unlinked", _W),
    "local_password_removed": ("The local password was removed", _W),
    "login_locked": ("Sign-in was locked after repeated wrong passwords", _W),
    "passkey_added": ("A passkey was added", _W),
    "passkey_deleted": ("A passkey was deleted", _C),
    "password_changed": ("The password was changed", _W),
    "password_email_changed": ("The password and email were changed", _W),
    "role_changed_you": ("A role of the account was edited", _W),
    "sso_access_changed": ("The account's access changed after an SSO sign-in", _W),
    "totp_disabled": ("Two-factor authentication (TOTP) was disabled", _C),
    "totp_enabled": ("Two-factor authentication (TOTP) was enabled", _W),
}
# §6.2 „Never: anything about MQTT itself"
NOT_EVENT_WHAT = frozenset({"mqtt_changed", "mqtt_reconnect", "mqtt_hold_decided"})
GENERIC_WHAT = "A security setting was changed"


# ── the event kinds (§6.2) ────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Kind:
    group: str
    severity: str                     # "" = vine din tuplul de dispatch (admin_change)
    default: bool | None              # None = mereu (events_lost)
    fields: tuple                     # (nume, tip, comutator sau None)


_HOST = (("host_id", "id", None), ("host", "name", "names"))
_WHO = (("user_id", "id", None), ("email", "email", "emails"), ("ip", "ip", "ips"))
_WHAT = (("what_key", "what_key", None), ("what", "what", None)) + _WHO
EVENTS = {
    "agent_relocation": Kind("security", "critical", True, _HOST + (("agent_instance", "token", None),)),
    "host_enrolled": Kind("security", "warning", True, (("host_id", "id", None), ("group", "name", "names"),
                                                        ("ip", "ip", "ips"))),
    "admin_change": Kind("security", "", True, _WHAT),
    "ssh_key": Kind("security", "warning", True, (("action", "enum:action", None), ("source_id", "id", None),
                                                  ("source", "name", "names"), ("target_id", "id", None),
                                                  ("target", "name", "names"), ("fingerprint", "fingerprint", None),
                                                  ("user_id", "id", None), ("email", "email", "emails"))),
    "host_key_changed": Kind("security", "critical", True, _HOST + (("fingerprint", "fingerprint", None),)),
    "lockout": Kind("security", "warning", True, (("fails", "count", None), ("ip", "ip", "ips"))),
    "new_login": Kind("account", "warning", True, _WHO + (("browser", "enum:browser", None), ("os", "enum:os", None))),
    "session_attach": Kind("account", "warning", True, _WHO + (("browser", "enum:browser", None),
                                                               ("os", "enum:os", None)) + _HOST),
    "account_change": Kind("account", "warning", True, _WHAT),
    "replay_link": Kind("account", "warning", True, _WHO + (("hours", "count", None), ("redact", "bool", None))),
    "replay_opened": Kind("account", "info", False, (("link_id", "id", None), ("ip", "ip", "ips"))),
    "host_unlocked": Kind("account", "info", False, _HOST + _WHO),
    "agent_ip_change": Kind("hosts", "info", False, _HOST + (("old_ip", "ip", "names"), ("new_ip", "ip", "names"))),
    "update_refused": Kind("hosts", "warning", True, _HOST + (("code", "enum:update", None),)),
    "signing_locked": Kind("gateway", "critical", True, (("behind", "count", None),)),
    "events_lost": Kind("system", "warning", None, (("count", "count", None), ("since", "epoch", None),
                                                    ("reasons", "reasons", None))),
}

# (kind, cheia mesajului, severitatea producătorului) → tipul evenimentului; `security_change` are
# tabelele `what` de sus. Severitatea evenimentului e cea din §6.2, nu a emailului (signing_locked).
_FIXED = {
    ("agent_relocation", "agent_relocation", "critical"): "agent_relocation",
    ("host_enrolled", "host_enrolled", "warning"): "host_enrolled",
    ("ssh_key", "ssh_key_deployed", "warning"): "ssh_key",
    ("ssh_key", "ssh_key_revoked", "warning"): "ssh_key",
    ("host_key_changed", "host_key_changed", "critical"): "host_key_changed",
    ("lockout", "lockout", "warning"): "lockout",
    ("new_login", "new_login", "warning"): "new_login",
    ("session_attach", "session_attach", "warning"): "session_attach",
    ("replay_link", "replay_created", "warning"): "replay_link",
    ("replay_link", "replay_created_label", "warning"): "replay_link",
    ("replay_opened", "replay_opened", "info"): "replay_opened",
    ("host_unlocked", "host_unlocked", "info"): "host_unlocked",
    ("agent_ip_change", "agent_ip_change", "info"): "agent_ip_change",
    ("update_refused", "update_refused", "warning"): "update_refused",
    ("signing_locked", "signing_locked", "warning"): "signing_locked",
}
# Tipurile care nu sunt niciodată evenimente: familiile snapshot-ului (§6.1), `resource` (amânat,
# §2 „Later"), `session_idle`, `system` (§6.2 „Never")
# (literal: mqttevents se încarcă după noi pe lanţul security → email_alerts; testul cere egalitatea)
SNAPSHOT_KINDS = frozenset({"host_offline", "health", "gateway_disk", "alert_delivery", "backup_failed", "tls_cert"})
# 3.9.2: închiderea automată (`session_idle_closed`) e din aceeaşi familie ca notificarea: nu e eveniment
NOT_EVENT_KINDS = SNAPSHOT_KINDS | {"resource", "session_idle", "session_idle_closed", "system"}


def dispatch(kind: str, key, severity: str, what_key=None) -> tuple:
    """(event kind, event severity), or ("", "not_event") / ("", "unmapped") (§6.2)."""
    if kind in NOT_EVENT_KINDS:
        return "", "not_event"
    if key == "security_change" and kind in ("admin_change", "account_change"):
        if what_key in NOT_EVENT_WHAT:
            return "", "not_event"
        table = ADMIN_WHAT if kind == "admin_change" else ACCOUNT_WHAT
        ent = table.get(what_key) if isinstance(what_key, str) else None
        if ent is None or severity not in ent[1]:
            return "", "unmapped"
        return kind, (severity if kind == "admin_change" else EVENTS[kind].severity)
    ev = _FIXED.get((kind, key, severity))
    if ev is None:
        return "", "unmapped"
    return ev, EVENTS[ev].severity


def kind_on(kind: str) -> bool:
    """§6.2 Default column, overridden by `app_settings.mqtt_kinds` ({kind: bool}); events_lost always."""
    spec = EVENTS.get(kind)
    if spec is None:
        return False
    if spec.default is None:
        return True
    if mqttevents.SWITCHES.get("kinds_unreadable"):
        return False                      # review L6: comutatoarele ilizibile → niciun tip (fail closed)
    v = mqttevents.SWITCHES.get("events", {}).get(kind)
    return spec.default if v is None else bool(v)


# ── ULID (§5.1) ──────────────────────────────────────────────────────────────────

_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def ulid() -> str:
    """26 characters: 48-bit ms time + 80 random bits (an event's `eid`, §5.1)."""
    n = (int(time.time() * 1000) << 80) | secrets.randbits(80)
    return "".join(_CROCKFORD[(n >> (5 * i)) & 31] for i in range(25, -1, -1))


# ── the field kinds (§5.2) ───────────────────────────────────────────────────────

COUNTERS = collections.Counter()


def _reject(empty):
    COUNTERS["field_rejected"] += 1
    return empty


def _int(v, lo, hi):
    if isinstance(v, bool) or not isinstance(v, int):
        if v is None:
            return 0
        return _reject(0)
    return v if lo <= v <= hi else _reject(0)


def _value(kind: str, v):
    """One typed argument → its wire value; a value that fails its kind becomes ""/0 and is counted."""
    if kind == "id":
        return _int(v, 0, 10 ** 19 - 1)
    if kind in ("count", "epoch"):
        return _int(v, 0, 10 ** 6 if kind == "count" else 4102444800)
    if kind == "bool":
        return v if isinstance(v, bool) else _reject(False)
    if kind.startswith("enum:"):
        allowed = _ENUMS[kind[5:]]
        return v if isinstance(v, str) and v in allowed else _reject("")
    if v is None or v == "":
        return ""
    if not isinstance(v, str):
        return _reject("")
    if kind == "name":
        return _NAME_DROP.sub("", v[:256])[:64]
    if kind == "ip":
        try:
            return str(ipaddress.ip_address(v.strip()[:64]))
        except ValueError:
            return _reject("")
    if kind == "email":
        s = v.strip().lower()
        return s if len(s) <= 254 and _EMAIL_RE.match(s) else _reject("")
    if kind == "fingerprint":
        return v if _FP_RE.match(v) else _reject("")
    if kind == "token":
        return v if _TOKEN_RE.match(v) else _reject("")
    if kind == "what_key":
        return v if _WHAT_KEY_RE.match(v) else _reject("")
    return _reject("")


def _reasons(v) -> dict:
    out = {}
    if isinstance(v, dict):
        items = sorted(((r, n) for r, n in v.items() if r in REASONS and isinstance(n, int) and n > 0),
                       key=lambda x: (-x[1], x[0]))
        for r, n in items[:REASONS_MAX]:
            out[r] = min(n, 10 ** 6)
    return out


# ── rendering (§5.3 order: typed → gates → title / link / fields → scrub) ─────────


def _host_label(f: dict) -> str:
    return f.get("host") or ("host %d" % f["host_id"] if f.get("host_id") else "a host")


def _title(kind: str, f: dict) -> str:
    if kind in ("admin_change", "account_change"):
        return f.get("what") or GENERIC_WHAT
    if kind == "agent_relocation":
        return "The agent of %s moved to another machine" % _host_label(f)
    if kind == "host_key_changed":
        return "The SSH host key of %s changed" % _host_label(f)
    if kind == "agent_ip_change":
        return "The agent address of %s changed" % _host_label(f)
    if kind == "ssh_key":
        return "An SSH key was revoked" if f.get("action") == "revoked" else "An SSH key was deployed"
    return {"host_enrolled": "A host was enrolled", "lockout": "Sign-in locked after failed attempts",
            "new_login": "New sign-in", "session_attach": "A session was attached from a new place",
            "replay_link": "A replay link was created", "replay_opened": "A replay link was opened",
            "host_unlocked": "A host was unlocked", "update_refused": "An agent update was refused",
            "signing_locked": "Agent signing is locked", "events_lost": "Events could not be delivered"}.get(
        kind, "EverShell event")


def _link(kind: str, f: dict) -> str:
    hid = f.get("source_id") if kind == "ssh_key" else f.get("host_id")
    if not hid or kind in ("host_enrolled",):
        return ""
    return mqttevents.base_link("h/%d" % hid)


def fields_of(kind: str, args: dict, severity: str = "") -> dict:
    """The gated, typed `fields` of one event (§5.3: a gated value never reaches the renderer)."""
    spec = EVENTS[kind]
    sw = mqttevents.SWITCHES
    out = {}
    for name, fk, gate in spec.fields:
        v = args.get(name)
        if gate is not None and not sw.get(gate):
            v = None                      # poarta ÎNAINTE de validare şi de titlu
        if fk == "what":
            continue
        if fk == "reasons":
            out[name] = _reasons(v)
            continue
        out[name] = _value(fk, v)
    if "what" in {n for n, _k, _g in spec.fields}:
        table = ADMIN_WHAT if kind == "admin_change" else ACCOUNT_WHAT
        ent = table.get(out.get("what_key") or "")
        out["what"] = ent[0] if ent else GENERIC_WHAT
    return out


def render(e: "Entry", src: str, wall: float | None = None, now: float | None = None) -> tuple:
    """(payload bytes, Message Expiry s) or (None, loss reason). Under the CURRENT switches."""
    now = time.monotonic() if now is None else now
    left = int(TTL - (now - e.created))
    if left <= 0:
        return None, "expired"
    if not kind_on(e.kind):
        return None, "disabled"
    ts = int((time.time() if wall is None else wall) * 1000)
    try:
        enc = _encode(e, src, ts, fields_of(e.kind, e.args))
    except Exception:                     # noqa: BLE001 — un argument pe care nu-l putem randa
        return None, "field_rejected"
    if len(enc) > EVENT_MAX:
        return None, "too_large"
    if _scrub_ok(enc):
        return enc, left
    # review L4: un nume (host, grup, sursă, ţintă) cu formă de secret nu pierde un eveniment critic:
    # încă o randare cu numele golite (ca la comutatorul oprit), numărată field_rejected
    try:
        f = fields_of(e.kind, e.args)
        named = [n for n, fk, _g in EVENTS[e.kind].fields if fk == "name" and f.get(n)]
        if named:
            for n in named:
                f[n] = ""
            COUNTERS["field_rejected"] += len(named)
            enc = _encode(e, src, ts, f)
            if _scrub_ok(enc) and len(enc) <= EVENT_MAX:
                return enc, left
    except Exception:                     # noqa: BLE001
        pass
    return None, "scrub_hit"


def _encode(e: "Entry", src: str, ts: int, f: dict) -> bytes:
    doc = {"v": 1, "src": src, "type": "event", "eid": e.eid, "kind": e.kind, "group": EVENTS[e.kind].group,
           "severity": e.severity, "ts": ts, "title": _title(e.kind, f)[:TITLE_MAX], "link": _link(e.kind, f),
           "fields": f}
    return mqttevents.canon(doc)


def _scrub_ok(enc: bytes) -> bool:
    txt = enc.decode("utf-8")
    return alert_history.scrub(txt, limit=10 ** 6) == txt


# ── the queue (§9) ───────────────────────────────────────────────────────────────


@dataclass
class Entry:
    kind: str
    eid: str
    severity: str
    created: float                    # time.monotonic() la capturare (expirarea NU se reînnoieşte)
    dest_gen: int
    args: dict = field(default_factory=dict)
    size: int = 0
    report: dict | None = None        # events_lost: motivele raportate (înapoi la `pending` dacă nu pleacă)


class _Bucket:
    def __init__(self, cap: float, rate: float):
        self.cap, self.rate, self.tokens, self.at = cap, rate, cap, None

    def take(self, now: float) -> bool:
        if self.at is not None:
            self.tokens = min(self.cap, self.tokens + (now - self.at) * self.rate)
        self.at = now
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True
        return False


def _keep(kind: str, args) -> dict:
    """Only the kind's field names, strings bounded: nothing else is held in memory."""
    names = {n for n, _k, _g in EVENTS[kind].fields}
    out = {}
    for k, v in (args or {}).items():
        if k not in names:
            continue
        out[k] = v[:STR_MAX] if isinstance(v, str) else v
    return out


class Queue:
    def __init__(self):
        self.notify = None
        self.reset()

    def reset(self) -> None:
        self.q: collections.deque = collections.deque()
        self.bytes = 0
        self.inflight: dict = {}
        self.mode = "unknown"         # unknown | open | disabled | held | collision | stopped
        self.dest = None
        self.dest_gen = 0
        self.pending = collections.Counter()
        self.pending_since = 0
        self.window: collections.deque = collections.deque()   # (wall, reason, n) pe 24 h
        self.rate = _Bucket(RATE_BURST, RATE_PER_S)
        self.kind_rate: dict = {}
        self.stats = collections.Counter()
        self.reported_at = 0.0
        self.report_now = False

    # ── loss accounting ──
    def lose(self, reason: str, n: int = 1) -> None:
        if n <= 0:
            return
        if reason not in REASONS:
            reason = "field_rejected"
        wall = time.time()
        if not self.pending:
            self.pending_since = int(wall)
        self.pending[reason] += n
        self.window.append((wall, reason, n))
        self.stats["lost"] += n
        while self.window and wall - self.window[0][0] > WINDOW_24H:
            self.window.popleft()

    def _forget(self, e: Entry, reason: str) -> None:
        """An entry that will not be sent: its loss, or (events_lost) its counts back to pending."""
        if e.report is not None:
            for r, n in e.report.items():
                if not self.pending:
                    self.pending_since = int(time.time())
                self.pending[r] += n
            return
        self.lose(reason)

    def clear_losses(self) -> None:
        """A copy decision (§12.2): the original's unreported losses are not the copy's."""
        self.pending = collections.Counter()
        self.pending_since = 0
        self.window.clear()

    def lost_24h(self) -> dict:
        now = time.time()
        while self.window and now - self.window[0][0] > WINDOW_24H:
            self.window.popleft()
        out = collections.Counter()
        for _w, r, n in self.window:
            out[r] += n
        return dict(out)

    # ── capture (from email_alerts._fire) ──
    def capture(self, kind: str, key, severity: str, args=None) -> str:
        """Never raises, never blocks. Returns what happened (tests, the call-site walk)."""
        try:
            what_key = (args or {}).get("what_key") if key == "security_change" else None
            ev, sev = dispatch(kind, key, severity, what_key)
            if not ev:
                self.stats[sev] += 1
                if sev == "unmapped":
                    log.warning("mqtt: alert (%s, %s, %s) has no event mapping; not published",
                                str(kind)[:32], str(key)[:40], str(severity)[:10])
                return sev
            if not kind_on(ev):
                self.stats["off"] += 1
                return "off"
            if self.mode in ("disabled", "stopped"):
                # publicarea oprită: nu e o pierdere (nimic nu era configurat să plece)
                self.stats["not_published"] += 1
                return "not_published"
            if self.mode in ("held", "collision"):
                self.lose("held")
                return "held"
            now = time.monotonic()
            kb = self.kind_rate.setdefault(ev, _Bucket(KIND_BURST, KIND_PER_S))
            # întâi plafonul pe tip, apoi cel global: o rafală dintr-un tip nu consumă jetoanele celorlalte
            if not kb.take(now) or not self.rate.take(now):
                self.lose("rate_limited")
                return "rate_limited"
            a = _keep(ev, args)
            e = Entry(kind=ev, eid=ulid(), severity=sev, created=now, dest_gen=self.dest_gen, args=a,
                      size=len(json.dumps(a, default=str)) + 256)
            self._push(e)
            self.stats["captured"] += 1
            self._notify()
            return "queued"
        except Exception as e:            # noqa: BLE001 — alerta nu cade din cauza noastră
            log.warning("mqtt: an event could not be captured (%s)", type(e).__name__)
            self.lose("field_rejected")
            return "field_rejected"

    def _push(self, e: Entry, head: bool = False) -> None:
        if head:
            self.q.appendleft(e)
        else:
            self.q.append(e)
        self.bytes += e.size
        while len(self.q) > QUEUE_MAX or self.bytes > QUEUE_BYTES:
            # drop-oldest, dar niciodată raportul events_lost (review L2: s-ar fi evacuat singur din cap)
            idx = next((i for i, x in enumerate(self.q) if x.report is None), None)
            if idx is None:
                break
            old = self.q[idx]
            del self.q[idx]
            self.bytes -= old.size
            self._forget(old, "queue_full")

    def _notify(self) -> None:
        fn = self.notify
        if fn is not None:
            try:
                fn()
            except Exception:             # noqa: BLE001
                pass

    # ── route binding (§9, §11.3) ──
    def bind(self, dest, mode: str) -> None:
        """The link's current decision. A destination move drops everything queued (`route_changed`);
        nothing is queued while held, disabled or in collision."""
        if mode == "open":
            if self.dest is not None and dest != self.dest:
                if dest[:3] == self.dest[:3] and not self.dest[3]:
                    # identitatea tocmai s-a născut (env, primul boot): aceeaşi destinaţie, fără pierdere
                    self.dest_gen += 1
                    for e in self.q:
                        e.dest_gen = self.dest_gen
                else:
                    self.drop_all("route_changed")    # review L1: orice altă diferenţă e o mutare
            self.dest = dest
        elif mode in ("held", "collision"):
            self.drop_all("held")
        elif mode == "disabled":
            if self.mode == "unknown":
                self._clear_silent()
            else:
                self.drop_all("disabled")
        self.mode = mode

    def drop_all(self, reason: str) -> None:
        if reason == "route_changed":
            self.dest_gen += 1            # şi ce se întoarce din zbor de pe ruta veche se aruncă
        while self.q:
            e = self.q.popleft()
            self._forget(e, reason)
        self.bytes = 0

    def _clear_silent(self) -> None:
        self.q.clear()
        self.bytes = 0

    # ── the send side (mqttlink.Link._events_tick) ──
    def take(self, now: float | None = None):
        """The next entry to send, or None. Expired, moved or switched-off entries are dropped here."""
        now = time.monotonic() if now is None else now
        while self.q:
            e = self.q.popleft()
            self.bytes -= e.size
            if e.dest_gen != self.dest_gen:
                self._forget(e, "route_changed")
                continue
            if now - e.created >= TTL:
                self._forget(e, "expired")
                continue
            return e
        self.bytes = 0
        return None

    def sent(self, e: Entry) -> None:
        self.inflight[e.eid] = e

    def requeue(self, e: Entry) -> None:
        """Back to the head with the same eid (§8.3); never past its expiry or its destination."""
        if self.mode not in ("open", "unknown"):
            self._forget(e, "held" if self.mode in ("held", "collision") else "disabled")
        elif e.dest_gen != self.dest_gen:
            self._forget(e, "route_changed")
        else:
            self._push(e, head=True)

    def unsend(self, e: Entry, reason: str) -> None:
        self._forget(e, reason)

    def result(self, e: Entry, rc: int) -> None:
        """The PUBACK of an event: 0x00 / 0x10 = done; ≥ 0x80 = `rejected`, never retried; the
        connection gone (−1) = back to the head with the same eid."""
        if self.inflight.pop(e.eid, None) is None:
            return                        # deja socotit (oprire curată)
        if rc in (0x00, 0x10):
            self.stats["sent"] += 1
            return
        if rc == -1:
            self.requeue(e)
            self._notify()
            return
        self.stats["rejected_rc_%02x" % (rc & 0xFF)] += 1
        self._forget(e, "rejected")

    def on_connect(self) -> None:
        self.report_now = True

    def maybe_report(self, now: float | None = None) -> None:
        """One `events_lost` at the head: after a connect, then at most once a minute (§9)."""
        now = time.monotonic() if now is None else now
        if not self.pending or self.mode != "open":
            return
        if any(e.report is not None for e in self.q) or any(e.report is not None for e in self.inflight.values()):
            return
        if not self.report_now and now - self.reported_at < REPORT_EVERY:
            return
        reasons = dict(self.pending)
        args = {"count": sum(reasons.values()), "since": self.pending_since, "reasons": reasons}
        self.pending = collections.Counter()
        self.pending_since = 0
        self.report_now = False
        self.reported_at = now
        self._push(Entry(kind="events_lost", eid=ulid(), severity="warning", created=now, dest_gen=self.dest_gen,
                         args=args, size=512, report=reasons), head=True)

    def shutdown(self) -> None:
        """Clean stop: whatever is still queued or awaiting PUBACK is lost as `shutdown`."""
        for e in list(self.inflight.values()) + list(self.q):
            self._forget(e, "shutdown")
        self.inflight.clear()
        self.q.clear()
        self.bytes = 0
        self.mode = "stopped"

    def status(self) -> dict:
        return {"queued": len(self.q), "bytes": max(0, self.bytes), "inflight": len(self.inflight), "mode": self.mode,
                "lost_24h": self.lost_24h(), "pending": dict(self.pending),
                "unmapped": self.stats["unmapped"], "sent": self.stats["sent"]}


Q = Queue()


def capture(kind: str, key, severity: str, args=None) -> str:
    return Q.capture(kind, key, severity, args)


# ── the losses left at a clean stop, for the next boot (§9 `shutdown`) ─────────────


async def save_losses(mqtt_id: str) -> None:
    if not Q.pending or not mqtt_id:
        return
    doc = {"id": mqtt_id, "since": Q.pending_since, "reasons": dict(Q.pending)}
    await db.set_setting(K_LOST, json.dumps(doc, sort_keys=True))


async def load_losses(mqtt_id: str) -> None:
    """Read once at start and removed: only for the same deployment id (a copy starts clean)."""
    raw = await db.get_setting(K_LOST)
    if raw is None:
        return
    await db.execute("DELETE FROM app_settings WHERE key=?", K_LOST)
    try:
        doc = json.loads(raw)
        if not isinstance(doc, dict) or doc.get("id") != mqtt_id or not mqtt_id:
            return
        for r, n in _reasons(doc.get("reasons")).items():
            Q.pending[r] += n
        since = doc.get("since")
        if Q.pending and isinstance(since, int) and 0 < since <= 4102444800:
            Q.pending_since = min(Q.pending_since or since, since)
        elif Q.pending and not Q.pending_since:
            Q.pending_since = int(time.time())
    except (ValueError, TypeError):
        return
