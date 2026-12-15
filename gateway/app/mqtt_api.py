"""Event publishing over MQTT: the Settings routes (3.9, docs/design/EVENT-PUBLISHING.md §11.4).

API only (the Settings card is phase 4). Phase 2 adds the route revisions with the persisted
retirement handoff (§11.3: a move or a disable commits the new route and an `mqtt_handoff` row
through the FULL writer; route saves answer 409 `settings.mqttBusy` while one is pending) and
`/api/settings/mqtt/retired` (dismiss an unresolved retirement after the manual clean-up). Every route needs `settings.manage`; every
mutation re-authenticates (`stepup.reauth_for_access_change`: silencing alerts or pointing them
elsewhere is an attacker goal); enabling publishing, Reconnect after a collision and the hold
decision also need **Owner level** at scope all (`authz.owner_level`). Audited (field names, the
broker host, the result — never a credential) and announced with `notify_security_change`.
Own router, mounted in main.py; nothing here imports api.py.
"""
import json
import logging
import secrets
import time

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel

from . import audit, authz, db, email_alerts, mqttevents, mqtthold, mqttlink, mqttqueue, security, stepup, syshealth
from .errors import ApiError

log = logging.getLogger("webterm")

router = APIRouter(dependencies=[Depends(authz.declared)])

# Codurile pe care le ridică modulele de jos (mqttlink / mqtthold) prin excepţiile lor; scrise aici ca
# literali, ca garda i18n (tests/i18n_catalog_test.py) să le vadă. Un cod care nu e în listă devine
# o eroare generică (niciodată un cod netradus în UI).
_LOWER_CODES = dict((
    ("url", "settings.mqttUrlInvalid"),
    ("tls", "settings.mqttTlsRequired"),
    ("address", "settings.mqttAddressRefused"),
    ("ca", "settings.mqttCaInvalid"),
    ("prefix", "settings.mqttPrefixInvalid"),
    ("username", "settings.mqttUsernameInvalid"),
    ("inc", "settings.mqttIncInvalid"),
    ("stale", "settings.mqttStale"),
    ("held", "settings.mqttHeld"),
    ("unreadable", "settings.mqttReceiptUnreadable"),
    ("hold", "settings.mqttHoldInvalid"),
    ("rate", "settings.mqttTestRate"),
    ("busy", "settings.mqttBusy"),
    ("managed", "settings.mqttManagedMissing"),
))
_KNOWN = frozenset(_LOWER_CODES.values())


def _lower(e) -> ApiError:
    if e.code in _KNOWN:
        return ApiError(e.status, e.code, e.detail)
    return ApiError(500, "settings.mqttFailed", "the MQTT settings operation failed")


class _Reauth(BaseModel):
    current_password: str = ""
    totp_code: str = ""
    email_code: str = ""
    stepup_grant: str = ""


class MqttIn(_Reauth):
    # review L3: câmpurile necunoscute nu se ignoră în tăcere (un client vechi / greşit ar crede că a salvat
    # ceva); le refuzăm explicit cu 400 şi un cod tradus (FastAPI ar răspunde 422 fără cod)
    model_config = {"extra": "allow"}
    rev: int = 0                   # garda: revizia rutei pe care a citit-o formularul
    switches_only: bool = False    # doar comutatoarele (se salvează şi cu o retragere în aşteptare)
    switches_rev: int = 0          # review L2: garda comutatoarelor (revizia pe care a citit-o formularul)
    kinds: dict | None = None      # {familie / tip de eveniment: bool}; None = neschimbat
    meta: dict | None = None       # {names, emails, ips}; None = neschimbat
    source: str = "stored"         # stored | managed (brokerul inclus, fişierele din /run/webterm-mqtt)
    enabled: bool = False
    url: str = ""
    username: str = ""
    password: str = ""             # gol = păstrează parola existentă
    clear_password: bool = False
    ca_pem: str = ""
    prefix: str = "evershell"
    name: str = ""


class ReconnectIn(_Reauth):
    rev: int


class RetiredIn(_Reauth):
    op_id: str


class HoldIn(_Reauth):
    hold_rev: str
    decision: str
    original_stopped: bool = False
    original_inc: str = ""


def _owner_level(request) -> bool:
    """Owner level over every host: the predefined Owner or a role carrying an Owner-only permission
    (authz.owner_level), at scope all. An automation token never is (it cannot re-authenticate)."""
    g = authz.grants_of(request)
    return any(authz.owner_level(b) and b.scope_kind == "all" for b in g.bindings)


async def _route_json() -> dict:
    row = await db.fetchone("SELECT * FROM mqtt_broker WHERE id=1")
    env = mqttlink.ENV
    if row is not None and row["source"] == "managed":
        # §11.1: valorile vin din fişiere (doar citite, niciodată parola); `managed_error` = de ce nu
        r = await mqttlink.load_route()
        m = mqttlink.managed_public()
        cfg = {"source": "managed", "enabled": bool(row["enabled"]), "url": r.url, "username": r.username,
               "has_password": bool(m.get("has_password")), "ca_pem": r.ca_pem, "prefix": row["prefix"],
               "name": row["name"], "rev": int(row["rev"]),
               "collision": row["collision_rev"] is not None and row["collision_rev"] == row["rev"],
               "from_env": False, "managed_error": r.managed_error, "managed_dest": row["managed_dest"] or ""}
    elif row is not None:
        cfg = {"source": row["source"], "enabled": bool(row["enabled"]), "url": row["url"],
               "username": row["username"] or "", "has_password": bool(row["password_encrypted"]),
               "ca_pem": row["ca_pem"] or "", "prefix": row["prefix"], "name": row["name"], "rev": int(row["rev"]),
               "collision": row["collision_rev"] is not None and row["collision_rev"] == row["rev"],
               "from_env": False}
    elif env["route"] is not None:
        r = env["route"]
        cfg = {"source": "env", "enabled": r.enabled, "url": r.url, "username": r.username,
               "has_password": bool(r.env_password or r.password_file), "ca_pem": r.ca_pem, "prefix": r.prefix,
               "name": r.name, "rev": 0, "collision": (await db.get_setting(mqttlink.K_ENV_COLLISION)) == mqttlink.env_digest(r),
               "from_env": True}
    else:
        cfg = {"source": "stored", "enabled": False, "url": "", "username": "", "has_password": False,
               "ca_pem": "", "prefix": "evershell", "name": "", "rev": 0, "collision": False, "from_env": False}
    cfg.setdefault("managed_error", "")
    cfg["managed"] = mqttlink.managed_public()
    cfg["switches"] = await _switches_json()
    cfg["env_error"] = env["error"]
    cfg["mqtt_id"] = await db.get_setting(mqtthold.K_ID) or ""
    cfg["status"] = mqttlink.LINK.status()
    cfg["hold"] = mqtthold.public_state()
    cfg["handoffs"] = await _handoffs_json()
    # alerts.mqtt exact cum îl vede System health (acelaşi cod, nu o copie în browser): motivul afişat
    try:
        res = await syshealth.c_mqtt()
        cfg["health"] = ({"severity": res.severity, "key": res.key, "params": res.params, "rec": res.rec}
                         if res is not None else None)
    except Exception as e:                        # noqa: BLE001 — cardul arată „necunoscut”, nu tace
        log.warning("mqtt: alerts.mqtt could not be evaluated for Settings (%s)", type(e).__name__)
        cfg["health"] = {"severity": "unknown", "key": "", "params": {}, "rec": ""}
    return cfg


async def _handoffs_json() -> list:
    """The retirements (§11.3), newest first; never a credential column. `cleanup` = the manual
    clean-up for an old destination that was not retired (failed / restored)."""
    rows = await db.fetchall("SELECT op_id, mqtt_id, from_rev, to_rev, old_url, old_prefix, state, code, "
                             "created_at, finished_at FROM mqtt_handoff ORDER BY created_at DESC LIMIT 20")
    cur_id = await db.get_setting(mqtthold.K_ID) or ""
    out = []
    for r in rows:
        d = dict(r)
        d["blocked"] = r["state"] == "pending" and r["mqtt_id"] != cur_id     # L3: only an Owner may discard it
        d["unresolved"] = r["state"] in ("failed", "restored")
        d["cleanup"] = ("mosquitto_pub -r -n -t %s/%s/status" % (r["old_prefix"], r["mqtt_id"])
                        if d["unresolved"] else "")
        out.append(d)
    return out


_ROUTE_FIELDS = frozenset({"enabled", "source", "url", "username", "ca_pem", "prefix", "password"})
# §6: familiile snapshot-ului sunt pornite implicit; tipurile de eveniment după coloana „Default" din §6.2
_SWITCH_DEFAULTS = dict([(f, True) for f in mqttevents.FAMILIES]
                        + [(k, bool(spec.default)) for k, spec in mqttqueue.EVENTS.items() if spec.default is not None])
_META_DEFAULTS = {"names": True, "emails": False, "ips": False}


@router.get("/api/settings/mqtt")
async def get_mqtt(user=Depends(authz.perm('settings.manage'))):
    """The configuration without the password (has_password only), the link status and the hold."""
    return await _route_json()


def _norm_switches(raw_kinds, raw_meta) -> tuple:
    """The stored switches, normalized: (kinds deviations from the §6 defaults or None when the stored
    value is unreadable, meta {names, emails, ips} or None when unreadable)."""
    kinds = None
    try:
        doc = json.loads(raw_kinds) if raw_kinds else {}
        if isinstance(doc, dict):
            kinds = {k: v for k, v in doc.items() if k in _SWITCH_DEFAULTS and isinstance(v, bool)
                     and v != _SWITCH_DEFAULTS[k]}
    except (ValueError, TypeError):
        kinds = None
    meta = None
    try:
        doc = json.loads(raw_meta) if raw_meta else {}
        if isinstance(doc, dict):
            meta = {k: (doc[k] is True) if k in doc else d for k, d in _META_DEFAULTS.items()}
    except (ValueError, TypeError):
        meta = None
    return kinds, meta


def _switch_catalog() -> dict:
    """Every switch with its §6 default: the snapshot families (on) and the event kinds (§6.2)."""
    return {"families": [{"kind": f, "default": True} for f in mqttevents.FAMILIES],
            "events": [{"kind": k, "category": spec.group, "default": bool(spec.default)}
                       for k, spec in mqttqueue.EVENTS.items() if spec.default is not None]}


async def _switches_json() -> dict:
    kinds, meta = _norm_switches(await db.get_setting(mqttevents.K_KINDS), await db.get_setting(mqttevents.K_META))
    eff = {k: (kinds or {}).get(k, d) for k, d in _SWITCH_DEFAULTS.items()}
    if kinds is None:
        # review L6 (faza 3): ilizibil → niciun tip de eveniment pleacă (fail closed); UI-ul o arată
        eff.update({k: False for k in _SWITCH_DEFAULTS if k not in mqttevents.FAMILIES})
    return {"kinds": eff, "kinds_unreadable": kinds is None, "rev": await _switches_rev(),
            "meta": meta if meta is not None else {"names": False, "emails": False, "ips": False},
            "meta_unreadable": meta is None, "catalog": _switch_catalog()}


K_SWITCHES_REV = "mqtt_switches_rev"


async def _switches_rev() -> int:
    try:
        return int(await db.get_setting(K_SWITCHES_REV) or 0)
    except (TypeError, ValueError):
        return -1                         # ilizibilă: nicio salvare nu se potriveşte până nu se repară


def _onoff(v) -> str:
    return "on" if v else "off"


def _switch_detail(cur_kinds, new_kinds, cur_meta, new_meta) -> str:
    """Review L1: the audit names every switch that moved and its direction (never a value)."""
    parts = []
    for k in sorted(new_kinds or {}):
        old = (cur_kinds or {}).get(k, _SWITCH_DEFAULTS.get(k)) if cur_kinds is not None else None
        if old is None or old != new_kinds[k]:
            parts.append("%s %s → %s" % (k, "unreadable" if old is None else _onoff(old), _onoff(new_kinds[k])))
    for k in ("names", "emails", "ips"):
        if new_meta is None:
            break
        old = (cur_meta or {}).get(k) if cur_meta is not None else None
        if old is None or old != new_meta[k]:
            parts.append("%s %s → %s" % (k, "unreadable" if old is None else _onoff(old), _onoff(new_meta[k])))
    return "; ".join(parts)


def _validate_switches(body) -> tuple:
    """The switches of a save: (kinds map or None, meta map or None); 400 on an unknown key."""
    kinds = meta = None
    if body.kinds is not None:
        if not isinstance(body.kinds, dict) or any(k not in _SWITCH_DEFAULTS or not isinstance(v, bool)
                                                   for k, v in body.kinds.items()):
            raise ApiError(400, "settings.mqttSwitchInvalid", "unknown event-publishing switch")
        kinds = dict(body.kinds)
    if body.meta is not None:
        if not isinstance(body.meta, dict) or any(k not in _META_DEFAULTS or not isinstance(v, bool)
                                                  for k, v in body.meta.items()):
            raise ApiError(400, "settings.mqttSwitchInvalid", "unknown event-publishing switch")
        meta = dict(body.meta)
    return kinds, meta


def _old_dest(old_route) -> tuple:
    """The destination (host, port) an enabled old route published to. A managed source whose files
    are gone or moved published to the saved `managed_dest`."""
    if old_route.managed and old_route.managed_error:
        h, _, p = (old_route.managed_dest or "").rpartition(":")
        return (h, int(p)) if h and p.isascii() and p.isdigit() else ("", 0)
    return old_route.host, old_route.port


def _handoff_stmt(old_route, mqtt_id, cur_rev, now) -> tuple:
    """INV-15 (docs/design/INVARIANTS.md): §11.3: the handoff row freezing everything the retirement needs. A managed old source is
    copied from the files NOW (the retirement never re-reads them); when they are gone or name
    another broker, the old credential is lost: `failed`, `no_credentials`, with the manual clean-up."""
    host, port = _old_dest(old_route)
    state, code, finished = "pending", "", None
    old_url, old_ca = old_route.url, old_route.ca_pem or None
    u_enc = p_enc = None
    if old_route.env:
        pw = mqttlink._password_of(old_route)
        u_enc = security.encrypt_secret(old_route.username) if old_route.username else None
        p_enc = security.encrypt_secret(pw) if pw else None
    elif old_route.managed:
        pw = None if old_route.managed_error else mqttlink._password_of(old_route)
        if pw is None:
            state, code, finished = "failed", "no_credentials", now
            old_url, old_ca = "mqtts://%s:%d" % ("[%s]" % host if ":" in host else host, port), None
        else:
            u_enc = security.encrypt_secret(old_route.username) if old_route.username else None
            p_enc = security.encrypt_secret(pw) if pw else None
        del pw
    else:
        u_enc = security.encrypt_secret(old_route.username) if old_route.username else None
        p_enc = old_route.password_encrypted
    return ("INSERT INTO mqtt_handoff(op_id, mqtt_id, from_rev, to_rev, old_url, old_prefix, "
            "old_username_encrypted, old_password_encrypted, old_ca_pem, state, code, created_at, finished_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (secrets.token_hex(16), mqtt_id, cur_rev, cur_rev + 1, old_url, old_route.prefix,
             u_enc, p_enc, old_ca, state, code, now, finished)), state


@router.post("/api/settings/mqtt")
async def save_mqtt(body: MqttIn, request: Request, user=Depends(authz.perm('settings.manage'))):
    """Save the route and/or the switches (§11.4). `switches_only` saves just the per-kind and
    metadata switches (they also save while a retirement is pending, §11.3) and applies them at
    once (`mqttevents.load_switches`): queued events, the next snapshot and status render under them."""
    if mqtthold.STATE["held"]:
        raise ApiError(409, "settings.mqttHeld", "publishing is held after a restore or a move: decide first")
    if body.model_extra:
        raise ApiError(400, "settings.mqttFieldUnknown", "unknown field(s): %s" % ", ".join(
            sorted(str(k)[:40] for k in body.model_extra)[:5]))
    if body.source not in ("stored", "managed"):
        raise ApiError(400, "settings.mqttSourceInvalid", "source must be stored or managed")
    if not body.switches_only and (body.kinds is not None or body.meta is not None):
        # review L3: o salvare de rută nu atinge comutatoarele (garda lor e alta) — se trimit separat
        raise ApiError(400, "settings.mqttSwitchesSeparate", "save the switches on their own (switches_only)")
    if body.switches_only:
        return await _save_switches(body, request, user)
    row = await db.fetchone("SELECT * FROM mqtt_broker WHERE id=1")
    cur_rev = int(row["rev"]) if row else 0
    if body.rev != cur_rev:
        raise ApiError(409, "settings.mqttStale", "the settings changed since the page was loaded; reload")
    # ── ruta ──
    managed = None
    try:
        if body.source == "managed":
            managed = mqttlink.read_managed()
            host, port = managed["host"], managed["port"]
            url, username, ca = managed["url"], managed["username"], managed["ca_pem"]
        else:
            host, port = mqttlink.parse_url(body.url) if (body.url.strip() or body.enabled) else ("", 0)
            url = body.url.strip()
            username = mqttlink.validate_username(body.username.strip())
            ca = mqttlink.validate_ca(body.ca_pem)
        prefix = mqttlink.validate_prefix(body.prefix)
    except mqttlink.LinkError as e:
        raise _lower(e) from None
    name = mqttlink.clean_name(body.name)
    old_route = await mqttlink.load_route() if row is not None else None
    was_enabled = bool(row["enabled"]) if row else False
    old_source = row["source"] if row else "stored"
    new = {"enabled": bool(body.enabled), "source": body.source, "dest": (host, port), "username": username,
           "ca_pem": ca, "prefix": prefix, "name": name}
    if row is not None and old_route is not None and old_source == "managed":
        old = {"enabled": was_enabled, "source": "managed", "dest": _old_dest(old_route),
               "username": old_route.username, "ca_pem": old_route.ca_pem, "prefix": old_route.prefix,
               "name": old_route.name}
    else:
        try:
            odest = mqttlink.parse_url(row["url"]) if row and row["url"] else ("", 0)
        except mqttlink.LinkError:
            odest = ("", 0)
        old = {"enabled": was_enabled, "source": old_source, "dest": odest,
               "username": (row["username"] or "") if row else "", "ca_pem": (row["ca_pem"] or "") if row else "",
               "prefix": row["prefix"] if row else "evershell", "name": row["name"] if row else ""}
    changed = [("url" if k == "dest" else k) for k in new if new[k] != old[k]]
    if body.source == "stored" and (body.password or (body.clear_password and row and row["password_encrypted"])):
        changed.append("password")
    if row is None and not changed:
        changed.append("created")
    if not changed:
        return await _route_json()
    route_change = bool(set(changed) & _ROUTE_FIELDS)
    if route_change and await mqttlink.pending_handoff() is not None:
        # §11.3: o operaţie o dată — A→B→A se serializează, fiecare mutare retrage exact ce a părăsit
        raise ApiError(409, "settings.mqttBusy", "the previous destination is still being retired; try again")
    if new["enabled"] and not was_enabled and not _owner_level(request):
        raise ApiError(403, "settings.mqttOwnerOnly", "only an Owner can turn event publishing on")
    if route_change and old_route is not None and old_route.managed_error == "managed_moved" \
            and not _owner_level(request):
        # §11.3: o destinaţie gestionată mutată se reia doar când un Owner resalvează sursa
        raise ApiError(403, "settings.mqttOwnerOnly", "only an Owner can save the moved bundled broker again")
    await stepup.reauth_for_access_change(user, request, body, "change event publishing (MQTT)")
    if host:
        try:
            await mqttlink.check_resolves_allowed(host, port)
        except mqttlink.LinkError as e:
            raise _lower(e) from None
    if new["enabled"]:
        try:
            await mqtthold.ensure_identity(prefer=managed["id"] if managed else "")
        except mqtthold.HoldError as e:
            raise _lower(e) from None
    now = time.time()
    if managed is not None:
        # §11.1: sursa gestionată NU păstrează nicio copie a valorilor, doar destinaţia ei (`managed_dest`)
        row_vals = (int(new["enabled"]), "managed", "", None, None, None, prefix, name,
                    mqttlink.managed_dest_of(host, port))
    else:
        pw_enc = row["password_encrypted"] if row and old_source == "stored" else None
        if pw_enc and old["dest"] != new["dest"] and not (body.clear_password or body.password):
            raise ApiError(400, "connection.retargetNeedsPassword", "re-enter the broker password")
        if body.clear_password:
            pw_enc = None
        if body.password:
            pw_enc = security.encrypt_secret(body.password)
        row_vals = (int(new["enabled"]), "stored", url, username or None, pw_enc, ca or None, prefix, name, None)
    if row is None:
        stmt = ("INSERT INTO mqtt_broker(id, enabled, source, url, username, password_encrypted, ca_pem, prefix, "
                "name, managed_dest, rev, updated_at) VALUES(1,?,?,?,?,?,?,?,?,?,1,?) ON CONFLICT(id) DO NOTHING",
                row_vals + (now,))
    else:
        stmt = ("UPDATE mqtt_broker SET enabled=?, source=?, url=?, username=?, password_encrypted=?, "
                "ca_pem=?, prefix=?, name=?, managed_dest=?, rev=rev+?, updated_at=? WHERE id=1 AND rev=?",
                row_vals + (1 if route_change else 0, now, cur_rev))
    stmts = [stmt]
    moved = ""
    # §11.3: o MUTARE (altă destinaţie = host:port, prefix, id) sau o DEZACTIVARE a unei rute pornite
    # = o predare persistată: rândul îngheaţă destinaţia veche şi credenţialele ei (*_encrypted) şi se
    # comite FULL în aceeaşi tranzacţie cu ruta nouă. O schimbare de credenţiale pe aceeaşi destinaţie
    # nu retrage nimic (doar reconectare, coada rămâne).
    if old_route is None and row is None:
        old_route = await mqttlink.load_route()           # ruta din env, dacă există (fără rând)
    mqtt_id = await db.get_setting(mqtthold.K_ID) or ""
    if route_change and old_route is not None and old_route.enabled and mqtthold.valid_mqtt_id(mqtt_id) \
            and _old_dest(old_route)[0]:
        same_dest = (host, port, prefix) == _old_dest(old_route) + (old_route.prefix,)
        if not new["enabled"] or not same_dest or old_route.managed_error == "managed_moved":
            moved = "disable" if not new["enabled"] else "move"
            hstmt, hstate = _handoff_stmt(old_route, mqtt_id, cur_rev, now)
            stmts.append(hstmt)
            if hstate == "failed":
                stmts.append(mqtthold.PRUNE_HANDOFFS_SQL)
                moved += ", not retired: the old credential is gone"
    # L7: gardat de `rev` (o salvare concurentă pierdută → 409, fără audit şi fără anunţ), prin scriitorul
    # FULL, sub lacătul lui: verificarea „nicio predare în aşteptare” şi scrierea sunt atomice
    async with mqtthold.WRITER.lock:
        if route_change and await mqttlink.pending_handoff() is not None:
            raise ApiError(409, "settings.mqttBusy", "the previous destination is still being retired; try again")
        try:
            await mqtthold.WRITER.commit(stmts, require=(0,))
        except mqtthold.StaleWrite:
            raise ApiError(409, "settings.mqttStale", "the settings changed since the page was loaded; reload") from None
        except Exception as e:                    # noqa: BLE001 — scriitorul FULL a eşuat: nimic schimbat
            log.error("mqtt: the settings could not be committed (%s)", type(e).__name__)
            raise ApiError(500, "settings.mqttFailed", "the MQTT settings could not be stored") from None
    if moved.startswith("move") and old_route is not None and old_route.managed_error == "managed_moved":
        # §11.3: resalvarea sursei mutate aruncă coada legată de destinaţia veche
        mqttqueue.Q.drop_all("route_changed")
    detail = "mqtt: broker %s; changed %s; enabled %s → %s%s" % (
        host or "-", ", ".join(sorted(changed)), "on" if was_enabled else "off",
        "on" if new["enabled"] else "off", "; the old destination is retired (%s)" % moved if moved else "")
    audit.detail(request, detail)
    email_alerts.notify_security_change("the event publishing (MQTT) settings were changed",
                                        security.client_ip(request), user["email"], fleet=True,
                                        user_id=user["id"], what_key="mqtt_changed")
    mqttlink.LINK.kick()
    return await _route_json()


async def _save_switches(body, request, user) -> dict:
    """Switches only (§5.3, §6): saved also while a retirement is pending, never a route row (an env
    route stays in force), guarded by their own revision (review L2), and applied AT ONCE: queued
    events render at send time, the next snapshot ≤ 1 s, the next status (phase-3 carried item)."""
    kinds_in, meta_in = _validate_switches(body)
    cur_rev = await _switches_rev()
    if body.switches_rev != cur_rev:
        raise ApiError(409, "settings.mqttStale", "the switches changed since the page was loaded; reload")
    cur_kinds, cur_meta = _norm_switches(await db.get_setting(mqttevents.K_KINDS),
                                         await db.get_setting(mqttevents.K_META))
    stmts, changed, new_kinds, new_meta = [], [], None, None
    if kinds_in is not None:
        eff = {k: (cur_kinds or {}).get(k, d) for k, d in _SWITCH_DEFAULTS.items()}
        eff.update(kinds_in)
        dev = {k: v for k, v in sorted(eff.items()) if v != _SWITCH_DEFAULTS[k]}
        if cur_kinds is None or dev != cur_kinds:
            changed.append("kinds")
            new_kinds = kinds_in
            stmts.append(mqtthold.set_setting_sql(mqttevents.K_KINDS, json.dumps(dev, sort_keys=True)))
    if meta_in is not None:
        m = dict(cur_meta or _META_DEFAULTS)
        m.update(meta_in)
        if cur_meta is None or m != cur_meta:
            changed.append("meta")
            new_meta = m
            stmts.append(mqtthold.set_setting_sql(mqttevents.K_META, json.dumps(m, sort_keys=True)))
    if not changed:
        return await _route_json()
    await stepup.reauth_for_access_change(user, request, body, "change event publishing (MQTT)")
    guard = [("INSERT OR IGNORE INTO app_settings(key, value) VALUES(?, '0')", (K_SWITCHES_REV,)),
             ("UPDATE app_settings SET value=? WHERE key=? AND value=?", (str(cur_rev + 1), K_SWITCHES_REV, str(cur_rev)))]
    async with mqtthold.WRITER.lock:
        try:
            await mqtthold.WRITER.commit(guard + stmts, require=(1,))
        except mqtthold.StaleWrite:
            raise ApiError(409, "settings.mqttStale", "the switches changed since the page was loaded; reload") from None
        except Exception as e:                    # noqa: BLE001
            log.error("mqtt: the switches could not be committed (%s)", type(e).__name__)
            raise ApiError(500, "settings.mqttFailed", "the MQTT settings could not be stored") from None
    audit.detail(request, "mqtt: switches changed: %s" % (
        _switch_detail(cur_kinds, new_kinds, cur_meta, new_meta) or ", ".join(changed)))
    email_alerts.notify_security_change("the event publishing (MQTT) settings were changed",
                                        security.client_ip(request), user["email"], fleet=True,
                                        user_id=user["id"], what_key="mqtt_changed")
    try:
        await mqttevents.load_switches()
    except Exception as e:                        # noqa: BLE001
        # review L4: salvat dar NEaplicat → în memorie fail closed (fără nume / emailuri / IP-uri) până
        # reuşeşte o reîncărcare (refresh_all, ≤ 10 min, sau următoarea salvare), şi un răspuns de eroare
        mqttevents.switches_fail_closed()
        log.error("mqtt: the saved switches could not be applied (%s); names, emails and IPs are off until "
                  "they are", type(e).__name__)
        mqttlink.LINK.kick()
        raise ApiError(500, "settings.mqttSwitchesNotApplied",
                       "the switches were saved but could not be applied; personal data stays off until they are") from None
    mqttlink.LINK.kick()
    return await _route_json()


@router.post("/api/settings/mqtt/test")
async def test_mqtt(request: Request, user=Depends(authz.perm('settings.manage'))):
    """One `events/test`; waits ≤ 5 s for the PUBACK: ok, not_connected, not_authorized, timeout…"""
    try:
        result = await mqttlink.LINK.test_publish(user["id"])
    except mqttlink.LinkError as e:
        raise _lower(e) from None
    audit.detail(request, "mqtt test publish: %s" % result)
    return {"result": result}


@router.post("/api/settings/mqtt/reconnect")
async def reconnect_mqtt(body: ReconnectIn, request: Request, user=Depends(authz.perm('settings.manage'))):
    """Clears the persisted collision latch (§8.2): Owner level + re-auth + the route revision."""
    if not _owner_level(request):
        raise ApiError(403, "settings.mqttOwnerOnly", "only an Owner can reconnect after a collision")
    await stepup.reauth_for_access_change(user, request, body, "reconnect event publishing (MQTT)")
    if mqtthold.STATE["held"]:
        raise ApiError(409, "settings.mqttHeld", "publishing is held after a restore or a move: decide first")
    if not await mqttlink.LINK.clear_collision(body.rev):
        raise ApiError(409, "settings.mqttStale", "the settings changed since the page was loaded; reload")
    audit.detail(request, "mqtt: collision latch cleared (route rev %d)" % body.rev)
    email_alerts.notify_security_change("event publishing (MQTT) was reconnected after a client-id collision",
                                        security.client_ip(request), user["email"], fleet=True, user_id=user["id"],
                                        what_key="mqtt_reconnect")
    return await _route_json()


@router.post("/api/settings/mqtt/hold")
async def decide_hold(body: HoldIn, request: Request, user=Depends(authz.perm('settings.manage'))):
    """The restore / move decision (§12.2): `replaces` (the Owner confirms the original stopped for
    good, optionally with its current incarnation) or `copy` (new deployment id, publishing off,
    inherited credentials wiped). Owner level + re-auth + `hold_rev`."""
    if not _owner_level(request):
        raise ApiError(403, "settings.mqttOwnerOnly", "only an Owner can decide about a restored instance")
    if body.decision not in ("replaces", "copy"):
        raise ApiError(400, "settings.mqttHoldInvalid", "decision must be replaces or copy")
    if body.decision == "replaces" and not body.original_stopped:
        raise ApiError(400, "settings.mqttHoldInvalid", "confirm that the original instance has stopped for good")
    inc = (body.original_inc or "").strip().lower() if body.decision == "replaces" else ""
    await stepup.reauth_for_access_change(user, request, body, "decide about a restored instance (MQTT)")
    try:
        res = await mqtthold.decide(body.decision, body.hold_rev, inc, on_decided=mqttlink.LINK.kick)
    except mqtthold.HoldError as e:
        raise _lower(e) from None
    except Exception as e:                        # noqa: BLE001 — scriitorul FULL a eşuat: oprirea rămâne
        log.error("mqtt: the hold decision could not be committed (%s)", type(e).__name__)
        raise ApiError(500, "settings.mqttFailed", "the decision could not be stored; publishing stays held") from None
    if body.decision == "copy":
        mqttqueue.Q.clear_losses()                # review L5: o copie porneşte curată (şi în memorie)
    audit.detail(request, "mqtt: restore hold decided: %s%s" % (
        body.decision, " (original incarnation given)" if inc else ""))
    email_alerts.notify_security_change("a restored instance was declared %s for event publishing (MQTT)" % (
        "the replacement of the original" if body.decision == "replaces" else "a separate copy"),
        security.client_ip(request), user["email"], fleet=True, user_id=user["id"], what_key="mqtt_hold_decided",
        what_params={"decision": body.decision})
    out = await _route_json()
    out["decision"] = res
    return out


@router.post("/api/settings/mqtt/retired")
async def dismiss_retired(body: RetiredIn, request: Request, user=Depends(authz.perm('settings.manage'))):
    """Dismisses an unresolved retirement (`failed` or `restored`, §11.3) after the manual clean-up:
    the row is kept as `dismissed` and alerts.mqtt stops warning. Re-auth (stricter than the design's
    table: silencing a warning is an attacker goal, §17.5), audited, guarded by the handoff id."""
    op = (body.op_id or "").strip().lower()
    if len(op) != 32 or any(c not in "0123456789abcdef" for c in op):
        raise ApiError(409, "settings.mqttStale", "unknown retirement; reload")
    row = await db.fetchone("SELECT state, mqtt_id, old_url, old_prefix FROM mqtt_handoff WHERE op_id=?", op)
    cur_id = await db.get_setting(mqtthold.K_ID) or ""
    # L3: o predare în aşteptare creată sub ALT id de deployment nu rulează niciodată; Owner-ul o poate
    # renunţa (re-auth, audit), ceea ce îi şterge şi credenţialele
    foreign = row is not None and row["state"] == "pending" and row["mqtt_id"] != cur_id
    if row is None or (row["state"] not in ("failed", "restored") and not foreign):
        raise ApiError(409, "settings.mqttStale", "the retirement changed since the page was loaded; reload")
    if foreign and not _owner_level(request):
        raise ApiError(403, "settings.mqttOwnerOnly", "only an Owner can discard a retirement of another deployment")
    await stepup.reauth_for_access_change(user, request, body, "dismiss an unretired MQTT destination")
    async with mqtthold.WRITER.lock:
        try:
            await mqtthold.WRITER.commit([
                ("UPDATE mqtt_handoff SET state='dismissed', old_username_encrypted=NULL, old_password_encrypted=NULL, "
                 "finished_at=COALESCE(finished_at, ?) WHERE op_id=? AND (state IN ('failed','restored') OR "
                 "(state='pending' AND mqtt_id != ?))", (time.time(), op, cur_id)),
                mqtthold.PRUNE_HANDOFFS_SQL], require=(0,))
        except mqtthold.StaleWrite:
            raise ApiError(409, "settings.mqttStale", "the retirement changed since the page was loaded; reload") from None
        except Exception as e:                    # noqa: BLE001
            log.error("mqtt: the dismissal could not be committed (%s)", type(e).__name__)
            raise ApiError(500, "settings.mqttFailed", "the MQTT settings could not be stored") from None
    try:
        host = mqttlink.parse_url(row["old_url"])[0]
    except mqttlink.LinkError:
        host = "-"
    audit.detail(request, "mqtt: %s (broker %s, prefix %s, was %s)" % (
        "pending retirement of another deployment id discarded" if foreign else "unretired destination dismissed",
        host, row["old_prefix"], row["state"]))
    return await _route_json()
