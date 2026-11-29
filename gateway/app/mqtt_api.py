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
import logging
import secrets
import time

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel

from . import audit, authz, db, email_alerts, mqtthold, mqttlink, mqttqueue, security, stepup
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
    rev: int = 0                   # garda: revizia rutei pe care a citit-o formularul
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
    if row is not None:
        cfg = {"source": row["source"], "enabled": bool(row["enabled"]), "url": row["url"],
               "username": row["username"] or "", "has_password": bool(row["password_encrypted"]),
               "ca_pem": row["ca_pem"] or "", "prefix": row["prefix"], "name": row["name"], "rev": int(row["rev"]),
               "collision": row["collision_rev"] is not None and row["collision_rev"] == row["rev"],
               "from_env": False}
    elif env["route"] is not None:
        r = env["route"]
        cfg = {"source": "env", "enabled": r.enabled, "url": r.url, "username": r.username,
               "has_password": bool(r.env_password or r.password_file), "ca_pem": r.ca_pem, "prefix": r.prefix,
               "name": r.name, "rev": 0, "collision": (await db.get_setting(mqttlink.K_ENV_COLLISION)) == "1",
               "from_env": True}
    else:
        cfg = {"source": "stored", "enabled": False, "url": "", "username": "", "has_password": False,
               "ca_pem": "", "prefix": "evershell", "name": "", "rev": 0, "collision": False, "from_env": False}
    cfg["env_error"] = env["error"]
    cfg["mqtt_id"] = await db.get_setting(mqtthold.K_ID) or ""
    cfg["status"] = mqttlink.LINK.status()
    cfg["hold"] = mqtthold.public_state()
    cfg["handoffs"] = await _handoffs_json()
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


_ROUTE_FIELDS = frozenset({"enabled", "url", "username", "ca_pem", "prefix", "password"})


async def _env_old_credentials(r) -> tuple:
    """The env route's credential, frozen into a handoff (§11.3): encrypted at once, never kept."""
    pw = mqttlink._password_of(r)
    return (security.encrypt_secret(r.username) if r.username else None,
            security.encrypt_secret(pw) if pw else None)


@router.get("/api/settings/mqtt")
async def get_mqtt(user=Depends(authz.perm('settings.manage'))):
    """The configuration without the password (has_password only), the link status and the hold."""
    return await _route_json()


@router.post("/api/settings/mqtt")
async def save_mqtt(body: MqttIn, request: Request, user=Depends(authz.perm('settings.manage'))):
    if mqtthold.STATE["held"]:
        raise ApiError(409, "settings.mqttHeld", "publishing is held after a restore or a move: decide first")
    try:
        host, port = mqttlink.parse_url(body.url) if (body.url.strip() or body.enabled) else ("", 0)
        username = mqttlink.validate_username(body.username.strip())
        prefix = mqttlink.validate_prefix(body.prefix)
        ca = mqttlink.validate_ca(body.ca_pem)
    except mqttlink.LinkError as e:
        raise _lower(e) from None
    name = mqttlink.clean_name(body.name)
    row = await db.fetchone("SELECT * FROM mqtt_broker WHERE id=1")
    cur_rev = int(row["rev"]) if row else 0
    if body.rev != cur_rev:
        raise ApiError(409, "settings.mqttStale", "the settings changed since the page was loaded; reload")
    was_enabled = bool(row["enabled"]) if row else False
    url = body.url.strip()
    new = {"enabled": bool(body.enabled), "url": url, "username": username, "ca_pem": ca, "prefix": prefix,
           "name": name}
    old = {"enabled": was_enabled, "url": row["url"] if row else "", "username": (row["username"] or "") if row else "",
           "ca_pem": (row["ca_pem"] or "") if row else "", "prefix": row["prefix"] if row else "evershell",
           "name": row["name"] if row else ""}
    changed = [k for k in new if new[k] != old[k]]
    if body.password or (body.clear_password and row and row["password_encrypted"]):
        changed.append("password")
    if row is None and not changed:
        changed.append("created")
    if not changed:
        return await _route_json()
    if set(changed) & _ROUTE_FIELDS and await mqttlink.pending_handoff() is not None:
        # §11.3: o operaţie o dată — A→B→A se serializează, fiecare mutare retrage exact ce a părăsit
        raise ApiError(409, "settings.mqttBusy", "the previous destination is still being retired; try again")
    if new["enabled"] and not was_enabled and not _owner_level(request):
        raise ApiError(403, "settings.mqttOwnerOnly", "only an Owner can turn event publishing on")
    await stepup.reauth_for_access_change(user, request, body, "change event publishing (MQTT)")
    if host:
        try:
            await mqttlink.check_resolves_allowed(host, port)
        except mqttlink.LinkError as e:
            raise _lower(e) from None
    if new["enabled"]:
        try:
            await mqtthold.ensure_identity()
        except mqtthold.HoldError as e:
            raise _lower(e) from None
    pw_enc = row["password_encrypted"] if row else None
    if body.clear_password:
        pw_enc = None
    if body.password:
        pw_enc = security.encrypt_secret(body.password)
    route_change = bool(set(changed) & _ROUTE_FIELDS)
    now = time.time()
    if row is None:
        stmt = ("INSERT INTO mqtt_broker(id, enabled, source, url, username, password_encrypted, ca_pem, prefix, "
                "name, rev, updated_at) VALUES(1,?,?,?,?,?,?,?,?,1,?) ON CONFLICT(id) DO NOTHING",
                (int(new["enabled"]), "stored", url, username or None, pw_enc, ca or None, prefix, name, now))
    else:
        stmt = ("UPDATE mqtt_broker SET enabled=?, source='stored', url=?, username=?, password_encrypted=?, "
                "ca_pem=?, prefix=?, name=?, rev=rev+?, updated_at=? WHERE id=1 AND rev=?",
                (int(new["enabled"]), url, username or None, pw_enc, ca or None, prefix, name,
                 1 if route_change else 0, now, cur_rev))
    stmts = [stmt]
    moved = ""
    # §11.3: o MUTARE (altă destinaţie = host:port, prefix, id) sau o DEZACTIVARE a unei rute pornite
    # = o predare persistată: rândul îngheaţă destinaţia veche şi credenţialele ei (*_encrypted) şi se
    # comite FULL în aceeaşi tranzacţie cu ruta nouă. O schimbare de credenţiale pe aceeaşi destinaţie
    # nu retrage nimic (doar reconectare, coada rămâne).
    old_route = await mqttlink.load_route()
    mqtt_id = await db.get_setting(mqtthold.K_ID) or ""
    if route_change and old_route is not None and old_route.enabled and mqtthold.valid_mqtt_id(mqtt_id) \
            and old_route.host:
        same_dest = (host, port, prefix) == (old_route.host, old_route.port, old_route.prefix)
        if not new["enabled"] or not same_dest:
            moved = "disable" if not new["enabled"] else "move"
            if old_route.env:
                u_enc, p_enc = await _env_old_credentials(old_route)
            else:
                u_enc = security.encrypt_secret(old_route.username) if old_route.username else None
                p_enc = old_route.password_encrypted
            stmts.append(("INSERT INTO mqtt_handoff(op_id, mqtt_id, from_rev, to_rev, old_url, old_prefix, "
                          "old_username_encrypted, old_password_encrypted, old_ca_pem, state, code, created_at) "
                          "VALUES(?,?,?,?,?,?,?,?,?,'pending','',?)",
                          (secrets.token_hex(16), mqtt_id, cur_rev, cur_rev + 1, old_route.url, old_route.prefix,
                           u_enc, p_enc, old_route.ca_pem or None, now)))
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
    detail = "mqtt: broker %s; changed %s; enabled %s → %s%s" % (
        host or "-", ", ".join(sorted(changed)), "on" if was_enabled else "off", "on" if new["enabled"] else "off",
        "; the old destination is retired (%s)" % moved if moved else "")
    audit.detail(request, detail)
    email_alerts.notify_security_change("the event publishing (MQTT) settings were changed",
                                        security.client_ip(request), user["email"], fleet=True, user_id=user["id"],
                                        what_key="mqtt_changed")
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
