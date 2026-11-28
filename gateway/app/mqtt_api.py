"""Event publishing over MQTT: the Settings routes (3.9, docs/design/EVENT-PUBLISHING.md §11.4).

API only in phase 1 (the Settings card is phase 4). Every route needs `settings.manage`; every
mutation re-authenticates (`stepup.reauth_for_access_change`: silencing alerts or pointing them
elsewhere is an attacker goal); enabling publishing, Reconnect after a collision and the hold
decision also need **Owner level** at scope all (`authz.owner_level`). Audited (field names, the
broker host, the result — never a credential) and announced with `notify_security_change`.
Own router, mounted in main.py; nothing here imports api.py.
"""
import logging
import time

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel

from . import audit, authz, db, email_alerts, mqtthold, mqttlink, security, stepup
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
    return cfg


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
    route_change = bool(set(changed) & {"enabled", "url", "username", "ca_pem", "prefix", "password"})
    now = time.time()
    # L7: RETURNING spune dacă scrierea NOASTRĂ a avut loc (lastrowid nu spune nimic la UPDATE / la un
    # INSERT pierdut): o salvare concurentă pierdută → 409, fără audit şi fără anunţ
    if row is None:
        wrote = await db.execute_returning(
            "INSERT INTO mqtt_broker(id, enabled, source, url, username, password_encrypted, ca_pem, prefix, name, "
            "rev, updated_at) VALUES(1,?,?,?,?,?,?,?,?,1,?) ON CONFLICT(id) DO NOTHING RETURNING rev",
            int(new["enabled"]), "stored", url, username or None, pw_enc, ca or None, prefix, name, now)
    else:
        wrote = await db.execute_returning(
            "UPDATE mqtt_broker SET enabled=?, source='stored', url=?, username=?, password_encrypted=?, ca_pem=?, "
            "prefix=?, name=?, rev=rev+?, updated_at=? WHERE id=1 AND rev=? RETURNING rev",
            int(new["enabled"]), url, username or None, pw_enc, ca or None, prefix, name, 1 if route_change else 0,
            now, cur_rev)
    ok_write = wrote is not None
    if not ok_write:
        raise ApiError(409, "settings.mqttStale", "the settings changed since the page was loaded; reload")
    detail = "mqtt: broker %s; changed %s; enabled %s → %s" % (
        host or "-", ", ".join(sorted(changed)), "on" if was_enabled else "off", "on" if new["enabled"] else "off")
    audit.detail(request, detail)
    email_alerts.notify_security_change("the event publishing (MQTT) settings were changed",
                                        security.client_ip(request), user["email"], fleet=True,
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
                                        security.client_ip(request), user["email"], fleet=True,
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
    audit.detail(request, "mqtt: restore hold decided: %s%s" % (
        body.decision, " (original incarnation given)" if inc else ""))
    email_alerts.notify_security_change("a restored instance was declared %s for event publishing (MQTT)" % (
        "the replacement of the original" if body.decision == "replaces" else "a separate copy"),
        security.client_ip(request), user["email"], fleet=True, what_key="mqtt_hold_decided",
        what_params={"decision": body.decision})
    out = await _route_json()
    out["decision"] = res
    return out
