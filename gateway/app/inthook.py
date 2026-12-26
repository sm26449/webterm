"""Webhook-ul de integrare: evenimente despre hosturi către un control plane extern (Kolokat).

Altceva decât webhook-ul de alerte (`email_alerts._post_webhook`), care trimite TEXT pentru un
om într-un chat. Aici pleacă evenimente tipizate pentru o maşină: `host.enrolled`, `host.online`,
`host.offline`, `host.retired`, cu `external_id`-ul hostului, semnate HMAC şi reîncercate.

3.13: şi `agent.update_failed` (core, calea de update a agentului; o dată per host şi versiune
ţintă), `token.expiring` (tokenexpiry.py, 14 / 3 zile) şi `security.*`. Cele de securitate NU sunt o detecţie nouă: vin din aceleaşi semnale ca
alertele (`email_alerts._fire`, din argumentele TIPATE ale alertei, niciodată din textul ei) şi
din rutele tokenurilor de automatizare. Câmpurile lor: contul (id + email, emailul e numele de
login), IP-ul doar unde alerta îl arată deja, şi un cod stabil (`change`), niciodată text liber.

- **Doar hosturile cu `external_id`.** Sistemul extern află doar despre maşinile LUI; un host
  adăugat de mână nu ajunge în payload (nici numele lui). Regula ţine şi pentru evenimentele
  noi legate de un host (`agent.update_failed`, `security.host_key_changed`); cele despre conturi
  privesc instanţa întreagă (webhook-ul e configurat pe instanţă, din mediu).
- **Semnătură:** `X-EverShell-Signature: sha256=<hex>` = HMAC-SHA256(secret, "<timestamp>." + corp),
  cu `X-EverShell-Timestamp` (secunde). Timestamp-ul e în semnătură, ca o captură veche să nu
  poată fi retrimisă ca nouă; receptorul refuză ce e mai vechi de câteva minute.
- **Livrare:** o coadă în memorie, în ordine, cel mult QUEUE_MAX evenimente (cel mai vechi cade);
  fiecare eveniment e încercat după ATTEMPT_DELAYS, apoi abandonat şi numărat. Un eveniment mai
  vechi de EVENT_TTL nu mai pleacă. Coada NU supravieţuieşte unei reporniri: evenimentele sunt
  indicii, adevărul e `GET /api/integration/hosts` (câmpul `online`).
- **Niciun secret în payload:** id, id extern, nume, folder; pentru conturi id, email, IP şi coduri
  dintr-o listă albă — fără tokenuri, hash-uri, id-uri de sesiune sau User-Agent brut.
- **Nu blochează nimic:** orice eroare aici e înghiţită; cererea care a declanşat evenimentul
  merge mai departe, oricum ar fi receptorul.

Configurat doar din mediu (`WEBTERM_INTEGRATION_WEBHOOK_URL`, `…_SECRET` / `…_SECRET_FILE`);
fără ambele, modulul nu face nimic.
"""
from __future__ import annotations

import asyncio
import collections
import hashlib
import hmac
import json
import logging
import re
import time
import urllib.request
import uuid

# netnames, nu email_alerts: email_alerts ne cheamă din `_fire` (evenimentele `security.*`), deci
# nu-l putem importa înapoi fără ciclu; poarta de reţea a conexiunilor stă oricum în netnames.
from . import bgtasks, config, db, netnames

log = logging.getLogger("webterm")

QUEUE_MAX = 1000
EVENT_TTL = 3600.0
ATTEMPT_DELAYS = (0.0, 5.0, 30.0, 120.0, 600.0)
POST_TIMEOUT = 10
HOST_KINDS = ("host.enrolled", "host.online", "host.offline", "host.retired")
SECURITY_KINDS = ("security.host_key_changed", "security.login_lockout", "security.new_login",
                  "security.account_changed", "security.role_changed", "security.token_created",
                  "security.token_revoked", "security.launch_linked", "security.launch_unlinked")
KINDS = HOST_KINDS + ("agent.update_failed", "token.expiring") + SECURITY_KINDS

# Alertă (`what_key` al lui notify_security_change) → eveniment. Listă ALBĂ: o cheie nouă nu
# pleacă spre sistemul extern până nu e trecută aici şi în documentaţie. Doar cheile despre UN
# cont (cel vizat de alertă): variantele de flotă (`owner_granted`, `role_granted`) au în
# `user_id` pe cel care a făcut schimbarea, iar contul vizat primeşte oricum `access_changed`.
ACCOUNT_CHANGES = ("password_changed", "email_changed", "password_email_changed", "totp_enabled",
                   "totp_disabled", "passkey_added", "passkey_deleted", "local_password_removed")
ROLE_CHANGES = ("access_changed", "access_expired", "role_changed_you", "sso_access_changed")
_LAUNCH = {"launch_linked": "security.launch_linked", "launch_unlinked": "security.launch_unlinked"}

# Codul de refuz al update-ului vine deja trecut prin lista albă din core (`_REFUSAL_HINTS`); aici
# doar forma, ca o greşeală la apel să nu scoată text liber de la agent în payload.
_REASON_RE = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
_UPDATE_SEEN_MAX = 10000

_queue: collections.deque = collections.deque()
_state: dict = {}            # host_id → online? (ultima stare anunţată sau observată)
_update_failed_seen: dict = {}   # host_id → versiunea ţintă deja anunţată ca eşuată (fără furtună)
_worker = None
stats = {"sent": 0, "failed": 0, "dropped": 0, "expired": 0}


def enabled() -> bool:
    return bool(config.INTEGRATION_WEBHOOK_URL and config.INTEGRATION_WEBHOOK_SECRET)


def queue_len() -> int:
    """Evenimente care aşteaptă livrarea (sonda `/api/integration/health`)."""
    return len(_queue)


def sign(secret: str, ts: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()


def _host_fields(host) -> dict:
    return {"id": host["id"], "external_id": host["external_id"],
            "name": host["name"] or "", "folder": host["folder"] or ""}


def _enqueue(kind: str, fields: dict) -> bool:
    if kind not in KINDS or not enabled():
        return False
    if len(_queue) >= QUEUE_MAX:
        _queue.popleft()
        stats["dropped"] += 1
    ev = {"id": uuid.uuid4().hex, "type": kind, "ts": int(time.time())}
    ev.update(fields)
    _queue.append(ev)
    _ensure_worker()
    return True


def emit(kind: str, host, **extra) -> bool:
    """Pune un eveniment despre un host în coadă. `host` = rând/dict cu id, external_id, name,
    folder. Întoarce False când nu pleacă nimic (webhook neconfigurat sau host fără id extern)."""
    if kind not in KINDS or not enabled() or not host["external_id"]:
        return False
    return _enqueue(kind, dict(extra, host=_host_fields(host)))


async def _host_row(host_id):
    if not isinstance(host_id, int) or isinstance(host_id, bool):
        return None
    return await db.fetchone("SELECT id, external_id, name, folder FROM hosts WHERE id=?", host_id)


async def _emit_for_host_id(kind: str, host_id, extra: dict) -> None:
    try:
        row = await _host_row(host_id)
        if row is not None:
            emit(kind, row, **extra)
    except Exception as e:          # noqa: BLE001 — un eveniment pierdut nu rupe nimic
        log.warning("integration webhook: %s not queued: %s", kind, type(e).__name__)


def _version(v):
    return v if isinstance(v, int) and not isinstance(v, bool) else None


async def agent_update_failed(host_id, from_version, to_version, reason: str) -> None:
    """Update de agent refuzat (de agent sau de gateway, înainte de împingere). O dată per host şi
    versiune ţintă: refuzul se repetă la FIECARE reconectare a agentului (hello → update → refuz),
    iar un host care cade şi revine în buclă ar fi inundat receptorul. Memoria e a procesului: după
    o repornire, primul refuz se anunţă din nou (un indiciu în plus, nu o furtună).
    `reason` = cod din lista albă a lui core; orice altă formă devine `unknown`."""
    if not enabled():
        return
    try:
        to_v = _version(to_version)
        if host_id in _update_failed_seen and _update_failed_seen[host_id] == to_v:
            return
        row = await _host_row(host_id)
        if row is None or not row["external_id"]:
            return
        if len(_update_failed_seen) >= _UPDATE_SEEN_MAX:
            _update_failed_seen.clear()     # mărginit; cel mult un anunţ în plus per host
        _update_failed_seen[host_id] = to_v
        code = reason if isinstance(reason, str) and _REASON_RE.match(reason) else "unknown"
        emit("agent.update_failed", row, from_version=_version(from_version), to_version=to_v,
             reason=code)
    except Exception as e:          # noqa: BLE001 — calea de update nu cade din cauza webhook-ului
        log.warning("integration webhook: agent.update_failed not queued: %s", type(e).__name__)


def token_expiring(token_id, name: str, scopes, expires_at: int, days_left: int) -> None:
    """Un token de automatizare expiră curând (tokenexpiry.py, o dată per prag: 14 şi 3 zile).
    Fără valoare sau hash: id-ul rândului, numele, scopurile, expirarea."""
    if not enabled():
        return
    try:
        _enqueue("token.expiring", {"token": {"id": token_id, "name": name or "", "scopes": list(scopes)},
                                    "expires_at": expires_at, "days_left": days_left})
    except Exception as e:          # noqa: BLE001
        log.warning("integration webhook: token.expiring not queued: %s", type(e).__name__)


def _user(args: dict):
    uid = args.get("user_id")
    if not isinstance(uid, int) or isinstance(uid, bool) or uid <= 0:
        return None
    email = args.get("email")
    return {"id": uid, "email": email if isinstance(email, str) else ""}


def _ip(args: dict) -> dict:
    """IP-ul clientului doar dacă alerta îl are; „-" (schimbare făcută de sistem) nu e un IP."""
    ip = args.get("ip")
    return {"ip": ip} if isinstance(ip, str) and ip and ip != "-" else {}


def from_alert(kind: str, host_id, args) -> None:
    """Chemată din `email_alerts._fire` cu argumentele TIPATE ale alertei (aceleaşi ca pentru MQTT,
    nu subiectul/corpul emailului). Traduce doar alertele din lista albă; restul nu pleacă.
    Sincronă şi fără excepţii: `_fire` rulează în handler-ul cererii care a produs alerta."""
    if not enabled() or not isinstance(args, dict):
        return
    try:
        if kind == "host_key_changed":
            fp = args.get("fingerprint")
            extra = {"fingerprint": fp} if isinstance(fp, str) and fp else {}
            bgtasks.spawn(_emit_for_host_id("security.host_key_changed", args.get("host_id"), extra),
                          "integration-webhook-host")
            return
        if kind == "lockout":        # un IP blocat după prea multe încercări (security.login_allowed)
            fails = args.get("fails")
            _enqueue("security.login_lockout", dict(_ip(args), scope="ip",
                                                    fails=fails if isinstance(fails, int) else None))
            return
        user = _user(args)
        if user is None:
            return
        base = dict(_ip(args), user=user)
        if kind == "new_login":      # login reuşit de pe un IP nevăzut pentru contul ăsta
            for k in ("browser", "os"):     # enumerările clasificatorului, nu User-Agent-ul brut
                if isinstance(args.get(k), str):
                    base[k] = args[k]
            _enqueue("security.new_login", base)
            return
        what = args.get("what_key")
        if what == "login_locked":  # contul blocat o oră după parole greşite repetate
            _enqueue("security.login_lockout", dict(base, scope="account"))
        elif what in ACCOUNT_CHANGES:
            _enqueue("security.account_changed", dict(base, change=what))
        elif what in ROLE_CHANGES:
            _enqueue("security.role_changed", dict(base, change=what))
        elif what in _LAUNCH:
            _enqueue(_LAUNCH[what], base)
    except Exception as e:          # noqa: BLE001 — alerta (şi cererea) merg mai departe
        log.warning("integration webhook: security event for %s not queued: %s", kind, type(e).__name__)


def token_event(kind: str, user, token_id, name: str, scopes=None, ip: str = "") -> None:
    """Token de automatizare creat / revocat. `user` = contul care a făcut-o. Fără valoarea sau
    hash-ul tokenului: doar id-ul rândului, numele dat de om şi scopurile. `ip` doar la creare,
    unde alerta de securitate îl arată deja."""
    if not enabled() or kind not in ("security.token_created", "security.token_revoked"):
        return
    try:
        tok = {"id": token_id, "name": name or ""}
        if scopes is not None:
            tok["scopes"] = list(scopes)
        fields = {"user": {"id": user["id"], "email": user["email"] or ""}, "token": tok}
        if ip:
            fields["ip"] = ip
        _enqueue(kind, fields)
    except Exception as e:          # noqa: BLE001
        log.warning("integration webhook: %s not queued: %s", kind, type(e).__name__)


def mark_enrolled(host) -> None:
    """Host nou creat la înrolare: anunţă `host.enrolled` şi îl ţine minte ca offline, ca prima
    conectare a agentului să dea `host.online`."""
    _state[host["id"]] = False
    emit("host.enrolled", host)


def observe_host(host, online: bool) -> None:
    """Chemată de măturarea de heartbeat pentru fiecare host-agent. Anunţă doar TRECERILE; prima
    observaţie după pornire doar se ţine minte (o repornire de gateway nu anunţă toată flota)."""
    prev = _state.get(host["id"])
    _state[host["id"]] = online
    if prev is None or prev == online:
        return
    emit("host.online" if online else "host.offline", host)


def retired(host) -> None:
    _state.pop(host["id"], None)
    _update_failed_seen.pop(host["id"], None)
    emit("host.retired", host)


def _opener():
    """Aceeaşi poartă la conectare ca webhook-ul de alerte (netnames), fără handlere file/ftp şi
    FĂRĂ redirecturi: urllib urmează un 301/302 ca GET fără corp, cu antetele de semnătură duse la
    noua adresă, iar un 200 de acolo ar fi numărat „livrat" deşi evenimentul n-a ajuns nicăieri.
    Aici un 3xx e un eşec ca oricare altul (reîncercat, apoi abandonat)."""
    od = urllib.request.OpenerDirector()
    for h in (urllib.request.ProxyHandler(), urllib.request.UnknownHandler(),
              netnames.CheckedHTTPHandler(), urllib.request.HTTPDefaultErrorHandler(),
              urllib.request.HTTPErrorProcessor(), netnames.CheckedHTTPSHandler()):
        od.add_handler(h)
    return od


def _post(url: str, secret: str, event: dict) -> None:
    body = json.dumps(event, separators=(",", ":"), sort_keys=True).encode()
    ts = str(int(time.time()))
    if not url.lower().startswith(("https://", "http://")):
        raise ValueError("integration webhook URL must be http(s)")
    req = urllib.request.Request(url, data=body, method="POST", headers={  # noqa: S310 — schemă validată mai sus
        "Content-Type": "application/json", "User-Agent": "EverShell",
        "X-EverShell-Event": event["type"], "X-EverShell-Delivery": event["id"],
        "X-EverShell-Timestamp": ts, "X-EverShell-Signature": sign(secret, ts, body)})
    with _opener().open(req, timeout=POST_TIMEOUT) as r:  # noqa: S310 — poartă netnames la conectare
        r.read(2048)


async def _deliver(event: dict) -> bool:
    for i, delay in enumerate(ATTEMPT_DELAYS):
        if delay:
            await asyncio.sleep(delay)
        if time.time() - event["ts"] > EVENT_TTL:
            stats["expired"] += 1
            return False
        try:
            await netnames.to_net_thread(_post, config.INTEGRATION_WEBHOOK_URL,
                                    config.INTEGRATION_WEBHOOK_SECRET, event)
            stats["sent"] += 1
            return True
        except Exception as e:      # noqa: BLE001 — reţea, DNS, 4xx/5xx: toate înseamnă „reîncearcă"
            # fără URL în log: poate purta un secret în cale
            log.warning("integration webhook: %s (delivery %s) failed, attempt %d/%d: %s",
                        event["type"], event["id"], i + 1, len(ATTEMPT_DELAYS), type(e).__name__)
    stats["failed"] += 1
    return False


async def _run() -> None:
    global _worker
    try:
        while _queue:
            await _deliver(_queue.popleft())
    finally:
        _worker = None
        if _queue:                  # sosit între ultima verificare şi ieşire
            _ensure_worker()


def _ensure_worker() -> None:
    global _worker
    if _worker is None:
        try:
            asyncio.get_running_loop()
        except RuntimeError:        # fără buclă (apel dintr-un test sincron): rămâne în coadă
            return
        _worker = bgtasks.spawn(_run(), "integration-webhook")
