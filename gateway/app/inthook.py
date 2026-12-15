"""Webhook-ul de integrare: evenimente despre hosturi către un control plane extern (Kolokat).

Altceva decât webhook-ul de alerte (`email_alerts._post_webhook`), care trimite TEXT pentru un
om într-un chat. Aici pleacă evenimente tipizate pentru o maşină: `host.enrolled`, `host.online`,
`host.offline`, `host.retired`, cu `external_id`-ul hostului, semnate HMAC şi reîncercate.

- **Doar hosturile cu `external_id`.** Sistemul extern află doar despre maşinile LUI; un host
  adăugat de mână nu ajunge în payload (nici numele lui).
- **Semnătură:** `X-EverShell-Signature: sha256=<hex>` = HMAC-SHA256(secret, "<timestamp>." + corp),
  cu `X-EverShell-Timestamp` (secunde). Timestamp-ul e în semnătură, ca o captură veche să nu
  poată fi retrimisă ca nouă; receptorul refuză ce e mai vechi de câteva minute.
- **Livrare:** o coadă în memorie, în ordine, cel mult QUEUE_MAX evenimente (cel mai vechi cade);
  fiecare eveniment e încercat după ATTEMPT_DELAYS, apoi abandonat şi numărat. Un eveniment mai
  vechi de EVENT_TTL nu mai pleacă. Coada NU supravieţuieşte unei reporniri: evenimentele sunt
  indicii, adevărul e `GET /api/integration/hosts` (câmpul `online`).
- **Niciun secret în payload:** id, id extern, nume, folder — atât.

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
import time
import urllib.request
import uuid

from . import bgtasks, config, email_alerts

log = logging.getLogger("webterm")

QUEUE_MAX = 1000
EVENT_TTL = 3600.0
ATTEMPT_DELAYS = (0.0, 5.0, 30.0, 120.0, 600.0)
POST_TIMEOUT = 10
KINDS = ("host.enrolled", "host.online", "host.offline", "host.retired")

_queue: collections.deque = collections.deque()
_state: dict = {}            # host_id → online? (ultima stare anunţată sau observată)
_worker = None
stats = {"sent": 0, "failed": 0, "dropped": 0, "expired": 0}


def enabled() -> bool:
    return bool(config.INTEGRATION_WEBHOOK_URL and config.INTEGRATION_WEBHOOK_SECRET)


def sign(secret: str, ts: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()


def _host_fields(host) -> dict:
    return {"id": host["id"], "external_id": host["external_id"],
            "name": host["name"] or "", "folder": host["folder"] or ""}


def emit(kind: str, host) -> bool:
    """Pune un eveniment în coadă. `host` = rând/dict cu id, external_id, name, folder. Întoarce
    False când nu pleacă nimic (webhook neconfigurat sau host fără id extern)."""
    if kind not in KINDS or not enabled() or not host["external_id"]:
        return False
    if len(_queue) >= QUEUE_MAX:
        _queue.popleft()
        stats["dropped"] += 1
    _queue.append({"id": uuid.uuid4().hex, "type": kind, "ts": int(time.time()),
                   "host": _host_fields(host)})
    _ensure_worker()
    return True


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
    emit("host.retired", host)


def _opener():
    """Aceeaşi poartă la conectare ca webhook-ul de alerte (netnames), fără handlere file/ftp şi
    FĂRĂ redirecturi: urllib urmează un 301/302 ca GET fără corp, cu antetele de semnătură duse la
    noua adresă, iar un 200 de acolo ar fi numărat „livrat" deşi evenimentul n-a ajuns nicăieri.
    Aici un 3xx e un eşec ca oricare altul (reîncercat, apoi abandonat)."""
    od = urllib.request.OpenerDirector()
    for h in (urllib.request.ProxyHandler(), urllib.request.UnknownHandler(),
              email_alerts._CheckedHTTPHandler(), urllib.request.HTTPDefaultErrorHandler(),
              urllib.request.HTTPErrorProcessor(), email_alerts._CheckedHTTPSHandler()):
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
            await asyncio.to_thread(_post, config.INTEGRATION_WEBHOOK_URL,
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
