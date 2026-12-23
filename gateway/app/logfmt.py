"""Formatul jurnalului gateway-ului: text (implicit, ca până acum) sau JSON, un obiect pe linie.

De ce: un orchestrator (Kolokat) care rulează EverShell ca serviciu îşi strânge jurnalele
într-un colector care înţelege JSON; liniile text libere (cu bannere pe mai multe rânduri) nu se
pot filtra pe nivel sau pe logger. `WEBTERM_LOG_FORMAT=json` schimbă DOAR forma, nu conţinutul:
aceleaşi mesaje, aceleaşi niveluri.

Reguli:
- Modulul e numai stdlib şi NU importă nimic din aplicaţie: `main.py` îl configurează primul,
  înaintea lui `config` şi a celorlalte module, ca şi avertismentele scrise la importul lor să
  iasă deja în formatul ales (altfel primele linii ale unui boot JSON ar fi text).
- O valoare necunoscută OPREŞTE pornirea (SystemExit 2) cu un mesaj clar: un colector care
  aşteaptă JSON şi primeşte text pierde în tăcere tot jurnalul — mai rău decât un container
  care nu porneşte şi spune de ce.
- În modul JSON, jurnalul de acces al lui uvicorn rămâne OPRIT (ca în Dockerfile,
  `--no-access-log`): linia lui are calea CU query string (tokenuri de enroll/share/forward) şi
  IP-ul proxy-ului. Îl înlocuieşte `AccessLogMiddleware`: metodă, calea FĂRĂ query (şablonul
  rutei când e cunoscut, altfel segmentele care arată a token mascate), status, durată şi IP-ul
  clientului calculat de gateway (`security.client_ip`). Niciodată antete, cookie-uri sau corpuri.
"""

import json
import logging
import os
import re
import sys
import time
from datetime import datetime, timezone

FORMATS = ("text", "json")
TEXT_FORMAT = "%(asctime)s %(name)s %(levelname)s %(message)s"
ACCESS_LOGGER = "webterm.access"

_mode = "text"


def _ts(created: float) -> str:
    # RFC 3339, UTC, milisecunde — sortabil lexicografic şi fără ambiguitatea fusului orar
    return datetime.fromtimestamp(created, tz=timezone.utc).isoformat(timespec="milliseconds") \
        .replace("+00:00", "Z")


class JsonFormatter(logging.Formatter):
    """Un obiect JSON pe o singură linie. Câmpurile suplimentare vin DOAR din `extra={"wt": {...}}`
    (folosit de jurnalul de acces), nu din atributele arbitrare ale înregistrării: un `extra`
    adăugat mai târziu oriunde în cod nu ajunge în colector fără să treacă pe aici."""

    def format(self, record: logging.LogRecord) -> str:
        out = {"ts": _ts(record.created), "level": record.levelname,
               "logger": record.name, "msg": record.getMessage()}
        extra = getattr(record, "wt", None)
        if isinstance(extra, dict):
            for k, v in extra.items():
                out.setdefault(k, v)
        if record.exc_info:
            out["exc"] = self.formatException(record.exc_info)
        elif record.exc_text:
            out["exc"] = record.exc_text
        if record.stack_info:
            out["stack"] = self.formatStack(record.stack_info)
        return json.dumps(out, ensure_ascii=False, default=str)


def parse(raw) -> str:
    """'text' | 'json'; altceva → ValueError (apelantul refuză pornirea)."""
    val = (raw or "").strip().lower() or "text"
    if val not in FORMATS:
        raise ValueError("WEBTERM_LOG_FORMAT=%r is not one of: %s" % (raw, ", ".join(FORMATS)))
    return val


def json_mode() -> bool:
    return _mode == "json"


def configure(raw=None, stream=None) -> str:
    """Aplică formatul din `raw` (implicit `WEBTERM_LOG_FORMAT`). Idempotent. Valoare invalidă →
    mesaj pe stderr + SystemExit(2), înainte ca aplicaţia să servească ceva."""
    global _mode
    if raw is None:
        raw = os.environ.get("WEBTERM_LOG_FORMAT")
    try:
        mode = parse(raw)
    except ValueError as e:
        sys.stderr.write("FATAL: %s. Unset it for the default text format, or set "
                         "WEBTERM_LOG_FORMAT=json.\n" % e)
        sys.stderr.flush()
        raise SystemExit(2) from None
    _mode = mode
    root = logging.getLogger()
    if mode == "text":
        # exact comportamentul de dinainte (basicConfig nu atinge un root deja configurat)
        logging.basicConfig(level=logging.INFO, format=TEXT_FORMAT, stream=stream)
        return mode
    handler = logging.StreamHandler(stream or sys.stderr)
    handler.setFormatter(JsonFormatter())
    root.handlers = [handler]
    root.setLevel(logging.INFO)
    # uvicorn îşi pune propriile handlere text pe "uvicorn"/"uvicorn.error" (dictConfig, ÎNAINTE de
    # importul aplicaţiei); le scoatem ca liniile lor să urce la root, în JSON.
    for name in ("uvicorn", "uvicorn.error"):
        lg = logging.getLogger(name)
        lg.handlers = []
        lg.propagate = True
    # uvicorn.access: OPRIT cu totul. uvicorn decide dacă scrie linia de acces după
    # `access_logger.hasHandlers()`, care urmăreşte şi propagarea — dacă l-am lăsa să urce la root,
    # ar porni singur, cu query string-ul întreg (tokenuri). Îl înlocuieşte AccessLogMiddleware.
    acc = logging.getLogger("uvicorn.access")
    acc.handlers = []
    acc.propagate = False
    acc.disabled = True
    return mode


# Un segment de cale care arată a token: alfabetul token_urlsafe pe ≥16 caractere la rând, sau
# orice segment foarte lung. Folosit DOAR pentru căile fără rută FastAPI (statice, SPA, căile
# servite din middleware): acolo nu ştim care segment e un secret (`/install/<token>.sh`,
# `/s/<token>`), deci mascăm tot ce ar putea fi unul. Pierdem puţin detaliu, nu scăpăm un secret.
_TOKENISH = re.compile(r"[A-Za-z0-9_\-]{16,}")
REDACTED = "{redacted}"


def redact_path(path: str) -> str:
    segs = []
    for seg in (path or "/").split("/"):
        segs.append(REDACTED if (len(seg) >= 32 or _TOKENISH.search(seg)) else seg)
    return "/".join(segs) or "/"


def access_path(scope) -> str:
    """Calea de pus în jurnal: şablonul rutei FastAPI (`/api/shared/{token}`) când cererea a
    nimerit una — parametrii de cale nu ajung deloc în jurnal —, altfel calea cu segmentele
    suspecte mascate. Query string-ul nu e citit niciodată."""
    route = scope.get("route")
    tpl = getattr(route, "path", None)
    if isinstance(tpl, str) and tpl.startswith("/"):
        return tpl
    return redact_path(scope.get("path") or "/")


class AccessLogMiddleware:
    """Linia de acces structurată (doar HTTP, doar în modul JSON — main.py îl montează atunci).

    `client_ip(scope)` şi `is_forward(scope)` vin din main.py, ca modulul să rămână fără importuri
    din aplicaţie. Pe un subdomeniu de forward calea e a aplicaţiei de pe host (poate purta nume,
    identificatori); n-o scriem deloc, doar marcajul."""

    def __init__(self, app, client_ip=None, is_forward=None):
        self.app = app
        self._client_ip = client_ip
        self._is_forward = is_forward
        self._log = logging.getLogger(ACCESS_LOGGER)

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        t0 = time.monotonic()
        status = {"code": 0}

        async def watch(message):
            if message.get("type") == "http.response.start":
                status["code"] = int(message.get("status") or 0)
            await send(message)

        try:
            await self.app(scope, receive, watch)
        finally:
            try:
                self._emit(scope, status["code"] or 500, time.monotonic() - t0)
            except Exception:          # noqa: BLE001 — jurnalul nu strică niciodată răspunsul
                pass

    def _emit(self, scope, code: int, dur: float) -> None:
        fwd = bool(self._is_forward and self._is_forward(scope))
        path = "(forward)" if fwd else access_path(scope)
        ip = ""
        if self._client_ip is not None:
            try:
                ip = self._client_ip(scope) or ""
            except Exception:          # noqa: BLE001
                ip = ""
        method = str(scope.get("method") or "")
        fields = {"method": method, "path": path, "status": code,
                  "duration_ms": round(dur * 1000.0, 1), "client_ip": ip}
        if fwd:
            fields["forward"] = True
        self._log.info("%s %s %d", method, path, code, extra={"wt": fields})
