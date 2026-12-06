"""Jurnal de audit: cine, ce, când, de la ce IP — pentru fiecare cerere care SCHIMBĂ ceva.

De ce există: transcripturile spun ce s-a tastat într-un terminal, `agent_events` spune cum
au venit și plecat agenții, dar până acum nimic nu răspundea la „ce s-a făcut prin UI/API".
Într-un model single-admin valoarea nu e atribuirea (contul e unul singur), ci reconstituirea
DUPĂ un incident: dacă îți fură cineva cookie-ul, vrei să vezi ce share-uri a creat, ce
fișiere a scos, ce a rulat pe flotă și de pe ce IP.

Colectare AUTOMATĂ, prin middleware (vezi main.py): orice POST/PATCH/PUT/DELETE pe /api/*
ajunge aici, cu status-ul răspunsului. Alegerea e deliberată — o listă de apeluri manuale
rămâne mereu în urma endpoint-urilor noi, exact genul de gaură care se observă abia la audit.
Endpoint-urile care au context util (ce comandă, ce fișier, ce host) îl atașează cu
`detail()`; restul sunt oricum identificabile din metodă + cale.

NU se înregistrează corpurile cererilor: acolo trec parole, token-uri de step-up, conținut de
fișier. Jurnalul e o listă de acțiuni, nu o copie a traficului.
"""

import asyncio
import logging
import re
import time

from . import bgtasks, config, db

log = logging.getLogger("webterm")

# plafon dur de rânduri, peste retenţia temporală (vezi prune)
MAX_ROWS = 200_000

# calea completă e „ținta" (are id-urile în ea); nu logăm query string-ul — poate conține
# token de share/enroll, iar valoarea lui de audit e zero față de riscul de a-l persista
_SKIP = ("/api/history",      # zgomot pur: istoricul de comenzi are deja tabelul lui
         "/api/alerts/read")  # „am citit alertele" = zgomot la fiecare deschidere a clopoţelului

# Citiri care SCOT DATE din sistem. Middleware-ul înregistra doar metodele care schimbă ceva,
# ceea ce lăsa exfiltrarea complet nevăzută: descărcarea unui fişier, transcriptul unei sesiuni,
# jurnalul agentului. Chiar scenariul pentru care există modulul ăsta — „mi-a fost furat
# cookie-ul, ce a scos?" — nu avea răspuns. Enumerările simple (lista de hosturi/sesiuni) rămân
# în afara listei: fac zgomot la fiecare refresh şi nu scot conţinut.
_AUDITED_READS = (
    "/api/sessions/", "/api/hosts/", "/api/backup/",
)
_READ_MARKERS = (
    "/transcript", "/preview", "/fs/download", "/agent-log", "/export", "/download",
)
# Căi ÎNTREGI care scot conţinut fără să încapă în tiparul prefix+marker de mai sus.
# `/api/search` citeşte CONŢINUTUL transcripturilor a până la 500 de sesiuni deodată şi
# întoarce fragmentul din jurul fiecărei potriviri — cea mai puternică citire din tot API-ul,
# şi singura care nu lăsa nicio urmă. Endpoint-ul îşi recunoştea singur clasa în comentariu
# („e aceeaşi clasă cu /transcript"), dar poarta se uita la FORMA căii, nu la ce face ruta:
# `/api/search` n-are prefixul potrivit şi n-are niciun marker, deci trecea neatinsă. La
# întrebarea pentru care există modulul ăsta — „mi-a fost furat cookie-ul, ce a scos?" —
# jurnalul răspundea „nimic", deşi un `q=BEGIN OPENSSH PRIVATE KEY` scanează tot istoricul.
# `tests/audit_reads_test.py` compară lista asta cu rutele care chiar citesc transcripturi,
# ca următoarea să nu mai scape la fel.
# `/api/replay/*`: înregistrarea scoasă printr-un link PUBLIC de replay (3.5.12) — actorul e
# link-ul (`replay-link #N`), nu un cont; fiecare deschidere e o urmă.
_AUDITED_PATHS = ("/api/search", "/api/replay/cast", "/api/replay/text")


def audited_read(path: str) -> bool:
    """GET care scoate CONŢINUT din sistem (nu doar listează)."""
    if path in _AUDITED_PATHS:
        return True
    return (any(path.startswith(p) for p in _AUDITED_READS)
            and any(m in path for m in _READ_MARKERS))


def _skip(method: str, path: str) -> bool:
    """Zgomotul se taie, distrugerea nu.

    `_SKIP` compara doar prefixul căii, indiferent de metodă — deci `DELETE /api/history`,
    adică ştergerea întregului istoric căutabil de comenzi, nu lăsa NICIO urmă. Dar `POST` pe
    aceeaşi cale chiar e zgomot: se scrie o dată la fiecare comandă rulată. Deci pe căile din
    `_SKIP` auditam totul MAI PUŢIN ştergerea."""
    if not any(path.startswith(p) for p in _SKIP):
        return False
    return method != "DELETE"


def detail(request, text: str) -> None:
    """Atașează context semantic cererii curente (ce comandă, ce fișier, ce host).
    Middleware-ul îl preia la final. Apelabil de oriunde are `request`."""
    try:
        request.state.audit_detail = text[:500]
    except Exception:                       # noqa: BLE001 — auditul nu rupe calea principală
        pass


def actor(request, email: str) -> None:
    """Marchează actorul când cererea NU are încă sesiune (login, setup, passkey login)."""
    try:
        request.state.audit_actor = (email or "")[:200]
    except Exception:                       # noqa: BLE001
        pass


# Refuzurile peste cota per cont nu dispar fără urmă: le numărăm şi scriem UN rând-sumar înaintea
# următorului rând al aceluiaşi cont (sau la curăţarea periodică). Altfel 20 de cereri banale
# ascundeau sondările reale din acelaşi minut. Mărginit de numărul de conturi.
_suppressed: dict = {}         # actor_id -> [n, email, ip, first_ts]


async def _flush_suppressed(actor_id) -> None:
    hit = _suppressed.pop(actor_id, None)
    if not hit:
        return
    n, email, ip, first = hit
    await db.execute(
        "INSERT INTO audit_log(ts, actor, ip, method, path, status, detail, actor_id, host_id, via)"
        " VALUES(?,?,?,?,?,?,?,?,?,?)",
        first, email[:200], ip[:64], "-", "(suppressed)", 429,
        "%d refused request(s) not recorded: over the per-account cap of 20 per minute" % n,
        actor_id, None, "")


async def flush_suppressed() -> None:
    """Scrie rândurile-sumar rămase în memorie. Chemat la oprirea curată a gateway-ului (altfel un
    restart pierdea numărătoarea) şi la curăţarea periodică."""
    for actor_id in list(_suppressed):
        try:
            await _flush_suppressed(actor_id)
        except Exception:                   # noqa: BLE001 — auditul nu rupe oprirea
            log.exception("audit: could not write the suppressed-refusals summary")


async def flush_on_shutdown(timeout=2.0) -> None:
    # Un disc blocat sau multe conturi nu trebuie să amâne oprirea tuturor serviciilor.
    # Anulăm doar scrierea rămasă; registrul îi observă rezultatul până la terminare.
    task = bgtasks.spawn(flush_suppressed(), "audit-shutdown-flush")
    try:
        done, _ = await asyncio.wait((task,), timeout=timeout)
        if not done:
            log.warning("audit: shutdown flush timed out; some refusal counts may be lost")
    finally:
        if not task.done():
            task.cancel()


async def record(ts: float, actor_email: str, ip: str, method: str, path: str,
                 status: int, det: str = "", actor_id=None, host_id=None, via: str = "") -> None:
    if _skip(method, path):
        return
    # Un client ANONIM nu trebuie să poată umfla jurnalul: orice 401/404 pe /api/* scria un rând,
    # iar retenţia e doar temporală. Cererile respinse fără actor sunt zgomot de scanare; cele
    # cu actor (cookie furat care loveşte un 403) rămân, fiindcă alea chiar spun ceva. 429 intră
    # în set ca să picăm inundarea anonimă prin rate-limit (ex. /api/login în lockout) — altfel un
    # IP putea scrie rânduri la nesfârşit şi roti afară intrările reale de incident.
    if not actor_email and status in (401, 403, 404, 405, 429):
        return
    try:
        if host_id is None:
            host_id = host_of_path(path)
        guard = ""
        limits = ()
        if actor_id is not None and via != "scim" and 400 <= status < 500:
            guard = (" WHERE NOT EXISTS (SELECT 1 FROM audit_log WHERE actor_id=? AND status BETWEEN 400 AND 499"
                     " AND ts>=? LIMIT 1 OFFSET 19)")
            limits = (actor_id, ts - 60)
        written = await db.execute_returning(
            "INSERT INTO audit_log(ts, actor, ip, method, path, status, detail, actor_id,"
            " host_id, via) SELECT ?,?,?,?,?,?,?,?,?,?" + guard + " RETURNING id",
            ts, actor_email[:200], ip[:64], method, path[:400], int(status), det[:500],
            actor_id, host_id, (via or "")[:64], *limits)
        if written is None:
            hit = _suppressed.setdefault(actor_id, [0, actor_email, ip, ts])
            hit[0] += 1
        elif actor_id in _suppressed:
            await _flush_suppressed(actor_id)
    except Exception:                       # noqa: BLE001 — auditul nu rupe cererea…
        # …dar nici nu dispare în tăcere. Se înghiţea complet, deci pista de audit se stingea
        # exact când contează: DB blocat, disc plin, migrare în curs — adică în timpul unui
        # incident. Cererea reuşeşte în continuare (jurnalul nu e o barieră), dar rămâne o urmă
        # în logul serverului că nu s-a putut scrie.
        log.exception("audit: could not write the entry for %s %s", method, path)


async def prune() -> None:
    """Retenție (implicit cât arhiva de transcripturi): un jurnal care crește la infinit
    e o problemă de disc și de confidențialitate, nu o virtute."""
    try:
        await flush_suppressed()
        await db.execute("DELETE FROM audit_log WHERE ts < ?",
                         time.time() - config.AUDIT_RETENTION_DAYS * 86400)
        # Plafon şi pe NUMĂR de rânduri: retenţia temporală singură nu opreşte o inundare
        # rapidă (un client care bate API-ul umple discul mult înainte de expirare).
        await db.execute(
            "DELETE FROM audit_log WHERE status BETWEEN 400 AND 499 AND id NOT IN "
            "(SELECT id FROM audit_log WHERE status BETWEEN 400 AND 499 ORDER BY ts DESC LIMIT ?)",
            max(1, MAX_ROWS // 10))
        await db.execute(
            "DELETE FROM audit_log WHERE id NOT IN"
            " (SELECT id FROM audit_log ORDER BY ts DESC LIMIT ?)", MAX_ROWS)
    except Exception:
        # 3.6.8: this used to be `pass` — a retention that silently stopped (disk full, DB locked,
        # a corrupt index) let the table grow forever with nobody told. The janitor records the
        # failure and System health shows it (syshealth "janitor").
        log.exception("audit: retention prune failed")
        raise


_HOST_IN_PATH = re.compile(r"^/(?:api/hosts|ws/hosts)/(\d+)(?:/|$)")


def host_of_path(path: str):
    """Hostul ţintit de o cale `/api/hosts/<id>/…` (rândurile de dinainte de coloana host_id)."""
    m = _HOST_IN_PATH.match(path or "")
    return int(m.group(1)) if m else None


async def recent(limit: int = 200, before: float = 0.0, q: str = "",
                 failed_only: bool = False, visible_hosts=None, actor_id=None) -> list:
    """Ultimele intrări, cele mai noi întâi. `q` filtrează pe cale/detaliu/IP (LIKE),
    `before` paginează în trecut.

    3.6: `actor_id` = doar rândurile acelui cont (fără `audit.view`); `visible_hosts` (set de
    id-uri, None = toate) = doar rândurile fără host sau de pe hosturile vizibile. Filtrul de
    host e în SQL pe coloana `host_id` şi, pentru rândurile vechi (host_id NULL), pe cale."""
    sql = ["SELECT ts, actor, ip, method, path, status, detail, host_id, via FROM audit_log"
           " WHERE 1=1"]
    args: list = []
    if actor_id is not None:
        sql.append("AND actor_id = ?")
        args.append(int(actor_id))
    if visible_hosts is not None:
        vis = sorted(visible_hosts)
        if vis:
            sql.append("AND (host_id IS NULL OR host_id IN (%s))" % ",".join("?" * len(vis)))
            args += vis
        else:
            sql.append("AND host_id IS NULL")
    if before:
        sql.append("AND ts < ?")
        args.append(before)
    if q:
        sql.append("AND (path LIKE ? OR detail LIKE ? OR ip LIKE ?)")
        args += ["%" + q + "%"] * 3
    if failed_only:
        sql.append("AND status >= 400")
    sql.append("ORDER BY ts DESC LIMIT ?")
    args.append(max(1, min(1000, limit)))
    rows = await db.fetchall(" ".join(sql), *args)
    out = []
    for r in rows:
        d = dict(r)
        if visible_hosts is not None and d.get("host_id") is None:
            hid = host_of_path(d.get("path") or "")
            if hid is not None and hid not in visible_hosts:
                continue                  # rând vechi, pe un host pe care nu-l vezi
        out.append(d)
    return out
