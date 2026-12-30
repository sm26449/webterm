"""Gateway core: agent connections, session hubs, reconciliation.

Data flow:
  agent ws  ->  AgentConnection.run()  ->  SessionHub.on_output()
                                             |-> transcript files (.out raw, .cast asciicast)
                                             '-> BrowserClient queues -> browser websockets
  browser ws input -> SessionHub.handle_input() -> AgentConnection.send_data()
"""

import asyncio
import base64
import hashlib
import ipaddress
import json
import logging
import os
import re
import shlex
import socket
import sqlite3
import ssl
import struct
import threading
import time
import uuid
import zlib
from pathlib import Path
from typing import Dict, Optional, Set

import asyncssh
import telnetlib3

from . import authz, bgtasks, config, conntypes, db, email_alerts, inthook, mqttevents, netnames, osc133, push, security, signing, telnet, txhub

log = logging.getLogger("webterm")

FRAME_CTRL = b"J"
FRAME_DATA = b"D"
FRAME_FWD = b"F"                       # port-forward: FRAME_FWD + stream_id(32) + bytes
FRAME_FSWRITE = b"W"                   # upload chunk BINAR (protocol agent v55): bloc de fişier ca
                                      # octeţi bruţi, nu base64 în JSON. Layout big-endian (vezi şi
                                      # agent/ptyd.py): FRAME_FSWRITE(1) + rid(8) + offset(8) +
                                      # path_len(2) + path + bloc. rid = acelaşi spaţiu ca `request()`,
                                      # deci răspunsul vine ca un FRAME_CTRL `{id: rid, ...}` normal.
FSWRITE_HDR = struct.Struct(">QQH")   # rid, offset, path_len
SID_LEN = 32
AGENT_PROTO_BIN_FSWRITE = 55          # prima versiune de agent care vorbeşte FRAME_FSWRITE + CRC incremental

# Marcajele scrise de SERVER în fluxul terminalului (golul de aici, îmbinarea `HISTORY_SEAM`) nu
# pot urma limba din browser — serverul n-o ştie. Sunt în engleză, limba de referinţă a produsului
# (catalogul `en` e rezerva UI-ului), ca toate să vorbească aceeaşi limbă (3.5.3).
GAP_MARKER = b"\r\n\x1b[7m[webterm: some output was lost here]\x1b[0m\r\n"

sources: Dict[int, "SessionSource"] = {}

# ── [registry] Per-host dial lock, source registry, agent event log ───────────────────────────────

# Lock per-host pentru dial-ul direct SSH/telnet: `dial_*` fac check-then-act cu un `await`
# la mijloc (conectarea) → două cereri simultane către un host fără sursă ar deschide DOUĂ
# conexiuni (a doua o suprascrie pe prima → socket orfan + auth dublu = fail2ban/MaxStartups).
# Lock-ul serializează + re-verifică sursa după acquire.
_dial_locks: Dict[int, "asyncio.Lock"] = {}


def _dial_lock(host_id: int) -> "asyncio.Lock":
    lock = _dial_locks.get(host_id)
    if lock is None:
        lock = _dial_locks[host_id] = asyncio.Lock()
    return lock


# Surse PER-SESIUNE (cheie = sid), pentru sesiuni al căror backend NU e per-host:
# telnet-via-agent (bastion) deschide un sub-stream al tunelului agentului per
# sesiune, deci sursa nu poate sta în `sources` (cheiat pe host_id, o singură sursă
# per host). SessionHub le preferă acestora înaintea `source_for(host_id)`.
session_sources: Dict[str, "SessionSource"] = {}


def source_for(host_id: int) -> Optional["SessionSource"]:
    """The active session source for a host: an AgentConnection (reverse ws) or
    a direct SshSource/TelnetSource. SessionHub talks only through this."""
    return sources.get(host_id)


def detach_host_hubs(host_id: int) -> None:
    """Marchează hub-urile hostului ca NE-ataşate, ca următoarea conexiune de sursă să le
    RE-ataşeze. Calea normală (agentul cade singur) o face `_shutdown` prin `on_detached`,
    dar DOAR când sursa era încă cea curentă (`was_current`). Când gateway-ul scoate sursa
    din dicţionar ÎNAINTE de a o deconecta (editare de host: `sources.pop` apoi `disconnect`),
    `was_current` e False, `on_detached` nu rulează, iar hub-ul rămâne `attached=True` — deci
    `ensure_attached` de la reconectare devine no-op şi terminalul nu mai primeşte input.
    Chemat explicit de acolo ca să închidă exact acea gaură."""
    for hub in hubs.values():
        if hub.host_id == host_id:
            hub.on_detached()
hubs: Dict[str, "SessionHub"] = {}
# timestamps of live-connection replacements per host: repeated replacements
# mean two agents share one token (two machines enrolled on the same host)
replacements: Dict[int, list] = {}

# hosts whose agent acknowledged an update but deferred it (live sessions)
pending_updates: Dict[int, bool] = {}
# host_id → motivul pentru care agentul a REFUZAT update-ul (cod de la agent).
# Calea automată înghiţea refuzul: agentul rămânea pe versiunea veche la nesfârşit, iar UI-ul
# arăta doar „update disponibil", fără să spună de ce nu se aplică. Cazul realist: hosturi
# înrolate ÎNAINTE de generarea cheii de deployment — au pubkey-ul vechi încorporat şi refuză
# (corect) orice update semnat cu cheia nouă. Reînrolarea agentului e singura reparaţie.
update_blocked: Dict[int, str] = {}


def host_conflict(host_id: int) -> bool:
    now = time.time()
    recent = [t for t in replacements.get(host_id, []) if now - t < 300]
    replacements[host_id] = recent
    return len(recent) >= 3


AGENT_EVENTS_RETAIN = 7 * 24 * 3600      # jurnal de conexiune agent: retenţie 7 zile


async def record_agent_event(host_id: int, event: str, reason: str = "", detail: str = "") -> None:
    """Scrie un eveniment de conexiune agent (connect/disconnect/update/conflict) în jurnal.
    Observabilitatea NU trebuie să rupă calea principală → înghite orice eroare."""
    try:
        await db.execute(
            "INSERT INTO agent_events(host_id, ts, event, reason, detail) VALUES(?,?,?,?,?)",
            host_id, time.time(), event, reason[:128], detail[:512])
    except Exception:                     # noqa: BLE001
        pass


# (host_id, reason) → ultimul moment scris. Un agent cu token greşit reîncearcă la câteva
# secunde (backoff), un clonat la fel: fără plafon, jurnalul hostului s-ar umple cu acelaşi
# rând şi ar îngropa evenimentele reale. Un rând pe minut per motiv e destul ca UI-ul să
# spună „o conexiune cu token invalid de la 10.0.0.5 acum 2 min".
_handshake_last: dict = {}
HANDSHAKE_EVENT_INTERVAL = 60


async def record_handshake_refusal(host_id: int, reason: str, ip: str, detail: str = "") -> bool:
    """Jurnalizează un handshake de agent REFUZAT (`handshake_bad_token`,
    `handshake_instance_conflict`…) ca eveniment de host, plafonat la unul/minut/motiv/host.
    Întoarce True dacă a scris. Motivul e un cod stabil (UI-ul îl traduce), IP-ul merge în
    `detail` — asta e informaţia care lipsea la „Waiting for the agent connection…" (§1.2)."""
    now = time.time()
    key = (host_id, reason)
    if now - _handshake_last.get(key, 0) < HANDSHAKE_EVENT_INTERVAL:
        return False
    _handshake_last[key] = now
    await record_agent_event(host_id, "handshake_refused", reason=reason,
                             detail=("from %s" % ip if ip else "") + ((" — " + detail) if detail else ""))
    return True


HANDSHAKE_KEYS_MAX = 4096


def _handshake_prune(now: float) -> None:
    """Cheile sunt per IP: un flux din multe adrese le-ar înmulţi fără limită (3.6.38). Peste
    plafon aruncăm tot ce e mai vechi de un interval: o cheie expirată nu mai blochează nimic."""
    if len(_handshake_last) > HANDSHAKE_KEYS_MAX:
        # DOAR cheile de log per IP: `(host_id, motiv)` (plafonul de evenimente din
        # record_handshake_refusal) trebuie să rămână, altfel un flux din multe adrese îl golea
        # mereu şi scria evenimente pe hosturi la fiecare golire (review 3.6.38).
        logk = [k for k in _handshake_last if isinstance(k, tuple) and k[1:] == ("log",)]
        for k in [k for k in logk if now - _handshake_last[k] >= HANDSHAKE_EVENT_INTERVAL]:
            del _handshake_last[k]
        if len(_handshake_last) > HANDSHAKE_KEYS_MAX:      # toate proaspete: un flux real
            for k in logk:
                _handshake_last.pop(k, None)


def handshake_log_allowed(key: str) -> bool:
    """Acelaşi plafon (1/min) pentru LOG-ul de handshake refuzat per IP: un agent cu token
    greşit reîncearcă în buclă şi ar scrie acelaşi WARNING de sute de ori pe oră."""
    now = time.time()
    _handshake_prune(now)
    k = (key, "log")
    if now - _handshake_last.get(k, 0) < HANDSHAKE_EVENT_INTERVAL:
        return False
    _handshake_last[k] = now
    return True


async def hosts_awaiting_first_agent() -> list:
    """Hosturile de tip agent care nu s-au conectat NICIODATĂ (link de instalare folosit greşit,
    token vechi copiat…): un token necunoscut nu are host, dar omul care aşteaptă e pe unul
    dintre acestea — acolo are sens să apară „încercare refuzată de la IP-ul X"."""
    try:
        return await db.fetchall(
            "SELECT id, name FROM hosts WHERE " + conntypes.SQL_IS_AGENT +
            " AND agent_version IS NULL AND uninstalled_at IS NULL ORDER BY created DESC LIMIT 5")
    except Exception:                     # noqa: BLE001
        return []


async def prune_agent_events() -> None:
    """Retenţie 7 zile pe jurnalul de conexiune (rulat periodic din reaper)."""
    try:
        await db.execute("DELETE FROM agent_events WHERE ts < ?",
                         time.time() - AGENT_EVENTS_RETAIN)
    except Exception:                     # noqa: BLE001
        pass


# ── [transcripts] Session ids, transcripts, archive, capture jobs, storage stats ──────────────────

def new_sid() -> str:
    return uuid.uuid4().hex


# Session ids are always uuid4 hex (new_sid). Anything else reaching a filesystem
# path is untrusted — an agent-reported "adopted" sid or a URL param — and a sid
# with `..`/`/` would let `TRANSCRIPT_DIR / sid` escape the transcript dir.
_SID_RE = re.compile(r"\A[0-9a-f]{%d}\Z" % SID_LEN)


def valid_sid(sid: str) -> bool:
    return bool(_SID_RE.match(sid or ""))


def transcript_paths(sid: str):
    if not valid_sid(sid):
        raise ValueError("invalid session id")
    return (config.TRANSCRIPT_DIR / (sid + ".out"),
            config.TRANSCRIPT_DIR / (sid + ".cast"))


def archive_transcript(sid: str) -> None:
    """Mută transcripturile unei sesiuni în arhivă în loc să le șteargă direct.
    Ceasul de retenție pornește acum: fixăm mtime la momentul arhivării, ca
    purge_archive să numere cele 120 de zile din clipa asta, nu de la ultima
    scriere în sesiune."""
    config.ARCHIVE_DIR.mkdir(parents=True, exist_ok=True)
    now = time.time()
    for path in transcript_paths(sid):
        if not path.exists():
            continue
        dest = config.ARCHIVE_DIR / path.name
        try:
            path.replace(dest)          # atomic pe același filesystem
            import os
            os.utime(dest, (now, now))
        except OSError:
            log.exception("cannot archive %s", path)


# ---------------------------------------------------------------------------
# Plafonul de transcript, OFF-LOOP (3.5.17)
# ---------------------------------------------------------------------------
# Înainte, `_maybe_cap` copia 16 MiB (.out) + 16 MiB (.cast) PE event-loop: la fiecare ~48 MiB de
# output TOATE terminalele gateway-ului îngheţau cât dura copierea (în prod: sesiuni Claude Code
# lungi, 6/166 transcripturi tăiate, mai multe stând la 60–65 MB). O primă variantă off-loop
# (`to_thread` pe tot blocul close→rescrie→reopen) a căzut la audit (v1.0.117): handle-urile vii
# erau închise cât thread-ul lucra, iar teardown/mark_lost/on_exit le atingeau → ValueError →
# conexiunea agentului cădea.
#
# Designul de acum NU atinge NICIODATĂ handle-urile vii în afara unui pas sincron scurt:
#   1. loop (sincron): flush, instantaneu (out_end, cast_end) din fstat; deschidem fd-uri PROPRII
#      de citire pe aceleaşi inode-uri (verificat) şi fişierele temporare de destinaţie.
#   2. thread: construieşte în temporare EXACT rezultatul vechi — GAP_MARKER + ultimii KEEP octeţi
#      până la out_end; header + eveniment de gol + linii întregi până la cast_end — apoi copiază
#      din urmă (catch-up) ce s-a scris între timp în originale. Originalele sunt doar APPEND
#      (singurul scriitor e loop-ul, prin out_f/cast_f, neatinse), deci un interval odată pe disc
#      nu se mai schimbă: copiem intervale contigue cu `pread`, fără să mişcăm offsetul nimănui.
#   3. loop (sincron, fără niciun `await`): flush, copiem restul (≤ CAP_RESIDUAL_MAX), deschidem
#      handle-uri noi pe temporare, `os.replace` peste originale (atomic), schimbăm handle-urile,
#      `out_gen += 1`. Pasul ăsta e singurul care închide un handle viu, şi îl închide în acelaşi
#      tick în care îl înlocuieşte — exact proprietatea pe care o avea varianta sincronă.
# Siguranţa la crash: originalul rămâne la locul lui până la `os.replace`; un crash la jumătate
# lasă doar un temporar orfan (`.{sid}.*.cap-tmp`, şters la pornire), niciodată un transcript lipsă.
# Teardown în timpul copierii: setează `abort` → thread-ul se opreşte, temporarele se şterg,
# handle-urile (deja închise de teardown) nu mai sunt atinse.
CAP_TMP_SUFFIX = ".cap-tmp"
CAP_CHUNK = 1024 * 1024
CAP_RESIDUAL_MAX = 256 * 1024     # cât poate copia pasul final PE loop (memcpy de sub 1 ms)
CAP_CATCHUP_ROUNDS = 8            # runde de catch-up pe thread înainte de a preda loop-ului
CAP_FINAL_ATTEMPTS = 2            # de câte ori re-predăm thread-ului un rest prea mare; apoi
                                  # restul se copiază oricum pe loop (output mai rapid decât discul)
CAP_RETRY_SECS = 60.0             # după un eşec (ENOSPC, fişier corupt) nu reîncercăm la fiecare checkpoint
CAP_HEADER_MAX = 64 * 1024


_CAST_TS_RE = re.compile(rb"\[\s*(-?[0-9]+(?:\.[0-9]+)?(?:[eE][-+]?[0-9]+)?)\s*,")


class _CapAborted(Exception):
    pass


def cap_tmp_path(sid: str, kind: str, token: str) -> Path:
    return config.TRANSCRIPT_DIR / (".%s.%s.%s%s" % (sid, kind, token, CAP_TMP_SUFFIX))


def cleanup_cap_temps() -> int:
    """La pornire: şterge temporarele rămase de la un plafon întrerupt de crash/oprire.
    (Nicio copiere nu rulează încă — hub-urile nu există.)"""
    removed = 0
    try:
        for p in config.TRANSCRIPT_DIR.glob(".*" + CAP_TMP_SUFFIX):
            try:
                p.unlink()
                removed += 1
            except OSError:
                pass
    except OSError:
        pass
    return removed


def _cap_copy(src_fd: int, dst, start: int, end: int, abort) -> int:
    """Copiază [start, end) din `src_fd` (pread — nu mută niciun offset) în `dst`."""
    pos = start
    while pos < end:
        if abort is not None and abort.is_set():
            raise _CapAborted()
        buf = os.pread(src_fd, min(CAP_CHUNK, end - pos), pos)
        if not buf:
            raise OSError("transcript shrank under the cap copy (%d < %d)" % (pos, end))
        dst.write(buf)
        pos += len(buf)
    return pos


class _CapJob:
    """Starea unei tăieri în curs. Câmpurile `*_copied` = până unde a ajuns temporarul în original."""
    __slots__ = ("out_src", "cast_src", "out_tmp", "cast_tmp", "out_tmp_path", "cast_tmp_path",
                 "out_end", "cast_end", "out_copied", "cast_copied", "keep", "fallback_ts", "abort")


def _cap_build(job: "_CapJob") -> None:
    """Thread: rezultatul vechiului `_maybe_cap`, calculat pe instantaneul (out_end, cast_end)."""
    keep = job.keep
    # .out: GAP_MARKER + ultimii KEEP octeţi
    job.out_tmp.write(GAP_MARKER)
    job.out_copied = _cap_copy(job.out_src, job.out_tmp, max(0, job.out_end - keep),
                               job.out_end, job.abort)
    # .cast: header + eveniment de gol + linii întregi din ultimii KEEP octeţi
    head = os.pread(job.cast_src, min(CAP_HEADER_MAX, job.cast_end), 0)
    nl = head.find(b"\n")
    if nl < 0:
        raise OSError("asciicast header line missing or too long")
    header = head[:nl + 1]
    pos = max(len(header), job.cast_end - keep)
    # aliniem la început de linie (dacă nu suntem deja pe unul)
    if pos > len(header) and os.pread(job.cast_src, 1, pos - 1) != b"\n":
        while pos < job.cast_end:
            if job.abort.is_set():
                raise _CapAborted()
            buf = os.pread(job.cast_src, min(CAP_CHUNK, job.cast_end - pos), pos)
            if not buf:
                break
            i = buf.find(b"\n")
            if i >= 0:
                pos += i + 1
                break
            pos += len(buf)
        pos = min(pos, job.cast_end)
    # Momentul golului = timestamp-ul primului eveniment PĂSTRAT (golul e chiar înaintea lui), ca
    # fişierul să rămână monoton. Varianta veche punea „acum", adică DUPĂ toată coada → timpi
    # descrescători, pe care unele player-e îi tratează ca salt înapoi.
    # Doar prefixul `[<t>,` — linia întreagă poate depăşi orice fereastră fixă (un chunk mare
    # JSON-escaped).
    gap_ts = job.fallback_ts
    m = _CAST_TS_RE.match(os.pread(job.cast_src, min(64, job.cast_end - pos), pos))
    if m:
        try:
            gap_ts = json.loads(m.group(1))
        except ValueError:
            pass
    job.cast_tmp.write(header)
    job.cast_tmp.write((json.dumps([gap_ts, "o", GAP_MARKER.decode("utf-8", "replace")])
                        + "\n").encode())
    job.cast_copied = _cap_copy(job.cast_src, job.cast_tmp, pos, job.cast_end, job.abort)
    _cap_catch_up(job)


def _cap_catch_up(job: "_CapJob") -> None:
    """Thread: aduce temporarele aproape de capătul (pe disc) al originalelor, în ordine."""
    for _ in range(CAP_CATCHUP_ROUNDS):
        out_eof = os.fstat(job.out_src).st_size
        cast_eof = os.fstat(job.cast_src).st_size
        if out_eof - job.out_copied <= CAP_RESIDUAL_MAX \
                and cast_eof - job.cast_copied <= CAP_RESIDUAL_MAX:
            break
        job.out_copied = _cap_copy(job.out_src, job.out_tmp, job.out_copied, out_eof, job.abort)
        job.cast_copied = _cap_copy(job.cast_src, job.cast_tmp, job.cast_copied, cast_eof,
                                    job.abort)
    # durabilitate: grosul datelor e pe disc înainte de `os.replace` (restul, mic, îl prinde
    # următorul checkpoint, care face fsync pe noul out_f)
    job.out_tmp.flush()
    job.cast_tmp.flush()
    os.fsync(job.out_tmp.fileno())
    os.fsync(job.cast_tmp.fileno())


def _dir_file_stats(path) -> tuple:
    """(număr fișiere, total bytes) pentru fișierele directe dintr-un director."""
    count = total = 0
    if not path.exists():
        return (0, 0)
    for f in path.iterdir():
        try:
            if f.is_file():
                count += 1
                total += f.stat().st_size
        except OSError:
            pass
    return (count, total)


_stats_cache: dict = {"t": 0.0, "v": None}


def storage_stats() -> dict:
    # stat-walks the transcript dirs; cache for 30s and call it via a thread
    # (see api.status) so thousands of files don't stall the event loop.
    now = time.time()
    cached = _stats_cache["v"]
    if cached is not None and now - _stats_cache["t"] < 30:
        return cached
    tc, tb = _dir_file_stats(config.TRANSCRIPT_DIR)      # doar transcripturile active
    ac, ab = _dir_file_stats(config.ARCHIVE_DIR)
    # Cât spaţiu a MAI RĂMAS, nu doar cât ocupăm. Fără asta, un disc plin arăta identic cu
    # unul gol: healthcheck-ul nu atinge discul, `db_ping` e o citire (reuşeşte cât timp
    # scrierile pică), iar panoul de status raporta doar cât ocupă transcripturile. Efectul
    # real, măsurat: `healthy` + `/api/status` verde, în timp ce login-ul dă 500 cu
    # „database or disk is full". Pragurile de alertă existau doar pentru hosturile
    # administrate — singura maşină a cărei umplere opreşte tot produsul era nemonitorizată.
    free = total = None
    try:
        st = os.statvfs(config.DATA_DIR)
        free = st.f_bavail * st.f_frsize
        total = st.f_blocks * st.f_frsize
    except OSError:
        pass
    result = {"transcripts_files": tc, "transcripts_bytes": tb,
              "archive_files": ac, "archive_bytes": ab,
              "retention_days": config.ARCHIVE_RETENTION_DAYS,
              "disk_free_bytes": free, "disk_total_bytes": total}
    _stats_cache["t"] = now
    _stats_cache["v"] = result
    return result


async def archive_closed_transcripts(now: Optional[float] = None) -> int:
    """Mută în arhivă transcripturile sesiunilor închise de mai mult de
    `CLOSED_ARCHIVE_DAYS`. Fără asta, `purge_archive` păzeşte un director în care nimic nu
    intra de la sine: arhivarea se făcea doar din `DELETE /api/sessions/{sid}`, deci retenţia
    documentată se aplica exclusiv sesiunilor şterse cu mâna, iar cele închise normal rămâneau
    pe disc la nesfârşit. Rândul din `sessions` rămâne (istoricul e util); doar octeţii pleacă.
    """
    days = config.CLOSED_ARCHIVE_DAYS
    if days <= 0:
        return 0
    cutoff = (now or time.time()) - days * 86400
    rows = await db.fetchall(
        # DOAR `closed`. `lost` înseamnă „agentul a dispărut", nu „s-a terminat": reconcilierea
        # o readuce la `live` când hostul revine (vezi bucla din `reconcile`). Un host offline
        # peste `CLOSED_ARCHIVE_DAYS` care se întoarce ar fi primit sesiunea înviată cu
        # transcriptul deja mutat în arhivă — adică scrollback gol, fix la revenirea din pană.
        "SELECT id FROM sessions WHERE state='closed'"
        " AND COALESCE(closed_at, created) < ?", cutoff)
    moved = 0
    if txhub.active():
        # 3.8: arhivarea e o stare în DB (`archived_at`), fişierele generaţiilor nu se mută
        for r in rows:
            if await db.fetchone("SELECT 1 FROM tx_descriptors WHERE sid=? AND archived_at IS NULL",
                                 r["id"]):
                await txhub.archive(r["id"])
                moved += 1
        return moved
    for r in rows:
        out_path, cast_path = transcript_paths(r["id"])
        if not out_path.exists() and not cast_path.exists():
            continue          # deja arhivat la o trecere anterioară
        await asyncio.to_thread(archive_transcript, r["id"])
        moved += 1
    return moved


def purge_archive(now: Optional[float] = None) -> int:
    """Șterge definitiv transcripturile arhivate mai vechi de retenție. Rulat
    de janitor. Întoarce câte fișiere a șters."""
    if txhub.active():
        # 3.8 PR6b: fişierele în clar din arhivă sunt ale migrării (inventar, unlink verificat,
        # archived_at = mtime-ul lor); un unlink aici, fără rând şi fără verificare, ar ocoli-o.
        return 0
    if not config.ARCHIVE_DIR.exists():
        return 0
    cutoff = (now or time.time()) - config.ARCHIVE_RETENTION_DAYS * 86400
    removed = 0
    for f in config.ARCHIVE_DIR.iterdir():
        try:
            if f.is_file() and f.stat().st_mtime < cutoff:
                f.unlink()
                removed += 1
        except OSError:
            log.exception("cannot delete from the archive %s", f)
    return removed


# a dead tmux client's shutdown sequence ends with clear-screen + leave-alt-
# screen, which would wipe everything just replayed into a closed-session
# view; strip screen switches, full clears and scrollback wipes on replay
ALT_SCREEN_RE = re.compile(
    rb"\x1b\[\?(?:1049|1047|1048|47)[hl]"   # alt screen enter/leave
    rb"|\x1b\[[23]J"                        # clear screen / clear scrollback
    rb"|\x1bc"                              # full terminal reset
)


def read_tail(sid: str, limit: int = config.BROWSER_TAIL_BYTES,
              end: Optional[int] = None) -> bytes:
    # Reads only the FLUSHED bytes on disk (up to the last checkpoint). We must
    # NOT include the most recent unflushed window: replaying it into a small
    # (mobile) terminal collides with the tmux resize redraw and wipes the whole
    # visible history — verified repeatedly, on multi-device is a shipped feature.
    # The cost is a bounded gap on a fresh live subscribe: up to the 2s/64KiB checkpoint
    # window. Measured, not estimated — an external audit attached and detached six times
    # against a session printing every 200ms and lost 3–9 markers (0.6–1.8s of output) EVERY
    # time, reproducibly.
    #
    # This used to say "self-healing", which is false and worth being precise about: what
    # converges is the visible SCREEN, on the next output. Those bytes never reach that
    # client, and they are absent from its scrollback with nothing to show they were dropped
    # — while every other discontinuity in this file gets a `GAP_MARKER` (see
    # `_write_gap_marker`). So the scrollback is quietly incomplete rather than visibly so.
    # The same "the live stream converges" reasoning was already retracted a few lines below,
    # for the idle case, and fixed only there.
    #
    # Closing it needs client-size negotiation before replay (a larger protocol change) —
    # tracked as future work. Until then the honest summary is: attaching can silently cost
    # you up to two seconds of history.
    #
    # EXCEPȚIE, închisă: pentru RESUME/UNLOCK (`BrowserClient._resync`) raționamentul de
    # mai sus nu se aplică — clientul acela avea DEJA dimensiunea sesiunii, deci nu există
    # coliziune cu vreun redraw de resize. Acolo hub-ul face flush înainte și ne dă `end`
    # (offsetul de la flush): citim exact până la el, ca un checkpoint concurent (apărut
    # cât citim pe thread) să nu ne strecoare octeți care sunt deja în coada clientului —
    # ar ajunge dublați. Fără `end`, comportamentul de attach rămâne neschimbat.
    out_path, _ = transcript_paths(sid)
    try:
        # mărimea din fd-ul DESCHIS, nu din cale: plafonul de transcript înlocuieşte fişierul
        # (`os.replace`) — un stat pe cale urmat de open putea combina mărimea fişierului vechi
        # cu conţinutul celui nou (seek dincolo de capăt → tail gol)
        with open(out_path, "rb") as f:
            size = os.fstat(f.fileno()).st_size
            if end is not None:
                size = min(size, end)
            start = max(0, size - limit)
            f.seek(start)
            data = f.read(size - start)
    except OSError:
        return b""
    # Comutările de ecran alternativ se scot ÎNTOTDEAUNA din replay. Motivul e tmux: el
    # intră în alt-screen (`ESC[?1049h`) când i se ataşează un client şi iese abia la
    # detach — deci fluxul oricărei sesiuni tmux ÎNCEPE cu o intrare fără pereche. Redată
    # în browser, terminalul rămâne în alt-screen cât ţine sesiunea, iar de acolo:
    #   · fără scrollback (ecranul alternativ nu are);
    #   · tracker-ul de comenzi ignoră deliberat marcajele OSC 133 din alt-screen (rândurile
    #     de acolo dispar la ieşire) → panoul ⌘ rămâne pe „activează integrarea" şi istoricul
    #     global gol, deşi shell-ul emite corect.
    # Simptomele arătau fără legătură; cauza era una. Sesiunile vechi „mergeau" doar fiindcă
    # intrarea ieşise din fereastra de 256 KB — adică exact invers decât s-ar crede.
    # Diagnosticat pe hosturi reale, 2026-08-05. Conţinutul rămâne; starea reală a panoului
    # o restabileşte prima redesenare tmux (la ataşare trimitem oricum un resize).
    return ALT_SCREEN_RE.sub(b"", data)


# ---------------------------------------------------------------------------
# Istoricul tmux la ataşare (agent v57, op-ul `history`)
# ---------------------------------------------------------------------------
# Problema: la ataşare rejucam doar ultimii 256 KiB din transcript. Sub tmux fluxul ăla e mai ales
# redesenare, iar tmux derulează cu scroll-region + `CSI n S` — pe care xterm.js NU le pune în
# scrollback (doar LF-ul la baza regiunii o face). Deci scrollback-ul unei sesiuni lungi ieşea
# zeci-sute de rânduri, sau nimic. Istoricul real e în tmux (50000 rânduri/pane, cu culori).
#
# Designul (2026-10): ISTORIC DIN tmux DEASUPRA + COADA DE TRANSCRIPT DEDESUBT, într-un singur frame.
#  · capture-pane pierde OSC 133 (marcajele panoului de comenzi / istoricului global) → coada
#    rămâne EXACT cea de azi (aceleaşi 256 KiB, aceeaşi filtrare), deci panoul vede aceleaşi
#    marcaje ca înainte; istoricul de deasupra e doar text colorat, fără marcaje.
#  · Îmbinarea NU e deduplicată, deliberat. Am încercat potrivirea textuală coadă↔istoric, dar
#    nu ştim ce rânduri din coadă ajung în scrollback-ul xterm: cele derulate de tmux cu `CSI S`
#    se pierd la replay. Tăind din istoric rândurile „acoperite" de coadă le-am fi pierdut de tot.
#    Preferăm o repetiţie mărginită (exact rândurile pe care coada le pune în scrollback — adică
#    scrollback-ul de azi) unei pierderi tăcute; îmbinarea e MARCATĂ vizibil (`HISTORY_SEAM`).
#  · După istoric împingem ecranul în scrollback (rows-1 LF) şi ducem cursorul sus: coada începe
#    oriunde în flux, adesea cu poziţionări absolute (CUP) care altfel ar suprascrie ultimul ecran
#    de istoric în loc să-l lase în scrollback.
#  · Orice eşec (agent < 57, backend pty, pane-uri multiple pe agent 57, timeout, răspuns invalid) = None →
#    comportamentul de azi, fără nicio urmă în UI.
# Se aplică şi la resync-ul FULL (resume/unlock, vezi `_resync`), cu acelaşi bloc; lossy nu cere istoric.
HISTORY_MIN_AGENT = 57
# Op-ul `scroll_exit` („întoarce-mă la prompt": scoate pane-ul din copy-mode-ul tmux fără nicio
# tastă) există din agentul 59. Sub el nu-l trimitem: un agent vechi ar răspunde `bad_op`.
SCROLL_EXIT_MIN_AGENT = 59
# Op-ul `kill_if_quiet` (închidere condiţionată, INV-13) există din agentul 62: agentul refuză dacă EL a
# văzut activitate (output, input, un client tmux străin) în fereastra în care gateway-ul n-a văzut nimic.
# Sub el, închiderea automată nu se face deloc (doar notificare).
KILL_IF_QUIET_MIN_AGENT = 62
# Codex Recheck 3, Medium 7: cât aşteaptă o închidere automată lock-ul de trimitere / trimiterea însăşi.
# Lock-ul neobţinut la timp = nimic trimis (`cancelled`); o trimitere care nu se termină = rezultat necunoscut.
KILL_IF_QUIET_LOCK_WAIT = 10.0
KILL_IF_QUIET_SEND_WAIT = 10.0
# 3.9.2 (Codex recheck 5, High 2): după trimitere, un răspuns care întârzie NU mai elibera rezervarea la un
# termen fix (frame-ul putea sta încă în inbox-ul agentului). Gateway-ul aşteaptă răspunsul cât timp
# conexiunea trăieşte; după KILL_IF_QUIET_REPLY_WAIT trimite câte o barieră `sync`: agentul tratează
# frame-urile în ordine şi răspunde pe aceeaşi coadă, deci răspunsul la barieră vine DUPĂ cel al închiderii.
# Plafonul KILL_IF_QUIET_HOLD_MAX e plasa pentru un agent care trăieşte dar nu mai răspunde deloc.
KILL_IF_QUIET_REPLY_WAIT = 20.0
KILL_IF_QUIET_HOLD_MAX = 600.0
SCROLL_EXIT_MIN_INTERVAL = 0.25      # per hub: fiecare cerere e un subprocess tmux pe loop-ul agentului
HISTORY_MAX_LINES = 20000            # plafon server-side pe `sb` (browserul cere 10000 / 3000)
HISTORY_MAX_BYTES = 4 * 1024 * 1024  # plafon pe captura DECOMPRIMATĂ (agentul taie la fel)
HISTORY_MAX_Z = 2 * 1024 * 1024      # plafon pe câmpul base64 primit (agentul îl ţine ≤ 1 MiB)
HISTORY_TIMEOUT = 3.0                # cât poate întârzia ataşarea; peste = fallback tăcut
HISTORY_MAX_ROWS = 500
LARGE_REPLAY_MIN_SCROLLBACK = 5000   # browserele „desktop" (SCROLLBACK 10000); mobilul cere 3000
HISTORY_SEAM = (b"\x1b[0m\x1b[2m\xe2\x94\x80\xe2\x94\x80 webterm: history above \xc2\xb7 "
                b"recent output below (the first lines may repeat) "
                b"\xe2\x94\x80\xe2\x94\x80\x1b[0m")
# Agent v58 („tmux multi-pane history"): într-o fereastră cu mai multe pane-uri VIZIBILE agentul dă
# istoricul pane-ului ACTIV (cerut explicit cu `pane: "active"`; un agent 57 ignoră câmpul şi
# răspunde `multi_pane` → transcriptul, ca înainte). Browserul vede tot layout-ul, deci îmbinarea
# spune limpede de unde vine istoricul de deasupra. Un pane zoom-at = un singur pane vizibil →
# îmbinarea obişnuită.
HISTORY_SEAM_PANE = (b"\x1b[0m\x1b[2m\xe2\x94\x80\xe2\x94\x80 webterm: history of the active pane above "
                     b"(%d panes) \xc2\xb7 recent output below (the first lines may repeat) "
                     b"\xe2\x94\x80\xe2\x94\x80\x1b[0m")
# Pane pe ecranul alternativ (vezi `fetch_pane_state`): deasupra e shell-ul de DINAINTE de aplicaţie,
# iar istoricul aplicaţiei se derulează în ea, nu în terminal.
HISTORY_SEAM_ALT = (b"\x1b[0m\x1b[2m\xe2\x94\x80\xe2\x94\x80 webterm: the app below is full-screen, "
                    b"so its history is not in the terminal: scroll inside the app \xc2\xb7 "
                    b"the lines above are from before it started \xe2\x94\x80\xe2\x94\x80\x1b[0m")


# ── [history] tmux pane history + replay on attach ────────────────────────────────────────────────

class PaneHistory(bytes):
    """Captura de istoric (bytes) + câte pane-uri vizibile avea fereastra (1 = un singur pane sau
    pane zoom-at). Subclasă de bytes ca apelanţii existenţi (`if raw:`, build_history_block) să
    rămână neschimbaţi."""
    panes = 1
    alt = False
    mouse = False


def history_seam(raw) -> bytes:
    if getattr(raw, "alt", False) is True:
        return HISTORY_SEAM_ALT
    panes = getattr(raw, "panes", 1)
    return HISTORY_SEAM_PANE % panes if panes > 1 else HISTORY_SEAM


# 3.13.1: aplicaţia din pane e pe ecranul alternativ (Claude Code, vim, less, htop). Atunci tmux dă
# tot istoricul ecranului NORMAL, adică ce era în shell ÎNAINTE de pornirea aplicaţiei (verificat pe
# tmux 3.4: `alternate_on=1`, `history_size` = rândurile de dinainte, capture-pane le întoarce), iar
# istoricul aplicaţiei nu e în terminal deloc. Îmbinarea obişnuită („history above") minţea: omul
# căuta deasupra conversaţia şi găsea dmesg de la boot.
#
# Tot 3.13.1, mouse-ul: clientul tmux anunţă modurile de mouse (`?1000h ?1002h ?1006h`) DOAR la attach
# şi la resize (refresh-client nu le retrimite). Coada de transcript (256 KiB) le pierde repede, mai ales
# sub o aplicaţie care desenează mult. Un browser proaspăt rămânea atunci fără mouse-tracking: rotiţa
# derula scrollback-ul LOCAL al xterm (istoricul vechi + îmbinarea) în loc să ajungă la tmux, deci în
# Claude Code / vim nu se putea derula deloc, iar la shell nu intra în copy-mode-ul tmux. Sonda întreabă
# şi opţiunea `mouse`, iar replay-ul repune exact modurile pe care tmux le-a dat clientului lui.
_PANE_SID_RE = re.compile(r"[0-9a-f]{32}\Z")
ALT_PROBE_TIMEOUT = 3
# Sub agent 65 op-ul `run` ignoră `umask` şi rulează comanda prin shell-ul de LOGIN (`-lc`): profilul
# omului (nvm, conda…) ar rula la fiecare ataşare, fără nicio acţiune a lui. Sonda doar de la 65.
PANE_PROBE_MIN_AGENT = 65
# după captură, cât mai aşteptăm sonda: ataşarea nu trebuie să plătească o sondă lentă (review 3.13.1, L1)
PANE_PROBE_GRACE = 0.5
# ce trimite tmux (3.4, verificat cu `script`) clientului la attach când `mouse on`; frontend-ul face
# reset() înainte de replay, deci le scriem la începutul lui — comutările mai noi din coadă câştigă
TMUX_MOUSE_MODES = b"\x1b[?1006h\x1b[?1000h\x1b[?1002h"


def _flag(tok: str) -> Optional[bool]:
    return True if tok == "1" else False if tok == "0" else None


async def fetch_pane_state(src, sid: str, timeout: int = ALT_PROBE_TIMEOUT) -> Optional[tuple]:
    """(alt, mouse) pentru pane-ul activ al sesiunii: True/False/None fiecare (None = nu ştim; un
    tmux vechi care nu dă opţiuni în format lasă `mouse` gol). None de tot = sonda n-a mers (agent
    fără tmux, eşec, timeout, limita de rulări). Fără modificare de agent: op-ul `run` existent, cu o
    comandă FIXĂ (sid validat strict, hex), sub `/bin/sh` simplu (umask → agent ≥ 65 nu încarcă
    profilul de login). Nu aruncă; necunoscut → replay-ul de azi, neschimbat."""
    if (not history_capable(src) or (src.agent_version or 0) < PANE_PROBE_MIN_AGENT
            or not isinstance(sid, str) or not _PANE_SID_RE.match(sid)):
        return None
    cmd = "tmux -L webterm display-message -p -t 'wt-%s:' '#{alternate_on} #{mouse}'" % sid
    try:
        resp = await asyncio.wait_for(src.run_command(cmd, timeout, umask=0o077), timeout + 1.0)
    except Exception as e:            # noqa: BLE001 — AgentGone, timeout: necunoscut
        log.debug("pane probe %s: %r", sid[:8], e)
        return None
    if not (isinstance(resp, dict) and resp.get("ok") and resp.get("exit_code") == 0):
        return None
    out = resp.get("stdout")
    toks = out.split() if isinstance(out, str) else []
    if not 1 <= len(toks) <= 2 or _flag(toks[0]) is None:
        return None
    return _flag(toks[0]), (_flag(toks[1]) if len(toks) == 2 else None)

# secvenţe escape într-un rând de captură (str, deja decodat): CSI, şiruri OSC/DCS/SOS/PM/APC
# (până la terminator sau final de rând), ESC + intermediari + final, ESC orfan
_HIST_ESC_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b[\]PX^_].*?(?:\x07|\x1b\\|\Z)"
                          r"|\x1b[ -/]*[0-~]|\x1b")
_HIST_SGR_RE = re.compile(r"\x1b\[[0-9;:]*m\Z")
# C0 (fără TAB) + DEL + C1. C1 contează: xterm.js tratează U+009B ca CSI, deci un „\u009b?1049h"
# în text ar comuta ecranul alternativ ocolind ALT_SCREEN_RE (care vede doar forma ESC [).
_HIST_CTRL_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f]")
_SGR_BODY = frozenset("0123456789;:")


def _strip_trailing_spaces(text: str) -> str:
    r"""Spaţiile de la coada rândului (`-J` le păstrează), urmate eventual DOAR de SGR-uri, ies; SGR-urile
    rămân. Acelaşi rezultat ca vechiul `re.sub(r"[ ]+((?:\x1b\[[0-9;:]*m)*)\Z", r"\1")`, dar liniar: regex-ul
    reîncerca de la fiecare spaţiu, deci un rând de N spaţii urmat de un caracter costa O(N²)
    (4 000 → 0,36 s, 8 000 → 1,4 s; audit Codex pe raportul SonarQube, 2026-11-20). Rândul vine din
    terminal, deci orice program de pe host îl poate produce."""
    i = len(text)
    while i and text[i - 1] == "m":              # dezlipim SGR-urile de la coadă
        j = text.rfind("\x1b[", 0, i)
        if j < 0 or not all(c in _SGR_BODY for c in text[j + 2:i - 1]):
            break
        i = j
    k = i
    while k and text[k - 1] == " ":
        k -= 1
    return text if k == i else text[:k] + text[i:]


def sanitize_history_line(line: str) -> str:
    """Un rând de captură → doar text + SGR. Tot restul (poziţionări, ştergeri, comutări de ecran,
    OSC, controale C0/C1) iese: nimic din istoric nu are voie să mute cursorul, să şteargă ecranul
    sau să intre în alt-screen. capture-pane `-e` emite oricum doar SGR — asta e plasa."""
    out = []
    pos = 0
    for m in _HIST_ESC_RE.finditer(line):
        out.append(_HIST_CTRL_RE.sub("", line[pos:m.start()]))
        if _HIST_SGR_RE.match(m.group(0)):
            out.append(m.group(0))
        pos = m.end()
    out.append(_HIST_CTRL_RE.sub("", line[pos:]))
    return _strip_trailing_spaces("".join(out))


def history_lines(raw: bytes, max_lines: int) -> list:
    """Captura brută → ultimele `max_lines` rânduri, sanitizate."""
    if max_lines <= 0 or not raw:
        return []
    lines = raw.decode("utf-8", "replace").split("\n")
    if lines and lines[-1] == "":
        lines.pop()                    # capture-pane termină cu \n
    return [sanitize_history_line(ln) for ln in lines[-max_lines:]]


def build_history_block(raw: bytes, max_lines: int, rows: int) -> bytes:
    """Blocul pus ÎNAINTEA cozii: istoric (CRLF, pt. xterm) + îmbinarea marcată + ecranul împins în
    scrollback + cursor sus. b"" dacă nu e nimic de pus (→ replay-ul de azi, neschimbat)."""
    lines = history_lines(raw, max_lines)
    if not lines:
        return b""
    rows = max(1, min(int(rows or 24), HISTORY_MAX_ROWS))
    block = (b"\x1b[0m" + "\r\n".join(lines).encode("utf-8") + b"\x1b[0m\r\n" + history_seam(raw)
             + b"\r\n" + b"\n" * (rows - 1) + b"\x1b[H")
    return ALT_SCREEN_RE.sub(b"", block)   # redundant după sanitizare — aceeaşi regulă ca la coadă


def decode_history_reply(resp) -> Optional[bytes]:
    """Răspunsul agentului → captura brută, sau None la orice abatere (mărime, base64, zlib)."""
    if not isinstance(resp, dict) or not resp.get("ok"):
        return None
    z = resp.get("z")
    if not isinstance(z, str) or len(z) > HISTORY_MAX_Z:
        return None
    try:
        d = zlib.decompressobj()
        raw = d.decompress(base64.b64decode(z, validate=True), HISTORY_MAX_BYTES + 1)
    except (ValueError, zlib.error):
        return None
    if len(raw) > HISTORY_MAX_BYTES or d.unconsumed_tail:
        return None                    # bombă de decompresie / agent care ignoră plafonul
    return raw


def history_capable(src) -> bool:
    return (isinstance(src, AgentConnection) and src.backend == "tmux"
            and (src.agent_version or 0) >= HISTORY_MIN_AGENT)


async def fetch_tmux_history(src, sid: str, lines: int,
                             timeout: float = HISTORY_TIMEOUT) -> Optional[bytes]:
    """Istoricul pane-ului tmux al sesiunii, sau None (agent vechi/pty, eşec, timeout). Nu aruncă."""
    if lines <= 0 or not history_capable(src):
        return None
    # sonda de ecran alternativ în PARALEL cu captura: ataşarea nu aşteaptă mai mult decât azi;
    # anulată la orice ieşire timpurie (captură eşuată = nimic de etichetat)
    alt_task = asyncio.ensure_future(fetch_pane_state(src, sid))
    try:
        return await _fetch_history(src, sid, lines, timeout, alt_task)
    finally:
        if not alt_task.done():
            alt_task.cancel()


async def _fetch_history(src, sid: str, lines: int, timeout: float, alt_task) -> Optional[bytes]:
    try:
        # `pane="active"`: agentul ≥ 58 dă şi istoricul pane-ului activ când fereastra are mai multe
        # pane-uri; agentul 57 ignoră câmpul (răspunde `multi_pane`, fallback tăcut ca înainte)
        resp = await asyncio.wait_for(
            src.request("history", timeout=timeout, sid=sid, lines=int(lines), pane="active"),
            timeout + 1.0)
    except Exception as e:            # noqa: BLE001 — AgentGone, timeout, ws închis: fallback tăcut
        log.debug("history %s: %r — falling back to the transcript tail", sid[:8], e)
        return None
    if not (isinstance(resp, dict) and resp.get("ok")):
        log.debug("history %s: %s", sid[:8], (resp or {}).get("code") if isinstance(resp, dict) else resp)
        return None
    raw = await asyncio.to_thread(decode_history_reply, resp)
    if raw is None:
        return None
    out = PaneHistory(raw)
    panes = resp.get("panes")
    if (isinstance(panes, int) and not isinstance(panes, bool) and 1 < panes <= 64
            and resp.get("zoomed") is not True):
        out.panes = panes
    state = None
    # sonda a pornit odată cu captura; peste PANE_PROBE_GRACE o lăsăm (anulată în `finally`)
    done, _ = await asyncio.wait({alt_task}, timeout=PANE_PROBE_GRACE)
    if done:
        try:
            state = alt_task.result()
        except Exception:             # noqa: BLE001 — sonda nu strică ataşarea
            state = None
    if state:
        out.alt = bool(raw) and state[0] is True     # fără istoric nu e nicio îmbinare de etichetat
        out.mouse = state[1] is True
    return out


def stream_is_plain(hub) -> bool:
    """True = transcriptul NU e trafic tmux (backend pty, telnet, serial) sau sesiunea e închisă
    (transcriptul e tot ce a rămas). Necunoscut (fără sursă) şi SSH (tmux pe remote) → False."""
    if hub is None:
        return True
    src = hub._source()
    return src is not None and getattr(src, "backend", None) in ("pty", "telnet", "telnet-fwd",
                                                                  "serial-fwd")


def replay_tail_limit(scrollback: int, plain: bool) -> int:
    """Cât transcript rejucăm. Fereastra mare doar pe flux fără tmux ŞI pe un browser cu scrollback
    mare (desktop); mobilul rămâne pe fereastra istorică (memorie + timp de parsare)."""
    if plain and scrollback >= LARGE_REPLAY_MIN_SCROLLBACK:
        return config.BROWSER_TAIL_BYTES_LARGE
    return config.BROWSER_TAIL_BYTES


def parse_replay_params(qp) -> tuple:
    """`?sb=<scrollback>&rows=<rânduri>` de pe WS → (sb, rows), plafonate. Lipsă/invalid → 0
    (sb=0 = replay-ul istoric, exact ca un frontend vechi sau un client de test)."""
    def num(key, hi):
        try:
            return max(0, min(int(qp.get(key) or 0), hi))
        except (TypeError, ValueError):
            return 0
    return num("sb", HISTORY_MAX_LINES), num("rows", HISTORY_MAX_ROWS)


def _flushed_size(hub) -> Optional[int]:
    """Mărimea de pe disc a transcriptului PE CARE SCRIE hub-ul (None = nu se ştie: handle închis,
    calea nu mai e acelaşi inode). Pe loop: un fstat + un stat, fără citire."""
    try:
        live = os.fstat(hub.out_f.fileno())
        out_path, _ = transcript_paths(hub.sid)
        disk = os.stat(out_path)
    except (OSError, ValueError, AttributeError):
        return None
    if (live.st_dev, live.st_ino) != (disk.st_dev, disk.st_ino):
        return None
    return live.st_size


async def attach_replay(sid: str, hub, scrollback: int = 0, rows: int = 0,
                        span: Optional[dict] = None, grant=None, writable: bool = True) -> bytes:
    """Replay-ul unei ataşări PROASPETE: [istoric tmux + îmbinare] + coada de transcript.

    Istoricul se cere ÎNAINTE de citirea cozii: coada rămâne cât mai aproape de momentul în care
    apelantul adaugă clientul în hub (fereastra de checkpoint documentată la `read_tail` nu creşte).
    Clientul NU e încă în `hub.clients` cât aşteptăm agentul, deci nimic din coada live nu se
    poate intercala sau dubla. Apelantul re-verifică blocarea după (aşteptarea ţine ≤ ~4s).

    `span` (3.6.13, OSC 133): dacă e dat, se completează cu fereastra EXACTĂ a cozii din transcript
    (`end`, `limit`, `gen`) — doar când e sigur că `read_tail` a citit [end-limit, end): nicio
    rescriere (`out_gen`) şi niciun flush (mărimea de pe disc) în timpul citirii. Altfel rămâne gol
    şi `SessionHub.osc133_state` nu va spune „sincronizat".

    3.8 (txhub activ): `grant` = decizia PROPRIE a WS-ului (`txhub.Grant`, §12.11.10); fără el nu se
    citeşte nimic. Apelantul face `grant.before_emit()` imediat înainte de a trimite rezultatul."""
    block = b""
    if hub is not None and scrollback > 0:
        raw = await fetch_tmux_history(hub._source(), sid, min(scrollback, HISTORY_MAX_LINES))
        if raw:
            block = await asyncio.to_thread(build_history_block, raw, scrollback,
                                            rows or hub.rows)
        # chiar şi cu istoric gol: modurile de mouse ale clientului tmux (vezi TMUX_MOUSE_MODES).
        # Doar unui client care scrie: cu mouse-tracking pornit xterm dă rotiţa aplicaţiei, iar un
        # watcher read-only / invitat read-only n-o poate trimite → n-ar mai derula nimic (L3).
        if writable and getattr(raw, "mouse", False) is True:
            block = TMUX_MOUSE_MODES + block
    limit = config.BROWSER_TAIL_BYTES if block else replay_tail_limit(scrollback, stream_is_plain(hub))
    if txhub.active():
        return block + await _attach_tail_tx(sid, hub, limit, span, grant)
    before = None
    if span is not None and hub is not None:
        before = (hub.out_gen, _flushed_size(hub))
    tail = await asyncio.to_thread(read_tail, sid, limit=limit)
    if before is not None and before[1] is not None and (hub.out_gen, _flushed_size(hub)) == before:
        span.update(end=before[1], limit=limit, gen=before[0])
    return block + tail


async def read_tail_tx(sid: str, limit: int = config.BROWSER_TAIL_BYTES, end: Optional[int] = None,
                       grant=None) -> tuple:
    """`read_tail` pe înregistrarea criptată (§12.11.2: `tail(sid, out, limit, end=)`): coada
    COMISĂ (acelaşi „flushed boundary" ca în 3.7: amândouă se mişcă la checkpoint), cu aceeaşi
    curăţare de alt-screen. → (bytes, end, list_epoch); (b"", None, None) când nu e nimic de servit.
    `grant` (txhub.Grant) = autorizarea WS-ului; apelantul verifică `before_emit()` înainte de trimitere."""
    data, e, le = await txhub.tail_out(sid, limit, grant=grant, end=end)
    return ALT_SCREEN_RE.sub(b"", data), e, le


def ws_grant(sid: str, principal: str, route: str, decide):
    """The `txhub.Grant` of one WebSocket history read (attach / resync / unlock): the WS's own
    decision (`decide`, from the connection's credential and scope) re-run with the counters
    captured first. `decide` None → a Grant that refuses (fail closed)."""
    return txhub.Grant(txhub.authorizer(sid, principal, route, decide) if decide is not None else None)


async def _attach_tail_tx(sid: str, hub, limit: int, span: Optional[dict], grant) -> bytes:
    """Coada unei ataşări proaspete; `span` = (capătul comis, limit, generaţia) DOAR dacă nici
    generaţia (`out_gen`, mutată de un marker / cap / readoptare) nici `list_epoch` nu s-au mişcat
    cât am citit (înlocuieşte `_flushed_size`)."""
    gen = hub.out_gen if hub is not None else None
    tail, end, le = await read_tail_tx(sid, limit, grant=grant)
    if span is not None and hub is not None and end is not None and hub._tx is not None:
        rec = hub._tx.rec
        if (hub.out_gen == gen and rec is not None and rec.list_epoch == le
                and rec.committed_len("out") == end):
            span.update(end=end, limit=limit, gen=gen)
    return tail


# ---------------------------------------------------------------------------
# Browser client (one websocket attached to a hub)
# ---------------------------------------------------------------------------

# Intenția de resync e STARE PE CLIENT (`_pending_resync`), nu un element de coadă:
# drain-urile (pause/lock/overflow) golesc coada fără să piardă intenția, iar un
# overflow nu mai poate degrada tăcut un resync „full" cerut de unlock într-unul
# „lossy" — nivelurile se combină prin max. Sentinela e doar TREZIREA sender-ului.
# (Revizia 2026-08: cu două sentinele-ca-date, exact pierderile astea se întâmplau.)
_RESYNC_WAKE = object()
RESYNC_NONE, RESYNC_LOSSY, RESYNC_FULL = 0, 1, 2


PING_EVERY = 256 * 1024      # app-level ack interval: uvicorn's ws send has no
PONG_TIMEOUT = 20.0          # backpressure, so we stop-and-wait ourselves
PONG_HARD_TIMEOUT = 40.0     # after this, treat the client as half-open and drop it
KEEPALIVE_SECS = 25.0        # idle keepalive: a session with no output would otherwise
                             # send ZERO ws traffic — a NAT/proxy on the path drops the
                             # idle TCP after minutes (half-open, no FIN), the browser
                             # never sees onclose and shows a frozen screen until reload.
                             # Ping every KEEPALIVE_SECS while idle keeps the path warm,
                             # feeds the client watchdog, and runs dead-client detection.


# ── [browser] BrowserClient (one browser websocket) ───────────────────────────────────────────────

class BrowserClient:
    def __init__(self, ws, hub: "SessionHub"):
        self.ws = ws
        self.hub = hub
        self.queue: asyncio.Queue = asyncio.Queue()
        self.buffered = 0
        self.guest_input_task: Optional[asyncio.Task] = None
        self.sender_task: Optional[asyncio.Task] = None
        # scos de hub (blocat la un mesaj de control, pong timeout, kick): rămâne BLOCAT pentru
        # totdeauna, iar `gone` încheie bucla handler-ului WS chiar dacă transportul blocat nu se
        # mai închide (review A2-1: altfel un client scos rămânea viu, deblocat şi invizibil)
        self.dropped = False
        self.gone = asyncio.Event()
        self.last_interaction = 0.0
        # identitate pt. roster + kick (setate de handler-ul WS): owner = clientul
        # autentificat; guest = vizitator prin link de share (writable sau read-only)
        self.id = ""
        self.label = "client"
        self.is_owner = False
        self.writable = True
        self.remote_addr = ""
        # De unde şi cu ce s-a ataşat. Roster-ul arăta doar CÂŢI sunt conectaţi, deci vedeai
        # că mai e cineva, dar nu puteai deosebi telefonul tău de altcineva — iar dacă nu te
        # uitai exact atunci, nu aflai deloc. `known=False` înseamnă „IP nemaivăzut la un login
        # al acestui cont", singurul semnal de care avem nevoie ca să facem zgomot.
        self.user_agent = ""
        self.known = True
        self.attached_at = 0.0
        # contul clientului owner (None la invitaţi): plafonul de step-up al hub-ului
        # (sweep_stepup_caps) se re-autorizează doar din ferestrele userilor ATAŞAŢI
        self.user_id: Optional[int] = None
        # sha256 al cookie-ului de sesiune web cu care s-a ataşat (None la invitaţi): excepţia din
        # lista de sesiuni (`attached_unlocked_sids`) ţine de ACEASTĂ autentificare, nu de cont —
        # altă autentificare a aceluiaşi cont nu vede metadatele terminalului ataşat; o copie furată
        # a ACESTUI cookie e aceeaşi autentificare (rezidual mărginit, documentat la INV-04)
        self.web_tok_hash: Optional[str] = None
        self._sent_since_ping = 0
        self._ping_seq = 0
        self._pong_fut: Optional[asyncio.Future] = None
        # Serializează TOATE scrierile pe acest ws: coroutina sender() și broadcast-urile
        # hub-ului (locked/unlocked/roster) scriu pe același socket. Fără lock, un unlock
        # (broadcast {"type":"unlocked"} din hub + resync/tail pus în coadă → sender) trimite
        # concurent pe același ws → frame-uri întreţesute → ecran gol până la reload.
        self._send_lock = asyncio.Lock()
        # tab inactiv în UI: clientul cere „pause" și nu mai primește output
        # live (economie de trafic/CPU pe tab-urile din fundal); la „resume"
        # primește un resync din transcript DOAR dacă a pierdut ceva —
        # o sesiune liniștită comută instant, fără flash de re-sincronizare
        self.paused = False
        self._missed_while_paused = False
        self._pending_resync = RESYNC_NONE   # nivelul cerut; sentinela din coadă doar trezește
        # blocaj de securitate (idle-lock pe host cu 2FA): output-ul e SUPRIMAT și
        # input-ul REFUZAT până la re-autentificare cu passkey. Diferă de `paused`:
        # clientul NU se poate debloca singur (cere un grant de step-up).
        self.locked = False
        # cât transcript primeşte un resync FULL (resume/unlock): acelaşi cât a primit la ataşare,
        # ca un tab de desktop pe o sesiune pty să nu-şi micşoreze scrollback-ul de la 2 MiB la
        # 256 KiB la fiecare comutare de tab. Setat de handler-ul WS (`replay_tail_limit`).
        self.replay_limit = config.BROWSER_TAIL_BYTES
        # scrollback-ul declarat de browser la ataşare (`?sb=`): 0 = fără istoric tmux (frontend
        # vechi / client de test). Refolosit de resync-ul FULL, care altfel ar da `term.reset()`
        # şi ar lăsa tabul revenit din fundal doar cu coada — adică exact simptomul reparat.
        self.replay_sb = 0
        # 3.8 (§12.11.10): decizia WS-ului pentru citirile de istoric (resync), setată de ruta WS;
        # None = nicio citire din înregistrarea criptată (fail-closed)
        self.tx_decide = None
        # recheck R-M3: hash-ul tokenului de share cu care a intrat un invitat (None = owner / necunoscut)
        self.share_hash = None

    def tx_principal(self) -> str:
        return ("user:%s" % self.user_id) if self.user_id is not None else ("guest:%s" % self.id)

    def _request_resync(self, level: int) -> None:
        # combină prin max — un „full" cerut de unlock nu poate fi degradat de
        # overflow-ul care cere „lossy" între timp — și trezește sender-ul
        self._pending_resync = max(self._pending_resync, level)
        self.queue.put_nowait(_RESYNC_WAKE)

    def pause(self) -> None:
        self.paused = True
        self._missed_while_paused = False
        self._drain_queue()             # NB: `_pending_resync` supravieţuieşte drain-ului

    def resume(self) -> None:
        if not self.paused:
            return
        self.paused = False
        if self._missed_while_paused:
            self._missed_while_paused = False
            self._request_resync(RESYNC_FULL)
        elif self._pending_resync:
            # intenţie rămasă de dinaintea pauzei (ex. unlock → pause → resume fără
            # output nou): sentinela a fost drenată, dar nivelul a rămas — retrezim
            self.queue.put_nowait(_RESYNC_WAKE)

    async def guest_input(self, data: bytes) -> None:
        if self.locked:
            return
        # O tastare poate aştepta ataşarea agentului sau lock-ul transportului.
        # Păstrăm doar scrierea curentă, ca blocarea invitatului să o poată anula.
        self.guest_input_task = asyncio.create_task(self.hub.handle_input(self, data))
        try:
            await self.guest_input_task
        except asyncio.CancelledError:
            if asyncio.current_task().cancelling():
                raise
        finally:
            self.guest_input_task = None

    def lock(self) -> None:
        self.locked = True
        if self.guest_input_task is not None:
            self.guest_input_task.cancel()
        self._missed_while_paused = False
        self._drain_queue()             # nu lăsa output vechi în coadă cât e blocat

    def drop(self) -> None:
        """Scos definitiv: blocat ACUM (sincron, înainte de orice await), sender oprit, iar `gone`
        trezeşte handler-ul WS ca să-şi încheie bucla. Nu se mai deblochează (`unlock` refuză)."""
        self.dropped = True
        self.lock()
        self.gone.set()
        t = self.sender_task
        if t is not None and not t.done() and t is not asyncio.current_task():
            t.cancel()

    def unlock(self) -> None:
        if not self.locked or self.dropped:
            return
        self.locked = False
        self._request_resync(RESYNC_FULL)  # resync din transcript ce s-a pierdut cât era blocat

    def push(self, data: bytes) -> None:
        # `self.hub.locked` = gardă defensivă: un client adăugat în hub.clients în fereastra
        # de cursă de după hub.lock() (ex. invitat prin share pe o sesiune 2FA blocată) moşteneşte
        # blocarea chiar dacă lock()-ul per-client n-a apucat să-l prindă → fără scurgere de output.
        if self.paused or self.locked or self.hub.locked:
            self._missed_while_paused = True
            return                      # la resume/unlock vine tail-ul din transcript
        if self.buffered + len(data) > config.CLIENT_BUFFER_LIMIT:
            # slow client: drop backlog, tell it to resync from the transcript
            self._drain_queue()
            self._request_resync(RESYNC_LOSSY)
            return
        self.buffered += len(data)
        self.queue.put_nowait(data)

    def _drain_queue(self) -> None:
        while not self.queue.empty():
            try:
                self.queue.get_nowait()
            except asyncio.QueueEmpty:
                break
        self.buffered = 0

    def on_pong(self, n) -> None:
        if self._pong_fut and not self._pong_fut.done() and n >= self._ping_seq:
            self._pong_fut.set_result(None)

    async def send_text(self, s: str) -> None:
        # cu termen (review A2-1): un răspuns pe un socket care nu mai drenează ţinea handler-ul WS
        # la nesfârşit, fără ca `gone` să-l mai poată încheia. La depăşire clientul e scos (blocat,
        # handler trezit), iar excepţia ajunge la apelant: bucla lui se încheie şi `finally` rulează.
        try:
            async with asyncio.timeout(FANOUT_SEND_TIMEOUT):
                async with self._send_lock:
                    await self.ws.send_text(s)
        except TimeoutError:
            if self.hub is not None and hasattr(self.hub, "drop_client"):
                self.hub.drop_client(self, "stalled on send")
            raise

    async def send_bytes(self, b: bytes, gate=None) -> bool:
        """`gate` (sincron) se verifică DUPĂ lock, imediat înainte de predarea către transport:
        un istoric nu pleacă dacă autorizarea/blocarea s-a schimbat cât aştepta lock-ul."""
        async with self._send_lock:
            if gate is not None and not gate():
                return False
            await self.ws.send_bytes(b)
            return True

    async def _resync(self, full: bool = False) -> None:
        # GARDĂ DE SECURITATE, prima: un client BLOCAT (idle-lock 2FA, sau invitat prin
        # share fără owner prezent) nu are voie la scrollback. Calea WAKE din sender()
        # verifica deja `paused/locked`, dar `_flow_control` cheamă `_resync` DIRECT pe
        # calea de recuperare după pong-timeout — un invitat blocat care își cronometrează
        # pong-ul (îl ține peste PONG_TIMEOUT, apoi răspunde înainte de HARD) ateriza aici
        # și primea până la 256 KiB din transcript pe socketul blocat. `_resync` e deci
        # SINGURUL loc corect pentru gardă, nu apelanții. Golim coada și ieșim înainte de
        # orice read_tail/send. (Audit de securitate 2026-08.)
        if self.locked or self.hub.locked:
            self._drain_queue()
            return
        # DOUĂ feluri de resync, deliberat diferite:
        #
        # `full` (resume/unlock): clientul ăsta avea deja dimensiunea sesiunii, deci putem
        # închide gaura de checkpoint (2s/64KiB) din `read_tail` fără riscul coliziunii cu
        # redraw-ul de resize al unui client de altă mărime. Fără flush, un TUI rămânea cu
        # golurile ferestrei pierdute — chenarul static (prompterul Claude Code) nu se mai
        # redesena singur până la A±/reload. Ordinea drain → flush → tell e ATOMICĂ
        # (sincronă, același tick): tot ce e ≤ cutoff e pe disc și NU e în coadă; tot ce
        # vine după e în coadă și NU e în tail — nici gaură, nici dublură, deci nu golim
        # coada după trimitere. La final cerem sursei un repaint complet.
        #
        # lossy (client lent / pong-timeout): comportamentul istoric — fără flush, fără
        # repaint. Aici clientul POATE fi abia atașat, de altă mărime (exact cazul contra
        # căruia avertizează comentariul din `read_tail`), iar un client cronic lent ar
        # declanșa repaint-uri în buclă (fiecare umflă transcriptul și îl împinge înapoi
        # peste limita de buffer). Gaura de checkpoint rămâne — documentată, mărginită.
        #
        # Istoricul tmux (doar pe full): cerut ÎNAINTE de drain → flush → tell, deci nu atinge
        # garanţia de mai sus — tot ce soseşte cât aşteptăm agentul intră în coadă, iar drain-ul
        # de după îl aruncă fiindcă e ≤ cutoff (deci în tail). Blocul pleacă în ACELAŞI frame cu
        # tail-ul: clientul face `term.reset()` la primul binar de după „resync". Orice eşec =
        # b"" = resync-ul de dinainte. Lossy nu cere niciodată istoric.
        block = b""
        if full and self.replay_sb > 0 and not self.hub.closed:
            raw = await fetch_tmux_history(self.hub._source(), self.hub.sid, self.replay_sb)
            if raw:
                block = await asyncio.to_thread(build_history_block, raw, self.replay_sb,
                                                self.hub.rows)
            # clientul face term.reset() la resync, deci modurile de mouse se pierd la fel ca la o
            # ataşare proaspătă (refresh-client nu le retrimite) — aceeaşi regulă ca attach_replay
            if getattr(self, "writable", True) and getattr(raw, "mouse", False) is True:
                block = TMUX_MOUSE_MODES + block
            # aşteptarea poate ţine secunde: re-verificăm garda de securitate de sus
            if self.locked or self.hub.locked:
                self._drain_queue()
                return
            # Un overflow (lossy) sau un unlock (full) cerut CÂT aşteptam e acoperit integral de
            # resync-ul ăsta (cutoff proaspăt, după drain); altfel ar urma imediat un al doilea
            # resync — unul lossy ar da iar `term.reset()` fără istoric. Sentinelele lor pleacă
            # oricum la drain.
            self._pending_resync = RESYNC_NONE
        self._drain_queue()
        cutoff = None
        gen = None
        limit = self.replay_limit if full else config.BROWSER_TAIL_BYTES
        tx = self.hub._tx
        if tx is not None:
            # Criptat: cutoff-ul = poziţia logică .out în ACELAŞI pas sincron cu drain-ul, doar când
            # adaptorul e la zi (fără backlog / operaţie în curs); commit-ul forţat de mai jos îl acoperă.
            if full and not self.hub.closed and tx.in_sync():
                cutoff = tx.out_pos()
                gen = self.hub.out_gen
        elif full and not self.hub.closed:
            try:
                # cutoff-ul vine DOAR din out_f (`read_tail` citește .out); .cast se
                # flush-uiește separat, best-effort — un eșec acolo nu aruncă un cutoff
                # valid, dar nici nu lăsăm înregistrarea .cast să rămână în urmă cu un
                # checkpoint față de ce tocmai a văzut operatorul pe ecran.
                self.hub.out_f.flush()
                cutoff = self.hub.out_f.tell()
                gen = self.hub.out_gen
            except (OSError, ValueError):
                cutoff = None       # ENOSPC / handle închis în cursă cu teardown
            try:
                self.hub.cast_f.flush()
            except (OSError, ValueError):
                pass
        # starea OSC 133 în ACELAŞI pas sincron cu drain-ul + cutoff-ul: tot ce procesează hub-ul de
        # acum încolo ajunge în coada noastră, deci `last` e starea exactă de la care curge fluxul
        # live spre acest client (3.6.13)
        osc = self.hub.osc133_state(
            {"end": cutoff, "limit": limit, "gen": gen} if cutoff is not None else None)
        await self.send_text(json.dumps({"type": "resync"}))
        # read_tail face I/O blocant (până la 256 KB): pe thread, ca un resync
        # (posibil declanșat repetat prin pause/resume) să nu blocheze event-loop-ul.
        # Mărginit la `cutoff`: un checkpoint concurent (cât citim) poate flush-ui octeți
        # care sunt DEJA în coada noastră — fără margine ar ajunge și în tail, și din coadă.
        # Fereastra: cea de la ataşare DOAR pe full; lossy (client lent) rămâne pe cea istorică —
        # 2 MiB trimişi exact clientului care nu ţine pasul ar întreţine bucla de overflow.
        grant = None
        if tx is not None:
            if cutoff is not None and not await tx.commit_through(cutoff):
                gen = None                    # commit eşuat / listă mutată: calea de dedup de mai jos
            grant = ws_grant(self.hub.sid, self.tx_principal(), "ws-resync", self.tx_decide)
            tail, _e, _le = await read_tail_tx(self.hub.sid, limit, end=cutoff, grant=grant)
            # §12.11.10: autorizarea până la emitere — decizia WS-ului, re-verificată ACUM; refuzat →
            # nimic din înregistrare şi nici istoricul tmux (aceeaşi decizie), doar resetul gol
            if not await grant.before_emit():
                block = tail = b""
                cutoff = None
        else:
            tail = await asyncio.to_thread(read_tail, self.hub.sid, limit=limit, end=cutoff)
        # aşteptarea de mai sus (I/O pe thread) e o fereastră în care clientul/hub-ul se poate
        # BLOCA — re-verificăm garda chiar înainte de a trimite scrollback-ul (fail-closed)
        if self.locked or self.hub.locked:
            self._drain_queue()
            return

        def gate():
            # 3.8, sincron, după lock-ul de trimitere: blocarea şi autorizarea chiar înainte de predare
            # (cu flag-ul oprit nu există gate: calea 3.7 neschimbată)
            if self.locked or self.hub.locked:
                return False
            return not (block or tail) or grant.emit_ok()
        if not await self.send_bytes(block + tail, gate=gate if grant is not None else None):
            self._drain_queue()
            return
        self._sent_since_ping += len(block) + len(tail)
        # Garanția „≤ cutoff în tail, > cutoff în coadă" cade în două cazuri:
        #  · cutoff=None — lossy, sau flush eșuat: citirea a fost nemărginită;
        #  · _maybe_cap a RESCRIS fișierul cât citeam (plafonul de 64MiB): offseturile
        #    s-au mutat sub noi. Detectat prin CONTORUL de generație (`out_gen`), nu prin
        #    mărime — rescrierea poate LUNGI fișierul (GAP_MARKER + tot conținutul, când
        #    .cast declanșează cap-ul cu .out sub KEEP) sau poate re-crește peste cutoff
        #    (ABA); ambele scăpau unei comparații tell() < cutoff.
        # În ambele, întoarcem dedup-ul istoric: golim coada (ce ERA pe disc nu se redă
        # de două ori; restul e gaura documentată la read_tail, nu o dublare evitată).
        if cutoff is None or gen != self.hub.out_gen:
            self._drain_queue()
            # fluxul live spre client reîncepe ABIA de aici (ce era în coadă s-a aruncat): starea
            # se reia în acest punct, nesincronizată cu tail-ul (care poate avea o gaură)
            osc = self.hub.osc133_state(None)
        # după tail, ÎNAINTE de orice octet live (sender-ul suntem chiar noi): browserul o aplică
        # după ce a parsat tail-ul (vezi CommandTracker.applyHubState)
        await self.send_text(json.dumps({"type": "osc133", **osc}))
        if full:
            # Tail-ul redă ce s-a TRANSMIS, nu ce e PE ECRAN: tmux trimite diff-uri, deci
            # chenarele statice ale unui TUI pot lipsi din orice fereastră de replay.
            # ORDINEA contează: repaint-ul se cere DUPĂ drain-ul de mai sus — altfel un
            # drain pe cutoff căzut ar putea arunca exact octeții repaint-ului cerut.
            self.hub.request_redraw()

    async def _flow_control(self) -> None:
        """Stop-and-wait ack every PING_EVERY bytes. If the client stalls
        beyond PONG_TIMEOUT, drop its backlog and resync when it comes back."""
        self._sent_since_ping = 0
        self._ping_seq += 1
        self._pong_fut = asyncio.get_running_loop().create_future()
        await self.send_text(json.dumps({"type": "ping", "n": self._ping_seq}))
        try:
            await asyncio.wait_for(asyncio.shield(self._pong_fut), PONG_TIMEOUT)
        except asyncio.TimeoutError:
            self._drain_queue()
            # bounded grace: a genuinely half-open client (dead TCP, no FIN)
            # would otherwise wedge this sender forever and leak the client slot.
            try:
                await asyncio.wait_for(asyncio.shield(self._pong_fut), PONG_HARD_TIMEOUT)
            except asyncio.TimeoutError:
                # acelaşi drum ca un client blocat la fan-out: blocat, scos, handler-ul trezit,
                # închiderea transportului pe fundal, cu termen (review A2-1, LOW pre-existent)
                self.hub.drop_client(self, "pong timeout")
                raise RuntimeError("client pong timeout")   # unwind the sender
            # FULL, nu lossy: clientul ăsta a supraviețuit attach-ului și ciclurilor de
            # ping la mărimea sesiunii — niciun motiv „lossy" (mărime străină, buclă de
            # repaint) nu se aplică; calea se aprinde cel mult o dată la ≥20s de stall.
            # Fără full, un blip de wifi în plin output TUI lăsa chenarul rupt — exact
            # simptomul reparat la resume — până la o tastă sau un reload.
            await self._resync(full=True)   # follow-up ping handled by the sender loop
        finally:
            self._pong_fut = None

    async def sender(self) -> None:
        try:
            while True:
                try:
                    item = await asyncio.wait_for(self.queue.get(), KEEPALIVE_SECS)
                except asyncio.TimeoutError:
                    # sesiune inactivă: fără keepalive, sender() ar bloca la nesfârșit în
                    # queue.get() și nimeni n-ar mai trimite vreun octet → conexiunea moare
                    # tăcut. Ping-ul reia și detecția de client half-open (via _flow_control).
                    await self._flow_control()
                    continue
                if item is _RESYNC_WAKE:
                    if self.paused or self.locked:
                        continue      # intenția rămâne în _pending_resync; resume/unlock retrezesc
                    level, self._pending_resync = self._pending_resync, RESYNC_NONE
                    if level:         # 0 = wake învechit (nivelul, consumat de o trezire anterioară)
                        await self._resync(full=level == RESYNC_FULL)
                else:
                    chunks = [item]
                    total = len(item)
                    self.buffered -= len(item)
                    # coalesce whatever is already queued (≤64 KiB per message)
                    while total < 65536 and not self.queue.empty():
                        nxt = self.queue._queue[0]
                        if nxt is _RESYNC_WAKE:
                            break
                        self.queue.get_nowait()
                        self.buffered -= len(nxt)
                        chunks.append(nxt)
                        total += len(nxt)
                    await self.send_bytes(b"".join(chunks))
                    self._sent_since_ping += total
                while self._sent_since_ping >= PING_EVERY:
                    await self._flow_control()
        except Exception:
            pass  # ws closed; disconnect handled by the endpoint


# ---------------------------------------------------------------------------
# SessionHub
# ---------------------------------------------------------------------------

# ── [hub] SessionHub (one session, fan-out to browsers/guests, lock/unlock) ───────────────────────

# Reluarea legitimă e cel mult inelul agentului (ptyd.RING_LIMIT, 2 MiB), trimis câte un cadru per
# citire de pty — deci multe cadre mici — plus ieşirea vie sosită între timp. Plafonul stă mult
# peste el: la egalitate, o sesiune cu scrollback plin îşi abandona reataşarea.
ATTACH_BUFFER_BYTES = 8 * 1024 * 1024
ATTACH_BUFFER_FRAMES = 65536
# Cât aşteaptă revocarea după UN invitat (anunţ + închidere); fiecare are termenul lui.
REVOKE_NOTIFY_TIMEOUT = 3.0
REVOKE_NOTIFY_WORKERS = 32
REVOKE_ROSTER_TIMEOUT = 1.0
# Audit 2 (2026-12-25), A2-1: cât poate ţine UN client un mesaj de control trimis tuturor (roster,
# anunţ de ataşare, locked/unlocked). Trimiterea era secvenţială şi fără termen: un browser care nu
# mai citea (transport blocat, lock-ul de trimitere ţinut de output) bloca toţi ceilalţi clienţi ai
# sesiunii — inclusiv ataşarea unui al doilea client, care aştepta roster-ul înainte de bucla lui.
# Acum fiecare client are termenul lui; cine îl depăşeşte e scos ca la pong timeout.
# 10 s, nu mai puţin: keepalive-ul tolerează 40 s de pauză, iar un telefon pe o reţea care se
# opreşte câteva secunde (tunel, schimbare de antenă) nu trebuie scos de un simplu roster.
FANOUT_SEND_TIMEOUT = 10.0


async def notify_revoked_socket(sender, ws, sid) -> None:
    # Rezervăm timp şi pentru închidere: un anunţ blocat sau refuzat nu trebuie
    # să sară peste singura încercare de a elibera transportul.
    try:
        await asyncio.wait_for(sender.send_text('{"type": "revoked"}'), REVOKE_NOTIFY_TIMEOUT / 2)
    except asyncio.TimeoutError:
        log.warning("session %s: revoked guest notice timed out", sid)
    except Exception:
        pass
    try:
        await asyncio.wait_for(ws.close(code=4403), REVOKE_NOTIFY_TIMEOUT / 2)
    except asyncio.TimeoutError:
        log.warning("session %s: revoked guest close timed out", sid)
    except Exception:
        pass


class SessionHub:
    guest_revoke_all_epoch = 0  # revocarea tuturor nu are un hash individual de memorat
    retired_shares = None    # atribut de clasă: hub-urile de test fără __init__
    # 3.8 (PR5b): înregistrarea criptată a sesiunii (txhub.Recording) când txhub e activ; None =
    # fişierele .out/.cast din 3.7, neschimbate. Atribut de clasă: hub-urile de test fără __init__.
    _tx = None

    def __init__(self, row):
        self.sid: str = row["id"]
        self.host_id: int = row["host_id"]
        self.rows: int = row["rows"] or 24
        self.cols: int = row["cols"] or 80
        self.agent_epoch: Optional[str] = row["agent_epoch"]
        self.agent_offset: int = row["agent_offset"] or 0
        self.created: float = row["created"]
        self.attached = False
        self._attach_lock = asyncio.Lock()
        self._attach_overflow = False
        self.retired_shares = None       # hash-urile linkurilor live înlocuite/revocate pe acest hub
        self._attach_buffer: Optional[list] = None   # buffers output during attach
        self._replay_end = asyncio.Event()
        self.clients: Set[BrowserClient] = set()
        self.closed = False
        # idle-lock de securitate (host cu 2FA): dacă nu vine input de operator
        # `lock_idle` secunde, blocăm terminalul (output suprimat + input refuzat) până
        # la re-auth cu passkey. `lock_idle=0` → dezactivat. Setat la connect din host.
        self.lock_idle = 0
        self.locked = False
        self._last_scroll_exit = 0.0
        self.lock_reason = ""        # "idle" | "stepup" (ataşare fără step-up) | "stepup_max" | "2fa_enabled"
        self.last_interaction = time.time()
        # momentul ultimului output primit de la agent (3.7.1): dialogul „New session" arată
        # „activ acum 5 min" pe sesiunile deschise, ca omul să ştie pe care s-o reia
        self.last_output_at: Optional[float] = None
        # Igiena sesiunilor inactive (3.7.1, idlesess.py): „inactivă" = fără input, fără output ŞI fără
        # client ataşat. Ultima tastă (orice client care are voie să scrie) şi ultima schimbare de
        # prezenţă (ataşare/plecare). `idle_pending` = s-a trimis notificarea: PRIMA activitate după ea
        # o anulează imediat în DB (nu la următorul sweep), ca o închidere programată să nu prindă o
        # sesiune folosită între timp. `exit_reason` = ce scrie on_exit în close_reason.
        self.last_input_at: Optional[float] = None
        self.last_presence_at: Optional[float] = None
        # agentul a refuzat o închidere automată pentru că EL a văzut activitate (`kill_if_quiet` →
        # `active`): o perioadă de inactivitate nouă începe de aici (altfel refuzul s-ar repeta la nesfârşit)
        self.last_host_activity_at: Optional[float] = None
        keys = row.keys()
        self.idle_pending: bool = bool(row["idle_notified_at"]) if "idle_notified_at" in keys else False
        self._persisted_active: float = (row["last_active"] or 0.0) if "last_active" in keys else 0.0
        self.exit_reason = "exited"
        # Auditul Codex 3.7.1 (INV-13): `idle_closing` = un kill de inactivitate e în zbor; setat SINCRON
        # înainte de trimitere, iar browser_ws/shared_ws refuză ataşarea cât e setat (altfel un client
        # ataşat cât aştepta kill-ul îşi vedea sesiunea închisă sub el). `idle_notice_seen` =
        # (idle_notified_at, momentul MONOTON în care ACEST proces a văzut notificarea): grația trebuie
        # să fi trecut şi pe ceasul monoton, deci un salt al ceasului de perete sau un restart nu o
        # scurtează (după restart reîncepe). `attached_mono` = când s-a ataşat hub-ul la sursa curentă;
        # `_replay_expected` = sursa (agentul) trimite `replay_end`, iar până atunci output-ul din
        # întrerupere poate fi încă pe drum.
        self.idle_closing = False
        self.keep_open = bool(row["keep_open"]) if "keep_open" in row.keys() else False   # sincron (re-review 3.7.1)
        self._owner_id_from_row: Optional[int] = row["created_by_id"] if "created_by_id" in row.keys() else None
        self.idle_notice_seen: Optional[tuple] = None
        self.attached_mono: Optional[float] = None
        self._replay_expected = False
        # Plafonul ABSOLUT de step-up (3.5.13): pe un host require_2fa, terminalul se blochează
        # când au trecut STEPUP_WINDOW_MAX secunde de la factorul care l-a autorizat — oricât de
        # activ ar fi folosit (idle-lock-ul singur nu-l prindea niciodată pe un terminal în uz).
        # `authorized_at` = opened_at-ul ferestrei cu care s-a ataşat deblocat / momentul
        # ultimei deblocări; avansează când un owner ataşat deschide o fereastră mai nouă.
        # La nivel de HUB (nu de client), ca idle-lock-ul: blocarea se propagă tuturor clienţilor,
        # inclusiv invitaţilor prin share, care n-au cont şi deci nici fereastră proprie.
        self.stepup_cap = False
        self.authorized_at: Optional[float] = None
        self._last_checkpoint = 0.0
        self._unpersisted = 0
        self._idle_flush: Optional[asyncio.Task] = None
        self._last_resize = (self.rows, self.cols)
        self._redraw_task: Optional[asyncio.Task] = None
        # plafonul de transcript (off-loop, vezi `_maybe_cap`): o singură tăiere în zbor
        self._cap_task: Optional[asyncio.Task] = None
        self._cap_abort: Optional[threading.Event] = None
        self._cap_not_before = 0.0

        if txhub.active():
            self._init_tx()
            return
        out_path, cast_path = transcript_paths(self.sid)
        is_new = not cast_path.exists()
        self.out_f = open(out_path, "ab")
        # generația fișierului .out: incrementată la ORICE rescriere (head-truncate în
        # _maybe_cap). Resync-ul o capturează odată cu cutoff-ul: gen schimbat = offseturile
        # s-au mutat sub citire, indiferent dacă fișierul a ieșit mai scurt, mai lung sau
        # re-crescut la loc (ABA) — cazuri pe care o comparație de mărime le rata.
        self.out_gen = 0
        self.cast_f = open(cast_path, "a", encoding="utf-8")
        # OSC 133 (3.6.13): starea shell integration din fluxul LIVE, cu offseturi în .out —
        # `out_pos` = offsetul logic de scriere (= out_f.tell(), ţinut fără syscall pe calea fierbinte)
        self.osc = osc133.Osc133Scanner(on_mark=self._detect_task_event)
        self.out_pos = self.out_f.tell()
        # Notificări de task pe telefon cu aplicaţia ÎNCHISĂ (Faza 2, Web Push): detectăm server-side
        # C→D (comandă terminată) din scanner şi, la exit≠0, trimitem un push către PROPRIETARUL sesiunii
        # (cine a deschis-o; NULL = pre-3.6). `_last_push_at` = rate-limit anti-flood (vezi _detect_task_event).
        self._owner_id: Optional[int] = row["created_by_id"] if "created_by_id" in row.keys() else None
        self._task_started_at: Optional[float] = None
        self._last_push_at = 0.0
        if is_new:
            header = {"version": 2, "width": self.cols, "height": self.rows,
                      "timestamp": int(self.created)}
            self.cast_f.write(json.dumps(header) + "\n")
            self.cast_f.flush()

    def _init_tx(self) -> None:
        """Înregistrarea criptată (ENCRYPTION-AT-REST.md §12.11): fără fişiere deschise aici; recorderul
        porneşte la ataşare (`ensure_attached`), înainte de orice octet admis. Poziţiile .out sunt
        cele LOGICE ale înregistrării (`list_epoch` ţine locul lui `out_gen`)."""
        self.out_f = self.cast_f = None
        self.out_gen = 0
        self.osc = osc133.Osc133Scanner(on_mark=self._detect_task_event)
        self._owner_id = self._owner_id_from_row
        self._task_started_at = None
        self._last_push_at = 0.0

        def desync():
            # poziţia prezisă nu mai e sigură (backlog, marker, readoptare): starea OSC 133 devine
            # „necunoscută" şi orice replay capturat înainte nu mai e „sincronizat"
            self.osc.gap()
            self.out_gen += 1

        def rebase():
            self.osc.rebase()
            self.out_gen += 1
        self._tx = txhub.Recording(
            self.sid, self.created, self.cols, self.rows,
            live_end=lambda: (self.agent_epoch, self.agent_offset),
            on_desync=desync, on_rebase=rebase)
        self.out_pos = self._tx.out_pos()

    # -- transcript ---------------------------------------------------------

    def _cast_event(self, kind: str, data: bytes) -> None:
        t = round(time.time() - self.created, 6)
        text = data.decode("utf-8", errors="replace")
        self.cast_f.write(json.dumps([t, kind, text]) + "\n")

    def _write_gap_marker(self) -> None:
        self.osc.gap()                        # octeţi pierduţi: ultimul marcaj nu mai e de încredere
        self.out_f.write(GAP_MARKER)
        self.out_pos += len(GAP_MARKER)
        self._cast_event("o", GAP_MARKER)
        self._flush()

    def _flush(self) -> None:
        if self._tx is not None:
            return                            # înregistrarea criptată: checkpoint-urile recorderului
        self.out_f.flush()
        self.cast_f.flush()

    def _maybe_cap(self) -> None:
        """Head-truncate the transcript when .out or .cast exceeds the cap: keep the last
        KEEP bytes, gap-marked. Bounds disk for a runaway `yes`/`cat bigfile`.

        Doar DECLANŞEAZĂ (sincron, O(1)): copierea rulează pe un thread, iar handle-urile vii
        se schimbă într-un singur pas sincron la final — vezi comentariul de la `CAP_TMP_SUFFIX`
        (de ce varianta `to_thread` din v1.0.117 a căzut şi de ce asta nu are aceeaşi cursă).
        O singură tăiere pe hub la un moment dat (`_cap_task`)."""
        if self.closed or (self._cap_task is not None and not self._cap_task.done()):
            return
        if time.time() < self._cap_not_before:
            return
        try:
            out_sz = self.out_f.tell()
            cast_sz = self.cast_f.tell()
        except (OSError, ValueError):
            return
        # Declanşarea se uita DOAR la `.out`, dar `.cast` creşte mai repede (JSON-escaped:
        # măsurat ×1,35). Când `.out` atingea 64 MiB, `.cast` era pe la 86 MiB — deci
        # plafonul real per sesiune era ~150 MiB, nu 64, iar dimensionarea discului după
        # documentaţie ieşea la mai puţin de jumătate din realitate. Taie oricare dintre ele.
        if out_sz < config.TRANSCRIPT_MAX_BYTES and cast_sz < config.TRANSCRIPT_MAX_BYTES:
            return
        self._cap_task = asyncio.create_task(self._cap_run())

    def _cap_start(self) -> _CapJob:
        """Loop, sincron: instantaneul + resursele PROPRII ale copierii (nimic partajat cu out_f)."""
        self._flush()
        out_path, cast_path = transcript_paths(self.sid)
        job = _CapJob()
        job.out_src = job.cast_src = None
        job.out_tmp = job.cast_tmp = job.out_tmp_path = job.cast_tmp_path = None
        job.abort = self._cap_abort = threading.Event()
        job.keep = config.TRANSCRIPT_KEEP_BYTES
        job.fallback_ts = round(time.time() - self.created, 6)
        try:
            job.out_src = os.open(out_path, os.O_RDONLY)
            job.cast_src = os.open(cast_path, os.O_RDONLY)
            # aceleaşi inode-uri pe care scriu handle-urile vii (altfel calea a fost mutată —
            # arhivare — şi n-avem ce tăia)
            for src, live in ((job.out_src, self.out_f), (job.cast_src, self.cast_f)):
                a, b = os.fstat(src), os.fstat(live.fileno())
                if (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino):
                    raise OSError("transcript path no longer matches the open handle")
            job.out_end = os.fstat(job.out_src).st_size
            job.cast_end = os.fstat(job.cast_src).st_size
            token = uuid.uuid4().hex[:12]
            job.out_tmp_path = cap_tmp_path(self.sid, "out", token)
            job.cast_tmp_path = cap_tmp_path(self.sid, "cast", token)
            job.out_tmp = open(job.out_tmp_path, "xb")
            job.cast_tmp = open(job.cast_tmp_path, "xb")
        except BaseException:
            self._cap_cleanup(job)
            raise
        return job

    @staticmethod
    def _cap_cleanup(job: _CapJob) -> None:
        """Închide fd-urile copierii şi şterge temporarele care n-au ajuns peste originale."""
        for fd in (job.out_src, job.cast_src):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        for f in (job.out_tmp, job.cast_tmp):
            if f is not None:
                try:
                    f.close()
                except (OSError, ValueError):
                    pass
        for p in (job.out_tmp_path, job.cast_tmp_path):
            if p is not None:
                try:
                    p.unlink()
                except OSError:
                    pass

    async def _cap_run(self) -> None:
        job = None
        if self.closed:                 # teardown între declanşare şi primul pas al taskului
            return
        try:
            job = self._cap_start()
            await asyncio.to_thread(_cap_build, job)
            for attempt in range(CAP_FINAL_ATTEMPTS + 1):
                if self.closed or job.abort.is_set():
                    raise _CapAborted()
                self._flush()
                out_eof = os.fstat(job.out_src).st_size
                cast_eof = os.fstat(job.cast_src).st_size
                if (out_eof - job.out_copied <= CAP_RESIDUAL_MAX
                        and cast_eof - job.cast_copied <= CAP_RESIDUAL_MAX) \
                        or attempt == CAP_FINAL_ATTEMPTS:
                    break
                # rafală mai rapidă decât catch-up-ul: încă o rundă pe thread, nu pe loop
                await asyncio.to_thread(_cap_catch_up, job)
            self._cap_swap(job, out_eof, cast_eof)
        except _CapAborted:
            pass
        except asyncio.CancelledError:
            if job is not None:
                job.abort.set()
            raise
        except Exception:                       # noqa: BLE001 — nu ajunge niciodată în bucla agentului
            log.exception("transcript cap %s failed", self.sid)
            self._cap_not_before = time.time() + CAP_RETRY_SECS
        finally:
            if job is not None:
                # Pe thread, NU pe loop: fd-urile de citire sunt ultima referinţă la inode-urile
                # vechi (înlocuite de `os.replace`), deci închiderea lor eliberează 64+86 MiB de
                # blocuri — măsurat: zeci de ms pe ext4, exact îngheţul pe care îl scoatem.
                # `shield`: un cancel (oprirea gateway-ului) nu anulează curăţenia deja programată.
                await asyncio.shield(asyncio.get_running_loop().run_in_executor(
                    None, self._cap_cleanup, job))

    def _cap_swap(self, job: _CapJob, out_eof: int, cast_eof: int) -> None:
        """Loop, SINCRON (fără await): restul + schimbarea atomică. Între `_flush` (apelantul) şi
        aici nu rulează nimic altceva pe loop, deci [*_copied, *_eof) e tot ce lipseşte."""
        _cap_copy(job.out_src, job.out_tmp, job.out_copied, out_eof, None)
        _cap_copy(job.cast_src, job.cast_tmp, job.cast_copied, cast_eof, None)
        job.out_tmp.flush()
        job.cast_tmp.flush()
        out_path, cast_path = transcript_paths(self.sid)
        # handle-urile noi se deschid ÎNAINTE de rename (fd-ul urmează inode-ul): dacă open-ul
        # pică, originalele şi handle-urile vii sunt neatinse
        new_out = open(job.out_tmp_path, "ab")
        try:
            new_cast = open(job.cast_tmp_path, "a", encoding="utf-8")
        except BaseException:
            new_out.close()
            raise
        try:
            os.replace(job.out_tmp_path, out_path)
        except BaseException:
            new_out.close()
            new_cast.close()
            raise
        job.out_tmp_path = None                 # a ajuns la locul lui: cleanup-ul nu-l mai şterge
        old, self.out_f = self.out_f, new_out
        self.out_gen += 1                       # offseturile s-au mutat: invalidează cutoff-urile în zbor
        self.out_pos = new_out.tell()           # "ab": capătul fişierului nou
        self.osc.rebase()                       # poziţia ultimului marcaj nu mai înseamnă nimic
        try:
            old.close()
        except (OSError, ValueError):
            pass
        try:
            os.replace(job.cast_tmp_path, cast_path)
        except BaseException:
            # .out e deja tăiat, .cast nu: rămâne mare şi va redeclanşa — nimic pierdut
            new_cast.close()
            raise
        job.cast_tmp_path = None
        old, self.cast_f = self.cast_f, new_cast
        try:
            old.close()
        except (OSError, ValueError):
            pass

    def _schedule_idle_flush(self) -> None:
        """Persistă coada de output dacă sesiunea tace.

        `_checkpoint` se cheamă DOAR din `_process_output`, iar el sare peste scriere sub
        64 KiB / 2 s. Dacă nu mai vine niciun octet — starea normală a unui terminal lăsat
        deschis — ultimul val rămâne în bufferul Python la infinit: reîncarci pagina şi
        scrollback-ul e gol, `/transcript`, `/preview` şi căutarea nu văd ultima comandă, iar o
        repornire de gateway (adică fiecare upgrade) o pierde definitiv din pista de audit.
        Comentariul din `read_tail` justifica fereastra cu „fluxul live converge terminalul la
        următorul output" — dar „următorul output" nu există pentru o sesiune inactivă."""
        if self._idle_flush and not self._idle_flush.done():
            self._idle_flush.cancel()

        async def _later():
            try:
                await asyncio.sleep(2.5)
                if self._unpersisted:
                    await self._checkpoint(force=True)
            except asyncio.CancelledError:
                pass
            except Exception:                 # noqa: BLE001 — persistenţa nu rupe sesiunea
                log.exception("delayed flush failed for %s", self.sid)

        self._idle_flush = asyncio.create_task(_later())

    async def _checkpoint(self, force: bool = False) -> None:
        now = time.time()
        if not force and self._unpersisted < 65536 and now - self._last_checkpoint < 2.0:
            self._schedule_idle_flush()       # nu scriem ACUM, dar nu uităm nici la nesfârşit
            return
        if self._tx is not None:
            # Aceleaşi praguri; jobul de checkpoint al recorderului publică octeţii ŞI poziţia
            # agentului în aceeaşi tranzacţie (sessions.agent_offset e scris DOAR de el). Nu-l
            # aşteptăm pe calea fierbinte; unul deja în zbor = reîncercăm la flush-ul de inactivitate.
            if not self._tx.checkpoint():
                self._schedule_idle_flush()
                return
            self._last_checkpoint = now
            self._unpersisted = 0
            return
        self._flush()
        self._maybe_cap()                     # doar declanşează: copierea e pe thread
        try:
            # fsync-ul (sincronizarea pe disc) e costul care blochează loop-ul pe
            # calea fierbinte de output — îl mutăm pe un thread.
            fd = self.out_f.fileno()
            await asyncio.to_thread(os.fsync, fd)   # durability: survive power loss
        except OSError:
            pass
        self._last_checkpoint = now
        self._unpersisted = 0
        await db.execute(
            "UPDATE sessions SET agent_epoch = ?, agent_offset = ? WHERE id = ?",
            self.agent_epoch, self.agent_offset, self.sid)

    def _tmux_backed(self) -> bool:
        """Fluxul vine de la un client tmux pe care îl ştim pornit: DOAR agentul cu backend tmux.
        SSH (review 3.6.13): comanda sesiunii e `tmux new -A … || exec $SHELL -l`, deci pe un remote
        fără tmux fluxul e al unui shell simplu — iar a afla asta ar cere un al doilea exec pe remote
        (meniuri ForceCommand / command=, bastioane care auditează fiecare exec, MaxSessions, un
        `read` în .bashrc), adică o regresie pentru alţii. Deci SSH = fără tmux (fail-closed:
        comutările de ecran contează; pe un SSH cu tmux, marcajele de pe ecranul alternativ al
        clientului tmux devin „necunoscut", ca în 3.6.12). Orice altă sursă / necunoscut → False."""
        src = self._source()
        return src is not None and getattr(src, "backend", None) == "tmux"

    def osc133_state(self, replay: Optional[dict] = None) -> dict:
        """Starea OSC 133 de trimis unui client în punctul în care fluxul LIVE începe să curgă spre el
        (apelat SINCRON cu acel punct: `hub.clients.add` la ataşare, drain-ul din `_resync`).

        `integrated` — shell-ul a emis un B de când există hub-ul (monoton, supravieţuieşte golurilor).
        `last` — felul ultimului marcaj LIVE (A/B/C/D) sau None (necunoscut / după un gol).
        `synced` — replay-ul tocmai trimis clientului se termină EXACT în acest punct (fără gaura de
        checkpoint, fără rescriere de transcript) şi CONŢINE ultimul marcaj întreg. Doar atunci
        browserul poate găsi poziţia lui B pe ecranul rejucat (linia tastată = de la B la cursor).
        `replay` = {"end", "limit", "gen"}: fereastra [end-limit, end) din .out, generaţia ei.

        Review 3.6.13 (L3): un marcaj emis pe ecranul ALTERNATIV (DECSET 47/1047/1049 — tmux / screen
        imbricat într-un flux fără tmux) e raportat ca None: xterm ignoră marcajele de acolo, iar
        replay-ul (read_tail scoate comutările) l-ar arăta pe ecranul principal. Pe un flux tmux
        al agentului clientul tmux însuşi stă pe ecranul alternativ cât e ataşat — acolo comutarea e
        un artefact, iar ecranul alternativ al programelor din panou nu ajunge în fluxul exterior.
        SSH şi orice sursă necunoscută = flux fără tmux (fail-closed, vezi _tmux_backed).
        `synced` cere în plus ca după ultimul marcaj să nu fie nicio secvenţă pe care read_tail o
        scoate (ESC[2J / ESC[3J / RIS / comutări de ecran): ecranul rejucat n-ar fi cel live (Ctrl+L la
        prompt, un repaint), iar scoaterea ei poate lipi în replay un marcaj pe care hub-ul nu l-a văzut."""
        osc = self.osc
        st = osc.snapshot()
        if st["last"] is not None and osc.last_alt and not self._tmux_backed():
            st["last"] = None
        synced = False
        if replay is not None and st["last"] is not None and osc.last_start is not None:
            try:
                pos = self.out_f.tell() if self._tx is None else self._tx.out_pos()
            except (OSError, ValueError):
                pos = None
            end = replay.get("end")
            limit = replay.get("limit")
            synced = (pos is not None and pos == self.out_pos          # contorul n-a derivat
                      and replay.get("gen") == self.out_gen
                      and isinstance(end, int) and isinstance(limit, int)
                      and end == pos                                    # nimic între replay şi live
                      and osc.last_start >= end - limit                 # marcajul e în fereastră
                      and (osc.strip_end is None or osc.strip_end <= osc.last_start))
        return {"integrated": st["integrated"], "last": st["last"], "synced": synced}

    # -- attach / output ------------------------------------------------------

    async def _buffered_attach(self, source, from_offset):
        self._attach_buffer = []
        self._attach_bytes = 0
        self._attach_overflow = False
        self._replay_end.clear()
        try:
            try:
                response = await source.attach(self.sid, from_offset)
            except (AgentGone, asyncio.TimeoutError):
                response = {}
            return response, None if self._attach_overflow else self._attach_buffer
        finally:
            self._attach_buffer = None

    async def ensure_attached(self, source: "SessionSource") -> None:
        if self.attached or self.closed:
            return
        async with self._attach_lock:
            if self.attached or self.closed:
                return
            if self._tx is not None:
                await self._ensure_attached_tx(source)
                return
            if source.epoch != self.agent_epoch:
                # agent restarted: its offsets reset; replay from its ring base
                if self.agent_epoch is not None and self.agent_offset > 0:
                    self._write_gap_marker()
                from_offset = None
            else:
                from_offset = self.agent_offset
            # replay bytes may start arriving before we processed the attach
            # response (they follow it on the same ws); buffer them so the
            # offset bookkeeping below happens first
            resp, buffered = await self._buffered_attach(source, from_offset)
            if buffered is None:
                self._write_gap_marker()
                return
            if not resp.get("ok"):
                log.warning("attach %s failed: %s", self.sid, resp.get("code"))
                for chunk in buffered:
                    await self._process_output(chunk)
                return
            replay_start = _agent_int(resp.get("replay_start"), 0, 2**53 - 1)
            if from_offset is not None and replay_start > from_offset:
                self._write_gap_marker()
            self.agent_epoch = source.epoch
            self.agent_offset = replay_start
            self.attached = True
            self.attached_mono = time.monotonic()
            self._replay_expected = isinstance(source, AgentConnection)
            # Drenăm replay-ul bufferat ÎNAINTE de await-ul de resize (o RTT la agent):
            # `_attach_buffer` e deja None, deci output live sosit în fereastra acelui await
            # ar merge direct în _process_output — scris în transcript ÎNAINTEA acestor chunk-uri
            # sosite mai devreme → reordonare a scrollback-ului la attach. Drenarea întâi păstrează ordinea.
            for chunk in buffered:
                await self._process_output(chunk)
            # Agentul poate fi fost repornit între timp: sesiunile tmux sunt
            # re-adoptate cu 80×24 hardcodat, iar browserul retrimite aceeași
            # dimensiune ca înainte — pe care dedup-ul din resize() ar tăia-o.
            # Retrimitem necondiționat dimensiunea cunoscută la fiecare attach.
            self._last_resize = (self.rows, self.cols)
            try:
                await source.resize(self.sid, self.rows, self.cols)
            except (AgentGone, asyncio.TimeoutError):
                pass
            await self._checkpoint(force=True)

    async def _ensure_attached_tx(self, source: "SessionSource") -> None:
        """`ensure_attached` cu înregistrarea criptată (§12.11.10 Admission): recorderul porneşte
        ÎNAINTE de ataşare (o cheie / un volum defect = nu ataşăm: o sesiune protejată nu rulează
        neînregistrată). Golurile nu se mai scriu aici: noul epoch al agentului devine
        `change_epoch`, un `replay_start` peste poziţia recorderului devine `skip_to`, iar o
        suprapunere se taie — toate în adaptor, din poziţiile pe care le dăm mai jos."""
        if not await self._tx.start(ring=bool(getattr(source, "has_ring", False))):
            return
        if source.epoch != self.agent_epoch:
            from_offset = None
        else:
            from_offset = self.agent_offset
        resp, buffered = await self._buffered_attach(source, from_offset)
        if buffered is None:
            self.osc.gap()
            return
        if not resp.get("ok"):
            log.warning("attach %s failed: %s", self.sid, resp.get("code"))
            for chunk in buffered:
                await self._process_output(chunk)
            return
        replay_start = _agent_int(resp.get("replay_start"), 0, 2**53 - 1)
        if (from_offset is not None and replay_start > from_offset) or source.epoch != self.agent_epoch:
            self.osc.gap()                    # octeţi pierduţi / alt agent: ultimul marcaj nu mai e sigur
        self.agent_epoch = source.epoch
        self.agent_offset = replay_start
        self.attached = True
        self._tx.poke()                       # noul epoch / saltul se înregistrează chiar fără output
        for chunk in buffered:
            await self._process_output(chunk)
        self._last_resize = (self.rows, self.cols)
        try:
            await source.resize(self.sid, self.rows, self.cols)
        except (AgentGone, asyncio.TimeoutError):
            pass
        await self._checkpoint(force=True)

    async def wait_replay_end(self, timeout: float = 10.0) -> None:
        try:
            await asyncio.wait_for(self._replay_end.wait(), timeout)
        except asyncio.TimeoutError:
            pass

    def on_replay_end(self) -> None:
        self._replay_end.set()

    def replay_settled(self) -> bool:
        """Replay-ul ataşării curente s-a terminat (agentul a trimis `replay_end`)? Sursele fără ring
        (SSH, telnet) nu trimit replay, deci pentru ele nu e nimic de aşteptat."""
        return not getattr(self, "_replay_expected", False) or self._replay_end.is_set()

    def on_detached(self) -> None:
        self.attached = False

    async def on_output(self, data: bytes) -> None:
        if self.closed:
            return
        if self._attach_overflow:
            return
        if self._attach_buffer is not None:
            self._attach_bytes += len(data)
            if self._attach_bytes > ATTACH_BUFFER_BYTES or len(self._attach_buffer) >= ATTACH_BUFFER_FRAMES:
                self._attach_overflow = True
                self._attach_buffer.clear()
            elif data:
                self._attach_buffer.append(data)
            return
        await self._process_output(data)

    async def _process_output(self, data: bytes) -> None:
        if self.closed:
            return
        if self._tx is not None:
            await self._process_output_tx(data)
            return
        self.agent_offset += len(data)
        self._unpersisted += len(data)
        try:
            self.osc.feed(data, self.out_pos)
        except Exception:                     # noqa: BLE001 — un bug de parser nu rupe fluxul
            log.exception("osc133 scan %s failed", self.sid)
            self.osc.gap()                    # fail-closed: starea devine „necunoscută"
        self.out_pos += len(data)
        self.out_f.write(data)
        self.last_output_at = time.time()
        if getattr(self, "idle_pending", False):   # hub-uri de test fără __init__
            self._idle_activity()
        self._cast_event("o", data)
        for client in self.clients:
            client.push(data)
        await self._checkpoint()

    async def _process_output_tx(self, data: bytes) -> None:
        """`_process_output` cu înregistrarea criptată: un apel `feed` per bucată, cu poziţia ei în
        fluxul sursei (`at`); browserele şi scannerul OSC 133 lucrează pe fluxul live, neţinute de
        recorder."""
        tx = self._tx
        at = (self.agent_epoch, self.agent_offset)
        self.agent_offset += len(data)
        self._unpersisted += len(data)
        self.out_pos = tx.out_pos()
        try:
            self.osc.feed(data, self.out_pos)
        except Exception:                     # noqa: BLE001 — un bug de parser nu rupe fluxul
            log.exception("osc133 scan %s failed", self.sid)
            self.osc.gap()
        tx.feed(at, data, round(time.time() - self.created, 6))
        self.out_pos = tx.out_pos()
        self.last_output_at = time.time()
        if getattr(self, "idle_pending", False):
            self._idle_activity()
        for client in self.clients:
            client.push(data)
        await self._checkpoint()

    def _detect_task_event(self, cur: Optional[str], exit_code: Optional[int]) -> None:
        """Tranziţia OSC 133 C→D = o comandă s-a terminat. La exit≠0 programăm un push către
        proprietar (Faza 2), cât browserul poate fi închis. Durata e C→D măsurat server-side.
        Rate-limit per hub (10 s): un flux ostil de „133;D;1" fals nu programează un potop de
        task-uri. Pragul real (secunde) + „push pornit?" se verifică în _push_task_failed (per cont)."""
        if cur == "C":
            self._task_started_at = time.monotonic()
            return
        if cur != "D":
            self._task_started_at = None     # gap, unknown marker or a new prompt
            return
        if self._task_started_at is None:
            return
        duration = time.monotonic() - self._task_started_at
        self._task_started_at = None
        if exit_code in (None, 0) or self._owner_id is None:
            return                            # succes / exit necunoscut / sesiune fără proprietar
        now = time.monotonic()
        if now - self._last_push_at < 10:     # anti-flood
            return
        self._last_push_at = now
        bgtasks.spawn(self._push_task_failed(int(exit_code), duration), "task-failed push")

    async def _push_task_failed(self, exit_code: int, duration: float) -> None:
        """Trimite un push „task eșuat" proprietarului, dacă are push pornit, abonamente, și comanda
        a rulat peste pragul lui. Payload GENERIC (trece prin vendor): doar exit + host, fără text de
        comandă. Best-effort: orice eroare e logată, nu rupe sesiunea."""
        try:
            if not push.enabled():
                return
            urow = await db.fetchone(
                "SELECT push_task_enabled, push_task_min_seconds, push_lang, disabled FROM users WHERE id=?",
                self._owner_id)
            if not urow or urow["disabled"] or not urow["push_task_enabled"]:
                return                        # cont dezactivat NU primeşte push (fail-closed)
            if duration < (urow["push_task_min_seconds"] or 30):
                return
            subs = await db.fetchall(
                "SELECT endpoint, p256dh, auth FROM push_subscriptions WHERE user_id=?", self._owner_id)
            if not subs:
                return
            hrow = await db.fetchone("SELECT name FROM hosts WHERE id=?", self.host_id)
            if hrow is None:
                return
            host = hrow["name"] or "host"
            st = push.strings(urow["push_lang"] or "en")
            body = st["failed_body"].format(code=exit_code, host=host)
            # Check immediately before dispatch, after loading preferences/subscriptions.
            grants = await authz.grants_for_user(self._owner_id)
            if "session.watch" not in await authz.perms_on(grants, self.host_id):
                return                        # revoked, expired or moved out of scope
            gone = await netnames.to_net_thread(
                push.send, [(s["endpoint"], s["p256dh"], s["auth"]) for s in subs],
                st["failed_title"], body, "taskfail-%s" % self.sid)
            for ep in gone:
                await db.execute("DELETE FROM push_subscriptions WHERE endpoint=?", ep)
        except Exception:                     # noqa: BLE001 — notificarea e best-effort
            log.exception("push task-failed %s", self.sid)

    async def on_exit(self, status, sig) -> None:
        if self.closed:
            return
        self.attached = False
        await self._checkpoint(force=True)
        # linkul de share LIVE moare odată cu sesiunea (raport de securitate 2026-11, lot 1): nu mai
        # e nimic de privit live, iar înregistrarea are linkurile ei de replay, cu verificările lor.
        # Fără asta, linkul rămânea listat ca „activ" (şi numărat în rezumatul de securitate).
        await db.execute(
            "UPDATE sessions SET state='closed', closed_at=?, exit_status=?,"
            " close_reason=?, share_token=NULL, share_expires=NULL WHERE id=?",
            time.time(), status, self.exit_reason or "exited", self.sid)
        await self.broadcast_json({"type": "exit", "status": status, "signal": sig})
        source = self._source()
        if source:
            try:
                await source.reap(self.sid)
            except (AgentGone, asyncio.TimeoutError):
                pass
        self.teardown()

    async def mark_lost(self, reason: str = "lost") -> None:
        if self.closed:
            return
        self.attached = False
        await self._checkpoint(force=True)
        await db.execute(
            "UPDATE sessions SET state='lost', closed_at=?, close_reason=? WHERE id=?",
            time.time(), reason, self.sid)
        await self.broadcast_json({"type": "lost", "reason": reason})
        self.teardown()

    # -- igiena sesiunilor inactive (3.7.1, idlesess.py) ------------------------

    def activity_at(self) -> float:
        """Ultimul moment în care sesiunea a fost folosită, din ce a văzut ACEST hub: output, input,
        ataşare/plecare, crearea hub-ului. Un client ataşat = folosită ACUM."""
        if self.clients:
            return time.time()
        return max(v for v in (self.created, self.last_output_at, self.last_input_at,
                               self.last_presence_at, self._persisted_active,
                               getattr(self, "last_host_activity_at", None)) if v)

    def note_presence(self) -> None:
        """Un client s-a ataşat sau a plecat (apelat după `clients.add` / `clients.discard`). Plecarea
        se persistă imediat: e momentul de la care începe să curgă timpul de inactivitate."""
        if self.closed:
            return
        self.last_presence_at = time.time()
        if getattr(self, "idle_pending", False):   # hub-uri de test fără __init__
            self._idle_activity()
        bgtasks.spawn(self.persist_activity(), "persist session activity")

    def _idle_activity(self) -> None:
        """Prima activitate după o notificare de inactivitate: anulează notificarea şi închiderea
        programată, în DB, acum (sincron doar flag-ul — calea de output e fierbinte)."""
        self.idle_pending = False
        bgtasks.spawn(self._idle_cancel(), "cancel idle notice")

    async def _idle_cancel(self) -> None:
        at = self.activity_at()
        await db.execute(
            "UPDATE sessions SET idle_notified_at=NULL, idle_close_after=NULL,"
            " last_active=MAX(COALESCE(last_active, 0), ?) WHERE id=?", at, self.sid)

    async def persist_activity(self) -> None:
        """Scrie `last_active` doar când a avansat (apelat de sweep la ~10 min şi la prezenţă) —
        niciodată per tastă/per bucată de output."""
        at = self.activity_at()
        if at <= self._persisted_active:
            return
        await db.execute("UPDATE sessions SET last_active=MAX(COALESCE(last_active, 0), ?) WHERE id=?",
                         at, self.sid)
        # watermark-ul avansează DOAR după scrierea reuşită (auditul Codex 3.7.1): altfel un eşec de DB
        # suprima reîncercarea până la următoarea activitate
        self._persisted_active = max(self._persisted_active, at)

    def teardown(self) -> None:
        self.closed = True
        # taskul de flush întârziat ar scrie într-un fişier deja închis
        if self._idle_flush and not self._idle_flush.done():
            self._idle_flush.cancel()
        # o tăiere de transcript în zbor se opreşte singură (thread-ul vede `abort`, taskul vede
        # `closed`) şi îşi şterge temporarele; nu atinge handle-urile pe care le închidem aici
        if self._cap_abort is not None:
            self._cap_abort.set()
        hubs.pop(self.sid, None)
        session_sources.pop(self.sid, None)   # plasă de siguranță; sursa își face close-ul
        if self._tx is not None:
            self._tx.begin_close()            # finalizarea (checkpoint, SEAL, publicare) pe fundal
            return
        try:
            self._flush()
            self.out_f.close()
            self.cast_f.close()
        except OSError:
            pass

    # -- browser side ---------------------------------------------------------

    def drop_client(self, client, why: str) -> None:
        """Scoate un client din sesiune: blocat şi marcat `dropped` SINCRON (input refuzat, nicio
        deblocare), scos din fan-out, handler-ul WS trezit prin `client.gone`; închiderea
        transportului merge pe fundal, cu termen — un transport blocat nu ţine pe nimeni.
        Folosit la mesaj de control blocat (A2-1), pong timeout şi kick."""
        first = not getattr(client, "dropped", False)
        if hasattr(client, "drop"):
            client.drop()
        else:                            # clienţi de test minimali
            client.locked = True
        was_in = client in self.clients
        self.clients.discard(client)
        if not first and not was_in:
            return
        log.warning("session %s: client %s dropped (%s)", self.sid, getattr(client, "id", "?"), why)
        self.note_presence()
        if getattr(client, "is_owner", False):
            bgtasks.spawn(self.sync_guests(), "sync share guests")

        async def _close():
            try:
                await asyncio.wait_for(client.ws.close(code=4408), FANOUT_SEND_TIMEOUT)
            except Exception:            # noqa: BLE001 — oricum e scos din fan-out
                pass
        bgtasks.spawn(_close(), "close dropped client")

    async def _send_bounded(self, client, payload: str) -> None:
        if client not in self.clients:
            return                       # scos între timp (ex. blocat la un mesaj anterior)
        try:
            # Termenul e în `send_text` (FANOUT_SEND_TIMEOUT, apoi drop_client). Fără `gather`/task:
            # trimiterea rulează în task-ul APELANTULUI, deci lock-ul per-client se ia imediat dacă e
            # liber, exact ca înainte. Cu task-uri, `resync` trimis de sender ajungea înaintea lui
            # `unlocked` (ordinea 3.6.13, sec_stepup_cap_test).
            await client.send_text(payload)   # prin lock-ul per-client: nu se întreţese cu sender()
        except TimeoutError:
            # send_text l-a scos deja; un client minimal (teste) fără hub propriu e scos aici
            self.drop_client(client, "stalled on a control message")
        except Exception:                # noqa: BLE001 — un client mort nu opreşte restul
            pass

    async def _fanout(self, pairs) -> None:
        """Trimite (client, payload) pe rând, fiecare cu termenul lui (A2-1). Un client blocat costă
        cel mult FANOUT_SEND_TIMEOUT o singură dată: e scos din `clients`, deci mesajele următoare
        nu-l mai aşteaptă. Secvenţial, ca ordinea mesajelor faţă de restul hub-ului să rămână."""
        for c, p in list(pairs):
            await self._send_bounded(c, p)

    async def broadcast_json(self, obj: dict, *, owners_only: bool = False) -> None:
        payload = json.dumps(obj)
        await self._fanout((c, payload) for c in list(self.clients)
                           if not owners_only or c.is_owner)

    def roster(self) -> list:
        """Who is attached to the session (for the owner's UI: roster + kick)."""
        return [{"id": c.id, "label": c.label, "owner": c.is_owner, "writable": c.writable,
                 "ip": c.remote_addr, "agent": c.user_agent[:120], "known": c.known,
                 "since": round(c.attached_at)}
                for c in self.clients if c.id]

    async def announce_attach(self, joining) -> None:
        """Spune CELORLALŢI clienţi că altcineva tocmai s-a ataşat. Roster-ul se actualiza
        tăcut, deci aflai doar dacă priveai în secunda aia. Evenimentul ăsta e ce transformă
        „se vede în listă" în „ştiu că s-a întâmplat" — iar clientul îl ridică la notificare de
        sistem când dispozitivul e necunoscut. Nu se trimite celui care tocmai a intrat."""
        msg = json.dumps({"type": "attached", "client": {
            "id": joining.id, "label": joining.label, "owner": joining.is_owner,
            "writable": joining.writable, "ip": joining.remote_addr,
            "agent": joining.user_agent[:120], "known": joining.known}})
        await self._fanout((c, msg) for c in list(self.clients)
                           if c is not joining and c.is_owner)

    async def broadcast_roster(self) -> None:
        await self.broadcast_json({"type": "roster", "clients": self.roster()}, owners_only=True)

    async def revoke_shares(self, token_hashes=None) -> None:
        """Owner-ul a revocat share-ul: notifică invitaţii (`revoked`) şi le închide socketul,
        oprind broadcast-ul. Clienţii-owner (autentificaţi) rămân. Instant; revalidarea din
        shared_ws e plasa de siguranţă (prinde şi expirarea cât e conectat). `token_hashes`
        (recheck R-M3): doar invitaţii intraţi cu unul din aceste tokenuri (un link înlocuit
        concurent: cei ai linkului nou rămân); un invitat fără token cunoscut iese oricum."""
        await self.notify_revoked(self.drop_guests(token_hashes))

    def drop_guests(self, token_hashes=None) -> list:
        """Partea SINCRONĂ a revocării: invitaţii vizaţi ies din hub (fără output) şi sunt blocaţi
        (fără input), toţi deodată, fără niciun `await` (verificare finală 3.9.1, L3). Întoarce
        clienţii scoşi, pentru `notify_revoked`."""
        gone = []
        if token_hashes is None:
            self.guest_revoke_all_epoch += 1
        else:
            # un invitat aflat încă în admitere (între citirea linkului şi `clients.add`) nu e în
            # `clients`, deci nu-l prinde bucla de mai jos: shared_ws verifică setul sincron cu adăugarea
            # mărginit: un hub longeviv cu multe înlocuiri păstrează doar ultimele 256 de hash-uri
            # (cele mai vechi au trecut demult de revalidarea de 60 s şi nu mai sunt în DB)
            kept = dict.fromkeys(self.retired_shares or ())
            kept.update(dict.fromkeys(token_hashes))
            self.retired_shares = dict.fromkeys(list(kept)[-256:])
        for c in list(self.clients):
            if not c.is_owner and (token_hashes is None or c.share_hash is None
                                   or c.share_hash in token_hashes):
                self.clients.discard(c)          # opreşte fan-out-ul imediat
                c.lock()                         # şi input-ul, până se închide socketul
                gone.append(c)
        return gone

    async def notify_revoked(self, gone) -> None:
        """Anunţul + închiderea socketurilor celor scoşi de `drop_guests`, apoi roster-ul nou."""
        # Numărul conexiunilor unui hub nu are plafon. Limităm lucrătorii şi
        # durata întregului lot, inclusiv când mai mulţi clienţi nu răspund.
        remaining = iter(gone)
        async def worker():
            for client in remaining:
                await notify_revoked_socket(client, client.ws, self.sid)

        if gone:
            workers = (worker() for _ in range(min(len(gone), REVOKE_NOTIFY_WORKERS)))
            try:
                await asyncio.wait_for(asyncio.gather(*workers), REVOKE_NOTIFY_TIMEOUT)
            except asyncio.TimeoutError:
                log.warning("session %s: guest revocation notification budget expired", self.sid)
        await self.broadcast_departure_roster()

    async def broadcast_departure_roster(self) -> None:
        # Şi un operator poate avea transportul blocat. Revocarea directă nu are
        # termenul exterior al rotaţiei, deci roster-ul are propriul termen.
        try:
            await asyncio.wait_for(self.broadcast_roster(), REVOKE_ROSTER_TIMEOUT)
        except asyncio.TimeoutError:
            log.warning("session %s: revocation roster timed out", self.sid)

    async def lock(self, reason: str = "idle") -> None:
        """Blochează sesiunea (idle-lock 2FA / plafon de step-up): output suprimat + input
        refuzat până la re-auth. Sesiunea (tmux) rulează mai departe — doar accesul e blocat.
        `reason` ajunge în mesajul `locked`, ca overlay-ul să spună DE CE s-a blocat."""
        if self.lock_now(reason):
            await self.broadcast_json({"type": "locked", "reason": reason})

    def lock_now(self, reason: str) -> bool:
        """Partea SINCRONĂ a blocării: hub + fiecare client blocat, coada golită, fără niciun
        `await`. Cine ţine un lock global (activarea 2FA) o apelează sub el şi trimite anunţul
        după ce îl eliberează — un client lent nu mai întârzie blocarea celorlalte terminale
        (verificare finală 3.9.1, M1). True = acum s-a blocat (nu era deja)."""
        if self.locked:
            return False
        self.locked = True
        self.lock_reason = reason
        for c in list(self.clients):
            c.lock()
        if reason == "stepup_max":
            log.info("session %s: locked (2FA step-up older than %ds)", self.sid,
                     security.STEPUP_WINDOW_MAX)
        elif reason == "idle":
            log.info("session %s: locked (2FA idle-lock, %ds with no input)", self.sid, self.lock_idle)
        else:
            log.info("session %s: locked (%s)", self.sid, reason)
        return True

    # INV-05 (docs/design/INVARIANTS.md): pe un host cu 2FA, invitații unui link văd doar cât e un operator verificat atașat.
    def has_operator(self) -> bool:
        """Un operator VERIFICAT e ataşat: un client-owner al unui cont, care poate scrie şi NU e
        blocat, pe un hub deblocat. Pe un host 2FA un client-owner porneşte blocat fără fereastră de
        step-up şi se deblochează doar cu factorul contului lui, deci „deblocat" = autorizat.
        Înainte, prezenţa se citea doar din `is_owner`: un cont fără step-up, ataşat şi blocat
        individual (alt cont lucra deja), sau un watcher read-only, ţinea uşa deschisă invitaţilor
        după ce operatorul real pleca (raport de securitate 2026-11, lot 1)."""
        if self.locked:
            return False
        return any(c.is_owner and c.user_id is not None and getattr(c, "writable", True)
                   and not c.locked for c in self.clients)

    async def sync_guests(self) -> None:
        """Pe un host 2FA (`stepup_cap`), invitaţii prin share văd terminalul DOAR cât e ataşat un
        operator verificat (`has_operator`). Apelat la fiecare schimbare a prezenţei: operatorul
        pleacă / devine read-only → invitaţii se blochează pe loc (înainte rămâneau până la
        idle-lock, adică până la 5 min, sau până la plafonul de 60 min cu idle-lock oprit);
        operatorul revine / se deblochează → invitaţii blocaţi se deblochează, cu resync din
        transcript, ca la `unlock`. Nu atinge clienţii-owner şi nu blochează hub-ul."""
        if not self.stepup_cap or self.closed:
            return
        present = self.has_operator()
        changed = []
        for c in list(self.clients):
            if c.is_owner:
                continue
            if not present and not c.locked:
                c.lock()
                changed.append((c, {"type": "locked", "reason": "owner"}))
            elif present and c.locked:
                c.unlock()
                changed.append((c, {"type": "unlocked"}))
        await self._fanout((c, json.dumps(msg)) for c, msg in changed)

    def note_authorized(self, ts: Optional[float]) -> None:
        """Un factor prezentat la `ts` autorizează terminalul (doar avansează, nu dă înapoi)."""
        if ts is not None and (self.authorized_at is None or ts > self.authorized_at):
            self.authorized_at = ts

    async def unlock(self, authorized_at: Optional[float] = None, allow=None) -> None:
        """Deblochează după un step-up valid (vezi endpoint-ul WS 'unlock'). `authorized_at` =
        momentul factorului proaspăt care a deblocat (reporneşte plafonul absolut).
        `allow(client) -> bool` (3.6): doar clienţii acceptaţi se deblochează — ceilalţi (ex. un
        alt cont fără propria fereastră de step-up) RĂMÂN blocaţi, fără nicio clipă deblocată
        (nu deblocare-apoi-reblocare) şi fără să primească „unlocked"."""
        if not self.locked:
            return
        self.locked = False
        self.lock_reason = ""
        self.authorized_at = authorized_at if authorized_at is not None else time.time()
        self.last_interaction = time.time()
        freed = [c for c in list(self.clients) if allow is None or allow(c)]
        for c in list(self.clients):
            if c not in freed:
                c.lock()                 # ţinut blocat per client (hub.locked tocmai a căzut)
        for c in freed:
            c.unlock()
        payload = json.dumps({"type": "unlocked"})
        await self._fanout((c, payload) for c in freed)
        log.info("session %s: unlocked (passkey re-auth)", self.sid)

    def _source(self):
        """Sursa care servește ACEASTĂ sesiune: una per-sesiune (telnet-via-agent)
        dacă există, altfel sursa per-host. Fallback-ul păstrează exact semantica
        de reconnect a surselor per-host (agent/SSH re-dial)."""
        ss = session_sources.get(self.sid)
        return ss if ss is not None else source_for(self.host_id)

    async def handle_input(self, client: BrowserClient, data: bytes) -> None:
        if self.closed:
            return                     # sesiune terminată/teardown: cast_f e închis →
                                       # _cast_event ar arunca ValueError și ar crăpa WS-ul
        if getattr(client, "dropped", False):
            return                     # scos de hub (A2-1): nimic nu mai ajunge în PTY
        if not getattr(client, "writable", True):
            # 3.6: un client read-only (invitat read-only SAU un cont cu doar `session.watch`) nu
            # scrie niciodată în PTY — handler-ele WS filtrează deja; asta e plasa din hub.
            return
        if self.locked or getattr(client, "locked", False):
            # ŞI per-client: `shared_ws` blochează invitatul cu `client.lock()`, nu cu
            # `hub.lock()` (corect — un invitat n-are voie să blocheze sesiunea owner-ului).
            # Dar aici se verifica doar `self.locked`, deci tastele invitatului treceau, iar
            # fiecare tastă împrospăta `last_interaction` → hub-ul nu se mai bloca NICIODATĂ.
            # Rezultat: pe un host cu require_2fa, un share writable ocolea complet poarta de
            # passkey. Reprodus de auditul intern (2026-08-06): octeţii ajungeau la PTY.
            return
        now = time.time()
        client.last_interaction = now
        # igiena sesiunilor (3.7.1): ORICE tastă acceptată (şi a unui invitat writable) e folosire
        self.last_input_at = now
        if getattr(self, "idle_pending", False):   # hub-uri de test fără __init__
            self._idle_activity()
        # DOAR input-ul OWNER-ului (client autentificat) contează ca „activitate de operator" pentru
        # idle-lock. Altfel un invitat writable ţinea sesiunea deblocată tastând — iar pe un host cu
        # require_2fa asta ocolea poarta de 2FA a owner-ului după ce el pleca (sesiunea nu se mai
        # idle-loca niciodată). Invitatul îşi împrospătează doar propriul last_interaction.
        if client.is_owner:
            self.last_interaction = now
        source = self._source()
        # NU înregistrăm input-ul în transcript (.cast). Player-ul redă DOAR output-ul
        # ("o"), iar input-ul echoed apare oricum acolo — dar la un prompt de parolă
        # (echo off: sudo/ssh/mysql -p) input-ul NU apare în output, deci înregistrarea
        # lui ar scurge parole downstream în .cast + backup-uri (păstrate ~120 zile,
        # descărcabile). Octeții reali merg oricum la sursă mai jos. `redact_input` de pe
        # sursa telnet devine redundant, dar rămâne corect (input-ul tot nu se scrie).
        self._unpersisted += len(data)
        if source:
            await self.ensure_attached(source)
            try:
                await source.send_data(self.sid, data)
            except Exception:
                pass

    def touch(self, client) -> None:
        """Prezenţă fără taste (scroll/selecţie/mouse, trimisă de UI ca `{"type":"touch"}`):
        amână idle-lock-ul cu aceleaşi reguli ca input-ul — un hub blocat NU se atinge (doar
        step-up-ul deblochează), iar un invitat îşi împrospătează doar propriul cronometru."""
        if self.closed or self.locked or getattr(client, "locked", False):
            return
        now = time.time()
        client.last_interaction = now
        # 3.6: doar un client care POATE scrie ţine terminalul treaz — un watcher read-only nu
        # amână idle-lock-ul unei sesiuni 2FA în locul celui care a plecat de la tastatură
        if client.is_owner and getattr(client, "writable", True):
            self.last_interaction = now

    def lock_at_json(self) -> str:
        """Mesajul `lock_at` pentru UI (bannerul „se blochează în 60 s"). `lock_in` = secundele
        rămase, calculate AICI: UI-ul nu poate scădea `lock_at` (epoch-ul serverului) din ceasul
        browserului fără să moştenească diferenţa dintre ceasuri (3.13.1)."""
        if not self.lock_idle or self.locked:
            return json.dumps({"type": "lock_at", "lock_at": None, "lock_in": None,
                               "lock_idle": self.lock_idle})
        at = self.last_interaction + self.lock_idle
        return json.dumps({"type": "lock_at", "lock_at": at, "lock_in": max(0.0, at - time.time()),
                           "lock_idle": self.lock_idle})

    async def scroll_exit(self, client) -> bool:
        """„Întoarce-mă la prompt": scoate pane-ul din copy-mode-ul tmux (istoricul în care te
        bagă rotiţa), fără să trimită vreo tastă. True = sesiunea chiar era în istoric.

        UI-ul îl cere când a REŢINUT un Enter: guardrail-ul de comenzi nu poate citi linia cât
        ecranul arată istoricul, deci Enter-ul nu pleacă şi nu ajunge la agent, care altfel ar
        ieşi singur din copy-mode la prima tastă. Aceleaşi porţi ca la input (handle_input): e
        gestul unei taste — un client read-only sau blocat nu mişcă ecranul celorlalţi, iar un
        hub blocat nu e atins. Orice eşec (agent < 59, sursă fără tmux, agent plecat) = False:
        UI-ul cade pe dialogul lui de până acum."""
        if self.closed or not getattr(client, "writable", True):
            return False
        if self.locked or getattr(client, "locked", False):
            return False
        now = time.time()
        if now - self._last_scroll_exit < SCROLL_EXIT_MIN_INTERVAL:
            return False
        self._last_scroll_exit = now
        client.last_interaction = now
        if client.is_owner:
            self.last_interaction = now
        source = self._source()
        if not source:
            return False
        try:
            return bool(await source.scroll_exit(self.sid))
        except Exception:                # noqa: BLE001 — AgentGone / timeout / răspuns ciudat
            return False

    async def resize(self, rows: int, cols: int) -> None:
        if self.closed:
            return
        rows = max(2, min(500, rows))
        cols = max(2, min(1000, cols))
        if (rows, cols) == self._last_resize:
            return
        self._last_resize = (rows, cols)
        self.rows, self.cols = rows, cols
        await db.execute("UPDATE sessions SET rows=?, cols=? WHERE id=?",
                         rows, cols, self.sid)
        source = self._source()
        if source:
            try:
                await source.resize(self.sid, rows, cols)
            except (AgentGone, asyncio.TimeoutError):
                pass
        await self.broadcast_json({"type": "resize", "rows": rows, "cols": cols})

    def request_redraw(self) -> None:
        """Cere sursei o retransmitere completă a ecranului (tmux `refresh-client`).

        Chemat după un resync de resume: tail-ul reconstruiește ce s-a TRANSMIS, dar tmux
        transmite doar diff-uri — părțile statice ale unui TUI (chenarul prompterului
        Claude Code) pot să nu fi fost retransmise de mult, deci lipsesc din orice
        fereastră de replay. Redraw-ul curge prin fluxul normal (transcript + cozi), adică
        ajunge DUPĂ tail (post-cutoff) și repară ecranul pentru toți clienții. Debounced:
        mai multe taburi pot da resume aproape simultan, un singur repaint ajunge.
        Fire-and-forget: un agent vechi (fără op-ul `redraw`) răspunde cu eroare — ignorată,
        comportamentul rămâne cel de dinainte."""
        if self.closed or (self._redraw_task and not self._redraw_task.done()):
            return

        async def _go():
            await asyncio.sleep(0.2)
            source = self._source()
            if source:
                try:
                    await source.redraw(self.sid)
                except Exception:
                    pass              # agent vechi / plecat / timeout — nimic de reparat aici

        self._redraw_task = asyncio.create_task(_go())


# ── [sources] Hub factory, SessionSource base, source errors ──────────────────────────────────────

def get_or_create_hub(row) -> SessionHub:
    hub = hubs.get(row["id"])
    if hub is None:
        hub = SessionHub(row)
        hubs[row["id"]] = hub
    return hub


# ---------------------------------------------------------------------------
# AgentConnection
# ---------------------------------------------------------------------------

class AgentGone(Exception):
    pass


# limita e impusă de agent (MAX_SESSIONS din ptyd.py); o replicăm aici doar
# pentru mesajul de eroare lizibil (nu e sursa de adevăr)
MAX_SESSIONS_HINT = 32

# Metricile pe care agentul le trimite şi UI-ul le afişează. Orice altceva se aruncă:
# dicţionarul ăsta pleacă în fiecare răspuns de host-detail.
METRIC_KEYS = frozenset((
    "cpu_pct", "load1", "load5", "load15",
    "mem_total", "mem_used", "disk_total", "disk_used", "uptime",
))


class SessionLimitReached(Exception):
    """The host hit MAX_SESSIONS — a normal condition, mapped to 409 (not 502)."""
    pass


class SessionSource:
    """A backend that hosts PTY sessions and feeds SessionHubs. Implemented by
    AgentConnection (reverse-ws agent) and — for direct connections — SshSource /
    TelnetSource (gateway dial-out). SessionHub touches a source only through
    the methods below plus the `epoch` attribute; everything else is optional
    metadata surfaced in the UI."""
    epoch: Optional[str] = None
    backend: Optional[str] = None
    agent_version: Optional[int] = None
    metrics: Optional[dict] = None

    async def create(self, sid: str, rows: int, cols: int, term: str,
                     tz: Optional[str] = None, cmd: Optional[str] = None) -> dict:
        raise NotImplementedError

    async def attach(self, sid: str, from_offset) -> dict:
        raise NotImplementedError

    async def send_data(self, sid: str, data: bytes) -> None:
        raise NotImplementedError

    async def resize(self, sid: str, rows: int, cols: int) -> None:
        raise NotImplementedError

    async def redraw(self, sid: str) -> None:
        # Retransmiterea completă a ecranului (tmux `refresh-client`), cerută după un
        # resume de tab: tmux trimite doar diff-uri, deci un replay din transcript nu
        # poate reconstrui părțile statice ale unui TUI. Implicit no-op — sursele fără
        # tmux (ssh/telnet/serial) n-au echivalent fără să schimbe dimensiunea.
        return None

    async def scroll_exit(self, sid: str) -> bool:
        # Ieşirea din copy-mode-ul tmux (vezi SessionHub.scroll_exit). Implicit „nu era în
        # istoric": sursele fără tmux (ssh/telnet/serial) îşi ţin scrollback-ul în browser.
        return False

    async def reap(self, sid: str) -> None:
        raise NotImplementedError

    async def kill(self, sid: str) -> None:
        raise NotImplementedError

    async def disconnect(self) -> None:
        """Închide transportul sursei (la înlocuire / oprire)."""


# ── [forward] ForwardStream / TLS forward over the agent tunnel ───────────────────────────────────

class ForwardError(Exception):
    pass


class ForwardBlocked(ForwardError):
    """Ţinta e interzisă de politica de adrese (metadate cloud, link-local, multicast…): refuzul
    gateway-ului pe literal, sau — de la agentul 62 (`fwd_addr_policy`) — al agentului, pe numele sau
    pe o adresă în care l-a rezolvat. Rutele o arată ca `host.blockedTarget` (docs/design/AGENT-63.md §2)."""
    def __init__(self, msg: str, reason: str = ""):
        super().__init__(msg)
        self.reason = reason


# Capabilităţile anunţate de agent în `hello` (v62, AGENT-63.md §1). Gateway-ul decide după ele, nu după
# AGENT_VERSION: build-urile 62 abandonate în 3.7.1 raportau tot 62, fără aceste nume.
CAP_FWD_ADDR_POLICY = "fwd_addr_policy"
CAP_KILL_IF_QUIET = "kill_if_quiet/2"
_CAPS_MAX = 16
_CAP_RE = re.compile(r"[a-z0-9_./-]{1,40}\Z")


# review agent 62 (L5): un forward spre o ţintă refuzată e reîncercat de fiecare cerere HTTP a paginii; un
# eveniment de agent per (host, ţintă) pe minut, ca la record_handshake_refusal, nu unul per cerere
FWD_REFUSAL_EVENT_INTERVAL = 60.0
_FWD_REFUSAL_KEYS_MAX = 4096
_fwd_refusal_last: Dict[tuple, float] = {}


async def record_forward_refusal(host_id: int, reason: str, target: str) -> bool:
    now = time.time()
    key = (host_id, target)
    if now - _fwd_refusal_last.get(key, 0.0) < FWD_REFUSAL_EVENT_INTERVAL:
        return False
    if len(_fwd_refusal_last) >= _FWD_REFUSAL_KEYS_MAX:
        for k in [k for k, v in _fwd_refusal_last.items() if now - v >= FWD_REFUSAL_EVENT_INTERVAL]:
            _fwd_refusal_last.pop(k, None)
        if len(_fwd_refusal_last) >= _FWD_REFUSAL_KEYS_MAX:
            return False                    # flux din prea multe ţinte: logul de mai sus rămâne
    _fwd_refusal_last[key] = now
    await record_agent_event(host_id, "forward_target_refused", reason, target)
    return True


def parse_caps(raw) -> frozenset:
    """Lista `caps` din `hello`, mărginită (un agent compromis nu umflă memoria): doar şiruri scurte."""
    if not isinstance(raw, list):
        return frozenset()
    return frozenset(c for c in raw[:_CAPS_MAX] if isinstance(c, str) and _CAP_RE.match(c))


# Plafon de octeți „în zbor" per stream de forward: octeții primiți de la țintă dar
# încă ne-drenați de consumator (browser/HTTP lent). `_feed` e apelat din bucla unică
# de recv a agentului, care servește TOATE stream-urile — deci NU putem bloca acolo
# (ar fi head-of-line blocking pe tot agentul). Fără plafon, un slow consumer +
# țintă rapidă = creștere de memorie nemărginită. Pentru un proxy TCP brut, drop-ul
# silențios ar corupe stream-ul, așa că la depășire închidem stream-ul (EOF). Plafonul
# e generos ca să nu afecteze transferuri legitime care progresează.
FWD_MAX_BUFFER = 32 * 1024 * 1024


class ForwardStream:
    """Un tunel TCP prin agent (port forwarding): scrii octeți către țintă cu
    `write`, citești ce vine înapoi cu `read` (None = țintă închisă/EOF). Reverse
    proxy-ul de forward construiește deasupra HTTP/WebSocket."""

    def __init__(self, conn: "AgentConnection", stream_id: str):
        self._conn = conn
        self.stream_id = stream_id
        self._q: "asyncio.Queue" = asyncio.Queue()
        self._buffered = 0          # octeți în coadă, ne-drenați (vezi FWD_MAX_BUFFER)
        self._closed = False
        self._eof_seen = False   # EOF lipicios (vezi read)
        self.overflowed = False     # închis fiindcă consumatorul n-a ținut pasul
        self.tunnel_lost = False    # închis fiindcă a căzut agentul (nu ținta) → reconectabil

    async def write(self, data: bytes) -> None:
        await self._conn.send_fwd(self.stream_id, data)

    async def read(self):
        """Următorul bloc de octeți de la țintă; None la EOF/închidere.

        EOF-ul e LIPICIOS. `_eof()` pune un singur `None` în coadă; cine îl consuma îl scotea
        definitiv, iar următorul `read()` aştepta la infinit pe o coadă în care nu mai vine
        nimic. Exact ce se întâmpla la un forward către o ţintă moartă: bucla care citeşte
        antetul consuma `None`-ul şi răspundea 502, apoi `body_stream()` mai chema o dată
        `read()` — antetul ajungea instant în browser, corpul nu se termina NICIODATĂ, tab-ul
        se învârtea, iar tunelul rămânea alocat. Cu `curl` părea corect, fiindcă `head -1`
        închide pipe-ul; de-asta nu s-a văzut."""
        if self._eof_seen:
            return None
        item = await self._q.get()
        if item is None:
            self._eof_seen = True
        else:
            self._buffered -= len(item)
        return item

    def _feed(self, data: bytes) -> None:      # din recv loop
        if self._closed:
            return
        if self._buffered + len(data) > FWD_MAX_BUFFER:
            # consumator prea lent: peste plafon → închidem în loc să creștem memoria
            log.warning("forward %s: %d bytes in flight over the cap (%d) — tearing down "
                        "(slow consumer)", self.stream_id,
                        self._buffered + len(data), FWD_MAX_BUFFER)
            self.overflowed = True
            self._eof()
            return
        self._buffered += len(data)
        self._q.put_nowait(data)

    def _eof(self) -> None:                    # ținta a închis / conexiune pierdută
        if not self._closed:
            self._closed = True
            self._q.put_nowait(None)

    async def close(self) -> None:
        if self._closed:
            self._conn.forwards.pop(self.stream_id, None)
            return
        self._closed = True
        self._conn.forwards.pop(self.stream_id, None)
        self._q.put_nowait(None)
        try:
            await self._conn.request("fwd_close", stream=self.stream_id, timeout=5)
        except (AgentGone, asyncio.TimeoutError):
            pass


class TlsForwardStream:
    """TLS pe ultimul hop, gateway → țintă `https`, peste un ForwardStream.
    ssl.SSLObject + BIO-uri în memorie (nu avem un socket real — octeții curg prin
    tunelul agentului). Ținta e pe loopback-ul host-ului (nu ajunge pe fir), iar
    panourile de admin folosesc uzual certificate self-signed, deci NU verificăm
    certificatul: confidențialitatea pe fir e deja dată de TLS-ul browser→Traefik
    și de WSS-ul gateway→agent; aici doar vorbim protocolul corect cu ținta."""

    def __init__(self, fs: "ForwardStream", server_hostname: Optional[str] = None):
        self._fs = fs
        self._in = ssl.MemoryBIO()
        self._out = ssl.MemoryBIO()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        # SNI doar pentru nume reale (nu pentru IP-uri literale)
        sni = server_hostname if server_hostname and any(
            c.isalpha() for c in server_hostname) else None
        self._obj = ctx.wrap_bio(self._in, self._out, server_hostname=sni)

    async def _flush(self) -> None:
        data = self._out.read()
        if data:
            await self._fs.write(data)

    async def _feed(self) -> bool:
        chunk = await self._fs.read()
        if chunk is None:
            self._in.write_eof()
            return False
        self._in.write(chunk)
        return True

    async def handshake(self) -> None:
        while True:
            try:
                self._obj.do_handshake()
                await self._flush()
                return
            except ssl.SSLWantReadError:
                await self._flush()
                if not await self._feed():
                    raise ForwardError("TLS handshake: EOF from the target")
            except ssl.SSLError as e:
                raise ForwardError("TLS handshake failed: %s" % e)

    async def write(self, data: bytes) -> None:
        view = memoryview(data)
        off = 0
        while off < len(view):
            try:
                off += self._obj.write(view[off:])
            except ssl.SSLWantReadError:      # renegociere rară
                await self._flush()
                if not await self._feed():
                    raise ForwardError("TLS write: EOF from the target")
        await self._flush()

    async def read(self):
        while True:
            try:
                data = self._obj.read(65536)
                return data or None
            except ssl.SSLWantReadError:
                await self._flush()
                if not await self._feed():
                    # ținta a închis — mai scoate ce a rămas decriptat, apoi EOF
                    try:
                        data = self._obj.read(65536)
                        return data or None
                    except ssl.SSLError:
                        return None
            except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
                return None
            except ssl.SSLError:
                return None

    async def close(self) -> None:
        await self._fs.close()


async def wrap_tls_forward(fs: "ForwardStream",
                           server_hostname: Optional[str] = None) -> TlsForwardStream:
    t = TlsForwardStream(fs, server_hostname)
    await t.handshake()
    return t


# ── [agent] AgentConnection (one connected agent) ─────────────────────────────────────────────────

class AgentConnection(SessionSource):
    # agentul ţine un ring de output: o ataşare de la un offset re-trimite octeţii de acolo
    has_ring = True
    # v62: implicit nicio capabilitate (obiecte construite fără __init__, agenţi vechi); `reconcile` o setează
    caps: frozenset = frozenset()
    hello_seen = False             # a sosit `hello` pe ACEASTĂ conexiune (idlesess: agentul a terminat-o pe cea veche)

    def __init__(self, ws, host_id: int):
        self.ws = ws
        self.host_id = host_id
        self.host_name: Optional[str] = None   # memoizat la primul heartbeat cu metrice
        self.epoch: Optional[str] = None
        self.backend: Optional[str] = None
        self.agent_version: Optional[int] = None
        self.caps: frozenset = frozenset()          # v62: din `hello` (parse_caps)
        self.via_mtls = False                  # 3.7.0: conexiunea a venit pe ruta mTLS (certificat verificat)
        self.mtls_reported: Optional[str] = None   # 3.7.0: serialul pe care agentul spune că îl are
        self.metrics: Optional[dict] = None
        self._req_id = 0
        self._pending: Dict[int, asyncio.Future] = {}
        self.forwards: Dict[str, ForwardStream] = {}   # stream_id -> tunel activ
        self._tasks: Set[asyncio.Task] = set()
        # task-uri care NU se anulează la _shutdown (on_exit): vezi `_spawn(survives_shutdown=True)`
        self._exit_tasks: Set[asyncio.Task] = set()
        self._output_err_at = 0.0     # ultimul log de eroare la on_output (rate-limit per conexiune)
        self.connected_at = time.time()
        # reconcile serializat + coalescat per conexiune (vezi schedule_reconcile)
        self._reconcile_latest: Optional[dict] = None
        self._reconcile_saw_hello = False
        self._reconcile_running = False
        self._stop_reason = ""        # motivul deconectării (jurnal): heartbeat_stale/superseded/…
        self._connect_logged = False  # jurnal: scriem evenimentul `connect` o dată, la primul hello
        self.link = {}                # health de link raportat de agent: uptime/reconnects/rtt_ms
        self.diagnostics = None        # ultimul snapshot (sistem/cpu/mem/storage/reţea) pushat de agent
        self._diag_refused_at = 0.0    # ultimul refuz de snapshot peste plafon (log/eveniment o dată pe oră)
        # Serializează scrierile pe ws-ul agentului: send_ctrl (request-uri fs/resize/run),
        # send_data (input din fiecare browser_ws) și send_fwd (proxy forward, bucăţi de 1 MB)
        # rulează din coroutine concurente. Fără lock, două send_bytes se întreţes pe fir →
        # frame WS corupt → agentul citește lungime/opcode greşit → cade TOT hostul (toate
        # sesiunile + forward-urile). Lock-ul e per-frame (nu pe tot send_fwd), ca un upload
        # mare să nu blocheze tastarea — frame-urile complete se pot intercala în siguranţă.
        self._send_lock = asyncio.Lock()

    # Un corp de upload prin forward poate ajunge la ~100 MB (FWD_MAX_BODY); trimis
    # ca UN singur frame WS ar depăși plafonul agentului (16 MB/frame, 32 MB reasamblat)
    # → agentul închide conexiunea. Fragmentăm sub plafon.
    FWD_SEND_CHUNK = 1024 * 1024

    async def send_ctrl(self, obj: dict) -> None:
        try:
            async with self._send_lock:
                await self.ws.send_bytes(FRAME_CTRL + json.dumps(obj).encode())
        except Exception:
            raise AgentGone()

    async def send_data(self, sid: str, data: bytes) -> None:
        try:
            async with self._send_lock:
                await self.ws.send_bytes(FRAME_DATA + sid.encode() + data)
        except Exception:
            raise AgentGone()

    async def send_fwd(self, stream: str, data: bytes) -> None:
        prefix = FRAME_FWD + stream.encode()
        try:
            # fragmentare sub plafonul de frame al agentului (vezi FWD_SEND_CHUNK). Lock
            # per-frame: fiecare send_bytes e atomic, dar între bucăţi se pot intercala
            # frame-uri complete de input/ctrl (tastarea nu îngheaţă în timpul unui upload).
            for i in range(0, len(data), self.FWD_SEND_CHUNK):
                async with self._send_lock:
                    await self.ws.send_bytes(prefix + data[i:i + self.FWD_SEND_CHUNK])
        except Exception:
            raise AgentGone()

    async def fs_write_bin(self, path: str, offset: int, block: bytes, timeout: float = 60.0) -> dict:
        """Trimite un bloc de upload ca FRAME_FSWRITE (octeţi bruţi, fără base64) şi aşteaptă reply-ul
        agentului, corelat prin rid (acelaşi mecanism ca `request`). Numai spre agenţi v55+.
        Un bloc e FS_CHUNK (1 MiB) « plafonul de frame al agentului (16 MiB), deci nu fragmentăm."""
        self._req_id += 1
        rid = self._req_id
        fut = asyncio.get_running_loop().create_future()
        self._pending[rid] = fut
        pb = path.encode("utf-8")
        frame = FRAME_FSWRITE + FSWRITE_HDR.pack(rid, offset, len(pb)) + pb + block
        try:
            async with self._send_lock:
                try:
                    await self.ws.send_bytes(frame)
                except Exception:
                    raise AgentGone()
            return await asyncio.wait_for(fut, timeout)
        finally:
            self._pending.pop(rid, None)

    def has_cap(self, cap: str) -> bool:
        return cap in self.caps

    async def open_forward(self, host: str, port: int) -> ForwardStream:
        """Deschide un tunel TCP către host:port văzut de agent (ex. 127.0.0.1:3000
        pe host-ul remote). Se deschide DOAR la trafic real, nu pentru forward-urile
        doar declarate. Ridică ForwardError dacă agentul refuză/nu ajunge la țintă
        (ForwardBlocked dacă ţinta e interzisă de politica de adrese)."""
        # audit 2026-11-29 #6: agentul rezolvă numele în reţeaua lui; aici refuzăm literalul interzis
        # (metadate cloud, link-local), oricare ar fi calea: forward, telnet-jump, ssh-jump. Un agent ≥ 62
        # (`fwd_addr_policy`) verifică şi adresele în care rezolvă numele (audit 3.9.1, H1); unul mai vechi
        # nu — golul DNS rămâne acolo, arătat în System health şi pe pagina hostului.
        why = netnames.target_refused(host)
        if why:
            raise ForwardBlocked("refused: that address is the cloud metadata service or a link-local address",
                                 why)
        stream = uuid.uuid4().hex            # 32 hex = SID_LEN
        resp = await self.request("fwd_open", stream=stream, host=host, port=port, timeout=15)
        if not resp.get("ok"):
            if resp.get("code") == "blocked_target":
                reason = str(resp.get("reason") or "")[:24]
                log.warning("host %s: the agent refused a connection to %r (%s)", self.host_id, str(host)[:120],
                            reason)
                await record_forward_refusal(self.host_id, reason, "%s:%s" % (str(host)[:120], port))
                raise ForwardBlocked("refused by the agent: %s resolves to a blocked address (%s)"
                                     % (str(host)[:120], reason or "?"), reason)
            raise ForwardError(resp.get("msg") or resp.get("code") or "forward refuzat")
        fs = ForwardStream(self, stream)
        self.forwards[stream] = fs
        return fs

    async def serial_list(self) -> list:
        """Porturile seriale reale de pe host (discovery)."""
        resp = await self.request("serial_list", timeout=10)
        if not resp.get("ok"):
            raise ForwardError(resp.get("msg") or resp.get("code") or "serial_list failed")
        return resp.get("ports", [])

    async def get_agent_log(self) -> str:
        """Tail-ul logului agentului (ptyd.log) — pentru panoul de Diagnostic, debug fără SSH."""
        resp = await self.request("get_log", timeout=10)
        if not resp.get("ok"):
            raise ForwardError(resp.get("msg") or resp.get("code") or "get_log failed")
        return resp.get("log", "")

    async def _store_diagnostics(self, diag, clock: bool = True) -> None:
        """Cache live + persist ultimul snapshot (folosit şi din push, şi din refresh on-demand).
        MĂRGINIT (audit 2026-10-04, S-03): `metrics` şi `hostname` erau deja plafonate, dar
        diagnosticele intrau în DB aşa cum veneau — un agent compromis putea trimite 15 MB la
        fiecare heartbeat, rescrişi în WAL la 30 s şi re-parsaţi de `GET /api/hosts` la fiecare
        poll al fiecărui client. Regula e ca la restul datelor de la agent: şirurile individuale
        se taie (un singur câmp uriaş nu poate umfla snapshot-ul), iar un snapshot care tot
        depăşeşte plafonul se REFUZĂ vizibil (log + eveniment), păstrând ultimul bun."""
        if not isinstance(diag, dict) or not diag:
            return
        diag = bound_diagnostics(diag)
        blob = json.dumps(diag)
        if len(blob) > DIAG_MAX_BYTES:
            now = time.time()
            if now - self._diag_refused_at > 3600:   # o dată pe oră, nu la fiecare heartbeat
                self._diag_refused_at = now
                log.warning("host %s: diagnostics snapshot of %d bytes exceeds the %d-byte cap — refused",
                            self.host_id, len(blob), DIAG_MAX_BYTES)
                await record_agent_event(self.host_id, "diagnostics_oversized",
                                         reason="%d bytes > %d" % (len(blob), DIAG_MAX_BYTES),
                                         detail="snapshot refused; the last good one is kept")
            return
        self.diagnostics = diag
        if note_agent_os(self.host_id, diag):
            self._spawn(self._probe_python())
        if clock:                       # a `stale` reply is an OLD snapshot: its time says nothing
            _note_agent_clock(self.host_id, diag.get("collected_at"))
        summary = updates_summary(diag)
        sup = supervision_summary(diag)
        await db.execute(
            "UPDATE hosts SET diagnostics=?, diagnostics_at=?, updates_summary=?, "
            "supervision_summary=? WHERE id=?",
            blob, diag.get("collected_at") or time.time(),
            json.dumps(summary) if summary else "",
            json.dumps(sup) if sup else "", self.host_id)

    async def _probe_python(self) -> None:
        """3.6.9: the OS suggests a Python < 3.6 — one cheap `fs_list ~` decides. An internal
        '__enter__' error marks it `confirmed` (in _on_ctrl); a good listing proves os.scandir works
        as a context manager (3.6+: a newer or portable Python), so the warning goes away."""
        try:
            resp = await self.request("fs_list", path="~", timeout=15)
        except Exception:                 # noqa: BLE001 — offline/timeout: stays `likely`
            return
        if resp.get("ok"):
            note_fs_ok(self.host_id)

    async def get_diagnostics(self) -> dict:
        """Snapshot proaspăt, on-demand (butonul Refresh). Îl şi persistăm, ca ultimul cunoscut."""
        resp = await self.request("diagnostics", timeout=15)
        if not resp.get("ok"):
            raise ForwardError(resp.get("msg") or resp.get("code") or "diagnostics failed")
        diag = resp.get("diag") or {}
        await self._store_diagnostics(diag, clock=not resp.get("stale"))
        return diag

    async def open_serial(self, device: str, baud: int, bits: int, parity: str,
                          stop: int, flow: str) -> ForwardStream:
        """Deschide o consolă serială pe host (fd `/dev/tty*` + termios), bridge la
        gateway prin ACELAȘI transport ca forward-urile (FRAME_FWD → ForwardStream)."""
        stream = uuid.uuid4().hex
        resp = await self.request("serial_open", stream=stream, device=device, baud=baud,
                                  bits=bits, parity=parity, stop=stop, flow=flow, timeout=15)
        if not resp.get("ok"):
            raise ForwardError(resp.get("msg") or resp.get("code") or "serial refuzat")
        fs = ForwardStream(self, stream)
        self.forwards[stream] = fs
        return fs

    async def request(self, op: str, timeout: float = 20.0, **fields) -> dict:
        self._req_id += 1
        rid = self._req_id
        fut = asyncio.get_running_loop().create_future()
        self._pending[rid] = fut
        try:
            await self.send_ctrl(dict(fields, op=op, id=rid))
            return await asyncio.wait_for(fut, timeout)
        finally:
            self._pending.pop(rid, None)

    # -- SessionSource interface (delegates to the agent's control channel) ----
    async def create(self, sid, rows, cols, term, tz=None, cmd=None, pw=None) -> dict:
        fields = dict(sid=sid, rows=rows, cols=cols, term=term)
        if tz:
            fields["tz"] = tz
        if cmd:                       # „shell în container" etc. — agentul rulează cmd în tmux
            fields["cmd"] = cmd
        if pw:                        # conexiune DB `stored`: agentul o injectează în PTY la prompt
            fields["pw"] = pw         # (canal WS criptat; nu ajunge în argv/env/ps/transcript)
        return await self.request("create", **fields)

    async def attach(self, sid, from_offset) -> dict:
        return await self.request("attach", sid=sid, from_offset=from_offset)

    async def resize(self, sid, rows, cols) -> None:
        await self.request("resize", sid=sid, rows=rows, cols=cols)

    async def redraw(self, sid) -> None:
        await self.request("redraw", sid=sid)

    async def scroll_exit(self, sid) -> bool:
        if (self.agent_version or 0) < SCROLL_EXIT_MIN_AGENT or self.backend != "tmux":
            return False
        r = await self.request("scroll_exit", sid=sid, timeout=5)
        return bool(r.get("ok")) and r.get("was") is True

    async def reap(self, sid) -> None:
        await self.request("reap", sid=sid)

    async def kill(self, sid) -> None:
        await self.request("kill", sid=sid)

    async def kill_checked(self, sid) -> dict:
        """Ca `kill`, dar întoarce răspunsul agentului (`ok` / `code`, ex. `no_session`): închiderea
        automată (idlesess) nu numără un refuz drept succes."""
        r = await self.request("kill", sid=sid)
        return r if isinstance(r, dict) else {}

    def can_kill_if_quiet(self) -> bool:
        # v62 refăcut în 3.9.2: versiunea ŞI capabilitatea (un 62 din 3.7.1, fără expirarea cererii la agent
        # şi cu marcajul prin run-shell, nu primeşte op-ul — AGENT-63.md §1)
        return (self.agent_version or 0) >= KILL_IF_QUIET_MIN_AGENT and self.has_cap(CAP_KILL_IF_QUIET)

    async def kill_if_quiet(self, sid, quiet_secs: float, still_ok=None) -> dict:
        """Închidere CONDIŢIONATĂ (agent ≥ 62, INV-13): agentul omoară sesiunea doar dacă nu are dovezi de
        activitate în ultimele `quiet_secs` secunde; altfel `{"ok": False, "code": "active"}`. Un agent mai
        vechi nu primeşte op-ul (ar răspunde `bad_op`): răspundem noi `unsupported`, fără nimic trimis.

        `still_ok` (sincron): ultima verificare a gateway-ului, făcută SUB lock-ul de trimitere, chiar înainte
        ca frame-ul să plece (Codex Recheck 2, High 2: între rezervare şi trimitere cererea poate aştepta
        lock-ul, timp în care un Admin opreşte închiderea). False / excepţie → nimic trimis,
        `{"ok": False, "code": "cancelled"}`. Punctul fără întoarcere e `send_bytes`: după el, o dezactivare
        nu mai anulează ACEA închidere (agentul tot re-verifică liniştea).

        Recheck 3, Medium 7: aşteptarea lock-ului are termen (KILL_IF_QUIET_LOCK_WAIT) → `cancelled`, nimic
        trimis; o trimitere care nu se termină în KILL_IF_QUIET_SEND_WAIT e un rezultat necunoscut, lămurit de
        `_await_kill_reply` (bariere `sync` / căderea legăturii), nu un AgentGone imediat (review agent 62, M1)."""
        if not self.can_kill_if_quiet():
            return {"ok": False, "code": "unsupported"}
        self._req_id += 1
        rid = self._req_id
        fut = asyncio.get_running_loop().create_future()
        self._pending[rid] = fut
        frame = FRAME_CTRL + json.dumps({"sid": sid, "quiet_secs": max(0.0, float(quiet_secs)),
                                         "op": "kill_if_quiet", "id": rid}).encode()
        try:
            try:
                await asyncio.wait_for(self._send_lock.acquire(), KILL_IF_QUIET_LOCK_WAIT)
            except asyncio.TimeoutError:
                return {"ok": False, "code": "cancelled"}
            try:
                try:
                    go = still_ok is None or bool(still_ok())
                except Exception:              # noqa: BLE001 — fail-closed: nu ştim → nu trimitem
                    go = False
                if not go:
                    return {"ok": False, "code": "cancelled"}
                try:
                    await asyncio.wait_for(self.ws.send_bytes(frame), KILL_IF_QUIET_SEND_WAIT)
                except asyncio.TimeoutError:
                    # review agent 62 (M1): frame-ul poate fi deja în buffer-ul transportului — rezultat
                    # NECUNOSCUT, nu „agent plecat". Rezervarea rămâne; barierele `sync` (sau căderea
                    # legăturii) îl lămuresc în _await_kill_reply (INV-13).
                    log.info("host %s: kill_if_quiet send did not finish in %.0fs; waiting for the result",
                             self.host_id, KILL_IF_QUIET_SEND_WAIT)
                except Exception:
                    raise AgentGone()
            finally:
                self._send_lock.release()
            r = await self._await_kill_reply(fut)
            return r if isinstance(r, dict) else {}
        finally:
            self._pending.pop(rid, None)

    async def _await_kill_reply(self, fut) -> dict:
        """Răspunsul la `kill_if_quiet`, fără termen care să elibereze rezervarea cât frame-ul poate fi încă
        executat: AgentGone dacă legătura cade (agentul reconectează abia după ce a tratat tot ce era pe ea),
        altfel barieră `sync` după barieră până vine răspunsul. TimeoutError doar după HOLD_MAX."""
        try:
            return await asyncio.wait_for(asyncio.shield(fut), KILL_IF_QUIET_REPLY_WAIT)
        except asyncio.TimeoutError:
            pass
        t_end = time.monotonic() + KILL_IF_QUIET_HOLD_MAX
        while time.monotonic() < t_end:
            if fut.done():
                return fut.result()
            try:
                await self.request("sync", timeout=min(30.0, max(1.0, t_end - time.monotonic())))
            except asyncio.TimeoutError:
                continue
            # bariera a răspuns ⇒ răspunsul închiderii a sosit înaintea ei (aceeaşi coadă, în ordine)
            if fut.done():
                return fut.result()
            await asyncio.sleep(0)
            if fut.done():
                return fut.result()
            # n-ar trebui să se întâmple; agentul a terminat oricum frame-ul (FIFO): nimic nu mai e în zbor
            return {"ok": False, "code": "kill_failed", "msg": "no reply before the barrier"}
        raise asyncio.TimeoutError()

    async def wake(self, mac: str, broadcast: str = "255.255.255.255", port: int = 9) -> dict:
        """Cere ACESTUI agent (vecin în LAN cu ţinta) să trimită un magic packet WoL."""
        return await self.request("wake", mac=mac, broadcast=broadcast, port=port, timeout=15)

    async def run_command(self, command: str, cmd_timeout: int = 60, umask=None) -> dict:
        """Rulare non-interactivă a unei comenzi pe host (consola de flotă).
        Așteaptă puțin peste timeout-ul comenzii, ca reply-ul agentului (inclusiv
        pe timeout) să ajungă înaintea expirării cererii.
        `umask`: masca sub care rulează comanda (agent ≥ 65; unul mai vechi ignoră câmpul)."""
        extra = {} if umask is None else {"umask": int(umask)}
        return await self.request("run", timeout=cmd_timeout + 15,
                                  cmd=command, cmd_timeout=cmd_timeout, **extra)

    async def disconnect(self) -> None:
        try:
            await self.ws.close()
        except Exception:
            pass

    async def run(self) -> None:
        """Receive loop; returns when the agent disconnects."""
        try:
            while True:
                try:
                    # liveness: the agent sends a heartbeat every 30s, so no frame
                    # for HEARTBEAT_STALE means a half-open TCP (no FIN) — drop it
                    # instead of keeping a dead host "online" forever.
                    data = await asyncio.wait_for(self.ws.receive_bytes(),
                                                  timeout=config.HEARTBEAT_STALE)
                except asyncio.TimeoutError:
                    log.warning("host %s: no frames for %.0fs — dropping half-open agent",
                                self.host_id, config.HEARTBEAT_STALE)
                    self._stop_reason = "heartbeat_stale"
                    break
                if not data:
                    continue
                # a superseded agent (replaced by a reconnect, or a duplicate
                # machine on the same token) must NOT write into hubs or process
                # events — only the current source for this host may. Prevents
                # doubled output and wrong-host command routing.
                if sources.get(self.host_id) is not self:
                    continue
                ftype, body = data[:1], data[1:]
                if ftype == FRAME_DATA:
                    sid = body[:SID_LEN].decode(errors="replace")
                    hub = hubs.get(sid)
                    # izolare între hosturi: un agent poate scrie DOAR în sesiunile
                    # host-ului său, chiar dacă ar afla un sid al altui host.
                    if hub and hub.host_id == self.host_id:
                        # O eroare la persistarea output-ului (ENOSPC pe transcripturi, SQLite
                        # „database is locked" după busy_timeout) urca din run() → _shutdown():
                        # TOATE sesiunile + forward-urile hostului cădeau, agentul reconecta în
                        # secunde, lovea aceeaşi scriere şi flota „pâlpâia". Pierdem frame-ul
                        # (hub-ul îşi pune marcaj de gap la resync), păstrăm conexiunea. Log
                        # rate-limitat per conexiune: un disc plin ar scrie altfel o linie per frame.
                        try:
                            await hub.on_output(body[SID_LEN:])
                        except Exception:       # noqa: BLE001
                            now = time.time()
                            if now - self._output_err_at > 30:
                                self._output_err_at = now
                                log.exception("host %s: output of session %s dropped (persist failed)",
                                              self.host_id, sid)
                elif ftype == FRAME_FWD:
                    stream = body[:SID_LEN].decode(errors="replace")
                    fs = self.forwards.get(stream)
                    if fs:
                        fs._feed(body[SID_LEN:])
                elif ftype == FRAME_CTRL:
                    # un frame de control corupt de la agent NU trebuie să doboare toată
                    # conexiunea (toate sesiunile + forward-urile hostului) — log + skip.
                    # „Corupt" înseamnă mai mult decât JSON invalid: un JSON valid care nu e
                    # obiect (`42`, `[]`) dădea TypeError la `"id" in msg`; `{"id":[1]}` →
                    # TypeError (unhashable) în `_pending.get`; `{"event":"exit","sid":[..]}` →
                    # TypeError în `hubs.get`; un câmp lipsă → KeyError. Niciuna nu e ValueError,
                    # deci scăpau la run() → _shutdown(). Verificăm tipul şi prindem şi restul.
                    try:
                        msg = json.loads(body.decode())
                        if not isinstance(msg, dict):
                            raise ValueError("control frame is not a JSON object")
                        await self._on_ctrl(msg)
                    except (ValueError, TypeError, KeyError, AttributeError) as e:
                        log.warning("host %s: invalid control frame ignored: %s", self.host_id, e)
                    except sqlite3.OperationalError as e:
                        # 3.8 (producţie, rc5): evidenţa unui hello / diagnostics (jurnalul de
                        # evenimente, ultimul diagnostic) e contabilitate, nu protocol. Un DB ocupat
                        # peste bugetul lui db.execute nu are voie să închidă conexiunea şi cu ea
                        # toate sesiunile hostului; următorul heartbeat reconciliază oricum.
                        # DOAR busy/locked (codul primar SQLite): o eroare de schemă, I/O sau disc
                        # plin nu e trecătoare şi păstrează comportamentul de dinainte (urcă la
                        # run() → _shutdown(), vizibilă), nu se ascunde sub eticheta „busy".
                        if not db.is_contention(e):
                            raise
                        log.warning("host %s: control frame bookkeeping skipped (database busy): %s",
                                    self.host_id, e)
        finally:
            self._shutdown()

    def _shutdown(self) -> None:
        # only detach hubs if THIS conn was the current source — otherwise a
        # superseded agent disconnecting would flip the live (new) agent's hubs
        # to "detached".
        was_current = sources.get(self.host_id) is self
        if was_current:
            sources.pop(self.host_id, None)
        for fut in self._pending.values():
            if not fut.done():
                fut.set_exception(AgentGone())
        self._pending.clear()
        for fs in list(self.forwards.values()):   # tunelurile cad odată cu agentul
            fs.tunnel_lost = True                  # cădere de agent, nu de țintă → reconectabil
            fs._eof()
        self.forwards.clear()
        # Anulăm doar task-urile legate de conexiune (reconcile). `on_exit` NU: agentul care
        # are un update amânat trimite `exit` pentru ultima sesiune şi se re-exec-uieşte în
        # câteva ms, deci frame-ul de close ajunge aici cât `on_exit` e încă la primul await
        # (checkpoint → fsync). Anulat acolo, DB-ul rămânea `live`, hub-ul în `hubs`, iar la
        # reconectare reconcile nu mai găsea sid-ul → „lost" + Reconnect pentru un shell care
        # a ieşit normal. `on_exit` atinge doar DB/transcript şi tolerează deja AgentGone la reap.
        for task in self._tasks:
            task.cancel()
        if was_current:
            for hub in hubs.values():
                if hub.host_id == self.host_id:
                    hub.on_detached()

    def _spawn(self, coro, *, survives_shutdown: bool = False) -> None:
        """Task legat de conexiune. `survives_shutdown=True` îl pune într-un set pe care
        `_shutdown` NU-l anulează (păstrăm referinţa ca să nu fie colectat la jumătate)."""
        bucket = self._exit_tasks if survives_shutdown else self._tasks
        task = asyncio.create_task(coro)
        bucket.add(task)
        task.add_done_callback(bucket.discard)

    def schedule_reconcile(self, msg: dict) -> None:
        """Serializează + coalescează reconcile pe conexiune. reconcile() e declanșat
        la FIECARE hello/heartbeat; două rulând concurent fac read-modify-write pe
        aceleași rânduri de sesiune (adopție dublă → INSERT duplicat, mark_lost /
        ensure_attached în cursă). Rulăm cel mult unul odată; dacă sosesc mai multe
        cât timp unul rulează, păstrăm doar ULTIMUL (starea agentului e cumulativă —
        heartbeat-ul nou o înlocuiește complet pe cel vechi), dar reținem dacă vreunul
        a fost 'hello', ca declanșarea upgrade-ului să nu se piardă. Sigur în asyncio
        single-thread: între verificarea buclei și resetarea flag-ului nu există await."""
        self._reconcile_latest = msg
        if msg.get("event") == "hello":
            self._reconcile_saw_hello = True
            # a (re)connect may be a new agent or a new interpreter: re-learn (3.6.9)
            agent_python_old.pop(self.host_id, None)
        if not self._reconcile_running:
            self._reconcile_running = True
            self._spawn(self._reconcile_runner())

    async def _reconcile_runner(self) -> None:
        try:
            while self._reconcile_latest is not None:
                msg = self._reconcile_latest
                self._reconcile_latest = None
                if self._reconcile_saw_hello:
                    self._reconcile_saw_hello = False
                    msg = dict(msg, event="hello")   # nu pierde declanșarea upgrade-ului
                try:
                    await reconcile(self, msg)
                except Exception:
                    # Un raport malformat de la agent (câmp lipsă, tip greşit) ridica aici, iar
                    # `maybe_upgrade_agent` — ULTIMA linie din `reconcile` — nu mai rula. Un host
                    # compromis îşi putea VETA propriile actualizări la nesfârşit, rămânând verde
                    # în UI: online, heartbeat proaspăt, `update_blocked=None`, zero evenimente.
                    # Singura urmă era o linie în `docker logs`. Deci: raportăm vizibil ŞI
                    # împingem update-ul oricum, fiindcă el nu depinde de starea sesiunilor.
                    log.exception("reconcile failed for host %s", self.host_id)
                    try:
                        await record_agent_event(self.host_id, "reconcile_failed",
                                                 detail="invalid session report from the agent")
                    except Exception:         # noqa: BLE001
                        pass
                    if msg.get("event") == "hello":
                        try:
                            await maybe_upgrade_agent(self)
                        except Exception:     # noqa: BLE001
                            log.exception("the post-reconcile upgrade failed, host %s", self.host_id)
        finally:
            self._reconcile_running = False

    async def _on_ctrl(self, msg: dict) -> None:
        """Dispatch a control message. Anything that awaits a request back to
        the agent MUST run as a separate task: awaiting it here would deadlock,
        because this receive loop is what delivers the response."""
        if "id" in msg and "op" not in msg:
            fut = self._pending.get(msg["id"])
            if fut and not fut.done():
                if msg.get("ok") is False and msg.get("code") == "internal":
                    # 3.6.9: an exception the agent did not expect (its generic handler). Its text
                    # alone ("'__enter__'") reads like nothing; tag it so the file routes can say
                    # "the agent hit an internal error", and learn a too-old Python from it.
                    raw = msg.get("msg")
                    raw = raw if isinstance(raw, str) else ""
                    note_agent_internal(self.host_id, raw)
                    msg = dict(msg, msg="agent internal error: " + (raw[:300] or "unknown"))
                fut.set_result(msg)
            return
        event = msg.get("event")
        if event == "fwd_close":               # ținta a închis tunelul din partea agentului
            fs = self.forwards.pop(msg.get("stream"), None)
            if fs:
                fs._eof()
            return
        if event == "hello":
            # review agent 62 (H1): capabilităţile vin DOAR în hello şi se fixează aici, sincron, o dată pe
            # conexiune. În `reconcile` le ştergea primul heartbeat (fără `caps`), iar coalescarea putea
            # pierde hello-ul cu totul; închiderea automată şi semnul „actualizare recomandată" depind de ele.
            self.caps = parse_caps(msg.get("caps"))
            self.hello_seen = True
        if event in ("hello", "heartbeat"):
            seq = msg.get("hb_seq")
            if seq is not None:
                await self.send_ctrl({"type": "hb_ack", "seq": seq})   # confirmă → agentul măsoară RTT + detectează half-open
            # health de link raportat de agent (pentru panoul Diagnostic)
            self.link = {k: _agent_number(msg.get(k)) for k in ("uptime", "reconnects", "rtt_ms")}
            if event == "hello" and not self._connect_logged:
                self._connect_logged = True   # jurnal: connect cu versiunea raportată la hello
                v = _agent_int(msg.get("agent_version"))
                # 3.7.0: ruta intră în jurnal (mTLS / token), ca istoricul unui host să arate
                # când a trecut pe certificat sau a căzut înapoi pe token, nu doar starea de acum
                route = "mTLS" if self.via_mtls else "token"
                await record_agent_event(self.host_id, "connect",
                                         detail=("v%s · %s" % (v, route)) if v else route)
            self.schedule_reconcile(msg)
        elif event == "diagnostics":
            # snapshot complet pushat de agent (la connect + orar) → persistăm ultimul cunoscut,
            # ca să rămână vizibil şi când hostul e down
            await self._store_diagnostics(msg.get("diag"))
        elif event == "exit":
            hub = hubs.get(msg.get("sid", ""))
            if hub and hub.host_id == self.host_id:   # doar sesiunile host-ului său
                self._spawn(hub.on_exit(_agent_int(msg.get("status")), _agent_int(msg.get("signal"), maximum=255)),
                            survives_shutdown=True)   # vezi _shutdown: nu moare cu conexiunea
        elif event == "replay_end":
            hub = hubs.get(msg.get("sid", ""))
            if hub and hub.host_id == self.host_id:
                hub.on_replay_end()


# ---------------------------------------------------------------------------
# Reconciliation: agent report (hello/heartbeat) vs DB
# ---------------------------------------------------------------------------

_agent_cache = {"source": None, "version": None, "mtime": None}

# Aceeaşi expresie ca `_content_version` din agent/ptyd.py (anti-rollback). Cele două trebuie să
# fie IDENTICE: gateway-ul decide „e mai nou, îl împing", agentul decide „e mai vechi, îl refuz"
# — dacă parsează diferit, unul împinge ce celălalt nu poate verifica (audit 2026-10-04, LOW #5:
# `AGENT_VERSION = 53  # bumped` dădea None pe un regex şi 53 pe celălalt). Strict: doar forma
# `AGENT_VERSION = <int>` la început de linie (spaţii opţionale, comentariu opţional); orice
# altceva = None, iar None înseamnă REFUZ (fail-closed), nu „necunoscut, mergem mai departe".
AGENT_VERSION_RE = re.compile(r"^AGENT_VERSION\s*=\s*(\d+)\s*(#.*)?$", re.M)


# ── [agent-update] Agent version expectations + auto-update ───────────────────────────────────────

def agent_source_version(source) -> Optional[int]:
    """Versiunea declarată într-o sursă de agent, sau None dacă linia nu are forma strictă."""
    m = AGENT_VERSION_RE.search(source if isinstance(source, str) else "")
    return int(m.group(1)) if m else None


def agent_expected() -> dict:
    """Agent source + version shipped with this gateway (cached by mtime)."""
    try:
        mtime = config.AGENT_FILE.stat().st_mtime
        if _agent_cache["mtime"] != mtime:
            source = config.AGENT_FILE.read_text()
            try:
                sig = Path(str(config.AGENT_FILE) + ".sig").read_text().strip()
            except OSError:
                sig = None
            _agent_cache.update(source=source, mtime=mtime, sig=sig,
                                version=agent_source_version(source))
    except OSError:
        pass
    return _agent_cache


def agent_install_source() -> str:
    """Sursa `ptyd.py` servită la INSTALARE (GET /agent/ptyd.py). Cu o cheie de deployment,
    substituie `UPDATE_PUBKEY` cu pubkey-ul ei (disponibil chiar dacă privata e blocată → înrolarea
    de agenți noi merge; doar auto-update-ul cere deblocare). Fără cheie → sursa brută = canalul
    oficial semnat de mentainer. Fail-closed: dacă substituția nu potrivește, ridică (nu servim
    o sursă cu cheie greșită)."""
    src = agent_expected().get("source")
    if src is None:
        raise RuntimeError("agent source missing on gateway")
    pub = signing.pubkey_hex()
    if pub:
        return signing.substitute_pubkey(src.encode(), pub).decode()
    return src


def _agent_update_payload(expected: dict):
    """(content_b64, sig_b64) pentru push-ul de update. Cu cheie de deployment DEBLOCATĂ →
    substituie + re-semnează cu ea. Fără cheie → sursa repo + semnătura mentainerului (canalul
    oficial). Întoarce None dacă nu putem servi un update SEMNAT (cheie blocată, sau sig repo lipsă)."""
    src_bytes = expected["source"].encode()
    if signing.key_exists():
        if not signing.is_loaded():
            return None                      # cheie de deployment blocată → pauză auto-update
        try:
            sub, sig_b64 = signing.sign_agent(src_bytes)
        except (ValueError, RuntimeError) as e:
            # Re-semnarea înseamnă substituirea `UPDATE_PUBKEY` în sursa NOUĂ de agent, iar
            # substituţia e fail-closed: dacă linia şi-a schimbat forma într-o versiune nouă,
            # ridică. Fără prinderea asta, excepţia urca în handler-ul de `hello` al agentului
            # — adică o refactorizare a lui ptyd.py ar fi rupt conectarea agenţilor la TOATE
            # instanţele cu cheie proprie, nu doar auto-update-ul lor.
            log.error("cannot re-sign the agent with the deployment key: %s "
                      "(does the new source have a substitutable UPDATE_PUBKEY?) — auto-update stopped", e)
            return None
        return base64.b64encode(sub).decode(), sig_b64
    if not expected.get("sig"):
        return None                          # canal oficial fără semnătură → nu împingem nesemnat
    return base64.b64encode(src_bytes).decode(), expected["sig"]


# Listă ALBĂ de coduri de refuz: cele emise de agent/ptyd.py la `update` plus cele ale
# gateway-ului. Un agent compromis alege liber `code`/`msg`, iar înainte hint-ul se alegea prin
# substring („downgrade" oriunde în text) — un cod inventat punea în UI şi în email „gateway-ul
# serveşte o versiune MAI VECHE", adică îl învăţa pe operator să NU facă upgrade (audit
# 2026-10-04). Cod necunoscut → hint generic; textul brut ajunge mai departe doar prin _agent_text.
_REFUSAL_HINTS = {
    "update_unsigned": ("the agent has a different public key embedded (it was enrolled before the "
                        "deployment key was generated) — reinstall the agent on that host"),
    "update_downgrade": "the gateway is serving an OLDER version than the one on the host (anti-rollback)",
    "update_badcode": ("the new agent failed its self-test on the host (syntax/probe) — "
                       "see ~/.webterm/ptyd.log"),
    "update_badversion": ("the agent could not parse `AGENT_VERSION = <n>` in the new file and refused "
                          "it (anti-rollback needs it) — the gateway's agent/ptyd.py is malformed"),
    "signature_missing": ("the image has no agent/ptyd.py.sig — use an official image or sign it with "
                          "scripts/sign-agent.py"),
    "gateway_badversion": ("agent/ptyd.py on the gateway has no parsable `AGENT_VERSION = <n>` line — "
                           "no update is pushed until it is fixed"),
}
_ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")   # secvenţe CSI întregi (culoare, clear…)
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")              # ce rămâne: C0/C1, CR/LF, ESC orfan


def _agent_text(v, limit: int = 200) -> str:
    """Text venit de la agent spre UI/email/jurnal: fără secvenţe ANSI şi fără caractere de
    control (o culoare sau un CR într-un log/mail ascunde ce urmează), mărginit. Întâi CSI-urile
    întregi — scoţând doar ESC-ul ar rămâne `[2J` lipit de cod. Gol dacă nu e şir."""
    if not isinstance(v, str):
        return ""
    return _CTRL_RE.sub("", _ANSI_CSI_RE.sub("", v))[:limit].strip()


def _refusal_code(code: str) -> str:
    """Codul de refuz pentru sistemul extern (webhook `agent.update_failed`): doar din lista albă;
    un cod ales de un agent compromis devine `unknown`, nu text liber în payload."""
    return code if code in _REFUSAL_HINTS else "unknown"


def _refusal_hint(code: str) -> str:
    """Traduce codul de refuz în ce trebuie să facă omul — un cod fără remediu e zgomot.
    Doar coduri din lista albă; orice altceva primeşte sfatul generic."""
    return _REFUSAL_HINTS.get(code, "see ~/.webterm/ptyd.log on the host")


async def _update_host_name(host_id) -> str:
    """3.9 (§6.2): `update_refused` poartă numele hostului ca argument tipat; "" dacă nu se poate citi."""
    try:
        r = await db.fetchone("SELECT name FROM hosts WHERE id=?", host_id)
        return (r["name"] or "") if r else ""
    except Exception:                       # noqa: BLE001
        return ""


# INV-09 (docs/design/INVARIANTS.md): agentul are versiune proprie, semnată; orice edit în ptyd.py = bump + re-semnare + flota.
async def maybe_upgrade_agent(conn: AgentConnection) -> None:
    expected = agent_expected()
    if conn.agent_version is None:
        return
    if expected["version"] is None:
        # Sursa există, dar `AGENT_VERSION` nu se parsează cu regexul strict (partajat cu agentul).
        # Nu împingem: agentul ar refuza oricum (fail-closed, `update_badversion`), iar fără
        # versiune nici noi nu ştim dacă e upgrade sau downgrade. Înainte se întorcea tăcut
        # („unknown") şi flota rămânea pe vechi fără nicio urmă. Marcăm hostul ca la
        # `signature_missing` — vizibil în UI şi în jurnal, O DATĂ, nu la fiecare hello.
        if expected.get("source") and update_blocked.get(conn.host_id) != "gateway_badversion":
            update_blocked[conn.host_id] = "gateway_badversion"
            await db.execute("UPDATE hosts SET update_blocked=? WHERE id=?",
                             "gateway_badversion", conn.host_id)
            log.error("host %s: agent/ptyd.py on the gateway has no parsable `AGENT_VERSION = <n>` "
                      "line — refusing to push an update whose version cannot be checked",
                      conn.host_id)
            await record_agent_event(conn.host_id, "update_refused", reason="gateway_badversion",
                                     detail=_refusal_hint("gateway_badversion"))
            await inthook.agent_update_failed(conn.host_id, conn.agent_version, None, "gateway_badversion")
        return
    if conn.agent_version >= expected["version"]:
        # agentul e la zi → orice motiv de blocare vechi e caduc; altfel rămâne lipicios în DB
        if update_blocked.pop(conn.host_id, None) is not None or True:
            await db.execute(
                "UPDATE hosts SET update_blocked=NULL WHERE id=? AND update_blocked IS NOT NULL",
                conn.host_id)
        return
    payload = _agent_update_payload(expected)
    if payload is None:
        if signing.key_exists() and not signing.is_loaded():
            log.info("host %s: an update is available but the fleet signing key is LOCKED — "
                     "unlock it in the UI so agents can update", conn.host_id)
        else:
            log.error("host %s: update available but agent/ptyd.py.sig is missing — "
                      "refusing to push an unsigned update (run scripts/sign-agent.py)",
                      conn.host_id)
            # Cod stabil, nu propoziţie: agentul trimite deja coduri (`update_unsigned`,
            # `update_downgrade`, `update_badcode`), dar aici scriam engleză curgătoare, iar
            # clientul alegea sfatul potrivit cu un regex peste ea. Acelaşi tipar a rupt deja
            # dezinstalarea şi recuperarea unui host offline: un text care se traduce mută
            # decizia sub picioarele codului care îl citeşte.
            await db.execute("UPDATE hosts SET update_blocked=? WHERE id=?",
                             "signature_missing", conn.host_id)
            email_alerts.notify_update_refused(
                conn.host_id, "signature missing",
                "the image has no agent/ptyd.py.sig — the gateway refuses (correctly) to push "
                "unsigned code; use an official image or sign it with scripts/sign-agent.py",
                host_name=await _update_host_name(conn.host_id))
            await inthook.agent_update_failed(conn.host_id, conn.agent_version, expected["version"],
                                              "signature_missing")
        return
    content_b64, sig_b64 = payload
    log.info("host %s: agent v%s < v%s, pushing signed update",
             conn.host_id, conn.agent_version, expected["version"])
    await record_agent_event(conn.host_id, "update_pushed",
                             detail="v%s → v%s" % (conn.agent_version, expected["version"]))
    try:
        resp = await conn.request("update", content_b64=content_b64, sig_b64=sig_b64)
        if not resp.get("ok") and not resp.get("deferred"):
            # Refuz explicit al agentului. NU-l înghiţim: fără semnal, flota rămâne pe o
            # versiune veche şi nimeni nu află de ce.
            # şir de la agent: fără caractere de control, mărginit (codul scurt, mesajul ≤200)
            code = _agent_text(resp.get("code"), 64) or _agent_text(resp.get("msg")) or "unknown"
            hint = _refusal_hint(code)
            update_blocked[conn.host_id] = code
            await db.execute("UPDATE hosts SET update_blocked=? WHERE id=?", code, conn.host_id)
            log.error("host %s: the agent REFUSED the update (%s)", conn.host_id, code)
            await record_agent_event(conn.host_id, "update_refused", reason=code, detail=hint)
            email_alerts.notify_update_refused(conn.host_id, code, hint,
                                               host_name=await _update_host_name(conn.host_id))
            await inthook.agent_update_failed(conn.host_id, conn.agent_version, expected["version"],
                                              _refusal_code(code))
            return
        # NECONDIŢIONAT, nu gardat de dict-ul din memorie: orice upgrade reporneşte
        # gateway-ul, deci dict-ul e garantat gol exact când fix-ul ajunge la agent. Gardat,
        # motivul rămânea în DB pe viaţă, iar UI-ul şi upgrade.sh raportau „update blocat"
        # după ce problema fusese rezolvată. Semnalat independent de doi auditori.
        update_blocked.pop(conn.host_id, None)
        await db.execute("UPDATE hosts SET update_blocked=NULL WHERE id=?", conn.host_id)
        if resp.get("deferred"):
            pending_updates[conn.host_id] = True
            log.info("host %s: update deferred until sessions end", conn.host_id)
            await record_agent_event(conn.host_id, "update_deferred",
                                     detail="applied when the sessions close")
    except (AgentGone, asyncio.TimeoutError):
        pass


async def force_update_agent(host_id: int) -> dict:
    """User-requested update/restart: the agent re-execs immediately; tmux
    sessions survive and are re-adopted by the new process. Returns whether
    the agent applied it now or deferred (old agents that ignore `force`)."""
    conn = sources.get(host_id)
    if not isinstance(conn, AgentConnection):
        raise AgentGone("host offline")
    expected = agent_expected()
    if not expected["source"]:
        raise RuntimeError("agent source missing on gateway")
    if expected["version"] is None:
        # acelaşi fail-closed ca în maybe_upgrade_agent: fără versiune nu împingem nimic
        raise RuntimeError("agent/ptyd.py on the gateway has no parsable `AGENT_VERSION = <n>` line — "
                           "refusing to push an update whose version cannot be checked (anti-rollback)")
    # H2: aceeași cale ca auto-update-ul — substituie UPDATE_PUBKEY + re-semnează cu cheia
    # de deployment. Vechiul cod trimitea sursa+semnătura mentainerului, pe care un agent cu
    # cheie proprie o RESPINGE, iar gateway-ul raporta fals succes (fals-asigurare că un fix
    # de securitate a fost livrat).
    payload = _agent_update_payload(expected)
    if payload is None:
        if signing.key_exists() and not signing.is_loaded():
            raise RuntimeError("the fleet signing key is LOCKED — unlock it from "
                               "Settings → Access & automation to update agents")
        raise RuntimeError("agent/ptyd.py.sig missing — run scripts/sign-agent.py")
    content_b64, sig_b64 = payload
    resp = await conn.request("update", force=True, content_b64=content_b64, sig_b64=sig_b64)
    # agentul poate refuza (semnătură/versiune) — NU raporta succes fals
    if not resp.get("ok"):
        # Calea AUTOMATĂ înregistra refuzul (DB + eveniment + alertă + remediu); calea asta —
        # butonul din UI — arunca doar codul brut şi nu marca hostul. Efectul: „update_unsigned"
        # fără nicio indicaţie ce să faci, iar lista de hosturi rămânea curată, deci problema
        # devenea invizibilă imediat ce închideai dialogul. Ambele căi trebuie să lase aceeaşi urmă.
        code = _agent_text(resp.get("code"), 64) or _agent_text(resp.get("msg")) or "unknown"
        hint = _refusal_hint(code)
        update_blocked[host_id] = code
        await db.execute("UPDATE hosts SET update_blocked=? WHERE id=?", code, host_id)
        await record_agent_event(host_id, "update_refused", reason=code, detail=hint)
        await inthook.agent_update_failed(host_id, conn.agent_version, expected["version"],
                                          _refusal_code(code))
        raise RuntimeError("the agent refused the update (%s)%s" % (code, " — " + hint if hint else ""))
    deferred = bool(resp.get("deferred"))
    if not deferred:
        pending_updates.pop(host_id, None)
    update_blocked.pop(host_id, None)
    await db.execute("UPDATE hosts SET update_blocked=NULL WHERE id=?", host_id)
    return {"deferred": deferred, "agent_version": conn.agent_version}


def clip(v, limit: int = 255):
    """Şir raportat de agent, mărginit. `None` rămâne `None` (COALESCE păstrează valoarea)."""
    return v[:limit] if isinstance(v, str) else None


# ── [agent-python] Agents on a Python older than 3.6 (3.6.9) ──────────────────────────────────────────────
# ptyd.py is "Python 3.6+" but has no runtime check, and it does NOT report its Python version
# (hello/diagnostics carry the OS, not the interpreter — a v59 item). On 3.5 (Ubuntu 16.04,
# Debian 9) it connects and runs terminals, but `with os.scandir(...)` raises AttributeError
# '__enter__' — so every file listing, and with it every upload, fails with an internal error.
# Two signals, no agent change:
#   * confirmed — the agent answered an op with exactly that internal error (the fingerprint);
#   * likely    — its diagnostics report an OS whose python3 is < 3.6 by default.
# Memory only: diagnostics are pushed at every connect, and the fingerprint recurs on first use.
_PY_OLD_OS = re.compile(r"^(?:Ubuntu 1[0-6]\.(?:04|10)|Debian GNU/Linux [5-9](?:\.|\s|$)"
                        r"|Raspbian GNU/Linux [5-9](?:\.|\s|$)|CentOS (?:Linux )?release [56]\b"
                        r"|Red Hat Enterprise Linux (?:Server )?release [56]\b)")
agent_python_old: Dict[int, str] = {}           # host_id → "confirmed" | "likely" | "fine"


def os_has_old_python(os_name) -> bool:
    return isinstance(os_name, str) and bool(_PY_OLD_OS.match(os_name.strip()))


def note_agent_internal(host_id: int, msg: str) -> None:
    # CPython < 3.11 looks up __exit__ first, so 3.5 says "__exit__"; newer wording "__enter__"
    if (msg or "").strip().strip("'\"") in ("__enter__", "__exit__"):
        if agent_python_old.get(host_id) != "confirmed":
            log.warning("host #%s: the agent cannot use os.scandir as a context manager — its "
                        "Python is older than 3.6 (file operations fail)", host_id)
        agent_python_old[host_id] = "confirmed"


def note_fs_ok(host_id: int) -> None:
    """A file listing worked: the interpreter is 3.6+ whatever the OS ships ("fine" = known good,
    so a later diagnostics push does not re-raise the OS-based suspicion)."""
    agent_python_old[host_id] = "fine"


def note_agent_os(host_id: int, diag) -> bool:
    """→ True when the OS suggests a Python < 3.6 and nothing has settled it yet (the caller then
    probes once with fs_list)."""
    sysd = diag.get("system") if isinstance(diag, dict) else None
    os_name = sysd.get("os") if isinstance(sysd, dict) else None
    if agent_python_old.get(host_id) in ("confirmed", "fine"):
        return False
    if os_has_old_python(os_name):
        agent_python_old[host_id] = "likely"
        return True
    agent_python_old.pop(host_id, None)
    return False


DIAG_MAX_BYTES = 256 * 1024   # plafon pe snapshot-ul de diagnostic serializat (S-03)
DIAG_STR_MAX = 4096           # plafon pe un singur şir din snapshot (un câmp uriaş nu-l poate umfla)
DIAG_MAX_DEPTH = 8            # imbricare: un JSON adânc artificial e tot un vector de DoS la parsare
_DIAG_TRUNC = "…[truncated]"


# ── [diagnostics] Agent diagnostics: updates, clock, supervision summaries ────────────────────────

def bound_diagnostics(v, depth: int = 0):
    """Taie şirurile peste DIAG_STR_MAX (cu marcaj vizibil) şi imbricarea peste DIAG_MAX_DEPTH,
    recursiv, fără să schimbe forma: panoul de Diagnostic citeşte aceleaşi chei. Cheile
    dicţionarelor sunt şi ele şiruri de la agent → tăiate la fel."""
    if isinstance(v, str):
        return v if len(v) <= DIAG_STR_MAX else v[:DIAG_STR_MAX] + _DIAG_TRUNC
    if depth >= DIAG_MAX_DEPTH:
        return _DIAG_TRUNC
    if isinstance(v, dict):
        return {(bound_diagnostics(k, depth + 1) if isinstance(k, str) else k):
                bound_diagnostics(x, depth + 1) for k, x in v.items()}
    if isinstance(v, list):
        return [bound_diagnostics(x, depth + 1) for x in v]
    return v


def updates_summary(diag) -> Optional[dict]:
    """{count, security, manager} din `diag["updates"]` (agent v51+), validat: `count` int, nu
    bool (un top-level non-obiect dădea 500 pe toată lista). Calculat O DATĂ la primire şi
    stocat în `hosts.updates_summary`, ca listarea hosturilor (poll la 5 s, per client) să nu
    mai parseze întreg blobul de diagnostic pentru fiecare host."""
    u = diag.get("updates") if isinstance(diag, dict) else None
    if not isinstance(u, dict) or not isinstance(u.get("count"), int) or isinstance(u.get("count"), bool):
        return None
    sec = u.get("security")
    return {"count": u["count"],
            "security": sec if isinstance(sec, int) and not isinstance(sec, bool) else None,
            "manager": clip(u.get("manager"), 32)}


# 3.6.8 (System health): the agent's clock, WITHOUT an agent change — every diagnostics snapshot
# already carries `collected_at` (the agent's time.time() when it collected it), and it is sent
# right after collection. host_id → (skew seconds, agent ahead > 0; received at). In memory only:
# it is refreshed hourly per host and means nothing after a restart.
agent_clock: dict = {}
AGENT_CLOCK_MAX_HOSTS = 10000


def _note_agent_clock(host_id, collected_at) -> None:
    if isinstance(collected_at, bool) or not isinstance(collected_at, (int, float)):
        return
    now = time.time()
    skew = float(collected_at) - now
    if skew != skew or abs(skew) > 10 * 365 * 86400:      # NaN / absurd → ignore
        return
    if host_id not in agent_clock and len(agent_clock) >= AGENT_CLOCK_MAX_HOSTS:
        return
    agent_clock[host_id] = (round(skew, 1), now)


SUPERVISION_MODES = ("systemd", "cron", "none")


def supervision_summary(diag) -> Optional[dict]:
    """{mode, linger, boot[, scope][, watchdog]} din `diag["supervision"]` (agent v57+): porneşte
    agentul singur după un reboot? Listă ALBĂ de chei şi valori, ca la `updates_summary` — vine de
    la agent şi ajunge în fiecare răspuns de listare. None = agent mai vechi / formă invalidă.
    Stocat în `hosts.supervision_summary` la primire (şi direct din răspunsul op-ului `autostart`)."""
    s = diag.get("supervision") if isinstance(diag, dict) else None
    if not isinstance(s, dict) or s.get("mode") not in SUPERVISION_MODES:
        return None
    if not isinstance(s.get("boot"), bool) or not isinstance(s.get("linger"), bool):
        return None
    out = {"mode": s["mode"], "linger": s["linger"], "boot": s["boot"]}
    if s.get("scope") in ("user", "system"):
        out["scope"] = s["scope"]
    if isinstance(s.get("watchdog"), bool):
        out["watchdog"] = s["watchdog"]
    return out


# ── [reconcile] Reconcile agent sessions on (re)connect ───────────────────────────────────────────

def _agent_number(value, default=None):
    return value if type(value) in (float, int) and 0 <= value <= 2**53 - 1 else default


def _agent_int(value, default=None, maximum=2**31 - 1):
    return value if type(value) is int and 0 <= value <= maximum else default


async def reconcile(conn: AgentConnection, msg: dict) -> None:
    conn.epoch = clip(msg.get("epoch"))
    conn.backend = msg.get("backend") if msg.get("backend") in ("tmux", "pty") else None
    conn.agent_version = _agent_int(msg.get("agent_version"))
    # 3.7.0: serialul certificatului de client pe care agentul ÎL ARE instalat (edgemtls.provision_hook)
    ms = msg.get("mtls_serial")
    conn.mtls_reported = ms if isinstance(ms, str) and len(ms) <= 64 else None
    if msg.get("metrics"):
        # Mărginit: agentul trimite şase numere, dar un host compromis poate trimite orice, iar
        # dicţionarul ăsta ajunge în FIECARE răspuns de host-detail către browser. Păstrăm doar
        # cheile pe care le înţelegem şi doar dacă sunt numere — restul se aruncă tăcut.
        # Listă ALBĂ, plafon de număr şi doar valori finite. Varianta dinainte spunea în
        # comentariu „doar cheile pe care le înţelegem", dar accepta orice cheie ≤32 de
        # caractere cu valoare numerică: 50 000 de chei treceau, ~819 KB, în fiecare răspuns de
        # host-detail. Iar `json.loads` acceptă literalul `Infinity` de pe fir, în timp ce
        # `JSONResponse` refuză să-l serializeze — deci un agent care trimite `inf` transforma
        # `GET /api/hosts/{id}` în 500 până când se cuminţea. Un host compromis nu trebuie să
        # poată strica pagina hostului.
        raw = msg["metrics"] if isinstance(msg.get("metrics"), dict) else {}
        conn.metrics = {
            k: v for k, v in list(raw.items())[:64]
            if k in METRIC_KEYS and _agent_number(v) is not None}
        # alerte pe praguri (CPU/RAM/disc) — evaluare la fiecare heartbeat;
        # trimiterea e best-effort și throttled în email_alerts. Pragurile sunt
        # cache-uite, iar numele hostului e memoizat pe conn → zero query-uri DB
        # pe calea fierbinte (un agent compromis nu mai poate amplifica floodul).
        try:
            thresholds = await email_alerts.load_thresholds()
            if conn.host_name is None:
                row = await db.fetchone("SELECT name FROM hosts WHERE id=?", conn.host_id)
                conn.host_name = row["name"] if row else str(conn.host_id)
            email_alerts.check_metrics(conn.host_id, conn.host_name, conn.metrics, thresholds)
        except Exception as e:                       # nicio alertă nu merită un heartbeat pierdut
            log.debug("threshold check failed for host %s: %s", conn.host_id, e)
    expected_v = agent_expected()["version"]
    if expected_v and (conn.agent_version or 0) >= expected_v:
        pending_updates.pop(conn.host_id, None)
    # tăiate: se scriu în `hosts` şi se întorc la fiecare listare; un agent compromis putea
    # umfla rândul şi fiecare răspuns cu şiruri de orice lungime. `or None`: un hostname gol nu
    # suprascrie (COALESCE păstrează) şi nu declanşează adopţia de nume de mai jos.
    hn = clip(msg.get("hostname")) or None
    au = clip(msg.get("user")) or None
    # Hostname-ul şi userul raportate ajung într-o comandă `ssh` şi în `~/.ssh/config` pe ALT host
    # (chei de deploy): un agent compromis nu le poate face opţiuni (`-oProxyCommand=…`) sau
    # directive (rând nou). Invalid = ignorat (COALESCE păstrează valoarea veche), cu urmă în log.
    if hn is not None and not netnames.valid_host(hn):
        log.warning("host %s: ignoring an invalid reported hostname %r", conn.host_id, hn[:64])
        hn = None
    if au is not None and not netnames.valid_user(au):
        log.warning("host %s: ignoring an invalid reported user %r", conn.host_id, au[:64])
        au = None
    # INV-01 (docs/design/INVARIANTS.md): un secret stocat (parola de provisioning prin SSH) aparţine
    # ţintei `hostname` pentru care a fost dat; agentul nu o poate muta raportând alt nume — un
    # rând cu credenţial îşi păstrează hostname-ul (schimbarea trece doar prin PATCH, cu _retargets).
    await db.execute(
        "UPDATE hosts SET agent_version=?, backend=?, last_heartbeat=?,"
        " hostname=CASE WHEN credential_encrypted IS NOT NULL AND COALESCE(hostname, '') <> ''"
        " THEN hostname ELSE COALESCE(?, hostname) END,"
        " agent_user=COALESCE(?, agent_user),"
        # host auto-înrolat printr-un token de grup (name_auto=1): la primul hostname raportat
        # adoptăm numele ŞI stingem flagul, deci o redenumire ulterioară din UI rămâne.
        " name = CASE WHEN name_auto=1 AND ? IS NOT NULL THEN ? ELSE name END,"
        " name_auto = CASE WHEN name_auto=1 AND ? IS NOT NULL THEN 0 ELSE name_auto END"
        " WHERE id=?",
        conn.agent_version, conn.backend, time.time(),
        hn, au,
        hn, hn, hn, conn.host_id)

    reported = {s["sid"]: s for s in msg.get("sessions", [])}
    # includem și 'lost': o sesiune tmux SUPRAVIEȚUIEȘTE restartului de agent, deci
    # una marcată 'lost' (agent picat / reaper) trebuie readusă la 'live' dacă agentul
    # o re-adoptă (o raportează vie). Fără asta ar rămâne 'lost' permanent, deși e vie.
    # ATENŢIE la `kind`: agentul raportează DOAR sesiunile lui de shell (pty/tmux). Sesiunile
    # bastion-telnet şi seriale trăiesc pe GATEWAY, în `session_sources` — nu apar niciodată în
    # lista lui. Fără filtrul ăsta, primul heartbeat le marca `lost („gone_from_agent")` şi le
    # dărâma hub-ul, deşi erau vii: adică bastionul telnet şi consola serială se rupeau singure
    # în ≤30s de la deschidere. `sweep_stale_sessions` şi `reconcile_telnet_on_start` filtrau
    # corect; doar aici lipsea. Prins prin rulare de auditul intern (2026-08-06).
    rows = await db.fetchall(
        "SELECT * FROM sessions WHERE host_id=? AND state IN ('creating','live','lost')"
        " AND (kind IS NULL OR kind='shell')",
        conn.host_id)

    for row in rows:
        info = reported.pop(row["id"], None)
        if info is None:
            if row["state"] == "live":
                hub = get_or_create_hub(row)
                await hub.mark_lost("gone_from_agent")
            elif row["state"] == "creating" and time.time() - (row["created"] or 0) > 60:
                # 'creating' vechi pe care agentul nu-l raportează = create eșuat/pierdut
                # (ex. restart de gateway fix în timpul create). Fără asta rămânea fantomă
                # permanentă, neștergibilă (delete refuză cu 409). Îl închidem.
                await db.execute(
                    "UPDATE sessions SET state='closed', closed_at=?, close_reason='create-failed'"
                    " WHERE id=?", time.time(), row["id"])
            # 'lost' neraportat: rămâne (reconectabil / reaper)
            continue
        # `alive` ABSENT nu înseamnă „a murit". `info["alive"]` ridica KeyError pe un raport
        # malformat; înlocuirea cu `.get()` a făcut ca lipsa câmpului să dea `None`, adică falsy,
        # adică exact ramura de închidere: `on_exit` + `reap`, care omoară şi sesiunea tmux REALĂ
        # de pe host. Un câmp lipsă dintr-un mesaj trunchiat sau dintr-un drift de protocol
        # devenea o comandă de închidere. Toleranţa mutase problema din „excepţie" în „pierdere
        # tăcută de date". Absent = nu ştim = nu atingem nimic.
        alive = info.get("alive")
        if alive is None:
            continue
        if not alive:
            hub = get_or_create_hub(row)
            # drain any output still in the agent ring, then close
            await hub.ensure_attached(conn)
            await hub.wait_replay_end()
            await hub.on_exit(_agent_int(info.get("exit_status")), _agent_int(info.get("exit_signal"), maximum=255))
            continue
        if row["state"] in ("creating", "lost"):
            # 're-adoptată': readu-o la viață (curăță și motivul de închidere)
            await db.execute(
                "UPDATE sessions SET state='live', closed_at=NULL, close_reason=NULL,"
                " exit_status=NULL WHERE id=?", row["id"])
        hub = get_or_create_hub(row)
        await hub.ensure_attached(conn)

    # sessions living on the agent that the DB does not know (e.g. gateway DB
    # reset, or tmux sessions surviving a host-side mishap): adopt them
    # Plafon la ADOPŢIE, nu doar la creare. Comentariul de la `MAX_SESSIONS_HINT` spunea că
    # limita „e impusă de agent, nu e sursa de adevăr" — exact garanţia pe care un agent
    # COMPROMIS o ignoră. Un singur heartbeat cu 3000 de sid-uri uuid4 valide producea 3000 de
    # rânduri în DB şi 6000 de fişiere deschise (`.out` + `.cast` se creează în
    # `SessionHub.__init__`, înainte de orice octet de output), repetabil la fiecare heartbeat
    # cu sid-uri noi, până se umple discul. Rezultatul nu e „hostul ăla e stricat", ci gateway
    # jos şi toată flota inaccesibilă — cel mai bun raport efort/pagubă pe care îl are un host
    # compromis. Reprodus de un audit extern.
    adopted_room = MAX_SESSIONS_HINT - (await db.fetchone(
        "SELECT COUNT(*) AS c FROM sessions WHERE host_id=? AND state IN ('live','creating')",
        conn.host_id))["c"]
    budget = await db.fetchone(
        "SELECT COUNT(*) AS retained, COUNT(CASE WHEN adopted_at>? THEN 1 END) AS recent "
        "FROM sessions WHERE host_id=? AND adopted_at IS NOT NULL", time.time() - 3600, conn.host_id)
    adopted_room = min(adopted_room, MAX_SESSIONS_HINT - budget["recent"],
                       2 * MAX_SESSIONS_HINT - budget["retained"])
    refused = 0
    # Sid-urile pe care le ştim deja, într-o singură interogare. Înainte era un
    # `SELECT ... WHERE id=?` per sesiune raportată, adică N round-trip-uri la DB pentru un
    # agent care raportează N sesiuni — exact pârghia pe care o are un host compromis.
    # Doar ale HOSTULUI ăstuia. `SELECT id FROM sessions` încărca fiecare sesiune din instanţă
    # la fiecare heartbeat al fiecărui host, iar rândurile se păstrează pentru totdeauna
    # („istoricul e util") — deci setul creştea nemărginit pe viaţa instalării. Reparând N
    # round-trip-uri, introdusesem un scan complet de tabel. Sid-urile sunt uuid4, deci o
    # sesiune a altui host n-are cum să se potrivească.
    known = {r["id"] for r in await db.fetchall(
        "SELECT id FROM sessions WHERE host_id=?", conn.host_id)}
    for sid, info in reported.items():
        # a malicious agent could report a crafted sid; only adopt real ones
        # (uuid4 hex) so it can never become a filesystem path outside the dir
        if not valid_sid(sid):
            continue
        # Aceeaşi grijă la adopţie: un raport fără `alive` nu justifică nici adoptarea, nici
        # un `reap`. Aici `info["alive"]` ridica KeyError şi rupea tot ciclul de reconciliere.
        if info.get("alive") is None:
            continue
        if not info["alive"]:
            try:
                await conn.request("reap", sid=sid)
            except (AgentGone, asyncio.TimeoutError):
                pass
            continue
        if sid in known:
            continue  # belongs to another state; leave alone
        # Plafonul se aplică DOAR sesiunilor cu adevărat noi. Verificarea stătea înaintea celei
        # de existenţă, ca să nu plătim o interogare pentru fiecare din cele 3000 de sid-uri ale
        # unui agent ostil — dar aşa o sesiune pe care o ştiam deja se număra drept „refuzată",
        # iar un host legitim ajuns la plafon ar fi produs alerte false la fiecare heartbeat.
        # `known` rezolvă ambele: o singură interogare în loc de N, şi ordinea corectă.
        if adopted_room <= 0:
            refused += 1
            continue
        # `known` are doar sid-urile ACESTUI host. Un sid care există deja pe ALT host (aceeaşi
        # maşină înrolată de două ori — serverul tmux a supravieţuit, agentul nou raportează
        # sesiunile celui vechi) dădea IntegrityError pe cheia primară: excepţia rupea TOT ciclul
        # de reconciliere, la fiecare heartbeat (restul adopţiilor, `maybe_upgrade_agent` la
        # hello). Nu-l adoptăm — o sesiune nu trece niciodată de la un host la altul — şi mergem
        # mai departe. Locul din plafon se consumă DOAR de o adopţie reală: altfel sid-urile
        # hostului vechi ar fi împins afară sesiunile noi ale acestuia (+ un `adoption_refused` fals).
        # Autorul unei sesiuni adoptate nu e cunoscut (a pornit-o altcineva / altă instanţă):
        # created_by_id rămâne NULL (rând „vechi"). Pentru cwd (sessctl.require_cwd_access) NULL nu
        # e „a ta": cere session.watch — nu inventăm un autor ca să-l deschidem cuiva.
        await db.execute(
            "INSERT OR IGNORE INTO sessions(id, host_id, title, state, adopted_at, created, rows, cols)"
            " VALUES(?,?,?,?,?,?,?,?)",
            sid, conn.host_id, "Adopted session", "live", time.time(),
            _agent_number(info.get("created"), time.time()), _agent_int(info.get("rows"), 24, 65535),
            _agent_int(info.get("cols"), 80, 65535))
        row = await db.fetchone("SELECT * FROM sessions WHERE id=? AND host_id=?", sid, conn.host_id)
        if row is None:
            continue
        adopted_room -= 1
        hub = get_or_create_hub(row)
        await hub.ensure_attached(conn)

    if refused:
        # Vizibil, nu tăcut: un agent care raportează mai multe sesiuni decât poate avea ori e
        # stricat, ori minte. În ambele cazuri operatorul trebuie să afle, iar `agent_events`
        # e locul unde se uită deja când un host se poartă ciudat.
        log.warning("host %s reported %d sessions over the cap of %d — refused to adopt them",
                    conn.host_id, refused, MAX_SESSIONS_HINT)
        await record_agent_event(conn.host_id, "adoption_refused",
                                 reason="over session cap",
                                 detail="%d session(s) beyond %d" % (refused, MAX_SESSIONS_HINT))

    if msg.get("event") == "hello":
        await maybe_upgrade_agent(conn)
        # 3.7.0: alte module care vor să reacţioneze la un hello (edgemtls: certificatul de client al
        # agentului) se înregistrează aici; core nu le importă (straturi, tests/import_layers_test.py)
        for hook in list(post_hello_hooks):
            try:
                await hook(conn)
            except Exception:                  # noqa: BLE001 — un cârlig nu strică reconcilierea
                log.exception("post-hello hook failed for host %s", conn.host_id)


post_hello_hooks: list = []


# ---------------------------------------------------------------------------
# Reconciliere de liveness: starea DB ('live') trebuie să corespundă realității
# backendului (agent/telnet viu). Fără asta, sesiuni fantomă rămân 'live' la infinit
# (telnet după restart de gateway, shell de pe hosturi care nu mai revin) — vezi
# docs/design/SESSION-LIFECYCLE.md.
# ---------------------------------------------------------------------------
SESSION_STALE_AFTER = 2 * config.HEARTBEAT_STALE   # host mut atâta (180s) → offline


async def reconcile_telnet_on_start() -> None:
    """La pornirea gateway-ului: sursele care trăiesc DOAR în memoria gateway-ului nu
    supraviețuiesc restartului → orice sesiune 'live'/'creating' pe ele e o fantomă → 'lost'
    (reconectabilă). Acoperă:
      - telnet-bastion (kind='telnet', ForwardTelnetSource);
      - hosturi DIRECTE SSH/telnet (connection_type ssh/telnet, SshSource/TelnetSource în
        `sources`) — socketul lor moare cu procesul vechi.
    Sesiunile de AGENT (connection_type='agent') NU se ating: tmux le supraviețuiește, iar
    reconcile() le readuce 'live' când agentul reconectează. Fără asta, sesiunile directe
    rămâneau 'live' fantomă la infinit (sweep-ul periodic nu le reapează — corect, sunt
    re-dial-abile —, dar la startup sursa lor sigur a dispărut)."""
    # ssh-jump/telnet-jump intră la fel: sursele lor (SshJumpSource / ForwardTelnetSource) trăiesc
    # doar în RAM-ul gateway-ului. telnet-jump e prins oricum de kind='telnet', dar îl listăm
    # explicit pentru claritate; ssh-jump LIPSEA — sesiunile lui rămâneau fantomă 'live' la restart.
    q = ("state IN ('live','creating') AND (kind='telnet' OR host_id IN"
         " (SELECT id FROM hosts WHERE " + conntypes.SQL_NETWORK + "))")
    ghosts = await db.fetchall("SELECT id FROM sessions WHERE " + q)
    if not ghosts:
        return
    await db.execute(
        "UPDATE sessions SET state='lost', close_reason='gateway-restart', closed_at=?"
        " WHERE " + q, time.time())
    log.info("startup: %d ephemeral sessions (telnet/SSH/direct telnet) 'live' → 'lost'"
             " (they do not survive a restart)", len(ghosts))


# ── [sweeps] Periodic sweeps: offline hosts, stale sessions, purge host, idle locks ───────────────

async def _reap_ghost(sid: str, reason: str) -> None:
    """Marchează o sesiune fantomă 'lost' — prin hub dacă are clienți conectați
    (îi notifică), altfel direct în DB."""
    hub = hubs.get(sid)
    if hub:
        await hub.mark_lost(reason)
    else:
        await db.execute(
            "UPDATE sessions SET state='lost', close_reason=?, closed_at=? WHERE id=?",
            reason, time.time(), sid)
    log.info("reaper: session %s → 'lost' (%s)", sid, reason)


def uninstall_marker_credible(uninstalled_at, last_heartbeat) -> bool:
    """Marcajul `uninstalled_at` merită BADGE-ul „agent removed" din UI doar dacă heartbeat-
    urile s-au oprit imediat după el: dezinstalarea reală îşi opreşte daemonul în secunde
    (agent 44), deci ultimul heartbeat cade cel mult la o bătaie după marcaj. Un marcaj
    urmat de heartbeat-uri e PLANTAT (oricine cu shell pe host poate citi tokenul şi lovi
    /agent/uninstalled cât agentul rulează) → fără badge, ca să nu invite ştergerea unui
    host viu. Corelarea se face LA CITIRE, nu prin ştergere pe heartbeat.

    ATENŢIE la ce NU face: nu mai poartă nicio decizie de SECURITATE. Suprimarea alertei de
    offline s-a bazat cândva pe funcţia asta, dar cazul „postează marcajul apoi omoară
    agentul" produce o stare identică cu un uninstall real (heartbeat-urile îngheaţă la
    ~uninstalled_at), deci euristica nu-i putea deosebi — un atacator îşi cumpăra tăcerea
    (audit de securitate 2026-08). Alerta de offline se declanşează acum ÎNTOTDEAUNA; doar
    textul ei se adaptează. Rămâne strict cosmetic: badge-ul cere oricum o acţiune a
    operatorului, iar el primeşte în paralel alerta adaptată care-l îndeamnă să verifice."""
    if not uninstalled_at:
        return False
    return not last_heartbeat or last_heartbeat <= uninstalled_at + 90


# Backstop RAM pentru dedup-ul alertelor de offline (vezi comentariul din sweep). API-ul îl
# goleşte la re-activarea alertelor pe un host, ca re-armarea din DB să nu fie anulată de RAM.
_offline_alerted_ram: set = set()
_offline_sweep_logged: set = set()      # hosturi pentru care eroarea măturării a fost deja scrisă în jurnal


def rearm_offline_alert(host_id: int) -> None:
    """La unmute: uită şi dedup-ul din RAM, nu doar `offline_notified` din DB — altfel un host
    încă offline n-ar re-alerta (backstop-ul l-ar bloca) deşi utilizatorul tocmai a cerut-o."""
    _offline_alerted_ram.discard(host_id)


async def sweep_hosts_offline() -> None:
    """Alertează când un host care raporta a tăcut, şi când revine. Rulat din reaper.

    Aveam alerte pentru lockout, relocare de agent, IP schimbat şi praguri de resurse, dar
    nu şi pentru evenimentul cel mai banal dintr-o flotă: „agentul nu mai răspunde". Semnalat
    de auditul extern (2026-08-06). Sursa de adevăr e `last_heartbeat`, nu prezenţa unui
    obiect în RAM: gateway-ul tocmai repornit n-are conexiuni, dar hosturile sunt vii."""
    now = time.time()
    # 3.9 (EVENT-PUBLISHING.md §7.2): trecerea e numărată pentru snapshot doar după graţia de pornire
    # (HEARTBEAT_STALE de la pornirea procesului); până atunci un host fără heartbeat în procesul ăsta
    # e `unknown`, nu offline
    graced = mqttevents.startup_grace_over()
    try:
        rows = await db.fetchall(
            "SELECT id, name, last_heartbeat, uninstalled_at, alerts_muted, offline_notified, "
            "folder, external_id FROM hosts WHERE " + conntypes.SQL_IS_AGENT)
    except Exception:                       # noqa: BLE001 — observabilitatea nu rupe reaper-ul
        return
    for row in rows:
        try:
            hb = row["last_heartbeat"] or 0
            if not hb:
                continue                    # niciodată conectat: nu e o cădere, e o neînrolare
            silent = now - hb
            muted = bool(row["alerts_muted"])
            # webhook-ul de integrare: trecerile online/offline, independent de alerte şi de mute
            # (sistemul extern vrea starea, nu un incident); după graţia de pornire, ca un gateway
            # abia repornit să nu declare offline hosturi pe care încă nu le-a auzit
            if graced:
                inthook.observe_host(row, silent <= config.HEARTBEAT_STALE)
            # §7.1: observaţia ÎNAINTEA mute-ului şi a dedup-ului de email (un mute nu face absent un rău)
            if not graced and hb < mqttevents.PROCESS_START_WALL:
                mqttevents.observe("host_offline", row["id"], "unknown")
            elif silent > config.HEARTBEAT_STALE:
                mqttevents.observe("host_offline", row["id"], "bad", "warning", muted=muted, since=int(hb),
                                   args={"host_id": int(row["id"]), "host": row["name"] or "",
                                         "reason": "uninstalled" if row["uninstalled_at"] else "silent"})
            else:
                mqttevents.observe("host_offline", row["id"], "good")
            # `offline_notified` = am TRIMIS deja alerta de cădere (deci datorăm una de revenire).
            # Persistat în DB (o repornire de gateway nu re-trimite pentru hosturi tăcute), cu un
            # backstop în RAM: dacă UPDATE-ul de mai jos pică (disc plin, DB blocată — exact regimul
            # în care scrierile eşuează dar citirile merg), setul din RAM previne furtuna de câte o
            # alertă pe host la FIECARE tură de reaper cât ţine avaria (audit 2026-09).
            notified = bool(row["offline_notified"]) or row["id"] in _offline_alerted_ram
            if silent > config.HEARTBEAT_STALE:
                if notified or muted:
                    continue                # deja anunţat, sau alertele sunt oprite pe acest host
                # Alerta NU se suprimă niciodată pe baza marcajului de uninstall — el vine
                # autentificat doar cu tokenul hostului, deci un atacator cu shell l-ar posta
                # şi apoi ar omorî agentul ca să-şi cumpere tăcerea (audit 2026-08). Doar TEXTUL
                # se adaptează: un uninstall raportat schimbă diagnosticele, nu le taie.
                _offline_alerted_ram.add(row["id"])     # ÎNAINTE de trimitere: dedup şi la crash
                email_alerts.notify_host_offline(row["id"], row["name"], silent,
                                                 uninstall_reported=bool(row["uninstalled_at"]))
                await db.execute("UPDATE hosts SET offline_notified=1 WHERE id=?", row["id"])
            elif notified:
                # a revenit şi chiar trimisesem alerta de cădere → închide incidentul o dată
                if not muted:
                    email_alerts.notify_host_online(row["id"], row["name"])
                _offline_alerted_ram.discard(row["id"])
                await db.execute("UPDATE hosts SET offline_notified=0 WHERE id=?", row["id"])
        except Exception:                   # noqa: BLE001 — un host cu probleme nu-i blochează pe ceilalţi
            # …dar nu în tăcere: o eroare care se repetă la fiecare tură pentru acelaşi host însemna
            # că hostul acela nu mai primea nici alertă de cădere, nici de revenire, fără nicio urmă.
            # O dată pe host şi pe proces, ca o avarie persistentă să nu umple jurnalul.
            if row["id"] not in _offline_sweep_logged:
                _offline_sweep_logged.add(row["id"])
                log.exception("offline sweep failed for host %s (logged once)", row["id"])
            continue
    if graced:
        mqttevents.pass_done("host_offline")


async def _mqtt_hosts_authority():
    """host_offline (§6.1): every agent host that ever sent a heartbeat."""
    rows = await db.fetchall("SELECT id FROM hosts WHERE " + conntypes.SQL_IS_AGENT +
                             " AND last_heartbeat IS NOT NULL AND last_heartbeat > 0")
    return [str(r["id"]) for r in rows]


mqttevents.register_authority("host_offline", _mqtt_hosts_authority)


async def sweep_stale_sessions() -> None:
    """Reaper periodic (main._session_reaper). Marchează 'lost' sesiunile 'live' fără
    backend viu:
      - telnet: fără sursă în `session_sources` (pump-ul a murit) → lost
      - shell:  fără AgentConnection vie ȘI host mut de > SESSION_STALE_AFTER → lost
    Sesiunile SERVITE activ (au sursă / host online) nu se ating — `reconcile()` se
    ocupă de moartea tmux când agentul e conectat. Marcarea nu e permanentă dacă a fost
    greșită: `reconcile()` readuce 'lost'→'live' când agentul re-adoptă sesiunea."""
    now = time.time()
    rows = await db.fetchall(
        "SELECT s.id, s.host_id, s.kind, h.last_heartbeat, h.connection_type "
        "FROM sessions s LEFT JOIN hosts h ON h.id=s.host_id "
        "WHERE s.state IN ('live','creating')")
    for row in rows:
        sid, kind = row["id"], (row["kind"] or "shell")
        if kind == "telnet":
            if session_sources.get(sid) is None:
                await _reap_ghost(sid, "telnet-dead")
            continue
        # sursă vie de ORICE tip (agent / SSH direct / telnet direct) = sesiune servită
        # activ → nu o atinge. BUG reparat: verificarea veche `isinstance(...,
        # AgentConnection)` omora sesiunile directe SSH/Telnet vii (SshSource/TelnetSource
        # nu sunt AgentConnection, iar hosturile lor n-au niciodată `last_heartbeat`).
        if source_for(row["host_id"]) is not None:
            continue
        # fără sursă vie: doar hosturile de AGENT au heartbeat semnificativ; le reapăm
        # când e stale. Hosturile SSH/telnet DIRECTE n-au heartbeat și se re-dial-uiesc
        # la reconectarea browserului (api.py) — NU le reapăm pe absența sursei.
        if conntypes.is_agent(row):
            hb = row["last_heartbeat"] or 0
            if now - hb > SESSION_STALE_AFTER:
                await _reap_ghost(sid, "host-offline")


EPHEMERAL_GRACE = 120   # sec: răgaz între crearea unei ţinte efemere şi reaping (create→connect)


class HostHasDependents(Exception):
    """Hostul are ţinte jump PERSISTENTE cuibărite sub el (`via_host_id`); nu-l ştergem,
    altfel copiii rămân cu un `via` spre un rând inexistent (sau, după reutilizarea id-ului,
    spre un host străin) şi dispar din sidebar, care îi randează doar sub părinte."""

    def __init__(self, host_id: int, children: list):
        super().__init__("host %s has %d persistent jump children" % (host_id, len(children)))
        self.host_id = host_id
        self.children = children


_PURGE_MAX_DEPTH = 8    # adâncimea de cuibărire efemeră tolerată (în practică 1)


RETIRED_KEEP = 730 * 86400      # the record of a retired host is kept two years


async def purge_host(host_id: int, *, by: str = "person", _depth: int = 0) -> None:
    """Şterge un host şi TOT ce îl referenţiază — singura cale de ştergere (delete, uninstall,
    reaper-ul efemer trec toate pe aici).

    `hosts.id` e INTEGER PRIMARY KEY fără AUTOINCREMENT, deci id-ul celui mai nou host şters se
    REUTILIZEAZĂ la următorul INSERT (cazul normal al ţintelor „conectează o dată"), iar
    `PRAGMA foreign_keys` e oprit, deci niciun ON DELETE CASCADE nu rulează. Până aici se
    ştergeau doar `connections` + `hosts`: hostul nou moştenea forward-urile (servite prin
    agentul LUI către porturi de pe altă maşină), istoricul de sesiuni, cheia de deploy
    („acest host are deja o cheie") şi evenimentele celui vechi. Cu curăţarea completă,
    reutilizarea id-ului e inofensivă — n-are rost o migrare la AUTOINCREMENT.

    Nu deconectează sursa hostului (apelanţii o fac, cu nuanţele lor — uninstall aşteaptă
    confirmarea agentului) şi presupune că nu mai există sesiuni vii (apelanţii refuză cu 409)."""
    if _depth > _PURGE_MAX_DEPTH:
        raise RuntimeError("jump nesting too deep while purging host %s" % host_id)
    # Copiii jump: cei EFEMERI merg cu părintele (nu-i poate folosi nimeni fără el);
    # cei persistenţi blochează ştergerea — decizia e a operatorului, nu a noastră.
    children = await db.fetchall(
        "SELECT id, ephemeral FROM hosts WHERE via_host_id=? AND id!=?", host_id, host_id)
    persistent = [c["id"] for c in children if not c["ephemeral"]]
    if persistent:
        raise HostHasDependents(host_id, persistent)
    gone = await db.fetchone("SELECT id, name, folder, external_id FROM hosts WHERE id=?", host_id)
    for c in children:
        await purge_host(c["id"], by=by, _depth=_depth + 1)

    # sesiuni: hub-urile rămase (nu ar trebui să fie — doar closed/lost) se demontează, iar
    # transcripturile se ARHIVEAZĂ ca pe calea normală de ştergere (delete_session), nu se lasă
    # orfane pe disc: nicio măturare nu caută fişiere fără rând în DB, deci ar fi rămas pe veci.
    srows = await db.fetchall("SELECT id FROM sessions WHERE host_id=?", host_id)
    for srow in srows:
        sid = srow["id"]
        hub = hubs.get(sid)
        if hub is not None:
            hub.teardown()
        session_sources.pop(sid, None)
        if txhub.active():
            await txhub.archive(sid)          # 3.8: arhivarea e o stare în DB (archived_at)
            continue
        try:
            archive_transcript(sid)
        except ValueError:          # sid invalid în DB (nu se poate forma o cale) — nimic de mutat
            pass
    async with txhub.revoking_many(r["id"] for r in srows):    # 3.8: citirile în curs cad
        await db.execute("DELETE FROM sessions WHERE host_id=?", host_id)
    await prune_split_views()        # panourile de split ale sesiunilor şterse (3.6.12)

    # forward-uri: tunelurile vii cad odată cu sursa (apelantul o deconectează); biletele sunt
    # semnate pe slug, iar slug-ul se poate recicla → bumpăm epoca, exact ca la delete_forward.
    if await db.fetchone("SELECT 1 FROM port_forwards WHERE host_id=? LIMIT 1", host_id):
        await db.execute("DELETE FROM port_forwards WHERE host_id=?", host_id)
        security.bump_forward_epoch()

    # cheile de deploy: NU le ştergem, le DETAŞĂM. Evidenţa trebuie să supravieţuiască hostului
    # (M-6): cheia sursei e încă autorizată pe ţintele ei, iar cheile altora sunt încă în
    # authorized_keys pe maşina ştearsă — rândurile rămase sunt singura urmă că uşile există
    # (listarea face LEFT JOIN pe hosts şi arată „orfan", fără nume). Dar id-ul se reutilizează,
    # deci un rând lăsat pe `host_id`/`target_host_id` pozitiv s-ar lipi de următorul host cu
    # acelaşi id („are deja cheie de deploy", „cheie deployată" pe o maşină care n-a văzut-o).
    # Negăm id-ul: unicitatea (host_id UNIQUE, UNIQUE(key_id,target_host_id)) se păstrează,
    # JOIN-urile pe hosts nu-l mai găsesc (orfan), iar un host nou cu id pozitiv nu-l atinge.
    # O urmă mai veche pentru acelaşi id negativ (ştergere repetată) e înlocuită de cea nouă.
    await db.execute("DELETE FROM ssh_key_deployments WHERE target_host_id=?", -host_id)
    await db.execute("UPDATE ssh_key_deployments SET target_host_id=? WHERE target_host_id=?",
                     -host_id, host_id)
    old_key = await db.fetchone("SELECT id FROM ssh_keys WHERE host_id=?", -host_id)
    if old_key:
        await db.execute("DELETE FROM ssh_key_deployments WHERE key_id=?", old_key["id"])
        await db.execute("DELETE FROM ssh_keys WHERE id=?", old_key["id"])
    await db.execute("UPDATE ssh_keys SET host_id=? WHERE host_id=?", -host_id, host_id)

    await db.execute("DELETE FROM agent_events WHERE host_id=?", host_id)
    await db.execute("DELETE FROM connections WHERE host_id=?", host_id)
    # istoricul de comenzi e un jurnal GLOBAL (audit-lite) cu `host_name` propriu: îl păstrăm,
    # dar rupem legătura pe id ca filtrul „pe host" să nu-l atribuie următorului host cu acelaşi id
    await db.execute("UPDATE command_history SET host_id=NULL WHERE host_id=?", host_id)
    # 3.6 (roluri): id-ul se REUTILIZEAZĂ, deci tot ce acordă acces pe `host:<id>` moare odată cu
    # hostul — altfel o legătură (sau un token plafonat pe host) rămasă s-ar lipi singură de
    # următorul host cu acelaşi id. Rândurile de audit primesc id-ul negat (ca cheile de deploy):
    # rămân în jurnal, dar nu mai sunt atribuite hostului nou.
    async with authz.access_change():       # 3.8: gard înainte de commit (legături pe host)
        await db.execute("DELETE FROM role_bindings WHERE scope_kind='host' AND scope_value=?",
                         str(host_id))
        await db.execute("DELETE FROM api_tokens WHERE scope_kind='host' AND scope_value=?",
                         str(host_id))
        # 3.6.2: şi o mapare SSO pe `host:<id>` — altfel următorul login SSO ar re-crea legătura
        # pe hostul NOU cu acelaşi id
        from . import ssomap
        await ssomap.note_config_host_change(host_id, "deleted")
        await db.execute("DELETE FROM oidc_group_roles WHERE scope_kind='host' AND scope_value=?",
                         str(host_id))
        await db.execute("UPDATE audit_log SET host_id=? WHERE host_id=?", -host_id, host_id)
        security.clear_stepup_for_host(host_id)
        # The record a control plane reads afterwards (`GET /api/integration/hosts/retired`),
        # written with the delete: the id is reused, so its absence proves nothing. Only hosts
        # that have an external id; `by` says whether a token or a person did it, never who.
        # ONE transaction (`db.execute_atomic`): the record is copied from the very row that is
        # deleted, and neither exists without the other. Written apart, a crash between the two
        # would leave proof of a retirement for a host that is still there.
        now = time.time()
        await db.execute_atomic([
            ("DELETE FROM retired_hosts WHERE retired<?", (now - RETIRED_KEEP,)),
            ("INSERT INTO retired_hosts(host_id, external_id, folder, connection_type, retired, by)"
             " SELECT id, external_id, COALESCE(folder, ''), COALESCE(NULLIF(connection_type, ''), ?), ?, ?"
             " FROM hosts WHERE id=? AND COALESCE(external_id, '')<>''",
             (conntypes.AGENT, now, "token" if by == "token" else "person", host_id)),
            ("DELETE FROM hosts WHERE id=?", (host_id,)),
        ])
        authz.bump_epoch()

    if gone is not None:
        inthook.retired(gone)       # webhook-ul de integrare: `host.retired` (doar cu id extern)
    # starea din RAM cheiată pe host_id — ar fi moştenită de hostul următor cu acelaşi id
    pending_updates.pop(host_id, None)
    _offline_sweep_logged.discard(host_id)
    update_blocked.pop(host_id, None)
    replacements.pop(host_id, None)
    _dial_locks.pop(host_id, None)
    _offline_alerted_ram.discard(host_id)
    # 3.9 (§7.2): hostul a ieşit din autoritate; o reîmprospătare începută ACUM îl confirmă plecat,
    # deci dispare din snapshot (revenire prin absenţă) fără să aştepte cele 10 minute
    mqttevents.observe("host_offline", host_id, "gone")


async def prune_split_views() -> int:
    """Split-views (3.6.12): scoate din panouri sesiunile care nu mai există; sub 2 panouri →
    layout-ul dispare. Înainte o făcea GET /api/split-views la fiecare poll (scrieri într-un GET,
    N+1 interogări); acum rulează în reaper şi imediat după ştergerea unei sesiuni / a unui host.
    O singură scanare (tabela e mică: ≤50 rânduri per cont) + interogări IN pe sid-urile referite.
    Când numărul de panouri se schimbă, forma şi dimensiunile revin la implicit (`''`)."""
    rows = await db.fetchall("SELECT id, panes FROM split_views")
    if not rows:
        return 0
    parsed, want = {}, set()
    for r in rows:
        try:
            p = json.loads(r["panes"] or "[]")
        except (TypeError, ValueError):
            p = []
        p = [s for s in p if isinstance(s, str)] if isinstance(p, list) else []
        parsed[r["id"]] = p
        want.update(p)
    alive: Set[str] = set()
    lst = sorted(want)
    for i in range(0, len(lst), 500):
        chunk = lst[i:i + 500]
        alive.update(x["id"] for x in await db.fetchall(
            "SELECT id FROM sessions WHERE id IN (%s)" % ",".join("?" * len(chunk)), *chunk))
    changed = 0
    for r in rows:
        p = parsed[r["id"]]
        keep = [s for s in p if s in alive]
        if len(keep) == len(p) and len(p) >= 2:
            continue
        # Compare-and-swap pe `panes` citit mai sus: un PATCH concurent (utilizatorul a mutat /
        # înlocuit panouri între scanare şi scriere) NU e suprascris cu lista veche, filtrată, şi
        # nici layout-ul lui nou nu e şters. Rândul schimbat e reluat la următorul ciclu al reaper-ului.
        if len(keep) < 2:
            hit = await db.execute_returning(
                "DELETE FROM split_views WHERE id=? AND panes IS ? RETURNING id", r["id"], r["panes"])
        else:
            hit = await db.execute_returning(
                "UPDATE split_views SET panes=?, layout='', sizes='', updated=? WHERE id=? AND panes IS ?"
                " RETURNING id", json.dumps(keep), time.time(), r["id"], r["panes"])
        if hit:
            changed += 1
    return changed


async def sweep_ephemeral_hosts() -> None:
    """Reaper pentru ţintele EFEMERE („conectează o dată", fără salvare): şterge host-urile
    `ephemeral=1` care nu mai au nicio sesiune vie (live/creating) şi au trecut de răgazul de
    pornire. Rulat periodic din main._session_reaper, alături de sweep_stale_sessions (care
    tocmai a marcat 'lost' sesiunile moarte — deci aici nu mai sunt 'live')."""
    now = time.time()
    rows = await db.fetchall(
        "SELECT id, created FROM hosts WHERE ephemeral=1")
    for row in rows:
        hid = row["id"]
        if now - (row["created"] or 0) < EPHEMERAL_GRACE:
            continue                                  # încă în fereastra create→connect
        live = await db.fetchone(
            "SELECT 1 FROM sessions WHERE host_id=? AND state IN ('live','creating') LIMIT 1", hid)
        if live:
            continue                                  # sesiune activă → o păstrăm
        # fără sesiuni vii: rupem orice sursă persistentă (ssh-jump) şi ştergem host + istoricul lui
        src = sources.pop(hid, None)
        if src is not None:
            try:
                await src.disconnect()
            except Exception:       # noqa: BLE001
                pass
        # aceeaşi curăţare completă ca la ştergerea manuală: înainte, `DELETE FROM sessions`
        # direct lăsa transcripturile fiecărui „conectează o dată" orfane pe disc, pentru totdeauna
        try:
            await purge_host(hid)
        except HostHasDependents:
            log.warning("ephemeral host %s has persistent jump children; left in place", hid)
            continue
        log.info("reaped ephemeral host %s (no live sessions)", hid)


async def sweep_idle_locks() -> None:
    """Blochează sesiunile cu idle-lock activ (host require_2fa) care n-au primit input
    de operator de peste `lock_idle` secunde. Rulat periodic din main._idle_lock_sweep.
    Blochează chiar fără clienți conectați — starea e corectă când (re)apare unul."""
    now = time.time()
    for hub in list(hubs.values()):
        if hub.lock_idle and not hub.locked and now - hub.last_interaction > hub.lock_idle:
            await hub.lock()


# INV-04 (docs/design/INVARIANTS.md): lista arată sesiunea 2FA la care contul e atașat deblocat, chiar după fereastra de 5 min.
def attached_unlocked_sids(user_id: int, web_tok_hash: Optional[str]) -> Set[str]:
    """Sesiunile la care contul `user_id` are ACUM un client-owner (autentificat, nu invitat)
    ataşat şi deblocat DIN ACEEAŞI autentificare web (`web_tok_hash` = sha256 al cookie-ului
    cererii), pe un hub deblocat şi deschis. Legat de autentificare, nu de cont: altfel un cookie
    furat, din alt browser, vedea până la 60 min metadatele (titluri OSC live) terminalelor 2FA la
    care victima e ataşată. Fără hash (cerere fără cookie) → nimic (fail-closed). Fereastra de step-up (5 min) glisează doar pe acţiuni sensibile, nu pe
    tastarea în terminal, aşa că lista de sesiuni (`/api/sessions`, citire pasivă) ascundea după
    5 minute exact terminalul pe care omul îl folosea, şi tabul dispărea (3.8.1). Cine e ataşat
    deblocat primeşte deja output-ul live, deci titlul/starea acelei sesiuni nu-i spun nimic în
    plus; restul sesiunilor hostului rămân ascunse. Plafonul de 60 min blochează hub-ul
    (`sweep_stepup_caps`) şi atunci sesiunea iese din nou din listă."""
    out: Set[str] = set()
    if not web_tok_hash:
        return out
    for sid, hub in list(hubs.items()):
        if hub.locked or hub.closed:
            continue
        if any(c.is_owner and c.user_id is not None and c.user_id == user_id and not c.locked
               and getattr(c, "web_tok_hash", None) is not None
               and security.tokens_equal(c.web_tok_hash, web_tok_hash)
               for c in list(hub.clients)):
            out.add(sid)
    return out


# INV-04 (docs/design/INVARIANTS.md): terminalul nu e re-verificat la 5 min (intenționat), dar se blochează la plafonul de 60 min.
async def sweep_stepup_caps() -> None:
    """Plafonul ABSOLUT de step-up pe terminalele 2FA (3.5.13). Un terminal ţinut în uz nu se
    bloca niciodată: idle-lock-ul măsoară doar inactivitatea, iar fereastra de step-up (plafonată
    la STEPUP_WINDOW_MAX) e consultată doar la ataşare. Acum: dacă au trecut STEPUP_WINDOW_MAX
    secunde de la factorul care a autorizat hub-ul şi niciun owner ataşat n-a deschis între timp
    o fereastră nouă, hub-ul se blochează (toţi clienţii, inclusiv invitaţii prin share).
    Procesele rulează mai departe; deblocarea cere factor proaspăt, ca la idle-lock."""
    now = time.time()
    for hub in list(hubs.values()):
        if not hub.stepup_cap or hub.locked or hub.closed:
            continue
        for c in list(hub.clients):
            # 3.6: doar un client care poate SCRIE re-autorizează terminalul (nu un watcher)
            if c.is_owner and c.user_id is not None and getattr(c, "writable", True):
                hub.note_authorized(security.real_factor_opened_at(c.user_id, hub.host_id))
        # authorized_at None pe un hub 2FA deblocat n-ar trebui să apară (ataşarea deblocată îl
        # setează) — fail-closed: tratat ca expirat.
        if hub.authorized_at is None or now - hub.authorized_at >= security.STEPUP_WINDOW_MAX:
            await hub.lock("stepup_max")



def _notify_clients(clients, payload: str) -> None:
    """Anunţul unei schimbări deja APLICATE, trimis în fundal, câte un task per client: un client
    lent (backpressure, lock-ul lui de trimitere) nu ţine pe loc nici apelantul, nici ceilalţi
    clienţi (verificare finală 3.9.1, M1 / L3)."""
    for c in clients:
        bgtasks.spawn(c.send_text(payload), "notify-client")


# INV-04 (docs/design/INVARIANTS.md): pornirea Require 2FA blochează pe loc terminalele deja ataşate la host.
def apply_require_2fa(host_id: int, enabled: bool) -> int:
    """Politica `require_2fa` a hostului tocmai s-a schimbat: hub-urile lui LIVE o primesc ACUM,
    SINCRON, fără niciun `await` — apelantul (`set_require_2fa`) o face sub `REQUIRE_2FA_LOCK`, iar
    anunţurile către browsere pleacă în fundal (`_notify_clients`). Înainte, fiecare hub aştepta
    broadcast-ul către clienţii lui ţinând lock-ul global: un client lent întârzia blocarea celorlalte
    hub-uri, invalidarea copierilor şi a biletelor de forward, şi orice fereastră de parolă de pe alt
    host (verificare finală 3.9.1, M1).

    Pornit (audit 3.9.1, L-1): hub-ul primeşte regimul 2FA (idle-lock, plafon de 60 min), uită
    autorizarea de dinainte şi se blochează cu motivul `2fa_enabled` (overlay-ul spune de ce).
    Oprit: vezi `_relax_hub_2fa`. Procesele rulează mai departe. Întoarce câte hub-uri s-au blocat."""
    n = 0
    for hub in list(hubs.values()):
        if hub.host_id != host_id or hub.closed:
            continue
        if not enabled:
            _relax_hub_2fa(hub)
            continue
        hub.lock_idle = config.IDLE_LOCK_SECS
        hub.stepup_cap = True
        hub.authorized_at = None          # nimic dinainte de 2FA nu autorizează terminalul
        # motiv propriu (verificare 3.9.1, L-c): overlay-ul spune că 2FA tocmai a fost pornit
        if hub.lock_now("2fa_enabled"):
            n += 1
            _notify_clients(list(hub.clients), json.dumps({"type": "locked", "reason": "2fa_enabled"}))
    return n


def _relax_hub_2fa(hub) -> None:
    """Require 2FA oprit: hub-ul nu mai are regim 2FA (fără idle-lock, fără plafon de 60 min, fără
    regula „invitaţii văd doar cu operatorul de faţă"). Nimeni nu e blocat de asta. Un hub deja
    blocat rămâne blocat (se deblochează cu un factor, ca orice blocare); invitaţii blocaţi DOAR de
    absenţa operatorului se deblochează, fiindcă regula aceea nu mai există pe host (verificare
    finală 3.9.1, M6)."""
    hub.lock_idle = 0
    hub.stepup_cap = False
    if hub.locked:
        return
    freed = [c for c in list(hub.clients) if not c.is_owner and c.locked]
    for c in freed:
        c.unlock()
    _notify_clients(freed, json.dumps({"type": "unlocked"}))


# ── [agent] register_agent ────────────────────────────────────────────────────────────────────────

async def register_agent(ws, host_id: int, pinned: bool = False) -> AgentConnection:
    old = sources.get(host_id)
    superseded = old is not None
    if old:
        replacements.setdefault(host_id, []).append(time.time())
        old._stop_reason = "superseded"        # jurnal: deconectat fiindcă a reconectat un agent nou
        # Alarma „shared token" e validă DOAR pe hosturi nepinned. Un host pinned are fence-ul
        # anti-clonă activ: o mașină cu ALT instance-id e refuzată (4409) ÎNAINTE de a ajunge aici,
        # deci un supersede pe un host pinned e ACEEAŞI mașină care se reconectează — dual-WAN sau
        # reconectare rapidă — nu două mașini cu acelaşi token. Fără garda asta, un server cu 2 WAN-uri
        # (redundanţă legitimă) genera alerte false de „conflict".
        if not pinned and host_conflict(host_id):
            log.warning("host %s: repeated agent replacements — two machines "
                        "are probably enrolled with the same host token", host_id)
            await record_agent_event(host_id, "conflict",
                                     detail="repeated agent replacements (shared token?)")
        await old.disconnect()
    conn = AgentConnection(ws, host_id)
    sources[host_id] = conn
    if superseded:
        # La supersede, `_shutdown` al conexiunii vechi rulează pe un tick ULTERIOR — moment în
        # care `sources[host_id]` e deja noua conexiune, deci `was_current` iese False şi
        # `on_detached` NU rulează. Hub-urile rămân `attached=True`, iar reconcile-ul noii
        # conexiuni face `ensure_attached` = no-op → sesiunile vii nu se re-ataşează niciodată:
        # agentul e conectat, dar terminalele deschise îngheaţă. Raportat pe un server cu 2 WAN-uri,
        # unde reconectarea peste celălalt WAN suprascrie conexiunea înainte ca vechea să moară.
        # Detaşăm explicit, ca reconcile-ul noii conexiuni să le re-ataşeze curat pe noua sursă.
        detach_host_hubs(host_id)
    return conn


# ---------------------------------------------------------------------------
# Session operations used by the REST API
# ---------------------------------------------------------------------------

# ANSI/control sequences stripped when searching transcript text
ANSI_RE = re.compile(
    rb"\x1b(?:\[[0-9;?<=>]*[a-zA-Z@`~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[PX^_][^\x1b]*\x1b\\"
    # secvenţe de 3 octeţi: desemnare de set de caractere `ESC ( B` (tmux o emite des) şi
    # SS3 `ESC O <literă>`. Fără ele, ramura generică `.` mânca doar 2 octeţi şi lăsa
    # litera în text — de-aia apăreau „B"-uri lipite de cuvinte („re-semneazăBRulează").
    rb"|[()*+][A-Za-z0-9]|O[A-Za-z]|.)"
)
# mişcări de cursor pe VERTICALĂ: o aplicaţie pe tot ecranul nu emite „\n", ci sare cu
# cursorul. Convertindu-le în linii noi, textul rezultat păstrează structura vizuală în
# loc să lipească tot într-un şir continuu.
CURSOR_MOVE_RE = re.compile(rb"\x1b\[[0-9;]*[HfABEFd]")
# mişcare pe ORIZONTALĂ: aplicaţiile aliniază coloane sărind cu cursorul, nu cu spaţii.
# Ştergând-o pur şi simplu, cuvintele se lipeau („key.pempython3scripts/..."), deci o
# redăm ca spaţii — câte coloane a sărit, plafonat ca o valoare absurdă să nu umfle textul.
CURSOR_FWD_RE = re.compile(rb"\x1b\[([0-9]*)C")
SEARCH_READ_CAP = 4 * 1024 * 1024      # max bytes read per transcript


# ── [search] Transcript text + search ─────────────────────────────────────────────────────────────

def transcript_text(sid: str, tail_bytes: int = 0) -> str:
    """Transcriptul ca TEXT citibil: fără secvenţe de control, cu CR şi backspace aplicate.

    De ce există: redarea brută a unei sesiuni închise funcţionează pentru un shell, dar nu
    pentru aplicaţii pe tot ecranul (Claude Code, vim, htop) — acelea REPICTEAZĂ acelaşi ecran
    cu poziţionare de cursor, deci sute de KB de redesenări se prăbuşesc într-un singur ecran
    şi pare că „nu există istoric". Aici scoatem ce s-a scris efectiv, în ordine.

    `tail_bytes` > 0 → citim doar coada fişierului (pentru vizualizarea din UI); 0 = tot.
    """
    out_path, _ = transcript_paths(sid)
    try:
        with open(out_path, "rb") as f:
            size = os.fstat(f.fileno()).st_size      # fd-ul deschis: vezi read_tail
            if tail_bytes and size > tail_bytes:
                f.seek(size - tail_bytes)
            raw = f.read()
    except OSError:
        return ""
    return text_of_output(raw)


def text_of_output(raw: bytes) -> str:
    """Transformarea lui `transcript_text` pe octeţii .out deja citiţi (3.8: şi din înregistrarea
    criptată, aceeaşi ieşire pentru aceeaşi istorie)."""
    raw = CURSOR_FWD_RE.sub(lambda m: b" " * min(int(m.group(1) or 1), 200), raw)
    raw = CURSOR_MOVE_RE.sub(b"\n", raw)
    raw = ANSI_RE.sub(b"", raw).replace(b"\r\n", b"\n")
    out = []
    for line in raw.split(b"\n"):
        # CR = „scrie peste linia curentă" (bare de progres, prompturi rescrise): păstrăm
        # ce a rămas vizibil la final, nu concatenarea tuturor versiunilor
        line = line.split(b"\r")[-1]
        if b"\x08" in line:                     # backspace: ştergem caracterul dinainte
            buf = bytearray()
            for ch in line:
                if ch == 0x08:
                    if buf:
                        buf.pop()
                else:
                    buf.append(ch)
            line = bytes(buf)
        out.append(line.decode("utf-8", "replace").rstrip())
    # comprimăm rafalele de linii goale lăsate de redesenări, dar păstrăm o separare
    text, blanks = [], 0
    for line in out:
        if line:
            blanks = 0
            text.append(line)
        elif blanks == 0:
            blanks = 1
            text.append("")
    return "\n".join(text)
SEARCH_TOTAL_CAP = 128 * 1024 * 1024   # max bytes read across ALL transcripts per query
SEARCH_MAX_RESULTS = 20


def search_transcripts(rows, query: str):
    """Runs in a thread: scan session metadata + transcript files for `query`.
    Returns [{id, title, host_id, state, created, snippet, matches}]."""
    needle = query.lower().encode("utf-8", errors="ignore")
    results = []
    total_read = 0
    for row in rows:
        meta_hit = (query.lower() in (row["title"] or "").lower()
                    or query.lower() in (row["note"] or "").lower())
        snippet, count = "", 0
        out_path, _ = transcript_paths(row["id"])
        try:
            # bound total I/O per query: past the budget, only meta (title/note)
            # is searched so one query can't read gigabytes on the thread pool
            if total_read >= SEARCH_TOTAL_CAP:
                raise OSError("search budget exhausted")
            with open(out_path, "rb") as f:
                size = os.fstat(f.fileno()).st_size  # fd-ul deschis: vezi read_tail
                if size > SEARCH_READ_CAP:
                    f.seek(size - SEARCH_READ_CAP)
                chunk = f.read()
                total_read += len(chunk)
            snippet, count = _search_match(chunk, needle)
        except OSError:
            pass
        if meta_hit or count:
            results.append(_search_result(row, snippet, count))
            if len(results) >= SEARCH_MAX_RESULTS:
                break
    return results


def _search_match(chunk: bytes, needle: bytes) -> tuple:
    """(snippet, matches) for `needle` in one transcript tail (3.7 rules, shared with 3.8)."""
    snippet, count = "", 0
    text = ANSI_RE.sub(b"", chunk)
    lower = text.lower()
    pos = lower.find(needle)
    if pos >= 0:
        count = lower.count(needle)
        start = max(0, pos - 60)
        raw = text[start:pos + len(needle) + 60]
        snippet = raw.decode("utf-8", errors="replace")
        snippet = "".join(c if c.isprintable() or c == " " else " " for c in snippet)
        snippet = " ".join(snippet.split())
    return snippet, count


def _search_result(row, snippet: str, count: int) -> dict:
    return {"id": row["id"], "title": row["title"], "host_id": row["host_id"],
            "state": row["state"], "created": row["created"],
            "snippet": snippet, "matches": count}


async def search_transcripts_tx(rows, query: str, principal: str, snap, not_after=None) -> list:
    """`search_transcripts` pe înregistrările criptate (§12.11.2: `tail(sid, out, SEARCH_READ_CAP)`
    per sesiune, SEARCH_TOTAL_CAP numărat pe octeţii decriptaţi; peste buget doar metadate). `snap`
    = contoarele capturate ÎNAINTE de decizia de autorizare a rutei: un sid revocat de atunci
    rămâne doar cu metadate. `not_after(row)` = termenul Access-ului fiecărui sid.
    → [(rezultat, Access-ul sub care s-a citit conţinutul sau None, potrivire doar pe metadate)];
    ruta le trece prin `txhub.search_emit` imediat înainte de emitere (H2)."""
    st = txhub.store()
    needle = query.lower().encode("utf-8", errors="ignore")
    budget = {"used": 0, "results": 0}
    results = []
    for row in rows:
        meta_hit = (query.lower() in (row["title"] or "").lower()
                    or query.lower() in (row["note"] or "").lower())
        snippet, count = "", 0
        acc = txhub.access_since(snap, row["id"], principal, "search",
                                 not_after=not_after(row) if not_after is not None else None)
        if acc is not None and st is not None:
            try:
                chunk = await st.search_tail(row["id"], access=acc, budget=budget)
            except Exception as e:            # noqa: BLE001 — fără conţinut: doar metadatele
                if getattr(e, "reason", "") != "notFound":
                    log.warning("search: recording %s refused: %s", row["id"][:8], e)
                chunk = None
            if chunk is not None:
                snippet, count = await asyncio.to_thread(_search_match, chunk, needle)
        if meta_hit or count:
            results.append((_search_result(row, snippet, count), acc, meta_hit))
            budget["results"] = len(results)
            if len(results) >= SEARCH_MAX_RESULTS:
                break
    return results


# ── [sessions] Create / kill session ──────────────────────────────────────────────────────────────

async def create_session(host_id: int, title: str, rows: int = 24, cols: int = 80,
                         tz: Optional[str] = None, cmd: Optional[str] = None,
                         pw: Optional[str] = None, created_by_id: Optional[int] = None,
                         origin: Optional[str] = None) -> dict:
    source = source_for(host_id)
    if source is None:
        raise AgentGone("host offline")
    sid = new_sid()
    # `created_by_id`/`origin` (3.6.7): when given, they go in WITH the row, so it is never
    # visible — not even while 'creating' — as "everyone's" (created_by_id NULL) or as a plain
    # web session. The certificate-renewal terminal depends on that (only its opener types).
    await db.execute(
        "INSERT INTO sessions(id, host_id, title, state, created, rows, cols, agent_epoch,"
        " created_by_id, origin) VALUES(?,?,?,?,?,?,?,?,?,?)",
        sid, host_id, title, "creating", time.time(), rows, cols, source.epoch,
        created_by_id, origin or "web")
    try:
        # `cmd` (opţional): sesiunea rulează comanda asta în loc de shell-ul de login — folosit
        # pentru „shell în container" (docker exec). Agentul o rulează ÎN tmux, deci persistă şi
        # se re-ataşează la deconectare, ca orice sesiune. Doar calea de agent îl onorează.
        resp = await source.create(sid, rows, cols, "xterm-256color", tz, cmd, pw)
    except Exception:
        # agentul a căzut / timeout FIX în timpul create → rândul rămânea 'creating'
        # pentru totdeauna (delete-ul îl refuză cu 409, reconcile/reaper îl sar). Curăță.
        await db.execute("DELETE FROM sessions WHERE id=?", sid)
        raise
    if not resp.get("ok"):
        await db.execute("DELETE FROM sessions WHERE id=?", sid)
        code = resp.get("code")
        # atingerea plafonului de sesiuni e o condiție NORMALĂ, nu o defecțiune:
        # semnalăm distinct ca API-ul să întoarcă 409 (nu 502 = „gateway crăpat")
        if code == "limit":
            raise SessionLimitReached("host at session limit")
        raise RuntimeError("agent refused: %s" % code)
    await db.execute("UPDATE sessions SET state='live' WHERE id=?", sid)
    row = await db.fetchone("SELECT * FROM sessions WHERE id=?", sid)
    hub = get_or_create_hub(row)
    await hub.ensure_attached(source)
    return {"id": sid}


async def kill_session(sid: str) -> None:
    row = await db.fetchone("SELECT * FROM sessions WHERE id=?", sid)
    if not row:
        raise KeyError(sid)
    source = session_sources.get(sid) or source_for(row["host_id"])
    # Starea `lost` înseamnă „gateway-ul a pierdut evidenţa, dar tmux-ul e probabil VIU pe host"
    # — adică exact cazul în care ai nevoie să opreşti sesiunea. Se ieşea tăcut cu `ok: true`:
    # utilizatorul credea că a terminat un shell (de regulă root), nu-l terminase, iar pe un host
    # cu 2FA făcea şi ceremonia passkey degeaba.
    if row["state"] not in ("live", "creating", "lost"):
        return                                  # deja închisă definitiv: nimic de oprit
    if source is None:
        raise AgentGone("host offline")
    await source.kill(sid)


# ---------------------------------------------------------------------------
# Telnet prin agent (bastion) — sursă PER-SESIUNE peste tunelul TCP al agentului
# ---------------------------------------------------------------------------

# Plafon separat de forward-urile web (cele 64 = MAX_FORWARDS pe agent): sesiunile
# telnet sunt interactive și long-lived, nu vrem ca ele să blocheze accesul web.
MAX_TELNET_SESSIONS = 32
MAX_SERIAL_SESSIONS = 16

# F3 — detecția ferestrei de parolă din output-ul device-ului. Login-ul telnet e
# in-band, deci parola tastată la promptul de parolă ar ajunge în transcript. Când
# device-ul cere parolă, intrăm în redactare până la submit (Enter). Heuristica e
# textuală (portabilă între Cisco/MikroTik/etc.): un prompt care se termină în
# „password:" / „passcode:" / „passphrase:" fără newline după el (așteaptă input).
# Semnal secundar posibil: device a trimis WONT ECHO (echo suprimat) — vezi
# TelnetShim.them_will_echo — dar textul e suficient și mai robust între device-uri.
# `\s*(?::\s*)?$`, nu `\s*:?\s*$`: două `\s*` alăturate făceau potrivirea pătratică pe un şir lung de
# spaţii trimis de echipament (SonarQube S8786, 2026-11-20); aceleaşi prompturi se potrivesc.
_PW_PROMPT = re.compile(rb"(?i)(?:password|passcode|passphrase)\s*(?::\s*)?$")


# ── [telnet] Telnet + serial sources via an agent forward ─────────────────────────────────────────

class ForwardTelnetSource(SessionSource):
    """O sesiune telnet către un device din LAN-ul host-ului, tunelată prin agent.
    Per-SESIUNE (nu per-host): deschide un `ForwardStream` prin `AgentConnection` și
    vorbește telnet peste el (shim IAC — vezi app/telnet.py). Bridge la hub prin
    `sid`, exact ca SshSource/TelnetSource. Fără PTY, fără persistență: dacă tunelul
    cade, sesiunea moare (raw TCP, stateful)."""
    backend = "telnet-fwd"

    def __init__(self, sid, host_id, agent_conn, target_host, target_port, rows, cols):
        self.sid = sid
        self.host_id = host_id
        self._agent = agent_conn
        self._thost = target_host
        self._tport = int(target_port)
        self.epoch = "tnf-" + uuid.uuid4().hex
        self._shim = telnet.TelnetShim(rows=rows, cols=cols)
        self._osc = telnet.OscFilter()   # F5: elimină OSC 133/52 de la device ne-de-încredere
        self._fs = None
        self._task = None
        self._closed = False
        # fereastra de redactare a parolei (Faza 3): setată de pump când device-ul
        # cere parolă; consultată de hub înainte de a scrie input în transcript.
        self.redact_input = False
        self._pw_tail = b""      # coada recentă de output, pt. prompt tăiat între recv-uri

    async def create(self, sid, rows, cols, term, tz=None, cmd=None, pw=None) -> dict:  # cmd/pw: doar agentul le foloseşte
        try:
            self._fs = await self._agent.open_forward(self._thost, self._tport)
        except ForwardBlocked as e:
            return {"ok": False, "code": "blocked_target", "reason": e.reason, "msg": str(e)}
        except ForwardError as e:
            return {"ok": False, "code": "connect", "msg": str(e)}
        except AgentGone:
            return {"ok": False, "code": "offline", "msg": "host offline"}
        self._task = asyncio.create_task(self._pump(sid))
        return {"ok": True}

    async def _pump(self, sid) -> None:
        lost = False
        try:
            while True:
                chunk = await self._fs.read()
                if chunk is None:           # țintă a închis / tunel căzut → EOF
                    # a căzut AGENTUL (tunel), nu device-ul? atunci sesiunea e
                    # reconectabilă (`lost`), nu terminată (`exited`) — vezi reconnect
                    lost = bool(self._fs and self._fs.tunnel_lost)
                    break
                clean = self._shim.receive(chunk)
                resp = self._shim.drain()   # răspunsuri de protocol (IAC) către device
                if resp:
                    await self._fs.write(resp)
                if clean:
                    # F5: scoate OSC 133/52 (spoof de marcaje / clipboard) ÎNAINTE de
                    # transcript și browser — device-ul e ne-de-încredere.
                    clean = self._osc.filter(clean)
                if clean:
                    self._observe_output(clean)   # F3: intră în redactare la promptul de parolă
                    hub = hubs.get(sid)
                    if hub:
                        await hub.on_output(clean)
        except asyncio.CancelledError:
            raise
        except Exception:                   # noqa: BLE001 — orice eroare de transport = EOF
            pass
        finally:
            self._task = None
            self._closed = True
            # pop condiţional: dacă un reconnect a înlocuit deja sursa pentru acest sid, NU-l
            # şterge pe cel nou (altfel pump-ul vechi ar orfana sursa vie şi ar marca hub-ul pierdut).
            if session_sources.get(self.sid) is self:
                session_sources.pop(self.sid, None)
            hub = hubs.get(sid)
            if hub:
                # tunel căzut → `lost` (tab-ul păstrează butonul Reconectează);
                # device-ul a închis → `exited` (sesiune terminată normal)
                if lost:
                    await hub.mark_lost("agent-gone")
                else:
                    await hub.on_exit(0, None)

    async def attach(self, sid, from_offset) -> dict:
        return {"ok": True, "replay_start": from_offset or 0}

    def _observe_output(self, clean: bytes) -> None:
        """F3: pornește redactarea input-ului dacă device-ul afișează un prompt de
        parolă. Ținem o coadă scurtă ca promptul tăiat între două recv-uri să fie tot
        detectat. Un newline nou înseamnă că nu mai suntem la finalul unui prompt de
        parolă (device-ul a mers mai departe), deci ieșim din redactare."""
        self._pw_tail = (self._pw_tail + clean)[-80:]
        # ultima „linie" a output-ului (după ultimul newline) — acolo stă promptul
        line = self._pw_tail.rsplit(b"\n", 1)[-1].rsplit(b"\r", 1)[-1]
        if _PW_PROMPT.search(line):
            self.redact_input = True
        elif b"\n" in clean or b"\r" in clean:
            # output cu linie nouă care NU se termină în prompt de parolă → fereastra
            # s-a închis (ex. „Login incorrect", alt prompt). Fără asta, o redactare
            # rămasă din eroare ar putea persista.
            self.redact_input = False

    async def send_data(self, sid, data: bytes) -> None:
        # F3: submit-ul (Enter) închide fereastra de parolă. Enter-ul curent e tot
        # redactat de hub (l-a citit înainte de a ne chema pe noi), iar linia următoare
        # se înregistrează normal. Resetăm coada ca promptul consumat să nu re-declanșeze.
        if self.redact_input and (b"\r" in data or b"\n" in data):
            self.redact_input = False
            self._pw_tail = b""
        if self._fs and not self._closed:
            try:
                await self._fs.write(self._shim.send(data))
            except Exception:
                pass

    async def resize(self, sid, rows, cols) -> None:
        naws = self._shim.resize(rows, cols)
        if naws and self._fs and not self._closed:
            try:
                await self._fs.write(naws)
            except Exception:
                pass

    async def reap(self, sid) -> None:
        await self.close(sid)

    async def kill(self, sid) -> None:
        await self.close(sid)

    async def close(self, sid=None) -> None:
        if self._closed:
            return
        self._closed = True
        if self._task:
            self._task.cancel()
            self._task = None
        if self._fs:
            try:
                await self._fs.close()
            except Exception:
                pass
        if session_sources.get(self.sid) is self:   # nu clobbera o sursă înlocuită de reconnect
            session_sources.pop(self.sid, None)

    async def disconnect(self) -> None:
        await self.close(self.sid)


class ForwardSerialSource(SessionSource):
    """O consolă serială (RS232/RS485/USB) atașată la host, tunelată prin agent.
    Ca ForwardTelnetSource, dar octeți BRUȚI — fără shim/negociere (serialul n-are
    protocol). Device-ul e ne-de-încredere → păstrăm OscFilter (F5) + redactarea de
    parolă (F3). Dimensiunea NU se propagă (serialul n-are winsize)."""
    backend = "serial-fwd"

    def __init__(self, sid, host_id, agent_conn, device, params):
        self.sid = sid
        self.host_id = host_id
        self._agent = agent_conn
        self._device = device
        self._params = params           # {baud, bits, parity, stop, flow}
        self.epoch = "ser-" + uuid.uuid4().hex
        self._osc = telnet.OscFilter()
        self._fs = None
        self._task = None
        self._closed = False
        self.redact_input = False
        self._pw_tail = b""

    async def create(self, sid, rows, cols, term, tz=None, cmd=None, pw=None) -> dict:  # cmd/pw: doar agentul le foloseşte
        p = self._params
        try:
            self._fs = await self._agent.open_serial(
                self._device, int(p.get("baud", 115200)), int(p.get("bits", 8)),
                p.get("parity", "none"), int(p.get("stop", 1)), p.get("flow", "none"))
        except ForwardError as e:
            return {"ok": False, "code": "open", "msg": str(e)}
        except AgentGone:
            return {"ok": False, "code": "offline", "msg": "host offline"}
        self._task = asyncio.create_task(self._pump(sid))
        return {"ok": True}

    async def _pump(self, sid) -> None:
        lost = False
        try:
            while True:
                chunk = await self._fs.read()
                if chunk is None:
                    lost = bool(self._fs and self._fs.tunnel_lost)
                    break
                clean = self._osc.filter(chunk)   # F5: OSC 133/52 de la device ne-de-încredere
                if clean:
                    self._observe_output(clean)
                    hub = hubs.get(sid)
                    if hub:
                        await hub.on_output(clean)
        except asyncio.CancelledError:
            raise
        except Exception:                         # noqa: BLE001
            pass
        finally:
            self._task = None
            self._closed = True
            # pop condiţional: dacă un reconnect a înlocuit deja sursa pentru acest sid, NU-l
            # şterge pe cel nou (altfel pump-ul vechi ar orfana sursa vie şi ar marca hub-ul pierdut).
            if session_sources.get(self.sid) is self:
                session_sources.pop(self.sid, None)
            hub = hubs.get(sid)
            if hub:
                if lost:
                    await hub.mark_lost("agent-gone")
                else:
                    await hub.on_exit(0, None)

    async def attach(self, sid, from_offset) -> dict:
        return {"ok": True, "replay_start": from_offset or 0}

    def _observe_output(self, clean: bytes) -> None:
        self._pw_tail = (self._pw_tail + clean)[-80:]
        line = self._pw_tail.rsplit(b"\n", 1)[-1].rsplit(b"\r", 1)[-1]
        if _PW_PROMPT.search(line):
            self.redact_input = True
        elif b"\n" in clean or b"\r" in clean:
            self.redact_input = False

    async def send_data(self, sid, data: bytes) -> None:
        if self.redact_input and (b"\r" in data or b"\n" in data):
            self.redact_input = False
            self._pw_tail = b""
        if self._fs and not self._closed:
            try:
                await self._fs.write(data)        # RAW: fără shim
            except Exception:
                pass

    async def resize(self, sid, rows, cols) -> None:
        pass                                      # serialul n-are dimensiune

    async def reap(self, sid) -> None:
        await self.close(sid)

    async def kill(self, sid) -> None:
        await self.close(sid)

    async def close(self, sid=None) -> None:
        if self._closed:
            return
        self._closed = True
        if self._task:
            self._task.cancel()
            self._task = None
        if self._fs:
            try:
                await self._fs.close()
            except Exception:
                pass
        if session_sources.get(self.sid) is self:   # nu clobbera o sursă înlocuită de reconnect
            session_sources.pop(self.sid, None)

    async def disconnect(self) -> None:
        await self.close(self.sid)


async def serial_discover(host_id: int) -> list:
    """Porturile seriale reale de pe host (via agent). AgentGone dacă offline."""
    agent = source_for(host_id)
    if not isinstance(agent, AgentConnection):
        raise AgentGone("host offline")
    return await agent.serial_list()


async def create_serial_session(host_id: int, device: str, params: dict, title: str,
                                rows: int = 24, cols: int = 80,
                                tz: Optional[str] = None, created_by_id: Optional[int] = None) -> dict:
    """Deschide o sesiune de consolă serială pe host. Ridică AgentGone (offline),
    SessionLimitReached (plafon), RuntimeError (device-ul refuză)."""
    agent = source_for(host_id)
    if not isinstance(agent, AgentConnection):
        raise AgentGone("host offline")
    active = sum(1 for s in session_sources.values() if isinstance(s, ForwardSerialSource))
    if active >= MAX_SERIAL_SESSIONS:
        raise SessionLimitReached("serial session limit")
    sid = new_sid()
    src = ForwardSerialSource(sid, host_id, agent, device, params)
    session_sources[sid] = src
    cfg = json.dumps({"device": device, **{k: params.get(k) for k in ("baud", "bits", "parity", "stop", "flow")}})
    await db.execute(
        "INSERT INTO sessions(id, host_id, title, state, created, rows, cols,"
        " agent_epoch, kind, target_host, serial_config, created_by_id, origin)"
        " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        sid, host_id, title, "creating", time.time(), rows, cols, src.epoch, "serial",
        device, cfg, created_by_id, "web")
    row = await db.fetchone("SELECT * FROM sessions WHERE id=?", sid)
    hub = get_or_create_hub(row)
    resp = await src.create(sid, rows, cols, "xterm-256color", tz)
    if not resp.get("ok"):
        hub.teardown()
        session_sources.pop(sid, None)
        await db.execute("DELETE FROM sessions WHERE id=?", sid)
        raise RuntimeError(resp.get("msg") or resp.get("code") or "serial open failed")
    await db.execute("UPDATE sessions SET state='live' WHERE id=?", sid)
    await hub.ensure_attached(src)
    return {"id": sid}


async def create_telnet_session(forward_row, title: str, rows: int = 24,
                                cols: int = 80, tz: Optional[str] = None,
                                created_by_id: Optional[int] = None) -> dict:
    """Deschide o sesiune telnet către ținta unui forward (scheme=telnet), tunelată
    prin agentul host-ului. Ridică AgentGone dacă host-ul e offline, SessionLimitReached
    la plafon, RuntimeError dacă ținta refuză conexiunea."""
    host_id = forward_row["host_id"]
    agent = source_for(host_id)
    if not isinstance(agent, AgentConnection):
        raise AgentGone("host offline")     # bastion telnet cere agentul online
    active = sum(1 for s in session_sources.values()
                 if isinstance(s, ForwardTelnetSource))
    if active >= MAX_TELNET_SESSIONS:
        raise SessionLimitReached("telnet session limit")
    thost, tport = forward_row["target_host"], forward_row["target_port"]
    sid = new_sid()
    src = ForwardTelnetSource(sid, host_id, agent, thost, tport, rows, cols)
    session_sources[sid] = src
    await db.execute(
        "INSERT INTO sessions(id, host_id, title, state, created, rows, cols,"
        " agent_epoch, kind, target_host, target_port, created_by_id, origin)"
        " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        sid, host_id, title, "creating", time.time(), rows, cols, src.epoch, "telnet",
        thost, int(tport), created_by_id, "web")
    # Creăm hub-ul ÎNAINTE de a porni pump-ul: serverul telnet trimite negocierea +
    # promptul instant la connect, iar pump-ul livrează prin `hubs.get(sid)` — dacă
    # hub-ul n-ar exista încă, primul output (ex. „login:") s-ar pierde.
    row = await db.fetchone("SELECT * FROM sessions WHERE id=?", sid)
    hub = get_or_create_hub(row)
    resp = await src.create(sid, rows, cols, "xterm-256color", tz)
    if not resp.get("ok"):
        hub.teardown()
        session_sources.pop(sid, None)
        await db.execute("DELETE FROM sessions WHERE id=?", sid)
        if resp.get("code") == "blocked_target":
            raise ForwardBlocked(resp.get("msg") or "blocked target", resp.get("reason") or "")
        raise RuntimeError(resp.get("msg") or resp.get("code") or "telnet connect failed")
    await db.execute("UPDATE sessions SET state='live' WHERE id=?", sid)
    await hub.ensure_attached(src)
    return {"id": sid}


async def _telnet_agent_for(host_id: int):
    """Agentul prin al cărui tunel merge o sesiune telnet-bastion pentru `host_id`:
      - telnet direct-prin-forward (create_telnet_session): host_id E agentul;
      - telnet-jump salvat: host_id e ţinta, agentul e `via_host_id`.
    Întoarce AgentConnection sau None."""
    direct = source_for(host_id)
    if isinstance(direct, AgentConnection):
        return direct
    # host-ul nu e el însuşi un agent → poate fi un telnet-jump salvat: urmăm via_host_id
    hrow = await db.fetchone("SELECT connection_type, via_host_id FROM hosts WHERE id=?", host_id)
    if hrow and (hrow["connection_type"] or "") == "telnet-jump" and hrow["via_host_id"]:
        via = source_for(hrow["via_host_id"])
        if isinstance(via, AgentConnection):
            return via
    return None


async def create_telnet_jump_session(host_row, title: str, rows: int = 24,
                                     cols: int = 80, tz: Optional[str] = None,
                                     created_by_id: Optional[int] = None) -> dict:
    """Ca `create_telnet_session`, dar ţinta vine dintr-un HOST salvat (connection_type
    'telnet-jump') cuibărit sub agentul `via_host_id`: deschide un ForwardStream prin acel
    agent la hostname:port şi vorbeşte telnet peste el (acelaşi ForwardTelnetSource). Sesiunea
    aparţine host-ului telnet-jump (host_id = id-ul lui), nu agentului — ca sesiunile ssh-jump.
    Ridică AgentGone (agentul offline), SessionLimitReached (plafon), RuntimeError (ţinta refuză)."""
    agent = source_for(host_row["via_host_id"])
    if not isinstance(agent, AgentConnection):
        raise AgentGone("the jump host's agent is offline")
    active = sum(1 for s in session_sources.values()
                 if isinstance(s, ForwardTelnetSource))
    if active >= MAX_TELNET_SESSIONS:
        raise SessionLimitReached("telnet session limit")
    thost, tport = host_row["hostname"], host_row["ssh_port"] or 23
    sid = new_sid()
    src = ForwardTelnetSource(sid, host_row["id"], agent, thost, tport, rows, cols)
    session_sources[sid] = src
    await db.execute(
        "INSERT INTO sessions(id, host_id, title, state, created, rows, cols,"
        " agent_epoch, kind, target_host, target_port, created_by_id, origin)"
        " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        sid, host_row["id"], title, "creating", time.time(), rows, cols, src.epoch, "telnet",
        thost, int(tport), created_by_id, "web")
    # hub ÎNAINTE de pump (primul output „login:" soseşte instant) — ca în create_telnet_session
    row = await db.fetchone("SELECT * FROM sessions WHERE id=?", sid)
    hub = get_or_create_hub(row)
    resp = await src.create(sid, rows, cols, "xterm-256color", tz)
    if not resp.get("ok"):
        hub.teardown()
        session_sources.pop(sid, None)
        await db.execute("DELETE FROM sessions WHERE id=?", sid)
        if resp.get("code") == "blocked_target":
            raise ForwardBlocked(resp.get("msg") or "blocked target", resp.get("reason") or "")
        raise RuntimeError(resp.get("msg") or resp.get("code") or "telnet connect failed")
    await db.execute("UPDATE sessions SET state='live' WHERE id=?", sid)
    await hub.ensure_attached(src)
    return {"id": sid}


async def reconnect_telnet_session(sid: str) -> dict:
    """Reconectează o sesiune telnet-bastion căzută (agentul a picat → `lost`, sau
    device-ul a închis → `exited`): deschide un telnet NOU spre aceeași țintă, pe
    ACELAȘI sid, în același tab, cu transcript continuu (marcaj de reconectare).
    Nu resuscită starea veche a device-ului — telnet e stateful pe socket, aterizezi
    la un prompt nou. Ridică KeyError (necunoscut / nu-i telnet), AgentGone (offline),
    SessionLimitReached, RuntimeError (ținta refuză)."""
    row = await db.fetchone("SELECT * FROM sessions WHERE id=?", sid)
    if not row or row["kind"] != "telnet":
        raise KeyError(sid)
    if row["state"] in ("live", "creating"):
        return {"id": sid}                  # deja activă (alt tab a reconectat)
    thost, tport = row["target_host"], row["target_port"]
    if not thost or not tport:
        raise RuntimeError("unknown target for reconnection")
    host_id = row["host_id"]
    agent = await _telnet_agent_for(host_id)   # direct-forward (host=agent) ori telnet-jump (via)
    if not isinstance(agent, AgentConnection):
        raise AgentGone("host offline")
    active = sum(1 for s in session_sources.values()
                 if isinstance(s, ForwardTelnetSource))
    if active >= MAX_TELNET_SESSIONS:
        raise SessionLimitReached("telnet session limit")
    src = ForwardTelnetSource(sid, host_id, agent, thost, tport, row["rows"], row["cols"])
    session_sources[sid] = src
    hub = get_or_create_hub(row)
    # marcaj vizibil de reconectare în transcript (continuu cu ce era înainte).
    # Sanitizăm `thost` la sink (defense-in-depth): deși e validat la creare, un rând
    # DB vechi ar putea conține ESC/C0 → injecție de secvențe în terminal. Păstrăm
    # doar caractere sigure de hostname.
    safe_host = re.sub(r"[^A-Za-z0-9._:-]", "", str(thost))[:255].encode("ascii", "replace")
    await hub.on_output(
        b"\r\n\x1b[7m[webterm: reconectat la %s:%d]\x1b[0m\r\n" % (safe_host, int(tport)))
    resp = await src.create(sid, row["rows"], row["cols"], "xterm-256color")
    if not resp.get("ok"):
        session_sources.pop(sid, None)
        raise RuntimeError(resp.get("msg") or resp.get("code") or "telnet reconnect failed")
    await db.execute(
        "UPDATE sessions SET state='live', closed_at=NULL, close_reason=NULL,"
        " exit_status=NULL WHERE id=?", sid)
    await hub.ensure_attached(src)
    return {"id": sid}


# ---------------------------------------------------------------------------
# Direct SSH source (gateway dials out to host:22)
# ---------------------------------------------------------------------------

SSH_CONNECT_TIMEOUT = 15
SSH_FWD_IDLE = 300         # conexiune SSH ridicată DOAR pentru forward: teardown după atâtea secunde fără forward/sesiune


# ── [ssh] Host key pinning, TOFU, first contact (HostKeyUnverified) ───────────────────────────────

class HostKeyMismatch(Exception):
    """Amprenta host key-ului diferă de cea pinată — posibil MITM. Poartă AMBELE amprente
    (SHA256:…), ca UI-ul să poată arăta „era X, acum e Y" — un toast fără amprente nu permite
    nicio verificare out-of-band, deci nicio decizie informată (audit UX §6.e1)."""

    def __init__(self, detail: str, old_fp: str = "", new_fp: str = ""):
        super().__init__(detail)
        self.old_fp = old_fp
        self.new_fp = new_fp


class HostKeyUnverified(HostKeyMismatch):
    """PRIMUL contact cu un host SSH cu parolă, fără pin: amprenta trebuie confirmată de om
    ÎNAINTE ca parola să plece (raport de securitate 2026-11, lot 2). TOFU-ul vechi pina ce vedea
    şi autentifica în aceeaşi conexiune, deci un adversar pe drum la primul contact primea parola.
    Subclasă a HostKeyMismatch: fiecare `except` existent o prinde şi refuză (fail-closed)."""


def hostkey_fingerprint(keyline: str) -> str:
    """`SHA256:…` pentru o linie de cheie publică OpenSSH; "" dacă nu se poate decoda."""
    try:
        return asyncssh.import_public_key(keyline).get_fingerprint()
    except Exception:       # noqa: BLE001 — pin corupt/ilizibil → fără amprentă, nu crash
        return ""


class _PinnedHostKeyClient(asyncssh.SSHClient):
    """asyncssh consultă `validate_host_public_key` DOAR când cheia oferită NU e în lista
    de încredere — adică exact în cazul de mismatch. O folosim ca să CAPTURĂM cheia oferită
    (altfel `HostKeyNotVerifiable` spune doar „not trusted", fără cheia nouă), apoi refuzăm.
    Conexiunea rămâne refuzată ÎNAINTE de autentificare: parola nu ajunge la un eventual MITM."""

    _holder: dict = None     # setat de fabrica din `_hostkey_kwargs` (asyncssh instanţiază clientul)

    def validate_host_public_key(self, host, addr, port, key):
        if self._holder is not None:
            self._holder["key"] = key
        return False


def _hostkey_kwargs(host_row) -> tuple:
    """(kwargs de pinning pentru asyncssh.connect, holder) — comun dial_ssh / dial_ssh_jump."""
    holder = {"key": None}
    stored = host_row["known_hosts"]
    kwargs = {}
    if stored:
        # cheie pinată → asyncssh verifică ÎNAINTE de auth (parola nu ajunge la un MITM)
        pub = asyncssh.import_public_key(stored)
        kwargs["known_hosts"] = lambda _h, _a, _p: ([pub], [], [])

        def _factory():
            c = _PinnedHostKeyClient()
            c._holder = holder
            return c
        kwargs["client_factory"] = _factory
    else:
        kwargs["known_hosts"] = None            # TOFU: prima conectare pinează
    return kwargs, holder


# INV-03 (docs/design/INVARIANTS.md): o parolă nu pleacă spre o cheie de host neconfirmată (TOFU doar cu autentificare prin cheie).
def _needs_first_contact(host_row, credential: Optional[dict]) -> bool:
    """Fără pin şi cu PAROLĂ: prima conectare cere confirmarea amprentei. Cu cheie, TOFU rămâne:
    privata nu pleacă la server (semnătura e legată de sesiune) — decizie a userului, 2026-11-15.
    Şi o parolă GOALĂ contează: TOFU-ul ei ar lăsa un pin neconfirmat pe care o parolă reală,
    adăugată mai târziu pe aceeaşi ţintă, l-ar moşteni (review lot 2)."""
    return (not host_row["known_hosts"] and host_row["auth_method"] != "key"
            and isinstance(credential, dict))


def _pending_first_contact(host_row) -> None:
    """Alarmă de prim contact deja pe rând → refuz FĂRĂ un nou dial: un forward reîncercat sau un
    re-dial nu deschide câte o conexiune şi nu scrie câte un eveniment la fiecare încercare."""
    raw = host_row["hostkey_alarm"] if "hostkey_alarm" in host_row.keys() else None
    if not raw:
        return
    try:
        a = json.loads(raw)
    except ValueError:
        return
    if a.get("first"):
        raise HostKeyUnverified("first contact: confirm the host key fingerprint", "",
                                a.get("new_fp") or "")


# Doar algoritmi de cheie SIMPLĂ (fără certificate OpenSSH) când lista de încredere e goală: altfel
# asyncssh negociază întâi certificatul, cere `validate_host_ca_key`, iar cheia hostului nu ajunge
# niciodată la noi — un host cu certificat nu mai putea fi pinat deloc (review lot 2, M3).
_PLAIN_HOSTKEY_ALGS = [a.decode() for a in asyncssh.public_key.get_public_key_algs()]


class _CaptureHostKeyClient(asyncssh.SSHClient):
    """Doar citeşte cheia oferită şi o REFUZĂ: asyncssh opreşte conexiunea înainte de orice auth."""
    _holder: dict = None

    def validate_host_public_key(self, host, addr, port, key):
        self._holder["key"] = key
        return False


async def peek_host_key(conn_kwargs: dict):
    """Cheia publică a serverului, fără să autentifice nimic (lista de încredere goală + refuz)."""
    holder = {"key": None}

    def _factory():
        c = _CaptureHostKeyClient()
        c._holder = holder
        return c
    kw = dict(conn_kwargs)
    kw.update(_ssh_auth_kwargs({"ssh_username": conn_kwargs.get("username") or "",
                                "auth_method": "password"}, None))
    kw.update(known_hosts=lambda _h, _a, _p: ([], [], []), client_factory=_factory,
              server_host_key_algs=_PLAIN_HOSTKEY_ALGS)
    try:
        conn = await asyncssh.connect(**kw)
        conn.close()                         # n-ar trebui să ajungă aici (cheia e refuzată)
    except asyncssh.HostKeyNotVerifiable:
        pass
    return holder["key"]


async def _hostkey_first_contact(host_row, key) -> "HostKeyUnverified":
    """Pune pe host o alarmă de PRIM CONTACT (`first`), cu amprenta oferită: UI-ul o arată ca
    „verifică amprenta", nu ca „cheie schimbată"; acceptarea (POST …/hostkey/accept) o pinează.
    Conectarea e refuzată până atunci. Nu e o alertă de securitate: nimic nu s-a schimbat."""
    new_fp, new_key = "", ""
    if key is not None:
        try:
            new_fp = key.get_fingerprint()
            new_key = key.export_public_key().decode().strip()
        except Exception:   # noqa: BLE001
            pass
    if not new_key:
        return HostKeyUnverified("could not read the server's host key", "", "")
    alarm = {"first": True, "old_fp": "", "new_fp": new_fp, "new_key": new_key,
             "changed_at": time.time()}
    # o alarmă deja pendinte rămâne cea de confirmat (alt dial — ex. un forward — nu o rescrie şi
    # nu redeschide dialogul); o cheie diferită la conectarea de după accept = alarma de mismatch
    # …şi doar dacă rândul arată încă ţinta pe care am citit-o (un PATCH concurent l-a putut muta)
    await db.execute("UPDATE hosts SET hostkey_alarm=? WHERE id=? AND known_hosts IS NULL"
                     " AND hostkey_alarm IS NULL AND hostname IS ? AND ssh_port IS ?",
                     json.dumps(alarm), host_row["id"], host_row["hostname"], host_row["ssh_port"])
    await record_agent_event(host_row["id"], "hostkey_first_seen", reason="hostkey_first_seen",
                             detail=new_fp)
    log.info("host %s(%s): first SSH contact, host key %s awaits confirmation before sign-in",
             host_row["name"], host_row["id"], new_fp)
    return HostKeyUnverified("first contact: confirm the host key fingerprint", "", new_fp)


async def _hostkey_mismatch(host_row, holder, err) -> "HostKeyMismatch":
    """Mismatch de host-key: persistă alarma pe host (UI-ul o arată până la „accept"), scrie în
    jurnalul hostului, alertează — şi întoarce excepţia de ridicat. Conexiunile ulterioare sunt
    refuzate din `_connect_direct` fără dial, pe baza alarmei: nu redialăm o ţintă suspectă
    la fiecare click şi nu lăsăm starea să dispară odată cu toast-ul."""
    old_fp = hostkey_fingerprint(host_row["known_hosts"] or "")
    key = holder.get("key")
    new_fp, new_key = "", ""
    if key is not None:
        try:
            new_fp = key.get_fingerprint()
            new_key = key.export_public_key().decode().strip()
        except Exception:   # noqa: BLE001
            pass
    alarm = {"old_fp": old_fp, "new_fp": new_fp, "new_key": new_key, "changed_at": time.time()}
    try:
        await db.execute("UPDATE hosts SET hostkey_alarm=? WHERE id=?",
                         json.dumps(alarm), host_row["id"])
    except Exception:       # noqa: BLE001 — alarma nu rupe refuzul (care e fail-closed oricum)
        log.exception("could not persist the host-key alarm for host %s", host_row["id"])
    await record_agent_event(host_row["id"], "hostkey_changed", reason="hostkey_changed",
                             detail="%s → %s" % (old_fp or "?", new_fp or "?"))
    log.warning("host %s(%s): SSH host key CHANGED (%s → %s) — connection refused",
                host_row["name"], host_row["id"], old_fp or "?", new_fp or "?")
    try:
        email_alerts.notify_host_key_changed(
            host_row["name"], "pinned: %s\noffered: %s\n%s" % (old_fp or "?", new_fp or "?", str(err)[:200]),
            host_id=host_row["id"], fingerprint=new_fp or "")
    except Exception:       # noqa: BLE001 — alerta nu rupe calea
        pass
    return HostKeyMismatch(str(err), old_fp, new_fp)


# ── [ssh] SshSource, dial_ssh, ssh-jump bridge ────────────────────────────────────────────────────

class SshForwardStream:
    """Un forward printr-un canal direct-tcpip asyncssh. Aceeași interfață
    write/read/close ca ForwardStream, deci proxy-ul HTTP/WebSocket și TLS-spre-țintă
    funcționează neschimbate peste el."""

    def __init__(self, reader, writer, source: "SshSource"):
        self._r = reader
        self._w = writer
        self._src = source
        self._closed = False

    async def write(self, data: bytes) -> None:
        self._w.write(data)
        try:
            await self._w.drain()
        except (asyncssh.Error, OSError, BrokenPipeError):
            raise ForwardError("SSH channel closed")

    async def read(self):
        try:
            data = await self._r.read(65536)
        except (asyncssh.Error, OSError):
            return None
        return data or None            # b'' = EOF

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._w.close()
        except Exception:
            pass
        self._src._fwd_closed(self)


class SshSource(SessionSource):
    """One asyncssh connection per host, one PTY channel per session. Wraps the
    remote shell in tmux so a dropped connection can re-attach. Feeds each
    channel's output into its SessionHub; no ring buffer (browser replay comes
    from the gateway-side transcript)."""
    backend = "ssh"

    def __init__(self, host_id: int, conn: "asyncssh.SSHClientConnection"):
        self.host_id = host_id
        self._conn = conn
        self.epoch = "ssh-" + uuid.uuid4().hex   # stabil pe viața conexiunii
        self._procs: Dict[str, "asyncssh.SSHClientProcess"] = {}
        self._tasks: Dict[str, asyncio.Task] = {}
        self._forwards: Set["SshForwardStream"] = set()   # forward-uri active (țin conexiunea vie)
        self._idle_task: Optional[asyncio.Task] = None

    async def create(self, sid, rows, cols, term, tz=None, cmd=None, pw=None) -> dict:  # cmd/pw: doar agentul le foloseşte
        tmux = "wt-" + sid[:16]
        # tmux dacă există (persistență la re-conectare), altfel shell de login
        cmd = ("command -v tmux >/dev/null && exec tmux new -A -s %s "
               "|| exec ${SHELL:-/bin/bash} -l" % shlex.quote(tmux))
        if tz:
            cmd = "TZ=%s %s" % (shlex.quote(tz), cmd)
        try:
            proc = await self._conn.create_process(
                cmd, term_type=term or "xterm-256color",
                term_size=(cols, rows), encoding=None)
        except Exception as e:
            log.warning("ssh create %s: %s", sid, e)
            return {"ok": False, "code": str(e)}
        self._procs[sid] = proc
        self._tasks[sid] = asyncio.create_task(self._pump(sid, proc))
        return {"ok": True}

    async def _pump(self, sid, proc) -> None:
        try:
            while True:
                data = await proc.stdout.read(65536)
                if not data:
                    break
                hub = hubs.get(sid)
                if hub:
                    await hub.on_output(data)
        except (asyncssh.Error, OSError, asyncio.CancelledError):
            pass
        finally:
            self._procs.pop(sid, None)
            self._tasks.pop(sid, None)
            hub = hubs.get(sid)
            if hub:
                status = proc.exit_status if isinstance(proc.exit_status, int) else 0
                await hub.on_exit(status, None)

    async def attach(self, sid, from_offset) -> dict:
        return {"ok": True, "replay_start": from_offset or 0}

    async def send_data(self, sid, data: bytes) -> None:
        proc = self._procs.get(sid)
        if proc:
            proc.stdin.write(data)

    async def resize(self, sid, rows, cols) -> None:
        proc = self._procs.get(sid)
        if proc:
            proc.change_terminal_size(cols, rows)

    async def reap(self, sid) -> None:
        await self.close(sid)

    async def kill(self, sid) -> None:
        proc = self._procs.get(sid)
        if proc:
            try:
                proc.terminate()
            except OSError:
                pass
        await self.close(sid)

    async def close(self, sid) -> None:
        task = self._tasks.pop(sid, None)
        proc = self._procs.pop(sid, None)
        if proc:
            try:
                proc.close()
            except OSError:
                pass
        if task:
            task.cancel()
        # nu mai sunt sesiuni: închidem conexiunea DOAR dacă nici forward-uri active
        # nu sunt. Dacă sunt, conexiunea supraviețuiește sesiunii; idle-teardown-ul
        # pornește când pleacă ultimul forward (_fwd_closed).
        if not self._procs and not self._forwards and sources.get(self.host_id) is self:
            sources.pop(self.host_id, None)
            self._conn.close()

    async def disconnect(self) -> None:
        try:
            self._conn.close()
        except Exception:
            pass

    # -- forwarding: canale direct-tcpip pe aceeași conexiune SSH --------------
    async def open_forward(self, host: str, port: int):
        """Deschide un canal direct-tcpip către host:port (loopback pe hostul SSH,
        de regulă). Ține conexiunea vie cât forward-ul e activ."""
        if netnames.blocked_target(host):       # audit 2026-11-29 #6, ca la AgentConnection
            raise ForwardBlocked("refused: that address is the cloud metadata service or a link-local address",
                                 netnames.target_refused(host))
        # anulează idle-teardown-ul ÎNAINTE de await: altfel timer-ul de inactivitate
        # ar putea închide conexiunea fix în timpul lui open_connection (race).
        if self._idle_task:
            self._idle_task.cancel()
            self._idle_task = None
        try:
            reader, writer = await self._conn.open_connection(host, port)
        except (asyncssh.Error, OSError) as e:
            # a eșuat și n-a mai rămas nimic activ → re-programează idle-teardown-ul
            if not self._procs and not self._forwards:
                self._schedule_idle_teardown()
            raise ForwardError("the forwarded service is not responding: %s" % e)
        fs = SshForwardStream(reader, writer, self)
        self._forwards.add(fs)
        return fs

    def _fwd_closed(self, fs: "SshForwardStream") -> None:
        self._forwards.discard(fs)
        # conexiune ridicată DOAR pentru forward (fără sesiune) și rămasă goală →
        # o închidem după un timeout de inactivitate (nu ținem SSH-uri degeaba)
        if not self._procs and not self._forwards:
            self._schedule_idle_teardown()

    def _schedule_idle_teardown(self) -> None:
        if self._idle_task:
            self._idle_task.cancel()
        self._idle_task = asyncio.create_task(self._idle_close())

    async def _idle_close(self) -> None:
        try:
            await asyncio.sleep(SSH_FWD_IDLE)
        except asyncio.CancelledError:
            return
        if not self._procs and not self._forwards and sources.get(self.host_id) is self:
            sources.pop(self.host_id, None)
            self._conn.close()


def _ssh_auth_kwargs(host_row, credential: Optional[dict]) -> dict:
    """kwargs de user + autentificare + timeout pentru asyncssh.connect — COMUNE pentru dial_ssh,
    dial_ssh_jump şi testul de conexiune (probe_ssh), ca testul să încerce exact ce încearcă
    conectarea reală. `credential` e {password} sau {key, passphrase?} — doar în memorie.
    `None` = fără credenţial (testul doar până la host key): nicio metodă de auth nu se încearcă."""
    kwargs = dict(username=host_row["ssh_username"], connect_timeout=SSH_CONNECT_TIMEOUT,
                  keepalive_interval=30, keepalive_count_max=4)
    if credential is None:
        kwargs.update(client_keys=[], agent_path=None, password=None, password_auth=False,
                      kbdint_auth=False, public_key_auth=False, host_based_auth=False,
                      gss_auth=False)
    elif host_row["auth_method"] == "key":
        pk = asyncssh.import_private_key(credential["key"], credential.get("passphrase") or None)
        kwargs["client_keys"] = [pk]
    else:
        kwargs["password"] = credential.get("password", "")
    return kwargs


async def dial_ssh(host_row, credential: dict) -> SshSource:
    """Deschide (și pinează host key-ul) o conexiune SSH și o înregistrează ca
    sursă. `credential` e {password} sau {key, passphrase?} — doar în memorie.
    Lock per-host + re-check: două cereri simultane nu deschid două conexiuni."""
    async with _dial_lock(host_row["id"]):
        existing = sources.get(host_row["id"])
        if isinstance(existing, SshSource):
            return existing

        host = host_row["hostname"]
        port = host_row["ssh_port"] or 22
        stored = host_row["known_hosts"]
        # ÎNAINTE de orice conectare, inclusiv citirea cheii de host la primul contact (review 3.9.1).
        # M1 (audit 3.9.1): ne conectăm la adresele VERIFICATE (socket deschis de noi), nu lăsăm
        # asyncssh să rezolve numele a doua oară; `host` rămâne numele configurat (identitatea).
        addrs = await check_dial_target(host, port)
        if _needs_first_contact(host_row, credential):
            _pending_first_contact(host_row)
            key = await peek_host_key(dict(host=host, username=host_row["ssh_username"],
                                            sock=await open_validated(addrs)))
            raise await _hostkey_first_contact(host_row, key)
        kwargs = dict(host=host)
        kwargs.update(_ssh_auth_kwargs(host_row, credential))
        pin_kwargs, holder = _hostkey_kwargs(host_row)
        kwargs.update(pin_kwargs)

        try:
            kwargs["sock"] = await open_validated(addrs)    # ultimul pas înainte de handshake
            conn = await asyncssh.connect(**kwargs)
        except asyncssh.HostKeyNotVerifiable as e:
            raise await _hostkey_mismatch(host_row, holder, e)

        if not stored:
            keyline = conn.get_server_host_key().export_public_key().decode().strip()
            await db.execute("UPDATE hosts SET known_hosts=? WHERE id=?",
                             keyline, host_row["id"])

        src = SshSource(host_row["id"], conn)
        sources[host_row["id"]] = src
        return src


class SshJumpSource(SshSource):
    """SSH-jump (bastion): acelaşi SshSource (PTY/tmux/forward), dar transportul TCP trece prin
    tunelul agentului `via_host_id`, nu printr-un socket direct. Gateway-ul rulează clientul
    asyncssh peste tunel, deci DEŢINE verificarea host-key (anti-MITM). Închiderea dărâmă şi
    puntea (ForwardStream + socketpair + pompa)."""

    def __init__(self, host_id, conn, fs, sock, pump):
        super().__init__(host_id, conn)
        self._jump_fs = fs
        self._jump_sock = sock
        self._jump_pump = pump

    async def disconnect(self) -> None:
        if self._jump_pump:
            self._jump_pump.cancel()
        try:
            self._conn.close()
        except Exception:
            pass
        try:
            self._jump_sock.close()
        except Exception:
            pass
        try:
            await self._jump_fs.close()
        except Exception:
            pass


async def _inet_socketpair() -> "tuple[socket.socket, socket.socket]":
    """Pereche de socket-uri AF_INET conectate pe loopback (nu AF_UNIX): asyncssh citeşte
    `getpeername()` şi despachetează (host, port), ceea ce un socketpair AF_UNIX nu oferă.
    Întoarce (ssh_sock pt. asyncssh, bridge_sock pt. pompa spre tunelul agentului)."""
    loop = asyncio.get_running_loop()
    lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(1)
    lsock.setblocking(False)
    ssh_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ssh_sock.setblocking(False)
    connect = asyncio.ensure_future(loop.sock_connect(ssh_sock, lsock.getsockname()))
    try:
        bridge_sock, _ = await loop.sock_accept(lsock)
        await connect
    finally:
        lsock.close()
    bridge_sock.setblocking(False)
    return ssh_sock, bridge_sock


async def _ssh_jump_pump(fs: "ForwardStream", sock: socket.socket) -> None:
    """Pompă bidirecţională între socketul local al lui asyncssh şi ForwardStream-ul agentului.
    asyncssh scrie/citeşte protocol SSH pe sockB; aici mutăm octeţii pe/de pe tunel."""
    loop = asyncio.get_running_loop()

    async def to_target():
        while True:
            try:
                data = await loop.sock_recv(sock, 65536)
            except (OSError, asyncio.CancelledError):
                break
            if not data:
                break
            try:
                await fs.write(data)
            except Exception:       # noqa: BLE001 — tunel căzut
                break

    async def from_target():
        while True:
            data = await fs.read()
            if data is None:
                break
            try:
                await loop.sock_sendall(sock, data)
            except (OSError, asyncio.CancelledError):
                break

    try:
        await asyncio.gather(to_target(), from_target())
    except asyncio.CancelledError:
        pass


async def _open_jump_bridge(host_row) -> tuple:
    """Puntea ssh-jump: ForwardStream prin agentul `via_host_id` la hostname:ssh_port văzut de
    agent + socketpair local + pompă. Întoarce (fs, ssh_sock, bridge_sock, pump) — `ssh_sock` e
    capătul pe care rulează asyncssh. Ridică ForwardError (agent offline / ţinta refuză).
    Comună pentru dial_ssh_jump şi testul de conexiune (probe_ssh)."""
    via = sources.get(host_row["via_host_id"])
    if not isinstance(via, AgentConnection):
        raise ForwardError("the jump host's agent is offline")
    fs = await via.open_forward(host_row["hostname"], host_row["ssh_port"] or 22)
    try:
        ssh_sock, bridge_sock = await _inet_socketpair()
    except BaseException:
        await fs.close()
        raise
    pump = asyncio.create_task(_ssh_jump_pump(fs, bridge_sock))
    return fs, ssh_sock, bridge_sock, pump


async def _close_jump_bridge(fs, ssh_sock, bridge_sock, pump) -> None:
    pump.cancel()
    for s in (ssh_sock, bridge_sock):
        try:
            s.close()
        except Exception:   # noqa: BLE001
            pass
    try:
        await fs.close()
    except Exception:       # noqa: BLE001
        pass


async def dial_ssh_jump(host_row, credential: dict) -> SshJumpSource:
    """Ca `dial_ssh`, dar peste tunelul agentului `via_host_id`: deschide un ForwardStream la
    hostname:ssh_port văzut de agent, bridge-uieşte la un socketpair, şi rulează asyncssh pe el.
    Host-key pinning IDENTIC cu dial_ssh — verificat ÎNAINTE de auth, deci parola nu ajunge la
    un MITM, iar pinul e deţinut şi verificat de gateway."""
    async with _dial_lock(host_row["id"]):
        existing = sources.get(host_row["id"])
        if isinstance(existing, SshJumpSource):
            return existing
        stored = host_row["known_hosts"]
        # kwargs ÎNAINTE de tunel: o cheie privată ilizibilă nu mai deschide (şi lasă) un forward
        auth_kwargs = _ssh_auth_kwargs(host_row, credential)
        if _needs_first_contact(host_row, credential):
            _pending_first_contact(host_row)
            fs, ssh_sock, bridge_sock, pump = await _open_jump_bridge(host_row)
            try:
                key = await peek_host_key(dict(sock=ssh_sock, username=host_row["ssh_username"]))
            finally:
                await _close_jump_bridge(fs, ssh_sock, bridge_sock, pump)
            raise await _hostkey_first_contact(host_row, key)
        fs, ssh_sock, bridge_sock, pump = await _open_jump_bridge(host_row)
        kwargs = dict(sock=ssh_sock)
        kwargs.update(auth_kwargs)
        pin_kwargs, holder = _hostkey_kwargs(host_row)
        kwargs.update(pin_kwargs)
        try:
            conn = await asyncssh.connect(**kwargs)
        except asyncssh.HostKeyNotVerifiable as e:
            await _close_jump_bridge(fs, ssh_sock, bridge_sock, pump)
            raise await _hostkey_mismatch(host_row, holder, e)
        except Exception as e:
            await _close_jump_bridge(fs, ssh_sock, bridge_sock, pump)
            # un rând în logul gateway-ului cu ţinta + cauza: altfel ssh-jump eşua „mut" (asyncssh
            # loghează la INFO, fără host/port), iar utilizatorul rămânea fără niciun indiciu.
            log.warning("ssh-jump dial failed: %s -> %s:%s via host %s: %s: %s",
                        host_row["name"], host_row["hostname"], host_row["ssh_port"] or 22,
                        host_row["via_host_id"], type(e).__name__, e)
            raise
        if not stored:
            keyline = conn.get_server_host_key().export_public_key().decode().strip()
            await db.execute("UPDATE hosts SET known_hosts=? WHERE id=?", keyline, host_row["id"])
        src = SshJumpSource(host_row["id"], conn, fs, bridge_sock, pump)
        sources[host_row["id"]] = src
        return src


# ---------------------------------------------------------------------------
# Direct Telnet source (legacy/plaintext — gateway dials out to host:23)
# ---------------------------------------------------------------------------


# ── [telnet] Direct TelnetSource ──────────────────────────────────────────────────────────────────

class TelnetSource(SessionSource):
    """O conexiune telnet per host, o singură sesiune. Fără PTY/tmux (telnet e
    un flux brut); auto-login best-effort dacă avem user/parolă. Plaintext —
    de folosit doar pe rețea de încredere."""
    backend = "telnet"

    def __init__(self, host_id, reader, writer, creds):
        self.host_id = host_id
        self._reader = reader
        self._writer = writer
        self._creds = creds or {}
        self.epoch = "telnet-" + uuid.uuid4().hex
        self._task = None
        # Un device telnet e ne-de-încredere (switch/router): scoate OSC 133/52 (spoof de
        # marcaje semantice / scriere clipboard) ÎNAINTE de transcript și browser, la fel
        # ca bastionul (ForwardTelnetSource). Parolele tastate nu mai ajung în transcript
        # (nu mai înregistrăm evenimente „i" deloc — vezi handle_input).
        self._osc = telnet.OscFilter()

    async def create(self, sid, rows, cols, term, tz=None, cmd=None, pw=None) -> dict:  # cmd/pw: doar agentul le foloseşte
        # telnet direct = O conexiune per host, O sesiune (share acelaşi StreamReader). O a doua
        # sesiune ar porni un al doilea _pump pe acelaşi reader → citiri concurente, o coroutină
        # eşuează şi ar închide conexiunea comună + prima sesiune. Refuzăm a doua.
        if self._task is not None and not self._task.done():
            return {"ok": False, "code": "single_session",
                    "msg": "direct telnet: one session per host only (use the agent for more)"}
        self._task = asyncio.create_task(self._pump(sid))
        if self._creds.get("username"):
            bgtasks.spawn(self._autologin(), "telnet autologin")
        return {"ok": True}

    async def _autologin(self) -> None:
        # telnet cere de obicei „login:" apoi „Password:" — trimitem naiv
        try:
            await asyncio.sleep(0.9)
            self._writer.write(self._creds.get("username", "") + "\r\n")
            if self._creds.get("password"):
                await asyncio.sleep(0.9)
                self._writer.write(self._creds["password"] + "\r\n")
        except Exception:
            pass

    async def _pump(self, sid) -> None:
        try:
            while True:
                data = await self._reader.read(4096)
                if not data:
                    break
                raw = data.encode("utf8", "replace") if isinstance(data, str) else data
                clean = self._osc.filter(raw)      # stateful: bufferează OSC tăiat între recv-uri
                hub = hubs.get(sid)
                if hub and clean:
                    await hub.on_output(clean)
        except Exception:
            pass
        finally:
            self._task = None
            hub = hubs.get(sid)
            if hub:
                await hub.on_exit(0, None)

    async def attach(self, sid, from_offset) -> dict:
        return {"ok": True, "replay_start": from_offset or 0}

    async def send_data(self, sid, data: bytes) -> None:
        try:
            self._writer.write(data.decode("utf8", "replace"))
        except Exception:
            pass

    async def resize(self, sid, rows, cols) -> None:
        pass          # NAWS după conectare: best-effort, ignorăm

    async def reap(self, sid) -> None:
        await self.close(sid)

    async def kill(self, sid) -> None:
        await self.close(sid)

    async def close(self, sid) -> None:
        if self._task:
            self._task.cancel()
            self._task = None
        try:
            self._writer.close()
        except Exception:
            pass
        if sources.get(self.host_id) is self:
            sources.pop(self.host_id, None)

    async def disconnect(self) -> None:
        try:
            self._writer.close()
        except Exception:
            pass


async def dial_telnet(host_row, credential: dict) -> TelnetSource:
    async with _dial_lock(host_row["id"]):          # per-host + re-check (anti conexiuni duble)
        existing = sources.get(host_row["id"])
        if isinstance(existing, TelnetSource):
            return existing
        addrs = await check_dial_target(host_row["hostname"], host_row["ssh_port"] or 23)
        # M1 (audit 3.9.1): telnet n-are identitate de host — ne conectăm direct la adresele
        # verificate, în ordine, fără o a doua rezolvare a numelui (telnetlib3 n-are `sock`)
        last: Optional[BaseException] = None
        reader = writer = None
        for _fam, sa in addrs:
            try:
                reader, writer = await asyncio.wait_for(
                    telnetlib3.open_connection(
                        sa[0], sa[1],
                        term="xterm-256color", encoding="utf8", connect_minwait=0.05),
                    SSH_CONNECT_TIMEOUT)
                break
            except OSError as e:
                last = e
        if writer is None:
            raise last if last is not None else OSError("no address to connect to")
        src = TelnetSource(host_row["id"], reader, writer, credential)
        sources[host_row["id"]] = src
        return src


# ---------------------------------------------------------------------------
# „Test connection" (Add host): ACEEAŞI cale de dial, oprită după autentificare
# ---------------------------------------------------------------------------
# Formularul de host se salva „pe încredere": portul, userul sau parola greşite ieşeau la
# iveală abia la prima conectare. Testul rulează dial-ul real (aceleaşi kwargs asyncssh din
# `_ssh_auth_kwargs`, aceeaşi punte prin agent `_open_jump_bridge` pentru jump) şi se opreşte
# după auth: nicio sursă în `sources`, nicio sesiune, niciun PTY, nimic scris în DB. Fiecare
# etapă (tcp → banner → hostkey → auth) are rezultatul ei, ca UI-ul să spună UNDE s-a rupt.
# Codurile (i18n) le pune api.py, cu acelaşi clasificator ca la conectarea reală.

PROBE_TIMEOUT = 10.0         # plafonul DUR al unui test, toate etapele la un loc
PROBE_BANNER_WAIT = 5.0      # cât aşteptăm greeting-ul SSH după TCP (în bugetul de mai sus)
PROBE_TELNET_WAIT = 3.0      # cât aşteptăm un banner / prompt de login de la un device telnet
_TELNET_PROMPT_RE = re.compile(rb"(login|username|user name|password)\s*:", re.I)


# ── [probe] Connection test probes (probe_ssh / probe_telnet) ─────────────────────────────────────

class ProbeFailed(Exception):
    """Etapa `stage` a picat. `kind` = clasa internă (timeout/refused/unreachable/dns/not_ssh/
    closed/mismatch); `exc` = excepţia originală, pentru clasificatorul comun din api.py."""

    def __init__(self, stage: str, kind: str = "", exc: Optional[BaseException] = None):
        super().__init__("%s: %s" % (stage, kind or type(exc).__name__))
        self.stage = stage
        self.kind = kind
        self.exc = exc


class _ProbeHostKeyClient(asyncssh.SSHClient):
    """Clientul testului: lista de încredere e GOALĂ, deci asyncssh ne consultă pentru ORICE
    cheie oferită — o capturăm (amprenta, pentru UI şi pentru pinul de la salvare) fără să
    pinăm nimic. Dacă hostul editat are deja un pin şi cheia diferă, refuzăm AICI, înainte de
    auth: testul nu trimite parola unei ţinte care nu e cea pinată (posibil MITM)."""

    _holder: dict = None

    def validate_host_public_key(self, host, addr, port, key):
        h = self._holder
        h["key"] = key
        h["at"] = time.monotonic()
        exp = h.get("expected")
        return exp is None or key == exp


_own_addrs: Optional[frozenset] = None


async def _gateway_own_addrs() -> frozenset:
    """Adresele containerului / maşinii gateway-ului (numele lui de host rezolvat), o dată per
    proces. Un dial direct spre ele ajunge la ascultătorii pe 0.0.0.0 ai gateway-ului însuşi
    (aplicaţia, nu doar loopback-ul) — review 3.9.1, L-2."""
    global _own_addrs
    if _own_addrs is None:
        own = set()
        try:
            for fam, _t, _p, _c, sa in await netnames.to_net_thread(   # fără termen: un eşec ar fixa un set gol pe viaţa procesului
                    socket.getaddrinfo, socket.gethostname(), None, type=socket.SOCK_STREAM):
                if fam in (socket.AF_INET, socket.AF_INET6):
                    own.add(str(sa[0]).split("%", 1)[0])
        except (OSError, UnicodeError):
            pass
        _own_addrs = frozenset(own)
    return _own_addrs


async def resolves_to_gateway(hostname: str, resolved: list) -> bool:
    """True dacă un dial DIRECT spre `hostname` (adresele deja rezolvate, [(family, sockaddr)]) ar
    ajunge la gateway-ul însuşi: numele lui de host sau una din adresele lui. Un singur clasificator
    pentru dial (`check_dial_target`) şi pentru testul de conexiune (`POST /api/hosts/test`) — testul
    nu-l folosea şi rămânea un oracol port deschis / închis + banner pe ascultătorii gateway-ului
    (audit 3.9.1, L-2). Cu loopback-ul permis explicit (`netnames._loopback_allowed`) nu refuză."""
    own = set() if netnames._loopback_allowed() else await _gateway_own_addrs()
    if not own:
        return False
    if (hostname or "").strip().lower() == socket.gethostname().lower():
        return True
    return any(str(sa[0]).split("%", 1)[0] in own for _fam, sa in resolved)


async def check_dial_target(hostname: str, port: int) -> list:
    """Audit 2026-11-29 #6: gateway-ul nu deschide o conexiune spre metadatele cloud, link-local
    sau adresa nespecificată — nici când numele salvat SE REZOLVĂ acolo. Ridică OSError (refuz de
    conectare, deci aceeaşi cale de eroare ca un port închis).

    M1 (audit 3.9.1): întoarce adresele VERIFICATE [(family, sockaddr)], iar dial-ul se conectează
    exact la ele (`open_validated`), fără o a doua rezolvare: un nume care răspundea altceva la
    conectare (DNS rebinding) nu mai trece. Un nume care NU se rezolvă e refuzat (fail closed) —
    înainte trecea, iar conectarea îşi făcea propria rezolvare, neverificată."""
    # dial DIRECT al gateway-ului: şi loopback-ul (serviciile gateway-ului însuşi) e refuzat
    if netnames.blocked_target(hostname, direct=True):
        raise ConnectionRefusedError("refused: %s is a blocked address (metadata, link-local, loopback…)"
                                     % (hostname or "")[:80])
    try:
        resolved = await resolve_target(hostname, int(port or 0))
    except ProbeFailed as e:
        raise OSError("cannot resolve %s" % (hostname or "")[:80]) from e
    if await resolves_to_gateway(hostname, resolved):
        raise ConnectionRefusedError("refused: %s resolves to the EverShell gateway itself"
                                     % (hostname or "")[:80])
    for _fam, sa in resolved:
        try:
            ip = ipaddress.ip_address(str(sa[0]).split("%", 1)[0])
        except ValueError:
            continue
        if netnames.blocked_ip(ip, direct=True):
            raise ConnectionRefusedError("refused: %s resolves to a blocked address" % (hostname or "")[:80])
    return resolved


async def open_validated(addrs: list, timeout: float = 0) -> socket.socket:
    """Un socket TCP conectat la prima adresă din `addrs` (deja verificate de `check_dial_target`)
    care răspunde. OSError dacă niciuna; asyncio.TimeoutError după `timeout` (implicit
    SSH_CONNECT_TIMEOUT) pe o adresă care nu răspunde deloc."""
    loop = asyncio.get_running_loop()
    last: Optional[BaseException] = None
    for fam, sa in addrs:
        s = socket.socket(fam, socket.SOCK_STREAM)
        s.setblocking(False)
        try:
            await asyncio.wait_for(loop.sock_connect(s, sa), timeout or SSH_CONNECT_TIMEOUT)
            return s
        except asyncio.TimeoutError:
            s.close()
            raise
        except OSError as e:
            s.close()
            last = e
    raise last if last is not None else OSError("no address to connect to")


async def resolve_target(hostname: str, port: int) -> list:
    """[(family, sockaddr)] pentru hostname:port (A + AAAA), fără duplicate. ProbeFailed('tcp',
    'dns') dacă numele nu se rezolvă. api.py verifică adresele (metadate cloud) ÎNAINTE de dial,
    iar testul se conectează exact la ele — fără o a doua rezolvare care ar putea răspunde altceva."""
    try:
        infos = await netnames.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)   # A5-1: pool-ul de reţea
    except (OSError, asyncio.TimeoutError, UnicodeError) as e:
        raise ProbeFailed("tcp", "dns", e)
    out, seen = [], set()
    for fam, _t, _p, _c, sa in infos:
        if fam in (socket.AF_INET, socket.AF_INET6) and sa[0] not in seen:
            seen.add(sa[0])
            out.append((fam, sa))
    if not out:
        raise ProbeFailed("tcp", "dns")
    return out


async def _probe_tcp(addrs: list, left) -> socket.socket:
    """Primul socket TCP conectat dintre adresele rezolvate (în ordinea resolverului)."""
    loop = asyncio.get_running_loop()
    last: Optional[BaseException] = None
    for fam, sa in addrs:
        s = socket.socket(fam, socket.SOCK_STREAM)
        s.setblocking(False)
        try:
            await asyncio.wait_for(loop.sock_connect(s, sa), left())
            return s
        except asyncio.TimeoutError:
            s.close()
            raise ProbeFailed("tcp", "timeout")
        except OSError as e:
            s.close()
            last = e
    raise ProbeFailed("tcp", "refused" if isinstance(last, ConnectionRefusedError) else "unreachable", last)


async def _peek(sock: socket.socket, timeout: float) -> bytes:
    """Primii octeţi de la server FĂRĂ să-i consume (MSG_PEEK): vedem greeting-ul SSH, apoi
    asyncssh citeşte acelaşi socket de la zero. b'' = serverul a închis."""
    loop = asyncio.get_running_loop()
    fut = loop.create_future()
    fd = sock.fileno()
    loop.add_reader(fd, lambda: fut.done() or fut.set_result(None))
    try:
        await asyncio.wait_for(fut, timeout)
    finally:
        loop.remove_reader(fd)
    return sock.recv(4096, socket.MSG_PEEK)


def _ssh_version_line(data: bytes) -> str:
    """Linia `SSH-2.0-…` din ce a trimis serverul (RFC 4253 permite rânduri înaintea ei),
    redusă la ASCII tipăribil şi tăiată — e dată de la o ţintă oarecare, nu text de încredere."""
    for ln in data.split(b"\n"):
        if ln.startswith(b"SSH-"):
            txt = ln.rstrip(b"\r").decode("ascii", "replace")
            return "".join(c for c in txt if 32 <= ord(c) < 127)[:80]
    return ""


def _stage_ms(t0: float) -> int:
    return max(0, int((time.monotonic() - t0) * 1000))


async def probe_ssh(host_row, credential: Optional[dict], addrs: Optional[list] = None,
                    expected_key: str = "") -> dict:
    """Testul de conexiune SSH / SSH-jump. `host_row` = dict cu câmpurile din formular (nu se
    citeşte şi nu se scrie nimic în DB); `credential` = {password} / {key, passphrase?} sau None
    (fără credenţial: testul se opreşte după host key, auth = „sărit"); `addrs` = rezultatul lui
    `resolve_target` (doar SSH direct); `expected_key` = pinul existent al hostului editat.
    Întoarce {stages: [...], hostkey: {type, fingerprint_sha256, key}|None}; o etapă picată
    poartă `kind`/`exc` (api.py le transformă în coduri). Eşecurile de reţea nu ridică."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + PROBE_TIMEOUT

    def left() -> float:
        return max(0.05, deadline - loop.time())

    res: dict = {"stages": [], "hostkey": None}
    stages = res["stages"]
    jump = (host_row["connection_type"] or "") == "ssh-jump"
    bridge = None
    sock = None
    conn = None
    stage, t0 = "tcp", time.monotonic()
    try:
        # kwargs ÎNAINTE de reţea: o cheie ilizibilă nu deschide nimic (api.py o validează deja)
        auth_kwargs = _ssh_auth_kwargs(host_row, credential)
        auth_kwargs["connect_timeout"] = None          # termenul îl dă wait_for-ul de mai jos
        auth_kwargs.pop("keepalive_interval", None)
        auth_kwargs.pop("keepalive_count_max", None)
        # 1) TCP — direct: la adresele deja verificate; jump: ForwardStream prin agent (ca dial-ul)
        try:
            if jump:
                bridge = await asyncio.wait_for(_open_jump_bridge(host_row), left())
                sock = bridge[1]
            else:
                sock = await _probe_tcp(addrs or [], left)
        except asyncio.TimeoutError:
            raise ProbeFailed("tcp", "timeout")
        except ForwardError as e:
            raise ProbeFailed("tcp", "", e)
        stages.append({"id": "tcp", "ok": True, "ms": _stage_ms(t0)})
        # 2) greeting-ul SSH
        stage, t0 = "banner", time.monotonic()
        try:
            data = await _peek(sock, min(PROBE_BANNER_WAIT, left()))
        except asyncio.TimeoutError:
            raise ProbeFailed("banner", "timeout")
        except OSError as e:
            raise ProbeFailed("banner", "closed", e)
        if not data:
            raise ProbeFailed("banner", "closed")
        version = _ssh_version_line(data)
        if not version:
            raise ProbeFailed("banner", "not_ssh")
        stages.append({"id": "banner", "ok": True, "ms": _stage_ms(t0), "detail": version})
        # 3+4) host key + autentificare: asyncssh.connect cu kwargs-urile dial-ului real
        stage, t0 = "hostkey", time.monotonic()
        holder = {"key": None, "at": None,
                  "expected": asyncssh.import_public_key(expected_key) if expected_key else None}

        def _factory():
            c = _ProbeHostKeyClient()
            c._holder = holder
            return c
        kwargs = dict(sock=sock, known_hosts=lambda _h, _a, _p: ([], [], []), client_factory=_factory,
                      server_host_key_algs=_PLAIN_HOSTKEY_ALGS)
        if not jump:
            kwargs["host"] = host_row["hostname"]
        kwargs.update(auth_kwargs)
        err: Optional[BaseException] = None
        try:
            conn = await asyncio.wait_for(asyncssh.connect(**kwargs), left())
        except (asyncssh.Error, OSError, asyncio.TimeoutError) as e:
            err = e
        key = holder["key"]
        if key is not None:
            try:
                res["hostkey"] = {"type": key.get_algorithm(), "fingerprint_sha256": key.get_fingerprint(),
                                  "key": key.export_public_key().decode().strip()}
            except Exception:   # noqa: BLE001 — cheie exotică: fără amprentă, nu crash
                res["hostkey"] = None
        if key is None or (holder["expected"] is not None and key != holder["expected"]):
            if key is not None:
                raise ProbeFailed("hostkey", "mismatch", err)
            if isinstance(err, asyncio.TimeoutError):
                raise ProbeFailed("hostkey", "timeout")
            raise ProbeFailed("hostkey", "", err)
        at = holder["at"] or time.monotonic()
        stages.append({"id": "hostkey", "ok": True, "ms": max(0, int((at - t0) * 1000))})
        stage, t0 = "auth", at
        if credential is None:
            # nimic de încercat (politica „ask", fără parolă tastată): auth rămâne netestat
            stages.append({"id": "auth", "ok": False, "skipped": True, "kind": "skipped"})
            return res
        if err is not None:
            raise ProbeFailed("auth", "timeout" if isinstance(err, asyncio.TimeoutError) else "", err)
        stages.append({"id": "auth", "ok": True, "ms": _stage_ms(t0)})
        return res
    except ProbeFailed as pf:
        stages.append({"id": pf.stage, "ok": False, "ms": _stage_ms(t0), "kind": pf.kind, "exc": pf.exc})
        return res
    except (asyncssh.Error, OSError, ValueError) as e:    # neprevăzut: tot pe etapa curentă
        stages.append({"id": stage, "ok": False, "ms": _stage_ms(t0), "kind": "", "exc": e})
        return res
    finally:
        # NIMIC deschis după test: conexiunea, socketul direct, puntea prin agent
        if conn is not None:
            conn.close()
            try:
                await asyncio.wait_for(conn.wait_closed(), 2.0)
            except Exception:   # noqa: BLE001
                pass
        if bridge is not None:
            await _close_jump_bridge(*bridge)
        elif sock is not None:
            try:
                sock.close()
            except Exception:   # noqa: BLE001
                pass


async def probe_telnet(host_row, addrs: Optional[list] = None) -> dict:
    """Testul telnet / telnet-jump: etapa TCP (direct, sau prin agent ca dial-ul real), apoi dacă
    device-ul trimite ceva (negociere telnet, banner, prompt de login) în PROBE_TELNET_WAIT.
    Tăcerea NU e eşec: unele device-uri tac până la primul Enter — e un avertisment."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + PROBE_TIMEOUT

    def left() -> float:
        return max(0.05, deadline - loop.time())

    res: dict = {"stages": [], "hostkey": None}
    stages = res["stages"]
    jump = (host_row["connection_type"] or "") == "telnet-jump"
    fs = None
    sock = None
    t0 = time.monotonic()
    try:
        try:
            if jump:
                via = sources.get(host_row["via_host_id"])
                if not isinstance(via, AgentConnection):
                    raise ForwardError("the jump host's agent is offline")
                fs = await asyncio.wait_for(
                    via.open_forward(host_row["hostname"], host_row["ssh_port"] or 23), left())
            else:
                sock = await _probe_tcp(addrs or [], left)
        except asyncio.TimeoutError:
            raise ProbeFailed("tcp", "timeout")
        except ForwardError as e:
            raise ProbeFailed("tcp", "", e)
        stages.append({"id": "tcp", "ok": True, "ms": _stage_ms(t0)})
        t0 = time.monotonic()
        wait = min(PROBE_TELNET_WAIT, left())
        try:
            if fs is not None:
                data = await asyncio.wait_for(fs.read(), wait)
                data = b"" if data is None else data
            else:
                data = await asyncio.wait_for(loop.sock_recv(sock, 4096), wait)
        except asyncio.TimeoutError:
            stages.append({"id": "banner", "ok": False, "warn": True, "kind": "silent", "ms": _stage_ms(t0)})
            return res
        except OSError as e:
            raise ProbeFailed("banner", "closed", e)
        if not data:
            raise ProbeFailed("banner", "closed")
        stages.append({"id": "banner", "ok": True, "ms": _stage_ms(t0),
                       "detail": "prompt" if _TELNET_PROMPT_RE.search(data) else "data"})
        return res
    except ProbeFailed as pf:
        stages.append({"id": pf.stage, "ok": False, "ms": _stage_ms(t0), "kind": pf.kind, "exc": pf.exc})
        return res
    finally:
        if fs is not None:
            try:
                await fs.close()
            except Exception:   # noqa: BLE001
                pass
        if sock is not None:
            try:
                sock.close()
            except Exception:   # noqa: BLE001
                pass


# ── [ssh-keys] Chei SSH generate la CREAREA hostului (în aşteptare) ─────────────────────
# „Generează o cheie pentru acest host" din formularul Add host: privata se naşte pe gateway şi
# stă criptată în seif (acelaşi Fernet ca restul credenţialelor, acelaşi format de blob) într-un
# rând `pending_ssh_keys` legat de userul care a generat-o, până când (a) o leagă un create /
# update de host, sau (b) expiră. Expirarea e leneşă (la fiecare acces) + sweep-ul din main.py.
PENDING_KEY_TTL = 3600
PENDING_KEYS_PER_USER = 10


async def purge_pending_ssh_keys() -> None:
    """Şterge cheile în aşteptare expirate (privata nu stă în seif mai mult decât trebuie)."""
    await db.execute("DELETE FROM pending_ssh_keys WHERE created < ?", time.time() - PENDING_KEY_TTL)


# ---------------------------------------------------------------------------
# File transfer (bridged through the agent's fs_* ops)
# ---------------------------------------------------------------------------

FS_CHUNK = 1024 * 1024   # bloc pe hopul gateway→agent: 1 MiB (mai puţine round-trip-uri la upload;
#                          base64-ul rămâne, dar mesajul rezultat ~1.33 MiB e mult sub WS_MSG_MAX)


# ── [files] File ops over the agent (list, read, archive, write) ──────────────────────────────────

def agent_or_raise(host_id: int) -> "AgentConnection":
    conn = sources.get(host_id)
    if not isinstance(conn, AgentConnection):
        raise AgentGone("host offline")
    return conn


async def fs_list(host_id: int, path: str) -> dict:
    resp = await agent_or_raise(host_id).request("fs_list", path=path or "~")
    if not resp.get("ok"):
        raise FileError(resp.get("msg", "eroare"))
    if agent_python_old.get(host_id) not in (None, "fine"):
        note_fs_ok(host_id)            # 3.6.9: a working listing settles the Python question
    return resp


async def fs_crc32(host_id: int, path: str, seed: bool = False) -> int:
    """CRC-32 al unui fişier de pe host (verificare de integritate la commit-ul unui upload).
    Agentul îl citeşte în streaming; timeout generos (fişier mare = citire lungă pe disc).
    `seed` (agent v55): cere agentului să memoreze şi (dimensiune, crc) în starea lui de upload,
    ca FRAME_FSWRITE-urile de după un resume să continue CRC-ul incremental fără re-citire."""
    resp = await agent_or_raise(host_id).request("fs_crc32", path=path, seed=seed, timeout=600)
    if not resp.get("ok"):
        raise FileError(resp.get("msg", "eroare"))
    return int(resp.get("crc32", 0)) & 0xffffffff


# ── [files] CRC-32 incremental pe hopul gateway→agent (protocol agent v55) ────────────
# Agentul (v55) acumulează CRC-ul temp-ului `.wtpart` pe măsură ce lipeşte fiecare FRAME_FSWRITE şi
# întoarce CRC-ul curent în reply. Memorăm ultimul CRC per upload AICI, ca la commit să-l comparăm cu
# CRC-ul clientului FĂRĂ a re-citi tot fişierul (fs_crc32 pe un temp de 17 GB = minute de stall, exact
# ce voiam să scoatem). Dacă agentul întoarce crc32=None (resume la rece, înainte de seed) uităm
# intrarea → commit-ul cade pe re-citirea completă (corect, doar lent — caz rar).
_upload_crc: dict = {}                             # _upload_key(...) -> crc32 curent (int) sau absent


def _remember_crc(key, crc) -> None:
    if crc is None:
        _upload_crc.pop(key, None)
        return
    if key not in _upload_crc and len(_upload_crc) >= _UPLOAD_TRACK_MAX:
        _upload_crc.pop(next(iter(_upload_crc)), None)
    _upload_crc[key] = int(crc) & 0xffffffff


async def _write_block(conn, path, offset, block, key=None):
    """Scrie un bloc la `offset`. Agent v55: FRAME_FSWRITE binar (fără base64) + CRC incremental,
    iar CRC-ul curent (dacă e cunoscut) se memorează la `key`. Agent mai vechi: op-ul `fs_write`
    base64 de dintotdeauna. Întoarce CRC-ul curran sau None. Gateway-ul (întotdeauna actualizat
    ÎNAINTEA agenţilor pe care-i împinge) trebuie să vorbească AMBELE protocoale în timpul rollout-ului."""
    if (conn.agent_version or 0) >= AGENT_PROTO_BIN_FSWRITE:
        resp = await conn.fs_write_bin(path, offset, block)
        if not resp.get("ok"):
            if resp.get("code") == "offset_conflict":
                raise FileConflict(resp.get("msg", "offset conflict"))
            raise FileError(resp.get("msg", "eroare"))
        crc = resp.get("crc32")
        if key is not None:
            _remember_crc(key, crc)
        return crc
    await _fs_write_block(conn, path, offset, block)
    if key is not None:
        _remember_crc(key, None)          # agent vechi: fără CRC incremental → commit re-citeşte
    return None


async def fs_read_all(host_id: int, path: str, start: int = 0, limit: Optional[int] = None):
    """Async generator yielding a remote file's bytes, chunk by chunk, from `start` (default 0).
    `limit` (opţional): opreşte-te după atâţia octeţi — pentru un Range `bytes=start-end` de download
    resumabil (phase 2). Agentul `fs_read` citeşte deja de la orice offset, deci NU se schimbă."""
    conn = agent_or_raise(host_id)
    offset = start
    remaining = limit
    while True:
        resp = await conn.request("fs_read", path=path, offset=offset, timeout=60)
        if not resp.get("ok"):
            raise FileError(resp.get("msg", "eroare"))
        chunk = base64.b64decode(resp["data_b64"])
        if chunk and remaining is not None:
            if len(chunk) > remaining:
                chunk = chunk[:remaining]
            remaining -= len(chunk)
        if chunk:
            yield chunk
        offset += len(chunk)
        if resp.get("eof") or not chunk or (remaining is not None and remaining <= 0):
            break


async def fs_stat_file(host_id: int, path: str) -> Optional[tuple]:
    """(size, mtime|None) pentru un fişier obişnuit, din `fs_stat` (agent v50+, care întoarce deja
    `mtime` — FĂRĂ schimbare de agent). None pe agenţi mai vechi SAU pe un symlink: `fs_stat` face
    `lstat`, deci pentru un link `size` e lungimea ŢINTEI ca text, nu a fişierului — un
    Content-Length/Range construit din ea ar trunchia (sau rupe) descărcarea. Fără mărime, endpoint-ul
    cade pe streamingul fără Range, care urmează link-ul corect (fs_read)."""
    conn = agent_or_raise(host_id)
    if (conn.agent_version or 0) < 50:
        return None
    resp = await conn.request("fs_stat", path=path, timeout=30)
    if not resp.get("ok"):
        raise FileError(resp.get("msg", "eroare"))
    if not resp.get("exists"):
        raise FileError("not found")
    if resp.get("dir"):
        raise FileError("is a directory")
    if resp.get("link"):
        return None
    mt = resp.get("mtime")
    return int(resp.get("size", 0)), (int(mt) if isinstance(mt, (int, float)) else None)


async def fs_archive_prepare(host_id: int, path: str) -> str:
    """Împachetează un fişier/DIRECTOR de pe host într-un tar.gz temporar şi întoarce calea
    lui. FĂRĂ schimbare de agent (rămâne v49): tar-ul rulează prin op-ul `run` existent, iar
    octeţii curg apoi prin fs_read (fs_read_all), ca orice download. Apelantul şterge temp-ul
    (fs_archive_cleanup) când a terminat de streamat — sau la eroare.

    Temp-ul stă LÂNGĂ ţintă (acelaşi filesystem — spaţiu predictibil; /tmp e deseori tmpfs
    în RAM şi un director mare l-ar umple). `tar -C părinte -- nume` pune în arhivă un singur
    nivel de vârf cu numele ţintei, deci dezarhivarea produce exact folderul aşteptat.
    Plafonul e RUN_MAX_TIMEOUT al agentului (5 min) — un director uriaş pică cu mesaj clar,
    nu atârnă."""
    conn = agent_or_raise(host_id)
    target = path.rstrip("/")
    if not target or target in ("/", "~"):
        raise FileError("refusing to archive the filesystem root")
    parent = target.rsplit("/", 1)[0] or "/"
    name = target.rsplit("/", 1)[-1]
    tmp = "%s/.wtarch.%s.tgz" % (parent.rstrip("/"), uuid.uuid4().hex[:16])

    # Panoul trimite şi căi cu `~` (listarea implicită) — op-urile fs ale agentului îl
    # expandează, dar SHELL-ul nu expandează un `~` pus între ghilimele de shlex.quote
    # (`tar -C '~/x'` = director literal „~"). În comandă îl traducem în "$HOME"; către
    # fs_read/fs_delete (tmp) merge forma cu `~`, pe care agentul o expandează singur.
    def shq(p: str) -> str:
        if p == "~":
            return '"$HOME"'
        if p.startswith("~/"):
            return '"$HOME"/' + shlex.quote(p[2:])
        return shlex.quote(p)

    # `umask 077`: arhiva stă lângă ţintă cât durează descărcarea. Cu umask-ul obişnuit ieşea 0644,
    # deci un utilizator local care putea lista părintele citea din ea fişiere pe care direct nu le
    # putea citi (un director 0700 arhivat de un agent root). Masca o pune AGENTUL (≥ 65), înaintea
    # shell-ului de login, deci fişierul e privat din clipa în care tar îl creează. Variantele
    # încercate în comandă nu ţineau: `umask` nu există în orice shell, iar „creează gol, chmod,
    # apoi tar" lăsa numele la vedere înainte de scriere — cine putea scrie în director îl
    # înlocuia cu fişierul lui. Un agent mai vechi ignoră câmpul (arhiva iese ca înainte, 0644)
    # până se actualizează.
    cmd = "tar -C %s -czf %s -- %s" % (shq(parent), shq(tmp), shlex.quote(name))
    resp = await conn.run_command(cmd, cmd_timeout=280, umask=0o077)
    if not resp.get("ok"):
        raise FileError(resp.get("msg") or "archive failed")
    if resp.get("timed_out"):
        await fs_archive_cleanup(host_id, tmp)
        raise FileError("archiving timed out (5 min cap) — the folder may be too large")
    if resp.get("exit_code") != 0:
        await fs_archive_cleanup(host_id, tmp)
        detail = (resp.get("stderr") or "").strip()[:300]
        raise FileError("tar failed" + (": " + detail if detail else ""))
    return tmp


async def fs_archive_cleanup(host_id: int, tmp: str) -> None:
    """Şterge temp-ul de arhivă, best-effort (numele e al nostru, .wtarch.<hex>.tgz)."""
    try:
        await agent_or_raise(host_id).request("fs_delete", path=tmp, timeout=15)
    except Exception:
        pass


async def fs_read_head(host_id: int, path: str, max_bytes: int):
    """Citește primii `max_bytes` dintr-un fișier (pentru preview/editare fără a
    trage un fișier de 40GB în browser). Întoarce (bytes, size_total, mtime)."""
    conn = agent_or_raise(host_id)
    resp = await conn.request("fs_read", path=path, offset=0, timeout=60)
    if not resp.get("ok"):
        raise FileError(resp.get("msg", "eroare"))
    data = base64.b64decode(resp["data_b64"])
    size = int(resp.get("size", len(data)))
    mtime = int(resp.get("mtime", 0))
    while len(data) < max_bytes and not resp.get("eof"):
        resp = await conn.request("fs_read", path=path, offset=len(data), timeout=60)
        if not resp.get("ok"):
            raise FileError(resp.get("msg", "eroare"))
        data += base64.b64decode(resp["data_b64"])
    return data[:max_bytes], size, mtime


async def fs_write_stream(host_id: int, path: str, source, if_mtime=None) -> int:
    """Stream an upload to a temp file, then atomically rename over the target.
    Un upload/salvare care pică la mijloc NU lasă fișierul final trunchiat —
    important pentru config-uri (un `sshd_config` corupt te blochează afară).
    `if_mtime` (opțional): commit-ul refuză dacă ținta s-a schimbat între timp."""
    conn = agent_or_raise(host_id)
    _stage_break(host_id, path)          # a staged "move as root" file is only hashed via chunks
    # sufix aleator: două upload-uri simultane pe aceeași cale nu se mai calcă pe
    # același temp (conținut amestecat), iar numele nu mai e predictibil (un
    # proces local nu poate pre-crea un symlink cu numele temp-ului)
    # 16 hex (nu 12): intră în tiparul `_upload_gc` (`[0-9a-f]{16,64}`), deci un temp orfan lăsat
    # de un one-shot întrerupt de o cădere de gateway e măturat oportunist, nu rămâne pe veci.
    tmp = "%s.wtpart.%s" % (path, uuid.uuid4().hex[:16])
    offset = 0
    buf = b""
    try:
        async for part in source:
            buf += part
            while len(buf) >= FS_CHUNK:
                block, buf = buf[:FS_CHUNK], buf[FS_CHUNK:]
                await _write_block(conn, tmp, offset, block)   # v55: binar; altfel base64
                offset += len(block)
        if buf or offset == 0:      # write at least once (creates empty files too)
            await _write_block(conn, tmp, offset, buf)
            offset += len(buf)
        # commit atomic: temp → final (os.replace pe agent)
        resp = await conn.request("fs_rename", path=tmp, to=path,
                                  overwrite=True, if_mtime=if_mtime, timeout=60)
        if not resp.get("ok"):
            if resp.get("code") == "conflict":
                raise FileConflict(resp.get("msg", "the file changed"))
            raise FileError(resp.get("msg", "eroare"))
        return offset
    except BaseException:
        # orice eșec (inclusiv anulare): curăță temp-ul, best-effort
        try:
            await conn.request("fs_delete", path=tmp, timeout=15)
        except Exception:
            pass
        raise


# ── [upload] Upload resumabil pe chunk-uri ────────────────────────────────────────────
# Spre deosebire de fs_write_stream (o singură cerere = tot fişierul), aici clientul taie fişierul
# în felii şi le trimite pe rând cu un `upload_id` STABIL. Temp-ul `.wtpart.<id>` persistă între
# cereri, deci o cădere de reţea — sau un restart de gateway — NU reia de la zero: clientul întreabă
# cât a aterizat (fs_list pe host = sursa de adevăr) şi continuă de acolo. Commit-ul e acelaşi rename
# atomic. Agentul e neatins: scrie deja pe offset (O_APPEND) şi listează cu mărimi.
_UPLOAD_UID = re.compile(r"^[0-9a-f]{16,64}$")     # id hex, lungime mărginită (anti path-trick)
_UPLOAD_STALE = 24 * 3600                          # temp-uri abandonate mai vechi → GC oportunist
_UPLOAD_TRACK_MAX = 4096                           # plafon pe dict-urile in-memory (anti creştere nemărginită)
_upload_offset: dict = {}                          # _upload_key(...) -> octeţi scrişi (fast-path)
_upload_locks: dict = {}                           # _upload_key(...) -> asyncio.Lock (serializează chunk-urile)


def _upload_key(host_id: int, path: str, upload_id: str) -> tuple:
    """The key of ALL in-memory upload state (offset, CRC, lock, reorder window): host, target
    path AND upload_id (3.6.9 re-review M1). Keyed by (host, upload_id) alone, a request for
    ANOTHER path that reused a visible id (`<path>.wtpart.<id>` is listed in the folder) shared
    the window of the original upload: its out-of-order block was written into the original's
    temp file — and into the SHA-256 of a staged "move as root" file. With the path in the key,
    a request only ever reaches the state of the temp file it names itself."""
    return (host_id, path, upload_id)



# ── [upload] Fereastră de reordonare pentru upload PIPELINED (transfers phase 2) ───────
# Clientul poate trimite până la WINDOW_K felii CONCURENT peste HTTP, ca să ascundă RTT-ul pe
# legături cu latenţă mare: corpurile urcă în paralel browser→gateway. DAR agentul scrie STRICT
# la offset == dimensiunea curentă a temp-ului (fs_write respinge orice altceva cu offset_conflict),
# deci gateway-ul TREBUIE să aplice feliile la agent în ordinea offset-ului. O felie sosită înaintea
# rândului ei (gap încă neumplut) îşi ţine octeţii într-un buffer MĂRGINIT per upload şi aşteaptă;
# felia care umple gap-ul le scrie pe toate, contiguu, în ordine — deci CRC-ul incremental de pe
# agent rămâne corect (octeţii ajung la agent tot în ordine). Peste plafon → 429 (backpressure):
# clientul încetineşte, nu umflăm memoria gateway-ului.
#
# Memoria ţinută per upload e plafonată la UPLOAD_WINDOW_MAX octeţi (= WINDOW_K × felia maximă a
# clientului, 16 MiB → 48 MiB). Doar feliile DEZORDONATE (offset > curent) ocupă bufferul; una la
# rând (offset == curent) se scrie imediat şi nu-l atinge, deci un upload SECVENŢIAL (fallback,
# client vechi) nu consumă nimic din el. Corpul fiecărei cereri e citit în memorie înainte de a
# prelua lock-ul (acolo se petrece urcarea paralelă); vârful tranzitoriu real e deci
# ~UPLOAD_WINDOW_MAX + concurenţă × felie — mărginit, documentat.
WINDOW_K = 3                                        # felii concurente aşteptate de la client
UPLOAD_CHUNK_MAX = 16 * 1024 * 1024
UPLOAD_WINDOW_MAX = WINDOW_K * UPLOAD_CHUNK_MAX
WINDOW_WAIT = 300.0                                 # cât aşteaptă o felie dezordonată să i se umple gap-ul


class _UploadWindow:
    """Starea de reordonare a unui singur upload. `cond` e UN SINGUR obiect per upload (altfel
    notify_all n-ar trezi waiterii altei cereri) şi împarte lock-ul cu `_upload_lock(key)`, ca
    felia (prin cond) şi commit/abort/status (prin lock) să se excludă reciproc pe acelaşi upload."""
    __slots__ = ("cond", "offset", "pending", "buffered", "user")

    def __init__(self, key, user=None):
        self.cond = asyncio.Condition(_upload_lock(key))
        self.user = user                       # who started it (re-review M1): nobody else may feed it
        self.offset = None                     # offset-ul aterizat (None = încă neconstatat de pe host)
        self.pending = {}                      # offset -> octeţii feliei dezordonate care aşteaptă
        self.buffered = 0                      # suma octeţilor din pending (plafon UPLOAD_WINDOW_MAX)


_upload_windows: dict = {}                          # _upload_key(...) -> _UploadWindow


def _upload_check_user(key, user) -> None:
    """A live upload belongs to the user who started it: another user's chunk, status, commit or
    abort for the same (host, path, upload_id) is refused (UploadForeign → 409), fail closed. Not
    keyed by user: two users' windows would then write the SAME temp file in parallel."""
    win = _upload_windows.get(key)
    if win is not None and win.user != user:
        raise UploadForeign("this upload was started by another user")


def _upload_window(key, user=None) -> "_UploadWindow":
    _upload_check_user(key, user)
    win = _upload_windows.get(key)
    if win is None:
        # acelaşi plafon-cu-evicţie ca restul dict-urilor: scoatem o fereastră INACTIVĂ (fără felii
        # în aşteptare — upload terminat/abandonat), niciodată una care încă ţine octeţi.
        if len(_upload_windows) >= _UPLOAD_TRACK_MAX:
            for k, w in list(_upload_windows.items()):
                if not w.pending:
                    del _upload_windows[k]
                    break
        win = _upload_windows[key] = _UploadWindow(key, user)
    return win


def _upload_lock(key) -> asyncio.Lock:
    lock = _upload_locks.get(key)
    if lock is None:
        lock = asyncio.Lock()
        # plafon cu EVICŢIE, nu îngheţ: „nu mai memorăm lock-uri noi" ar fi însemnat că exact
        # upload-urile de peste prag pierd serializarea (rasa de dublu-append pe care lock-ul
        # există s-o prevină). Scoatem cel mai vechi lock NEŢINUT (intrările abandonate — tab
        # închis după o eroare — se adună primele, în ordinea inserţiei).
        if len(_upload_locks) >= _UPLOAD_TRACK_MAX:
            for old_key, old in list(_upload_locks.items()):
                if not old.locked():
                    del _upload_locks[old_key]
                    break
        _upload_locks[key] = lock
    return lock


def _remember_offset(key, val: int) -> None:
    # acelaşi plafon-cu-evicţie: fără cache, fiecare chunk ar face stat pe host (corect, dar lent)
    if key not in _upload_offset and len(_upload_offset) >= _UPLOAD_TRACK_MAX:
        _upload_offset.pop(next(iter(_upload_offset)), None)
    _upload_offset[key] = val


def _upload_forget(key) -> None:
    """Uită offset-ul cache-uit. Lock-ul se scoate separat, DUPĂ ce a fost eliberat — scos din
    dict cât încă e ţinut, un aşteptător pe lock-ul vechi şi o cerere nouă (cu lock proaspăt)
    ar rula în paralel pe acelaşi upload."""
    _upload_offset.pop(key, None)
    _upload_crc.pop(key, None)
    _upload_windows.pop(key, None)     # starea de reordonare dispare odată cu upload-ul (commit/abort)


def upload_tmp(path: str, upload_id: str) -> str:
    if not _UPLOAD_UID.match(upload_id or ""):
        raise FileError("upload_id invalid")
    return "%s.wtpart.%s" % (path, upload_id)


async def _upload_landed(host_id: int, path: str, upload_id: str) -> int:
    """Câţi octeţi are temp-ul pe host (sursa de adevăr). 0 dacă nu există.

    Agent v50+: `fs_stat` — O(1), corect şi într-un director cu >FS_MAX_LIST intrări (unde `fs_list`
    trunchia şi resume-ul reluă din greşeală de la 0). Agent mai vechi: cădem pe `fs_list` (acelaşi
    comportament ca înainte) cât flota încă se actualizează."""
    conn = agent_or_raise(host_id)
    tmp = upload_tmp(path, upload_id)
    if (conn.agent_version or 0) >= 50:
        resp = await conn.request("fs_stat", path=tmp, timeout=30)
        if not resp.get("ok"):
            raise FileError(resp.get("msg", "eroare"))
        return int(resp.get("size", 0)) if resp.get("exists") else 0
    want = tmp.rsplit("/", 1)[-1]
    parent = path.rsplit("/", 1)[0] or "/"
    resp = await conn.request("fs_list", path=parent, timeout=30)
    if not resp.get("ok"):
        raise FileError(resp.get("msg", "eroare"))
    for e in resp.get("entries", []):
        if e.get("name") == want:
            return int(e.get("size", 0))
    return 0


async def _upload_gc(host_id: int, path: str, keep: str) -> None:
    """Mătură temp-uri de upload abandonate mai vechi de _UPLOAD_STALE. Tiparul e STRICT — exact
    `.wtpart.` + 32 hex (formatul pe care-l produce clientul, crypto.randomUUID) — ca să nu poată
    prinde din greşeală un fişier al utilizatorului care s-ar termina întâmplător cu `.wtpart.<hex>`."""
    try:
        conn = agent_or_raise(host_id)
        parent = path.rsplit("/", 1)[0] or "/"
        keep_name = upload_tmp(path, keep).rsplit("/", 1)[-1]
        resp = await conn.request("fs_list", path=parent, timeout=30)
        now = time.time()
        for e in resp.get("entries", []):
            name = e.get("name", "")
            # {16,64}, nu {32}: API-ul acceptă id-uri de 16–64 hex (_UPLOAD_UID) — UI-ul produce
            # mereu 32, dar un temp creat prin curl/script cu 16 hex nu era măturat NICIODATĂ.
            if (name != keep_name and re.search(r"\.wtpart\.[0-9a-f]{16,64}$", name)
                    and not e.get("dir") and now - int(e.get("mtime", now)) > _UPLOAD_STALE):
                try:
                    await conn.request("fs_delete", path=parent.rstrip("/") + "/" + name, timeout=10)
                except Exception:
                    pass
    except Exception:
        pass


async def fs_upload_status(host_id: int, path: str, upload_id: str, user=None) -> dict:
    """Câţi octeţi au aterizat pentru acest upload — de unde reia clientul. Agent v55: întoarce şi
    `crc32`, CRC-ul octeţilor DEJA pe disc, ca la un resume clientul să continue acumularea CRC-ului
    din offset-ul real (pe v54 clientul renunţa la verificare după un resume). CRC-ul se calculează pe
    un worker (fs_crc32 seed=True), care seed-uieşte şi starea agentului pentru FRAME_FSWRITE-urile de
    după; îl memorăm şi noi, ca `_upload_crc`, pentru compararea la commit fără re-citire."""
    conn = agent_or_raise(host_id)
    key = _upload_key(host_id, path, upload_id)
    _upload_check_user(key, user)
    n = await _upload_landed(host_id, path, upload_id)
    _remember_offset(key, n)
    # Resincronizăm şi fereastra de reordonare la adevărul de pe host: status e chemat la
    # resume/resync, când clientul a oprit trimiterea (nicio felie în zbor), deci e sigur să
    # re-ancorăm offset-ul (o felie dezordonată parcată şi-a atins oricum WINDOW_WAIT şi a căzut).
    _upload_window(key, user).offset = n
    out = {"offset": n}
    if n > 0 and (conn.agent_version or 0) >= AGENT_PROTO_BIN_FSWRITE:
        tmp = upload_tmp(path, upload_id)
        crc = await fs_crc32(host_id, tmp, seed=True)
        _remember_crc(key, crc)
        out["crc32"] = crc
    await _upload_gc(host_id, path, keep=upload_id)
    return out


# ── [upload] SHA-256 of staged "move as root" uploads (3.6.9 review M1, rootmove.py) ───────────────
# The `sudo` command that installs a staged inbox file checks it against the SHA-256 of the bytes
# that passed through THIS gateway — not of what is on the host when the command runs (the inbox
# belongs to the agent's user, who can swap it). The hash is built in `_drain_window`, where the
# blocks go to the agent strictly in offset order, so it covers exactly the bytes written. Fail
# closed: a block at an unexpected offset (a resync after someone else grew the temp file, a
# resume after a gateway restart), a second upload_id into the same path, or a one-shot write
# breaks the entry, and no command can be built from it.
STAGE_TTL = 24 * 3600
_STAGE_MAX = 512 * 20 + 256                       # ≥ rootmove.MAX_PLANS × MAX_FILES (+ slack), see stage_track


class _Stage:
    __slots__ = ("h", "off", "uid", "ok", "digest", "size", "at")

    def __init__(self):
        self.h = hashlib.sha256()
        self.off = 0
        self.uid = None
        self.ok = True
        self.digest = None
        self.size = None
        self.at = time.time()


_stages: dict = {}                                  # (host_id, path) -> _Stage


def stage_track(host_id: int, path: str) -> bool:
    """Start hashing what is uploaded into `path` (a staged inbox file) from offset 0. False when
    there is no room: only EXPIRED entries are evicted, never a live one (re-review L3: another
    user's plan would lose its hash) — the caller then refuses the plan (fail closed). With
    _STAGE_MAX ≥ rootmove.MAX_PLANS × rootmove.MAX_FILES that cannot happen while every entry
    belongs to a live plan."""
    now = time.time()
    if (host_id, path) not in _stages and len(_stages) >= _STAGE_MAX:
        for k, st in list(_stages.items()):
            if now - st.at > STAGE_TTL:
                del _stages[k]
        if len(_stages) >= _STAGE_MAX:
            return False
    _stages[(host_id, path)] = _Stage()
    return True


def stage_forget(host_id: int, path: str) -> None:
    _stages.pop((host_id, path), None)


def stage_result(host_id: int, path: str) -> Optional[tuple]:
    """(sha256 hex, size) of a staged upload that COMMITTED with every byte hashed here; else None."""
    st = _stages.get((host_id, path))
    if st is None or not st.ok or st.digest is None or time.time() - st.at > STAGE_TTL:
        return None
    return st.digest, st.size


def _stage_restart(host_id: int, path: str) -> None:
    """An aborted staged upload starts over (the client retries with a fresh temp)."""
    if (host_id, path) in _stages:
        _stages[(host_id, path)] = _Stage()


def _stage_break(host_id: int, path: str) -> None:
    st = _stages.get((host_id, path))
    if st is not None:
        st.ok = False


async def _stage_feed(st: "_Stage", base: int, blk: bytes) -> None:
    if not st.ok or st.digest is not None:
        st.ok = False
        return
    if base != st.off:
        st.ok = False
        return
    if len(blk) > 65536:
        await asyncio.to_thread(st.h.update, blk)    # hashlib releases the GIL: off the event loop
    else:
        st.h.update(blk)
    st.off += len(blk)


async def _drain_window(conn, tmp, key, win, stage=None) -> None:
    """Scrie la agent, STRICT în ordinea offset-ului, toate feliile pending CONTIGUE începând de la
    `win.offset`; avansează `win.offset` şi trezeşte waiterii la final. Chemat ţinând `win.cond`.
    Un bloc se re-taie în sub-blocuri de FS_CHUNK (1 MiB) exact ca înainte — agentul vede aceeaşi
    secvenţă de fs_write ca la un upload secvenţial, deci CRC-ul lui incremental rămâne corect.
    `stage` (upload „move as root"): octeţii scrişi intră, în ordine, în SHA-256-ul lui."""
    while win.offset in win.pending:
        blk = win.pending.pop(win.offset)
        win.buffered -= len(blk)
        base = win.offset
        try:
            if not blk:
                await _write_block(conn, tmp, base, b"", key=key)   # felie goală: creează temp-ul gol
            else:
                i = 0
                while i < len(blk):
                    sub = blk[i:i + FS_CHUNK]
                    await _write_block(conn, tmp, base + i, sub, key=key)
                    i += len(sub)
        except BaseException:
            if stage is not None:
                stage.ok = False      # what landed is unknown: no command from this upload
            raise
        if stage is not None:
            await _stage_feed(stage, base, blk)
        win.offset = base + len(blk)
        _remember_offset(key, win.offset)
    win.cond.notify_all()


async def fs_upload_chunk(host_id: int, path: str, upload_id: str, offset: int, source, user=None) -> int:
    """Adaugă o felie la temp. Clientul poate trimite până la WINDOW_K felii CONCURENT (pipelining);
    gateway-ul le aplică la agent STRICT în ordinea offset-ului (vezi _UploadWindow). O felie sosită
    înaintea rândului ei îşi ţine octeţii într-un buffer mărginit şi aşteaptă să i se umple gap-ul;
    felia care umple gap-ul le scrie contiguu. Un retry al unei felii deja aterizate e idempotent
    (întoarce offset-ul curent), unul suprapus parţial dă conflict, iar peste plafon → 429 (busy).
    Întoarce offset-ul aterizat (≥ sfârşitul feliei acesteia la succes)."""
    conn = agent_or_raise(host_id)
    tmp = upload_tmp(path, upload_id)
    key = _upload_key(host_id, path, upload_id)
    _upload_check_user(key, user)              # before reading the body: refused early, fail closed
    # Citim TOT corpul feliei în memorie ÎNAINTE de a prelua lock-ul. Aici se petrece urcarea
    # browser→gateway — în afara secţiunii critice, K felii urcă în paralel (ascund RTT-ul), iar
    # serializarea de mai jos atinge doar aplicarea la agent (rapidă, blocuri de 1 MiB).
    block = bytearray()
    async for part in source:
        if len(part) > UPLOAD_CHUNK_MAX - len(block):
            raise UploadTooLarge("upload chunk exceeds 16 MiB")
        block.extend(part)
    win = _upload_window(key, user)            # re-checked: the body read awaited
    stage = _stages.get((host_id, path))
    if stage is not None:
        if stage.uid is None:
            stage.uid = upload_id
        elif stage.uid != upload_id:          # a second upload into the same staged file
            stage.ok = False
            stage = None
    end = offset + len(block)
    async with win.cond:
        if win.offset is None:
            win.offset = await _upload_landed(host_id, path, upload_id)
            _remember_offset(key, win.offset)
        cur = win.offset
        # Felie GOALĂ la offset 0: creează temp-ul gol (fişier de 0 octeţi). Altă felie goală = no-op.
        if len(block) == 0:
            if offset == 0 and cur == 0 and 0 not in win.pending:
                win.pending[0] = b""
                await _drain_window(conn, tmp, key, win, stage)
            return win.offset
        if end <= cur:
            return win.offset                  # felie DEJA aterizată integral (retry după ack pierdut)
        if offset < cur:
            raise FileConflict("offset %d < %d (suprapunere parţială)" % (offset, cur))
        if offset in win.pending:
            return win.offset                  # dublură în zbor (aceeaşi felie, două cereri): no-op
        # offset >= cur. Doar feliile DEZORDONATE (offset > cur) ocupă bufferul mărginit.
        if offset > cur and win.buffered + len(block) > UPLOAD_WINDOW_MAX:
            raise UploadBusy("reorder window full (%d + %d > %d)"
                             % (win.buffered, len(block), UPLOAD_WINDOW_MAX))
        win.pending[offset] = block
        win.buffered += len(block)
        try:
            await _drain_window(conn, tmp, key, win, stage)
            # Aşteptăm ca felia noastră să fie scrisă (gap-ul dinaintea ei umplut de altă cerere).
            # `wait_for` eliberează lock-ul cât aşteaptă → felia care umple gap-ul poate rula.
            try:
                await asyncio.wait_for(
                    win.cond.wait_for(lambda: offset not in win.pending),
                    timeout=WINDOW_WAIT)
            except asyncio.TimeoutError:
                if win.pending.pop(offset, None) is not None:
                    win.buffered -= len(block)
                raise FileConflict("reorder window timeout before offset %d" % offset)
        except (FileConflict, UploadBusy):
            raise
        except BaseException:
            # Scrierea la agent a căzut (offset_conflict real, agent plecat): invalidăm starea ferestrei
            # şi cache-urile, ca următoarea cerere să re-constate adevărul de pe host (vezi auditul
            # 2026-09-23 — un chunk care moare după blocuri parţiale ducea la octeţi duplicaţi).
            win.pending.pop(offset, None)
            win.offset = None
            _upload_offset.pop(key, None)
            _upload_crc.pop(key, None)
            win.cond.notify_all()
            raise
        # Felia noastră a ieşit din pending: fie a fost scrisă (win.offset ≥ end), fie o eroare a
        # golit-o (win.offset resetat). Confirmăm că octeţii chiar au aterizat.
        if win.offset is None or win.offset < end:
            raise FileConflict("chunk at %d was not applied" % offset)
        return win.offset


async def fs_upload_commit(host_id: int, path: str, upload_id: str, if_mtime=None, crc32=None,
                           user=None) -> int:
    """Commit atomic: rename temp → ţintă (acelaşi mecanism ca fs_write_stream). Dacă clientul dă un
    `crc32`, verificăm integritatea temp-ului ÎNAINTE de rename — un fişier corupt nu ajunge niciodată
    la ţintă (îl ştergem şi eşuăm)."""
    conn = agent_or_raise(host_id)
    tmp = upload_tmp(path, upload_id)
    key = _upload_key(host_id, path, upload_id)
    _upload_check_user(key, user)
    # Sub acelaşi lock ca şi chunk-urile: altfel (două tab-uri pe acelaşi fişier) commit-ul putea
    # rula CRC + rename în timp ce un chunk al celuilalt tab era în mijlocul unui append — un bloc
    # aterizat între stat şi rename intra tăcut în fişierul comis.
    async with _upload_lock(key):
        _upload_check_user(key, user)
        total = _upload_offset.get(key)
        if total is None:
            total = await _upload_landed(host_id, path, upload_id)
        if crc32 is not None:
            # Agent v55: CRC-ul curent e deja acumulat incremental (din reply-urile FRAME_FSWRITE,
            # memorat în `_upload_crc`) → comparăm pe loc, FĂRĂ a re-citi fişierul (un temp de 17 GB
            # însemna minute de stall pe fs_crc32). Dacă nu-l avem cache-uit (resume la rece fără seed,
            # restart de gateway la mijloc) cădem pe re-citirea completă — corect, doar lent şi rar.
            cached = _upload_crc.get(key)
            if cached is not None and (conn.agent_version or 0) >= AGENT_PROTO_BIN_FSWRITE:
                got = cached
            else:
                got = await fs_crc32(host_id, tmp)
            if got != (int(crc32) & 0xffffffff):
                try:
                    await conn.request("fs_delete", path=tmp, timeout=15)
                except Exception:
                    pass
                _upload_forget(key)
                raise FileError("integrity check failed: CRC mismatch (got %d, expected %d)" % (got, crc32))
        stage = _stages.get((host_id, path))
        resp = await conn.request("fs_rename", path=tmp, to=path,
                                  overwrite=True, if_mtime=if_mtime, timeout=60)
        if not resp.get("ok"):
            if stage is not None:
                stage.ok = False
            if resp.get("code") == "conflict":
                raise FileConflict(resp.get("msg", "the file changed"))
            raise FileError(resp.get("msg", "eroare"))
        if stage is not None:
            # every committed byte went through _stage_feed, in order, for THIS upload — or no hash
            if stage.ok and stage.uid == upload_id and stage.digest is None and stage.off == int(total or 0):
                stage.digest, stage.size = stage.h.hexdigest(), stage.off
            else:
                stage.ok = False
        _upload_forget(key)
    _upload_locks.pop(key, None)          # abia după eliberare (vezi _upload_forget)
    return int(total or 0)


async def fs_upload_abort(host_id: int, path: str, upload_id: str, user=None) -> None:
    """Anulare: şterge temp-ul, best-effort. Sub lock, ca şi commit-ul (un chunk concurent
    ar putea altfel re-crea temp-ul imediat după delete)."""
    key = _upload_key(host_id, path, upload_id)
    _upload_check_user(key, user)
    async with _upload_lock(key):
        _upload_check_user(key, user)
        _upload_forget(key)
        _stage_restart(host_id, path)
        try:
            await agent_or_raise(host_id).request("fs_delete", path=upload_tmp(path, upload_id), timeout=15)
        except Exception:
            pass
    _upload_locks.pop(key, None)          # abia după eliberare (vezi _upload_forget)


# ── [files] delete / rename / mkdir / cwd, file errors ────────────────────────────────────────────

async def fs_delete(host_id: int, path: str, recursive: bool = False) -> None:
    resp = await agent_or_raise(host_id).request(
        "fs_delete", path=path, recursive=recursive)
    if not resp.get("ok"):
        raise FileError(resp.get("msg", "eroare"))


async def fs_rename(host_id: int, path: str, to: str) -> None:
    resp = await agent_or_raise(host_id).request(
        "fs_rename", path=path, to=to, overwrite=False)
    if not resp.get("ok"):
        raise FileError(resp.get("msg", "eroare"))


async def session_cwd(host_id: int, sid: str) -> str:
    """Directorul curent al shell-ului unei sesiuni (fără shell integration) —
    ca panoul de fișiere să se deschidă unde ești în terminal."""
    resp = await agent_or_raise(host_id).request("session_cwd", sid=sid)
    if not resp.get("ok"):
        raise FileError(resp.get("msg", "eroare"))
    return resp.get("cwd") or "~"


async def fs_mkdir(host_id: int, path: str, parents: bool = False) -> Optional[str]:
    """→ the ABSOLUTE path the agent created (it expands `~`), or None from an agent that does not
    report it."""
    resp = await agent_or_raise(host_id).request("fs_mkdir", path=path, parents=parents)
    if not resp.get("ok"):
        raise FileError(resp.get("msg", "eroare"))
    p = resp.get("path")
    return p if isinstance(p, str) else None


async def _fs_write_block(conn, path, offset, block) -> None:
    resp = await conn.request(
        "fs_write", path=path, offset=offset,
        data_b64=base64.b64encode(block).decode(), timeout=60)
    if not resp.get("ok"):
        # agent v50: refuză un append la offset ≠ dimensiunea reală (anti-dublare orbă). Îl mapăm
        # la un CONFLICT ca fs_upload_chunk să invalideze cache-ul, iar clientul să re-sincronizeze.
        if resp.get("code") == "offset_conflict":
            raise FileConflict(resp.get("msg", "offset conflict"))
        raise FileError(resp.get("msg", "eroare"))


class FileError(Exception):
    pass


class FileConflict(FileError):
    """Ținta s-a schimbat între citire și salvare — nu suprascriem orbește."""
    pass


class UploadForeign(FileConflict):
    """Another user's live upload (same host, path and upload_id): refused, 409 (re-review M1)."""
    pass


class UploadTooLarge(FileError):
    """Corpul feliei depăşeşte dimensiunea maximă acceptată."""


class UploadBusy(FileError):
    """Fereastra de reordonare a unui upload pipelined e plină (clientul a trimis prea multe felii
    înaintea rândului lor). Mapat la 429 în API: clientul dă backoff şi reîncearcă felia — nu e
    eroare, e backpressure. Definit lângă FileError fiindcă moşteneşte din ea (evaluat la import)."""
    pass


def actor_id(user) -> Optional[int]:
    """Contul în numele căruia se face o acţiune: userul cookie-ului, sau creatorul unui token."""
    return user.get("actor_id") if isinstance(user, dict) else user["id"]


async def stamp_session(result, user, origin: str = "web") -> None:
    """Cine a deschis sesiunea (3.6, §A.6.9 / Q5): Operatorii tastează doar în sesiunile LOR.
    Scris imediat după creare; un rând pre-3.6 (NULL) rămâne „al tuturor"."""
    sid = result.get("id") if isinstance(result, dict) else None
    uid = actor_id(user)
    if sid and uid:
        await db.execute("UPDATE sessions SET created_by_id=?, origin=? WHERE id=?",
                         uid, origin, sid)
