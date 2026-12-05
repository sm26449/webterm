"""Local control socket for `hostops backup --live` (ENCRYPTION-AT-REST.md §12.11.3 "Control socket
protocol", PR6c).

While encrypted recordings are active, a host-side backup of the RUNNING gateway never reads the
live volume itself: it asks this socket, and the gateway runs the same `backup_snapshot()` as every
in-app backup (barrier, pins, verify pass, emit pass), spools the portable WTS1 to a private file,
verifies it in full, and only then offers it for reading. No socket answer while the app runs →
the host backup is refused (hostops), never a direct read.

* **Creation** (boot, after `txhub.boot`, before routes serve): `DATA_DIR/.ctl` opened with
  O_NOFOLLOW and checked on its fd (directory, owned by the gateway uid, 0700); a leftover
  `backup.sock` is unlinked only if it is a socket of ours; `spool/` emptied. Anything else → no
  socket and a System health alarm (`health()`).
* **Peer**: SO_PEERCRED uid 0 or the gateway uid, checked before any byte is read; otherwise the
  connection is closed and audited.
* **Framing**: 4-byte big-endian length + payload; requests are JSON ≤ 4 KiB with `v` = 1, `op`,
  `id` and only the op's keys. Anything else → one `error` frame, then close.
* **Ops**: `snapshot.start {profile: "portable", recordings: "all"|"none"}`, `snapshot.read {snap,
  offset, length ≤ 1 MiB}` (a header frame + one data frame, from the spool only), `snapshot.release
  {snap}`. No secret crosses the socket except the archive bytes (a WTS1 whose portable envelope
  needs the MK; the passphrase layer is added by hostops).
* **Limits**: 2 connections, one snapshot in flight per process (txstore's slot, shared with the
  in-app and scheduled backups); first request ≤ 10 s, then ≤ 60 s between requests; each frame
  written within 30 s; `snapshot.start` answers within 15 min; a ready spool lives ≤ 15 min and
  ≤ 60 s without a read; free space ≥ estimate + 10 %; at most 2 ready spools, and the ready
  spools plus the new estimate ≤ half the filesystem. The in-flight slot is taken synchronously
  before the first await and released only when the worker has really finished.
* **Disconnect**: the worker owns a submitted snapshot (cancel flag, unlinks its spool on exit); the
  connection's ready spools are unlinked with it. Nothing is kept for a later connection.
* **Backup sets** (§12.10.2, `layout: "set"` on `snapshot.start`, with `set_id` and `run_id` hex32;
  a request without `layout` is the protocol above byte for byte): the spool holds the set core
  (`wts-content-3`, verified under the MK with its external list = the verify pass's) and the ready
  spool record OWNS the snapshot (pins): freed exactly once on `snapshot.release`, disconnect, the
  janitor's expiry, a deadline miss, an error, or a worker that finishes after its connection left.
  One immutable deadline (step-1 start + the hold budget) bounds the verify, every frame write and
  every read. `snapshot.objects {snap, after, limit 1–256}` pages the external list (answer ≤ 64 KiB);
  `snapshot.object {snap, gen, offset, length}` serves one external generation by the rules of
  `backup.ExternalServer` (one open object, sequential reads, re-hashed, `changed` aborts the run).
"""
import asyncio
import bisect
import contextlib
import re
import hashlib
import json
import logging
import os
import secrets
import socket
import stat
import struct
import threading
import time
from dataclasses import dataclass, field

from . import audit, backup, config

log = logging.getLogger("webterm.ctlsock")

CTL_DIR = ".ctl"
SOCK_NAME = "backup.sock"
SPOOL_DIR = "spool"
MAX_CONN = 2
FRAME_MAX = 4096
READ_MAX = 1 << 20
FIRST_REQ_SECS = 10.0
IDLE_SECS = 60.0
WRITE_SECS = 30.0
START_SECS = 900.0
SPOOL_LIFE_SECS = 900.0
SPOOL_IDLE_SECS = 60.0
SPACE_SLACK = 1.10
MAX_SPOOLS = 2                    # spool-uri gata ţinute deodată (toate conexiunile)
SPOOL_SHARE = 0.5                 # spool-urile gata + cel nou ≤ jumătate din sistemul de fişiere
VERSION = 1
OPS = {
    "snapshot.start": frozenset({"profile", "recordings"}),
    "snapshot.read": frozenset({"snap", "offset", "length"}),
    "snapshot.release": frozenset({"snap"}),
    "snapshot.objects": frozenset({"snap", "after", "limit"}),
    "snapshot.object": frozenset({"snap", "gen", "offset", "length"}),
}
# chei opționale, toate deodată sau niciuna (fără ele: protocolul de dinainte, octet cu octet)
OPTIONAL = {"snapshot.start": frozenset({"layout", "set_id", "run_id"})}
ANSWER_MAX = 64 * 1024                  # un răspuns JSON (snapshot.objects), nu un cadru de date
PAGE_MAX = 256
SET_HOLD_SECS = backup.txstore.BACKUP_HOLD_SECS     # termenul unui snapshot de set (testele îl scurtează)
_BASE_KEYS = frozenset({"v", "op", "id"})
_SNAP_RE_LEN = 32
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_PEERCRED = struct.Struct("3i")
_HEX32 = re.compile(r"[0-9a-f]{32}")


class _Proto(Exception):
    """A request outside the protocol: one error frame, then close."""


@dataclass
class _Spool:
    name: str
    fd: int
    size: int
    sha256: str
    conn: object
    created: float = field(default_factory=time.monotonic)
    last_read: float = field(default_factory=time.monotonic)
    snap: object = None                 # layout set: BackupSnapshot-ul deținut de spool (pin-uri)
    layout: object = None
    server: object = None
    entries: list = None                # [(gen, sha, len)] sortat, pentru paginare
    gens: list = None                   # gen-urile lui `entries`, calculate o dată (M2)
    busy: bool = False                  # o citire în thread: janitor-ul nu închide fd-urile de sub ea
    drop_pending: bool = False          # stop() a cerut închiderea în timpul unei citiri: la sfârșitul ei
    unlinked: bool = False              # numele a fost deja șters din spool (stop() cu o citire în curs)


@dataclass
class _State:
    server: object = None
    ctl_fd: int = None
    spool_fd: int = None
    conns: set = field(default_factory=set)
    spools: dict = field(default_factory=dict)
    inflight: object = None           # threading.Event al snapshot-ului în lucru
    janitor: object = None
    error: str = ""
    uid: int = None
    # teste: injectează un worker (fileobj, include, cancel) → None
    worker: object = None
    # teste: worker de set (fileobj, layout, include, cancel) → BackupSnapshot
    set_worker: object = None
    clock: object = time.monotonic


_s = _State()


def health():
    """(severity, key, params) for System health, or None when nothing is wrong / inactive."""
    if _s.error:
        return ("warning", "ctl_socket_unavailable", {"error": _s.error})
    return None


def active() -> bool:
    return _s.server is not None


def _fail(msg):
    _s.error = msg[:200]
    log.error("backup control socket not available: %s — host live backups are refused", msg)


# ── creation ────────────────────────────────────────────────────────────────


def _check_dir_fd(fd, what):
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
        raise OSError("%s is not a private directory of the gateway (owner/mode)" % what)


def _open_private_dir(parent_fd, name, what):
    try:
        os.mkdir(name, 0o700, dir_fd=parent_fd)
    except FileExistsError:
        pass
    try:
        fd = os.open(name, _DIR_FLAGS, dir_fd=parent_fd)
    except OSError as e:
        raise OSError("%s cannot be opened as a plain directory (%s)" % (what, e.strerror)) from None
    try:
        _check_dir_fd(fd, what)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _prepare(data_dir):
    """→ (ctl fd, spool fd), with a leftover socket removed and the spool emptied."""
    data_fd = os.open(str(data_dir), _DIR_FLAGS)
    try:
        ctl = _open_private_dir(data_fd, CTL_DIR, CTL_DIR)
    finally:
        os.close(data_fd)
    try:
        try:
            st = os.stat(SOCK_NAME, dir_fd=ctl, follow_symlinks=False)
        except FileNotFoundError:
            st = None
        if st is not None:
            if not stat.S_ISSOCK(st.st_mode) or st.st_uid != os.geteuid():
                raise OSError("%s/%s exists and is not our socket" % (CTL_DIR, SOCK_NAME))
            os.unlink(SOCK_NAME, dir_fd=ctl)
        spool = _open_private_dir(ctl, SPOOL_DIR, CTL_DIR + "/" + SPOOL_DIR)
        try:
            for n in os.listdir(spool):
                sst = os.stat(n, dir_fd=spool, follow_symlinks=False)
                if not stat.S_ISREG(sst.st_mode):
                    raise OSError("the backup spool holds a non-regular entry")
                os.unlink(n, dir_fd=spool)
        except BaseException:
            os.close(spool)
            raise
    except BaseException:
        os.close(ctl)
        raise
    return ctl, spool


def _bind(ctl):
    """The socket bound THROUGH the directory fd (/proc/self/fd/N/…), never a path walk."""
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.bind("/proc/self/fd/%d/%s" % (ctl, SOCK_NAME))
        os.chmod(SOCK_NAME, 0o600, dir_fd=ctl)
        st = os.stat(SOCK_NAME, dir_fd=ctl, follow_symlinks=False)
        if not stat.S_ISSOCK(st.st_mode) or st.st_uid != os.geteuid():
            raise OSError("the bound socket is not ours")
        sock.listen(MAX_CONN)
        sock.setblocking(False)
    except BaseException:
        sock.close()
        raise
    return sock


async def start(data_dir=None) -> bool:
    """Boot (encrypted recordings active only). False = no socket (alarm set): host live backups
    are refused until the next boot fixes it."""
    await stop()
    _s.error = ""
    _s.uid = os.geteuid()
    try:
        ctl, spool = _prepare(config.DATA_DIR if data_dir is None else data_dir)
    except OSError as e:
        _fail(str(e))
        return False
    try:
        sock = _bind(ctl)
        _s.server = await asyncio.start_unix_server(_handle, sock=sock)
    except OSError as e:
        os.close(spool)
        os.close(ctl)
        _fail("cannot bind %s/%s: %s" % (CTL_DIR, SOCK_NAME, e.strerror or e))
        return False
    _s.ctl_fd, _s.spool_fd = ctl, spool
    _s.janitor = asyncio.get_running_loop().create_task(_janitor())
    return True


async def stop() -> None:
    if _s.janitor is not None:
        _s.janitor.cancel()
        _s.janitor = None
    if _s.server is not None:
        _s.server.close()
        with contextlib.suppress(Exception):
            await _s.server.wait_closed()
        _s.server = None
    if _s.inflight is not None:
        _s.inflight.set()
    for sp in list(_s.spools.values()):
        if sp.busy:
            # L1: o citire e în curs într-un thread: fd-urile nu se închid de sub ea; se eliberează
            # la sfârșitul ei (_busy_done). Numele însă se șterge ACUM, cât spool_fd e încă deschis
            # (audit 2026-12-05 L1): mai târziu directorul nu mai e al nostru, iar fișierul rămânea pe
            # disc până la pornirea următoare. Citirea continuă pe fd-ul deschis (unlink nu-l afectează).
            if not sp.unlinked:         # L-d (review): un al doilea stop() nu-l mai caută
                _unlink_spool(sp.name)
                sp.unlinked = True
            sp.drop_pending = True
            continue
        _drop(sp)
    if _s.ctl_fd is not None:
        with contextlib.suppress(OSError):
            os.unlink(SOCK_NAME, dir_fd=_s.ctl_fd)
        os.close(_s.ctl_fd)
        _s.ctl_fd = None
    if _s.spool_fd is not None:
        os.close(_s.spool_fd)
        _s.spool_fd = None


# ── spools ──────────────────────────────────────────────────────────────────


def _unlink_spool(name):
    if _s.spool_fd is not None:
        with contextlib.suppress(FileNotFoundError, OSError):
            os.unlink(name, dir_fd=_s.spool_fd)


def _drop(sp):
    """Idempotent (L1): the fd is closed once; a second call never closes a number reused since."""
    _s.spools.pop(sp.name, None)
    _free_holder(sp)
    fd, sp.fd = sp.fd, None
    if fd is not None and fd >= 0:
        with contextlib.suppress(OSError):
            os.close(fd)
        if not sp.unlinked:
            # după stop() + start(), spool_fd e alt director: un nume deja șters nu se mai caută în el
            _unlink_spool(sp.name)


def _busy_done(sp):
    """End of a read in a thread: a drop stop() deferred meanwhile happens now."""
    sp.busy = False
    if sp.drop_pending:
        _drop(sp)


def _free_holder(sp):
    """§12.10.2: the set snapshot (open object fd, pins) is freed exactly once, whoever gets here first."""
    snap, sp.snap = sp.snap, None
    if sp.server is not None:
        sp.server.close()
    if snap is not None:
        snap.release()


def _remaining(sp):
    return None if sp.snap is None else backup.snapshot_remaining(sp.snap)


def expire_spools():
    """A ready spool lives ≤ 15 min, and ≤ 60 s without a read. → how many were removed."""
    now = _s.clock()
    n = 0
    for sp in list(_s.spools.values()):
        if sp.busy:
            # o citire e în curs într-un thread: închiderea fd-ului de sub pread l-ar putea face să
            # citească alt fișier (numărul refolosit); termenul îl oprește oricum în citire (snap.check)
            continue
        left = _remaining(sp)
        if now - sp.created > SPOOL_LIFE_SECS or now - sp.last_read > SPOOL_IDLE_SECS or (left is not None and left <= 0):
            log.warning("backup spool %s expired unread — removed", sp.name[:8])
            _drop(sp)
            n += 1
    return n


async def _janitor():
    while True:
        await asyncio.sleep(5)
        expire_spools()


def _estimate():
    """Bytes the spool may need: the DB and every file under transcripts/ (and arhiva/). The
    admission adds the DB copy (backup.db_size) and the reserve (backup.headroom)."""
    n = 0
    for p in (config.DB_PATH, config.DATA_DIR / "webterm.db-wal"):
        with contextlib.suppress(OSError):
            n += os.stat(str(p)).st_size
    for d in (config.TRANSCRIPT_DIR, config.ARCHIVE_DIR):
        with contextlib.suppress(OSError):
            with os.scandir(str(d)) as it:
                for e in it:
                    with contextlib.suppress(OSError):
                        if e.is_file(follow_symlinks=False):
                            n += e.stat(follow_symlinks=False).st_size
    return n


def _fs_size(dir_fd):
    st = os.fstatvfs(dir_fd)
    return st.f_blocks * st.f_frsize


def _set_worker(fd, name, include, cancel, spool_fd, layout):
    """Layout `set`: the core into the spool, verified under the MK against the verify pass's
    external list, all under the snapshot's deadline. → (size, sha256 hex, unpacked, snapshot);
    the snapshot is the caller's from here. On any failure: snapshot released, spool unlinked."""
    ok = False
    snap = None
    try:
        budget = backup.write_budget(max(backup.HEADROOM_MIN, _fs_size(spool_fd) // backup.HEADROOM_DIV))
        with budget, os.fdopen(os.dup(fd), "w+b") as f:
            if _s.set_worker is not None:
                snap = _s.set_worker(f, layout, include, cancel)
            else:
                snap = backup.spool_set_snapshot(f, layout, include, cancel)
            layout.freeze()                     # sortare, digest, Σ: aici, în thread, nu pe loop (M2)
            if cancel.is_set():
                raise backup.SnapshotBusy("cancelled")
            size, sha, unpacked = backup.verify_spool(f, layout=layout, check=snap.check)
        if cancel.is_set():
            raise backup.SnapshotBusy("cancelled")
        ok = True
        return size, sha, unpacked, snap
    finally:
        if not ok:
            if snap is not None:
                snap.release()
            with contextlib.suppress(OSError):
                os.close(fd)
            with contextlib.suppress(OSError):
                os.unlink(name, dir_fd=spool_fd)


def _worker(fd, name, include, cancel, spool_fd):
    """Runs in a thread and OWNS the spool from submit: writes the WTS1, fsyncs, verifies it in
    full, and on any failure or cancel unlinks it before returning. → (size, sha256 hex, unpacked
    size of its tar stream)."""
    ok = False
    try:
        # M2: buget dur pe volumul viu — worker-ul se opreşte (şi şterge spool-ul) înainte de rezervă
        budget = backup.write_budget(max(backup.HEADROOM_MIN, _fs_size(spool_fd) // backup.HEADROOM_DIV))
        with budget, os.fdopen(os.dup(fd), "w+b") as f:
            if _s.worker is not None:
                _s.worker(f, include, cancel)
            else:
                backup.spool_live_snapshot(f, include, cancel)
            if cancel.is_set():
                raise backup.SnapshotBusy("cancelled")
            size, sha, unpacked = backup.verify_spool(f)
        if cancel.is_set():
            raise backup.SnapshotBusy("cancelled")
        ok = True
        return size, sha, unpacked
    finally:
        if not ok:
            with contextlib.suppress(OSError):
                os.close(fd)
            with contextlib.suppress(OSError):
                os.unlink(name, dir_fd=spool_fd)


# ── protocol ────────────────────────────────────────────────────────────────


def _frame(payload: bytes) -> bytes:
    return struct.pack(">I", len(payload)) + payload


async def _send(writer, obj=None, raw=None, sp=None):
    data = _frame(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode() if raw is None else raw)
    timeout = WRITE_SECS
    if sp is not None and sp.snap is not None:
        # §12.10.2: fiecare cadru al unui snapshot de set, mărginit și de termenul lui
        left = _remaining(sp)
        if left <= 0:
            raise asyncio.TimeoutError()
        timeout = min(WRITE_SECS, left)
    writer.write(data)
    await asyncio.wait_for(writer.drain(), timeout)


async def _read_request(reader, timeout):
    try:
        head = await asyncio.wait_for(reader.readexactly(4), timeout)
    except asyncio.IncompleteReadError as e:
        if not e.partial:
            return None                         # EOF curat între cereri
        raise _Proto("truncated frame") from None
    (n,) = struct.unpack(">I", head)
    if n == 0 or n > FRAME_MAX:
        raise _Proto("frame size")
    try:
        body = await asyncio.wait_for(reader.readexactly(n), timeout)
    except asyncio.IncompleteReadError:
        raise _Proto("truncated frame") from None
    try:
        req = json.loads(body.decode("utf-8"), parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
    except (ValueError, UnicodeDecodeError):
        raise _Proto("invalid json") from None
    if type(req) is not dict or req.get("v") != VERSION or req.get("op") not in OPS:
        raise _Proto("version or op")
    opt = OPTIONAL.get(req["op"], frozenset())
    if set(req) - _BASE_KEYS - OPS[req["op"]] - opt or not OPS[req["op"]] <= set(req) or "id" not in req:
        raise _Proto("keys")
    if opt & set(req) and not opt <= set(req):
        raise _Proto("keys")
    if type(req["id"]) not in (int, str) or (type(req["id"]) is str and len(req["id"]) > 64):
        raise _Proto("id")
    return req


async def _audit(peer, op, status, det=""):
    with contextlib.suppress(Exception):
        await audit.record(time.time(), "ctl:uid=%d" % peer[1], "local", "CTL", "/ctl/%s" % op, status,
                           ("pid=%d %s" % (peer[0], det)).strip())


def peer_uid(sock) -> int:
    """SO_PEERCRED uid of the other end of a connected AF_UNIX socket (OSError when unreadable)."""
    return _PEERCRED.unpack(sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _PEERCRED.size))[1]


def peer_ok(uid) -> bool:
    """SO_PEERCRED uid, as this namespace sees it: root or the gateway's own uid (fail closed)."""
    return uid in (0, _s.uid)


async def _handle(reader, writer):
    sock = writer.get_extra_info("socket")
    try:
        pid, uid, _gid = _PEERCRED.unpack(sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _PEERCRED.size))
    except OSError:
        writer.close()
        return
    peer = (pid, uid)
    if len(_s.conns) >= MAX_CONN:
        await _audit(peer, "connect", 429, "too many connections")
        writer.close()
        return
    if not peer_ok(uid):
        # o identitate străină nu ajunge să trimită niciun octet (verificat înainte de citire)
        await _audit(peer, "connect", 403, "peer uid refused")
        writer.close()
        return
    conn = object()
    _s.conns.add(conn)
    try:
        first = True
        while True:
            try:
                req = await _read_request(reader, FIRST_REQ_SECS if first else IDLE_SECS)
            except _Proto as e:
                await _audit(peer, "protocol", 400, str(e))
                with contextlib.suppress(Exception):
                    await _send(writer, {"ok": False, "error": "protocol"})
                return
            if req is None:
                return
            first = False
            op = req["op"]
            if op == "snapshot.start":
                if not await _op_start(req, reader, writer, conn, peer):
                    return
            elif op == "snapshot.read":
                if not await _op_read(req, writer, conn, peer):
                    return
            elif op == "snapshot.objects":
                if not await _op_objects(req, writer, conn, peer):
                    return
            elif op == "snapshot.object":
                if not await _op_object(req, writer, conn, peer):
                    return
            else:
                sp = _s.spools.get(req["snap"]) if type(req["snap"]) is str else None
                if sp is None or sp.conn is not conn:
                    await _send(writer, {"ok": False, "id": req["id"], "error": "unknown-snapshot"})
                    return
                _drop(sp)
                await _audit(peer, op, 200, sp.name[:8])
                await _send(writer, {"ok": True, "id": req["id"]})
    except (asyncio.TimeoutError, ConnectionError, OSError) as e:
        await _audit(peer, "disconnect", 408, type(e).__name__)
    finally:
        _s.conns.discard(conn)
        for sp in [x for x in _s.spools.values() if x.conn is conn]:
            if sp.busy:                         # conexiunea a căzut în timpul unei citiri (L1)
                sp.drop_pending = True
                continue
            _drop(sp)
        with contextlib.suppress(Exception):
            writer.close()


async def _op_start(req, reader, writer, conn, peer):
    rid = req["id"]
    if req["profile"] != "portable" or req["recordings"] not in ("all", "none"):
        await _send(writer, {"ok": False, "id": rid, "error": "protocol"})
        return False
    layout = None
    if "layout" in req:
        if req["layout"] != "set" or any(type(req[k]) is not str or not _HEX32.fullmatch(req[k])
                                         for k in ("set_id", "run_id")):
            await _audit(peer, "snapshot.start", 400, "bad set layout")
            await _send(writer, {"ok": False, "id": rid, "error": "protocol"})
            return False
        layout = backup.SetLayout(bytes.fromhex(req["set_id"]), bytes.fromhex(req["run_id"]), SET_HOLD_SECS)
    if (_s.inflight is not None or any(sp.conn is conn for sp in _s.spools.values())
            or len(_s.spools) >= MAX_SPOOLS):
        await _audit(peer, "snapshot.start", 409, "busy")
        await _send(writer, {"ok": False, "id": rid, "code": "backup.busy"})
        return True
    # M3: slotul se ia SINCRON, înainte de primul await (estimarea de spaţiu): două conexiuni nu
    # pot trece amândouă de verificarea de mai sus. Se eliberează pe orice cale, şi doar după ce
    # worker-ul s-a terminat efectiv (callback pe viitorul lui), nu când pleacă peer-ul.
    cancel = threading.Event()
    _s.inflight = cancel
    fut = None
    try:
        try:
            vfs = os.fstatvfs(_s.spool_fd)
            need = await asyncio.to_thread(_estimate)
            dbn = await asyncio.to_thread(backup.db_size)
            held = sum(sp.size for sp in _s.spools.values())
            total = vfs.f_blocks * vfs.f_frsize
            keep = max(backup.HEADROOM_MIN, total // backup.HEADROOM_DIV)
            # Codex M2: spool-ul (estimare + 10 %) ŞI copia DB-ului care coexistă cu el (cea a
            # snapshot-ului, apoi cea extrasă la verificare) peste rezerva gateway-ului; spool-urile
            # gata + acesta ≤ SPOOL_SHARE din disc (discul e comun cu restul sistemului)
            if (vfs.f_bavail * vfs.f_frsize < need * SPACE_SLACK + dbn + keep
                    or held + need * SPACE_SLACK > total * SPOOL_SHARE):
                await _audit(peer, "snapshot.start", 507, "no space")
                await _send(writer, {"ok": False, "id": rid, "code": "backup.noSpace"})
                return True
        except OSError:
            await _audit(peer, "snapshot.start", 507, "space unknown")
            await _send(writer, {"ok": False, "id": rid, "code": "backup.noSpace"})
            return True
        if cancel.is_set():                     # stop() între timp
            return False
        name = secrets.token_hex(16)
        fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                     dir_fd=_s.spool_fd)
        # L-b (review 2026-12-05): worker-ul primește propria copie a fd-ului directorului spool. stop()
        # închide _s.spool_fd cât worker-ul încă rulează; cu fd-ul capturat, ștergerea lui la anulare
        # mergea pe un fd închis (sau refolosit între timp), iar spool-ul parțial rămânea pe disc.
        # Copia o închide cine preia spool-ul: _orphaned, ramura de eșec sau înregistrarea.
        try:
            wdir = os.dup(_s.spool_fd)
        except OSError:
            _close_fd(fd)
            with contextlib.suppress(OSError):
                os.unlink(name, dir_fd=_s.spool_fd)
            raise
        loop = asyncio.get_running_loop()
        # de aici worker-ul e proprietarul spool-ului (îl şterge el la eşec / anulare)
        try:
            if layout is None:
                fut = loop.run_in_executor(None, _worker, fd, name, req["recordings"] == "all", cancel, wdir)
            else:
                fut = loop.run_in_executor(None, _set_worker, fd, name, req["recordings"] == "all", cancel,
                                           wdir, layout)
        except BaseException:
            _close_fd(fd)
            with contextlib.suppress(OSError):
                os.unlink(name, dir_fd=wdir)
            _close_fd(wdir)
            raise
        fut.add_done_callback(_clear_inflight(cancel, unless_ready=True))
    finally:
        if fut is None:
            _clear_inflight(cancel)(None)
    watch = asyncio.ensure_future(reader.read(1))
    try:
        done, _p = await asyncio.wait({fut, watch}, timeout=START_SECS, return_when=asyncio.FIRST_COMPLETED)
    except BaseException:
        # task-ul conexiunii anulat (oprire): worker-ul e oprit, slotul îl eliberează callback-ul lui
        cancel.set()
        fut.add_done_callback(_orphaned(fd, name, wdir))
        if fut.done():                          # callback-ul „unless_ready" a trecut deja
            _clear_inflight(cancel)(None)
        raise
    finally:
        if not watch.done():
            watch.cancel()
            # anularea se livrează asincron: aşteptăm s-o ia, altfel StreamReader are încă un cititor
            await asyncio.wait([watch])
    if watch in done and fut in done and watch.result():
        done = {watch}                          # octeţi neaşteptaţi în timpul snapshot-ului = încălcare
    if fut not in done:
        # deconectare (sau octeţi neaşteptaţi) în timpul snapshot-ului, ori bugetul de 15 min depăşit
        cancel.set()
        fut.add_done_callback(_orphaned(fd, name, wdir))
        if fut.done():                          # gata, dar peer-ul a încălcat protocolul: slotul liber
            _clear_inflight(cancel)(None)
        why = "timeout" if not done else "peer gone"
        await _audit(peer, "snapshot.start", 408, why)
        if not done:
            with contextlib.suppress(Exception):
                await _send(writer, {"ok": False, "id": rid, "code": "backup.busy"})
        return False
    try:
        try:
            res = fut.result()
        finally:
            # NB: nimeni nu apelează fut.cancel(); un viitor anulat în timp ce worker-ul rulează ar
            # închide fd/wdir sub el. Nu adăugaţi cancel() pe viitorul executorului.
            if fut.cancelled():
                _orphaned(fd, name, wdir)(fut)  # worker-ul n-a rulat: spool-ul îl ștergem noi
            elif fut.exception() is not None:
                _close_fd(wdir)                 # worker-ul a șters deja spool-ul, prin wdir
        snap = None
        if layout is None:
            size, sha, unpacked = res
        else:
            size, sha, unpacked, snap = res
    except backup.NoSpace:
        await _audit(peer, "snapshot.start", 507, "no space (budget)")
        await _send(writer, {"ok": False, "id": rid, "code": "backup.noSpace"})
        return True
    except backup.SnapshotBusy:
        await _audit(peer, "snapshot.start", 409, "busy")
        await _send(writer, {"ok": False, "id": rid, "code": "backup.busy"})
        return True
    except Exception as e:                      # noqa: BLE001 — un eşec e un răspuns, nu o cădere
        log.warning("live backup snapshot failed: %s", type(e).__name__)
        await _audit(peer, "snapshot.start", 500, type(e).__name__)
        await _send(writer, {"ok": False, "id": rid, "code": "backup.failed"})
        return True
    if _s.spool_fd is None:
        # stop() a venit între sfârșitul worker-ului și aici: nimeni nu mai citește spool-ul, iar
        # _drop n-ar mai avea director în care să-l șteargă
        _orphaned(fd, name, wdir)(fut)
        # slotul îl ţinea conexiunea („unless_ready"): fără eliberare, după stop()+start() orice
        # snapshot.start ar răspunde busy (re-review L)
        _clear_inflight(cancel)(None)
        return False
    _close_fd(wdir)                             # de aici spool-ul înregistrat folosește _s.spool_fd
    sp = _Spool(name, fd, size, sha, conn, created=_s.clock(), last_read=_s.clock())
    if snap is not None:
        sp.snap, sp.layout = snap, layout
        sp.server = backup.ExternalServer(snap, layout)
        # înghețate în thread-ul worker-ului (sortare, digest, Σ): aici doar referințe, O(1) pe loop
        sp.entries, sp.gens = layout.entries(), layout.gens
    _s.spools[name] = sp
    # slotul trece la spool-ul gata în acelaşi pas sincron (bugetul de spool-uri îl vede imediat)
    _clear_inflight(cancel)(None)
    if snap is None:
        await _audit(peer, "snapshot.start", 200, "size=%d" % size)
        # `unpacked`: mărimea exactă a tar-ului din WTS1, pe care hostops o declară în antetul WTBK2
        await _send(writer, {"ok": True, "id": rid, "snap": name, "size": size, "sha256": sha, "unpacked": unpacked})
        return True
    left = _remaining(sp)
    if left <= 0:
        _drop(sp)
        await _audit(peer, "snapshot.start", 408, "deadline")
        await _send(writer, {"ok": False, "id": rid, "code": "backup.deadline"})
        return False
    await _audit(peer, "snapshot.start", 200, "set size=%d external=%d" % (size, len(sp.entries)))
    await _send(writer, {"ok": True, "id": rid, "snap": name, "size": size, "sha256": sha, "unpacked": unpacked,
                         "installation": layout.installation.hex(), "external": len(sp.entries),
                         "external_bytes": layout.external_bytes(), "external_digest": layout.digest().hex(),
                         "deadline_ms": max(1, int(left * 1000))}, sp=sp)
    return True


def _close_fd(fd):
    with contextlib.suppress(OSError):
        os.close(fd)


def _orphaned(fd, name, wdir):
    """The worker finished after its connection was gone: a spool nobody will read is removed, and
    a set snapshot it produced is released (its pins would otherwise outlive everyone). `wdir` is
    the worker's own copy of the spool directory fd (review L-b): still valid after a stop()."""
    def done(f):
        try:
            if f.cancelled() or f.exception() is None:
                res = None if f.cancelled() else f.result()
                if type(res) is tuple and len(res) == 4 and res[3] is not None:
                    res[3].release()
                _close_fd(fd)
                with contextlib.suppress(OSError):
                    os.unlink(name, dir_fd=wdir)
            # altfel worker-ul a eșuat și a șters deja spool-ul, prin același wdir
        finally:
            _close_fd(wdir)
    return done


def _clear_inflight(cancel, unless_ready=False):
    """`unless_ready`: a worker that produced a spool for a connection still waiting for it leaves
    the slot to that connection, which releases it only once the spool is registered (no window
    in which neither the slot nor the spool counts)."""
    def done(f):
        if (unless_ready and f is not None and not f.cancelled() and f.exception() is None
                and not cancel.is_set()):
            return
        if _s.inflight is cancel:
            _s.inflight = None
    return done


async def _op_read(req, writer, conn, peer):
    rid = req["id"]
    sp = _s.spools.get(req["snap"]) if type(req["snap"]) is str else None
    off, n = req["offset"], req["length"]
    if (sp is None or sp.conn is not conn or type(off) is not int or type(n) is not int
            or off < 0 or n < 0 or n > READ_MAX or off > sp.size):
        await _send(writer, {"ok": False, "id": rid, "error": "bad-read"})
        return False
    n = min(n, sp.size - off)
    if sp.snap is not None and _remaining(sp) <= 0:
        _drop(sp)
        await _send(writer, {"ok": False, "id": rid, "code": "backup.deadline"})
        return False
    sp.busy = True
    try:
        data = await asyncio.to_thread(os.pread, sp.fd, n, off)
    finally:
        _busy_done(sp)
    if len(data) != n:
        _drop(sp)
        await _send(writer, {"ok": False, "id": rid, "code": "backup.failed"})
        return False
    sp.last_read = _s.clock()
    await _send(writer, {"ok": True, "id": rid, "offset": off, "length": n}, sp=sp)
    await _send(writer, raw=data, sp=sp)
    return True


def _set_spool(req, conn):
    sp = _s.spools.get(req["snap"]) if type(req["snap"]) is str else None
    return sp if sp is not None and sp.conn is conn and sp.snap is not None else None


def _page(sp, after, limit):
    """One page of the external list: bisect on the gens computed once (M2), O(log N + limit)."""
    i = bisect.bisect_right(sp.gens, bytes.fromhex(after)) if after else 0
    page = sp.entries[i:i + limit]
    return [[g.hex(), sha.hex(), n] for g, sha, n in page], i + limit < len(sp.gens)


async def _op_objects(req, writer, conn, peer):
    """`snapshot.objects {snap, after, limit}` → `{items: [[gen, sha256, len]…], more}` in gen order."""
    rid = req["id"]
    sp = _set_spool(req, conn)
    after, limit = req["after"], req["limit"]
    if (sp is None or type(limit) is not int or not 1 <= limit <= PAGE_MAX or type(after) is not str
            or (after and not _HEX32.fullmatch(after))):
        await _audit(peer, "snapshot.objects", 400, "bad request")
        await _send(writer, {"ok": False, "id": rid, "error": "bad-objects"})
        return False
    if _remaining(sp) <= 0:
        _drop(sp)
        await _send(writer, {"ok": False, "id": rid, "code": "backup.deadline"})
        return False
    items, more = _page(sp, after, limit)
    doc = {"ok": True, "id": rid, "items": items, "more": more}
    sp.last_read = _s.clock()
    await _send(writer, doc, sp=sp)
    return True


async def _op_object(req, writer, conn, peer):
    """`snapshot.object {snap, gen, offset, length}` → header frame + data frame (backup.ExternalServer)."""
    rid = req["id"]
    sp = _set_spool(req, conn)
    gen, off, n = req["gen"], req["offset"], req["length"]
    if (sp is None or type(gen) is not str or not _HEX32.fullmatch(gen) or type(off) is not int or off < 0
            or type(n) is not int or not 1 <= n <= READ_MAX):
        await _audit(peer, "snapshot.object", 400, "bad request")
        await _send(writer, {"ok": False, "id": rid, "error": "bad-object"})
        return False
    sp.busy = True
    try:
        data = await asyncio.to_thread(sp.server.read, bytes.fromhex(gen), off, n)
    except backup.SetServeError as e:
        _drop(sp)                               # o încălcare sau `changed` oprește rularea: nimic publicat
        await _audit(peer, "snapshot.object", 409 if e.code == "changed" else 400, e.code)
        await _send(writer, {"ok": False, "id": rid, "code": "backup.changed" if e.code == "changed" else "",
                             "error": "changed" if e.code == "changed" else "bad-object"})
        return False
    except backup.txstore.BackupBusy:
        _drop(sp)
        await _audit(peer, "snapshot.object", 408, "deadline")
        await _send(writer, {"ok": False, "id": rid, "code": "backup.deadline"})
        return False
    except (backup.txstore.GenCorrupt, OSError) as e:
        _drop(sp)
        await _audit(peer, "snapshot.object", 500, type(e).__name__)
        await _send(writer, {"ok": False, "id": rid, "code": "backup.changed", "error": "changed"})
        return False
    finally:
        _busy_done(sp)
    sp.last_read = _s.clock()
    await _send(writer, {"ok": True, "id": rid, "gen": gen, "offset": off, "length": len(data)}, sp=sp)
    await _send(writer, raw=data, sp=sp)
    return True


# ── client (hostops backup --live) ──────────────────────────────────────────


class ClientError(Exception):
    """The socket did not answer, refused, or the snapshot failed (`code` when it said why)."""

    def __init__(self, msg, code=""):
        super().__init__(msg)
        self.code = code


def socket_path(data_dir=None):
    return os.path.join(str(config.DATA_DIR if data_dir is None else data_dir), CTL_DIR, SOCK_NAME)


class Client:
    """Blocking client: one connection, one snapshot, written into `out` (a private temp file)."""

    def __init__(self, path, *, connect_timeout=10.0, start_timeout=START_SECS + 60, io_timeout=WRITE_SECS + 30):
        self.path = path
        self.start_timeout = start_timeout
        self.io_timeout = io_timeout
        st = os.stat(path, follow_symlinks=False)
        if not stat.S_ISSOCK(st.st_mode):
            raise ClientError("the backup control socket is not a socket")
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(connect_timeout)
        try:
            self.sock.connect(path)
        except OSError as e:
            self.sock.close()
            raise ClientError("the gateway did not answer on its backup control socket (%s)" % (e.strerror or e)) from None
        self._id = 0

    def close(self):
        with contextlib.suppress(OSError):
            self.sock.close()

    def _exact(self, n):
        buf = bytearray()
        while len(buf) < n:
            b = self.sock.recv(min(n - len(buf), 1 << 20))
            if not b:
                raise ClientError("the gateway closed the backup control socket")
            buf += b
        return bytes(buf)

    def _recv(self, limit=FRAME_MAX):
        try:
            (n,) = struct.unpack(">I", self._exact(4))
            if n > limit:
                raise ClientError("oversized frame from the gateway")
            return self._exact(n)
        except socket.timeout:
            raise ClientError("the gateway did not send in time") from None

    def call(self, op, timeout=None, answer_max=FRAME_MAX, **kw):
        self._id += 1
        req = dict(kw, v=VERSION, op=op, id=self._id)
        self.sock.settimeout(self.io_timeout)
        try:
            self.sock.sendall(_frame(json.dumps(req).encode()))
        except socket.timeout:
            raise ClientError("the gateway did not take %s in time" % op) from None
        self.sock.settimeout(timeout or self.io_timeout)
        try:
            doc = json.loads(self._recv(answer_max))
        except socket.timeout:
            raise ClientError("the gateway did not answer %s in time" % op) from None
        if type(doc) is not dict:
            raise ClientError("bad answer from the gateway")
        return doc

    def start(self, *, recordings=True):
        """`snapshot.start` → (snap, size, sha256 hex, unpacked size), all checked for type."""
        doc = self.call("snapshot.start", timeout=self.start_timeout, profile="portable",
                        recordings="all" if recordings else "none")
        if not doc.get("ok"):
            raise ClientError("the gateway refused the live backup (%s)" % (doc.get("code") or doc.get("error")),
                              doc.get("code", ""))
        snap, size, sha, unpacked = doc.get("snap"), doc.get("size"), doc.get("sha256"), doc.get("unpacked")
        if (type(snap) is not str or type(size) is not int or type(sha) is not str or size < 0
                or type(unpacked) is not int or unpacked < 0):
            raise ClientError("bad snapshot.start answer")
        return snap, size, sha, unpacked

    def snapshot(self, out, *, recordings=True):
        """→ (size, sha256 hex) after the bytes were written to `out` and both were checked."""
        snap, size, sha, _unpacked = self.start(recordings=recordings)
        self.read_into(out, snap, size, sha)
        return size, sha

    def read_into(self, out, snap, size, sha):
        """The spool's bytes, in order, into `out`; the SHA-256 is checked after the last one (the
        caller must not finish `out` before this returns), then the spool is released."""
        h = hashlib.sha256()
        off = 0
        while off < size:
            hd = self.call("snapshot.read", snap=snap, offset=off, length=min(READ_MAX, size - off))
            if not hd.get("ok") or hd.get("offset") != off:
                raise ClientError("snapshot.read refused (%s)" % (hd.get("code") or hd.get("error")))
            data = self._recv(READ_MAX)
            if len(data) != hd.get("length") or not data:
                raise ClientError("short snapshot.read")
            out.write(data)
            h.update(data)
            off += len(data)
        if h.hexdigest() != sha:
            raise ClientError("the archive read from the gateway does not match its SHA-256")
        self.call("snapshot.release", snap=snap)


class SetSource:
    """§12.10.2: the four socket calls as the keyless set writer's source (backupstore.write_run).
    Bytes in, bytes out: the socket's hex and `after = ""` are converted here, and every answer is
    checked for exactly its shape (a wrong type, length or key → ClientError, which the writer
    turns into a refusal). Every call runs under the client's socket timeout."""

    def __init__(self, client, *, recordings=True):
        self.c = client
        self.recordings = recordings
        self.snap = None

    @staticmethod
    def _hex(v, n):
        if type(v) is not str or len(v) != 2 * n or not re.fullmatch(r"[0-9a-f]+", v):
            raise ClientError("bad hex field from the gateway")
        return bytes.fromhex(v)

    def start(self, set_id, run_id):
        doc = self.c.call("snapshot.start", timeout=self.c.start_timeout, profile="portable",
                          recordings="all" if self.recordings else "none", layout="set",
                          set_id=set_id.hex(), run_id=run_id.hex())
        if not doc.get("ok"):
            raise ClientError("the gateway refused the set snapshot (%s)" % (doc.get("code") or doc.get("error")),
                              doc.get("code", ""))
        want = {"ok", "id", "snap", "size", "sha256", "unpacked", "installation", "external", "external_bytes",
                "external_digest", "deadline_ms"}
        if set(doc) != want or type(doc["snap"]) is not str or not _HEX32.fullmatch(doc["snap"]):
            raise ClientError("bad snapshot.start answer")
        for k in ("size", "unpacked", "external", "external_bytes", "deadline_ms"):
            if type(doc[k]) is not int or doc[k] < 0:
                raise ClientError("bad snapshot.start answer (%s)" % k)
        self.snap = doc["snap"]
        return {"size": doc["size"], "sha256": self._hex(doc["sha256"], 32), "unpacked": doc["unpacked"],
                "installation": self._hex(doc["installation"], 16), "external": doc["external"],
                "external_bytes": doc["external_bytes"], "external_digest": self._hex(doc["external_digest"], 32),
                "deadline_ms": doc["deadline_ms"]}

    def objects(self, after, limit):
        doc = self.c.call("snapshot.objects", answer_max=ANSWER_MAX, snap=self.snap,
                          after="" if after is None else after.hex(), limit=limit)
        if not doc.get("ok") or set(doc) != {"ok", "id", "items", "more"} or type(doc["items"]) is not list \
                or type(doc["more"]) is not bool or len(doc["items"]) > limit:
            raise ClientError("snapshot.objects refused (%s)" % (doc.get("code") or doc.get("error")))
        out = []
        for it in doc["items"]:
            if type(it) is not list or len(it) != 3 or type(it[2]) is not int or it[2] < 0:
                raise ClientError("bad snapshot.objects item")
            out.append((self._hex(it[0], 16), self._hex(it[1], 32), it[2]))
        return out, doc["more"]

    def read(self, offset, length):
        hd = self.c.call("snapshot.read", snap=self.snap, offset=offset, length=length)
        if not hd.get("ok") or hd.get("offset") != offset or type(hd.get("length")) is not int:
            raise ClientError("snapshot.read refused (%s)" % (hd.get("code") or hd.get("error")))
        data = self.c._recv(READ_MAX)
        if len(data) != hd["length"]:
            raise ClientError("short snapshot.read")
        return data

    def object(self, gen, offset, length):
        hd = self.c.call("snapshot.object", snap=self.snap, gen=gen.hex(), offset=offset, length=length)
        if not hd.get("ok") or hd.get("gen") != gen.hex() or hd.get("offset") != offset \
                or type(hd.get("length")) is not int:
            raise ClientError("snapshot.object refused (%s)" % (hd.get("code") or hd.get("error")), hd.get("code", ""))
        data = self.c._recv(READ_MAX)
        if len(data) != hd["length"] or not data:
            raise ClientError("short snapshot.object")
        return data

    def release(self):
        """`snapshot.release` when a snapshot was started; the client socket is closed in every
        case, a failed start included (L2: the gateway then drops whatever the connection held)."""
        snap, self.snap = self.snap, None
        try:
            if snap is not None:
                self.c.call("snapshot.release", snap=snap)
        finally:
            self.c.close()
