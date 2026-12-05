"""Backup sets `WTBS1` (3.9.x, docs/design/ENCRYPTION-AT-REST.md §12.10.2): the keyless set store.

Phase 2 of the plan: everything the set writer does on the backup directory, against a *source*
(the four control-socket calls of §12.10.2 "Writer"; phase 3 implements them over the socket and
in process). The store holds the passphrase only and calls nothing that opens keys: never the
master key, keys.wtk or a data file.

    root/                                  WEBTERM_BACKUP_DIR (pinned dirfd)
      .webterm-backup.lock                 flock; created once by an exclusive caller, never replaced
      set-<set_id hex32>/                  0700
        SET                                WTBS1
        idx-<seq %012d>-<run_id hex32>.wtbi  the commit
        objects/<gg>/<gen>.<sha256>.wtbo
        objects/.bad/<object name>.<run_id hex32>   quarantined objects
        objects/.bad/<idx name>.<hex32>             indexes set_gc moved out (acknowledged loss)
        .tmp/

Every file is created 0600 with O_EXCL|O_NOFOLLOW relative to a pinned directory fd and published
without replacement (link + unlink of the temp; never `rename` over a name); every directory is
created with mkdir and fsynced in its parent before anything inside it is published. A symlink, a
non-regular file or a name outside the layout is refused by every reader, reported, never deleted.

Entry points (all under the set lock, taken here, once per process):

    write_run(root, passphrase, source, keep=…, evidence=…, …)   steps 1–11 of "Order" → Report
    set_gc(root, passphrase, installation=…, evidence=…, accept_loss=…, accept_names=…)
                                                                 no snapshot, no rotation
    retire_set(root, passphrase, set_id, evidence=…, force_opens=…, force_recent=…)
                                                                 operator-only deletion of a set
    SetLock(root_fd, exclusive=…, unlocked_copy=…)               the lock alone (bundle builder)

Fail closed: anything that may reference an object (an unreadable index, a lost newest or middle
index, an fsync that failed after a deletion) is *doubt*, and doubt deletes nothing.
"""
import contextlib
import errno
import fcntl
import hashlib
import hmac
import json
import os
import re
import stat
import time
from dataclasses import dataclass, field

from . import backup
from . import backupset as bs
from . import wtbk

LOCK_NAME = ".webterm-backup.lock"
SET_FILE = "SET"
TMP_DIR = ".tmp"
OBJ_DIR = "objects"
BAD_DIR = ".bad"
READ_MAX = 1 << 20                      # un apel source.read / source.object (≤ 1 MiB, ca socket-ul)
PAGE = 256                              # snapshot.objects: limit 1–256
META_BYTES = 1 << 20                    # admiterea: 1 MiB de metadate peste fișiere
DIR_BYTES = 4096                        # un director nou (SET-ul și directoarele unui set nou)
INODE_SLACK = 16
HOLD_MS = 600 * 1000                    # BACKUP_HOLD_SECS al gateway-ului: plafonul lui deadline_ms
# B: plafoane pentru ce vine din nume de fișiere sau din host health — nimic nu enumeră sau stochează
# un interval de seq nemărginit
SEQ_SPAN_MAX = 4096                     # [podea, cel mai nou] mai lat = „implausible”, o singură îndoială
EVIDENCE_MAX = 1 << 20                  # Evidence nu scrie niciodată mai mult decât citește
MAX_LOST_RANGES = 64                    # `lost` / `acked` ca intervale, numărul lor mărginit
NEW_FILE_MODE = 0o600
NEW_DIR_MODE = 0o700

_SHARD = re.compile(r"[0-9a-f]{2}")
_BAD_NAME = re.compile(r"([0-9a-f]{32}\.[0-9a-f]{64}\.wtbo)\.([0-9a-f]{32})")
# L3: un index ilizibil sau un nume idx-* necunoscut, recunoscut de operator (set_gc), mutat în .bad:
# păstrat (GC nu-l șterge), parte din layout (retire_set îl acceptă); faza 4 nu-l citește niciodată
_BAD_IDX = re.compile(r"(idx-[!-~]{1,200})\.([0-9a-f]{32})")
# arhivele single-file ale lui backup.sh (nivelul rădăcinii) și temporarele lui
_SINGLE = re.compile(r"webterm-([0-9]{8}-[0-9]{6})\.(wtbk|tar\.gz\.enc|tar\.gz)")
_SINGLE_TMP = re.compile(r"\.webterm-[0-9]{8}-[0-9]{6}\.[A-Za-z0-9]+\.wtbk\.tmp")
_OPEN_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
# M5: O_NONBLOCK — un FIFO (sau alt fișier special) plantat sub un nume al setului se deschide imediat
# și e refuzat de fstat (S_ISREG), în loc să blocheze open() până scrie cineva în el
_OPEN_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
_CREATE = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC

# exact o achiziție a lacătului de set per proces (§12.10.2 "Locks"): un părinte nu-l ține pentru copil
_HELD = []


class Refused(Exception):
    """Known uncommitted: nothing was published (exit 3). `code`: "lock" (another holder of the set
    lock) or "space" (no room above the reserve) when the refusal is not about the set's bytes;
    the whole-set pass reports those as `skipped-lock` / `skipped-space`, never `structural`."""

    def __init__(self, msg="", code=""):
        super().__init__(msg)
        self.code = code


class Uncertain(Exception):
    """A failure at or after the index link: the next run re-inspects (exit 4)."""


class LockLost(Refused):
    """The lock file's name no longer points at the inode we hold (L5): another process may hold
    the 'same' lock. Before the index link a refusal; after the commit the result stays committed
    with retention and GC skipped ("lock lost"); nothing more is deleted."""


# ── punctele de barieră (injecție de erori în teste) ──

class Ops:
    """Every syscall that changes the backup directory or proves durability goes through here, so
    a test can crash (raise anything) or fail an fsync at each barrier by label. `statvfs` too
    (admission). The default does exactly the syscall."""

    def point(self, label):
        """Called before the operation named `label`; a test raises here."""

    def fsync(self, fd, label):
        self.point("fsync:" + label)
        os.fsync(fd)

    def link(self, src_dir, src, dst_dir, dst, label):
        self.point("link:" + label)
        os.link(src, dst, src_dir_fd=src_dir, dst_dir_fd=dst_dir, follow_symlinks=False)

    def unlink(self, dir_fd, name, label):
        self.point("unlink:" + label)
        os.unlink(name, dir_fd=dir_fd)

    def rmdir(self, dir_fd, name, label):
        self.point("rmdir:" + label)
        os.rmdir(name, dir_fd=dir_fd)

    def mkdir(self, dir_fd, name, label):
        self.point("mkdir:" + label)
        os.mkdir(name, NEW_DIR_MODE, dir_fd=dir_fd)

    def create(self, dir_fd, name, label):
        self.point("create:" + label)
        return os.open(name, _CREATE, NEW_FILE_MODE, dir_fd=dir_fd)

    def statvfs(self, fd):
        return os.fstatvfs(fd)


# ── dovada independentă (starea host health, în afara directorului de backup) ──

class Evidence:
    """Host health's per-set record (§12.10.2 "Trust boundaries"), independent of the set's files:
    the last committed (seq, run_id) and its time, the **floor** (the oldest seq retention keeps
    after its last successful rotation) and the seqs found lost (`lost`) or acknowledged by the
    operator (`acked`). Phase 5 stores it in host health's state; this file-backed one is the
    reference implementation (temp + fsync + rename + fsync of its directory: outside the set).

    Format per set: version 3 = {"v": 3, "seq", "run", "when", "floor", "lost", "acked"}, `lost` and
    `acked` as at most MAX_LOST_RANGES [first, last] ranges (B); version 2 (the same with lists of
    seqs) and the version-1 list [seq, run_id hex, epoch] are still read. The file never exceeds
    EVIDENCE_MAX: a write that would is refused, a larger file is refused as such."""

    def __init__(self, path):
        self.path = path

    def _load(self):
        try:
            with open(self.path, "rb") as f:
                raw = f.read(EVIDENCE_MAX + 1)
        except FileNotFoundError:
            return {}
        if len(raw) > EVIDENCE_MAX:
            raise ValueError("evidence: file too large (> %d bytes)" % EVIDENCE_MAX)
        doc = json.loads(raw or b"{}")
        if type(doc) is not dict:
            raise ValueError("evidence: not an object")
        return doc

    def _entry(self, set_id):
        v = self._load().get(set_id.hex())
        if v is None:
            return None
        if type(v) is list:                             # versiunea 1
            if len(v) != 3:
                raise ValueError("evidence: bad record")
            v = {"v": 3, "seq": v[0], "run": v[1], "when": v[2], "floor": None, "lost": [], "acked": []}
        if type(v) is dict and v.get("v") == 2:         # versiunea 2: liste de seq
            for k in ("lost", "acked"):
                if type(v.get(k)) is not list or any(type(q) is not int or q < 1 for q in v[k]):
                    raise ValueError("evidence: bad %s" % k)
            v = dict(v, v=3, lost=_to_ranges(v["lost"]), acked=_to_ranges(v["acked"]))
        if type(v) is not dict or v.get("v") != 3:
            raise ValueError("evidence: unknown record version")
        seq, when, floor = v.get("seq"), v.get("when"), v.get("floor")
        if seq is not None and (type(seq) is not int or not 1 <= seq < bs.MAX_SEQ
                                or type(when) not in (int, float)):
            raise ValueError("evidence: bad record")
        if floor is not None and (type(floor) is not int or not 1 <= floor < bs.MAX_SEQ):
            raise ValueError("evidence: bad floor")
        for k in ("lost", "acked"):
            rs = v.get(k)
            if (type(rs) is not list or len(rs) > MAX_LOST_RANGES
                    or any(type(r) is not list or len(r) != 2 or any(type(q) is not int for q in r)
                           or not 1 <= r[0] <= r[1] or r[1] - r[0] > SEQ_SPAN_MAX for r in rs)):
                raise ValueError("evidence: bad %s" % k)
        return v

    def last(self, set_id):
        e = self._entry(set_id)
        return None if e is None or e["seq"] is None else (e["seq"], bytes.fromhex(e["run"]))

    def committed_at(self, set_id):
        """UTC epoch seconds of the set's last recorded commit, or None (retire_set)."""
        e = self._entry(set_id)
        return None if e is None or e["seq"] is None else float(e["when"])

    def state(self, set_id):
        """→ (floor | None, lost set, acked set)."""
        e = self._entry(set_id)
        if e is None:
            return None, set(), set()
        return e["floor"], _from_ranges(e["lost"]), _from_ranges(e["acked"])

    def _put(self, set_id, **kw):
        doc = self._load()
        e = self._entry(set_id) or {"v": 3, "seq": None, "run": None, "when": None, "floor": None, "lost": [],
                                    "acked": []}
        e.update(kw)
        e["v"] = 3
        doc[set_id.hex()] = e
        data = json.dumps(doc, sort_keys=True).encode()
        if len(data) > EVIDENCE_MAX:
            raise ValueError("evidence: record too large (%d bytes, limit %d)" % (len(data), EVIDENCE_MAX))
        d = os.path.dirname(os.path.abspath(self.path))
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.path)
        dfd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)

    def record(self, set_id, seq, run_id):
        self._put(set_id, seq=seq, run=run_id.hex(), when=time.time())

    def set_state(self, set_id, *, floor, lost, acked):
        """N1: durable before any deletion that relies on it."""
        lr, ar = _to_ranges(lost), _to_ranges(acked)
        if len(lr) > MAX_LOST_RANGES or len(ar) > MAX_LOST_RANGES:
            raise ValueError("evidence: more than %d lost / acknowledged ranges" % MAX_LOST_RANGES)
        self._put(set_id, floor=floor, lost=lr, acked=ar)


def _to_ranges(seqs):
    out = []
    for q in sorted(set(seqs)):
        if out and q == out[-1][1] + 1:
            out[-1][1] = q
        else:
            out.append([q, q])
    return out


def _from_ranges(rs):
    return set(q for a, b in rs for q in range(a, b + 1))


@dataclass
class VerifyState:
    """The last whole-set pass as host health recorded it (phase 5 fills it): `ok` True / False /
    None (never ran), its UTC time (epoch s), the last known-good index (seq, run_id) and whether
    it found structural damage in an index newer than the known-good one."""
    ok: object = None
    when: float = None
    known_good: tuple = None
    structural_newer: bool = False


@dataclass
class Report:
    result: str = "refused"                 # committed | uncertain | refused
    reason: str = ""
    set_id: bytes = None
    new_set: bool = False
    seq: int = None
    run_id: bytes = None
    repaired: list = field(default_factory=list)
    objects_new: int = 0
    bytes_new: int = 0
    objects_reused: int = 0
    retention: str = ""
    gc: str = ""
    doubts: list = field(default_factory=list)
    cleared_doubts: list = field(default_factory=list)
    moved_indexes: list = field(default_factory=list)
    readable_indexes: int = None            # indexurile lizibile rămase după retenție (backup.sh: single files)
    deleted_indexes: list = field(default_factory=list)
    deleted_objects: int = 0
    deleted_singles: list = field(default_factory=list)
    kept_known_good: object = None
    inactive: list = field(default_factory=list)
    damaged: list = field(default_factory=list)
    unknown: list = field(default_factory=list)
    cleaned: list = field(default_factory=list)
    phases: dict = field(default_factory=dict)


# ── lacătul ──

class SetLock:
    """The set lock (§12.10.2 "Locks"): `<root>/.webterm-backup.lock` opened through the pinned
    root dirfd (O_NOFOLLOW, regular), flocked without waiting (taken → Refused), then the name is
    checked to still be the inode we hold. Exclusive callers (writer, set GC, retire) create it once
    if it is missing; shared callers (the bundle builder) never create it: without it they are
    refused unless `unlocked_copy` (a copied set on a read-only location; nothing may write it)."""

    def __init__(self, root_fd, *, exclusive, unlocked_copy=False, ops=None):
        if _HELD:
            raise Refused("the backup set lock is already held by this process")
        ops = ops or Ops()
        self.fd = None
        self.unlocked = False
        fd = None
        try:
            try:
                fd = os.open(LOCK_NAME, _OPEN_FILE, dir_fd=root_fd)
            except FileNotFoundError:
                if not exclusive:
                    if not unlocked_copy:
                        raise Refused("no lock file in the backup directory: a copied set needs "
                                      "--unlocked-copy (and nothing may write it meanwhile)") from None
                    # nimic nu se creează pe o copie (posibil read-only); nimeni nu scrie copia
                    self.unlocked = True
                    _HELD.append(self)
                    return
                fd = ops.create(root_fd, LOCK_NAME, "lock")
                ops.fsync(root_fd, "lock-dir")
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise Refused("the backup set lock is not a regular file")
            try:
                fcntl.flock(fd, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Refused("another backup, set GC or restore holds the backup set lock", code="lock") from None
            cur = os.stat(LOCK_NAME, dir_fd=root_fd, follow_symlinks=False)
            if (cur.st_dev, cur.st_ino) != (st.st_dev, st.st_ino):
                raise Refused("the backup set lock was replaced")
        except OSError as e:
            if fd is not None:
                os.close(fd)
            raise Refused("cannot open or create the backup set lock (%s)"
                          % errno.errorcode.get(e.errno, e)) from None
        except BaseException:
            if fd is not None:
                os.close(fd)
            raise
        self.fd = fd
        self.root_fd = root_fd
        self.ident = (st.st_dev, st.st_ino)
        _HELD.append(self)

    def verify(self):
        """L5: before every destructive phase, the lock path must still name the inode we hold."""
        if self.unlocked:
            return
        try:
            cur = os.stat(LOCK_NAME, dir_fd=self.root_fd, follow_symlinks=False)
        except OSError as e:
            raise LockLost("the backup set lock vanished (%s)" % errno.errorcode.get(e.errno, e)) from None
        if (cur.st_dev, cur.st_ino) != self.ident:
            raise LockLost("the backup set lock was replaced while held: stopped")

    def release(self):
        if self in _HELD:
            _HELD.remove(self)
        if self.fd is not None:
            os.close(self.fd)           # închiderea eliberează flock-ul
            self.fd = None

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.release()


# ── citiri prin dirfd ──

def _open_dir(parent, name):
    return os.open(name, _OPEN_DIR, dir_fd=parent)


def _lstat(parent, name):
    return os.stat(name, dir_fd=parent, follow_symlinks=False)


def _open_regular(parent, name):
    """→ (fd, stat). A symlink (ELOOP with O_NOFOLLOW) or non-regular file → ValueError."""
    try:
        fd = os.open(name, _OPEN_FILE, dir_fd=parent)
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise ValueError("symlink") from None
        raise
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise ValueError("not a regular file")
    return fd, st


class _FdReader:
    """A file-like over a pinned fd (pread from 0): what ObjectReader / IndexReader read."""

    def __init__(self, fd):
        self.fd, self.pos = fd, 0

    def read(self, n):
        b = os.pread(self.fd, n, self.pos)
        self.pos += len(b)
        return b


class _FdWriter:
    def __init__(self, fd):
        self.fd = fd

    def write(self, b):
        mv = memoryview(b)
        n = 0
        while n < len(mv):
            n += os.write(self.fd, mv[n:])
        return n

    def fileno(self):
        return self.fd


def _listdir(fd):
    return sorted(os.listdir(fd))


# ── scanarea rădăcinii (pasul 1) și alegerea setului (pasul 2) ──

@dataclass
class _SetInfo:
    name: str
    set_id: bytes
    state: str                         # candidate | damaged | abandoned
    header: dict = None
    blob: bytes = None
    why: str = ""


def _scan_root(root_fd, report):
    """Every name at the root. Structure only (no KDF). An I/O error → Refused."""
    sets = []
    singles = []
    for name in _listdir(root_fd):
        st = _lstat(root_fd, name)
        if name == LOCK_NAME:
            continue
        m = bs._SET_DIR.fullmatch(name)
        if m:
            if not stat.S_ISDIR(st.st_mode):
                report.unknown.append(name + " (not a directory)")
                continue
            sets.append(_inspect_set(root_fd, name, bytes.fromhex(m.group(1))))
            continue
        if _SINGLE.fullmatch(name):
            why = _single_file_ok(root_fd, name, st)
            if why is None:
                singles.append(name)
            else:
                report.unknown.append("%s (%s: not counted, never deleted)" % (name, why))
            continue
        if _SINGLE_TMP.fullmatch(name):
            continue                    # temporarul lui backup.sh: al lui, nu al nostru
        report.unknown.append(name)
    return sets, singles


_SINGLE_MAGIC = {"wtbk": (b"WTBK1", b"WTBK2"), "tar.gz": (b"\x1f\x8b",), "tar.gz.enc": (b"Salted__",)}


def _single_file_ok(root_fd, name, lst):
    """M3: a single-file archive counts (and may be rotated) only if it is a regular file owned by
    this uid whose first bytes are its format's (WTBK1 / WTBK2, gzip, `openssl enc`'s `Salted__`).
    → None, or why not. A name that only *looks* like ours is reported and left alone."""
    if not stat.S_ISREG(lst.st_mode):
        return "not a regular file"
    if lst.st_uid != os.geteuid():
        return "owned by uid %d" % lst.st_uid
    try:
        fd, fst = _open_regular(root_fd, name)
    except (ValueError, OSError) as e:
        return "unreadable (%s)" % e
    try:
        if (fst.st_dev, fst.st_ino) != (lst.st_dev, lst.st_ino):
            return "replaced while checked"
        head = os.pread(fd, 8, 0)
    finally:
        os.close(fd)
    ext = _SINGLE.fullmatch(name).group(2)
    if not any(head.startswith(m) for m in _SINGLE_MAGIC[ext]):
        return "not a %s header" % ext
    return None


def _inspect_set(root_fd, name, set_id):
    fd = _open_dir(root_fd, name)
    try:
        names = _listdir(fd)
        if SET_FILE not in names:
            # fără SET nu poate exista niciun index: doar `.tmp/` = inițializare abandonată
            # (un director gol: mkdir-ul setului a ajuns pe disc, `.tmp/` nu)
            if not names or (names == [TMP_DIR] and stat.S_ISDIR(_lstat(fd, TMP_DIR).st_mode)):
                return _SetInfo(name, set_id, "abandoned")
            return _SetInfo(name, set_id, "damaged", why="no SET")
        try:
            sfd, st = _open_regular(fd, SET_FILE)
        except ValueError as e:
            return _SetInfo(name, set_id, "damaged", why="SET: %s" % e)
        try:
            if st.st_size != bs.SET_LEN:
                return _SetInfo(name, set_id, "damaged", why="SET: bad-set-length")
            blob = os.pread(sfd, bs.SET_LEN + 1, 0)
        finally:
            os.close(sfd)
        try:
            h = bs.parse_set(blob)
        except wtbk.WtbkError as e:
            return _SetInfo(name, set_id, "damaged", why="SET: %s" % e.reason)
        if h["set_id"] != set_id:
            return _SetInfo(name, set_id, "damaged", why="SET: set_id ≠ the directory name")
        return _SetInfo(name, set_id, "candidate", header=h, blob=blob)
    finally:
        os.close(fd)


def _choose(sets, passphrase, report):
    """→ (current _SetInfo | None, SetKey | None). > 16 candidates → Refused before any KDF;
    two that open → Refused. A candidate whose MAC fails is inactive; damaged sets are reported."""
    cands = [s for s in sets if s.state == "candidate"]
    for s in sets:
        if s.state == "damaged":
            report.damaged.append("%s (%s)" % (s.name, s.why))
    if len(cands) > bs.MAX_SET_CANDIDATES:
        raise Refused("%d backup sets in the directory: more than %d are never tried"
                      % (len(cands), bs.MAX_SET_CANDIDATES))
    opened = []
    for s in cands:
        try:
            opened.append((s, bs.open_set(s.blob, passphrase)))
        except wtbk.WtbkError as e:
            if e.reason != "bad-header-mac":
                raise
            report.inactive.append(s.name)
    if len(opened) > 1:
        raise Refused("two backup sets open with this passphrase (%s): refused"
                      % ", ".join(s.name for s, _ in opened))
    return opened[0] if opened else (None, None)


def _check_installation(sets, installation, current):
    """Confirmed decision 1: another installation's set in the directory → Refused."""
    if current is not None and current.header["installation_id"] != installation:
        raise Refused("the backup set %s belongs to another installation" % current.name)
    for s in sets:
        if s.state == "candidate" and s.header["installation_id"] != installation:
            raise Refused("the backup directory holds another installation's set (%s): refused" % s.name)


# ── citirea rădăcinilor: indexurile unui set ──

@dataclass
class _Idx:
    name: str
    seq: int
    run_id: bytes
    directory: object = None        # doar pentru indexurile păstrate (L4: memoria)
    ok: bool = False                # citit și verificat (False = ilizibil: îndoială)
    why: str = ""


def _set_names(set_fd, report, set_name):
    """→ (indexes [(name, seq, run_id)] sorted by seq, has objects, has .tmp); unknown names are
    reported (never deleted, never doubt-clearing)."""
    idx = []
    for name in _listdir(set_fd):
        if name in (SET_FILE, TMP_DIR, OBJ_DIR):
            continue
        try:
            seq, run = bs.parse_index_name(name)
        except wtbk.WtbkError:
            report.unknown.append("%s/%s" % (set_name, name))
            continue
        idx.append(_Idx(name, seq, run))
    idx.sort(key=lambda i: (i.seq, i.run_id))
    return idx


def _read_roots(set_fd, passphrase, sk, idx, keep_dirs=None):
    """Retention step 1: the header MAC, the length formula and the prefix chunks of every index.
    A failure leaves `ok` False (doubt); OSError other than structure → doubt too. Only the indexes
    in `keep_dirs` (None = all) keep their parsed directory (L4: the others are checked, then
    dropped, so the peak is the kept roots plus one)."""
    for i in idx:
        try:
            fd, st = _open_regular(set_fd, i.name)
        except ValueError as e:
            i.why = str(e)
            continue
        except OSError as e:
            i.why = "unreadable (%s)" % errno.errorcode.get(e.errno, e)
            continue
        try:
            r = bs.IndexReader(_FdReader(fd), passphrase, file_len=st.st_size, set_id=sk.set_id, seq=i.seq,
                               run_id=i.run_id, max_wts=bs.MAX_LEN - 1)
            i.ok = True
            if keep_dirs is None or any(i is k for k in keep_dirs):
                i.directory = r.directory
            del r
        except (wtbk.WtbkError, OSError) as e:
            i.why = getattr(e, "reason", None) or str(e)
        finally:
            os.close(fd)


def _doubts(idx, lasts, accept_loss, clear_below, kept, pinned_extra=(), floor_known=False, window=(),
            accept_names=()):
    """Retention step 1 → (doubts, cleared), each a list of (seq, why).

    `lasts` = host health's last committed (seq, run_id) as read before this run and now (the run's
    own commit updates it, so the record from before the run is what proves an older loss).
    Pinned doubts are cleared only by the operator (`accept_loss`): host health's record missing or
    naming another run, an unreadable index retention keeps, and `pinned_extra` (the known-good
    index is gone, H1). The others (an unreadable index outside the kept ones, two indexes with one
    seq, a gap) are also cleared when their seq is below `clear_below` (None = never): the run
    before this one would already have rotated that index out (review phase 2, M1).
    N5: an unreadable index inside the KEEP `window` is acknowledged only when its exact name is in
    `accept_names` as well: a seq alone is too easy to mistype, and these are the backups the
    operator expects to restore from."""
    out = [(q, w, True, None) for q, w in pinned_extra]
    present = set(i.seq for i in idx)
    for i in idx:
        if not i.ok:
            named = any(i is k for k in window) and i.name
            out.append((i.seq, "index %s unreadable (%s)" % (i.name, i.why), any(i is k for k in kept), named))
    seqs = [i.seq for i in idx]
    out += [(q, "two indexes with seq %d" % q, False, None) for q in sorted({q for q in seqs if seqs.count(q) > 1})]
    ok_seqs = [i.seq for i in idx if i.ok]
    if ok_seqs and not floor_known:
        # fără podeaua din host health: doar golurile dintre indexurile LIZIBILE (stinse sub interval);
        # un interval implauzibil e o singură îndoială fixată, fără enumerare (B)
        lo, hi = min(ok_seqs), max(ok_seqs)
        if hi - lo > SEQ_SPAN_MAX:
            out.append((0, "seq range implausible (%d to %d): nothing enumerated" % (lo, hi), True, None))
        else:
            out += [(q, "index seq %d missing (gap)" % q, False, None) for q in range(lo, hi + 1)
                    if q not in present]
    for last in lasts:
        if last is None:
            continue
        seq, run = last
        same = [i for i in idx if i.seq == seq]
        if not same:
            out.append((seq, "the last committed index (seq %d, host health) is missing" % seq, True, None))
        elif not any(i.run_id == run for i in same):
            out.append((seq, "the index with seq %d is not the committed run (host health)" % seq, True, None))
    doubts, cleared = [], []
    for q, w, pinned, need_name in out:
        if q in accept_loss and (not need_name or need_name in accept_names):
            cleared.append((q, w + " — acknowledged"))
        elif not pinned and clear_below is not None and q < clear_below:
            cleared.append((q, w + " — below the retained range"))
        else:
            doubts.append((q, w))
    return doubts, cleared


def _root_has(dirs, gen, sha):
    for d in dirs:
        e = d.entries.find(gen)
        if e is not None and e[1] == sha:
            return True
    return False


# ── store-ul ──

class _Store:
    def __init__(self, root, passphrase, ops):
        self.passphrase = passphrase
        self.ops = ops or Ops()
        self.root = root
        self.root_fd = None
        self.lock = None
        self.set_fd = None
        self.readable_indexes = 0

    def open(self):
        """The pinned root dirfd (O_NOFOLLOW: a symlinked root is refused). Called inside the
        caller's try, so a missing root is a refusal like any other (review phase 2, L1)."""
        try:
            self.root_fd = os.open(self.root, _OPEN_DIR)
        except OSError as e:
            raise Refused("cannot open the backup directory %s (%s)"
                          % (self.root, errno.errorcode.get(e.errno, e))) from None

    def close(self):
        if self.set_fd is not None:
            os.close(self.set_fd)
            self.set_fd = None
        if self.lock is not None:
            self.lock.release()
            self.lock = None
        if self.root_fd is not None:
            os.close(self.root_fd)
            self.root_fd = None

    # pasul 5: curățenie
    def clean_tmp(self, set_fd, report, set_name):
        try:
            tfd = _open_dir(set_fd, TMP_DIR)
        except FileNotFoundError:
            return
        try:
            gone = False
            for name in _listdir(tfd):
                st = _lstat(tfd, name)
                if not stat.S_ISREG(st.st_mode):
                    report.unknown.append("%s/.tmp/%s (not a regular file)" % (set_name, name))
                    continue
                self.ops.unlink(tfd, name, "tmp")
                report.cleaned.append("%s/.tmp/%s" % (set_name, name))
                gone = True
            if gone:
                self.ops.fsync(tfd, "tmp")
        finally:
            os.close(tfd)

    def remove_abandoned(self, s, report):
        fd = _open_dir(self.root_fd, s.name)
        try:
            if _listdir(fd):
                self.clean_tmp(fd, report, s.name)
                tfd = _open_dir(fd, TMP_DIR)
                try:
                    left = _listdir(tfd)
                finally:
                    os.close(tfd)
                if left:
                    report.unknown.append("%s: abandoned initialization kept (%s)" % (s.name, ", ".join(left)))
                    return
                self.ops.rmdir(fd, TMP_DIR, "abandoned-tmp")
                self.ops.fsync(fd, "abandoned-set")
        finally:
            os.close(fd)
        self.ops.rmdir(self.root_fd, s.name, "abandoned")
        self.ops.fsync(self.root_fd, "abandoned-root")
        report.cleaned.append(s.name)

    def subdir(self, parent, name, label, create):
        """Open `name` under `parent`; with `create`, mkdir it and fsync the parent first."""
        try:
            return _open_dir(parent, name)
        except FileNotFoundError:
            if not create:
                return None
        self.ops.mkdir(parent, name, label)
        self.ops.fsync(parent, label)
        return _open_dir(parent, name)


def _now_ms():
    return int(time.time() * 1000)


def _fetch_directory(source, info, set_id, run_id, seq):
    """snapshot.objects, every page: strictly increasing gens, digest = the answer's."""
    raw = bytearray()               # L4: un singur tampon, fără un tuplu per intrare
    count = 0
    after = None
    while True:
        items, more = source.objects(after, PAGE)
        if not items and more:
            raise Refused("the source sent an empty page")
        for g, s, n in items:
            if after is not None and not g > after:
                raise Refused("the source's object list is not in gen order")
            raw += bs._ENT.pack(bs._id16(g, "gen-id"), bs._sha(s), bs._u64(n, "plain-len", bs.MAX_LEN))
            after = g
            count += 1
            if count > bs.MAX_ENTRIES:
                raise Refused("too many external generations")
        if not more:
            break
    d = bs.Directory(set_id=set_id, run_id=run_id, seq=seq, created=_now_ms(), wts_len=info["size"], raw=bytes(raw))
    del raw
    if d.count != info["external"] or d.objects_len != info["external_bytes"]:
        raise Refused("the source's object list does not match its count / bytes")
    if not hmac.compare_digest(d.digest(), info["external_digest"]):
        raise Refused("external_digest mismatch")
    return d


def _check_info(info):
    def need(k, t):
        v = info.get(k)
        if type(v) is not t:
            raise Refused("bad snapshot answer (%s)" % k)
        return v
    for k in ("size", "unpacked", "external", "external_bytes"):
        if need(k, int) < 0:
            raise Refused("bad snapshot answer (%s)" % k)
    for k, n in (("sha256", 32), ("installation", 16), ("external_digest", 32)):
        if len(need(k, bytes)) != n:
            raise Refused("bad snapshot answer (%s)" % k)
    if info["size"] >= bs.MAX_LEN:
        raise Refused("the core is too large")
    # L6: termenul rămas al snapshot-ului, mărginit de bugetul de pin al gateway-ului (600 s)
    d = info.get("deadline_ms")
    if type(d) is not int or not 1 <= d <= HOLD_MS:
        raise Refused("bad snapshot answer (deadline_ms %r: 1–%d expected)" % (d, HOLD_MS))


class _Deadlined:
    """L6: the writer's own deadline around every later source call (the gateway enforces its own
    too): checked before and after each call; past it, the run is refused (nothing published)."""

    def __init__(self, source, deadline_ms):
        self._s = source
        self._until = time.monotonic() + deadline_ms / 1000.0

    def _check(self, what):
        if time.monotonic() > self._until:
            raise Refused("the snapshot's deadline passed during %s: nothing published" % what)

    def objects(self, after, limit):
        self._check("snapshot.objects")
        r = self._s.objects(after, limit)
        self._check("snapshot.objects")
        return r

    def read(self, off, n):
        self._check("snapshot.read")
        r = self._s.read(off, n)
        self._check("snapshot.read")
        return r

    def object(self, gen, off, n):
        self._check("snapshot.object")
        r = self._s.object(gen, off, n)
        self._check("snapshot.object")
        return r


def write_run(root, passphrase, source, *, keep, evidence, verify_state=None, damaged_hint=(),
              reserve=None, ops=None, single_files=True, now=None, accept_loss=(), accept_names=()):
    """One set run, §12.10.2 "Order" steps 1–11. → Report (result committed / uncertain /
    refused). Never raises for a refusal or an uncertain outcome; a test's injected crash
    propagates (the process died there)."""
    if type(keep) is not int or keep < 1:
        raise ValueError("keep must be ≥ 1")
    report = Report()
    t0 = time.monotonic()
    st = _Store(root, passphrase, ops)
    released = [False]

    def release():
        if not released[0]:
            released[0] = True
            try:
                source.release()
            except Exception:                   # noqa: BLE001 — eliberarea e best-effort
                pass
    try:
        try:
            _write_steps(st, source, release, report, keep=keep, evidence=evidence,
                         verify_state=verify_state or VerifyState(), damaged_hint=set(damaged_hint),
                         reserve=reserve, single_files=single_files, now=now, accept_loss=accept_loss,
                         accept_names=accept_names)
        except LockLost as e:
            # înainte de link: refuz. După commit (N4): indexul e legat și durabil, deci rămâne
            # committed; doar retenția și GC-ul (sărite, nimic șters) depind de lacăt
            if report.result != "committed":
                report.result = "refused"
            report.reason = str(e)
        except Refused as e:
            report.result, report.reason = "refused", str(e)
        except Uncertain as e:
            report.result, report.reason = "uncertain", str(e)
        except Exception as e:  # noqa: BLE001
            # orice eroare neprevăzută (și a sursei: protocol, socket): înainte de link = refuz (nimic
            # publicat ca index); după = incert; după commit, commit-ul rămâne (L1)
            if report.result == "committed":
                report.reason = "after the commit: %s" % e
            elif report.result == "linking":
                report.result, report.reason = "uncertain", "after the index link: %s" % e
            else:
                report.result, report.reason = "refused", "%s: %s" % (type(e).__name__, e)
    finally:
        release()
        st.close()
        report.phases["total"] = round(time.monotonic() - t0, 3)
    return report


def _write_steps(st, source, release, report, *, keep, evidence, verify_state, damaged_hint, reserve,
                 single_files, now, accept_loss, accept_names):
    ph = report.phases
    t = time.monotonic()
    st.open()
    # 1. lacătul (neblocant), scanarea
    try:
        st.lock = SetLock(st.root_fd, exclusive=True, ops=st.ops)
        sets, singles = _scan_root(st.root_fd, report)
    except OSError as e:
        raise Refused("cannot read the backup directory (%s)" % errno.errorcode.get(e.errno, e)) from None
    # 2. alegerea setului
    cur, sk = _choose(sets, st.passphrase, report)
    run_id = bs.new_id()
    if cur is None and sum(1 for s in sets if s.state == "candidate") >= bs.MAX_SET_CANDIDATES:
        # M4: un set nou ar fi al 17-lea candidat, pe care nicio rulare următoare nu l-ar mai încerca
        raise Refused("%d backup sets already in the directory and none opens with this passphrase: "
                      "retire one (--retire-set) before a new set can be created" % bs.MAX_SET_CANDIDATES)
    if cur is None:
        set_id, idx = bs.new_id(), []
        report.new_set = True
        last = None
    else:
        set_id = cur.set_id
        st.set_fd = _open_dir(st.root_fd, cur.name)
        owner = os.fstat(st.set_fd).st_uid
        if owner != os.geteuid():
            # L6: setul e scris mereu de același uid (cel al gateway-ului, viu sau oprit); altfel
            # fișierele lui ar avea proprietari amestecați pe care GC-ul nu le-ar mai putea șterge
            raise Refused("set-owner: %s is owned by uid %d, the writer runs as uid %d: run the backup "
                          "as the set's owner" % (cur.name, owner, os.geteuid()))
        idx = _set_names(st.set_fd, report, cur.name)
        last = evidence.last(set_id)
    # B: seq-ul următor = 1 + max(host health, cel mai nou index LIZIBIL): numele de deasupra dovezii
    # se citesc (de sus în jos) până la primul lizibil; un nume plantat nu mută seq-ul
    top = last[0] if last else 0
    above = sorted((i for i in idx if i.seq > top), key=lambda i: (i.seq, i.run_id), reverse=True)
    for i in above:
        _read_roots(st.set_fd, st.passphrase, sk, [i], keep_dirs=())
        if i.ok:
            top = i.seq
            break
    seq = top + 1
    if seq >= bs.MAX_SEQ:
        raise Refused("seq exhausted in this set: retire it (--retire-set) to start a new one")
    report.set_id, report.seq, report.run_id = set_id, seq, run_id
    ph["scan"] = round(time.monotonic() - t, 3)
    # 3. sursa
    t = time.monotonic()
    info = source.start(set_id, run_id)
    _check_info(info)
    source = _Deadlined(source, info["deadline_ms"])
    directory = _fetch_directory(source, info, set_id, run_id, seq)
    ph["start"] = round(time.monotonic() - t, 3)
    # 4. instalația
    _check_installation(sets, info["installation"], cur)
    # 5. curățenie și reparare (doar citiri și unlink-uri până la admitere)
    t = time.monotonic()
    st.lock.verify()
    for s in sets:
        if s.state == "abandoned":
            st.remove_abandoned(s, report)
    new = list(directory.entries)
    if cur is not None:
        st.clean_tmp(st.set_fd, report, cur.name)
        new = _reuse_check(st, sk, directory, damaged_hint, run_id, report)
    report.objects_reused = directory.count - len(new)
    ph["repair"] = round(time.monotonic() - t, 3)
    # 6. admiterea, înaintea primei alocări
    index_len = wtbk.HDR_LEN + wtbk.MAC_LEN + wtbk.body_len(directory.index_plain_len())
    shards_new = set()
    if cur is not None:
        ofd = st.subdir(st.set_fd, OBJ_DIR, "objects", False)
        have = set(_listdir(ofd)) if ofd is not None else set()
        if ofd is not None:
            os.close(ofd)
        new_dirs = 0 if ofd is not None else 1
    else:
        have, new_dirs = set(), 3          # set-<id>, .tmp, objects
    for e in new:
        sh = bs.object_shard(e[0])
        if sh not in have:
            shards_new.add(sh)
    new_dirs += len(shards_new)
    w = index_len + sum(bs.object_file_len(e[2]) for e in new) + META_BYTES + DIR_BYTES * new_dirs
    if cur is None:
        w += bs.SET_LEN
    inodes = len(new) + new_dirs + INODE_SLACK
    keep_free = backup.headroom(st.root) if reserve is None else reserve
    sv = st.ops.statvfs(st.root_fd)
    free = sv.f_bavail * sv.f_frsize
    if free - w < keep_free:
        raise Refused("not enough space in the backup directory: %d MiB needed above the %d MiB reserve, "
                      "%d MiB free" % (w >> 20, keep_free >> 20, free >> 20))
    # un sistem de fișiere fără evidența inode-urilor (f_files = 0, ex. btrfs) nu are această limită
    if sv.f_files and sv.f_favail < inodes:
        raise Refused("not enough free inodes in the backup directory: %d needed, %d free" % (inodes, sv.f_favail))
    # 7.–10. sub bugetul de scriere
    with backup.write_budget(keep_free):
        _publish(st, source, release, report, cur, sk, info, directory, new, evidence)
    # 11. retenție și GC
    t = time.monotonic()
    _retention(st, report, keep=keep, evidence=evidence, verify_state=verify_state, accept_loss=accept_loss,
               prior=last, accept_names=accept_names,
               rotate=True, now=now)
    if single_files and not report.doubts and report.retention == "ok":
        try:
            _rotate_singles(st, report, singles, keep)
        except OSError as e:
            report.retention = "held: single files (%s)" % e
    ph["retention"] = round(time.monotonic() - t, 3)


def _reuse_check(st, sk, directory, damaged_hint, run_id, report):
    """Step 5: every entry whose object exists gets the shallow check (name, regular, header MAC,
    header fields = the entry, file length); those named in `damaged_hint` (gen ids from the last
    whole-set report) the deep one. A failure is structural damage: quarantined, and the entry
    becomes a new object of this run. → the entries that need a new object."""
    new = []
    ofd = None
    shards = {}
    try:
        try:
            ofd = _open_dir(st.set_fd, OBJ_DIR)
        except FileNotFoundError:
            return list(directory.entries)
        for e in directory.entries:
            gen, sha, plen = e
            sh = bs.object_shard(gen)
            if sh not in shards:
                # ordinea gen → shard-urile pe rând: unul deschis odată (faza 5, EMFILE)
                for x in shards.values():
                    if x is not None:
                        os.close(x)
                shards.clear()
                try:
                    shards[sh] = _open_dir(ofd, sh)
                except FileNotFoundError:
                    shards[sh] = None
            sfd = shards[sh]
            name = bs.object_name(gen, sha)
            if sfd is None:
                new.append(e)
                continue
            try:
                lst = _lstat(sfd, name)
            except FileNotFoundError:
                new.append(e)
                continue
            if not stat.S_ISREG(lst.st_mode):
                # nu ștergem niciodată un non-fișier: nici nu-l putem înlocui fără să-l ștergem
                raise Refused("objects/%s/%s is not a regular file: refused (never deleted)" % (sh, name))
            why = _check_object(sfd, name, sk, e, deep=gen in damaged_hint)
            if why is None:
                continue
            _quarantine(st, ofd, sfd, sh, name, run_id)
            report.repaired.append("%s (%s)" % (name, why))
            new.append(e)
    finally:
        for fd in shards.values():
            if fd is not None:
                os.close(fd)
        if ofd is not None:
            os.close(ofd)
    return new


def _check_object(sfd, name, sk, entry, *, deep):
    """None if the object passes; else the reason (structural damage). EIO while reading = damage;
    any other OSError → Refused (we cannot tell)."""
    try:
        fd, fst = _open_regular(sfd, name)
    except ValueError as e:
        raise Refused("%s: %s" % (name, e)) from None
    try:
        r = bs.ObjectReader(_FdReader(fd), sk, file_len=fst.st_size, expect=entry)
        if deep:
            while r.read(READ_MAX):
                pass
            r.finish()
        return None
    except wtbk.WtbkError as e:
        return e.reason
    except OSError as e:
        if e.errno == errno.EIO:
            return "EIO"
        raise Refused("cannot read %s (%s)" % (name, errno.errorcode.get(e.errno, e))) from None
    finally:
        os.close(fd)


def _quarantine(st, ofd, sfd, sh, name, run_id):
    """link to `.bad/<name>.<run_id>` → fsync `.bad` → unlink the original → fsync the shard."""
    bfd = st.subdir(ofd, BAD_DIR, "bad-dir", True)
    try:
        st.ops.link(sfd, name, bfd, "%s.%s" % (name, run_id.hex()), "quarantine")
        st.ops.fsync(bfd, "quarantine-bad")
    finally:
        os.close(bfd)
    st.ops.unlink(sfd, name, "quarantine")
    st.ops.fsync(sfd, "quarantine-shard")


def _publish(st, source, release, report, cur, sk, info, directory, new, evidence):
    ph = report.phases
    t = time.monotonic()
    # 7. setul nou
    if cur is None:
        name = bs.set_dir_name(directory.set_id)
        st.ops.mkdir(st.root_fd, name, "set")
        st.ops.fsync(st.root_fd, "set")
        st.set_fd = _open_dir(st.root_fd, name)
        tfd = st.subdir(st.set_fd, TMP_DIR, "tmp", True)
        try:
            blob, sk = bs.make_set(st.passphrase, set_id=directory.set_id, installation_id=info["installation"],
                                   created=_now_ms())
            _write_file(st, tfd, "SET.tmp", blob, "set-file")
            st.ops.link(tfd, "SET.tmp", st.set_fd, SET_FILE, "set-file")
            st.ops.unlink(tfd, "SET.tmp", "set-file-tmp")
            st.ops.fsync(st.set_fd, "set-file")
        finally:
            os.close(tfd)
    tfd = st.subdir(st.set_fd, TMP_DIR, "tmp", True)
    ofd = st.subdir(st.set_fd, OBJ_DIR, "objects", bool(new))
    held = []
    shards = {}
    try:
        # 8. indexul temporar: prefixul + nucleul, ultimul chunk doar după ce SHA-256 s-a potrivit
        iname = "%s.wtbi.tmp" % directory.run_id.hex()
        ifd = st.ops.create(tfd, iname, "index-tmp")
        held.append(ifd)
        iw = bs.IndexWriter(backup.metered(_FdWriter(ifd), "backup set index"), st.passphrase, directory,
                            unpacked_len=info["unpacked"], wts_sha256=info["sha256"])
        off = 0
        while off < info["size"]:
            b = source.read(off, min(READ_MAX, info["size"] - off))
            if not b:
                raise Refused("the source's core ended early")
            iw.write(b)
            off += len(b)
        iw.close()
        ph["core"] = round(time.monotonic() - t, 3)
        t = time.monotonic()
        # obiectele noi, în ordinea gen
        published = []
        for e in new:
            gen, sha, plen = e
            sh = bs.object_shard(gen)
            if sh not in shards:
                # în ordinea gen, shard-urile vin pe rând: un singur fd de shard deschis odată (EMFILE)
                for x in shards.values():
                    os.close(x)
                shards.clear()
                shards[sh] = st.subdir(ofd, sh, "shard", True)
            oname = bs.object_name(gen, sha)
            tname = oname + ".tmp"
            fd = st.ops.create(tfd, tname, "object-tmp")
            held.append(fd)                 # închis de `finally`-ul de jos dacă scrierea eșuează
            ow = bs.ObjectWriter(backup.metered(_FdWriter(fd), "backup set object"), sk, gen_id=gen, sha256=sha,
                                 plain_len=plen)
            o = 0
            while o < plen:
                b = source.object(gen, o, min(READ_MAX, plen - o))
                if not b:
                    raise Refused("the source's object %s ended early" % gen.hex())
                ow.write(b)
                o += len(b)
            ow.close()
            try:
                st.ops.fsync(fd, "object")
                # faza 5 (e2e real, 602 obiecte → EMFILE): nu ținem câte un fd per obiect până la
                # verificare; identitatea (dev, ino, mărime) se reverifică la redeschiderea după nume,
                # iar conținutul îl dovedește oricum MAC-ul + SHA-256 așteptat (_verify_object)
                ident = _ident(os.fstat(fd))
                try:
                    st.ops.link(tfd, tname, shards[sh], oname, "object")
                except FileExistsError:
                    raise Refused("objects/%s/%s appeared during the run" % (sh, oname)) from None
            finally:
                held.remove(fd)
                os.close(fd)
            st.ops.unlink(tfd, tname, "object-tmp")
            st.ops.fsync(shards[sh], "object-shard")
            published.append((sh, oname, ident, e))
            report.objects_new += 1
            report.bytes_new += bs.object_file_len(plen)
        ph["objects"] = round(time.monotonic() - t, 3)
        # 9. eliberarea snapshot-ului, apoi verificarea fișierelor terminate, de pe disc
        release()
        t = time.monotonic()
        _verify_index(st, tfd, iname, ifd, directory, info)
        for x in shards.values():
            os.close(x)
        shards.clear()
        for sh, oname, ident, e in published:
            if sh not in shards:
                for x in shards.values():
                    os.close(x)
                shards.clear()
                sfd = st.subdir(ofd, sh, "shard", False)
                if sfd is None:
                    raise Refused("objects/%s vanished before it was verified" % sh)
                shards[sh] = sfd
            _verify_object(st, shards[sh], oname, ident, sk, e)
        ph["verify"] = round(time.monotonic() - t, 3)
        # M2: înaintea commit-ului, tot ce referă indexul e durabil, nu doar ce a scris rularea asta:
        # un obiect reutilizat (publicat de o rulare care a murit înaintea fsync-ului shard-ului), shard-urile,
        # objects/, setul și rădăcina. fsync pe ceva deja curat e ieftin.
        _make_durable(st, ofd, directory, set(e[0] for e in new))
        # 10. commit
        st.ops.fsync(ifd, "index")
        final = bs.index_name(directory.seq, directory.run_id)
        report.result = "linking"
        try:
            st.ops.link(tfd, iname, st.set_fd, final, "index")
        except FileExistsError:
            report.result = "refused"
            raise Refused("%s already exists" % final) from None
        try:
            st.ops.fsync(st.set_fd, "index-dir")
            evidence.record(directory.set_id, directory.seq, directory.run_id)
        except Exception as e:  # noqa: BLE001
            raise Uncertain("after the index link: %s" % e) from None
        report.result = "committed"
        # temporarul e acum un al doilea nume al indexului; curățenia următoare îl ia oricum
        try:
            st.ops.unlink(tfd, iname, "index-tmp")
        except OSError:
            pass
    finally:
        for fd in held + list(shards.values()):
            os.close(fd)
        os.close(tfd)
        if ofd is not None:
            os.close(ofd)


def _make_durable(st, ofd, directory, new_gens):
    if directory.count:
        # intrările sunt în ordinea gen → shard-urile vin pe rând: unul deschis odată (faza 5, EMFILE
        # cu sute de shard-uri); fiecare e fsync-uit înainte de a trece la următorul
        cur = [None, None]

        def done():
            if cur[1] is not None:
                fd, cur[0], cur[1] = cur[1], None, None
                try:
                    st.ops.fsync(fd, "shard-durable")
                finally:
                    os.close(fd)
        try:
            for gen, sha, _n in directory.entries:
                sh = bs.object_shard(gen)
                if sh != cur[0]:
                    done()
                    cur[1] = _open_dir(ofd, sh)
                    cur[0] = sh
                if gen in new_gens:
                    continue                    # scris și fsync-uit chiar de rularea asta
                fd, _ = _open_regular(cur[1], bs.object_name(gen, sha))
                try:
                    st.ops.fsync(fd, "reused")
                finally:
                    os.close(fd)
            done()
        finally:
            if cur[1] is not None:
                os.close(cur[1])
        st.ops.fsync(ofd, "objects-durable")
    st.ops.fsync(st.set_fd, "set-durable")
    st.ops.fsync(st.root_fd, "root-durable")


def _write_file(st, dir_fd, name, data, label):
    fd = st.ops.create(dir_fd, name, label)
    try:
        _FdWriter(fd).write(data)
        st.ops.fsync(fd, label)
    finally:
        os.close(fd)


def _ident(st_):
    return (st_.st_dev, st_.st_ino, st_.st_size)


def _same_file(dir_fd, name, fd):
    """`fd` = the descriptor written, or its _ident() when it is no longer held (objects)."""
    a = fd if isinstance(fd, tuple) else _ident(os.fstat(fd))
    rfd, b = _open_regular(dir_fd, name)
    if a != _ident(b):
        os.close(rfd)
        raise Refused("%s changed on disk before it was verified" % name)
    return rfd, b


def _verify_index(st, tfd, iname, ifd, directory, info):
    """Step 9: the index temp in full from disk (header MAC, every chunk, final, EOF; prefix = the
    directory; WTS1 SHA-256 = the gateway's)."""
    rfd, fst = _same_file(tfd, iname, ifd)
    try:
        r = bs.IndexReader(_FdReader(rfd), st.passphrase, file_len=fst.st_size, set_id=directory.set_id,
                           seq=directory.seq, run_id=directory.run_id, max_wts=directory.wts_len)
        if r.directory.encode() != directory.encode() or r.unpacked_len != info["unpacked"]:
            raise Refused("the index on disk is not the one written")
        s = r.wts()
        while s.read(READ_MAX):
            pass
        r.finish()
        if not hmac.compare_digest(r.wts_sha256, info["sha256"]):
            raise Refused("the index's WTS1 on disk is not the gateway's")
    except wtbk.WtbkError as e:
        raise Refused("the index on disk failed its check (%s)" % e.reason) from None
    finally:
        os.close(rfd)


def _verify_object(st, sfd, oname, ident, sk, e):
    rfd, fst = _same_file(sfd, oname, ident)
    try:
        r = bs.ObjectReader(_FdReader(rfd), sk, file_len=fst.st_size, expect=e)
        n = 0
        while True:
            b = r.read(READ_MAX)
            if not b:
                break
            n += len(b)
        r.finish()
        if n != e[2]:
            raise Refused("object %s: length" % oname)
    except wtbk.WtbkError as x:
        raise Refused("the object %s on disk failed its check (%s)" % (oname, x.reason)) from None
    finally:
        os.close(rfd)


# ── retenție (pașii 1–3) ──

def _retention(st, report, *, keep, evidence, verify_state, accept_loss, rotate, now, prior=None,
               accept_names=()):
    """Read the roots, rotate (only `rotate` and no doubt), then GC (no doubt, rotation durable)."""
    idx = _set_names(st.set_fd, Report(), "")      # numele necunoscute sunt deja raportate
    sk = _reopen_set(st)
    last = evidence.last(report.set_id)
    # ce ar păstra rotația: cele mai noi KEEP (+ ultimul known-good, când trebuie ținut), din nume,
    # înainte de citire: doar directoarele lor rămân în memorie (L4)
    ordered = sorted(idx, key=lambda i: (i.seq, i.run_id))
    kept = ordered[-keep:] if rotate else ordered
    # M1: stinsă doar sub min(fereastra prezentă, seq_nou − KEEP): sub ambele, rotația rulării
    # dinainte ar fi șters deja indexul acela; indexurile lipsă nu lărgesc fereastra
    clear_below = min(kept[0].seq if kept else report.seq, report.seq - keep) if rotate else None
    kg, held = _known_good(ordered, verify_state, now) if rotate else (None, False)
    pinned = []
    if held and kg is None:
        # H1/N2: known-good-ul e ținut mereu; dacă nu-l mai găsim (lipsă, sau alt run_id sub același
        # seq) e o pierdere reală: niciun index dovedit bun pe disc; doar operatorul (--accept-loss)
        q, rid = verify_state.known_good
        pinned.append((q, "the last known-good index (seq %d, run %s) is missing" % (q, rid.hex())))
    if kg is not None and not any(kg is k for k in kept):
        # excepția known-good: păstrat în afara ferestrei, fără să-i coboare marginea (un index
        # pierdut între el și fereastră ar fi fost rotit oricum)
        kept = [kg] + kept
        report.kept_known_good = (kg.seq, kg.run_id)
    _read_roots(st.set_fd, st.passphrase, sk, idx, keep_dirs=kept)
    # N1: podeaua din host health face pierderea durabilă: orice seq lipsă din [podea, cel mai nou]
    # (și orice seq găsit pierdut înainte) e o îndoială fixată până la --accept-loss, de la o rulare la alta
    floor, lost, acked = evidence.state(report.set_id)
    names_present = set(i.seq for i in idx)
    # B: doar indexurile LIZIBILE (și host health) dau „cel mai nou”: un nume plantat nu întinde intervalul
    newest = max([i.seq for i in idx if i.ok] + [x[0] for x in (prior, last) if x is not None] + [0])
    if floor is not None and newest - floor > SEQ_SPAN_MAX:
        # seq 0: niciun --accept-loss nu o stinge; se repară dovada din host health sau setul
        pinned.append((0, "seq range implausible: host health keeps from seq %d, the newest is %d "
                              "(more than %d apart): nothing enumerated, nothing deleted" % (floor, newest, SEQ_SPAN_MAX)))
        missing = set()
    elif floor is not None:
        missing = set(q for q in range(floor, newest + 1) if q not in names_present)
    else:
        # C: fără podea, ultimul commit din host health care lipsește de pe disc intră totuși în `lost`,
        # ca pierderea să rămână fixată și în nopțile următoare (după ce commit-ul nou rescrie dovada)
        missing = set(x[0] for x in (prior, last) if x is not None and x[0] not in names_present)
    known_lost = (missing | lost) - acked
    now_acked = known_lost & set(accept_loss)
    known_lost -= now_acked
    if known_lost != lost or now_acked:
        try:
            evidence.set_state(report.set_id, floor=floor, lost=known_lost, acked=acked | now_acked)
        except Exception as e:  # noqa: BLE001
            pinned.append((0, "cannot record the lost seqs in host health (%s)" % e))
    where = ("host health keeps from seq %d on" % floor) if floor is not None else "recorded lost in host health"
    pinned += [(q, "index seq %d is missing (%s)" % (q, where)) for q in sorted(known_lost)]
    report.cleared_doubts += ["index seq %d missing — acknowledged" % q for q in sorted(now_acked)]
    doubts, cleared = _doubts(ordered, [prior, last], set(accept_loss), clear_below, kept, pinned,
                              floor_known=floor is not None, window=ordered[-keep:],
                              accept_names=set(accept_names))
    report.doubts = [w for _, w in doubts]
    report.cleared_doubts += [w for _, w in cleared]
    if doubts:
        report.retention = "held: doubt"
        report.gc = "skipped: doubt"
        return
    # 2. rotația, cel mai vechi întâi; un fsync eșuat = ștergerea nu e durabilă → fără GC
    _verify_lock(st, report)
    try:
        if rotate:
            # N1: podeaua nouă (începutul ferestrei KEEP, fără known-good) e durabilă ÎNAINTEA oricărei
            # ștergeri: un crash la mijloc lasă indexuri vechi sub podea, niciodată un gol deasupra ei
            # A: podeaua nu coboară niciodată; fereastra din care se calculează exclude known-good-ul și
            # indexurile de sub podeaua veche (un KEEP mărit nu „redescoperă” ce s-a rotit legitim)
            # Faza 5 (e2e real): known-good-ul DIN fereastră face parte din ea — exclus, fereastra aluneca
            # un index mai jos decât `kept` și podeaua numea un index pe care rotația îl ștergea chiar
            # acum → la noaptea următoare „index lipsă” fixat. Un known-good din afara ferestrei are un
            # seq mai mic decât ea, deci nu intră oricum în ultimele KEEP
            win = [i for i in ordered if floor is None or i.seq >= floor][-keep:]
            new_floor = max(floor or 0, win[0].seq) if win else floor
            if new_floor is not None and new_floor != floor:
                evidence.set_state(report.set_id, floor=new_floor, lost=set(q for q in known_lost if q >= new_floor),
                                   acked=set(q for q in acked | now_acked if q >= new_floor))
            for i in ordered:
                if any(i is k for k in kept):
                    continue
                if not i.ok:
                    # ilizibil (symlink, fișier stricat) sub fereastră: îndoiala lui s-a stins, dar un
                    # nume pe care nu l-am putut citi nu se șterge niciodată automat
                    report.unknown.append("%s (unreadable index, kept)" % i.name)
                    continue
                st.ops.unlink(st.set_fd, i.name, "rotate")
                st.ops.fsync(st.set_fd, "rotate")
                report.deleted_indexes.append(i.name)
        report.retention = "ok"
    except Exception as e:  # noqa: BLE001
        report.retention = "held: %s" % e
        report.gc = "skipped: rotation not durable"
        return
    # un index ilizibil rămas fără îndoială a fost recunoscut de operator (--accept-loss) sau e sub
    # fereastra păstrată: rădăcinile lui sunt pierdute oricum
    roots = [i.directory for i in kept if i.ok]
    st.readable_indexes = len(roots)
    report.readable_indexes = len(roots)
    # 3. GC
    _verify_lock(st, report)
    try:
        report.deleted_objects = _gc(st, roots, report)
        report.gc = "ok"
    except OSError as e:
        report.gc = "skipped: %s" % e


def _verify_lock(st, report):
    try:
        if st.lock is not None:
            st.lock.verify()
    except LockLost:
        report.retention = report.retention if report.retention == "ok" else "skipped: lock lost"
        report.gc = "skipped: lock lost"
        raise


def _reopen_set(st):
    fd, _ = _open_regular(st.set_fd, SET_FILE)
    try:
        blob = os.pread(fd, bs.SET_LEN + 1, 0)
    finally:
        os.close(fd)
    return bs.open_set(blob, st.passphrase)


def _known_good(ordered, vs, now):
    """The last known-good index (the newest one the last successful whole-set pass accepted) is
    **always** kept outside the KEEP window (re-review N2: one extra index). Holding it only while
    the pass failed or was overdue let it rotate out after a good pass, and the next overdue night
    then found it "missing": a self-feeding doubt. Kept always, its absence is a real loss.
    → (index | None, wanted): wanted with None = it is missing or has another run_id (a pinned
    doubt, H1). `now` is unused since N2 (kept for the callers)."""
    if vs is None or vs.known_good is None:
        return None, False
    seq, run = vs.known_good
    for i in ordered:
        if i.seq == seq and i.run_id == run:
            return i, True
    return None, True


def _gc(st, roots, report):
    """Every object and `.bad` entry whose name is not a root is unlinked, then its shard fsynced.
    Unknown or non-regular names are reported, never deleted."""
    n = 0
    try:
        ofd = _open_dir(st.set_fd, OBJ_DIR)
    except FileNotFoundError:
        return 0
    try:
        for sh in _listdir(ofd):
            sst = _lstat(ofd, sh)
            if not stat.S_ISDIR(sst.st_mode) or not (_SHARD.fullmatch(sh) or sh == BAD_DIR):
                report.unknown.append("objects/%s" % sh)
                continue
            sfd = _open_dir(ofd, sh)
            try:
                gone = 0
                for name in _listdir(sfd):
                    if sh == BAD_DIR:
                        if _BAD_IDX.fullmatch(name):
                            continue            # un index mutat de set_gc: păstrat (L3)
                        m = _BAD_NAME.fullmatch(name)
                        base = m.group(1) if m else None
                    else:
                        base = name
                    try:
                        gen, sha = bs.parse_object_name(base) if base else (None, None)
                    except wtbk.WtbkError:
                        gen = None
                    if gen is None or (sh != BAD_DIR and bs.object_shard(gen) != sh):
                        report.unknown.append("objects/%s/%s" % (sh, name))
                        continue
                    if not stat.S_ISREG(_lstat(sfd, name).st_mode):
                        report.unknown.append("objects/%s/%s (not a regular file)" % (sh, name))
                        continue
                    if _root_has(roots, gen, sha):
                        continue
                    st.ops.unlink(sfd, name, "gc")
                    gone += 1
                if gone:
                    st.ops.fsync(sfd, "gc")
                n += gone
            finally:
                os.close(sfd)
    finally:
        os.close(ofd)
    return n


def _rotate_singles(st, report, singles, keep):
    """Retention step 4: once the current set holds KEEP committed indexes the single files go,
    oldest first; before that the newest KEEP − n stay."""
    # M3: n = indexurile LIZIBILE rămase după rotație (din citirea rădăcinilor), nu orice nume idx-*
    n = st.readable_indexes
    stay = max(0, keep - n)
    ordered = sorted(singles, key=lambda s: (_SINGLE.fullmatch(s).group(1), s))
    drop = ordered[:len(ordered) - stay] if stay else ordered
    for name in drop:
        st.ops.unlink(st.root_fd, name, "single")
        report.deleted_singles.append(name)
    if drop:
        st.ops.fsync(st.root_fd, "single")


# ── --set-gc ──

def set_gc(root, passphrase, *, keep, installation, evidence, accept_loss=(), accept_names=(), ops=None):
    """`backup.sh --set-gc [--accept-loss <seq>]`: choose the set (read-only), the installation
    check, step 5's cleanup, then Retention steps 1 and 3. No snapshot, no commit, no rotation.
    L3: an unreadable index whose seq the operator acknowledged (`accept_loss`) and that is not the
    newest, and any unknown `idx-*` name listed in `accept_names`, is moved (link + unlink) to
    `objects/.bad/<name>.<random hex32>`: out of the set's namespace, kept, never read again."""
    report = Report(result="refused")
    st = _Store(root, passphrase, ops)
    try:
        try:
            st.open()
            st.lock = SetLock(st.root_fd, exclusive=True, ops=st.ops)
            sets, _ = _scan_root(st.root_fd, report)
            cur, sk = _choose(sets, passphrase, report)
            _check_installation(sets, installation, cur)
            for s in sets:
                if s.state == "abandoned":
                    st.remove_abandoned(s, report)
            if cur is None:
                report.result, report.reason = "ok", "no backup set opens with this passphrase"
                return report
            report.set_id = cur.set_id
            st.set_fd = _open_dir(st.root_fd, cur.name)
            st.lock.verify()
            st.clean_tmp(st.set_fd, report, cur.name)
            if type(keep) is not int or keep < 1:
                raise Refused("keep must be ≥ 1")
            _move_acknowledged(st, sk, report, set(accept_loss), set(accept_names), keep)
            _set_names(st.set_fd, report, cur.name)
            _retention(st, report, keep=keep, evidence=evidence, verify_state=None, accept_loss=accept_loss,
                       accept_names=accept_names,
                       rotate=False, now=None)
            report.result = "ok"
        except Refused as e:
            report.reason = str(e)
        except Exception as e:  # noqa: BLE001
            report.reason = "%s: %s" % (type(e).__name__, e)
    finally:
        st.close()
    return report


def _move_acknowledged(st, sk, report, accept_loss, accept_names, keep):
    idx = _set_names(st.set_fd, Report(), "")
    _read_roots(st.set_fd, st.passphrase, sk, idx, keep_dirs=())    # doar lizibil sau nu (L4)
    readable = [i.seq for i in idx if i.ok]
    top = max(readable) if readable else None
    # N5: în fereastra KEEP (cele mai noi KEEP nume) un seq nu ajunge: trebuie și numele exact
    window = set(i.name for i in sorted(idx, key=lambda i: (i.seq, i.run_id))[-keep:])
    names = [i.name for i in idx if not i.ok and i.seq in accept_loss and top is not None
             and i.seq < top and (i.name not in window or i.name in accept_names)]
    for n in sorted(accept_names):
        if n in names or not n.startswith("idx-") or any(i.name == n for i in idx):
            continue                    # un nume idx-… valid se mută doar ca index ilizibil recunoscut
        if _BAD_IDX.fullmatch(n + "." + "0" * 32) and n in _listdir(st.set_fd):
            names.append(n)
    if not names:
        return
    ofd = st.subdir(st.set_fd, OBJ_DIR, "objects", True)
    try:
        bfd = st.subdir(ofd, BAD_DIR, "bad-dir", True)
        try:
            tag = bs.new_id().hex()
            for n in names:
                st.ops.link(st.set_fd, n, bfd, "%s.%s" % (n, tag), "move-index")
            st.ops.fsync(bfd, "move-index-bad")
            for n in names:
                st.ops.unlink(st.set_fd, n, "move-index")
                report.moved_indexes.append(n)
            st.ops.fsync(st.set_fd, "move-index-set")
        finally:
            os.close(bfd)
    finally:
        os.close(ofd)


# ── --retire-set ──

RETIRE_RECENT_SECS = 30 * 86400


def retire_set(root, passphrase, set_id, *, evidence, force_opens=False, force_recent=False,
               recent_secs=RETIRE_RECENT_SECS, now=None, ops=None):
    """`backup.sh --retire-set <set_id>`: the operator deletes one set that is not the current one
    (inactive, damaged, or an abandoned initialization). The whole set is scanned first; anything
    outside the layout (a symlink, a non-regular file, an unknown name) keeps the set, reported,
    and nothing is deleted. Then: indexes, objects and `.bad`, `.tmp`, SET, the directories.
    M4: only the target's SET is opened (one KDF), never the others, so this works with 17 sets or
    with two that open; a target that opens with this passphrase is refused unless `force_opens`
    (with two such sets the store cannot tell which is "current": the operator chooses). L2: a set
    that host health (`evidence`) records as committed within `recent_secs` (30 days) is refused
    unless `force_recent`: it was being written recently. With **no** host-health record for the
    set, nothing proves either way, so both flags are required (re-review L2)."""
    report = Report(result="refused", set_id=set_id)
    st = _Store(root, passphrase, ops)
    try:
        try:
            st.open()
            st.lock = SetLock(st.root_fd, exclusive=True, ops=st.ops)
            sets, _ = _scan_root(st.root_fd, report)
            name = bs.set_dir_name(set_id)
            target = [s for s in sets if s.name == name]
            if not target:
                raise Refused("no backup set %s" % name)
            t = target[0]
            when = evidence.committed_at(set_id)
            now_ = time.time() if now is None else now
            if when is None and not (force_opens and force_recent):
                raise Refused("%s has no record in host health: nothing shows when it was last written or "
                              "whether it is current; retire it only with --force-opens --force-recent" % name)
            if when is not None and now_ - when < recent_secs and not force_recent:
                raise Refused("%s was committed %.1f days ago (host health): retire it only with --force-recent"
                              % (name, max(0.0, now_ - when) / 86400))
            if t.state == "candidate" and not force_opens:
                try:
                    bs.open_set(t.blob, passphrase)
                    opens = True
                except wtbk.WtbkError as e:
                    if e.reason != "bad-header-mac":
                        raise
                    opens = False
                if opens:
                    raise Refused("%s opens with this passphrase: it is (or may be) the current set; "
                                  "retire it only with --force-opens" % name)
            plan = _retire_plan(st.root_fd, name)
            if plan["unknown"]:
                report.unknown += plan["unknown"]
                raise Refused("%s holds names outside the layout: kept" % name)
            st.lock.verify()
            _retire_apply(st, name, plan, report)
            report.result = "ok"
        except Refused as e:
            report.reason = str(e)
        except Exception as e:  # noqa: BLE001
            report.reason = "%s: %s" % (type(e).__name__, e)
    finally:
        st.close()
    return report


def _retire_plan(root_fd, name):
    plan = {"idx": [], "objs": {}, "tmp": [], "set": False, "dirs": set(), "unknown": []}
    sfd = _open_dir(root_fd, name)
    try:
        for n in _listdir(sfd):
            s = _lstat(sfd, n)
            if n == SET_FILE and stat.S_ISREG(s.st_mode):
                plan["set"] = True
            elif n in (TMP_DIR, OBJ_DIR) and stat.S_ISDIR(s.st_mode):
                plan["dirs"].add(n)
            elif bs._IDX_NAME.fullmatch(n) and stat.S_ISREG(s.st_mode):
                plan["idx"].append(n)
            else:
                plan["unknown"].append("%s/%s" % (name, n))
        if TMP_DIR in plan["dirs"]:
            tfd = _open_dir(sfd, TMP_DIR)
            try:
                for n in _listdir(tfd):
                    if stat.S_ISREG(_lstat(tfd, n).st_mode):
                        plan["tmp"].append(n)
                    else:
                        plan["unknown"].append("%s/.tmp/%s" % (name, n))
            finally:
                os.close(tfd)
        if OBJ_DIR in plan["dirs"]:
            ofd = _open_dir(sfd, OBJ_DIR)
            try:
                for sh in _listdir(ofd):
                    if not stat.S_ISDIR(_lstat(ofd, sh).st_mode) or not (_SHARD.fullmatch(sh) or sh == BAD_DIR):
                        plan["unknown"].append("%s/objects/%s" % (name, sh))
                        continue
                    shfd = _open_dir(ofd, sh)
                    try:
                        lst = []
                        for n in _listdir(shfd):
                            ok = stat.S_ISREG(_lstat(shfd, n).st_mode) and (
                                (_BAD_NAME.fullmatch(n) or _BAD_IDX.fullmatch(n)) if sh == BAD_DIR
                                else bs._OBJ_NAME.fullmatch(n))
                            if ok:
                                lst.append(n)
                            else:
                                plan["unknown"].append("%s/objects/%s/%s" % (name, sh, n))
                        plan["objs"][sh] = lst
                    finally:
                        os.close(shfd)
            finally:
                os.close(ofd)
    finally:
        os.close(sfd)
    return plan


def _retire_apply(st, name, plan, report):
    sfd = _open_dir(st.root_fd, name)
    try:
        # indexurile întâi: un set retras pe jumătate nu mai poate trece drept un set cu backup-uri
        for n in plan["idx"]:
            st.ops.unlink(sfd, n, "retire-index")
            report.deleted_indexes.append(n)
        st.ops.fsync(sfd, "retire-index")
        if OBJ_DIR in plan["dirs"]:
            ofd = _open_dir(sfd, OBJ_DIR)
            try:
                for sh, lst in plan["objs"].items():
                    shfd = _open_dir(ofd, sh)
                    try:
                        for n in lst:
                            st.ops.unlink(shfd, n, "retire-object")
                            report.deleted_objects += 1
                        st.ops.fsync(shfd, "retire-object")
                    finally:
                        os.close(shfd)
                    st.ops.rmdir(ofd, sh, "retire-shard")
                st.ops.fsync(ofd, "retire-shard")
            finally:
                os.close(ofd)
            st.ops.rmdir(sfd, OBJ_DIR, "retire-objects")
        if TMP_DIR in plan["dirs"]:
            tfd = _open_dir(sfd, TMP_DIR)
            try:
                for n in plan["tmp"]:
                    st.ops.unlink(tfd, n, "retire-tmp")
            finally:
                os.close(tfd)
            st.ops.rmdir(sfd, TMP_DIR, "retire-tmpdir")
        if plan["set"]:
            st.ops.unlink(sfd, SET_FILE, "retire-set-file")
        st.ops.fsync(sfd, "retire-set")
    finally:
        os.close(sfd)
    st.ops.rmdir(st.root_fd, name, "retire-dir")
    st.ops.fsync(st.root_fd, "retire-root")


# ── constructorul de bundle (§12.10.2 „Restore: one path”, pasul 1; faza 4) ──

class _HashOut:
    """The bundle's sink: every byte written is hashed (the SHA-256 the builder prints is exactly
    the file's), and counted."""

    def __init__(self, fd):
        self.fd, self.h, self.n = fd, hashlib.sha256(), 0

    def write(self, b):
        mv = memoryview(b)
        done = 0
        while done < len(mv):
            done += os.write(self.fd, mv[done:])
        self.h.update(mv)
        self.n += len(mv)
        return len(mv)

    def fileno(self):
        return self.fd


def bundle_len(directory):
    """88 + P + 16·⌈P / 2^20⌉ with P = the bundle plaintext (§12.10.2 "Space budget by phase")."""
    return wtbk.HDR_LEN + wtbk.MAC_LEN + wtbk.body_len(directory.bundle_plain_len())


def build_bundle(root, passphrase, set_name, index_name, out_dir, *, unlocked_copy=False, reserve=None, ops=None):
    """`hostops set-bundle`: one committed index → a restore bundle (WTBK2 content 3) in `out_dir`.

    Shared set lock (or none with `unlocked_copy`, for a copied set on a read-only location), the
    set dirfd pinned; the `SET` opens with the passphrase. The index and each listed object are
    opened ONCE by dirfd + name (O_NOFOLLOW | O_NONBLOCK, regular) and every check, hash and copy
    reads that fd: the index in full (header MAC, every chunk, final, EOF, prefix = name) and each
    object deep (header = entry, every chunk, final, EOF, plaintext SHA-256 and length). The bundle
    is written metered, O_EXCL, and removed on any failure. → {path, sha256 (hex, of the file),
    index, seq, run_id (hex), size}. Any refusal raises (the whole-set pass reports it as
    `structural`)."""
    st = _Store(root, passphrase, ops)
    out_fd = dfd = None
    name = None
    ok = False
    try:
        st.open()
        st.lock = SetLock(st.root_fd, exclusive=False, unlocked_copy=unlocked_copy, ops=st.ops)
        sid = bs.parse_set_dir_name(set_name)
        seq, run = bs.parse_index_name(index_name)
        st.set_fd = _open_dir(st.root_fd, set_name)
        sfd, _ = _open_regular(st.set_fd, SET_FILE)
        try:
            blob = os.pread(sfd, bs.SET_LEN + 1, 0)
        finally:
            os.close(sfd)
        sk = bs.open_set(blob, passphrase)
        if sk.set_id != sid:
            raise bs.SetError("bad-set-id", "the SET is not the directory's")
        ifd, ist = _open_regular(st.set_fd, index_name)
        try:
            # trecerea 1: indexul întreg din fd-ul lui → directorul și SHA-256 al WTS1
            r = bs.IndexReader(_FdReader(ifd), passphrase, file_len=ist.st_size, set_id=sid, seq=seq, run_id=run,
                               max_wts=bs.MAX_LEN - 1)
            w = r.wts()
            while w.read(READ_MAX):
                pass
            r.finish()
            d, unpacked, wts_sha = r.directory, r.unpacked_len, r.wts_sha256
            keep = backup.headroom(str(out_dir)) if reserve is None else reserve
            dfd = os.open(str(out_dir), _OPEN_DIR)
            sv = os.fstatvfs(dfd)
            need = bundle_len(d)
            if sv.f_bavail * sv.f_frsize - need < keep:
                raise Refused(code="space", msg="not enough space for the bundle: %d MiB needed above the %d MiB reserve"
                              % (need >> 20, keep >> 20))
            target = "bundle-%s.wtbk" % run.hex()
            try:
                out_fd = os.open(target, _CREATE, NEW_FILE_MODE, dir_fd=dfd)
            except FileExistsError:
                raise Refused("bundle-exists: %s is already in the output directory (never replaced)"
                              % target) from None
            # M1 (faza 4): doar un fișier creat de ACEST apel se șterge la eșec
            name = target
            sink = _HashOut(out_fd)
            with backup.write_budget(keep):
                bw = bs.BundleWriter(backup.metered(sink, "the restore bundle"), passphrase, d,
                                     index_unpacked_len=unpacked, wts_sha256=wts_sha)
                # trecerea 2: același fd, WTS1 copiat în bundle (hash-ul verificat la granița lui)
                r2 = bs.IndexReader(_FdReader(ifd), passphrase, file_len=ist.st_size, set_id=sid, seq=seq,
                                    run_id=run, max_wts=bs.MAX_LEN - 1)
                if r2.directory.encode() != d.encode() or r2.unpacked_len != unpacked:
                    # L4 (faza 4): același fd, același fișier imuabil: altceva = refuz, nimic publicat
                    raise Refused("the index read differently between the two passes — refused")
                w2 = r2.wts()
                while True:
                    b = w2.read(READ_MAX)
                    if not b:
                        break
                    bw.write(b)
                r2.finish()
                ofd_dir = _open_dir(st.set_fd, OBJ_DIR) if d.count else None
                try:
                    for e in d.entries:
                        shard = _open_dir(ofd_dir, bs.object_shard(e[0]))
                        try:
                            ofd, ost = _open_regular(shard, bs.object_name(e[0], e[1]))
                        finally:
                            os.close(shard)
                        try:
                            orr = bs.ObjectReader(_FdReader(ofd), sk, file_len=ost.st_size, expect=e)
                            while True:
                                b = orr.read(READ_MAX)
                                if not b:
                                    break
                                bw.write(b)
                            orr.finish()
                        finally:
                            os.close(ofd)
                finally:
                    if ofd_dir is not None:
                        os.close(ofd_dir)
                bw.close()
            os.fsync(out_fd)
            os.fsync(dfd)
            ok = True
            return {"path": os.path.join(str(out_dir), name), "sha256": sink.h.hexdigest(), "index": index_name,
                    "seq": seq, "run_id": run.hex(), "size": sink.n}
        finally:
            os.close(ifd)
    finally:
        if out_fd is not None:
            os.close(out_fd)
        if not ok and name is not None and dfd is not None:
            with contextlib.suppress(OSError):
                os.unlink(name, dir_fd=dfd)
        if dfd is not None:
            os.close(dfd)
        st.close()


def _no_set_condition(sets, rep):
    """Why no set opened (committed_indexes): an entry named like a set that is not a directory
    counts as a set that cannot be opened, never as "empty"."""
    not_dir = [u for u in rep.unknown if u.endswith(" (not a directory)")
               and bs._SET_DIR.fullmatch(u[:-len(" (not a directory)")])]
    damaged = [x for x in sets if x.state == "damaged"]
    other = [x for x in sets if x.state == "candidate"]
    if not_dir or damaged or other:
        parts = []
        if other:
            parts.append("%d with a header this passphrase does not open" % len(other))
        if damaged:
            parts.append("%d damaged (%s)" % (len(damaged), damaged[0].why))
        if not_dir:
            parts.append("%d not a directory" % len(not_dir))
        return {"none": "unopenable", "detail": "; ".join(parts)}
    if sets:
        return {"none": "abandoned", "detail": "%d abandoned initialization(s)" % len(sets)}
    return {"none": "empty", "detail": ""}


def committed_indexes(root, passphrase, *, unlocked_copy=False, condition=None):
    """The current set's committed index names, newest first (for the whole-set pass), under the
    shared lock. → (set_name, [index names]); no set opens → (None, []). With `condition` (a dict),
    a None answer also says why: `empty` (no set-* entry), `abandoned` (only abandoned
    initializations) or `unopenable` (a set that is not abandoned is there and none opens), with a
    short `detail` (audit 2026-12-05 L-a: the pass named the passphrase for a failed first night)."""
    st = _Store(root, passphrase, None)
    try:
        st.open()
        st.lock = SetLock(st.root_fd, exclusive=False, unlocked_copy=unlocked_copy)
        rep = Report()
        sets, _ = _scan_root(st.root_fd, rep)
        cur, _sk = _choose(sets, passphrase, Report())
        if cur is None:
            if condition is not None:
                condition.update(_no_set_condition(sets, rep))
            return None, []
        st.set_fd = _open_dir(st.root_fd, cur.name)
        idx = _set_names(st.set_fd, Report(), cur.name)
        return cur.name, [i.name for i in sorted(idx, key=lambda i: (i.seq, i.run_id), reverse=True)]
    finally:
        st.close()
