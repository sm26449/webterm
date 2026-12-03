"""Backup sets `WTBS1` (3.9.x, docs/design/ENCRYPTION-AT-REST.md §12.10.2): the codec.

Pure codec like wtbk.py and snapshot.py: no config, no files of its own, no store, no locks (those
are phase 2). Byte-exact formats (integers little-endian unless marked BE; vectors in the design's
appendix "v3", asserted in tests/backupset_test.py):

    SET    (WTBS1, 100 B)  "WTBS1" | ver u8 = 1 | kdf u8 = 1 | log2_n u8 | r u8 | p u8 | reserved 2 B
                           | set_id 16 B | installation_id 16 B | created u64 (UTC ms) | salt 16 B
                           | mac = HMAC-SHA-256(derive(K_set, "wt/v1/wtbs-hdr"), the 68 bytes before)
                           K_set = scrypt(passphrase, salt, 2^log2_n, r, p, 32 B)
    object (WTBO1)         header (96 B) "WTBO1" | ver u8 = 1 | chunk_log2 u8 = 20 | reserved u8
                           | set_id 16 B | gen_id 16 B | sha256 32 B | plain_len u64 | obj_salt 16 B
                           | hdr_mac = HMAC-SHA-256(derive(K_obj, "wt/v1/wtbo-hdr"), header)
                           | the chunk layer, key derive(K_obj, "wt/v1/wtbo-body"), prefix 8 zero B
                           K_obj = HKDF(K_set, "wt/v1/wtbo" ‖ 0x00 ‖ set_id ‖ obj_salt)
    directory (WTBM1)      "WTBM1" | ver u8 = 1 | reserved 2 B | set_id 16 B | run_id 16 B | seq u64
                           | created u64 | wts_len u64 | count u32 (68 B)
                           | count × (gen_id 16 B | sha256 32 B | plain_len u64), sorted, unique
    index (.wtbi)          WTBK2 content 2; plaintext = WTBM1 ‖ WTS1 (wts_len B), nothing else
    bundle                 WTBK2 content 3; plaintext = WTBM1 ‖ WTS1 ‖ each object's plaintext in
                           directory order; unpacked_len = the index's + Σ plain_len

The chunk layer is wtbk.ChunkWriter / ChunkReader (one implementation, never copied). The
passphrase layers give confidentiality and transport integrity only; restore authority is the
index's WTS1 under the master key (§12.10.2 "Trust boundaries").
"""
import hashlib
import hmac
import re
import secrets
import struct

from . import keyring as kr
from . import wtbk

SET_MAGIC = b"WTBS1"
OBJ_MAGIC = b"WTBO1"
DIR_MAGIC = b"WTBM1"
VERSION = 1
CONTENT_INDEX = wtbk.CONTENT_SET_INDEX
CONTENT_BUNDLE = wtbk.CONTENT_BUNDLE

LBL_SET_HDR = b"wt/v1/wtbs-hdr"
LBL_OBJ = b"wt/v1/wtbo"
LBL_OBJ_HDR = b"wt/v1/wtbo-hdr"
LBL_OBJ_BODY = b"wt/v1/wtbo-body"

# Plafoanele comune (§12.10.2 "Shared caps"), toate verificate înaintea oricărui KDF sau chunk
MAX_LEN = wtbk.SET_MAX_LEN              # L < 2^52 pentru orice fișier; fiecare plain_len și suma lor
MAX_ENTRIES = 1 << 20                   # un director ≤ 2^20 intrări (56 MiB)
MAX_SEQ = 10 ** 12                      # seq are 12 cifre zecimale în numele indexului; epuizat → set nou
MAX_SET_CANDIDATES = 16                 # alegerea setului încearcă cel mult 16 fișiere SET (16 scrypt)

_SET = struct.Struct("<5sBBBBB2s16s16sQ16s")
SET_BODY_LEN = _SET.size                # 68
SET_LEN = SET_BODY_LEN + wtbk.MAC_LEN   # 100
_OBJ = struct.Struct("<5sBBB16s16s32sQ16s")
OBJ_HDR_LEN = _OBJ.size                 # 96
OBJ_LEAD = OBJ_HDR_LEN + wtbk.MAC_LEN   # 128
OBJ_PREFIX = b"\x00" * 8                # cheie proprie per fișier (obj_salt), deci prefixul fix nu repetă (cheie, nonce)
_DIR = struct.Struct("<5sB2s16s16sQQQI")
DIR_HEAD_LEN = _DIR.size                # 68
_ENT = struct.Struct("<16s32sQ")
ENTRY_LEN = _ENT.size                   # 56

_HEX32 = r"[0-9a-f]{32}"
_OBJ_NAME = re.compile(r"(%s)\.([0-9a-f]{64})\.wtbo" % _HEX32)
_IDX_NAME = re.compile(r"idx-([0-9]{12})-(%s)\.wtbi" % _HEX32)
_SET_DIR = re.compile(r"set-(%s)" % _HEX32)


class SetError(wtbk.WtbkError):
    """Any refusal of a set file (a ValueError, mapped like every other bad backup)."""


def _fresh_set_salt():
    """Punctele de injecție pentru vectorii de test (testul înlocuiește funcțiile modulului)."""
    return secrets.token_bytes(16)


def _fresh_obj_salt():
    return secrets.token_bytes(16)


def new_id():
    """16 random bytes (set_id, run_id): `secrets` only, never a clock reading."""
    return secrets.token_bytes(16)


def _id16(v, what):
    if type(v) is not bytes or len(v) != 16:
        raise SetError("bad-" + what)
    return v


def _u64(v, what, cap=1 << 64):
    if type(v) is not int or not 0 <= v < cap:
        raise SetError("bad-" + what)
    return v


# ── nume ──

def object_name(gen_id, sha256):
    """`<gen hex32>.<sha256 hex64>.wtbo`: the name repeats the header's gen_id and sha256."""
    return "%s.%s.wtbo" % (_id16(gen_id, "gen-id").hex(), _sha(sha256).hex())


def parse_object_name(name):
    """→ (gen_id, sha256) bytes; anything outside the exact pattern (case, length) → SetError."""
    m = _OBJ_NAME.fullmatch(name) if isinstance(name, str) else None
    if not m:
        raise SetError("bad-name", repr(name))
    return bytes.fromhex(m.group(1)), bytes.fromhex(m.group(2))


def object_shard(gen_id):
    """`objects/<gg>/`: the first 2 hex of the gen id."""
    return _id16(gen_id, "gen-id").hex()[:2]


def index_name(seq, run_id):
    if type(seq) is not int or not 1 <= seq < MAX_SEQ:
        raise SetError("bad-seq")
    return "idx-%012d-%s.wtbi" % (seq, _id16(run_id, "run-id").hex())


def parse_index_name(name):
    """→ (seq, run_id); seq 0 is never written (the first index of a set is 1)."""
    m = _IDX_NAME.fullmatch(name) if isinstance(name, str) else None
    if not m or int(m.group(1)) < 1:
        raise SetError("bad-name", repr(name))
    return int(m.group(1)), bytes.fromhex(m.group(2))


def set_dir_name(set_id):
    return "set-" + _id16(set_id, "set-id").hex()


def parse_set_dir_name(name):
    m = _SET_DIR.fullmatch(name) if isinstance(name, str) else None
    if not m:
        raise SetError("bad-name", repr(name))
    return bytes.fromhex(m.group(1))


def _sha(v):
    if type(v) is not bytes or len(v) != 32:
        raise SetError("bad-sha256")
    return v


# ── SET (WTBS1) ──

class SetKey:
    """An opened `SET`: K_set plus the authenticated header fields. Holds the key only in memory."""

    __slots__ = ("key", "set_id", "installation_id", "created", "log2n", "r", "p", "salt")

    def __init__(self, key, set_id, installation_id, created, log2n, r, p, salt):
        self.key, self.set_id, self.installation_id, self.created = key, set_id, installation_id, created
        self.log2n, self.r, self.p, self.salt = log2n, r, p, salt


def make_set(passphrase, *, set_id, installation_id, created, log2n=wtbk.LOG2_N, r=wtbk.SCRYPT_R,
             p=wtbk.SCRYPT_P):
    """→ (the 100-byte `SET` file, its SetKey). `set_id` is the caller's (`new_id()`, drawn once per
    new set); the salt is drawn here."""
    _id16(set_id, "set-id")
    _id16(installation_id, "installation-id")
    _u64(created, "created")
    salt = _fresh_set_salt()
    body = _SET.pack(SET_MAGIC, VERSION, wtbk.KDF_SCRYPT, log2n, r, p, b"\x00\x00", set_id, installation_id,
                     created, salt)
    k = wtbk.kdf(passphrase, salt, log2n, r, p)       # limitele cititorului și la scriere
    mac = hmac.new(kr.derive(k, LBL_SET_HDR), body, hashlib.sha256).digest()
    return body + mac, SetKey(k, set_id, installation_id, created, log2n, r, p, salt)


def parse_set(blob):
    """Structure of a `SET` (no key, no KDF): length, magic, version, KDF id and limits, reserved.
    A structurally invalid `SET` is a *damaged* set (§12.10.2 Writer 2)."""
    if not isinstance(blob, (bytes, bytearray)) or len(blob) != SET_LEN:
        raise SetError("bad-set-length")
    (magic, ver, kdf_id, log2n, r, p, rsv, set_id, inst, created, salt) = _SET.unpack(bytes(blob[:SET_BODY_LEN]))
    if magic != SET_MAGIC:
        raise SetError("bad-magic")
    if ver != VERSION:
        raise SetError("bad-version")
    if kdf_id != wtbk.KDF_SCRYPT:
        raise SetError("bad-kdf")
    wtbk.check_kdf_params(log2n, r, p)
    if rsv != b"\x00\x00":
        raise SetError("bad-reserved")
    return {"set_id": set_id, "installation_id": inst, "created": created, "log2n": log2n, "r": r, "p": p,
            "salt": salt}


def open_set(blob, passphrase):
    """→ SetKey. Structure first (parse_set, before the KDF), then one scrypt and the MAC. A MAC
    failure (wrong passphrase, or a forged header) raises reason `bad-header-mac`: an *inactive* set."""
    h = parse_set(blob)
    blob = bytes(blob)
    k = wtbk.kdf(passphrase, h["salt"], h["log2n"], h["r"], h["p"])
    want = hmac.new(kr.derive(k, LBL_SET_HDR), blob[:SET_BODY_LEN], hashlib.sha256).digest()
    if not hmac.compare_digest(want, blob[SET_BODY_LEN:]):
        raise SetError("bad-header-mac", "wrong passphrase, or the SET file is corrupt")
    return SetKey(k, h["set_id"], h["installation_id"], h["created"], h["log2n"], h["r"], h["p"], h["salt"])


# ── obiect (WTBO1) ──

def object_key(sk, obj_salt):
    """K_obj = HKDF(K_set, "wt/v1/wtbo" ‖ 0x00 ‖ set_id ‖ obj_salt), set_id = the SET's."""
    return kr.hkdf_sha256(sk.key, LBL_OBJ + b"\x00" + _id16(sk.set_id, "set-id") + _id16(obj_salt, "obj-salt"))


def object_file_len(plain_len):
    """128 + L + 16·n."""
    return OBJ_LEAD + wtbk.body_len(plain_len)


class ObjectWriter(wtbk.ChunkWriter):
    """A WTBO1 file for exactly `plain_len` bytes of one sealed generation file, whose SHA-256 is
    `sha256`. The plaintext is hashed as it is written; `close()` refuses (`object-digest`) before
    the final chunk if it is not the declared one, so a wrong copy never becomes a valid object."""

    def __init__(self, out, sk, *, gen_id, sha256, plain_len):
        _id16(gen_id, "gen-id")
        _sha(sha256)
        if type(plain_len) is not int or not 0 <= plain_len < MAX_LEN:
            raise SetError("too-large" if type(plain_len) is int and plain_len >= MAX_LEN else "bad-length")
        obj_salt = _fresh_obj_salt()
        hdr = _OBJ.pack(OBJ_MAGIC, VERSION, wtbk.CHUNK_LOG2, 0, sk.set_id, gen_id, sha256, plain_len, obj_salt)
        k = object_key(sk, obj_salt)
        mac = hmac.new(kr.derive(k, LBL_OBJ_HDR), hdr, hashlib.sha256).digest()
        key = kr.derive(k, LBL_OBJ_BODY)
        del k
        self._want = sha256
        self._h = hashlib.sha256()
        super().__init__(out, key, OBJ_PREFIX, mac, plain_len, lead=hdr + mac)

    def _absorb(self, view):
        self._h.update(view)

    def _check(self):
        if not hmac.compare_digest(self._h.digest(), self._want):
            raise SetError("object-digest")

    def close(self):
        super().close(check=self._check)


def parse_object_header(head):
    """The 96-byte WTBO1 header → dict, no key: magic, version, chunk size, reserved, the cap."""
    if len(head) != OBJ_HDR_LEN:
        raise SetError("truncated-header")
    (magic, ver, clog, rsv, set_id, gen_id, sha256, plain_len, obj_salt) = _OBJ.unpack(bytes(head))
    if magic != OBJ_MAGIC:
        raise SetError("bad-magic")
    if ver != VERSION:
        raise SetError("bad-version")
    if clog != wtbk.CHUNK_LOG2:
        raise SetError("bad-chunk-size")
    if rsv != 0:
        raise SetError("bad-reserved")
    if plain_len >= MAX_LEN:
        raise SetError("too-large")
    return {"set_id": set_id, "gen_id": gen_id, "sha256": sha256, "plain_len": plain_len, "obj_salt": obj_salt}


class ObjectReader(wtbk.ChunkReader):
    """Reads one WTBO1 from `src` (the pinned fd) under the SET `sk`. Before any chunk: the header's
    structure, `file_len` (the caller's `fstat`) = 128 + L + 16·n, the header MAC (K_obj from the
    SET's set_id) and, when given, `expect` = (gen_id, sha256, plain_len) — the object's name and
    its directory entry (plain_len None = from the name only). `read(n)` streams the plaintext;
    `finish()` proves the final chunk, EOF, and plaintext SHA-256 = the header's."""

    def __init__(self, src, sk, *, file_len, expect):
        # L2: fiecare obiect se citește legat de numele lui (gen, sha256) și, când există, de intrarea
        # din director (plain_len); fără `expect` nu există apel valid
        if type(expect) is not tuple or len(expect) != 3:
            raise SetError("bad-reader-args")
        self._src = src
        head = self._exact(OBJ_HDR_LEN, "truncated-header")
        h = parse_object_header(head)
        if type(file_len) is not int or file_len != object_file_len(h["plain_len"]):
            raise SetError("bad-file-length", "%r bytes on disk" % (file_len,))
        mac = self._exact(wtbk.MAC_LEN, "truncated-header")
        k = object_key(sk, h["obj_salt"])
        want = hmac.new(kr.derive(k, LBL_OBJ_HDR), head, hashlib.sha256).digest()
        if not hmac.compare_digest(want, mac):
            raise SetError("bad-header-mac")
        key = kr.derive(k, LBL_OBJ_BODY)
        del k
        if h["set_id"] != sk.set_id:        # implicat de MAC (K_obj leagă set_id-ul SET-ului); centură
            raise SetError("bad-set-id")
        gen, sha, plen = expect
        if h["gen_id"] != gen or h["sha256"] != sha or (plen is not None and h["plain_len"] != plen):
            raise SetError("entry-mismatch")
        super().__init__(src, key, OBJ_PREFIX, mac, h["plain_len"])
        self.gen_id, self.sha256 = h["gen_id"], h["sha256"]
        self._h = hashlib.sha256()

    def read(self, n=-1):
        b = super().read(n)
        self._h.update(b)
        return b

    def finish(self):
        super().finish()
        if not hmac.compare_digest(self._h.digest(), self.sha256):
            raise SetError("object-digest")


# ── director (WTBM1) ──

class Entries:
    """The directory's entries as one read-only buffer of 56-byte records (M1: never a Python tuple
    per entry; ≤ 56 MiB at the 2^20 cap). A sequence of (gen_id, sha256, plain_len); `find` is a
    binary search on the sorted gen ids (GC roots, phase 2)."""

    __slots__ = ("_raw", "_n")

    def __init__(self, raw):
        self._raw = raw
        self._n = len(raw) // ENTRY_LEN

    def __len__(self):
        return self._n

    def __getitem__(self, i):
        if type(i) is not int:
            raise TypeError("entry index")
        if i < 0:
            i += self._n
        if not 0 <= i < self._n:
            raise IndexError(i)
        return _ENT.unpack_from(self._raw, i * ENTRY_LEN)

    def __iter__(self):
        return _ENT.iter_unpack(self._raw)

    def __eq__(self, other):
        return isinstance(other, Entries) and bytes(self._raw) == bytes(other._raw)

    __hash__ = None

    def gen_at(self, i):
        o = i * ENTRY_LEN
        return bytes(self._raw[o:o + 16])

    def find(self, gen_id):
        """→ the entry for `gen_id`, or None."""
        lo, hi = 0, self._n
        while lo < hi:
            mid = (lo + hi) // 2
            g = self.gen_at(mid)
            if g < gen_id:
                lo = mid + 1
            elif g > gen_id:
                hi = mid
            else:
                return self[mid]
        return None

    @property
    def raw(self):
        return self._raw


class _EntryScan:
    """Streaming check of entries as they arrive (writer or reader): the cap per plain_len, strictly
    increasing gen ids (so unique), the entry count and Σ plain_len under the caps."""

    __slots__ = ("count", "total", "_last")

    def __init__(self):
        self.count, self.total, self._last = 0, 0, None

    def feed(self, raw):
        for g, _s, n in _ENT.iter_unpack(raw):
            if n >= MAX_LEN:
                raise SetError("too-large")
            if self._last is not None and not self._last < g:
                raise SetError("unsorted-directory" if self._last > g else "duplicate-gen")
            self._last = g
            self.count += 1
            self.total += n
            if self.count > MAX_ENTRIES:
                raise SetError("too-many-entries")
            if self.total >= MAX_LEN:
                raise SetError("too-large")


class Directory:
    """The WTBM1 prefix: identity of the run plus the sorted, unique (gen_id, sha256, plain_len),
    held as one raw buffer (`entries` is a read-only view over it, `Entries`)."""

    __slots__ = ("set_id", "run_id", "seq", "created", "wts_len", "entries", "objects_len")

    def __init__(self, *, set_id, run_id, seq, created, wts_len, entries=None, raw=None):
        self.set_id = _id16(set_id, "set-id")
        self.run_id = _id16(run_id, "run-id")
        if type(seq) is not int or not 1 <= seq < MAX_SEQ:
            raise SetError("bad-seq")
        self.seq = seq
        self.created = _u64(created, "created")
        self.wts_len = _u64(wts_len, "wts-len", MAX_LEN)
        if (entries is None) == (raw is None):
            raise SetError("bad-directory")
        scan = _EntryScan()
        if raw is None:
            buf = bytearray()
            for g, s, n in entries:
                rec = _ENT.pack(_id16(g, "gen-id"), _sha(s), _u64(n, "plain-len", MAX_LEN))
                scan.feed(rec)
                buf += rec
            raw = bytes(buf)
            del buf
        else:
            if len(raw) % ENTRY_LEN:
                raise SetError("truncated-directory")
            scan.feed(raw)
        self.entries = Entries(raw)
        self.objects_len = scan.total

    @classmethod
    def _checked(cls, h, raw, total):
        """From read_directory: `raw` already went through _EntryScan while it was read."""
        d = cls.__new__(cls)
        d.set_id, d.run_id, d.seq, d.created, d.wts_len = h["set_id"], h["run_id"], h["seq"], h["created"], h["wts_len"]
        d.entries = Entries(raw)
        d.objects_len = total
        return d

    @property
    def count(self):
        return len(self.entries)

    def head(self):
        return _DIR.pack(DIR_MAGIC, VERSION, b"\x00\x00", self.set_id, self.run_id, self.seq, self.created,
                         self.wts_len, len(self.entries))

    def encode(self):
        return self.head() + bytes(self.entries.raw)

    def __len__(self):
        return DIR_HEAD_LEN + ENTRY_LEN * len(self.entries)

    def index_plain_len(self):
        """68 + 56·count + wts_len."""
        return len(self) + self.wts_len

    def bundle_plain_len(self):
        """68 + 56·count + wts_len + Σ plain_len."""
        return self.index_plain_len() + self.objects_len

    def digest(self):
        """`external_digest` (§12.10.2 socket answer): SHA-256 of count u32 ‖ the entries."""
        h = hashlib.sha256(struct.pack("<I", len(self.entries)))
        h.update(self.entries.raw)
        return h.digest()


def parse_dir_head(head):
    """The 68-byte WTBM1 head → dict (structure and caps only)."""
    if len(head) != DIR_HEAD_LEN:
        raise SetError("truncated-directory")
    (magic, ver, rsv, set_id, run_id, seq, created, wts_len, count) = _DIR.unpack(bytes(head))
    if magic != DIR_MAGIC:
        raise SetError("bad-dir-magic")
    if ver != VERSION:
        raise SetError("bad-dir-version")
    if rsv != b"\x00\x00":
        raise SetError("bad-dir-reserved")
    if not 1 <= seq < MAX_SEQ:
        raise SetError("bad-seq")
    if wts_len >= MAX_LEN:
        raise SetError("too-large")
    if count > MAX_ENTRIES:
        raise SetError("too-many-entries")
    return {"set_id": set_id, "run_id": run_id, "seq": seq, "created": created, "wts_len": wts_len,
            "count": count}


_DIR_BATCH = (1 << 20) // ENTRY_LEN     # intrări citite și verificate deodată


def read_directory(r, content, *, set_id, seq, run_id):
    """The WTBM1 prefix from the authenticated WTBK2 reader `r` (content 2 or 3), read exactly
    (68 B, then 56·count B: only the chunks the directory occupies are decrypted), before any byte
    of the WTS1: structure, caps, sorted unique gens, set_id = the SET's, seq / run_id = the file
    name's and the plain_len formula for `content` against the header. `set_id`, `seq` and `run_id`
    are required (L2); None says explicitly that there is nothing to compare (the bundle route).
    M1: the entries are read in ≤ 1 MiB batches, checked as they arrive and kept only as one raw
    buffer (no object per entry)."""
    if r.content != content or content not in (CONTENT_INDEX, CONTENT_BUNDLE):
        raise SetError("bad-content-type")
    h = parse_dir_head(r.read_exact(DIR_HEAD_LEN, "truncated-directory"))
    # formula pe care o permite deja capul (fără Σ): un count care nu încape în plain_len e refuzat
    # înainte să decriptăm 56·count octeți
    if DIR_HEAD_LEN + ENTRY_LEN * h["count"] + h["wts_len"] > r.plain_len:
        raise SetError("bad-plain-len")
    raw = bytearray(ENTRY_LEN * h["count"])
    scan = _EntryScan()
    done = 0
    while done < h["count"]:
        k = min(_DIR_BATCH, h["count"] - done)
        part = r.read_exact(ENTRY_LEN * k, "truncated-directory")
        scan.feed(part)
        raw[done * ENTRY_LEN:(done + k) * ENTRY_LEN] = part
        done += k
    d = Directory._checked(h, memoryview(raw).toreadonly(), scan.total)
    want = d.index_plain_len() if content == CONTENT_INDEX else d.bundle_plain_len()
    if r.plain_len != want:
        raise SetError("bad-plain-len", "%d, the directory says %d" % (r.plain_len, want))
    if set_id is not None and d.set_id != set_id:
        raise SetError("bad-set-id")
    if seq is not None and d.seq != seq:
        raise SetError("name-mismatch", "seq")
    if run_id is not None and d.run_id != run_id:
        raise SetError("name-mismatch", "run_id")
    return d


class Bounded:
    """A substream of exactly `n` bytes of `r`: its EOF is the substream's end (the outer reader
    stays open). A short source → `truncated`; `finish()` refuses bytes left unread."""

    def __init__(self, r, n, reason="truncated"):
        self._r, self._left, self._reason = r, n, reason

    def read(self, n=-1):
        if n is None or n < 0:
            raise SetError("unbounded-read")
        n = min(n, self._left)
        if not n:
            return b""
        b = self._r.read(n)
        if not b:
            raise SetError(self._reason)
        self._left -= len(b)
        return b

    @property
    def left(self):
        return self._left

    def finish(self):
        if self._left:
            raise SetError("unconsumed-plaintext")


# ── index (.wtbi, WTBK2 content 2) ──

class IndexWriter:
    """Writes one index: the WTBK2 header (content 2, plain_len = 68 + 56·count + wts_len), the
    WTBM1 prefix of `directory`, then the caller streams exactly `wts_len` WTS1 bytes through
    `write`. `close()` checks their SHA-256 = `wts_sha256` (the gateway's) before the final chunk."""

    def __init__(self, out, passphrase, directory, *, unpacked_len, wts_sha256, log2n=wtbk.LOG2_N,
                 r=wtbk.SCRYPT_R, p=wtbk.SCRYPT_P):
        if not isinstance(directory, Directory):
            raise SetError("bad-directory")
        self._want = _sha(wts_sha256)
        self._h = hashlib.sha256()
        self._w = _Sink(out, passphrase, plain_len=directory.index_plain_len(), unpacked_len=unpacked_len,
                        log2n=log2n, r=r, p=p, content=CONTENT_INDEX)
        self._w.write(directory.head())
        self._w.write(directory.entries.raw)
        # L1: de aici, fiecare octet e hash-uit sub lacătul stratului de chunk-uri, exact copia pe care
        # o criptează (un apelant concurent sau un tampon modificat nu mai pot despărți cele două)
        self._w.sink = self._h.update

    def _check(self):
        if not hmac.compare_digest(self._h.digest(), self._want):
            raise SetError("wts-digest")

    def write(self, data):
        return self._w.write(data)

    def flush(self):
        pass

    def close(self):
        self._w.close(check=self._check)


class _Sink(wtbk.Writer):
    """WTBK2 whose accepted plaintext goes to `sink` (when set) inside the chunk layer's lock, as
    the exact bytes being encrypted (wtbk.ChunkWriter._absorb)."""

    sink = None

    def _absorb(self, part):
        if self.sink is not None:
            self.sink(part)


class IndexReader:
    """Opens one index under the passphrase: WTBK2 header (content 2 only, `file_len` = the formula,
    both before the KDF), header MAC, then the directory (`read_directory`). `wts()` is the bounded
    WTS1 substream; `finish()` proves the WTS1 was consumed exactly, the final chunk and EOF.
    A passphrase-only reader (GC, retention) stops after `directory` and never calls `finish()`."""

    def __init__(self, src, passphrase, *, file_len, set_id, seq, run_id, max_wts):
        # L2: numele (seq, run_id) și plafonul WTS1 sunt obligatorii: un cititor de set nu deschide
        # niciodată un index fără să-l lege de numele lui
        if type(file_len) is not int:
            raise SetError("bad-file-length")
        if type(seq) is not int or type(run_id) is not bytes or type(max_wts) is not int:
            raise SetError("bad-reader-args")
        _id16(set_id, "set-id")             # indexul se citește numai în setul lui
        self._r = wtbk.Reader(src, passphrase, contents=(CONTENT_INDEX,), file_len=file_len)
        self.unpacked_len = self._r.unpacked_len
        self.directory = read_directory(self._r, CONTENT_INDEX, set_id=set_id, seq=seq, run_id=run_id)
        if self.directory.wts_len > max_wts:
            raise SetError("too-large", "WTS1 of %d bytes" % self.directory.wts_len)
        self._wts = None

    def wts(self):
        if self._wts is not None:
            raise SetError("reader-reused")
        self._wts = _Hashing(Bounded(self._r, self.directory.wts_len))
        return self._wts

    @property
    def wts_sha256(self):
        return self._wts.digest() if self._wts is not None else None

    def finish(self):
        if self._wts is None:
            raise SetError("unconsumed-plaintext")
        self._wts.finish()
        self._r.finish()


class _Hashing:
    def __init__(self, s):
        self._s, self._h = s, hashlib.sha256()

    def read(self, n=-1):
        b = self._s.read(n)
        self._h.update(b)
        return b

    @property
    def left(self):
        return self._s.left

    def finish(self):
        self._s.finish()

    def digest(self):
        return self._h.digest()


# ── bundle (WTBK2 content 3) ──

class BundleWriter:
    """Writes one restore bundle: content 3, plain_len = 68 + 56·count + wts_len + Σ plain_len,
    unpacked_len = the index's + Σ plain_len; the WTBM1 prefix is written here. The caller then
    writes the WTS1 (`wts_len` B, SHA-256 = `wts_sha256`) and each object's plaintext in directory
    order; every part's SHA-256 is checked at its boundary and `close()` refuses before the final
    chunk unless all of them matched."""

    def __init__(self, out, passphrase, directory, *, index_unpacked_len, wts_sha256, log2n=wtbk.LOG2_N,
                 r=wtbk.SCRYPT_R, p=wtbk.SCRYPT_P):
        if not isinstance(directory, Directory):
            raise SetError("bad-directory")
        _u64(index_unpacked_len, "unpacked-len")
        unpacked = index_unpacked_len + directory.objects_len
        if unpacked >= 1 << 64:
            raise SetError("too-large")
        # părțile: 0 = WTS1 (wts_len, wts_sha256), apoi intrarea i - 1 a directorului (fără o listă
        # proprie: M1, directorul rămâne un singur tampon)
        self._dir, self._wts_sha = directory, _sha(wts_sha256)
        self._nparts = 1 + directory.count
        self._i, self._left, self._h, self._broken = 0, directory.wts_len, hashlib.sha256(), False
        self._w = _Sink(out, passphrase, plain_len=directory.bundle_plain_len(), unpacked_len=unpacked,
                        log2n=log2n, r=r, p=p, content=CONTENT_BUNDLE)
        self._w.write(directory.head())
        self._w.write(directory.entries.raw)
        self._advance()
        self._w.sink = self._feed         # L1: hash-ul sub lacătul stratului de chunk-uri

    def _part(self, i):
        if i == 0:
            return self._dir.wts_len, self._wts_sha
        e = self._dir.entries[i - 1]
        return e[2], e[1]

    def _advance(self):
        # închide părțile terminate (inclusiv cele de lungime 0) și le compară hash-ul
        while self._i < self._nparts and self._left == 0:
            if not hmac.compare_digest(self._h.digest(), self._part(self._i)[1]):
                self._broken = True
                raise SetError("wts-digest" if self._i == 0 else "object-digest", str(self._i - 1))
            self._i += 1
            self._h = hashlib.sha256()
            if self._i < self._nparts:
                self._left = self._part(self._i)[0]

    def _check(self):
        if self._broken or self._i != self._nparts:
            raise SetError("bundle-incomplete")

    def _feed(self, part):
        # chemat de ChunkWriter.write sub lacătul lui, cu copia exactă care se criptează; o eroare
        # aici strică writerul WTBK2 (fără chunk final)
        view = memoryview(part)
        off = 0
        while off < len(view):
            take = min(self._left, len(view) - off)
            self._h.update(view[off:off + take])
            self._left -= take
            off += take
            self._advance()

    def write(self, data):
        if self._broken:
            raise SetError("writer-broken")
        return self._w.write(data)   # more-than-declared → writerul WTBK2 e stricat, fără final

    def flush(self):
        pass

    def close(self):
        self._w.close(check=self._check)


class BundleReader:
    """The bundle route over an authenticated WTBK2 reader `r` (built with `contents` including 3;
    the route is chosen by `r.content` after the header MAC). Reads the directory before any WTS1
    byte; `wts()` is the bounded WTS1 substream, then `next_object()` yields (entry, substream) in
    directory order, each exactly plain_len bytes and SHA-256-checked when the next part opens or
    at `finish()`, which also runs the WTBK2 reader's `finish()` (final chunk, then EOF).
    `index_unpacked_len` = the header's unpacked_len − Σ plain_len (never negative): the size the
    WTS1's tar must have (phase 4 compares it with the tar actually read)."""

    def __init__(self, r, *, set_id, max_wts):
        if not isinstance(r, wtbk.Reader) or r.content != CONTENT_BUNDLE:
            raise SetError("bad-content-type")
        if type(max_wts) is not int:
            raise SetError("bad-reader-args")
        self._r = r
        # set_id=None (explicit): ruta de restaurare nu are SET; ia identitatea din director, iar
        # materializarea (faza 4) o compară cu `set` din manifestul autentificat sub MK
        self.directory = read_directory(r, CONTENT_BUNDLE, set_id=set_id, seq=None, run_id=None)
        if self.directory.wts_len > max_wts:
            raise SetError("too-large", "WTS1 of %d bytes" % self.directory.wts_len)
        # L4: unpacked_len al antetului = al indexului + Σ plain_len; un antet care declară mai puțin
        # decât obiectele singure e refuzat înaintea WTS1 (faza 4 verifică apoi egalitatea exactă cu
        # tar-ul citit + Σ)
        if r.unpacked_len < self.directory.objects_len:
            raise SetError("bad-unpacked-len", "%d < Σ plain_len %d" % (r.unpacked_len, self.directory.objects_len))
        self.index_unpacked_len = r.unpacked_len - self.directory.objects_len
        self._part = None
        self._next = 0          # 0 = WTS1, apoi 1 + indexul intrării

    def _close_part(self):
        if self._part is None:
            return
        part, want = self._part
        part.finish()
        if want is not None and not hmac.compare_digest(part.digest(), want):
            raise SetError("object-digest")
        self._part = None

    def wts(self):
        if self._next != 0:
            raise SetError("bundle-order")
        self._next = 1
        s = _Hashing(Bounded(self._r, self.directory.wts_len))
        self._part = (s, None)
        return s

    def next_object(self):
        """→ (gen_id, sha256, plain_len), substream; None after the last one."""
        if self._next == 0:
            raise SetError("bundle-order")
        self._close_part()
        i = self._next - 1
        if i >= len(self.directory.entries):
            return None
        self._next += 1
        e = self.directory.entries[i]
        s = _Hashing(Bounded(self._r, e[2]))
        self._part = (s, e[1])
        return e, s

    def finish(self):
        if self._next == 0 or self._next - 1 < len(self.directory.entries):
            raise SetError("unconsumed-plaintext")
        self._close_part()
        self._r.finish()
