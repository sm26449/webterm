"""Seturi de backup WTBS1 — faza 1, codecul (gateway/app/backupset.py + stratul de chunk-uri din
wtbk.py; docs/design/ENCRYPTION-AT-REST.md §12.10.2 și anexa „Test vectors (v3)”).

Vectorii anexei octet cu octet; orice câmp modificat refuzat; limitele (parametri scrypt, conținut,
lungimea fișierului, plafoane) verificate ÎNAINTEA KDF-ului și a oricărui chunk; lista negativă a
anexei; lista permisă de conținut a fiecărui apelant (cititorii 3.8 / 3.9.0 refuză 2 și 3).
Pur: fără DB, fără fișiere, fără rețea."""
import hashlib
import hmac
import io
import os
import struct
import sys
import tempfile

os.environ.setdefault("WEBTERM_DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("WEBTERM_PUBLIC_URL", "http://127.0.0.1:8000")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "gateway"))

from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

from app import backup  # noqa: E402
from app import backupset as bs  # noqa: E402
from app import keyring as kr  # noqa: E402
from app import wtbk  # noqa: E402

ok = 0
total = 0


def check(name, cond, detail=""):
    global ok, total
    total += 1
    ok += 1 if cond else 0
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + ("" if cond else f"  --  {detail}"))


# ── intrările anexei v3 ──
PASS = "correct horse battery staple"
SALT = bytes(range(16))
SET_ID = bytes(range(0x10, 0x20))
INST = bytes(range(0xA0, 0xB0))
CREATED = 1795305600000
RUN_ID = bytes(range(0x40, 0x50))
SEQ = 1
GEN = bytes(range(0x10, 0x20))
OBJ_SALT = bytes(range(0x30, 0x40))
PREFIX = bytes(range(0xF0, 0xF8))
FAST = {"log2n": 15}
# generația sigilată v1 a anexei v1 (antet ‖ hdr_mac ‖ DATA 0 ‖ DATA 1 ‖ SEAL), ca în txformat_test
GEN_PT = bytes.fromhex(
    "5754583101010000101112131415161718191a1b1c1d1e1f00112233445566778899aabbccddeeff"
    "00748d00a201000000000000000000000000000000000000bba285dcda26b655a9f417b309c4cda2"
    "ff8d317dca59ed35b7278f8612f7d304"
    "010700000000000000783d8f7570bd6378c394721f88db2f579d9755a88dc4e7"
    "01060000000100000056ae7534a5ee15608a5306ee3be7eb3240d764b7d95a"
    "023000000002000000ecf2a2207beb5e68abd6e36b09d2357a84609519de2ef0f48cba731ebedf29a5"
    "078aeacbe294bb286be63aeb32653aa8fff6ae47f122908b04b44595f25d057a")
GEN_SHA = "a4b807ea612b654fc62b22de56ec08372bf79ed10ffd2c4fa4c3244c7f833354"

# ── vectorii anexei v3 (orice octet schimbat aici e o schimbare de format) ──
V_K_SET = "7a8e34241db898d59175c696538c417467a975ffe569068425f16188d3159c58"
V_SET = ("575442533101010f08010000101112131415161718191a1b1c1d1e1fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
         "00748d00a2010000000102030405060708090a0b0c0d0e0f78a825b1a51cecce50a5d59d3cf13cdbd0cb509e"
         "b6ced093edfaa735785ffa22")
V_K_OBJ = "2d05c71d917378d561f8e272489215ab1863f3e03013f2f9d8db282b2c610bc1"
V_OBJ_LEAD = ("5754424f31011400101112131415161718191a1b1c1d1e1f101112131415161718191a1b1c1d1e1fa4b807ea"
              "612b654fc62b22de56ec08372bf79ed10ffd2c4fa4c3244c7f833354e800000000000000303132333435363738"
              "393a3b3c3d3e3f5827f0993764fb441a3797345adca85b257ef72fff5af1ea76c1864fe6437c09")
V_OBJ = V_OBJ_LEAD + (
    "9046423702d3e8eb0cc75b94dec20d1fd482f641d74444076b17bb543d6cf3d5f0c461910cb95d1b7d21bbf35f2b73c2"
    "d70c83513a6c44e03238fed05be0c287661d32e7210822a7b0db74e393207451e725b08b6754831e64d45d0bc1631105"
    "d42e8d7f33eacb447306c2b85d93dba998483ee4b3bcea0eedd13157e672c63072daa6109953ae38662a6f13f4e98123"
    "9f783ddba95624669d165c7f4804841238b3d90c7eb834be6543414cee52e3e4136a4191abf00f85b10ff939e2c03046"
    "74f9d9b81255f0cb4aa35a6a8a52048c6558340bc43b8a87330254cc5500efe4061d8f212224545856fcbff1221e5fe8"
    "b055a4fe4242c5ec")
V_DIR = ("5754424d31010000101112131415161718191a1b1c1d1e1f404142434445464748494a4b4c4d4e4f0100000000"
         "00000000748d00a2010000050000000000000001000000101112131415161718191a1b1c1d1e1fa4b807ea612b"
         "654fc62b22de56ec08372bf79ed10ffd2c4fa4c3244c7f833354e800000000000000")
V_INDEX = ("5754424b3201010f08011402000102030405060708090a0b0c0d0e0ff0f1f2f3f4f5f6f781000000000000000028"
           "00000000000000000000feadef8c03206624e1c89db63ce98941f13bf6056600f4364d965a0e6ff17d3bac9d43"
           "9496a9bb2c3626d052f5fcfe27232b3eeb385efcc7e51d6bf3e913f8c7d5cf71b6cb21fd394468a2e6c1e17989"
           "00c09b29dfe0f76ffffb6cb43980debda352a3e0cea8fbdeccd6c069688021fdf3e1c896891942eb00bc7bc589"
           "a3f919ac69fda5f9c8ba15abbfd242e5704a7be08baff72a0fd8a4fa295b5760f397f43b94a1d0aa0659a80dcd"
           "0e242eac3da91b")
V_INDEX_SHA = "187643ca3aa939fc9beae655f735d5dd430b1c26e3d4bf801013dc0af705ca4d"
V_BUNDLE_LEAD = ("5754424b3201010f08011403000102030405060708090a0b0c0d0e0ff0f1f2f3f4f5f6f76901000000000000e828"
                 "00000000000000000000d2098ab5ae81754a9059e8ecdaa22b17296444f2b7f9be3846ea55ed05719941")
V_BUNDLE_LEN = 465
V_BUNDLE_SHA = "ee7005692792cccf0092da801010ff2ba1b91d7d3108606b73918be7beb5594b"
V_FINAL0_TAIL = "330254cc5500efe4061d8f21222454584dc17124aff774d977c8ba817f40e5bf"
# vectorul WTBK2 al anexei v1: neschimbat de refactorizarea stratului de chunk-uri
V_WTBK2 = ("5754424b3201010f08011401000102030405060708090a0b0c0d0e0ff0f1f2f3f4f5f6f7050000000000000000"
           "28000000000000000000006f879dccc79bf7cac9f88138ec8481e1847f42d8b7aad2d37eb78009b94c818993ac"
           "6db5c855d1971ac4d8e9a6f1b4788470ce0776")


def reason(fn):
    """Motivul refuzului (WtbkError.reason), sau None dacă a trecut."""
    try:
        fn()
    except wtbk.WtbkError as e:
        return e.reason
    return None


class Src:
    """Sursă care numără octeții citiți (dovada „înainte de orice chunk”)."""

    def __init__(self, b):
        self._b, self.pos = bytes(b), 0

    def read(self, n):
        out = self._b[self.pos:self.pos + n]
        self.pos += len(out)
        return out


class KdfCount:
    """Numără apelurile scrypt (wtbk._kdf, prin care trec WTBK2 și WTBS1)."""

    def __enter__(self):
        self.n, self._orig = 0, wtbk._kdf

        def counted(*a):
            self.n += 1
            return self._orig(*a)
        wtbk._kdf = counted
        return self

    def __exit__(self, *a):
        wtbk._kdf = self._orig


class Fixed:
    """Sărurile și prefixul deterministe ale anexei (doar pentru vectori)."""

    def __enter__(self):
        self._o = (wtbk._fresh_salt, wtbk._fresh_prefix, bs._fresh_set_salt, bs._fresh_obj_salt)
        wtbk._fresh_salt = lambda: SALT
        wtbk._fresh_prefix = lambda: PREFIX
        bs._fresh_set_salt = lambda: SALT
        bs._fresh_obj_salt = lambda: OBJ_SALT

    def __exit__(self, *a):
        wtbk._fresh_salt, wtbk._fresh_prefix, bs._fresh_set_salt, bs._fresh_obj_salt = self._o


def the_dir(**kw):
    a = dict(set_id=SET_ID, run_id=RUN_ID, seq=SEQ, created=CREATED, wts_len=5,
             entries=[(GEN, bytes.fromhex(GEN_SHA), len(GEN_PT))])
    a.update(kw)
    return bs.Directory(**a)


def raw_wtbk(content, plaintext, unpacked=10240):
    """Un WTBK2 autentic cu orice text clar: pentru prefixuri ostile scrise cu parola corectă."""
    out = io.BytesIO()
    w = wtbk.Writer(out, PASS, plain_len=len(plaintext), unpacked_len=unpacked, content=content, **FAST)
    w.write(plaintext)
    w.close()
    return out.getvalue()


def make_object(sk, pt, gen=GEN, sha=None):
    out = io.BytesIO()
    w = bs.ObjectWriter(out, sk, gen_id=gen, sha256=sha or hashlib.sha256(pt).digest(), plain_len=len(pt))
    w.write(pt)
    w.close()
    return out.getvalue()


def name_of(blob):
    """(gen, sha256, None): ce spune numele fișierului (aici: câmpurile antetului, cum le-ar repeta numele)."""
    return bytes(blob[24:40]), bytes(blob[40:72]), None


def read_object(blob, sk, expect=None, file_len=None):
    r = bs.ObjectReader(io.BytesIO(blob), sk, file_len=len(blob) if file_len is None else file_len,
                        expect=name_of(blob) if expect is None else expect)
    out = bytearray()
    while True:
        b = r.read(1 << 20)
        if not b:
            break
        out += b
    r.finish()
    return bytes(out)


def read_index(blob, set_id=SET_ID, seq=SEQ, run_id=RUN_ID, **kw):
    kw.setdefault("max_wts", 1 << 30)
    r = bs.IndexReader(io.BytesIO(blob), PASS, file_len=len(blob), set_id=set_id, seq=seq, run_id=run_id, **kw)
    s = r.wts()
    out = bytearray()
    while True:
        b = s.read(7)
        if not b:
            break
        out += b
    r.finish()
    return r, bytes(out)


def read_bundle(blob, **kw):
    r = wtbk.Reader(io.BytesIO(blob), PASS, contents=(wtbk.CONTENT_WTS1, wtbk.CONTENT_BUNDLE), file_len=len(blob))
    kw.setdefault("set_id", None)
    kw.setdefault("max_wts", 1 << 30)
    b = bs.BundleReader(r, **kw)
    s = b.wts()
    wts_bytes = b"".join(iter(lambda: s.read(3), b""))
    objs = []
    while True:
        nxt = b.next_object()
        if nxt is None:
            break
        e, os_ = nxt
        objs.append((e, b"".join(iter(lambda: os_.read(1 << 16), b""))))
    b.finish()
    return b.directory, wts_bytes, objs


def vectors():
    print("vectorii anexei v3")
    check("generația v1: 232 B, SHA-256 din anexă", len(GEN_PT) == 232 and hashlib.sha256(GEN_PT).hexdigest() == GEN_SHA)
    with Fixed():
        set_blob, sk = bs.make_set(PASS, set_id=SET_ID, installation_id=INST, created=CREATED, **FAST)
        obj = make_object(sk, GEN_PT)
        d = the_dir()
        out = io.BytesIO()
        w = bs.IndexWriter(out, PASS, d, unpacked_len=10240, wts_sha256=hashlib.sha256(b"hello").digest(), **FAST)
        w.write(b"hello")
        w.close()
        idx = out.getvalue()
        out = io.BytesIO()
        w = bs.BundleWriter(out, PASS, d, index_unpacked_len=10240, wts_sha256=hashlib.sha256(b"hello").digest(),
                            **FAST)
        w.write(b"hel")
        w.write(b"lo" + GEN_PT[:100])
        w.write(GEN_PT[100:])
        w.close()
        bundle = out.getvalue()
        out = io.BytesIO()
        w = wtbk.Writer(out, PASS, plain_len=5, unpacked_len=10240, **FAST)
        w.write(b"hello")
        w.close()
        v1 = out.getvalue()
    check("K_set", sk.key.hex() == V_K_SET, sk.key.hex())
    check("SET (WTBS1, 100 B)", set_blob.hex() == V_SET and len(set_blob) == 100, set_blob.hex())
    check("K_obj", bs.object_key(sk, OBJ_SALT).hex() == V_K_OBJ)
    check("WTBO1 header ‖ hdr_mac (128 B)", obj[:128].hex() == V_OBJ_LEAD)
    check("WTBO1 object (376 B)", obj.hex() == V_OBJ and len(obj) == 376 == bs.object_file_len(232), obj.hex())
    check("WTBM1 prefix (124 B)", d.encode().hex() == V_DIR and len(d) == 124)
    check("index .wtbi (233 B)", idx.hex() == V_INDEX and len(idx) == 233, idx.hex())
    check("SHA-256 of the index", hashlib.sha256(idx).hexdigest() == V_INDEX_SHA)
    check("bundle header ‖ MAC", bundle[:88].hex() == V_BUNDLE_LEAD, bundle[:88].hex())
    check("bundle: 465 B, SHA-256", len(bundle) == V_BUNDLE_LEN and hashlib.sha256(bundle).hexdigest() == V_BUNDLE_SHA)
    check("WTBK2 v1 (content 1) neschimbat", v1.hex() == V_WTBK2)

    print("citirea vectorilor")
    with KdfCount() as kc:
        sk2 = bs.open_set(bytes.fromhex(V_SET), PASS)
    check("open_set: un singur scrypt, câmpurile autentificate",
          kc.n == 1 and sk2.key.hex() == V_K_SET and sk2.set_id == SET_ID and sk2.installation_id == INST
          and sk2.created == CREATED)
    check("obiectul: text clar = generația",
          read_object(bytes.fromhex(V_OBJ), sk2, expect=(GEN, bytes.fromhex(GEN_SHA), 232)) == GEN_PT)
    check("obiectul: numele repetă gen_id și sha256",
          bs.object_name(GEN, bytes.fromhex(GEN_SHA)) == GEN.hex() + "." + GEN_SHA + ".wtbo"
          and bs.parse_object_name(GEN.hex() + "." + GEN_SHA + ".wtbo") == (GEN, bytes.fromhex(GEN_SHA))
          and bs.object_shard(GEN) == "10")
    r, wts_b = read_index(bytes.fromhex(V_INDEX))
    check("indexul: director + WTS1 = \"hello\", SHA-256 WTS1",
          wts_b == b"hello" and r.directory.entries == d.entries and r.unpacked_len == 10240
          and r.wts_sha256 == hashlib.sha256(b"hello").digest())
    check("numele indexului", bs.index_name(1, RUN_ID) == "idx-000000000001-" + RUN_ID.hex() + ".wtbi"
          and bs.parse_index_name(bs.index_name(1, RUN_ID)) == (1, RUN_ID))
    dd, wb, objs = read_bundle(bundle, set_id=SET_ID)
    check("bundle-ul: director, WTS1, obiectul în ordine",
          wb == b"hello" and len(objs) == 1 and objs[0][1] == GEN_PT and dd.entries == d.entries)
    rr = wtbk.Reader(io.BytesIO(bundle), PASS, contents=(1, 3))
    check("bundle-ul: content 3 autentificat, unpacked = index + Σ",
          rr.content == 3 and rr.unpacked_len == 10240 + 232 and rr.plain_len == 361)
    return sk2, bytes.fromhex(V_OBJ), bytes.fromhex(V_INDEX), bundle


def negatives(sk, obj, idx, bundle):
    print("lista negativă a anexei")
    # 1. singurul chunk sigilat cu final = 0: aceeași lungime, coada din anexă → bad-chunk
    k = bs.object_key(sk, OBJ_SALT)
    mac = obj[96:128]
    ct = AESGCM(kr.derive(k, bs.LBL_OBJ_BODY)).encrypt(b"\x00" * 8 + struct.pack(">I", 0), GEN_PT,
                                                      mac + struct.pack(">IB", 0, 0))
    f0 = obj[:128] + ct
    check("final = 0: 376 B, ultimii 32 B = anexa", len(f0) == 376 and f0[-32:].hex() == V_FINAL0_TAIL, f0[-32:].hex())
    check("final = 0 → bad-chunk", reason(lambda: read_object(f0, sk)) == "bad-chunk")

    # 2. obiectul sub un SET cu alt set_id (informația K_obj se schimbă) → MAC antet
    other = bs.SetKey(sk.key, bytes(16), INST, CREATED, 15, 8, 1, SALT)
    check("alt set_id al SET-ului → bad-header-mac", reason(lambda: read_object(obj, other)) == "bad-header-mac")

    # 3. etichetele schimbate între roluri → MAC
    body = bytes.fromhex(V_SET)[:68]
    for lbl in (bs.LBL_OBJ_HDR, wtbk.LBL_HDR):
        forged = body + hmac.new(kr.derive(sk.key, lbl), body, hashlib.sha256).digest()
        check("SET cu eticheta %s → MAC" % lbl.decode(), reason(lambda f=forged: bs.open_set(f, PASS)) == "bad-header-mac")
    for lbl in (bs.LBL_SET_HDR, wtbk.LBL_HDR):
        forged = obj[:96] + hmac.new(kr.derive(k, lbl), obj[:96], hashlib.sha256).digest() + obj[128:]
        check("WTBO1 cu eticheta %s → MAC" % lbl.decode(), reason(lambda f=forged: read_object(f, sk)) == "bad-header-mac")
    kwt = wtbk._kdf(PASS, SALT, 15, 8, 1)
    for lbl in (bs.LBL_SET_HDR, bs.LBL_OBJ_HDR):
        forged = idx[:56] + hmac.new(kr.derive(kwt, lbl), idx[:56], hashlib.sha256).digest() + idx[88:]
        check("index cu eticheta %s → MAC" % lbl.decode(), reason(lambda f=forged: read_index(f)) == "bad-header-mac")
    # cheia de corp: wtbk2-body în locul lui wtbo-body (antetul corect) → chunk-ul pică
    ctx = AESGCM(kr.derive(k, wtbk.LBL_BODY)).encrypt(b"\x00" * 8 + struct.pack(">I", 0), GEN_PT,
                                                     mac + struct.pack(">IB", 0, 1))
    check("WTBO1 cu cheia de corp wtbk2-body → bad-chunk", reason(lambda: read_object(obj[:128] + ctx, sk)) == "bad-chunk")

    # 4. parametri scrypt în afara limitelor → bad-kdf-params înaintea KDF-ului
    for name, (ln, r, p) in (("log2_n 21", (21, 8, 1)), ("r = 0", (15, 0, 1)), ("p = 5", (15, 8, 5)),
                             ("128·r·N > 256 MiB", (18, 9, 1)), ("log2_n 14", (14, 8, 1))):
        b = bytearray(bytes.fromhex(V_SET))
        b[7:10] = bytes((ln, r, p))
        with KdfCount() as kc:
            why = reason(lambda b=bytes(b): bs.open_set(b, PASS))
        check("SET cu %s → bad-kdf-params, 0 KDF" % name, why == "bad-kdf-params" and kc.n == 0, (why, kc.n))
        with KdfCount() as kc:
            why = reason(lambda: bs.make_set(PASS, set_id=SET_ID, installation_id=INST, created=CREATED,
                                             log2n=ln, r=r, p=p))
        check("make_set cu %s → refuzat, 0 KDF" % name, why == "bad-kdf-params" and kc.n == 0, (why, kc.n))

    # 5. prefixuri ostile (scrise cu parola corectă): refuzate înainte de citirea WTS1
    sha = bytes.fromhex(GEN_SHA)
    head = bytearray(bytes.fromhex(V_DIR)[:68])

    def dirhead(**kw):
        f = dict(set_id=SET_ID, run_id=RUN_ID, seq=SEQ, created=CREATED, wts_len=5, count=1)
        f.update(kw)
        return struct.pack("<5sB2s16s16sQQQI", b"WTBM1", 1, b"\0\0", f["set_id"], f["run_id"], f["seq"],
                           f["created"], f["wts_len"], f["count"])

    def ent(g, s=sha, n=232):
        return struct.pack("<16s32sQ", g, s, n)

    g2 = bytes(range(0x20, 0x30))
    cases = {
        "count = 2^20 + 1": (dirhead(count=(1 << 20) + 1), "too-many-entries"),
        "intrări nesortate": (dirhead(count=2) + ent(g2) + ent(GEN) + b"hello", "unsorted-directory"),
        "gen dublat": (dirhead(count=2) + ent(GEN) + ent(GEN) + b"hello", "duplicate-gen"),
        "plain_len ≠ 68 + 56·count + wts_len (un octet în plus)": (bytes.fromhex(V_DIR) + b"hello!", "bad-plain-len"),
        "plain_len ≠ formula (un octet lipsă)": (bytes.fromhex(V_DIR) + b"hell", "bad-plain-len"),
        "count mai mare decât încape": (dirhead(count=3) + ent(GEN) + b"hello", "bad-plain-len"),
        "magic WTBM1 greșit": (b"WTBMX" + bytes(head[5:]) + bytes.fromhex(V_DIR)[68:] + b"hello", "bad-dir-magic"),
        "versiune 2": (bytes(head[:5]) + b"\x02" + bytes(head[6:]) + bytes.fromhex(V_DIR)[68:] + b"hello",
                       "bad-dir-version"),
        "rezervat ≠ 0": (bytes(head[:6]) + b"\x01\x00" + bytes(head[8:]) + bytes.fromhex(V_DIR)[68:] + b"hello",
                         "bad-dir-reserved"),
        "seq 0": (dirhead(seq=0) + ent(GEN) + b"hello", "bad-seq"),
        "seq 10^12": (dirhead(seq=10 ** 12) + ent(GEN) + b"hello", "bad-seq"),
        "wts_len 2^52": (dirhead(wts_len=1 << 52) + ent(GEN), "too-large"),
        "plain_len intrare 2^52": (dirhead() + ent(GEN, n=1 << 52) + b"hello", "too-large"),
        "Σ plain_len 2^52": (dirhead(count=2, wts_len=0) + ent(GEN, n=(1 << 51)) + ent(g2, n=(1 << 51)), "too-large"),
        "set_id ≠ al SET-ului": (dirhead(set_id=bytes(16)) + ent(GEN) + b"hello", "bad-set-id"),
        "seq ≠ al numelui": (dirhead(seq=2) + ent(GEN) + b"hello", "name-mismatch"),
        "run_id ≠ al numelui": (dirhead(run_id=bytes(16)) + ent(GEN) + b"hello", "name-mismatch"),
        "director trunchiat (plain_len 60)": (dirhead()[:60], "truncated-directory"),
    }
    for name, (pt, want) in cases.items():
        blob = raw_wtbk(2, pt)
        src = Src(blob)
        try:
            bs.IndexReader(src, PASS, file_len=len(blob), set_id=SET_ID, seq=SEQ, run_id=RUN_ID, max_wts=1 << 30)
            why = None
        except wtbk.WtbkError as e:
            why = e.reason
        # dovada „înainte de WTS1”: s-a citit cel mult chunk-ul directorului (aici: unul singur)
        need = 88 + min(len(pt), 1 << 20) + 16
        check("index: %s → %s" % (name, want), why == want and src.pos <= need, (why, src.pos, need))
    # același prefix ostil, ca bundle
    blob = raw_wtbk(3, dirhead(count=(1 << 20) + 1))
    check("bundle: count = 2^20 + 1 → too-many-entries",
          reason(lambda: read_bundle(blob)) == "too-many-entries")
    blob = raw_wtbk(3, dirhead(count=2) + ent(GEN) + ent(GEN) + b"hello" + GEN_PT * 2)
    check("bundle: gen dublat → duplicate-gen", reason(lambda: read_bundle(blob)) == "duplicate-gen")
    blob = raw_wtbk(3, dirhead(count=2) + ent(g2) + ent(GEN) + b"hello" + GEN_PT * 2)
    check("bundle: nesortat → unsorted-directory", reason(lambda: read_bundle(blob)) == "unsorted-directory")
    d = bytes.fromhex(V_DIR)
    blob = raw_wtbk(3, d + b"hello" + GEN_PT + b"x")
    check("bundle: plain_len ≠ … + Σ plain_len (un octet după obiect, în text clar) → bad-plain-len",
          reason(lambda: read_bundle(blob)) == "bad-plain-len")
    blob = raw_wtbk(3, d + b"hello" + GEN_PT[:-1])
    check("bundle: plain_len ≠ … + Σ (un octet lipsă) → bad-plain-len", reason(lambda: read_bundle(blob)) == "bad-plain-len")

    # 6. bundle cu wts_len ± 1 (formula ținută adevărată de un scriitor ostil): substream-ul mărginit
    #    mută granița, iar obiectul nu mai are SHA-256-ul intrării
    for delta in (+1, -1):
        h = dirhead(wts_len=5 + delta) + ent(GEN)
        # plain_len = 68 + 56 + (5 ± 1) + 232: un octet în plus după obiect, sau unul lipsă din el
        pt = h + b"hello" + GEN_PT + b"z" if delta > 0 else (h + b"hello" + GEN_PT)[:-1]
        blob = raw_wtbk(3, pt, unpacked=10240 + 232)
        why = reason(lambda b=blob: read_bundle(b))
        check("bundle: wts_len %+d (formula ținută) → object-digest" % delta, why == "object-digest", why)
        h2 = dirhead(wts_len=5 + delta) + ent(GEN)
        blob = raw_wtbk(3, h2 + b"hello" + GEN_PT, unpacked=10240 + 232)
        why = reason(lambda b=blob: read_bundle(b))
        check("bundle: wts_len %+d (plain_len real) → bad-plain-len" % delta, why == "bad-plain-len", why)
    # un octet după ultimul obiect, în fișier (după chunk-ul final) → trailing-bytes
    tail = bundle + b"\x00"
    r = wtbk.Reader(io.BytesIO(tail), PASS, contents=(1, 3))
    check("bundle: un octet după chunk-ul final → trailing-bytes", reason(lambda: _drain_bundle(r)) == "trailing-bytes")
    check("bundle: lungimea fișierului ≠ formula → bad-file-length, 0 KDF",
          _kdf_free(lambda: wtbk.Reader(io.BytesIO(tail), PASS, contents=(1, 3), file_len=len(tail)))
          == ("bad-file-length", 0))
    # un prefix valid urmat de octeții altui bundle (alt sare / prefix, aceeași parolă) → bad-chunk
    other = _bundle_with(bytes(range(0x50, 0x60)), bytes(range(0x60, 0x68)))
    spliced = bundle[:88] + other[88:]
    check("bundle: antetul unuia + corpul altuia → bad-chunk", reason(lambda: read_bundle(spliced)) == "bad-chunk")
    big_a, big_b = _two_chunk_bundles()
    sp = big_a[:88 + (1 << 20) + 16] + big_b[88 + (1 << 20) + 16:]
    check("bundle în 2 chunk-uri: chunk 1 din alt bundle → bad-chunk", reason(lambda: read_bundle(sp)) == "bad-chunk")

    # 7. WTBO1 cu plain_len 2^52, sau lungimea fișierului ≠ formula → înainte de orice chunk
    hdr = bytearray(obj[:96])
    hdr[72:80] = struct.pack("<Q", 1 << 52)
    src = Src(bytes(hdr) + obj[96:])
    check("WTBO1 plain_len 2^52 → too-large, doar antetul citit",
          reason(lambda: bs.ObjectReader(src, sk, file_len=376, expect=(GEN, bytes(32), None))) == "too-large" and src.pos == 96, src.pos)
    for fl in (375, 377, 0):
        src = Src(obj)
        check("WTBO1 lungimea fișierului %d ≠ 376 → bad-file-length, doar antetul citit" % fl,
              reason(lambda: bs.ObjectReader(src, sk, file_len=fl, expect=name_of(obj))) == "bad-file-length" and src.pos == 96)
    check("ObjectWriter plain_len 2^52 → too-large",
          reason(lambda: bs.ObjectWriter(io.BytesIO(), sk, gen_id=GEN, sha256=sha, plain_len=1 << 52)) == "too-large")

    # 8. conținutul: lista permisă a fiecărui apelant, înaintea KDF-ului
    v1 = bytes.fromhex(V_WTBK2)
    for name, blob in (("index (2)", idx), ("bundle (3)", bundle)):
        check("cititorul content-1 (wtbk.Reader implicit) refuză %s, 0 KDF" % name,
              _kdf_free(lambda b=blob: wtbk.Reader(io.BytesIO(b), PASS)) == ("bad-content-type", 0))
        check("parse_header implicit refuză %s" % name,
              reason(lambda b=blob: wtbk.parse_header(b[:56])) == "bad-content-type")
        with KdfCount() as kc:
            try:
                backup.decrypt(blob, PASS)
                why = None
            except ValueError as e:
                why = getattr(e, "reason", str(e))
        check("restaurarea din aplicație (backup.decrypt) refuză %s, 0 KDF" % name,
              why == "bad-content-type" and kc.n == 0, (why, kc.n))
    check("ruta bundle (contents 1, 3) refuză content 2, 0 KDF",
          _kdf_free(lambda: wtbk.Reader(io.BytesIO(idx), PASS, contents=(1, 3))) == ("bad-content-type", 0))
    check("cititorul de set refuză content 1, 0 KDF",
          _kdf_free(lambda: bs.IndexReader(io.BytesIO(v1), PASS, file_len=len(v1), set_id=SET_ID, seq=SEQ, run_id=RUN_ID,
                                                max_wts=1 << 30))
          == ("bad-content-type", 0))
    check("cititorul de set refuză content 3, 0 KDF",
          _kdf_free(lambda: bs.IndexReader(io.BytesIO(bundle), PASS, file_len=len(bundle), set_id=SET_ID, seq=SEQ,
                                                run_id=RUN_ID, max_wts=1 << 30))
          == ("bad-content-type", 0))
    r1 = wtbk.Reader(io.BytesIO(v1), PASS, contents=(1, 3))
    check("BundleReader peste un content 1 → bad-content-type", reason(lambda: bs.BundleReader(r1, set_id=None, max_wts=1 << 30)) == "bad-content-type")
    check("listă permisă goală / necunoscută → refuz",
          reason(lambda: wtbk.Reader(io.BytesIO(v1), PASS, contents=())) == "bad-content-type"
          and reason(lambda: wtbk.parse_header(v1[:56], contents=(4,))) == "bad-content-type")
    check("Writer cu content 4 → refuz", reason(lambda: wtbk.Writer(io.BytesIO(), PASS, plain_len=0, unpacked_len=0,
                                                                     content=4, **FAST)) == "bad-content-type")
    check("Writer content 2 cu plain_len 2^52 → too-large (plafonul comun)",
          reason(lambda: wtbk.Writer(io.BytesIO(), PASS, plain_len=1 << 52, unpacked_len=0, content=2, **FAST))
          == "too-large")
    h = bytearray(idx[:56])
    h[36:44] = struct.pack("<Q", 1 << 52)
    check("antet content 2 cu plain_len 2^52 → too-large, 0 KDF",
          _kdf_free(lambda: wtbk.Reader(io.BytesIO(bytes(h) + idx[56:]), PASS, contents=(2,))) == ("too-large", 0))
    h1 = bytearray(v1[:56])
    h1[36:44] = struct.pack("<Q", 1 << 52)
    check("antet content 1 cu plain_len 2^52: limita de dinainte (≤ 2^52) neschimbată",
          wtbk.parse_header(bytes(h1))["plain_len"] == 1 << 52)


def _kdf_free(fn):
    with KdfCount() as kc:
        why = reason(fn)
    return why, kc.n


def _drain_bundle(r):
    b = bs.BundleReader(r, set_id=None, max_wts=1 << 30)
    s = b.wts()
    while s.read(100):
        pass
    while True:
        nx = b.next_object()
        if nx is None:
            break
        while nx[1].read(1 << 16):
            pass
    b.finish()


def _bundle_with(salt, prefix, d=None, parts=(b"hello", GEN_PT)):
    o = (wtbk._fresh_salt, wtbk._fresh_prefix)
    wtbk._fresh_salt, wtbk._fresh_prefix = (lambda: salt), (lambda: prefix)
    try:
        out = io.BytesIO()
        w = bs.BundleWriter(out, PASS, d or the_dir(), index_unpacked_len=10240,
                            wts_sha256=hashlib.sha256(parts[0]).digest(), **FAST)
        for p in parts:
            w.write(p)
        w.close()
        return out.getvalue()
    finally:
        wtbk._fresh_salt, wtbk._fresh_prefix = o


def _two_chunk_bundles():
    pt = bytes(range(256)) * 6000               # 1,46 MiB: bundle-ul are 2 chunk-uri
    d = the_dir(entries=[(GEN, hashlib.sha256(pt).digest(), len(pt))])
    a = _bundle_with(bytes(range(0x50, 0x60)), bytes(range(0x60, 0x68)), d, (b"hello", pt))
    b = _bundle_with(bytes(range(0x70, 0x80)), bytes(range(0x80, 0x88)), d, (b"hello", pt))
    return a, b


def tamper(sk, obj, idx, bundle):
    print("fiecare câmp modificat → refuz")
    s = bytes.fromhex(V_SET)
    fields = {"magic": (0, "bad-magic"), "ver": (5, "bad-version"), "kdf": (6, "bad-kdf"), "log2_n": (7, "bad-kdf-params"),
              "r": (8, "bad-header-mac"), "p": (9, "bad-kdf-params"), "reserved": (10, "bad-reserved"),
              "set_id": (12, "bad-header-mac"), "installation_id": (28, "bad-header-mac"),
              "created": (44, "bad-header-mac"), "salt": (52, "bad-header-mac"), "mac": (68, "bad-header-mac")}
    for name, (off, want) in fields.items():
        b = bytearray(s)
        b[off] ^= 0x01 if name != "p" else 0x04
        check("SET: %s modificat → %s" % (name, want), reason(lambda b=bytes(b): bs.open_set(b, PASS)) == want,
              reason(lambda b=bytes(b): bs.open_set(b, PASS)))
    check("SET trunchiat / prelungit → bad-set-length, 0 KDF",
          _kdf_free(lambda: bs.open_set(s[:99], PASS)) == ("bad-set-length", 0)
          and _kdf_free(lambda: bs.open_set(s + b"\0", PASS)) == ("bad-set-length", 0))
    check("SET: parolă greșită → bad-header-mac (set inactiv)", reason(lambda: bs.open_set(s, "wrong")) == "bad-header-mac")
    check("SET: parolă goală → no-passphrase", reason(lambda: bs.open_set(s, "")) == "no-passphrase")

    # obiectul: fiecare octet al fișierului (fără KDF: ieftin)
    bad = []
    for i in range(len(obj)):
        b = bytearray(obj)
        b[i] ^= 0x80
        if reason(lambda b=bytes(b): read_object(b, sk)) is None:
            bad.append(i)
    check("WTBO1: oricare din cei 376 de octeți modificat → refuz", not bad, bad)
    ofields = {"magic": (0, "bad-magic"), "ver": (5, "bad-version"), "chunk_log2": (6, "bad-chunk-size"),
               "reserved": (7, "bad-reserved"), "set_id": (8, "bad-header-mac"), "gen_id": (24, "bad-header-mac"),
               "sha256": (40, "bad-header-mac"), "plain_len": (72, "bad-file-length"), "obj_salt": (80, "bad-header-mac"),
               "hdr_mac": (96, "bad-header-mac"), "chunk": (200, "bad-chunk"), "tag": (375, "bad-chunk")}
    for name, (off, want) in ofields.items():
        b = bytearray(obj)
        b[off] ^= 0x01
        check("WTBO1: %s modificat → %s" % (name, want), reason(lambda b=bytes(b): read_object(b, sk)) == want,
              reason(lambda b=bytes(b): read_object(b, sk)))
    sha = bytes.fromhex(GEN_SHA)
    check("WTBO1: numele / intrarea cu alt gen → entry-mismatch",
          reason(lambda: read_object(obj, sk, expect=(bytes(16), sha, None))) == "entry-mismatch")
    check("WTBO1: intrarea cu alt sha256 → entry-mismatch",
          reason(lambda: read_object(obj, sk, expect=(GEN, bytes(32), 232))) == "entry-mismatch")
    check("WTBO1: intrarea cu alt plain_len → entry-mismatch",
          reason(lambda: read_object(obj, sk, expect=(GEN, sha, 231))) == "entry-mismatch")
    check("WTBO1 trunchiat (fără file_len corect) → truncated",
          reason(lambda: read_object(obj[:-1], sk, file_len=376)) == "truncated")
    check("WTBO1 + un octet (fără file_len corect) → trailing-bytes",
          reason(lambda: read_object(obj + b"\0", sk, file_len=376)) == "trailing-bytes")
    # antetul autentic cu un sha256 care nu e al textului clar → object-digest la finish
    k_obj = bs.object_key(sk, OBJ_SALT)
    h = bytearray(obj[:96])
    h[40:72] = bytes(32)
    mac = hmac.new(kr.derive(k_obj, bs.LBL_OBJ_HDR), bytes(h), hashlib.sha256).digest()
    ct = AESGCM(kr.derive(k_obj, bs.LBL_OBJ_BODY)).encrypt(b"\0" * 8 + struct.pack(">I", 0), GEN_PT,
                                                          mac + struct.pack(">IB", 0, 1))
    check("WTBO1 autentic cu sha256 ≠ al textului → object-digest",
          reason(lambda: read_object(bytes(h) + mac + ct, sk)) == "object-digest")
    check("WTBO1: finish() cu text clar necitit → refuz",
          reason(lambda: bs.ObjectReader(io.BytesIO(obj), sk, file_len=376, expect=name_of(obj)).finish()) == "unconsumed-plaintext")

    # indexul: fiecare câmp al antetului WTBK2 și câțiva octeți din corp (fiecare = un scrypt)
    ifields = {"magic": (0, "bad-magic"), "ver": (5, "bad-version"), "kdf": (6, "bad-kdf"),
               "log2_n": (7, "bad-kdf-params"), "chunk_log2": (10, "bad-chunk-size"), "content 2→3": (11, "bad-content-type"),
               "salt": (12, "bad-header-mac"), "nonce_prefix": (28, "bad-header-mac"), "plain_len": (36, "bad-file-length"),
               "unpacked_len": (44, "bad-header-mac"), "reserved": (52, "bad-reserved"), "header MAC": (56, "bad-header-mac"),
               "director (chunk)": (100, "bad-chunk"), "WTS1 (chunk)": (200, "bad-chunk"), "tag": (232, "bad-chunk")}
    for name, (off, want) in ifields.items():
        b = bytearray(idx)
        b[off] ^= 0x01
        why = reason(lambda b=bytes(b): read_index(b))
        check("index: %s modificat → %s" % (name, want), why == want, why)
    b = bytearray(idx)
    b[11] = 1
    check("index: content 2→1 → bad-content-type", reason(lambda: read_index(bytes(b))) == "bad-content-type")
    check("index: alt set / seq / run_id așteptat → refuz",
          reason(lambda: read_index(idx, set_id=bytes(16))) == "bad-set-id"
          and reason(lambda: read_index(idx, seq=2)) == "name-mismatch"
          and reason(lambda: read_index(idx, run_id=bytes(16))) == "name-mismatch")
    check("index: max_wts sub wts_len → too-large", reason(lambda: read_index(idx, max_wts=4)) == "too-large")
    check("index: parolă greșită → bad-header-mac",
          reason(lambda: bs.IndexReader(io.BytesIO(idx), "x", file_len=233, set_id=SET_ID, seq=SEQ, run_id=RUN_ID,
                                   max_wts=1 << 30)) == "bad-header-mac")
    r = bs.IndexReader(io.BytesIO(idx), PASS, file_len=233, set_id=SET_ID, seq=SEQ, run_id=RUN_ID,
                                   max_wts=1 << 30)
    r.wts().read(2)
    check("index: WTS1 citit parțial → finish refuză", reason(r.finish) == "unconsumed-plaintext")
    r = bs.IndexReader(io.BytesIO(idx), PASS, file_len=233, set_id=SET_ID, seq=SEQ, run_id=RUN_ID,
                                   max_wts=1 << 30)
    check("index: finish fără WTS1 → refuz", reason(r.finish) == "unconsumed-plaintext")
    # bundle: fiecare câmp al antetului și corpul
    bfields = {"content 3→2": (11, "bad-content-type"), "plain_len": (36, "bad-file-length"),
               "unpacked_len": (44, "bad-header-mac"), "header MAC": (60, "bad-header-mac"),
               "director": (100, "bad-chunk"), "WTS1": (88 + 124 + 2, "bad-chunk"), "obiect": (300, "bad-chunk")}
    for name, (off, want) in bfields.items():
        b = bytearray(bundle)
        b[off] ^= 0x01
        why = reason(lambda b=bytes(b): read_bundle(b))
        check("bundle: %s modificat → %s" % (name, want), why == want, why)
    check("bundle: alt set_id așteptat → bad-set-id", reason(lambda: read_bundle(bundle, set_id=bytes(16))) == "bad-set-id")


def writers(sk):
    print("scriitorii: verificări înaintea chunk-ului final")
    sha = hashlib.sha256(GEN_PT).digest()
    out = io.BytesIO()
    w = bs.ObjectWriter(out, sk, gen_id=GEN, sha256=bytes(32), plain_len=232)
    w.write(GEN_PT)
    why = reason(w.close)
    blob = out.getvalue()
    check("ObjectWriter cu sha256 greșit → object-digest, fără chunk final",
          why == "object-digest" and len(blob) == 128 and w._state == "broken", (why, len(blob)))
    w = bs.ObjectWriter(io.BytesIO(), sk, gen_id=GEN, sha256=sha, plain_len=232)
    check("ObjectWriter: mai mult decât declarat → refuz", reason(lambda: w.write(GEN_PT + b"x")) == "more-than-declared")
    w = bs.ObjectWriter(io.BytesIO(), sk, gen_id=GEN, sha256=sha, plain_len=232)
    w.write(GEN_PT[:-1])
    check("ObjectWriter: mai puțin decât declarat → refuz", reason(w.close) == "less-than-declared")
    out = io.BytesIO()
    w = bs.IndexWriter(out, PASS, the_dir(), unpacked_len=10240, wts_sha256=bytes(32), **FAST)
    w.write(b"hello")
    why = reason(w.close)
    check("IndexWriter: SHA-256 WTS1 ≠ al gateway-ului → wts-digest, fără chunk final",
          why == "wts-digest" and len(out.getvalue()) == 88, (why, len(out.getvalue())))
    w = bs.IndexWriter(io.BytesIO(), PASS, the_dir(), unpacked_len=10240, wts_sha256=hashlib.sha256(b"hello").digest(),
                       **FAST)
    check("IndexWriter: WTS1 mai lung decât wts_len → refuz", reason(lambda: w.write(b"hello!")) == "more-than-declared")
    out = io.BytesIO()
    w = bs.BundleWriter(out, PASS, the_dir(), index_unpacked_len=10240, wts_sha256=hashlib.sha256(b"hello").digest(),
                        **FAST)
    w.write(b"hello")
    why = reason(lambda: w.write(GEN_PT[:-1] + b"X"))
    check("BundleWriter: obiect ≠ intrarea → object-digest; close refuză; fără chunk final",
          why == "object-digest" and reason(w.close) is not None and len(out.getvalue()) == 88, (why, len(out.getvalue())))
    out = io.BytesIO()
    w = bs.BundleWriter(out, PASS, the_dir(), index_unpacked_len=10240, wts_sha256=bytes(32), **FAST)
    check("BundleWriter: WTS1 ≠ sha256 → wts-digest la granița lui", reason(lambda: w.write(b"hello")) == "wts-digest")
    check("BundleWriter: unpacked_len peste u64 → too-large",
          reason(lambda: bs.BundleWriter(io.BytesIO(), PASS, the_dir(), index_unpacked_len=(1 << 64) - 1,
                                         wts_sha256=bytes(32), **FAST)) == "too-large")
    check("Directory: nesortat / dublat → refuz la scriere",
          reason(lambda: the_dir(entries=[(bytes(range(0x20, 0x30)), sha, 1), (GEN, sha, 1)])) == "unsorted-directory"
          and reason(lambda: the_dir(entries=[(GEN, sha, 1), (GEN, sha, 1)])) == "duplicate-gen")
    check("Directory: seq 0 / 10^12, wts_len 2^52, > 2^20 intrări → refuz",
          reason(lambda: the_dir(seq=0)) == "bad-seq" and reason(lambda: the_dir(seq=10 ** 12)) == "bad-seq"
          and reason(lambda: the_dir(wts_len=1 << 52)) == "bad-wts-len"
          and reason(lambda: the_dir(entries=[(i.to_bytes(16, "big"), sha, 0) for i in range((1 << 20) + 1)]))
          == "too-many-entries")
    check("Directory: digest = SHA-256(count u32 ‖ intrări)",
          the_dir().digest() == hashlib.sha256(struct.pack("<I", 1) + bytes.fromhex(V_DIR)[68:]).digest())

    print("mai multe chunk-uri, limite de chunk, citirea doar a directorului")
    for n in (0, 1, (1 << 20) - 1, 1 << 20, (1 << 20) + 1, 2 * (1 << 20) + 5):
        pt = os.urandom(n)
        blob = make_object(sk, pt)
        check("WTBO1 %d B: lungime 128 + L + 16·n, roundtrip" % n,
              len(blob) == bs.object_file_len(n) == 128 + n + 16 * max(1, -(-n // (1 << 20)))
              and read_object(blob, sk) == pt)
    pt = os.urandom(3 * (1 << 20) + 7)
    blob = make_object(sk, pt)
    c = 1 << 20
    a, b_ = 128, 128 + c + 16
    swapped = blob[:a] + blob[b_:b_ + c + 16] + blob[a:b_] + blob[b_ + c + 16:]
    check("WTBO1: chunk-uri inversate → bad-chunk", reason(lambda: read_object(swapped, sk)) == "bad-chunk")
    dup = blob[:b_] + blob[a:b_] + blob[b_ + c + 16:]
    check("WTBO1: chunk dublat în locul altuia → bad-chunk", reason(lambda: read_object(dup, sk)) == "bad-chunk")
    cut = blob[:b_ + c + 16] + blob[b_ + 2 * (c + 16):]
    check("WTBO1: chunk lipsă → refuz înainte de chunk (lungimea)",
          reason(lambda: read_object(cut, sk)) == "bad-file-length")
    # un director de 2 chunk-uri, urmat de un WTS1 mare: GC-ul decriptează doar chunk-urile directorului
    sha = hashlib.sha256(b"").digest()
    ents = [(i.to_bytes(16, "big"), sha, 0) for i in range(20000)]          # 68 + 56·20000 > 1 MiB
    wts_b = os.urandom(3 << 20)
    d = the_dir(entries=ents, wts_len=len(wts_b))
    out = io.BytesIO()
    w = bs.IndexWriter(out, PASS, d, unpacked_len=0, wts_sha256=hashlib.sha256(wts_b).digest(), **FAST)
    w.write(wts_b)
    w.close()
    blob = out.getvalue()
    src = Src(blob)
    r = bs.IndexReader(src, PASS, file_len=len(blob), set_id=SET_ID, seq=SEQ, run_id=RUN_ID, max_wts=1 << 30)
    chunks = -(-len(d) // c)
    check("GC: doar ⌈(68 + 56·count) / 2^20⌉ = %d chunk-uri decriptate" % chunks,
          r.directory.count == 20000 and chunks == 2 and src.pos == 88 + chunks * (c + 16), src.pos)
    r, got = read_index(blob)
    check("indexul de 4 chunk-uri: WTS1 intact, SHA-256", got == wts_b and r.wts_sha256 == hashlib.sha256(wts_b).digest())
    # bundle cu mai multe obiecte, unul gol, granițe în mijlocul chunk-urilor
    objs = [os.urandom(n) for n in (0, 700000, 1 << 20, 5)]
    gens = [bytes([0x10 + i]) * 16 for i in range(len(objs))]
    d = the_dir(entries=[(g, hashlib.sha256(o).digest(), len(o)) for g, o in zip(gens, objs)])
    out = io.BytesIO()
    w = bs.BundleWriter(out, PASS, d, index_unpacked_len=10240, wts_sha256=hashlib.sha256(b"hello").digest(), **FAST)
    w.write(b"hello" + b"".join(objs))
    w.close()
    blob = out.getvalue()
    dd, wb, got = read_bundle(blob, set_id=SET_ID)
    check("bundle cu 4 obiecte (unul gol): ordine, conținut, lungime 88 + P + 16·⌈P/2^20⌉",
          wb == b"hello" and [o for _, o in got] == objs
          and len(blob) == 88 + d.bundle_plain_len() + 16 * -(-d.bundle_plain_len() // c))
    rr = wtbk.Reader(io.BytesIO(blob), PASS, contents=(1, 3))
    br = bs.BundleReader(rr, set_id=None, max_wts=1 << 30)
    check("bundle: obiect înaintea WTS1 → bundle-order", reason(br.next_object) == "bundle-order")
    s = br.wts()
    s.read(2)
    check("bundle: WTS1 necitit complet → următorul obiect refuzat", reason(br.next_object) == "unconsumed-plaintext")
    check("bundle: max_wts sub wts_len → too-large",
          reason(lambda: bs.BundleReader(wtbk.Reader(io.BytesIO(blob), PASS, contents=(1, 3)), set_id=None, max_wts=4)) == "too-large")

    print("nume")
    g = GEN.hex()
    s64 = GEN_SHA
    bad_names = [g.upper() + "." + s64 + ".wtbo", g + "." + s64[:-1] + ".wtbo", g + "." + s64 + ".wtbo.tmp",
                 "../" + g + "." + s64 + ".wtbo", g + "." + s64 + ".WTBO", g + "x." + s64 + ".wtbo"]
    check("nume de obiect în afara tiparului → refuz", all(reason(lambda n=n: bs.parse_object_name(n)) == "bad-name"
                                                           for n in bad_names))
    check("nume de index: seq 0, 11 cifre, majuscule → refuz",
          all(reason(lambda n=n: bs.parse_index_name(n)) == "bad-name" for n in
              ("idx-000000000000-" + RUN_ID.hex() + ".wtbi", "idx-00000000001-" + RUN_ID.hex() + ".wtbi",
               "idx-000000000001-" + RUN_ID.hex().upper() + ".wtbi")))
    check("director de set: set-<hex32>",
          bs.parse_set_dir_name(bs.set_dir_name(SET_ID)) == SET_ID
          and reason(lambda: bs.parse_set_dir_name("set-x")) == "bad-name")
    check("index_name: seq 10^12 → refuz", reason(lambda: bs.index_name(10 ** 12, RUN_ID)) == "bad-seq")
    check("new_id: 16 octeți aleatori", len(bs.new_id()) == 16 and bs.new_id() != bs.new_id())
    out1, out2 = io.BytesIO(), io.BytesIO()
    for o in (out1, out2):
        w = bs.ObjectWriter(o, sk, gen_id=GEN, sha256=hashlib.sha256(GEN_PT).digest(), plain_len=232)
        w.write(GEN_PT)
        w.close()
    check("obj_salt nou la fiecare scriere (cheie proprie per fișier)",
          out1.getvalue()[80:96] != out2.getvalue()[80:96] and out1.getvalue()[128:] != out2.getvalue()[128:])


def source_hygiene():
    print("codul: o singură definiție per funcție (review L3)")
    import ast
    for mod in ("wtbk.py", "backupset.py"):
        path = os.path.join(os.path.dirname(__file__), "..", "gateway", "app", mod)
        with open(path, encoding="utf-8") as f:
            tree = ast.parse(f.read())
        names = [n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef))]
        dup = sorted({n for n in names if names.count(n) > 1})
        check("%s: nicio funcție / clasă definită de două ori" % mod, not dup, dup)


class _Null:
    def write(self, b):
        return len(b)


def memory():
    print("memoria directorului (review M1): un tampon brut, nu un obiect Python per intrare")
    import tracemalloc
    n = 100000
    raw_len = 56 * n
    sha = hashlib.sha256(b"").digest()
    d = the_dir(entries=((i.to_bytes(16, "big"), sha, 0) for i in range(n)), wts_len=5)
    out = io.BytesIO()
    w = bs.IndexWriter(out, PASS, d, unpacked_len=0, wts_sha256=hashlib.sha256(b"hello").digest(), **FAST)
    w.write(b"hello")
    w.close()
    blob = out.getvalue()
    del out, w
    tracemalloc.start()
    r = bs.IndexReader(io.BytesIO(blob), PASS, file_len=len(blob), set_id=SET_ID, seq=SEQ, run_id=RUN_ID,
                       max_wts=1 << 30)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    check("IndexReader: %d intrări (%d MiB brut) → vârf < brut + 8 MiB" % (n, raw_len >> 20),
          peak < raw_len + (8 << 20), "%d MiB" % (peak >> 20))
    e = r.directory.entries
    check("intrările: secvență peste tamponul brut, find() binar",
          len(e) == n and e[5] == ((5).to_bytes(16, "big"), sha, 0) and e[-1][0] == (n - 1).to_bytes(16, "big")
          and e.find((777).to_bytes(16, "big")) == e[777] and e.find(b"\xff" * 16) is None
          and r.directory.encode() == d.encode() and r.directory.digest() == d.digest())
    tracemalloc.start()
    bs.BundleWriter(_Null(), PASS, d, index_unpacked_len=0, wts_sha256=hashlib.sha256(b"hello").digest(), **FAST)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    check("BundleWriter: nicio listă de părți per intrare → vârf < 6 MiB pentru %d intrări" % n,
          peak < (6 << 20), "%d MiB" % (peak >> 20))


class _Mutating:
    """Sink care, la al doilea fișier scris (chunk-ul 0), modifică tamponul apelantului: hash-ul
    trebuie să fie al octeților criptați, nu al tamponului de după."""

    def __init__(self, victim):
        self.victim, self.n, self.out = victim, 0, io.BytesIO()

    def write(self, b):
        self.n += 1
        if self.n == 2:
            self.victim[0] ^= 0xFF
        return self.out.write(b)


def hash_under_lock():
    print("hash-ul sub lacătul stratului de chunk-uri (review L1)")
    data = bytearray(os.urandom((2 << 20) + 10))
    mutated = bytes([data[0] ^ 0xFF]) + bytes(data[1:])
    want = hashlib.sha256(mutated).digest()
    sink = _Mutating(data)
    w = bs.IndexWriter(sink, PASS, the_dir(entries=[], wts_len=len(data)), unpacked_len=0, wts_sha256=want, **FAST)
    w.write(data)
    why = reason(w.close)
    got = None
    if why is None:
        blob = sink.out.getvalue()
        _, got = read_index(blob)
    check("IndexWriter: tamponul schimbat după criptare → wts-digest (nu un index cu alt WTS1)",
          why == "wts-digest" or (got is not None and hashlib.sha256(got).digest() == want), (why, got is not None))
    data = bytearray(os.urandom((2 << 20) + 10))
    mutated = bytes([data[0] ^ 0xFF]) + bytes(data[1:])
    sink = _Mutating(data)
    w = bs.BundleWriter(sink, PASS, the_dir(entries=[], wts_len=len(data)), index_unpacked_len=0,
                        wts_sha256=hashlib.sha256(mutated).digest(), **FAST)
    why = reason(lambda: w.write(data)) or reason(w.close)
    check("BundleWriter: tamponul schimbat după criptare → wts-digest, fără chunk final", why == "wts-digest", why)
    # cârligul care aruncă strică writerul (nimic nu mai primește chunk final)
    w = bs.BundleWriter(io.BytesIO(), PASS, the_dir(wts_len=5), index_unpacked_len=0, wts_sha256=bytes(32), **FAST)
    reason(lambda: w.write(b"hello"))
    check("BundleWriter după o parte greșită: orice scriere / close refuzat",
          reason(lambda: w.write(GEN_PT)) is not None and reason(w.close) is not None)


def required_args(sk, obj, idx, bundle):
    print("parametrii obligatorii ai cititorilor (review L2)")

    def type_error(fn):
        try:
            fn()
        except TypeError:
            return True
        except wtbk.WtbkError as e:
            return e.reason == "bad-reader-args"
        return False
    check("IndexReader fără seq / run_id / max_wts → refuz",
          all(type_error(lambda kw=kw: bs.IndexReader(io.BytesIO(idx), PASS, file_len=len(idx), set_id=SET_ID, **kw))
              for kw in ({"run_id": RUN_ID, "max_wts": 1}, {"seq": SEQ, "max_wts": 1}, {"seq": SEQ, "run_id": RUN_ID},
                         {"seq": None, "run_id": RUN_ID, "max_wts": 1}, {"seq": SEQ, "run_id": None, "max_wts": 1},
                         {"seq": SEQ, "run_id": RUN_ID, "max_wts": None})))
    check("ObjectReader fără expect / cu expect=None → refuz",
          type_error(lambda: bs.ObjectReader(io.BytesIO(obj), sk, file_len=len(obj)))
          and type_error(lambda: bs.ObjectReader(io.BytesIO(obj), sk, file_len=len(obj), expect=None)))
    r3 = wtbk.Reader(io.BytesIO(bundle), PASS, contents=(1, 3))
    check("BundleReader fără set_id / max_wts → refuz",
          type_error(lambda: bs.BundleReader(r3, max_wts=1 << 30)) and type_error(lambda: bs.BundleReader(r3, set_id=None))
          and type_error(lambda: bs.BundleReader(r3, set_id=None, max_wts=None)))
    r2 = wtbk.Reader(io.BytesIO(idx), PASS, contents=(2,))
    check("read_directory fără set_id / seq / run_id → refuz",
          type_error(lambda: bs.read_directory(r2, 2)) and type_error(lambda: bs.read_directory(r2, 2, set_id=SET_ID)))


def bundle_unpacked():
    print("unpacked_len al bundle-ului (review L4)")
    d = the_dir()
    pt = d.encode() + b"hello" + GEN_PT
    for unpacked, want in ((231, "bad-unpacked-len"), (0, "bad-unpacked-len"), (232, None), (10240 + 232, None)):
        blob = raw_wtbk(3, pt, unpacked=unpacked)
        src = Src(blob)
        why = None
        try:
            r = wtbk.Reader(src, PASS, contents=(1, 3), file_len=len(blob))
            b = bs.BundleReader(r, set_id=None, max_wts=1 << 30)
        except wtbk.WtbkError as e:
            why = e.reason
        check("bundle cu unpacked_len %d (Σ plain_len 232) → %s" % (unpacked, want or "acceptat"),
              why == want and (want is None or src.pos <= 88 + (1 << 20) + 16)
              and (want is not None or b.index_unpacked_len == unpacked - 232), (why, src.pos))


def gaps(sk, obj, idx):
    print("goluri de test ale review-ului fazei 1 (L5)")
    with KdfCount() as kc:
        why = reason(lambda: bs.IndexReader(io.BytesIO(idx), PASS, file_len=len(idx) + 1, set_id=SET_ID, seq=SEQ,
                                            run_id=RUN_ID, max_wts=1 << 30))
    check("index: lungimea fișierului ≠ formula → bad-file-length, 0 KDF", why == "bad-file-length" and kc.n == 0, why)
    # un cap de director cu count care nu încape în plain_len: refuzat după primul chunk
    sha = hashlib.sha256(b"").digest()
    big = the_dir(entries=[(i.to_bytes(16, "big"), sha, 0) for i in range(30000)], wts_len=0)
    head = bytearray(big.encode())
    struct.pack_into("<I", head, 64, 60000)
    blob = raw_wtbk(2, bytes(head))
    src = Src(blob)
    why = reason(lambda: bs.IndexReader(src, PASS, file_len=len(blob), set_id=SET_ID, seq=SEQ, run_id=RUN_ID,
                                        max_wts=1 << 30))
    check("index: count din cap > plain_len → bad-plain-len după primul chunk",
          why == "bad-plain-len" and src.pos == 88 + (1 << 20) + 16, (why, src.pos))
    for n_ent in (0, 1):
        d = the_dir(entries=[] if n_ent == 0 else [(GEN, hashlib.sha256(GEN_PT).digest(), 232)], wts_len=0)
        out = io.BytesIO()
        w = bs.IndexWriter(out, PASS, d, unpacked_len=0, wts_sha256=hashlib.sha256(b"").digest(), **FAST)
        w.close()
        r, got = read_index(out.getvalue())
        out = io.BytesIO()
        w = bs.BundleWriter(out, PASS, d, index_unpacked_len=0, wts_sha256=hashlib.sha256(b"").digest(), **FAST)
        if n_ent:
            w.write(GEN_PT)
        w.close()
        dd, wb, objs = read_bundle(out.getvalue())
        check("index și bundle cu %d intrări și WTS1 gol: roundtrip" % n_ent,
              got == b"" and r.directory.count == n_ent and wb == b"" and len(objs) == n_ent and dd.count == n_ent)
    b = bs.Bounded(Src(b"abc"), 5)
    check("Bounded: read(-1) → unbounded-read; sursa scurtă → truncated; finish cu rest → refuz",
          reason(lambda: b.read(-1)) == "unbounded-read" and b.read(5) == b"abc" and reason(lambda: b.read(5)) == "truncated"
          and reason(bs.Bounded(Src(b"abc"), 2).finish) == "unconsumed-plaintext")
    r = bs.IndexReader(io.BytesIO(idx), PASS, file_len=len(idx), set_id=SET_ID, seq=SEQ, run_id=RUN_ID, max_wts=5)
    s = r.wts()
    check("WTS1: substream-ul se oprește la wts_len (EOF propriu, nimic citit peste)",
          s.read(100) == b"hello" and s.read(100) == b"" and s.left == 0)
    r.finish()
    check("ObjectReader: expect doar din nume (plain_len None) → acceptat",
          read_object(obj, sk, expect=(GEN, bytes.fromhex(GEN_SHA), None)) == GEN_PT)
    check("Directory: tampon brut nealiniat / entries și raw deodată → refuz",
          reason(lambda: bs.Directory(set_id=SET_ID, run_id=RUN_ID, seq=1, created=0, wts_len=0, raw=b"x" * 55))
          == "truncated-directory"
          and reason(lambda: bs.Directory(set_id=SET_ID, run_id=RUN_ID, seq=1, created=0, wts_len=0, entries=[],
                                          raw=b"")) == "bad-directory")
    import threading

    class Slow:
        def __init__(self):
            self.ev, self.go = threading.Event(), threading.Event()

        def write(self, b):
            if len(b) > 1000:
                self.ev.set()
                self.go.wait(5)
            return len(b)
    sink = Slow()
    d = the_dir(entries=[], wts_len=3 << 20)
    w = bs.IndexWriter(sink, PASS, d, unpacked_len=0, wts_sha256=bytes(32), **FAST)
    t = threading.Thread(target=lambda: reason(lambda: w.write(bytes(2 << 20))))
    t.start()
    sink.ev.wait(5)
    why = reason(lambda: w.write(b"x"))
    sink.go.set()
    t.join()
    check("scriere concurentă → writer-concurrent, writerul rămâne stricat",
          why == "writer-concurrent" and reason(w.close) is not None, why)


def main():
    source_hygiene()
    bundle_unpacked()
    memory()
    hash_under_lock()
    sk, obj, idx, bundle = vectors()
    required_args(sk, obj, idx, bundle)
    gaps(sk, obj, idx)
    negatives(sk, obj, idx, bundle)
    tamper(sk, obj, idx, bundle)
    writers(sk)
    print(f"\n{ok}/{total} passed")
    sys.exit(0 if ok == total else 1)


if __name__ == "__main__":
    main()
