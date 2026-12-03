"""Seturi de backup WTBS1 — faza 2, store-ul fără chei (gateway/app/backupstore.py;
docs/design/ENCRYPTION-AT-REST.md §12.10.2 „Writer”, „Locks”, „Retention and garbage collection”).

Contra unei surse false (cele patru apeluri ale socket-ului): alegerea setului, verificarea de
reutilizare și repararea, admiterea, publicarea, rădăcinile și îndoiala, rotația, GC, `set_gc`,
`retire_set`, lacătul. Matricea de bariere: un crash și un fsync eșuat la FIECARE punct al pașilor
5–10 și al rotației / GC-ului → următoarea rulare converge, niciun index păstrat nu pierde un obiect.
Scrie doar într-un director temporar mic (câțiva KiB per set); KDF-ul e înlocuit cu unul rapid
(formatul e dovedit de backupset_test, aici se testează store-ul)."""
import errno
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import time

os.environ.setdefault("WEBTERM_DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("WEBTERM_PUBLIC_URL", "http://127.0.0.1:8000")
GW = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "gateway")
sys.path.insert(0, GW)

from app import backupset as bs  # noqa: E402
from app import backupstore as st  # noqa: E402
from app import wtbk  # noqa: E402

ok = 0
total = 0


def check(name, cond, detail=""):
    global ok, total
    total += 1
    ok += 1 if cond else 0
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + ("" if cond else f"  --  {detail}"))


PASS = "correct horse battery staple"
OTHER = "another passphrase"
INST = bytes(range(0xA0, 0xB0))
KDF_CALLS = [0]
_real_kdf = wtbk._kdf


def fast_kdf(passphrase, salt, log2n, r, p):
    # KDF rapid doar pentru teste: limitele rămân verificate de cod înaintea lui
    if not isinstance(passphrase, str) or not passphrase:
        raise wtbk.WtbkError("no-passphrase")
    KDF_CALLS[0] += 1
    return hashlib.sha256(b"kdf" + passphrase.encode() + bytes(salt)).digest()


wtbk._kdf = fast_kdf
BASE = tempfile.mkdtemp(prefix="wt-bstore-")
os.chmod(BASE, 0o700)
_n = [0]


def fresh():
    _n[0] += 1
    d = os.path.join(BASE, "c%d" % _n[0])
    os.makedirs(os.path.join(d, "root"), 0o700)
    os.makedirs(os.path.join(d, "health"), 0o700)
    return d


def root_of(c):
    return os.path.join(c, "root")


def ev(c):
    return st.Evidence(os.path.join(c, "health", "evidence.json"))


def old_ev(c, set_id, days=60):
    """O evidență separată în care setul are un commit vechi (nu recent, deci retire_set nu cere force_recent)."""
    e = st.Evidence(os.path.join(c, "health", "old-%s.json" % set_id.hex()))
    e._put(set_id, seq=1, run="00" * 16, when=time.time() - days * 86400)
    return e


def gen(i):
    return bytes([i % 256]) * 15 + bytes([i // 256])


def gen_bytes(i, n=None):
    n = 300 + 37 * i if n is None else n
    return hashlib.sha256(b"g%d" % i).digest() * (n // 32) + b"x" * (n % 32)


class Source:
    """Sursa falsă: nucleul (WTS1) și generațiile sigilate externe, cele patru apeluri."""

    def __init__(self, gens, inst=INST, core=None):
        self.gens = {gen(i): gen_bytes(i) for i in gens}
        self.inst = inst
        self.core = core
        self.released = 0
        self.started = None

    def start(self, set_id, run_id):
        self.started = (set_id, run_id)
        core = self.core if self.core is not None else b"WTS1 core " + run_id + os.urandom(64)
        self._core = core
        ents = sorted((g, hashlib.sha256(b).digest(), len(b)) for g, b in self.gens.items())
        d = bs.Directory(set_id=set_id, run_id=run_id, seq=1, created=0, wts_len=len(core), entries=ents)
        return {"size": len(core), "sha256": hashlib.sha256(core).digest(), "unpacked": len(core) + 512,
                "installation": self.inst, "external": d.count, "external_bytes": d.objects_len,
                "external_digest": d.digest(), "deadline_ms": 600000}

    def objects(self, after, limit):
        ents = sorted((g, hashlib.sha256(b).digest(), len(b)) for g, b in self.gens.items())
        ents = [e for e in ents if after is None or e[0] > after]
        return ents[:limit], len(ents) > limit

    def read(self, off, n):
        return self._core[off:off + n]

    def object(self, g, off, n):
        return self.gens[g][off:off + n]

    def release(self):
        self.released += 1


def run(c, gens, keep=2, **kw):
    src = kw.pop("source", None) or Source(gens)
    kw.setdefault("reserve", 0)
    return st.write_run(root_of(c), kw.pop("passphrase", PASS), src, keep=keep, evidence=kw.pop("evidence", ev(c)),
                        **kw)


def set_dirs(c):
    return sorted(n for n in os.listdir(root_of(c)) if n.startswith("set-"))


def cur_set(c, passphrase=PASS):
    for n in set_dirs(c):
        try:
            with open(os.path.join(root_of(c), n, "SET"), "rb") as f:
                return n, bs.open_set(f.read(), passphrase)
        except (OSError, wtbk.WtbkError):
            continue
    return None, None


def indexes(c):
    n, _ = cur_set(c)
    return sorted(x for x in os.listdir(os.path.join(root_of(c), n)) if x.startswith("idx-")) if n else []


def objects_on_disk(c):
    n, _ = cur_set(c)
    out = []
    od = os.path.join(root_of(c), n, "objects")
    if not os.path.isdir(od):
        return out
    for sh in sorted(os.listdir(od)):
        if sh == ".bad" or not os.path.isdir(os.path.join(od, sh)):
            continue
        out += sorted(os.listdir(os.path.join(od, sh)))
    return out


def bad_entries(c):
    n, _ = cur_set(c)
    p = os.path.join(root_of(c), n, "objects", ".bad")
    return sorted(os.listdir(p)) if os.path.isdir(p) else []


def audit(c, allow=()):
    """→ (complete indexes, problems, referenced names): every present index read in full, each
    object deep. `allow` = object names damaged on purpose by the test (not a loss)."""
    n, sk = cur_set(c)
    problems = []
    complete = []
    if n is None:
        return complete, problems, set()
    sd = os.path.join(root_of(c), n)
    refs = set()
    for name in indexes(c):
        seq, run = bs.parse_index_name(name)
        p = os.path.join(sd, name)
        try:
            with open(p, "rb") as f:
                r = bs.IndexReader(f, PASS, file_len=os.path.getsize(p), set_id=sk.set_id, seq=seq, run_id=run,
                                   max_wts=1 << 30)
                s = r.wts()
                while s.read(1 << 20):
                    pass
                r.finish()
            for e in r.directory.entries:
                on = bs.object_name(e[0], e[1])
                refs.add(on)
                op = os.path.join(sd, "objects", bs.object_shard(e[0]), on)
                bad = os.path.join(sd, "objects", ".bad")
                if on in allow and (os.path.exists(op) or (os.path.isdir(bad) and any(
                        x.startswith(on + ".") for x in os.listdir(bad)))):
                    continue          # stricat de test (sau deja în carantină): nu o pierdere
                with open(op, "rb") as f:
                    o = bs.ObjectReader(f, sk, file_len=os.path.getsize(op), expect=e)
                    while o.read(1 << 20):
                        pass
                    o.finish()
            complete.append(seq)
        except (OSError, wtbk.WtbkError) as x:
            problems.append("%s: %s" % (name, x))
    return complete, problems, refs


def snapshot_tree(c):
    out = {}
    for dp, dns, fns in os.walk(c):
        for f in fns:
            p = os.path.join(dp, f)
            out[os.path.relpath(p, c)] = os.lstat(p).st_ino
    return out


class Crash(BaseException):
    """Procesul a murit aici (nu e o excepție pe care codul s-o poată prinde)."""


class Rec(st.Ops):
    def __init__(self):
        self.seen = []

    def point(self, label):
        self.seen.append(label)


class Fault(st.Ops):
    def __init__(self, label, nth, kind):
        self.label, self.nth, self.kind, self.n, self.hit = label, nth, kind, 0, False

    def point(self, label):
        if label == self.label:
            self.n += 1
            if self.n == self.nth:
                self.hit = True
                if self.kind == "crash":
                    raise Crash(label)
                raise OSError(errno.EIO, "injected EIO at " + label)


# ── scenariul de bază pentru matrice ──

def base_state(keep=2):
    c = fresh()
    for g in ([1, 2, 3], [2, 3, 4], [3, 4, 5, 6]):
        r = run(c, g, keep=keep)
        assert r.result == "committed", r
    # două arhive single-file vechi, un temporar rămas în .tmp și o inițializare abandonată, ca să
    # treacă prin matrice și rotația lor, curățenia și ștergerea setului abandonat
    for s_ in ("webterm-20260101-000000.wtbk", "webterm-20260102-000000.wtbk"):
        with open(os.path.join(root_of(c), s_), "wb") as f:
            f.write(b"WTBK2" + bytes(60))
    with open(os.path.join(root_of(c), cur_set(c)[0], ".tmp", "left.tmp"), "wb") as f:
        f.write(b"left")
    os.makedirs(os.path.join(root_of(c), "set-" + "a" * 32, ".tmp"))
    return c


LINKED = ("fsync:index-dir", "unlink:index-tmp", "unlink:rotate", "fsync:rotate", "unlink:gc", "fsync:gc",
          "unlink:single", "fsync:single")


def _matrix(title, base, nxt, keep, allow, want_labels, prior):
    """Un crash și (la fsync / link / unlink) un EIO la fiecare punct al rulării de referință."""
    rec = Rec()
    probe = os.path.join(BASE, "probe")
    shutil.copytree(base, probe, symlinks=True)
    r = run(probe, nxt, keep=keep, ops=rec)
    shutil.rmtree(probe)
    points = []
    cnt = {}
    for lbl in rec.seen:
        cnt[lbl] = cnt.get(lbl, 0) + 1
        points.append((lbl, cnt[lbl]))
    check("%s: rularea de referință committed; punctele acoperă %s" % (title, ", ".join(want_labels)),
          r.result == "committed" and all(any(p[0] == w for p in points) for w in want_labels),
          (r.result, r.reason, sorted(set(p[0] for p in points))))
    bad = []
    n_cases = 0
    for lbl, nth in points:
        kinds = ["crash"] + (["eio"] if lbl.startswith(("fsync:", "link:", "unlink:")) else [])
        for kind in kinds:
            n_cases += 1
            c = os.path.join(BASE, "m%d" % n_cases)
            shutil.copytree(base, c, symlinks=True)
            before = set(indexes(c))
            res = None
            try:
                res = run(c, nxt, keep=keep, ops=Fault(lbl, nth, kind))
            except Crash:
                pass
            complete, problems, _ = audit(c, allow=allow)
            after = set(indexes(c))
            tag = "%s#%d %s" % (lbl, nth, kind)
            if problems:
                bad.append("%s: a present index lost an object: %s" % (tag, problems))
            if len(complete) < min(keep, prior):
                bad.append("%s: only %d complete indexes" % (tag, len(complete)))
            if res is not None:
                if lbl in LINKED:
                    want = "uncertain" if lbl == "fsync:index-dir" else "committed"
                elif lbl == "link:index" and kind == "eio":
                    want = "uncertain"          # link(2) a eșuat: nu presupunem în niciun sens
                else:
                    want = "refused"
                if res.result != want:
                    bad.append("%s: result %s, want %s (%s)" % (tag, res.result, want, res.reason))
                if res.result == "refused" and not before <= after:
                    bad.append("%s: refused but an index went away" % tag)
            # convergența: rularea următoare, fără erori
            r2 = run(c, nxt, keep=keep)
            complete, problems, refs = audit(c)
            objs = set(objects_on_disk(c))
            n = cur_set(c)[0]
            tmp_left = os.listdir(os.path.join(root_of(c), n, ".tmp")) if n else ["no set"]
            sets_left = set_dirs(c)
            if r2.result != "committed" or r2.retention != "ok" or r2.gc != "ok":
                bad.append("%s: next run %s / %s / %s (%s %s)" % (tag, r2.result, r2.retention, r2.gc, r2.reason,
                                                                 r2.doubts))
            elif (problems or not min(keep, prior + 1) <= len(complete) <= keep or objs != refs or tmp_left
                  or len(sets_left) != 1):
                bad.append("%s: did not converge: %s complete=%s extra=%s tmp=%s sets=%s"
                           % (tag, problems, complete, objs - refs, tmp_left, sets_left))
            shutil.rmtree(c)
    check("%s: %d cazuri (crash + EIO): fiecare index prezent complet, niciunul pierdut, converge" % (title, n_cases),
          not bad and n_cases > 20, "\n      ".join(bad[:12]))
    shutil.rmtree(base)


def matrix():
    print("matricea de bariere: crash și fsync eșuat la fiecare punct al pașilor 5–10, rotație, GC")
    keep = 2
    base = base_state(keep)
    # rularea a 4-a: reutilizează 4,5,6 (5 stricat → reparat), adaugă 7, 8; rotația șterge un index;
    # GC șterge obiectele lui 3; single-file șterse; .tmp curățat; setul abandonat șters
    nsd, sk = cur_set(base)
    o5 = os.path.join(root_of(base), nsd, "objects", bs.object_shard(gen(5)),
                      bs.object_name(gen(5), hashlib.sha256(gen_bytes(5)).digest()))
    with open(o5, "r+b") as f:
        f.seek(40)
        b = f.read(1)
        f.seek(40)
        f.write(bytes([b[0] ^ 1]))
    _matrix("set existent", base, [4, 5, 6, 7, 8], keep, {os.path.basename(o5)},
            ("unlink:tmp", "fsync:tmp", "rmdir:abandoned-tmp", "rmdir:abandoned", "fsync:abandoned-root",
             "mkdir:bad-dir", "link:quarantine", "fsync:quarantine-bad", "unlink:quarantine",
             "fsync:quarantine-shard", "create:object-tmp", "fsync:object", "link:object", "fsync:object-shard",
             "create:index-tmp", "fsync:index", "link:index", "fsync:index-dir", "unlink:index-tmp",
             "unlink:rotate", "fsync:rotate", "unlink:gc", "fsync:gc", "mkdir:shard", "unlink:single",
             "fsync:single"), prior=keep)
    # primul backup: setul nou (pasul 7) pe o rădăcină cu o inițializare abandonată
    c = fresh()
    os.makedirs(os.path.join(root_of(c), "set-" + "b" * 32, ".tmp"))
    _matrix("set nou", c, [1, 2, 3], keep, set(),
            ("create:lock", "fsync:lock-dir", "mkdir:set", "fsync:set", "mkdir:tmp", "fsync:tmp", "create:set-file",
             "fsync:set-file", "link:set-file", "unlink:set-file-tmp", "mkdir:objects", "fsync:objects",
             "mkdir:shard", "fsync:shard", "link:object", "link:index", "fsync:index-dir"), prior=0)


# ── îndoiala ──

def doubt():
    print("rădăcini și îndoială")
    keep = 2
    # pierderea celui mai nou index (host health are seq-ul lui)
    c = fresh()
    for g in ([1, 2], [2, 3], [3, 4]):
        run(c, g, keep=3)
    names = indexes(c)
    sd = os.path.join(root_of(c), cur_set(c)[0])
    os.unlink(os.path.join(sd, names[-1]))
    objs = set(objects_on_disk(c))
    r = run(c, [4, 5], keep=keep)
    check("indexul cel mai nou pierdut (seq în host health) → îndoială, nimic șters",
          r.result == "committed" and r.doubts and not r.deleted_indexes and r.deleted_objects == 0
          and objs <= set(objects_on_disk(c)) and set(names[:-1]) <= set(indexes(c))
          and r.retention == "held: doubt" and r.gc == "skipped: doubt", (r.doubts, r.retention))
    check("seq-ul următor sare peste cel pierdut (1 + max(disc, host health))", r.seq == 4, r.seq)
    # pierderea unui index din mijloc (gol)
    c = fresh()
    for g in ([1, 2], [2, 3], [3, 4]):
        run(c, g, keep=3)
    names = indexes(c)
    sd = os.path.join(root_of(c), cur_set(c)[0])
    os.unlink(os.path.join(sd, names[1]))
    objs = set(objects_on_disk(c))
    r = run(c, [4, 5], keep=3)
    check("index din mijloc pierdut (gol) → îndoială, nimic șters",
          r.doubts and any("seq 2" in d for d in r.doubts) and not r.deleted_indexes and objs <= set(objects_on_disk(c))
          and names[0] in indexes(c), r.doubts)
    r = run(c, [5, 6], keep=3)
    check("KEEP=3: pierderea rămâne îndoială la rularea următoare (host health o ține, N1)",
          any("seq 2" in d for d in r.doubts) and not r.deleted_indexes, r.doubts)
    for g in ([6, 7], [7, 8]):
        r = run(c, g, keep=3)
    check("… și după alte nopți, mult sub fereastră: tot îndoială (doar --accept-loss)",
          any("seq 2" in d for d in r.doubts) and not r.deleted_indexes, r.doubts)
    r = run(c, [8, 9], keep=3, accept_loss=(2,))
    check("--accept-loss 2 → îndoiala dispare, rotația și GC-ul reiau",
          not r.doubts and r.retention == "ok" and r.gc == "ok" and len(indexes(c)) == 3
          and any("acknowledged" in d for d in r.cleared_doubts), (r.doubts, indexes(c)))
    r = run(c, [9, 10], keep=3)
    check("… recunoașterea e durabilă: noaptea următoare fără îndoială", not r.doubts and r.retention == "ok", r.doubts)
    # pierderea celui mai vechi index
    c = fresh()
    for g in ([1, 2], [2, 3], [3, 4]):
        run(c, g, keep=keep)
    names = indexes(c)
    sd = os.path.join(root_of(c), cur_set(c)[0])
    os.unlink(os.path.join(sd, names[0]))
    r = run(c, [4, 5], keep=keep)
    check("cel mai vechi index pierdut (≥ podeaua din host health) → îndoială, nimic șters (N1)",
          any("seq 2" in d for d in r.doubts) and names[1] in indexes(c) and not r.deleted_indexes,
          (r.doubts, r.deleted_indexes))
    r = run(c, [5], keep=keep, accept_loss=(2,))
    check("… --accept-loss 2 → reia", not r.doubts and r.retention == "ok", r.doubts)
    # antet de index stricat
    for what, off in (("antetul", 10), ("MAC-ul antetului", 60), ("chunk-ul directorului", 100)):
        c = fresh()
        for g in ([1, 2], [2, 3]):
            run(c, g, keep=keep)
        names = indexes(c)
        p = os.path.join(root_of(c), cur_set(c)[0], names[-1])
        with open(p, "r+b") as f:
            f.seek(off)
            b = f.read(1)
            f.seek(off)
            f.write(bytes([b[0] ^ 1]))
        objs = set(objects_on_disk(c))
        r = run(c, [3, 4], keep=keep)
        check("index cu %s stricat → îndoială, nimic șters" % what,
              r.result == "committed" and r.doubts and not r.deleted_indexes and objs <= set(objects_on_disk(c))
              and set(names) <= set(indexes(c)), (r.doubts, r.deleted_indexes))
    # index care e un symlink / un director: ilizibil = îndoială, niciodată șters
    c = fresh()
    for g in ([1, 2], [2, 3]):
        run(c, g, keep=keep)
    sd = os.path.join(root_of(c), cur_set(c)[0])
    names = indexes(c)
    fake = bs.index_name(2, b"\x07" * 16)
    os.symlink(names[0], os.path.join(sd, fake))
    r = run(c, [3], keep=keep)
    check("un idx-… symlink în fereastră → îndoială, nimic șters, symlink-ul rămâne",
          r.doubts and os.path.islink(os.path.join(sd, fake)) and not r.deleted_indexes, r.doubts)
    for g in ([4], [5], [6]):
        r = run(c, g, keep=keep)
    check("… sub fereastră: îndoiala se stinge, rotația continuă, symlink-ul tot nu e șters",
          not r.doubts and r.retention == "ok" and os.path.islink(os.path.join(sd, fake))
          and len([n for n in indexes(c) if not os.path.islink(os.path.join(sd, n))]) == keep, (r.doubts, indexes(c)))
    # host health are alt run_id pentru ultimul seq
    c = fresh()
    for g in ([1, 2], [2, 3]):
        run(c, g, keep=keep)
    e = ev(c)
    n, sk = cur_set(c)
    e.record(sk.set_id, 2, b"\x09" * 16)
    r = run(c, [3], keep=keep)
    check("ultimul (seq, run_id) din host health ≠ indexul de pe disc → îndoială",
          any("not the committed run" in d for d in r.doubts) and not r.deleted_indexes, r.doubts)
    # --accept-loss
    c = fresh()
    for g in ([1, 2], [2, 3], [3, 4]):
        run(c, g, keep=3)
    names = indexes(c)
    sd = os.path.join(root_of(c), cur_set(c)[0])
    os.unlink(os.path.join(sd, names[1]))
    with open(os.path.join(sd, "objects", "zz-unknown"), "wb") as f:
        f.write(b"?")
    r = st.set_gc(root_of(c), PASS, keep=2, installation=INST, evidence=ev(c))
    check("set_gc cu un gol → îndoială, fără GC, nimic șters",
          r.result == "ok" and r.doubts and r.gc == "skipped: doubt" and set(names) - {names[1]} <= set(indexes(c)), r)
    r = st.set_gc(root_of(c), PASS, keep=2, installation=INST, evidence=ev(c), accept_loss=(2,))
    check("set_gc --accept-loss 2 → GC rulează, fără rotație (indexurile rămân)",
          r.result == "ok" and not r.doubts and r.gc == "ok" and not r.deleted_indexes
          and len(indexes(c)) == 2, (r.doubts, r.gc, indexes(c)))
    complete, problems, refs = audit(c)
    check("după set_gc: obiectele indexurilor rămase toate prezente, cele nereferite șterse, necunoscutul rămâne",
          not problems and set(objects_on_disk(c)) - {"zz-unknown"} == refs
          and os.path.exists(os.path.join(sd, "objects", "zz-unknown")) and "objects/zz-unknown" in r.unknown,
          (problems, r.unknown))


def doubt_more():
    print("îndoială: dovada host health, known-good ilizibil")

    class BrokenEvidence(st.Evidence):
        def record(self, set_id, seq, run_id):
            raise OSError(errno.EIO, "health state not writable")
    c = fresh()
    run(c, [1], keep=2)
    r = run(c, [1, 2], keep=2, evidence=BrokenEvidence(ev(c).path))
    check("host health nu poate înregistra commit-ul → incert (indexul e legat), fără retenție",
          r.result == "uncertain" and len(indexes(c)) == 2 and not r.deleted_indexes, (r.result, r.reason))
    r = run(c, [2, 3], keep=2)
    complete, problems, _ = audit(c)
    check("… rularea următoare: seq peste indexul incert, commit, converge",
          r.result == "committed" and r.seq == 3 and not r.doubts and len(indexes(c)) == 2 and not problems,
          (r.seq, r.doubts))
    # known-good ținut, dar ilizibil: rădăcinile lui sunt necunoscute → îndoială, fără GC
    c = fresh()
    r1 = run(c, [1, 2], keep=1)
    for g in ([3], [4]):
        run(c, g, keep=1, verify_state=st.VerifyState(ok=False, known_good=(r1.seq, r1.run_id)))
    p = os.path.join(root_of(c), cur_set(c)[0], bs.index_name(r1.seq, r1.run_id))
    with open(p, "r+b") as f:
        f.seek(100)
        b = f.read(1)
        f.seek(100)
        f.write(bytes([b[0] ^ 1]))
    objs = set(objects_on_disk(c))
    r = run(c, [5], keep=1, verify_state=st.VerifyState(ok=False, known_good=(r1.seq, r1.run_id)))
    check("known-good păstrat dar ilizibil → îndoială, nimic șters (obiectele lui rămân)",
          r.doubts and not r.deleted_indexes and r.deleted_objects == 0 and objs <= set(objects_on_disk(c)),
          (r.doubts, r.gc))


def repair():
    print("verificarea de reutilizare și repararea")
    keep = 2
    for what, off, hint in (("antet", 50, False), ("MAC-ul antetului", 100, False), ("lungime", None, False),
                            ("conținut (doar profund, cu indiciul raportului)", 200, True)):
        c = fresh()
        run(c, [1, 2, 3], keep=keep)
        sd = os.path.join(root_of(c), cur_set(c)[0])
        on = bs.object_name(gen(2), hashlib.sha256(gen_bytes(2)).digest())
        p = os.path.join(sd, "objects", bs.object_shard(gen(2)), on)
        with open(p, "r+b") as f:
            if off is None:
                f.seek(0, 2)
                f.write(b"\0")
            else:
                f.seek(off)
                b = f.read(1)
                f.seek(off)
                f.write(bytes([b[0] ^ 1]))
        r = run(c, [1, 2, 3, 4], keep=keep, damaged_hint=[gen(2)] if hint else [])
        complete, problems, _ = audit(c)
        bads = bad_entries(c)
        check("obiect reutilizat stricat (%s) → carantină în .bad, publicat din nou, commit în aceeași rulare" % what,
              r.result == "committed" and len(r.repaired) == 1 and len(bads) == 1 and bads[0].startswith(on + ".")
              and bads[0].endswith(r.run_id.hex()) and r.objects_new == 2 and max(complete) == r.seq,
              (r.result, r.repaired, bads, r.reason))
        check("  … indexul vechi care îl referea e din nou complet (același nume, același conținut)",
              not problems and len(complete) == 2, problems)
    # payload stricat fără indiciu: verificarea superficială nu-l vede (fereastra de 7 zile documentată)
    c = fresh()
    run(c, [1, 2], keep=keep)
    sd = os.path.join(root_of(c), cur_set(c)[0])
    on = bs.object_name(gen(2), hashlib.sha256(gen_bytes(2)).digest())
    p = os.path.join(sd, "objects", bs.object_shard(gen(2)), on)
    with open(p, "r+b") as f:
        f.seek(200)
        b = f.read(1)
        f.seek(200)
        f.write(bytes([b[0] ^ 1]))
    r = run(c, [1, 2], keep=keep)
    check("conținut stricat fără indiciu: superficial curat, reutilizat (documentat)",
          r.result == "committed" and not r.repaired and r.objects_reused == 2, r.repaired)
    # un obiect care e symlink: refuzat, niciodată șters
    c = fresh()
    run(c, [1, 2], keep=keep)
    sd = os.path.join(root_of(c), cur_set(c)[0])
    on = bs.object_name(gen(2), hashlib.sha256(gen_bytes(2)).digest())
    p = os.path.join(sd, "objects", bs.object_shard(gen(2)), on)
    os.rename(p, p + ".moved")
    os.symlink(on + ".moved", p)
    n_idx = indexes(c)
    r = run(c, [1, 2, 3], keep=keep)
    check("obiect = symlink → refuzat, nimic șters, nimic publicat",
          r.result == "refused" and os.path.islink(p) and indexes(c) == n_idx, r)


def sets_choice():
    print("alegerea setului, instalația, seturi inactive / deteriorate, nume necunoscute")
    keep = 2
    # set inactiv (altă parolă, aceeași instalație) și set deteriorat: raportate, niciodată șterse
    c = fresh()
    run(c, [1, 2], keep=keep, passphrase=OTHER, evidence=st.Evidence(os.path.join(c, "health", "o.json")))
    inactive = set_dirs(c)[0]
    dmg = "set-" + "d" * 32
    os.makedirs(os.path.join(root_of(c), dmg, "objects"))
    with open(os.path.join(root_of(c), dmg, "SET"), "wb") as f:
        f.write(b"garbage")
    with open(os.path.join(root_of(c), "notes.txt"), "wb") as f:
        f.write(b"operator")
    tree = snapshot_tree(os.path.join(root_of(c), inactive))
    for g in ([1, 2], [2, 3], [3, 4]):
        r = run(c, g, keep=keep)
    check("parolă nouă → set nou; inactivul și deterioratul raportate, neatinse",
          r.result == "committed" and inactive in r.inactive and any(dmg in x for x in r.damaged)
          and snapshot_tree(os.path.join(root_of(c), inactive)) == tree
          and os.path.exists(os.path.join(root_of(c), dmg, "SET")) and "notes.txt" in r.unknown
          and os.path.exists(os.path.join(root_of(c), "notes.txt")), (r.inactive, r.damaged, r.unknown))
    # instalație străină
    c = fresh()
    run(c, [1], keep=keep, passphrase=OTHER, source=Source([1], inst=b"\x01" * 16),
        evidence=st.Evidence(os.path.join(c, "health", "o.json")))
    before = snapshot_tree(c)
    r = run(c, [1, 2], keep=keep)
    check("setul altei instalații în director → refuzat, nimic scris",
          r.result == "refused" and "another installation" in r.reason and snapshot_tree(c) == before, r.reason)
    c = fresh()
    run(c, [1], keep=keep)
    before = snapshot_tree(c)
    r = run(c, [1, 2], keep=keep, source=Source([1, 2], inst=b"\x02" * 16))
    check("setul curent al altei instalații → refuzat, nimic scris",
          r.result == "refused" and snapshot_tree(c) == before, r.reason)
    # două seturi care se deschid
    c = fresh()
    run(c, [1], keep=keep)
    n, _ = cur_set(c)
    twin = "set-" + "e" * 32
    shutil.copytree(os.path.join(root_of(c), n), os.path.join(root_of(c), twin))
    blob, _ = bs.make_set(PASS, set_id=b"\xee" * 16, installation_id=INST, created=0)
    with open(os.path.join(root_of(c), twin, "SET"), "wb") as f:
        f.write(blob)
    before = snapshot_tree(c)
    r = run(c, [1, 2], keep=keep)
    check("două seturi care se deschid cu parola → refuzat, nimic scris",
          r.result == "refused" and "two backup sets" in r.reason and snapshot_tree(c) == before, r.reason)
    # > 16 seturi: refuzat înaintea oricărui KDF
    c = fresh()
    for i in range(17):
        sid = bytes([0x30 + i]) * 16
        d = os.path.join(root_of(c), bs.set_dir_name(sid))
        os.makedirs(d)
        blob, _ = bs.make_set(OTHER, set_id=sid, installation_id=INST, created=0)
        with open(os.path.join(d, "SET"), "wb") as f:
            f.write(blob)
    KDF_CALLS[0] = 0
    r = run(c, [1], keep=keep)
    check("17 seturi candidate → refuzat, 0 KDF", r.result == "refused" and KDF_CALLS[0] == 0 and "17" in r.reason,
          (r.reason, KDF_CALLS[0]))
    # SET ilizibil (EACCES): refuz, niciodată set nou pe un sistem de fișiere ilizibil
    c = fresh()
    run(c, [1], keep=keep)
    orig = st._open_regular

    def deny(parent, name):
        if name == "SET":
            raise PermissionError(errno.EACCES, "denied")
        return orig(parent, name)
    st._open_regular = deny
    try:
        before = set_dirs(c)
        r = run(c, [1, 2], keep=keep)
    finally:
        st._open_regular = orig
    check("SET ilizibil → refuzat, niciun set nou", r.result == "refused" and set_dirs(c) == before, r.reason)
    if os.geteuid() != 0:
        n, _ = cur_set(c)
        p = os.path.join(root_of(c), n, "SET")
        os.chmod(p, 0)
        try:
            r = run(c, [1, 2], keep=keep)
        finally:
            os.chmod(p, 0o600)
        check("SET chmod 000 (non-root, real) → refuzat, niciun set nou",
              r.result == "refused" and set_dirs(c) == before, r.reason)
    # inițializare abandonată
    c = fresh()
    ab = os.path.join(root_of(c), "set-" + "a" * 32)
    os.makedirs(os.path.join(ab, ".tmp"))
    with open(os.path.join(ab, ".tmp", "SET.tmp"), "wb") as f:
        f.write(b"half")
    kept = os.path.join(root_of(c), "set-" + "b" * 32)
    os.makedirs(os.path.join(kept, ".tmp"))
    with open(os.path.join(kept, "stray"), "wb") as f:
        f.write(b"?")
    r = run(c, [1], keep=keep)
    check("set fără SET cu doar .tmp/ → șters; cu altceva → deteriorat, păstrat",
          r.result == "committed" and not os.path.exists(ab) and os.path.exists(os.path.join(kept, "stray"))
          and any("b" * 32 in x for x in r.damaged), (r.cleaned, r.damaged))
    # temporare rămase în .tmp: curățate; nume necunoscute în set: raportate, păstrate
    c = fresh()
    run(c, [1], keep=keep)
    sd = os.path.join(root_of(c), cur_set(c)[0])
    with open(os.path.join(sd, ".tmp", "left.tmp"), "wb") as f:
        f.write(b"left")
    with open(os.path.join(sd, "README"), "wb") as f:
        f.write(b"?")
    os.symlink("/etc/passwd", os.path.join(sd, ".tmp", "link"))
    r = run(c, [1, 2], keep=keep)
    check(".tmp curățat (fișierele obișnuite), symlink-ul și numele necunoscut raportate, păstrate",
          r.result == "committed" and not os.path.exists(os.path.join(sd, ".tmp", "left.tmp"))
          and os.path.islink(os.path.join(sd, ".tmp", "link")) and os.path.exists(os.path.join(sd, "README"))
          and any("README" in x for x in r.unknown), r.unknown)


class Vfs:
    def __init__(self, bavail, favail, files=1 << 20, frsize=4096):
        self.f_bavail, self.f_favail, self.f_files, self.f_frsize = bavail, favail, files, frsize


class LowOps(st.Ops):
    def __init__(self, v):
        self.v = v

    def statvfs(self, fd):
        return self.v


def admission():
    print("admiterea: spațiu și inode-uri, înaintea primei alocări")
    c = fresh()
    before = {}                      # nimic în afara fișierului de lacăt
    r = run(c, [1, 2, 3], ops=LowOps(Vfs(1 << 30, 5)))
    before = {k: v for k, v in snapshot_tree(c).items() if not k.endswith(st.LOCK_NAME)}
    check("inode-uri epuizate → refuzat, nimic creat în afară de lacăt", r.result == "refused" and "inodes" in r.reason
          and before == {} and os.listdir(root_of(c)) == [st.LOCK_NAME], r.reason)
    r = run(c, [1, 2, 3], ops=LowOps(Vfs(10, 1 << 20)))
    check("spațiu insuficient → refuzat, nimic creat", r.result == "refused" and "space" in r.reason
          and os.listdir(root_of(c)) == [st.LOCK_NAME], r.reason)
    r = run(c, [1, 2, 3], ops=LowOps(Vfs(1 << 20, 1 << 20)), reserve=1 << 32)
    check("rezerva R respectată (free − W < R) → refuzat", r.result == "refused", r.reason)
    r = run(c, [1, 2, 3], ops=LowOps(Vfs(1 << 30, 0, files=0)))
    check("f_files = 0 (fără evidența inode-urilor) → doar spațiul contează", r.result == "committed", r.reason)
    # pentru un set existent, un obiect reparat intră în W
    run(c, [1, 2, 3])
    need = []

    class Spy(st.Ops):
        def statvfs(self, fd):
            need.append(1)
            return Vfs(1 << 30, 1 << 20)
    r = run(c, [1, 2, 3], ops=Spy())
    check("rulare fără obiecte noi: admis", r.result == "committed" and need and r.objects_new == 0, r.reason)


def keep_rules():
    print("KEEP 1–3 și excepția ultimului index known-good")
    for keep in (1, 2, 3):
        c = fresh()
        for i in range(5):
            r = run(c, [i, i + 1, i + 2], keep=keep)
        complete, problems, refs = audit(c)
        check("KEEP=%d: %d indexuri, toate complete, niciun obiect nereferit" % (keep, keep),
              len(indexes(c)) == keep and not problems and set(objects_on_disk(c)) == refs
              and r.seq in complete, (indexes(c), problems))
    now = time.time()
    for label, vs, kept in (
            ("trecerea eșuată", dict(ok=False, when=now), True),
            ("trecerea întârziată (> 8 zile)", dict(ok=True, when=now - 9 * 86400), True),
            ("niciodată rulată", dict(ok=None, when=None), True),
            ("daune structurale mai noi", dict(ok=True, when=now, structural_newer=True), True),
            ("trecerea recentă reușită (N2: păstrat mereu)", dict(ok=True, when=now), True)):
        for keep in (1, 2, 3):
            c = fresh()
            r1 = run(c, [1, 2], keep=keep)
            for i in range(4):
                r = run(c, [3 + i], keep=keep,
                        verify_state=st.VerifyState(known_good=(r1.seq, r1.run_id), **vs), now=now)
            names = indexes(c)
            has = bs.index_name(r1.seq, r1.run_id) in names
            complete, problems, refs = audit(c)
            check("KEEP=%d, %s → known-good %s" % (keep, label, "păstrat" if kept else "rotit"),
                  has == kept and len(names) == keep + (1 if kept else 0) and not problems
                  and set(objects_on_disk(c)) == refs, (names, problems))


def singles():
    print("arhivele single-file")
    c = fresh()
    names = ["webterm-2026010%d-000000.wtbk" % i for i in range(1, 5)]
    for n in names:
        with open(os.path.join(root_of(c), n), "wb") as f:
            f.write(b"WTBK2" + bytes(60))
    os.mkdir(os.path.join(root_of(c), "webterm-20260109-000000.wtbk"))
    r = run(c, [1], keep=3)
    check("un index din KEEP=3 → rămân cele mai noi 2", r.deleted_singles == names[:2]
          and all(os.path.exists(os.path.join(root_of(c), n)) for n in names[2:]), r.deleted_singles)
    r = run(c, [1], keep=3)
    r = run(c, [1], keep=3)
    check("KEEP indexuri → toate single-file șterse; un director cu nume de arhivă nu e atins",
          not any(os.path.exists(os.path.join(root_of(c), n)) for n in names)
          and os.path.isdir(os.path.join(root_of(c), "webterm-20260109-000000.wtbk")), r.deleted_singles)


LOCK_HOLDER = r"""
import os, sys, time
sys.path.insert(0, sys.argv[1])
from app import backupstore as st
fd = os.open(sys.argv[2], os.O_RDONLY | os.O_DIRECTORY)
l = st.SetLock(fd, exclusive=sys.argv[3] == "x")
print("held", flush=True)
sys.stdin.readline()
"""


def hold(root, mode):
    p = subprocess.Popen([sys.executable, "-c", LOCK_HOLDER, GW, root, mode], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, text=True)
    line = p.stdout.readline()
    assert line.strip() == "held", line
    return p


def locks():
    print("lacătul setului")
    c = fresh()
    run(c, [1])
    root = root_of(c)
    lock = os.path.join(root, st.LOCK_NAME)
    st0 = os.lstat(lock)
    check("lacătul creat o dată, 0600, fișier obișnuit", oct(st0.st_mode & 0o777) == "0o600")
    p = hold(root, "x")
    try:
        before = indexes(c)
        r = run(c, [1, 2])
        check("writer / writer: lacăt ținut → refuzat, nimic publicat",
              r.result == "refused" and "holds the backup set lock" in r.reason and indexes(c) == before, r.reason)
        rfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            why = None
            try:
                st.SetLock(rfd, exclusive=False)
            except st.Refused as e:
                why = str(e)
        finally:
            os.close(rfd)
        check("writer / builder: builder-ul (partajat) refuzat cât timp writerul ține lacătul", why is not None, why)
    finally:
        p.stdin.write("\n")
        p.stdin.flush()
        p.wait()
    p = hold(root, "s")
    try:
        r = run(c, [1, 2])
        check("builder / writer: writerul refuzat cât timp un builder ține lacătul partajat",
              r.result == "refused", r.reason)
        rfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            l2 = st.SetLock(rfd, exclusive=False)
            l2.release()
            shared_ok = True
        except st.Refused:
            shared_ok = False
        finally:
            os.close(rfd)
        check("doi builderi partajați în același timp", shared_ok)
    finally:
        p.stdin.write("\n")
        p.stdin.flush()
        p.wait()
    check("lacătul nu e niciodată înlocuit (același inode după rulări)", os.lstat(lock).st_ino == st0.st_ino)
    rfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        l1 = st.SetLock(rfd, exclusive=False)
        try:
            why = None
            try:
                st.SetLock(rfd, exclusive=False)
            except st.Refused as e:
                why = str(e)
            check("o singură achiziție per proces", why is not None and "already held" in why, why)
        finally:
            l1.release()
    finally:
        os.close(rfd)
    # lacătul e un symlink → refuzat
    c = fresh()
    os.symlink("/tmp", os.path.join(root_of(c), st.LOCK_NAME))
    r = run(c, [1])
    check("lacătul = symlink → refuzat, nimic creat", r.result == "refused" and set_dirs(c) == [], r.reason)
    # rădăcină read-only fără lacăt
    c = fresh()
    rfd = os.open(root_of(c), os.O_RDONLY | os.O_DIRECTORY)
    try:
        why = None
        try:
            st.SetLock(rfd, exclusive=False)
        except st.Refused as e:
            why = str(e)
        check("builder fără fișier de lacăt → refuzat, nimic creat",
              why and "unlocked-copy" in why and os.listdir(root_of(c)) == [], why)
        l3 = st.SetLock(rfd, exclusive=False, unlocked_copy=True)
        l3.release()
        check("builder --unlocked-copy → acceptat, niciun fișier creat", os.listdir(root_of(c)) == [])
    finally:
        os.close(rfd)

    class RoOps(st.Ops):
        def create(self, dir_fd, name, label):
            raise OSError(errno.EROFS, "read-only file system")
    r = run(c, [1], ops=RoOps())
    check("writer pe o rădăcină read-only fără lacăt → refuzat, nimic creat",
          r.result == "refused" and "EROFS" in r.reason and os.listdir(root_of(c)) == [], r.reason)
    if os.geteuid() != 0:
        os.chmod(root_of(c), 0o500)
        try:
            r = run(c, [1])
        finally:
            os.chmod(root_of(c), 0o700)
        check("writer pe o rădăcină chmod 0500 (non-root, real) → refuzat, nimic creat",
              r.result == "refused" and os.listdir(root_of(c)) == [], r.reason)


def retire():
    print("--retire-set")
    c = fresh()
    run(c, [1, 2], passphrase=OTHER, evidence=st.Evidence(os.path.join(c, "health", "o.json")))
    old = set_dirs(c)[0]
    run(c, [1, 2])
    r = st.retire_set(root_of(c), PASS, cur_set(c)[1].set_id, evidence=ev(c))
    check("setul curent nu se retrage (commit recent și se deschide cu parola)", r.result == "refused"
          and ("current set" in r.reason or "committed" in r.reason), r.reason)
    r = st.retire_set(root_of(c), PASS, cur_set(c)[1].set_id, evidence=old_ev(c, cur_set(c)[1].set_id))
    check("… și fără înregistrare în host health: tot refuzat (se deschide cu parola)",
          r.result == "refused" and "opens with this passphrase" in r.reason, r.reason)
    with open(os.path.join(root_of(c), old, "objects", "stray"), "wb") as f:
        f.write(b"?")
    tree = snapshot_tree(os.path.join(root_of(c), old))
    r = st.retire_set(root_of(c), PASS, bs.parse_set_dir_name(old), evidence=old_ev(c, bs.parse_set_dir_name(old)))
    check("un nume necunoscut în set → păstrat, raportat, nimic șters",
          r.result == "refused" and snapshot_tree(os.path.join(root_of(c), old)) == tree and r.unknown, r)
    os.unlink(os.path.join(root_of(c), old, "objects", "stray"))
    r = st.retire_set(root_of(c), PASS, bs.parse_set_dir_name(old), evidence=old_ev(c, bs.parse_set_dir_name(old)))
    check("setul inactiv retras: indexuri, obiecte, SET, directoare", r.result == "ok"
          and not os.path.exists(os.path.join(root_of(c), old)) and r.deleted_indexes, r)
    complete, problems, _ = audit(c)
    check("setul curent neatins de retragere", complete and not problems, problems)
    r = st.retire_set(root_of(c), PASS, b"\x55" * 16, evidence=ev(c))
    check("un set inexistent → refuzat", r.result == "refused", r.reason)


def set_gc_cases():
    print("set_gc")
    c = fresh()
    run(c, [1, 2])
    # o rulare care a publicat obiecte și a murit înaintea indexului
    try:
        run(c, [1, 2, 3, 4], ops=Fault("create:index-tmp", 1, "crash"))
    except Crash:
        pass
    try:
        run(c, [1, 2, 5], ops=Fault("link:index", 1, "crash"))
    except Crash:
        pass
    sd = os.path.join(root_of(c), cur_set(c)[0])
    left = os.listdir(os.path.join(sd, ".tmp"))
    r = st.set_gc(root_of(c), PASS, keep=2, installation=b"\x03" * 16, evidence=ev(c))
    check("set_gc: alt id de instalație → refuzat", r.result == "refused" and "another installation" in r.reason, r)
    r = st.set_gc(root_of(c), PASS, keep=2, installation=INST, evidence=ev(c))
    complete, problems, refs = audit(c)
    check("set_gc: obiectul rulării moarte șters, .tmp curățat, fără rotație, fără commit",
          r.result == "ok" and r.gc == "ok" and r.deleted_objects == 1 and left
          and not os.listdir(os.path.join(sd, ".tmp")) and set(objects_on_disk(c)) == refs and not problems
          and len(indexes(c)) == 1, (r.gc, r.deleted_objects, left, r.reason))
    c = fresh()
    r = st.set_gc(root_of(c), PASS, keep=2, installation=INST, evidence=ev(c))
    check("set_gc fără set → nimic de făcut", r.result == "ok" and "no backup set" in r.reason, r)


def source_checks():
    print("sursa: răspunsuri greșite → refuz înainte de orice scriere")

    class BadDigest(Source):
        def start(self, set_id, run_id):
            i = super().start(set_id, run_id)
            i["external_digest"] = bytes(32)
            return i

    class Unordered(Source):
        def objects(self, after, limit):
            items, more = super().objects(after, limit)
            return list(reversed(items)), more

    class ShortCore(Source):
        def read(self, off, n):
            return super().read(off, n)[:-1] if off == 0 else b""

    class ChangedObj(Source):
        def object(self, g, off, n):
            b = super().object(g, off, n)
            return b[:-1] + b"?" if b else b
    for cls, what in ((BadDigest, "external_digest greșit"), (Unordered, "listă în altă ordine")):
        c = fresh()
        r = run(c, [1, 2, 3], source=cls([1, 2, 3]))
        check("%s → refuzat, nimic creat" % what, r.result == "refused" and set_dirs(c) == [], r.reason)
    for cls, what in ((ShortCore, "nucleu scurt"), (ChangedObj, "obiect schimbat (SHA-256)")):
        c = fresh()
        run(c, [1])
        before = indexes(c)
        s = cls([1, 2])
        r = run(c, [1, 2], source=s)
        complete, problems, _ = audit(c)
        check("%s → refuzat, niciun index nou, snapshot eliberat" % what,
              r.result == "refused" and indexes(c) == before and s.released == 1 and not problems, r.reason)
    # mai multe pagini (> 256 obiecte) și setul nou complet
    c = fresh()
    r = run(c, list(range(300)), keep=1)
    complete, problems, refs = audit(c)
    check("300 de obiecte (2 pagini): commit, toate complete", r.result == "committed" and r.objects_new == 300
          and not problems and len(refs) == 300, r.reason)
    r = run(c, list(range(300)), keep=1)
    check("rularea următoare reutilizează tot (0 obiecte noi)", r.objects_new == 0 and r.objects_reused == 300, r)
    n, _ = cur_set(c)
    modes = {oct(os.lstat(os.path.join(root_of(c), n, x)).st_mode & 0o777) for x in ("SET", indexes(c)[0])}
    dmode = oct(os.lstat(os.path.join(root_of(c), n)).st_mode & 0o777)
    check("fișiere 0600, directoare 0700 (umask-ul nu le lărgește)", modes == {"0o600"} and dmode == "0o700",
          (modes, dmode))


def l1_any_exception():
    print("orice excepție înaintea link-ului = refuz (review faza 2, L1)")

    class StartBoom(Source):
        def start(self, *a):
            raise RuntimeError("socket protocol error")

    class ObjectBoom(Source):
        def object(self, *a):
            raise RuntimeError("socket protocol error")
    for cls in (StartBoom, ObjectBoom):
        c = fresh()
        run(c, [1])
        before = indexes(c)
        src = cls([1, 2])
        try:
            r = run(c, [1, 2], source=src)
            res = (r.result, r.reason)
        except Exception as e:  # noqa: BLE001
            res = ("raised", type(e).__name__)
        check("sursa aruncă RuntimeError în %s → refuzat, snapshot eliberat, niciun index nou" % cls.__name__,
              res[0] == "refused" and src.released == 1 and indexes(c) == before, res)
    c = fresh()
    for root, what in ((os.path.join(c, "missing"), "lipsă"), (None, "symlink")):
        if root is None:
            root = os.path.join(c, "link")
            os.symlink(root_of(c), root)
        try:
            r = st.write_run(root, PASS, Source([1]), keep=2, evidence=ev(c), reserve=0)
            res = r.result
        except Exception as e:  # noqa: BLE001
            res = "raised " + type(e).__name__
        check("rădăcina %s → refuzat (nu o excepție)" % what, res == "refused", res)


class Hang(BaseException):
    pass


def _alarm(sec):
    import signal

    def h(*a):
        raise Hang()
    signal.signal(signal.SIGALRM, h)
    signal.alarm(sec)


def m5_fifo():
    print("FIFO în loc de index / SET / lacăt / obiect: refuzat imediat (review faza 2, M5)")
    import signal
    cases = []
    c = fresh()
    run(c, [1])
    sd = os.path.join(root_of(c), cur_set(c)[0])
    os.mkfifo(os.path.join(sd, bs.index_name(5, b"\xab" * 16)))
    cases.append(("index", c, lambda r: r.result == "committed" and r.doubts and not r.deleted_indexes))
    c = fresh()
    run(c, [1])
    os.unlink(os.path.join(root_of(c), st.LOCK_NAME))
    os.mkfifo(os.path.join(root_of(c), st.LOCK_NAME))
    cases.append(("lacăt", c, lambda r: r.result == "refused"))
    c = fresh()
    run(c, [1])
    os.unlink(os.path.join(root_of(c), set_dirs(c)[0], "SET"))
    os.mkfifo(os.path.join(root_of(c), set_dirs(c)[0], "SET"))
    cases.append(("SET", c, lambda r: r.result == "committed" and r.damaged and r.new_set))
    c = fresh()
    run(c, [1])
    sd = os.path.join(root_of(c), cur_set(c)[0])
    p = os.path.join(sd, "objects", bs.object_shard(gen(1)), bs.object_name(gen(1), hashlib.sha256(gen_bytes(1)).digest()))
    os.unlink(p)
    os.mkfifo(p)
    cases.append(("obiect", c, lambda r: r.result == "refused"))
    for what, c, good in cases:
        _alarm(10)
        try:
            r = run(c, [1, 2])
            res = good(r), (r.result, r.reason, r.doubts)
        except Hang:
            res = False, "hung on open()"
        finally:
            signal.alarm(0)
        check("FIFO ca %s → fără blocare, %s" % (what, res[1]), res[0], res[1])


def h1_known_good_missing():
    print("known-good lipsă sau alt run_id → îndoială fixată (review faza 2, H1)")
    now = time.time()
    for what, mutate in (("lipsă", "unlink"), ("alt run_id", "rename")):
        c = fresh()
        for g in ([1], [1, 2], [2, 3], [3, 4]):
            run(c, g, keep=4)
        names = indexes(c)
        seq, rid = bs.parse_index_name(names[0])
        sd = os.path.join(root_of(c), cur_set(c)[0])
        if mutate == "unlink":
            os.unlink(os.path.join(sd, names[0]))
        else:
            os.rename(os.path.join(sd, names[0]), os.path.join(sd, bs.index_name(seq, b"\x66" * 16)))
        before = indexes(c)
        objs = set(objects_on_disk(c))
        vs = st.VerifyState(ok=False, when=now, known_good=(seq, rid), structural_newer=True)
        r = run(c, [4, 5], keep=2, verify_state=vs, now=now)
        check("known-good %s → îndoială, nicio rotație, niciun GC" % what,
              r.result == "committed" and any("known-good" in d for d in r.doubts) and not r.deleted_indexes
              and set(before) <= set(indexes(c)) and objs <= set(objects_on_disk(c)), (r.doubts, r.deleted_indexes))
        for g in ([5], [6], [7]):
            r = run(c, g, keep=2, verify_state=vs, now=now)
        check("  … nu se stinge singură (rulări ulterioare, seq-ul lui mult sub fereastră)",
              any("known-good" in d for d in r.doubts) and not r.deleted_indexes, r.doubts)
        r = run(c, [8], keep=2, verify_state=vs, now=now, accept_loss=(seq,))
        check("  … doar --accept-loss %d o stinge" % seq,
              not r.doubts and r.retention == "ok" and r.gc == "ok", (r.doubts, r.cleared_doubts))
    # N2: known-good-ul e păstrat mereu, deci lipsa lui e o pierdere reală, chiar după o trecere reușită
    c = fresh()
    for g in ([1], [2], [3]):
        run(c, g, keep=2)
    vs = st.VerifyState(ok=True, when=now, known_good=(1, b"\x01" * 16))
    r = run(c, [4], keep=2, verify_state=vs, now=now)
    check("trecere recentă reușită, known-good inexistent pe disc → îndoială (N2: e păstrat mereu)",
          any("known-good" in d for d in r.doubts) and not r.deleted_indexes, r.doubts)


def m1_strict_clearing():
    print("stingerea îndoielii: strictă (review faza 2, M1)")
    # toate indexurile pierdute, KEEP=2: dovada host health → îndoială fixată
    c = fresh()
    for g in ([1, 2], [2, 3], [3, 4]):
        run(c, g, keep=3)
    sd = os.path.join(root_of(c), cur_set(c)[0])
    for n in indexes(c):
        os.unlink(os.path.join(sd, n))
    objs = set(objects_on_disk(c))
    r = run(c, [9], keep=2)
    check("toate indexurile pierdute (host health are seq 3) → îndoială, niciun obiect șters",
          r.doubts and r.deleted_objects == 0 and objs <= set(objects_on_disk(c)), (r.doubts, r.deleted_objects))
    # KEEP=1, cel mai nou pierdut
    c = fresh()
    for g in ([1, 2], [2, 3]):
        run(c, g, keep=2)
    sd = os.path.join(root_of(c), cur_set(c)[0])
    os.unlink(os.path.join(sd, indexes(c)[-1]))
    r = run(c, [9], keep=1)
    check("KEEP=1, cel mai nou pierdut → îndoială, nimic șters", r.doubts and not r.deleted_indexes
          and r.deleted_objects == 0, (r.doubts, r.deleted_indexes))
    # KEEP=2, cel din mijloc pierdut: îndoială în rularea care îl descoperă
    c = fresh()
    for g in ([1, 2], [2, 3], [3, 4]):
        run(c, g, keep=3)
    names = indexes(c)
    sd = os.path.join(root_of(c), cur_set(c)[0])
    os.unlink(os.path.join(sd, names[1]))
    r = run(c, [4, 5], keep=2)
    check("KEEP=2, cel din mijloc pierdut → îndoială în rularea care îl descoperă",
          any("seq 2" in d for d in r.doubts) and not r.deleted_indexes, r.doubts)
    r = run(c, [5, 6], keep=2)
    check("  … și la rularea următoare (N1: durabilă până la --accept-loss)",
          any("seq 2" in d for d in r.doubts) and not r.deleted_indexes, r.doubts)
    r = run(c, [6], keep=2, accept_loss=(2,))
    check("  … --accept-loss 2: stinsă și raportată", not r.doubts and r.retention == "ok"
          and any("seq 2" in d and "acknowledged" in d for d in r.cleared_doubts), (r.doubts, r.cleared_doubts))
    # dovada host health nu se stinge singură
    c = fresh()
    for g in ([1], [2], [3]):
        run(c, g, keep=2)
    n, sk = cur_set(c)
    ev(c).record(sk.set_id, 1, b"\x09" * 16)
    r = run(c, [4], keep=2)
    check("host health: seq 1 (rotit demult) ca ultimul commit, sub fereastră → tot îndoială (doar accept_loss)",
          any("host health" in d for d in r.doubts) and not r.deleted_indexes, r.doubts)


def m2_durable_before_link():
    print("înaintea link-ului indexului: obiectele reutilizate și directoarele lor fsync-uite (review faza 2, M2)")
    c = fresh()
    run(c, [1, 2, 0x101])
    rec = Rec()
    r = run(c, [1, 2, 0x101], ops=rec)
    seen = rec.seen
    li = seen.index("link:index")
    before = seen[:li]
    check("rulare doar cu reutilizare: fsync pe fiecare obiect, pe fiecare shard, objects/, set, rădăcină",
          r.objects_reused == 3 and before.count("fsync:reused") == 3 and before.count("fsync:shard-durable") == 2
          and "fsync:objects-durable" in before and "fsync:set-durable" in before and "fsync:root-durable" in before,
          [x for x in before if x.startswith("fsync")])
    c = fresh()
    run(c, [1])
    r = run(c, [1, 2], ops=Fault("fsync:object-shard", 1, "eio"))
    rec = Rec()
    r2 = run(c, [1, 2], ops=rec)
    before = rec.seen[:rec.seen.index("link:index")]
    check("după un EIO la fsync-ul shard-ului: rularea următoare reutilizează obiectul și îl face durabil",
          r.result == "refused" and r2.result == "committed" and r2.objects_reused == 2
          and before.count("fsync:reused") == 2 and "fsync:shard-durable" in before, (r2.result, before))


def m3_singles_count():
    print("arhivele single-file: numărate doar indexurile lizibile, doar arhivele noastre (review faza 2, M3)")
    c = fresh()
    names = ["webterm-2026010%d-000000.wtbk" % i for i in (1, 2)]
    for n in names:
        with open(os.path.join(root_of(c), n), "wb") as f:
            f.write(b"WTBK2" + b"\0" * 60)
    run(c, [1], keep=3)
    sd = os.path.join(root_of(c), cur_set(c)[0])
    with open(os.path.join(sd, "idx-notes.txt"), "wb") as f:
        f.write(b"x")
    r = run(c, [1, 2], keep=4)
    left = [n for n in names if os.path.exists(os.path.join(root_of(c), n))]
    check("2 indexuri lizibile + un nume idx-… necunoscut, KEEP=4 → rămân KEEP − 2 = 2 single-file",
          len(left) == 2, (left, r.deleted_singles, r.doubts))
    c = fresh()
    planted = {"webterm-20250101-000000.wtbk": b"not an archive", "webterm-20250102-000000.tar.gz": b"PK\x03\x04",
               "webterm-20250103-000000.tar.gz.enc": b"plain text"}
    good = {"webterm-20250104-000000.wtbk": b"WTBK1" + b"\0" * 40, "webterm-20250105-000000.tar.gz": b"\x1f\x8b\x08",
            "webterm-20250106-000000.tar.gz.enc": b"Salted__" + b"\0" * 8}
    for n, b in list(planted.items()) + list(good.items()):
        with open(os.path.join(root_of(c), n), "wb") as f:
            f.write(b)
    if os.geteuid() == 0:
        n = "webterm-20250107-000000.wtbk"
        with open(os.path.join(root_of(c), n), "wb") as f:
            f.write(b"WTBK2" + b"\0" * 60)
        os.chown(os.path.join(root_of(c), n), 12345, 12345)
        planted[n] = b""
    for g in ([1], [1], [1]):
        r = run(c, g, keep=2)
    check("nume de arhivă cu antet străin sau alt proprietar → nici numărate, nici șterse; ale noastre șterse",
          all(os.path.exists(os.path.join(root_of(c), n)) for n in planted)
          and not any(os.path.exists(os.path.join(root_of(c), n)) for n in good)
          and all(any(n in u for u in r.unknown) for n in planted), (r.deleted_singles, r.unknown))


def m4_retire_many():
    print("retire_set cu 17 seturi și cu două seturi care se deschid; scriitorul nu face al 17-lea (review faza 2, M4)")
    c = fresh()
    for i in range(16):
        sid = bytes([0x30 + i]) * 16
        d = os.path.join(root_of(c), bs.set_dir_name(sid))
        os.makedirs(d)
        blob, _ = bs.make_set(OTHER + str(i), set_id=sid, installation_id=INST, created=0)
        with open(os.path.join(d, "SET"), "wb") as f:
            f.write(blob)
    r = run(c, [1])
    check("16 seturi inactive → scriitorul refuză al 17-lea, cu „retire”", r.result == "refused"
          and "retire" in r.reason and len(set_dirs(c)) == 16, r.reason)
    d = os.path.join(root_of(c), bs.set_dir_name(b"\x77" * 16))
    os.makedirs(d)
    blob, _ = bs.make_set(OTHER, set_id=b"\x77" * 16, installation_id=INST, created=0)
    with open(os.path.join(d, "SET"), "wb") as f:
        f.write(blob)
    KDF_CALLS[0] = 0
    r = st.retire_set(root_of(c), PASS, b"\x30" * 16, evidence=old_ev(c, b"\x30" * 16))
    check("17 seturi → retire_set merge (un singur KDF: doar SET-ul țintei)",
          r.result == "ok" and len(set_dirs(c)) == 16 and KDF_CALLS[0] == 1, (r.reason, KDF_CALLS[0]))
    # două seturi care se deschid cu aceeași parolă
    c = fresh()
    run(c, [1])
    a = set_dirs(c)[0]
    os.rename(os.path.join(root_of(c), a), os.path.join(root_of(c), "x"))
    run(c, [1], evidence=st.Evidence(os.path.join(c, "health", "e2.json")))
    os.rename(os.path.join(root_of(c), "x"), os.path.join(root_of(c), a))
    r = st.retire_set(root_of(c), PASS, bs.parse_set_dir_name(a), evidence=old_ev(c, bs.parse_set_dir_name(a)))
    check("două seturi care se deschid: fără force → refuzat (ținta se deschide cu parola)",
          r.result == "refused" and "opens with this passphrase" in r.reason, r.reason)
    r = st.retire_set(root_of(c), PASS, bs.parse_set_dir_name(a), evidence=ev(c), force_opens=True,
                      force_recent=True)
    check("… cu force → retras; scriitorul merge din nou", r.result == "ok" and run(c, [1, 2]).result == "committed",
          r.reason)


def l2_retire_recent():
    print("retire_set: un set cu commit recent în host health cere force (review faza 2, L2)")
    now = time.time()
    c = fresh()
    other_ev = st.Evidence(os.path.join(c, "health", "o.json"))
    run(c, [1], passphrase=OTHER, evidence=other_ev)
    old = set_dirs(c)[0]
    sid = bs.parse_set_dir_name(old)
    run(c, [1])
    r = st.retire_set(root_of(c), PASS, sid, evidence=other_ev, now=now)
    check("set inactiv cu commit acum 0 zile în host health → refuzat fără force",
          r.result == "refused" and "committed" in r.reason and os.path.exists(os.path.join(root_of(c), old)), r.reason)
    r = st.retire_set(root_of(c), PASS, sid, evidence=other_ev, now=now + 31 * 86400)
    check("… același commit acum 31 de zile → retras", r.result == "ok" and not os.path.exists(os.path.join(root_of(c), old)),
          r.reason)
    try:
        st.retire_set(root_of(c), PASS, sid)
        res = "no error"
    except TypeError:
        res = "TypeError"
    check("evidence e un argument obligatoriu", res == "TypeError", res)


def l3_set_gc_moves_indexes():
    print("set_gc --accept-loss: indexurile ilizibile / necunoscute recunoscute merg în .bad (review faza 2, L3)")
    c = fresh()
    for g in ([1, 2], [2, 3], [3, 4]):
        run(c, g, keep=3)
    names = indexes(c)
    sd = os.path.join(root_of(c), cur_set(c)[0])
    with open(os.path.join(sd, names[1]), "r+b") as f:
        f.seek(100)
        b = f.read(1)
        f.seek(100)
        f.write(bytes([b[0] ^ 1]))
    with open(os.path.join(sd, "idx-notes.txt"), "wb") as f:
        f.write(b"x")
    r = run(c, [4], keep=3)
    check("indexul 2 ilizibil în fereastră → îndoială", r.doubts and not r.deleted_indexes, r.doubts)
    r = st.set_gc(root_of(c), PASS, keep=2, installation=INST, evidence=ev(c), accept_loss=(2,), accept_names=("idx-notes.txt",))
    bad = bad_entries(c)
    check("set_gc: indexul 2 și idx-notes.txt mutate în objects/.bad (păstrate, nu șterse)",
          r.result == "ok" and not os.path.exists(os.path.join(sd, names[1]))
          and not os.path.exists(os.path.join(sd, "idx-notes.txt"))
          and any(x.startswith(names[1] + ".") for x in bad) and any(x.startswith("idx-notes.txt.") for x in bad),
          (r.reason, bad, r.moved_indexes))
    r = run(c, [5], keep=3)
    check("… rularea următoare: fără îndoiala lor (golul 2 e sub interval / recunoscut), GC nu le atinge",
          not any("unreadable" in d for d in r.doubts) and len([x for x in bad_entries(c) if x.startswith("idx")]) == 2,
          (r.doubts, bad_entries(c)))
    r = st.set_gc(root_of(c), PASS, keep=2, installation=INST, evidence=ev(c), accept_loss=(5,))
    check("set_gc nu mută niciodată un index lizibil, nici pe cel mai nou",
          not r.moved_indexes and len(indexes(c)) >= 2, r.moved_indexes)
    n = cur_set(c)[0]
    r = st.retire_set(root_of(c), OTHER, bs.parse_set_dir_name(n), evidence=old_ev(c, bs.parse_set_dir_name(n)))
    check("retire_set acceptă indexurile din .bad (parte din layout)", r.result == "ok", (r.reason, r.unknown))


def l4_memory():
    print("retenția ține doar directoarele indexurilor păstrate (review faza 2, L4)")
    import tracemalloc
    c = fresh()
    run(c, [1], keep=1)
    n, sk = cur_set(c)
    sd = os.path.join(root_of(c), n)
    for x in indexes(c):
        os.unlink(os.path.join(sd, x))
    ev_path = ev(c).path
    os.unlink(ev_path)
    count = 60000
    sha = hashlib.sha256(b"").digest()
    for seq in range(1, 9):
        d = bs.Directory(set_id=sk.set_id, run_id=bytes([seq]) * 16, seq=seq, created=0, wts_len=3,
                         entries=((i.to_bytes(16, "big"), sha, 0) for i in range(count)))
        with open(os.path.join(sd, bs.index_name(seq, bytes([seq]) * 16)), "wb") as f:
            w = bs.IndexWriter(f, PASS, d, unpacked_len=0, wts_sha256=hashlib.sha256(b"abc").digest())
            w.write(b"abc")
            w.close()
    raw = 56 * count
    tracemalloc.start()
    r = run(c, [1], keep=1)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    check("8 indexuri × %d intrări, KEEP=1: vârf < 3 directoare + 6 MiB (%d MiB)" % (count, peak >> 20),
          r.result == "committed" and len(r.deleted_indexes) == 8 and peak < 3 * raw + (6 << 20),
          (r.result, r.reason, r.doubts, peak >> 20))


def _replace_lock(root):
    lock = os.path.join(root, st.LOCK_NAME)
    os.rename(lock, lock + ".old")
    with open(lock, "wb"):
        pass


def l5_lock_recheck():
    print("lacătul reverificat înaintea fazelor distructive (review faza 2, L5)")

    class Swap(st.Ops):
        def __init__(self, root, at):
            self.root, self.at, self.done = root, at, False

        def point(self, label):
            if label == self.at and not self.done:
                self.done = True
                _replace_lock(self.root)
    c = fresh()
    for g in ([1], [2], [3]):
        run(c, g, keep=2)
    before = indexes(c)
    objs = set(objects_on_disk(c))
    r = run(c, [4], keep=2, ops=Swap(root_of(c), "fsync:index-dir"))
    check("lacăt înlocuit după commit → tot committed; rotație și GC sărite (lock lost), nimic șters (N4)",
          r.result == "committed" and "lock" in r.retention and "lock" in r.gc
          and not r.deleted_indexes and r.deleted_objects == 0
          and set(before) <= set(indexes(c)) and objs <= set(objects_on_disk(c)), (r.result, r.reason, r.retention, r.gc))
    os.unlink(os.path.join(root_of(c), st.LOCK_NAME + ".old"))

    class SwapAtStart(Source):
        def start(self, set_id, run_id):
            _replace_lock(self.root)
            return super().start(set_id, run_id)
    c = fresh()
    run(c, [1])
    sd = os.path.join(root_of(c), cur_set(c)[0])
    with open(os.path.join(sd, ".tmp", "left.tmp"), "wb") as f:
        f.write(b"x")
    src = SwapAtStart([1, 2])
    src.root = root_of(c)
    r = run(c, [1, 2], source=src)
    check("lacăt înlocuit înaintea curățeniei → refuzat, nimic șters",
          r.result == "refused" and "lock" in r.reason and os.path.exists(os.path.join(sd, ".tmp", "left.tmp")),
          (r.result, r.reason))


def l6_contract():
    print("contractul sursei: deadline_ms mărginit, termenul scriitorului, proprietarul setului (review faza 2, L6)")
    for bad in (0, -1, 600001, 10 ** 12, "600000", None, True):
        class D(Source):
            def start(self, set_id, run_id, _b=bad):
                i = super().start(set_id, run_id)
                i["deadline_ms"] = _b
                return i
        c = fresh()
        r = run(c, [1], source=D([1]))
        check("deadline_ms = %r → refuzat" % (bad,), r.result == "refused" and "deadline_ms" in r.reason, r.reason)

    class Slow(Source):
        def start(self, set_id, run_id):
            i = super().start(set_id, run_id)
            i["deadline_ms"] = 150
            return i

        def object(self, g, off, n):
            time.sleep(0.06)
            return super().object(g, off, n)
    c = fresh()
    run(c, [1])
    before = indexes(c)
    s_ = Slow([1, 2, 3, 4, 5, 6])
    r = run(c, [1, 2, 3, 4, 5, 6], source=s_)
    check("termenul trece în timpul obiectelor → refuzat, niciun index nou, snapshot eliberat",
          r.result == "refused" and "deadline" in r.reason and indexes(c) == before and s_.released == 1, r.reason)
    if os.geteuid() == 0:
        c = fresh()
        run(c, [1])
        sd = os.path.join(root_of(c), cur_set(c)[0])
        os.chown(sd, 12345, 12345)
        before = indexes(c)
        r = run(c, [1, 2])
        check("setul curent are alt proprietar → refuzat cu set-owner, nimic scris",
              r.result == "refused" and "set-owner" in r.reason and indexes(c) == before, r.reason)


def n1_durable_loss():
    print("pierderea e durabilă peste nopți: podeaua și seq-urile pierdute din host health (re-review N1)")
    for keep in (1, 2, 3):
        c = fresh()
        for g in ([1, 2], [2, 3], [3, 4]):
            run(c, g, keep=3)
        sd = os.path.join(root_of(c), cur_set(c)[0])
        for n in indexes(c):
            os.unlink(os.path.join(sd, n))
        objs = set(objects_on_disk(c))
        rs = [run(c, [9 + k], keep=keep) for k in range(4)]
        check("KEEP=%d, toate indexurile pierdute: 4 nopți la rând îndoială, niciun obiect vechi șters" % keep,
              all(r.result == "committed" and r.doubts and r.gc == "skipped: doubt" and not r.deleted_indexes
                  for r in rs) and objs <= set(objects_on_disk(c)), [(r.doubts, r.deleted_objects) for r in rs])
        r = run(c, [13], keep=keep, accept_loss=(1, 2, 3))
        check("  … --accept-loss 1 2 3 → reia (rotație, GC)", not r.doubts and r.gc == "ok" and len(indexes(c)) == keep,
              (r.doubts, indexes(c)))
    # evidența versiunea 1 (listă) se citește încă
    c = fresh()
    run(c, [1])
    n, sk = cur_set(c)
    import json
    with open(ev(c).path, "w") as f:
        json.dump({sk.set_id.hex(): [1, indexes(c)[0][17:49], time.time()]}, f)
    r = run(c, [1, 2])
    check("evidență v1 ([seq, run, when]) citită: commit, podeaua scrisă în v2", r.result == "committed"
          and not r.doubts and ev(c).state(sk.set_id)[0] == 1, (r.reason, r.doubts))


def n2_known_good_nights():
    print("known-good păstrat mereu: nicio îndoială când trecerea devine întârziată (re-review N2)")
    for keep in (1, 2, 3):
        c = fresh()
        r1 = run(c, [1], keep=keep)
        now = time.time()
        vs = st.VerifyState(ok=True, when=now, known_good=(r1.seq, r1.run_id))
        kg = bs.index_name(r1.seq, r1.run_id)
        res = []
        for k in range(4):          # zilele 0–3: trecere recentă, rotație normală
            r = run(c, [1, 2 + k], keep=keep, verify_state=vs, now=now + k * 86400)
            res.append((r.result, r.doubts, r.retention))
        for k in range(4, 8):       # ziua 9+: trecere întârziată, apoi una eșuată
            v2 = vs if k < 6 else st.VerifyState(ok=False, when=now + 9 * 86400, known_good=(r1.seq, r1.run_id))
            r = run(c, [1, 2 + k], keep=keep, verify_state=v2, now=now + 9 * 86400 + k)
            res.append((r.result, r.doubts, r.retention))
        complete, problems, refs = audit(c)
        check("KEEP=%d: 8 nopți (recent, întârziat, eșuat) → fără îndoială, rotație ok, known-good + %d indexuri"
              % (keep, keep),
              all(x[0] == "committed" and not x[1] and x[2] == "ok" for x in res) and kg in indexes(c)
              and len(indexes(c)) == keep + 1 and not problems and set(objects_on_disk(c)) == refs, res[-3:])


def l2_force_flags():
    print("retire_set: force_opens și force_recent separate; fără înregistrare, amândouă (re-review L2)")
    now = time.time()
    c = fresh()
    run(c, [1])
    sid = cur_set(c)[1].set_id
    r = st.retire_set(root_of(c), PASS, sid, evidence=ev(c), force_opens=True, now=now)
    check("setul se deschide + commit recent: doar force_opens → refuzat (recent)",
          r.result == "refused" and "committed" in r.reason, r.reason)
    r = st.retire_set(root_of(c), PASS, sid, evidence=ev(c), force_recent=True, now=now)
    check("… doar force_recent → refuzat (se deschide)", r.result == "refused" and "opens" in r.reason, r.reason)
    try:
        st.retire_set(root_of(c), PASS, sid, evidence=ev(c), force=True)
        res = "accepted"
    except TypeError:
        res = "TypeError"
    check("vechiul `force` unic nu mai există", res == "TypeError", res)
    # un set inactiv fără nicio înregistrare în host health: cere ambele steaguri
    c = fresh()
    run(c, [1], passphrase=OTHER, evidence=st.Evidence(os.path.join(c, "health", "o.json")))
    old = bs.parse_set_dir_name(set_dirs(c)[0])
    empty = st.Evidence(os.path.join(c, "health", "none.json"))
    r1 = st.retire_set(root_of(c), PASS, old, evidence=empty)
    r2 = st.retire_set(root_of(c), PASS, old, evidence=empty, force_recent=True)
    r3 = st.retire_set(root_of(c), PASS, old, evidence=empty, force_opens=True, force_recent=True)
    check("fără înregistrare în host health: refuzat, refuzat cu un steag, retras cu amândouă",
          r1.result == "refused" and r2.result == "refused" and r3.result == "ok", (r1.reason, r2.reason, r3.reason))


def l4_move_no_dirs():
    print("set_gc: trecerea de mutare nu păstrează directoare (re-review L4)")
    c = fresh()
    for g in ([1], [2], [3]):
        run(c, g, keep=3)
    calls = []
    orig = st._read_roots

    def spy(set_fd, passphrase, sk, idx, keep_dirs=None):
        orig(set_fd, passphrase, sk, idx, keep_dirs)
        calls.append(sum(1 for i in idx if i.directory is not None))
    st._read_roots = spy
    try:
        r = st.set_gc(root_of(c), PASS, keep=2, installation=INST, evidence=ev(c), accept_loss=(1,))
    finally:
        st._read_roots = orig
    check("prima citire (mutarea) nu ține niciun director; GC-ul le ține pe cele păstrate",
          r.result == "ok" and len(calls) == 2 and calls[0] == 0 and calls[1] == 3, calls)


def n5_window_needs_name():
    print("--accept-loss pentru un index ilizibil din fereastra KEEP cere numele lui (re-review N5)")
    c = fresh()
    for g in ([1], [2], [3]):
        run(c, g, keep=3)
    names = indexes(c)
    sd = os.path.join(root_of(c), cur_set(c)[0])
    with open(os.path.join(sd, names[1]), "r+b") as f:
        f.seek(100)
        b = f.read(1)
        f.seek(100)
        f.write(bytes([b[0] ^ 1]))
    r = run(c, [4], keep=3, accept_loss=(2,))
    check("write_run: accept_loss 2 singur, indexul 2 în fereastră → tot îndoială",
          any("unreadable" in d for d in r.doubts) and not r.deleted_indexes, r.doubts)
    r = st.set_gc(root_of(c), PASS, keep=3, installation=INST, evidence=ev(c), accept_loss=(2,))
    check("set_gc: accept_loss 2 singur, în fereastră → nemutat", not r.moved_indexes
          and os.path.exists(os.path.join(sd, names[1])), r.moved_indexes)
    r = run(c, [5], keep=3, accept_loss=(2,), accept_names=(names[1],))
    check("write_run: accept_loss 2 + numele lui → stinsă", not any("unreadable" in d for d in r.doubts),
          r.doubts)
    c2 = fresh()
    for g in ([1], [2], [3]):
        run(c2, g, keep=3)
    n2 = indexes(c2)
    sd2 = os.path.join(root_of(c2), cur_set(c2)[0])
    with open(os.path.join(sd2, n2[1]), "r+b") as f:
        f.seek(100)
        b = f.read(1)
        f.seek(100)
        f.write(bytes([b[0] ^ 1]))
    r = st.set_gc(root_of(c2), PASS, keep=3, installation=INST, evidence=ev(c2), accept_loss=(2,), accept_names=(n2[1],))
    check("set_gc: accept_loss 2 + numele lui → mutat în .bad", r.moved_indexes == [n2[1]], (r.reason, r.moved_indexes))


def a_floor_monotone():
    print("podeaua nu coboară niciodată; KEEP mărit nu creează îndoieli (round 2, A)")
    for kg_on in (True, False):
        c = fresh()
        r1 = run(c, [1], keep=2)
        vs = st.VerifyState(ok=True, when=time.time(), known_good=(r1.seq, r1.run_id)) if kg_on else None
        for k in range(5):
            run(c, [1, 2 + k], keep=2, verify_state=vs)
        floor0 = ev(c).state(r1.set_id)[0]
        res = []
        for k, keep in enumerate((4, 4, 5, 3, 1, 2)):
            r = run(c, [1, 9 + k], keep=keep, verify_state=vs)
            res.append((keep, r.result, r.doubts[:2], r.retention))
        floors = [floor0, ev(c).state(r1.set_id)[0]]
        check("KEEP 2 → 4, 5, 3, 1, 2 peste 6 nopți (known-good %s) → fără îndoieli, podeaua nu coboară"
              % ("da" if kg_on else "nu"),
              all(x[1] == "committed" and not x[2] and x[3] == "ok" for x in res) and floors[1] >= floors[0],
              (res, floors))


def a_floor_kg_in_window():
    print("known-good-ul în fereastra KEEP (trecerea săptămânală îl mută pe cel mai nou): podeaua = fereastra (faza 5)")
    c = fresh()
    vs = None
    res = []
    for k in range(6):
        r = run(c, [1, 2 + k], keep=2, verify_state=vs)
        res.append((r.seq, r.result, r.doubts[:2], r.retention, ev(c).state(r.set_id)[0]))
        vs = st.VerifyState(ok=True, when=time.time(), known_good=(r.seq, r.run_id))
    left = sorted(bs.parse_index_name(n)[0] for n in indexes(c))
    check("6 nopți, KEEP=2, known-good = cel mai nou index → fără îndoieli; podeaua = cel mai vechi index rămas",
          all(x[1] == "committed" and not x[2] and x[3] == "ok" for x in res) and res[-1][4] == left[0], (res, left))


def p5_fd_bounded():
    print("descriptorii nu cresc cu numărul de obiecte noi (faza 5, e2e real: EMFILE la 602 obiecte)")
    import resource
    c = fresh()
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    used = len(os.listdir("/proc/self/fd"))
    resource.setrlimit(resource.RLIMIT_NOFILE, (used + 48, hard))
    out = os.path.join(c, "bundle-out")
    os.makedirs(out)
    try:
        r = run(c, list(range(1, 301)), keep=2)
        r2 = run(c, list(range(1, 302)), keep=1)
        sn, names = st.committed_indexes(root_of(c), PASS)
        b = st.build_bundle(root_of(c), PASS, sn, names[0], out, reserve=0)
        g = st.set_gc(root_of(c), PASS, keep=1, installation=INST, evidence=ev(c))
    except OSError as e:
        r = r2 = b = g = e
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
    check("300 de obiecte noi cu ~48 de descriptori liberi → commit", getattr(r, "result", None) == "committed"
          and r.objects_new == 300, getattr(r, "reason", r))
    check("… a doua rulare (300 reutilizate, rotație, GC) și bundle-ul, cu aceeași limită",
          getattr(r2, "result", None) == "committed" and r2.objects_reused == 300 and r2.gc == "ok"
          and isinstance(b, dict) and getattr(g, "gc", None) == "ok", (getattr(r2, "reason", r2), b, getattr(g, "reason", g)))


def b_bounded_seqs():
    print("intervalul de seq mărginit; un nume ilizibil nu mută seq-ul (round 2, B)")
    for q in (200000, 900000000000):
        c = fresh()
        run(c, [1], keep=2)
        run(c, [2], keep=2)
        sd = os.path.join(root_of(c), cur_set(c)[0])
        planted = os.path.join(sd, "idx-%012d-%s.wtbi" % (q, "ab" * 16))
        with open(planted, "wb") as f:
            f.write(b"junk")
        t = time.time()
        r1 = run(c, [3], keep=2)
        dt = time.time() - t
        size = os.path.getsize(ev(c).path)
        os.unlink(planted)
        rs = [run(c, [3 + k], keep=2) for k in range(1, 4)]
        check("nume ilizibil cu seq %d: seq-ul următor 3, puține îndoieli, evidență mică, < 10 s; după ștergerea "
              "lui, 3 nopți normale" % q,
              r1.result == "committed" and r1.seq == 3 and 0 < len(r1.doubts) <= 4 and size < 4096 and dt < 10
              and all(r.result == "committed" and not r.doubts and r.retention == "ok" for r in rs)
              and [r.seq for r in rs] == [4, 5, 6],
              (r1.seq, len(r1.doubts), size, round(dt, 1), [(r.result, r.reason[:60], r.doubts[:1]) for r in rs]))
    # host health spune un seq enorm: o singură îndoială „implausible”, nicio enumerare
    c = fresh()
    r1 = run(c, [1], keep=2)
    run(c, [2], keep=2)
    ev(c).record(r1.set_id, 900000000000, b"\x07" * 16)
    t = time.time()
    r = run(c, [3], keep=2)
    check("host health cu seq 9e11 → o îndoială „implausible”, fără enumerare, rapid",
          r.result == "committed" and len(r.doubts) <= 3 and any("implausible" in d for d in r.doubts)
          and time.time() - t < 10 and os.path.getsize(ev(c).path) < 4096, (r.doubts[:3], os.path.getsize(ev(c).path)))
    # pierderile se țin ca intervale
    c = fresh()
    for g in range(1, 12):
        run(c, [g], keep=12)
    sd = os.path.join(root_of(c), cur_set(c)[0])
    for n in indexes(c)[1:10]:
        os.unlink(os.path.join(sd, n))
    for k in range(3):
        r = run(c, [20 + k], keep=3)
    import json
    with open(ev(c).path) as f:
        rec = list(json.load(f).values())[0]
    check("9 indexuri pierdute → `lost` stocat ca un interval [2, 10], 3 nopți la rând îndoială",
          rec.get("v") == 3 and rec["lost"] == [[2, 10]] and r.doubts, (rec.get("v"), rec.get("lost"), r.doubts[:2]))
    # evidența nu poate trece de limita ei de citire
    e = st.Evidence(os.path.join(c, "health", "big.json"))
    try:
        e._put(b"\x01" * 16, seq=1, run="00" * 16, when=1.0, pad="x" * (st.EVIDENCE_MAX + 10))
        res = "written"
    except ValueError as x:
        res = str(x)
    check("Evidence refuză să scrie peste limita pe care o citește", "too large" in res and not os.path.exists(e.path), res)
    with open(e.path, "w") as f:
        f.write("{" + " " * (st.EVIDENCE_MAX + 5) + "}")
    try:
        e.last(b"\x01" * 16)
        res = "read"
    except ValueError as x:
        res = str(x)
    check("… și un fișier mai mare decât limita e refuzat ca atare (nu un JSON tăiat)", "too large" in res, res)


def c_v1_loss_persists():
    print("fără podea (evidență v1): pierderea dovedită de host health persistă (round 2, C)")
    import json
    c = fresh()
    for g in ([1], [2], [3]):
        run(c, g, keep=3)
    p = ev(c).path
    with open(p) as f:
        d = json.load(f)
    k = list(d)[0]
    e = d[k]
    d[k] = [e["seq"], e["run"], e["when"]]          # înapoi la versiunea 1: fără podea
    with open(p, "w") as f:
        json.dump(d, f)
    sd = os.path.join(root_of(c), cur_set(c)[0])
    for n in indexes(c):
        os.unlink(os.path.join(sd, n))
    objs = set(objects_on_disk(c))
    rs = [run(c, [9 + i], keep=2) for i in range(4)]
    check("evidență v1, toate indexurile pierdute: 4 nopți îndoială, niciun obiect vechi șters",
          all(r.result == "committed" and r.doubts and r.gc == "skipped: doubt" for r in rs)
          and objs <= set(objects_on_disk(c)), [(r.doubts[:1], r.deleted_objects) for r in rs])
    r = run(c, [13], keep=2, accept_loss=(3,))
    check("  … --accept-loss 3 → reia", not r.doubts and r.gc == "ok", r.doubts)


TESTS = [matrix, doubt, doubt_more, repair, sets_choice, admission, keep_rules, singles, locks, retire,
         set_gc_cases, source_checks, l1_any_exception, m5_fifo, h1_known_good_missing, m1_strict_clearing, m2_durable_before_link, m3_singles_count, m4_retire_many, l2_retire_recent, l3_set_gc_moves_indexes, l4_memory, l5_lock_recheck, l6_contract, n1_durable_loss, n2_known_good_nights, l2_force_flags, l4_move_no_dirs, n5_window_needs_name, a_floor_monotone, a_floor_kg_in_window, p5_fd_bounded, b_bounded_seqs, c_v1_loss_persists]


def main():
    old = os.umask(0o022)
    want = set(sys.argv[1:])
    try:
        for t in TESTS:
            if not want or t.__name__ in want:
                t()
    finally:
        os.umask(old)
        shutil.rmtree(BASE, ignore_errors=True)
    print(f"\n{ok}/{total} passed")
    sys.exit(0 if ok == total else 1)


if __name__ == "__main__":
    main()
