"""Seturi de backup WTBS1 — faza 4: restore și verificarea întregului set (ENCRYPTION-AT-REST.md
§12.10.2 „Restore: one path”, „Whole-set verification”; planul 3.9.x, punctul 4).

Constructorul de bundle (backupstore.build_bundle, `hostops set-bundle`), ruta bundle a lui
`hostops verify` / `stage-restore` (conținutul 3 ales după octetul AUTENTIFICAT, substream-ul WTS1
mărginit, `wts-content-3` doar aici) și materializarea. Refuzurile listate în plan, fiecare cu
nimic pus în staging (ruta rulează înaintea opririi app-ului); arborele restaurat identic cu cel al
unei arhive single-file din aceeași noapte; ștergeri (INV-14) pe același volum și pe o gazdă nouă,
o ștergere între staging și apply; ambele ramuri ale chitanței; blocajul MQTT după apply; un boot
cu cheia greșită nu atinge nici staging-ul nici chitanța; rezultatele verificării, inclusiv
`needs-original-key` după o rotație a cheii. Directoare temporare; fără rețea, fără Docker."""
import asyncio
import contextlib
import hashlib
import io
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

BASE = tempfile.mkdtemp(prefix="wt-bsetrest-")
os.chmod(BASE, 0o700)
os.environ["WEBTERM_DATA_DIR"] = BASE
os.environ["WEBTERM_SETUP_TOKEN"] = "test-setup"
os.environ["WEBTERM_PUBLIC_URL"] = "http://localhost:8000"
os.environ.setdefault("WEBTERM_UPDATE_CHECK", "0")
os.environ["WEBTERM_TX_RECORDINGS"] = "1"
os.environ["WEBTERM_TEST_GATE"] = "1"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "gateway"))

from app import backup, config, db, hostops  # noqa: E402
from app import backupset as bs  # noqa: E402
from app import backupstore as bstore  # noqa: E402
from app import erasure as er  # noqa: E402
from app import keyring as kr  # noqa: E402
from app import migration as mg  # noqa: E402
from app import txstore as ts  # noqa: E402
from app import wtbk  # noqa: E402

PASS = "parola-setului-de-restaurat"
INST = bytes(range(0xa0, 0xb0))
KWK = os.urandom(32)
MK = os.urandom(32)
MK2 = os.urandom(32)
results = []


def check(name, cond, detail=""):
    results.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + ("" if cond else f"  --  {str(detail)[:600]}"))


def use(d):
    config.DATA_DIR = Path(d)
    config.DB_PATH = config.DATA_DIR / "webterm.db"
    config.TRANSCRIPT_DIR = config.DATA_DIR / "transcripts"
    config.ARCHIVE_DIR = config.TRANSCRIPT_DIR / "arhiva"
    backup._invalidate_kind()


def keys_blob():
    envs = (kr.wrap_under_mk(MK, kr.KT_KWK, KWK), kr.wrap_under_mk(MK, kr.KT_SNK, os.urandom(32)),
            kr.wrap_under_kwk(KWK, kr.KT_FK, os.urandom(32)))
    return kr.encode_manifest(kr.KeyManifest(INST, 1, kr.key_id(MK), (), envs), MK)


def host_keys(mk=MK):
    blob = (config.DATA_DIR / "keys.wtk").read_bytes()
    return backup.HostKeys(kr.open_keyring_bytes(blob, mk, kr.PROFILE_V1), mk)


def key_file(mk, name):
    import base64
    p = os.path.join(BASE, name)
    with open(p, "wb") as f:
        f.write(base64.b64encode(mk) + b"\n")
    os.chmod(p, 0o400)
    return p


def sql(q, *a):
    con = sqlite3.connect(str(config.DB_PATH), isolation_level=None)
    try:
        return con.execute(q, a).fetchall()
    finally:
        con.close()


def new_volume(d):
    os.makedirs(os.path.join(d, "transcripts", "arhiva"))
    os.chmod(d, 0o700)
    use(d)
    con = sqlite3.connect(str(config.DB_PATH))
    con.executescript(db.SCHEMA)
    for m in db.MIGRATIONS:
        try:
            con.execute(m)
        except sqlite3.OperationalError:
            pass
    con.commit()
    con.close()
    (config.DATA_DIR / "keys.wtk").write_bytes(keys_blob())
    ts.create_test_volume(config.DB_PATH)
    return host_keys()


async def open_store():
    st = ts.Store(transcripts_dir=config.TRANSCRIPT_DIR, kwk=KWK, installation_id=INST, gen_limits=(2, 1 << 20))
    await er.boot(st)
    await st.recover()
    return st


async def close_store(st):
    await st.shutdown()
    st.close()
    er.reset()


CAST_HDR = b'{"version": 2, "width": 80, "height": 24}\n'


async def make_rec(st, chunks=4, close=True, size=500):
    sid = os.urandom(16).hex()
    sql("INSERT INTO sessions(id, host_id, title, state, created, rows, cols) VALUES(?,?,?,?,?,?,?)",
        sid, 1, "t", "live", time.time(), 24, 80)
    rec = await st.start_recorder(sid, track_agent=False)
    rec.feed_cast_only(CAST_HDR, at=rec.received)
    for i in range(chunks):
        o = os.urandom(size)
        c = json.dumps([0.1 * i, "o", o.hex()[:20]]).encode() + b"\n"
        rec.feed(o, c, at=rec.received)
        await rec.checkpoint()
    if close:
        await rec.close()
        sql("UPDATE sessions SET state='closed', closed_at=? WHERE id=?", time.time(), sid)
    return sid


def hostops_call(args, stdin=b"", env=None):
    """hostops în proces: stdin, stdout / stderr capturate, mediul (cheie, parolă) dat."""
    class In:
        buffer = io.BytesIO(stdin)
    saved_env = dict(os.environ)
    os.environ.update(env or {})
    out, err = io.StringIO(), io.StringIO()
    saved_in = sys.stdin
    saved_dir = str(config.DATA_DIR)              # hostops verify mută config pe scratch-ul lui
    sys.stdin = In()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = hostops.main(args)
    finally:
        sys.stdin = saved_in
        os.environ.clear()
        os.environ.update(saved_env)
        use(saved_dir)
    return rc, out.getvalue() + err.getvalue()


def tree(d, skip=(".lock", ".maint.lock", "backups/.restore.lock")):
    out = {}
    for dp, _dn, fns in os.walk(d):
        for f in fns:
            p = os.path.join(dp, f)
            rel = os.path.relpath(p, d)
            if rel in skip:
                continue
            with open(p, "rb") as fh:
                out[rel] = hashlib.sha256(fh.read()).hexdigest()
    return out


def staged(d):
    return os.path.exists(os.path.join(d, ".restore-flag")) or any(
        n.startswith("restore-pending") for n in os.listdir(d))


def db_dump(path):
    """The database's content, without the columns the apply rebinds to this volume's inodes."""
    con = sqlite3.connect("file:%s?mode=ro" % path, uri=True)
    try:
        lines = [line for line in con.iterdump() if not line.startswith(('INSERT INTO "tx_files"',
                                                                          'INSERT INTO "tx_migration"'))]
        lines += [repr(r) for r in con.execute("SELECT gen_id, sid, kind, state, created FROM tx_files ORDER BY gen_id")]
        lines += [repr(r) for r in con.execute("SELECT sid, kind, dir, name, state FROM tx_migration ORDER BY sid, kind")]
        return lines
    finally:
        con.close()


def wtx_files(d):
    t = os.path.join(d, "transcripts")
    out = {}
    for n in sorted(os.listdir(t)):
        if n.endswith(".wtx"):
            with open(os.path.join(t, n), "rb") as f:
                out[n] = hashlib.sha256(f.read()).hexdigest()
    return out


def ev(name="health.json"):
    return bstore.Evidence(os.path.join(BASE, name))


ENV = {}


def bundle_of(root, out_dir, idx=0):
    set_name, names = bstore.committed_indexes(root, PASS)
    os.makedirs(out_dir, 0o700, exist_ok=True)
    res = bstore.build_bundle(root, PASS, set_name, names[idx], out_dir, reserve=0)
    with open(res["path"], "rb") as f:
        return res, f.read()


def clone(src, name):
    d = os.path.join(BASE, name)
    shutil.copytree(src, d, symlinks=True)
    return d


# ── refuzurile rutei bundle ─────────────────────────────────────────────────


def mk_bundle(core, objs, d, passphrase=PASS, unpacked=None, wts_len=None, trailing=b""):
    """Un bundle autentic (parola corectă) cu orice director / părți: pentru refuzurile de după MAC."""
    out = io.BytesIO()
    plain = d.encode() + core + b"".join(objs) + trailing
    w = wtbk.Writer(out, passphrase, plain_len=len(plain), unpacked_len=unpacked, content=wtbk.CONTENT_BUNDLE,
                    log2n=15)
    w.write(plain)
    w.close()
    return out.getvalue()


def set_parts(root):
    """(set dir, SetKey, index path, IndexReader, core, objects) of the newest committed index."""
    set_name, names = bstore.committed_indexes(root, PASS)
    sd = os.path.join(root, set_name)
    with open(os.path.join(sd, "SET"), "rb") as f:
        sk = bs.open_set(f.read(), PASS)
    seq, run = bs.parse_index_name(names[0])
    p = os.path.join(sd, names[0])
    with open(p, "rb") as f:
        r = bs.IndexReader(f, PASS, file_len=os.path.getsize(p), set_id=sk.set_id, seq=seq, run_id=run, max_wts=1 << 40)
        w = r.wts()
        core = b"".join(iter(lambda: w.read(1 << 20), b""))
        r.finish()
    objs = []
    for e in r.directory.entries:
        op = os.path.join(sd, "objects", bs.object_shard(e[0]), bs.object_name(e[0], e[1]))
        with open(op, "rb") as f:
            o = bs.ObjectReader(f, sk, file_len=os.path.getsize(op), expect=e)
            objs.append(b"".join(iter(lambda: o.read(1 << 20), b"")))
            o.finish()
    return set_name, names, sd, sk, p, r, core, objs


def refusal_cases(root, good, full=True):
    """name → (bundle bytes, the refusal it must hit). Every case is an AUTHENTIC bundle (right
    passphrase) unless the name says otherwise, so each reaches the check it is named after."""
    _sn, _names, _sd, _sk, p, r, core, objs = set_parts(root)
    d = r.directory
    un = r.unpacked_len + d.objects_len
    ents = list(d.entries)

    def dir_with(entries, wl=None):
        return bs.Directory(set_id=d.set_id, run_id=d.run_id, seq=d.seq, created=d.created,
                            wts_len=len(core) if wl is None else wl, entries=entries)
    cases = {
        # formula ținută (68 + 56·count + wts_len + Σ): ajunge la substream-ul WTS1 și la cititorul lui
        "wts_len + 1 (a byte after the WTS1, formula kept) → the WTS1 substream": (
            mk_bundle(core + b"x", objs, dir_with(ents, len(core) + 1), unpacked=un), None),
        "wts_len − 1 (the WTS1 cut, formula kept) → the WTS1 substream": (
            mk_bundle(core[:-1], objs, dir_with(ents, len(core) - 1), unpacked=un), None),
        "bytes after the final chunk (file) → trailing-bytes": (good + b"\0" * 64, "trailing-bytes"),
        "a valid bundle followed by another → trailing-bytes": (good + good, "trailing-bytes"),
        "truncated in the last chunk → truncated / bad-file-length": (good[:-50], None),
    }
    if not full:
        return cases
    raw_dir = bytearray(d.encode())
    raw_dir[68 + 56:68 + 112] = raw_dir[68:68 + 56]
    plain = bytes(raw_dir) + core + b"".join(objs)
    out = io.BytesIO()
    w = wtbk.Writer(out, PASS, plain_len=len(plain), unpacked_len=un, content=wtbk.CONTENT_BUNDLE, log2n=15)
    w.write(plain)
    w.close()
    bad_objs = list(objs)
    bad_objs[-1] = bad_objs[-1][:-5] + bytes([bad_objs[-1][-5] ^ 1]) + bad_objs[-1][-4:]
    other = bs.Directory(set_id=os.urandom(16), run_id=os.urandom(16), seq=1, created=0, wts_len=len(core), entries=ents)
    with open(p, "rb") as f:
        index_bytes = f.read()
    cases.update({
        "plain_len formula broken (one object byte moved into the WTS1) → bad-plain-len": (
            mk_bundle(core + objs[0][:1], [objs[0][1:]] + objs[1:], dir_with(ents, len(core) + 1), unpacked=un),
            "bad-plain-len"),
        "a byte after the last object inside the plaintext → bad-plain-len": (
            mk_bundle(core, objs, d, unpacked=un, trailing=b"x"), "bad-plain-len"),
        "directory ≠ manifest (one entry dropped) → materialization": (
            mk_bundle(core, objs[1:], dir_with(ents[1:]), unpacked=un - ents[0][2]), "external list"),
        # un gen dublat nu ajunge niciodată la materializare: directorul e refuzat la citire (sortat strict)
        "duplicate gen → refused while reading the directory": (out.getvalue(), "duplicate-gen"),
        "an object's bytes absent → bad-plain-len": (mk_bundle(core, objs[:-1], dir_with(ents), unpacked=un),
                                                     "bad-plain-len"),
        "a flipped byte in an object → its entry's SHA-256": (mk_bundle(core, bad_objs, d, unpacked=un),
                                                             "not its directory entry"),
        "swapped objects (each under the other's entry) → its entry's SHA-256": (
            mk_bundle(core, [objs[1], objs[0]] + objs[2:], d, unpacked=un), "not its directory entry"),
        "another set / run's directory → materialization (set / run ≠ manifest)": (
            mk_bundle(core, objs, other, unpacked=un), "set / run"),
        "content 2 (an index) on the bundle route → bad-content-type": (index_bytes, "bad-content-type"),
        "unpacked_len < Σ plain_len → bad-unpacked-len": (mk_bundle(core, objs, d, unpacked=d.objects_len - 1),
                                                          "bad-unpacked-len"),
    })
    return cases


def run_refusals(vol, cases, label):
    use(vol)
    for name, (blob, why) in cases.items():
        sha = hashlib.sha256(blob).hexdigest()
        before = tree(vol)
        rv, ov = hostops_call(["verify", "--for-restore", "--sha256", sha], blob, ENV)
        rs, os_ = hostops_call(["stage-restore", "--sha256", sha], blob, ENV)
        diff = sorted(set(tree(vol).items()) ^ set(before.items()))[:4]
        ok = (rv == hostops.EXIT_REFUSED and rs == hostops.EXIT_REFUSED and not diff and not staged(vol)
              and "master key" not in ov + os_ and (why is None or (why in ov and why in os_)))
        check("%srefused: %s; verify and stage-restore exit 3, nothing staged" % (label, name), ok,
              (rv, rs, diff, ov.strip().splitlines()[-1][:200]))


def refusals(vol, root, good_res, good):
    print("== the bundle route's refusals: nothing staged, before the stop ==")
    run_refusals(vol, refusal_cases(root, good), "")
    set_name, names, sd, sk, p, r, core, objs = set_parts(root)
    ents = list(r.directory.entries)
    # un obiect simbolic / mutat / redenumit în set → constructorul refuză (structural)
    for what, act in (("symlinked object", "symlink"), ("misnamed object", "rename"), ("truncated object", "trunc")):
        r2 = os.path.join(BASE, "set-" + what.replace(" ", "-"))
        shutil.copytree(root, r2, symlinks=True)
        e0 = ents[0]
        op = os.path.join(r2, set_name, "objects", bs.object_shard(e0[0]), bs.object_name(e0[0], e0[1]))
        if act == "symlink":
            os.rename(op, op + ".real")
            os.symlink(op + ".real", op)
        elif act == "rename":
            os.rename(op, os.path.join(os.path.dirname(op), bs.object_name(e0[0], bytes(32))))
        else:
            with open(op, "r+b") as f:
                f.truncate(os.path.getsize(op) - 1)
        try:
            bstore.build_bundle(r2, PASS, set_name, names[0], os.path.join(BASE, "out-" + act), reserve=0)
            why = "built"
        except Exception as e:  # noqa: BLE001
            why = type(e).__name__
        left = os.listdir(os.path.join(BASE, "out-" + act)) if os.path.isdir(os.path.join(BASE, "out-" + act)) else []
        check("builder: %s → refused, no bundle left behind" % what, why != "built" and not left, (why, left))


# ── restaurare completă: arbore identic cu o arhivă single-file a aceleiași nopți ─────


def restore_bundle(target, blob):
    use(target)
    sha = hashlib.sha256(blob).hexdigest()
    rv, ov = hostops_call(["verify", "--for-restore", "--sha256", sha], blob, ENV)
    rs, os_ = hostops_call(["stage-restore", "--sha256", sha], blob, ENV)
    return rv, ov, rs, os_


def g_roundtrip(src, root, single_blob):
    print("== a bundle restores to the tree a single file of the same night gives ==")
    res, blob = bundle_of(root, os.path.join(BASE, "bundles"))
    check("set-bundle: one file, its SHA-256 printed = the file's",
          hashlib.sha256(blob).hexdigest() == res["sha256"] and blob[:5] == b"WTBK2" and blob[11] == 3)
    t1 = clone(src, "t-bundle")
    rv, ov, rs, os_ = restore_bundle(t1, blob)
    check("hostops verify (bundle route) → exit 0, outcome ok; stage-restore → exit 0",
          rv == 0 and "outcome: ok" in ov and rs == 0 and "staged: protected" in os_, (ov[-300:], os_[-300:]))
    hk = host_keys()
    applied = backup.apply_pending_restore(keys=hk)
    r1 = backup.read_receipt()
    t2 = clone(src, "t-single")
    use(t2)
    backup.stage_restore(single_blob, PASS, keys=host_keys())
    backup.apply_pending_restore(keys=host_keys())
    same_wtx = wtx_files(t1) == wtx_files(t2) and wtx_files(t1)
    d1, d2 = db_dump(os.path.join(t1, "webterm.db")), db_dump(os.path.join(t2, "webterm.db"))
    same_db = d1 == d2
    if not same_db:
        print("    DB diff:", sorted(set(d1) ^ set(d2))[:6])
    check("restored tree: every .wtx generation byte-identical, the database identical to the single file's",
          applied and same_wtx and same_db, (len(wtx_files(t1)), len(wtx_files(t2)), same_db))
    check("…the receipt of the bundle's apply: written, path protected",
          r1["kind"] == "parsed" and r1["doc"]["path"] == "protected", r1)
    return t1


# ── chitanța, ambele ramuri; blocajul MQTT; cheie greșită ──────────────────────


def g_receipt(src, root, blob):
    print("== receipt (both branches), MQTT hold, wrong-key boot ==")
    t = clone(src, "t-receipt")
    rv, ov, rs, os_ = restore_bundle(t, blob)
    gen = json.loads(open(os.path.join(t, ".restore-flag")).read())["set"]

    class Crash(Exception):
        pass

    def at(step):
        def f(name):
            if name == step:
                raise Crash(name)
        return f
    backup._fault = at("apply:committed")
    try:
        backup.apply_pending_restore(keys=host_keys())
        crashed = False
    except Crash:
        crashed = True
    finally:
        backup._fault = None
    mid = backup.read_receipt()
    backup.apply_pending_restore(keys=host_keys())
    r = backup.read_receipt()
    check("receipt, the `committed` replay branch: crash after the committed flag, before the receipt → the "
          "replay writes it for this apply", rv == 0 and rs == 0 and crashed and mid["kind"] != "parsed"
          and r["kind"] == "parsed" and r["doc"]["apply"] == gen, (mid, r))
    t = clone(src, "t-receipt2")
    staged_ok = restore_bundle(t, blob)
    gen2 = json.loads(open(os.path.join(t, ".restore-flag")).read())["set"]
    seen = []
    backup._fault = seen.append
    try:
        backup.apply_pending_restore(keys=host_keys())
    finally:
        backup._fault = None
    r = backup.read_receipt()
    check("receipt, the normal branch: written after `committed`, before the staging is removed, apply = the set",
          staged_ok[0] == staged_ok[2] == 0 and r["kind"] == "parsed" and r["doc"]["apply"] == gen2
          and "receipt:written" in seen
          and seen.index("apply:committed") < seen.index("receipt:written"), seen[-6:])
    # pierderea între flag-ul `committed` și fsync-ul chitanței: reluarea o scrie
    t = clone(src, "t-receipt3")
    staged_ok = restore_bundle(t, blob)
    gen3 = json.loads(open(os.path.join(t, ".restore-flag")).read())["set"]
    orig = backup._publish_receipt

    def boom(*a, **kw):
        raise OSError("injected receipt fsync failure")
    backup._publish_receipt = boom
    try:
        try:
            backup.apply_pending_restore(keys=host_keys())
            raised = False
        except OSError:
            raised = True
    finally:
        backup._publish_receipt = orig
    still = json.loads(open(os.path.join(t, ".restore-flag")).read())["state"]
    backup.apply_pending_restore(keys=host_keys())
    r = backup.read_receipt()
    check("receipt lost before its fsync → apply raises, the flag stays `committed`, the replay writes it",
          staged_ok[0] == staged_ok[2] == 0 and raised and still == "committed" and r["kind"] == "parsed"
          and r["doc"]["apply"] == gen3, (raised, still, r))
    # blocajul MQTT după apply (mediul îl activează): chitanța ține hold-ul
    from app import mqtthold

    async def hold():
        await db.connect()
        try:
            return await mqtthold.derive()
        finally:
            await db.close()
    try:
        st = asyncio.run(hold())
        ok_hold = mqtthold.STATE.get("held") is True and "receipt" in tuple(mqtthold.STATE.get("reasons") or ())
    except Exception as e:  # noqa: BLE001
        st, ok_hold = repr(e), False
    check("MQTT hold after a bundle restore's apply (the receipt holds it)", ok_hold, (st, mqtthold.STATE))
    # un boot cu cheia greșită nu atinge nici staging-ul nici chitanța
    t = clone(src, "t-wrongkey")
    staged_ok = restore_bundle(t, blob)
    before = tree(t)
    from app import keys as K
    bad = key_file(MK2, "wrong.key")
    try:
        K.boot(t, {"WEBTERM_MASTER_KEY_FILE": bad}, default_key_file=os.path.join(BASE, "no-default"),
               _release_after_mutation=True)
        refused = False
    except K.BootRefused:
        refused = True
    except Exception as e:  # noqa: BLE001
        refused = "error %r" % e
    check("a wrong-key boot on a volume with a staged bundle restore → refused; staging and receipt untouched",
          staged_ok[0] == staged_ok[2] == 0 and refused is True and tree(t) == before and staged(t), refused)


# ── ștergeri (INV-14) ───────────────────────────────────────────────────────


async def erase_on(vol, sid):
    use(vol)
    sql("DELETE FROM tx_state WHERE key='test_volume'")      # o copie: alt inode, marcajul se refă
    ts.create_test_volume(config.DB_PATH)
    st = await open_store()
    mg._s.store = st
    try:
        await er.erase(st, sid)
    finally:
        mg._s.store = None
        await close_store(st)


def readable(vol, sid):
    """Recording `sid` on `vol`: 'present' (descriptor, readable), 'gone' (no descriptor),
    'quarantined' (descriptor kept, status quarantine)."""
    use(vol)
    rows = sql("SELECT status FROM tx_descriptors WHERE sid=?", sid)
    if not rows:
        return "gone"
    return ",".join(sorted({r[0] or "" for r in rows}))


async def boot_view(vol, sid):
    """The next boot of `vol` (erasure.boot + recover): is `sid` tombstoned, is its RK gone, can it be read?"""
    use(vol)
    sql("DELETE FROM tx_state WHERE key='test_volume'")
    ts.create_test_volume(config.DB_PATH)
    st = await open_store()
    try:
        tomb = sid in st.tombstoned
        rk = bool(sql("SELECT 1 FROM session_keys WHERE sid=?", sid))
        try:
            snap = await st.open(sid, "out", access=st.access(sid, "t", "test"))
            snap.close()
            reads = True
        except Exception:  # noqa: BLE001
            reads = False
    finally:
        await close_store(st)
    return tomb, rk, reads


def g_erasure(src, root, blob, sid):
    print("== erasure (INV-14): the set's object of an erased recording ==")
    t = clone(src, "t-erase-same")
    asyncio.run(erase_on(t, sid))
    rv, ov, rs, os_ = restore_bundle(t, blob)
    backup.apply_pending_restore(keys=host_keys())
    tomb, rk, reads = asyncio.run(boot_view(t, sid))
    check("same volume, erased after the set was written → the next boot tombstones it: RK destroyed, unreadable "
          "(its object in the set changes nothing)", rs == 0 and tomb and not rk and not reads, (rs, tomb, rk, reads))
    # gazdă nouă (fără jurnal viu): fără dovadă → carantină, niciodată eliberată automat
    fresh = os.path.join(BASE, "t-fresh")
    new_volume(fresh)
    use(fresh)
    rv, ov, rs, os_ = restore_bundle(fresh, blob)
    check("fresh host, no proof → verify outcome ok-quarantine (accepted, continuity unproven)",
          rv == 0 and "outcome: ok-quarantine" in ov, ov[-400:])
    seen = []
    backup._fault = seen.append
    try:
        backup.apply_pending_restore(keys=host_keys())
    finally:
        backup._fault = None
    tomb, rk, reads = asyncio.run(boot_view(fresh, sid))
    check("…applied: the restored recordings are quarantined (the apply's quarantine step; unreadable at boot, "
          "never auto-released)", "apply:erasure-quarantine" in seen and not reads, (seen[-8:], tomb, rk, reads))
    # o ștergere între staging și apply: recheck-ul o prinde
    t = clone(src, "t-erase-between")
    rv, ov, rs, os_ = restore_bundle(t, blob)
    asyncio.run(erase_on(t, sid))
    use(t)
    try:
        backup.apply_pending_restore(keys=host_keys())
        ok = True
    except Exception as e:  # noqa: BLE001
        ok = "raised %s" % e
    tomb, rk, reads = asyncio.run(boot_view(t, sid))
    check("an erase between stage and apply → the recheck wins: tombstoned at boot, RK gone, unreadable",
          rs == 0 and tomb and not rk and not reads, (ok, tomb, rk, reads))


# ── rezultatele verificării ─────────────────────────────────────────────────


def g_outcomes(src, root, blob):
    print("== verify outcomes ==")
    t = clone(src, "t-outcomes")
    use(t)
    sha = hashlib.sha256(blob).hexdigest()
    rc, out = hostops_call(["verify", "--sha256", sha], blob, ENV)
    check("ok", rc == 0 and "outcome: ok" in out, out[-200:])
    # L1 (faza 4): contractul `outcome:` — verify scrie mereu o linie; set-bundle numește skipped-lock / -space
    wrongpw = dict(ENV, WEBTERM_BACKUP_PASSPHRASE="wrong")
    rc, out = hostops_call(["verify", "--sha256", sha], blob, wrongpw)
    check("verify, a wrong passphrase (WTBK2 header) → exit 3 with `outcome: structural`",
          rc == hostops.EXIT_REFUSED and "outcome: structural" in out, out[-200:])
    rc, out = hostops_call(["verify", "--sha256", sha], blob, dict(ENV, WEBTERM_MASTER_KEY_FILE=key_file(MK2, "mkx.key")))
    check("verify, the volume's key refused before the route → exit 3 with an `outcome:` line",
          rc == hostops.EXIT_REFUSED and "outcome: structural" in out, out[-200:])
    rc, out = hostops_call(["verify", "--sha256", sha], blob, ENV)
    check("verify, accepted → `outcome: ok` (every verify prints exactly one outcome line)",
          rc == 0 and out.count("outcome: ") == 1, out[-200:])
    bad = blob[:200] + bytes([blob[200] ^ 1]) + blob[201:]
    rc, out = hostops_call(["verify", "--sha256", hashlib.sha256(bad).hexdigest()], bad, ENV)
    check("a bit flipped in the bundle → structural", rc == hostops.EXIT_REFUSED and "outcome: structural" in out,
          out[-300:])
    # rotația cheii: keys.wtk re-ambalat sub MK2, cheia veche retrasă
    ring = kr.open_keyring_bytes((config.DATA_DIR / "keys.wtk").read_bytes(), MK, kr.PROFILE_V1)
    (config.DATA_DIR / "keys.wtk").write_bytes(backup._rewrap(ring, MK2, ring.epoch + 1))
    env2 = dict(ENV, WEBTERM_MASTER_KEY_FILE=key_file(MK2, "mk2.key"))
    rc, out = hostops_call(["verify", "--sha256", sha], blob, env2)
    check("after a key rotation → needs-original-key (never quarantined, nothing staged)",
          rc == hostops.EXIT_REFUSED and "outcome: needs-original-key" in out and not staged(t), out[-300:])
    try:
        backup.verify_restorable(blob, PASS, keys=host_keys(MK2))
        inapp = "accepted"
    except ValueError as e:
        inapp = str(e)
    check("the in-app restore (content 1 only) refuses a bundle at the header", "bad-content-type" in inapp, inapp)
    check("outcome mapping: policy refusals → refused-policy",
          hostops.verify_outcome(er.ErasureConflict("x")) == "refused-policy"
          and hostops.verify_outcome(None, {"erasure": "unproven"}) == "ok-quarantine")
    # constructorul: set-bundle prin hostops, linia exactă
    set_name, names = bstore.committed_indexes(root, PASS)
    out_dir = os.path.join(BASE, "cli-out")
    os.makedirs(out_dir, 0o700)
    rc, out = hostops_call(["set-bundle", "--root", root, "--set", set_name, "--index", names[0], "--out", out_dir],
                           b"", ENV)
    line = [x for x in out.splitlines() if x.startswith("index ")]
    files = os.listdir(out_dir)
    okline = (rc == 0 and line and len(files) == 1
              and line[0].split()[5] == hashlib.sha256(open(os.path.join(out_dir, files[0]), "rb").read()).hexdigest())
    check("hostops set-bundle prints `index <name> run_id <hex> sha256 <hex>` of exactly the file it wrote", okline,
          out[-300:])
    rc, out = hostops_call(["set-bundle", "--root", root, "--set", set_name, "--index", names[0], "--out", out_dir],
                           b"", dict(ENV, WEBTERM_BACKUP_PASSPHRASE="wrong"))
    import fcntl
    lfd = os.open(os.path.join(root, bstore.LOCK_NAME), os.O_RDONLY)
    try:
        fcntl.flock(lfd, fcntl.LOCK_EX)
        os.makedirs(os.path.join(BASE, "cli-lock"), 0o700)
        rc, out = hostops_call(["set-bundle", "--root", root, "--set", set_name, "--index", names[0], "--out",
                                os.path.join(BASE, "cli-lock")], b"", ENV)
    finally:
        os.close(lfd)
    check("set-bundle while a writer holds the set lock → `outcome: skipped-lock`", rc == hostops.EXIT_REFUSED
          and "outcome: skipped-lock" in out, out[-200:])
    real_vfs = os.fstatvfs
    os.fstatvfs = lambda fd: os.statvfs_result((4096, 4096, 1000, 1, 1, 1000, 1000, 1000, 0, 255))
    try:
        os.makedirs(os.path.join(BASE, "cli-space"), 0o700)
        rc, out = hostops_call(["set-bundle", "--root", root, "--set", set_name, "--index", names[0], "--out",
                                os.path.join(BASE, "cli-space")], b"", ENV)
    finally:
        os.fstatvfs = real_vfs
    check("set-bundle without room for the bundle → `outcome: skipped-space`", rc == hostops.EXIT_REFUSED
          and "outcome: skipped-space" in out, out[-200:])
    # M1 (faza 4): același index construit de două ori în același director: primul rămâne
    first = os.path.join(out_dir, files[0])
    before = open(first, "rb").read()
    rc, out = hostops_call(["set-bundle", "--root", root, "--set", set_name, "--index", names[0], "--out", out_dir],
                           b"", ENV)
    check("the same index built twice into one directory → the second refused (bundle-exists), the first kept "
          "byte for byte", rc == hostops.EXIT_REFUSED and "bundle-exists" in out and os.path.exists(first)
          and open(first, "rb").read() == before, out[-200:])
    check("set-bundle with a wrong passphrase → structural, exit 3", rc == hostops.EXIT_REFUSED
          and "outcome: structural" in out, out[-200:])
    # L4 (faza 4): a doua trecere a constructorului trebuie să vadă exact directorul primei
    real_ir = bstore.bs.IndexReader
    calls = {"n": 0}

    class Shifting(real_ir):
        def __init__(self, *a, **kw):
            super().__init__(*a, **kw)
            calls["n"] += 1
            if calls["n"] == 2:
                d0 = self.directory
                self.directory = bs.Directory(set_id=d0.set_id, run_id=d0.run_id, seq=d0.seq, created=d0.created + 1,
                                              wts_len=d0.wts_len, raw=bytes(d0.entries.raw))
    bstore.bs.IndexReader = Shifting
    try:
        os.makedirs(os.path.join(BASE, "cli-shift"), 0o700)
        try:
            bstore.build_bundle(root, PASS, set_name, names[0], os.path.join(BASE, "cli-shift"), reserve=0)
            why = "built"
        except bstore.Refused as e:
            why = str(e)
    finally:
        bstore.bs.IndexReader = real_ir
    check("builder: the second pass reads another directory than the first → refused, no bundle left",
          "between" in why and os.listdir(os.path.join(BASE, "cli-shift")) == [], why)
    # o copie read-only fără fișier de lacăt: doar cu --unlocked-copy
    copy = os.path.join(BASE, "ro-copy")
    shutil.copytree(root, copy, symlinks=True)
    os.unlink(os.path.join(copy, bstore.LOCK_NAME))
    rc1, out1 = hostops_call(["set-bundle", "--root", copy, "--set", set_name, "--index", names[0], "--out", out_dir],
                             b"", ENV)
    os.makedirs(os.path.join(BASE, "cli-out2"), 0o700)
    rc2, out2 = hostops_call(["set-bundle", "--root", copy, "--set", set_name, "--index", names[0], "--out",
                              os.path.join(BASE, "cli-out2"), "--unlocked-copy"], b"", ENV)
    check("a copied set without a lock file: refused, accepted with --unlocked-copy (no lock file created)",
          rc1 == hostops.EXIT_REFUSED and rc2 == 0 and not os.path.exists(os.path.join(copy, bstore.LOCK_NAME)),
          (out1[-200:], out2[-200:]))


async def build_big():
    """A source whose bundle spans several 1 MiB chunks (the multi-chunk refusal variants)."""
    big = os.path.join(BASE, "big")
    new_volume(big)
    st = await open_store()
    for _ in range(2):
        await make_rec(st, chunks=4, size=300000)
    await close_store(st)
    return big


def g_guards(src):
    print("== materialization and route guards reached end to end ==")
    from types import SimpleNamespace as NS
    # o generație sigilată livrată ca MEMBRU (scriitorul o tratează ca nesigilată): partiția e refuzată
    # scris din volumul-sursă (o clonă are alte inode-uri decât registrul: perechile ar fi excluse)
    use(src)
    root = os.path.join(BASE, "backups-sealed-member")
    os.makedirs(root, 0o700)
    real = backup.txdesc
    backup.txdesc = NS(STATE_SEALED=-1)            # doar în scriitor: nicio generație nu devine externă
    try:
        r = bstore.write_run(root, PASS, backup.LocalSetSource(keys=host_keys()), keep=2,
                             evidence=ev("sm.json"), reserve=0)
    finally:
        backup.txdesc = real
    res, blob = bundle_of(root, os.path.join(BASE, "b-sm"))
    t = clone(src, "t-sealed-member")
    use(t)
    sha = hashlib.sha256(blob).hexdigest()
    rv, ov = hostops_call(["verify", "--for-restore", "--sha256", sha], blob, ENV)
    rs, os_ = hostops_call(["stage-restore", "--sha256", sha], blob, ENV)
    check("a sealed generation of an included recording shipped as a member → refused at materialization, "
          "nothing staged", r.result == "committed" and r.objects_new == 0 and rv == rs == hostops.EXIT_REFUSED
          and "is not external" in ov and not staged(t), (r.result, r.objects_new, ov[-200:]))
    # un WTBK2 content 1 care învelește un manifest wts-content-3: ruta single-file îl refuză
    _sn, _names, _sd, _sk, _p, ir, core, _objs = set_parts(os.path.join(BASE, "backups"))
    out = io.BytesIO()
    w = wtbk.Writer(out, PASS, plain_len=len(core), unpacked_len=ir.unpacked_len, log2n=15)
    w.write(core)
    w.close()
    wrapped = out.getvalue()
    t = clone(src, "t-wrapped")
    use(t)
    sha = hashlib.sha256(wrapped).hexdigest()
    rv, ov = hostops_call(["verify", "--for-restore", "--sha256", sha], wrapped, ENV)
    rs, os_ = hostops_call(["stage-restore", "--sha256", sha], wrapped, ENV)
    check("a content-1 WTBK2 wrapping a wts-content-3 core → refused (bad-content-manifest), nothing staged",
          rv == rs == hostops.EXIT_REFUSED and "bad-content-manifest" in ov and not staged(t), ov[-200:])
    # Nu se poate ajunge end to end (documentat în notele fazei 4): două descriptoare autentice care numesc
    # aceeași generație. Descriptorii sunt autentificați sub KWK și scriitorul nu produce niciodată așa ceva;
    # gardianul din _materialize rămâne o centură.


def g_commands(src):
    print("== phase 5: the hostops set commands ==")
    t = clone(src, "t-cmd")
    use(t)
    # clonă → alte inode-uri decât registrul: marcajul de test refăcut, registrul legat la fișierele clonei
    ts.rebind_restored_sync(str(config.DB_PATH), str(config.TRANSCRIPT_DIR))
    root = os.path.join(BASE, "cmd-backups")
    state = os.path.join(BASE, "cmd-state")
    os.makedirs(root, 0o700)
    os.makedirs(state, 0o700)
    rc, out = hostops_call(["capabilities"], b"", ENV)
    check("capabilities → set: 1", rc == 0 and "set: 1" in out, out)
    rc, out = hostops_call(["installation"], b"", ENV)
    check("installation → the volume's id, read-only", rc == 0 and "installation: " + INST.hex() in out, out)
    rc1, o1 = hostops_call(["set-backup", "--root", root, "--state", state, "--keep", "2"], b"", ENV)
    rc2, o2 = hostops_call(["set-backup", "--root", root, "--state", state, "--keep", "2"], b"", ENV)
    check("set-backup (app stopped, in process): committed twice; the second reuses every object; plain result "
          "lines for the shell", rc1 == 0 and "result: committed" in o1 and "objects-new: 0" not in o1
          and rc2 == 0 and "objects-new: 0" in o2 and "readable-indexes: 2" in o2, (o1[-400:], o2[-400:]))
    ev_ = bstore.Evidence(os.path.join(state, "evidence.json"))
    _sn, names = bstore.committed_indexes(root, PASS)
    check("…host health's evidence lives in the state directory (v3, floor recorded)",
          ev_.last(bs.parse_set_dir_name(_sn)) is not None and ev_.state(bs.parse_set_dir_name(_sn))[0] is not None)
    rc, out = hostops_call(["set-list", "--root", root], b"", ENV)
    idx = [x.split()[1] for x in out.splitlines() if x.startswith("index ")]
    check("set-list → the indexes newest first", rc == 0 and idx == names and len(idx) == 2, out)
    s0, r0 = bs.parse_index_name(idx[0])
    s1, r1 = bs.parse_index_name(idx[1])
    rc, out = hostops_call(["set-verify-record", "--state", state, "%d:%s:ok" % (s0, r0.hex()),
                            "%d:%s:structural" % (s1, r1.hex())], b"", ENV)
    vs = hostops.read_verify_state(state)
    check("set-verify-record: a structural index → the pass failed; the newest ok is the known-good",
          rc == 0 and "verify: failed" in out and vs.ok is False and vs.known_good == (s0, r0), (out, vs))
    rc, out = hostops_call(["set-verify-record", "--state", state, "%d:%s:ok" % (s0, r0.hex()),
                            "%d:%s:needs-original-key" % (s1, r1.hex())], b"", ENV)
    check("…needs-original-key is reported, not a failure", rc == 0 and "verify: ok" in out
          and hostops.read_verify_state(state).ok is True, out)
    rc, out = hostops_call(["set-verify-record", "--state", state, "%d:%s:fine" % (s0, r0.hex())], b"", ENV)
    check("…an unknown outcome word is refused", rc == hostops.EXIT_REFUSED, out)
    rc, out = hostops_call(["set-gc", "--root", root, "--state", state, "--keep", "2", "--installation", INST.hex()],
                           b"", ENV)
    check("set-gc with the volume's installation id → ok, gc ok", rc == 0 and "gc: ok" in out, out[-300:])
    rc, out = hostops_call(["set-gc", "--root", root, "--state", state, "--keep", "2", "--installation", "ab" * 16],
                           b"", ENV)
    check("set-gc with another installation id → refused", rc == hostops.EXIT_REFUSED
          and "another installation" in out, out[-300:])
    rc, out = hostops_call(["retire-set", "--root", root, "--state", state, "--set", _sn[4:]], b"", ENV)
    check("retire-set of the current set → refused (it opens; committed recently)", rc == hostops.EXIT_REFUSED,
          out[-300:])
    rc, out = hostops_call(["set-backup", "--root", root, "--state", state, "--keep", "2", "--live"], b"", ENV)
    check("set-backup --live with no gateway socket → refused, never a direct read", rc == hostops.EXIT_REFUSED
          and "control socket" in out, out[-300:])
    rc, out = hostops_call(["set-backup", "--root", root, "--state", os.path.join(BASE, "nope"), "--keep", "2"],
                           b"", ENV)
    check("a missing state directory → refused", rc == hostops.EXIT_REFUSED and "state directory" in out, out[-200:])


def g_ctl_checks():
    """Review phase 5, L3 (defence in depth): the live writer checks what reached /data/.ctl — a real
    directory of its own uid — and that the socket's server runs as its own uid."""
    print("== phase 5 review L3: the live writer checks .ctl and the socket's peer ==")
    import socket as _so
    import types
    d = tempfile.mkdtemp(prefix="wt-l3-", dir=BASE)
    old = config.DATA_DIR
    config.DATA_DIR = Path(d)
    try:
        args = types.SimpleNamespace(live=True)
        os.symlink(tempfile.mkdtemp(dir=BASE), os.path.join(d, ".ctl"))
        try:
            hostops._set_source(args)
            res = "accepted"
        except hostops.Refused as e:
            res = str(e)
        check("L3: .ctl is a symlink → refused before connecting", "not the gateway uid's own" in res, res)
        os.unlink(os.path.join(d, ".ctl"))
        os.makedirs(os.path.join(d, ".ctl"), 0o700)
        if os.geteuid() == 0:
            os.chown(os.path.join(d, ".ctl"), 12345, 12345)
            try:
                hostops._set_source(args)
                res = "accepted"
            except hostops.Refused as e:
                res = str(e)
            check("L3: .ctl owned by another uid → refused", "not the gateway uid's own" in res, res)
            os.chown(os.path.join(d, ".ctl"), 0, 0)
            # un server pe uid străin: copilul ascultă după setuid(12345)
            path = os.path.join(d, ".ctl", "backup.sock")
            pid = os.fork()
            if pid == 0:
                try:
                    srv = _so.socket(_so.AF_UNIX, _so.SOCK_STREAM)
                    srv.bind(path)
                    os.chmod(path, 0o777)
                    os.setuid(12345)
                    srv.listen(1)
                    c, _ = srv.accept()
                    time.sleep(2)
                finally:
                    os._exit(0)
            for _ in range(100):
                if os.path.exists(path):
                    break
                time.sleep(0.05)
            time.sleep(0.2)
            try:
                hostops._set_source(args)
                res = "accepted"
            except hostops.Refused as e:
                res = str(e)
            os.waitpid(pid, 0)
            check("L3: the socket is served by another uid → refused", "served by uid 12345" in res, res)
    finally:
        config.DATA_DIR = old


def g_multichunk():
    print("== multi-chunk bundles (> 1 MiB): the same refusals at chunk boundaries ==")
    big = asyncio.run(build_big())
    use(big)
    root = os.path.join(BASE, "backups-big")
    os.makedirs(root, 0o700)
    r = bstore.write_run(root, PASS, backup.LocalSetSource(keys=host_keys()), keep=2, evidence=ev("big.json"),
                         reserve=0)
    res, blob = bundle_of(root, os.path.join(BASE, "b-big"))
    t = clone(big, "t-big")
    use(t)
    sha = hashlib.sha256(blob).hexdigest()
    rc, out = hostops_call(["verify", "--sha256", sha], blob, ENV)
    check("multi-chunk fixture: a %d-byte bundle (%d chunks) verifies ok" % (len(blob), -(-len(blob) // (1 << 20))),
          r.result == "committed" and len(blob) > 2 * (1 << 20) and rc == 0 and "outcome: ok" in out, out[-200:])
    cases = refusal_cases(root, blob, full=False)
    cases["truncated inside a middle chunk → truncated / bad-file-length"] = (blob[:len(blob) // 2], None)
    run_refusals(t, cases, "multi-chunk: ")


async def build_source():
    src = os.path.join(BASE, "src")
    new_volume(src)
    st = await open_store()
    sids = [await make_rec(st, chunks=4, size=3000 if i == 0 else 400) for i in range(3)]
    await make_rec(st, chunks=3, close=False)          # o generație vie: membru inline
    await close_store(st)
    return src, sids


def main():
    global ENV
    src, sids = asyncio.run(build_source())
    ENV = {"WEBTERM_MASTER_KEY_FILE": key_file(MK, "mk.key"), "WEBTERM_BACKUP_PASSPHRASE": PASS}
    use(src)
    hk = host_keys()
    backup.set_host_keys_provider(lambda: host_keys())
    root = os.path.join(BASE, "backups")
    os.makedirs(root, 0o700)
    r = bstore.write_run(root, PASS, backup.LocalSetSource(keys=hk), keep=2, evidence=ev(), reserve=0)
    check("fixture: a set written in process (app stopped)", r.result == "committed" and r.objects_new >= 3,
          (r.result, r.reason))
    single = backup.make_encrypted(PASS, include_transcripts=True, keys=hk)      # la fel, aceeași noapte
    res, blob = bundle_of(root, os.path.join(BASE, "b0"))
    refusals(clone(src, "t-refusals"), root, res, blob)
    g_roundtrip(src, root, single)
    g_receipt(src, root, blob)
    g_erasure(src, root, blob, sids[1])
    g_outcomes(src, root, blob)
    g_multichunk()
    g_guards(src)
    g_commands(src)
    g_ctl_checks()


try:
    main()
finally:
    shutil.rmtree(BASE, ignore_errors=True)
failed = [n for n, ok in results if not ok]
print(f"\n{len(results) - len(failed)}/{len(results)} passed")
sys.exit(1 if failed else 0)
