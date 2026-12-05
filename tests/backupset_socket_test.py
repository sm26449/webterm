"""Seturi de backup WTBS1 — faza 3, partea gateway-ului (ENCRYPTION-AT-REST.md §12.10.2 „Writer”,
„Control socket additions”, „Holder lifetime”; planul 3.9.x, punctul 3).

Nucleul `wts-content-3` (generațiile sigilate ale perechilor incluse sunt externe: numite în manifest
sub MK, niciodată membre) verificat în gateway cu lista lui egală cu trecerea de verificare; socket-ul
de control cu `layout: "set"`, `snapshot.objects`, `snapshot.object`; snapshot-ul deținut de spool-ul
gata și eliberat exact o dată (release, deconectare, janitor, termen, eroare, worker întârziat);
termenul unic; sursa în proces (app oprit); scriitorul fără chei (backupstore) cap-coadă prin socket
și în proces; fixture-ul autentificat `wts-content-3` / bundle pentru faza 4.
Directoare temporare; fără rețea, fără Docker."""
import asyncio
import contextlib
import hashlib
import io
import json
import os
import shutil
import socket
import sqlite3
import struct
import sys
import tempfile
import threading
import time
import zlib
from pathlib import Path

BASE = tempfile.mkdtemp(prefix="wt-bsetsock-")
os.chmod(BASE, 0o700)
os.environ["WEBTERM_DATA_DIR"] = BASE
os.environ["WEBTERM_SETUP_TOKEN"] = "test-setup"
os.environ["WEBTERM_PUBLIC_URL"] = "http://localhost:8000"
os.environ.setdefault("WEBTERM_UPDATE_CHECK", "0")
os.environ["WEBTERM_TX_RECORDINGS"] = "1"
os.environ["WEBTERM_TEST_GATE"] = "1"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "gateway"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import backup, config, ctlsock, db  # noqa: E402
from app import backupset as bs  # noqa: E402
from app import backupstore as bstore  # noqa: E402
from app import erasure as er  # noqa: E402
from app import keyring as kr  # noqa: E402
from app import snapshot as wts  # noqa: E402
from app import txstore as ts  # noqa: E402
from app import wtbk  # noqa: E402

import backupset_fixture as fx  # noqa: E402

PASS = "parola-setului-de-test"
INST = bytes(range(0xa0, 0xb0))
KWK = os.urandom(32)
MK = os.urandom(32)
results = []


def check(name, cond, detail=""):
    results.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + ("" if cond else f"  --  {detail}"))


def use(d):
    config.DATA_DIR = Path(d)
    config.DB_PATH = config.DATA_DIR / "webterm.db"
    config.TRANSCRIPT_DIR = config.DATA_DIR / "transcripts"
    config.ARCHIVE_DIR = config.TRANSCRIPT_DIR / "arhiva"


def keys_blob():
    envs = (kr.wrap_under_mk(MK, kr.KT_KWK, KWK), kr.wrap_under_mk(MK, kr.KT_SNK, os.urandom(32)),
            kr.wrap_under_kwk(KWK, kr.KT_FK, os.urandom(32)))
    return kr.encode_manifest(kr.KeyManifest(INST, 1, kr.key_id(MK), (), envs), MK)


def host_keys():
    blob = (config.DATA_DIR / "keys.wtk").read_bytes()
    return backup.HostKeys(kr.open_keyring_bytes(blob, MK, kr.PROFILE_V1), MK)


def new_volume():
    use(os.path.join(BASE, "vol"))
    os.makedirs(config.ARCHIVE_DIR, exist_ok=True)
    os.chmod(config.DATA_DIR, 0o700)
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


def sql(q, *a):
    con = sqlite3.connect(str(config.DB_PATH), isolation_level=None)
    try:
        return con.execute(q, a).fetchall()
    finally:
        con.close()


async def open_store():
    st = ts.Store(transcripts_dir=config.TRANSCRIPT_DIR, kwk=KWK, installation_id=INST, gen_limits=(2, 1 << 20))
    await er.boot(st)
    await st.recover()
    ts.set_backup_source(st, asyncio.get_running_loop())
    return st


async def close_store(st):
    ts.clear_backup_source(st)
    await st.shutdown()
    st.close()
    er.reset()


CAST_HDR = b'{"version": 2, "width": 80, "height": 24}\n'


async def make_rec(st, chunks=4, close=True, size=300):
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
    return sid, rec


def sealed_gens():
    """{gen hex: (sid, kind, phys_len)} of every sealed generation in the live descriptors."""
    out = {}
    for sid, kind, blob, version in sql("SELECT sid, kind, blob, version FROM tx_descriptors"):
        env = sql("SELECT envelope FROM session_keys WHERE sid=?", sid)[0][0]
        from app import txdesc
        d = txdesc.decode_descriptor(bytes(blob), KWK, installation_id=INST, sid=bytes.fromhex(sid),
                                     kind=ts.KINDS[kind], rk_envelope=bytes(env))
        for g in d.generations:
            if g.state == txdesc.STATE_SEALED:
                out[g.gen_id.hex()] = (sid, kind, g.phys_len)
    return out


def raw_conn(path):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect(path)
    return s


def send(s, obj):
    b = json.dumps(obj).encode()
    try:
        s.sendall(struct.pack(">I", len(b)) + b)
    except OSError:
        pass


def recv_frame(s):
    try:
        h = b""
        while len(h) < 4:
            x = s.recv(4 - len(h))
            if not x:
                return None
            h += x
        (n,) = struct.unpack(">I", h)
        buf = b""
        while len(buf) < n:
            x = s.recv(n - len(buf))
            if not x:
                return None
            buf += x
        return buf
    except OSError:
        return None


def recv(s):
    b = recv_frame(s)
    try:
        return None if b is None else json.loads(b)
    except ValueError:
        return None


def closed(s):
    try:
        return s.recv(1) == b""
    except OSError:
        return True


def spool_files():
    d = config.DATA_DIR / ".ctl" / "spool"
    return sorted(os.listdir(d)) if d.is_dir() else []


def slot_free():
    if ts._BACKUP_SLOT.acquire(blocking=False):
        ts._BACKUP_SLOT.release()
        return True
    return False


async def wait_for(pred, secs=10.0):
    end = time.monotonic() + secs
    while time.monotonic() < end:
        if pred():
            return True
        await asyncio.sleep(0.02)
    return pred()


def set_start(rid=1, set_id=None, run_id=None, recordings="all"):
    return {"v": 1, "op": "snapshot.start", "id": rid, "profile": "portable", "recordings": recordings,
            "layout": "set", "set_id": (set_id or os.urandom(16)).hex(), "run_id": (run_id or os.urandom(16)).hex()}


def objects(s, snap, after="", limit=256, rid=2):
    send(s, {"v": 1, "op": "snapshot.objects", "id": rid, "snap": snap, "after": after, "limit": limit})
    return recv(s)


def obj(s, snap, gen, off, n, rid=3):
    send(s, {"v": 1, "op": "snapshot.object", "id": rid, "snap": snap, "gen": gen, "offset": off, "length": n})
    hd = recv(s)
    if not hd or not hd.get("ok"):
        return hd, None
    return hd, recv_frame(s)


def all_objects(s, snap, limit=256):
    items, after = [], ""
    while True:
        a = objects(s, snap, after, limit)
        if not a or not a.get("ok"):
            return None, a
        items += a["items"]
        if not a["more"]:
            return items, a
        after = a["items"][-1][0]


def digest_of(items):
    h = hashlib.sha256(struct.pack("<I", len(items)))
    for g, sha, n in items:
        h.update(bytes.fromhex(g) + bytes.fromhex(sha) + struct.pack("<Q", n))
    return h.hexdigest()


def core_manifest(spool_bytes, hk):
    r = wts.Reader(io.BytesIO(spool_bytes))
    r.unlock(mk=hk.mk, installation_id=INST)
    plain = zlib.decompress(b"".join(r.chunks()), 31)
    import tarfile
    mem = {}
    with tarfile.open(fileobj=io.BytesIO(plain), mode="r:") as t:
        for m in t.getmembers():
            if m.isfile():
                mem[m.name] = t.extractfile(m).read()
    return mem, json.loads(mem[backup.CONTENT_MANIFEST])


def read_core(s, snap, size, rid=10):
    out = bytearray()
    while len(out) < size:
        send(s, {"v": 1, "op": "snapshot.read", "id": rid, "snap": snap, "offset": len(out),
                 "length": min(1 << 20, size - len(out))})
        hd = recv(s)
        if not hd or not hd.get("ok"):
            return None
        out += recv_frame(s)
    return bytes(out)


# ── 1. nucleul wts-content-3 și protocolul ──────────────────────────────────


async def g_core(st, hk, path):
    print("== the set core (wts-content-3) and the protocol ==")
    gens = sealed_gens()
    s = await asyncio.to_thread(raw_conn, path)
    sid, rid = os.urandom(16), os.urandom(16)
    await asyncio.to_thread(send, s, set_start(set_id=sid, run_id=rid))
    a = await asyncio.to_thread(recv, s)
    keys = set(a or {})
    check("snapshot.start layout=set → today's answer + installation, external, external_bytes, external_digest, "
          "deadline_ms", a and a.get("ok") and keys == {"ok", "id", "snap", "size", "sha256", "unpacked",
                                                        "installation", "external", "external_bytes",
                                                        "external_digest", "deadline_ms"}
          and a["installation"] == INST.hex() and 0 < a["deadline_ms"] <= 600000, a)
    snap = a["snap"]
    items, last = await asyncio.to_thread(all_objects, s, snap, 1)
    check("snapshot.objects pages of 1: every sealed generation, gen order, digest = external_digest",
          items is not None and [i[0] for i in items] == sorted(gens) and len(items) == a["external"]
          and sum(i[2] for i in items) == a["external_bytes"] and digest_of(items) == a["external_digest"],
          (len(items or []), len(gens), last))
    core = await asyncio.to_thread(read_core, s, snap, a["size"])
    mem, man = core_manifest(core, hk)
    ext = {e["gen"] for e in man["external"]}
    members = [n for n in mem if n.endswith(".wtx")]
    check("the core: wts-content-3, external = the directory, set = the request, no external gen a member",
          man["format"] == "wts-content-3" and [e["gen"] for e in man["external"]] == [i[0] for i in items]
          and man["set"] == {"set_id": sid.hex(), "run_id": rid.hex(), "external_count": len(items),
                             "external_bytes": a["external_bytes"]}
          and not any(m.split(".")[2] in ext for m in (x.rsplit("/", 1)[-1] for x in members))
          and hashlib.sha256(core).hexdigest() == a["sha256"], (man.get("format"), members[:3]))
    check("the live generation stays inline (a member), never external",
          any(m.split(".")[2] not in gens for m in (x.rsplit("/", 1)[-1] for x in members)), members)
    # obiectele: citite întregi, egale cu fișierele generațiilor
    ok_all = True
    for g, sha, n in items:
        got = bytearray()
        while len(got) < n:
            hd, data = await asyncio.to_thread(obj, s, snap, g, len(got), min(1 << 20, n - len(got)))
            if data is None:
                ok_all = False
                break
            got += data
        sid_, kind, _ = gens[g]
        with open(os.path.join(config.TRANSCRIPT_DIR, ts.gen_name(sid_, kind, g)), "rb") as f:
            ok_all = ok_all and bytes(got) == f.read(n) and hashlib.sha256(got).hexdigest() == sha
    check("snapshot.object: every external generation, byte-identical to its file, SHA-256 = the entry", ok_all)
    hd, data = await asyncio.to_thread(obj, s, snap, items[0][0], 0, 10)
    check("a generation already served → refused, the connection closed, the spool and pins freed",
          hd and hd.get("ok") is False and await asyncio.to_thread(closed, s)
          and await wait_for(lambda: spool_files() == [] and slot_free()), hd)
    s.close()
    # cerere fără layout: protocolul de dinainte, octet cu octet (aceleași chei)
    s = await asyncio.to_thread(raw_conn, path)
    await asyncio.to_thread(send, s, {"v": 1, "op": "snapshot.start", "id": 1, "profile": "portable",
                                      "recordings": "all"})
    a = await asyncio.to_thread(recv, s)
    check("a request without layout → today's answer, exactly its keys",
          a and set(a) == {"ok", "id", "snap", "size", "sha256", "unpacked"}, a)
    send(s, {"v": 1, "op": "snapshot.objects", "id": 2, "snap": a["snap"], "after": "", "limit": 1})
    a2 = await asyncio.to_thread(recv, s)
    check("…and snapshot.objects on a non-set spool → refused, closed", a2 and a2.get("ok") is False
          and await asyncio.to_thread(closed, s))
    s.close()
    await wait_for(lambda: spool_files() == [] and slot_free())
    # erori de protocol ale noilor chei / operații
    for name, req in (("layout without ids", {"v": 1, "op": "snapshot.start", "id": 1, "profile": "portable",
                                              "recordings": "all", "layout": "set"}),
                      ("layout other than set", dict(set_start(), layout="tree")),
                      ("set_id upper-case hex", dict(set_start(), set_id="AB" * 16)),
                      ("run_id short", dict(set_start(), run_id="ab" * 15)),
                      ("unknown key on objects", {"v": 1, "op": "snapshot.objects", "id": 1, "snap": "x", "after": "",
                                                  "limit": 1, "x": 1})):
        s = await asyncio.to_thread(raw_conn, path)
        await asyncio.to_thread(send, s, req)
        a = await asyncio.to_thread(recv, s)
        gone = await asyncio.to_thread(closed, s)
        s.close()
        check("protocol: %s → error, close, nothing spooled" % name, a and a.get("ok") is False and gone
              and spool_files() == [], a)
    return items


async def g_rules(st, hk, path):
    print("== one open object, sequential offsets, foreign snap, limits ==")
    s = await asyncio.to_thread(raw_conn, path)
    await asyncio.to_thread(send, s, set_start())
    a = await asyncio.to_thread(recv, s)
    snap = a["snap"]
    items, _ = await asyncio.to_thread(all_objects, s, snap)
    g0, g1 = items[0], items[1]
    hd, d = await asyncio.to_thread(obj, s, snap, g0[0], 0, 7)
    hd2, d2 = await asyncio.to_thread(obj, s, snap, g1[0], 0, 7)
    check("offset 0 of another gen opens it and closes the first (one open object)", d and d2 and len(d2) == 7)
    hd3, _ = await asyncio.to_thread(obj, s, snap, g0[0], 7, 7)
    check("…the first can no longer be continued → refused, closed, freed", hd3 and hd3.get("ok") is False
          and await asyncio.to_thread(closed, s) and await wait_for(lambda: spool_files() == [] and slot_free()))
    s.close()
    for name, fn in (("a gap in the offsets", lambda s, snap, it: (obj(s, snap, it[0][0], 0, 5), obj(s, snap, it[0][0], 6, 5))[1]),
                     ("a read past phys_len", lambda s, snap, it: (obj(s, snap, it[0][0], 0, 1 << 20) if it[0][2] > (1 << 20)
                                                                   else (obj(s, snap, it[0][0], 0, it[0][2] - 1),
                                                                         obj(s, snap, it[0][0], it[0][2] - 1, 2))[1])),
                     ("a gen outside the list", lambda s, snap, it: obj(s, snap, "ab" * 16, 0, 5)),
                     ("length 0", lambda s, snap, it: obj(s, snap, it[0][0], 0, 0)),
                     ("length over 1 MiB", lambda s, snap, it: obj(s, snap, it[0][0], 0, (1 << 20) + 1)),
                     ("limit 257", lambda s, snap, it: (objects(s, snap, "", 257), None)),
                     ("after not hex", lambda s, snap, it: (objects(s, snap, "zz" * 16, 5), None))):
        s = await asyncio.to_thread(raw_conn, path)
        await asyncio.to_thread(send, s, set_start())
        a = await asyncio.to_thread(recv, s)
        it, _ = await asyncio.to_thread(all_objects, s, a["snap"])
        res = await asyncio.to_thread(fn, s, a["snap"], it)
        hd = res[0]
        gone = await asyncio.to_thread(closed, s)
        s.close()
        ok_past = name != "a read past phys_len" or hd.get("ok") is False or it[0][2] > (1 << 20)
        check("rule: %s → refused, closed, spool and pins freed" % name,
              hd and (hd.get("ok") is False or name == "a read past phys_len") and ok_past and gone
              and await wait_for(lambda: spool_files() == [] and slot_free()), hd)
    # snap-ul altei conexiuni
    s1 = await asyncio.to_thread(raw_conn, path)
    await asyncio.to_thread(send, s1, set_start())
    a1 = await asyncio.to_thread(recv, s1)
    s2 = await asyncio.to_thread(raw_conn, path)
    a2 = await asyncio.to_thread(objects, s2, a1["snap"], "", 5)
    gone2 = await asyncio.to_thread(closed, s2)
    s2.close()
    hd, d = await asyncio.to_thread(obj, s1, a1["snap"], items[0][0], 0, 5)
    check("another connection's snap → refused and closed; the owner's snapshot is untouched",
          a2 and a2.get("ok") is False and gone2 and d is not None and len(d) == 5, (a2, hd))
    # contabilitatea slotului: spool-ul de set gata ține slotul snapshot-ului și un loc din MAX_SPOOLS
    s3 = await asyncio.to_thread(raw_conn, path)
    await asyncio.to_thread(send, s3, {"v": 1, "op": "snapshot.start", "id": 1, "profile": "portable",
                                       "recordings": "none"})
    a3 = await asyncio.to_thread(recv, s3)
    s3.close()
    check("spool-slot accounting: while a set spool is ready (pins held), another start → busy",
          a3 and a3.get("code") == "backup.busy" and not slot_free(), a3)
    send(s1, {"v": 1, "op": "snapshot.release", "id": 9, "snap": a1["snap"]})
    r = await asyncio.to_thread(recv, s1)
    check("snapshot.release → ok; spool unlinked and pins / slot freed at once",
          r and r.get("ok") and await wait_for(lambda: spool_files() == [] and slot_free()), r)
    s1.close()


async def g_lifetime(st, hk, path):
    print("== holder lifetime: disconnect, idle, janitor, deadline, late worker, changed ==")
    # deconectare cu spool gata
    s = await asyncio.to_thread(raw_conn, path)
    await asyncio.to_thread(send, s, set_start())
    a = await asyncio.to_thread(recv, s)
    held = not slot_free() and spool_files()
    s.close()
    check("disconnect with a ready set spool → spool unlinked, snapshot released exactly once",
          a and a.get("ok") and held and await wait_for(lambda: spool_files() == [] and slot_free()))
    # inactivitate (60 s între cereri, scurtat)
    saved = ctlsock.IDLE_SECS
    ctlsock.IDLE_SECS = 0.5
    try:
        s = await asyncio.to_thread(raw_conn, path)
        await asyncio.to_thread(send, s, set_start())
        a = await asyncio.to_thread(recv, s)
        gone = await asyncio.to_thread(closed, s)
        s.close()
    finally:
        ctlsock.IDLE_SECS = saved
    check("idle beyond the gap between requests → closed, freed", a and a.get("ok") and gone
          and await wait_for(lambda: spool_files() == [] and slot_free()))
    # janitor: expirare
    s = await asyncio.to_thread(raw_conn, path)
    await asyncio.to_thread(send, s, set_start())
    a = await asyncio.to_thread(recv, s)
    saved_clock = ctlsock._s.clock
    ctlsock._s.clock = lambda: saved_clock() + ctlsock.SPOOL_IDLE_SECS + 1
    try:
        n = ctlsock.expire_spools()
    finally:
        ctlsock._s.clock = saved_clock
    freed = spool_files() == [] and slot_free()
    r = await asyncio.to_thread(objects, s, a["snap"], "", 5)
    s.close()
    check("janitor expiry → spool and snapshot freed; a later request refused", n == 1 and freed
          and r and r.get("ok") is False, (n, r))
    # janitor-ul nu închide fd-urile de sub o citire în curs (thread): o sare, termenul o oprește în citire
    s = await asyncio.to_thread(raw_conn, path)
    await asyncio.to_thread(send, s, set_start())
    a = await asyncio.to_thread(recv, s)
    sp = ctlsock._s.spools[a["snap"]]
    sp.busy = True
    ctlsock._s.clock = lambda: saved_clock() + ctlsock.SPOOL_IDLE_SECS + 1
    try:
        n_busy = ctlsock.expire_spools()
    finally:
        ctlsock._s.clock = saved_clock
        sp.busy = False
    s.close()
    check("a spool with a read in flight is skipped by the janitor (its fds stay open under the read)",
          n_busy == 0 and await wait_for(lambda: spool_files() == [] and slot_free()), n_busy)
    # termenul: expiră în mijlocul unei citiri lungi
    g = max(await _items(path), key=lambda it: it[2])
    s = await asyncio.to_thread(raw_conn, path)
    await asyncio.to_thread(send, s, set_start())
    a = await asyncio.to_thread(recv, s)
    sp = ctlsock._s.spools[a["snap"]]
    calls = {"n": 0}

    def expire_mid():
        calls["n"] += 1
        if calls["n"] == 2:
            sp.snap.hold_secs = 0           # termenul unic trece în timpul citirii
    sp.server.on_chunk = expire_mid
    hd, d = await asyncio.to_thread(obj, s, a["snap"], g[0], 0, min(1 << 20, g[2]))
    gone = await asyncio.to_thread(closed, s)
    s.close()
    check("the deadline passes inside one long read (%d B, %d chunks) → refused (backup.deadline), closed, freed"
          % (g[2], calls["n"]),
          hd and hd.get("code") == "backup.deadline" and gone
          and await wait_for(lambda: spool_files() == [] and slot_free()), (hd, calls))
    # termenul deja trecut înainte de o cerere / cadru
    saved_hold = ctlsock.SET_HOLD_SECS
    s = await asyncio.to_thread(raw_conn, path)
    await asyncio.to_thread(send, s, set_start())
    a = await asyncio.to_thread(recv, s)
    ctlsock._s.spools[a["snap"]].snap.hold_secs = 0
    r = await asyncio.to_thread(objects, s, a["snap"], "", 5)
    s.close()
    ctlsock.SET_HOLD_SECS = saved_hold
    check("a request after the deadline → backup.deadline, freed", r and r.get("code") == "backup.deadline"
          and await wait_for(lambda: spool_files() == [] and slot_free()), r)
    # worker întârziat: conexiunea pleacă în timpul lucrului, worker-ul termină după
    gate = threading.Event()
    started = threading.Event()
    real = backup.spool_set_snapshot

    def slow(f, layout, include, cancel):
        snap = real(f, layout, include, cancel)
        started.set()
        gate.wait(10)
        return snap
    ctlsock._s.set_worker = slow
    try:
        s = await asyncio.to_thread(raw_conn, path)
        await asyncio.to_thread(send, s, set_start())
        await asyncio.to_thread(started.wait, 10)
        pinned = not slot_free()
        s.close()
        await asyncio.sleep(0.2)
        gate.set()
        freed = await wait_for(lambda: spool_files() == [] and slot_free() and ctlsock._s.inflight is None)
    finally:
        ctlsock._s.set_worker = None
        gate.set()
    check("a worker that finishes after its connection left → its snapshot released, spool removed, slot free",
          pinned and freed)
    # changed: generația servită nu mai e cea verificată
    s = await asyncio.to_thread(raw_conn, path)
    await asyncio.to_thread(send, s, set_start())
    a = await asyncio.to_thread(recv, s)
    items, _ = await asyncio.to_thread(all_objects, s, a["snap"])
    g, sha, n = items[-1]
    sid_, kind, _ = sealed_gens()[g]
    p = os.path.join(config.TRANSCRIPT_DIR, ts.gen_name(sid_, kind, g))
    with open(p, "r+b") as f:
        f.seek(n - 3)
        old = f.read(1)
        f.seek(n - 3)
        f.write(bytes([old[0] ^ 1]))
    hd, d = await asyncio.to_thread(obj, s, a["snap"], g, 0, n)
    gone = await asyncio.to_thread(closed, s)
    s.close()
    with open(p, "r+b") as f:
        f.seek(n - 3)
        f.write(old)
    check("a generation that changed since the verify pass → `changed` on the read that reaches phys_len "
          "(no data frame), closed, freed", hd and hd.get("code") == "backup.changed" and d is None and gone
          and await wait_for(lambda: spool_files() == [] and slot_free()), hd)


async def _items(path):
    s = await asyncio.to_thread(raw_conn, path)
    await asyncio.to_thread(send, s, set_start())
    a = await asyncio.to_thread(recv, s)
    items, _ = await asyncio.to_thread(all_objects, s, a["snap"])
    s.close()
    await wait_for(lambda: spool_files() == [] and slot_free())
    return items


async def g_concurrent(st, hk, path):
    print("== deferred retire and erase during the run; live inline then sealed ==")
    # o înregistrare care se șterge (erase) cât timp spool-ul de set e gata: fișierele ei rămân
    # (fixate) până la release, apoi pleacă; obiectul ei se servește întreg din snapshot
    sid, _ = await make_rec(st, chunks=3)
    s = await asyncio.to_thread(raw_conn, path)
    await asyncio.to_thread(send, s, set_start())
    a = await asyncio.to_thread(recv, s)
    items, _ = await asyncio.to_thread(all_objects, s, a["snap"])
    mine = [g for g, _sha, _n in items if sealed_gens().get(g, ("",))[0] == sid]
    files = [os.path.join(config.TRANSCRIPT_DIR, x) for x in os.listdir(config.TRANSCRIPT_DIR) if x.startswith(sid)]
    from app import migration as mg
    mg._s.store = st                  # erase() întreabă migrarea (inactivă aici)
    try:
        await er.erase(st, sid)
    finally:
        mg._s.store = None
    still = all(os.path.exists(p) for p in files if p.endswith(".wtx"))
    gi = [it for it in items if it[0] in mine]
    got_ok = True
    for g, sha, n in gi:
        buf = bytearray()
        while len(buf) < n:
            hd, d = await asyncio.to_thread(obj, s, a["snap"], g, len(buf), min(1 << 20, n - len(buf)))
            if d is None:
                got_ok = False
                break
            buf += d
        got_ok = got_ok and hashlib.sha256(buf).hexdigest() == sha
    send(s, {"v": 1, "op": "snapshot.release", "id": 9, "snap": a["snap"]})
    await asyncio.to_thread(recv, s)
    s.close()
    await wait_for(lambda: spool_files() == [] and slot_free())
    gone = await wait_for(lambda: not any(os.path.exists(p) for p in files if p.endswith(".wtx")), 10)
    check("erase during the run: its generations stay pinned and are served whole; retired after release",
          mine and still and got_ok and gone, (len(mine), still, got_ok, gone))
    # live inline, apoi sigilată la rularea următoare
    sid2, rec = await make_rec(st, chunks=3, close=False)
    s = await asyncio.to_thread(raw_conn, path)
    await asyncio.to_thread(send, s, set_start())
    a = await asyncio.to_thread(recv, s)
    items1, _ = await asyncio.to_thread(all_objects, s, a["snap"])
    core = await asyncio.to_thread(read_core, s, a["snap"], a["size"])
    s.close()
    await wait_for(lambda: spool_files() == [] and slot_free())
    mem, _man = core_manifest(core, hk)
    inline1 = [n for n in mem if n.startswith("transcripts/" + sid2)]
    await rec.close()
    sql("UPDATE sessions SET state='closed', closed_at=? WHERE id=?", time.time(), sid2)
    s = await asyncio.to_thread(raw_conn, path)
    await asyncio.to_thread(send, s, set_start())
    a = await asyncio.to_thread(recv, s)
    items2, _ = await asyncio.to_thread(all_objects, s, a["snap"])
    core = await asyncio.to_thread(read_core, s, a["snap"], a["size"])
    s.close()
    await wait_for(lambda: spool_files() == [] and slot_free())
    mem2, _ = core_manifest(core, hk)
    mine2 = [g for g, _s2, _n in items2 if sealed_gens().get(g, ("",))[0] == sid2]
    check("a live generation is inline in one run; sealed, it is external in the next (and no longer a member)",
          inline1 and not any(n.startswith("transcripts/" + sid2) and n.split(".")[2] in mine2 for n in mem2)
          and mine2 and len(items2) > len([i for i in items1 if i[0] in sealed_gens()]) - 1,
          (inline1, mine2))


async def g_recompact(st, hk, path):
    print("== a recompaction during the run ==")
    st.write_ver = 1
    sid = os.urandom(16).hex()
    sql("INSERT INTO sessions(id, host_id, title, state, created, rows, cols) VALUES(?,?,?,?,?,?,?)",
        sid, 1, "t", "live", time.time(), 24, 80)
    rec = await st.start_recorder(sid, track_agent=False)
    out = b"".join(b"%06d drwxr-xr-x 2 root root 4096 Nov 27 12:00 gateway\r\n" % i for i in range(1500))
    rec.feed_cast_only(CAST_HDR, at=rec.received)
    for i in range(0, len(out), 30000):
        rec.feed(out[i:i + 30000], b"", at=rec.received)
        await rec.checkpoint()
    await rec.close()
    sql("UPDATE sessions SET state='closed', closed_at=? WHERE id=?", time.time(), sid)
    st.write_ver = 2
    old = {g for g, v in sealed_gens().items() if v[0] == sid}
    s = await asyncio.to_thread(raw_conn, path)
    await asyncio.to_thread(send, s, set_start())
    a = await asyncio.to_thread(recv, s)
    items, _ = await asyncio.to_thread(all_objects, s, a["snap"])
    async with st.lease(sid):
        res = await st.recompact(sid)
    names = [os.path.join(config.TRANSCRIPT_DIR, x) for x in os.listdir(config.TRANSCRIPT_DIR)
             if x.startswith(sid) and x.endswith(".wtx") and x.split(".")[2] in old]
    kept = names and all(os.path.exists(p) for p in names)
    ok = True
    for g, sha, n in [it for it in items if it[0] in old]:
        buf = bytearray()
        while len(buf) < n:
            hd, d = await asyncio.to_thread(obj, s, a["snap"], g, len(buf), min(1 << 20, n - len(buf)))
            if d is None:
                ok = False
                break
            buf += d
        ok = ok and hashlib.sha256(buf).hexdigest() == sha
    send(s, {"v": 1, "op": "snapshot.release", "id": 9, "snap": a["snap"]})
    await asyncio.to_thread(recv, s)
    s.close()
    await wait_for(lambda: spool_files() == [] and slot_free())
    gone = await wait_for(lambda: not any(os.path.exists(p) for p in names))
    new = {g for g, v in sealed_gens().items() if v[0] == sid}
    items2 = await _items(path)
    check("recompaction during the run: the v1 generations stay pinned and are served whole; unlinked after "
          "release; the next run lists the v2 generations instead",
          res and kept and ok and gone and new and not (new & old)
          and new <= {i[0] for i in items2} and not (old & {i[0] for i in items2}), (res, kept, ok, gone))


async def g_store(st, hk, path, root):
    print("== the keyless writer end to end through the socket ==")
    ev = bstore.Evidence(os.path.join(BASE, "health.json"))
    rs = []
    for night in range(3):
        if night == 1:
            await make_rec(st, chunks=2)
        c = await asyncio.to_thread(ctlsock.Client, path)
        src = ctlsock.SetSource(c)
        r = await asyncio.to_thread(bstore.write_run, root, PASS, src, keep=2, evidence=ev, reserve=0)
        rs.append(r)
        await wait_for(lambda: spool_files() == [] and slot_free())
    check("three nights through the socket: committed; night 2 adds only the new recording's objects; "
          "night 3 reuses everything", all(r.result == "committed" for r in rs) and rs[0].objects_new > 0
          and 0 < rs[1].objects_new < rs[0].objects_new + 3 and rs[2].objects_new == 0
          and rs[2].objects_reused > 0, [(r.result, r.reason[:80], r.objects_new, r.objects_reused) for r in rs])
    ok, why = fx.verify_set(root, PASS, hk)
    check("every retained index opens, its WTS1 is the gateway's, every object deep-checks", ok, why)
    # termenul socket-ului clientului pe fiecare apel: un server care tace → refuz, nu o agățare
    real_read = backup.ExternalServer.read

    def stall(self, gen, off, n):
        time.sleep(1.5)
        return real_read(self, gen, off, n)
    backup.ExternalServer.read = stall
    try:
        await make_rec(st, chunks=2)
        c = await asyncio.to_thread(ctlsock.Client, path, io_timeout=0.5)
        r = await asyncio.to_thread(bstore.write_run, root, PASS, ctlsock.SetSource(c), keep=2, evidence=ev,
                                    reserve=0)
    finally:
        backup.ExternalServer.read = real_read
    await wait_for(lambda: spool_files() == [] and slot_free(), 15)
    check("a gateway that does not answer a call within the client's socket timeout → refused, nothing published",
          r.result == "refused" and "time" in r.reason, (r.result, r.reason))


def g_parse():
    print("== who accepts wts-content-3 ==")
    doc = {"format": "wts-content-3", "files": [], "created": 1, "erasure": "tracked",
           "erasure_journal": {"member": backup.JOURNAL_MEMBER, "length": er.prefix_len(0), "sha256": "0" * 64,
                               "head": {"n": 0, "mac": "0" * 64}, "attested": []},
           "recordings": [], "external": [], "set": {"set_id": "ab" * 16, "run_id": "cd" * 16, "external_count": 0,
                                                    "external_bytes": 0}}
    doc["files"] = [{"name": backup.JOURNAL_MEMBER, "size": er.prefix_len(0), "sha256": "0" * 64}]
    raw = backup._canon(doc)

    def why(fn):
        try:
            fn()
            return None
        except wts.SnapshotError as e:
            return e.reason if hasattr(e, "reason") else str(e)
    check("wts-content-3 refused by default (every existing reader)", why(lambda: backup._parse_content_doc(raw)) is not None)
    check("…accepted on the set-core route", why(lambda: backup._parse_content_doc(raw, "set-core")) is None)
    for name, mut in (("unsorted external", lambda d: d.update(external=[
            {"gen": "02" * 16, "phys_len": 1, "sha256": "0" * 64}, {"gen": "01" * 16, "phys_len": 1, "sha256": "0" * 64}],
            set=dict(d["set"], external_count=2, external_bytes=2))),
                      ("count ≠ list", lambda d: d["set"].update(external_count=1)),
                      ("bytes ≠ Σ", lambda d: d["set"].update(external_bytes=5)),
                      ("an external gen that is also a member", lambda d: (d.update(external=[
                          {"gen": "01" * 16, "phys_len": 3, "sha256": "0" * 64}],
                          set=dict(d["set"], external_count=1, external_bytes=3)),
                          d["files"].append({"name": "transcripts/" + "aa" * 16 + ".out." + "01" * 16 + ".wtx",
                                             "size": 3, "sha256": "0" * 64}))),
                      ("an extra key", lambda d: d.update(extra=1))):
        d = json.loads(raw)
        d["files"] = [dict(f) for f in d["files"]]
        mut(d)
        check("set-core: %s → refused" % name, why(lambda: backup._parse_content_doc(backup._canon(d), "set-core"))
              is not None)


def g_l4():
    print("== the database integrity check runs under the snapshot's deadline ==")
    p = os.path.join(BASE, "big.db")
    con = sqlite3.connect(p)
    con.executescript("CREATE TABLE users(id INTEGER PRIMARY KEY, created REAL, x TEXT);"
                      "CREATE TABLE hosts(id INTEGER); CREATE TABLE sessions(id TEXT); CREATE TABLE app_settings(k TEXT);"
                      "CREATE INDEX ux ON users(x);")
    con.executemany("INSERT INTO users(created, x) VALUES(?, ?)", [(i, os.urandom(40).hex()) for i in range(20000)])
    con.commit()
    con.close()
    calls = {"n": 0}

    def late():
        calls["n"] += 1
        raise ts.BackupBusy("busy", "deadline")
    tok = backup._VERIFY_CHECK.set(late)
    try:
        try:
            backup._check_db(p)
            res = "passed"
        except ts.BackupBusy:
            res = "BackupBusy"
        except ValueError as e:
            res = "ValueError %s" % e
    finally:
        backup._VERIFY_CHECK.reset(tok)
    ok_plain = backup._check_db(p) == 0
    check("integrity_check past the deadline → BackupBusy (interrupted, not 'corrupt'); without a deadline it passes",
          res == "BackupBusy" and calls["n"] >= 1 and ok_plain, (res, calls))
    os.unlink(p)


async def g_t_socket(st, hk, path):
    print("== T: the orphaned-worker release branch, the frame-write deadline ==")
    gate, done = threading.Event(), threading.Event()
    real = ctlsock._set_worker

    def held(*a):
        res = real(*a)                        # trece de ultima verificare a anulării
        done.set()
        gate.wait(10)                         # conexiunea pleacă acum: viitorul se termină cu 4-tuplul
        return res
    ctlsock._set_worker = held
    try:
        s = await asyncio.to_thread(raw_conn, path)
        await asyncio.to_thread(send, s, set_start())
        await asyncio.to_thread(done.wait, 30)
        s.close()
        await asyncio.sleep(0.3)
        busy = not slot_free()
        gate.set()
        freed = await wait_for(lambda: slot_free() and spool_files() == [] and ctlsock._s.inflight is None)
    finally:
        ctlsock._set_worker = real
        gate.set()
    check("T: a worker that returned its snapshot after the connection left → _orphaned releases it (slot free)",
          busy and freed, (busy, freed))
    from types import SimpleNamespace as NS

    class SlowWriter:
        def write(self, b):
            pass

        async def drain(self):
            await asyncio.sleep(5)
    t0 = time.monotonic()
    sp = ctlsock._Spool("x", -1, 0, "", None, snap=NS(started=time.monotonic(), hold_secs=0.3))
    try:
        await ctlsock._send(SlowWriter(), {"ok": True}, sp=sp)
        res = "sent"
    except asyncio.TimeoutError:
        res = "timeout"
    took = time.monotonic() - t0
    check("T: a frame write is bounded by the snapshot's remaining time (≈0.3 s, not WRITE_SECS)",
          res == "timeout" and took < 2, (res, round(took, 2)))


def g_scale():
    print("== per-call cost does not grow with the number of external generations ==")
    from types import SimpleNamespace as NS

    def layout_of(n):
        lay = backup.SetLayout(b"\x01" * 16, b"\x02" * 16)
        for i in range(n):
            g = i.to_bytes(16, "big")
            lay.add(NS(sid="s"), NS(g=NS(gen_id=g, phys_len=100 + i % 7), sha=hashlib.sha256(g).digest()))
        lay.freeze()
        return lay

    def per_call(n):
        lay = layout_of(n)
        srv = backup.ExternalServer(NS(check=lambda: None, _open_gen=lambda sid, bg: os.open(os.devnull, os.O_RDONLY)),
                                    lay)
        gens = lay.gens
        sp = ctlsock._Spool("x", -1, 0, "", None, snap=object(), layout=lay, server=srv,
                            entries=lay.entries(), gens=lay.gens)
        t = time.perf_counter()
        for k in range(200):
            srv.room()
            ctlsock._page(sp, lay.gens[(k * 37) % n].hex(), 256)
            with contextlib.suppress(backup.SetServeError):
                srv.read(gens[k], 0, 10)          # /dev/null: 0 octeți → „shrank"; contează costul pe apel
        srv.close()
        return (time.perf_counter() - t) / 200
    small, big = per_call(1000), per_call(100000)
    check("external_bytes and one objects page: per-call cost at 100k entries ≈ at 1k (< 5× and < 2 ms)",
          big < max(5 * small, 1e-4) and big < 0.002, (small, big))
    lay = layout_of(100000)
    t = time.perf_counter()
    for _ in range(50):
        lay.digest()
        lay.entries()
        lay.external_bytes()
    check("…digest / entries / external_bytes are computed once (frozen), O(1) afterwards",
          (time.perf_counter() - t) < 0.05, time.perf_counter() - t)


async def g_l1(st, hk, path):
    print("== _drop idempotent, stop() defers a busy spool, check() after release ==")
    s = await asyncio.to_thread(raw_conn, path)
    await asyncio.to_thread(send, s, set_start())
    a = await asyncio.to_thread(recv, s)
    sp = ctlsock._s.spools[a["snap"]]
    snap = sp.snap
    ctlsock._drop(sp)
    other = os.open(os.devnull, os.O_RDONLY)        # refolosește (probabil) numărul fd-ului închis
    try:
        ctlsock._drop(sp)
        still = True
        try:
            os.fstat(other)
        except OSError:
            still = False
    finally:
        with contextlib.suppress(OSError):
            os.close(other)
    s.close()
    check("_drop twice: the second is a no-op (an fd number reused meanwhile is not closed)", still)
    try:
        snap.check()
        after = "no error"
    except ts.BackupBusy:
        after = "BackupBusy"
    check("BackupSnapshot.check() after release → BackupBusy", after == "BackupBusy", after)
    await wait_for(lambda: spool_files() == [] and slot_free())
    # stop() cu o citire în curs: spool-ul nu se închide de sub ea; se eliberează când citirea se termină
    s = await asyncio.to_thread(raw_conn, path)
    await asyncio.to_thread(send, s, set_start())
    a = await asyncio.to_thread(recv, s)
    sp = ctlsock._s.spools[a["snap"]]
    sp.busy = True
    fd = sp.fd
    await ctlsock.stop()
    open_during = True
    try:
        os.fstat(fd)
        os.pread(fd, 1, 0)                        # citirea în curs continuă pe fd-ul deschis
    except OSError:
        open_during = False
    held = not slot_free()
    # audit 2026-12-05 L1: numele dispare din spool la stop(), nu la pornirea următoare (care măture
    # spool-ul și ascundea scăparea): verificat ÎNAINTE de start()
    gone_at_stop = sp.name not in spool_files()
    ctlsock._busy_done(sp)
    freed = await wait_for(lambda: slot_free())
    gone_after = sp.name not in spool_files()
    s.close()
    ok = await ctlsock.start()
    check("stop() with a read in flight: the spool's fd and snapshot stay until the read ends, then freed",
          open_during and held and freed and ok, (open_during, held, freed))
    check("…and the spool file is unlinked at stop(), before any restart",
          gone_at_stop and gone_after, (gone_at_stop, gone_after, spool_files()))
    # un start() între stop() și sfârșitul citirii: drop-ul amânat nu șterge un nume din spool-ul nou
    s = await asyncio.to_thread(raw_conn, path)
    await asyncio.to_thread(send, s, set_start())
    a = await asyncio.to_thread(recv, s)
    sp = ctlsock._s.spools[a["snap"]]
    sp.busy = True
    await ctlsock.stop()
    ok = await ctlsock.start()
    same = config.DATA_DIR / ".ctl" / "spool" / sp.name
    same.write_bytes(b"x")
    ctlsock._busy_done(sp)
    survived = same.exists()
    same.unlink(missing_ok=True)
    freed = await wait_for(lambda: slot_free())
    s.close()
    check("…a deferred drop after a restart never unlinks a same-named file in the new spool",
          ok and survived and freed, (ok, survived, freed))
    # L-d (review): un al doilea stop() (după un start()) cu aceeași citire încă în curs nu caută din
    # nou numele, acum în spool-ul nou
    s = await asyncio.to_thread(raw_conn, path)
    await asyncio.to_thread(send, s, set_start())
    a = await asyncio.to_thread(recv, s)
    sp = ctlsock._s.spools[a["snap"]]
    sp.busy = True
    await ctlsock.stop()
    await ctlsock.start()
    same = config.DATA_DIR / ".ctl" / "spool" / sp.name
    same.write_bytes(b"x")
    await ctlsock.stop()
    survived = same.exists()
    same.unlink(missing_ok=True)
    ctlsock._busy_done(sp)
    freed = await wait_for(lambda: slot_free())
    s.close()
    ok = await ctlsock.start()
    check("L-d: a second stop() with the read still in flight leaves a same-named file in the new spool alone",
          ok and survived and freed, (ok, survived, freed))
    # L-b (review): stop() cât un worker de snapshot încă scrie: worker-ul își șterge spool-ul parțial
    # prin propria copie a fd-ului directorului, deci fișierul dispare ÎNAINTE de start()
    gate, started = threading.Event(), threading.Event()
    real = backup.spool_set_snapshot

    def slow(f, layout, include, cancel):
        snap = real(f, layout, include, cancel)
        started.set()
        gate.wait(10)
        return snap
    ctlsock._s.set_worker = slow
    try:
        s = await asyncio.to_thread(raw_conn, path)
        await asyncio.to_thread(send, s, set_start())
        await asyncio.to_thread(started.wait, 10)
        partial = len(spool_files()) == 1
        # clientul pleacă (conexiunea se închide, deci wait_closed din stop() nu mai așteaptă
        # worker-ul), apoi stop() închide spool_fd cât worker-ul încă rulează
        s.close()
        await asyncio.sleep(0.3)
        await ctlsock.stop()
        gate.set()
        freed = await wait_for(lambda: slot_free() and ctlsock._s.inflight is None)
        gone = spool_files() == []
    finally:
        ctlsock._s.set_worker = None
        gate.set()
    ok = await ctlsock.start()
    check("L-b: stop() during an in-flight snapshot worker → its partial spool is gone before any restart",
          partial and freed and gone and ok, (partial, freed, gone, ok, spool_files()))


async def g_l2(st, hk, path):
    print("== SetSource.release closes the socket even after a failed start ==")
    s = await asyncio.to_thread(raw_conn, path)
    await asyncio.to_thread(send, s, set_start())
    await asyncio.to_thread(recv, s)              # ține slotul: următorul start → busy
    c = await asyncio.to_thread(ctlsock.Client, path)
    src = ctlsock.SetSource(c)
    try:
        await asyncio.to_thread(src.start, os.urandom(16), os.urandom(16))
        failed = False
    except ctlsock.ClientError:
        failed = True
    src.release()
    s.close()
    check("start refused (busy), then release() → the client socket is closed", failed and c.sock.fileno() == -1,
          (failed, c.sock.fileno()))
    await wait_for(lambda: spool_files() == [] and slot_free())


async def g_local(hk, root):
    print("== the in-process source (app stopped) ==")
    ev = bstore.Evidence(os.path.join(BASE, "health-local.json"))
    r1 = await asyncio.to_thread(bstore.write_run, root, PASS, backup.LocalSetSource(keys=hk), keep=2, evidence=ev,
                                 reserve=0)
    r2 = await asyncio.to_thread(bstore.write_run, root, PASS, backup.LocalSetSource(keys=hk), keep=2, evidence=ev,
                                 reserve=0)
    check("two in-process runs (no live Store): committed; the second reuses every object; the slot is free",
          r1.result == "committed" and r2.result == "committed" and r2.objects_new == 0 and slot_free(),
          [(r.result, r.reason[:100], r.objects_new) for r in (r1, r2)])
    ok, why = fx.verify_set(root, PASS, hk)
    check("…every index and object verifies", ok, why)
    # L3: objects() verifică termenul; read() își validează limitele
    src = backup.LocalSetSource(keys=hk)
    info = await asyncio.to_thread(src.start, os.urandom(16), os.urandom(16))
    bad = []
    for off, n in ((-1, 10), (0, 0), (0, (1 << 20) + 1), (info["size"] + 1, 1), (info["size"] - 1, 2)):
        try:
            src.read(off, n)
            bad.append((off, n))
        except ValueError:
            pass
    src._snap.hold_secs = 0
    try:
        src.objects(None, 5)
        late = "answered"
    except ts.BackupBusy:
        late = "BackupBusy"
    src.release()
    check("in process: read() out of bounds → ValueError; objects() past the deadline → BackupBusy",
          not bad and late == "BackupBusy" and slot_free(), (bad, late))
    # T: regulile serverului de obiecte, cu eroarea lor exactă (nu prinse de altă regulă)
    src = backup.LocalSetSource(keys=hk)
    info = await asyncio.to_thread(src.start, os.urandom(16), os.urandom(16))
    ents = src._layout.entries()
    g0, sha0, n0 = ents[0]

    def err(fn):
        try:
            fn()
            return None
        except backup.SetServeError as e:
            return str(e)
    whole = src.object(g0, 0, n0)
    again = err(lambda: src.object(g0, 0, 1))
    check("T: re-opening a gen already served, with room left under external_bytes → 'already served'",
          len(whole) == n0 and src._server.room() > 0 and again and "already served" in again, again)
    g1, _s1, n1 = ents[1]
    past = err(lambda: src.object(g1, 0, n1 + 1))
    check("T: a read past phys_len → its own refusal ('past the end'), not shortened", past and "past the end" in past,
          past)
    # T: un nucleu a cărui listă externă diferă de trecerea de verificare
    # același număr și aceleași octeți (deci `set` identic): diferă doar SHA-256 al unei intrări
    import copy as _copy
    other = backup.SetLayout(src._layout.set_id, src._layout.run_id)
    for i, (g, (p_, bg)) in enumerate(src._layout.external.items()):
        if i == 0:
            bg = _copy.copy(bg)
            bg.sha = bytes(32)
        other.add(p_, bg)
    other.freeze()
    try:
        backup.verify_spool(src._f, hk, layout=other)
        why = "accepted"
    except wts.SnapshotError as e:
        why = str(e)
    src.release()
    check("T: a core whose external list differs from the verify pass's → refused (external-mismatch)",
          "external-mismatch" in why, why)
    # termenul în proces: un snapshot cu bugetul epuizat → refuz, slot liber
    src = backup.LocalSetSource(keys=hk, hold_secs=0.0)
    r = await asyncio.to_thread(bstore.write_run, root, PASS, src, keep=2, evidence=ev, reserve=0)
    check("in process, the deadline already passed → refused, slot free", r.result == "refused" and slot_free(),
          (r.result, r.reason))


async def g_fixture(hk, root):
    print("== the authenticated wts-content-3 / bundle fixture for phase 4 ==")
    out = os.path.join(BASE, "fixture")
    info = await asyncio.to_thread(fx.write_bundle, root, PASS, out)
    r = wtbk.Reader(open(info["bundle"], "rb"), PASS, contents=(1, 3), file_len=os.path.getsize(info["bundle"]))
    b = bs.BundleReader(r, set_id=None, max_wts=1 << 40)
    w = b.wts()
    core = b"".join(iter(lambda: w.read(1 << 20), b""))
    objs = []
    while True:
        nx = b.next_object()
        if nx is None:
            break
        e, s_ = nx
        objs.append((e, b"".join(iter(lambda: s_.read(1 << 20), b""))))
    b.finish()
    mem, man = core_manifest(core, hk)
    check("bundle: content 3 authenticated, WTS1 = the index's (wts-content-3 under the MK), objects in directory "
          "order = the external list, unpacked_len = the index's + Σ",
          r.content == 3 and man["format"] == "wts-content-3"
          and [e["gen"] for e in man["external"]] == [e.hex() for (e, _s, _n), _ in objs]
          and all(hashlib.sha256(d).digest() == e[1] for e, d in objs)
          and b.index_unpacked_len == info["index_unpacked"], (info, len(objs)))
    check("fixture files written for phase 4 (bundle, index name, MK reference)", os.path.exists(info["bundle"])
          and info["index"].startswith("idx-"))


AUDITS = []


async def _rec_audit(ts_, actor, ip, method, path, status, det=""):
    AUDITS.append((path, status, det))


async def main():
    import logging
    logging.disable(logging.CRITICAL)           # erorile așteptate ale protocolului nu umplu ieșirea
    ctlsock.audit.record = _rec_audit
    hk = new_volume()
    backup.set_host_keys_provider(lambda: hk)
    st = await open_store()
    for i in range(3):
        await make_rec(st, chunks=4, size=70000 if i == 0 else 300)
    await make_rec(st, chunks=3, close=False)            # 2 înregistrări / generație: a treia e în cea vie
    ok = await ctlsock.start()
    path = ctlsock.socket_path()
    check("socket up", ok)
    root = os.path.join(BASE, "backups")
    os.makedirs(root, 0o700)
    try:
        await g_core(st, hk, path)
        await g_rules(st, hk, path)
        await g_lifetime(st, hk, path)
        await g_concurrent(st, hk, path)
        await g_recompact(st, hk, path)
        await g_store(st, hk, path, root)
        await g_l1(st, hk, path)
        path = ctlsock.socket_path()
        await g_l2(st, hk, path)
        await g_t_socket(st, hk, path)
        g_parse()
        g_scale()
        g_l4()
    finally:
        await ctlsock.stop()
        await close_store(st)
    local = os.path.join(BASE, "backups-local")
    os.makedirs(local, 0o700)
    await g_local(hk, local)
    await g_fixture(hk, local)


try:
    asyncio.run(main())
finally:
    shutil.rmtree(BASE, ignore_errors=True)
failed = [n for n, ok in results if not ok]
print(f"\n{len(results) - len(failed)}/{len(results)} passed")
sys.exit(1 if failed else 0)
