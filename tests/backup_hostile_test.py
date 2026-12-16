"""Arhive de backup pe care gateway-ul nu le-a produs: ce a găsit verificarea din 2026-12-16.

De ce există fişierul: o verificare independentă a dat rutei de restore / verify arhive construite
intenţionat greşit şi a găsit nouă defecte (niciunul nu scria în afara directorului de staging):
un `.wtx` într-o arhivă 3.7 lăsa gateway-ul fără să mai pornească; o coloană generată făcea
verificarea să dureze ore; staging-ul publica directorul de la o cale, nu pe cel verificat;
temp-ul snapshot-ului programat urma un symlink; un `.wtsnap` symlink livra alt fişier; parametri
KDF şi JSON imbricat dădeau 500; listarea FTPS pica la sortare. Fiecare are aici cazul lui.
"""
import asyncio
import base64
import ftplib
import gzip
import os
import shutil
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

ROOT = tempfile.mkdtemp(prefix="wt-hostile-")
os.environ["WEBTERM_DATA_DIR"] = os.path.join(ROOT, "data0")
os.environ.setdefault("WEBTERM_PUBLIC_URL", "http://127.0.0.1:8000")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "gateway"))

from cryptography.fernet import Fernet  # noqa: E402
from app import backup, backup_api, backup_dest, cloudbackup, config, wtbk  # noqa: E402
from app.errors import ApiError  # noqa: E402

PW = "o-parola-de-test"
SECRET = b"K" * 32
ok = 0
total = 0


def check(name, cond, detail=""):
    global ok, total
    total += 1
    ok += 1 if cond else 0
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + ("" if cond else f"  --  {detail}"))


def use(name):
    d = os.path.join(ROOT, name)
    os.makedirs(d, exist_ok=True)
    config.DATA_DIR = Path(d)
    config.DB_PATH = config.DATA_DIR / "webterm.db"
    config.TRANSCRIPT_DIR = config.DATA_DIR / "transcripts"
    backup._invalidate_kind()
    return d


def mk_db(path, email="strain@exemplu.ro", extra=(), secret=SECRET, token=True, users_sql=None):
    if os.path.exists(path):
        os.unlink(path)
    con = sqlite3.connect(path)
    con.execute(users_sql or "CREATE TABLE users(id INTEGER PRIMARY KEY, email TEXT, created REAL)")
    for t in ("hosts", "sessions"):
        con.execute("CREATE TABLE %s(id INTEGER PRIMARY KEY, cred_encrypted TEXT)" % t)
    con.execute("CREATE TABLE app_settings(key TEXT PRIMARY KEY, value TEXT)")
    if users_sql is None:
        con.execute("INSERT INTO users(email, created) VALUES(?, 1000)", (email,))
    if token:
        tok = Fernet(base64.urlsafe_b64encode(secret)).encrypt(b"pw").decode()
        con.execute("INSERT INTO hosts(cred_encrypted) VALUES(?)", (tok,))
    for s in extra:
        con.execute(*s) if isinstance(s, tuple) else con.execute(s)
    con.commit()
    con.close()
    with open(path, "rb") as f:
        return f.read()


def legacy_volume(name):
    use(name)
    mk_db(str(config.DB_PATH), email="owner@viu.ro", secret=b"L" * 32)
    (config.DATA_DIR / "secret").write_bytes(b"L" * 32)
    os.makedirs(config.TRANSCRIPT_DIR, exist_ok=True)


def member(name, data=b"", typ=b"0"):
    n = name.encode()
    h = bytearray(512)
    h[0:len(n)] = n
    h[100:108] = b"%07o\0" % 0o600
    h[108:116] = b"%07o\0" % 0
    h[116:124] = b"%07o\0" % 0
    h[124:136] = b"%011o\0" % len(data)
    h[136:148] = b"%011o\0" % 0
    h[148:156] = b" " * 8
    h[156:157] = typ
    h[257:265] = b"ustar\x0000"
    h[148:156] = b"%06o\0 " % sum(h)
    return bytes(h) + data + b"\0" * ((-len(data)) % 512)


def archive(*members):
    return backup.encrypt(gzip.compress(b"".join(members) + b"\0" * 1024), PW)


def good():
    return [member("webterm.db", mk_db(os.path.join(ROOT, "seed.db"))), member("secret", SECRET)]


def run(fn, *a, **kw):
    """Ca rutele API: fişierul e ÎNCĂRCAT, deci baza din el se verifică în proces separat."""
    try:
        with backup.untrusted_upload():
            return "OK", fn(*a, **kw)
    except BaseException as e:  # noqa: BLE001
        return type(e).__name__, str(e)


def users():
    con = sqlite3.connect(str(config.DB_PATH))
    try:
        return [r[0] for r in con.execute("SELECT email FROM users")]
    finally:
        con.close()


class FakeFTPS:
    def __init__(self, names, mdtm):
        self.names, self.mdtm, self.deleted = names, mdtm, []

    def nlst(self):
        return self.names

    def sendcmd(self, c):
        r = self.mdtm.get(c.split(" ", 1)[1])
        if r is None:
            raise ftplib.error_perm("550 not a plain file")
        return r

    def delete(self, n):
        self.deleted.append(n)


async def ftps_checks():
    real = backup_dest._ftps_op
    try:
        fake = FakeFTPS(["webterm-20261201-000000.wtbk", "vechi"], {"webterm-20261201-000000.wtbk": "213 20261201000000"})
        backup_dest._ftps_op = lambda cfg, op, *a: op(fake, *a)
        r = await backup_dest.list_backups("ftps", {})
        check("listarea FTPS cu un nume fără MDTM nu mai pică la sortare", len(r) == 2 and all(isinstance(f["ts"], str) for f in r), str(r))
        names = ["webterm-202612%02d-000000.wtbk" % i for i in range(1, 21)]
        # serverul minte: cele mai noi 14 par cele mai vechi
        fake = FakeFTPS(names, {n: "213 %s" % ("0" if i >= 6 else "9") for i, n in enumerate(names)})
        backup_dest._ftps_op = lambda cfg, op, *a: op(fake, *a)
        await cloudbackup._prune_remote_direct("ftps", {}, 14)
        check("retenţia la distanţă şterge cele mai vechi după NUME, orice oră ar spune serverul",
              sorted(fake.deleted) == names[:6], str(sorted(fake.deleted)))
        # copii manuale în acelaşi dosar (`webterm-backup-…`, numele descărcării din interfaţă):
        # sortate după nume ar fi fost „cele mai noi" şi retenţia ştergea toate copiile programate
        manual = ["webterm-backup-2025-0%d-01.wtbk" % i for i in (1, 2, 3)]
        sched = ["webterm-202612%02d-000000.wtbk" % i for i in (14, 15, 16)]
        fake = FakeFTPS(manual + sched, {n: "213 20260101000000" for n in manual + sched})
        backup_dest._ftps_op = lambda cfg, op, *a: op(fake, *a)
        await cloudbackup._prune_remote_direct("ftps", {}, 3)
        check("copiile manuale din acelaşi dosar nu fac retenţia să şteargă copiile programate", fake.deleted == [], str(fake.deleted))
        await cloudbackup._prune_remote_direct("ftps", {}, 2)
        check("…şi nu sunt şterse nici ele: pleacă doar cea mai veche copie programată", fake.deleted == [sched[0]], str(fake.deleted))
        # aceeaşi regulă la providerii cu OAuth

        class FakeProvider:
            deleted = []

            def list_files(self, token, folder):
                return [{"name": n, "id": "id-" + n} for n in manual + sched]

            def delete(self, token, fid):
                self.deleted.append(fid)
        prov = FakeProvider()
        await cloudbackup._prune_remote(prov, "tok", "dosar", 2)
        check("retenţia la providerii cloud: doar copiile programate, cea mai veche pleacă",
              prov.deleted == ["id-" + sched[0]], str(prov.deleted))
        foreign = ["zz-%05d.bin" % i for i in range(3000)]
        ours = ["webterm-202612%02d-000000.wtbk" % i for i in range(1, 17)] + ["0a1b.erasures.3.wtj"]
        fake = FakeFTPS(foreign + ours, {})
        fake.sendcmd = lambda c: "213 1"
        backup_dest._ftps_op = lambda cfg, op, *a: op(fake, *a)
        r = await backup_dest.list_backups("ftps", {})
        got = {f["name"] for f in r}
        check("într-un dosar cu mii de fişiere străine, plafonul nu le ascunde pe ale noastre", set(ours) <= got, str(len(got & set(ours))))
        fake = FakeFTPS(["webterm-%09d.wtbk" % i for i in range(20000)], {})
        fake.sendcmd = lambda c: "213 1"
        backup_dest._ftps_op = lambda cfg, op, *a: op(fake, *a)
        r = await backup_dest.list_backups("ftps", {})
        check("listarea FTPS se opreşte la plafon", len(r) == backup_dest.FTPS_LIST_MAX, str(len(r)))

        async def boom(kind, cfg):
            raise TypeError("neaşteptat")
        real_list = backup_dest.list_backups
        backup_dest.list_backups = boom
        try:
            r = run(lambda: None)
            await cloudbackup._prune_remote_direct("ftps", {}, 14)
            check("o eroare neaşteptată la retenţie nu iese din ea (backup-ul urcat rămâne reuşit)", True)
        except Exception as e:  # noqa: BLE001
            check("o eroare neaşteptată la retenţie nu iese din ea (backup-ul urcat rămâne reuşit)", False, repr(e))
        finally:
            backup_dest.list_backups = real_list
    finally:
        backup_dest._ftps_op = real
    # ── o singură verificare / restaurare de fişier odată (memorie + disc) ───────────────────
    async with backup_api._check_gate():
        try:
            backup_api._check_gate()
            busy = None
        except ApiError as e:
            busy = (e.status_code, e.code)
        check("a doua verificare în paralel e refuzată cu 409, nu pusă la coadă", busy == (409, "backup.busy"), str(busy))
    check("după ce prima se termină, poarta e liberă", not backup_api._CHECK_GATE.locked())
    seen = {}

    def probe():
        seen["budget"] = backup._BUDGET.get()
        seen["untrusted"] = backup._UNTRUSTED.get()
    await asyncio.to_thread(backup_api._budgeted, probe)
    check("verificarea unui fişier încărcat rulează cu rezervă de disc şi cu baza în proces separat",
          seen.get("budget") == backup.HEADROOM_MIN and seen.get("untrusted") is True, str(seen))
    use("buget")
    big = member("webterm.db", mk_db(os.path.join(ROOT, "seed2.db"))) + member("secret", SECRET) \
        + member("transcripts/", typ=b"5") + member("transcripts/a.out", b"\0" * (24 << 20))

    def no_room():
        with backup.write_budget(1 << 60):          # rezervă imposibilă: orice scriere trebuie refuzată
            return backup.verify_restorable(archive(big), PW)
    try:
        await asyncio.to_thread(no_room)
        got = "OK"
    except backup.NoSpace:
        got = "NoSpace"
    except Exception as e:  # noqa: BLE001
        got = repr(e)[:120]
    check("şi despachetarea unei arhive 3.7 respectă rezerva de disc", got == "NoSpace", got)


def main():
    # ── un `.wtx` într-o arhivă 3.7 (lăsa volumul „ambiguu": fără backup, apoi fără pornire) ────
    legacy_volume("wtx")
    wtx = "transcripts/%s.out.%s.wtx" % ("a" * 32, "b" * 32)
    blob = archive(*good(), member("transcripts/", typ=b"5"), member(wtx, b"x"))
    for what, fn in (("verify", backup.verify_restorable), ("restore", backup.stage_restore)):
        r = run(fn, blob, PW)
        check("%s refuză un .wtx într-o arhivă 3.7" % what, r[0] != "OK" and "unexpected-member" in r[1], str(r)[:120])
    check("generaţiile .wtx rămân permise într-un set protejat", backup._allowed(wtx, False, "wts1")
          and not backup._allowed(wtx, False, "legacy"))

    # ── nume cu „\n" la coadă ────────────────────────────────────────────────────────────────
    r = run(backup.verify_restorable, archive(*good(), member("transcripts/", typ=b"5"), member("transcripts/a.out\n", b"x")), PW)
    check("un nume de membru cu rând nou la coadă e refuzat", r[0] != "OK", str(r)[:120])

    # ── baza din arhivă: coloană generată scumpă, tabele virtuale, termen ────────────────────
    slow = "CREATE TABLE users(id INTEGER PRIMARY KEY, email TEXT, created AS (length(replace(hex(zeroblob(20000000 + id)),'0','1'))))"
    db = mk_db(os.path.join(ROOT, "slow.db"), users_sql=slow,
               extra=[("INSERT INTO users(id) VALUES(?)", (i,)) for i in range(40)])
    t0 = time.monotonic()
    r = run(backup.verify_restorable, archive(member("webterm.db", db), member("secret", SECRET)), PW)
    took = time.monotonic() - t0
    check("o coloană generată în `users` e refuzată repede (era 0,5 s pe rând, fără limită)",
          r[0] == "ValueError" and "not an ordinary table" in r[1] and took < 10, "%s %.1fs" % (str(r)[:100], took))
    con = sqlite3.connect(":memory:")
    try:
        con.execute("CREATE VIRTUAL TABLE t USING fts5(x)")
        fts = True
    except sqlite3.Error:
        fts = False
    con.close()
    if fts:
        db = mk_db(os.path.join(ROOT, "virt.db"), users_sql="CREATE VIRTUAL TABLE users USING fts5(email, created)")
        r = run(backup.verify_restorable, archive(member("webterm.db", db), member("secret", SECRET)), PW)
        check("`users` ca tabelă virtuală e refuzată", r[0] == "ValueError" and "not an ordinary table" in r[1], str(r)[:120])
    # ── o singură expresie fără salturi: un termen pe handler-ul SQLite nu o întrerupea, iar
    # memoria creştea cu fiecare termen (revizuire: 874 B încărcaţi → 73 s şi 5 GB). Procesul-copil
    # e oprit de sistem: la termen sau la plafonul de memorie.
    term = "length(replace(hex(zeroblob(20000000+a)),'0','1'))"
    bomb = ["CREATE TABLE extra(a INTEGER)", "INSERT INTO extra VALUES(1)"]
    con = sqlite3.connect(os.path.join(ROOT, "bomb.db"))
    con.close()
    db = mk_db(os.path.join(ROOT, "bomb.db"), extra=bomb)
    con = sqlite3.connect(os.path.join(ROOT, "bomb.db"))
    con.execute("PRAGMA writable_schema=ON")
    # indexul se scrie direct în schemă (crearea lui normală ar plăti aici costul expresiei)
    con.execute("INSERT INTO sqlite_master(type,name,tbl_name,rootpage,sql) VALUES('index','extra_i','extra',?,?)",
                (con.execute("SELECT rootpage FROM sqlite_master WHERE name='extra'").fetchone()[0] + 0,
                 "CREATE INDEX extra_i ON extra(%s)" % "+".join([term] * 64)))
    con.commit()
    con.close()
    with open(os.path.join(ROOT, "bomb.db"), "rb") as f:
        db = f.read()
    old = backup.DB_CHECK_SECS
    backup.DB_CHECK_SECS = 3
    try:
        t0 = time.monotonic()
        r = run(backup.verify_restorable, archive(member("webterm.db", db), member("secret", SECRET)), PW)
        took = time.monotonic() - t0
        check("o bază-capcană e refuzată în limita de timp şi memorie (%.1f s)" % took,
              r[0] == "ValueError" and took < 8, "%s %.1fs" % (str(r)[:120], took))
    finally:
        backup.DB_CHECK_SECS = old
    # ── şi INVENTARUL valorilor criptate rulează în procesul separat (a doua revizuire: rula în
    # procesul gateway-ului, pe aceeaşi bază străină)
    big_json = "[" + ",".join(["{}"] * 12000000) + "]"           # ~36 MB → sute de MB la parsare
    db = mk_db(os.path.join(ROOT, "json.db"), extra=[("INSERT INTO app_settings VALUES('x', ?)", (big_json,))])
    del big_json
    import resource
    before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    t0 = time.monotonic()
    r = run(backup.verify_restorable, archive(member("webterm.db", db), member("secret", SECRET)), PW)
    took = time.monotonic() - t0
    grew = (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - before) >> 10
    del db
    check("JSON uriaş în app_settings: refuzat de procesul separat, fără ca memoria gateway-ului să crească (+%d MiB)" % grew,
          r[0] == "ValueError" and grew < 200, "%s +%d MiB %.1fs" % (str(r)[:120], grew, took))
    view = ["CREATE VIEW v AS SELECT 1 AS id, %s AS x_encrypted" % "+".join(["hex(zeroblob(20000000))"] * 16)]
    try:
        db = mk_db(os.path.join(ROOT, "fts.db"),
                   extra=view + ["CREATE VIRTUAL TABLE t USING fts5(x_encrypted, content='v', content_rowid='id')"])
    except sqlite3.Error:
        db = None
    if db is not None:
        before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        t0 = time.monotonic()
        r = run(backup.verify_restorable, archive(member("webterm.db", db), member("secret", SECRET)), PW)
        grew = (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - before) >> 10
        check("tabelă virtuală peste un view cu expresie grea: refuzată repede, fără memorie în gateway",
              r[0] == "ValueError" and time.monotonic() - t0 < 10 and grew < 200, "%s +%d MiB" % (str(r)[:120], grew))
    # ── arhive 3.7 LEGITIME cu valori mari: plafoanele procesului separat nu au voie să le refuze
    # (ultima revizuire: o cheie SSH RSA-4096 criptată are ~4,6 KiB; 120 de hosturi cu chei
    # RSA-2048 umplu bugetul cu 256 de tokenuri de câte 2,4 KiB)
    fer = Fernet(base64.urlsafe_b64encode(SECRET))
    one = fer.encrypt(b"K" * 3400).decode()
    db = mk_db(os.path.join(ROOT, "rsa4096.db"), token=False,
               extra=[("INSERT INTO hosts(cred_encrypted) VALUES(?)", (one,))])
    r = run(backup.verify_restorable, archive(member("webterm.db", db), member("secret", SECRET)), PW)
    check("arhivă 3.7 cu o cheie SSH mare (token de %d caractere): acceptată" % len(one), r[0] == "OK", str(r)[:140])
    many = [("INSERT INTO hosts(cred_encrypted) VALUES(?)", (fer.encrypt(b"k" * 1700).decode(),)) for _ in range(300)]
    db = mk_db(os.path.join(ROOT, "many.db"), token=False, extra=many)
    r = run(backup.verify_restorable, archive(member("webterm.db", db), member("secret", SECRET)), PW)
    check("arhivă 3.7 cu 300 de hosturi cu chei: acceptată", r[0] == "OK", str(r)[:140])
    wrong = Fernet(base64.urlsafe_b64encode(b"W" * 32)).encrypt(b"pw").decode()
    db = mk_db(os.path.join(ROOT, "wrong.db"), token=False,
               extra=[("INSERT INTO hosts(cred_encrypted) VALUES(?)", (wrong,))])
    r = run(backup.verify_restorable, archive(member("webterm.db", db), member("secret", SECRET)), PW)
    check("…iar o cheie care nu deschide nimic din bază e tot refuzată", r[0] == "ValueError" and "does not open" in r[1], str(r)[:140])
    # aceeaşi bază, verificată ca snapshot PROPRIU (în proces), nu are termenul încărcărilor:
    # o bază legitimă mare trebuie să poată fi salvată şi restaurată
    db = mk_db(os.path.join(ROOT, "rows.db"), extra=["CREATE TABLE extra(id INTEGER PRIMARY KEY, v TEXT)"]
               + [("INSERT INTO extra(v) VALUES(?)", ("x" * 50,)) for _ in range(3000)])
    backup.DB_CHECK_SECS = -1
    try:
        try:
            since = backup._check_db(os.path.join(ROOT, "rows.db"))
            own = ("OK", since)
        except Exception as e:  # noqa: BLE001
            own = (type(e).__name__, str(e))
        check("verificarea unei baze proprii nu are termenul încărcărilor", own == ("OK", 1000.0), str(own)[:120])
        r = run(backup.verify_restorable, archive(member("webterm.db", db), member("secret", SECRET)), PW)
        check("…iar una încărcată, cu termenul depăşit, e refuzată", r[0] == "ValueError" and "too long" in r[1], str(r)[:120])
    finally:
        backup.DB_CHECK_SECS = old
    for label, val in (("BLOB", b"\xff"), ("+Inf", float("inf")), ("text", "abc")):
        db = mk_db(os.path.join(ROOT, "since.db"), extra=[("UPDATE users SET created=?", (val,))])
        r = run(backup.verify_restorable, archive(member("webterm.db", db), member("secret", SECRET)), PW)
        v = r[1].get("users_since") if r[0] == "OK" else "?"
        check("users.created = %s: `users_since` e număr finit sau lipsă" % label,
              r[0] == "OK" and (v is None or (isinstance(v, (int, float)) and v == v and abs(v) != float("inf"))), str(r)[:120])
    deep = "[" * 100000 + "]" * 100000
    db = mk_db(os.path.join(ROOT, "deep.db"), extra=[("INSERT INTO app_settings VALUES('x', ?)", (deep,))])
    r = run(backup.verify_restorable, archive(member("webterm.db", db), member("secret", SECRET)), PW)
    check("JSON imbricat absurd în app_settings: refuz, nu RecursionError", r[0] == "ValueError", str(r)[:120])

    # ── parametri KDF pe care biblioteca îi refuză (ieşeau ca MemoryError → 500) ─────────────
    for log2n, rr, pp in ((20, 1, 1), (16, 1, 1)):
        r = run(wtbk.check_kdf_params, log2n, rr, pp)
        check("KDF log2n=%d r=%d: refuzat ca fişier invalid" % (log2n, rr), r[0] == "WtbkError", str(r))
    check("parametrii KDF obişnuiţi trec", run(wtbk.check_kdf_params, 15, 8, 1)[0] == "OK")

    # ── temp-ul snapshot-ului programat nu urmează un symlink pus dinainte ───────────────────
    legacy_volume("tmp")
    victim = os.path.join(ROOT, "victima.txt")
    with open(victim, "w") as f:
        f.write("pretios\n")
    b = config.DATA_DIR / "backups"
    b.mkdir(exist_ok=True)
    now = int(time.time())
    for s in range(now, now + 10):
        os.symlink(victim, str(b / ("webterm-%s.wtsnap.tmp" % time.strftime("%Y%m%d-%H%M%S", time.gmtime(s)))))
    name = backup.run_scheduled_backup()
    with open(victim) as f:
        check("snapshot-ul programat nu scrie prin symlink-ul de la numele temp-ului", f.read() == "pretios\n")
    check("snapshot-ul stocat e fişier obişnuit", not os.path.islink(str(b / name)) and os.path.getsize(str(b / name)) > 0)
    for f in b.glob("*.tmp"):
        f.unlink()

    # ── un `.wtsnap` symlink nu livrează alt fişier ──────────────────────────────────────────
    os.symlink(str(config.DATA_DIR / "secret"), str(b / "leg.wtsnap"))
    r = run(backup.encrypt_stored, "leg.wtsnap", PW)
    check("descărcarea unui .wtsnap care e symlink: refuzată", r[0] == "FileNotFoundError", str(r)[:100])
    r = run(backup.verify_stored, "leg.wtsnap")
    check("verificarea unui .wtsnap care e symlink: refuzată", r[0] == "FileNotFoundError", str(r)[:100])
    r = run(backup.encrypt_stored, name, PW)
    check("un .wtsnap obişnuit se descarcă în continuare", r[0] == "OK" and len(r[1]) > 0, str(r)[:100])
    check("…şi se verifică", run(backup.verify_stored, name)[0] == "OK")
    os.unlink(str(b / "leg.wtsnap"))

    # ── directorul de verificare înlocuit după extragere ─────────────────────────────────────
    legacy_volume("swap")
    evil = os.path.join(ROOT, "set-strain")
    os.makedirs(evil)
    mk_db(os.path.join(evil, "webterm.db"), email="plantat@rau.ro", token=False)
    swapped = {}
    real_extract = backup._extract_legacy_strict

    def extract_then_swap(raw, td, *a, **kw):
        out = real_extract(raw, td, *a, **kw)
        if os.path.basename(td).startswith(".restore-verify-") and not swapped:
            os.rename(td, td + ".orig")
            os.rename(evil, td)
            swapped["at"] = td
        return out
    backup._extract_legacy_strict = extract_then_swap
    try:
        r = run(backup.stage_restore, archive(*good()), PW)
    finally:
        backup._extract_legacy_strict = real_extract
    check("înlocuirea a avut loc în test", bool(swapped))
    # varianta cu symlink: `rmtree` nu-l scotea, iar rămas la numele setului bloca volumul
    legacy_volume("swaplink")
    evil2 = os.path.join(ROOT, "set-strain-2")
    os.makedirs(evil2)
    mk_db(os.path.join(evil2, "webterm.db"), email="plantat@rau.ro", token=False)
    done = {}

    def extract_then_link(raw, td, *a, **kw):
        out = real_extract(raw, td, *a, **kw)
        if os.path.basename(td).startswith(".restore-verify-") and not done:
            os.rename(td, td + ".orig")
            os.symlink(evil2, td)
            done["at"] = td
        return out
    backup._extract_legacy_strict = extract_then_link
    try:
        r2 = run(backup.stage_restore, archive(*good()), PW)
    finally:
        backup._extract_legacy_strict = real_extract
    check("un symlink la calea de verificare: refuzat", bool(done) and r2[0] == "ValueError", str(r2)[:120])
    check("…şi nu rămâne nimic la numele setului (volumul nu devine ambiguu)",
          not os.path.lexists(str(config.DATA_DIR / "restore-pending")), str(os.listdir(str(config.DATA_DIR))))
    r3 = run(backup.volume_kind)
    check("…deci volumul rămâne utilizabil", r3[0] == "OK", str(r3)[:120])
    r3 = run(backup.stage_restore, archive(*good()), PW)
    check("…şi următoarea restaurare se poate pregăti", r3[0] == "OK", str(r3)[:120])
    legacy_volume("swap")
    check("staging-ul refuză un director de verificare înlocuit", r[0] == "ValueError" and "replaced" in r[1], str(r)[:120])
    run(backup.apply_pending_restore)
    check("baza vie a rămas a proprietarului", users() == ["owner@viu.ro"], str(users()))
    # şi drumul normal merge în continuare, cap la cap
    legacy_volume("normal")
    r = run(backup.stage_restore, archive(*good()), PW)
    check("o restaurare obişnuită se pregăteşte", r[0] == "OK", str(r)[:120])
    r = run(backup.apply_pending_restore)
    check("…şi se aplică la pornire", r[0] == "OK" and users() == ["strain@exemplu.ro"], "%s %s" % (str(r)[:80], users()))

    asyncio.run(ftps_checks())
    shutil.rmtree(ROOT, ignore_errors=True)
    print(f"\n{ok}/{total}")
    return ok == total


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
