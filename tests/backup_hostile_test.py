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
    try:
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
    await asyncio.to_thread(backup_api._budgeted, probe)
    check("verificarea rulează sub bugetul de disc al operaţiilor host", isinstance(seen.get("budget"), int) and seen["budget"] > 0, str(seen))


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
    # termenul însuşi, pe o bază obişnuită cu destule rânduri: un termen deja trecut o opreşte
    db = mk_db(os.path.join(ROOT, "rows.db"), extra=["CREATE TABLE extra(id INTEGER PRIMARY KEY, v TEXT)"]
               + [("INSERT INTO extra(v) VALUES(?)", ("x" * 50,)) for _ in range(3000)])
    blob = archive(member("webterm.db", db), member("secret", SECRET))
    check("aceeaşi bază trece când are timp", run(backup.verify_restorable, blob, PW)[0] == "OK")
    old = backup.DB_CHECK_SECS
    backup.DB_CHECK_SECS = -1
    try:
        r = run(backup.verify_restorable, blob, PW)
        check("verificarea bazei se opreşte la termen", r[0] == "ValueError" and "too long" in r[1], str(r)[:120])
    finally:
        backup.DB_CHECK_SECS = old
    # câteva rânduri foarte scumpe (index pe expresie): termenul le prinde, nu sare peste ele
    heavy = ["CREATE TABLE extra(id INTEGER PRIMARY KEY)",
             "CREATE INDEX extra_i ON extra(length(replace(hex(zeroblob(20000000 + id)),'0','1')))"]
    db = mk_db(os.path.join(ROOT, "heavy.db"), extra=heavy + [("INSERT INTO extra(id) VALUES(?)", (i,)) for i in range(8)])
    backup.DB_CHECK_SECS = 1
    try:
        t0 = time.monotonic()
        r = run(backup.verify_restorable, archive(member("webterm.db", db), member("secret", SECRET)), PW)
        took = time.monotonic() - t0
        check("opt rânduri de câte ~0,4 s nu ocolesc un termen de 1 s", r[0] == "ValueError" and "too long" in r[1],
              "%s %.1fs" % (str(r)[:100], took))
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
