"""Backup / restore din Settings (gateway/app/backup.py).

Verifică: roundtrip criptare (scrypt→AES-GCM), respingerea parolei greșite / fișierului
străin, snapshot crash-consistent (VACUUM INTO) cu cheia seifului, backup-uri programate +
retenție, și fluxul stage→apply al restore-ului (swap DB + cheie la boot). Fără WS/HTTP."""
import contextlib
import errno
import fcntl
import os
import sqlite3
import sys
import tempfile
import time

os.environ["WEBTERM_DATA_DIR"] = tempfile.mkdtemp()
os.environ.setdefault("WEBTERM_PUBLIC_URL", "http://127.0.0.1:8000")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "gateway"))

from app import backup, config  # noqa: E402

ok = 0
total = 0


def check(name, cond, detail=""):
    global ok, total
    total += 1
    ok += 1 if cond else 0
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + ("" if cond else f"  --  {detail}"))


def _seed_db(email="a@b.c"):
    config.ensure_dirs()
    con = sqlite3.connect(str(config.DB_PATH))
    con.execute("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT, created REAL)")
    # RC-M1: verificarea 3.7 trece prin extractorul strict, care cere schema minimă EverShell
    for t, field in (("hosts", "enroll_token"), ("sessions", "share_token")):
        con.execute("CREATE TABLE IF NOT EXISTS %s(id INTEGER PRIMARY KEY, %s TEXT)" % (t, field))
        con.execute("INSERT OR REPLACE INTO %s VALUES(1, 'fixture')" % t)
    for t in ("web_sessions", "replay_links", "replay_opens", "email_challenges"):
        con.execute("CREATE TABLE IF NOT EXISTS %s(id INTEGER PRIMARY KEY)" % t)
        con.execute("INSERT OR IGNORE INTO %s VALUES(1)" % t)
    con.execute("CREATE TABLE IF NOT EXISTS enroll_groups(revoked INTEGER)")
    con.execute("INSERT INTO enroll_groups VALUES(0)")
    con.execute("CREATE TABLE IF NOT EXISTS app_settings(key TEXT PRIMARY KEY, value TEXT)")
    con.execute("INSERT OR REPLACE INTO app_settings VALUES('scim_token_hash','fixture')")
    con.execute("CREATE TABLE IF NOT EXISTS api_tokens(token_hash TEXT)")
    con.execute("INSERT INTO api_tokens VALUES(?)", ("fixture-automation",))
    con.execute("DELETE FROM users")
    con.execute("INSERT INTO users(email, created) VALUES(?, 1000)", (email,))
    con.commit()
    con.close()
    (config.DATA_DIR / "secret").write_bytes(b"S" * 32)


# Producţia rulează containerul read_only cu /tmp tmpfs de 64 MiB (3.8 rc3: backup-ul cu
# transcripturi murea cu ENOSPC). Orice temporar fără `dir=` explicit (= directorul temporar al
# sistemului) eşuează aici ca acolo, şi e numărat: backup-ul trebuie să lucreze pe volum.
_TMP_POS = {"mkstemp": 2, "mkdtemp": 2, "TemporaryDirectory": 2, "TemporaryFile": 6,
            "NamedTemporaryFile": 6, "SpooledTemporaryFile": 7}


@contextlib.contextmanager
def system_tmp_full():
    hits = []
    saved = {n: getattr(tempfile, n) for n in _TMP_POS}

    def wrap(n, f):
        def g(*a, **kw):
            d = kw.get("dir", a[_TMP_POS[n]] if len(a) > _TMP_POS[n] else None)
            if d is None:
                hits.append(n)
                raise OSError(errno.ENOSPC, "No space left on device (test: the system temp dir is full)")
            return f(*a, **kw)
        return g
    for n, f in saved.items():
        setattr(tempfile, n, wrap(n, f))
    try:
        yield hits
    finally:
        for n, f in saved.items():
            setattr(tempfile, n, f)


def work_entries():
    d = config.DATA_DIR / "backups" / backup.WORK_DIR
    return sorted(os.listdir(d)) if d.is_dir() else []


def workdir_tests():
    print("== backup scratch on the data volume, never the system temp dir ==")
    tdir = config.TRANSCRIPT_DIR
    tdir.mkdir(parents=True, exist_ok=True)
    (tdir / "big.out").write_bytes(os.urandom(256 * 1024))
    with system_tmp_full() as hits:
        snap = backup.make_snapshot(include_transcripts=True)
        blob = backup.make_encrypted("parola-tare", include_transcripts=True)
        name = backup.run_scheduled_backup(include_transcripts=True)
        info = backup.verify(blob, "parola-tare")
    check("legacy: snapshot, download, scheduled backup and verify with the system temp dir full",
          snap and info["has_transcripts"] and (config.DATA_DIR / "backups" / name).is_file() and hits == [],
          hits)
    check("…the work dir is 0700 and left empty", work_entries() == []
          and (os.stat(config.DATA_DIR / "backups" / backup.WORK_DIR).st_mode & 0o777) == 0o700)
    check("a legacy volume with backups/.work stays legacy (not a 3.8 trace)", backup.volume_kind() == "legacy")
    # eşec la mijloc: temporarele dispar
    orig = backup.sqlite3.connect

    def boom(*a, **kw):
        raise OSError(errno.EIO, "test: I/O error")
    backup.sqlite3.connect = boom
    try:
        try:
            backup.make_snapshot(include_transcripts=True)
            failed = False
        except OSError:
            failed = True
    finally:
        backup.sqlite3.connect = orig
    check("a failed backup leaves nothing in the work dir", failed and work_entries() == [])
    # sweep: rest de crash (lock liber, vechi) şters; unul ţinut de o operaţie vie sau proaspăt rămâne
    wd = config.DATA_DIR / "backups" / backup.WORK_DIR
    old = time.time() - 3600
    (wd / "op-dead").mkdir()
    (wd / "op-dead" / "webterm.db").write_bytes(b"x" * 1000)
    (wd / "stray-file").write_bytes(b"y")
    (wd / "op-live").mkdir()
    (wd / "op-young").mkdir()
    for n in ("op-dead", "stray-file", "op-live"):
        os.utime(wd / n, (old, old))
    held = os.open(str(wd / "op-live"), os.O_RDONLY | os.O_DIRECTORY)
    fcntl.flock(held, fcntl.LOCK_EX)
    try:
        n = backup.sweep_work()
        kept = work_entries()
        with backup.work_dir() as td:
            inside = os.path.isdir(td) and os.path.dirname(td) == str(wd)
        after_op = work_entries()
    finally:
        os.close(held)
    check("boot sweep: dead entries removed, a locked (in use) and a fresh one kept",
          n == 2 and kept == ["op-live", "op-young"], (n, kept))
    check("work_dir() lives under backups/.work and is removed after use", inside and after_op == ["op-live", "op-young"],
          after_op)
    os.utime(wd / "op-live", (old, old))
    os.utime(wd / "op-young", (old, old))
    check("…once released, the next sweep removes them", backup.sweep_work() == 2 and work_entries() == [])
    # .work ca symlink → refuz, nu urmat
    os.rmdir(wd)
    elsewhere = tempfile.mkdtemp()
    os.symlink(elsewhere, wd)
    try:
        try:
            with backup.work_dir():
                pass
            refused = False
        except ValueError:
            refused = True
    finally:
        os.unlink(wd)
        os.rmdir(elsewhere)
    check("backups/.work as a symlink → refused, never followed", refused)


def receipt_tests(blob):
    """3.9 (EVENT-PUBLISHING.md §12.1): chitanţa pe calea legacy — id-ul aplicării (sidecar-ul
    `apply-id`) publicat durabil ÎNAINTEA copiilor, aceeaşi chitanţă la reluarea aceleiaşi aplicări,
    una nouă la o aplicare nouă, staging-uri mai vechi (fără sidecar) suportate."""
    print("── restore receipt (legacy path)")
    rd = backup._restore_dir()

    def email():
        con = sqlite3.connect(str(config.DB_PATH))
        try:
            return con.execute("SELECT email FROM users").fetchone()[0]
        finally:
            con.close()

    def set_email(e):
        con = sqlite3.connect(str(config.DB_PATH))
        con.execute("UPDATE users SET email=?", (e,))
        con.commit()
        con.close()

    set_email("live@x")
    backup.stage_restore(blob, "parola-tare")
    aid = (rd / backup.APPLY_ID_NAME).read_text()
    check("receipt: staging-ul 3.9 are sidecar-ul apply-id (128 biţi hex)", len(aid) == 32
          and int(aid, 16) >= 0, aid)
    steps = []
    backup._fault = steps.append
    try:
        backup.apply_pending_restore()
    finally:
        backup._fault = None
    r = backup.read_receipt()
    check("receipt: scrisă, path legacy, apply = sidecar-ul", r["kind"] == "parsed"
          and r["doc"]["path"] == "legacy" and r["doc"]["apply"] == aid, r)
    with sqlite3.connect(config.DB_PATH) as restored:
        for table in ("api_tokens", "web_sessions", "replay_links", "replay_opens", "email_challenges"):
            check("restore clears " + table, not restored.execute("SELECT 1 FROM " + table).fetchone())
        check("restore clears enrollment and live links and keeps their hosts and sessions",
              restored.execute("SELECT enroll_token FROM hosts WHERE id=1").fetchone() == (None,)
              and restored.execute("SELECT share_token FROM sessions WHERE id=1").fetchone() == (None,))
        check("restore revokes group enrollment and SCIM",
              not restored.execute("SELECT 1 FROM enroll_groups WHERE revoked=0").fetchone()
              and not restored.execute("SELECT 1 FROM app_settings WHERE key='scim_token_hash'").fetchone())
    check("receipt: DB-ul restaurat, staging-ul şi flagul consumate", email() == "a@b.c"
          and not rd.exists() and not backup._restore_flag().exists())
    check("receipt: sidecar-ul existent nu se rescrie (niciun pas legacy:apply-id)",
          "legacy:apply-id" not in steps, steps)
    first = r["identity"]

    # staging mai vechi (fără sidecar): apply-ul îl creează ca prim pas, ÎNAINTEA copiilor
    set_email("live@x")
    backup.stage_restore(blob, "parola-tare")
    (rd / backup.APPLY_ID_NAME).unlink()
    seen = []

    def crash_after_sidecar(name):
        seen.append(name)
        if name == "legacy:apply-id":
            raise RuntimeError("crash right after the sidecar's fsync")
    backup._fault = crash_after_sidecar
    try:
        backup.apply_pending_restore()
        check("receipt: crash injectat după sidecar", False)
    except RuntimeError:
        pass
    finally:
        backup._fault = None
    aid2 = (rd / backup.APPLY_ID_NAME).read_text()
    check("receipt: staging pre-3.9 → sidecar creat înaintea oricărei copii (DB-ul încă cel live)",
          len(aid2) == 32 and aid2 != aid and email() == "live@x")
    check("receipt: …şi nicio chitanţă nouă încă", backup.read_receipt()["identity"] == first)
    # crash DUPĂ chitanţă, înaintea ştergerii staging-ului → reluarea păstrează aceeaşi chitanţă
    backup._fault = lambda n: (_ for _ in ()).throw(RuntimeError(n)) if n == "receipt:written" else None
    try:
        backup.apply_pending_restore()
    except RuntimeError:
        pass
    finally:
        backup._fault = None
    mid = backup.read_receipt()
    check("receipt: reluarea citeşte ACELAŞI apply id (sidecar-ul durabil)", mid["kind"] == "parsed"
          and mid["doc"]["apply"] == aid2 and mid["identity"] != first, mid)
    check("receipt: crash după chitanţă → staging-ul încă acolo", rd.exists() and backup._restore_flag().exists())
    backup.apply_pending_restore()
    check("receipt: reluarea aceleiaşi aplicări păstrează id-ul chitanţei",
          backup.read_receipt()["identity"] == mid["identity"] and not rd.exists())

    # ordinea durabilă: fiecare fsync eşuat pe rând → apply-ul ridică, reluarea converge la aceeaşi
    # chitanţă (acelaşi apply id) şi la DB-ul din backup
    set_email("live@x")
    backup.stage_restore(blob, "parola-tare")
    aid3 = (rd / backup.APPLY_ID_NAME).read_text()
    calls = [0]
    orig = backup._fsync

    def counting(fd):
        calls[0] += 1
        return orig(fd)
    # numărăm fsync-urile unui apply întreg pe o copie a staging-ului
    import shutil
    spare = os.path.join(tempfile.mkdtemp(), "set")      # în afara volumului (restore-pending.* = format nou)
    shutil.copytree(str(rd), spare)
    flag_raw = backup._restore_flag().read_bytes()
    backup._fsync = counting
    try:
        backup.apply_pending_restore()
    finally:
        backup._fsync = orig
    n = calls[0]
    check("receipt: apply-ul legacy face fsync pe fişiere şi directoare (≥ 6)", n >= 6, n)
    ids, good = set(), True
    for i in range(1, n + 1):
        set_email("live@x")
        if rd.exists():
            shutil.rmtree(str(rd))
        shutil.copytree(spare, str(rd))
        backup._restore_flag().write_bytes(flag_raw)
        k = [0]

        def fail_nth(fd, i=i):
            k[0] += 1
            if k[0] == i:
                raise OSError("injected fsync failure")
            return orig(fd)
        backup._fsync = fail_nth
        try:
            backup.apply_pending_restore()
        except OSError:
            pass
        finally:
            backup._fsync = orig
        if rd.exists():
            backup.apply_pending_restore()
        r = backup.read_receipt()
        ids.add(r.get("identity"))
        if not (r["kind"] == "parsed" and r["doc"]["apply"] == aid3 and email() == "a@b.c" and not rd.exists()):
            good = False
    shutil.rmtree(os.path.dirname(spare), ignore_errors=True)
    check("receipt: un fsync eşuat în orice punct (%d) → reluarea converge (DB restaurat, chitanţa aplicării)" % n,
          good)
    check("receipt: excluderi — nu intră în snapshot", "restore-receipt.json" not in
          __import__("tarfile").open(fileobj=__import__("io").BytesIO(backup.make_snapshot())).getnames())
    check("receipt: volumul rămâne legacy cu chitanţa prezentă", backup.volume_kind() == "legacy")


def main():
    _seed_db()

    # 1) criptare roundtrip + meta corectă
    blob = backup.make_encrypted("parola-tare", include_transcripts=False)
    check("magic WTBK1", blob[:5] == b"WTBK1")
    info = backup.verify(blob, "parola-tare")
    check("verify: are secret", info["has_secret"] is True)
    check("verify: users_since păstrat", info["users_since"] == 1000)

    # 2) parolă greșită → ValueError, nu date
    try:
        backup.verify(blob, "gresita-rau")
        check("parolă greșită respinsă", False, "a acceptat parola greșită")
    except ValueError:
        check("parolă greșită respinsă", True)

    # 3) fișier străin → ValueError (fără magic)
    try:
        backup.decrypt(b"nu-e-un-backup-webterm-deloc", "parola-tare")
        check("fișier străin respins", False)
    except ValueError:
        check("fișier străin respins", True)

    # 4) parola prea scurtă e treaba endpointului; aici doar că derivarea diferă pe salt
    b2 = backup.encrypt(b"x", "p")
    b3 = backup.encrypt(b"x", "p")
    check("nonce/salt aleator (blob-uri diferite)", b2 != b3)

    # 5) backup programat necriptat + list + retenție
    name = backup.run_scheduled_backup()
    check("scheduled backup .wtsnap", name.endswith(".wtsnap"))
    check("apare în list_backups", any(b["name"] == name for b in backup.list_backups()))
    # retenția: un fișier vechi de 8 zile dispare
    old = config.DATA_DIR / "backups" / "webterm-old.wtsnap"
    old.write_bytes(b"x")
    os.utime(old, (time.time() - 8 * 86400, time.time() - 8 * 86400))
    backup.prune_backups()
    check("retenție: >7 zile șters", not old.exists())
    check("retenție: recent păstrat", (config.DATA_DIR / "backups" / name).exists())

    # 6) encrypt_stored → download criptat cu parola userului
    enc = backup.encrypt_stored(name, "alta-parola")
    check("encrypt_stored verificabil", backup.verify(enc, "alta-parola")["has_secret"])

    # 7) encrypt_stored: nume cu traversare respins
    try:
        backup.encrypt_stored("../../etc/passwd", "x" * 8)
        check("encrypt_stored anti-traversal", False)
    except ValueError:
        check("encrypt_stored anti-traversal", True)

    # 8) stage + apply restore readuce starea veche
    con = sqlite3.connect(str(config.DB_PATH))
    con.execute("UPDATE users SET email='SCHIMBAT@x.y'")
    con.commit()
    con.close()
    backup.stage_restore(blob, "parola-tare")
    check("flag de restore scris", backup._restore_flag().exists())
    # reîncercabil: staging păstrează sursele (copy, nu move) până la commit
    check("staging are DB + secret înainte de apply",
          (backup._restore_dir() / "webterm.db").exists() and (backup._restore_dir() / "secret").exists())
    applied = backup.apply_pending_restore()
    check("apply_pending_restore = True", applied is True)
    check("staging șters DUPĂ apply (commit)", not backup._restore_dir().exists())
    check("fără temp .restoring rezidual",
          not list(config.DATA_DIR.glob("*.restoring")))
    con = sqlite3.connect(str(config.DB_PATH))
    email = con.execute("SELECT email FROM users").fetchone()[0]
    con.close()
    check("DB readus la starea din backup", email == "a@b.c", "email=%r" % email)
    check("flag curățat după apply", not backup._restore_flag().exists())
    # pre-restore are sufix .keep → NU apare în list_backups (glob *.wtsnap) și scapă de
    # retenție; îl căutăm direct în dir-ul de backups
    pre = list((config.DATA_DIR / "backups").glob("pre-restore-*.wtsnap.keep"))
    check("plasă de siguranță pre-restore creată (exemptă de retenție)", len(pre) >= 1,
          "găsite=%d" % len(pre))

    # 9) boot fără flag → no-op
    check("apply fără flag = no-op", backup.apply_pending_restore() is False)
    receipt_tests(blob)

    # 10) DB corupt în backup → refuzat la stage (integrity_check)
    bad = backup.encrypt(b"nu e un tar gzip valid", "p" * 8)
    try:
        backup.stage_restore(bad, "p" * 8)
        check("restore refuză conținut invalid", False)
    except ValueError:
        check("restore refuză conținut invalid", True)

    # 11) backup FĂRĂ cheia seifului (incomplet / de la alt instrument) → refuzat la stage
    import io as _io, tarfile as _tf
    buf = _io.BytesIO()
    with _tf.open(fileobj=buf, mode="w:gz") as tar:
        tar.add(str(config.DB_PATH), arcname="webterm.db")   # doar DB, fără 'secret'
    nosecret = backup.encrypt(buf.getvalue(), "p" * 8)
    check("_inspect vede lipsa cheii", backup.verify(nosecret, "p" * 8)["has_secret"] is False)
    try:
        backup.stage_restore(nosecret, "p" * 8)
        check("restore refuză backup fără cheia seifului", False)
    except ValueError:
        check("restore refuză backup fără cheia seifului", True)

    # #5 (audit): bombă de compresie — plafon pe conţinutul DECOMPRIMAT (un tar.gz mic care
    # expandează la zeci de GB umple discul la _inspect/extractall). Coborâm plafonul sub
    # dimensiunea DB-ului real ca să declanşăm refuzul fără a genera GB.
    _orig_cap = backup.RESTORE_MAX_UNCOMPRESSED
    backup.RESTORE_MAX_UNCOMPRESSED = 100
    try:
        buf2 = _io.BytesIO()
        with _tf.open(fileobj=buf2, mode="w:gz") as tar:
            tar.add(str(config.DB_PATH), arcname="webterm.db")
        bomb = backup.encrypt(buf2.getvalue(), "p" * 8)
        try:
            backup.verify(bomb, "p" * 8)
            check("restore refuză o bombă de compresie (peste plafon decomprimat)", False)
        except ValueError as e:
            check("restore refuză o bombă de compresie (peste plafon decomprimat)",
                  ("bomb" in str(e).lower()) or ("prea mare" in str(e).lower()))
    finally:
        backup.RESTORE_MAX_UNCOMPRESSED = _orig_cap

    # ── G-13: scadenţa se calculează faţă de ultimul backup REUŞIT (catch-up la boot) ──
    now = 1_700_000_000.0
    check("niciodată rulat → scadent acum", backup.is_due("daily", 0, now))
    check("daily, 23h de la ultimul succes → nu e scadent",
          not backup.is_due("daily", now - 23 * 3600, now))
    check("daily, 25h → scadent (catch-up, indiferent de câte reporniri au fost)",
          backup.is_due("daily", now - 25 * 3600, now))
    check("weekly, 6 zile → nu", not backup.is_due("weekly", now - 6 * 86400, now))
    check("weekly, 8 zile → da", backup.is_due("weekly", now - 8 * 86400, now))
    check("ceas sărit înapoi (last > now) → scadent", backup.is_due("daily", now + 3600, now))
    check("off → niciodată scadent, next_due None",
          not backup.is_due("off", 0, now) and backup.next_due("off", 0, now) is None)
    check("next_due = ultimul succes + perioada",
          backup.next_due("daily", now - 100, now) == now - 100 + 86400)

    # ── G-15: scriere atomică — un eşec la mijloc nu lasă un .wtsnap trunchiat vizibil ──
    before = {b["name"] for b in backup.list_backups()}
    orig_fsync = backup._fsync

    def _enospc(fd):
        raise OSError(28, "No space left on device")
    backup._fsync = _enospc
    try:
        try:
            backup.run_scheduled_backup()
            check("eşec la scriere → excepţia se propagă", False)
        except OSError:
            check("eşec la scriere → excepţia se propagă", True)
    finally:
        backup._fsync = orig_fsync
    after = {b["name"] for b in backup.list_backups()}
    check("niciun .wtsnap nou vizibil după un eşec la mijlocul scrierii", after == before,
          str(after - before))
    check("niciun .tmp rezidual după eşec",
          not list((config.DATA_DIR / "backups").glob("*" + backup.TMP_SUFFIX)))
    # un .tmp rămas de la un crash: invizibil în listă, nedescărcabil, curăţat la prune
    stray = config.DATA_DIR / "backups" / ("webterm-stray.wtsnap" + backup.TMP_SUFFIX)
    stray.write_bytes(b"partial")
    check("list_backups ignoră .tmp",
          not any(b["name"].endswith(backup.TMP_SUFFIX) for b in backup.list_backups()))
    try:
        backup.encrypt_stored(stray.name, "x" * 8)
        check("encrypt_stored refuză un .tmp", False)
    except ValueError:
        check("encrypt_stored refuză un .tmp", True)
    os.utime(stray, (time.time() - 7200, time.time() - 7200))
    backup.prune_backups()
    check("prune curăţă .tmp-urile vechi (rest de crash)", not stray.exists())
    # scrierea reuşită e completă şi 0600
    good = config.DATA_DIR / "backups" / backup.run_scheduled_backup()
    check("snapshot complet după scriere atomică", good.stat().st_size > 0 and
          (good.stat().st_mode & 0o777) == 0o600)

    workdir_tests()

    print(f"\n{ok}/{total} teste trecute")
    sys.exit(0 if ok == total else 1)


if __name__ == "__main__":
    main()
