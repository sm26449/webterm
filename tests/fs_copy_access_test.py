"""3.9.1 — o copiere host → host în zbor se opreşte când omul pierde dreptul.

Drepturile (`files.read` pe sursă, `files.write` pe destinaţie, step-up-ul) se verificau doar la
pornire / reluare; job-ul de fundal mergea mai departe după retragere. Acum `fscopy.CopyGuard`
re-verifică: la orice `authz.bump_epoch` (roluri, legături, epoca externă), înaintea fiecărui
fişier şi a fiecărei citiri / scrieri de bloc (când epoca s-a schimbat sau la COPY_GUARD_EVERY s),
iar ruta de reluare re-verifică tot. La pierdere: anulare EXACT ca a omului (temp-ul de pe
destinaţie şters), job `cancelled` cu `cancel_code = files.copyAccessRevoked`, rând de audit.

Agenţii falşi sunt cei din `fs_copy_test` (fişiere în RAM, `write_gate` opreşte al doilea bloc).
"""
import asyncio
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fs_copy_test as T  # noqa: E402  (pune şi mediul: DB temporar, PUBLIC_URL)
from app import stepup, api, authz, config, core, db, fscopy, security  # noqa: E402

ok = 0
total = 0
HOME = T.HOME


def check(name, cond, detail=""):
    global ok, total
    total += 1
    ok += 1 if cond else 0
    print("  %s %s%s" % ("PASS" if cond else "FAIL", name, "" if cond else "  --  %s" % (detail,)))


class Counting(T.FakeAgent):
    """FakeAgent care numără citirile şi scrierile, ca să dovedim „nimic în plus după revocare”."""

    def __init__(self, host_id):
        super().__init__(host_id)
        self.reads = 0
        self.writes = 0

    async def fs_write_bin(self, path, offset, block, timeout=60.0):
        self.writes += 1
        return await super().fs_write_bin(path, offset, block, timeout)

    async def request(self, op, timeout=20.0, **kw):
        if op == "fs_read":
            self.reads += 1
        return await super().request(op, timeout=timeout, **kw)


async def _role(name, perms):
    now = time.time()
    return await db.execute("INSERT INTO roles(name,perms,builtin,created,updated) VALUES(?,?,0,?,?)",
                            name, json.dumps(perms), now, now)


async def _bind(uid, rid, hid):
    b = await db.execute("INSERT INTO role_bindings(user_id,role_id,scope_kind,scope_value,source,created)"
                         " VALUES(?,?,'host',?,'manual',?)", uid, rid, str(hid), time.time())
    authz.bump_epoch()
    return b


async def _settle(cond, ms=3000):
    t = 0
    while t < ms and not cond():
        await asyncio.sleep(0.01)
        t += 10
    return cond()


async def main():
    config.ensure_dirs()
    security.init_crypto(config.load_secret())
    await db.connect()
    await api.init_setup_token()
    owner = T.httpx.AsyncClient(transport=T.httpx.ASGITransport(app=T.app), base_url="http://t",
                                headers=T._ORIGIN)
    await owner.post("/api/setup", json={"email": "o@b.co", "password": T.PW, "setup_token": "test-setup"})
    A = (await owner.post("/api/hosts", json={"name": "alpha"})).json()["id"]
    B = (await owner.post("/api/hosts", json={"name": "beta"})).json()["id"]
    C = (await owner.post("/api/hosts", json={"name": "gamma", "require_2fa": True})).json()["id"]
    a, b, cc = Counting(A), Counting(B), Counting(C)
    core.sources[A], core.sources[B], core.sources[C] = a, b, cc
    a.dirs.add(HOME + "/src")
    b.dirs.add(HOME + "/in")
    cc.dirs.add(HOME + "/in")

    reader = await _role("Reader", ["files.read"])
    writer = await _role("Writer", ["files.write"])
    both = await _role("Both", ["files.read", "files.write"])
    uid = await db.execute("INSERT INTO users(email, password_hash, created) VALUES(?,?,?)",
                           "u@b.co", security.hash_password(T.PW), time.time())
    b_src = await _bind(uid, reader, A)
    b_dst = await _bind(uid, writer, B)
    await _bind(uid, writer, C)
    tok = await security.create_web_session(uid, "copy-test", False)
    u = T.httpx.AsyncClient(transport=T.httpx.ASGITransport(app=T.app), base_url="http://t",
                            headers=T._ORIGIN, cookies={security.COOKIE_NAME: tok})

    big = T.blob(4 * 1024 * 1024 + 777)              # 5 blocuri de 1 MiB

    async def start(name, dst=B):
        a.files[HOME + "/src/" + name] = bytearray(big)
        b.write_gate, b.gate_match = asyncio.Event(), name
        cc.write_gate, cc.gate_match = b.write_gate, name
        r = await u.post("/api/fs/copy", json={"src_host": A, "paths": ["~/src/" + name], "dst_host": dst,
                                              "dst_dir": HOME + "/in", "on_conflict": "skip"})
        assert r.status_code == 200, r.text
        jid = r.json()["job_id"]
        job = fscopy._jobs[jid]
        agent = cc if dst == C else b
        # primul bloc a aterizat, al doilea aşteaptă la poartă
        await _settle(lambda: agent.writes >= 2)
        return jid, job, agent

    # ── 1. revocare files.read pe sursă în mijlocul copierii ──
    jid, job, agent = await start("r1.bin")
    await db.execute("DELETE FROM role_bindings WHERE id=?", b_src)
    # revocarea „are loc" la bump (grant-urile din cache ţin până la el, regula authz): numărăm de
    # aici, fără niciun await între numărare şi bump
    reads0, writes0 = a.reads, b.writes
    authz.bump_epoch()
    await _settle(lambda: job.finished is not None)
    b.write_gate.set()
    await asyncio.sleep(0.05)
    j = fscopy.to_dict(job, True)
    check("files.read retras pe sursă → job cancelled, cancel_code files.copyAccessRevoked",
          j["state"] == "cancelled" and j["cancel_code"] == "files.copyAccessRevoked", str(j)[:300])
    check("…nicio citire în plus de pe sursă după revocare", a.reads == reads0, (reads0, a.reads))
    check("…nicio scriere nouă pe destinaţie (cea blocată la poartă a fost anulată)",
          b.writes == writes0, (writes0, b.writes))
    check("…temp-ul de pe destinaţie şters, fişierul final nu există (ca la anularea omului)",
          not T.tmps(b) and HOME + "/in/r1.bin" not in b.files, T.tmps(b))
    row = await db.fetchone("SELECT * FROM audit_log WHERE actor='system:copy-guard' ORDER BY id DESC LIMIT 1")
    check("…audit: rând system:copy-guard cu motivul şi userul",
          row is not None and "files.read was revoked" in row["detail"] and row["actor_id"] == uid,
          dict(row) if row else None)
    r = await u.get("/api/fs/copy/%s" % jid)
    check("GET status (al userului) arată acelaşi motiv", r.status_code == 200
          and r.json().get("cancel_code") == "files.copyAccessRevoked", r.text[:200])

    # ── 2. reluarea după revocare → refuzată ──
    r = await u.post("/api/fs/copy/%s/retry" % jid)
    check("retry după revocarea files.read → refuzat (403/404), niciun job nou",
          r.status_code in (403, 404) and fscopy.running(uid) == 0, "%s %s" % (r.status_code, r.text[:160]))
    b_src = await _bind(uid, reader, A)

    # ── 3. revocare files.write pe destinaţie ──
    jid, job, agent = await start("w1.bin")
    await db.execute("DELETE FROM role_bindings WHERE id=?", b_dst)
    writes0 = b.writes
    authz.bump_epoch()
    await _settle(lambda: job.finished is not None)
    b.write_gate.set()
    await asyncio.sleep(0.05)
    j = fscopy.to_dict(job, True)
    check("files.write retras pe destinaţie → job cancelled (files.copyAccessRevoked)",
          j["state"] == "cancelled" and j["cancel_code"] == "files.copyAccessRevoked", str(j)[:300])
    check("…nimic în plus scris pe destinaţie", b.writes == writes0 and not T.tmps(b)
          and HOME + "/in/w1.bin" not in b.files, (writes0, b.writes, T.tmps(b)))
    r = await u.post("/api/fs/copy/%s/retry" % jid)
    check("retry după revocarea files.write → refuzat", r.status_code in (403, 404), r.status_code)
    b_dst = await _bind(uid, writer, B)

    # ── 4. o schimbare de roluri care PĂSTREAZĂ ambele drepturi → copierea continuă ──
    jid, job, agent = await start("k1.bin")
    await _bind(uid, both, A)                        # bump: încă un rol, drepturile rămân
    await db.execute("UPDATE roles SET updated=? WHERE id=?", time.time(), both)
    authz.bump_epoch()
    await asyncio.sleep(0.05)
    b.write_gate.set()
    await _settle(lambda: job.finished is not None)
    j = fscopy.to_dict(job, True)
    check("bump de roluri fără pierdere de drepturi → job done, fişier identic",
          j["state"] == "done" and j["cancel_code"] == "" and bytes(b.files.get(HOME + "/in/k1.bin", b"")) == big,
          str(j)[:300])

    # ── 5. cont dezactivat (fără bump: îl prinde re-verificarea periodică) ──
    old_every = fscopy.COPY_GUARD_EVERY
    fscopy.COPY_GUARD_EVERY = 0.1
    try:
        jid, job, agent = await start("d1.bin")
        await db.execute("UPDATE users SET disabled=1 WHERE id=?", uid)
        await _settle(lambda: job.finished is not None)
        b.write_gate.set()
        j = fscopy.to_dict(job, True)
        check("cont dezactivat în timpul copierii → oprit (verificarea periodică)",
              j["state"] == "cancelled" and j["cancel_code"] == "files.copyAccessRevoked"
              and HOME + "/in/d1.bin" not in b.files and not T.tmps(b), str(j)[:300])
        await db.execute("UPDATE users SET disabled=0 WHERE id=?", uid)
        authz.bump_epoch()
        tok = await security.create_web_session(uid, "copy-test", False)   # dezactivarea a închis-o
        u.cookies.set(security.COOKIE_NAME, tok)

        # ── 6. logout (sesiunea web care a pornit copierea se încheie) ──
        jid, job, agent = await start("l1.bin")
        r = await u.post("/api/logout")
        await _settle(lambda: job.finished is not None)
        b.write_gate.set()
        j = fscopy.to_dict(job, True)
        check("logout în timpul copierii → oprit", r.status_code == 200 and j["state"] == "cancelled"
              and j["cancel_code"] == "files.copyAccessRevoked", (r.status_code, str(j)[:200]))
        tok = await security.create_web_session(uid, "copy-test", False)
        u.cookies.set(security.COOKIE_NAME, tok)

        # ── 7. host 2FA: plafonul de 60 min de la factorul care a autorizat copierea ──
        security.open_stepup_window(uid, C)
        jid, job, agent = await start("s1.bin", dst=C)
        check("pe host 2FA, garda ţine minte factorul de la pornire",
              job.guard is not None and job.guard._at.get(C) is not None)
        await asyncio.sleep(0.25)
        check("…fereastra de 5 min nu e re-verificată (ca la un terminal, INV-04): copierea merge",
              job.finished is None and not job.cancelled)
        job.guard._at[C] = time.time() - security.STEPUP_WINDOW_MAX - 1
        security._stepup_windows.pop((uid, C), None)
        await _settle(lambda: job.finished is not None)
        cc.write_gate.set()
        j = fscopy.to_dict(job, True)
        check("…dar după STEPUP_WINDOW_MAX fără fereastră nouă → oprit",
              j["state"] == "cancelled" and j["cancel_code"] == "files.copyAccessRevoked"
              and not T.tmps(cc), str(j)[:300])

        # ── 8. (audit 3.9.1, M3) fereastră deschisă cu PAROLA pe un host fără 2FA, apoi 2FA pornit ──
        security.open_stepup_window(uid, B)
        stepup._mark_password_window(uid, B)
        jid, job, agent = await start("p1.bin")
        check("M3: o fereastră de parolă nu se reţine ca autorizare a copierii",
              job.guard is not None and job.guard._at.get(B) is None, job.guard._at)
        r = await owner.post(f"/api/hosts/{B}/require-2fa", json={"enabled": True})
        await _settle(lambda: job.finished is not None)
        b.write_gate.set()
        j = fscopy.to_dict(job, True)
        check("M3: Require 2FA pornit pe destinaţie → copierea pornită cu parola se opreşte",
              r.status_code == 200 and j["state"] == "cancelled"
              and j["cancel_code"] == "files.copyAccessRevoked", (r.status_code, str(j)[:200]))
        await db.execute("UPDATE hosts SET require_2fa=0 WHERE id=?", B)

        # ── 9. (M3) politica se schimbă pe un host 2FA: autorizarea reţinută e uitată ──
        security.open_stepup_window(uid, C)
        jid, job, agent = await start("p2.bin", dst=C)
        check("M3: precondiţie — factorul real de la pornire e reţinut", job.guard._at.get(C) is not None)
        # flip real: off (direct în DB, owner-ul de test n-are factor) → on prin rută
        await db.execute("UPDATE hosts SET require_2fa=0 WHERE id=?", C)
        r = await owner.post(f"/api/hosts/{C}/require-2fa", json={"enabled": True})
        check("M3: Require 2FA re-pornit → 200", r.status_code == 200, r.text[:120])
        await _settle(lambda: job.finished is not None)
        cc.write_gate.set()
        j = fscopy.to_dict(job, True)
        check("M3: schimbarea politicii pe host → copierea cere un factor nou (oprită fără fereastră)",
              j["state"] == "cancelled" and j["cancel_code"] == "files.copyAccessRevoked", str(j)[:200])

        # ── 10. (M3) o reînnoire acceptată ţine până la plafonul ei, nu doar cât e activă fereastra ──
        security.open_stepup_window(uid, C)
        jid, job, agent = await start("p3.bin", dst=C)
        job.guard._at[C] = time.time() - security.STEPUP_WINDOW_MAX + 2.0   # factorul vechi expiră curând
        security._stepup_windows.pop((uid, C), None)
        security.open_stepup_window(uid, C)                                # reînnoire cu factor real
        renewed = security.stepup_window_opened_at(uid, C)
        await _settle(lambda: job.guard._at.get(C) == renewed, 2000)
        security._stepup_windows.pop((uid, C), None)                      # fereastra devine inactivă
        await asyncio.sleep(2.3)                                           # factorul vechi a expirat
        check("M3: reînnoirea s-a reţinut şi copierea continuă după ce fereastra s-a închis",
              job.guard._at.get(C) == renewed and job.finished is None and not job.cancelled,
              (job.guard._at.get(C), renewed, job.finished))
        cc.write_gate.set()
        await _settle(lambda: job.finished is not None)
    finally:
        fscopy.COPY_GUARD_EVERY = old_every

    # ── 9. o eroare trecătoare a verificării (DB blocat) → reîncercată, copierea continuă ──
    jid, job, agent = await start("e1.bin")
    real_lost = job.guard.lost
    fails = {"n": 1}

    async def flaky():
        if fails["n"] > 0:
            fails["n"] -= 1
            raise RuntimeError("database is locked")
        return await real_lost()
    job.guard.lost = flaky
    authz.bump_epoch()
    await asyncio.sleep(0.6)
    b.write_gate.set()
    await _settle(lambda: job.finished is not None)
    j = fscopy.to_dict(job, True)
    check("o singură eroare a verificării → reîncercată, job done",
          j["state"] == "done" and fails["n"] == 0, str(j)[:200])

    # ── 10. eroarea persistă → oprit (fail closed) cu cod DISTINCT files.copyGuardError ──
    jid, job, agent = await start("e2.bin")

    async def broken():
        raise RuntimeError("database is locked")
    job.guard.lost = broken
    authz.bump_epoch()
    await _settle(lambda: job.finished is not None)
    b.write_gate.set()
    j = fscopy.to_dict(job, True)
    check("verificarea eşuează de două ori → cancelled cu files.copyGuardError (nu AccessRevoked)",
          j["state"] == "cancelled" and j["cancel_code"] == "files.copyGuardError"
          and not T.tmps(b), str(j)[:200])

    # ── 8. anularea omului rămâne fără motiv de gardă ──
    jid, job, agent = await start("c1.bin")
    r = await u.delete("/api/fs/copy/%s" % jid)
    b.write_gate.set()
    check("DELETE de către om → cancelled, cancel_code gol", r.status_code == 200
          and r.json().get("state") == "cancelled" and r.json().get("cancel_code") == "", r.text[:200])

    # ── 11. (verificare 3.9.1, L-b) Require 2FA schimbat CÂT o verificare e în zbor ──
    g = fscopy.CopyGuard(uid, u.cookies.get(security.COOKIE_NAME), A, B, None, 12345.0)
    real_bsa = stepup.background_stepup_at
    flipped = {"n": 0}

    async def flip_mid_check(user_id, host_id, authorized_at):
        res = await real_bsa(user_id, host_id, authorized_at)
        if host_id == B and not flipped["n"]:
            flipped["n"] = 1
            fscopy.require_2fa_changed(B)          # set_require_2fa rulează între timp
        return res
    stepup.background_stepup_at = flip_mid_check
    try:
        why = await g.lost()
    finally:
        stepup.background_stepup_at = real_bsa
    check("L-b: verificarea din zbor nu scrie înapoi autorizarea de dinainte de schimbare",
          flipped["n"] == 1 and g._at.get(B) is None and why == "", (g._at, why))

    await u.aclose()
    await owner.aclose()
    print("\n%d/%d teste trecute" % (ok, total))
    return ok == total


async def run():
    try:
        return await main()
    finally:
        await db.close()


if __name__ == "__main__":
    res = asyncio.run(run())
    sys.stdout.flush()
    os._exit(0 if res else 1)
