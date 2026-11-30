"""Audit 2026-11-29 #2 — plafonul de login pe cont.

#2: eşecurile se numărau doar pe IP, iar ORICE login reuşit de pe acel IP le ştergea: cu un cont
valid oarecare, atacatorul reseta plafonul după fiecare 4 parole greşite pe contul victimei.
  · un succes pe alt cont NU şterge eşecurile IP-ului (cazul B din tools/repro.py);
  · plafon şi pe cont (`login:<hash email>`), de pe oricâte IP-uri; în lockout-ul moale parola
    corectă trece, plafonul dur (`login-hard:`) refuză tot; cont inexistent = acelaşi comportament;
  · plafon pe cont şi pentru codul TOTP (`login-totp:<uid>`).
"""
import asyncio
import json
import os
import sys
import tempfile
import time

os.environ["WEBTERM_DATA_DIR"] = tempfile.mkdtemp()
os.environ["WEBTERM_SETUP_TOKEN"] = "test-setup"
os.environ["WEBTERM_PUBLIC_URL"] = "http://localhost:8000"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "gateway"))

import httpx  # noqa: E402
from app import api, config, db, security  # noqa: E402
from app import totp as totp_mod  # noqa: E402
from app.main import app  # noqa: E402

O = {"origin": "http://localhost:8000"}
ok = 0
total = 0


def check(name, cond, detail=""):
    global ok, total
    total += 1
    ok += 1 if cond else 0
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + ("" if cond else f"  --  {detail}"))


def reset():
    for d in (security._ip_fails, security._ip_locked, security._ip_fail_accts):
        d.clear()
    security._global_fails.clear()


async def _refresh_markers():
    """Marcajele `unlock-login` sunt citite de bucla de fundal a gateway-ului (fără lifespan aici).
    Ramura `_unlock_seen` e doar pentru verificarea „fără fix" (codul de dinainte de M4)."""
    if hasattr(security, "refresh_unlock_markers"):
        await security.refresh_unlock_markers()
    else:
        security._unlock_seen.clear()


def client(ip="203.0.113.10", headers=O):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=(ip, 5555)),
                             base_url="http://t", headers=headers)


async def main():
    config.ensure_dirs()
    security.init_crypto(config.load_secret())
    await db.connect()
    await api.init_setup_token()
    async with client() as c:
        r = await c.post("/api/setup", json={"email": "a@b.co", "password": "parolabuna1",
                                             "setup_token": "test-setup"})
        check("setup (Origin propriu) → 200", r.status_code == 200, r.text[:120])
    await db.execute("INSERT INTO users(email,password_hash,created) VALUES(?,?,?)", "low@b.co",
                     security.hash_password("parolaslaba1"), time.time())

    # ── #2 cazul B din repro: succes pe alt cont după fiecare a patra greşeală ──
    reset()
    async with client(headers={}) as c:
        codes = []
        for i in range(12):
            r = await c.post("/api/login", json={"email": "a@b.co", "password": "wrong-%d" % i})
            codes.append(r.status_code)
            if i % 4 == 3:
                await c.post("/api/login", json={"email": "low@b.co", "password": "parolaslaba1"})
                c.cookies.clear()
        check("#2 B: un login reuşit pe ALT cont nu resetează plafonul → 429 înainte de a 12-a",
              429 in codes and codes.index(429) <= 6, codes)
    # acelaşi om care greşeşte şi apoi nimereşte: eşecurile i se şterg (comportament păstrat)
    reset()
    async with client(headers={}) as c:
        for i in range(4):
            await c.post("/api/login", json={"email": "low@b.co", "password": "gresit"})
        r = await c.post("/api/login", json={"email": "low@b.co", "password": "parolaslaba1"})
        check("acelaşi cont: 4 greşeli + parola bună → 200, contorul IP şters",
              r.status_code == 200 and not security._ip_fails.get("203.0.113.10"), r.status_code)

    # ── #2 plafon pe cont de pe IP-uri diferite ──
    reset()
    codes = []
    for i in range(8):
        async with client(ip="198.51.100.%d" % (i + 1), headers={}) as c:
            codes.append((await c.post("/api/login", json={"email": "a@b.co", "password": "x%d" % i})).status_code)
    check("#2 8 IP-uri diferite, câte o greşeală → toate 401 (lockout moale, încă se verifică)",
          codes == [401] * 8, codes)
    async with client(ip="198.51.100.99", headers={}) as c:
        r = await c.post("/api/login", json={"email": "a@b.co", "password": "parolabuna1"})
    check("…în lockout-ul moale pe cont, parola CORECTĂ trece (fără DoS pe victimă)", r.status_code == 200,
          r.status_code)
    reset()
    old_hard = security._HARD_MAX_FAILS
    security._HARD_MAX_FAILS = 8
    try:
        codes = []
        for i in range(16):
            async with client(ip="192.0.2.%d" % (i + 1), headers={}) as c:
                codes.append((await c.post("/api/login", json={"email": "a@b.co", "password": "y%d" % i})).status_code)
        check("#2 plafonul DUR pe cont (de pe IP-uri diferite) → 429", codes[-1] == 429, codes)
        reset()
        codes2 = []
        for i in range(16):
            async with client(ip="192.0.2.%d" % (i + 1), headers={}) as c:
                codes2.append((await c.post("/api/login", json={"email": "nimeni@b.co", "password": "y%d" % i})).status_code)
        check("…un email INEXISTENT se comportă identic (fără oracol de existenţă)", codes2 == codes,
              (codes, codes2))
    finally:
        security._HARD_MAX_FAILS = old_hard

    # ── review 3.9.1 (M3): fereastra plafonului dur, break-glass, alerta proprietarului ──
    reset()
    security._acct_recent_ip.clear()
    async with client(ip="203.0.113.200", headers={}) as c:
        r = await c.post("/api/login", json={"email": "a@b.co", "password": "parolabuna1"})
        check("M3: Ownerul se autentifică de la IP-ul lui obişnuit → 200", r.status_code == 200, r.status_code)
    reset()
    old_hard = security._HARD_MAX_FAILS
    security._HARD_MAX_FAILS = 8
    a0 = (await db.fetchone("SELECT COALESCE(MAX(id),0) AS m FROM alerts"))["m"]
    try:
        for i in range(14):
            async with client(ip="192.0.2.%d" % (100 + i), headers={}) as c:
                await c.post("/api/login", json={"email": "a@b.co", "password": "z%d" % i})
        hard = "login-hard:" + security.login_key("a@b.co")[6:]
        check("M3: contul e sub plafonul DUR", not security.login_allowed(hard)[0])
        security._prune(time.time() + security._FAIL_WINDOW + 60)
        check("M3: _prune NU goleşte plafonul dur după 15 min (fereastra lui e de o oră)",
              not security.login_allowed(hard)[0])
        async with client(ip="192.0.2.250", headers={}) as c:
            r = await c.post("/api/login", json={"email": "a@b.co", "password": "parolabuna1"})
        check("M3: de pe un IP NOU, chiar cu parola corectă → 429", r.status_code == 429, r.status_code)
        async with client(ip="203.0.113.200", headers={}) as c:
            r = await c.post("/api/login", json={"email": "a@b.co", "password": "parolabuna1"})
        check("M3 / INV-07: de pe IP-ul pe care contul s-a autentificat recent → 200 (break-glass)",
              r.status_code == 200, r.status_code)
        rows = await db.fetchall("SELECT msg_params FROM alerts WHERE id > ? AND kind='account_change'", a0)
        check("M3: proprietarul contului primeşte alerta login_locked",
              any(json.loads(x["msg_params"] or "{}").get("what_key") == "login_locked" for x in rows),
              [x["msg_params"] for x in rows][:3])
    finally:
        security._HARD_MAX_FAILS = old_hard
    # ── review 3.9.1 (M-1): scutirea break-glass supravieţuieşte repornirii, IPv6 pe /64 ──
    uid_a = (await db.fetchone("SELECT id FROM users WHERE email='a@b.co'"))["id"]
    old_hard = security._HARD_MAX_FAILS
    security._HARD_MAX_FAILS = 8
    try:
        async def hard_lock():
            reset()
            for i in range(14):
                async with client(ip="192.0.2.%d" % (100 + i), headers={}) as c:
                    await c.post("/api/login", json={"email": "a@b.co", "password": "q%d" % i})

        async def try_from(ip):
            async with client(ip=ip, headers={}) as c:
                return (await c.post("/api/login", json={"email": "a@b.co", "password": "parolabuna1"})).status_code

        await db.execute("DELETE FROM seen_logins WHERE user_id=?", uid_a)
        old = time.time() - 3 * 86400
        await db.execute("INSERT INTO seen_logins(user_id, ip_hash, created, logins) VALUES(?,?,?,5)",
                         uid_a, security.sha256_hex("198.51.100.42"), old)
        await db.execute("INSERT INTO seen_logins(user_id, ip_hash, created, logins) VALUES(?,?,?,5)",
                         uid_a, security.sha256_hex(security.ip_key("2001:db8:7:9::1")), old)
        await hard_lock()
        security._acct_recent_ip.clear()          # = o repornire a gateway-ului
        check("M-1: după repornire, un loc STABILIT din seen_logins → tot scutit (200)",
              await try_from("198.51.100.42") == 200)
        await hard_lock()
        security._acct_recent_ip.clear()
        check("M-1: IPv6 din acelaşi /64 stabilit (alt sufix, după repornire) → scutit (200)",
              await try_from("2001:db8:7:9::abcd") == 200)
        await hard_lock()
        check("M-1: un IP necunoscut rămâne blocat (429)", await try_from("198.51.100.43") == 429)
        security._acct_recent_ip.clear()
        security.note_account_success(security.login_key("a@b.co"), "2001:db8:5:5::1")
        await hard_lock()
        check("M-1: în memorie, IPv6 e cheiat pe /64 (alt sufix → scutit)",
              await try_from("2001:db8:5:5::77") == 200)
        await hard_lock()
        check("M-1: …dar alt /64 nu", await try_from("2001:db8:5:6::1") == 429)
        n = (await db.fetchone("SELECT COUNT(*) AS c FROM seen_logins WHERE user_id=? AND ip_hash=?",
                               uid_a, security.sha256_hex(security.ip_key("2001:db8:5:5::77"))))["c"]
        check("M-1: un login IPv6 reuşit înregistrează şi reţeaua /64 în seen_logins", n == 1)
    finally:
        security._HARD_MAX_FAILS = old_hard

    # un dial reuşit spre un HOST (testul SSH) sau un passkey pe ALT cont nu şterge eşecurile IP-ului
    reset()
    security.record_login_failure("203.0.113.77", security.login_key("a@b.co"))
    security.record_login_success("203.0.113.77", "hostdial")
    check("M3: succesul unui test SSH nu şterge eşecurile de login ale IP-ului",
          len(security._ip_fails.get("203.0.113.77", [])) == 1)
    security.record_login_success("203.0.113.77", security.login_key("low@b.co"))
    check("M3: un passkey pe ALT cont nu le şterge nici el", len(security._ip_fails.get("203.0.113.77", [])) == 1)

    # ── audit 3.9.1, M6: `app.admin unlock-login` — calea break-glass independentă de istoric ──
    import argparse
    from app import admin
    reset()
    security._acct_recent_ip.clear()
    acct = security.login_key("a@b.co")
    hard = "login-hard:" + acct[6:]
    for _ in range(security._HARD_MAX_FAILS):
        security.record_login_failure(hard)
    for _ in range(security._IP_MAX_FAILS):
        security.record_login_failure(acct)
    async with client(ip="198.51.100.250", headers={}) as c:
        r = await c.post("/api/login", json={"email": "a@b.co", "password": "parolabuna1"})
    check("M6: cont sub plafonul dur, IP nou, parola corectă → 429", r.status_code == 429, r.status_code)
    await admin.cmd_unlock_login(argparse.Namespace(email="a@b.co", ip=None))
    await _refresh_markers()
    async with client(ip="198.51.100.250", headers={}) as c:
        r = await c.post("/api/login", json={"email": "a@b.co", "password": "parolabuna1"})
    check("M6: după `unlock-login` → 200 de pe acelaşi IP nou", r.status_code == 200, r.text[:120])
    row = await db.fetchone("SELECT detail FROM audit_log WHERE path='/admin/unlock-login'")
    check("M6: comanda e în jurnalul de audit", row is not None and "a@b.co" in row["detail"])
    # marcajul se aplică o singură dată: încă un plafon dur → refuz din nou
    for _ in range(security._HARD_MAX_FAILS):
        security.record_login_failure(hard)
    await _refresh_markers()
    async with client(ip="198.51.100.251", headers={}) as c:
        r = await c.post("/api/login", json={"email": "a@b.co", "password": "parolabuna1"})
    check("M6: marcajul se aplică o dată (plafonul dur atins din nou → 429)", r.status_code == 429, r.status_code)
    # --ip: lockout-ul per IP al adresei (ieşire comună) + scutire de plafonul dur
    reset()
    for _ in range(security._IP_MAX_FAILS):
        security.record_login_failure("203.0.113.99")
    for _ in range(security._HARD_MAX_FAILS):
        security.record_login_failure(hard)
    await admin.cmd_unlock_login(argparse.Namespace(email="a@b.co", ip=["203.0.113.99"]))
    await _refresh_markers()
    async with client(ip="203.0.113.99", headers={}) as c:
        r = await c.post("/api/login", json={"email": "a@b.co", "password": "parolabuna1"})
    check("M6: --ip şterge lockout-ul adresei şi pe cel al contului → 200", r.status_code == 200, r.text[:120])
    # ── review final 3.9.1, L-C: marcajele expirate (nu se şterg) nu împing unul proaspăt în afara limitei ──
    if hasattr(security, "refresh_unlock_markers"):
        old_t = time.time() - security.UNLOCK_TTL - 60
        for i in range(security._UNLOCK_MAX + 20):
            # chei care sortează ÎNAINTEA celei reale ('0…' < hex-ul hash-ului contului)
            await db.execute("INSERT OR REPLACE INTO app_settings(key, value) VALUES(?, ?)",
                             "login_unlock:0%05d" % i, '{"t": %f, "ips": [], "uid": null}' % old_t)
        reset()
        for _ in range(security._HARD_MAX_FAILS):
            security.record_login_failure(hard)
        await admin.cmd_unlock_login(argparse.Namespace(email="a@b.co", ip=None))
        await _refresh_markers()
        check("L-C: >256 marcaje expirate nu ascund marcajul proaspăt al contului",
              ("login:" + security.unlock_setting_key(acct)[len("login_unlock:"):]) in security._unlock_markers,
              len(security._unlock_markers))
        await db.execute("DELETE FROM app_settings WHERE key LIKE 'login_unlock:0%'")
    # ── verificare finală 3.9.1, M4: refuzul de pe o adresă blocată nu atinge DB-ul, oricare ar fi emailul ──
    reset()
    for _ in range(security._IP_MAX_FAILS):
        security.record_login_failure("203.0.113.120")
    await _refresh_markers()
    reads = []
    real_fo, real_fa, real_gs = db.fetchone, db.fetchall, db.get_setting

    async def _fo(*a, **k):
        reads.append(" ".join(map(str, a))); return await real_fo(*a, **k)

    async def _fa(*a, **k):
        reads.append(" ".join(map(str, a))); return await real_fa(*a, **k)

    async def _gs(*a, **k):
        reads.append(" ".join(map(str, a))); return await real_gs(*a, **k)
    db.fetchone, db.fetchall, db.get_setting = _fo, _fa, _gs
    try:
        codes = []
        async with client(ip="203.0.113.120", headers={}) as c:
            for i in range(40):
                codes.append((await c.post("/api/login", json={"email": "x%d@b.co" % i, "password": "p"})).status_code)
    finally:
        db.fetchone, db.fetchall, db.get_setting = real_fo, real_fa, real_gs
    check("M4: 40 refuzuri cu emailuri diferite de pe o adresă blocată → toate 429", set(codes) == {429}, set(codes))
    # (alerta de episod a edgeguard-ului citeşte o dată configuraţia de alertă — nu per cerere)
    check("M4: …nicio căutare de marcaj în DB, şi citirile nu cresc cu numărul de emailuri",
          not any("login_unlock" in x for x in reads) and len(reads) <= 4, [x[:60] for x in reads[:6]])
    # IPv6: CLI-ul scrie forma canonică, gateway-ul vede adresa aşa cum o dă proxy-ul (L1)
    reset()
    long6, short6 = "2001:db8:0:0:0:0:0:77", "2001:db8::77"
    for _ in range(security._IP_MAX_FAILS):
        security.record_login_failure(long6)
    for _ in range(security._HARD_MAX_FAILS):
        security.record_login_failure(hard)
    await admin.cmd_unlock_login(argparse.Namespace(email="a@b.co", ip=[short6]))
    await _refresh_markers()
    async with client(ip=long6, headers={}) as c:
        r = await c.post("/api/login", json={"email": "a@b.co", "password": "parolabuna1"})
    check("L1: --ip în formă scurtă deblochează adresa IPv6 văzută în formă lungă → 200", r.status_code == 200,
          r.text[:120])
    check("L1: …şi scutirea de plafonul dur compară forma canonică", security.admin_unlock_ip(acct, long6))
    await db.execute("DELETE FROM app_settings WHERE key=?", security.unlock_setting_key(acct))
    reset()
    await db.execute("UPDATE users SET totp_enabled=0 WHERE email='a@b.co'")

    # ── #2 TOTP: plafon pe cont ──
    reset()
    uid = (await db.fetchone("SELECT id FROM users WHERE email='a@b.co'"))["id"]
    secret = totp_mod.new_secret()
    await db.execute("UPDATE users SET totp_enabled=1, totp_secret_encrypted=? WHERE id=?",
                     security.encrypt_secret(secret), uid)
    codes = []
    for i in range(7):
        async with client(ip="203.0.113.%d" % (50 + i), headers={}) as c:
            codes.append((await c.post("/api/login", json={"email": "a@b.co", "password": "parolabuna1",
                                                           "totp_code": "000000"})).status_code)
    check("#2 codul TOTP greşit de pe IP-uri diferite → 429 după plafon (pe cont)", 429 in codes, codes)
    # verificare finală 3.9.1, L1: `unlock-login` şterge şi plafonul codului 2FA
    await db.execute("UPDATE users SET totp_last_counter=NULL WHERE id=?", uid)
    async with client(ip="203.0.113.70", headers={}) as c:
        r = await c.post("/api/login", json={"email": "a@b.co", "password": "parolabuna1",
                                             "totp_code": totp_mod.generate(secret)})
    check("L1: precondiţie — codul 2FA corect, plafonul 2FA atins → 429", r.status_code == 429, r.status_code)
    await admin.cmd_unlock_login(argparse.Namespace(email="a@b.co", ip=None))
    await _refresh_markers()
    async with client(ip="203.0.113.71", headers={}) as c:
        r = await c.post("/api/login", json={"email": "a@b.co", "password": "parolabuna1",
                                             "totp_code": totp_mod.generate(secret)})
    check("L1: după `unlock-login`, parola + codul corect → 200", r.status_code == 200, r.text[:120])

    print(f"\n{ok}/{total} teste trecute")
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
