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
    # un dial reuşit spre un HOST (testul SSH) sau un passkey pe ALT cont nu şterge eşecurile IP-ului
    reset()
    security.record_login_failure("203.0.113.77", security.login_key("a@b.co"))
    security.record_login_success("203.0.113.77", "hostdial")
    check("M3: succesul unui test SSH nu şterge eşecurile de login ale IP-ului",
          len(security._ip_fails.get("203.0.113.77", [])) == 1)
    security.record_login_success("203.0.113.77", security.login_key("low@b.co"))
    check("M3: un passkey pe ALT cont nu le şterge nici el", len(security._ip_fails.get("203.0.113.77", [])) == 1)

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
