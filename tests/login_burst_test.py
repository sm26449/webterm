"""Audit 3.9.1, M-1 — cereri de autentificare SIMULTANE nu mai trec de plafoane.

Plafoanele (per IP, pe cont moale/dur, TOTP, re-auth) se verificau înainte de `await`-ul argon2, iar
eşecurile se numărau după el: 40 de parole greşite trimise deodată de la un IP cu plafon 5 dădeau
40 × 401. Acum fiecare încercare îşi rezervă locul sincron la poartă (`security.hold_attempt`).
  · burst de pe un IP → cel mult plafonul ajunge la argon2 / primeşte 401, restul 429;
  · cont deja în lockout moale, burst de pe IP-uri diferite → cel mult plafonul DUR ajunge la argon2;
  · email inexistent → aceleaşi coduri (fără oracol de existenţă);
  · codul TOTP la login, re-auth în sesiune: acelaşi lucru;
  · rezervările se eliberează mereu (şi la excepţie); un succes trece în continuare.
"""
import asyncio
import collections
import os
import sys
import tempfile
import time

os.environ["WEBTERM_DATA_DIR"] = tempfile.mkdtemp()
os.environ["WEBTERM_SETUP_TOKEN"] = "test-setup"
os.environ["WEBTERM_PUBLIC_URL"] = "http://localhost:8000"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "gateway"))

import httpx  # noqa: E402
import logging  # noqa: E402
logging.getLogger("httpx").setLevel(logging.WARNING)
from app import api, config, db, security, stepup  # noqa: E402
from app import totp as totp_mod  # noqa: E402
from app.errors import ApiError  # noqa: E402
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
    for d in (security._ip_fails, security._ip_locked, security._ip_fail_accts,
              getattr(security, "_in_flight", {})):
        d.clear()
    security._global_fails.clear()


def client(ip="203.0.113.10", headers=O):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=(ip, 5555)),
                             base_url="http://t", headers=headers)


# numărăm verificările argon2 reale (şi dummy-urile, pentru contul inexistent)
argon_calls = [0]
_real_verify = security.verify_password_async
_real_dummy = security.dummy_verify_async


async def _counting_verify(pw, h):
    argon_calls[0] += 1
    return await _real_verify(pw, h)


async def _counting_dummy():
    argon_calls[0] += 1
    return await _real_dummy()


async def burst(n, email, password, ips, totp_code=None):
    async def one(i):
        async with client(ip=ips(i), headers={}) as c:
            body = {"email": email, "password": password % i if "%d" in password else password}
            if totp_code is not None:
                body["totp_code"] = totp_code
            return (await c.post("/api/login", json=body)).status_code
    return collections.Counter(await asyncio.gather(*(one(i) for i in range(n))))


async def main():
    config.ensure_dirs()
    security.init_crypto(config.load_secret())
    await db.connect()
    await api.init_setup_token()
    async with client() as c:
        r = await c.post("/api/setup", json={"email": "a@b.co", "password": "parolabuna1",
                                             "setup_token": "test-setup"})
        check("setup → 200", r.status_code == 200, r.text[:120])
    security.verify_password_async = _counting_verify
    security.dummy_verify_async = _counting_dummy
    cap = security._IP_MAX_FAILS

    # ── burst de pe un singur IP (reproducerea din raport) ──
    reset()
    argon_calls[0] = 0
    codes = await burst(40, "a@b.co", "wrong-%d", lambda i: "203.0.113.10")
    check("M-1: 40 parole greşite SIMULTANE de pe un IP → cel mult %d × 401, restul 429" % cap,
          codes[401] <= cap and codes[429] == 40 - codes[401] and codes[401] >= 1, dict(codes))
    check("M-1: …şi cel mult %d verificări argon2" % cap, argon_calls[0] <= cap, argon_calls[0])
    check("M-1: rezervările s-au eliberat toate", not getattr(security, "_in_flight", {}))
    async with client(ip="203.0.113.10", headers={}) as c:
        r = await c.post("/api/login", json={"email": "a@b.co", "password": "wrong-x"})
    check("M-1: după burst, IP-ul e în lockout → 429", r.status_code == 429, r.status_code)

    # ── cont deja în lockout moale, burst de pe IP-uri diferite → plafonul dur ──
    old_hard = security._HARD_MAX_FAILS
    security._HARD_MAX_FAILS = 20
    try:
        res = {}
        for email in ("a@b.co", "nimeni@b.co"):
            reset()
            acct = security.login_key(email)
            for _ in range(cap):
                security.record_login_failure(acct)
            check("pregătire: %s e în lockout moale" % email, not security.login_allowed(acct)[0])
            argon_calls[0] = 0
            codes = await burst(60, email, "y%d", lambda i: "198.51.%d.%d" % (i // 200, i % 200 + 1))
            res[email] = (dict(codes), argon_calls[0])
            check("M-1: %s, lockout moale, 60 simultane de pe IP-uri diferite → cel mult 20 × 401 "
                  "(plafonul dur), restul 429" % email,
                  1 <= codes[401] <= 20 and codes[429] == 60 - codes[401], dict(codes))
            check("M-1: …cel mult 20 verificări argon2 (%s)" % email, argon_calls[0] <= 20, argon_calls[0])
            hard = "login-hard:" + acct[6:]
            check("M-1: …şi plafonul dur e acum închis (%s)" % email, not security.login_allowed(hard)[0])
        check("M-1: un email inexistent dă aceleaşi coduri (fără oracol de existenţă)",
              res["a@b.co"] == res["nimeni@b.co"], res)
    finally:
        security._HARD_MAX_FAILS = old_hard

    # ── burst ÎNAINTE de lockout-ul moale (audit 3.9.1, M5): cererile peste plafonul moale merg pe
    #    plafonul DUR, deci tot burst-ul e mărginit de moale + dur, nu doar de cel moale ──
    security._HARD_MAX_FAILS = 20
    try:
        reset()
        argon_calls[0] = 0
        codes = await burst(80, "a@b.co", "q%d", lambda i: "198.18.%d.%d" % (i // 200, i % 200 + 1))
        check("M5: 80 simultane pe un cont NEBLOCAT, IP-uri diferite → cel mult %d (moale) + 20 (dur) "
              "verificări, restul 429" % cap,
              argon_calls[0] <= cap + 20 and codes[429] == 80 - codes[401] and codes[429] >= 80 - cap - 20,
              (dict(codes), argon_calls[0]))
        hard = "login-hard:" + security.login_key("a@b.co")[6:]
        check("M5: …eşecurile de peste plafonul moale s-au numărat pe cel dur (închis acum)",
              not security.login_allowed(hard)[0])
    finally:
        security._HARD_MAX_FAILS = old_hard

    # ── parola corectă încă trece după un burst eşuat de pe alt IP (lockout moale = fără DoS) ──
    reset()
    await burst(cap, "a@b.co", "z%d", lambda i: "192.0.2.%d" % (i + 1))
    async with client(ip="192.0.2.200", headers={}) as c:
        r = await c.post("/api/login", json={"email": "a@b.co", "password": "parolabuna1"})
    check("lockout moale după burst: parola CORECTĂ de pe alt IP → 200", r.status_code == 200, r.status_code)

    # ── TOTP la login: plafon pe cont, şi sub burst ──
    reset()
    uid = (await db.fetchone("SELECT id FROM users WHERE email='a@b.co'"))["id"]
    secret = totp_mod.new_secret()
    await db.execute("UPDATE users SET totp_enabled=1, totp_secret_encrypted=? WHERE id=?",
                     security.encrypt_secret(secret), uid)
    real_2f = security.verify_second_factor
    n2f = [0]

    async def slow_2f(u, code):
        n2f[0] += 1
        await asyncio.sleep(0.05)        # suprapunere reală: fără rezervare toate ar trece de poartă
        return await real_2f(u, code)
    security.verify_second_factor = slow_2f
    try:
        codes = await burst(30, "a@b.co", "parolabuna1", lambda i: "203.0.114.%d" % (i + 1), totp_code="000000")
    finally:
        security.verify_second_factor = real_2f
    check("M5: …şi cel mult %d verificări ale codului TOTP" % cap, n2f[0] <= cap, n2f[0])
    check("M-1: 30 coduri TOTP greşite simultane (IP-uri diferite) → cel mult %d × 401, restul 429" % cap,
          codes[401] <= cap and codes[429] == 30 - codes[401], dict(codes))
    await db.execute("UPDATE users SET totp_enabled=0 WHERE id=?", uid)

    # ── re-auth în sesiune (stepup.verify_reauth_password): moale 5 + dur ──
    reset()
    user = await db.fetchone("SELECT * FROM users WHERE id=?", uid)
    security._HARD_MAX_FAILS = 10
    try:
        argon_calls[0] = 0

        async def reauth(i):
            try:
                return await stepup.verify_reauth_password(user, "gresit-%d" % i)
            except ApiError as e:
                return e.status_code
        out = collections.Counter(await asyncio.gather(*(reauth(i) for i in range(40))))
        check("M-1: re-auth, 40 parole greşite simultane → cel mult %d verificări (moale + dur), restul 429"
              % (cap + 10), argon_calls[0] <= cap + 10 and out[429] == 40 - out[False], (dict(out), argon_calls[0]))
    finally:
        security._HARD_MAX_FAILS = old_hard
    check("re-auth: rezervările s-au eliberat", not getattr(security, "_in_flight", {}))

    # ── mecanica rezervării ──
    reset()
    if not hasattr(security, "hold_attempt"):
        check("security.hold_attempt există", False)
        print(f"\n{ok}/{total} teste trecute")
        return False
    try:
        with security.hold_attempt("k:1", "k:1"):
            check("hold: două rezervări pe aceeaşi cheie se numără", security._in_flight.get("k:1") == 2)
            raise RuntimeError("x")
    except RuntimeError:
        pass
    check("hold: eliberat şi la excepţie", "k:1" not in security._in_flight, security._in_flight)
    h = security.hold_attempt()
    for _ in range(cap):
        h.add("k:2")
    check("hold: plafon atins doar din rezervări → refuz", not security.login_allowed("k:2")[0])
    h.release()
    check("hold: după eliberare (fără eşecuri) → permis", security.login_allowed("k:2")[0])

    print(f"\n{ok}/{total} teste trecute")
    return ok == total


async def run():
    try:
        return await main()
    finally:
        security.verify_password_async = _real_verify
        security.dummy_verify_async = _real_dummy
        await db.close()


if __name__ == "__main__":
    res = asyncio.run(run())
    sys.stdout.flush()
    os._exit(0 if res else 1)
