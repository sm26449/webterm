"""Audit 2026-11-29 #8 — loginul de pe alt site.

Garda CSRF sărea peste cererile fără cookie, iar loginul îşi parsa singur corpul: o pagină străină
putea trimite POST-uri text/plain (fără preflight) şi bloca IP-ul victimei 15 minute, sau face
login CSRF (cazul C din docs/audit-2026-11-29/tools/repro.py).
  · /api/login, /api/setup, /api/webauthn/login/* refuză un `Origin` străin (403
    `auth.crossSite`) şi cer `Content-Type: application/json` (415 `auth.jsonRequired`);
  · fără `Origin` (curl, scripturi) cu JSON → neschimbat.

#2: eşecurile se numărau doar pe IP, iar ORICE login reuşit de pe acel IP le ştergea: cu un cont
valid oarecare, atacatorul reseta plafonul după fiecare 4 parole greşite pe contul victimei.
  · un succes pe alt cont NU şterge eşecurile IP-ului (cazul B din tools/repro.py);
  · plafon şi pe cont (`login:<hash email>`), de pe oricâte IP-uri; în lockout-ul moale parola
    corectă trece, plafonul dur (`login-hard:`) refuză tot; cont inexistent = acelaşi comportament;
  · plafon pe cont şi pentru codul TOTP (`login-totp:<uid>`).
"""
import asyncio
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
                                             "setup_token": "test-setup"},
                         headers={"origin": "https://evil.example"})
        check("/api/setup cu Origin străin → 403 auth.crossSite, fără cont creat",
              r.status_code == 403 and r.json().get("code") == "auth.crossSite"
              and await db.fetchone("SELECT 1 FROM users") is None, r.text[:120])
        r = await c.post("/api/setup", content=b'{"email":"a@b.co","password":"parolabuna1","setup_token":"test-setup"}',
                         headers={"content-type": "text/plain"})
        check("/api/setup text/plain → 415 auth.jsonRequired", r.status_code == 415
              and r.json().get("code") == "auth.jsonRequired", r.text[:120])
        r = await c.post("/api/setup", json={"email": "a@b.co", "password": "parolabuna1",
                                             "setup_token": "test-setup"})
        check("setup legitim (Origin propriu) → 200", r.status_code == 200, r.text[:120])
    uid = (await db.fetchone("SELECT id FROM users WHERE email='a@b.co'"))["id"]
    # ── cazul C din repro: text/plain cu Origin străin nu numără nimic ──
    reset()
    async with client(headers={}) as c:
        codes = []
        for i in range(6):
            r = await c.post("/api/login", content=b'{"email":"x@y.z","password":"p"}',
                             headers={"content-type": "text/plain", "origin": "https://evil.example"})
            codes.append(r.status_code)
        check("C: POST text/plain cu Origin străin → 403, nu 401/429", set(codes) == {403}, codes)
        r = await c.post("/api/login", content=b'{"email":"x@y.z","password":"p"}',
                         headers={"content-type": "text/plain"})
        check("fără Origin dar text/plain → 415 (corpul trebuie să fie JSON)", r.status_code == 415, r.status_code)
        check("…şi nimic numărat pe IP", not security._ip_fails.get("203.0.113.10"),
              security._ip_fails.get("203.0.113.10"))
        await db.execute("UPDATE users SET totp_enabled=0 WHERE id=?", uid)
        r = await c.post("/api/login", json={"email": "a@b.co", "password": "parolabuna1"}, headers=O)
        check("apoi parola corectă de pe acelaşi IP → 200 (IP-ul nu a fost blocat)", r.status_code == 200,
              r.status_code)
        c.cookies.clear()            # cu cookie, garda CSRF (separată) cere oricum Origin
        r = await c.post("/api/login", json={"email": "a@b.co", "password": "parolabuna1"})
        check("fără Origin (curl, scripturi) cu JSON → tot 200", r.status_code == 200, r.status_code)
        r = await c.post("/api/webauthn/login/options", headers=O)
        check("/api/webauthn/login/options fără corp (pagina de login) → nu e refuzat de poartă",
              r.status_code not in (403, 415), r.status_code)
        for path in ("/api/webauthn/login/options", "/api/webauthn/login/verify"):
            r = await c.post(path, json={}, headers={"origin": "https://evil.example"})
            check(f"{path} cu Origin străin → 403", r.status_code == 403, r.status_code)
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
