"""Audit 2026-11-29 #9 — o ţintă jump printr-un host `require_2fa` cere factor PE acel host (INV-04).

Crearea / editarea unei ţinte ssh-jump / telnet-jump şi testul de conexiune cereau doar
`forward.manage` pe `via`; un cookie furat deschidea astfel un pivot TCP din reţeaua unui host
marcat 2FA, fără niciun factor — exact ce `create_forward` refuză.
  · POST /api/hosts (jump), PATCH (via nou), POST /api/hosts/test (jump) → 403 stepup.* fără
    fereastra de step-up pe via; cu fereastra deschisă (POST /stepup cu TOTP) → trec;
  · via fără 2FA → neschimbat.
"""
import asyncio
import os
import sys
import tempfile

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


def _code(r):
    try:
        return r.json().get("code") or ""
    except ValueError:
        return ""


def _hid(r):
    try:
        return (r.json().get("vars") or {}).get("host_id")
    except ValueError:
        return None


async def main():
    config.ensure_dirs()
    security.init_crypto(config.load_secret())
    await db.connect()
    await api.init_setup_token()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t", headers=O) as c:
        await c.post("/api/setup", json={"email": "a@b.co", "password": "parolabuna1", "setup_token": "test-setup"})
        uid = (await db.fetchone("SELECT id FROM users"))["id"]
        secret = totp_mod.new_secret()
        await db.execute("UPDATE users SET totp_enabled=1, totp_secret_encrypted=? WHERE id=?",
                         security.encrypt_secret(secret), uid)
        via2 = (await c.post("/api/hosts", json={"name": "bastion-2fa", "require_2fa": True})).json()["id"]
        via1 = (await c.post("/api/hosts", json={"name": "bastion"})).json()["id"]

        def jump(via, name="t"):
            return {"name": name, "connection_type": "ssh-jump", "hostname": "10.0.0.9", "ssh_username": "u",
                    "auth_method": "password", "credential_policy": "ask", "via_host_id": via}

        security._stepup_windows.clear()
        r = await c.post("/api/hosts", json=jump(via2))
        check("creare ssh-jump prin via 2FA, fără fereastră → 403 stepup.*",
              r.status_code == 403 and _code(r).startswith("stepup."), r.text[:160])
        check("M7: …refuzul poartă hostul care cere factorul (vars.host_id = via)", _hid(r) == via2, r.text[:200])
        r = await c.post("/api/hosts/test", json={"connection_type": "ssh-jump", "hostname": "10.0.0.9",
                                                  "ssh_port": 22, "via_host_id": via2, "ssh_username": "u"})
        check("test de conexiune jump prin via 2FA, fără fereastră → 403 stepup.*",
              r.status_code == 403 and _code(r).startswith("stepup."), r.text[:160])
        check("M7: …testul: vars.host_id = via", _hid(r) == via2, r.text[:200])
        r = await c.post("/api/hosts", json=jump(via1, "t1"))
        check("creare ssh-jump prin via FĂRĂ 2FA → 200 (neschimbat)", r.status_code == 200, r.text[:160])
        t1 = r.json().get("id")
        r = await c.patch(f"/api/hosts/{t1}", json={"via_host_id": via2})
        check("PATCH via → host 2FA, fără fereastră → 403 stepup.*",
              r.status_code == 403 and _code(r).startswith("stepup."), r.text[:160])
        check("M7: …PATCH pe ţintă: vars.host_id = via, nu ţinta din URL", _hid(r) == via2 and t1 != via2,
              r.text[:200])
        # ţinta însăşi cere 2FA, via nu: refuzul numeşte ŢINTA
        await db.execute("UPDATE hosts SET require_2fa=1 WHERE id=?", t1)
        r = await c.post("/api/hosts/test", json={"connection_type": "ssh-jump", "hostname": "10.0.0.9",
                                                  "ssh_port": 22, "via_host_id": via1, "ssh_username": "u",
                                                  "host_id": t1})
        check("M7: test pe o ţintă 2FA printr-un via fără 2FA → vars.host_id = ţinta",
              r.status_code == 403 and _hid(r) == t1, r.text[:200])
        await db.execute("UPDATE hosts SET require_2fa=0 WHERE id=?", t1)
        # SSO: acelaşi refuz, cu codul SSO şi hostul corect (clientul redirecţionează pentru el)
        old_oidc = config.OIDC_ENABLED
        config.OIDC_ENABLED = True
        await db.execute("UPDATE users SET sso_subject='sub-1', totp_enabled=0 WHERE id=?", uid)
        try:
            r = await c.post("/api/hosts", json=jump(via2, "t-sso"))
            check("M7: cont SSO, creare prin via 2FA → host.needs2faSso cu vars.host_id = via",
                  r.status_code == 403 and _code(r) == "host.needs2faSso" and _hid(r) == via2, r.text[:200])
        finally:
            config.OIDC_ENABLED = old_oidc
            await db.execute("UPDATE users SET sso_subject=NULL, totp_enabled=1 WHERE id=?", uid)
        # verificare finală 3.9.1 (local L4): importul CSV al unei ţinte jump printr-un bastion 2FA
        csv_row = {"name": "csv-jump", "connection_type": "ssh-jump", "hostname": "10.0.0.31", "port": "22",
                   "username": "u", "via_host": "bastion-2fa"}
        r = await c.post("/api/hosts/import", json={"rows": [csv_row]})
        made = await db.fetchone("SELECT 1 FROM hosts WHERE name='csv-jump'")
        check("L4: import CSV prin bastion 2FA, fără fereastră → 403 stepup.* cu vars.host_id = bastionul, nimic creat",
              r.status_code == 403 and _code(r).startswith("stepup.") and _hid(r) == via2 and made is None,
              r.text[:200])
        r = await c.post(f"/api/hosts/{via2}/stepup", json={"stepup_totp": totp_mod.generate(secret)})
        check("POST /stepup cu TOTP pe via → 200", r.status_code == 200, r.text[:160])
        r = await c.post("/api/hosts/import", json={"rows": [csv_row]})
        check("L4: …după step-up pe bastion, importul trece şi rândul e creat",
              r.status_code == 200 and r.json()["results"][0].get("ok") is True, r.text[:200])
        r = await c.post("/api/hosts", json=jump(via2, "t2"))
        check("…apoi crearea prin via 2FA → 200", r.status_code == 200, r.text[:160])
        r = await c.patch(f"/api/hosts/{t1}", json={"via_host_id": via2})
        check("…şi PATCH via → host 2FA → 200", r.status_code == 200, r.text[:160])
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
