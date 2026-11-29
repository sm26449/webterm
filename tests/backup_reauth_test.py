"""3.9.1 — distrugerea sau oprirea capacităţii de recuperare cere re-auth-ul contului.

Descărcarea şi restaurarea cereau deja parola contului; ştergerea unui backup stocat, oprirea /
rărirea programării şi deconectarea destinaţiei off-host — nu. Cu un cookie furat şi
`backups.manage` se puteau şterge copiile, opri backup-ul automat şi tăia copia off-host.

Pe fiecare operaţie: fără re-auth → 401 `auth.wrongPassword` (codul pe care UI-ul îl tratează,
ca la descărcare) şi nimic schimbat; parolă greşită → la fel; cu parola → trece, cu alertă de
securitate `admin_change` (what_key tipizat) şi rând de audit. Cont SSO: fără fereastra SSO /
passkey → 403 `account.ssoReauth`; cu fereastra account-scope → trece. Ce CREŞTE protecţia
(pornirea programării, mai des, cu transcripturi) rămâne fără re-auth şi fără alertă.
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
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "gateway"))

import httpx  # noqa: E402
from app import api, backup_api, cloudbackup, config, db, email_alerts, security  # noqa: E402
from app.main import app  # noqa: E402

_ORIGIN = {"origin": os.environ["WEBTERM_PUBLIC_URL"]}
PW = "parola-cont-123456"
ok = 0
total = 0


def check(name, cond, detail=""):
    global ok, total
    total += 1
    ok += 1 if cond else 0
    print("  %s %s%s" % ("PASS" if cond else "FAIL", name, "" if cond else "  --  %s" % (detail,)))


def _code(r):
    try:
        return r.json().get("code")
    except ValueError:
        return None


async def _alert(what_key, after_id):
    """Alerta admin_change cu acest what_key, scrisă după `after_id` (fire-and-forget → aşteptăm)."""
    for _ in range(100):
        rows = await db.fetchall("SELECT * FROM alerts WHERE id > ? AND kind='admin_change'", after_id)
        for r in rows:
            if json.loads(r["msg_params"] or "{}").get("what_key") == what_key:
                return r
        await asyncio.sleep(0.02)
    return None


async def _last_alert_id():
    r = await db.fetchone("SELECT COALESCE(MAX(id), 0) AS m FROM alerts")
    return r["m"]


async def _audit(path_like, after_ts):
    return await db.fetchone("SELECT * FROM audit_log WHERE path LIKE ? AND ts >= ? AND status=200"
                             " ORDER BY id DESC LIMIT 1", path_like, after_ts)


def _stored(name):
    d = config.DATA_DIR / "backups"
    d.mkdir(parents=True, exist_ok=True)
    p = d / name
    p.write_bytes(b"snapshot")
    return p


async def main():
    config.ensure_dirs()
    security.init_crypto(config.load_secret())
    await db.connect()
    await api.init_setup_token()
    email_alerts._send_blocking = lambda cfg, subject, body: None
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t",
                                 headers=_ORIGIN) as c:
        r = await c.post("/api/setup", json={"email": "o@b.co", "password": PW, "setup_token": "test-setup"})
        check("cont creat", r.status_code == 200, r.text[:120])
        uid = (await db.fetchone("SELECT id FROM users WHERE email='o@b.co'"))["id"]

        # ── (1) ştergerea unui backup stocat ──
        p = _stored("a.wtsnap")
        for body, label in ((None, "fără corp"), ({}, "fără parolă"), ({"current_password": "gresita"}, "parolă greşită")):
            r = await c.request("DELETE", "/api/backup/stored/a.wtsnap",
                                **({} if body is None else {"json": body}))
            check(f"DELETE backup stocat {label} → 401 auth.wrongPassword, fişierul rămâne",
                  r.status_code == 401 and _code(r) == "auth.wrongPassword" and p.exists(),
                  "%s %s" % (r.status_code, r.text[:120]))
        a0, t0 = await _last_alert_id(), time.time() - 1
        r = await c.request("DELETE", "/api/backup/stored/a.wtsnap", json={"current_password": PW})
        check("DELETE cu parola contului → 200, fişierul şters", r.status_code == 200 and not p.exists(), r.text[:120])
        al = await _alert("backup_deleted", a0)
        check("…alertă admin_change backup_deleted (cu numele)", al is not None
              and json.loads(al["msg_params"]).get("name") == "a.wtsnap", al and dict(al))
        row = await _audit("/api/backup/stored/%", t0)
        check("…rând de audit cu detaliul", row is not None and "a.wtsnap" in (row["detail"] or ""),
              row and dict(row))
        r = await c.request("DELETE", "/api/backup/stored/webterm.db", json={})
        check("nume invalid → 400 generic.badName (validarea înaintea re-auth-ului)",
              r.status_code == 400 and _code(r) == "generic.badName", r.status_code)

        # ── (2) programarea ──
        r = await c.post("/api/backup/schedule", json={"schedule": "weekly"})
        check("pornirea programării (off → weekly) fără re-auth → 200", r.status_code == 200
              and r.json()["schedule"] == "weekly", r.text[:160])
        r = await c.post("/api/backup/schedule", json={"schedule": "daily", "include_transcripts": True})
        check("mai des + cu transcripturi (creşte protecţia) → 200 fără re-auth", r.status_code == 200
              and r.json()["schedule"] == "daily", r.text[:160])
        a0 = await _last_alert_id()
        for new, tx, label in (("off", True, "oprire"), ("weekly", True, "mai rar"),
                               ("daily", False, "fără transcripturi")):
            r = await c.post("/api/backup/schedule", json={"schedule": new, "include_transcripts": tx})
            st = (await c.get("/api/backup/status")).json()
            check(f"{label} fără re-auth → 401 auth.wrongPassword, programarea neschimbată",
                  r.status_code == 401 and _code(r) == "auth.wrongPassword"
                  and st["schedule"] == "daily" and st["include_transcripts"] is True,
                  "%s %s %s" % (r.status_code, r.text[:100], st["schedule"]))
        check("…şi nicio alertă pentru încercările refuzate", await _alert("backup_schedule_reduced", a0) is None)
        r = await c.post("/api/backup/schedule", json={"schedule": "off", "include_transcripts": False,
                                                       "current_password": PW})
        check("oprire cu parola → 200", r.status_code == 200 and r.json()["schedule"] == "off", r.text[:160])
        al = await _alert("backup_schedule_reduced", a0)
        check("…alertă backup_schedule_reduced (daily → off)", al is not None
              and json.loads(al["msg_params"]).get("old") == "daily"
              and json.loads(al["msg_params"]).get("new") == "off", al and dict(al))
        await db.set_setting("backup_schedule", "bogus")
        r = await c.post("/api/backup/schedule", json={"schedule": "weekly"})
        check("valoare veche necunoscută în DB → tratată ca cea mai sigură (cere re-auth)",
              r.status_code == 401, r.status_code)
        await db.set_setting("backup_schedule", "off")
        check("_schedule_reduced: off→daily nu, daily→weekly da",
              not backup_api._schedule_reduced("off", False, "daily", False)
              and backup_api._schedule_reduced("daily", False, "weekly", False))

        # ── (2b) audit 3.9.1, M4: o cerere decisă pe o configuraţie veche nu reduce programarea ──
        await db.set_setting("backup_schedule", "off")
        await db.set_setting("backup_include_tx", "0")
        real_get = db.get_setting
        slowed = {"n": 0}

        async def slow_get(key, default=None):
            v = await real_get(key, default)
            if key == "backup_schedule" and slowed["n"] == 0:
                slowed["n"] = 1
                await asyncio.sleep(0.3)          # „weekly" a citit „off"; „daily" vine între timp
            return v
        db.get_setting = slow_get
        try:
            async def weekly():
                return await c.post("/api/backup/schedule", json={"schedule": "weekly"})

            async def daily():
                await asyncio.sleep(0.05)
                return await c.post("/api/backup/schedule", json={"schedule": "daily"})
            rw, rd = await asyncio.gather(weekly(), daily())
        finally:
            db.get_setting = real_get
        final = await db.get_setting("backup_schedule")
        final_tx = await db.get_setting("backup_include_tx")
        check("M4: weekly decis pe off nu suprascrie un daily pus între timp (fără re-auth)",
              final == "daily" and final_tx == "0" and rw.status_code == 200 and rd.status_code == 200,
              (final, final_tx, rw.status_code, rd.status_code))
        await db.set_setting("backup_schedule", "off")
        await db.set_setting("backup_include_tx", "0")

        # ── (3) deconectarea / eliminarea destinaţiei off-host ──
        await db.set_setting("cloud_provider", "sftp")
        r = await c.post("/api/backup/cloud/disconnect")
        check("disconnect fără re-auth → 401 auth.wrongPassword", r.status_code == 401
              and _code(r) == "auth.wrongPassword", r.text[:160])
        r = await c.post("/api/backup/cloud/disconnect", json={"current_password": "gresita"})
        check("disconnect cu parolă greşită → 401", r.status_code == 401, r.status_code)
        a0, t0 = await _last_alert_id(), time.time() - 1
        r = await c.post("/api/backup/cloud/disconnect", json={"current_password": PW})
        check("disconnect cu parola → 200", r.status_code == 200, r.text[:160])
        check("…alertă backup_destination_removed", await _alert("backup_destination_removed", a0) is not None)
        row = await _audit("/api/backup/cloud/disconnect", t0)
        check("…rând de audit", row is not None and "removed" in (row["detail"] or ""), row and dict(row))

        # ── (4) schimbarea destinaţiei (păstrează re-auth-ul de dinainte) → acum şi alertă ──
        a0 = await _last_alert_id()
        r = await c.post("/api/backup/cloud/config", json={"provider": "gdrive", "client_id": "x",
                                                           "client_secret": "y", "keep": 3})
        check("config destinaţie fără parolă → 401 (neschimbat)", r.status_code == 401, r.status_code)
        r = await c.post("/api/backup/cloud/config", json={"provider": "gdrive", "client_id": "x",
                                                           "client_secret": "y", "keep": 3, "passphrase": "parola-arhivei-1",
                                                           "current_password": PW})
        check("config destinaţie cu parola → 200 + alertă backup_destination_changed",
              r.status_code == 200 and await _alert("backup_destination_changed", a0) is not None,
              "%s %s" % (r.status_code, r.text[:120]))

        # ── (5) legarea OAuth a destinaţiei (M1): re-auth la /authorize, alertă la callback ──
        class _Fake:
            id, label, console_url, app_type = "fake", "Fake", "", ""

            def authorize_url(self, cid, redirect, state):
                return "https://fake/auth?state=" + state

            def exchange(self, cid, secret, code, redirect):
                return {"refresh": "refresh-" + code, "access": "access-1"}

            def refresh(self, cid, secret, rt):
                return "access-1"

            def account(self, token):
                return "atacator@example.com"
        cloudbackup.PROVIDERS["fake"] = _Fake()
        await cloudbackup.save_config("fake", "cid", "csecret", "parola-arhivei-1", 3, False)
        r = await c.get("/api/backup/cloud/authorize")
        check("GET /authorize (vechea metodă) nu mai creează un state", r.status_code in (404, 405)
              and not cloudbackup._states, r.status_code)
        r = await c.post("/api/backup/cloud/authorize", json={})
        check("POST /authorize fără re-auth → 401 auth.wrongPassword, niciun state creat",
              r.status_code == 401 and _code(r) == "auth.wrongPassword" and not cloudbackup._states,
              "%s %s" % (r.status_code, r.text[:120]))
        r = await c.post("/api/backup/cloud/authorize", json={"current_password": "gresita"})
        check("POST /authorize cu parolă greşită → 401", r.status_code == 401 and not cloudbackup._states)
        r = await c.post("/api/backup/cloud/authorize", json={"current_password": PW})
        url = r.json().get("url", "") if r.status_code == 200 else ""
        check("POST /authorize cu parola → 200 + URL cu state", r.status_code == 200 and "state=" in url, r.text[:120])
        state = url.split("state=", 1)[-1]
        a0, t0 = await _last_alert_id(), time.time() - 1
        r = await c.get("/api/backup/cloud/callback", params={"code": "c1", "state": "nu-e-al-tau"})
        check("callback cu state străin/inventat → refuzat, fără alertă, neconectat",
              "Connection failed" in r.text and not (await cloudbackup.status())["connected"]
              and await _alert("backup_destination_changed", a0) is None, r.text[:200])
        r = await c.get("/api/backup/cloud/callback", params={"code": "c1", "state": state})
        check("callback valid → conectat", "Connected" in r.text and (await cloudbackup.status())["connected"],
              r.text[:200])
        al = await _alert("backup_destination_changed", a0)
        check("…alertă admin_change backup_destination_changed (provider)", al is not None
              and json.loads(al["msg_params"]).get("provider") == "fake", al and dict(al))
        row = await db.fetchone("SELECT * FROM audit_log WHERE path='/api/backup/cloud/callback' AND ts>=?"
                                " ORDER BY id DESC LIMIT 1", t0)
        check("…callback-ul reuşit e în audit", row is not None and "connected" in (row["detail"] or ""),
              row and dict(row))
        a0 = await _last_alert_id()
        r = await c.get("/api/backup/cloud/callback", params={"code": "c2", "state": state})
        check("acelaşi state a doua oară (consumat) → refuzat, fără alertă",
              "Connection failed" in r.text and await _alert("backup_destination_changed", a0) is None)
        cloudbackup._states["vechi"] = (uid, time.time() - 1, "x", ("fake", "cid"))
        r = await c.get("/api/backup/cloud/callback", params={"code": "c3", "state": "vechi"})
        check("state expirat → refuzat", "Connection failed" in r.text)

        # ── audit 3.9.1, L6: state legat de browser şi de destinaţie; deconectarea îl anulează ──
        r = await c.post("/api/backup/cloud/authorize", json={"current_password": PW})
        st_l6 = r.json()["url"].split("state=", 1)[-1]
        other_tok = await security.create_web_session(uid, "other-browser", False)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t",
                                     headers=_ORIGIN, cookies={security.COOKIE_NAME: other_tok}) as c_other:
            r = await c_other.get("/api/backup/cloud/callback", params={"code": "c4", "state": st_l6})
        check("L6: state terminat din ALT browser al aceluiaşi cont → refuzat",
              "Connection failed" in r.text, r.text[:120])
        r = await c.post("/api/backup/cloud/authorize", json={"current_password": PW})
        st_l6 = r.json()["url"].split("state=", 1)[-1]
        r = await c.post("/api/backup/cloud/disconnect", json={"current_password": PW})
        check("L6: deconectare → 200", r.status_code == 200, r.text[:120])
        r = await c.get("/api/backup/cloud/callback", params={"code": "c5", "state": st_l6})
        check("L6: o filă OAuth veche, întoarsă după deconectare → refuzat, neconectat",
              "Connection failed" in r.text and not (await cloudbackup.status())["connected"], r.text[:120])
        r = await c.post("/api/backup/cloud/authorize", json={"current_password": PW})
        st_l6 = r.json()["url"].split("state=", 1)[-1]
        await cloudbackup.save_config("fake", "cid-2", "csecret", "parola-arhivei-1", 3, False)
        r = await c.get("/api/backup/cloud/callback", params={"code": "c6", "state": st_l6})
        check("L6: reconfigurare între timp (alt client) → refuzat", "Connection failed" in r.text, r.text[:120])
        r = await c.post("/api/backup/cloud/authorize", json={"current_password": PW})
        st_l6 = r.json()["url"].split("state=", 1)[-1]
        r = await c.get("/api/backup/cloud/callback", params={"code": "c7", "state": st_l6})
        check("L6: control — acelaşi browser, aceeaşi destinaţie → conectat", "Connected" in r.text, r.text[:120])

        # ── cont SSO: passkey / fereastra SSO account-scope, nu parola ──
        old_oidc = config.OIDC_ENABLED
        config.OIDC_ENABLED = True
        await db.execute("UPDATE users SET sso_subject='sub-1' WHERE id=?", uid)
        try:
            p = _stored("b.wtsnap")
            security._stepup_windows.clear()
            r = await c.request("DELETE", "/api/backup/stored/b.wtsnap", json={"current_password": PW})
            check("cont SSO fără fereastră SSO → 403 account.ssoReauth (UI-ul face step-up SSO)",
                  r.status_code == 403 and _code(r) == "account.ssoReauth" and p.exists(), r.text[:160])
            security.open_stepup_window(uid, 0)
            r = await c.request("DELETE", "/api/backup/stored/b.wtsnap", json={})
            check("cont SSO cu fereastra account-scope → 200", r.status_code == 200 and not p.exists(), r.text[:160])
            await db.set_setting("backup_schedule", "daily")
            security._stepup_windows.clear()
            r = await c.post("/api/backup/schedule", json={"schedule": "off"})
            check("cont SSO, oprirea programării fără fereastră → 403 account.ssoReauth",
                  r.status_code == 403 and _code(r) == "account.ssoReauth", r.text[:160])
            r = await c.post("/api/backup/cloud/disconnect", json={})
            check("cont SSO, disconnect fără fereastră → 403 account.ssoReauth",
                  r.status_code == 403 and _code(r) == "account.ssoReauth", r.text[:160])
        finally:
            config.OIDC_ENABLED = old_oidc
            await db.execute("UPDATE users SET sso_subject=NULL WHERE id=?", uid)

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
