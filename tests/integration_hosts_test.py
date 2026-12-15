"""Scope-ul `hosts` al tokenurilor de automatizare: `/api/integration/hosts`.

De ce există fişierul: un control plane extern (Kolokat) îşi ţine hosturile în pas (nume, folder,
etichete, id extern) şi le retrage când maşina dispare. Tokenul stă în alt sistem, deci presupunem
că poate fi furat. Ce trebuie să rămână adevărat atunci:

  1. atinge DOAR hosturi-agent din folderul-rădăcină al tokenului şi nu le poate scoate de acolo;
  2. un host din afara rădăcinii arată exact ca unul inexistent (fără oracol);
  3. „Require 2FA" se poate doar PUNE; un host cu 2FA nu poate fi mutat sau şters, unul
     crown-jewel nu poate fi atins deloc;
  4. sesiunile deschise ale oamenilor nu se închid dintr-un token.
"""
import asyncio
import os
import sys
import tempfile
import time

os.environ["WEBTERM_DATA_DIR"] = tempfile.mkdtemp()
os.environ["WEBTERM_SETUP_TOKEN"] = "test-setup"
os.environ["WEBTERM_PUBLIC_URL"] = "http://localhost:8000"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "gateway"))

import httpx  # noqa: E402
from app import api, authz, config, db, security  # noqa: E402

_ORIGIN = {"origin": os.environ["WEBTERM_PUBLIC_URL"]}
from app.main import app  # noqa: E402

ok = 0
total = 0
PW = "parolabuna1"


def check(name, cond, detail=""):
    global ok, total
    total += 1
    ok += 1 if cond else 0
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + ("" if cond else f"  --  {detail}"))


async def main():
    config.ensure_dirs()
    security.init_crypto(config.load_secret())
    await db.connect()
    await api.init_setup_token()
    transport = httpx.ASGITransport(app=app)

    def bearer(tok):
        return httpx.AsyncClient(transport=transport, base_url="http://t", timeout=30,
                                 headers={"Authorization": "Bearer " + tok})

    async def host(hid):
        return await db.fetchone("SELECT * FROM hosts WHERE id=?", hid)

    async with httpx.AsyncClient(transport=transport, base_url="http://t", timeout=30, headers=_ORIGIN) as c:
        await c.post("/api/setup", json={"email": "a@b.co", "password": PW, "setup_token": "test-setup"})

        async def mk(name, folder, **kw):
            return (await c.post("/api/hosts", json={"name": name, "folder": folder, **kw})).json()["id"]
        a = await mk("a", "kolokat")
        b = await mk("b", "kolokat/x")
        outside = await mk("prod-db", "productie")
        near = await mk("vecin", "kolokat2")
        crown = await mk("bijuterie", "kolokat")
        twofa = await mk("nod", "kolokat", require_2fa=True)
        ssh = await mk("switch", "kolokat", connection_type="ssh", hostname="10.0.0.9",
                       ssh_username="admin", auth_method="password", credential="x")
        await db.execute("UPDATE hosts SET crown_jewel=1 WHERE id=?", crown)
        upper = await mk("alt-caz", "Kolokat/x")
        await db.execute("UPDATE hosts SET external_id='ext-out' WHERE id=?", outside)

        r = await c.post("/api/tokens", json={"name": "k", "scopes": ["hosts", "read"],
                                              "enroll_root": "kolokat", "current_password": PW})
        check("hosts + read pe acelaşi token → 400", r.status_code == 400
              and r.json().get("code") == "token.enrollAlone", r.text)
        r = await c.post("/api/tokens", json={"name": "k", "scopes": ["hosts"], "current_password": PW})
        check("hosts fără folder-rădăcină → 400", r.status_code == 400
              and r.json().get("code") == "token.enrollRootRequired", r.text)
        r = await c.post("/api/tokens", json={"name": "sync", "scopes": ["enroll", "hosts"],
                                              "enroll_root": "kolokat", "current_password": PW})
        check("enroll + hosts pe acelaşi token → creat", r.status_code == 200, r.text)
        tok = r.json()["token"]
        etok = (await c.post("/api/tokens", json={"name": "e", "scopes": ["enroll"], "enroll_root": "kolokat",
                                                  "current_password": PW})).json()["token"]
        r = await c.get("/api/integration/hosts")
        check("din browser (cookie) → 403", r.status_code == 403
              and r.json().get("code") == "enroll.tokenOnly", r.text)

    async with bearer(etok) as t:
        r = await t.get("/api/integration/hosts")
        check("un token doar `enroll` nu citeşte hosturi", r.status_code == 403
              and r.json().get("code") == "token.missingScope", r.text)

    async with bearer(tok) as t:
        # ── 1. ce vede ───────────────────────────────────────────────────────────────────────
        lst = (await t.get("/api/integration/hosts")).json()
        ids = sorted(h["id"] for h in lst)
        check("lista: doar hosturile-agent de sub rădăcină, fără cel crown-jewel", ids == sorted([a, b, twofa]), repr(ids))
        check("folder care diferă doar prin majuscule NU e sub rădăcină (listă şi GET)",
              upper not in ids and (await t.get("/api/integration/hosts/%d" % upper)).status_code == 404)
        check("fără `kolokat2` (alt folder), fără SSH, fără producţie",
              near not in ids and ssh not in ids and outside not in ids)
        check("niciun secret în răspuns", all(not ({"token_encrypted", "credential_encrypted", "token_hash"} & set(h))
                                             for h in lst))
        r = await t.get("/api/integration/hosts", params={"external_id": "ext-out"})
        check("căutarea după id extern nu iese din rădăcină", r.json() == [], r.text)
        for hid in (outside, near, ssh, 999999):
            r = await t.get("/api/integration/hosts/%d" % hid)
            r0 = await t.get("/api/integration/hosts/999998")
            check("GET host #%d din afară = ca unul inexistent" % hid, r.status_code == 404
                  and r.json() == r0.json(), r.text)
        for method, path in (("GET", "/api/hosts"), ("GET", "/api/status")):
            check(f"hosts NU poate {method} {path}", (await t.request(method, path)).status_code == 403)
        for method, path in (("PATCH", f"/api/hosts/{a}"), ("DELETE", f"/api/hosts/{a}"),
                             ("POST", f"/api/hosts/{a}/require-2fa"), ("POST", "/api/hosts")):
            r = await t.request(method, path, json={"name": "x", "enabled": False})
            check(f"hosts NU poate {method} {path} (rutele din browser)", r.status_code == 401, str(r.status_code))
        check("hosts NU poate rula comenzi", (await t.post(f"/api/hosts/{a}/run", json={"command": "id"})).status_code == 403)

        # ── editarea ─────────────────────────────────────────────────────────────────────────
        await db.execute("UPDATE hosts SET name_auto=1 WHERE id=?", a)
        r = await t.patch("/api/integration/hosts/%d" % a, json={
            "name": " web-1 ", "note": "din kolokat", "folder": "proiect-x/hosts", "tags": "Web, PROD web",
            "external_id": "kolokat:host/1", "external_url": "https://kolokat.example/hosts/1"})
        h = await host(a)
        check("PATCH → 200, changed", r.status_code == 200 and r.json()["changed"], r.text)
        check("nume, notă, etichete normalizate", h["name"] == "web-1" and h["note"] == "din kolokat"
              and h["tags"] == "web,prod", repr((h["name"], h["note"], h["tags"])))
        check("folderul e SUB rădăcină", h["folder"] == "kolokat/proiect-x/hosts", h["folder"])
        check("id extern şi link", h["external_id"] == "kolokat:host/1"
              and h["external_url"] == "https://kolokat.example/hosts/1")
        check("numele dat explicit nu mai e înlocuit de hostname", h["name_auto"] == 0)
        r = await t.patch("/api/integration/hosts/%d" % a, json={})
        check("PATCH gol → changed=false", r.status_code == 200 and r.json()["changed"] is False, r.text)
        r = await t.patch("/api/integration/hosts/%d" % a, json={"folder": ""})
        check('folder "" = chiar rădăcina', (await host(a))["folder"] == "kolokat", r.text)
        for bad in ("../productie", "a/../../productie", "..", ".x"):
            r = await t.patch("/api/integration/hosts/%d" % a, json={"folder": bad})
            check("nu poate scoate hostul din rădăcină: %r" % bad, r.status_code == 400
                  and (await host(a))["folder"] == "kolokat", r.text)
        r = await t.patch("/api/integration/hosts/%d" % a, json={"folder": "/productie"})
        check("un folder „absolut” rămâne sub rădăcină", (await host(a))["folder"] == "kolokat/productie", r.text)
        for bad in ("", " ", "x" * 121):
            r = await t.patch("/api/integration/hosts/%d" % a, json={"name": bad})
            check("nume refuzat: %r" % bad[:8], r.status_code == 400
                  and r.json().get("code") == "integration.badName", r.text)
        r = await t.patch("/api/integration/hosts/%d" % b, json={"external_id": "kolokat:host/1"})
        check("id extern deja folosit → 409", r.status_code == 409, r.text)
        r = await t.patch("/api/integration/hosts/%d" % b, json={"external_id": "ext-out"})
        check("…şi când e al unui host din afara rădăcinii", r.status_code == 409, r.text)
        r = await t.patch("/api/integration/hosts/%d" % b, json={"external_url": "javascript:alert(1)"})
        check("link ne-http refuzat", r.status_code == 400, r.text)
        # ── 2. din afara rădăcinii ───────────────────────────────────────────────────────────
        for hid in (outside, near, ssh):
            before = dict(await host(hid))
            r = await t.patch("/api/integration/hosts/%d" % hid, json={"name": "luat", "folder": "x"})
            check("PATCH pe host #%d din afară → 404, neatins" % hid, r.status_code == 404
                  and dict(await host(hid)) == before, r.text)

        # ── 3. 2FA şi crown-jewel ────────────────────────────────────────────────────────────
        r = await t.patch("/api/integration/hosts/%d" % twofa, json={"require_2fa": False})
        check("nu poate SCOATE Require 2FA", r.status_code == 403
              and r.json().get("code") == "integration.cannotClear2fa" and (await host(twofa))["require_2fa"] == 1, r.text)
        for body in ({"folder": "altundeva"}, {"tags": "x"}, {"name": "nod-1"}, {"external_id": "kolokat:node/1"}):
            r = await t.patch("/api/integration/hosts/%d" % twofa, json=body)
            check("host cu 2FA: %s refuzat (INV-06: tokenul doar îl citeşte)" % list(body)[0], r.status_code == 403
                  and r.json().get("code") == "host.needs2faNoToken", r.text)
        check("host cu 2FA neatins", (await host(twofa))["name"] == "nod" and (await host(twofa))["folder"] == "kolokat")
        check("…dar îl poate citi", (await t.get("/api/integration/hosts/%d" % twofa)).json().get("require_2fa") is True)
        r = await t.patch("/api/integration/hosts/%d" % twofa, json={"require_2fa": True})
        check("require_2fa:true pe un host care îl are deja: fără schimbare", r.status_code == 200
              and r.json()["changed"] is False, r.text)
        r = await t.patch("/api/integration/hosts/%d" % b, json={"require_2fa": True})
        check("poate PUNE Require 2FA", r.status_code == 200 and (await host(b))["require_2fa"] == 1, r.text)
        r0 = await t.patch("/api/integration/hosts/999998", json={"name": "x"})
        for body in ({"name": "x"}, {"folder": "y"}, {"require_2fa": True}, {"external_id": "z"}):
            r = await t.patch("/api/integration/hosts/%d" % crown, json=body)
            check("crown-jewel: %s → ca un host inexistent (marcajul nu se trădează)" % list(body)[0],
                  r.status_code == 404 and r.json() == r0.json(), r.text)
        check("crown-jewel: nici GET", (await t.get("/api/integration/hosts/%d" % crown)).status_code == 404)
        check("crown-jewel neatins", (await host(crown))["name"] == "bijuterie")

        # ── retragerea ───────────────────────────────────────────────────────────────────────
        r = await t.delete("/api/integration/hosts/%d" % a, params={"dry_run": "true"})
        j = r.json()
        check("dry_run: spune ce s-ar întâmpla, nu şterge", r.status_code == 200 and j["would_retire"] is True
              and j["retired"] is False and await host(a) is not None, r.text)
        # 4. sesiune deschisă
        await db.execute("INSERT INTO sessions(id, host_id, state, created) VALUES('s-live', ?, 'live', ?)",
                         a, time.time())
        j = (await t.delete("/api/integration/hosts/%d" % a, params={"dry_run": "true"})).json()
        check("dry_run cu sesiune deschisă: would_retire=false", j["would_retire"] is False and j["live_sessions"] == 1, repr(j))
        r = await t.delete("/api/integration/hosts/%d" % a)
        check("nu închide sesiunile oamenilor: 409", r.status_code == 409
              and r.json().get("code") == "host.hasLiveSessions" and await host(a) is not None, r.text)
        await db.execute("DELETE FROM sessions WHERE id='s-live'")
        r = await t.delete("/api/integration/hosts/%d" % a)
        check("retragere → host şters", r.status_code == 200 and r.json()["retired"] is True
              and await host(a) is None, r.text)
        r = await t.delete("/api/integration/hosts/%d" % a)
        check("a doua oară: idempotent, retired=false", r.status_code == 200 and r.json()["retired"] is False, r.text)
        for hid in (outside, near, ssh):
            r = await t.delete("/api/integration/hosts/%d" % hid)
            check("DELETE pe host #%d din afară: acelaşi răspuns, host neatins" % hid,
                  r.status_code == 200 and r.json()["retired"] is False and await host(hid) is not None, r.text)
        r = await t.delete("/api/integration/hosts/%d" % twofa)
        check("DELETE pe host cu 2FA → 403, rămâne", r.status_code == 403
              and r.json().get("code") == "host.needs2faNoToken" and await host(twofa) is not None, r.text)
        r = await t.delete("/api/integration/hosts/%d" % twofa, params={"dry_run": "true"})
        check("…şi dry_run spune la fel", r.status_code == 403, r.text)
        r = await t.delete("/api/integration/hosts/%d" % crown)
        check("DELETE pe crown-jewel: ca unul inexistent, rămâne", r.status_code == 200
              and r.json()["retired"] is False and await host(crown) is not None, r.text)

        # hostul mutat de un om în afara rădăcinii iese de sub token
        await db.execute("UPDATE hosts SET folder='productie' WHERE id=?", b)
        check("host mutat de un om în afară: tokenul nu-l mai vede",
              (await t.get("/api/integration/hosts/%d" % b)).status_code == 404)

        # creatorul pierde dreptul
        saved = await db.fetchall("SELECT * FROM role_bindings")
        viewer = (await db.fetchone("SELECT id FROM roles WHERE key='viewer'"))["id"]
        await db.execute("UPDATE role_bindings SET role_id=?", viewer)
        authz.bump_epoch()
        check("creator retrogradat → tokenul nu mai citeşte", (await t.get("/api/integration/hosts")).status_code == 403)
        r = await t.patch("/api/integration/hosts/%d" % twofa, json={"name": "y"})
        check("…şi nu mai scrie", r.status_code == 403 and (await host(twofa))["name"] == "nod", r.text)
        for bnd in saved:
            await db.execute("UPDATE role_bindings SET role_id=? WHERE id=?", bnd["role_id"], bnd["id"])
        authz.bump_epoch()

    # ── creator cu rol limitat: tokenul nu-l depăşeşte ────────────────────────────────────────
    import json as _json
    async with httpx.AsyncClient(transport=transport, base_url="http://t", timeout=30, headers=_ORIGIN) as c:
        await c.post("/api/login", json={"email": "a@b.co", "password": PW})
        c1 = (await c.post("/api/hosts", json={"name": "c1", "folder": "kolokat"})).json()["id"]
    await db.execute("INSERT INTO roles(key, name, description, perms, builtin, created, updated)"
                     " VALUES(NULL, 'editor', '', ?, 0, ?, 0)",
                     _json.dumps(["hosts.create", "hosts.sync", "tokens.create", "host.view", "host.edit"]), time.time())
    editor = (await db.fetchone("SELECT id FROM roles WHERE name='editor'"))["id"]
    saved = await db.fetchall("SELECT * FROM role_bindings")
    await db.execute("UPDATE role_bindings SET role_id=?", editor)
    authz.bump_epoch()
    async with bearer(tok) as t:
        r = await t.patch("/api/integration/hosts/%d" % c1, json={"name": "c1-nou"})
        check("creator cu host.edit: tokenul redenumeşte", r.status_code == 200 and (await host(c1))["name"] == "c1-nou", r.text)
        r = await t.patch("/api/integration/hosts/%d" % c1, json={"require_2fa": True})
        check("creator fără host.admin: tokenul NU poate porni Require 2FA", r.status_code == 403
              and r.json().get("code") == "authz.denied" and (await host(c1))["require_2fa"] == 0, r.text)
        r = await t.delete("/api/integration/hosts/%d" % c1)
        check("creator fără host.admin: DELETE → 403, nu „retired: false”", r.status_code == 403
              and await host(c1) is not None, r.text)
        await db.execute("UPDATE roles SET perms=? WHERE id=?",
                         _json.dumps(["hosts.create", "hosts.sync", "tokens.create", "host.view"]), editor)
        authz.bump_epoch()
        r = await t.patch("/api/integration/hosts/%d" % c1, json={"name": "z"})
        check("creator doar cu host.view: PATCH → 403", r.status_code == 403 and (await host(c1))["name"] == "c1-nou", r.text)
        check("…dar citirea merge", (await t.get("/api/integration/hosts/%d" % c1)).status_code == 200)
        # un PATCH de folder nu readuce etichete scoase de un om între timp: se scriu doar câmpurile trimise
        await db.execute("UPDATE roles SET perms=? WHERE id=?", _json.dumps(
            ["hosts.create", "hosts.sync", "tokens.create", "host.view", "host.edit", "host.admin"]), editor)
        authz.bump_epoch()
        await db.execute("UPDATE hosts SET tags='vechi' WHERE id=?", c1)
        r = await t.patch("/api/integration/hosts/%d" % c1, json={"folder": "mutat"})
        check("PATCH doar de folder lasă etichetele cum sunt ACUM", (await host(c1))["tags"] == "vechi"
              and (await host(c1))["folder"] == "kolokat/mutat", r.text)
    for bnd in saved:
        await db.execute("UPDATE role_bindings SET role_id=? WHERE id=?", bnd["role_id"], bnd["id"])
    authz.bump_epoch()

    check("TOKEN_NEVER neschimbat: tokenurile nu ţin host.edit / host.admin / hosts.create",
          {"hosts.create", "host.edit", "host.admin"} <= authz.TOKEN_NEVER and "hosts.sync" not in authz.TOKEN_NEVER)
    print(f"\n{ok}/{total}")
    return ok == total


async def run():
    try:
        return await main()
    finally:
        await db.close()


if __name__ == "__main__":
    sys.exit(0 if asyncio.run(run()) else 1)
