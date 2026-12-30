"""Scope-ul `enroll` al tokenurilor de automatizare: `/api/enroll-tokens`.

De ce există fişierul: un control plane extern (Kolokat) cere prin API un token de înrolare scurt,
îl rulează pe maşinile lui noi, iar hosturile apar singure în WebTerm. Tokenul de automatizare stă
într-un alt sistem, deci presupunem că poate fi furat. Ce trebuie să rămână adevărat atunci:

  1. poate DOAR să înregistreze maşini noi — nu vede şi nu atinge niciun host existent;
  2. maşinile aterizează doar sub folderul-rădăcină ales de omul care a creat tokenul;
  3. tokenurile emise sunt scurte (cel mult o oră), cu plafon de utilizări, niciodată nelimitate;
  4. mor odată cu tokenul care le-a emis şi cu dreptul creatorului de a adăuga hosturi.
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
    anon = httpx.AsyncClient(transport=transport, base_url="http://t", timeout=30)

    async with httpx.AsyncClient(transport=transport, base_url="http://t", timeout=30, headers=_ORIGIN) as c:
        await c.post("/api/setup", json={"email": "a@b.co", "password": PW, "setup_token": "test-setup"})
        old = (await c.post("/api/hosts", json={"name": "vechi", "folder": "productie"})).json()["id"]

        # ── crearea tokenului de automatizare ────────────────────────────────────────────────
        r = await c.post("/api/tokens", json={"name": "k", "scopes": ["enroll"], "current_password": PW})
        check("enroll fără folder-rădăcină → 400", r.status_code == 400
              and r.json().get("code") == "token.enrollRootRequired", r.text)
        for bad in ("../x", "/", "a//b", "x" * 61, ".ascuns", "a/../b"):
            r = await c.post("/api/tokens", json={"name": "k", "scopes": ["enroll"],
                                                  "enroll_root": bad, "current_password": PW})
            check("rădăcină refuzată: %r" % bad[:12], r.status_code == 400, r.text)
        r = await c.post("/api/tokens", json={"name": "k", "scopes": ["enroll"], "enroll_root": "kolokat",
                                              "scope_kind": "folder", "scope_value": "productie",
                                              "current_password": PW})
        check("enroll cu plafon de folder → 400", r.status_code == 400
              and r.json().get("code") == "token.enrollNeedsAll", r.text)
        for extra in ({"scopes": ["enroll", "read"]}, {"scopes": ["enroll", "run"]},
                      {"scopes": ["enroll"], "role": "operator"}, {"scopes": ["enroll"], "role": "admin"}):
            r = await c.post("/api/tokens", json={"name": "k", "enroll_root": "kolokat",
                                                  "current_password": PW, **extra})
            check("enroll amestecat (%s) → 400" % ",".join(map(str, extra.values()))[:30], r.status_code == 400
                  and r.json().get("code") == "token.enrollAlone", r.text)
        r = await c.post("/api/tokens", json={"name": "kolokat", "scopes": ["enroll"],
                                              "enroll_root": " kolokat/ ", "current_password": PW})
        check("token enroll creat", r.status_code == 200, r.text)
        etok = r.json()["token"]
        row = next(t for t in r.json()["tokens"] if t["name"] == "kolokat")
        check("rădăcina e normalizată şi afişată", row["enroll_root"] == "kolokat", repr(row))
        tid = row["id"]
        rtok = (await c.post("/api/tokens", json={"name": "citire", "scopes": ["read"],
                                                  "current_password": PW})).json()["token"]

        r = await c.post("/api/enroll-tokens", json={"name": "din-browser"})
        check("din browser (cookie) → 403 enroll.tokenOnly", r.status_code == 403
              and r.json().get("code") == "enroll.tokenOnly", r.text)

    # ── 1. ce NU poate tokenul enroll ────────────────────────────────────────────────────────
    async with bearer(etok) as t:
        for method, path in (("GET", "/api/hosts"), ("GET", "/api/status"), ("GET", "/api/sessions")):
            r = await t.request(method, path)
            check(f"enroll NU poate {method} {path}", r.status_code == 403, str(r.status_code))
        for method, path in (("POST", "/api/hosts"), ("GET", "/api/enroll-groups"),
                             ("PATCH", f"/api/hosts/{old}"), ("DELETE", f"/api/hosts/{old}"),
                             ("GET", "/api/tokens"), ("GET", "/api/users")):
            r = await t.request(method, path, json={"name": "x"} if method in ("POST", "PATCH") else None)
            check(f"enroll NU poate {method} {path}", r.status_code == 401, str(r.status_code))
        r = await t.post(f"/api/hosts/{old}/run", json={"command": "id"})
        check("enroll NU poate rula comenzi", r.status_code == 403, str(r.status_code))
    async with bearer(rtok) as t:
        r = await t.post("/api/enroll-tokens", json={})
        check("un token `read` NU poate emite tokenuri de înrolare", r.status_code == 403
              and r.json().get("code") == "token.missingScope", r.text)
    r = await anon.post("/api/enroll-tokens", json={})
    check("fără token → 401", r.status_code == 401, str(r.status_code))

    # ── 2 + 3. emiterea ──────────────────────────────────────────────────────────────────────
    async with bearer(etok) as t:
        r = await t.post("/api/enroll-tokens", json={})
        check("emitere cu valorile implicite → 200", r.status_code == 200, r.text)
        j = r.json()
        check("implicit: o utilizare, cel mult o oră, chiar în rădăcină",
              j["max_uses"] == 1 and 0 < j["expires"] - time.time() <= 3600 + 5 and j["folder"] == "kolokat", repr(j))
        check("întoarce comanda de instalare cu tokenul",
              j["token"] in j["install_command"] and j["install_url"].endswith("/install/group/%s.sh" % j["token"]))
        check("în DB stă doar hash-ul", not await db.fetchone(
            "SELECT 1 FROM enroll_groups WHERE token_hash=?", j["token"]))
        r = await t.post("/api/enroll-tokens", json={"expires_in_minutes": 100000, "max_uses": 3,
                                                     "folder": "proiect-x/noduri"})
        j3 = r.json()
        check("expirarea e plafonată la o oră", r.status_code == 200
              and j3["expires"] - time.time() <= 3600 + 5, r.text)
        check("subfolderul stă SUB rădăcină", j3["folder"] == "kolokat/proiect-x/noduri", j3.get("folder"))
        for bad in (0, -1, 501):
            r = await t.post("/api/enroll-tokens", json={"max_uses": bad})
            check("max_uses=%d refuzat (niciodată nelimitat)" % bad, r.status_code == 400
                  and r.json().get("code") == "enroll.badMaxUses", r.text)
        for bad in ("../productie", "..", "a/../../productie", "/productie/../x", ".x", "a/b/c/d/e",
                    "x" * 41, "a\nb", "a\\b"):
            r = await t.post("/api/enroll-tokens", json={"folder": bad})
            check("folder refuzat: %r" % bad[:18], r.status_code == 400
                  and r.json().get("code") == "enroll.badFolder", r.text)
        r = await t.post("/api/enroll-tokens", json={"folder": "/productie/"})
        check("un folder „absolut” ajunge tot sub rădăcină", r.json().get("folder") == "kolokat/productie", r.text)
        r = await t.post("/api/enroll-tokens", json={"max_uses": 2, "external_id": "srv-1"})
        check("external_id pe token cere o singură utilizare", r.status_code == 400
              and r.json().get("code") == "enroll.externalIdSingleUse", r.text)
        r = await t.post("/api/enroll-tokens", json={"external_id": "srv 1"})
        check("external_id invalid refuzat", r.status_code == 400, r.text)
        jx = (await t.post("/api/enroll-tokens", json={"external_id": "srv-1", "require_2fa": True})).json()

        # ── instalarea: hostul apare singur ──────────────────────────────────────────────────
        r = await anon.get(j["install_url"].replace("http://localhost:8000", ""))
        check("instalarea cu tokenul emis → script", r.status_code == 200 and "ptyd" in r.text, r.text[:80])
        h = await db.fetchone("SELECT * FROM hosts ORDER BY id DESC LIMIT 1")
        check("hostul nou e în folderul-rădăcină", h["folder"] == "kolokat" and h["id"] != old, h["folder"])
        r = await anon.get("/install/group/%s.sh" % j["token"])
        check("a doua utilizare a unui token cu o utilizare → 404", r.status_code == 404, str(r.status_code))

        r = await anon.get("/install/group/%s.sh" % jx["token"])
        h = await db.fetchone("SELECT * FROM hosts ORDER BY id DESC LIMIT 1")
        check("external_id de pe token ajunge pe host, cu bifa 2FA",
              r.status_code == 200 and h["external_id"] == "srv-1" and h["require_2fa"] == 1, repr(dict(h))[:120])
        r = await t.post("/api/enroll-tokens", json={"external_id": "srv-1"})
        check("external_id deja înrolat → 409 la emitere", r.status_code == 409
              and r.json().get("code") == "host.externalIdTaken", r.text)

        # mai multe maşini cu un token: id-ul extern vine în URL-ul fiecăreia
        u3 = "/install/group/%s.sh" % j3["token"]
        r = await anon.get(u3, params={"external_id": "node-a"})
        h = await db.fetchone("SELECT * FROM hosts ORDER BY id DESC LIMIT 1")
        check("?external_id= pe URL ajunge pe host", r.status_code == 200 and h["external_id"] == "node-a"
              and h["folder"] == "kolokat/proiect-x/noduri", repr(dict(h))[:120])
        r = await anon.get(u3, params={"external_id": "node-a"})
        g3 = await db.fetchone("SELECT uses FROM enroll_groups WHERE id=?", j3["id"])
        check("acelaşi id din nou → 409, fără să ardă o utilizare", r.status_code == 409 and g3["uses"] == 1,
              "%s uses=%s" % (r.status_code, g3["uses"]))
        r = await anon.get(u3, params={"external_id": "are spatiu"})
        check("id invalid în URL → 400, fără host nou", r.status_code == 400, str(r.status_code))
        check("hostul vechi a rămas neatins", (await db.fetchone(
            "SELECT folder FROM hosts WHERE id=?", old))["folder"] == "productie")

        # ── numele hostului: pe token (o utilizare) sau în URL-ul fiecărei maşini ─────────────
        jn = (await t.post("/api/enroll-tokens", json={"host_name": " web-01 ", "folder": "web"})).json()
        r = await anon.get("/install/group/%s.sh" % jn["token"])
        h = await db.fetchone("SELECT * FROM hosts ORDER BY id DESC LIMIT 1")
        check("host_name de pe token devine numele hostului şi nu mai e înlocuit de hostname",
              r.status_code == 200 and h["name"] == "web-01" and h["name_auto"] == 0
              and h["folder"] == "kolokat/web", repr((h["name"], h["name_auto"], h["folder"])))
        r = await t.post("/api/enroll-tokens", json={"host_name": "x", "max_uses": 2})
        check("host_name pe token cere o singură utilizare", r.status_code == 400, r.text)
        for bad in ("x" * 121, "a\nb"):
            r = await t.post("/api/enroll-tokens", json={"host_name": bad})
            check("host_name invalid refuzat", r.status_code == 400
                  and r.json().get("code") == "integration.badName", r.text)
        jm = (await t.post("/api/enroll-tokens", json={"max_uses": 2, "folder": "web"})).json()
        r = await anon.get("/install/group/%s.sh" % jm["token"], params={"name": "web-02", "external_id": "w2"})
        h = await db.fetchone("SELECT * FROM hosts ORDER BY id DESC LIMIT 1")
        check("?name= pe URL: numele maşinii", r.status_code == 200 and h["name"] == "web-02"
              and h["name_auto"] == 0 and h["external_id"] == "w2", repr((h["name"], h["external_id"])))
        r = await anon.get("/install/group/%s.sh" % jm["token"], params={"name": "x" * 121})
        g = await db.fetchone("SELECT uses FROM enroll_groups WHERE id=?", jm["id"])
        check("?name= invalid → 400, fără să ardă o utilizare", r.status_code == 400 and g["uses"] == 1, r.text)
        r = await anon.get("/install/group/%s.sh" % jm["token"])
        h = await db.fetchone("SELECT * FROM hosts ORDER BY id DESC LIMIT 1")
        check("fără nume: placeholder până raportează agentul hostname-ul", r.status_code == 200
              and h["name_auto"] == 1, repr((h["name"], h["name_auto"])))

        # ── listă şi revocare ────────────────────────────────────────────────────────────────
        lst = (await t.get("/api/enroll-tokens")).json()
        check("lista arată tokenurile emise, fără valoarea lor",
              len(lst) >= 4 and all("token" not in x and "token_hash" not in x for x in lst), repr(lst)[:100])
        r = await t.delete("/api/enroll-tokens/%d" % j3["id"])
        r2 = await t.delete("/api/enroll-tokens/%d" % j3["id"])
        check("revocare, idempotentă", r.status_code == 200 and r2.status_code == 200, r.text)
        r = await anon.get(u3, params={"external_id": "node-b"})
        check("tokenul revocat nu mai înrolează", r.status_code == 404, str(r.status_code))
        check("maşina deja înrolată rămâne", await db.fetchone(
            "SELECT 1 FROM hosts WHERE external_id='node-a'") is not None)

    # un token de grup creat din browser nu e vizibil/revocabil de token şi nu primeşte ?external_id=
    await db.execute("INSERT INTO enroll_groups(name, token_hash, created, created_by, created_by_id,"
                     " expires, max_uses, folder) VALUES('ui', ?, ?, 'a@b.co', 1, ?, 0, 'productie')",
                     security.sha256_hex("ui-group-token"), time.time(), time.time() + 3600)
    ui = (await db.fetchone("SELECT id FROM enroll_groups WHERE name='ui'"))["id"]
    async with bearer(etok) as t:
        r = await t.delete("/api/enroll-tokens/%d" % ui)
        check("tokenul nu poate revoca un token de grup al altcuiva → 404", r.status_code == 404, str(r.status_code))
        check("…şi nu-l vede în listă", all(x["id"] != ui for x in (await t.get("/api/enroll-tokens")).json()))
    r = await anon.get("/install/group/ui-group-token.sh", params={"external_id": "strain", "name": "strain"})
    h = await db.fetchone("SELECT * FROM hosts ORDER BY id DESC LIMIT 1")
    check("token de grup din browser: merge ca înainte, ?external_id= şi ?name= ignorate",
          r.status_code == 200 and h["external_id"] is None and h["folder"] == "productie"
          and h["name_auto"] == 1, repr(dict(h))[:100])

    # ── limita pe oră ────────────────────────────────────────────────────────────────────────
    async with bearer(etok) as t:
        have = (await db.fetchone("SELECT COUNT(*) AS n FROM enroll_groups WHERE api_token_id=?", tid))["n"]
        for _ in range(api.ENROLL_API_PER_HOUR - have):
            await db.execute("INSERT INTO enroll_groups(name, token_hash, created, expires, max_uses,"
                             " api_token_id) VALUES('f', ?, ?, ?, 1, ?)",
                             security.new_token(), time.time(), time.time() + 60, tid)
        r = await t.post("/api/enroll-tokens", json={})
        check("peste limita pe oră → 429", r.status_code == 429
              and r.json().get("code") == "enroll.rateLimited", r.text)
        await db.execute("DELETE FROM enroll_groups WHERE name='f'")
        # …şi limita de MAŞINI pe oră: suma `max_uses` a tokenurilor emise, nu numărul lor
        await db.execute("UPDATE enroll_groups SET created=? WHERE api_token_id=?", time.time() - 7200, tid)
        r = await t.post("/api/enroll-tokens", json={"max_uses": api.ENROLL_API_HOSTS_PER_HOUR - 10})
        check("sub plafonul de maşini → 200", r.status_code == 200, r.text)
        r = await t.post("/api/enroll-tokens", json={"max_uses": 11})
        check("suma maşinilor peste plafonul pe oră → 429", r.status_code == 429
              and r.json().get("code") == "enroll.rateLimited", r.text)
        r = await t.post("/api/enroll-tokens", json={"max_uses": 10})
        check("exact până la plafon → 200", r.status_code == 200, r.text)
        await db.execute("UPDATE enroll_groups SET created=? WHERE api_token_id=?", time.time() - 7200, tid)
        # rândurile expirate de mult se şterg la următoarea emitere
        await db.execute("INSERT INTO enroll_groups(name, token_hash, created, expires, max_uses,"
                         " api_token_id) VALUES('vechi', 'h-vechi', ?, ?, 1, ?)",
                         time.time() - 3 * 86400, time.time() - 2 * 86400, tid)
        await t.post("/api/enroll-tokens", json={})
        check("tokenurile emise şi expirate de peste o zi sunt curăţate", not await db.fetchone(
            "SELECT 1 FROM enroll_groups WHERE name='vechi'"))

        # ── 4. moare cu părintele ────────────────────────────────────────────────────────────
        live = (await t.post("/api/enroll-tokens", json={"max_uses": 5})).json()
        u = "/install/group/%s.sh" % live["token"]
        check("tokenul nou înrolează", (await anon.get(u)).status_code == 200)
        # creatorul pierde dreptul de a adăuga hosturi: Owner → Viewer
        saved = await db.fetchall("SELECT * FROM role_bindings")
        viewer = (await db.fetchone("SELECT id FROM roles WHERE key='viewer'"))["id"]
        await db.execute("UPDATE role_bindings SET role_id=?", viewer)
        authz.bump_epoch()
        r = await t.post("/api/enroll-tokens", json={})
        check("creator fără drept de a adăuga hosturi → tokenul nu mai emite", r.status_code == 403, r.text)
        check("…iar tokenurile deja emise nu mai înrolează", (await anon.get(u)).status_code == 404)
        # rol custom cu `hosts.enroll` dar FĂRĂ `hosts.create`: ruta trece de permisiune, deci
        # refuzul vine din verificarea proprie (fără ea, cazul de mai sus trecea din alt motiv)
        import json as _json
        await db.execute("INSERT INTO roles(key, name, description, perms, builtin, created, updated)"
                         " VALUES(NULL, 'doar-enroll', '', ?, 0, ?, 0)",
                         _json.dumps(["hosts.enroll", "tokens.create", "host.view"]), time.time())
        half = (await db.fetchone("SELECT id FROM roles WHERE name='doar-enroll'"))["id"]
        await db.execute("UPDATE role_bindings SET role_id=?", half)
        authz.bump_epoch()
        r = await t.post("/api/enroll-tokens", json={})
        check("creator cu hosts.enroll dar fără hosts.create → 403 enroll.notAllowed", r.status_code == 403
              and r.json().get("code") == "enroll.notAllowed", r.text)
        check("…şi tokenurile emise nu mai înrolează", (await anon.get(u)).status_code == 404)
        await db.execute("UPDATE roles SET perms=? WHERE id=?",
                         _json.dumps(["hosts.create", "tokens.create", "host.view"]), half)
        authz.bump_epoch()
        r = await t.post("/api/enroll-tokens", json={})
        check("creator cu hosts.create dar fără hosts.enroll → refuzat", r.status_code == 403, r.text)
        check("…şi tokenurile emise nu mai înrolează nici aşa", (await anon.get(u)).status_code == 404)
        for b in saved:
            await db.execute("UPDATE role_bindings SET role_id=? WHERE id=?", b["role_id"], b["id"])
        authz.bump_epoch()
        check("dreptul revenit → înrolează din nou", (await anon.get(u)).status_code == 200)

    # ── the same enrolment answered with DATA: no script to run, no token in a URL ─────────────
    # For a control plane that installs the agent from its own release. What must stay true: it is
    # exactly one use of an enrollment token THIS automation token issued; the host is the one
    # the install script would have made; the agent token is returned once and stored hashed.
    async def nhosts():
        return (await db.fetchone("SELECT COUNT(*) AS n FROM hosts"))["n"]
    async with bearer(etok) as t:
        g1 = (await t.post("/api/enroll-tokens", json={
            "external_id": "kolokat:node/41", "folder": "date", "require_2fa": True,
            "host_name": "nod-date"})).json()
        n0 = await nhosts()
        r = await t.post("/api/enroll-tokens/%d/hosts" % g1["id"], json={})
        j = r.json()
        check("data enrolment → 200 with the documented shape", r.status_code == 200 and set(j) == {
            "host_id", "name", "folder", "external_id", "require_2fa", "agent_token", "agent_url",
            "insecure"}, r.text)
        row = await db.fetchone("SELECT * FROM hosts WHERE id=?", j.get("host_id"))
        check("…one host, as the enrollment token says (folder under the root, 2FA, id, name)",
              await nhosts() == n0 + 1 and row is not None and row["folder"] == "kolokat/date"
              and row["require_2fa"] == 1 and row["external_id"] == "kolokat:node/41"
              and row["name"] == "nod-date" and (row["connection_type"] or "agent") == "agent", repr(j))
        check("…the agent token is this host's, stored as a hash",
              row is not None and row["token_hash"] == security.sha256_hex(j.get("agent_token") or "")
              and j.get("agent_token") != g1["token"], "token mismatch")
        check("…the enrollment token is not echoed, and the agent's address is the gateway's",
              g1["token"] not in r.text and j.get("agent_url") == "ws://localhost:8000/agent/ws"
              and j.get("insecure") is False, r.text[:200])
        check("…and the answer that carries a credential is not to be stored (Cache-Control: no-store)",
              r.headers.get("cache-control") == "no-store", repr(r.headers.get("cache-control")))
        r = await t.post("/api/enroll-tokens/%d/hosts" % g1["id"], json={})
        check("a spent enrollment token → 409 enroll.tokenSpent, no host", r.status_code == 409
              and r.json().get("code") == "enroll.tokenSpent" and await nhosts() == n0 + 1, r.text)
        check("…and its install URL is dead too (one use, whichever way it was spent)",
              (await anon.get("/install/group/%s.sh" % g1["token"])).status_code == 404)

        g2 = (await t.post("/api/enroll-tokens", json={"max_uses": 2})).json()
        r = await t.post("/api/enroll-tokens/%d/hosts" % g2["id"],
                         json={"external_id": "kolokat:node/42", "host_name": "n42"})
        check("several machines: the id and the name come with each call", r.status_code == 200
              and r.json().get("external_id") == "kolokat:node/42" and r.json().get("name") == "n42", r.text)
        r = await t.post("/api/enroll-tokens/%d/hosts" % g2["id"], json={"external_id": "kolokat:node/42"})
        uses = (await db.fetchone("SELECT uses FROM enroll_groups WHERE id=?", g2["id"]))["uses"]
        check("an external_id already taken → 409, and no use is spent", r.status_code == 409
              and r.json().get("code") == "host.externalIdTaken" and uses == 1, r.text)
        r = await t.post("/api/enroll-tokens/%d/hosts" % g2["id"], json={"external_id": "srv 1"})
        check("a bad external_id → 400, and no use is spent", r.status_code == 400
              and r.json().get("code") == "host.badExternalId" and (await db.fetchone(
                  "SELECT uses FROM enroll_groups WHERE id=?", g2["id"]))["uses"] == 1, r.text)
        r = await t.post("/api/enroll-tokens/%d/hosts" % g2["id"], json={})
        check("without an id or a name: a host named when its agent connects", r.status_code == 200
              and r.json().get("external_id") is None and r.json().get("name") is None, r.text)
        r = await t.post("/api/enroll-tokens/%d/hosts" % g2["id"], json={})
        check("the third call on two uses → 409 enroll.tokenSpent", r.status_code == 409
              and r.json().get("code") == "enroll.tokenSpent", r.text)

        # the use and the host are ONE transaction: a host that cannot be written leaves the use
        # unspent, on the data route and on the install URL alike
        ga = (await t.post("/api/enroll-tokens", json={"max_uses": 2})).json()
        # (the write fails with an error that is NOT the unique-index one the code answers 409 to:
        # nothing compensates for it, only the transaction's rollback gives the use back)
        await db.execute("CREATE TRIGGER t_no_host BEFORE INSERT ON hosts "
                         "BEGIN INSERT INTO tabela_inexistenta VALUES(1); END")
        na = await nhosts()

        async def refused(call):
            try:
                x = await call
                return x.status_code >= 500 and "agent_token" not in x.text
            except Exception:           # noqa: BLE001 — the test transport re-raises a server error
                return True
        bad1 = await refused(t.post("/api/enroll-tokens/%d/hosts" % ga["id"], json={}))
        bad2 = await refused(anon.get("/install/group/%s.sh" % ga["token"]))
        uses = (await db.fetchone("SELECT uses FROM enroll_groups WHERE id=?", ga["id"]))["uses"]
        await db.execute("DROP TRIGGER t_no_host")
        check("a host that cannot be written: no host, no answer with a token, and NO use spent (both ways)",
              bad1 and bad2 and await nhosts() == na and uses == 0, (bad1, bad2, uses))
        r = await t.post("/api/enroll-tokens/%d/hosts" % ga["id"], json={})
        ru = await anon.get("/install/group/%s.sh" % ga["token"])
        uses = (await db.fetchone("SELECT uses FROM enroll_groups WHERE id=?", ga["id"]))["uses"]
        check("…and afterwards both uses are still there to spend, one each way",
              r.status_code == 200 and ru.status_code == 200 and uses == 2 and await nhosts() == na + 2,
              (r.status_code, ru.status_code, uses))

        g3 = (await t.post("/api/enroll-tokens", json={})).json()
        n1 = await nhosts()
        two = await asyncio.gather(t.post("/api/enroll-tokens/%d/hosts" % g3["id"], json={}),
                                   t.post("/api/enroll-tokens/%d/hosts" % g3["id"], json={}))
        check("two calls at once on one use: one host, one refusal",
              sorted(x.status_code for x in two) == [200, 409] and await nhosts() == n1 + 1,
              repr([x.text[:80] for x in two]))

        g4 = (await t.post("/api/enroll-tokens", json={})).json()
        await t.delete("/api/enroll-tokens/%d" % g4["id"])
        r = await t.post("/api/enroll-tokens/%d/hosts" % g4["id"], json={})
        check("a revoked enrollment token → 409 enroll.tokenSpent", r.status_code == 409
              and r.json().get("code") == "enroll.tokenSpent", r.text)
        g5 = (await t.post("/api/enroll-tokens", json={})).json()
        await db.execute("UPDATE enroll_groups SET expires=? WHERE id=?", time.time() - 1, g5["id"])
        r = await t.post("/api/enroll-tokens/%d/hosts" % g5["id"], json={})
        check("an expired enrollment token → 409 enroll.tokenSpent", r.status_code == 409
              and r.json().get("code") == "enroll.tokenSpent", r.text)
        ui = await db.fetchone("SELECT id FROM enroll_groups WHERE api_token_id IS NULL")
        r = await t.post("/api/enroll-tokens/%d/hosts" % ui["id"], json={})
        r9 = await t.post("/api/enroll-tokens/999999/hosts", json={})
        check("a group token a person made, or no token at all: the same 404, no host",
              r.status_code == r9.status_code == 404 and r.json() == r9.json()
              and r.json().get("code") == "enrollgroup.missing", (r.text, r9.text))
        g6 = (await t.post("/api/enroll-tokens", json={})).json()
    async with bearer(rtok) as t:
        r = await t.post("/api/enroll-tokens/%d/hosts" % g6["id"], json={})
        check("a `read` token cannot spend an enrollment token", r.status_code == 403
              and r.json().get("code") == "token.missingScope", r.text)
    r = await anon.post("/api/enroll-tokens/%d/hosts" % g6["id"], json={})
    check("without a token → 401", r.status_code == 401, str(r.status_code))
    async with httpx.AsyncClient(transport=transport, base_url="http://t", timeout=30, headers=_ORIGIN) as c:
        await c.post("/api/login", json={"email": "a@b.co", "password": PW})
        r = await c.post("/api/enroll-tokens/%d/hosts" % g6["id"], json={})
        check("from the browser (cookie) → 403 enroll.tokenOnly", r.status_code == 403
              and r.json().get("code") == "enroll.tokenOnly", r.text)
        r = await c.post("/api/tokens", json={"name": "alt", "scopes": ["enroll"], "enroll_root": "kolokat",
                                              "current_password": PW})
        other = r.json()["token"]
    async with bearer(other) as t:
        r = await t.post("/api/enroll-tokens/%d/hosts" % g6["id"], json={})
        check("another automation token's enrollment token → 404, even with the same root",
              r.status_code == 404 and r.json().get("code") == "enrollgroup.missing", r.text)
    check("…and that one is still unspent", (await db.fetchone(
        "SELECT uses FROM enroll_groups WHERE id=?", g6["id"]))["uses"] == 0)

    async with httpx.AsyncClient(transport=transport, base_url="http://t", timeout=30, headers=_ORIGIN) as c:
        await c.post("/api/login", json={"email": "a@b.co", "password": PW})
        r = await c.post("/api/tokens/%d/revoke" % tid)
        check("revocarea tokenului de automatizare", r.status_code == 200, r.text)
    check("…opreşte şi tokenurile de înrolare emise de el", (await anon.get(u)).status_code == 404)
    async with bearer(etok) as t:
        check("…iar el însuşi nu mai e acceptat", (await t.post("/api/enroll-tokens", json={})).status_code == 401)

    async with httpx.AsyncClient(transport=transport, base_url="http://t", timeout=30, headers=_ORIGIN) as c:
        await c.post("/api/login", json={"email": "a@b.co", "password": PW})
        lst = (await c.get("/api/enroll-groups")).json()
        check("lista din browser arată doar tokenurile de grup create de oameni",
              [g["name"] for g in lst] == ["ui"], repr([g["name"] for g in lst]))
        # rol custom fără hosts.enroll: tokenul nici nu se creează (altfel n-ar merge niciodată)
        saved = await db.fetchall("SELECT * FROM role_bindings")
        half = (await db.fetchone("SELECT id FROM roles WHERE name='doar-enroll'"))["id"]
        await db.execute("UPDATE role_bindings SET role_id=?", half)
        authz.bump_epoch()
        r = await c.post("/api/tokens", json={"name": "mort", "scopes": ["enroll"], "enroll_root": "kolokat",
                                              "current_password": PW})
        check("creator fără hosts.enroll nu poate crea un token enroll", r.status_code == 403, r.text)
        for b in saved:
            await db.execute("UPDATE role_bindings SET role_id=? WHERE id=?", b["role_id"], b["id"])
        authz.bump_epoch()

    check("TOKEN_NEVER e neschimbat pentru hosturi", {"hosts.create", "host.edit", "host.admin"} <= authz.TOKEN_NEVER
          and "hosts.enroll" not in authz.TOKEN_NEVER)
    await anon.aclose()
    print(f"\n{ok}/{total}")
    return ok == total


async def run():
    try:
        return await main()
    finally:
        await db.close()


if __name__ == "__main__":
    sys.exit(0 if asyncio.run(run()) else 1)
