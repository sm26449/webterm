"""EverShell ca serviciu (3.13): jurnal JSON, primul Owner din mediu, sonda de sănătate a integrării.

De ce există fişierul: un orchestrator (Kolokat) porneşte EverShell fără om. Ce trebuie să rămână
adevărat atunci:

  1. `WEBTERM_LOG_FORMAT=json` → fiecare linie e un obiect JSON (ts/level/logger/msg, `exc` la
     traceback); linia de acces NU poartă query string-ul sau un token din cale; o valoare
     necunoscută opreşte pornirea;
  2. bootstrap-ul creează Owner-ul O SINGURĂ dată, numai pe o instalare goală, înainte ca pagina
     de setup să poată fi folosită de altcineva; o parolă proastă, o configuraţie pe jumătate sau
     parola direct în mediu opresc pornirea;
  3. `/api/integration/health` răspunde doar unui token de integrare (`hosts` sau `enroll`), cu
     numărătorile limitate la folderul-rădăcină al tokenului.
"""
import asyncio
import json
import os
import subprocess
import sys
import tempfile
import time

GATEWAY = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "gateway")
_TMP = tempfile.mkdtemp()
_PWFILE = os.path.join(_TMP, "owner-pw")
with open(_PWFILE, "w") as f:
    f.write("parola-bootstrap-1\n")

os.environ["WEBTERM_DATA_DIR"] = os.path.join(_TMP, "data")
os.environ["WEBTERM_PUBLIC_URL"] = "http://localhost:8000"
os.environ["WEBTERM_BOOTSTRAP_OWNER_EMAIL"] = "Owner@Example.com"
os.environ["WEBTERM_BOOTSTRAP_OWNER_PASSWORD_FILE"] = _PWFILE
os.environ.pop("WEBTERM_SETUP_TOKEN", None)
os.environ.pop("WEBTERM_LOG_FORMAT", None)
sys.path.insert(0, GATEWAY)

import httpx  # noqa: E402
from app import api, bootstrap, config, core, db, security  # noqa: E402
from app.main import app  # noqa: E402

_ORIGIN = {"origin": os.environ["WEBTERM_PUBLIC_URL"]}
ok = 0
total = 0


def check(name, cond, detail=""):
    global ok, total
    total += 1
    ok += 1 if cond else 0
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + ("" if cond else f"  --  {str(detail)[:400]}"))


def _env(**over):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("WEBTERM_BOOTSTRAP_") and k != "WEBTERM_LOG_FORMAT"}
    env["WEBTERM_DATA_DIR"] = tempfile.mkdtemp(dir=_TMP)
    env["WEBTERM_UPDATE_CHECK"] = "0"
    env["WEBTERM_KEY_IN_VOLUME"] = "1"      # lifespan-ul unei instalări noi cere o sursă de cheie
    env.update(over)
    return env


def _py(code, **env):
    return subprocess.run([sys.executable, "-c", code], cwd=GATEWAY, env=_env(**env),
                          capture_output=True, text=True, timeout=120)


# ── 1. formatul jurnalului ───────────────────────────────────────────────────────────────────────

SECRET_Q = "QSECRETquerystring42"
PATH_TOKEN = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcd"
JSON_DRIVER = r"""
import asyncio, logging, httpx
from app import api, config, db, security
from app.main import app
logging.getLogger("httpx").setLevel(logging.WARNING)   # clientul de TEST, nu gateway-ul
async def go():
    config.ensure_dirs(); security.init_crypto(config.load_secret()); await db.connect()
    await api.init_setup_token()
    t = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=t, base_url="http://t",
                                 headers={"cookie": "wt_session=COOKIESECRET", "authorization": "Bearer wt_HEADERSECRET"}) as c:
        await c.get("/api/integration/health?token=%(q)s")
        await c.get("/api/shared/%(t)s?k=%(q)s")
        await c.get("/install/%(t)s.sh")
        await c.get("/assets/%(t)s.js")
        await c.get("/healthz")
    try:
        raise ValueError("boom")
    except ValueError:
        logging.getLogger("webterm").exception("an error with a traceback")
    logging.getLogger("uvicorn.error").info("uvicorn says hi")
    await db.close()
asyncio.run(go())
""" % {"q": SECRET_Q, "t": PATH_TOKEN}


def test_log_format():
    r = _py(JSON_DRIVER, WEBTERM_LOG_FORMAT="json")
    check("JSON: procesul rulează", r.returncode == 0, r.stderr[-800:])
    lines = [ln for ln in (r.stderr + r.stdout).splitlines() if ln.strip()]
    parsed, bad = [], []
    for ln in lines:
        try:
            parsed.append(json.loads(ln))
        except ValueError:
            bad.append(ln)
    check("JSON: FIECARE linie e un obiect JSON", lines and not bad, bad[:3])
    check("JSON: câmpurile ts/level/logger/msg pe fiecare linie",
          parsed and all({"ts", "level", "logger", "msg"} <= set(o) for o in parsed))
    check("JSON: ts e RFC 3339 UTC", parsed and all(o["ts"].endswith("Z") and "T" in o["ts"] for o in parsed),
          [o.get("ts") for o in parsed[:2]])
    exc = [o for o in parsed if o.get("msg") == "an error with a traceback"]
    check("JSON: traceback-ul e în `exc`", exc and "ValueError: boom" in exc[0].get("exc", ""), exc)
    check("JSON: liniile lui uvicorn ies şi ele în JSON",
          any(o["logger"] == "uvicorn.error" and o["msg"] == "uvicorn says hi" for o in parsed))
    acc = [o for o in parsed if o["logger"] == "webterm.access"]
    check("acces: o linie per cerere HTTP", len(acc) == 5, acc)
    check("acces: metodă, cale, status, durată, IP client",
          acc and all({"method", "path", "status", "duration_ms", "client_ip"} <= set(o) for o in acc), acc[:1])
    paths = {o["path"] for o in acc}
    check("acces: şablonul rutei, nu valorile din cale",
          "/api/integration/health" in paths and "/api/shared/{token}" in paths
          and "/install/{enroll_token}" in paths, paths)
    check("acces: tokenul dintr-o cale fără rută (fişiere statice) e mascat",
          "/assets/{redacted}" in paths, paths)
    check("acces: statusul real al răspunsului (token invalid → 4xx, /healthz → 200)",
          any(o["path"] == "/api/integration/health" and 400 <= o["status"] < 500 for o in acc)
          and any(o["path"] == "/healthz" and o["status"] == 200 for o in acc), acc)
    blob = r.stderr + r.stdout
    check("niciun query string, token din cale, cookie sau antet în jurnal",
          SECRET_Q not in blob and PATH_TOKEN not in blob and "COOKIESECRET" not in blob
          and "HEADERSECRET" not in blob and "?" not in "".join(paths))

    r = _py(JSON_DRIVER)
    lines = [ln for ln in r.stderr.splitlines() if ln.strip()]
    check("implicit (text): nimic în JSON, fără linii de acces", r.returncode == 0 and lines
          and not any(ln.startswith("{") for ln in lines) and "webterm.access" not in r.stderr, r.stderr[-400:])

    r = _py("import app.main", WEBTERM_LOG_FORMAT="yaml")
    check("WEBTERM_LOG_FORMAT invalid → pornirea refuzată (exit 2) cu mesaj clar",
          r.returncode == 2 and "WEBTERM_LOG_FORMAT" in r.stderr and "yaml" in r.stderr, (r.returncode, r.stderr[-300:]))
    r = _py("import app.main", WEBTERM_LOG_FORMAT="JSON")
    check("JSON cu majuscule e acceptat", r.returncode == 0, r.stderr[-300:])


# ── 2. bootstrap: refuzuri la pornire (lifespan complet, proces separat) ──────────────────────────

LIFESPAN_DRIVER = r"""
import asyncio, sys
from app import main
async def go():
    async with main.lifespan(main.app):
        pass
try:
    asyncio.run(go())
except RuntimeError as e:
    print("REFUSED", e); sys.exit(3)
print("STARTED")
"""


def _pwfile(text):
    p = tempfile.mktemp(dir=_TMP)
    with open(p, "w") as f:
        f.write(text)
    return p


def test_bootstrap_refusals():
    cases = [
        ("parolă prea scurtă", dict(WEBTERM_BOOTSTRAP_OWNER_EMAIL="a@b.co",
                                    WEBTERM_BOOTSTRAP_OWNER_PASSWORD_FILE=_pwfile("scurta\n")), "at least 8"),
        ("fişier de parolă lipsă", dict(WEBTERM_BOOTSTRAP_OWNER_EMAIL="a@b.co",
                                        WEBTERM_BOOTSTRAP_OWNER_PASSWORD_FILE=os.path.join(_TMP, "nu-exista")),
         "cannot be read"),
        ("fişier de parolă gol", dict(WEBTERM_BOOTSTRAP_OWNER_EMAIL="a@b.co",
                                      WEBTERM_BOOTSTRAP_OWNER_PASSWORD_FILE=_pwfile("\n")), "is empty"),
        ("email fără fişier", dict(WEBTERM_BOOTSTRAP_OWNER_EMAIL="a@b.co"), "set both"),
        ("fişier fără email", dict(WEBTERM_BOOTSTRAP_OWNER_PASSWORD_FILE=_pwfile("parolabuna1")), "set both"),
        ("email invalid", dict(WEBTERM_BOOTSTRAP_OWNER_EMAIL="nu-e-email",
                               WEBTERM_BOOTSTRAP_OWNER_PASSWORD_FILE=_pwfile("parolabuna1")), "valid email"),
        ("parola direct în mediu", dict(WEBTERM_BOOTSTRAP_OWNER_EMAIL="a@b.co",
                                        WEBTERM_BOOTSTRAP_OWNER_PASSWORD="parolabuna1"), "file only"),
    ]
    for name, env, needle in cases:
        r = _py(LIFESPAN_DRIVER, **env)
        out = r.stdout + r.stderr
        check("bootstrap refuzat: %s → pornirea oprită" % name,
              r.returncode == 3 and "REFUSED" in r.stdout and needle in out, (r.returncode, out[-400:]))
        check("…şi parola nu apare în jurnal (%s)" % name, "parolabuna1" not in r.stderr)
    r = _py(LIFESPAN_DRIVER, WEBTERM_BOOTSTRAP_OWNER_EMAIL="a@b.co",
            WEBTERM_BOOTSTRAP_OWNER_PASSWORD_FILE=_pwfile("parola-buna-2\n"))
    out = r.stdout + r.stderr
    check("bootstrap valid: lifespan complet porneşte", r.returncode == 0 and "STARTED" in r.stdout, out[-600:])
    check("…jurnalul spune că Owner-ul a fost creat şi nu conţine parola",
          "created the first Owner" in out and "parola-buna-2" not in out)


# ── 2b + 3. bootstrap în proces, pagina de setup, sonda de sănătate ───────────────────────────────

async def test_bootstrap_and_health():
    config.ensure_dirs()
    security.init_crypto(config.load_secret())
    await db.connect()
    config.BOOTSTRAP_OWNER_EMAIL = os.environ["WEBTERM_BOOTSTRAP_OWNER_EMAIL"]
    config.BOOTSTRAP_OWNER_PASSWORD_FILE = _PWFILE
    created = await bootstrap.apply()
    await api.init_setup_token()
    users = await db.fetchall("SELECT * FROM users")
    check("bootstrap: Owner creat pe instalarea goală", created and len(users) == 1
          and users[0]["email"] == "owner@example.com", [dict(u) for u in users])
    b = await db.fetchone("SELECT r.key FROM role_bindings b JOIN roles r ON r.id=b.role_id "
                          "WHERE b.user_id=? AND b.scope_kind='all'", users[0]["id"])
    check("…cu rolul Owner peste toată flota", b is not None and b["key"] == "owner")
    check("…parolă locală (break-glass, INV-07)",
          users[0]["local_password"] in (1, None)
          and security.verify_password("parola-bootstrap-1", users[0]["password_hash"]))
    check("…tokenul de setup e închis", api._setup_token is None)
    # a doua pornire: ignorat pentru totdeauna, chiar şi cu alt email şi fişierul şters
    config.BOOTSTRAP_OWNER_EMAIL = "altcineva@example.com"
    config.BOOTSTRAP_OWNER_PASSWORD_FILE = os.path.join(_TMP, "nu-exista")
    again = await bootstrap.apply()
    n = await db.fetchone("SELECT COUNT(*) AS n FROM users")
    check("a doua aplicare: ignorată (fără cont nou, fără refuz)", again is False and n["n"] == 1)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t", timeout=30, headers=_ORIGIN) as c:
        r = await c.post("/api/setup", json={"email": "intrus@x.co", "password": "parolabuna1",
                                             "setup_token": ""})
        check("pagina de setup nu mai poate fi folosită", r.status_code == 409
              and r.json().get("code") == "setup.alreadyConfigured", r.text)
        st = (await c.get("/api/state")).json()
        check("/api/state: setup_required=false", st.get("setup_required") is False, st)
        r = await c.post("/api/login", json={"email": "owner@example.com", "password": "parola-bootstrap-1"})
        check("Owner-ul din bootstrap se poate autentifica", r.status_code == 200, r.text)
        pw = "parola-bootstrap-1"

        async def mk(name, folder):
            return (await c.post("/api/hosts", json={"name": name, "folder": folder})).json()["id"]
        a = await mk("a", "kolokat")
        await mk("b", "kolokat/x")
        await mk("afara", "productie")

        async def token(scopes, root=""):
            body = {"name": "t-" + "-".join(scopes), "scopes": scopes, "current_password": pw}
            if root:
                body["enroll_root"] = root
            r = await c.post("/api/tokens", json=body)
            return r.json().get("token"), r
        htok, r1 = await token(["hosts"], "kolokat")
        etok, r2 = await token(["enroll"], "kolokat")
        rtok, r3 = await token(["read"])
        check("tokenurile de test create", htok and etok and rtok, (r1.text, r2.text, r3.text))
        r = await c.get("/api/integration/health")
        check("health din browser (cookie) → 403 enroll.tokenOnly", r.status_code == 403
              and r.json().get("code") == "enroll.tokenOnly", r.text)

    def bearer(tok):
        return httpx.AsyncClient(transport=transport, base_url="http://t", timeout=30,
                                 headers={"Authorization": "Bearer " + tok} if tok else {})

    async with bearer("") as t:
        r = await t.get("/api/integration/health")
        r0 = await t.get("/api/integration/hosts")
        check("fără token: acelaşi răspuns ca celelalte rute de integrare",
              r.status_code == r0.status_code == 401 and r.json() == r0.json()
              and "version" not in r.text, (r.text, r0.text))
    async with bearer(rtok) as t:
        r = await t.get("/api/integration/health")
        check("token cu alt scope (`read`) → 403 token.missingScope", r.status_code == 403
              and r.json().get("code") == "token.missingScope", r.text)
    core.sources[a] = object()          # „online" = sursă conectată (hostmodel.host_online)
    try:
        async with bearer(htok) as t:
            r = await t.get("/api/integration/health")
            j = r.json()
            check("token `hosts` → 200 cu forma documentată", r.status_code == 200 and set(j) == {
                "version", "db", "agents_online", "agents_total", "webhook", "token", "started_at"}, r.text)
            tk = j.get("token") or {}
            check("…expirarea tokenului care întreabă (ISO UTC + zile rămase, 90 de zile implicit)",
                  isinstance(tk.get("expires_at"), str) and tk["expires_at"].endswith("Z")
                  and tk.get("days_left") in (89, 90), tk)
            check("…versiunea şi DB-ul", j.get("version") == config.GATEWAY_VERSION and j.get("db") == "ok", j)
            check("…numărătorile doar sub rădăcina tokenului (2 din 3, 1 online)",
                  j.get("agents_total") == 2 and j.get("agents_online") == 1, j)
            check("…webhook + started_at", j.get("webhook") == {"configured": False, "queue": 0}
                  and isinstance(j.get("started_at"), (int, float)), j)
        async with bearer(etok) as t:
            r = await t.get("/api/integration/health")
            j = r.json()
            check("token `enroll` → 200, fără numărătoarea hosturilor (null)", r.status_code == 200
                  and j.get("agents_total") is None and j.get("agents_online") is None
                  and j.get("version") == config.GATEWAY_VERSION, r.text)
    finally:
        core.sources.pop(a, None)

    # ── what the asking token IS, and whether another token of the same root still works ───────
    # A control plane is handed a token by a person. Before it uses it, it must be able to READ
    # that the token is the narrow one (one scope, its own root); after a rotation, that the old
    # one is gone. Neither may say anything about tokens outside the root.
    async with bearer(htok) as t:
        tk = (await t.get("/api/integration/health")).json()["token"]
        hid = tk.get("id")
        row = await db.fetchone("SELECT * FROM api_tokens WHERE id=?", hid)
        check("health: the asking token's id, exact scopes, root and creation time",
              set(tk) == {"id", "scopes", "root", "created_at", "expires_at", "days_left"}
              and row is not None and row["name"] == "t-hosts" and tk["scopes"] == ["hosts"]
              and tk["root"] == "kolokat" and isinstance(tk["created_at"], str)
              and tk["created_at"].endswith("Z"), tk)
        check("…and nothing that is the token or names its creator",
              htok not in str(tk) and row["token_hash"] not in str(tk) and "owner@" not in str(tk), tk)
    async with bearer(etok) as t:
        tke = (await t.get("/api/integration/health")).json()["token"]
        eid = tke.get("id")
        check("an `enroll` token reads its own: one scope, the same root, another id",
              tke.get("scopes") == ["enroll"] and tke.get("root") == "kolokat" and eid not in (None, hid), tke)
        r = await t.get("/api/integration/tokens/%d" % hid)
        check("another token of the same root, still working → active, with its expiry",
              r.status_code == 200 and set(r.json()) == {"id", "state", "expires_at", "revoked_at"}
              and r.json()["id"] == hid and r.json()["state"] == "active"
              and r.json()["expires_at"] == tk["expires_at"] and r.json()["revoked_at"] is None, r.text)
        r = await t.get("/api/integration/tokens/%d" % eid)
        check("…and itself, by id → active", r.status_code == 200 and r.json()["state"] == "active", r.text)
    async with httpx.AsyncClient(transport=transport, base_url="http://t", timeout=30, headers=_ORIGIN) as c:
        await c.post("/api/login", json={"email": "owner@example.com", "password": pw})

        async def token2(name, scopes, root):
            r = await c.post("/api/tokens", json={"name": name, "scopes": scopes, "enroll_root": root,
                                                  "current_password": pw})
            return r.json().get("token"), next(x["id"] for x in r.json()["tokens"] if x["name"] == name)
        wide, wid = await token2("lat", ["enroll", "hosts"], "kolokat")
        _, oid = await token2("alt", ["hosts"], "altul")
        _, cid = await token2("caz", ["hosts"], "Kolokat")
        rid = (await db.fetchone("SELECT id FROM api_tokens WHERE name='t-read'"))["id"]
        r = await c.get("/api/integration/tokens/%d" % hid)
        check("token state from the browser (cookie) → 403 enroll.tokenOnly", r.status_code == 403
              and r.json().get("code") == "enroll.tokenOnly", r.text)
        async with bearer(wide) as t:
            tw = (await t.get("/api/integration/health")).json()["token"]
            check("a token with two scopes says both: a control plane can refuse it as too wide",
                  tw.get("scopes") == ["enroll", "hosts"] and tw.get("id") == wid, tw)
        async with bearer(etok) as t:
            answers = [await t.get("/api/integration/tokens/%d" % i) for i in (oid, cid, rid, 999999)]
            check("another root, the same root in other letter case, a token with no root, no token: one 404",
                  all(x.status_code == 404 and x.json() == answers[-1].json() for x in answers)
                  and answers[-1].json().get("code") == "token.missing", [x.text for x in answers])
        async with bearer(rtok) as t:
            r = await t.get("/api/integration/tokens/%d" % hid)
            check("a `read` token does not ask → 403 token.missingScope", r.status_code == 403
                  and r.json().get("code") == "token.missingScope", r.text)
        # rotation: the old `hosts` token is revoked in the browser, the others read it
        t0 = time.time()
        r = await c.post("/api/tokens/%d/revoke" % hid)
        check("the `hosts` token is revoked", r.status_code == 200, r.text)
        async with bearer(etok) as t:
            r = await t.get("/api/integration/tokens/%d" % hid)
            j = r.json()
            check("…and read as revoked, with when, by a token of the same root", r.status_code == 200
                  and j.get("state") == "revoked" and j.get("id") == hid
                  and j.get("expires_at") == tk["expires_at"] and isinstance(j.get("revoked_at"), str)
                  and j["revoked_at"].endswith("Z"), r.text)
            await db.execute("UPDATE api_tokens SET expires=? WHERE id=?", time.time() - 5, wid)
            r = await t.get("/api/integration/tokens/%d" % wid)
            check("a token past its expiry → expired (it is not revoked: it still exists)",
                  r.status_code == 200 and r.json().get("state") == "expired"
                  and r.json().get("revoked_at") is None, r.text)
        for tid_ in (oid, rid):
            await c.post("/api/tokens/%d/revoke" % tid_)
        gone = {x["token_id"]: x for x in await db.fetchall("SELECT * FROM gone_tokens")}
        check("the record keeps the id, the root and the times; a token without a root leaves none",
              set(gone) == {hid, oid} and gone[hid]["enroll_root"] == "kolokat"
              and gone[oid]["enroll_root"] == "altul" and t0 - 2 <= gone[hid]["gone"] <= time.time() + 2
              and set(gone[hid].keys()) == {"token_id", "enroll_root", "expires", "gone"}, repr(gone))
        async with bearer(etok) as t:
            r = await t.get("/api/integration/tokens/%d" % oid)
            check("a revoked token of another root stays a 404", r.status_code == 404
                  and r.json().get("code") == "token.missing", r.text)
    # every other way a token stops existing leaves the same record: a plain delete of the row is
    # what account removal and the password-removal trigger do
    await db.execute("DELETE FROM api_tokens WHERE id=?", cid)
    check("a token deleted by any other path (account removal, a restore) is recorded too",
          (await db.fetchone("SELECT enroll_root FROM gone_tokens WHERE token_id=?", cid) or {"enroll_root": None})
          ["enroll_root"] == "Kolokat")
    await bootstrap_once_checks()
    await db.close()


async def bootstrap_once_checks():
    """„O singură dată" real şi contul + legătura Owner + marcajul într-o singură tranzacţie."""
    from app import owners
    config.BOOTSTRAP_OWNER_EMAIL = "owner@example.com"
    config.BOOTSTRAP_OWNER_PASSWORD_FILE = _PWFILE
    check("marcajul bootstrap e scris (în aceeaşi tranzacţie cu contul)",
          bool(await db.get_setting(bootstrap.APPLIED_KEY)))
    check("create_first_owner pe o instalare cu cont → None, nimic scris",
          await owners.create_first_owner("x@example.com", "h", time.time()) is None
          and (await db.fetchone("SELECT COUNT(*) AS n FROM users"))["n"] == 1)
    # DB golit de mână, marcajul rămas → pornirea refuzată, Owner-ul NU e recreat în tăcere
    await db.execute("DELETE FROM role_bindings")
    await db.execute("DELETE FROM users")
    try:
        await bootstrap.apply()
        refused = ""
    except bootstrap.Refused as e:
        refused = str(e)
    check("marcaj prezent + niciun cont → bootstrap refuzat, cu instrucţiunea de recuperare",
          "bootstrapped once already" in refused and bootstrap.APPLIED_KEY in refused
          and (await db.fetchone("SELECT COUNT(*) AS n FROM users"))["n"] == 0, refused)
    # rolul Owner lipsă → nici contul, nici marcajul (tot sau nimic)
    await db.execute("DELETE FROM app_settings WHERE key=?", bootstrap.APPLIED_KEY)
    await db.execute("UPDATE roles SET key='owner-gone' WHERE key='owner'")
    try:
        await bootstrap.apply()
        refused = ""
    except bootstrap.Refused as e:
        refused = str(e)
    n = (await db.fetchone("SELECT COUNT(*) AS n FROM users"))["n"]
    check("legătura Owner imposibilă → refuz şi NIMIC scris (nici cont, nici marcaj)",
          "could not be bound" in refused and n == 0 and not await db.get_setting(bootstrap.APPLIED_KEY),
          (refused, n))
    await db.execute("UPDATE roles SET key='owner' WHERE key='owner-gone'")
    created = await bootstrap.apply()
    u = await db.fetchone("SELECT id FROM users WHERE email='owner@example.com'")
    b = u and await db.fetchone("SELECT 1 FROM role_bindings b JOIN roles r ON r.id=b.role_id "
                                "WHERE b.user_id=? AND r.key='owner' AND b.scope_kind='all'", u["id"])
    check("fără marcaj (scos deliberat): bootstrap-ul reface Owner-ul, cu legătură şi marcaj",
          created and b is not None and bool(await db.get_setting(bootstrap.APPLIED_KEY)))


def main():
    test_log_format()
    test_bootstrap_refusals()
    asyncio.run(test_bootstrap_and_health())
    print(f"\n{ok}/{total} teste trecute")
    sys.exit(0 if ok == total else 1)


if __name__ == "__main__":
    main()
