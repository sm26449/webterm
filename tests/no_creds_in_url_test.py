"""3.9.1 — credenţialele nu au voie în URL.

Şapte rute luau `stepup_grant` / `stepup_password` / `stepup_totp` ca parametri simpli de funcţie,
pe care FastAPI îi citeşte din QUERY STRING. Un client care îi trimitea punea parola contului, un
cod TOTP sau un grant în URL, adică în jurnalele de acces ale proxy-urilor şi în istoricul
browserului. UI-ul nu i-a trimis niciodată aşa (deschide fereastra cu POST /stepup), deci rutele
trec acum doar prin fereastra deschisă, iar un middleware refuză explicit (400
`auth.credentialsInUrl`) orice /api/ cu un astfel de parametru în query.

  · scan AST: nicio funcţie de rută din gateway/app/*.py nu are un parametru cu nume de
    credenţial pe care FastAPI l-ar citi din query (doar `code`-ul OAuth de pe cele două
    callback-uri e permis, cu motiv);
  · dublură la runtime: `dependant.query_params` al fiecărei rute montate (prinde şi `Query()`);
  · HTTP, pe fiecare din cele 7 rute: factor VALID în query → 400, fără fereastră de step-up
    deschisă, fără efect (forward-ul / conexiunea rămân); fără query → acelaşi 403 ca înainte;
    cu fereastra deschisă de POST /stepup → trec.
"""
import ast
import asyncio
import os
import re
import sys
import tempfile
import time

os.environ["WEBTERM_DATA_DIR"] = tempfile.mkdtemp()
os.environ["WEBTERM_SETUP_TOKEN"] = "test-setup"
os.environ["WEBTERM_PUBLIC_URL"] = "http://localhost:8000"
HERE = os.path.dirname(os.path.abspath(__file__))
APP_DIR = os.path.join(HERE, "..", "gateway", "app")
sys.path.insert(0, os.path.join(HERE, "..", "gateway"))

import httpx  # noqa: E402
from fastapi.routing import APIRoute, APIWebSocketRoute  # noqa: E402
from app import api, config, db, security  # noqa: E402
from app import totp as totp_mod  # noqa: E402
from app.main import app  # noqa: E402

_ORIGIN = {"origin": os.environ["WEBTERM_PUBLIC_URL"]}
PW = "parolabuna1"
ok = 0
total = 0

CRED_RE = re.compile(r"(password|passwd|totp|grant|secret|token|otp|passphrase|recovery_code|email_code|^stepup_)", re.I)
# Singurele excepţii: `code` nu se potriveşte oricum regex-ului, dar le listăm explicit ca o
# rută nouă cu `code` în query să fie o decizie, nu o scăpare. E fluxul standard OAuth 2.0
# „authorization code": IdP-ul redirecţionează browserul cu `?code=&state=`, codul e
# single-use, legat de `state` şi de PKCE/secretul clientului — nu e o credenţială a userului.
ALLOW = {
    ("/callback", "code"): "OIDC authorization-code redirect from the identity provider",
    ("/api/backup/cloud/callback", "code"): "OAuth authorization-code redirect from the cloud provider",
}
_ROUTE_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "api_route", "websocket"}
# Parametri pe care FastAPI NU îi ia din query când sunt valoarea implicită
_NON_QUERY = {"Depends", "Security", "Body", "Header", "Cookie", "Form", "File", "Path"}
_NON_QUERY_ANN = {"Request", "WebSocket", "Response", "BackgroundTasks", "HTTPConnection", "UploadFile"}


def check(name, cond, detail=""):
    global ok, total
    total += 1
    ok += 1 if cond else 0
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + ("" if cond else f"  --  {detail}"))


def _call_name(node):
    if isinstance(node, ast.Call):
        f = node.func
        return f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
    return ""


def _ann_name(node):
    if node is None:
        return ""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return ""


def ast_scan():
    """(fişier, rută, parametru) pentru fiecare parametru cu nume de credenţial citit din query."""
    found, routes = [], 0
    for fn in sorted(os.listdir(APP_DIR)):
        if fn.endswith(".py"):
            f, n = scan_source(open(os.path.join(APP_DIR, fn), encoding="utf-8").read(), fn)
            found += f
            routes += n
    return found, routes


def scan_source(src, fn):
    found, routes = [], 0
    if True:
        tree = ast.parse(src)
        models = {n.name for n in ast.walk(tree) if isinstance(n, ast.ClassDef)
                  and any(_ann_name(b) in ("BaseModel",) or _ann_name(b).endswith("In") for b in n.bases)}
        models |= {n.name for n in ast.walk(tree) if isinstance(n, ast.ClassDef)
                   and any(_ann_name(b) in models for b in n.bases)}
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for dec in node.decorator_list:
                if not (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)
                        and dec.func.attr in _ROUTE_METHODS and dec.args
                        and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str)):
                    continue
                path = dec.args[0].value
                routes += 1
                path_params = set(re.findall(r"{(\w+)(?::\w+)?}", path))
                args = node.args.args + node.args.kwonlyargs
                defaults = ([None] * (len(node.args.args) - len(node.args.defaults)) + list(node.args.defaults)
                            + list(node.args.kw_defaults))
                for arg, default in zip(args, defaults):
                    if arg.arg in path_params or not CRED_RE.search(arg.arg):
                        continue
                    if _call_name(default) in _NON_QUERY:
                        continue
                    ann = _ann_name(arg.annotation)
                    if ann in models or ann in _NON_QUERY_ANN:
                        continue
                    if (path, arg.arg) in ALLOW:
                        continue
                    found.append((fn, path, arg.arg))
    return found, routes


def runtime_scan():
    found, routes = [], 0

    def _walk(rs):
        # FastAPI nou montează routerele ca `_IncludedRouter` (cu `original_router`), nu le
        # mai copiază rutele în `app.routes`: coborâm explicit, altfel scanarea vede o rută
        for r in rs:
            sub = getattr(r, "original_router", None)
            if sub is not None:
                yield from _walk(sub.routes)
            else:
                yield r

    for r in _walk(app.routes):
        if not isinstance(r, (APIRoute, APIWebSocketRoute)):
            continue
        routes += 1
        stack = [r.dependant]
        while stack:
            d = stack.pop()
            stack.extend(d.dependencies)
            for p in d.query_params:
                if CRED_RE.search(p.name) or CRED_RE.search(getattr(p, "alias", "") or ""):
                    if (r.path, p.name) not in ALLOW:
                        found.append((r.path, p.name))
    return found, routes


def _code(r):
    try:
        return r.json().get("code")
    except ValueError:
        return None


async def main():
    # ── scanări statice ───────────────────────────────────────────────────────
    found, n = ast_scan()
    check("AST: funcţiile de rută chiar sunt găsite (>150)", n > 150, str(n))
    check("AST: niciun parametru de credenţial citit din query", not found, str(found))
    check("AST: detectorul prinde un parametru de credenţial plantat", _detects_planted())
    found, n = runtime_scan()
    check("runtime: rutele montate chiar sunt găsite (>150)", n > 150, str(n))
    check("runtime: niciun query param de credenţial pe o rută montată", not found, str(found))
    fams = ["password", "passwd", "totp", "grant", "secret", "token", "otp", "passphrase",
            "current_password", "stepup_"]
    check("fiecare familie din CRED_RE are cel puţin un nume refuzat la runtime",
          all(any(f in n for n in security.CREDENTIAL_QUERY_PARAMS) for f in fams),
          [f for f in fams if not any(f in n for n in security.CREDENTIAL_QUERY_PARAMS)])
    check("fiecare nume refuzat la runtime e prins şi de CRED_RE (aceeaşi definiţie)",
          all(CRED_RE.search(n) for n in security.CREDENTIAL_QUERY_PARAMS))
    check("lista de nume refuzate le acoperă pe cele din brief",
          {"stepup_password", "stepup_totp", "stepup_grant", "current_password", "password"}
          <= security.CREDENTIAL_QUERY_PARAMS)

    config.ensure_dirs()
    security.init_crypto(config.load_secret())
    await db.connect()
    await api.init_setup_token()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t", timeout=30,
                                 headers=_ORIGIN) as c:
        r = await c.post("/api/setup", json={"email": "a@b.co", "password": PW,
                                             "setup_token": "test-setup"})
        check("cont creat", r.status_code == 200, r.text[:120])
        uid = (await db.fetchone("SELECT id FROM users WHERE email='a@b.co'"))["id"]
        gated = (await c.post("/api/hosts", json={"name": "critic", "require_2fa": True})).json()["id"]
        secret = totp_mod.new_secret()
        await db.execute("UPDATE users SET totp_enabled=1, totp_secret_encrypted=? WHERE id=?",
                         security.encrypt_secret(secret), uid)
        fid = await db.execute_returning(
            "INSERT INTO port_forwards(host_id,label,slug,target_port,enabled,created)"
            " VALUES(?,?,?,?,1,?) RETURNING id", gated, "web", "web-x1", 8080, time.time())
        fid = fid["id"] if hasattr(fid, "keys") else fid
        cid = await db.execute_returning(
            "INSERT INTO connections(host_id,label,engine,created) VALUES(?,?,?,?) RETURNING id",
            gated, "pg", "postgres", time.time())
        cid = cid["id"] if hasattr(cid, "keys") else cid
        routes = [
            ("GET", f"/api/hosts/{gated}/connections"),
            ("DELETE", f"/api/hosts/{gated}/connections/{cid}"),
            ("GET", f"/api/hosts/{gated}/sessions"),
            ("DELETE", f"/api/hosts/{gated}/deploy-key"),
            ("GET", f"/api/forwards/{fid}/probe"),
            ("GET", f"/api/hosts/{gated}/forwards"),
            ("DELETE", f"/api/forwards/{fid}"),
        ]
        for method, path in routes:
            for pname in ("stepup_totp", "stepup_password", "stepup_grant", "Stepup_TOTP"):
                security._stepup_windows.clear()
                await db.execute("UPDATE users SET totp_last_counter=0 WHERE id=?", uid)
                val = totp_mod.generate(secret) if "totp" in pname.lower() else PW
                r = await c.request(method, path, params={pname: val})
                check(f"{method} {path} ?{pname}= → 400 auth.credentialsInUrl",
                      r.status_code == 400 and _code(r) == "auth.credentialsInUrl",
                      "%s %s" % (r.status_code, r.text[:160]))
                check("…valoarea nu e în răspuns", val not in r.text)
                check("…nicio fereastră de step-up deschisă",
                      not security.stepup_window_is_open(uid, gated))
            security._stepup_windows.clear()
            r = await c.request(method, path)
            # deploy-key caută cheia ÎNAINTE de step-up (ordine neschimbată): fără cheie → 404
            want = ((404, "sshkey.noKey") if path.endswith("/deploy-key") else (403, "stepup.totp"))
            check(f"{method} {path} fără query, fără fereastră → {want[0]} {want[1]} (neschimbat)",
                  (r.status_code, _code(r)) == want, "%s %s" % (r.status_code, r.text[:160]))
        check("forward-ul n-a fost şters de vreo cerere refuzată",
              await db.fetchone("SELECT 1 FROM port_forwards WHERE id=?", fid) is not None)
        check("conexiunea n-a fost ştearsă de vreo cerere refuzată",
              await db.fetchone("SELECT 1 FROM connections WHERE id=?", cid) is not None)

        # fereastra deschisă de POST /stepup (factorul în CORP) e calea care rămâne
        await db.execute("UPDATE users SET totp_last_counter=0 WHERE id=?", uid)
        r = await c.post(f"/api/hosts/{gated}/stepup", json={"stepup_totp": totp_mod.generate(secret)})
        check("POST /stepup cu TOTP în corp → 200", r.status_code == 200, r.text[:160])
        for method, path in [("GET", f"/api/hosts/{gated}/connections"),
                             ("GET", f"/api/hosts/{gated}/sessions"),
                             ("GET", f"/api/hosts/{gated}/forwards"),
                             ("DELETE", f"/api/hosts/{gated}/connections/{cid}"),
                             ("DELETE", f"/api/forwards/{fid}")]:
            r = await c.request(method, path)
            check(f"{method} {path} în fereastră → 200", r.status_code == 200,
                  "%s %s" % (r.status_code, r.text[:160]))
        check("…ştergerea în fereastră chiar a şters forward-ul",
              await db.fetchone("SELECT 1 FROM port_forwards WHERE id=?", fid) is None)

        # alte rute /api/ cu credenţiale în query: aceeaşi poartă, şi fără sesiune
        async with httpx.AsyncClient(transport=transport, base_url="http://t", timeout=30) as anon:
            r = await anon.get("/api/state", params={"password": PW})
            check("GET /api/state?password= (anonim) → 400", r.status_code == 400
                  and _code(r) == "auth.credentialsInUrl", "%s %s" % (r.status_code, r.text[:160]))
            r = await anon.post("/api/login?current_password=x", json={"email": "a@b.co", "password": PW})
            check("POST /api/login?current_password= → 400, fără login",
                  r.status_code == 400 and security.COOKIE_NAME not in r.cookies,
                  "%s %s" % (r.status_code, r.text[:160]))
            # L4: aceleaşi familii ca CRED_RE, separatorul `;`, nume codate
            for q in ("token=abc", "api_token=abc", "secret=abc", "otp=123456", "passwd=x",
                      "client_secret=x", "a=1;stepup_password=" + PW, "pass%77ord=" + PW,
                      "PASSWORD=" + PW, "x=1&Stepup_Grant=g", "refresh_token=r"):
                r = await anon.get("/api/state?" + q)
                check(f"GET /api/state?{q.split('=')[0][:24]}… → 400 auth.credentialsInUrl",
                      r.status_code == 400 and _code(r) == "auth.credentialsInUrl"
                      and PW not in r.text, "%s %s" % (r.status_code, r.text[:120]))
            for q in ("next=/x", "t=", "state=s&code=c", "limit=5;offset=2", "tokens=1"):
                r = await anon.get("/api/state?" + q)
                check(f"GET /api/state?{q} (fără credenţiale) → nu e refuzat", r.status_code == 200,
                      "%s %s" % (r.status_code, r.text[:120]))
            r = await anon.get("/__wtfwd/auth?t=ticket-abc&next=/")
            check("biletul de forward `t` pe /__wtfwd/auth nu e atins de poartă",
                  _code(r) != "auth.credentialsInUrl", "%s %s" % (r.status_code, r.text[:120]))
            r = await anon.get("/scim/v2/Users?filter=userName%20eq%20%22a%22&token=x")
            check("SCIM (/scim/v2) nu e sub /api/ → poarta nu se aplică",
                  _code(r) != "auth.credentialsInUrl", "%s %s" % (r.status_code, r.text[:120]))
            r = await anon.get("/api/state", params={"limit": "5"})
            check("un query fără credenţiale trece neatins", r.status_code == 200, r.text[:120])
            r = await anon.get("/not-api", params={"password": "x"})
            check("în afara /api/ poarta nu se aplică (SPA / forward-uri)", r.status_code != 400 or
                  _code(r) != "auth.credentialsInUrl", "%s" % r.status_code)

    print(f"\n{ok}/{total} teste trecute")
    return ok == total


def _detects_planted():
    """Controlul negativ: detectorul AST chiar vede o rută cu `stepup_password: str = ""`."""
    src = ('@router.get("/api/x/{host_id}")\n'
           'async def f(host_id: int, stepup_password: str = "", body: FooIn = None,\n'
           '            user=Depends(authz.perm("a"))):\n    pass\n')
    src = "class FooIn(BaseModel):\n    stepup_password: str = ''\n\n" + src + (
        '@router.delete("/api/y/{token}")\n'
        'async def g(token: str, grant: str = Query(""), otp: str = Header(""), body: FooIn = None):\n'
        '    pass\n')
    found, n = scan_source(src, "planted.py")
    return n == 2 and found == [("planted.py", "/api/x/{host_id}", "stepup_password"),
                                ("planted.py", "/api/y/{token}", "grant")]


async def run():
    try:
        return await main()
    finally:
        await db.close()


if __name__ == "__main__":
    res = asyncio.run(run())
    sys.stdout.flush()
    os._exit(0 if res else 1)
