"""Intrări absurde nu produc 500: numere care nu încap în 64 de biţi, cifre non-ASCII, nume de
fişier cu NUL sau prea lungi.

De ce există fişierul: un raport extern de calitate (2026-12-15) a găsit 160 de răspunsuri 500 în
testul de contract al API-ului. Aproape toate aveau o singură cauză: un întreg uriaş din cale,
dintr-un parametru sau din corp ajungea la SQLite, care ridică OverflowError. Niciunul nu dădea
acces la ceva, dar un 500 înseamnă o cale de cod pe care nimeni n-a gândit-o. Testul trece TOATE
rutele cu un întreg în cale, deci o rută nouă e acoperită fără să fie adăugată aici.
"""
import asyncio
import logging
import os
import sys
import tempfile

os.environ["WEBTERM_DATA_DIR"] = tempfile.mkdtemp()
os.environ["WEBTERM_SETUP_TOKEN"] = "test-setup"
os.environ["WEBTERM_PUBLIC_URL"] = "http://localhost:8000"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "gateway"))

import httpx  # noqa: E402
from app import api, config, db, edgeguard, forward_api, security, totp  # noqa: E402
import app.main as main_mod  # noqa: E402

_ORIGIN = {"origin": os.environ["WEBTERM_PUBLIC_URL"]}
app = main_mod.app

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
    logging.disable(logging.CRITICAL)       # un eventual 500 ar umple ieşirea cu traceback-uri
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    routes = []
    for name in dir(main_mod):
        rt = getattr(getattr(main_mod, name), "router", None)
        if rt is not None and hasattr(rt, "routes"):
            routes += [r for r in rt.routes if getattr(r, "path", None) and hasattr(r, "dependant")]

    async with httpx.AsyncClient(transport=transport, base_url="http://t", timeout=30, headers=_ORIGIN) as c:
        await c.post("/api/setup", json={"email": "a@b.co", "password": PW, "setup_token": "test-setup"})

        # ── fiecare rută cu un întreg în cale, cu numere în afara celor 64 de biţi ───────────────
        for label, n in (("2^70", 2 ** 70), ("-2^70", -(2 ** 70)), ("2^63", 2 ** 63)):
            bad, tested, seen = [], 0, set()
            for r in routes:
                ints = [p.name for p in r.dependant.path_params if p.field_info.annotation is int]
                if not ints:
                    continue
                path = r.path
                for p in r.dependant.path_params:
                    path = path.replace("{%s}" % p.name, str(n) if p.name in ints else "x")
                for m in sorted(r.methods - {"HEAD", "OPTIONS"}):
                    if (m, r.path) in seen:
                        continue
                    seen.add((m, r.path))
                    tested += 1
                    resp = await c.request(m, path, json={} if m in ("POST", "PATCH", "PUT") else None)
                    if resp.status_code >= 500:
                        bad.append("%s %s → %s" % (m, r.path, resp.status_code))
            check("id %s în cale: niciuna din cele %d rute nu răspunde 5xx" % (label, tested),
                  tested > 80 and not bad, "%d rute: %s" % (len(bad), bad[:6]))
        r = await c.get("/api/hosts/%d/sessions" % 2 ** 70)
        check("…răspunsul e 400 cu cod stabil", r.status_code == 400
              and r.json().get("code") == "request.numberOutOfRange", r.text)
        r = await c.get("/api/hosts/%d/sessions" % (2 ** 63 - 1))
        check("cel mai mare întreg valid trece neschimbat (host inexistent, nu 400)",
              r.status_code != 400 and r.status_code < 500, "%s %s" % (r.status_code, r.text[:80]))
        for m, p, kw in (("GET", "/api/authz/explain", {"params": {"user": 2 ** 70, "host": 2 ** 70}}),
                         ("GET", "/api/history", {"params": {"host_id": 2 ** 70}}),
                         ("GET", "/api/alerts", {"params": {"before": 2 ** 70}}),
                         ("POST", "/api/alerts/read", {"json": {"ids": [2 ** 70]}}),
                         ("GET", "/api/hosts", {"params": {"external_id": "x" * 5000}})):
            r = await c.request(m, p, **kw)
            check("%s %s cu număr / text uriaş: fără 5xx" % (m, p), r.status_code < 500, str(r.status_code))

        # ── portul din importul CSV: doar cifre ASCII ────────────────────────────────────────────
        for port in ("²", "٣", "２２", "1²"):
            r = await c.post("/api/hosts/import", json={"rows": [{
                "name": "x", "connection_type": "ssh", "hostname": "10.0.0.1", "ssh_username": "u",
                "ssh_port": port, "port": port}]})
            res = (r.json().get("results") or [{}])[0] if r.status_code == 200 else {}
            check("import CSV, port %r: refuzat curat (era 500 sau acceptat ca alt număr)" % port,
                  r.status_code == 200 and res.get("code") == "host.badPort", r.text[:120])
        check("cifrele ASCII merg ca înainte", api._csv_port("2222") == 2222 and api._csv_port("") is None)

        # ── nume de backup stocat: NUL, caractere de control, nume uriaş ─────────────────────────
        for bad in ("a\x00.wtsnap", "x" * 5000 + ".wtsnap", "a\nb.wtsnap", "..\\x.wtsnap", "a.txt"):
            for m, suffix, body in (("DELETE", "", {"current_password": PW}), ("POST", "/verify", None),
                                    ("POST", "/download", {"passphrase": "o-parola-lunga-1", "current_password": PW})):
                r = await c.request(m, "/api/backup/stored/%s%s" % (_q(bad), suffix),
                                    json=body)
                check("%s stored%s cu nume invalid (%r…): 4xx, nu 5xx" % (m, suffix, bad[:8]),
                      400 <= r.status_code < 500, "%s %s" % (r.status_code, r.text[:80]))

    # ── plafon pe corpul cererii, ÎNAINTE de parsare şi de autentificare ──────────────────────
    # (a doua părere, 2026-12-15: /api/setup şi /api/webauthn/login/verify citeau şi parsau 5 MB
    # de la un necunoscut; de fapt orice rută JSON o făcea, corpul fiind citit înainte de auth)
    big = b'{"x":"' + b"a" * (2 * 1024 * 1024) + b'"}'

    async def chunks():
        for i in range(0, len(big), 65536):
            yield big[i:i + 65536]
    async with httpx.AsyncClient(transport=transport, base_url="http://t", timeout=30, headers=_ORIGIN) as anon:
        for path in ("/api/setup", "/api/webauthn/login/verify", "/api/login", "/api/hosts", "/api/tokens",
                     "/api/enroll-tokens", "/api/integration/hosts/1"):
            m = "PATCH" if path.endswith("/1") else "POST"
            r = await anon.request(m, path, content=big, headers={"content-type": "application/json"})
            check("%s %s, 2 MiB de la un necunoscut: 413, neparsat" % (m, path), r.status_code == 413
                  and r.json().get("code") == "req.tooLarge", "%s %s" % (r.status_code, r.text[:80]))
        r = await anon.post("/api/setup", content=chunks(), headers={"content-type": "application/json"})
        check("fără Content-Length (transfer pe bucăţi): tot 413", r.status_code == 413, "%s %s" % (r.status_code, r.text[:80]))
        r = await anon.post("/api/setup", json={"email": "x@y.co", "password": "p" * 300, "setup_token": "t"})
        check("o cerere de mărime obişnuită trece de plafon", r.status_code != 413, str(r.status_code))
        # rutele care primesc fişiere îşi au plafonul lor şi nu sunt tăiate la 1 MiB
        for path in ("/api/hosts/1/fs/upload?path=/tmp/x", "/api/backup/restore", "/api/backup/verify"):
            r = await anon.post(path, content=big, headers={"content-type": "application/octet-stream"})
            check("POST %s (încărcare de fişier): nu e tăiată de plafonul general" % path.split("?")[0],
                  r.status_code != 413, "%s %s" % (r.status_code, r.text[:80]))
    async with httpx.AsyncClient(transport=transport, base_url="http://t", timeout=30, headers=_ORIGIN) as c2:
        await c2.post("/api/login", json={"email": "a@b.co", "password": PW})
        rows = [{"name": "h%d" % i, "connection_type": "ssh", "hostname": "10.0.0.%d" % (i % 250),
                 "ssh_username": "u", "auth_method": "key", "credential": "k" * 4000} for i in range(400)]
        r = await c2.post("/api/hosts/import", json={"rows": rows})
        check("importul CSV cu 400 de rânduri cu chei (~1,7 MiB) trece: are plafonul lui, mai mare",
              r.status_code != 413, "%s %s" % (r.status_code, r.text[:80]))

    # ── revizuirea independentă a plafonului (2026-12-16) ───────────────────────────────────────
    mib = 1024 * 1024
    st, read = await _raw_post("/api/hosts/import", 3 * mib)
    check("import de la un necunoscut, 3 MiB: 401 fără să fie citit vreun octet (corpul se citeşte după auth)",
          st == 401 and read == 0, "%s, citit %d" % (st, read))
    st, read = await _raw_post("/api/setup", 3 * mib, content_length=b"10")
    check("Content-Length mincinos (10, curg 3 MiB): 413, tăiat la plafon", st == 413 and read <= mib + 65536,
          "%s, citit %d" % (st, read))
    st, _ = await _raw_post("/api/setup", mib)
    check("exact 1 MiB trece de plafon", st != 413, str(st))
    st, _ = await _raw_post("/api/setup", mib + 1)
    check("1 MiB + 1 octet: 413", st == 413, str(st))
    for path in ("/api/backup/restore\n", "/api/hosts/\u0661/fs/upload"):
        check("calea %r nu e luată drept rută cu plafon propriu" % path, not main_mod._BODY_OWN_CAP.search(path))
    async with httpx.AsyncClient(transport=transport, base_url="http://t", timeout=60, headers=_ORIGIN) as c3:
        await c3.post("/api/login", json={"email": "a@b.co", "password": PW})
        r = await c3.post("/api/hosts/import", content=b'{"rows":["' + b"a" * (9 * mib) + b'"]}',
                          headers={"content-type": "application/json"})
        check("import autentificat peste 8 MiB: 413", r.status_code == 413, "%s %s" % (r.status_code, r.text[:80]))
        r = await c3.post("/api/hosts/import", content=b"{nu e json", headers={"content-type": "application/json"})
        check("import cu corp invalid: 422 cu cod", r.status_code == 422 and r.json().get("code") == "hostcsv.badBody",
              "%s %s" % (r.status_code, r.text[:80]))
    # Plafonul apără doar rutele al căror corp îl parsează FastAPI. O rută scutită (îşi citeşte
    # singură fluxul) sau una GET nu are voie să primească un model de corp: ar fi citit fără
    # plafon, înainte de autentificare. Trece prin TOATE rutele, deci prinde şi una nouă.
    loose = []
    for route in app.routes:
        methods = getattr(route, "methods", None) or set()
        if getattr(route, "body_field", None) is None:
            continue
        probe = route.path.replace("{host_id}", "1")
        if main_mod._BODY_OWN_CAP.search(probe) or not (methods - {"GET", "HEAD", "OPTIONS"}):
            loose.append("%s %s" % (sorted(methods), route.path))
        if route.path in main_mod.BODY_MAX_BY_PATH:
            loose.append("plafon mărit, dar corp parsat înainte de auth: %s" % route.path)
    check("nicio rută scutită, GET sau cu plafon mărit nu are corp parsat de framework", not loose, "; ".join(loose))
    # forward-urile către aplicaţiile utilizatorilor sunt servite mai în afară: plafonul trebuie
    # să fie middleware-ul cel mai din interior
    check("plafonul e cel mai din interior middleware", app.user_middleware[-1].cls is main_mod.BodyCapMiddleware,
          str([m.cls for m in app.user_middleware][-2:]))

    # ── pagina aplicaţiei: cale cu NUL sau segment uriaş (vizitator neautentificat) ─────────────
    if main_mod.FRONTEND_DIST.exists():
        for raw in (b"/a%00b", b"/" + b"a" * 5000, b"/%00"):
            status = await _raw_get(raw)
            check("GET %r…: fără 5xx" % raw[:10], status < 500, str(status))
    else:
        print("  (frontend/dist lipseşte: ruta SPA nu e montată, verificarea ei e sărită)")

    # ── aceeaşi greşeală (`isdigit()` + `int()`) în alte locuri ─────────────────────────────────
    check("portul din antetul Host cu cifră non-ASCII: portul implicit, nu excepţie",
          forward_api._host_header_port("exemplu.ro:²", "https") == forward_api._host_header_port("exemplu.ro", "https")
          and forward_api._host_header_port("exemplu.ro:8443", "https") == 8443)
    check("cod TOTP cu cifre non-ASCII: refuzat", totp.verify("JBSWY3DPEHPK3PXP", "１２３４５６") in (None, False))
    try:
        edgeguard._fetch("file:///etc/passwd")
        fetched = True
    except ValueError:
        fetched = False
    check("URL-ul de metrici acceptă doar http(s)", not fetched)

    logging.disable(logging.NOTSET)
    print(f"\n{ok}/{total}")
    return ok == total


def _q(s: str) -> str:
    from urllib.parse import quote
    return quote(s, safe="")


async def _raw_post(path: str, size: int, content_length=None):
    """POST ASGI brut, pe bucăţi de 64 KiB: întoarce (status, octeţi CERUŢI de aplicaţie). httpx
    nu ne lasă să minţim în Content-Length şi nu spune cât s-a citit."""
    sent = {"n": 0, "status": 0}
    headers = [(b"host", b"t"), (b"origin", os.environ["WEBTERM_PUBLIC_URL"].encode()),
               (b"content-type", b"application/json")]
    if content_length is not None:
        headers.append((b"content-length", content_length))
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST",
             "scheme": "http", "path": path, "raw_path": path.encode(), "query_string": b"",
             "root_path": "", "headers": headers, "client": ("127.0.0.1", 1), "server": ("t", 80)}

    async def receive():
        if sent["n"] >= size:
            return {"type": "http.request", "body": b"", "more_body": False}
        n = min(65536, size - sent["n"])
        sent["n"] += n
        return {"type": "http.request", "body": b"a" * n, "more_body": sent["n"] < size}

    async def send(msg):
        if msg["type"] == "http.response.start":
            sent["status"] = msg["status"]
    await app(scope, receive, send)
    return sent["status"], sent["n"]


async def _raw_get(raw_path: bytes) -> int:
    """Cerere ASGI brută: httpx ar normaliza sau refuza calea înainte să ajungă la aplicaţie."""
    from urllib.parse import unquote_to_bytes
    status = {}
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "GET",
             "scheme": "http", "path": unquote_to_bytes(raw_path).decode("latin-1"), "raw_path": raw_path,
             "query_string": b"", "headers": [(b"host", b"t")], "client": ("127.0.0.1", 1), "server": ("t", 80)}

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(msg):
        if msg["type"] == "http.response.start":
            status["code"] = msg["status"]
    try:
        await app(scope, receive, send)
    except Exception:       # noqa: BLE001 — o excepţie scăpată din aplicaţie ESTE un 500
        return 500
    return status.get("code", 500)


async def run():
    try:
        return await main()
    finally:
        await db.close()


if __name__ == "__main__":
    sys.exit(0 if asyncio.run(run()) else 1)
