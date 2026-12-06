"""Link-uri de replay pentru înregistrările sesiunilor închise (3.5.12).

Ce verificăm:
  * mascarea (pură): secrete tăiate între evenimente (2 şi 3 bucăţi), secvenţe ESC în interiorul
    unei porţiuni mascate (şi tăiate între evenimente), lungimi/timpi/număr de evenimente
    neschimbate, caractere late, `password=` urmat de culoare, prompt `Password:` + rând nou;
  * API-ul proprietarului: doar cookie (401 fără, 401 cu token Bearer), doar sesiuni ÎNCHISE,
    expirare din listă fixă (implicit 24 h, max 7 zile), eticheta curăţată, step-up pe host 2FA
    (la creare, la revocare; rândul ascuns din listă fără fereastră), izolare între conturi
    (lista, revocarea unui link străin = 404, „revocă tot" atinge doar contul propriu);
  * endpoint-urile publice: tokenul în antet, 404 IDENTIC (status + corp + antete) pentru
    lipsă / greşit / expirat / revocat / sesiune ştearsă, `no-store` + `noindex`, mascat vs brut,
    vizualizarea text mascată;
  * deschiderile: contor + ultima deschidere în listă, rând în audit_log fără token, alertă în
    aplicaţie DOAR la proprietar şi cel mult una per link la 10 minute; alertă la creare;
  * limita de rată: după prea multe tokenuri greşite, şi un token VALID primeşte 429;
  * revocare: la schimbarea parolei, la ştergerea contului, la ştergerea sesiunii.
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
from starlette.requests import Request  # noqa: E402
from app import api, authz, config, core, db, email_alerts, replay, security, share_api, shares, txhub, txstore  # noqa: E402

_ORIGIN = {"origin": os.environ["WEBTERM_PUBLIC_URL"]}
from app.main import app  # noqa: E402

ok = 0
total = 0
PW1, PW2 = "parolabuna1", "parolabuna2"
GHP = "ghp_" + "Q" * 36
AKIA = "AKIAIOSFODNN7EXAMPLE"


def check(name, cond, detail=""):
    global ok, total
    total += 1
    ok += 1 if cond else 0
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + ("" if cond else f"  --  {detail}"))


async def _settle():
    for _ in range(20):
        await asyncio.sleep(0.01)


# ── 1. mascarea, pură ─────────────────────────────────────────────────────────────────────
def unit_redaction():
    ev = [[0.10, "o", "$ export GITHUB_TOKEN=gh"], [0.20, "o", "p_" + "Q" * 20],
          [0.30, "o", "Q" * 16 + "\r\n$ echo ok\r\n"],
          [0.40, "o", "aws "], [0.41, "o", AKIA[:7]], [0.42, "o", AKIA[7:] + " done\r\n"],
          [0.50, "r", "100x30"]]
    out = replay.redact_events(ev)
    joined_in = "".join(e[2] for e in ev if e[1] == "o")
    joined_out = "".join(e[2] for e in out if e[1] == "o")
    check("mascare: tokenul GitHub tăiat în 3 evenimente nu mai apare (nici bucăţi din el)",
          GHP not in joined_out and "Q" * 8 not in joined_out, joined_out)
    check("mascare: cheia AWS tăiată în 3 evenimente e ascunsă", AKIA not in joined_out
          and "IOSF" not in joined_out, joined_out)
    check("mascare: acelaşi număr de evenimente, aceiaşi timpi, aceleaşi tipuri",
          [(e[0], e[1]) for e in out] == [(e[0], e[1]) for e in ev])
    check("mascare: fiecare eveniment îşi păstrează lungimea",
          all(len(a[2]) == len(b[2]) for a, b in zip(ev, out)),
          [(len(a[2]), len(b[2])) for a, b in zip(ev, out)])
    check("mascare: textul din jur rămâne (`$ echo ok`, `done`)",
          "$ echo ok" in joined_out and " done" in joined_out and "GITHUB_TOKEN=" in joined_out)
    check("mascare: evenimentele non-`o` (resize) trec neatinse", out[-1] == ev[-1])
    check("mascare: fără secrete → aceeaşi listă", replay.redact_events([[0, "o", "ls -la\r\n"]])
          == [[0, "o", "ls -la\r\n"]])
    check("mascare: concatenarea are aceeaşi lungime", len(joined_in) == len(joined_out))

    # o cheie privată cu o secvenţă de culoare TĂIATĂ între evenimente: ESC-ul rămâne întreg
    pk = [[1.0, "o", "-----BEGIN OPENSSH PRIVATE KEY-----\r\nb3BlbnNzaC1rZXk\x1b["],
          [1.1, "o", "1mAAAAABG5vbmU\x1b[0m\r\n-----END OPENSSH PRIVATE KEY-----\r\n"]]
    po = replay.redact_events(pk)
    check("cheie privată: corpul mascat, BEGIN/END rămân",
          "b3BlbnNzaC1rZXk" not in po[0][2] and "AAAAABG5vbmU" not in po[1][2]
          and "BEGIN OPENSSH PRIVATE KEY" in po[0][2] and "END OPENSSH" in po[1][2], po)
    check("cheie privată: secvenţa ESC tăiată între evenimente rămâne intactă (`\\x1b[` + `1m`)",
          po[0][2].endswith("\x1b[") and po[1][2].startswith("1m") and "\x1b[0m" in po[1][2], po)
    check("cheie privată: CR/LF păstrate (poziţionarea nu se strică)",
          po[0][2].count("\r\n") == pk[0][2].count("\r\n"))

    s = "ls -la password=\x1b[31mhunter2\x1b[0m"
    m = replay.mask_secrets(s)
    check("`password=` urmat de culoare: valoarea ascunsă, culorile intacte",
          "hunter2" not in m and m.count("\x1b[31m") == 1 and m.count("\x1b[0m") == 1
          and len(m) == len(s), repr(m))
    p = "[sudo] Password:\r\nls -la\r\n"
    check("prompt `Password:` urmat de rând nou: rândul următor NU e mascat",
          replay.mask_secrets(p) == p, repr(replay.mask_secrets(p)))
    w = replay.mask_secrets("token=密码ab")
    check("caracter lat → `**` (lăţimea pe ecran se păstrează)", w == "token=******", repr(w))
    for sample, secret in (("Authorization: Bearer abcdefghijklmnop", "abcdefghijklmnop"),
                           ("git clone https://bob:hunter22@git.example/x", "hunter22"),
                           ("export ANTHROPIC_API_KEY=sk-ant-api03-" + "x" * 30, "api03"),
                           ("aws_secret_access_key = wJalrXUtnFEMI/K7MDENG", "wJalrXUt"),
                           ("github_pat_" + "A1" * 20, "A1A1A1"),
                           ("curl -H 'X: wt_ABCDEFGHIJKLMN'", "ABCDEFGHIJKLMN"),
                           ("jwt eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0.SflKxwRJSMeKKF2QT4", "SflKxwRJ")):
        check(f"tipar: {sample[:28]}…", secret not in replay.mask_secrets(sample),
              replay.mask_secrets(sample))

    raw = (json.dumps({"version": 2, "width": 80, "height": 24}) + "\n"
           + json.dumps([0.1, "o", "token=abc"]) + "\n" + "garbage line\n"
           + json.dumps([0.2, "o", "def\r\n"]) + "\n").encode()
    red = replay.redact_cast(raw).decode()
    lines = red.strip().split("\n")
    check("redact_cast: antetul trece neschimbat, linia coruptă se sare",
          json.loads(lines[0])["width"] == 80 and len(lines) == 3, red)
    check("redact_cast: valoarea tăiată între evenimente e ascunsă",
          "abc" not in red and "def" not in red.split("\n", 1)[1], red)


async def _mk_session(sid, host_id, state, events):
    await db.execute(
        "INSERT INTO sessions(id,host_id,title,state,created,closed_at,rows,cols)"
        " VALUES(?,?,?,?,?,?,?,?)", sid, host_id, "deploy " + sid[:4], state,
        time.time() - 600, time.time() - 60 if state == "closed" else None, 24, 80)
    out_path, cast_path = core.transcript_paths(sid)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes("".join(e[2] for e in events).encode())
    cast_path.write_text(json.dumps({"version": 2, "width": 80, "height": 24}) + "\n"
                         + "".join(json.dumps(e) + "\n" for e in events))


def _pub(token):
    return {"x-replay-token": token} if token is not None else {}


async def main():
    config.ensure_dirs()
    security.init_crypto(config.load_secret())
    await db.connect()
    await api.init_setup_token()
    email_alerts._send_blocking = lambda cfg, subject, body: None

    unit_redaction()

    EVENTS = [[0.5, "o", "$ export TOKEN=s3cr"], [0.7, "o", "etvalue1\r\n$ echo " + GHP[:10]],
              [0.9, "o", GHP[10:] + "\r\n"], [1.5, "o", "$ exit\r\n"]]
    S_OK, S_LIVE, S_2FA, S_DEL = "a" * 32, "b" * 32, "c" * 32, "d" * 32

    transport = httpx.ASGITransport(app=app, client=("203.0.113.7", 5555))
    async with httpx.AsyncClient(transport=transport, base_url="http://t", headers=_ORIGIN) as a, \
            httpx.AsyncClient(transport=transport, base_url="http://t", headers=_ORIGIN) as b, \
            httpx.AsyncClient(transport=transport, base_url="http://t") as anon:
        await a.post("/api/setup", json={"email": "unu@x.co", "password": PW1, "setup_token": "test-setup"})
        # 3.6: al doilea cont e un Owner EXPLICIT (un cont nou nu mai primeşte nimic din oficiu)
        r = await a.post("/api/users", json={"email": "doi@x.co", "password": PW2, "current_password": PW1,
                                             "role": "owner", "scope_kind": "all"})
        check("al doilea cont creat", r.status_code == 200, r.text[:120])
        await b.post("/api/login", json={"email": "doi@x.co", "password": PW2})
        u1 = (await db.fetchone("SELECT id FROM users WHERE email='unu@x.co'"))["id"]
        u2 = (await db.fetchone("SELECT id FROM users WHERE email='doi@x.co'"))["id"]
        hid = (await a.post("/api/hosts", json={"name": "srv"})).json()["id"]
        hid2 = (await a.post("/api/hosts", json={"name": "critic", "require_2fa": True})).json()["id"]
        for sid, h, st in ((S_OK, hid, "closed"), (S_LIVE, hid, "live"), (S_2FA, hid2, "closed"),
                           (S_DEL, hid, "closed")):
            await _mk_session(sid, h, st, EVENTS)
        await _settle()

        # ── auth pe API-ul proprietarului ──────────────────────────────────────────────────
        r = await anon.post(f"/api/sessions/{S_OK}/replay-links", json={})
        check("creare fără cookie → 401", r.status_code == 401, r.status_code)
        r = await a.post("/api/tokens", json={"name": "ci", "scopes": ["read", "run"],
                                              "days": 5, "current_password": PW1})
        tok = r.json().get("token", "")
        r = await anon.post(f"/api/sessions/{S_OK}/replay-links", json={},
                            headers={"authorization": "Bearer " + tok})
        check("creare cu token de automatizare → 401 (doar browser)", r.status_code == 401, r.status_code)
        r = await anon.get("/api/replay-links", headers={"authorization": "Bearer " + tok})
        check("listare cu token de automatizare → 401", r.status_code == 401, r.status_code)

        # ── validări ───────────────────────────────────────────────────────────────────────
        r = await a.post(f"/api/sessions/{S_LIVE}/replay-links", json={})
        check("sesiune VIE → 409 replay.notClosed",
              r.status_code == 409 and r.json().get("code") == "replay.notClosed", r.text[:120])
        r = await a.post(f"/api/sessions/{S_OK}/replay-links", json={"expires_hours": 48})
        check("expirare din afara listei → 400", r.status_code == 400
              and r.json().get("code") == "replay.badExpiry", r.text[:120])
        r = await a.post(f"/api/sessions/{S_OK}/replay-links", json={"expires_hours": 24 * 30})
        check("peste 7 zile → 400", r.status_code == 400)
        r = await a.post("/api/sessions/" + "z" * 32 + "/replay-links", json={})
        check("sid invalid → 404", r.status_code == 404)

        t0 = time.time()
        r = await a.post(f"/api/sessions/{S_OK}/replay-links",
                         json={"label": "  pentru\x1b[31m echipa\u202e  " + "x" * 200})
        j = r.json()
        check("creare (implicit) → 200, URL cu fragment #/replay/", r.status_code == 200
              and "/#/replay/" in j.get("url", ""), r.text[:200])
        tok_masked = j["url"].rsplit("/", 1)[1]
        check("implicit: 24 h şi mascare PORNITĂ",
              abs(j["expires"] - (t0 + 86400)) < 5 and j["redact"] is True, j)
        check("eticheta: fără caractere de control/bidi, plafonată la 80",
              "\x1b" not in j["label"] and "\u202e" not in j["label"] and len(j["label"]) <= 80
              and j["label"].startswith("pentru"), repr(j["label"]))
        row = await db.fetchone("SELECT token_hash FROM replay_links WHERE id=?", j["id"])
        check("în DB stă doar hash-ul tokenului", row["token_hash"] == security.sha256_hex(tok_masked)
              and tok_masked not in row["token_hash"])
        r = await a.post(f"/api/sessions/{S_OK}/replay-links",
                         json={"expires_hours": 168, "redact": False, "label": "brut"})
        j_raw = r.json()
        tok_raw = j_raw["url"].rsplit("/", 1)[1]
        check("7 zile + fără mascare → acceptat", r.status_code == 200
              and abs(j_raw["expires"] - (time.time() + 7 * 86400)) < 5 and j_raw["redact"] is False)
        r = await a.post(f"/api/sessions/{S_OK}/replay-links", json={"expires_hours": 1})
        j_1h = r.json()
        check("1 oră → acceptat", r.status_code == 200 and abs(j_1h["expires"] - (time.time() + 3600)) < 5)
        audit_rows = await db.fetchall("SELECT path, detail FROM audit_log WHERE method='POST'"
                                       " AND path LIKE '%/replay-links'")
        check("crearea e auditată (cu mascarea în detaliu), fără token",
              any("UNMASKED" in r_["detail"] for r_ in audit_rows)
              and not any(tok_raw in (r_["path"] + r_["detail"]) for r_ in audit_rows),
              [dict(x) for x in audit_rows])
        await _settle()
        al = await db.fetchall("SELECT * FROM alerts WHERE kind='replay_link'")
        check("alertă la creare → doar la contul care l-a creat",
              len(al) == 3 and all(x["user_id"] == u1 for x in al), [dict(x) for x in al])

        # ── 2FA ────────────────────────────────────────────────────────────────────────────
        security.clear_stepup_for(u1)
        r = await a.post(f"/api/sessions/{S_2FA}/replay-links", json={})
        check("host 2FA fără step-up → 403 stepup.*", r.status_code == 403
              and r.json().get("code", "").startswith("stepup."), r.text[:160])
        r = await a.post(f"/api/sessions/{S_2FA}/replay-links", json={"stepup_password": PW1})
        # 3.5.13: parola singură nu mai e step-up (contul n-are passkey/TOTP)
        check("host 2FA cu parola SINGURĂ → 403 stepup.needsFactor",
              r.status_code == 403 and r.json().get("code") == "stepup.needsFactor", r.text[:160])
        security.open_stepup_window(u1, hid2)          # = un factor real prezentat prin /stepup
        r = await a.post(f"/api/sessions/{S_2FA}/replay-links", json={})
        j_2fa = r.json()
        check("host 2FA cu fereastra de step-up deschisă → creat", r.status_code == 200, r.text[:160])
        security.clear_stepup_for(u1)
        r = await a.get("/api/replay-links")
        lst = r.json()
        check("listă fără fereastră 2FA: rândul 2FA ascuns, dar numărat",
              lst["hidden"] == 1 and len(lst["links"]) == 3
              and all(x["sid"] != S_2FA for x in lst["links"]), lst)
        check("lista NU conţine token sau URL",
              not any(k in json.dumps(lst) for k in (tok_masked, tok_raw, "/#/replay/")))
        r = await a.delete(f"/api/replay-links/{j_2fa['id']}")
        check("revocare pe host 2FA fără step-up → 403", r.status_code == 403, r.status_code)
        security.open_stepup_window(u1, hid2)
        r = await a.get("/api/replay-links")
        check("cu fereastra deschisă, rândul 2FA apare", r.json()["hidden"] == 0
              and len(r.json()["links"]) == 4)
        r = await a.get("/api/replay-links", params={"sid": S_OK})
        check("filtrul ?sid= întoarce doar link-urile acelei înregistrări",
              len(r.json()["links"]) == 3 and all(x["sid"] == S_OK for x in r.json()["links"]))

        # ── izolare între conturi ─────────────────────────────────────────────────────────
        r = await b.get("/api/replay-links")
        check("contul 2 nu vede link-urile contului 1", r.status_code == 200
              and r.json() == {"links": [], "hidden": 0}, r.text[:200])
        r = await b.delete(f"/api/replay-links/{j['id']}")
        check("contul 2 nu poate revoca link-ul contului 1 (404, nu 403)", r.status_code == 404)
        r = await b.post(f"/api/sessions/{S_DEL}/replay-links", json={"label": "al doilea"})
        tok_b = r.json()["url"].rsplit("/", 1)[1]
        r = await b.post("/api/replay-links/revoke-all")
        check("„revocă tot” al contului 2 îi atinge doar link-urile lui",
              r.json().get("revoked") == 1
              and (await db.fetchone("SELECT COUNT(*) AS c FROM replay_links WHERE user_id=?", u1))["c"] == 4)

        # ── public: 404 identic ──────────────────────────────────────────────────────────
        replay.reset_limits()
        r = await anon.get("/api/replay/meta", headers=_pub(tok_masked))
        m = r.json()
        check("meta public → 200 cu titlu + etichetă, fără host/cont",
              r.status_code == 200 and m["title"].startswith("deploy") and m["label"].startswith("pentru")
              and "host" not in json.dumps(m).lower() and "unu@x.co" not in json.dumps(m), m)
        check("meta: Cache-Control no-store + X-Robots-Tag noindex + Referrer-Policy no-referrer",
              r.headers.get("cache-control") == "no-store" and "noindex" in r.headers.get("x-robots-tag", "")
              and r.headers.get("referrer-policy") == "no-referrer", dict(r.headers))
        # expirat / revocat / sesiune ştearsă — pregătim câte un token pentru fiecare
        r = await a.post(f"/api/sessions/{S_OK}/replay-links", json={})
        tok_exp, id_exp = r.json()["url"].rsplit("/", 1)[1], r.json()["id"]
        await db.execute("UPDATE replay_links SET expires=? WHERE id=?", time.time() - 1, id_exp)
        r = await a.post(f"/api/sessions/{S_OK}/replay-links", json={})
        tok_rev, id_rev = r.json()["url"].rsplit("/", 1)[1], r.json()["id"]
        r = await a.delete(f"/api/replay-links/{id_rev}")
        check("revocarea unui link → 200", r.status_code == 200)
        r = await a.post(f"/api/sessions/{S_DEL}/replay-links", json={})
        tok_del = r.json()["url"].rsplit("/", 1)[1]
        r = await a.delete(f"/api/sessions/{S_DEL}")
        check("ştergerea sesiunii → 200", r.status_code == 200, r.text[:100])
        check("…şi link-urile ei au plecat din DB",
              (await db.fetchone("SELECT COUNT(*) AS c FROM replay_links WHERE sid=?", S_DEL))["c"] == 0)

        def shape(resp):
            hd = {k: v for k, v in resp.headers.items() if k.lower() not in ("date", "content-length")}
            return (resp.status_code, resp.text, tuple(sorted(hd.items())))

        variants = {"fără token": None, "token greşit": security.new_token(), "token scurt": "abc",
                    "expirat": tok_exp, "revocat": tok_rev, "sesiune ştearsă": tok_del,
                    "contul 2 l-a revocat": tok_b}
        for path in ("/api/replay/meta", "/api/replay/cast", "/api/replay/text"):
            replay.reset_limits()
            shapes = {}
            for name, t in variants.items():
                shapes[name] = shape(await anon.get(path, headers=_pub(t)))
            first = next(iter(shapes.values()))
            check(f"{path}: 404 IDENTIC (status, corp, antete) pentru {len(variants)} cazuri",
                  first[0] == 404 and all(v == first for v in shapes.values()),
                  {k: v[:2] for k, v in shapes.items()})
            check(f"{path}: şi 404-ul e no-store", ("cache-control", "no-store") in first[2])
        r = await anon.get(f"/api/replay/{tok_masked}")
        check("tokenul în CALE nu deschide nimic (doar antetul)", r.status_code != 200, r.status_code)

        # ── conţinut: mascat vs brut ─────────────────────────────────────────────────────
        replay.reset_limits()
        email_alerts._last_sent.clear()
        orig = core.transcript_paths(S_OK)[1].read_bytes()
        r = await anon.get("/api/replay/cast", headers=_pub(tok_raw))
        check("link FĂRĂ mascare → exact fişierul .cast", r.status_code == 200 and r.content == orig)
        r = await anon.get("/api/replay/cast", headers=_pub(tok_masked),
                           follow_redirects=False)
        body = r.text
        evs = [json.loads(x) for x in body.strip().split("\n")[1:]]
        check("link mascat → secretele tăiate între evenimente nu mai apar",
              r.status_code == 200 and "s3cretvalue1" not in body and "etvalue1" not in body
              and GHP not in body and GHP[10:] not in body, body)
        check("link mascat → aceiaşi timpi şi aceleaşi lungimi per eveniment",
              [(e[0], len(e[2])) for e in evs] == [(e[0], len(e[2])) for e in EVENTS], evs)
        check("cast: no-store", r.headers.get("cache-control") == "no-store")
        r = await anon.get("/api/replay/text", headers=_pub(tok_masked, ))
        check("vizualizarea text: mascată, restul lizibil",
              r.status_code == 200 and "s3cretvalue1" not in r.text and "$ exit" in r.text, r.text)
        for _ in range(2):
            await anon.get("/api/replay/cast", headers={**_pub(tok_masked), "user-agent": "Mozilla/5.0 " + "X" * 400})
        await _settle()

        # ── deschideri: contor, audit, alertă ─────────────────────────────────────────────
        r = await a.get("/api/replay-links", params={"sid": S_OK})
        mine = {x["id"]: x for x in r.json()["links"]}
        check("lista: 4 deschideri pe link-ul mascat (3 cast + 1 text), cu ultima deschidere + IP",
              mine[j["id"]]["opens"] == 4 and mine[j["id"]]["last_opened"]
              and mine[j["id"]]["last_ip"] == "203.0.113.7", mine.get(j["id"]))
        check("meta NU se numără ca deschidere (link-ul de 1 h: 0)", mine[j_1h["id"]]["opens"] == 0)
        aud = await db.fetchall("SELECT * FROM audit_log WHERE path LIKE '/api/replay/%'")
        check("fiecare deschidere → rând în audit_log, actor = link-ul, IP = client_ip",
              len(aud) == 5 and all(x["actor"].startswith("replay-link #") and x["ip"] == "203.0.113.7"
                                    for x in aud), [dict(x) for x in aud])
        check("audit: user-agent trunchiat, tokenul nicăieri",
              all(len(x["detail"]) <= 500 and "X" * 200 not in x["detail"] for x in aud)
              and not any(t in (x["path"] + x["detail"]) for x in aud for t in (tok_masked, tok_raw)))
        opens = await db.fetchall("SELECT * FROM replay_opens WHERE link_id=?", j["id"])
        check("jurnalul per link are deschiderile (IP + UA trunchiat)",
              len(opens) == 4 and all(len(o["user_agent"]) <= 160 for o in opens))
        ao1 = await db.fetchall("SELECT * FROM alerts WHERE kind='replay_opened' AND user_id=?", u1)
        ao2 = await db.fetchall("SELECT * FROM alerts WHERE kind='replay_opened' AND user_id=?", u2)
        check("alertă „deschis” → doar proprietarul, o dată per link în 10 min (2 link-uri deschise → 2)",
              len(ao1) == 2 and len(ao2) == 0, [dict(x) for x in ao1])
        check("alerta are IP-ul", all("203.0.113.7" in x["details"] for x in ao1))

        # ── limita de rată ───────────────────────────────────────────────────────────────
        replay.reset_limits()
        for _ in range(replay.MISS_MAX):
            await anon.get("/api/replay/meta", headers=_pub(security.new_token()))
        r = await anon.get("/api/replay/meta", headers=_pub(tok_masked))
        check("după prea multe tokenuri greşite, şi tokenul VALID primeşte 429 (fără oracol)",
              r.status_code == 429 and r.headers.get("retry-after") and
              r.headers.get("cache-control") == "no-store", r.status_code)
        replay.reset_limits()
        codes = [(await anon.get("/api/replay/meta", headers=_pub(tok_masked))).status_code
                 for _ in range(replay.RATE_MAX + 1)]
        check("plafonul total per IP: după RATE_MAX cereri → 429", codes[:-1] == [200] * replay.RATE_MAX
              and codes[-1] == 429, codes[-3:])
        replay.reset_limits()

        # ── revocare la schimbarea parolei: DOAR link-urile contului (audit 3.9.1) ─────────
        rb = await b.post(f"/api/sessions/{S_OK}/replay-links", json={})
        check("contul 2 îşi creează un link de replay", rb.status_code == 200, rb.text[:160])
        tok_b = rb.json()["url"].rsplit("/", 1)[1]
        r = await a.post("/api/account", json={"current_password": PW1, "new_password": PW1 + "x"})
        check("parola schimbată", r.status_code == 200, r.text[:160])
        left = (await db.fetchone("SELECT COUNT(*) AS c FROM replay_links WHERE user_id=?", u1))["c"]
        r = await anon.get("/api/replay/meta", headers=_pub(tok_masked))
        check("schimbarea parolei revocă link-urile de replay ale CONTULUI",
              left == 0 and r.status_code == 404, (left, r.status_code))
        check("…şi jurnalul lor de deschideri",
              (await db.fetchone("SELECT COUNT(*) AS c FROM replay_opens o JOIN replay_links l"
                                 " ON l.id=o.link_id WHERE l.user_id=?", u1))["c"] == 0)
        left_b = (await db.fetchone("SELECT COUNT(*) AS c FROM replay_links WHERE user_id=?", u2))["c"]
        r = await anon.get("/api/replay/meta", headers=_pub(tok_b))
        check("…dar link-ul ALTUI cont rămâne şi se deschide (era global)",
              left_b == 1 and r.status_code == 200, (left_b, r.status_code))
        await db.execute("DELETE FROM replay_links WHERE user_id=?", u2)    # restul testului numără ca înainte

        # ── revocare la ştergerea contului ────────────────────────────────────────────────
        r = await b.post(f"/api/sessions/{S_OK}/replay-links", json={})
        r = await a.post(f"/api/sessions/{S_OK}/replay-links", json={})
        r = await a.post(f"/api/users/{u2}/delete", json={"current_password": PW1 + "x"})
        check("contul 2 şters", r.status_code == 200, r.text[:160])
        check("ştergerea contului îi revocă link-urile, nu şi pe ale altora",
              (await db.fetchone("SELECT COUNT(*) AS c FROM replay_links WHERE user_id=?", u2))["c"] == 0
              and (await db.fetchone("SELECT COUNT(*) AS c FROM replay_links WHERE user_id=?", u1))["c"] == 1)

        # ── „Revocă tot" (panică, global) din inventarul de share-uri ────────────────────
        r = await a.post("/api/shares/revoke-all", json={"current_password": PW1 + "x"})
        check("panica globală acoperă şi link-urile de replay",
              r.status_code == 200 and r.json().get("revoked") == 1
              and (await db.fetchone("SELECT COUNT(*) AS c FROM replay_links"))["c"] == 0, r.text[:120])

        # ── audit 2026-11-18: dreptul emitentului, verificat la FIECARE deschidere ────────
        # (ASGITransport nu porneşte lifespan-ul: planificatorul care curăţă rolurile expirate NU rulează)
        PW3 = "parolabuna3"
        r = await a.post("/api/users", json={"email": "trei@x.co", "password": PW3,
                                             "current_password": PW1 + "x",
                                             "role": "operator", "scope_kind": "all"})
        check("al treilea cont (Operator) creat", r.status_code == 200, r.text[:160])
        u3 = (await db.fetchone("SELECT id FROM users WHERE email='trei@x.co'"))["id"]
        async with httpx.AsyncClient(transport=transport, base_url="http://t", headers=_ORIGIN) as c:
            await c.post("/api/login", json={"email": "trei@x.co", "password": PW3})
            # 3.9.1: o sesiune fără autor cere session.manage (Operatorul n-o controlează) — deci
            # înregistrarea e a LUI aici, ca un link pe care chiar îl poate crea
            r = await c.post(f"/api/sessions/{S_OK}/replay-links", json={})
            check("Operatorul NU publică o înregistrare fără autor (cere session.manage)",
                  r.status_code == 403, r.text[:160])
            await db.execute("UPDATE sessions SET created_by_id=? WHERE id=?", u3, S_OK)
            r = await c.post(f"/api/sessions/{S_OK}/replay-links", json={})
            check("Operatorul creează un link de replay pe înregistrarea lui", r.status_code == 200, r.text[:160])
            tok_c, id_c = r.json()["url"].rsplit("/", 1)[1], r.json()["id"]
            # rolul devine temporar şi expiră peste ~1 s — nimic nu-l mai curăţă
            await db.execute("UPDATE role_bindings SET expires=? WHERE user_id=?", time.time() + 1.0, u3)
            authz.bump_epoch()
            replay.reset_limits()
            r = await anon.get("/api/replay/meta", headers=_pub(tok_c))
            check("cât timp rolul e valid, linkul se deschide", r.status_code == 200, r.status_code)
            await asyncio.sleep(1.2)
            r = await anon.get("/api/replay/meta", headers=_pub(tok_c))
            check("rolul emitentului a expirat (fără curăţare) → 404 generic", r.status_code == 404
                  and r.json().get("code") == "link.invalid", r.text[:160])
            check("…şi linkul a fost şters", (await db.fetchone(
                "SELECT COUNT(*) AS c FROM replay_links WHERE id=?", id_c))["c"] == 0)

            # cont dezactivat (SCIM) → linkul nu mai deschide
            await db.execute("UPDATE role_bindings SET expires=NULL WHERE user_id=?", u3)
            authz.bump_epoch()
            await db.execute("UPDATE sessions SET created_by_id=? WHERE id=?", u3, S_OK)
            r = await c.post(f"/api/sessions/{S_OK}/replay-links", json={})
            tok_d = r.json()["url"].rsplit("/", 1)[1]
            r = await anon.get("/api/replay/meta", headers=_pub(tok_d))
            check("rol restaurat → link nou se deschide", r.status_code == 200, r.status_code)
            await db.execute("UPDATE users SET disabled=1 WHERE id=?", u3)
            authz.bump_epoch()
            r = await anon.get("/api/replay/cast", headers=_pub(tok_d))
            check("emitent dezactivat → cast 404", r.status_code == 404, r.status_code)
            await db.execute("UPDATE users SET disabled=0 WHERE id=?", u3)
            authz.bump_epoch()

        # ── terminal de mentenanţă (root pe gateway): nici replay ────────────────────────
        S_CERT = "e" * 32
        await _mk_session(S_CERT, hid, "closed", EVENTS)
        await db.execute("UPDATE sessions SET origin='cert-renew' WHERE id=?", S_CERT)
        r = await a.post(f"/api/sessions/{S_CERT}/replay-links", json={})
        check("înregistrarea unui terminal cert-renew → 403 replay.privateSession",
              r.status_code == 403 and r.json().get("code") == "replay.privateSession", r.text[:160])
        old_tok = security.new_token()      # un link creat înainte de regulă
        await db.execute("INSERT INTO replay_links(token_hash, sid, user_id, label, redact, created, expires)"
                         " VALUES(?,?,?,?,?,?,?)", security.sha256_hex(old_tok), S_CERT, u1, "", 1,
                         time.time(), time.time() + 3600)
        replay.reset_limits()
        r = await anon.get("/api/replay/meta", headers=_pub(old_tok))
        check("link vechi spre un terminal de mentenanţă → 404 generic", r.status_code == 404
              and r.json().get("code") == "link.invalid", r.text[:160])

        async def _raw_link(sid, uid):
            t = security.new_token()
            await db.execute("INSERT INTO replay_links(token_hash, sid, user_id, label, redact, created,"
                             " expires) VALUES(?,?,?,?,?,?,?)", security.sha256_hex(t), sid, uid, "", 1,
                             time.time(), time.time() + 3600)
            return t

        async def _opens(t):
            replay.reset_limits()
            return (await anon.get("/api/replay/meta", headers=_pub(t))).status_code

        S_FIX = "f" * 32
        await _mk_session(S_FIX, hid, "closed", EVENTS)
        await db.execute("UPDATE sessions SET origin='health-fix' WHERE id=?", S_FIX)
        r = await a.post(f"/api/sessions/{S_FIX}/replay-links", json={})
        check("terminal health-fix → 403 replay.privateSession",
              r.status_code == 403 and r.json().get("code") == "replay.privateSession", r.text[:160])
        check("link vechi spre un terminal health-fix → 404", await _opens(await _raw_link(S_FIX, u1)) == 404)
        check("emitent şters (fără rând în users) → 404", await _opens(await _raw_link(S_OK, 987654)) == 404)

        # scope restrâns: Operator doar pe ALT host → linkul spre o înregistrare de pe `srv` cade
        await db.execute("UPDATE sessions SET created_by_id=NULL WHERE id=?", S_OK)
        check("a link to an authorless session requires session.manage on open",
              await _opens(await _raw_link(S_OK, u3)) == 404)
        await db.execute("UPDATE sessions SET created_by_id=? WHERE id=?", u3, S_OK)
        t3 = await _raw_link(S_OK, u3)
        check("Operator pe toate hosturile → se deschide", await _opens(t3) == 200)
        await db.execute("UPDATE role_bindings SET scope_kind='host', scope_value=? WHERE user_id=?",
                         str(hid2), u3)
        authz.bump_epoch()
        check("scope restrâns la alt host → 404", await _opens(t3) == 404)
        await db.execute("UPDATE role_bindings SET scope_kind='all', scope_value='' WHERE user_id=?", u3)

        # înregistrarea ALTCUIVA: rămâne publicată doar cât emitentul are session.manage (ca la creare)
        rid = {x["key"]: x["id"] for x in await db.fetchall("SELECT id, key FROM roles WHERE builtin=1")}
        await db.execute("UPDATE sessions SET created_by_id=? WHERE id=?", u1, S_OK)
        await db.execute("UPDATE role_bindings SET role_id=? WHERE user_id=?", rid["admin"], u3)
        authz.bump_epoch()
        t_other = await _raw_link(S_OK, u3)
        check("Admin (session.manage) publică sesiunea altcuiva → se deschide", await _opens(t_other) == 200)
        await db.execute("UPDATE role_bindings SET role_id=? WHERE user_id=?", rid["operator"], u3)
        authz.bump_epoch()
        check("fără session.manage (Operator), linkul spre sesiunea altcuiva → 404",
              await _opens(t_other) == 404)
        t_own = await _raw_link(S_OK, u1)
        check("…dar linkul creatorului sesiunii se deschide", await _opens(t_own) == 200)
        await db.execute("UPDATE role_bindings SET role_id=? WHERE user_id=?", rid["admin"], u3)
        authz.bump_epoch()
        t_other2 = await _raw_link(S_OK, u3)
        await db.execute("UPDATE role_bindings SET role_id=? WHERE user_id=?", rid["operator"], u3)
        authz.bump_epoch()
        await shares.revoke_unauthorized_derived(u3)
        check("curăţarea periodică aplică aceeaşi regulă (session.manage)", (await db.fetchone(
            "SELECT COUNT(*) AS c FROM replay_links WHERE token_hash=?", security.sha256_hex(t_other2)))["c"] == 0)
        await db.execute("UPDATE sessions SET created_by_id=NULL WHERE id=?", S_OK)

        # ── 3.9.1: înregistrări în clar (txhub inactiv) — revocarea ţine până la ultima bucată ──
        # Înainte: link verificat o dată, la început, apoi tot răspunsul plecat fără re-verificare.
        check("suita rulează pe calea în clar (txhub inactiv)", not txhub.active())
        S_BIG = "0123456789abcdef" * 2
        big_events = [[0.1 * i, "o", ("linie %05d " % i) + "x" * 200 + "\r\n"] for i in range(1200)]
        await _mk_session(S_BIG, hid, "closed", big_events)
        await db.execute("UPDATE sessions SET created_by_id=? WHERE id=?", u1, S_BIG)
        big_cast = core.transcript_paths(S_BIG)[1].read_bytes()
        check("înregistrarea de test are mai multe bucăţi", len(big_cast) > 3 * txstore.STREAM_CHUNK,
              len(big_cast))

        def _mkreq(t):
            return Request({"type": "http", "method": "GET", "path": "/", "query_string": b"",
                            "client": ("203.0.113.9", 1), "headers": [(b"x-replay-token", t.encode())]})

        async def _link_id(t):
            r = await db.fetchone("SELECT id FROM replay_links WHERE token_hash=?", security.sha256_hex(t))
            return r["id"] if r else None

        async def _open_count(lid):
            r = await db.fetchone("SELECT open_count FROM replay_links WHERE id=?", lid)
            return r["open_count"] if r else None

        async def _raw_plain(sid, uid):
            t = await _raw_link(sid, uid)            # `_raw_link` face linkuri mascate
            await db.execute("UPDATE replay_links SET redact=0 WHERE token_hash=?", security.sha256_hex(t))
            return t

        t_full = await _raw_plain(S_BIG, u1)
        replay.reset_limits()
        # fără gzip (middleware-ul ar scoate Content-Length): verificăm antetul pe care îl punem noi
        r = await anon.get("/api/replay/cast", headers={**_pub(t_full), "accept-encoding": "identity"})
        check("link valid → .cast-ul întreg, în bucăţi (Content-Length corect)",
              r.status_code == 200 and r.content == big_cast
              and r.headers.get("content-length") == str(len(big_cast)),
              (r.status_code, len(r.content), len(big_cast), r.headers.get("content-length"),
               r.headers.get("content-encoding")))

        # (a) revocat DUPĂ verificarea de la început, ÎNAINTE de antete → nimic trimis
        opens_before = (await db.fetchone("SELECT COUNT(*) AS c FROM replay_opens"))["c"]
        real_lookup = share_api._replay_lookup
        for path, redact in (("/api/replay/cast", 0), ("/api/replay/cast", 1), ("/api/replay/text", 0),
                             ("/api/replay/text", 1)):
            t = await _raw_link(S_BIG, u1)
            await db.execute("UPDATE replay_links SET redact=? WHERE token_hash=?", redact,
                             security.sha256_hex(t))
            lid = await _link_id(t)

            async def lookup_then_revoke(request, _lid=lid):
                row = await real_lookup(request)
                rr = await a.delete(f"/api/replay-links/{_lid}")
                assert rr.status_code == 200, rr.text
                return row
            share_api._replay_lookup = lookup_then_revoke
            try:
                replay.reset_limits()
                r = await anon.get(path, headers=_pub(t))
            finally:
                share_api._replay_lookup = real_lookup
            check(f"{path} redact={redact}: revocat între verificare şi antete → 404 link.invalid",
                  r.status_code == 404 and r.json().get("code") == "link.invalid"
                  and "linie 00001" not in r.text, "%s %s" % (r.status_code, r.text[:120]))
        check("…şi nicio deschidere contabilizată pe vreun link revocat",
              (await db.fetchone("SELECT COUNT(*) AS c FROM replay_opens"))["c"] == opens_before)

        # (a2) audit 3.9.1, L3: revocat ÎN TIMPUL auditului deschiderii → tot 404 (nu 200 + corp tăiat)
        real_opened = share_api._replay_opened
        for path in ("/api/replay/cast", "/api/replay/text"):
            t = await _raw_link(S_BIG, u1)
            lid = await _link_id(t)

            async def opened_then_revoke(request, row, what, _lid=lid):
                await real_opened(request, row, what)
                rr = await a.delete(f"/api/replay-links/{_lid}")
                assert rr.status_code == 200, rr.text
            share_api._replay_opened = opened_then_revoke
            try:
                replay.reset_limits()
                r = await anon.get(path, headers=_pub(t))
            finally:
                share_api._replay_opened = real_opened
            check(f"L3: {path}: revocat în timpul auditului → 404 link.invalid înainte de antete",
                  r.status_code == 404 and r.json().get("code") == "link.invalid", "%s %s" % (r.status_code, r.text[:80]))
        # (a3) L3: revocat în timpul citirii de pe disc → bucata citită nu mai pleacă
        import tempfile as _tf
        with _tf.NamedTemporaryFile(delete=False) as fh:
            fh.write(b"x" * 100)
        answers = iter([True, False])

        async def flip():
            return next(answers)
        gen = share_api._legacy_emit_file(flip, fh.name, 100)
        try:
            await gen.__anext__()
            leaked = True
        except txstore.Revoked:
            leaked = False
        finally:
            await gen.aclose()
            os.unlink(fh.name)
        check("L3: revocare în timpul citirii de pe disc → nicio bucată trimisă", leaked is False)

        # (a4) verificare finală 3.9.1, L2: revocat ÎN TIMPUL verificării dreptului emitentului (după ce
        # rândul a fost citit) → decizia se termină cu citirea îngustă a tokenului: 404, nimic trimis
        real_issuer = share_api._replay_issuer_ok
        for path in ("/api/replay/cast", "/api/replay/text"):
            t = await _raw_link(S_BIG, u1)
            lid = await _link_id(t)
            n_calls = []

            async def issuer_then_revoke(row, limits=None, _lid=lid):
                n_calls.append(1)
                ok_ = await real_issuer(row, limits)
                if len(n_calls) == 2:            # a doua decizie: cea de dinaintea antetelor
                    rr = await a.delete(f"/api/replay-links/{_lid}")
                    assert rr.status_code == 200, rr.text
                return ok_
            share_api._replay_issuer_ok = issuer_then_revoke
            try:
                replay.reset_limits()
                r = await anon.get(path, headers=_pub(t))
            finally:
                share_api._replay_issuer_ok = real_issuer
            check(f"L2: {path}: revocat în timpul verificării emitentului → 404, nicio bucată",
                  r.status_code == 404 and "linie 00001" not in r.text, "%s %s" % (r.status_code, r.text[:80]))

        # (a5) L2 la emitere: revocarea din timpul verificării emitentului, chiar înaintea unei bucăţi
        t = await _raw_link(S_BIG, u1)
        lid = await _link_id(t)
        req = _mkreq(t)
        replay.reset_limits()
        row5 = await share_api._replay_lookup(req)

        async def revoke_during_issuer(row, limits=None):
            await db.execute("DELETE FROM replay_links WHERE id=?", lid)    # „Revocă", acum
            return True
        share_api._replay_issuer_ok = revoke_during_issuer
        gen = share_api._legacy_emit(share_api._legacy_link_check(req, row5), b"y" * 100)
        try:
            await gen.__anext__()
            leaked = True
        except txstore.Revoked:
            leaked = False
        finally:
            share_api._replay_issuer_ok = real_issuer
            await gen.aclose()
        check("L2: revocare în timpul verificării emitentului, înaintea unei bucăţi → bucata nu pleacă",
              leaked is False)

        # (b) revocat ÎN MIJLOCUL fluxului → se opreşte la bucata următoare
        for route, redact in ((share_api.replay_cast, 0), (share_api.replay_cast, 1),
                              (share_api.replay_text, 0)):
            t = await _raw_link(S_BIG, u1)
            await db.execute("UPDATE replay_links SET redact=? WHERE token_hash=?", redact,
                             security.sha256_hex(t))
            lid = await _link_id(t)
            replay.reset_limits()
            resp = await route(_mkreq(t))
            it = resp.body_iterator
            first = await it.__anext__()
            second = await it.__anext__()
            rr = await a.delete(f"/api/replay-links/{lid}")
            try:
                await it.__anext__()
                stopped = False
            except txstore.Revoked:
                stopped = True
            finally:
                await it.aclose()
            name = "%s redact=%d" % (route.__name__, redact)
            check(f"{name}: revocat după 2 bucăţi → fluxul se opreşte la următoarea",
                  rr.status_code == 200 and stopped and len(first) == len(second) == txstore.STREAM_CHUNK,
                  (rr.status_code, stopped, len(first), len(second)))

        # (b') pe fişierul brut: după revocare nu se mai CITEŞTE nimic, nu doar nu se mai trimite
        t = await _raw_plain(S_BIG, u1)
        lid = await _link_id(t)
        replay.reset_limits()
        resp = await share_api.replay_cast(_mkreq(t))
        reads = []
        real_thread = share_api.asyncio.to_thread

        async def counting_thread(fn, *args, **kw):
            if getattr(fn, "__name__", "") == "read":
                reads.append(args)
            return await real_thread(fn, *args, **kw)
        share_api.asyncio.to_thread = counting_thread
        try:
            it = resp.body_iterator
            await it.__anext__()
            n_before = len(reads)
            await a.delete(f"/api/replay-links/{lid}")
            try:
                await it.__anext__()
            except txstore.Revoked:
                pass
            await it.aclose()
        finally:
            share_api.asyncio.to_thread = real_thread
        check(".cast brut: după revocare nicio citire în plus din fişier",
              n_before == 1 and len(reads) == 1, (n_before, len(reads)))

        # o schimbare de roluri care NU atinge dreptul emitentului → fluxul continuă
        t = await _raw_plain(S_BIG, u1)
        replay.reset_limits()
        resp = await share_api.replay_cast(_mkreq(t))
        it = resp.body_iterator
        got = [await it.__anext__()]
        authz.bump_epoch()
        async for piece in it:
            got.append(piece)
        check("bump de roluri fără efect asupra emitentului → fluxul se termină întreg",
              b"".join(got) == big_cast, len(b"".join(got)))

        # ── plafoanele ţin sub cereri SIMULTANE ──────────────────────────────────────────
        await db.execute("DELETE FROM replay_links")
        cap = replay.MAX_ACTIVE_PER_SESSION
        res = await asyncio.gather(*[a.post(f"/api/sessions/{S_OK}/replay-links", json={})
                                     for _ in range(cap + 8)])
        codes = sorted(x.status_code for x in res)
        n = (await db.fetchone("SELECT COUNT(*) AS c FROM replay_links WHERE sid=?", S_OK))["c"]
        check(f"{cap + 8} creări simultane → exact {cap} rânduri, restul 409 replay.tooMany",
              n == cap and codes.count(200) == cap
              and all(x.json().get("code") == "replay.tooMany" for x in res if x.status_code == 409)
              and codes.count(409) == 8, (n, codes))

    print(f"\n{ok}/{total} teste trecute")
    return ok == total


async def run():
    try:
        return await main()
    finally:
        await db.close()


if __name__ == "__main__":
    sys.exit(0 if asyncio.run(run()) else 1)
