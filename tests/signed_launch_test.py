"""Lansarea semnată („Open terminal" din Kolokat, docs/design/SIGNED-LAUNCH.md, INV-16).

Pe rutele REALE (POST /api/launch, /verify, /passkey-options, /link, /links), cu chei Ed25519
generate aici:
  * semnătura: cheie greşită sub acelaşi kid, kid necunoscut, confuzia de algoritm (`none`,
    HS256 cu cheia publică drept secret), `crit`, audienţă (şi ca listă), emitent, expirare,
    plafonul de 60 s, `host` lipsă, replay;
  * refuzul e UNIFORM (acelaşi cod şi text), motivul real doar în audit — şi pentru o identitate
    nelegată (fără bilet de legare, fără oracol);
  * D2 / M1: legarea porneşte DOAR din Settings (re-auth, refuzată Ownerului), cu un nonce legat de
    sesiunea web; lansatorul îl întoarce semnat (`act=link`). Alt browser/sesiune, alt cont, nonce
    expirat, refolosit sau inexistent → refuz; o identitate legată de alt cont → 409;
  * L1: o sesiune NOUĂ cere „Continuă" (bilet single-use) — niciun cookie înainte;
  * D1: Owner (@all, pe folder, rol custom de nivel Owner, promovat între paşi) şi cont dezactivat
    nu sunt lansaţi; WEBTERM_OIDC_SSO_ONLY refuză contul fără parolă locală;
  * regula 4: alt cont deja autentificat → 409 spus pe nume; acelaşi cont → nicio sesiune nouă;
  * D3: TOTP / passkey cerute când se creează sesiunea; codul greşit refuzat, cel bun intră;
  * regula 3: host inexistent şi host fără acces → acelaşi răspuns (`host_denied`);
  * oprită fără config; plafonul pe IP (429); garda cross-site; ştampila `launch`; sweep-ul jti.
"""
import base64
import json
import os
import secrets
import time
from urllib.parse import parse_qs, urlparse

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ISS = "https://kolokat.example"
LINK_URL = "https://kolokat.example/evershell/link"
KEY = Ed25519PrivateKey.generate()
KEY2 = Ed25519PrivateKey.generate()          # a doua cheie configurată (rotaţie)
ROGUE = Ed25519PrivateKey.generate()         # neconfigurată


def _pem(k) -> str:
    return k.public_key().public_bytes(serialization.Encoding.PEM,
                                       serialization.PublicFormat.SubjectPublicKeyInfo).decode()


os.environ["WEBTERM_LAUNCH_ISSUER"] = ISS
os.environ["WEBTERM_LAUNCH_PUBKEY"] = _pem(KEY) + _pem(KEY2)
os.environ["WEBTERM_LAUNCH_LINK_URL"] = LINK_URL

import rbac_util as U  # noqa: E402
from app import audit, authz, config, db, launch, security  # noqa: E402

check = U.Checker()
PW = "parolabuna1"
KID = launch.key_id(KEY.public_key())
KID2 = launch.key_id(KEY2.public_key())


def reset_limits():
    for d in (security._ip_fails, security._ip_locked, security._ip_fail_accts, security._in_flight):
        d.clear()
    security._global_fails.clear()


def assertion(sub="kol-ana", host="ext-1", key=KEY, kid=None, alg="EdDSA", headers=None, **over):
    now = int(time.time())
    claims = {"iss": ISS, "aud": config.PUBLIC_URL, "sub": sub, "email": sub + "@kolokat.example",
              "host": host, "act": "terminal", "jti": secrets.token_hex(16), "iat": now, "exp": now + 50}
    claims.update(over)
    for k in [k for k, v in claims.items() if v is None]:
        del claims[k]
    return jwt.encode(claims, key, algorithm=alg, headers=dict({"kid": kid or KID}, **(headers or {})))


def link_assertion(nonce, sub="kol-ana"):
    return assertion(sub=sub, host=None, act="link", link_nonce=nonce)


async def post_launch(token, client=None):
    c = client or U.client()
    r = await c.post("/api/launch", json={"a": token})
    if client is None:
        await c.aclose()
    return r


async def full_launch(token):
    """POST /api/launch şi, la ecranul „Continuă", omul apasă Continuă. (client, răspuns final)."""
    c = U.client()
    r = await c.post("/api/launch", json={"a": token})
    if r.status_code == 200 and r.json().get("confirm"):
        r = await c.post("/api/launch/verify", json={"ticket": r.json()["ticket"], "proceed": True})
    return c, r


def is_invalid(r) -> bool:
    return (r.status_code == 401 and U.code(r) == "launch.invalid"
            and r.json().get("detail") == "this launch link is no longer valid; sign in to EverShell"
            and security.COOKIE_NAME not in r.cookies)


async def last_audit(path="/api/launch", status=None):
    row = await db.fetchone("SELECT actor, status, detail FROM audit_log WHERE path=?"
                            + (" AND status=%d" % status if status else "") + " ORDER BY id DESC LIMIT 1", path)
    return dict(row) if row else {}


async def nsessions(uid) -> int:
    return (await db.fetchone("SELECT COUNT(*) AS n FROM web_sessions WHERE user_id=?", uid))["n"]


async def link_row(uid, sub):
    await db.execute("INSERT INTO launch_links(iss, sub, user_id, email, created) VALUES(?,?,?,?,?)",
                     ISS, sub, uid, "", time.time())


async def start_link(client, pw=PW):
    r = await client.post("/api/launch/link", json={"current_password": pw})
    if r.status_code != 200:
        return r, None
    q = parse_qs(urlparse(r.json()["redirect"]).query)
    return r, q["nonce"][0]


def seg(d) -> str:
    return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()


def none_token(sub="kol-ana") -> str:
    now = int(time.time())
    return seg({"alg": "none", "kid": KID}) + "." + seg(
        {"iss": ISS, "aud": config.PUBLIC_URL, "sub": sub, "host": "ext-1", "jti": secrets.token_hex(16),
         "iat": now, "exp": now + 50}) + ".x"


def hs256_with_pubkey(sub="kol-ana") -> str:
    # confuzia clasică: semnătură HMAC cu textul cheii publice drept secret (PyJWT refuză să
    # semneze HS256 cu un PEM, deci construim JWS-ul de mână)
    import hashlib
    import hmac
    now = int(time.time())
    head = seg({"alg": "HS256", "kid": KID}) + "." + seg(
        {"iss": ISS, "aud": config.PUBLIC_URL, "sub": sub, "host": "ext-1", "jti": secrets.token_hex(16),
         "iat": now, "exp": now + 50})
    sig = hmac.new(_pem(KEY).encode(), head.encode(), hashlib.sha256).digest()
    return head + "." + base64.urlsafe_b64encode(sig).rstrip(b"=").decode()


async def main():
    await U.boot()
    owner = await U.owner_client()
    h1 = await U.add_host(owner, "web-1", folder="prod")
    h2 = await U.add_host(owner, "db-1", folder="lab")
    await db.execute("UPDATE hosts SET external_id='ext-1' WHERE id=?", h1)
    await db.execute("UPDATE hosts SET external_id='ext-2' WHERE id=?", h2)
    ana = await U.add_user("ana@x.co", PW, bindings=[("operator", "folder", "prod")])
    dan = await U.add_user("dan@x.co", PW, bindings=[("operator", "all", "")])

    # ── oprită fără config ─────────────────────────────────────────────────────────────────────
    saved = config.LAUNCH_ISSUER
    config.LAUNCH_ISSUER = ""
    check("fără WEBTERM_LAUNCH_ISSUER: oprită, acelaşi 401 uniform", is_invalid(await post_launch(assertion())))
    config.LAUNCH_ISSUER = saved
    check("două chei PEM în config = două chei de încredere", set(launch.keys()) == {KID, KID2})

    # ── garda cross-site (auth entry) ───────────────────────────────────────────────────────────
    c = U.client(headers={"origin": "https://evil.example"})
    r = await c.post("/api/launch", json={"a": assertion()})
    await c.aclose()
    check("Origin străin → 403 auth.crossSite", r.status_code == 403 and U.code(r) == "auth.crossSite", r.text[:120])
    c = U.client()
    r = await c.post("/api/launch", content=b'{"a":"x"}', headers={"content-type": "text/plain"})
    await c.aclose()
    check("corp text/plain → 415 auth.jsonRequired", r.status_code == 415, r.text[:120])

    # ── D2: identitate nelegată = refuz uniform, fără bilet ─────────────────────────────────────
    reset_limits()
    r = await post_launch(assertion())
    check("identitate nelegată → refuz uniform (fără bilet, fără oracol)", is_invalid(r) and "ticket" not in r.text,
          r.text[:200])
    a = await last_audit()
    check("…motivul real în audit", "not linked" in a.get("detail", ""), repr(a))

    # ── M1: legarea porneşte din Settings, nonce legat de sesiune ─────────────────────────────
    ac = await U.login("ana@x.co")
    r, _ = await start_link(ac, pw="gresita")
    check("pornirea legării cu parolă greşită → 401 auth.wrongPassword",
          r.status_code == 401 and U.code(r) == "auth.wrongPassword", r.text[:120])
    r, _ = await start_link(owner, pw=U.OWNER_PW)
    check("D1: Ownerul nu poate porni legarea → 403 launch.ownerRefused",
          r.status_code == 403 and U.code(r) == "launch.ownerRefused", r.text[:120])
    r, nonce = await start_link(ac)
    red = r.json().get("redirect", "")
    check("pornire cu re-auth → redirect la WEBTERM_LAUNCH_LINK_URL cu nonce + aud",
          red.startswith(LINK_URL + "?") and nonce and parse_qs(urlparse(red).query)["aud"] == [config.PUBLIC_URL],
          r.text[:200])
    # aceeaşi persoană, ALT browser (altă sesiune a aceluiaşi cont) → refuz, nonce consumat
    ac2 = await U.login("ana@x.co")
    reset_limits()
    r = await post_launch(link_assertion(nonce), client=ac2)
    check("nonce legat de sesiune: altă sesiune a aceluiaşi cont → refuz uniform", is_invalid(r), r.text[:160])
    check("…nicio legătură scrisă", await launch.linked_account(ISS, "kol-ana") is None)
    r = await post_launch(link_assertion(nonce), client=ac)
    check("…şi nonce-ul e consumat de încercarea greşită", is_invalid(r), r.text[:160])
    # phishing: victima (dan, autentificat) primeşte link-ul de legare al atacatorului
    reset_limits()
    _, nonce = await start_link(ac)
    dc = await U.login("dan@x.co")
    r = await post_launch(link_assertion(nonce, sub="kol-attacker"), client=dc)
    check("nonce al altui cont/sesiuni (phishing) → refuz, nimic legat",
          is_invalid(r) and await launch.linked_account(ISS, "kol-attacker") is None, r.text[:160])
    reset_limits()
    r = await post_launch(link_assertion("n" * 40), client=ac)
    check("link_nonce inexistent → refuz", is_invalid(r), r.text[:160])
    r = await post_launch(assertion(act="link", host=None), client=ac)
    check("act=link fără link_nonce → refuz", is_invalid(r), r.text[:160])
    r = await post_launch(assertion(link_nonce="n" * 40), client=ac)
    check("link_nonce pe o lansare obişnuită → refuz", is_invalid(r), r.text[:160])
    _, nonce = await start_link(ac)
    for e in launch._link_nonces.values():
        e["exp"] = time.time() - 1
    r = await post_launch(link_assertion(nonce), client=ac)
    check("nonce expirat → refuz", is_invalid(r), r.text[:160])
    reset_limits()
    r = await post_launch(link_assertion(nonce), client=U.client())
    check("fără sesiune → refuz", is_invalid(r), r.text[:160])
    # calea bună
    reset_limits()
    _, nonce = await start_link(ac)
    r = await post_launch(link_assertion(nonce), client=ac)
    check("legare în sesiunea care a pornit-o → ok + linked", r.status_code == 200 and r.json().get("linked") is True,
          r.text[:200])
    lk = await launch.linked_account(ISS, "kol-ana")
    check("legătura există, pe contul autentificat", lk is not None and lk["id"] == ana)
    a = await last_audit()
    check("audit: legarea e scrisă cu emitentul şi subiectul",
          "identity linked" in a.get("detail", "") and "kol-ana" in a.get("detail", ""), repr(a))
    r = await post_launch(link_assertion(nonce), client=ac)
    check("nonce refolosit → refuz", is_invalid(r), r.text[:160])
    # aceeaşi identitate, legată de alt cont → 409
    reset_limits()
    _, nonce = await start_link(dc)
    r = await post_launch(link_assertion(nonce, sub="kol-ana"), client=dc)
    check("identitate legată de alt cont → 409 launch.alreadyLinked",
          r.status_code == 409 and U.code(r) == "launch.alreadyLinked", r.text[:120])
    r = await dc.get("/api/launch/links")
    check("GET /api/launch/links: enabled, can_link, doar ale lui (niciuna)",
          r.json() == {"enabled": True, "can_link": True, "links": []}, r.text)
    config.LAUNCH_LINK_URL = ""
    r, _ = await start_link(ac)
    check("fără WEBTERM_LAUNCH_LINK_URL: legarea refuzată (404 launch.linkUnavailable)",
          r.status_code == 404 and U.code(r) == "launch.linkUnavailable", r.text[:120])
    check("…şi can_link=false", (await ac.get("/api/launch/links")).json()["can_link"] is False)
    config.LAUNCH_LINK_URL = LINK_URL

    # ── lansare reuşită, cu ecranul „Continuă" (L1) ──────────────────────────────────────────────
    reset_limits()
    before = await nsessions(ana)
    c = U.client()
    r = await c.post("/api/launch", json={"a": assertion()})
    j = r.json()
    check("L1: sesiune nouă → ecran Continuă cu contul şi emitentul, fără cookie",
          j.get("confirm") is True and j.get("account") == "ana@x.co" and j.get("issuer") == ISS
          and security.COOKIE_NAME not in r.cookies and await nsessions(ana) == before, r.text[:200])
    r0 = await c.post("/api/launch/verify", json={"ticket": j["ticket"]})
    check("…verify fără Continuă → refuz", is_invalid(r0), r0.text[:120])
    r0 = await c.post("/api/launch/verify", json={"ticket": j["ticket"], "proceed": True})
    check("…iar refuzul a consumat biletul (single-use şi pe refuz)", is_invalid(r0), r0.text[:120])
    reset_limits()
    r = await c.post("/api/launch", json={"a": assertion()})
    j = r.json()
    r = await c.post("/api/launch/verify", json={"ticket": j["ticket"], "proceed": True})
    check("Continuă → cookie + next = lansatorul hostului",
          r.status_code == 200 and r.json().get("next") == "#/new/%d" % h1 and security.COOKIE_NAME in r.cookies,
          r.text[:200])
    r = await c.post("/api/launch/verify", json={"ticket": j["ticket"], "proceed": True})
    check("biletul Continuă e single-use", is_invalid(r), r.text[:120])
    await c.aclose()
    check("…o sesiune web nouă", await nsessions(ana) == before + 1)
    st = await db.fetchone("SELECT last_login_method FROM users WHERE id=?", ana)
    check("ştampila ultimei autentificări = launch", st["last_login_method"] == "launch", repr(dict(st)))
    a = await last_audit("/api/launch/verify", status=200)
    check("audit: „signed in by launch from <iss> for <sub>, host <name>”",
          a.get("actor") == "ana@x.co" and "signed in by launch from %s for kol-ana, host web-1" % ISS in a.get("detail", ""),
          repr(a))
    c, r = await full_launch(assertion(key=KEY2, kid=KID2))
    await c.aclose()
    check("rotaţie: aserţiune semnată cu a doua cheie (kid-ul ei) trece", r.json().get("ok") is True, r.text[:120])

    # ── regula 3: host ────────────────────────────────────────────────────────────────────────────
    c1, r1 = await full_launch(assertion(host="ext-2"))        # există, dar ana n-are acces (lab)
    c2, r2 = await full_launch(assertion(host="ext-nope"))     # nu există
    await c1.aclose()
    await c2.aclose()
    check("host fără acces şi host inexistent: acelaşi răspuns (host_denied, fără id)",
          r1.json() == r2.json() == {"ok": True, "next": "", "host_denied": True}, "%s | %s" % (r1.text, r2.text))

    # ── regula 4: sesiune existentă ─────────────────────────────────────────────────────────────
    n0 = await nsessions(ana)
    r = await post_launch(assertion(), client=ac)
    check("acelaşi cont deja autentificat: navighează, nicio sesiune nouă, fără ecran",
          r.json().get("ok") is True and await nsessions(ana) == n0 and security.COOKIE_NAME not in r.cookies,
          r.text[:160])
    r = await post_launch(assertion(), client=dc)
    check("alt cont autentificat în browser → 409 launch.otherAccount",
          r.status_code == 409 and U.code(r) == "launch.otherAccount" and await nsessions(ana) == n0, r.text[:160])

    # ── semnătură, algoritm, claim-uri — toate acelaşi refuz uniform ─────────────────────────────
    cases = [
        ("cheie neconfigurată sub kid-ul bun (semnătură greşită)", assertion(key=ROGUE)),
        ("kid necunoscut", assertion(key=ROGUE, kid=launch.key_id(ROGUE.public_key()))),
        ("alg none", none_token()),
        ("HS256 cu cheia publică drept secret", hs256_with_pubkey()),
        ("antet crit", assertion(headers={"crit": ["exp"]})),
        ("audienţă greşită", assertion(aud="https://other.example")),
        ("audienţă ca listă fără noi", assertion(aud=["https://other.example"])),
        ("emitent greşit", assertion(iss="https://evil.example")),
        ("expirată (dincolo de toleranţa de 30 s)",
         assertion(iat=int(time.time()) - 120, exp=int(time.time()) - 70)),
        ("durată de viaţă > 60 s", assertion(exp=int(time.time()) + 61)),
        ("emisă în viitor", assertion(iat=int(time.time()) + 120, exp=int(time.time()) + 150)),
        ("fără jti", assertion(jti=None)),
        ("fără host", assertion(host=None)),
        ("acţiune necunoscută", assertion(act="files")),
        ("gunoi", "not-a-jws"),
    ]
    for name, tok in cases:
        reset_limits()
        r = await post_launch(tok)
        check("refuz uniform: " + name, is_invalid(r), "%s %s" % (r.status_code, r.text[:120]))
    reset_limits()
    r = await post_launch(assertion(aud=[config.PUBLIC_URL, "https://other.example"]))
    check("aud ca listă (chiar dacă ne conţine) → refuz uniform", is_invalid(r), "%s %s" % (r.status_code, r.text[:120]))
    reset_limits()
    r = await post_launch(assertion(aud=[config.PUBLIC_URL]))
    check("aud ca listă cu un singur element → refuz uniform", is_invalid(r), "%s %s" % (r.status_code, r.text[:120]))
    reset_limits()
    tok = assertion()
    first = await post_launch(tok)
    again = await post_launch(tok)
    check("replay: al doilea POST al aceleiaşi aserţiuni refuzat", first.json().get("confirm") is True and is_invalid(again),
          again.text[:120])
    check("jti-ul e în launch_jti", await db.fetchone("SELECT 1 FROM launch_jti WHERE jti=?",
                                                       jwt.decode(tok, options={"verify_signature": False})["jti"]) is not None)
    r = await U.client().post("/api/launch", content=b'{"a":"' + b"A" * 20000 + b'"}',
                              headers={"content-type": "application/json"})
    check("corp supradimensionat → 413", r.status_code == 413, str(r.status_code))

    # ── D1: Owner, cont dezactivat, SSO-only ─────────────────────────────────────────────────────
    reset_limits()
    owner_id = (await db.fetchone("SELECT id FROM users WHERE email=?", U.OWNER_EMAIL))["id"]
    await link_row(owner_id, "kol-owner")
    n0 = await nsessions(owner_id)
    r = await post_launch(assertion(sub="kol-owner"))
    check("D1: un Owner legat (direct în DB) nu e lansat — refuz uniform", is_invalid(r) and await nsessions(owner_id) == n0,
          r.text[:120])
    a = await last_audit()
    check("…motivul real e în audit", a.get("actor") == U.OWNER_EMAIL and "Owner" in a.get("detail", "")
          and a.get("status") == 401, repr(a))
    fo = await U.add_user("fo@x.co", PW, bindings=[("owner", "folder", "lab")])
    await link_row(fo, "kol-fo")
    check("D1: Owner pe un folder → tot refuzat", is_invalid(await post_launch(assertion(sub="kol-fo"))))
    reset_limits()
    now = time.time()
    rid = await db.execute("INSERT INTO roles(key, name, perms, builtin, created, updated) VALUES(NULL,?,?,0,?,?)",
                           "Almost owner", json.dumps(["host.view", "backups.manage"]), now, now)
    co = await U.add_user("co@x.co", PW)
    await db.execute("INSERT INTO role_bindings(user_id, role_id, scope_kind, scope_value, source, created)"
                     " VALUES(?,?,'all','','manual',?)", co, rid, now)
    authz.bump_epoch()
    await link_row(co, "kol-co")
    check("D1: rol custom de nivel Owner @all → refuzat", is_invalid(await post_launch(assertion(sub="kol-co"))))
    reset_limits()
    await db.execute("UPDATE users SET disabled=1 WHERE id=?", dan)
    await link_row(dan, "kol-dan")
    r = await post_launch(assertion(sub="kol-dan"))
    check("cont dezactivat → refuz uniform", is_invalid(r), r.text[:120])
    a = await last_audit()
    check("…motivul real în audit (disabled)", "disabled" in a.get("detail", ""), repr(a))
    await db.execute("UPDATE users SET disabled=0 WHERE id=?", dan)
    reset_limits()
    so = await U.add_user("so@x.co", PW, bindings=[("operator", "all", "")])
    await db.execute("UPDATE users SET local_password=0 WHERE id=?", so)
    await link_row(so, "kol-so")
    config.OIDC_SSO_ONLY = True
    try:
        check("WEBTERM_OIDC_SSO_ONLY + cont fără parolă locală → refuz",
              is_invalid(await post_launch(assertion(sub="kol-so"))))
    finally:
        config.OIDC_SSO_ONLY = False
    # promovat Owner între lansare şi Continuă
    reset_limits()
    pr = await U.add_user("pr@x.co", PW, bindings=[("operator", "all", "")])
    await link_row(pr, "kol-pr")
    j = (await post_launch(assertion(sub="kol-pr"))).json()
    await U.bind(pr, "owner")
    c = U.client()
    r = await c.post("/api/launch/verify", json={"ticket": j.get("ticket", ""), "proceed": True})
    await c.aclose()
    check("promovat Owner între lansare şi Continuă → refuz, fără sesiune",
          j.get("confirm") is True and is_invalid(r) and await nsessions(pr) == 0, r.text[:120])

    # ── D3: TOTP ────────────────────────────────────────────────────────────────────────────────
    reset_limits()
    tom = await U.add_user("tom@x.co", PW, bindings=[("operator", "all", "")])
    await db.execute("UPDATE users SET totp_enabled=1 WHERE id=?", tom)
    await link_row(tom, "kol-tom")
    r = await post_launch(assertion(sub="kol-tom", host="ext-2"))
    j = r.json()
    check("D3: cont cu TOTP → second_factor + contul, fără cookie",
          j.get("second_factor") == {"totp": True, "passkey": False} and j.get("ticket")
          and j.get("account") == "tom@x.co" and security.COOKIE_NAME not in r.cookies, r.text[:200])
    orig = security.verify_second_factor

    async def fake_factor(user, code):
        return code == "123456"
    security.verify_second_factor = fake_factor
    try:
        c = U.client()
        r = await c.post("/api/launch/verify", json={"ticket": j["ticket"], "proceed": True})
        check("biletul de factor nu se deschide cu „Continuă”", r.status_code == 401
              and security.COOKIE_NAME not in r.cookies, r.text[:120])
        r = await c.post("/api/launch/verify", json={"ticket": j["ticket"], "totp_code": "000000"})
        check("cod greşit → 401 auth.bad2fa, fără cookie", r.status_code == 401 and U.code(r) == "auth.bad2fa"
              and security.COOKIE_NAME not in r.cookies, r.text[:120])
        r = await c.post("/api/launch/verify", json={"ticket": j["ticket"], "totp_code": "123456"})
        check("cod bun → sesiune + next", r.status_code == 200 and r.json().get("next") == "#/new/%d" % h2
              and security.COOKIE_NAME in r.cookies, r.text[:200])
        r = await c.post("/api/launch/verify", json={"ticket": j["ticket"], "totp_code": "123456"})
        check("biletul de factor e single-use", is_invalid(r), r.text[:120])
        await c.aclose()
        reset_limits()
        tk = (await post_launch(assertion(sub="kol-tom"))).json()["ticket"]
        c = U.client()
        for _ in range(launch.FACTOR_MAX_TRIES):
            reset_limits()
            await c.post("/api/launch/verify", json={"ticket": tk, "totp_code": "999999"})
        reset_limits()
        r = await c.post("/api/launch/verify", json={"ticket": tk, "totp_code": "123456"})
        check("după %d coduri greşite biletul nu mai există" % launch.FACTOR_MAX_TRIES, is_invalid(r), r.text[:120])
        await c.aclose()
        reset_limits()
        tk = (await post_launch(assertion(sub="kol-tom"))).json()["ticket"]
        await db.execute("DELETE FROM launch_links WHERE sub='kol-tom'")
        c = U.client()
        r = await c.post("/api/launch/verify", json={"ticket": tk, "totp_code": "123456"})
        check("legătura scoasă între paşi → refuz uniform la /verify", is_invalid(r), r.text[:120])
        await c.aclose()
    finally:
        security.verify_second_factor = orig

    # ── D3: passkey ─────────────────────────────────────────────────────────────────────────────
    reset_limits()
    pk = await U.add_user("pk@x.co", PW, bindings=[("operator", "all", "")])
    await db.execute("INSERT INTO webauthn_credentials(user_id, credential_id, public_key, sign_count, name, created)"
                     " VALUES(?,?,?,0,'k',?)", pk, b"cred-pk", b"pk", time.time())
    await link_row(pk, "kol-pk")
    j = (await post_launch(assertion(sub="kol-pk"))).json()
    check("D3: cont cu passkey → second_factor.passkey", j.get("second_factor") == {"totp": False, "passkey": True}, repr(j))
    c = U.client()
    r = await c.post("/api/launch/passkey-options", json={"ticket": j["ticket"]})
    check("passkey-options pe bilet → challenge", r.status_code == 200 and r.json().get("challenge"), r.text[:160])
    r0 = await c.post("/api/launch/passkey-options", json={"ticket": "x" * 40})
    check("passkey-options fără bilet valid → refuz uniform", is_invalid(r0), r0.text[:120])

    class _V:
        new_sign_count = 7
    orig_v = launch.verify_authentication_response
    raw = base64.urlsafe_b64encode(b"cred-pk").rstrip(b"=").decode()
    try:
        launch.verify_authentication_response = lambda **kw: (_ for _ in ()).throw(ValueError("bad"))
        r = await c.post("/api/launch/verify", json={"ticket": j["ticket"], "credential": {"rawId": raw, "id": raw}})
        check("passkey respins → 401 passkey.authFailed", r.status_code == 401 and U.code(r) == "passkey.authFailed", r.text[:120])
        await c.post("/api/launch/passkey-options", json={"ticket": j["ticket"]})
        other = base64.urlsafe_b64encode(b"cred-of-someone-else").rstrip(b"=").decode()
        launch.verify_authentication_response = lambda **kw: _V()
        r = await c.post("/api/launch/verify", json={"ticket": j["ticket"], "credential": {"rawId": other, "id": other}})
        check("passkey al altui cont → refuzat", r.status_code == 401, r.text[:120])
        await c.post("/api/launch/passkey-options", json={"ticket": j["ticket"]})
        r = await c.post("/api/launch/verify", json={"ticket": j["ticket"], "credential": {"rawId": raw, "id": raw}})
        check("passkey bun → sesiune", r.status_code == 200 and security.COOKIE_NAME in r.cookies, r.text[:160])
        sc = await db.fetchone("SELECT sign_count FROM webauthn_credentials WHERE user_id=?", pk)
        check("…sign_count actualizat", sc["sign_count"] == 7)
    finally:
        launch.verify_authentication_response = orig_v
    await c.aclose()

    # ── legăturile proprii ───────────────────────────────────────────────────────────────────────
    r = await ac.get("/api/launch/links")
    links = r.json()["links"]
    check("GET /api/launch/links: legătura proprie", len(links) == 1 and links[0]["subject"] == "kol-ana"
          and links[0]["issuer"] == ISS, r.text[:200])
    r = await dc.delete("/api/launch/links/%d" % links[0]["id"])
    check("altcineva nu poate scoate legătura → 404", r.status_code == 404, r.text[:120])
    r = await ac.delete("/api/launch/links/%d" % links[0]["id"])
    check("scoaterea propriei legături → 200", r.status_code == 200 and await launch.linked_account(ISS, "kol-ana") is None)
    a = await last_audit("/api/launch/links/%d" % links[0]["id"])
    check("…auditată", "unlinked" in a.get("detail", ""), repr(a))
    reset_limits()
    check("după scoatere, lansarea e refuzată uniform", is_invalid(await post_launch(assertion())))

    # ── sweep jti ──────────────────────────────────────────────────────────────────────────────
    await db.execute("INSERT INTO launch_jti(jti, exp) VALUES('old-jti-0000000000', ?)", time.time() - 3600)
    n = await launch.sweep_jti()
    check("sweep-ul şterge jti-urile expirate",
          n >= 1 and await db.fetchone("SELECT 1 FROM launch_jti WHERE jti='old-jti-0000000000'") is None)

    # ── plafonul pe IP (ultimul: lasă IP-ul blocat) ─────────────────────────────────────────────
    reset_limits()
    codes = []
    for _ in range(8):
        codes.append((await post_launch(assertion(key=ROGUE))).status_code)
    check("plafonul de login pe IP: după câteva eşecuri → 429", 429 in codes and codes[0] == 401, str(codes))
    r = await post_launch(assertion())
    check("…şi o aserţiune bună de pe acelaşi IP aşteaptă (429)", r.status_code == 429, r.text[:120])
    await audit.flush_suppressed()

    for cl in (owner, ac, ac2, dc):
        await cl.aclose()
    await db.close()
    return check.summary()


if __name__ == "__main__":
    import asyncio
    raise SystemExit(0 if asyncio.run(main()) else 1)
