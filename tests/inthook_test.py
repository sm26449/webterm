"""Webhook-ul de integrare (`inthook.py`): evenimente despre hosturi către un control plane extern.

De ce există fişierul: receptorul (Kolokat) ia decizii pe aceste evenimente, deci trei lucruri
trebuie să fie adevărate, nu doar probabile:

  1. semnătura acoperă timestamp-ul ŞI corpul exact trimis (altfel o captură veche trece ca nouă);
  2. pleacă doar despre hosturile cu `external_id` — numele unui host adăugat de mână nu iese;
  3. un receptor căzut nu pierde evenimentul la prima eroare şi nu blochează gateway-ul.
"""
import asyncio
import hashlib
import hmac
import http.server
import json
import os
import sys
import tempfile
import threading
import time

os.environ["WEBTERM_DATA_DIR"] = tempfile.mkdtemp()
os.environ["WEBTERM_SETUP_TOKEN"] = "test-setup"
os.environ["WEBTERM_PUBLIC_URL"] = "http://localhost:8000"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "gateway"))

import httpx  # noqa: E402
from app import api, config, core, db, email_alerts, inthook, security, tokenexpiry  # noqa: E402

_ORIGIN = {"origin": os.environ["WEBTERM_PUBLIC_URL"]}
from app import main as app_main  # noqa: E402
from app.main import app  # noqa: E402

ok = 0
total = 0
PW = "parolabuna1"
SECRET = "s3cret-de-test"


def check(name, cond, detail=""):
    global ok, total
    total += 1
    ok += 1 if cond else 0
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + ("" if cond else f"  --  {detail}"))


received = []
fail_first = {"n": 0}


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length") or 0))
        if self.path == "/redir":
            self.send_response(302); self.send_header("Location", "/hook"); self.end_headers()
            return
        if fail_first["n"] > 0:
            fail_first["n"] -= 1
            self.send_response(500); self.end_headers()
            return
        received.append((dict(self.headers), body))
        self.send_response(204); self.end_headers()

    def log_message(self, *a):
        pass


def evs(prefix=""):
    """Evenimentele primite, decodate, filtrate după prefixul tipului (3.13: pe lângă `host.*` pleacă
    şi `security.*` — de ex. login-ul de la /api/setup — iar verificările vechi numără doar hosturi)."""
    return [json.loads(b) for _, b in received if json.loads(b)["type"].startswith(prefix)]


async def drain(n, timeout=10.0, prefix=""):
    end = time.time() + timeout
    while len(evs(prefix)) < n and time.time() < end:
        await asyncio.sleep(0.05)


async def wait_for(pred, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        got = [e for e in evs() if pred(e)]
        if got:
            return got
        await asyncio.sleep(0.05)
    return []


async def main():
    config.ensure_dirs()
    security.init_crypto(config.load_secret())
    await db.connect()
    await api.init_setup_token()
    host = {"id": 7, "external_id": "kolokat:host/7", "name": "web-7", "folder": "kolokat/x"}

    # ── neconfigurat: nimic ──────────────────────────────────────────────────────────────────
    config.INTEGRATION_WEBHOOK_URL = config.INTEGRATION_WEBHOOK_SECRET = ""
    check("fără URL şi secret nu pleacă nimic", inthook.emit("host.online", host) is False and not inthook._queue)
    config.INTEGRATION_WEBHOOK_URL = "http://127.0.0.1:9/x"
    check("doar URL, fără secret: tot nimic (nu trimitem nesemnat)", inthook.emit("host.online", host) is False)

    # ── 1. semnătura ─────────────────────────────────────────────────────────────────────────
    want = "sha256=" + hmac.new(b"k", b"1700000000." + b'{"a":1}', hashlib.sha256).hexdigest()
    check("semnătura = HMAC-SHA256(secret, ts + '.' + corp)", inthook.sign("k", "1700000000", b'{"a":1}') == want)
    check("alt timestamp → altă semnătură", inthook.sign("k", "1700000001", b'{"a":1}') != want)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    config.INTEGRATION_WEBHOOK_URL = "http://127.0.0.1:%d/hook" % srv.server_address[1]
    config.INTEGRATION_WEBHOOK_SECRET = SECRET
    # poarta de reţea a webhook-urilor refuză adresele locale; aici receptorul de test E local
    import urllib.request
    real_inthook_opener = inthook._opener

    def plain_opener():         # ca `inthook._opener`, fără poarta de reţea: tot fără redirecturi
        od = urllib.request.OpenerDirector()
        for h in (urllib.request.UnknownHandler(), urllib.request.HTTPHandler(),
                  urllib.request.HTTPDefaultErrorHandler(), urllib.request.HTTPErrorProcessor()):
            od.add_handler(h)
        return od
    check("opener-ul real nu are handler de redirect", not any(
        isinstance(h, urllib.request.HTTPRedirectHandler) for h in real_inthook_opener().handlers))
    inthook._opener = plain_opener
    inthook.ATTEMPT_DELAYS = (0.0, 0.05, 0.05)

    check("eveniment necunoscut refuzat", inthook.emit("host.pwned", host) is False)
    check("host fără id extern: nu pleacă", inthook.emit("host.online", dict(host, external_id=None)) is False)
    check("eveniment pus în coadă", inthook.emit("host.online", host) is True)
    await drain(1)
    check("livrat", len(received) == 1, repr(len(received)))
    if received:
        h, body = received[0]
        h = {k.lower(): v for k, v in h.items()}
        ev = json.loads(body)
        check("semnătura din antet se verifică pe corpul primit",
              hmac.compare_digest(h["x-evershell-signature"], inthook.sign(SECRET, h["x-evershell-timestamp"], body)))
        check("antete: tip, id de livrare", h["x-evershell-event"] == "host.online"
              and h["x-evershell-delivery"] == ev["id"], repr(h))
        check("payload: tip, timp, host cu id extern", ev["type"] == "host.online" and abs(ev["ts"] - time.time()) < 60
              and ev["host"] == host, repr(ev))
        check("payload fără altceva (niciun secret)", set(ev) == {"id", "type", "ts", "host"}
              and set(ev["host"]) == {"id", "external_id", "name", "folder"})

    # ── 3. reîncercare ───────────────────────────────────────────────────────────────────────
    received.clear(); fail_first["n"] = 2
    inthook.emit("host.offline", host)
    await drain(1)
    check("receptor care răspunde 500 de două ori: a treia încercare livrează", len(received) == 1
          and json.loads(received[0][1])["type"] == "host.offline", repr(len(received)))
    first_id = json.loads(received[0][1])["id"] if received else ""
    received.clear(); fail_first["n"] = 99
    failed0 = inthook.stats["failed"]
    inthook.emit("host.online", host)
    for _ in range(100):
        if inthook.stats["failed"] > failed0:
            break
        await asyncio.sleep(0.05)
    check("după ultima încercare evenimentul e abandonat şi numărat", inthook.stats["failed"] == failed0 + 1
          and not received, repr(inthook.stats))
    fail_first["n"] = 0
    # un 302 nu e o livrare: urmat ca GET fără corp, ar fi părut „trimis" fără să ajungă nicăieri
    hook_url = config.INTEGRATION_WEBHOOK_URL
    config.INTEGRATION_WEBHOOK_URL = hook_url.replace("/hook", "/redir")
    failed0 = inthook.stats["failed"]
    inthook.emit("host.online", host)
    for _ in range(100):
        if inthook.stats["failed"] > failed0:
            break
        await asyncio.sleep(0.05)
    check("răspuns 302: neurmat, numărat ca eşec", inthook.stats["failed"] == failed0 + 1 and not received,
          repr((inthook.stats, len(received))))
    config.INTEGRATION_WEBHOOK_URL = hook_url
    inthook.emit("host.online", host)
    await drain(1)
    check("coada merge mai departe după un abandon", len(received) == 1
          and json.loads(received[0][1])["id"] != first_id)

    # coada e mărginită
    received.clear()
    old_max, inthook.QUEUE_MAX = inthook.QUEUE_MAX, 3
    dropped0 = inthook.stats["dropped"]
    real_ensure, inthook._ensure_worker = inthook._ensure_worker, lambda: None
    for i in range(5):
        inthook.emit("host.online", dict(host, id=100 + i))
    check("coada plină: cel mai vechi cade, numărat", len(inthook._queue) == 3
          and inthook.stats["dropped"] == dropped0 + 2 and inthook._queue[0]["host"]["id"] == 102)
    inthook._queue.clear(); inthook.QUEUE_MAX = old_max; inthook._ensure_worker = real_ensure

    # ── trecerile online/offline ─────────────────────────────────────────────────────────────
    inthook._state.clear()
    inthook.observe_host(host, True)
    await asyncio.sleep(0.2)
    check("prima observaţie după pornire: fără eveniment", not received)
    inthook.observe_host(host, True)
    inthook.observe_host(host, False)
    inthook.observe_host(host, False)
    inthook.observe_host(host, True)
    await drain(2)
    check("doar trecerile: offline, apoi online", [json.loads(b)["type"] for _, b in received]
          == ["host.offline", "host.online"], repr([json.loads(b)["type"] for _, b in received]))

    # ── cap la cap: înrolare prin API → host.enrolled; ştergere → host.retired ───────────────
    received.clear()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t", timeout=30, headers=_ORIGIN) as c:
        await c.post("/api/setup", json={"email": "a@b.co", "password": PW, "setup_token": "test-setup"})
        tok = (await c.post("/api/tokens", json={"name": "k", "scopes": ["enroll", "hosts"], "enroll_root": "kolokat",
                                                 "current_password": PW})).json()["token"]
        manual = (await c.post("/api/hosts", json={"name": "de-mana", "folder": "kolokat"})).json()["id"]
    async with httpx.AsyncClient(transport=transport, base_url="http://t", timeout=30,
                                 headers={"Authorization": "Bearer " + tok}) as t:
        j = (await t.post("/api/enroll-tokens", json={"external_id": "kolokat:node/1", "folder": "noduri"})).json()
        async with httpx.AsyncClient(transport=transport, base_url="http://t", timeout=30) as anon:
            await anon.get("/install/group/%s.sh" % j["token"])
        await drain(1, prefix="host.")
        ev = evs("host.")[0] if evs("host.") else {}
        hid = (await db.fetchone("SELECT id FROM hosts WHERE external_id='kolokat:node/1'"))["id"]
        check("înrolare → host.enrolled cu id-ul extern şi folderul", ev.get("type") == "host.enrolled"
              and ev["host"]["external_id"] == "kolokat:node/1" and ev["host"]["folder"] == "kolokat/noduri"
              and ev["host"]["id"] == hid, repr(ev))
        # prima conectare a agentului: heartbeat proaspăt → host.online
        await db.execute("UPDATE hosts SET last_heartbeat=? WHERE id=?", time.time(), hid)
        await db.execute("UPDATE hosts SET last_heartbeat=? WHERE id=?", time.time(), manual)
        core.mqttevents.startup_grace_over = lambda: True
        await core.sweep_hosts_offline()
        await drain(2, prefix="host.")
        check("primul heartbeat al hostului înrolat → host.online", len(evs("host.")) == 2
              and evs("host.")[1]["type"] == "host.online", repr(len(evs("host."))))
        await db.execute("UPDATE hosts SET last_heartbeat=? WHERE id IN (?, ?)", time.time() - 10000, hid, manual)
        await core.sweep_hosts_offline()
        await drain(3, prefix="host.")
        check("heartbeat vechi → host.offline, doar pentru hostul cu id extern", len(evs("host.")) == 3
              and evs("host.")[2]["type"] == "host.offline"
              and evs("host.")[2]["host"]["id"] == hid, repr(len(evs("host."))))
        r = await t.delete("/api/integration/hosts/%d" % hid)
        await drain(4, prefix="host.")
        check("retragere → host.retired", r.json().get("retired") is True and len(evs("host.")) == 4
              and evs("host.")[3]["type"] == "host.retired"
              and evs("host.")[3]["host"]["external_id"] == "kolokat:node/1", repr(len(evs("host."))))
        await t.delete("/api/integration/hosts/%d" % manual)
        await asyncio.sleep(0.3)
        check("host fără id extern retras: niciun eveniment (numele lui nu iese)", len(evs("host.")) == 4)
    check("niciun eveniment nu poartă numele hostului adăugat de mână",
          all(b"de-mana" not in b for _, b in received))

    await security_events(transport, tok)
    await token_expiry()

    inthook._opener = real_inthook_opener
    srv.shutdown()
    print(f"\n{ok}/{total}")
    return ok == total


class FakeAgent:
    """Ce foloseşte `core.maybe_upgrade_agent` dintr-o conexiune de agent: id, versiune, `request`."""
    def __init__(self, host_id, version, resp):
        self.host_id, self.agent_version, self.resp, self.calls = host_id, version, resp, 0

    async def request(self, op, **kw):
        self.calls += 1
        return self.resp


async def _insert_host(name, ext):
    return (await db.execute_returning(
        "INSERT INTO hosts(name, token_hash, token_encrypted, folder, external_id, created)"
        " VALUES(?,?,?,?,?,?) RETURNING id", name, "h-" + name, "x", "kolokat", ext, time.time()))["id"]


# chei şi valori care nu au ce căuta într-un eveniment (verificare peste TOT ce a plecat)
_BAD_KEY = ("password", "secret", "hash", "session", "cookie", "sid", "totp", "credential", "user_agent")


def _walk(o, path=""):
    if isinstance(o, dict):
        for k, v in o.items():
            yield path + "." + k, k, v
            yield from _walk(v, path + "." + k)
    elif isinstance(o, list):
        for v in o:
            yield from _walk(v, path)


async def security_events(transport, raw_token):
    """3.13: `agent.update_failed` şi `security.*`, fiecare pornit din sursa lui reală."""
    received.clear()

    # ── agent.update_failed: calea automată de update din core ──────────────────────────────
    ext_id = await _insert_host("upd-ext", "kolokat:node/upd")
    man_id = await _insert_host("upd-manual", None)
    sig_id = await _insert_host("upd-sig", "kolokat:node/sig")
    real_exp, real_pay = core.agent_expected, core._agent_update_payload
    core.agent_expected = lambda: {"version": 65, "source": "x", "sig": "y"}
    core._agent_update_payload = lambda e: ("cHJpbnQoMSk=", "c2ln")
    try:
        a = FakeAgent(ext_id, 60, {"ok": False, "code": "update_badcode"})
        for _ in range(3):              # agentul se reconectează în buclă: acelaşi refuz de 3 ori
            await core.maybe_upgrade_agent(a)
        await core.maybe_upgrade_agent(FakeAgent(man_id, 60, {"ok": False, "code": "update_badcode"}))
        await asyncio.sleep(0.4)
        upd = evs("agent.update_failed")
        check("update refuzat de agent → agent.update_failed, o singură dată (dedupe pe ţintă)",
              a.calls == 3 and len(upd) == 1, repr((a.calls, upd)))
        if upd:
            e = upd[0]
            check("payload update_failed: host, versiuni, cod din lista albă",
                  e["host"] == {"id": ext_id, "external_id": "kolokat:node/upd", "name": "upd-ext",
                                "folder": "kolokat"}
                  and e["from_version"] == 60 and e["to_version"] == 65 and e["reason"] == "update_badcode"
                  and set(e) == {"id", "type", "ts", "host", "from_version", "to_version", "reason"}, repr(e))
        check("host fără id extern: niciun update_failed", all(e["host"]["id"] != man_id for e in upd))
        # altă versiune ţintă → alt anunţ; codul inventat de un agent compromis nu iese ca text
        core.agent_expected = lambda: {"version": 66, "source": "x", "sig": "y"}
        await core.maybe_upgrade_agent(FakeAgent(ext_id, 60, {"ok": False,
                                                              "code": "evil\x1b[2J gateway is OLDER, downgrade"}))
        got = await wait_for(lambda e: e["type"] == "agent.update_failed" and e["to_version"] == 66)
        check("ţintă nouă → anunţ nou; cod necunoscut → `unknown`", len(got) == 1 and got[0]["reason"] == "unknown"
              and b"evil" not in b"".join(b for _, b in received), repr(got))
        # gateway-ul refuză el (fără semnătură) la fiecare hello: tot o singură dată
        core._agent_update_payload = lambda e: None
        for _ in range(3):
            await core.maybe_upgrade_agent(FakeAgent(sig_id, 64, {"ok": True}))
        await asyncio.sleep(0.4)
        sig = [e for e in evs("agent.update_failed") if e["host"]["id"] == sig_id]
        check("semnătură lipsă pe gateway → update_failed `signature_missing`, o dată",
              len(sig) == 1 and sig[0]["reason"] == "signature_missing" and sig[0]["from_version"] == 64
              and sig[0]["to_version"] == 66, repr(sig))
    finally:
        core.agent_expected, core._agent_update_payload = real_exp, real_pay

    # ── security.host_key_changed: alarma de host key din core (`_hostkey_mismatch`) ──────────
    for hid in (ext_id, man_id):
        row = await db.fetchone("SELECT * FROM hosts WHERE id=?", hid)
        await core._hostkey_mismatch(row, {"key": None}, Exception("Host key mismatch"))
    got = await wait_for(lambda e: e["type"] == "security.host_key_changed")
    await asyncio.sleep(0.3)
    hk = evs("security.host_key_changed")
    check("host key schimbat → security.host_key_changed, doar pentru hostul cu id extern",
          len(hk) == 1 and hk[0]["host"]["id"] == ext_id and set(hk[0]) <= {"id", "type", "ts", "host", "fingerprint"},
          repr(hk))

    # ── security.login_lockout: plafonul de încercări pe un IP (security.record_login_failure) ─
    for _ in range(50):
        locked, _n = security.record_login_failure("203.0.113.77")
        if locked:
            break
    got = await wait_for(lambda e: e["type"] == "security.login_lockout" and e.get("scope") == "ip")
    check("IP blocat → security.login_lockout {scope: ip, ip, fails}", locked and len(got) == 1
          and got[0]["ip"] == "203.0.113.77" and isinstance(got[0]["fails"], int)
          and set(got[0]) == {"id", "type", "ts", "scope", "ip", "fails"}, repr(got))

    async with httpx.AsyncClient(transport=transport, base_url="http://t", timeout=30, headers=_ORIGIN) as c:
        r = await c.post("/api/login", json={"email": "a@b.co", "password": PW})
        uid = (await db.fetchone("SELECT id FROM users WHERE email='a@b.co'"))["id"]
        # ── security.new_login: login reuşit de pe un IP nou (security.note_new_login) ──────────
        await security.note_new_login({"id": uid, "email": "a@b.co"}, "198.51.100.23",
                                      "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0")
        got = await wait_for(lambda e: e["type"] == "security.new_login" and e.get("ip") == "198.51.100.23")
        check("login de pe IP nou → security.new_login {user, ip, browser, os} (fără UA brut)",
              len(got) == 1 and got[0]["user"] == {"id": uid, "email": "a@b.co"}
              and set(got[0]) <= {"id", "type", "ts", "user", "ip", "browser", "os"}
              and b"Mozilla" not in b"".join(b for _, b in received), repr(got))
        # ── security.account_changed: schimbarea parolei prin API ───────────────────────────────
        r = await c.post("/api/account", json={"current_password": PW, "new_password": PW + "x"})
        got = await wait_for(lambda e: e["type"] == "security.account_changed")
        check("parolă schimbată (POST /api/account) → security.account_changed change=password_changed",
              r.status_code == 200 and len(got) == 1 and got[0]["change"] == "password_changed"
              and got[0]["user"]["id"] == uid and "ip" in got[0], repr((r.status_code, r.text[:200], got)))
        # ── security.token_created / token_revoked: rutele tokenurilor ──────────────────────────
        r = await c.post("/api/tokens", json={"name": "ci-bot", "scopes": ["hosts"], "enroll_root": "kolokat",
                                             "current_password": PW + "x"})
        raw2 = r.json().get("token", "")
        tid = (await db.fetchone("SELECT id FROM api_tokens WHERE name='ci-bot'"))["id"]
        got = await wait_for(lambda e: e["type"] == "security.token_created" and e["token"]["name"] == "ci-bot")
        check("token creat → security.token_created {user, ip, token: id, name, scopes}",
              r.status_code == 200 and len(got) == 1
              and got[0]["token"] == {"id": tid, "name": "ci-bot", "scopes": ["hosts"]}
              and got[0]["user"]["id"] == uid and "ip" in got[0], repr((r.status_code, got)))
        # receptorul cade: revocarea răspunde imediat, evenimentul aşteaptă în coadă
        fail_first["n"] = 99
        inthook.ATTEMPT_DELAYS = (0.0, 2.0, 2.0)
        t0 = time.time()
        r = await c.post("/api/tokens/%d/revoke" % tid)
        took = time.time() - t0
        check("receptor căzut: cererea care a produs evenimentul nu aşteaptă după el",
              r.status_code == 200 and took < 1.5, repr((r.status_code, took)))
        await asyncio.sleep(0.3)
        fail_first["n"] = 0
        got = await wait_for(lambda e: e["type"] == "security.token_revoked", timeout=8)
        inthook.ATTEMPT_DELAYS = (0.0, 0.05, 0.05)
        check("…şi pleacă la reîncercare: security.token_revoked {user, token: id, name}, fără IP",
              len(got) == 1 and got[0]["token"] == {"id": tid, "name": "ci-bot"} and "ip" not in got[0], repr(got))

    # ── role_changed, launch_*, login_locked: din alertele de securitate (notify_security_change) ─
    email_alerts.notify_security_change("your access changed: x", "192.0.2.5", "b@b.co", user_id=99,
                                        what_key="access_changed", what_params={"role": "Ops"})
    email_alerts.notify_security_change("a sign-in from another system was linked", "192.0.2.6", "b@b.co",
                                        user_id=99, what_key="launch_linked")
    email_alerts.notify_security_change("unlinked", "192.0.2.6", "b@b.co", user_id=99, what_key="launch_unlinked")
    email_alerts.notify_security_change("locked", "192.0.2.7", "b@b.co", user_id=99, what_key="login_locked")
    # nu pleacă: alertă de flotă (user_id = cel care a acordat) şi chei din afara listei albe
    email_alerts.notify_security_change("role granted", "192.0.2.8", "a@b.co", fleet=True, user_id=uid,
                                        what_key="owner_granted")
    email_alerts.notify_security_change("backup deleted", "192.0.2.8", "a@b.co", fleet=True, user_id=uid,
                                        what_key="backup_deleted")
    await wait_for(lambda e: e.get("scope") == "account")
    await asyncio.sleep(0.3)
    mine = [e for e in evs("security.") if e.get("user", {}).get("id") == 99]
    check("access_changed → security.role_changed; launch_linked/unlinked; login_locked → lockout scope=account",
          [(e["type"], e.get("change") or e.get("scope")) for e in mine]
          == [("security.role_changed", "access_changed"), ("security.launch_linked", None),
              ("security.launch_unlinked", None), ("security.login_lockout", "account")]
          and all(e["user"] == {"id": 99, "email": "b@b.co"} for e in mine), repr(mine))
    check("alertele de flotă / din afara listei albe nu pleacă",
          not [e for e in evs() if e.get("ip") == "192.0.2.8"])
    # o eroare în webhook nu rupe alerta (şi deci nici cererea)
    real_enqueue, inthook._enqueue = inthook._enqueue, None    # apelul ar arunca TypeError
    try:
        email_alerts.notify_security_change("2FA enabled", "192.0.2.9", "b@b.co", user_id=99,
                                            what_key="totp_enabled")
        inthook.token_event("security.token_revoked", {"id": 1, "email": "x"}, 1, "n")
        await inthook.agent_update_failed(ext_id, 1, 99, "update_badcode")
        check("eroare internă în webhook: înghiţită, nimic nu urcă la apelant", True)
    except Exception as e:      # noqa: BLE001
        check("eroare internă în webhook: înghiţită, nimic nu urcă la apelant", False, repr(e))
    finally:
        inthook._enqueue = real_enqueue
    await asyncio.sleep(0.3)        # alertele de mai sus îşi termină istoricul înainte de db.close

    # ── peste tot ce a plecat: semnat, tip cunoscut, fără secrete ───────────────────────────────
    bad = []
    for h, body in received:
        h = {k.lower(): v for k, v in h.items()}
        ev = json.loads(body)
        if not hmac.compare_digest(h["x-evershell-signature"], inthook.sign(SECRET, h["x-evershell-timestamp"], body)):
            bad.append(("signature", ev["type"]))
        if ev["type"] not in inthook.KINDS or h["x-evershell-event"] != ev["type"]:
            bad.append(("type", ev["type"]))
        for path, k, v in _walk(ev):
            if any(x in k.lower() for x in _BAD_KEY):
                bad.append(("key", path))
            if isinstance(v, str) and (v.startswith(security.TOKEN_PREFIX) or PW in v or SECRET in v):
                bad.append(("value", path))
        for needle in (raw_token, raw2, PW, SECRET):
            if needle and needle.encode() in body:
                bad.append(("leak", ev["type"]))
    kinds = {json.loads(b)["type"] for _, b in received}
    check("toate tipurile noi au fost văzute", set(inthook.SECURITY_KINDS) <= kinds and "agent.update_failed" in kinds,
          repr(sorted(set(inthook.SECURITY_KINDS) - kinds)))
    check("fiecare eveniment e semnat, are tip cunoscut şi nu poartă secrete", not bad and len(received) > 10,
          repr(bad[:5]))


async def _insert_token(name, days, scopes="hosts"):
    return (await db.execute_returning(
        "INSERT INTO api_tokens(name, token_hash, scopes, created, expires) VALUES(?,?,?,?,?) RETURNING id",
        name, "hash-" + name, scopes, time.time(), time.time() + days * 86400))["id"]


async def token_expiry():
    """3.13: tokenurile de automatizare care expiră — o dată la 14 zile, o dată la 3, email + webhook."""
    received.clear()
    await db.execute("DELETE FROM api_tokens")
    mails = []
    real_send = email_alerts._send_external

    async def fake_send(subject, body):
        mails.append((subject, body))
    email_alerts._send_external = fake_send
    try:
        a = await _insert_token("kolokat-a", 10, "enroll,hosts")
        b = await _insert_token("kolokat-b", 2)
        await _insert_token("expirat", -1)
        await _insert_token("departe", 30)
        gone = await _insert_token("revocat", 5)
        await db.execute("DELETE FROM api_tokens WHERE id=?", gone)     # revocarea şterge rândul
        now = time.time()
        n1 = await tokenexpiry.check(now)
        await drain(2, prefix="token.")
        ev = {e["token"]["name"]: e for e in evs("token.expiring")}
        check("14 zile: kolokat-a (10 zile) şi kolokat-b (2 zile, direct pragul de 3) — nimic altceva",
              n1 == 2 and set(ev) == {"kolokat-a", "kolokat-b"}, repr((n1, sorted(ev))))
        if "kolokat-a" in ev:
            e = ev["kolokat-a"]
            check("payload token.expiring: token {id, name, scopes}, expires_at, days_left",
                  set(e) == {"id", "type", "ts", "token", "expires_at", "days_left"}
                  and e["token"] == {"id": a, "name": "kolokat-a", "scopes": ["enroll", "hosts"]}
                  and e["days_left"] == 10 and isinstance(e["expires_at"], int), repr(e))
            check("kolokat-b: days_left 2", ev["kolokat-b"]["days_left"] == 2 and ev["kolokat-b"]["token"]["id"] == b)
        await asyncio.sleep(0.3)
        check("email la Owners (canalul extern al alertelor de instanţă), câte unul per token",
              len(mails) == 2 and all("expires in" in s for s, _ in mails)
              and any("kolokat-a" in s for s, _ in mails), repr([s for s, _ in mails]))
        check("…fără hash-ul tokenului în email", not any("hash-" in s + body for s, body in mails))
        rows = {r["name"]: r["expiry_warned"] for r in await db.fetchall("SELECT name, expiry_warned FROM api_tokens")}
        check("pragul anunţat e persistat (14 / 3)", rows.get("kolokat-a") == 14 and rows.get("kolokat-b") == 3, repr(rows))
        n2 = await tokenexpiry.check(now + 3600)
        await asyncio.sleep(0.3)
        check("a doua trecere: nimic (o dată per prag)", n2 == 0 and len(evs("token.expiring")) == 2 and len(mails) == 2)
        n3 = await tokenexpiry.check(now + 8 * 86400)       # kolokat-a are acum 2 zile; kolokat-b a expirat
        await drain(3, prefix="token.")
        last = evs("token.expiring")[-1] if evs("token.expiring") else {}
        check("pragul de 3 zile pleacă separat, o dată; tokenul expirat e sărit",
              n3 == 1 and len(evs("token.expiring")) == 3 and last["token"]["id"] == a and last["days_left"] == 2,
              repr((n3, last)))
        n4 = await tokenexpiry.check(now + 8 * 86400 + 60)
        check("…şi nu se repetă", n4 == 0)
        # sursa reală: trecerea zilnică a janitor-ului din main.py
        await _insert_token("janitor", 1)
        errors = await app_main._janitor_once()
        got = await wait_for(lambda e: e["type"] == "token.expiring" and e["token"]["name"] == "janitor")
        check("janitor-ul zilnic rulează verificarea", "tokens" not in (errors or []) and len(got) == 1, repr(errors))
        check("niciun eveniment token.expiring nu poartă hash-ul", all(b"hash-" not in body for _, body in received))
    finally:
        email_alerts._send_external = real_send


async def run():
    try:
        return await main()
    finally:
        await db.close()


if __name__ == "__main__":
    sys.exit(0 if asyncio.run(run()) else 1)
