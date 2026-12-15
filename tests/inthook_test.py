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
from app import api, config, core, db, inthook, security  # noqa: E402

_ORIGIN = {"origin": os.environ["WEBTERM_PUBLIC_URL"]}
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


async def drain(n, timeout=10.0):
    end = time.time() + timeout
    while len(received) < n and time.time() < end:
        await asyncio.sleep(0.05)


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
        await drain(1)
        ev = json.loads(received[0][1]) if received else {}
        hid = (await db.fetchone("SELECT id FROM hosts WHERE external_id='kolokat:node/1'"))["id"]
        check("înrolare → host.enrolled cu id-ul extern şi folderul", ev.get("type") == "host.enrolled"
              and ev["host"]["external_id"] == "kolokat:node/1" and ev["host"]["folder"] == "kolokat/noduri"
              and ev["host"]["id"] == hid, repr(ev))
        # prima conectare a agentului: heartbeat proaspăt → host.online
        await db.execute("UPDATE hosts SET last_heartbeat=? WHERE id=?", time.time(), hid)
        await db.execute("UPDATE hosts SET last_heartbeat=? WHERE id=?", time.time(), manual)
        core.mqttevents.startup_grace_over = lambda: True
        await core.sweep_hosts_offline()
        await drain(2)
        check("primul heartbeat al hostului înrolat → host.online", len(received) == 2
              and json.loads(received[1][1])["type"] == "host.online", repr(len(received)))
        await db.execute("UPDATE hosts SET last_heartbeat=? WHERE id IN (?, ?)", time.time() - 10000, hid, manual)
        await core.sweep_hosts_offline()
        await drain(3)
        check("heartbeat vechi → host.offline, doar pentru hostul cu id extern", len(received) == 3
              and json.loads(received[2][1])["type"] == "host.offline"
              and json.loads(received[2][1])["host"]["id"] == hid, repr(len(received)))
        r = await t.delete("/api/integration/hosts/%d" % hid)
        await drain(4)
        check("retragere → host.retired", r.json().get("retired") is True and len(received) == 4
              and json.loads(received[3][1])["type"] == "host.retired"
              and json.loads(received[3][1])["host"]["external_id"] == "kolokat:node/1", repr(len(received)))
        await t.delete("/api/integration/hosts/%d" % manual)
        await asyncio.sleep(0.3)
        check("host fără id extern retras: niciun eveniment (numele lui nu iese)", len(received) == 4)
    check("niciun eveniment nu poartă numele hostului adăugat de mână",
          all(b"de-mana" not in b for _, b in received))

    inthook._opener = real_inthook_opener
    srv.shutdown()
    print(f"\n{ok}/{total}")
    return ok == total


async def run():
    try:
        return await main()
    finally:
        await db.close()


if __name__ == "__main__":
    sys.exit(0 if asyncio.run(run()) else 1)
