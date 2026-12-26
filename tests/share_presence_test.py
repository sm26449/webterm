"""Linkuri de share pe un host 2FA: invitatul vede terminalul DOAR cât e ataşat un operator
VERIFICAT, iar un link live nu publică o sesiune încheiată (raport de securitate 2026-11, lot 1).

Trei găuri, toate prin `/ws/shared/{token}`:
  1. Prezenţa se citea din `is_owner`: un client-owner BLOCAT (alt cont fără step-up) sau un
     watcher read-only ţinea uşa deschisă unui invitat nou după plecarea operatorului real.
  2. Plecarea operatorului nu atingea invitaţii deja ataşaţi: rămâneau până la idle-lock.
  3. Pe o sesiune încheiată nu există hub, deci poarta era sărită şi invitatul primea coada
     transcriptului — o înregistrare publicată prin `share.live`, fără `recording.view`.

Rulăm handler-ele WS REALE (`browser_ws`, `shared_ws`) cu un WebSocket fals, ca în
sec_stepup_cap_test. Clientul-owner „blocat al altui cont" e construit direct (BrowserClient):
ce testăm e decizia de prezenţă, nu fluxul de autorizare al celui de-al doilea cont.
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
os.environ["WEBTERM_IDLE_LOCK_SECS"] = "300"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "gateway"))

import httpx  # noqa: E402
from app import api, config, core, db, security  # noqa: E402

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


class _Client:
    host = "127.0.0.1"


class FakeWS:
    def __init__(self, cookie_token=None):
        self.headers = {"origin": os.environ["WEBTERM_PUBLIC_URL"], "user-agent": "test"}
        self.cookies = {security.COOKIE_NAME: cookie_token} if cookie_token else {}
        self.query_params = {}
        self.client = _Client()
        self.inbox: asyncio.Queue = asyncio.Queue()
        self.texts = []
        self.binary = []
        self.closed = None
        self.accepted = False

    async def accept(self):
        self.accepted = True

    async def close(self, code=1000):
        self.closed = code
        await self.inbox.put({"type": "websocket.disconnect"})

    async def send_text(self, t):
        self.texts.append(t)

    async def send_bytes(self, b):
        self.binary.append(b)

    async def receive(self):
        return await self.inbox.get()

    def msgs(self, typ):
        out = []
        for t in self.texts:
            try:
                m = json.loads(t)
            except ValueError:
                continue
            if m.get("type") == typ:
                out.append(m)
        return out


async def settle(cond, timeout=3.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        await asyncio.sleep(0.02)
    return cond()


TASKS = []


def start(coro):
    t = asyncio.create_task(coro)
    TASKS.append(t)
    return t


async def leave(ws, task):
    await ws.inbox.put({"type": "websocket.disconnect"})
    try:
        await asyncio.wait_for(task, 5)
    except Exception:                                  # noqa: BLE001
        task.cancel()


async def main():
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
        uid = (await db.fetchone("SELECT id FROM users WHERE email=?", "a@b.co"))["id"]
        hid = (await c.post("/api/hosts", json={"name": "critic", "require_2fa": True})).json()["id"]
        plain = (await c.post("/api/hosts", json={"name": "plain"})).json()["id"]
        tok = await security.create_web_session(uid)

        async def new_session(host_id, sid, state="live"):
            await db.execute(
                "INSERT INTO sessions(id,host_id,title,state,created,rows,cols) VALUES(?,?,?,?,?,?,?)",
                sid, host_id, "root", state, time.time(), 24, 80)

        async def share(sid, writable=1):
            t = security.new_token()
            await db.execute("UPDATE sessions SET share_token=?, share_expires=?, share_writable=?,"
                             " share_by=?, share_by_id=(SELECT id FROM users WHERE email='a@b.co'),"
                             " share_by_session=? WHERE id=?",
                             security.sha256_hex(t), time.time() + 3600, writable, "a@b.co",
                             security.sha256_hex(tok), sid)      # 3.9.1 (L1): legat de dispozitiv
            return t

        def guests(hub):
            return [x for x in hub.clients if not x.is_owner]

        src_inputs = []

        class _Src:
            epoch = "ep"

            async def send_data(self, s, data):
                src_inputs.append(data)

        # ── 1. operatorul pleacă, rămâne doar un client-owner BLOCAT al altui cont ──────────
        sid = "a" * 32
        await new_session(hid, sid)
        core.session_sources[sid] = _Src()
        security._stepup_windows.clear()
        security.open_stepup_window(uid, hid)
        op = FakeWS(tok)
        t_op = start(api.browser_ws(op, sid))
        await settle(lambda: sid in core.hubs and core.hubs[sid].clients)
        hub = core.hubs[sid]
        check("precondiţie: operatorul e ataşat deblocat", not hub.locked
              and all(not x.locked for x in hub.clients) and hub.has_operator())

        stranger = core.BrowserClient(FakeWS(None), hub)
        stranger.id, stranger.is_owner, stranger.user_id = "o_x", True, 999
        stranger.writable = True
        stranger.lock()                                # alt cont, fără step-up: blocat individual
        hub.clients.add(stranger)
        check("un client-owner blocat NU contează drept operator",
              not core.SessionHub.has_operator(type("H", (), {"locked": False,
                                                               "clients": {stranger}})()))

        await leave(op, t_op)
        check("după plecarea operatorului hub-ul NU e blocat (idle-lock încă departe)",
              hub.locked is False)
        stok = await share(sid)
        g1 = FakeWS(None)
        t_g1 = start(api.shared_ws(g1, stok))
        await settle(lambda: len(guests(hub)) == 1)
        gc1 = guests(hub)
        check("invitat nou cu doar un owner blocat ataşat → BLOCAT",
              len(gc1) == 1 and gc1[0].locked and bool(g1.msgs("locked")), g1.texts[-3:])
        check("…şi n-a primit niciun octet din scrollback", g1.binary == [], len(g1.binary))
        await hub.handle_input(gc1[0], b"id\n")
        check("…iar input-ul lui (link writable) e refuzat", src_inputs == [], str(src_inputs))

        # ── 2. un watcher read-only deblocat nu ţine nici el uşa deschisă ───────────────────
        stranger.writable = False
        stranger.unlock()
        check("un watcher read-only deblocat NU contează drept operator", not hub.has_operator())
        hub.clients.discard(stranger)
        await leave(g1, t_g1)

        # ── 3. invitat ataşat cât operatorul e prezent, apoi operatorul pleacă → blocat ACUM ──
        security.open_stepup_window(uid, hid)
        op2 = FakeWS(tok)
        t_op2 = start(api.browser_ws(op2, sid))
        await settle(lambda: any(x.is_owner for x in hub.clients))
        g2 = FakeWS(None)
        t_g2 = start(api.shared_ws(g2, stok))
        await settle(lambda: len(guests(hub)) == 1)
        gc2 = guests(hub)
        check("invitat cu operator verificat prezent → deblocat", len(gc2) == 1 and not gc2[0].locked)
        await leave(op2, t_op2)
        check("operatorul pleacă → invitatul e blocat pe loc (nu la idle-lock)",
              gc2[0].locked and any(m.get("reason") == "owner" for m in g2.msgs("locked")),
              g2.texts[-3:])
        check("…fără să blocheze hub-ul (procesele, ceilalţi: neatinşi)", hub.locked is False)

        # ── 4. operatorul revine (fereastră deschisă) → invitatul se deblochează ─────────────
        security.open_stepup_window(uid, hid)
        op3 = FakeWS(tok)
        t_op3 = start(api.browser_ws(op3, sid))
        await settle(lambda: not gc2[0].locked)
        check("operatorul revine → invitatul primeşte `unlocked`",
              not gc2[0].locked and bool(g2.msgs("unlocked")), g2.texts[-3:])

        # ── 5. operatorul devine read-only (rol retras) → invitatul e blocat ─────────────────
        oc3 = next(x for x in hub.clients if x.is_owner)
        oc3.writable = False
        await hub.sync_guests()
        check("operator retrogradat la read-only → invitatul blocat", gc2[0].locked)
        oc3.writable = True
        await hub.sync_guests()
        await leave(op3, t_op3)
        await leave(g2, t_g2)

        # ── 3b. kick pe un invitat al cărui transport s-a blocat (review A2-1) ──────────────
        # Înainte: `await c.ws.close()` direct, fără termen — pe un transport blocat bucla
        # owner-ului rămânea agăţată. Acum kick trece prin hub.drop_client: blocat, scos, iar
        # handler-ul invitatului se încheie chiar dacă transportul nu se închide niciodată.
        class Frozen(FakeWS):
            frozen = False

            async def send_text(self, t):
                if self.frozen:
                    await asyncio.Event().wait()
                self.texts.append(t)

            async def close(self, code=1000):
                await asyncio.Event().wait()
        security.open_stepup_window(uid, hid)
        op4 = FakeWS(tok)
        t_op4 = start(api.browser_ws(op4, sid))
        await settle(lambda: any(x.is_owner and not x.locked for x in hub.clients))
        g4 = Frozen(None)
        t_g4 = start(api.shared_ws(g4, stok))
        await settle(lambda: len(guests(hub)) == 1 and not guests(hub)[0].locked)
        gk = guests(hub)[0]
        g4.frozen = True
        await op4.inbox.put({"type": "websocket.receive", "text": json.dumps({"type": "kick", "id": gk.id})})
        await op4.inbox.put({"type": "websocket.receive", "text": json.dumps({"type": "rtt", "n": 7})})
        await settle(lambda: gk not in hub.clients)
        check("kick: invitatul cu transport blocat e scos, blocat şi marcat dropped",
              gk not in hub.clients and gk.locked and gk.dropped)
        try:
            await asyncio.wait_for(t_g4, 2)
            ended = True
        except Exception:                                  # noqa: BLE001
            ended = False
        check("kick: handler-ul invitatului se încheie deşi close() nu se termină", ended)
        check("kick: bucla owner-ului nu rămâne agăţată (răspunde la mesajul următor)",
              await settle(lambda: any(m.get("n") == 7 for m in op4.msgs("rtt"))) and not t_op4.done())
        await leave(op4, t_op4)
        await hub.handle_input(gc2[0], b"rm -rf /tmp/x\n")
        check("…şi tastele lui nu mai ajung la PTY", src_inputs == [], str(src_inputs))

        # ── 5b. ferestrele de ATAŞARE (review lot 1, F1 + F2). Output-ul care curge cât invitatul
        #    se ataşează (audit, roster, drum la agent) nu-i ajunge dacă nu e operator; iar un owner
        #    FĂRĂ step-up, în timpul propriei ataşări, nu contează drept operator verificat.
        orig_record = api.audit.record
        seen = {}

        async def leaky_record(ts, who, *a, **kw):
            if who.startswith("guest:"):
                for x in list(hub.clients):
                    x.push(b"LEAK-LIVE")              # output live în fereastra de ataşare
            else:
                seen["has_operator"] = hub.has_operator()
            return await orig_record(ts, who, *a, **kw)
        api.audit.record = leaky_record
        try:
            g5 = FakeWS(None)                         # niciun operator ataşat
            t_g5 = start(api.shared_ws(g5, stok))
            await settle(lambda: bool(g5.msgs("locked")))
            await asyncio.sleep(0.2)
            check("F1: output pus în coadă cât invitatul (fără operator) se ataşează → nu-i ajunge",
                  not any(b"LEAK-LIVE" in b for b in g5.binary), g5.binary)
            await leave(g5, t_g5)

            security._stepup_windows.clear()          # owner fără fereastră de step-up
            ow = FakeWS(tok)
            t_ow = start(api.browser_ws(ow, sid))
            await settle(lambda: "has_operator" in seen)
            check("F2: owner fără step-up, în timpul ataşării, NU e operator verificat",
                  seen.get("has_operator") is False, seen)
            await settle(lambda: bool(ow.msgs("locked")))
            check("…şi n-a primit output live în fereastra ataşării",
                  not any(b"LEAK-LIVE" in b for b in ow.binary), ow.binary)
            await leave(ow, t_ow)
        finally:
            api.audit.record = orig_record
        if hub.locked:                                # F2 a blocat hub-ul (corect): deblocăm pt. restul
            await hub.unlock(time.time())

        # ── 5c. închiderea sesiunii anulează linkul live (nu mai e listat ca activ) ───────────
        sid5 = "e" * 32
        await new_session(hid, sid5)
        row5 = await db.fetchone("SELECT * FROM sessions WHERE id=?", sid5)
        h5 = core.get_or_create_hub(row5)
        await share(sid5)
        await h5.on_exit(0, None)
        r5 = await db.fetchone("SELECT share_token, share_expires, state FROM sessions WHERE id=?", sid5)
        check("sesiunea se încheie → linkul live e anulat în DB",
              r5["state"] == "closed" and r5["share_token"] is None and r5["share_expires"] is None,
              dict(r5))

        # ── 6. host FĂRĂ 2FA: nimic nu se schimbă — invitatul rămâne după plecarea owner-ului ──
        sid2 = "b" * 32
        await new_session(plain, sid2)
        p = FakeWS(tok)
        t_p = start(api.browser_ws(p, sid2))
        await settle(lambda: sid2 in core.hubs and core.hubs[sid2].clients)
        h2 = core.hubs[sid2]
        ptok = await share(sid2)
        g3 = FakeWS(None)
        t_g3 = start(api.shared_ws(g3, ptok))
        await settle(lambda: len(guests(h2)) == 1)
        await leave(p, t_p)
        check("host fără 2FA: invitatul rămâne deblocat după plecarea owner-ului",
              len(guests(h2)) == 1 and not guests(h2)[0].locked)
        from unittest.mock import AsyncMock, patch
        waiting_input, stopped_input = asyncio.Event(), asyncio.Event()
        async def paused_attach(source):
            waiting_input.set()
            try:
                await asyncio.Event().wait()
            finally:
                stopped_input.set()
        source = AsyncMock()
        with patch.object(h2, "_source", return_value=source), patch.object(h2, "ensure_attached", paused_attach):
            await g3.inbox.put({"type": "websocket.receive", "bytes": b"fixture"})
            await asyncio.wait_for(waiting_input.wait(), 1)
            h2.drop_guests({security.sha256_hex(ptok)})
            await asyncio.wait_for(stopped_input.wait(), 1)
            check("retirement cancels guest input pending source attachment",
                  not source.send_data.await_count and not guests(h2))
        await leave(g3, t_g3)

        # ── 7. sesiune ÎNCHEIATĂ: linkul live nu mai livrează nimic ───────────────────────────
        sid3 = "c" * 32
        await new_session(plain, sid3, state="closed")
        out_path, _ = core.transcript_paths(sid3)
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "wb") as f:
            f.write(b"secret-din-transcript\r\n")
        ctok = await share(sid3, writable=0)
        g4 = FakeWS(None)
        await api.shared_ws(g4, ctok)
        check("ws/shared pe sesiune închisă → refuzat (4404), fără accept", g4.closed == 4404
              and not g4.accepted, (g4.closed, g4.accepted))
        check("…şi niciun octet din transcript", g4.binary == [] and not any(
            "secret-din-transcript" in t for t in g4.texts), g4.texts)
        r = await c.get("/api/shared/" + ctok)
        check("GET /api/shared pe sesiune închisă → 404 link.invalid (nici titlul)",
              r.status_code == 404 and r.json().get("code") == "link.invalid", r.text[:120])
        r = await c.post(f"/api/sessions/{sid3}/share", json={})
        check("crearea unui link live pe sesiune închisă → 409 session.notLive",
              r.status_code == 409 and r.json().get("code") == "session.notLive", r.text[:160])
        await db.execute("UPDATE sessions SET state='lost' WHERE id=?", sid3)
        r = await c.post(f"/api/sessions/{sid3}/share", json={})
        check("…şi pe una pierdută (lost) → 409", r.status_code == 409, r.text[:120])

        # ── 8. control: sesiune LIVE fără 2FA → linkul se creează, ca înainte ────────────────
        r = await c.post(f"/api/sessions/{sid2}/share", json={})
        check("link live pe sesiune live (host fără 2FA) → 200", r.status_code == 200
              and "/#/shared/" in r.json().get("url", ""), r.text[:160])

        # Întrerupem citirea după autorizare. Ambele cereri trec prin ruta reală de rotaţie.
        from app import txhub, txstore
        for encrypted in (False, True):
            store = txstore.Store(transcripts_dir=config.TRANSCRIPT_DIR, kwk=os.urandom(32),
                                  installation_id=os.urandom(16), env={"WEBTERM_TX_RECORDINGS": "1"},
                                  real_volume=True) if encrypted else None
            ready, resume = asyncio.Event(), asyncio.Event()
            async def read_fixture(*args, grant, **kwargs):
                if encrypted:
                    await grant.authorize()
                ready.set()
                await resume.wait()
                return b"fixture replay"
            async def issue_link():
                response = await c.post(f"/api/sessions/{sid2}/share", json={"writable": True})
                response.raise_for_status()
                return response.json()["url"].rsplit("/", 1)[1]
            try:
                with patch.object(txhub, "_store", store), patch.object(core, "attach_replay", read_fixture), \
                        patch.object(h2, "handle_input", new_callable=AsyncMock) as forward:
                    old = FakeWS()
                    await db.execute("UPDATE sessions SET share_token=NULL WHERE id=?", sid2)
                    initial = txhub.snapshot()
                    old_token = await issue_link()
                    check(f"prima emitere (encrypted={encrypted}) păstrează contoarele", txhub.snapshot() == initial)
                    await old.inbox.put({"type": "websocket.receive", "bytes": b"old"})
                    waiting = start(api.shared_ws(old, old_token))
                    try:
                        await asyncio.wait_for(ready.wait(), 4)
                        new_token = await issue_link()
                    finally:
                        resume.set()
                    await asyncio.wait_for(waiting, 4)
                    check(f"rotaţie (encrypted={encrypted}): link retras fără replay, input sau admitere",
                          old.closed == 4403 and not any(old.binary) and not guests(h2) and not forward.await_count)
                    fresh = FakeWS()
                    await fresh.inbox.put({"type": "websocket.receive", "bytes": b"new"})
                    joined = start(api.shared_ws(fresh, new_token))
                    await settle(lambda: forward.await_count)
                    check(f"rotaţie (encrypted={encrypted}): noul link primeşte replay şi poate scrie",
                          b"fixture replay" in fresh.binary and len(guests(h2)) == 1 and
                          forward.await_count == 1 and forward.await_args.args[1] == b"new")
                    # Oprim livrarea rezultatului după scriere, cât timp invitatul este încă în hub.
                    from starlette.requests import Request
                    from app import share_api, stepup
                    await db.execute("UPDATE sessions SET created_by_id=? WHERE id=?", uid, sid2)
                    owner_row = await db.fetchone("SELECT * FROM users WHERE id=?", uid)
                    request = Request({"type": "http", "headers": [(b"cookie",
                                      ("%s=%s" % (security.COOKIE_NAME, tok)).encode())]})
                    host_lock = stepup.require_2fa_toggle_lock(plain)
                    async def issue_direct():
                        return await share_api.create_share(sid2, request, share_api.ShareIn(), owner_row)
                    if not encrypted:
                        denial = share_api.ApiError(403, "authz.denied", "fixture")
                        with patch.object(share_api.bgtasks.log, "error") as errors:
                            with patch.object(stepup, "require_host_stepup", AsyncMock(side_effect=denial)):
                                try:
                                    await issue_direct()
                                except share_api.ApiError as exc:
                                    check("refuzul de step-up ajunge intact la handler", exc is denial)
                                else:
                                    check("refuzul de step-up ajunge intact la handler", False)
                            with patch.object(db, "execute_returning", AsyncMock(return_value=None)):
                                try:
                                    await issue_direct()
                                except share_api.ApiError as exc:
                                    check("conflictul ataşat păstrează statusul şi codul", exc.status_code == 409 and exc.code == "share.changed")
                                else:
                                    check("conflictul ataşat păstrează statusul şi codul", False)
                            check("refuzurile cererilor active nu sunt eşecuri de fundal", not errors.called)
                            entered, finish = asyncio.Event(), asyncio.Event()
                            async def delayed_conflict(*args):
                                entered.set()
                                await finish.wait()
                                return None
                            with patch.object(db, "execute_returning", delayed_conflict):
                                detached = asyncio.create_task(issue_direct())
                                try:
                                    await asyncio.wait_for(entered.wait(), 2)
                                    detached.cancel()
                                    try:
                                        await detached
                                    except asyncio.CancelledError:
                                        pass
                                finally:
                                    finish.set()
                                await settle(lambda: errors.called)
                            check("conflictul detaşat are o singură urmă în log",
                                  errors.call_count == 1 and errors.call_args.kwargs["exc_info"].code == "share.changed")
                        async def stalled_note(gone):
                            await asyncio.Event().wait()
                        with patch.object(h2, "notify_revoked", stalled_note), patch.object(share_api, "NOTIFY_TIMEOUT", 0.01):
                            await asyncio.wait_for(share_api._notify_rotation(h2, []), 1)
                        check("notificarea lentă eliberează handlerul", True)

                    committed, release_result = asyncio.Event(), asyncio.Event()
                    write = db.execute_returning
                    async def delayed_result(sql, *args):
                        result = await write(sql, *args)
                        committed.set()
                        await release_result.wait()
                        return result
                    with patch.object(db, "execute_returning", delayed_result):
                        rotation = asyncio.create_task(share_api.create_share(sid2, request, share_api.ShareIn(), owner_row))
                        try:
                            await asyncio.wait_for(committed.wait(), 4)
                            # două anulări la rând: operaţia are proprietarul ei (bgtasks), deci
                            # cererea poate muri oricând — lock-ul şi gardul rămân ale operaţiei
                            rotation.cancel()
                            await asyncio.sleep(0)
                            rotation.cancel()
                            await asyncio.sleep(0)
                            check(f"anulare (encrypted={encrypted}): decizia rămâne protejată",
                                  host_lock.locked() and guests(h2) and
                                  (not encrypted or sid2 in store._fences))
                        finally:
                            release_result.set()
                        try:
                            await asyncio.wait_for(rotation, 4)
                        except asyncio.CancelledError:
                            pass
                    await settle(lambda: fresh.closed == 4403)
                    saved = await db.fetchone("SELECT share_token FROM sessions WHERE id=?", sid2)
                    check(f"anulare (encrypted={encrypted}): rotaţie finalizată, invitat retras şi lock liber",
                          rotation.cancelled() and saved["share_token"] != security.sha256_hex(new_token) and
                          not guests(h2) and fresh.closed == 4403 and not host_lock.locked() and
                          (not encrypted or sid2 not in store._fences))
                    await leave(fresh, joined)
            finally:
                if store is not None:
                    store.close()

        # ── 9. audit 2026-11-29 #7: revocare în timpul ataşării (txhub inactiv) → invitatul nu intră ──
        rtok = await share(sid2, writable=0)
        hub2 = core.hubs.get(sid2)
        before = len([x for x in hub2.clients if not x.is_owner]) if hub2 else 0

        class RevokingWS(FakeWS):
            async def send_text(self, t):
                if '"init"' in t:            # după prima verificare, înainte de `clients.add`
                    await db.execute("UPDATE sessions SET share_token=NULL, share_expires=NULL WHERE id=?", sid2)
                await super().send_text(t)
        g9 = RevokingWS(None)
        t_g9 = start(api.shared_ws(g9, rtok))
        await settle(lambda: g9.closed is not None)
        hub2 = core.hubs.get(sid2)
        after = len([x for x in hub2.clients if not x.is_owner]) if hub2 else 0
        check("#7: link revocat cât invitatul se ataşa → 4403 + mesaj revoked, nu intră în hub",
              g9.closed == 4403 and bool(g9.msgs("revoked")) and after == before, (g9.closed, before, after))
        t_g9.cancel()

        # Invalidarea tuturor nu cunoaşte hash-ul individual. O decizie deja
        # calculată trebuie totuşi refuzată şi la replay, şi la intrarea în hub.
        token = await share(sid2, writable=0)
        async def retire_all(*_):
            hub2.drop_guests()
            return True
        pending = FakeWS(None)
        with patch.object(api, "_guest_still_valid", retire_all), patch.object(
                core, "attach_replay", AsyncMock(return_value=b"fixture")):
            await asyncio.wait_for(api.shared_ws(pending, token), 2)
        check("whole-hub retirement suppresses pending replay and membership",
              pending.closed == 4403 and not any(pending.binary)
              and not any(c.ws is pending for c in hub2.clients))

        # ── 9b. review 3.9.1 (L2): revocare în timpul verificării emitentului de dinaintea intrării ──
        rtok2 = await share(sid2, writable=0)
        hub2 = core.hubs.get(sid2)
        before2 = len([x for x in hub2.clients if not x.is_owner]) if hub2 else 0
        from app import shares as shares_mod
        real_ok = shares_mod.live_share_issuer_ok
        calls = {"n": 0}

        async def revoking_ok(row):
            calls["n"] += 1
            if calls["n"] == 2:          # a doua verificare = cea de imediat înainte de `clients.add`
                await db.execute("UPDATE sessions SET share_token=NULL, share_expires=NULL WHERE id=?", sid2)
            return await real_ok(row)
        shares_mod.live_share_issuer_ok = revoking_ok
        try:
            g9b = FakeWS(None)
            t_g9b = start(api.shared_ws(g9b, rtok2))
            await settle(lambda: g9b.closed is not None)
        finally:
            shares_mod.live_share_issuer_ok = real_ok
        hub2 = core.hubs.get(sid2)
        after2 = len([x for x in hub2.clients if not x.is_owner]) if hub2 else 0
        check("L2: revocat în timpul verificării emitentului → citirea tokenului (ultima) îl prinde",
              g9b.closed == 4403 and after2 == before2 and calls["n"] >= 2, (g9b.closed, before2, after2, calls))
        t_g9b.cancel()

        # ── 10. review 3.9.1 (L1): dreptul emitentului, la deschiderea WS şi în bucla de revalidare ──
        from app import authz
        sharer = await db.execute("INSERT INTO users(email, password_hash, created) VALUES(?,?,?)",
                                  "sharer@x.co", security.hash_password("parolabuna1"), time.time())
        op_rid = (await db.fetchone("SELECT id FROM roles WHERE key='operator'"))["id"]

        async def bind_op():
            await db.execute("INSERT INTO role_bindings(user_id, role_id, scope_kind, scope_value, source, created)"
                             " VALUES(?,?,'all','','manual',?)", sharer, op_rid, time.time())
            authz.bump_epoch()

        async def share_by_sharer(sid):
            t = security.new_token()
            await db.execute("UPDATE sessions SET share_token=?, share_expires=?, share_writable=0, share_by=?,"
                             " share_by_id=?, share_by_session=? WHERE id=?", security.sha256_hex(t),
                             time.time() + 3600, "sharer@x.co", sharer,
                             security.sha256_hex(await security.create_web_session(sharer, "fx", False)), sid)
            return t
        # (a) la deschidere: emitentul FĂRĂ drept → refuzat înainte de accept
        ltok = await share_by_sharer(sid2)
        g10 = FakeWS(None)
        await api.shared_ws(g10, ltok)
        check("L1: WS deschis pe un link al cuiva FĂRĂ share.live → 4404, fără accept",
              g10.closed == 4404 and not g10.accepted, (g10.closed, g10.accepted))
        # (b) în bucla de revalidare: dreptul retras DUPĂ ataşare → invitatul primeşte revoked
        await bind_op()
        await db.execute("UPDATE sessions SET created_by_id=? WHERE id=?", sharer, sid2)
        ltok = await share_by_sharer(sid2)
        old_rv = security.WS_REVALIDATE_SECS
        security.WS_REVALIDATE_SECS = 0.05
        try:
            g11 = FakeWS(None)
            t_g11 = start(api.shared_ws(g11, ltok))
            await settle(lambda: g11.accepted and any('"init"' in x for x in g11.texts))
            await asyncio.sleep(0.15)
            check("L1: cât emitentul are dreptul, invitatul rămâne", g11.closed is None, g11.closed)
            await db.execute("DELETE FROM role_bindings WHERE user_id=?", sharer)
            authz.bump_epoch()
            await settle(lambda: g11.closed is not None)
            check("L1: dreptul retras → revalidarea îl scoate (4403 + revoked)",
                  g11.closed == 4403 and bool(g11.msgs("revoked")), (g11.closed, g11.texts[-2:]))
            t_g11.cancel()

            # Transportul nu livrează disconnect nici după încercarea de închidere.
            class StalledClose(FakeWS):
                async def close(self, code=1000):
                    await asyncio.Event().wait()
            await bind_op()
            authz.bump_epoch()
            token = await share_by_sharer(sid2)
            stalled = StalledClose(None)
            with patch.object(core, "REVOKE_NOTIFY_TIMEOUT", 0.05):
                handler = start(api.shared_ws(stalled, token))
                await settle(lambda: any(c.ws is stalled for c in h2.clients))
                await db.execute("UPDATE sessions SET share_token=NULL WHERE id=?", sid2)
                await asyncio.wait_for(handler, 2)
            check("revalidation releases a silent guest even when close stalls",
                  bool(stalled.msgs("revoked")) and not any(c.ws is stalled for c in h2.clients))

        finally:
            security.WS_REVALIDATE_SECS = old_rv

    for t in TASKS:
        if not t.done():
            t.cancel()
    await asyncio.gather(*TASKS, return_exceptions=True)
    for h in list(core.hubs.values()):
        try:
            h.teardown()
        except Exception:                                  # noqa: BLE001
            pass
    # Ultimele deconectări pot persista activitatea; baza temporară rămâne deschisă până termină.
    await settle(lambda: not core.bgtasks.pending())
    print(f"\n{ok}/{total} teste trecute")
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
