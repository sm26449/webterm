"""Plafonul ABSOLUT de step-up pe terminalele unui host 2FA (3.5.13).

Gaura: `browser_ws` consulta fereastra de step-up DOAR la ataşare, iar revalidarea periodică
verifica doar sesiunea web. Idle-lock-ul măsoară inactivitatea — deci un terminal ţinut în uz
(sau ţinut viu de un script care tastează) rămânea deblocat la nesfârşit, mult peste plafonul de
60 min (`STEPUP_WINDOW_MAX`) pe care îl are orice altă acţiune pe acel host. Iar un invitat cu
drept de scriere, prin link de share, rămânea utilizabil cât owner-ul ţinea hub-ul viu.

Politica (decizie a userului): pe un host `require_2fa`, un terminal în uz se BLOCHEAZĂ când au
trecut 60 min de la factorul care l-a autorizat, dacă nu e deschisă o fereastră de step-up mai
nouă. Procesele rulează mai departe (blocarea = mecanismul existent de idle-lock: output/input
reţinute), deblocarea cere factor proaspăt. Blocarea e la nivel de HUB, deci prinde şi invitaţii.

Testăm prin handler-ele WS REALE (`browser_ws`, `shared_ws`) cu un WebSocket fals, plus
`core.sweep_stepup_caps` (rulat de main la 15 s). Şi: POST /api/history pe un host 2FA (fix 3)
trece doar cu fereastră deschisă SAU cu un terminal deblocat ataşat de acelaşi cont.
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
from app import api, config, core, db, security, stepup  # noqa: E402
from app import totp as totp_mod  # noqa: E402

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
    """Suficient din starlette.WebSocket cât să rulăm browser_ws/shared_ws in-process."""

    def __init__(self, cookie_token=None, origin=os.environ["WEBTERM_PUBLIC_URL"]):
        self.headers = {"origin": origin, "user-agent": "test"} if origin else {"user-agent": "test"}
        self.cookies = {security.COOKIE_NAME: cookie_token} if cookie_token else {}
        self.query_params = {}
        self.client = _Client()
        self.inbox: asyncio.Queue = asyncio.Queue()
        self.texts = []
        self.binary = []
        # ordinea REALĂ a cadrelor (text şi binar întreţesute): `texts`/`binary` separate nu pot spune
        # dacă `osc133` a plecat înainte sau după `locked` (FL-T03)
        self.seq = []
        self.closed = None
        self.accepted = False

    async def accept(self):
        self.accepted = True

    async def close(self, code=1000):
        self.closed = code
        await self.inbox.put({"type": "websocket.disconnect"})

    async def send_text(self, t):
        self.texts.append(t)
        try:
            self.seq.append(json.loads(t).get("type"))
        except ValueError:
            self.seq.append("text")

    async def send_bytes(self, b):
        self.binary.append(b)
        self.seq.append("bytes")

    async def receive(self):
        return await self.inbox.get()

    def push(self, obj):
        self.inbox.put_nowait({"type": "websocket.receive", "text": json.dumps(obj)})

    def json_msgs(self, typ):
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


async def main():
    config.ensure_dirs()
    security.init_crypto(config.load_secret())
    await db.connect()
    await api.init_setup_token()
    # main._idle_lock_sweep nu rulează în ASGITransport (fără lifespan) → îl chemăm explicit

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t", timeout=30,
                                 headers=_ORIGIN) as c:
        r = await c.post("/api/setup", json={"email": "a@b.co", "password": PW,
                                             "setup_token": "test-setup"})
        check("cont creat", r.status_code == 200, r.text[:120])
        me = await db.fetchone("SELECT * FROM users WHERE email=?", "a@b.co")
        uid = me["id"]
        hid = (await c.post("/api/hosts", json={"name": "critic", "require_2fa": True})).json()["id"]
        plain = (await c.post("/api/hosts", json={"name": "plain"})).json()["id"]
        tok = await security.create_web_session(uid)

        async def new_session(host_id, sid):
            await db.execute(
                "INSERT INTO sessions(id,host_id,title,state,created,rows,cols) VALUES(?,?,?,?,?,?,?)",
                sid, host_id, "root", "live", time.time(), 24, 80)

        sid = "c" * 32
        await new_session(hid, sid)

        # ── 1. ataşare cu fereastră deschisă → deblocat, autorizat de opened_at-ul ferestrei ──
        security._stepup_windows.clear()
        opened = time.time() - 120                         # factorul a fost dat acum 2 min
        security._stepup_windows[(uid, hid)] = (opened, time.time() + 300)
        check("accessor: stepup_window_opened_at = opened_at pe fereastră deschisă",
              security.stepup_window_opened_at(uid, hid) == opened)
        check("accessor: None fără fereastră", security.stepup_window_opened_at(uid, 999) is None)
        owner = FakeWS(tok)
        t_owner = asyncio.create_task(api.browser_ws(owner, sid))
        hub = None
        await settle(lambda: sid in core.hubs and core.hubs[sid].clients)
        hub = core.hubs.get(sid)
        check("owner ataşat", hub is not None and len(hub.clients) == 1)
        oc = next(iter(hub.clients))
        check("ataşare cu fereastră deschisă → deblocat", not hub.locked and not oc.locked)
        check("hub.stepup_cap activ pe host 2FA", hub.stepup_cap is True)
        check("authorized_at = opened_at al ferestrei (NU momentul ataşării)",
              hub.authorized_at == opened, str(hub.authorized_at))
        check("clientul owner poartă user_id-ul", oc.user_id == uid)

        # ── 2. invitat prin share (writable), owner prezent → deblocat ──
        share_tok = security.new_token()
        await db.execute("UPDATE sessions SET share_token=?, share_expires=?, share_writable=1,"
                         " share_by=?, share_by_id=(SELECT id FROM users WHERE email='a@b.co'), share_by_session=?"
                         " WHERE id=?",
                         security.sha256_hex(share_tok), time.time() + 3600, "a@b.co", security.sha256_hex(tok), sid)
        guest = FakeWS(None)
        t_guest = asyncio.create_task(api.shared_ws(guest, share_tok))
        await settle(lambda: len(hub.clients) == 2)
        gc = [x for x in hub.clients if not x.is_owner]
        check("invitat ataşat şi deblocat (owner prezent)", len(gc) == 1 and not gc[0].locked)

        # ── 3. terminal în uz, plafonul NU e atins → sweep-ul nu blochează ──
        hub.last_interaction = time.time()
        await core.sweep_stepup_caps()
        check("sub plafon: sweep nu blochează", hub.locked is False)

        # ── 4. POST /api/history: fereastră închisă, dar terminal deblocat al ACESTUI cont → trece ──
        security._stepup_windows.clear()
        r = await c.post("/api/history", json={"host_id": hid, "command": "make deploy"})
        check("history pe host 2FA: fără fereastră, dar cu terminal deblocat ataşat → 200",
              r.status_code == 200, r.text[:120])

        # ── 5. 60 min de la factor, terminal ACTIV, nicio fereastră nouă → BLOCAT (toţi clienţii) ──
        hub.authorized_at = time.time() - security.STEPUP_WINDOW_MAX - 1
        hub.last_interaction = time.time()                 # tastat chiar acum: idle-lock n-ar prinde
        await core.sweep_idle_locks()
        check("control: idle-lock-ul NU blochează un terminal activ", hub.locked is False)
        await core.sweep_stepup_caps()
        check("plafon depăşit pe terminal activ → hub blocat", hub.locked is True)
        check("motivul blocării = stepup_max", hub.lock_reason == "stepup_max")
        check("owner-ul primeşte {type: locked, reason: stepup_max}",
              any(m.get("reason") == "stepup_max" for m in owner.json_msgs("locked")), owner.texts[-3:])
        check("invitatul e blocat şi el (blocarea e pe hub)",
              all(x.locked for x in hub.clients) and bool(guest.json_msgs("locked")), guest.texts[-3:])
        src_inputs = []

        class _Src:
            epoch = "ep"

            async def send_data(self, s, data):
                src_inputs.append(data)
        core.session_sources[sid] = _Src()
        await hub.handle_input(gc[0], b"rm -rf /tmp/x\n")
        check("input-ul invitatului cu drept de scriere e REFUZAT după plafon", src_inputs == [],
              str(src_inputs))

        # ── 6. history pe host 2FA: terminal blocat + fără fereastră → 403 opac ──
        r = await c.post("/api/history", json={"host_id": hid, "command": "forged"})
        check("history pe host 2FA: terminal blocat, fără fereastră → 403 opac",
              r.status_code == 403 and r.json().get("code") == "history.denied"
              and "critic" not in r.text, r.text[:160])
        n = await db.fetchone("SELECT COUNT(*) AS c FROM command_history WHERE command='forged'")
        check("…şi rândul NU a fost scris", n["c"] == 0)
        r = await c.post("/api/history", json={"host_id": plain, "command": "ls"})
        check("history pe host FĂRĂ 2FA → 200 (neatins)", r.status_code == 200, r.text[:120])

        # ── 7. deblocare pe WS: cont doar cu parolă → refuz cu cod stepup.needsFactor ──
        owner.push({"type": "unlock", "password": PW})
        await settle(lambda: bool(owner.json_msgs("unlock_failed")))
        fails = owner.json_msgs("unlock_failed")
        check("unlock cu parola singură (fără passkey/TOTP) → unlock_failed code=stepup.needsFactor",
              fails and fails[-1].get("code") == "stepup.needsFactor", str(fails))
        check("…hub-ul rămâne blocat", hub.locked is True)

        # ── 8. deblocare cu factor proaspăt (TOTP) → deblocat, plafonul reporneşte ACUM ──
        secret = totp_mod.new_secret()
        await db.execute("UPDATE users SET totp_enabled=1, totp_secret_encrypted=? WHERE id=?",
                         security.encrypt_secret(secret), uid)
        t0 = time.time()
        owner.push({"type": "unlock", "totp": totp_mod.generate(secret)})
        await settle(lambda: not hub.locked)
        check("unlock cu TOTP proaspăt → deblocat (owner + invitat)",
              hub.locked is False and not any(x.locked for x in hub.clients))
        # 3.13.1 (review M1): după deblocare clientul primeşte termenul NOU de idle-lock — o ataşare
        # pornită blocată nu primise niciunul, iar bannerul de preaviz n-ar fi apărut deloc
        await settle(lambda: bool(owner.json_msgs("lock_at")))
        la = owner.json_msgs("lock_at")
        check("după unlock: `lock_at` cu lock_in ≈ lock_idle (ceasul repornit la deblocare)",
              la and isinstance(la[-1].get("lock_in"), (int, float))
              and la[-1]["lock_in"] > hub.lock_idle - 5 and la[-1].get("lock_idle") == hub.lock_idle, str(la))
        check("authorized_at reporneşte la momentul factorului de deblocare",
              hub.authorized_at is not None and hub.authorized_at >= t0 - 1, str(hub.authorized_at))
        await core.sweep_stepup_caps()
        check("după deblocare, sweep-ul nu re-blochează", hub.locked is False)

        # ── 9. o fereastră NOUĂ a owner-ului ataşat avansează autorizarea ──
        hub.authorized_at = time.time() - security.STEPUP_WINDOW_MAX - 1
        security._stepup_windows.clear()
        security.open_stepup_window(uid, hid)
        new_open = security.stepup_window_opened_at(uid, hid)
        await core.sweep_stepup_caps()
        check("fereastră nouă a owner-ului ataşat → nu se blochează, authorized_at avansat",
              hub.locked is False and hub.authorized_at == new_open, str(hub.authorized_at))

        # ── 10. fereastra unui ALT cont, neataşat, NU re-autorizează terminalul ──
        await db.execute("INSERT INTO users(email, password_hash, created) VALUES(?,?,?)",
                         "x@b.co", security.hash_password("altaparola1"), time.time())
        other = (await db.fetchone("SELECT id FROM users WHERE email='x@b.co'"))["id"]
        hub.authorized_at = time.time() - security.STEPUP_WINDOW_MAX - 1
        security._stepup_windows.clear()
        security.open_stepup_window(other, hid)
        await core.sweep_stepup_caps()
        check("fereastra altui cont (neataşat) nu prelungeşte → blocat", hub.locked is True)

        # ── 11. reataşare cu hub blocat → mesajul locked poartă motivul ──
        security.open_stepup_window(uid, hid)
        owner2 = FakeWS(tok)
        t_owner2 = asyncio.create_task(api.browser_ws(owner2, sid))
        await settle(lambda: bool(owner2.json_msgs("locked")))
        lk = owner2.json_msgs("locked")
        check("reataşare pe hub blocat → locked cu reason=stepup_max (fără scrollback)",
              lk and lk[-1].get("reason") == "stepup_max" and not owner2.binary, str(lk))

        # ── 12. host FĂRĂ 2FA: plafonul nu se aplică niciodată ──
        sid2 = "d" * 32
        await new_session(plain, sid2)
        p = FakeWS(tok)
        t_p = asyncio.create_task(api.browser_ws(p, sid2))
        await settle(lambda: sid2 in core.hubs and core.hubs[sid2].clients)
        h2 = core.hubs[sid2]
        h2.authorized_at = time.time() - 10 * security.STEPUP_WINDOW_MAX
        await core.sweep_stepup_caps()
        check("host fără 2FA: stepup_cap inactiv, nu se blochează",
              h2.stepup_cap is False and h2.locked is False)

        # ── 13. ataşare fără fereastră → blocată cu reason=stepup ──
        sid3 = "e" * 32
        await new_session(hid, sid3)
        security._stepup_windows.clear()
        w3 = FakeWS(tok)
        t3 = asyncio.create_task(api.browser_ws(w3, sid3))
        await settle(lambda: bool(w3.json_msgs("locked")))
        check("ataşare fără fereastră → locked reason=stepup",
              any(m.get("reason") == "stepup" for m in w3.json_msgs("locked")), w3.texts[-3:])

        # ── 14. (audit 2026-10-17, FL-T03) starea OSC 133 nu pleacă NICIODATĂ înaintea deciziei de
        #    step-up / blocare (3.5.13; review 3.6.13 L7): `init` o precede, iar `osc133` vine doar
        #    după un replay trimis (deblocat) sau în resync-ul de după unlock. Hub PRE-EXISTENT, cu
        #    starea sincronizată (B în transcriptul flush-uit) — exact cazul în care o reordonare în
        #    attach ar trimite-o unui client care încă n-a prezentat factorul.
        sid4 = "f" * 32
        await new_session(hid, sid4)
        row4 = await db.fetchone("SELECT * FROM sessions WHERE id=?", sid4)
        hub4 = core.get_or_create_hub(row4)
        await hub4._process_output(b"\x1b]133;A\x07$ \x1b]133;B\x07")
        hub4._flush()
        span4 = {"end": hub4.out_f.tell(), "limit": 4096, "gen": hub4.out_gen}
        check("precondiţie: hub-ul are starea OSC 133 sincronizată (B în transcript)",
              hub4.osc133_state(span4) == {"integrated": True, "last": "B", "synced": True},
              hub4.osc133_state(span4))
        security._stepup_windows.clear()
        w4 = FakeWS(tok)
        t4 = asyncio.create_task(api.browser_ws(w4, sid4))
        await settle(lambda: bool(w4.json_msgs("locked")))
        await asyncio.sleep(0.3)                           # un osc133 întârziat ar avea timp să apară
        k4 = list(w4.seq)
        i_lock = k4.index("locked") if "locked" in k4 else -1
        check("ataşare fără fereastră pe hub cu OSC 133 sincronizat: niciun `osc133` înainte de `locked`",
              i_lock >= 0 and "osc133" not in k4[:i_lock], k4)
        check("… şi nici după, cât e blocat: niciun `osc133`, niciun octet (starea vine doar cu replay-ul)",
              "osc133" not in k4 and "bytes" not in k4, k4)
        init4 = w4.json_msgs("init")
        check("… `init` precede decizia şi NU poartă starea OSC 133 (review 3.6.13 L7)",
              len(init4) == 1 and "osc133" not in init4[0] and k4.index("init") < i_lock, init4)
        # unlock cu factor proaspăt: ordinea 3.6.13 ţine şi aici — locked → unlocked → resync → tail →
        # osc133 (sincronizat, B), niciun octet înaintea `resync`
        await db.execute("UPDATE users SET totp_last_counter=NULL WHERE id=?", uid)   # anti-replay TOTP
        w4.push({"type": "unlock", "totp": totp_mod.generate(secret)})
        # aşteptăm un osc133 NOU (resync-ul de unlock), nu unul scurs înaintea deciziei — altfel, în
        # cazul de regresie, verificările de mai jos ar citi secvenţa de dinainte de unlock
        n0 = len(w4.json_msgs("osc133"))
        await settle(lambda: len(w4.json_msgs("osc133")) > n0)
        k4 = list(w4.seq)
        pos = {k: (k4.index(k) if k in k4 else -1) for k in ("locked", "unlocked", "resync", "bytes", "osc133")}
        check("după unlock: locked → unlocked → resync → tail → osc133 (ordinea 3.6.13 ţine)",
              0 <= pos["locked"] < pos["unlocked"] < pos["resync"] < pos["bytes"] < pos["osc133"], k4)
        check("… niciun octet şi niciun osc133 înaintea `resync`-ului de deblocare",
              "bytes" not in k4[:pos["resync"]] and "osc133" not in k4[:pos["resync"]], k4)
        osc4 = w4.json_msgs("osc133")
        check("… starea trimisă după tail e cea sincronizată (last=B, synced)",
              len(osc4) == 1 and osc4[0].get("last") == "B" and osc4[0].get("synced") is True, osc4)

        # ── 15. (audit 3.9.1, L-1) Require 2FA pornit pe un host cu terminale DEJA ataşate → blocate ──
        check("precondiţie: terminalul de pe hostul fără 2FA e deblocat", h2.locked is False and not h2.stepup_cap)
        share2 = security.new_token()
        await db.execute("UPDATE sessions SET share_token=?, share_expires=?, share_writable=1,"
                         " share_by=?, share_by_id=?, share_by_session=? WHERE id=?",
                         security.sha256_hex(share2), time.time() + 3600, "a@b.co", uid, security.sha256_hex(tok), sid2)
        g2 = FakeWS(None)
        t_g2 = asyncio.create_task(api.shared_ws(g2, share2))
        await settle(lambda: len(h2.clients) == 2)
        g2c = [x for x in h2.clients if not x.is_owner]
        check("precondiţie: invitat writable ataşat, deblocat", len(g2c) == 1 and not g2c[0].locked)
        r = await c.post("/api/hosts/%d/require-2fa" % plain, json={"enabled": True})
        check("Require 2FA pornit → 200", r.status_code == 200, r.text[:160])
        check("L-1: terminalul deja ataşat se blochează pe loc", h2.locked is True)
        check("L-1: …motivul = 2fa_enabled (textul lui în overlay)", h2.lock_reason == "2fa_enabled")
        # anunţul pleacă în fundal (M1): blocarea e deja aplicată, mesajul vine imediat după
        await settle(lambda: any(m.get("reason") == "2fa_enabled" for m in p.json_msgs("locked"))
                     and g2.closed == 4403)
        check("L-1: …owner-ul primeşte {type: locked, reason: 2fa_enabled}",
              any(m.get("reason") == "2fa_enabled" for m in p.json_msgs("locked")), p.texts[-3:])
        check("activarea 2FA revocă linkul şi închide socketul invitatului",
              g2.closed == 4403 and bool(g2.json_msgs("revoked")) and g2c[0] not in h2.clients)
        check("L-1: …regimul 2FA (plafon + idle-lock), fără autorizare moştenită",
              h2.stepup_cap is True and h2.lock_idle == config.IDLE_LOCK_SECS and h2.authorized_at is None)
        src2 = []

        class _Src2:
            epoch = "ep"

            async def send_data(self, s, data):
                src2.append(data)
        core.session_sources[sid2] = _Src2()
        h2.attached = True                # sursa falsă n-are `attach`; testăm doar poarta de input
        await h2.handle_input(g2c[0], b"id\n")
        oc2 = [x for x in h2.clients if x.is_owner][0]
        await h2.handle_input(oc2, b"id\n")
        check("L-1: input-ul (invitat şi owner) e refuzat cât e blocat", src2 == [], str(src2))
        await db.execute("UPDATE users SET totp_last_counter=NULL WHERE id=?", uid)
        p.push({"type": "unlock", "totp": totp_mod.generate(secret)})
        await settle(lambda: not h2.locked)
        check("L-1: deblocare cu factor proaspăt (TOTP) → deblocat", h2.locked is False)
        await h2.handle_input(oc2, b"id\n")
        check("L-1: control: după deblocare input-ul owner-ului ajunge la sursă", src2 == [b"id\n"], str(src2))
        # Verificarea factorului suspendă cererea; între timp hub-ul se blochează.
        from unittest.mock import patch
        factor_started, factor_done = asyncio.Event(), asyncio.Event()
        async def delayed_factor(*args):
            factor_started.set()
            await factor_done.wait()
        oc2.writable = False
        before_fail = len(p.json_msgs("unlock_failed"))
        with patch.object(stepup, "require_fresh_factor", delayed_factor):
            p.push({"type": "unlock"})
            try:
                await asyncio.wait_for(factor_started.wait(), 3)
                await h2.lock("idle")
            finally:
                factor_done.set()
            await settle(lambda: len(p.json_msgs("unlock_failed")) > before_fail)
        check("watcherul nu deblochează hub-ul blocat în timpul verificării", h2.locked and
              len(p.json_msgs("unlock_failed")) > before_fail and p.json_msgs("unlock_failed")[-1]["code"] == "authz.denied")
        oc2.writable = True
        await h2.unlock(time.time())
        # M8: de acum hub-ul e tratat ca 2FA şi de plafonul de 60 min
        h2.authorized_at = time.time() - security.STEPUP_WINDOW_MAX - 1
        security._stepup_windows.clear()
        await core.sweep_stepup_caps()
        check("M8: după activare, plafonul de 60 min se aplică terminalului deja ataşat",
              h2.locked is True and h2.lock_reason == "stepup_max", (h2.locked, h2.lock_reason))

        # ── 15b. (verificare finală 3.9.1, M1 / L3) un client lent nu întârzie activarea 2FA ──
        class StuckClient:
            """Un browser care nu mai citeşte: `send_text` stă până la `gate`."""
            def __init__(self, gate, owner=True):
                self.gate, self.is_owner, self.user_id = gate, owner, (uid if owner else None)
                self.writable, self.locked, self.share_hash, self.id = True, False, None, ""
                self.sent = []

            def lock(self):
                self.locked = True

            def unlock(self):
                self.locked = False

            async def send_text(self, t):
                await self.gate.wait()
                self.sent.append(json.loads(t))
        slow = (await c.post("/api/hosts", json={"name": "slow"})).json()["id"]
        gate = asyncio.Event()
        slow_hubs = []
        for sx in ("1" * 32, "2" * 32):
            await new_session(slow, sx)
            hx = core.get_or_create_hub(await db.fetchone("SELECT * FROM sessions WHERE id=?", sx))
            hx.clients.add(StuckClient(gate))
            slow_hubs.append(hx)
        ep0 = security._forward_epoch
        try:
            r = await asyncio.wait_for(c.post("/api/hosts/%d/require-2fa" % slow, json={"enabled": True}), 3)
            returned = r.status_code == 200
        except asyncio.TimeoutError:
            returned = False
        check("M1: activarea răspunde deşi clienţii hub-urilor nu citesc", returned)
        check("M1: …TOATE hub-urile hostului sunt blocate, cu clienţii lor, înainte de orice anunţ",
              all(hx.locked and hx.lock_reason == "2fa_enabled" and all(x.locked for x in hx.clients)
                  for hx in slow_hubs), [(hx.locked, hx.lock_reason) for hx in slow_hubs])
        check("M1: …biletele de forward invalidate şi lock-ul global eliberat",
              security._forward_epoch != ep0 and not stepup.REQUIRE_2FA_LOCK.locked())
        gate.set()
        await settle(lambda: all(any(m.get("type") == "locked" for m in x.sent)
                                 for hx in slow_hubs for x in hx.clients))
        check("M1: …anunţul `locked` ajunge după ce clientul citeşte din nou",
              all(any(m.get("type") == "locked" for m in x.sent) for hx in slow_hubs for x in hx.clients))

        # ── 15c. (verificare finală 3.9.1, M6) oprirea 2FA readuce hub-urile la regimul normal ──
        ha, hb = slow_hubs
        await ha.unlock(time.time())                  # owner-ul s-a deblocat cu factorul lui
        guest_a = StuckClient(gate, owner=False)
        guest_a.locked = True                         # blocat doar fiindcă operatorul lipsea
        ha.clients.add(guest_a)
        await db.execute("UPDATE users SET totp_last_counter=NULL WHERE id=?", uid)
        r = await c.post("/api/hosts/%d/require-2fa" % slow,
                         json={"enabled": False, "stepup_totp": totp_mod.generate(secret)})
        check("M6: oprirea Require 2FA (cu factor) → 200", r.status_code == 200, r.text[:160])
        check("M6: …hub-ul deblocat iese din regimul 2FA (fără plafon, fără idle-lock) şi rămâne deblocat",
              not ha.stepup_cap and ha.lock_idle == 0 and not ha.locked, (ha.stepup_cap, ha.lock_idle, ha.locked))
        await settle(lambda: any(m.get("type") == "unlocked" for m in guest_a.sent))
        check("M6: …invitatul blocat doar de lipsa operatorului e deblocat şi anunţat",
              not guest_a.locked and any(m.get("type") == "unlocked" for m in guest_a.sent))
        check("M6: …hub-ul deja blocat rămâne blocat (se deblochează cu un factor), fără regim 2FA",
              hb.locked and not hb.stepup_cap)
        ha.authorized_at = time.time() - security.STEPUP_WINDOW_MAX - 1
        ha.last_interaction = time.time() - 10 * config.IDLE_LOCK_SECS
        security._stepup_windows.clear()
        await core.sweep_stepup_caps()
        await core.sweep_idle_locks()
        await ha.sync_guests()
        check("M6: …nici plafonul, nici idle-lock-ul, nici regula operatorului nu-l mai blochează",
              not ha.locked and not guest_a.locked, (ha.locked, ha.lock_reason, guest_a.locked))
        r = await c.post("/api/hosts/%d/require-2fa" % slow, json={"enabled": True})
        check("M6: re-activare pe acelaşi hub → blocat din nou, în regim 2FA",
              r.status_code == 200 and ha.locked and ha.stepup_cap and ha.lock_idle == config.IDLE_LOCK_SECS)
        for hx in slow_hubs:
            hx.clients.clear()

        # ── 15d. (verificare finală 3.9.1, M2) o dezactivare concurentă nu anulează o activare ──
        race = (await c.post("/api/hosts", json={"name": "race"})).json()["id"]
        real_stepup = stepup.require_host_stepup
        paused, release = asyncio.Event(), asyncio.Event()
        calls = []

        async def slow_stepup(host_id, *a, **kw):
            calls.append(host_id)
            await real_stepup(host_id, *a, **kw)  # politica citită ACUM: hostul încă fără 2FA → fără factor
            if len(calls) == 1:                  # dezactivarea a trecut de verificare; scrierea întârzie
                paused.set()
                await release.wait()
        stepup.require_host_stepup = slow_stepup
        try:
            t_off = asyncio.create_task(c.post("/api/hosts/%d/require-2fa" % race, json={"enabled": False}))
            await asyncio.wait_for(paused.wait(), 3)
            t_on = asyncio.create_task(c.post("/api/hosts/%d/require-2fa" % race, json={"enabled": True}))
            await asyncio.sleep(0.2)              # activarea are timp să se scrie, dacă nu aşteaptă
            release.set()
            r_off, r_on = await asyncio.wait_for(asyncio.gather(t_off, t_on), 5)
        finally:
            stepup.require_host_stepup = real_stepup
        final = (await db.fetchone("SELECT require_2fa FROM hosts WHERE id=?", race))["require_2fa"]
        check("M2: dezactivare (fără factor, host încă fără 2FA) concurentă cu o activare → starea finală = activat",
              r_off.status_code == 200 and r_on.status_code == 200 and final == 1,
              (r_off.status_code, r_on.status_code, final))
        # re-verificarea sub lock: politica s-a schimbat faţă de cea sub care s-a verificat factorul
        from app import hosts_api
        try:
            await hosts_api._commit_require_2fa(race, False, seen=False)
            code = None
        except Exception as e:                   # noqa: BLE001
            code = getattr(e, "code", repr(e))
        final = (await db.fetchone("SELECT require_2fa FROM hosts WHERE id=?", race))["require_2fa"]
        check("M2: dezactivare autorizată sub politica veche, hostul între timp pe 2FA → 409, flagul rămâne",
              code == "host.require2faChanged" and final == 1, (code, final))

        # ── 16. (audit 3.9.1, M2) fără criptare: o revocare în timpul replay-ului → niciun istoric ──
        plain2 = (await c.post("/api/hosts", json={"name": "plain2"})).json()["id"]
        sid6 = "a" * 32
        await new_session(plain2, sid6)
        o6 = FakeWS(tok)
        t_o6 = asyncio.create_task(api.browser_ws(o6, sid6))
        await settle(lambda: sid6 in core.hubs and core.hubs[sid6].clients)
        orig_replay = core.attach_replay

        async def replay_then_revoke(*a, **kw):
            await db.execute("UPDATE sessions SET share_token=NULL, share_expires=NULL WHERE id=?", sid6)
            return b"SECRET-HISTORY"
        results = {}
        for label, revoke in (("revocat", True), ("control", False)):
            st6 = security.new_token()
            await db.execute("UPDATE sessions SET share_token=?, share_expires=?, share_writable=0,"
                             " share_by=?, share_by_id=?, share_by_session=? WHERE id=?",
                             security.sha256_hex(st6), time.time() + 3600, "a@b.co", uid,
                             security.sha256_hex(tok), sid6)

            async def plain_replay(*a, **kw):
                return b"SECRET-HISTORY"
            core.attach_replay = replay_then_revoke if revoke else plain_replay
            g6 = FakeWS(None)
            t_g6 = asyncio.create_task(api.shared_ws(g6, st6))
            await settle(lambda: g6.closed is not None or any(b"SECRET" in b for b in g6.binary), 3)
            core.attach_replay = orig_replay
            results[label] = (any(b"SECRET" in b for b in g6.binary), g6.closed)
            await g6.inbox.put({"type": "websocket.disconnect"})
            try:
                await asyncio.wait_for(t_g6, 5)
            except Exception:                      # noqa: BLE001
                t_g6.cancel()
        check("M2: link revocat în timpul replay-ului → invitatul NU primeşte scrollback-ul (refuzat)",
              results["revocat"] == (False, 4403), results)
        check("M2: control — fără revocare, scrollback-ul ajunge", results["control"][0] is True, results)

        for ws_, t_ in ((owner, t_owner), (guest, t_guest), (owner2, t_owner2), (p, t_p), (w3, t3), (w4, t4),
                        (g2, t_g2), (o6, t_o6)):
            await ws_.inbox.put({"type": "websocket.disconnect"})
            try:
                await asyncio.wait_for(t_, 5)
            except Exception:                              # noqa: BLE001
                t_.cancel()

    for h in list(core.hubs.values()):
        try:
            h.teardown()
        except Exception:                                  # noqa: BLE001
            pass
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
