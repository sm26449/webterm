"""Un host compromis nu poate epuiza resursele gateway-ului prin sesiuni inventate.

Plafonul de sesiuni era impus DOAR de agent (`MAX_SESSIONS` din `ptyd.py`), iar comentariul de
lângă `MAX_SESSIONS_HINT` o spunea pe faţă: „limita e impusă de agent; o replicăm aici doar
pentru mesajul de eroare". Exact garanţia pe care un agent compromis o ignoră.

Un singur heartbeat cu 400 de sid-uri uuid4 valide (auditul a folosit 3000) producea 3000 de rânduri în `sessions` şi
6000 de fişiere pe disc — `.out` şi `.cast` se creează în `SessionHub.__init__`, înainte de
orice octet de output. Repetat cu sid-uri noi la fiecare heartbeat, umple discul gateway-ului,
iar atunci nu cade hostul compromis, ci TOATĂ flota. Găsit de un audit extern.

Testul reproduce atacul şi cere trei lucruri: plafonul ţine, sesiunile legitime dinainte nu
sunt afectate, iar refuzul e VIZIBIL (jurnal de evenimente), nu tăcut — un host care raportează
mai multe sesiuni decât poate avea ori e stricat, ori minte, şi în ambele cazuri se anunţă.
"""
import asyncio
import math
import os
import sys
import tempfile
import time
import uuid

os.environ["WEBTERM_DATA_DIR"] = tempfile.mkdtemp()
os.environ["WEBTERM_PUBLIC_URL"] = "http://localhost:8000"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "gateway"))

from app import config, core, db, security  # noqa: E402

ok = 0
total = 0


def check(name, cond, detail=""):
    global ok, total
    total += 1
    ok += 1 if cond else 0
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + ("" if cond else f"  --  {detail}"))


class FakeConn:
    """Un agent compromis: raportează ce vrea, nu răspunde la nimic."""
    def __init__(self, host_id):
        self.host_id = host_id
        self.epoch = "e1"
        self.backend = "tmux"
        self.agent_version = 38
        self.metrics = {}
        self.host_name = "compromis"
        self.link = {}

    async def request(self, *a, **k):
        raise core.AgentGone()

    async def send_ctrl(self, *a, **k):
        pass

    async def attach(self, *a, **k):
        raise core.AgentGone()


# Hub-ul real deschide fişiere şi vorbeşte cu agentul; noi testăm PLAFONUL, nu ataşarea.
# Îl înlocuim cu un contor, ca testul să rămână despre ce am schimbat.
HUBS = []


def _fake_hub(row):
    """Hub-ul real deschide fişiere şi vorbeşte cu agentul. Stub-ul trebuie să aibă TOATE
    metodele pe care `reconcile` le cheamă — altfel un AttributeError lasă firul aiosqlite viu
    şi testul pare că atârnă, în loc să pice cu traceback."""
    class H:
        sid = row["id"]

        async def ensure_attached(self, conn):
            pass

        async def mark_lost(self, reason):
            pass

        async def detach(self, *a, **k):
            pass
    HUBS.append(row["id"])
    return H()


async def main():
    core.get_or_create_hub = _fake_hub
    config.ensure_dirs()
    security.init_crypto(config.load_secret())
    await db.connect()
    await db.execute(
        "INSERT INTO hosts(name, token_hash, token_encrypted, connection_type, created)"
        " VALUES(?,?,?,?,?)",
        "compromis", "h", security.encrypt_secret("t"), "agent", 0)
    hid = (await db.fetchone("SELECT id FROM hosts WHERE name='compromis'"))["id"]
    conn = FakeConn(hid)

    def flood(n):
        return {"event": "heartbeat", "epoch": "e1", "agent_version": 38,
                "sessions": [{"sid": uuid.uuid4().hex, "alive": True,
                              "rows": 24, "cols": 80} for _ in range(n)]}

    # ── atacul: mult peste plafon, dintr-un singur heartbeat ──
    await core.reconcile(conn, flood(400))
    n = (await db.fetchone(
        "SELECT COUNT(*) AS c FROM sessions WHERE host_id=?", hid))["c"]
    check("adopţia e plafonată (nu 400 de sesiuni dintr-un heartbeat)",
          n <= core.MAX_SESSIONS_HINT, f"{n} rânduri adoptate")

    check("nu s-au creat huburi (deci fişiere de transcript) peste plafon",
          len(HUBS) <= core.MAX_SESSIONS_HINT, f"{len(HUBS)} huburi")

    ev = await db.fetchall(
        "SELECT event, detail FROM agent_events WHERE host_id=? AND event='adoption_refused'", hid)
    check("refuzul e VIZIBIL în jurnalul de evenimente, nu tăcut", bool(ev), str(ev))

    # ── al doilea val, cu sid-uri NOI: nu trebuie să mai crească ──
    await core.reconcile(conn, flood(400))
    n2 = (await db.fetchone(
        "SELECT COUNT(*) AS c FROM sessions WHERE host_id=?", hid))["c"]
    check("un al doilea val nu mai adaugă nimic (creşterea nu e nemărginită)",
          n2 == n, f"{n} → {n2}")

    # ── un agent CINSTIT, sub plafon, merge normal ──
    await db.execute("DELETE FROM sessions WHERE host_id=?", hid)
    HUBS.clear()
    await core.reconcile(conn, flood(3))
    n3 = (await db.fetchone(
        "SELECT COUNT(*) AS c FROM sessions WHERE host_id=?", hid))["c"]
    check("adopţia normală (3 sesiuni) nu e afectată de plafon", n3 == 3, str(n3))

    # ── un sid care e deja al ALTUI host (aceeaşi maşină înrolată de două ori, tmux comun) ──
    # Înainte: IntegrityError pe cheia primară, care rupea tot ciclul de reconciliere, la fiecare
    # heartbeat. Acum: sid-ul străin nu se adoptă (rămâne al hostului lui), restul merge.
    await db.execute(
        "INSERT INTO hosts(name, token_hash, token_encrypted, connection_type, created)"
        " VALUES(?,?,?,?,?)",
        "vechi", "h2", security.encrypt_secret("t"), "agent", 0)
    old_hid = (await db.fetchone("SELECT id FROM hosts WHERE name='vechi'"))["id"]
    foreign = uuid.uuid4().hex
    await db.execute(
        "INSERT INTO sessions(id, host_id, title, state, created, rows, cols) VALUES(?,?,?,?,?,?,?)",
        foreign, old_hid, "s", "live", 0, 24, 80)
    fresh = uuid.uuid4().hex
    raised = None
    try:
        await core.reconcile(conn, {"event": "heartbeat", "epoch": "e1", "agent_version": 38,
                                    "sessions": [{"sid": foreign, "alive": True, "rows": 24, "cols": 80},
                                                 {"sid": fresh, "alive": True, "rows": 24, "cols": 80}]})
    except Exception as e:                       # noqa: BLE001 — exact ce verificăm
        raised = e
    check("un sid al altui host nu rupe reconcilierea", raised is None, repr(raised))
    owner = (await db.fetchone("SELECT host_id FROM sessions WHERE id=?", foreign))["host_id"]
    check("sid-ul străin rămâne al hostului lui (nu trece la alt host)", owner == old_hid, str(owner))
    got = await db.fetchone("SELECT host_id FROM sessions WHERE id=?", fresh)
    check("sesiunea nouă de după el e adoptată normal", bool(got) and got["host_id"] == hid, str(got))
    check("pentru sid-ul străin nu se creează hub (deci nici fişiere de transcript)",
          foreign not in HUBS, str(HUBS[-3:]))

    # ── plafon strâmt: sid-ul străin NU consumă locul unei adopţii reale ──
    # Un singur loc liber; raportul pune sid-ul străin ÎNAINTEA celui nou. Înainte, străinul lua
    # locul, sesiunea nouă era refuzată şi apărea un `adoption_refused` fals.
    live = (await db.fetchone(
        "SELECT COUNT(*) AS c FROM sessions WHERE host_id=? AND state IN ('live','creating')", hid))["c"]
    for _ in range(core.MAX_SESSIONS_HINT - 1 - live):
        await db.execute(
            "INSERT INTO sessions(id, host_id, title, state, created, rows, cols) VALUES(?,?,?,?,?,?,?)",
            uuid.uuid4().hex, hid, "s", "live", 0, 24, 80)
    ev_before = (await db.fetchone(
        "SELECT COUNT(*) AS c FROM agent_events WHERE host_id=? AND event='adoption_refused'", hid))["c"]
    tight = uuid.uuid4().hex
    await core.reconcile(conn, {"event": "heartbeat", "epoch": "e1", "agent_version": 38,
                                "sessions": [{"sid": foreign, "alive": True, "rows": 24, "cols": 80},
                                             {"sid": tight, "alive": True, "rows": 24, "cols": 80}]})
    got = await db.fetchone("SELECT host_id FROM sessions WHERE id=?", tight)
    check("plafon strâmt: sesiunea nouă e adoptată deşi un sid străin o precede",
          bool(got) and got["host_id"] == hid, str(got))
    ev_after = (await db.fetchone(
        "SELECT COUNT(*) AS c FROM agent_events WHERE host_id=? AND event='adoption_refused'", hid))["c"]
    check("plafon strâmt: niciun `adoption_refused` fals", ev_after == ev_before, f"{ev_before} → {ev_after}")
    check("plafon strâmt: tot fără hub pentru sid-ul străin", foreign not in HUBS, str(HUBS[-3:]))

    await db.execute("UPDATE sessions SET state='closed', adopted_at=? WHERE host_id=?", time.time(), hid)
    await core.reconcile(conn, flood(1))
    count = await db.fetchone("SELECT COUNT(*) AS n FROM sessions WHERE host_id=? AND state='live'", hid)
    check("closing sessions does not reset the adoption budget", count["n"] == 0)

    # ── o sesiune CUNOSCUTĂ care revine nu consumă din plafonul de adopţie ──
    # Hostul e la plafon (mai sus). O sesiune creată din gateway (fără `adopted_at`), marcată
    # 'lost' la căderea agentului şi raportată din nou vie, revine pe rândul ei existent.
    back = uuid.uuid4().hex
    await db.execute(
        "INSERT INTO sessions(id, host_id, title, state, created, rows, cols) VALUES(?,?,?,?,?,?,?)",
        back, hid, "known", "lost", 0, 24, 80)
    budget_sql = ("SELECT COUNT(*) AS retained, COUNT(CASE WHEN adopted_at>? THEN 1 END) AS recent"
                  " FROM sessions WHERE host_id=? AND adopted_at IS NOT NULL")
    before = tuple(await db.fetchone(budget_sql, time.time() - 3600, hid))
    refused_before = (await db.fetchone(
        "SELECT COUNT(*) AS c FROM agent_events WHERE host_id=? AND event='adoption_refused'", hid))["c"]
    await core.reconcile(conn, {"event": "heartbeat", "epoch": "e1", "agent_version": 38,
                                "sessions": [{"sid": back, "alive": True, "rows": 24, "cols": 80}]})
    row = await db.fetchone("SELECT state, adopted_at FROM sessions WHERE id=?", back)
    after = tuple(await db.fetchone(budget_sql, time.time() - 3600, hid))
    refused_after = (await db.fetchone(
        "SELECT COUNT(*) AS c FROM agent_events WHERE host_id=? AND event='adoption_refused'", hid))["c"]
    check("a known session that comes back is live again although the host is at its adoption cap",
          row["state"] == "live", str(tuple(row)))
    check("a returning known session uses none of the adoption budget",
          row["adopted_at"] is None and after == before and refused_after == refused_before,
          f"{before} → {after}, refused {refused_before} → {refused_after}")
    await db.execute("UPDATE sessions SET state='closed' WHERE id=?", back)
    # ── câmpurile raportate de agent sunt mărginite ──
    await core.reconcile(conn, {
        "event": "heartbeat", "epoch": "e1", "sessions": [],
        "hostname": "H" * 10000, "user": "U" * 10000,
        "metrics": {"cpu_pct": 5, "evil": "x" * 10000, "nested": {"a": 1}}})
    row = await db.fetchone("SELECT hostname, agent_user FROM hosts WHERE id=?", hid)
    # audit 2026-11-29 #1: un nume invalid (prea lung) nu se mai scrie deloc, nici tăiat
    check("hostname raportat de agent: niciodată peste 255 (invalid = ignorat)",
          len(row["hostname"] or "") <= 255, str(len(row["hostname"] or "")))
    check("user raportat de agent: niciodată peste 255 (invalid = ignorat)",
          len(row["agent_user"] or "") <= 255, str(len(row["agent_user"] or "")))
    check("metricile păstrează doar chei cunoscute, numerice",
          conn.metrics == {"cpu_pct": 5}, str(conn.metrics))

    # Un agent ostil nu poate nici umfla răspunsul, nici sparge serializarea JSON.
    # `json.loads` acceptă literalul `Infinity` de pe fir, dar `JSONResponse` refuză să-l
    # serializeze — deci `inf` transforma pagina hostului în 500 până când agentul se cuminţea.
    await core.reconcile(conn, {
        "event": "heartbeat", "epoch": "e1", "sessions": [],
        "metrics": dict({"k%d" % i: i for i in range(50000)},
                        cpu_pct=float("inf"), load1=float("nan"), mem_used=7)})
    check("numărul de chei de metrici e plafonat", len(conn.metrics) <= 64, str(len(conn.metrics)))
    check("cheile inventate sunt aruncate",
          all(k in core.METRIC_KEYS for k in conn.metrics), str(list(conn.metrics)[:5]))
    check("inf/nan nu ajung în răspuns (ar da 500 la GET /api/hosts/{id})",
          all(math.isfinite(v) for v in conn.metrics.values()), str(conn.metrics))
    await core.reconcile(conn, {"epoch": "e1", "agent_version": float("inf"), "backend": []})
    row = await db.fetchone("SELECT backend,agent_version FROM hosts WHERE id=?", hid)
    check("invalid agent scalars cannot persist", tuple(row) == (None, None))
    import json as _json
    _json.dumps(conn.metrics, allow_nan=False)      # exact ce face JSONResponse
    check("metricile chiar se pot serializa ca JSON strict", True)

    hub = object.__new__(core.SessionHub)
    hub.closed, hub.sid = False, "test"
    hub._replay_end = asyncio.Event()
    class BufferedSource:
        async def attach(self, sid, offset):
            for chunk in (b"ab", b"cd", b"ef"):
                await hub.on_output(chunk)
            return {"ok": True}

    class Guest:
        is_owner, share_hash = False, "old"
        def lock(self):
            pass
    hub.clients = {Guest()}
    gone = hub.drop_guests({"old"})
    check("a replaced live link drops its guests and stays retired for admissions in flight",
          len(gone) == 1 and not hub.clients and "old" in hub.retired_shares
          and "new" not in hub.retired_shares)
    hub.drop_guests({"h%d" % i for i in range(300)})
    check("the retired-link memory of a long-lived hub stays bounded", len(hub.retired_shares) == 256)

    # un invitat cu socketul blocat nu amână anunţul celorlalţi şi nici roster-ul operatorilor
    class NoticeWS:
        def __init__(self):
            self.closed = None
        async def close(self, code=1000):
            self.closed = code
    class Notified:
        def __init__(self, stalled=False):
            self.ws, self.texts, self.stalled = NoticeWS(), [], stalled
        async def send_text(self, text):
            if self.stalled:
                await asyncio.Event().wait()
            self.texts.append(text)
    rosters = []
    async def roster():
        rosters.append(1)
    hub.broadcast_roster = roster
    stuck, fine = Notified(stalled=True), Notified()
    from unittest.mock import patch
    with patch.object(core, "REVOKE_NOTIFY_TIMEOUT", 1.0):
        group = asyncio.create_task(hub.notify_revoked([stuck, fine]))
        while fine.ws.closed is None and not group.done():
            await asyncio.sleep(0)
        check("healthy guest closes while the slow notice is still pending",
              fine.ws.closed == 4403 and stuck.ws.closed is None and len(fine.texts) == 1
              and not rosters and not group.done())
        await asyncio.wait_for(group, 2)
        check("stalled notice still gets a close attempt and the roster follows",
              stuck.ws.closed == 4403 and rosters == [1])

    async def broken_send(text):
        raise OSError("disconnected")
    broken = Notified()
    broken.send_text = broken_send
    await hub.notify_revoked([broken])
    check("send failure still attempts close", broken.ws.closed == 4403)

    active = set()
    started = asyncio.Event()
    async def stalled_close(code):
        task = asyncio.current_task()
        active.add(task)
        if len(active) == 2:
            started.set()
        try:
            await asyncio.Event().wait()
        finally:
            active.remove(task)
    async def stalled_roster():
        await asyncio.Event().wait()
    batch = [Notified() for _ in range(8)]
    for guest in batch:
        guest.ws.close = stalled_close
    with patch.object(core, "REVOKE_NOTIFY_WORKERS", 2):
        group = asyncio.create_task(hub.notify_revoked(batch))
        await asyncio.wait_for(started.wait(), 1)
        group.cancel()
        await asyncio.gather(group, return_exceptions=True)
        check("cancelling the batch drains its bounded workers and pending closes",
              group.cancelled() and not active and sum(bool(g.texts) for g in batch) == 2)
    with patch.object(core, "REVOKE_NOTIFY_TIMEOUT", 0.05), patch.object(
            core, "REVOKE_ROSTER_TIMEOUT", 0.05), patch.object(hub, "broadcast_roster", stalled_roster):
        await asyncio.wait_for(hub.notify_revoked(batch[:1]), 1)
    check("a stalled close and a stalled owner roster release the notification task", not active)

    limit = core.ATTACH_BUFFER_BYTES
    try:
        core.ATTACH_BUFFER_BYTES = 5
        _, buffered = await hub._buffered_attach(BufferedSource(), 0)
        check("attach discards the over-budget batch", buffered is None and hub._attach_buffer is None)
        core.ATTACH_BUFFER_BYTES = 6
        _, buffered = await hub._buffered_attach(BufferedSource(), 0)
        check("next attach accepts the exact budget and retains frame order", buffered == [b"ab", b"cd", b"ef"])
    finally:
        core.ATTACH_BUFFER_BYTES = limit

    await db.close()
    print(f"\n{ok}/{total} teste trecute")
    return ok == total


if __name__ == "__main__":
    sys.exit(0 if asyncio.run(main()) else 1)
