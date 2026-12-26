"""Idle-lock de securitate (host cu require_2fa): terminalul se blochează după inactivitate
(output suprimat + input refuzat server-side); reluarea cere un step-up passkey.
Testăm mașina de stări a hub-ului + sweep-ul + refuzul de input, fără WS real."""
import asyncio
import json
import os
import sys
import tempfile
import time

os.environ["WEBTERM_DATA_DIR"] = tempfile.mkdtemp()
os.environ.setdefault("WEBTERM_PUBLIC_URL", "http://127.0.0.1:8000")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "gateway"))

from app import core, db  # noqa: E402

ok = 0
total = 0


def check(name, cond, detail=""):
    global ok, total
    total += 1
    ok += 1 if cond else 0
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + ("" if cond else f"  --  {detail}"))


class FakeWS:
    def __init__(self):
        self.sent = []

    async def send_text(self, t):
        self.sent.append(t)


class FakeSource:
    def __init__(self):
        self.epoch = "ep"
        self.got_input = []

    async def attach(self, sid, off):
        return {"ok": True, "replay_start": off or 0}

    async def resize(self, sid, r, c):
        pass

    async def send_data(self, sid, data):
        self.got_input.append(data)


async def main():
    await db.connect()
    sid = "a" * 32
    await db.execute(
        "INSERT INTO sessions(id,host_id,title,state,created,rows,cols) VALUES(?,?,?,?,?,?,?)",
        sid, 1, "t", "live", time.time(), 24, 80)
    row = await db.fetchone("SELECT * FROM sessions WHERE id=?", sid)
    hub = core.get_or_create_hub(row)
    src = FakeSource()
    core.session_sources[sid] = src           # sursă per-sesiune (evită source_for/agent)
    client = core.BrowserClient(FakeWS(), hub)
    hub.clients.add(client)

    # ---- lock() ----
    hub.lock_idle = 300
    await hub.lock()
    check("lock: hub.locked", hub.locked is True)
    check("lock: clientul e marcat locked", client.locked is True)
    check("lock: broadcast 'locked' către client", any('"locked"' in t for t in client.ws.sent))

    # ---- input REFUZAT cât e blocat ----
    await hub.handle_input(client, b"secret-typing")
    check("input refuzat server-side cât e blocat", src.got_input == [], src.got_input)

    # ---- output SUPRIMAT cât e blocat ----
    client.push(b"output-secret")
    check("output suprimat (marcat missed, nu în coadă)", client._missed_while_paused is True)

    # ---- unlock() ----
    await hub.unlock()
    check("unlock: hub.locked False", hub.locked is False)
    check("unlock: clientul deblocat", client.locked is False)
    check("unlock: broadcast 'unlocked'", any('"unlocked"' in t for t in client.ws.sent))

    # ---- input ACCEPTAT după unlock ----
    await hub.handle_input(client, b"cmd")
    await asyncio.sleep(0.05)
    check("input acceptat după unlock", b"cmd" in src.got_input, src.got_input)

    # ---- sweep_idle_locks: blochează un hub 2FA idle ----
    hub.locked = False
    hub.lock_idle = 300
    hub.last_interaction = time.time() - 999      # idle demult
    await core.sweep_idle_locks()
    check("sweep: hub idle > prag → blocat", hub.locked is True)

    # hub NEidle → NU se blochează
    hub2row = dict(row); hub2row["id"] = "b" * 32
    await db.execute(
        "INSERT INTO sessions(id,host_id,title,state,created,rows,cols) VALUES(?,?,?,?,?,?,?)",
        "b" * 32, 1, "t", "live", time.time(), 24, 80)
    r2 = await db.fetchone("SELECT * FROM sessions WHERE id=?", "b" * 32)
    hub2 = core.get_or_create_hub(r2)
    hub2.lock_idle = 300
    hub2.last_interaction = time.time()           # activ acum
    await core.sweep_idle_locks()
    check("sweep: hub activ recent → NU se blochează", hub2.locked is False)

    # lock_idle=0 (host fără 2FA) → niciodată blocat
    hub2.lock_idle = 0
    hub2.last_interaction = time.time() - 999
    await core.sweep_idle_locks()
    check("sweep: lock_idle=0 (fără 2FA) → nu se blochează", hub2.locked is False)

    # ---- 3.13.1: `lock_at` pentru bannerul de preaviz: secundele rămase calculate pe server ----
    hub3 = core.get_or_create_hub(row)
    hub3.locked = False
    hub3.lock_idle = 300
    hub3.last_interaction = time.time() - 100
    m = json.loads(hub3.lock_at_json())
    check("lock_at: lock_in = lock_idle - inactivitate (~200 s), lock_idle trimis",
          m["type"] == "lock_at" and 198 <= m["lock_in"] <= 200 and m["lock_idle"] == 300, m)
    hub3.last_interaction = time.time() - 999
    check("lock_at: termen depăşit → lock_in 0, nu negativ", json.loads(hub3.lock_at_json())["lock_in"] == 0)
    hub3.locked = True
    m = json.loads(hub3.lock_at_json())
    check("lock_at: hub blocat → fără termen (bannerul nu mai numără)", m["lock_in"] is None and m["lock_at"] is None)
    hub3.locked = False
    hub3.lock_idle = 0
    check("lock_at: fără idle-lock → fără termen", json.loads(hub3.lock_at_json())["lock_in"] is None)

    # ---- audit A6-1 (2026-12-26): `touch` de la un client BLOCAT nu ţine sesiunea trează ----
    # Hub deblocat doar pentru cine a dat factorul (unlock(allow=…)); un al doilea owner fără factor
    # rămâne blocat per-client. Fără garda din touch(), `{"type":"touch"}` trimis de el ar muta
    # hub.last_interaction şi sweep-ul n-ar mai bloca terminalul 2FA. Scoaterea gărzii nu pica niciun test.
    hub4 = core.get_or_create_hub(dict(row, id="d" * 32))
    hub4.locked = False
    hub4.lock_idle = 300
    hub4.last_interaction = 1000.0
    locked_owner = core.BrowserClient(FakeWS(), hub4)
    locked_owner.is_owner, locked_owner.writable, locked_owner.locked = True, True, True
    hub4.touch(locked_owner)
    check("touch: owner blocat per-client → last_interaction neschimbat (A6-1)",
          hub4.last_interaction == 1000.0, hub4.last_interaction)
    locked_owner.locked = False
    hub4.touch(locked_owner)
    check("touch: acelaşi owner deblocat → amână idle-lock-ul (controlul pozitiv)",
          hub4.last_interaction > 1000.0, hub4.last_interaction)

    for h in list(core.hubs.values()):
        try:
            h.teardown()
        except Exception:
            pass
    print(f"\n{ok}/{total} PASS", flush=True)
    os._exit(0 if ok == total else 1)


if __name__ == "__main__":
    asyncio.run(main())
