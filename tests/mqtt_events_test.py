"""Event publishing over MQTT — the restore hold and the Settings routes (3.9, phase 1 of
docs/design/EVENT-PUBLISHING.md §18; §11.4, §12), and phase 2: coverage, the snapshot, lineage,
route revisions and the retirement handoff (§4, §7, §11.3), restore / copy with a pending handoff.
Phase 3 adds the queue section.

Verifică: oprirea derivată la fiecare boot din chitanţă / legătură / restore_applied; nicio conexiune
cât timp e oprită (supervizor, test, conectare directă); decizia (Owner, re-auth, hold_rev,
original_stopped, original_inc pus în faţă şi deduplicat; copia: id nou, publicarea oprită,
credenţialele moştenite şterse); chitanţa malformată decisă şi curăţată peste restarturi; cea
ilizibilă refuzată; cădere de curent între decizie şi unlink; unlink-ul unei chitanţe schimbate
refuzat; un al doilea restore cât e oprit = id nou; scriitorul FULL; rutele (Owner pentru pornire şi
Reconnect, re-auth, gărzi `rev`); santinele: parola brokerului nu apare în răspunsuri, audit sau log.
"""
import asyncio
import io
import json
import logging
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
os.environ["WEBTERM_PUBLIC_URL"] = "http://localhost:8000"
import rbac_util as U  # noqa: E402  (pune WEBTERM_DATA_DIR / PUBLIC_URL înainte de app)

from app import backup, bootkeys, config, db, mqtthold, mqttlink  # noqa: E402
from app import mqttevents as ME  # noqa: E402
from app import security  # noqa: E402

C = U.Checker()
SENTINEL = "SENTINEL-MQTT-PW-41c7"
ERR_SENTINEL = "SENTINEL-BACKUP-ERR-77"   # un text de eroare: pe fir doar ca un cod
ORIGIN_URL = config.PUBLIC_URL


def receipt_path():
    return config.DATA_DIR / backup.RECEIPT_NAME


async def restart():
    """Ce face un boot nou pentru oprire: starea din memorie uitată, apoi derive()."""
    mqtthold.reset_for_tests()
    return await mqtthold.derive()


async def get(c):
    r = await c.get("/api/settings/mqtt")
    assert r.status_code == 200, r.text
    return r.json()


def body(**kw):
    base = {"rev": 0, "enabled": False, "url": "mqtts://broker.example.org", "username": "evershell",
            "password": "", "prefix": "evershell", "name": "", "current_password": U.OWNER_PW}
    base.update(kw)
    return base


async def routes_tests(owner, admin):
    print("── routes: save, Owner-only enable, re-auth, guards")
    st = await restart()
    C("no receipt, no identity → not held", st["derived"] and not st["held"], st)
    g = await get(owner)
    C("GET: defaults, no deployment id yet, no password", g["rev"] == 0 and not g["has_password"]
      and g["mqtt_id"] == "" and not g["hold"]["held"], g)
    r = await admin.post("/api/settings/mqtt", json=body(enabled=True, current_password="parolabuna1"))
    C("Admin cannot turn publishing on (403 mqttOwnerOnly)", r.status_code == 403
      and U.code(r) == "settings.mqttOwnerOnly", (r.status_code, U.code(r)))
    r = await admin.post("/api/settings/mqtt", json=body(current_password="gresit-rau"))
    C("save needs re-auth (wrong password → 401)", r.status_code == 401, r.status_code)
    r = await admin.post("/api/settings/mqtt", json=body(password=SENTINEL, current_password="parolabuna1"))
    C("Admin may save a disabled configuration (re-auth)", r.status_code == 200, r.text[:200])
    g = r.json()
    C("…stored: rev 1, has_password, the password never returned", g["rev"] == 1 and g["has_password"]
      and SENTINEL not in r.text, g)
    row = await db.fetchone("SELECT password_encrypted FROM mqtt_broker WHERE id=1")
    C("…the password is stored only as *_encrypted ciphertext", row["password_encrypted"]
      and SENTINEL not in row["password_encrypted"])
    r = await owner.post("/api/settings/mqtt", json=body(rev=0, enabled=True))
    C("stale rev → 409 mqttStale", r.status_code == 409 and U.code(r) == "settings.mqttStale", U.code(r))
    for url, code in (("mqtt://broker.example.org", "settings.mqttTlsRequired"),
                      ("mqtts://u:p@broker.example.org", "settings.mqttUrlInvalid"),
                      ("mqtts://127.0.0.1", "settings.mqttAddressRefused"),
                      ("mqtts://[::ffff:169.254.169.254]", "settings.mqttAddressRefused")):
        r = await owner.post("/api/settings/mqtt", json=body(rev=1, url=url))
        C("save refuses %s → %s" % (url, code), r.status_code == 400 and U.code(r) == code, (r.status_code, U.code(r)))
    r = await owner.post("/api/settings/mqtt", json=body(rev=1, prefix="$SYS"))
    C("save refuses a bad prefix", U.code(r) == "settings.mqttPrefixInvalid", U.code(r))
    r = await owner.post("/api/settings/mqtt", json=body(rev=1, ca_pem="junk"))
    C("save refuses a bad CA bundle", U.code(r) == "settings.mqttCaInvalid", U.code(r))
    r = await owner.post("/api/settings/mqtt", json=body(rev=1, enabled=True))
    g = r.json() if r.status_code == 200 else {}
    C("Owner turns publishing on (re-auth)", r.status_code == 200 and g.get("enabled"), r.text[:200])
    C("…the deployment id is created: 26 lower-case base32", mqtthold.valid_mqtt_id(g.get("mqtt_id")), g.get("mqtt_id"))
    binding = json.loads(await db.get_setting(mqtthold.K_BINDING))
    C("…and its binding {id, installation, origin}", binding == {"id": g["mqtt_id"], "installation": "legacy",
                                                                "origin": "http://localhost:8000"}, binding)
    C("…route revision bumped", g.get("rev") == 2, g.get("rev"))
    r = await owner.post("/api/settings/mqtt", json=body(rev=2, enabled=True, name="wt<b>"))
    C("a name-only change is not a route change (rev kept), the name is cleaned", r.status_code == 200
      and r.json()["rev"] == 2 and r.json()["name"] == "wtb", r.text[:200])
    r = await owner.post("/api/settings/mqtt", json=body(rev=2, enabled=True, name="wtb", current_password=""))
    C("an unchanged save needs no re-auth", r.status_code == 200, r.status_code)
    rows = await db.fetchall("SELECT detail FROM audit_log WHERE path LIKE '/api/settings/mqtt%'")
    det = " | ".join(x["detail"] or "" for x in rows)
    C("audited: broker host, changed field names, enabled old → new", "broker.example.org" in det
      and "enabled off → on" in det and "password" in det, det[:300])
    C("sentinel: the broker password is in no audit row", SENTINEL not in det)

    r = await admin.post("/api/settings/mqtt/reconnect", json={"rev": 2, "current_password": "parolabuna1"})
    C("Reconnect: Admin refused (Owner level)", r.status_code == 403 and U.code(r) == "settings.mqttOwnerOnly")
    r = await owner.post("/api/settings/mqtt/reconnect", json={"rev": 9, "current_password": U.OWNER_PW})
    C("Reconnect: stale rev → 409 mqttStale", r.status_code == 409 and U.code(r) == "settings.mqttStale", U.code(r))
    await db.execute("UPDATE mqtt_broker SET collision_rev=rev WHERE id=1")
    r = await owner.post("/api/settings/mqtt/reconnect", json={"rev": 2, "current_password": "gresit"})
    C("Reconnect: re-auth required", r.status_code == 401, r.status_code)
    r = await owner.post("/api/settings/mqtt/reconnect", json={"rev": 2, "current_password": U.OWNER_PW})
    row = await db.fetchone("SELECT collision_rev FROM mqtt_broker WHERE id=1")
    C("Reconnect (Owner, re-auth, rev) clears the persisted latch", r.status_code == 200 and row["collision_rev"] is None,
      (r.status_code, dict(row)))
    r = await owner.post("/api/settings/mqtt/test")
    C("test while not connected → not_connected (no socket: the link is not running)",
      r.status_code == 200 and r.json()["result"] == "not_connected", r.text[:200])
    r = await owner.post("/api/settings/mqtt/test")
    C("test: 1 / 5 s per user → 429 mqttTestRate", r.status_code == 429 and U.code(r) == "settings.mqttTestRate")


async def hold_tests(owner, admin):
    print("── the restore hold")
    mqtt_id = await db.get_setting(mqtthold.K_ID)
    await db.set_setting(mqtthold.K_LINEAGE, json.dumps(["1111111111111111", "2222222222222222"]))
    rid = backup.write_receipt("a" * 32, "legacy")
    st = await restart()
    C("a receipt holds; hold_rev = the receipt id", st["held"] and st["reasons"] == ("receipt",)
      and st["hold_rev"] == rid, st)
    rid2 = backup.write_receipt("b" * 32, "protected")
    st = await restart()
    C("a second restore while held → a new receipt id (an old decision cannot authorize it)", rid2 != rid
      and st["hold_rev"] == rid2)
    r = await owner.post("/api/settings/mqtt", json=body(rev=2, enabled=True, name="x"))
    C("save while held → 409 mqttHeld", r.status_code == 409 and U.code(r) == "settings.mqttHeld", U.code(r))
    await asyncio.sleep(5.1)                          # fereastra de test a contului
    r = await owner.post("/api/settings/mqtt/test")
    C("test while held → 409 mqttHeld", r.status_code == 409 and U.code(r) == "settings.mqttHeld", U.code(r))

    # niciun socket, pe nicio cale
    link = mqttlink.Link()
    link._backoff = lambda: 0.05
    await link.start()
    await asyncio.sleep(0.3)
    route = await mqttlink.load_route()
    direct = await link._connect(route, mqtt_id, path="direct")
    C("held: the supervisor stays held and the worker opened no socket", link.state == "held"
      and link.worker.sockets_opened == 0 and not link.worker.busy, (link.state, link.worker.sockets_opened))
    C("held: a direct connect is refused at the gate", direct is None and link.worker.sockets_opened == 0)
    try:
        await link.test_publish(77)
        tref = False
    except mqttlink.LinkError as e:
        tref = e.code == "settings.mqttHeld"
    C("held: the link's test path refuses", tref and link.worker.sockets_opened == 0)
    await link.stop()
    g = await get(owner)
    C("GET shows the hold (reasons, hold_rev, suggestion)", g["hold"]["held"] and g["hold"]["hold_rev"] == rid2
      and g["hold"]["suggest"] == "replaces", g["hold"])

    d = {"hold_rev": rid2, "decision": "replaces", "original_stopped": True, "current_password": U.OWNER_PW}
    r = await admin.post("/api/settings/mqtt/hold", json=dict(d, current_password="parolabuna1"))
    C("decision: Admin refused (Owner level)", r.status_code == 403 and U.code(r) == "settings.mqttOwnerOnly")
    r = await owner.post("/api/settings/mqtt/hold", json=dict(d, original_stopped=False))
    C("decision: replaces without original_stopped → 400 mqttHoldInvalid", U.code(r) == "settings.mqttHoldInvalid")
    r = await owner.post("/api/settings/mqtt/hold", json=dict(d, decision="maybe"))
    C("decision: unknown decision → 400 mqttHoldInvalid", U.code(r) == "settings.mqttHoldInvalid")
    r = await owner.post("/api/settings/mqtt/hold", json=dict(d, original_inc="xyz"))
    C("decision: a malformed original_inc → 400 mqttIncInvalid", U.code(r) == "settings.mqttIncInvalid", U.code(r))
    r = await owner.post("/api/settings/mqtt/hold", json=dict(d, hold_rev=rid))
    C("decision: an old hold_rev → 409 mqttStale", r.status_code == 409 and U.code(r) == "settings.mqttStale")
    r = await owner.post("/api/settings/mqtt/hold", json=dict(d, current_password="gresit"))
    C("decision: re-auth required", r.status_code == 401)
    C("…still held after every refusal", mqtthold.STATE["held"] and receipt_path().exists())

    # cădere de curent între decizie şi unlink: unlink-ul eşuează o dată
    orig_unlink = mqtthold._unlink_if_identity
    mqtthold._unlink_if_identity = lambda ident: False
    try:
        r = await owner.post("/api/settings/mqtt/hold", json=dict(d, original_inc="2222222222222222"))
    finally:
        mqtthold._unlink_if_identity = orig_unlink
    C("decision replaces (Owner, re-auth, hold_rev, original_stopped) → 200", r.status_code == 200, r.text[:300])
    C("…a failed unlink does not hold the same process", not mqtthold.STATE["held"]
      and mqtthold.STATE["unlink_failed"] and receipt_path().exists(), mqtthold.STATE)
    lin = json.loads(await db.get_setting(mqtthold.K_LINEAGE))
    C("…original_inc already in the lineage → moved to the front, deduplicated",
      lin == ["2222222222222222", "1111111111111111"], lin)
    C("…resolution recorded, binding rewritten, id kept", await db.get_setting(mqtthold.K_RESOLVED) == rid2
      and json.loads(await db.get_setting(mqtthold.K_BINDING))["id"] == mqtt_id
      and await db.get_setting(mqtthold.K_ID) == mqtt_id)
    st = await restart()
    C("next boot: the resolved receipt is only unlinked (not held)", not st["held"] and not receipt_path().exists()
      and not st["unlink_failed"], st)

    # unlink-ul unei chitanţe al cărei id s-a schimbat între commit şi unlink: refuzat
    rid3 = backup.write_receipt("c" * 32, "legacy")
    await restart()
    orig_commit = mqtthold.WRITER.commit
    swapped = {}

    async def commit_then_swap(stmts):
        await orig_commit(stmts)
        receipt_path().unlink()
        swapped["id"] = backup.write_receipt("d" * 32, "legacy")
    mqtthold.WRITER.commit = commit_then_swap
    try:
        r = await owner.post("/api/settings/mqtt/hold", json=dict(d, hold_rev=rid3))
    finally:
        mqtthold.WRITER.commit = orig_commit
    C("a receipt replaced between the commit and the unlink is NOT removed",
      r.status_code == 200 and receipt_path().exists() and backup.read_receipt()["identity"] == swapped["id"])
    C("…and it holds again (a new restore)", mqtthold.STATE["held"] and mqtthold.STATE["hold_rev"] == swapped["id"])
    st = await restart()
    C("…also after a restart", st["held"] and st["hold_rev"] == swapped["id"])

    # chitanţa malformată: identitate stabilă peste restarturi, decizia „copy” o curăţă
    receipt_path().unlink()
    receipt_path().write_bytes(b"not json at all " * 4)
    s1 = await restart()
    s2 = await restart()
    C("malformed receipt holds with a stable identity across boots", s1["held"] and s1["hold_rev"].startswith("malformed:")
      and s1["hold_rev"] == s2["hold_rev"], (s1, s2))
    await db.execute("UPDATE mqtt_broker SET collision_rev=rev WHERE id=1")
    old_id = await db.get_setting(mqtthold.K_ID)
    r = await owner.post("/api/settings/mqtt/hold", json={"hold_rev": s2["hold_rev"], "decision": "copy",
                                                           "current_password": U.OWNER_PW})
    C("decision copy on the malformed receipt → 200", r.status_code == 200, r.text[:300])
    row = await db.fetchone("SELECT * FROM mqtt_broker WHERE id=1")
    new_id = await db.get_setting(mqtthold.K_ID)
    C("copy: a new deployment id", mqtthold.valid_mqtt_id(new_id) and new_id != old_id, (old_id, new_id))
    C("copy: publishing off, inherited credentials wiped, source stored, latch cleared, rev bumped",
      not row["enabled"] and row["password_encrypted"] is None and row["username"] is None
      and row["source"] == "stored" and row["collision_rev"] is None and row["rev"] == 3, dict(row))
    C("copy: empty lineage, binding to the new id", json.loads(await db.get_setting(mqtthold.K_LINEAGE)) == []
      and json.loads(await db.get_setting(mqtthold.K_BINDING))["id"] == new_id)
    C("copy: the malformed receipt is cleaned up and nothing holds", not receipt_path().exists()
      and not mqtthold.STATE["held"])
    C("…after a restart too", not (await restart())["held"])

    # chitanţa ilizibilă (un director): oprită, decizia refuzată
    receipt_path().mkdir()
    st = await restart()
    C("unreadable receipt → held, unreadable, per-boot hold_rev", st["held"] and st["unreadable"]
      and st["hold_rev"].startswith("unreadable:"), st)
    r = await owner.post("/api/settings/mqtt/hold", json={"hold_rev": st["hold_rev"], "decision": "copy",
                                                           "current_password": U.OWNER_PW})
    C("…the decision is refused (409 mqttReceiptUnreadable), still held", r.status_code == 409
      and U.code(r) == "settings.mqttReceiptUnreadable" and mqtthold.STATE["held"], U.code(r))
    receipt_path().rmdir()

    # legătura: altă origine / altă instalare → oprită
    await db.execute("UPDATE mqtt_broker SET enabled=1, username='evershell' WHERE id=1")
    config.PUBLIC_URL = "https://other.example.org"
    st = await restart()
    C("another origin → held (binding), the UI suggests copy", st["held"] and st["reasons"] == ("binding",)
      and st["binding_mismatch"] == ("origin",) and st["suggest"] == "copy", st)
    config.PUBLIC_URL = ORIGIN_URL
    b = json.loads(await db.get_setting(mqtthold.K_BINDING))
    await db.set_setting(mqtthold.K_BINDING, json.dumps(dict(b, installation="ab" * 16)))
    st = await restart()
    C("another installation id → held, suggests replaces", st["held"] and st["binding_mismatch"] == ("installation",)
      and st["suggest"] == "replaces", st)
    r = await owner.post("/api/settings/mqtt/hold", json={"hold_rev": st["hold_rev"], "decision": "replaces",
                                                           "original_stopped": True, "current_password": U.OWNER_PW})
    C("a binding hold is decided like a receipt (replaces, no original_inc)", r.status_code == 200
      and not mqtthold.STATE["held"], r.text[:200])
    C("…the binding is rewritten to this installation", json.loads(await db.get_setting(mqtthold.K_BINDING))[
        "installation"] == "legacy")
    await db.execute("DELETE FROM app_settings WHERE key=?", mqtthold.K_BINDING)
    C("an identity without a binding holds (fail closed)", (await restart())["held"])
    await db.set_setting(mqtthold.K_BINDING, json.dumps(mqtthold.current_binding(await db.get_setting(mqtthold.K_ID))))

    # restore aplicat la boot-ul ăsta, fără chitanţă găsită: oprit, decizia îl ridică în acest proces
    bootkeys.STATE["restore_applied"] = True
    st = await restart()
    C("restore_applied without a receipt → held (per-boot hold_rev)", st["held"] and st["reasons"] == ("restore_applied",)
      and st["hold_rev"].startswith("boot:"), st)
    r = await owner.post("/api/settings/mqtt/hold", json={"hold_rev": st["hold_rev"], "decision": "replaces",
                                                           "original_stopped": True, "current_password": U.OWNER_PW})
    C("…decided: not held for the rest of this process", r.status_code == 200 and not mqtthold.STATE["held"])
    await mqtthold.derive()
    C("…re-derived in the same process: still not held", not mqtthold.STATE["held"])
    bootkeys.STATE["restore_applied"] = False

    # scriitorul FULL: deschis cu synchronous=FULL; un commit eşuat lasă oprirea
    await mqtthold.WRITER.open()
    cur = await mqtthold.WRITER._conn.execute("PRAGMA synchronous")
    C("the writer is a dedicated connection with synchronous=FULL", (await cur.fetchone())[0] == 2
      and mqtthold.WRITER._conn is not db._conn)
    rid5 = backup.write_receipt("e" * 32, "legacy")
    await restart()

    async def boom(stmts):
        raise RuntimeError("disk I/O error (injected)")
    mqtthold.WRITER.commit = boom
    try:
        r = await owner.post("/api/settings/mqtt/hold", json={"hold_rev": rid5, "decision": "copy",
                                                               "current_password": U.OWNER_PW})
    finally:
        mqtthold.WRITER.commit = orig_commit
    C("a failed writer commit → 500 mqttFailed, the hold stays, the receipt stays", r.status_code == 500
      and U.code(r) == "settings.mqttFailed" and mqtthold.STATE["held"] and receipt_path().exists(), r.status_code)
    try:
        await mqtthold.WRITER.commit([("SELECT 1", ())])
        unlocked = False
    except RuntimeError:
        unlocked = True
    C("the writer refuses to be used outside its lock", unlocked)
    r = await owner.post("/api/settings/mqtt/hold", json={"hold_rev": rid5, "decision": "replaces",
                                                           "original_stopped": True, "current_password": U.OWNER_PW})
    C("…the retried decision succeeds", r.status_code == 200 and not mqtthold.STATE["held"])


ENV_KEYS = ("WEBTERM_MQTT_ENABLED", "WEBTERM_MQTT_URL", "WEBTERM_MQTT_USERNAME", "WEBTERM_MQTT_PASSWORD")


async def env_tests(owner):
    """Env activation (§11.1, §11.4): only while no settings row exists, never through a hold; the
    hold decision `copy` stops it for good (a disabled row wins over env), `replaces` resumes it."""
    print("── env activation and the hold")
    import socket as _socket
    real_gai = mqttlink._getaddrinfo

    def no_network(host, port):
        raise _socket.gaierror("no network in this test")
    mqttlink._getaddrinfo = no_network
    try:
        for k in (mqtthold.K_ID, mqtthold.K_BINDING, mqtthold.K_LINEAGE, mqttlink.K_ENV_COLLISION):
            await db.execute("DELETE FROM app_settings WHERE key=?", k)
        await db.execute("DELETE FROM mqtt_broker")
        if receipt_path().exists():
            receipt_path().unlink()
        os.environ.update({"WEBTERM_MQTT_ENABLED": "1", "WEBTERM_MQTT_URL": "mqtt://broker.example.org"})
        mqttlink.load_env()
        C("invalid env (mqtt://) is not used and recorded", mqttlink.ENV["route"] is None
          and mqttlink.ENV["error"] == "settings.mqttTlsRequired", mqttlink.ENV)
        os.environ.update({"WEBTERM_MQTT_URL": "mqtts://broker.example.org", "WEBTERM_MQTT_USERNAME": "evershell",
                           "WEBTERM_MQTT_PASSWORD": SENTINEL})
        mqttlink.load_env()
        await restart()
        route = await mqttlink.load_route()
        C("no settings row → the env route is used", route is not None and route.env and route.enabled)

        async def one_step():
            lk = mqttlink.Link()
            lk._wake = asyncio.Event()
            await lk._step()
            return lk
        lk = await one_step()
        new_id = await db.get_setting(mqtthold.K_ID)
        C("env activation creates the deployment id (and binding) and attempts a connection",
          mqtthold.valid_mqtt_id(new_id) and lk.connect_paths["supervisor"] == 1 and lk.last_error == "dns",
          (new_id, lk.connect_paths, lk.last_error))
        C("…the binding names that id", json.loads(await db.get_setting(mqtthold.K_BINDING))["id"] == new_id)

        rid = backup.write_receipt("9" * 32, "legacy")
        st = await restart()
        lk = await one_step()
        C("env route under a receipt → held, no attempt at all", st["held"] and lk.state == "held"
          and lk.connect_paths["supervisor"] == 0 and lk.worker.sockets_opened == 0, (lk.state, lk.connect_paths))
        await db.set_setting(mqttlink.K_ENV_COLLISION, "stale-latch")
        r = await owner.post("/api/settings/mqtt/hold", json={"hold_rev": rid, "decision": "copy",
                                                               "current_password": U.OWNER_PW})
        C("decision copy with an env-only route → 200", r.status_code == 200, r.text[:200])
        row = await db.fetchone("SELECT * FROM mqtt_broker WHERE id=1")
        C("M1: copy writes a DISABLED settings row (settings win over env wholesale), no credentials",
          row is not None and not row["enabled"] and row["username"] is None and row["password_encrypted"] is None,
          dict(row) if row else None)
        C("M1: copy clears the env collision latch", await db.get_setting(mqttlink.K_ENV_COLLISION) is None)
        route = await mqttlink.load_route()
        lk = await one_step()
        C("M1: after copy the env route no longer connects (state disabled, no attempt)",
          route is not None and not route.env and not route.enabled and lk.state == "disabled"
          and lk.connect_paths["supervisor"] == 0, (route, lk.state, lk.connect_paths))
        C("M1: the copy got a new deployment id", await db.get_setting(mqtthold.K_ID) != new_id)

        # replaces: publicarea reia „cum era configurată” — ruta din env (fără rând)
        await db.execute("DELETE FROM mqtt_broker")
        rid2 = backup.write_receipt("8" * 32, "legacy")
        await restart()
        r = await owner.post("/api/settings/mqtt/hold", json={"hold_rev": rid2, "decision": "replaces",
                                                               "original_stopped": True, "current_password": U.OWNER_PW})
        lk = await one_step()
        C("replaces with an env-only route: publishing resumes as configured (env route, attempt made)",
          r.status_code == 200 and not mqtthold.STATE["held"] and lk.connect_paths["supervisor"] == 1
          and await db.fetchone("SELECT 1 FROM mqtt_broker") is None, (r.status_code, lk.connect_paths))
    finally:
        mqttlink._getaddrinfo = real_gai
        for k in ENV_KEYS:
            os.environ.pop(k, None)
        mqttlink.load_env()


# ── phase 2: coverage, snapshot, lineage (EVENT-PUBLISHING.md §4, §7) ─────────────────────────────

SRC = "abcdefghijklmnopqrstuvwxyz"
INC1 = "9f2c4e1a7b3d5e60"
TOPIC = "evershell/%s/snapshot" % SRC


def provider(members):
    async def fn():
        if isinstance(members, Exception):
            raise members
        return list(members() if callable(members) else members)
    return fn


async def fresh(providers):
    """A clean observation state with the given authorities, refreshed once."""
    ME.reset_for_tests()
    for fam in ME.FAMILIES:
        ME.PROVIDERS_FN[fam] = provider(providers.get(fam, []))
    for fam in ME.FAMILIES:
        await ME.refresh(fam)


def snap(now=None, wall=None, limit=256 * 1024, seq=1):
    b = ME.build(SRC, INC1, seq, [], TOPIC, limit, now=now, wall=wall)
    return b, (json.loads(b.payload) if b else None)


def all_passes():
    for fam in ("host_offline", "backup", "cert"):
        ME.pass_done(fam)


async def coverage_tests():
    print("── coverage: families, passes, authority, overflow, encoding (§7)")
    saved = dict(ME.PROVIDERS_FN)
    try:
        await fresh({"host_offline": ["12", "13"], "health": ["gateway.disk"], "backup": ["local", "offhost"],
                     "cert": []})
        b, d = snap()
        C("before any pass every family is unknown, never complete",
          all(v["state"] == "unknown" and not v["complete"] for v in d["families"].values()), d["families"])
        C("…and the families object lists exactly the four v1 families", sorted(d["families"]) == list(ME.FAMILIES))
        ME.observe("host_offline", 12, "bad", "warning", args={"host_id": 12, "host": "web-03", "reason": "silent"},
                   since=1795862400)
        ME.observe("host_offline", 13, "good")
        ME.observe("health", "gateway.disk", "good")
        ME.observe("backup", "local", "good")
        ME.observe("backup", "offhost", "bad", "critical", args={"code": "auth", "provider": "sftp", "fails": 3,
                                                                  "last_ok": 1795800000})
        all_passes()
        b, d = snap()
        F = d["families"]
        C("after a full pass: observed + complete everywhere", all(v["state"] == "observed" and v["complete"]
                                                                  for v in F.values()), F)
        keys = [c["key"] for c in d["conditions"]]
        C("bad subjects are conditions, good ones absent", keys == ["backup/offhost", "host_offline/12"], keys)
        C("off-host failing while local succeeds: separate subjects", F["backup"]["bad"] == 1
          and "backup/local" not in keys and d["unknown"] == [], (F["backup"], d["unknown"]))
        c = d["conditions"][1]
        C("host condition: key, kind, severity, since, fields, title, link", c["kind"] == "host_offline"
          and c["severity"] == "warning" and c["since"] == 1795862400 and c["title"] == "web-03 is offline"
          and c["fields"] == {"host": "web-03", "host_id": 12, "reason": "silent"}
          and c["link"] == "http://localhost:8000/#/h/12", c)
        ob = d["conditions"][0]
        C("backup off-host: code enum, provider, fails, last_ok; never the error text",
          ob["fields"] == {"code": "auth", "fails": 3, "last_ok": 1795800000, "provider": "sftp", "target": "offhost"}, ob)

        # o trecere oprită: familia devine unknown; un subiect neobservat recent → în unknown
        now = time.monotonic()
        later = now + 3 * ME.PASS_INTERVAL["host_offline"] + 1
        ME.observe("health", "gateway.disk", "good")
        ME.FAM["health"].obs["gateway.disk"].at = later
        ME.FAM["backup"].last_pass = ME.FAM["cert"].last_pass = later
        for s_ in ("local", "offhost"):
            ME.FAM["backup"].obs[s_].at = later
        b, d = snap(now=later)
        C("a stalled producer (no pass within 3× its interval) → its family unknown, not complete",
          d["families"]["host_offline"]["state"] == "unknown" and not d["families"]["host_offline"]["complete"]
          and d["families"]["backup"]["complete"], d["families"])
        ME.FAM["host_offline"].last_pass = later
        ME.FAM["host_offline"].obs["12"].at = later
        b, d = snap(now=later)
        C("a producer stalled mid-pass: the subject without a fresh observation is listed unknown",
          d["unknown"] == ["host_offline/13"] and d["families"]["host_offline"]["unknown"] == 1
          and d["families"]["host_offline"]["complete"], (d["unknown"], d["families"]["host_offline"]))

        # graţia de pornire a hosturilor + sweep-ul real
        await fresh({"host_offline": ["12"]})
        old_start = ME.PROCESS_START
        try:
            await db.execute("DELETE FROM hosts")
            await db.execute("INSERT INTO hosts(id, name, token_hash, token_encrypted, last_heartbeat, created) "
                             "VALUES(12, 'web-03', 'x12', 'x', ?, ?)", time.time() - 3600, time.time())
            ME.PROCESS_START = time.monotonic()
            from app import core
            await core.sweep_hosts_offline()
            o = ME.FAM["host_offline"].obs.get("12")
            C("startup grace: a host silent since before this process is unknown, the pass does not count",
              o is not None and o.state == "unknown" and ME.FAM["host_offline"].last_pass is None, o)
            ME.PROCESS_START = time.monotonic() - 10 * config.HEARTBEAT_STALE
            await db.execute("UPDATE hosts SET alerts_muted=1 WHERE id=12")
            await core.sweep_hosts_offline()
            b, d = snap()
            c = d["conditions"][0] if d["conditions"] else {}
            C("after the grace: silent → bad, and a muted host stays a condition with muted: true",
              c.get("key") == "host_offline/12" and c.get("muted") is True
              and d["families"]["host_offline"]["complete"], d)
        finally:
            ME.PROCESS_START = old_start

        # o gazdă nouă observată înaintea reîmprospătării: nelistată, păstrată, familie incompletă
        members = ["12"]
        await fresh({"host_offline": lambda: members})
        ME.observe("host_offline", 12, "good")
        ME.observe("host_offline", 99, "bad", "warning", args={"host_id": 99, "host": "new", "reason": "silent"})
        ME.pass_done("host_offline")
        b, d = snap()
        C("an unlisted bad observation is KEPT (a condition) and the family is not complete",
          [c["key"] for c in d["conditions"]] == ["host_offline/99"] and not d["families"]["host_offline"]["complete"]
          and d["families"]["host_offline"]["state"] == "observed", d["families"]["host_offline"])
        C("…and asks for an immediate refresh", "host_offline" in ME._RUN["wanted"])
        members.append("99")
        await ME.refresh("host_offline")
        b, d = snap()
        C("…the refresh lists it: swept like any other, complete again", d["families"]["host_offline"]["complete"])
        # o gazdă ştearsă: gone → o reîmprospătare începută după → absentă (revenire prin absenţă)
        ME.observe("host_offline", 99, "gone")
        members.remove("99")
        await ME.refresh("host_offline")
        b, d = snap()
        C("deleted host → absent and the family complete", d["conditions"] == []
          and d["families"]["host_offline"]["complete"] and "99" not in ME.FAM["host_offline"].obs, d)
        # un refresh care a ÎNCEPUT înaintea observaţiei nu o aruncă
        ME.FAM["host_offline"].obs["77"] = ME.Obs("bad", time.monotonic() + 5, 180, "warning", "host_offline",
                                                    args={"host_id": 77})
        await ME.refresh("host_offline")
        C("an observation newer than the refresh start survives a refresh that does not list it",
          "77" in ME.FAM["host_offline"].obs)

        # eroare de autoritate: familia unknown până la o reîmprospătare reuşită
        await fresh({"cert": ["0" * 32]})
        ME.observe("cert", "0" * 32, "good")
        ME.pass_done("cert")
        C("cert observed + complete", snap()[1]["families"]["cert"]["complete"])
        ME.PROVIDERS_FN["cert"] = provider(RuntimeError("db gone"))
        await ME.refresh("cert")
        f = snap()[1]["families"]["cert"]
        C("an authority refresh error → the family is unknown, cached membership not reused",
          f["state"] == "unknown" and not f["complete"] and ME.FAM["cert"].auth is None, f)
        ME.PROVIDERS_FN["cert"] = provider(["0" * 32])
        await ME.refresh("cert")
        C("…until a later refresh succeeds", snap()[1]["families"]["cert"]["complete"])

        # plafonul: overflow, apoi un loc liber nu ajunge — doar o rescanare completă
        old_cap = ME.MAP_CAP
        try:
            ME.MAP_CAP = 3
            members = ["1", "2", "3"]
            await fresh({"host_offline": lambda: members})
            for h in (1, 2, 3):
                ME.observe("host_offline", h, "good")
            ME.observe("host_offline", 4, "good")
            ME.pass_done("host_offline")
            f = ME.FAM["host_offline"]
            C("cap reached: the observation that cannot be stored sets overflow_at", f.overflow_at is not None)
            C("…the family is observed but NOT complete", not snap()[1]["families"]["host_offline"]["complete"])
            members.remove("3")
            ME.observe("host_offline", 3, "gone")
            await ME.refresh("host_offline")
            C("one slot freed is not a complete rescan: still not complete",
              not snap()[1]["families"]["host_offline"]["complete"] and f.overflow_at is not None)
            for h in (1, 2):
                ME.observe("host_offline", h, "good")
            C("every subject re-observed after the overflow → complete again",
              snap()[1]["families"]["host_offline"]["complete"] and f.overflow_at is None)
            ME.observe("host_offline", "0", "good")
            C("a subject outside the grammar is a lost observation (overflow), never stored",
              f.overflow_at is not None and "0" not in f.obs)
        finally:
            ME.MAP_CAP = old_cap

        # codificare respinsă (scrub): cheia trece în unknown, familia nu e completă, nimic din ea nu pleacă
        await fresh({"host_offline": ["5"]})
        leak = "AKIAIOSFODNN7EXAMPLE"          # forma reală, valoarea-exemplu publică AWS (gitleaks o ignoră)
        ME.observe("host_offline", 5, "bad", "warning", args={"host_id": 5, "host": leak, "reason": "silent"})
        ME.pass_done("host_offline")
        hits = ME.COUNTERS["scrub_hit"]
        b, d = snap()
        C("a scrub hit → the key is unknown, the family not complete, the value never sent",
          d["unknown"] == ["host_offline/5"] and d["conditions"] == [] and not d["families"]["host_offline"]["complete"]
          and leak.encode() not in b.payload and ME.COUNTERS["scrub_hit"] == hits + 1, d)

        # verificările de sănătate pe intervale diferite: fiecare cu fereastra lui
        await fresh({"health": ["gateway.disk", "roles.break_glass"]})
        t0 = time.monotonic()
        ME.observe("health", "gateway.disk", "good", window=120)
        ME.observe("health", "roles.break_glass", "good", window=7200)
        b, d = snap(now=t0 + 200)
        C("health: a fast check not run within 2× its interval → unknown key, family unknown",
          d["unknown"] == ["health/gateway.disk"] and d["families"]["health"]["state"] == "unknown", d)
        ME.FAM["health"].obs["gateway.disk"].at = t0 + 200
        b, d = snap(now=t0 + 200)
        C("…while an hourly check observed 200 s ago is still fresh (complete)", d["unknown"] == []
          and d["families"]["health"]["complete"], d["families"]["health"])
        ME.observe("health", "gateway.disk", "unknown")
        b, d = snap()
        C("a check that could not run is an unknown key; the family stays complete (every subject listed)",
          d["unknown"] == ["health/gateway.disk"] and d["families"]["health"]["complete"]
          and d["families"]["health"]["unknown"] == 1 and d["families"]["health"]["bad"] == 0, d["families"]["health"])

        # familia oprită din Settings
        await db.set_setting("mqtt_kinds", json.dumps({"cert": False}))
        await ME.load_switches()
        f = snap()[1]["families"]["cert"]
        C("a family switched off: state off, counts 0, never complete", f == {"state": "off", "complete": False,
                                                                               "bad": 0, "unknown": 0, "included": 0}, f)
        await db.execute("DELETE FROM app_settings WHERE key='mqtt_kinds'")
        await db.set_setting("mqtt_meta", "{broken")
        await ME.load_switches()
        C("an unreadable metadata setting fails closed: names off", ME.SWITCHES["names"] is False)
        await db.execute("DELETE FROM app_settings WHERE key='mqtt_meta'")
        await ME.load_switches()
    finally:
        ME.PROVIDERS_FN.clear()
        ME.PROVIDERS_FN.update(saved)


async def ownership_tests():
    print("── one owner per subject (§6.1)")
    from app import syshealth
    fams = {c.id: syshealth.mqtt_family_of(c.id) for c in syshealth.CHECKS}
    C("every check id is in health or owned elsewhere (certs.* cert, backup.* backup)",
      all(v in ("health", "cert", "backup", None) for v in fams.values())
      and all(fams[i] == "cert" for i in fams if i.startswith("certs."))
      and all(fams[i] == "backup" for i in fams if i.startswith("backup.")), fams)
    C("signing.state, agents.update_blocked, update.available, alerts.mqtt and the agent version checks "
      "(agents.outdated, agents.python) are published by no family",
      all(fams[i] is None for i in ("signing.state", "agents.update_blocked", "update.available", "alerts.mqtt",
                                    "agents.outdated", "agents.python")))
    C("alerts.delivery IS published (health)", fams["alerts.delivery"] == "health")
    kinds = {c.kind for c in syshealth.CHECKS if fams[c.id] == "health"}
    C("health kinds are those Klopot accepts", kinds <= set(ME.KINDS["health"]), kinds)
    C("check ids match the health subject grammar", all(ME.SUBJECT_RE["health"].match(i) for i in fams))
    auth = await syshealth._mqtt_health_authority()
    C("the health authority = the catalogue it owns", sorted(auth) == sorted(i for i, v in fams.items() if v == "health"))


async def backup_record_tests():
    print("── backup result records: schedule and target identity (§7.2)")
    from app import backup_api, cloudbackup
    saved = dict(ME.PROVIDERS_FN)
    try:
        ME.reset_for_tests()
        ME.PROVIDERS_FN.update(saved)
        await db.set_setting("backup_schedule", "daily")
        await db.set_setting("backup_last_run", json.dumps({"ts": time.time(), "ok": False, "error": "x " + ERR_SENTINEL}))
        await ME.refresh("backup")
        await backup_api.observe_backup_records()
        C("authority: local while a schedule exists", ME.FAM["backup"].auth == frozenset({"local"}),
          ME.FAM["backup"].auth)
        C("a record without the schedule identity (an older version) → unknown",
          ME.FAM["backup"].obs["local"].state == "unknown")
        await db.set_setting("backup_last_run", json.dumps({"ts": time.time(), "ok": False, "error": "auth " + ERR_SENTINEL,
                                                            "sched": ME.backup_schedule_identity("weekly")}))
        await backup_api.observe_backup_records()
        C("a fresh result from ANOTHER schedule → unknown", ME.FAM["backup"].obs["local"].state == "unknown")
        await db.set_setting("backup_last_run", json.dumps({"ts": time.time(), "ok": False, "error": "No space left " + ERR_SENTINEL,
                                                            "sched": ME.backup_schedule_identity("daily")}))
        await backup_api.observe_backup_records()
        b, d = snap()
        c = d["conditions"][0] if d["conditions"] else {}
        C("the current schedule's failure → critical condition with code no_space, never the text",
          c.get("key") == "backup/local" and c["fields"]["code"] == "no_space" and ERR_SENTINEL.encode() not in b.payload
          and d["families"]["backup"]["complete"], d)
        await db.set_setting("backup_last_run", json.dumps({"ts": time.time() - 3 * 86400, "ok": True,
                                                            "sched": ME.backup_schedule_identity("daily")}))
        await backup_api.observe_backup_records()
        C("next run overdue by more than one interval → unknown", ME.FAM["backup"].obs["local"].state == "unknown")
        await db.set_setting(cloudbackup.K_PROVIDER, "sftp")
        await db.set_setting(cloudbackup.K_HOST, "backup.example.org")
        await db.set_setting(cloudbackup.K_PASSWORD, __import__("app.security", fromlist=["x"]).encrypt_secret("pw"))
        await ME.refresh("backup")
        c_ = await cloudbackup.get_config()
        tid = cloudbackup.target_identity(c_)
        await db.set_setting(cloudbackup.K_LAST, json.dumps({"ts": time.time(), "ok": False, "error": "e",
                                                              "target": "0" * 16}))
        await db.set_setting(cloudbackup.K_UPLOAD_FAILS, "4")
        await backup_api.observe_backup_records()
        C("offhost: authority present while a target is configured", "offhost" in ME.FAM["backup"].auth)
        C("a result from another target → unknown", ME.FAM["backup"].obs["offhost"].state == "unknown")
        await db.set_setting(cloudbackup.K_LAST, json.dumps({"ts": time.time(), "ok": False, "error": "e", "target": tid}))
        await db.set_setting(cloudbackup.K_UPLOAD_FAILS, "1")
        await backup_api.observe_backup_records()
        C("one failure below the email threshold is not yet bad", ME.FAM["backup"].obs["offhost"].state == "good")
        await db.set_setting(cloudbackup.K_UPLOAD_FAILS, "2")
        await backup_api.observe_backup_records()
        C("at the threshold → bad", ME.FAM["backup"].obs["offhost"].state == "bad")
        C("the identity is a hash, never the host or a secret", "backup.example.org" not in tid and len(tid) == 16)
    finally:
        for k in ("backup_schedule", "backup_last_run", cloudbackup.K_PROVIDER, cloudbackup.K_HOST,
                  cloudbackup.K_PASSWORD, cloudbackup.K_LAST, cloudbackup.K_UPLOAD_FAILS):
            await db.execute("DELETE FROM app_settings WHERE key=?", k)
        ME.PROVIDERS_FN.clear()
        ME.PROVIDERS_FN.update(saved)


async def snapshot_tests():
    print("── the snapshot: bounds, truncation, digest, packet size (§4)")
    saved = dict(ME.PROVIDERS_FN)
    old = (ME.MAX_CONDITIONS, ME.MAX_UNKNOWN)
    try:
        hosts = [str(i) for i in range(1, 9)]
        await fresh({"host_offline": hosts, "health": ["gateway.disk"]})
        for i in range(1, 7):
            ME.observe("host_offline", i, "bad", "warning", since=1795860000 + 100 * (7 - i),
                       args={"host_id": i, "host": "h%d" % i, "reason": "silent"})
        ME.observe("health", "gateway.disk", "bad", "critical", since=1795869999, args={"title": "Gateway disk is 96% full",
                                                                                         "params": {"pct": 96, "s": "x"}})
        ME.pass_done("host_offline")
        ME.MAX_CONDITIONS, ME.MAX_UNKNOWN = 3, 1
        b, d = snap()
        keep = [c["key"] for c in d["conditions"]]
        C("over 1 000 (here 3): critical first, then oldest since, then key",
          sorted(keep) == sorted(["health/gateway.disk", "host_offline/6", "host_offline/5"]), keep)
        C("…truncated, the family that lost entries is not complete, the other is",
          d["truncated"] and not d["families"]["host_offline"]["complete"] and d["families"]["health"]["complete"]
          and d["families"]["host_offline"]["bad"] == 6 and d["families"]["host_offline"]["included"] == 3, d["families"])
        C("unknown keys capped too (by key)", d["unknown"] == ["host_offline/7"], d["unknown"])
        C("health params carry only integers (no free text)", [c for c in d["conditions"]
                                                               if c["family"] == "health"][0]["fields"]["params"] == {"pct": 96})
        ME.MAX_CONDITIONS, ME.MAX_UNKNOWN = old
        full, dfull = snap()
        lim = full.size - 200
        b, d = snap(limit=lim)
        C("the whole encoded PUBLISH is held under the broker limit", b.size <= lim and d["truncated"], (b.size, lim))
        C("…dropping unknown keys first, then conditions from the tail", len(d["conditions"]) <= len(dfull["conditions"]))
        mn = ME.min_snapshot_packet(TOPIC)
        b, _ = snap(limit=300)
        C("a limit below even an empty snapshot → nothing to publish (None)", b is None)
        C("the minimal snapshot fits its own computed size", snap(limit=mn)[0] is not None)
        from paho.mqtt.packettypes import PacketTypes
        from paho.mqtt.properties import Properties
        pr = Properties(PacketTypes.PUBLISH)
        pr.MessageExpiryInterval = 180
        C("packet size: our count = the paho-based count (with and without expiry)",
          ME.packet_size(TOPIC, 1234, True) == mqttlink.publish_packet_size(TOPIC, b"x" * 1234, pr)
          and ME.packet_size(TOPIC, 99, False) == mqttlink.publish_packet_size(TOPIC, b"x" * 99, None))
        b1, d1 = snap(wall=1795862461.0, seq=1)
        b2, d2 = snap(wall=1795862461.0 - 86400, seq=7)
        C("no volatile field (ts, rev, valid_until) changes the digest; a clock stepped back has no effect",
          b1.digest == b2.digest and d2["valid_until"] == d2["ts"] // 1000 + 180, (d1["ts"], d2["ts"]))
        C("M3: the assembled payload is exactly the canonical encoding of the document", b1.payload == ME.canon(d1)
          and b1.size == ME.packet_size(TOPIC, len(b1.payload), True))
        C("lease_s 180, retired false, keys sorted, conditions sorted by key",
          d1["lease_s"] == 180 and d1["retired"] is False and b1.payload == ME.canon(d1)
          and [c["key"] for c in d1["conditions"]] == sorted(c["key"] for c in d1["conditions"]))
        r = json.loads(ME.retired_payload(SRC, INC1, 5, ["03ab77c2d19e4f05"], wall=1795862461.0))
        C("retired snapshot: retired true, empty lists, every family unknown",
          r["retired"] and r["conditions"] == [] and r["unknown"] == []
          and all(v == {"state": "unknown", "complete": False, "bad": 0, "unknown": 0, "included": 0}
                  for v in r["families"].values()), r)
        # comutatorul de nume: gardat ÎNAINTE de randare (titlul nu poate scăpa ce ascunde câmpul)
        ME.SWITCHES["names"] = False
        b, d = snap()
        h = [c for c in d["conditions"] if c["family"] == "host_offline"][0]
        C("names off: host '', link '', the title uses 'host N'", h["fields"]["host"] == "" and h["link"] == ""
          and h["title"] == "host %s is offline" % h["subject"] and b"h1" not in b.payload, h)
        ME.SWITCHES["names"] = True
    finally:
        ME.MAX_CONDITIONS, ME.MAX_UNKNOWN = old
        ME.PROVIDERS_FN.clear()
        ME.PROVIDERS_FN.update(saved)


async def scale_tests():
    print("── scale and cache (review M3), refresh robustness (L1, L9), certmon mapping (L8)")
    saved = dict(ME.PROVIDERS_FN)
    try:
        hosts = [str(i) for i in range(1, 3001)]
        await fresh({"host_offline": hosts})
        for i in range(1, 3001):
            ME.observe("host_offline", i, "bad", "warning", since=1795860000 + i,
                       args={"host_id": i, "host": "host-%d" % i, "reason": "silent"})
        ME.pass_done("host_offline")
        t0 = time.perf_counter()
        b, d = snap()
        cold = time.perf_counter() - t0
        times = []
        for _ in range(3):
            t0 = time.perf_counter()
            b, d = snap()
            times.append(time.perf_counter() - t0)
        warm = min(times)
        C("3000 bad hosts: a warm-cache build takes < 50 ms (cold %.0f ms, warm %.1f ms)" % (cold * 1000, warm * 1000),
          warm < 0.05, warm)
        C("…rendering stops at the cap: 1000 conditions at most, bad counts the true total, truncated",
          len(d["conditions"]) <= 1000 and d["families"]["host_offline"]["bad"] == 3000 and d["truncated"]
          and not d["families"]["host_offline"]["complete"], (len(d["conditions"]), d["families"]["host_offline"]))
        C("…the whole packet stays ≤ 256 KiB", b.size <= 256 * 1024, b.size)
        rendered = len(ME._RCACHE.get("host_offline", {}))
        C("…only the kept-order prefix was rendered (not all 3000)", rendered <= 1001, rendered)
        ME.observe("host_offline", 1, "bad", "critical", since=1795860001, args={"host_id": 1, "host": "x"})
        b2, d2 = snap()
        C("…a changed observation is re-rendered (no stale cache)", [c for c in d2["conditions"]
                                                                       if c["key"] == "host_offline/1"][0]["severity"] == "critical")
        C("next_age = when the next observation ages out (no rebuild needed before)",
          ME.STATE["next_age"] < float("inf") and ME.STATE["next_age"] > time.monotonic())

        # L1: comutatoarele ilizibile invalidează toate familiile; o familie căzută nu le opreşte pe celelalte
        await fresh({"host_offline": ["1"], "cert": []})
        real = ME.load_switches

        async def broken():
            raise RuntimeError("db locked")
        ME.load_switches = broken
        try:
            await ME.refresh_all()
        finally:
            ME.load_switches = real
        C("L1: switches unreadable → every family's authority invalidated",
          all(f.auth is None for f in ME.FAM.values()))
        ME.PROVIDERS_FN["host_offline"] = provider(RuntimeError("x"))
        await ME.refresh_all()
        C("L1: one failing provider does not stop the others", ME.FAM["host_offline"].auth is None
          and ME.FAM["cert"].auth is not None)
        # L9: o observaţie cu autoritatea invalidată cere o reîmprospătare
        ME._RUN["wanted"].clear()
        ME.observe("host_offline", 1, "good")
        C("L9: an observation while the cache is invalid asks for a refresh", "host_offline" in ME._RUN["wanted"])
        # L8: certmon — `ok` bine, eroare / stare neprevăzută unknown
        from app import certmon
        await fresh({"cert": []})
        got = {}
        for st_ in ("ok", "error", "expired", "weird"):
            certmon.mqtt_observe_item({"name": "%s.example.org" % st_, "state": st_, "role": "main", "days_left": 1})
            got[st_] = ME.FAM["cert"].obs[ME.cert_subject("%s.example.org" % st_)].state
        C("L8: certmon maps ok → good, error → unknown, expired → bad, anything unexpected → unknown",
          got == {"ok": "good", "error": "unknown", "expired": "bad", "weird": "unknown"}, got)
    finally:
        ME.PROVIDERS_FN.clear()
        ME.PROVIDERS_FN.update(saved)


async def lineage_tests():
    print("── lineage: 9 slots, supersedes, restarts, commit failure (§4.2)")
    await restart()
    await db.set_setting(mqtthold.K_LINEAGE, "[]")
    incs = []
    for _ in range(11):
        ME.INC.update(inc=None, seq=0, lineage=[], failed=False)       # un proces nou
        incs.append(await ME.ensure_incarnation())
    lin = json.loads(await db.get_setting(mqtthold.K_LINEAGE))
    C("lineage = [current, ≤ 8 predecessors] (9 slots), newest first", lin == list(reversed(incs))[:9], lin)
    sup = ME.supersedes()
    C("supersedes = entries 2–9, never the current incarnation", sup == lin[1:9] and incs[-1] not in sup
      and len(sup) == 8, sup)
    C("a process that crashed before any publish is still superseded by the next", incs[-2] in sup)
    C("seq starts at 1 per process", ME.next_seq() == 1 and ME.next_seq() == 2)
    # original_inc deja în linie: mutat în faţă, nu dublat (mqtthold), apoi propriul inc prepended
    lin2 = mqtthold.lineage_with_original(lin, lin[3])
    C("original_inc already in the lineage is moved to the front, not duplicated", lin2[0] == lin[3]
      and lin2.count(lin[3]) == 1 and len(lin2) <= 8, lin2)
    # scriitorul FULL: o instrucţiune gardată care nu schimbă nimic anulează TOATĂ tranzacţia
    async with mqtthold.WRITER.lock:
        try:
            await mqtthold.WRITER.commit([mqtthold.set_setting_sql("mqtt_probe_key", "x"),
                                          ("UPDATE mqtt_broker SET rev=rev+1 WHERE id=1 AND rev=?", (-99,))],
                                         require=(1,))
            stale = False
        except mqtthold.StaleWrite:
            stale = True
    C("a guarded writer statement that changes nothing → StaleWrite and the whole commit rolled back",
      stale and await db.get_setting("mqtt_probe_key") is None)
    # eşecul commit-ului: nicio conexiune
    ME.INC.update(inc=None, seq=0, lineage=[], failed=False)
    real = mqtthold.WRITER.commit

    async def broken(*a, **k):
        raise RuntimeError("disk I/O error")
    mqtthold.WRITER.commit = broken
    try:
        await db.execute("DELETE FROM mqtt_broker")
        await db.execute("INSERT INTO mqtt_broker(id, enabled, source, url, prefix, name, rev, updated_at) "
                         "VALUES(1, 1, 'stored', 'mqtts://broker.example.org', 'evershell', '', 50, 0)")
        lk = mqttlink.Link()
        lk._wake = asyncio.Event()
        await lk._step()
        C("a lineage commit failure → no connection at all (lineage_failed)", lk.last_error == "lineage_failed"
          and lk.connect_paths["supervisor"] == 0 and lk.worker.sockets_opened == 0 and ME.INC["failed"],
          (lk.last_error, lk.connect_paths))
        C("…alerts.mqtt reports it", lk.status()["lineage_failed"])
    finally:
        mqtthold.WRITER.commit = real
        await db.execute("DELETE FROM mqtt_broker")
        ME.INC.update(inc=None, seq=0, lineage=[], failed=False)

# ── phase 2 against the scripted peer: the published snapshot, the handoff, restore / copy ──────

import socket  # noqa: E402

import mqtt_peer  # noqa: E402

PMAP = {}


def _fake_gai(host, port):
    if host in PMAP:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, port)) for a in PMAP[host]]
    raise socket.gaierror("unknown test host")


def _policy(real):
    def pol(addr, scope_id=0):
        return "" if addr == "127.0.0.1" and not scope_id else real(addr, scope_id)
    return pol


async def until(cond, timeout=8.0, step=0.05):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        await asyncio.sleep(step)
    return cond()


def snaps(peer):
    return [p for p in peer.publishes if p["topic"].endswith("/snapshot")]


def doc_of(p):
    return json.loads(p["payload"])


async def handoffs():
    return [dict(r) for r in await db.fetchall("SELECT * FROM mqtt_handoff ORDER BY created_at")]


async def start_link():
    lk = mqttlink.Link()
    lk._backoff = lambda: 0.05
    mqttlink.LINK = lk
    await lk.start()
    return lk


def snapshot_providers():
    ME.reset_for_tests()
    for fam, m in {"host_offline": ["12"], "health": ["gateway.disk"], "backup": [], "cert": []}.items():
        ME.PROVIDERS_FN[fam] = provider(m)


async def peer_phase2_tests(owner):
    print("── phase 2 against the scripted peer: snapshot, handoff, restore with a pending handoff")
    real_gai, real_pol, real_link = mqttlink._getaddrinfo, mqttlink.address_refused, mqttlink.LINK
    saved = dict(ME.PROVIDERS_FN)
    mqttlink._getaddrinfo = _fake_gai
    mqttlink.address_refused = _policy(real_pol)
    mqttlink.CONNECT_DEADLINE = 3.0
    pa = await mqtt_peer.Peer(dns="a.test").start()
    pb = await mqtt_peer.Peer(dns="b.test").start()
    PMAP["a.test"] = PMAP["b.test"] = ["127.0.0.1"]
    peers = [pa, pb]
    lk = None
    try:
        await restart()
        await db.execute("DELETE FROM mqtt_broker")
        await db.execute("DELETE FROM mqtt_handoff")
        snapshot_providers()
        for fam in ME.FAMILIES:
            await ME.refresh(fam)
        ME.observe("host_offline", 12, "bad", "warning", args={"host_id": 12, "host": "web-03", "reason": "silent"})
        ME.pass_done("host_offline")
        # santinele în locuri care NU au voie să ajungă pe fir
        ME.observe("health", "gateway.disk", "bad", "critical", args={"title": "Gateway disk is 96% full",
                                                                       "params": {"pct": 96, "err": SENTINEL}})
        ME.pass_done("backup")
        ME.pass_done("cert")

        def route_body(host, port, ca, **kw):
            return body(rev=kw.pop("rev"), enabled=kw.pop("enabled", True), url="mqtts://%s:%d" % (host, port),
                        ca_pem=ca, **kw)
        r = await owner.post("/api/settings/mqtt", json=route_body("a.test", pa.port, pa.ca_pem, rev=0,
                                                                   password=SENTINEL))
        C("route A saved (Owner, re-auth)", r.status_code == 200, r.text[:300])
        rev = r.json()["rev"]
        C("no handoff for a first route", await handoffs() == [])
        lk = await start_link()
        ok = await until(lambda: snaps(pa))
        C("after CONNACK: status online, then the snapshot", ok and pa.publishes[0]["topic"].endswith("/status")
          and pa.publishes[1]["topic"].endswith("/snapshot"), [p["topic"] for p in pa.publishes][:3])
        sp = snaps(pa)[0] if ok else {}
        d = doc_of(sp) if ok else {}
        mqtt_id = await db.get_setting(mqtthold.K_ID)
        C("snapshot: retained, QoS 1, Message Expiry 180 s, on <prefix>/<id>/snapshot",
          sp.get("retain") and sp.get("qos") == 1 and sp.get("props") == b"\x02\x00\x00\x00\xb4"
          and sp.get("topic") == "evershell/%s/snapshot" % mqtt_id, sp.get("props"))
        C("rev = {this incarnation, seq 1}; supersedes never holds the current inc",
          d.get("rev") == {"inc": ME.INC["inc"], "seq": 1} and ME.INC["inc"] not in d.get("supersedes", [None]), d.get("rev"))
        C("the lineage was committed before the connect (its head = the published inc)",
          json.loads(await db.get_setting(mqtthold.K_LINEAGE))[0] == ME.INC["inc"])
        C("content: the bad host and the bad health check, families as observed",
          [c["key"] for c in d.get("conditions", [])] == ["health/gateway.disk", "host_offline/12"]
          and d["families"]["host_offline"]["complete"], d.get("families"))
        n0 = len(snaps(pa))
        for i in range(6):
            ME.observe("host_offline", 12, "bad", "warning", args={"host_id": 12, "host": "web-1%d" % i, "reason": "silent"})
            await asyncio.sleep(0.15)
        await asyncio.sleep(1.3)
        n1 = len(snaps(pa))
        C("changes are coalesced: at most ~1 snapshot per second", 1 <= n1 - n0 <= 3, n1 - n0)
        seqs = [doc_of(p)["rev"]["seq"] for p in snaps(pa)]
        C("seq grows by one per publish", seqs == list(range(1, len(seqs) + 1)), seqs)
        await asyncio.sleep(1.5)
        n2 = len(snaps(pa))
        C("no change → no republish before the heartbeat", n2 == n1, (n1, n2))
        old_hb = ME.HEARTBEAT_S
        ME.HEARTBEAT_S = 2.0
        try:
            ok = await until(lambda: len(snaps(pa)) > n2, timeout=4)
        finally:
            ME.HEARTBEAT_S = old_hb
        a, b_ = doc_of(snaps(pa)[-2]), doc_of(snaps(pa)[-1])
        C("the heartbeat republishes the same content with a new seq", ok and ME.digest_of(a) == ME.digest_of(b_)
          and b_["rev"]["seq"] == a["rev"]["seq"] + 1)

        # mutare A → B: retragerea lui A ÎNAINTE de conectarea la B, apoi B
        last_seq_a = doc_of(snaps(pa)[-1])["rev"]["seq"]
        r = await owner.post("/api/settings/mqtt", json=route_body("b.test", pb.port, pb.ca_pem, rev=rev))
        C("move A → B saved", r.status_code == 200, r.text[:300])
        rev = r.json()["rev"]
        hs = await handoffs()
        h = hs[0] if hs else {}
        C("one handoff row, frozen old destination, created with the new route (to_rev = the new rev)",
          len(hs) == 1 and h["old_url"] == "mqtts://a.test:%d" % pa.port and h["to_rev"] == rev
          and h["mqtt_id"] == mqtt_id and h["old_prefix"] == "evershell", hs)
        ok = await until(lambda: pb.connects, timeout=10)
        retired = [doc_of(p) for p in snaps(pa) if doc_of(p)["retired"]]
        C("A got the retired snapshot BEFORE anything connected to B", ok and len(retired) == 1, (ok, len(retired)))
        rp = [p for p in snaps(pa) if doc_of(p)["retired"]][0] if retired else {}
        C("retired snapshot: retained, no Message Expiry, the next seq, empty, every family unknown",
          rp.get("retain") and rp.get("props") == b"" and retired and retired[0]["rev"]["seq"] > last_seq_a
          and retired[0]["conditions"] == [] and retired[0]["unknown"] == []
          and all(v["state"] == "unknown" for v in retired[0]["families"].values()), rp.get("props"))
        st_a = [json.loads(p["payload"]) for p in pa.publishes if p["topic"].endswith("/status")]
        C("…then status offline, reason retired, and DISCONNECT 0x00", st_a and st_a[-1].get("reason") == "retired"
          and pa.disconnects and pa.disconnects[-1] == 0, (st_a[-1:], pa.disconnects))
        h = (await handoffs())[0]
        C("handoff committed done, credentials wiped", h["state"] == "done" and h["old_username_encrypted"] is None
          and h["old_password_encrypted"] is None, h)
        ok = await until(lambda: snaps(pb))
        C("then B: status online and a snapshot", ok and pb.statuses() and pb.statuses()[0]["status"] == "online")

        # schimbare de credenţiale pe aceeaşi destinaţie: fără retragere, doar o reconectare
        gen = lk._gen
        r = await owner.post("/api/settings/mqtt", json=route_body("b.test", pb.port, pb.ca_pem, rev=rev,
                                                                   password=SENTINEL + "-2"))
        rev = r.json()["rev"]
        ok = await until(lambda: lk._gen > gen and lk.status()["connected"])
        C("credential change on the same destination: no handoff, a new generation", ok
          and len(await handoffs()) == 1 and r.status_code == 200, (r.status_code, len(await handoffs())))

        # o predare în aşteptare: salvările de rută → 409 mqttBusy, numele se salvează
        await lk.stop()
        lk = None
        await db.execute("INSERT INTO mqtt_handoff(op_id, mqtt_id, from_rev, to_rev, old_url, old_prefix, state, "
                         "code, created_at) VALUES(?,?,?,?,?,?,'pending','',?)", "c" * 32, mqtt_id, rev, rev + 1,
                         "mqtts://a.test:%d" % pa.port, "evershell", time.time())
        r = await owner.post("/api/settings/mqtt", json=route_body("a.test", pa.port, pa.ca_pem, rev=rev))
        C("A → B → A while the first retirement is pending → 409 mqttBusy", r.status_code == 409
          and U.code(r) == "settings.mqttBusy", (r.status_code, U.code(r)))
        r = await owner.post("/api/settings/mqtt", json=route_body("b.test", pb.port, pb.ca_pem, rev=rev,
                                                                   name="lab"))
        C("…a name-only save still works (not a route change)", r.status_code == 200, r.text[:200])
        await db.execute("DELETE FROM mqtt_handoff WHERE op_id=?", "c" * 32)

        # o retragere eşuată (vechiul broker inaccesibil): failed, credenţiale şterse, avertisment
        await pb.stop()
        r = await owner.post("/api/settings/mqtt", json=route_body("a.test", pa.port, pa.ca_pem, rev=rev))
        rev = r.json()["rev"]
        acc_a = pa.tcp_accepts
        lk = await start_link()
        ok = await until(lambda: bool(lk.handoff_last), timeout=10)
        h = [x for x in await handoffs() if x["state"] != "done"]
        C("unreachable old broker → failed with a code, credentials wiped", ok and h and h[0]["state"] == "failed"
          and h[0]["code"] and h[0]["old_password_encrypted"] is None, h)
        ok = await until(lambda: pa.tcp_accepts > acc_a and lk.status()["connected"])
        C("…the new route still connects after the result is committed", ok)
        g = await get(owner)
        un = [x for x in g["handoffs"] if x["unresolved"]]
        C("GET shows the unresolved retirement with the manual clean-up, never a credential",
          un and un[0]["cleanup"].startswith("mosquitto_pub -r -n -t evershell/") and "old_password_encrypted" not in g["handoffs"][0]
          and SENTINEL not in json.dumps(g), un)
        from app import syshealth
        res = await syshealth.c_mqtt()
        C("alerts.mqtt warns about the unretired destination", res is not None and res.key == "mqtt_not_retired", res)
        r = await owner.post("/api/settings/mqtt", json=route_body("a.test", pa.port, pa.ca_pem, rev=rev, enabled=False))
        rev = r.json()["rev"]
        ok = await until(lambda: lk.state == "disabled", timeout=10)
        hs = await handoffs()
        C("disable = a handoff too: retired, then idle", ok and hs[-1]["state"] == "done"
          and doc_of(snaps(pa)[-1])["retired"], (lk.state, hs[-1]["state"]))
        res = await syshealth.c_mqtt()
        C("…the unretired warning stays while publishing is disabled", res is not None and res.key == "mqtt_not_retired")
        r = await owner.post("/api/settings/mqtt/retired", json={"op_id": un[0]["op_id"], "current_password": "gresit"})
        C("dismiss needs re-auth", r.status_code == 401, r.status_code)
        r = await owner.post("/api/settings/mqtt/retired", json={"op_id": un[0]["op_id"], "current_password": U.OWNER_PW})
        C("dismiss (re-auth) → dismissed, the warning is gone", r.status_code == 200
          and await syshealth.c_mqtt() is None, r.text[:200])
        r = await owner.post("/api/settings/mqtt/retired", json={"op_id": un[0]["op_id"], "current_password": U.OWNER_PW})
        C("dismissing twice → 409 mqttStale", r.status_code == 409 and U.code(r) == "settings.mqttStale")
        det = " | ".join(x["detail"] or "" for x in await db.fetchall(
            "SELECT detail FROM audit_log WHERE path='/api/settings/mqtt/retired'"))
        C("the dismissal is audited (broker host, never a credential)", "b.test" in det and SENTINEL not in det, det)
        await lk.stop()
        lk = None

        # o predare sub ALT id de deployment nu rulează niciodată
        await db.execute("UPDATE mqtt_broker SET enabled=1, rev=rev+1 WHERE id=1")
        rev += 1
        await db.execute("INSERT INTO mqtt_handoff(op_id, mqtt_id, from_rev, to_rev, old_url, old_prefix, state, "
                         "code, created_at) VALUES(?,?,?,?,?,?,'pending','',?)", "d" * 32, "z" * 26, 1, 2,
                         "mqtts://a.test:%d" % pa.port, "evershell", time.time())
        acc_a = pa.tcp_accepts
        lk = await start_link()
        await asyncio.sleep(0.6)
        C("a pending handoff of another deployment id never runs, nor does the new route",
          lk.state == "handoff_blocked" and pa.tcp_accepts == acc_a, (lk.state, pa.tcp_accepts - acc_a))
        res = await syshealth.c_mqtt()
        C("…alerts.mqtt says so", res is not None and res.key == "mqtt_handoff_blocked", res)
        await lk.stop()
        lk = None
        g = await get(owner)
        C("GET marks it blocked", any(x["op_id"] == "d" * 32 and x["blocked"] for x in g["handoffs"]))
        r = await owner.post("/api/settings/mqtt/retired", json={"op_id": "d" * 32, "current_password": U.OWNER_PW})
        row = await db.fetchone("SELECT state, old_password_encrypted FROM mqtt_handoff WHERE op_id=?", "d" * 32)
        C("L3: the Owner discards a foreign pending handoff (re-auth, audited) → dismissed, nothing to run",
          r.status_code == 200 and row["state"] == "dismissed" and row["old_password_encrypted"] is None, r.text[:200])
        await db.execute("DELETE FROM mqtt_handoff WHERE op_id=?", "d" * 32)

        # L2: sub zăvorul de coliziune nici retragerea nu se conectează
        await db.execute("INSERT INTO mqtt_handoff(op_id, mqtt_id, from_rev, to_rev, old_url, old_prefix, state, "
                         "code, created_at) VALUES(?,?,?,?,?,?,'pending','',?)", "7" * 32, mqtt_id, 1, 2,
                         "mqtts://a.test:%d" % pa.port, "evershell", time.time())
        await db.execute("UPDATE mqtt_broker SET collision_rev=rev WHERE id=1")
        acc_a = pa.tcp_accepts
        lk2 = mqttlink.Link()
        lk2._wake = asyncio.Event()
        await lk2._step()
        C("L2: a collision-latched route → the retirement does not connect either (blocked: collision)",
          lk2.state == "handoff_blocked" and lk2.handoff_blocked_reason == "collision" and pa.tcp_accepts == acc_a,
          (lk2.state, lk2.handoff_blocked_reason))
        await db.execute("UPDATE mqtt_broker SET collision_rev=NULL WHERE id=1")
        # L4: o retragere eşuată nu suprascrie starea rutei active
        lk2.last_error, lk2.cert_not_after = "keep-me", 4102444800
        h7 = dict(await db.fetchone("SELECT * FROM mqtt_handoff WHERE op_id=?", "7" * 32))
        h7["old_url"] = "mqtts://nowhere.test:1"
        res7 = await lk2._retire(h7)
        C("L4: the retirement's failure is its own; the active route's last_error / broker cert stay",
          res7[0] == "failed" and lk2.last_error == "keep-me" and lk2.cert_not_after == 4102444800, (res7, lk2.last_error))
        await db.execute("DELETE FROM mqtt_handoff WHERE op_id=?", "7" * 32)

        # cel mult 20 de rânduri terminale
        for i in range(25):
            await db.execute("INSERT INTO mqtt_handoff(op_id, mqtt_id, from_rev, to_rev, old_url, old_prefix, state, "
                             "code, created_at) VALUES(?,?,1,2,'mqtts://x.test','evershell','dismissed','',?)",
                             "%032x" % (1000 + i), mqtt_id, 100.0 + i)
        async with mqtthold.WRITER.lock:
            await mqtthold.WRITER.commit([mqtthold.PRUNE_HANDOFFS_SQL])
        n = (await db.fetchone("SELECT COUNT(*) AS n FROM mqtt_handoff WHERE state != 'pending'"))["n"]
        C("at most the 20 newest terminal rows are kept", n == 20, n)
        C("every terminal row has its credential columns NULL", not await db.fetchone(
            "SELECT 1 FROM mqtt_handoff WHERE state != 'pending' AND (old_username_encrypted IS NOT NULL "
            "OR old_password_encrypted IS NOT NULL)"))

        # restore cu o predare în aşteptare: decizia „replaces” o pune în carantină, nu rulează niciodată
        await db.execute("DELETE FROM mqtt_handoff")
        await pb.start()
        PMAP["b.test"] = ["127.0.0.1"]
        await db.execute("INSERT INTO mqtt_handoff(op_id, mqtt_id, from_rev, to_rev, old_url, old_prefix, "
                         "old_username_encrypted, old_password_encrypted, state, code, created_at) "
                         "VALUES(?,?,?,?,?,?,?,?,'pending','',?)", "e" * 32, mqtt_id, rev, rev + 1,
                         "mqtts://b.test:%d" % pb.port, "evershell", security.encrypt_secret("evershell"),
                         security.encrypt_secret(SENTINEL), time.time())
        rid = backup.write_receipt("5" * 32, "legacy")
        st = await restart()
        acc_a, acc_b = pa.tcp_accepts, pb.tcp_accepts
        lk = await start_link()
        await asyncio.sleep(0.6)
        C("restored DB with a pending handoff, held: no socket at all", st["held"] and lk.state == "held"
          and pa.tcp_accepts == acc_a and pb.tcp_accepts == acc_b and sum(lk.connect_paths.values()) == 0,
          (lk.state, dict(lk.connect_paths)))
        r = await owner.post("/api/settings/mqtt/hold", json={"hold_rev": rid, "decision": "replaces",
                                                               "original_stopped": True, "current_password": U.OWNER_PW})
        C("decision replaces → 200", r.status_code == 200, r.text[:200])
        h = (await handoffs())[0]
        C("…the pending handoff becomes restored (manual clean-up), credentials wiped in the decision's commit",
          h["state"] == "restored" and h["old_username_encrypted"] is None and h["old_password_encrypted"] is None, h)
        ok = await until(lambda: lk.status()["connected"])
        C("…publishing resumes on the configured route, the restored handoff's destination never dialled",
          ok and pb.tcp_accepts == acc_b and lk.connect_paths["retirement"] == 0, (dict(lk.connect_paths),))
        g = await get(owner)
        C("…shown like failed (unresolved, with the clean-up)", any(x["unresolved"] and x["state"] == "restored"
                                                                   for x in g["handoffs"]))
        await lk.stop()
        lk = None

        # „copy”: anulează orice predare şi şterge credenţialele rutei ÎNAINTE de orice conexiune
        await db.execute("INSERT INTO mqtt_handoff(op_id, mqtt_id, from_rev, to_rev, old_url, old_prefix, "
                         "old_username_encrypted, old_password_encrypted, state, code, created_at) "
                         "VALUES(?,?,?,?,?,?,?,?,'pending','',?)", "f" * 32, mqtt_id, rev, rev + 1,
                         "mqtts://b.test:%d" % pb.port, "evershell", security.encrypt_secret("evershell"),
                         security.encrypt_secret(SENTINEL), time.time() + 1)
        rid = backup.write_receipt("6" * 32, "legacy")
        await restart()
        acc_a, acc_b = pa.tcp_accepts, pb.tcp_accepts
        r = await owner.post("/api/settings/mqtt/hold", json={"hold_rev": rid, "decision": "copy",
                                                               "current_password": U.OWNER_PW})
        C("decision copy → 200", r.status_code == 200, r.text[:200])
        hs = await handoffs()
        C("…EVERY handoff row voided, credentials wiped", hs and all(x["state"] == "voided"
                                                                    and x["old_password_encrypted"] is None for x in hs), hs)
        row = await db.fetchone("SELECT * FROM mqtt_broker WHERE id=1")
        C("…and the inherited route credentials, publishing off", not row["enabled"] and row["username"] is None
          and row["password_encrypted"] is None)
        lk = await start_link()
        await asyncio.sleep(0.6)
        C("…after copy nothing connects anywhere (disabled; voided handoffs never run)", lk.state == "disabled"
          and pa.tcp_accepts == acc_a and pb.tcp_accepts == acc_b, (lk.state,))
        await lk.stop()
        lk = None

        # santinele: nimic din ce a plecat spre brokeri nu conţine parola sau un text de eroare
        blob = b"".join(p["payload"] for peer in peers for p in peer.publishes)
        C("sentinel scan: no published payload carries the broker password or a gated free-text value",
          SENTINEL.encode() not in blob and len(blob) > 0)
        C("…the password went only inside CONNECT", any(SENTINEL.encode() in c.get("raw", b"")
                                                        for peer in peers for c in peer.connects))
    finally:
        if lk is not None:
            await lk.stop()
        mqttlink.LINK = real_link
        mqttlink._getaddrinfo, mqttlink.address_refused = real_gai, real_pol
        mqttlink.CONNECT_DEADLINE = 15.0
        for p_ in peers:
            await p_.stop()
        ME.PROVIDERS_FN.clear()
        ME.PROVIDERS_FN.update(saved)


async def broker_limit_tests():
    print("── the broker's Maximum Packet Size vs the computed minimal snapshot (§4.4, §8.1)")
    real_gai, real_pol = mqttlink._getaddrinfo, mqttlink.address_refused
    mqttlink._getaddrinfo = _fake_gai
    mqttlink.address_refused = _policy(real_pol)
    mqttlink.CONNECT_DEADLINE = 3.0
    pc = await mqtt_peer.Peer(dns="c.test").start()
    PMAP["c.test"] = ["127.0.0.1"]
    try:
        await restart()
        await db.execute("DELETE FROM mqtt_handoff")
        await db.execute("DELETE FROM mqtt_broker")
        await db.execute("INSERT INTO mqtt_broker(id, enabled, source, url, username, ca_pem, prefix, name, rev, "
                         "updated_at) VALUES(1,1,'stored',?, 'evershell', ?, 'evershell', '', 900, 0)",
                         "mqtts://c.test:%d" % pc.port, pc.ca_pem)
        mqtt_id = await db.get_setting(mqtthold.K_ID)
        mn = ME.min_snapshot_packet("evershell/%s/snapshot" % mqtt_id)
        C("the minimal snapshot packet is computed (not a fixed 1 KiB)", 500 < mn < 1024, mn)
        pc.script.connack_props = mqtt_peer.props(max_packet=mn - 1)
        lk = mqttlink.Link()
        lk._backoff = lambda: 0.05
        lk._wake = asyncio.Event()
        await lk._step()
        C("a broker limit below it → refused explicitly (broker_limit), nothing published",
          lk.last_error == "broker_limit" and not pc.publishes, (lk.last_error, len(pc.publishes)))
        pc.script.connack_props = mqtt_peer.props(max_packet=mn)
        lk = mqttlink.Link()
        lk._backoff = lambda: 0.05
        await lk.start()
        ok = await until(lambda: snaps(pc))
        C("a limit equal to it connects and the snapshot fits", ok and snaps(pc)[0]["payload"]
          and len(snaps(pc)[0]["payload"]) < mn)
        await lk.stop()
    finally:
        mqttlink._getaddrinfo, mqttlink.address_refused = real_gai, real_pol
        mqttlink.CONNECT_DEADLINE = 15.0
        await pc.stop()


async def amain():
    logbuf = io.StringIO()
    h = logging.StreamHandler(logbuf)
    logging.getLogger().addHandler(h)
    logging.getLogger().setLevel(logging.DEBUG)
    await U.boot()
    owner = await U.owner_client()
    await U.add_user("admin@x.co", bindings=[("admin", "all", "")])
    admin = await U.login("admin@x.co")
    await routes_tests(owner, admin)
    await hold_tests(owner, admin)
    await env_tests(owner)
    await ownership_tests()
    await coverage_tests()
    await backup_record_tests()
    await snapshot_tests()
    await scale_tests()
    await lineage_tests()
    await peer_phase2_tests(owner)
    await broker_limit_tests()
    C("sentinel: the broker password is in no log line", SENTINEL not in logbuf.getvalue(),
      [ln[:300] for ln in logbuf.getvalue().splitlines() if SENTINEL in ln][:3])
    await mqtthold.WRITER.close()
    await db.close()


def main():
    asyncio.run(amain())
    sys.exit(0 if C.summary() else 1)


if __name__ == "__main__":
    main()
