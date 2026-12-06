"""Event publishing over MQTT — the restore hold and the Settings routes (3.9, phase 1 of
docs/design/EVENT-PUBLISHING.md §18; §11.4, §12), and phase 2: coverage, the snapshot, lineage,
route revisions and the retirement handoff (§4, §7, §11.3), restore / copy with a pending handoff.
Phase 3 (§5.3, §6.2, §9, §13): the call-site walk (zero `unmapped`), the events against the frozen
fixtures and the schema, sentinels in every producer argument under every switch combination, the
queue (bounds, rate, expiry, eid, route binding, privacy on queued events, events_lost, shutdown),
the reserved snapshot slot with Receive Maximum 1 and 2, and the same against the scripted peer.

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
    from app import mqttqueue as _MQ
    await db.set_setting(_MQ.K_LOST, json.dumps({"id": old_id, "since": 1795862400, "reasons": {"shutdown": 4}}))
    _MQ.Q.pending["shutdown"] = 4
    r = await owner.post("/api/settings/mqtt/hold", json={"hold_rev": s2["hold_rev"], "decision": "copy",
                                                           "current_password": U.OWNER_PW})
    C("decision copy on the malformed receipt → 200", r.status_code == 200, r.text[:300])
    C("copy (review L5): the original's saved and in-memory event losses are gone (a copy starts clean)",
      await db.get_setting(_MQ.K_LOST) is None and not _MQ.Q.pending)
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
        C("a stored password cannot move to another broker", r.status_code == 400
          and U.code(r) == "connection.retargetNeedsPassword")
        r = await owner.post("/api/settings/mqtt", json=route_body("b.test", pb.port, pb.ca_pem, rev=rev,
                                                                   password=SENTINEL))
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
        r = await owner.post("/api/settings/mqtt", json=route_body("a.test", pa.port, pa.ca_pem, rev=rev,
                                                                   password=SENTINEL))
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



# ── phase 3: the events (§5.3, §6.2, §9, §13) ───────────────────────────────────────────────────
import ast  # noqa: E402
import pathlib  # noqa: E402
import types  # noqa: E402

import mqtt_contract as K  # noqa: E402
from app import alert_history, email_alerts  # noqa: E402
from app import mqttqueue as MQ  # noqa: E402

APP_DIR = pathlib.Path(HERE).parent / "gateway" / "app"
DEST_A = ("a.test", 8883, "evershell", "a" * 26)
DEST_B = ("b.test", 8883, "evershell", "a" * 26)
# santinele „goale" (fără context `cheie=`) puse în FIECARE argument al producătorilor (§13)
S_TITLE = "SNTLTITLE ls -la /root"
S_LABEL = "SNTLLABEL"
S_UA = "Mozilla/5.0 (X11; Linux x86_64) SNTLUA Firefox/120.0"
S_DETAIL = "SNTLHKDETAIL"
S_HINT = "SNTLHINT"
S_ERR = "SNTLBACKUPERR"
S_WHAT = "SNTLWHATTEXT"
S_CRED = "SNTLHOSTCRED"
S_SESSION = "SNTLSESSIONID"
S_EMAIL = "sntl.person@example.org"
S_IP = "203.0.113.77"
S_AGENT_IP = "198.51.100.88"
S_HOST = "sntlhost77"
S_GROUP = "sntlgrp"
ALWAYS_SECRET = (S_TITLE, S_LABEL, "SNTLUA", S_DETAIL, S_HINT, S_ERR, S_WHAT, S_CRED, S_SESSION, SENTINEL,
                 ERR_SENTINEL)
FP = "SHA256:" + "C" * 43


def q_reset(names=True, emails=False, ips=False, events=None):
    MQ.Q.reset()
    MQ.COUNTERS.clear()
    ME.SWITCHES.update(names=names, emails=emails, ips=ips, events=dict(events or {}))
    email_alerts._last_sent.clear()


def all_kinds_on():
    return {k: True for k in MQ.EVENTS}


def render_all(src="a" * 26):
    """Every queued entry rendered now: [(kind, bytes)] (entries left in the queue)."""
    out = []
    for e in list(MQ.Q.q):
        pay, extra = MQ.render(e, src)
        out.append((e.kind, pay if pay is not None else ("DROPPED:" + extra).encode()))
    return out


def drive_producers():
    """Calls every alert producer of email_alerts once, with sentinels in every argument. Returns
    {producer: capture outcome}. The list is closed: a new `notify_*` must be added here."""
    got = {}
    real = MQ.capture

    def spy(name):
        def cap(kind, key, severity, args=None):
            r = real(kind, key, severity, args)
            got.setdefault(name, []).append(r)
            return r
        return cap

    calls = {
        "notify_lockout": lambda: email_alerts.notify_lockout(S_IP, 10),
        # 3.9.2: închiderea automată a unei sesiuni inactive (agent 62) — nu e eveniment MQTT
        "notify_session_idle_closed": lambda: email_alerts.notify_session_idle_closed(
            7, S_TITLE, S_HOST, 12, "a" * 32, 9),
        "notify_agent_relocation": lambda: email_alerts.notify_agent_relocation(S_HOST, "4f1c2d3e", host_id=12),
        "notify_agent_ip_change": lambda: email_alerts.notify_agent_ip_change(S_HOST, S_AGENT_IP, "198.51.100.9",
                                                                             host_id=12),
        "notify_new_login": lambda: email_alerts.notify_new_login(S_IP, S_UA, S_EMAIL, user_id=7),
        "notify_session_attach": lambda: email_alerts.notify_session_attach(S_TITLE, S_IP, S_UA, S_EMAIL, user_id=7,
                                                                           host_id=12, host_name=S_HOST),
        "notify_security_change": lambda: (
            email_alerts.notify_security_change(S_WHAT + " password=" + S_CRED, S_IP, S_EMAIL, fleet=True, user_id=7,
                                                severity="critical", what_key="owner_granted",
                                                what_params={"account": S_EMAIL, "role": S_CRED}),
            email_alerts.notify_security_change(S_WHAT, S_IP, S_EMAIL, user_id=7, what_key="password_changed")),
        "notify_host_key_changed": lambda: email_alerts.notify_host_key_changed(
            S_HOST, "pinned: x\noffered: y\n" + S_DETAIL, host_id=12, fingerprint=FP),
        "notify_ssh_key_action": lambda: email_alerts.notify_ssh_key_action(
            "DEPLOYED", S_HOST, "db-01", FP, S_IP, S_EMAIL, host_id=13, source_id=12, user_id=7),
        "notify_host_enrolled": lambda: email_alerts.notify_host_enrolled(S_GROUP, S_IP, host_id=12),
        "notify_host_unlocked": lambda: email_alerts.notify_host_unlocked(S_HOST, S_IP, S_EMAIL, host_id=12, user_id=7),
        "notify_replay_created": lambda: email_alerts.notify_replay_created(S_TITLE, S_LABEL, 24, True, S_IP, S_EMAIL,
                                                                           user_id=7),
        "notify_replay_opened": lambda: email_alerts.notify_replay_opened(31, S_TITLE, S_LABEL, S_IP, S_UA, S_EMAIL,
                                                                         user_id=7),
        "notify_signing_locked": lambda: email_alerts.notify_signing_locked(2),
        "notify_update_refused": lambda: email_alerts.notify_update_refused(12, "update_unsigned", S_HINT,
                                                                           host_name=S_HOST),
        # cheile deţinute de o familie a snapshot-ului nu devin niciodată evenimente (§6.2)
        "notify_host_offline": lambda: (email_alerts.notify_host_offline(12, S_HOST, 300.0),
                                        email_alerts.notify_host_offline(12, S_HOST, 300.0, uninstall_reported=True)),
        "notify_host_online": lambda: email_alerts.notify_host_online(12, S_HOST),
        "notify_disk_low": lambda: email_alerts.notify_disk_low(10, 1000, 1.0),
        "notify_backup_failed": lambda: email_alerts.notify_backup_failed("sftp", 3, 0, S_ERR),
        "notify_local_backup_failed": lambda: email_alerts.notify_local_backup_failed(S_ERR, 0),
        "notify_cert": lambda: (email_alerts.notify_cert({"name": S_HOST, "state": "expired", "not_after": 0}),
                                email_alerts.notify_cert({"name": S_HOST, "state": "expired"}, recovered=True)),
        "notify_health": lambda: (email_alerts.notify_health("health", "warning", "t " + S_ERR, S_ERR, "health", {}),
                                  email_alerts.notify_health("gateway_disk", "ok", "t", "b", "health_resolved", {})),
    }
    MQ.capture = None
    try:
        for name, fn in calls.items():
            MQ.capture = spy(name)
            fn()
        # resource (§2 „Later"): pragurile CPU/RAM/disc nu sunt evenimente în 3.9.0
        MQ.capture = spy("check_metrics")
        email_alerts._breach.clear()
        email_alerts._firing.clear()
        email_alerts.check_metrics(12, S_HOST, {"cpu_pct": 1, "mem_used": 99, "mem_total": 100, "disk_used": 1,
                                                "disk_total": 100}, {"cpu": 90, "mem": 90, "disk": 90})
    finally:
        MQ.capture = real
    return got


def _lits(n):
    if n is None:
        return [None]
    if isinstance(n, ast.Constant):
        return [n.value]
    if isinstance(n, ast.IfExp):
        return _lits(n.body) + _lits(n.orelse)
    return ["<dynamic:%s>" % ast.unparse(n)[:60]]


def security_change_sites():
    """[(file:line, kind, severity, what_key)] for every notify_security_change call in the gateway."""
    out = []
    for p in sorted(APP_DIR.glob("*.py")):
        for n in ast.walk(ast.parse(p.read_text(encoding="utf-8"))):
            if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                    and n.func.attr == "notify_security_change"):
                continue
            kw = {k.arg: k.value for k in n.keywords}
            fleets = _lits(kw["fleet"]) if "fleet" in kw else [False]
            sv_n, wk_n = kw.get("severity"), kw.get("what_key")
            if (isinstance(sv_n, ast.IfExp) and isinstance(wk_n, ast.IfExp)
                    and ast.unparse(sv_n.test) == ast.unparse(wk_n.test)):
                # aceeaşi condiţie alege şi severitatea, şi cheia (Owner acordat): perechi, nu produs cartezian
                pairs = list(zip(_lits(sv_n), _lits(wk_n)))
            else:
                pairs = [(sv, wk) for sv in (_lits(sv_n) if sv_n is not None else ["warning"]) for wk in _lits(wk_n)]
            for fl in fleets:
                for sv, wk in pairs:
                    out.append(("%s:%d" % (p.name, n.lineno), "admin_change" if fl is True else
                                ("account_change" if fl is False else "<dynamic fleet>"), sv, wk))
    return out


def producer_call_sites():
    """{notify_* name} called anywhere in the gateway outside email_alerts (the walk's closed set)."""
    names = set()
    for p in sorted(APP_DIR.glob("*.py")):
        for n in ast.walk(ast.parse(p.read_text(encoding="utf-8"))):
            if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr.startswith("notify_")
                    and isinstance(n.func.value, ast.Name) and n.func.value.id == "email_alerts"):
                names.add(n.func.attr)
    return names


async def walk_tests():
    print("── phase 3: the call-site walk (§6.2: zero `unmapped`)")
    q_reset(events=all_kinds_on())
    sites = security_change_sites()
    C("the AST walk finds the security-change call sites", len(sites) > 50, len(sites))
    dyn = [s for s in sites if any(isinstance(x, str) and x.startswith("<dynamic") for x in s[1:])]
    C("every security-change call names fleet, severity and what_key as literals", not dyn, dyn[:5])
    bad = [s for s in sites if MQ.dispatch(s[1], "security_change", s[2], s[3])[1] == "unmapped"]
    C("every security-change call site maps to an event or is explicitly not one (zero unmapped)", not bad, bad[:8])
    mq = [s for s in sites if MQ.dispatch(s[1], "security_change", s[2], s[3])[1] == "not_event"]
    C("…the only security changes that are not events are about MQTT itself",
      mq and all(str(s[3]).startswith("mqtt_") for s in mq), mq)
    defined = {n for n in dir(email_alerts) if n.startswith("notify_")}
    got = drive_producers()
    C("every notify_* producer of email_alerts is driven by the walk", defined - {"notify_session_idle"}
      <= set(got), sorted(defined - set(got)))
    C("…and every producer called from the gateway is defined and driven",
      producer_call_sites() - {"notify_session_idle"} <= set(got),
      sorted(producer_call_sites() - set(got)))
    outcomes = {n: set(v) for n, v in got.items()}
    C("driving every producer: zero `unmapped` (the counter too)",
      not any("unmapped" in v for v in outcomes.values()) and MQ.Q.stats["unmapped"] == 0,
      {n: v for n, v in outcomes.items() if "unmapped" in v})
    snap_owned = ("notify_host_offline", "notify_host_online", "notify_disk_low", "notify_backup_failed",
                  "notify_local_backup_failed", "notify_cert", "notify_health", "check_metrics")
    C("snapshot-owned message keys (host_offline*, host_online, health*, backup_*, cert_*) and resource "
      "never become events", all(outcomes.get(n) == {"not_event"} for n in snap_owned),
      {n: outcomes.get(n) for n in snap_owned})
    C("3.9.2: the idle-close producer is never an event", outcomes.get("notify_session_idle_closed") == {"not_event"},
      outcomes.get("notify_session_idle_closed"))
    ev = [n for n in got if n not in snap_owned and n != "notify_session_idle_closed"]
    C("every event producer queued exactly its event", all(outcomes[n] == {"queued"} for n in ev),
      {n: outcomes[n] for n in ev if outcomes[n] != {"queued"}})
    kinds = sorted({e.kind for e in MQ.Q.q})
    C("…covering every §6.2 kind except test / events_lost", kinds == sorted(set(MQ.EVENTS) - {"events_lost"}),
      kinds)
    C("the literal snapshot kinds equal mqttevents.KINDS (one owner per kind)",
      MQ.SNAPSHOT_KINDS == {k for ks in ME.KINDS.values() for k in ks})
    C("an unknown tuple is unmapped and not sent", MQ.capture("new_login", "new_login", "critical", {}) == "unmapped"
      and MQ.capture("admin_change", "security_change", "warning", {"what_key": "nope"}) == "unmapped"
      and MQ.Q.stats["unmapped"] == 2)
    C("session_idle_closed is never an event (3.9.2)",
      MQ.dispatch("session_idle_closed", "session_idle_closed", "info")[1] == "not_event")
    C("session_idle and system are never events", MQ.dispatch("session_idle", "session_idle", "info")[1] == "not_event"
      and MQ.dispatch("system", None, "info")[1] == "not_event")
    C("signing_locked: the event severity is §6.2's (critical), not the email's",
      MQ.dispatch("signing_locked", "signing_locked", "warning") == ("signing_locked", "critical"))
    C("account_change: severity warning even when the email is critical (totp_disabled)",
      MQ.dispatch("account_change", "security_change", "critical", "totp_disabled") == ("account_change", "warning"))

    # §5.3: captura e independentă de istoric şi de preferinţele per cont
    q_reset(events=all_kinds_on())
    real_rec = alert_history.record

    async def boom(*a, **kw):
        raise RuntimeError("history down")

    async def nobody(*a, **kw):
        return False
    try:
        alert_history.record = boom
        email_alerts.notify_signing_locked(3)
        email_alerts._last_sent.clear()
        alert_history.record = nobody
        email_alerts.notify_signing_locked(4)
        await asyncio.sleep(0.05)
    finally:
        alert_history.record = real_rec
    C("captured although the history write fails, and although every account turned the kind off",
      [e.args.get("behind") for e in MQ.Q.q] == [3, 4], [e.args for e in MQ.Q.q])
    q_reset()
    email_alerts.notify_replay_opened(31, "t", "", S_IP, S_UA, S_EMAIL, user_id=7)
    email_alerts.notify_host_unlocked(S_HOST, S_IP, S_EMAIL, host_id=12, user_id=7)
    email_alerts.notify_agent_ip_change(S_HOST, "1.1.1.1", "2.2.2.2", host_id=12)
    C("default-off kinds (replay_opened, host_unlocked, agent_ip_change) are not captured, and not a loss",
      not MQ.Q.q and MQ.Q.stats["off"] == 3 and not MQ.Q.pending, (len(MQ.Q.q), dict(MQ.Q.stats)))
    q_reset(events={"new_login": False})
    email_alerts.notify_new_login(S_IP, S_UA, S_EMAIL, user_id=7)
    C("a default-on kind switched off (mqtt_kinds) is not captured", not MQ.Q.q and MQ.Q.stats["off"] == 1)


async def fixture_event_tests():
    print("── phase 3: events match the frozen fixtures and the schema (Klopot §3.2, §3.3)")
    q_reset(events=all_kinds_on())
    saved_url = config.PUBLIC_URL
    config.PUBLIC_URL = ""                        # fixturile au link "" (nicio origine publică)
    try:
        diffs = []
        for n, kind in enumerate(sorted(K.EVENT_FIELDS)):
            if kind == "test":
                continue
            group, sev, fields = K.EVENT_FIELDS[kind]
            want = (K.FIXTURES / ("event-%s.json" % kind)).read_bytes()
            doc = json.loads(want)
            e = MQ.Entry(kind=kind, eid=doc["eid"], severity=sev, created=time.monotonic(), dest_gen=0,
                         args=dict(fields))
            pay, _ = MQ.render(e, K.SRC, wall=doc["ts"] / 1000)
            if pay != want:
                diffs.append((kind, pay, want))
        C("every event kind renders byte-exactly as its frozen fixture (same fields, title, group, severity)",
          not diffs, diffs[:2])
        t = mqttlink.test_payload(K.SRC, 7)
        td = json.loads(t)
        fd = json.loads((K.FIXTURES / "event-test.json").read_bytes())
        C("the test event has the fixture's shape", sorted(td) == sorted(fd) and td["fields"] == fd["fields"]
          and td["title"] == fd["title"])
    finally:
        config.PUBLIC_URL = saved_url
    # cu metadatele pornite şi o origine publică: tot valide după schemă şi verificările Klopot
    q_reset(names=True, emails=True, ips=True, events=all_kinds_on())
    drive_producers()
    MQ.Q.lose("queue_full", 3)
    MQ.Q.mode = "open"
    MQ.Q.maybe_report()
    bad = []
    links = []
    for e in list(MQ.Q.q):
        pay, extra = MQ.render(e, K.SRC)
        why = K.validate("%s/%s/events/%s" % (K.PREFIX, K.SRC, e.kind), pay.decode() if pay else "{}")
        if pay is None or why or len(pay) > 4096:
            bad.append((e.kind, extra, why))
        else:
            links.append((e.kind, json.loads(pay)["link"]))
    C("every rendered event (metadata on, events_lost included) is schema-valid and ≤ 4 KiB", not bad, bad)
    C("host events link to their host on PUBLIC_URL while names are on",
      dict(links).get("host_key_changed") == ORIGIN_URL + "/#/h/12" and dict(links).get("ssh_key") == ORIGIN_URL + "/#/h/12"
      and dict(links).get("new_login") == "", links)
    ME.SWITCHES["names"] = False
    offl = {e.kind: json.loads(MQ.render(e, K.SRC)[0]) for e in MQ.Q.q}
    C("names off: no link, `host` empty, the title says 'host 12'",
      all(d["link"] == "" for d in offl.values()) and offl["host_key_changed"]["fields"]["host"] == ""
      and offl["host_key_changed"]["title"] == "The SSH host key of host 12 changed"
      and offl["agent_ip_change"]["fields"]["old_ip"] == "" and offl["host_enrolled"]["fields"]["group"] == "",
      offl.get("host_key_changed"))
    C("typed fields: fingerprint, both SSH-key host ids, the enrollment source IP apart from agent IPs",
      offl["host_key_changed"]["fields"]["fingerprint"] == FP and offl["ssh_key"]["fields"]["source_id"] == 12
      and offl["ssh_key"]["fields"]["target_id"] == 13 and offl["host_enrolled"]["fields"]["ip"] == S_IP
      and offl["new_login"]["fields"]["browser"] == "firefox" and offl["new_login"]["fields"]["os"] == "linux",
      (offl["ssh_key"]["fields"], offl["host_enrolled"]["fields"]))
    C("admin_change: the Owner grant is critical, `what` the catalogue text (never the producer's)",
      offl["admin_change"]["severity"] == "critical" and offl["admin_change"]["fields"]["what"]
      == "An Owner role was granted" and offl["admin_change"]["fields"]["user_id"] == 7)


async def sentinel_tests():
    print("── phase 3: sentinels in every producer argument; emails / IPs only when switched on (§5.3, §13)")
    combos = [(False, False, False), (True, False, False), (False, True, False), (False, False, True),
              (True, True, True)]
    leaks, gated = [], []
    for names, emails, ips in combos:
        q_reset(names=names, emails=emails, ips=ips, events=all_kinds_on())
        drive_producers()
        MQ.Q.lose("rate_limited")
        MQ.Q.mode = "open"
        MQ.Q.maybe_report()
        blob = b"".join(p for _k, p in render_all())
        for s_ in ALWAYS_SECRET:
            if s_.encode() in blob:
                leaks.append(((names, emails, ips), s_))
        if (S_EMAIL.encode() in blob) != emails:
            gated.append(((names, emails, ips), "email", S_EMAIL.encode() in blob))
        if (S_IP.encode() in blob) != ips:
            gated.append(((names, emails, ips), "client ip", S_IP.encode() in blob))
        for nm in (S_HOST, S_GROUP, S_AGENT_IP):
            if (nm.encode() in blob) != names:
                gated.append(((names, emails, ips), nm, nm.encode() in blob))
        if b"DROPPED" in blob:
            leaks.append(((names, emails, ips), "a payload was dropped: " + blob[blob.index(b"DROPPED"):][:40].decode()))
    C("no secret, terminal content, label, hint, error text or raw User-Agent in any rendered byte", not leaks, leaks[:6])
    C("emails appear only with the emails switch, client IPs only with the IP switch, names only with names",
      not gated, gated[:6])
    # o valoare care nu-şi respectă tipul devine goală şi e numărată (§5.2)
    q_reset(emails=True, ips=True, events=all_kinds_on())
    email_alerts.notify_host_key_changed(S_HOST, "x", host_id=12, fingerprint="SHA256:" + S_CRED + "\x1b[31m")
    email_alerts.notify_new_login("not-an-ip " + S_CRED, S_UA, "Bob <bob@x.org> " + S_CRED, user_id=7)
    out = b"".join(p for _k, p in render_all())
    C("a fingerprint / IP / email that fails its kind becomes empty and is counted (field_rejected)",
      S_CRED.encode() not in out and MQ.COUNTERS["field_rejected"] >= 3, (out[:200], dict(MQ.COUNTERS)))
    # scrub (§5.2): o valoare de tip greşit care ar trece totuşi e refuzată întreagă
    e = MQ.Entry(kind="lockout", eid=MQ.ulid(), severity="warning", created=time.monotonic(), dest_gen=0,
                 args={"fails": 1})
    real_title = MQ._title
    MQ._title = lambda kind, f: "token=wt_abcdefghijklmnop"
    try:
        pay, why = MQ.render(e, "a" * 26)
    finally:
        MQ._title = real_title
    C("a payload the scrub would change is not sent (scrub_hit)", pay is None and why == "scrub_hit", why)


async def queue_tests():
    print("── phase 3: the queue (§9): bounds, rate, expiry, eid, route binding, privacy, events_lost")
    q_reset(events=all_kinds_on())
    MQ.Q.bind(DEST_A, "open")
    real_max = MQ.QUEUE_MAX
    MQ.QUEUE_MAX = 5
    try:
        for i in range(8):
            email_alerts.notify_signing_locked(i)
            email_alerts._last_sent.clear()
        kept = [e.args["behind"] for e in MQ.Q.q]
    finally:
        MQ.QUEUE_MAX = real_max
    C("bounded: 5 kept, the 3 OLDEST dropped (queue_full)", kept == [3, 4, 5, 6, 7]
      and MQ.Q.pending["queue_full"] == 3, (kept, dict(MQ.Q.pending)))
    q_reset(events=all_kinds_on())
    MQ.Q.bind(DEST_A, "open")
    real_b = MQ.QUEUE_BYTES
    MQ.QUEUE_BYTES = 3 * 300
    try:
        for i in range(5):
            email_alerts.notify_signing_locked(i)
            email_alerts._last_sent.clear()
    finally:
        MQ.QUEUE_BYTES = real_b
    C("…and by bytes (drop-oldest)", len(MQ.Q.q) == 3 and MQ.Q.bytes <= 900 and MQ.Q.pending["queue_full"] == 2,
      (len(MQ.Q.q), MQ.Q.bytes))

    q_reset(events=all_kinds_on())
    MQ.Q.bind(DEST_A, "open")
    res = [MQ.capture("lockout", "lockout", "warning", {"fails": i, "ip": S_IP}) for i in range(25)]
    C("rate: 20/min per kind (21st → rate_limited)", res.count("queued") == 20 and res.count("rate_limited") == 5,
      res.count("queued"))
    kinds = [k for k in MQ._FIXED.values() if k != "lockout"]
    total = 0
    for k in sorted(set(kinds)):
        key = [kk for kk, v in MQ._FIXED.items() if v == k][0]
        for _ in range(20):
            total += MQ.capture(key[0], key[1], key[2], {}) == "queued"
    C("rate: 60/min with a burst of 120 over all kinds", 20 + total in (120, 121) and MQ.Q.pending["rate_limited"] > 5,
      (total, dict(MQ.Q.pending)))
    b = MQ._Bucket(MQ.RATE_BURST, MQ.RATE_PER_S)
    n0 = sum(b.take(0.0) for _ in range(200))
    n1 = sum(b.take(60.0) for _ in range(200))
    C("…refilling at 60 per minute", n0 == 120 and n1 == 60, (n0, n1))

    # expirarea: Message Expiry = 86 400 − vârstă, niciodată reînnoită la reîncercare
    q_reset(events=all_kinds_on())
    MQ.Q.bind(DEST_A, "open")
    email_alerts.notify_signing_locked(1)
    e = MQ.Q.take()
    e.created -= MQ.TTL - 100
    _p, exp1 = MQ.render(e, "a" * 26)
    MQ.Q.sent(e)
    MQ.Q.result(e, -1)                            # conexiunea a căzut: înapoi în cap, acelaşi eid
    e2 = MQ.Q.take()
    _p, exp2 = MQ.render(e2, "a" * 26, now=time.monotonic() + 30)
    C("a retry keeps the eid and the creation time; its Message Expiry only shrinks",
      e2 is e and e2.eid == e.eid and 0 < exp2 <= exp1 - 29 and exp1 <= 100, (exp1, exp2))
    MQ.Q.requeue(e2)
    C("an entry past 24 h is dropped at send time (expired), never re-sent",
      MQ.Q.take(now=e.created + MQ.TTL + 1) is None and MQ.Q.pending["expired"] == 1)
    C("render of an expired entry refuses it", MQ.render(e, "a" * 26, now=e.created + MQ.TTL)[1] == "expired")
    email_alerts._last_sent.clear()
    email_alerts.notify_signing_locked(2)
    e = MQ.Q.take()
    MQ.Q.sent(e)
    MQ.Q.result(e, 0x87)
    C("a refused PUBACK (0x87) is counted `rejected` and never retried", not MQ.Q.q and MQ.Q.pending["rejected"] == 1)
    email_alerts._last_sent.clear()
    email_alerts.notify_signing_locked(3)
    e = MQ.Q.take()
    MQ.Q.sent(e)
    MQ.Q.result(e, 0x10)
    C("0x10 (no matching subscribers) is success", MQ.Q.stats["sent"] == 1 and not MQ.Q.q)

    # legarea de destinaţie (§9, review H5)
    q_reset(events=all_kinds_on())
    MQ.Q.bind(DEST_A, "open")
    for i in range(3):
        email_alerts.notify_signing_locked(i)
        email_alerts._last_sent.clear()
    fly = MQ.Q.take()
    MQ.Q.sent(fly)
    MQ.Q.bind(DEST_A, "open")                     # o schimbare de credenţiale: aceeaşi destinaţie
    C("a credential change on the same destination keeps the queue", len(MQ.Q.q) == 2)
    MQ.Q.bind(DEST_B, "open")
    C("a destination move drops every queued entry (route_changed)", not MQ.Q.q
      and MQ.Q.pending["route_changed"] == 2, dict(MQ.Q.pending))
    MQ.Q.result(fly, -1)
    C("…and one in flight to the old destination that comes back is dropped too, never sent to the new one",
      not MQ.Q.q and MQ.Q.pending["route_changed"] == 3)
    email_alerts._last_sent.clear()
    email_alerts.notify_signing_locked(9)
    MQ.Q.drop_all("route_changed")
    C("the handoff's step 3 drops the queue (route_changed)", not MQ.Q.q and MQ.Q.pending["route_changed"] == 4)
    q_reset(events=all_kinds_on())
    MQ.Q.bind(("a.test", 8883, "evershell", ""), "open")
    email_alerts.notify_signing_locked(1)
    MQ.Q.bind(DEST_A, "open")
    C("the deployment id appearing (env first boot) is not a move", len(MQ.Q.q) == 1 and not MQ.Q.pending)

    q_reset(events=all_kinds_on())
    MQ.Q.bind(DEST_A, "open")
    email_alerts.notify_signing_locked(1)
    MQ.Q.bind(None, "held")
    email_alerts._last_sent.clear()
    r = MQ.capture("signing_locked", "signing_locked", "warning", {"behind": 2})
    C("held: the queue is dropped and nothing is queued (held)", not MQ.Q.q and r == "held"
      and MQ.Q.pending["held"] == 2, dict(MQ.Q.pending))
    MQ.Q.bind(None, "collision")
    C("collision: nothing queued either", MQ.capture("signing_locked", "signing_locked", "warning", {}) == "held")
    q_reset(events=all_kinds_on())
    MQ.capture("signing_locked", "signing_locked", "warning", {})
    MQ.Q.bind(None, "disabled")
    C("first decision 'disabled' at boot: dropped silently (nothing was configured to leave)",
      not MQ.Q.q and not MQ.Q.pending)
    C("…and nothing is captured while disabled, not as a loss",
      MQ.capture("signing_locked", "signing_locked", "warning", {}) == "not_published" and not MQ.Q.pending)
    MQ.Q.bind(DEST_A, "open")
    MQ.capture("signing_locked", "signing_locked", "warning", {})
    MQ.Q.bind(None, "disabled")
    C("disabling publishing drops what was queued (disabled)", not MQ.Q.q and MQ.Q.pending["disabled"] == 1)

    # o schimbare de confidenţialitate se aplică şi la ce e deja în coadă (§5.4)
    q_reset(events=all_kinds_on())
    MQ.Q.bind(DEST_A, "open")
    email_alerts.notify_new_login(S_IP, S_UA, S_EMAIL, user_id=7)
    e = MQ.Q.q[0]
    d0 = json.loads(MQ.render(e, "a" * 26)[0])
    ME.SWITCHES.update(emails=True, ips=True)
    d1 = json.loads(MQ.render(e, "a" * 26)[0])
    ME.SWITCHES.update(emails=False, ips=False)
    d2 = json.loads(MQ.render(e, "a" * 26)[0])
    C("queued events render under the CURRENT switches: off → on → off", d0["fields"]["email"] == ""
      and d1["fields"]["email"] == S_EMAIL and d1["fields"]["ip"] == S_IP and d2["fields"]["email"] == ""
      and d2["fields"]["ip"] == "" and d0["eid"] == d1["eid"] == d2["eid"], (d0["fields"], d1["fields"]))
    await db.set_setting("mqtt_meta", json.dumps({"names": False, "emails": True, "ips": False}))
    await db.set_setting("mqtt_kinds", json.dumps({"new_login": False, "host_offline": True}))
    await ME.load_switches()
    C("the stored switches load: event kinds from mqtt_kinds, metadata from mqtt_meta",
      ME.SWITCHES["events"] == {"new_login": False} and ME.SWITCHES["emails"] and not ME.SWITCHES["names"],
      ME.SWITCHES)
    C("a kind switched off after capture is dropped at send time (disabled)", MQ.render(e, "a" * 26)[1] == "disabled")
    await db.set_setting("mqtt_meta", "not json")
    await ME.load_switches()
    C("unreadable mqtt_meta: every metadata switch off (fail closed)", not ME.SWITCHES["names"]
      and not ME.SWITCHES["emails"] and not ME.SWITCHES["ips"])
    await db.execute("DELETE FROM app_settings WHERE key IN ('mqtt_meta','mqtt_kinds')")
    await ME.load_switches()
    C("defaults: names on, emails off, IPs off (§5.3)", ME.SWITCHES["names"] and not ME.SWITCHES["emails"]
      and not ME.SWITCHES["ips"] and ME.SWITCHES["events"] == {})

    # events_lost
    q_reset(events=all_kinds_on())
    MQ.Q.bind(DEST_A, "open")
    for r_ in MQ.REASONS:
        MQ.Q.lose(r_, 2 if r_ == "queue_full" else 1)
    email_alerts.notify_signing_locked(1)
    MQ.Q.reported_at = time.monotonic()
    MQ.Q.maybe_report()
    C("no events_lost within a minute of the last one, unless a connect happened", MQ.Q.q[0].kind == "signing_locked")
    MQ.Q.on_connect()
    MQ.Q.maybe_report()
    head = MQ.Q.q[0]
    d = json.loads(MQ.render(head, K.SRC)[0])
    C("after a connect: one events_lost at the HEAD, count and since, the 8 largest reasons (schema bound)",
      head.kind == "events_lost" and d["fields"]["count"] == len(MQ.REASONS) + 1
      and len(d["fields"]["reasons"]) == 8 and d["fields"]["reasons"]["queue_full"] == 2
      and d["severity"] == "warning" and d["group"] == "system" and not MQ.Q.pending
      and K.validate("%s/%s/events/events_lost" % (K.PREFIX, K.SRC), json.dumps(d)) == "", d)
    MQ.Q.maybe_report()
    C("…only one at a time", sum(1 for x in MQ.Q.q if x.kind == "events_lost") == 1)
    e = MQ.Q.take()
    MQ.Q.sent(e)
    MQ.Q.result(e, 0x87)
    C("a refused events_lost puts its counts back (reported later, not lost twice)",
      sum(MQ.Q.pending.values()) == len(MQ.REASONS) + 1 and MQ.Q.pending["rejected"] == 1)
    MQ.Q.on_connect()
    MQ.Q.maybe_report()
    e = MQ.Q.take()
    eid = e.eid
    MQ.Q.sent(e)
    MQ.Q.result(e, -1)
    e = MQ.Q.take()
    C("an events_lost whose connection fell is retried with the same eid", e.kind == "events_lost" and e.eid == eid)
    MQ.Q.sent(e)
    MQ.Q.result(e, 0)
    C("…and once acknowledged its counts are gone", not MQ.Q.pending)
    C("the 24 h window keeps every loss for Settings / alerts.mqtt", sum(MQ.Q.lost_24h().values())
      == len(MQ.REASONS) + 1)
    MQ.Q.window[0] = (time.time() - 90000,) + MQ.Q.window[0][1:]
    C("…and forgets what is older than 24 h", sum(MQ.Q.lost_24h().values()) == len(MQ.REASONS) - 1)

    # oprirea curată: ce a rămas = `shutdown`, salvat pentru următorul boot al aceluiaşi id
    q_reset(events=all_kinds_on())
    MQ.Q.bind(DEST_A, "open")
    for i in range(3):
        email_alerts.notify_signing_locked(i)
        email_alerts._last_sent.clear()
    fly = MQ.Q.take()
    MQ.Q.sent(fly)
    MQ.Q.shutdown()
    MQ.Q.result(fly, -1)
    C("clean stop: queued + in flight are `shutdown`; a late callback is ignored",
      MQ.Q.pending["shutdown"] == 3 and not MQ.Q.q and MQ.Q.mode == "stopped")
    await MQ.save_losses("a" * 26)
    MQ.Q.reset()
    await MQ.load_losses("b" * 26)
    C("saved losses of another deployment id are discarded (a copy starts clean)", not MQ.Q.pending
      and await db.get_setting(MQ.K_LOST) is None)
    MQ.Q.pending["shutdown"] = 3
    MQ.Q.pending_since = 1795862400
    await MQ.save_losses("a" * 26)
    MQ.Q.reset()
    await MQ.load_losses("a" * 26)
    C("…and read once for the same id, then removed", MQ.Q.pending["shutdown"] == 3
      and MQ.Q.pending_since == 1795862400 and await db.get_setting(MQ.K_LOST) is None)
    MQ.Q.reset()


class _FakeClient:
    def __init__(self):
        self.pubs = []
        self.mid = 0

    def publish(self, t, payload, qos=1, retain=False, properties=None):
        self.mid += 1
        self.pubs.append({"topic": t, "payload": payload, "mid": self.mid,
                          "expiry": getattr(properties, "MessageExpiryInterval", None)})
        return types.SimpleNamespace(rc=0, mid=self.mid)


async def slot_tests():
    print("── phase 3: the reserved snapshot slot is never starved by events (§8.3, Receive Maximum 1 and 2)")
    loop = asyncio.get_running_loop()
    real_build, inc0 = ME.build, dict(ME.INC)
    n = [0]

    def fake_build(src, inc, seq, sup, t, limit, now=None, wall=None):
        n[0] += 1
        pay = b'{"snap":%d}' % n[0]
        return ME.Built(payload=pay, size=len(pay), digest="d%d" % n[0], families={}, conditions=0, unknown=0,
                        truncated=False)
    ME.build = fake_build
    ME.INC.update(inc="0123456789abcdef", seq=0)
    real_rate = MQ.SEND_PER_S
    MQ.SEND_PER_S = 1000.0
    try:
        for cap in (1, 2):
            q_reset(events=all_kinds_on())
            lk = mqttlink.Link()
            fc = _FakeClient()
            route = mqttlink.Route(rev=1, enabled=True, source="stored", url="mqtts://a.test", host="a.test", port=8883,
                                   username="u", password_encrypted=None, ca_pem="", prefix="evershell", name="",
                                   collision_rev=None)
            conn = mqttlink._Conn(gen=1, client=fc, route=route, mqtt_id="a" * 26, connack=loop.create_future(),
                                  closed=loop.create_future(), ready=True, cap=cap)
            conn.ev_tokens = 1000.0
            lk._conn = conn
            MQ.Q.bind(("a.test", 8883, "evershell", "a" * 26), "open")
            for i in range(80):
                MQ.Q._push(MQ.Entry(kind="lockout", eid=MQ.ulid(), severity="warning", created=time.monotonic(),
                                    dest_gen=MQ.Q.dest_gen, args={"fails": i}, size=300))
            lk._snapshot_tick(conn, force=True)        # după CONNACK: snapshot-ul întâi
            lk._events_tick(conn)
            first = [p["topic"].rsplit("/", 1)[1] for p in fc.pubs]

            async def ack_all():
                for mid in sorted(conn.inflight):
                    fut, _k, _t0 = conn.inflight.pop(mid)
                    fut.set_result(0)
                await asyncio.sleep(0)
            snaps_ = 0
            max_ev = 0
            late = []
            for step in range(40):
                await ack_all()
                if step % 4 == 0:
                    lk.snap["pub_at"] = time.monotonic() - 100     # heartbeat datorat
                before = len(fc.pubs)
                lk._snapshot_tick(conn)
                lk._events_tick(conn)
                new = fc.pubs[before:]
                sn = [i for i, p in enumerate(new) if p["topic"].endswith("/snapshot")]
                if step % 4 == 0 and not sn:
                    late.append(step)
                snaps_ += len(sn)
                max_ev = max(max_ev, sum(1 for v in conn.inflight.values() if v[1] == "event"))
            C("RM %d: after CONNACK the snapshot goes first" % cap, first[0] == "snapshot", first[:3])
            C("RM %d: events use at most RM − 1 slots (RM 1: the one slot only when free)" % cap,
              max_ev <= max(1, cap - 1), max_ev)
            C("RM %d: a due snapshot is published in the round it is due, during the storm" % cap,
              not late and snaps_ >= 10, (late[:5], snaps_))
            n_ev = sum(1 for p in fc.pubs if "/events/" in p["topic"])
            C("RM %d: events keep flowing too" % cap, n_ev >= 25, n_ev)
            # slotul ocupat de un eveniment, snapshot-ul datorat: după PUBACK, locul e al snapshot-ului
            await ack_all()
            lk.snap["pub_at"] = time.monotonic()
            lk._snapshot_tick(conn)
            lk._events_tick(conn)
            busy = sum(1 for v in conn.inflight.values() if v[1] == "event")
            lk.snap["pub_at"] = time.monotonic() - 100
            before = len(fc.pubs)
            lk._snapshot_tick(conn)
            if cap == 1:
                C("RM 1: with the slot busy a due snapshot waits (snap_wants), nothing else is sent",
                  busy == 1 and conn.snap_wants and len(fc.pubs) == before, (busy, conn.snap_wants))
                await ack_all()
                lk._events_tick(conn)                  # chiar dacă calea evenimentelor rulează prima
                C("RM 1: the freed slot is not taken by an event while the snapshot is due",
                  len(fc.pubs) == before, [p["topic"] for p in fc.pubs[before:]])
                lk._snapshot_tick(conn)
                C("RM 1: …it goes to the snapshot", fc.pubs[-1]["topic"].endswith("/snapshot"))
            else:
                C("RM 2: one event in flight, the reserved slot still takes the due snapshot at once",
                  busy == 1 and fc.pubs[-1]["topic"].endswith("/snapshot") and len(fc.pubs) == before + 1,
                  (busy, [p["topic"] for p in fc.pubs[before:]]))
                lk._events_tick(conn)
                C("RM 2: no second event while the snapshot holds the other slot",
                  len(fc.pubs) == before + 1, [p["topic"] for p in fc.pubs[before:]])
            exps = [p["expiry"] for p in fc.pubs if "/events/" in p["topic"]]
            C("RM %d: every event carries Message Expiry = the remaining TTL (≤ 86 400 s)" % cap,
              exps and all(isinstance(x, int) and 86000 < x <= 86400 for x in exps), exps[:3])
            eids = [json.loads(p["payload"])["eid"] for p in fc.pubs if "/events/" in p["topic"]]
            C("RM %d: every eid sent once (all acknowledged)" % cap, len(eids) == len(set(eids)))
            lk._conn = None
    finally:
        ME.build = real_build
        ME.INC.clear()
        ME.INC.update(inc0)
        MQ.SEND_PER_S = real_rate
        MQ.Q.reset()


async def peer_phase3_tests(owner):
    print("── phase 3 against the scripted peer: events on the wire, eid across a reconnect, sentinels")
    real_gai, real_pol, real_link = mqttlink._getaddrinfo, mqttlink.address_refused, mqttlink.LINK
    saved = dict(ME.PROVIDERS_FN)
    mqttlink._getaddrinfo = _fake_gai
    mqttlink.address_refused = _policy(real_pol)
    mqttlink.CONNECT_DEADLINE = 3.0
    pd = await mqtt_peer.Peer(dns="d.test").start()
    pe = await mqtt_peer.Peer(dns="e.test").start()
    PMAP["d.test"] = PMAP["e.test"] = ["127.0.0.1"]
    lk = None
    logbuf = io.StringIO()
    h = logging.StreamHandler(logbuf)
    # jurnalul gateway-ului (nu DEBUG-ul aiosqlite: acela arată scrierea legitimă în istoricul din aplicaţie)
    logging.getLogger("webterm").addHandler(h)
    try:
        await restart()
        await db.execute("DELETE FROM mqtt_broker")
        await db.execute("DELETE FROM mqtt_handoff")
        snapshot_providers()
        for fam in ME.FAMILIES:
            await ME.refresh(fam)
        q_reset()
        r = await owner.post("/api/settings/mqtt", json=body(rev=0, enabled=True, url="mqtts://d.test:%d" % pd.port,
                                                             ca_pem=pd.ca_pem, password=SENTINEL))
        C("route D saved", r.status_code == 200, r.text[:200])
        rev = r.json()["rev"]
        held = {"on": True}
        pd.script.connack_props = mqtt_peer.props(receive_max=1)
        pd.script.puback = lambda pub: None if ("/events/" in pub["topic"] and held["on"]) else 0
        lk = await start_link()
        ok = await until(lambda: snaps(pd))
        C("connected to D (status, snapshot)", ok)
        email_alerts._last_sent.clear()
        email_alerts.notify_host_key_changed(S_HOST, "pinned: x\n" + S_DETAIL, host_id=12, fingerprint=FP)
        email_alerts.notify_new_login(S_IP, S_UA, S_EMAIL, user_id=7)
        email_alerts.notify_replay_created(S_TITLE, S_LABEL, 24, True, S_IP, S_EMAIL, user_id=7)
        evs = lambda p: [x for x in p.publishes if "/events/" in x["topic"]]   # noqa: E731
        ok = await until(lambda: len(evs(pd)) >= 1)
        first = evs(pd)[0] if ok else {}
        mqtt_id = await db.get_setting(mqtthold.K_ID)
        C("an event reaches the wire on <prefix>/<id>/events/<kind>, QoS 1, not retained",
          ok and first["topic"] == "evershell/%s/events/host_key_changed" % mqtt_id and first["qos"] == 1
          and not first["retain"], first.get("topic"))
        C("…with Message Expiry (property 0x02) at most 86 400 s", ok and first["props"][:1] == b"\x02"
          and 86000 < int.from_bytes(first["props"][1:5], "big") <= 86400, first.get("props"))
        eid1 = json.loads(first["payload"])["eid"] if ok else ""
        await asyncio.sleep(0.3)
        C("…and the next one waits: one event in flight under the broker's Receive Maximum 1",
          len(evs(pd)) == 1 and lk.status()["events"]["inflight"] == 1, (len(evs(pd)), lk.status()["events"]))
        # conexiunea cade fără PUBACK: evenimentul se retrimite cu ACELAŞI eid pe generaţia nouă
        gen0 = lk.status()["generation"]
        for w in list(pd.writers):
            w.close()
        held["on"] = False
        ok = await until(lambda: lk.status()["generation"] > gen0 and len(evs(pd)) >= 4, timeout=10)
        eids = [json.loads(x["payload"])["eid"] for x in evs(pd)]
        C("after a reconnect the unacknowledged event is re-sent with the same eid (one retry owner)",
          ok and eids[0] == eid1 and eids.count(eid1) == 2, eids)
        C("…then the rest, in order; nothing duplicated beyond the retry", ok and len(set(eids)) == 3, eids)
        d_events = [json.loads(x["payload"]) for x in evs(pd)]
        C("privacy defaults on the wire: no email, no client IP, the host name kept",
          all(d["fields"].get("email", "") == "" and d["fields"].get("ip", "") == "" for d in d_events)
          and d_events[0]["fields"]["host"] == S_HOST, [d["fields"] for d in d_events])
        st_names = [s.get("name") for s in pd.statuses() if s.get("status") == "online"]
        C("status name = the PUBLIC_URL host while names are on", st_names and st_names[-1] == "localhost", st_names)

        # o mutare de destinaţie: coada se aruncă, nimic din D nu ajunge la E
        n_d = len(evs(pd))
        held["on"] = True
        email_alerts.notify_signing_locked(5)
        await until(lambda: len(evs(pd)) > n_d)
        email_alerts._last_sent.clear()
        email_alerts.notify_signing_locked(6)     # în coadă în spatele celui în zbor (RM 1)
        await asyncio.sleep(0.2)
        r = await owner.post("/api/settings/mqtt", json=body(rev=rev, enabled=True, url="mqtts://e.test:%d" % pe.port,
                                                             ca_pem=pe.ca_pem, password=SENTINEL))
        C("route moved to E (a handoff)", r.status_code == 200, r.text[:200])
        ok = await until(lambda: snaps(pe), timeout=12)
        await asyncio.sleep(0.5)
        e_behind = [json.loads(x["payload"])["fields"].get("behind") for x in evs(pe)]
        C("a destination move: nothing captured for D is sent to E", ok and 6 not in e_behind and 5 not in e_behind,
          e_behind)
        C("…counted route_changed and reported to E as one events_lost after its connect",
          any(json.loads(x["payload"])["kind"] == "events_lost"
              and json.loads(x["payload"])["fields"]["reasons"].get("route_changed", 0) >= 1 for x in evs(pe)),
          [json.loads(x["payload"])["fields"] for x in evs(pe)])
        # comutatoarele noi se aplică la reconectare şi la ce e în coadă
        await db.set_setting("mqtt_meta", json.dumps({"names": False, "emails": True, "ips": True}))
        if lk._conn is not None:
            await lk._clean_disconnect(lk._conn, "shutdown")
        await until(lambda: len([s for s in pe.statuses() if s.get("status") == "online"]) >= 2, timeout=10)
        email_alerts._last_sent.clear()
        email_alerts.notify_host_unlocked(S_HOST, S_IP, S_EMAIL, host_id=12, user_id=7)   # implicit oprit
        email_alerts.notify_host_key_changed(S_HOST, S_DETAIL, host_id=12, fingerprint=FP)
        email_alerts.notify_new_login(S_IP, S_UA, S_EMAIL, user_id=7)
        ok = await until(lambda: sum(1 for x in evs(pe) if json.loads(x["payload"])["kind"] == "new_login") >= 1)
        de = {json.loads(x["payload"])["kind"]: json.loads(x["payload"]) for x in evs(pe)}
        C("switches changed: names off (no host, no link, no status name); emails and IPs on",
          ok and de["host_key_changed"]["fields"]["host"] == "" and de["host_key_changed"]["link"] == ""
          and de["new_login"]["fields"]["email"] == S_EMAIL and de["new_login"]["fields"]["ip"] == S_IP
          and [s.get("name") for s in pe.statuses() if s.get("status") == "online"][-1] == ""
          and "host_unlocked" not in de, (de.get("host_key_changed"), de.get("new_login")))
        await db.execute("DELETE FROM app_settings WHERE key='mqtt_meta'")
        bad = [(x["topic"], why) for p_ in (pd, pe) for x in p_.publishes
               for why in [K.validate(x["topic"], x["payload"].decode(), prefix="evershell", src=mqtt_id)] if why]
        C("every message on the wire (status, snapshot, events) is schema-valid", not bad, bad[:3])
        await lk.stop()
        lk = None
        wire = b"".join(x["topic"].encode() + x["payload"] + x["props"] for p_ in (pd, pe) for x in p_.publishes)
        wills = b"".join(c["raw"].replace(SENTINEL.encode(), b"") for p_ in (pd, pe) for c in p_.connects)
        leaks = [s_ for s_ in ALWAYS_SECRET if s_.encode() in wire + wills]
        C("sentinels: no secret, title, label, detail, UA or error text in any published byte, Will or CONNECT",
          not leaks, leaks)
        status_json = json.dumps(mqttlink.LINK.status() if mqttlink.LINK else {}, default=str)
        logs = logbuf.getvalue()
        C("…nor in the link status (no email / IP either) or the log",
          not [s_ for s_ in ALWAYS_SECRET + (S_EMAIL, S_IP) if s_ in status_json]
          and not [s_ for s_ in ALWAYS_SECRET if s_ in logs],
          [s_ for s_ in ALWAYS_SECRET if s_ in logs][:3])
        rows = await db.fetchall("SELECT key, value FROM app_settings WHERE key LIKE 'mqtt%'")
        dbblob = json.dumps([dict(r_) for r_ in rows])
        C("…nor in the MQTT settings rows of the database", not [s_ for s_ in ALWAYS_SECRET + (S_EMAIL, S_IP)
                                                                 if s_ in dbblob])
    finally:
        logging.getLogger("webterm").removeHandler(h)
        if lk is not None:
            await lk.stop()
        mqttlink.LINK = real_link
        mqttlink._getaddrinfo, mqttlink.address_refused = real_gai, real_pol
        mqttlink.CONNECT_DEADLINE = 15.0
        for p_ in (pd, pe):
            await p_.stop()
        ME.PROVIDERS_FN.clear()
        ME.PROVIDERS_FN.update(saved)
        MQ.Q.reset()


async def health_events_tests():
    print("── phase 3: alerts.mqtt warns on event losses in 24 h (§11.5)")
    from app import syshealth
    q_reset()
    await db.execute("DELETE FROM mqtt_handoff")
    MQ.Q.lose("queue_full", 4)
    MQ.Q.lose("rate_limited", 1)
    st = mqttlink.LINK.status()
    C("the link status carries the queue (queued, lost_24h by reason)",
      st["events"]["lost_24h"] == {"queue_full": 4, "rate_limited": 1}, st["events"])
    real = mqttlink.LINK.status

    def fake():
        d = real()
        d.update(env_error="", connected=True, supervisor_ok=True, collision=False, status_refused=False, lineage_failed=False,
                 connect_stuck=False, cert_not_after=0, prev_stop_unclean=False, handoff_blocked="")
        d["snapshot"] = dict(d["snapshot"], refused=False, broker_limit=False)
        return d
    real_route = mqttlink.load_route

    async def route():
        return mqttlink.Route(rev=1, enabled=True, source="stored", url="mqtts://x", host="x", port=8883, username="",
                              password_encrypted=None, ca_pem="", prefix="evershell", name="", collision_rev=None)
    mqttlink.LINK.status, mqttlink.load_route = fake, route
    held0 = dict(mqtthold.STATE)
    mqtthold.STATE.update(held=False, derived=True, unlink_failed=False)
    try:
        res = await syshealth.c_mqtt()
    finally:
        mqttlink.LINK.status, mqttlink.load_route = real, real_route
        mqtthold.STATE.clear()
        mqtthold.STATE.update(held0)
    C("alerts.mqtt: warning mqtt_events_lost with the count and the reasons (enums only)",
      res is not None and res.severity == "warning" and res.key == "mqtt_events_lost"
      and res.params == {"count": 5, "reasons": "queue_full, rate_limited"}, res and (res.severity, res.key, res.params))
    MQ.Q.reset()


async def review3_tests(owner):
    print("── phase 3 review: Owner-level grants, bind, report eviction, health order, name fallback, kinds, UA")
    got = []
    real = MQ.capture

    def spy(kind, key, severity, args=None):
        got.append((kind, key, severity, (args or {}).get("what_key")))
        return real(kind, key, severity, args)
    MQ.capture = spy
    try:
        q_reset()
        r = await owner.post("/api/users", json={"email": "own2@x.co", "password": "parolabuna1x",
                                                 "current_password": U.OWNER_PW, "role": "owner",
                                                 "scope_kind": "all", "scope_value": ""})
        C("create_user with the Owner role → 200", r.status_code == 200, r.text[:200])
        C("…emits owner_granted, critical (not account_created)", ("admin_change", "security_change", "critical",
                                                                   "owner_granted") in got
          and not any(g[3] == "account_created" for g in got), got)
        got.clear()
        r = await owner.post("/api/users", json={"email": "view2@x.co", "password": "parolabuna1x",
                                                 "current_password": U.OWNER_PW, "role": "viewer",
                                                 "scope_kind": "all", "scope_value": ""})
        C("create_user with a non-Owner role stays account_created, warning",
          ("admin_change", "security_change", "warning", "account_created") in got, got)
        uid = (await db.fetchone("SELECT id FROM users WHERE email='view2@x.co'"))["id"]
        rid = await db.execute("INSERT INTO roles(key, name, description, perms, builtin, created, updated) "
                               "VALUES(NULL,'Ops3','',?,0,?,?)", json.dumps(["host.view"]), time.time(), time.time())
        await db.execute("INSERT INTO role_bindings(user_id, role_id, scope_kind, scope_value, source, created) "
                         "VALUES(?,?,'all','','manual',?)", uid, rid, time.time())
        from app import authz
        authz.bump_epoch()
        got.clear()
        r = await owner.patch("/api/roles/%d" % rid, json={"name": "Ops3", "perms": ["host.view", "history.clear"],
                                                          "current_password": U.OWNER_PW})
        C("edit_role adding an Owner-only permission to a held role → 200", r.status_code == 200, r.text[:200])
        C("…emits ONE owner_granted, critical (not role_changed)",
          [g for g in got if g[0] == "admin_change"] == [("admin_change", "security_change", "critical",
                                                          "owner_granted")], got)
        got.clear()
        r = await owner.patch("/api/roles/%d" % rid, json={"name": "Ops3b", "perms": ["host.view", "history.clear"],
                                                          "current_password": U.OWNER_PW})
        C("…a later edit of an already Owner-level role is role_changed",
          [g[3] for g in got if g[0] == "admin_change"] == ["role_changed"], got)
        uid2 = await U.add_user("bind3@x.co")
        got.clear()
        r = await owner.post("/api/users/%d/bindings" % uid2, json={"role": "owner", "scope_kind": "all", "scope_value": "",
                                                                   "current_password": U.OWNER_PW})
        C("add_binding of the Owner role → owner_granted, critical", r.status_code == 200 and
          ("admin_change", "security_change", "critical", "owner_granted") in got, (r.status_code, got))
    finally:
        MQ.capture = real
    for kind, sev in [(k, v[1]) for k, v in K.EVENT_FIELDS.items() if k not in ("test", "events_lost")]:
        if kind in ("admin_change", "account_change"):
            wk = "owner_granted" if kind == "admin_change" else "password_changed"
            ok = MQ.dispatch(kind, "security_change", sev, wk)[1] == sev
        else:
            tuples = [t_ for t_, v in MQ._FIXED.items() if v == kind]
            ok = tuples and all(MQ.dispatch(*t_)[1] == sev for t_ in tuples)
        C("dispatch severity of %s equals the contract's (%s)" % (kind, sev), ok)

    # L1: o identitate care se naşte pe ALTĂ destinaţie e o mutare
    q_reset(events=all_kinds_on())
    MQ.Q.bind(("a.test", 8883, "evershell", ""), "open")
    email_alerts.notify_signing_locked(1)
    MQ.Q.bind(("b.test", 8883, "evershell", "a" * 26), "open")
    C("L1: id appearing on another host/port/prefix = a move (route_changed)", not MQ.Q.q
      and MQ.Q.pending["route_changed"] == 1)
    # L2: coada plină nu evacuează raportul din cap
    q_reset(events=all_kinds_on())
    MQ.Q.bind(DEST_A, "open")
    real_max = MQ.QUEUE_MAX
    MQ.QUEUE_MAX = 3
    try:
        for i in range(3):
            MQ.Q._push(MQ.Entry(kind="lockout", eid=MQ.ulid(), severity="warning", created=time.monotonic(),
                                dest_gen=MQ.Q.dest_gen, args={"fails": i}, size=300))
        MQ.Q.lose("rate_limited")
        MQ.Q.on_connect()
        MQ.Q.maybe_report()
        head = MQ.Q.q[0]
        MQ.Q._push(MQ.Entry(kind="lockout", eid=MQ.ulid(), severity="warning", created=time.monotonic(),
                            dest_gen=MQ.Q.dest_gen, args={"fails": 9}, size=300))
    finally:
        MQ.QUEUE_MAX = real_max
    C("L2: full queue → events_lost stays at the head; the oldest ordinary entries go",
      MQ.Q.q[0] is head and head.kind == "events_lost" and len(MQ.Q.q) == 3
      and [e.args.get("fails") for e in list(MQ.Q.q)[1:]] == [2, 9], [e.kind for e in MQ.Q.q])
    # L4: un nume cu formă de secret → evenimentul pleacă fără nume
    q_reset(events=all_kinds_on())
    email_alerts.notify_host_key_changed("x://u:" + S_CRED + "@h", "d", host_id=12, fingerprint=FP)
    e = MQ.Q.q[0]
    n0 = MQ.COUNTERS["field_rejected"]
    pay, _why = MQ.render(e, "a" * 26)
    d = json.loads(pay) if pay else {}
    C("L4: a scrub hit on a host name sends the critical event with the name blanked (counted)",
      pay is not None and S_CRED.encode() not in pay and d["fields"]["host"] == "" and d["fields"]["fingerprint"] == FP
      and d["title"] == "The SSH host key of host 12 changed" and MQ.COUNTERS["field_rejected"] == n0 + 1, d)
    # L6: mqtt_kinds ilizibil → niciun tip de eveniment, avertisment
    await db.set_setting("mqtt_kinds", "[not a dict")
    await ME.load_switches()
    C("L6: unreadable mqtt_kinds → every event kind off (events_lost still on)",
      ME.SWITCHES["kinds_unreadable"] and not any(MQ.kind_on(k) for k in MQ.EVENTS if k != "events_lost")
      and MQ.kind_on("events_lost"))
    await db.execute("DELETE FROM app_settings WHERE key='mqtt_kinds'")
    await ME.load_switches()
    C("…readable again → the defaults", not ME.SWITCHES["kinds_unreadable"] and MQ.kind_on("new_login")
      and not MQ.kind_on("replay_opened"))
    # L7: „CrOS" ca token
    C("L7: a Microsoft UA is not ChromeOS", MQ.ua_class("Microsoft Office/16.0 (Macintosh; Mac OS X 10_15_7)")[1]
      == "macos" and MQ.ua_class("Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) Chrome/120.0 Safari/537.36")
      == ("chrome", "chromeos"))
    MQ.Q.reset()


async def health_order_tests():
    print("── phase 3 review L3/L6: alerts.mqtt order; `disabled` is not a health problem")
    from app import syshealth
    await db.execute("DELETE FROM mqtt_handoff")
    real, real_route = mqttlink.LINK.status, mqttlink.load_route
    extra = {}

    def fake():
        d = real()
        d.update(env_error="", connected=True, supervisor_ok=True, collision=False, status_refused=False,
                 lineage_failed=False, connect_stuck=False, cert_not_after=0, prev_stop_unclean=False,
                 handoff_blocked="")
        d["snapshot"] = dict(d["snapshot"], refused=False, broker_limit=False)
        d.update(extra)
        return d

    async def route():
        return mqttlink.Route(rev=1, enabled=True, source="stored", url="mqtts://x", host="x", port=8883, username="",
                              password_encrypted=None, ca_pem="", prefix="evershell", name="", collision_rev=None)
    mqttlink.LINK.status, mqttlink.load_route = fake, route
    held0 = dict(mqtthold.STATE)
    mqtthold.STATE.update(held=False, derived=True, unlink_failed=False)
    out = {}
    try:
        q_reset()
        MQ.Q.lose("disabled", 3)
        out["disabled"] = await syshealth.c_mqtt()
        MQ.Q.lose("queue_full", 1)
        extra.update(prev_stop_unclean=True)
        out["unclean"] = await syshealth.c_mqtt()
        extra.update(prev_stop_unclean=False, cert_not_after=time.time() + 86400 * 3)
        out["cert"] = await syshealth.c_mqtt()
        extra.update(cert_not_after=0)
        ME.SWITCHES["kinds_unreadable"] = True
        out["kinds"] = await syshealth.c_mqtt()
        ME.SWITCHES["kinds_unreadable"] = False
        out["lost"] = await syshealth.c_mqtt()
    finally:
        mqttlink.LINK.status, mqttlink.load_route = real, real_route
        mqtthold.STATE.clear()
        mqtthold.STATE.update(held0)
        MQ.Q.reset()
    keys = {k: (v.key if v else None) for k, v in out.items()}
    C("only `disabled` losses → no warning (ok)", keys["disabled"] == "mqtt_ok", keys)
    C("event losses do not mask the unclean stop or an expiring broker certificate",
      keys["unclean"] == "mqtt_unclean_stop" and keys["cert"] == "mqtt_cert_expiring", keys)
    C("unreadable kinds warn (mqtt_kinds_unreadable) before the losses", keys["kinds"] == "mqtt_kinds_unreadable", keys)
    C("…and the losses warn last, without `disabled` in the reasons", keys["lost"] == "mqtt_events_lost"
      and out["lost"].params == {"count": 1, "reasons": "queue_full"}, out["lost"] and out["lost"].params)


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
    await walk_tests()
    await fixture_event_tests()
    await sentinel_tests()
    await queue_tests()
    await slot_tests()
    await peer_phase3_tests(owner)
    await health_events_tests()
    await review3_tests(owner)
    await health_order_tests()
    C("sentinel: the broker password is in no log line", SENTINEL not in logbuf.getvalue(),
      [ln[:300] for ln in logbuf.getvalue().splitlines() if SENTINEL in ln][:3])
    await mqtthold.WRITER.close()
    await db.close()


def main():
    asyncio.run(amain())
    sys.exit(0 if C.summary() else 1)


if __name__ == "__main__":
    main()
