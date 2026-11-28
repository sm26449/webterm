"""Event publishing over MQTT — the restore hold and the Settings routes (3.9, phase 1 of
docs/design/EVENT-PUBLISHING.md §18; §11.4, §12). Later phases add mapping, coverage, snapshot and
queue sections to this suite.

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

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
os.environ["WEBTERM_PUBLIC_URL"] = "http://localhost:8000"
import rbac_util as U  # noqa: E402  (pune WEBTERM_DATA_DIR / PUBLIC_URL înainte de app)

from app import backup, bootkeys, config, db, mqtthold, mqttlink  # noqa: E402

C = U.Checker()
SENTINEL = "SENTINEL-MQTT-PW-41c7"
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
    C("sentinel: the broker password is in no log line", SENTINEL not in logbuf.getvalue())
    await mqtthold.WRITER.close()
    await db.close()


def main():
    asyncio.run(amain())
    sys.exit(0 if C.summary() else 1)


if __name__ == "__main__":
    main()
