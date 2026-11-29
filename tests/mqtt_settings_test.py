"""Event publishing over MQTT, phase 4 (3.9, docs/design/EVENT-PUBLISHING.md §18 item 4): what the
Settings card saves, the bundled broker's managed source, and `app.admin mqtt-provision`.

Verifică:
- comutatoarele (per familie / tip de eveniment, metadate): salvate cu re-auth, validate, aplicate
  IMEDIAT (`mqttevents.load_switches` din ruta de salvare: evenimentele din coadă, snapshot-ul şi
  statusul următor le folosesc fără restart), salvate şi cu o retragere în aşteptare, fără să creeze
  un rând de rută (env-ul rămâne valabil); un `mqtt_kinds` ilizibil e arătat şi reparat de o salvare;
- sursa gestionată (§11.1): oferită doar cu fişierele prezente şi valide, NICIO copie a valorilor în
  DB, id-ul de deployment luat din fişiere, parola recitită la fiecare conectare (o rotaţie schimbă
  credenţialul folosit şi după activare), `managed_missing` / `managed_moved` fără conexiune şi
  critice în alerts.mqtt, resalvarea unei surse mutate doar de Owner, cu predarea `failed /
  no_credentials`; o mutare de pe sursa gestionată îngheaţă valorile fişierelor în rândul predării;
- `edit_role` → `owner_granted` cu parametri tipaţi (fără text englezesc în mesajul din aplicaţie);
- `mqtt-provision`: fişierul Dynamic Security (default deny, fiecare cont legat de client id, ACL-urile
  exacte, hash-uri PBKDF2-SHA512 care se verifică), drepturile fişierelor, certificatele acceptate de
  `mqttlink.tls_context` (cu SNI pe nume), o singură provizionare, --rotate, --renew-cert,
  --mqtt-reprovision doar cu --mqtt-revoke-id = id-ul revocat, nicio parolă în ieşire.
"""
import asyncio
import base64
import contextlib
import hashlib
import io
import json
import os
import shutil
import socket
import ssl
import stat
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
os.environ["WEBTERM_PUBLIC_URL"] = "http://localhost:8000"
import rbac_util as U  # noqa: E402

from cryptography import x509  # noqa: E402

from app import db, mqttevents, mqtthold, mqttlink, mqttprovision, mqttqueue, security, syshealth  # noqa: E402

C = U.Checker()
SCRATCH = tempfile.mkdtemp(prefix="wt-mqtt-settings-")


def body(**kw):
    base = {"rev": 0, "enabled": False, "url": "", "username": "", "password": "", "prefix": "evershell",
            "name": "", "current_password": U.OWNER_PW}
    base.update(kw)
    return base


async def get(c):
    r = await c.get("/api/settings/mqtt")
    assert r.status_code == 200, r.text
    return r.json()


async def swrev():
    return int(await db.get_setting("mqtt_switches_rev") or 0)


async def reset_route():
    await db.execute("DELETE FROM mqtt_broker")
    await db.execute("DELETE FROM mqtt_handoff")
    await db.execute("DELETE FROM app_settings WHERE key IN ('mqtt_kinds','mqtt_meta','mqtt_id','mqtt_binding','mqtt_lineage','mqtt_switches_rev')")
    await mqttevents.load_switches()


# ── switches ─────────────────────────────────────────────────────────────────

async def switch_tests(owner, admin):
    print("── switches: validated, re-authenticated, applied at once")
    await reset_route()
    g = await get(owner)
    sw = g["switches"]
    fams = [x["kind"] for x in sw["catalog"]["families"]]
    evs = {x["kind"]: x["default"] for x in sw["catalog"]["events"]}
    C("GET: the catalogue lists every snapshot family and every switchable event kind",
      fams == list(mqttevents.FAMILIES) and set(evs) == {k for k, s in mqttqueue.EVENTS.items() if s.default is not None},
      (fams, sorted(evs)))
    C("…with the §6.2 defaults (replay_opened off, new_login on) and the metadata defaults",
      evs.get("replay_opened") is False and evs.get("new_login") is True
      and sw["meta"] == {"names": True, "emails": False, "ips": False}, (evs, sw["meta"]))
    r = await owner.post("/api/settings/mqtt", json={"switches_only": True, "switches_rev": await swrev(), "kinds": {"nope": True},
                                                    "current_password": U.OWNER_PW})
    C("an unknown switch → 400 mqttSwitchInvalid", r.status_code == 400 and U.code(r) == "settings.mqttSwitchInvalid",
      (r.status_code, U.code(r)))
    r = await owner.post("/api/settings/mqtt", json={"switches_only": True, "switches_rev": await swrev(), "kinds": {"backup": "no"},
                                                    "current_password": U.OWNER_PW})
    C("a non-boolean switch → 400", r.status_code == 400, r.status_code)
    r = await admin.post("/api/settings/mqtt", json={"switches_only": True, "switches_rev": await swrev(), "kinds": {"backup": False},
                                                    "current_password": "gresit"})
    C("a switch change needs re-auth (wrong password → 401)", r.status_code == 401, r.status_code)
    C("…and changed nothing", mqttevents.SWITCHES["families"] == {})
    st_before = mqttlink.LINK._status_name(mqttlink.Route(rev=1, enabled=True, source="stored", url="", host="h",
                                                          port=8883, username="", password_encrypted=None, ca_pem="",
                                                          prefix="evershell", name="wt-name", collision_rev=None))
    r = await admin.post("/api/settings/mqtt", json={
        "switches_only": True, "switches_rev": await swrev(), "kinds": {"backup": False, "new_login": False, "replay_opened": True},
        "meta": {"emails": True, "names": False}, "current_password": "parolabuna1"})
    C("an Admin saves switches (settings.manage + re-auth)", r.status_code == 200, r.text[:200])
    C("…applied AT ONCE: families, event kinds and metadata in mqttevents.SWITCHES (no restart)",
      mqttevents.SWITCHES["families"] == {"backup": False} and mqttevents.SWITCHES["events"].get("new_login") is False
      and mqttevents.SWITCHES["emails"] is True and mqttevents.SWITCHES["names"] is False, mqttevents.SWITCHES)
    C("…so queued events render under them (kind_on reads the new values)",
      not mqttqueue.kind_on("new_login") and mqttqueue.kind_on("replay_opened"))
    st_after = mqttlink.LINK._status_name(mqttlink.Route(rev=1, enabled=True, source="stored", url="", host="h",
                                                         port=8883, username="", password_encrypted=None, ca_pem="",
                                                         prefix="evershell", name="wt-name", collision_rev=None))
    C("…and the next status (names off → no name)", st_before == "wt-name" and st_after == "", (st_before, st_after))
    C("…without creating a route row (an env route stays in force)",
      await db.fetchone("SELECT 1 FROM mqtt_broker") is None)
    stored = json.loads(await db.get_setting("mqtt_kinds"))
    C("stored as deviations from the defaults only", stored == {"backup": False, "new_login": False,
                                                              "replay_opened": True}, stored)
    g = r.json()
    C("GET reflects them", g["switches"]["kinds"]["backup"] is False and g["switches"]["kinds"]["host_offline"] is True
      and g["switches"]["meta"] == {"names": False, "emails": True, "ips": False}, g["switches"])
    r = await owner.post("/api/settings/mqtt", json={"switches_only": True, "switches_rev": await swrev(), "kinds": {"backup": False},
                                                    "current_password": ""})
    C("an unchanged switch save needs no re-auth", r.status_code == 200, r.status_code)
    rows = await db.fetchall("SELECT detail FROM audit_log WHERE path='/api/settings/mqtt' AND detail LIKE 'mqtt:%'")
    C("audited with each changed switch and its direction", any("backup on → off" in (x["detail"] or "")
                                                                 and "emails off → on" in (x["detail"] or "")
                                                                 for x in rows), [x["detail"] for x in rows][-3:])
    # ilizibil → arătat ca atare şi reparat de o salvare
    await db.set_setting("mqtt_kinds", "{not json")
    await mqttevents.load_switches()
    g = await get(owner)
    C("an unreadable mqtt_kinds is shown (every event kind off, fail closed)", g["switches"]["kinds_unreadable"]
      and g["switches"]["kinds"]["new_login"] is False, g["switches"])
    r = await owner.post("/api/settings/mqtt", json={"switches_only": True, "switches_rev": await swrev(), "kinds": {"backup": True},
                                                    "current_password": U.OWNER_PW})
    C("…and a save repairs it", r.status_code == 200 and not r.json()["switches"]["kinds_unreadable"]
      and not mqttevents.SWITCHES["kinds_unreadable"], r.text[:200])
    # salvate şi cu o retragere în aşteptare (§11.3: „switches still save")
    await db.execute("INSERT INTO mqtt_handoff(op_id, mqtt_id, from_rev, to_rev, old_url, old_prefix, state, code, "
                     "created_at) VALUES(?,?,1,2,'mqtts://old.example.org','evershell','pending','',?)",
                     "f" * 32, "a" * 26, time.time())
    r = await owner.post("/api/settings/mqtt", json={"switches_only": True, "switches_rev": await swrev(), "meta": {"ips": True},
                                                    "current_password": U.OWNER_PW})
    C("switches save while a retirement is pending (no mqttBusy)", r.status_code == 200 and mqttevents.SWITCHES["ips"],
      (r.status_code, U.code(r)))
    r = await owner.post("/api/settings/mqtt", json=body(url="mqtts://new.example.org"))
    C("…while a route save is still refused (mqttBusy)", r.status_code == 409 and U.code(r) == "settings.mqttBusy",
      (r.status_code, U.code(r)))
    await db.execute("DELETE FROM mqtt_handoff")
    r = await owner.post("/api/settings/mqtt", json=body(url="mqtts://new.example.org", kinds={"cert": False}))
    C("review L3: a route save carrying switches → 400 mqttSwitchesSeparate, nothing stored",
      r.status_code == 400 and U.code(r) == "settings.mqttSwitchesSeparate"
      and mqttevents.SWITCHES["families"].get("cert") is None
      and await db.fetchone("SELECT 1 FROM mqtt_broker") is None, (r.status_code, U.code(r)))
    r = await owner.post("/api/settings/mqtt", json=body(url="mqtts://new.example.org", sneaky=True))
    C("review L3: an unknown top-level field → 400 mqttFieldUnknown, nothing stored",
      r.status_code == 400 and U.code(r) == "settings.mqttFieldUnknown"
      and await db.fetchone("SELECT 1 FROM mqtt_broker") is None, (r.status_code, U.code(r)))
    # review L2: comutatoarele au revizia lor; o salvare concurentă pierdută = 409, nimic scris
    rv = await swrev()
    r = await owner.post("/api/settings/mqtt", json={"switches_only": True, "switches_rev": rv - 1, "meta": {"ips": False},
                                                    "current_password": U.OWNER_PW})
    C("review L2: a stale switches revision → 409 mqttStale, nothing changed",
      r.status_code == 409 and U.code(r) == "settings.mqttStale" and mqttevents.SWITCHES["ips"] is True
      and await swrev() == rv, (r.status_code, U.code(r)))
    r = await owner.post("/api/settings/mqtt", json={"switches_only": True, "switches_rev": rv, "kinds": {"cert": False},
                                                    "current_password": U.OWNER_PW})
    C("…the current one saves and bumps it (GET shows it)", r.status_code == 200 and await swrev() == rv + 1
      and r.json()["switches"]["rev"] == rv + 1 and mqttevents.SWITCHES["families"].get("cert") is False, r.text[:200])
    rows = await db.fetchall("SELECT detail FROM audit_log WHERE path='/api/settings/mqtt' AND detail LIKE 'mqtt: switches%'")
    det = " | ".join(x["detail"] or "" for x in rows)
    C("review L1: the audit names each switch and its direction",
      "emails off → on" in det and "names on → off" in det and "ips off → on" in det and "cert on → off" in det, det[:400])
    # review L4: salvat dar neaplicat → 500 + fail closed în memorie
    real_load = mqttevents.load_switches

    async def broken():
        raise RuntimeError("db gone")
    mqttevents.load_switches = broken
    try:
        await db.execute("UPDATE app_settings SET value='{\"names\": true, \"emails\": true, \"ips\": true}' "
                         "WHERE key='mqtt_meta'")
        mqttevents.SWITCHES.update(names=True, emails=True, ips=True)
        r = await owner.post("/api/settings/mqtt", json={"switches_only": True, "switches_rev": await swrev(),
                                                        "kinds": {"cert": True}, "current_password": U.OWNER_PW})
        C("review L4: switches saved but not applied → 500 mqttSwitchesNotApplied",
          r.status_code == 500 and U.code(r) == "settings.mqttSwitchesNotApplied", (r.status_code, U.code(r)))
        C("…and in memory names, emails and IPs are OFF until a reload succeeds",
          not mqttevents.SWITCHES["names"] and not mqttevents.SWITCHES["emails"] and not mqttevents.SWITCHES["ips"])
    finally:
        mqttevents.load_switches = real_load
    await mqttevents.load_switches()
    C("…a successful reload puts the stored values back", mqttevents.SWITCHES["emails"] is True)
    held = dict(mqtthold.STATE)
    mqtthold.STATE["held"] = True
    try:
        r = await owner.post("/api/settings/mqtt", json={"switches_only": True, "switches_rev": await swrev(), "meta": {"ips": False},
                                                        "current_password": U.OWNER_PW})
        C("under the hold, switch saves are refused like every save (409 mqttHeld)",
          r.status_code == 409 and U.code(r) == "settings.mqttHeld", (r.status_code, U.code(r)))
    finally:
        mqtthold.STATE.clear()
        mqtthold.STATE.update(held)


# ── the managed source ───────────────────────────────────────────────────────

def provision_into(name):
    out = os.path.join(SCRATCH, name)
    res = mqttprovision.provision(out)
    return out, res["id"]


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read().strip()



def _overwrite(path, text):
    """Rescrie un fişier provizionat (0400): fără root, `open(…, "w")` pe 0400 dă EACCES (CI rulează
    ca utilizator normal) — îl înlocuim ca un operator (unlink + creare cu acelaşi mod)."""
    try:
        mode = os.stat(path).st_mode & 0o777
        os.unlink(path)
    except FileNotFoundError:
        mode = 0o400            # fişier nou (ex. `id` scris de operator), ca restul celor provizionate
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "w") as f:
        f.write(text)

async def managed_tests(owner, admin):
    print("── the managed source (the bundled broker's files)")
    await reset_route()
    real_dir = mqttlink.MANAGED_DIR
    mqttlink.MANAGED_DIR = os.path.join(SCRATCH, "none")
    try:
        g = await get(owner)
        C("no managed files → not offered", g["managed"] == {"present": False}, g["managed"])
        r = await owner.post("/api/settings/mqtt", json=body(source="managed", enabled=True))
        C("saving the managed source without files → 409 mqttManagedMissing",
          r.status_code == 409 and U.code(r) == "settings.mqttManagedMissing", (r.status_code, U.code(r)))
        r = await owner.post("/api/settings/mqtt", json=body(source="bogus"))
        C("an unknown source → 400 mqttSourceInvalid", U.code(r) == "settings.mqttSourceInvalid", U.code(r))
        out, mid = provision_into("p1")
        cdir = os.path.join(out, "mqtt-client")
        mqttlink.MANAGED_DIR = cdir
        pw1 = read(os.path.join(cdir, "password"))
        g = await get(owner)
        m = g["managed"]
        C("provisioned files → offered: url, username, the id, has_password (never the password)",
          m.get("present") and m.get("valid") and m.get("url") == "mqtts://mosquitto:8883"
          and m.get("username") == "evershell" and m.get("id") == mid and m.get("has_password"), m)
        C("…the password appears nowhere in the response", pw1 not in json.dumps(g))
        r = await admin.post("/api/settings/mqtt", json=body(source="managed", enabled=True,
                                                             current_password="parolabuna1"))
        C("Admin cannot turn publishing on with the bundled broker (Owner only)",
          r.status_code == 403 and U.code(r) == "settings.mqttOwnerOnly", (r.status_code, U.code(r)))
        r = await owner.post("/api/settings/mqtt", json=body(source="managed", enabled=True))
        g = r.json() if r.status_code == 200 else {}
        C("Owner enables publishing with the bundled broker", r.status_code == 200 and g.get("source") == "managed"
          and g.get("enabled"), r.text[:300])
        C("…the deployment id is taken from the managed files (§3.2)", g.get("mqtt_id") == mid, (g.get("mqtt_id"), mid))
        row = await db.fetchone("SELECT * FROM mqtt_broker WHERE id=1")
        C("…and NO copy of the managed values is stored (url, username, password, CA)",
          row["source"] == "managed" and not row["url"] and row["username"] is None
          and row["password_encrypted"] is None and row["ca_pem"] is None
          and row["managed_dest"] == "mosquitto:8883", dict(row))
        C("…GET shows the values read from the files", g.get("url") == "mqtts://mosquitto:8883"
          and g.get("username") == "evershell" and g.get("has_password") and "BEGIN CERTIFICATE" in g.get("ca_pem", ""))
        route = await mqttlink.load_route()
        C("load_route: the managed route, from the files", route.managed and route.enabled and not route.managed_error
          and (route.host, route.port, route.username) == ("mosquitto", 8883, "evershell"), route)
        C("…the password read at connect time", mqttlink._password_of(route) == pw1)
        mqttprovision.rotate(out)
        pw2 = read(os.path.join(cdir, "password"))
        route2 = await mqttlink.load_route()
        C("rotation after activation: the next connect uses the NEW password (files re-read, nothing frozen)",
          pw2 != pw1 and mqttlink._password_of(route2) == pw2 and route2.rev == route.rev, (route.rev, route2.rev))
        r = await owner.post("/api/settings/mqtt", json=body(rev=g["rev"], source="managed", enabled=True))
        C("re-saving the same managed source after a rotation is no change (rev kept)",
          r.status_code == 200 and r.json()["rev"] == g["rev"], r.text[:200])
        # ── sursa mutată: fişierele numesc alt broker ──
        _overwrite(os.path.join(cdir, "url"), "mqtts://other-broker.invalid:8883\n")
        route3 = await mqttlink.load_route()
        C("files naming another broker = managed_moved (a move, not a credential change)",
          route3.managed_error == "managed_moved", route3.managed_error)
        res = await health_of(route3)
        C("…alerts.mqtt critical mqtt_managed_moved", res is not None and res.severity == "critical"
          and res.key == "mqtt_managed_moved", res and res.key)
        lk = mqttlink.Link()
        mqtthold.STATE.update(derived=True, held=False)
        delay = await lk._step()
        C("…the supervisor does not connect (state managed_error, error managed_moved)",
          lk.state == "managed_error" and lk.last_error == "managed_moved" and lk.connect_paths["supervisor"] == 0
          and delay == mqttlink.BACKOFF_CAP, (lk.state, lk.last_error, dict(lk.connect_paths), delay))
        g = await get(owner)
        r = await admin.post("/api/settings/mqtt", json=body(rev=g["rev"], source="managed", enabled=True,
                                                             current_password="parolabuna1"))
        C("re-saving the moved source: Admin refused (Owner only)", r.status_code == 403
          and U.code(r) == "settings.mqttOwnerOnly", (r.status_code, U.code(r)))
        r = await owner.post("/api/settings/mqtt", json=body(rev=g["rev"], source="managed", enabled=True))
        C("…Owner re-saves it", r.status_code == 200 and r.json()["rev"] == g["rev"] + 1, r.text[:200])
        h = await db.fetchone("SELECT * FROM mqtt_handoff ORDER BY created_at DESC LIMIT 1")
        C("…which records the old destination as not retired: failed / no_credentials, credentials NULL",
          h is not None and h["state"] == "failed" and h["code"] == "no_credentials"
          and h["old_url"] == "mqtts://mosquitto:8883" and h["old_username_encrypted"] is None
          and h["old_password_encrypted"] is None, h and dict(h))
        row = await db.fetchone("SELECT managed_dest FROM mqtt_broker WHERE id=1")
        C("…and saves the new managed destination", row["managed_dest"] == "other-broker.invalid:8883", dict(row))
        C("…the queue is not pending a retirement (the old credential is gone, nothing to run)",
          await mqttlink.pending_handoff() is None)
        # ── fişiere lipsă ──
        os.unlink(os.path.join(cdir, "id"))
        route4 = await mqttlink.load_route()
        C("a missing managed file = managed_missing, no connection", route4.managed_error == "managed_missing"
          and route4.enabled, route4)
        res = await health_of(route4)
        C("…alerts.mqtt critical mqtt_managed_missing", res is not None and res.key == "mqtt_managed_missing", res and res.key)
        _overwrite(os.path.join(cdir, "id"), mid + "\n")
        os.symlink(os.path.join(cdir, "password"), os.path.join(cdir, "pw-link"))
        real_files = mqttlink._MANAGED_CAP.copy()
        mqttlink._MANAGED_CAP["pw-link"] = 4097
        try:
            mqttlink._read_managed("pw-link")
            followed = True
        except OSError:
            followed = False
        finally:
            mqttlink._MANAGED_CAP.clear()
            mqttlink._MANAGED_CAP.update(real_files)
        C("managed files are opened with O_NOFOLLOW (a symlink is refused)", not followed)
        # ── o mutare DE PE sursa gestionată îngheaţă valorile fişierelor ──
        _overwrite(os.path.join(cdir, "url"), "mqtts://mosquitto:8883\n")
        await reset_route()
        await db.set_setting(mqtthold.K_ID, mid)
        r = await owner.post("/api/settings/mqtt", json=body(source="managed", enabled=True))
        g = r.json()
        pw_now = read(os.path.join(cdir, "password"))
        r = await owner.post("/api/settings/mqtt", json=body(rev=g["rev"], source="stored", enabled=True,
                                                             url="mqtts://external.example.org", username="es"))
        C("a move from the bundled broker to a custom one → 200", r.status_code == 200, r.text[:200])
        h = await db.fetchone("SELECT * FROM mqtt_handoff WHERE state='pending'")
        ok = h is not None and h["old_url"] == "mqtts://mosquitto:8883" \
            and security.decrypt_secret(h["old_username_encrypted"]) == "evershell" \
            and security.decrypt_secret(h["old_password_encrypted"]) == pw_now and "BEGIN CERTIFICATE" in (h["old_ca_pem"] or "")
        C("…the handoff froze the managed values (url, username, password, CA) at save", ok, h and dict(h))
        mqttprovision.rotate(out)
        h2 = await db.fetchone("SELECT old_password_encrypted FROM mqtt_handoff WHERE state='pending'")
        C("…a later rotation does not change what the retirement uses",
          security.decrypt_secret(h2["old_password_encrypted"]) == pw_now)
        row = await db.fetchone("SELECT source, managed_dest FROM mqtt_broker WHERE id=1")
        C("…and the new route is stored, managed_dest cleared", row["source"] == "stored" and row["managed_dest"] is None,
          dict(row))
        # ── fişierele dispărute, apoi o mutare: credenţialul vechi e pierdut → failed / no_credentials ──
        await reset_route()
        await db.set_setting(mqtthold.K_ID, mid)
        r = await owner.post("/api/settings/mqtt", json=body(source="managed", enabled=True))
        g = r.json()
        ca_path = os.path.join(cdir, "ca.pem")
        ca_keep = read(ca_path)
        os.unlink(ca_path)
        r = await owner.post("/api/settings/mqtt", json=body(rev=g["rev"], source="stored", enabled=True,
                                                             url="mqtts://external.example.org", username="es"))
        h = await db.fetchone("SELECT * FROM mqtt_handoff ORDER BY created_at DESC LIMIT 1")
        C("managed files gone, then a move: the saved destination is recorded failed / no_credentials, no credential",
          r.status_code == 200 and h is not None and h["state"] == "failed" and h["code"] == "no_credentials"
          and h["old_url"] == "mqtts://mosquitto:8883" and h["old_password_encrypted"] is None
          and await mqttlink.pending_handoff() is None, (r.status_code, h and dict(h)))
        with open(ca_path, "w") as f:
            f.write(ca_keep + "\n")
    finally:
        mqttlink.MANAGED_DIR = real_dir
        await reset_route()


async def health_of(route):
    real_route, real_status = mqttlink.load_route, mqttlink.LINK.status

    async def fake_route():
        return route

    def fake_status():
        d = real_status()
        d.update(env_error="", supervisor_ok=True)
        return d
    held = dict(mqtthold.STATE)
    mqtthold.STATE.update(held=False, derived=True)
    mqttlink.load_route, mqttlink.LINK.status = fake_route, fake_status
    try:
        return await syshealth.c_mqtt()
    finally:
        mqttlink.load_route, mqttlink.LINK.status = real_route, real_status
        mqtthold.STATE.clear()
        mqtthold.STATE.update(held)


# ── edit_role: owner_granted with typed params ───────────────────────────────

async def owner_grant_params(owner):
    print("── edit_role → owner_granted with typed params (carried item, phase 3)")
    uid = await U.add_user("holder4@x.co")
    rid = await db.execute("INSERT INTO roles(key, name, description, perms, builtin, created, updated) "
                           "VALUES(NULL,'Ops4','',?,0,?,?)", json.dumps(["host.view"]), time.time(), time.time())
    await db.execute("INSERT INTO role_bindings(user_id, role_id, scope_kind, scope_value, source, created) "
                     "VALUES(?,?,'all','','manual',?)", uid, rid, time.time())
    from app import authz
    authz.bump_epoch()
    await db.execute("DELETE FROM alerts")
    r = await owner.patch("/api/roles/%d" % rid, json={"name": "Ops4", "perms": ["host.view", "history.clear"],
                                                      "current_password": U.OWNER_PW})
    C("edit_role making a held role Owner-level → 200", r.status_code == 200, r.text[:200])
    await asyncio.sleep(0.3)
    rows = await db.fetchall("SELECT msg_params FROM alerts WHERE msg_params LIKE '%owner_granted%'")
    params = [json.loads(x["msg_params"]) for x in rows]
    C("…the in-app message has typed params: role, n (an integer), what_variant=role",
      bool(params) and all(p.get("role") == "Ops4" and p.get("n") == 1 and isinstance(p.get("n"), int)
                           and p.get("what_variant") == "role" for p in params), params)
    # `what` e textul englezesc de rezervă pe care ÎL are orice alertă (UI-ul îl arată doar fără cheie)
    typed = [{k: v for k, v in p.items() if k not in ("what", "email", "ip")} for p in params]
    C("…and no English text in the typed params (no 'account(s)', no '—', no account / scope placeholders)",
      bool(typed) and all("account(s)" not in json.dumps(p) and "—" not in json.dumps(p, ensure_ascii=False)
                          and "account" not in p and "scope" not in p for p in typed), typed)
    en = open(os.path.join(HERE, "..", "frontend", "src", "lang", "en.ts"), encoding="utf-8").read()
    ro = open(os.path.join(HERE, "..", "frontend", "src", "lang", "ro.ts"), encoding="utf-8").read()
    C("…rendered by alertmsg.what.owner_granted_role in both catalogs ({role}, {n})",
      all("'alertmsg.what.owner_granted_role':" in s and "{role}" in s.split("'alertmsg.what.owner_granted_role':")[1].split("\n")[0]
          and "{n}" in s.split("'alertmsg.what.owner_granted_role':")[1].split("\n")[0] for s in (en, ro)))


# ── mqtt-provision ───────────────────────────────────────────────────────────

def _dynsec(out):
    with open(os.path.join(out, "mosquitto", "broker", "dynamic-security.json")) as f:
        return json.load(f)


def _verify(client, password):
    dk = hashlib.pbkdf2_hmac("sha512", password.encode(), base64.b64decode(client["salt"]), client["iterations"])
    return base64.b64encode(dk).decode() == client["password"]


def _tls_handshake(out, name):
    """A local TLS server with the broker's certificate; the client is mqttlink.tls_context(ca)."""
    b = os.path.join(out, "mosquitto", "broker")
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(os.path.join(b, "server.crt"), os.path.join(b, "server.key"))
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve():
        try:
            c, _ = srv.accept()
            with contextlib.suppress(Exception):
                s = sctx.wrap_socket(c, server_side=True)
                s.recv(1)
                s.close()
        except OSError:
            pass
    t = threading.Thread(target=serve, daemon=True)
    t.start()
    ctx = mqttlink.tls_context(read(os.path.join(out, "mqtt-client", "ca.pem")))
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname=name) as s:
                s.sendall(b"x")
        return True
    except ssl.SSLError:
        return False
    finally:
        srv.close()
        t.join(2)


def provision_tests():
    print("── app.admin mqtt-provision")
    out = os.path.join(SCRATCH, "prov")
    res = mqttprovision.provision(out, names=["mqtt.lan", "192.0.2.10"], consumer="klopot-x")
    mid = res["id"]
    C("a deployment id (26 lower-case base32)", mqtthold.valid_mqtt_id(mid), mid)
    d = _dynsec(out)
    C("Dynamic Security: default deny for all four operations", d["defaultACLAccess"] == {
        "publishClientSend": False, "publishClientReceive": False, "subscribe": False, "unsubscribe": False},
      d["defaultACLAccess"])
    cl = {c["username"]: c for c in d["clients"]}
    C("…three accounts, EVERY one bound to its client id", set(cl) == {"evershell", "consumer-s", "consumer-e"}
      and cl["evershell"]["clientid"] == "evershell-" + mid and cl["consumer-s"]["clientid"] == "klopot-x-s"
      and cl["consumer-e"]["clientid"] == "klopot-x-e", {k: v.get("clientid") for k, v in cl.items()})
    roles = {r["rolename"]: r["acls"] for r in d["roles"]}
    topic = "evershell/%s/#" % mid
    C("…the publisher may ONLY publishClientSend on evershell/<id>/#",
      roles["evershell-publisher"] == [{"acltype": "publishClientSend", "topic": topic, "priority": 0, "allow": True}],
      roles["evershell-publisher"])
    C("…the consumers may only subscribe / unsubscribe / receive there",
      sorted(a["acltype"] for a in roles["evershell-consumer"]) == ["publishClientReceive", "subscribePattern",
                                                                   "unsubscribePattern"]
      and all(a["topic"] == topic and a["allow"] for a in roles["evershell-consumer"]), roles["evershell-consumer"])
    C("…no $SYS, no $CONTROL, no admin role", "$" not in json.dumps(roles) and set(roles) ==
      {"evershell-publisher", "evershell-consumer"})
    pw = {"evershell": read(os.path.join(out, "mqtt-client", "password")),
          "consumer-s": read(os.path.join(out, "mosquitto", "consumers", "consumer-s.password")),
          "consumer-e": read(os.path.join(out, "mosquitto", "consumers", "consumer-e.password"))}
    C("…PBKDF2-SHA512 hashes in the plugin's format that verify (12-byte salt)",
      all(_verify(cl[u], pw[u]) and len(base64.b64decode(cl[u]["salt"])) == 12 for u in pw))
    C("…passwords are long random values, all different", all(len(p) >= 40 for p in pw.values())
      and len(set(pw.values())) == 3)
    blob = open(os.path.join(out, "mosquitto", "broker", "dynamic-security.json")).read() + \
        open(os.path.join(out, "mosquitto", "provision.json")).read()
    C("…no plaintext password in the Dynamic Security file or the record", not any(p in blob for p in pw.values()))
    mode = lambda *p: stat.S_IMODE(os.stat(os.path.join(out, *p)).st_mode)  # noqa: E731
    C("permissions: broker dir 0500, server.key and dynamic-security.json 0400, CA key 0400 in a 0700 dir, "
      "client dir 0700 with 0400 files",
      (mode("mosquitto", "broker"), mode("mosquitto", "broker", "server.key"),
       mode("mosquitto", "broker", "dynamic-security.json"), mode("mosquitto", "ca"), mode("mosquitto", "ca", "ca.key"),
       mode("mqtt-client"), mode("mqtt-client", "password")) == (0o500, 0o400, 0o400, 0o700, 0o400, 0o700, 0o400))
    if os.geteuid() == 0:
        own = lambda *p: os.stat(os.path.join(out, *p)).st_uid  # noqa: E731
        C("ownership (as root): broker 1883, client 10001, CA root",
          (own("mosquitto", "broker"), own("mosquitto", "broker", "server.key"), own("mqtt-client", "password"),
           own("mosquitto", "ca", "ca.key")) == (1883, 1883, 10001, 0))
    C("the client files: url, username, id", read(os.path.join(out, "mqtt-client", "url")) == "mqtts://mosquitto:8883"
      and read(os.path.join(out, "mqtt-client", "username")) == "evershell"
      and read(os.path.join(out, "mqtt-client", "id")) == mid)
    ca = x509.load_pem_x509_certificate(open(os.path.join(out, "mosquitto", "ca", "ca.crt"), "rb").read())
    srv = x509.load_pem_x509_certificate(open(os.path.join(out, "mosquitto", "broker", "server.crt"), "rb").read())
    san = srv.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    C("the server certificate names mosquitto + the extra names / IPs",
      san.get_values_for_type(x509.DNSName) == ["mosquitto", "mqtt.lan"]
      and [str(i) for i in san.get_values_for_type(x509.IPAddress)] == ["192.0.2.10"], san)
    days = lambda c: (c.not_valid_after_utc - c.not_valid_before_utc).days  # noqa: E731
    C("…CA ≈ 10 years, server ≈ 2 years", 3649 <= days(ca) <= 3651 and 729 <= days(srv) <= 731, (days(ca), days(srv)))
    C("mqttlink's own TLS context accepts it with SNI = mosquitto (strict verification)", _tls_handshake(out, "mosquitto"))
    C("…and refuses another name", not _tls_handshake(out, "evil.example.org"))
    try:
        mqttprovision.provision(out)
        again = True
    except mqttprovision.ProvisionError:
        again = False
    C("a second provisioning is refused (once per install)", not again)
    serial = srv.serial_number
    mqttprovision.renew_cert(out, names=["more.lan"])
    srv2 = x509.load_pem_x509_certificate(open(os.path.join(out, "mosquitto", "broker", "server.crt"), "rb").read())
    C("--renew-cert: a new certificate from the same CA, names kept and added",
      srv2.serial_number != serial and srv2.issuer == ca.subject
      and srv2.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
      == ["mosquitto", "mqtt.lan", "more.lan"] and _tls_handshake(out, "mosquitto"))
    mqttprovision.rotate(out)
    pw2 = {"evershell": read(os.path.join(out, "mqtt-client", "password")),
           "consumer-s": read(os.path.join(out, "mosquitto", "consumers", "consumer-s.password")),
           "consumer-e": read(os.path.join(out, "mosquitto", "consumers", "consumer-e.password"))}
    cl2 = {c["username"]: c for c in _dynsec(out)["clients"]}
    C("--rotate: three new passwords, the hashes follow, the old ones no longer verify",
      all(pw2[u] != pw[u] and _verify(cl2[u], pw2[u]) and not _verify(cl2[u], pw[u]) for u in pw))
    new_id = mqtthold.new_mqtt_id()
    try:
        mqttprovision.reprovision(out, new_id, "")
        refused, msg = False, ""
    except mqttprovision.ProvisionError as e:
        refused, msg = True, str(e)
    C("--mqtt-reprovision without --mqtt-revoke-id is refused and names the id it would revoke",
      refused and ("--mqtt-revoke-id %s" % mid) in msg, msg)
    try:
        mqttprovision.reprovision(out, new_id, "b" * 26)
        wrong = False
    except mqttprovision.ProvisionError:
        wrong = True
    C("…and with another id than the one it revokes", wrong)
    mqttprovision.reprovision(out, new_id, mid)
    d3 = _dynsec(out)
    cl3 = {c["username"]: c for c in d3["clients"]}
    C("…with --mqtt-revoke-id <old>: bound to the new id (client id, ACL topics, the client id file)",
      cl3["evershell"]["clientid"] == "evershell-" + new_id
      and all(a["topic"] == "evershell/%s/#" % new_id for r in d3["roles"] for a in r["acls"])
      and read(os.path.join(out, "mqtt-client", "id")) == new_id and mid not in json.dumps(d3))
    C("…the passwords unchanged (re-hashed with a new salt)", all(_verify(cl3[u], pw2[u]) for u in pw2)
      and cl3["evershell"]["salt"] != cl2["evershell"]["salt"])
    # ieşirea comenzii: doar căi şi id-uri
    out2 = os.path.join(SCRATCH, "prov-run")
    buf = io.StringIO()
    ns = type("A", (), {"out": out2, "names": [], "consumer": "", "mqtt_id": "", "renew_cert": False, "rotate": False,
                        "reprovision": False, "revoke_id": ""})()
    with contextlib.redirect_stdout(buf):
        rc = mqttprovision.run(ns)
    text = buf.getvalue()
    pws = [read(os.path.join(out2, "mqtt-client", "password")),
           read(os.path.join(out2, "mosquitto", "consumers", "consumer-s.password"))]
    C("run(): exit 0, prints paths + the id + 'publishing stays OFF', never a password",
      rc == 0 and "publishing stays OFF" in text and not any(p in text for p in pws), text[:300])
    C("…and never mentions WEBTERM_MQTT_ENABLED", "WEBTERM_MQTT_ENABLED" not in text)


async def env_tests(owner):
    print("── review L5 / L9: the env route's collision latch in GET; a password in the environment warns")
    await reset_route()
    keep = {k: os.environ.get(k) for k in ("WEBTERM_MQTT_URL", "WEBTERM_MQTT_PASSWORD", "WEBTERM_MQTT_PREFIX")}
    os.environ.update(WEBTERM_MQTT_URL="mqtts://env.example.org", WEBTERM_MQTT_PASSWORD="env-secret-pw")
    try:
        mqttlink.load_env()
        r = mqttlink.ENV["route"]
        await db.set_setting(mqttlink.K_ENV_COLLISION, mqttlink.env_digest(r))
        g = await get(owner)
        C("L5: GET shows the env route's collision latch (stored as the env digest)", g["from_env"] and g["collision"], g)
        await db.set_setting(mqttlink.K_ENV_COLLISION, "1")
        g = await get(owner)
        C("…a latch of other env values does not show", g["from_env"] and not g["collision"], g)
        await db.execute("DELETE FROM app_settings WHERE key=?", mqttlink.K_ENV_COLLISION)
        C("L9: WEBTERM_MQTT_PASSWORD is noticed", mqttlink.ENV["password_in_env"] is True)
        res = await syshealth.c_mqtt()
        C("…alerts.mqtt warns mqtt_env_password even with publishing off", res is not None
          and res.key == "mqtt_env_password" and res.severity == "warning" and "env-secret-pw" not in json.dumps(res.params),
          res and res.key)
        C("…and GET never returns the env password", "env-secret-pw" not in json.dumps(g))
    finally:
        for k, v in keep.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        mqttlink.load_env()
    C("…without the variable no warning", mqttlink.ENV["password_in_env"] is False)


async def amain():
    await U.boot()
    await mqtthold.WRITER.open()
    await mqtthold.derive()
    owner = await U.owner_client()
    await U.add_user("admin@x.co", bindings=[("admin", "all", "")])
    admin = await U.login("admin@x.co")
    await switch_tests(owner, admin)
    await managed_tests(owner, admin)
    await owner_grant_params(owner)
    await env_tests(owner)
    provision_tests()
    await mqtthold.WRITER.close()
    await db.close()


def main():
    try:
        asyncio.run(amain())
    except BaseException:
        import traceback
        traceback.print_exc()
        shutil.rmtree(SCRATCH, ignore_errors=True)
        os._exit(1)                       # firele aiosqlite nu ţin procesul viu după o excepţie
    shutil.rmtree(SCRATCH, ignore_errors=True)
    sys.exit(0 if C.summary() else 1)


if __name__ == "__main__":
    main()
