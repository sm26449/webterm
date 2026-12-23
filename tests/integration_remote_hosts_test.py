"""Scope-ul `remote` al tokenurilor de automatizare: hosturi SSH/telnet create prin
`POST /api/integration/hosts` şi credenţialul lor înlocuit prin
`PUT /api/integration/hosts/{id}/credential` (3.13).

De ce există fişierul: un control plane extern (Kolokat) adaugă switch-uri, PDU-uri şi maşini fără
agent. Tokenul stă în alt sistem, deci presupunem că poate fi furat, iar acum SCRIE credenţiale.
Ce trebuie să rămână adevărat:

  1. hostul se creează DOAR sub rădăcina tokenului, doar ca tip de reţea (SSH / telnet), cu
     validarea din browser (nume de host, port, utilizator, ţinte interzise);
  2. INV-03: niciun TOFU — un host SSH vine cu cheia de host aşteptată, pinată la creare; fără ea
     sau cu una invalidă, nimic nu se creează; tokenul nu re-pinează o cheie existentă;
  3. credenţialul e write-only: nu apare în niciun răspuns de integrare (căutat în JSON);
  4. INV-06: niciun host „Require 2FA" creat, marcat sau atins de token;
  5. jump doar printr-un host-agent din aceeaşi rădăcină;
  6. un token fără `remote` (sau fără token) nu creează nimic şi nu vede hosturile SSH;
  7. fiecare creare / înlocuire lasă un rând de audit, fără secret.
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
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "gateway"))

import asyncssh  # noqa: E402
import httpx  # noqa: E402
from app import api, authz, config, core, db, hostmodel, hosts_api, security  # noqa: E402

_ORIGIN = {"origin": os.environ["WEBTERM_PUBLIC_URL"]}
from app.main import app  # noqa: E402

ok = 0
total = 0
PW = "parolabuna1"
SECRET_PW = "S3cret-switch-pw!"
SECRET_PP = "pass-phrase-77"


def check(name, cond, detail=""):
    global ok, total
    total += 1
    ok += 1 if cond else 0
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + ("" if cond else f"  --  {detail}"))


def code(r):
    try:
        return r.json().get("code")
    except ValueError:
        return None


async def main():
    config.ensure_dirs()
    security.init_crypto(config.load_secret())
    await db.connect()
    await api.init_setup_token()
    transport = httpx.ASGITransport(app=app)

    hk = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode().strip()
    hk2 = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode().strip()
    hk_fp = core.hostkey_fingerprint(hk)
    # pkcs8: formatul OpenSSH criptat cere bcrypt, care nu e în venv
    priv = asyncssh.generate_private_key("ssh-ed25519").export_private_key(
        "pkcs8-pem", passphrase=SECRET_PP).decode()
    secrets = (SECRET_PW, SECRET_PP, priv.splitlines()[1], "NEW-pw-rotated")
    seen_json = []          # tot ce au răspuns rutele de integrare: căutat la final după secrete

    def bearer(tok):
        return httpx.AsyncClient(transport=transport, base_url="http://t", timeout=30,
                                 headers={"Authorization": "Bearer " + tok})

    async def host(hid):
        return await db.fetchone("SELECT * FROM hosts WHERE id=?", hid)

    async def audit_has(text):
        for _ in range(40):
            if await db.fetchone("SELECT 1 FROM audit_log WHERE detail LIKE ?", "%" + text + "%"):
                return True
            await asyncio.sleep(0.05)
        return False

    async with httpx.AsyncClient(transport=transport, base_url="http://t", timeout=30, headers=_ORIGIN) as c:
        await c.post("/api/setup", json={"email": "a@b.co", "password": PW, "setup_token": "test-setup"})

        async def mk(name, folder, **kw):
            return (await c.post("/api/hosts", json={"name": name, "folder": folder, **kw})).json()["id"]
        agent = await mk("bastion", "kolokat")                    # via bun
        agent_out = await mk("bastion-prod", "productie")        # via din afara rădăcinii
        agent_2fa = await mk("bastion-2fa", "kolokat", require_2fa=True)
        human_ssh = await mk("switch-om", "kolokat", connection_type="ssh", hostname="10.0.0.9",
                             ssh_username="admin", auth_method="key",
                             credential=priv, passphrase=SECRET_PP)
        await db.execute("UPDATE hosts SET external_id='ext-taken' WHERE id=?", agent_out)

        r = await c.post("/api/tokens", json={"name": "k", "scopes": ["remote", "run"],
                                              "enroll_root": "kolokat", "current_password": PW})
        check("remote + run pe acelaşi token → 400", r.status_code == 400
              and code(r) == "token.enrollAlone", r.text)
        r = await c.post("/api/tokens", json={"name": "k", "scopes": ["remote"], "current_password": PW})
        check("remote fără folder-rădăcină → 400", r.status_code == 400
              and code(r) == "token.enrollRootRequired", r.text)
        r = await c.post("/api/tokens", json={"name": "kolo", "scopes": ["hosts", "remote"],
                                              "enroll_root": "kolokat", "current_password": PW})
        check("hosts + remote → creat", r.status_code == 200, r.text)
        tok = r.json()["token"]
        htok = (await c.post("/api/tokens", json={"name": "h", "scopes": ["hosts"], "enroll_root": "kolokat",
                                                  "current_password": PW})).json()["token"]
        rtok = (await c.post("/api/tokens", json={"name": "r", "scopes": ["remote"], "enroll_root": "kolokat",
                                                  "current_password": PW})).json()["token"]
        etok = (await c.post("/api/tokens", json={"name": "e", "scopes": ["enroll"], "enroll_root": "kolokat",
                                                  "current_password": PW})).json()["token"]
        r = await c.post("/api/integration/hosts", json={"name": "x", "connection_type": "telnet",
                                                         "hostname": "10.0.0.5"})
        check("din browser (cookie) → 403 enroll.tokenOnly", r.status_code == 403
              and code(r) == "enroll.tokenOnly", r.text)

    ssh_pw = {"name": "sw-1", "connection_type": "ssh", "hostname": "10.0.0.11", "ssh_username": "admin",
              "auth_method": "password", "credential": SECRET_PW, "host_key": hk,
              "folder": "dc1/switches", "tags": "switch, dc1", "external_id": "kolokat:sw/1",
              "external_url": "https://kolokat.example/sw/1", "note": "rack 4"}

    # ── 6. fără token / scope greşit ─────────────────────────────────────────────────────────
    async with httpx.AsyncClient(transport=transport, base_url="http://t", timeout=30) as anon:
        r = await anon.post("/api/integration/hosts", json=ssh_pw)
        check("fără token → 401", r.status_code == 401, r.text)
    async with bearer(htok) as t:
        r = await t.post("/api/integration/hosts", json=ssh_pw)
        check("token doar `hosts` nu creează → 403 token.missingScope", r.status_code == 403
              and code(r) == "token.missingScope", r.text)
        r = await t.put("/api/integration/hosts/%d/credential" % human_ssh, json={"credential": "x"})
        check("token doar `hosts` nu înlocuieşte credenţiale", r.status_code == 403
              and code(r) == "token.missingScope", r.text)
        ids = [h["id"] for h in (await t.get("/api/integration/hosts")).json()]
        check("token doar `hosts` nu vede hostul SSH (ca înainte de 3.13)", human_ssh not in ids
              and agent in ids, repr(ids))
        r = await t.get("/api/integration/hosts/%d" % human_ssh)
        check("…nici prin GET (404)", r.status_code == 404, r.text)
    n_before = (await db.fetchone("SELECT COUNT(*) AS n FROM hosts"))["n"]

    async with bearer(tok) as t:
        # ── 1. creare SSH cu parolă ──────────────────────────────────────────────────────────
        r = await t.post("/api/integration/hosts", json=ssh_pw)
        seen_json.append(r.text)
        j = r.json()
        check("SSH cu parolă → 200", r.status_code == 200, r.text)
        sw1 = j.get("id")
        h = await host(sw1)
        check("sub rădăcină, cu subfolderul cerut", h["folder"] == "kolokat/dc1/switches", h["folder"])
        check("tip, adresă, utilizator, port implicit 22", h["connection_type"] == "ssh"
              and h["hostname"] == "10.0.0.11" and h["ssh_username"] == "admin" and h["ssh_port"] == 22)
        check("INV-03: cheia de host pinată la creare (fără TOFU)", hostmodel.same_hostkey(h["known_hosts"] or "", hk)
              and not h["hostkey_alarm"], repr(h["known_hosts"]))
        check("credenţialul stocat criptat (nu în clar)", h["credential_encrypted"]
              and SECRET_PW not in h["credential_encrypted"]
              and hostmodel.decode_credential(h["credential_encrypted"]) == {"password": SECRET_PW})
        check("fără 2FA, fără token de enroll rămas", not h["require_2fa"] and h["enroll_token"] is None)
        check("id extern, link, notă, etichete", h["external_id"] == "kolokat:sw/1"
              and h["external_url"] == "https://kolokat.example/sw/1" and h["note"] == "rack 4"
              and h["tags"] == "switch,dc1", repr(dict(h)))
        check("răspunsul: has_credential + amprenta pinului, fără secret",
              j.get("has_credential") is True and j.get("host_key_fingerprint") == hk_fp
              and j.get("connection_type") == "ssh" and "credential" not in j
              and "credential_encrypted" not in j and "known_hosts" not in j, repr(j))
        check("prima conectare nu cere confirmarea amprentei (pin prezent)",
              not core._needs_first_contact(h, {"password": SECRET_PW}))
        check("audit: creare înregistrată, fără parolă", await audit_has("host #%d 'sw-1' created by integration" % sw1)
              and not await db.fetchone("SELECT 1 FROM audit_log WHERE detail LIKE ?", "%" + SECRET_PW + "%"))

        # ── creare SSH cu cheie ──────────────────────────────────────────────────────────────
        r = await t.post("/api/integration/hosts", json={
            "name": "pdu-1", "connection_type": "ssh", "hostname": "10.0.0.12", "ssh_port": 2222,
            "ssh_username": "root", "auth_method": "key", "credential": priv, "passphrase": SECRET_PP,
            "host_key": hk + " root@pdu"})
        seen_json.append(r.text)
        check("SSH cu cheie + passphrase → 200", r.status_code == 200, r.text)
        pdu = r.json().get("id")
        h = await host(pdu)
        cred = hostmodel.decode_credential(h["credential_encrypted"]) if h else {}
        check("cheia şi passphrase-ul stocate, portul cerut, comentariul cheii de host scos",
              h["auth_method"] == "key" and cred.get("key") == priv and cred.get("passphrase") == SECRET_PP
              and h["ssh_port"] == 2222 and h["known_hosts"] == hk, repr(h["known_hosts"]))

        # ── creare telnet ────────────────────────────────────────────────────────────────────
        r = await t.post("/api/integration/hosts", json={
            "name": "consola-1", "connection_type": "telnet", "hostname": "10.0.0.13",
            "ssh_username": "operator", "credential": SECRET_PW})
        seen_json.append(r.text)
        check("telnet cu login + parolă → 200", r.status_code == 200, r.text)
        tel = r.json().get("id")
        h = await host(tel)
        check("telnet: port 23, rădăcina, fără cheie de host", h["ssh_port"] == 23 and h["folder"] == "kolokat"
              and not h["known_hosts"] and r.json().get("host_key_fingerprint") is None)
        r = await t.post("/api/integration/hosts", json={
            "name": "consola-2", "connection_type": "telnet", "hostname": "10.0.0.14"})
        check("telnet fără credenţial (login la consolă) → 200", r.status_code == 200
              and r.json().get("has_credential") is False, r.text)
        r = await t.post("/api/integration/hosts", json={
            "name": "consola-3", "connection_type": "telnet", "hostname": "10.0.0.15", "host_key": hk})
        check("telnet cu host_key → 400 integration.hostKeyNotSsh", r.status_code == 400
              and code(r) == "integration.hostKeyNotSsh", r.text)
        r = await t.post("/api/integration/hosts", json={
            "name": "consola-4", "connection_type": "telnet", "hostname": "10.0.0.15", "auth_method": "key",
            "credential": priv})
        check("telnet cu cheie → 400 integration.telnetNoKey", r.status_code == 400
              and code(r) == "integration.telnetNoKey", r.text)

        # ── 2. cheia de host: lipsă / invalidă ───────────────────────────────────────────────
        n0 = (await db.fetchone("SELECT COUNT(*) AS n FROM hosts"))["n"]
        base = {"name": "sw-x", "connection_type": "ssh", "hostname": "10.0.0.20", "ssh_username": "admin",
                "credential": SECRET_PW}
        r = await t.post("/api/integration/hosts", json=base)
        check("SSH fără host_key → 400 integration.hostKeyRequired", r.status_code == 400
              and code(r) == "integration.hostKeyRequired", r.text)
        for bad in (hk_fp, "ssh-ed25519", "ssh-ed25519 AAAAnu-e-base64", "ssh-ed25519-cert-v01@openssh.com "
                    + hk.split()[1], hk.replace(" ", "\n"), "x" * 9000):
            r = await t.post("/api/integration/hosts", json=dict(base, host_key=bad))
            check("host_key invalid refuzat: %r" % bad[:24], r.status_code == 400
                  and code(r) in ("integration.badHostKey", "integration.hostKeyRequired"), r.text)
        r = await t.post("/api/integration/hosts", json=dict(base, connection_type="ssh-jump", via_host_id=agent))
        check("ssh-jump fără host_key → 400 (jump-ul nu ocoleşte pinul)", r.status_code == 400
              and code(r) == "integration.hostKeyRequired", r.text)
        check("nimic creat de refuzuri", (await db.fetchone("SELECT COUNT(*) AS n FROM hosts"))["n"] == n0)

        # ── validarea browserului, reutilizată ───────────────────────────────────────────────
        ok_ssh = dict(base, host_key=hk)
        for body, want in ((dict(ok_ssh, connection_type="agent"), "integration.remoteType"),
                           (dict(ok_ssh, connection_type=""), "integration.remoteType"),
                           (dict(ok_ssh, connection_type="SSH"), "integration.remoteType"),
                           (dict(ok_ssh, hostname=""), "host.hostnameRequired"),
                           (dict(ok_ssh, hostname="169.254.169.254"), "host.blockedTarget"),
                           (dict(ok_ssh, ssh_username=""), "ssh.userRequired"),
                           (dict(ok_ssh, ssh_port=70000), "host.badPort"),
                           (dict(ok_ssh, auth_method="pasword"), "host.badAuthMethod"),
                           (dict(ok_ssh, name=""), "integration.badName"),
                           (dict(ok_ssh, credential=""), "integration.credentialRequired"),
                           (dict(ok_ssh, auth_method="key", credential="nu-e-cheie"), "integration.badKey"),
                           (dict(ok_ssh, passphrase="x"), "integration.badKey"),
                           (dict(ok_ssh, credential_policy="ask"), "integration.badCredentialPolicy"),
                           (dict(ok_ssh, credential_policy="ephemeral"), "integration.badCredentialPolicy"),
                           (dict(ok_ssh, credential_policy="never"), "host.badCredentialPolicy"),
                           (dict(ok_ssh, credential="x" * 20000), "integration.credentialTooLong"),
                           (dict(ok_ssh, via_host_id=agent), "integration.badVia"),
                           (dict(ok_ssh, external_url="javascript:alert(1)"), "host.badExternalUrl")):
            r = await t.post("/api/integration/hosts", json=body)
            seen_json.append(r.text)
            check("refuz %s" % want, r.status_code == 400 and code(r) == want, r.text)
        n0 = (await db.fetchone("SELECT COUNT(*) AS n FROM hosts"))["n"]
        for body in (dict(ok_ssh, name="sw-ask", credential="", credential_policy="ask"),
                     {"name": "tel-ask", "connection_type": "telnet", "hostname": "10.0.0.16",
                      "credential_policy": "ask"}):
            r = await t.post("/api/integration/hosts", json=body)
            # INV-03: un prompt de parolă pe o ţintă aleasă de token = phishing; doar un om alege `ask`
            check("politica ask refuzată la creare (%s) → 400 badCredentialPolicy" % body["connection_type"],
                  r.status_code == 400 and code(r) == "integration.badCredentialPolicy", r.text)
        check("…nimic creat", (await db.fetchone("SELECT COUNT(*) AS n FROM hosts"))["n"] == n0)
        # folder compus peste authz.FOLDER_MAX (120): refuzat cu acelaşi cod ca restul formei
        long_sub = "/".join(["a" * 40] * 4)
        r = await t.post("/api/integration/hosts", json=dict(ok_ssh, name="lung", folder=long_sub))
        check("creare cu folder compus > 120 → 400 enroll.badFolder", r.status_code == 400
              and code(r) == "enroll.badFolder" and (await db.fetchone("SELECT COUNT(*) AS n FROM hosts"))["n"] == n0,
              r.text)
        # locul din plafonul de creare se eliberează la ORICE excepţie, nu doar la ApiError
        real_insert = hostmodel.insert_host

        async def boom(*a, **kw):
            raise RuntimeError("disc plin")
        slots = len(hosts_api._remote_created.get(next(iter(hosts_api._remote_created), None), []))
        hostmodel.insert_host = boom
        try:
            try:
                await t.post("/api/integration/hosts", json=dict(ok_ssh, name="crapa"))
            except RuntimeError:
                pass
        finally:
            hostmodel.insert_host = real_insert
        check("excepţie oarecare la creare → locul din plafon restituit",
              len(hosts_api._remote_created.get(next(iter(hosts_api._remote_created), None), [])) == slots,
              repr(hosts_api._remote_created))

        # ── folder în afara rădăcinii ────────────────────────────────────────────────────────
        for bad in ("../productie", "a/../../productie", "..", ".x"):
            r = await t.post("/api/integration/hosts", json=dict(ok_ssh, name="evadat", folder=bad))
            check("folder în afara rădăcinii refuzat: %r" % bad, r.status_code == 400
                  and code(r) == "enroll.badFolder", r.text)
        r = await t.post("/api/integration/hosts", json=dict(ok_ssh, name="abs", folder="/productie"))
        check("un folder „absolut” rămâne sub rădăcină", r.status_code == 200
              and (await host(r.json()["id"]))["folder"] == "kolokat/productie", r.text)

        # ── external_id duplicat ─────────────────────────────────────────────────────────────
        n0 = (await db.fetchone("SELECT COUNT(*) AS n FROM hosts"))["n"]
        for ext in ("kolokat:sw/1", "ext-taken"):
            r = await t.post("/api/integration/hosts", json=dict(ok_ssh, name="dup", external_id=ext))
            check("external_id deja folosit (%s) → 409 host.externalIdTaken" % ext, r.status_code == 409
                  and code(r) == "host.externalIdTaken", r.text)
        check("…şi nimic creat", (await db.fetchone("SELECT COUNT(*) AS n FROM hosts"))["n"] == n0)

        # ── 4. Require 2FA ───────────────────────────────────────────────────────────────────
        r = await t.post("/api/integration/hosts", json=dict(ok_ssh, name="sw-2fa", require_2fa=True))
        check("creare cu require_2fa → 403 integration.cannotSet2fa", r.status_code == 403
              and code(r) == "integration.cannotSet2fa", r.text)
        r = await t.patch("/api/integration/hosts/%d" % sw1, json={"require_2fa": True})
        check("tokenul nu PUNE 2FA pe un host SSH", r.status_code == 403
              and code(r) == "integration.cannotSet2fa" and not (await host(sw1))["require_2fa"], r.text)
        await db.execute("UPDATE hosts SET require_2fa=1 WHERE id=?", pdu)
        r = await t.patch("/api/integration/hosts/%d" % pdu, json={"require_2fa": False})
        check("…nici nu o SCOATE", r.status_code == 403 and (await host(pdu))["require_2fa"] == 1, r.text)
        before = (await host(pdu))["credential_encrypted"]
        r = await t.put("/api/integration/hosts/%d/credential" % pdu, json={"credential": "x", "auth_method": "password",
                                                                           "host_key": hk})
        check("credenţialul unui host 2FA nu se înlocuieşte → 403 host.needs2faNoToken", r.status_code == 403
              and code(r) == "host.needs2faNoToken" and (await host(pdu))["credential_encrypted"] == before, r.text)
        r = await t.patch("/api/integration/hosts/%d" % pdu, json={"name": "altul"})
        check("host SSH 2FA: redenumire refuzată", r.status_code == 403 and code(r) == "host.needs2faNoToken", r.text)
        r = await t.delete("/api/integration/hosts/%d" % pdu)
        check("host SSH 2FA: retragere refuzată", r.status_code == 403 and await host(pdu) is not None, r.text)
        await db.execute("UPDATE hosts SET require_2fa=0 WHERE id=?", pdu)

        # ── 5. jump ──────────────────────────────────────────────────────────────────────────
        jb = dict(ok_ssh, name="sw-jump", connection_type="ssh-jump")
        for via in (agent_out, 999999, sw1, 0):
            r = await t.post("/api/integration/hosts", json=dict(jb, via_host_id=via))
            check("jump prin #%s (din afară / inexistent / non-agent / lipsă) → 400 integration.badVia" % via,
                  r.status_code == 400 and code(r) == "integration.badVia", r.text)
        r = await t.post("/api/integration/hosts", json=dict(jb, via_host_id=agent_2fa))
        check("jump printr-un host 2FA → 403 host.needs2faNoToken (INV-04: pivotul cere step-up)",
              r.status_code == 403 and code(r) == "host.needs2faNoToken", r.text)
        r = await t.post("/api/integration/hosts", json=dict(jb, via_host_id=agent))
        check("jump printr-un host-agent din rădăcină → 200", r.status_code == 200
              and (await host(r.json()["id"]))["via_host_id"] == agent, r.text)
        jump_id = r.json().get("id")
        r = await t.post("/api/integration/hosts", json={"name": "tj", "connection_type": "telnet-jump",
                                                         "hostname": "10.0.0.30", "via_host_id": agent})
        check("telnet-jump prin host-agent din rădăcină → 200", r.status_code == 200, r.text)

        # ── listare / citire: credenţialul nu apare ──────────────────────────────────────────
        lst = (await t.get("/api/integration/hosts")).json()
        seen_json.append(json.dumps(lst))
        ids = {h["id"] for h in lst}
        check("hosts + remote vede şi hosturile SSH/telnet de sub rădăcină (şi cel adăugat de om)",
              {sw1, pdu, tel, jump_id, human_ssh, agent} <= ids, repr(sorted(ids)))
        check("…dar nu pe cel din afara rădăcinii", agent_out not in ids)
        g = await t.get("/api/integration/hosts/%d" % sw1)
        seen_json.append(g.text)
        check("GET host SSH: has_credential, amprentă", g.json().get("has_credential") is True
              and g.json().get("host_key_fingerprint") == hk_fp, g.text)
        r = await t.patch("/api/integration/hosts/%d" % sw1, json={"name": "sw-1b", "tags": "core"})
        seen_json.append(r.text)
        check("PATCH de etichetă pe host SSH → 200", r.status_code == 200 and (await host(sw1))["name"] == "sw-1b", r.text)
        r = await t.patch("/api/integration/hosts/%d" % sw1, json={"folder": long_sub})
        check("PATCH cu folder compus > 120 → 400 enroll.badFolder, folderul neschimbat", r.status_code == 400
              and code(r) == "enroll.badFolder" and (await host(sw1))["folder"] == "kolokat/dc1/switches", r.text)
        r = await t.patch("/api/integration/hosts/%d" % sw1, json={"hostname": "6.6.6.6", "credential": "x"})
        check("PATCH-ul de integrare ignoră câmpurile de conexiune (nu mută ţinta)", (await host(sw1))["hostname"] == "10.0.0.11"
              and hostmodel.decode_credential((await host(sw1))["credential_encrypted"]) == {"password": SECRET_PW})

        # ── PUT credential ───────────────────────────────────────────────────────────────────
        r = await t.put("/api/integration/hosts/%d/credential" % sw1, json={"credential": "NEW-pw-rotated"})
        seen_json.append(r.text)
        h = await host(sw1)
        check("parolă înlocuită (pin prezent, aceeaşi metodă) → 200", r.status_code == 200
              and hostmodel.decode_credential(h["credential_encrypted"]) == {"password": "NEW-pw-rotated"}
              and h["known_hosts"] == hk, r.text)
        check("audit: înlocuirea înregistrată, fără parolă", await audit_has("credential of host #%d replaced" % sw1)
              and not await db.fetchone("SELECT 1 FROM audit_log WHERE detail LIKE ?", "%NEW-pw-rotated%"))
        r = await t.put("/api/integration/hosts/%d/credential" % sw1, json={"credential": "y", "host_key": hk2})
        check("altă cheie de host decât pinul → 409 integration.hostKeyConflict, nimic scris", r.status_code == 409
              and code(r) == "integration.hostKeyConflict"
              and hostmodel.decode_credential((await host(sw1))["credential_encrypted"]) == {"password": "NEW-pw-rotated"},
              r.text)
        r = await t.put("/api/integration/hosts/%d/credential" % sw1, json={"credential_policy": "ask"})
        check("PUT cu ask → 400 badCredentialPolicy, credenţialul rămâne", r.status_code == 400
              and code(r) == "integration.badCredentialPolicy"
              and hostmodel.decode_credential((await host(sw1))["credential_encrypted"]) == {"password": "NEW-pw-rotated"}
              and (await host(sw1))["credential_policy"] == "stored", r.text)
        # host pus de un om pe `ask`: PUT fără politică moşteneşte `ask` → refuzat şi el
        await db.execute("UPDATE hosts SET credential_policy='ask' WHERE id=?", tel)
        r = await t.put("/api/integration/hosts/%d/credential" % tel, json={"credential": "x"})
        check("PUT pe host `ask` fără politică → 400 badCredentialPolicy", r.status_code == 400
              and code(r) == "integration.badCredentialPolicy", r.text)
        r = await t.put("/api/integration/hosts/%d/credential" % tel,
                        json={"credential": SECRET_PW, "credential_policy": "stored"})
        check("…cu politica stored explicită → 200", r.status_code == 200, r.text)
        # hostul adăugat de om: cheie, pin învăţat (simulăm TOFU) → parolă cere host_key
        await db.execute("UPDATE hosts SET known_hosts=? WHERE id=?", hk2, human_ssh)
        r = await t.put("/api/integration/hosts/%d/credential" % human_ssh,
                        json={"auth_method": "password", "credential": SECRET_PW})
        check("cheie → parolă fără host_key → 400 hostKeyRequired (pinul putea fi TOFU)", r.status_code == 400
              and code(r) == "integration.hostKeyRequired" and (await host(human_ssh))["auth_method"] == "key", r.text)
        r = await t.put("/api/integration/hosts/%d/credential" % human_ssh,
                        json={"auth_method": "password", "credential": SECRET_PW, "host_key": hk})
        check("cheie → parolă cu host_key ≠ pinul → 409 hostKeyConflict, nimic scris", r.status_code == 409
              and code(r) == "integration.hostKeyConflict" and (await host(human_ssh))["auth_method"] == "key"
              and (await host(human_ssh))["known_hosts"] == hk2, r.text)
        r = await t.put("/api/integration/hosts/%d/credential" % human_ssh,
                        json={"auth_method": "password", "credential": SECRET_PW, "host_key": hk2})
        check("cheie → parolă cu host_key = pinul → 200", r.status_code == 200
              and (await host(human_ssh))["auth_method"] == "password", r.text)
        # INV-03: host SSH pus de un OM, fără pin, cu alarmă de prim contact în aşteptare. Un token
        # (posibil furat) nu pinează nimic şi nu stinge alarma, nici cu host_key trimis.
        alarm = json.dumps({"first": True, "fingerprint": hk_fp})
        await db.execute("UPDATE hosts SET known_hosts=NULL, hostkey_alarm=? WHERE id=?", alarm, human_ssh)
        before = dict(await host(human_ssh))
        for body in ({"credential": SECRET_PW},
                     {"credential": SECRET_PW, "host_key": hk},
                     {"auth_method": "key", "credential": priv, "passphrase": SECRET_PP, "host_key": hk2}):
            r = await t.put("/api/integration/hosts/%d/credential" % human_ssh, json=body)
            seen_json.append(r.text)
            check("fără pin (%s) → 409 integration.hostKeyUnpinned" % ("cu host_key" if "host_key" in body else "fără host_key"),
                  r.status_code == 409 and code(r) == "integration.hostKeyUnpinned", r.text)
        after = dict(await host(human_ssh))
        check("…nimic scris: fără pin, alarma încă pusă, credenţialul neschimbat",
              after["known_hosts"] is None and after["hostkey_alarm"] == alarm
              and after["credential_encrypted"] == before["credential_encrypted"]
              and after["auth_method"] == before["auth_method"], repr(after))
        # omul confirmă cheia (pin + alarmă stinsă) → tokenul poate roti parola
        await db.execute("UPDATE hosts SET known_hosts=?, hostkey_alarm=NULL WHERE id=?", hk, human_ssh)
        r = await t.put("/api/integration/hosts/%d/credential" % human_ssh,
                        json={"auth_method": "key", "credential": priv, "passphrase": SECRET_PP, "host_key": hk})
        seen_json.append(r.text)
        check("după confirmarea omului, cu host_key = pinul → 200, pinul neatins", r.status_code == 200
              and (await host(human_ssh))["known_hosts"] == hk, r.text)

        # jump: pivotul e re-verificat la fiecare scriere de credenţial (INV-04/INV-06)
        r = await t.put("/api/integration/hosts/%d/credential" % jump_id, json={"credential": "jump-pw-1"})
        check("ssh-jump: credenţial înlocuit cu pivot valid → 200", r.status_code == 200, r.text)
        for col, bad, good in (("require_2fa", 1, 0), ("crown_jewel", 1, 0), ("folder", "productie", "kolokat")):
            await db.execute("UPDATE hosts SET %s=? WHERE id=?" % col, bad, agent)
            try:
                r = await t.put("/api/integration/hosts/%d/credential" % jump_id, json={"credential": "jump-pw-2"})
                cred = hostmodel.decode_credential((await host(jump_id))["credential_encrypted"])
            finally:
                await db.execute("UPDATE hosts SET %s=? WHERE id=?" % col, good, agent)
            check("pivot cu %s=%r → 400 integration.badVia, nimic scris" % (col, bad), r.status_code == 400
                  and code(r) == "integration.badVia" and cred == {"password": "jump-pw-1"}, r.text)
        # cursă: pivotul devine Require-2FA între verificare şi scriere → scrierea condiţionată refuză
        real_v = hosts_api._integration_via

        async def via_then_flip(*a, **kw):
            res = await real_v(*a, **kw)
            await db.execute("UPDATE hosts SET require_2fa=1 WHERE id=?", agent)
            return res
        hosts_api._integration_via = via_then_flip
        try:
            r = await t.put("/api/integration/hosts/%d/credential" % jump_id, json={"credential": "jump-pw-3"})
        finally:
            hosts_api._integration_via = real_v
            await db.execute("UPDATE hosts SET require_2fa=0 WHERE id=?", agent)
        check("pivot devenit 2FA în timpul cererii → 409 changedMeanwhile, nimic scris", r.status_code == 409
              and code(r) == "integration.changedMeanwhile"
              and hostmodel.decode_credential((await host(jump_id))["credential_encrypted"]) == {"password": "jump-pw-1"},
              r.text)
        r = await t.put("/api/integration/hosts/%d/credential" % tel, json={"credential": "telnet-nou"})
        check("telnet: parolă înlocuită", r.status_code == 200
              and hostmodel.decode_credential((await host(tel))["credential_encrypted"]) == {"password": "telnet-nou"}, r.text)
        r = await t.put("/api/integration/hosts/%d/credential" % agent, json={"credential": "x"})
        check("host-agent: nimic de înlocuit → 400 integration.notRemote", r.status_code == 400
              and code(r) == "integration.notRemote", r.text)
        r = await t.put("/api/integration/hosts/%d/credential" % agent_out, json={"credential": "x"})
        check("host din afara rădăcinii → 404", r.status_code == 404, r.text)
        # cursă: un om mută ţinta între citire şi scriere → nimic scris (INV-01)
        real = db.fetchone
        flipped = {"done": False}

        async def racing(sql, *args):
            row = await real(sql, *args)
            if not flipped["done"] and sql.startswith("SELECT * FROM hosts WHERE id=?") and args == (tel,):
                flipped["done"] = True
                await db.execute("UPDATE hosts SET hostname='10.9.9.9' WHERE id=?", tel)
            return row
        db.fetchone = racing
        try:
            r = await t.put("/api/integration/hosts/%d/credential" % tel, json={"credential": "spre-tinta-noua"})
        finally:
            db.fetchone = real
        check("ţinta mutată între timp → 409 integration.changedMeanwhile, parola nu se scrie",
              r.status_code == 409 and code(r) == "integration.changedMeanwhile"
              and hostmodel.decode_credential((await host(tel))["credential_encrypted"]) == {"password": "telnet-nou"},
              r.text)

        # ── retragerea unui host SSH ─────────────────────────────────────────────────────────
        r = await t.delete("/api/integration/hosts/%d" % pdu)
        check("retragere host SSH → şters", r.status_code == 200 and r.json()["retired"] is True
              and await host(pdu) is None, r.text)

    # ── înrolare prin token: folderul compus trece prin aceeaşi limită (authz.FOLDER_MAX) ──────
    async with bearer(etok) as t:
        n_eg = (await db.fetchone("SELECT COUNT(*) AS n FROM enroll_groups"))["n"]
        r = await t.post("/api/enroll-tokens", json={"folder": "/".join(["b" * 40] * 4)})
        check("token enroll cu folder compus > 120 → 400 enroll.badFolder, nimic emis", r.status_code == 400
              and code(r) == "enroll.badFolder"
              and (await db.fetchone("SELECT COUNT(*) AS n FROM enroll_groups"))["n"] == n_eg, r.text)
        r = await t.post("/api/enroll-tokens", json={"folder": "dc1/rack-4"})
        check("…un subfolder normal se emite (200)", r.status_code == 200, r.text)

    # ── token doar `remote`: creează, dar nu are rutele `hosts` ──────────────────────────────
    async with bearer(rtok) as t:
        r = await t.post("/api/integration/hosts", json=dict(ok_ssh, name="doar-remote"))
        check("token doar remote creează", r.status_code == 200, r.text)
        r = await t.get("/api/integration/hosts")
        check("…dar nu listează (cere `hosts`)", r.status_code == 403 and code(r) == "token.missingScope", r.text)

    # ── creatorul pierde `hosts.remote` → tokenul se opreşte ─────────────────────────────────
    await db.execute("INSERT INTO roles(key, name, description, perms, builtin, created, updated)"
                     " VALUES(NULL, 'fara-remote', '', ?, 0, ?, 0)",
                     json.dumps(["hosts.create", "hosts.sync", "host.view", "host.edit", "host.admin"]),
                     time.time())
    rid = (await db.fetchone("SELECT id FROM roles WHERE name='fara-remote'"))["id"]
    await db.execute("UPDATE role_bindings SET role_id=?", rid)
    authz.bump_epoch()
    async with bearer(tok) as t:
        r = await t.post("/api/integration/hosts", json=dict(ok_ssh, name="dupa-retrogradare"))
        check("creator fără hosts.remote → creare refuzată", r.status_code == 403, r.text)
        ids = {h["id"] for h in (await t.get("/api/integration/hosts")).json()} \
            if (await t.get("/api/integration/hosts")).status_code == 200 else set()
        check("…şi hosturile SSH ies din raza tokenului", sw1 not in ids, repr(ids))

    # ── 3. niciun secret în vreun răspuns ────────────────────────────────────────────────────
    blob = "\n".join(seen_json)
    leaked = [s[:12] for s in secrets if s and s in blob]
    check("credenţialele nu apar în NICIUN răspuns de integrare", not leaked, repr(leaked))
    check("niciun blob criptat / pin brut în răspunsuri", "credential_encrypted" not in blob
          and "known_hosts" not in blob and "token_hash" not in blob)
    check("numărul de hosturi a crescut doar cu creările reuşite",
          (await db.fetchone("SELECT COUNT(*) AS n FROM hosts"))["n"] > n_before)

    check("TOKEN_NEVER neschimbat; hosts.remote nu e în el, dar nici host.edit / hosts.create nu ies",
          {"hosts.create", "host.edit", "host.admin"} <= authz.TOKEN_NEVER
          and "hosts.remote" not in authz.TOKEN_NEVER)
    print(f"\n{ok}/{total}")
    return ok == total


async def run():
    try:
        return await main()
    finally:
        await db.close()


if __name__ == "__main__":
    sys.exit(0 if asyncio.run(run()) else 1)
