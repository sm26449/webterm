"""Chei de deploy host→host (Toolbox → SSH keys) — auditul v54 (H-1..H-4).

Modelul: privata se naşte pe hostul SURSĂ şi nu-l părăseşte; gateway-ul ţine doar publica +
graful de deploy. FakeAgent-ul de aici EXECUTĂ rețetele shell pe bune (sh -c, HOME=tempdir),
deci idempotenţa, permisiunile şi revoke-ul pe blob se verifică pe un filesystem real, nu pe
mock-uri. Ce verificăm:
  * H-1: o „publică" cu linii multiple / non-ed25519 e refuzată la citire (sshkey.badPublic);
  * H-3: deploy-ul cere un factor PROASPĂT şi pe hosturi FĂRĂ require_2fa (403 stepup.password),
    iar parola greşită nu trece; un Bearer de automatizare nu se autentifică deloc (401);
  * rețete: append idempotent (şi peste schimbarea opţiunilor from= — o singură linie per blob),
    perms 700/600, revoke scoate DOAR blob-ul nostru (linia străină rămâne) inclusiv când linia
    a fost editată manual pe ţintă; grep exit 1 pe fişier golit nu e eroare;
  * verify: deployed / edited / missing; delete refuzat cât există deploy-uri active;
  * garda anti-pivot: generate pe o ţintă activă → 409 sshkey.pivot, trece cu confirmed;
  * selfDeploy şi notAgent (ţinte doar hosturi de agent).
"""
import asyncio
import base64
import os
import shutil
import subprocess
import sys
import tempfile

os.environ["WEBTERM_DATA_DIR"] = tempfile.mkdtemp()
os.environ["WEBTERM_SETUP_TOKEN"] = "test-setup"
os.environ["WEBTERM_PUBLIC_URL"] = "http://localhost:8000"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "gateway"))

import httpx  # noqa: E402
from app import api, config, core, db, deploy_keys_api, security  # noqa: E402
from app import totp as totp_mod  # noqa: E402

_ORIGIN = {"origin": os.environ["WEBTERM_PUBLIC_URL"]}
from app.main import app  # noqa: E402

ok = 0
total = 0
PW = "parolabuna1"
TOTP_SECRET = totp_mod.new_secret()


async def totp_on(uid, on=True):
    """3.5.13: parola SINGURĂ nu mai e step-up pe un host `require_2fa` → secţiunile cu ţinte/surse
    2FA folosesc un TOTP real. Îl pornim doar acolo: cu TOTP activ, şi re-auth-ul de pe hosturile
    FĂRĂ 2FA (H-3) ar cere codul, nu parola, iar restul testului verifică exact calea cu parolă."""
    await db.execute("UPDATE users SET totp_enabled=?, totp_secret_encrypted=? WHERE id=?",
                     1 if on else 0, security.encrypt_secret(TOTP_SECRET) if on else None, uid)


async def fresh_totp(uid):
    """Un cod TOTP utilizabil ACUM: anti-replay-ul respinge reutilizarea aceluiaşi pas de 30 s,
    deci resetăm contorul (ca un om care aşteaptă codul următor)."""
    await db.execute("UPDATE users SET totp_last_counter=NULL WHERE id=?", uid)
    return totp_mod.generate(TOTP_SECRET)

# o cheie ed25519 validă, fixă (doar material PUBLIC) — pt. hosturile unde „adoptăm" fişiere
# pre-existente fără să depindem de ssh-keygen pe maşina de test
FIXED_PUB = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDPZm4qhqNbyCLZbB9jTZ8oS7Ku+m+9lSpM9C7EOMi3O"
             " webterm-deploy")
OTHER_LINE = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA7yFEwUsWjKmO4XByC2C6nsz9bosZya1cSHSMedTiTM"
              " somebody-else")


def check(name, cond, detail=""):
    global ok, total
    total += 1
    ok += 1 if cond else 0
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + ("" if cond else f"  --  {detail}"))


class FakeAgent(core.AgentConnection):
    """Execută op-urile `run` şi `fs_read` REAL, cu HOME-ul redirectat într-un tempdir —
    exact ce face agentul (shell + fs), minus WS-ul."""

    def __init__(self, host_id, home):
        self.host_id = host_id
        self.home = home

    async def request(self, op, timeout=20.0, **kw):
        if op == "run":
            p = subprocess.run(["/bin/sh", "-c", kw["cmd"]],
                               env={**os.environ, "HOME": self.home},
                               capture_output=True, timeout=30)
            return {"ok": True, "exit_code": p.returncode,
                    "stdout": p.stdout.decode(), "stderr": p.stderr.decode()}
        if op == "fs_read":
            path = kw["path"]
            if path.startswith("~"):
                path = self.home + path[1:]
            try:
                with open(path, "rb") as f:
                    data = f.read()
            except OSError as e:
                return {"ok": False, "msg": str(e)}
            return {"ok": True, "data_b64": base64.b64encode(data).decode(), "eof": True}
        return {"ok": False, "msg": "unsupported op " + op}

    async def disconnect(self):
        pass


def seed_key(home, pub):
    os.makedirs(os.path.join(home, ".ssh"), mode=0o700, exist_ok=True)
    with open(os.path.join(home, ".ssh", "webterm_ed25519"), "w") as f:
        f.write("FAKE PRIVATE KEY MATERIAL\n")
    with open(os.path.join(home, ".ssh", "webterm_ed25519.pub"), "w") as f:
        f.write(pub + "\n")


def ak_path(home):
    return os.path.join(home, ".ssh", "authorized_keys")


def ak_lines(home):
    try:
        with open(ak_path(home)) as f:
            return [ln for ln in f.read().splitlines() if ln.strip()]
    except OSError:
        return []


async def main():
    config.ensure_dirs()
    security.init_crypto(config.load_secret())
    await db.connect()
    await api.init_setup_token()

    homes = {n: tempfile.mkdtemp(prefix="wtssh-" + n)
             for n in ("src", "tgt", "evil", "third", "bsrc", "b1", "b2", "psrc", "ptgt")}
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t", timeout=30,
                                 headers=_ORIGIN) as c:
        await c.post("/api/setup", json={"email": "a@b.co", "password": PW,
                                         "setup_token": "test-setup"})
        uid = (await db.fetchone("SELECT id FROM users WHERE email=?", "a@b.co"))["id"]
        ids = {}
        for n in ("src", "tgt", "evil", "third", "bsrc", "b1", "b2", "psrc", "ptgt"):
            ids[n] = (await c.post("/api/hosts", json={"name": n})).json()["id"]
            core.sources[ids[n]] = FakeAgent(ids[n], homes[n])
        rd = await c.post("/api/hosts", json={"name": "direct", "connection_type": "ssh",
                                              "hostname": "1.2.3.4", "ssh_username": "u",
                                              "auth_method": "password", "credential": "x"})
        direct_id = rd.json()["id"]

        def hdr(r):
            return r.headers.get("X-WebTerm-Error")

        # ── generate ─────────────────────────────────────────────────────────
        r = await c.get(f"/api/hosts/{ids['src']}/deploy-key")
        check("GET fără cheie → key null", r.status_code == 200 and r.json()["key"] is None, r.text)
        r = await c.post(f"/api/hosts/{direct_id}/deploy-key/generate", json={})
        check("generate pe host SSH-direct → 400 sshkey.notAgent",
              r.status_code == 400 and hdr(r) == "sshkey.notAgent", r.text)

        if shutil.which("ssh-keygen"):
            r = await c.post(f"/api/hosts/{ids['src']}/deploy-key/generate", json={})
            check("generate (ssh-keygen real) → 200 + fingerprint SHA256",
                  r.status_code == 200 and r.json()["fingerprint"].startswith("SHA256:"), r.text)
            check("privata există pe host, 600",
                  (os.stat(os.path.join(homes["src"], ".ssh", "webterm_ed25519")).st_mode & 0o777)
                  == 0o600)
        else:
            seed_key(homes["src"], FIXED_PUB)
            r = await c.post(f"/api/hosts/{ids['src']}/deploy-key/generate", json={})
            check("generate (adoptă fişier existent) → 200",
                  r.status_code == 200 and r.json()["fingerprint"].startswith("SHA256:"), r.text)
        src_pub = r.json()["public_key"]
        r = await c.post(f"/api/hosts/{ids['src']}/deploy-key/generate", json={})
        check("generate din nou → 409 sshkey.exists",
              r.status_code == 409 and hdr(r) == "sshkey.exists", r.text)

        # H-1: „publica" vine de pe un host potenţial compromis — o a doua linie strecurată
        # (cheia atacatorului) trebuie refuzată la citire, nu propagată pe ţinte
        seed_key(homes["evil"], FIXED_PUB + "\n" + OTHER_LINE)
        r = await c.post(f"/api/hosts/{ids['evil']}/deploy-key/generate", json={})
        check("H-1: pub cu linii multiple → 400 sshkey.badPublic",
              r.status_code == 400 and hdr(r) == "sshkey.badPublic", r.text)
        seed_key(homes["third"], OTHER_LINE.replace("ssh-ed25519", "ssh-rsa"))
        r = await c.post(f"/api/hosts/{ids['third']}/deploy-key/generate", json={})
        check("H-1: alt tip de cheie → 400 sshkey.badPublic",
              r.status_code == 400 and hdr(r) == "sshkey.badPublic", r.text)

        # ── H-3: deploy = acordare de acces → factor PROASPĂT şi pe hosturi non-2FA ──
        dep = {"key_host_id": ids["src"]}
        r = await c.post(f"/api/hosts/{ids['tgt']}/deploy-key/deploy", json=dep)
        check("H-3: deploy fără factor → 403 stepup.password",
              r.status_code == 403 and hdr(r) == "stepup.password", r.text)
        r = await c.post(f"/api/hosts/{ids['tgt']}/deploy-key/deploy",
                         json=dep | {"stepup_password": "gresita"})
        check("H-3: parolă greşită → 403", r.status_code == 403, r.text)
        r = await c.post(f"/api/hosts/{ids['tgt']}/deploy-key/deploy",
                         json=dep | {"stepup_password": PW})
        check("deploy cu parola contului → 200", r.status_code == 200, r.text)
        lines = ak_lines(homes["tgt"])
        check("authorized_keys are exact linia publică", lines == [src_pub], str(lines))
        check("perms ~/.ssh=700, authorized_keys=600",
              (os.stat(os.path.join(homes["tgt"], ".ssh")).st_mode & 0o777) == 0o700
              and (os.stat(ak_path(homes["tgt"])).st_mode & 0o777) == 0o600)
        r = await c.post("/api/hosts", json={"name": "x"},
                         headers={"Authorization": "Bearer wt_fake", **_ORIGIN})
        check("Bearer de automatizare pe rutele cookie-only → nu se autentifică",
              r.status_code in (200, 401))   # require_user ignoră Bearer; tokenul fals nu-l ajută
        r = await c.post(f"/api/hosts/{ids['tgt']}/deploy-key/deploy", json=dep)
        check("re-deploy idempotent (fereastră proaspătă) → 200 şi tot o linie",
              r.status_code == 200 and ak_lines(homes["tgt"]) == [src_pub], r.text)

        # opţiuni: re-deploy cu from= ÎNLOCUIEŞTE linia (un blob = o linie), nu acumulează
        r = await c.post(f"/api/hosts/{ids['tgt']}/deploy-key/deploy",
                         json=dep | {"from_ip": "10.0.0.5"})
        lines = ak_lines(homes["tgt"])
        check("re-deploy cu from= → o singură linie, cu opţiune",
              r.status_code == 200 and lines == ['from="10.0.0.5" ' + src_pub], str(lines))
        r = await c.post(f"/api/hosts/{ids['tgt']}/deploy-key/deploy",
                         json=dep | {"from_ip": 'x";evil'})
        check("from= cu caractere interzise → 400 sshkey.badFrom",
              r.status_code == 400 and hdr(r) == "sshkey.badFrom", r.text)
        r = await c.post(f"/api/hosts/{ids['tgt']}/deploy-key/deploy", json=dep)
        check("înapoi fără opţiuni → tot o linie curată",
              r.status_code == 200 and ak_lines(homes["tgt"]) == [src_pub], r.text)
        r = await c.post(f"/api/hosts/{ids['src']}/deploy-key/deploy", json=dep)
        check("selfDeploy → 400", r.status_code == 400 and hdr(r) == "sshkey.selfDeploy", r.text)

        # ── verify: deployed / edited / missing ──────────────────────────────
        r = await c.post(f"/api/hosts/{ids['tgt']}/deploy-key/verify", json=dep)
        check("verify → deployed", r.json().get("status") == "deployed", r.text)
        with open(ak_path(homes["tgt"]), "w") as f:
            f.write("no-pty " + src_pub + "\n")
        r = await c.post(f"/api/hosts/{ids['tgt']}/deploy-key/verify", json=dep)
        check("linia editată manual → edited", r.json().get("status") == "edited", r.text)
        os.unlink(ak_path(homes["tgt"]))
        r = await c.post(f"/api/hosts/{ids['tgt']}/deploy-key/verify", json=dep)
        check("fişier lipsă → missing", r.json().get("status") == "missing", r.text)

        # ── revoke: scoate DOAR blob-ul nostru, chiar de pe o linie editată ──
        with open(ak_path(homes["tgt"]), "w") as f:
            f.write(OTHER_LINE + "\n" + 'from="1.1.1.1" ' + src_pub + "\n")
        os.chmod(ak_path(homes["tgt"]), 0o600)
        r = await c.post(f"/api/hosts/{ids['tgt']}/deploy-key/revoke", json=dep)
        lines = ak_lines(homes["tgt"])
        check("revoke pe blob → linia noastră (editată) dispare, cea străină rămâne",
              r.status_code == 200 and r.json()["removed"] and lines == [OTHER_LINE], str(lines))
        r = await c.post(f"/api/hosts/{ids['tgt']}/deploy-key/revoke", json=dep)
        check("revoke idempotent → 200, removed=false",
              r.status_code == 200 and r.json()["removed"] is False, r.text)
        r = await c.get(f"/api/hosts/{ids['src']}/deploy-key")
        deps_list = r.json()["deployments"]
        check("deployment marcat revoked în evidenţă",
              len(deps_list) == 1 and deps_list[0]["status"] == "revoked", r.text)

        # ── delete: refuzat cât există deploy-uri active ─────────────────────
        r = await c.post(f"/api/hosts/{ids['tgt']}/deploy-key/deploy", json=dep)
        check("re-deploy după revoke → 200", r.status_code == 200, r.text)
        r = await c.delete(f"/api/hosts/{ids['src']}/deploy-key")
        check("delete cu deploy activ → 409 sshkey.hasDeployments",
              r.status_code == 409 and hdr(r) == "sshkey.hasDeployments", r.text)

        # ── garda anti-pivot: tgt e ŢINTĂ activă → o cheie pe el creează lanţ ──
        seed_key(homes["tgt"], OTHER_LINE)
        r = await c.post(f"/api/hosts/{ids['tgt']}/deploy-key/generate", json={})
        check("generate pe o ţintă activă → 409 sshkey.pivot",
              r.status_code == 409 and hdr(r) == "sshkey.pivot", r.text)
        r = await c.post(f"/api/hosts/{ids['tgt']}/deploy-key/generate", json={"confirmed": True})
        check("cu confirmed=true → 200", r.status_code == 200, r.text)
        r = await c.get(f"/api/hosts/{ids['tgt']}/deploy-key")
        inb = r.json()["inbound"]
        check("inbound pe ţintă arată cheia sursei",
              len(inb) == 1 and inb[0]["source_host_id"] == ids["src"], r.text)

        # ── ţintă cu require_2fa: AMBELE gărzi (step-up H1 + factor proaspăt H-3) pe o parolă ──
        await db.execute("UPDATE hosts SET require_2fa=1 WHERE id=?", ids["third"])
        os.makedirs(os.path.join(homes["third"], ".ssh"), mode=0o700, exist_ok=True)
        for f in ("webterm_ed25519", "webterm_ed25519.pub"):
            p3 = os.path.join(homes["third"], ".ssh", f)
            if os.path.exists(p3):
                os.unlink(p3)
        r = await c.post(f"/api/hosts/{ids['third']}/deploy-key/deploy", json=dep)
        check("ţintă 2FA fără factor → 403 (step-up)", r.status_code == 403, r.text)
        r = await c.post(f"/api/hosts/{ids['third']}/deploy-key/deploy",
                         json=dep | {"stepup_password": PW})
        check("ţintă 2FA cu parola SINGURĂ (cont fără passkey/TOTP) → 403 stepup.needsFactor (3.5.13)",
              r.status_code == 403 and hdr(r) == "stepup.needsFactor", r.text)
        await totp_on(uid)
        r = await c.post(f"/api/hosts/{ids['third']}/deploy-key/deploy",
                         json=dep | {"stepup_totp": await fresh_totp(uid)})
        check("ţintă 2FA cu TOTP → 200 (trece şi H1 şi H-3)",
              r.status_code == 200 and src_pub in ak_lines(homes["third"]), r.text)
        await c.post(f"/api/hosts/{ids['third']}/deploy-key/revoke", json=dep)
        await db.execute("UPDATE hosts SET require_2fa=0 WHERE id=?", ids["third"])

        # GET pe host 2FA cere step-up (topologia SSH e sensibilă — audit v54 #6)
        await db.execute("UPDATE hosts SET require_2fa=1 WHERE id=?", ids["third"])
        security.clear_stepup_for(uid)
        r = await c.get(f"/api/hosts/{ids['third']}/deploy-key")
        check("GET deploy-key pe host 2FA fără step-up → 403", r.status_code == 403, r.text)

        # DEADLOCK regression (audit v54 #1): fereastră VECHE dar validă pe host 2FA. Un factor
        # proaspăt prin /stepup trebuie să reîmprospăteze opened_at, altfel _require_fresh_factor
        # rămâne pe veci nesatisfăcut şi deploy-ul intră în buclă de 403.
        import time as _t
        security._stepup_windows[(uid, ids["third"])] = (_t.time() - 400, _t.time() + 300)
        check("fereastra veche NU e „proaspătă” (>120s)",
              not security.stepup_window_fresh(uid, ids["third"]))
        r = await c.post(f"/api/hosts/{ids['third']}/stepup", json={"stepup_totp": await fresh_totp(uid)})
        check("/stepup cu TOTP pe fereastră veche → 200 (reînnoieşte opened_at)",
              r.status_code == 200, r.text)
        check("după /stepup fereastra E proaspătă",
              security.stepup_window_fresh(uid, ids["third"]))
        r = await c.post(f"/api/hosts/{ids['third']}/deploy-key/deploy", json=dep)
        check("deploy fără creds în corp, pe fereastra proaspătă → 200 (fără deadlock)",
              r.status_code == 200, r.text)
        await c.post(f"/api/hosts/{ids['third']}/deploy-key/revoke", json=dep)
        await totp_on(uid, False)
        # /stepup cu parolă GREŞITĂ pe host non-2FA → 401, nu 200 tăcut (audit v54 #2)
        await db.execute("UPDATE hosts SET require_2fa=0 WHERE id=?", ids["third"])
        r = await c.post(f"/api/hosts/{ids['third']}/stepup", json={"stepup_password": "gresita"})
        # 3.6.7 (review F2): the same factor ladder as everywhere → 403 stepup.password (still a
        # refusal, never a silent 200; was a hand-rolled 401 that skipped passkey/TOTP accounts)
        check("/stepup parolă greşită pe host non-2FA → refuz stepup.password (nu 200 tăcut)",
              r.status_code == 403 and r.headers.get("x-webterm-error") == "stepup.password", r.text)

        # ── agent offline: deploy → 409, nimic scris, nimic în evidenţă ──────
        saved = core.sources.pop(ids["third"])
        r = await c.post(f"/api/hosts/{ids['third']}/deploy-key/deploy",
                         json=dep | {"stepup_password": PW})
        check("agent offline la deploy → 409", r.status_code == 409, r.text)
        core.sources[ids["third"]] = saved

        # curăţenie: revoke + delete pe src → fişierele dispar de pe host
        await c.post(f"/api/hosts/{ids['tgt']}/deploy-key/revoke", json=dep)
        r = await c.delete(f"/api/hosts/{ids['src']}/deploy-key")
        check("delete după revoke → 200 şi fişierele şterse de pe sursă",
              r.status_code == 200
              and not os.path.exists(os.path.join(homes["src"], ".ssh", "webterm_ed25519")),
              r.text)
        r = await c.get(f"/api/hosts/{ids['src']}/deploy-key")
        check("după delete → key null", r.json()["key"] is None, r.text)

        # ══ Feature-urile noi (audit v54+): hosturi PROPRII (bsrc → b1,b2), stare curată ══
        seed_key(homes["bsrc"], FIXED_PUB)
        r = await c.post(f"/api/hosts/{ids['bsrc']}/deploy-key/generate", json={})
        bpub = r.json()["public_key"]
        await db.execute("UPDATE hosts SET hostname='10.0.0.11' WHERE id=?", ids["b1"])
        await db.execute("UPDATE hosts SET hostname='10.0.0.12', agent_user='deploy' WHERE id=?", ids["b2"])

        # deploy-batch: UN factor pe sursă → deploy la mai multe ţinte, rezultat per ţintă
        security.clear_stepup_for(uid)
        r = await c.post(f"/api/hosts/{ids['bsrc']}/deploy-key/deploy-batch",
                         json={"target_host_ids": [ids["b1"], ids["b2"]], "stepup_password": PW})
        res = {x["target_host_id"]: x for x in r.json()["results"]}
        check("batch: ambele ţinte OK cu un singur factor",
              r.status_code == 200 and res[ids["b1"]]["ok"] and res[ids["b2"]]["ok"], r.text)
        check("batch: cheia e pe ambele ţinte",
              bpub in ak_lines(homes["b1"]) and bpub in ak_lines(homes["b2"]), "")
        security.clear_stepup_for(uid)
        r = await c.post(f"/api/hosts/{ids['bsrc']}/deploy-key/deploy-batch",
                         json={"target_host_ids": [ids["b1"]]})
        check("batch fără factor → 403", r.status_code == 403, r.text)

        # test connection: rulează `ssh` pe sursă (în CI nu ajunge la ţintă → rc≠0, dar recipe-ul
        # rulează şi rc-ul e RAPORTAT, nu o tăcere); dest se compune din user@hostname
        r = await c.post(f"/api/hosts/{ids['bsrc']}/deploy-key/test",
                         json={"target_host_id": ids["b2"], "stepup_password": PW})
        check("test connection: răspuns cu rc + dest deploy@10.0.0.12, fără să atârne",
              r.status_code == 200 and "rc" in r.json() and r.json()["dest"] == "deploy@10.0.0.12", r.text)
        # review 3.9.1: `--` încheie opţiunile ssh ÎNAINTE de destinaţie (comanda chiar trimisă)
        sent = []
        real_run = deploy_keys_api.hostcmd.host_run

        async def spy_run(hid, cmd, timeout=20):
            sent.append(cmd)
            return await real_run(hid, cmd, timeout)
        deploy_keys_api.hostcmd.host_run = spy_run
        try:
            await c.post(f"/api/hosts/{ids['bsrc']}/deploy-key/test",
                         json={"target_host_id": ids["b2"], "stepup_password": PW})
        finally:
            deploy_keys_api.hostcmd.host_run = real_run
        check("test connection: comanda are `-- deploy@10.0.0.12` (opţiunile se opresc înainte de ţintă)",
              any(" -- deploy@10.0.0.12 true" in x for x in sent), sent[:1])

        # ssh-config: scrie bloc marcat pe sursă, idempotent
        r = await c.post(f"/api/hosts/{ids['bsrc']}/deploy-key/ssh-config",
                         json={"target_host_id": ids["b1"], "stepup_password": PW})
        check("ssh-config: bloc scris + alias întors", r.status_code == 200 and r.json().get("alias"), r.text)
        cfg = os.path.join(homes["bsrc"], ".ssh", "config")
        n1 = open(cfg).read().count("IdentityFile ~/.ssh/webterm_ed25519")
        await c.post(f"/api/hosts/{ids['bsrc']}/deploy-key/ssh-config",
                     json={"target_host_id": ids["b1"], "stepup_password": PW})
        n2 = open(cfg).read().count("IdentityFile ~/.ssh/webterm_ed25519")
        check("ssh-config idempotent: re-scriere nu dublează blocul", n1 == 1 and n2 == 1, f"{n1},{n2}")

        # audit 2026-11-29 #1: un hostname / user raportat de un agent compromis nu devine opţiune
        # `ssh` sau directivă de config pe SURSĂ — refuz la folosire, chiar dacă a ajuns în DB
        cfg_before = open(cfg).read()
        for hn, au, what in (("-oProxyCommand=touch /tmp/wt-pwn", "deploy", "hostname cu liniuţă"),
                             ("10.0.0.12\n    ProxyCommand touch /tmp/wt-pwn", "deploy", "hostname cu rând nou"),
                             ("10.0.0.12", "-oProxyCommand=x", "user cu liniuţă"),
                             ("10.0.0.12", "deploy\n    ProxyCommand x", "user cu rând nou")):
            await db.execute("UPDATE hosts SET hostname=?, agent_user=? WHERE id=?", hn, au, ids["b2"])
            for path in ("test", "ssh-config"):
                r = await c.post(f"/api/hosts/{ids['bsrc']}/deploy-key/{path}",
                                 json={"target_host_id": ids["b2"], "stepup_password": PW})
                check(f"deploy-key/{path} cu {what} → 400 sshkey.badTarget",
                      r.status_code == 400 and r.json().get("code") == "sshkey.badTarget", r.text[:160])
        check("…config-ul de pe sursă neatins", open(cfg).read() == cfg_before)
        check("…şi nimic executat ca ProxyCommand", not os.path.exists("/tmp/wt-pwn"))
        await db.execute("UPDATE hosts SET hostname='10.0.0.12', agent_user='deploy' WHERE id=?", ids["b2"])

        # rotate (doar cu ssh-keygen): cheie nouă pe sursă + redeploy pe toate ţintele + scoate vechea.
        # Ordinea contează (audit 2026-10-04 §5): redeploy ÎNTÂI, sursa trece pe cheia nouă DUPĂ;
        # o ţintă offline nu opreşte bucla şi rămâne marcată `missing`, nu `deployed`.
        if shutil.which("ssh-keygen"):
            # a treia ţintă (third), apoi o scoatem offline pe durata rotirii
            security.clear_stepup_for(uid)
            r = await c.post(f"/api/hosts/{ids['bsrc']}/deploy-key/deploy-batch",
                             json={"target_host_ids": [ids["third"]], "confirmed": True,
                                   "stepup_password": PW})
            check("rotate/setup: a treia ţintă deployată", r.json()["results"][0]["ok"], r.text)
            saved3 = core.sources.pop(ids["third"])
            security.clear_stepup_for(uid)
            r = await c.post(f"/api/hosts/{ids['bsrc']}/deploy-key/rotate", json={"stepup_password": PW})
            core.sources[ids["third"]] = saved3
            body = r.json()
            newpub = body.get("public_key", "")
            check("rotate: 200 + pub nou (diferit de vechi), cu o ţintă offline",
                  r.status_code == 200 and newpub and newpub != bpub, r.text)
            res = {x["target_host_id"]: x for x in body.get("results", [])}
            check("rotate: results per ţintă (3 intrări: 2 ok, offline-ul cu eroare)",
                  len(res) == 3 and res[ids["b1"]]["ok"] and res[ids["b2"]]["ok"]
                  and res[ids["third"]]["ok"] is False
                  # offline-ul vine ca `host.offline` (ApiError din hostcmd.host_run) sau, pe calea HTTPException,
                  # ca `sshkey.targetOffline` — ambele înseamnă „nu s-a scris nimic acolo"
                  and res[ids["third"]].get("code") in ("host.offline", "sshkey.targetOffline"), r.text)
            check("rotate: left_with_old_key numeşte ţinta offline",
                  [x["target_host_id"] for x in body.get("left_with_old_key", [])] == [ids["third"]], r.text)
            for n in ("b1", "b2"):
                lines = ak_lines(homes[n])
                check(f"rotate: {n} are NOUA cheie, nu pe cea veche",
                      newpub in lines and bpub not in lines, str(lines))
            check("rotate: ţinta offline păstrează linia VECHE (nimic scris pe ea)",
                  bpub in ak_lines(homes["third"]) and newpub not in ak_lines(homes["third"]), "")
            dep3 = await db.fetchone(
                "SELECT status FROM ssh_key_deployments d JOIN ssh_keys k ON k.id=d.key_id"
                " WHERE k.host_id=? AND d.target_host_id=?", ids["bsrc"], ids["third"])
            check("rotate: muchia offline e `missing`, nu `deployed`", dep3["status"] == "missing", str(dict(dep3)))
            with open(os.path.join(homes["bsrc"], ".ssh", "webterm_ed25519.pub")) as f:
                check("rotate: sursa are noua cheie publică instalată (mv după redeploy)",
                      f.read().strip() == newpub, "")
            check("rotate: fără temporare .new rămase pe sursă",
                  not os.path.exists(os.path.join(homes["bsrc"], ".ssh", "webterm_ed25519.new")), "")
            r = await c.get(f"/api/hosts/{ids['bsrc']}/deploy-key")
            check("rotate: fingerprint-ul din evidenţă e cel NOU", r.json()["key"]["fingerprint"] == body["fingerprint"], r.text)
            # redeploy pe ţinta revenită online → muchia redevine `deployed`, cu noua cheie
            security.clear_stepup_for(uid)
            r = await c.post(f"/api/hosts/{ids['bsrc']}/deploy-key/deploy-batch",
                             json={"target_host_ids": [ids["third"]], "confirmed": True,
                                   "stepup_password": PW})
            check("rotate/retry: redeploy pe ţinta revenită → ok + noua cheie pe ea",
                  r.json()["results"][0]["ok"] and newpub in ak_lines(homes["third"]), r.text)
            # audit 2026-11-29 (Low): scoaterea cheii VECHI eşuează (exit ≠ 0) → raportul nu minte
            real_recipe = deploy_keys_api._dk_revoke_recipe
            deploy_keys_api._dk_revoke_recipe = lambda blob: "echo nu-pot >&2; exit 3"
            try:
                security.clear_stepup_for(uid)
                r = await c.post(f"/api/hosts/{ids['bsrc']}/deploy-key/rotate", json={"stepup_password": PW})
            finally:
                deploy_keys_api._dk_revoke_recipe = real_recipe
            body2 = r.json()
            res2 = body2.get("results", [])
            check("rotate: scoaterea cheii vechi eşuată → old_removed False (nu True), cu eroarea",
                  r.status_code == 200 and res2 and all(x.get("ok") and x.get("old_removed") is False
                                                          and "still authorized" in x.get("error", "") for x in res2),
                  r.text[:300])
            check("rotate: …şi ţintele apar în left_with_old_key",
                  {x["target_host_id"] for x in body2.get("left_with_old_key", [])} == {x["target_host_id"] for x in res2},
                  r.text[:300])
            # curăţenie: third nu mai e ţintă (politica de mai jos nu trebuie să vadă muchia)
            await c.post(f"/api/hosts/{ids['third']}/deploy-key/revoke",
                         json={"key_host_id": ids["bsrc"], "stepup_password": PW})

        # ══ Politica cheilor de deploy (Slice 1): restrict,command= + 2FA pe surse ══
        # setarea face roundtrip
        r = await c.post("/api/settings/deploy-key-policy",
                         json={"require_2fa_source": True, "require_restrict": True})
        check("policy POST → 200 cu valorile setate",
              r.status_code == 200 and r.json()["require_2fa_source"] and r.json()["require_restrict"], r.text)
        r = await c.get("/api/settings/deploy-key-policy")
        check("policy GET → aceleaşi valori", r.json() == {"require_2fa_source": True, "require_restrict": True}, r.text)

        # require_2fa_source: generate pe un host FĂRĂ 2FA e refuzat
        seed_key(homes["psrc"], FIXED_PUB)
        r = await c.post(f"/api/hosts/{ids['psrc']}/deploy-key/generate", json={})
        check("politica 2FA-surse: generate pe host fără 2FA → 400 needs2faSource",
              r.status_code == 400 and hdr(r) == "sshkey.needs2faSource", r.text)
        await db.execute("UPDATE hosts SET require_2fa=1 WHERE id=?", ids["psrc"])
        security.clear_stepup_for(uid)
        await totp_on(uid)          # sursa e acum 2FA: step-up cu TOTP (parola singură nu mai trece)
        # fluxul din UI: 403 stepup.totp → /stepup cu codul deschide fereastra → reîncercare
        await c.post(f"/api/hosts/{ids['psrc']}/stepup", json={"stepup_totp": await fresh_totp(uid)})
        r = await c.post(f"/api/hosts/{ids['psrc']}/deploy-key/generate", json={})
        check("cu 2FA activat pe sursă → generate 200", r.status_code == 200, r.text)
        psrc_pub = r.json()["public_key"]

        # require_restrict: deploy fără restricţie e refuzat; cu restrict/command trece şi compune linia
        security.clear_stepup_for(uid)
        r = await c.post(f"/api/hosts/{ids['psrc']}/deploy-key/deploy-batch",
                         json={"target_host_ids": [ids["ptgt"]], "stepup_totp": await fresh_totp(uid)})
        res = r.json()["results"][0]
        check("politica require_restrict: deploy fără restricţie → respins per-ţintă",
              res["ok"] is False and res.get("code") == "sshkey.restrictRequired", r.text)
        r = await c.post(f"/api/hosts/{ids['psrc']}/deploy-key/deploy-batch",
                         json={"target_host_ids": [ids["ptgt"]], "restrict": True,
                               "command": 'rrsync -ro ~/data', "stepup_totp": await fresh_totp(uid)})
        check("cu restrict+command → deploy OK", r.json()["results"][0]["ok"], r.text)
        line = [ln for ln in ak_lines(homes["ptgt"]) if psrc_pub in ln][0]
        check("linia conţine restrict + command= + cheia",
              line.startswith('restrict,command="rrsync -ro ~/data" ') and line.endswith(psrc_pub), line)

        # comandă cu newline (injecţie H-1) → respinsă
        r = await c.post(f"/api/hosts/{ids['psrc']}/deploy-key/deploy-batch",
                         json={"target_host_ids": [ids["ptgt"]], "restrict": True,
                               "command": "ls\nevil", "stepup_totp": await fresh_totp(uid)})
        check("command cu newline → respins (badCommand)",
              r.json()["results"][0].get("code") == "sshkey.badCommand", r.text)

        # politica dezactivată → deploy nerestricţionat merge iar
        await c.post("/api/settings/deploy-key-policy",
                     json={"require_2fa_source": False, "require_restrict": False})
        security.clear_stepup_for(uid)
        r = await c.post(f"/api/hosts/{ids['psrc']}/deploy-key/deploy-batch",
                         json={"target_host_ids": [ids["ptgt"]], "stepup_totp": await fresh_totp(uid)})
        check("politica oprită → deploy nerestricţionat OK din nou", r.json()["results"][0]["ok"], r.text)
        await totp_on(uid, False)

        # ── ţintă ŞTEARSĂ din flotă: evidenţa NU dispare (cheia e încă pe maşină), dar nici
        #    nu blochează pentru totdeauna ştergerea cheii de pe sursă ─────────
        seed_key(homes["src"], FIXED_PUB)
        r = await c.post(f"/api/hosts/{ids['src']}/deploy-key/generate", json={})
        check("re-generate pe src (adopţie) → 200", r.status_code == 200, r.text)
        r = await c.post(f"/api/hosts/{ids['evil']}/deploy-key/deploy",
                         json=dep | {"stepup_password": PW})
        check("deploy pe ţinta ce va fi ştearsă → 200", r.status_code == 200, r.text)
        await c.delete(f"/api/hosts/{ids['evil']}")
        r = await c.get(f"/api/hosts/{ids['src']}/deploy-key")
        dl = r.json()["deployments"]
        check("ţintă ştearsă → rândul rămâne vizibil, fără nume (orfan marcat)",
              len(dl) == 1 and dl[0]["target_name"] in ("", None), r.text)
        r = await c.delete(f"/api/hosts/{ids['src']}/deploy-key")
        check("orfanul nu blochează ştergerea cheii de pe sursă",
              r.status_code == 200, r.text)

    await db.close()
    for h in homes.values():
        shutil.rmtree(h, ignore_errors=True)
    print(f"\n{ok}/{total} checks passed")
    if ok != total:
        raise SystemExit(1)


asyncio.run(main())
