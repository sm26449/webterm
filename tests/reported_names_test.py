"""Audit 2026-11-29 #1 — numele raportate de agent nu devin opţiuni `ssh` sau directive de config.

  · `netnames.valid_host` / `valid_user`: refuză liniuţă la început, spaţii, control, rând nou;
  · ingestia (`core.reconcile`): un hostname / user invalid e ignorat (valoarea veche rămâne);
  · INV-01: un rând cu credenţial stocat îşi păstrează hostname-ul (agentul nu mută ţinta
    parolei de provisioning raportând alt nume); un rând fără credenţial îl primeşte.
"""
import asyncio
import os
import sys
import tempfile

os.environ["WEBTERM_DATA_DIR"] = tempfile.mkdtemp()
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "gateway"))

from app import config, core, db, deploy_keys_api, netnames, security  # noqa: E402

ok = 0
total = 0


def check(name, cond, detail=""):
    global ok, total
    total += 1
    ok += 1 if cond else 0
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + ("" if cond else f"  --  {detail}"))


class FakeConn:
    def __init__(self, host_id):
        self.host_id = host_id
        self.epoch = "e1"
        self.backend = "tmux"
        self.agent_version = 61
        self.metrics = {}
        self.host_name = "h"
        self.link = {}

    async def request(self, *a, **k):
        raise core.AgentGone()

    async def send_ctrl(self, *a, **k):
        pass


def unit():
    good_h = ["web01", "web01.example.com", "10.0.0.12", "::1", "fd00::5", "a_b.lan", "host."]
    bad_h = ["-oProxyCommand=touch /tmp/x", "-x", "web 01", "web\n    ProxyCommand x", "a\tb",
             "a\x00b", "", " web", "web..x", "x" * 254, "a/b", "a;b", "$(id)", "a@b", None, 5,
             # review 3.9.1 (M2): zona IPv6 acceptă orice după `%`; ssh desparte la ultimul `@`
             "::1%$(touch /tmp/x)", "fe80::1%`id`", "::1%'", "::1%a@evil.example", "fe80::1%eth0"]
    for h in good_h:
        check("valid_host(%r)" % h, netnames.valid_host(h))
    for h in bad_h:
        check("NOT valid_host(%r)" % (h if not isinstance(h, str) else h[:30]), not netnames.valid_host(h))
    # L-3 (audit 3.9.1): conturi LDAP / AD cu punct sau majuscule sunt valide
    # L4 (verificare finală 3.9.1): nume lungi din LDAP / AD (până la limita Linux, 255) şi cifra la început
    for u in ["root", "deploy", "_svc", "a-b_c", "john.doe", "Admin", "J.Doe-2", "x" * 32, "x" * 40,
              "firstname.lastname.contractor-eu-west", "x" * 255, "1abc", "9to5"]:
        check("valid_user(%r)" % u, netnames.valid_user(u))
    for u in ["-oProxyCommand=x", "a b", "a\nb", "", "x" * 256, "a@b", None, ".hidden", "-a.b",
              "@a", "%h", "a%h", "a$", "a/b", "a:b", "a\tb", "a\x00b", "a\x7fb", "12345", "0",
              "a${HOME}", "a;id", "a'b", "j\u00f6rg", " a", "a ", "john\n", "a\r"]:
        check("NOT valid_user(%r)" % u, not netnames.valid_user(u))


async def main():
    unit()
    config.ensure_dirs()
    security.init_crypto(config.load_secret())
    await db.connect()
    ins = ("INSERT INTO hosts(name, token_hash, token_encrypted, connection_type, created, hostname,"
           " agent_user, credential_encrypted) VALUES(?,?,?,?,?,?,?,?)")
    await db.execute(ins, "plain", "h1", security.encrypt_secret("t"), "agent", 0, "10.0.0.1", "deploy", None)
    await db.execute(ins, "cred", "h2", security.encrypt_secret("t"), "agent", 0, "10.0.0.2", "deploy",
                     security.encrypt_secret('{"password": "p"}'))
    plain = (await db.fetchone("SELECT id FROM hosts WHERE name='plain'"))["id"]
    cred = (await db.fetchone("SELECT id FROM hosts WHERE name='cred'"))["id"]

    async def report(hid, hostname, user):
        await core.reconcile(FakeConn(hid), {"event": "heartbeat", "epoch": "e1", "agent_version": 61,
                                             "hostname": hostname, "user": user, "sessions": []})
        return await db.fetchone("SELECT hostname, agent_user FROM hosts WHERE id=?", hid)

    r = await report(plain, "-oProxyCommand=touch /tmp/pwn", "-oX")
    check("ingestie: hostname / user cu liniuţă la început ignorate, valorile vechi rămân",
          r["hostname"] == "10.0.0.1" and r["agent_user"] == "deploy", dict(r))
    r = await report(plain, "web01\n    ProxyCommand x", "a b")
    check("ingestie: rând nou / spaţiu ignorate", r["hostname"] == "10.0.0.1" and r["agent_user"] == "deploy",
          dict(r))
    r = await report(plain, "web01.lan", "ops")
    check("ingestie: valori valide se scriu (rând fără credenţial)",
          r["hostname"] == "web01.lan" and r["agent_user"] == "ops", dict(r))
    # L-3 (audit 3.9.1): un user LDAP / AD cu punct sau majuscule se păstrează, iar Test-ul cheii de
    # deploy şi „ssh config" îl folosesc (refuzat cu 400 sshkey.badTarget înainte)
    r = await report(plain, "web01.lan", "john.doe")
    check("L-3: ingestie: user cu punct (john.doe) se scrie", r["agent_user"] == "john.doe", dict(r))
    tgt = await deploy_keys_api._dk_ssh_target(plain)
    check("L-3: ţinta cheii de deploy foloseşte john.doe", tgt == ("john.doe", "web01.lan"), tgt)
    r = await report(plain, "web01.lan", "Admin")
    check("L-3: ingestie: user cu majusculă (Admin) se scrie", r["agent_user"] == "Admin", dict(r))
    r = await report(plain, "web01.lan", "john\n")
    check("ingestie: user cu rând nou final ignorat", r["agent_user"] == "Admin", dict(r))
    await db.execute("UPDATE hosts SET agent_user=? WHERE id=?", "-oX", plain)
    try:
        await deploy_keys_api._dk_ssh_target(plain)
        check("folosire: un user invalid deja în DB → refuz", False)
    except Exception as e:      # noqa: BLE001
        check("folosire: un user invalid deja în DB → refuz (sshkey.badTarget)",
              getattr(e, "code", "") == "sshkey.badTarget", repr(e))
    await db.execute("UPDATE hosts SET agent_user='ops' WHERE id=?", plain)
    r = await report(cred, "attacker.example", "ops")
    check("INV-01: rândul cu credenţial stocat îşi păstrează hostname-ul (ţinta parolei nu se mută)",
          r["hostname"] == "10.0.0.2" and r["agent_user"] == "ops", dict(r))
    await db.execute("UPDATE hosts SET hostname=NULL WHERE id=?", cred)
    r = await report(cred, "web02.lan", "ops")
    check("…dar un hostname gol se completează", r["hostname"] == "web02.lan", dict(r))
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
