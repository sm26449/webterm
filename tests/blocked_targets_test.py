"""Audit 2026-11-29 #6 — metadatele cloud / link-local nu sunt ţinte, nici la salvare, nici la conectare.

Blocarea exista doar pe ruta de test a conexiunii: un cont cu `hosts.create` salva un host telnet
spre 169.254.169.254 şi primea un flux TCP brut către credenţialele maşinii.
  · POST /api/hosts, PATCH /api/hosts/{id}, POST /api/hosts/{id}/forwards → 400 host.blockedTarget;
  · `core.check_dial_target` refuză literalul ŞI un nume care se rezolvă acolo;
  · `AgentConnection.open_forward` / `SshSource.open_forward` refuză literalul (forward, *-jump);
  · reţelele private şi loopback rămân permise.
"""
import asyncio
import ipaddress
import os
import socket
import sys
import tempfile

os.environ["WEBTERM_DATA_DIR"] = tempfile.mkdtemp()
os.environ["WEBTERM_SETUP_TOKEN"] = "test-setup"
os.environ["WEBTERM_PUBLIC_URL"] = "http://localhost:8000"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "gateway"))

import httpx  # noqa: E402
from app import api, config, core, db, hostmodel, netnames, security  # noqa: E402
from app.main import app  # noqa: E402

O = {"origin": "http://localhost:8000"}
ok = 0
total = 0


def check(name, cond, detail=""):
    global ok, total
    total += 1
    ok += 1 if cond else 0
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + ("" if cond else f"  --  {detail}"))


def _code(r):
    try:
        return r.json().get("code")
    except ValueError:
        return None


async def _raises(coro, exc):
    try:
        await coro
        return False
    except exc:
        return True


async def _resolve_to(addr, port):
    return [(socket.AF_INET, (addr, port))]


async def main():
    # 3.9.2 (agent 62): aceiaşi vectori îi citeşte şi tests/agent_netpolicy_test.py pentru clasificatorul
    # portat în agent — cele două nu se pot depărta fără un test roşu
    import json
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "netnames", "vectors.json"),
              encoding="utf-8") as f:
        vec = json.load(f)
    bad = [(v["host"], v["refused"], netnames.target_refused(v["host"])) for v in vec["names"]
           if netnames.target_refused(v["host"]) != v["refused"]]
    check("vectorii comuni gateway/agent: target_refused(direct=False) (%d nume)" % len(vec["names"]), not bad, bad)
    bad = [(v["ip"], v["class"]) for v in vec["ips"]
           if netnames.classify_ip(ipaddress.ip_address(v["ip"])) != v["class"]]
    check("vectorii comuni gateway/agent: classify_ip (%d adrese)" % len(vec["ips"]), not bad, bad)
    for h in ("169.254.169.254", "169.254.1.7", "metadata.google.internal", "METADATA.google.internal.",
              "fd00:ec2::254", "fe80::1", "[fe80::1%eth0]", "::ffff:169.254.169.254", "0.0.0.0", "::", "0.1.2.3"):
        check("blocked_target(%r)" % h, netnames.blocked_target(h))
    for h in ("10.0.0.5", "192.168.1.1", "127.0.0.1", "::1", "web01.lan", "8.8.8.8", ""):
        check("NOT blocked_target(%r)" % h, not netnames.blocked_target(h))
    # review 3.9.1 (M1): forme pe care getaddrinfo (glibc) le acceptă, plus IPv4 ascuns în IPv6
    for h in ("2852039166", "0xa9fea9fe", "0251.0376.0251.0376", "169.254.43518", "0xa9.0xfe.0xa9.0xfe",
              "64:ff9b::a9fe:a9fe", "2002:a9fe:a9fe::1", "::169.254.169.254", "::ffff:a9fe:a9fe",
              "2001:0:4136:e378:8000:63bf:5601:5601", "100.100.100.200", "255.255.255.255", "224.0.0.1",
              "::1%lo", "1234",
              # review 3.9.1 (L-3): SIIT ::ffff:0:a.b.c.d şi NAT64 local-use 64:ff9b:1::/48 (sufix /96 şi RFC 6052 /48)
              "::ffff:0:a9fe:a9fe", "64:ff9b:1::a9fe:a9fe", "64:ff9b:1:a9fe:a9:fe00::"):
        check("blocked_target(%r) — formă necanonică / ascunsă" % h, netnames.blocked_target(h))
    # audit 3.9.1, L5: NAT64 local-use în formatul RFC 6052 /48 spre o adresă permisă rămâne permis
    for h in ("64:ff9b:1:c000:2:2100::", "64:ff9b:1::c000:221"):        # 192.0.2.33, /48 şi /96
        check("L5: NOT blocked_target(%r) — NAT64 local spre 192.0.2.33" % h, not netnames.blocked_target(h),
              netnames.classify_ip(ipaddress.ip_address(h)))
    check("L5: …ambiguu (ambele aşezări nenule, una spre metadate) → refuzat",
          netnames.blocked_target("64:ff9b:1:c000:2:2100:a9fe:a9fe"))
    # verificare finală 3.9.1 (local L1): două citiri IPv4, prima loopback (permis la un forward), a doua
    # link-local / metadate — clasa cea mai strictă câştigă
    for h in ("64:ff9b:1:a9fe:a9:fe00:7f00:1", "2001:0:7f00:1::5601:5601"):
        check("L1: blocked_target(%r) — loopback citit întâi nu ascunde metadatele" % h,
              netnames.blocked_target(h) and netnames.classify_ip(ipaddress.ip_address(h)) == "link_local",
              netnames.classify_ip(ipaddress.ip_address(h)))
    check("direct: loopback refuzat (dial al gateway-ului)", netnames.blocked_target("127.0.0.1", direct=True)
          and netnames.blocked_target("::ffff:127.0.0.1", direct=True) and netnames.blocked_target("127.1", direct=True))
    os.environ["WEBTERM_ALLOW_LOOPBACK_TARGETS"] = "1"
    check("…cu WEBTERM_ALLOW_LOOPBACK_TARGETS=1 (doar teste) → permis",
          not netnames.blocked_target("127.0.0.1", direct=True))
    os.environ.pop("WEBTERM_ALLOW_LOOPBACK_TARGETS")
    check("…dar nu şi metadatele", netnames.blocked_target("169.254.169.254", direct=True))
    from app import mqttlink
    check("MQTT foloseşte acelaşi clasificator (metadata, loopback, NAT64)",
          mqttlink.address_refused("100.100.100.200") == "metadata"
          and mqttlink.address_refused("127.0.0.1") == "loopback"
          and mqttlink.address_refused("64:ff9b::a9fe:a9fe") == "link_local"
          and mqttlink.address_refused("10.0.0.5") == "")

    config.ensure_dirs()
    security.init_crypto(config.load_secret())
    await db.connect()
    await api.init_setup_token()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t", headers=O) as c:
        await c.post("/api/setup", json={"email": "a@b.co", "password": "parolabuna1", "setup_token": "test-setup"})
        for ctype, hn in (("telnet", "169.254.169.254"), ("ssh", "metadata.google.internal"),
                          ("telnet", "fe80::1")):
            body = {"name": "x", "connection_type": ctype, "hostname": hn, "ssh_username": "u",
                    "auth_method": "password", "credential_policy": "ask"}
            r = await c.post("/api/hosts", json=body)
            check(f"POST /api/hosts {ctype} → {hn} → 400 host.blockedTarget",
                  r.status_code == 400 and _code(r) == "host.blockedTarget", r.text[:160])
        # review 3.9.1 (L-1): o ţintă DIRECTĂ pe loopback e refuzată deja la salvare (şi numele localhost)
        for hn in ("127.0.0.1", "localhost", "db.localhost", "::1", "127.1"):
            r = await c.post("/api/hosts", json={"name": "lo", "connection_type": "ssh", "hostname": hn,
                                                 "ssh_username": "u", "auth_method": "password",
                                                 "credential_policy": "ask"})
            check(f"L-1: host ssh DIRECT → {hn} → 400 host.blockedTarget",
                  r.status_code == 400 and _code(r) == "host.blockedTarget", r.text[:160])
        os.environ["WEBTERM_ALLOW_LOOPBACK_TARGETS"] = "1"
        r = await c.post("/api/hosts", json={"name": "lo-dev", "connection_type": "ssh", "hostname": "127.0.0.1",
                                             "ssh_username": "u", "auth_method": "password", "credential_policy": "ask"})
        os.environ.pop("WEBTERM_ALLOW_LOOPBACK_TARGETS")
        check("L-1: …cu WEBTERM_ALLOW_LOOPBACK_TARGETS=1 (test/dev) → 200", r.status_code == 200, r.text[:160])
        r = await c.post("/api/hosts", json={"name": "ok", "connection_type": "telnet", "hostname": "10.0.0.5",
                                             "credential_policy": "ask"})
        check("POST /api/hosts telnet → 10.0.0.5 → 200 (reţelele private rămân permise)",
              r.status_code == 200, r.text[:160])
        hid = r.json().get("id")
        r = await c.patch(f"/api/hosts/{hid}", json={"hostname": "169.254.169.254"})
        check("PATCH hostname → 169.254.169.254 → 400 host.blockedTarget",
              r.status_code == 400 and _code(r) == "host.blockedTarget", r.text[:160])
        r = await c.patch(f"/api/hosts/{hid}", json={"hostname": "localhost"})
        check("L-1: PATCH host telnet direct → localhost → 400 host.blockedTarget",
              r.status_code == 400 and _code(r) == "host.blockedTarget", r.text[:160])
        # audit 3.9.1, L4: un host vechi la o adresă refuzată acum se poate redenumi / eticheta
        await db.execute("UPDATE hosts SET hostname='169.254.169.254' WHERE id=?", hid)
        r = await c.patch(f"/api/hosts/{hid}", json={"name": "legacy-renamed", "tags": "old"})
        check("L4: PATCH doar nume / etichete pe un host la o adresă refuzată acum → 200",
              r.status_code == 200, r.text[:160])
        r = await c.patch(f"/api/hosts/{hid}", json={"name": "legacy-2", "hostname": "169.254.169.254",
                                                      "connection_type": "telnet"})
        check("L4: …şi cu formularul întreg (aceeaşi destinaţie, neschimbată) → 200", r.status_code == 200,
              r.text[:160])
        r = await c.patch(f"/api/hosts/{hid}", json={"hostname": "169.254.169.253"})
        check("L4: …dar o destinaţie NOUĂ refuzată → 400 host.blockedTarget",
              r.status_code == 400 and _code(r) == "host.blockedTarget", r.text[:160])
        r = await c.patch(f"/api/hosts/{hid}", json={"connection_type": "ssh", "ssh_username": "u"})
        check("L4: …şi o schimbare de tip pe ea → 400 host.blockedTarget",
              r.status_code == 400 and _code(r) == "host.blockedTarget", r.text[:160])
        check("L4: …iar dial-ul spre ea rămâne refuzat",
              await _raises(core.check_dial_target("169.254.169.254", 23), OSError))
        await db.execute("UPDATE hosts SET hostname='10.0.0.5' WHERE id=?", hid)
        agent = (await c.post("/api/hosts", json={"name": "agent"})).json()["id"]
        r = await c.post(f"/api/hosts/{agent}/forwards", json={"label": "md", "target_host": "169.254.169.254",
                                                                "target_port": 80, "scheme": "http"})
        check("POST forward → 169.254.169.254 → 400 host.blockedTarget",
              r.status_code == 400 and _code(r) == "host.blockedTarget", r.text[:160])
        r = await c.post(f"/api/hosts/{agent}/forwards", json={"label": "app", "target_host": "127.0.0.1",
                                                                "target_port": 3000, "scheme": "http"})
        check("POST forward → 127.0.0.1 → 200 (serviciul local al hostului agentului)",
              r.status_code == 200, r.text[:160])
        # verificare finală 3.9.1 (local L2): un forward de dinainte de 3.9.1 spre o ţintă blocată acum
        fid = r.json()["id"]
        await db.execute("UPDATE port_forwards SET target_host='169.254.169.254' WHERE id=?", fid)
        r = await c.patch(f"/api/forwards/{fid}", json={"label": "vechi", "enabled": False})
        check("L2: forward vechi spre o ţintă blocată → redenumit şi OPRIT (ţinta neatinsă) → 200",
              r.status_code == 200, r.text[:160])
        r = await c.patch(f"/api/forwards/{fid}", json={"enabled": True})
        check("L2: …dar re-pornirea lui (redeschide accesul) → 400 host.blockedTarget",
              r.status_code == 400 and _code(r) == "host.blockedTarget", r.text[:160])
        r = await c.patch(f"/api/forwards/{fid}", json={"target_port": 81})
        check("L2: …şi o ţintă schimbată (alt port) tot se verifică → 400",
              r.status_code == 400 and _code(r) == "host.blockedTarget", r.text[:160])
        r = await c.patch(f"/api/forwards/{fid}", json={"target_host": "10.0.0.9", "enabled": True})
        check("L2: …re-ţintit spre o adresă permisă → 200", r.status_code == 200, r.text[:160])
        # ── 3.9.2 (agent 62, audit 3.9.1 H1): agentul refuză numele care rezolvă la o adresă interzisă ──
        await db.execute("UPDATE port_forwards SET target_host='grafana.lan' WHERE id=?", fid)

        class FakeAgent(core.AgentConnection):
            def __init__(self, caps, reply):
                self.host_id, self.caps, self.agent_version = agent, frozenset(caps), 62 if caps else 61
                self.metrics, self.backend, self.asked, self.reply = None, "tmux", [], reply

            async def request(self, op, timeout=20.0, **fields):
                self.asked.append((op, fields.get("host")))
                return dict(self.reply)
        fa = FakeAgent([core.CAP_FWD_ADDR_POLICY],
                       {"ok": False, "code": "blocked_target", "reason": "link_local", "msg": "refused"})
        try:
            await fa.open_forward("grafana.lan", 80)
            got = None
        except core.ForwardBlocked as e:
            got = e
        check("agent 62: răspunsul blocked_target → ForwardBlocked (motivul păstrat), cererea a plecat la agent",
              got is not None and got.reason == "link_local" and fa.asked == [("fwd_open", "grafana.lan")], fa.asked)
        ev = await db.fetchone("SELECT * FROM agent_events WHERE host_id=? AND event='forward_target_refused'"
                               " ORDER BY id DESC LIMIT 1", agent)
        check("…înregistrat în evenimentele agentului (motiv + ţintă)",
              ev is not None and ev["reason"] == "link_local" and "grafana.lan:80" in (ev["detail"] or ""),
              dict(ev) if ev else None)
        for _ in range(5):
            try:
                await fa.open_forward("grafana.lan", 80)
            except core.ForwardBlocked:
                pass
        n_ev = (await db.fetchone("SELECT COUNT(*) AS n FROM agent_events WHERE host_id=?"
                                  " AND event='forward_target_refused'", agent))["n"]
        check("review L5: refuzuri repetate spre aceeaşi ţintă → un singur eveniment pe minut", n_ev == 1, n_ev)
        check("ssh_dial_error(ForwardBlocked) → host.blockedTarget (ssh-jump, testul de conexiune)",
              hostmodel.ssh_dial_error(got, {"hostname": "x", "ssh_port": 22}).code == "host.blockedTarget")
        fe = FakeAgent([], {"ok": False, "code": "connect", "msg": "Connection refused"})
        try:
            await fe.open_forward("grafana.lan", 80)
            kind = None
        except core.ForwardError as e:
            kind = type(e)
        check("…un eşec obişnuit rămâne ForwardError (nu blocked)", kind is core.ForwardError, kind)
        saved_src = core.sources.get(agent)
        core.sources[agent] = fa
        try:
            r = await c.get(f"/api/forwards/{fid}/probe")
            check("probe: agentul refuză ţinta → reachable=false, cod host.blockedTarget",
                  r.status_code == 200 and r.json().get("reachable") is False
                  and r.json().get("code") == "host.blockedTarget", r.text[:200])
            r = await c.get("/api/hosts")
            mine = [h for h in r.json() if h["id"] == agent] if r.status_code == 200 else []
            check("host JSON: agent cu `fwd_addr_policy` → fwd_addr_policy=true",
                  mine and mine[0].get("fwd_addr_policy") is True, mine[:1])
            core.sources[agent] = FakeAgent([], {"ok": True})
            r = await c.get("/api/hosts")
            mine = [h for h in r.json() if h["id"] == agent] if r.status_code == 200 else []
            check("host JSON: agent ≤ 61 (fără capabilitate) → fwd_addr_policy=false (actualizare recomandată)",
                  mine and mine[0].get("fwd_addr_policy") is False, mine[:1])
            from app import syshealth
            res = await syshealth.c_agents_fwd_policy()
            check("System health: agent vechi cu forward pe NUME → warning agents_fwd_policy_gap",
                  res is not None and res.severity == "warning" and res.key == "agents_fwd_policy_gap"
                  and agent in (res.hosts or []), res)
            core.sources[agent] = fa
            res = await syshealth.c_agents_fwd_policy()
            check("…agent 62 → ok", res is not None and res.severity == "ok", res)
            core.sources[agent] = FakeAgent([], {"ok": True})
            await db.execute("UPDATE port_forwards SET target_host='10.0.0.9' WHERE host_id=?", agent)
            res = await syshealth.c_agents_fwd_policy()
            check("…agent vechi doar cu ţinte LITERALE (verificate pe gateway) → ok, fără zgomot",
                  res is not None and res.severity == "ok", res)
            # review agent 62, H1: capabilităţile vin din hello şi NU se pierd la heartbeat / reconcile coalescat
            rc = core.AgentConnection.__new__(core.AgentConnection)
            rc.host_id, rc.agent_version, rc.metrics, rc.backend = agent, 62, None, "tmux"
            rc._connect_logged, rc.via_mtls, rc.link = True, False, {}
            rc.sent_ctrl, rc.scheduled = [], []

            async def _sc(obj):
                rc.sent_ctrl.append(obj)
            rc.send_ctrl = _sc
            rc.schedule_reconcile = lambda m: rc.scheduled.append(m.get("event"))
            await rc._on_ctrl({"event": "hello", "agent_version": 62, "caps": ["fwd_addr_policy", "kill_if_quiet/2"],
                               "hb_seq": 1})
            await rc._on_ctrl({"event": "heartbeat", "agent_version": 62, "hb_seq": 2})
            await rc._on_ctrl({"event": "heartbeat", "agent_version": 62, "hb_seq": 3})
            check("H1: caps din hello rămân după heartbeat-uri (fără `caps`)",
                  rc.has_cap(core.CAP_FWD_ADDR_POLICY) and rc.has_cap(core.CAP_KILL_IF_QUIET) and rc.hello_seen
                  and rc.scheduled == ["hello", "heartbeat", "heartbeat"], (rc.caps, rc.scheduled))
            rc.agent_version = core.KILL_IF_QUIET_MIN_AGENT
            check("H1: …can_kill_if_quiet() încă True după heartbeat", rc.can_kill_if_quiet())
            src_reconcile = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "gateway", "app",
                                              "core.py"), encoding="utf-8").read()
            body = src_reconcile[src_reconcile.index("async def reconcile(conn"):]
            body = body[:body.index("\nasync def ", 10)]
            check("H1: reconcile (coalescat, rulat şi la heartbeat) nu atinge `caps`", "caps" not in body)
            core.sources[agent] = rc
            r = await c.get("/api/hosts")
            mine = [h for h in r.json() if h["id"] == agent] if r.status_code == 200 else []
            check("H1: host JSON după heartbeat → fwd_addr_policy=true (fără semn de actualizare)",
                  mine and mine[0].get("fwd_addr_policy") is True, mine[:1])
            await db.execute("UPDATE port_forwards SET target_host='grafana.lan' WHERE host_id=?", agent)
            res = await syshealth.c_agents_fwd_policy()
            check("H1: health după heartbeat → ok", res is not None and res.severity == "ok", res)
        finally:
            if saved_src is None:
                core.sources.pop(agent, None)
            else:
                core.sources[agent] = saved_src

    # la conectare
    check("check_dial_target(literal 169.254.169.254) → refuz",
          await _raises(core.check_dial_target("169.254.169.254", 23), OSError))
    real = core.resolve_target

    async def fake_resolve(h, p):
        return [(socket.AF_INET, ("169.254.169.254", p))]
    core.resolve_target = fake_resolve
    try:
        check("check_dial_target(nume care SE REZOLVĂ la metadate) → refuz",
              await _raises(core.check_dial_target("innocent.example", 22), OSError))
    finally:
        core.resolve_target = real

    async def fake_ok(h, p):
        return [(socket.AF_INET, ("10.0.0.5", p))]
    core.resolve_target = fake_ok
    try:
        check("check_dial_target(nume privat) → trece",
              not await _raises(core.check_dial_target("db.lan", 22), OSError))
    finally:
        core.resolve_target = real
    # dial_ssh: verificarea ţintei rulează ÎNAINTE de citirea cheii de host la primul contact
    peeked = []
    real_peek = core.peek_host_key

    async def spy_peek(kw):
        peeked.append(kw)
        raise RuntimeError("should not be reached")
    core.peek_host_key = spy_peek
    try:
        row = {"id": 987, "hostname": "0xa9fea9fe", "ssh_port": 22, "known_hosts": None,
               "ssh_username": "u", "connection_type": "ssh", "auth_method": "password",
               "credential_policy": "ask", "credential_encrypted": None}
        check("dial_ssh spre 0xa9fea9fe (primul contact) → refuz, fără peek_host_key",
              await _raises(core.dial_ssh(row, {"password": "x"}), OSError) and peeked == [], peeked)
    finally:
        core.peek_host_key = real_peek
    # review 3.9.1 (L-2): adresele / numele gateway-ului însuşi (ascultătorii pe 0.0.0.0) la un dial direct
    core._own_addrs = frozenset({"10.99.0.7"})
    core.resolve_target = lambda h, p: _resolve_to("10.99.0.7", p)
    try:
        check("check_dial_target(nume care rezolvă la adresa gateway-ului) → refuz",
              await _raises(core.check_dial_target("evershell-app", 22), OSError))
    finally:
        core.resolve_target = real
        core._own_addrs = None
    # ── audit 3.9.1, M1: o singură rezolvare; dial-ul se conectează la adresa VERIFICATĂ ──
    async def no_dns(h, p):
        raise core.ProbeFailed("tcp", "dns")
    core.resolve_target = no_dns
    try:
        check("M1: nume care nu se rezolvă la verificare → refuz (fail closed, nu o rezolvare proprie)",
              await _raises(core.check_dial_target("gone.example", 22), OSError))
    finally:
        core.resolve_target = real
    calls = []

    async def once(h, p):
        calls.append(h)
        return [(socket.AF_INET, ("10.0.0.5", p))] if len(calls) == 1 else [(socket.AF_INET, ("169.254.169.254", p))]
    core.resolve_target = once
    opened = []
    real_open = core.open_validated

    async def spy_open(addrs, timeout=0):
        opened.append(list(addrs))
        raise ConnectionRefusedError("test: no server")
    core.open_validated = spy_open
    try:
        row = {"id": 988, "hostname": "rebind.example", "ssh_port": 22, "known_hosts": "x",
               "ssh_username": "u", "connection_type": "ssh", "auth_method": "password",
               "credential_policy": "ask", "credential_encrypted": None}
        real_hk = core._hostkey_kwargs
        core._hostkey_kwargs = lambda r: ({}, {"key": None})
        try:
            await _raises(core.dial_ssh(row, {"password": "x"}), OSError)
        finally:
            core._hostkey_kwargs = real_hk
        check("M1: dial_ssh rezolvă o singură dată şi se conectează la adresa verificată",
              calls == ["rebind.example"] and opened == [[(socket.AF_INET, ("10.0.0.5", 22))]], (calls, opened))
    finally:
        core.open_validated = real_open
    calls.clear()
    seen_hosts = []
    real_tn = core.telnetlib3.open_connection

    async def spy_tn(host, port, **kw):
        seen_hosts.append((host, port))
        raise ConnectionRefusedError("test: no server")
    core.telnetlib3.open_connection = spy_tn
    try:
        row = {"id": 989, "hostname": "rebind.example", "ssh_port": 23, "connection_type": "telnet"}
        await _raises(core.dial_telnet(row, {}), OSError)
        check("M1: dial_telnet se conectează la adresa verificată, nu la nume",
              calls == ["rebind.example"] and seen_hosts == [("10.0.0.5", 23)], (calls, seen_hosts))
    finally:
        core.telnetlib3.open_connection = real_tn
        core.resolve_target = real
    ac = core.AgentConnection.__new__(core.AgentConnection)
    check("AgentConnection.open_forward(169.254.169.254) → ForwardError, fără cerere la agent",
          await _raises(ac.open_forward("169.254.169.254", 80), core.ForwardError))
    sc = core.SshSource.__new__(core.SshSource)
    check("SshSource.open_forward(fe80::1) → ForwardError",
          await _raises(sc.open_forward("fe80::1", 80), core.ForwardError))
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
