"""Agent 62: politica de adrese pentru conexiunile cerute de gateway (audit 3.9.1, H1).

De ce: gateway-ul vede doar NUMELE unei ţinte de forward / jump; agentul îl rezolvă în reţeaua lui, unde
un nume obişnuit poate indica serviciul de metadate al cloud-ului. Agentul 62 verifică numele, îl rezolvă
O SINGURĂ dată, clasifică FIECARE adresă şi se conectează doar la o adresă verificată.

Acoperă:
  · vectorii COMUNI cu gateway-ul (tests/fixtures/netnames/vectors.json, citiţi şi de
    blocked_targets_test.py pentru `netnames`): cele două clasificatoare nu se pot depărta;
  · `net_sockaddr_refused` pe adrese rezolvate (IPv4, IPv6, scope_id, ilizibile);
  · fluxul `fwd_open`: literal interzis, nume cu o adresă interzisă printre rezultate, nume permis →
    conectare la EXACT adresa verificată, getaddrinfo apelat o dată; loopback / privat permise;
  · `hello` anunţă capabilităţile (gateway-ul decide după ele, nu după versiune).
"""
import json
import os
import socket
import sys
import tempfile

os.environ["HOME"] = tempfile.mkdtemp(prefix="v62np-home-")
os.environ["WEBTERM_DATA_DIR"] = tempfile.mkdtemp(prefix="v62np-data-")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "agent"))
import ptyd  # noqa: E402

ok_n = 0
total = 0


def check(name, cond, detail=""):
    global ok_n, total
    total += 1
    ok_n += 1 if cond else 0
    print("  %s %s%s" % ("PASS" if cond else "FAIL", name, "" if cond else "  --  %s" % (detail,)))


with open(os.path.join(HERE, "fixtures", "netnames", "vectors.json"), encoding="utf-8") as f:
    VEC = json.load(f)

# ── 1. vectorii comuni ──
bad = [(v["host"], v["refused"], ptyd.net_target_refused(v["host"])) for v in VEC["names"]
       if ptyd.net_target_refused(v["host"]) != v["refused"]]
check("net_target_refused = netnames.target_refused(direct=False) pe toţi cei %d vectori de nume"
      % len(VEC["names"]), not bad, bad)
import ipaddress  # noqa: E402
bad = [(v["ip"], v["class"], ptyd.net_classify_ip(ipaddress.ip_address(v["ip"]))) for v in VEC["ips"]
       if ptyd.net_classify_ip(ipaddress.ip_address(v["ip"])) != v["class"]]
check("net_classify_ip = netnames.classify_ip pe toţi cei %d vectori de adrese" % len(VEC["ips"]), not bad, bad)
check("fixture-ul are şi refuzuri şi permisiuni (nu e gol / unilateral)",
      sum(1 for v in VEC["names"] if v["refused"]) >= 20 and sum(1 for v in VEC["names"] if not v["refused"]) >= 10)
check("loopback şi plaje private PERMISE la ţintele agentului",
      all(ptyd.net_target_refused(h) == "" for h in ("127.0.0.1", "::1", "localhost", "10.1.2.3", "192.168.0.10")))

# ── 2. adrese rezolvate ──
for sa, want in ((("169.254.169.254", 80), "link_local"), (("10.0.0.5", 80), ""), (("127.0.0.1", 3000), ""),
                 (("::ffff:169.254.169.254", 80, 0, 0), "link_local"), (("fd00:ec2::254", 80, 0, 0), "metadata"),
                 (("2001:db8::5", 80, 0, 0), ""), (("fe80::1", 80, 0, 2), "scoped"),
                 (("2001:db8::5", 80, 0, 3), "scoped"), (("fe80::1%eth0", 80, 0, 0), "scoped"),
                 (("not-an-ip", 80), "unreadable"), ((), "unreadable"), (("64:ff9b::a9fe:a9fe", 80, 0, 0), "link_local"),
                 (("100.100.100.200", 80), "metadata"), (("0.0.0.0", 80), "unspecified")):
    got = ptyd.net_sockaddr_refused(sa)
    check("net_sockaddr_refused(%r) = %r" % (sa, want), got == want, got)
infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 80)),
         (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:169.254.169.254", 80, 0, 0))]
ok_list, why = ptyd.net_check_infos(infos)
check("net_check_infos: O adresă interzisă printre rezultate refuză tot (fail closed)", ok_list == [] and why == "link_local",
      (ok_list, why))
ok_list, why = ptyd.net_check_infos(infos[:1])
check("net_check_infos: toate permise → aceleaşi rezultate", ok_list == infos[:1] and why == "", (ok_list, why))


# ── 3. fluxul fwd_open ──
def agent():
    ag = object.__new__(ptyd.Agent)
    ag.replies = []
    ag.send_ctrl = ag.replies.append
    ag._hb_sent_at = {}
    ag.sessions = {}
    ag.forwards = {}
    ag.serials = {}
    ag._fwd_resolving = {}
    ag.connected_to = []
    ag._fwd_connect = lambda rid, stream, fam, sa: (ag.connected_to.append((fam, sa)),
                                                     ag.send_ctrl({"ok": True, "id": rid}))
    import queue
    ag.inbox = queue.Queue()
    ag._wake = lambda: None
    return ag


def fwd(ag, host, port=80, stream="a" * 32):
    ptyd.Agent.handle_ctrl(ag, {"op": "fwd_open", "id": 7, "stream": stream, "host": host, "port": port})


def install_resolver(answers):
    """getaddrinfo falsificat (doar pentru rezolvări reale; AI_NUMERICHOST merge la cel adevărat)"""
    calls = []

    def fake(host, port, *a, **kw):
        if len(a) >= 4 and a[3] == socket.AI_NUMERICHOST:
            return socket_getaddrinfo(host, port, *a, **kw)
        calls.append(host)
        if isinstance(answers, Exception):
            raise answers
        return [(fam, socket.SOCK_STREAM, 6, "", sa) for fam, sa in answers]
    ptyd.socket.getaddrinfo = fake
    return calls


socket_getaddrinfo = socket.getaddrinfo


for host, why in (("169.254.169.254", "metadata"), ("169.254.1.7", "link_local"), ("metadata.google.internal", "metadata"),
                  ("0xa9fea9fe", "noncanonical"), ("fe80::1%eth0", "scoped"), ("::ffff:169.254.169.254", "link_local"),
                  ("224.0.0.1", "multicast")):
    ag = agent()
    fwd(ag, host)
    r = ag.replies[0] if ag.replies else {}
    check("fwd_open %r → blocked_target (%s), nimic conectat, nimic în rezolvare" % (host, why),
          r.get("ok") is False and r.get("code") == "blocked_target" and r.get("reason") == why
          and r.get("id") == 7 and not ag.connected_to and not ag._fwd_resolving and not ag.forwards, r)
for host in ("127.0.0.1", "10.0.0.5", "::1"):
    ag = agent()
    fwd(ag, host, 3000)
    check("fwd_open literal permis %r → conectat direct, fără DNS" % host,
          ag.replies == [{"ok": True, "id": 7}] and len(ag.connected_to) == 1
          and ag.connected_to[0][1][0] == host, (ag.replies, ag.connected_to))


def resolve_flow(answers, host="grafana.lan"):
    """fwd_open pe un nume: worker-ul DNS rulează SINCRON aici (Thread falsificat), apoi loop-ul îşi
    goleşte inbox-ul ca în bucla reală"""
    ag = agent()
    started = []
    real_thread = ptyd.threading.Thread

    class T:
        def __init__(self, target, args, daemon):
            started.append((target, args))

        def start(self):
            pass
    calls = install_resolver(answers)
    ptyd.threading.Thread = T
    try:
        fwd(ag, host)
        for target, args in started:
            target(*args)
    finally:
        ptyd.threading.Thread = real_thread
        ptyd.socket.getaddrinfo = socket_getaddrinfo
    ptyd.Agent._drain_inbox(ag)
    return ag, calls


ag, calls = resolve_flow([(socket.AF_INET, ("10.0.0.5", 80)), (socket.AF_INET, ("169.254.169.254", 80))])
r = ag.replies[-1] if ag.replies else {}
check("nume care rezolvă (şi) la metadate → blocked_target, nimic conectat",
      r.get("code") == "blocked_target" and r.get("reason") == "link_local" and not ag.connected_to
      and not ag._fwd_resolving, (ag.replies, ag.connected_to))
check("…numele rezolvat O SINGURĂ dată", calls == ["grafana.lan"], calls)
ag, calls = resolve_flow([(socket.AF_INET6, ("2001:db8::7", 80, 0, 0)), (socket.AF_INET, ("10.0.0.7", 80))])
check("nume permis → conectare la EXACT adresa verificată (IPv4 întâi), o singură rezolvare",
      ag.replies == [{"ok": True, "id": 7}] and ag.connected_to == [(socket.AF_INET, ("10.0.0.7", 80))]
      and calls == ["grafana.lan"], (ag.replies, ag.connected_to, calls))
ag, calls = resolve_flow([(socket.AF_INET, ("127.0.0.1", 80))], host="localhost")
check("localhost (loopback) rămâne permis pe agent", ag.connected_to == [(socket.AF_INET, ("127.0.0.1", 80))],
      ag.replies)
ag, calls = resolve_flow([(socket.AF_INET6, ("fe80::5", 80, 0, 2))])
check("nume care rezolvă la link-local cu zonă → blocked_target",
      ag.replies and ag.replies[-1].get("code") == "blocked_target" and not ag.connected_to, ag.replies)
ag, calls = resolve_flow(OSError("Name or service not known"))
check("eşec DNS → codul vechi `resolve` (nu blocked_target)",
      ag.replies and ag.replies[-1].get("code") == "resolve" and not ag.connected_to, ag.replies)

# review L6: căile din comentariile / documentele care descriu vectorii există
import re as _re  # noqa: E402
_src = open(os.path.join(HERE, "..", "agent", "ptyd.py"), encoding="utf-8").read()
_doc = open(os.path.join(HERE, "..", "docs", "design", "AGENT-63.md"), encoding="utf-8").read() \
    if os.path.exists(os.path.join(HERE, "..", "docs", "design", "AGENT-63.md")) else \
    open(os.path.join(HERE, "..", "docs", "design", "AGENT-63.md"), encoding="utf-8").read()
_paths = set(_re.findall(r"tests/[A-Za-z0-9_./-]+\.(?:json|py)", _src + _doc))
check("review L6: fiecare cale tests/… citată în ptyd.py şi în documentul de design există",
      _paths and all(os.path.exists(os.path.join(HERE, "..", p)) for p in _paths),
      sorted(p for p in _paths if not os.path.exists(os.path.join(HERE, "..", p))))

# ── 4. capabilităţi ──
check("AGENT_VERSION >= 63 şi capabilităţile anunţate", ptyd.AGENT_VERSION >= 63
      and set(ptyd.AGENT_CAPS) == {"fwd_addr_policy", "kill_if_quiet/2"}, (ptyd.AGENT_VERSION, ptyd.AGENT_CAPS))
src = open(os.path.join(HERE, "..", "agent", "ptyd.py"), encoding="utf-8").read()
hello = src[src.index('"event": "hello"'):]
hello = hello[:hello.index("})")]
check("hello trimite `caps`", '"caps": list(AGENT_CAPS)' in hello, hello[:200])

print("\n%d/%d checks passed" % (ok_n, total))
sys.exit(0 if ok_n == total else 1)
