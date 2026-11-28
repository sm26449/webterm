"""The MQTT link (gateway/app/mqttlink.py; docs/design/EVENT-PUBLISHING.md §8, §10, §15.1).

1. Contractul paho 2.2.0 pe care se sprijină apelarea fixată (fake-uri, fără reţea): versiunea;
   _create_socket() → hook-ul o dată → _ssl_wrap_socket() EXACT o dată pe rezultatul lui, cu
   server_hostname = numele configurat, do_handshake_on_connect=False, settimeout(connect_timeout),
   un singur do_handshake(); fallback-ul fără SNI ridică (niciodată neverificat); reconnect() →
   _create_socket o dată, setblocking(False), socket-open, _send_connect (CONNECT abia după
   handshake); _get_proxy nu e atins; API-ul de buclă externă; paho NU aplică Maximum Packet Size
   la intrare (de aici garda noastră).
2. Transportul, contra unui peer scriptat (tests/mqtt_peer.py, TLS pe 127.0.0.1, CA de test): dial
   către literalul validat, SNI pe nume, CA-ul care înlocuieşte depozitul sistemului, politica de
   adrese, termenul de 15 s, worker-ul blocat (socket târziu închis, niciodată predat), pachet prea
   mare la intrare, CONNACK / PUBACK cu coduri, slotul rezervat, termenul PUBACK, preluări →
   coliziune persistată (şi după restart), oprirea curată cu şi fără PUBACK, testul de publicare,
   poarta de hold pe fiecare cale. Santinele: parola nu apare în log, status, erori sau payload-uri.
"""
import asyncio
import io
import json
import logging
import os
import socket
import ssl
import sys
import tempfile
import threading
import time

os.environ["WEBTERM_DATA_DIR"] = tempfile.mkdtemp(prefix="wt-mqtt-link-")
os.environ["WEBTERM_PUBLIC_URL"] = "https://wt.example.org"
os.environ.setdefault("WEBTERM_UPDATE_CHECK", "0")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "gateway"))
sys.path.insert(0, HERE)

import paho.mqtt as paho_pkg  # noqa: E402
import paho.mqtt.client as paho  # noqa: E402

from app import config, db, mqtthold, mqttlink, security  # noqa: E402
import mqtt_peer  # noqa: E402

ok = 0
total = 0
SENTINEL = "SENTINEL-PW-7f3a9c"
T0 = time.monotonic()


def check(name, cond, detail=""):
    global ok, total
    total += 1
    ok += 1 if cond else 0
    t = (" [%.1f]" % (time.monotonic() - T0)) if os.environ.get("WT_TIMING") else ""
    print(f"  {'PASS' if cond else 'FAIL'}{t} {name}" + ("" if cond else f"  --  {detail}"))


# ── 1. the paho contract ──────────────────────────────────────────────────────


class FakeSock:
    def __init__(self, data=b""):
        self.calls = []
        self.data = data
        self.recv_sizes = []

    def settimeout(self, t):
        self.calls.append(("settimeout", t))

    def setblocking(self, b):
        self.calls.append(("setblocking", b))

    def do_handshake(self):
        self.calls.append(("do_handshake",))

    def recv(self, n):
        self.recv_sizes.append(n)
        out, self.data = self.data[:n], self.data[n:]
        if not out:
            raise BlockingIOError()
        return out

    def close(self):
        self.calls.append(("close",))

    def fileno(self):
        return -1

    def getpeercert(self):
        return {}


class FakeCtx:
    """Counting SSLContext: records each wrap_socket call."""
    check_hostname = True

    def __init__(self):
        self.wraps = []
        self.out = FakeSock()

    def wrap_socket(self, sock, **kw):
        self.wraps.append((sock, kw))
        return self.out


def contract_tests():
    print("── paho 2.2.0 contract")
    check("paho-mqtt is exactly the pinned version", paho_pkg.__version__ == mqttlink.PAHO_VERSION == "2.2.0",
          paho_pkg.__version__)

    c = mqttlink._PinnedClient("evershell-x", 1)
    ctx = FakeCtx()
    c.tls_set_context(ctx)
    c.connect_async("broker.test", 8883)
    hook_calls = []
    raw = FakeSock()
    c._create_socket_connection = lambda: hook_calls.append(1) or raw
    try:
        c.connect_timeout = 4.25
        setter_ok = True
    except RuntimeError:
        setter_ok = False
    check("the public connect_timeout setter refuses after connect_async (so the worker sets _connect_timeout)",
          not setter_ok)
    c._connect_timeout = 4.25
    s = paho.Client._create_socket(c)
    check("_create_socket() calls the hook once and wraps its result once",
          hook_calls == [1] and len(ctx.wraps) == 1 and ctx.wraps[0][0] is raw and s is ctx.out, (hook_calls, ctx.wraps))
    kw = ctx.wraps[0][1]
    check("_ssl_wrap_socket: server_hostname = the configured name, do_handshake_on_connect=False",
          kw.get("server_hostname") == "broker.test" and kw.get("do_handshake_on_connect") is False, kw)
    check("_ssl_wrap_socket: settimeout(connect_timeout) then exactly one do_handshake()",
          ctx.out.calls == [("settimeout", 4.25), ("do_handshake",)], ctx.out.calls)

    class NoSniCtx:
        check_hostname = True

        def __init__(self):
            self.real = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

        def wrap_socket(self, sock, server_hostname=None, do_handshake_on_connect=True):
            if server_hostname is not None:
                raise ValueError("SNI not available (simulated)")
            return self.real.wrap_socket(sock, do_handshake_on_connect=False)
    c2 = paho.Client(paho.CallbackAPIVersion.VERSION2, protocol=paho.MQTTv5)
    c2.tls_set_context(NoSniCtx())
    c2.connect_async("broker.test", 8883)
    a, b = socket.socketpair()
    try:
        c2._ssl_wrap_socket(a)
        nosni = False
    except ValueError:
        nosni = True
    finally:
        a.close()
        b.close()
    check("no-SNI fallback with check_hostname raises (never connects unverified)", nosni)

    # reconnect(): _create_socket o dată → setblocking(False) → socket-open → _send_connect
    order = []
    c3 = mqttlink._PinnedClient("evershell-y", 2)
    c3.connect_async("broker.test", 8883)
    fs = FakeSock()
    fs.setblocking = lambda b: order.append(("setblocking", b))
    created = []

    def cs():
        created.append(1)
        order.append(("create",))
        return fs
    c3._create_socket = cs
    c3.on_socket_open = lambda _c, _u, sock: order.append(("open", sock is fs))
    c3._send_connect = lambda keepalive: order.append(("connect", keepalive)) or paho.MQTT_ERR_SUCCESS
    c3.reconnect()
    check("reconnect(): _create_socket once, setblocking(False), socket-open, then _send_connect",
          created == [1] and order == [("create",), ("setblocking", False), ("open", True), ("connect", 60)], order)

    # _PinnedClient._create_socket: returnează socketul pregătit O DATĂ, apoi refuză
    c4 = mqttlink._PinnedClient("evershell-z", 3)
    c4._wt_prebuilt = fs
    first = c4._create_socket()
    try:
        c4._create_socket()
        again = False
    except ConnectionError:
        again = True
    check("the pinned client hands over its verified socket exactly once", first is fs and again)

    # _get_proxy nu e atins: hook-ul dial-uieşte literalul (un server TCP local), fără lookup
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    orig_proxy = paho.Client._get_proxy
    orig_gai = socket.getaddrinfo
    seen = {"proxy": 0, "gai": 0}

    def no_proxy(self):
        seen["proxy"] += 1
        raise AssertionError("_get_proxy reached")

    def no_gai(*a, **k):
        seen["gai"] += 1
        return orig_gai(*a, **k)
    paho.Client._get_proxy = no_proxy
    socket.getaddrinfo = no_gai
    try:
        c5 = mqttlink._PinnedClient("evershell-p", 4)
        c5.connect_async("broker.test", 8883)
        c5.wt_dial = (socket.AF_INET, srv.getsockname())
        c5.wt_deadline = time.monotonic() + 2
        s5 = c5._create_socket_connection()
        peer_addr = s5.getpeername()
        s5.close()
    finally:
        paho.Client._get_proxy = orig_proxy
        socket.getaddrinfo = orig_gai
        srv.close()
    check("the hook dials the validated literal: no proxy lookup, no name resolution",
          seen == {"proxy": 0, "gai": 0} and peer_addr[0] == "127.0.0.1", seen)

    check("external-loop API present (loop_read / loop_write / loop_misc / want_write / socket callbacks)",
          all(hasattr(paho.Client, n) for n in ("loop_read", "loop_write", "loop_misc", "want_write", "socket",
                                                 "on_socket_open", "on_socket_close", "on_socket_register_write",
                                                 "on_socket_unregister_write")))
    check("VERSION2 callbacks: CallbackAPIVersion.VERSION2 exists and is used",
          mqttlink._PinnedClient("evershell-v", 5)._callback_api_version == paho.CallbackAPIVersion.VERSION2)

    # Maximum Packet Size la intrare: paho 2.2.0 nu-l aplică (cere tot restul dintr-un recv)
    big = b"\x30" + mqtt_peer.varint(20000)
    raw_c = paho.Client(paho.CallbackAPIVersion.VERSION2, protocol=paho.MQTTv5)
    fs2 = FakeSock(big)
    raw_c._sock = fs2
    raw_c._packet_read()
    check("paho itself does NOT enforce the inbound Maximum Packet Size (reads remaining in one recv)",
          20000 in fs2.recv_sizes, fs2.recv_sizes)
    pc = mqttlink._PinnedClient("evershell-g", 6)
    fs3 = FakeSock(big)
    pc._sock = fs3
    rc = pc._packet_read()
    check("our guard: an announced packet over 16 KiB closes the connection before any allocation",
          rc == paho.MQTT_ERR_CONN_LOST and pc.wt_inbound_refused and 20000 not in fs3.recv_sizes, (rc, fs3.recv_sizes))
    small = b"\x30" + mqtt_peer.varint(100)
    pc2 = mqttlink._PinnedClient("evershell-h", 7)
    fs4 = FakeSock(small)
    pc2._sock = fs4
    pc2._packet_read()
    check("…a packet within the limit is read normally", 100 in fs4.recv_sizes and not pc2.wt_inbound_refused)
    # L3: plafonul se aplică pachetului ÎNTREG (antet fix inclus): 16382 de rest = 16385 octeţi
    for rem, refuse in ((16382, True), (16380, False)):
        pcx = mqttlink._PinnedClient("evershell-l3", 8)
        fsx = FakeSock(b"\x30" + mqtt_peer.varint(rem))
        pcx._sock = fsx
        pcx._packet_read()
        check("inbound guard on the full packet: remaining %d → %s" % (rem, "refused" if refuse else "read"),
              pcx.wt_inbound_refused == refuse, fsx.recv_sizes)


# ── 2. validation and the address policy ──────────────────────────────────────


def policy_tests():
    print("── TLS-only URLs, CA bundles, the address policy")
    for url, code in (("mqtt://b.test", "settings.mqttTlsRequired"), ("tcp://b.test", "settings.mqttTlsRequired"),
                      ("https://b.test", "settings.mqttUrlInvalid"), ("mqtts://u:p@b.test", "settings.mqttUrlInvalid"),
                      ("mqtts://b.test/p", "settings.mqttUrlInvalid"), ("mqtts://b.test?q", "settings.mqttUrlInvalid"),
                      ("mqtts://b.test#f", "settings.mqttUrlInvalid"), ("mqtts://[fe80::1%25eth0]", "settings.mqttUrlInvalid"),
                      ("mqtts://" + "a" * 300, "settings.mqttUrlInvalid"), ("", "settings.mqttUrlInvalid")):
        try:
            mqttlink.parse_url(url)
            got = "accepted"
        except mqttlink.LinkError as e:
            got = e.code
        check("url %r → %s" % (url[:40], code), got == code, got)
    check("mqtts://host → port 8883; [v6]:port parsed", mqttlink.parse_url("mqtts://B.test") == ("b.test", 8883)
          and mqttlink.parse_url("mqtts://[2001:db8::1]:8884") == ("2001:db8::1", 8884))
    refused = {"127.0.0.1": "loopback", "::1": "loopback", "::ffff:127.0.0.1": "loopback",
               "64:ff9b::7f00:1": "loopback", "2002:7f00:1::": "loopback", "169.254.169.254": "link_local",
               "fe80::1": "link_local", "fd00:ec2::254": "metadata", "0.0.0.0": "unspecified", "::": "unspecified",
               "0.1.2.3": "unspecified", "224.0.0.1": "multicast", "ff02::1": "multicast",
               "255.255.255.255": "broadcast", "::ffff:169.254.169.254": "link_local", "::127.0.0.1": "loopback"}
    bad = {a: _real_policy(a) for a in refused}
    check("every forbidden class refused (mapped, NAT64, 6to4, compatible included)",
          all(bad[a] == refused[a] for a in refused), {a: v for a, v in bad.items() if v != refused[a]})
    check("a scoped IPv6 address is refused", _real_policy("2001:db8::1", 3) == "scoped")
    allowed = ("10.0.0.5", "192.168.1.10", "100.64.1.1", "fd12::1", "8.8.8.8", "2001:db8::1", "64:ff9b::808:808")
    check("private, CGNAT, ULA, public and a valid NAT64 endpoint allowed",
          all(_real_policy(a) == "" for a in allowed), [a for a in allowed if _real_policy(a)])
    peer = mqtt_peer.Peer()
    check("a CA bundle of one PEM certificate is accepted", mqttlink.validate_ca(peer.ca_pem).startswith("-----BEGIN"))
    for label, val in (("trailing junk", peer.ca_pem + "junk"), ("a private key", "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----"),
                       ("17 blocks", peer.ca_pem * 17), ("over 64 KiB", peer.ca_pem + " " * 70000),
                       ("not base64", "-----BEGIN CERTIFICATE-----\nnot a cert\n-----END CERTIFICATE-----")):
        try:
            mqttlink.validate_ca(val)
            got = ""
        except mqttlink.LinkError as e:
            got = e.code
        check("CA bundle refused: %s" % label, got == "settings.mqttCaInvalid", got)
    ctx = mqttlink.tls_context(peer.ca_pem)
    check("TLS context: CERT_REQUIRED, check_hostname, TLS ≥ 1.2; the bundle replaces the system store",
          ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname and ctx.minimum_version == ssl.TLSVersion.TLSv1_2
          and len(ctx.get_ca_certs()) == 1, len(ctx.get_ca_certs()))
    for p, good in (("evershell", True), ("a/b/c", True), ("a/b/c/d", False), ("$SYS", False), ("A", False),
                    ("a//b", False), ("x" * 33, False)):
        try:
            mqttlink.validate_prefix(p)
            res = True
        except mqttlink.LinkError:
            res = False
        check("prefix %r %s" % (p, "accepted" if good else "refused"), res == good)
    check("name kind: characters outside the set dropped, ≤ 64", mqttlink.clean_name("wt<script>.example\x00" + "z" * 80)
          == ("wtscript.example" + "z" * 80)[:64])
    check("topic grammar refuses + # $", all(_raises(lambda c=c: mqttlink.topic("evershell", "a" * 26, "x" + c))
                                           for c in "+#$"))


def _raises(fn):
    try:
        fn()
        return False
    except ValueError:
        return True


# ── 3. against the scripted peer ──────────────────────────────────────────────

MAP = {}
GAI = []
ALLOW_LOCAL = {"on": True}
_real_gai = mqttlink._getaddrinfo
_real_policy = mqttlink.address_refused


def fake_gai(host, port):
    GAI.append(host)
    if host in MAP:
        v = MAP[host]
        if callable(v):
            return v(port)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, port)) for a in v]
    raise socket.gaierror("unknown test host")


def policy(addr, scope_id=0):
    # DOAR pentru peer-ul de test (127.0.0.1); orice altceva trece prin politica reală
    if ALLOW_LOCAL["on"] and addr == "127.0.0.1" and not scope_id:
        return ""
    return _real_policy(addr, scope_id)


mqttlink._getaddrinfo = fake_gai
mqttlink.address_refused = policy

_rev = [0]


async def set_route(port, enabled=True, ca="", host="broker.test", username="evershell", password=SENTINEL,
                    keep_rev=False):
    if not keep_rev:
        _rev[0] += 1
    await db.execute("DELETE FROM mqtt_broker")
    await db.execute("INSERT INTO mqtt_broker(id, enabled, source, url, username, password_encrypted, ca_pem, prefix, "
                     "name, rev, updated_at) VALUES(1,?,?,?,?,?,?,?,?,?,?)", int(enabled), "stored",
                     "mqtts://%s:%d" % (host, port), username, security.encrypt_secret(password) if password else None,
                     ca or None, "evershell", "", _rev[0], time.time())
    return _rev[0]


async def until(cond, timeout=6.0, step=0.02):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        await asyncio.sleep(step)
    return cond()


def fast(link):
    link._backoff = lambda: 0.05
    return link


async def new_link():
    link = fast(mqttlink.Link())
    await link.start()
    return link


async def stop(link):
    await link.stop()


async def peer_tests(logbuf):
    print("── transport against the scripted peer")
    mqttlink.CONNECT_DEADLINE = 3.0
    peer = await mqtt_peer.Peer().start()
    MAP["broker.test"] = ["127.0.0.1"]
    rev = await set_route(peer.port, ca=peer.ca_pem)
    mqtt_id = await db.get_setting(mqtthold.K_ID)

    # no CONNECT bytes before the handshake returns: at hand-over the client's out queue is empty
    handover = []
    orig_post = mqttlink.ConnectWorker._post

    def spy_post(self, a, result):
        handover.append(len(a.client._out_packet))
        return orig_post(self, a, result)
    mqttlink.ConnectWorker._post = spy_post
    link = await new_link()
    connected = await until(lambda: link.status()["connected"] and peer.statuses())
    mqttlink.ConnectWorker._post = orig_post
    check("connects, publishes status online", connected, link.status())
    check("no CONNECT queued before the verified handshake is handed over", handover and handover[0] == 0, handover)
    cn = peer.connects[0] if peer.connects else {}
    check("CONNECT: client id evershell-<id>, MQTT 5, Clean Start, keepalive 30",
          cn.get("client_id") == "evershell-" + mqtt_id and cn.get("level") == 5 and cn.get("clean_start")
          and cn.get("keepalive") == 30, cn)
    check("CONNECT properties: Session Expiry 0, Receive Maximum 1, Maximum Packet Size 16 KiB",
          cn.get("props") == b"\x11\x00\x00\x00\x00!\x00\x01'\x00\x00@\x00", cn.get("props"))
    check("CONNECT: retained QoS 1 Will", cn.get("will") and cn.get("will_retain") and cn.get("will_qos") == 1)
    check("SNI = the configured name; the dial went to the validated literal",
          peer.sni[-1:] == ["broker.test"] and link._conn.client.wt_dial == (socket.AF_INET, ("127.0.0.1", peer.port)),
          (peer.sni, link._conn.client.wt_dial if link._conn else None))
    st = peer.statuses()[0]
    check("status online: v1, src, type, since, version, name (host of PUBLIC_URL)",
          st["v"] == 1 and st["src"] == mqtt_id and st["type"] == "status" and st["status"] == "online"
          and st["version"] == config.GATEWAY_VERSION and st["name"] == "wt.example.org", st)
    sp = [p for p in peer.publishes if p["topic"].endswith("/status")][0]
    check("status: retained, QoS 1, on <prefix>/<id>/status", sp["retain"] and sp["qos"] == 1
          and sp["topic"] == "evershell/%s/status" % mqtt_id)
    check("credential sent only inside CONNECT", SENTINEL.encode() in cn.get("raw", b"")
          and not any(SENTINEL.encode() in p["payload"] for p in peer.publishes))

    # test publish
    r = await link.test_publish(1)
    tp = [p for p in peer.publishes if p["topic"].endswith("/events/test")]
    check("test publish → ok; events/test, QoS 1, not retained, Message Expiry 86400", r == "ok" and tp
          and tp[0]["qos"] == 1 and not tp[0]["retain"] and tp[0]["props"] == b"\x02\x00\x01Q\x80", (r, tp[:1]))
    ev = json.loads(tp[0]["payload"])
    check("test event payload: v1 event with a 26-char eid", ev["type"] == "event" and ev["kind"] == "test"
          and len(ev["eid"]) == 26 and ev["src"] == mqtt_id, ev)
    try:
        await link.test_publish(1)
        rate = False
    except mqttlink.LinkError as e:
        rate = e.status == 429 and e.code == "settings.mqttTestRate"
    check("1 test / 5 s per user", rate)
    peer.script.puback = lambda pub: 0x87 if "/events/" in pub["topic"] else 0
    check("PUBACK 0x87 on an event → not_authorized", await link.test_publish(2) == "not_authorized")
    peer.script.puback = lambda pub: 0x10 if "/events/" in pub["topic"] else 0
    check("PUBACK 0x10 (no subscribers) → ok", await link.test_publish(3) == "ok")
    peer.script.puback = lambda pub: 0x97 if "/events/" in pub["topic"] else 0
    check("PUBACK other ≥ 0x80 → rejected", await link.test_publish(4) == "rejected")
    mqttlink.TEST_WAIT = 0.5
    peer.script.puback = lambda pub: None if "/events/" in pub["topic"] else 0
    check("no PUBACK within the wait → timeout", await link.test_publish(5) == "timeout")
    # fără Receive Maximum în CONNACK (65535) → plafonul nostru de 20
    conn = link._conn
    check("no Receive Maximum from the broker → in-flight capped at 20", conn.cap == mqttlink.INFLIGHT_MAX, conn.cap)
    mqttlink.TEST_WAIT = 5.0

    # PUBACK deadline → connection closed, new generation; a late PUBACK of the old one is ignored
    mqttlink.PUBACK_DEADLINE = 0.6
    gen0 = link._gen
    old_conn = link._conn
    dropped = await until(lambda: link._conn is not old_conn, timeout=4)
    check("PUBACK deadline → puback_timeout, the connection is closed", dropped and old_conn.close_reason == "puback_timeout",
          old_conn.close_reason)
    peer.script.puback = lambda pub: 0
    again = await until(lambda: link.status()["connected"] and link._gen > gen0, timeout=6)
    check("…the supervisor reconnects with a new generation", again, (link._gen, gen0, link.status()))
    late = old_conn.client.on_publish
    late(old_conn.client, None, 1, 0, None)
    check("a callback of the old generation changes nothing", link._conn is not old_conn and not old_conn.ready)
    mqttlink.PUBACK_DEADLINE = 30.0

    # clean stop with the PUBACK → offline/shutdown + DISCONNECT 0x00
    n_disc = len(peer.disconnects)
    await stop(link)
    await until(lambda: len(peer.disconnects) > n_disc)
    last = peer.statuses()[-1]
    check("clean stop: retained offline / shutdown, then DISCONNECT 0x00",
          last["status"] == "offline" and last["reason"] == "shutdown" and peer.disconnects[-1:] == [0],
          (last, peer.disconnects))
    check("clean stop marker written", await db.get_setting(mqttlink.K_CLEAN_STOP) == "1")

    # clean stop without the PUBACK → DISCONNECT 0x04 (the broker publishes the Will)
    mqttlink.STOP_WAIT = 0.5
    link = await new_link()
    await until(lambda: link.status()["connected"])
    peer.script.puback = lambda pub: None if json.loads(pub["payload"]).get("status") == "offline" else 0
    n_disc = len(peer.disconnects)
    await stop(link)
    await until(lambda: len(peer.disconnects) > n_disc)
    check("clean stop without the offline PUBACK → DISCONNECT 0x04", peer.disconnects[-1:] == [4], peer.disconnects)
    peer.script.puback = lambda pub: 0
    mqttlink.STOP_WAIT = 3.0

    # CONNACK checks
    async def connack_case(rc=0, prop=b"\x00"):
        peer.script.connack_rc, peer.script.connack_props = rc, prop
        lk = await new_link()
        await until(lambda: lk.last_error or lk.status()["connected"], timeout=5)
        res = (lk.last_error, lk.status()["connected"], lk._backoff.__name__ if hasattr(lk._backoff, "__name__") else "")
        lk2 = mqttlink.Link()
        lk2.last_error = lk.last_error
        await stop(lk)
        peer.script.connack_rc, peer.script.connack_props = 0, b"\x00"
        return res, mqttlink.Link._backoff(lk2)
    (err, conn_ok, _), delay = await connack_case(0x87, mqtt_peer.props(reason_string=SENTINEL,
                                                                       user_property=("x", SENTINEL)))
    check("CONNACK 0x87 → connack_refused, straight to 5 min", err == "connack_refused" and not conn_ok
          and delay == mqttlink.BACKOFF_CAP, (err, delay))
    (err, conn_ok, _), _d = await connack_case(0, mqtt_peer.props(retain_available=0))
    check("CONNACK Retain Available 0 → refused explicitly (broker_retain)", err == "broker_retain" and not conn_ok, err)
    (err, conn_ok, _), _d = await connack_case(0, mqtt_peer.props(max_qos=0))
    check("CONNACK Maximum QoS 0 → refused (broker_qos)", err == "broker_qos", err)
    (err, conn_ok, _), _d = await connack_case(0, mqtt_peer.props(max_packet=512))
    check("CONNACK Maximum Packet Size below the minimal snapshot → refused (broker_limit)", err == "broker_limit", err)
    peer.script.connack_props = mqtt_peer.props(receive_max=5, max_packet=4096)
    lk = await new_link()
    await until(lambda: lk.status()["connected"])
    check("Receive Maximum caps in-flight; Maximum Packet Size caps the packet", lk._conn.cap == 5
          and lk._conn.max_packet == 4096 and lk._credit(lk._conn, "event"), (lk._conn.cap, lk._conn.max_packet))
    c5 = lk._conn
    real_inflight = dict(c5.inflight)
    fake = asyncio.get_running_loop().create_future()
    c5.inflight = {900 + i: (fake, "event", time.monotonic()) for i in range(4)}
    check("reserved slot: with 4 of 5 in flight, events get no credit, status / snapshot still do",
          not lk._credit(c5, "event") and lk._credit(c5, "status") and lk._credit(c5, "snapshot"))
    c5.inflight = {900: (fake, "event", time.monotonic())}
    c5.cap = 1
    check("reserved slot with Receive Maximum 1: the busy slot blocks events and status alike, a free one goes to "
          "either", not lk._credit(c5, "event") and not lk._credit(c5, "status"))
    c5.inflight = {}
    check("…a free single slot may carry an event", lk._credit(c5, "event"))
    c5.cap, c5.inflight = 5, real_inflight
    big = lk._publish(lk._conn, "evershell/%s/events/test" % mqtt_id, b"x" * 4080, False, "event")
    check("a publish whose full encoded packet exceeds the broker limit is not sent (too_large)",
          big == (None, "too_large"), big)
    await stop(lk)
    peer.script.connack_props = b"\x00"

    # stall: CONNACK never comes → connack_timeout within the deadline
    mqttlink.CONNECT_DEADLINE = 1.0
    peer.script.stall_connack = True
    lk = await new_link()
    t0 = time.monotonic()
    await until(lambda: lk.last_error == "connack_timeout", timeout=4)
    check("CONNACK stall → connack_timeout within the 15 s deadline (shortened here)",
          lk.last_error == "connack_timeout" and time.monotonic() - t0 < 3, lk.last_error)
    await stop(lk)
    peer.script.stall_connack = False
    # TLS stall: the handshake never completes → a timeout in the handshake step
    peer.script.stall_tls = True
    lk = await new_link()
    await until(lambda: lk.last_error in ("timeout", "tls"), timeout=4)
    check("TLS handshake stall → timeout inside the deadline", lk.last_error in ("timeout", "tls"), lk.last_error)
    await stop(lk)
    peer.script.stall_tls = False
    await until(lambda: not lk.worker.busy, timeout=4)
    mqttlink.CONNECT_DEADLINE = 3.0

    # stuck worker: the attempt is abandoned, no new attempt meanwhile, the late (verified!) socket closed by
    # the worker, never handed over. The block simulates a step that overruns its deadline.
    gate = threading.Event()
    orig_build = mqttlink._PinnedClient._wt_build

    def slow_build(self, deadline):
        gate.wait(10)
        return orig_build(self, time.monotonic() + 3)
    mqttlink._PinnedClient._wt_build = slow_build
    mqttlink.CONNECT_DEADLINE = 0.7
    mqttlink.STUCK_WARN = 0.5
    lk = await new_link()
    await until(lambda: lk.last_error == "timeout", timeout=4)
    accepts = peer.tcp_accepts
    await asyncio.sleep(1.2)
    check("a stuck worker blocks new attempts (no second submit while busy)", lk.worker.busy
          and lk.state == "connect_stuck_wait" and peer.tcp_accepts == accepts, (lk.worker.busy, lk.state))
    check("…connect_stuck warning after the threshold", lk.status()["connect_stuck"])
    n_closed, n_conn = peer.closed, len(peer.connects)
    gate.set()
    await until(lambda: peer.closed > n_closed, timeout=4)
    mqttlink._PinnedClient._wt_build = orig_build
    check("…the late verified socket is closed by the worker, never registered (no CONNECT sent)",
          peer.closed > n_closed and len(peer.connects) == n_conn and peer.tcp_accepts == accepts + 1,
          (peer.closed, n_closed, len(peer.connects), n_conn))
    mqttlink.CONNECT_DEADLINE = 3.0
    await until(lambda: lk.status()["connected"], timeout=8)
    check("…then the next attempt connects", lk.status()["connected"], lk.status())
    await stop(lk)

    # oversize inbound packet
    async def oversize(writer):
        await asyncio.sleep(0.1)
        writer.write(b"\x30" + mqtt_peer.varint(20000))
        await writer.drain()
    peer.script.after_connack = oversize
    lk = await new_link()
    seen_conn = []
    await until(lambda: lk._conn is not None and seen_conn.append(lk._conn) is None and False, timeout=1)
    await until(lambda: seen_conn and seen_conn[0].close_reason, timeout=4)
    check("an inbound packet announced over 16 KiB closes the connection",
          seen_conn and seen_conn[0].close_reason == "inbound_too_large",
          seen_conn[0].close_reason if seen_conn else None)
    peer.script.after_connack = None
    await stop(lk)

    # takeover storm → collision persisted per route, survives a restart, cleared by Reconnect / route change
    async def takeover(writer):
        await asyncio.sleep(0.15)
        writer.write(mqtt_peer.disconnect(0x8E))
        await writer.drain()
    peer.script.after_connack = takeover
    lk = await new_link()
    await until(lambda: lk.state == "collision", timeout=8)
    row = await db.fetchone("SELECT rev, collision_rev FROM mqtt_broker WHERE id=1")
    check("three takeovers → collision, latch persisted (collision_rev = rev)", lk.state == "collision"
          and row["collision_rev"] == row["rev"] == rev, (lk.state, dict(row)))
    n = len(peer.connects)
    await stop(lk)
    peer.script.after_connack = None
    lk = await new_link()
    await asyncio.sleep(0.5)
    check("…after a restart: no reconnect (latched)", lk.state == "collision" and len(peer.connects) == n, lk.state)
    check("Reconnect with a stale rev changes nothing", not await lk.clear_collision(rev + 7))
    check("Reconnect clears the latch and reconnects", await lk.clear_collision(rev)
          and await until(lambda: lk.status()["connected"]))
    await stop(lk)
    await db.execute("UPDATE mqtt_broker SET collision_rev=rev WHERE id=1")
    rev = await set_route(peer.port, ca=peer.ca_pem)
    route = await mqttlink.load_route()
    check("a route change (new rev) clears the latch", not route.latched())

    # TLS: the bundle replaces the system store; a name the certificate does not hold
    rev = await set_route(peer.port, ca="")
    lk = await new_link()
    await until(lambda: lk.last_error, timeout=5)
    check("without the CA bundle (system store only) → tls_verify, permanent", lk.last_error == "tls_verify"
          and mqttlink.Link._backoff(lk) == mqttlink.BACKOFF_CAP, lk.last_error)
    await stop(lk)
    other = mqtt_peer.Peer()
    rev = await set_route(peer.port, ca=other.ca_pem)
    lk = await new_link()
    await until(lambda: lk.last_error, timeout=5)
    check("another CA bundle → tls_verify", lk.last_error == "tls_verify", lk.last_error)
    await stop(lk)
    MAP["other.test"] = ["127.0.0.1"]
    rev = await set_route(peer.port, ca=peer.ca_pem, host="other.test")
    lk = await new_link()
    await until(lambda: lk.last_error, timeout=5)
    check("a name the certificate does not hold → tls_verify (check_hostname)", lk.last_error == "tls_verify",
          lk.last_error)
    await stop(lk)

    # the real address policy inside the worker: no TCP socket for a refused answer
    ALLOW_LOCAL["on"] = False
    rev = await set_route(peer.port, ca=peer.ca_pem)
    lk = await new_link()
    acc = peer.tcp_accepts
    await until(lambda: lk.last_error, timeout=5)
    check("the worker applies the policy: 127.0.0.1 refused, no socket opened",
          lk.last_error == "address_refused" and lk.worker.sockets_opened == 0 and peer.tcp_accepts == acc,
          (lk.last_error, lk.worker.sockets_opened))
    await stop(lk)
    ALLOW_LOCAL["on"] = True
    MAP["mixed.test"] = ["10.0.0.5", "127.0.0.1"]
    rev = await set_route(peer.port, ca=peer.ca_pem, host="mixed.test")
    ALLOW_LOCAL["on"] = False
    lk = await new_link()
    await until(lambda: lk.last_error, timeout=5)
    check("one refused candidate refuses the whole answer", lk.last_error == "address_refused"
          and lk.worker.sockets_opened == 0, (lk.last_error, lk.worker.sockets_opened))
    await stop(lk)
    ALLOW_LOCAL["on"] = True

    # the hold gate on every path: held → no socket at all
    rev = await set_route(peer.port, ca=peer.ca_pem)
    mqtthold.STATE["held"] = True
    acc = peer.tcp_accepts
    lk = await new_link()
    await asyncio.sleep(0.4)
    try:
        await lk.test_publish(99)
        test_refused = False
    except mqttlink.LinkError as e:
        test_refused = e.code == "settings.mqttHeld"
    route = await mqttlink.load_route()
    direct = await lk._connect(route, mqtt_id, path="direct")
    check("held: the supervisor opens no socket", lk.state == "held" and lk.worker.sockets_opened == 0
          and peer.tcp_accepts == acc, (lk.state, lk.worker.sockets_opened))
    check("held: the test route is refused (409 mqttHeld) without a socket", test_refused and peer.tcp_accepts == acc)
    check("held: a direct connect attempt is refused at the gate", direct is None and lk.worker.sockets_opened == 0)
    mqtthold.STATE["derived"] = False
    mqtthold.STATE["held"] = False
    check("not yet derived counts as held (fail closed)", mqttlink._may_connect() == (False, "not_derived"))
    mqtthold.STATE["derived"] = True
    lk.kick()
    check("…released: it connects", await until(lambda: lk.status()["connected"]))
    await stop(lk)

    # sentinels: the credential never reaches the log, the status JSON or an error
    blob = logbuf.getvalue() + json.dumps(lk.status())
    check("sentinel: the broker password is in no log line or status (reason strings echoed by the peer included)",
          SENTINEL not in blob)
    check("sentinel: Will and status payloads carry no credential",
          SENTINEL.encode() not in mqttlink.will_payload(mqtt_id) and not any(SENTINEL.encode() in p["payload"]
                                                                             for p in peer.publishes))
    await peer.stop()


async def review_tests(logbuf):
    """Phase-1 review fixes: M2 (a supervisor that cannot die silently), L1, L2, L4, L5."""
    print("── review fixes (supervisor guard, abandonment, deadline, refusals, latch)")
    from app import syshealth
    peer = await mqtt_peer.Peer().start()
    MAP["broker.test"] = ["127.0.0.1"]
    mqttlink.CONNECT_DEADLINE = 3.0
    await set_route(peer.port, ca=peer.ca_pem)

    # M2: o excepţie într-un pas nu opreşte supervizorul
    lk = await new_link()
    orig_connect = lk._connect
    boom = {"n": 0}

    async def failing(*a, **k):
        if boom["n"] < 2:
            boom["n"] += 1
            raise RuntimeError("injected " + SENTINEL)
        return await orig_connect(*a, **k)
    lk._connect = failing
    await until(lambda: boom["n"] >= 2 and lk.status()["connected"], timeout=6)
    check("M2: an exception in a step is logged by type, the supervisor keeps going and connects",
          boom["n"] == 2 and lk.status()["connected"] and "supervisor step failed (RuntimeError)" in logbuf.getvalue()
          and SENTINEL not in logbuf.getvalue(), lk.status())
    saved = mqttlink.LINK
    mqttlink.LINK = lk
    try:
        r_ok = await syshealth.c_mqtt()
        lk._task.cancel()                          # supervizorul mort (simulat)
        try:
            await lk._task
        except BaseException:
            pass
        lk._conn.ready = False
        lk.state = "backoff"
        r_dead = await syshealth.c_mqtt()
    finally:
        mqttlink.LINK = saved
    check("M2: alerts.mqtt ok while connected", r_ok is not None and r_ok.key == "mqtt_ok", r_ok)
    check("M2: enabled with a dead supervisor → alerts.mqtt critical", r_dead is not None
          and r_dead.severity == "critical" and r_dead.key == "mqtt_supervisor_down", r_dead)
    lk._task = None
    await stop(lk)

    # L4: orice refuz ≥ 0x80 pe status
    peer.script.puback = lambda pub: 0x97 if pub["topic"].endswith("/status") else 0
    lk = await new_link()
    await until(lambda: lk.status_refused, timeout=5)
    check("L4: a status PUBACK 0x97 (quota) counts as status_refused", lk.status_refused)
    peer.script.puback = lambda pub: 0
    await stop(lk)

    # L2: termenul total — un peer care nu termină handshake-ul e oprit la termen, nu per recv
    mqttlink.CONNECT_DEADLINE = 1.0
    peer.script.stall_tls = True
    lk = await new_link()
    t0 = time.monotonic()
    await until(lambda: lk.last_error, timeout=4)
    took = time.monotonic() - t0
    check("L2: a stalled handshake ends at the attempt deadline", lk.last_error in ("timeout", "tls")
          and took < 2.5, (lk.last_error, took))
    await stop(lk)
    peer.script.stall_tls = False
    await until(lambda: not lk.worker.busy, timeout=4)

    # L1: o oprire în timpul încercării o abandonează; socketul târziu e închis de worker
    gate = threading.Event()
    orig_build = mqttlink._PinnedClient._wt_build
    att = {}

    def slow_build(self, deadline):
        gate.wait(10)
        return orig_build(self, time.monotonic() + 3)
    mqttlink._PinnedClient._wt_build = slow_build
    mqttlink.CONNECT_DEADLINE = 5.0
    lk = await new_link()
    await until(lambda: lk._attempt is not None, timeout=3)
    att["a"] = lk._attempt
    n_conn, n_closed = len(peer.connects), peer.closed
    await stop(lk)
    gate.set()
    await until(lambda: peer.closed > n_closed, timeout=4)
    mqttlink._PinnedClient._wt_build = orig_build
    check("L1: a cancelled attempt is abandoned and its late socket closed, never registered",
          att["a"] is not None and att["a"].abandoned and len(peer.connects) == n_conn and peer.closed > n_closed,
          (att, len(peer.connects), n_conn))
    await until(lambda: not lk.worker.busy, timeout=4)
    mqttlink.CONNECT_DEADLINE = 3.0

    # L5: preluările unei rute vechi nu contează; un zăvor nescris = tot coliziune
    lk = fast(mqttlink.Link())
    lk._takeovers.extend([time.monotonic()] * 2)
    lk._takeover_route = ("old", "")
    lk._wake = asyncio.Event()
    await set_route(peer.port, ca=peer.ca_pem, enabled=False)
    await lk._step()
    check("L5: a route change clears the takeover count", len(lk._takeovers) == 0)
    rev = await set_route(peer.port, ca=peer.ca_pem)
    orig_exec = db.execute

    async def failing_exec(sql, *a):
        if "collision_rev=rev" in sql:
            raise RuntimeError("disk full (injected)")
        return await orig_exec(sql, *a)
    db.execute = failing_exec
    try:
        await lk._latch(await mqttlink.load_route())
    finally:
        db.execute = orig_exec
    d = await lk._step()
    check("L5: a latch that could not be stored still stops reconnecting (collision, fail closed)",
          lk.state == "collision" and d is None and lk.connect_paths["supervisor"] == 0, (lk.state, d))
    check("…cleared by Reconnect", await lk.clear_collision(rev) and lk._latch_unsaved is None)

    # L5: zăvorul rutei din env e legat de valorile ei
    await db.execute("DELETE FROM mqtt_broker")
    os.environ.update({"WEBTERM_MQTT_ENABLED": "1", "WEBTERM_MQTT_URL": "mqtts://broker.test:%d" % peer.port})
    mqttlink.load_env()
    r1 = await mqttlink.load_route()
    await db.set_setting(mqttlink.K_ENV_COLLISION, mqttlink.env_digest(r1))
    latched_before = (await mqttlink.load_route()).latched()
    os.environ["WEBTERM_MQTT_URL"] = "mqtts://broker2.test:%d" % peer.port
    mqttlink.load_env()
    latched_after = (await mqttlink.load_route()).latched()
    check("L5: the env route's latch applies to the same env values only", latched_before and not latched_after)
    for k in ("WEBTERM_MQTT_ENABLED", "WEBTERM_MQTT_URL"):
        os.environ.pop(k, None)
    mqttlink.load_env()
    await db.execute("DELETE FROM app_settings WHERE key=?", mqttlink.K_ENV_COLLISION)
    await peer.stop()


async def amain():
    logbuf = io.StringIO()
    h = logging.StreamHandler(logbuf)
    h.setLevel(logging.DEBUG)
    logging.getLogger().addHandler(h)
    logging.getLogger().setLevel(logging.DEBUG)
    config.ensure_dirs()
    security.init_crypto(config.load_secret())
    await db.connect()
    await mqtthold.derive()
    await mqtthold.ensure_identity()
    await peer_tests(logbuf)
    await review_tests(logbuf)
    await mqtthold.WRITER.close()
    await db.close()


def main():
    t0 = time.monotonic()
    contract_tests()
    policy_tests()
    asyncio.run(amain())
    print("(%.1f s)" % (time.monotonic() - t0))
    print(f"\n{ok}/{total} passed")
    sys.exit(0 if ok == total else 1)


if __name__ == "__main__":
    main()
