"""The `mqtt` gate's driver (3.9, docs/design/EVENT-PUBLISHING.md §15.2). Runs INSIDE the WebTerm
image (the pinned paho wheel that ships), on the gate's private docker networks, against the pinned
Mosquitto with the shipped config and the Dynamic Security file made by `mqtt-provision`.
`scripts/mqtt-gate.sh` orchestrates it; nothing here publishes a port or touches production.

    python3 mqtt-gate.py raw            TLS, client-id binding, effective rights, 0x87, Will 0x04,
                                        packet limits, Message Expiry      (network: mqtt-clients)
    python3 mqtt-gate.py consumer-prep  the consumer's persistent events session (mqtt-clients)
    python3 mqtt-gate.py api-enable     the app: setup, bundled-broker source on, test, an event
                                        (network: the app's ordinary network)
    python3 mqtt-gate.py consumer-check status online, the snapshot, the queued events (mqtt-clients)
    python3 mqtt-gate.py after-rotate   the app reconnected with the ROTATED credential (both)
    python3 mqtt-gate.py after-stop     the clean stop left status offline (mqtt-clients)
    python3 mqtt-gate.py after-kill     a killed app left the Will (offline, lwt) (mqtt-clients)

Comments are Romanian (project rule); output is English. Exit 1 on any failed check.
"""
import json
import os
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request

import paho.mqtt.client as mqtt
from paho.mqtt.packettypes import PacketTypes
from paho.mqtt.properties import Properties
from paho.mqtt.reasoncodes import ReasonCode

P = os.environ.get("GATE_PROV", "/p")
BROKER = os.environ.get("GATE_BROKER", "mosquitto")
APP = os.environ.get("GATE_APP", "http://wtci-mqtt-app:8000")
APP_MQTT_IP = os.environ.get("GATE_APP_MQTT_IP", "")
CONSUMER = os.environ.get("GATE_CONSUMER", "klopot-evershell")
OWNER = ("gate-owner@example.com", "gate-owner-password-1")
SETUP_TOKEN = os.environ.get("GATE_SETUP_TOKEN", "mqtt-gate-token")
CA = os.path.join(P, "mqtt-client", "ca.pem")

ok_n = fail_n = 0


def check(name, cond, detail=""):
    global ok_n, fail_n
    if cond:
        ok_n += 1
        print("  PASS " + name)
    else:
        fail_n += 1
        print("  FAIL " + name + ("  --  %s" % (detail,) if detail != "" else ""))


def rd(*parts) -> str:
    with open(os.path.join(P, *parts), encoding="utf-8") as f:
        return f.read().strip()


MQTT_ID = rd("mqtt-client", "id")
PW = {"evershell": rd("mqtt-client", "password"), "consumer-s": rd("mosquitto", "consumers", "consumer-s.password"),
      "consumer-e": rd("mosquitto", "consumers", "consumer-e.password")}
BASE = "evershell/%s" % MQTT_ID


class Cli:
    """One paho client (MQTT 5, TLS) with the callbacks turned into waitable results."""

    def __init__(self, user, cid, ca=CA, clean=True, session=0, max_packet=0, will=None, server_hostname=None,
                 host=None, password=None):
        self.c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=cid, protocol=mqtt.MQTTv5)
        if user:
            self.c.username_pw_set(user, PW.get(user, "") if password is None else password)
        ctx = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()
        self.c.tls_set_context(ctx)
        if server_hostname is False:
            self.c.tls_insecure_set(False)
        if will:
            self.c.will_set(will[0], will[1], qos=1, retain=False)
        self.connack = None
        self.got = threading.Event()
        self.closed = threading.Event()
        self.disc_rc = None
        self.msgs = []
        self.pubs = {}
        self.subs = {}
        self.c.on_connect = self._on_connect
        self.c.on_disconnect = self._on_disconnect
        self.c.on_message = lambda c, u, m: self.msgs.append(m)
        self.c.on_publish = lambda c, u, mid, rc, props: self.pubs.__setitem__(mid, rc.value)
        self.c.on_subscribe = lambda c, u, mid, rcs, props: self.subs.__setitem__(mid, [r.value for r in rcs])
        self.props = Properties(PacketTypes.CONNECT)
        self.props.SessionExpiryInterval = session
        if max_packet:
            self.props.MaximumPacketSize = max_packet
        self.clean = clean
        self.host = host or BROKER

    def _on_connect(self, c, u, flags, rc, props):
        self.connack = rc.value
        self.got.set()

    def _on_disconnect(self, c, u, flags, rc, props):
        self.disc_rc = rc.value if hasattr(rc, "value") else rc
        self.closed.set()
        self.got.set()

    def start(self, wait=10.0):
        """→ the CONNACK reason code, or "tls" / "tcp" when the transport itself failed."""
        try:
            self.c.connect(self.host, 8883, keepalive=30, clean_start=self.clean, properties=self.props)
        except ssl.SSLError:
            return "tls"
        except OSError:
            return "tcp"
        self.c.loop_start()
        self.got.wait(wait)
        return self.connack if self.connack is not None else "none"

    def pub(self, topic, payload, retain=False, expiry=None, wait=5.0):
        props = None
        if expiry is not None:
            props = Properties(PacketTypes.PUBLISH)
            props.MessageExpiryInterval = expiry
        info = self.c.publish(topic, payload, qos=1, retain=retain, properties=props)
        end = time.time() + wait
        while time.time() < end and info.mid not in self.pubs and not self.closed.is_set():
            time.sleep(0.02)
        return self.pubs.get(info.mid, "closed" if self.closed.is_set() else "timeout")

    def sub(self, topic, rap=False, wait=5.0):
        from paho.mqtt.subscribeoptions import SubscribeOptions
        rc, mid = self.c.subscribe(topic, options=SubscribeOptions(qos=1, retainAsPublished=rap))
        end = time.time() + wait
        while time.time() < end and mid not in self.subs:
            time.sleep(0.02)
        return (self.subs.get(mid) or ["timeout"])[0]

    def wait_msgs(self, pred, wait=10.0):
        end = time.time() + wait
        while time.time() < end:
            hit = [m for m in self.msgs if pred(m)]
            if hit:
                return hit
            time.sleep(0.05)
        return []

    def stop(self, rc=0):
        try:
            if rc:
                self.c.disconnect(reasoncode=ReasonCode(PacketTypes.DISCONNECT, identifier=rc))
            else:
                self.c.disconnect()
        except Exception:                          # noqa: BLE001
            pass
        time.sleep(0.2)
        self.c.loop_stop()


def ok_rc(v):
    return v in (0x00, 0x10)


# ── raw: TLS, accounts, rights, Will, limits, expiry ─────────────────────────

def raw():
    print("── TLS (mqtts:// only, verification always on)")
    c = Cli("evershell", "evershell-" + MQTT_ID, ca=None)
    check("the system trust store refuses the bundled CA's certificate", c.start() == "tls")
    ip = socket.gethostbyname(BROKER)
    c = Cli("evershell", "evershell-" + MQTT_ID, host=ip)
    check("a name not in the certificate (the bare IP) is refused", c.start() == "tls")
    s = socket.create_connection((BROKER, 8883), timeout=5)
    s.sendall(bytes([0x10, 0x10, 0, 4]) + b"MQTT" + bytes([5, 2, 0, 30, 0, 0, 3]) + b"abc")
    s.settimeout(3)
    try:
        data = s.recv(16)
    except (socket.timeout, OSError):
        data = b""
    s.close()
    check("plain MQTT on 8883 gets no CONNACK", not data.startswith(b"\x20"), data[:8])
    try:
        socket.create_connection((BROKER, 1883), timeout=3).close()
        plain = True
    except OSError:
        plain = False
    check("no plain listener on 1883", not plain)

    print("── accounts: every one bound to its own client id (Dynamic Security)")
    own = {"evershell": "evershell-" + MQTT_ID, "consumer-s": CONSUMER + "-s", "consumer-e": CONSUMER + "-e"}
    for user, cid in own.items():
        c = Cli(user, cid)
        check("%s connects with its own client id" % user, c.start() == 0)
        c.stop()
        for other_user, other in own.items():
            if other_user == user:
                continue
            c = Cli(user, other)
            rc = c.start()
            check("%s claiming %s's client id is refused" % (user, other_user), rc not in (0, "none"), rc)
            c.stop()
        c = Cli(user, cid + "-x")
        rc = c.start()
        check("%s with any other client id is refused" % user, rc not in (0, "none"), rc)
        c.stop()
    c = Cli("evershell", own["evershell"], password="wrong-password")
    rc = c.start()
    check("a wrong password is refused", rc not in (0, "none"), rc)
    c.stop()
    c = Cli("", "anon-probe")
    rc = c.start()
    check("anonymous access is refused", rc not in (0, "none"), rc)
    c.stop()

    print("── effective rights (default deny; publisher write-only, consumers read-only)")
    pub = Cli("evershell", own["evershell"])
    pub.start()
    check("EverShell publishes on evershell/<id>/events/test", ok_rc(pub.pub(BASE + "/events/test", b"{}")))
    rc = pub.pub("evershell/%s/events/test" % ("a" * 26), b"{}")
    check("EverShell's publish on another id → PUBACK 0x87", rc == 0x87, rc)
    rc = pub.pub("other/topic", b"{}")
    check("EverShell's publish outside the prefix → PUBACK 0x87", rc == 0x87, rc)
    rc = pub.pub("$CONTROL/dynamic-security/v1", b'{"commands":[{"command":"listClients"}]}')
    check("EverShell cannot reach $CONTROL (0x87)", rc == 0x87, rc)
    rc = pub.sub(BASE + "/#")
    check("EverShell may not subscribe to its own prefix (it reads nothing)", rc == 0x87, rc)
    cons = Cli("consumer-s", own["consumer-s"])
    cons.start()
    rc = cons.sub(BASE + "/#")
    check("consumer-s subscribes to evershell/<id>/#", rc in (0, 1), rc)
    for t in ("#", "$SYS/#", "$CONTROL/#", "evershell/%s/#" % ("b" * 26)):
        rc = cons.sub(t)
        check("consumer-s refused on %s" % t, rc == 0x87, rc)
    rc = cons.pub(BASE + "/snapshot", b"{}", retain=True)
    check("consumer-s cannot publish (0x87)", rc == 0x87, rc)
    cons2 = Cli("consumer-e", own["consumer-e"])
    cons2.start()
    rc = cons2.pub(BASE + "/events/test", b"{}")
    check("consumer-e cannot publish (0x87)", rc == 0x87, rc)
    cons2.stop()

    print("── the Will: sent on DISCONNECT 0x04, not on 0x00")
    cons.msgs.clear()
    w = Cli("evershell", own["evershell"], will=(BASE + "/events/will-probe", b"will-04"))
    w.start()
    w.stop(rc=0x04)
    got = cons.wait_msgs(lambda m: m.topic.endswith("/will-probe"), 5)
    check("DISCONNECT 0x04 delivers the Will", bool(got) and got[0].payload == b"will-04", [m.payload for m in got])
    cons.msgs.clear()
    w = Cli("evershell", own["evershell"], will=(BASE + "/events/will-probe", b"will-00"))
    w.start()
    w.stop()
    got = cons.wait_msgs(lambda m: m.topic.endswith("/will-probe"), 2)
    check("DISCONNECT 0x00 does not", not got, [m.payload for m in got])

    print("── packet limits")
    small = Cli("consumer-e", own["consumer-e"], max_packet=2048)
    small.start()
    small.sub(BASE + "/events/#")
    pub.pub(BASE + "/events/limit-probe", b"x" * 4096)
    pub.pub(BASE + "/events/limit-probe", b"small")
    got = small.wait_msgs(lambda m: m.topic.endswith("/limit-probe"), 4)
    check("a subscriber's Maximum Packet Size is honoured (the large one dropped, the small one delivered)",
          [m.payload for m in got] == [b"small"], [len(m.payload) for m in got])
    small.stop()
    big = Cli("evershell", own["evershell"])
    big.start()
    rc = big.pub(BASE + "/events/too-big", b"y" * (600 * 1024), wait=5)
    check("the broker refuses an inbound packet over max_packet_size (no PUBACK, the connection drops)",
          not ok_rc(rc) and big.closed.wait(5), (rc, big.disc_rc))
    big.stop()

    print("── Message Expiry of a retained message")
    # `big` a folosit acelaşi client id ca `pub`: brokerul a preluat sesiunea (takeover), deci o conexiune nouă
    pub = Cli("evershell", own["evershell"])
    pub.start()
    rc = pub.pub(BASE + "/events/expiry-probe", b"expires", retain=True, expiry=2)
    time.sleep(3.5)
    late = Cli("consumer-s", own["consumer-s"])
    late.start()
    late.sub(BASE + "/events/expiry-probe")
    got = late.wait_msgs(lambda m: True, 2)
    check("an expired retained message is not delivered", ok_rc(rc) and not got, (rc, [m.payload for m in got]))
    late.stop()
    pub.pub(BASE + "/events/expiry-probe", b"", retain=True)
    cons.stop()
    pub.stop()


# ── the app, end to end through the bundled-broker (managed) source ──────────

def http(method, path, body=None, jar={}):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(APP + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    req.add_header("Origin", APP)
    if jar.get("cookie"):
        req.add_header("Cookie", jar["cookie"])
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            for h in r.headers.get_all("Set-Cookie") or []:
                k = h.split(";", 1)[0]
                jar["cookie"] = "; ".join(x for x in [jar.get("cookie", ""), k] if x)
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def login():
    st, _ = http("POST", "/api/setup", {"email": OWNER[0], "password": OWNER[1], "setup_token": SETUP_TOKEN})
    if st != 200:
        st, _ = http("POST", "/api/login", {"email": OWNER[0], "password": OWNER[1]})
    return st


def wait_connected(timeout=60):
    end = time.time() + timeout
    g = {}
    while time.time() < end:
        st, g = http("GET", "/api/settings/mqtt")
        if st == 200 and g.get("status", {}).get("connected"):
            return g
        time.sleep(1)
    return g


def consumer_prep():
    print("── the consumer's persistent events session (as Klopot keeps it)")
    c = Cli("consumer-e", CONSUMER + "-e", clean=True, session=3600)
    check("consumer-e connects (persistent session)", c.start() == 0)
    check("consumer-e subscribes to events/#", c.sub(BASE + "/events/#") in (0, 1))
    c.stop()


def api_enable():
    print("── the app: the bundled broker as the managed source, enabled by the Owner")
    check("Owner account (setup)", login() == 200)
    st, g = http("GET", "/api/settings/mqtt")
    m = g.get("managed", {})
    check("Settings offers the bundled broker (managed files present and valid, the id provisioned)",
          st == 200 and m.get("present") and m.get("valid") and m.get("id") == MQTT_ID, m)
    check("…without ever returning the password", PW["evershell"] not in json.dumps(g))
    check("publishing is OFF after provisioning (--with-mqtt never enables it)", st == 200 and not g.get("enabled"), g.get("enabled"))
    st, g = http("POST", "/api/settings/mqtt", {"rev": g.get("rev", 0), "source": "managed", "enabled": True,
                                                "prefix": "evershell", "current_password": OWNER[1]})
    check("the Owner turns publishing on with the bundled broker", st == 200 and g.get("source") == "managed"
          and g.get("enabled") and g.get("mqtt_id") == MQTT_ID, (st, g.get("source"), g.get("mqtt_id"), g.get("detail")))
    g = wait_connected()
    check("the app connects to the broker", g.get("status", {}).get("connected"), g.get("status", {}).get("last_error"))
    time.sleep(2)
    st, r = http("POST", "/api/settings/mqtt/test", {})
    check("Test publish → ok (PUBACK)", st == 200 and r.get("result") == "ok", (st, r))
    st, r = http("POST", "/api/users", {"email": "gate-viewer@example.com", "password": "gate-viewer-password-1",
                                        "current_password": OWNER[1], "role": "viewer", "scope_kind": "all",
                                        "scope_value": ""})
    check("an account change (a real event producer)", st == 200, (st, r))
    time.sleep(3)


def consumer_check():
    print("── what a consumer sees")
    c = Cli("consumer-s", CONSUMER + "-s")
    c.start()
    c.sub(BASE + "/#", rap=True)
    st = c.wait_msgs(lambda m: m.topic == BASE + "/status", 10)
    doc = json.loads(st[0].payload) if st else {}
    check("retained status: online", bool(st) and st[0].retain and doc.get("status") == "online", doc)
    sn = c.wait_msgs(lambda m: m.topic == BASE + "/snapshot", 10)
    sdoc = json.loads(sn[0].payload) if sn else {}
    exp = getattr(sn[0].properties, "MessageExpiryInterval", None) if sn else None
    check("retained snapshot of this deployment (v1, type snapshot)", bool(sn) and sn[0].retain
          and sdoc.get("type") == "snapshot" and sdoc.get("src") == MQTT_ID, {k: sdoc.get(k) for k in ("type", "src", "v")})
    check("…with Message Expiry ≤ the 180 s lease", exp is not None and 0 < exp <= 180, exp)
    c.stop()
    e = Cli("consumer-e", CONSUMER + "-e", clean=False, session=3600)
    e.start()
    got = e.wait_msgs(lambda m: m.topic == BASE + "/events/admin_change", 10)
    check("the queued event reaches the consumer's persistent session (events/admin_change, QoS 1)",
          bool(got) and got[0].qos == 1 and json.loads(got[0].payload).get("type") == "event", [m.topic for m in e.msgs])
    t = [m for m in e.msgs if m.topic == BASE + "/events/test"]
    check("…and the test event", bool(t), [m.topic for m in e.msgs])
    e.stop()
    if APP_MQTT_IP:
        try:
            socket.create_connection((APP_MQTT_IP, 8000), timeout=3).close()
            reach = True
        except OSError:
            reach = False
        check("a consumer on the clients network cannot reach the app (only the broker)", not reach)
    try:
        socket.getaddrinfo("wtci-mqtt-app", 8000)
        named = True
    except OSError:
        named = False
    check("…nor resolve it", not named)


def after_rotate():
    print("── after --rotate + broker restart: the app uses the NEW credential (managed files re-read)")
    check("Owner session", login() == 200)
    g = wait_connected(90)
    check("the app reconnected", g.get("status", {}).get("connected"), g.get("status", {}).get("last_error"))
    time.sleep(6)
    st, r = http("POST", "/api/settings/mqtt/test", {})
    check("Test publish after the rotation → ok", st == 200 and r.get("result") == "ok", (st, r))
    check("the source is still the bundled broker (activation did not freeze the old credential)",
          g.get("source") == "managed", g.get("source"))


def after_kill():
    print("── the Will on a dropped connection (docker kill: no DISCONNECT at all)")
    c = Cli("consumer-s", CONSUMER + "-s")
    c.start()
    c.sub(BASE + "/status")
    st = c.wait_msgs(lambda m: True, 8)
    doc = json.loads(st[0].payload) if st else {}
    check("retained status after `docker kill`: the Will (offline, reason lwt, no name)",
          doc.get("status") == "offline" and doc.get("reason") == "lwt" and "name" not in doc, doc)
    c.stop()


def after_stop():
    print("── the clean stop")
    c = Cli("consumer-s", CONSUMER + "-s")
    c.start()
    c.sub(BASE + "/status")
    st = c.wait_msgs(lambda m: True, 8)
    doc = json.loads(st[0].payload) if st else {}
    check("retained status after `docker stop`: offline (shutdown)", doc.get("status") == "offline" and doc.get("reason") == "shutdown", doc)
    c.stop()


if __name__ == "__main__":
    step = sys.argv[1] if len(sys.argv) > 1 else "raw"
    {"raw": raw, "consumer-prep": consumer_prep, "api-enable": api_enable, "consumer-check": consumer_check,
     "after-rotate": after_rotate, "after-stop": after_stop, "after-kill": after_kill}[step]()
    print("MQTT-GATE step=%s pass=%d fail=%d" % (step, ok_n, fail_n))
    sys.exit(1 if fail_n else 0)
