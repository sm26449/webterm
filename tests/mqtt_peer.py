"""Scripted MQTT 5 packet peer for the hermetic MQTT tests (docs/design/EVENT-PUBLISHING.md §15.1).

NU e un broker: nu ţine sesiuni, mesaje reţinute, expirări sau ACL-uri. Răspunde cu octeţi CONNACK /
PUBACK / DISCONNECT scrişi de test şi injectează căderi, blocaje, pachete prea mari şi preluări
(takeover). Ascultă doar pe 127.0.0.1, cu un CA de test generat la pornire; reţine SNI-ul, fiecare
CONNECT (client id, flaguri, proprietăţi), fiecare PUBLISH (topic, payload, flaguri, proprietăţi) şi
DISCONNECT-ul clientului (codul de motiv). Folosit de mqtt_link_test.py şi mqtt_events_test.py.
"""
import asyncio
import datetime
import ssl
import struct
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_ca(cn="EverShell test CA"):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(_name(cn)).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                         content_commitment=False, key_encipherment=False, data_encipherment=False,
                                         key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
            .sign(key, hashes.SHA256()))
    return key, cert


def make_leaf(ca_key, ca_cert, dns="broker.test", days=365):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(_name(dns)).issuer_name(ca_cert.subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(dns)]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    return key, cert


def pem(cert) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n % 128
        n //= 128
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _str(s: str) -> bytes:
    b = s.encode()
    return struct.pack("!H", len(b)) + b


def props(retain_available=None, max_qos=None, max_packet=None, receive_max=None, reason_string=None,
          user_property=None) -> bytes:
    p = b""
    if retain_available is not None:
        p += bytes([0x25, retain_available])
    if max_qos is not None:
        p += bytes([0x24, max_qos])
    if max_packet is not None:
        p += bytes([0x27]) + struct.pack("!I", max_packet)
    if receive_max is not None:
        p += bytes([0x21]) + struct.pack("!H", receive_max)
    if reason_string is not None:
        p += bytes([0x1F]) + _str(reason_string)
    if user_property is not None:
        p += bytes([0x26]) + _str(user_property[0]) + _str(user_property[1])
    return varint(len(p)) + p


def connack(rc=0, prop=b"\x00") -> bytes:
    body = b"\x00" + bytes([rc]) + prop
    return b"\x20" + varint(len(body)) + body


def puback(pid: int, rc=0) -> bytes:
    return b"\x40\x03" + struct.pack("!H", pid) + bytes([rc])


def disconnect(rc=0, prop=b"\x00") -> bytes:
    body = bytes([rc]) + prop
    return b"\xe0" + varint(len(body)) + body


def _read_varint(buf, i):
    mult, val = 1, 0
    while True:
        b = buf[i]
        i += 1
        val += (b & 127) * mult
        mult *= 128
        if not b & 128:
            return val, i


def parse_connect(body: bytes) -> dict:
    i = 2 + struct.unpack("!H", body[:2])[0]
    level, flags = body[i], body[i + 1]
    keepalive = struct.unpack("!H", body[i + 2:i + 4])[0]
    i += 4
    plen, j = _read_varint(body, i)
    cprops = body[j:j + plen]
    i = j + plen
    n = struct.unpack("!H", body[i:i + 2])[0]
    client_id = body[i + 2:i + 2 + n].decode()
    return {"level": level, "flags": flags, "keepalive": keepalive, "props": cprops, "client_id": client_id,
            "clean_start": bool(flags & 0x02), "will": bool(flags & 0x04), "will_qos": (flags >> 3) & 3,
            "will_retain": bool(flags & 0x20), "has_user": bool(flags & 0x80), "has_password": bool(flags & 0x40),
            "raw": body}


def parse_publish(first: int, body: bytes) -> dict:
    qos = (first >> 1) & 3
    n = struct.unpack("!H", body[:2])[0]
    topic = body[2:2 + n].decode()
    i = 2 + n
    pid = None
    if qos:
        pid = struct.unpack("!H", body[i:i + 2])[0]
        i += 2
    plen, j = _read_varint(body, i)
    return {"topic": topic, "qos": qos, "retain": bool(first & 1), "pid": pid, "props": body[j:j + plen],
            "payload": body[j + plen:]}


class Script:
    """What the peer does. Every field may be changed between connections by the test."""

    def __init__(self):
        self.connack_rc = 0
        self.connack_props = b"\x00"
        self.stall_tls = False                  # TCP acceptat, fără handshake TLS
        self.stall_connack = False              # CONNECT citit, CONNACK niciodată
        self.puback = lambda pub: 0             # cod de motiv, sau None = fără PUBACK
        self.after_connack = None               # async fn(writer) după CONNACK (takeover, pachet prea mare…)


class Peer:
    def __init__(self, dns="broker.test", leaf_days=365):
        self.ca_key, self.ca_cert = make_ca()
        key, cert = make_leaf(self.ca_key, self.ca_cert, dns=dns, days=leaf_days)
        self.ca_pem = pem(self.ca_cert)
        self._tmp = tempfile.mkdtemp(prefix="wt-mqtt-peer-")
        kp, cp = self._tmp + "/key.pem", self._tmp + "/cert.pem"
        with open(kp, "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
        with open(cp, "w") as f:
            f.write(pem(cert))
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cp, kp)
        self.sni = []
        self.ctx.sni_callback = lambda sock, name, ctx: self.sni.append(name)
        self.script = Script()
        self.connects, self.publishes, self.disconnects, self.closed = [], [], [], 0
        self.tcp_accepts = 0
        self.writers = []
        self.server = self.raw_server = None
        self.port = self.raw_port = 0

    async def start(self):
        # un server TCP care decide el când (şi dacă) face TLS: un blocaj de handshake se scrie aşa
        self.raw_server = await asyncio.start_server(self._accept, "127.0.0.1", 0)
        self.port = self.raw_server.sockets[0].getsockname()[1]
        return self

    async def stop(self):
        for w in list(self.writers):
            w.close()
        if self.raw_server:
            self.raw_server.close()
            # Python 3.12: wait_closed() aşteaptă şi conexiunile deschise; un handler blocat nu ţine testul
            try:
                await asyncio.wait_for(self.raw_server.wait_closed(), 2)
            except asyncio.TimeoutError:
                pass

    async def _accept(self, reader, writer):
        self.tcp_accepts += 1
        self.writers.append(writer)
        try:
            if self.script.stall_tls:
                await reader.read()            # nici un octet înapoi: handshake-ul clientului expiră
                return
            await writer.start_tls(self.ctx)
            await self._serve(reader, writer)
        except (ConnectionError, ssl.SSLError, asyncio.IncompleteReadError, OSError):
            pass
        finally:
            self.closed += 1
            try:
                writer.close()
            except Exception:
                pass

    async def _packet(self, reader):
        first = (await reader.readexactly(1))[0]
        mult, n = 1, 0
        while True:
            b = (await reader.readexactly(1))[0]
            n += (b & 127) * mult
            mult *= 128
            if not b & 128:
                break
        return first, await reader.readexactly(n)

    async def _serve(self, reader, writer):
        first, body = await self._packet(reader)
        if first >> 4 != 1:
            return
        self.connects.append(parse_connect(body))
        if self.script.stall_connack:
            await reader.read()
            return
        writer.write(connack(self.script.connack_rc, self.script.connack_props))
        await writer.drain()
        if self.script.connack_rc:
            return
        if self.script.after_connack is not None:
            asyncio.ensure_future(self.script.after_connack(writer))
        while True:
            first, body = await self._packet(reader)
            t = first >> 4
            if t == 3:
                pub = parse_publish(first, body)
                self.publishes.append(pub)
                rc = self.script.puback(pub)
                if rc is not None and pub["qos"]:
                    writer.write(puback(pub["pid"], rc))
                    await writer.drain()
            elif t == 12:
                writer.write(b"\xd0\x00")         # PINGRESP
                await writer.drain()
            elif t == 14:
                self.disconnects.append(body[0] if body else 0)
                return

    def statuses(self):
        import json
        return [json.loads(p["payload"]) for p in self.publishes if p["topic"].endswith("/status")]
