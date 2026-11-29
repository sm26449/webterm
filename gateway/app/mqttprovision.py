"""The bundled Mosquitto broker: offline provisioning (3.9, docs/design/EVENT-PUBLISHING.md §14).

    python -m app.admin mqtt-provision --out <install>/secrets [--mqtt-name N]… [--mqtt-consumer C]
    python -m app.admin mqtt-provision --out … --renew-cert [--mqtt-name N]…
    python -m app.admin mqtt-provision --out … --rotate
    python -m app.admin mqtt-provision --out … --mqtt-reprovision --mqtt-id <new> --mqtt-revoke-id <old>

`install.sh` / `deploy.sh --with-mqtt` run it once per install in a throwaway container of the
WebTerm image (`--network none`), with ONLY `secrets/mosquitto` and `secrets/mqtt-client` mounted
under `--out` (review L8: never the rest of `secrets/`); it touches no data directory, no database
and no key, so the admin-command rule of INV-14 is unaffected. It writes, under `--out`:

    mosquitto/ca/            0700 root   ca.key (0400), ca.crt — OUTSIDE both mounts
    mosquitto/broker/        0500 1883   server.crt, server.key (0400), dynamic-security.json (0400)
                                          → mounted read-only into `mosquitto` at /mosquitto/secrets
    mosquitto/consumers/     0700 root   consumer-s.password, consumer-e.password, ca.pem (for Klopot)
    mosquitto/provision.json 0600 root   the id, the consumer name, the certificate names (no secret)
    mqtt-client/             0700 10001  url, username, password, ca.pem, id (0400)
                                          → mounted read-only into `app` at /run/webterm-mqtt

Dynamic Security (§14.2): EVERY account is bound to its client id (`evershell` →
`evershell-<id>`, `consumer-s` → `<consumer>-s`, `consumer-e` → `<consumer>-e`), the default
access is deny for all four operations, the publisher may only publish on `evershell/<id>/#` and
the consumers may only subscribe / receive there. Nobody gets `$SYS/#` or `$CONTROL/#`, and there is
no admin client, so nothing can change the file at runtime.

Passwords are generated in-process (32 random bytes), written to 0600/0400 files under `umask 077`
and never printed, logged or put on a command line; the Dynamic Security file holds only their
salted PBKDF2-SHA512 hashes in the plugin's own format (computed here: `mosquitto_passwd` writes the
file-ACL format, not this one). The command prints file paths and ids only.

Never `WEBTERM_MQTT_ENABLED`: an Owner turns publishing on in Settings (§16.1-8).
"""
from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import ipaddress
import json
import os
import re
import secrets
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from . import mqtthold

BROKER_UID = 1883                       # utilizatorul `mosquitto` din imaginea fixată
APP_UID = 10001                         # utilizatorul `webterm` al aplicaţiei
PREFIX = "evershell"                    # ACL-ul brokerului inclus: doar prefixul implicit
SERVICE = "mosquitto"                   # numele serviciului compose = numele din certificat
PORT = 8883
CA_DAYS = 3650
CERT_DAYS = 730
ITERATIONS = 101                        # valoarea implicită a pluginului; parolele au 256 de biţi aleatori
SALT_LEN = 12                           # lungimea sării generate de plugin (mosquitto_ctrl)
CONSUMER_DEFAULT = "klopot-evershell"
_NAME_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")
_CONSUMER_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,40}$")


class ProvisionError(Exception):
    pass


# ── files ───────────────────────────────────────────────────────────────────

def _chown(path: str, uid: int) -> None:
    # doar ca root (containerul de provizionare rulează cu --user 0); altfel scripturile fac chown
    if os.geteuid() == 0:
        os.chown(path, uid, uid)


def _mkdir(path: str, mode: int, uid: int) -> None:
    os.makedirs(path, mode=0o700, exist_ok=True)
    _chown(path, uid)
    os.chmod(path, mode)


def _write(path: str, data: bytes, mode: int, uid: int) -> None:
    """Atomic: a 0600 temporary next to the target, fsync, chown/chmod, rename, fsync the dir."""
    d = os.path.dirname(path)
    tmp = os.path.join(d, ".%s.tmp-%s" % (os.path.basename(path), secrets.token_hex(4)))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        _chown(tmp, uid)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    dfd = os.open(d, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def _read(path: str, cap: int = 65536) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        data = f.read(cap + 1)
    if len(data) > cap:
        raise ProvisionError("%s is too large" % path)
    return data


class Layout:
    def __init__(self, out: str):
        self.out = os.path.abspath(out)
        self.mosq = os.path.join(self.out, "mosquitto")
        self.ca = os.path.join(self.mosq, "ca")
        self.broker = os.path.join(self.mosq, "broker")
        self.consumers = os.path.join(self.mosq, "consumers")
        self.state = os.path.join(self.mosq, "provision.json")
        self.client = os.path.join(self.out, "mqtt-client")

    def prepare(self) -> None:
        # dreptul de scriere pe director e nevoie în timpul scrierii; modul final se pune la sfârşit
        _mkdir(self.mosq, 0o700, 0)
        _mkdir(self.ca, 0o700, 0)
        _mkdir(self.consumers, 0o700, 0)
        _mkdir(self.client, 0o700, APP_UID)
        _mkdir(self.broker, 0o700, BROKER_UID if os.geteuid() == 0 else os.geteuid())
        if os.geteuid() != 0:
            os.chmod(self.broker, 0o700)

    def seal(self) -> None:
        # §14.1: secrets/mosquitto/broker/ 0500, proprietar 1883 (mosquitto citeşte, nu scrie)
        os.chmod(self.broker, 0o500)


# ── crypto ──────────────────────────────────────────────────────────────────

def _now():
    return datetime.datetime.now(datetime.timezone.utc)


def new_ca():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "EverShell bundled MQTT CA")])
    ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(_now() - datetime.timedelta(minutes=5))
            .not_valid_after(_now() + datetime.timedelta(days=CA_DAYS))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                         crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(ski, critical=False)
            .sign(key, hashes.SHA256()))
    return key, cert


def _san(names):
    out = []
    for n in names:
        try:
            out.append(x509.IPAddress(ipaddress.ip_address(n)))
        except ValueError:
            out.append(x509.DNSName(n))
    return x509.SubjectAlternativeName(out)


def new_server_cert(ca_key, ca_cert, names):
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
            .issuer_name(ca_cert.subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(_now() - datetime.timedelta(minutes=5))
            .not_valid_after(_now() + datetime.timedelta(days=CERT_DAYS))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=True, key_cert_sign=False,
                                         crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(_san(names), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    return key, cert


def _pem_key(key) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def _pem_cert(cert) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def new_password() -> str:
    return secrets.token_urlsafe(32)


def dynsec_hash(password: str, salt: bytes | None = None, iterations: int = ITERATIONS) -> dict:
    """The plugin's own format: base64 PBKDF2-HMAC-SHA512 of the password with a random salt."""
    salt = salt if salt is not None else secrets.token_bytes(SALT_LEN)
    dk = hashlib.pbkdf2_hmac("sha512", password.encode("utf-8"), salt, iterations)
    return {"password": base64.b64encode(dk).decode("ascii"), "salt": base64.b64encode(salt).decode("ascii"),
            "iterations": iterations}


def dynsec_doc(mqtt_id: str, consumer: str, pw: dict) -> dict:
    """§14.2: every account bound to its client id; default deny for every operation; the publisher
    writes `evershell/<id>/#` only, the consumers read it only."""
    topic = "%s/%s/#" % (PREFIX, mqtt_id)

    def client(user, cid, role, text):
        return dict({"username": user, "textName": text, "clientid": cid, "roles": [{"rolename": role}]},
                    **dynsec_hash(pw[user]))
    return {
        "defaultACLAccess": {"publishClientSend": False, "publishClientReceive": False,
                             "subscribe": False, "unsubscribe": False},
        "clients": [
            client("evershell", "evershell-" + mqtt_id, "evershell-publisher", "EverShell (publisher)"),
            client("consumer-s", consumer + "-s", "evershell-consumer", "consumer, snapshot session"),
            client("consumer-e", consumer + "-e", "evershell-consumer", "consumer, events session"),
        ],
        "groups": [],
        "roles": [
            {"rolename": "evershell-publisher", "textName": "publish-only on this deployment",
             "acls": [{"acltype": "publishClientSend", "topic": topic, "priority": 0, "allow": True}]},
            {"rolename": "evershell-consumer", "textName": "read-only on this deployment",
             "acls": [{"acltype": "subscribePattern", "topic": topic, "priority": 0, "allow": True},
                      {"acltype": "unsubscribePattern", "topic": topic, "priority": 0, "allow": True},
                      {"acltype": "publishClientReceive", "topic": topic, "priority": 0, "allow": True}]},
        ],
    }


# ── the operations ──────────────────────────────────────────────────────────

def _names(extra) -> list:
    out = [SERVICE]
    for n in extra or []:
        n = (n or "").strip().lower()
        if not n:
            continue
        try:
            ipaddress.ip_address(n)
        except ValueError:
            if not _NAME_RE.match(n):
                raise ProvisionError("--mqtt-name %r is not a host name or an IP address" % n) from None
        if n not in out:
            out.append(n)
    return out


def _load_state(lay: Layout) -> dict:
    try:
        st = json.loads(_read(lay.state))
    except FileNotFoundError:
        raise ProvisionError("the bundled broker is not provisioned in %s (run without --renew-cert / "
                             "--rotate / --mqtt-reprovision first)" % lay.out) from None
    except (OSError, ValueError) as e:
        raise ProvisionError("%s cannot be read (%s)" % (lay.state, type(e).__name__)) from None
    if not isinstance(st, dict) or st.get("v") != 1 or not mqtthold.valid_mqtt_id(st.get("id")):
        raise ProvisionError("%s is not a provisioning record" % lay.state)
    return st


def _passwords(lay: Layout) -> dict:
    """The current plaintext passwords, from their own 0600/0400 files (only to re-hash them)."""
    try:
        return {"evershell": _read(os.path.join(lay.client, "password")).decode().strip(),
                "consumer-s": _read(os.path.join(lay.consumers, "consumer-s.password")).decode().strip(),
                "consumer-e": _read(os.path.join(lay.consumers, "consumer-e.password")).decode().strip()}
    except (OSError, UnicodeDecodeError):
        raise ProvisionError("the account password files are missing; run --rotate") from None


def _write_accounts(lay: Layout, st: dict, pw: dict, new_passwords: bool) -> list:
    out = []
    doc = json.dumps(dynsec_doc(st["id"], st["consumer"], pw), indent=2, sort_keys=True).encode() + b"\n"
    p = os.path.join(lay.broker, "dynamic-security.json")
    _write(p, doc, 0o400, BROKER_UID)
    out.append(p)
    if new_passwords:
        p = os.path.join(lay.client, "password")
        _write(p, pw["evershell"].encode() + b"\n", 0o400, APP_UID)
        out.append(p)
        for u in ("consumer-s", "consumer-e"):
            p = os.path.join(lay.consumers, u + ".password")
            _write(p, pw[u].encode() + b"\n", 0o600, 0)
            out.append(p)
    for name, data in (("url", "mqtts://%s:%d" % (SERVICE, PORT)), ("username", "evershell"), ("id", st["id"])):
        p = os.path.join(lay.client, name)
        _write(p, data.encode() + b"\n", 0o400, APP_UID)
        out.append(p)
    return out


def _write_cert(lay: Layout, st: dict) -> list:
    try:
        ca_key = serialization.load_pem_private_key(_read(os.path.join(lay.ca, "ca.key")), password=None)
        ca_cert = x509.load_pem_x509_certificate(_read(os.path.join(lay.ca, "ca.crt")))
    except (OSError, ValueError) as e:
        raise ProvisionError("the bundled broker's CA cannot be read (%s)" % type(e).__name__) from None
    key, cert = new_server_cert(ca_key, ca_cert, st["names"])
    out = []
    for path, data, mode, uid in ((os.path.join(lay.broker, "server.key"), _pem_key(key), 0o400, BROKER_UID),
                                  (os.path.join(lay.broker, "server.crt"), _pem_cert(cert), 0o444, BROKER_UID)):
        _write(path, data, mode, uid)
        out.append(path)
    ca_pem = _pem_cert(ca_cert)
    for path, uid in ((os.path.join(lay.client, "ca.pem"), APP_UID), (os.path.join(lay.consumers, "ca.pem"), 0)):
        _write(path, ca_pem, 0o444 if uid == 0 else 0o400, uid)
        out.append(path)
    st["cert_not_after"] = int(cert.not_valid_after_utc.timestamp())
    return out


def _save_state(lay: Layout, st: dict) -> None:
    _write(lay.state, json.dumps(st, indent=2, sort_keys=True).encode() + b"\n", 0o600, 0)


def provision(out: str, names=None, consumer: str = "", mqtt_id: str = "") -> dict:
    lay = Layout(out)
    if os.path.exists(lay.state):
        raise ProvisionError("the bundled broker is already provisioned (%s); use --renew-cert, --rotate or "
                             "--mqtt-reprovision" % lay.state)
    consumer = (consumer or CONSUMER_DEFAULT).strip().lower()
    if not _CONSUMER_RE.match(consumer):
        raise ProvisionError("--mqtt-consumer must be 1-41 characters of a-z, 0-9, _ and -")
    if mqtt_id and not mqtthold.valid_mqtt_id(mqtt_id):
        raise ProvisionError("--mqtt-id must be 26 lower-case base32 characters (Settings shows it)")
    st = {"v": 1, "id": mqtt_id or mqtthold.new_mqtt_id(), "consumer": consumer, "names": _names(names),
          "prefix": PREFIX}
    lay.prepare()
    ca_key, ca_cert = new_ca()
    _write(os.path.join(lay.ca, "ca.key"), _pem_key(ca_key), 0o400, 0)
    _write(os.path.join(lay.ca, "ca.crt"), _pem_cert(ca_cert), 0o444, 0)
    del ca_key
    pw = {u: new_password() for u in ("evershell", "consumer-s", "consumer-e")}
    files = _write_cert(lay, st) + _write_accounts(lay, st, pw, True)
    del pw
    _save_state(lay, st)
    lay.seal()
    return {"id": st["id"], "files": files + [lay.state]}


def renew_cert(out: str, names=None) -> dict:
    lay = Layout(out)
    st = _load_state(lay)
    st["names"] = _names(list(st.get("names") or []) + list(names or []))
    lay.prepare()
    files = _write_cert(lay, st)
    _save_state(lay, st)
    lay.seal()
    return {"id": st["id"], "files": files}


def rotate(out: str) -> dict:
    lay = Layout(out)
    st = _load_state(lay)
    lay.prepare()
    pw = {u: new_password() for u in ("evershell", "consumer-s", "consumer-e")}
    files = _write_accounts(lay, st, pw, True)
    del pw
    lay.seal()
    return {"id": st["id"], "files": files}


def reprovision(out: str, new_id: str, revoke_id: str) -> dict:
    """§14.3 ownership rule: replaces the broker's accounts with the new id's, so it REVOKES the old
    id's publisher. Allowed only with --mqtt-revoke-id naming exactly the id it revokes."""
    lay = Layout(out)
    st = _load_state(lay)
    if not mqtthold.valid_mqtt_id(new_id):
        raise ProvisionError("--mqtt-id must be the new deployment id (26 lower-case base32 characters)")
    if revoke_id != st["id"]:
        raise ProvisionError(
            "reprovisioning revokes the publisher of deployment %s on this broker. Run it only on a broker "
            "the original instance no longer uses, with --mqtt-revoke-id %s (a copy that runs at the same "
            "time as the original needs its own install directory and broker)." % (st["id"], st["id"]))
    if new_id == st["id"]:
        raise ProvisionError("--mqtt-id is the id already provisioned; nothing to do")
    pw = _passwords(lay)
    lay.prepare()
    st["id"] = new_id
    files = _write_accounts(lay, st, pw, False)
    del pw
    _save_state(lay, st)
    lay.seal()
    return {"id": new_id, "revoked": revoke_id, "files": files}


def add_arguments(p: argparse.ArgumentParser) -> None:
    p.add_argument("--out", required=True, help="the install's secrets/ directory")
    p.add_argument("--mqtt-name", action="append", default=[], dest="names",
                   help="an extra name or IP in the broker certificate (repeatable; `mosquitto` is always in)")
    p.add_argument("--mqtt-consumer", default="", dest="consumer",
                   help="the consumer client-id stem (default klopot-evershell: ids <stem>-s and <stem>-e)")
    p.add_argument("--mqtt-id", default="", dest="mqtt_id", help="the deployment id (first run or --mqtt-reprovision)")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--renew-cert", action="store_true", help="a new broker certificate from the same CA")
    g.add_argument("--rotate", action="store_true", help="new passwords for the three accounts")
    g.add_argument("--mqtt-reprovision", action="store_true", dest="reprovision",
                   help="bind the broker to a new deployment id (needs --mqtt-revoke-id <old id>)")
    p.add_argument("--mqtt-revoke-id", default="", dest="revoke_id", help="the old id reprovisioning revokes")


def run(args) -> int:
    os.umask(0o077)
    try:
        if args.renew_cert:
            res = renew_cert(args.out, args.names)
            what = "renewed the broker certificate"
        elif args.rotate:
            res = rotate(args.out)
            what = "rotated the three account passwords"
        elif args.reprovision:
            res = reprovision(args.out, (args.mqtt_id or "").strip().lower(), (args.revoke_id or "").strip().lower())
            what = "bound the broker to deployment %s (revoked %s)" % (res["id"], res["revoked"])
        else:
            res = provision(args.out, args.names, args.consumer, (args.mqtt_id or "").strip().lower())
            what = "provisioned the bundled broker"
    except ProvisionError as e:
        print("mqtt-provision: %s" % e, file=sys.stderr)
        return 2
    # doar căi şi id-uri: niciodată o parolă
    print("mqtt-provision: %s; deployment id %s" % (what, res["id"]))
    for f in res["files"]:
        print("  wrote %s" % f)
    if args.renew_cert or args.rotate or args.reprovision:
        print("restart the broker: docker compose restart mosquitto (the app re-reads its files at the next connect)")
    else:
        print("publishing stays OFF: an Owner turns it on in Settings → Alert delivery → Event publishing (MQTT)")
    return 0
