"""Render the two agent routes into the volume read by Traefik. Input belongs to the gateway."""
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import stat
import time

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from . import edgelists, edgemtls, fwddomain

INPUT = Path("/input")
OUTPUT = Path("/edge-rendered")
STATUS = Path("/run/edge-status/policy")


def read(name, limit):
    fd = os.open(INPUT / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("expected regular file")
        data = source.read(limit + 1)
        if len(data) > limit:
            raise ValueError("input too large")
        return data


def publish(name, data):
    path = OUTPUT / name
    if path.exists() and path.read_bytes() == data:
        return
    tmp = path.with_suffix(".tmp")
    tmp.write_bytes(data)
    tmp.replace(path)


def render(name):
    doc = json.loads(read(name, 128 * 1024))
    if not isinstance(doc, dict):
        raise ValueError("expected route document")
    if doc == {}:
        return {}
    if name == edgelists.FILE_NAME:
        routers = doc["http"]["routers"]
        if not isinstance(routers, dict) or not {"webterm-agent-allow", "webterm-agent-deny"}.intersection(routers):
            raise ValueError("missing agent routers")
        groups = []
        for kind in ("allow", "deny"):
            key = "webterm-agent-" + kind
            if key not in routers:
                groups.append([])
                continue
            rule = routers[key]["rule"]
            # Acceptăm lista întreagă din formatul publicat; un element invalid nu poate dispărea din deny.
            _, separator, entries = rule.partition(" && Path(`/agent/ws`) && (")
            if not separator or not entries.endswith(")"):
                raise ValueError("invalid network list")
            members = entries[:-1].split(" || ")
            if len(members) > 500:
                # o listă deny trunchiată în tăcere ar publica o politică incompletă
                raise ValueError("too many networks")
            networks = []
            for member in members:
                match = re.fullmatch(r"ClientIP\(`([a-fA-F0-9:./]+)`\)", member)
                if not match:
                    raise ValueError("invalid network entry")
                networks.append(str(ipaddress.ip_network(match[1])))
            groups.append(networks)
        try:
            domain = read(edgelists.DOMAIN_FILE, 253).decode("ascii")
        except FileNotFoundError:
            domain = ""
        if domain and not fwddomain.valid_domain(domain):
            raise ValueError("invalid forwarding domain")
        return edgelists.render_rules(*groups, edgelists._hosts_rule(domain))
    headers = doc["http"]["middlewares"]["webterm-agent-mtls-secret"]["headers"]["customRequestHeaders"]
    secret = headers["X-Webterm-Mtls-Router"]
    host = edgemtls.agent_host()
    if not host or not re.fullmatch(r"[a-zA-Z0-9_-]{43}", secret):
        raise ValueError("invalid agent route")
    cert = x509.load_pem_x509_certificate(read(edgemtls.CA_FILE, 16384))
    publish(edgemtls.CA_FILE, cert.public_bytes(Encoding.PEM))
    return edgemtls.render_router(host, secret)


def revision(name):
    try:
        st = (INPUT / name).lstat()
        return "%s:%s" % (st.st_ino, st.st_mtime_ns)
    except OSError:
        return "unavailable"


def refresh():
    errors = []
    for name, auxiliary in ((edgelists.FILE_NAME, edgelists.DOMAIN_FILE), (edgemtls.FILE_NAME, edgemtls.CA_FILE)):
        versions = revision(name), revision(auxiliary)
        try:
            doc = render(name)
            publish(name, json.dumps(doc, sort_keys=True).encode())
        except (ValueError, KeyError, TypeError, OSError, AttributeError, RecursionError) as exc:
            # Identificăm propunerea şi fişierul asociat fără a scrie în log conţinutul lor.
            errors.append("%s@%s + %s@%s: %s" % (name, versions[0], auxiliary, versions[1], type(exc).__name__))
    status = "\n".join(errors) if errors else "healthy"
    if not STATUS.exists() or STATUS.read_text() != status:
        tmp = STATUS.with_suffix(".tmp")
        tmp.write_text(status)
        tmp.replace(STATUS)
        if errors:
            logging.warning("Edge policy: %s", status)


def main():
    while True:
        refresh()
        time.sleep(2)


if __name__ == "__main__":
    main()
