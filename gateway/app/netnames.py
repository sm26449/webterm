"""Validation of host names and Unix user names that end up in a command line or a config file,
and the addresses a saved host, forward or test may never target (cloud metadata, link-local).

The agent of a host reports its `hostname` and `user`; the gateway later puts them in an `ssh`
command or an `~/.ssh/config` block on ANOTHER host (deploy keys). A compromised agent must not be
able to turn them into options or directives, so they are checked when the report arrives
(`core` reconcile) and again right before use (`deploy_keys_api._dk_ssh_target`). No imports from
the gateway: any layer may use it.
"""
import ipaddress
import re

# acelaşi tipar ca rootmove._USER_RE (useradd / POSIX portabil); fără liniuţă la început
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_LABEL_RE = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?$")


def valid_user(u) -> bool:
    return isinstance(u, str) and bool(USER_RE.match(u))


def valid_host(h) -> bool:
    """Un nume DNS (etichete de litere/cifre/`-`/`_`, fără `-` la capete) sau o adresă IP literală.
    Refuză tot ce ar putea deveni opţiune (`-oProxyCommand=…`), spaţii, caractere de control şi
    rânduri noi (o directivă în plus într-un bloc de ssh config)."""
    if not isinstance(h, str) or not h or len(h) > 253 or h != h.strip():
        return False
    if h.startswith("-") or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in h):
        return False
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    name = h[:-1] if h.endswith(".") else h
    return all(_LABEL_RE.match(lbl) for lbl in name.split("."))


# Serviciul de metadate al cloud-ului dă credenţialele maşinii (IAM, tokenuri de cont de serviciu),
# iar link-local (169.254/16, fe80::/10) e plaja lui şi a altor servicii interne ale hypervisorului.
# Adresa nespecificată (0.0.0.0, ::) ajunge la serviciile locale ale celui care se conectează.
# Loopback-ul NU e aici: un forward spre 127.0.0.1 e chiar cazul normal (serviciul de pe hostul
# agentului), iar hosturile directe pe 127.0.0.1 sunt folosite în medii de test.
METADATA_NAMES = frozenset({"169.254.169.254", "metadata.google.internal", "metadata", "fd00:ec2::254",
                            "metadata.azure.com", "instance-data", "instance-data.ec2.internal"})


def blocked_ip(ip) -> bool:
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return (ip.is_link_local or ip.is_unspecified or str(ip) in METADATA_NAMES
            or (ip.version == 4 and ip in ipaddress.ip_network("0.0.0.0/8")))


def blocked_target(host) -> bool:
    """Numele sau adresa LITERALĂ e una interzisă. Pentru un nume, `blocked_ip` se aplică şi
    adreselor în care se rezolvă (apelantul care rezolvă: hosts_api test, core la conectare)."""
    h = (host or "").strip().strip("[]").lower().rstrip(".") if isinstance(host, str) else ""
    if not h:
        return False
    if h in METADATA_NAMES:
        return True
    try:
        ip = ipaddress.ip_address(h.split("%", 1)[0])
    except ValueError:
        return False
    return blocked_ip(ip)
