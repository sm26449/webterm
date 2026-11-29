"""Validation of host names and Unix user names that end up in a command line or a config file.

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
