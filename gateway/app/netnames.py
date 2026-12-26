"""Validation of host names and Unix user names that end up in a command line or a config file,
and the addresses a saved host, forward or test may never target (cloud metadata, link-local).

The agent of a host reports its `hostname` and `user`; the gateway later puts them in an `ssh`
command or an `~/.ssh/config` block on ANOTHER host (deploy keys). A compromised agent must not be
able to turn them into options or directives, so they are checked when the report arrives
(`core` reconcile) and again right before use (`deploy_keys_api._dk_ssh_target`). No imports from
the gateway: any layer may use it.
"""
import asyncio
import concurrent.futures
import functools
import http.client
import ipaddress
import os
import re
import socket
import urllib.request

# Numele unui user Unix raportat de agent, pus într-o destinaţie `ssh` sau într-un `User` din
# `~/.ssh/config`. Setul POSIX portabil plus punct şi majuscule: conturile din LDAP / AD (`john.doe`,
# `Admin`) sunt reale, iar tiparul `useradd` (doar litere mici) le arunca după upgrade-ul 3.9.1 —
# Test-ul cheii de deploy şi „ssh config" se rupeau (audit 3.9.1, L-3). Rămân refuzate: liniuţa la
# început (opţiune), `@` (ssh desparte user@host), `%` (token ssh_config), `$`, `/`, `:`, spaţii,
# control. NU e tiparul din rootmove: acolo userul intră în `chown` ca root, unde `john.doe` se poate
# citi `user.grup` — rootmove îşi păstrează tiparul strict.
# Lungimea (verificare finală 3.9.1, L4): până la 255 de caractere, limita Linux (LOGIN_NAME_MAX = 256,
# cu NUL-ul final); 32 e doar implicitul lui `useradd`, iar LDAP / AD / SSSD dau nume mai lungi, valide
# pe host. Cifra la început e permisă (ssh n-o citeşte ca opţiune); un nume DOAR din cifre nu (ar
# arăta ca un UID — systemd şi shadow-utils îl refuză la fel).
USER_RE = re.compile(r"^(?![0-9]+$)[A-Za-z0-9_][A-Za-z0-9._-]{0,254}$")
_LABEL_RE = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?$")


def valid_user(u) -> bool:
    # fullmatch: `$` din `match` acceptă şi un `\n` final — un rând nou în plus în ssh config
    return isinstance(u, str) and bool(USER_RE.fullmatch(u))


def valid_host(h) -> bool:
    """Un nume DNS (etichete de litere/cifre/`-`/`_`, fără `-` la capete) sau o adresă IP literală.
    Refuză tot ce ar putea deveni opţiune (`-oProxyCommand=…`), spaţii, caractere de control şi
    rânduri noi (o directivă în plus într-un bloc de ssh config)."""
    if not isinstance(h, str) or not h or len(h) > 253 or h != h.strip():
        return False
    if h.startswith("-") or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in h):
        return False
    # `%` = zona IPv6 (`fe80::1%eth0`): `ipaddress` acceptă după el ORICE text, deci şi `$(id)` sau
    # un backtick; `@` îl face pe ssh să despartă user@host la ULTIMUL @ (`::1%a@evil.example`
    # ţinteşte evil.example). Niciunul nu are ce căuta într-o ţintă de cheie de deploy (review 3.9.1).
    if "%" in h or "@" in h:
        return False
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    name = h[:-1] if h.endswith(".") else h
    return all(_LABEL_RE.match(lbl) for lbl in name.split("."))


# ── clasificarea adreselor (un singur loc: hosturi, forward-uri, test, MQTT) ─────────────────────
# Serviciul de metadate al cloud-ului dă credenţialele maşinii (IAM, tokenuri de cont de serviciu),
# iar link-local (169.254/16, fe80::/10) e plaja lui şi a altor servicii interne ale hypervisorului.
# Adresa nespecificată (0.0.0.0, ::) ajunge la serviciile locale ale celui care se conectează.
# Loopback-ul e o clasă separată: un forward spre 127.0.0.1 e chiar cazul normal (serviciul de pe
# hostul agentului); doar dial-urile DIRECTE ale gateway-ului îl refuză (`direct=True`).
METADATA_NAMES = frozenset({"169.254.169.254", "metadata.google.internal", "metadata", "fd00:ec2::254",
                            "metadata.azure.com", "instance-data", "instance-data.ec2.internal",
                            "100.100.100.200"})          # Alibaba Cloud
_METADATA_IPS = frozenset(ipaddress.ip_address(x) for x in
                          ("169.254.169.254", "fd00:ec2::254", "100.100.100.200"))
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")      # RFC 8215, local-use
_SIIT = ipaddress.ip_network("::ffff:0:0:0/96")            # IPv4-translated (RFC 2765 / SIIT)
_THIS_NET = ipaddress.ip_network("0.0.0.0/8")
_BROADCAST = ipaddress.ip_address("255.255.255.255")


def _embedded(ip) -> list:
    """Adresa însăşi + IPv4-ul ascuns în ea (mapped, 6to4, NAT64, Teredo, IPv4-compatible): un
    `::ffff:169.254.169.254` sau `64:ff9b::a9fe:a9fe` ajunge exact acolo unde ajunge IPv4-ul."""
    out = [ip]
    if ip.version == 6:
        if ip.ipv4_mapped:
            out.append(ip.ipv4_mapped)
        if ip.sixtofour:
            out.append(ip.sixtofour)
        if ip.teredo:
            out.extend(ip.teredo)
        if ip in _NAT64 or ip in _SIIT:
            out.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
        if ip in _NAT64_LOCAL:
            n = int(ip)
            # Două aşezări: sufixul /96 (64:ff9b:1::a.b.c.d — biţii 48-95 zero) şi formatul RFC 6052
            # /48 (IPv4 în biţii 48-63 şi 72-87, octetul `u` = 0 la 64-71, sufixul 88-127 zero).
            # Le alegem după structură (audit 3.9.1, L5): citit şi ca /96, un /48 obişnuit dădea un
            # 0.0.0.0 fictiv („unspecified") şi refuza o destinaţie permisă. Ambiguu (ambele părţi
            # nenule) = ambele interpretări, deci fail closed.
            mid = (n >> 32) & ((1 << 48) - 1)
            suffix48 = n & ((1 << 40) - 1)
            if mid == 0 or suffix48 != 0:
                out.append(ipaddress.IPv4Address(n & 0xFFFFFFFF))
            if mid != 0:
                hi = (n >> 64) & 0xFFFF
                lo = (n >> 40) & 0xFFFF
                out.append(ipaddress.IPv4Address((hi << 16) | lo))
        if int(ip) >> 32 == 0 and int(ip) > 1:           # ::a.b.c.d (IPv4-compatible, depreciat)
            out.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    return out


def classify_ip(ip) -> str:
    """'' = o adresă obişnuită; altfel clasa: metadata, link_local, unspecified, multicast,
    broadcast, loopback. Clasa adresei ascunse contează la fel ca a celei vizibile.
    Local L1 (verificare finală 3.9.1): o adresă IPv6 poate avea MAI MULTE citiri IPv4 (NAT64 local-use
    cu aşezare ambiguă, Teredo server + client). Se întorcea clasa primei citiri: un loopback citit
    întâi (permis la un forward) ascundea un link-local / metadate citit al doilea. Acum se cântăresc
    toate citirile şi câştigă clasa cea mai strictă, în aceeaşi ordine ca înainte."""
    found = set()
    for c in _embedded(ip):
        if c == _BROADCAST:
            found.add("broadcast")
        elif c.is_link_local:                # inclusiv 169.254.169.254 (clasa istorică din MQTT §10.4)
            found.add("link_local")
        elif c in _METADATA_IPS:
            found.add("metadata")
        elif c.is_unspecified or (c.version == 4 and c in _THIS_NET):
            found.add("unspecified")
        elif c.is_multicast:
            found.add("multicast")
        elif c.is_loopback:
            found.add("loopback")
    for cls in ("broadcast", "link_local", "metadata", "unspecified", "multicast", "loopback"):
        if cls in found:
            return cls
    return ""


def parse_ip(text: str):
    """IP literal ca îl înţelege `getaddrinfo` (glibc), nu doar forma canonică: `inet_aton` acceptă
    2852039166, 0xa9fea9fe, 0251.0376.0251.0376, 169.254.43518 — toate 169.254.169.254. None = nu e
    o adresă (deci un nume DNS). `noncanonical=True` când forma nu e cea canonică."""
    h = text.strip().strip("[]")
    try:
        return ipaddress.ip_address(h), False
    except ValueError:
        pass
    if h and all(c in "0123456789abcdefxABCDEFX." for c in h) and any(c.isdigit() for c in h):
        try:
            return ipaddress.IPv4Address(socket.inet_aton(h)), True
        except (OSError, ValueError):
            return None, False
    return None, False


_LOOPBACK_NAMES = frozenset({"localhost", "ip6-localhost", "ip6-loopback", "localhost.localdomain"})


def _loopback_allowed() -> bool:
    """Doar medii de test / dezvoltare: `WEBTERM_ALLOW_LOOPBACK_TARGETS=1`."""
    return os.environ.get("WEBTERM_ALLOW_LOOPBACK_TARGETS", "") == "1"


# clase refuzate pentru orice ţintă salvată / deschisă (host, forward, jump, test)
_ALWAYS = frozenset({"metadata", "link_local", "unspecified", "multicast", "broadcast"})


def target_refused(host, direct: bool = False) -> str:
    """'' = permis; altfel motivul. `direct=True`: dial făcut chiar de gateway (ssh/telnet direct,
    testul de conexiune fără via) — refuză şi loopback-ul (serviciile gateway-ului însuşi), cu
    excepţia explicită `WEBTERM_ALLOW_LOOPBACK_TARGETS=1` (medii de test). O formă numerică
    necanonică (`0xa9fea9fe`) e refuzată oricum: nimic legitim nu se scrie aşa, iar un agent /
    server SSH care o rezolvă ar ajunge exact unde forma canonică e blocată."""
    h = (host or "").strip().lower().rstrip(".") if isinstance(host, str) else ""
    if not h:
        return ""
    if h.strip("[]") in METADATA_NAMES:
        return "metadata"
    # numele de loopback (RFC 6761: *.localhost) — la un dial DIRECT ajung la serviciile gateway-ului
    if direct and (h in _LOOPBACK_NAMES or h.endswith(".localhost")) and not _loopback_allowed():
        return "loopback"
    if "%" in h:
        return "scoped"
    ip, noncanonical = parse_ip(h)
    if ip is None:
        return ""
    if noncanonical:
        return "noncanonical"
    cls = classify_ip(ip)
    if cls in _ALWAYS:
        return cls
    if cls == "loopback" and direct and not _loopback_allowed():
        return cls
    return ""


def blocked_ip(ip, direct: bool = False) -> bool:
    cls = classify_ip(ip)
    if cls in _ALWAYS:
        return True
    return cls == "loopback" and direct and not _loopback_allowed()


def blocked_target(host, direct: bool = False) -> bool:
    """Numele sau adresa LITERALĂ e una interzisă. Pentru un nume, `blocked_ip` se aplică şi
    adreselor în care se rezolvă (apelantul care rezolvă: hosts_api test, core la conectare).
    Rezidual cunoscut: ţintele rezolvate de AGENT (forward, *-jump) cu un NUME care rezolvă intern
    la metadate nu pot fi verificate aici — cere ca agentul să refuze la `fwd_open` (agent nou)."""
    return bool(target_refused(host, direct))


def create_checked_connection(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None):
    """`socket.create_connection` pentru destinaţiile pe care gateway-ul le contactează singur în afară
    (webhook-ul de alerte, serverul SMTP — local L5, verificare finală 3.9.1). Numele se rezolvă AICI,
    fiecare adresă rezultată trece prin `blocked_ip`, iar conexiunea merge la adresa verificată (fără
    a doua rezolvare: un DNS care se schimbă între verificare şi conectare nu ocoleşte poarta). Orice
    adresă interzisă printre rezultate = refuz (fail-closed). Loopback-ul rămâne permis (un releu SMTP
    local e legitim), ca la verificarea din Setări."""
    host, port = address[0], address[1]
    why = target_refused(host)
    if why:
        raise OSError("destination refused (%s)" % why)
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addrs = []
    for family, _t, _p, _c, sa in infos:
        ip = ipaddress.ip_address(str(sa[0]).split("%", 1)[0])
        if blocked_ip(ip):
            raise OSError("destination refused (%s resolves to a blocked address)" % host)
        addrs.append((family, sa))
    err = OSError("no address for %s" % host)
    for _family, sa in addrs:
        try:
            return socket.create_connection((sa[0], sa[1]), timeout, source_address)
        except OSError as e:
            err = e
    raise err


# ── Pool separat pentru I/O-ul de reţea spre exterior (audit A5-1, 2026-12-26) ──
# DNS + HTTP/SMTP/FTPS spre exterior ţin un fir blocat cât resolverul sau serverul nu răspund
# (`timeout=` din urlopen/smtplib nu acoperă getaddrinfo). Pe pool-ul implicit al buclei
# (min(32, cpu+4) fire) concurau cu munca locală de care depind terminalele: read_tail / replay la
# attach, build_history_block, execute_atomic. Un resolver căzut plus o rafală de alerte puteau umple
# pool-ul şi îngheţa attach-ul tuturor. Aici au pool-ul lor, mărginit: se umple doar el.
NET_POOL = concurrent.futures.ThreadPoolExecutor(max_workers=16, thread_name_prefix="wt-net")


async def to_net_thread(fn, *args, **kwargs):
    """`asyncio.to_thread`, dar pe NET_POOL: pentru orice apel blocant care iese din container."""
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(NET_POOL, functools.partial(fn, *args, **kwargs))


async def getaddrinfo(host, port, timeout: float = 5.0, **kwargs) -> list:
    """`loop.getaddrinfo` pe NET_POOL, cu termen. Ridică OSError / asyncio.TimeoutError."""
    return await asyncio.wait_for(to_net_thread(socket.getaddrinfo, host, port, **kwargs), timeout)


def dest_refused_sync(host, port, direct: bool = False) -> str:
    """'' = permis; altfel motivul. Forma literală (`target_refused`) plus FIECARE adresă în care se
    rezolvă numele acum (`blocked_ip`) — pentru destinaţii la care gateway-ul se conectează printr-o
    bibliotecă ce rezolvă singură (asyncssh, ftplib), unde `create_checked_connection` nu se poate
    pune. Un nume care nu se rezolvă acum = "unresolved" (refuz, nu permis: altfel un DNS ostil care
    răspunde întâi cu eroare şi apoi cu metadatele ar trece — review rc2). Rezidual:
    între verificare şi conectare biblioteca rezolvă din nou (DNS rebinding) — acceptat, fiindcă
    destinaţia o alege un operator cu `backups.manage` şi re-auth, nu cineva din afară (audit A3-1).
    Blocant (DNS): pe buclă se cheamă `dest_refused`."""
    why = target_refused(host, direct)
    if why:
        return why
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return "unresolved"
    for _family, _t, _p, _c, sa in infos:
        try:
            ip = ipaddress.ip_address(str(sa[0]).split("%", 1)[0])
        except ValueError:
            return "unparsable address"
        if blocked_ip(ip, direct):
            return "resolves to a blocked address"
    return ""


async def dest_refused(host, port, direct: bool = False, timeout: float = 5.0) -> str:
    """`dest_refused_sync` de pe buclă: forma literală imediat, rezolvarea pe NET_POOL, cu termen.
    Termenul acoperă şi aşteptarea unui fir liber din pool: expirat = "unresolved" (refuz), nu ''
    — un pool plin sau un DNS lent intenţionat nu trebuie să deschidă poarta (review rc2, M)."""
    why = target_refused(host, direct)
    if why:
        return why
    try:
        return await asyncio.wait_for(to_net_thread(dest_refused_sync, host, port, direct), timeout)
    except asyncio.TimeoutError:
        return "unresolved"


# Conexiunile HTTP(S) prin aceeaşi poartă (mutate din email_alerts în 3.13): le folosesc şi webhook-ul
# de alerte, şi cel de integrare (inthook), iar email_alerts îl cheamă acum pe inthook — clasele stau
# aici, jos, ca niciunul să nu-l importe pe celălalt doar pentru ele.
class CheckedHTTP(http.client.HTTPConnection):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._create_connection = create_checked_connection


class CheckedHTTPS(http.client.HTTPSConnection):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._create_connection = create_checked_connection


class CheckedHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(CheckedHTTP, req)


class CheckedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(CheckedHTTPS, req, context=self._context)
