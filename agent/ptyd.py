#!/usr/bin/env python3
"""ptyd - WebTerm host agent.

Single-file, Python 3.6+ stdlib-only daemon that keeps pty sessions alive on
this host and bridges them to the WebTerm gateway over an outbound WebSocket
connection authenticated with a per-host token.

Usage:
  ptyd.py start            daemonize (default)
  ptyd.py run              run in foreground
  ptyd.py stop             stop the running daemon
  ptyd.py status           print daemon status
  ptyd.py info             print paths, commands and upload location
  ptyd.py selftest         import check only (run on a new version before it replaces this one)
  ptyd.py uninstall [-y]   remove the agent from this host

Config: ~/.webterm/agent.json  {"url": "wss://gw/agent/ws", "token": "..."}
"""

import base64
import binascii
import calendar
import errno
import fcntl
import glob
import hashlib
import zlib
import hmac
import ipaddress
import json
import os
import pty
import pwd
import queue
import re
import select
import selectors
import shutil
import signal
import socket
import ssl
import stat
import struct
import subprocess
import sys
import termios
import threading
import time

AGENT_VERSION = 65

# v62: ce ştie agentul, anunţat în `hello` (docs/design/AGENT-63.md §1). Gateway-ul decide după
# capabilitate, nu după versiune: build-urile 62 abandonate în 3.7.1 (feat/agent62-autoclose) raportau
# tot 62, cu o închidere respinsă de audit, dar n-au trimis niciodată aceste nume.
AGENT_CAPS = ("fwd_addr_policy", "kill_if_quiet/2")

# Sub atâtea secunde de valabilitate, un certificat se roteşte prea des ca un pin pe el să
# însemne altceva decât o cădere programată. 48h: peste ce emite un CA intern (12h la Caddy),
# mult sub ce emite un CA public (90 de zile la Let's Encrypt).
CERT_PIN_MIN_LIFETIME = 48 * 3600
PROTO = 1

RUN_MAX_TIMEOUT = 300           # plafon timeout pentru op-ul `run` (consola de flotă)
RUN_OUTPUT_CAP = 256 * 1024     # plafon stdout/stderr per rulare non-interactivă
RUN_CAPTURE_HARD = 8 * 1024 * 1024   # G3: plafon DUR de captură în RAM/flux (înainte de
                                     # trunchierea la RUN_OUTPUT_CAP) — peste atât omorâm
                                     # procesul, ca `yes`/`cat /dev/zero` prin flotă să nu
                                     # umple memoria agentului
MAX_RUNS = 16                        # rulări `run` concurente per agent — fără cap, sute de cereri
                                     # simultane pornesc sute de thread-uri + procese → epuizare PID/FD
WS_MSG_MAX = 32 * 1024 * 1024   # G4: plafon pe mesajul WS REASAMBLAT total (fragmente)
LOG_MAX = 4 * 1024 * 1024       # G7: rotăm ptyd.log peste atât (trunchiere în _tick)
AGENT_HUNG_AFTER = 120.0        # G1: agent care nu şi-a atins fişierul de liveness atâtea
                                # secunde e considerat BLOCAT → watchdog-ul îl omoară + reporneşte

FS_CHUNK = 256 * 1024            # bytes per file-read reply
FS_MAX_LIST = 2000              # entries returned by fs_list
UPLOAD_CRC_MAX = 256            # căi de upload cu CRC incremental ţinut în RAM (anti creştere
                               # nemărginită): evicţie FIFO a celei mai vechi peste prag

MAX_SESSIONS = 32
CONNECT_STUCK_SECS = 120      # o conectare mai lungă de-atât e blocată: o reluăm
RING_LIMIT = 2 * 1024 * 1024          # scrollback bytes kept per session
OUTBOX_LIMIT = 4 * 1024 * 1024        # drop connection if gateway stalls
# Backlog-uri de intrare mărginite (anti-OOM la producător rapid + consumator lent):
# input pentru un pty blocat, respectiv octeți de scris către o țintă de forward lentă.
PENDING_INPUT_MAX = 1 * 1024 * 1024   # input în așteptare per sesiune (paste-storm în app blocată)
FWD_WBUF_MAX = 8 * 1024 * 1024        # octeți în așteptare către ținta unui forward
READ_CHUNK = 65536
HEARTBEAT_INTERVAL = 30.0
DIAG_INTERVAL = 3600.0          # snapshot complet (reţea/rute/mounturi/sistem): push orar + la connect
HB_ACK_TIMEOUT = 75.0           # fără ack la heartbeat atâta timp → conexiunea nu mai ajunge la
                               # gateway (half-open); forţăm reconnect (detecţie mai rapidă/fiabilă
                               # decât TCP keepalive, care unele NAT-uri îl blochează)
EXITED_TTL = 24 * 3600
BACKOFF_MIN, BACKOFF_MAX = 1.0, 60.0
# Cât trebuie să reziste o conexiune ca s-o considerăm sănătoasă şi să repunem backoff-ul la
# minim. Peste HEARTBEAT_INTERVAL, ca o legătură tăiată înainte de primul heartbeat să NU
# treacă drept stabilă.
STABLE_CONNECTION = 120.0
SID_LEN = 32
_HEX = frozenset("0123456789abcdef")


def _is_hex_sid(s):
    # sid-urile gateway-ului sunt hex (uuid4 fără liniuţe); ţinem numele de sesiune tmux
    # curat de sintaxa de ţintă tmux (`=:.{}` etc.) fără a depinde de modulul `re`
    return all(c in _HEX for c in s)


FRAME_CTRL = b"J"
FRAME_DATA = b"D"
FRAME_FWD = b"F"                       # port-forward: FRAME_FWD + stream_id(32) + bytes
                                       # (reutilizat și pentru consolele SERIALE — tot
                                       #  un stream de octeți brut, keyed pe stream_id)
FRAME_FSWRITE = b"W"                    # upload chunk BINAR (agent v55): un bloc de fişier călătoreşte
                                       # ca octeţi BRUŢI, nu base64 în JSON. base64 = +33% octeţi pe
                                       # sârmă + CPU de encode/decode pe ambele capete (optimizarea
                                       # amânată din 2.3.0). Layout, big-endian:
                                       #   FRAME_FSWRITE(1) + rid(8) + offset(8) + path_len(2) + path + bloc
                                       # rid = id-ul de cerere al gateway-ului (acelaşi spaţiu ca
                                       # `request()`): agentul răspunde cu un FRAME_CTRL `{id: rid, ...}`,
                                       # deci reuseşte exact maşinăria de corelare cerere→răspuns.
                                       # path e inline (nu un „handle" deschis în prealabil): calea
                                       # temp-ului `.wtpart` e stabilă între chunk-uri, iar un handle
                                       # in-memory n-ar supravieţui unui restart de agent în mijlocul
                                       # unui upload resumabil — temp-ul de pe disc da.
FSWRITE_HDR = struct.Struct(">QQH")    # rid, offset, path_len

MAX_FORWARDS = 64                     # conexiuni de forward concurente per agent
MAX_SERIALS = 16                      # console seriale concurente per agent
FWD_RESOLVE_TIMEOUT = 10.0            # DNS pentru ţinta unui forward (pe thread): peste atât
                                      # răspundem `resolve` şi ignorăm rezultatul târziu
CRC_WORKERS = 2                       # thread-uri de fs_crc32 concurente (H-07): CRC-ul e legat
                                      # de DISC, nu de CPU — mai multe nu merg mai repede, doar
                                      # se calcă pe picioare; cererile în plus aşteaptă la coadă
CRC_QUEUE_MAX = 64                    # cereri de CRC în aşteptare peste care refuzăm (busy)
DIAG_FORCE_MIN_INTERVAL = 30.0        # `force` (ocolirea cache-ului de update-uri OS) cel mult
                                      # o dată la atâtea secunde — Refresh ţinut apăsat nu mai
                                      # porneşte N `apt-get -s upgrade` în paralel
FWD_CONNECT_TIMEOUT = 10.0            # connect() non-blocant: dacă ținta nu răspunde
                                      # (IP:port filtrat / SYN black-hole) în atâtea
                                      # secunde, abandonăm — altfel socketul rămâne
                                      # `connecting` la infinit, ținând un slot + un fd

WEBTERM_DIR = os.path.join(os.path.expanduser("~"), ".webterm")
CONFIG_PATH = os.path.join(WEBTERM_DIR, "agent.json")
# v60 — certificatul de client pentru mTLS (docs/design/AGENT-MTLS.md): emis de gateway (care are CA-ul
# instalării), primit o singură dată prin `mtls_provision` sau din scriptul de instalare.
# Cheia ŞI certificatul în ACELAŞI fişier: o singură înlocuire atomică (review 3.7.0: cu două fişiere,
# o eroare între cele două `os.replace` lăsa un certificat nou cu cheia veche).
MTLS_PEM_PATH = os.path.join(WEBTERM_DIR, "agent-mtls.pem")
# Certificatul ANTERIOR, păstrat până când cel nou chiar a mers (audit 3.7.0): dacă reconectarea cu cel
# nou eşuează, încercăm cu cel vechi (încă valabil la gateway până la prima folosire a celui nou),
# abia apoi tokenul. Fără el, un host pe clichet putea rămâne fără nicio cale de intrare.
MTLS_PREV_PATH = os.path.join(WEBTERM_DIR, "agent-mtls.prev.pem")
MTLS_RETRY = 3600.0       # conectat pe token deşi avem certificat: prima reîncercare mTLS după o oră…
MTLS_RETRY_MAX = 86400.0  # …dublată după fiecare eşec, cel mult o dată pe zi
LOCK_PATH = os.path.join(WEBTERM_DIR, "ptyd.lock")
LOG_PATH = os.path.join(WEBTERM_DIR, "ptyd.log")
ALIVE_PATH = os.path.join(WEBTERM_DIR, "alive")   # G1: mtime atins la fiecare tick;
                                                  # stale = event-loop blocat
SELF_PATH = os.path.abspath(__file__)


def _instance_id():
    """Stable per-machine id so the gateway can fence a host token to one box.
    Prefer /etc/machine-id (systemd regenerates it per cloned VM), fall back to
    a random id persisted in ~/.webterm. Hashed so the raw machine-id never
    leaves the host. WEBTERM_INSTANCE_ID overrides (containers that share a
    machine-id, or tests)."""
    env = os.environ.get("WEBTERM_INSTANCE_ID")
    if env:
        return hashlib.sha256(("webterm-instance:" + env).encode()).hexdigest()[:32]
    raw = ""
    for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            with open(p) as f:
                raw = f.read().strip()
            if raw:
                break
        except OSError:
            pass
    if not raw:
        path = os.path.join(WEBTERM_DIR, "instance")
        try:
            with open(path) as f:
                raw = f.read().strip()
        except OSError:
            raw = ""
        if not raw:
            raw = binascii.hexlify(os.urandom(16)).decode()
            try:
                os.makedirs(WEBTERM_DIR, mode=0o700, exist_ok=True)
                with open(path, "w") as f:
                    f.write(raw)
                os.chmod(path, 0o600)
            except OSError:
                pass
    return hashlib.sha256(("webterm-instance:" + raw).encode()).hexdigest()[:32]


INSTANCE_ID = _instance_id()

# ── Agent-update signature verification (Ed25519, RFC 8032, pure stdlib) ──────
# Updates pushed by the gateway MUST carry a signature from the key this agent was
# installed with. Public key only on this side.
#
# What the signature actually buys, stated honestly. This comment used to claim "the gateway
# never holds the private key, so a compromised gateway cannot install code on every host".
# That stopped being true when per-deployment keys were introduced: a gateway now generates
# its own key at first boot and holds it, unencrypted by default, so that agents can be
# updated without a human present. So:
#   * a network MITM cannot install code — it has no key;
#   * a compromised PUBLIC SOURCE cannot install code on your fleet — your agents trust your
#     gateway's key, not the project's;
#   * a compromised GATEWAY *can*. It is the trust anchor for its own fleet, by design. The
#     mitigations are the key passphrase (auto-update then pauses until unlocked) and treating
#     the data volume as key material.
# The premise mattered: it was the stated justification for the whole mechanism, and it
# survived unchanged through the architecture change that invalidated it.
UPDATE_PUBKEY = bytes.fromhex(
    "c25a523e97ac82bb5b473f159f90483add239e25850d86a973fb9640789e9e00")

_ed_p = 2 ** 255 - 19
_ed_l = 2 ** 252 + 27742317777372353535851937790883648493
_ed_d = (-121665 * pow(121666, _ed_p - 2, _ed_p)) % _ed_p
_ed_ii = pow(2, (_ed_p - 1) // 4, _ed_p)


def _ed_inv(x):
    return pow(x, _ed_p - 2, _ed_p)


def _ed_xrecover(y):
    xx = (y * y - 1) * _ed_inv(_ed_d * y * y + 1)
    x = pow(xx, (_ed_p + 3) // 8, _ed_p)
    if (x * x - xx) % _ed_p != 0:
        x = (x * _ed_ii) % _ed_p
    if x % 2 != 0:
        x = _ed_p - x
    return x


_ed_By = (4 * _ed_inv(5)) % _ed_p
_ed_B = [_ed_xrecover(_ed_By) % _ed_p, _ed_By % _ed_p, 1,
         (_ed_xrecover(_ed_By) * _ed_By) % _ed_p]


def _ed_add(P, Q):
    x1, y1, z1, t1 = P
    x2, y2, z2, t2 = Q
    A = ((y1 - x1) * (y2 - x2)) % _ed_p
    B = ((y1 + x1) * (y2 + x2)) % _ed_p
    C = (t1 * 2 * _ed_d * t2) % _ed_p
    D = (z1 * 2 * z2) % _ed_p
    E, F, G, H = B - A, D - C, D + C, B + A
    return [(E * F) % _ed_p, (G * H) % _ed_p, (F * G) % _ed_p, (E * H) % _ed_p]


def _ed_mul(P, e):
    Q = [0, 1, 1, 0]
    while e > 0:
        if e & 1:
            Q = _ed_add(Q, P)
        P = _ed_add(P, P)
        e >>= 1
    return Q


def _ed_decodepoint(s):
    n = int.from_bytes(s, "little")
    y = n & ((1 << 255) - 1)
    x = _ed_xrecover(y)
    if (x & 1) != (n >> 255):
        x = _ed_p - x
    return [x, y, 1, (x * y) % _ed_p]


def _ed_affine(P):
    zi = _ed_inv(P[2])
    return ((P[0] * zi) % _ed_p, (P[1] * zi) % _ed_p)


def _ed_isoncurve(P):
    # ecuația edwards25519: -x² + y² = 1 + d·x²·y² (mod p). P e afin ([x, y, 1, x·y]).
    x, y = P[0], P[1]
    xx, yy = (x * x) % _ed_p, (y * y) % _ed_p
    return (-xx + yy - 1 - _ed_d * xx * yy) % _ed_p == 0


def _new_agent_starts(content):
    """Sursa nouă chiar PORNEŞTE pe host-ul ăsta? Verificat prin execuţie, nu prin citire.

    Se scria direct peste agent, care făcea execv şi murea dacă noul cod era stricat — iar
    supravegherea (systemd Restart=always / watchdog cron la fiecare minut) repornea la infinit
    acelaşi fişier mort, pe TOATĂ flota deodată, fiindcă update-ul se împinge la toţi. Nu era
    nicio cale de întoarcere: codul care ar fi trebuit să repare e chiar cel care nu porneşte.
    Recuperarea cerea SSH pe fiecare maşină — exact situaţia pentru care există produsul ăsta.

    Semnătura garantează CINE a trimis codul, nu că el funcţionează. Îl rulăm cu `selftest`
    într-un subproces, cât timp agentul vechi e încă în viaţă: aşa prindem şi sintaxa, şi
    erorile de import, şi incompatibilităţile cu interpretorul de pe host-ul ĂSTA (agentul
    promite Python 3.6+, dar CI-ul rulează pe 3.12)."""
    try:
        compile(content, SELF_PATH, "exec")
    except (SyntaxError, ValueError) as e:
        log("update refused: the new source does not compile (%s)" % e)
        return False
    probe = SELF_PATH + ".probe"
    try:
        with open(probe, "wb") as f:
            f.write(content)
        os.chmod(probe, 0o700)
        r = subprocess.run([sys.executable, probe, "selftest"],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        if r.returncode != 0:
            log("update refused: the new source does not start (rc=%s) %s"
                % (r.returncode, (r.stderr or b"")[-300:].decode("utf-8", "replace")))
            return False
        return True
    except Exception as e:                  # noqa: BLE001 — orice eşec = refuz, nu înlocuire
        log("update refused: could not verify the new source (%s)" % e)
        return False
    finally:
        try:
            os.remove(probe)
        except OSError:
            pass


def ed25519_verify(pubkey, sig, msg):
    try:
        if len(sig) != 64 or len(pubkey) != 32:
            return False
        R = _ed_decodepoint(sig[:32])
        A = _ed_decodepoint(pubkey)
        # L6: ambele puncte trebuie să fie PE curbă (ca implementarea de referință RFC 8032,
        # care ridică pe `not isoncurve`). Un punct decodat în afara curbei ar pica oricum la
        # comparația finală; verificarea explicită aliniază strict cu referința (hardening).
        if not (_ed_isoncurve(R) and _ed_isoncurve(A)):
            return False
        S = int.from_bytes(sig[32:], "little")
        if S >= _ed_l:                 # S canonic (RFC 8032 §5.1.7): respinge S ne-redus
            return False               # (anti-malleabilitate); nu e vector de forjare, dar strict
        h = int.from_bytes(hashlib.sha512(sig[:32] + pubkey + msg).digest(),
                           "little") % _ed_l
        return _ed_affine(_ed_mul(_ed_B, S)) == _ed_affine(_ed_add(R, _ed_mul(A, h)))
    except Exception:
        return False


# Linia de versiune, aşa cum o caută şi gateway-ul (core.py, `agent_expected`): ancorată la început
# de rând (`AGENT_VERSION_OLD = 1` nu trece), cu sau fără comentariu pe aceeaşi linie. ACELAŞI
# regex pe ambele părţi — altfel cele două parsere divergeau tăcut (audit 2026-10: agentul
# întorcea None pe `AGENT_VERSION = 53  # bumped`, iar None însemna „sari peste anti-rollback").
_VERSION_LINE = re.compile(rb"^AGENT_VERSION\s*=\s*(\d+)\s*(?:#.*)?$", re.M)


def _content_version(src):
    """Extrage AGENT_VERSION din sursa unui update (pt. anti-rollback), căutând în primele 200
    de linii. None dacă nu se poate parsa — iar None e acum FAIL-CLOSED în op-ul `update`:
    un release a cărui versiune nu se citeşte NU se instalează. Înainte, None însemna „nu
    blocăm", deci o schimbare cosmetică a liniei într-un release viitor ar fi dezactivat
    anti-rollback-ul pentru acel release în ziua în care devenea „vechi" — fără niciun semnal."""
    head = b"\n".join(src.split(b"\n")[:200])
    m = _VERSION_LINE.search(head)
    if not m:
        return None
    try:
        return int(m.group(1))
    except ValueError:
        return None


# tmux integration: sessions live inside a dedicated tmux server (-L webterm)
# so they survive agent crashes/upgrades; the agent re-adopts them by name.
TMUX_BIN = shutil.which("tmux")
TMUX_SOCKET = "webterm"
TMUX_CONF = os.path.join(WEBTERM_DIR, "tmux.conf")
TMUX_SESSION_PREFIX = "wt-"
TMUX_SWEEP_INTERVAL = 120.0    # igienă periodică: reapează sesiuni tmux orfane (fără
                               # backing în agent) — vezi _sweep_orphan_tmux
TMUX_SERVER_KILL_COOLDOWN = 30.0   # nu re-vâna serverul înțepenit mai des de-atât
# Reataşarea la o sesiune tmux al cărei client a murit. Cazul sănătos (client omorât,
# detach manual) se rezolvă din prima încercare; când NU se rezolvă, agentul ≤31 renunţa
# după 3 încercări în 2s şi OMORA sesiunea tmux — adică o ceartă tranzitorie între clienţi
# (două agenţi pe acelaşi socket, `attach -D` reciproc) costa utilizatorul tot ce avea
# deschis acolo. S-a întâmplat: 2026-08-05, două sesiuni live distruse în aceeaşi secundă.
# Acum: câteva încercări rapide, apoi rărim la infinit. Cât timp sesiunea tmux EXISTĂ, ea
# rămâne neatinsă — preferăm o sesiune la care nu ne putem lipi acum unei sesiuni distruse
# definitiv; utilizatorul se poate ataşa şi manual (`tmux -L webterm attach`).
TMUX_REATTACH_FAST = 3             # încercări imediate înainte de a rări
TMUX_REATTACH_BACKOFF = (2.0, 5.0, 15.0, 30.0)   # apoi; ultima valoare se repetă la infinit
TMUX_CLIENT_HEALTHY = 10.0         # un client care a trăit atât = reataşare reuşită (resetăm)
# mouse on: rotita deruleaza istoricul tmux (50k linii) prin copy-mode, chiar
# si pentru output in rafala pe care tmux il redeseneaza in loc sa-l deruleze.
# set-clipboard + Ms: selectia cu mouse-ul din tmux ajunge in clipboardul
# browserului prin OSC 52 (xterm.js clipboard addon). prefix None + status off
# tin tmux invizibil; bindingurile default de mouse raman (sunt exact ce vrem).
def _login_shell() -> str:
    """Shell-ul de login al utilizatorului, din passwd — NU din `$SHELL`.

    tmux alege `default-shell` în ordinea: `$SHELL`, apoi `getpwuid`, apoi `/bin/sh`. Iar
    `$SHELL` e doar ce s-a nimerit în mediul procesului care a pornit SERVERUL tmux. Când
    agentul e repornit de cron — cazul de după fiecare reboot, fiindcă instalatorul pune
    `@reboot` plus un watchdog — cron impune `SHELL=/bin/sh`. Rezultatul: serverul tmux
    porneşte cu default-shell `/bin/sh`, iar fiecare sesiune NOUĂ primeşte dash: prompt gol
    (`#` pentru root), fără completare la Tab, fără istoric cu săgeţi.

    Se manifestă abia după un reboot, deci la distanţă mare de cauză. Reprodus pe un host
    real, 2026-08-13. Passwd e sursa de adevăr pentru shell-ul unui utilizator; îl fixăm
    explicit ca să nu mai depindem de cine a pornit agentul.

    EXCEPŢIE (audit 2026-08): un cont de SERVICIU are în passwd `/usr/sbin/nologin` sau
    `/bin/false` — există, e executabil, trece orice test de fişier, dar orice sesiune
    nouă ar muri instant cu „This account is currently not available". Instalările astea
    mergeau înainte tocmai prin `$SHELL`-ul exportat, deci îl păstrăm ca fallback ÎNAINTE
    de /bin/sh — doar când passwd nu e utilizabil, ca să nu redeschidem bug-ul cu cron.

    v54: e UNICUL resolver de shell din agent — `default-shell` în tmux.conf, `create` cu
    `cmd` (docker exec, journalctl -f, lansatoarele DB), shell-ul fallback pe pty şi op-ul
    `run`. Până la v53 doar tmux.conf îl folosea; celelalte luau passwd/`$SHELL` BRUT, deci
    pe un cont de serviciu sesiunile simple mergeau, dar TOATE panourile pe bază de `run`
    (Docker, Services, Ports, OS updates) rulau `nologin -lc …` şi picau cu „This account
    is currently not available" (audit 2026-10)."""
    def usable(sh):
        return (sh and os.path.basename(sh) not in ("nologin", "false")
                and os.path.isfile(sh) and os.access(sh, os.X_OK))
    try:
        sh = pwd.getpwuid(os.getuid()).pw_shell
    except (KeyError, OSError):
        sh = ""
    if usable(sh):
        return sh
    env_sh = os.environ.get("SHELL", "")
    if usable(env_sh):
        return env_sh
    return "/bin/bash" if usable("/bin/bash") else "/bin/sh"


def _tmux_version():
    """(major, minor) al tmux-ului instalat, sau None dacă lipseşte / nu-l putem parsa.

    Folosit ca să NU emitem în config opţiuni introduse abia în tmux 2.1 (2015) pe un tmux mai
    vechi, care le respinge: pe un server vechi (2026-09) config-ul dădea
    `tmux.conf:2: bad key: None` la `set -g prefix None`, iar `mouse on` / `set-clipboard` /
    `focus-events` ar fi eşuat la fel. tmux CONTINUĂ peste erori (sesiunea porneşte), dar
    afişează zgomotul şi lasă prefixul pe Ctrl-B. Gate-ul le păstrează doar unde funcţionează."""
    if not TMUX_BIN:
        return None
    try:
        out = subprocess.run([TMUX_BIN, "-V"], stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, timeout=5).stdout.decode("ascii", "replace")
    except (OSError, subprocess.SubprocessError):
        return None
    num = ""                                   # „tmux 3.4" / „tmux 2.1a" / „tmux next-3.5"
    for ch in out:
        if ch.isdigit() or ch == ".":
            num += ch
        elif num:
            break
    parts = num.split(".")
    if parts and parts[0].isdigit():
        return (int(parts[0]), int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0)
    return None


_TMUX_VER = _tmux_version()
# None = tmux absent (backend pty, config nefolosit) sau versiune neparsabilă → tratăm ca modern.
# Praguri SEPARATE, fiindcă opţiunile au apărut în versiuni diferite:
#  · 2.1 (2015): mouse-ul unificat (`mouse on`), plus clipboard/focus (de fapt mai vechi).
#  · `prefix None` (fără prefix, pass-through pentru Ctrl-B): NU e valid pe 2.1 — un server
#    real cu tmux 2.1 dă `bad key: None`. Numele de tastă „None" e recunoscut abia de la 2.4
#    (rescrierea parserului de taste). Prag conservator: versiunile 2.1–2.3 rămân cu Ctrl-B
#    (degradare minoră, ZERO erori) în loc să rişte `bad key`.
_TMUX_HAS_21 = _TMUX_VER is None or _TMUX_VER >= (2, 1)
_TMUX_HAS_NONE_KEY = _TMUX_VER is None or _TMUX_VER >= (2, 4)
#  · `new-session -e VAR=val` (mediu per sesiune): tmux 3.1. Aici NU tratăm „necunoscut" ca
#    modern: un flag respins nu dă zgomot în config, ci face `new-session` să EŞUEZE (sesiune
#    moartă). Fără versiune sigură, renunţăm la -e (vezi Session.spawn_client).
_TMUX_HAS_NEW_SESSION_ENV = _TMUX_VER is not None and _TMUX_VER >= (3, 1)

# Opţiuni valide pe orice tmux rezonabil (shell/istoric/comportament de bază).
_TMUX_BASE_OPTIONS = [
    ("default-shell", _login_shell()),
    ("history-limit", "50000"),
    ("escape-time", "0"),
    ("destroy-unattached", "off"),
    ("detach-on-destroy", "on"),
    ("status", "off"),
    # word-separators: default-ul tmux include `/` `.` `-` `_`, deci cu `mouse on` un dublu-click
    # pe o cale la prompt selecta UN segment, nu calea — în timp ce în aplicaţiile care preiau
    # mouse-ul (vim, Claude Code) selecţia o face xterm.js, care ia calea întreagă. Oglindim
    # separatorii xterm.js ca dublu-click-ul să se poarte la fel oriunde. (Din tmux 1.6.)
    ("word-separators", " ()[]{},\"'`"),
]
# Introduse în tmux 2.1: mouse-ul unificat, plus clipboard/focus. Doar pe 2.1+.
_TMUX_21_OPTIONS = [
    ("mouse", "on"),
    ("set-clipboard", "on"),
    # focus-events: retransmite CSI I/O (focus in/out de la xterm.js) catre
    # aplicatiile din pane care au cerut modul 1004 (Claude Code, vim autoread)
    ("focus-events", "on"),
    # nota: tmux emite ]52;;<b64> (destinatie goala) la copy-selection;
    # frontend-ul are un handler OSC52 propriu care accepta orice destinatie
    ("terminal-overrides", ",*:Ms=\\E]52;%p1%s;%p2%s\\007"),
]
TMUX_EXTRA_OPTIONS = _TMUX_BASE_OPTIONS + (_TMUX_21_OPTIONS if _TMUX_HAS_21 else [])


# Quoting pentru tmux.conf. O valoare fără apostrofă stă între apostrofe (totul e literal acolo —
# `\E` din terminal-overrides rămâne `\E`). Una CU apostrofă stă între ghilimele, cu `\`, `"` şi
# `$` escapate: idiomul de shell `'…'\''…'` merge doar de la tmux 3.0 (parserul nou). Parserul vechi
# nu are escape în afara ghilimelelor, deci pe 2.1–2.9 linia `word-separators` (care conţine o
# apostrofă) era respinsă cu „invalid or unknown command", iar tmux afişa eroarea peste prima
# sesiune a serverului (v59; forma asta e verificată pe 2.1, 2.6, 3.0a, 3.2a, 3.3a, 3.4, 3.5a).
# Închide şi orice injectare printr-o valoare ostilă (ex. un shell din passwd cu ' în cale):
# un sfârşit de rând ar începe o linie nouă de config, deci nu trece.
def _tmux_q(v):
    v = str(v).replace("\r", " ").replace("\n", " ")
    if "'" not in v:
        return "'" + v + "'"
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$") + '"'


TMUX_CONF_CONTENT = (
    'set -g default-terminal "xterm-256color"\n'
    + ("set -g prefix None\n" if _TMUX_HAS_NONE_KEY else "")
    + "".join("set -g %s %s\n" % (k, _tmux_q(v)) for k, v in TMUX_EXTRA_OPTIONS)
)


def tmux_apply_conf():
    """Apply config to an already-running tmux server (config files are only
    read at server start, e.g. before an agent upgrade shipped new settings)."""
    try:
        r = tmux_cmd("list-sessions")
        if r.returncode != 0:
            return                      # no server running; conf applies at start
        for key, value in TMUX_EXTRA_OPTIONS:
            tmux_cmd("set-option", "-g", key, value)
    except (OSError, subprocess.TimeoutExpired):
        pass


def tmux_cmd(*args, **kw):
    # G2: timeout scurt — tmux_cmd rulează pe event-loop-ul single-threaded, deci cât
    # stă blocat nu servește I/O pentru celelalte sesiuni. Comenzile normale sunt <100ms;
    # 5s acoperă orice caz sănătos și mărginește stall-ul la un wedge (oricum prevenit acum).
    timeout = kw.get("timeout", 5)
    return subprocess.run(
        [TMUX_BIN, "-L", TMUX_SOCKET, "-f", TMUX_CONF] + list(args),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)


# ---------------------------------------------------------------------------
# Copy-mode: tastatura te scoate din istoric (v59)
# ---------------------------------------------------------------------------
# Cu `mouse on`, rotiţa bagă pane-ul în copy-mode-ul tmux (`copy-mode -e`), iar copy-mode ia
# TASTATURA: săgeţile îi mută cursorul, literele şi Enter sunt aruncate, iar singura ieşire e
# q / Esc / Ctrl+C sau derulatul până jos. Pentru cine nu ştie de tmux (adică aproape oricine
# foloseşte un terminal în browser), „am dat scroll şi nu mai pot scrie". Mai rău: Space e
# „pagină în jos" şi IESE singur când ajunge jos, deci o comandă tastată orbeşte ajungea la
# prompt TRUNCHIATĂ (`echo HI` → `HI`).
#
# De ce în agent şi nu în tmux.conf (`bind -T copy-mode Any …`): legările se poartă diferit de
# la o versiune la alta — pe 3.2+ evenimentele de FOCUS şi mouse-ul nelegat nimeresc şi ele în
# `Any` (schimbi tabul din browser şi ai ieşit din istoric), paste-ul e aruncat pe 3.4+, iar
# sub 3.0 `Any` nu există. În plus, legările rămân în serverul tmux (care supravieţuieşte
# agentului) şi după un rollback. Aici regula e una, pe orice tmux: input de TASTATURĂ cu
# pane-ul în copy-mode → ieşim din copy-mode ÎNTÂI, apoi livrăm tastele (mai puţin cele care ar
# trimite linia — vezi _COPY_MODE_SUBMITS).
#
# Costul: un `tmux display-message` e un subprocess pe loop, deci NU întrebăm la fiecare tastă.
# Sesiunea e „armată" doar după un raport de mouse care poate intra în copy-mode (rotiţă / drag);
# prima tastă de după întreabă o dată şi dezarmează.
# Doar de la tmux 2.4 (`send-keys -X cancel`, care ţinteşte EXACT copy-mode-ul: într-un alt mod
# dă eroare şi nu atinge nimic). Sub 2.4 singura cale ar fi tasta `q` trimisă pane-ului — dar acolo
# prefixul Ctrl-B e activ (vezi _TMUX_HAS_NONE_KEY), deci pane-ul poate fi într-un chooser, unde
# `q` l-ar închide şi tasta omului (poate un Enter) ar ajunge în shell; iar dacă copy-mode-ul se
# închide între întrebare şi `q`, litera s-ar tasta la prompt. Pe tmux 2.1–2.3 rămâne ca înainte.
_TMUX_HAS_COPY_X = _TMUX_VER is None or _TMUX_VER >= (2, 4)
COPY_MODE_TIMEOUT = 2          # per comandă tmux — pe loop, deci scurt (un wedge costă o dată)
COPY_MODE_SETTLE = 0.5         # cât după un raport de mouse rămânem armaţi orice ar spune tmux
COPY_MODE_MIN_INTERVAL = 0.05  # cel mult o întrebare către tmux la atât, per sesiune

_SGR_MOUSE = re.compile(rb"\x1b\[<(\d{1,4});\d{1,5};\d{1,5}[Mm]")
# Ce trimite TERMINALUL singur, nu omul: mouse (SGR / X10), focus, CPR, DA, DECRPM, rapoarte de
# fereastră, răspunsuri DCS / OSC. Un chunk făcut DOAR din ele nu e tastatură. Clasificarea poate
# greşi într-un singur sens fără pagubă: o tastă luată drept raport (Shift+F3 arată ca un CPR) te
# lasă în istoric, ca până acum; invers ai ieşi din istoric fără să fi tastat.
_TERM_REPORTS_ONLY = re.compile(
    rb"(?:\x1b\[<\d{1,4};\d{1,5};\d{1,5}[Mm]"      # mouse SGR
    rb"|\x1b\[M[\x20-\xff]{3}"                       # mouse X10
    rb"|\x1b\[[IO]"                                   # focus in / out
    rb"|\x1b\[\??\d{1,5};\d{1,5}(?:;\d{1,5})?R"      # CPR / DECXCPR
    rb"|\x1b\[\??\d{1,5}n"                          # DSR (stare)
    rb"|\x1b\[[?>=][\d;]{0,32}c"                     # DA1 / DA2 / DA3
    rb"|\x1b\[\?[\d;]{1,32}\$y"                      # DECRPM
    rb"|\x1b\[\d{1,5}(?:;\d{1,5}){0,4}t"             # rapoarte de fereastră
    rb"|\x1bP[^\x1b]{0,4096}\x1b\\"                  # DCS … ST
    rb"|\x1b\][^\x07\x1b]{0,4096}(?:\x07|\x1b\\)"   # OSC … BEL / ST
    rb")+\Z")
# PageUp / PageDown rămân ale copy-mode-ului: după rotiţă, cu ele citeşti mai departe.
_COPY_MODE_PAGING = re.compile(rb"(?:\x1b\[[56]~)+\Z")
# Esc / Ctrl+C: „scoate-mă de aici". Ies din copy-mode şi NU ajung la program — un Ctrl+C dat ca
# să te întorci la prompt nu are voie să omoare jobul care rulează dedesubt (nici Esc să întrerupă
# un TUI). E şi comportamentul tmux de până acum (tabela emacs); în tabela vi Esc doar ştergea
# selecţia, aici e la fel în ambele.
_COPY_MODE_QUITS = (b"\x1b", b"\x03")
# Octeţi care TRIMIT linia (Enter CR / LF, Ctrl+O). Un chunk care îi conţine şi care a scos pane-ul
# din copy-mode NU se livrează: omul se uita la istoric, nu la linia de la prompt, iar până la v58
# copy-mode înghiţea oricum acel Enter. Fără regula asta, v59 ar fi făcut dintr-un Enter inert unul
# care RULEAZĂ o linie nevăzută — şi guardrail-ul din browser, care citeşte linia de pe ecran, nu
# poate garanta singur contrariul (pe ecran e istoricul). Aici nu depinde de browser: te întorci la
# prompt, vezi linia, apeşi din nou. Preţul: un text lipit cu Enter în el, lipit din istoric, nu
# ajunge — îl lipeşti iar, de data asta văzând unde.
_COPY_MODE_SUBMITS = re.compile(rb"[\r\n\x0f]")


def copy_mode_arms(data):
    """True dacă `data` conţine un raport de mouse care poate băga pane-ul în copy-mode:
    rotiţă (bitul 64) sau drag = mişcare CU un buton apăsat (bitul 32, butonul 0–2). Un click
    simplu nu armează — altfel fiecare tastă de după un click într-un TUI cu mouse (mc, vim) ar
    costa un subprocess; nici mişcarea fără buton (butonul „3", trimisă la fiecare pixel de
    aplicaţiile cu any-motion)."""
    if b"\x1b[M" in data:
        return True                     # X10: nu decodăm butonul (tmux cere SGR; caz rar)
    for m in _SGR_MOUSE.finditer(data):
        b = int(m.group(1))
        if b & 64 or (b & 32 and b & 3 != 3):
            return True
    return False


def copy_mode_action(data):
    """Ce face un chunk de input cu un pane aflat în copy-mode:
      "report" — doar rapoarte ale terminalului: nu e tastatură, nu atingem nimic;
      "page"   — PageUp / PageDown: rămân în copy-mode (navigare în istoric);
      "quit"   — Esc / Ctrl+C singur, sau un chunk care ar TRIMITE linia (Enter, Ctrl+O):
                 ieşim din copy-mode, chunk-ul NU se livrează;
      "exit"   — orice altceva (litere, săgeţi, Tab, paste pe un rând): ieşim, apoi livrăm."""
    if not data or _TERM_REPORTS_ONLY.match(data):
        return "report"
    if _COPY_MODE_PAGING.match(data):
        return "page"
    if data in _COPY_MODE_QUITS or _COPY_MODE_SUBMITS.search(data):
        return "quit"
    return "exit"


def tmux_copy_mode_exit(sid):
    """Scoate pane-ul activ al sesiunii din copy-mode, dacă e în el.
    True = era în copy-mode şi l-am scos; False = nu era; None = n-am putut afla / n-a mers
    (tmux < 2.4, server lipsă sau înţepenit, alt mod decât copy-mode). Blocant (subprocess), scurt."""
    if not _TMUX_HAS_COPY_X:
        return None
    target = TMUX_SESSION_PREFIX + sid + ":"     # `name:`, nu `=name` — vezi session_cwd
    try:
        r = tmux_cmd("display-message", "-p", "-t", target, "#{pane_in_mode}",
                     timeout=COPY_MODE_TIMEOUT)
        if r.returncode != 0:
            return None
        if r.stdout.strip() in (b"", b"0"):
            return False
        # `-X cancel` e al copy-mode-ului: într-un alt mod (sau dacă pane-ul a ieşit între timp
        # singur — `-e` la capătul de jos) dă eroare şi nu atinge nimic → None, tastele pleacă
        r = tmux_cmd("send-keys", "-t", target, "-X", "cancel", timeout=COPY_MODE_TIMEOUT)
        return True if r.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def tmux_session_state(sid):
    """„alive" | „gone" | „unknown".

    Distincţia contează: `has-session` întoarce eşec ŞI când sesiunea chiar nu există, ŞI
    când serverul n-a răspuns (timeout, socket refuzat, server înţepenit). Confundându-le,
    o sesiune VIE e declarată moartă la prima sughiţătură de tmux — adică exact felul în
    care se pierd sesiuni. „unknown" înseamnă „nu ştiu", nu „a murit"."""
    try:
        r = tmux_cmd("has-session", "-t", "=" + TMUX_SESSION_PREFIX + sid)
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"
    if r.returncode == 0:
        return "alive"
    err = (r.stderr or b"").lower()
    # răspunsuri CLARE de la tmux: server viu fără sesiunea asta / niciun server pornit
    if b"can't find session" in err or b"no server running" in err:
        return "gone"
    return "unknown"        # „server exited unexpectedly", „lost server", erori de socket


def tmux_server_wedged():
    """True dacă serverul tmux e VIU dar nu răspunde clienţilor: o comandă de control
    întoarce „server exited unexpectedly" / „lost server" (serverul acceptă socketul şi-l
    închide imediat — see SESSION-LIFECYCLE). DIFERIT de „no server running" (normal,
    niciun server pornit). Semnalul după care recuperăm serverul în loc să declarăm
    o sesiune moartă pe nedrept."""
    try:
        r = tmux_cmd("list-sessions")
    except (OSError, subprocess.TimeoutExpired):
        return False
    if r.returncode == 0:
        return False
    err = (r.stderr or b"").lower()
    return b"exited unexpectedly" in err or b"lost server" in err


# v57: istoricul REAL al pane-ului tmux, pentru scrollback-ul unui browser care se ataşează
# proaspăt. Gateway-ul rejuca doar ultimii 256 KiB din transcript, iar sub tmux fluxul ăla e
# mai ales redesenare (scroll-region + `CSI n S`, pe care xterm.js NU le pune în scrollback),
# deci browserul vedea câteva ecrane. tmux ţine însă 50000 de rânduri per pane, cu culori.
HISTORY_MAX_LINES = 50000            # = history-limit; gateway-ul plafonează oricum mai jos
HISTORY_MAX_BYTES = 4 * 1024 * 1024  # plafon pe captura BRUTĂ (păstrăm rândurile cele mai noi)
HISTORY_MAX_REPLY = 1024 * 1024     # plafon pe câmpul `z` (base64) din răspuns. OUTBOX_LIMIT e
                                     # 4 MiB, iar depăşirea lui DECONECTEAZĂ agentul (toate sesiunile):
                                     # un singur frame mare plus output-ul altor sesiuni nu au voie
                                     # să-l atingă — de-aia un plafon mult sub el, nu „4 MiB brut".
HISTORY_TIMEOUT = 5                  # per comandă tmux (pe worker, dar tot mărginit)
_HISTORY_SEM = threading.BoundedSemaphore(2)   # câte capturi în zbor (F5 în rafală pe 2 taburi)


def history_capture_argv(sid, n, pane=None):
    """argv-ul tmux pentru ultimele `n` rânduri de istoric ale sesiunii, FĂRĂ ecranul vizibil.

    · ţinta ca SESIUNE (`name:`), ca la `session_cwd` — pe tmux 3.4 `=name` nu rezolvă pane-ul;
      v58: cu `pane` (id-ul `%N` citit de probe) ţinta e EXACT pane-ul sondat — între probe şi
      captură omul poate comuta pane-ul activ, iar `-S` e calculat din history_size-ul ĂLUIA;
    · `-e` păstrează culorile (doar SGR), `-J` uneşte rândurile împachetate (browserul are altă
      lăţime, le reîmpachetează singur);
    · `-E -1` = se opreşte DEASUPRA ecranului vizibil: pe ăla îl pictează redraw-ul tmux de la
      ataşare, deci nu-l dublăm."""
    return ["capture-pane", "-p", "-e", "-J", "-t", pane or (TMUX_SESSION_PREFIX + sid + ":"),
            "-S", "-%d" % int(n), "-E", "-1"]


def cap_history_bytes(data, limit=HISTORY_MAX_BYTES):
    """(date, trunchiat). Peste plafon păstrăm SFÂRŞITUL (rândurile recente), tăiat la un
    început de rând — un rând rupt la jumătate ar putea începe în mijlocul unei secvenţe SGR."""
    if len(data) <= limit:
        return data, False
    cut = data[-limit:]
    nl = cut.find(b"\n")
    return (cut[nl + 1:] if nl >= 0 else b""), True


# v58: probe-ul citeşte şi pane-ul activ (id) şi dacă e zoom-at. `#{window_zoomed_flag}` există
# din tmux 1.8, `#{pane_id}` din 1.6 — sub gate-ul de tmux al agentului oricum.
HISTORY_PROBE_FMT = "#{history_size} #{window_panes} #{pane_id} #{window_zoomed_flag}"
_PANE_ID_RE = re.compile(r"%[0-9]{1,9}\Z")


def parse_history_probe(out):
    """`HISTORY_PROBE_FMT` → (hsize, panes, pane_id, zoomed) sau None dacă ieşirea e ciudată.
    pane_id e validat strict (`%<cifre>`): ajunge ca ţintă tmux în capture-pane."""
    parts = (out or b"").decode("ascii", "replace").split()
    if (len(parts) != 4 or not all(p.isdigit() for p in (parts[0], parts[1], parts[3]))
            or not _PANE_ID_RE.match(parts[2]) or parts[3] not in ("0", "1")):
        return None
    return int(parts[0]), int(parts[1]), parts[2], parts[3] == "1"


def tmux_history(sid, lines, active_pane=False):
    """Captura de istoric pentru op-ul `history`. Întoarce un dict de răspuns:
    {z, n, lines, truncated, panes, zoomed} la succes, {error, msg} altfel. Blocant (subprocess)
    — doar pe worker.

    Pane-uri multiple (v58, „tmux multi-pane history"): până la v57 orice fereastră cu >1 pane
    răspundea `multi_pane`, iar gateway-ul cădea pe coada de transcript — adică un split în tmux
    lăsa browserul aproape fără scrollback. Acum:
      · pane zoom-at (`resize-pane -Z`): browserul vede UN pane pe toată fereastra, exact ca la
        un singur pane → captura lui, fără nicio condiţie;
      · pane-uri vizibile simultan: captura pane-ului ACTIV, dar numai dacă gateway-ul o cere
        explicit (`active_pane`) — el ştie s-o marcheze ca „istoricul pane-ului activ" (rândurile
        sunt unite cu `-J`, deci lăţimea pane-ului nu contează: browserul le reîmpachetează).
        Un gateway vechi nu cere → comportamentul v57 (`multi_pane`), neschimbat.
    Captura ţinteşte pane-ul sondat după id, nu „pane-ul activ de acum" (vezi history_capture_argv)."""
    target = TMUX_SESSION_PREFIX + sid + ":"
    try:
        r = tmux_cmd("display-message", "-p", "-t", target, HISTORY_PROBE_FMT, timeout=HISTORY_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"error": "capture_failed", "msg": "tmux display-message: %s" % e}
    probe = parse_history_probe(r.stdout) if r.returncode == 0 else None
    if probe is None:
        return {"error": "capture_failed",
                "msg": (r.stderr or b"").decode("utf-8", "replace").strip()[:200] or "bad probe"}
    hsize, panes, pane_id, zoomed = probe
    if panes != 1 and not zoomed and not active_pane:
        # Cerere fără `pane: "active"` (gateway < 3.6 / agent-58-aware): fluxul browserului e
        # layout-ul tmux, nu un singur pane; istoricul pane-ului activ lipit deasupra, NEMARCAT,
        # ar minţi. Gateway-ul rămâne pe transcript, ca în v57.
        return {"error": "multi_pane", "msg": "%d panes" % panes}
    n = min(int(lines), hsize, HISTORY_MAX_LINES)
    if n <= 0:
        # fără istoric: NU rulăm capture-pane — pe hsize=0, `-S -N -E -1` e prins de tmux la
        # rândul 0 VIZIBIL, adică am dubla primul rând de pe ecran
        data, truncated = b"", False
    else:
        try:
            r = tmux_cmd(*history_capture_argv(sid, n, pane_id), timeout=HISTORY_TIMEOUT)
        except (OSError, subprocess.TimeoutExpired) as e:
            return {"error": "capture_failed", "msg": "tmux capture-pane: %s" % e}
        if r.returncode != 0:
            return {"error": "capture_failed",
                    "msg": (r.stderr or b"").decode("utf-8", "replace").strip()[:200]}
        data, truncated = cap_history_bytes(r.stdout or b"")
    z, data, more = encode_history(data)
    return {"z": z, "n": len(data), "lines": data.count(b"\n"), "truncated": truncated or more,
            "panes": panes, "zoomed": zoomed}


def encode_history(data, max_reply=HISTORY_MAX_REPLY):
    """(z, date_efective, trunchiat): zlib + base64, cu `z` ≤ max_reply. Escape-urile de culoare în
    JSON ar fi \\u001b (×6), iar textul de terminal se comprimă bine — link-ul agentului e partajat
    cu toate sesiunile hostului. Dacă tot nu încape (conţinut aproape incompresibil), înjumătăţim
    păstrând rândurile RECENTE până încape; la limită, istoric gol (gateway-ul cade pe transcript)."""
    truncated = False
    while True:
        z = base64.b64encode(zlib.compress(data, 6)).decode("ascii")
        if len(z) <= max_reply or not data:
            return z, data, truncated
        data, _ = cap_history_bytes(data, len(data) // 2)
        truncated = True


# ---------------------------------------------------------------------------
# Închidere condiţionată (v62): `kill_if_quiet`
# ---------------------------------------------------------------------------
# INV-13 (docs/design/INVARIANTS.md): închiderea automată nu omoară o sesiune folosită; orice dubiu = refuz.
# Recheck 2 Codex (1a5c079): (1) output aflat încă pe fd-ul PTY, necitit de loop, nu apărea în marcaje;
# (2) pe tmux, interogările şi kill-ul erau comenzi separate, deci un pane putea scrie / un om se putea
# ataşa între ele; (3) fereastra scădea marja (mai PERMISIVĂ) şi admitea zero; (4) un kill tmux eşuat
# tot semnaliza clientul şi răspundea ok; (5) fără buget total, loop-ul putea sta ~11 s.

# Recheck 3 Codex (7505ad6): (1) un PTY direct nu poate lega verificarea de semnal (copilul scrie din alt
# proces / alt CPU între ultimul „gol" şi SIGHUP) → doar notificare, niciodată închidere; (2) probele
# dovedeau doar rezultatul compus → acum fiecare buclă / comparaţie separat, doar pe tmux ≥ 3.4; (3)
# succesul cere if-shell reuşit + sesiunea dispărută, iar pid-ul clientului trebuie să fie încă copilul
# nostru; (4) toleranţa ceasului (30 s) e acoperită de marjă (35 s) şi re-verificată chiar înaintea
# if-shell-ului.

# Recheck 4 Codex (a170805): (3) toleranţa se poate consuma în AMBELE sensuri (offset −30 s când tmux a pus
# marcajul, +30 s la verificare = marcaj care pare cu 60 s mai vechi) → marja acoperă de două ori toleranţa,
# plus rezervă; (4) „no server running" după un if-shell reuşit nu dovedea că ramura kill a rulat → ramura
# lasă un marcaj explicit (fişier privat) ÎNAINTE de kill-session.

# |Δperete − Δcontinuu| de la crearea sesiunii peste asta = epoch tmux nesigur.
QUIET_CLOCK_DRIFT_MAX = 30.0
# secunde ADĂUGATE ferestrei: de 2 × toleranţa ceasului (abaterea dintre două observaţii) + latenţă şi
# granularitatea tmux. Un salt nedetectat (≤ toleranţa, în orice sens, la marcaj şi la verificare) nu poate
# ascunde activitate în fereastră.
QUIET_MARGIN = 2 * QUIET_CLOCK_DRIFT_MAX + 5.0
QUIET_MIN_SECS = 60            # sub asta fereastra nu dovedeşte nimic (sweep-urile trimit zile) → bad_request
QUIET_TMUX_TIMEOUT = 3         # plafon per comandă tmux
QUIET_BUDGET = 6.0             # buget TOTAL al op-ului (loop-ul e single-threaded); depăşit = refuz
# v62: dovada „ramura kill a rulat" e o opţiune de utilizator tmux (`@wt-ic-<sid>` = nonce-ul încercării),
# setată SINCRON de serverul tmux înaintea kill-ului. 3.7.1 folosea un fişier atins prin `run-shell`, care
# suspenda coada de comenzi (Codex recheck 5, High 1). Doar hex în ce ajunge la parserul tmux.
_QUIET_SID_HEX = re.compile(r"[0-9a-f]{1,64}\Z")
_QUIET_NONCE_HEX = re.compile(r"[0-9a-f]{16,64}\Z")
# Cât poate sta o cerere `kill_if_quiet` în inbox-ul agentului după ce cititorul a primit-o. Peste asta =
# `expired`, nimic omorât. Gateway-ul ţine rezervarea până la răspuns sau până cade conexiunea (AGENT-63.md §3.4);
# termenul ăsta e jumătatea de la agent: un frame citit nu supravieţuieşte rezervării.
KILL_TTL = 10.0
# review agent 62 (L1): legătura trebuie să fie confirmată de gateway de curând (hb_ack). Fără ack de atâta
# vreme, gateway-ul poate să fi închis deja conexiunea (şi eliberat rezervarea) fără ca noi s-o ştim încă.
KILL_HB_ACK_MAX = 2 * HEARTBEAT_INTERVAL
# Formatele folosite de verificarea atomică (`#{e|<:…}`, `#{&&:…}`, `#{W:…}`, `#{L:…}`) le-am verificat
# pozitiv şi negativ pe 3.4; sub 3.4 nu închidem niciodată automat (doar notificare).
TMUX_ATOMIC_MIN = (3, 4)


def _steady():
    """Ceas continuu: CLOCK_BOOTTIME dacă există (merge şi în suspend, ca ceasul de perete), altfel
    monoton. Folosit doar ca să prindem un SALT al ceasului de perete (epoch-urile tmux sunt pe perete)."""
    cid = getattr(time, "CLOCK_BOOTTIME", None)
    if cid is None and sys.platform.startswith("linux"):
        cid = 7          # Python 3.6 nu exportă constanta; pe Linux CLOCK_BOOTTIME = 7 (review)
    if cid is not None:
        try:
            return time.clock_gettime(cid)
        except (OSError, AttributeError):
            pass
    return time.monotonic()


def _quiet_tmux(deadline, *args):
    """tmux_cmd în bugetul op-ului: fiecare comandă primeşte min(rămas, QUIET_TMUX_TIMEOUT); fără buget
    rămas = TimeoutExpired (tratat ca refuz de apelanţi)."""
    left = deadline - time.monotonic()
    if left <= 0.05:
        raise subprocess.TimeoutExpired("tmux", 0)
    return tmux_cmd(*args, timeout=min(left, QUIET_TMUX_TIMEOUT))


def pty_output_pending(fd):
    """True dacă pe master-ul PTY aşteaptă octeţi necitiţi (sau un HUP/eroare: sesiunea se schimbă),
    False dacă nu, None dacă nu putem verifica. poll, nu select: select refuză fd-uri ≥ 1024."""
    if fd is None:
        return False
    try:
        p = select.poll()
        p.register(fd, select.POLLIN | select.POLLPRI)
        if p.poll(0):
            return True
        n = struct.unpack("i", fcntl.ioctl(fd, termios.FIONREAD, b"\0\0\0\0"))[0]
        return n > 0
    except (OSError, ValueError, AttributeError, struct.error):
        return None


def _clock_jumped(s, now_wall, now_steady):
    """True (sau dacă lipsesc reperele) când ceasul de perete s-a mişcat faţă de cel continuu cu mai mult
    de QUIET_CLOCK_DRIFT_MAX de la crearea sesiunii: marcajele tmux (epoch) nu mai pot fi comparate."""
    cw, cs = getattr(s, "created", None), getattr(s, "created_steady", None)
    if not isinstance(cw, (int, float)) or not isinstance(cs, (int, float)):
        return True
    return abs((now_wall - cw) - (now_steady - cs)) > QUIET_CLOCK_DRIFT_MAX


def session_activity_reason(s, quiet_secs, now_mono=None, now_wall=None, deadline=None, now_steady=None):
    """De ce NU e liniştită sesiunea `s` pe ultimele `quiet_secs + QUIET_MARGIN` secunde (text scurt),
    sau "" dacă nu există nicio dovadă de activitate. Verificare RAPIDĂ (pre-check): pe tmux decide
    `tmux_kill_if_quiet`, atomic. Fail-closed: orice nu putem verifica = refuz."""
    # marja LĂRGEŞTE fereastra: gateway-ul spune „n-am văzut nimic de Q secunde", iar orice dovadă mai
    # nouă de Q (plus latenţă / rotunjiri) e activitate pe care el n-a văzut-o
    window = float(quiet_secs) + QUIET_MARGIN
    mono = time.monotonic() if now_mono is None else now_mono
    if deadline is None:
        deadline = time.monotonic() + QUIET_BUDGET
    since = getattr(s, "watch_since", None)
    if not isinstance(since, (int, float)) or mono - since < window:
        # review agent 62 (L4): agentul (repornit / sesiune adoptată) n-a urmărit sesiunea toată fereastra.
        # Tot refuz, dar cu motivul real — nu o activitate inventată.
        return "unknown: the agent has not watched this session for the whole period"
    if s.pending_input:
        return "input pending"
    if mono - s.last_out_mono < window:
        return "output"
    if mono - s.last_in_mono < window:
        return "input"
    if s.alive:
        # octeţi produşi de sesiune dar încă necitiţi de loop (Recheck 2, High 1): marcajul de output
        # n-a apucat să se mute, deci întrebăm fd-ul direct
        pend = pty_output_pending(getattr(s, "master", None))
        if pend is None:
            return "pty check failed"
        if pend:
            return "unread output"
    if s.backend != "tmux" or not s.alive:
        return ""
    wall = time.time() if now_wall is None else now_wall
    if _clock_jumped(s, wall, _steady() if now_steady is None else now_steady):
        return "clock jump"
    name = "=" + TMUX_SESSION_PREFIX + s.sid
    try:
        r = _quiet_tmux(deadline, "list-windows", "-t", name, "-F", "#{session_activity} #{window_activity}")
        if r.returncode != 0:
            return "tmux query failed"
        stamps = [int(v) for v in r.stdout.decode("ascii", "replace").split()]
        if not stamps:
            return "tmux query failed"
        if max(stamps) > wall + QUIET_MARGIN:
            return "clock skew"               # marcaj din viitor: ceasul a sărit înapoi, nu ne bazăm pe el
        # ultima activitate tmux: input (session_activity) sau output în orice fereastră
        # (window_activity) — inclusiv cât niciun client nu era ataşat
        if max(stamps) > wall - window:
            return "tmux activity"
        r = _quiet_tmux(deadline, "list-clients", "-t", name, "-F", "#{client_pid}")
        if r.returncode != 0:
            return "tmux query failed"
        pids = [int(v) for v in r.stdout.decode("ascii", "replace").split()]
        # alt client decât al nostru = un om ataşat direct pe host: sesiunea e folosită
        if any(p != s.pid for p in pids):
            return "another tmux client attached"
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return "tmux query failed"
    return ""


def tmux_quiet_format(name, threshold, own_pid, attached):
    """Condiţia evaluată de serverul tmux ÎN ACEEAŞI comandă cu kill-ul („1" = liniştită): niciun input
    (session_activity) şi niciun output în vreo fereastră (window_activity) de la `threshold` (epoch,
    secunde) încoace, exact `attached` clienţi ataşaţi şi niciun client pe sesiunea asta cu alt pid decât
    al nostru. `name` e prefix + sid hex, numerele sunt int: nimic de escapat."""
    t = int(threshold)
    conds = ["#{e|<:#{session_activity},%d}" % t,
             "#{==:#{W:#{?#{e|<:#{window_activity},%d},,x}}z,z}" % t,
             "#{e|==:#{session_attached},%d}" % int(attached),
             "#{==:#{L:#{?#{==:#{client_session},%s},#{?#{e|==:#{client_pid},%d},,x},}}z,z}"
             % (name, int(own_pid or 0))]
    fmt = conds[-1]
    for c in reversed(conds[:-1]):
        fmt = "#{&&:%s,%s}" % (c, fmt)
    return fmt


def tmux_probe_format(name, threshold, own_pid, attached, wall):
    """Sonda de capabilităţi (Recheck 3, Medium 4): fiecare buclă şi fiecare comparaţie din condiţia
    compusă, dovedite SEPARAT, cu rezultat cunoscut dinainte, într-un singur display-message (câmpuri
    despărţite de „|"). Un tmux care nu evaluează o buclă dă gol, iar `#{==:…z,z}` ar citi golul drept
    „nicio activitate" — de aceea fiecare buclă trebuie să producă exact câte un caracter per element."""
    pid = int(own_pid or 0)
    big = int(wall) + 10 ** 6
    return "|".join((
        "#{W:#{?#{e|<:#{window_activity},0},,x}}",            # „x" × ferestre: bucla W + comparaţia falsă
        "#{W:#{?#{e|<:#{window_activity},%d},,x}}" % big,     # gol: aceeaşi comparaţie, adevărată
        "#{L:#{?#{==:#{client_session},%s},y,}}" % name,     # „y" × clienţii sesiunii: bucla L + ==
        "#{L:#{?#{==:#{client_session},%s},#{?#{e|==:#{client_pid},%d},p,},}}" % (name, pid),  # pid-ul nostru
        "#{session_attached}",
        tmux_quiet_format(name, 0, own_pid, attached),          # prag imposibil → „0"
        tmux_quiet_format(name, threshold, own_pid, attached),  # pragul real → „1" (sau „0" = activitate)
    ))


def tmux_probe_expected(windows, attached):
    """Primele şase câmpuri pe care sonda TREBUIE să le dea (ultimul, decizia, se verifică separat)."""
    return [b"x" * windows, b"", b"y" * attached, b"p" * attached, str(attached).encode(), b"0"]


def quiet_option_name(sid):
    """Opţiunea de utilizator tmux în care ramura kill îşi lasă dovada (`@wt-ic-<sid>`), sau None dacă
    sid-ul nu e hex (nimic din afara [0-9a-f] nu ajunge în şirul parsat de tmux)."""
    if not isinstance(sid, str) or not _QUIET_SID_HEX.match(sid):
        return None
    return "@wt-ic-" + sid


def quiet_kill_branch(name, opt, nonce):
    """Ramura adevărată a if-shell-ului: întâi dovada, apoi kill-ul — AMBELE executate de serverul tmux
    sincron, în aceeaşi trecere prin coada de comenzi (v62, Codex recheck 5 High 1: `run-shell` fără `-b`
    din 3.7.1 suspenda coada cât rula `touch`, iar tmux procesa între timp output-ul pane-ului şi alţi
    clienţi, apoi omora fără să re-verifice). `set-option` nu porneşte niciun proces. Nonce-ul e per
    încercare (recheck 5, Low 5): o valoare rămasă de la o încercare veche nu poate trece drept dovadă."""
    sid = name[len(TMUX_SESSION_PREFIX):]
    if (not name.startswith(TMUX_SESSION_PREFIX) or not _QUIET_SID_HEX.match(sid)
            or opt != quiet_option_name(sid) or not isinstance(nonce, str) or not _QUIET_NONCE_HEX.match(nonce)):
        raise ValueError("unsafe close command")
    return "set-option -g %s %s ; kill-session -t =%s" % (opt, nonce, name)


def _quiet_proof(deadline, opt, nonce):
    """True dacă opţiunea globală are EXACT nonce-ul acestei încercări; False dacă nu (sau serverul nu
    mai e — dovada a dispărut cu el); ridică la timeout / OSError (rezultat necunoscut)."""
    r = _quiet_tmux(deadline, "show-options", "-gv", opt)
    return r.returncode == 0 and r.stdout.strip() == nonce.encode("ascii")


def _quiet_unset(deadline, opt):
    """Curăţenie best-effort a opţiunii-dovadă, ÎN bugetul op-ului (review agent 62, L3: loop-ul e
    single-threaded, deci şi curăţenia contează la blocare). Fără buget rămas o lăsăm: valoarea e un nonce
    vechi, care nu poate trece drept dovadă, iar încercarea următoare o şterge înainte de if-shell."""
    try:
        _quiet_tmux(deadline, "set-option", "-gu", opt)
    except (OSError, subprocess.TimeoutExpired):
        pass


def tmux_kill_if_quiet(s, quiet_secs, deadline, now_wall=None, now_steady=None):
    """Verificarea finală şi kill-ul într-O SINGURĂ comandă tmux (`if-shell -F`), ca nimic să nu se poată
    intercala între ele (Recheck 2, High 1). Întoarce ("", "") doar dacă if-shell a reuşit, sesiunea tmux a
    dispărut ŞI ramura kill şi-a lăsat dovada (nonce-ul în `@wt-ic-<sid>`); altfel (cod, motiv): `active` =
    condiţia era falsă / tmux nu poate garanta, `kill_failed` = rezultat nedovedit. NU semnalizează
    clientul şi NU pune kill_requested: asta e treaba apelantului."""
    if _TMUX_VER is None or _TMUX_VER < TMUX_ATOMIC_MIN:
        return "active", "tmux too old for a conditional close"
    name = TMUX_SESSION_PREFIX + s.sid
    opt = quiet_option_name(s.sid)
    if opt is None:
        return "active", "no safe close command"
    nonce = binascii.hexlify(os.urandom(16)).decode("ascii")
    try:
        branch = quiet_kill_branch(name, opt, nonce)
    except ValueError:
        return "active", "no safe close command"
    target = "=" + name + ":"
    # ceasurile injectate (teste) înaintează odată cu cele reale: re-verificarea de dinaintea if-shell-ului
    # vede timpul de ATUNCI, nu pe cel de la începutul op-ului
    real_wall0, real_steady0 = time.time(), _steady()
    wall = real_wall0 if now_wall is None else now_wall
    steady = real_steady0 if now_steady is None else now_steady
    if _clock_jumped(s, wall, steady):
        return "active", "clock jump"
    try:
        r = _quiet_tmux(deadline, "list-clients", "-t", "=" + name, "-F", "#{client_pid}")
        if r.returncode != 0:
            return "active", "tmux query failed"
        pids = [int(v) for v in r.stdout.decode("ascii", "replace").split()]
        if any(p != s.pid for p in pids) or len(pids) > 1:
            return "active", "another tmux client attached"
        attached = len(pids)
        r = _quiet_tmux(deadline, "list-windows", "-t", "=" + name, "-F", "#{window_id}")
        if r.returncode != 0:
            return "active", "tmux query failed"
        windows = len(r.stdout.split())
        if windows < 1:
            return "active", "tmux query failed"
        threshold = wall - (float(quiet_secs) + QUIET_MARGIN)
        # sonda: buclele şi comparaţiile, separat, cu rezultate cunoscute; orice nepotrivire = un tmux care
        # nu evaluează formatul cum credem → refuz (niciodată închidere pe acel host)
        r = _quiet_tmux(deadline, "display-message", "-p", "-t", target,
                        tmux_probe_format(name, threshold, s.pid, attached, wall))
        if r.returncode != 0:
            return "active", "tmux query failed"
        got = r.stdout.rstrip(b"\r\n").split(b"|")
        if len(got) != 7 or got[:6] != tmux_probe_expected(windows, attached) or got[6] not in (b"0", b"1"):
            return "active", "tmux format unsupported"
        if got[6] != b"1":
            return "active", "tmux activity"
        # o valoare rămasă (crash între set şi curăţenie) nu e nonce-ul nostru, dar n-o lăsăm să se adune
        _quiet_tmux(deadline, "set-option", "-gu", opt)
    except (OSError, subprocess.TimeoutExpired, ValueError):
        # review: până aici nu s-a trimis nimic distructiv → refuz curat, nu „kill neconfirmat"
        return "active", "tmux did not answer before the close"
    # Recheck 3: ceasul, din nou, chiar înaintea deciziei (un salt după pre-check nu mai trece nevăzut)
    if _clock_jumped(s, wall + (time.time() - real_wall0), steady + (_steady() - real_steady0)):
        return "active", "clock jump"
    proved = False
    try:
        try:
            # decizia: condiţia, dovada şi kill-ul în aceeaşi comandă a serverului tmux (argv, fără shell)
            rk = _quiet_tmux(deadline, "if-shell", "-F", "-t", target,
                             tmux_quiet_format(name, threshold, s.pid, attached), branch)
            rh = _quiet_tmux(deadline, "has-session", "-t", "=" + name)
            proved = _quiet_proof(deadline, opt, nonce)
        except (OSError, subprocess.TimeoutExpired, ValueError):
            return "kill_failed", "tmux did not answer"
    finally:
        _quiet_unset(deadline, opt)
    if rh.returncode == 0:
        if proved:
            # ramura kill a rulat, dar sesiunea e încă acolo: kill-ul a eşuat → neconfirmat, fără semnal
            return "kill_failed", "tmux kill did not remove the session"
        # fără dovadă: condiţia a fost falsă în momentul kill-ului (activitate / client nou) sau comanda a
        # eşuat. Oricum, nimic omorât şi clientul nostru neatins.
        return ("active", "activity at kill time") if rk.returncode == 0 else ("kill_failed", "tmux kill failed")
    if rk.returncode != 0:
        # if-shell eşuat + sesiune negăsită nu dovedeşte că ramura kill a rulat → neconfirmat, fără semnal
        return "kill_failed", "tmux kill not confirmed"
    if not proved:
        # if-shell reuşit (poate cu condiţia FALSĂ), apoi sesiunea / serverul dispărute: fie altceva a
        # închis-o, fie a fost ultima sesiune şi serverul a ieşit cu dovada în el. Nedovedit → fără semnal
        # (clientul nostru iese singur când serverul iese); gateway-ul confirmă din ieşirea sesiunii.
        return "kill_failed", "session gone without proof that the kill ran"
    if b"can't find session" in (rh.stderr or b"").lower():
        return "", ""
    return "kill_failed", "tmux state unknown after kill"


def tmux_cmdline_matches(parts, socket):
    """True dacă un cmdline (listă de octeți split pe NUL din /proc/<pid>/cmdline)
    e un proces `tmux -L <socket>` — server sau client pe socketul nostru. Pur, ca
    să fie testabil: e criteriul după care _kill_tmux_procs decide ce SIGKILL-uiește,
    deci NU trebuie să prindă alte tmux-uri (alt socket) sau procese non-tmux."""
    if not parts or not parts[0] or b"tmux" not in os.path.basename(parts[0]):
        return False
    try:
        i = parts.index(b"-L")
    except ValueError:
        return False
    return i + 1 < len(parts) and parts[i + 1] == socket.encode()


def _proc_uid(proc_dir):
    """UID-ul REAL al procesului din `/proc/<pid>` (linia `Uid:` din status; fallback pe
    st_uid-ul directorului). None dacă nu se poate afla — şi atunci NU omorâm: un proces pe
    care nu-l putem atribui nu e „al nostru"."""
    try:
        with open(os.path.join(proc_dir, "status"), "rb") as f:
            for line in f:
                if line.startswith(b"Uid:"):
                    return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    try:
        return os.stat(proc_dir).st_uid
    except OSError:
        return None


def tmux_procs_to_kill(socket, uid, proc_root="/proc", skip_pid=None):
    """PID-urile proceselor `tmux -L <socket>` ALE UTILIZATORULUI `uid` (server + clienţi).

    Filtrul pe UID e esenţial (audit 2026-10, H-09): socketul tmux e per-UID
    (`/tmp/tmux-<uid>/webterm`), deci două instalări WebTerm pe acelaşi host (root + userul
    dedicat `webterm`) au servere DIFERITE cu acelaşi `-L webterm` în cmdline. Fără filtru,
    un agent ROOT care îşi recupera serverul înţepenit — sau un „Uninstall" pe hostul root în
    timpul migrării spre userul dedicat — dădea SIGKILL şi serverului celuilalt user, adică
    tuturor sesiunilor lui. Agentul neprivilegiat primea EPERM (inofensiv); cel root nu.
    `proc_root` e parametru ca filtrul să fie testabil pe un /proc fals."""
    out = []
    try:
        pids = [p for p in os.listdir(proc_root) if p.isdigit()]
    except OSError:
        return out
    for pid in pids:
        d = os.path.join(proc_root, pid)
        try:
            with open(os.path.join(d, "cmdline"), "rb") as f:
                parts = f.read().split(b"\0")
        except OSError:
            continue
        if not tmux_cmdline_matches(parts, socket):
            continue
        p = int(pid)
        if p == skip_pid:
            continue
        if _proc_uid(d) != uid:
            continue
        out.append(p)
    return out


# ---------------------------------------------------------------------------
# System metrics (load / cpu / mem / disk), reported with each heartbeat
# ---------------------------------------------------------------------------

class Metrics:
    def __init__(self):
        self._prev_cpu = None

    def _cpu_percent(self):
        """CPU busy % since the previous heartbeat (from /proc/stat)."""
        try:
            with open("/proc/stat") as f:
                fields = [int(x) for x in f.readline().split()[1:]]
        except (OSError, ValueError, IndexError):
            return None
        idle = fields[3] + (fields[4] if len(fields) > 4 else 0)
        total = sum(fields)
        prev, self._prev_cpu = self._prev_cpu, (total, idle)
        if not prev or total <= prev[0]:
            return None
        dt, di = total - prev[0], idle - prev[1]
        return round(100.0 * (dt - di) / dt, 1) if dt > 0 else None

    def sample(self):
        m = {}
        try:
            m["load1"], m["load5"], m["load15"] = (round(x, 2) for x in os.getloadavg())
        except OSError:
            pass
        cpu = self._cpu_percent()
        if cpu is not None:
            m["cpu_pct"] = cpu
        try:
            info = {}
            with open("/proc/meminfo") as f:
                for line in f:
                    key, _, rest = line.partition(":")
                    info[key] = int(rest.split()[0]) * 1024
            m["mem_total"] = info["MemTotal"]
            m["mem_used"] = info["MemTotal"] - info.get(
                "MemAvailable", info.get("MemFree", 0))
        except (OSError, KeyError, ValueError, IndexError):
            pass
        # `/` NU e de ajuns. Agentul îşi ţine logul, configul şi fişierul de liveness în
        # `~/.webterm`, iar pe orice layout obişnuit (`/home` pe alt LV, `$HOME` pe tmpfs
        # într-un container) acela e alt filesystem. Măsurat: cu `$HOME` 100% plin, gateway-ul
        # raporta liniştit 74% şi nicio alertă — exact cazul în care alerta ar fi trebuit să
        # sune. Raportăm filesystemul cel mai PLIN dintre cele două: întrebarea operatorului e
        # „mi se umple ceva de care depinde agentul?", nu „cât mai e pe rootfs".
        best = None
        seen = set()
        for path in ("/", WEBTERM_DIR):
            try:
                st = os.statvfs(path)
            except OSError:
                continue
            # `f_blocks > 0` nu garantează `total > 0`: dimensiunea blocului intră şi ea în
            # produs, iar un `f_frsize` zero (filesystem exotic, mount degradat, FUSE care
            # raportează prost) dădea ZeroDivisionError chiar în împărţirea de mai jos —
            # dintr-o funcţie chemată la fiecare heartbeat, negardat. Metrica lipsă e o
            # neplăcere; agentul căzut e o pană.
            total = st.f_blocks * st.f_frsize
            if total <= 0:
                continue
            # Dedup DOUĂ căi pe ACELAŞI filesystem prin device-id (`os.stat().st_dev`), NU prin
            # `f_fsid`: acela lipseşte pe `os.statvfs_result` din Python-uri mai vechi — agentul
            # crăpa la conectare pe un server vechi cu `AttributeError: ... has no attribute
            # 'f_fsid'`, deci nu pornea deloc — ŞI e 0 pe multe filesystem-uri Linux, deci nici
            # n-ar fi deduplicat corect. `st_dev` e mereu disponibil şi identifică unic fs-ul.
            try:
                dev = os.stat(path).st_dev
            except OSError:
                dev = None
            if dev is not None and dev in seen:
                continue
            if dev is not None:
                seen.add(dev)
            used = (st.f_blocks - st.f_bavail) * st.f_frsize
            if best is None or used / total > best[1] / best[0]:
                best = (total, used)
        if best:
            m["disk_total"], m["disk_used"] = best
        return m


def log(msg):
    """Jurnalizare best-effort. Un `write` pe stderr POATE eşua — disc plin (ENOSPC), pipe
    închis, cotă depăşită — iar excepţia se propaga din orice loc de unde s-a chemat `log`,
    adică din bucla de evenimente, din reconciliere, din update. Agentul murea din cauza
    jurnalului, exact în situaţia despre care jurnalul încerca să te anunţe. Nu jurnalizăm
    eşecul jurnalizării: n-am avea unde."""
    try:
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        sys.stderr.write("[%s] %s\n" % (ts, msg))
        sys.stderr.flush()
    except Exception:      # noqa: BLE001 — logul nu are voie să doboare agentul
        pass


# ---------------------------------------------------------------------------
# Diagnostics snapshot (sistem / CPU / memorie / storage per-fs / reţea + rute)
# ---------------------------------------------------------------------------
# Spre deosebire de `Metrics` (uşor, pe fiecare heartbeat), snapshot-ul e „greu" şi rar:
# pushat la conectare + o dată pe oră, şi on-demand la Refresh. Best-effort TOTAL — niciun câmp
# nu are voie să arunce; ce nu se poate citi lipseşte pur şi simplu. Adresele IP + rutele vin din
# `ip` (iproute2, ~universal pe Linux); dacă lipseşte, interfeţele rămân (din /sys) fără IP-uri.
# De rulat pe un THREAD worker (apelează subprocess) — niciodată pe event-loop.

def _diag_read(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return ""


def _diag_run(argv, timeout=2):
    # py3.6: fără `capture_output` (3.7+) — stdout=PIPE explicit.
    try:
        out = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             timeout=timeout)
        return out.stdout.decode("utf-8", "replace") if out.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


# pseudo-filesystem-uri de sărit (nu sunt „storage" pentru operator)
_DIAG_SKIP_FS = frozenset((
    "proc", "sysfs", "devtmpfs", "devpts", "tmpfs", "cgroup", "cgroup2", "overlay", "mqueue",
    "debugfs", "tracefs", "securityfs", "pstore", "bpf", "configfs", "fusectl", "autofs",
    "hugetlbfs", "binfmt_misc", "squashfs", "ramfs", "nsfs"))


def _diag_system():
    s = {}
    try:
        u = os.uname()
        s["hostname"], s["kernel"], s["arch"] = u.nodename, u.release, u.machine
    except OSError:
        pass
    for line in _diag_read("/etc/os-release").splitlines():
        if line.startswith("PRETTY_NAME="):
            s["os"] = line.split("=", 1)[1].strip().strip('"')
            break
    up = _diag_read("/proc/uptime").split()
    if up:
        try:
            s["uptime_sec"] = int(float(up[0]))
            s["boot_time"] = int(time.time() - float(up[0]))
        except ValueError:
            pass
    return s


def _diag_cpu():
    c, model, cores = {}, "", 0
    for line in _diag_read("/proc/cpuinfo").splitlines():
        if line.startswith("model name") and not model:
            model = line.split(":", 1)[1].strip()
        if line.startswith("processor"):
            cores += 1
    if model:
        c["model"] = model
    if cores:
        c["cores"] = cores
    try:
        c["load1"], c["load5"], c["load15"] = (round(x, 2) for x in os.getloadavg())
    except OSError:
        pass
    return c


def _diag_mem():
    info, m = {}, {}
    for line in _diag_read("/proc/meminfo").splitlines():
        k, _, rest = line.partition(":")
        try:
            info[k] = int(rest.split()[0]) * 1024
        except (IndexError, ValueError):
            pass
    if "MemTotal" in info:
        m["total"] = info["MemTotal"]
        m["available"] = info.get("MemAvailable", info.get("MemFree", 0))
        m["used"] = info["MemTotal"] - m["available"]
    if "SwapTotal" in info:
        m["swap_total"] = info["SwapTotal"]
        m["swap_used"] = info["SwapTotal"] - info.get("SwapFree", 0)
    return m


def _diag_storage():
    out, seen = [], set()
    for line in _diag_read("/proc/mounts").splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        mount, fstype = parts[1], parts[2]
        if fstype in _DIAG_SKIP_FS or mount.startswith(("/proc", "/sys", "/dev", "/run")):
            continue
        try:
            st = os.statvfs(mount)
            dev = os.stat(mount).st_dev
        except OSError:
            continue
        if dev in seen:
            continue
        total = st.f_blocks * st.f_frsize
        if total <= 0:
            continue
        seen.add(dev)
        out.append({"mount": mount, "fstype": fstype, "total": total,
                    "used": (st.f_blocks - st.f_bavail) * st.f_frsize,
                    "avail": st.f_bavail * st.f_frsize})
    return out


def _diag_net():
    ifaces, by_name = [], {}
    try:
        names = sorted(os.listdir("/sys/class/net"))
    except OSError:
        names = []
    for n in names:
        d = "/sys/class/net/" + n
        it = {"name": n, "state": _diag_read(d + "/operstate") or "unknown",
              "mac": _diag_read(d + "/address"), "ipv4": [], "ipv6": [],
              # NIC real (are hardware în spate: /device există şi pt. USB/virtio) vs. virtual
              # (bridge/veth/wg — fără). Gateway-ul filtrează cu asta candidaţii Wake-on-LAN în
              # loc să ghicească după prefixul numelui; v50 nu raporta flagul → fallback pe nume.
              "physical": os.path.exists(d + "/device")}
        try:
            it["mtu"] = int(_diag_read(d + "/mtu") or 0)
        except ValueError:
            pass
        try:
            it["rx_bytes"] = int(_diag_read(d + "/statistics/rx_bytes") or 0)
            it["tx_bytes"] = int(_diag_read(d + "/statistics/tx_bytes") or 0)
        except ValueError:
            pass
        by_name[n] = it
        ifaces.append(it)
    # IP-uri per interfaţă: `ip -o addr` (o linie per adresă, stabil). Fără `ip`, rămân goale.
    for line in _diag_run(["ip", "-o", "addr", "show"]).splitlines():
        f = line.split()
        if len(f) >= 4 and f[2] in ("inet", "inet6") and f[1] in by_name:
            by_name[f[1]]["ipv4" if f[2] == "inet" else "ipv6"].append(f[3])
    routes = []
    for fam, flag in (("inet", []), ("inet6", ["-6"])):
        for line in _diag_run(["ip"] + flag + ["route", "show"]).splitlines():
            f = line.split()
            if not f:
                continue
            r = {"family": fam, "dest": f[0]}
            for i, tok in enumerate(f):
                if tok in ("via", "dev", "metric") and i + 1 < len(f):
                    r[{"via": "gateway", "dev": "iface", "metric": "metric"}[tok]] = f[i + 1]
            routes.append(r)
    return {"interfaces": ifaces, "routes": routes}


# Update-uri de OS în aşteptare — verificate RAR (managerul de pachete costă secunde; diagnosticele
# curg des) şi ţinute în cache în proces. DOAR citire/simulare, niciodată instalare: instalarea e
# treaba operatorului, într-un terminal (UI-ul deschide unul cu comanda potrivită). 0 = dezactivat.
def _updates_check_secs():
    # env greşit (ne-numeric) NU trebuie să dărâme agentul la import — mai devreme un `int()`
    # neprotejat crăpa procesul înainte de orice handler (crash-loop). Fallback la default.
    try:
        return int(os.environ.get("WEBTERM_UPDATES_CHECK_SECS", "21600") or 0)
    except (TypeError, ValueError):
        return 21600


UPDATES_CHECK_SECS = _updates_check_secs()
_updates_cache = {"at": 0.0, "data": None}


def _diag_updates(force=False):
    """Update-uri OS în aşteptare, cache-uite în proces. `force=True` (refresh on-demand din UI,
    sau după un „upgrade în terminal") OCOLEŞTE cache-ul, ca badge-ul să dispară imediat după ce
    ai făcut upgrade — altfel rămânea numărul vechi până la 6h (raportat 2026-09)."""
    if UPDATES_CHECK_SECS <= 0:
        return None
    now = time.time()
    if not force and _updates_cache["at"] and now - _updates_cache["at"] < UPDATES_CHECK_SECS:
        return _updates_cache["data"]
    _updates_cache["at"] = now          # şi la eşec: nu re-încercăm la fiecare push, ci peste TTL
    data = None
    if shutil.which("apt-get"):
        # simulare fără lock şi fără root; "Inst pkg (ver repo)" per pachet; repo-urile de
        # securitate Debian/Ubuntu au "-security" în nume → count-ul de securitate separat
        out = _diag_run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"], timeout=30)
        if out:
            inst = [ln for ln in out.splitlines() if ln.startswith("Inst ")]
            data = {"manager": "apt", "count": len(inst),
                    "security": sum(1 for ln in inst if "-security" in ln), "checked": int(now)}
    elif shutil.which("dnf"):
        # check-update iese cu 100 când există update-uri, 0 când e la zi → distingem prin exit-ul
        # explicit (`echo RC=$?`), altfel „0 update-uri" era indistinct de „check eşuat" (audit).
        out = _diag_run(["sh", "-c", "dnf -q --cacheonly check-update 2>/dev/null; echo RC=$?"],
                        timeout=30)
        rc = None
        for ln in out.splitlines():
            if ln.startswith("RC="):
                try: rc = int(ln[3:])
                except ValueError: pass
        if rc in (0, 100):      # a rulat (0=la zi, 100=există update-uri); orice altceva = eşec → None
            pkgs = [ln for ln in out.splitlines()
                    if ln and not ln[0].isspace() and not ln.startswith("RC=") and len(ln.split()) == 3]
            data = {"manager": "dnf", "count": len(pkgs), "security": None, "checked": int(now)}
    elif shutil.which("zypper"):
        # `zypper -x lu` = XML; numărăm elementele <package> fără a depinde de un parser XML
        out = _diag_run(["zypper", "--non-interactive", "-x", "list-updates"], timeout=30)
        if out and "<stream>" in out:
            data = {"manager": "zypper", "count": out.count("<package "),
                    "security": None, "checked": int(now)}
    elif shutil.which("checkupdates"):      # Arch: pacman-contrib, sigur (nu atinge baza de date)
        out = _diag_run(["checkupdates"], timeout=30)
        # checkupdates iese cu 2 şi stdout gol când e la zi → _diag_run dă "" (tratat drept 0)
        data = {"manager": "pacman", "count": len([l for l in out.splitlines() if l.strip()]),
                "security": None, "checked": int(now)}
    elif shutil.which("apk"):
        out = _diag_run(["apk", "version", "-l", "<"], timeout=30)
        # prima linie e un antet („Installed:…"); pachetele urmează
        lines = [l for l in out.splitlines() if l.strip()]
        data = {"manager": "apk", "count": max(0, len(lines) - 1) if lines else 0,
                "security": None, "checked": int(now)}
    _updates_cache["data"] = data
    return data


def collect_diagnostics(force_updates=False):
    """Snapshot complet, best-effort. Nu aruncă niciodată — pe un câmp căzut întoarce ce are.
    `force_updates` propagă la _diag_updates (refresh on-demand ocoleşte cache-ul de update-uri)."""
    snap = {"collected_at": int(time.time())}
    for key, fn in (("system", _diag_system), ("cpu", _diag_cpu), ("memory", _diag_mem),
                    ("storage", _diag_storage), ("network", _diag_net),
                    ("updates", lambda: _diag_updates(force=force_updates)),
                    ("supervision", _diag_supervision)):        # v57: porneşte singur la boot?
        try:
            snap[key] = fn()
        except Exception:      # noqa: BLE001 — diagnosticul nu are voie să doboare agentul
            pass
    return snap


# ---------------------------------------------------------------------------
# Minimal RFC6455 client-side WebSocket
# ---------------------------------------------------------------------------

class WSError(Exception):
    pass


class WSClient:
    """Blocking WebSocket client. recv() runs in a reader thread, send() is
    serialized by the writer thread; close() may be called from any thread."""

    def __init__(self, url, token, insecure=False, cert_pin=None, client_cert=None):
        self.url = url
        self.token = token
        self.insecure = insecure
        # v60: (cert, cheie) pentru mTLS — prezentate în handshake-ul TLS, înaintea oricărui octet HTTP
        self.client_cert = client_cert
        # cert pinning: amprenta SHA-256 a certificatului DER al gateway-ului (hex), fixată
        # la înrolare. Dacă e setată, se verifică la fiecare conectare — ÎNAINTE de a trimite
        # tokenul —, apărând de un gateway fals (DNS hijack / MITM) chiar în modul insecure.
        # `cert_pin` a fost mereu un singur şir. Acceptăm şi o listă (`cert_pins`), ca o
        # rotire de certificat să poată fi pregătită ÎNAINTE să fie nevoie de ea — altfel
        # singura cale de recuperare e SSH pe fiecare host din flotă.
        pins = cert_pin if isinstance(cert_pin, (list, tuple)) else [cert_pin]
        self.cert_pins = [str(x).lower() for x in pins if x]
        self.cert_pin = self.cert_pins[0] if self.cert_pins else None
        self.peer_spki = None
        self.peer_der = b""
        self.peer_pin = None            # amprenta observată acum (pt. TOFU la prima conectare)
        self.sock = None
        self.reader_owned = False   # 3.7.0: un fir cititor închide descriptorul (vezi close)
        self._recv_buf = b""
        self._send_lock = threading.Lock()

    def connect(self, timeout=15):
        scheme, rest = self.url.split("://", 1)
        if scheme not in ("ws", "wss"):
            raise WSError("bad url scheme: %s" % scheme)
        hostpart, _, path = rest.partition("/")
        path = "/" + path
        host, _, port_s = hostpart.partition(":")
        port = int(port_s) if port_s else (443 if scheme == "wss" else 80)

        raw = socket.create_connection((host, port), timeout=timeout)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if scheme == "wss":
            ctx = ssl.create_default_context()
            if self.insecure:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            if self.client_cert:
                ctx.load_cert_chain(self.client_cert[0], self.client_cert[1])   # (fişierul cu cheie + cert, None)
            self.sock = ctx.wrap_socket(raw, server_hostname=host)
            # Cert pinning ÎNAINTE de a trimite tokenul (vezi _check_cert_pin): un gateway
            # fals (DNS hijack / MITM) nu primește niciodată tokenul și nu poate comanda agentul.
            self._check_cert_pin(self.sock.getpeercert(binary_form=True))
        else:
            self.sock = raw

        key = base64.b64encode(os.urandom(16)).decode()
        req = (
            "GET %s HTTP/1.1\r\n"
            "Host: %s\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Key: %s\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "Authorization: Bearer %s\r\n"
            "X-Webterm-Instance: %s\r\n"
            "\r\n" % (path, hostpart, key, self.token, INSTANCE_ID)
        )
        self.sock.sendall(req.encode())

        # Termen-limită TOTAL pe citirea răspunsului de handshake: fără el, un gateway ostil
        # (DNS hijack) putea PICURA octeți (1 la fiecare ~timeout s) și ține conectarea deschisă
        # la nesfârșit. Acum handshake-ul întreg trebuie să încapă în `timeout` secunde.
        deadline = time.monotonic() + timeout
        resp = b""
        while b"\r\n\r\n" not in resp:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise WSError("handshake timeout")
            self.sock.settimeout(remaining)
            try:
                chunk = self.sock.recv(4096)
            except socket.timeout:
                raise WSError("handshake timeout")
            if not chunk:
                raise WSError("connection closed during handshake")
            resp += chunk
            if len(resp) > 65536:
                raise WSError("oversized handshake response")
        head, _, self._recv_buf = resp.partition(b"\r\n\r\n")
        status_line = head.split(b"\r\n", 1)[0].decode(errors="replace")
        if " 101 " not in status_line + " ":
            raise WSError("handshake rejected: %s" % status_line)
        accept = base64.b64encode(
            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
        ).decode()
        if accept.encode() not in head:
            raise WSError("bad Sec-WebSocket-Accept")
        self.sock.settimeout(None)
        # Detectează un gateway care dispare fără FIN/RST (cădere de rețea, VPS oprit
        # brusc): fără keepalive, recv() ar bloca ~15 min (timeout TCP default al
        # kernelului) → agentul se crede conectat, nu reîncearcă, sesiunile par moarte
        # pentru user. Cu keepalive, socketul moare în ~idle+intvl*cnt s → recv ridică
        # eroare → reader postează __disconnect__ → reconectare pe backoff.
        _set_keepalive(self.sock)

    @staticmethod
    def _der_items(buf, off=0, end=None):
        """Iterează elementele DER de la `off`: (tag, start_conţinut, end_conţinut).
        Suficient cât să umblăm prin structura unui certificat X.509; nu e un parser
        general şi nu vrea să fie."""
        end = len(buf) if end is None else end
        while off < end:
            head = off                      # unde începe ELEMENTUL, cu tot cu antet
            tag = buf[off]
            off += 1
            n = buf[off]
            off += 1
            if n & 0x80:
                k = n & 0x7F
                n = int.from_bytes(buf[off:off + k], "big")
                off += k
            # `head` e necesar fiindcă SPKI se hash-uieşte ÎNTREG, cu antet cu tot, iar
            # antetul are 2 octeţi doar la lungimi mici: un SPKI de RSA-2048 are ~294 de
            # octeţi, deci antet de 4. Presupunerea „mereu 2" dădea o amprentă care nu
            # semăna cu a nimănui — prinsă comparând cu `openssl`, nu citind codul.
            yield tag, off, off + n, head
            off += n

    @classmethod
    def _cert_parts(cls, der):
        """(spki_der, notBefore, notAfter) dintr-un certificat DER, sau (None, None, None).

        X.509: Certificate ::= SEQUENCE { tbsCertificate, sigAlg, sigValue }, iar
        TBSCertificate ::= SEQUENCE { [0] version, serial, sigAlg, issuer, validity,
        subject, subjectPublicKeyInfo, ... } — deci SPKI e al 7-lea element când versiunea
        e prezentă (cazul oricărui cert v3), al 6-lea când nu e."""
        try:
            _, cs, ce, _ = next(cls._der_items(der))               # Certificate
            _, ts, te, _ = next(cls._der_items(der, cs, ce))       # TBSCertificate
            items = list(cls._der_items(der, ts, te))
            base = 1 if items and items[0][0] == 0xA0 else 0       # [0] EXPLICIT version
            val = items[base + 3]                                  # validity
            spki = items[base + 5]                                 # subjectPublicKeyInfo
            times = list(cls._der_items(der, val[1], val[2]))
            def _t(item):
                raw = der[item[1]:item[2]].decode("ascii")
                fmt = "%y%m%d%H%M%SZ" if item[0] == 0x17 else "%Y%m%d%H%M%SZ"
                return calendar.timegm(time.strptime(raw, fmt))
            return der[spki[3]:spki[2]], _t(times[0]), _t(times[1])
        except Exception:                                          # noqa: BLE001
            return None, None, None

    @classmethod
    def spki_pin(cls, der):
        """Amprenta CHEII PUBLICE, nu a certificatului întreg. O reînnoire care păstrează
        cheia (cazul obişnuit la `certbot --reuse-key` şi la multe automatizări) nu mai
        rupe pin-ul, spre deosebire de amprenta pe DER-ul complet."""
        spki, _, _ = cls._cert_parts(der)
        return hashlib.sha256(spki).hexdigest() if spki else None

    def _check_cert_pin(self, der):
        """Cert pinning: amprenta SHA-256 a certificatului DER al gateway-ului trebuie să
        corespundă pin-ului fixat la înrolare. Apără de gateway fals (DNS hijack / MITM)
        CHIAR în modul insecure (unde validarea TLS e oprită). Model known_hosts: TOFU la
        prima conectare (peer_pin expus pentru salvare), enforce după. Fără pin → no-op
        (deployment-urile cu CA public se bazează pe validarea TLS standard, care oricum
        respinge un cert nevalid — pin-ul ar rupe reînnoirea, deci nu-l cerem acolo)."""
        self.peer_pin = hashlib.sha256(der or b"").hexdigest()      # amprentă pe certul întreg (moştenit)
        self.peer_spki = self.spki_pin(der or b"")                  # amprentă pe cheia publică
        self.peer_der = der or b""
        if not self.cert_pins:
            return
        # Acceptăm oricare dintre pin-urile cunoscute, în ambele forme: cele vechi sunt pe
        # DER-ul complet, cele noi pe SPKI. Aşa un agent deja înrolat continuă să meargă
        # fără re-înrolare, iar unul nou primeşte forma care supravieţuieşte reînnoirii.
        for pin in self.cert_pins:
            if hmac.compare_digest(self.peer_pin, pin):
                return
            if self.peer_spki and hmac.compare_digest(self.peer_spki, pin):
                return
        raise WSError(
            "cert pin mismatch — unexpected gateway (DNS hijack / MITM?). Observed key "
            "fingerprint: %s. If the gateway's certificate changed legitimately, add it with "
            "`webterm-agent trust-cert <fingerprint>` or re-enrol the host."
            % (self.peer_spki or self.peer_pin))

    def _read_exact(self, n):
        while len(self._recv_buf) < n:
            chunk = self.sock.recv(READ_CHUNK)
            if not chunk:
                raise WSError("connection closed")
            self._recv_buf += chunk
        out, self._recv_buf = self._recv_buf[:n], self._recv_buf[n:]
        return out

    @staticmethod
    def _mask(data, mask):
        n = len(data)
        full = mask * (n // 4 + 1)
        return (int.from_bytes(data, "little") ^ int.from_bytes(full[:n], "little")).to_bytes(n, "little")

    def send_message(self, payload, opcode=0x2):
        header = bytearray([0x80 | opcode])
        mask = os.urandom(4)
        n = len(payload)
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header.append(0x80 | 126)
            header += struct.pack(">H", n)
        else:
            header.append(0x80 | 127)
            header += struct.pack(">Q", n)
        header += mask
        with self._send_lock:
            self.sock.sendall(bytes(header) + self._mask(payload, mask))

    def recv_message(self):
        """Returns (opcode, payload) of the next complete message."""
        payload = b""
        first_opcode = None
        while True:
            b1, b2 = self._read_exact(2)
            fin = b1 & 0x80
            opcode = b1 & 0x0F
            masked = b2 & 0x80
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack(">H", self._read_exact(2))[0]
            elif length == 127:
                length = struct.unpack(">Q", self._read_exact(8))[0]
            if length > 16 * 1024 * 1024:
                raise WSError("oversized frame")
            mask = self._read_exact(4) if masked else None
            data = self._read_exact(length)
            if mask:
                data = self._mask(data, mask)
            if opcode == 0x9:                      # ping
                try:
                    self.send_message(data, opcode=0xA)
                except OSError:
                    pass
                continue
            if opcode == 0xA:                      # pong
                continue
            if opcode == 0x8:                      # close
                raise WSError("close frame received")
            if opcode in (0x1, 0x2):
                first_opcode = opcode
            payload += data
            # G4: frame-ul e ≤16MB, dar un peer ostil/buggy poate trimite fragmente
            # (fin=0) la infinit → mesajul reasamblat ar creşte nemărginit (OOM). Plafon.
            if len(payload) > WS_MSG_MAX:
                raise WSError("oversized reassembled message")
            if fin:
                return first_opcode, payload

    def close(self):
        """Opreşte conexiunea. Dacă un fir cititor o deţine (`reader_owned`), DOAR o opreşte (shutdown),
        iar descriptorul îl închide cititorul când iese (`release`); altfel o închide direct.

        3.7.0 (prins în producţie pe nfs, apoi review): `close()` dintr-un ALT fir nu trezeşte cititorul
        blocat în recv/SSL_read. Acesta citea mai târziu pe NUMĂRUL de descriptor, refolosit între timp
        de conexiunea nouă, şi îi fura octeţii TLS (`WRONG_VERSION_NUMBER`). Shutdown îl trezeşte imediat
        cu EOF, iar descriptorul rămâne al lui până iese, deci numărul nu poate fi refolosit cât încă îl
        poate citi. Shutdown-ul e cel al socketului BRUT (`socket.socket.shutdown`): cel al SSLSocket
        scoate întâi stratul TLS, iar un cititor aflat între două recv ar citi octeţi TLS ca text clar."""
        sock = self.sock
        if not sock:
            return
        try:
            socket.socket.shutdown(sock, socket.SHUT_RDWR)
        except (OSError, ValueError):
            pass
        if not self.reader_owned:
            self.release()

    def release(self):
        """Închide descriptorul. O apelează cititorul la ieşire (sau `close`, când nu există cititor)."""
        sock = self.sock
        if not sock:
            return
        try:
            sock.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Session: one pty
# ---------------------------------------------------------------------------

class Session:
    def __init__(self, sid, rows, cols, term, cmd=None, backend="pty", tz=None, pw=None):
        self.sid = sid
        self.rows = rows
        self.cols = cols
        self.term = term or "xterm-256color"
        self.cmd = cmd
        self.backend = backend        # "tmux" or "pty"
        self.tz = tz                  # TZ pentru shell (ex. "Europe/Bucharest")
        # `pw` (v53): parola unei conexiuni DB `stored`. O injectăm O SINGURĂ dată în stdin-ul
        # PTY când clientul afişează promptul „password" (echo-off → NU ajunge în transcript),
        # apoi o ştergem. Nu atinge argv/env/ps/fişiere. Deadline scurt: dacă promptul nu apare,
        # renunţăm (nu scriem parola orbeşte). `pw` e bytes.
        # guard de TIP: doar str/bytes devin parolă. Un gateway buggy/ostil care trimite un NUMĂR
        # (sau alt tip) nu trebuie să ajungă la `pw + b"\n"` → TypeError → crash-ul buclei reader pe
        # toată flota. Orice altceva = None (ignorat), apărare în adâncime pt. cod semnat (audit v53).
        if isinstance(pw, str):
            self.pw = pw.encode()
        elif isinstance(pw, (bytes, bytearray)):
            self.pw = bytes(pw)
        else:
            self.pw = None
        self.pw_deadline = (time.time() + 15) if self.pw else 0
        self.created = time.time()
        # Recheck 2 (Codex): pereche perete/continuu la creare, ca `kill_if_quiet` să prindă un salt de
        # ceas după care epoch-urile tmux nu mai pot fi comparate cu ceasul de perete
        self.created_steady = _steady()
        self.last_output = self.created
        # v62 (kill_if_quiet): ultima ieşire citită din PTY şi ultimul input primit, pe ceasul MONOTON al
        # agentului. Pornim de la „acum": agentul nu ştie nimic dinaintea lui (fail-closed); pentru tmux
        # trecutul îl spun marcajele tmux (`session_activity` / `window_activity`).
        self.last_out_mono = time.monotonic()
        self.last_in_mono = self.last_out_mono
        # review agent 62 (L4): de când urmăreşte ACEST proces sesiunea (creare sau adopţie după un restart
        # al agentului). Înainte de asta agentul nu ştie nimic: „necunoscut", nu „output"
        self.watch_since = self.last_out_mono
        self.exited_at = None
        self.alive = True
        self.exit_status = None
        self.exit_signal = None
        self.attached = False
        self.kill_requested = False
        self.respawns = 0
        self.client_started = 0.0     # când a pornit clientul tmux curent (vezi TMUX_CLIENT_HEALTHY)
        self.retry_at = 0.0           # >0 = fără client ataşat, reîncercăm la momentul ăsta
        self.pending_input = b""
        # v59: „poate fi în copy-mode" (vezi _copy_mode_gate). Pornim armaţi: o sesiune tmux
        # re-adoptată după un restart de agent putea fi lăsată în istoric — prima tastă verifică.
        self.copy_armed = True
        self.copy_armed_at = 0.0
        self.copy_checked_at = 0.0
        self.ring = []                # list of (offset, bytes)
        self.ring_bytes = 0
        self.stream_offset = 0
        self.spawn_client()

    def spawn_client(self):
        """Start the pty child: either `tmux new-session -A` (survives agent
        death, re-adopted by name) or a direct login shell as fallback."""
        # Shell-ul se rezolvă ÎNAINTE de fork: `_login_shell` face lookup în passwd (NSS) şi
        # stat-uri, iar într-un proces cu thread-uri (reader/writer/run) un lookup NSS după fork
        # poate bloca pe un lock glibc moştenit mort. Şi e acelaşi resolver ca pentru tmux.conf
        # şi `run` (v54): un cont cu `nologin` în passwd primeşte un shell utilizabil şi aici,
        # nu `nologin -lc <cmd>` (vezi docstring-ul `_login_shell`).
        shell = _login_shell()
        pid, master = pty.fork()
        if pid == 0:                  # child
            env = dict(os.environ)
            env["TERM"] = self.term
            env["COLORTERM"] = "truecolor"
            env["WEBTERM_SESSION"] = self.sid
            if self.tz:               # sincronizează ora cu fusul ales, fără a atinge serverul
                env["TZ"] = self.tz
            for k in list(env):
                if k.startswith("SSH_") and k != "SSH_AUTH_SOCK":
                    env.pop(k)
            os.chdir(os.path.expanduser("~"))
            try:
                if self.backend == "tmux":
                    # -D: la re-atașare, detașează orice alt client de pe aceeași
                    # sesiune. Fără el, un client rămas orfan (agent repornit,
                    # client vechi care n-a murit) stă atașat în paralel: tmux
                    # strânge pane-ul la cel mai mic client ȘI redesenează pentru
                    # amândoi → linii duplicate/artefacte, mai ales la TUI-uri
                    # care se redesenează des. Un singur client per sesiune.
                    argv = [TMUX_BIN, "-L", TMUX_SOCKET, "-f", TMUX_CONF,
                            "new-session", "-A", "-D", "-s", TMUX_SESSION_PREFIX + self.sid]
                    # `env` de mai sus ajunge doar la CLIENTUL tmux. Shell-ul din sesiune
                    # moşteneşte mediul SERVERULUI (fixat de clientul care l-a pornit, adică de
                    # PRIMA sesiune) plus `update-environment` — din care WEBTERM_SESSION/TZ nu
                    # fac parte. Deci, din a doua sesiune încolo, shell-ul vedea id-ul (şi fusul)
                    # primei sesiuni. `new-session -e` (tmux ≥ 3.1; 3.0 îl are doar pe
                    # new-window/split-window) pune variabilele în mediul sesiunii noi. La `-A`
                    # pe o sesiune existentă tmux ignoră `-e` — acolo mediul e deja al ei.
                    # Pe tmux mai vechi rămâne comportamentul de dinainte (degradare, nu eroare).
                    if _TMUX_HAS_NEW_SESSION_ENV:
                        argv[-2:-2] = ["-e", "WEBTERM_SESSION=" + self.sid]
                        if self.tz:
                            argv[-2:-2] = ["-e", "TZ=" + self.tz]
                    if self.cmd:
                        argv += [shell, "-lc", self.cmd]
                    os.execve(TMUX_BIN, argv, env)
                elif self.cmd:
                    os.execve(shell, [shell, "-lc", self.cmd], env)
                else:
                    os.execve(shell, ["-" + os.path.basename(shell)], env)
            except OSError:
                os._exit(127)
        self.pid = pid
        self.master = master
        self.client_started = time.time()
        self.retry_at = 0.0
        os.set_blocking(master, False)
        # CLOEXEC pe master: la re-exec-ul agentului (update), fd-ul master TREBUIE să
        # se închidă, altfel clientul tmux vechi își ține PTY-ul deschis și NU moare
        # (deşi `-D` îl detaşează) → clienţi acumulaţi peste re-exec-uri → epuizare de
        # fd pe serverul tmux → „server exited unexpectedly". Noul agent re-adoptă
        # sesiunile cu clienţi proaspeţi, deci masterele vechi nu trebuie moştenite.
        os.set_inheritable(master, False)
        self.set_winsize(self.rows, self.cols)

    def set_winsize(self, rows, cols):
        # clamp to the unsigned-short range TIOCSWINSZ accepts; an out-of-range
        # value (e.g. a bogus resize frame) would make struct.pack raise
        # struct.error — not an OSError — and take down the whole agent loop
        rows = max(1, min(65535, int(rows)))
        cols = max(1, min(65535, int(cols)))
        self.rows, self.cols = rows, cols
        if self.master is None:
            return          # între clienţi (reataşare cu backoff): mărimea se aplică la spawn
        try:
            fcntl.ioctl(self.master, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
            os.kill(self.pid, signal.SIGWINCH)
        except OSError:
            pass

    @property
    def buffer_base(self):
        return self.ring[0][0] if self.ring else self.stream_offset

    def append_output(self, data):
        self.ring.append((self.stream_offset, data))
        self.stream_offset += len(data)
        self.ring_bytes += len(data)
        self.last_output = time.time()
        self.last_out_mono = time.monotonic()
        while self.ring_bytes > RING_LIMIT and len(self.ring) > 1:
            _, old = self.ring.pop(0)
            self.ring_bytes -= len(old)

    def replay_chunks(self, from_offset):
        """Yield output bytes from max(from_offset, buffer_base) onward."""
        start = self.buffer_base if from_offset is None else max(from_offset, self.buffer_base)
        for off, chunk in self.ring:
            end = off + len(chunk)
            if end <= start:
                continue
            yield chunk[start - off:] if off < start else chunk
        return

    def meta(self):
        return {
            "sid": self.sid, "pid": self.pid, "alive": self.alive,
            "rows": self.rows, "cols": self.cols, "backend": self.backend,
            "created": self.created, "last_output": self.last_output,
            "exit_status": self.exit_status, "exit_signal": self.exit_signal,
            "stream_offset": self.stream_offset, "buffer_base": self.buffer_base,
            "attached": self.attached,
        }


# ---------------------------------------------------------------------------
# Agent main loop
# ---------------------------------------------------------------------------

def _set_keepalive(sock, idle=60, intvl=15, cnt=4):
    """TCP keepalive pe un socket de forward: un peer care dispare fără FIN (device
    care face idle-disconnect half-open, NAT care uită starea) e detectat în ~idle +
    intvl*cnt secunde (≈120s) → recv întoarce EOF/eroare → tunelul se închide, iar
    gateway-ul marchează sesiunea telnet 'lost' în loc s-o lase fantomă 'live'.
    Opțiunile per-socket sunt Linux; le aplicăm best-effort (guard hasattr)."""
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        if hasattr(socket, "TCP_KEEPIDLE"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, idle)
        if hasattr(socket, "TCP_KEEPINTVL"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, intvl)
        if hasattr(socket, "TCP_KEEPCNT"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, cnt)
    except OSError:
        pass


def _sd_notify(state):
    """systemd sd_notify (stdlib, fără libsystemd): trimite un mesaj de stare pe
    $NOTIFY_SOCKET. No-op dacă socketul lipsește (cron/manual/systemd fără WatchdogSec).
    Cu `WatchdogSec` în unit, systemd setează NOTIFY_SOCKET + WATCHDOG_USEC; agentul
    trimite `WATCHDOG=1` la fiecare tick → dacă event-loop-ul se blochează (nu mai
    ticăie), systemd îl omoară + repornește. Complementar watchdog-ului cron (G1)."""
    addr = os.environ.get("NOTIFY_SOCKET")
    if not addr:
        return
    if addr.startswith("@"):                 # namespace abstract Linux
        addr = "\0" + addr[1:]
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        try:
            s.sendto(state.encode() if isinstance(state, str) else state, addr)
        finally:
            s.close()
    except OSError:
        pass


class Forward:
    """Un tunel TCP către un serviciu local pe host (port forwarding). Socket
    non-blocant multiplexat în bucla de `selectors`, exact ca un PTY. Există doar
    cât timp curge trafic real (un tab de browser deschis); nu se ține deschis
    pentru forward-urile doar declarate."""
    __slots__ = ("stream_id", "sock", "connecting", "wbuf", "opened_at")

    def __init__(self, stream_id, sock):
        self.stream_id = stream_id
        self.sock = sock
        self.connecting = True        # connect() non-blocant încă în curs
        self.wbuf = b""               # octeți de scris către țintă, în așteptare
        self.opened_at = time.time()  # pt. abandonarea connect-urilor blocate (vezi _tick)


class Serial:
    """O consolă serială (RS232/RS485/USB) deschisă pe host: un fd `/dev/tty*`
    configurat cu termios, multiplexat în `selectors` exact ca un PTY. Bridge de
    octeți bruți către gateway prin FRAME_FWD (același transport ca forward-urile)."""
    __slots__ = ("stream_id", "fd", "wbuf")

    def __init__(self, stream_id, fd):
        self.stream_id = stream_id
        self.fd = fd
        self.wbuf = b""


_TIOCGSERIAL = 0x541E

# linux/serial.h PORT_* → nume prietenos (doar tipurile uzuale de UART real)
_UART_TYPES = {1: "8250", 2: "16450", 3: "16550", 4: "16550A", 5: "Cirrus",
               6: "16650", 7: "16650V2", 8: "16750", 9: "Startech",
               10: "16C950", 11: "16654", 12: "16850", 13: "RSA"}


def _serial_uart_type(dev):
    """Tipul UART din TIOCGSERIAL.type. 0 = fantomă serial8250 (fără hardware); None la eroare."""
    try:
        fd = os.open(dev, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        buf = bytearray(72)
        fcntl.ioctl(fd, _TIOCGSERIAL, buf)
        return struct.unpack("i", bytes(buf[:4]))[0]
    except OSError:
        return None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _serial_meta(name):
    """Metadate bogate pentru un port serial, din /sys (stdlib, fără pyudev): driver +,
    dacă e USB, VID:PID / producător / produs / serial — urcând din interfaţa tty până la
    nodul USB care poartă `idVendor` (interfaţa are `:1.0`, device-ul e părintele)."""
    m = {"driver": "", "vid": "", "pid": "", "vendor": "", "product": "", "serial": ""}
    base = "/sys/class/tty/%s" % name
    try:
        m["driver"] = os.path.basename(os.readlink(base + "/device/driver"))
    except OSError:
        pass
    d = os.path.realpath(base + "/device")
    for _ in range(6):
        if os.path.exists(os.path.join(d, "idVendor")):
            m["vid"] = _diag_read(os.path.join(d, "idVendor"))
            m["pid"] = _diag_read(os.path.join(d, "idProduct"))
            m["vendor"] = _diag_read(os.path.join(d, "manufacturer"))
            m["product"] = _diag_read(os.path.join(d, "product"))
            m["serial"] = _diag_read(os.path.join(d, "serial"))
            break
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent
    return m


def _serial_busy_map():
    """{/dev/tty*: 'comm[pid]'} — porturi ţinute deschise de vreun proces (scan /proc/*/fd).
    Include şi sesiunile seriale WebTerm în curs (util: „e deja folosit de X")."""
    busy = {}
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return busy
    for pid in pids:
        fddir = "/proc/%s/fd" % pid
        try:
            fds = os.listdir(fddir)
        except OSError:
            continue                                   # proces dispărut / fără drept
        for fd in fds:
            try:
                tgt = os.readlink(os.path.join(fddir, fd))
            except OSError:
                continue
            if tgt.startswith("/dev/tty") and tgt not in busy:
                busy[tgt] = "%s[%s]" % (_diag_read("/proc/%s/comm" % pid) or "?", pid)
    return busy


def send_magic_packet(mac, broadcast="255.255.255.255", port=9):
    """Trimite un magic packet Wake-on-LAN către `mac` pe adresa de broadcast dată.

    Magic packet = 6 octeţi 0xFF + MAC-ul repetat de 16 ori (102 octeţi), pe UDP broadcast.
    Nimic privilegiat: un socket UDP obişnuit cu SO_BROADCAST. `mac` acceptă separatori `:` `-`
    sau fără. Întoarce forma normalizată a MAC-ului la succes."""
    raw = "".join(c for c in mac if c in "0123456789abcdefABCDEF")
    if len(raw) != 12:
        raise ValueError("invalid MAC (need 12 hex digits)")
    # broadcast trebuie să fie un LITERAL IPv4: un hostname ar face aici un getaddrinfo blocant —
    # iar handler-ul de control rulează pe thread-ul reader, deci un resolver lent ar îngheţa
    # toate sesiunile. Portul în afara 0..65535 dădea OverflowError (nescăpat de except-ul de
    # ValueError/OSError). Ambele devin ValueError → err("wake_error"), nu "internal". (v51)
    try:
        socket.inet_aton(broadcast)
    except (OSError, TypeError):
        raise ValueError("broadcast must be an IPv4 literal")
    port = int(port)
    if not 0 <= port <= 65535:
        raise ValueError("invalid port")
    mac_bytes = bytes.fromhex(raw)
    packet = b"\xff" * 6 + mac_bytes * 16
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.sendto(packet, (broadcast, int(port)))
    finally:
        s.close()
    return ":".join(raw[i:i + 2].upper() for i in range(0, 12, 2))


def serial_ports():
    """Enumeră porturile seriale reale (ttyUSB/ttyACM/ttyAMA + ttyS* cu hardware) cu
    metadate bogate: nume stabile (by-id), cale fizică USB (by-path), VID:PID, serial USB,
    producător/produs, driver, tip UART şi dacă portul e ţinut deschis de un proces."""
    def _links(pat):
        m = {}
        for link in sorted(glob.glob(pat)):
            try:
                m[os.path.realpath(link)] = link
            except OSError:
                pass
        return m
    byid = _links("/dev/serial/by-id/*")
    bypath = _links("/dev/serial/by-path/*")
    busy = _serial_busy_map()
    out = {}
    try:
        names = sorted(os.listdir("/sys/class/tty"))
    except OSError:
        names = []
    for name in names:
        if not os.path.exists("/sys/class/tty/%s/device" % name):
            continue                                   # port fantomă
        dev = "/dev/" + name
        if not os.path.exists(dev):
            continue
        uart = None
        if name.startswith(("ttyUSB", "ttyACM", "ttyAMA")) or dev in byid:
            pass                                       # USB/embedded/by-id: real
        elif name.startswith("ttyS"):
            t = _serial_uart_type(dev)
            if not t:                                  # 0/None = fantomă serial8250
                continue
            uart = _UART_TYPES.get(t, "tip %d" % t)
        else:
            continue
        meta = _serial_meta(name)
        label = (meta["product"]
                 or (os.path.basename(byid[dev]) if dev in byid else "")
                 or (("UART %s" % uart) if uart else name))
        out[dev] = {
            "device": dev,
            "by_id": byid.get(dev),
            "by_path": bypath.get(dev),
            "vid": meta["vid"], "pid": meta["pid"],
            "vendor": meta["vendor"], "product": meta["product"],
            "serial": meta["serial"], "driver": meta["driver"],
            "uart": uart,
            "busy": busy.get(dev, ""),
            "desc": label,                             # etichetă prietenoasă (back-compat)
        }
    return sorted(out.values(), key=lambda p: p["device"])


def _configure_serial(fd, baud, bits, parity, stop, flow):
    """Configurează termios pentru o consolă serială (raw mode + baud/paritate/...)."""
    baud_const = getattr(termios, "B%d" % int(baud), None)
    if baud_const is None:
        raise ValueError("baud nesuportat: %s" % baud)
    a = termios.tcgetattr(fd)          # [iflag, oflag, cflag, lflag, ispeed, ospeed, cc]
    a[0] &= ~(termios.IGNBRK | termios.BRKINT | termios.PARMRK | termios.ISTRIP
             | termios.INLCR | termios.IGNCR | termios.ICRNL | termios.IXON)
    a[1] &= ~termios.OPOST
    a[3] &= ~(termios.ECHO | termios.ECHONL | termios.ICANON | termios.ISIG | termios.IEXTEN)
    a[2] &= ~(termios.CSIZE | termios.PARENB | termios.PARODD | termios.CSTOPB | termios.CRTSCTS)
    a[2] |= termios.CLOCAL | termios.CREAD             # ignoră liniile de modem, activează RX
    a[2] |= {5: termios.CS5, 6: termios.CS6, 7: termios.CS7, 8: termios.CS8}.get(int(bits), termios.CS8)
    if parity == "even":
        a[2] |= termios.PARENB
    elif parity == "odd":
        a[2] |= termios.PARENB | termios.PARODD
    if int(stop) == 2:
        a[2] |= termios.CSTOPB
    if flow == "rtscts":
        a[2] |= termios.CRTSCTS
    elif flow == "xonxoff":
        a[0] |= termios.IXON | termios.IXOFF
    a[4] = baud_const
    a[5] = baud_const
    termios.tcsetattr(fd, termios.TCSANOW, a)


# ---------------------------------------------------------------------------
# Citire de fişiere: tipul se verifică pe FD, nu pe nume (audit 2026-10)
# ---------------------------------------------------------------------------

def _open_regular(path):
    """Deschide `path` pentru citire DOAR dacă e un fişier obişnuit — verificat cu `fstat` pe
    fd-ul deschis, nu cu `stat` pe nume. Între un `stat` şi `open` un proces local poate
    înlocui ţinta (symlink → FIFO fără scriitor): `open(O_RDONLY)` pe FIFO BLOCHEAZĂ până
    apare un scriitor — pe thread-ul buclei, adică toate sesiunile îngheaţă şi watchdog-ul
    omoară agentul. `O_NONBLOCK` face ca open-ul pe FIFO să se întoarcă imediat, iar `fstat`
    îl respinge; pe un fişier obişnuit flagul nu are efect. v65: îl LĂSĂM pus — unele fişiere din
    procfs (`/proc/kmsg`) sunt „obişnuite" pentru fstat, dar citirea lor blochează; cu flagul,
    citirea se întoarce imediat cu eroare în loc să îngheţe bucla.
    Symlink-urile se urmează ca până acum (editorul deschide `~/bin/x → /opt/…`), dar numai
    dacă ţinta e un fişier obişnuit. Întoarce (fd, stat); ridică OSError (EINVAL la tip greşit)."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY | getattr(os, "O_CLOEXEC", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "not a regular file (directory/device/socket/FIFO)")
    except BaseException:
        os.close(fd)
        raise
    return fd, st


def _fs_read_chunk(path, offset):
    """Un chunk de FS_CHUNK octeţi de la `offset`, ca dict de răspuns pentru `fs_read`."""
    fd, st = _open_regular(path)
    with os.fdopen(fd, "rb") as f:
        f.seek(offset)
        chunk = f.read(FS_CHUNK)
        if chunk is None:                       # v65: citire care ar bloca (fd neblocant)
            raise OSError(errno.EAGAIN, "reading this file would block")
    return {"path": path, "offset": offset, "size": st.st_size, "mtime": int(st.st_mtime),
            "eof": offset + len(chunk) >= st.st_size,
            "data_b64": base64.b64encode(chunk).decode()}


def _fs_crc32(path):
    """CRC-32 IEEE streaming peste tot fişierul (== `zlib.crc32`, == implementarea din browser).
    De rulat pe un THREAD worker: e legat de disc (un temp de 20 GB abia scris = ~100 s)."""
    fd, _ = _open_regular(path)
    crc = 0
    with os.fdopen(fd, "rb", buffering=0) as f:
        while True:
            b = f.read(1 << 20)
            if b is None:                       # v65: fd neblocant; nu e sfârşit de fişier
                raise OSError(errno.EAGAIN, "reading this file would block")
            if not b:
                break
            crc = zlib.crc32(b, crc)
    return crc & 0xffffffff


# ---------------------------------------------------------------------------
# Căi fixate pentru operaţiile care MODIFICĂ (agent v65)
# ---------------------------------------------------------------------------
# Până la v64 fiecare op rezolva calea ca text. `O_NOFOLLOW` şi verificările de inode apără doar
# ULTIMA componentă: un utilizator local care deţine un director de pe drum îl putea înlocui cu un
# symlink între două clicuri ale operatorului, iar ştergerea / încărcarea / chmod-ul unui agent
# root ateriza în directorul spre care arăta link-ul (verificarea de securitate din 2026-12-16:
# `/etc/shadow` suprascris, un director al lui root şters, conţinut ales de atacator scris de
# editor într-un fişier al lui root).
#
# Acum părintele se rezolvă componentă cu componentă, prin descriptori (`openat` cu O_NOFOLLOW),
# iar operaţia se face faţă de descriptorul obţinut (`/proc/self/fd/N/<nume>`): o înlocuire făcută
# după rezolvare nu mai schimbă nimic. Symlink-urile de pe drum se urmează în continuare
# (`/var/run`, `~/current → releases/5`), cu o regulă: un link care NU e al lui root sau al
# utilizatorului agentului e urmat doar dacă directorul în care ajungem e al proprietarului
# link-ului. Cine îl trimite pe operator într-un loc pe care oricum îl deţine nu câştigă nimic;
# cine îl trimite în altă parte e refuzat. Citirile (listare, descărcare) nu trec pe aici:
# conţinutul ajunge la operator, care are oricum acele drepturi.
_DIR_FLAGS = (os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
              | (getattr(os, "O_PATH", 0) or os.O_RDONLY))
_PROC_FD = os.path.isdir("/proc/self/fd")
_SYMLINK_HOPS = 40
_FOREIGN_LINK = ("the path goes through a symbolic link owned by another user and leaves that "
                 "user's folders (not followed)")
_SHARED_DIR_LINK = ("the path goes through a symbolic link in a folder that other users can "
                    "write to (not followed)")
# temp-ul de upload al gateway-ului: `<ţintă>.wtpart.<16–64 hex>`
UPLOAD_TEMP_RE = re.compile(r"\.wtpart\.[0-9a-f]{16,64}\Z")


def _read_umask():
    m = os.umask(0o022)
    os.umask(m)
    return m


# citit o singură dată, la pornire: `os.umask` e al întregului proces, iar agentul are fire
_UMASK = _read_umask()


def _read_link_at(dfd, comp):
    """(stat, ţintă) ale symlink-ului `comp` din directorul `dfd`, citite de pe ACELAŞI obiect.
    `lstat` urmat de `readlink` pe nume sunt două rezolvări: cine poate redenumi în acel director
    schimba link-ul între ele (proprietarul citit de la un link de încredere, ţinta de la al lui).
    Cu O_PATH deschidem link-ul o dată şi luăm ambele de pe descriptor. Unde asta nu merge (alt
    sistem, nucleu dinainte de 3.6): citim de două ori şi cerem acelaşi inode, acelaşi proprietar
    şi aceeaşi schimbare (ctime), altfel refuzăm.
    Ridică OSError(ENOTDIR) dacă nu e symlink."""
    o_path = getattr(os, "O_PATH", 0)
    if o_path:
        lfd = -1
        try:
            lfd = os.open(comp, o_path | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), dir_fd=dfd)
        except OSError as e:
            if e.errno != errno.ELOOP:          # nucleu care ignoră O_PATH: open pe link dă ELOOP
                raise
        if lfd >= 0:
            try:
                try:
                    st = os.fstat(lfd)
                except OSError:
                    st = None                   # nuclee 2.6.39–3.5: fstat pe O_PATH dă EBADF
                if st is not None:
                    if not stat.S_ISLNK(st.st_mode):
                        raise OSError(errno.ENOTDIR, "not a directory")
                    try:
                        return st, os.readlink("", dir_fd=lfd)
                    except OSError as e:
                        if e.errno not in (errno.ENOENT, errno.EINVAL, errno.EBADF):
                            raise
            finally:
                os.close(lfd)
    st = os.lstat(comp, dir_fd=dfd)
    if not stat.S_ISLNK(st.st_mode):
        raise OSError(errno.ENOTDIR, "not a directory")
    target = os.readlink(comp, dir_fd=dfd)
    st2 = os.lstat(comp, dir_fd=dfd)
    if ((st.st_dev, st.st_ino, st.st_uid, st.st_ctime_ns)
            != (st2.st_dev, st2.st_ino, st2.st_uid, st2.st_ctime_ns)):
        raise OSError(errno.EACCES, _FOREIGN_LINK)
    # în aceeaşi bătaie de ceas, o mutare dus-întors lasă ctime neschimbat: pe această cale de
    # rezervă nu urmăm un link schimbat (mutat, creat) în ultimele secunde
    if abs(time.time() - st.st_ctime) < 3:
        raise OSError(errno.EACCES, _FOREIGN_LINK)
    return st, target


_PRIVATE_GROUP_CACHE = {}            # gid → (până când, e grup privat?)


def _is_private_group(uid, gid):
    """E `gid` grupul PRIVAT al utilizatorului `uid` (doar el e în el)? Convenţia Debian/Ubuntu/RHEL:
    grupul poartă numele utilizatorului, e grupul lui primar şi nu are alţi membri. Membrii
    PRIMARI nu apar în `gr_mem`; un grup primar comun (`users`, `staff`, „domain users") se
    recunoaşte după nume, care nu e al utilizatorului. Nu parcurgem passwd (`getpwall` trece prin
    NSS pe firul buclei şi oricum nu vede conturile de director neenumerate): rămâne nevăzut doar
    un cont al cărui grup primar e grupul privat al ALTUI utilizator. Se ţine 10 minute."""
    now = time.time()
    hit = _PRIVATE_GROUP_CACHE.get(gid)
    if hit is not None and hit[0] > now and hit[1][0] == uid:
        return hit[1][1]
    try:
        import grp
        owner = pwd.getpwuid(uid)
        group = grp.getgrgid(gid)
        private = (owner.pw_gid == gid and group.gr_name == owner.pw_name
                   and not [m for m in group.gr_mem if m != owner.pw_name])
    except (KeyError, ImportError, OSError):
        private = False                         # nu ştim cine e în grup → mai strict
    if len(_PRIVATE_GROUP_CACHE) > 256:
        _PRIVATE_GROUP_CACHE.clear()
    _PRIVATE_GROUP_CACHE[gid] = (now + 600, (uid, private))
    return private


def _others_can_rename_in(dst, dfd=-1):
    """Pot şi ALŢI utilizatori decât proprietarul să mute intrări în directorul cu stat-ul `dst`?
    Sticky (ca /tmp): nu, acolo doar proprietarul unei intrări o mută. Scriibil de oricine: da.
    Scriibil de grup: da, în afară de grupul privat al proprietarului fără ACL (umask 002 face
    directoarele 0775 cu el). Cu ACL, biţii de grup sunt masca: nu mai spun cine poate scrie."""
    if dst.st_mode & stat.S_ISVTX:
        return False
    if dst.st_mode & 0o002:
        return True
    if not dst.st_mode & 0o020:
        return False
    if not _is_private_group(dst.st_uid, dst.st_gid):
        return True
    if dfd >= 0 and _PROC_FD and hasattr(os, "getxattr"):
        try:
            os.getxattr("/proc/self/fd/%d" % dfd, "system.posix_acl_access")
            return True                         # are ACL: nu ştim cui dă drept de scriere
        except OSError as e:
            if e.errno not in (errno.ENODATA, getattr(errno, "ENOTSUP", errno.ENODATA),
                               getattr(errno, "EOPNOTSUPP", errno.ENODATA)):
                return True
    return False


def _give_new_dir(dfd, comp, uid, me):
    """Directorul abia creat de agentul ROOT într-un director al lui `uid` trece la `uid`. Fără asta, următorul nivel al unui `mkdir -p` sau încărcarea în folderul nou ar fi
    refuzate (directorul ar fi al lui root, nu al lui U).
    Numele poate fi schimbat de U între `mkdir` şi deschidere, deci schimbăm proprietarul doar pe
    descriptor şi doar dacă e un director GOL al agentului: un director gol al lui root, aflat în
    directorul lui, U îl poate oricum şterge şi reface ca al lui — nu câştigă nimic."""
    if me != 0:
        return                                  # un agent neprivilegiat nu poate da fişiere altcuiva
    try:
        cfd = os.open(comp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                      dir_fd=dfd)
    except OSError:
        return
    try:
        st = os.fstat(cfd)
        if st.st_uid == me and not os.listdir(cfd):
            # grupul pe care l-ar fi dat propriul `mkdir` al lui U: al părintelui dacă acela e
            # setgid, altfel grupul primar al lui U
            parent = os.fstat(dfd)
            gid = parent.st_gid
            if not parent.st_mode & stat.S_ISGID:
                try:
                    gid = pwd.getpwuid(uid).pw_gid
                except KeyError:
                    gid = parent.st_gid
            os.fchown(cfd, uid, gid)
    except OSError:
        pass
    finally:
        os.close(cfd)


def _pin_parent(path, create=False):
    """Părintele lui `path` (cale absolută), rezolvat prin descriptori. → (fd, nume final, U), unde
    U e utilizatorul care controlează un link de pe drum (None dacă nu e niciunul).
    `create`: componentele care lipsesc se creează (0755), pentru `fs_mkdir` cu `parents`.
    Ridică OSError; EACCES cu `_FOREIGN_LINK` când drumul trece printr-un link străin.

    Cine „controlează" un symlink: proprietarul lui, iar dacă acela e de încredere (root sau
    utilizatorul agentului), proprietarul DIRECTORULUI în care stă — cine deţine directorul poate
    muta acolo un link al lui root făcut pentru alt loc, deci îi alege ţinta. Un link de încredere
    într-un director de încredere e urmat fără condiţii, dacă directorul nu e deschis la scriere
    altora (sau e sticky, ca /tmp, unde doar proprietarul îşi mută intrările).

    După un link controlat de un utilizator U, operaţia e admisă doar într-un director AL lui U
    (`anchored` = directorul în care suntem acum e al lui U). Un subdirector al lui root aflat
    într-un director al lui U NU se admite: U nu-l poate muta în alt loc (nucleul refuză mutarea
    unui director străin sub alt părinte), deci prin link ar ajunge unde prin redenumire nu poate.
    Ca încărcarea unui folder printr-un asemenea link să meargă (`current -> releases/5` al unui
    utilizator de serviciu), directoarele pe care agentul root le CREEAZĂ acolo trec la U."""
    parts = [c for c in path.split("/") if c and c != "."]
    if not parts or parts[-1] == "..":
        raise OSError(errno.EINVAL, "refusing to operate on this path")
    name = parts.pop()
    todo = list(reversed(parts))
    me = os.geteuid()
    trusted = (0, me)
    foreign = None              # U: utilizatorul care controlează un link de pe drum
    anchored = False            # suntem pe teritoriul lui U
    hops = made = 0
    fd = os.open("/", _DIR_FLAGS)
    try:
        while todo:
            comp = todo.pop()
            try:
                nfd = os.open(comp, _DIR_FLAGS, dir_fd=fd)
            except OSError as e:
                if e.errno == errno.ENOENT and create and made < 64:
                    # crearea e deja o modificare: după un link străin, doar într-un director al lui U
                    if foreign is not None and (not anchored or me != 0):
                        # (un agent neprivilegiat nu poate preda directorul creat, deci nivelul
                        # următor ar fi oricum refuzat: nu lăsăm în urmă un director gol)
                        raise OSError(errno.EACCES, _FOREIGN_LINK)
                    made += 1
                    try:
                        os.mkdir(comp, 0o755, dir_fd=fd)
                    except FileExistsError:
                        pass
                    else:
                        if foreign is not None:
                            _give_new_dir(fd, comp, foreign, me)
                    todo.append(comp)
                    continue
                if e.errno not in (errno.ENOTDIR, errno.ELOOP):
                    raise
                st, target = _read_link_at(fd, comp)
                hops += 1
                if hops > _SYMLINK_HOPS:
                    raise OSError(errno.ELOOP, "too many symbolic links")
                dst = os.fstat(fd)
                who = None
                if st.st_uid not in trusted:
                    who = st.st_uid
                    if dst.st_uid not in trusted and dst.st_uid != who:
                        # link-ul unui utilizator, aflat în directorul ALTUIA: al doilea îi alege
                        # numele şi locul, primul ţinta — niciunul nu răspunde singur de el
                        raise OSError(errno.EACCES, _FOREIGN_LINK)
                elif dst.st_uid not in trusted:
                    who = dst.st_uid
                elif _others_can_rename_in(dst, fd):
                    # director de încredere, dar în care şi alţii pot muta intrări: nu ştim cine
                    # a pus link-ul aici
                    raise OSError(errno.EACCES, _SHARED_DIR_LINK)
                if who is not None:
                    if foreign is not None and foreign != who:
                        raise OSError(errno.EACCES, _FOREIGN_LINK)
                    foreign = who
                if target.startswith("/"):
                    os.close(fd)
                    fd = -1
                    fd = os.open("/", _DIR_FLAGS)
                    anchored = False
                elif foreign is not None:
                    # ţintă relativă: pornim din directorul link-ului
                    anchored = dst.st_uid == foreign
                todo.extend(reversed([c for c in target.split("/") if c and c != "."]))
                continue
            os.close(fd)
            fd = nfd
            if foreign is not None:
                anchored = comp != ".." and os.fstat(fd).st_uid == foreign
        if foreign is not None and not anchored:
            raise OSError(errno.EACCES, _FOREIGN_LINK)
        return fd, name, foreign
    except BaseException:
        if fd >= 0:
            os.close(fd)
        raise


class _Pinned(object):
    """`with _Pinned(cale) as p:` → `p.path` e calea de folosit în apelurile de sistem: numele
    final, faţă de descriptorul părintelui fixat. Fără /proc (alt sistem decât Linux) rămâne
    calea-text, după aceeaşi validare a drumului (apărare parţială: fără fixare)."""

    def __init__(self, path, create=False):
        self.fd, self.name, self.foreign = _pin_parent(path, create)
        self.path = ("/proc/self/fd/%d/%s" % (self.fd, self.name)) if _PROC_FD else path

    def close(self):
        if self.fd >= 0:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = -1

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


def _open_upload(path, first):
    """fd de scriere (append) pentru un bloc de upload. v65:
      · părintele e fixat (`_Pinned`), ultima componentă nu urmează symlink-uri;
      · O_NONBLOCK + fstat: doar fişier obişnuit. Un FIFO pus în locul temp-ului bloca open-ul pe
        firul buclei, adică toate sesiunile hostului, până repornea watchdog-ul agentul;
      · temp-ul de upload (`.wtpart.<hex>`) se creează 0600 (până la v64: 0644, citibil de oricine
        putea lista directorul cât dura încărcarea), trebuie să fie al utilizatorului agentului şi
        să nu aibă alte hardlinkuri (un link spre fişierul altcuiva pus la numele temp-ului primea
        blocurile, iar reluarea primului bloc îl golea);
      · golirea de la primul bloc se face DUPĂ aceste verificări (ftruncate), nu cu O_TRUNC."""
    private = bool(UPLOAD_TEMP_RE.search(path))
    flags = (os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
             | getattr(os, "O_CLOEXEC", 0))
    with _Pinned(path) as pin:
        fd = os.open(pin.path, flags | (os.O_CREAT if first else 0), 0o600 if private else 0o644)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "not a regular file (directory/device/socket/FIFO)")
        if private:
            if st.st_uid != os.geteuid():
                raise OSError(errno.EPERM, "the upload's temporary file belongs to another user")
            if st.st_nlink != 1:
                raise OSError(errno.EPERM, "the upload's temporary file has other hard links")
        if first:
            os.ftruncate(fd, 0)
    except BaseException:
        os.close(fd)
        raise
    return fd


# ---------------------------------------------------------------------------
# fs_chmod (agent v58): biţii de permisiune pentru copierea host → host a folderelor
# ---------------------------------------------------------------------------
# Copierea pe server (gateway/app/fscopy.py) scrie fişierele prin maşinăria de upload, deci pe
# destinaţie aterizează cu 0644 — un `deploy.sh` copiat nu mai e executabil, o cheie 0600 devine
# citibilă de alţii. Op-ul aplică modul sursei DUPĂ commit. Reguli stricte:
#  · doar biţii 0o777: setuid/setgid/sticky NU se copiază niciodată (un fişier setuid al altui
#    host n-are ce căuta setuid aici), indiferent ce cere gateway-ul;
#  · doar fişier obişnuit sau director; un symlink NU se urmează (ar schimba modul ŢINTEI, care
#    poate fi oriunde): lstat refuză link-ul, iar fd-ul se deschide cu O_NOFOLLOW şi se verifică
#    pe fstat că e ACELAŞI inode (dev, ino) — o înlocuire între lstat şi open e prinsă;
#  · chmod-ul se face pe fd, nu pe nume. Cu O_PATH (Linux) fd-ul nu cere drept de citire şi nu
#    „deschide" nimic (un device n-are efecte), iar chmod pe /proc/self/fd/N atinge exact inode-ul
#    fd-ului (aşa face şi glibc pentru fchmodat). Fără O_PATH / fără /proc: O_RDONLY|O_NONBLOCK +
#    fchmod (cere drept de citire — fişierele copiate sunt oricum 0644 până la chmod).
# Ca toate op-urile fs, calea e a userului agentului (expanduser + abspath): agentul rulează CA el,
# deci sistemul de operare decide ce poate schimba — nu există altă „rădăcină" de impus aici.
CHMOD_MASK = 0o777


def _fs_chmod(path, mode):
    """Aplică `mode & 0o777` pe `path` (fişier obişnuit sau director, fără symlink-uri). Întoarce
    modul aplicat; ridică OSError (ELOOP pe symlink, EINVAL pe tip greşit / inode schimbat)."""
    mode &= CHMOD_MASK
    st0 = os.lstat(path)
    if stat.S_ISLNK(st0.st_mode):
        raise OSError(errno.ELOOP, "is a symbolic link (not followed)")
    if not (stat.S_ISREG(st0.st_mode) or stat.S_ISDIR(st0.st_mode)):
        raise OSError(errno.EINVAL, "not a regular file or directory")
    o_path = getattr(os, "O_PATH", 0) if os.path.isdir("/proc/self/fd") else 0
    cloexec = getattr(os, "O_CLOEXEC", 0)
    if o_path:
        fd = os.open(path, o_path | os.O_NOFOLLOW | cloexec)
    else:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY | os.O_NOFOLLOW | cloexec)
    try:
        st = os.fstat(fd)
        if ((st.st_dev, st.st_ino) != (st0.st_dev, st0.st_ino)
                or not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode))):
            raise OSError(errno.EINVAL, "the path changed during chmod")
        if stat.S_ISREG(st.st_mode) and st.st_nlink != 1:
            # v65: un hardlink spre fişierul altcuiva, pus la această cale, i-ar schimba modul
            raise OSError(errno.EPERM, "the file has other hard links")
        if o_path:
            os.chmod("/proc/self/fd/%d" % fd, mode)
        else:
            os.fchmod(fd, mode)
        return stat.S_IMODE(os.fstat(fd).st_mode) & CHMOD_MASK
    finally:
        os.close(fd)


# ---------------------------------------------------------------------------
# Serial: allowlist de device-uri (audit 2026-10)
# ---------------------------------------------------------------------------
# `serial_open` accepta ORICE tty din /dev — şi `/dev/pts/N` al altei sesiuni, şi `/dev/tty1`
# sau `/dev/console` (ca root): le rescria termios-ul în raw şi le citea octeţii în paralel cu
# procesul legitim. Un device tastat greşit strica consola fizică a hostului până la reset.
# Acceptăm doar ce poate fi un port serial: numele de driver cunoscute, link-urile stabile din
# /dev/serial/by-id|by-path (rezolvate), şi orice ţintă a unui asemenea link (driver exotic —
# ttyXRUSB/ttyMXUSB — pe care `serial_ports()` îl listează tot prin by-id, deci UI-ul îl oferă).
# Ţinta reală trebuie să arate ca `/dev/tty<litere><cifre>` — exclude `/dev/tty`, `/dev/tty1`,
# `/dev/pts/0`, `/dev/console` — iar după open cerem şi dispozitiv-caracter (fstat) şi isatty.
_SERIAL_DIRECT = re.compile(r"^/dev/(ttyUSB|ttyACM|ttyS|ttyAMA|ttyXRUSB)[0-9]+$")
_SERIAL_BYLINK = re.compile(r"^/dev/serial/by-(id|path)/[^/]+$")
_SERIAL_TARGET = re.compile(r"^/dev/tty[A-Za-z]+[0-9]+$")


def _serial_link_targets():
    """Ţintele reale ale link-urilor din /dev/serial/by-id şi by-path (set de căi)."""
    out = set()
    for pat in ("/dev/serial/by-id/*", "/dev/serial/by-path/*"):
        for link in glob.glob(pat):
            try:
                out.add(os.path.realpath(link))
            except OSError:
                pass
    return out


def serial_device_allowed(device, link_targets=None):
    """Calea NORMALIZATĂ a device-ului dacă e un port serial acceptabil, altfel None.
    `link_targets` e injectabil pentru teste (altfel se citeşte /dev/serial)."""
    if not isinstance(device, str) or "\x00" in device or not device.startswith("/dev/"):
        return None
    dev = os.path.normpath(device)
    if not dev.startswith("/dev/"):
        return None
    if _SERIAL_BYLINK.match(dev):
        pass                                       # link stabil: validăm ţinta mai jos
    elif not _SERIAL_DIRECT.match(dev):
        targets = _serial_link_targets() if link_targets is None else link_targets
        if dev not in targets:
            return None
    try:
        real = os.path.realpath(dev)
    except OSError:
        return None
    if not _SERIAL_TARGET.match(real):
        return None
    return dev


# ---------------------------------------------------------------------------
# Forward: politica de adrese (v62, audit 3.9.1 H1)
# ---------------------------------------------------------------------------
# Portul lui `gateway/app/netnames.py` (`target_refused(direct=False)`, `classify_ip`), Python 3.6,
# doar stdlib. De ce aici: gateway-ul vede doar NUMELE unei ţinte de forward; agentul îl rezolvă în
# reţeaua lui, unde un nume obişnuit poate indica serviciul de metadate al cloud-ului. Verificarea
# trebuie să stea unde se face rezolvarea şi conectarea. Vectorii de test sunt COMUNI cu gateway-ul
# (tests/fixtures/netnames/vectors.json), ca cele două clasificatoare să nu se depărteze.
# Loopback şi plajele private rămân PERMISE (un forward spre 127.0.0.1:3000 e cazul normal).
NET_METADATA_NAMES = frozenset({"169.254.169.254", "metadata.google.internal", "metadata", "fd00:ec2::254",
                                "metadata.azure.com", "instance-data", "instance-data.ec2.internal",
                                "100.100.100.200"})
_NET_METADATA_IPS = frozenset(ipaddress.ip_address(x) for x in
                              ("169.254.169.254", "fd00:ec2::254", "100.100.100.200"))
_NET_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_NET_NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")
_NET_SIIT = ipaddress.ip_network("::ffff:0:0:0/96")
_NET_THIS = ipaddress.ip_network("0.0.0.0/8")
_NET_BROADCAST = ipaddress.ip_address("255.255.255.255")
_NET_ALWAYS = ("broadcast", "link_local", "metadata", "unspecified", "multicast")
_NET_DOTTED = re.compile(r"[0-9]+(?:\.[0-9]+){3}\Z")


def _net_embedded(ip):
    """Adresa + IPv4-ul ascuns în ea (mapped, 6to4, NAT64 /96 şi /48, SIIT, Teredo, IPv4-compatible).
    Aceleaşi reguli ca `netnames._embedded` — inclusiv ambele aşezări NAT64 local-use."""
    out = [ip]
    if ip.version == 6:
        if ip.ipv4_mapped:
            out.append(ip.ipv4_mapped)
        if ip.sixtofour:
            out.append(ip.sixtofour)
        if ip.teredo:
            out.extend(ip.teredo)
        if ip in _NET_NAT64 or ip in _NET_SIIT:
            out.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
        if ip in _NET_NAT64_LOCAL:
            n = int(ip)
            mid = (n >> 32) & ((1 << 48) - 1)
            suffix48 = n & ((1 << 40) - 1)
            if mid == 0 or suffix48 != 0:
                out.append(ipaddress.IPv4Address(n & 0xFFFFFFFF))
            if mid != 0:
                out.append(ipaddress.IPv4Address((((n >> 64) & 0xFFFF) << 16) | ((n >> 40) & 0xFFFF)))
        if int(ip) >> 32 == 0 and int(ip) > 1:           # ::a.b.c.d (IPv4-compatible)
            out.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    return out


def net_classify_ip(ip):
    """'' = adresă obişnuită; altfel clasa (cea mai strictă dintre toate citirile adresei)."""
    found = set()
    for c in _net_embedded(ip):
        if c == _NET_BROADCAST:
            found.add("broadcast")
        elif c.is_link_local:
            found.add("link_local")
        elif c in _NET_METADATA_IPS:
            found.add("metadata")
        elif c.is_unspecified or (c.version == 4 and c in _NET_THIS):
            found.add("unspecified")
        elif c.is_multicast:
            found.add("multicast")
        elif c.is_loopback:
            found.add("loopback")
    for cls in ("broadcast", "link_local", "metadata", "unspecified", "multicast", "loopback"):
        if cls in found:
            return cls
    return ""


def net_parse_ip(text):
    """(ip, necanonic) ca le înţelege getaddrinfo din glibc (şi formele inet_aton); (None, False) = nume."""
    h = text.strip().strip("[]")
    # review agent 62 (L7): forma IPv4 cu zero în faţă e necanonică, ca pe gateway. glibc (getaddrinfo /
    # inet_aton) o citeşte OCTAL, iar `ipaddress` a variat între versiuni (3.9.0-3.9.4 o citea zecimal,
    # altele o refuză sau o acceptă pentru octeţi 0-7); o decidem noi, la fel pe orice Python
    if _NET_DOTTED.match(h) and any(len(o) > 1 and o[0] == "0" for o in h.split(".")):
        try:
            return ipaddress.IPv4Address(socket.inet_aton(h)), True
        except (OSError, ValueError):
            return None, False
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


def net_target_refused(host):
    """'' = permis; altfel motivul (metadata, link_local, unspecified, multicast, broadcast, scoped,
    noncanonical). Ca `netnames.target_refused(host, direct=False)`: ţintele agentului pot fi loopback."""
    h = host.strip().lower().rstrip(".") if isinstance(host, str) else ""
    if not h:
        return ""
    if h.strip("[]") in NET_METADATA_NAMES:
        return "metadata"
    if "%" in h:
        return "scoped"
    ip, noncanonical = net_parse_ip(h)
    if ip is None:
        return ""
    if noncanonical:
        return "noncanonical"
    cls = net_classify_ip(ip)
    return cls if cls in _NET_ALWAYS else ""


def net_sockaddr_refused(sockaddr):
    """Clasa interzisă a unei adrese rezolvate (sockaddr din getaddrinfo), '' dacă e permisă. O adresă
    cu zonă (`fe80::1%eth0`) sau pe care n-o putem citi = refuz (fail closed)."""
    try:
        text = str(sockaddr[0])
        if "%" in text:
            return "scoped"
        if len(sockaddr) >= 4 and sockaddr[3]:
            return "scoped"                     # scope_id IPv6 nenul = adresă legată de o interfaţă
        cls = net_classify_ip(ipaddress.ip_address(text))
    except (ValueError, TypeError, IndexError):
        return "unreadable"
    return cls if cls in _NET_ALWAYS else ""


def net_check_infos(infos):
    """(adrese verificate, motiv): toate rezultatele getaddrinfo trec prin `net_sockaddr_refused`; UNA
    interzisă refuză tot (un nume care rezolvă şi la metadate nu e o ţintă, oricare ar fi ordinea)."""
    for info in infos:
        why = net_sockaddr_refused(info[4])
        if why:
            return [], why
    return list(infos), ""


# ---------------------------------------------------------------------------
# Forward: literal de adresă (fără DNS pe loop)
# ---------------------------------------------------------------------------

def _literal_addr(host, port):
    """(family, sockaddr) dacă `host` e un literal IPv4/IPv6; None dacă e un hostname.
    AI_NUMERICHOST garantează că NU se face nicio interogare DNS aici (apel pe loop)."""
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM, 0,
                                   socket.AI_NUMERICHOST)
    except (OSError, UnicodeError, ValueError):
        return None
    return (infos[0][0], infos[0][4]) if infos else None


def _pick_addr(infos):
    """Alege adresa de conectat dintr-un rezultat getaddrinfo: IPv4 înaintea IPv6. Ţintele de
    forward sunt aproape toate pe LAN-uri v4; fără Happy Eyeballs, un AAAA pe un host fără rută
    v6 ar da ENETUNREACH deşi A-ul ar fi mers. Întoarce (family, sockaddr) sau None."""
    infos = sorted(infos, key=lambda i: i[0] != socket.AF_INET)
    return (infos[0][0], infos[0][4]) if infos else None


# ---------------------------------------------------------------------------
# systemd: KillMode=process pe unit-ul instalatorului (audit 2026-10, H-08)
# ---------------------------------------------------------------------------
# Serverul `tmux -L webterm` e pornit de un copil al agentului, deci trăieşte în cgroup-ul
# unităţii `webterm-agent.service`. Cu KillMode implicit (control-group), la ORICE tranziţie de
# stop — `systemctl --user restart`, crash + Restart=always, omorâre de watchdog (WatchdogSec=45)
# — systemd omoară tot cgroup-ul, inclusiv serverul tmux: TOATE sesiunile hostului mor, cu
# procesele utilizatorului din ele. Exact invariantul pe care docs/design/ARCHITECTURE.md:49
# îl promite („a session survives the agent restarting") şi exact scenariul pentru care tmux a
# fost introdus. Invariantul ţinea doar pe cron (serverul e reparentat la init) şi la update prin
# execv (acelaşi PID, fără stop). Instalatorul nou scrie KillMode=process; pentru hosturile deja
# instalate agentul îşi repară singur unit-ul la pornire (şi înainte de re-exec), DOAR dacă e al
# instalatorului (ExecStart arată spre acest ptyd.py) şi DOAR dacă nu are deja un KillMode.
_UNIT_NAME = "webterm-agent.service"
_KILLMODE_BLOCK = (
    "# WebTerm agent: the tmux server that holds every session is started by the agent and so\n"
    "# lives in this unit's cgroup. With the default KillMode (control-group) any stop, restart\n"
    "# or watchdog kill of the agent would also kill tmux -- and every session with it.\n"
    "KillMode=process\n")


def _systemd_unit_candidates():
    """(cale_unit, e_user_scope) în ordinea în care le încercăm."""
    return [(os.path.join(os.path.expanduser("~"), ".config/systemd/user", _UNIT_NAME), True),
            (os.path.join("/etc/systemd/system", _UNIT_NAME), False)]


def patch_unit_killmode(unit_path, self_path):
    """Adaugă `KillMode=process` sub `[Service]` în unit-ul de la `unit_path`, dacă e al nostru.
    Întoarce: None = lipseşte sau NU e unit-ul instalatorului pentru acest agent (ExecStart nu
    arată spre `self_path`) → neatins; "ok" = are deja un KillMode (orice valoare — o alegere
    explicită a operatorului nu se suprascrie); "patched" = rescris (atomic, mod păstrat)."""
    try:
        with open(unit_path, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError:
        return None
    lines = text.split("\n")
    mine = False
    for ln in lines:
        s = ln.strip()
        if s.startswith("ExecStart="):
            try:
                real = os.path.realpath(self_path)
            except OSError:
                real = self_path
            if self_path in s or real in s:
                mine = True
    if not mine:
        return None
    section = None
    for ln in lines:
        s = ln.strip()
        if s.startswith("[") and s.endswith("]"):
            section = s
        elif section == "[Service]" and s.startswith("KillMode="):
            return "ok"
    out = []
    inserted = False
    for ln in lines:
        out.append(ln)
        if not inserted and ln.strip() == "[Service]":
            out.append(_KILLMODE_BLOCK.rstrip("\n"))
            inserted = True
    if not inserted:
        return None                 # fără secţiune [Service]: nu e un unit pe care-l înţelegem
    tmp = unit_path + ".tmp"
    try:
        mode = stat.S_IMODE(os.stat(unit_path).st_mode)
        with open(tmp, "w", encoding="utf-8") as f:
            f.write("\n".join(out))
        os.chmod(tmp, mode)
        os.replace(tmp, unit_path)
    except OSError as e:
        log("could not patch %s with KillMode=process: %s" % (unit_path, e))
        try:
            os.remove(tmp)
        except OSError:
            pass
        return None
    return "patched"


def ensure_systemd_killmode():
    """Self-heal (H-08): dacă rulăm sub systemd şi unit-ul instalatorului n-are KillMode, îl
    reparăm + `daemon-reload` (best-effort; NU restart — schimbarea se aplică la următorul stop,
    care fără ea ar fi omorât sesiunile). Detectăm systemd prin `INVOCATION_ID` (systemd ≥232
    îl setează oricărui serviciu) sau `NOTIFY_SOCKET` (setat când unit-ul are WatchdogSec, cum
    are al nostru); pornit de mână sau din cron, nu atingem nimic. Nu are voie să arunce."""
    if not (os.environ.get("INVOCATION_ID") or os.environ.get("NOTIFY_SOCKET")):
        return None
    try:
        for unit, user_scope in _systemd_unit_candidates():
            r = patch_unit_killmode(unit, SELF_PATH)
            if r is None:
                continue
            if r == "patched":
                log("systemd unit %s: added KillMode=process so the tmux server (and every "
                    "session) survives agent restarts; reloading units" % unit)
                try:
                    subprocess.run(["systemctl"] + (["--user"] if user_scope else [])
                                   + ["daemon-reload"], timeout=15,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                except (OSError, subprocess.SubprocessError) as e:
                    log("systemctl daemon-reload failed (unit is patched on disk): %s" % e)
            return r
    except Exception as e:          # noqa: BLE001 — self-heal-ul nu are voie să oprească pornirea
        log("KillMode self-heal skipped: %r" % e)
    return None


# ---------------------------------------------------------------------------
# Pornire la boot (v57): raportare structurată + comutare din UI
# ---------------------------------------------------------------------------
# Un agent pornit de mână (sau orfan după un `--reexec`) merge perfect până la primul reboot,
# după care hostul rămâne OFFLINE în WebTerm până intră cineva prin SSH şi îl porneşte — exact
# situaţia pe care produsul ar trebui s-o evite (găsită pe hostul de producţie, 2026-10-06).
# `_diag_supervision` intră în diagnostic (push la conectare + orar), deci UI-ul ştie pe fiecare
# host dacă agentul revine singur; op-ul `autostart` îl porneşte/opreşte fără SSH.
# NU înlocuieşte `_detect_supervision` (text liber pentru `info`, de care depinde print_info).

SUPERVISION_TIMEOUT = 5         # plafon per subproces (systemctl/crontab/loginctl) — diagnosticul
                                # rulează pe un worker, dar tot nu are voie să atârne
_CRON_MARK = "webterm/ptyd.py"  # aceleaşi repere ca la dezinstalare (_cron_remove_webterm)
_CRON_WATCHDOG_MARK = "webterm-watchdog"
_LINGER_DIR = "/var/lib/systemd/linger"


def _sup_run(argv, input_bytes=None):
    """(returncode, stdout, stderr) sau None dacă binarul lipseşte / a expirat. Mărginit în timp."""
    try:
        r = subprocess.run(argv, input=input_bytes, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=SUPERVISION_TIMEOUT)
    except (OSError, subprocess.SubprocessError):
        return None
    return (r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace"))


def _sup_user():
    try:
        return pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        return ""


def _user_unit_path():
    return os.path.join(os.path.expanduser("~"), ".config/systemd/user", _UNIT_NAME)


def _user_unit_link():
    """Symlink-ul pe care îl creează `systemctl --user enable` (WantedBy=default.target)."""
    return os.path.join(os.path.expanduser("~"), ".config/systemd/user/default.target.wants",
                        _UNIT_NAME)


def _systemctl_is_enabled(user_scope):
    """True/False după `systemctl [--user] is-enabled`, sau None când nu putem afla (systemctl
    lipsă, fără bus de user — tipic sub cron sau după un reexec orfan). Doar „enabled" contează:
    `enabled-runtime` stă în /run şi dispare exact la reboot-ul despre care întrebăm."""
    if not shutil.which("systemctl"):
        return None
    r = _sup_run(["systemctl"] + (["--user"] if user_scope else []) + ["is-enabled", _UNIT_NAME])
    if r is None:
        return None
    state = (r[1].strip().splitlines() or [""])[0].strip()
    if not state:
        return None                 # doar stderr („Failed to connect to bus") → necunoscut
    return state == "enabled"


def _crontab_read():
    """(citit, linii). `citit=False` = n-am putut citi crontab-ul → apelantul NU are voie să-l
    scrie (altfel ştergea tot ce avea omul acolo; vezi _uninstall_agent). „no crontab for X"
    (exit 1) e un crontab GOL, nu o eroare. None = `crontab` lipseşte de pe host."""
    r = _sup_run(["crontab", "-l"])
    if r is None:
        return None
    if r[0] == 0:
        return True, r[1].splitlines()
    if "no crontab" in r[2].lower():
        return True, []
    return False, []


def _crontab_write(lines):
    """Scrie crontab-ul; gol → `crontab -r`. True dacă a reuşit."""
    body = ("\n".join(lines) + "\n") if any(ln.strip() for ln in lines) else ""
    r = _sup_run(["crontab", "-"] if body else ["crontab", "-r"],
                 input_bytes=body.encode() if body else None)
    return r is not None and (r[0] == 0 or not body)


def _cron_starts_agent(line):
    """Linia porneşte agentul nostru: reperul instalatorului (`~/.webterm/ptyd.py`) sau calea
    REALĂ a acestui fişier (un agent rulat din altă parte — altfel liniile scrise de `autostart`
    n-ar mai fi recunoscute şi s-ar dubla la fiecare Enable)."""
    return _CRON_MARK in line or SELF_PATH in line


def _cron_is_ours(line):
    return _cron_starts_agent(line) or _CRON_WATCHDOG_MARK in line


def _cron_remove_webterm():
    """Scoate DOAR liniile noastre (@reboot + watchdog) din crontab. Întoarce None dacă e în
    regulă (inclusiv „nimic de scos" / crontab absent), altfel textul unui avertisment.
    Folosit şi de dezinstalare, şi de `autostart` cu enable=false."""
    rd = _crontab_read()
    if rd is None:
        return None                 # crontab poate lipsi — nu e o eroare
    readable, lines = rd
    if not readable:
        return "cron (nu am putut citi crontab-ul; liniile WebTerm au rămas)"
    kept = [ln for ln in lines if not _cron_is_ours(ln)]
    if len(kept) == len(lines):
        return None
    if not _crontab_write(kept):
        return "cron (scrierea crontab-ului a eşuat)"
    return None


def _cron_scan(lines):
    """(@reboot, watchdog) — doar linii active (nu comentate) care pornesc agentul nostru."""
    reboot = watchdog = False
    for ln in lines:
        s = ln.strip()
        if not s or s.startswith("#") or not _cron_starts_agent(s):
            continue
        if s.startswith("@reboot"):
            reboot = True
        else:
            watchdog = True
    return reboot, watchdog


def _diag_supervision():
    """Cum revine agentul după un reboot. Structurat, pentru UI:
      mode     — "systemd" | "cron" | "none"
      scope    — "user" | "system" (doar la systemd)
      linger   — /var/lib/systemd/linger/<user>: fără el, `systemd --user` porneşte serviciul
                 abia la PRIMUL login al userului, nu la boot
      watchdog — cron: linia de la fiecare minut care îl reporneşte dacă moare
      boot     — concluzia: porneşte singur la boot?
    Rapid şi mărginit (≤3 subprocese, fiecare cu SUPERVISION_TIMEOUT). Nu aruncă."""
    user = _sup_user()
    linger = bool(user) and os.path.exists(os.path.join(_LINGER_DIR, user))
    # systemd --user (ce scrie instalatorul, inclusiv pentru root)
    user_on = _systemctl_is_enabled(True)
    if user_on is None:             # fără bus: citim direct ce lasă `enable` pe disc
        user_on = os.path.lexists(_user_unit_link())
    # unit de sistem — doar pentru root (instalatorul nu-l scrie, dar un operator îl poate
    # muta acolo; ensure_systemd_killmode îl cunoaşte deja ca a doua variantă)
    system_on = False
    if os.getuid() == 0 and os.path.exists(os.path.join("/etc/systemd/system", _UNIT_NAME)):
        system_on = bool(_systemctl_is_enabled(False))
    rd = _crontab_read()
    reboot, watchdog = _cron_scan(rd[1]) if rd and rd[0] else (False, False)
    if system_on:
        mode, scope, boot = "systemd", "system", True
    elif user_on:
        mode, scope, boot = "systemd", "user", linger or reboot
    elif reboot or watchdog:
        mode, scope, boot = "cron", None, reboot
    else:
        mode, scope, boot = "none", None, False
    out = {"mode": mode, "linger": linger, "boot": bool(boot)}
    if scope:
        out["scope"] = scope
    if mode == "cron":
        out["watchdog"] = watchdog
    return out


# Unit-ul systemd --user al agentului. COPIE a celui din scriptul de instalare (gateway/app/api.py,
# `install_script`, heredoc-ul `cat > …/webterm-agent.service <<UNIT`) — ţine-le SEMANTIC în
# sincron: o schimbare acolo (KillMode, WatchdogSec, Restart) se face şi aici. Diferenţă voită:
# hardening-ul opt-in (WEBTERM_AGENT_HARDENED) e o decizie de la instalare pe care agentul n-o
# cunoaşte, de aceea un unit EXISTENT nu se rescrie niciodată (ar pierde NoNewPrivileges).
_UNIT_TEMPLATE = """\
[Unit]
Description=WebTerm agent (ptyd)
After=network-online.target

[Service]
Type=simple
ExecStart=%(py)s %(agent)s run
Restart=always
RestartSec=3
# KillMode=process: the tmux server that HOLDS the sessions is started by a child of the agent,
# so it lives in this unit's cgroup. The default (control-group) would kill it on every
# stop/restart/watchdog kill of the agent — i.e. every session on the host would die on an
# agent crash or a `systemctl --user restart`. With `process` systemd stops only the agent;
# tmux keeps running and the restarted agent re-adopts the sessions.
KillMode=process
# Watchdog: if the agent's event loop blocks and stops sending WATCHDOG=1 within this
# interval, systemd kills and restarts it (complementary to the G1 liveness check over
# cron, which does not run under systemd). The agent pings at about half the interval.
WatchdogSec=45

[Install]
WantedBy=default.target
"""


def _python_bin():
    return sys.executable or shutil.which("python3") or "python3"


def _cron_lines(py, agent):
    """Liniile de cron ale instalatorului (gateway/app/api.py, fallback-ul `crontab -`) — aceleaşi
    două, aceleaşi comentarii-reper, ca dezinstalarea să le găsească indiferent cine le-a scris."""
    return ["@reboot %s %s start # webterm" % (py, agent),
            "* * * * * %s %s start # webterm-watchdog" % (py, agent)]


def _autostart_enable():
    """Porneşte agentul la boot. Ca instalatorul: systemd --user dacă merge, altfel cron.
    Întoarce (eroare_sau_None, hint_sau_""). NU porneşte acum o a doua instanţă: unit-ul se
    activează fără `--now` (o instanţă nouă ar da peste lock, ar ieşi 0, iar Restart=always ar
    repeta asta la 3 s la nesfârşit) — efectul e la următorul boot."""
    py, agent = _python_bin(), SELF_PATH
    if any(c.isspace() for c in py + agent):
        return "the agent or python path contains whitespace; set up autostart by hand", ""
    hint = ""
    sysd = shutil.which("systemctl") and _sup_run(["systemctl", "--user", "show-environment"])
    if sysd and sysd[0] == 0:
        unit = _user_unit_path()
        try:
            if not os.path.exists(unit):
                os.makedirs(os.path.dirname(unit), exist_ok=True)
                tmp = unit + ".tmp"
                with open(tmp, "w", encoding="utf-8") as f:
                    f.write(_UNIT_TEMPLATE % {"py": py, "agent": agent})
                os.replace(tmp, unit)
            _sup_run(["systemctl", "--user", "daemon-reload"])
            r = _sup_run(["systemctl", "--user", "enable", _UNIT_NAME])
            enabled = r is not None and r[0] == 0
        except OSError as e:
            log("autostart: could not write the systemd unit: %s" % e)
            enabled = False
        if enabled:
            # un singur mecanism: scoatem cron-ul vechi (ca instalatorul)
            w = _cron_remove_webterm()
            if w:
                log("autostart: %s" % w)
            user = _sup_user()
            if user and not os.path.exists(os.path.join(_LINGER_DIR, user)):
                # fără root, polkit refuză de obicei; încercăm totuşi, fără prompt interactiv
                _sup_run(["loginctl", "--no-ask-password", "enable-linger", user])
                if not os.path.exists(os.path.join(_LINGER_DIR, user)):
                    hint = ("systemd starts the agent only after %s logs in; to start it at "
                            "boot, run once as root: loginctl enable-linger %s" % (user, user))
            return None, hint
        # systemctl a refuzat → încercăm cron, ca instalatorul
    rd = _crontab_read()
    if rd is None:
        return "neither systemd --user nor crontab is available on this host", ""
    readable, lines = rd
    if not readable:
        return "could not read the crontab; it was left untouched", ""
    kept = [ln for ln in lines if not _cron_is_ours(ln)] + _cron_lines(py, agent)
    if not _crontab_write(kept):
        return "could not write the crontab", ""
    return None, hint


def _autostart_disable():
    """Opreşte pornirea la boot. Agentul care rulează ACUM rămâne pornit: `disable` FĂRĂ `--now`
    (altfel systemd ar omorî chiar procesul care răspunde cererii). Întoarce (eroare_sau_None, "")."""
    errs = []
    if shutil.which("systemctl"):
        if _systemctl_is_enabled(True) or os.path.lexists(_user_unit_link()):
            _sup_run(["systemctl", "--user", "disable", _UNIT_NAME])
        if os.path.lexists(_user_unit_link()):
            # fără bus de user `disable` nu ajunge la manager — scoatem direct symlink-ul
            try:
                os.remove(_user_unit_link())
            except OSError:
                errs.append("systemd --user unit is still enabled")
        if os.getuid() == 0 and _systemctl_is_enabled(False):
            r = _sup_run(["systemctl", "disable", _UNIT_NAME])
            if r is None or r[0] != 0:
                errs.append("system unit is still enabled")
    elif os.path.lexists(_user_unit_link()):
        try:
            os.remove(_user_unit_link())
        except OSError:
            errs.append("systemd --user unit is still enabled")
    w = _cron_remove_webterm()
    if w:
        errs.append(w)
    return ("; ".join(errs) or None), ""


def autostart_set(enable):
    """Op-ul `autostart`: aplică şi întoarce {"supervision": starea NOUĂ, "hint", "error"}."""
    err, hint = _autostart_enable() if enable else _autostart_disable()
    state = _diag_supervision()
    if not err and bool(state.get("boot")) != bool(enable) and not hint:
        # comanda a „reuşit", dar starea citită înapoi spune altceva — nu raportăm succes fals
        err = "autostart is still %s" % ("off" if enable else "on")
    return {"supervision": state, "hint": hint, "error": err or ""}


_AUTOSTART_LOCK = threading.Lock()     # cel mult o comutare în zbor (crontab citit-scris nu e atomic)


class Agent:
    def __init__(self, config):
        self.config = config
        self.sessions = {}            # sid -> Session
        self.forwards = {}            # stream_id -> Forward (port forwarding)
        self.serials = {}             # stream_id -> Serial (console seriale)
        self._run_sem = threading.Semaphore(MAX_RUNS)   # cap pe rulările `run` concurente
        # fs_crc32 (H-07): coadă + cel mult CRC_WORKERS thread-uri; `_crc_workers` şi coada se
        # citesc/scriu DOAR sub `_crc_lock`, ca un worker care se retrage să nu lase o cerere
        # abia pusă fără nimeni care s-o ia
        self._crc_q = queue.Queue()
        self._crc_lock = threading.Lock()
        self._crc_workers = 0
        # CRC-32 incremental per temp de upload (agent v55): path -> (offset_după, crc) acumulat pe
        # măsură ce lipim blocuri cu FRAME_FSWRITE. La commit, gateway-ul compară CRC-ul clientului
        # cu ăsta — FĂRĂ a re-citi tot fişierul (fs_crc32 pe un temp de 17 GB = minute de stall).
        # Seed-ul la offset 0 e 0; la resume (offset>0 fără intrare) seed-ul vine de pe WORKER prin
        # fs_crc32(seed=True), NU din citirea prefixului pe loop (ar bloca PTY-urile + watchdog, H-07).
        self._upload_crc = {}
        self._upload_crc_lock = threading.Lock()
        # fwd_open cu hostname: DNS pe thread; stream -> (rid, deadline) cât aşteptăm rezultatul
        self._fwd_resolving = {}
        self._frame_ctx = None        # v62: (conexiune, ora `_steady` a primirii) pentru frame-ul tratat acum
        # diagnostics: o singură colectare în zbor per agent + ultimul snapshot (servit la busy)
        self._diag_inflight = threading.Lock()
        self._diag_last = None
        self._last_diag_force = 0.0
        # epoch identifies this agent process' stream-offset space: after an
        # agent restart offsets reset, so the gateway must not reuse old ones
        self.epoch = binascii.hexlify(os.urandom(8)).decode()
        self.backend = "tmux" if TMUX_BIN else "pty"
        if self.backend == "tmux":
            with open(TMUX_CONF, "w") as f:
                f.write(TMUX_CONF_CONTENT)
            tmux_apply_conf()
        self.sel = selectors.DefaultSelector()
        self.ws = None
        self.outbox = queue.Queue()
        self.outbox_bytes = 0
        self.outbox_lock = threading.Lock()
        self.inbox = queue.Queue()
        self.wake_r, self.wake_w = os.pipe()
        os.set_blocking(self.wake_r, False)
        self.sel.register(self.wake_r, selectors.EVENT_READ, ("wake", None))
        self.connected = False
        self.backoff = BACKOFF_MIN
        self._attempt_mtls = False      # v60: încercarea în curs merge pe ruta mTLS?
        self._try_token_next = False    # v60: după un eşec mTLS, următoarea încercare pe token
        self._mtls_use_prev = False     # v60: următoarea încercare mTLS cu certificatul ANTERIOR
        self._attempt_prev = False      # v60: încercarea în curs foloseşte certificatul anterior
        self._connected_via_mtls = False
        self._mtls_retry_at = 0.0
        self._mtls_retry_delay = MTLS_RETRY
        self.next_connect = 0.0
        self.next_heartbeat = 0.0
        self.next_diag = 0.0          # 0 = „pushează snapshot-ul la prima ocazie" (connect)
        # Health de link (Faza 3 observabilitate): heartbeat-ack + RTT + flapping.
        self._hb_seq = 0              # secvenţă de heartbeat (pt. ack + RTT)
        self._hb_sent_at = {}         # seq -> timp trimitere (pt. RTT; curăţat la ack)
        self._last_hb_ack = 0.0       # ultimul ack primit; dacă lipseşte >HB_ACK_TIMEOUT → half-open
        self._last_rtt = None         # RTT ms din ultimul dus-întors de heartbeat
        self._reconnect_count = 0     # de câte ori a RECONECTAT procesul (semnal de flapping)
        self._ever_connected = False
        self._connected_since = 0.0
        self.stop_requested = False
        self.pending_update = False
        self.reader_thread = None
        self.writer_thread = None
        self.reaped = {}              # pid -> waitpid status (from the sweep)
        self._pending_reap = set()    # pid-uri de sesiune ieșite din pty dar încă neieșite → reaper în sweep
        self.metrics = Metrics()
        self._last_alive = 0.0        # G1: throttling pt. fişierul de liveness
        self._last_logcheck = 0.0     # G7: throttling pt. verificarea mărimii logului
        # watchdog systemd: pingăm WATCHDOG=1 la ~jumătate din WatchdogSec (interval
        # sigur, permite un tick ratat). 0 = fără watchdog systemd (cron/manual).
        self._wd_interval = 0.0
        try:
            usec = int(os.environ.get("WATCHDOG_USEC", "0"))
            if usec > 0:
                self._wd_interval = max(1.0, usec / 1e6 / 2.0)
        except ValueError:
            pass
        self._last_wd = 0.0
        # igienă tmux (evită husk-uri care consumă resurse invizibil): prima trecere
        # e amânată ca să ruleze DUPĂ adopția de la pornire (nu înaintea ei)
        self._next_tmux_sweep = time.time() + TMUX_SWEEP_INTERVAL
        self._last_server_kill = 0.0  # cooldown pt. omorârea serverului tmux înțepenit
        # deconectare cerută din afara loop-ului (ex. overflow de outbox semnalat de un
        # thread worker) — loop-ul o execută pe thread-ul propriu (vezi run)
        self._disconnect_requested = False
        self._connecting = False       # o conectare e în curs pe un thread worker (vezi _start_connect)
        self._connect_started = 0.0    # când a pornit (pt. plasa anti-blocare din buclă)

    # -- outbound ----------------------------------------------------------

    def _wake(self):
        try:
            os.write(self.wake_w, b"x")
        except OSError:
            pass

    def send_frame(self, payload):
        if not self.connected:
            return
        with self.outbox_lock:
            self.outbox_bytes += len(payload)
            over = self.outbox_bytes > OUTBOX_LIMIT
        if over:
            # gateway blocat: outbox-ul a crescut peste plafon. NU face _disconnect() AICI —
            # send_frame poate rula pe un thread worker (_run_command/_rmtree → send_ctrl), iar
            # _disconnect mută selector-ul (unregister) în timp ce loop-ul principal e în
            # sel.select() → „dict changed size during iteration" / corupere → crash de loop.
            # Semnalizează loop-ul, care se deconectează pe thread-ul propriu.
            log("outbox overflow (%d bytes), dropping connection" % self.outbox_bytes)
            self._disconnect_requested = True
            self._wake()
            return
        self.outbox.put(payload)

    def send_ctrl(self, obj):
        self.send_frame(FRAME_CTRL + json.dumps(obj).encode())

    def send_data(self, sid, data):
        self.send_frame(FRAME_DATA + sid.encode() + data)

    def _persist_cert_pins(self, pins):
        """Scrie lista de pin-uri acceptate în agent.json (atomic, 0600)."""
        try:
            with open(CONFIG_PATH) as f:
                data = json.load(f)
            data["cert_pins"] = list(pins)
            data.pop("cert_pin", None)          # forma veche, înlocuită de listă
            tmp = CONFIG_PATH + ".tmp"
            with open(tmp, "w") as f:
                json.dump(data, f)
            os.chmod(tmp, 0o600)
            os.replace(tmp, CONFIG_PATH)
            log("gateway key pinned (TOFU, insecure mode): %s…" % pins[0][:16])
        except (OSError, ValueError) as e:
            log("could not pin the certificate in %s: %s" % (CONFIG_PATH, e))

    # -- connection lifecycle ----------------------------------------------

    def _start_connect(self):
        """Pornește o conectare pe un THREAD worker (non-blocant). Connect-ul TCP+TLS+handshake
        ar bloca event-loop-ul ~15s (sau la nesfârșit dacă un gateway ostil picură handshake-ul),
        oprind citirea PTY-urilor/forward-urilor și heartbeat-urile. Loop-ul continuă să servească
        selectorul cât timp thread-ul face handshake-ul; rezultatul revine prin inbox
        (__connected__ / __connect_failed__). Cel mult o conectare în curs (gardat de _connecting)."""
        self._connecting = True
        self._connect_started = time.time()
        cfg = self.config
        # v60: cu certificat de client şi `mtls_url`, încercăm întâi ruta mTLS. Dacă eşuează (reţea care
        # nu ajunge la numele de agenţi, proxy care interceptează TLS), încercarea URMĂTOARE merge pe
        # ruta cu token, apoi iar mTLS — alternativ. Gateway-ul decide: un host trecut pe mTLS (clichet)
        # refuză ruta cu token, deci alternarea nu slăbeşte nimic.
        url, client_cert = cfg["url"], None
        self._attempt_mtls = bool(cfg.get("mtls_url")) and not self._try_token_next and _mtls_files_ok()
        self._attempt_prev = bool(self._attempt_mtls and self._mtls_use_prev and _mtls_prev_ok(cfg))
        if self._attempt_prev:
            url, client_cert = cfg["mtls_prev_url"], (MTLS_PREV_PATH, None)
        elif self._attempt_mtls:
            url, client_cert = cfg["mtls_url"], (MTLS_PEM_PATH, None)
        ws = WSClient(url, cfg["token"], insecure=cfg.get("insecure", False),
                      cert_pin=(cfg.get("cert_pins") or cfg.get("cert_pin")), client_cert=client_cert)
        threading.Thread(target=self._connect_worker, args=(ws,), daemon=True).start()

    def _connect_worker(self, ws):
        # rulează pe thread separat: verifică cert_pin (dacă e setat) înainte de a trimite tokenul;
        # WSClient impune un termen-limită TOTAL pe handshake (anti drip-feed).
        #
        # Se prindeau DOAR (WSError, OSError, ssl.SSLError). Orice altceva scăpa din thread fără
        # să pună nimic în inbox, deci `_connecting` rămânea True pentru totdeauna, iar loop-ul
        # nu mai încerca niciodată o reconectare (gardul din buclă e chiar `_connecting`).
        # Agentul rămânea offline definitiv — cu AMBELE watchdog-uri verzi, fiindcă `_tick`
        # continuă să atingă fişierul de viaţă. Nu e ipotetic: pe Python 3.6 `ssl.CertificateError`
        # e subclasă de ValueError, deci o simplă schimbare de certificat era de ajuns.
        queued = False
        try:
            ws.connect()
            self.inbox.put(("__connected__", ws))
            queued = True
        except Exception as e:          # noqa: BLE001 — orice eroare TREBUIE raportată loop-ului
            try:
                self.inbox.put(("__connect_failed__", "%s: %s" % (type(e).__name__, e)))
                queued = True
            except Exception:           # noqa: BLE001
                pass
        finally:
            if not queued:              # nici măcar raportarea n-a mers → deblochează oricum
                try:
                    self.inbox.put(("__connect_failed__", "internal error while connecting"))
                except Exception:       # noqa: BLE001
                    pass
            self._wake()

    def _on_connect_failed(self, err):
        self._connecting = False
        self._connected_since = 0.0
        # alternare (vezi _start_connect): mTLS cu certificatul curent → cu cel anterior, dacă îl mai avem
        # → token → iar mTLS
        if self._attempt_mtls and not self._attempt_prev and _mtls_prev_ok(self.config):
            self._mtls_use_prev, self._try_token_next = True, False
        else:
            self._mtls_use_prev = False
            self._try_token_next = bool(self._attempt_mtls)
        if self._attempt_mtls:     # o reîncercare mTLS eşuată: următoarea, de două ori mai târziu (review 3.7.0)
            self._mtls_retry_delay = min(self._mtls_retry_delay * 2, MTLS_RETRY_MAX)
        self.next_connect = time.time() + self.backoff
        self.backoff = min(self.backoff * 2, BACKOFF_MAX)
        log("connect failed: %s" % err)

    def _on_connected(self, ws):
        """Rulează pe thread-ul loop-ului: cablează o conexiune reușită (reader/writer/hello)."""
        self._connecting = False
        if self.connected or self.stop_requested:   # rezultat învechit (deja conectați / la oprire)
            try:
                ws.close()
            except OSError:
                pass
            return
        cfg = self.config
        # TOFU (mod insecure, fără pin încă): fixăm amprenta CHEII PUBLICE la prima conectare.
        #
        # …dar NU dacă certificatul e de scurtă durată. Măsurat pe imaginea pe care o livrăm:
        # CA-ul intern al lui Caddy — folosit de instalarea locală pe IP, exact modul în care
        # pin-ul se activează — emite certificate de 12 ORE. Un pin pe aşa ceva nu apără
        # nimic: garantează că flota se opreşte până a doua zi, iar remediul ar trebui să
        # circule chiar pe conexiunea pe care agenţii tocmai au refuzat-o. Recuperarea ar fi
        # SSH manual pe fiecare host. Semnalat de un audit extern ca risc; măsurătoarea a
        # arătat că e o certitudine.
        #
        # Când cheia e reutilizată la reînnoire, pin-ul pe SPKI supravieţuieşte oricum — de
        # asta îl preferăm celui pe certificatul întreg.
        if cfg.get("insecure") and not cfg.get("cert_pin") and not cfg.get("cert_pins"):
            _, nb, na = ws._cert_parts(ws.peer_der or b"")
            lifetime = (na - nb) if (nb and na) else None
            if ws.peer_spki and (lifetime is None or lifetime >= CERT_PIN_MIN_LIFETIME):
                cfg["cert_pins"] = [ws.peer_spki]
                self._persist_cert_pins([ws.peer_spki])
            elif lifetime is not None:
                log("NOT pinning the gateway certificate: it is valid for only %.1fh, so it "
                    "rotates faster than the pin could survive. TLS verification is off in "
                    "insecure mode, so this connection is trust-on-first-use WITHOUT a pin — "
                    "use a real certificate if you need pinning to mean anything."
                    % (lifetime / 3600.0))
        self.ws = ws
        self.connected = True
        # health de link: resetăm secvenţa/ack la fiecare conexiune nouă
        now0 = time.time()
        self._connected_since = now0
        self._last_hb_ack = now0
        self._last_hb_ack_steady = _steady()   # verificarea închiderii: ceas continuu, nu de perete
        self._hb_seq = 0
        self._hb_sent_at.clear()
        if self._ever_connected:
            self._reconnect_count += 1     # numărăm RE-conectările (nu prima)
        self._ever_connected = True
        # COADĂ PER-CONEXIUNE: writer-ul citește coada pe care i-o dăm ca argument, nu
        # `self.outbox`. Astfel un writer vechi (dintr-o conexiune anterioară, încă blocat în
        # `get()`) nu mai poate FURA frame-ul `hello` al conexiunii noi — el drenează exclusiv
        # coada lui veche (unde `_disconnect` a pus otrava None) și iese. Fără asta, ambii writeri
        # concurau pe aceeași coadă și hello putea ajunge pe socketul mort.
        with self.outbox_lock:
            self.outbox = queue.Queue()
            self.outbox_bytes = 0
        outbox = self.outbox
        ws.reader_owned = True             # ÎNAINTE de start: un close() timpuriu doar opreşte
        self.reader_thread = threading.Thread(target=self._reader, args=(ws,), daemon=True)
        self.writer_thread = threading.Thread(target=self._writer, args=(ws, outbox), daemon=True)
        self.reader_thread.start()
        self.writer_thread.start()
        self.send_ctrl({
            "event": "hello", "agent_version": AGENT_VERSION, "proto": PROTO, "caps": list(AGENT_CAPS),
            "epoch": self.epoch, "backend": self.backend,
            "hostname": socket.gethostname(), "user": pwd.getpwuid(os.getuid()).pw_name,
            "pid": os.getpid(), "metrics": self.metrics.sample(),
            "reconnects": self._reconnect_count, "uptime": 0,
            "sessions": [s.meta() for s in self.sessions.values()],
            # v60: serialul certificatului de client instalat (sau None): gateway-ul retrimite doar
            # dacă agentul chiar nu-l are, nu şi când îl are dar nu ajunge la numele de agenţi
            "mtls_serial": cfg.get("mtls_serial") if _mtls_files_ok() else None,
        })
        self.next_heartbeat = time.time() + HEARTBEAT_INTERVAL
        self.next_diag = 0.0          # anunţă ce are host-ul imediat după (re)conectare
        # v60: ruta REALĂ (mTLS sau token), nu `cfg["url"]`, care e mereu cea cu token
        self._connected_via_mtls = bool(self._attempt_mtls)
        self._mtls_use_prev = False
        if self._connected_via_mtls:
            self._try_token_next = False
            self._mtls_retry_delay = MTLS_RETRY
            if not self._attempt_prev:
                _mtls_drop_prev(cfg)         # cel nou merge: cel vechi nu mai e valabil oricum
        self._mtls_retry_at = time.time() + self._mtls_retry_delay
        log("connected to %s%s" % (getattr(ws, "url", cfg["url"]), " (mTLS)" if self._connected_via_mtls else ""))

    def _disconnect(self):
        if not self.connected:
            return
        self.connected = False
        for s in self.sessions.values():
            s.attached = False
        # forward-urile + consolele seriale aparțin conexiunii cu gateway-ul → cad toate
        for stream in list(self.forwards):
            self._fwd_teardown(stream, notify=False)
        for stream in list(self.serials):
            self._serial_teardown(stream, notify=False)
        self._fwd_resolving.clear()   # rezultatele DNS târzii nu mai au cui răspunde
        ws, self.ws = self.ws, None
        if ws:
            ws.close()
        self.outbox.put(None)         # unblock writer
        # Backoff-ul se resetează după o conexiune care a REZISTAT, nu după una care doar s-a
        # deschis. Se reseta la fiecare `_on_connected`, deci un middlebox care taie legăturile
        # inactive sub intervalul de heartbeat producea churn perpetuu la 1 secundă: măsurat cu
        # un proxy care taie la 12s — reconectare la fiecare ~30s, la infinit, iar hostul rămâne
        # `online`, deci nimeni nu vede nimic. Acum backoff-ul creşte până la BACKOFF_MAX cât
        # timp conexiunile mor repede, şi coboară abia când una chiar ţine.
        if self._connected_since and time.time() - self._connected_since >= STABLE_CONNECTION:
            self.backoff = BACKOFF_MIN
        self._connected_since = 0.0
        self.next_connect = time.time() + self.backoff
        self.backoff = min(self.backoff * 2, BACKOFF_MAX)
        log("disconnected; retry in %.0fs" % (self.next_connect - time.time()))

    def _reader(self, ws):
        try:
            while True:
                opcode, payload = ws.recv_message()
                # v62: conexiunea şi momentul primirii însoţesc frame-ul, ca un op distructiv (`kill_if_quiet`)
                # să ştie cât a stat în inbox şi dacă legătura lui mai trăieşte. `_steady` (CLOCK_BOOTTIME)
                # numără şi un suspend al VM-ului: un frame citit înainte de suspend nu pare proaspăt după el
                self.inbox.put(("__frame__", payload, ws, _steady()))
                self._wake()
        except (WSError, OSError) as e:
            ws.dead = True                 # ÎNAINTE de marker: frame-urile deja în coadă o văd moartă
            self.inbox.put(("__disconnect__", str(e), ws))
            self._wake()
        finally:
            ws.release()           # cititorul închide descriptorul, abia după ce a terminat cu el

    def _writer(self, ws, outbox):
        # `outbox` e coada ACESTEI conexiuni (vezi _on_connected). Un writer vechi rămâne pe
        # coada lui → nu atinge frame-urile conexiunii curente.
        while True:
            item = outbox.get()
            if item is None:
                return
            try:
                ws.send_message(item)
            except (WSError, OSError) as e:
                ws.dead = True             # review agent 62 (L2): ca la cititor, ÎNAINTEA markerului
                self.inbox.put(("__disconnect__", "send: %s" % e, ws))
                self._wake()
                return
            with self.outbox_lock:
                # ajustăm contorul de backpressure DOAR dacă suntem încă writer-ul activ
                # (altfel un writer vechi ar corupe contorul conexiunii noi)
                if outbox is self.outbox:
                    self.outbox_bytes -= len(item)

    # -- control ops from gateway -------------------------------------------

    def _run_command(self, rid, cmd, cmd_timeout, umask=None):
        """Rulează comanda în shell-ul de login al userului (PATH/aliasuri ca la
        tastare), capturează stdout/stderr + exit code, trimite reply-ul cu id-ul
        cererii. `umask` (v65): masca sub care rulează comanda — gateway-ul o cere pentru arhiva
        temporară de la „Download as .tgz", ca fişierul să fie privat din clipa în care apare.
        Cu `umask`, comanda rulează în `/bin/sh` simplu, NU în shell-ul de login: profilul de login
        (`umask 022` în /etc/profile pe RHEL, în ~/.profile) ar pune masca la loc înainte de
        comandă, iar unele shell-uri (nushell, xonsh) nu au `umask` şi nu înţeleg ghilimelele
        POSIX. Apelantul trimite deci o comandă POSIX care nu depinde de profil. Rulează într-un thread; send_ctrl e thread-safe (outbox). Niciun
        privilegiu nou: agentul rulează oricum comenzi ca tine în PTY — aici doar le
        capturează.

        G3: citim INCREMENTAL cu `select`, ţinând în RAM DOAR cât trimitem
        (RUN_OUTPUT_CAP/flux). Dacă totalul depăşeşte RUN_CAPTURE_HARD (comandă
        guralivă — `yes`, `cat /dev/zero`), omorâm procesul. Fără asta,
        subprocess.run(PIPE) materializa TOT output-ul în memorie → OOM."""
        start = time.time()
        # NU `$SHELL` brut: sub systemd `$SHELL` e cel din passwd (pe un cont de serviciu =
        # nologin → toate panourile pe `run` picau), sub cron e `/bin/sh` (dash, alt PATH decât
        # sesiunile). `_login_shell` dă acelaşi shell ca sesiunile interactive (v54).
        shell = _login_shell()
        try:
            argv = [shell, "-lc", cmd]
            if umask is not None:
                argv = ["/bin/sh", "-c", 'umask %03o; eval "$0"' % umask, cmd]
            p = subprocess.Popen(
                argv, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                start_new_session=True)      # grup propriu → omorâm tot arborele la runaway
        except Exception as e:
            self.send_ctrl({"ok": False, "id": rid, "code": "run_error", "msg": str(e)})
            return
        ofd, efd = p.stdout.fileno(), p.stderr.fileno()
        bufs = {ofd: bytearray(), efd: bytearray()}
        total = 0
        open_fds = {ofd, efd}
        deadline = start + cmd_timeout
        timed_out = capped = False
        try:
            while open_fds:
                remaining = deadline - time.time()
                if remaining <= 0:
                    timed_out = True
                    break
                r, _, _ = select.select(list(open_fds), [], [], min(remaining, 1.0))
                for fd in r:
                    try:
                        chunk = os.read(fd, 65536)
                    except OSError:
                        chunk = b""
                    if not chunk:                    # EOF pe fluxul ăsta
                        open_fds.discard(fd)
                        continue
                    total += len(chunk)
                    buf = bufs[fd]
                    if len(buf) < RUN_OUTPUT_CAP:     # ţinem doar cât trimitem
                        buf += chunk[:RUN_OUTPUT_CAP - len(buf)]
                    if total > RUN_CAPTURE_HARD:      # runaway → oprim procesul
                        capped = True
                        break
                if capped:
                    break
            if not open_fds and not capped and not timed_out:
                # Ieşirile la EOF NU înseamnă „proces terminat". Uneltele GNU (tar, cp, ls…)
                # îşi închid singure stdout/stderr într-un handler de ieşire, deci EOF-ul
                # soseşte cu o clipă ÎNAINTE ca procesul să iasă. Până la v58 `finally` de
                # mai jos îl găsea încă viu şi îi trimitea SIGKILL: o comandă REUŞITĂ ieşea
                # cu -9 în câteva procente din rulări („tar failed" fără niciun mesaj la
                # descărcarea unui dosar, exit -9 în consola de flotă). Aşteptăm ieşirea
                # reală, în limita timeout-ului cerut; ce nu iese până atunci e un timeout.
                try:
                    p.wait(timeout=max(0.0, deadline - time.time()))
                except subprocess.TimeoutExpired:
                    timed_out = True
        finally:
            if p.poll() is None:
                try:
                    os.killpg(os.getpgid(p.pid), signal.SIGKILL)
                except OSError:
                    try:
                        p.kill()
                    except OSError:
                        pass
            try:
                p.wait(timeout=2)
            except Exception:                        # noqa: BLE001
                pass
            for f in (p.stdout, p.stderr):
                try:
                    f.close()
                except Exception:                    # noqa: BLE001
                    pass
        err = bytes(bufs[efd])
        if capped:
            err = (err[:RUN_OUTPUT_CAP] +
                   ("\n[webterm: output peste %d MB — proces oprit]"
                    % (RUN_CAPTURE_HARD // (1024 * 1024))).encode("utf-8"))
        self.send_ctrl({
            "ok": True, "id": rid,
            "exit_code": None if (timed_out or capped) else p.returncode,
            "timed_out": timed_out,
            "stdout": bytes(bufs[ofd])[:RUN_OUTPUT_CAP].decode("utf-8", "replace"),
            "stderr": err[:RUN_OUTPUT_CAP + 64].decode("utf-8", "replace"),
            "duration": round(time.time() - start, 3)})

    def _run_command_guarded(self, rid, cmd, cmd_timeout, umask=None):
        """Rulează comanda şi ELIBERĂ MEREU slotul din `_run_sem` (chiar la return-ul timpuriu
        de la Popen eşuat sau o excepţie neaşteptată) — altfel slotul s-ar scurge şi capul de
        rulări concurente s-ar epuiza permanent."""
        try:
            self._run_command(rid, cmd, cmd_timeout, umask)
        finally:
            self._run_sem.release()

    def _autostart_worker(self, rid, enable):
        """Rulează `autostart_set` şi răspunde cu starea NOUĂ citită înapoi (nu cu ce sperăm că
        s-a întâmplat). Eliberează MEREU `_AUTOSTART_LOCK`."""
        try:
            try:
                res = autostart_set(enable)
            except Exception as e:      # noqa: BLE001 — op-ul nu are voie să doboare agentul
                log("autostart(%s) failed: %r" % (enable, e))
                self.send_ctrl({"ok": False, "id": rid, "code": "autostart_failed", "msg": str(e)})
                return
            if res["error"]:
                self.send_ctrl({"ok": False, "id": rid, "code": "autostart_failed",
                                "msg": res["error"], "supervision": res["supervision"]})
            else:
                self.send_ctrl({"ok": True, "id": rid, "supervision": res["supervision"],
                                "hint": res["hint"]})
            log("autostart %s → %s" % ("on" if enable else "off", res["supervision"]))
        finally:
            _AUTOSTART_LOCK.release()

    def _history_worker(self, rid, sid, lines, active_pane=False):
        """Rulează `tmux_history` şi răspunde cu acelaşi id. Eliberează MEREU `_HISTORY_SEM`."""
        try:
            try:
                res = tmux_history(sid, lines, active_pane)
            except Exception as e:      # noqa: BLE001 — op-ul nu are voie să doboare agentul
                res = {"error": "capture_failed", "msg": repr(e)[:200]}
            if res.get("error"):
                self.send_ctrl({"ok": False, "id": rid, "code": res["error"], "msg": res.get("msg", "")})
            else:
                self.send_ctrl(dict(res, ok=True, id=rid))
        finally:
            _HISTORY_SEM.release()

    def _start_diag(self, rid=None):
        """Porneşte o colectare de diagnostic pe un worker — CEL MULT UNA în zbor (audit 2026-10):
        `run` are semafor tocmai ca sute de cereri să nu pornească sute de procese; `diagnostics`
        n-avea, iar fiecare Refresh = un thread + `apt-get -s upgrade` (secunde de CPU/I/O).
        Dacă una e deja în curs: on-demand primeşte ultimul snapshot (marcat `stale`) sau `busy`
        dacă nu există încă unul; push-ul periodic pur şi simplu sare (vine următorul).
        `force` (ocolirea cache-ului de update-uri OS) rămâne pentru on-demand — badge-ul trebuie
        să dispară imediat după un upgrade — dar cel mult o dată la DIAG_FORCE_MIN_INTERVAL."""
        if not self._diag_inflight.acquire(False):
            if rid is not None:
                if self._diag_last is not None:
                    self.send_ctrl({"ok": True, "id": rid, "diag": self._diag_last, "stale": True})
                else:
                    self.send_ctrl({"ok": False, "id": rid, "code": "busy",
                                    "msg": "diagnostics collection already in progress"})
            return
        now = time.time()
        force = rid is not None and now - self._last_diag_force >= DIAG_FORCE_MIN_INTERVAL
        if force:
            self._last_diag_force = now
        threading.Thread(target=self._push_diag, args=(rid, force), daemon=True).start()

    def _push_diag(self, rid=None, force=False):
        """Colectează snapshot-ul (pe acest thread worker — poate apela `ip`) şi-l trimite:
        ca RĂSPUNS on-demand dacă avem `rid`, altfel ca eveniment de push (connect/orar).
        De pornit DOAR prin `_start_diag` (deţine `_diag_inflight`; îl eliberăm aici)."""
        try:
            try:
                snap = collect_diagnostics(force_updates=force)
            except Exception:      # noqa: BLE001 — best-effort; un snapshot ratat nu doboară nimic
                snap = {"collected_at": int(time.time())}
            self._diag_last = snap
            if rid is not None:
                self.send_ctrl({"ok": True, "id": rid, "diag": snap})
            else:
                self.send_ctrl({"event": "diagnostics", "agent_version": AGENT_VERSION,
                                "epoch": self.epoch, "diag": snap})
        finally:
            self._diag_inflight.release()

    # -- fs_crc32 pe worker (H-07) --------------------------------------------

    def _crc_enqueue(self, rid, fpath, seed=False):
        """Pune CRC-ul la coadă şi porneşte un worker dacă sunt mai puţini de CRC_WORKERS.
        False dacă coada e plină (apelantul răspunde `busy`). `seed` (agent v55): pe lângă reply,
        workerul seed-uieşte `_upload_crc[path]` cu (dimensiune, crc) ca FRAME_FSWRITE-urile de după
        un resume să continue acumularea pe loop fără a re-citi prefixul acolo."""
        with self._crc_lock:
            if self._crc_q.qsize() >= CRC_QUEUE_MAX:
                return False
            self._crc_q.put((rid, fpath, seed))
            if self._crc_workers < CRC_WORKERS:
                self._crc_workers += 1
                threading.Thread(target=self._crc_worker, daemon=True).start()
        return True

    def _crc_worker(self):
        while True:
            with self._crc_lock:
                if self._crc_q.empty():
                    self._crc_workers -= 1     # retragere SUB lock: nicio cerere nu rămâne orfană
                    return
                rid, fpath, seed = self._crc_q.get_nowait()
            try:
                fd, st = _open_regular(fpath)
                crc = 0
                with os.fdopen(fd, "rb", buffering=0) as f:
                    while True:
                        b = f.read(1 << 20)
                        if b is None:           # v65: fd neblocant; nu e sfârşit de fişier
                            raise OSError(errno.EAGAIN, "reading this file would block")
                        if not b:
                            break
                        crc = zlib.crc32(b, crc)
                crc &= 0xffffffff
                size = st.st_size
            except OSError as e:
                self.send_ctrl({"ok": False, "id": rid, "code": "fs_error",
                                "msg": "%s: %s" % (fpath, e.strerror or e)})
                continue
            except Exception as e:             # noqa: BLE001 — worker-ul nu moare cu cererea în el
                self.send_ctrl({"ok": False, "id": rid, "code": "internal", "msg": str(e)})
                continue
            if seed:
                self._upload_crc_set(fpath, size, crc)
            # `size` e nou în reply (agent v55): pe v54 câmpul era absent — inofensiv.
            self.send_ctrl({"ok": True, "id": rid, "crc32": crc, "size": size})

    # -- FRAME_FSWRITE: upload chunk binar + CRC incremental (agent v55) -------

    def _upload_crc_set(self, path, offset, crc):
        """Memorează (offset, crc) pentru un temp de upload, cu evicţie FIFO peste prag."""
        with self._upload_crc_lock:
            if path not in self._upload_crc and len(self._upload_crc) >= UPLOAD_CRC_MAX:
                self._upload_crc.pop(next(iter(self._upload_crc)), None)
            self._upload_crc[path] = (offset, crc & 0xffffffff)

    def _handle_fs_write_bin(self, body):
        """Scrie un bloc BRUT din FRAME_FSWRITE la `offset` în `path`, cu ACELEAŞI garanţii ca
        op-ul `fs_write` base64 (O_NOFOLLOW, fişier obişnuit, append verificat la offset) PLUS
        CRC-32 incremental. Răspunde FRAME_CTRL `{id, ok, written, offset, crc32}`.
        `crc32` lipseşte (None) dacă CRC-ul curent nu e cunoscut ieftin (resume la rece, fără seed)
        — gateway-ul ştie atunci să nu se bazeze pe calea rapidă la commit."""
        try:
            rid, off, plen = FSWRITE_HDR.unpack_from(body, 0)
            path = body[FSWRITE_HDR.size:FSWRITE_HDR.size + plen].decode("utf-8")
            data = body[FSWRITE_HDR.size + plen:]
        except (struct.error, UnicodeDecodeError):
            # fără un rid de încredere nu putem răspunde corelat; gateway-ul expiră cererea
            log("FRAME_FSWRITE malformat ignorat")
            return
        path = os.path.abspath(os.path.expanduser(path))

        def reply(**kw):
            r = {"ok": True, "id": rid}
            r.update(kw)
            self.send_ctrl(r)

        try:
            if off == 0:
                # v65: părinte fixat, doar fişier obişnuit, temp privat (vezi _open_upload)
                fd = _open_upload(path, True)
                with os.fdopen(fd, "ab") as f:
                    f.write(data)
                crc = zlib.crc32(data) & 0xffffffff
                self._upload_crc_set(path, len(data), crc)
                reply(path=path, written=len(data), offset=len(data), crc32=crc)
            else:
                # Acelaşi anti-dublare-orbă ca v50: verificăm că offset-ul cerut e chiar dimensiunea
                # curentă ÎNAINTE de scriere; la nepotrivire refuzăm cu conflict (nu lipim în mijloc).
                fd = _open_upload(path, False)
                with os.fdopen(fd, "ab") as f:
                    cur = os.fstat(f.fileno()).st_size
                    if cur == off:
                        f.write(data)
                if cur != off:
                    self.send_ctrl({"ok": False, "id": rid, "code": "offset_conflict",
                                    "msg": "size %d != offset %d" % (cur, off)})
                    return
                with self._upload_crc_lock:
                    prev = self._upload_crc.get(path)
                if prev and prev[0] == off:
                    crc = zlib.crc32(data, prev[1]) & 0xffffffff
                    self._upload_crc_set(path, off + len(data), crc)
                    reply(path=path, written=len(data), offset=off + len(data), crc32=crc)
                else:
                    # resume la rece: n-avem baza CRC-ului şi NU citim prefixul aici (ar bloca loop-ul).
                    # Scriem corect, dar semnalăm că CRC-ul curent e necunoscut (crc32=None). Seed-ul
                    # vine separat de pe worker (fs_crc32 seed=True) la sonda de status a clientului.
                    reply(path=path, written=len(data), offset=off + len(data), crc32=None)
        except OSError as e:
            self.send_ctrl({"ok": False, "id": rid, "code": "fs_error",
                            "msg": "%s: %s" % (path, e.strerror or e)})

    # -- fwd_open: rezolvare + connect --------------------------------------------

    def _fwd_connect(self, rid, stream, family, sockaddr):
        """connect() non-blocant către o adresă DEJA rezolvată; finalizarea se detectează pe
        EVENT_WRITE în bucla principală. Răspunde la cererea `rid` (ok / connect)."""
        try:
            sock = socket.socket(family, socket.SOCK_STREAM)
            sock.setblocking(False)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            _set_keepalive(sock)   # detectează peer mort half-open (ex. Cisco
                                   # exec-timeout fără FIN) în ~120s → EOF → sesiune
                                   # telnet marcată 'lost', nu fantomă 'live'
            e = sock.connect_ex(sockaddr)
            if e not in (0, errno.EINPROGRESS, errno.EWOULDBLOCK):
                sock.close()
                self.send_ctrl({"ok": False, "id": rid, "code": "connect", "msg": os.strerror(e)})
                return
        except OSError as ex:
            self.send_ctrl({"ok": False, "id": rid, "code": "connect", "msg": str(ex)})
            return
        fwd = Forward(stream, sock)
        self.forwards[stream] = fwd
        # EVENT_WRITE: aflăm când s-a finalizat connect-ul non-blocant
        self.sel.register(sock, selectors.EVENT_WRITE, ("fwd", stream))
        self.send_ctrl({"ok": True, "id": rid})

    def _fwd_resolve_worker(self, stream, host, port):
        """DNS pe thread (H-10): `getaddrinfo` sincron pe loop îngheţa toate sesiunile 10-30 s la
        fiecare tunel către un nume lent/nerezolvabil (şi două la rând = watchdog kill). Rezultatul
        se întoarce pe loop prin inbox; loop-ul decide dacă mai e aşteptat (vezi _on_fwd_resolved).
        v62 (audit 3.9.1 H1): numele se rezolvă O SINGURĂ dată, aici; FIECARE adresă trece prin
        politica de adrese, iar conectarea merge la o adresă verificată (fără a doua rezolvare)."""
        try:
            infos = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
            checked, why = net_check_infos(infos)
            if why:
                self.inbox.put(("__fwd_resolved__", stream, None, None, why))
            else:
                self.inbox.put(("__fwd_resolved__", stream, _pick_addr(checked), None, ""))
        except Exception as e:          # noqa: BLE001 — orice eşec trebuie să ajungă la loop
            self.inbox.put(("__fwd_resolved__", stream, None, str(e), ""))
        self._wake()

    def _fwd_refuse(self, rid, host, why):
        """Refuzul tipat al politicii de adrese: nimic conectat; gateway-ul îl arată ca `host.blockedTarget`."""
        log("forward to %r refused: %s" % (str(host)[:80], why))
        self.send_ctrl({"ok": False, "id": rid, "code": "blocked_target", "reason": why,
                        "msg": "destination refused by the agent's address policy (%s)" % why})

    def _on_fwd_resolved(self, stream, addr, error, refused=""):
        """Pe thread-ul loop-ului: rezultatul DNS pentru un fwd_open în aşteptare."""
        pend = self._fwd_resolving.pop(stream, None)
        if pend is None:
            return                      # expirat (_tick), închis (fwd_close) sau deconectat
        rid = pend[0]
        if refused:
            self._fwd_refuse(rid, pend[2] if len(pend) > 2 else "", refused)
            return
        if addr is None:
            self.send_ctrl({"ok": False, "id": rid, "code": "resolve",
                            "msg": error or "no address for host"})
            return
        if stream in self.forwards:
            self.send_ctrl({"ok": False, "id": rid, "code": "exists", "msg": ""})
            return
        if len(self.forwards) >= MAX_FORWARDS:
            self.send_ctrl({"ok": False, "id": rid, "code": "limit", "msg": ""})
            return
        self._fwd_connect(rid, stream, addr[0], addr[1])

    def handle_ctrl(self, msg):
        op = msg.get("op")
        rid = msg.get("id")

        if msg.get("type") == "hb_ack":     # ack de heartbeat (health de link + RTT dus-întors)
            self._last_hb_ack = time.time()
            self._last_hb_ack_steady = _steady()
            sent = self._hb_sent_at.pop(msg.get("seq", 0), None)
            if sent is not None:
                self._last_rtt = round((time.time() - sent) * 1000)
            return

        def ok(**kw):
            r = {"ok": True, "id": rid}
            r.update(kw)
            self.send_ctrl(r)

        def err(code, text=""):
            self.send_ctrl({"ok": False, "id": rid, "code": code, "msg": text})

        try:
            if op == "create":
                sid = msg.get("sid")
                # protocolul feliază sid pe exact SID_LEN octeți pe sârmă (FRAME_DATA/FWD);
                # un sid malformat ar rula input-ul/output-ul pe granițe greșite. Adopt-ul
                # tmux valida deja lungimea (vezi mai jos) — calea `create` nu o făcea.
                # Charset restrâns la hex: sid-ul devine nume de sesiune tmux (prefixat), iar
                # tmux are sintaxă de ţintă (`=`, `:`, `.`, `{}`) — restrângerea închide orice
                # cale viitoare în care un nume ar ajunge la o ţintă tmux neescapată. (Audit 2026-08.)
                if not isinstance(sid, str) or len(sid) != SID_LEN or not _is_hex_sid(sid):
                    return err("bad_sid")
                if sid in self.sessions:
                    return err("exists")
                if len(self.sessions) >= MAX_SESSIONS:
                    return err("limit")
                s = Session(sid, int(msg.get("rows", 24)), int(msg.get("cols", 80)),
                            msg.get("term", "xterm-256color"), msg.get("cmd"),
                            backend=self.backend, tz=msg.get("tz"), pw=msg.get("pw"))
                self.sessions[sid] = s
                self.sel.register(s.master, selectors.EVENT_READ, ("pty", sid))
                ok(pid=s.pid, stream_offset=0, backend=s.backend)

            elif op == "attach":
                s = self.sessions.get(msg["sid"])
                if not s:
                    return err("no_session")
                from_offset = msg.get("from_offset")
                truncated = from_offset is not None and from_offset < s.buffer_base
                replay_start = s.buffer_base if from_offset is None else max(from_offset, s.buffer_base)
                s.attached = True
                ok(replay_start=replay_start, stream_offset=s.stream_offset,
                   truncated=truncated, alive=s.alive, rows=s.rows, cols=s.cols)
                for chunk in s.replay_chunks(from_offset):
                    self.send_data(s.sid, chunk)
                self.send_ctrl({"event": "replay_end", "sid": s.sid, "offset": s.stream_offset})

            elif op == "resize":
                s = self.sessions.get(msg["sid"])
                if not s:
                    return err("no_session")
                s.set_winsize(int(msg["rows"]), int(msg["cols"]))
                ok()

            elif op == "redraw":
                # Retransmite TOT ecranul (tmux `refresh-client`), nu un diff: gateway-ul
                # o cere după un resume de tab în browser, unde replay-ul din transcript
                # nu poate reconstrui părțile statice ale unui TUI (tmux nu le-a mai
                # retransmis de mult). Echivalentul unui A± fără schimbarea dimensiunii —
                # exact repararea manuală pe care o făceau operatorii, automatizată.
                # `-D` garantează un singur client pe sesiune, deci primul tty e AL nostru.
                s = self.sessions.get(msg["sid"])
                if not s:
                    return err("no_session")
                if s.backend == "tmux" and s.alive:
                    try:
                        r = tmux_cmd("list-clients", "-t",
                                     "=" + TMUX_SESSION_PREFIX + s.sid,
                                     "-F", "#{client_tty}")
                        tty = r.stdout.decode().strip().splitlines()[0].strip() \
                            if r.returncode == 0 and r.stdout.strip() else ""
                        if tty:
                            tmux_cmd("refresh-client", "-t", tty)
                    except (OSError, subprocess.TimeoutExpired, IndexError):
                        pass          # best-effort: fără repaint, nu o eroare de sesiune
                ok()

            elif op == "scroll_exit":
                # v59: „întoarce-mă la prompt" FĂRĂ nicio tastă. Îl cere gateway-ul când UI-ul a
                # reţinut un Enter (guardrail-ul de comenzi nu vede linia cât ecranul arată
                # istoricul) — Enter-ul nu ajunge deci la _copy_mode_gate. `was` îi spune UI-ului
                # dacă pane-ul chiar era în copy-mode, ca să nu ghicească după propriile rotiţe.
                sid = msg.get("sid")
                s = self.sessions.get(sid) if isinstance(sid, str) else None
                if not s:
                    return err("no_session")
                was = False
                if s.backend == "tmux" and s.alive:
                    was = tmux_copy_mode_exit(s.sid) is True
                ok(was=was)

            elif op == "kill":
                s = self.sessions.get(msg["sid"])
                if not s:
                    return err("no_session")
                self._kill_session(s, msg.get("sig", signal.SIGHUP))
                ok()

            elif op == "kill_if_quiet":
                # INV-13 (docs/design/INVARIANTS.md): închiderea automată nu atinge o sesiune folosită.
                # v62: închiderea automată a sesiunilor inactive (gateway idlesess.py, INV-13). Gateway-ul
                # spune cât timp N-A VĂZUT nicio activitate (`quiet_secs`); între ultima lui verificare şi
                # sosirea op-ului pot trece output / input / un om ataşat direct pe host, pe care el nu
                # le vede. Agentul închide DOAR dacă nici el nu are dovezi de activitate în fereastra aceea
                # (auditul Codex 3.7.1, reziduul #3 + Recheck 2). Orice nu poate verifica = refuz.
                sid = msg.get("sid")
                s = self.sessions.get(sid) if isinstance(sid, str) else None
                if not s:
                    return err("no_session")
                q = msg.get("quiet_secs")
                # o fereastră sub QUIET_MIN_SECS nu dovedeşte linişte (zero = „kill" deghizat): refuz
                if isinstance(q, bool) or not isinstance(q, (int, float)) or not (QUIET_MIN_SECS <= q < 10 ** 9):
                    return err("bad_request", "quiet_secs")
                # v62 (Codex recheck 5, High 2): un frame deja citit de agent putea fi executat după ce
                # gateway-ul eliberase rezervarea. Refuz dacă frame-ul vine de pe o conexiune care nu mai e
                # cea curentă / a căzut, sau dacă a stat în inbox peste KILL_TTL. Fără context (frame
                # neştampilat) = nu putem dovedi vârsta → refuz.
                age = self._frame_age()
                if age is None or age > KILL_TTL:
                    return err("expired", "close request too old or from a closed connection")
                # ceas continuu (review agent 63, L-c): un salt înapoi al ceasului de perete nu mai poate
                # face un ack vechi să pară proaspăt; lipsa mărcii = vechi (refuz)
                hb_s = getattr(self, "_last_hb_ack_steady", None)
                if hb_s is None or _steady() - hb_s > KILL_HB_ACK_MAX:
                    return err("expired", "the gateway has not confirmed the link recently")
                # fereastra se lărgeşte cu timpul petrecut în inbox: agentul dovedeşte linişte pe o perioadă
                # cel puţin cât cea cerută, socotită de când a plecat cererea
                q = float(q) + age
                # Recheck 3, High 2: doar tmux poate lega verificarea de kill (if-shell, în serverul tmux).
                # Un PTY direct poate scrie din alt proces între ultima verificare şi SIGHUP → niciodată
                # închis automat (doar notificare); o sesiune deja încheiată nu are ce închide aici.
                if s.backend != "tmux":
                    return err("active", "not a tmux session: cannot close atomically")
                if not s.alive:
                    return err("active", "session not running")
                deadline = time.monotonic() + QUIET_BUDGET      # buget TOTAL: loop-ul e single-threaded
                why = session_activity_reason(s, q, deadline=deadline)
                if why:
                    return err("active", why)
                code, why = tmux_kill_if_quiet(s, q, deadline)
                if code:
                    # nimic omorât (sau neconfirmat): clientul nostru rămâne neatins şi kill_requested
                    # nepus, ca re-ataşarea normală să meargă dacă sesiunea trăieşte (Recheck 2, #4)
                    return err(code, why)
                s.kill_requested = True       # if-shell reuşit + dovada ramurii + sesiunea tmux dispărută
                if self._own_child_running(s):
                    try:
                        os.kill(s.pid, signal.SIGHUP)
                    except OSError:
                        pass
                ok()

            elif op == "sync":
                # v62: barieră pentru `kill_if_quiet` (AGENT-63.md §3.4). Frame-urile se tratează în ordine şi
                # răspunsurile pleacă pe aceeaşi coadă: răspunsul ăsta pleacă DUPĂ al oricărei cereri primite înainte
                ok()

            elif op == "reap":
                s = self.sessions.get(msg["sid"])
                if not s:
                    return err("no_session")
                if s.alive:
                    return err("alive")
                self._drop_session(s)
                ok()

            elif op == "run":
                # rulare non-interactivă a unei comenzi (consola de flotă): captură
                # stdout/stderr + exit code. Într-un thread ca să NU blocheze bucla
                # de selector (sesiuni + heartbeat trebuie să meargă mai departe).
                cmd = msg.get("cmd") or ""
                if not cmd:
                    return err("bad_request", "empty command")
                cmd_timeout = min(max(int(msg.get("cmd_timeout", 60)), 1), RUN_MAX_TIMEOUT)
                umask = msg.get("umask")             # v65; lipsă = masca agentului, ca până acum
                if umask is not None and (not isinstance(umask, int) or isinstance(umask, bool)
                                          or not 0 <= umask <= 0o777):
                    return err("bad_request", "umask must be an integer between 0 and 0o777")
                # cap pe rulări concurente: reject NON-blocant (nu blocăm un thread în plus),
                # ca sute de cereri simultane să nu pornească sute de procese/thread-uri.
                if not self._run_sem.acquire(blocking=False):
                    return err("run_limit", "too many concurrent runs on this host (max %d)" % MAX_RUNS)
                threading.Thread(target=self._run_command_guarded,
                                 args=(rid, cmd, cmd_timeout, umask), daemon=True).start()
                # NU răspundem aici — worker-ul trimite reply-ul cu același id

            elif op == "fs_list":
                path = os.path.expanduser(msg.get("path") or "~")
                path = os.path.abspath(path)
                try:
                    entries = []
                    with os.scandir(path) as it:
                        for e in it:
                            try:
                                st = e.stat(follow_symlinks=False)
                                entries.append({
                                    "name": e.name,
                                    "dir": e.is_dir(follow_symlinks=False),
                                    "link": e.is_symlink(),
                                    "size": st.st_size,
                                    "mtime": int(st.st_mtime),
                                    "mode": st.st_mode & 0o777,
                                })
                            except OSError:
                                continue
                            if len(entries) >= FS_MAX_LIST:
                                break
                    entries.sort(key=lambda x: (not x["dir"], x["name"].lower()))
                    parent = os.path.dirname(path.rstrip("/")) or "/"
                    ok(path=path, parent=parent, entries=entries,
                       truncated=len(entries) >= FS_MAX_LIST)
                except OSError as e:
                    err("fs_error", "%s: %s" % (path, e.strerror or e))

            elif op == "fs_read":
                path = os.path.abspath(os.path.expanduser(msg["path"]))
                offset = int(msg.get("offset", 0))
                # doar fişiere obişnuite, verificate pe FD-ul deschis (nu `stat` pe nume, apoi
                # `open` — TOCTOU): un FIFO ar bloca loop-ul, /dev/zero ar curge la infinit
                try:
                    ok(**_fs_read_chunk(path, offset))
                except OSError as e:
                    err("fs_error", "%s: %s" % (path, e.strerror or e))

            elif op == "fs_write":
                path = os.path.abspath(os.path.expanduser(msg["path"]))
                data = base64.b64decode(msg["data_b64"])
                off = int(msg.get("offset", 0))
                # O_NOFOLLOW: nu scriem prin symlink (upload-ul aterizează exact
                # unde arată calea, nu unde duce un link pre-creat). Numele temp e
                # oricum aleator acum, dar e apărare în adâncime.
                try:
                    if off == 0:
                        fd = _open_upload(path, True)       # v65: vezi _open_upload
                        with os.fdopen(fd, "ab") as f:
                            f.write(data)
                        ok(path=path, written=len(data))
                    else:
                        # Apărare în adâncime (agent v50): O_APPEND scrie mereu la coadă, orb la
                        # `offset`. Dacă offset-ul cerut NU e dimensiunea curentă (cache vechi pe
                        # gateway, retry după un chunk parţial), un append orb ar dubla octeţi în
                        # mijloc. Verificăm ÎNAINTE de scriere; la nepotrivire refuzăm cu conflict.
                        fd = _open_upload(path, False)
                        with os.fdopen(fd, "ab") as f:
                            cur = os.fstat(f.fileno()).st_size
                            if cur == off:
                                f.write(data)
                        if cur == off:
                            ok(path=path, written=len(data))
                        else:
                            err("offset_conflict", "size %d != offset %d" % (cur, off))
                except OSError as e:
                    err("fs_error", "%s: %s" % (path, e.strerror or e))

            elif op == "fs_mkdir":
                path = os.path.abspath(os.path.expanduser(msg["path"]))
                parents = bool(msg.get("parents"))   # upload de folder: idempotent
                try:
                    # v65: părintele fixat; cu `parents`, componentele lipsă se creează pe drum
                    with _Pinned(path, create=parents) as pin:
                        try:
                            os.mkdir(pin.path, 0o755)
                        except FileExistsError:
                            if not (parents and os.path.isdir(pin.path)):
                                raise
                        else:
                            if pin.foreign is not None:
                                # într-un director al altui utilizator, ajuns prin link-ul lui:
                                # folderul nou trece la el (vezi _give_new_dir)
                                _give_new_dir(pin.fd, pin.name, pin.foreign, os.geteuid())
                    ok(path=path)
                except OSError as e:
                    err("fs_error", "%s: %s" % (path, e.strerror or e))

            elif op == "fs_chmod":
                # v58: modul sursei pe destinaţia unei copieri host → host (vezi _fs_chmod).
                # Validare strictă: cale str fără NUL, mod int (nu bool) în 0..0o7777 — biţii
                # speciali se taie în _fs_chmod, nu se refuză (un 04755 de pe sursă devine 0755).
                p = msg.get("path")
                mode = msg.get("mode")
                if not isinstance(p, str) or not p or "\x00" in p:
                    return err("bad_request", "path must be a non-empty string")
                if not isinstance(mode, int) or isinstance(mode, bool) or not 0 <= mode <= 0o7777:
                    return err("bad_request", "mode must be an integer between 0 and 0o7777")
                path = os.path.abspath(os.path.expanduser(p))
                try:
                    with _Pinned(path) as pin:               # v65
                        ok(path=path, mode=_fs_chmod(pin.path, mode))
                except OSError as e:
                    err("fs_error", "%s: %s" % (path, e.strerror or e))

            elif op == "fs_rename":
                src = os.path.abspath(os.path.expanduser(msg["path"]))
                dst = os.path.abspath(os.path.expanduser(msg["to"]))
                overwrite = bool(msg.get("overwrite"))
                if_mtime = msg.get("if_mtime")   # None = fără verificare conflict
                spin = dpin = None
                try:
                    # v65: ambele capete au părintele fixat; `srcp` / `dstp` sunt căile de folosit
                    # în apelurile de sistem, `src` / `dst` rămân pentru mesaje şi răspuns
                    spin = _Pinned(src)
                    dpin = _Pinned(dst)
                    srcp, dstp = spin.path, dpin.path
                    if not overwrite and os.path.lexists(dstp):
                        err("fs_error", "the destination already exists")
                    elif (if_mtime is not None and os.path.lexists(dstp)
                          and int(os.stat(dstp).st_mtime) != int(if_mtime)):
                        # fișierul s-a schimbat între citire și salvare → nu-l
                        # suprascriem orbește (editare concurentă / din terminal)
                        err("conflict", "the file changed in the meantime")
                    else:
                        # commit upload = os.replace peste temp: fișierul final
                        # moștenește permisiunile TEMP-ului, nu ale țintei.
                        # Păstrăm modul original — altfel o cheie SSH 0600 devine
                        # world-readable la salvare (și SSH o refuză).
                        keep_mode = src_mode = None
                        chown_to = None
                        fd = undo_mode = undo_owner = None
                        # v65: temp-ul de upload e 0600; dacă nu moşteneşte modul unei ţinte,
                        # primeşte la commit modul unui fişier nou (0644 fără umask)
                        temp = bool(UPLOAD_TEMP_RE.search(src))
                        source = target = None
                        try:
                            source = os.lstat(srcp)
                        except OSError:
                            source = None
                        if overwrite:
                            try:
                                target = os.lstat(dstp)
                            except OSError:
                                target = None
                        if source is not None and stat.S_ISREG(source.st_mode):
                            src_mode = stat.S_IMODE(source.st_mode)
                            if target is not None and stat.S_ISREG(target.st_mode):
                                if target.st_uid == source.st_uid:
                                    keep_mode = stat.S_IMODE(target.st_mode) & 0o777
                                elif if_mtime is not None and os.geteuid() == 0:
                                    # v65: salvare din editor, ca root, peste fişierul ALTUI
                                    # utilizator: rămâne al lui, cu modul lui. Până la v64 devenea
                                    # root:root cu vechii biţi, deci proprietarul nu-l mai citea.
                                    keep_mode = stat.S_IMODE(target.st_mode) & 0o777
                                    chown_to = (target.st_uid, target.st_gid)
                                elif temp:
                                    # v65: o ţintă a ALTUI utilizator nu-şi mai dă modul fişierului
                                    # încărcat. Într-un director partajat, cine punea dinainte un
                                    # fişier 0777 la numele ţintei primea drept de scriere în
                                    # fişierul încărcat de agent. Primeşte modul unui fişier nou,
                                    # dar niciodată mai larg decât al ţintei (peste o cheie 0600 a
                                    # altcuiva rămâne 0600).
                                    keep_mode = (0o644 & ~_UMASK) & stat.S_IMODE(target.st_mode)
                            elif temp:
                                # fişier nou (sau peste un symlink, pe care mutarea îl înlocuieşte):
                                # 0644 fără umask, niciodată mai larg decât dădea v64
                                keep_mode = 0o644 & ~_UMASK
                        try:
                            if keep_mode is not None:
                                # v64: modul se pune prin descriptor, nu prin nume, în doi paşi, ca
                                # niciun fişier să nu fie vreodată mai deschis decât trebuie:
                                #  · ÎNAINTE de mutare doar RESTRÂNGEM sursa la biţii destinaţiei —
                                #    o sursă privată nu se lărgeşte la vechiul ei nume, iar peste o
                                #    destinaţie privată nu ajunge niciodată un fişier mai permisiv;
                                #  · biţii pe care destinaţia îi avea în plus se adaugă DUPĂ mutare.
                                # Dacă sursa e mai permisivă decât destinaţia şi nu o putem restrânge
                                # (necitibilă, a altui utilizator, cu mai multe hardlinkuri — fchmod
                                # le-ar atinge şi pe acelea), REFUZĂM mutarea: altfel o cheie 0600 ar
                                # fi înlocuită de un fişier citibil de toţi.
                                must_narrow = bool(src_mode & ~keep_mode)
                                try:
                                    fd = os.open(srcp, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
                                    st = os.fstat(fd)
                                    cur = stat.S_IMODE(st.st_mode)
                                    if not stat.S_ISREG(st.st_mode):
                                        raise OSError(errno.EINVAL, "not a regular file")
                                    if cur & ~keep_mode:
                                        must_narrow = True
                                        if st.st_nlink != 1:
                                            raise OSError(errno.EPERM, "the file has other hard links and "
                                                          "is more permissive than the one it replaces")
                                        os.fchmod(fd, cur & keep_mode)
                                        undo_mode = cur
                                    if chown_to is not None and st.st_nlink == 1:
                                        try:
                                            os.fchown(fd, chown_to[0], chown_to[1])
                                            undo_owner = (st.st_uid, st.st_gid)
                                        except OSError:
                                            pass            # nu se poate (NFS): rămâne al agentului
                                except OSError:
                                    # Refuzăm doar când ŞTIM că sursa e mai permisivă decât
                                    # destinaţia şi n-am putut-o restrânge. Altfel mutăm fără chmod,
                                    # ca v63: un fişier propriu necitibil (0200) rămâne mutabil.
                                    if must_narrow:
                                        raise
                                    if fd is not None:
                                        os.close(fd)
                                        fd = None
                            try:
                                os.replace(srcp, dstp) if overwrite else os.rename(srcp, dstp)
                            except OSError:
                                # mutarea n-a avut loc: sursa îşi recapătă proprietarul şi modul
                                # (acelaşi descriptor), ca o reîncercare să nu găsească un temp străin
                                if undo_owner is not None:
                                    try:
                                        os.fchown(fd, undo_owner[0], undo_owner[1])
                                    except OSError:
                                        pass
                                if undo_mode is not None:
                                    try:
                                        os.fchmod(fd, undo_mode)
                                    except OSError:
                                        pass
                                raise
                            if fd is not None:
                                # Mutarea s-a făcut după NUME: biţii destinaţiei se adaugă doar
                                # dacă la destinaţie a ajuns chiar inode-ul pregătit, şi doar prin
                                # descriptorul LUI. Dacă intrarea a fost schimbată între timp (de
                                # cineva cu drept de scriere în director), nu atingem nimic: agentul
                                # nu face chmod pe un fişier pe care nu l-a pregătit el — ca root
                                # ar schimba permisiuni asupra cărora apelantul n-are niciun drept.
                                try:
                                    ours, now = os.fstat(fd), os.lstat(dstp)
                                    if ((now.st_dev, now.st_ino) == (ours.st_dev, ours.st_ino)
                                            and ours.st_nlink == 1):
                                        os.fchmod(fd, keep_mode)
                                except OSError:
                                    pass
                        finally:
                            if fd is not None:
                                os.close(fd)
                        ok(path=dst)
                except OSError as e:
                    err("fs_error", "%s: %s" % (src, e.strerror or e))
                finally:
                    for pin in (spin, dpin):
                        if pin is not None:
                            pin.close()

            elif op == "fs_delete":
                path = os.path.abspath(os.path.expanduser(msg["path"]))
                recursive = bool(msg.get("recursive"))
                # v65: părintele fixat; tot ce urmează lucrează pe `pin.path`
                try:
                    pin = _Pinned(path)
                except OSError as e:
                    return err("fs_error", "%s: %s" % (path, e.strerror or e))
                if recursive and os.path.isdir(pin.path) and not os.path.islink(pin.path):
                    # G6: rmtree pe un arbore mare ar bloca event-loop-ul secunde → pe
                    # thread, cu reply asincron (send_ctrl e thread-safe prin outbox).
                    # Firul ţine descriptorul părintelui până termină şi îl închide el.
                    def _rmtree(p=path, _rid=rid, _pin=pin):
                        try:
                            shutil.rmtree(_pin.path)
                            self.send_ctrl({"ok": True, "id": _rid, "path": p})
                        except OSError as e:
                            self.send_ctrl({"ok": False, "id": _rid, "code": "fs_error",
                                            "msg": "%s: %s" % (p, e.strerror or e)})
                        finally:
                            _pin.close()
                    threading.Thread(target=_rmtree, daemon=True).start()
                    # nu răspundem aici — thread-ul trimite reply-ul
                else:
                    try:
                        if os.path.islink(pin.path):
                            os.unlink(pin.path)       # nu urmări symlink-ul
                        elif os.path.isdir(pin.path):
                            os.rmdir(pin.path)
                        else:
                            os.remove(pin.path)
                        ok(path=path)
                    except OSError as e:
                        err("fs_error", "%s: %s" % (path, e.strerror or e))
                    finally:
                        pin.close()

            elif op == "session_cwd":
                # directorul curent al shell-ului sesiunii, FĂRĂ shell integration:
                # tmux știe pane_current_path; altfel citim /proc/<pid>/cwd. Așa
                # panoul de fișiere se deschide unde ești, nu în ~.
                sid = msg.get("sid")
                s = self.sessions.get(sid)
                cwd = None
                if s and s.backend == "tmux":
                    try:
                        # ținta ca SESIUNE (`name:`), NU `=name`: pe tmux 3.4
                        # `display-message -t =name -p …` întoarce GOL (contextul
                        # e pane-target, iar exact-match `=name` nu rezolvă pane-ul
                        # activ), deci cwd cădea pe /proc/<pid> = HOME. `name:`
                        # rezolvă fereastra/pane-ul activ al sesiunii → cwd corect.
                        r = tmux_cmd("display-message", "-t",
                                     TMUX_SESSION_PREFIX + sid + ":",
                                     "-p", "#{pane_current_path}", timeout=5)
                        if r.returncode == 0:
                            cwd = r.stdout.decode("utf-8", "replace").strip() or None
                    except (OSError, subprocess.TimeoutExpired):
                        cwd = None
                if not cwd and s and s.pid:
                    try:
                        cwd = os.readlink("/proc/%d/cwd" % s.pid)
                    except OSError:
                        cwd = None
                ok(cwd=cwd or os.path.expanduser("~"))

            elif op == "history":
                # v57: istoricul pane-ului tmux (capture-pane) pentru scrollback-ul unui browser
                # proaspăt ataşat. Pe un worker: capture-pane pe 50k rânduri poate dura, iar loop-ul
                # ăsta serveşte toate sesiunile. Backend pty → ok:false; gateway-ul cade pe transcript.
                sid = msg.get("sid")
                s = self.sessions.get(sid) if isinstance(sid, str) else None
                if not s:
                    return err("no_session")
                if s.backend != "tmux":
                    return err("not_tmux", "pty backend: no tmux history (the transcript is the history)")
                lines = msg.get("lines")
                if not isinstance(lines, int) or isinstance(lines, bool) or lines <= 0:
                    return err("bad_request", "lines must be a positive integer")
                # v58: `pane: "active"` = gateway-ul acceptă istoricul pane-ului activ al unei
                # ferestre cu mai multe pane-uri (şi îl marchează ca atare). Absent = ca în v57.
                pane = msg.get("pane")
                if pane not in (None, "active"):
                    return err("bad_request", "pane must be \"active\" or absent")
                if not _HISTORY_SEM.acquire(False):
                    return err("busy", "too many history captures in flight")
                threading.Thread(target=self._history_worker, args=(rid, sid, lines, pane == "active"),
                                 daemon=True).start()
                # NU răspundem aici — worker-ul trimite reply-ul cu acelaşi id

            elif op == "fwd_open":
                # deschide un tunel TCP către un serviciu văzut de host (port forwarding,
                # telnet-jump, ssh-jump). stream = id-ul canalului (de la gateway).
                # Literal IPv4/IPv6 → connect imediat (familia după literal, nu AF_INET fix).
                # Hostname → DNS pe un THREAD (H-10), răspunsul vine din _on_fwd_resolved;
                # slotul se rezervă de pe acum (contează la MAX_FORWARDS) şi expiră în _tick.
                stream = msg.get("stream")
                host = msg.get("host") or "127.0.0.1"
                port = int(msg.get("port") or 0)
                if not stream or stream in self.forwards or stream in self._fwd_resolving:
                    return err("exists")
                if len(self.forwards) + len(self._fwd_resolving) >= MAX_FORWARDS:
                    return err("limit")
                if not isinstance(host, str) or "\x00" in host or not 0 < port <= 65535:
                    return err("bad_request", "invalid host/port")
                # v62 (audit 3.9.1 H1): numele / literalul întâi (metadate, zonă, formă necanonică),
                # apoi FIECARE adresă rezolvată; ţintele agentului pot fi loopback / private, ca înainte
                why = net_target_refused(host)
                if why:
                    return self._fwd_refuse(rid, host, why)
                addr = _literal_addr(host, port)
                if addr is not None:
                    why = net_sockaddr_refused(addr[1])
                    if why:
                        return self._fwd_refuse(rid, host, why)
                    self._fwd_connect(rid, stream, addr[0], addr[1])
                else:
                    self._fwd_resolving[stream] = (rid, time.time() + FWD_RESOLVE_TIMEOUT, host)
                    threading.Thread(target=self._fwd_resolve_worker,
                                     args=(stream, host, port), daemon=True).start()
                    # NU răspundem aici — loop-ul răspunde când vine rezultatul DNS

            elif op == "fwd_close":
                # reutilizat și pt. serial: ForwardStream.close() trimite fwd_close
                self._fwd_teardown(msg.get("stream"), notify=False)
                self._serial_teardown(msg.get("stream"), notify=False)
                self._fwd_resolving.pop(msg.get("stream"), None)   # DNS încă în curs → abandonat
                ok()

            elif op == "serial_list":
                # discovery: porturile seriale reale de pe host (fără fantomele ttyS)
                try:
                    ok(ports=serial_ports())
                except OSError as e:
                    err("serial_error", str(e))

            elif op == "wake":
                # Wake-on-LAN: trimite un magic packet către un MAC din LAN-ul ACESTUI host (agentul
                # e „vecinul" care poate ajunge la o maşină oprită prin broadcast L2). Gateway-ul îl
                # cheamă pe un agent din aceeaşi reţea cu ţinta. Doar UDP broadcast, nimic privilegiat.
                # tot parsingul stă în try: un port ne-numeric e tot o eroare de wake
                # (wake_error, cu mesaj), nu un bad_request generic (v51)
                try:
                    # str(...) înainte de strip: dacă gateway-ul trimite mac/broadcast ca NUMĂR
                    # JSON, `.strip()` ar arunca AttributeError (etichetat „internal"); acum e
                    # tot wake_error (v52)
                    ok(sent=send_magic_packet(str(msg.get("mac") or "").strip(),
                                              str(msg.get("broadcast") or "255.255.255.255").strip(),
                                              msg.get("port") or 9))
                except (ValueError, TypeError, OSError) as e:
                    err("wake_error", str(e))

            elif op == "mtls_provision":
                # v60: certificatul de client de la gateway (mTLS). Validăm tot înainte de a scrie;
                # perechea trebuie să se încarce efectiv (load_cert_chain), altfel nu atingem nimic.
                error = _mtls_install(msg, self.config)
                if error:
                    return err("bad_request", error)
                self.config["mtls_url"] = msg["url"]
                self._try_token_next = self._mtls_use_prev = False
                self._mtls_retry_delay = MTLS_RETRY
                ok()
                log("mTLS client certificate installed; reconnecting through %s" % msg["url"])
                # reconectare pe ruta mTLS: închidem conexiunea curentă (reader-ul semnalează deconectarea)
                ws = self.ws
                if ws is not None:
                    threading.Timer(1.0, ws.close).start()

            elif op == "autostart":
                # v57: porneşte/opreşte pornirea la boot (systemd --user / cron). Pe un worker:
                # systemctl/crontab/loginctl pot dura secunde. Cel mult o comutare în zbor.
                enable = msg.get("enable")
                if not isinstance(enable, bool):
                    return err("bad_request", "enable must be a boolean")
                if not _AUTOSTART_LOCK.acquire(False):
                    return err("busy", "an autostart change is already in progress")
                threading.Thread(target=self._autostart_worker, args=(rid, enable),
                                 daemon=True).start()
                # NU răspundem aici — worker-ul trimite reply-ul cu acelaşi id

            elif op == "diagnostics":
                # Refresh on-demand din panoul Diagnostic. Colectăm pe un worker (apelează `ip`)
                # ca să nu blocăm loop-ul; worker-ul trimite reply-ul cu acelaşi id. Cel mult o
                # colectare în zbor + `force` rărit (vezi _start_diag).
                self._start_diag(rid)

            elif op == "fs_stat":
                # O(1): mărimea + tipul unui fişier, fără a lista tot directorul (fs_list e plafonat
                # la FS_MAX_LIST, deci resume-ul unui upload într-un director uriaş rata temp-ul şi
                # reluă de la 0). `exists=False` dacă lipseşte — nu e eroare.
                p = os.path.abspath(os.path.expanduser(msg.get("path") or ""))
                try:
                    st = os.lstat(p)
                    # dir/link din CHIAR lstat-ul de mai sus: isdir()/islink() ar fi re-stat-uri
                    # separate (micro-TOCTOU) şi isdir URMEAZĂ symlink-ul — un link către un
                    # director ieşea dir=True aici dar dir=False în fs_list (v51: consistent).
                    # `mode` (v58): biţii 0o777, ca în fs_list — copierea host → host îi aplică
                    # pe destinaţie (fs_chmod); un gateway vechi ignoră câmpul
                    ok(exists=True, size=st.st_size, dir=stat.S_ISDIR(st.st_mode),
                       link=stat.S_ISLNK(st.st_mode), mtime=int(st.st_mtime),
                       mode=st.st_mode & 0o777)
                except FileNotFoundError:
                    ok(exists=False, size=0)
                except OSError as e:
                    err("fs_error", "%s: %s" % (p, e.strerror or e))

            elif op == "fs_crc32":
                # checksum de integritate la commit-ul unui upload resumabil. CRC-32 IEEE streaming
                # (ieftin) peste fişierul de pe disc; prinde coruperea ACCIDENTALĂ (erori de disc,
                # trunchiere, bug de offset). `zlib.crc32` == implementarea din browser → comparabil
                # cap-coadă. Manipularea rău-voitoare o acoperă deja TLS.
                # H-07: pe un WORKER, nu pe loop — citirea e legată de disc (20 GB abia scrişi
                # = ~100 s), timp în care loop-ul nu mai servea PTY-urile şi nu mai pinga
                # watchdog-ul (WatchdogSec=45) → systemd omora agentul (şi, fără KillMode=process,
                # serverul tmux cu el), iar commit-ul upload-ului eşua oricum. Tipul fişierului se
                # verifică pe fd (FIFO/device refuzate). Worker-ul trimite reply-ul cu acelaşi id.
                # `seed` (agent v55): la reluarea unui upload, workerul memorează şi (dimensiune, crc)
                # în `_upload_crc`, ca FRAME_FSWRITE-urile de după resume să continue CRC-ul pe loop.
                fpath = os.path.abspath(os.path.expanduser(msg["path"]))
                if not self._crc_enqueue(rid, fpath, seed=bool(msg.get("seed"))):
                    err("busy", "too many checksum requests queued on this host")

            elif op == "get_log":
                # tail-ul logului agentului (ptyd.log) pentru panoul de Diagnostic — debug fără SSH.
                try:
                    with open(LOG_PATH, "rb") as f:
                        f.seek(0, 2)
                        sz = f.tell()
                        f.seek(max(0, sz - 16384))     # ultimii 16 KiB
                        data = f.read()
                    ok(log=data.decode("utf-8", "replace"), size=sz)
                except OSError as e:
                    err("log_error", str(e))

            elif op == "serial_open":
                stream = msg.get("stream")
                device = msg.get("device") or ""
                if not stream or stream in self.forwards or stream in self.serials:
                    return err("exists")
                if len(self.serials) >= MAX_SERIALS:
                    return err("limit")
                # allowlist de porturi seriale (vezi serial_device_allowed): NU orice tty din
                # /dev — `/dev/pts/N`, `/dev/tty1`, `/dev/console` sunt terminale, nu porturi
                device = serial_device_allowed(device)
                if not device:
                    return err("bad_device", "not a serial port device")
                try:
                    fd = os.open(device, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
                except OSError as e:
                    return err("open", os.strerror(e.errno) if e.errno else str(e))
                try:
                    # verificat pe FD-ul deschis: dispozitiv-caracter ŞI tty (nu pe nume)
                    if not stat.S_ISCHR(os.fstat(fd).st_mode) or not os.isatty(fd):
                        os.close(fd)
                        return err("not_serial", "not a serial device (tty)")
                    _configure_serial(fd, msg.get("baud", 115200), msg.get("bits", 8),
                                      msg.get("parity", "none"), msg.get("stop", 1),
                                      msg.get("flow", "none"))
                except (OSError, ValueError) as e:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                    return err("configure", str(e))
                self.serials[stream] = Serial(stream, fd)
                self.sel.register(fd, selectors.EVENT_READ, ("serial", stream))
                ok()

            elif op == "update":
                content = base64.b64decode(msg["content_b64"])
                sig = base64.b64decode(msg.get("sig_b64", "") or "")
                # refuse unsigned / tampered updates — the whole point is that a
                # rogue gateway or MITM can't install code on the host
                new_ver = _content_version(content)
                if not ed25519_verify(UPDATE_PUBKEY, sig, content):
                    err("update_unsigned", "update signature invalid — refused")
                elif new_ver is None:
                    # FAIL-CLOSED (v54): fără versiune citibilă nu putem verifica anti-rollback-ul,
                    # deci nu instalăm. Până la v53 `None` sărea verificarea — o linie de versiune
                    # cu un comentariu într-un release viitor ar fi dezactivat tăcut protecţia.
                    err("update_badversion",
                        "AGENT_VERSION not found in the new source — refused (anti-rollback)")
                elif new_ver < AGENT_VERSION:
                    # anti-rollback: refuză o versiune mai veche, chiar valid-semnată.
                    # Un gateway compromis (exact adversarul pe care semnătura îl
                    # blochează) ar putea re-trimite o versiune veche ca să reintroducă
                    # o vulnerabilitate reparată ulterior (downgrade-replay).
                    err("update_downgrade",
                        "versiune %d < %d — refuzat (anti-rollback)" % (new_ver, AGENT_VERSION))
                elif not _new_agent_starts(content):
                    # Un `ptyd.py` care nu se compilează se scria peste agent, care făcea execv
                    # şi murea — iar supravegherea (systemd Restart=always / watchdog cron la
                    # fiecare minut) repornea la infinit acelaşi fişier stricat. Pe TOATĂ flota
                    # deodată, fiindcă update-ul se împinge la toţi. Recuperarea cerea SSH pe
                    # fiecare maşină: exact situaţia pentru care există produsul ăsta.
                    # Semnătura garantează CINE a trimis codul, nu că el chiar porneşte.
                    err("update_badcode", "the new source does not compile — refused")
                else:
                    new_path = SELF_PATH + ".new"
                    with open(new_path, "wb") as f:
                        f.write(content)
                    os.chmod(new_path, 0o700)
                    # copie de rezervă ÎNAINTE de înlocuire: `compile()` prinde erorile de
                    # sintaxă, dar nu şi o excepţie la import (o constantă calculată greşit,
                    # un modul lipsă pe host-ul ăsta). `.prev` e plasa pentru aia.
                    try:
                        shutil.copy2(SELF_PATH, SELF_PATH + ".prev")
                    except OSError as e:
                        log("could not save the agent backup copy: %s" % e)
                    os.rename(new_path, SELF_PATH)
                    live = any(s.alive for s in self.sessions.values())
                    # force: restart imediat; sesiunile tmux supravietuiesc si sunt
                    # re-adoptate de noul proces (cele pty-fallback se pierd)
                    if live and not msg.get("force"):
                        self.pending_update = True
                        ok(deferred=True)
                    else:
                        ok(deferred=False)
                        self._reexec()

            elif op == "shutdown":
                mode = msg.get("mode", "idle")
                live = any(s.alive for s in self.sessions.values())
                if mode == "force" or not live:
                    ok()
                    self.stop_requested = True
                else:
                    err("busy")

            elif op == "uninstall":
                # dezinstalare completă de pe host: scoate supravegherea (systemd/cron) +
                # serverul tmux + fișierele din ~/.webterm/, apoi IES DEFINITIV (nu repornesc,
                # fiindcă supravegherea a fost scoasă). Ack-ul se trimite SINCRON, ca să ajungă
                # la gateway înainte de închiderea socketului.
                warnings = self._uninstall_agent()
                try:
                    frame = FRAME_CTRL + json.dumps(
                        {"ok": True, "id": rid, "warnings": warnings}).encode()
                    if self.ws:
                        self.ws.send_message(frame)   # thread-safe prin _send_lock
                except Exception:                     # noqa: BLE001
                    pass
                log("uninstall: agent scos de pe host (%d avertismente), ies definitiv"
                    % len(warnings))
                time.sleep(0.3)          # lasă TCP să golească ack-ul înainte de exit
                os._exit(0)

            else:
                err("bad_op", str(op))
        except (KeyError, ValueError, TypeError) as e:
            err("bad_request", str(e))
        except Exception as e:                       # noqa: BLE001
            # G5: NICIUN mesaj nu trebuie să crape agentul (ex. OSError la pty.fork în
            # `create`, sau un tip de excepţie neprevăzut) → altfel s-ar propaga în bucla
            # principală şi ar opri procesul (crash-loop dacă gateway-ul repetă mesajul).
            log("handle_ctrl op=%s failed: %r" % (op, e))
            try:
                err("internal", str(e))
            except Exception:                        # noqa: BLE001
                pass

    def _drop_session(self, s):
        if s.master is not None:
            try:
                self.sel.unregister(s.master)
            except (KeyError, ValueError):
                pass
            try:
                os.close(s.master)
            except OSError:
                pass
            s.master = None
        # Eliberează explicit scrollback-ul. `sessions.pop` scotea ultima referinţă la obiect,
        # dar ring-ul rămânea o listă de sute de obiecte `bytes` până când ajungea gc-ul la ea,
        # iar alocatorul glibc nu dă înapoi arenele fragmentate de la sine. Măsurat pe agent:
        # ~22 MB reţinuţi după FIECARE episod de output masiv, pentru un ring de 2 MiB, pe
        # sesiuni care nu mai există — 25 MB → 143 MB după opt episoade, fără platou.
        # `malloc_trim` e best-effort şi doar pe glibc; restul e curăţenie care oricum trebuia.
        s.ring = []
        s.ring_bytes = 0
        self.sessions.pop(s.sid, None)
        try:
            import ctypes
            ctypes.CDLL("libc.so.6").malloc_trim(0)
        except Exception:            # noqa: BLE001 — musl, non-Linux, orice: nu e o eroare
            pass

    def _reexec(self):
        log("re-executing new agent version")
        ensure_systemd_killmode()     # H-08: unit-ul reparat înainte ca noul cod să preia
        # lasă răspunsul (ok) să ajungă la gateway înainte de a închide conexiunea
        deadline = time.time() + 1.0
        while not self.outbox.empty() and time.time() < deadline:
            time.sleep(0.02)
        self.ws and self.ws.close()
        os.execv(sys.executable, [sys.executable, SELF_PATH, "run" if FOREGROUND else "start", "--reexec"])

    # -- pty I/O -------------------------------------------------------------

    def handle_pty(self, sid):
        s = self.sessions.get(sid)
        if not s:
            return
        try:
            data = os.read(s.master, READ_CHUNK)
        except OSError as e:
            data = b"" if e.errno == errno.EIO else None
            if data is None:
                return
        if data:
            s.append_output(data)
            if s.pw:
                self._maybe_inject_pw(s, data)
            if s.attached and self.connected:
                self.send_data(sid, data)
        else:
            self._session_exited(s)

    def _maybe_inject_pw(self, s, data):
        """Conexiune DB `stored`: injectăm parola O SINGURĂ dată când clientul cere-o („password"
        în output), apoi o uităm. Promptul e echo-off, deci parola NU apare în output/transcript.
        Dacă promptul nu apare în fereastra de deadline, renunţăm — nu scriem parola orbeşte."""
        if not s.pw:
            return
        if time.time() > s.pw_deadline:
            s.pw = None
            return
        # Match STRICT pe FORMA de prompt, nu pe orice „password": un banner/MOTD/rezultat care
        # conţine cuvântul ar declanşa altfel injecţia în locul greşit (parola tastată într-un shell
        # activ → echo/execuţie → leak). Prompturile reale au „password:" sau „password for …:"
        # (psql „Password: ", mysql/mongosh „Enter password: ", clickhouse „Password for default:").
        low = data.lower()
        if b"password:" in low or b"password for" in low:
            self.write_input(s.sid, s.pw + b"\n")
            s.pw = None

    def _session_exited(self, s):
        try:
            self.sel.unregister(s.master)
        except (KeyError, ValueError):
            pass
        try:
            os.close(s.master)
        except OSError:
            pass
        s.master = None
        try:
            status = self.reaped.pop(s.pid, None)
            if status is None:
                # WNOHANG, NU waitpid(pid, 0) blocant: pe EOF de pty normal copilul a ieșit deja
                # și WNOHANG îl reapează imediat; dar un copil care închide pty-ul FĂRĂ să iasă
                # (rar) ar bloca loop-ul — și toate sesiunile — la infinit. Dacă n-a ieșit încă,
                # îl predăm sweep-ului (_pending_reap) ca să nu lăsăm un zombie.
                pid_done, status = os.waitpid(s.pid, os.WNOHANG)
                if pid_done == 0:
                    self._pending_reap.add(s.pid)
                    status = 0
        except OSError:
            status = 0

        # tmux client died but the tmux session still lives (e.g. manual
        # detach, agent hiccup): reattach instead of declaring the session dead
        if s.backend == "tmux" and not s.kill_requested:
            state = tmux_session_state(s.sid)
            if state == "unknown":
                # tmux nu ne-a răspuns → NU ştim dacă sesiunea trăieşte, deci nu o îngropăm.
                # Dacă serverul e înţepenit, îl recuperăm; oricum reîncercăm mai târziu, iar
                # atunci `has-session` va da un răspuns clar.
                if tmux_server_wedged():
                    log("session %s: the tmux server is wedged — recovering (kill + fresh)" % s.sid)
                    self._kill_wedged_tmux_server()
                now = time.time()
                s.respawns += 1
                idx = min(max(s.respawns - TMUX_REATTACH_FAST, 1),
                          len(TMUX_REATTACH_BACKOFF)) - 1
                s.retry_at = now + TMUX_REATTACH_BACKOFF[idx]
                s.pid = None
                log("session %s: tmux is not responding — retrying in %.0fs (nothing is destroyed)"
                    % (s.sid, TMUX_REATTACH_BACKOFF[idx]))
                return
            if state == "alive":
                now = time.time()
                # un client care a trăit destul înseamnă că reataşarea reuşise: repornim
                # numărătoarea, ca un incident de acum să nu moştenească backoff-ul de ieri
                lived = now - s.client_started
                s.respawns = 1 if lived >= TMUX_CLIENT_HEALTHY else s.respawns + 1
                if s.respawns <= TMUX_REATTACH_FAST:
                    log("session %s: tmux client died, reattaching" % s.sid)
                    s.spawn_client()
                    self.sel.register(s.master, selectors.EVENT_READ, ("pty", s.sid))
                    return
                # Reataşări rapide eşuate la rând. NU distrugem nimic: sesiunea tmux există,
                # deci procesele utilizatorului rulează în ea — doar noi nu ne putem lipi
                # acum (ceartă de clienţi, server ocupat). Rărim şi reîncercăm din _tick;
                # sesiunea rămâne `alive`, fără client (master/pid None până reuşim).
                idx = min(s.respawns - TMUX_REATTACH_FAST, len(TMUX_REATTACH_BACKOFF)) - 1
                delay = TMUX_REATTACH_BACKOFF[idx]
                s.retry_at = now + delay
                s.pid = None          # pid-ul a fost reapat; refolosit de alt proces = pericol
                log("session %s: reattach failed (attempt %d) — retrying in %.0fs, "
                    "the tmux session stays intact" % (s.sid, s.respawns, delay))
                return
            # state == "gone": tmux a răspuns clar (server viu fără sesiunea asta, sau
            # niciun server pornit) → sesiunea chiar s-a dus, cade la 'exit'. Cazul
            # „server înţepenit" e tratat mai sus, la „unknown".

        self._declare_exited(s, status)

    def _declare_exited(self, s, status=0):
        """Marchează sesiunea moartă şi anunţă gateway-ul. Separat de `_session_exited`
        fiindcă şi calea de reataşare (`_retry_reattach`) ajunge aici, când sesiunea tmux
        chiar a dispărut între timp."""
        s.alive = False
        s.retry_at = 0.0
        s.exited_at = time.time()
        try:
            if os.WIFEXITED(status):
                s.exit_status = os.WEXITSTATUS(status)
            elif os.WIFSIGNALED(status):
                s.exit_signal = os.WTERMSIG(status)
        except (TypeError, ValueError):
            pass
        log("session %s exited status=%s signal=%s" % (s.sid, s.exit_status, s.exit_signal))
        if self.connected:
            self.send_ctrl({"event": "exit", "sid": s.sid, "status": s.exit_status,
                            "signal": s.exit_signal, "stream_offset": s.stream_offset})
        if self.pending_update and not any(x.alive for x in self.sessions.values()):
            self._reexec()

    def _retry_reattach(self, now):
        """Sesiunile rămase fără client (vezi backoff-ul din `_session_exited`) îşi
        reîncearcă ataşarea aici, rar şi la infinit. Cât timp sesiunea tmux există, NU o
        atingem: e mai bine să nu ne putem lipi o vreme decât să pierdem ce e în ea."""
        for s in list(self.sessions.values()):
            if not s.alive or s.master is not None or not s.retry_at or now < s.retry_at:
                continue
            state = tmux_session_state(s.sid)
            if state == "gone":
                # a dispărut între timp (kill din altă parte / server oprit) → chiar a murit
                self._declare_exited(s)
                continue
            if state == "unknown":
                # tmux nu răspunde: reîncercăm, nu îngropăm. Un server înţepenit se recuperează.
                if tmux_server_wedged():
                    self._kill_wedged_tmux_server()
                idx = min(max(s.respawns - TMUX_REATTACH_FAST, 1),
                          len(TMUX_REATTACH_BACKOFF)) - 1
                s.retry_at = now + TMUX_REATTACH_BACKOFF[idx]
                continue
            try:
                s.spawn_client()
            except OSError as e:
                idx = min(s.respawns - TMUX_REATTACH_FAST, len(TMUX_REATTACH_BACKOFF)) - 1
                s.retry_at = now + TMUX_REATTACH_BACKOFF[idx]
                log("session %s: spawn failed (%s) — retrying later" % (s.sid, e))
                continue
            self.sel.register(s.master, selectors.EVENT_READ, ("pty", s.sid))
            log("session %s: reattached after %d attempts" % (s.sid, s.respawns))
            self._flush_input(s)          # ce a tastat utilizatorul cât eram fără client

    def _own_child_running(self, s):
        """Recheck 3, Medium 5: semnalizăm pid-ul clientului DOAR dacă e încă copilul nostru, viu:
        nereapat de sweep (`self.reaped`) şi `waitpid(WNOHANG)` = (0, 0). Un copil deja ieşit e cules aici
        (statusul merge în `reaped`, ca ieşirea sesiunii să-l găsească); orice eroare (ECHILD: pid-ul nu
        mai e al nostru, poate refolosit) = nu semnalizăm."""
        pid = s.pid
        if not pid or pid in self.reaped:
            return False
        try:
            done, status = os.waitpid(pid, os.WNOHANG)
        except OSError:
            return False
        if done:
            self.reaped[done] = status
            return False
        return True

    def _kill_session(self, s, sig):
        """Corpul op-ului `kill` (best-effort, necondiţionat; `kill_if_quiet` NU îl foloseşte)."""
        s.kill_requested = True
        if s.alive:
            if s.backend == "tmux":
                try:
                    tmux_cmd("kill-session", "-t",
                             "=" + TMUX_SESSION_PREFIX + s.sid)
                except (OSError, subprocess.TimeoutExpired):
                    pass
            try:
                if s.pid:      # None cât suntem între clienţi; kill-session e de-ajuns
                    os.kill(s.pid, int(sig))
            except OSError:
                pass

    def write_input(self, sid, data):
        s = self.sessions.get(sid)
        if not s or not s.alive:
            return
        # v62: orice input primit e folosire, chiar dacă îl aruncăm mai jos (plafon / copy-mode)
        s.last_in_mono = time.monotonic()
        # pty blocat + flux mare de input (paste-storm într-o app care nu citește) ar
        # umfla pending_input nemărginit → OOM. Peste plafon, aruncăm intrarea nouă;
        # ce e deja în coadă se scurge când pty-ul acceptă din nou.
        if len(s.pending_input) + len(data) > PENDING_INPUT_MAX:
            log("session %s: input backlog over %d KB — input dropped"
                % (sid, PENDING_INPUT_MAX // 1024))
            return
        if s.backend == "tmux":
            data = self._copy_mode_gate(s, data)
            if not data:
                return
        s.pending_input += data
        self._flush_input(s)

    def _copy_mode_gate(self, s, data):
        """v59: tastatura te scoate din istoricul tmux (vezi blocul „Copy-mode" de sus).
        Întoarce octeţii de livrat pane-ului (gol = tasta doar a închis copy-mode-ul)."""
        arms = copy_mode_arms(data)
        if arms:
            s.copy_armed = True
            s.copy_armed_at = time.time()
        # getattr: o sesiune construită fără __init__ (doar în teste) = nearmată — pe drumul
        # fiecărei taste nu vrem nici AttributeError, nici un subprocess tmux neaşteptat
        if not getattr(s, "copy_armed", False):
            return data
        action = copy_mode_action(data)
        if action in ("report", "page"):
            return data                  # rămânem armaţi: omul încă citeşte istoricul
        now = time.time()
        # Plafon de ritm: cât rămânem armaţi (vezi mai jos), fiecare chunk ar fi un subprocess pe
        # loop-ul care serveşte TOATE sesiunile. Între două întrebări tastele trec neverificate —
        # adică, în cel mai rău caz, ca până la v59 — şi rămânem armaţi pentru următoarea.
        if now - getattr(s, "copy_checked_at", 0.0) < COPY_MODE_MIN_INTERVAL:
            return data
        s.copy_checked_at = now
        was = tmux_copy_mode_exit(s.sid)
        # Dezarmăm după o verificare — cu excepţia cazurilor în care răspunsul poate fi depăşit
        # imediat: rapoarte de mouse abia plecate (tmux nu le-a procesat) sau încă în coada de
        # input, nescrise. Ele pot (re)băga pane-ul în copy-mode DUPĂ ce am întrebat, oricare a
        # fost răspunsul, aşa că mai întrebăm la tasta următoare. `None` (tmux n-a răspuns)
        # dezarmează mereu: nu repetăm un subprocess care eşuează.
        unsettled = was is not None and (bool(s.pending_input) or s.master is None
                                         or now - getattr(s, "copy_armed_at", 0.0) < COPY_MODE_SETTLE)
        s.copy_armed = arms or unsettled
        if was and action == "quit":
            return b""
        return data

    def _flush_input(self, s):
        if s.master is None:
            return          # fără client ataşat: input-ul aşteaptă în pending_input
        while s.pending_input:
            try:
                n = os.write(s.master, s.pending_input[:READ_CHUNK])
                s.pending_input = s.pending_input[n:]
            except (BlockingIOError, InterruptedError):
                break
            except OSError:
                s.pending_input = b""
                return
        events = selectors.EVENT_READ | (selectors.EVENT_WRITE if s.pending_input else 0)
        try:
            self.sel.modify(s.master, events, ("pty", s.sid))
        except (KeyError, ValueError):
            pass

    # -- port forwarding -------------------------------------------------------

    def _fwd_teardown(self, stream, notify=True):
        """Închide un tunel de forward. notify=True → anunță gateway-ul (socketul
        s-a închis din partea țintei: EOF/eroare); notify=False → gateway-ul a cerut."""
        fwd = self.forwards.pop(stream, None)
        if not fwd:
            return
        try:
            self.sel.unregister(fwd.sock)
        except (KeyError, ValueError):
            pass
        try:
            fwd.sock.close()
        except OSError:
            pass
        if notify:
            self.send_ctrl({"event": "fwd_close", "stream": stream})

    def fwd_write(self, stream, data):
        """Octeți de la gateway → către țintă (buffer + flush non-blocant)."""
        fwd = self.forwards.get(stream)
        if not fwd:
            return
        # țintă lentă + upload rapid → wbuf ar crește nemărginit (OOM). Fără flow
        # control în protocol, backpressure-ul e închiderea tunelului peste plafon.
        if len(fwd.wbuf) + len(data) > FWD_WBUF_MAX:
            log("forward %s: write backlog over %d KB — tunnel closed"
                % (stream, FWD_WBUF_MAX // 1024))
            self._fwd_teardown(stream, notify=True)
            return
        fwd.wbuf += data
        self._fwd_flush(fwd)

    def _fwd_flush(self, fwd):
        if fwd.connecting:
            return                      # așteptăm finalizarea connect (EVENT_WRITE)
        while fwd.wbuf:
            try:
                n = fwd.sock.send(fwd.wbuf)
                fwd.wbuf = fwd.wbuf[n:]
            except (BlockingIOError, InterruptedError):
                break
            except OSError:
                self._fwd_teardown(fwd.stream_id, notify=True)
                return
        events = selectors.EVENT_READ | (selectors.EVENT_WRITE if fwd.wbuf else 0)
        try:
            self.sel.modify(fwd.sock, events, ("fwd", fwd.stream_id))
        except (KeyError, ValueError):
            pass

    # -- serial (console seriale) ----------------------------------------------

    def _serial_teardown(self, stream, notify=True):
        """Închide o consolă serială. notify=True → device-ul a dispărut/eroare (anunță
        gateway-ul cu ACELAȘI event `fwd_close`, fiindcă reutilizează ForwardStream)."""
        ser = self.serials.pop(stream, None)
        if not ser:
            return
        try:
            self.sel.unregister(ser.fd)
        except (KeyError, ValueError):
            pass
        try:
            os.close(ser.fd)
        except OSError:
            pass
        if notify:
            self.send_ctrl({"event": "fwd_close", "stream": stream})

    def serial_write(self, stream, data):
        """Octeți de la gateway → către portul serial (buffer + flush non-blocant)."""
        ser = self.serials.get(stream)
        if not ser:
            return
        if len(ser.wbuf) + len(data) > FWD_WBUF_MAX:
            log("serial %s: write backlog over %d KB — closed" % (stream, FWD_WBUF_MAX // 1024))
            self._serial_teardown(stream, notify=True)
            return
        ser.wbuf += data
        self._serial_flush(ser)

    def _serial_flush(self, ser):
        while ser.wbuf:
            try:
                n = os.write(ser.fd, ser.wbuf)
                ser.wbuf = ser.wbuf[n:]
            except (BlockingIOError, InterruptedError):
                break
            except OSError:
                self._serial_teardown(ser.stream_id, notify=True)
                return
        events = selectors.EVENT_READ | (selectors.EVENT_WRITE if ser.wbuf else 0)
        try:
            self.sel.modify(ser.fd, events, ("serial", ser.stream_id))
        except (KeyError, ValueError):
            pass

    # -- housekeeping ----------------------------------------------------------

    def _touch_alive(self):
        """G1: scrie un timestamp în ALIVE_PATH — dovada că event-loop-ul se învârte.
        Watchdog-ul (`ptyd.py start`) compară mtime-ul: stale = agent BLOCAT → kill+restart."""
        now = time.time()
        if now - self._last_alive < 5:
            return
        self._last_alive = now
        try:
            with open(ALIVE_PATH, "w") as f:
                f.write("%d" % int(now))
        except OSError:
            pass

    def _rotate_log(self):
        """G7: trunchiază ptyd.log la runtime dacă depăşeşte LOG_MAX (nu doar la pornire)."""
        now = time.time()
        if now - self._last_logcheck < 60:
            return
        self._last_logcheck = now
        try:
            if os.path.getsize(LOG_PATH) > LOG_MAX:
                with open(LOG_PATH, "r+") as f:
                    f.truncate(0)
                log("(log rotated — it had exceeded %d MB)" % (LOG_MAX // (1024 * 1024)))
        except OSError:
            pass

    def _tick(self, now):
        self._touch_alive()          # G1: dovada că event-loop-ul se învârte (watchdog cron)
        if self._wd_interval and now - self._last_wd >= self._wd_interval:
            self._last_wd = now
            _sd_notify("WATCHDOG=1")  # systemd: event-loop viu; blocare → kill+restart
        self._rotate_log()           # G7: trunchiază ptyd.log dacă a crescut prea mult
        # detecţie half-open agent→gateway: dacă heartbeat-urile nu mai primesc ack, conexiunea
        # e moartă deşi socketul pare viu (scrierile intră în buffer TCP fără eroare) → reconnect.
        if self.connected and now - self._last_hb_ack > HB_ACK_TIMEOUT:
            log("no heartbeat ack for %.0fs — connection stale, reconnecting"
                % (now - self._last_hb_ack))
            self._disconnect_requested = True
        # v60: conectat pe ruta cu token deşi avem certificat (mTLS a eşuat o dată: reţea, gateway
        # repornit) → o încercare mTLS pe oră. O reconectare scurtă; sesiunile trăiesc în tmux.
        if (self.connected and not self._connected_via_mtls and now >= self._mtls_retry_at
                and self.config.get("mtls_url") and _mtls_files_ok()):
            self._mtls_retry_at = now + self._mtls_retry_delay
            self._try_token_next = False
            log("connected without mTLS; retrying the mTLS route")
            self._disconnect_requested = True
        if self.connected and now >= self.next_heartbeat:
            self._hb_seq += 1
            self._hb_sent_at[self._hb_seq] = now
            if len(self._hb_sent_at) > 8:          # nu ţinem un istoric mare de seq-uri neack-uite
                self._hb_sent_at.pop(min(self._hb_sent_at), None)
            self.send_ctrl({"event": "heartbeat", "agent_version": AGENT_VERSION,
                            "proto": PROTO, "epoch": self.epoch, "backend": self.backend,
                            "hb_seq": self._hb_seq, "uptime": round(now - self._connected_since),
                            "reconnects": self._reconnect_count, "rtt_ms": self._last_rtt,
                            "metrics": self.metrics.sample(),
                            "sessions": [s.meta() for s in self.sessions.values()]})
            self.next_heartbeat = now + HEARTBEAT_INTERVAL
        # Snapshot complet: la connect (next_diag=0) şi apoi orar. Colectat pe un THREAD worker
        # — apelează `ip` (subprocess) şi statvfs, n-are voie să blocheze event-loop-ul. Setăm
        # next_diag ÎNAINTE de spawn, ca un tick reintrat să nu pornească un al doilea thread.
        if self.connected and now >= self.next_diag:
            self.next_diag = now + DIAG_INTERVAL
            self._start_diag()
        # fwd_open cu hostname: o rezolvare care n-a răspuns în FWD_RESOLVE_TIMEOUT e abandonată
        # (thread-ul rămâne blocat în getaddrinfo până la timeout-ul resolver-ului, rezultatul
        # lui târziu e ignorat în _on_fwd_resolved) — gateway-ul primeşte un răspuns clar
        for stream, pend in list(self._fwd_resolving.items()):
            rid, deadline = pend[0], pend[1]
            if now > deadline:
                self._fwd_resolving.pop(stream, None)
                log("forward %s: DNS resolution timed out after %.0fs" % (stream, FWD_RESOLVE_TIMEOUT))
                self.send_ctrl({"ok": False, "id": rid, "code": "resolve", "msg": "DNS timeout"})
        # Reapează DOAR pid-urile de sesiune. Un waitpid(-1) global fura copilul lui
        # subprocess.run din op-ul `run` (rulează pe un thread worker) → subprocess
        # primea ECHILD, iar CPython raporta silent exit code 0 (comenzi eșuate
        # apăreau ca reușite pe consola de flotă). Sesiunile au oricum un fallback
        # de waitpid în _session_exited.
        for s in list(self.sessions.values()):
            if not s.alive or not s.pid or s.pid in self.reaped:
                continue                      # pid None = sesiune fără client (reataşare)
            try:
                pid, status = os.waitpid(s.pid, os.WNOHANG)
                if pid:
                    self.reaped[pid] = status
            except OSError:
                pass
        # pid-uri predate din _session_exited (pty EOF fără exit): le reapem non-blocant aici,
        # ca să nu lăsăm zombie (sesiunea lor e deja `not alive`, deci bucla de mai sus le sare)
        for pid in list(self._pending_reap):
            try:
                done, _ = os.waitpid(pid, os.WNOHANG)
                if done:
                    self._pending_reap.discard(pid)
            except OSError:
                self._pending_reap.discard(pid)   # deja reaper / dispărut
        for s in list(self.sessions.values()):
            if not s.alive and s.exited_at and now - s.exited_at > EXITED_TTL:
                self._drop_session(s)
        # abandonează forward-urile al căror connect() non-blocant nu s-a finalizat
        # în FWD_CONNECT_TIMEOUT (țintă filtrată / SYN black-hole) — altfel ar ține
        # un slot din MAX_FORWARDS + un fd la infinit.
        for fwd in list(self.forwards.values()):
            if fwd.connecting and now - fwd.opened_at > FWD_CONNECT_TIMEOUT:
                log("forward %s: connect timed out after %.0fs — abandoned"
                    % (fwd.stream_id, FWD_CONNECT_TIMEOUT))
                self._fwd_teardown(fwd.stream_id, notify=True)
        # reataşare rărită pentru sesiunile rămase fără client (vezi _retry_reattach)
        self._retry_reattach(now)
        # igienă (A): reapează periodic sesiunile tmux orfane (fără backing viu în
        # agent) — drift din adopții eșuate, creări întrerupte etc.
        if self.backend == "tmux" and now >= self._next_tmux_sweep:
            self._next_tmux_sweep = now + TMUX_SWEEP_INTERVAL
            self._sweep_orphan_tmux()

    # -- main loop ---------------------------------------------------------------

    # -- igienă tmux (evită husk-uri care consumă resurse) -----------------------

    def _reap_tmux_session(self, sid):
        """Omoară sesiunea tmux rămasă în urma unei sesiuni pe care nu o mai putem
        reataşa. Dacă până şi kill-session eşuează, serverul tmux e înţepenit
        (accept-then-close) → un server înţepenit doboară TOATE sesiunile lui, deci
        îl dobor de tot (case B). tmux porneşte un server nou curat la prima sesiune."""
        try:
            r = tmux_cmd("kill-session", "-t", "=" + TMUX_SESSION_PREFIX + sid)
            if r.returncode == 0:
                return
        except (OSError, subprocess.TimeoutExpired):
            pass
        self._kill_wedged_tmux_server()

    def _kill_wedged_tmux_server(self):
        """Serverul tmux (-L webterm) nu mai serveşte clienţi (înţepenit). Îl dobor
        cu SIGKILL împreună cu clienţii orfani, ca panourile moarte să nu rămână vii.
        Cooldown ca reap-urile în lanţ (fiecare sesiune moartă) să nu-l tot vâneze."""
        now = time.time()
        if now - self._last_server_kill < TMUX_SERVER_KILL_COOLDOWN:
            return
        self._last_server_kill = now
        killed = self._kill_tmux_procs()
        if killed:
            log("tmux server -L %s wedged — %d processes killed (server + orphaned clients)"
                % (TMUX_SOCKET, killed))

    def _kill_tmux_procs(self):
        """SIGKILL toate procesele `tmux -L <socket>` ALE ACESTUI UID (server + clienţi),
        scanând /proc (fără dependenţă de lsof). Nu se atinge de sine şi nici de serverele
        altor utilizatori cu acelaşi nume de socket (H-09, vezi tmux_procs_to_kill)."""
        killed = 0
        for p in tmux_procs_to_kill(TMUX_SOCKET, os.getuid(), skip_pid=os.getpid()):
            try:
                os.kill(p, signal.SIGKILL)
                killed += 1
            except OSError:
                pass
        return killed

    def _uninstall_agent(self):
        """Scoate agentul de pe host: supraveghere (systemd --user / cron) + serverul tmux +
        fișierele din ~/.webterm/. Best-effort; întoarce lista pașilor care au eșuat (avertismente).
        Apelat din op-ul `uninstall`, urmat de os._exit — nu mai repornim (supravegherea e scoasă)."""
        warn = []
        home = os.path.expanduser("~")
        # 1) systemd --user: dezactivează + șterge unit-ul
        try:
            subprocess.run(["systemctl", "--user", "disable", "--now", "webterm-agent.service"],
                           timeout=10, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            warn.append("systemctl disable")
        unit = os.path.join(home, ".config/systemd/user/webterm-agent.service")
        try:
            if os.path.exists(unit):
                os.remove(unit)
        except OSError:
            warn.append("unit systemd")
        # 2) cron: scoate DOAR liniile noastre (@reboot + watchdog)
        try:
            # Codul de ieşire CONTEAZĂ. `crontab -l` poate eşua şi când omul ARE un crontab:
            # `/etc/cron.deny`, spool ilizibil momentan, un wrapper care scrie pe stderr. Vechea
            # variantă lua atunci `cur=""` → `kept=[]` → `body=""` → `crontab -r`, adică ştergea
            # TOT crontab-ul utilizatorului ca să scoată două rânduri de-ale noastre. Dacă nu
            # putem citi, nu scriem: mai bine rămân două linii moarte decât să pierdem ce n-am
            # pus noi acolo. Logica stă în _cron_remove_webterm (v57), comună cu `autostart`.
            w = _cron_remove_webterm()
            if w:
                warn.append(w)
        except (OSError, subprocess.SubprocessError):
            pass                                   # crontab poate lipsi — nu e o eroare
        # 3) serverul tmux (decomisionare — doar sesiunile noastre `-L webterm`)
        try:
            self._kill_tmux_procs()
        except Exception:                          # noqa: BLE001
            warn.append("tmux")
        # 4) fișierele din ~/.webterm/ (ptyd.py, agent.json cu tokenul, lock, log, cert_pin, …)
        try:
            shutil.rmtree(WEBTERM_DIR, ignore_errors=True)
        except Exception:                          # noqa: BLE001
            warn.append("~/.webterm files")
        return warn

    def _sweep_orphan_tmux(self):
        """Reapează sesiunile tmux cu prefixul nostru care NU mai au o sesiune urmărită în
        agent — husk-uri lăsate în urmă (adopţie eşuată, creări întrerupte). E SINGURUL loc
        care omoară sesiuni tmux din igienă: o sesiune urmărită nu se atinge, oricât de greu
        ne-am reataşa la ea (vezi _retry_reattach). Rulează DUPĂ adopţie (prima trecere e
        amânată), altfel ar şterge exact sesiunile pe care tocmai urmează să le adoptăm."""
        try:
            r = tmux_cmd("list-sessions", "-F", "#{session_name}")
        except (OSError, subprocess.TimeoutExpired):
            return
        if r.returncode != 0:
            return                      # server absent/înţepenit → nu e treaba sweep-ului
        for name in r.stdout.decode(errors="replace").split():
            if not name.startswith(TMUX_SESSION_PREFIX):
                continue
            sid = name[len(TMUX_SESSION_PREFIX):]
            if len(sid) != SID_LEN or sid in self.sessions:
                continue                # urmărită (chiar dacă moartă, o drop-uie _tick)
            # prin _reap_tmux_session, nu kill-session direct: dacă până şi kill-ul eşuează,
            # serverul e înţepenit şi trebuie recuperat (altfel sweep-ul eşua tăcut la infinit)
            log("hygiene: orphaned tmux session %s — reaping it (no backing in the agent)" % sid)
            self._reap_tmux_session(sid)

    def _adopt_tmux_sessions(self):
        """After an agent restart, re-adopt live tmux sessions by name."""
        if self.backend != "tmux":
            return
        try:
            r = tmux_cmd("list-sessions", "-F", "#{session_name}")
        except (OSError, subprocess.TimeoutExpired):
            return
        if r.returncode != 0:
            return
        for name in r.stdout.decode(errors="replace").split():
            if not name.startswith(TMUX_SESSION_PREFIX):
                continue
            sid = name[len(TMUX_SESSION_PREFIX):]
            if len(sid) != SID_LEN or sid in self.sessions:
                continue
            try:
                s = Session(sid, 24, 80, "xterm-256color", backend="tmux")
            except OSError as e:
                log("adopt %s failed: %s" % (sid, e))
                continue
            self.sessions[sid] = s
            self.sel.register(s.master, selectors.EVENT_READ, ("pty", sid))
            log("adopted tmux session %s" % sid)

    def _request_stop(self, *_):
        self.stop_requested = True
        self._wake()          # întrerupe select() ca oprirea să fie imediată

    def run(self):
        signal.signal(signal.SIGTERM, self._request_stop)
        signal.signal(signal.SIGINT, self._request_stop)
        _sd_notify("READY=1")         # systemd (Type=notify): pornire confirmată; no-op altfel
        ensure_systemd_killmode()     # H-08: sesiunile trebuie să supravieţuiască opririi agentului
        self._adopt_tmux_sessions()
        while not self.stop_requested:
            now = time.time()
            # deconectare cerută din afara loop-ului (overflow de outbox pe un worker) —
            # o executăm AICI, pe thread-ul loop-ului, ca să nu mutăm selector-ul din alt thread
            if self._disconnect_requested:
                self._disconnect_requested = False
                self._disconnect()
            # pornim conectarea pe un thread worker (non-blocant); rezultatul vine prin inbox.
            # cel mult una în curs (gardat de _connecting) → nu batem gateway-ul în paralel.
            # Plasă de siguranţă pentru cazul în care thread-ul de conectare nu mai raportează
            # NICIODATĂ (a murit înainte de `finally`, sau atârnă într-un apel care nu respectă
            # termenul-limită). Fără ea, `_connecting` rămâne True şi agentul nu mai încearcă
            # nimic — tăcut, cu watchdog-urile verzi. Un handshake are termen total mult sub asta.
            if self._connecting and now - self._connect_started > CONNECT_STUCK_SECS:
                log("connection stuck for %.0fs — restarting it" % (now - self._connect_started))
                self._connecting = False
            if not self.connected and not self._connecting and now >= self.next_connect:
                self._start_connect()
            timeout = max(0.05, min(
                (self.next_heartbeat - now) if self.connected
                else (5.0 if self._connecting else (self.next_connect - now)),
                5.0))
            for key, events in self.sel.select(timeout):
                kind, sid = key.data
                if kind == "wake":
                    try:
                        while os.read(self.wake_r, 4096):
                            pass
                    except (BlockingIOError, InterruptedError):
                        pass
                    self._drain_inbox()
                elif kind == "pty":
                    if events & selectors.EVENT_WRITE:
                        s = self.sessions.get(sid)
                        if s:
                            self._flush_input(s)
                    if events & selectors.EVENT_READ:
                        self.handle_pty(sid)
                elif kind == "fwd":
                    fwd = self.forwards.get(sid)
                    if not fwd:
                        continue
                    if events & selectors.EVENT_WRITE:
                        if fwd.connecting:
                            e = fwd.sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                            if e != 0:                 # connect a eșuat
                                self._fwd_teardown(sid, notify=True)
                                continue
                            fwd.connecting = False     # conectat → trecem pe READ
                        self._fwd_flush(fwd)
                    if events & selectors.EVENT_READ and sid in self.forwards:
                        try:
                            data = fwd.sock.recv(READ_CHUNK)
                        except (BlockingIOError, InterruptedError):
                            data = None
                        except OSError:
                            self._fwd_teardown(sid, notify=True)
                            continue
                        if data == b"":                # EOF de la țintă
                            self._fwd_teardown(sid, notify=True)
                        elif data:
                            self.send_frame(FRAME_FWD + sid.encode() + data)
                elif kind == "serial":
                    ser = self.serials.get(sid)
                    if not ser:
                        continue
                    if events & selectors.EVENT_WRITE:
                        self._serial_flush(ser)
                    if events & selectors.EVENT_READ and sid in self.serials:
                        try:
                            data = os.read(ser.fd, READ_CHUNK)
                        except (BlockingIOError, InterruptedError):
                            data = None
                        except OSError:                # device deconectat (USB scos)
                            self._serial_teardown(sid, notify=True)
                            continue
                        if data == b"":                # EOF (rar pe serial)
                            self._serial_teardown(sid, notify=True)
                        elif data:
                            self.send_frame(FRAME_FWD + sid.encode() + data)
            self._tick(time.time())
        log("agent stopping")
        for s in self.sessions.values():
            if s.alive and s.pid:
                try:
                    os.kill(s.pid, signal.SIGHUP)
                except OSError:
                    pass
        if self.ws:
            self.ws.close()

    def _drain_inbox(self):
        while True:
            try:
                item = self.inbox.get_nowait()
            except queue.Empty:
                return
            if isinstance(item, tuple):
                tag = item[0]
                if tag == "__connected__":       # conectare reușită pe thread-ul worker
                    self._on_connected(item[1])
                    continue
                if tag == "__connect_failed__":  # conectarea a eșuat/timeout pe worker
                    self._on_connect_failed(item[1])
                    continue
                if tag == "__disconnect__":
                    if item[2] is self.ws:       # ignore markers from a stale connection
                        log("connection lost: %s" % item[1])
                        self._disconnect()
                    continue
                if tag == "__fwd_resolved__":    # DNS pentru un fwd_open, venit de pe worker
                    self._on_fwd_resolved(item[1], item[2], item[3], item[4] if len(item) > 4 else "")
                    continue
                if tag == "__frame__":           # frame de la cititor, cu conexiunea şi ora primirii
                    self._frame_ctx = (item[2], item[3])
                    try:
                        self._handle_payload(item[1])
                    finally:
                        self._frame_ctx = None
                    continue
                continue
            self._handle_payload(item)

    def _frame_age(self):
        """Secunde de când cititorul a primit frame-ul tratat acum, sau None dacă nu se poate dovedi: frame
        fără context, conexiune înlocuită (`self.ws`) sau căzută (`dead`, pus de cititor înaintea markerului)."""
        ctx = getattr(self, "_frame_ctx", None)
        if not ctx:
            return None
        ws, received = ctx
        if ws is None or ws is not self.ws or getattr(ws, "dead", False):
            return None
        return max(0.0, _steady() - received)

    def _handle_payload(self, item):
        """Un frame de la gateway (bytes), tratat pe loop."""
        if not item:
            return
        ftype, body = item[:1], item[1:]
        if ftype == FRAME_CTRL:
            # Un frame de control corupt NU trebuie să doboare agentul: altfel excepţia urcă
            # din _drain_inbox în bucla principală şi opreşte procesul (systemd reporneşte, dar
            # e tot un crash — şi un crash-loop dacă gateway-ul repetă frame-ul). „Corupt"
            # înseamnă mai mult decât JSON invalid: un JSON VALID care nu e obiect (`42`, `[]`,
            # `"x"`) dă AttributeError la `msg.get("op")` din handle_ctrl — CHIAR ÎNAINTE de
            # try-ul lui intern (care începe abia la `create`) — deci scăpa pe lângă el. Oglindim
            # garda de pe gateway (core.py: isinstance-dict + ValueError/TypeError/KeyError/
            # AttributeError): verificăm tipul şi prindem per-frame → log + skip, nu fatal.
            try:
                msg = json.loads(body.decode())
                if not isinstance(msg, dict):
                    raise ValueError("ctrl frame is not a JSON object")
                self.handle_ctrl(msg)
            except (ValueError, TypeError, KeyError, AttributeError, UnicodeDecodeError) as e:
                log("bad ctrl frame: %s" % e)
        elif ftype == FRAME_DATA:
            sid = body[:SID_LEN].decode(errors="replace")
            self.write_input(sid, body[SID_LEN:])
        elif ftype == FRAME_FWD:
            stream = body[:SID_LEN].decode(errors="replace")
            if stream in self.serials:          # FRAME_FWD e reutilizat pt. serial
                self.serial_write(stream, body[SID_LEN:])
            else:
                self.fwd_write(stream, body[SID_LEN:])
        elif ftype == FRAME_FSWRITE:            # upload chunk binar (agent v55)
            self._handle_fs_write_bin(body)


# ---------------------------------------------------------------------------
# Daemon plumbing
# ---------------------------------------------------------------------------

def ensure_dir():
    os.makedirs(WEBTERM_DIR, mode=0o700, exist_ok=True)
    os.chmod(WEBTERM_DIR, 0o700)


def _mtls_files_ok():
    return os.path.isfile(MTLS_PEM_PATH)


def _mtls_prev_ok(cfg):
    return bool(cfg.get("mtls_prev_url")) and os.path.isfile(MTLS_PREV_PATH)


def _rewrite_config(update):
    """agent.json rescris atomic (fişier temporar unic, 0600, apoi rename); `update(data)` îl modifică."""
    tmp = os.path.join(WEBTERM_DIR, ".agent-json.%d.%s.tmp" % (os.getpid(), binascii.hexlify(os.urandom(4)).decode()))
    try:
        with open(CONFIG_PATH) as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return False
        update(data)
        _write_private(tmp, json.dumps(data))
        os.replace(tmp, CONFIG_PATH)
        return True
    except (OSError, ValueError):
        return False
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _mtls_drop_prev(cfg):
    """După o conectare reuşită cu certificatul curent: e CONFIRMAT (`mtls_confirmed`), iar cel anterior
    dispare (fişier + `mtls_prev_url`)."""
    serial = cfg.get("mtls_serial")
    if cfg.get("mtls_confirmed") == serial and not cfg.get("mtls_prev_url") and not os.path.exists(MTLS_PREV_PATH):
        return

    def upd(d):
        d.pop("mtls_prev_url", None)
        if serial and d.get("mtls_serial") == serial:
            d["mtls_confirmed"] = serial
    if _rewrite_config(upd):
        cfg.pop("mtls_prev_url", None)
        if serial:
            cfg["mtls_confirmed"] = serial
    try:
        os.unlink(MTLS_PREV_PATH)
    except OSError:
        pass


def _host_of(url):
    try:
        return url.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0].lower()
    except (IndexError, AttributeError):
        return ""


_MTLS_URL_RE = re.compile(r"^wss://([a-z0-9-]+(?:\.[a-z0-9-]+)+)/agent/ws$")


def _write_private(path, text):
    """Fişier nou 0600, creat EXCLUSIV (nu urmăm un fişier sau link pregătit dinainte)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)


def _mtls_install(msg, cfg):
    """Instalează certificatul de client primit de la gateway: cheie + certificat într-un singur fişier
    (o înlocuire atomică), apoi `mtls_url` şi `mtls_serial` în agent.json. Întoarce un mesaj de eroare
    şi NU lasă nimic schimbat dacă ceva nu e cum trebuie."""
    cert, key, url, serial = msg.get("cert"), msg.get("key"), msg.get("url"), msg.get("serial")
    if not (isinstance(cert, str) and cert.startswith("-----BEGIN CERTIFICATE-----") and len(cert) < 8192):
        return "bad certificate"
    if not (isinstance(key, str) and "PRIVATE KEY-----" in key and len(key) < 8192):
        return "bad key"
    if not (isinstance(serial, str) and re.match(r"^[0-9a-f]{1,64}$", serial)):
        return "bad serial"
    m = _MTLS_URL_RE.match(url) if isinstance(url, str) else None
    if not m:
        return "bad url"
    # Numele de agenţi trebuie să fie un SUBDOMENIU al numelui pe care ne-am înrolat (implicit
    # agents.<acel nume>), fără port. Nimic din afara instalării (review 3.7.0: „frate în acelaşi
    # domeniu-părinte" accepta şi evil.duckdns.org / evil.co.uk).
    old = _host_of(cfg.get("url", ""))
    if not old or not m.group(1).endswith("." + old):
        return "the mTLS url is not under this gateway's name"
    tag = "%d.%s" % (os.getpid(), binascii.hexlify(os.urandom(4)).decode())
    tmp_pem = os.path.join(WEBTERM_DIR, ".agent-mtls.%s.tmp" % tag)
    tmp_prev = os.path.join(WEBTERM_DIR, ".agent-mtls-prev.%s.tmp" % tag)
    tmp_cfg = os.path.join(WEBTERM_DIR, ".agent-json.%s.tmp" % tag)
    try:
        with open(CONFIG_PATH) as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return "agent.json is not an object"
        _write_private(tmp_pem, key.rstrip("\n") + "\n" + cert)
        ssl.create_default_context().load_cert_chain(tmp_pem)        # perechea chiar se potriveşte?
        # Rezerva = ultimul certificat CONFIRMAT (cu care chiar ne-am conectat), nu ultimul primit (audit
        # 3.7.0): un certificat nou, încă nefolosit, nu înlocuieşte o rezervă care ştim că merge.
        keep_prev = (bool(data.get("mtls_url")) and os.path.isfile(MTLS_PEM_PATH)
                     and bool(data.get("mtls_serial")) and data.get("mtls_confirmed") == data.get("mtls_serial"))
        if keep_prev:
            # certificatul curent devine „anterior" (o copie; cel curent rămâne la locul lui până la swap)
            with open(MTLS_PEM_PATH) as f:
                _write_private(tmp_prev, f.read())
            data["mtls_prev_url"] = data["mtls_url"]
        data["mtls_url"], data["mtls_serial"] = url, serial
        _write_private(tmp_cfg, json.dumps(data))
        if keep_prev:
            os.replace(tmp_prev, MTLS_PREV_PATH)
        os.replace(tmp_pem, MTLS_PEM_PATH)
        os.replace(tmp_cfg, CONFIG_PATH)
    except (OSError, ValueError, ssl.SSLError) as e:
        return "could not install the certificate: %s" % type(e).__name__
    finally:
        for path in (tmp_pem, tmp_prev, tmp_cfg):
            try:
                os.unlink(path)
            except OSError:
                pass
    cfg["mtls_serial"] = serial
    if keep_prev:
        cfg["mtls_prev_url"] = data["mtls_prev_url"]
    return ""


def load_config():
    try:
        with open(CONFIG_PATH) as f:
            cfg = json.load(f)
    except (OSError, ValueError) as e:
        sys.stderr.write("cannot read %s: %s\n" % (CONFIG_PATH, e))
        sys.exit(2)
    if "url" not in cfg or "token" not in cfg:
        sys.stderr.write("config must contain url and token\n")
        sys.exit(2)
    return cfg


def acquire_lock():
    fd = os.open(LOCK_PATH, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return None
    os.ftruncate(fd, 0)
    os.write(fd, str(os.getpid()).encode())
    return fd                          # keep open for daemon lifetime


def read_daemon_pid():
    try:
        with open(LOCK_PATH) as f:
            pid = int(f.read().strip() or "0")
    except (OSError, ValueError):
        return None
    if not pid:
        return None
    # if we can flock it, no daemon holds it
    try:
        fd = os.open(LOCK_PATH, os.O_RDWR)
    except OSError:
        return None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)
        return None
    except OSError:
        return pid
    finally:
        os.close(fd)


def agent_hung():
    """G1: True dacă agentul care rulează pare BLOCAT — nu şi-a atins fişierul de
    liveness (ALIVE_PATH) de peste AGENT_HUNG_AFTER. Fişier lipsă → False (agent proaspăt
    care încă nu l-a scris, sau versiune veche pre-v20) ca să nu omorâm un agent sănătos."""
    try:
        return time.time() - os.path.getmtime(ALIVE_PATH) > AGENT_HUNG_AFTER
    except OSError:
        return False


def detach_daemon():
    """Complete daemonization. The first fork happens in main() so the
    original process can wait and confirm the daemon actually came up."""
    os.setsid()
    if os.fork() > 0:
        os._exit(0)
    os.chdir("/")
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    devnull = os.open(os.devnull, os.O_RDONLY)
    os.dup2(devnull, 0)
    os.close(devnull)
    logfd = os.open(LOG_PATH, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        if os.fstat(logfd).st_size > 1024 * 1024:
            os.ftruncate(logfd, 0)
    except OSError:
        pass
    os.dup2(logfd, 1)
    os.dup2(logfd, 2)
    os.close(logfd)


FOREGROUND = False


def _detect_supervision():
    """Best-effort guess of how the agent is kept alive on this host."""
    unit = os.path.expanduser("~/.config/systemd/user/webterm-agent.service")
    if os.path.exists(unit):
        return "systemd --user (webterm-agent.service, Restart=always)"
    try:
        cron = subprocess.run(["crontab", "-l"], stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=5).stdout.decode()
        if "webterm-watchdog" in cron:
            return "cron (@reboot + a watchdog every minute)"
        if "webterm/ptyd.py" in cron:
            return "cron (@reboot)"
    except (OSError, subprocess.TimeoutExpired):
        pass
    return "none detected — manual start"


def print_info():
    pid = read_daemon_pid()
    try:
        home = os.path.expanduser("~")
        shell = pwd.getpwuid(os.getuid()).pw_shell or "/bin/sh"
        user = pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        home, shell, user = os.path.expanduser("~"), "/bin/sh", "?"
    url = "?"
    try:
        with open(CONFIG_PATH) as f:
            url = json.load(f).get("url", "?")
    except (OSError, ValueError):
        pass
    restart = ("systemctl --user restart webterm-agent"
               if "systemd" in _detect_supervision()
               else "python3 %s start" % SELF_PATH)
    print("""\
WebTerm agent (ptyd) v%d
────────────────────────────────────────────────────────
State:            %s
User / shell:     %s  (%s)
Connects to:      %s

Paths:
  Agent:          %s
  Config:         %s
  Log:            %s
  Base directory: %s

Supervision:      %s

Commands:
  status          python3 %s status
  start           python3 %s start
  run             python3 %s run        (foreground, logs to the terminal)
  stop            python3 %s stop
  restart         %s
  info            python3 %s info
  selftest        python3 %s selftest   (import check, prints the version)

File transfer:
  Files uploaded from the interface are saved into the directory you have
  open in the Files panel (default: %s). Navigate or type the path you want
  before uploading — nothing leaves this user account (%s) or its
  permissions.
────────────────────────────────────────────────────────""" % (
        AGENT_VERSION,
        ("running (pid %d)" % pid) if pid else "stopped",
        user, shell, url,
        SELF_PATH, CONFIG_PATH, LOG_PATH, WEBTERM_DIR,
        _detect_supervision(),
        SELF_PATH, SELF_PATH, SELF_PATH, SELF_PATH, restart, SELF_PATH, SELF_PATH,
        home, user))


def _cli_uninstall(assume_yes: bool = False) -> None:
    """`ptyd.py uninstall` — scoate agentul de pe ACEST host.

    Ce face aici: opreşte daemonul, scoate supravegherea (systemd --user / cron), omoară
    serverul tmux al WebTerm (deci sesiunile de pe host se termină) şi şterge `~/.webterm`.

    Ce NU face: nu şterge hostul din WebTerm. Îi spune gateway-ului că a plecat, iar acolo
    apare o confirmare. Motivul e dublu. Unu: poate vrei doar să reinstalezi — atunci
    marcajul dispare singur când agentul se conectează din nou, fără să apeşi nimic. Doi:
    ştergerea din interfaţă duce cu ea numele hostului, forward-urile şi legătura sesiunilor,
    iar dacă ar fi declanşată de aici, oricine are shell pe maşina asta ar putea face hostul
    să dispară din tabloul operatorului. De pe host poţi scoate agentul — nu te opreşte
    nimeni; ce rămâne în evidenţă e o decizie autentificată, luată în UI."""
    print("This removes the WebTerm agent from THIS host:")
    print("  · stops the agent and its supervision (systemd --user / cron)")
    print("  · kills the WebTerm tmux server — sessions on this host end")
    print("  · deletes %s" % WEBTERM_DIR)
    print("The host stays in WebTerm until you confirm there (or reinstall).")
    if not assume_yes:
        try:
            if input("Continue? [y/N] ").strip().lower() not in ("y", "yes"):
                print("Nothing was changed.")
                return
        except (EOFError, KeyboardInterrupt):
            print("\nNothing was changed.")
            return

    # 1) anunţăm gateway-ul CÂT timp mai avem tokenul (ştergem `~/.webterm` la final)
    notified = _notify_uninstalled()
    # 2) oprim daemonul care RULEAZĂ — cât încă există lock-ul (rmtree-ul de mai jos îl
    # şterge). Fără pasul ăsta, pe instalările cu cron nimic nu-l atingea (`systemctl
    # --user disable --now` e no-op acolo): agentul supravieţuia propriei dezinstalări cu
    # tokenul şi conexiunea în memorie, hostul rămânea online (badge-ul „agent removed" nu
    # apărea — e gated pe host offline), iar la următoarea reconectare gateway-ul ştergea
    # singur marcajul. Rezultatul: un host „viu" fără supraveghere, fără tmux şi fără
    # ~/.webterm, pe care nici `ptyd.py stop` nu-l mai găsea (pid-ul plecase cu rmtree).
    pid = read_daemon_pid()
    if pid:
        try:
            os.kill(pid, signal.SIGTERM)
            for _ in range(150):               # ca la `stop`: elegant, până la 15s
                if read_daemon_pid() is None:
                    break
                time.sleep(0.1)
            else:
                os.kill(pid, signal.SIGKILL)
        except OSError:
            print("warning: could not stop the running daemon (pid %s)" % pid)
    # 3) curăţenia locală: acelaşi cod ca op-ul `uninstall` împins din UI
    warnings = Agent.__new__(Agent)._uninstall_agent()
    for w in warnings:
        print("warning: could not clean up %s" % w)
    print("Agent removed from this host.")
    if notified:
        print("WebTerm was notified — confirm there whether to remove the host,")
        print("or just reinstall the agent and the notice clears by itself.")
    else:
        print("Could not reach WebTerm — the host will show as offline there.")


def _notify_uninstalled() -> bool:
    """Spune gateway-ului că agentul a fost scos, autentificat cu tokenul hostului.
    Best-effort: dacă gateway-ul e inaccesibil, dezinstalarea locală merge oricum înainte —
    ar fi absurd să nu poţi scoate agentul de pe maşina ta fiindcă serverul e picat."""
    from urllib.parse import urlparse
    try:
        with open(CONFIG_PATH) as f:
            cfg = json.load(f)
        url = cfg.get("url") or ""
        token = cfg.get("token") or ""
        if not url or not token:
            return False
        base = url.replace("wss://", "https://").replace("ws://", "http://")
        base = base.split("/agent/ws")[0]
        u = urlparse(base)
        host = u.hostname or ""
        port = u.port or (443 if u.scheme == "https" else 80)
        insecure = bool(cfg.get("insecure"))
        pins = cfg.get("cert_pins") or cfg.get("cert_pin")
        pins = pins if isinstance(pins, (list, tuple)) else ([pins] if pins else [])
        pins = [str(x).lower() for x in pins if x]

        # Pin-ul de cert TREBUIE verificat pe ACELAŞI socket pe care pleacă tokenul —
        # altfel un MITM trece de o verificare separată şi interceptează POST-ul (TOCTOU).
        # Vechea variantă folosea `ssl._create_unverified_context()` fără NICIUN pin, deci
        # scurgea Bearer-ul hostului către orice on-path attacker în modul insecure — exact
        # apărarea pe care calea WS (`_check_cert_pin`) o face înainte de a trimite tokenul.
        # (Audit de securitate 2026-08.) Fără pin în modul insecure refuzăm să trimitem:
        # notify-ul e best-effort, deci un eşec e acceptabil, o scurgere de credential nu.
        raw = socket.create_connection((host, port), timeout=10)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if u.scheme == "https":
            ctx = ssl.create_default_context()
            if insecure:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(raw, server_hostname=host)
            if insecure:
                der = sock.getpeercert(binary_form=True) or b""
                peer = hashlib.sha256(der).hexdigest()
                spki = WSClient.spki_pin(der)
                if not pins or not any(
                        hmac.compare_digest(peer, p)
                        or (spki and hmac.compare_digest(spki, p)) for p in pins):
                    sock.close()
                    log("uninstall notify aborted: gateway cert does not match the pin "
                        "(MITM?) or no pin set — token NOT sent")
                    return False
        else:
            sock = raw
        prefix = u.path.rstrip("/")
        req = ("POST %s/agent/uninstalled HTTP/1.1\r\nHost: %s\r\n"
               "Authorization: Bearer %s\r\nContent-Length: 0\r\n"
               "Connection: close\r\n\r\n") % (prefix, host, token)
        sock.sendall(req.encode())
        line = sock.recv(256).split(b"\r\n", 1)[0]
        sock.close()
        return b"200" in line.split()
    except Exception as e:                  # noqa: BLE001 — vezi docstring
        log("could not notify the gateway about the uninstall: %s" % e)
        return False


def main():
    global FOREGROUND
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    cmd = args[0] if args else "start"
    ensure_dir()

    if cmd == "selftest":
        # Rulat de agentul VECHI pe fişierul NOU, înainte de a se suprascrie: dacă ajungem
        # aici, modulul s-a importat integral (constante, regexuri, clase) pe interpretorul
        # ACESTUI host. `compile()` nu poate spune asta — o eroare de import ar fi ucis
        # agentul după înlocuire, iar supravegherea ar fi repornit la infinit acelaşi fişier
        # mort. După înlocuire e prea târziu: codul nou nu porneşte, deci nu se poate repara.
        print("selftest ok v%d" % AGENT_VERSION)
        sys.exit(0)

    if cmd == "status":
        pid = read_daemon_pid()
        print("running (pid %d)" % pid if pid else "not running")
        sys.exit(0 if pid else 1)

    if cmd in ("info", "help"):
        print_info()
        sys.exit(0)

    if cmd == "uninstall":
        _cli_uninstall("-y" in sys.argv[1:] or "--yes" in sys.argv[1:])
        sys.exit(0)

    if cmd == "stop":
        pid = read_daemon_pid()
        if not pid:
            print("not running")
            sys.exit(0)
        os.kill(pid, signal.SIGTERM)
        # oprire elegantă: până la 15s (agentul poate închide conexiuni/sesiuni)
        for _ in range(150):
            if read_daemon_pid() is None:
                print("stopped")
                sys.exit(0)
            time.sleep(0.1)
        # a durat prea mult — forțăm, fără să te punem să faci kill manual
        print("did not stop within 15s, forcing (SIGKILL)…")
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
        for _ in range(50):
            if read_daemon_pid() is None:
                print("stopped (forced)")
                sys.exit(0)
            time.sleep(0.1)
        print("could not stop process %d" % pid)
        sys.exit(1)

    if cmd not in ("run", "start"):
        sys.stderr.write(__doc__)
        sys.exit(2)

    FOREGROUND = cmd == "run"
    cfg = load_config()

    if cmd == "start":
        existing = read_daemon_pid()
        if existing and agent_hung():
            # G1: agentul e viu (ţine lock-ul) dar BLOCAT (liveness stale) → watchdog-ul
            # verifica doar lock-ul, deci un agent hung rămânea offline la infinit. Îl
            # omorâm; sesiunile tmux supravieţuiesc şi sunt re-adoptate de instanţa nouă.
            log("watchdog: agent %d pare blocat (liveness stale) — kill + restart" % existing)
            try:
                os.kill(existing, signal.SIGKILL)
            except OSError:
                pass
            for _ in range(50):            # aşteaptă eliberarea lock-ului (≤5s)
                if read_daemon_pid() is None:
                    break
                time.sleep(0.1)
            existing = read_daemon_pid()
        if existing:
            print("already running (pid %d)" % existing)
            sys.exit(0)
        # forkează daemonul, iar procesul original confirmă că a pornit
        if os.fork() > 0:
            for _ in range(60):          # așteaptă până la 6s să apară în lock
                dp = read_daemon_pid()
                if dp:
                    print("started (pid %d)" % dp)
                    sys.stdout.flush()   # os._exit nu golește buffer-ul
                    os._exit(0)
                time.sleep(0.1)
            sys.stderr.write("started, but no confirmation within 6s; see %s\n" % LOG_PATH)
            sys.stderr.flush()
            os._exit(1)
        detach_daemon()               # copilul devine daemon

    lock_fd = acquire_lock()
    if lock_fd is None:
        log("another instance holds the lock; exiting")
        sys.exit(0)

    log("ptyd v%d starting (pid %d)" % (AGENT_VERSION, os.getpid()))
    Agent(cfg).run()


if __name__ == "__main__":
    main()
