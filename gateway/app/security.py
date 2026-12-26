"""Passwords, web sessions, host tokens, secret vault, brute-force protection."""

import asyncio
import base64
import concurrent.futures
import hashlib
import hmac
import ipaddress
import json
import logging
import re
import secrets
import socket
import sys
import time
from typing import Optional
from urllib.parse import unquote_plus, urlparse

from argon2 import PasswordHasher
from argon2.exceptions import Argon2Error, InvalidHashError, VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from .errors import ApiError
from fastapi import Request, WebSocket

from . import bgtasks, config, db, email_alerts, oidc, totp

log = logging.getLogger("webterm")

# ── Vault (secrete criptate la repaus: token agent, parole/chei SSH) ──────────
_fernet: Optional[Fernet] = None       # FK_legacy (= data/secret din 3.7): valorile fără prefix
_fernet_fk: Optional[Fernet] = None    # FK (3.8, volum protejat): valorile cu prefixul FK_PREFIX
_secret_key: bytes = b""            # subcheie HMAC (token-uri de forward), separată de cheia seifului

# 3.8 (ENCRYPTION-AT-REST.md §12.2, wiring item 4): fiecare valoare scrisă pe un volum protejat
# poartă numele cheii ei. Tokenurile Fernet sunt base64 url-safe (fără ':'), deci prefixul nu se
# poate confunda cu un token. Fără prefix = FK_legacy (tot ce a scris 3.7 și tot ce scrie 3.8 în
# starea legacy, ca o întoarcere la imaginea 3.7 să citească în continuare seiful).
from .legacyvault import FK_LEGACY_PREFIX, FK_PREFIX  # noqa: E402  (o singură sursă)


def _forward_subkey(key: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"webterm/forward-token").derive(key)


def init_crypto(secret: bytes) -> None:
    """Legacy state (3.7 volume, no master key): the vault key is data/secret, unchanged."""
    global _fernet, _fernet_fk, _secret_key
    # L1: separare de scop. Cheia seifului rămâne pe secretul BRUT (schimbarea ei ar face
    # nedecriptabile toate secretele deja stocate). Cheia HMAC de forward e o subcheie derivată
    # cu HKDF, ca aceleași 32 de octeți să nu servească simultan drept cheie Fernet și cheie HMAC.
    # (Doar cookie-urile de forward existente se invalidează — au TTL scurt și se rotesc oricum.)
    _fernet = Fernet(base64.urlsafe_b64encode(secret))
    _fernet_fk = None
    _secret_key = _forward_subkey(secret)


def init_crypto_keyring(fk_legacy: Optional[bytes], fk: bytes) -> None:
    """Protected / reduced state (keys.wtk opened). New values are written under FK with the
    FK_PREFIX; unprefixed values decrypt only with FK_legacy (absent on a volume that was never
    3.7). The choice follows the prefix, never a retry on failure.

    INV-14 (docs/design/INVARIANTS.md): the key is chosen by the value's prefix and the boot
    state; a value that names a key this process does not hold is an error, never a fallback.

    The forward-token HMAC keeps its 3.7 derivation from FK_legacy while FK_legacy exists, so
    the migration does not invalidate live forward tokens; a fresh protected install derives it
    from FK. Moving it to FK belongs to the later re-encryption job (§12.2), which must then
    invalidate the forward tokens explicitly."""
    global _fernet, _fernet_fk, _secret_key
    if not isinstance(fk, (bytes, bytearray)) or len(fk) != 32:
        raise ValueError("FK missing from the keyring")
    _fernet = Fernet(base64.urlsafe_b64encode(fk_legacy)) if fk_legacy else None
    _fernet_fk = Fernet(base64.urlsafe_b64encode(bytes(fk)))
    _secret_key = _forward_subkey(bytes(fk_legacy) if fk_legacy else bytes(fk))


# ── Token-uri de forward (auth pe subdomeniile de port-forward) ───────────────
# HMAC legat de slug + expirare. Semnat pe domeniul principal (unde e sesiunea),
# validat pe subdomeniu. Nu se poate forja fără cheie și nu se poate replay pe alt
# forward (slug-ul intră în semnătură).
FORWARD_TOKEN_TTL = 12 * 3600

# M3: token-urile de forward sunt HMAC pe slug+exp, fără legătură cu sesiunea web — la logout
# rămâneau valide până expirau (12h), deci un cookie furat + un token de forward încă mergea după
# ce „ieșeai". Legăm un epoch în semnătură: bumpat la logout / schimbare de parolă → invalidează
# INSTANT toate token-urile de forward. Epoch-ul e efemer (per proces): un restart de gateway le
# invalidează oricum (mai sigur decât să persiste).
_forward_epoch: str = secrets.token_hex(8)

# …dar epoch-ul singur e GLOBAL, iar de la conturile multiple asta însemna că logout-ul lui A
# rupea tunelurile lui B. Share-urile au primit deja tratamentul ăsta (`shares.revoke_all_shares`
# ia un `owner_email`); token-urile de forward au rămas în urmă, în ACELAŞI handler de logout.
# Semnalat de un audit extern, ca „DoS colateral pe tuneluri".
#
# Deci două epoci, ambele în semnătură:
#   · cea globală — pentru cazurile care CHIAR trebuie să lovească pe toată lumea: ştergerea unui
#     forward (slug-ul se reciclează), marcarea unui host ca „cere 2FA";
#   · una per cont — bumpată la logout şi la rotirea parolei (3.9.1: era globală, deci parola
#     schimbată de orice cont rupea tunelurile tuturor), ca să moară numai biletele acelui cont.
# Ca să ştim a cui e biletul la validare, contul intră în token (`exp.uid.sig`) ŞI în mesajul
# semnat: un uid schimbat de mână strică semnătura, nu deschide biletul altcuiva.
_forward_epoch_user: dict[int, str] = {}


def bump_forward_epoch(user_id: Optional[int] = None) -> None:
    """Fără argument: invalidează TOATE biletele de forward din instanţă.
    Cu `user_id`: doar biletele emise de acel cont."""
    global _forward_epoch
    if user_id is None:
        _forward_epoch = secrets.token_hex(8)
        _forward_epoch_user.clear()
    else:
        _forward_epoch_user[user_id] = secrets.token_hex(8)


def _forward_msg(slug: str, exp: int, uid: int) -> bytes:
    return b"wtfwd:%s:%d:%d:%s:%s" % (
        slug.encode(), exp, uid, _forward_epoch.encode(),
        _forward_epoch_user.get(uid, "").encode())


def make_forward_token(slug: str, user_id: int, ttl: int = FORWARD_TOKEN_TTL) -> str:
    exp = int(time.time()) + ttl
    sig = hmac.new(_secret_key, _forward_msg(slug, exp, user_id), hashlib.sha256).hexdigest()
    return "%d.%d.%s" % (exp, user_id, sig)


def forward_token_uid(token: Optional[str], slug: str) -> Optional[int]:
    """Contul care a emis biletul `exp.uid.sig`, sau None dacă biletul lipseşte, e expirat ori
    nu e semnat pentru acest slug. `uid` e crezut DOAR după ce semnătura a trecut: el intră în
    mesajul HMAC, deci un uid rescris de mână strică semnătura, nu împrumută fereastra de
    step-up a altui cont. Pe subdomeniul de forward e singura identitate pe care o avem —
    cookie-ul de sesiune e `__Host-`, host-only, şi nu ajunge niciodată acolo."""
    if not token:
        return None
    parts = token.split(".")
    if len(parts) != 3:
        return None
    exp_s, uid_s, sig = parts
    try:
        exp, uid = int(exp_s), int(uid_s)
    except ValueError:
        return None
    if exp < time.time():
        return None
    expected = hmac.new(_secret_key, _forward_msg(slug, exp, uid), hashlib.sha256).hexdigest()
    return uid if hmac.compare_digest(sig, expected) else None


def verify_forward_token(token: Optional[str], slug: str) -> bool:
    return forward_token_uid(token, slug) is not None


def encrypt_secret(plaintext: str) -> str:
    """Criptează un secret pentru stocare (Fernet = AES-CBC + HMAC autentificat). Volum protejat:
    sub FK, cu prefixul FK_PREFIX; legacy: sub data/secret, fără prefix (exact ca 3.7)."""
    if _fernet_fk is not None:
        return FK_PREFIX + _fernet_fk.encrypt(plaintext.encode()).decode()
    if _fernet is None:
        raise RuntimeError("the vault key is not loaded")
    return _fernet.encrypt(plaintext.encode()).decode()


def decrypt_secret(blob: str) -> str:
    """Decriptează după PREFIX (§12.2): `FK:` → FK, `FKL:` sau fără prefix → FK_legacy. O valoare
    care numește o cheie pe care procesul n-o are ridică InvalidToken (niciun fallback)."""
    if blob.startswith(FK_PREFIX):
        if _fernet_fk is None:
            raise InvalidToken
        return _fernet_fk.decrypt(blob[len(FK_PREFIX):].encode()).decode()
    if blob.startswith(FK_LEGACY_PREFIX):
        blob = blob[len(FK_LEGACY_PREFIX):]
    if _fernet is None:
        raise InvalidToken
    return _fernet.decrypt(blob.encode()).decode()

# F-04: hashing-ul de parole are executor PROPRIU. Pe pool-ul implicit al asyncio
# (min(32, cpu+4) fire) stă tot I/O-ul off-loadat: `read_tail`, `fsync`-ul de transcript,
# statistici de stocare, căutarea, backup/VACUUM, KDF-urile de semnare. O rafală de login-uri
# neautentificate — plafonul se consultă ÎNAINTE de a înregistra eşecul, deci un val
# concurent trece tot — satura pool-ul şi opreau persistenţa terminalelor vii, la ~64 MiB
# de RAM tranzitoriu per verificare. Două fire: ghicirea rămâne serializată, iar restul
# aplicaţiei nu simte nimic.
_pw_pool = concurrent.futures.ThreadPoolExecutor(max_workers=2, thread_name_prefix="wt-pw")


async def verify_password_async(password: str, password_hash: str) -> bool:
    return await asyncio.get_running_loop().run_in_executor(
        _pw_pool, verify_password, password, password_hash)


async def dummy_verify_async() -> None:
    await asyncio.get_running_loop().run_in_executor(_pw_pool, dummy_verify)


async def hash_password_async(password: str) -> str:
    return await asyncio.get_running_loop().run_in_executor(_pw_pool, hash_password, password)


_ph = PasswordHasher()
# fixed hash used to keep login timing constant when the email doesn't exist
_DUMMY_HASH = _ph.hash("webterm-timing-equalizer")

WEB_SESSION_TTL = config.WEB_SESSION_TTL
# L2: pe lângă TTL-ul absolut, o sesiune inactivă atâtea secunde e invalidată (front-door-ul e un
# root shell pe flotă → o sesiune uitată deschisă zile e prea generoasă). „Slide"-uim last_seen la
# folosire, dar throttled, ca să nu scriem în DB la fiecare cerere. Ambele valori se pot strânge
# din env (WEBTERM_SESSION_TTL_DAYS / WEBTERM_SESSION_IDLE_HOURS) — vezi config.
WEB_SESSION_IDLE = config.WEB_SESSION_IDLE
_SLIDE_INTERVAL = 120
# __Host- prefix (requires Secure + Path=/ + no Domain) blocks subdomain
# cookie injection; usable only over https
COOKIE_NAME = "__Host-wt_session" if config.PUBLIC_URL.startswith("https://") else "wt_session"
COOKIE_SECURE = config.PUBLIC_URL.startswith("https://")


def hash_password(password: str) -> str:
    return _ph.hash(password)


_bad_hash_logged = False


def verify_password(password: str, password_hash: str) -> bool:
    global _bad_hash_logged
    try:
        _ph.verify(password_hash, password)
        return True
    except VerifyMismatchError:
        return False
    except (InvalidHashError, Argon2Error) as e:
        # Hash corupt / format necunoscut (InvalidHashError, VerificationError): tratat ca
        # parolă greşită, nu ca 500 — altfel un rând stricat în DB transformă login-ul/step-up-ul
        # într-o eroare de server (şi un oracol „hash-ul acestui cont e invalid"). Logăm o
        # singură dată la warning, ca adminul să afle, fără să inundăm logul la fiecare încercare.
        if not _bad_hash_logged:
            _bad_hash_logged = True
            log.warning("verify_password: stored password hash is invalid (%s) — "
                        "treated as a mismatch; reset the account's password", type(e).__name__)
        return False


def dummy_verify() -> None:
    """Burn the same time as a real verify so a missing user can't be told
    apart from a wrong password by timing."""
    try:
        _ph.verify(_DUMMY_HASH, "definitely-wrong")
    except VerifyMismatchError:
        pass


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def new_token() -> str:
    return secrets.token_urlsafe(32)


def tokens_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a, b)


def _peer_is_trusted(peer: str) -> bool:
    """Doar un peer din reţea privată/loopback poate fi „proxy-ul nostru".

    `X-Forwarded-For` e scris de client dacă cererea ajunge DIRECT la aplicaţie (port expus,
    hop-uri configurate greşit, container accesibil în reţea). Atunci antetul nu spune nimic
    despre client — spune ce a vrut clientul să scriem în jurnal, în rate-limit şi în lockout.
    Într-un deployment normal proxy-ul e pe reţeaua docker, deci privat. Semnalat de un audit
    extern, 2026-08-06."""
    try:
        ip = ipaddress.ip_address(peer)
    except ValueError:
        return False
    if config.TRUSTED_PROXY_HOSTS and peer in _proxy_host_ips():
        return True
    if config.TRUSTED_PROXY_CIDRS:
        # listă explicită → strict. Un CIDR invalid nu deschide poarta: îl ignorăm, iar dacă
        # niciunul nu se potriveşte, antetul nu e crezut (fail-closed).
        for cidr in config.TRUSTED_PROXY_CIDRS:
            try:
                if ip in ipaddress.ip_network(cidr, strict=False):
                    return True
            except ValueError:
                continue
        return False
    if config.TRUSTED_PROXY_HOSTS:
        return False
    # DEFAULT fail-closed (audit 2026-10-05): fără CIDR-uri configurate NU mai credem automat
    # orice peer privat/loopback. Un `X-Forwarded-For` crezut de la un peer necontrolat lasă
    # clientul să-şi aleagă „IP-ul real" — scapă de propriul lockout sau îl provoacă pe al
    # altcuiva — iar „privat" nu înseamnă „proxy-ul nostru" (alt container, alt host din LAN pot
    # fi şi ele private). Când lista e goală folosim peer-ul direct al socketului (vezi
    # `client_ip`) şi notăm O SINGURĂ dată, ca operatorul să ştie că trebuie să seteze
    # `WEBTERM_TRUSTED_PROXY_CIDRS` cu CIDR-ul proxy-ului lui.
    _note_xff_untrusted()
    return False


_xff_note_logged = False
_proxy_ips: tuple[float, frozenset] | None = None
_PROXY_DNS_TTL = 60.0


def _proxy_host_ips() -> frozenset:
    """IP-urile la care se rezolvă acum `WEBTERM_TRUSTED_PROXY_HOSTS` (cache 60 s — un proxy
    recreat primeşte alt IP). În docker rezolvă DNS-ul încorporat (127.0.0.11), deci e local şi
    rapid. Un nume care nu se rezolvă nu adaugă nimic: fail-closed, nu deschis."""
    global _proxy_ips
    now = time.monotonic()
    if _proxy_ips is not None and now - _proxy_ips[0] < _PROXY_DNS_TTL:
        return _proxy_ips[1]
    ips = set()
    for host in config.TRUSTED_PROXY_HOSTS:
        try:
            for info in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP):
                ips.add(info[4][0])
        except OSError:
            log.warning("WEBTERM_TRUSTED_PROXY_HOSTS: %r nu se rezolvă — antetul nu e crezut de la el", host)
    _proxy_ips = (now, frozenset(ips))
    return _proxy_ips[1]


def _note_xff_untrusted() -> None:
    global _xff_note_logged
    if _xff_note_logged:
        return
    _xff_note_logged = True
    log.info("WEBTERM_TRUSTED_PROXY_CIDRS nesetat: X-Forwarded-For/CF-Connecting-IP NU sunt "
             "crezute; folosesc IP-ul direct al peer-ului pentru rate-limit/lockout. "
             "Setează CIDR-ul reverse-proxy-ului tău (ex. 172.18.0.0/16) ca să foloseşti antetul.")


def client_ip(request: Request) -> str:
    """Real client IP behind the trusted reverse proxy. X-Forwarded-For is
    client-spoofable on the left; only the last N hops (the proxies you run)
    are authoritative, so we count `TRUSTED_PROXY_HOPS` from the right. Behind
    Cloudflare, CF-Connecting-IP is un-spoofable and preferred.

    Eşuăm ÎNCHIS când antetul are mai puţine intrări decât hop-uri de încredere: înainte,
    `max(0, len-hops)` întorcea în cazul ăsta PRIMA valoare — adică exact ce a scris clientul.
    Cine putea ajunge direct la aplicaţie (hop-uri configurate greşit, port expus, container
    accesibil în reţea) îşi putea alege „IP-ul real": scăpa de propriul lockout sau îl provoca
    pe al altcuiva. Fără destule intrări, singura valoare de încredere e peer-ul socketului."""
    peer = request.client.host if request.client else ""
    # CF-Connecting-IP e la fel de scriibil de client ca X-Forwarded-For dacă cererea ajunge
    # DIRECT la aplicaţie. Ramura XFF de mai jos a fost înăsprită; asta rămăsese asimetric
    # deschisă — un audit intern a prins-o. Acelaşi gard pe ambele.
    if config.TRUST_CF_CONNECTING_IP and _peer_is_trusted(peer):
        cf = request.headers.get("cf-connecting-ip")
        if cf:
            return cf.strip()
    xff = request.headers.get("x-forwarded-for") if _peer_is_trusted(peer) else None
    if xff:
        parts = [p.strip() for p in xff.split(",") if p.strip()]
        # `>=`, nu `max(0, ...)`: mai puţine intrări decât hop-uri = antet incomplet sau
        # forjat, deci nu-l credem deloc (vezi docstring).
        if len(parts) >= config.TRUSTED_PROXY_HOPS:
            # the client as seen by the outermost proxy we trust
            return parts[len(parts) - config.TRUSTED_PROXY_HOPS]
    return request.client.host if request.client else "?"


def client_ip_ws(ws) -> str:
    """La fel ca client_ip, dar pentru un WebSocket (agent_ws) — are `.headers` şi `.client`."""
    ws_peer = ws.client.host if ws.client else ""
    if config.TRUST_CF_CONNECTING_IP and _peer_is_trusted(ws_peer):   # aceeaşi paritate ca în client_ip
        cf = ws.headers.get("cf-connecting-ip")
        if cf:
            return cf.strip()
    xff = ws.headers.get("x-forwarded-for") if _peer_is_trusted(ws_peer) else None
    if xff:
        parts = [p.strip() for p in xff.split(",") if p.strip()]
        if len(parts) >= config.TRUSTED_PROXY_HOPS:      # fail-closed, ca în client_ip
            return parts[len(parts) - config.TRUSTED_PROXY_HOPS]
    return ws.client.host if ws.client else "?"


# Numele de parametri care poartă un factor sau o parolă. În URL ajung în jurnalele de acces ale
# proxy-urilor (Traefik, nginx, uvicorn), în istoricul browserului şi în `Referer`. Niciun client
# al nostru nu le trimite aşa (factorul merge în corpul JSON sau prin POST /stepup), deci un URL
# care le poartă e un client greşit sau o încercare: refuzăm explicit, ca greşeala să se vadă
# imediat în loc să „meargă" şi să lase parola prin loguri. Comparaţia e pe nume în litere mici
# (fail closed: `Password=` e la fel de vizibil în log ca `password=`).
# Aceleaşi familii ca scanarea de rute din tests/no_creds_in_url_test.py (CRED_RE). Doar sub /api/:
# biletul de forward `t` (/__wtfwd/auth) şi SCIM (/scim/v2, `filter`) nu trec pe aici, iar
# `code`-ul OAuth de pe /api/backup/cloud/callback nu e în listă (e fluxul standard, single-use).
CREDENTIAL_QUERY_PARAMS = frozenset({
    "password", "passwd", "current_password", "new_password", "passphrase",
    "stepup_password", "stepup_totp", "stepup_grant", "totp", "totp_code", "otp",
    "recovery_code", "email_code", "secret", "client_secret", "token", "api_token",
    "access_token", "refresh_token",
})


def _query_names(raw: bytes) -> set:
    """Numele parametrilor din query-ul BRUT, separate şi pe `;`, nu doar pe `&`: unele proxy-uri şi
    framework-uri le tratează la fel, deci `?a=1;password=x` trebuie prins chiar dacă Starlette îl
    vede ca o singură valoare. Numele se decodează (`pass%77ord`) şi se compară în litere mici."""
    names = set()
    for part in re.split(r"[&;]", raw.decode("latin-1")):
        name = part.split("=", 1)[0]
        if name:
            names.add(unquote_plus(name).strip().lower())
    return names


def refuse_credentials_in_url(request: Request) -> None:
    """400 `auth.credentialsInUrl` dacă o cerere /api/ poartă o credenţială în query string.
    Mesajul numeşte doar parametrul, NICIODATĂ valoarea (nu o logăm, nu o întoarcem)."""
    if not request.url.path.startswith("/api/"):
        return
    names = sorted(_query_names(request.scope.get("query_string") or b"") & CREDENTIAL_QUERY_PARAMS)
    if names:
        log.warning("refused credentials in the URL: %s %s param=%s",
                    request.method, request.url.path, ",".join(names))
        raise ApiError(400, "auth.credentialsInUrl",
                       "credentials must not be sent in the URL; send them in the JSON body "
                       "or open the step-up window with POST /api/hosts/{id}/stepup",
                       vars={"param": names[0]})


# Rutele care DESCHID o sesiune fără să aibă încă un cookie: garda CSRF din main.py (care cere
# Origin doar cererilor cu cookie) nu le vedea, iar /api/login îşi citeşte singur corpul, deci un
# POST text/plain (fără preflight) de pe orice pagină ajungea la el: login CSRF şi blocarea IP-ului
# victimei 15 minute cu cinci parole greşite (audit 2026-11-29 #8).
_AUTH_ENTRY = ("/api/login", "/api/setup", "/api/webauthn/login/")
# Lansarea semnată (SIGNED-LAUNCH.md) deschide şi ea o sesiune fără cookie: aceeaşi gardă. Prefixul
# acoperă şi pasul al doilea factor (/api/launch/verify) şi confirmarea legăturii.
_AUTH_ENTRY_LAUNCH = ("/api/launch", "/api/launch/")


def refuse_cross_site_auth(request: Request) -> None:
    """403 `auth.crossSite` pentru un `Origin` prezent şi străin, 415 `auth.jsonRequired` pentru un
    corp care nu e JSON. Fără `Origin` (curl, scripturi de provisioning) trece: acelea nu sunt un
    browser păcălit de altă pagină. Originea proprie = PUBLIC_URL sau gazda cererii, ca la CSRF."""
    path = request.url.path
    if request.method != "POST" or not (path in _AUTH_ENTRY[:2] or path.startswith(_AUTH_ENTRY[2])
                                        or path == _AUTH_ENTRY_LAUNCH[0]
                                        or path.startswith(_AUTH_ENTRY_LAUNCH[1])):
        return
    origin = request.headers.get("origin")
    if origin is not None:
        ours = {urlparse(config.PUBLIC_URL).netloc.lower()}
        host_hdr = (request.headers.get("host") or "").lower()
        if host_hdr:
            ours.add(host_hdr)
        if urlparse(origin).netloc.lower() not in ours:
            log.warning("cross-site sign-in refused: %s origin=%r", path, origin[:80])
            raise ApiError(403, "auth.crossSite", "sign-in requests from another site are refused")
    # un POST fără corp (cererea de opţiuni passkey a paginii de login) nu are ce „contrabanda"
    has_body = (request.headers.get("content-length") or "0").strip() not in ("", "0") \
        or bool(request.headers.get("transfer-encoding"))
    ctype = (request.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
    if has_body and ctype != "application/json":
        raise ApiError(415, "auth.jsonRequired", "the request body must be JSON (Content-Type: application/json)")


def _sso_max_age() -> float:
    """3.6.5: vârsta absolută maximă (secunde) a sesiunii unui cont legat de SSO; 0 = fără."""
    return float(config.OIDC_SESSION_MAX_HOURS or 0) * 3600


def _sso_session_too_old(user, created, now: float) -> bool:
    """WEBTERM_OIDC_SESSION_MAX_HOURS: sesiunea unui cont legat de SSO (`sso_subject`) mai veche
    decât limita nu mai e valabilă — trebuie un login SSO proaspăt, care re-sincronizează
    grupurile. `created` lipsă/necitibil = prea veche (fail closed)."""
    lim = _sso_max_age()
    if not lim or user is None or not user["sso_subject"]:
        return False
    try:
        return now - float(created) > lim
    except (TypeError, ValueError):
        return True


async def sso_session_seconds_left(token: Optional[str], user) -> Optional[float]:
    """Cât mai are de trăit sesiunea (cookie `token`) a unui cont legat de SSO sub
    WEBTERM_OIDC_SESSION_MAX_HOURS; None = limita nu se aplică. Folosit ca plafon pentru
    biletele derivate din sesiune (forward). Sesiune negăsită = 0 (fail closed).

    Deliberat FĂRĂ bump de epocă de forward când sesiunea expiră: biletele ei mor singure la
    plafon, iar un bump per cont ar omorî şi biletele emise din sesiunea NOUĂ a omului (un tab
    vechi care tot loveşte cu cookie-ul expirat le-ar invalida la nesfârşit). Biletele emise
    înainte ca limita să fie pornită nu supravieţuiesc: setarea cere restart, iar epoca de
    forward e per proces."""
    lim = _sso_max_age()
    if not lim or user is None or not user["sso_subject"]:
        return None
    if not token:
        return 0.0
    row = await db.fetchone("SELECT created, expires FROM web_sessions WHERE token_hash=?",
                            sha256_hex(token))
    if not row:
        return 0.0
    try:
        end = min(float(row["expires"]), float(row["created"]) + lim)
    except (TypeError, ValueError):
        return 0.0
    return max(0.0, end - time.time())


LOGIN_METHODS = ("password", "password_2fa", "passkey", "sso", "launch")


async def create_web_session(user_id: int, user_agent: str = "",
                             device_new: bool = False, method: str = "") -> str:
    """A new web session (cookie). `method` = how the person just signed in (one of
    LOGIN_METHODS): stamped on the account as its last sign-in (3.6.10, Settings → Users &
    roles). Empty = not a sign-in (tests, internal sessions): nothing is stamped."""
    # 3.6.11: un cont dezactivat (SCIM) nu primeşte nicio sesiune, indiferent pe ce cale de login
    # a ajuns aici — apărare în adâncime; fiecare cale refuză oricum înainte, cu mesajul ei.
    u0 = await db.fetchone("SELECT COALESCE(disabled, 0) AS d FROM users WHERE id=?", user_id)
    if u0 is None or u0["d"]:
        raise ApiError(403, "auth.accountDisabled",
                       "this account is disabled; an Owner can re-enable it")
    token = new_token()
    now = time.time()
    expires = now + WEB_SESSION_TTL
    if _sso_max_age():
        u = await db.fetchone("SELECT sso_subject FROM users WHERE id=?", user_id)
        if u is not None and u["sso_subject"]:
            expires = min(expires, now + _sso_max_age())
    await db.execute(
        "INSERT INTO web_sessions(token_hash, user_id, created, expires, user_agent, last_seen,"
        " device_new) VALUES(?,?,?,?,?,?,?)",
        sha256_hex(token), user_id, now, expires, user_agent[:200], now,
        1 if device_new else 0)
    if method in LOGIN_METHODS:
        await db.execute("UPDATE users SET last_login=?, last_login_method=? WHERE id=?",
                         now, method, user_id)
    return token


async def session_is_new_device(request: Request) -> bool:
    """A pornit sesiunea asta de pe un loc nemaivăzut la un login al contului?

    Citim ştampila pusă la login, nu tabela `seen_logins`: login-ul reuşit ÎNREGISTRAEZĂ IP-ul,
    deci o interogare de aici ar răspunde mereu „cunoscut" şi verificarea ar arăta că
    funcţionează fără să facă nimic. Verdictul e îngheţat când era încă adevărat."""
    tok = request.cookies.get(COOKIE_NAME)
    if not tok:
        return False
    row = await db.fetchone(
        "SELECT device_new FROM web_sessions WHERE token_hash=?", sha256_hex(tok))
    return bool(row and row["device_new"])


# ── Coduri de confirmare pe email (schimbări de credenţiale de pe un loc nou) ─
# Un cod, nu un link: link-ul e clicabil din inboxul oricui a ajuns la el, iar scanerele de
# mail îl pot deschide singure — adică pot consuma un token single-use înainte să-l vezi tu.
# Codul se tastează în pagina în care eşti deja, deci dovedeşte şi accesul la inbox, şi că eşti
# omul care a pornit acţiunea.
EMAIL_CODE_TTL = 600.0
EMAIL_CODE_MAX_ATTEMPTS = 5


async def issue_email_challenge(user_id: int, purpose: str) -> Optional[str]:
    code = "%06d" % secrets.randbelow(1_000_000)
    now = time.time()
    issued = await db.execute_returning(
        "INSERT INTO email_challenges(user_id, purpose, code_hash, created, expires, attempts)"
        " VALUES(?,?,?,?,?,0) ON CONFLICT(user_id, purpose) DO UPDATE SET"
        " code_hash=excluded.code_hash, created=excluded.created, expires=excluded.expires,"
        " attempts=CASE WHEN email_challenges.expires<=excluded.created THEN 0 ELSE email_challenges.attempts END"
        " WHERE email_challenges.expires<=excluded.created OR (excluded.created-email_challenges.created>=60"
        " AND email_challenges.attempts<?) RETURNING user_id",
        user_id, purpose, sha256_hex(code), now, now + EMAIL_CODE_TTL, EMAIL_CODE_MAX_ATTEMPTS)
    return code if issued else None


async def consume_email_challenge(user_id: int, purpose: str, code: str) -> bool:
    """Single-use, expirat după 10 minute, cel mult 5 încercări. Incrementarea şi citirea sunt
    o singură instrucţiune: altfel două cereri concurente citeau acelaşi contor şi plafonul
    devenea decorativ (6 cifre se ghicesc dacă ai voie să încerci de un milion de ori)."""
    row = await db.execute_returning(
        "UPDATE email_challenges SET attempts = attempts + 1"
        " WHERE user_id=? AND purpose=? AND expires > ? AND attempts < ?"
        " RETURNING code_hash", user_id, purpose, time.time(), EMAIL_CODE_MAX_ATTEMPTS)
    if not row:
        return False
    if not tokens_equal(row["code_hash"], sha256_hex((code or "").strip())):
        return False
    consumed = await db.execute_returning(
        "DELETE FROM email_challenges WHERE user_id=? AND purpose=? AND code_hash=? RETURNING user_id",
        user_id, purpose, row["code_hash"])
    return consumed is not None


async def user_for_token(token: Optional[str]):
    if not token:
        return None
    now = time.time()
    th = sha256_hex(token)
    ws = await db.fetchone(
        "SELECT user_id, created, expires, last_seen FROM web_sessions WHERE token_hash=?"
        " AND expires > ?", th, now)
    if not ws:
        return None
    # L2: idle-expiry. last_seen NULL = sesiune dinainte de migrație → o tratăm ca proaspătă
    # (nu deconectăm pe toată lumea la deploy); prima folosire îi setează last_seen.
    last = ws["last_seen"]
    if last is not None and now - last > WEB_SESSION_IDLE:
        await db.execute("DELETE FROM web_sessions WHERE token_hash=?", th)
        return None
    user = await db.fetchone("SELECT * FROM users WHERE id=?", ws["user_id"])
    # 3.6.11: contul dezactivat (sau dispărut) — sesiunea nu mai deschide nimic
    if user is None or user["disabled"]:
        await db.execute("DELETE FROM web_sessions WHERE token_hash=?", th)
        return None
    # 3.6.5: şi sesiunile create ÎNAINTE de setarea limitei (expires-ul lor e cel vechi)
    if _sso_session_too_old(user, ws["created"], now):
        await db.execute("DELETE FROM web_sessions WHERE token_hash=?", th)
        return None
    if last is None or now - last > _SLIDE_INTERVAL:      # slide throttled (nu un write/cerere)
        await db.execute("UPDATE web_sessions SET last_seen=? WHERE token_hash=?", now, th)
    return user


async def web_session_hash_valid(token_hash: str) -> bool:
    """`session_valid`, dar după hash-ul tokenului (ce păstrăm despre o sesiune web): ACELEAŞI
    criterii, fără glisare de `last_seen` — există, n-a expirat absolut, nici la inactivitate, contul
    există şi nu e dezactivat, iar o sesiune SSO nu trece de WEBTERM_OIDC_SESSION_MAX_HOURS. Înainte
    lipsea regula SSO (audit 3.9.1, L2): un link live dat de pe un dispozitiv SSO prea vechi pentru
    validatorul normal se deschidea încă."""
    now = time.time()
    ws = await db.fetchone(
        "SELECT w.last_seen, w.created, u.sso_subject, u.id AS uid, u.disabled FROM web_sessions w"
        " LEFT JOIN users u ON u.id = w.user_id WHERE w.token_hash=? AND w.expires > ?",
        token_hash, now)
    return bool(ws) and _web_session_row_ok(ws, now)


def _web_session_row_ok(ws, now: float) -> bool:
    """Criteriile unei sesiuni web valide, pe rândul deja citit (unul sau un lot)."""
    if ws["uid"] is None or ws["disabled"]:                  # 3.6.11: cont dezactivat / şters
        return False
    last = ws["last_seen"]
    if last is not None and now - last > WEB_SESSION_IDLE:
        return False
    if _sso_session_too_old(ws, ws["created"], now):      # 3.6.5: WEBTERM_OIDC_SESSION_MAX_HOURS
        return False
    return True


async def valid_web_session_hashes(token_hashes) -> set:
    """`web_session_hash_valid` pentru un LOT de hash-uri, câte 500 într-o interogare (verificare
    finală 3.9.1, L3: sweep-ul linkurilor live făcea o citire per link, la fiecare ciclu). Întoarce
    submulţimea validă; aceleaşi criterii, fără glisare."""
    hs = sorted({h for h in token_hashes if h})
    now = time.time()
    ok: set = set()
    for i in range(0, len(hs), 500):
        chunk = hs[i:i + 500]
        rows = await db.fetchall(
            "SELECT w.token_hash, w.last_seen, w.created, u.sso_subject, u.id AS uid, u.disabled"
            " FROM web_sessions w LEFT JOIN users u ON u.id = w.user_id"
            " WHERE w.expires > ? AND w.token_hash IN (%s)" % ",".join("?" * len(chunk)), now, *chunk)
        ok |= {r["token_hash"] for r in rows if _web_session_row_ok(r, now)}
    return ok


async def session_valid(token: Optional[str]) -> bool:
    """Revalidare pentru WS-uri de lungă durată: sesiunea încă există, nu e expirată şi nu e
    idle-expired — FĂRĂ a aluneca `last_seen` (altfel un WS deschis ar ţine sesiunea vie la
    nesfârşit). Slide-ul rămâne pe cererile HTTP reale (poll-ul de stare). Prinde logout
    (rândul e şters de `destroy_web_session`) şi idle-expiry pe un socket deja deschis.
    Un singur set de criterii cu `web_session_hash_valid` (L2)."""
    if not token:
        return False
    return await web_session_hash_valid(sha256_hex(token))


async def require_user(request: Request):
    user = await user_for_token(request.cookies.get(COOKIE_NAME))
    if not user:
        raise ApiError(401, "auth.required", "not authenticated")
    return user


# ── Token-uri de automatizare ────────────────────────────────────────────────
# Un token NU e un cont: nu poate crea conturi, nu atinge cheia de semnare, nu descarcă
# backup-uri (ar conţine cheia seifului) şi nu poate deschide share-uri. Endpoint-urile care
# îl acceptă sunt marcate EXPLICIT (listă albă), iar hosturile cu `require_2fa` rămân
# inaccesibile prin token, fiindcă step-up-ul cere o cheie fizică.
TOKEN_PREFIX = "wt_"


# 3.6.38: cine vrea să afle de tokenurile API respinse (edgeguard îl setează la import). Un cârlig, nu
# un import: security stă sub edgeguard în straturi (tests/import_layers_test.py).
on_bad_api_token = None


def _bad_api_token(request) -> None:
    if on_bad_api_token is None:
        return
    st = getattr(request, "state", None)
    if st is not None:
        if getattr(st, "_bad_api_token_noted", False):   # authz + auditul o citesc pe aceeaşi cerere
            return
        try:
            st._bad_api_token_noted = True
        except Exception:                  # noqa: BLE001
            pass
    try:
        on_bad_api_token(client_ip(request))
    except Exception:                      # noqa: BLE001 — numărătoarea nu strică autentificarea
        pass


async def api_token_principal(request: Request):
    """Întoarce dict-ul token-ului dacă cererea poartă un Bearer valid, altfel None."""
    auth = request.headers.get("authorization") or ""
    if not auth.lower().startswith("bearer "):
        return None
    raw = auth[7:].strip()
    if not raw.startswith(TOKEN_PREFIX):
        _bad_api_token(request)
        return None
    row = await db.fetchone("SELECT * FROM api_tokens WHERE token_hash=?", sha256_hex(raw))
    if not row or row["expires"] < time.time():
        _bad_api_token(request)
        return None
    # 3.6.11: tokenul unui cont dezactivat nu mai e un principal (authz îl golea oricum de drepturi;
    # aici nici nu mai trece de autentificare — şi nu-i mai actualizăm `last_used`)
    if row["created_by_id"] and await db.fetchone(
            "SELECT 1 FROM users WHERE id=? AND COALESCE(disabled, 0)<>0", row["created_by_id"]):
        return None
    # `last_used` e util la audit („tokenul ăsta mai e folosit?"), dar nu merită o scriere la
    # fiecare cerere: îl actualizăm cel mult o dată pe minut.
    if not row["last_used"] or time.time() - row["last_used"] > 60:
        await db.execute("UPDATE api_tokens SET last_used=? WHERE id=?", time.time(), row["id"])
    return dict(row)


def token_scopes(tok: dict) -> set:
    return {s.strip() for s in (tok.get("scopes") or "").split(",") if s.strip()}


async def require_user_ws(websocket: WebSocket):
    return await user_for_token(websocket.cookies.get(COOKIE_NAME))


# Cât trebuie să dureze ca o adresă să devină „un loc al tău". Prima variantă a fost „a mai
# fost văzută măcar o dată", şi se ocolea singură: cine avea parola se loghea o dată de la el
# de-acasă, iar a doua oară adresa lui era deja „cunoscută" — poarta se deschidea atacatorului
# fiindcă atacase de două ori. Un loc obişnuit are ISTORIC: mai multe login-uri, întinse peste
# mai mult de o zi. Iar prima vizită de la o adresă nouă trimite deja alerta de login nou, deci
# fereastra de 24h nu e tăcută — e exact intervalul în care ai ocazia să reacţionezi.
ESTABLISHED_LOGINS = 3
ESTABLISHED_AGE = 24 * 3600


async def ip_is_known(user_id: int, ip: str) -> bool:
    """E adresa asta un loc STABILIT al contului (istoric, nu o singură apariţie)? Doar CITEŞTE
    — spre deosebire de `note_new_login`, care şi înregistrează. IP-ul se compară hash-uit."""
    row = await db.fetchone(
        "SELECT created, logins FROM seen_logins WHERE user_id=? AND ip_hash=?",
        user_id, sha256_hex(ip))
    return _established(row)


def _established(row) -> bool:
    return bool(row and row["logins"] >= ESTABLISHED_LOGINS
                and row["created"] <= time.time() - ESTABLISHED_AGE)


async def note_new_login(user, ip: str, user_agent: str) -> bool:
    """Alertă (best-effort) dacă e primul login reușit de pe acest IP pentru user.

    Întoarce True dacă adresa nu e (încă) un loc stabilit al contului — alerta de email pleacă
    doar la PRIMA apariţie, dar sesiunea rămâne marcată „dispozitiv nou" până când adresa strânge
    istoric. Apelantul foloseşte răspunsul ca să ştampileze
    sesiunea: verdictul trebuie luat AICI, fiindcă exact apelul ăsta înregistrează adresa —
    orice verificare de după ar găsi-o deja cunoscută."""
    ih = sha256_hex(ip)
    row = await db.fetchone(
        "SELECT created, logins FROM seen_logins WHERE user_id=? AND ip_hash=?", user["id"], ih)
    # Verdictul se ia pe starea de DINAINTE de login-ul curent: altfel fiecare primă vizită
    # s-ar valida singură.
    established = _established(row)
    await db.execute(
        "INSERT INTO seen_logins(user_id, ip_hash, created, logins) VALUES(?,?,?,1)"
        " ON CONFLICT(user_id, ip_hash) DO UPDATE SET logins = logins + 1",
        user["id"], ih, time.time())
    k = ip_key(ip)
    if k.startswith("net64:"):
        # şi reţeaua /64 (doar pentru scutirea break-glass; alerta de login nou rămâne pe adresă)
        await db.execute(
            "INSERT INTO seen_logins(user_id, ip_hash, created, logins) VALUES(?,?,?,1)"
            " ON CONFLICT(user_id, ip_hash) DO UPDATE SET logins = logins + 1",
            user["id"], sha256_hex(k), time.time())
    if row is None:
        email_alerts.notify_new_login(ip, user_agent, user["email"], user_id=user["id"])
    return not established


async def verify_second_factor(user, code: str) -> bool:
    """Al doilea factor pentru un user cu TOTP activ: cod TOTP valid SAU un cod
    de recuperare nefolosit (care se consumă). Cu rate-limit deja aplicat sus."""
    secret = decrypt_secret(user["totp_secret_encrypted"])
    matched = totp.verify_counter(secret, code.strip())
    if matched is not None:
        # anti-replay: un cod TOTP valid ~90s; fără asta, un cod observat (shoulder-surf,
        # phishing) e reutilizabil în fereastră. Respingem reutilizarea aceluiași pas sau
        # a unuia anterior; la succes reținem counter-ul.
        # anti-replay ATOMIC: UPDATE condiţional + RETURNING într-o singură instrucţiune
        # serializată. Read-check-update în paşi separaţi era TOCTOU — două login-uri
        # concurente cu acelaşi cod citeau ambele counter-ul vechi şi treceau amândouă.
        # `IS NULL` acoperă prima folosire (counter încă nesetat).
        claimed = await db.execute_returning(
            "UPDATE users SET totp_last_counter=? WHERE id=?"
            " AND (totp_last_counter IS NULL OR totp_last_counter < ?) RETURNING id",
            matched, user["id"], matched)
        return claimed is not None
    # fallback: cod de recuperare (single-use, stocat hash-uit)
    ch = sha256_hex(code.strip())
    row = await db.fetchone(
        "SELECT id FROM recovery_codes WHERE user_id=? AND code_hash=? AND used IS NULL",
        user["id"], ch)
    if row:
        # single-use ATOMIC: două cereri concurente cu acelaşi cod → doar una revendică rândul
        claimed = await db.execute_returning(
            "UPDATE recovery_codes SET used=? WHERE id=? AND used IS NULL RETURNING id",
            time.time(), row["id"])
        return claimed is not None
    return False


async def destroy_web_session(token: Optional[str]) -> None:
    if token:
        await db.execute("DELETE FROM web_sessions WHERE token_hash = ?",
                         sha256_hex(token))


def set_session_cookie(response, token: str) -> None:
    response.set_cookie(
        COOKIE_NAME, token, max_age=WEB_SESSION_TTL,
        httponly=True, samesite="lax", secure=COOKIE_SECURE, path="/")


def clear_session_cookie(response) -> None:
    response.delete_cookie(COOKIE_NAME, path="/", secure=COOKIE_SECURE, samesite="lax")


# ---------------------------------------------------------------------------
# Brute-force protection: sliding window + temporary lockout, per IP and
# a global backstop against distributed guessing.
# ---------------------------------------------------------------------------

_FAIL_WINDOW = 900         # 15 min
_IP_MAX_FAILS = config.IP_MAX_FAILS   # failures per IP in the window before lockout
_IP_LOCKOUT = 900          # lockout duration once tripped
_GLOBAL_MAX_FAILS = 100    # total failures across all IPs in the window
# F-03: plafonul „dur" pentru re-autentificarea pe cont trebuie să fie CHIAR mai larg decât
# cel moale, altfel n-are rost. Erau amândouă `IP_MAX_FAILS` (5) cu acelaşi lockout, deci
# zece parole greşite de la un cookie furat blocau 15 minute exact calea prin care
# proprietarul şi-ar fi schimbat parola — singura care invalidează sesiunea atacatorului.
# Acum: buget separat, mult mai mare, şi fereastră proprie.
_HARD_MAX_FAILS = 50
_HARD_WINDOW = 3600.0

_ip_fails: dict = {}       # ip -> [timestamps]
_ip_locked: dict = {}      # ip -> unlock_epoch
_ip_fail_accts: dict = {}  # ip -> {cheia contului încercat} (audit 2026-11-29 #2)
_global_fails: list = []


def _prune(now: float) -> None:
    """Curăţă ferestrele expirate — inclusiv cele PER-IP.

    Se cureţa doar `_global_fails`; cheile per-IP dispăreau numai la un login REUŞIT de pe acel
    IP, ceea ce un scanner nu face niciodată. Cu IPv6 (adrese practic gratuite) sau o botnetă,
    ambele dicţionare cresc nemărginit — memoria gateway-ului, într-un proces care ţine şi
    sesiunile, şi tunelurile."""
    global _global_fails
    _global_fails = [t for t in _global_fails if now - t < _FAIL_WINDOW]
    for ip, ts in list(_ip_fails.items()):
        # fiecare cheie cu fereastra EI: `login-hard:` / `reauth-hard:` numără pe o oră; tăiate la
        # 15 minute ca restul, plafonul dur se golea de 4 ori pe oră (review 3.9.1)
        win = _limits_for(ip)[1]
        fresh = [t for t in ts if now - t < win]
        if fresh:
            _ip_fails[ip] = fresh
        else:
            _ip_fails.pop(ip, None)
    for ip, unlock in list(_ip_locked.items()):
        if unlock <= now:
            _ip_locked.pop(ip, None)
    for ip in [k for k in _ip_fail_accts if k not in _ip_fails]:
        _ip_fail_accts.pop(ip, None)


def _limits_for(key: str) -> tuple:
    """(plafon, fereastră) pentru o cheie. Cheile `reauth-hard:` / `login-hard:` au bugetul lor larg."""
    if key.startswith(("reauth-hard:", "login-hard:")):
        return _HARD_MAX_FAILS, _HARD_WINDOW
    return _IP_MAX_FAILS, _FAIL_WINDOW


# Încercări ÎN CURS pe cheie (audit 3.9.1, M-1). Plafoanele se verificau înainte de `await`-ul
# argon2, iar eşecul se număra abia după el: N cereri trimise deodată treceau TOATE de poartă (40
# parole greşite simultane de la un IP cu plafon 5 → 40 × 401). Acum fiecare încercare îşi rezervă
# locul SINCRON, la poartă, înainte de primul `await`; rezervarea contează ca un eşec deja făcut
# (`eşecuri + în curs >= plafon` → refuz) şi se eliberează la ieşire — după ce eşecul real a fost
# înregistrat (deci „convertită") sau după un succes (deci „eliberată").
_in_flight: dict = {}       # cheie -> câte verificări sunt în curs acum
_INFLIGHT_RETRY = 5         # secunde: verificările în curs se termină repede, apoi lockout-ul real


class AttemptHold:
    """Rezervările unei cereri. `add(key)` e sincron; `with` garantează eliberarea (şi la excepţie
    sau anulare), altfel o cerere căzută ar ţine cheia blocată pe vecie."""

    def __init__(self, *keys: str):
        self._keys: list = []
        for k in keys:
            self.add(k)

    def add(self, key: str) -> None:
        key = ip_key(key).removeprefix("net64:")
        _in_flight[key] = _in_flight.get(key, 0) + 1
        self._keys.append(key)

    def release(self) -> None:
        for k in self._keys:
            n = _in_flight.get(k, 0) - 1
            if n > 0:
                _in_flight[k] = n
            else:
                _in_flight.pop(k, None)
        self._keys = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.release()
        return False


def hold_attempt(*keys: str) -> AttemptHold:
    """`with security.hold_attempt(key): await verify…; record_login_failure(key)` — imediat după
    `login_allowed(key)`, fără niciun `await` între ele."""
    return AttemptHold(*keys)


def login_allowed(ip: str) -> tuple:
    """Returns (allowed, retry_after_seconds). Numără şi verificările în curs pe cheie (M-1)."""
    now = time.time()
    ip = ip_key(ip).removeprefix("net64:")
    unlock = _ip_locked.get(ip)
    if unlock and unlock > now:
        return False, int(unlock - now)
    _prune(now)
    pending = _in_flight.get(ip, 0)
    if pending:
        cap, window = _limits_for(ip)
        done = sum(1 for t in _ip_fails.get(ip, []) if now - t < window)
        if done + pending >= cap:
            return False, _INFLIGHT_RETRY
    if _GLOBAL_MAX_FAILS and len(_global_fails) >= _GLOBAL_MAX_FAILS:
        # F-02: înainte, asta REFUZA pe toată lumea — inclusiv passkey-urile, inclusiv
        # proprietarul, fără resetare din UI. 100 de parole greşite de la câteva IP-uri,
        # reîmprospătate la 15 minute, ţineau administratorul afară la nesfârşit, iar
        # singura recuperare era repornirea containerului prin SSH: fix lucrul pe care
        # WebTerm există ca să-l înlocuiască. Un DoS pre-autentificare, ieftin.
        #
        # Acum e o frână, nu o poartă: cine vine de la un IP care s-a autentificat cu
        # succes recent trece nestingherit; restul primesc întârziere, nu refuz. Plafonul
        # per-IP (5 încercări) rămâne apărarea reală împotriva ghicirii.
        if ip in _recent_success:
            return True, 0
        return True, -1            # -1 = „încetineşte-l", nu „refuză-l"
    return True, 0


def _is_real_ip(key: str) -> bool:
    """True dacă `key` e o adresă IP reală (IPv4 SAU IPv6), nu o cheie internă per-cont
    (`reauth:123`, `passkey2fa:123`, …). Doar IP-urile reale hrănesc backstop-ul GLOBAL — un
    cookie furat, care umple contoarele interne, nu trebuie să poată bloca login-ul tuturor.
    Foloseam `":" not in key`, dar IPv6-ul conţine `:`, deci un atacator distribuit pe IPv6
    ocolea complet backstop-ul global (şi alerta de lockout). `ipaddress` decide corect şi e
    robust: o cheie internă nouă n-o mai poate strica silenţios."""
    try:
        ipaddress.ip_address(key)
        return True
    except ValueError:
        return False


def record_login_failure(ip: str, account: Optional[str] = None) -> tuple:
    """Înregistrează un eșec. Returnează (locked_now, fails) — locked_now e True
    doar la tranziția care declanșează lockout-ul, ca apelantul să poată alerta.
    `account`: cheia contului încercat (login de pe acest IP), ca un succes pe ALT cont să nu
    şteargă eşecurile (`record_login_success`)."""
    now = time.time()
    ip = ip_key(ip).removeprefix("net64:")
    if account:
        _ip_fail_accts.setdefault(ip, set()).add(account)
    cap, window = _limits_for(ip)
    fails = [t for t in _ip_fails.get(ip, []) if now - t < window]
    fails.append(now)
    _ip_fails[ip] = fails
    # Numai eşecurile de la IP-uri reale hrănesc backstop-ul global. Cheile interne
    # (`reauth:`, `reauth-hard:`, `passkey2fa:`) sunt per-cont, deci un atacator cu un
    # cookie furat nu mai poate umple plafonul global tastând parole greşite.
    if _is_real_ip(ip):
        _global_fails.append(now)
    n = len(fails)
    if n >= cap:
        # plafonul dur blochează pe toată fereastra lui; altfel, după 15 minute, încă un plafon
        _ip_locked[ip] = now + (window if ip.startswith(("reauth-hard:", "login-hard:")) else _IP_LOCKOUT)
        _ip_fails[ip] = []
        if _is_real_ip(ip):
            email_alerts.notify_lockout(ip, n)
        return True, n
    return False, n


_recent_success: dict = {}     # ip -> epoch al ultimei autentificări reuşite
_GLOBAL_TARPIT = 2.0           # secunde de întârziere când backstop-ul global e activ


async def apply_global_tarpit(retry: int) -> None:
    """`login_allowed` întoarce `retry == -1` când backstop-ul global e activ: nu „refuză",
    ci „încetineşte". Frâna se aplică AICI, în calea async, ca să nu blocheze event-loop-ul.
    Un atacator plăteşte 2s per încercare; un om care nimereşte peste o furtună aşteaptă 2s."""
    if retry == -1:
        await asyncio.sleep(_GLOBAL_TARPIT)


def login_key(email: str) -> str:
    """Cheia contorului de login PE CONT (hash-ul emailului normalizat: aceeaşi şi pentru un cont
    inexistent, deci fără oracol). Folosită de login, passkey şi re-verificări."""
    return "login:" + sha256_hex((email or "").strip().lower())[:40]


# IP-urile de pe care un cont s-a autentificat recent (cheie de cont → {ip: ts}). Plafonul DUR pe cont
# nu le blochează: altfel oricine ştie emailul Ownerului îl ţinea afară o oră cu 50 de parole greşite
# — inclusiv contul break-glass (INV-07). Ca `_recent_success` (F-02), dar pe cont.
_acct_recent_ip: dict = {}
_ACCT_RECENT_TTL = 30 * 86400


def ip_key(ip: str) -> str:
    """Cheia „locului" unei adrese: IPv4 exact, IPv6 pe /64 (adresele de confidenţialitate, reţelele
    mobile şi CGNAT schimbă sufixul la câteva ore — /64 e reţeaua omului, nu un dispozitiv)."""
    try:
        a = ipaddress.ip_address((ip or "").split("%", 1)[0])
    except ValueError:
        return ip or ""
    if a.version == 6:
        if a.ipv4_mapped:
            return str(a.ipv4_mapped)
        return "net64:" + str(ipaddress.ip_network("%s/64" % a, strict=False).network_address)
    return str(a)


def note_account_success(account: str, ip: str) -> None:
    now = time.time()
    ip = ip_key(ip)
    d = _acct_recent_ip.setdefault(account, {})
    d[ip] = now
    if len(d) > 32:
        for k in sorted(d, key=d.get)[:len(d) - 32]:
            d.pop(k, None)
    if len(_acct_recent_ip) > 4096:
        for k in [k for k, v in _acct_recent_ip.items() if max(v.values(), default=0) < now - _ACCT_RECENT_TTL]:
            _acct_recent_ip.pop(k, None)


def account_known_ip(account: str, ip: str) -> bool:
    t = _acct_recent_ip.get(account, {}).get(ip_key(ip))
    return t is not None and time.time() - t < _ACCT_RECENT_TTL


async def breakglass_ip_ok(account: str, user_id: Optional[int], ip: str) -> bool:
    """Scutirea de plafonul DUR pe cont (INV-07). Memoria (`account_known_ip`) se pierde la fiecare
    repornire — inclusiv la upgrade-ul care aduce plafonul —, deci contează şi locurile STABILITE
    din `seen_logins` (aceeaşi regulă ca alertele de login nou: ≥3 login-uri, mai vechi de o zi),
    pe adresa exactă sau, pentru IPv6, pe /64 (review 3.9.1, M-1)."""
    if account_known_ip(account, ip) or admin_unlock_ip(account, ip):
        return True
    if not user_id:
        return False
    if await ip_is_known(user_id, ip):
        return True
    k = ip_key(ip)
    if k.startswith("net64:"):
        row = await db.fetchone("SELECT created, logins FROM seen_logins WHERE user_id=? AND ip_hash=?",
                                user_id, sha256_hex(k))
        return _established(row)
    return False


# ── Deblocarea de pe server (`python3 -m app.admin unlock-login`, audit 3.9.1 M6) ──
# Contoarele de login trăiesc în memoria gateway-ului; CLI-ul e alt proces, deci lasă un marcaj în
# DB (`app_settings`, cheia de mai jos). Marcajul e valabil UNLOCK_TTL şi se aplică O dată: şterge
# lockout-urile moale şi dur ale contului, plafonul codului 2FA la login (`login-totp:<uid>`) şi
# lockout-ul per IP al adreselor date cu --ip. Adresele date cu --ip sunt, cât ţine marcajul, şi
# scutite de plafonul dur (ca un loc stabilit, INV-07). Calea break-glass independentă de istoricul de
# login: cine are shell pe server o poate folosi, cine n-are nu-l poate scrie.
# M4 (verificare finală 3.9.1): o poartă care refuză NU mai citeşte DB-ul. Înainte, fiecare refuz
# (cu emailul ales de apelant) căuta marcajul în SQLite — o adresă blocată putea genera citiri cu
# emailuri mereu noi. Acum marcajele active se citesc într-o singură interogare, la UNLOCK_REFRESH
# secunde, de bucla de fundal (`unlock_marker_loop`, pornită de main), indiferent de trafic.
UNLOCK_TTL = 900
UNLOCK_REFRESH = 5.0
_UNLOCK_MAX = 256               # marcaje active ţinute (CLI-ul le scrie; mai multe = dosar de incident)
_unlock_markers: dict = {}      # cont -> {"t", "ips", "uid"}: marcajele încă valabile, din ultima citire
_unlock_applied: dict = {}      # cont -> marcajul deja aplicat
_unlock_ips: dict = {}          # cont -> adresele (canonice) date cu --ip la marcajul aplicat


def unlock_setting_key(account: str) -> str:
    return "login_unlock:" + account[6:]


def canonical_ip(ip: str) -> str:
    """Forma canonică a unei adrese (IPv6 comprimat, fără zerouri în plus), ca CLI-ul şi gateway-ul
    să compare la fel `2001:db8::1` şi `2001:0db8:0:0::1` (verificare finală 3.9.1, L1). Altceva decât
    o adresă rămâne cum e."""
    try:
        return str(ipaddress.ip_address((ip or "").strip()))
    except ValueError:
        return ip


async def refresh_unlock_markers() -> int:
    """O singură citire a marcajelor active (cel mult `_UNLOCK_MAX`). Întoarce câte sunt valabile."""
    global _unlock_markers
    rows = await db.fetchall(
        "SELECT key, value FROM app_settings WHERE key >= 'login_unlock:' AND key < 'login_unlock;'"
        # L-C: doar marcajele încă valabile — cele expirate (nu se şterg) nu mai pot împinge unul
        # proaspăt în afara limitei
        " AND CAST(json_extract(value, '$.t') AS REAL) > ? LIMIT ?", time.time() - UNLOCK_TTL, _UNLOCK_MAX)
    now = time.time()
    out = {}
    for r in rows:
        try:
            d = json.loads(r["value"] or "")
            t = float(d["t"])
            ips = [canonical_ip(str(x)) for x in d.get("ips", [])][:16]
            uid = int(d["uid"]) if d.get("uid") is not None else None
        except (ValueError, KeyError, TypeError):
            continue
        if now - t > UNLOCK_TTL:
            continue
        out["login:" + r["key"][len("login_unlock:"):]] = {"t": t, "ips": ips, "uid": uid}
    _unlock_markers = out
    return len(out)


async def unlock_marker_loop() -> None:
    while True:
        try:
            await refresh_unlock_markers()
        except Exception:                  # noqa: BLE001 — DB indisponibil: data viitoare
            log.exception("the unlock-login markers could not be read")
        await asyncio.sleep(UNLOCK_REFRESH)


# INV-07 (docs/design/INVARIANTS.md): limitele de login nu închid definitiv ultimul Owner — `unlock-login` le şterge, din memorie.
async def apply_admin_unlock(account: str, ip: str) -> bool:
    """Aplică marcajul CLI-ului (o dată), din memorie — fără nicio citire din DB pe calea de refuz.
    True = s-a şters ceva, apelantul re-evaluează porţile."""
    d = _unlock_markers.get(account)
    if d is None or time.time() - d["t"] > UNLOCK_TTL or _unlock_applied.get(account) == d["t"]:
        return False
    _unlock_applied[account] = d["t"]
    if len(_unlock_applied) > _UNLOCK_MAX * 4:
        for k in [k for k, t in _unlock_applied.items() if time.time() - t > UNLOCK_TTL]:
            _unlock_applied.pop(k, None)
            _unlock_ips.pop(k, None)
    _unlock_ips[account] = set(d["ips"])
    keys = [account, "login-hard:" + account[6:]] + d["ips"]
    if d.get("uid") is not None:
        keys.append("login-totp:%d" % d["uid"])     # L1: şi plafonul codului 2FA la login
    if ip and canonical_ip(ip) in _unlock_ips[account]:
        keys.append(ip)                              # L1: forma pe care o vede gateway-ul
    for k in keys:
        k = ip_key(k).removeprefix("net64:")
        _ip_fails.pop(k, None)
        _ip_locked.pop(k, None)
    log.warning("login locks of an account cleared by `app.admin unlock-login`")
    return True


def admin_unlock_ip(account: str, ip: str) -> bool:
    """Adresa a fost dată cu `--ip` la un marcaj încă valabil (scutire de plafonul dur)."""
    d_t = _unlock_applied.get(account)
    return bool(d_t) and time.time() - d_t < UNLOCK_TTL and canonical_ip(ip) in _unlock_ips.get(account, ())


class ReauthLocked(Exception):
    """Re-autentificarea cu parola e plafonată acum; `retry` = secunde până la următoarea încercare."""

    def __init__(self, retry: int):
        super().__init__("too many attempts; retry in %ss" % retry)
        self.retry = retry


async def check_reauth_password(user, password: str) -> bool:
    """Parola contului, în sesiune (schimbări de cont, 2FA, step-up cu parolă, passkey enroll/delete),
    PLAFONATĂ ca /api/login — altfel un cookie furat brute-forţează parola fără lockout. Cheie pe
    cont → lockout global, indiferent de IP. Ridică ReauthLocked; apelanţii o traduc în 429.

    Parola CORECTĂ trece şi în lockout. Altfel plafonul devenea arma atacatorului: cu cookie-ul
    furat trimitea 5 parole greşite, contul intra în lockout 900 s, iar proprietarul — cu parola
    bună — primea 429; cum schimbarea parolei e singura cale de a invalida sesiunea atacatorului,
    el repeta la fiecare 15 minute. Costul (un argon2 per cerere şi în lockout) are plafonul lui,
    `reauth-hard:`, mult mai larg, ca gard anti-CPU. O singură implementare: passkey-ul avea o
    copie fără regula asta, deci acolo parola bună era refuzată (audit A1-1, 2026-12-26)."""
    key = "reauth:%d" % user["id"]
    hard = "reauth-hard:%d" % user["id"]
    allowed, retry = login_allowed(key)
    if not allowed and not login_allowed(hard)[0]:
        raise ReauthLocked(retry)
    # M-1 (audit 3.9.1): locul se rezervă sincron, pe cheia pe care s-ar număra eşecul, înainte de
    # `await` — altfel N verificări simultane treceau toate de plafon
    with hold_attempt(key if allowed else hard):
        await apply_global_tarpit(retry)   # F-02: frână, nu poartă
        if await verify_password_async(password, user["password_hash"]):
            record_login_success(key)
            record_login_success(hard)
            return True
        record_login_failure(key)
        if not allowed:
            # eşec ÎN lockout: numărăm pe plafonul dur, ca ghicirea să nu devină gratuită
            record_login_failure(hard)
        return False


def record_login_success(ip: str, account: Optional[str] = None) -> None:
    """Un login reuşit şterge eşecurile IP-ului DOAR dacă toate erau pe acelaşi cont (omul care
    a greşit parola şi apoi a nimerit-o). Altfel un cont valid oarecare — chiar fără rol — reseta
    plafonul per IP după fiecare 4 încercări pe contul VICTIMEI: ghicire nelimitată (audit
    2026-11-29 #2). `account=None` (apelanţii vechi, chei interne) = comportamentul de dinainte."""
    ip = ip_key(ip).removeprefix("net64:")
    tried = _ip_fail_accts.get(ip)
    if account is not None and tried and not tried <= {account}:
        return                     # nici scutirea de frâna globală: IP-ul a încercat şi alte conturi
    _ip_fail_accts.pop(ip, None)
    if _is_real_ip(ip):
        _recent_success[ip] = time.time()
        if len(_recent_success) > 512:
            cut = time.time() - 86400
            for k in [k for k, t in _recent_success.items() if t < cut]:
                _recent_success.pop(k, None)
    _ip_fails.pop(ip, None)
    _ip_locked.pop(ip, None)


# ---------------------------------------------------------------------------
# Step-up grants: a fresh factor (passkey / password) issues a short-lived,
# single-use token bound to (user, host) that gates connecting to a 2FA host.
# ---------------------------------------------------------------------------

_stepup_grants: dict = {}      # token -> (user_id, host_id, expiry)
STEPUP_TTL = 120               # secunde; deblocarea e efemeră, ca `sudo`


def issue_stepup_grant(user_id: int, host_id: int) -> str:
    now = time.time()
    for k in [k for k, v in _stepup_grants.items() if v[2] < now]:
        _stepup_grants.pop(k, None)
    token = new_token()
    _stepup_grants[token] = (user_id, host_id, now + STEPUP_TTL)
    return token


def consume_stepup_grant(grant: str, user_id: int, host_id: int) -> bool:
    """Single-use: pops the grant and checks it matches this user+host."""
    rec = _stepup_grants.pop(grant or "", None)
    if not rec:
        return False
    uid, hid, exp = rec
    return uid == user_id and hid == host_id and exp >= time.time()


# Fereastră de step-up per (user, host): un grant passkey (sau parola) DESCHIDE fereastra, iar
# acțiunile sensibile ulterioare pe host (run, fs, sesiune, update) o consultă în loc să ceară
# re-verificare per-click (altfel file-browser-ul ar cere passkey la fiecare navigare). Ca `sudo`.
password_windows: dict = {}
_stepup_windows: dict = {}     # (user_id, host_id) -> (opened_at, expiry)
# INV-04 (docs/design/INVARIANTS.md): fereastră per (user, host): 5 min inactivitate, plafon absolut 60 min.
STEPUP_WINDOW = 300            # 5 min inactivitate → se închide (idle timeout, sliding)
STEPUP_WINDOW_MAX = 3600       # plafon ABSOLUT de la primul step-up: peste atât, re-verificare oricât de activ ai fi


def open_stepup_window(user_id: int, host_id: int) -> float:
    now = time.time()
    exp = now + STEPUP_WINDOW
    _stepup_windows[(user_id, host_id)] = (now, exp)
    return exp


def stepup_window_ok(user_id: int, host_id: int) -> bool:
    now = time.time()
    rec = _stepup_windows.get((user_id, host_id))
    if rec is None:
        return False
    opened_at, exp = rec
    if exp < now:
        _stepup_windows.pop((user_id, host_id), None)
        return False
    # sliding (ca `sudo`): folosirea activă prelungește fereastra (idle timeout de 5 min), ca o editare
    # lungă de fișier să nu ceară re-verificare la 5 min fix — DAR mărginit de un plafon absolut de la
    # primul step-up, ca un cookie furat să nu poată ține „sudo-ul" viu la nesfârșit lovind endpoint-uri.
    _stepup_windows[(user_id, host_id)] = (opened_at, min(now + STEPUP_WINDOW, opened_at + STEPUP_WINDOW_MAX))
    return True


def stepup_window_is_open(user_id: int, host_id: int) -> bool:
    """Ca `stepup_window_ok`, dar DOAR citeşte: verifică exp>now FĂRĂ să gliseze fereastra.
    Pentru verificările PASIVE/periodice — revalidarea WS de forward, lista „blocat" din istoric,
    lock-ul la ataşarea pe WS — acolo simpla CITIRE a stării nu trebuie să ţină „sudo-ul" viu:
    altfel un cont care doar se uită la istoric sau un tunel care doar transportă octeţi ar
    prelungi fereastra la nesfârşit, fără ca omul să fi prezentat vreun factor. `stepup_window_ok`
    (glisant) rămâne DOAR pe intrarea unei acţiuni sensibile reale, unde folosirea ferestrei
    chiar E intenţia. Urmează stilul fără-mutaţie al lui `stepup_window_fresh` (nici nu şterge
    rândul expirat — pur read)."""
    rec = _stepup_windows.get((user_id, host_id))
    if rec is None:
        return False
    _opened_at, exp = rec
    return exp >= time.time()


def stepup_window_opened_at(user_id: int, host_id: int) -> Optional[float]:
    """Momentul în care s-a prezentat factorul care a deschis fereastra (user, host) — DOAR dacă
    fereastra e deschisă ACUM; altfel None. Pur read (nu gliseză, nu şterge), ca
    `stepup_window_is_open`. Îl foloseşte plafonul absolut al terminalelor 2FA
    (core.sweep_stepup_caps): un terminal în uz se blochează la STEPUP_WINDOW_MAX de la factorul
    care l-a autorizat, iar o fereastră deschisă DUPĂ acel moment (un step-up nou) îl
    re-autorizează de la `opened_at` ei."""
    rec = _stepup_windows.get((user_id, host_id))
    if rec is None:
        return None
    opened_at, exp = rec
    return opened_at if exp >= time.time() else None


def real_factor_opened_at(user_id: int, host_id: int) -> Optional[float]:
    opened = stepup_window_opened_at(user_id, host_id)
    return opened if password_windows.get((user_id, host_id)) != opened else None


def stepup_window_fresh(user_id: int, host_id: int, max_age: float = 120.0) -> bool:
    """Fereastra e deschisă ŞI a fost deschisă ACUM (≤ max_age s)? Pentru acţiunile din clasa
    „acordare de acces durabil" (deploy de cheie SSH): fereastra glisantă de 5-60 min e prea
    largă — un cookie furat care o găseşte deschisă ar planta o uşă permanentă. Aici cerem ca
    factorul (passkey/parolă/re-auth IdP) să fi fost prezentat chiar acum, ca la `sudo -k`.
    NU prelungeşte fereastra (spre deosebire de stepup_window_ok)."""
    rec = _stepup_windows.get((user_id, host_id))
    if rec is None:
        return False
    opened_at, exp = rec
    now = time.time()
    return exp >= now and now - opened_at <= max_age


def stepup_window_record(user_id: int, host_id: int) -> Optional[tuple]:
    """Rândul brut al ferestrei (opened_at, expiry) sau None — FĂRĂ verificarea expirării, fără
    glisare, fără ştergere. Pentru cine compară momente (stepup: ce factor a deschis-o; api:
    „s-a deschis la acest apel?"), nu pentru a decide accesul: acolo `stepup_window_ok/is_open`."""
    return _stepup_windows.get((user_id, host_id))


def clear_stepup_for_host(host_id: int) -> None:
    """Închide ferestrele de step-up ale TUTUROR pe un host (la activarea `require_2fa`): o fereastră
    deschisă înainte, când hostul nu cerea 2FA, putea fi deschisă cu parola singură — nu e un al
    doilea factor (INV-04) şi nu trebuie să treacă de noua cerinţă."""
    oidc.invalidate_host(host_id)
    for k in [k for k in password_windows if k[1] == host_id]:
        password_windows.pop(k, None)
    for k in [k for k in _stepup_windows if k[1] == host_id]:
        _stepup_windows.pop(k, None)
    for t in [t for t, v in _stepup_grants.items() if len(v) > 1 and v[1] == host_id]:
        _stepup_grants.pop(t, None)


def clear_stepup_for(user_id: int) -> None:
    """Închide ferestrele de step-up + grant-urile în așteptare ale userului. Chemat la
    logout / schimbare de parolă / schimbare de passkey — un cookie furat nu mai păstrează
    „sudo-ul" peste o rotire de credențiale."""
    for k in [k for k in _stepup_windows if k[0] == user_id]:
        _stepup_windows.pop(k, None)
    for t in [t for t, v in _stepup_grants.items() if v[0] == user_id]:
        _stepup_grants.pop(t, None)


# ── Regex cu buget REAL de timp (F-09, audit 2026-10-04) ──────────────────────────────────
# Regulile de guardrail sunt regex-uri scrise de admin şi rulate pe fiecare `/run`. O expresie
# cu backtracking catastrofal (`^(a+)+$`) pe o comandă potrivită ţine CPU-ul minute întregi, iar
# `re.search` nu poate fi întrerupt din Python: nici `wait_for` peste `to_thread` nu ajută —
# cererea tot aşteaptă până termină regex-ul (măsurat: 12,9 s pentru un „buget" de 0,25 s) şi
# ocupă un thread din pool-ul implicit. Singurul buget care chiar limitează e un PROCES separat
# pe care îl omorâm la depăşire. Nu folosim `ProcessPoolExecutor`: cu `spawn` copilul re-importă
# `__main__` şi toată aplicaţia (≈1 s, iar scripturile de test fără gardă `__main__` crapă —
# verificat), iar `fork` dintr-un server cu thread-uri e exact ce CPython descurajează. Un
# interpret minimal (`-I -S`, doar stdlib) pornit la prima nevoie, ţinut viu şi refăcut când
# moare, costă ~20 ms o dată şi sub 1 ms pe potrivire.
REGEX_BUDGET = 0.25          # secunde per potrivire: un regex sănătos termină în microsecunde
_RE_WORKER_SRC = r"""
import json, re, sys
for line in sys.stdin:
    try:
        q = json.loads(line)
        rx = re.compile(q["p"], q["f"])
        out = {"r": any(rx.search(t) is not None for t in q["t"])}
    except re.error as e:
        out = {"e": str(e)}
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
"""
_re_worker = None            # asyncio.subprocess.Process, legat de loop-ul curent
_re_worker_lock = None       # asyncio.Lock — serializează accesul la unicul worker
_re_worker_loop = None       # loop-ul pentru care sunt valide cele două de mai sus


def _re_worker_kill() -> None:
    global _re_worker
    p, _re_worker = _re_worker, None
    if p is None:
        return
    if p.returncode is None:
        try:
            p.kill()
        except ProcessLookupError:
            pass
        bgtasks.spawn(p.wait(), "reap child")   # secerăm zombie-ul, fără să aşteptăm aici
    tr = getattr(p, "_transport", None)
    if tr is not None:                         # închis explicit cât loop-ul trăieşte: altfel GC-ul
        tr.close()                             # îl închide după `loop.close()` → traceback la ieşire


def regex_worker_release() -> None:
    """Apelat de fiecare consumator la final (`finally`): worker-ul trăieşte cât o cerere (toate
    regulile unui `/run` trec prin acelaşi proces, ~0,1 ms per potrivire), nu între cereri —
    aşa nu avem un copil de ţinut în viaţă peste shutdown şi nici de reparat după un restart de
    loop; repornirea costă ~30 ms la următoarea cerere, un preţ mic pentru `/run`."""
    _re_worker_kill()


async def _re_worker_get():
    """Worker-ul viu sau unul nou (încălzit în afara bugetului: pornirea interpretului nu
    trebuie să conteze ca „regex lent")."""
    global _re_worker
    if _re_worker is None or _re_worker.returncode is not None:
        _re_worker = await asyncio.create_subprocess_exec(
            sys.executable, "-I", "-S", "-c", _RE_WORKER_SRC,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL)
        _re_worker.stdin.write(b'{"p":"a","t":["a"],"f":0}\n')
        await _re_worker.stdin.drain()
        await asyncio.wait_for(_re_worker.stdout.readline(), 10)
    return _re_worker


async def regex_search_budget(pattern: str, texts, flags: int = 0,
                              budget: float = REGEX_BUDGET):
    """`any(re.search(pattern, t, flags) for t in texts)` rulat în worker-ul separat.
    Întoarce True/False, sau None dacă bugetul a fost depăşit — caz în care worker-ul a fost
    OMORÂT (CPU-ul chiar se eliberează) şi va fi refăcut la următorul apel. Ridică `re.error`
    pentru un pattern invalid, ca `re.search`."""
    global _re_worker_lock, _re_worker_loop
    loop = asyncio.get_running_loop()
    if _re_worker_loop is not loop:            # alt loop (teste, restart): starea veche e moartă
        _re_worker_kill()
        _re_worker_lock, _re_worker_loop = asyncio.Lock(), loop
    line = (json.dumps({"p": pattern, "t": list(texts), "f": int(flags)}) + "\n").encode("utf-8")
    async with _re_worker_lock:
        for _attempt in range(2):              # a doua tură: worker-ul murise între timp (OOM-kill etc.)
            p = await _re_worker_get()
            try:
                p.stdin.write(line)
                await p.stdin.drain()
                raw = await asyncio.wait_for(p.stdout.readline(), budget)
            except asyncio.TimeoutError:
                _re_worker_kill()
                return None
            except (BrokenPipeError, ConnectionResetError, OSError):
                _re_worker_kill()
                continue
            if not raw:                        # EOF = worker mort fără răspuns
                _re_worker_kill()
                continue
            out = json.loads(raw)
            if "e" in out:
                raise re.error(out["e"])
            return bool(out["r"])
    return None


# Politica de parolă, mutată din api.py `[errors]` (3.13) ca bootstrap-ul din mediu (bootstrap.py)
# să aplice EXACT aceeaşi regulă ca pagina de setup — un modul de jos nu are voie să importe api.py.
# Parola avea doar prag INFERIOR. Nimic nu oprea un body de câţiva MB să ajungă la argon2 —
# şi la fiecare încercare de login, unde e gratuit de repetat. Impactul e mic (intrarea e
# pre-hashuită, login-ul e plafonat), dar un plafon costă un `if`. Generos intenţionat: nu vrem
# să tăiem passphrase-uri lungi, doar body-uri care nu sunt parole.
PASSWORD_MIN = 8
PASSWORD_MAX = 1024


def check_password_policy(pw: str, what: str = "password") -> None:
    if len(pw) < PASSWORD_MIN:
        raise ApiError(400, "account.passwordTooShort",
                       "the %s must be at least %d characters" % (what, PASSWORD_MIN),
                       vars={"min": PASSWORD_MIN})
    if len(pw) > PASSWORD_MAX:
        raise ApiError(400, "account.passwordTooLong",
                       "the %s must be at most %d characters" % (what, PASSWORD_MAX),
                       vars={"max": PASSWORD_MAX})


def valid_email(addr: str) -> bool:
    """Forma minimă a unei adrese pe care chiar putem trimite ceva (G-34): exact un `@`, parte
    locală şi domeniu nevide, domeniul cu cel puţin un punct şi fără puncte la capete/dublate,
    fără spaţii sau caractere de control, ≤ 254 (RFC 5321) / local ≤ 64. NU e RFC 5322 complet
    — adresa e canalul de login şi de recuperare, deci refuzăm doar ce sigur nu e o adresă
    (`foo`, `a@b`, `a b@c.d`), nu adresele reale neobişnuite."""
    if not addr or len(addr) > 254 or addr.count("@") != 1:
        return False
    if any(ord(c) <= 32 or ord(c) == 127 for c in addr):
        return False
    local, _, domain = addr.partition("@")
    if not local or len(local) > 64 or not domain:
        return False
    if "." not in domain or domain.startswith(".") or domain.endswith(".") or ".." in domain:
        return False
    return True


# Re-verifică sesiunea pe WS-urile de lungă durată (terminal, share, forward): logout/idle.
# Citit la fiecare tick ca `security.WS_REVALIDATE_SECS` (testele îl modifică).
WS_REVALIDATE_SECS = 60


DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}


def origin_tuple(url: str):
    """(scheme, hostname, port) normalizat, sau None dacă nu e un origin http(s) valid."""
    try:
        p = urlparse((url or "").strip())
        scheme = (p.scheme or "").lower()
        host = (p.hostname or "").lower()
        port = p.port if p.port is not None else DEFAULT_PORTS.get(scheme)
    except ValueError:            # port nenumeric / în afara intervalului
        return None
    if scheme not in ("http", "https") or not host or port is None:
        return None
    return scheme, host, port
