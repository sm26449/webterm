"""Signed launch: "Open terminal" from an external control plane (docs/design/SIGNED-LAUNCH.md).

A launcher (Kolokat) signs a short assertion (JWS compact, EdDSA / Ed25519) and sends the browser
to `/launch#a=<JWS>`; the page posts it to `POST /api/launch` (launch_api.py). This module holds the
logic: the trusted keys (from the environment, never from Settings — D4), the verification, the
single-use `jti` claim, the hand-made identity links (D2), the Owner refusal (D1), the second-factor
step (D3) and the host the launch lands on.

INV-16 (docs/design/INVARIANTS.md): a launch only signs in to an account linked to it by hand, never
an Owner, and asks the account's own second factor when it creates a new session.
"""

import hashlib
import logging
import re
import secrets
import time
from typing import Optional

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from webauthn import (generate_authentication_options, options_to_json,
                      verify_authentication_response)
from webauthn.helpers import base64url_to_bytes
from webauthn.helpers.structs import UserVerificationRequirement

from . import authz, config, db, webauthn_api

log = logging.getLogger("webterm.launch")

MAX_LIFETIME = 60          # exp − iat: o aserţiune trăieşte cel mult un minut (redirect, nu credenţial)
SKEW = 30                  # toleranţa de ceas între lansator şi gateway
ASSERTION_MAX = 4096       # o aserţiune reală are ~500 B; peste asta e abuz pre-auth
LINK_TTL = 600             # nonce-ul de legare: pornit din EverShell, întors de lansator (≤10 min)
FACTOR_TTL = 300           # biletul pasului „al doilea factor" (D3) sau al ecranului „Continuă"
FACTOR_MAX_TRIES = 5       # coduri greşite pe acelaşi bilet; peste, biletul moare (plus plafonul pe cont)
TICKETS_MAX = 256          # memorie plafonată: biletele se nasc doar dintr-o aserţiune validă
ACTIONS = ("terminal", "link")   # `files` şi `session:<id>` vin mai târziu (SIGNED-LAUNCH.md)

_JWS_RE = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
_JTI_RE = re.compile(r"[A-Za-z0-9._~:-]{16,128}")
_PEM_RE = re.compile(r"-----BEGIN PUBLIC KEY-----.+?-----END PUBLIC KEY-----", re.S)


class Refused(Exception):
    """O lansare refuzată. `reason` merge DOAR în jurnalul de audit (în engleză); browserul primeşte
    mereu acelaşi `401 launch.invalid`, ca refuzul să nu fie un oracol."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


# ── cheile de încredere (D4: mediu / fişier) ──────────────────────────────────────────────────────

_keys_cache: tuple = ("", {})


def key_id(pub: Ed25519PublicKey) -> str:
    """`kid` = SHA-256 (hex) al celor 32 de octeţi ai cheii publice Ed25519. Lansatorul îl pune în
    antetul JWS; cu el alegem cheia la rotaţie fără a încerca fiecare cheie pe rând."""
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()


def _parse_keys(text: str) -> dict:
    out = {}
    for block in _PEM_RE.findall(text or ""):
        try:
            pub = serialization.load_pem_public_key(block.encode())
        except (ValueError, TypeError):
            log.warning("signed launch: a public key in WEBTERM_LAUNCH_PUBKEY cannot be parsed; ignored")
            continue
        # doar Ed25519: o cheie RSA/EC aici ar deschide uşa confuziei de algoritm
        if not isinstance(pub, Ed25519PublicKey):
            log.warning("signed launch: a public key in WEBTERM_LAUNCH_PUBKEY is not Ed25519; ignored")
            continue
        out[key_id(pub)] = pub
    return out


def keys() -> dict:
    """{kid: Ed25519PublicKey}. Recitit doar când textul de config se schimbă (testele îl schimbă)."""
    global _keys_cache
    text = config.LAUNCH_PUBKEY or ""
    if _keys_cache[0] != text:
        _keys_cache = (text, _parse_keys(text))
    return _keys_cache[1]


def enabled() -> bool:
    """Oprită până când există AMBELE: emitentul şi cel puţin o cheie Ed25519 validă (regula 6)."""
    return bool(config.LAUNCH_ISSUER) and bool(keys())


# ── verificarea aserţiunii ────────────────────────────────────────────────────────────────────────

def _str_claim(claims: dict, name: str, lo: int, hi: int) -> str:
    v = claims.get(name)
    if not isinstance(v, str) or not (lo <= len(v.strip()) <= hi) or v != v.strip():
        raise Refused("claim %s missing or malformed" % name)
    if any(ord(c) < 32 or ord(c) == 127 for c in v):
        raise Refused("claim %s has control characters" % name)
    return v


def verify(token) -> dict:
    """Verifică aserţiunea şi întoarce claim-urile normalizate, sau ridică `Refused`. NU consumă
    `jti`-ul (vezi `claim_jti`): verificarea e pură, revendicarea scrie."""
    if not enabled():
        raise Refused("signed launch is not configured")
    if not isinstance(token, str) or not token or len(token) > ASSERTION_MAX \
            or not _JWS_RE.fullmatch(token):
        raise Refused("malformed assertion")
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError:
        raise Refused("malformed assertion header")
    # Algoritmul îl decide gateway-ul, nu aserţiunea: `none`, HS256 cu cheia publică drept secret
    # şi orice altceva cad aici, înainte de orice verificare de semnătură.
    if header.get("alg") != "EdDSA":
        raise Refused("algorithm refused")
    if "crit" in header:
        raise Refused("critical header extensions are not supported")
    kid = header.get("kid")
    key = keys().get(kid) if isinstance(kid, str) else None
    if key is None:
        raise Refused("unknown key id")
    try:
        claims = jwt.decode(
            token, key, algorithms=["EdDSA"], audience=config.PUBLIC_URL,
            issuer=config.LAUNCH_ISSUER, leeway=SKEW,
            options={"require": ["iss", "aud", "sub", "exp", "iat", "jti"]})
    except jwt.InvalidSignatureError:
        raise Refused("bad signature")
    except jwt.ExpiredSignatureError:
        raise Refused("expired")
    except jwt.InvalidAudienceError:
        raise Refused("wrong audience")
    except jwt.InvalidIssuerError:
        raise Refused("wrong issuer")
    except jwt.ImmatureSignatureError:
        raise Refused("not yet valid")
    except jwt.MissingRequiredClaimError as e:
        raise Refused("missing claim %s" % e.claim)
    except jwt.PyJWTError as e:
        raise Refused("invalid assertion (%s)" % type(e).__name__)
    # PyJWT acceptă `aud` ca listă care ne conţine. Contractul cere UN şir: o listă [gwA, gwB]
    # semnată cu aceeaşi cheie ar fi valabilă pe două instanţe, iar `launch_jti` e per instanţă,
    # deci nu opreşte reluarea aceleiaşi aserţiuni pe cealaltă (review Codex D1).
    if claims.get("aud") != config.PUBLIC_URL:
        raise Refused("wrong audience")
    iat, exp = claims.get("iat"), claims.get("exp")
    # bool e subclasă de int în Python: `true` nu e un moment în timp
    if not all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in (iat, exp)):
        raise Refused("iat/exp malformed")
    if exp <= iat or exp - iat > MAX_LIFETIME:
        raise Refused("lifetime over %ds" % MAX_LIFETIME)
    now = time.time()
    if iat > now + SKEW:
        raise Refused("issued in the future")
    if exp + SKEW < now:
        raise Refused("expired")
    sub = _str_claim(claims, "sub", 1, 200)
    jti = claims.get("jti")
    if not isinstance(jti, str) or not _JTI_RE.fullmatch(jti):
        raise Refused("claim jti missing or malformed")
    act = claims.get("act", "terminal")
    if act not in ACTIONS:
        raise Refused("unsupported action")
    # `link_nonce` doar cu act=link, şi act=link doar cu nonce: o lansare obişnuită nu leagă nimic
    nonce = claims.get("link_nonce")
    if act == "link":
        if not isinstance(nonce, str) or not (20 <= len(nonce) <= 100):
            raise Refused("claim link_nonce missing or malformed")
        host = ""
    else:
        if nonce is not None:
            raise Refused("link_nonce on a non-link action")
        host = _str_claim(claims, "host", 1, 128)
    email = claims.get("email")
    email = email.strip()[:254] if isinstance(email, str) else ""
    if any(ord(c) < 32 or ord(c) == 127 for c in email):
        email = ""
    return {"iss": claims["iss"], "sub": sub, "jti": jti, "host": host, "act": act,
            "email": email, "iat": iat, "exp": exp, "link_nonce": nonce if act == "link" else None}


async def claim_jti(claims: dict) -> None:
    """Single-use: inserarea E revendicarea (cheie primară). Un `jti` văzut deja = replay."""
    row = await db.execute_returning(
        "INSERT INTO launch_jti(jti, exp) VALUES(?,?) ON CONFLICT(jti) DO NOTHING RETURNING jti",
        claims["jti"], float(claims["exp"]))
    if row is None:
        raise Refused("replayed jti")


async def sweep_jti() -> int:
    """Janitorul: un `jti` după `exp` + toleranţă nu mai poate fi refolosit oricum (aserţiunea e
    respinsă ca expirată), deci rândul lui nu mai apără nimic."""
    cutoff = time.time() - SKEW - 60
    rows = await db.fetchall("SELECT jti FROM launch_jti WHERE exp < ?", cutoff)
    if rows:
        await db.execute("DELETE FROM launch_jti WHERE exp < ?", cutoff)
    return len(rows)


# ── conturi, legături, Owneri ─────────────────────────────────────────────────────────────────────

async def linked_account(iss: str, sub: str):
    """Contul legat de mână de identitatea (iss, sub) — D2 (b). Fără legătură: None (nicio potrivire
    după email, niciun cont creat la prima lansare)."""
    return await db.fetchone(
        "SELECT u.* FROM launch_links l JOIN users u ON u.id = l.user_id"
        " WHERE l.iss=? AND l.sub=?", iss, sub)


async def owner_level(user_id: int) -> bool:
    """D1 (b): Owner @ all, sau orice legătură de nivel Owner (un rol custom cu o permisiune pe care
    doar Ownerul o are, ori Owner pe un folder). Fail closed: la îndoială, e Owner."""
    if await authz.is_owner_user(user_id):
        return True
    return any(authz.owner_level(b) or b.role_key == "owner" for b in await authz.load_bindings(user_id))


async def factors(user) -> tuple:
    """(totp, passkey): factorii pe care contul îi are. D3: oricare dintre ei → pasul al doilea."""
    # Passkey-ul se oferă doar unde WebAuthn chiar merge (rp_id valid): altfel un cont doar cu
    # passkey ar primi un buton care cade mereu în 401 (review Codex D2), ca la pagina de login.
    pk = None
    if webauthn_api.available():
        pk = await db.fetchone("SELECT 1 FROM webauthn_credentials WHERE user_id=? LIMIT 1", user["id"])
    return bool(user["totp_enabled"]), pk is not None


async def host_for(user_id: int, external_id: str) -> Optional[dict]:
    """Hostul cu id-ul extern pe care contul poate deschide sesiuni (`session.open`), sau None —
    acelaşi None pentru „nu există" şi „n-ai acces" (regula 3: fără oracol de existenţă)."""
    row = await db.fetchone("SELECT id, name FROM hosts WHERE external_id=?", external_id)
    if row is None:
        return None
    grants = await authz.grants_for_user(user_id)
    if "session.open" not in await authz.perms_on(grants, row["id"]):
        return None
    return {"id": row["id"], "name": row["name"]}


# ── bilete (în memorie, cu termen, single-use, plafonate) ─────────────────────────────────────────

_link_nonces: dict = {}        # sha256(nonce) -> {exp, user_id, session}
_factor_tickets: dict = {}     # sha256(bilet) -> {exp, user_id, iss, sub, host, mode, tries, challenge}


def _h(ticket: str) -> str:
    return hashlib.sha256(ticket.encode()).hexdigest()


def _prune(store: dict) -> None:
    now = time.time()
    for k in [k for k, v in store.items() if v["exp"] < now]:
        del store[k]
    while len(store) >= TICKETS_MAX:
        store.pop(next(iter(store)))


def _put(store: dict, data: dict, ttl: int) -> str:
    _prune(store)
    ticket = secrets.token_urlsafe(32)
    store[_h(ticket)] = dict(data, exp=time.time() + ttl)
    return ticket


def _get(store: dict, ticket) -> Optional[dict]:
    if not isinstance(ticket, str) or not (20 <= len(ticket) <= 100):
        return None
    key = _h(ticket)
    e = store.get(key)
    if e is None:
        return None
    if e["exp"] < time.time():
        store.pop(key, None)
        return None
    return e


def _drop(store: dict, ticket) -> None:
    if isinstance(ticket, str):
        store.pop(_h(ticket), None)


def new_link_nonce(user_id: int, session_hash: str) -> str:
    """Legarea porneşte DOAR din EverShell (Settings, cu re-auth): nonce-ul e legat de contul ŞI de
    sesiunea web (hash-ul cookie-ului) care l-au cerut. Lansatorul îl întoarce semnat în `link_nonce`;
    o aserţiune trimisă altcuiva (phishing) nu găseşte sesiunea potrivită şi nu leagă nimic (M1)."""
    return _put(_link_nonces, {"user_id": user_id, "session": session_hash}, LINK_TTL)


def take_link_nonce(nonce) -> Optional[dict]:
    """Single-use: consumat la ORICE încercare, reuşită sau nu (fail closed)."""
    e = _get(_link_nonces, nonce)
    _drop(_link_nonces, nonce)
    return e


def new_factor_ticket(user_id: int, claims: dict, mode: str = "factor") -> str:
    """`mode`: `factor` (D3, cere TOTP/passkey) sau `continue` (ecranul „Eşti autentificat ca …
    — Continuă", L1): niciun cookie înainte de un gest al omului în ACEST browser."""
    return _put(_factor_tickets, {"user_id": user_id, "iss": claims["iss"], "sub": claims["sub"],
                                  "host": claims["host"], "mode": mode, "tries": 0,
                                  "challenge": None}, FACTOR_TTL)


def factor_ticket(ticket) -> Optional[dict]:
    return _get(_factor_tickets, ticket)


def drop_factor_ticket(ticket) -> None:
    _drop(_factor_tickets, ticket)


def note_factor_failure(ticket) -> None:
    """Un factor greşit pe bilet; după FACTOR_MAX_TRIES biletul moare (omul relansează din Kolokat)."""
    e = factor_ticket(ticket)
    if e is None:
        return
    e["tries"] += 1
    if e["tries"] >= FACTOR_MAX_TRIES:
        drop_factor_ticket(ticket)


# ── passkey pe biletul de factor (D3) ─────────────────────────────────────────────────────────────

def passkey_options(e: dict) -> str:
    """Opţiunile ceremoniei, cu challenge-ul legat de BILET (nu de coada anonimă a login-ului).
    Fără `allow_credentials`: passkey-urile WebTerm sunt descoperibile, iar lista n-ar spune nimic
    în plus cuiva care ţine doar biletul."""
    if not webauthn_api.available():
        raise Refused("passkeys are not available on this address")
    options = generate_authentication_options(
        rp_id=webauthn_api.rp_id(), user_verification=UserVerificationRequirement.REQUIRED)
    e["challenge"] = options.challenge
    return options_to_json(options)


async def verify_passkey(e: dict, credential) -> bool:
    """Assertion-ul passkey al CONTULUI biletului, pe challenge-ul biletului (consumat oricum)."""
    challenge, e["challenge"] = e.get("challenge"), None
    if not challenge or not isinstance(credential, dict) or not webauthn_api.available():
        return False
    try:
        cred_id = base64url_to_bytes(str(credential.get("rawId", "")))
    except (ValueError, TypeError):
        return False
    row = await db.fetchone("SELECT * FROM webauthn_credentials WHERE credential_id=? AND user_id=?",
                            cred_id, e["user_id"])
    if row is None:
        return False
    try:
        result = verify_authentication_response(
            credential=credential, expected_challenge=challenge, expected_rp_id=webauthn_api.rp_id(),
            expected_origin=config.PUBLIC_URL, credential_public_key=row["public_key"],
            credential_current_sign_count=row["sign_count"], require_user_verification=True)
    except Exception:                       # noqa: BLE001 — orice eşec al bibliotecii = nu
        return False
    await db.execute("UPDATE webauthn_credentials SET sign_count=? WHERE id=?",
                     result.new_sign_count, row["id"])
    return True
