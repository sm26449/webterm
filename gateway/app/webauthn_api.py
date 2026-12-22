"""Passkey (WebAuthn) registration and login."""

import base64
import ipaddress
import json
import time
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel
from webauthn import (generate_authentication_options,
                      generate_registration_options, options_to_json,
                      verify_authentication_response,
                      verify_registration_response)
from webauthn.helpers import base64url_to_bytes
from webauthn.helpers.structs import (AuthenticatorSelectionCriteria,
                                      PublicKeyCredentialDescriptor,
                                      ResidentKeyRequirement,
                                      UserVerificationRequirement)

from . import audit, authz, config, db, email_alerts, oidc, security
from .errors import ApiError

router = APIRouter(prefix="/api/webauthn", dependencies=[Depends(authz.declared)])

# challenge-uri emise pentru cereri AUTENTIFICATE (înrolare, step-up), legate de contul care le-a cerut
_challenges = {}          # b64url(challenge) -> (expiry, user_id, binding)
CHALLENGE_TTL = 300


def _rp_id() -> str:
    return urlparse(config.PUBLIC_URL).hostname or "localhost"


def rp_id() -> str:
    """Public pentru lansarea semnată (launch.py), care rulează ceremonia passkey pe biletul ei."""
    return _rp_id()


def available() -> bool:
    """WebAuthn rp_id must be a domain; IP addresses don't qualify."""
    host = urlparse(config.PUBLIC_URL).hostname or ""
    if host == "localhost":
        return True
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        return "." in host


CHALLENGE_MAX = 256          # bound memory: login/options is unauthenticated
# Plafon PER CONT pe coada autentificată. Plafonul global singur se evacua FIFO între conturi: un
# cont ostil care cerea `/stepup/options` în buclă (îi ajunge `host.view`) scotea challenge-ul pe
# care alt utilizator tocmai îl primise → acela nu mai trecea de 2FA pe hosturile care îl cer
# (DoS între utilizatori, găsit la auditul din 2026-11). Acum un cont îşi poate evacua doar
# PROPRIILE challenge-uri; 8 acoperă câteva taburi/popout-uri care cer step-up în acelaşi timp.
CHALLENGE_PER_USER_MAX = 8

# Cozi SEPARATE pentru cererile anonime şi cele autentificate. Plafonul era comun, iar evacuarea
# FIFO: 256 de apeluri pe `/login/options` (endpoint neautentificat, câteva zeci de ms) scoteau
# challenge-ul pe care utilizatorul tocmai îl primise şi nu-l atinsese încă cu cheia. Sub flood:
# login cu passkey imposibil, ÎNROLARE imposibilă şi step-up 2FA imposibil — adică hosturile
# marcate „cere 2FA" deveneau inaccesibile, cu mesajul „challenge necunoscut sau expirat;
# reîncearcă", care trimite omul într-o buclă. Plafonul apăra memoria şi deschidea o negare de
# serviciu; separarea păstrează prima proprietate fără a doua.
_challenges_anon: dict = {}   # b64url(challenge) -> expiry epoch


def _b64(challenge: bytes) -> str:
    return base64.urlsafe_b64encode(challenge).rstrip(b"=").decode()


def _remember_anon(challenge: bytes, address: str = "") -> None:
    now = time.time()
    for key in [k for k, (expiry, _) in _challenges_anon.items() if expiry < now]:
        del _challenges_anon[key]
    mine = [k for k, (_, owner) in _challenges_anon.items() if owner == address]
    if len(mine) >= CHALLENGE_PER_USER_MAX:
        del _challenges_anon[mine[0]]
    while len(_challenges_anon) >= CHALLENGE_MAX:
        _challenges_anon.pop(next(iter(_challenges_anon)))
    _challenges_anon[_b64(challenge)] = (now + CHALLENGE_TTL, address)


def _remember(challenge: bytes, user_id: int, binding=None) -> None:
    """Challenge pentru o cerere autentificată, legat de `user_id`. Evacuarea nu atinge NICIODATĂ
    challenge-urile altui cont cât timp contul curent are de unde ceda: întâi plafonul per cont
    (cel mai vechi al lui), iar la plafonul global cel mai vechi al contului care ţine CELE MAI
    MULTE — un grup de conturi ostile nu poate scoate challenge-ul unic al victimei (cât timp
    sunt sub CHALLENGE_MAX conturi active; peste atât memoria rămâne plafonată, iar ceva cedează)."""
    now = time.time()
    for key in [k for k, (exp, _, _) in _challenges.items() if exp < now]:
        del _challenges[key]
    mine = [k for k, (_, uid, _) in _challenges.items() if uid == user_id]
    while len(mine) >= CHALLENGE_PER_USER_MAX:
        del _challenges[mine.pop(0)]          # dict-ul păstrează ordinea inserării: primul = cel mai vechi
    while len(_challenges) >= CHALLENGE_MAX:
        counts: dict = {}
        first: dict = {}                      # uid -> poziţia celui mai vechi challenge al lui
        for i, (_, uid, _) in enumerate(_challenges.values()):
            counts[uid] = counts.get(uid, 0) + 1
            first.setdefault(uid, i)
        top = max(counts.values())
        # La egalitate cedează CEL CARE CERE; altfel, dintre cei cu cele mai multe, cel care a
        # venit ULTIMUL. Alegerea „primul din coadă" lovea tocmai cel mai vechi deţinător — de
        # regulă victima: cu 2 challenge-uri (două taburi) ajungeau ~127 de conturi ostile.
        if counts.get(user_id, 0) >= top:
            hog = user_id
        else:
            hog = max((u for u, n in counts.items() if n == top), key=first.get)
        del _challenges[next(k for k, (_, uid, _) in _challenges.items() if uid == hog)]
    _challenges[_b64(challenge)] = (now + CHALLENGE_TTL, user_id, binding)


def _client_challenge(credential: dict) -> str:
    try:
        client_data = json.loads(base64url_to_bytes(credential["response"]["clientDataJSON"]))
        challenge_b64 = client_data["challenge"]
    except (KeyError, ValueError, TypeError, RecursionError):   # JSON adânc imbricat → 400, nu 500
        raise ApiError(400, "passkey.malformed", "malformed credential")
    if not isinstance(challenge_b64, str):
        raise ApiError(400, "passkey.malformed", "malformed credential")
    return challenge_b64


def _expired() -> ApiError:
    return ApiError(400, "passkey.challengeExpired", "unknown or expired challenge; try again")


def _consume_anon(credential: dict) -> bytes:
    """Login: doar challenge-uri emise de `/login/options` (coada anonimă)."""
    challenge_b64 = _client_challenge(credential)
    expiry = _challenges_anon.pop(challenge_b64, None)
    if not expiry or expiry[0] < time.time():
        raise _expired()
    return base64url_to_bytes(challenge_b64)


def _take(credential: dict, user_id: int, host_id=None):
    """Înrolare / step-up: doar un challenge emis ACESTUI cont. Unul al altui cont e refuzat ca
    necunoscut şi NU e scos din coadă — o cerere străină nu are niciun efect asupra victimei."""
    challenge_b64 = _client_challenge(credential)
    entry = _challenges.get(challenge_b64)
    if entry is None or entry[1] != user_id:
        raise _expired()
    del _challenges[challenge_b64]
    if entry[0] < time.time():
        raise _expired()
    binding = entry[2]
    # Scopul şi marcajul dispar odată cu challenge-ul, inclusiv la expirare sau evacuare.
    if (binding[0] if binding is not None else None) != host_id:
        raise _expired()
    return base64url_to_bytes(challenge_b64), binding[1] if binding is not None else None


def _consume(credential: dict, user_id: int) -> bytes:
    challenge, _ = _take(credential, user_id)
    return challenge


class CredentialBody(BaseModel):
    credential: dict
    name: str = ""
    password: str = ""      # M1: re-autentificare la înrolarea unui passkey nou
    totp_code: str = ""     # al doilea factor, când contul are TOTP activ
    email_code: str = ""    # alternativa, când n-are TOTP şi vine de pe un dispozitiv nou


@router.post("/register/options")
async def register_options(user=Depends(security.require_user)):
    existing = await db.fetchall(
        "SELECT credential_id FROM webauthn_credentials WHERE user_id=?", user["id"])
    options = generate_registration_options(
        rp_id=_rp_id(),
        rp_name="EverShell",
        user_id=str(user["id"]).encode(),
        user_name=user["email"],
        exclude_credentials=[
            PublicKeyCredentialDescriptor(id=row["credential_id"]) for row in existing],
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED),
    )
    _remember(options.challenge, user["id"])
    return Response(options_to_json(options), media_type="application/json")


async def _verify_reauth(user, password: str) -> bool:
    """Re-autentificare cu parola în sesiune, PLAFONATĂ ca /api/login (cheie pe cont) — la fel ca
    `stepup.verify_reauth_password`. FĂRĂ plafonare, un cookie furat ar avea un oracle de
    ghicire a parolei ne-throttled pe endpoint-urile de credențiale (enroll/delete passkey)."""
    key = "reauth:%d" % user["id"]
    allowed, retry = security.login_allowed(key)
    if not allowed:
        raise ApiError(429, "auth.rateLimited", f"too many attempts; retry in {retry}s",
                       headers={"Retry-After": str(retry)}, vars={"retry": int(retry)})
    with security.hold_attempt(key):    # M-1 (audit 3.9.1): rezervat înainte de `await`
        await security.apply_global_tarpit(retry)   # F-02: frână, nu poartă
        if await security.verify_password_async(password, user["password_hash"]):
            security.record_login_success(key)
            return True
        security.record_login_failure(key)
        return False


async def second_gate(user, request: Request, body, what: str) -> None:
    """Al doilea factor peste parolă, pentru operaţiile care schimbă SETUL de passkey-uri.

    Parola singură nu mai ajunge: cine o are (reutilizată, scursă, ghicită) îşi putea înrola
    propriul passkey — adică îşi făcea o cheie permanentă, rezistentă la phishing, la contul
    tău — sau ţi-l putea şterge pe al tău. Amândouă sunt schimbări de credenţiale, nu setări.

    Cu TOTP activ cerem codul de pe telefon (sau un cod de recuperare, pe care `verify_second_factor`
    îl acceptă la fel). Fără TOTP, singurul canal separat rămas e emailul, şi îl cerem doar de pe
    un dispozitiv nestabilit — de pe maşina ta obişnuită parola rămâne suficientă, ca până acum.

    Nu acceptăm emailul CA ÎNLOCUITOR pentru TOTP: dacă ar merge şi aşa, 2FA-ul ar valora exact
    cât accesul la inbox, iar telefonul n-ar mai apăra nimic. Pentru telefonul pierdut există
    codurile de recuperare, iar dacă s-au pierdut şi ele, `python3 -m app.admin` de pe server —
    o poartă mult mai înaltă decât o cutie poştală."""
    if user["totp_enabled"]:
        if not body.totp_code:
            raise ApiError(403, "passkey.totpRequired",
                           "enter your 2FA code to %s" % what)
        # Contor SEPARAT, şi asta e miezul: `_verify_reauth` de mai sus apelează
        # `record_login_success` când parola e corectă, ceea ce ŞTERGE contorul de eşecuri.
        # Un atacator care deja are parola trimitea la nesfârşit (parolă bună + cod ghicit):
        # fiecare încercare îşi curăţa singură urma, deci codul din şase cifre se putea ghici
        # fără niciun lockout, limitat doar de costul argon2. Cheia asta n-o resetează nimeni
        # altcineva. Semnalat de un audit extern pe 2026-08-09, pe cod scris în aceeaşi zi.
        key = "passkey2fa:%d" % user["id"]
        allowed, retry = security.login_allowed(key)
        if not allowed:
            raise ApiError(429, "passkey.tooManyTotp",
                           "too many wrong 2FA codes; retry in %ds" % retry)
        with security.hold_attempt(key):    # M-1 (audit 3.9.1): rezervat înainte de `await`
            await security.apply_global_tarpit(retry)   # F-02: frână, nu poartă
            totp_ok = await security.verify_second_factor(user, body.totp_code)
            if not totp_ok:
                security.record_login_failure(key)
        if not totp_ok:
            # FĂRĂ portiţă „codul corect trece oricum în lockout", spre deosebire de calea cu
            # parola: acolo portiţa există ca atacatorul să nu poată închide contul proprietarului
            # cu parole greşite. Aici ar anula exact apărarea — ghicitorul are nevoie de o
            # singură nimereală, iar dacă aceea trece, plafonul n-a existat. Costul asumat: cine
            # îţi ştie deja parola îţi poate bloca 15 minute administrarea passkey-urilor.
            # (eşecul e deja numărat mai sus, înainte de eliberarea rezervării)
            raise ApiError(401, "passkey.badTotp", "wrong or already-used 2FA code")
        security.record_login_success(key)
        return
    if not await security.session_is_new_device(request):
        return
    if not await email_alerts.smtp_ready():
        return
    if not body.email_code:
        code = await security.issue_email_challenge(user["id"], "passkey")
        try:
            if code is not None:
                await email_alerts.send_account_code(user["email"], code, what)
        except Exception as e:                       # noqa: BLE001
            raise ApiError(503, "account.codeSendFailed",
                           "could not send the confirmation code by email: %s" % e)
        raise ApiError(403, "account.codeRequired",
                       "this device is new — enter the code we just emailed to %s"
                       % user["email"])
    if not await security.consume_email_challenge(user["id"], "passkey", body.email_code):
        raise ApiError(401, "account.badCode", "wrong or expired confirmation code")


@router.post("/register/verify")
async def register_verify(body: CredentialBody, request: Request,
                          user=Depends(security.require_user)):
    # M1: înrolarea unui passkey e o schimbare de credențiale — un cookie furat NU trebuie să poată
    # adăuga un factor persistent. Cerem re-autentificare cu parola contului (plafonată) + notificare.
    if not await _verify_reauth(user, body.password):
        raise ApiError(401, "passkey.passwordRequired", "re-enter your account password to add a passkey")
    await second_gate(user, request, body, "enrol a passkey on your WebTerm account")
    expected = _consume(body.credential, user["id"])
    try:
        result = verify_registration_response(
            credential=body.credential,
            expected_challenge=expected,
            expected_rp_id=_rp_id(),
            expected_origin=config.PUBLIC_URL,
        )
    except Exception as e:
        raise ApiError(400, "passkey.verifyFailed", "verification failed: %s" % e)
    await db.execute(
        "INSERT INTO webauthn_credentials(user_id, credential_id, public_key,"
        " sign_count, name, created) VALUES(?,?,?,?,?,?)",
        user["id"], result.credential_id, result.credential_public_key,
        result.sign_count, body.name[:60] or "passkey", time.time())
    email_alerts.notify_security_change(
        "new passkey enrolled", security.client_ip(request), user["email"], user_id=user["id"],
        what_key="passkey_added")
    return {"ok": True}


@router.post("/login/options")
async def login_options(request: Request):
    options = generate_authentication_options(
        rp_id=_rp_id(),
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    _remember_anon(options.challenge, security.ip_key(security.client_ip(request)))
    return Response(options_to_json(options), media_type="application/json")


@router.post("/login/verify")
async def login_verify(body: CredentialBody, request: Request, response: Response):
    ip = security.client_ip(request)
    allowed, retry = security.login_allowed(ip)
    if not allowed:
        raise ApiError(429, "auth.rateLimited", f"too many attempts; retry in {retry}s",
                       headers={"Retry-After": str(retry)}, vars={"retry": int(retry)})
    # M-1 (audit 3.9.1): locul IP-ului se rezervă sincron, înainte de primul `await`
    with security.hold_attempt(ip):
        await security.apply_global_tarpit(retry)   # F-02: frână, nu poartă
        expected = _consume_anon(body.credential)
        cred_id = base64url_to_bytes(body.credential.get("rawId", ""))
        row = await db.fetchone(
            "SELECT * FROM webauthn_credentials WHERE credential_id=?", cred_id)
        if not row:
            security.record_login_failure(ip)
            raise ApiError(401, "passkey.unknown", "unknown passkey")
        try:
            result = verify_authentication_response(
                credential=body.credential,
                expected_challenge=expected,
                expected_rp_id=_rp_id(),
                expected_origin=config.PUBLIC_URL,
                credential_public_key=row["public_key"],
                credential_current_sign_count=row["sign_count"],
                require_user_verification=True,
            )
        except Exception as e:
            security.record_login_failure(ip)
            raise ApiError(401, "passkey.authFailed", "authentication failed: %s" % e)
    await db.execute("UPDATE webauthn_credentials SET sign_count=? WHERE id=?",
                     result.new_sign_count, row["id"])
    user = await db.fetchone("SELECT * FROM users WHERE id=?", row["user_id"])
    # 3.6.5 (WEBTERM_OIDC_SSO_ONLY): un cont SSO-only (fără parolă locală) intră DOAR prin SSO,
    # ca fiecare intrare să re-citească grupurile din IdP (revocare rapidă). Passkey-ul rămâne
    # al doilea factor / step-up. Verificat DUPĂ semnătură: un credential_id nu trebuie să afle
    # nimic despre cont fără cheia privată.
    # 3.6.11: contul dezactivat (SCIM): verificat tot DUPĂ semnătură
    if user is None or user["disabled"]:
        audit.actor(request, user["email"] if user else "")
        audit.detail(request, "passkey sign-in refused: the account is disabled")
        raise ApiError(403, "auth.accountDisabled",
                       "this account is disabled; an Owner can re-enable it")
    if config.OIDC_SSO_ONLY and (user is None or user["local_password"] == 0):
        audit.actor(request, user["email"] if user else "")
        audit.detail(request, "passkey sign-in refused: the account signs in with SSO only "
                              "(WEBTERM_OIDC_SSO_ONLY)")
        raise ApiError(403, "auth.ssoOnly", "this account signs in with SSO only")
    # un succes pe CONTUL ăsta: nu şterge eşecurile IP-ului pe alte conturi (review 3.9.1, ca la parolă)
    acct = security.login_key(user["email"]) if user else None
    security.record_login_success(ip, acct)
    if acct:
        security.note_account_success(acct, ip)
    new_device = False
    if user:
        new_device = await security.note_new_login(
            user, ip, request.headers.get("user-agent", ""))
    token = await security.create_web_session(
        row["user_id"], request.headers.get("user-agent", ""), new_device, method="passkey")
    security.set_session_cookie(response, token)
    return {"ok": True}


# ── Step-up: dovada unui passkey înainte de a conecta un host cu 2FA ──────────

class StepupOptions(BaseModel):
    host_id: int


class StepupVerify(BaseModel):
    host_id: int
    credential: dict


@router.post("/stepup/options")
async def stepup_options(body: StepupOptions, user=Depends(authz.perm('host.view', host='body:host_id', zero_is_self=True))):
    """La fel ca login/options, dar autentificat și limitat la passkey-urile
    utilizatorului curent (nu e un login nou, ci o re-verificare)."""
    # Capturăm generaţia înainte de citirea asincronă a cheilor contului (INV-04).
    binding = (body.host_id, oidc.host_ceremony(body.host_id) if body.host_id else None)
    creds = await db.fetchall(
        "SELECT credential_id FROM webauthn_credentials WHERE user_id=?", user["id"])
    options = generate_authentication_options(
        rp_id=_rp_id(),
        user_verification=UserVerificationRequirement.REQUIRED,
        allow_credentials=[PublicKeyCredentialDescriptor(id=r["credential_id"])
                           for r in creds] or None,
    )
    _remember(options.challenge, user["id"], binding)
    return Response(options_to_json(options), media_type="application/json")


@router.post("/stepup/verify")
async def stepup_verify(body: StepupVerify, request: Request,
                        user=Depends(authz.perm('host.view', host='body:host_id', zero_is_self=True))):
    ip = security.client_ip(request)
    allowed, retry = security.login_allowed(ip)
    if not allowed:
        raise ApiError(429, "auth.rateLimited", f"too many attempts; retry in {retry}s",
                       headers={"Retry-After": str(retry)}, vars={"retry": int(retry)})
    # M-1 (audit 3.9.1): locul IP-ului se rezervă sincron, înainte de primul `await`
    with security.hold_attempt(ip):
        await security.apply_global_tarpit(retry)   # F-02: frână, nu poartă
        expected, marker = _take(body.credential, user["id"], body.host_id)
        cred_id = base64url_to_bytes(body.credential.get("rawId", ""))
        # legat de utilizatorul curent: un passkey al altcuiva nu deblochează nimic
        row = await db.fetchone(
            "SELECT * FROM webauthn_credentials WHERE credential_id=? AND user_id=?",
            cred_id, user["id"])
        if not row:
            security.record_login_failure(ip)
            raise ApiError(401, "passkey.unknown", "unknown passkey")
        try:
            result = verify_authentication_response(
                credential=body.credential,
                expected_challenge=expected,
                expected_rp_id=_rp_id(),
                expected_origin=config.PUBLIC_URL,
                credential_public_key=row["public_key"],
                credential_current_sign_count=row["sign_count"],
                require_user_verification=True,
            )
        except Exception as e:
            security.record_login_failure(ip)
            raise ApiError(401, "passkey.authFailed", "2FA verification failed: %s" % e)
    await db.execute("UPDATE webauthn_credentials SET sign_count=? WHERE id=?",
                     result.new_sign_count, row["id"])
    security.record_login_success(ip, security.login_key(user["email"]))
    # verificat SINCRON cu emiterea (după ultimul await): hostul şters între timp, cu id-ul poate
    # deja refolosit, nu primeşte grantul ceremoniei pornite pe cel vechi
    if marker is not None and not marker.valid:
        raise _expired()
    return {"grant": security.issue_stepup_grant(user["id"], body.host_id)}


@router.get("/credentials")
async def list_credentials(user=Depends(security.require_user)):
    rows = await db.fetchall(
        "SELECT id, name, created FROM webauthn_credentials WHERE user_id=?", user["id"])
    return [{"id": r["id"], "name": r["name"], "created": r["created"]} for r in rows]


class CredDelete(BaseModel):
    password: str = ""
    totp_code: str = ""
    email_code: str = ""


@router.delete("/credentials/{cred_id}")
async def delete_credential(cred_id: int, body: CredDelete, request: Request,
                            user=Depends(security.require_user)):
    # M1: scoaterea unui factor rezistent la phishing e schimbare de credențiale — cere parola
    # (plafonată, ca un cookie furat să nu aibă un oracle de ghicire ne-throttled).
    if not await _verify_reauth(user, body.password):
        raise ApiError(401, "auth.wrongPassword", "wrong account password")
    await second_gate(user, request, body, "remove a passkey from your WebTerm account")
    await db.execute("DELETE FROM webauthn_credentials WHERE id=? AND user_id=?",
                     cred_id, user["id"])
    # scoaterea unui factor e o schimbare de credențiale: închide ferestrele de step-up (H1) și anunță
    security.clear_stepup_for(user["id"])
    email_alerts.notify_security_change(
        "passkey deleted", security.client_ip(request), user["email"], severity="critical",
        user_id=user["id"], what_key="passkey_deleted")
    return {"ok": True}
