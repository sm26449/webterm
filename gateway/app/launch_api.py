"""Signed launch routes (docs/design/SIGNED-LAUNCH.md): `POST /api/launch` and its follow-ups.

- `POST /api/launch` — the assertion from `/launch#a=…`: verify, claim the `jti`, map to the hand-
  linked account, then ask the person to continue (or for the second factor); with `act=link` and a
  `link_nonce`, finish a link the signed-in person started in Settings.
- `POST /api/launch/passkey-options`, `POST /api/launch/verify` — the continue / second-factor step.
- `POST /api/launch/link` — start linking: reauth, then a nonce bound to this web session and a
  redirect to the launcher (`WEBTERM_LAUNCH_LINK_URL`).
- `GET /api/launch/links`, `DELETE /api/launch/links/{link_id}` — their own links.

The logic lives in launch.py; this module only maps it to HTTP, audit and alerts.
"""

import time
from typing import Optional
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ValidationError

from . import audit, authz, config, db, email_alerts, launch, security, stepup
from .errors import ApiError, rate_limited

router = APIRouter(dependencies=[Depends(authz.declared)])

BODY_MAX = 16384     # aserţiunea (≤4 KiB) sau un assertion WebAuthn; peste asta e abuz pre-auth


def _invalid() -> ApiError:
    """Refuzul UNIFORM (SIGNED-LAUNCH.md): acelaşi cod şi acelaşi text pentru orice motiv — semnătură,
    cheie, audienţă, expirare, replay, identitate nelegată, cont dezactivat, Owner, nonce de legare
    greşit. Motivul real merge doar în audit."""
    return ApiError(401, "launch.invalid", "this launch link is no longer valid; sign in to EverShell")


async def _read_capped(request: Request, cap: int) -> bytes:
    """Corpul cu plafon REAL, numărat pe măsură ce curge (ca /api/login): rută publică, pre-auth."""
    cl = request.headers.get("content-length")
    if cl is not None:
        try:
            if int(cl) > cap:
                raise ApiError(413, "req.tooLarge", "request body too large")
        except ValueError:
            pass
    total, chunks = 0, []
    async for chunk in request.stream():
        total += len(chunk)
        if total > cap:
            raise ApiError(413, "req.tooLarge", "request body too large")
        chunks.append(chunk)
    return b"".join(chunks)


class LaunchIn(BaseModel):
    a: str = ""


class FactorIn(BaseModel):
    ticket: str = ""
    totp_code: str = ""
    credential: Optional[dict] = None
    proceed: bool = False          # ecranul „Continuă" (L1): biletul în modul `continue`


class TicketIn(BaseModel):
    ticket: str = ""


class LinkStartIn(BaseModel):
    current_password: str = ""
    stepup_grant: str = ""
    totp_code: str = ""
    email_code: str = ""


async def _parse(request: Request, model):
    raw = await _read_capped(request, BODY_MAX)
    try:
        return model.model_validate_json(raw or b"{}")
    except ValidationError:
        raise _invalid()


def _ip_gate(ip: str) -> int:
    """Plafonul de login pe IP (regula „rate limit" din SIGNED-LAUNCH.md). Întoarce `retry` pentru
    frâna globală; în lockout, 429 fără actor (deci fără rând de audit, ca /api/login)."""
    allowed, retry = security.login_allowed(ip)
    if not allowed:
        raise rate_limited(retry)
    return retry


def _who(claims: dict) -> str:
    return "launch from %s for %s" % (str(claims.get("iss", ""))[:80], str(claims.get("sub", ""))[:80])


def _refuse(request: Request, ip: str, reason: str) -> ApiError:
    """Refuz după o aserţiune VALIDĂ (identitate nelegată, cont dezactivat, Owner, nonce): numărat pe
    IP şi auditat cu motivul real; browserul vede tot refuzul uniform."""
    security.record_login_failure(ip)
    audit.detail(request, "signed launch refused: " + reason)
    return _invalid()


async def _landing(user_id: int, external_id: str) -> dict:
    """Unde aterizează browserul: lansatorul „New session" al hostului, sau tabloul cu un mesaj
    „n-ai acces la host" — acelaşi pentru un host inexistent şi unul interzis (regula 3)."""
    h = await launch.host_for(user_id, external_id)
    if h is None:
        return {"ok": True, "next": "", "host_denied": True}
    return {"ok": True, "next": "#/new/%d" % h["id"], "host_id": h["id"], "host_name": h["name"]}


async def _account_ok(request: Request, ip: str, user) -> None:
    """Verificările de la FIECARE lansare (D1, regula 1), refăcute şi la pasul continuă/factor."""
    # INV-16 (docs/design/INVARIANTS.md): doar un cont legat de mână, activ, niciodată un Owner.
    if user is None:
        raise _refuse(request, ip, "the identity is not linked")
    if user["disabled"]:
        raise _refuse(request, ip, "the account is disabled")
    if config.OIDC_SSO_ONLY and user["local_password"] == 0:
        # ca la passkey: un cont SSO-only intră doar prin SSO, care re-citeşte grupurile din IdP
        raise _refuse(request, ip, "the account signs in with SSO only (WEBTERM_OIDC_SSO_ONLY)")
    if await launch.owner_level(user["id"]):
        raise _refuse(request, ip, "Owner accounts cannot be signed in by launch (D1)")


def _other_account(request: Request, cur, user) -> None:
    """Regula 4: o sesiune a ALTUI cont în acest browser → refuz spus pe nume (login-CSRF: cineva
    îţi trimite propriul lui link Kolokat ca să te arunce în contul lui)."""
    if cur is not None and cur["id"] != user["id"]:
        audit.detail(request, "signed launch refused: this browser is signed in as another account")
        raise ApiError(409, "launch.otherAccount",
                       "this browser is signed in to another EverShell account; sign out first")


async def _sign_in(request: Request, response: Response, user, claims: dict, ip: str) -> dict:
    ua = request.headers.get("user-agent", "")
    security.record_login_success(ip, security.login_key(user["email"]))
    new_device = await security.note_new_login(user, ip, ua)
    token = await security.create_web_session(user["id"], ua, new_device, method="launch")
    security.set_session_cookie(response, token)
    out = await _landing(user["id"], claims["host"])
    audit.detail(request, "signed in by %s, host %s" % (
        _who(claims), out.get("host_name") or "(none: missing or no access)"))
    return out


def _session_hash(request: Request) -> str:
    tok = request.cookies.get(security.COOKIE_NAME) or ""
    return security.sha256_hex(tok) if tok else ""


async def _finish_link(request: Request, ip: str, claims: dict, cur) -> dict:
    """act=link: leagă (iss, sub) DOAR de contul care a pornit legarea din ACEST browser (M1).
    Nonce-ul se consumă la orice încercare; orice nepotrivire = refuzul uniform."""
    e = launch.take_link_nonce(claims["link_nonce"])
    if cur is not None:
        audit.actor(request, cur["email"])
    if e is None:
        raise _refuse(request, ip, "link nonce unknown, expired or already used (%s)" % _who(claims))
    if cur is None or e["user_id"] != cur["id"] or not _session_hash(request) \
            or e["session"] != _session_hash(request):
        raise _refuse(request, ip, "link nonce bound to another session or account (%s)" % _who(claims))
    # INV-16 (docs/design/INVARIANTS.md): niciodată un Owner, nici la legare (rolul se poate
    # schimba între pornirea legării şi întoarcerea de la lansator)
    if cur["disabled"] or await launch.owner_level(cur["id"]):
        raise _refuse(request, ip, "linking refused for an Owner or disabled account (D1)")
    row = await db.execute_returning(
        "INSERT INTO launch_links(iss, sub, user_id, email, created) VALUES(?,?,?,?,?)"
        " ON CONFLICT(iss, sub) DO NOTHING RETURNING id",
        claims["iss"], claims["sub"], cur["id"], claims["email"], time.time())
    if row is None:
        prev = await db.fetchone("SELECT user_id FROM launch_links WHERE iss=? AND sub=?",
                                 claims["iss"], claims["sub"])
        if prev is None or prev["user_id"] != cur["id"]:
            audit.detail(request, "signed launch: linking refused, %s is linked to another account"
                         % _who(claims))
            raise ApiError(409, "launch.alreadyLinked",
                           "this identity is already linked to another EverShell account")
        audit.detail(request, "signed launch: identity already linked to this account (%s)" % _who(claims))
        return {"ok": True, "linked": True, "next": ""}
    audit.detail(request, "signed launch: identity linked (%s)" % _who(claims))
    email_alerts.notify_security_change(
        "a sign-in from another system (%s) was linked to this account" % claims["iss"][:80], ip,
        cur["email"], user_id=cur["id"], what_key="launch_linked")
    return {"ok": True, "linked": True, "next": ""}


# ── [auth] POST /api/launch ─────────────────────────────────────────────────────────────────────────

@router.post("/api/launch")
async def launch_signin(request: Request, response: Response):
    body = await _parse(request, LaunchIn)
    ip = security.client_ip(request)
    retry = _ip_gate(ip)
    # M-1 (audit 3.9.1): locul IP-ului se rezervă sincron, înainte de primul `await`
    with security.hold_attempt(ip):
        await security.apply_global_tarpit(retry)
        try:
            claims = launch.verify(body.a)
            await launch.claim_jti(claims)          # single-use, ÎNAINTE de orice efect
        except launch.Refused as e:
            security.record_login_failure(ip)
            # fără actor: rândul anonim cade din audit (anti-inundare); motivul rămâne în log, fără
            # aserţiune — doar motivul, în engleză
            launch.log.info("signed launch refused from %s: %s", ip, e.reason)
            raise _invalid()
        cur = await security.user_for_token(request.cookies.get(security.COOKIE_NAME))
        if claims["act"] == "link":
            return await _finish_link(request, ip, claims, cur)
        user = await launch.linked_account(claims["iss"], claims["sub"])
        if user is None:
            # D2 (b): identitate nelegată → refuzul uniform. Legarea porneşte doar din EverShell.
            audit.actor(request, "launch:" + claims["sub"][:60])
            raise _refuse(request, ip, "%s: identity not linked" % _who(claims))
        audit.actor(request, user["email"])
        await _account_ok(request, ip, user)
        _other_account(request, cur, user)
        if cur is not None:
            # acelaşi cont, deja autentificat: nicio sesiune nouă, doar navigare
            out = await _landing(user["id"], claims["host"])
            audit.detail(request, "signed %s: already signed in, navigating" % _who(claims))
            return out
        totp, passkey = await launch.factors(user)
        mode = "factor" if (totp or passkey) else "continue"
        # D3 (b): un factor, dacă contul are; altfel ecranul „Continuă" (L1). În ambele cazuri cookie-ul
        # vine abia după un gest al omului în acest browser, iar ecranul spune ÎN CE CONT intră.
        audit.detail(request, "signed %s: %s requested" % (
            _who(claims), "second factor" if mode == "factor" else "confirmation"))
        out = {"ok": False, "ticket": launch.new_factor_ticket(user["id"], claims, mode),
               "account": user["email"], "issuer": claims["iss"]}
        if mode == "factor":
            out["second_factor"] = {"totp": totp, "passkey": passkey}
        else:
            out["confirm"] = True
        return out


# ── [auth] Continue / second factor on a launch (L1, D3) ───────────────────────────────────────────

@router.post("/api/launch/passkey-options")
async def launch_passkey_options(request: Request):
    body = await _parse(request, TicketIn)
    _ip_gate(security.client_ip(request))
    # fail closed: lansatorul scos din config între paşi → biletele rămase nu mai deschid nimic
    e = launch.factor_ticket(body.ticket) if launch.enabled() else None
    if e is None or e["mode"] != "factor":
        raise _invalid()
    try:
        return Response(launch.passkey_options(e), media_type="application/json")
    except launch.Refused:
        raise _invalid()


@router.post("/api/launch/verify")
async def launch_verify(request: Request, response: Response):
    body = await _parse(request, FactorIn)
    ip = security.client_ip(request)
    retry = _ip_gate(ip)
    # L2: rezervat sincron, imediat după poartă, înainte de orice `await` (ca /api/login)
    with security.hold_attempt(ip) as hold:
        e = launch.factor_ticket(body.ticket) if launch.enabled() else None
        if e is None:
            raise _invalid()
        user = await db.fetchone("SELECT * FROM users WHERE id=?", e["user_id"])
        linked = await launch.linked_account(e["iss"], e["sub"])
        if user is not None:
            audit.actor(request, user["email"])
        if linked is None or user is None or linked["id"] != user["id"]:
            launch.drop_factor_ticket(body.ticket)
            raise _refuse(request, ip, "the identity was unlinked before the sign-in finished")
        try:
            await _account_ok(request, ip, user)
        except ApiError:
            launch.drop_factor_ticket(body.ticket)
            raise
        cur = await security.user_for_token(request.cookies.get(security.COOKIE_NAME))
        # Biletul e de unică folosinţă şi pe refuzuri (review Codex D3), nu doar la succes.
        try:
            _other_account(request, cur, user)
        except ApiError:
            launch.drop_factor_ticket(body.ticket)
            raise
        claims = {"iss": e["iss"], "sub": e["sub"], "host": e["host"]}
        if e["mode"] == "continue":
            if not body.proceed:
                launch.drop_factor_ticket(body.ticket)
                raise _invalid()
        elif body.credential is not None:
            await security.apply_global_tarpit(retry)
            ok = await launch.verify_passkey(e, body.credential)
            if not ok:
                security.record_login_failure(ip)
                launch.note_factor_failure(body.ticket)
                audit.detail(request, "signed %s: passkey refused" % _who(claims))
                raise ApiError(401, "passkey.authFailed", "authentication failed")
        else:
            if not user["totp_enabled"] or not body.totp_code.strip():
                raise ApiError(401, "auth.bad2fa", "wrong 2FA code")
            # acelaşi plafon PE CONT ca la /api/login: lansarea nu dă încercări în plus la cele 10^6 coduri
            tkey = "login-totp:%d" % user["id"]
            t_ok, t_retry = security.login_allowed(tkey)
            if not t_ok:
                raise rate_limited(t_retry)
            hold.add(tkey)
            await security.apply_global_tarpit(retry)
            if not await security.verify_second_factor(user, body.totp_code):
                security.record_login_failure(ip)
                security.record_login_failure(tkey)
                launch.note_factor_failure(body.ticket)
                audit.detail(request, "signed %s: wrong 2FA code" % _who(claims))
                raise ApiError(401, "auth.bad2fa", "wrong 2FA code")
            security.record_login_success(tkey)
        launch.drop_factor_ticket(body.ticket)       # single-use: consumat la succes
        return await _sign_in(request, response, user, claims, ip)


# ── [auth] Linking an identity to one's own account (D2, started here) ─────────────────────────────

@router.post("/api/launch/link")
async def launch_link_start(body: LinkStartIn, request: Request, user=Depends(security.require_user)):
    if not (launch.enabled() and config.LAUNCH_LINK_URL):
        raise ApiError(404, "launch.linkUnavailable", "linking a sign-in from another system is not configured")
    # INV-16 (docs/design/INVARIANTS.md): legarea e o cheie nouă la cont — refuzată unui Owner,
    # pornită DOAR de aici (nu de un link primit), cu re-autentificare + al doilea factor.
    if await launch.owner_level(user["id"]):
        audit.detail(request, "signed launch: linking refused for an Owner account (D1)")
        raise ApiError(403, "launch.ownerRefused",
                       "Owner accounts cannot be linked to a launcher; sign in to EverShell directly")
    await stepup.reauth_for_access_change(user, request, body, "link a sign-in from another system")
    sess = _session_hash(request)
    if not sess:
        raise ApiError(401, "auth.required", "not authenticated")
    nonce = launch.new_link_nonce(user["id"], sess)
    audit.detail(request, "signed launch: linking started, redirecting to the launcher")
    # Nonce-ul NU e un credenţial: singur nu leagă nimic (trebuie întors semnat de lansator ÎN
    # această sesiune), deci poate sta în query-ul URL-ului lansatorului.
    sep = "&" if "?" in config.LAUNCH_LINK_URL else "?"
    return {"redirect": config.LAUNCH_LINK_URL + sep + urlencode({"nonce": nonce, "aud": config.PUBLIC_URL})}


@router.get("/api/launch/links")
async def launch_links(user=Depends(security.require_user)):
    rows = await db.fetchall("SELECT id, iss, sub, email, created FROM launch_links WHERE user_id=?"
                             " ORDER BY created", user["id"])
    return {"enabled": launch.enabled(), "can_link": launch.enabled() and bool(config.LAUNCH_LINK_URL),
            "links": [{"id": r["id"], "issuer": r["iss"], "subject": r["sub"], "email": r["email"],
                       "created": r["created"]} for r in rows]}


@router.delete("/api/launch/links/{link_id}")
async def launch_unlink(link_id: int, request: Request, user=Depends(security.require_user)):
    # scoaterea doar reduce accesul: fără re-auth (ca revocarea unei sesiuni), dar numai a TA
    row = await db.execute_returning("DELETE FROM launch_links WHERE id=? AND user_id=? RETURNING iss, sub",
                                     link_id, user["id"])
    if row is None:
        raise ApiError(404, "launch.linkMissing", "no such link")
    audit.detail(request, "signed launch: identity unlinked (%s)" % _who(dict(row)))
    email_alerts.notify_security_change(
        "a sign-in from another system (%s) was unlinked from this account" % row["iss"][:80],
        security.client_ip(request), user["email"], user_id=user["id"], what_key="launch_unlinked")
    return {"ok": True}
