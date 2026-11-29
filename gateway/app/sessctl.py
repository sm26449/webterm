"""Who may control a session. `require_session_control` (your own session, or `session.manage` on
the host) is called by the session routes (api.py `[sessions]`) and the share / replay routes
(`share_api.py`). The private root terminals on the gateway host (`ROOT_TERMINAL_ORIGINS`, read
with `session_origin`: certificate renewal, System health fixes), which nobody else types into and
nobody shares, are checked by the browser websocket (api.py `_ws_access`) and by live sharing;
`[certs]` opens them with `CERT_RENEW_ORIGIN`. `require_cwd_access` decides who may read a
session's working directory (Files `fs/cwd`, the Git panel's `cwd`). Moved out of api.py.
"""
from .errors import ApiError
from . import authz, db


async def require_session_control(request, sid: str, user) -> None:
    """Mutaţiile pe o sesiune (titlu, kill, ştergere, reconectare): `session.open` (verificat de
    rută) + sesiunea e a ta — sau ai `session.manage` pe host (Q5: Operatorii urmăresc sesiunile
    altora, dar nu le controlează). O sesiune fără autor cere `session.manage`."""
    row = await db.fetchone("SELECT host_id, created_by_id FROM sessions WHERE id=?", sid)
    if not row:
        return                                    # handlerul răspunde cu 404-ul lui
    # fără autor (adoptată / pre-3.6) = a nimănui, nu a oricui: cere session.manage (audit 2026-11-29)
    if row["created_by_id"] is not None and row["created_by_id"] == user["id"]:
        return
    have = await authz.require_on(request, row["host_id"], "session.open", "sid")
    if "session.manage" not in have:
        raise ApiError(403, "authz.denied", "your role does not allow this here (session.manage)",
                       vars={"perm": "session.manage"})


CERT_RENEW_ORIGIN = "cert-renew"


# 3.6.8: every session that types a ROOT command on the gateway host (cert renewal, System health
# fixes) is private: only its Owner types, others may watch, nobody can share it.
ROOT_TERMINAL_ORIGINS = frozenset({CERT_RENEW_ORIGIN, "health-fix"})


def session_origin(row) -> str:
    return (row["origin"] if "origin" in row.keys() else "") or ""


async def require_cwd_access(request, host_id: int, sid: str, user) -> None:
    """Directorul curent al unei sesiuni spune ce face omul acolo (proiectul, `/root/...`), deci
    e o citire DESPRE sesiune, nu doar despre host: `files.read` (Files) sau `run` (panoul Git)
    singure nu ajung. Folosit de GET /fs/cwd şi de POST /git `cwd` — o singură regulă. Înainte ruta
    întreba agentul de orice `sid`, al oricui, chiar şi de pe alt host — un rol cu `files.read`
    fără `session.watch` citea cwd-ul terminalului altcuiva, inclusiv al unui terminal root privat.
    Fail closed: sesiunea trebuie să existe PE ACEST host; a ta trece; a altcuiva cere
    `session.watch` pe host şi nu poate fi un terminal root privat (`ROOT_TERMINAL_ORIGINS`).
    O sesiune fără autor (`created_by_id` NULL, rânduri vechi) NU e „a ta"."""
    row = await db.fetchone("SELECT host_id, created_by_id, origin FROM sessions WHERE id=?", sid)
    if not row or row["host_id"] != host_id:
        raise ApiError(404, "session.missing", "no such session")
    if row["created_by_id"] is not None and row["created_by_id"] == user["id"]:
        return
    if session_origin(row) in ROOT_TERMINAL_ORIGINS:
        raise ApiError(403, "session.privateRoot",
                       "this is another user's private root terminal")
    have = await authz.perms_on(getattr(request.state, "grants", None), host_id)
    if "session.watch" not in have:
        raise ApiError(403, "authz.denied", "your role does not allow this here (session.watch)",
                       vars={"perm": "session.watch"})
