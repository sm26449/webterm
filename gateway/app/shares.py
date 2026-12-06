"""Revocarea accesului DERIVAT: share-uri live și link-uri de replay.

Folosit de rutele din api.py (logout, schimbare de parolă, ștergere de cont) și share_api.py („Revocă tot"),
de accounts.py (ștergere / dezactivare de cont) și de ssomap.py (rol pierdut din SSO). Stă în
modul propriu ca acestea să nu importe api.py (vezi tests/import_layers_test.py).
"""
from __future__ import annotations

import time

from . import authz, bgtasks, core, db, security, txhub

def _retire_guests(hub, hashes=None):
    # Toate huburile pierd accesul înainte ca vreun socket lent să poată amâna
    # revocarea următoare sau eliberarea lockului ţinut de apelant.
    gone = hub.drop_guests(hashes)
    bgtasks.spawn(hub.notify_revoked(gone), "share-revoked")


# INV-05 (docs/design/INVARIANTS.md): accesul derivat moare odată cu cel care l-a dat (logout, parolă, rol pierdut).
async def revoke_all_shares(owner_email: str | None = None,
                             owner_id: int | None = None) -> int:
    """Share-urile (PTY live, opţional writable) sunt acces DERIVAT — mor la logout /
    schimbare de parolă, ca token-urile de forward (M3). Altfel un share creat cu un
    cookie furat supravieţuieşte deconectării owner-ului până la expirare (max 24h).

    `owner_email` limitează revocarea la share-urile create de ACEL cont. Înainte era
    global, iar de la conturile multiple (1.0.137) asta însemna: logout-ul lui A omoară
    link-urile lui B, într-un mod imposibil de diagnosticat („de ce a murit share-ul de
    incident?"). Semnalat de un audit extern. Fără argument rămâne global — doar „Revocă tot"
    din inventar, cu `shares.manage` global; schimbarea parolei revocă doar ale contului (3.9.1).

    Întoarce câte link-uri ÎNCĂ ACTIVE (neexpirate) au fost revocate — „Revocă tot" din
    inventarul de share-uri (3.5.4) îl arată omului. Rândurile expirate se curăţă şi ele, dar
    nu se numără: n-ar mai fi deschis nimic."""
    now = time.time()
    if owner_email or owner_id is not None:
        # id-ul e cheia; emailul rămâne rezervă pentru share-urile create înainte de migrare.
        # Cheiat DOAR pe email, o schimbare de email scotea share-urile de sub orice revocare.
        cond = "share_token IS NOT NULL AND (share_by_id=? OR share_by=?)"
        args = (owner_id, owner_email)
    else:
        cond = "share_token IS NOT NULL"
        args = ()
    where = " WHERE " + cond
    rows = await db.fetchall("SELECT id, share_token, share_expires FROM sessions" + where, *args)
    if not txhub.active():
        sids = {r["id"] for r in rows}
        await db.execute("UPDATE sessions SET share_token=NULL, share_expires=NULL,"
                         " share_writable=0" + where, *args)
        for sid, hub in list(core.hubs.items()):
            if sid in sids:
                _retire_guests(hub)      # închide invitaţii deja conectaţi (stop broadcast)
        return sum(1 for r in rows if (r["share_expires"] or 0) > now)
    # 3.8 (M3, recheck R-M3): gardul şi mutaţia pe ACELAŞI set fix de rânduri, identificate prin
    # (id, tokenul de atunci) ŞI criteriul de cont: un link înlocuit între timp (alt token, poate
    # al altui cont) nu e atins de această trecere; dacă încă se potriveşte criteriului, îl prinde
    # trecerea următoare, tot cu gard. Sid-urile revocate sunt EXACT cele întoarse de RETURNING.
    # După 3 treceri, un gard global peste predicat (fail-closed: orice citire în curs se
    # re-autorizează), tot cu RETURNING.
    revoked: set = set()                         # sid-uri al căror share l-am anulat NOI
    stale: dict = {}                             # sid → tokenuri văzute, înlocuite între timp
    todo = {r["id"]: r["share_token"] for r in rows}
    for _pass in range(3):
        if not todo:
            break
        async with txhub.revoking_many(todo):
            for chunk in _chunks(sorted(todo.items())):
                got = await db.execute_returning_all(
                    "UPDATE sessions SET share_token=NULL, share_expires=NULL, share_writable=0"
                    " WHERE (id, share_token) IN (VALUES %s) AND %s RETURNING id"
                    % (",".join("(?,?)" for _ in chunk), cond),
                    *[x for pair in chunk for x in pair], *args)
                revoked |= {g["id"] for g in got}
        for sid, tok in todo.items():
            if sid not in revoked:
                stale.setdefault(sid, set()).add(tok)
        todo = {r["id"]: r["share_token"] for r in await db.fetchall(
            "SELECT id, share_token FROM sessions" + where, *args)}
    if todo:
        async with txhub.revoking(None):
            got = await db.execute_returning_all(
                "UPDATE sessions SET share_token=NULL, share_expires=NULL,"
                " share_writable=0" + where + " RETURNING id", *args)
            revoked |= {g["id"] for g in got}
    # Invitaţii conectaţi: pe un sid revocat de noi niciun token nu mai e valid → toţi afară; pe
    # unul înlocuit concurent, doar cei intraţi cu tokenul văzut de noi (mort oricum), nu cei ai
    # linkului nou. Hub-urile se caută DUPĂ sid-urile schimbate, nu după instantaneul iniţial.
    for sid in sorted(revoked):
        hub = core.hubs.get(sid)
        if hub:
            _retire_guests(hub)
    for sid in sorted(set(stale) - revoked):
        hub = core.hubs.get(sid)
        if hub:
            _retire_guests(hub, stale[sid])
    return sum(1 for r in rows if (r["share_expires"] or 0) > now)


async def delete_replay_links(where: str, *args) -> int:
    """Şterge link-urile de replay care se potrivesc (+ jurnalul lor de deschideri) şi întoarce
    câte erau ÎNCĂ ACTIVE. Ştergere, nu marcaj: un link revocat nu mai are ce arăta, iar urma
    durabilă a deschiderilor stă oricum în audit_log."""
    # 3.8 (M3): id-urile şi sid-urile din ACEEAŞI citire — gardul acoperă exact rândurile şterse
    rows = await db.fetchall("SELECT id, expires, sid FROM replay_links" + where, *args)
    if not rows:
        return 0
    ids = [r["id"] for r in rows]
    sids = {r["sid"] for r in rows} if txhub.active() else ()
    # 3.8: un flux de replay deschis cu un link revocat cade la următorul chunk (gardul §12.11.2)
    async with txhub.revoking_many(sids):
        for chunk in _chunks(ids):
            marks = ",".join("?" * len(chunk))
            await db.execute("DELETE FROM replay_opens WHERE link_id IN (%s)" % marks, *chunk)
            await db.execute("DELETE FROM replay_links WHERE id IN (%s)" % marks, *chunk)
    now = time.time()
    return sum(1 for r in rows if r["expires"] > now)


def _chunks(items, n=500):
    for i in range(0, len(items), n):
        yield items[i:i + n]


async def revoke_replay_links(owner_id: int | None = None) -> int:
    """Revocarea link-urilor de replay pe căile pe care mor şi share-urile live: schimbarea
    parolei şi ştergerea contului (doar ale lui), „Revocă tot" din inventar (global, cu
    `shares.manage` global; altfel tot doar ale lui). NU şi la logout: un link de replay nu e
    o vedere a unui terminal viu, ci o înregistrare încheiată, cu expirare de maxim 7 zile — iar
    omul care partajează o înregistrare şi apoi se deconectează nu se aşteaptă s-o fi retras."""
    if owner_id is None:
        return await delete_replay_links("")
    return await delete_replay_links(" WHERE user_id=?", owner_id)


async def revoke_unauthorized_derived(uid: int) -> None:
    g = await authz.grants_for_user(uid)
    rows = await db.fetchall(
        "SELECT id, host_id, created_by_id, share_writable, share_token FROM sessions WHERE share_token IS NOT NULL"
        " AND share_by_id=?", uid)
    for r in rows:
        have = await authz.perms_on(g, r["host_id"])
        if ("share.live" not in have or (r["share_writable"] and "share.live_write" not in have)
                or not may_publish_recording(have, r["created_by_id"], uid)):
            # M5: doar linkul evaluat (acelaşi token, acelaşi emitent); un link dat între timp de
            # altcineva pe acelaşi terminal rămâne, cu invitaţii lui
            await _revoke_link(r["id"], r["share_token"], " AND share_by_id=?", uid)
    links = await db.fetchall(
        "SELECT l.id, s.host_id, s.created_by_id FROM replay_links l LEFT JOIN sessions s ON s.id=l.sid"
        " WHERE l.user_id=?", uid)
    for ln in links:
        have = await authz.perms_on(g, ln["host_id"]) if ln["host_id"] is not None else frozenset()
        if "share.replay" not in have or not may_publish_recording(have, ln["created_by_id"], uid):
            await delete_replay_links(" WHERE id=?", ln["id"])


async def live_share_issuer_ok(row) -> bool:
    """INV-05 (docs/design/INVARIANTS.md): un link live trăieşte doar cât emitentul încă are `share.live` (şi `share.live_write`
    pentru unul cu scriere) pe hostul sesiunii — re-verificat la fiecare deschidere şi la fiecare
    revalidare, ca la replay (`share_api._replay_issuer_ok`). Înainte se verifica doar tokenul şi
    expirarea: mutarea hostului din aria emitentului lăsa invitatul conectat până la 24 h (audit
    2026-11-29 #4). Fără emitent cunoscut (rânduri vechi) = refuz."""
    uid = row["share_by_id"] if "share_by_id" in row.keys() else None
    if uid is None or row["host_id"] is None:
        return False
    # INV-05: linkul moare cu dispozitivul de pe care a fost dat (scos din „Dispozitive", expirat,
    # idle). Un link fără dispozitiv înregistrat (dat înainte de 3.9.1) e refuzat (audit 3.9.1, L1):
    # altfel scoaterea dispozitivului nu-l atingea şi trăia până la expirare.
    ws_hash = row["share_by_session"] if "share_by_session" in row.keys() else None
    if not ws_hash or not await security.web_session_hash_valid(ws_hash):
        return False
    g = await authz.grants_for_user(uid)
    have = await authz.perms_on(g, row["host_id"])
    return ("share.live" in have and (not row["share_writable"] or "share.live_write" in have)
            and may_publish_recording(have, row["created_by_id"], uid))


async def revoke_shares_of_web_sessions(token_hashes) -> None:
    """Linkurile live date de pe aceste sesiuni web (dispozitive scoase) mor acum, cu invitaţii lor."""
    for h in {x for x in token_hashes if x}:
        rows = await db.fetchall(
            "SELECT id, share_token FROM sessions WHERE share_token IS NOT NULL AND share_by_session=?", h)
        for r in rows:
            await _revoke_link(r["id"], r["share_token"], " AND share_by_session=?", h)


async def _revoke_link(sid: str, tok: str, cond: str = "", *args) -> bool:
    """Revocă linkul live (sid, tokenul CITIT) — compare-and-clear (verificare finală 3.9.1, M5):
    între citire şi scriere sunt `await`-uri; un link NOU pus între timp pe acelaşi terminal (alt
    token, poate de pe alt dispozitiv) nu e şters, iar din hub ies doar invitaţii tokenului citit.
    `cond` = criteriul pentru care a fost ales rândul, re-verificat la scriere. True = revocat."""
    async with txhub.revoking(sid):
        hit = await db.execute_returning(
            "UPDATE sessions SET share_token=NULL, share_expires=NULL, share_writable=0"
            " WHERE id=? AND share_token=?" + cond + " RETURNING id", sid, tok, *args)
    if hit is None:
        return False
    hub = core.hubs.get(sid)
    if hub:
        _retire_guests(hub, {tok})
    return True


async def sweep_dead_live_links() -> int:
    """Linkurile live care nu mai pot fi deschise rămâneau „active" în DB şi în inventar (audit 3.9.1,
    L1 / L-4): fără dispozitiv înregistrat (date înainte de 3.9.1) sau cu dispozitivul emitentului
    încheiat. Le revocăm de tot, cu invitaţii lor; rulat de reaper-ul periodic (main) şi deci şi la
    pornire, după upgrade. Întoarce câte a revocat.
    L3 (verificare finală 3.9.1): dispozitivele se verifică pe loturi (o interogare per 500, nu una per
    link), scrierea e pe loturi, iar deconectarea invitaţilor e scoasă din calea curăţeniei: ies din
    hub sincron (fără output, fără input), anunţul şi închiderea socketului pleacă în fundal — un
    invitat lent nu mai întârzie celelalte linkuri sau ciclul următor al reaper-ului."""
    rows = await db.fetchall(
        "SELECT id, share_token, share_by_session FROM sessions WHERE share_token IS NOT NULL")
    alive = await security.valid_web_session_hashes(r["share_by_session"] for r in rows)
    dead = {r["id"]: r["share_token"] for r in rows if r["share_by_session"] not in alive}
    return await _revoke_live_tokens(dead)


async def revoke_links_on_host(host_id: int) -> None:
    rows = await db.fetchall("SELECT id, share_token FROM sessions WHERE host_id=? AND share_token IS NOT NULL", host_id)
    await _revoke_live_tokens({r["id"]: r["share_token"] for r in rows})
    await delete_replay_links(" WHERE sid IN (SELECT id FROM sessions WHERE host_id=?)", host_id)


async def _revoke_live_tokens(dead: dict) -> int:
    if not dead:
        return 0
    revoked: set = set()
    # Cheiat şi pe TOKENUL citit (verificare 3.9.1, L-a): între citire şi scriere au fost `await`-uri;
    # un link NOU, valid, pus între timp pe acelaşi rând nu e atins — nici invitaţii lui (M5).
    async with txhub.revoking_many(dead):
        for chunk in _chunks(sorted(dead.items())):
            got = await db.execute_returning_all(
                "UPDATE sessions SET share_token=NULL, share_expires=NULL, share_writable=0"
                " WHERE (id, share_token) IN (VALUES %s) RETURNING id" % ",".join("(?,?)" for _ in chunk),
                *[x for pair in chunk for x in pair])
            revoked |= {g["id"] for g in got}
    for sid in sorted(revoked):
        hub = core.hubs.get(sid)
        if hub:
            _retire_guests(hub, {dead[sid]})
    return len(revoked)


async def revoke_derived_on_host(host_id: int) -> None:
    """Hostul şi-a schimbat aria (folder / etichete / via): accesul derivat (linkuri live, replay)
    al fiecărui emitent cu linkuri pe el se re-evaluează ACUM, nu la următoarea schimbare de rol."""
    uids = {r["u"] for r in await db.fetchall(
        "SELECT share_by_id AS u FROM sessions WHERE host_id=? AND share_token IS NOT NULL"
        " AND share_by_id IS NOT NULL", host_id)}
    uids |= {r["u"] for r in await db.fetchall(
        "SELECT l.user_id AS u FROM replay_links l JOIN sessions s ON s.id=l.sid WHERE s.host_id=?"
        " AND l.user_id IS NOT NULL", host_id)}
    for uid in sorted(uids):
        await revoke_unauthorized_derived(uid)


def may_publish_recording(have: frozenset, created_by_id, issuer_id) -> bool:
    """Publicarea unei înregistrări cu alt creator sau fără creator cere session.manage."""
    if issuer_id is not None and created_by_id == issuer_id:
        return True
    return "session.manage" in have
