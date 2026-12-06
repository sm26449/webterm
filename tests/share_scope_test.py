"""Audit 2026-11-29 #4 — un link live moare când emitentul pierde dreptul pe host (INV-05).

Înainte, `update_host` (folder / etichete) făcea doar `bump_epoch`, iar `_revalidate_share` şi
`/api/shared/{token}` verificau doar tokenul şi expirarea: un invitat vedea (şi scria) până la 24 h
după ce hostul ieşea din aria celui care a dat linkul.
  · mutarea hostului din aria emitentului → linkul şters + `hub.revoke_shares` (invitatul scos);
  · emitentul fără drept (rol retras pe altă cale) → /api/shared/{token} 404 şi linkul şters;
  · o mutare care păstrează dreptul → linkul rămâne;
  · `shares.live_share_issuer_ok`: `share.live_write` cerut pentru un link cu scriere.
"""
import asyncio
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rbac_util as U  # noqa: E402
from app import authz, core, db, security, shares  # noqa: E402

check = U.Checker()


class FakeHub:
    def __init__(self):
        self.revoked = 0
        self.scopes = []                  # token_hashes cu care a fost chemat (None = toţi invitaţii)

    async def revoke_shares(self, token_hashes=None):
        self.revoked += 1
        self.scopes.append(token_hashes)

    def drop_guests(self, token_hashes=None):
        self.revoked += 1
        self.scopes.append(token_hashes)
        return []

    async def notify_revoked(self, gone):
        pass


class StuckHub(FakeHub):
    """Invitaţii nu mai citesc: orice trimitere către ei stă (backpressure)."""
    async def revoke_shares(self, token_hashes=None):
        await asyncio.Event().wait()

    async def notify_revoked(self, gone):
        await asyncio.Event().wait()


async def _share(sid, uid, writable=0):
    tok = security.new_token()
    # 3.9.1 (L1): legat de un dispozitiv valid al emitentului
    dev = security.sha256_hex(await security.create_web_session(uid, "share-fixture", False))
    await db.execute("UPDATE sessions SET share_token=?, share_expires=?, share_by_id=?, share_writable=?,"
                     " share_by_session=? WHERE id=?", security.sha256_hex(tok), time.time() + 3600, uid,
                     writable, dev, sid)
    return tok


async def main():
    await U.boot()
    owner = await U.owner_client()
    hid = await U.add_host(owner, "web", folder="prod")
    op = await U.add_user("op@x.co", bindings=[("operator", "folder", "prod")])
    anon = U.client()

    sid = await U.add_session(hid, created_by=op)
    tok = await _share(sid, op)
    r = await anon.get(f"/api/shared/{tok}")
    check("link live al Operatorului din folderul prod → 200", r.status_code == 200, r.text[:120])

    # mutare care PĂSTREAZĂ dreptul (etichetă nouă, acelaşi folder)
    hub = FakeHub()
    core.hubs[sid] = hub
    r = await owner.patch(f"/api/hosts/{hid}", json={"tags": "web"})
    check("PATCH tags (acelaşi folder) → 200", r.status_code == 200, r.text[:120])
    row = await db.fetchone("SELECT share_token FROM sessions WHERE id=?", sid)
    check("…linkul rămâne, invitatul nu e scos", row["share_token"] is not None and hub.revoked == 0)

    # mutare a hostului ÎN AFARA ariei emitentului → linkul moare acum
    r = await owner.patch(f"/api/hosts/{hid}", json={"folder": "lab"})
    check("PATCH folder prod → lab → 200", r.status_code == 200, r.text[:120])
    row = await db.fetchone("SELECT share_token FROM sessions WHERE id=?", sid)
    check("…linkul live e şters imediat", row["share_token"] is None, dict(row))
    check("…şi invitaţii conectaţi sunt scoşi (hub.revoke_shares)", hub.revoked == 1, hub.revoked)
    r = await anon.get(f"/api/shared/{tok}")
    check("…/api/shared/{token} → 404", r.status_code == 404, r.status_code)
    core.hubs.pop(sid, None)

    # dreptul pierdut pe altă cale (legătura ştearsă direct, fără revoke_unauthorized_derived)
    await owner.patch(f"/api/hosts/{hid}", json={"folder": "prod"})
    tok2 = await _share(sid, op)
    await db.execute("DELETE FROM role_bindings WHERE user_id=?", op)
    authz.bump_epoch()
    r = await anon.get(f"/api/shared/{tok2}")
    check("emitentul fără drept → /api/shared/{token} 404 (re-verificat la deschidere)",
          r.status_code == 404, r.status_code)
    row = await db.fetchone("SELECT share_token FROM sessions WHERE id=?", sid)
    check("…şi linkul e şters", row["share_token"] is None)

    # link cu scriere: cere share.live_write
    await U.bind(op, "operator", "folder", "prod")
    row = await db.fetchone("SELECT * FROM sessions WHERE id=?", sid)
    check("live_share_issuer_ok fără emitent (rând vechi) → False",
          not await shares.live_share_issuer_ok({**dict(row), "share_by_id": None, "share_writable": 0}))
    check("live_share_issuer_ok: Operator (share.live) pe link doar-citire → True",
          await shares.live_share_issuer_ok({**dict(row), "share_by_id": op, "share_writable": 0}))
    check("live_share_issuer_ok: Operator fără share.live_write pe link cu scriere → False",
          not await shares.live_share_issuer_ok({**dict(row), "share_by_id": op, "share_writable": 1}))

    # ── audit 2026-11-29 (Low): linkul moare cu dispozitivul de pe care a fost dat ──
    c1, c2 = await U.login("op@x.co"), await U.login("op@x.co")
    h1 = security.sha256_hex(c1.cookies.get(security.COOKIE_NAME))
    h2 = security.sha256_hex(c2.cookies.get(security.COOKIE_NAME))
    tok3 = await _share(sid, op)
    await db.execute("UPDATE sessions SET share_by_session=? WHERE id=?", h1, sid)
    r = await anon.get(f"/api/shared/{tok3}")
    check("link dat de pe dispozitivul 1 → 200", r.status_code == 200, r.text[:120])
    hub = FakeHub()
    core.hubs[sid] = hub
    await db.execute("DELETE FROM web_sessions WHERE user_id=? AND user_agent='share-fixture'", op)
    devs = (await c2.get("/api/account/sessions")).json()
    other = [d["id"] for d in devs if not d["current"]]
    r = await c2.delete(f"/api/account/sessions/{other[0]}")
    check("scoaterea dispozitivului 1 (din dispozitivul 2) → 200", r.status_code == 200, r.text[:120])
    row = await db.fetchone("SELECT share_token FROM sessions WHERE id=?", sid)
    check("…linkul dat de pe el e şters şi invitaţii scoşi", row["share_token"] is None and hub.revoked == 1,
          (dict(row), hub.revoked))
    tok4 = await _share(sid, op)
    await db.execute("UPDATE sessions SET share_by_session=? WHERE id=?", h2, sid)
    await db.execute("UPDATE web_sessions SET expires=? WHERE token_hash=?", time.time() - 1, h2)
    r = await anon.get(f"/api/shared/{tok4}")
    check("dispozitivul emitentului expirat → /api/shared 404", r.status_code == 404, r.status_code)
    core.hubs.pop(sid, None)
    for cl in (c1, c2):
        await cl.aclose()

    # ── audit 3.9.1, L1: link fără dispozitiv înregistrat (dat înainte de 3.9.1) ──
    sl = await U.add_session(hid, created_by=op)
    tl = await _share(sl, op)
    await db.execute("UPDATE sessions SET share_by_session=NULL WHERE id=?", sl)
    r = await anon.get(f"/api/shared/{tl}")
    check("L1: link live fără dispozitiv (rând vechi) → 404", r.status_code == 404, r.status_code)
    sv = await U.add_session(hid, created_by=op)
    tv = await _share(sv, op)
    sd = await U.add_session(hid, created_by=op)
    await _share(sd, op)
    dead_dev = (await db.fetchone("SELECT share_by_session FROM sessions WHERE id=?", sd))["share_by_session"]
    await db.execute("DELETE FROM web_sessions WHERE token_hash=?", dead_dev)
    hl = FakeHub()
    core.hubs[sl] = hl
    n = await shares.sweep_dead_live_links()
    rows = {r["id"]: r["share_token"] for r in await db.fetchall(
        "SELECT id, share_token FROM sessions WHERE id IN (?,?,?)", sl, sv, sd)}
    check("L1: sweep → linkul fără dispozitiv şi cel cu dispozitivul încheiat revocate, invitaţii scoşi",
          rows[sl] is None and rows[sd] is None and hl.revoked == 1 and n >= 2, (rows, hl.revoked, n))
    r = await anon.get(f"/api/shared/{tv}")
    check("L1: …linkul cu dispozitiv valid rămâne şi se deschide", rows[sv] is not None and r.status_code == 200,
          r.status_code)
    core.hubs.pop(sl, None)
    # L-a: un link NOU, valid, pus pe acelaşi rând cât sweep-ul verifica dispozitivul → neatins
    sr = await U.add_session(hid, created_by=op)
    await _share(sr, op)
    await db.execute("UPDATE sessions SET share_by_session=NULL WHERE id=?", sr)       # vechi, mort
    hr = FakeHub()
    core.hubs[sr] = hr
    new_tok = {}
    real_valid, real_one = security.valid_web_session_hashes, security.web_session_hash_valid

    async def valid_then_reshare(hs):
        if sr not in new_tok:
            new_tok[sr] = await _share(sr, op)          # emitentul dă un link nou chiar acum
        return await real_valid(hs)

    async def one_then_reshare(h):                      # aceeaşi injecţie pe verificarea per link
        if sr not in new_tok:
            new_tok[sr] = await _share(sr, op)
        return await real_one(h)
    security.valid_web_session_hashes, security.web_session_hash_valid = valid_then_reshare, one_then_reshare
    try:
        await shares.sweep_dead_live_links()
    finally:
        security.valid_web_session_hashes, security.web_session_hash_valid = real_valid, real_one
    r = await anon.get(f"/api/shared/{new_tok[sr]}")
    check("L-a: linkul nou, pus pe rând în timpul sweep-ului, rămâne valid; invitaţii lui nu sunt scoşi",
          r.status_code == 200 and hr.revoked == 0, (r.status_code, hr.revoked))
    core.hubs.pop(sr, None)

    # ── verificare finală 3.9.1, L3: sweep pe loturi, curăţenia nu aşteaptă invitaţii lenţi ──
    sids_l3 = []
    for _ in range(6):
        sx = await U.add_session(hid, created_by=op)
        await _share(sx, op)
        sids_l3.append(sx)
    one_dev = (await db.fetchone("SELECT share_by_session FROM sessions WHERE id=?", sids_l3[0]))["share_by_session"]
    await db.execute("UPDATE sessions SET share_by_session=? WHERE id IN (%s)" % ",".join("?" * 6), one_dev, *sids_l3)
    dev_reads = []
    real_fo, real_fa2 = db.fetchone, db.fetchall

    async def _fo(sql, *a):
        if "web_sessions" in sql:
            dev_reads.append(sql)
        return await real_fo(sql, *a)

    async def _fa(sql, *a):
        if "web_sessions" in sql:
            dev_reads.append(sql)
        return await real_fa2(sql, *a)
    db.fetchone, db.fetchall = _fo, _fa
    try:
        await shares.sweep_dead_live_links()
    finally:
        db.fetchone, db.fetchall = real_fo, real_fa2
    check("L3: 6+ linkuri live → dispozitivele verificate într-o singură interogare", len(dev_reads) == 1,
          len(dev_reads))
    await db.execute("DELETE FROM web_sessions WHERE token_hash=?", one_dev)       # dispozitivul a murit
    stuck = StuckHub()
    core.hubs[sids_l3[0]] = stuck
    try:
        n = await asyncio.wait_for(shares.sweep_dead_live_links(), 3)
    except asyncio.TimeoutError:
        n = None
    left = (await db.fetchone("SELECT COUNT(*) AS c FROM sessions WHERE share_token IS NOT NULL AND id IN (%s)"
                              % ",".join("?" * 6), *sids_l3))["c"]
    check("L3: un invitat care nu citeşte nu ţine sweep-ul: toate linkurile moarte revocate",
          n is not None and n >= 6 and left == 0, (n, left))
    check("L3: …iar invitaţii lui au ieşit din hub (sincron) înainte de anunţ", stuck.revoked == 1, stuck.revoked)
    core.hubs.pop(sids_l3[0], None)

    # ── verificare finală 3.9.1, M5: scoaterea dispozitivului A nu şterge linkul nou dat de pe B ──
    sm = await U.add_session(hid, created_by=op)
    await _share(sm, op)
    row_a = await db.fetchone("SELECT share_token, share_by_session FROM sessions WHERE id=?", sm)
    hm = FakeHub()
    core.hubs[sm] = hm
    real_fa = db.fetchall
    fresh = {}

    async def fetch_then_reshare(sql, *a):
        res = await real_fa(sql, *a)
        if "share_by_session=?" in sql and not fresh:
            fresh["tok"] = await _share(sm, op)      # B publică un link nou chiar acum, pe acelaşi terminal
        return res
    db.fetchall = fetch_then_reshare
    try:
        await shares.revoke_shares_of_web_sessions([row_a["share_by_session"]])
    finally:
        db.fetchall = real_fa
    r = await anon.get(f"/api/shared/{fresh['tok']}")
    check("M5: linkul nou de pe B, pus între citire şi scriere, rămâne valid", r.status_code == 200, r.status_code)
    check("M5: …iar din hub ies doar invitaţii linkului de pe A (nu toţi)",
          all(sc == {row_a["share_token"]} for sc in hm.scopes), hm.scopes)
    core.hubs.pop(sm, None)

    # Retragerea unui singur link poate veni sub lock-ul de rol. Nici acel
    # apelant nu trebuie să aştepte transportul după retragerea accesului.
    token_row = await db.fetchone("SELECT share_token FROM sessions WHERE id=?", sm)
    notified, release, finished = asyncio.Event(), asyncio.Event(), asyncio.Event()
    class WaitingHub(FakeHub):
        async def notify_revoked(self, gone):
            notified.set()
            await release.wait()
            finished.set()
    waiting = WaitingHub()
    core.hubs[sm] = waiting
    try:
        revoked = await asyncio.wait_for(shares._revoke_link(sm, token_row["share_token"]), 1)
        await asyncio.wait_for(notified.wait(), 1)
        check("single-link retirement returns before notification finishes",
              revoked and waiting.scopes == [{token_row["share_token"]}] and not finished.is_set())
    finally:
        release.set()
        core.hubs.pop(sm, None)
    await asyncio.wait_for(finished.wait(), 1)


    # ── audit 3.9.1, L2: dispozitivul unui emitent SSO, mai vechi decât WEBTERM_OIDC_SESSION_MAX_HOURS ──
    from app import config
    hs = await U.add_host(owner, "sso-h", folder="prod")
    us = await U.add_user("sso@x.co", bindings=[("operator", "folder", "prod")])
    await db.execute("UPDATE users SET sso_subject='sub-x' WHERE id=?", us)
    ss = await U.add_session(hs, created_by=us)
    wtok = await security.create_web_session(us, "dev", False)
    wh = security.sha256_hex(wtok)
    await db.execute("UPDATE web_sessions SET created=? WHERE token_hash=?", time.time() - 13 * 3600, wh)
    tsso = await _share(ss, us)
    await db.execute("UPDATE sessions SET share_by_session=? WHERE id=?", wh, ss)
    old_max = config.OIDC_SESSION_MAX_HOURS
    try:
        config.OIDC_SESSION_MAX_HOURS = 0
        r = await anon.get(f"/api/shared/{tsso}")
        check("L2: control — fără limită SSO, linkul se deschide", r.status_code == 200, r.status_code)
        config.OIDC_SESSION_MAX_HOURS = 12
        r = await anon.get(f"/api/shared/{tsso}")
        check("L2: dispozitivul SSO e mai vechi decât limita → linkul nu se mai deschide (404)",
              r.status_code == 404, r.status_code)
    finally:
        config.OIDC_SESSION_MAX_HOURS = old_max

    # ── audit 3.9.1: schimbarea parolei revocă DOAR ce a emis contul (era global) ──
    hp = await U.add_host(owner, "pw", folder="prod")
    ua = await U.add_user("pa@x.co", bindings=[("operator", "folder", "prod")])
    ub = await U.add_user("pb@x.co", bindings=[("operator", "folder", "prod")])
    sa = await U.add_session(hp, created_by=ua)
    sb = await U.add_session(hp, created_by=ub)
    ta, tb = await _share(sa, ua), await _share(sb, ub)
    fa, fb = security.make_forward_token("app", ua), security.make_forward_token("app", ub)
    ha, hb = FakeHub(), FakeHub()
    core.hubs[sa], core.hubs[sb] = ha, hb
    ca = await U.login("pa@x.co")
    r = await ca.post("/api/account", json={"current_password": "parolabuna1", "new_password": "parolanoua12"})
    check("A îşi schimbă parola → 200", r.status_code == 200, r.text[:160])
    ra = await db.fetchone("SELECT share_token FROM sessions WHERE id=?", sa)
    check("…linkul live al lui A e şters şi invitaţii lui scoşi", ra["share_token"] is None and ha.revoked == 1,
          (dict(ra), ha.revoked))
    r = await anon.get(f"/api/shared/{tb}")
    rb = await db.fetchone("SELECT share_token FROM sessions WHERE id=?", sb)
    check("…linkul live al lui B rămâne şi se deschide, invitaţii lui nu sunt scoşi",
          rb["share_token"] is not None and hb.revoked == 0 and r.status_code == 200, (r.status_code, hb.revoked))
    check("…biletul de forward al lui A e invalid", not security.verify_forward_token(fa, "app"))
    check("…biletul de forward al lui B rămâne valid", security.verify_forward_token(fb, "app"))
    core.hubs.pop(sa, None)
    core.hubs.pop(sb, None)
    await ca.aclose()

    await owner.aclose()
    await anon.aclose()
    return check.summary()


async def run():
    try:
        return await main()
    finally:
        await db.close()


if __name__ == "__main__":
    res = asyncio.run(run())
    sys.stdout.flush()
    os._exit(0 if res else 1)
