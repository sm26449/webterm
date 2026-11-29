"""3.9.1 — GET /api/hosts/{host_id}/fs/cwd?sid= şi POST /git `cwd` nu mai sunt o fereastră spre sesiunile altora.

Ruta cerea doar `files.read` pe host şi întreba agentul de cwd-ul ORICĂRUI `sid`: al altui host,
al altui user, chiar al unui terminal root privat. Acum (fail closed):
  · sesiunea trebuie să existe şi să fie pe hostul rutei → altfel 404 `session.missing`;
  · sesiunea ta → trece (409 `host.offline` aici: hermetic, fără agent — adică a trecut de porţi);
  · a altcuiva → cere `session.watch` pe host (altfel 403 `authz.denied`);
  · terminalul root privat al altcuiva → 403 `session.privateRoot`, chiar cu `session.watch`;
  · `files.read` rămâne obligatoriu.
"""
import asyncio
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rbac_util as U  # noqa: E402
from app import authz, db  # noqa: E402

check = U.Checker()
PASSED = (409, "host.offline")      # a trecut de toate porţile, a ajuns la agent (absent)


async def _role(name, perms):
    now = time.time()
    return await db.execute("INSERT INTO roles(name,perms,builtin,created,updated) VALUES(?,?,0,?,?)",
                            name, json.dumps(perms), now, now)


async def _bind_role(uid, rid, hid):
    await db.execute("INSERT INTO role_bindings(user_id,role_id,scope_kind,scope_value,source,created)"
                     " VALUES(?,?,'host',?,'manual',?)", uid, rid, str(hid), time.time())
    authz.bump_epoch()


def _v(r):
    return (r.status_code, U.code(r))


async def main():
    await U.boot()
    owner = await U.owner_client()
    hid = await U.add_host(owner, "h1")
    other_host = await U.add_host(owner, "h2")
    files_only = await _role("Files only", ["files.read"])
    files_watch = await _role("Files + watch", ["files.read", "session.watch"])
    watch_only = await _role("Watch only", ["session.watch"])

    a = await U.add_user("a@x.co")
    await _bind_role(a, files_only, hid)
    await _bind_role(a, files_only, other_host)
    b = await U.add_user("b@x.co")
    await _bind_role(b, files_watch, hid)
    c = await U.add_user("c@x.co")
    await _bind_role(c, watch_only, hid)
    victim = await U.add_user("v@x.co")
    ca, cb, cc = await U.login("a@x.co"), await U.login("b@x.co"), await U.login("c@x.co")

    own = await U.add_session(hid, created_by=a)
    foreign = await U.add_session(hid, created_by=victim)
    legacy = await U.add_session(hid, created_by=None)
    root = await U.add_session(hid, created_by=victim)
    await db.execute("UPDATE sessions SET origin='cert-renew' WHERE id=?", root)
    health = await U.add_session(hid, created_by=victim)
    await db.execute("UPDATE sessions SET origin='health-fix' WHERE id=?", health)
    own_root = await U.add_session(hid, created_by=b)
    await db.execute("UPDATE sessions SET origin='cert-renew' WHERE id=?", own_root)
    elsewhere = await U.add_session(other_host, created_by=a)

    url = lambda sid: f"/api/hosts/{hid}/fs/cwd?sid={sid}"   # noqa: E731

    r = await ca.get(url(own))
    check("propria sesiune, doar files.read → trece de porţi", _v(r) == PASSED, r.text[:120])
    r = await ca.get(url(foreign))
    check("sesiunea altuia fără session.watch → 403 authz.denied",
          _v(r) == (403, "authz.denied"), r.text[:120])
    r = await ca.get(url(legacy))
    check("sesiune fără autor (NULL) nu e „a ta” → 403 fără session.watch",
          _v(r) == (403, "authz.denied"), r.text[:120])
    r = await cb.get(url(foreign))
    check("sesiunea altuia CU session.watch → trece", _v(r) == PASSED, r.text[:120])
    r = await cb.get(url(root))
    check("terminal root privat al altuia (cert-renew), cu session.watch → 403 session.privateRoot",
          _v(r) == (403, "session.privateRoot"), r.text[:120])
    r = await cb.get(url(health))
    check("terminal root privat al altuia (health-fix), cu session.watch → 403 session.privateRoot",
          _v(r) == (403, "session.privateRoot"), r.text[:120])
    r = await cb.get(url(own_root))
    check("propriul terminal root → trece", _v(r) == PASSED, r.text[:120])
    r = await ca.get(url(elsewhere))
    check("sid de pe ALT host (chiar al tău) → 404 session.missing",
          _v(r) == (404, "session.missing"), r.text[:120])
    r = await ca.get(url("nu-exista"))
    check("sid inexistent → 404 session.missing", _v(r) == (404, "session.missing"), r.text[:120])
    r = await cc.get(url(foreign))
    check("session.watch fără files.read → tot refuzat (files.read obligatoriu)",
          r.status_code == 403 and U.code(r) != "session.privateRoot", r.text[:120])
    r = await owner.get(url(foreign))
    check("Owner (session.watch peste tot) pe sesiunea altuia → trece", _v(r) == PASSED, r.text[:120])
    r = await owner.get(url(root))
    check("Owner pe terminalul root privat al ALTCUIVA → 403 session.privateRoot",
          _v(r) == (403, "session.privateRoot"), r.text[:120])

    # ── panoul Git (POST /git operation=cwd): aceeaşi regulă, cu `run` în loc de `files.read` ──
    run_only = await _role("Run only", ["run"])
    run_watch = await _role("Run + watch", ["run", "session.watch"])
    g1 = await U.add_user("g1@x.co")
    await _bind_role(g1, run_only, hid)
    await _bind_role(g1, run_only, other_host)
    g2 = await U.add_user("g2@x.co")
    await _bind_role(g2, run_watch, hid)
    cg1, cg2 = await U.login("g1@x.co"), await U.login("g2@x.co")
    g_own = await U.add_session(hid, created_by=g1)
    g_else = await U.add_session(other_host, created_by=g1)
    g_own_root = await U.add_session(hid, created_by=g2)
    await db.execute("UPDATE sessions SET origin='cert-renew' WHERE id=?", g_own_root)

    async def git(cl, sid):
        return await cl.post(f"/api/hosts/{hid}/git", json={"operation": "cwd", "sid": sid})

    r = await git(cg1, g_own)
    check("git cwd: propria sesiune, doar run → trece de porţi", _v(r) == PASSED, r.text[:120])
    r = await git(cg1, foreign)
    check("git cwd: sesiunea altuia fără session.watch → 403 authz.denied",
          _v(r) == (403, "authz.denied"), r.text[:120])
    r = await git(cg1, legacy)
    check("git cwd: sesiune fără autor → 403 fără session.watch", _v(r) == (403, "authz.denied"), r.text[:120])
    r = await git(cg2, foreign)
    check("git cwd: sesiunea altuia CU session.watch → trece", _v(r) == PASSED, r.text[:120])
    r = await git(cg2, root)
    check("git cwd: terminal root privat al altuia, cu session.watch → 403 session.privateRoot",
          _v(r) == (403, "session.privateRoot"), r.text[:120])
    r = await git(cg2, g_own_root)
    check("git cwd: propriul terminal root → trece", _v(r) == PASSED, r.text[:120])
    r = await git(cg1, g_else)
    check("git cwd: sid de pe ALT host → 404 session.missing", _v(r) == (404, "session.missing"), r.text[:120])
    r = await git(owner, root)
    check("git cwd: Owner pe terminalul root privat al altcuiva → 403 session.privateRoot",
          _v(r) == (403, "session.privateRoot"), r.text[:120])
    r = await git(ca, own)
    check("git cwd: files.read fără run → refuzat (run obligatoriu)", r.status_code == 403, r.text[:120])

    for cl in (owner, ca, cb, cc, cg1, cg2):
        await cl.aclose()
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
