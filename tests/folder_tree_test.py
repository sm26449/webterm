"""Foldere ca arbore (3.13): scope-ul `subtree` şi regula INV-17.

  * `subtree X` acoperă X şi descendenţii, pe SEGMENTE (`ab` nu e sub `a`), nu fraţii;
  * `folder X` rămâne EXACT (regresie: legăturile existente nu se lărgesc la upgrade);
  * acordarea: `subtree X` doar de cine ţine X (sau un strămoş) ca `subtree` sau la `all` —
    `folder X` nu ajunge; `folder X/Y` e permis cui ţine `subtree X`; la fel pe calea maparii SSO;
  * rădăcina tokenurilor de integrare foloseşte acelaşi helper (`authz.folder_in_subtree`);
  * mutarea unui host în/din arbore se vede la cererea URMĂTOARE (cache invalidat);
  * numele de folder ale hosturilor se normalizează la salvare; numele vechi ciudate nu lărgesc.
"""
import asyncio
import json
import time
from pathlib import Path

import rbac_util as U
from app import authz, db, hosts_api, hostmodel, security, ssomap

check = U.Checker()
PW = "parolabuna1"
ROOT = Path(__file__).resolve().parent.parent


def ref(folder, hid=1):
    return authz.HostRef(hid, folder, frozenset())


def binding(kind, value, perms=frozenset({"host.view"})):
    return authz.Binding(1, "", "", frozenset(perms), kind, value, "manual", None)


def unit():
    f = authz.folder_in_subtree
    check("subtree: chiar folderul", f("a", "a"))
    check("subtree: descendenţii", f("a/b", "a") and f("a/b/c", "a") and f("a/b/c", "a/b"))
    check("subtree: `ab` NU e sub `a` (segmente)", not f("ab", "a") and not f("ab/c", "a"))
    check("subtree: fraţii şi părintele nu", not f("a/c", "a/b") and not f("a", "a/b"))
    check("subtree: fără folder nu e sub nimic", not f("", "a") and not f(None, "a"))
    check("subtree: o rădăcină necanonică nu acoperă nimic (fail closed)",
          not any(f(x, r) for x, r in (("a/b", "a/"), ("/a/b", "/a"), ("a//b", "a/"),
                                       ("a/../b", "a/.."), ("", ""), ("a", " a"))))
    check("subtree: un nume vechi ciudat nu se lărgeşte (`/a/b` nu e sub `a`)", not f("/a/b", "a"))

    check("folder: exact (regresie)", binding("folder", "a").matches(ref("a"))
          and not binding("folder", "a").matches(ref("a/b"))
          and not binding("folder", "a").matches(ref("ab")))
    check("subtree: Binding.matches", binding("subtree", "a").matches(ref("a/b"))
          and not binding("subtree", "a").matches(ref("ab")))
    check("kind necunoscut: nimic", not binding("tree", "a").matches(ref("a")))

    n = authz.normalize_scope
    check("normalize_scope subtree", n("subtree", " a/b ") == ("subtree", "a/b"))
    for bad in ("", "a/", "/a", "a//b", "a/../b", "./a", "a/ b", "a\x01", "x" * 121):
        try:
            n("subtree", bad)
            ok = False
        except Exception as e:                       # noqa: BLE001
            ok = getattr(e, "code", "") == "authz.badSubtree"
        check("normalize_scope subtree refuză %r" % bad[:12], ok)
    check("normalize_scope folder: neschimbat (regresie)", n("folder", "a/b/") == ("folder", "a/b/"))
    check("scope_label subtree", authz.scope_label("subtree", "a") == "folder a and its subfolders")

    # granter over the WHOLE scope — direct pe `_scope_perms`
    op = authz.BUILTIN_ROLES["operator"]["perms"] & authz.HOST_PERMS

    def g(*bs):
        return authz.Grants.from_bindings(1, [binding(k, v, op) for k, v in bs])
    sp = authz._scope_perms
    check("folder X NU ajunge pentru subtree X", not sp(g(("folder", "a")), "subtree", "a", None))
    check("subtree X ajunge pentru subtree X", sp(g(("subtree", "a")), "subtree", "a", None) == op)
    check("subtree pe un strămoş ajunge pentru subtree X/Y",
          sp(g(("subtree", "a")), "subtree", "a/b", None) == op)
    check("subtree pe un descendent NU ajunge pentru subtree X",
          not sp(g(("subtree", "a/b")), "subtree", "a", None))
    check("subtree pe `a` NU ajunge pentru subtree `ab`", not sp(g(("subtree", "a")), "subtree", "ab", None))
    check("subtree X ajunge pentru folder X/Y", sp(g(("subtree", "a")), "folder", "a/b", None) == op)
    check("folder X ajunge pentru folder X (regresie)", sp(g(("folder", "a")), "folder", "a", None) == op)
    check("folder X NU ajunge pentru folder X/Y", not sp(g(("folder", "a")), "folder", "a/b", None))
    check("tag nu se amestecă cu folderele", not sp(g(("tag", "a")), "subtree", "a", None))

    tg = authz.TokenGrants(1, [], tscope=("subtree", "a"))
    check("token cu scope subtree: acelaşi matcher",
          tg._in_scope(ref("a/b")) and not tg._in_scope(ref("ab")))

    row = {"folder": "kolokat/x", "connection_type": None, "ephemeral": 0, "crown_jewel": 0}
    reach = hosts_api._integration_reachable
    check("rădăcina tokenului: sub ea, pe segmente",
          reach(row, "kolokat") and not reach(dict(row, folder="kolokat2"), "kolokat")
          and reach(dict(row, folder="kolokat"), "kolokat")
          and not reach(dict(row, folder="kolokat/x"), "kolokat/y"))
    src = (ROOT / "gateway" / "app" / "hostmodel.py").read_text() + (
        ROOT / "gateway" / "app" / "hosts_api.py").read_text()
    check("un singur helper pentru „sub rădăcină\" (fără copie locală)",
          "under_root" not in src and 'startswith(root + "/")' not in src)

    ok, bad = ssomap.parse_role_map("g1=viewer@subtree:kolokat, g2=viewer@tree:x")
    check("config SSO: `subtree:<nume>` acceptat, un tip necunoscut nu",
          [(k, v) for _e, _g, _r, k, v in ok] == [("subtree", "kolokat")] and len(bad) == 1, str((ok, bad)))

    nf = hostmodel.norm_folder
    check("norm_folder: canonic", nf(" /a// b /c/ ") == "a/b/c" and nf("") == "" and nf("/") == "")
    check("norm_folder: neschimbat = lăsat cum e", nf("/odd/", current="/odd/") == "/odd/")
    for bad in ("a/../b", "a/./b", "a\x00b", "x" * 121):
        try:
            nf(bad)
            ok = False
        except Exception as e:                       # noqa: BLE001
            ok = getattr(e, "code", "") == "host.badFolder"
        check("norm_folder refuză %r" % bad[:10], ok)


async def ids_of(c):
    r = await c.get("/api/hosts")
    return {h["id"] for h in r.json()}


async def main():
    unit()
    await U.boot()
    owner = await U.owner_client()
    h_root = await U.add_host(owner, "r", folder="kolokat")
    h_px = await U.add_host(owner, "px", folder="kolokat/project-x")
    h_nodes = await U.add_host(owner, "nodes", folder="kolokat/project-x/nodes")
    h_k2 = await U.add_host(owner, "k2", folder="kolokat2")
    h_other = await U.add_host(owner, "o", folder="other")
    row = await db.fetchone("SELECT folder FROM hosts WHERE id=?", h_px)
    check("folderul hostului rămâne cum a fost dat", row["folder"] == "kolokat/project-x")

    await U.add_user("sub@x.co", bindings=[("operator", "subtree", "kolokat")])
    await U.add_user("fold@x.co", bindings=[("operator", "folder", "kolokat")])
    sub, fold = await U.login("sub@x.co"), await U.login("fold@x.co")
    check("subtree kolokat: folderul + toţi descendenţii, nu kolokat2/other",
          await ids_of(sub) == {h_root, h_px, h_nodes}, str(await ids_of(sub)))
    check("folder kolokat: DOAR kolokat (regresie, nu se lărgeşte)",
          await ids_of(fold) == {h_root}, str(await ids_of(fold)))

    # ── mutare: vizibil/invizibil la cererea URMĂTOARE ─────────────────────────────────
    r = await owner.patch("/api/hosts/%d" % h_other, json={"name": "o", "folder": "kolokat/new"})
    check("mutare în arbore (owner)", r.status_code == 200, r.text[:200])
    check("…se vede imediat în subtree", h_other in await ids_of(sub))
    check("…dar nu prin folder exact", h_other not in await ids_of(fold))
    r = await owner.patch("/api/hosts/%d" % h_other, json={"name": "o", "folder": "kolokatz"})
    check("mutare afară → dispare imediat", r.status_code == 200 and h_other not in await ids_of(sub))

    # ── normalizarea folderului la salvare ─────────────────────────────────────────────
    hn = await U.add_host(owner, "norm", folder=" /kolokat// project-y / ")
    row = await db.fetchone("SELECT folder FROM hosts WHERE id=?", hn)
    check("folder canonic la creare", row["folder"] == "kolokat/project-y", row["folder"])
    r = await owner.post("/api/hosts", json={"name": "bad", "folder": "kolokat/../x"})
    check("`..` refuzat la creare", r.status_code == 400 and U.code(r) == "host.badFolder", r.text[:200])
    odd = await db.execute("INSERT INTO hosts(name, folder, token_hash, token_encrypted, created)"
                           " VALUES(?,?,?,?,?)", "odd", "/kolokat/odd", "x" * 64,
                           security.encrypt_secret("t"), time.time())
    authz.bump_epoch()
    check("un nume vechi `/kolokat/odd` NU intră în subtree kolokat", odd not in await ids_of(sub))
    r = await owner.patch("/api/hosts/%d" % odd, json={"name": "odd2", "folder": "/kolokat/odd"})
    row = await db.fetchone("SELECT folder FROM hosts WHERE id=?", odd)
    check("editarea unui host vechi cu folderul neschimbat merge", r.status_code == 200
          and row["folder"] == "/kolokat/odd", r.text[:200])

    # ── acordare ───────────────────────────────────────────────────────────────────────
    mgr = await db.execute("INSERT INTO roles(name, perms, builtin, created, updated)"
                           " VALUES(?,?,0,?,?)", "UserMgr", json.dumps(["users.manage"]),
                           time.time(), time.time())
    a_id = await U.add_user("ga@x.co", bindings=[("operator", "folder", "kolokat")])
    b_id = await U.add_user("gb@x.co", bindings=[("operator", "subtree", "kolokat")])
    for uid in (a_id, b_id):
        await db.execute("INSERT INTO role_bindings(user_id, role_id, scope_kind, scope_value,"
                         " source, created) VALUES(?,?,'all','','manual',?)", uid, mgr, time.time())
    authz.bump_epoch()
    ga, gb = await U.login("ga@x.co"), await U.login("gb@x.co")
    t_id = await U.add_user("target@x.co")

    async def grant(c, kind, value):
        return await c.post("/api/users/%d/bindings" % t_id, json={
            "role": "viewer", "scope_kind": kind, "scope_value": value, "current_password": PW})

    r = await grant(ga, "subtree", "kolokat")
    check("folder kolokat NU poate acorda subtree kolokat",
          r.status_code == 403 and U.code(r) == "authz.escalation", r.text[:200])
    r = await grant(ga, "folder", "kolokat")
    check("folder kolokat poate acorda folder kolokat (regresie)", r.status_code == 200, r.text[:200])
    r = await grant(gb, "subtree", "kolokat/project-x")
    check("subtree kolokat poate acorda subtree kolokat/project-x", r.status_code == 200, r.text[:200])
    r = await grant(gb, "folder", "kolokat/project-x/nodes")
    check("subtree kolokat poate acorda folder kolokat/project-x/nodes", r.status_code == 200, r.text[:200])
    r = await grant(gb, "subtree", "kolokat2")
    check("subtree kolokat NU poate acorda subtree kolokat2",
          r.status_code == 403 and U.code(r) == "authz.escalation", r.text[:200])
    r = await grant(gb, "subtree", "kolokat/")
    check("subtree cu `/` la capăt: 400 badSubtree", r.status_code == 400
          and U.code(r) == "authz.badSubtree", r.text[:200])
    t_b = {(b["scope_kind"], b["scope_value"]) for b in
           (await owner.get("/api/users/%d/bindings" % t_id)).json()["bindings"]}
    check("legăturile ţintei sunt exact cele acordate", t_b == {
        ("folder", "kolokat"), ("subtree", "kolokat/project-x"),
        ("folder", "kolokat/project-x/nodes")}, str(t_b))

    # ── maparea SSO (UI) ───────────────────────────────────────────────────────────────
    async def mapping(c, value):
        return await c.post("/api/settings/oidc-roles", json={
            "group": "devs", "role": "viewer", "scope_kind": "subtree", "scope_value": value,
            "current_password": PW})
    r = await mapping(ga, "kolokat")
    check("SSO: folder kolokat NU poate mapa subtree kolokat",
          r.status_code == 403 and U.code(r) == "authz.escalation", r.text[:200])
    r = await mapping(gb, "kolokat/project-x")
    check("SSO: subtree kolokat poate mapa subtree kolokat/project-x", r.status_code == 200, r.text[:200])
    m = await db.fetchone("SELECT scope_kind, scope_value FROM oidc_group_roles WHERE grp='devs'")
    check("…maparea păstrează tipul subtree",
          m is not None and (m["scope_kind"], m["scope_value"]) == ("subtree", "kolokat/project-x"))
    desired, _ = await ssomap._desired({"devs"})
    check("…şi se aplică la login ca legătură subtree",
          any(k == "subtree" and v == "kolokat/project-x" for _r, k, v in desired), str(desired))

    for c in (owner, sub, fold, ga, gb):
        await c.aclose()
    await db.close()
    return check.summary()


if __name__ == "__main__":
    raise SystemExit(0 if asyncio.run(main()) else 1)
