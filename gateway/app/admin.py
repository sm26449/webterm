"""Recuperare de pe server, prin SSH — `python3 -m app.admin …`.

De ce există: fiecare poartă adăugată în UI (cod pe email, TOTP la passkey-uri, step-up pe
hosturi cu 2FA) e o cale în plus prin care te poţi bloca singur. Un produs self-hosted îşi poate
permite să fie strict în interfaţă exact fiindcă are ieşirea asta: cine are shell pe server are
deja fişierul DB, cheia seifului şi containerul — deci comanda nu acordă nimic nou, doar face
corect ce altfel ai fi făcut cu SQL scris de mână la 2 noaptea.

RUNBOOK-ul documenta procedura ca heredoc cu `UPDATE users SET password_hash=…`. Funcţiona, dar
lăsa în urmă exact ce nu trebuie după o compromitere: sesiunile web deschise rămâneau valide,
share-urile continuau să meargă, iar ferestrele de step-up rămâneau deschise. Adică schimbai
parola şi atacatorul rămânea înăuntru. Aici se închid — şi ce nu se poate închide dintr-un alt
proces se spune explicit, în loc să se pretindă făcut.

    docker exec -it webterm-app-1 python3 -m app.admin list
    docker exec -it webterm-app-1 python3 -m app.admin passwd you@example.com
    docker exec -it webterm-app-1 python3 -m app.admin disable-2fa you@example.com
    docker exec -it webterm-app-1 python3 -m app.admin logout-all you@example.com
    docker exec -it webterm-app-1 python3 -m app.admin unlock-login you@example.com [--ip 203.0.113.7]
    docker exec -it webterm-app-1 python3 -m app.admin roles you@example.com
    docker exec -it webterm-app-1 python3 -m app.admin promote you@example.com
    docker exec -it webterm-app-1 python3 -m app.admin sso-only someone@example.com [--force]
    docker exec -it webterm-app-1 python3 -m app.admin enable someone@example.com
    docker exec webterm-app-1 python3 -m app.admin health [--json] [--all] [--wait S --newer-than T]
    # mqtt-provision (3.9): fişierele brokerului inclus, într-un container de unică folosinţă
    docker run --rm --network none --user 0:0 --entrypoint python3 \
        -v "$PWD/secrets/mosquitto:/out/mosquitto" -v "$PWD/secrets/mqtt-client:/out/mqtt-client" <image> \
        -m app.admin mqtt-provision --out /out     # vezi app/mqttprovision.py, deploy/mosquitto/README.md
    # vacuum (3.8): singura care cere gateway-ul oprit — vezi NEEDS_LOCK mai jos
    docker compose -f docker-compose.prod.yml stop app
    docker compose -f docker-compose.prod.yml run --rm --no-deps app python3 -m app.admin vacuum
    docker compose -f docker-compose.prod.yml start app

`promote` (3.6) e calea break-glass a rolurilor: face contul Owner peste toată flota. Cine are
shell pe server are deja DB-ul şi cheia seifului, deci comanda nu acordă nimic nou — doar
repară corect o instalare în care nimeni nu mai e Owner (ex. un restore parţial).

`sso-only` (3.6.5) face din server exact ce face „Scoate parola locală" din Setări: contul nu mai
are parolă locală, passkey-uri, TOTP, coduri de recuperare şi sesiuni — intră doar prin SSO, iar
grupurile lui din IdP încep să-i dea roluri. Refuzat pentru un cont nelegat de SSO şi pentru
ultimul Owner care încă are parolă locală (contul break-glass), în afară de `--force`.
"""
import argparse
import asyncio
import contextlib
import getpass
import io
import ipaddress
import json
import os
import sys
import time

from . import config, db, keys, mqttprovision, owners, security, txstore


async def _find(email: str):
    row = await db.fetchone("SELECT * FROM users WHERE lower(email)=?", email.strip().lower())
    if not row:
        print("no account with that email: %s" % email, file=sys.stderr)
        raise SystemExit(2)
    return row


async def _revoke_everything(user_id: int, why: str) -> None:
    """Tot ce ar putea supravieţui unei rotiri de credenţiale, în acelaşi loc — dacă apare un
    tip nou de acces derivat, aici trebuie adăugat.

    Comanda rulează în ALT proces decât gateway-ul (`docker exec`), deci putem revoca doar ce
    stă în DB. Ferestrele de step-up şi epoca token-urilor de forward trăiesc în memoria
    procesului gateway şi nu se pot atinge de aici — de asta e important că ştergem sesiunile
    web: fără cookie valid, o fereastră de step-up nu mai e accesibilă de nimeni. Biletele de
    forward sunt singurele care chiar supravieţuiesc (HMAC de sine stătător, max 12h) — pentru
    ele repornirea containerului e răspunsul, şi o spunem pe faţă în loc s-o pretindem făcută."""
    await db.execute("DELETE FROM web_sessions WHERE user_id=?", user_id)
    await db.execute("UPDATE sessions SET share_token=NULL, share_expires=NULL"
                     " WHERE share_by_id=?", user_id)
    await db.execute("DELETE FROM replay_opens WHERE link_id IN"
                     " (SELECT id FROM replay_links WHERE user_id=?)", user_id)
    await db.execute("DELETE FROM replay_links WHERE user_id=?", user_id)
    print("· revoked: web sessions, share links and replay links (%s)" % why)
    print("· port-forward tickets live in the gateway's memory (max 12h):"
          " `docker compose restart app` kills them now")


async def _bindings_text(user_id: int) -> str:
    rows = await db.fetchall(
        "SELECT r.key, r.name, b.scope_kind, b.scope_value, b.source, b.expires FROM role_bindings b"
        " JOIN roles r ON r.id=b.role_id WHERE b.user_id=? ORDER BY b.id", user_id)
    if not rows:
        return "(no access)"
    # rolurile custom (3.6.2) n-au cheie: numele lor, între ghilimele; legăturile SSO marcate
    # 3.6.10: legăturile temporare cu sfârşitul lor (UTC); una expirată nu mai dă nimic
    def until(r):
        if r["expires"] is None:
            return ""
        when = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(r["expires"]))
        return " (EXPIRED %s)" % when if r["expires"] <= time.time() else " (until %s)" % when
    return ", ".join("%s@%s%s%s" % (r["key"] or repr(r["name"]),
                                    r["scope_kind"] if r["scope_kind"] == "all"
                                    else "%s:%s" % (r["scope_kind"], r["scope_value"]),
                                    " (sso)" if r["source"] == "sso" else "", until(r))
                     for r in rows)


async def _bump_authz_epoch() -> None:
    """Gateway-ul rulează în ALT proces; îi spunem prin DB că legăturile s-au schimbat (bucla
    lui de 60 s citeşte cheia şi invalidează cache-ul de permisiuni + re-verifică socket-urile)."""
    await db.execute(
        "INSERT INTO app_settings(key, value) VALUES('authz_epoch', ?)"
        " ON CONFLICT(key) DO UPDATE SET value=excluded.value", "%.6f" % time.time())


# Comenzile care schimbă accesul cuiva (3.8, ENCRYPTION-AT-REST.md §12.11.2 "Commit/bump fence"):
# rulează într-O tranzacţie care creşte şi `tx_state.access_gen`; gateway-ul (alt proces) îl citeşte
# la fiecare secundă şi re-autorizează fluxurile de înregistrare deschise.
ACCESS_CHANGES = frozenset({"passwd", "disable-2fa", "logout-all", "promote", "sso-only", "enable"})


async def _bump_tx_access_gen() -> None:
    await db.execute(
        "INSERT INTO tx_state(key, value) VALUES('access_gen', '1') ON CONFLICT(key) DO UPDATE"
        " SET value = CAST(COALESCE(CAST(value AS INTEGER), 0) + 1 AS TEXT)")


async def tx_volume() -> bool:
    """Encrypted recordings may be served from this data volume: the flag is on in THIS process, or
    the volume carries the test-volume marker (the only volume a 3.8 PR5 gateway serves them from,
    even when the CLI was started without the flag). Otherwise the command runs exactly as in 3.7
    (M4: no transaction, no access_gen)."""
    if txstore.enabled():
        return True
    try:
        return await db.fetchone("SELECT 1 FROM tx_state WHERE key='test_volume'") is not None
    except Exception as e:                       # noqa: BLE001 — doar o bază fără tabel e „nu"
        if "no such table" in str(e):
            return False
        raise


async def run_access_change(fn, args) -> None:
    """`fn(args)` and the access_gen bump in ONE transaction (both or neither). What the command
    prints on stdout is held until the COMMIT returned (M4): a failed stamp or commit rolls
    everything back, prints nothing of the command's success and propagates (non-zero exit)."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        async with db.transaction():
            await fn(args)
            await _bump_tx_access_gen()
    sys.stdout.write(out.getvalue())


async def dispatch(cmd, fn, args) -> None:
    """One command: an access change on a tx volume in ONE transaction with the access_gen stamp
    (output after COMMIT); anything else exactly as in 3.7."""
    if cmd in ACCESS_CHANGES and await tx_volume():
        await run_access_change(fn, args)
    else:
        await fn(args)


async def cmd_list(_args) -> None:
    rows = await db.fetchall(
        "SELECT u.id, u.email, u.created, u.totp_enabled, COALESCE(u.disabled, 0) AS disabled,"
        " COALESCE(u.scim_managed, 0) AS scim,"
        " (SELECT COUNT(*) FROM webauthn_credentials c WHERE c.user_id=u.id) AS passkeys,"
        " (SELECT COUNT(*) FROM web_sessions w WHERE w.user_id=u.id AND w.expires > ?) AS live"
        " FROM users u ORDER BY u.created", time.time())
    if not rows:
        print("(no accounts — the instance has not been set up yet)")
        return
    print("%-34s %-6s %-9s %-14s %s" % ("EMAIL", "2FA", "PASSKEYS", "LIVE SESSIONS", "ROLES"))
    for r in rows:
        flags = "".join((" [DISABLED]" if r["disabled"] else "", " [SCIM]" if r["scim"] else ""))
        print("%-34s %-6s %-9d %-14d %s%s" % (r["email"], "on" if r["totp_enabled"] else "off",
                                              r["passkeys"], r["live"],
                                              await _bindings_text(r["id"]), flags))


async def cmd_roles(args) -> None:
    user = await _find(args.email)
    print("%s: %s" % (user["email"], await _bindings_text(user["id"])))


async def cmd_promote(args) -> None:
    """Owner @ all, idempotent. Auditat în jurnalul aplicaţiei, ca orice schimbare de acces."""
    user = await _find(args.email)
    role = await db.fetchone("SELECT id FROM roles WHERE key='owner'")
    if not role:
        print("the built-in roles are missing — start the gateway once first", file=sys.stderr)
        raise SystemExit(2)
    await db.execute(
        "INSERT OR IGNORE INTO role_bindings(user_id, role_id, scope_kind, scope_value, source,"
        " created) VALUES(?,?,'all','','manual',?)", user["id"], role["id"], time.time())
    # 3.6.10: an existing TIME-BOUND Owner @ all made the insert above a no-op — break-glass
    # must leave a permanent Owner, never one that lapses in an hour
    await db.execute(
        "UPDATE role_bindings SET expires=NULL, source='manual' WHERE user_id=? AND role_id=?"
        " AND scope_kind='all' AND scope_value=''", user["id"], role["id"])
    await db.execute(
        "INSERT INTO audit_log(ts, actor, ip, method, path, status, detail, actor_id, via)"
        " VALUES(?,?,?,?,?,?,?,?,?)", time.time(), "admin-cli", "-", "CLI", "/admin/promote", 200,
        "promoted %s to Owner @ all hosts (break-glass)" % user["email"], user["id"], "cli")
    await _bump_authz_epoch()
    print("✓ %s is now Owner over all hosts (%s)" % (user["email"], await _bindings_text(user["id"])))
    if user["disabled"]:
        print("· the account is DISABLED (SCIM): it cannot sign in until `enable %s`"
              % user["email"])
    print("· the running gateway picks this up within about a minute")


def _read_new_password() -> str:
    pw = getpass.getpass("new password: ")
    if len(pw) < 8:
        print("the password must be at least 8 characters", file=sys.stderr)
        raise SystemExit(2)
    if pw != getpass.getpass("repeat: "):
        print("the two entries differ", file=sys.stderr)
        raise SystemExit(2)
    return pw


async def cmd_passwd(args) -> None:
    user = await _find(args.email)
    # Hash-ul se produce cu argon2 al aplicaţiei, cu parametrii ei. De asta comanda trăieşte
    # ÎN imagine şi nu într-un script de pe host: parametrii se pot schimba, iar un hash generat
    # cu altă configuraţie ar fi respins la login fără niciun mesaj util.
    pw_hash = security.hash_password(_read_new_password())
    await db.execute("UPDATE users SET password_hash=?, local_password=1 WHERE id=?",
                     pw_hash, user["id"])
    # 3.6.11: o parolă locală = cont break-glass, pe care SCIM nu-l mai atinge niciodată. Îl
    # desprindem EXPLICIT de SCIM (altfel IdP-ul ar mai putea să-l dezactiveze / redenumească),
    # cu audit — e o decizie a celui cu shell pe server.
    if user["scim_managed"]:
        await db.execute("UPDATE users SET scim_managed=0, scim_id=NULL WHERE id=?", user["id"])
        await db.execute("DELETE FROM scim_group_members WHERE user_id=?", user["id"])
        await db.execute(
            "INSERT INTO audit_log(ts, actor, ip, method, path, status, detail, actor_id, via)"
            " VALUES(?,?,?,?,?,?,?,?,?)", time.time(), "admin-cli", "-", "CLI", "/admin/passwd",
            200, "%s detached from SCIM (local password set from the server)" % user["email"],
            user["id"], "cli")
        print("· %s is no longer managed by SCIM (it has a local password now)" % user["email"])
    # 3.6.2: cu o parolă locală, rolurile venite din grupuri SSO pleacă (cine ştie parola nu
    # trebuie să moştenească ce dau grupurile omului) — acelaşi lucru ca în /api/account
    # — cu două excepţii (RB-06, audit 2026-10-17, aceeaşi regulă ca în api.update_account):
    # legătura Owner @ all venită din SSO rămâne când contul e ULTIMUL Owner permanent (altfel
    # instanţa rămâne fără niciun Owner chiar după comanda care trebuia să-l creeze) şi când,
    # cu parola tocmai scrisă, e ultimul Owner permanent CU PAROLĂ LOCALĂ (altfel rămân doar
    # Owneri SSO-only şi o pană a IdP-ului nu mai lasă pe nimeni să intre — revizuirea P1).
    # Aceeaşi definiţie ca peste tot: owners.owner_ids (INV-07), fără authz şi cache-ul lui.
    others = await owners.owner_ids(permanent=True) - {user["id"]}
    others_bg = await owners.owner_ids(permanent=True, with_local_password=True) - {user["id"]}
    n = 0
    kept = None                            # "last-owner" | "break-glass"
    for b in await db.fetchall(
            "SELECT b.id, b.scope_kind, r.key FROM role_bindings b JOIN roles r ON r.id=b.role_id"
            " WHERE b.user_id=? AND b.source='sso'", user["id"]):
        if b["key"] == "owner" and b["scope_kind"] == "all" and not others:
            kept = "last-owner"
            continue
        if b["key"] == "owner" and b["scope_kind"] == "all" and not others_bg:
            kept = "break-glass"
            continue
        await db.execute("DELETE FROM role_bindings WHERE id=?", b["id"])
        n += 1
    if n:
        await _bump_authz_epoch()
        print("· %d SSO-derived role binding(s) removed (an account with a local password gets no "
              "roles from groups)" % n)
    if kept == "last-owner":
        print("! %s is the LAST permanent Owner: its SSO-derived Owner binding is KEPT (the "
              "instance must keep an Owner — and, with this password, a break-glass account). "
              "Make another account a permanent Owner before changing its groups." % user["email"],
              file=sys.stderr)
    elif kept == "break-glass":
        print("! %s is the last permanent Owner WITH A LOCAL PASSWORD (the break-glass account): "
              "its SSO-derived Owner binding is KEPT — the other permanent Owners sign in with SSO "
              "only and would be locked out with the identity provider. Make another account a "
              "permanent Owner with a local password before changing its groups." % user["email"],
              file=sys.stderr)
    print("✓ password changed for %s" % user["email"])
    await _revoke_everything(user["id"], "password rotated")


async def cmd_sso_only(args) -> None:
    """Acelaşi efect ca „Scoate parola locală" (api.update_account, remove_password), de pe
    server: parola devine un hash aleator (local_password=0), passkey-urile, TOTP-ul, codurile de
    recuperare şi sesiunile pleacă, epoca de autorizare creşte."""
    user = await _find(args.email)
    if not user["sso_subject"]:
        print("%s is not linked to SSO (it has never signed in with SSO): removing its local "
              "password would lock it out. Nothing changed." % user["email"], file=sys.stderr)
        raise SystemExit(2)
    if not config.OIDC_ENABLED and not args.force:
        print("SSO is not configured on this instance (WEBTERM_OIDC_*): an SSO-only account could "
              "not sign in at all. Nothing changed (use --force to do it anyway).", file=sys.stderr)
        raise SystemExit(2)
    owner_set = await owners.owner_ids()
    if user["id"] in owner_set:
        with_pw = 0
        for o in await owners.owner_ids(permanent=True) - {user["id"]}:
            r = await db.fetchone("SELECT COALESCE(local_password, 1) AS lp FROM users WHERE id=?", o)
            if r is not None and r["lp"]:
                with_pw += 1
        if not with_pw and not args.force:
            print("%s is the last Owner with a local password (the break-glass account). Without "
                  "it, an IdP outage locks every Owner out. Make another account a PERMANENT Owner "
                  "with a local password first (a time-bound Owner does not count), or pass "
                  "--force. Nothing changed." % user["email"],
                  file=sys.stderr)
            raise SystemExit(3)
    locked = security.hash_password(security.new_token())    # nimeni nu-l ştie
    await db.execute(
        "UPDATE users SET password_hash=?, local_password=0, totp_enabled=0,"
        " totp_secret_encrypted=NULL, totp_last_counter=NULL WHERE id=?", locked, user["id"])
    for sql in ("DELETE FROM webauthn_credentials WHERE user_id=?",
                "DELETE FROM recovery_codes WHERE user_id=?",
                "DELETE FROM email_challenges WHERE user_id=?"):
        await db.execute(sql, user["id"])
    await db.execute(
        "INSERT INTO audit_log(ts, actor, ip, method, path, status, detail, actor_id, via)"
        " VALUES(?,?,?,?,?,?,?,?,?)", time.time(), "admin-cli", "-", "CLI", "/admin/sso-only", 200,
        "%s made SSO-only from the server%s: local password, passkeys, 2FA, recovery codes and "
        "sessions removed" % (user["email"], " (--force)" if args.force else ""), user["id"], "cli")
    await _bump_authz_epoch()
    print("✓ %s now signs in with SSO only (local password, passkeys, 2FA and recovery codes "
          "removed)" % user["email"])
    print("· its SSO groups give it roles from its next SSO sign-in")
    await _revoke_everything(user["id"], "account made SSO-only")


async def cmd_enable(args) -> None:
    """3.6.11: re-enable an account the identity provider disabled through SCIM — the break-glass
    twin of the Owner's "Re-enable" in Settings. If the IdP still says the person is inactive, its
    next SCIM sync disables the account again: fix it in the IdP too."""
    user = await _find(args.email)
    if not user["disabled"]:
        print("%s is not disabled — nothing to do" % user["email"])
        return
    await db.execute("UPDATE users SET disabled=0, disabled_at=NULL, disabled_by=NULL WHERE id=?",
                     user["id"])
    await db.execute(
        "INSERT INTO audit_log(ts, actor, ip, method, path, status, detail, actor_id, via)"
        " VALUES(?,?,?,?,?,?,?,?,?)", time.time(), "admin-cli", "-", "CLI", "/admin/enable", 200,
        "re-enabled %s from the server (break-glass)" % user["email"], user["id"], "cli")
    await _bump_authz_epoch()
    print("✓ %s is enabled again (%s)" % (user["email"], await _bindings_text(user["id"])))
    if user["scim_managed"]:
        print("· it is managed by SCIM: if the identity provider still has it inactive, the next "
              "sync disables it again — re-activate it there too")


async def cmd_disable_2fa(args) -> None:
    user = await _find(args.email)
    await db.execute(
        "UPDATE users SET totp_enabled=0, totp_secret_encrypted=NULL, totp_last_counter=NULL"
        " WHERE id=?", user["id"])
    await db.execute("DELETE FROM recovery_codes WHERE user_id=?", user["id"])
    print("✓ 2FA disabled for %s (enrol it again from Settings → Account & security)" % user["email"])
    # Ferestrele de step-up NU se închid aici: dezactivarea 2FA e ce faci când eşti deja blocat
    # afară, iar a te tăia din propria sesiune în acel moment ar fi exact pe dos.
    await db.execute("DELETE FROM web_sessions WHERE user_id=?", user["id"])
    print("· revoked: web sessions (log in again with the password)")


async def cmd_unlock_login(args) -> None:
    """3.9.1 (audit M6): the break-glass way past the sign-in limits, independent of the sign-in
    history. The limits live in the running gateway's memory, so this leaves a marker in the database
    that the gateway applies at the account's next refused sign-in (within UNLOCK_TTL): the
    account's 15-minute and 1-hour locks are cleared, and each `--ip` address gets its own lock
    cleared and is exempt from the 1-hour lock while the marker lasts. A restart clears every limit
    too; this works without one."""
    user = await _find(args.email)
    ips = []
    for ip in args.ip or []:
        try:
            ips.append(str(ipaddress.ip_address(ip.strip())))
        except ValueError:
            print("not an IP address: %s" % ip, file=sys.stderr)
            raise SystemExit(2)
    acct = security.login_key(user["email"])
    await db.set_setting(security.unlock_setting_key(acct), json.dumps({"t": time.time(), "ips": ips,
                                                                                  "uid": user["id"]}))
    await db.execute(
        "INSERT INTO audit_log(ts, actor, ip, method, path, status, detail, actor_id, via)"
        " VALUES(?,?,?,?,?,?,?,?,?)", time.time(), "admin-cli", "-", "CLI", "/admin/unlock-login", 200,
        "sign-in limits of %s cleared from the server%s" % (user["email"],
                                                          (" (addresses: %s)" % ", ".join(ips)) if ips else ""),
        user["id"], "cli")
    print("✓ sign-in limits of %s (password and 2FA code) will be cleared at its next sign-in attempt,"
          " within %d minutes (the gateway picks the marker up within %d seconds)"
          % (user["email"], security.UNLOCK_TTL // 60, int(security.UNLOCK_REFRESH)))
    if ips:
        print("· and for %s: that address's own lock, plus an exemption from the 1-hour limit" % ", ".join(ips))
    print("· sign in now; if someone keeps guessing, the limits apply again after the reset")


async def cmd_logout_all(args) -> None:
    user = await _find(args.email)
    await _revoke_everything(user["id"], "requested")
    print("✓ every session and derived link for %s is gone" % user["email"])


def cmd_health(args) -> int:
    """`python3 -m app.admin health` (3.6.8): the System health list as the gateway last stored
    it — the SAME rows Settings → System health shows (one source of truth; upgrade.sh prints
    this). Read-only: the DB is opened `mode=ro`, no migrations, nothing written."""
    import json
    import sqlite3
    from . import syshealth
    deadline = time.time() + max(0, args.wait)

    def load():
        try:
            con = sqlite3.connect("file:%s?mode=ro" % config.DB_PATH, uri=True, timeout=5)
        except sqlite3.Error:
            return None, []
        try:
            con.row_factory = sqlite3.Row
            last = con.execute("SELECT value FROM app_settings WHERE key=?",
                               (syshealth.K_LAST_RUN,)).fetchone()
            rows = [dict(r) for r in con.execute("SELECT * FROM health_checks")]
            return float(last[0]) if last and last[0] else None, rows
        except (sqlite3.Error, ValueError):
            return None, []
        finally:
            con.close()

    last, rows = load()
    while (last is None or last < args.newer_than) and time.time() < deadline:
        time.sleep(2)
        last, rows = load()
    now = time.time()
    views = [syshealth.view(r, now) for r in rows]
    if args.json:
        print(json.dumps({"checked_at": last, "checks": views}, indent=1))
        return 0
    if last is None or not rows:
        print("not checked yet (the gateway runs the checks ~20 s after it starts)")
        return 0
    if args.newer_than and last < args.newer_than:
        print("(results from %d s before this run — the gateway has not re-checked yet)"
              % int(args.newer_than - last))
    shown = [v for v in views if syshealth.RANK.get(v["severity"], 0) >= syshealth.RANK["info"]
             and (args.all or not v["muted"])]
    shown.sort(key=lambda v: (-syshealth.RANK.get(v["severity"], 0), v["id"]))
    if not shown:
        print("all %d checks OK" % len(views))
        return 0
    for v in shown:
        print("[%s] %s%s" % (v["severity"].upper(), v["message"], " (muted)" if v["muted"] else ""))
        why = syshealth.WHY.get(v["why_key"], "")
        if why:
            print("    why: %s" % why)
        rec = syshealth.RECS.get(v["recommendation_key"], "")
        if rec:
            print("    fix: %s" % rec)
        for c in v["commands"]:
            print("    $ %s" % c["text"])
        if v["doc"]:
            print("    see: %s" % v["doc"])
    hidden = len([v for v in views if v["muted"]]) if not args.all else 0
    if hidden:
        print("(%d muted — `health --all` shows them)" % hidden)
    return 0


async def cmd_vacuum(_args) -> None:
    """`python3 -m app.admin vacuum` (3.6.8): compact the database (System health "db.size").
    VACUUM takes an exclusive lock while it runs — seconds on a typical instance — so the gateway
    may answer slowly meanwhile; it is never run automatically."""
    row = await db.fetchone("PRAGMA page_count")
    size = await db.fetchone("PRAGMA page_size")
    before = int(row[0]) * int(size[0])
    print("compacting %s (%.1f MB)…" % (config.DB_PATH, before / 1024 ** 2))
    await db.execute("VACUUM")
    row = await db.fetchone("PRAGMA page_count")
    after = int(row[0]) * int(size[0])
    print("✓ %.1f MB → %.1f MB" % (before / 1024 ** 2, after / 1024 ** 2))


# INV-14 (docs/design/INVARIANTS.md), ENCRYPTION-AT-REST.md §12.9 item 8: doar `vacuum` ia lock-ul
# de proces al gateway-ului (DATA_DIR/.lock) şi refuză cu gateway-ul pornit — rescrie tot fişierul
# DB-ului, deci are nevoie de volum pentru el singur. Comenzile break-glass doar-DB (passwd,
# disable-2fa, logout-all, promote, sso-only, enable) rulează ca în 3.7, cu gateway-ul pornit şi
# FĂRĂ lock (decizia lui Stefan, 2026-11-24): sunt calea de intrare când eşti blocat afară, iar a
# cere oprirea serviciului pentru ele ar fi fost o regresie. Nu ating nicio cheie: hash argon2,
# rânduri şterse sau puse pe NULL (totp_secret_encrypted), niciun encrypt_secret/decrypt_secret —
# deci nu deschid keys.wtk şi nu publică nimic. O comandă nouă care ar scrie o valoare criptată
# trebuie fie să deschidă keyring-ul read-only prin keys (fără lock, fără publicare), fie să intre
# în NEEDS_LOCK. Cele care doar citesc (list, roles, health) rulează oricând.
#
# M3 (review PR4): toate (în afară de health) folosesc conexiunea de mentenanţă
# (db.connect_maintenance): nu creează DB-ul, nu rulează schema/migraţii/seeding şi nu schimbă
# journal_mode; o schemă diferită de a codului = refuz. Şi iau DATA_DIR/.maint.lock PARTAJAT,
# neblocant: boot-ul îl ţine EXCLUSIV cât aplică un restore, migrează sau face schema, deci o
# comandă doar-DB nu poate scrie peste un DB pe jumătate înlocuit; cu gateway-ul pornit normal
# lacătul e liber şi break-glass-ul rămâne online (`.lock` nu e atins).
NEEDS_LOCK = frozenset(("vacuum",))
DB_ONLY = frozenset(("passwd", "disable-2fa", "logout-all", "promote", "sso-only", "enable",
                     "unlock-login"))


def _writer_lock(cmd: str):
    if cmd not in NEEDS_LOCK:
        return None
    try:
        return keys.acquire_lock(str(config.DATA_DIR))
    except keys.BootRefused as e:
        if e.reason == "locked":
            print("the gateway is running and holds the data directory: stop it first, then run\n"
                  "  docker compose -f docker-compose.prod.yml stop app\n"
                  "  docker compose -f docker-compose.prod.yml run --rm --no-deps app "
                  "python3 -m app.admin %s …\n"
                  "  docker compose -f docker-compose.prod.yml start app" % cmd, file=sys.stderr)
        else:
            # ex. data-dir-bad-owner: rulat ca root peste un volum al userului webterm
            print("cannot lock the data directory (%s: %s); run the command as the service user "
                  "(docker compose run goes through the entrypoint, which does that)"
                  % (e.reason, e.subject), file=sys.stderr)
        raise SystemExit(3) from None


def _maint_lock(cmd: str):
    """Shared, non-blocking DATA_DIR/.maint.lock; the fd (close to release). Refuses (exit 3)
    while the gateway is in a mutating boot phase (restore, migration, schema)."""
    try:
        dfd = os.open(str(config.DATA_DIR), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError as e:
        print("cannot open the data directory %s (%s)" % (config.DATA_DIR, e.strerror), file=sys.stderr)
        raise SystemExit(3) from None
    try:
        return keys.acquire_maint_lock(dfd, False, 0)
    except keys.BootRefused as e:
        if e.reason == "maintenance-busy":
            print("the gateway is starting and is applying a restore, a migration or the schema "
                  "right now: wait until it is up, then run `%s` again" % cmd, file=sys.stderr)
        else:
            print("cannot take the maintenance lock (%s: %s)" % (e.reason, e.subject), file=sys.stderr)
        raise SystemExit(3) from None
    finally:
        os.close(dfd)


async def main() -> None:
    ap = argparse.ArgumentParser(
        prog="python3 -m app.admin",
        description="EverShell recovery from the server (see docs/RUNBOOK.md §5).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="accounts, their factors and live sessions")
    p = sub.add_parser("passwd", help="set a new password (prompts; never on the command line)")
    p.add_argument("email")
    p = sub.add_parser("disable-2fa", help="turn TOTP off when the phone and the codes are gone")
    p.add_argument("email")
    p = sub.add_parser("logout-all", help="kill every web session and share link of the account")
    p.add_argument("email")
    p = sub.add_parser("unlock-login", help="clear the account's sign-in locks (break-glass; the "
                                            "gateway applies it at the next attempt)")
    p.add_argument("email")
    p.add_argument("--ip", action="append", help="also clear this address's lock (repeatable)")
    p = sub.add_parser("roles", help="show the account's role bindings")
    p.add_argument("email")
    p = sub.add_parser("promote", help="make the account Owner over all hosts (break-glass)")
    p.add_argument("email")
    p = sub.add_parser("sso-only", help="remove the local password, passkeys and 2FA of an SSO "
                                        "account: it signs in with SSO only")
    p.add_argument("email")
    p.add_argument("--force", action="store_true",
                   help="also for the last Owner with a local password, or with SSO not configured")
    p = sub.add_parser("enable", help="re-enable an account disabled by SCIM (break-glass)")
    p.add_argument("email")
    p = sub.add_parser("health", help="the System health list, as Settings shows it (read-only)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--all", action="store_true", help="include muted checks")
    p.add_argument("--wait", type=float, default=0, help="seconds to wait for a fresh run")
    p.add_argument("--newer-than", type=float, default=0, dest="newer_than",
                   help="wait (up to --wait) for a run after this epoch time")
    sub.add_parser("vacuum", help="compact the database (locks it for the duration)")
    p = sub.add_parser("mqtt-provision", help="prepare the bundled Mosquitto broker's files (3.9; touches no "
                                              "data directory, database or key)")
    mqttprovision.add_arguments(p)
    args = ap.parse_args()

    if args.cmd == "health":
        raise SystemExit(cmd_health(args))
    if args.cmd == "mqtt-provision":
        # 3.9: offline, înaintea oricărui lacăt / DB — nu atinge nici datele, nici cheia (INV-14)
        raise SystemExit(mqttprovision.run(args))
    lock = _writer_lock(args.cmd)
    maint = None
    try:
        maint = _maint_lock(args.cmd)
        try:
            await db.connect_maintenance()
        except db.MaintenanceRefused as e:
            print(str(e), file=sys.stderr)
            raise SystemExit(3) from None
    except BaseException:
        if maint is not None:
            os.close(maint)
        if lock is not None:
            lock.release()
        raise
    try:
        fn = {"list": cmd_list, "passwd": cmd_passwd,
              "disable-2fa": cmd_disable_2fa, "logout-all": cmd_logout_all,
              "unlock-login": cmd_unlock_login,
              "roles": cmd_roles, "promote": cmd_promote,
              "sso-only": cmd_sso_only, "enable": cmd_enable,
              "vacuum": cmd_vacuum}[args.cmd]
        await dispatch(args.cmd, fn, args)
    finally:
        await db.close()
        os.close(maint)
        if lock is not None:
            lock.release()


if __name__ == "__main__":
    asyncio.run(main())
