"""Guardrail aplicat server-side pe `/run` + alertele noi (host căzut/revenit, webhook).

Ambele vin din auditul extern din 2026-08-06:
- guardrail-ul era verificat DOAR în browser, la Enter; cine ocolea UI-ul ocolea regula.
  Pe tastarea directă în PTY aşa rămâne (nu inspectăm fluxul de taste) — dar `/run` e un
  punct de strangulare şi acolo se poate aplica;
- lipsea alerta pentru evenimentul cel mai banal dintr-o flotă: „agentul a tăcut".
"""
import asyncio
import json
import os
import sys
import tempfile
import time

os.environ["WEBTERM_DATA_DIR"] = tempfile.mkdtemp()
os.environ["WEBTERM_SETUP_TOKEN"] = "test-setup"
os.environ["WEBTERM_PUBLIC_URL"] = "http://localhost:8000"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "gateway"))

import httpx  # noqa: E402
from app import api, config, core, db, email_alerts, security, cmdguard  # noqa: E402

# Middleware-ul `csrf_guard` cere `Origin` pe metodele care schimbă ceva şi refuză
# lipsa lui (ca `_origin_ok` pentru WebSocket). Testele imită un BROWSER, deci trimit
# antetul; fără el ar testa o cale pe care niciun browser n-o produce.
_ORIGIN = {"origin": os.environ["WEBTERM_PUBLIC_URL"]}
from app.main import app  # noqa: E402

ok = 0
total = 0


def check(name, cond, detail=""):
    global ok, total
    total += 1
    ok += 1 if cond else 0
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + ("" if cond else f"  --  {detail}"))


async def main():
    config.ensure_dirs()
    security.init_crypto(config.load_secret())
    await db.connect()
    await api.init_setup_token()

    # ── guardrail: potrivirea de reguli, server-side ──
    await db.execute("INSERT INTO app_settings(key, value) VALUES('command_guard', ?)",
                     json.dumps({"enabled": True, "rules": [
                         {"pattern": r"rm\s+-rf\s+/", "action": "block"},
                         {"pattern": r"^reboot\b", "action": "confirm"}]}))
    check("regula `block` se potriveşte",
          (await cmdguard.match_guard_rule("rm -rf /var"))["action"] == "block")
    check("regula `confirm` se potriveşte",
          (await cmdguard.match_guard_rule("reboot now"))["action"] == "confirm")
    check("comandă inofensivă → nicio regulă", await cmdguard.match_guard_rule("ls -la") is None)
    # 3.5.1: un `confirm` larg DEASUPRA unui `block` nu mai face blocarea ocolibilă cu confirmed:true
    await db.execute("UPDATE app_settings SET value=? WHERE key='command_guard'",
                     json.dumps({"enabled": True, "rules": [
                         {"pattern": r"^rm\b", "action": "confirm"},
                         {"pattern": r"rm\s+-rf\s+/", "action": "block"}]}))
    check("`block` câştigă chiar dacă un `confirm` e mai sus în listă",
          (await cmdguard.match_guard_rule("rm -rf /"))["action"] == "block")
    check("…iar `confirm` se aplică în rest", (await cmdguard.match_guard_rule("rm x"))["action"] == "confirm")
    await db.execute("UPDATE app_settings SET value=? WHERE key='command_guard'",
                     json.dumps({"enabled": False, "rules": [
                         {"pattern": r"rm\s+-rf\s+/", "action": "block"}]}))
    check("guardrail dezactivat → nu blochează nimic",
          await cmdguard.match_guard_rule("rm -rf /") is None)
    await db.execute("UPDATE app_settings SET value=? WHERE key='command_guard'",
                     json.dumps({"enabled": True, "rules": [
                         {"pattern": "[nevalid(", "action": "block"},
                         {"pattern": r"mkfs", "action": "block"}]}))
    check("regex invalid e sărit, nu opreşte evaluarea",
          (await cmdguard.match_guard_rule("mkfs.ext4 /dev/sda"))["action"] == "block")

    # ── F-09: bugetul de timp per regulă chiar limitează ──
    # Cazul auditului (2026-10-04): `^(a+)+$` pe "a"*28+"!" (backtracking catastrofal).
    # Măsurat în .venv (Python 3.12.3), aceeaşi maşină:
    #   ÎNAINTE — `wait_for(to_thread(re.search…), 0.25)`: revenea după 12,92 s (firul nu poate
    #             fi întrerupt; `wait_for` îl aşteaptă), cu un thread din pool-ul implicit ocupat;
    #   DUPĂ    — worker separat omorât la buget: 0,31 s cap-coadă (0,25 buget + ~30 ms pornirea
    #             worker-ului nou pentru regula următoare + rândul de audit); la salvare 0,29 s.
    await db.execute("UPDATE app_settings SET value=? WHERE key='command_guard'",
                     json.dumps({"enabled": True, "rules": [
                         {"pattern": r"^(a+)+$", "action": "block"},
                         {"pattern": r"a+!$", "action": "confirm"}]}))
    t0 = time.monotonic()
    hit = await cmdguard.match_guard_rule("a" * 28 + "!")
    dt = time.monotonic() - t0
    check("regulă patologică: revine în buget (%.2fs < 1.5s), nu după ~13 s" % dt, dt < 1.5)
    # audit 2026-11-29 #10 (INV-08): o regulă `block` neevaluată (peste buget) NU se sare — fail
    # closed: comanda e tratată ca potrivită, deci blocată. Înainte se sărea şi câştiga `confirm`.
    check("…regula `block` peste buget e tratată ca POTRIVITĂ (fail closed), nu sărită",
          hit is not None and hit["action"] == "block" and hit["pattern"] == r"^(a+)+$", str(hit))
    await db.execute("UPDATE app_settings SET value=? WHERE key='command_guard'",
                     json.dumps({"enabled": True, "rules": [
                         {"pattern": r"^(a+)+$", "action": "confirm"}]}))
    hit = await cmdguard.match_guard_rule("a" * 28 + "!")
    check("…o regulă `confirm` peste buget cere confirmare (nu e ignorată)",
          hit is not None and hit["action"] == "confirm", str(hit))
    try:
        await cmdguard.enforce_guard("a" * 28 + "!", True)
        refused = False
    except Exception:                                  # noqa: BLE001
        refused = True
    check("…iar confirmată explicit, trece (o regulă confirm nu devine block)", not refused)
    row = await db.fetchone("SELECT count(*) n FROM audit_log WHERE actor='system:guardrail'")
    check("…şi lasă urmă în jurnalul de audit, cu regula numită", row["n"] >= 1)
    # local L7 (verificare finală 3.9.1): urma spune ce s-a întâmplat — potrivită, nu „sărită"
    det = await db.fetchone("SELECT detail FROM audit_log WHERE actor='system:guardrail' ORDER BY id DESC LIMIT 1")
    check("L7: rândul de audit spune counted as matched, nu sărită",
          "counted as matched" in det["detail"] and "sărit" not in det["detail"], det["detail"][:120])
    check("worker-ul nu rămâne viu între cereri", security._re_worker is None)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t", headers=_ORIGIN) as c:
        await c.post("/api/setup", json={"email": "a@b.co", "password": "parolabuna1",
                                         "setup_token": "test-setup"})
        r = await c.post("/api/hosts", json={"name": "h"})
        hid = r.json()["id"]
        await db.execute("UPDATE app_settings SET value=? WHERE key='command_guard'",
                         json.dumps({"enabled": True, "rules": [
                             {"pattern": r"rm\s+-rf\s+/", "action": "block"},
                             {"pattern": r"^reboot\b", "action": "confirm"}]}))
        r = await c.post(f"/api/hosts/{hid}/run", json={"command": "rm -rf /"})
        check("/run: comanda blocată → 403 (nu mai depinde de browser)", r.status_code == 403)
        r = await c.post(f"/api/hosts/{hid}/run", json={"command": "reboot", "confirmed": False})
        check("/run: comanda de confirmat, fără confirmare → 409", r.status_code == 409)
        # atenţie: „host offline" întoarce TOT 409, deci distingem după mesaj, nu după cod
        r = await c.post(f"/api/hosts/{hid}/run", json={"command": "reboot", "confirmed": True})
        check("/run: cu confirmare explicită trece de guardrail (cade abia la host offline)",
              "guardrail" not in r.text, r.text[:80])
        r = await c.post(f"/api/hosts/{hid}/run", json={"command": "uptime"})
        check("/run: comandă inofensivă neatinsă de guardrail",
              "guardrail" not in r.text, r.text[:80])

        # 3.5.2: acţiunile din panouri trec prin ACELAŞI guardrail, pe comanda echivalentă din shell
        await db.execute("UPDATE app_settings SET value=? WHERE key='command_guard'",
                         json.dumps({"enabled": True, "rules": [
                             {"pattern": r"systemctl\s+stop", "action": "block"},
                             {"pattern": r"docker\s+restart", "action": "confirm"},
                             {"pattern": r"git\b.*\breset\b", "action": "confirm"}]}))
        r = await c.post(f"/api/hosts/{hid}/services/action", json={"unit": "nginx.service", "action": "stop"})
        check("services: Stop blocat de o regulă `systemctl stop` → 403",
              r.status_code == 403 and "guardrail" in r.text, r.text[:80])
        r = await c.post(f"/api/hosts/{hid}/services/action", json={"unit": "nginx.service", "action": "start"})
        check("services: Start nu e atins", "guardrail" not in r.text, r.text[:80])
        r = await c.post(f"/api/hosts/{hid}/docker/action", json={"container": "web1", "action": "restart"})
        check("docker: Restart cere confirmare → 409 guardConfirm",
              r.status_code == 409 and "guardrail" in r.text, r.text[:80])
        r = await c.post(f"/api/hosts/{hid}/docker/action",
                         json={"container": "web1", "action": "restart", "confirmed": True})
        check("docker: cu confirmed:true trece de guardrail", "guardrail" not in r.text, r.text[:80])
        r = await c.post(f"/api/hosts/{hid}/git", json={"args": ["reset", "--", "a.txt"], "cwd": "/srv/repo"})
        check("git: o subcomandă care scrie trece prin guardrail → 409",
              r.status_code == 409 and "guardrail" in r.text, r.text[:80])
        r = await c.post(f"/api/hosts/{hid}/git", json={"args": ["status"], "cwd": "/srv/repo"})
        check("git: citirile (status) nu sunt verificate", "guardrail" not in r.text, r.text[:80])

        # F-09, bariera de la SALVARE: regula patologică e refuzată cu 400 (fuzz cu acelaşi buget);
        # regulile implicite şi una polinomială (`.*.*=`) trec — bugetul nu respinge regex-uri reale.
        t0 = time.monotonic()
        r = await c.post("/api/settings/command-guard", json={"enabled": True, "rules": [
            {"pattern": r"^(a+)+$", "action": "block"}]})
        check("save: regulă cu backtracking catastrofal → 400 (%.2fs)" % (time.monotonic() - t0),
              r.status_code == 400 and "too slow" in r.text, f"{r.status_code} {r.text[:80]}")
        r = await c.post("/api/settings/command-guard", json={
            "enabled": True, "rules": cmdguard.COMMAND_GUARD_DEFAULT["rules"]
            + [{"pattern": r".*.*=.*", "action": "confirm"}]})
        check("save: regulile implicite + una polinomială trec (200)", r.status_code == 200, r.text[:80])
        r = await c.post("/api/settings/command-guard", json={"enabled": True, "rules": [
            {"pattern": "[nevalid(", "action": "block"}]})
        check("save: regex invalid → tot 400", r.status_code == 400)

    # ── alerte: host căzut / revenit, o singură dată per tranziţie ──
    sent = []
    orig_fire = email_alerts._fire
    email_alerts._fire = lambda subject, body, **k: sent.append(subject)
    # dedup-ul trăieşte acum în DB (hosts.offline_notified), nu în RAM: îl resetăm între cazuri
    await db.execute("UPDATE hosts SET offline_notified=0, alerts_muted=0 WHERE id=?", hid)
    try:
        await db.execute("UPDATE hosts SET last_heartbeat=? WHERE id=?",
                         time.time() - config.HEARTBEAT_STALE - 10, hid)
        await core.sweep_hosts_offline()
        await core.sweep_hosts_offline()          # a doua tură: nu re-alertează (offline_notified persistat)
        check("host tăcut → o singură alertă", sum("offline" in s for s in sent) == 1, str(sent))
        await db.execute("UPDATE hosts SET last_heartbeat=? WHERE id=?", time.time(), hid)
        await core.sweep_hosts_offline()
        await core.sweep_hosts_offline()
        check("host revenit → o singură alertă de revenire",
              sum("back online" in s for s in sent) == 1, str(sent))

        # ── toggle per-host: alertele oprite (alerts_muted) tac complet ──
        sent.clear()
        await db.execute("UPDATE hosts SET last_heartbeat=?, alerts_muted=1, offline_notified=0 WHERE id=?",
                         time.time() - config.HEARTBEAT_STALE - 10, hid)
        await core.sweep_hosts_offline()
        await core.sweep_hosts_offline()
        check("host offline cu alertele oprite → nicio alertă", sent == [], str(sent))
        await db.execute("UPDATE hosts SET alerts_muted=0, offline_notified=0 WHERE id=?", hid)

        sent.clear()
        await db.execute("UPDATE hosts SET last_heartbeat=0 WHERE id=?", hid)
        await core.sweep_hosts_offline()
        check("host care n-a raportat NICIODATĂ nu declanşează alertă (nu e o cădere)",
              sent == [], str(sent))

        # ── audit de securitate 2026-08: un marcaj de uninstall NU suprimă alerta ──
        # (un atacator cu shell l-ar posta şi apoi ar omorî agentul ca să tacă detecţia).
        # Alerta se declanşează ORICUM; doar textul se adaptează.
        sent.clear()
        await db.execute("UPDATE hosts SET offline_notified=0, alerts_muted=0 WHERE id=?", hid)
        gone = time.time() - config.HEARTBEAT_STALE - 10
        await db.execute("UPDATE hosts SET last_heartbeat=?, uninstalled_at=? WHERE id=?",
                         gone, gone, hid)
        await core.sweep_hosts_offline()
        check("host tăcut cu marcaj de uninstall: TOT alertează (fără tăcere cumpărabilă)",
              sum("offline" in s for s in sent) == 1, str(sent))
        check("…iar textul e cel adaptat pentru uninstall, nu incidentul obişnuit",
              any("uninstall report" in s for s in sent), str(sent))
        await db.execute("UPDATE hosts SET uninstalled_at=NULL WHERE id=?", hid)
    finally:
        email_alerts._fire = orig_fire

    # ── webhook: independent de SMTP, payload compatibil Slack/Discord ──
    cfg = await email_alerts.load_config()
    check("webhook citit din config (gol implicit)", "webhook" in cfg)
    posted = {}
    orig_post = email_alerts._post_webhook
    email_alerts._post_webhook = lambda url, s, b: posted.update(url=url, subject=s, body=b)
    try:
        await db.execute("INSERT INTO app_settings(key, value) VALUES('alert_webhook', ?)",
                         "https://hooks.example.com/x")
        cfg = await email_alerts.load_config()
        check("webhook din DB are prioritate", cfg["webhook"] == "https://hooks.example.com/x")
        email_alerts._fire("Test", "corp")
        await asyncio.sleep(0.05)
        check("alerta pleacă pe webhook chiar fără SMTP configurat",
              posted.get("subject") == "Test", str(posted))
    finally:
        email_alerts._post_webhook = orig_post

    # ── starea livrării (UX §7): ultimul email trimis / eşuat e PERSISTAT, nu doar logat ──
    for k, v in (("smtp_host", "smtp.example.com"), ("smtp_to", "ops@example.com"),
                 ("smtp_from", "wt@example.com")):
        await db.execute("INSERT INTO app_settings(key, value) VALUES(?, ?) "
                         "ON CONFLICT(key) DO UPDATE SET value=excluded.value", k, v)
    orig_send = email_alerts._send_blocking

    def _refused(cfg, subject, body):
        raise ConnectionRefusedError("connection refused")
    email_alerts._send_blocking = _refused
    try:
        email_alerts._fire("Alertă care pică", "corp")
        await asyncio.sleep(0.1)
        st = await email_alerts.alert_status()
        f = st["alert_email_last_failed"]
        check("email eşuat → alert_email_last_sent gol, last_failed cu subiect + eroare",
              st["alert_email_last_sent"] is None and f and f["subject"] == "Alertă care pică"
              and "refused" in f["error"], str(st))
        email_alerts._send_blocking = lambda cfg, subject, body: None
        email_alerts._fire("Alertă care merge", "corp")
        await asyncio.sleep(0.1)
        st = await email_alerts.alert_status()
        s_ = st["alert_email_last_sent"]
        check("email trimis → alert_email_last_sent cu subiect + ts, eşecul vechi rămâne istoric",
              s_ and s_["subject"] == "Alertă care merge" and s_["ts"] > f["ts"]
              and st["alert_email_last_failed"]["ts"] == f["ts"], str(st))
    finally:
        email_alerts._send_blocking = orig_send

    # ── 3.5.2: SMTPS pe 465, test de webhook, alertă la schimbarea parolei ──
    import smtplib
    used = []

    class _Fake:
        def __init__(self, kind):
            self.kind = kind
        def __call__(self, host, port, timeout=None, context=None):
            used.append((self.kind, port, context is not None))
            return self
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
        def starttls(self, context=None):
            used.append(("starttls",))
        def login(self, u, p):
            pass
        def send_message(self, m):
            pass
    # local L5: trimiterea trece prin clasele cu poarta netnames (subclase SMTP / SMTP_SSL)
    # (smtplib = doar pentru verificarea „fără fix", codul de dinainte de L5)
    smtp_mod, names = ((email_alerts, ("_CheckedSMTP", "_CheckedSMTPS")) if hasattr(email_alerts, "_CheckedSMTP")
                       else (smtplib, ("SMTP", "SMTP_SSL")))
    orig_smtp, orig_ssl = getattr(smtp_mod, names[0]), getattr(smtp_mod, names[1])
    setattr(smtp_mod, names[0], _Fake("plain"))
    setattr(smtp_mod, names[1], _Fake("ssl"))
    try:
        base = {"host": "mx", "user": "", "password": "", "from": "a@b", "to": "c@d", "starttls": True}
        email_alerts._send_blocking(dict(base, port=465), "s", "b")
        check("port 465 → SMTP_SSL cu context verificat, fără STARTTLS",
              used == [("ssl", 465, True)], str(used))
        used.clear()
        email_alerts._send_blocking(dict(base, port=587), "s", "b")
        check("port 587 → SMTP + STARTTLS (neschimbat)", used == [("plain", 587, False), ("starttls",)], str(used))
    finally:
        setattr(smtp_mod, names[0], orig_smtp)
        setattr(smtp_mod, names[1], orig_ssl)

    # ── verificare finală 3.9.1, local L5: webhook-ul şi SMTP-ul trec prin clasificatorul comun ──
    import socket as _socket
    real_gai, real_cc = _socket.getaddrinfo, _socket.create_connection
    dialed = []

    def _gai(host, port, *a, **k):
        if host in ("hooks.evil.example", "mail.evil.example"):
            return [(_socket.AF_INET, _socket.SOCK_STREAM, 6, "", ("169.254.169.254", port or 80))]
        return real_gai(host, port, *a, **k)

    def _cc(addr, *a, **k):
        dialed.append(addr)
        raise OSError("test: no network")
    _socket.getaddrinfo, _socket.create_connection = _gai, _cc
    try:
        try:
            email_alerts._post_webhook("http://hooks.evil.example/x", "s", "b")
            refused = False
        except OSError as e:
            refused = "refused" in str(e)
        check("L5: webhook al cărui nume se rezolvă la metadate → refuzat la trimitere, fără conexiune",
              refused and dialed == [], (refused, dialed))
        try:
            email_alerts._send_blocking({"host": "mail.evil.example", "port": 25, "user": "", "password": "",
                                         "from": "a@b", "to": "c@d", "starttls": False}, "s", "b")
            refused = False
        except OSError as e:
            refused = "refused" in str(e)
        check("L5: server SMTP al cărui nume se rezolvă la metadate → refuzat la trimitere, fără conexiune",
              refused and dialed == [], (refused, dialed))
    finally:
        _socket.getaddrinfo, _socket.create_connection = real_gai, real_cc

    # ── review final 3.9.1, L-A: un redirect spre ftp:// nu ocoleşte poarta (FTPHandler implicit) ──
    import http.server as _hs
    import threading as _th

    class _Redir(_hs.BaseHTTPRequestHandler):
        def do_POST(self):
            self.send_response(302)
            self.send_header("Location", "ftp://169.254.169.254/x")
            self.end_headers()

        def log_message(self, *a):
            pass
    srv = _hs.HTTPServer(("127.0.0.1", 0), _Redir)
    _th.Thread(target=srv.handle_request, daemon=True).start()
    ftp_dials = []
    real_cc2 = _socket.create_connection

    def _cc2(addr, *a, **k):
        if addr[1] == 21 or str(addr[0]).startswith("169.254."):
            ftp_dials.append(addr)
            raise OSError("test: blocked dial")
        return real_cc2(addr, *a, **k)
    _socket.create_connection = _cc2
    try:
        try:
            email_alerts._post_webhook(f"http://127.0.0.1:{srv.server_port}/hook", "s", "b")
            followed = True
        except Exception:      # noqa: BLE001 — orice eroare e bună, cât timp nu s-a deschis socketul FTP
            followed = False
        check("L-A: webhook redirecţionat spre ftp:// → refuzat, niciun socket spre ftp / metadate",
              ftp_dials == [] and not followed, (ftp_dials, followed))
    finally:
        _socket.create_connection = real_cc2
        srv.server_close()

    posted = []
    orig_post = email_alerts._post_webhook
    email_alerts._post_webhook = lambda url, subject, body: posted.append(url)
    sec_events = []
    orig_sec = email_alerts.notify_security_change
    email_alerts.notify_security_change = lambda what, ip, email, **k: sec_events.append(what)
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://t", headers=_ORIGIN) as c:
            r = await c.post("/api/login", json={"email": "a@b.co", "password": "parolabuna1"})
            await db.execute("DELETE FROM app_settings WHERE key='alert_webhook'")
            r = await c.post("/api/settings/webhook/test")
            check("test webhook fără URL → 400 cu cod", r.status_code == 400
                  and r.headers.get("x-webterm-error") == "settings.webhookSendFailed", r.text[:80])
            smtp = {"host": "first.example", "password": "test-secret", "current_password": "parolabuna1"}
            first = await c.post("/api/settings/smtp", json=smtp)
            smtp.update(host="second.example", password="")
            moved = await c.post("/api/settings/smtp", json=smtp)
            saved = await email_alerts.load_config()
            check("SMTP retains the original relay and password on a rejected move",
                  first.status_code == 200 and moved.status_code == 400
                  and saved["host"] == "first.example" and saved["password"] == "test-secret")
            # local L5: la salvare, acelaşi clasificator ca hosturile (forme ascunse / necanonice incluse)
            for wh in ("http://0xa9fea9fe/x", "http://[::ffff:a9fe:a9fe]/x", "http://100.100.100.200/x"):
                r = await c.post("/api/settings/smtp", json={"webhook": wh, "current_password": "parolabuna1"})
                check("L5: webhook %s → 400 settings.webhookBlocked" % wh,
                      r.status_code == 400 and r.headers.get("x-webterm-error") == "settings.webhookBlocked",
                      r.text[:100])
            for sh in ("0xa9fea9fe", "fe80::1", "100.100.100.200"):
                r = await c.post("/api/settings/smtp", json={"host": sh, "current_password": "parolabuna1"})
                check("L5: SMTP %s → 400 settings.smtpBlocked" % sh,
                      r.status_code == 400 and r.headers.get("x-webterm-error") == "settings.smtpBlocked",
                      r.text[:100])
            await db.set_setting("alert_webhook", "https://hooks.example/x")
            # o alertă trimisă în fundal de un pas anterior (alt URL) poate ateriza în `posted` oricând:
            # verificăm doar POST-ul testului (CI main 3.9.1 a picat pe ordinea asta, nu pe cod)
            posted.clear()
            r = await c.post("/api/settings/webhook/test")
            check("test webhook cu URL → 200 şi POST pe URL", r.status_code == 200
                  and posted.count("https://hooks.example/x") == 1, f"{r.status_code} {posted}")
            # fără SMTP poarta de cod-pe-email nu se aplică (altfel ar cere un cod de la un dispozitiv nou)
            await db.execute("DELETE FROM app_settings WHERE key IN ('smtp_host','smtp_to','smtp_from')")
            config.SMTP_HOST = ""
            r = await c.post("/api/account", json={"current_password": "parolabuna1",
                                                   "new_password": "parolanoua22"})
            check("schimbarea parolei trimite alertă de securitate",
                  r.status_code == 200 and any("password" in w for w in sec_events),
                  f"{r.status_code} {r.text[:80]} {sec_events}")
    finally:
        email_alerts._post_webhook = orig_post
        email_alerts.notify_security_change = orig_sec

    await db.close()
    print(f"\n{ok}/{total} passed")
    return ok == total


if __name__ == "__main__":
    sys.exit(0 if asyncio.run(main()) else 1)
