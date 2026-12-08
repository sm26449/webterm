"""Comanda de instalare a agentului — inclusiv varianta cu user dedicat.

Textul ăsta ajunge lipit într-un shell, adesea ca root, pe o maşină de producţie. Deci nu e
„doar UI": forma lui e o suprafaţă. Testele de aici fixează ce trebuie să conţină (linger,
token-ul corect, -k doar în insecure) şi, mai important, ce NU trebuie — să nu se strecoare
vreodată un `rm`, un `chmod 777` sau un pipe către root.
"""
import asyncio
import os
import sys
import tempfile

os.environ["WEBTERM_DATA_DIR"] = tempfile.mkdtemp()
os.environ["WEBTERM_SETUP_TOKEN"] = "test-setup"
# http, nu https: cu PUBLIC_URL https cookie-ul de sesiune e Secure şi httpx nu-l
# trimite pe http://t → tot API-ul răspunde 401 şi testul pare că e despre altceva
os.environ["WEBTERM_PUBLIC_URL"] = "http://localhost:8000"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "gateway"))

import httpx  # noqa: E402
from app import api, config, db, security, hostmodel  # noqa: E402

# Middleware-ul `csrf_guard` cere `Origin` pe metodele care schimbă ceva şi refuză
# lipsa lui (ca `_origin_ok` pentru WebSocket). Testele imită un BROWSER, deci trimit
# antetul; fără el ar testa o cale pe care niciun browser n-o produce.
_ORIGIN = {"origin": os.environ["WEBTERM_PUBLIC_URL"]}
from app.main import app  # noqa: E402

ok = 0
total = 0
PW = "parolabuna1"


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

    plain = hostmodel.install_command("TOK123")
    ded = hostmodel.install_command_dedicated("TOK123")

    check("varianta simplă e un one-liner care se termină în | sh)", plain.endswith("| sh)"))
    # comanda trebuie să meargă şi pe imagini minimale fără curl: scriptul adus are deja
    # fallback curl→wget, dar comanda care îl aduce nu avea şi murea cu „curl: not found"
    check("are fallback pe wget (imagini fără curl)",
          "command -v curl" in plain and "wget " in plain, plain)
    check("conţine tokenul de enroll", "/install/TOK123.sh" in plain and "/install/TOK123.sh" in ded)
    check("foloseşte URL-ul public configurat", config.PUBLIC_URL in plain)
    check("fără -k pe gateway cu CA publică", " -fsS " in plain and "-fsSk" not in plain)

    # ── parola de înrolare călătoreşte ca HEADER, nu în URL (un URL scurs în log nu o conţine) ──
    with_pw = hostmodel.install_command("TOK123", "s3cret")
    check("parola merge ca header pe curl", '-H "X-Enroll-Pass: s3cret"' in with_pw, with_pw)
    check("parola merge ca header şi pe wget", '--header="X-Enroll-Pass: s3cret"' in with_pw, with_pw)
    check("parola NU apare în URL (doar în header)",
          "X-Enroll-Pass: s3cret" in with_pw and "s3cret" not in with_pw.replace('X-Enroll-Pass: s3cret', ''),
          with_pw)
    check("fără parolă → niciun header (comportament clasic)", "X-Enroll-Pass" not in plain)

    # ── varianta cu user dedicat ──
    check("creează userul dedicat", f"useradd -m -s /bin/bash {hostmodel.AGENT_USER}" in ded)
    check("useradd tolerează userul existent (comanda se poate relua)", "|| true" in ded)
    check("activează linger — altfel serviciul moare la logout",
          f"loginctl enable-linger {hostmodel.AGENT_USER}" in ded)
    check("rulează instalarea CA userul dedicat", f"sudo -u {hostmodel.AGENT_USER} -H " in ded and "sudo -i" not in ded)
    check("linger vine ÎNAINTE de instalare",
          ded.index("enable-linger") < ded.index("sudo -u"), ded)
    check("instalarea propriu-zisă e aceeaşi comandă", plain in ded)
    check("nu rulează instalarea ca root", "sudo sh -c 'curl" not in ded and "| sudo sh" not in ded)

    # ── ce nu are voie să apară niciodată în text care se lipeşte într-un shell ──
    for bad in ("rm -rf", "chmod 777", "curl | sudo", "&&rm", "> /etc/", "dd if="):
        check(f"nu conţine „{bad}”", bad not in ded and bad not in plain)
    # „curl" apare de două ori: o dată în `command -v curl`, o dată ca descărcare.
    # Ce contează e să existe UN SINGUR fetch pe fiecare ramură.
    check("o singură descărcare efectivă pe fiecare ramură",
          ded.count("curl -fsS") == 1 and ded.count("wget -qO-") == 1 and ded.count("python3 -c") == 1, ded)
    check("adresa apare o singură dată (toate ramurile o iau din $U)", ded.count("/install/TOK123.sh") == 1, ded)
    check("fără apostrofuri: varianta dedicată îl pune între apostrofuri", "'" not in plain and "'" not in with_pw)
    check("fără newline (rămâne un one-liner de copiat)", "\n" not in ded and "\n" not in plain)

    # ── comanda RULATĂ: aduce scriptul cu ce există pe host şi spune ce lipseşte ──
    # Pe un Debian 13 minimal (nici curl, nici wget) forma veche nu aducea nimic şi ieşea cu 0.
    import http.server, shutil, subprocess, threading
    seen = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.headers.get("X-Enroll-Pass"))
            ok_path = self.path.startswith("/install/GOOD")
            self.send_response(200 if ok_path else 404)
            self.end_headers()
            if ok_path:
                self.wfile.write(b"echo RAN-OK\n")

        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    old_url = config.PUBLIC_URL
    config.PUBLIC_URL = "http://127.0.0.1:%d" % srv.server_address[1]

    def run_with(tools, cmd):
        bindir = tempfile.mkdtemp()
        for tool in ("sh",) + tools:
            os.symlink(shutil.which(tool), os.path.join(bindir, tool))
        p = subprocess.run([os.path.join(bindir, "sh"), "-c", cmd], env={"PATH": bindir, "HOME": bindir},
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        return p.returncode, (p.stdout + p.stderr).decode()
    try:
        good = hostmodel.install_command("GOOD", "s3cret")
        for tools in (("python3",), ("wget",), ("curl",)):
            if not all(shutil.which(x) for x in tools):
                continue
            seen.clear()
            code, text = run_with(tools, good)
            check("doar %s pe host: scriptul e adus şi rulat, cu parola ca header" % tools[0],
                  code == 0 and "RAN-OK" in text and seen == ["s3cret"], (code, text[-200:], seen))
        code, text = run_with((), good)
        check("nici curl, nici wget, nici python3: eroare clară şi cod nenul, nu un succes gol",
              code == 1 and "none of curl, wget or python3" in text and "RAN-OK" not in text, (code, text[-200:]))
        code, text = run_with(("python3",), hostmodel.install_command("MISSING"))
        check("descărcare eşuată: eroare clară şi cod nenul",
              code == 1 and "could not be downloaded" in text, (code, text[-300:]))
        code, text = run_with(("python3",), "sh -c '%s'" % good)
        check("merge şi pusă între apostrofuri, ca în varianta cu user dedicat",
              code == 0 and "RAN-OK" in text, (code, text[-200:]))
    finally:
        config.PUBLIC_URL = old_url
        srv.shutdown()

    # ── insecure: -k şi în varianta dedicată ──
    config.AGENT_INSECURE = True
    try:
        check("insecure → -k în ambele variante",
              "-fsSk" in hostmodel.install_command("T") and "-fsSk" in hostmodel.install_command_dedicated("T"))
    finally:
        config.AGENT_INSECURE = False

    # ── token de grup: ACELAŞI one-liner (acelaşi constructor), doar calea /install/group/ ──
    # Era o copie separată în api.py; fallback-ul pe wget fusese reparat într-una singură o vreme.
    grp = hostmodel.install_command("GTOK", "s3cret", group=True)
    check("grup: calea /install/group/<token>.sh", "/install/group/GTOK.sh" in grp and "/install/GTOK.sh" not in grp, grp)
    check("grup: identic cu cel per-host în afară de cale",
          grp == with_pw.replace("/install/TOK123.sh", "/install/group/GTOK.sh"), grp)
    urls = [w for w in grp.split() if "/install/" in w]
    check("grup: parola tot ca header, în niciun URL", len(urls) == 1 and not any("s3cret" in u for u in urls), grp)

    # ── API: ambele variante ajung la UI, pe crearea de host şi pe re-enroll ──
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t", headers=_ORIGIN) as c:
        await c.post("/api/setup", json={"email": "a@b.co", "password": PW,
                                         "setup_token": "test-setup"})
        h = (await c.post("/api/hosts", json={"name": "nou"})).json()
        check("crearea hostului întoarce ambele variante",
              "/install/" in h.get("install_command", "")
              and h.get("install_command", "").endswith("| sh)")
              and h.get("install_command_dedicated", "").startswith("sudo useradd"),
              str(h.get("install_command_dedicated"))[:60])
        r = (await c.post(f"/api/hosts/{h['id']}/enroll")).json()
        check("re-enroll (reinstalare) le întoarce pe amândouă",
              "install_command" in r and "install_command_dedicated" in r, str(r.keys()))
        check("re-enroll schimbă tokenul în AMBELE variante",
              r["install_command"] != h["install_command"]
              and r["install_command_dedicated"] != h["install_command_dedicated"])

        # ── instalarea prin SSH: installerul care iese cu cod nenul opreşte imediat, cu textul lui ──
        from unittest.mock import patch
        from app import conntypes, core, errors, hosts_api, stepup

        class _Res:
            exit_status, stdout = 1, ""
            stderr = "ERROR: this server has none of curl, wget or python3, so the installer cannot be downloaded."

        class _Conn:
            async def run(self, cmd, check=False):
                return _Res()
        src = object.__new__(core.SshSource)
        src._conn = _Conn()
        await db.execute("UPDATE hosts SET connection_type=? WHERE id=?", conntypes.SSH, h["id"])

        async def _noop(*a, **k):
            return None
        started = __import__("time").time()
        raised = None
        with patch.object(hostmodel, "connect_direct", _noop), patch.object(stepup, "require_host_stepup", _noop), \
                patch.dict(core.sources, {h["id"]: src}):
            try:
                await hosts_api.provision_agent(h["id"], None, {"id": 1, "email": "a@b.co"})
            except errors.ApiError as e:
                raised = e
        check("SSH: installer eşuat → 502 imediat, cu mesajul installerului (nu 40 s de aşteptare)",
              raised is not None and raised.status_code == 502 and raised.code == "provision.installFailed"
              and "none of curl, wget or python3" in str(raised.detail) and __import__("time").time() - started < 5,
              repr(raised))
        await db.execute("UPDATE hosts SET connection_type=NULL WHERE id=?", h["id"])

        # ── TTL configurabil + parolă opţională pe link ──────────────────────
        import re as _re

        def _tok(cmd):     # extrage tokenul din .../install/<TOKEN>.sh
            return _re.search(r"/install/([A-Za-z0-9_-]+)\.sh", cmd).group(1)

        # TTL: link valid 15 min → enroll_expires ≈ acum + 900s
        import time as _t
        hh = (await c.post("/api/hosts", json={"name": "ttl", "enroll_ttl": 900})).json()
        check("TTL configurabil respectat (≈15 min)",
              880 < hh["enroll_expires"] - _t.time() < 920, str(hh.get("enroll_expires")))

        # Parola: host cu parolă de instalare → GET-ul cere headerul corect
        hp = (await c.post("/api/hosts", json={"name": "cuparola",
                                               "enroll_password": "instalare123"})).json()
        check("comanda de instalare conţine headerul de parolă",
              'X-Enroll-Pass: instalare123' in hp["install_command"])
        tok = _tok(hp["install_command"])
        # fără header → 403 (URL-ul singur nu ajunge)
        r1 = await c.get(f"/install/{tok}.sh")
        check("install fără parolă → 403", r1.status_code == 403, str(r1.status_code))
        # parolă greşită → 403, dar NU consumă tokenul
        r2 = await c.get(f"/install/{tok}.sh", headers={"X-Enroll-Pass": "gresit"})
        check("install cu parolă greşită → 403", r2.status_code == 403, str(r2.status_code))
        # parola corectă → 200 + scriptul; tokenul se consumă (single-use)
        r3 = await c.get(f"/install/{tok}.sh", headers={"X-Enroll-Pass": "instalare123"})
        check("install cu parola corectă → 200 + script",
              r3.status_code == 200 and "ptyd" in r3.text.lower(), str(r3.status_code))
        # ── scriptul adus: fără curl şi wget descarcă agentul cu python3 ──
        text3 = r3.text
        a3 = text3.index("if command -v curl >/dev/null 2>&1; then\n  CURL=")
        pick = text3[a3:text3.index("\nfi\n", a3) + 4]
        srv2 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv2.serve_forever, daemon=True).start()
        outdir = tempfile.mkdtemp()
        try:
            snippet = ("INSECURE=false\n" + pick + '$CURL "http://127.0.0.1:%d/install/GOOD" $FETCH_OUT "%s/got"\n'
                       % (srv2.server_address[1], outdir))
            code, text = run_with(("python3",), snippet)
            got = open(os.path.join(outdir, "got")).read() if os.path.exists(os.path.join(outdir, "got")) else ""
            check("scriptul de instalare aduce fişierele cu python3 când lipsesc curl şi wget",
                  code == 0 and got == "echo RAN-OK\n", (code, text[-300:], got))
            code, text = run_with((), "INSECURE=false\n" + pick)
            check("scriptul spune ce lipseşte când nu există niciun mijloc de descărcare",
                  code == 1 and "none of curl, wget or python3" in text, (code, text[-200:]))
        finally:
            srv2.shutdown()
        r4 = await c.get(f"/install/{tok}.sh", headers={"X-Enroll-Pass": "instalare123"})
        check("tokenul e single-use (a 2-a oară → 404)", r4.status_code == 404, str(r4.status_code))

        # host FĂRĂ parolă → GET-ul merge fără header (regresie: fluxul clasic)
        hn = (await c.post("/api/hosts", json={"name": "faraparola"})).json()
        tokn = _tok(hn["install_command"])
        rn = await c.get(f"/install/{tokn}.sh")
        check("host fără parolă → install merge fără header", rn.status_code == 200, str(rn.status_code))

        # ── unit-ul systemd generat (audit 2026-10-04, HIGH #2) ──────────────────
        # Serverul tmux e pornit de un copil al agentului → trăieşte în cgroup-ul unităţii. Fără
        # KillMode=process, orice restart/crash/watchdog al agentului omora TOATE sesiunile —
        # exact invariantul pe care tmux-ul îl garantează (docs/design/ARCHITECTURE.md).
        script = rn.text
        svc = script[script.index("[Service]"):script.index("[Install]")]
        check("unit-ul systemd are KillMode=process (tmux supravieţuieşte agentului)",
              "\nKillMode=process\n" in svc, svc)
        check("KillMode e în [Service], lângă Restart (nu într-un comentariu)",
              "Restart=always" in svc and svc.index("Restart=always") < svc.index("KillMode=process"))
        check("instalarea rescrie unit-ul necondiţionat (re-run vindecă hosturile vechi)",
              'cat > "$UNITF" 2>/dev/null <<UNIT' in script
              and script.index('cat > "$UNITF" 2>/dev/null <<UNIT') < script.index("systemctl --user daemon-reload"))

        # ── întărire OPŢIONALĂ: WEBTERM_AGENT_HARDENED=1 → NoNewPrivileges (v56) ──
        # NoNewPrivileges blochează escaladarea prin setuid, deci `sudo` moare în sesiuni
        # (OS-upgrade + docker-sudo pică) → NU e implicit. În loc să re-implementăm logica,
        # rulăm CHIAR fragmentul de shell care scrie unit-ul, cu şi fără env var, şi inspectăm
        # unit-ul generat — exact ce ajunge pe host.
        import subprocess
        frag_start = script.index('UNITF="$HOME/.config/systemd/user/webterm-agent.service"')
        frag_end = script.index("\nUNIT\n", frag_start) + len("\nUNIT\n")
        # fragmentul e interiorul unei funcţii şi se termină în mijlocul `if ! cat … <<UNIT`
        fragment = "f() {\n" + script[frag_start:frag_end] + "then return 0; fi\n}\nf\n"

        def _gen_unit(hardened, old_unit=None):
            d = tempfile.mkdtemp()
            if old_unit is not None:
                os.makedirs(os.path.join(d, ".config/systemd/user"))
                with open(os.path.join(d, ".config/systemd/user/webterm-agent.service"), "w") as f:
                    f.write(old_unit)
            wrapper = "set -eu\nPY=/opt/py\nAGENT=/opt/ptyd.py\n" + fragment
            env = dict(os.environ, HOME=d)
            if hardened:
                env["WEBTERM_AGENT_HARDENED"] = "1"
            else:
                env.pop("WEBTERM_AGENT_HARDENED", None)
            subprocess.run(["sh", "-c", wrapper], env=env, check=True)
            with open(os.path.join(d, ".config/systemd/user/webterm-agent.service")) as f:
                return f.read()

        default_unit = _gen_unit(False)
        hardened_unit = _gen_unit(True)
        check("unit implicit: FĂRĂ NoNewPrivileges (sudo rămâne funcţional în sesiuni)",
              "NoNewPrivileges" not in default_unit, default_unit)
        check("unit implicit: tot are KillMode=process (fără regresie)",
              "KillMode=process" in default_unit)
        check("unit întărit (WEBTERM_AGENT_HARDENED=1): are NoNewPrivileges=true",
              "\nNoNewPrivileges=true\n" in hardened_unit, hardened_unit)
        check("unit întărit: NoNewPrivileges în [Service], între WatchdogSec şi [Install]",
              "[Service]" in hardened_unit
              and hardened_unit.index("WatchdogSec") < hardened_unit.index("NoNewPrivileges")
              < hardened_unit.index("[Install]"))
        check("reinstalare fără variabilă: întărirea deja scrisă în unit se PĂSTREAZĂ (review 3.10.2)",
              "\nNoNewPrivileges=true\n" in _gen_unit(False, old_unit=hardened_unit)
              and "NoNewPrivileges" not in _gen_unit(False, old_unit=default_unit))
        check("scriptul oferă opt-in-ul prin env (nu-l forţează)",
              "WEBTERM_AGENT_HARDENED" in script)

        # ── pornirea la boot: systemd doar cu linger, altfel cron (Debian 13, 2026-12-07) ──
        # Fără linger, `systemd --user` porneşte agentul abia la primul login al userului: după un
        # reboot hostul rămânea offline. Rulăm CHIAR blocul de supraveghere din script, cu unelte
        # false (systemctl, loginctl, sudo, crontab) a căror stare o controlăm prin fişiere.
        check("unit-ul nu mai conţine apostrofuri inverse (heredoc necitat: shell-ul le EXECUTA la instalare)",
              "`" not in script[script.index('cat > "$UNITF" 2>/dev/null <<UNIT'):script.index("\nUNIT\n")])
        sup_block = script[script.index("# Supervision: restart on kill AND on reboot."):
                           script.index('\n# Sub systemd agentul scrie în jurnal')]
        FAKES = {
            "id": '[ -e "$STATE/id_fails" ] && exit 1; echo wtfake\n',
            "systemctl": 'echo "systemctl $*" >> "$STATE/log"\n'
                         'case "$*" in *show-environment*) [ -e "$STATE/sysd" ];;\n'
                         '  *daemon-reload*) [ ! -e "$STATE/reload_fails" ];;\n'
                         '  *is-active*) [ ! -e "$STATE/cron_down" ];;\n'
                         '  *"enable --now"*) [ ! -e "$STATE/enable_fails" ];; *) exit 0;; esac\n',
            "pgrep": '[ ! -e "$STATE/cron_down" ]\n',
            "loginctl": 'case "$*" in\n'
                        '  show-user*) [ -e "$STATE/linger" ] && echo Linger=yes || echo Linger=no ;;\n'
                        '  *enable-linger*) [ -e "$STATE/linger_allowed" ] && touch "$STATE/linger" || exit 1 ;;\n'
                        'esac\n',
            "sudo": 'echo "sudo $*" >> "$STATE/log"\n[ -e "$STATE/sudo_ok" ] && touch "$STATE/linger" || exit 1\n',
            "crontab": 'if [ "$1" = "-l" ]; then\n'
                       '  [ -e "$STATE/cron_unreadable" ] && { echo "crontab: permission denied" >&2; exit 1; }\n'
                       '  [ -e "$STATE/crontab" ] && { cat "$STATE/crontab"; exit 0; }\n'
                       '  [ -e "$STATE/busybox" ] && { echo "crontab: can\'t open \'wtfake\': No such file or directory" >&2; exit 1; }\n'
                       '  echo "no crontab for wtfake" >&2; exit 1\n'
                       'else [ -e "$STATE/cron_ro" ] && exit 1; cat > "$STATE/crontab"; fi\n',
            "fakepy": 'echo "agent $2" >> "$STATE/log"\n',
        }

        def run_sup(state, tools, shell="sh", crontab0=None, twice=False):
            """state = fişiere-steag (sysd, linger, linger_allowed, sudo_ok, cron_ro, cron_unreadable,
            enable_fails, id_fails); tools = uneltele false prezente; crontab0 = crontab-ul de dinainte."""
            bindir, st = tempfile.mkdtemp(), tempfile.mkdtemp()
            for real in ("grep", "mkdir", "cat", "touch", "rm"):
                os.symlink(shutil.which(real), os.path.join(bindir, real))
            os.symlink(shutil.which(shell), os.path.join(bindir, "sh"))
            if crontab0 is not None:
                with open(os.path.join(st, "crontab"), "w") as f:
                    f.write(crontab0)
            for name in tuple(tools) + ("id", "fakepy"):
                fp = os.path.join(bindir, name)
                with open(fp, "w") as f:
                    f.write("#!%s\n%s" % (os.path.join(bindir, "sh"), FAKES[name]))
                os.chmod(fp, 0o755)
            for flag in state:
                open(os.path.join(st, flag), "w").close()
            if "config_is_file" in state:            # ~/.config nu e un director: mkdir -p eşuează
                open(os.path.join(st, ".config"), "w").close()
            # calea REALĂ a agentului ($HOME/.webterm/ptyd.py), ca liniile scrise de installer să fie
            # chiar cele pe care filtrul le recunoaşte; scriptul intră pe STDIN, ca la instalare
            wrapper = ('set -eu\nPY="%s/fakepy"\nAGENT="$HOME/.webterm/ptyd.py"\n' % bindir) + sup_block + '\necho "R sup=$SUP boot=$BOOT"\n'
            for _ in range(2 if twice else 1):
                pr = subprocess.run([os.path.join(bindir, "sh")], input=wrapper.encode(),
                                    env={"PATH": bindir, "HOME": st, "STATE": st},
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
            log = open(os.path.join(st, "log")).read() if os.path.exists(os.path.join(st, "log")) else ""
            cron = open(os.path.join(st, "crontab")).read() if os.path.exists(os.path.join(st, "crontab")) else ""
            return pr.returncode, pr.stdout.decode(), log, cron

        ALL = ("systemctl", "loginctl", "sudo", "crontab")
        code, text, log, cron = run_sup(("sysd", "linger"), ALL)
        check("boot: linger deja pornit → systemd, fără cron",
              code == 0 and "R sup=systemd boot=ok" in text and not cron and "enable --now" in log, (code, text[-300:], log))
        code, text, log, cron = run_sup(("sysd", "linger_allowed"), ALL)
        check("boot: linger pornit de installer (loginctl) → systemd, fără sudo",
              "R sup=systemd boot=ok" in text and "sudo" not in log and not cron, (text[-300:], log))
        code, text, log, cron = run_sup(("sysd", "sudo_ok"), ALL)
        check("boot: loginctl refuzat, sudo fără parolă merge → systemd",
              "R sup=systemd boot=ok" in text and "sudo -n loginctl --no-ask-password enable-linger wtfake" in log and not cron, (text[-300:], log))
        code, text, log, cron = run_sup(("sysd",), ALL)
        check("boot: fără linger şi fără root → cron (@reboot + watchdog), unit-ul vechi dezactivat, agentul pornit O dată",
              code == 0 and "R sup=cron boot=ok" in text and "@reboot" in cron and "webterm-watchdog" in cron
              and "disable --now webterm-agent.service" in log and "enable --now" not in log
              and log.count("agent start") == 1 and "uses cron, not systemd" in text, (code, text[-400:], log, cron))
        code, text, log, cron = run_sup(("sysd",), ("systemctl", "loginctl"))
        check("boot: fără linger şi fără crontab → systemd, cu avertismentul şi comanda exactă",
              "R sup=systemd boot=login" in text and "loginctl enable-linger wtfake" in text and "enable --now" in log,
              (text[-400:], log))
        code, text, log, cron = run_sup(("sysd", "cron_ro"), ALL)
        check("boot: crontab nu se poate scrie → systemd fără linger; agentul NU e pornit de două ori",
              "R sup=systemd boot=login" in text and "agent start" not in log and "enable --now" in log, (text[-400:], log))
        code, text, log, cron = run_sup((), ())
        check("boot: nici systemd, nici crontab → manual, cu avertisment, agentul pornit o dată",
              code == 0 and "R sup= boot=manual" in text and "will NOT restart by itself" in text
              and log.count("agent start") == 1, (code, text[-300:], log))
        code, text, log, cron = run_sup((), ("crontab",))
        check("boot: fără systemd, cu crontab → cron (ca înainte)",
              "R sup=cron boot=ok" in text and "@reboot" in cron and "systemctl" not in log, (text[-300:], log))
        # ── cazurile din revizuirea independentă (3.10.2) ──
        mine = "0 3 * * * /usr/local/bin/backup.sh\n\n# comentariul meu\n"
        old_ours = "@reboot '/old/py' '/home/x/.webterm/ptyd.py' start # webterm\n* * * * * '/old/py' '/home/x/.webterm/ptyd.py' start # webterm-watchdog\n"
        code, text, log, cron = run_sup(("sysd",), ALL, crontab0=mine + old_ours)
        check("cron: liniile omului rămân (şi cea goală), ale noastre vechi nu se dublează",
              "R sup=cron boot=ok" in text and cron.startswith(mine) and cron.count("# webterm\n") == 1
              and cron.count("webterm-watchdog") == 1 and "/old/py" not in cron, (text[-200:], cron))
        code, text, log, cron = run_sup(("sysd", "cron_unreadable"), ALL, crontab0=mine)
        check("cron: crontab care NU se poate citi rămâne neatins (nu devine doar liniile noastre) → systemd",
              cron == mine and "R sup=systemd boot=login" in text and "left untouched" in text
              and "agent start" not in log, (text[-300:], cron, log))
        code, text, log, cron = run_sup(("sysd", "linger"), ALL, crontab0=mine + old_ours)
        check("systemd câştigă: liniile noastre de cron dispar, ale omului rămân",
              "R sup=systemd boot=ok" in text and cron == mine, (text[-200:], cron))
        code, text, log, cron = run_sup(("sysd", "linger", "enable_fails"), ALL)
        check("linger pornit, dar `enable --now` refuzat → cron, agentul pornit o dată",
              "R sup=cron boot=ok" in text and "@reboot" in cron and log.count("agent start") == 1, (text[-300:], log))
        code, text, log, cron = run_sup(("sysd", "id_fails"), ALL)
        check("`id -un` eşuat (UID fără nume): scriptul NU se opreşte şi nu crede că linger e pornit",
              code == 0 and "R sup=cron boot=ok" in text and "enable-linger" not in log, (code, text[-300:], log))
        # ── cazurile din a doua părere (Codex, 2026-12-08) → 3.10.3 ──
        theirs = ("*/5 * * * * /usr/bin/backup-webterm/ptyd.py-logs\n"
                  "0 1 * * * /usr/local/bin/report webterm-watchdog status\n"
                  "0 2 * * * tar czf /b.tgz /home/x/.webterm/ptyd.py # webterm backup\n")
        agent_fmt = "@reboot /usr/bin/python3 /home/x/.webterm/ptyd.py start # webterm\n* * * * * /usr/bin/python3 /home/x/.webterm/ptyd.py start # webterm-watchdog\n"
        ours_q = "@reboot '/old/py' '/home/x/.webterm/ptyd.py' start # webterm\n* * * * * '/old/py' '/home/x/.webterm/ptyd.py' start # webterm-watchdog\n"
        code, text, log, cron = run_sup(("sysd", "linger"), ALL, crontab0=theirs + agent_fmt + ours_q)
        check("systemd: joburile omului care doar CONŢIN numele noastre rămân; liniile noastre (ambele forme) dispar",
              "R sup=systemd boot=ok" in text and cron == theirs, (text[-200:], cron))
        code, text, log, cron = run_sup(("sysd",), ALL, crontab0=theirs + agent_fmt)
        check("cron: joburile omului care doar CONŢIN numele noastre rămân; liniile noastre nu se dublează",
              "R sup=cron boot=ok" in text and cron.startswith(theirs) and cron.count("start # webterm-watchdog") == 1
              and "/usr/bin/python3 /home/x" not in cron, (text[-200:], cron))
        code, text, log, cron = run_sup(("sysd", "linger", "reload_fails"), ALL, crontab0=mine + ours_q)
        check("`daemon-reload` eşuat: scriptul NU se opreşte şi hostul nu rămâne fără watchdog (cade pe cron)",
              code == 0 and "R sup=cron boot=ok" in text and cron.startswith(mine) and cron.count("webterm-watchdog") == 1
              and log.count("agent start") == 1, (code, text[-300:], cron, log))
        code, text, log, cron = run_sup(("sysd", "linger", "reload_fails"), ("systemctl", "loginctl"))
        check("`daemon-reload` eşuat şi fără crontab → manual, cu avertisment (nu abandon)",
              code == 0 and "R sup= boot=manual" in text and log.count("agent start") == 1, (code, text[-300:], log))
        code, text, log, cron = run_sup(("sysd", "linger", "cron_ro"), ALL, crontab0=mine + ours_q)
        check("systemd pornit, dar crontab-ul nu se poate rescrie → spune că liniile vechi au rămas",
              "R sup=systemd boot=ok" in text and cron == mine + ours_q and "could not be removed" in text, (text[-300:], cron))
        code, text, log, cron = run_sup(("sysd", "linger"), ALL, crontab0=mine)
        check("systemd: un crontab fără linii de-ale noastre nu e rescris deloc",
              cron == mine and "could not be removed" not in text, (text[-200:], cron))
        code, text, log, cron = run_sup(("busybox",), ("crontab",))
        check("BusyBox: „can't open …: No such file\" = crontab gol → cron (Alpine, prima instalare)",
              "R sup=cron boot=ok" in text and "@reboot" in cron, (text[-300:], cron))
        code, text, log, cron = run_sup(("sysd", "cron_down"), ALL + ("pgrep",))
        check("cron instalat dar daemonul oprit, cu systemd → systemd fără linger (cron n-ar porni nimic)",
              "R sup=systemd boot=login" in text and not cron and "agent start" not in log, (text[-300:], cron, log))
        code, text, log, cron = run_sup(("cron_down",), ("crontab", "pgrep"))
        check("cron instalat dar daemonul oprit, fără systemd → liniile se scriu, dar pornirea NU e declarată sigură",
              "R sup=cron boot=unconfirmed" in text and "no cron daemon is running" in text and "@reboot" in cron,
              (text[-400:], cron))
        code, text, log, cron = run_sup(("sysd",), ALL + ("pgrep",))
        check("cron pornit (pgrep) → cron, ca înainte", "R sup=cron boot=ok" in text, text[-200:])
        # ── revizuirea independentă a 3.10.3 ──
        code, text, log, cron = run_sup(("sysd",), ALL, crontab0=mine, twice=True)
        check("instalare de două ori pe cron: liniile scrise de installer sunt recunoscute, nu se dublează",
              "R sup=cron boot=ok" in text and cron.startswith(mine) and cron.count("@reboot") == 1
              and cron.count("webterm-watchdog") == 1, (text[-200:], cron))
        code, text, log, cron = run_sup(("sysd", "linger", "config_is_file"), ALL)
        check("~/.config nu se poate crea: scriptul NU se opreşte cu agentul oprit, cade pe cron",
              code == 0 and "R sup=cron boot=ok" in text and "cannot be created" in text and log.count("agent start") == 1,
              (code, text[-300:], log))
        code, text, log, cron = run_sup(("sysd", "linger"), ALL)
        check("systemd: agentul pornit între timp de un watchdog vechi e oprit chiar înainte de `enable --now`",
              "agent stop" in log and log.index("agent stop") < log.index("enable --now") and "agent start" not in log, log)
        code, text, log, cron = run_sup(("sysd", "linger", "reload_fails"), ("systemctl", "loginctl"))
        check("manual după un systemd care nu merge: unit-ul vechi e dezactivat (fără a doua instanţă la login)",
              "R sup= boot=manual" in text and "disable --now webterm-agent.service" in log, (text[-200:], log))
        if shutil.which("bash"):
            code, text, log, cron = run_sup(("sysd",), ALL, shell="bash")
            check("acelaşi bloc rulează şi sub bash (nu doar dash)",
                  code == 0 and "R sup=cron boot=ok" in text and log.count("agent start") == 1, (code, text[-300:]))

        # ── tmux instalat la cerere (3.10.2): doar ca root / sudo fără parolă, cu managerul hostului ──
        tmux_block = script[script.index("# tmux: without it the agent falls back"):
                            script.index("\nif ! path_ok \"$HOME/.webterm/ptyd.py\"")]
        check("blocul tmux e în script şi poate fi refuzat", "WEBTERM_NO_TMUX_INSTALL" in tmux_block)

        def run_tmux(state, tools, env=None, shell="sh"):
            """Unelte false: `id -u` (root_uid → 0), sudo (sudo_ok), apt-get/dnf (pm_ok → apare tmux;
            apt_needs_update → install merge abia după `update`)."""
            bindir, st = tempfile.mkdtemp(), tempfile.mkdtemp()
            os.symlink(shutil.which(shell), os.path.join(bindir, "sh"))
            for real in ("touch", "env", "cat"):
                os.symlink(shutil.which(real), os.path.join(bindir, real))
            mk_tmux = 'printf "#!%s\\n" "$BIN/sh" > "$BIN/tmux"; chmod 755 "$BIN/tmux"' if False else \
                      'echo "#!$BIN/sh" > "$BIN/tmux"; "$BIN/chmod" 755 "$BIN/tmux"'
            os.symlink(shutil.which("chmod"), os.path.join(bindir, "chmod"))
            fakes = {
                "id": 'if [ "$1" = "-u" ]; then [ -e "$STATE/root_uid" ] && echo 0 || echo 1000; else echo wtfake; fi\n',
                "sudo": 'echo "sudo $*" >> "$STATE/log"\n[ -e "$STATE/sudo_ok" ] || exit 1\n[ "$1" = "-n" ] && shift\n"$@"\n',
                "timeout": '[ "$*" = "-k 1 5 true" ] && { [ -e "$STATE/old_timeout" ] && exit 1 || exit 0; }\n'
                           'echo "timeout $*" >> "$STATE/log"\n[ "$1" = "-k" ] && shift 2\nshift\n"$@"\n',
                # un manager de pachete care CITEŞTE stdin (cum fac apt/dpkg/yum): dacă stdin-ul lui e
                # scriptul, restul scriptului dispare
                "apt-get": 'cat >/dev/null\necho "apt-get $*" >> "$STATE/log"\n'
                           'case "$*" in *" update") touch "$STATE/updated"; exit 0;; esac\n'
                           '[ -e "$STATE/pm_ok" ] || exit 100\n'
                           '[ -e "$STATE/apt_needs_update" ] && [ ! -e "$STATE/updated" ] && exit 100\n' + mk_tmux + '\n',
                "dnf": 'echo "dnf $*" >> "$STATE/log"\n[ -e "$STATE/pm_ok" ] || exit 1\n' + mk_tmux + '\n',
                "true": 'exit 0\n',
            }
            extra = () if "no_timeout" in state else ("timeout",)
            for name in tuple(tools) + ("id", "true") + extra:
                fp = os.path.join(bindir, name)
                with open(fp, "w") as f:
                    f.write("#!%s\n%s" % (os.path.join(bindir, "sh"), fakes[name]))
                os.chmod(fp, 0o755)
            for flag in state:
                open(os.path.join(st, flag), "w").close()
            e = {"PATH": bindir, "HOME": st, "STATE": st, "BIN": bindir}
            e.update(env or {})
            # scriptul intră pe STDIN, ca la `curl … | sh` şi ca la instalarea prin SSH
            pr = subprocess.run([os.path.join(bindir, "sh")], input=("set -eu\n" + tmux_block + "\necho DONE\n").encode(),
                                env=e, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
            log = open(os.path.join(st, "log")).read() if os.path.exists(os.path.join(st, "log")) else ""
            return pr.returncode, pr.stdout.decode(), log, os.path.exists(os.path.join(bindir, "tmux"))

        code, text, log, has = run_tmux(("root_uid", "pm_ok"), ("apt-get",))
        check("tmux: root + apt → instalat, fără sudo",
              code == 0 and has and "tmux: installed with apt-get" in text and "sudo" not in log
              and "install -y tmux" in log and "DONE" in text, (code, text[-300:], log))
        code, text, log, has = run_tmux(("root_uid", "pm_ok", "apt_needs_update"), ("apt-get",))
        check("tmux: apt fără liste → `update`, apoi instalare; scriptul continuă după (stdin neatins)",
              has and "Timeout=20 update" in log and "DONE" in text, (text[-300:], log))
        code, text, log, has = run_tmux(("sudo_ok", "pm_ok"), ("sudo", "dnf"))
        check("tmux: user cu sudo fără parolă + dnf → instalat prin `sudo -n`",
              has and "tmux: installed with dnf" in text and "sudo -n timeout -k 10 60 dnf install -y tmux" in log, (text[-300:], log))
        code, text, log, has = run_tmux(("sudo_ok", "pm_ok"), ("sudo", "timeout", "apt-get"))
        check("tmux: cu `timeout` pe host, ordinea e `sudo -n timeout …` (altfel limita nu poate omorî procesul root)",
              has and "sudo -n timeout -k 10 60 env DEBIAN_FRONTEND=noninteractive apt-get" in log and "DONE" in text, (text[-300:], log))
        code, text, log, has = run_tmux(("root_uid", "pm_ok", "old_timeout"), ("apt-get",))
        check("tmux: `timeout` fără -k (BusyBox vechi) → forma simplă, tot limitat",
              has and "timeout 60 env" in log and "-k" not in log, (text[-300:], log))
        code, text, log, has = run_tmux(("root_uid", "pm_ok", "no_timeout"), ("apt-get",))
        check("tmux: fără `timeout` pe host NU pornim managerul de pachete (limita promisă n-ar ţine)",
              code == 0 and not has and "apt-get" not in log and "no timeout command" in text and "DONE" in text,
              (code, text[-300:], log))
        if shutil.which("bash"):
            code, text, log, has = run_tmux(("root_uid", "pm_ok", "apt_needs_update"), ("timeout", "apt-get"), shell="bash")
            check("tmux: acelaşi bloc şi sub bash, cu scriptul pe stdin",
                  code == 0 and has and "DONE" in text and "apt-get -o DPkg::Lock::Timeout=20 update" in log, (code, text[-300:], log))
        code, text, log, has = run_tmux(("pm_ok",), ("sudo", "apt-get"))
        check("tmux: user fără root şi fără sudo → NU rulează managerul de pachete; avertisment clar, scriptul continuă",
              code == 0 and not has and "apt-get" not in log and "cannot install packages" in text and "DONE" in text,
              (code, text[-300:], log))
        code, text, log, has = run_tmux(("root_uid",), ("apt-get",))
        check("tmux: managerul de pachete eşuează → avertisment, scriptul continuă (instalarea agentului nu pică)",
              code == 0 and not has and "apt-get could not install it" in text and "DONE" in text, (code, text[-300:]))
        code, text, log, has = run_tmux(("root_uid",), ())
        check("tmux: niciun manager de pachete cunoscut → avertisment, scriptul continuă",
              code == 0 and "no known package manager" in text and "DONE" in text, (code, text[-300:]))
        code, text, log, has = run_tmux(("root_uid", "pm_ok"), ("apt-get",), env={"WEBTERM_NO_TMUX_INSTALL": "1"})
        check("tmux: WEBTERM_NO_TMUX_INSTALL=1 → nu instalează nimic",
              code == 0 and not has and "apt-get" not in log and "not installed: WEBTERM_NO_TMUX_INSTALL=1" in text, (text[-300:], log))
        off = hostmodel.install_command("TOK", install_tmux=False)
        check("comanda de instalare: bifa scoasă → variabila de refuz, la început; implicit lipseşte",
              off.startswith("(export WEBTERM_NO_TMUX_INSTALL=1; U=") and "WEBTERM_NO_TMUX_INSTALL" not in hostmodel.install_command("TOK")
              and "'" not in off, off[:80])

        # ── HOME gol / relativ: refuz înainte de orice efect (review 3.10.2) ──
        home_block = script[script.index('case "${HOME:-}" in'):script.index("# `curl` is missing on many minimal images")]
        for label, env_home, want_rc in (("gol", {"HOME": ""}, 1), ("absent", {}, 1), ("relativ", {"HOME": "rel"}, 1),
                                         ("inexistent", {"HOME": "/nonexistent-wt-home"}, 1), ("valid", {"HOME": tempfile.mkdtemp()}, 0)):
            pr = subprocess.run(["sh"], input=("set -eu\n" + home_block + "\necho PASSED\n").encode(),
                                env=dict({"PATH": os.environ["PATH"]}, **env_home), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            check("HOME %s → %s" % (label, "merge" if want_rc == 0 else "refuzat cu mesaj, nimic instalat"),
                  pr.returncode == want_rc and (b"PASSED" in pr.stdout) == (want_rc == 0)
                  and (want_rc == 0 or b"Nothing was installed" in pr.stdout), (pr.returncode, pr.stdout[-200:]))
        check("verificarea HOME e înaintea blocului tmux (niciun pachet instalat pentru o instalare refuzată)",
              script.index('case "${HOME:-}" in') < script.index("# tmux: without it the agent falls back"))

        # ── rezumatul pentru instalarea prin SSH: din ce raportează AGENTUL, nu din ieşirea installerului ──
        # (la conectarea agentului gateway-ul închide conexiunea SSH, deci ieşirea installerului se pierde)
        check("scriptul nu mai tipăreşte o linie-maşină pe care nimeni n-o poate citi", "WT-RESULT" not in script)

        def _fake_agent(backend, sup):
            a = object.__new__(core.AgentConnection)
            a.backend, a.diagnostics = backend, ({"supervision": sup} if sup else {})
            return a
        await db.execute("UPDATE hosts SET agent_user=? WHERE id=?", "stefanm", h["id"])
        cases = [
            ("pty", {"mode": "systemd", "linger": False, "boot": False}, {"boot": "login", "tmux": False, "agent_user": "stefanm"}),
            ("tmux", {"mode": "cron", "linger": False, "boot": True}, {"boot": "ok", "tmux": True, "agent_user": "stefanm"}),
            ("tmux", {"mode": "none", "linger": False, "boot": False}, {"boot": "manual", "tmux": True, "agent_user": "stefanm"}),
        ]
        for backend, sup, want in cases:
            with patch.dict(core.sources, {h["id"]: _fake_agent(backend, sup)}):
                got = await hosts_api._install_summary(h["id"])
            check("rezumat din agent: %s / %s → %s" % (backend, sup["mode"], want["boot"]), got == want, str(got))
        with patch.dict(core.sources, {h["id"]: _fake_agent(None, {"mode": "bogus", "boot": "da"})}), \
                patch.object(asyncio, "sleep", _noop):
            got = await hosts_api._install_summary(h["id"])
        check("rezumat: agent vechi / diagnostic invalid → necunoscut, fără avertismente (şi fără să atârne)",
              got["boot"] == "" and got["tmux"] is None, str(got))
        got = await hosts_api._install_summary(h["id"])
        check("rezumat: agentul a dispărut între timp → necunoscut", got["boot"] == "" and got["tmux"] is None, str(got))
        # agentul citit nu mai e cel din registru (reconectare / dispariţie în timpul aşteptării)
        stale = _fake_agent("tmux", {"mode": "cron", "linger": False, "boot": True})
        seq = iter([stale])

        class _Once(dict):
            def get(self, *_a, **_k):
                return next(seq, None)
        with patch.object(core, "sources", _Once()):
            got = await hosts_api._install_summary(h["id"])
        check("rezumat: conexiunea citită nu mai e cea curentă → necunoscut (nu „totul e bine\")",
              got["boot"] == "" and got["tmux"] is None, str(got))

        # ── comanda de instalare: descărcare ruptă şi userul dedicat (review 3.10.2) ──
        plain = hostmodel.install_command("TOK")
        check("o descărcare eşuată nu lasă un fragment de script în S (fiecare mijloc: `|| S=\"\"`)",
              plain.count('|| S=""') == 3, plain[:200])
        tmpd = tempfile.mkdtemp()
        with open(os.path.join(tmpd, "curl"), "w") as fh:
            fh.write("#!/bin/sh\necho 'touch %s/RAN'\nexit 22\n" % tmpd)
        os.chmod(os.path.join(tmpd, "curl"), 0o755)
        pr = subprocess.run(["sh", "-c", plain], env={"PATH": tmpd + ":" + os.environ["PATH"]},
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        check("curl care scrie ceva şi apoi eşuează → nimic rulat, eroare clară",
              pr.returncode == 1 and not os.path.exists(os.path.join(tmpd, "RAN")) and b"could not be downloaded" in pr.stdout,
              (pr.returncode, pr.stdout[-200:]))
        ded = hostmodel.install_command_dedicated("TOK")
        check("userul dedicat: refuzul tmux trece explicit de `sudo -i` (mediu de login curat)",
              'env WEBTERM_NO_TMUX_INSTALL="${WEBTERM_NO_TMUX_INSTALL:-}" sh -c \'' in ded and ded.count("'") == 2, ded[-300:][:120])
        # `sudo -i` lăsa shell-ul de login să expandeze `$U`/`$S` înainte de `sh -c` (comanda nu mai
        # aducea nimic de la 3.10.1). Rulăm comanda cu un `sudo` fals care face ce face cel real
        # fără -i: execută argv neatins. Un curl fals arată ce URL a primit.
        tmpd2 = tempfile.mkdtemp()
        for name, body in (("sudo", 'while [ $# -gt 0 ]; do case "$1" in -u) shift 2;; -H) shift;; *) break;; esac; done\n'
                                    'case "$1" in useradd|loginctl) exit 0;; esac\nexec "$@"\n'),
                           ("curl", 'for a in "$@"; do u="$a"; done\necho "echo GOT-$u-NOTMUX=${WEBTERM_NO_TMUX_INSTALL:-}"\n')):
            with open(os.path.join(tmpd2, name), "w") as fh:
                fh.write("#!/bin/sh\n" + body)
            os.chmod(os.path.join(tmpd2, name), 0o755)
        pr = subprocess.run(["sh", "-c", ded], env={"PATH": tmpd2 + ":" + os.environ["PATH"], "WEBTERM_NO_TMUX_INSTALL": "1"},
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        check("userul dedicat: comanda chiar aduce installerul (URL-ul ajunge la curl) şi îi dă refuzul tmux",
              pr.returncode == 0 and b"/install/TOK.sh-NOTMUX=1" in pr.stdout, (pr.returncode, pr.stdout[-200:]))

        # „agent conectat" nu ajunge: linkul acestei instalări trebuie să fi fost revendicat
        await db.execute("UPDATE hosts SET enroll_token=? WHERE id=?", "pending-enroll", h["id"])
        with patch.dict(core.sources, {h["id"]: _fake_agent("tmux", None)}):
            stale_ok = await hosts_api._enrolled_agent_connected(h["id"])
            await db.execute("UPDATE hosts SET enroll_token=NULL WHERE id=?", h["id"])
            fresh_ok = await hosts_api._enrolled_agent_connected(h["id"])
        check("agent vechi reconectat cu linkul NErevendicat ≠ instalare reuşită; cu linkul revendicat = da",
              stale_ok is False and fresh_ok is True and not await hosts_api._enrolled_agent_connected(h["id"]),
              (stale_ok, fresh_ok))

    # ── digestul agentului în scriptul de instalare (F-11) ──────────────────
    # Capcana: `/agent/ptyd.py` NU serveşte fişierul din repo. Cu o cheie de flotă — pe care
    # gateway-ul şi-o generează singur, deci cazul obişnuit — `UPDATE_PUBKEY` e substituit.
    # Un digest calculat pe fişierul de pe disc ar respinge FIECARE instalare. Testul compară
    # cu octeţii care ies chiar pe endpoint.
    import hashlib as _h
    from app import core as _core

    served = _core.agent_install_source().encode()
    want = _h.sha256(served).hexdigest()
    check("digestul din script e al SURSEI SERVITE, nu al fişierului de pe disc",
          api._agent_digest() == want,
          "%s != %s" % (api._agent_digest()[:16], want[:16]))
    on_disk = _h.sha256(config.AGENT_FILE.read_bytes()).hexdigest()

    # Cazul care contează şi care ar fi rupt fiecare instalare: generăm o cheie de flotă,
    # exact ce face gateway-ul singur la prima pornire. Din acel moment sursa servită diferă
    # de fişierul din repo (UPDATE_PUBKEY substituit), deci un digest luat de pe disc ar fi
    # greşit. Fără pasul ăsta, testul ar trece şi cu implementarea greşită.
    if not _core.signing.pubkey_hex():
        _core.signing.generate()
        _core.signing.load()
    check("cheie de flotă prezentă (ca într-o instalare reală)",
          bool(_core.signing.pubkey_hex()))
    served2 = _core.agent_install_source().encode()
    want2 = _h.sha256(served2).hexdigest()
    check("sursa servită DIFERĂ de fişierul din repo când există cheie de flotă",
          want2 != on_disk, "identice — testul nu ar discrimina")
    check("digestul urmăreşte sursa servită, nu fişierul",
          api._agent_digest() == want2 and api._agent_digest() != on_disk,
          "%s vs servit %s vs disc %s" % (api._agent_digest()[:12], want2[:12], on_disk[:12]))

    print(f"\n{ok}/{total} passed")
    return ok == total


async def run():
    try:
        return await main()
    finally:
        # o excepţie fără db.close() lasă firul non-daemon al aiosqlite viu şi procesul
        # atârnă la shutdown în loc să pice cu traceback
        await db.close()


if __name__ == "__main__":
    sys.exit(0 if asyncio.run(run()) else 1)
