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
    check("rulează instalarea CA userul dedicat", f"sudo -iu {hostmodel.AGENT_USER}" in ded)
    check("linger vine ÎNAINTE de instalare",
          ded.index("enable-linger") < ded.index("sudo -iu"), ded)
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
              'cat > "$HOME/.config/systemd/user/webterm-agent.service"' in script
              and script.index('webterm-agent.service" <<UNIT') < script.index("daemon-reload"))

        # ── întărire OPŢIONALĂ: WEBTERM_AGENT_HARDENED=1 → NoNewPrivileges (v56) ──
        # NoNewPrivileges blochează escaladarea prin setuid, deci `sudo` moare în sesiuni
        # (OS-upgrade + docker-sudo pică) → NU e implicit. În loc să re-implementăm logica,
        # rulăm CHIAR fragmentul de shell care scrie unit-ul, cu şi fără env var, şi inspectăm
        # unit-ul generat — exact ce ajunge pe host.
        import subprocess
        frag_start = script.index('mkdir -p "$HOME/.config/systemd/user"')
        frag_end = script.index("\nUNIT\n", frag_start) + len("\nUNIT\n")
        fragment = script[frag_start:frag_end]

        def _gen_unit(hardened):
            d = tempfile.mkdtemp()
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
        check("scriptul oferă opt-in-ul prin env (nu-l forţează)",
              "WEBTERM_AGENT_HARDENED" in script)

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
