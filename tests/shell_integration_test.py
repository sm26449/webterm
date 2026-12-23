"""Integrarea de shell (OSC 133): scriptul servit, digest-ul care îl leagă, instalarea
automată la înrolarea unui host şi opţiunea de refuz. Hermetic (in-process ASGI).

Miza de securitate: scriptul se sursează în FIECARE shell interactiv de pe host. Dacă
cineva îl poate substitui între gateway şi host, rulează cod la fiecare prompt. De-aia
octeţii descărcaţi se verifică faţă de un sha256 transportat prin canalul de încredere.
"""
import asyncio
import hashlib
import os
import re
import sys
import tempfile

os.environ["WEBTERM_DATA_DIR"] = tempfile.mkdtemp()
os.environ["WEBTERM_SETUP_TOKEN"] = "test-setup"
os.environ["WEBTERM_PUBLIC_URL"] = "https://wt.example.com"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "gateway"))

import httpx  # noqa: E402
from app import api, config, db, security  # noqa: E402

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

    script = (config.AGENT_FILE.parent / "shell-integration.sh").read_bytes()
    digest = hashlib.sha256(script).hexdigest()

    # ── scriptul în sine: garduri care trebuie să rămână ──
    text = script.decode()
    check("nu face nimic în shell neinteractiv (scripturile n-au prompt)",
          "case \"$-\" in" in text and "*i*" in text)
    check("tmux: passthrough pe PANE, nu global (altfel orice sesiune poate injecta)",
          "set -p allow-passthrough" in text)
    check("emite toate cele patru marcaje OSC 133",
          all(m in text for m in ('133;$1', '"A"', '"C"', '"D;$e"')))
    # fişierul ajunge în rc-uri; dacă cineva îl sursează dintr-un shell POSIX (/bin/sh =
    # dash), trebuie să iasă curat prin garda de interactivitate, NU să dea „Syntax error"
    # la parsare. Sintaxa bash (array-uri, +=) se ascunde în `eval`. Regresie reală: a fost
    # spartă când am adăugat suport pentru PROMPT_COMMAND ca array.
    import subprocess
    src = str(config.AGENT_FILE.parent / "shell-integration.sh")
    check("scriptul rămâne parsabil de /bin/sh (dash)",
          subprocess.run(["sh", "-n", src], capture_output=True).returncode == 0)
    check("sursat din /bin/sh iese curat (rc=0)",
          subprocess.run(["sh", "-c", ". %s" % src], capture_output=True).returncode == 0)

    # ── comportamentul REAL în bash: marcajele trebuie să supravieţuiască felului în care
    # oamenii îşi construiesc promptul. Rulăm bash interactiv pe un pty (fără `script`,
    # care lipseşte din imaginile slim) şi numărăm marcajele emise.
    def run_bash(rc_body: str, cmds=("echo a", "echo b", "echo c")) -> bytes:
        import pty
        import subprocess
        rc = os.path.join(tempfile.mkdtemp(), "rc")
        with open(rc, "w") as f:
            f.write(rc_body)
        m, s = pty.openpty()
        p = subprocess.Popen(["bash", "--rcfile", rc, "-i"], stdin=s, stdout=s, stderr=s,
                             close_fds=True, env=dict(os.environ, TERM="dumb", PS1="$ "))
        os.close(s)
        os.write(m, ("\n".join(cmds) + "\nexit\n").encode())
        out = b""
        try:
            while True:
                chunk = os.read(m, 65536)
                if not chunk:
                    break
                out += chunk
        except OSError:
            pass
        p.wait(timeout=10)
        os.close(m)
        return out

    def markers(rc_body: str, cmds=("echo a", "echo b", "echo c")) -> dict:
        found = re.findall(rb"\]133;([ABCD])", run_bash(rc_body, cmds))
        return {k: found.count(k.encode()) for k in "ABCD"}

    src_path = str(config.AGENT_FILE.parent / "shell-integration.sh")
    base = "PS1='t$ '\n. %s\n" % src_path
    n = markers(base)
    check("bash normal: toate cele 4 marcaje", min(n.values()) >= 3, str(n))
    # regresia găsită în producţie (host-ul Learning): rc-ul reasigna PS1 DUPĂ linia noastră
    # → B dispărea, iar istoricul înghiţea promptul („root@learning:~# frs" ca text de comandă)
    n = markers(base + "PS1='REASIGNAT$ '\n")
    check("PS1 reasignat după sursare: B supravieţuieşte", n["B"] >= 3, str(n))
    # prompt dinamic (starship/powerline): reconstruieşte PS1 la fiecare prompt, după noi
    n = markers(base + "_dyn() { PS1=\"din-$RANDOM\\$ \"; }\n"
                       "PROMPT_COMMAND=\"${PROMPT_COMMAND:+$PROMPT_COMMAND; }_dyn\"\n",
                cmds=tuple("echo %d" % i for i in range(6)))
    check("prompt dinamic: hook-ul se re-aşază la final şi B revine", n["B"] >= 3, str(n))
    check("prompt dinamic: A/C/D nu se pierd (PROMPT_COMMAND rămâne valid)",
          n["A"] >= 5 and n["D"] >= 5, str(n))
    n = markers(base + ". %s\n" % src_path)
    check("re-sursare: fără marcaje duble", n["B"] <= n["A"], str(n))
    # audit 2026-10: cu HISTCONTROL=ignorespace (în `ignoreboth`, implicit pe Ubuntu) o comandă cu
    # spaţiu în faţă NU intră în history, iar `history 1` e comanda PRECEDENTĂ → E purta textul
    # comenzii anterioare cu exit code-ul/durata celei curente. Acum: fără E când history n-a
    # avansat (clientul cade pe textul de pe ecran), niciodată textul altei comenzi.
    out = run_bash(base + "unset HISTFILE\nHISTCONTROL=ignorespace\n",
                   cmds=("echo one", " echo hidden", "echo three"))
    es = re.findall(rb"\]133;E;([^\x07\x1b]*)", out)
    check("ignorespace: comanda ascunsă nu primeşte E cu textul comenzii precedente",
          es.count(b"echo one") == 1 and b"echo three" in es and b"echo hidden" not in es, str(es))
    check("ignorespace: comenzile înregistrate primesc E ca înainte",
          es[:2] == [b"echo one", b"echo three"], str(es))   # urmează `exit`, înregistrat şi el
    cs = re.findall(rb"\]133;([C])", out)
    check("ignorespace: C se emite şi pentru comanda ascunsă (blocul există, textul vine de pe ecran)",
          len(cs) >= 3, str(len(cs)))
    # regresie proprie (v1.0.126→130): ca să ne re-aşezăm la finalul lui PROMPT_COMMAND
    # tăiam şirul pe „;" şi-l reasamblam — dar „;" apare des ÎNTRE GHILIMELE (titlul de
    # terminal). Codul utilizatorului ajungea rescris: `]0;%s` devenea `]0; %s`.
    titled = (base
              + 'PROMPT_COMMAND=\'printf "\\033]0;%s\\007" "$PWD"\''
                '"${PROMPT_COMMAND:+; $PROMPT_COMMAND}"\n'
              + '_dyn() { PS1="d-$RANDOM\\$ "; }\n'
                'PROMPT_COMMAND="${PROMPT_COMMAND:+$PROMPT_COMMAND; }_dyn"\n')
    out = run_bash(titled, cmds=("echo 1", "echo 2", "echo 3", 'echo "PC=[$PROMPT_COMMAND]"'))
    pc = out.split(b"PC=[")[-1].split(b"]\r")[0] if b"PC=[" in out else b""
    check("PROMPT_COMMAND-ul utilizatorului rămâne NEATINS (';' între ghilimele)",
          b"]0;%s" in pc and b"]0; %s" not in pc, repr(pc[:80]))
    check("hook-ul nostru ajunge ultimul în PROMPT_COMMAND",
          pc.rstrip().endswith(b"_wt_ps1_b"), repr(pc[-40:]))

    transport = httpx.ASGITransport(app=app)

    def shape(r):
        """Tot ce vede un client: status, corp şi antete (fără `date`, care curge)."""
        return (r.status_code, r.content, sorted((k, v) for k, v in r.headers.items() if k != "date"))

    async with httpx.AsyncClient(transport=transport, base_url="https://t", headers=_ORIGIN) as anon:
        unknown = shape(await anon.get("/agent/no-such-file-here"))
        check("o cale necunoscută sub /agent/ răspunde 404", unknown[0] == 404, unknown[:2])
        # 3.13 (decizie Stefan): nimic neautentificat nu dezvăluie produsul sau versiunea. Fără
        # credenţial, fiecare descărcare răspunde OCTET CU OCTET ca o cale care nu există.
        for path, hdr, what in (
                ("/agent/ptyd.py", {}, "ptyd.py fără token"),
                ("/agent/ptyd.py", {"Authorization": "Bearer wrong"}, "ptyd.py cu token greşit"),
                ("/agent/ptyd.py", {"Authorization": "Basic x"}, "ptyd.py cu alt tip de antet"),
                ("/agent/shell-integration.sh", {}, "shell-integration.sh fără token"),
                ("/agent/shell-integration.sh", {"Authorization": "Bearer wrong"}, "shell-integration.sh cu token greşit"),
                ("/agent/shell-integration/" + "A" * 32 + ".sh", {}, "capabilitate necunoscută"),
                ("/agent/shell-integration/.sh", {}, "capabilitate goală"),
                ("/agent/python/x86_64-gnu.tar.gz", {}, "python portabil fără token")):
            got = shape(await anon.get(path, headers=hdr))
            check("%s = acelaşi răspuns ca o cale necunoscută" % what, got == unknown, (got, unknown))
        # linkurile de instalare invalide: ca o cale necunoscută (fără `enroll.invalid`, fără
        # X-Webterm-Error); `/install` e prefix rezervat, deci nici pagina SPA cu 200
        unknown_install = shape(await anon.get("/install/no/such/path"))
        check("o cale necunoscută sub /install/ = acelaşi 404 ca sub /agent/", unknown_install == unknown,
              (unknown_install, unknown))
        for path in ("/install/" + "B" * 32, "/install/" + "B" * 32 + ".sh",
                     "/install/group/" + "C" * 32, "/install/group/" + "C" * 32 + ".sh"):
            got = shape(await anon.get(path))
            check("%s (token invalid) = acelaşi răspuns ca o cale necunoscută" % path[:16], got == unknown,
                  (got, unknown))
        # POST /agent/uninstalled fără token valid = un POST pe o cale necunoscută (405 cu UI-ul
        # construit, 404 fără), nu 401 „invalid agent token"
        unknown_post = shape(await anon.post("/agent/no-such-file-here"))
        for hdr, what in (({}, "fără token"), ({"Authorization": "Bearer wrong"}, "cu token greşit"),
                          ({"Authorization": "Basic x"}, "cu alt tip de antet")):
            got = shape(await anon.post("/agent/uninstalled", headers=hdr))
            check("POST /agent/uninstalled %s = acelaşi răspuns ca un POST necunoscut" % what,
                  got == unknown_post and got[0] in (404, 405), (got, unknown_post))
        r = await anon.get("/api/shell-integration/command")
        check("comanda de activare cere autentificare", r.status_code == 401)

    # tokenul unui host: cu el, scriptul de instalare primeşte ambele fişiere
    hid0 = await db.execute("INSERT INTO hosts(name, token_hash, token_encrypted, created) VALUES(?, ?, '', 0)",
                            "tok-host", security.sha256_hex("host-token-xyz"))
    async with httpx.AsyncClient(transport=transport, base_url="https://t", headers=_ORIGIN) as anon:
        auth = {"Authorization": "Bearer host-token-xyz"}
        r = await anon.get("/agent/shell-integration.sh", headers=auth)
        check("cu tokenul hostului: scriptul se serveşte", r.status_code == 200)
        check("scriptul servit e IDENTIC cu cel de pe disc",
              hashlib.sha256(r.content).hexdigest() == digest)
        r = await anon.get("/agent/ptyd.py", headers=auth)
        check("cu tokenul hostului: sursa agentului se serveşte",
              r.status_code == 200 and "AGENT_VERSION" in r.text, r.status_code)
        r = await anon.get("/agent/ptyd.py", headers={"authorization": "bearer host-token-xyz"})
        check("schema Bearer nu depinde de majuscule", r.status_code == 200, r.status_code)
    await db.execute("DELETE FROM hosts WHERE id=?", hid0)

    async with httpx.AsyncClient(transport=transport, base_url="https://t", headers=_ORIGIN) as c:
        r = await c.post("/api/setup", json={"email": "a@b.co", "password": "parolabuna1",
                                             "setup_token": "test-setup"})
        check("cont creat", r.status_code == 200)
        cmd = (await c.get("/api/shell-integration/command")).json()["command"]
        check("comanda din UI conţine digest-ul curent", digest in cmd)
        check("comanda scrie fişierul cu 0600 (se sursează în fiecare shell)", "0o600" in cmd)
        check("comanda e idempotentă (nu dublează linia din rc)",
              "grep -q 'webterm/shell-integration'" in cmd)
        m = re.search(r"https://wt\.example\.com/agent/shell-integration/([A-Za-z0-9_-]+)\.sh", cmd)
        check("comanda poartă o capabilitate în cale (nu URL-ul public vechi)",
              bool(m) and "/agent/shell-integration.sh" not in cmd, cmd[:200])
        cap = m.group(1) if m else ""
        check("capabilitatea are cel puţin 128 de biţi", len(cap) >= 22, len(cap))
        check("în memorie stă doar hash-ul capabilităţii",
              cap not in api._shellcaps and security.sha256_hex(cap) in api._shellcaps)
        cap2 = re.search(r"/agent/shell-integration/([A-Za-z0-9_-]+)\.sh",
                         (await c.get("/api/shell-integration/command")).json()["command"]).group(1)
        check("fiecare comandă primeşte altă capabilitate", cap2 != cap)
        # prea multe capabilităţi vii pentru un cont: cea mai veche cedează locul
        for _ in range(api.SHELLCAP_PER_USER + 3):
            await c.get("/api/shell-integration/command")
        uid = (await db.fetchone("SELECT id FROM users WHERE email=?", "a@b.co"))["id"]
        mine = [v for v in api._shellcaps.values() if v[2] == uid]
        check("capabilităţi vii per cont plafonate", len(mine) == api.SHELLCAP_PER_USER, len(mine))
        check("cea mai veche capabilitate a fost scoasă", security.sha256_hex(cap2) not in api._shellcaps)
        cap, cap2 = [re.search(r"/agent/shell-integration/([A-Za-z0-9_-]+)\.sh",
                               (await c.get("/api/shell-integration/command")).json()["command"]).group(1)
                     for _ in range(2)]

    async with httpx.AsyncClient(transport=transport, base_url="https://t", headers=_ORIGIN) as anon:
        codes = [(await anon.get("/agent/shell-integration/%s.sh" % cap)).status_code
                 for _ in range(api.SHELLCAP_USES)]
        check("capabilitatea merge de câteva ori (reîncercări)", codes == [200] * api.SHELLCAP_USES, codes)
        r = await anon.get("/agent/shell-integration/%s.sh" % cap)
        check("după %d folosiri: răspunsul unei căi necunoscute" % api.SHELLCAP_USES, shape(r) == unknown,
              r.status_code)
        r = await anon.get("/agent/shell-integration/%s" % cap2)
        check("fără sufixul .sh merge la fel (acelaşi token)", r.status_code == 200, r.status_code)
        api._shellcaps[security.sha256_hex(cap2)][0] = 1.0          # expirată
        r = await anon.get("/agent/shell-integration/%s.sh" % cap2)
        check("capabilitate expirată: răspunsul unei căi necunoscute", shape(r) == unknown, r.status_code)

    async with httpx.AsyncClient(transport=transport, base_url="https://t", headers=_ORIGIN) as c:
        await c.post("/api/login", json={"email": "a@b.co", "password": "parolabuna1"})
        # ── instalarea automată la înrolarea unui host nou ──
        r = await c.post("/api/hosts", json={"name": "nou"})
        hid = r.json()["id"]
        cmdline = (await c.post(f"/api/hosts/{hid}/enroll")).json()["install_command"]
        path = re.search(r"/install/([A-Za-z0-9_-]+\.sh)", cmdline).group(0)

    async with httpx.AsyncClient(transport=transport, base_url="https://t", headers=_ORIGIN) as anon:
        r = await anon.get(path)
        check("installer-ul se serveşte cu tokenul din one-liner", r.status_code == 200)
        inst = r.text
    check("installer-ul include integrarea de shell", "shell-integration.sh" in inst)
    check("installer-ul trimite tokenul hostului la shell-integration.sh (antet, nu argv)",
          "Authorization" in inst and "WT_TOKEN" in inst)
    check("installer-ul foloseşte ACELAŞI digest (fără drift)", digest in inst)
    check("installer-ul se poate refuza explicit",
          "WEBTERM_NO_SHELL_INTEGRATION" in inst)
    check("installer-ul spune ce a modificat în rc",
          "Shell integration enabled in" in inst)
    check("eşecul integrării nu opreşte instalarea agentului (doar avertizează)",
          "shell integration was not installed" in inst
          # şi ambalajul, şi corpul (heredoc-ul rulat ca userul ţintă) pornesc cu `set -eu`
          and "set -eu" in inst.splitlines() and "<<'EVERSHELL_USER_PART'\nset -eu\n" in inst)
    # scriptul e un fişier cu marcaje @@NUME@@ completate de gateway: niciunul nu rămâne
    check("nu au rămas marcaje necompletate în script", "@@" not in inst, "marcaj rămas")

    await db.close()
    print(f"\n{ok}/{total} passed")
    return ok == total


if __name__ == "__main__":
    sys.exit(0 if asyncio.run(main()) else 1)
