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


import http.server  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import threading  # noqa: E402


class H(http.server.BaseHTTPRequestHandler):
    """Server de test: /install/GOOD… răspunde cu un script mic, restul cu 404."""
    last_auth = None

    def do_GET(self):
        H.last_auth = self.headers.get("Authorization")
        ok_path = self.path.startswith("/install/GOOD")
        self.send_response(200 if ok_path else 404)
        self.end_headers()
        if ok_path:
            self.wfile.write(b"echo RAN-OK\n")

    def log_message(self, *a):
        pass


def write_new(path, text, mode=0o755):
    """Scrie un fişier NOU: O_EXCL|O_NOFOLLOW, deci niciodată prin/peste un symlink sau un fişier
    existent. Incident 2026-12-22: o unealtă falsă scrisă printr-un symlink spre /usr/bin/curl a
    înlocuit curl-ul REAL al hostului (testele rulează ca root, pe hostul de producţie)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)


def run_with(tools, cmd):
    """Rulează `cmd` cu un PATH care conţine DOAR `sh` + uneltele date (host minimal)."""
    bindir = tempfile.mkdtemp()
    for tool in ("sh",) + tools:
        os.symlink(shutil.which(tool), os.path.join(bindir, tool))
    p = subprocess.run([os.path.join(bindir, "sh"), "-c", cmd], env={"PATH": bindir, "HOME": bindir},
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    return p.returncode, (p.stdout + p.stderr).decode()


REAL_STAT = shutil.which("stat")
BODY_OPEN = "cat <<'EVERSHELL_USER_PART'\n"
BODY_CLOSE = "\nEVERSHELL_USER_PART\n"
MARKER = "__evershell_complete__"
# paşii 5-8 (partea rulată ca userul agentului) înlocuiţi cu un ecou: testăm partea de root
# (opţiuni, alegerea userului, plan, useradd, linger, trecerea la user)
STUB_BODY = ('echo "BODY uid=$(id -u) HOME=$HOME USER=${USER:-} LOGNAME=${LOGNAME:-} '
             'PY=${WEBTERM_PYTHON:-} TOKOK=$([ -n "$TOKEN" ] && echo y) ARGS=$*"\n'
             # sesiunea şi terminalul părţii de user (regresia HIGH din review: TIOCSTI pe tty-ul lui root)
             'echo "SESS sid=$(awk \'{print $6}\' /proc/$$/stat) t0=$([ -t 0 ] && echo y || echo n)'
             ' t1=$([ -t 1 ] && echo y || echo n) t2=$([ -t 2 ] && echo y || echo n)'
             ' devtty=$( (: </dev/tty) 2>/dev/null && echo y || echo n) nousersite=${PYTHONNOUSERSITE:-}"\n'
             '[ -f "$HOME/../../stub_exit" ] && exit 3\ntrue')   # env -i şterge variabilele: semnal prin fişier


def section(script, start, end):
    """Textul dintre două bannere ale installerului (funcţiile unui pas)."""
    i = script.index(start)
    return script[i:script.index(end, i)]


def _fake_tools(d):
    """Unelte false cu starea în fişiere sub `d` (env -i din installer şterge variabilele)."""
    b = os.path.join(d, "bin")
    os.makedirs(os.path.join(d, "users"))
    os.makedirs(b)
    tools = {
        "id": 'case "$1 ${2:-}" in\n  "-u ") cat D/uid ;;\n'
              '  "-un "|"-nu ") [ "$(cat D/uid)" = 0 ] && echo root || echo tester ;;\n'
              '  "-u "*) [ -f "D/users/$2" ] && cat "D/users/$2" || exit 1 ;;\nesac\n',
        "useradd": 'echo "useradd $*" >> D/log\nfor n in "$@"; do :; done\necho 1001 > "D/users/$n"\n'
                   'mkdir -p "D/home/$n"\n',
        "getent": '[ "$1" = passwd ] && [ -f "D/users/$2" ] && echo "$2:x:$(cat "D/users/$2"):1::D/home/$2:/bin/sh"\n',
        # proprietarul home-ului: D/owner dacă e dat (cazul „altcineva"), altfel uid-ul userului
        # `stat -c %a` (modul unui dosar) = stat-ul real; `%u` (proprietarul home-ului) = fals:
        # D/owner dacă e dat (cazul „altcineva"), altfel uid-ul userului
        # `%u %a` (proprietarul şi modul fişierului installerului însuşi) = tot stat-ul real
        "stat": 'for a in "$@"; do p=$a; done\n[ -f D/nostat ] && exit 1\n'
                'case "$2" in %a|"%u %a") exec ' + REAL_STAT + ' "$@" ;; esac\n'
                '[ -f D/owner ] && { cat D/owner; exit 0; }\ncat "D/users/${p##*/}"\n',
        "loginctl": 'echo "loginctl $*" >> D/log\nexit $(cat D/loginctl_rc 2>/dev/null || echo 0)\n',
        # installerul dă paşilor 5-8 un PATH FIX (nu pe al lui root); runuser-ul fals pune uneltele
        # false în faţa lui, ca stub-ul să vadă tot `id`-ul fals
        "runuser": 'echo "runuser $*" >> D/log\ncat "D/users/$2" > D/uid\n'
                   'while [ "$1" != "--" ]; do shift; done\nshift\n'
                   'n=$#; for a in "$@"; do case "$a" in PATH=*) a="PATH=D/bin:${a#PATH=}" ;; esac; '
                   'set -- "$@" "$a"; done; shift $n\nexec "$@"\n',
        "sleep": 'exit 0\n',
        "tmux": 'exit 0\n',             # niciun manager de pachete real, oricare ar fi uid-ul fals
        "sudo": 'echo "sudo $*" >> D/log\nexec "$@"\n',
        "curl": 'echo "curl $*" >> D/log\ncat D/script\n',
    }
    for name, body in tools.items():
        write_new(os.path.join(b, name), "#!/bin/sh\n" + body.replace("D/", d + "/"))
    return b


def _prepare(script, uid, users, owner, linger_rc, flags=()):
    d = tempfile.mkdtemp()                # dosar NOU şi gol: tot ce scriem aici e fişier nou
    b = _fake_tools(d)
    write_new(os.path.join(d, "uid"), uid + "\n", 0o644)
    for n, u in (users or {}).items():
        write_new(os.path.join(d, "users", n), u + "\n", 0o644)
        os.makedirs(os.path.join(d, "home", n), exist_ok=True)
    for name, val in (("owner", owner), ("loginctl_rc", linger_rc)):
        if val is not None:
            write_new(os.path.join(d, name), val + "\n", 0o644)
    for f in flags:
        write_new(os.path.join(d, f), "", 0o644)
    write_new(os.path.join(d, "script"), script, 0o644)
    home = os.path.join(d, "me")
    os.makedirs(home)
    return d, b, home


def _log(d):
    return open(os.path.join(d, "log")).read() if os.path.exists(os.path.join(d, "log")) else ""


def _no_setsid_path(d):
    """Un PATH cu tot din /usr/bin şi /bin în afară de setsid: doar symlink-uri într-un dosar nou,
    niciunul deschis vreodată pentru scriere."""
    sh = os.path.join(d, "shadow")
    os.makedirs(sh)
    for src in ("/usr/bin", "/bin"):
        for n in os.listdir(src):
            if n != "setsid" and not os.path.lexists(os.path.join(sh, n)):
                os.symlink(os.path.join(src, n), os.path.join(sh, n))
    return sh


def run_wrapper(script, args, uid="1000", users=None, owner=None, linger_rc=None, env=None, shell="sh",
                cmd=None, flags=(), no_setsid=False):
    """Rulează installerul ca `curl | sh -s -- args`, într-o sesiune NOUĂ: fără terminal de control,
    deci /dev/tty nu se deschide şi nu se pune nicio întrebare (ca la automatizare)."""
    d, b, home = _prepare(script, uid, users, owner, linger_rc, flags)
    rest = _no_setsid_path(d) if no_setsid else "/usr/bin:/bin"
    e = dict({"PATH": b + ":" + rest, "HOME": home}, **(env or {}))
    argv = [shell, "-c", cmd] if cmd else [shell, "-s", "--"] + list(args)
    pr = subprocess.run(argv, input=None if cmd else script.encode(), env=e, cwd=d, start_new_session=True,
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
    return pr.returncode, pr.stdout.decode(), _log(d), d


def run_tty(script, args, answers, uid="0", users=None, env=None, want_pid=False):
    """La fel, dar cu un TERMINAL (pty) ca /dev/tty, iar scriptul tot pe stdin (pipe), ca la
    `curl | sudo sh` într-o sesiune interactivă. `answers`: (prompt aşteptat, răspuns), în ordine."""
    import pty
    import select
    d, b, home = _prepare(script, uid, users, None, None)
    e = dict({"PATH": b + ":/usr/bin:/bin", "HOME": home}, **(env or {}))
    r, w = os.pipe()
    pid, fd = pty.fork()
    if pid == 0:                          # copilul: terminalul pty e /dev/tty, stdin = scriptul
        try:
            os.chdir(d)
            os.dup2(r, 0)
            os.close(w)
            os.execve("/bin/sh", ["sh", "-s", "--"] + list(args), e)
        finally:
            os._exit(127)
    os.close(r)
    threading.Thread(target=lambda: (os.write(w, script.encode()), os.close(w)), daemon=True).start()
    out, pending, deadline = b"", list(answers), __import__("time").time() + 60
    while __import__("time").time() < deadline:
        ready, _, _ = select.select([fd], [], [], 0.5)
        if ready:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            out += chunk
        if pending and pending[0][0].encode() in out.split(b"\n")[-1]:
            os.write(fd, (pending.pop(0)[1] + "\n").encode())
            out += b"\n"
    _, status = os.waitpid(pid, 0)
    res = (os.waitstatus_to_exitcode(status), out.decode(errors="replace"), _log(d), d)
    return res + (pid,) if want_pid else res


async def _installer_wrapper_checks(script):
    # ── scriptul e sigur la trunchiere: totul e în funcţii, singura comandă e ultima linie ──
    check("scriptul se termină cu apelul main + marcajul de final (rustup pattern)",
          script.rstrip("\n").endswith('\nmain "$@" %s' % MARKER), script[-80:])
    check("paşii 5-8 sunt un heredoc în funcţia user_part (nu cod rulat la citire)",
          "\nuser_part() {\n" + BODY_OPEN in script and BODY_CLOSE + "}\n" in script)
    check("niciun marcaj @@…@@ rămas necompletat", "@@" not in script)
    head = script[:script.index("# ---- end of generated values ----")]
    check("antetul spune ce face şi ce NU face, înainte de valori",
          "What it does, in order" in head and "What it does NOT do" in head and "# ---- Values for this host" in head)
    body = script[script.index(BODY_OPEN) + len(BODY_OPEN):script.index(BODY_CLOSE)]
    tmp = tempfile.mkdtemp()
    for name, text in (("installer.sh", script), ("body.sh", body)):
        path = os.path.join(tmp, name)
        write_new(path, text, 0o644)
        for sh in ("sh", "dash", "bash"):
            if shutil.which(sh):
                pr = subprocess.run([sh, "-n", path], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                check("%s -n %s: sintaxă validă" % (sh, name), pr.returncode == 0, pr.stdout[-300:])
    check("verificarea HOME e în paşii 5-8 (rulează ca userul ţintă, nu ca root)", 'case "${HOME:-}" in' in body)
    check("ca root doar userul, linger şi tmux: paşii de agent/serviciu sunt doar în partea de user",
          all(x in body for x in ("fetch_and_verify_agent()", "install_service()", "install_shell_integration()"))
          and "useradd" not in body and "install_tmux" not in body)

    # Fiecare prefix al scriptului real (o descărcare ruptă) nu rulează nimic: niciun tool apelat,
    # niciun pas început. Un pas mare prin tot scriptul + fiecare octet din ultimele 60 (fără ultimul:
    # fără newline-ul final scriptul e deja complet).
    n = len(script)
    cuts = list(range(1, n - 60, 1999)) + list(range(n - 60, n - 1))
    bad = []
    for cut in cuts:
        for shell in ("sh",) + (("dash",) if shutil.which("dash") else ()):
            code, out, log, d = run_wrapper(script[:cut], ["--yes"], uid="0", shell=shell)
            if log or "[1/8]" in out or "BODY" in out:
                bad.append((shell, cut, out[-120:], log))
    check("descărcare ruptă oriunde (%d prefixe) → nimic rulat, nici ca root" % len(cuts), not bad, bad[:2])

    st = script[:script.index(BODY_OPEN) + len(BODY_OPEN)] + STUB_BODY + script[script.index(BODY_CLOSE):]
    for shell in ("sh", "bash"):
        code, out, log, d = run_wrapper(st, [], shell=shell)
        check("[%s] fără root, fără opţiuni: userul curent, fără useradd/linger, cu tokenul primit pe stdin" % shell,
              code == 0 and "BODY uid=1000" in out and "TOKOK=y" in out and "ARGS=\n" in out + "\n" and not log,
              (code, out[-300:], log))
    code, out, log, d = run_wrapper(st, ["--portable-python", "--no-tmux"])
    check("--portable-python ajunge la paşii 5-8, --no-tmux rămâne la root",
          code == 0 and "ARGS=--portable-python\n" in out + "\n", out[-200:])
    for args in (["--bogus"], ["--no-tmux", "x"], ["-k"], [MARKER, "--no-tmux"], ["--user", "a", "--current-user"]):
        code, out, log, d = run_wrapper(st, args)
        check("opţiune greşită %r → eroare clară, cod 2, nimic rulat" % args,
              code == 2 and ("unknown option" in out or "only one of" in out) and "BODY" not in out and not log,
              out[-200:])
    nomark = st.rstrip("\n")[:-len(" " + MARKER)] + "\n"
    code, out, log, d = run_wrapper(nomark, [], uid="0")
    check("fără marcajul de final → refuz, cere o comandă NOUĂ (linkul e de unică folosinţă)",
          code == 4 and "not received completely" in out and "new install command" in out and "BODY" not in out,
          out[-200:])

    # ── root fără terminal (cloud-init, automatizare): userul dedicat webterm, implicit ──
    code, out, log, d = run_wrapper(st, [], uid="0")
    lines = log.splitlines()
    check("root fără terminal şi fără opţiuni → webterm: useradd -m, apoi linger, apoi paşii 5-8 ca webterm",
          code == 0 and "No terminal to ask on" in out and len(lines) == 3
          and lines[0].startswith("useradd -m -s /bin/") and lines[0].endswith(" webterm")
          and lines[1] == "loginctl enable-linger webterm" and lines[2].startswith("runuser -u webterm -- env -i "),
          (code, out[-400:], log))
    check("paşii 5-8 rulează ca webterm, cu HOME-ul lui (nu al lui root) şi mediu curat",
          "BODY uid=1001 HOME=%s/home/webterm USER=webterm LOGNAME=webterm PY= TOKOK=y" % d in out, out[-300:])
    check("planul e afişat înainte de orice efect, cu ce rulează ca root",
          out.index("As root this installer will:") < out.index("[2/8]") and "useradd -m -s /bin/bash webterm" in out,
          out[:600])
    check("paşii 5-8 primesc un PATH fix, nu PATH-ul lui root",
          "env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=" in log
          and "%s/bin" % d not in lines[2], log)
    check("tokenul nu apare pe nicio linie de comandă (doar prin pipe)", "TOK" not in log.upper().replace("TOKOK", ""),
          log)
    code, out, log, d = run_wrapper(st, ["--current-user", "--yes"], uid="0", owner="0")
    check("--current-user ca root → instalare ca root, fără useradd/linger, cu avertisment",
          code == 0 and "BODY uid=0" in out and not log and "will run as ROOT" in out, (out[-300:], log))
    code, out, log, d = run_wrapper(st, ["--current-user", "--yes"], uid="0", owner="1000")
    check("--current-user ca root cu HOME-ul altcuiva (sudo -E) → refuz",
          code == 6 and "owned by uid 1000" in out and "BODY" not in out, out[-300:])
    for name in ("1000", "0"):
        code, out, log, d = run_wrapper(st, ["--user", name], uid="0", users={name: name})
        check("--user %s (doar cifre, s-ar citi ca uid) → refuz, nimic schimbat" % name,
              code == 2 and "not a valid user name" in out and not log and "BODY" not in out, (out[-200:], log))
    code, out, log, d = run_wrapper(st, [], uid="0", flags=("stub_exit",))
    check("paşii 5-8 eşuează ca webterm → root spune codul şi ce s-a schimbat deja",
          code == 3 and "exit status 3" in out and "Also done: the user webterm was created" in out
          and "Steps 5-8 had started" in out and "Nothing was changed" not in out, out[-400:])
    code, out, log, d = run_wrapper(st, [], uid="0", no_setsid=True)
    check("fără setsid → refuz clar ÎNAINTE de orice efect (fail closed)",
          code == 3 and "no setsid" in out and not log and "BODY" not in out, (out[-300:], log))

    # ── --user: cere root, validează numele, uid 0, home-ul ──
    code, out, log, d = run_wrapper(st, ["--user", "webterm"], uid="1000")
    check("--user fără root → refuz clar (sudo), nimic creat",
          code == 6 and "needs root" in out and "sudo sh -s -- --user webterm" in out and not log
          and "Nothing was changed" in out, (out[-200:], log))
    for name in ("", "Webterm", "1abc", "web term", "a;id", "../x", "x" * 33, "webă"):
        code, out, log, d = run_wrapper(st, ["--user", name], uid="0")
        check("--user %r (inexistent) ca root → nume invalid refuzat, nimic creat" % name,
              code == 2 and "not a valid user name" in out and not log and "BODY" not in out, (out[-200:], log))
    code, out, log, d = run_wrapper(st, ["--user"], uid="0")
    check("--user fără nume → refuz", code == 2 and "needs a user name" in out and not log, out[-200:])
    for name in ("x" * 32, "_svc-1"):
        code, out, log, d = run_wrapper(st, ["--user", name, "-y"], uid="0")
        check("nume nou valid %r acceptat" % name, code == 0 and "BODY uid=1001" in out, out[-200:])
    code, out, log, d = run_wrapper(st, ["--user=John.Doe"], uid="0", users={"John.Doe": "1003"})
    check("user EXISTENT cu majuscule/punct acceptat (nu e creat)",
          code == 0 and "useradd" not in log and "USER=John.Doe" in out and "already exists" in out, (out[-300:], log))
    code, out, log, d = run_wrapper(st, ["--user", "webterm", "--no-tmux"], uid="0", users={"webterm": "1001"},
                                    env={"WEBTERM_PYTHON": "/opt/py3", "WEBTERM_SECRET_X": "nu"})
    check("user existent: fără useradd (se poate relua); WEBTERM_* date lui root trec, restul mediului nu",
          code == 0 and "useradd" not in log and "loginctl enable-linger webterm" in log
          and "PY=/opt/py3" in out and "WEBTERM_SECRET_X" not in log, (out[-300:], log))
    code, out, log, d = run_wrapper(st, ["--user", "root"], uid="0", users={"root": "0"})
    check("--user root (uid 0) → refuz, fără „already exists\" înainte, nimic schimbat",
          code == 2 and "uid 0" in out and "already exists" not in out and not log and "BODY" not in out,
          (out[-200:], log))
    code, out, log, d = run_wrapper(st, ["--user", "webterm"], uid="0", users={"webterm": "1001"}, owner="5")
    check("home-ul userului deţinut de altcineva → refuz înainte de orice efect",
          code == 6 and "owned by uid 5" in out and not log and "BODY" not in out, (out[-200:], log))
    code, out, log, d = run_wrapper(st, ["--user", "webterm"], uid="0", users={"webterm": "1001"}, flags=("nostat",))
    check("proprietarul home-ului nu se poate verifica (fără stat -c) → refuz (fail closed)",
          code == 3 and "cannot check who owns" in out and not log, (out[-200:], log))
    code, out, log, d = run_wrapper(st, ["--user", "newbie"], uid="0", flags=("nostat",))
    check("după useradd, un eşec spune ce s-a schimbat deja (nu „Nothing was changed\")",
          code == 3 and "useradd" in log and "the user newbie was created" in out
          and "Nothing was changed" not in out and "BODY" not in out, (out[-300:], log))
    code, out, log, d = run_wrapper(st, ["--user", "webterm"], uid="0", users={"webterm": "1001"}, linger_rc="1")
    check("linger eşuat → avertisment, instalarea continuă (cron)",
          code == 0 and "enable-linger webterm failed" in out and "BODY uid=1001" in out, out[-300:])

    # ── interactiv: un terminal (pty) ca /dev/tty, scriptul pe stdin ──
    code, out, log, d, rootpid = run_tty(st, [], [("Choice [1]: ", ""), ("Continue? [Y/n] ", "")], want_pid=True)
    check("tty: Enter, Enter → userul dedicat webterm, creat, apoi paşii 5-8 ca el",
          code == 0 and "1) webterm" in out and "useradd" in log and "BODY uid=1001" in out, (code, out[-500:], log))
    import re as _re2
    sm = _re2.search(r"SESS sid=(\d+) t0=(\w) t1=(\w) t2=(\w) devtty=(\w) nousersite=(\S*)", out)
    check("partea de user: ALTĂ sesiune decât root, fără terminal (fd 0/1/2 nu sunt tty, /dev/tty nu se deschide)",
          sm is not None and sm.group(1) != str(rootpid) and sm.groups()[1:5] == ("n", "n", "n", "n"),
          (rootpid, sm.groups() if sm else out[-300:]))
    check("partea de user: PYTHONNOUSERSITE=1 (niciun usercustomize/.pth al userului)",
          sm is not None and sm.group(6) == "1", sm.groups() if sm else None)
    code, out, log, d = run_tty(st, [], [("Choice [1]: ", "2"), ("Continue? [Y/n] ", "y")],
                                users={"alice": "1002"}, env={"SUDO_USER": "alice"})
    check("tty: 2 = userul care a rulat sudo ($SUDO_USER), fără useradd",
          code == 0 and "2) alice" in out and "useradd" not in log and "USER=alice" in out, (code, out[-500:], log))
    code, out, log, d = run_tty(st, [], [("Choice [1]: ", "3"), ("User name: ", "bob"), ("Continue? [Y/n] ", "")],
                                users={"bob": "1004"})
    check("tty: 3 = alt user existent, cerut pe nume", code == 0 and "USER=bob" in out and "useradd" not in log,
          (code, out[-500:], log))
    code, out, log, d = run_tty(st, [], [("Choice [1]: ", ""), ("Continue? [Y/n] ", "n")])
    check("tty: „n\" la confirmare → nimic făcut, cod 8",
          code == 8 and "Cancelled" in out and not log and "BODY" not in out, (code, out[-300:], log))
    code, out, log, d = run_tty(st, ["--yes"], [])
    check("tty + --yes → fără întrebări, implicit webterm",
          code == 0 and "Choice" not in out and "Continue?" not in out and "BODY uid=1001" in out, (code, out[-300:]))

    # ── comenzile afişate, rulate cap-coadă cu un curl fals care livrează scriptul ──
    code, out, log, d = run_wrapper(st, [], uid="0", cmd=hostmodel.install_command_dedicated("TOK", "pw"))
    check("comanda principală rulată: curl cu parola ca header → sudo sh → (fără terminal) webterm",
          code == 0 and 'curl -fsS -H X-Enroll-Pass: pw ' in log and "/install/TOK.sh" in log
          and "sudo sh" in log and "BODY uid=1001" in out, (code, out[-300:], log))
    code, out, log, d = run_wrapper(st, [], cmd=hostmodel.install_command("TOK", install_tmux=False))
    check("comanda „utilizatorul curent\" cu --no-tmux rulată: userul curent, fără întrebări",
          code == 0 and "BODY uid=1000" in out and "not installed: WEBTERM_NO_TMUX_INSTALL=1 / --no-tmux" not in out,
          (code, out[-300:], log))
    # citit întâi: descărcat într-un fişier, rulat mai târziu cu `sudo sh fişier`
    code, out, log, d = run_wrapper(st, [], uid="0",
                                    cmd='mkdir ww && chmod 777 ww && cp script ww/i.sh && sh ww/i.sh --yes')
    check("citit întâi dintr-un dosar în care scrie oricine (/tmp) → refuz, nimic schimbat",
          code == 6 and "every user can write to" in out and "cd ~ &&" in out and not log, (out[-300:], log))
    code, out, log, d = run_wrapper(st, [], uid="0",
                                    cmd='mkdir gw && chmod 775 gw && cp script gw/i.sh && sh gw/i.sh --yes')
    check("citit întâi dintr-un dosar în care scrie grupul (0775) → refuz, nimic schimbat",
          code == 6 and "its group can write to" in out and not log and "BODY" not in out, (out[-300:], log))
    code, out, log, d = run_wrapper(st, [], uid="0", cmd='mkdir gw && chmod 775 gw && cp script gw/i.sh && sh gw/i.sh --help')
    check("--help merge şi dintr-un dosar în care scrie grupul (nu schimbă nimic)",
          code == 0 and "Usage:" in out and not log, (code, out[-300:]))
    # `sudo sh fişier` pune SUDO_UID = cel care a descărcat fişierul (aici utilizatorul real al testului:
    # root local, runner pe CI) — fără el, pe CI fişierul ar fi „al altui utilizator"
    code, out, log, d = run_wrapper(st, [], uid="0", cmd='sh script --yes', env={"SUDO_UID": str(os.getuid())})
    check("citit întâi (`sudo sh evershell-install.sh`): merge şi aminteşte să ştergi fişierul (are tokenul)",
          code == 0 and "BODY uid=1001" in out and "Delete it now:   rm -f '%s/script'" % d in out, (code, out[-300:]))


async def main():
    config.ensure_dirs()
    security.init_crypto(config.load_secret())
    await db.connect()
    await api.init_setup_token()

    plain = hostmodel.install_command("TOK123")
    ded = hostmodel.install_command_dedicated("TOK123")
    pu = config.PUBLIC_URL

    # ── forma: un singur `curl … | sh` (decizie Stefan 2026-12-22: doar curl, fără lanţ de rezervă) ──
    check("utilizator curent: exact `curl -fsS <url> | sh`",
          plain == "curl -fsS %s/install/TOK123.sh | sh" % pu, plain)
    check("comanda principală: exact `curl -fsS <url> | sudo sh` (scriptul întreabă / alege webterm)",
          ded == "curl -fsS %s/install/TOK123.sh | sudo sh" % pu, ded)
    off = hostmodel.install_command("TOK123", install_tmux=False)
    check("bifa tmux scoasă → `| sh -s -- --no-tmux`; implicit fără opţiune",
          off == "curl -fsS %s/install/TOK123.sh | sh -s -- --no-tmux" % pu and "--no-tmux" not in plain, off)
    check("fără -L (o redirecţionare ar duce antetul cu parola la alt host)",
          all(" -L" not in c and "--location" not in c for c in (plain, ded, off)))
    check("fără -k pe gateway cu CA publică", "-fsSk" not in plain + ded)
    check("fără lanţul vechi wget/python3", not any(x in plain + ded for x in ("wget", "python3", "command -v")))

    # ── parola de înrolare călătoreşte ca HEADER, nu în URL (un URL scurs în log nu o conţine) ──
    with_pw = hostmodel.install_command("TOK123", "s3cret")
    check("parola: exact `curl -fsS -H \"X-Enroll-Pass: …\" <url> | sh`",
          with_pw == 'curl -fsS -H "X-Enroll-Pass: s3cret" %s/install/TOK123.sh | sh' % pu, with_pw)
    ded_pw = hostmodel.install_command_dedicated("TOK123", "s3cret")
    check("parola şi în varianta dedicată, tot ca header",
          ded_pw.startswith('curl -fsS -H "X-Enroll-Pass: s3cret" ') and ded_pw.endswith("| sudo sh"), ded_pw)
    for c in (with_pw, ded_pw):
        urls = [w for w in c.split() if "/install/" in w]
        check("parola NU apare în URL", len(urls) == 1 and "s3cret" not in urls[0], c)
    check("fără parolă → niciun header", "X-Enroll-Pass" not in plain + ded)

    # ── insecure: -k în ambele variante, tot fără -L ──
    config.AGENT_INSECURE = True
    try:
        ip, idd = hostmodel.install_command("T"), hostmodel.install_command_dedicated("T", "pw")
        check("insecure → `curl -fsSk` în ambele variante",
              ip.startswith("curl -fsSk ") and idd.startswith('curl -fsSk -H "X-Enroll-Pass: pw" ') and " -L" not in ip + idd,
              (ip, idd))
    finally:
        config.AGENT_INSECURE = False

    # ── token de grup: ACELAŞI one-liner (acelaşi constructor), doar calea /install/group/ ──
    grp = hostmodel.install_command("GTOK", "s3cret", group=True)
    check("grup: calea /install/group/<token>.sh", "/install/group/GTOK.sh" in grp and "/install/GTOK.sh" not in grp, grp)
    check("grup: identic cu cel per-host în afară de cale",
          grp == with_pw.replace("/install/TOK123.sh", "/install/group/GTOK.sh"), grp)

    # ── ce nu are voie să apară niciodată în text care se lipeşte într-un shell ──
    for bad in ("rm -rf", "chmod 777", "&&rm", "> /etc/", "dd if=", "sudo -i", "sh -c"):
        check(f"nu conţine „{bad}”", bad not in ded and bad not in plain)
    check("fără newline (rămâne un one-liner de copiat)", "\n" not in ded + plain + with_pw + off)

    # ── API: ambele variante ajung la UI, pe crearea de host şi pe re-enroll ──
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t", headers=_ORIGIN) as c:
        await c.post("/api/setup", json={"email": "a@b.co", "password": PW,
                                         "setup_token": "test-setup"})
        h = (await c.post("/api/hosts", json={"name": "nou"})).json()
        check("crearea hostului întoarce ambele variante",
              "/install/" in h.get("install_command", "")
              and h.get("install_command", "").endswith("| sh")
              and h.get("install_command_dedicated", "").endswith("| sudo sh"),
              str(h.get("install_command_dedicated"))[:60])
        r = (await c.post(f"/api/hosts/{h['id']}/enroll")).json()
        check("re-enroll (reinstalare) le întoarce pe amândouă",
              "install_command" in r and "install_command_dedicated" in r, str(r.keys()))
        check("re-enroll schimbă tokenul în AMBELE variante",
              r["install_command"] != h["install_command"]
              and r["install_command_dedicated"] != h["install_command_dedicated"])

        # ── instalarea prin SSH: comanda REALĂ, rulată într-un shell; orice eşec → 502 imediat ──
        # (înainte: un `_Conn` fals întorcea un text fix, deci verificarea de curl nu era testată deloc)
        from unittest.mock import patch
        from app import conntypes, core, errors, hosts_api, stepup

        class _Res:
            def __init__(self, p):
                self.exit_status, self.stdout, self.stderr = p.returncode, p.stdout.decode(), p.stderr.decode()

        def _conn_for(tools):
            """Un host SSH fals: rulează comanda chiar în `sh`, cu un PATH care are doar `tools`."""
            class _Conn:
                async def run(self, cmd, check=False):
                    seen.append(cmd)
                    bindir = tempfile.mkdtemp()
                    # Uneltele FALSE nu se leagă deloc spre cele reale: scrisă prin symlink, o unealtă
                    # falsă suprascria binarul real (2026-12-22: /usr/bin/curl al hostului a devenit
                    # `exit 22`, testele rulând ca root). Fişier nou, creat exclusiv (O_EXCL), niciodată
                    # deschis peste ceva existent.
                    for t in ("sh", "mktemp", "rm", "cat") + tuple(x for x in tools if x not in fakes):
                        if shutil.which(t):
                            os.symlink(shutil.which(t), os.path.join(bindir, t))
                    for name, body in fakes.items():
                        if name in tools:
                            fd = os.open(os.path.join(bindir, name),
                                         os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o755)
                            with os.fdopen(fd, "w") as fh:
                                fh.write("#!/bin/sh\n" + body)
                    return _Res(subprocess.run(["sh", "-c", cmd], env={"PATH": bindir, "HOME": bindir},
                                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30,
                                               start_new_session=True))
            src = object.__new__(core.SshSource)
            src._conn = _Conn()
            return src
        seen = []
        fakes = {"curl": 'exit 22\n'}
        await db.execute("UPDATE hosts SET connection_type=? WHERE id=?", conntypes.SSH, h["id"])

        async def _noop(*a, **k):
            return None

        async def _provision(src):
            raised = None
            with patch.object(hostmodel, "connect_direct", _noop), patch.object(stepup, "require_host_stepup", _noop), \
                    patch.dict(core.sources, {h["id"]: src}):
                try:
                    await hosts_api.provision_agent(h["id"], None, {"id": 1, "email": "a@b.co"})
                except errors.ApiError as e:
                    raised = e
            return raised
        for tools, want in (((), "curl is not installed"), (("curl",), "could not be downloaded")):
            started = __import__("time").time()
            raised = await _provision(_conn_for(tools))
            check("SSH: %s → 502 imediat, cu mesajul clar (nu 40 s de aşteptare)" % want,
                  raised is not None and raised.status_code == 502 and raised.code == "provision.installFailed"
                  and want in str(raised.detail) and __import__("time").time() - started < 5, repr(raised))
        check("SSH: instalează ca userul SSH-ului, fără întrebări (--current-user --yes)",
              seen and seen[-1].endswith('sh "$f" --current-user --yes'), seen[-1:])
        # Regresie (review 2026-12-22): fişierul temporar stătea direct în /tmp, iar installerul refuză
        # orice folder în care oricine poate scrie → „Install agent" pe SSH eşua MEREU. Rulăm comanda
        # REALĂ (mktemp/stat/… reale) cu scriptul REAL; `--help` în loc de instalare, ca să nu facă nimic,
        # dar verificarea folderului rulează înaintea opţiunilor, deci e prinsă.
        wd = tempfile.mkdtemp()
        real_script = os.path.join(wd, "installer.sh")
        fd = os.open(real_script, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(api._install_script_for("TOKEN-PROV-1"))
        fbin = os.path.join(wd, "bin")
        os.mkdir(fbin)
        fd = os.open(os.path.join(fbin, "curl"), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o755)
        with os.fdopen(fd, "w") as fh:
            fh.write('#!/bin/sh\nwhile [ $# -gt 0 ]; do [ "$1" = -o ] && { cp "$SRC" "$2"; exit 0; }; shift; done\nexit 22\n')
        pcmd = hostmodel.install_command_provision("TOKEN-PROV-1")
        check("SSH: comanda de provizionare se termină în opţiunile aşteptate",
              pcmd.endswith(' --current-user --yes'), pcmd[-60:])
        p = subprocess.run(["sh", "-c", pcmd[:-len(" --current-user --yes")] + " --help"],
                           env={"PATH": fbin + ":/usr/bin:/bin", "HOME": wd, "SRC": real_script},
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30, start_new_session=True)
        out = p.stdout.decode()
        check("SSH: scriptul descărcat de comanda reală rulează (folder temporar privat, nu /tmp)",
              p.returncode == 0 and "every user can write" not in out, (p.returncode, out[-300:]))
        shutil.rmtree(wd, ignore_errors=True)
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
        # funcţia choose_fetcher din paşii 5-8, apelată
        pick = ('TOKEN="tok-SECRET-1"; GW_FP=""; CA_PEM=""; mkdir -p "$HOME/.webterm"\n'
                + section(text3, "# ── Downloads ──", "# ── Step 5: Python ──") + "choose_fetcher\n")
        srv2 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv2.serve_forever, daemon=True).start()
        outdir = tempfile.mkdtemp()
        try:
            snippet = ("INSECURE=false\n" + pick + 'prepare_downloads\necho "FETCHER=$FETCHER"\n'
                       'fetch "http://127.0.0.1:%d/install/GOOD" "%s/got"\n'
                       'fetch "http://127.0.0.1:%d/install/BAD" "%s/bad" || fetch_failed $? "the test file"\n'
                       % (srv2.server_address[1], outdir, srv2.server_address[1], outdir))
            code, text = run_with(("python3", "mktemp", "rm", "cat", "mkdir", "grep"), snippet)
            got = open(os.path.join(outdir, "got")).read() if os.path.exists(os.path.join(outdir, "got")) else ""
            check("scriptul de instalare aduce fişierele cu python3 când lipsesc curl şi wget",
                  "FETCHER=python" in text and got == "echo RAN-OK\n", (code, text[-300:], got))
            check("python3 trimite tokenul hostului în antet (din mediu, nu din argv)",
                  H.last_auth == "Bearer tok-SECRET-1", H.last_auth)
            check("un 404 de la gateway = token refuzat → codul 5", code == 5 and "refused this host's token" in text,
                  (code, text[-300:]))
            code, text = run_with((), "INSECURE=false\n" + pick)
            check("scriptul spune ce lipseşte când nu există niciun mijloc de descărcare (codul 3)",
                  code == 3 and "install curl" in text, (code, text[-200:]))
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
        frag_start = script.index('UNITF="$HOME/.config/systemd/user/webterm-agent.service"')
        frag_end = script.index("\nUNIT\n", frag_start) + len("\nUNIT\n")
        # fragmentul e interiorul unei funcţii şi se termină în mijlocul `if ! cat … <<UNIT`
        fragment = "f() {\n" + script[frag_start:frag_end] + "then return 0; fi\n}\nf\n"

        def _gen_unit(hardened, old_unit=None):
            d = tempfile.mkdtemp()
            if old_unit is not None:
                os.makedirs(os.path.join(d, ".config/systemd/user"))
                write_new(os.path.join(d, ".config/systemd/user/webterm-agent.service"), old_unit, 0o644)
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
        sup_block = ("step() { :; }\n" + section(script, "# ── Step 8: supervision — begin ──",
                                                  "# ── Step 8: supervision — end ──") + "install_service\n")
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
                write_new(os.path.join(st, "crontab"), crontab0, 0o644)
            for name in tuple(tools) + ("id", "fakepy"):
                fp = os.path.join(bindir, name)
                # fişier NOU (O_EXCL|O_NOFOLLOW): dosarul are şi symlink-uri spre uneltele reale
                write_new(fp, "#!%s\n%s" % (os.path.join(bindir, "sh"), FAKES[name]))
            for flag in state:
                write_new(os.path.join(st, flag), "", 0o644)
            if "config_is_file" in state:            # ~/.config nu e un director: mkdir -p eşuează
                write_new(os.path.join(st, ".config"), "", 0o644)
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
        tmux_block = ('step() { :; }\nchanged() { :; }\nCHANGED=""\nNO_TMUX=${WEBTERM_NO_TMUX_INSTALL:-0}\n'
                      + section(script, "# ── Step 4: tmux", "# ── Steps 5-8:") + "install_tmux\n")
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
            for name in dict.fromkeys(tuple(tools) + ("id", "true") + extra):   # fără dubluri (O_EXCL)
                fp = os.path.join(bindir, name)
                # fişier NOU (O_EXCL|O_NOFOLLOW): dosarul are şi symlink-uri spre uneltele reale
                write_new(fp, "#!%s\n%s" % (os.path.join(bindir, "sh"), fakes[name]))
            for flag in state:
                write_new(os.path.join(st, flag), "", 0o644)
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
        # ── HOME gol / relativ: refuz înainte de orice efect (review 3.10.2) ──
        home_block = (section(script, "# ── HOME ──", "# ── Downloads ──") + section(script, "\npath_ok() {", "\n}\n")
                      + "\n}\ncheck_home\n")
        for label, env_home, want_rc in (("gol", {"HOME": ""}, 6), ("absent", {}, 6), ("relativ", {"HOME": "rel"}, 6),
                                         ("inexistent", {"HOME": "/nonexistent-wt-home"}, 6), ("valid", {"HOME": tempfile.mkdtemp()}, 0)):
            pr = subprocess.run(["sh"], input=("set -eu\n" + home_block + "\necho PASSED\n").encode(),
                                env=dict({"PATH": os.environ["PATH"]}, **env_home), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            check("HOME %s → %s" % (label, "merge" if want_rc == 0 else "refuzat cu mesaj, nimic instalat"),
                  pr.returncode == want_rc and (b"PASSED" in pr.stdout) == (want_rc == 0)
                  and (want_rc == 0 or b"The agent was not installed" in pr.stdout), (pr.returncode, pr.stdout[-200:]))
        # HOME-ul userului curent e verificat şi de partea de root (choose_user), ÎNAINTE de tmux
        main_fn = section(script, "\nmain() {", "\n}\n")
        check("verificarea HOME e înaintea pasului tmux (niciun pachet instalat pentru o instalare refuzată)",
              'THOME=${HOME:-}' in section(script, "\nchoose_user() {", "\n}\n")
              and main_fn.index("choose_user") < main_fn.index("install_tmux"))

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

        await _installer_wrapper_checks(script)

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
