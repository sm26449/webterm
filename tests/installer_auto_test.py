"""Installerul agentului pentru automatizare (3.13): `--json`, codurile de ieşire, `--gateway-ca`,
`--gateway-fingerprint`.

Kolokat rulează installerul din cloud-init / Ansible: nu poate citi mesaje pentru oameni, deci
stdout trebuie să fie EXACT un obiect JSON (succes, eşec, semnal), iar codurile de ieşire stabile.
Şi pe un gateway cu certificat propriu, prima descărcare nu mai poate fi „curl -k": cu un CA sau
cu amprenta cheii, nici descărcările, nici agentul nu au încredere oarbă în primul certificat.

Trei straturi:
  * partea de root a scriptului, rulată pe host cu `id` fals şi paşii 5-8 înlocuiţi de un ecou
    (nimic real: --current-user ca uid fals 1000, --no-tmux), sub dash, busybox sh şi bash;
  * descărcările (doar secţiunea „Downloads" a scriptului, HOME temporar) contra unui server TLS
    local, cu curl-ul REAL al hostului şi cu python3 — doar citesc, nu scriu nimic în afara HOME-ului;
  * instalarea completă, DOAR în containere de unică folosinţă (`--network none`): debian (dash)
    şi alpine (busybox sh), cu un gateway TLS fals în acelaşi container.
Nicio unealtă falsă nu se scrie peste un fişier existent (O_EXCL|O_NOFOLLOW, dosare noi).
"""
import asyncio
import base64
import datetime
import hashlib
import http.server
import json
import os
import shutil
import signal
import ssl
import subprocess
import sys
import tempfile
import threading
import time

os.environ["WEBTERM_DATA_DIR"] = tempfile.mkdtemp()
os.environ["WEBTERM_PUBLIC_URL"] = "http://localhost:8000"
os.environ.setdefault("WEBTERM_UPDATE_CHECK", "0")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "gateway"))

from app import api, config, core, security  # noqa: E402

ok = 0
total = 0
SP = tempfile.mkdtemp(prefix="wt-instauto-")
TOKEN = "TOKEN-SECRET-abc123"
BODY_OPEN = "cat <<'EVERSHELL_USER_PART'\n"
BODY_CLOSE = "\nEVERSHELL_USER_PART\n"
MARKER = "__evershell_complete__"


def check(name, cond, detail=""):
    global ok, total
    total += 1
    ok += 1 if cond else 0
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + ("" if cond else f"  --  {str(detail)[:600]}"))


def write_new(path, text, mode=0o755):
    """Fişier NOU: O_EXCL|O_NOFOLLOW, niciodată prin/peste un symlink (incident 2026-12-22)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)


def new_dir():
    return tempfile.mkdtemp(dir=SP)


def section(script, start, end):
    i = script.index(start)
    return script[i:script.index(end, i)]


def one_json(stdout):
    """stdout trebuie să fie EXACT un obiect JSON pe o linie (nimic altceva)."""
    lines = [x for x in stdout.split("\n") if x != ""]
    if len(lines) != 1:
        return None
    try:
        obj = json.loads(lines[0])
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


SHELLS = [("dash", ["dash"]), ("bash", ["bash"])]
# CI rulează ca utilizator obişnuit (runner, uid 1001), local ca root: fişierele create de test sunt ale
# utilizatorului real, deci `id`-ul fals trebuie să-l raporteze pe el, nu un 1000 inventat
REAL_UID = os.getuid()
REAL_USER = __import__("pwd").getpwuid(REAL_UID).pw_name
if shutil.which("busybox"):
    SHELLS.append(("busybox sh", ["busybox", "sh"]))


# ── 1. partea de root: --json şi codurile de ieşire (paşii 5-8 = un ecou) ─────────────────────────

STUB = ('echo "[5/8] Python (stub)"\necho "[6/8] Agent (stub)"\n'
        '[ -f "$HOME/stub_sleep" ] && sleep 2\n'
        'if [ -f "$HOME/stub_exit" ]; then echo "ERROR: fake failure with \\"quotes\\" and \\\\ backslash"; '
        'exit "$(cat "$HOME/stub_exit")"; fi\n'
        'echo "[7/8] Shell (stub)"\necho "[8/8] Service (stub)"\ntrue')


def stub_script(script):
    i = script.index(BODY_OPEN) + len(BODY_OPEN)
    return script[:i] + STUB + script[script.index(BODY_CLOSE, i):]


def run_root(script, args, shell, files=None, sig_after=None):
    """Scriptul pe stdin (`curl | sh -s -- args`), `id` fals (uid 1000, deci fără root), HOME nou."""
    d = new_dir()
    b = os.path.join(d, "bin")
    os.makedirs(b)
    home = os.path.join(d, "home")
    os.makedirs(home)
    write_new(os.path.join(b, "id"), '#!/bin/sh\ncase "$1" in -u) echo 1000 ;; -un|-nu) echo tester ;; esac\n')
    for n, v in (files or {}).items():
        write_new(os.path.join(home, n), v, 0o644)
    env = {"PATH": b + ":/usr/bin:/bin", "HOME": home}
    p = subprocess.Popen(shell + ["-s", "--"] + args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, env=env, cwd=d, start_new_session=True)
    if sig_after:
        p.stdin.write(script.encode())
        p.stdin.close()
        time.sleep(sig_after)
        os.kill(p.pid, signal.SIGTERM)
        out, err = p.stdout.read(), p.stderr.read()
        p.wait(timeout=30)
    else:
        out, err = p.communicate(script.encode(), timeout=60)
    return p.returncode, out.decode(errors="replace"), err.decode(errors="replace")


def root_part_checks(script):
    print("── --json and exit codes (root part, steps 5-8 stubbed)")
    st = stub_script(script)
    base = ["--current-user", "--no-tmux"]
    for label, sh in SHELLS:
        rc, out, err = run_root(st, base + ["--json"], sh)
        j = one_json(out)
        check("%s: success → exit 0 and ONE JSON object on stdout" % label, rc == 0 and j is not None, (rc, out, err[-300:]))
        if j:
            check("%s: success JSON fields" % label,
                  # busybox sh rulează applet-ul ei `id` înaintea celui fals din PATH (FEATURE_PREFER_APPLETS):
                  # acolo userul real e root — inofensiv aici (--current-user, --no-tmux, paşii 5-8 ecou)
                  j["ok"] is True and j["exit_code"] == 0 and j["error"] is None
                  and j["user"] in (("tester",) if label != "busybox sh" else ("tester", REAL_USER))
                  and j["home"].endswith("/home") and isinstance(j["changed"], list)
                  and j["steps"] == ["preflight", "user", "linger", "tmux", "python", "agent", "shell", "service"],
                  j)
        check("%s: the human output went to stderr" % label, "[1/8] Preflight" in err and "[1/8]" not in out, out)

        rc, out, err = run_root(st, base + ["--json"], sh, files={"stub_exit": "5"})
        j = one_json(out)
        check("%s: steps 5-8 exit 5 (token refused) → exit 5, JSON error=token" % label,
              rc == 5 and j and j["ok"] is False and j["exit_code"] == 5 and j["error"] == "token", (rc, out))
        check("%s: the JSON message is the step's ERROR line, quotes and backslash intact" % label,
              j and 'fake failure with "quotes" and \\ backslash' in j["message"], j)
        check("%s: failure JSON lists the steps that started (5 and 6, not 7)" % label,
              j and j["steps"][-2:] == ["python", "agent"], j)

        rc, out, err = run_root(st, base + ["--json"], sh, files={"stub_exit": "42"})
        j = one_json(out)
        check("%s: an undocumented status from steps 5-8 → exit 1 (failed)" % label,
              rc == 1 and j and j["error"] == "failed", (rc, out))

        rc, out, err = run_root(st, base + ["--json", "--bogus"], sh)
        j = one_json(out)
        check("%s: unknown option → exit 2, JSON error=usage" % label,
              rc == 2 and j and j["error"] == "usage" and "unknown option: --bogus" in j["message"], (rc, out))

        weird = 'a"b\\c\nd\te\x01f'
        rc, out, err = run_root(st, ["--json", "--user", weird], sh)
        j = one_json(out)
        check("%s: a message with quotes, backslash, newline, tab, control char → valid JSON, same text" % label,
              rc == 2 and j and weird in j["message"], (rc, out))

        rc, out, err = run_root(st, base + ["--json", "--gateway-fingerprint", "abc"], sh)
        j = one_json(out)
        check("%s: a malformed --gateway-fingerprint → exit 2" % label, rc == 2 and j and j["error"] == "usage", (rc, out))
        rc, out, err = run_root(st, base + ["--json", "--gateway-ca", "/nonexistent/ca.pem"], sh)
        j = one_json(out)
        check("%s: a missing --gateway-ca file → exit 2" % label, rc == 2 and j and "no such readable file" in j["message"],
              (rc, out))

        nomark = st.rstrip("\n")[:-len(" " + MARKER)] + "\n"
        rc, out, err = run_root(nomark, base + ["--json"], sh)
        j = one_json(out)
        check("%s: cut short before the marker → exit 4, JSON error=download" % label,
              rc == 4 and j and j["error"] == "download" and "not received completely" in j["message"], (rc, out))
        cut = st[:st.index("\nmain() {")] + "\n"
        rc, out, err = run_root(cut, base + ["--json"], sh)
        j = one_json(out)
        check("%s: cut short before main() even exists → still exit 4 + JSON (top-level trap)" % label,
              rc == 4 and j and j["error"] == "download", (rc, out, err[-200:]))

        rc, out, err = run_root(st, base + ["--json", "--help"], sh)
        j = one_json(out)
        check("%s: --help --json → usage on stderr, one JSON object" % label,
              rc == 0 and j and "Exit codes" in err and "nothing was installed" in j["message"], (rc, out))

        rc, out, err = run_root(st, base + ["--json"], sh, files={"stub_sleep": ""}, sig_after=0.7)
        j = one_json(out)
        check("%s: SIGTERM → exit 143, JSON error=interrupted" % label,
              rc == 143 and j and j["exit_code"] == 143 and j["error"] == "interrupted", (rc, out, err[-200:]))

        rc, out, err = run_root(st, base + ["--bogus"], sh)
        check("%s: without --json: same exit code, nothing on stdout but the usage" % label,
              rc == 2 and "{" not in out, (rc, out))


def json_str_checks(script):
    print("── json_str (POSIX sh) against json.loads")
    fn = section(script, "\njson_str() {", "\njson_or_null()")
    samples = ['plain', '', 'quote " here', 'back\\slash', 'new\nline', 'trail\n', '\ttab\r',
               ''.join(chr(i) for i in range(1, 32)), 'unicode → ş ț —', '{"x":1}', "a'b", '$HOME `id`']
    for label, sh in SHELLS:
        bad = []
        for s in samples:
            p = subprocess.run(sh + ["-c", fn + '\njson_str "$1"', "x", s], capture_output=True, timeout=20)
            try:
                got = json.loads(p.stdout.decode())
            except ValueError:
                got = None
            if got != s:
                bad.append((s, p.stdout[:80]))
        check("%s: json_str round-trips %d tricky strings" % (label, len(samples)), not bad, bad)


# ── 2. descărcările: curl real / python3 contra unui server TLS local ────────────────────────────

def make_pki(d):
    """Un CA, o frunză pentru localhost semnată de el, şi un al doilea CA (cel greşit)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    import ipaddress
    now = datetime.datetime.now(datetime.timezone.utc)

    def name(cn):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    def ca(cn):
        k = ec.generate_private_key(ec.SECP256R1())
        c = (x509.CertificateBuilder().subject_name(name(cn)).issuer_name(name(cn)).public_key(k.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
             .not_valid_after(now + datetime.timedelta(days=365))
             .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
             .sign(k, hashes.SHA256()))
        return k, c
    cak, cac = ca("wt-test-ca")
    _, wrongc = ca("wt-wrong-ca")
    lk = ec.generate_private_key(ec.SECP256R1())
    leaf = (x509.CertificateBuilder().subject_name(name("localhost")).issuer_name(cac.subject)
            .public_key(lk.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                                                        x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .sign(cak, hashes.SHA256()))
    pem = serialization.Encoding.PEM
    files = {"ca.pem": cac.public_bytes(pem), "wrong-ca.pem": wrongc.public_bytes(pem),
             "leaf.pem": leaf.public_bytes(pem),
             "leaf.key": lk.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())}
    for n, b in files.items():
        with open(os.path.join(d, n), "wb") as f:
            f.write(b)
    spki = leaf.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(spki).hexdigest()


SERVER = r'''
import http.server, os, ssl, sys
D = sys.argv[1]; PORT = int(sys.argv[2]); TOKEN = sys.argv[3]
FILES = {"/agent/ptyd.py": "ptyd.py", "/agent/shell-integration.sh": "shell-integration.sh",
         "/agent/plain": "plain.txt"}
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with open(os.path.join(D, "seen.log"), "a") as f:
            f.write("%s %s\n" % (self.path, self.headers.get("Authorization")))
        if self.path == "/agent/err500" and self.headers.get("Authorization") == "Bearer " + TOKEN:
            self.send_response(500); self.end_headers(); self.wfile.write(b"boom"); return
        name = FILES.get(self.path)
        if not name or self.headers.get("Authorization") != "Bearer " + TOKEN:
            self.send_response(404); self.end_headers(); self.wfile.write(b'{"detail":"Not Found"}'); return
        data = open(os.path.join(D, name), "rb").read()
        self.send_response(200); self.send_header("Content-Length", str(len(data))); self.end_headers()
        self.wfile.write(data)
    def log_message(self, *a):
        pass
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(os.path.join(D, "leaf.pem"), os.path.join(D, "leaf.key"))
srv = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), H)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
open(os.path.join(D, "ready"), "w").close()
srv.serve_forever()
'''


def start_local_server(d):
    """Serverul TLS pe 127.0.0.1, într-un fir din acest proces (doar citeşte fişiere din `d`)."""
    with open(os.path.join(d, "plain.txt"), "w") as f:
        f.write("PLAIN-OK\n")
    g = {"__name__": "srv"}
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    code = SERVER.replace("srv.serve_forever()", "")
    argv = sys.argv
    sys.argv = ["srv", d, str(port), TOKEN]
    try:
        exec(compile(code, "srv", "exec"), g)
    finally:
        sys.argv = argv
    threading.Thread(target=g["srv"].serve_forever, daemon=True).start()
    return g["srv"], port


def download_snippet(script, ca_pem, fp, url, out, insecure="false"):
    return ('set -eu\nTOKEN="%s"; INSECURE=%s; GW="https://localhost"; CA_PEM="%s"; GW_FP="%s"\n'
            'mkdir -p "$HOME/.webterm"\n' % (TOKEN, insecure, ca_pem, fp)
            + section(script, "# ── Downloads ──", "# ── Step 5: Python ──")
            + 'choose_fetcher\nprepare_downloads\necho "FETCHER=$FETCHER"\n'
            'fetch "%s" "%s" || fetch_failed $? "the test file"\necho FETCHED\n' % (url, out))


def tool_dir(tools):
    """Un PATH nou cu symlink-uri DOAR spre uneltele date (niciun fişier scris în el)."""
    b = new_dir()
    for t in tools:
        w = shutil.which(t)
        if w:
            os.symlink(w, os.path.join(b, t))
    return b


def download_checks(script):
    print("── downloads: --gateway-ca / --gateway-fingerprint (local TLS server, real curl and python3)")
    d = new_dir()
    good_fp = make_pki(d)
    srv, port = start_local_server(d)
    try:
        ca = open(os.path.join(d, "ca.pem")).read().strip()
        wrong = open(os.path.join(d, "wrong-ca.pem")).read().strip()
        url = "https://localhost:%d/agent/plain" % port
        common = ("sh", "mkdir", "mktemp", "rm", "cat", "grep", "sed", "awk", "tr", "python3")
        fetchers = []
        if shutil.which("curl"):
            fetchers.append(("curl", tool_dir(common + ("curl",))))
        fetchers.append(("python3", tool_dir(common)))
        for fname, bindir in fetchers:
            for label, ca_pem, fp, want in (
                    ("the right CA", ca, "", 0), ("a wrong CA", wrong, "", 4),
                    ("the right fingerprint", "", good_fp, 0), ("a wrong fingerprint", "", "0" * 64, 4),
                    ("right CA + right fingerprint", ca, good_fp, 0), ("right CA + wrong fingerprint", ca, "f" * 64, 4),
                    ("no CA, no fingerprint, INSECURE=false (self-signed)", "", "", 4)):
                home = new_dir()
                out = os.path.join(home, "got")
                p = subprocess.run([os.path.join(bindir, "sh"), "-c", download_snippet(script, ca_pem, fp, url, out)],
                                   env={"PATH": bindir, "HOME": home}, capture_output=True, text=True, timeout=60)
                got = open(out).read() if os.path.exists(out) else ""
                good = (p.returncode == 0 and got == "PLAIN-OK\n") if want == 0 else \
                       (p.returncode == want and got == "" and "did not pass the check" in p.stdout)
                check("%s, %s → %s" % (fname, label, "downloaded" if want == 0 else "refused, exit %d" % want),
                      good and ("FETCHER=" + ("python" if fname == "python3" else "curl")) in p.stdout,
                      (p.returncode, p.stdout[-400:], p.stderr[-300:]))
        seen = open(os.path.join(d, "seen.log")).read()
        check("every download carried the host token as a Bearer header", "Bearer " + TOKEN in seen
              and all(line.endswith("Bearer " + TOKEN) for line in seen.splitlines()), seen[-300:])
        # un 404 al gateway-ului (token necunoscut) = codul 5
        for fname, bindir in fetchers:
            home = new_dir()
            p = subprocess.run([os.path.join(bindir, "sh"), "-c",
                                download_snippet(script, ca, "", "https://localhost:%d/agent/nope" % port,
                                                 os.path.join(home, "x"))],
                               env={"PATH": bindir, "HOME": home}, capture_output=True, text=True, timeout=60)
            check("%s: the gateway answers 404 (unknown token) → exit 5" % fname,
                  p.returncode == 5 and "refused this host's token" in p.stdout, (p.returncode, p.stdout[-300:]))
        # pin-ul în forma lui curl (sha256//base64) calculat în awk
        fn = section(script, "\nhex_to_b64() {", "\n# A value inside double quotes")
        bad = []
        for h in (good_fp, "0" * 64, "f" * 64, hashlib.sha256(b"x").hexdigest()):
            p = subprocess.run(["sh", "-c", fn + '\nhex_to_b64 "$1"', "x", h], capture_output=True, text=True)
            if p.stdout.strip() != base64.b64encode(bytes.fromhex(h)).decode():
                bad.append((h, p.stdout))
        check("hex_to_b64 (awk) = base64 of the raw SHA-256", not bad, bad)
        wget_checks(script, d, port, ca, common)
        agent_verify_checks(script, d, port, ca)
    finally:
        srv.shutdown()
    return d, good_fp


def run_snippet(bindir, code):
    home = new_dir()
    p = subprocess.run([os.path.join(bindir, "sh"), "-c", code], env={"PATH": bindir, "HOME": home},
                       capture_output=True, text=True, timeout=60)
    return p, home


def wget_checks(script, d, port, ca, common):
    """GNU wget: ca_certificate se ADAUGĂ la CA-urile sistemului, deci cu --gateway-ca nu e folosit
    (un impostor cu certificat public ar primi tokenul); doar un 404 înseamnă „token refuzat"."""
    if not (shutil.which("wget") and b"GNU Wget" in subprocess.run(["wget", "--version"], capture_output=True).stdout):
        check("no GNU wget here: wget checks NOT run", True)
        return
    nopy = tuple(t for t in common if t != "python3")
    wonly = tool_dir(nopy + ("wget", "tail"))
    wpy = tool_dir(common + ("wget", "tail"))
    before = open(os.path.join(d, "seen.log")).read()
    p, home = run_snippet(wonly, download_snippet(script, ca, "", "https://localhost:%d/agent/plain" % port,
                                                  "/nonexistent/x"))
    check("wget only + --gateway-ca → refused before any download, exit 3, says why",
          p.returncode == 3 and "trusts the system CAs" in p.stdout and "FETCHER=" not in p.stdout
          and open(os.path.join(d, "seen.log")).read() == before, (p.returncode, p.stdout[-400:]))
    p, home = run_snippet(wpy, download_snippet(script, ca, "", "https://localhost:%d/agent/plain" % port,
                                                "/dev/null"))
    check("wget + python3 + --gateway-ca → python3 is used, not wget", "FETCHER=python" in p.stdout, p.stdout[-300:])
    for label, path, want, text in (
            ("200", "/agent/plain", 0, "FETCHED"),
            ("404 (unknown token)", "/agent/nope", 5, "refused this host's token"),
            ("500 (gateway error)", "/agent/err500", 4, "could not be downloaded")):
        out_home = new_dir()
        p, home = run_snippet(wonly, download_snippet(script, "", "", "https://localhost:%d%s" % (port, path),
                                                      os.path.join(out_home, "x"), insecure="true"))
        check("wget (self-signed, INSECURE=true): HTTP %s → exit %d" % (label, want),
              p.returncode == want and "FETCHER=wget" in p.stdout and text in p.stdout,
              (p.returncode, p.stdout[-400:], p.stderr[-200:]))


def agent_verify_checks(script, d, port, ca):
    """Pasul 6: ptyd.py descărcat e verificat în dosarul temporar; o sumă greşită nu şterge agentul vechi."""
    with open(os.path.join(d, "ptyd.py"), "w") as f:
        f.write("AGENT_VERSION = 4242\nprint('new agent')\n")
    good = hashlib.sha256(open(os.path.join(d, "ptyd.py"), "rb").read()).hexdigest()
    bindir = tool_dir(("sh", "mkdir", "mktemp", "rm", "cat", "grep", "sed", "awk", "tr", "python3", "curl",
                       "sha256sum", "cut", "head", "chmod", "mv"))
    fn = section(script, "\nfetch_and_verify_agent() {", "\ninstall_shell_integration() {")
    for label, sha in (("a mismatching", "0" * 64), ("the matching", good)):
        home = new_dir()
        os.makedirs(os.path.join(home, ".webterm"))
        write_new(os.path.join(home, ".webterm", "ptyd.py"), "OLD AGENT\n", 0o700)
        code = (download_snippet(script, ca, "", "https://localhost:%d/agent/plain" % port, "/dev/null")
                .replace('GW="https://localhost"', 'GW="https://localhost:%d"' % port)
                + 'AGENT_SHA256="%s"\nstep() { :; }\ngateway_pin() { echo PIN-STUB; exit 0; }\n' % sha
                + fn + "\nfetch_and_verify_agent\n")
        p = subprocess.run([os.path.join(bindir, "sh"), "-c", code], env={"PATH": bindir, "HOME": home},
                           capture_output=True, text=True, timeout=60)
        now = open(os.path.join(home, ".webterm", "ptyd.py")).read()
        if sha == good:
            check("step 6, %s SHA-256 → the new agent replaces the old one, version reported" % label,
                  p.returncode == 0 and "AGENT_VERSION = 4242" in now and "Agent: version 4242" in p.stdout,
                  (p.returncode, p.stdout[-400:], p.stderr[-300:]))
        else:
            check("step 6, %s SHA-256 → exit 4 and the agent already installed is left intact" % label,
                  p.returncode == 4 and now == "OLD AGENT\n" and "does not match" in p.stderr,
                  (p.returncode, now, p.stdout[-300:], p.stderr[-300:]))


def script_file_checks(script):
    """Rulat dintr-un fişier (`sudo sh evershell-install.sh`): fişierul însuşi nu poate fi scris de alţii
    şi aparţine root-ului sau celui care îl rulează. `--bogus` opreşte scriptul imediat DUPĂ
    verificare (exit 2 = acceptat, 6 = refuzat), deci nimic nu rulează mai departe pe host."""
    print("── the script file itself (mode, owner, symlink)")
    st = stub_script(script)
    for label, sh in SHELLS:
        if label == "busybox sh":
            continue        # applet-ul `id` al busybox ignoră `id`-ul fals (vezi mai sus)
        cases = [("a private file (0600, ours)", 0o600, None, None, False, 2),
                 ("a world-writable file (0666)", 0o666, None, None, False, 6),
                 ("a group-writable file (0620)", 0o620, None, None, False, 6),
                 ("a file of another user (uid 4242)", 0o600, 4242, None, False, 6),
                 ("a file of the sudo caller, as root (SUDO_UID=4242)", 0o600, 4242, "4242", False, 2),
                 ("a symlink to a private file", 0o600, None, None, True, 6)]
        for case, mode, owner, sudo_uid, link, want in cases:
            if owner is not None and REAL_UID != 0:
                continue    # un fişier al altui utilizator se poate crea (chown) doar ca root
            d = new_dir()
            b = os.path.join(d, "bin")
            os.makedirs(b)
            uid = "0" if sudo_uid else str(REAL_UID)
            write_new(os.path.join(b, "id"), '#!/bin/sh\ncase "$1" in -u) echo %s ;; -un|-nu) echo tester ;; esac\n' % uid)
            sd = os.path.join(d, "dl")
            os.makedirs(sd, 0o700)
            f = os.path.join(sd, "evershell-install.sh")
            write_new(f, st, 0o600)
            os.chmod(f, mode)
            if owner is not None:
                os.chown(f, owner, -1)
            run = f
            if link:
                run = os.path.join(sd, "link.sh")
                os.symlink(f, run)
            env = {"PATH": b + ":/usr/bin:/bin", "HOME": d}
            if sudo_uid:
                env["SUDO_UID"] = sudo_uid
            p = subprocess.run(sh + [run, "--json", "--bogus"], capture_output=True, text=True, env=env, cwd=d, timeout=60)
            j = one_json(p.stdout)
            check("%s: %s → exit %d" % (label, case, want), p.returncode == want and j is not None,
                  (p.returncode, p.stdout[-300:], p.stderr[-300:]))
        # --help merge din orice fişier (nu schimbă nimic)
        d = new_dir()
        f = os.path.join(d, "evershell-install.sh")
        write_new(f, st, 0o666)
        os.chmod(f, 0o666)
        p = subprocess.run(sh + [f, "--help"], capture_output=True, text=True, cwd=d, timeout=60)
        check("%s: --help still works from a world-writable file" % label, p.returncode == 0 and "Exit codes" in
              (p.stdout + p.stderr), (p.returncode, p.stderr[-300:]))


def agent_version_checks(script):
    """--json „agent_version" vine din ieşirea paşilor 5-8, nu dintr-o citire ca root a fişierului
    utilizatorului; o valoare care nu e un număr devine null."""
    print("── --json agent_version (from the output of steps 5-8)")
    for line, want in (("Agent: version 77", 77), ("Agent: version 7;id", None), ("Agent: version ", None)):
        st = stub_script(script).replace('echo "[7/8] Shell (stub)"', 'echo "%s"\necho "[7/8] Shell (stub)"' % line, 1)
        rc, out, err = run_root(st, ["--current-user", "--no-tmux", "--json"], ["dash"])
        j = one_json(out)
        check("%r → agent_version %r" % (line, want), rc == 0 and j and j["agent_version"] == want, (rc, out, err[-200:]))


def fifo_container_check(script):
    """Cu --json, root nu mai citeşte ~/.webterm/ptyd.py: un FIFO acolo (pus de userul agentului)
    blocase root-ul în `sed`. Doar în container (--network none)."""
    img = "python:3.11-slim"
    if not docker_ok() or not have_image(img):
        check("docker/image not available: FIFO check NOT run", True)
        return
    d = new_dir()
    os.chmod(d, 0o755)
    stub = ('mkdir -p "$HOME/.webterm"\nrm -f "$HOME/.webterm/ptyd.py"\nmkfifo "$HOME/.webterm/ptyd.py"\n'
            'echo "[5/8] Python (stub)"\necho "[6/8] Agent (stub)"\necho "Agent: version 77"\n'
            'echo "[7/8] Shell (stub)"\necho "[8/8] Service (stub)"\ntrue')
    i = script.index(BODY_OPEN) + len(BODY_OPEN)
    with open(os.path.join(d, "stub.sh"), "w") as f:
        f.write(script[:i] + stub + script[script.index(BODY_CLOSE, i):])
    cmd = ("timeout 60 sh -s -- --current-user --yes --no-tmux --json < /t/stub.sh > /tmp/o.json 2>/tmp/e.txt; "
           "echo \"RC=$?\"; echo '---JSON'; cat /tmp/o.json; echo '---TYPE'; stat -c %F /root/.webterm/ptyd.py; "
           "echo '---ERR'; tail -n 8 /tmp/e.txt")
    try:
        p = subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", "%s:/t:ro" % d, img, "sh", "-c", cmd],
                           capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired:
        check("FIFO in ~/.webterm/ptyd.py: finished in time", False, "timeout")
        return
    o = p.stdout
    rc = o.split("RC=", 1)[1].split("\n", 1)[0] if "RC=" in o else "?"
    j = one_json(o.split("---JSON\n", 1)[1].split("---TYPE", 1)[0]) if "---JSON\n" in o else None
    check("container: a FIFO at ~/.webterm/ptyd.py does not hang root's --json summary (exit 0, version 77)",
          rc == "0" and j and j["agent_version"] == 77 and "fifo" in o, (rc, o[-700:], p.stderr[-200:]))


# ── 3. instalarea completă, doar în containere (--network none) ───────────────────────────────────

def docker_ok():
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def have_image(img):
    if subprocess.run(["docker", "image", "inspect", img], capture_output=True).returncode == 0:
        return True
    return subprocess.run(["docker", "pull", "-q", img], capture_output=True, timeout=300).returncode == 0


def container_checks(script, pki_dir, good_fp):
    print("── full install in throwaway containers (--network none)")
    if not docker_ok():
        check("docker not available here: container install checks NOT run (CI has docker)", True)
        return
    d = new_dir()
    os.chmod(d, 0o755)
    for n in ("ca.pem", "wrong-ca.pem", "leaf.pem", "leaf.key"):
        shutil.copy(os.path.join(pki_dir, n), os.path.join(d, n))
    os.chmod(os.path.join(d, "leaf.key"), 0o644)
    with open(os.path.join(d, "ptyd.py"), "w") as f:
        f.write(core.agent_install_source())
    shutil.copy(config.AGENT_FILE.parent / "shell-integration.sh", os.path.join(d, "shell-integration.sh"))
    with open(os.path.join(d, "srv.py"), "w") as f:
        f.write(SERVER)
    inst = script.replace('GW="http://localhost:8000"', 'GW="https://localhost:8443"')
    inst = inst.replace('WS_URL="ws://localhost:8000/agent/ws"', 'WS_URL="wss://localhost:8443/agent/ws"')
    check("rendered script points at the in-container TLS gateway", 'GW="https://localhost:8443"' in inst
          and 'WS_URL="wss://localhost:8443/agent/ws"' in inst, inst[:200])
    with open(os.path.join(d, "install.sh"), "w") as f:
        f.write(inst)
    images = [("debian (dash)", "python:3.11-slim"), ("alpine (busybox sh)", "python:3.12-alpine")]
    for label, img in images:
        if not have_image(img):
            check("%s: image %s not available: NOT run" % (label, img), False, img)
            continue
        for case, args, want in (
                ("--gateway-ca", ["--gateway-ca", "/t/ca.pem"], 0),
                ("--gateway-fingerprint (right)", ["--gateway-fingerprint", good_fp.upper()], 0),
                ("--gateway-fingerprint (wrong)", ["--gateway-fingerprint", "ab" * 32], 4),
                ("--gateway-ca (wrong CA)", ["--gateway-ca", "/t/wrong-ca.pem"], 4)):
            # /t read-only; serverul scrie seen.log în /tmp/srv (copie)
            cmd = ("mkdir /tmp/srv && cp /t/* /tmp/srv/ && (python3 /tmp/srv/srv.py /tmp/srv 8443 %s &) && "
                   "i=0; while [ ! -f /tmp/srv/ready ] && [ $i -lt 50 ]; do sleep 0.2; i=$((i+1)); done; "
                   "sh -s -- --current-user --yes --no-tmux --json %s < /t/install.sh > /tmp/out.json 2>/tmp/err.txt; "
                   "echo \"RC=$?\"; echo '---JSON'; cat /tmp/out.json; echo '---CFG'; cat /root/.webterm/agent.json 2>/dev/null; "
                   "echo '---ERR'; tail -n 12 /tmp/err.txt; echo '---SEEN'; cat /tmp/srv/seen.log"
                   % (TOKEN, " ".join(args)))
            try:
                p = subprocess.run(["docker", "run", "--rm", "--network", "none", "-e", "WEBTERM_NO_SHELL_INTEGRATION=0",
                                    "-v", "%s:/t:ro" % d, img, "sh", "-c", cmd],
                                   capture_output=True, text=True, timeout=240)
            except subprocess.TimeoutExpired:
                check("%s %s: finished in time" % (label, case), False, "timeout")
                continue
            o = p.stdout
            rc = o.split("RC=", 1)[1].split("\n", 1)[0] if "RC=" in o else "?"
            js = o.split("---JSON\n", 1)[1].split("---CFG", 1)[0] if "---JSON\n" in o else ""
            cfg = o.split("---CFG\n", 1)[1].split("---ERR", 1)[0].strip() if "---CFG\n" in o else ""
            seen = o.split("---SEEN\n", 1)[1] if "---SEEN\n" in o else ""
            j = one_json(js)
            check("%s %s: exit %d and one JSON object on stdout" % (label, case, want),
                  rc == str(want) and j is not None and j["exit_code"] == want, (rc, js, o[-900:], p.stderr[-300:]))
            if want == 0 and j:
                try:
                    c = json.loads(cfg)
                except ValueError:
                    c = {}
                check("%s %s: agent.json = insecure + the gateway's SPKI pin (no TOFU)" % (label, case),
                      c.get("insecure") is True and c.get("cert_pins") == [good_fp] and c.get("token") == TOKEN, cfg)
                check("%s %s: JSON reports user, home, agent version and the 8 steps" % (label, case),
                      j["ok"] and j["user"] == "root" and j["home"] == "/root"
                      and j["agent_version"] == int(core.agent_install_source().split("AGENT_VERSION = ")[1].split()[0])
                      and len(j["steps"]) == 8, j)
                check("%s %s: ptyd.py and shell-integration.sh fetched with the host token" % (label, case),
                      "/agent/ptyd.py Bearer " + TOKEN in seen and "/agent/shell-integration.sh Bearer " + TOKEN in seen,
                      seen)
            elif j:
                check("%s %s: JSON error=download, no agent.json written" % (label, case),
                      j["error"] == "download" and not cfg, (j, cfg))
    alpine_adduser_check(d)


def alpine_adduser_check(d):
    """Alpine nu are useradd (doar `adduser` din BusyBox) şi nici runuser/sudo. Calea implicită ca
    root fără terminal trebuie să creeze userul dedicat cu `adduser -D`. runuser-ul lipsă e înlocuit
    DOAR în container cu un stub peste `su` din BusyBox (pe un Alpine real: apk add runuser)."""
    img = "python:3.12-alpine"
    if not have_image(img):
        check("alpine adduser: image not available: NOT run", False, img)
        return
    with open(os.path.join(d, "runuser"), "w") as f:      # dosarul testului (montat /t), nu hostul
        f.write("#!/bin/sh\nu=$2; shift 3; exec su -s /bin/sh -c 'exec \"$@\"' -- \"$u\" sh \"$@\"\n")
    cmd = ("mkdir /tmp/srv && cp /t/* /tmp/srv/ && (python3 /tmp/srv/srv.py /tmp/srv 8443 %s &) && "
           "cp /t/runuser /usr/local/bin/runuser && chmod 755 /usr/local/bin/runuser && "
           "i=0; while [ ! -f /tmp/srv/ready ] && [ $i -lt 50 ]; do sleep 0.2; i=$((i+1)); done; "
           "command -v useradd >/dev/null && echo HAS-USERADD; "
           "sh -s -- --no-tmux --json --gateway-ca /t/ca.pem < /t/install.sh > /tmp/out.json 2>/tmp/err.txt; "
           "echo \"RC=$?\"; echo '---JSON'; cat /tmp/out.json; echo '---PW'; grep '^webterm:' /etc/passwd; "
           "grep '^webterm:' /etc/shadow | cut -d: -f2 | cut -c1; stat -c '%%U %%a' /home/webterm /home/webterm/.webterm/agent.json; "
           "echo '---ERR'; tail -n 15 /tmp/err.txt" % TOKEN)
    try:
        p = subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", "%s:/t:ro" % d, img, "sh", "-c", cmd],
                           capture_output=True, text=True, timeout=240)
    except subprocess.TimeoutExpired:
        check("alpine adduser: finished in time", False, "timeout")
        return
    o = p.stdout
    rc = o.split("RC=", 1)[1].split("\n", 1)[0] if "RC=" in o else "?"
    j = one_json(o.split("---JSON\n", 1)[1].split("---PW", 1)[0]) if "---JSON\n" in o else None
    pw = o.split("---PW\n", 1)[1].split("---ERR", 1)[0] if "---PW\n" in o else ""
    check("alpine: no useradd on the image (the case being tested)", "HAS-USERADD" not in o, o[:200])
    check("alpine, root, no terminal, no --user: exit 0, user webterm created with BusyBox adduser",
          rc == "0" and j and j["user"] == "webterm" and j["home"] == "/home/webterm"
          and "the user webterm was created" in j["changed"], (rc, j, o[-900:]))
    lines = pw.split("\n")
    check("alpine: webterm has /home/webterm, a locked password, owns its home; agent.json is its, 0600",
          len(lines) >= 4 and ":/home/webterm:" in lines[0] and lines[1] in ("!", "*")
          and lines[2].startswith("webterm ") and lines[3] == "webterm 600", pw)


async def main():
    config.ensure_dirs()
    security.init_crypto(config.load_secret())
    script = api._install_script_for(TOKEN)
    try:
        check("the rendered installer parses under dash", subprocess.run(["dash", "-n"], input=script.encode()).returncode == 0)
        root_part_checks(script)
        json_str_checks(script)
        script_file_checks(script)
        agent_version_checks(script)
        fifo_container_check(script)
        pki_dir, good_fp = download_checks(script)
        container_checks(script, pki_dir, good_fp)
    finally:
        shutil.rmtree(SP, ignore_errors=True)
    print(f"\n{ok}/{total} passed")
    return ok == total


if __name__ == "__main__":
    sys.exit(0 if asyncio.run(main()) else 1)
