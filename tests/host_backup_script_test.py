"""scripts/backup.sh + scripts/restore.sh pe volume 3.7 şi 3.8 (criptare la repaus, INV-14).

Recenzia PR4 (H2/H3/M5): pe un volum protejat arhiva o scrie gateway-ul (`python3 -m app.hostops
backup`, în imaginea app-ului), iar restore-ul o verifică şi o pune în staging tot cu codul
gateway-ului, sub lock-ul volumului; boot-ul o aplică. Aici rulăm scripturile cu un `docker` FALS pe
PATH: „imaginea app-ului" e python-ul local cu gateway/ pe PYTHONPATH (exact codul din repo), iar
/data e un director temporar (WEBTERM_DATA_DIR). Nu atinge niciun volum, container sau Docker real.

Scenarii:
  * backup legacy (3.7): tar.gz cu `secret`, fără `.lock`;
  * backup protejat: .wtbk (WTBK2 → WTS1) scris de gateway, cu app-ul pornit (`docker exec`, lock-ul
    ţinut de „gateway") şi oprit (container nou fără reţea, cheia montată read-only, nicio
    `--env-file`); verificat înainte de publicare; fără parolă / app nesănătos / cheie dată ca
    valoare cu app-ul oprit / lock ocupat → refuz, nicio arhivă;
  * hardlink spre master.key în transcripts/ (volum „reduced") → conţinutul cheii nu intră;
  * restore protejat cu cheia bună → staging + boot „protected" cu datele sursei; `.lock` neatins;
  * cheie greşită / „n" / lock ocupat / `docker ps` eşuat / alt container pe volum → refuz, volum
    neschimbat, app-ul repornit doar când îl opriserăm;
  * staging terminat necunoscut → app-ul NU e repornit;
  * arhivă 3.7 pe volum legacy (ca înainte) şi pe volum protejat (doar cu --legacy-import);
  * reduced pe acelaşi volum → master.key rămâne (acelaşi inode);
  * tar.gz făcute de mână (secret + keys.wtk, master.key, nume dublat) → refuz;
  * --verify; hostops direct: digest greşit → refuz; verify nu scrie nimic în volum."""
import base64
import hashlib
import inspect
import io
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
GATEWAY = os.path.join(REPO, "gateway")
sys.path.insert(0, GATEWAY)
for _v in ("WEBTERM_MASTER_KEY_FILE", "WEBTERM_MASTER_KEY", "WEBTERM_KEY_IN_VOLUME"):
    os.environ.pop(_v, None)
_BOOT_DIR = tempfile.mkdtemp(prefix="wt-hostbk-boot-")
os.environ["WEBTERM_DATA_DIR"] = _BOOT_DIR
os.environ.setdefault("WEBTERM_PUBLIC_URL", "http://127.0.0.1:8000")

from app import backup, bootkeys, config, hostops, keys  # noqa: E402

ok = 0
total = 0
PASS = "parola-arhivei-host"
FOREIGN_DB = b""


def check(name, cond, detail=""):
    global ok, total
    total += 1
    ok += 1 if cond else 0
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + ("" if cond else f"  --  {str(detail)[-900:]}"))


FAKE_DOCKER = r'''#!%(py)s
import os, sys
F = os.environ["FAKE_DIR"]
a = sys.argv[1:]
with open(os.path.join(F, "calls"), "a") as f:
    f.write(" ".join(a) + "\n")


def rd(n, default=""):
    p = os.path.join(F, n)
    return open(p).read() if os.path.exists(p) else default


def wr(n, v):
    open(os.path.join(F, n), "w").write(v)


def vol(name):
    return os.path.join(F, "vol", name)


CID = rd("app_cid").strip()
AVOL = rd("app_vol").strip()
RUNNING = rd("app_running", "true").strip()
GW = os.environ["FAKE_GATEWAY"]


def base_env():
    return {k: v for k, v in os.environ.items() if not k.startswith(("WT_", "WEBTERM_"))}


HOSTOPS_MAIN = "\nimport sys\nfrom app import hostops\nsys.exit(hostops.main(sys.argv[1:]))\n"
if a[:1] == ["compose"]:
    sys.exit(0)
if a[:1] in (["image"], ["pull"], ["logs"]):
    sys.exit(0)
if a[:2] == ["volume", "inspect"]:
    if "--format" in a and "Mountpoint" in a[a.index("--format") + 1]:
        v = a[-1]
        if not os.path.isdir(vol(v)):
            sys.exit(1)
        print(vol(v))
        sys.exit(0)
    sys.exit(0 if os.path.isdir(vol(a[2])) else 1)
if a[:2] == ["volume", "ls"]:
    print("\n".join(sorted(os.listdir(os.path.join(F, "vol")))))
    sys.exit(0)
if a[:1] == ["rm"]:
    sys.exit(0)
if a[:1] == ["version"]:
    # L-b: API-ul daemonului doar când testul îl cere (altfel „vechi" → bind)
    api = rd("docker_api").strip()
    if not api:
        sys.exit(1)
    print(api)
    sys.exit(0)
if a[:1] == ["ps"] and any(x.startswith("label=") for x in a):
    # L2/L-a: ajutoarele „rămase": `helpers` = linii „ID VOLUM PID"; filtrele de etichetă sunt EXACTE
    want = dict(x[len("label="):].split("=", 1) for x in a if x.startswith("label="))
    out = []
    for line in rd("helpers").splitlines():
        if not line.strip():
            continue
        cid, v, pid = line.split()
        lab = {"webterm.bk.volume": v, "webterm.bk.pid": pid}
        if all(lab.get(k) == val for k, val in want.items()):
            out.append(cid)
    print("\n".join(out))
    sys.exit(0)
if a[:1] == ["ps"]:
    if rd("ps_fail"):
        sys.exit(1)
    flt = [x.split("=", 1)[1] for x in a if x.startswith("volume=")]
    want = flt[0] if flt else None
    out = []
    if CID and (want is None or want == AVOL) and ("-a" in a or RUNNING == "true"):
        out.append(CID)
    if want == AVOL:
        out += [x for x in rd("others").split() if x]
    print("\n".join(out))
    sys.exit(0)
if a[:1] in (["stop"], ["start"]):
    wr("app_running", "true" if a[0] == "start" else "false")
    sys.exit(0)
if a[:1] == ["inspect"]:
    fmt = a[a.index("--format") + 1] if "--format" in a else a[a.index("-f") + 1]
    if a[-1] != CID:
        sys.exit(1)
    if '"/data"' in fmt:
        print(AVOL)
    elif "com.docker.compose.service" in fmt:
        print("app")
    elif fmt == "{{.Image}}":
        print("sha256:fakeapp")
    elif "Config.Env" in fmt:
        sys.stdout.write(rd("app_env"))
    elif "{{.Type}}" in fmt:
        sys.stdout.write(rd("app_mounts"))
    elif "State.Running}}|" in fmt:
        print("%%s|%%s" %% (RUNNING, rd("app_health", "healthy").strip() if RUNNING == "true" else ""))
    elif "State.Running" in fmt:
        print(RUNNING)
    elif "Health.Status" in fmt:
        print(rd("app_health", "healthy").strip() if RUNNING == "true" else "exited")
    sys.exit(0)
if a[:1] == ["exec"]:
    env = base_env()
    i = 1
    while a[i].startswith("-"):
        if a[i] == "-e":
            k = a[i + 1]
            if k in os.environ:
                env[k] = os.environ[k]
            i += 2
        elif a[i] == "-u":
            i += 2
        else:
            i += 1
    if a[i] != CID or RUNNING != "true":
        sys.exit(1)
    for line in rd("app_env").splitlines():
        k, _, v = line.partition("=")
        env[k] = v
    env.update(PYTHONPATH=GW, WEBTERM_DATA_DIR=vol(AVOL))
    rest = a[i + 1:]
    if rd("hostops_pre") and rest[1:3] == ["-m", "app.hostops"]:
        rest = rest[:1] + ["-c", rd("hostops_pre") + HOSTOPS_MAIN] + rest[3:]
    os.execve(sys.executable, [sys.executable] + rest[1:], env)
if a[:1] != ["run"]:
    print("fake docker: unexpected %%s" %% a, file=sys.stderr)
    sys.exit(9)
VAL = {"-v", "-e", "--entrypoint", "--env-file", "--volumes-from", "--user", "-u", "--network", "-w", "--name",
       "--label", "--mount"}
env = base_env()
MAP = {"/data": "WT_DATA", "/out": "WT_OUT", "/in": "WT_IN"}
MOUNTS = {}                 # destinaţia din container → calea pe host (argumentele hostops se traduc)
entry, i = None, 1
while i < len(a):
    o = a[i]
    if o in VAL:
        v = a[i + 1]
        i += 2
        if o == "-v":
            src, dst = v.split(":")[:2]
            if not src.startswith("/"):
                src = vol(src)
            if dst in MAP:
                env[MAP[dst]] = src
            if dst == "/data":
                env["WEBTERM_DATA_DIR"] = src
            if dst == "/data/.ctl":
                # DOAR .ctl montat (scriitorul de set viu): în fals, directorul de date = părintele
                env["WEBTERM_DATA_DIR"] = os.path.dirname(src.rstrip("/"))
            MOUNTS[dst] = src
        elif o == "-e":
            k, _, val = v.partition("=")
            if "=" in v:
                env[k] = val
            elif k in os.environ:
                env[k] = os.environ[k]
        elif o == "--mount":
            kv = dict(x.split("=", 1) for x in v.split(",") if "=" in x)
            if kv.get("type") == "volume" and kv.get("target") == "/data/.ctl":
                env["WEBTERM_DATA_DIR"] = vol(kv["source"])
                MOUNTS["/data/.ctl"] = os.path.join(vol(kv["source"]), kv.get("volume-subpath", ""))
        elif o == "--env-file":
            sys.exit("fake docker: --env-file is not allowed (M5)")
        elif o == "--entrypoint":
            entry = v
        continue
    if o.startswith("-"):
        i += 1
        continue
    break
image, rest = a[i], a[i + 1:]
if entry != "python3":
    sys.exit(0)
for k in list(env):
    if env[k] in MOUNTS:            # M4: o cale din container în mediu (fișierul parolei) → calea pe host
        env[k] = MOUNTS[env[k]]
for k, x in enumerate(rest):
    for dst in sorted(MOUNTS, key=len, reverse=True):
        if dst != "/data" and (x == dst or x.startswith(dst + "/")):
            rest[k] = MOUNTS[dst] + x[len(dst):]
            break
if image == "sha256:fakeapp":
    env["PYTHONPATH"] = GW
    if rest[:2] == ["-m", "app.hostops"] and rest[2:3] == ["stage-restore"] and rd("stage_crash"):
        sys.exit(137)
    if rest[:2] == ["-m", "app.hostops"] and rest[2:3] == ["stage-restore"] and rd("stage_fsync_fail"):
        # R-M1: fsync-ul directorului eşuează DUPĂ rename-ul flagului (EIO injectat în codul real)
        rest = ["-c", "import sys\nfrom app import backup, hostops\nst = {'on': False}\no = backup._fsync\n"
                "def fs(fd):\n    if st['on']:\n        raise OSError(5, 'injected EIO')\n    return o(fd)\n"
                "def fault(n):\n    if n == 'flag:renamed':\n        st['on'] = True\n"
                "backup._fsync = fs\nbackup._fault = fault\nsys.exit(hostops.main())"] + rest[2:]
    elif rd("hostops_pre") and rest[:2] == ["-m", "app.hostops"]:
        rest = ["-c", rd("hostops_pre") + HOSTOPS_MAIN] + rest[2:]
os.execve(sys.executable, [sys.executable] + rest, env)
'''


class Env:
    def __init__(self):
        self.base = tempfile.mkdtemp(prefix="wt-hostbk-")
        self.fake = os.path.join(self.base, "fake")
        os.makedirs(os.path.join(self.fake, "bin"))
        os.makedirs(os.path.join(self.fake, "vol"))
        d = os.path.join(self.fake, "bin", "docker")
        with open(d, "w") as f:
            f.write(FAKE_DOCKER % {"py": sys.executable})
        os.chmod(d, 0o755)
        df = os.path.join(self.fake, "bin", "df")
        with open(df, "w") as f:
            # df fals doar când testul îl cere (df_avail); altfel cel real
            f.write('#!/bin/sh\nif [ -f "$FAKE_DIR/df_avail" ]; then echo Avail; cat "$FAKE_DIR/df_avail"; exit 0; fi\n'
                    'PATH=/usr/bin:/bin exec df "$@"\n')
        os.chmod(df, 0o755)
        st = os.path.join(self.fake, "bin", "stat")
        with open(st, "w") as f:
            # R-M1/R-L1: dispozitivul destinaţiei fals doar când testul îl cere (out_dev)
            f.write('#!/bin/sh\nif [ -f "$FAKE_DIR/out_dev" ] && [ "$1" = "-c" ] && [ "$2" = "%d" ]; then '
                    'cat "$FAKE_DIR/out_dev"; exit 0; fi\nPATH=/usr/bin:/bin exec stat "$@"\n')
        os.chmod(st, 0o755)
        s = os.path.join(self.fake, "bin", "sleep")
        with open(s, "w") as f:
            f.write("#!/bin/sh\nexit 0\n")
        os.chmod(s, 0o755)
        # copii ale scripturilor, FĂRĂ host-health.sh lângă ele (nu scriem statusuri nicăieri)
        self.scripts = os.path.join(self.base, "scripts")
        os.makedirs(self.scripts)
        for sc in ("backup.sh", "restore.sh"):
            shutil.copy(os.path.join(REPO, "scripts", sc), self.scripts)
        self.out = os.path.join(self.base, "out")
        self.inst = os.path.join(self.base, "inst")
        os.makedirs(self.inst)
        self.keys = os.path.join(self.base, "keys")
        os.makedirs(self.keys)

    def vol(self, name):
        return os.path.join(self.fake, "vol", name)

    def key_file(self, name):
        p = os.path.join(self.keys, name)
        with open(p, "wb") as f:
            f.write(base64.b64encode(os.urandom(32)) + b"\n")
        os.chmod(p, 0o400)
        return p

    def put(self, name, value):
        p = os.path.join(self.fake, name)
        if value is None:
            if os.path.exists(p):
                os.unlink(p)
        else:
            open(p, "w").write(value)

    def app(self, vol, env_lines=(), cid="cid-app", running=True, health="healthy", mounts=None):
        self.put("app_vol", vol)
        self.put("app_env", "".join(x + "\n" for x in env_lines))
        self.put("app_cid", cid)
        self.put("app_running", "true" if running else "false")
        self.put("app_health", health)
        if mounts is None:
            mounts = "bind||%s|%s\n" % (self.keys, self.keys)   # cheia: aceeaşi cale „în container"
        self.put("app_mounts", mounts)
        for n in ("others", "ps_fail", "stage_crash", "stage_fsync_fail", "hostops_pre", "df_avail", "out_dev"):
            self.put(n, None)

    def state(self, name):
        p = os.path.join(self.fake, name)
        return open(p).read().strip() if os.path.exists(p) else ""

    def calls(self):
        p = os.path.join(self.fake, "calls")
        return open(p).read() if os.path.exists(p) else ""

    def reset_calls(self):
        p = os.path.join(self.fake, "calls")
        if os.path.exists(p):
            os.unlink(p)

    def env(self, extra=None):
        env = {k: v for k, v in os.environ.items() if not k.startswith(("WEBTERM_", "WT_"))}
        env.update({"PATH": os.path.join(self.fake, "bin") + ":" + os.environ["PATH"],
                    "FAKE_DIR": self.fake, "FAKE_GATEWAY": GATEWAY,
                    "WEBTERM_BACKUP_DIR": self.out, "WEBTERM_UID": "%d:%d" % (os.getuid(), os.getgid()),
                    # L-d: fișierul parolei sub un director de test, nu sub /run/webterm-backup al mașinii
                    "WEBTERM_BACKUP_RUN_DIR": os.path.join(self.base, "run")})
        env.update(extra or {})
        return env

    def run(self, script, *args, extra=None, stdin=""):
        self.reset_calls()
        p = subprocess.run(["bash", os.path.join(self.scripts, script), *args], cwd=self.inst,
                           env=self.env(extra), input=stdin, capture_output=True, text=True, timeout=180)
        return p.returncode, p.stdout + p.stderr


def make_db(path, email="a@b.c"):
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE users(id INTEGER PRIMARY KEY, email TEXT, created REAL)")
    for t in ("hosts", "sessions"):
        con.execute("CREATE TABLE %s(id INTEGER PRIMARY KEY, cred_encrypted TEXT)" % t)
    con.execute("CREATE TABLE app_settings(key TEXT PRIMARY KEY, value TEXT)")
    con.execute("INSERT INTO users(email, created) VALUES(?, 1000)", (email,))
    con.commit()
    con.close()


def _foreign_db():
    """Un DB valid cu o valoare de seif criptată sub o cheie pe care arhiva NU o poartă (R-H2)."""
    from cryptography.fernet import Fernet
    d = tempfile.mkdtemp(prefix="wt-hostbk-fdb-")
    p = os.path.join(d, "webterm.db")
    make_db(p, email="strain@x")
    con = sqlite3.connect(p)
    tok = Fernet(base64.urlsafe_b64encode(os.urandom(32))).encrypt(b"pw").decode()
    con.execute("INSERT INTO hosts(cred_encrypted) VALUES(?)", (tok,))
    con.commit()
    con.close()
    raw = open(p, "rb").read()
    shutil.rmtree(d, ignore_errors=True)
    return raw


def signing_pair():
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    priv = Ed25519PrivateKey.generate()
    pem = priv.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())
    return pem, (priv.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex() + "\n").encode()


def common_files(d, email):
    make_db(os.path.join(d, "webterm.db"), email)
    k, p = signing_pair()
    open(os.path.join(d, "agent-signing.key"), "wb").write(k)
    open(os.path.join(d, "agent-signing.pub"), "wb").write(p)
    os.makedirs(os.path.join(d, "transcripts"), exist_ok=True)
    open(os.path.join(d, "transcripts", "s1.out"), "w").write("x" * 10)


def legacy_volume(e, name, email="legacy@x"):
    d = e.vol(name)
    os.makedirs(d)
    common_files(d, email)
    with open(os.path.join(d, "secret"), "wb") as f:
        f.write(os.urandom(32))
    open(os.path.join(d, ".lock"), "w").write("")
    return d


def protected_volume(e, name, key=None, in_volume=False, email="prot@x"):
    d = e.vol(name)
    os.makedirs(d)
    env = {"WEBTERM_KEY_IN_VOLUME": "1"} if in_volume else {"WEBTERM_MASTER_KEY_FILE": key}
    res = keys.boot(d, env)
    res.lock.release()
    common_files(d, email)
    return d


def tree(d):
    out = {}
    for base, dirs, files in os.walk(d):
        for n in dirs + files:
            p = os.path.join(base, n)
            st = os.lstat(p)
            h = hashlib.sha256(open(p, "rb").read()).hexdigest() if stat.S_ISREG(st.st_mode) else ""
            out[os.path.relpath(p, d)] = (stat.S_IFMT(st.st_mode), h, st.st_ino)
    # directorul de lucru al backup-ului (backups/.work, temporarele de pe volum) nu e dată: rămâne
    # GOL după orice operaţie — orice fişier lăsat în el apare mai departe ca diferenţă
    if "backups/.work" in out and not any(k.startswith("backups/.work/") for k in out):
        del out["backups/.work"]
    if "backups" in out and not any(k.startswith("backups/") for k in out):
        del out["backups"]
    return out


def data_tree(d):
    # ce contează pentru date: fără lacăte (create la prima utilizare, niciodată scrise); lacătul
    # operaţiilor de restore (backups/.restore.lock) îl ia şi un staging în flux refuzat la capăt
    out = {k: v for k, v in tree(d).items() if k not in (".lock", ".maint.lock", "backups/.restore.lock")}
    if "backups" in out and not any(k.startswith("backups/") for k in out):
        del out["backups"]
    return out


def names(archive):
    with tarfile.open(archive) as t:
        return {m.name.split("/", 1)[0] for m in t.getmembers()}


def newest(e):
    arcs = sorted((os.path.join(e.out, n) for n in os.listdir(e.out)), key=os.path.getmtime)
    return arcs[-1]


def backup_run(e, vol, extra=None, plaintext_ok=True):
    if os.path.isdir(e.out):
        shutil.rmtree(e.out)
    x = {"WEBTERM_VOLUME": vol}
    if plaintext_ok:
        x["WEBTERM_BACKUP_ALLOW_PLAINTEXT"] = "1"
    x.update(extra or {})
    return e.run("backup.sh", extra=x)


def craft(path, members):
    """O arhivă tar.gz făcută de mână: [(nume, octeţi)] (un nume poate apărea de două ori)."""
    with tarfile.open(path, "w:gz") as t:
        for n, data in members:
            ti = tarfile.TarInfo(n)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
    return path


def boot_check(d, env):
    """Boot-ul real al gateway-ului pe volumul restaurat (aplică setul din staging) → (mode, email)."""
    config.DATA_DIR = Path(d)
    config.DB_PATH = config.DATA_DIR / "webterm.db"
    config.TRANSCRIPT_DIR = config.DATA_DIR / "transcripts"
    config.ARCHIVE_DIR = config.TRANSCRIPT_DIR / "arhiva"
    try:
        res = bootkeys.prepare(env, data_dir=d)
        mode = res.state.mode
        applied = bootkeys.STATE.get("restore_applied")
    except Exception as ex:                       # noqa: BLE001
        return "refused: %s" % ex, None, None
    finally:
        bootkeys.release()
    email = sqlite3.connect(os.path.join(d, "webterm.db")).execute("SELECT email FROM users").fetchone()[0]
    return mode, email, applied


def hold_lock(d):
    return keys.acquire_lock(d)


PE = {"WEBTERM_BACKUP_PASSPHRASE": PASS}


def test_backup(e):
    print("── backup.sh: legacy, protejat (live / oprit), refuzuri")
    import threading
    directory = legacy_volume(e, "leg")
    writer = sqlite3.connect(os.path.join(directory, "webterm.db"), check_same_thread=False)
    writer.execute("BEGIN EXCLUSIVE")
    # Ţinem baza blocată peste busy_timeout ca snapshotul să aibă nevoie de reîncercare.
    release = threading.Timer(8, writer.close)
    release.start()
    try:
        rc, out = backup_run(e, "leg")
    finally:
        release.join()
    arc = newest(e) if rc == 0 else ""
    check("legacy: arhiva are secret + DB + cheia de semnare, nu .lock",
          rc == 0 and {"webterm.db", "secret", "agent-signing.key", "transcripts"} <= names(arc)
          and ".lock" not in names(arc), out)
    check("…avertismentul spune că arhiva ţine cheia seifului", "vault key (data/secret)" in out, out)

    kf = e.key_file("prot.key")
    d = protected_volume(e, "prot", kf)
    e.app("prot", ["WEBTERM_MASTER_KEY_FILE=" + kf])
    gw = hold_lock(d)                               # „gateway-ul" ţine .lock
    try:
        rc, out = backup_run(e, "prot", PE)
    finally:
        gw.release()
    arc = newest(e) if rc == 0 else ""
    raw = open(arc, "rb").read() if arc else b""
    check("protejat, app pornit: .wtbk scris de gateway (docker exec), criptat WTBK2 (în flux)",
          rc == 0 and arc.endswith(".wtbk") and raw[:5] == b"WTBK2" and "exec -i" in e.calls(), out + e.calls())
    check("…verificat înainte de publicare, fără temporar rămas, mod 0600",
          "(verified)" in out and os.listdir(e.out) == [os.path.basename(arc)]
          and stat.S_IMODE(os.stat(arc).st_mode) == 0o600, (out, os.listdir(e.out) if os.path.isdir(e.out) else None))
    check("…spune că cheia master NU e în arhivă şi unde stă", "master key is NOT in this archive" in out
          and "secrets/master-key/master.key" in out, out)
    inner = backup.decrypt(raw, PASS) if raw else b""
    check("…în interior un WTS1 (nu un tar cu shell-ul)", inner[:4] == b"WTS1", inner[:8])

    e.app("prot", ["WEBTERM_MASTER_KEY_FILE=" + kf], running=False)
    rc, out = backup_run(e, "prot", PE)
    calls = e.calls()
    arc = newest(e) if rc == 0 else ""
    check("protejat, app oprit: container nou, fără reţea, cheia montată read-only, fără --env-file",
          rc == 0 and arc.endswith(".wtbk") and "--network none" in calls and "run --rm -i --init --name" in calls
          and ("%s:%s:ro" % (e.keys, e.keys)) in calls and "--env-file" not in calls
          and "exec " not in calls, out + calls)
    # R-L1: acelaşi nume (aceeaşi secundă) → a doua rulare refuză, prima arhivă rămâne neatinsă
    ds = os.path.join(e.fake, "bin", "date")
    with open(ds, "w") as f:
        f.write('#!/bin/sh\n[ -n "$FAKE_STAMP" ] && [ "$1" = "+%Y%m%d-%H%M%S" ] && { echo "$FAKE_STAMP"; exit 0; }\n'
                'exec /usr/bin/date "$@"\n')
    os.chmod(ds, 0o755)
    shutil.rmtree(e.out, ignore_errors=True)
    x = dict(PE, WEBTERM_VOLUME="prot", FAKE_STAMP="20260101-000000")
    rc1, out1 = e.run("backup.sh", extra=x)
    first = newest(e) if rc1 == 0 else ""
    b1 = open(first, "rb").read() if first else b""
    rc2, out2 = e.run("backup.sh", extra=x)
    os.unlink(ds)
    check("R-L1: două backup-uri cu acelaşi nume → al doilea refuză, primul neatins, niciun temporar",
          rc1 == 0 and rc2 != 0 and "already exists" in out2 and open(first, "rb").read() == b1
          and os.listdir(e.out) == [os.path.basename(first)], (out1[-300:], out2[-300:], os.listdir(e.out)))
    # RC-L1: un director apare la numele final DUPĂ verificarea „există deja” (simulat la primul
    # `sync` al temporarului) → `ln -T` refuză; nimic nu e publicat înăuntrul lui
    ss = os.path.join(e.fake, "bin", "sync")
    with open(ss, "w") as f:
        f.write('#!/bin/sh\nfor a in "$@"; do case "$a" in *.wtbk.tmp)\n'
                '  b=$(basename "$a"); s=${b#.webterm-}; s=${s%.*.wtbk.tmp}\n'
                '  mkdir -p "$(dirname "$a")/webterm-$s.wtbk" ;; esac; done\nexec /usr/bin/sync "$@"\n')
    os.chmod(ss, 0o755)
    shutil.rmtree(e.out, ignore_errors=True)
    rc, out = e.run("backup.sh", extra=dict(PE, WEBTERM_VOLUME="prot"))
    os.unlink(ss)
    inside = [n for n in os.listdir(e.out) if os.path.isdir(os.path.join(e.out, n))]
    check("RC-L1: un director apărut la numele final → refuz, nimic publicat în el, niciun temporar",
          rc != 0 and "could not publish" in out and len(inside) == 1 and inside[0].endswith(".wtbk")
          and os.listdir(os.path.join(e.out, inside[0])) == [] and len(os.listdir(e.out)) == 1,
          (out[-300:], os.listdir(e.out)))
    shutil.rmtree(e.out, ignore_errors=True)
    os.makedirs(e.out)
    gw = hold_lock(d)
    try:
        rc, out = backup_run(e, "prot", PE)
    finally:
        gw.release()
    check("…app oprit dar .lock ţinut de altcineva → refuz, nicio arhivă",
          rc != 0 and "REFUSING" in out and not os.listdir(e.out), out)

    rc, out = backup_run(e, "prot")
    check("protejat fără parolă → refuz (o arhivă protejată e mereu criptată)",
          rc != 0 and "WEBTERM_BACKUP_PASSPHRASE" in out and not os.listdir(e.out), out)
    e.app("prot", ["WEBTERM_MASTER_KEY_FILE=" + kf], health="starting")
    rc, out = backup_run(e, "prot", PE)
    check("app pornit dar nesănătos → refuz", rc != 0 and "not healthy" in out and not os.listdir(e.out), out)
    e.app("prot", ["WEBTERM_MASTER_KEY=" + base64.b64encode(os.urandom(32)).decode()], running=False)
    rc, out = backup_run(e, "prot", PE)
    check("cheie dată ca valoare (WEBTERM_MASTER_KEY) cu app-ul oprit → refuz, nu se copiază",
          rc != 0 and "WEBTERM_MASTER_KEY" in out and "--network none" not in e.calls() and not os.listdir(e.out), out)
    e.app("altvol", ["WEBTERM_MASTER_KEY_FILE=" + kf])
    rc, out = backup_run(e, "prot", PE)
    check("niciun container app pe volum → refuz", rc != 0 and "no app container" in out, out)

    for extra_name, why in (("migrating.wtm", "migrare neterminată"), ("secret", "secret lângă keys.wtk"),
                            ("keys.wtk.tmp", "temporar de publicare")):
        e.app("prot", ["WEBTERM_MASTER_KEY_FILE=" + kf])
        p = os.path.join(d, extra_name)
        open(p, "wb").write(b"x" * 32)
        rc, out = backup_run(e, "prot", PE)
        check("protejat + %s (%s) → refuz, nicio arhivă" % (extra_name, why),
              rc != 0 and "REFUSING" in out and not os.listdir(e.out), out)
        os.unlink(p)

    # H3: un hardlink spre cheia din volum, sub alt nume, nu-i aduce conţinutul în arhivă
    red = protected_volume(e, "red", in_volume=True)
    mkey = open(os.path.join(red, "master.key"), "rb").read()
    os.link(os.path.join(red, "master.key"), os.path.join(red, "transcripts", "leak.out"))
    e.app("red", ["WEBTERM_KEY_IN_VOLUME=1"])
    rc, out = backup_run(e, "red", PE)
    leaked = None
    if rc == 0:
        res = keys.boot(red, {"WEBTERM_KEY_IN_VOLUME": "1"})
        res.lock.release()
        td = tempfile.mkdtemp(dir=e.base)
        config.DATA_DIR = Path(red)
        hk = backup.HostKeys(res.keyring, res.master_key)
        inner = backup.decrypt(open(newest(e), "rb").read(), PASS)
        backup._verify_wts(io.BytesIO(inner), hk, td, prefer="portable")
        leaked = any(mkey.strip() in open(os.path.join(b, n), "rb").read()
                     for b, _ds, fs in os.walk(td) for n in fs)
    check("reduced + hardlink transcripts/leak.out → master.key: arhiva nu conţine cheia "
          "(sau backup-ul refuză)", (rc == 0 and leaked is False) or (rc != 0 and "REFUSING" in out),
          (rc, leaked, out))
    os.unlink(os.path.join(red, "transcripts", "leak.out"))
    rc, out = backup_run(e, "red", PE)
    check("reduced: .wtbk, mesajul spune WEBTERM_KEY_IN_VOLUME=1",
          rc == 0 and newest(e).endswith(".wtbk") and "WEBTERM_KEY_IN_VOLUME=1" in out, out)

    d = legacy_volume(e, "legstray")
    open(os.path.join(d, "master.key"), "w").write("k")
    rc, out = backup_run(e, "legstray")
    check("legacy cu master.key fără keys.wtk → refuz (volum inconsistent)",
          rc != 0 and "without keys.wtk" in out and not os.listdir(e.out), out)
    shutil.rmtree(e.out)


def restore(e, archive, vol, extra=None, yes=True, args=()):
    x = {"WEBTERM_VOLUME": vol}
    x.update(extra or {})
    return e.run("restore.sh", *args, archive, extra=x, stdin="y\n" if yes else "n\n")


def make_archive(e, vol, key_env, dest, extra=None):
    e.app(vol, key_env)
    rc, out = backup_run(e, vol, dict(PE, **(extra or {})))
    assert rc == 0, out
    shutil.copy(newest(e), dest)
    return dest


def test_restore(e):
    print("── restore.sh: arhive protejate şi legacy, prin codul gateway-ului")
    kf = e.key_file("src.key")
    protected_volume(e, "rsrc", kf, email="sursa@x")
    arc = make_archive(e, "rsrc", ["WEBTERM_MASTER_KEY_FILE=" + kf], os.path.join(e.base, "prot.wtbk"))

    # ţinta: protejată cu ALTĂ cheie → refuz înainte de oprire
    wrong = e.key_file("wrong.key")
    t2 = protected_volume(e, "rwrong", wrong, email="tinta@x")
    e.app("rwrong", ["WEBTERM_MASTER_KEY_FILE=" + wrong])
    before = tree(t2)
    rc, out = restore(e, arc, "rwrong", PE)
    check("protejat + cheie greşită → refuz, cu id-ul cheii cerute", rc != 0 and "needs master key" in out, out)
    check("…app-ul NU a fost oprit, volumul identic", "stop " not in e.calls() and tree(t2) == before, e.calls())

    # ţinta: aceeaşi cheie, altă instalare
    tgt = protected_volume(e, "rtgt", kf, email="tinta@x")
    e.app("rtgt", ["WEBTERM_MASTER_KEY_FILE=" + kf])
    lock_ino = os.lstat(os.path.join(tgt, ".lock")).st_ino
    before = data_tree(tgt)
    rc, out = restore(e, arc, "rtgt", PE, yes=False)
    check("„n” la confirmare → abandon, nimic oprit, volum identic",
          rc != 0 and "aborted" in out and "stop " not in e.calls() and data_tree(tgt) == before, out)

    e.put("others", "cid-other")
    rc, out = restore(e, arc, "rtgt", PE)
    check("alt container pe volum după oprire → refuz, app repornit, volum identic",
          rc != 0 and "still using volume" in out and "start cid-app" in e.calls()
          and data_tree(tgt) == before, out + e.calls())
    e.put("others", None)
    e.put("ps_fail", "1")
    rc, out = restore(e, arc, "rtgt", PE)
    check("`docker ps` eşuat → refuz (nu „niciun container”), volum identic",
          rc != 0 and "REFUSING" in out and data_tree(tgt) == before, out)
    e.put("ps_fail", None)

    gw = hold_lock(tgt)                             # un vacuum / alt proces ţine .lock
    try:
        rc, out = restore(e, arc, "rtgt", PE)
    finally:
        gw.release()
    calls = e.calls()
    check("lock ţinut de altcineva → staging refuzat înaintea oricărei mutaţii, app repornit",
          rc != 0 and "locked" in out and "nothing was staged" in out and "start cid-app" in calls
          and data_tree(tgt) == before, out + calls)
    maint = keys.acquire_maint_lock(os.open(tgt, os.O_RDONLY | os.O_DIRECTORY), exclusive=False)
    try:
        rc, out = restore(e, arc, "rtgt", PE)
    finally:
        os.close(maint)
    check("o comandă admin (.maint.lock) în curs → refuz, volum identic",
          rc != 0 and "admin command" in out and data_tree(tgt) == before, out)

    e.put("stage_crash", "1")
    rc, out = restore(e, arc, "rtgt", PE)
    check("staging terminat necunoscut (exit 137) → app-ul NU e repornit, spune de ce",
          rc != 0 and "start cid-app" not in e.calls() and "NOT restarted" in out, out + e.calls())
    e.put("stage_crash", None)
    e.put("app_running", "true")

    # R-M1: fsync-ul directorului eşuează după publicarea flagului → exit 4, app-ul rămâne oprit
    e.put("stage_fsync_fail", "1")
    rc, out = restore(e, arc, "rtgt", PE)
    calls = e.calls()
    check("R-M1: fsync eşuat după rename-ul flagului → exit 4 (incert), app-ul NU e repornit, paşi de recuperare",
          rc != 0 and "exit 4" in out and "UNCERTAIN" in out and "stop cid-app" in calls
          and "start cid-app" not in calls and "left STOPPED" in out, out[-600:] + calls)
    e.put("stage_fsync_fail", None)
    mode, email, applied = boot_check(tgt, {"WEBTERM_MASTER_KEY_FILE": kf})
    check("R-M1: …următorul boot recuperează: aplică setul publicat (protected, datele sursei)",
          mode == "protected" and email == "sursa@x" and applied, (mode, email, applied))
    e.put("app_running", "true")

    rc, out = restore(e, arc, "rtgt", PE)
    calls = e.calls()
    check("protejat + cheia bună → verificat, oprit, pus în staging, pornit",
          rc == 0 and "staged: protected" in out and "restored from" in out
          and calls.index("stop cid-app") < calls.index("stage-restore") < calls.index("start cid-app"),
          out + calls)
    check("…staging-ul a rulat fără reţea, cu volumul rw şi cheia read-only, fără --env-file",
          "run --rm -i --network none" in calls and "--env-file" not in calls
          and not any("-e WEBTERM_BACKUP_PASSPHRASE " in c for c in calls.splitlines() if c.startswith("run ")), calls)
    check("….lock rămâne pe loc (acelaşi inode)", os.lstat(os.path.join(tgt, ".lock")).st_ino == lock_ino)
    check("…un set durabil în staging (flag + restore-pending.<gen>)",
          os.path.exists(os.path.join(tgt, ".restore-flag"))
          and any(n.startswith("restore-pending.") for n in os.listdir(tgt)), os.listdir(tgt))
    mode, email, applied = boot_check(tgt, {"WEBTERM_MASTER_KEY_FILE": kf})
    check("…boot-ul gateway-ului aplică setul: protected, datele sursei",
          mode == "protected" and email == "sursa@x" and applied, (mode, email, applied))

    # arhive făcute de mână: refuzate la citire de extractorul STRICT al gateway-ului (R-H2: niciun
    # alt parser), înainte de oprire — şi fără --legacy-import, şi cu el
    db = open(os.path.join(e.vol("rsrc"), "webterm.db"), "rb").read()
    before = data_tree(tgt)
    for label, members in (
            ("secret + keys.wtk", [("webterm.db", db), ("keys.wtk", b"k"), ("secret", b"s" * 32)]),
            ("cu master.key", [("webterm.db", db), ("secret", b"s" * 32), ("master.key", b"k")]),
            ("legacy fără secret", [("webterm.db", db)]),
            ("nume dublat", [("webterm.db", db), ("secret", b"s" * 32), ("webterm.db", b"x")]),
            ("secret străin DB-ului (32 de octeţi)", [("webterm.db", FOREIGN_DB), ("secret", os.urandom(32))])):
        p = craft(os.path.join(e.base, "craft.tar.gz"), members)
        for args in ((), ("--legacy-import",)):
            rc, out = restore(e, p, "rtgt", PE, args=args)
            check("arhivă %s%s → refuz, nimic oprit, volum identic" % (label, " (--legacy-import)" if args else ""),
                  rc != 0 and "REFUSING" in out and "stop " not in e.calls() and data_tree(tgt) == before, out[-400:])

    # legacy, ca în 3.7
    legacy_volume(e, "lsrc", email="vechi@x")
    e.app("lsrc", [])
    rc, out = backup_run(e, "lsrc")
    larc = os.path.join(e.base, "leg.tar.gz")
    shutil.copy(newest(e), larc)
    ltgt = legacy_volume(e, "ltgt", email="altul@x")
    lino = os.lstat(os.path.join(ltgt, ".lock")).st_ino
    e.app("ltgt", [])
    rc, out = restore(e, larc, "ltgt", args=("--legacy-import",))
    check("legacy pe volum legacy cu --legacy-import → refuz (opţiunea e pentru volume protejate)",
          rc != 0 and "--legacy-import is for protected volumes" in out, out)
    rc, out = restore(e, larc, "ltgt")
    check("legacy pe volum legacy → pus în staging, .lock neatins",
          rc == 0 and os.lstat(os.path.join(ltgt, ".lock")).st_ino == lino, out)
    mode, email, applied = boot_check(ltgt, {})
    check("…boot-ul 3.7 îl aplică: secretul sursei, datele sursei",
          mode == "legacy" and email == "vechi@x" and open(os.path.join(ltgt, "secret"), "rb").read()
          == open(os.path.join(e.vol("lsrc"), "secret"), "rb").read(), (mode, email))

    # legacy pe volum protejat: doar cu importul explicit
    pk = e.key_file("p.key")
    ptgt = protected_volume(e, "ptgt", pk, email="protejat@x")
    e.app("ptgt", ["WEBTERM_MASTER_KEY_FILE=" + pk])
    before = data_tree(ptgt)
    rc, out = restore(e, larc, "ptgt")
    check("arhivă 3.7 pe volum protejat fără --legacy-import → refuz, volum identic",
          rc != 0 and "--legacy-import" in out and data_tree(ptgt) == before, out)
    rc, out = restore(e, larc, "ptgt", args=("--legacy-import",))
    check("…cu --legacy-import → pus în staging, fără `secret` brut în volum",
          rc == 0 and not os.path.exists(os.path.join(ptgt, "secret"))
          and not any(open(os.path.join(b, n), "rb").read() == open(os.path.join(e.vol("lsrc"), "secret"), "rb").read()
                      for b, _ds, fs in os.walk(ptgt) for n in fs), out)
    mode, email, applied = boot_check(ptgt, {"WEBTERM_MASTER_KEY_FILE": pk})
    check("…boot-ul: protected, datele arhivei 3.7", mode == "protected" and email == "vechi@x", (mode, email))

    # reduced: cheia din volum rămâne pe loc
    red = protected_volume(e, "rred", in_volume=True, email="redus@x")
    rarc = make_archive(e, "rred", ["WEBTERM_KEY_IN_VOLUME=1"], os.path.join(e.base, "red.wtbk"))
    con = sqlite3.connect(os.path.join(red, "webterm.db"))
    con.execute("UPDATE users SET email='schimbat@x'")
    con.commit()
    con.close()
    vkey = open(os.path.join(red, "master.key"), "rb").read()
    vino = os.lstat(os.path.join(red, "master.key")).st_ino
    e.app("rred", ["WEBTERM_KEY_IN_VOLUME=1"], mounts="")
    rc, out = restore(e, rarc, "rred", PE)
    check("reduced pe acelaşi volum → master.key neatins (acelaşi inode, acelaşi conţinut)", rc == 0
          and open(os.path.join(red, "master.key"), "rb").read() == vkey
          and os.lstat(os.path.join(red, "master.key")).st_ino == vino, out)
    mode, email, applied = boot_check(red, {"WEBTERM_KEY_IN_VOLUME": "1"})
    check("…şi volumul porneşte „reduced”, cu datele arhivei", mode == "reduced" and email == "redus@x",
          (mode, email))

    # --verify
    e.app("rtgt", ["WEBTERM_MASTER_KEY_FILE=" + kf])
    before = data_tree(tgt)
    rc, out = e.run("restore.sh", "--verify", arc, extra=dict(PE, WEBTERM_VOLUME="rtgt"))
    check("--verify protejat, cheia bună → OK", rc == 0 and "restore test OK" in out, out)
    e.app("rtgt", ["WEBTERM_MASTER_KEY_FILE=" + kf], running=False)
    rc, out = e.run("restore.sh", "--verify", arc, extra=dict(PE, WEBTERM_VOLUME="rtgt"))
    check("--verify cu app-ul oprit (container nou, volum read-only) → OK, volumul neschimbat",
          rc == 0 and ":/data:ro" in e.calls() and data_tree(tgt) == before, out + e.calls())
    e.app("rwrong", ["WEBTERM_MASTER_KEY_FILE=" + wrong])
    rc, out = e.run("restore.sh", "--verify", arc, extra=dict(PE, WEBTERM_VOLUME="rwrong"))
    check("--verify protejat, cheie greşită → FAILED", rc != 0 and "needs master key" in out, out)
    e.put("app_cid", "")
    rc, out = e.run("restore.sh", "--verify", arc, extra=dict(PE, WEBTERM_VOLUME="rwrong"))
    check("--verify fără container app → refuz (nimic nu poate verifica arhiva)",
          rc != 0 and "no app container" in out, out)
    e.app("ltgt", [])
    rc, out = e.run("restore.sh", "--verify", larc, extra={"WEBTERM_VOLUME": "ltgt"})
    check("--verify legacy → OK", rc == 0 and "restore test OK" in out, out)
    rc, out = e.run("restore.sh", "--verify", arc, extra={"WEBTERM_VOLUME": "rtgt"})
    check(".wtbk fără parolă → refuz", rc != 0 and "WEBTERM_BACKUP_PASSPHRASE" in out, out)

    if shutil.which("openssl"):
        rc, out = backup_run(e, "lsrc", PE)
        enc = newest(e)
        ltgt2 = legacy_volume(e, "ltgt2")
        e.app("ltgt2", [])
        rc2, out2 = restore(e, enc, "ltgt2", PE)
        check("arhivă 3.7 criptată (.enc) → round-trip", rc == 0 and enc.endswith(".enc") and rc2 == 0
              and boot_check(ltgt2, {})[1] == "vechi@x", out + out2)
    else:
        print("  SKIP: openssl not installed")


def hostops_run(e, vol, args, stdin, env_extra=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("WEBTERM_", "WT_"))}
    env.update(PYTHONPATH=GATEWAY, WEBTERM_DATA_DIR=e.vol(vol), **(env_extra or {}))
    p = subprocess.run([sys.executable, "-m", "app.hostops", *args], input=stdin, env=env,
                       capture_output=True, timeout=120)
    return p.returncode, p.stdout.decode(errors="replace") + p.stderr.decode(errors="replace")


def test_hostops(e):
    print("── app.hostops direct: digest fixat, verify fără scrieri, coduri de ieşire")
    kf = e.key_file("h.key")
    d = protected_volume(e, "hsrc", kf, email="h@x")
    kenv = {"WEBTERM_MASTER_KEY_FILE": kf, "WEBTERM_BACKUP_PASSPHRASE": PASS}
    rc, out = hostops_run(e, "hsrc", ["backup"], b"", kenv)
    check("backup fără --live, .lock liber → exit 0", rc == 0, out[-400:])
    env = {k: v for k, v in os.environ.items() if not k.startswith(("WEBTERM_", "WT_"))}
    env.update(PYTHONPATH=GATEWAY, WEBTERM_DATA_DIR=d, **kenv)
    blob = subprocess.run([sys.executable, "-m", "app.hostops", "backup"], env=env, capture_output=True).stdout
    sha = hashlib.sha256(blob).hexdigest()
    before = tree(d)
    rc, out = hostops_run(e, "hsrc", ["verify", "--sha256", sha], blob, kenv)
    check("verify → exit 0 şi NIMIC scris în volum (nici lacăte, nici temporare)",
          rc == 0 and "volume: protected" in out and tree(d) == before, (out, set(tree(d)) ^ set(before)))
    rc, out = hostops_run(e, "hsrc", ["verify", "--sha256", "0" * 64], blob, kenv)
    check("verify cu alt digest → exit 3", rc == hostops.EXIT_REFUSED and "not the one that was checked" in out, out)
    rc, out = hostops_run(e, "hsrc", ["stage-restore", "--sha256", "0" * 64], blob, kenv)
    check("stage-restore cu alt digest → exit 3, volum neschimbat",
          rc == hostops.EXIT_REFUSED and data_tree(d) == {k: v for k, v in before.items()
                                                          if k not in (".lock", ".maint.lock")}, out)
    rc, out = hostops_run(e, "hsrc", ["stage-restore", "--sha256", sha], blob,
                          {"WEBTERM_MASTER_KEY_FILE": kf})
    check("stage-restore fără parolă → exit 3", rc == hostops.EXIT_REFUSED and "PASSPHRASE" in out, out)
    rc, out = hostops_run(e, "hsrc", ["stage-restore", "--sha256", sha], blob, kenv)
    check("stage-restore → exit 0, set în staging", rc == 0 and "staged: protected" in out, out)
    # §12.10.1: arhiva host e WTBK2 (în flux); WTBK1(WTS1) al rc-urilor anterioare rămâne restaurabil
    check("hostops backup scrie WTBK2", blob[:5] == hostops.WTBK2_MAGIC == b"WTBK2", blob[:8])
    rc, out = hostops_run(e, "hsrc", ["estimate"], b"", kenv)
    est = int(out.split("estimate: ")[1].split()[0]) if "estimate: " in out else -1
    check("hostops estimate → o margine superioară (≥ DB-ul volumului)",
          rc == 0 and est >= os.path.getsize(os.path.join(d, "webterm.db")), out)
    w1 = backup.encrypt(backup.decrypt(blob, PASS), PASS)
    s1 = hashlib.sha256(w1).hexdigest()
    rc1, out1 = hostops_run(e, "hsrc", ["verify", "--sha256", s1], w1, kenv)
    rc2, out2 = hostops_run(e, "hsrc", ["stage-restore", "--sha256", s1], w1, kenv)
    check("WTBK1(WTS1) (arhivă host 3.8-rc) → verify şi stage-restore tot exit 0",
          rc1 == 0 and rc2 == 0 and "staged: protected" in out2, (out1, out2))
    mid = len(blob) // 2
    bad = {"trunchiată (ultimul octet)": blob[:-1], "un octet inversat la mijloc": blob[:mid] + bytes([blob[mid] ^ 1]) + blob[mid + 1:],
           "antet alterat (unpacked_len)": blob[:44] + bytes([blob[44] ^ 1]) + blob[45:],
           "un chunk în plus": blob + blob[-100:], "doar o parte din antet": blob[:60]}
    res = {}
    for name, b_ in bad.items():
        sb = hashlib.sha256(b_).hexdigest()
        before = data_tree(d)
        rv, ov = hostops_run(e, "hsrc", ["verify", "--sha256", sb], b_, kenv)
        rs, os_ = hostops_run(e, "hsrc", ["stage-restore", "--sha256", sb], b_, kenv)
        res[name] = (rv, rs, data_tree(d) == before)
    check("WTBK2 alterat → verify şi stage-restore exit 3, volumul identic",
          all(v == (hostops.EXIT_REFUSED, hostops.EXIT_REFUSED, True) for v in res.values()), res)
    before = data_tree(d)
    rs, os_ = hostops_run(e, "hsrc", ["stage-restore", "--sha256", sha], blob,
                          {"WEBTERM_MASTER_KEY_FILE": kf, "WEBTERM_BACKUP_PASSPHRASE": "alta-parola"})
    check("WTBK2 cu parola greşită → exit 3 înaintea oricărei scrieri", rs == hostops.EXIT_REFUSED
          and "wrong passphrase" in os_ and data_tree(d) == before, os_)
    check("hostops.WTBK_MAGIC e antetul real al backup.encrypt", backup.encrypt(b"x", "p")[:5] == hostops.WTBK_MAGIC)
    check("R-M1: codurile de ieşire sunt distincte (0 commit, 3 refuz, 4 incert)",
          (hostops.EXIT_OK, hostops.EXIT_REFUSED, hostops.EXIT_UNCERTAIN) == (0, 3, 4))
    # R-H1: backup.sh şi restore.sh iau lacătul de lifecycle al instalării (cel al deploy.sh)
    import fcntl
    fd = os.open(os.path.join(e.base, ".deploy.lock"), os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        e.app("hsrc", ["WEBTERM_MASTER_KEY_FILE=" + kf])
        rc1, out1 = backup_run(e, "hsrc")
        rc2, out2 = restore(e, os.path.join(e.base, "nu-exista.wtbk"), "hsrc", PE)
    finally:
        os.close(fd)
    check("R-H1: backup.sh / restore.sh cât un deploy ţine .deploy.lock → refuz, niciun docker",
          rc1 != 0 and "another deploy" in out1 and rc2 != 0 and "another deploy" in out2
          and "docker" not in e.calls(), (out1[-300:], out2[-300:]))


def test_rcm1(e):
    """RC-M1: o singură conductă legacy — ruta după formatul INTERIOR şi politica ţintei, acelaşi
    verdict la verify şi la stage (deci înainte de orice oprire), acelaşi extractor strict pe
    ambele ţinte, aliasurile de nume refuzate."""
    print("── RC-M1: WTBK1 with a 3.7 payload, one legacy pipeline, name aliases")
    kf = e.key_file("m1.key")
    src = legacy_volume(e, "m1src", email="m1@x")
    rdf = lambda n: open(os.path.join(src, n), "rb").read()  # noqa: E731
    base = [("webterm.db", rdf("webterm.db")), ("secret", rdf("secret")),
            ("agent-signing.key", rdf("agent-signing.key")), ("agent-signing.pub", rdf("agent-signing.pub")),
            ("transcripts/s1.out", b"x" * 10)]
    tgz = open(craft(os.path.join(e.base, "m1.tar.gz"), base), "rb").read()
    wtbk = backup.encrypt(tgz, PASS)
    kenv = {"WEBTERM_MASTER_KEY_FILE": kf, "WEBTERM_BACKUP_PASSPHRASE": PASS}
    lenv = {"WEBTERM_BACKUP_PASSPHRASE": PASS}
    n = [0]

    def fresh(kind):
        n[0] += 1
        name = "m1%s%d" % (kind, n[0])
        if kind == "p":
            return name, protected_volume(e, name, kf, email="tinta@x"), kenv
        return name, legacy_volume(e, name, email="tinta@x"), lenv

    def both(kind, blob, args):
        """verify şi stage pe volume proaspete identice; → [(rc, out, volum neschimbat)] pentru fiecare."""
        sha = hashlib.sha256(blob).hexdigest()
        res = []
        for cmd in ("verify", "stage-restore"):
            name, d, env = fresh(kind)
            before = data_tree(d)
            rc, out = hostops_run(e, name, [cmd, "--sha256", sha, *args], blob, env)
            # stage-ul ia întâi lacătul restore-ului (backups/.restore.lock, gol, ca .lock): nu e dată
            after = {k: v for k, v in data_tree(d).items() if k not in ("backups", "backups/.restore.lock")}
            res.append((rc, out, after == {k: v for k, v in before.items() if k not in ("backups", "backups/.restore.lock")}))
        return res

    for label, kind, blob, args, want in (
            ("WTBK1(3.7) → protejat, fără --legacy-import", "p", wtbk, (), 3),
            ("WTBK1(3.7) → protejat, cu --legacy-import", "p", wtbk, ("--legacy-import",), 0),
            ("WTBK1(3.7) → legacy, fără opţiune", "l", wtbk, (), 0),
            ("WTBK1(3.7) → legacy, cu --legacy-import", "l", wtbk, ("--legacy-import",), 3),
            ("tar.gz 3.7 → protejat, fără --legacy-import", "p", tgz, (), 3),
            ("tar.gz 3.7 → legacy, cu --legacy-import", "l", tgz, ("--legacy-import",), 3)):
        (vrc, vout, vsame), (src_, sout, ssame) = both(kind, blob, args)
        check(f"RC-M1: {label}: verify şi stage dau acelaşi verdict ({want})",
              vrc == want and src_ == want and vsame and (ssame if want else True), (vrc, vout[-300:], src_, sout[-300:]))
        if want == 3:
            check(f"RC-M1: {label}: refuzul stage-ului lasă volumul identic", ssame, sout[-300:])
        if want == 0 and kind == "p":
            check(f"RC-M1: {label}: ruta e importul legacy la ambele",
                  "archive: legacy-import" in vout and "staged: legacy-import" in sout, (vout, sout))
        if want == 0 and kind == "l":
            check(f"RC-M1: {label}: ruta e restore-ul legacy la ambele", "staged: legacy" in sout, sout)
    # prin restore.sh: refuzul vine de la verify, deci înainte de oprirea app-ului
    name, d, _env = fresh("p")
    path = os.path.join(e.base, "m1.wtbk")
    open(path, "wb").write(wtbk)
    e.app(name, ["WEBTERM_MASTER_KEY_FILE=" + kf])
    before = data_tree(d)
    rc, out = restore(e, path, name, PE)
    check("RC-M1: restore.sh WTBK1(3.7) pe volum protejat fără --legacy-import → refuz ÎNAINTE de oprire",
          rc != 0 and "--legacy-import" in out and "stop " not in e.calls() and data_tree(d) == before, out[-400:])
    rc, out = restore(e, path, name, PE, args=("--legacy-import",))
    check("RC-M1: …cu --legacy-import → pus în staging (import legacy)", rc == 0 and "legacy-import" in out, out[-400:])
    mode, email, _applied = boot_check(d, {"WEBTERM_MASTER_KEY_FILE": kf})
    check("RC-M1: …boot-ul: protected, datele arhivei 3.7", mode == "protected" and email == "m1@x", (mode, email))

    # aliasuri de nume: refuzate de extractorul strict la verify ŞI la stage, pe ambele ţinte
    db = rdf("webterm.db")
    for label, members in (
            ("./webterm.db + webterm.db", [("./webterm.db", b"x" * 64)] + base),
            ("./webterm.db singur", [("./webterm.db", db)] + base[1:]),
            ("transcripts//s1.out", base[:4] + [("transcripts//s1.out", b"y")]),
            ("transcripts/./s1.out", base[:4] + [("transcripts/./s1.out", b"y")]),
            ("transcripts/../webterm.db", base + [("transcripts/../webterm.db", b"z")]),
            ("/webterm.db absolut", base + [("/webterm.db", b"z")]),
            ("coliziune de majuscule", base + [("transcripts/S1.out", b"y")]),
            ("webterm.db dublat", base + [("webterm.db", b"z")])):
        raw = open(craft(os.path.join(e.base, "alias.tar.gz"), members), "rb").read()
        for kind, args in (("l", ()), ("p", ("--legacy-import",))):
            for blob, wrap in ((raw, "tar.gz"), (backup.encrypt(raw, PASS), "WTBK1")):
                (vrc, vout, vsame), (src_, sout, ssame) = both(kind, blob, args)
                check(f"RC-M1: alias {label} ({wrap} → {'protejat' if kind == 'p' else 'legacy'}) → refuz la verify şi stage, volum identic",
                      vrc == 3 and src_ == 3 and vsame and ssame, (vout[-200:], sout[-200:]))
    # extractorul strict direct: aliasul de majuscule şi duplicatul
    for label, members in (("majuscule", base + [("transcripts/S1.out", b"y")]),
                           ("./ + simplu", [("./webterm.db", db)] + base)):
        raw = open(craft(os.path.join(e.base, "alias2.tar.gz"), members), "rb").read()
        td = tempfile.mkdtemp(prefix="wt-rcm1-")
        try:
            backup._extract_legacy_strict(raw, td)
            check(f"RC-M1: _extract_legacy_strict refuză {label}", False, "acceptat")
        except ValueError as ex:
            check(f"RC-M1: _extract_legacy_strict refuză {label}", True, str(ex))
        finally:
            shutil.rmtree(td, ignore_errors=True)


# Un volum protejat cu înregistrări criptate (WTX1) şi jurnal de ştergeri, făcut cu Store-ul real (ca
# txbackup_test), apoi arhiva lui WTBK2 scrisă de hostops._local_snapshot. `bad`: manifestul arhivei
# (autentic, semnat de writer) numeşte o înregistrare inclusă drept `legacy` — metadate nepotrivite cu DB-ul.
TRACKED_FIXTURE = r'''
import asyncio, json, os, sqlite3, sys, time
from pathlib import Path
d, kf, out_good, out_bad, pw = sys.argv[1:6]
from app import backup, config, db, hostops, keys
from app import erasure as er
from app import txstore as ts
res = keys.boot(d, {"WEBTERM_MASTER_KEY_FILE": kf})
ring, mk = res.keyring, res.master_key
res.lock.release()
hostops._point_at(d)
os.makedirs(config.ARCHIVE_DIR, exist_ok=True)
con = sqlite3.connect(str(config.DB_PATH))
con.executescript(db.SCHEMA)
for m in db.MIGRATIONS:
    try:
        con.execute(m)
    except sqlite3.OperationalError:
        pass
con.commit()
con.close()
ts.create_test_volume(config.DB_PATH)
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
priv = Ed25519PrivateKey.generate()
open(os.path.join(d, "agent-signing.key"), "wb").write(
    priv.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
open(os.path.join(d, "agent-signing.pub"), "wb").write(
    (priv.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex() + "\n").encode())


async def rec():
    st = ts.Store(transcripts_dir=config.TRANSCRIPT_DIR, kwk=ring.kwk, installation_id=ring.installation_id,
                  gen_limits=(2, 1 << 20))
    await er.boot(st)
    await st.recover()
    sid = os.urandom(16).hex()
    c = sqlite3.connect(str(config.DB_PATH), isolation_level=None)
    c.execute("INSERT INTO sessions(id, host_id, title, state, created, rows, cols) VALUES(?,?,?,?,?,?,?)",
              (sid, 1, "t", "live", time.time(), 24, 80))
    r = await st.start_recorder(sid, track_agent=False)
    r.feed_cast_only(b'{"version": 2, "width": 80, "height": 24}\n', at=r.received)
    for i in range(3):
        o = os.urandom(200)
        r.feed(o, json.dumps([0.1 * i, "o", o.hex()[:20]]).encode() + b"\n", at=r.received)
        await r.checkpoint()
    await r.close()
    c.execute("UPDATE sessions SET state='closed', closed_at=? WHERE id=?", (time.time(), sid))
    c.close()
    await st.shutdown()
    st.close()
    er.reset()

asyncio.run(rec())
hk = backup.HostKeys(ring, mk)
backup.set_boot_protected(True)
backup.set_host_keys_provider(lambda: hk)
with open(out_good, "wb") as f:
    hostops._local_snapshot(hk, pw, True, f)
orig = backup._emit_recordings


def lying(t, snap, dropped):
    recs = orig(t, snap, dropped)
    for r in recs:
        if r["state"] == "included":
            r["state"] = "legacy"
            break
    return recs

backup._emit_recordings = lying
with open(out_bad, "wb") as f:
    hostops._local_snapshot(hk, pw, True, f)
print("tracked-fixture-ok")
'''


def tracked_archives(e, kf):
    """(good.wtbk, bad.wtbk) of a tracked protected volume made under key `kf`."""
    d = e.vol("trksrc")
    os.makedirs(d)
    os.chmod(d, 0o700)                          # volumul de test al Store-ului: un director privat
    good, bad = os.path.join(e.base, "tracked.wtbk"), os.path.join(e.base, "tracked-bad.wtbk")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("WEBTERM_", "WT_"))}
    env.update(PYTHONPATH=GATEWAY, WEBTERM_DATA_DIR=d, WEBTERM_TX_RECORDINGS="1", WEBTERM_TEST_GATE="1",
               WEBTERM_PUBLIC_URL="http://127.0.0.1:8000")
    p = subprocess.run([sys.executable, "-c", TRACKED_FIXTURE, d, kf, good, bad, PASS], env=env,
                       capture_output=True, text=True, timeout=180)
    assert "tracked-fixture-ok" in p.stdout, p.stdout[-1500:] + p.stderr[-3000:]
    return good, bad


def test_m1(e):
    """Codex M1: verify = the staging's acceptance (target policy, recording membership, journal),
    so restore.sh refuses BEFORE it stops the app what the staging would refuse."""
    print("── Codex M1: verify runs the staging's recording / erasure acceptance")
    kf = e.key_file("m1trk.key")
    good, bad = tracked_archives(e, kf)
    tx_on = ["WEBTERM_MASTER_KEY_FILE=" + kf, "WEBTERM_TX_RECORDINGS=1"]
    # controlul pozitiv: o ţintă cu înregistrările criptate active acceptă arhiva bună
    protected_volume(e, "m1on", kf, email="tinta@x")
    e.app("m1on", tx_on)
    rc, out = restore(e, good, "m1on", PE, args=("--verify",))
    check("M1: tracked WTBK2 → flag-on target: verify passes (control)", rc == 0 and "restore test OK" in out,
          out[-600:])
    # ţinta fără flag: staging-ul ar refuza (_erasure_stage) → verify refuză, app-ul nu e oprit
    t_off = protected_volume(e, "m1off", kf, email="tinta@x")
    e.app("m1off", ["WEBTERM_MASTER_KEY_FILE=" + kf])
    before = data_tree(t_off)
    rc, out = restore(e, good, "m1off", PE)
    calls = e.calls()
    check("M1: valid tracked WTBK2 → flag-off target: refused at verify, the app never stopped",
          rc != 0 and "encrypted recordings" in out and "not confirmed restorable" in out
          and "stop " not in calls and data_tree(t_off) == before, out[-600:] + calls)
    rc, out = restore(e, good, "m1off", PE, args=("--verify",))
    check("M1: …and the restore test (--verify) fails too", rc != 0 and "restore test OK" not in out, out[-400:])
    # metadate nepotrivite (manifest autentic, dar o înregistrare cu descriptor listată `legacy`)
    t_bad = protected_volume(e, "m1bad", kf, email="tinta@x")
    e.app("m1bad", tx_on)
    before = data_tree(t_bad)
    rc, out = restore(e, bad, "m1bad", PE)
    check("M1: mismatched recording metadata → refused at verify, the app never stopped",
          rc != 0 and "listed as legacy" in out and "stop " not in e.calls() and data_tree(t_bad) == before,
          out[-600:] + e.calls())
    # aceeaşi arhivă direct la stage: acelaşi verdict (refuz) — verify şi stage nu se mai despart
    sha = hashlib.sha256(open(bad, "rb").read()).hexdigest()
    rc, out = hostops_run(e, "m1bad", ["stage-restore", "--sha256", sha], open(bad, "rb").read(),
                          {"WEBTERM_MASTER_KEY_FILE": kf, "WEBTERM_TX_RECORDINGS": "1",
                           "WEBTERM_BACKUP_PASSPHRASE": PASS})
    check("M1: …stage-restore refuses it the same way (exit 3, nothing staged)",
          rc == hostops.EXIT_REFUSED and "listed as legacy" in out and data_tree(t_bad) == before, out[-400:])


GIB = 1 << 30


def work_empty(d):
    wd = os.path.join(d, "backups", ".work")
    return not os.path.isdir(wd) or os.listdir(wd) == []


def fake_space(total, free, fd_free=None, keep_drop=None):
    """statvfs / fstatvfs replaced (in this process): a filesystem of `total` bytes with `free`
    available; `fd_free` = what fstatvfs (the metered writers) sees; `keep_drop` = (dir, bytes):
    once a pre-restore safety copy exists in `dir`, `free` drops by `bytes`."""
    real_s, real_f = os.statvfs, os.fstatvfs

    def mk(avail):
        avail = max(0, avail)
        return os.statvfs_result((4096, 4096, total // 4096, avail // 4096, avail // 4096, 1 << 20,
                                  1 << 20, 1 << 20, 0, 255))

    def cur():
        if keep_drop and any(n.startswith("pre-restore-") for n in os.listdir(keep_drop[0])):
            return free - keep_drop[1]
        return free

    def st(p):
        return mk(cur())

    def fst(fd):
        return mk(cur() if fd_free is None else fd_free)

    os.statvfs, os.fstatvfs = st, fst
    return lambda: (setattr(os, "statvfs", real_s), setattr(os, "fstatvfs", real_f))


def hostops_pre(e, vol, args, stdin, env_extra, pre):
    """hostops in a subprocess with `pre` (Python source) run first — the statvfs fakes."""
    env = {k: v for k, v in os.environ.items() if not k.startswith(("WEBTERM_", "WT_"))}
    env.update(PYTHONPATH=GATEWAY, WEBTERM_DATA_DIR=e.vol(vol), **(env_extra or {}))
    code = pre + "\nimport sys\nfrom app import hostops\nsys.exit(hostops.main(sys.argv[1:]))\n"
    p = subprocess.run([sys.executable, "-c", code, *args], input=stdin, env=env, capture_output=True, timeout=120)
    return p.returncode, p.stdout.decode(errors="replace") + p.stderr.decode(errors="replace")


FAKE_PRE = r'''
import os
_T, _F, _FD = %d, %d, %r
def _mk(a):
    a = max(0, a)
    return os.statvfs_result((4096, 4096, _T // 4096, a // 4096, a // 4096, 1 << 20, 1 << 20, 1 << 20, 0, 255))
os.statvfs = lambda p: _mk(_F)
os.fstatvfs = lambda fd: _mk(_F if _FD is None else _FD)
'''


def _with_env(env):
    saved = {k: os.environ.get(k) for k in env}
    os.environ.update(env)

    def undo():
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    return undo


def _open_volume(d, kf):
    """In-process: config at `d`, its keys opened like hostops (→ hk, undo)."""
    undo = _with_env({"WEBTERM_MASTER_KEY_FILE": kf})
    hostops._point_at(d)
    view = hostops._DirView(d)
    try:
        inv = hostops._inventory(view)
        hk, _r = hostops._open_keys(view, inv)
    finally:
        view.release()
    return hk, undo


def test_m2(e):
    """Codex M2: space accounted per filesystem and phase, a hard write budget with a reserve for
    the gateway, a recheck at boot before `applying` (statvfs faked)."""
    print("── Codex M2: disk budget of host backup / restore")
    kf = e.key_file("m2.key")
    d = protected_volume(e, "m2src", kf, email="m2@x")
    hk, undo_env = _open_volume(d, kf)
    try:
        dbn, est = backup.db_size(), backup.host_estimate()
        keep = 5 * GIB                                  # 5 % din 100 GiB
        # DB mare: copia de lucru încape, copia DB-ului (snapshot / verificare) care coexistă cu ea nu
        restore_fs = fake_space(100 * GIB, est + keep + dbn // 2)
        try:
            out = io.BytesIO()
            try:
                hostops._local_snapshot(hk, PASS, True, out)
                r = "written"
            except hostops.Refused as ex:
                r = str(ex)
        finally:
            restore_fs()
        check("M2: large DB — work copy + DB copy + reserve counted: refused before writing",
              "database copy" in r and "kept free for the gateway" in r and out.getvalue() == b""
              and work_empty(d), r)
        # bugetul dur: estimarea trece, dar scrierea ar coborî sub rezervă → oprit, directorul de lucru gol
        restore_fs = fake_space(100 * GIB, 50 * GIB, fd_free=keep + (1 << 20))
        try:
            out = io.BytesIO()
            try:
                hostops._local_snapshot(hk, PASS, True, out)
                r = "written"
            except (OSError, ValueError) as ex:
                r = "%s: %s" % (type(ex).__name__, ex)
        finally:
            restore_fs()
        check("M2: hard budget — the writer stops at the reserve (NoSpace) and cleans its work dir",
              r.startswith("NoSpace") and "reserve for the gateway" in r and out.getvalue() == b""
              and work_empty(d), r)
        # fără fake: backup-ul trece (controlul)
        out = io.BytesIO()
        hostops._local_snapshot(hk, PASS, True, out)
        blob = out.getvalue()
        check("M2: …and with room the same backup is written", blob[:5] == b"WTBK2")
    finally:
        undo_env()
    sha = hashlib.sha256(blob).hexdigest()
    kenv = {"WEBTERM_MASTER_KEY_FILE": kf, "WEBTERM_BACKUP_PASSPHRASE": PASS}
    # verify: scratch-ul (DB-ul extras) e contorizat la fel
    rc, out = hostops_pre(e, "m2src", ["verify", "--sha256", sha], blob, kenv,
                          FAKE_PRE % (100 * GIB, 50 * GIB, keep + (1 << 20)))
    check("M2: verify's scratch is metered too → refused at the reserve, nothing left",
          rc == hostops.EXIT_REFUSED and "reserve for the gateway" in out and work_empty(d), out[-400:])

    # restore mic peste un set de date mare: copia de siguranţă a datelor curente intră în socoteală
    tgt = protected_volume(e, "m2big", kf, email="mare@x")
    big = os.path.join(tgt, "transcripts", "big.out")
    with open(big, "wb") as f:
        f.truncate(3 * GIB)                             # rar (sparse): 3 GiB pentru lstat, ~0 pe disc
    e.app("m2big", ["WEBTERM_MASTER_KEY_FILE=" + kf])
    path = os.path.join(e.base, "m2.wtbk")
    open(path, "wb").write(blob)
    before = data_tree(tgt)
    # 2 GiB peste rezervă: regula veche (2 × unpacked + 64 MiB) trecea; copia de siguranţă (3 GiB) nu încape
    e.put("hostops_pre", FAKE_PRE % (100 * GIB, keep + 2 * GIB, None))
    try:
        rc, out = restore(e, path, "m2big", PE)
        calls = e.calls()
        rc_v, out_v = restore(e, path, "m2big", PE, args=("--verify",))
    finally:
        e.put("hostops_pre", None)
    check("M2: small restore replacing a large dataset → refused at verify, the app never stopped",
          rc != 0 and "safety copy of the current data" in out and "stop " not in calls
          and data_tree(tgt) == before, out[-600:] + calls)
    check("M2: …the restore TEST only notes it (the archive itself is fine)",
          rc_v == 0 and "a restore would be refused until space is freed" in out_v, out_v[-500:])
    rc, out = hostops_pre(e, "m2big", ["stage-restore", "--sha256", sha], blob, kenv,
                          FAKE_PRE % (100 * GIB, keep + 2 * GIB, None))
    check("M2: …stage-restore applies the same rule (exit 3, nothing staged)",
          rc == hostops.EXIT_REFUSED and "safety copy" in out and data_tree(tgt) == before, out[-400:])
    os.unlink(big)

    # boot: recheck înainte de `applying` — un set în staging, apoi discul s-a umplut
    rc, out = hostops_run(e, "m2big", ["stage-restore", "--sha256", sha], blob, kenv)
    check("M2: staged with room", rc == 0, out[-300:])
    kdir = os.path.join(tgt, "backups")
    email0 = sqlite3.connect(os.path.join(tgt, "webterm.db")).execute("SELECT email FROM users").fetchone()[0]
    restore_fs = fake_space(100 * GIB, 1 << 20)
    try:
        mode, _email, _a = boot_check(tgt, {"WEBTERM_MASTER_KEY_FILE": kf})
    finally:
        restore_fs()
    email1 = sqlite3.connect(os.path.join(tgt, "webterm.db")).execute("SELECT email FROM users").fetchone()[0]
    flag = open(os.path.join(tgt, ".restore-flag"), "rb").read() if os.path.exists(os.path.join(tgt, ".restore-flag")) else b""
    check("M2: boot with too little space → refused before `applying`, old data kept, nothing copied",
          str(mode).startswith("refused") and "nothing was changed" in str(mode) and email1 == email0
          and b'"staged"' in flag and not any(n.startswith("pre-restore-") for n in os.listdir(kdir)),
          (mode, email1, flag[:200]))
    # copia de siguranţă încape, dar după ea nu mai e loc pentru copia setului → copia ştearsă, refuz
    restore_fs = fake_space(100 * GIB, 40 * GIB, keep_drop=(kdir, 40 * GIB - (1 << 20)))
    try:
        mode, _email, _a = boot_check(tgt, {"WEBTERM_MASTER_KEY_FILE": kf})
    finally:
        restore_fs()
    flag = open(os.path.join(tgt, ".restore-flag"), "rb").read() if os.path.exists(os.path.join(tgt, ".restore-flag")) else b""
    check("M2: no room left after the safety copy → refused, the safety copy removed, still `staged`",
          str(mode).startswith("refused") and b'"staged"' in flag
          and not any(n.startswith("pre-restore-") for n in os.listdir(kdir)), (mode, os.listdir(kdir)))
    mode, email, _a = boot_check(tgt, {"WEBTERM_MASTER_KEY_FILE": kf})
    check("M2: …with room the boot applies it", mode == "protected" and email == "m2@x", (mode, email))

    # backup.sh: destinaţia pe ACELAŞI sistem de fişiere cu volumul → arhiva + copia de lucru + rezerva
    e.app("m2src", ["WEBTERM_MASTER_KEY_FILE=" + kf], running=False)
    e.put("df_avail", str(backup.host_estimate() + (64 << 20)))
    try:
        rc, out = backup_run(e, "m2src", PE)
    finally:
        e.put("df_avail", None)
    check("M2: backup.sh — destination shares the volume's filesystem → its work copy and reserve "
          "are counted, refused before writing", rc != 0 and "same filesystem" in out
          and not (os.path.isdir(e.out) and os.listdir(e.out)), out[-500:])


def fake_fd_drop(total, free, low, kdir, after_safety):
    """R-M2: the admission checks (statvfs) see `free`; the metered writers (fstatvfs) see `low` —
    another process filled the disk after the last check. `after_safety`: only once the boot's
    pre-restore safety copy is published (`….keep` in `kdir`), so the safety copy itself fits."""
    real_s, real_f = os.statvfs, os.fstatvfs

    def mk(avail):
        avail = max(0, avail)
        return os.statvfs_result((4096, 4096, total // 4096, avail // 4096, avail // 4096, 1 << 20,
                                  1 << 20, 1 << 20, 0, 255))

    def fst(fd):
        if after_safety and not any(n.startswith("pre-restore-") and n.endswith(".keep")
                                    for n in os.listdir(kdir)):
            return mk(free)
        return mk(low)

    os.statvfs, os.fstatvfs = (lambda p: mk(free)), fst
    return lambda: (setattr(os, "statvfs", real_s), setattr(os, "fstatvfs", real_f))


def _flag_state(d):
    p = os.path.join(d, ".restore-flag")
    if not os.path.exists(p):
        return None
    try:
        return json.loads(open(p, "rb").read()).get("state")
    except ValueError:
        return "?"


def _leftovers(d):
    return sorted(n for n in os.listdir(d) if n.endswith(".restoring"))


def test_rm2(e):
    """Codex R-M2: the boot apply keeps the same reserve (backup.headroom) and meters its safety
    copy and its copies; space taken after the last admission check → a clean, resumable refusal."""
    print("── Codex R-M2: boot apply under the write budget (space falls after the last check)")
    kf = e.key_file("rm2.key")
    d = protected_volume(e, "rm2src", kf, email="rm2@x")
    hk, undo_env = _open_volume(d, kf)
    try:
        out = io.BytesIO()
        hostops._local_snapshot(hk, PASS, True, out)
        blob = out.getvalue()
    finally:
        undo_env()
    sha = hashlib.sha256(blob).hexdigest()
    kenv = {"WEBTERM_MASTER_KEY_FILE": kf, "WEBTERM_BACKUP_PASSPHRASE": PASS}
    benv = {"WEBTERM_MASTER_KEY_FILE": kf}
    keep = 5 * GIB
    src_reserve = inspect.getsource(backup._apply_space)
    check("R-M2: the apply's admission uses backup.headroom (not the fixed DISK_RESERVE)",
          "_apply_reserve()" in src_reserve and "DISK_RESERVE" not in src_reserve)

    tgt = protected_volume(e, "rm2tgt", kf, email="alt@x")
    kdir = os.path.join(tgt, "backups")
    rc, out = hostops_run(e, "rm2tgt", ["stage-restore", "--sha256", sha], blob, kenv)
    check("R-M2: staged with room", rc == 0 and _flag_state(tgt) == "staged", out[-300:])

    # A: spaţiul scade în timpul copiei de siguranţă (după verificările de admitere)
    restore_fs = fake_fd_drop(100 * GIB, 50 * GIB, keep + (1 << 20), kdir, after_safety=False)
    try:
        mode, _em, _a = boot_check(tgt, benv)
    finally:
        restore_fs()
    email = sqlite3.connect(os.path.join(tgt, "webterm.db")).execute("SELECT email FROM users").fetchone()[0]
    check("R-M2: space falls during the safety copy → refused at the reserve, still `staged`, old data "
          "kept, no partial safety copy",
          str(mode).startswith("refused") and "safety copy could not be made" in str(mode)
          and "reserve for the gateway" in str(mode) and _flag_state(tgt) == "staged" and email == "alt@x"
          and not any(n.startswith("pre-restore-") for n in os.listdir(kdir)), (mode, os.listdir(kdir)))

    # B: copia de siguranţă încape, apoi spaţiul scade în timpul copiilor apply-ului
    restore_fs = fake_fd_drop(100 * GIB, 50 * GIB, keep + (1 << 20), kdir, after_safety=True)
    try:
        mode, _em, _a = boot_check(tgt, benv)
    finally:
        restore_fs()
    check("R-M2: space falls during the apply → a clean refusal (journal kept `applying`, no partial "
          "temporaries, a clear message)",
          str(mode).startswith("refused") and "ran out of room while applying the restore" in str(mode)
          and "state `applying`" in str(mode) and "free some space" in str(mode)[:200] and _flag_state(tgt) == "applying" and _leftovers(tgt) == []
          and not os.path.lexists(os.path.join(tgt, "transcripts.restoring")), (mode, _leftovers(tgt)))
    safety = [n for n in os.listdir(kdir) if n.startswith("pre-restore-") and n.endswith(".keep")]
    check("R-M2: …the safety copy made before `applying` stays (the journal's recovery point)",
          len(safety) == 1, os.listdir(kdir))

    # C: reluare cu spaţiul încă lipsă → refuz înainte de orice scriere, jurnalul neschimbat
    before = sorted(os.listdir(kdir)), open(os.path.join(tgt, ".restore-flag"), "rb").read()
    restore_fs = fake_space(100 * GIB, 1 << 20)
    try:
        mode, _em, _a = boot_check(tgt, benv)
    finally:
        restore_fs()
    after = sorted(os.listdir(kdir)), open(os.path.join(tgt, ".restore-flag"), "rb").read()
    check("R-M2: resume with too little room → refused before writing (remaining work counted), "
          "still `applying`",
          str(mode).startswith("refused") and "resuming this restore" in str(mode)
          and "resumes at the next start" in str(mode) and before == after and _leftovers(tgt) == [],
          (mode, before[0], after[0]))

    # D: spaţiul revine → boot-ul reia şi termină
    mode, email, applied = boot_check(tgt, benv)
    check("R-M2: …once space returns the boot resumes and finishes (source data, flag gone)",
          mode == "protected" and email == "rm2@x" and applied and _flag_state(tgt) is None
          and _leftovers(tgt) == [], (mode, email, applied))


MANIFEST_LEN_PRE = r'''
import sys
from app import backup as _b
_orig = _b._restore_manifest
def _rm(*a, **k):
    doc, raw = _orig(*a, **k)
    print("restore-manifest-len: %d" % len(raw), file=sys.stderr)
    return doc, raw
_b._restore_manifest = _rm
'''


def test_rm3(e):
    """Codex R-M3: what the staging refuses on the TARGET is refused by `verify --for-restore` too,
    before restore.sh stops the app: an unfinished apply journal, a final restore manifest too large."""
    print("── Codex R-M3: publication prerequisites in the preflight")
    kf = e.key_file("rm3.key")
    d = protected_volume(e, "rm3src", kf, email="rm3@x")
    hk, undo_env = _open_volume(d, kf)
    try:
        out = io.BytesIO()
        hostops._local_snapshot(hk, PASS, True, out)
        blob = out.getvalue()
    finally:
        undo_env()
    sha = hashlib.sha256(blob).hexdigest()
    kenv = {"WEBTERM_MASTER_KEY_FILE": kf, "WEBTERM_BACKUP_PASSPHRASE": PASS}
    path = os.path.join(e.base, "rm3.wtbk")
    open(path, "wb").write(blob)

    # 1) ţinta are un jurnal de apply neterminat (`applying`)
    tgt = protected_volume(e, "rm3tgt", kf, email="alt3@x")
    rc, out = hostops_run(e, "rm3tgt", ["stage-restore", "--sha256", sha], blob, kenv)
    fp = os.path.join(tgt, ".restore-flag")
    flag = json.loads(open(fp, "rb").read())
    flag.update(state="applying", quarantine=False, safety="")
    with open(fp, "wb") as f:
        f.write(backup._canon(flag))
    e.app("rm3tgt", ["WEBTERM_MASTER_KEY_FILE=" + kf])
    before = data_tree(tgt)
    rc, out = restore(e, path, "rm3tgt", PE)
    calls = e.calls()
    check("R-M3: unfinished apply journal on the target → refused at verify --for-restore, the app never "
          "stopped, nothing changed",
          rc != 0 and "a restore is being applied" in out and "stop " not in calls
          and data_tree(tgt) == before, out[-500:] + calls)
    rc, out = hostops_run(e, "rm3tgt", ["verify", "--sha256", sha], blob, kenv)
    check("R-M3: …a plain verify (restore test) only notes it (the archive itself is fine)",
          rc == 0 and "a restore would be refused until then" in out, out[-300:])
    rc, out = hostops_run(e, "rm3tgt", ["stage-restore", "--sha256", sha], blob, kenv)
    check("R-M3: …and the staging under its lock still refuses (the authoritative check)",
          rc == hostops.EXIT_REFUSED and "a restore is being applied" in out and data_tree(tgt) == before,
          out[-300:])

    # 2) manifestul final: preflight-ul îl construieşte exact ca staging-ul (aceeaşi lungime)
    tgt2 = protected_volume(e, "rm3big", kf, email="alt4@x")
    rc_v, out_v = hostops_pre(e, "rm3big", ["verify", "--for-restore", "--sha256", sha], blob, kenv,
                              MANIFEST_LEN_PRE)
    rc_s, out_s = hostops_pre(e, "rm3big", ["stage-restore", "--sha256", sha], blob, kenv, MANIFEST_LEN_PRE)
    lv = [ln for ln in out_v.splitlines() if ln.startswith("restore-manifest-len: ")]
    ls = [ln for ln in out_s.splitlines() if ln.startswith("restore-manifest-len: ")]
    check("R-M3: the preflight's restore.json has exactly the staging's length",
          rc_v == 0 and rc_s == 0 and len(lv) == 1 and lv == ls, (lv, ls, out_v[-300:], out_s[-300:]))
    os.unlink(os.path.join(tgt2, ".restore-flag"))
    for n in os.listdir(tgt2):
        if n.startswith(backup.SET_PREFIX):
            shutil.rmtree(os.path.join(tgt2, n))
    # plafonul coborât sub mărimea acestui manifest: verify --for-restore refuză, app-ul nu e oprit
    limit = int(lv[0].split()[-1]) - 1 if lv else 100
    e.app("rm3big", ["WEBTERM_MASTER_KEY_FILE=" + kf])
    before = data_tree(tgt2)
    e.put("hostops_pre", "from app import backup as _b\n_b.RESTORE_MANIFEST_MAX = %d\n" % limit)
    try:
        rc, out = restore(e, path, "rm3big", PE)
        calls = e.calls()
    finally:
        e.put("hostops_pre", None)
    check("R-M3: final restore manifest too large → refused at verify --for-restore, the app never stopped",
          rc != 0 and "restore-manifest" in out and "stop " not in calls and data_tree(tgt2) == before,
          out[-500:] + calls)
    rc, out = restore(e, path, "rm3big", PE)
    check("R-M3: …control: with the normal limit the same restore goes through",
          rc == 0, out[-400:])


def _est_pre(lines):
    """hostops_pre: `estimate` answers exactly `lines` (a broken / old image)."""
    return ("from app import hostops as _h\n"
            "def _est(a):\n    print(%r)\n    return 0\n"
            "_h.cmd_estimate = _est\n") % "\n".join(lines)


def test_rm1(e):
    """Codex R-M1 / R-L1: rotation keeps WEBTERM_BACKUP_KEEP archives (not the reserve in bytes);
    every estimate field validated on its own; an unparseable device counts as shared."""
    print("── Codex R-M1 / R-L1: protected rotation and the estimate protocol")
    kf = e.key_file("rm1.key")
    protected_volume(e, "rm1src", kf, email="rm1@x")
    e.app("rm1src", ["WEBTERM_MASTER_KEY_FILE=" + kf], running=False)
    x = dict(PE, WEBTERM_VOLUME="rm1src", WEBTERM_BACKUP_KEEP="2")
    for label, dev in (("shared filesystem", None), ("distinct filesystem", "987654321")):
        if os.path.isdir(e.out):
            shutil.rmtree(e.out)
        os.makedirs(e.out)
        old = []
        for i, stamp in enumerate(("20200101-000000", "20200102-000000")):
            p = os.path.join(e.out, "webterm-%s.wtbk" % stamp)
            open(p, "wb").write(b"WTBK2 old")
            os.utime(p, (1577836800 + i * 86400,) * 2)
            old.append(p)
        e.put("out_dev", dev)
        try:
            rc, out = e.run("backup.sh", extra=x)
        finally:
            e.put("out_dev", None)
        arcs = sorted(n for n in os.listdir(e.out) if n.startswith("webterm-") and n.endswith(".wtbk"))
        check("R-M1: %s — 3 protected archives with retention 2 → exactly 2 kept (the oldest removed)" % label,
              rc == 0 and len(arcs) == 2 and not os.path.exists(old[0]) and os.path.exists(old[1])
              and "keeping newest 2" in out, (rc, arcs, out[-400:]))
    for bad in ("0", "abc", "-1"):
        if os.path.isdir(e.out):
            shutil.rmtree(e.out)
        rc, out = e.run("backup.sh", extra=dict(x, WEBTERM_BACKUP_KEEP=bad))
        check("R-M1: WEBTERM_BACKUP_KEEP=%r refused before writing" % bad,
              rc == 2 and "WEBTERM_BACKUP_KEEP must be" in out
              and not (os.path.isdir(e.out) and os.listdir(e.out)), out[-300:])

    # R-L1: fiecare câmp al estimării, separat
    good = ["estimate: 1000", "work: 1000", "headroom: 1048576", "device: 7"]
    cases = [
        ("work: missing", [good[0], good[2], good[3]], "work space and reserve"),
        ("headroom: missing", [good[0], good[1], good[3]], "work space and reserve"),
        ("work: garbled", [good[0], "work: 12a", good[2], good[3]], "work space and reserve"),
        ("headroom: garbled", [good[0], good[1], "headroom: 1 048 576", good[3]], "work space and reserve"),
        ("estimate: garbled", ["estimate: 1e3"] + good[1:], "could not estimate"),
        ("estimate: missing", good[1:], "could not estimate"),
        ("device: garbled → shared", good[:3] + ["device: 7x"], "same filesystem"),
        ("device: missing → shared", good[:3], "same filesystem"),
    ]
    for label, lines, want in cases:
        if os.path.isdir(e.out):
            shutil.rmtree(e.out)
        e.put("hostops_pre", _est_pre(lines))
        e.put("df_avail", "3000")          # ≥ estimarea, < estimare + lucru + rezervă
        e.put("out_dev", "8")              # alt dispozitiv decât cel raportat (7)
        try:
            rc, out = e.run("backup.sh", extra=x)
        finally:
            for n in ("hostops_pre", "df_avail", "out_dev"):
                e.put(n, None)
        check("R-L1: %s → refused before writing" % label,
              rc != 0 and want in out and not (os.path.isdir(e.out) and
                                               [n for n in os.listdir(e.out) if not n.startswith(".")]),
              out[-400:])
    # controlul: câmpuri valide, dispozitive diferite → regula „distinct" (doar estimarea) trece
    if os.path.isdir(e.out):
        shutil.rmtree(e.out)
    e.put("hostops_pre", _est_pre(good))
    e.put("out_dev", "8")
    try:
        rc, out = e.run("backup.sh", extra=x)
    finally:
        for n in ("hostops_pre", "out_dev"):
            e.put(n, None)
    check("R-L1: control — valid fields on a distinct device → the backup is written",
          rc == 0 and any(n.endswith(".wtbk") for n in os.listdir(e.out)), out[-400:])


def set_volume(e, name, kf):
    """A protected volume with the schema and one sealed recording (TRACKED_FIXTURE), app stopped."""
    d = e.vol(name)
    os.makedirs(d)
    os.chmod(d, 0o700)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("WEBTERM_", "WT_"))}
    env.update(PYTHONPATH=GATEWAY, WEBTERM_DATA_DIR=d, WEBTERM_TX_RECORDINGS="1", WEBTERM_TEST_GATE="1",
               WEBTERM_PUBLIC_URL="http://127.0.0.1:8000")
    junk = os.path.join(e.base, "junk-" + name)
    p = subprocess.run([sys.executable, "-c", TRACKED_FIXTURE, d, kf, junk + "-g", junk + "-b", PASS], env=env,
                       capture_output=True, text=True, timeout=180)
    assert "tracked-fixture-ok" in p.stdout, p.stdout[-1500:] + p.stderr[-3000:]
    for x in (junk + "-g", junk + "-b"):
        os.unlink(x)
    return d


def _sets(out):
    """H2: the sets live in <backup dir>/sets (the gateway uid's), the backup dir stays root's."""
    d = os.path.join(out, "sets")
    return sorted(n for n in os.listdir(d) if n.startswith("set-")) if os.path.isdir(d) else []


def _singles(out):
    return sorted(n for n in os.listdir(out) if n.startswith("webterm-") and n.endswith(".wtbk")) \
        if os.path.isdir(out) else []


def _indexes(out):
    s = _sets(out)
    return sorted(n for n in os.listdir(os.path.join(out, "sets", s[0])) if n.endswith(".wtbi")) if s else []


OLD_IMAGE = ("import sys\nif sys.argv[1:2] == ['capabilities']:\n"
             "    sys.stderr.write('invalid choice: capabilities\\n'); sys.exit(2)\n")


def test_sets(e):
    """3.9.x backup sets (§12.10.2), phase 5: the mode choice, its fallbacks, the whole-set restore
    test before the writer, the single files' rotation, the set commands and restore.sh's set route."""
    print("── backup sets: backup.sh / restore.sh in set mode")
    kf = e.key_file("sets.key")
    set_volume(e, "bset", kf)
    app_env = ["WEBTERM_MASTER_KEY_FILE=" + kf, "WEBTERM_TX_RECORDINGS=1"]
    e.app("bset", app_env, running=False)
    state = os.path.join(e.base, "bset-state")
    if os.path.isdir(e.out):
        shutil.rmtree(e.out)
    X = {"WEBTERM_VOLUME": "bset", "WEBTERM_BACKUP_PASSPHRASE": PASS, "WEBTERM_BACKUP_STATE_DIR": state,
         "WEBTERM_BACKUP_KEEP": "2"}

    def run(*args, **kw):
        x = dict(X)
        x.update(kw)
        return e.run("backup.sh", *args, extra=x)

    rc, out = run()
    check("sets: the default layout stays single (one .wtbk, no set)", rc == 0 and len(_singles(e.out)) == 1
          and _sets(e.out) == [], out[-500:])
    os.utime(os.path.join(e.out, _singles(e.out)[0]), (1, 1))        # mai vechi decât orice rulare
    rc, out = run(WEBTERM_BACKUP_LAYOUT="set")
    calls = e.calls()
    check("sets: LAYOUT=set (app stopped) → one set, one index, no new single file",
          rc == 0 and "backup set: committed" in out and len(_sets(e.out)) == 1 and len(_indexes(e.out)) == 1
          and len(_singles(e.out)) == 1, out[-700:])
    check("sets: …the whole-set restore test was due (never ran) but no set existed: no container for it, "
          "nothing recorded", "set-list" not in calls and "set-bundle" not in calls
          and not os.path.exists(os.path.join(state, "set", "verify.json")) and "no backup set yet" in out, calls[-1500:])
    check("sets: …the evidence lives in the state directory, outside the backup root",
          os.path.isfile(os.path.join(state, "set", "evidence.json"))
          and not os.path.exists(os.path.join(e.out, "evidence.json")))
    check("sets: …the backup root and the state directory are 0700",
          stat.S_IMODE(os.stat(e.out).st_mode) == 0o700 and stat.S_IMODE(os.stat(state).st_mode) == 0o700)
    rc, out = run(WEBTERM_BACKUP_LAYOUT="set")
    calls = e.calls()
    check("sets: second run → a second index, nothing new stored; with KEEP=2 readable indexes the "
          "script's own single files are rotated away", rc == 0 and len(_indexes(e.out)) == 2
          and "set index 0 new objects" in out and _singles(e.out) == [], out[-700:] + str(os.listdir(e.out)))
    check("sets: …still due (never passed): the index was tested BEFORE the writer, and passed",
          "set-bundle" in calls and calls.index("set-bundle") < calls.index("set-backup")
          and json.load(open(os.path.join(state, "set", "verify.json")))["ok"] is True, calls[-1500:])
    rc, out = run(WEBTERM_BACKUP_LAYOUT="set")
    check("sets: third run → the restore test is not due (it passed under DEEP_DAYS ago): not run again",
          rc == 0 and "set-list" not in e.calls(), e.calls()[-800:])
    rc, out = run(WEBTERM_BACKUP_LAYOUT="single", WEBTERM_BACKUP_KEEP="1")
    check("sets: a single-file run with KEEP=1 rotates single files only — the set is never touched",
          rc == 0 and len(_singles(e.out)) == 1 and len(_indexes(e.out)) >= 2, out[-500:])
    # restore-ul testului întregului set, la cerere
    rc, out = run("--verify-set")
    check("sets: --verify-set → every index tested, ok", rc == 0 and out.count(":ok") == len(_indexes(e.out)) >= 2,
          out[-600:])
    vj = json.load(open(os.path.join(state, "set", "verify.json")))
    check("sets: …verify.json: ok, a known-good index, last_ok set", vj["ok"] is True and vj["known_good"]
          and vj["last_ok"], vj)
    rc, out = run("--verify-set", "--if-due", WEBTERM_BACKUP_LAYOUT="set")
    check("sets: --verify-set --if-due right after a pass → not due, nothing run",
          rc == 0 and "not due" in out and "set-bundle" not in e.calls(), out[-300:])
    # restore.sh pe un index
    idx = os.path.join(e.out, "sets", _sets(e.out)[0], _indexes(e.out)[-1])
    rc, out = restore(e, idx, "bset", PE, args=("--verify",))
    check("sets: restore.sh --verify <set>/idx-….wtbi → bundle built keyless, restore test OK",
          rc == 0 and "bundle of" in out and "restore test OK" in out, out[-700:])
    rc, out = restore(e, os.path.join(e.out, "sets", _sets(e.out)[0], _indexes(e.out)[0]), "bset", PE, args=("--verify",))
    check("sets: …the oldest index too", rc == 0 and "restore test OK" in out, out[-500:])
    # GC şi retragere
    rc, out = run("--set-gc")
    check("sets: --set-gc → gc ok (the installation id comes from the volume)", rc == 0 and "gc: ok" in out,
          out[-500:])
    rc, out = run("--retire-set", _sets(e.out)[0][4:])
    check("sets: --retire-set of the current set → refused, the set stays", rc != 0 and len(_indexes(e.out)) >= 2,
          out[-500:])
    rc, out = run("--retire-set", "nothex")
    check("sets: --retire-set with a malformed id → usage error", rc == 2, out[-200:])
    rc, out = run("--accept-loss", "3")
    check("sets: --accept-loss outside --set-gc → usage error", rc == 2, out[-200:])
    # imagine veche: fără `capabilities`
    n_idx = len(_indexes(e.out))
    # app pornit (rularea în app, prin exec): o imagine fără seturi → un singur fișier, cu motivul
    e.app("bset", app_env, running=True)          # (app() golește hostops_pre: întâi app, apoi imaginea)
    e.put("hostops_pre", OLD_IMAGE)
    rc, out = run(WEBTERM_BACKUP_LAYOUT="set")
    check("sets: an app image without backup sets (app running) → this run is a single file, with the reason",
          rc == 0 and "cannot write backup sets" in out and len(_singles(e.out)) == 2
          and len(_indexes(e.out)) == n_idx, out[-500:])
    rc, out = run("--verify-set")
    check("sets: …--verify-set on that image → refused, clearly", rc != 0 and "no backup-set commands" in out,
          out[-300:])
    e.app("bset", app_env, running=False)
    e.put("hostops_pre", OLD_IMAGE)
    rc, out = restore(e, idx, "bset", PE, args=("--verify",))
    check("sets: …restore.sh of a set index on that image → refused before anything",
          rc != 0 and "older than these host scripts" in out and "set-bundle" not in e.calls(), out[-400:])
    e.put("hostops_pre", None)
    # destinaţie off-host → single
    rc, out = run(WEBTERM_BACKUP_LAYOUT="set", WEBTERM_BACKUP_REMOTE="nowhere:x")
    check("sets: an off-host destination → a single file this run, with the reason",
          "off-host destination is configured" in out and len(_indexes(e.out)) == n_idx, out[-500:])
    # app pornit: fără .ctl nu se poate monta singur → single; cu .ctl dar fără gateway → refuz, nu fallback
    e.app("bset", app_env, running=True)
    rc, out = run(WEBTERM_BACKUP_LAYOUT="set")
    check("sets: app running, its .ctl cannot be mounted alone → a single file, with the reason",
          "control socket cannot be mounted" in out and len(_indexes(e.out)) == n_idx, out[-500:])
    os.makedirs(os.path.join(e.vol("bset"), ".ctl"), 0o700)
    rc, out = run(WEBTERM_BACKUP_LAYOUT="set")
    calls = e.calls()
    check("sets: …with .ctl mounted ALONE (read-only, no volume, no key) but no gateway answering → refused, "
          "no index, no fallback", rc != 0 and len(_indexes(e.out)) == n_idx and ".ctl:/data/.ctl:ro" in calls
          and "-v bset:/data" not in calls.split("set-backup")[0].splitlines()[-1], out[-500:] + calls[-600:])
    shutil.rmtree(os.path.join(e.vol("bset"), ".ctl"))
    # volum legacy: comenzile de set refuză
    legacy_volume(e, "bsetleg")
    e.app("bsetleg", [])
    rc, out = e.run("backup.sh", "--set-gc", extra={"WEBTERM_VOLUME": "bsetleg", "WEBTERM_BACKUP_PASSPHRASE": PASS,
                                                    "WEBTERM_BACKUP_STATE_DIR": state})
    check("sets: --set-gc on a legacy volume → refused", rc != 0 and "protected volume" in out, out[-300:])
    # sursa scriptului: scriitorul viu nu montează niciodată volumul sau cheia
    src = open(os.path.join(REPO, "scripts", "backup.sh")).read()
    body = src.split("keyless() {", 1)[1].split("\n}", 1)[0]
    check("sets: the keyless helper mounts the backup root, the state and the extra mounts only",
          "/data" not in body and "KEY_ARGS" not in body and "--network none" in body)


def _health_log(e):
    """A host-health.sh next to the scripts that only logs `ID|STATUS|MESSAGE` (review phase 5)."""
    hh = os.path.join(e.scripts, "host-health.sh")
    log = os.path.join(e.base, "health.log")
    with open(hh, "w") as f:
        f.write('#!/bin/sh\nprintf "%%s|%%s|%%s\\n" "$2" "$3" "$4" >> %s\n' % log)
    os.chmod(hh, 0o755)
    if os.path.exists(log):
        os.unlink(log)
    return log


def _records(log):
    return [x.split("|", 2) for x in open(log).read().splitlines()] if os.path.exists(log) else []


def test_h1(e):
    """Review phase 5, H1: the verify timer is installed everywhere; it must stay inert without a set,
    never write the nightly `backup` record, skip (not fail) while the nightly holds the lock, and a
    set command on a legacy volume writes nothing."""
    print("── review phase 5, H1: the verify timer and the nightly record")
    import fcntl
    log = _health_log(e)
    try:
        kf = e.key_file("h1.key")
        set_volume(e, "h1v", kf)
        e.app("h1v", ["WEBTERM_MASTER_KEY_FILE=" + kf, "WEBTERM_TX_RECORDINGS=1"], running=False)
        state = os.path.join(e.base, "h1-state")
        if os.path.isdir(e.out):
            shutil.rmtree(e.out)
        X = {"WEBTERM_VOLUME": "h1v", "WEBTERM_BACKUP_PASSPHRASE": PASS, "WEBTERM_BACKUP_STATE_DIR": state}
        # r1: instalare single (implicit) + destinaţie off-host eşuată → nightly warn
        rc, out = e.run("backup.sh", extra=dict(X, WEBTERM_BACKUP_REMOTE="nowhere:x"))
        nightly = [r for r in _records(log) if r[0] == "backup"]
        st_out = os.stat(e.out)
        rc, out = e.run("backup.sh", "--verify-set", "--if-due", extra=X)
        check("H1: default single install, the verify timer → exit 0, no docker, no record, no state dir",
              rc == 0 and e.calls() == "" and _records(log) == nightly and not os.path.exists(state), (out, e.calls()))
        check("…the nightly's warn stays the last `backup` record; the backup directory untouched",
              nightly and nightly[-1][1] == "warn" and os.stat(e.out).st_mode == st_out.st_mode
              and os.stat(e.out).st_uid == st_out.st_uid, (nightly, out[-200:]))
        rc, out = e.run("backup.sh", "--verify-set", "--if-due", extra=dict(X, WEBTERM_BACKUP_LAYOUT="set"))
        check("H1: LAYOUT=set but no set on disk yet → the timer is inert too", rc == 0 and e.calls() == ""
              and _records(log) == nightly, out)
        # r2: seturi; timerul nu atinge niciodată înregistrarea `backup`
        XS = dict(X, WEBTERM_BACKUP_LAYOUT="set")
        e.run("backup.sh", extra=XS)
        e.run("backup.sh", extra=XS)
        before = [r for r in _records(log) if r[0] == "backup"]
        rc, out = e.run("backup.sh", "--verify-set", extra=XS)
        recs = _records(log)
        check("H1: --verify-set writes `backup-verify` only, never `backup`",
              rc == 0 and [r for r in recs if r[0] == "backup"] == before
              and any(r[0] == "backup-verify" and r[1] == "ok" for r in recs), recs[-3:])
        n = len(_records(log))
        rc, out = e.run("backup.sh", "--verify-set", "--if-due", extra=XS)
        check("…not due → exit 0, nothing recorded", rc == 0 and len(_records(log)) == n, out[-200:])
        # nightly-ul ţine lacătul → timerul e amânat, nu eşuat
        fd = os.open(os.path.join(e.base, ".deploy.lock"), os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            os.unlink(os.path.join(state, "last-ok")) if os.path.exists(os.path.join(state, "last-ok")) else None
            rc, out = e.run("backup.sh", "--verify-set", "--if-due", extra=XS)
        finally:
            os.close(fd)
        check("H1: the lifecycle lock is held (nightly running) → the timer skips: exit 0, no record, no docker",
              rc == 0 and "busy" in out and len(_records(log)) == n and e.calls() == "", (out[-300:], e.calls()))
        # r3: volum legacy + comandă de set → refuz, NICIUN fişier scris în directorul de backup
        legacy_volume(e, "h1leg")
        e.app("h1leg", [])
        out_l = os.path.join(e.base, "h1-legacy-out")
        os.makedirs(out_l, 0o700)
        rc, out = e.run("backup.sh", "--verify-set", extra={"WEBTERM_VOLUME": "h1leg", "WEBTERM_BACKUP_PASSPHRASE": PASS,
                                                            "WEBTERM_BACKUP_DIR": out_l, "WEBTERM_BACKUP_STATE_DIR": state})
        check("H1: a set command on a legacy volume → refused and NOTHING written (no cleartext tar.gz)",
              rc != 0 and "protected volume" in out and os.listdir(out_l) == [], (out[-300:], os.listdir(out_l)))
        check("…and it records `backup-verify` error, never `backup`",
              [r[0] for r in _records(log)[n:]] == ["backup-verify"], _records(log)[n:])
    finally:
        os.unlink(os.path.join(e.scripts, "host-health.sh"))


EVIL_BUNDLE = r"""
import os, sys
if sys.argv[1:2] == ["set-bundle"]:
    out = sys.argv[sys.argv.index("--out") + 1]
    name = os.path.join(out, "bundle-" + "ab" * 16 + ".wtbk")
    if os.environ.get("EVIL") == "link":
        os.symlink(os.environ["EVIL_TARGET"], name)
    else:
        os.link(os.environ["EVIL_TARGET"], name)
    print("index idx-x run_id %s sha256 %s" % ("ab" * 16, "0" * 64))
    sys.exit(0)
"""


def test_h2(e):
    """Review phase 5, H2: root never follows a path inside a tree the gateway uid owns. $OUT and the
    state directory stay root's; the writer gets $OUT/sets and $STATE_DIR/set; the builder's bundle is
    renamed into a root-only directory and checked (regular, one link, the gateway uid's) before use."""
    print("── review phase 5, H2: no root path operation inside the gateway uid's trees")
    kf = e.key_file("h2.key")
    set_volume(e, "h2v", kf)
    e.app("h2v", ["WEBTERM_MASTER_KEY_FILE=" + kf, "WEBTERM_TX_RECORDINGS=1"], running=False)
    base = os.path.join(e.base, "h2")
    os.makedirs(base)
    out, state = os.path.join(base, "out"), os.path.join(base, "state")
    X = {"WEBTERM_VOLUME": "h2v", "WEBTERM_BACKUP_PASSPHRASE": PASS, "WEBTERM_BACKUP_DIR": out,
         "WEBTERM_BACKUP_STATE_DIR": state, "WEBTERM_BACKUP_LAYOUT": "set"}
    elsewhere = os.path.join(base, "elsewhere")
    os.makedirs(elsewhere)

    def run(*a, **kw):
        return e.run("backup.sh", *a, extra=dict(X, **kw))

    # $OUT / sets / state / state/set plantate ca symlink → refuz, ţinta neatinsă
    for what in ("out", "sets", "state", "state/set"):
        for d in (out, state):
            shutil.rmtree(d, ignore_errors=True)
            if os.path.islink(d):
                os.unlink(d)
        os.makedirs(out, 0o700)
        os.makedirs(state, 0o700)
        p = {"out": out, "sets": os.path.join(out, "sets"), "state": state,
             "state/set": os.path.join(state, "set")}[what]
        if os.path.isdir(p):
            os.rmdir(p)
        os.symlink(elsewhere, p)
        before = sorted(os.listdir(elsewhere)), os.stat(elsewhere).st_mode
        rc, o = run()
        check("H2: %s planted as a symlink → refused, its target untouched" % what,
              rc != 0 and "REFUSING" in o and (sorted(os.listdir(elsewhere)), os.stat(elsewhere).st_mode) == before
              and "set-backup" not in e.calls(), o[-300:])
        os.unlink(p)
    shutil.rmtree(out, ignore_errors=True)
    shutil.rmtree(state, ignore_errors=True)
    if os.geteuid() == 0:
        os.makedirs(out, 0o700)
        os.chown(out, 12345, 12345)
        rc, o = run()
        check("H2: a backup directory not owned by root → refused (never chowned)",
              rc != 0 and os.stat(out).st_uid == 12345 and "set-backup" not in e.calls(), o[-300:])
        shutil.rmtree(out)
    rc, o = run()
    rc2, o2 = run()
    st_out = os.stat(out)
    check("H2: two set runs → $OUT stays root's (this uid) 0700; sets/ and state/set are the gateway uid's",
          rc == 0 and rc2 == 0 and st_out.st_uid == os.geteuid() and stat.S_IMODE(st_out.st_mode) == 0o700
          and os.path.isdir(os.path.join(out, "sets")) and os.path.isfile(os.path.join(state, "set", "evidence.json"))
          and os.path.isfile(os.path.join(state, "last-ok")), (o[-300:], o2[-300:]))
    check("…no .verify-* directory left behind", not [n for n in os.listdir(out) if n.startswith(".verify-")],
          os.listdir(out))
    # constructorul (al uid-ului gateway-ului) lasă un symlink / un hard link în locul bundle-ului
    secret = os.path.join(base, "root-secret")
    with open(secret, "w") as f:
        f.write("root only")
    os.chmod(secret, 0o600)
    e.put("hostops_pre", EVIL_BUNDLE)
    try:
        for kind in ("link", "hard"):
            rc, o = e.run("backup.sh", "--verify-set", extra=dict(X, EVIL=kind, EVIL_TARGET=secret))
            calls = e.calls()
            check("H2: the builder leaves a %s instead of a bundle → structural, root never streams it"
                  % ("symlink" if kind == "link" else "hard link"),
                  rc != 0 and "structural" in o and "app.hostops verify" not in calls
                  and open(secret).read() == "root only", (o[-400:], calls[-400:]))
    finally:
        e.put("hostops_pre", None)
    check("…and nothing of it is left in the backup directory",
          not [n for n in os.listdir(out) if n.startswith(".verify-")], os.listdir(out))


def test_m1r(e):
    """Review phase 5, M1: restore.sh keeps its private directory root's; the builder gets PRIV/w and
    its bundle is taken by rename and checked before anything reads it."""
    print("── review phase 5, M1: restore.sh's private directory")
    kf = e.key_file("m1r.key")
    set_volume(e, "m1rv", kf)
    e.app("m1rv", ["WEBTERM_MASTER_KEY_FILE=" + kf, "WEBTERM_TX_RECORDINGS=1"], running=False)
    base = os.path.join(e.base, "m1r")
    out, state = os.path.join(base, "out"), os.path.join(base, "state")
    X = {"WEBTERM_VOLUME": "m1rv", "WEBTERM_BACKUP_PASSPHRASE": PASS, "WEBTERM_BACKUP_DIR": out,
         "WEBTERM_BACKUP_STATE_DIR": state, "WEBTERM_BACKUP_LAYOUT": "set"}
    rc, o = e.run("backup.sh", extra=X)
    idx = os.path.join(out, "sets", _sets(out)[0], _indexes(out)[0])
    rc, o = restore(e, idx, "m1rv", PE, args=("--verify",))
    calls = e.calls()
    check("M1: restore --verify of an index → OK; the builder's only writable mount is PRIV/w",
          rc == 0 and "restore test OK" in o and "/w:/out" in calls, (o[-300:], calls[-500:]))
    secret = os.path.join(base, "root-secret")
    with open(secret, "w") as f:
        f.write("root only")
    os.chmod(secret, 0o600)
    e.put("hostops_pre", EVIL_BUNDLE)
    try:
        for kind in ("link", "hard"):
            rc, o = restore(e, idx, "m1rv", dict(PE, EVIL=kind, EVIL_TARGET=secret), args=("--verify",))
            calls = e.calls()
            check("M1: the builder leaves a %s → refused before anything reads it"
                  % ("symlink" if kind == "link" else "hard link"),
                  rc != 0 and "plain file" in o and "app.hostops verify" not in calls
                  and open(secret).read() == "root only", (o[-300:], calls[-300:]))
    finally:
        e.put("hostops_pre", None)


FAIL_BUNDLE = ("import sys\nif sys.argv[1:2] == ['set-bundle']:\n"
               "    print('outcome: structural'); sys.exit(3)\n")


def test_m2r(e):
    """Review phase 5, M2: the single archives are rotated only once the set's restore test passed and
    its known-good index is inside the KEEP window — never while the test failed or never ran."""
    print("── review phase 5, M2: single archives kept until the set is proven")
    kf = e.key_file("m2r.key")
    set_volume(e, "m2rv", kf)
    e.app("m2rv", ["WEBTERM_MASTER_KEY_FILE=" + kf, "WEBTERM_TX_RECORDINGS=1"], running=False)
    base = os.path.join(e.base, "m2r")
    out, state = os.path.join(base, "out"), os.path.join(base, "state")
    X = {"WEBTERM_VOLUME": "m2rv", "WEBTERM_BACKUP_PASSPHRASE": PASS, "WEBTERM_BACKUP_DIR": out,
         "WEBTERM_BACKUP_STATE_DIR": state, "WEBTERM_BACKUP_KEEP": "1"}
    e.run("backup.sh", extra=X)
    X["WEBTERM_BACKUP_LAYOUT"] = "set"
    rc, o = e.run("backup.sh", extra=X)
    check("M2: first set night (restore test never passed) → the single archive stays",
          rc == 0 and len(_singles(out)) == 1 and "kept until" in o, o[-300:])
    e.put("hostops_pre", FAIL_BUNDLE)
    try:
        rc, o = e.run("backup.sh", extra=X)
    finally:
        e.put("hostops_pre", None)
    check("M2: the restore test ran and failed → committed, the single archive still stays",
          rc == 0 and "backup set: committed" in o and len(_singles(out)) == 1, o[-300:])
    rc, o = e.run("backup.sh", extra=X)
    check("M2: the restore test passes (its known-good index kept) → now it is rotated",
          rc == 0 and _singles(out) == [], o[-300:])


def test_m3r(e):
    """Review phase 5, M3: the state directory is never the backup directory, inside it, around it,
    or a symlink (compared by real path)."""
    print("── review phase 5, M3: the state directory apart from the backup directory")
    kf = e.key_file("m3r.key")
    set_volume(e, "m3rv", kf)
    e.app("m3rv", ["WEBTERM_MASTER_KEY_FILE=" + kf, "WEBTERM_TX_RECORDINGS=1"], running=False)
    base = os.path.join(e.base, "m3r")
    out = os.path.join(base, "out")
    os.makedirs(out, 0o700)
    os.makedirs(os.path.join(base, "st"), 0o700)
    os.symlink(os.path.join(base, "st"), os.path.join(base, "st-link"))
    os.symlink(out, os.path.join(base, "out-alias"))
    cases = {"the backup dir itself": out, "inside it": os.path.join(out, "state"),
             "inside it via an alias": os.path.join(base, "out-alias", "state"), "around it": base,
             "a symlink": os.path.join(base, "st-link")}
    for what, st in cases.items():
        rc, o = e.run("backup.sh", extra={"WEBTERM_VOLUME": "m3rv", "WEBTERM_BACKUP_PASSPHRASE": PASS,
                                          "WEBTERM_BACKUP_DIR": out, "WEBTERM_BACKUP_STATE_DIR": st,
                                          "WEBTERM_BACKUP_LAYOUT": "set"})
        check("M3: state directory = %s → refused, nothing written" % what,
              rc != 0 and "REFUSING" in o and "set-backup" not in e.calls()
              and not os.path.exists(os.path.join(out, "sets")), o[-300:])


def test_m4r(e):
    """Review phase 5, M4: no `docker run` gets the passphrase as -e (Config.Env is readable through the
    docker socket proxy); it is a read-only mounted 0444 file in a root-only directory, removed after."""
    print("── review phase 5, M4: the passphrase never in a container's Config.Env")
    import re as _re
    kf = e.key_file("m4r.key")
    set_volume(e, "m4rv", kf)
    e.app("m4rv", ["WEBTERM_MASTER_KEY_FILE=" + kf, "WEBTERM_TX_RECORDINGS=1"], running=False)
    base = os.path.join(e.base, "m4r")
    out, state = os.path.join(base, "out"), os.path.join(base, "state")
    X = {"WEBTERM_VOLUME": "m4rv", "WEBTERM_BACKUP_PASSPHRASE": PASS, "WEBTERM_BACKUP_DIR": out,
         "WEBTERM_BACKUP_STATE_DIR": state}
    allcalls = ""
    rc1, o1 = e.run("backup.sh", extra=X)
    allcalls += e.calls()
    rc2, o2 = e.run("backup.sh", extra=dict(X, WEBTERM_BACKUP_LAYOUT="set"))
    allcalls += e.calls()
    rc3, o3 = e.run("backup.sh", "--verify-set", extra=dict(X, WEBTERM_BACKUP_LAYOUT="set"))
    allcalls += e.calls()
    single = os.path.join(out, _singles(out)[0])
    rc4, o4 = restore(e, single, "m4rv", PE, args=("--verify",))
    allcalls += e.calls()
    idx = os.path.join(out, "sets", _sets(out)[0], _indexes(out)[0])
    rc5, o5 = restore(e, idx, "m4rv", PE, args=("--verify",))
    allcalls += e.calls()
    runs = [c for c in allcalls.splitlines() if c.startswith("run ")]
    leaked = [c for c in runs if _re.search(r"-e WEBTERM_BACKUP_PASSPHRASE(=| |$)", c) or PASS in c]
    srcs = set(_re.findall(r"-v (\S+):/run/webterm-backup-pass:ro", allcalls))
    check("M4: single + set backup, verify-set, two restore tests: all pass",
          (rc1, rc2, rc3, rc4, rc5) == (0, 0, 0, 0, 0), (o2[-200:], o3[-200:], o4[-200:], o5[-200:]))
    check("M4: no `docker run` carries the passphrase in its environment or argv", runs and not leaked,
          leaked[:2])
    check("M4: …it came as the read-only file, and each run removed it", srcs
          and not any(os.path.exists(x) for x in srcs), srcs)


GC_FAILS = ("from app import backupstore\n"
            "def _bad(*a, **k):\n    raise OSError(5, 'injected EIO')\n"
            "backupstore._gc = _bad\n")


def test_l1r(e):
    """Review phase 5, L1: a set GC that did not run (OSError) is a warning, not a silent ok."""
    print("── review phase 5, L1: a failed set GC warns")
    log = _health_log(e)
    try:
        kf = e.key_file("l1r.key")
        set_volume(e, "l1rv", kf)
        e.app("l1rv", ["WEBTERM_MASTER_KEY_FILE=" + kf, "WEBTERM_TX_RECORDINGS=1"], running=False)
        base = os.path.join(e.base, "l1r")
        X = {"WEBTERM_VOLUME": "l1rv", "WEBTERM_BACKUP_PASSPHRASE": PASS, "WEBTERM_BACKUP_DIR": os.path.join(base, "out"),
             "WEBTERM_BACKUP_STATE_DIR": os.path.join(base, "state"), "WEBTERM_BACKUP_LAYOUT": "set"}
        e.run("backup.sh", extra=X)
        e.put("hostops_pre", GC_FAILS)
        try:
            rc, o = e.run("backup.sh", extra=X)
        finally:
            e.put("hostops_pre", None)
        rec = [r for r in _records(log) if r[0] == "backup"][-1]
        check("L1: the set GC raised OSError → committed, but the nightly record is a warning naming it",
              rc == 0 and "set GC did not run" in o and rec[1] == "warn" and "GC" in rec[2], (o[-300:], rec))
    finally:
        os.unlink(os.path.join(e.scripts, "host-health.sh"))


def test_l2r(e):
    """Review phase 5, L2: helpers run with --init and a name carrying the volume and the script's PID;
    the script removes its own on exit / TERM and, under the lifecycle lock, those of a killed run;
    stale .verify-* directories are swept."""
    print("── review phase 5, L2: named helpers, traps, stale private directories")
    import signal
    import time as _t
    kf = e.key_file("l2r.key")
    set_volume(e, "l2rv", kf)
    e.app("l2rv", ["WEBTERM_MASTER_KEY_FILE=" + kf, "WEBTERM_TX_RECORDINGS=1"], running=False)
    base = os.path.join(e.base, "l2r")
    out = os.path.join(base, "out")
    os.makedirs(os.path.join(out, ".verify-stale1", "w"), 0o700)
    X = {"WEBTERM_VOLUME": "l2rv", "WEBTERM_BACKUP_PASSPHRASE": PASS, "WEBTERM_BACKUP_DIR": out,
         "WEBTERM_BACKUP_STATE_DIR": os.path.join(base, "state"), "WEBTERM_BACKUP_LAYOUT": "set"}
    # L-a: etichete exacte — „l2rv-other" și „l2rvX" încep cu „l2rv", dar sunt alte volume
    e.put("helpers", "dead1 l2rv 999999\nother1 l2rv-other 1\nother2 l2rvX 1\nother3 othervol 1\n")
    try:
        rc, o = e.run("backup.sh", extra=X)
    finally:
        e.put("helpers", None)
    calls = e.calls().splitlines()
    runs = [c for c in calls if c.startswith("run ")]
    check("L2/L-a: every helper `docker run` has --init, a --name and the exact volume / pid labels",
          runs and all(" --init " in c and " --name webterm-bk-l2rv-" in c and " --label webterm.bk.volume=l2rv " in c
                       and " --label webterm.bk.pid=" in c for c in runs), runs[:2])
    rms = [c for c in calls if c.startswith("rm")]
    check("L2/L-a: a leftover helper of this volume is removed; those of l2rv-other, l2rvX, othervol are not",
          "rm -f dead1" in calls and not any(x in " ".join(rms) for x in ("other1", "other2", "other3")), rms)
    check("L2: a stale .verify-* directory is swept", rc == 0 and not os.path.exists(os.path.join(out, ".verify-stale1")),
          os.listdir(out))
    # TERM la mijlocul unei rulări: trap-ul scoate ajutoarele ACESTUI pid
    e.put("hostops_pre", "import time, sys\nif sys.argv[1:2] == ['set-backup']:\n    time.sleep(5)\n")
    e.reset_calls()
    try:
        p = subprocess.Popen(["bash", os.path.join(e.scripts, "backup.sh")], cwd=e.inst, env=e.env(X),
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        for _ in range(200):
            if "set-backup" in e.calls():
                break
            _t.sleep(0.1)
        e.put("helpers", "mine42 l2rv %d\nmine43 l2rv-other %d\n" % (p.pid, p.pid))
        p.send_signal(signal.SIGTERM)
        o, _ = p.communicate(timeout=60)
    finally:
        e.put("hostops_pre", None)
        e.put("helpers", None)
    check("L2: SIGTERM mid-run → exit 143 and its own helpers are removed by the trap",
          p.returncode == 143 and "rm -f mine42" in e.calls() and "mine43" not in e.calls(),
          (p.returncode, e.calls()[-300:]))


UNCERTAIN = ("import sys\nif sys.argv[1:2] == ['set-backup']:\n"
             "    print('result: uncertain'); sys.exit(4)\n")
COMMITTED_RC5 = ("import sys\nif sys.argv[1:2] == ['set-backup']:\n"
                 "    from app import hostops\n    hostops.main(sys.argv[1:]); sys.exit(5)\n")


def test_l4r(e):
    """Review phase 5, L4: last_ok survives a failed pass; usage errors; uncertain = exit 4; a committed
    index with a non-zero writer exit is a warning, not 'no index was committed'; no warning on the
    first night before a set exists."""
    print("── review phase 5, L4: small contract fixes")
    st = tempfile.mkdtemp(dir=e.base)
    hostops.record_verify(st, [(2, "ab" * 16, "ok")], now=1_800_000_000)
    doc = hostops.record_verify(st, [(3, "cd" * 16, "structural")], now=1_800_086_400)
    check("L4: a failed pass keeps last_ok from the previous passing one",
          doc["ok"] is False and doc["last_ok"] == 1_800_000_000, doc)
    for args, extra in ((("--if-due",), {}), (("--force-opens",), {}), (("--set-gc", "--force-recent"), {})):
        rc, o = e.run("backup.sh", *args, extra=extra)
        check("L4: backup.sh %s → usage error (exit 2)" % " ".join(args), rc == 2 and e.calls() == "", o[-200:])
    rc, o = e.run("restore.sh", "--unlocked-copy", os.path.join(e.base, "x.wtbk"))
    open(os.path.join(e.base, "x.wtbk"), "wb").write(b"WTBK2")
    rc, o = e.run("restore.sh", "--unlocked-copy", os.path.join(e.base, "x.wtbk"))
    check("L4: restore.sh --unlocked-copy on a non-set archive → usage error", rc == 2 and e.calls() == "", o[-200:])
    log = _health_log(e)
    try:
        kf = e.key_file("l4r.key")
        set_volume(e, "l4rv", kf)
        e.app("l4rv", ["WEBTERM_MASTER_KEY_FILE=" + kf, "WEBTERM_TX_RECORDINGS=1"], running=False)
        base = os.path.join(e.base, "l4r")
        X = {"WEBTERM_VOLUME": "l4rv", "WEBTERM_BACKUP_PASSPHRASE": PASS, "WEBTERM_BACKUP_DIR": os.path.join(base, "out"),
             "WEBTERM_BACKUP_STATE_DIR": os.path.join(base, "state"), "WEBTERM_BACKUP_LAYOUT": "set"}
        rc, o = e.run("backup.sh", extra=X)
        rec = [r for r in _records(log) if r[0] == "backup"][-1]
        check("L4: first set night (no set existed) → ok, no false warning or note", rc == 0 and rec[1] == "ok"
              and "restore test" not in rec[2], rec)
        e.put("hostops_pre", UNCERTAIN)
        try:
            rc, o = e.run("backup.sh", extra=X)
        finally:
            e.put("hostops_pre", None)
        check("L4: an uncertain set run → exit 4 (documented), recorded as an error",
              rc == 4 and "may or may not be committed" in o
              and [r for r in _records(log) if r[0] == "backup"][-1][1] == "error", o[-300:])
        e.put("hostops_pre", COMMITTED_RC5)
        try:
            rc, o = e.run("backup.sh", extra=X)
        finally:
            e.put("hostops_pre", None)
        rec = [r for r in _records(log) if r[0] == "backup"][-1]
        check("L4: committed but the writer exited 5 → exit 0 with a warning, never 'no index was committed'",
              rc == 0 and "no index was committed" not in o and rec[1] == "warn" and "exited 5" in rec[2], (o[-300:], rec))
    finally:
        os.unlink(os.path.join(e.scripts, "host-health.sh"))


NO_PASSFILE = ("import sys\nif sys.argv[1:2] == ['capabilities']:\n"
               "    print('set: 1'); print('outcome-contract: 1'); sys.exit(0)\n")


def test_m1v(e):
    """Verification of phase 5, M-1: an app image that cannot read the passphrase from a file (no
    `passphrase-file`, or no `capabilities` at all: ≤ 3.9.2, e.g. after rollback.sh) gets a clear refusal
    naming the cause and the remedy, before anything is stopped, staged or written; never `-e`."""
    print("── phase-5 verification, M-1: old images and the passphrase file")
    kf = e.key_file("m1v.key")
    protected_volume(e, "m1v", kf)
    good = os.path.join(e.base, "m1v.wtbk")
    e.app("m1v", ["WEBTERM_MASTER_KEY_FILE=" + kf], running=False)
    rc, out = backup_run(e, "m1v", PE)
    shutil.copy(newest(e), good)
    calls = e.calls()
    check("M-1: a new image → the stopped route gets the passphrase as a file, capabilities asked once",
          rc == 0 and "WEBTERM_BACKUP_PASSPHRASE_FILE=" in calls and calls.count("app.hostops capabilities") == 1,
          (out[-300:], calls.count("app.hostops capabilities")))
    for label, pre in (("no 'capabilities' at all", OLD_IMAGE), ("no 'passphrase-file'", NO_PASSFILE)):
        e.put("hostops_pre", pre)
        try:
            rc, out = backup_run(e, "m1v", PE)
            calls = e.calls()
            check("M-1: backup.sh, app stopped, image with %s → refused, names the cause and the remedy, "
                  "nothing written" % label,
                  rc != 0 and "passphrase from a file" in out and "backup.sh.bak" in out
                  and "app.hostops backup" not in calls and "-e WEBTERM_BACKUP_PASSPHRASE " not in calls
                  and _singles(e.out) == [], (out[-400:], calls[-300:]))
            rc, out = restore(e, good, "m1v", PE)
            calls = e.calls()
            check("M-1: restore.sh, image with %s → refused before the app is stopped or anything staged" % label,
                  rc != 0 and "older than these host scripts" in out and "restore.sh.bak" in out
                  and "stop " not in calls and "stage-restore" not in calls, (out[-400:], calls[-300:]))
        finally:
            e.put("hostops_pre", None)


def test_lb(e):
    """Verification of phase 5, L-b: with a Docker API ≥ 1.45 the live writer gets .ctl as a volume
    subpath (resolved by the daemon inside the volume); older → the read-only bind of the host path."""
    print("── phase-5 verification, L-b: .ctl as a volume subpath when Docker can")
    kf = e.key_file("lb.key")
    set_volume(e, "lbv", kf)
    e.app("lbv", ["WEBTERM_MASTER_KEY_FILE=" + kf, "WEBTERM_TX_RECORDINGS=1"], running=True)
    os.makedirs(os.path.join(e.vol("lbv"), ".ctl"), 0o700)
    base = os.path.join(e.base, "lb")
    X = {"WEBTERM_VOLUME": "lbv", "WEBTERM_BACKUP_PASSPHRASE": PASS, "WEBTERM_BACKUP_DIR": os.path.join(base, "out"),
         "WEBTERM_BACKUP_STATE_DIR": os.path.join(base, "state"), "WEBTERM_BACKUP_LAYOUT": "set"}
    try:
        # „CLIENT SERVER", ca `docker version --format '{{.Client.APIVersion}} {{.Server.APIVersion}}'`
        for api, want in (("1.47 1.47", "subpath"), ("1.44 1.44", "bind"), (None, "bind"),
                          ("1.43 1.47", "bind"), ("1.47 1.44", "bind"), ("1.47", "bind")):
            e.put("docker_api", api)
            rc, o = e.run("backup.sh", extra=X)
            line = [c for c in e.calls().splitlines() if "set-backup" in c][-1:] or [""]
            got = "subpath" if "volume-subpath=.ctl" in line[0] else ("bind" if ".ctl:/data/.ctl:ro" in line[0] else "?")
            check("L-b: Docker API %s → .ctl by %s (never the whole volume)" % (api or "unknown", want),
                  got == want and " -v lbv:/data" not in line[0], line[0][-300:])
    finally:
        e.put("docker_api", None)


def test_lc(e):
    """Verification of phase 5, L-c: $OUT / $STATE_DIR are refused when an ancestor of their real path
    is someone else's, or writable by group/others without the sticky bit."""
    print("── phase-5 verification, L-c: safe ancestors")
    kf = e.key_file("lc.key")
    set_volume(e, "lcv", kf)
    e.app("lcv", ["WEBTERM_MASTER_KEY_FILE=" + kf, "WEBTERM_TX_RECORDINGS=1"], running=False)
    base = os.path.join(e.base, "lc")
    os.makedirs(base, 0o700)
    open_anc = os.path.join(base, "open")
    os.makedirs(open_anc)
    os.chmod(open_anc, 0o777)
    sticky = os.path.join(base, "sticky")
    os.makedirs(sticky)
    os.chmod(sticky, 0o1777)
    cases = [("an ancestor of the backup dir is world-writable (no sticky)", os.path.join(open_anc, "out"),
              os.path.join(base, "st1"), False),
             ("an ancestor of the state dir is world-writable (no sticky)", os.path.join(base, "out2"),
              os.path.join(open_anc, "st"), False),
             ("a sticky world-writable ancestor (like /tmp) is fine", os.path.join(sticky, "out3"),
              os.path.join(base, "st3"), True)]
    if os.geteuid() == 0:
        other = os.path.join(base, "other")
        os.makedirs(other, 0o755)
        os.chown(other, 12345, 12345)
        cases.append(("an ancestor owned by another uid", os.path.join(other, "out"), os.path.join(base, "st4"), False))
    for what, out, st, ok_ in cases:
        rc, o = e.run("backup.sh", extra={"WEBTERM_VOLUME": "lcv", "WEBTERM_BACKUP_PASSPHRASE": PASS,
                                          "WEBTERM_BACKUP_DIR": out, "WEBTERM_BACKUP_STATE_DIR": st,
                                          "WEBTERM_BACKUP_LAYOUT": "set"})
        if ok_:
            check("L-c: %s → the set run proceeds" % what, rc == 0 and "backup set: committed" in o, o[-300:])
        else:
            check("L-c: %s → refused, nothing written" % what, rc != 0 and "REFUSING" in o
                  and "set-backup" not in e.calls() and not os.path.exists(os.path.join(out, "sets")), o[-300:])


def _tree(path):
    """Every entry under PATH (PATH included) with its mode, or None when PATH is absent."""
    if not os.path.lexists(path):
        return None
    res = {".": os.lstat(path).st_mode}
    for root, dirs, files in os.walk(path):
        for n in dirs + files:
            p = os.path.join(root, n)
            res[os.path.relpath(p, path)] = os.lstat(p).st_mode
    return res


def test_h1a(e):
    """Audit 2026-12-05, H1: the backup and state directories are validated BEFORE any root
    filesystem operation on them (mkdir, chmod, the timer reading last-ok). A refused configuration
    leaves both trees, and their modes, exactly as they were."""
    print("── audit 2026-12-05, H1: path checks come before root filesystem operations")
    kf = e.key_file("h1a.key")
    set_volume(e, "h1av", kf)
    e.app("h1av", ["WEBTERM_MASTER_KEY_FILE=" + kf, "WEBTERM_TX_RECORDINGS=1"], running=False)
    base = os.path.join(e.base, "h1a")
    os.makedirs(base, 0o700)
    open_anc = os.path.join(base, "open")
    os.makedirs(open_anc)
    os.chmod(open_anc, 0o777)
    real = os.path.join(base, "real")
    os.makedirs(real, 0o700)
    os.symlink(real, os.path.join(base, "link"))
    # un $OUT existent, 0755, cu o arhivă single: cod vechi îl făcea 0700 înainte de refuz
    old_out = os.path.join(open_anc, "out-existing")
    os.makedirs(os.path.join(old_out, "sets"))
    os.chmod(old_out, 0o755)
    open(os.path.join(old_out, "webterm-20260101-000000.wtbk"), "w").write("x")
    cases = [("an existing backup dir under a world-writable ancestor", old_out, os.path.join(base, "st1")),
             ("a missing backup dir under a world-writable ancestor", os.path.join(open_anc, "out-new"),
              os.path.join(base, "st2")),
             ("a safe backup dir, the state dir under a world-writable ancestor", os.path.join(base, "out3"),
              os.path.join(open_anc, "st3")),
             ("a symlink in the backup dir's path", os.path.join(base, "link", "out4"), os.path.join(base, "st4")),
             ("a symlink in the state dir's path", os.path.join(base, "out5"), os.path.join(base, "link", "st5"))]
    for what, out, st in cases:
        for args in ((), ("--verify-set",), ("--set-gc",)):
            before = (_tree(out), _tree(st), _tree(real), _tree(open_anc))
            rc, o = e.run("backup.sh", *args, extra={"WEBTERM_VOLUME": "h1av", "WEBTERM_BACKUP_PASSPHRASE": PASS,
                                                     "WEBTERM_BACKUP_DIR": out, "WEBTERM_BACKUP_STATE_DIR": st,
                                                     "WEBTERM_BACKUP_LAYOUT": "set"})
            after = (_tree(out), _tree(st), _tree(real), _tree(open_anc))
            check("H1 (audit 2026-12-05): %s, %s → refused before any docker call; trees and modes unchanged"
                  % (what, " ".join(args) or "nightly"),
                  rc == 1 and "REFUSING" in o and e.calls() == "" and before == after, (o[-300:], e.calls()))
    # timerul: last-ok proaspăt într-o stare nesigură; codul vechi îl citea („not due", exit 0) înainte
    # de orice verificare a căii
    st = os.path.join(open_anc, "timer-state")
    os.makedirs(st, 0o700)
    open(os.path.join(st, "last-ok"), "w").write("%d\n" % int(time.time()))
    out = os.path.join(base, "timer-out")
    os.makedirs(os.path.join(out, "sets", "set-" + "a" * 32), 0o700)
    os.chmod(out, 0o700)
    before = (_tree(out), _tree(st))
    rc, o = e.run("backup.sh", "--verify-set", "--if-due", extra={
        "WEBTERM_BACKUP_LAYOUT": "set", "WEBTERM_BACKUP_DIR": out, "WEBTERM_BACKUP_STATE_DIR": st})
    check("H1: the timer refuses an unsafe state dir before reading its last-ok (no 'not due' exit 0)",
          rc == 1 and "REFUSING" in o and "not due" not in o and e.calls() == ""
          and (_tree(out), _tree(st)) == before, o[-300:])
    # timerul: $OUT scriibil de grup → refuzat, modul neatins
    os.chmod(out, 0o770)
    rc, o = e.run("backup.sh", "--verify-set", "--if-due", extra={
        "WEBTERM_BACKUP_LAYOUT": "set", "WEBTERM_BACKUP_DIR": out,
        "WEBTERM_BACKUP_STATE_DIR": os.path.join(base, "timer-state-ok")})
    check("H1: the timer refuses a group-writable backup dir, mode left 0770, no state dir created",
          rc == 1 and "REFUSING" in o and stat.S_IMODE(os.stat(out).st_mode) == 0o770
          and not os.path.exists(os.path.join(base, "timer-state-ok")), o[-300:])
    # neschimbat: fără modul set, timerul iese înaintea oricărei verificări (chiar cu căi nesigure)
    rc, o = e.run("backup.sh", "--verify-set", "--if-due", extra={
        "WEBTERM_BACKUP_DIR": out, "WEBTERM_BACKUP_STATE_DIR": st})
    check("H1: layout not 'set' → the timer is still an early no-op", rc == 0 and "nothing to do" in o
          and e.calls() == "", o[-300:])

def test_m1a(e):
    """Audit 2026-12-05, M1: a set on disk that no passphrase-opening set answers for (set-list says
    `set: none`) is a failed whole-set test, not "nothing to test": exit 1, `backup-verify` error,
    the nightly turns `warn`; last-ok and verify.json's last_ok stay. An empty set root stays quiet."""
    print("── audit 2026-12-05, M1: an existing set that cannot be opened")
    log = _health_log(e)
    try:
        kf = e.key_file("m1a.key")
        set_volume(e, "m1av", kf)
        e.app("m1av", ["WEBTERM_MASTER_KEY_FILE=" + kf, "WEBTERM_TX_RECORDINGS=1"], running=False)
        base = os.path.join(e.base, "m1a")
        os.makedirs(base, 0o700)
        out, state = os.path.join(base, "out"), os.path.join(base, "state")
        XS = {"WEBTERM_VOLUME": "m1av", "WEBTERM_BACKUP_PASSPHRASE": PASS, "WEBTERM_BACKUP_DIR": out,
              "WEBTERM_BACKUP_STATE_DIR": state, "WEBTERM_BACKUP_LAYOUT": "set"}
        # rădăcina de seturi există, dar e goală → tăcere (prima noapte), nu eroare
        os.makedirs(os.path.join(out, "sets"), 0o700)
        os.chmod(out, 0o700)
        n = len(_records(log))
        rc, o = e.run("backup.sh", "--verify-set", extra=XS)
        check("M1: an empty set root → exit 0, nothing to test, no error record",
              rc == 0 and "no backup set yet" in o
              and not any(r[1] == "error" for r in _records(log)[n:]), (o[-300:], _records(log)[n:]))
        e.run("backup.sh", extra=XS)
        rc, o = e.run("backup.sh", "--verify-set", extra=XS)
        last_ok = os.path.join(state, "last-ok")
        vj = os.path.join(state, "set", "verify.json")
        check("M1: setup — the set verifies with the right passphrase", rc == 0 and os.path.exists(last_ok), o[-300:])
        snap = (open(last_ok).read(), os.stat(last_ok).st_mtime_ns, json.load(open(vj)).get("last_ok"))
        wrong = dict(XS, WEBTERM_BACKUP_PASSPHRASE=PASS + "-changed")
        n = len(_records(log))
        rc, o = e.run("backup.sh", "--verify-set", extra=wrong)
        recs = _records(log)[n:]
        check("M1: manual --verify-set, no set opens → exit 1 and a `backup-verify` error (not a silent pass)",
              rc == 1 and [r[:2] for r in recs] == [["backup-verify", "error"]] and "none could be opened" in o
              and "possible causes" in o, (o[-300:], recs))
        check("…last-ok and verify.json's last_ok are kept",
              (open(last_ok).read(), os.stat(last_ok).st_mtime_ns, json.load(open(vj)).get("last_ok")) == snap, snap)
        # scadent (last-ok vechi) → timerul rulează testul și eșuează la fel
        open(last_ok, "w").write("1000\n")
        n = len(_records(log))
        rc, o = e.run("backup.sh", "--verify-set", "--if-due", extra=wrong)
        recs = _records(log)[n:]
        check("M1: the due timer → exit 1, `backup-verify` error, last-ok untouched",
              rc == 1 and [r[:2] for r in recs] == [["backup-verify", "error"]]
              and open(last_ok).read() == "1000\n", (o[-300:], recs))
        n = len(_records(log))
        rc, o = e.run("backup.sh", extra=wrong)
        recs = _records(log)[n:]
        check("M1: the nightly with the due test unable to open the set → the `backup` record is warn",
              rc == 0 and [r[:2] for r in recs] == [["backup-verify", "error"], ["backup", "warn"]]
              and "did not pass" in recs[-1][2] and open(last_ok).read() == "1000\n", (o[-300:], recs))
        # L-a (review): o inițializare abandonată (prima noapte eșuată) nu e „parola schimbată"
        out2, state2 = os.path.join(base, "out-ab"), os.path.join(base, "state-ab")
        os.makedirs(os.path.join(out2, "sets", "set-" + "c" * 32, ".tmp"), 0o700)
        open(os.path.join(out2, "sets", ".webterm-backup.lock"), "w").close()   # scriitorul îl crease
        os.chmod(out2, 0o700)
        XA = dict(XS, WEBTERM_BACKUP_DIR=out2, WEBTERM_BACKUP_STATE_DIR=state2)
        n = len(_records(log))
        rc, o = e.run("backup.sh", "--verify-set", extra=XA)
        check("L-a: only an abandoned initialization → nothing to test, exit 0, no error, no passphrase blamed",
              rc == 0 and "did not finish" in o and "passphrase" not in o
              and not any(r[1] == "error" for r in _records(log)[n:]), (o[-300:], _records(log)[n:]))
        rc, o = e.run("backup.sh", "--verify-set", "--if-due", extra=XA)
        check("L-a: …the due timer too", rc == 0 and "passphrase" not in o
              and not any(r[1] == "error" for r in _records(log)[n:]), (o[-300:], _records(log)[n:]))
        rc, o = e.run("backup.sh", extra=XA)
        recs = _records(log)[n:]
        check("L-a: the nightly after it: no `backup-verify` error, the set commits, the `backup` record "
              "does not blame the restore test", rc == 0 and "backup set: committed" in o
              and not any(r[0] == "backup-verify" and r[1] == "error" for r in recs)
              and recs and "did not pass" not in recs[-1][2], (o[-300:], recs))
        # un fișier numit ca un set (nu director) → tot eroare, cu cauzele enumerate
        out3 = os.path.join(base, "out-nd")
        os.makedirs(os.path.join(out3, "sets"), 0o700)
        os.chmod(out3, 0o700)
        open(os.path.join(out3, "sets", "set-" + "d" * 32), "w").write("x")
        open(os.path.join(out3, "sets", ".webterm-backup.lock"), "w").close()
        n = len(_records(log))
        rc, o = e.run("backup.sh", "--verify-set", extra=dict(XS, WEBTERM_BACKUP_DIR=out3,
                                                              WEBTERM_BACKUP_STATE_DIR=os.path.join(base, "state-nd")))
        recs = _records(log)[n:]
        check("L-a: a set-* entry that is not a directory → error naming it, with the possible causes",
              rc == 1 and [r[:2] for r in recs] == [["backup-verify", "error"]] and "not a directory" in o
              and "possible causes" in o, (o[-300:], recs))
    finally:
        os.unlink(os.path.join(e.scripts, "host-health.sh"))


def test_glob1(e):
    """Audit 2026-12-05, handoff 1: the configured backup path is never a glob. Under a literal
    `backup[1]` the timer and the restore test find the set there (not a false "no set"), and an
    empty `empty[1]` is not mistaken for a sibling `empty1` that holds a set."""
    print("── audit 2026-12-05, handoff 1: glob characters in the backup path")
    log = _health_log(e)
    try:
        kf = e.key_file("g1.key")
        set_volume(e, "g1v", kf)
        e.app("g1v", ["WEBTERM_MASTER_KEY_FILE=" + kf, "WEBTERM_TX_RECORDINGS=1"], running=False)
        base = os.path.join(e.base, "g1")
        os.makedirs(base, 0o700)
        out, state = os.path.join(base, "backup[1]"), os.path.join(base, "state")
        XS = {"WEBTERM_VOLUME": "g1v", "WEBTERM_BACKUP_PASSPHRASE": PASS, "WEBTERM_BACKUP_DIR": out,
              "WEBTERM_BACKUP_STATE_DIR": state, "WEBTERM_BACKUP_LAYOUT": "set"}
        rc, o = e.run("backup.sh", extra=XS)
        check("handoff 1: a set run into a literal backup[1] commits", rc == 0 and "backup set: committed" in o, o[-300:])
        last_ok = os.path.join(state, "last-ok")
        if os.path.exists(last_ok):
            os.unlink(last_ok)
        n = len(_records(log))
        rc, o = e.run("backup.sh", "--verify-set", "--if-due", extra=XS)
        recs = _records(log)[n:]
        check("handoff 1: the due timer under backup[1] verifies the set there and records ok",
              rc == 0 and [r[:2] for r in recs] == [["backup-verify", "ok"]] and os.path.exists(last_ok),
              (o[-300:], recs))
        n = len(_records(log))
        rc, o = e.run("backup.sh", "--verify-set", extra=XS)
        recs = _records(log)[n:]
        check("handoff 1: manual --verify-set under backup[1] verifies too",
              rc == 0 and [r[:2] for r in recs] == [["backup-verify", "ok"]], (o[-300:], recs))
        empty = os.path.join(base, "empty[1]")
        os.makedirs(os.path.join(empty, "sets"), 0o700)
        os.chmod(empty, 0o700)
        os.makedirs(os.path.join(base, "empty1", "sets", "set-" + "b" * 32), 0o700)
        n = len(_records(log))
        rc, o = e.run("backup.sh", "--verify-set", "--if-due", extra=dict(XS, WEBTERM_BACKUP_DIR=empty))
        check("handoff 1: an empty empty[1] is not matched to the sibling empty1's set → timer inert",
              rc == 0 and "no backup set" in o and e.calls() == "" and len(_records(log)) == n, (o[-300:], e.calls()))
    finally:
        os.unlink(os.path.join(e.scripts, "host-health.sh"))

def test_ld(e):
    """Verification of phase 5, L-d: the passphrase file lives under the root-owned run directory
    (/run/webterm-backup: tmpfs), created 0700 when missing, refused when it is a symlink or someone
    else's; entries of dead runs are swept at start."""
    print("── phase-5 verification, L-d: the passphrase file under /run/webterm-backup")
    kf = e.key_file("ld.key")
    protected_volume(e, "ldv", kf)
    e.app("ldv", ["WEBTERM_MASTER_KEY_FILE=" + kf], running=False)
    run_dir = os.path.join(e.base, "ld-run")
    X = dict(PE, WEBTERM_BACKUP_RUN_DIR=run_dir)
    rc, o = backup_run(e, "ldv", X)
    calls = e.calls()
    check("L-d: created 0700 when missing; the file was mounted from it and removed after",
          rc == 0 and stat.S_IMODE(os.stat(run_dir).st_mode) == 0o700 and ("-v %s/p." % run_dir) in calls
          and os.listdir(run_dir) == [], (o[-200:], os.listdir(run_dir)))
    os.makedirs(os.path.join(run_dir, "p.999999999.stale"))
    open(os.path.join(run_dir, "p.999999999.stale", "p"), "w").write("old secret")
    os.makedirs(os.path.join(run_dir, "p.%d.live" % os.getpid()))
    rc, o = backup_run(e, "ldv", X)
    check("L-d: a dead run's entry is swept; a live process's entry is kept",
          rc == 0 and sorted(os.listdir(run_dir)) == ["p.%d.live" % os.getpid()], os.listdir(run_dir))
    shutil.rmtree(run_dir)
    os.symlink(os.path.join(e.base, "elsewhere-run"), run_dir)
    os.makedirs(os.path.join(e.base, "elsewhere-run"))
    rc, o = backup_run(e, "ldv", X)
    check("L-d: the run directory is a symlink → refused, nothing written there",
          rc != 0 and "must be a directory owned by root" in o and os.listdir(os.path.join(e.base, "elsewhere-run")) == [],
          o[-300:])
    rc, o = restore(e, os.path.join(e.base, "nope.wtbk"), "ldv", X)
    open(os.path.join(e.base, "ld.wtbk"), "wb").write(b"WTBK2" + b"\0" * 40)
    rc, o = restore(e, os.path.join(e.base, "ld.wtbk"), "ldv", X, args=("--verify",))
    check("L-d: restore.sh refuses the symlinked run directory too", rc != 0 and "must be a directory owned by root" in o,
          o[-300:])
    os.unlink(run_dir)


def test_le(e):
    """Verification of phase 5, L-e: the app unhealthy while the verify timer runs is a skip (warn),
    not an error, and the timer still never writes the nightly record."""
    print("── phase-5 verification, L-e: an unhealthy app during the verify timer")
    log = _health_log(e)
    try:
        kf = e.key_file("le.key")
        set_volume(e, "lev", kf)
        e.app("lev", ["WEBTERM_MASTER_KEY_FILE=" + kf, "WEBTERM_TX_RECORDINGS=1"], running=False)
        base = os.path.join(e.base, "le")
        X = {"WEBTERM_VOLUME": "lev", "WEBTERM_BACKUP_PASSPHRASE": PASS, "WEBTERM_BACKUP_DIR": os.path.join(base, "out"),
             "WEBTERM_BACKUP_STATE_DIR": os.path.join(base, "state"), "WEBTERM_BACKUP_LAYOUT": "set"}
        e.run("backup.sh", extra=X)
        e.app("lev", ["WEBTERM_MASTER_KEY_FILE=" + kf, "WEBTERM_TX_RECORDINGS=1"], running=True, health="starting")
        n = len(_records(log))
        rc, o = e.run("backup.sh", "--verify-set", "--if-due", extra=X)
        recs = _records(log)[n:]
        check("L-e: app not healthy during the timer → exit 0, `backup-verify` warn (skipped), no `backup` record",
              rc == 0 and [r[:2] for r in recs] == [["backup-verify", "warn"]] and "skipped" in recs[0][2], (o[-300:], recs))
    finally:
        os.unlink(os.path.join(e.scripts, "host-health.sh"))


def test_lg(e):
    """Phase-5 re-verification, L-g: a set install whose nightly falls back to a single file records
    the configured layout too, so System health keeps showing the set's restore test."""
    print("── phase-5 re-verification, L-g: configured_layout in the nightly record")
    hh = os.path.join(e.scripts, "host-health.sh")
    log = os.path.join(e.base, "health-lg.log")
    with open(hh, "w") as f:
        f.write('#!/bin/sh\nprintf "%%s|%%s|%%s\\n" "$2" "$3" "$5" >> %s\n' % log)
    os.chmod(hh, 0o755)
    try:
        kf = e.key_file("lg.key")
        set_volume(e, "lgv", kf)
        e.app("lgv", ["WEBTERM_MASTER_KEY_FILE=" + kf, "WEBTERM_TX_RECORDINGS=1"], running=False)
        base = os.path.join(e.base, "lg")
        X = {"WEBTERM_VOLUME": "lgv", "WEBTERM_BACKUP_PASSPHRASE": PASS, "WEBTERM_BACKUP_DIR": os.path.join(base, "out"),
             "WEBTERM_BACKUP_STATE_DIR": os.path.join(base, "state"), "WEBTERM_BACKUP_LAYOUT": "set",
             "WEBTERM_BACKUP_REMOTE": "nowhere:x"}
        e.run("backup.sh", extra=X)
        rec = [x.split("|", 2) for x in open(log).read().splitlines() if x.startswith("backup|")][-1]
        data = json.loads(rec[2])
        check("L-g: LAYOUT=set falling back to single (off-host) → layout single, configured_layout set",
              data.get("layout") == "single" and data.get("configured_layout") == "set", rec)
        e.run("backup.sh", extra=dict(X, WEBTERM_BACKUP_LAYOUT="single"))
        rec = [x.split("|", 2) for x in open(log).read().splitlines() if x.startswith("backup|")][-1]
        check("L-g: a plain single install → configured_layout single", json.loads(rec[2]).get("configured_layout") == "single",
              rec)
    finally:
        os.unlink(hh)


def test_lh(e):
    """Phase-5 re-verification, L-h: restore.sh refuses an image without `passphrase-file` only where
    its container needs the passphrase (a .wtbk, a set); a 3.7 .tar.gz(.enc) still restores on it."""
    print("── phase-5 re-verification, L-h: old images and 3.7 archives")
    legacy_volume(e, "lhleg")
    e.app("lhleg", [], running=False)
    rc, o = backup_run(e, "lhleg", PE, plaintext_ok=False)
    enc = [n for n in os.listdir(e.out) if n.endswith(".tar.gz.enc")]
    check("L-h: fixture — a legacy volume's encrypted 3.7 archive", rc == 0 and len(enc) == 1, o[-300:])
    enc_path = os.path.join(e.base, "lh.tar.gz.enc")
    shutil.copy(os.path.join(e.out, enc[0]), enc_path)
    e.app("lhleg", [], running=False)
    e.put("hostops_pre", OLD_IMAGE)
    try:
        rc, o = restore(e, enc_path, "lhleg", PE, args=("--verify",))
    finally:
        e.put("hostops_pre", None)
    check("L-h: an old image (no passphrase-file) + a .tar.gz.enc → not refused for the passphrase file; "
          "the restore test runs", rc == 0 and "older than these host scripts" not in o and "restore test OK" in o,
          o[-400:])
    kf = e.key_file("lh.key")
    protected_volume(e, "lhprot", kf)
    e.app("lhprot", ["WEBTERM_MASTER_KEY_FILE=" + kf], running=False)
    rc, o = backup_run(e, "lhprot", PE)
    wtbk_path = os.path.join(e.base, "lh.wtbk")
    shutil.copy(newest(e), wtbk_path)
    e.app("lhprot", ["WEBTERM_MASTER_KEY_FILE=" + kf], running=False)
    e.put("hostops_pre", OLD_IMAGE)
    try:
        rc, o = restore(e, wtbk_path, "lhprot", PE, args=("--verify",))
    finally:
        e.put("hostops_pre", None)
    check("L-h: the same old image + a .wtbk → refused (its container needs the passphrase)",
          rc != 0 and "older than these host scripts" in o, o[-300:])


# suita trecuse de 420 s (termenul per-suită din run-tests.sh) după testele de seturi: partea de
# seturi rulează din host_backup_sets_test.py, cu acelaşi Env şi aceleaşi ajutoare
SET_TESTS = ("test_sets", "test_h1", "test_h2", "test_m1r", "test_m2r", "test_m3r", "test_m4r",
             "test_l1r", "test_l2r", "test_l4r", "test_m1v", "test_lb", "test_lc", "test_h1a", "test_m1a", "test_glob1", "test_ld", "test_le", "test_lg", "test_lh")


def main(only_sets=False):
    global FOREIGN_DB
    FOREIGN_DB = _foreign_db()
    # 3.8 (repetiţia e2e a activării): containerul nou în care rulează codul gateway-ului (backup
    # offline, staging-ul restore-ului) primeşte ACELAŞI flag de înregistrări criptate ca app-ul;
    # fără el, restore.sh refuza orice arhivă cu înregistrări WTX1 / jurnal de ştergeri
    for sc in (() if only_sets else ("backup.sh", "restore.sh")):
        src = open(os.path.join(REPO, "scripts", sc)).read()
        check("%s: the tool container gets the app's WEBTERM_TX_RECORDINGS" % sc,
              "sed -n 's/^WEBTERM_TX_RECORDINGS=//p'" in src
              and 'KEY_ARGS+=(-e "WEBTERM_TX_RECORDINGS=$tx")' in src)
    e = Env()
    want = set(sys.argv[1:])         # o parte a suitei: numele funcţiilor test_* (rulare locală)
    try:
        for t in (test_backup, test_restore, test_hostops, test_rcm1, test_m1, test_m2, test_rm1, test_rm2,
                  test_rm3, test_sets, test_h1, test_h2, test_m1r, test_m2r, test_m3r, test_m4r, test_l1r, test_l2r, test_l4r, test_m1v, test_lb, test_lc, test_h1a, test_m1a, test_glob1, test_ld, test_le, test_lg, test_lh):
            if (t.__name__ in SET_TESTS) != only_sets:
                continue
            if not want or t.__name__ in want:
                t(e)
    finally:
        shutil.rmtree(e.base, ignore_errors=True)
        shutil.rmtree(_BOOT_DIR, ignore_errors=True)
    print(f"\n{ok}/{total} passed")
    raise SystemExit(0 if ok == total else 1)


if __name__ == "__main__":
    main()
