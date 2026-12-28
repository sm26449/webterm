"""Agent v65: operaţiile pe fişiere faţă de un utilizator local neprivilegiat.

De ce există fişierul: verificarea de securitate din 2026-12-16 a arătat că un utilizator local
care deţine un director de pe drumul unei căi îl putea înlocui cu un symlink între două clicuri ale
operatorului, iar un agent root ştergea, suprascria sau făcea chmod în directorul spre care arăta
link-ul (O_NOFOLLOW apăra doar ultima componentă). Tot acolo: un FIFO la numele temp-ului de upload
bloca agentul, un hardlink la acel nume primea blocurile, temp-ul era citibil de oricine (0644),
iar un fişier pus dinainte la numele ţintei îşi dădea modul fişierului încărcat.

Cum joacă testul „celălalt utilizator":
  · ca root (gate-ul local): un proces-copil cu uid `nobody` creează şi înlocuieşte, pe bune;
  · fără root (CI): `os.geteuid` al agentului e mutat pe alt uid, deci legăturile utilizatorului
    de test devin „străine", iar ţinta lor e un director pe care nu-l deţine (`/tmp`).
"""
import base64
import os
import shutil
import stat
import sys
import tempfile
import threading
import time

os.environ["HOME"] = tempfile.mkdtemp(prefix="wt65-home-")
os.environ.pop("TMUX", None)
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))

import ptyd  # noqa: E402

ROOT = os.getuid() == 0
NOBODY = 65534
TMPID = "0123456789abcdef0123456789abcdef"
ok_n = 0
total = 0


def check(name, cond, detail=""):
    global ok_n, total
    total += 1
    ok_n += 1 if cond else 0
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + ("" if cond else f"  --  {detail}"))


def agent():
    ag = object.__new__(ptyd.Agent)
    ag.replies = []
    ag.send_ctrl = ag.replies.append
    ag._hb_sent_at = {}
    ag.sessions = {}
    ag._upload_crc = {}
    ag._upload_crc_lock = threading.Lock()
    return ag


def op(msg, wait=3.0):
    ag = agent()
    ptyd.Agent.handle_ctrl(ag, dict(msg, id=7))
    t = time.time()
    while not ag.replies and time.time() - t < wait:
        time.sleep(0.01)
    return ag.replies[0] if ag.replies else {}


def write(path, data, offset=0):
    return op({"op": "fs_write", "path": path, "offset": offset, "data_b64": base64.b64encode(data).decode()})


def upload(path, data, if_mtime=None):
    """Ce face gateway-ul: blocuri în `<ţintă>.wtpart.<id>`, apoi fs_rename cu overwrite."""
    tmp = "%s.wtpart.%s" % (path, TMPID)
    r1 = write(tmp, data)
    r2 = op({"op": "fs_rename", "path": tmp, "to": path, "overwrite": True, "if_mtime": if_mtime})
    return r1, r2


def as_other(fn):
    """`fn()` ca utilizatorul `nobody` (doar ca root)."""
    pid = os.fork()
    if pid == 0:
        try:
            os.setgroups([])
            os.setgid(NOBODY)
            os.setuid(NOBODY)
            fn()
            os._exit(0)
        except BaseException as e:  # noqa: BLE001
            sys.stderr.write("other user failed: %r\n" % (e,))
            os._exit(1)
    return os.WEXITSTATUS(os.waitpid(pid, 0)[1]) == 0


def mode(p):
    return stat.S_IMODE(os.lstat(p).st_mode)


def fds():
    return len(os.listdir("/proc/self/fd")) if os.path.isdir("/proc/self/fd") else 0


base = tempfile.mkdtemp(prefix="wt65-")
os.chmod(base, 0o755)
real_geteuid = ptyd.os.geteuid

# ═════════════ 1. symlink STRĂIN pe o componentă intermediară, spre un director al altcuiva ═════════════
if ROOT:
    etc = os.path.join(base, "etc")            # al lui root; celălalt utilizator nu poate scrie aici
    os.mkdir(etc, 0o755)
    L = os.path.join(base, "L")
    os.mkdir(L, 0o755)
    os.chown(L, NOBODY, NOBODY)

    def decoy():
        os.mkdir(L + "/proj")
        for n in ("single", "shadow", "crontab"):
            with open(L + "/proj/" + n, "w") as f:
                f.write("x")
        os.mkdir(L + "/proj/ssh")

    def swap():
        os.rename(L + "/proj", L + "/proj.real")
        os.symlink(etc, L + "/proj")
    as_other(decoy)
    listed = op({"op": "fs_list", "path": L + "/proj"})
    check("operatorul listează folderul celuilalt utilizator", listed.get("ok") and len(listed["entries"]) == 4)
    check("celălalt utilizator îşi înlocuieşte folderul cu un symlink", as_other(swap))
    link, victim_dir = L + "/proj", etc
else:
    # fără root: legăturile noastre devin „străine" (agentul crede că e alt utilizator), iar ţinta e
    # un director pe care nu-l deţinem, dar în care, FĂRĂ apărare, am putea scrie
    victim_dir = tempfile.gettempdir()
    link = os.path.join(base, "proj")
    os.symlink(victim_dir, link)
    ptyd.os.geteuid = lambda: real_geteuid() + 1
    etc = None

probe = "wt65-nu-trebuie-sa-existe-%d" % os.getpid()
if ROOT:
    os.mkdir(etc + "/ssh")
    for n, m in (("single", 0o644), ("shadow", 0o600), ("crontab", 0o644)):
        with open(os.path.join(etc, n), "w") as f:
            f.write("al lui root\n")
        os.chmod(os.path.join(etc, n), m)
    with open(etc + "/ssh/host_key", "w") as f:
        f.write("CHEIE\n")

r = op({"op": "fs_mkdir", "path": link + "/" + probe})
check("fs_mkdir printr-un link străin spre directorul altcuiva: refuzat",
      r.get("ok") is False and "symbolic link owned by another user" in r.get("msg", "")
      and not os.path.exists(os.path.join(victim_dir, probe)), r)
r = op({"op": "fs_mkdir", "path": link + "/" + probe + "/a/b", "parents": True})
check("fs_mkdir cu parents: refuzat, nimic creat", r.get("ok") is False
      and not os.path.exists(os.path.join(victim_dir, probe)), r)
r = write(link + "/" + probe + ".wtpart." + TMPID, b"date")
check("încărcarea (primul bloc): refuzată, nimic creat", r.get("ok") is False
      and not os.path.exists(os.path.join(victim_dir, probe + ".wtpart." + TMPID)), r)
r = write(link + "/" + probe, b"date")
check("fs_write direct: refuzat, nimic creat", r.get("ok") is False
      and not os.path.exists(os.path.join(victim_dir, probe)), r)
ag = agent()
body = ptyd.FSWRITE_HDR.pack(9, 0, len((link + "/" + probe).encode())) + (link + "/" + probe).encode() + b"date"
ptyd.Agent._handle_fs_write_bin(ag, body)
check("blocul binar de upload: refuzat, nimic creat", ag.replies and ag.replies[0].get("ok") is False
      and not os.path.exists(os.path.join(victim_dir, probe)), ag.replies)
if ROOT:
    r = op({"op": "fs_delete", "path": link + "/ssh", "recursive": True})
    check("ştergerea recursivă prin link: refuzată, directorul lui root e întreg",
          r.get("ok") is False and os.path.exists(etc + "/ssh/host_key"), r)
    r = op({"op": "fs_delete", "path": link + "/single"})
    check("ştergerea unui fişier prin link: refuzată", r.get("ok") is False and os.path.exists(etc + "/single"), r)
    r1, r2 = upload(link + "/shadow", b"octeti incarcati\n")
    with open(etc + "/shadow") as f:
        body_now = f.read()
    check("încărcarea peste fişierul lui root prin link: refuzată, conţinut neschimbat",
          not r1.get("ok") and not r2.get("ok") and body_now == "al lui root\n" and mode(etc + "/shadow") == 0o600, (r1, r2))
    r = op({"op": "fs_chmod", "path": link + "/crontab", "mode": 0o666})
    check("chmod prin link: refuzat, modul lui root neschimbat", r.get("ok") is False and mode(etc + "/crontab") == 0o644, r)
    r = op({"op": "fs_rename", "path": link + "/crontab", "to": link + "/crontab.bak"})
    check("redenumirea prin link: refuzată", r.get("ok") is False and os.path.exists(etc + "/crontab"), r)
    # salvarea din editor: operatorul a deschis fişierul celuilalt, acesta schimbă folderul, operatorul salvează
    with open(etc + "/cronjob", "w") as f:
        f.write("# al lui root\n")
    mt = int(os.stat(etc + "/cronjob").st_mtime)
    r1, r2 = upload(link + "/cronjob", b"* * * * * root /tmp/rau\n", if_mtime=mt)
    with open(etc + "/cronjob") as f:
        check("salvarea din editor prin link: refuzată, fişierul lui root neschimbat",
              not r2.get("ok") and f.read() == "# al lui root\n", (r1, r2))

# ═════════════ 2. link străin spre un director AL proprietarului link-ului: urmat ═════════════
if ROOT:
    def own_target():
        os.mkdir(L + "/releases")
        os.mkdir(L + "/releases/5")
        os.symlink("releases/5", L + "/current")
    as_other(own_target)
    r = op({"op": "fs_mkdir", "path": L + "/current/conf"})
    check("link al celuilalt utilizator spre propriul lui folder: urmat", r.get("ok") and os.path.isdir(L + "/releases/5/conf"), r)
else:
    own = os.path.join(base, "releases")
    os.mkdir(own)
    os.symlink(own, os.path.join(base, "current"))
    r = op({"op": "fs_mkdir", "path": os.path.join(base, "current", "conf")})
    check("link străin spre un folder al proprietarului link-ului: urmat", r.get("ok") and os.path.isdir(own + "/conf"), r)
    # un agent neprivilegiat nu poate preda folderele create: mkdir -p pe mai multe niveluri e
    # refuzat ÎNAINTE să creeze ceva (nu lasă un folder gol în urmă)
    r = op({"op": "fs_mkdir", "path": os.path.join(base, "current", "n1", "n2", "n3"), "parents": True})
    check("agent neprivilegiat, mkdir -p pe mai multe niveluri prin link străin: refuzat, nimic creat",
          r.get("ok") is False and not os.path.exists(own + "/n1"), r)
ptyd.os.geteuid = real_geteuid

# ═════════════ 3. legăturile proprii merg ca înainte ═════════════
mine = os.path.join(base, "mine")
os.makedirs(os.path.join(mine, "real", "deep"))
os.symlink("real", os.path.join(mine, "rel"))                                   # relativ
os.symlink(os.path.join(mine, "real"), os.path.join(mine, "abs"))               # absolut
os.symlink("../mine/real/deep/..", os.path.join(mine, "dotdot"))                # cu `..` în ţintă
os.symlink("rel", os.path.join(mine, "chain"))                                  # lanţ
os.symlink("loop", os.path.join(mine, "loop"))                                  # buclă
for name in ("rel", "abs", "dotdot", "chain"):
    r1, r2 = upload(os.path.join(mine, name, "f-" + name), b"continut")
    check("link propriu `%s`: încărcarea ajunge în folderul real" % name,
          r1.get("ok") and r2.get("ok") and os.path.isfile(os.path.join(mine, "real", "f-" + name)), (r1, r2))
r = op({"op": "fs_mkdir", "path": os.path.join(mine, "loop", "x")})
check("buclă de symlink-uri: eroare curată, fără agăţare", r.get("ok") is False, r)
r = op({"op": "fs_mkdir", "path": os.path.join(mine, "lipseste", "x")})
check("părinte inexistent fără parents: eroare", r.get("ok") is False, r)
r = op({"op": "fs_mkdir", "path": os.path.join(mine, "a", "b", "c"), "parents": True})
check("fs_mkdir cu parents creează tot lanţul", r.get("ok") and os.path.isdir(os.path.join(mine, "a", "b", "c")), r)
r = op({"op": "fs_mkdir", "path": os.path.join(mine, "a", "b", "c"), "parents": True})
check("…şi e idempotent", r.get("ok"), r)
r = op({"op": "fs_mkdir", "path": os.path.join(mine, "a")})
check("fs_mkdir fără parents peste un folder existent: eroare", r.get("ok") is False, r)
r = op({"op": "fs_rename", "path": os.path.join(mine, "real", "f-rel"), "to": os.path.join(mine, "a", "mutat")})
check("redenumirea între foldere merge", r.get("ok") and os.path.isfile(os.path.join(mine, "a", "mutat")), r)
r = op({"op": "fs_chmod", "path": os.path.join(mine, "a", "mutat"), "mode": 0o640})
check("chmod merge", r.get("ok") and mode(os.path.join(mine, "a", "mutat")) == 0o640, r)
r = op({"op": "fs_delete", "path": os.path.join(mine, "a", "mutat")})
check("ştergerea unui fişier merge", r.get("ok") and not os.path.exists(os.path.join(mine, "a", "mutat")), r)
r = op({"op": "fs_delete", "path": os.path.join(mine, "chain")})
check("ştergerea unui symlink scoate link-ul, nu ţinta", r.get("ok") and os.path.isdir(os.path.join(mine, "real")), r)
r = op({"op": "fs_delete", "path": os.path.join(mine, "a"), "recursive": True})
check("ştergerea recursivă merge", r.get("ok") and not os.path.exists(os.path.join(mine, "a")), r)
r = op({"op": "fs_delete", "path": "/"})
check("rădăcina sistemului de fişiere: refuzată", r.get("ok") is False, r)

# ═════════════ 4. temp-ul de upload: privat, obişnuit, al nostru, fără alte legături ═════════════
up = os.path.join(base, "up")
os.mkdir(up)
tmp = os.path.join(up, "nou.txt.wtpart." + TMPID)
r = write(tmp, b"primul")
check("temp-ul de upload se creează 0600 (era 0644)", r.get("ok") and mode(tmp) == 0o600, oct(mode(tmp)) if os.path.exists(tmp) else r)
r = write(tmp, b"-al doilea", offset=6)
with open(tmp, "rb") as f:
    check("blocul următor se lipeşte la coadă", r.get("ok") and f.read() == b"primul-al doilea", r)
r = write(tmp, b"x", offset=3)
check("offset greşit: conflict, nimic scris", r.get("code") == "offset_conflict", r)
r = write(tmp, b"de la capat")
with open(tmp, "rb") as f:
    check("reluarea primului bloc goleşte temp-ul", r.get("ok") and f.read() == b"de la capat", r)
want = 0o644 & ~ptyd._UMASK
r = op({"op": "fs_rename", "path": tmp, "to": os.path.join(up, "nou.txt"), "overwrite": True})
check("fişier NOU după commit: modul obişnuit (0644 fără umask), nu 0600",
      r.get("ok") and mode(os.path.join(up, "nou.txt")) == want, oct(mode(os.path.join(up, "nou.txt"))))
key = os.path.join(up, "cheie")
with open(key, "w") as f:
    f.write("veche")
os.chmod(key, 0o600)
r1, r2 = upload(key, b"noua")
check("peste un fişier propriu 0600: rămâne 0600", r2.get("ok") and mode(key) == 0o600, oct(mode(key)))
script = os.path.join(up, "run.sh")
with open(script, "w") as f:
    f.write("vechi")
os.chmod(script, 0o755)
r1, r2 = upload(script, b"nou")
check("peste un fişier propriu 0755: rămâne 0755", r2.get("ok") and mode(script) == 0o755, oct(mode(script)))
plain = os.path.join(up, "direct.txt")
r = write(plain, b"direct")
check("fs_write pe un nume obişnuit (nu temp) rămâne 0644 la creare", r.get("ok") and mode(plain) == (0o644 & ~ptyd._UMASK | (0o644 & ~ptyd._UMASK)), r)

# FIFO la numele temp-ului: înainte bloca firul buclei
fifo = os.path.join(up, "f.bin.wtpart." + TMPID)
os.mkfifo(fifo)
for label, off in (("primul bloc", 0), ("un bloc următor", 5)):
    box = {}
    th = threading.Thread(target=lambda: box.setdefault("r", write(fifo, b"date", offset=off)), daemon=True)
    th.start()
    th.join(5)
    check("FIFO la numele temp-ului, %s: refuzat fără agăţare" % label,
          not th.is_alive() and box.get("r", {}).get("ok") is False, box)
ag = agent()
body = ptyd.FSWRITE_HDR.pack(11, 0, len(fifo.encode())) + fifo.encode() + b"date"
th = threading.Thread(target=lambda: ptyd.Agent._handle_fs_write_bin(ag, body), daemon=True)
th.start()
th.join(5)
check("FIFO, blocul binar: refuzat fără agăţare", not th.is_alive() and ag.replies and ag.replies[0].get("ok") is False, ag.replies)
os.unlink(fifo)

# hardlink la numele temp-ului: blocurile ajungeau în fişierul legat, reluarea îl golea
victim = os.path.join(up, "victima")
with open(victim, "w") as f:
    f.write("0123456789")
hl = os.path.join(up, "h.bin.wtpart." + TMPID)
os.link(victim, hl)
r = write(hl, b"ADAUGAT", offset=10)
r0 = write(hl, b"GOL")
with open(victim) as f:
    check("hardlink la numele temp-ului: refuzat, fişierul legat neatins",
          r.get("ok") is False and r0.get("ok") is False and f.read() == "0123456789", (r, r0))
r = op({"op": "fs_chmod", "path": victim, "mode": 0o666})
check("chmod pe un fişier cu mai multe hardlinkuri: refuzat", r.get("ok") is False and mode(victim) != 0o666, r)
os.unlink(hl)
r = op({"op": "fs_chmod", "path": victim, "mode": 0o640})
check("…şi merge după ce legătura dispare", r.get("ok") and mode(victim) == 0o640, r)

# ═════════════ 5. citirea: fd neblocant, tot doar fişier obişnuit ═════════════
r = op({"op": "fs_read", "path": victim, "offset": 0})
check("fs_read pe un fişier obişnuit merge", r.get("ok") and base64.b64decode(r["data_b64"]) == b"0123456789", r)

# ═════════════ 6. ca root: proprietar şi mod faţă de fişierele altui utilizator ═════════════
if ROOT:
    shared = os.path.join(base, "shared")
    os.mkdir(shared)
    os.chmod(shared, 0o1777)

    def plant():
        with open(shared + "/deploy.sh", "w") as f:
            f.write("")
        os.chmod(shared + "/deploy.sh", 0o777)
        with open(shared + "/id_rsa", "w") as f:
            f.write("cheia lui\n")
        os.chmod(shared + "/id_rsa", 0o600)
        with open(shared + "/notes.txt", "w") as f:
            f.write("ale lui\n")
        os.chmod(shared + "/notes.txt", 0o640)
    as_other(plant)
    r1, r2 = upload(shared + "/deploy.sh", b"#!/bin/sh\necho ok\n")
    st = os.lstat(shared + "/deploy.sh")
    check("încărcare peste un fişier 0777 pus de altcineva: rezultatul e al agentului, fără drept de scriere pentru alţii",
          r2.get("ok") and st.st_uid == 0 and not (stat.S_IMODE(st.st_mode) & 0o022), "%d %o" % (st.st_uid, stat.S_IMODE(st.st_mode)))
    check("…deci celălalt utilizator nu-l mai poate modifica", not as_other(lambda: open(shared + "/deploy.sh", "a").write("rau\n")))
    r1, r2 = upload(shared + "/id_rsa", b"alta cheie\n")
    check("încărcare peste un fişier 0600 al altcuiva: nu devine mai larg de 0600",
          r2.get("ok") and mode(shared + "/id_rsa") == 0o600, oct(mode(shared + "/id_rsa")))
    mt = int(os.stat(shared + "/notes.txt").st_mtime)
    r1, r2 = upload(shared + "/notes.txt", b"editat de operator\n", if_mtime=mt)
    st = os.lstat(shared + "/notes.txt")
    check("salvare din editor peste fişierul altcuiva: rămâne al lui, cu modul lui (era root:root)",
          r2.get("ok") and st.st_uid == NOBODY and stat.S_IMODE(st.st_mode) == 0o640, "%d %o" % (st.st_uid, stat.S_IMODE(st.st_mode)))
    check("…şi proprietarul îl poate citi în continuare", as_other(lambda: open(shared + "/notes.txt").read()))

    # temp-ul altcuiva la numele aşteptat: nu scriem în el
    foreign_tmp = shared + "/x.bin.wtpart." + TMPID

    def plant_tmp():
        with open(foreign_tmp, "w") as f:
            f.write("")
        os.chmod(foreign_tmp, 0o666)
    as_other(plant_tmp)
    r = write(foreign_tmp, b"date", offset=0)
    check("temp de upload care e al altui utilizator: refuzat", r.get("ok") is False, r)

# ═════════════ 6b. după revizuirea independentă: cine CONTROLEAZĂ un link, teritoriu, curse ═════════════
lnk = os.path.join(up, "leg")
os.symlink("direct.txt", lnk)
r1, r2 = upload(lnk, b"peste link")
check("încărcare peste un symlink final: îl înlocuieşte cu un fişier 0644 fără umask (nu 0600)",
      r2.get("ok") and not os.path.islink(lnk) and mode(lnk) == (0o644 & ~ptyd._UMASK), oct(mode(lnk)))
os.symlink("real", os.path.join(mine, "catre-dir"))
r = op({"op": "fs_mkdir", "path": os.path.join(mine, "catre-dir"), "parents": True})
check("fs_mkdir cu parents peste un symlink către un folder: e deja acolo, ca până la v64", r.get("ok"), r)
old_umask = ptyd._UMASK
ptyd._UMASK = 0
r1, r2 = upload(os.path.join(up, "umask0.txt"), b"x")
check("cu umask 0, un fişier nou nu e mai larg de 0644", r2.get("ok") and mode(os.path.join(up, "umask0.txt")) == 0o644,
      oct(mode(os.path.join(up, "umask0.txt"))))
ptyd._UMASK = old_umask

if ROOT:
    # un link AL LUI ROOT aflat într-un director al celuilalt utilizator: acela îl poate muta, deci
    # îl controlează el. Spre un loc care nu e al lui → refuzat.
    app = os.path.join(L, "app")
    as_other(lambda: os.mkdir(app))
    os.symlink(etc, os.path.join(app, "sys"))                   # root:root, ţintă absolută spre etc
    with open(etc + "/tinta", "w") as f:
        f.write("al lui root\n")
    r = op({"op": "fs_delete", "path": app + "/sys/tinta"})
    check("link al lui root pus într-un director al altcuiva, spre un director al lui root: refuzat",
          r.get("ok") is False and os.path.exists(etc + "/tinta"), r)
    # layout de deploy: `current -> releases/5` al celuilalt utilizator; agentul root lucrează sub el
    r = op({"op": "fs_mkdir", "path": L + "/current/a/b", "parents": True})
    check("mkdir -p prin link-ul altui utilizator, pe teritoriul lui: merge",
          r.get("ok") and os.path.isdir(L + "/releases/5/a/b"), r)
    r1, r2 = upload(L + "/current/a/b/f.txt", b"date")
    check("…şi încărcarea în folderul abia creat (al lui root, sub folderul lui) merge",
          r1.get("ok") and r2.get("ok") and os.path.isfile(L + "/releases/5/a/b/f.txt"), (r1, r2))
    st_a, st_b = os.lstat(L + "/releases/5/a"), os.lstat(L + "/releases/5/a/b")
    check("…folderele create acolo de agentul root sunt ale utilizatorului, nu ale lui root",
          st_a.st_uid == NOBODY and st_b.st_uid == NOBODY, "%d %d" % (st_a.st_uid, st_b.st_uid))
    # un subfolder AL LUI ROOT în folderul celuilalt utilizator: prin link-ul lui nu se ajunge acolo
    # (prin redenumire nu-l poate muta sub alt părinte, deci link-ul i-ar da ceva în plus)
    os.makedirs(L + "/backups/deep")
    with open(L + "/backups/deep/shadow.bak", "w") as f:
        f.write("al lui root\n")
    as_other(lambda: os.symlink(L + "/backups/deep", L + "/site"))
    r = op({"op": "fs_delete", "path": L + "/site/shadow.bak"})
    check("subfolder al lui root în folderul altui utilizator, prin link-ul acestuia: refuzat",
          r.get("ok") is False and os.path.exists(L + "/backups/deep/shadow.bak"), r)
    r = op({"op": "fs_mkdir", "path": L + "/site/nou/x", "parents": True})
    check("…nici mkdir -p acolo", r.get("ok") is False and not os.path.exists(L + "/backups/deep/nou"), r)
    r = op({"op": "fs_delete", "path": L + "/backups/deep/shadow.bak"})
    check("…dar direct, fără link, operatorul root îşi şterge fişierul", r.get("ok"), r)
    r = op({"op": "fs_delete", "path": L + "/current/a", "recursive": True})
    check("…şi ştergerea recursivă de acolo", r.get("ok") and not os.path.exists(L + "/releases/5/a"), r)

    # link-ul unui AL TREILEA utilizator, aflat în folderul celuilalt: niciunul nu răspunde singur de el
    THIRD = 65533
    third_home = os.path.join(base, "V")
    os.mkdir(third_home)
    os.chown(third_home, THIRD, THIRD)
    os.symlink(third_home, L + "/de-la-V")
    os.lchown(L + "/de-la-V", THIRD, THIRD)
    r = op({"op": "fs_mkdir", "path": L + "/de-la-V/x"})
    check("link al unui al treilea utilizator într-un folder al altcuiva: refuzat",
          r.get("ok") is False and not os.path.exists(third_home + "/x"), r)

    def up_and_out():
        os.symlink("releases/5/../../../etc", L + "/iesire")
    as_other(up_and_out)
    r = op({"op": "fs_delete", "path": L + "/iesire/tinta"})
    check("link relativ care urcă cu `..` în afara teritoriului: refuzat", r.get("ok") is False and os.path.exists(etc + "/tinta"), r)
    # director al lui root deschis la scriere tuturor, FĂRĂ sticky: nu ştim cine a pus link-ul
    openD = os.path.join(base, "deschis")
    os.mkdir(openD)
    os.chmod(openD, 0o777)
    os.symlink(etc, os.path.join(openD, "sys"))
    r = op({"op": "fs_delete", "path": openD + "/sys/tinta"})
    check("link al lui root într-un director scriibil de oricine, fără sticky: refuzat",
          r.get("ok") is False and os.path.exists(etc + "/tinta"), r)
    r = op({"op": "fs_delete", "path": openD + "/sys/tinta"})
    check("…cu un mesaj care spune de ce (folder scriibil de alţii)", "other users can write" in r.get("msg", ""), r)
    os.chmod(openD, 0o1777)
    r = op({"op": "fs_mkdir", "path": openD + "/sys/facut-de-agent"})
    check("acelaşi link într-un director sticky (ca /tmp): urmat", r.get("ok") and os.path.isdir(etc + "/facut-de-agent"), r)

    # cursă REALĂ: celălalt utilizator schimbă întruna, la acelaşi nume, un link al lui root spre
    # folderul lui cu un link al lui spre directorul lui root, în timp ce agentul şterge prin el
    race = os.path.join(L, "race")
    as_other(lambda: (os.mkdir(race), os.mkdir(race + "/real")))
    os.symlink("real", race + "/good")                           # al lui root, în directorul celuilalt
    stop = race + "/stop"
    pid = os.fork()
    if pid == 0:
        try:
            os.setgroups([])
            os.setgid(NOBODY)
            os.setuid(NOBODY)
            os.symlink(etc, race + "/bad")
            os.rename(race + "/good", race + "/cur")
            a, b = race + "/bad", race + "/cur"
            end = time.time() + 20
            while time.time() < end and not os.path.exists(stop):
                os.rename(a, race + "/tmp")                      # trei mutări = schimb între cele două
                os.rename(b, a)
                os.rename(race + "/tmp", b)
        finally:
            os._exit(0)
    time.sleep(0.2)
    lost = tries = 0
    t_end = time.time() + 3
    while time.time() < t_end:
        if not os.path.exists(etc + "/tinta"):
            lost += 1
            with open(etc + "/tinta", "w") as f:
                f.write("al lui root\n")
        op({"op": "fs_delete", "path": race + "/cur/tinta"})
        tries += 1
    as_other(lambda: open(stop, "w").close())
    os.waitpid(pid, 0)
    check("cursă reală pe un link de încredere (%d încercări): fişierul lui root nu e şters niciodată" % tries,
          lost == 0 and tries > 200, "pierdut de %d ori din %d" % (lost, tries))

# folder propriu scriibil de grupul PRIVAT al utilizatorului (umask 002: 0775): link-urile proprii merg
import grp  # noqa: E402
import pwd  # noqa: E402
me_pw = pwd.getpwuid(os.getuid())
alone = ptyd._is_private_group(os.getuid(), me_pw.pw_gid)

# regula grupului privat, pe date fixe (membrii PRIMARI nu apar în gr_mem)
class _Pw(object):
    def __init__(self, name, uid, gid):
        self.pw_name, self.pw_uid, self.pw_gid = name, uid, gid


class _Gr(object):
    def __init__(self, name, mem):
        self.gr_name, self.gr_mem = name, mem


def private_with(users, groups, uid, gid):
    real = (ptyd.pwd.getpwuid, ptyd.pwd.getpwall, grp.getgrgid)
    ptyd._PRIVATE_GROUP_CACHE.clear()
    ptyd.pwd.getpwuid = lambda u: [x for x in users if x.pw_uid == u][0]
    ptyd.pwd.getpwall = lambda: users
    grp.getgrgid = lambda g: groups[g]
    try:
        return ptyd._is_private_group(uid, gid)
    finally:
        ptyd.pwd.getpwuid, ptyd.pwd.getpwall, grp.getgrgid = real
        ptyd._PRIVATE_GROUP_CACHE.clear()


alice, bob = _Pw("alice", 1000, 1000), _Pw("bob", 1001, 1001)
check("grupul privat al utilizatorului (acelaşi nume, doar el): privat",
      private_with([alice, bob], {1000: _Gr("alice", [])}, 1000, 1000) is True)
called = []
real_all = ptyd.pwd.getpwall
ptyd.pwd.getpwall = lambda: called.append(1) or []
private_with([alice, bob], {1000: _Gr("alice", [])}, 1000, 1000)
ptyd.pwd.getpwall = real_all
check("regula nu parcurge passwd (ar trece prin NSS pe firul buclei)", not called)
check("grup cu alt nume decât utilizatorul (`users`, `staff`): NU e privat",
      private_with([_Pw("alice", 1000, 100)], {100: _Gr("users", [])}, 1000, 100) is False)
check("grup cu un alt membru: NU e privat",
      private_with([alice, bob], {1000: _Gr("alice", ["bob"])}, 1000, 1000) is False)
check("grup care nu e cel primar al proprietarului: NU e privat",
      private_with([alice, bob], {1001: _Gr("bob", [])}, 1000, 1001) is False)
gdir = os.path.join(base, "grup")
os.makedirs(os.path.join(gdir, "releases", "5"))
os.chown(gdir, os.getuid(), me_pw.pw_gid)
os.chmod(gdir, 0o2775)
os.symlink("releases/5", os.path.join(gdir, "current"))
r = op({"op": "fs_mkdir", "path": os.path.join(gdir, "current", "conf")})
if alone:
    check("link propriu într-un folder 2775 al grupului privat: urmat", r.get("ok"), r)
else:
    check("link propriu într-un folder scriibil de un grup cu alţi membri: refuzat", r.get("ok") is False, r)
os.chmod(gdir, 0o777)
r = op({"op": "fs_mkdir", "path": os.path.join(gdir, "current", "conf2")})
check("acelaşi link într-un folder scriibil de oricine, fără sticky: refuzat", r.get("ok") is False, r)

# ═════════════ 6c. `run` cu umask (arhiva temporară de la „Download as .tgz") ═════════════
ag = agent()
ag._run_sem = threading.Semaphore(4)
out = os.path.join(base, "cu-umask.txt")
ptyd.Agent._run_command(ag, 21, "echo x > '%s'" % out, 20, 0o077)
check("`run` cu umask 077: fişierul creat de comandă e 0600 din prima clipă",
      ag.replies and ag.replies[-1].get("exit_code") == 0 and mode(out) == 0o600, (ag.replies, oct(mode(out)) if os.path.exists(out) else None))
out2 = os.path.join(base, "fara-umask.txt")
ptyd.Agent._run_command(ag, 22, "echo x > '%s'; echo \"$0\" 'cu spatii' \"it's\"" % out2, 20)
check("`run` fără umask: ca înainte", ag.replies[-1].get("exit_code") == 0 and mode(out2) == (0o666 & ~ptyd._UMASK), oct(mode(out2)))
# profilul de login nu are voie să pună masca la loc (RHEL: `umask 022` în /etc/profile)
for prof in (".profile", ".bash_profile", ".bashrc", ".zshenv"):
    with open(os.path.join(os.environ["HOME"], prof), "w") as f:
        f.write("umask 022\n")
out3 = os.path.join(base, "cu-profil.txt")
ptyd.Agent._run_command(ag, 24, "echo x > '%s'" % out3, 20, 0o077)
check("`run` cu umask: un profil de login cu `umask 022` nu-l anulează",
      ag.replies[-1].get("exit_code") == 0 and mode(out3) == 0o600, oct(mode(out3)) if os.path.exists(out3) else ag.replies[-1])
for prof in (".profile", ".bash_profile", ".bashrc", ".zshenv"):
    os.unlink(os.path.join(os.environ["HOME"], prof))
ptyd.Agent._run_command(ag, 25, 'printf %s "$HOME"', 20, 0o077)
check("`run` cu umask: $HOME rămâne al agentului", (ag.replies[-1].get("stdout") or "") == os.environ["HOME"], ag.replies[-1])
ptyd.Agent._run_command(ag, 23, "printf '%s' \"a'b c\"; exit 7", 20, 0o027)
check("`run` cu umask: comanda ajunge neschimbată la shell (ghilimele, cod de ieşire)",
      ag.replies[-1].get("exit_code") == 7 and "a'b c" in (ag.replies[-1].get("stdout") or ""), ag.replies[-1])
r = op({"op": "run", "cmd": "true", "umask": "077"})
check("`run` cu umask care nu e număr: refuzat", r.get("ok") is False and r.get("code") == "bad_request", r)
r = op({"op": "run", "cmd": "true", "umask": 0o1000})
check("`run` cu umask în afara 0..0777: refuzat", r.get("ok") is False and r.get("code") == "bad_request", r)

# ═════════════ 7. niciun descriptor rămas deschis ═════════════
before = fds()
for _ in range(30):
    op({"op": "fs_mkdir", "path": os.path.join(mine, "leak", "a"), "parents": True})
    upload(os.path.join(mine, "leak", "f"), b"x")
    op({"op": "fs_chmod", "path": os.path.join(mine, "leak", "f"), "mode": 0o600})
    op({"op": "fs_rename", "path": os.path.join(mine, "leak", "f"), "to": os.path.join(mine, "leak", "g")})
    op({"op": "fs_delete", "path": os.path.join(mine, "leak", "nu-exista")})
    op({"op": "fs_mkdir", "path": os.path.join(mine, "loop", "x")})
    op({"op": "fs_delete", "path": os.path.join(mine, "leak"), "recursive": True})
time.sleep(0.3)
check("operaţiile nu lasă descriptori deschişi", fds() <= before + 1, "%d -> %d" % (before, fds()))
check("versiunea agentului e cel puţin 65", ptyd.AGENT_VERSION >= 65, ptyd.AGENT_VERSION)

shutil.rmtree(base, ignore_errors=True)
shutil.rmtree(os.environ["HOME"], ignore_errors=True)
print(f"\n{ok_n}/{total} checks passed")
sys.exit(0 if ok_n == total else 1)
