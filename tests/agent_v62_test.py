"""Agent 62: închiderea CONDIŢIONATĂ `kill_if_quiet` (INV-13, auditul Codex 3.7.1, reziduul #3).

De ce: închiderea automată a unei sesiuni inactive se decide pe gateway, dar între ultima lui verificare
şi momentul în care agentul execută kill-ul pot apărea output, input sau un om ataşat direct la tmux pe
host — lucruri pe care gateway-ul nu le vede. Gateway-ul spune cât timp n-a văzut nimic (`quiet_secs`);
agentul închide DOAR dacă nici el nu are dovezi de activitate în fereastra aceea.

Acoperă:
  · session_activity_reason cu tmux MOCKUIT: output / input recent, input în coadă, marcaje tmux
    (session_activity = input, window_activity = output), alt client tmux ataşat, orice eşec al
    interogării tmux = refuz (fail-closed), backend pty fără tmux;
  · op-ul prin handle_ctrl: sid necunoscut → no_session, quiet_secs invalid → bad_request, activ → active
    fără kill, liniştit → kill exact ca `kill`;
  · tmux REAL pe un socket IZOLAT (-L propriu + TMUX_TMPDIR temporar; doar kill-session, niciodată
    kill-server) — sărit dacă tmux lipseşte.
  · 3.9.2 (agent 62 refăcut): dovada ramurii kill e o opţiune tmux setată SINCRON (fără run-shell, Codex
    recheck 5 High 1), cu nonce per încercare; cererea expiră la agent (frame vechi / conexiune moartă,
    recheck 5 High 2) şi fereastra se lărgeşte cu timpul din inbox.
"""
import os
import pty
import re
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid

os.environ["HOME"] = tempfile.mkdtemp(prefix="v62-home-")
os.environ["WEBTERM_DATA_DIR"] = tempfile.mkdtemp(prefix="v62-data-")
# tmux-ul de test NU are voie să atingă serverul de producţie: socket propriu, în alt director
os.environ["TMUX_TMPDIR"] = tempfile.mkdtemp(prefix="v62-tmux-")
os.environ.pop("TMUX", None)
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))
import ptyd  # noqa: E402

# independent de terminalul apelantului: cu TERM=dumb `tmux attach` refuză (Codex a văzut 46/47)
os.environ["TERM"] = "xterm-256color"

os.makedirs(ptyd.WEBTERM_DIR, exist_ok=True)
ok_n = 0
total = 0


def check(name, cond, detail=""):
    global ok_n, total
    total += 1
    ok_n += 1 if cond else 0
    print("  %s %s%s" % ("PASS" if cond else "FAIL", name, "" if cond else "  --  %s" % (detail,)))


check("AGENT_VERSION >= 62 (kill_if_quiet)", ptyd.AGENT_VERSION >= 62, ptyd.AGENT_VERSION)
# review M2: un 62 respins (3.7.1) a fost semnat pe main; agenţii acceptă doar versiuni MAI MARI
check("review M2: AGENT_VERSION > 62 (hosturile cu 62-ul respins trebuie să se poată actualiza)",
      ptyd.AGENT_VERSION > 62, ptyd.AGENT_VERSION)

HOUR = 3600.0


class FakeSession:
    def __init__(self, backend="tmux", quiet_for=10 * HOUR):
        self.sid = uuid.uuid4().hex
        self.backend = backend
        self.alive = True
        self.pid = None
        self.master = None
        self.kill_requested = False
        self.created = time.time()
        self.created_steady = ptyd._steady()
        self.pending_input = b""
        self.last_out_mono = time.monotonic() - quiet_for
        self.last_in_mono = time.monotonic() - quiet_for
        self.watch_since = time.monotonic() - quiet_for


class R:
    def __init__(self, rc=0, out=b"", err=b""):
        self.returncode, self.stdout, self.stderr = rc, out, err


GONE = R(1, b"", b"can't find session: wt-x\n")


def probe(windows=1, attached=0, decision=b"1", **fields):
    """Răspunsul corect al sondei (Recheck 3) pentru `windows` ferestre şi `attached` clienţi (al nostru);
    `fields` (f0..f6) strică un câmp anume."""
    vals = ptyd.tmux_probe_expected(windows, attached) + [decision]
    for k, v in fields.items():
        vals[int(k[1:])] = v
    return R(0, b"|".join(vals) + b"\n")


class FakeTmux:
    """înlocuitor pentru tmux_cmd: răspunde după subcomandă, înregistrează apelurile (şi timeout-urile).
    `display` = răspunsurile la sondă, în ordine; implicit sonda corectă pentru ferestrele / clienţii mockuiţi."""
    def __init__(self, windows=None, clients=None, display=None, ifshell=None, has=None, delay=0.0,
                 on_display=None, mark=None, show=None):
        old = int(time.time() - 10 * HOUR)
        self.windows = R(0, ("%d %d\n" % (old, old)).encode()) if windows is None else windows
        self.clients = R(0, b"") if clients is None else clients
        self.display = list(display) if display is not None else None
        self.ifshell = R(0) if ifshell is None else ifshell
        self.has = GONE if has is None else has
        self.delay = delay
        self.on_display = on_display
        # Recheck 4: if-shell-ul mockuit lasă marcajul ramurii kill (ca tmux-ul real cu condiţia adevărată);
        # implicit doar când if-shell „reuşeşte" şi nu s-a impus alt răspuns
        self.mark = (ifshell is None) if mark is None else mark
        self.show = show                  # răspuns impus la show-options (ex. un nonce vechi)
        self.opt = None                   # valoarea opţiunii-dovadă setată de ramura kill mockuită
        self.calls = []
        self.timeouts = []

    def __call__(self, *args, **kw):
        self.calls.append(args)
        self.timeouts.append(kw.get("timeout"))
        if self.delay:
            time.sleep(self.delay)
        if args[0] == "display-message":
            if self.on_display:
                self.on_display()
            if self.display is None:
                w = self.windows
                n = len(w.stdout.splitlines()) if isinstance(w, R) else 1
                k = len(self.clients.stdout.split()) if isinstance(self.clients, R) else 0
                r = probe(n, k)
            else:
                r = self.display.pop(0) if self.display else R(1)
        elif args[0] == "list-windows" and "#{window_id}" in args and isinstance(self.windows, R):
            w = self.windows
            r = R(w.returncode, b"".join(b"@%d\n" % i for i in range(len(w.stdout.splitlines()))))
        elif args[0] == "show-options":
            gone = isinstance(self.has, R) and b"no server running" in (self.has.stderr or b"")
            if self.show is not None:
                r = self.show
            elif gone:
                r = R(1, b"", b"no server running on /tmp/x\n")   # dovada a plecat cu serverul
            else:
                r = R(0, (self.opt + "\n").encode()) if self.opt else R(1, b"", b"invalid option")
        else:
            r = {"list-windows": self.windows, "list-clients": self.clients, "if-shell": self.ifshell,
                 "has-session": self.has}.get(args[0], R(0))
        if args[0] == "if-shell" and self.mark:
            m = re.match(r"set-option -g @wt-ic-[0-9a-f]+ ([0-9a-f]+) ; kill-session -t =\S+\Z", args[-1])
            if m:
                self.opt = m.group(1)
        if isinstance(r, Exception):
            raise r
        return r


def reason(s, quiet, fake):
    saved = ptyd.tmux_cmd
    ptyd.tmux_cmd = fake
    try:
        return ptyd.session_activity_reason(s, quiet)
    finally:
        ptyd.tmux_cmd = saved


# ═════════════════════════ 1. dovezile, cu tmux mockuit ═════════════════════════
Q = 2 * HOUR
f = FakeTmux()
check("liniştită (agent + tmux vechi, niciun client) → \"\"", reason(FakeSession(), Q, f) == "", f.calls)
check("…interogările ţintesc EXACT sesiunea (`=nume`), pe list-windows şi list-clients",
      [c[0] for c in f.calls] == ["list-windows", "list-clients"]
      and all(c[c.index("-t") + 1].startswith("=" + ptyd.TMUX_SESSION_PREFIX) for c in f.calls), f.calls)
s = FakeSession()
s.last_out_mono = time.monotonic() - 60
check("output citit acum un minut → output", reason(s, Q, FakeTmux()) == "output")
s = FakeSession()
s.watch_since = s.last_out_mono = s.last_in_mono = time.monotonic() - 60   # adoptată după un restart
f = FakeTmux()
check("review L4: sesiune urmărită de mai puţin decât fereastra (agent repornit) → «unknown…», nu «output»",
      reason(s, Q, f).startswith("unknown") and f.calls == [], reason(s, Q, FakeTmux()))
s = FakeSession()
del s.watch_since
check("review L4: fără reper de urmărire → unknown (fail closed)", reason(s, Q, FakeTmux()).startswith("unknown"))
real = object.__new__(ptyd.Session)
check("review L4: Session.__init__ pune watch_since", "self.watch_since = self.last_out_mono" in
      open(os.path.join(os.path.dirname(__file__), "..", "agent", "ptyd.py"), encoding="utf-8").read())
s = FakeSession()
s.last_in_mono = time.monotonic() - 60
check("input primit acum un minut → input", reason(s, Q, FakeTmux()) == "input")
s = FakeSession()
s.pending_input = b"x"
check("input în coadă (pty plin) → refuz", reason(s, Q, FakeTmux()) == "input pending")
s = FakeSession()
s.last_out_mono = time.monotonic() - Q - 2
check("Recheck 2 #3: marja LĂRGEŞTE fereastra (activitate la Q+2 s → încă refuz)", reason(s, Q, FakeTmux()) == "output")
s = FakeSession()
s.last_out_mono = time.monotonic() - Q - 10
s = FakeSession()
s.last_out_mono = time.monotonic() - Q - 30
check("Recheck 3: marja acoperă toleranţa ceasului (activitate la Q+30 s → încă refuz)",
      reason(s, Q, FakeTmux()) == "output")
s = FakeSession()
s.last_out_mono = time.monotonic() - Q - 60
check("Recheck 4: marja acoperă DE DOUĂ ORI toleranţa (activitate la Q+60 s → încă refuz)",
      reason(s, Q, FakeTmux()) == "output")
s = FakeSession()
s.last_out_mono = time.monotonic() - Q - ptyd.QUIET_MARGIN - 5
check("…dincolo de Q + marjă → ok", reason(s, Q, FakeTmux()) == "")
check("Recheck 4: marja = 2 × toleranţa saltului de ceas + 5 s (30 s → 65 s)",
      ptyd.QUIET_CLOCK_DRIFT_MAX == 30.0 and ptyd.QUIET_MARGIN == 2 * ptyd.QUIET_CLOCK_DRIFT_MAX + 5
      and ptyd.QUIET_MARGIN == 65.0, (ptyd.QUIET_CLOCK_DRIFT_MAX, ptyd.QUIET_MARGIN))
s = FakeSession()
s.created = time.time() - 45                   # salt de 45 s: peste toleranţă → refuz
check("Recheck 3: salt de ceas de 45 s (> 30) → clock jump", reason(s, Q, FakeTmux()) == "clock jump")
s = FakeSession()
s.created = time.time() - 1000                 # ceasul de perete a sărit înainte faţă de cel continuu
check("Recheck 2 #3: salt de ceas de la crearea sesiunii → refuz (epoch tmux nesigur)",
      reason(s, Q, FakeTmux()) == "clock jump")
s = FakeSession()
del s.created_steady
check("…reper continuu lipsă → refuz", reason(s, Q, FakeTmux()) == "clock jump")
check("Recheck 2 #3: marcaj tmux din viitor (ceas sărit înapoi) → refuz",
      reason(FakeSession(), Q, FakeTmux(windows=R(0, b"%d %d\n" % (time.time() + 600, time.time() - 36000))))
      == "clock skew")
# Recheck 2, High 1: output aflat pe fd-ul PTY, necitit de loop (marcajul n-a apucat să se mute)
m, sl = os.openpty()
try:
    p = FakeSession(backend="pty")
    p.master = m
    check("PTY: niciun octet în aşteptare → ok", reason(p, Q, FakeTmux()) == "")
    os.write(sl, b"fresh output\n")
    time.sleep(0.05)
    check("Recheck 2 High 1: PTY cu output NECITIT pe master → unread output", reason(p, Q, FakeTmux()) == "unread output")
    t = FakeSession()
    t.master = m
    check("…şi pe clientul tmux al nostru (acelaşi fd-check)", reason(t, Q, FakeTmux()) == "unread output")
    os.read(m, 4096)
    check("…după citire → ok", reason(p, Q, FakeTmux()) == "")
finally:
    os.close(sl)
    os.close(m)
p = FakeSession(backend="pty")
p.master = m                                    # fd închis: nu putem verifica → refuz
check("PTY: fd invalid → refuz", reason(p, Q, FakeTmux()) in ("unread output", "pty check failed"))
saved_poll = ptyd.select.poll


class _BadPoll:
    def register(self, *a):
        raise OSError("poll")


ptyd.select.poll = _BadPoll
try:
    p = FakeSession(backend="pty")
    p.master = 0
    check("PTY: verificarea fd-ului eşuează → refuz", reason(p, Q, FakeTmux()) == "pty check failed")
finally:
    ptyd.select.poll = saved_poll
now = int(time.time())
check("tmux: output în fereastră (window_activity recent) → tmux activity",
      reason(FakeSession(), Q, FakeTmux(windows=R(0, b"%d %d\n" % (now - 10 * 3600, now - 30)))) == "tmux activity")
check("tmux: input direct pe host (session_activity recent) → tmux activity",
      reason(FakeSession(), Q, FakeTmux(windows=R(0, b"%d %d\n" % (now - 30, now - 36000)))) == "tmux activity")
check("tmux: a doua fereastră activă → tmux activity",
      reason(FakeSession(), Q, FakeTmux(windows=R(0, b"%d %d\n%d %d\n" % (now - 36000, now - 36000,
                                                                          now - 36000, now - 5)))) == "tmux activity")
s = FakeSession()
s.pid = 4242
check("tmux: doar clientul NOSTRU ataşat → ok", reason(s, Q, FakeTmux(clients=R(0, b"4242\n"))) == "")
check("tmux: alt client ataşat (un om pe host) → refuz",
      reason(s, Q, FakeTmux(clients=R(0, b"4242\n999\n"))) == "another tmux client attached")
check("tmux: un client când noi n-avem niciunul → refuz",
      reason(FakeSession(), Q, FakeTmux(clients=R(0, b"999\n"))) == "another tmux client attached")
for name, fk in (("list-windows rc≠0", FakeTmux(windows=R(1, b""))),
                 ("list-windows gol", FakeTmux(windows=R(0, b""))),
                 ("list-windows ilizibil", FakeTmux(windows=R(0, b"abc def\n"))),
                 ("list-windows timeout", FakeTmux(windows=subprocess.TimeoutExpired("tmux", 3))),
                 ("tmux lipsă (OSError)", FakeTmux(windows=OSError("no tmux"))),
                 ("list-clients rc≠0", FakeTmux(clients=R(1, b""))),
                 ("list-clients ilizibil", FakeTmux(clients=R(0, b"pid?\n"))),
                 ("list-clients timeout", FakeTmux(clients=subprocess.TimeoutExpired("tmux", 3)))):
    check("fail-closed: %s → refuz" % name, reason(FakeSession(), Q, fk) == "tmux query failed")
p = FakeSession(backend="pty")
f = FakeTmux(windows=R(1, b""))
check("backend pty: doar dovezile agentului, tmux neîntrebat", reason(p, Q, f) == "" and f.calls == [])
d = FakeSession()
d.alive = False
f = FakeTmux(windows=R(1, b""))
check("sesiune deja încheiată: tmux neîntrebat", reason(d, Q, f) == "" and f.calls == [])


# ═════════════════════════ 2. op-ul prin handle_ctrl ═════════════════════════
class WS:
    dead = False


def op(msg, session=None, fake=None, ver=(3, 4), reaped=None, frame="fresh", hb_age=0.0, hb_wall_age=None):
    """`frame`: "fresh" (conexiunea curentă, primit acum), un număr (primit acum N secunde), "dead"
    (conexiunea marcată moartă de cititor), "stale" (alt ws decât cel curent), None (fără context)."""
    ag = object.__new__(ptyd.Agent)
    ag.ws = WS()
    ag._last_hb_ack = time.time() - ((hb_age if hb_wall_age is None else hb_wall_age) or 0.0)
    ag._last_hb_ack_steady = (None if hb_age is None else ptyd._steady() - hb_age)
    if frame is None:
        ag._frame_ctx = None
    elif frame == "stale":
        ag._frame_ctx = (WS(), ptyd._steady())
    elif frame == "dead":
        w = WS()
        w.dead = True
        ag.ws = w
        ag._frame_ctx = (w, ptyd._steady())
    else:
        ag._frame_ctx = (ag.ws, ptyd._steady() - (0.0 if frame == "fresh" else float(frame)))
    ag.replies = []
    ag.send_ctrl = ag.replies.append
    ag._hb_sent_at = {}
    ag.sessions = {session.sid: session} if session else {}
    ag.reaped = {} if reaped is None else reaped
    fake = fake or FakeTmux()
    saved = ptyd.tmux_cmd, ptyd._TMUX_VER
    ptyd.tmux_cmd, ptyd._TMUX_VER = fake, ver
    try:
        ptyd.Agent.handle_ctrl(ag, dict(msg, id=9))
    finally:
        ptyd.tmux_cmd, ptyd._TMUX_VER = saved
    return (ag.replies[0] if ag.replies else {}), fake.calls


def killed(calls):
    return any(c[0] in ("kill-session", "if-shell") for c in calls)


def child():
    """un proces real în locul clientului tmux al nostru: vedem dacă a primit SIGHUP"""
    return subprocess.Popen(["sleep", "30"])


s = FakeSession()
cp = child()
s.pid = cp.pid
r, calls = op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": Q}, s, FakeTmux(clients=R(0, b"%d\n" % cp.pid)))
name = ptyd.TMUX_SESSION_PREFIX + s.sid
ifs = [list(c) for c in calls if c[0] == "if-shell"]
time.sleep(0.1)
check("op: liniştită → ok: if-shell ATOMIC (condiţie + kill-session pe sesiunea exactă), apoi has-session",
      r.get("ok") is True and s.kill_requested and len(ifs) == 1
      and ifs[0][:4] == ["if-shell", "-F", "-t", "=" + name + ":"]
      and re.match(r"set-option -g @wt-ic-%s [0-9a-f]{32} ; kill-session -t =%s\Z" % (s.sid, name), ifs[0][5])
      and [c[0] for c in calls][-4:] == ["if-shell", "has-session", "show-options", "set-option"]
      and not any(c[0] == "kill-session" for c in calls), (r, calls))
check("…condiţia: input, toate ferestrele, numărul de clienţi, clienţii străini (L:, tmux ≥ 3.4)",
      all(k in ifs[0][4] for k in ("#{session_activity}", "#{W:", "#{session_attached},1}", "#{L:",
                                   "#{client_pid},%d}" % cp.pid)), ifs[0][4] if ifs else None)
check("…clientul nostru semnalizat (SIGHUP) DOAR după confirmarea dispariţiei", cp.poll() == -signal.SIGHUP, cp.poll())
f = FakeTmux()
r, calls = op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": Q}, s, f)
check("op: fiecare comandă tmux are timeout ≤ 3 s (în bugetul total)",
      all(t is not None and 0 < t <= ptyd.QUIET_TMUX_TIMEOUT for t in f.timeouts), f.timeouts)
# Recheck 2, Medium 4 + High 1: kill-ul atomic nu se face → refuz, clientul neatins, kill_requested nepus
for label, fk, code in (
        ("condiţie falsă la kill (sesiunea trăieşte)", FakeTmux(has=R(0), mark=False), "active"),
        ("Recheck 4: dovadă prezentă dar sesiunea trăieşte", FakeTmux(has=R(0), mark=True), "kill_failed"),
        ("Recheck 4: if-shell reuşit, fără dovadă, sesiunea negăsită", FakeTmux(mark=False), "kill_failed"),
        ("Recheck 4: if-shell reuşit, fără dovadă, no server running",
         FakeTmux(mark=False, has=R(1, b"", b"no server running on /tmp/x\n")), "kill_failed"),
        ("v62: show-options expiră după kill", FakeTmux(show=subprocess.TimeoutExpired("tmux", 3)), "kill_failed"),
        ("v62: dovada e un nonce VECHI (altă încercare)", FakeTmux(show=R(0, b"ab" * 16 + b"\n")), "kill_failed"),
        ("if-shell eşuează, sesiunea trăieşte", FakeTmux(ifshell=R(1, b"", b"boom"), has=R(0)), "kill_failed"),
        ("has-session expiră", FakeTmux(has=subprocess.TimeoutExpired("tmux", 3)), "kill_failed"),
        ("has-session: eroare neclară", FakeTmux(has=R(1, b"", b"lost server")), "kill_failed"),
        ("if-shell expiră", FakeTmux(ifshell=subprocess.TimeoutExpired("tmux", 3)), "kill_failed")):
    s = FakeSession()
    cp = child()
    s.pid = cp.pid
    fk.clients = R(0, b"%d\n" % cp.pid)
    r, calls = op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": Q}, s, fk)
    time.sleep(0.05)
    check("Recheck 2 #4: %s → %s, fără SIGHUP, kill_requested nepus" % (label, code),
          r.get("ok") is False and r.get("code") == code and cp.poll() is None and not s.kill_requested, (r, calls))
    cp.kill()
    cp.wait()
# tmux care nu poate garanta atomicitatea → refuz (niciodată închidere pe acel host)
for label, fk, ver in (("tmux 3.1", FakeTmux(), (3, 1)),
                       ("Recheck 3: tmux 3.2 (fără probe validate)", FakeTmux(), (3, 2)),
                       ("Recheck 3: tmux 3.3 (fără probe validate)", FakeTmux(), (3, 3)),
                       ("versiune tmux necunoscută", FakeTmux(), None),
                       ("sonda dă gol (modificator necunoscut)", FakeTmux(display=[R(0, b"\n")]), (3, 4)),
                       ("sonda pe prag 0 dă 1", FakeTmux(display=[probe(f5=b"1")]), (3, 4)),
                       ("sonda dă text literal", FakeTmux(display=[probe(decision=b"#{&&:1,1}")]), (3, 4)),
                       ("Recheck 3: bucla W dă gol (nu iterează)", FakeTmux(display=[probe(f0=b"")]), (3, 4)),
                       ("Recheck 3: bucla W dă prea puţine x", FakeTmux(
                           windows=R(0, b"1 1\n1 1\n"), display=[probe(2, f0=b"x")]), (3, 4)),
                       ("Recheck 3: comparaţia din W nu devine adevărată", FakeTmux(display=[probe(f1=b"x")]), (3, 4)),
                       ("Recheck 3: câmpuri lipsă", FakeTmux(display=[R(0, b"x|||0|0|1\n")]), (3, 4))):
    s = FakeSession()
    r, calls = op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": Q}, s, fk, ver=ver)
    check("%s → active, nimic omorât" % label,
          r.get("code") == "active" and not killed(calls) and not s.kill_requested, (r, calls))
s = FakeSession()
s.pid = 4242
for label, disp in (("bucla L nu vede clientul nostru", probe(attached=1, f2=b"")),
                    ("comparaţia pid din L nu se potriveşte", probe(attached=1, f3=b"")),
                    ("session_attached diferit", probe(attached=1, f4=b"2"))):
    r, calls = op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": Q}, s,
                  FakeTmux(clients=R(0, b"4242\n"), display=[disp]))
    check("Recheck 3: %s → active (tmux format unsupported), nimic omorât" % label,
          r.get("code") == "active" and r.get("msg") == "tmux format unsupported" and not killed(calls), (r, calls))
s = FakeSession()
r, calls = op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": Q}, s, FakeTmux(), ver=(3, 4))
ifs = [c for c in calls if c[0] == "if-shell"]
disp = [c for c in calls if c[0] == "display-message"]
check("Recheck 3: tmux 3.4 → O singură sondă (W, W, L, L-pid, attached, prag 0, prag real), apoi if-shell",
      r.get("ok") is True and len(disp) == 1 and disp[0][4].count("|") >= 6 and "#{L:" in ifs[0][4]
      and "#{session_attached},0}" in ifs[0][4], calls)
s = FakeSession()
r, calls = op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": Q}, s, FakeTmux(display=[probe(decision=b"0")]))
check("sonda pe pragul real dă 0 (activitate) → active, fără if-shell", r.get("code") == "active" and not killed(calls), calls)
# Recheck 3, probe notes: un salt de ceas DUPĂ pre-check (în timpul sondei) → refuz chiar înainte de if-shell
saved_steady = ptyd._steady
jump = {"on": False}
ptyd._steady = lambda: saved_steady() - (100.0 if jump["on"] else 0.0)
try:
    s = FakeSession()
    r, calls = op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": Q}, s,
                  FakeTmux(on_display=lambda: jump.update(on=True)))
    check("Recheck 3: salt de ceas între sondă şi decizie → clock jump, fără if-shell",
          r.get("code") == "active" and r.get("msg") == "clock jump" and not killed(calls), (r, calls))
finally:
    ptyd._steady = saved_steady
# Recheck 3, Medium 5: succesul cere if-shell reuşit + sesiunea dispărută
for label, fk, code in (
        ("if-shell eşuează + can't find session", FakeTmux(ifshell=R(1, b"", b"boom")), "kill_failed"),
        ("if-shell eşuează + no server running",
         FakeTmux(ifshell=R(1, b"", b"x"), has=R(1, b"", b"no server running on /tmp/x\n")), "kill_failed")):
    s = FakeSession()
    cp = child()
    s.pid = cp.pid
    fk.clients = R(0, b"%d\n" % cp.pid)
    r, calls = op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": Q}, s, fk)
    time.sleep(0.05)
    check("Recheck 3: %s → %s, fără SIGHUP, kill_requested nepus" % (label, code),
          r.get("code") == code and cp.poll() is None and not s.kill_requested, (r, calls))
    cp.kill()
    cp.wait()
s = FakeSession()
cp = child()
s.pid = cp.pid
r, calls = op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": Q}, s,
              FakeTmux(clients=R(0, b"%d\n" % cp.pid), has=R(1, b"", b"no server running on /tmp/x\n")))
time.sleep(0.05)
check("v62: ramura a rulat dar serverul a ieşit (ultima sesiune) → dovada pierdută: kill_failed, fără SIGHUP",
      r.get("code") == "kill_failed" and not s.kill_requested and cp.poll() is None, r)
cp.kill()
cp.wait()
s = FakeSession()
f = FakeTmux()
r, calls = op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": Q}, s, f)
unsets = [c for c in calls if c[0] == "set-option" and c[1] == "-gu"]
check("v62: opţiunea-dovadă e ştearsă înainte de if-shell şi după decizie",
      r.get("ok") is True and len(unsets) == 2 and calls.index(unsets[0]) < [c[0] for c in calls].index("if-shell")
      and unsets[-1] == calls[-1] and unsets[0][2] == "@wt-ic-" + s.sid, calls)
f1, f2 = FakeTmux(), FakeTmux()
s = FakeSession()
op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": Q}, s, f1)
s = FakeSession()
op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": Q}, s, f2)
check("Codex recheck 5, Low 5: nonce nou la fiecare încercare", f1.opt and f2.opt and f1.opt != f2.opt, (f1.opt, f2.opt))
branch = [c for c in f1.calls if c[0] == "if-shell"][0][5]
check("Codex recheck 5, High 1: ramura kill NU porneşte niciun proces (fără run-shell / shell) între condiţie şi kill",
      "run-shell" not in branch and "touch" not in branch and branch.count(";") == 1
      and branch.split(" ; ")[0].startswith("set-option -g @wt-ic-")
      and branch.split(" ; ")[1].startswith("kill-session -t ="), branch)
s = FakeSession()
s.sid = "zz" + s.sid[2:]
r, calls = op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": Q}, s, FakeTmux())
check("sid ne-hex → active, fără if-shell", r.get("code") == "active" and not killed(calls), (r, calls))
bad = 0
for args in (("wt-" + "a" * 32, "@wt-ic-" + "a" * 32, "x y"),            # nonce nesigur
             ("wt-" + "a" * 32, "@wt-ic-" + "a" * 32, "ab" * 4),          # nonce prea scurt
             ("wt-" + "a" * 32, "@wt-ic-" + "b" * 32, "ab" * 16),         # opţiunea altei sesiuni
             ("wt-" + "a" * 31 + ";", "@wt-ic-" + "a" * 32, "ab" * 16),   # nume nesigur
             ("xx-" + "a" * 32, "@wt-ic-" + "a" * 32, "ab" * 16)):        # alt prefix
    try:
        ptyd.quiet_kill_branch(*args)
    except ValueError:
        bad += 1
check("quiet_kill_branch refuză nonce / opţiune / nume nesigure", bad == 5, bad)
check("quiet_option_name: doar sid hex", ptyd.quiet_option_name("ab;rm") is None and ptyd.quiet_option_name("AB") is None
      and ptyd.quiet_option_name("") is None and ptyd.quiet_option_name(None) is None
      and ptyd.quiet_option_name("ab12") == "@wt-ic-ab12")

# ── Codex recheck 5, High 2: cererea expiră la agent ──
for label, frame in (("frame fără context (vârstă necunoscută)", None),
                     ("frame mai vechi decât KILL_TTL în inbox", ptyd.KILL_TTL + 1),
                     ("conexiunea frame-ului marcată moartă de cititor", "dead"),
                     ("frame de pe o conexiune înlocuită", "stale")):
    s = FakeSession()
    cp = child()
    s.pid = cp.pid
    r, calls = op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": Q}, s,
                  FakeTmux(clients=R(0, b"%d\n" % cp.pid)), frame=frame)
    time.sleep(0.05)
    check("recheck 5 High 2: %s → expired, tmux neîntrebat, fără SIGHUP" % label,
          r.get("code") == "expired" and calls == [] and cp.poll() is None and not s.kill_requested, (r, calls))
    cp.kill()
    cp.wait()
check("KILL_TTL e scurt (≤ 10 s)", 0 < ptyd.KILL_TTL <= 10, ptyd.KILL_TTL)
for label, hb in (("ultimul hb_ack mai vechi de 2 × heartbeat", ptyd.KILL_HB_ACK_MAX + 5),
                  ("niciun hb_ack pe conexiune", 10 ** 9)):
    s = FakeSession()
    r, calls = op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": Q}, s, hb_age=hb)
    check("review L1: %s → expired, tmux neîntrebat" % label, r.get("code") == "expired" and calls == [], (r, calls))
# review agent 63, L-c: ceasul de perete a sărit ÎNAPOI → ack-ul pare proaspăt pe perete, dar e vechi pe
# ceasul continuu → tot expired (înainte de L-c verificarea folosea ceasul de perete şi trecea)
s = FakeSession()
r, calls = op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": Q}, s,
              hb_age=ptyd.KILL_HB_ACK_MAX + 30, hb_wall_age=0.0)
check("review L-c: ack vechi pe ceasul continuu, proaspăt pe perete → expired",
      r.get("code") == "expired" and calls == [], (r, calls))
seen_q = []
saved_sar = ptyd.session_activity_reason
ptyd.session_activity_reason = lambda sess, q, **kw: seen_q.append(q) or "output"
try:
    s = FakeSession()
    r, calls = op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": Q}, s, frame=4.0)
finally:
    ptyd.session_activity_reason = saved_sar
check("recheck 5 Medium 4: fereastra se lărgeşte cu timpul din inbox (Q + ~4 s)",
      seen_q and Q + 4.0 <= seen_q[0] < Q + 5.0 and r.get("code") == "active", (seen_q, r))
s = FakeSession()
r, calls = op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": Q}, s, frame=ptyd.KILL_TTL - 2)
check("…un frame mai tânăr decât KILL_TTL e tratat normal", r.get("ok") is True, r)
# cititorul real: ştampilă + `dead` pus ÎNAINTEA markerului de deconectare
import queue as _q  # noqa: E402


class _RWS:
    def __init__(self, frames):
        self.frames = list(frames)
        self.released = False

    def recv_message(self):
        if self.frames:
            return 2, self.frames.pop(0)
        raise ptyd.WSError("eof")

    def release(self):
        self.released = True


ag = object.__new__(ptyd.Agent)
ag.inbox = _q.Queue()
ag._wake = lambda: None
order = []
rws = _RWS([b"Jx"])
_put = ag.inbox.put
ag.inbox.put = lambda item: (order.append((item[0], getattr(rws, "dead", False))), _put(item))
ptyd.Agent._reader(ag, rws)
items = [ag.inbox.get_nowait() for _ in range(ag.inbox.qsize())]
check("cititorul: frame-ul ştampilat (`__frame__`, ws, monoton), apoi `dead` înaintea markerului",
      items[0][0] == "__frame__" and items[0][1] == b"Jx" and items[0][2] is rws
      and abs(items[0][3] - ptyd._steady()) < 5 and order == [("__frame__", False), ("__disconnect__", True)]
      and rws.released, (items, order))
# review L2: şi scriitorul marchează conexiunea moartă ÎNAINTEA markerului de deconectare


class _WWS:
    def send_message(self, item):
        raise OSError("broken pipe")


ag = object.__new__(ptyd.Agent)
ag.inbox = _q.Queue()
ag._wake = lambda: None
wws = _WWS()
seen_dead = []
_put2 = ag.inbox.put
ag.inbox.put = lambda item: (seen_dead.append((item[0], getattr(wws, "dead", False))), _put2(item))
ob = _q.Queue()
ob.put(b"Jx")
ptyd.Agent._writer(ag, wws, ob)
check("review L2: scriitorul: `dead` pus înaintea markerului de deconectare",
      seen_dead == [("__disconnect__", True)], seen_dead)
# _drain_inbox: contextul e pus doar pe durata frame-ului
ag = object.__new__(ptyd.Agent)
ag.inbox = _q.Queue()
ag.ws = WS()
ctxs = []
ag._handle_payload = lambda item: ctxs.append((item, ag._frame_ctx))
ag._frame_ctx = None
ag.inbox.put(("__frame__", b"Jy", ag.ws, 123.0))
ag.inbox.put(b"Jz")
ptyd.Agent._drain_inbox(ag)
check("_drain_inbox: context (ws, ora) doar pe durata frame-ului; frame-urile vechi (bytes) fără context",
      ctxs == [(b"Jy", (ag.ws, 123.0)), (b"Jz", None)] and ag._frame_ctx is None, ctxs)
# Recheck 3, Medium 5: pid-ul clientului trebuie să fie încă copilul nostru, viu
s = FakeSession()
cp = child()
s.pid = cp.pid
reaped = {cp.pid: 0}                               # sweep-ul l-a cules deja: pid-ul poate fi refolosit
r, calls = op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": Q}, s,
              FakeTmux(clients=R(0, b"%d\n" % cp.pid)), reaped=reaped)
time.sleep(0.05)
check("Recheck 3: pid deja cules (în `reaped`) → ok, dar FĂRĂ semnal", r.get("ok") is True and cp.poll() is None, (r, cp.poll()))
cp.kill()
cp.wait()
s = FakeSession()
cp = subprocess.Popen(["true"])
time.sleep(0.2)                                    # ieşit, încă necules (zombie)
s.pid = cp.pid
reaped = {}
r, calls = op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": Q}, s,
              FakeTmux(clients=R(0, b"%d\n" % cp.pid)), reaped=reaped)
check("Recheck 3: copil deja ieşit → ok, cules acum (statusul în `reaped`), fără semnal",
      r.get("ok") is True and cp.pid in reaped, (r, reaped))
gc = subprocess.run(["sh", "-c", "sleep 30 >/dev/null 2>&1 & echo $!"], stdout=subprocess.PIPE)
gpid = int(gc.stdout.strip())                      # nepotul nostru: NU e copilul agentului
try:
    s = FakeSession()
    s.pid = gpid
    r, calls = op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": Q}, s,
                  FakeTmux(clients=R(0, b"%d\n" % gpid)))
    time.sleep(0.05)
    alive_g = True
    try:
        os.kill(gpid, 0)
    except OSError:
        alive_g = False
    check("Recheck 3: pid care nu e copilul nostru (ECHILD) → fără semnal", r.get("ok") is True and alive_g, r)
finally:
    try:
        os.kill(gpid, signal.SIGKILL)
    except OSError:
        pass
# review L3: TOATE comenzile tmux ale op-ului, inclusiv curăţenia de după decizie, stau în buget
saved_b3 = ptyd.QUIET_BUDGET
try:
    ptyd.QUIET_BUDGET = 0.5
    s = FakeSession()
    f = FakeTmux()
    r, calls = op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": Q}, s, f)
    check("review L3: buget 0.5 s → niciun timeout tmux peste el (nici la ştergerea opţiunii)",
          r.get("ok") is True and calls[-1][:2] == ("set-option", "-gu")
          and all(t is not None and t <= 0.5 for t in f.timeouts), list(zip([c[0] for c in calls], f.timeouts)))
finally:
    ptyd.QUIET_BUDGET = saved_b3
# Recheck 2, Medium 5: buget TOTAL
saved_b = ptyd.QUIET_BUDGET
try:
    ptyd.QUIET_BUDGET = 0.0
    s = FakeSession()
    r, calls = op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": Q}, s)
    check("Recheck 2 #5: fără buget → refuz, nimic omorât", r.get("code") == "active" and not killed(calls), (r, calls))
    ptyd.QUIET_BUDGET = 0.5
    s = FakeSession()
    t0 = time.monotonic()
    r, calls = op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": Q}, s, FakeTmux(delay=0.2))
    el = time.monotonic() - t0
    check("Recheck 2 #5: comenzi lente epuizează bugetul → refuz, op-ul se opreşte la buget",
          r.get("ok") is False and not killed(calls) and not s.kill_requested and el < 1.0, (r, calls, el))
finally:
    ptyd.QUIET_BUDGET = saved_b
s = FakeSession()
s.last_out_mono = time.monotonic() - 1
r, calls = op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": Q}, s)
check("op: output recent → active, NIMIC omorât", r.get("ok") is False and r.get("code") == "active"
      and not killed(calls) and not s.kill_requested, (r, calls))
s = FakeSession()
r, calls = op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": Q}, s, FakeTmux(windows=R(1, b"")))
check("op: interogarea tmux eşuează → active, nimic omorât", r.get("code") == "active" and not killed(calls), r)
s = FakeSession()
r, calls = op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": Q}, s, FakeTmux(clients=R(0, b"77\n")))
check("op: alt client tmux ataşat → active, nimic omorât", r.get("code") == "active" and not killed(calls), r)
r, calls = op({"op": "kill_if_quiet", "sid": uuid.uuid4().hex, "quiet_secs": Q}, FakeSession())
check("op: sid necunoscut → no_session", r.get("code") == "no_session" and not killed(calls), r)
r, calls = op({"op": "kill_if_quiet", "sid": ["x"], "quiet_secs": Q}, FakeSession())
check("op: sid de alt tip → no_session, nu crash", r.get("code") == "no_session", r)
for bad in (None, "3600", -1, True, float("nan"), float("inf"), 1e12):
    s = FakeSession()
    r, calls = op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": bad}, s)
    check("op: quiet_secs=%r → bad_request, nimic omorât" % (bad,),
          r.get("code") == "bad_request" and not killed(calls) and not s.kill_requested, r)
s = FakeSession()
r, calls = op({"op": "kill", "sid": s.sid}, s)
check("op `kill` neschimbat: omoară fără nicio verificare", r.get("ok") is True and killed(calls)
      and not any(c[0] in ("list-windows", "list-clients") for c in calls), calls)
for q in (0, 5, 59, 59.9):
    s = FakeSession()
    r, calls = op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": q}, s)
    check("Recheck 2 #3: quiet_secs=%r (fereastră degenerată) → bad_request, nimic omorât" % q,
          r.get("code") == "bad_request" and not killed(calls) and not s.kill_requested, r)
s = FakeSession()
r, calls = op({"op": "kill_if_quiet", "sid": s.sid, "quiet_secs": 60}, s)
check("op: quiet_secs=60 (minimul) acceptat", r.get("ok") is True, r)
m, sl = os.openpty()
try:
    p = FakeSession(backend="pty")
    p.master = m
    cp = child()
    p.pid = cp.pid
    r, calls = op({"op": "kill_if_quiet", "sid": p.sid, "quiet_secs": Q}, p)
    time.sleep(0.1)
    check("Recheck 3 High 2: PTY direct liniştit → active (nu poate închide atomic), procesul neatins, tmux neîntrebat",
          r.get("code") == "active" and "not a tmux session" in (r.get("msg") or "") and cp.poll() is None
          and not p.kill_requested and calls == [], (r, calls))
    cp.kill()
    cp.wait()
finally:
    os.close(sl)
    os.close(m)
d = FakeSession()
d.alive = False
r, calls = op({"op": "kill_if_quiet", "sid": d.sid, "quiet_secs": Q}, d)
check("Recheck 3: sesiune tmux deja încheiată → active, nimic trimis", r.get("code") == "active" and calls == [], (r, calls))

# urmărirea pe Session: append_output / write_input mută marcajele monotone
real = object.__new__(ptyd.Session)
real.ring, real.ring_bytes, real.stream_offset = [], 0, 0
real.last_out_mono = 0.0
ptyd.Session.append_output(real, b"hello")
check("Session.append_output marchează last_out_mono", time.monotonic() - real.last_out_mono < 5)
src = open(os.path.join(os.path.dirname(__file__), "..", "agent", "ptyd.py"), encoding="utf-8").read()
wi = src[src.index("    def write_input(self, sid, data):"):]
wi = wi[:wi.index("\n    def ", 10)]
check("write_input marchează last_in_mono ÎNAINTE de orice aruncare (plafon / copy-mode)",
      wi.index("s.last_in_mono = time.monotonic()") < wi.index("PENDING_INPUT_MAX"))


# ═════════════════════════ 3. tmux REAL, pe un socket izolat ═════════════════════════
def at(sess, offset, **kw):
    """session_activity_reason „peste `offset` secunde": ambele ceasuri înaintează (fără salt)"""
    return ptyd.session_activity_reason(sess, 600, now_wall=time.time() + offset,
                                        now_steady=ptyd._steady() + offset, **kw)


def atomic(sess, offset, wrap=None):
    """tmux_kill_if_quiet „peste `offset` secunde"; `wrap` poate falsifica DOAR anumite răspunsuri (ca
    if-shell-ul real să fie cel care decide)"""
    saved = ptyd.tmux_cmd
    if wrap:
        ptyd.tmux_cmd = wrap(saved)
    try:
        return ptyd.tmux_kill_if_quiet(sess, 600, time.monotonic() + ptyd.QUIET_BUDGET, now_wall=time.time() + offset,
                                       now_steady=ptyd._steady() + offset)
    finally:
        ptyd.tmux_cmd = saved


def lie(real, no_clients=False, clients=None):
    """trece totul la tmux-ul real, dar: sonda spune „linişte" pentru clienţii pretinşi (ca şi cum pre-check-ul
    n-ar fi văzut nimic), iar list-clients poate pretinde alţi clienţi → doar if-shell-ul ATOMIC mai decide.
    Câmpurile buclei W (ferestrele) rămân cele reale."""
    claimed = {"k": None}

    def f(*args, **kw):
        if args[0] == "list-clients" and (no_clients or clients is not None):
            r = R(0, b"" if no_clients else clients)
            claimed["k"] = len(r.stdout.split())
            return r
        if args[0] == "display-message":
            r = real(*args, **kw)
            got = r.stdout.rstrip(b"\n").split(b"|")
            k = claimed["k"] if claimed["k"] is not None else 0
            if len(got) == 7:
                got[2:7] = [b"y" * k, b"p" * k, str(k).encode(), b"0", b"1"]
            return R(0, b"|".join(got) + b"\n")
        return real(*args, **kw)
    return f


def spy_mark(sess, seen, after=None):
    """wrap: notează dacă ramura kill şi-a lăsat dovada (opţiunea `@wt-ic-<sid>` = nonce-ul) imediat după
    if-shell-ul REAL; `after` rulează apoi (ex. un kill „din alt motiv" între if-shell şi has-session)"""
    opt = ptyd.quiet_option_name(sess.sid)

    def w(real):
        def f(*args, **kw):
            r = real(*args, **kw)
            if args[0] == "if-shell":
                nonce = args[-1].split(" ")[3]
                v = real("show-options", "-gv", opt)
                seen.append(v.returncode == 0 and v.stdout.strip() == nonce.encode())
                if after:
                    after()
            return r
        return f
    return w


def chain(w1, w2):
    return lambda real: w1(w2(real))


def alive(name):
    return ptyd.tmux_cmd("has-session", "-t", "=" + name).returncode == 0


TMUX = shutil.which("tmux")
if not TMUX:
    print("  SKIP tmux real: binarul lipseşte (CI hermetic)")
elif ptyd._TMUX_VER is None or ptyd._TMUX_VER < ptyd.TMUX_ATOMIC_MIN:
    print("  SKIP tmux real: tmux %r < %r" % (ptyd._TMUX_VER, ptyd.TMUX_ATOMIC_MIN))
else:
    sock = "wt62test-%d" % os.getpid()
    saved = (ptyd.TMUX_SOCKET, ptyd.TMUX_CONF)
    ptyd.TMUX_SOCKET, ptyd.TMUX_CONF = sock, os.devnull
    sess = FakeSession()
    name = ptyd.TMUX_SESSION_PREFIX + sess.sid
    keep = FakeSession()                       # a doua sesiune: serverul nu iese când o omorâm pe prima
    keep_name = ptyd.TMUX_SESSION_PREFIX + keep.sid
    sock_path = os.path.join(os.environ["TMUX_TMPDIR"], "tmux-%d" % os.getuid(), sock)
    started = False
    client = None
    try:
        try:
            started = ptyd.tmux_cmd("new-session", "-d", "-s", name, "-x", "100", "-y", "20", "sh",
                                    timeout=20).returncode == 0
            started = started and ptyd.tmux_cmd("new-session", "-d", "-s", keep_name, "sh",
                                                timeout=20).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            started = False
        if not started:
            raise RuntimeError("skip")
        check("tmux real: serverul de test e pe socketul IZOLAT", os.path.exists(sock_path), sock_path)
        check("tmux real: liniştită (marcaje vechi, niciun client) → \"\"", at(sess, HOUR) == "")
        check("tmux real: salt de ceas (doar peretele înaintează) → refuz",
              ptyd.session_activity_reason(sess, 600, now_wall=time.time() + HOUR) == "clock jump")
        # output într-o fereastră din FUNDAL, fără client ataşat
        ptyd.tmux_cmd("new-window", "-d", "-t", "=" + name + ":", "sh")
        ptyd.tmux_cmd("send-keys", "-t", "=" + name + ":1", "echo v62-bg-output", "Enter")
        time.sleep(1.2)
        check("tmux real: output în fereastra din fundal → tmux activity (pre-check)", at(sess, 60) == "tmux activity")
        check("tmux real: …dar nu peste fereastra de linişte", at(sess, 700) == "")
        code, why = atomic(sess, 60)
        check("tmux real ATOMIC: output în fundal → active (sonda validată pe 2 ferestre, decizia „0”), vie",
              code == "active" and why == "tmux activity" and alive(name), (code, why))
        seen = []
        code, why = atomic(sess, 60, wrap=chain(spy_mark(sess, seen), lambda real: lie(real)))
        check("tmux real ATOMIC: sondele mint „linişte”, if-shell-ul vede output-ul din fundal → active, vie",
              code == "active" and why == "activity at kill time" and alive(name), (code, why))
        check("Recheck 4 tmux real: condiţie falsă → if-shell NU lasă dovada, sesiunea vie",
              seen == [False] and alive(name), seen)
        # un om ataşat direct pe host: un client tmux în propriul pty
        pid, fd = pty.fork()
        if pid == 0:
            os.execv(TMUX, [TMUX, "-L", sock, "-f", os.devnull, "attach-session", "-t", "=" + name])
        client = (pid, fd)
        end = time.time() + 5
        while time.time() < end and not ptyd.tmux_cmd("list-clients", "-t", "=" + name).stdout.strip():
            try:
                os.read(fd, 65536) if select.select([fd], [], [], 0.05)[0] else None
            except OSError:
                break
        check("tmux real: alt client ataşat → refuz",
              at(sess, 7200) == "another tmux client attached")
        code, why = atomic(sess, 7200, wrap=lambda real: lie(real, no_clients=True))
        check("tmux real ATOMIC: client străin pe care pre-check-ul nu l-a văzut → if-shell refuză, vie",
              code == "active" and why == "activity at kill time" and alive(name), (code, why))
        # numărul de clienţi se potriveşte (1), dar clientul NU e al nostru: doar bucla L: îl prinde
        sess.pid = 999999
        code, why = atomic(sess, 7200, wrap=lambda real: lie(real, clients=b"999999\n"))
        check("tmux real ATOMIC: client străin cu acelaşi NUMĂR de clienţi → bucla L: refuză, vie",
              code == "active" and why == "activity at kill time" and alive(name), (code, why))
        # fără minciuni: sonda reală vede clientul străin în bucla L (nu e pid-ul nostru) → refuz
        sess.pid = 999999
        saved_r = ptyd.tmux_cmd
        ptyd.tmux_cmd = lambda *a, **kw: R(0, b"999999\n") if a[0] == "list-clients" else saved_r(*a, **kw)
        try:
            code, why = ptyd.tmux_kill_if_quiet(sess, 600, time.monotonic() + ptyd.QUIET_BUDGET,
                                                now_wall=time.time() + 7200, now_steady=ptyd._steady() + 7200)
        finally:
            ptyd.tmux_cmd = saved_r
        check("tmux real: sonda L-pid prinde clientul străin → tmux format unsupported, vie",
              code == "active" and why == "tmux format unsupported" and alive(name), (code, why))
        sess.pid = pid                       # acelaşi client, dar al NOSTRU
        check("tmux real: clientul nostru nu contează ca „alt om”", at(sess, 7200) == "")
        # Recheck 3: sonda pe tmux real, cu clientul NOSTRU ataşat (calea pozitivă a buclelor L şi L-pid)
        rp = ptyd.tmux_cmd("display-message", "-p", "-t", "=" + name + ":",
                           ptyd.tmux_probe_format(name, time.time() + 7200 - 635, pid, 1, time.time()))
        got = rp.stdout.rstrip(b"\n").split(b"|")
        check("tmux real: sonda = x×2 ferestre, gol, y, p, 1 ataşat, prag 0 → 0, prag real → 1",
              got == ptyd.tmux_probe_expected(2, 1) + [b"1"], got)
        sess.pid = None
        os.kill(pid, signal.SIGTERM)
        os.waitpid(pid, 0)
        os.close(fd)
        client = None
        end = time.time() + 5
        while time.time() < end and ptyd.tmux_cmd("list-clients", "-t", "=" + name).stdout.strip():
            time.sleep(0.05)
        ghost = FakeSession()
        check("tmux real: sesiune tmux inexistentă → refuz (interogare eşuată)", at(ghost, 0) == "tmux query failed")
        code, why = atomic(ghost, HOUR)
        check("tmux real ATOMIC: sesiune inexistentă → refuz", code == "active", (code, why))
        # liniştită: verificarea şi kill-ul în aceeaşi comandă → sesiunea dispare, cealaltă rămâne
        seen = []
        code, why = atomic(sess, HOUR, wrap=spy_mark(sess, seen))
        check("tmux real ATOMIC: liniştită → \"\" şi sesiunea a DISPĂRUT (doar ea)",
              code == "" and not alive(name) and alive(keep_name), (code, why))
        check("v62 tmux real: ramura kill a lăsat dovada (set-option, sincron în server), apoi ştearsă",
              seen == [True] and ptyd.tmux_cmd("show-options", "-gv", ptyd.quiet_option_name(sess.sid)).stdout.strip()
              == b"", seen)
        # Recheck 4, Medium 4: condiţie FALSĂ (activitate recentă), iar serverul dispare din alt motiv între
        # if-shell şi has-session ("no server running") → fără marcaj nu e succes
        seen = []
        code, why = atomic(keep, 0, wrap=chain(
            spy_mark(keep, seen, after=lambda: ptyd.tmux_cmd("kill-session", "-t", "=" + keep_name)),
            lambda real: lie(real)))
        check("Recheck 4 tmux real: fără dovadă + no server running → kill_failed (neconfirmat)",
              code == "kill_failed" and why == "session gone without proof that the kill ran" and seen == [False]
              and not alive(keep_name), (code, why, seen))
    except RuntimeError:
        print("  SKIP tmux real: serverul de test n-a pornit la timp")
    finally:
        if client is not None:
            try:
                os.kill(client[0], signal.SIGTERM)
                os.waitpid(client[0], 0)
            except OSError:
                pass
            os.close(client[1])
        # NICIODATĂ kill-server: doar sesiunile noastre (ultima închisă opreşte serverul de test)
        for n in (name, keep_name):
            try:
                ptyd.tmux_cmd("kill-session", "-t", "=" + n)
            except (OSError, subprocess.TimeoutExpired):
                pass
        ptyd.TMUX_SOCKET, ptyd.TMUX_CONF = saved

shutil.rmtree(os.environ["TMUX_TMPDIR"], ignore_errors=True)
print("\n%d/%d checks passed" % (ok_n, total))
sys.exit(0 if ok_n == total else 1)
