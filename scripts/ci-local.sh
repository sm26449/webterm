#!/usr/bin/env bash
# Rulează LOCAL exact pașii jobului `build` din .github/workflows/docker-publish.yml.
# Motivul: o rulare pe GitHub durează ~30 min; asta ne spune același lucru în câteva minute.
#
# Diferențe față de CI, toate impuse de mediu (nu de scop):
#   - niciuna la porturi: TREBUIE 8000/8001 ca în CI. `127.0.0.1` e context securizat,
#     un hostname pe HTTP simplu nu — iar fără contextul securizat `navigator.clipboard`
#     e undefined şi testele de copiere crapă. Tot 127.0.0.1:8000 e şi ce vede curl-ul
#     de integrare shell din INTERIORUL containerului, deci maparea trebuie 1:1.
#   - scripturile .mjs rulează în containerul Playwright, pe aceeași rețea docker, cu
#     node_modules montat, fiindcă hostul n-are node/npm. Montarea e la /node_modules
#     și scriptul rulează din /: un simlink /work/node_modules -> /nm nu merge, fiindcă
#     Node rezolvă dependențele relativ la calea REALĂ (căuta /nm/node_modules/playwright-core).
# Restul — imagine, variabile, ordine, praguri — sunt identice cu CI.
set -uo pipefail

REPO=${REPO:-$(cd "$(dirname "$0")/.." && pwd)}
NM=${PW_MODULES:-$REPO/frontend/node_modules}
PW=mcr.microsoft.com/playwright:v1.63.0-noble
IMG=${IMG:-webterm-verify:local}
P1=8000; P2=8001; P3=8002; P4=8003; P5=8004; P6=8005; P7=8006
C1=wtci-smoke; C2=wtci-fwd; C3=wtci-sso; C4=wtci-bkapp; C5=wtci-rsapp; C6=wtci-feat; C7=wtci-jump
SF=wtci-sftp; FT=wtci-ftps            # servere-fixture SFTP/FTPS pentru pasul `backup`
NET=wtci-net
# URL-ul public trebuie să fie valid ŞI din browser, ŞI din interiorul containerului:
# butonul „Enable shell integration" rulează un curl către el ÎN container. Cu o mapare
# 8010→8000 pe host, acel curl bate în gol şi pică exact testele OSC 133.
BASE1="http://127.0.0.1:$P1"
BASE3="http://127.0.0.1:$P3"
OUT=${OUT:-/tmp/wt-ci-shots}
# Creat AICI, înainte de orice `docker run -v "$OUT:/out"`. Dacă directorul nu există când
# Docker îl montează, Docker îl creează el — ca root. La a doua rulare, un contribuitor care
# nu e root nu mai poate şterge nimic din el (`rm: Permission denied` pe agent-token), iar E2E
# pică la „host online" dintr-un motiv care n-are nicio legătură cu produsul. Semnalat de un
# audit extern, care a nimerit exact experienţa unui contribuitor nou.
mkdir -p "$OUT" 2>/dev/null || true
if [ ! -w "$OUT" ]; then
  echo "'$OUT' nu e scriptibil de $(id -un) — probabil l-a creat Docker ca root la o rulare anterioară." >&2
  echo "Curăţă-l:  sudo rm -rf '$OUT'   (sau rulează cu OUT=<alt director>)" >&2
  exit 2
fi
ONLY="${*:-all}"   # unul sau mai mulţi paşi: `ci-local.sh e2e a11y`
# `PY`/`RUFF` ca în `run-tests.sh`: pe maşinile unde dependenţele gateway-ului stau într-un
# venv, `python3` gol nu poate rula nimic — şi rezultatul arăta ca un eşec de test, nu ca un
# mediu incomplet. `PY=…/.venv/bin/python ./scripts/ci-local.sh unit`.
PY="${PY:-python3}"
RUFF="${RUFF:-$(dirname "$PY")/ruff}"
[ -x "$RUFF" ] || RUFF=ruff
PIPAUDIT="${PIPAUDIT:-$(dirname "$PY")/pip-audit}"
[ -x "$PIPAUDIT" ] || PIPAUDIT=pip-audit
# paşi: unit sig lint build smoke e2e a11y fs fwd mobile hscroll sso backup features jump mqtt — sau `all`

pass=0; fail=0; skipped=""; failed=""
say()  { printf '\n\033[1;36m── %s ──\033[0m\n' "$*"; }
ok()   { printf '\033[32m  ✓ %s\033[0m\n' "$*"; pass=$((pass+1)); }
no()   { printf '\033[31m  ✗ %s\033[0m\n' "$*"; fail=$((fail+1))
         # în CI-SUMMARY: fără " şi ; în nume, ca linia să rămână parsabilă (failed="a; b")
         local m="$*"; m=${m//\"/\'}; m=${m//;/,}; failed="${failed:+$failed; }$m"; }

cleanup() {
  docker rm -f $C1 $C2 $C3 $C4 $C5 $C6 $C7 $SF $FT >/dev/null 2>&1 || true
  rm -rf "$OUT/ftps-certs" 2>/dev/null || true
  docker network rm $NET >/dev/null 2>&1 || true
}
# DOAR paşii care pornesc containere le şi curăţă. Înainte, `trap cleanup` rula la ORICE
# invocare — şi `ci-local.sh lint unit` (static, fără containere) ştergea cu `docker rm -f`
# containerele wtci-* ale unei porţi complete pornite în paralel din alt worktree. Rezultatul
# arăta ca un „flake" de mobile/e2e (ERR_CONNECTION_REFUSED la jumătatea auditului).
# Şi tot de aici: o a doua poartă cu containere, pornită cât prima rula (alt worktree, alt agent),
# ştergea containerele primei pe două căi — `exit 2` la „portul 8000 e ocupat" declanşa trap-ul
# `cleanup`, iar dacă prima era încă la `docker build` (porturi libere), `boot` făcea `docker rm -f`
# pe aceleaşi nume wtci-*. Prima vedea agentul „offline" / ERR_CONNECTION_REFUSED la jumătatea
# E2E-ului. Numele şi porturile sunt fixe (vezi nota de sus), deci porţile cu containere se
# SERIALIZEAZĂ, iar o poartă refuzată iese ÎNAINTE de trap, fără să atingă nimic:
#   1. lock în directorul git COMUN al clonei (`--git-common-dir`): îl împart toate worktree-urile
#      ei (cazul real: mai mulţi agenţi pe aceeaşi clonă) şi e al proprietarului repo-ului — nu un
#      /tmp/… pe care orice user local îl poate crea primul (lock sărit tăcut) sau ţine (gate blocat);
#   2. numele wtci-* sunt GLOBALE pe daemonul docker (alte clone, alţi useri): dacă există deja
#      vreun container wtci-*, refuzăm. Rămăşiţe dintr-o rulare întreruptă: le scoţi tu
#      (`docker rm -f $(docker ps -aq --filter name=^wtci-)`) sau rulezi cu WTCI_CLEAN_STALE=1.
# Un lock care nu poate fi luat = refuz (exit 2), nu „continuăm fără" — ar fi exact vechiul comportament.
NEED_CLEANUP=
case " $ONLY " in
  *" all "*|*" smoke "*|*" e2e "*|*" a11y "*|*" fs "*|*" fwd "*|*" mobile "*|*" hscroll "*|*" sso "*|*" backup "*|*" features "*|*" jump "*|*" mqtt "*)
    command -v flock >/dev/null 2>&1 || {
      echo "flock lipseşte (util-linux) — porţile cu containere nu pot fi serializate; refuz" >&2; exit 2; }
    GCD=$(git -C "$REPO" rev-parse --path-format=absolute --git-common-dir 2>/dev/null) || GCD=
    { [ -n "$GCD" ] && [ -d "$GCD" ]; } || GCD=$REPO
    LOCK=${WTCI_LOCK:-$GCD/wtci-gate.lock}
    if ! { exec 9>>"$LOCK"; } 2>/dev/null; then
      echo "nu pot deschide lock-ul $LOCK — refuz (fără el, o a doua poartă şterge containerele primei)" >&2
      exit 2
    fi
    flock -n 9 || {
      echo "altă poartă ci-local cu containere rulează deja pe clona asta (lock $LOCK) — aşteaptă să" \
           "se termine; containerele wtci-* şi porturile 8000-8006 sunt comune" >&2
      exit 2; }
    STALE=$(docker ps -aq --filter 'name=^wtci-' 2>/dev/null)
    if [ -n "$STALE" ]; then
      if [ "${WTCI_CLEAN_STALE:-}" = 1 ]; then
        # shellcheck disable=SC2086  # listă de id-uri, una per cuvânt
        docker rm -f $STALE >/dev/null 2>&1 || true
      else
        echo "există deja containere wtci-* pe daemonul docker (altă clonă / alt user, sau o rulare" \
             "întreruptă): $(docker ps -a --filter 'name=^wtci-' --format '{{.Names}}' | tr '\n' ' ')— refuz." \
             "Dacă sunt rămăşiţe, rulează cu WTCI_CLEAN_STALE=1." >&2
        exit 2
      fi
    fi
    NEED_CLEANUP=1 ;;
esac

want() { case " $ONLY " in *" all "*|*" $1 "*) return 0 ;; *) return 1 ;; esac; }

# Preflight: cele două cauze care produc mesaje greşit interpretate. Portul ocupat se
# manifesta ca „nu a devenit healthy" după 90s; `cryptography` lipsă ca „✗ agent signature",
# care se citeşte drept „semnătura e stricată", nu „îţi lipseşte un pachet".
if want sig || want smoke || want e2e || want a11y || want fs || want fwd || want mobile || want hscroll; then
  "$PY" -c 'import cryptography' 2>/dev/null || {
    echo "$PY nu are pachetul 'cryptography' — pip install cryptography" >&2; exit 2; }
fi
# Aceeaşi grijă pentru porţile `unit`, adăugate mai târziu şi scăpate de preflight: fără
# `aiosqlite`/`ruff` ele raportau „✗ suita Python" şi „✗ ruff --select F", care se citesc
# drept „ai stricat ceva" — deşi mesajul corect era „nu ai cu ce rula". Un raport roşu fals
# costă la fel de mult ca unul verde fals: prima dată te trimite să cauţi un bug inexistent,
# a doua oară nu te mai uiţi la el deloc.
if want unit; then
  "$PY" -c 'import aiosqlite' 2>/dev/null || {
    echo "$PY nu are dependenţele gateway-ului (aiosqlite…) — pip install -r gateway/requirements.txt," \
         "sau rulează cu PY=/cale/către/.venv/bin/python" >&2; exit 2; }
  command -v "$RUFF" >/dev/null 2>&1 || [ -x "$RUFF" ] || {
    echo "'$RUFF' lipseşte — pip install ruff (sau RUFF=/cale/către/ruff)" >&2; exit 2; }
  # pip-audit: ca în CI, îl instalăm dacă lipseşte (poartă blocantă, nu poate fi sărită tăcut).
  if ! command -v "$PIPAUDIT" >/dev/null 2>&1 && [ ! -x "$PIPAUDIT" ]; then
    "$PY" -m pip install --quiet pip-audit >/dev/null 2>&1
    PIPAUDIT="$(dirname "$PY")/pip-audit"; [ -x "$PIPAUDIT" ] || PIPAUDIT=pip-audit
  fi
  command -v "$PIPAUDIT" >/dev/null 2>&1 || [ -x "$PIPAUDIT" ] || {
    echo "'$PIPAUDIT' lipseşte şi n-am putut instala pip-audit — pip install pip-audit" >&2; exit 2; }
fi
for prt in $P1 $P2 $P3 $P4 $P5 $P6 $P7; do
  case " $ONLY " in *" all "*|*" smoke "*|*" e2e "*|*" a11y "*|*" fs "*|*" fwd "*|*" mobile "*|*" hscroll "*|*" sso "*|*" backup "*|*" features "*|*" jump "*)
    if ss -ltn 2>/dev/null | grep -q ":$prt "; then
      echo "portul $prt e ocupat — runner-ul are nevoie de $P1 şi $P2 (vezi nota de sus)" >&2
      exit 2
    fi ;;
  esac
done
# trap-ul abia după toate refuzurile de mai sus: o poartă care iese la preflight nu şterge nimic
[ -n "$NEED_CLEANUP" ] && trap cleanup EXIT

# ── pasul 1: semnătura agentului (identic cu poarta blocantă din CI) ─────────
if want sig; then
say "agent signature"
python3 - "$REPO" <<'EOF' && ok "agent signature" || no "agent signature"
import base64, os, re, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
os.chdir(sys.argv[1])
src = open("agent/ptyd.py", "rb").read()
m = re.search(rb'UPDATE_PUBKEY = bytes\.fromhex\(\s*["\']([0-9a-f]+)["\']', src)
if not m: raise SystemExit("UPDATE_PUBKEY not found")
embedded = m.group(1).decode()
signer = open("agent/ptyd.py.signer").read().strip() if os.path.exists("agent/ptyd.py.signer") else embedded
sig = base64.b64decode(open("agent/ptyd.py.sig").read().strip())
Ed25519PublicKey.from_public_bytes(bytes.fromhex(signer)).verify(sig, src)
if signer != embedded: print("KEY ROLLOVER")
EOF
fi

# ── lint frontend (eslint) ──────────────────────────────────────────────────
if want lint; then
say "eslint + vitest (frontend)"
# Ca în CI: Node 24 şi O SINGURĂ instalare pentru ambele (auditul din 2026-12-26: aici era Node 20,
# adică npm 10, cu `npm ci` rulat de două ori — un lockfile pe care CI îl accepta putea cădea local
# la instalare, înainte de lint). Rezultatele se scriu pe linii separate, ca ok/no să rămână două.
# vitest: testele unitare de lib (font.ts, termmodes.ts) — logica pe care tsc/eslint n-o
# execută, iar e2e-ul de cale fericită n-o atinge; exact zona bug-urilor din 2.0.6–2.0.9
FE=$(docker run --rm -v "$REPO/frontend:/w" -w /w node:24-alpine sh -c '
  npm ci --ignore-scripts --no-audit --no-fund >/dev/null 2>&1 || { echo "FE install=fail"; exit 0; }
  npx eslint . >/dev/null 2>&1 && echo "FE eslint=ok" || echo "FE eslint=fail"
  npx vitest run --reporter=dot >/dev/null 2>&1 && echo "FE vitest=ok" || echo "FE vitest=fail"')
case "$FE" in *"install=fail"*) no "npm ci (Node 24)";; esac
case "$FE" in *"eslint=ok"*) ok "eslint";; *) no "eslint";; esac
case "$FE" in *"vitest=ok"*) ok "vitest";; *) no "vitest";; esac
fi

# ── porţile din jobul `unit-tests` ──────────────────────────────────────────
# Lipseau cu totul, deşi scriptul se prezenta drept „lanţul complet de CI": un contribuitor
# putea fi verde local şi să cadă în CI la şase porţi diferite.
if want unit; then
say "unit-tests gates"
V=$(grep -m1 '^GATEWAY_VERSION' "$REPO/gateway/app/config.py" | cut -d'"' -f2)
# badge, pinuri de imagine şi exemplele de instalare: acelaşi script ca jobul `unit-tests`
VP=$("$REPO/scripts/check-version-pins.sh" 2>&1) && ok "versiune ↔ GATEWAY_VERSION ($V)" || no "versiune: $(echo "$VP" | grep -v '^version pins:' | tr '\n' ' ')"
"$PY" "$REPO/scripts/check-reqs-lock.py" >/dev/null && ok "requirements.txt ↔ .lock" || no "requirements drift"
# numerele din docs (suite, verificări e2e): până acum doar CI le verifica, deci un număr uitat
# ieşea abia pe tag. Acelaşi script ca jobul `unit-tests`.
DC=$("$REPO/scripts/check-doc-counts.sh" 2>&1) && ok "numere în docs ↔ realitate" || no "numere în docs: $(echo "$DC" | grep -v '^doc counts:' | tr '\n' ' ')"
(cd "$REPO" && $RUFF check --select F gateway/app agent/ptyd.py >/dev/null 2>&1) \
  && ok "ruff --select F" || no "ruff --select F"
# gitleaks EXACT ca în CI: `--no-git` pe WORKING-TREE, nu pe istoric. Diferenţa nu e cosmetică —
# rula pe istoric, deci un fişier NOU (încă untracked) cu un secret trecea local şi pica în CI
# (păţit la 2.0.19: parola demo dintr-un fişier nou-adăugat). Scanăm exact setul care AJUNGE în
# commit (tracked + untracked ne-ignorate) într-un temp, ca gitleaks --no-git să nu se apuce şi de
# frontend/dist, .venv, node_modules (pe care nu le respectă din .gitignore → false pozitive).
GLK=$(mktemp -d)
( cd "$REPO" && git ls-files -z --cached --others --exclude-standard | tar --null -T - -cf - ) \
  | tar -C "$GLK" -xf - 2>/dev/null
docker run --rm -v "$GLK:/repo" \
  zricethezav/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f \
  detect --source /repo --config /repo/.gitleaks.toml --no-git --no-banner >/dev/null 2>&1 \
  && ok "gitleaks (working tree, ca CI)" || no "gitleaks — secret în fişierele de comis (rulează manual pentru detaliu)"
rm -rf "$GLK"
# pip-audit EXACT ca în CI (poartă blocantă): CVE-uri pe dependenţele LIVRATE (requirements.lock).
# Lipsea din ci-local → un release trecea local şi cădea în CI pe un CVE nou (păţit la 2.0.19:
# PyJWT 2.10.1). `--no-deps`: auditează fix versiunile din lock, nu ce s-ar rezolva „proaspăt".
"$PIPAUDIT" --strict --no-deps -r "$REPO/gateway/requirements.lock" >/dev/null 2>&1 \
  && ok "pip-audit (CVE dependenţe)" \
  || no "pip-audit — CVE în requirements.lock ($PIPAUDIT --strict --no-deps -r gateway/requirements.lock)"
(cd "$REPO" && PY="$PY" bash scripts/run-tests.sh ci >/dev/null 2>&1) \
  && ok "suita Python" || no "suita Python"
fi

# ── pasul 2: build imagine ──────────────────────────────────────────────────
if want build; then
say "docker build"
docker build -q -t "$IMG" "$REPO" >/dev/null 2>&1 && ok "docker build" || { no "docker build"; exit 1; }
fi

# ── containerul de smoke ────────────────────────────────────────────────────
# 3.8 (criptarea la repaus): un volum NOU porneşte doar cu o cheie principală. Containerele de test
# au volume efemere, deci primesc explicit WEBTERM_KEY_IN_VOLUME=1 (cheia în volum, „protecţie
# redusă”); producţia foloseşte un fişier extern (docs/INSTALL.md → Encryption at rest).
boot() {
  local name=$1 port=$2 url=$3
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker network create "$NET" >/dev/null 2>&1 || true
  docker run -d --name "$name" --network "$NET" -p "$port:8000" \
    -e WEBTERM_KEY_IN_VOLUME=1 -e WEBTERM_SETUP_TOKEN=ci-e2e-token -e WEBTERM_PUBLIC_URL="$url" \
    -e WEBTERM_AGENT_INSECURE=1 -e WEBTERM_ALLOW_LOOPBACK_TARGETS=1 "$IMG" >/dev/null
  # ALLOW_LOOPBACK_TARGETS: e2e / fwd dialează DIRECT sshd-ul din container (127.0.0.1), pe care
  # producţia îl refuză din 3.9.1 (netnames: loopback = serviciile gateway-ului însuşi)
  local st=starting
  for _ in $(seq 1 45); do
    st=$(docker inspect -f '{{.State.Health.Status}}' "$name" 2>/dev/null)
    [ "$st" = healthy ] && return 0
    sleep 2
  done
  echo "  $name nu a devenit healthy (status: $st)"; docker logs "$name" | tail -20; return 1
}

# node în containerul Playwright, cu node_modules montat și rețea host.
# Verificarea era la începutul scriptului, deci `ci-local.sh lint` sau `sig` — paşi care
# n-au nevoie de browser — se opreau cerând un `npm ci` de 146 MB. O mutăm aici, unde
# lipsa chiar contează.
pwrun() {
  [ -d "$NM/playwright" ] || {
    echo "  playwright lipseşte în $NM — rulează 'npm ci' în frontend/, sau PW_MODULES=<cale>" >&2
    return 2
  }
  local script=$1; shift
  docker run --rm --network host \
    -v "$REPO:/repo:ro" -v "$NM:/node_modules:ro" -v "$OUT:/out" \
    -w / "$@" "$PW" \
    sh -c "cp /repo/$script /$(basename "$script") && node /$(basename "$script") \${SCRIPT_ARGS}"
}

if want smoke || want e2e || want a11y || want fs || want mobile || want hscroll; then
  say "pornesc containerul de smoke pe :$P1"
  boot $C1 $P1 "$BASE1" && ok "smoke container healthy" || { no "smoke container"; exit 1; }
fi

# `mobile` şi `a11y` se loghează cu un cont care trebuie să EXISTE deja — îl creează `e2e`.
# Rulate singure pe un container proaspăt, aterizează pe ecranul de setup, iar Playwright
# aşteaptă în gol butonul „Sign in": 30s × 10 device-uri, apoi un raport cu douăzeci de
# „bug"-uri care n-au nicio legătură cu produsul. Exact tiparul care a produs deja un
# „blocant" fals într-un audit extern: unealta a picat, nu aplicaţia, şi n-a spus-o.
if { want mobile || want a11y || want hscroll; } && ! want e2e; then
  if docker exec $C1 python3 -c "import json,urllib.request;
import sys; sys.exit(0 if json.load(urllib.request.urlopen('http://127.0.0.1:8000/api/state'))['setup_required'] else 1)" 2>/dev/null
  then
    echo "Containerul e proaspăt: nu există niciun cont, iar '$ONLY' are nevoie să se logheze." >&2
    echo "Rulează întâi pasul care creează contul:  scripts/ci-local.sh e2e $ONLY   (sau 'all')" >&2
    exit 2
  fi
fi

# ── smoke-boot ──────────────────────────────────────────────────────────────
if want smoke; then
say "smoke-boot"
pwrun scripts/smoke-boot.mjs -e SCRIPT_ARGS="$BASE1" \
  && ok "smoke-boot" || no "smoke-boot"
fi

# ── E2E (cere tmux în container, ca în CI) ──────────────────────────────────
if want e2e; then
say "E2E sessions"
docker exec -u root $C1 sh -c 'apt-get update -qq && apt-get install -y -qq --no-install-recommends tmux git' >/dev/null 2>&1
docker exec $C1 sh -c 'command -v tmux' >/dev/null || { no "tmux în container"; }
# Scriptul E2E porneşte agentul cu `docker exec`, dar containerul Playwright n-are CLI-ul
# docker. Calea prevăzută pentru asta e AGENT_TOKEN_FILE: scriptul scrie tokenul pe disc
# şi aşteaptă un host online, iar noi pornim agentul din afară.
# O încercare = watcher (porneşte agentul când apare tokenul) + rularea Playwright. Testul e
# re-rulabil (setup-sau-login; fiecare rulare îşi creează host + agent propriu), deci îl
# retry-uim O DATĂ: e inerent sensibil la timing (agent real + tmux) şi un flake nu trebuie să
# blocheze. O regresie reală pică de două ori.
e2e_attempt() {
  rm -f "$OUT/agent-token" "$OUT/agent-ctl"   # $OUT există deja, creat la începutul scriptului
  ( for _ in $(seq 1 120); do
      if [ -s "$OUT/agent-token" ]; then
        TOK=$(cat "$OUT/agent-token")
        CFG="{\"url\":\"ws://127.0.0.1:8000/agent/ws\",\"token\":\"$TOK\",\"insecure\":true}"
        # agentul încercării anterioare ţine lock-ul de instanţă unică: oprit întâi, altfel cel nou
        # iese pe loc („already running") şi hostul nou nu primeşte niciodată agent
        docker exec -e HOME=/root $C1 python3 /srv/webterm/agent/ptyd.py stop >/dev/null 2>&1 || true
        docker exec $C1 sh -c "mkdir -p /root/.webterm && printf '%s' '$CFG' > /root/.webterm/agent.json"
        docker exec -d -e HOME=/root $C1 sh -c 'exec python3 /srv/webterm/agent/ptyd.py run >>/tmp/wt-agent.log 2>&1'
        break
      fi
      sleep 1
    done
    # comenzi din mijlocul testului (overlay-ul „host offline"): `agent-ctl` = stop | start, cu
    # ACELAŞI agent.json (acelaşi token); ştergerea fişierului e confirmarea pentru test.
    # Watcher-ul trăieşte cât rularea Playwright (îl omorâm după ea). Plafon + `kill -0 $$`: un
    # job de fundal dintr-un script ignoră Ctrl-C, deci fără ele o rulare întreruptă lăsa bucla vie.
    for _ in $(seq 1 3600); do
      kill -0 $$ 2>/dev/null || break
      if [ -s "$OUT/agent-ctl" ]; then
        case "$(cat "$OUT/agent-ctl")" in
          stop)  docker exec -e HOME=/root $C1 python3 /srv/webterm/agent/ptyd.py stop >/dev/null 2>&1 || true ;;
          start) docker exec -d -e HOME=/root $C1 sh -c 'exec python3 /srv/webterm/agent/ptyd.py run >>/tmp/wt-agent.log 2>&1' ;;
        esac
        rm -f "$OUT/agent-ctl"
      fi
      sleep 1
    done ) &
  local watcher=$!
  pwrun scripts/e2e-session.mjs -e SCRIPT_ARGS="$BASE1 $C1" -e E2E_SETUP_TOKEN=ci-e2e-token \
    -e AGENT_TOKEN_FILE=/out/agent-token
  local rc=$?
  kill $watcher 2>/dev/null
  return $rc
}
if e2e_attempt; then ok "E2E sessions"
elif echo "  E2E sessions a picat o dată (sensibil la timing) — reîncerc" && sleep 3 && e2e_attempt; then ok "E2E sessions (la a 2-a încercare)"
else no "E2E sessions"; fi
fi

# ── accesibilitate ──────────────────────────────────────────────────────────
# În CI pasul ăsta rulează DUPĂ E2E, pe acelaşi container: E2E a creat contul ŞI un host,
# iar `ui_review.mjs` are nevoie de amândouă (aşteaptă butonul „Host actions", care apare
# doar dacă există un host). Deci a11y NU e de sine stătător: rulează-l ca `e2e a11y`.
# Contul îl creăm şi aici, ca pasul să meargă şi dacă E2E a fost sărit.
if want a11y; then
say "accessibility (axe-core)"
curl -fsS -X POST "$BASE1/api/setup" -H 'Content-Type: application/json' \
  -d '{"email":"e2e@example.com","password":"parola-e2e-123456","setup_token":"ci-e2e-token"}' \
  >/dev/null 2>&1 && echo "  (cont creat pentru a11y)" || echo "  (contul exista deja)"
# WT_AGENT=1 (implicit aici): containerul de smoke are agentul online, deci editorul se scanează
# pe un fişier real; nesetat/0 → listare mocată (UI-01: editorul se scanează ORICUM, aceleaşi
# 136 de scanări). `WT_AGENT=0 ./scripts/ci-local.sh …` reproduce EXACT condiţiile din GitHub —
# util când pasul pică doar acolo.
pwrun tests/ui_review.mjs -e SCRIPT_ARGS="" -e BASE="$BASE1" -e A11Y_MAX_SERIOUS=0 \
  -e A11Y_EMAIL=e2e@example.com -e A11Y_PASSWORD=parola-e2e-123456 -e WT_AGENT="${WT_AGENT:-1}" \
  -e UI_REVIEW_OUT=/out/ui-review \
  && ok "accessibility" || no "accessibility"
fi

# ── FS API ──────────────────────────────────────────────────────────────────
if want fs; then
say "FS API"
E2E_SETUP_TOKEN=ci-e2e-token bash "$REPO/scripts/fs-test.sh" "http://127.0.0.1:$P1" $C1 \
  && ok "FS API" || no "FS API"
fi

# ── port forwarding (container separat, ca în CI) ───────────────────────────
if want fwd; then
say "port forwarding"
boot $C2 $P2 "http://wt.test" && ok "fwd container healthy" || no "fwd container"
bash "$REPO/scripts/fwd-test.sh" "http://127.0.0.1:$P2" $C2 wt.test \
  && ok "port forwarding" || no "port forwarding"
fi

# ── audit mobil ─────────────────────────────────────────────────────────────
if want mobile; then
say "mobile audit"
mkdir -p "$OUT"
pwrun scripts/mobile-audit.mjs -e SCRIPT_ARGS="$BASE1 /out" \
  && ok "mobile audit" || no "mobile audit"
fi

# ── derulare orizontală (3.12.2) ────────────────────────────────────────────
# Desktop + telefon, multe tab-uri, fiecare buton nedistructiv: pagina nu are voie să se mişte
# lateral. Auditul mobil nu prindea cazul (telefon, un tab). După `mobile`, pe acelaşi container:
# are nevoie de contul şi de hostul create de e2e, şi apasă butoane care schimbă starea UI —
# niciun pas de după nu mai foloseşte $C1. Exit 2 = unealta n-a putut audita (vezi ultima linie).
if want hscroll; then
say "horizontal-scroll audit"
mkdir -p "$OUT"
pwrun scripts/hscroll-audit.mjs -e SCRIPT_ARGS="$BASE1 /out" \
  && ok "horizontal-scroll audit" || no "horizontal-scroll audit"
fi

# ── SSO login (contract de frontend) ────────────────────────────────────────
# Container PROPRIU, cu SSO activ (issuer dummy — butonul depinde doar de OIDC_ENABLED, nu de un
# IdP accesibil). Backend-ul login-ului federat e acoperit de tests/oidc_test.py; aici prindem
# regresiile de UI: butonul apare doar după cont, linkează la /api/oidc/login, break-glass păstrat.
if want sso; then
say "SSO login UI"
docker rm -f $C3 >/dev/null 2>&1 || true
docker network create $NET >/dev/null 2>&1 || true
docker run -d --name $C3 --network $NET -p "$P3:8000" \
  -e WEBTERM_KEY_IN_VOLUME=1 -e WEBTERM_SETUP_TOKEN=ci-e2e-token -e WEBTERM_PUBLIC_URL="$BASE3" -e WEBTERM_AGENT_INSECURE=1 \
  -e WEBTERM_OIDC_ISSUER=http://dummy-idp.invalid/application/o/webterm/ \
  -e WEBTERM_OIDC_CLIENT_ID=dummy -e WEBTERM_OIDC_CLIENT_SECRET=dummy \
  -e WEBTERM_OIDC_PROVIDER_NAME=TestSSO "$IMG" >/dev/null
_st=starting
for _ in $(seq 1 45); do
  _st=$(docker inspect -f '{{.State.Health.Status}}' $C3 2>/dev/null)
  [ "$_st" = healthy ] && break; sleep 2
done
if [ "$_st" = healthy ]; then
  pwrun scripts/sso-login.mjs -e SCRIPT_ARGS="$BASE3" -e SSO_PROVIDER=TestSSO \
    && ok "SSO login UI" || no "SSO login UI"
else
  no "SSO container nu a devenit healthy ($_st)"; docker logs $C3 2>/dev/null | tail -15
fi
fi

# ── Backup off-host (SFTP/FTPS) + restore round-trip ────────────────────────
# Fixture-uri REALE pe reţeaua CI: un server SFTP (atmoz/sftp) şi unul FTP-TLS (pyftpdlib +
# cert self-signed). App-ul e pe aceeaşi reţea (le vede pe nume), publicat pe host pentru
# Playwright. e2e-backup conduce UI-ul (probe/amprentă/save/upload) contra celor două servere;
# e2e-restore face round-trip-ul backup→restore pe un container cu `--restart` (restore = os._exit
# + repornire, aplicată la boot). Backend-ul e acoperit hermetic de backup_dest_test/backup_ftps_test/
# cloud_direct_test; aici prindem regresiile de WIRING de UI pe care tsc/eslint/vitest nu le execută.
if want backup; then
say "Backup UI (SFTP/FTPS) + restore round-trip"
docker network create $NET >/dev/null 2>&1 || true
# fixture SFTP: user backup / parolă backup-pass-eval / dir backups
docker rm -f $SF >/dev/null 2>&1 || true
docker run -d --name $SF --network $NET --network-alias sftp-eval \
  atmoz/sftp:alpine backup:backup-pass-eval:::backups >/dev/null
# fixture FTPS: cert self-signed (SAN sftp/ftps + localhost) + pyftpdlib
docker rm -f $FT >/dev/null 2>&1 || true
rm -rf "$OUT/ftps-certs"; mkdir -p "$OUT/ftps-certs"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$OUT/ftps-certs/key.pem" \
  -out "$OUT/ftps-certs/cert.pem" -days 2 -subj "/CN=ftps-eval" \
  -addext "subjectAltName=DNS:ftps-eval,DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1
chmod 644 "$OUT/ftps-certs"/*.pem
docker run -d --name $FT --network $NET --network-alias ftps-eval \
  -v "$REPO/scripts/ftps-fixture.py:/srv/ftps.py:ro" -v "$OUT/ftps-certs:/certs:ro" \
  python:3.12-alpine sh -c "pip install --quiet pyftpdlib==2.2.0 pyopenssl && python /srv/ftps.py" >/dev/null

# app pentru BACKUP: pe reţeaua fixture-urilor, publicat pe host
docker rm -f $C4 >/dev/null 2>&1 || true
docker run -d --name $C4 --network $NET -p "$P4:8000" \
  -e WEBTERM_KEY_IN_VOLUME=1 -e WEBTERM_SETUP_TOKEN=ci-e2e-token -e WEBTERM_PUBLIC_URL="http://127.0.0.1:$P4" \
  -e WEBTERM_UPDATE_CHECK=0 "$IMG" >/dev/null
# app pentru RESTORE: `--restart` ca să revină după os._exit al restore-ului
docker rm -f $C5 >/dev/null 2>&1 || true
docker run -d --name $C5 --restart unless-stopped -p "$P5:8000" \
  -e WEBTERM_KEY_IN_VOLUME=1 -e WEBTERM_SETUP_TOKEN=e2e-restore-token -e WEBTERM_PUBLIC_URL="http://127.0.0.1:$P5" \
  -e WEBTERM_UPDATE_CHECK=0 "$IMG" >/dev/null

_bkok=1
for c in $C4 $C5; do
  _st=starting
  for _ in $(seq 1 45); do _st=$(docker inspect -f '{{.State.Health.Status}}' $c 2>/dev/null); [ "$_st" = healthy ] && break; sleep 2; done
  [ "$_st" = healthy ] || { no "container $c healthy ($_st)"; docker logs $c 2>/dev/null | tail -12; _bkok=0; }
done
# FTPS instalează pyftpdlib la pornire — aşteaptă până ascultă pe 21
for _ in $(seq 1 30); do
  docker exec $FT python -c "import socket;socket.create_connection(('127.0.0.1',21),1).close()" 2>/dev/null && break
  sleep 2
done

if [ "$_bkok" = 1 ]; then
  CA_PEM="$(cat "$OUT/ftps-certs/cert.pem")"
  pwrun scripts/e2e-backup.mjs -e SCRIPT_ARGS="http://127.0.0.1:$P4" -e E2E_SETUP_TOKEN=ci-e2e-token \
    -e CA_PEM="$CA_PEM" -e SFTP_HOST=sftp-eval -e FTPS_HOST=ftps-eval \
    && ok "Backup UI SFTP/FTPS" || no "Backup UI SFTP/FTPS"
  pwrun scripts/e2e-restore.mjs -e SCRIPT_ARGS="http://127.0.0.1:$P5" -e E2E_SETUP_TOKEN=e2e-restore-token \
    && ok "Backup→restore round-trip" || no "Backup→restore round-trip"
fi
# $C5 are `--restart`: îl oprim explicit ca trap-ul de cleanup (docker rm -f) să nu-l vadă revenind
docker update --restart=no $C5 >/dev/null 2>&1 || true
# Seturile de backup (3.9.x): backup.sh / restore.sh pe containere REALE, de unică folosinţă
# (wtci-bset-*, --network none, fără etichete): N înregistrări v1+v2, trei rulări KEEP=2, kill -9,
# FS mic (spaţiu / inode-uri, tmpfs), restore pe acelaşi volum şi pe unul nou, index pierdut,
# rotaţia cheii master; cu BSET_OLD_IMG şi scriptul nou pe o imagine veche. Cere root (tmpfs).
if [ "$(id -u)" = 0 ]; then
  IMG="$IMG" BSET_RECS="${BSET_RECS:-300}" OLD_IMG="${BSET_OLD_IMG:-}" "$REPO/scripts/e2e-backupset.sh" \
    >"$OUT/bset.log" 2>&1 && ok "Backup sets (host scripts, real containers)" \
    || { no "Backup sets (host scripts, real containers)"; grep -A6 '✗' "$OUT/bset.log" | tail -n 30; }
  tail -n1 "$OUT/bset.log"
else
  no "Backup sets: the host-script test needs root (tmpfs mounts, a root-owned kit)"
fi
fi

# ── UI-ul funcţiilor 2.1.0 (token grup + etichete) ──────────────────────────
# Fluxuri de frontend pe care tsc/eslint/vitest nu le EXECUTĂ: crearea unui token de înrolare de
# grup (Settings → Security, cu re-auth) şi etichetele pe host (Add-host → salvate → chip în
# sidebar). Fără fixture-uri (niciun agent): doar app-ul, publicat pe host pentru Playwright.
if want features; then
say "Feature UI (group tokens + host tags)"
docker rm -f $C6 >/dev/null 2>&1 || true
docker run -d --name $C6 -p "$P6:8000" \
  -e WEBTERM_KEY_IN_VOLUME=1 -e WEBTERM_SETUP_TOKEN=e2e-features-token -e WEBTERM_PUBLIC_URL="http://127.0.0.1:$P6" \
  -e WEBTERM_UPDATE_CHECK=0 "$IMG" >/dev/null
_st=starting
for _ in $(seq 1 45); do _st=$(docker inspect -f '{{.State.Health.Status}}' $C6 2>/dev/null); [ "$_st" = healthy ] && break; sleep 2; done
if [ "$_st" = healthy ]; then
  pwrun scripts/e2e-features.mjs -e SCRIPT_ARGS="http://127.0.0.1:$P6" -e E2E_SETUP_TOKEN=e2e-features-token \
    && ok "Feature UI (group tokens + tags)" || no "Feature UI (group tokens + tags)"
else
  no "feature container nu a devenit healthy ($_st)"; docker logs $C6 2>/dev/null | tail -15
fi
fi

# ── UI-ul ţintelor jump (SSH-jump / Telnet-jump) ────────────────────────────
# `e2e-jump.mjs` era scris, dar nu-l rula nimeni — singura acoperire de UI a cuibăririi sub agent
# (regresia „decalat"), a meniului ⋯ → „Add SSH / Telnet jump…", a formularului (toggle protocol,
# via fix, Connect once / Save target), a hub-ului paginii de host şi a toast-ului de eroare la
# connect eşuat. Fără agent real: host-urile de agent se creează prin API, iar un agent OFFLINE e
# de ajuns (meniul apare oricum, iar conectarea EŞUATĂ e chiar ce verifică toast-ul). Instanţă
# proprie: scriptul îşi face contul prin /api/setup, deci nu poate împărţi containerul cu `features`.
if want jump; then
say "Jump-host UI (nesting + form + host hub)"
docker rm -f "$C7" >/dev/null 2>&1 || true
docker run -d --name "$C7" -p "$P7:8000" \
  -e WEBTERM_KEY_IN_VOLUME=1 -e WEBTERM_SETUP_TOKEN=jump-e2e-token -e WEBTERM_PUBLIC_URL="http://127.0.0.1:$P7" \
  -e WEBTERM_UPDATE_CHECK=0 "$IMG" >/dev/null
_st=starting
for _ in $(seq 1 45); do _st=$(docker inspect -f '{{.State.Health.Status}}' "$C7" 2>/dev/null); [ "$_st" = healthy ] && break; sleep 2; done
if [ "$_st" = healthy ]; then
  pwrun scripts/e2e-jump.mjs -e SCRIPT_ARGS="http://127.0.0.1:$P7" -e E2E_SETUP_TOKEN=jump-e2e-token \
    && ok "Jump-host UI" || no "Jump-host UI"
else
  no "jump container nu a devenit healthy ($_st)"; docker logs "$C7" 2>/dev/null | tail -15
fi
fi

# ── brokerul MQTT inclus (3.9, EVENT-PUBLISHING.md §15.2) ───────────────────
# Mosquitto-ul fixat REAL, cu configuraţia livrată şi fişierul Dynamic Security din mqtt-provision,
# plus aplicaţia din $IMG cu sursa „broker inclus”. Containere wtci-mqtt-* pe reţele private: niciun
# port (deci nu atinge 8000-8006), nicio etichetă. Rulează sub acelaşi lacăt ca porţile de mai sus.
if want mqtt; then
say "MQTT: bundled broker (Mosquitto + Dynamic Security + TLS) ↔ the app"
MQLOG="$OUT/mqtt-gate.log"
if "$REPO/scripts/mqtt-gate.sh" "$IMG" >"$MQLOG" 2>&1; then
  ok "MQTT bundled broker ($(tail -1 "$MQLOG"))"
else
  no "MQTT bundled broker ($(tail -1 "$MQLOG"))"
  grep -E 'FAIL|Error|error' "$MQLOG" | head -25
fi
fi

printf '\n\033[1m%d trecute, %d eșuate\033[0m\n' "$pass" "$fail"
# Linie STABILĂ, fără culori, mereu ultima: agenţii scriau ~250 de grep-uri diferite peste log
# (`✓|✗`, `trecute, eșuate`…) ca să afle ce a picat. `tail -1 log` ajunge.
printf 'CI-SUMMARY steps="%s" pass=%d fail=%d failed="%s"\n' "$ONLY" "$pass" "$fail" "$failed"
exit $((fail > 0 ? 1 : 0))
