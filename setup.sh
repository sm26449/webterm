#!/usr/bin/env bash
# WebTerm — full gateway installer.
# Run:  ./setup.sh   (interactive)   or   ./setup.sh <domain-or-ip>
#       ./setup.sh --key-in-volume <domain-or-ip>   keep the master key INSIDE the data volume
#                                                   (reduced protection, an explicit choice)
set -euo pipefail

cd "$(dirname "$0")"
say()  { printf '\033[1;36m%s\033[0m\n' "$*"; }
warn() { printf '\033[1;33m%s\033[0m\n' "$*"; }
err()  { printf '\033[1;31m%s\033[0m\n' "$*" >&2; }

say "── EverShell · install ──"

# 1) Prerequisites
command -v docker >/dev/null 2>&1 || { err "Docker is missing. Install it: https://docs.docker.com/engine/install/"; exit 1; }
if docker compose version >/dev/null 2>&1; then COMPOSE="docker compose"
elif command -v docker-compose >/dev/null 2>&1; then COMPOSE="docker-compose"
else err "Docker Compose is missing."; exit 1; fi
docker info >/dev/null 2>&1 || { err "Docker is not running, or you lack permission (try sudo, or add yourself to the docker group)."; exit 1; }

# Porturile, ÎNAINTE de a atinge ceva. Fără verificarea asta `up -d` porneşte aplicaţia, apoi
# Traefik nu poate lega :80, iar `set -e` opreşte scriptul — rezultatul e o instalare pe
# jumătate: un container sus, altul nu, şi un mesaj de la Docker („Bind for 0.0.0.0:80 failed")
# care nu spune ce e de făcut. Cazul e cel obişnuit, nu exotic: orice server care are deja un
# nginx, un panou de administrare sau un reverse proxy. Mai bine refuzăm din prima, spunând cine
# ţine portul, decât să lăsăm în urmă o stare ambiguă.
# Excepţie: dacă stiva NOASTRĂ e deja pornită, ea ţine portul — `up -d` e idempotent, mergem înainte.
# Fără `ss` ŞI fără `netstat` nu putem şti nimic — iar varianta veche întorcea gol, adică
# „port liber", şi lăsa exact instalarea pe jumătate pe care verificarea există s-o prevină.
# Necunoscut ≠ liber: o spunem şi mergem mai departe, ca omul să ştie ce n-am verificat.
if ! command -v ss >/dev/null 2>&1 && ! command -v netstat >/dev/null 2>&1; then
  warn "Neither 'ss' nor 'netstat' is available, so I cannot check whether the ports are free."
  warn "If the stack fails to start with 'port is already allocated', that is why."
fi
port_holder() {      # $1 = port → numele procesului care ascultă, sau gol
  if command -v ss >/dev/null 2>&1; then
    ss -ltnHp "sport = :$1" 2>/dev/null | sed -n 's/.*users:((\"\([^"]*\)\".*/\1/p' | head -1
  elif command -v netstat >/dev/null 2>&1; then
    netstat -ltnp 2>/dev/null | awk -v p=":$1\$" '$4 ~ p {print $7; exit}'
  fi
}
# Porturile pe care le leagă STIVA, nu 80/443 fix. README-ul documentează un
# `docker-compose.override.yml` cu `ports: !override` pe 8080/8443, exact pentru cazul „am deja
# ceva pe 80" — iar prima versiune a verificării ăsteia refuza fix rețeta pe care o recomandă
# documentația, fără portiță. Îl întrebăm pe compose ce va publica de fapt: el a citit deja
# override-ul, deci e singura sursă de adevăr care nu se poate contrazice cu ea însăși.
# `set -e` + `pipefail`: dacă `compose config` eşuează (un override scris de mână cu o
# indentare greşită — fişierul cu cea mai mare rată de typo din tot traseul), atribuirea de
# mai jos ar omorî scriptul, iar `2>/dev/null` ar înghiţi motivul: banner, exit 1, zero
# explicaţii. Prindem eroarea şi o ARĂTĂM, iar fallback-ul de mai jos redevine accesibil.
published_ports() {
  local out rc
  out=$($COMPOSE config 2>&1); rc=$?
  if [ $rc -ne 0 ]; then
    err "docker compose cannot read the configuration here:"
    printf '%s\n' "$out" | head -5 >&2
    err "Fix it (most often a typo in docker-compose.override.yml) and run again."
    exit 1
  fi
  printf '%s\n' "$out" | sed -n 's/^ *published: *"\{0,1\}\([0-9]\{1,\}\)"\{0,1\} *$/\1/p' | sort -u
}
if [ -z "$($COMPOSE ps -q 2>/dev/null)" ]; then
  BUSY=""
  PORTS="$(published_ports)"
  [ -n "$PORTS" ] || PORTS="80 443"       # compose prea vechi pentru `config` → cazul implicit
  for p in $PORTS; do
    h=$(port_holder "$p" || true)
    [ -n "$h" ] && BUSY="${BUSY}  · port ${p} is held by: ${h}"$'\n'
  done
  if [ -n "$BUSY" ]; then
    err "The ports this stack would publish are already in use:"
    printf '%s' "$BUSY" >&2
    err "Free them, or publish on different ports with a docker-compose.override.yml
(see the \"Ports 80 and 443 must be free\" section of README.md) and re-run.
Nothing was changed — no container was created."
    exit 1
  fi
fi

# 2) Configuration (.env)
# M4 (recenzia PR4): modul „reduced" (cheia master în volum) e o ALEGERE explicită, niciodată o
# plasă tăcută pentru o cheie care n-a putut fi creată.
KEY_IN_VOLUME="${WEBTERM_KEY_IN_VOLUME:-}"
HOST_ARG=""
for _a in "$@"; do
  case "$_a" in
    --key-in-volume) KEY_IN_VOLUME=1 ;;
    -*) err "Unknown option: $_a (expected --key-in-volume)"; exit 2 ;;
    *) HOST_ARG="$_a" ;;
  esac
done
if [ -f .env ]; then
  say "Found an existing .env — using it. Delete it if you want to reconfigure."
else
  if [ -z "$HOST_ARG" ]; then
    printf 'Domain (e.g. term.example.com) or IP (e.g. 192.168.1.10, add :8443 if 443 is taken): '
    read -r HOST_ARG
  fi
  [ -n "$HOST_ARG" ] || { err "A domain or IP is required."; exit 1; }

  # A host may carry a port (`example.com:8443`) when 80/443 are taken and compose is
  # overridden. The two variables need it differently: WEBTERM_PUBLIC_URL must keep it
  # (the agent install command shown in the UI is built from that URL, and without the
  # port it is unreachable), while WEBTERM_DOMAIN goes into the Caddy site address and
  # must not. Splitting them here is what makes `setup.sh host:8443` work at all;
  # otherwise the port also broke the IP test below and landed in the Caddyfile.
  HOST_ONLY=${HOST_ARG%%:*}
  PORT_PART=""
  case "$HOST_ARG" in *:*) PORT_PART=":${HOST_ARG##*:}" ;; esac

  INSECURE=""
  if printf '%s' "$HOST_ONLY" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'; then
    INSECURE=1
    warn "Reached by IP → self-signed certificate (WEBTERM_AGENT_INSECURE=1)."
    warn "For production use a domain: it gives you valid TLS and passkeys (WebAuthn needs a domain, not an IP)."
  fi

  cat > .env <<EOF
WEBTERM_PUBLIC_URL=https://$HOST_ONLY$PORT_PART
WEBTERM_DOMAIN=$HOST_ONLY
WEBTERM_AGENT_INSECURE=$INSECURE
WEBTERM_SETUP_TOKEN=
EOF
  say "Wrote .env for https://$HOST_ONLY$PORT_PART"

  # 3.8 — cheia principală (criptarea la repaus, docs/INSTALL.md → Encryption at rest). DOAR la o
  # instalare nouă: .env tocmai scris ŞI niciun volum de date existent (un volum 3.7 rămâne legacy
  # până când operatorul alege). Fişierul stă în afara volumului: dir 0700 + fişier 0400, ale
  # userului aplicaţiei (10001) — cititorul de chei refuză un fişier lizibil de grup/alţii.
  # Numele EFECTIV al volumului vine din `compose config` (o suprascriere `name:` contează), iar
  # „nou" înseamnă absenţă CONFIRMATĂ (lista volumelor a reuşit şi numele lipseşte). O eroare
  # Docker nu e „absent": atunci nu se creează nicio cheie şi nu se configurează nimic.
  _vol=$($COMPOSE config 2>/dev/null | awk '
    /^volumes:/ { inv = 1; next }
    /^[^ ]/ { inv = 0 }
    inv && /^  webterm-data:/ { inw = 1; next }
    inv && /^  [^ ]/ { inw = 0 }
    inw && /^    name:/ { sub(/^    name: */, ""); gsub(/"/, ""); print; exit }' || true)
  if [ -z "$_vol" ] && [ "$COMPOSE" = docker-compose ]; then
    # docker-compose v1 nu tipăreşte `name:`; numele lui = directorul fără punctuaţie + _webterm-data
    _vol="$(basename "$PWD" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9')_webterm-data"
  fi
  _vstate=unknown
  if [ -n "$_vol" ] && _all=$(docker volume ls -q 2>/dev/null); then
    if printf '%s\n' "$_all" | grep -qxF "$_vol"; then _vstate=exists; else _vstate=none; fi
  fi
  if [ "$KEY_IN_VOLUME" = 1 ]; then
    echo "WEBTERM_KEY_IN_VOLUME=1" >> .env
    warn "WEBTERM_KEY_IN_VOLUME=1 (your choice): the master key is kept in the data volume, next to"
    warn "the data (reduced protection; see docs/INSTALL.md → Encryption at rest)."
  elif [ -f secrets/master-key/master.key ]; then
    say "secrets/master-key/master.key already exists — left as it is (enable it in .env when you choose)."
  elif [ "$_vstate" = exists ]; then
    warn "Existing data volume ($_vol): encryption at rest stays off until you enable it"
    warn "(docs/INSTALL.md → Encryption at rest)."
  elif [ "$_vstate" = unknown ]; then
    rm -f .env
    err "Cannot confirm that this is a new installation (docker compose config / docker volume ls failed):"
    err "no master key was created and nothing was configured. Fix Docker, then run setup.sh again."
    exit 1
  else
    _sudo=""; [ "$(id -u)" = 0 ] || _sudo="sudo"
    if $_sudo install -d -m 0700 secrets && $_sudo install -d -m 0700 -o 10001 -g 10001 secrets/master-key \
       && head -c 32 /dev/urandom | base64 | $_sudo install -m 0400 -o 10001 -g 10001 /dev/stdin secrets/master-key/master.key; then
      echo "WEBTERM_MASTER_KEY_FILE=/run/webterm-key/master.key" >> .env
      warn "Master key created: secrets/master-key/master.key. COPY IT OFF THIS MACHINE now:"
      warn "without it, this installation's backups cannot be restored."
    else
      rm -f .env
      err "Could not create secrets/master-key/master.key (it needs root to give it to uid 10001)."
      err "Nothing was configured. Run setup.sh with sudo, or choose reduced protection explicitly:"
      err "  ./setup.sh --key-in-volume ${HOST_ARG}   (the key then lives in the data volume)"
      exit 1
    fi
  fi
fi

# 3) Build and start
say "Building and starting the containers…"
$COMPOSE up -d --build

# 4) Wait for the gateway
say "Waiting for the gateway…"
for _ in $(seq 1 60); do
  if docker exec "$($COMPOSE ps -q app)" python -c \
      "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/api/state')" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

# 5) Setup token (if no account exists yet)
say ""
say "── Done ──"
URL=$(grep -E '^WEBTERM_PUBLIC_URL=' .env | cut -d= -f2-)
# The generated setup token is NO LONGER printed to the app log — `docker compose logs app` was
# readable by anyone (log collectors, non-admin operators) before first setup, so whoever read it
# could create the admin account. The gateway now writes a generated token to an owner-only (0600)
# file at /data/setup-token inside the container; we read it from there. `exec -T app cat` works
# for both bind-mount and named-volume data dirs.
TOKEN=$($COMPOSE exec -T app cat /data/setup-token 2>/dev/null || true)
if [ -n "$TOKEN" ]; then
  say "Open:  $URL"
  say "Setup token (for the first account):"
  printf '\n      \033[1;32m%s\033[0m\n\n' "$TOKEN"
  # `make` e opţional (README-l listează ca atare) şi lipseşte pe orice Debian/Ubuntu minimal,
  # deci nu poate fi SINGURA cale de recuperare a tokenului oferită la final.
  if command -v make >/dev/null 2>&1; then
    say "You can get it again any time with:  make token"
  else
    say "You can get it again any time with:"
    say "  $COMPOSE exec -T app cat /data/setup-token"
  fi
else
  # A missing token file does NOT prove an account exists: the file is deleted once setup closes,
  # but it is also absent if the container was just recreated. This used to claim "an account seems
  # to exist already — just log in", which sent people looking for a password that was never set.
  say "Open:  $URL"
  say "No setup token found (already set up? container recreated?). Get it with:"
  say "  $COMPOSE exec -T app cat /data/setup-token"
fi
command -v make >/dev/null 2>&1 && say "Useful commands:  make help" || true
