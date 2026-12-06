#!/usr/bin/env bash
# Crash-consistent backup of WebTerm data (SQLite + transcripts + key files).
# The SQLite copy is taken with the online backup API (checkpoints the WAL into
# a single self-contained file) so it is restorable even while the app is live —
# tarring the raw webterm.db + -wal + -shm at different instants was torn.
#
# Key files (3.8, encryption at rest): a pre-3.8 ("legacy") volume is archived with its vault key
# `data/secret`, as before. A PROTECTED volume (`data/keys.wtk`) is archived with keys.wtk, which
# is useless without the master key, and NEVER with the master key itself: the key file
# (secrets/master-key/master.key in the install directory, or /data/master.key with
# WEBTERM_KEY_IN_VOLUME=1) is not in the archive. Keep a copy of it apart (recovery kit,
# docs/INSTALL.md): restore.sh refuses a protected archive unless the configured key opens it.
#
#   WEBTERM_VOLUME              Docker volume name  (default webterm_webterm-data)
#   WEBTERM_BACKUP_DIR          where archives go   (default /var/backups/webterm)
#   WEBTERM_BACKUP_KEEP         how many to keep    (default 14)
#   WEBTERM_TOOL_IMAGE          image with python3  (default python:3.12-alpine)
#   WEBTERM_BACKUP_PASSPHRASE   if set, encrypt the archive (openssl AES-256) — RECOMMENDED:
#                               a legacy archive contains the vault key (data/secret), which
#                               decrypts every stored SSH credential; a protected one still
#                               holds the database (metadata) and the fleet signing key. An
#                               unencrypted copy that leaves the host (rsync/cloud) exposes them.
#   Off-host copy (encrypted archive only; each destination is independent, use any/all):
#     WEBTERM_BACKUP_RSYNC=user@host:/path/   rsync-over-SSH (key auth); + _RSYNC_KEEP_DAYS=N
#     WEBTERM_BACKUP_FTPS=ftp://host/path/    FTP over TLS (curl --ssl-reqd); + _FTPS_USER/_FTPS_PASSWORD
#     WEBTERM_BACKUP_REMOTE=remote:path       any rclone backend (S3, B2, GDrive…); + _REMOTE_KEEP_DAYS=N
#
# Backup sets (3.9.x, docs/design/ENCRYPTION-AT-REST.md §12.10.2; protected volumes only):
#   WEBTERM_BACKUP_LAYOUT=single|set   `set` = an incremental backup set: sealed recordings are stored
#                                      once and shared by every nightly index (default: single)
#   WEBTERM_BACKUP_STATE_DIR           the set's evidence and verify report (default
#                                      /var/lib/webterm/backup-state; outside the backup directory)
#   WEBTERM_BACKUP_DEEP_DAYS           the whole-set restore test runs when the last successful one is
#                                      older than this (default 7)
#   ./backup.sh --verify-set           the whole-set restore test now (read-only; its own timer runs it)
#   ./backup.sh --set-gc [--accept-loss SEQ]…   space recovery without a backup; --accept-loss
#                                      acknowledges a lost index (see docs/INSTALL.md)
#   ./backup.sh --retire-set SET_ID [--force-opens] [--force-recent]   delete one old set
set -euo pipefail

OP=backup SET_ARG="" ACCEPT=() FORCE=() IF_DUE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --verify-set) OP=verify-set; shift ;;
    --if-due) IF_DUE=1; shift ;;
    --set-gc) OP=set-gc; shift ;;
    --retire-set) OP=retire-set; SET_ARG="${2:-}"; shift 2 || { echo "--retire-set takes a set id" >&2; exit 2; } ;;
    --accept-loss) case "${2:-}" in ''|*[!0-9]*) echo "--accept-loss takes a seq number" >&2; exit 2 ;; esac
                   ACCEPT+=(--accept-loss "$2"); shift 2 ;;
    --force-opens|--force-recent) FORCE+=("$1"); shift ;;
    -h|--help) sed -n '2,40p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown argument: $1 (see --help)" >&2; exit 2 ;;
  esac
done
if [ "$OP" = retire-set ] && ! printf '%s' "$SET_ARG" | grep -qx '[0-9a-f]\{32\}'; then
  echo "--retire-set takes the set id (32 lowercase hex digits)" >&2; exit 2
fi
if [ "${#ACCEPT[@]}" -gt 0 ] && [ "$OP" != set-gc ]; then
  echo "--accept-loss goes with --set-gc" >&2; exit 2
fi
if [ "$IF_DUE" = 1 ] && [ "$OP" != verify-set ]; then
  echo "--if-due goes with --verify-set" >&2; exit 2
fi
if [ "${#FORCE[@]}" -gt 0 ] && [ "$OP" != retire-set ]; then
  echo "${FORCE[0]} goes with --retire-set" >&2; exit 2
fi
# H1 (review faza 5): timerul restore test-ului e instalat pe ORICE instalare; fără modul set sau fără
# vreun set pe disc iese aici — înaintea oricărui container, lacăt, chown sau înregistrare host health
# H2 (review faza 5): $OUT rămâne al root-ului; scriitorul (uid-ul gateway-ului) primește doar
# $OUT/sets (rădăcina seturilor). Starea: $STATE_DIR al root-ului (last-ok, no-progress), cu copilul
# $STATE_DIR/set al uid-ului gateway-ului (evidence.json, verify.json). Root nu scrie, nu face chown /
# chmod și nu deschide după cale nimic în interiorul unui arbore al uid-ului gateway-ului.
STATE_DIR="${WEBTERM_BACKUP_STATE_DIR:-/var/lib/webterm/backup-state}"
DEEP_DAYS="${WEBTERM_BACKUP_DEEP_DAYS:-7}"
case "$DEEP_DAYS" in ''|*[!0-9]*) echo "✗ WEBTERM_BACKUP_DEEP_DAYS must be a whole number of days" >&2; exit 2 ;; esac
verify_due() {   # 0 when the last passing whole-set test is older than DEEP_DAYS (or unknown); root's file
  local f="$STATE_DIR/last-ok" last
  { [ -f "$f" ] && [ ! -L "$f" ]; } || return 0
  last=$(head -c 32 -- "$f" | tr -cd '0-9')
  [ -n "$last" ] || return 0
  [ $(( $(date +%s) - last )) -ge $((DEEP_DAYS * 86400)) ]
}
OUT="${WEBTERM_BACKUP_DIR:-/var/backups/webterm}"
if [ "$OP" = verify-set ] && [ "$IF_DUE" = 1 ] && [ "${WEBTERM_BACKUP_LAYOUT:-single}" != set ]; then
  echo "verify-set: WEBTERM_BACKUP_LAYOUT is not 'set' — nothing to do"; exit 0
fi

# 3.6.8: the outcome also lands in Settings → System health (a status file in the data volume,
# written by host-health.sh --record). A nightly backup that failed only in journald was invisible
# until the day it was needed. Best effort: never changes this script's exit code; no secrets in it.
BK_SELF_DIR=$(cd "$(dirname "$0")" && pwd -P)
BK_REASON="" BK_ARCHIVE="" BK_ENCRYPTED=false BK_OFFHOST=none BK_TMP="" BK_LAYOUT=single BK_WARN="" BK_NOTE=""
# H1: doar rularea de backup scrie înregistrarea `backup`; restore test-ul setului are `backup-verify`
# (scris de verify_set; aici doar refuzurile lui de dinainte); --set-gc / --retire-set nu scriu nimic
BK_RECORDED=0
# L-g: modul cerut (WEBTERM_BACKUP_LAYOUT), separat de cel al rulării: un fallback la single nu ascunde
# restore test-ul setului care există
BK_CONF_LAYOUT="single"; [ "${WEBTERM_BACKUP_LAYOUT:-single}" = set ] && BK_CONF_LAYOUT="set"
PASSDIR="" PASS_ARGS=()
# L-d (verificarea fazei 5): fișierul parolei stă sub /run/webterm-backup (tmpfs: nu ajunge pe disc),
# director al root-ului, 0700, creat dacă lipsește, refuzat dacă e symlink sau al altcuiva; intrările
# p.<pid>.* ale unor rulări moarte (kill -9) sunt șterse la pornire
RUN_DIR="${WEBTERM_BACKUP_RUN_DIR:-/run/webterm-backup}"
pass_dir() {   # pass_dir → PASSDIR: a fresh private directory under RUN_DIR (1 when RUN_DIR is unsafe)
  local d pid
  if [ ! -e "$RUN_DIR" ] && [ ! -L "$RUN_DIR" ]; then mkdir -m 700 -- "$RUN_DIR" || return 1; fi
  { [ -d "$RUN_DIR" ] && [ ! -L "$RUN_DIR" ] && [ -O "$RUN_DIR" ]; } || return 1
  chmod 700 -- "$RUN_DIR" || return 1
  for d in "$RUN_DIR"/p.*; do
    [ -e "$d" ] || [ -L "$d" ] || continue
    pid=${d##*/p.}; pid=${pid%%.*}
    case "$pid" in ''|*[!0-9]*) continue ;; esac
    kill -0 "$pid" 2>/dev/null || rm -rf -- "$d"
  done
  PASSDIR=$(mktemp -d "$RUN_DIR/p.$$.XXXXXXXX")
}
# shellcheck disable=SC2329  # invoked through the EXIT trap
_bk_status() {
  local rc=$? st=ok msg
  [ -z "${BK_TMP:-}" ] || rm -f "$BK_TMP"      # o arhivă neverificată nu rămâne niciodată
  [ -z "${PASSDIR:-}" ] || rm -rf -- "$PASSDIR"
  [ -z "${VPRIV:-}" ] || rm -rf -- "$VPRIV"
  [ -z "${HELPER_PFX:-}" ] || helpers_rm "$$"
  [ -x "$BK_SELF_DIR/host-health.sh" ] || return 0
  if [ "$OP" != backup ]; then
    if [ "$OP" = verify-set ] && [ "$rc" != 0 ] && [ "$BK_RECORDED" = 0 ]; then
      "$BK_SELF_DIR/host-health.sh" --record backup-verify error \
        "${BK_REASON:-the whole-set restore test failed (exit code $rc)}" >/dev/null 2>&1 || true
    fi
    return 0
  fi
  if [ "$rc" != 0 ]; then
    st=error; msg="${BK_REASON:-the backup failed (exit code $rc)}"
  else
    msg="archive ${BK_ARCHIVE:-?}"
    [ "$BK_ENCRYPTED" = true ] || msg="$msg (NOT encrypted)"
    msg="$msg, off-host $BK_OFFHOST"
    [ "$BK_OFFHOST" = failed ] && st=warn
    # set: un index publicat cu retenția oprită (îndoială) sau o rulare fără progres = avertisment
    if [ -n "$BK_WARN" ]; then st=warn; msg="$msg; $BK_WARN"; fi
    [ -z "$BK_NOTE" ] || msg="$msg; $BK_NOTE"
  fi
  "$BK_SELF_DIR/host-health.sh" --record backup "$st" "$msg" \
    "{\"archive\":\"${BK_ARCHIVE}\",\"encrypted\":$BK_ENCRYPTED,\"offhost\":\"$BK_OFFHOST\",\"layout\":\"$BK_LAYOUT\",\"configured_layout\":\"$BK_CONF_LAYOUT\"}" \
    >/dev/null 2>&1 || true
}
trap _bk_status EXIT
bk_refuse() {   # bk_refuse REASON MESSAGE…
  BK_REASON="$1"; shift
  printf '%s\n' "$@" >&2
  exit 1
}

# H1 (audit 2026-12-05): în modul set, $OUT și $STATE_DIR sunt verificate ÎNAINTEA oricărei operații
# a root-ului pe ele (mkdir, chmod, montare în docker, citirea last-ok de către timer). Înainte,
# `mkdir -p` / `chmod 700` rulau primii, iar refuzul venea după ce arborele fusese deja atins.
# Fiecare componentă a căii e inspectată cu lstat (stat fără -L): un symlink oriunde în cale e refuzat,
# nu urmat; un strămoș e al root-ului (sau al nostru) și nu e scriibil de grup/alții decât dacă e
# sticky (L-c); directorul final e al nostru și nu e scriibil de grup/alții. Așa nimeni în afară de
# root (în particular uid-ul gateway-ului, presupus compromis) nu poate schimba calea după verificare.
TD_WHY=""
trusted_dir() {   # trusted_dir PATH inspect|create: 0 safe, 2 absent (inspect only), 1 unsafe (TD_WHY)
  local path="$1" cur="" part info uid mode i last
  TD_WHY=""
  local -a parts=() raw
  case "$path" in
    /*) ;;
    *) TD_WHY="not an absolute path"; return 1 ;;
  esac
  case "$path/" in
    *$'\n'*|*/./*|*/../*) TD_WHY="the path contains '.', '..' or a newline"; return 1 ;;
  esac
  IFS=/ read -r -a raw <<<"$path"
  for part in "${raw[@]}"; do [ -z "$part" ] || parts+=("$part"); done
  [ "${#parts[@]}" -gt 0 ] || { TD_WHY="the path is /"; return 1; }
  last=$(( ${#parts[@]} - 1 ))
  for i in "${!parts[@]}"; do
    cur="$cur/${parts[i]}"
    if ! info=$(stat -c '%u %f' -- "$cur" 2>/dev/null); then
      if [ -e "$cur" ] || [ -L "$cur" ]; then TD_WHY="$cur cannot be inspected"; return 1; fi
      [ "$2" = create ] || return 2
      # părintele tocmai a fost verificat: doar root (sau noi) poate crea numele; reverificat mai jos
      mkdir -m 700 -- "$cur" 2>/dev/null || true
      info=$(stat -c '%u %f' -- "$cur" 2>/dev/null) || { TD_WHY="$cur cannot be created"; return 1; }
    fi
    uid=${info% *} mode=$((16#${info#* }))
    if [ $((mode & 8#170000)) != $((8#040000)) ]; then
      TD_WHY="$cur is a symlink or not a directory (give the real path)"; return 1
    fi
    if [ "$i" = "$last" ]; then
      if [ "$uid" != "$EUID" ] || [ $((mode & 8#022)) != 0 ]; then
        TD_WHY="$cur must be owned by uid $EUID and not writable by group/others"; return 1
      fi
    elif { [ "$uid" != 0 ] && [ "$uid" != "$EUID" ]; } \
         || { [ $((mode & 8#022)) != 0 ] && [ $((mode & 8#1000)) = 0 ]; }; then
      TD_WHY="the ancestor $cur is not root's, or is writable by group/others without the sticky bit"; return 1
    fi
  done
}
# Handoff 1 (audit 2026-12-05): `compgen -G "$OUT/sets/set-*"` trata calea configurată ca tipar:
# sub `backup[1]` nu găsea setul (fals „niciun set") sau găsea setul lui `backup1`. Numele se caută
# cu find într-un director dat literal; find nu urmează un symlink dat ca punct de pornire.
has_set() {   # has_set DIR: DIR holds at least one set-* entry
  [ -n "$(find "$1" -mindepth 1 -maxdepth 1 -name 'set-*' -print -quit 2>/dev/null)" ]
}
SET_PATHS=0
if [ "$OP" != backup ] || [ "${WEBTERM_BACKUP_LAYOUT:-single}" = set ]; then
  SET_PATHS=1
  # M3 (review faza 5): starea nu stă în directorul de backup și nici invers (o copie a lui ar purta
  # dovezile host health cu ea; un restore le-ar suprascrie). trusted_dir refuză orice symlink din
  # cale, deci comparația pe text (fără `//` și `/` final) e și cea pe căile reale.
  rc=0; trusted_dir "$OUT" inspect || rc=$?
  [ "$rc" != 1 ] || bk_refuse "the backup directory is not safe: $TD_WHY" \
    "REFUSING: WEBTERM_BACKUP_DIR ($OUT): $TD_WHY — nothing was written."
  OUT_EXISTS=$([ "$rc" = 0 ] && echo 1 || echo 0)
  rc=0; trusted_dir "$STATE_DIR" inspect || rc=$?
  [ "$rc" != 1 ] || bk_refuse "the state directory is not safe: $TD_WHY" \
    "REFUSING: WEBTERM_BACKUP_STATE_DIR ($STATE_DIR): $TD_WHY — nothing was written."
  STATE_EXISTS=$([ "$rc" = 0 ] && echo 1 || echo 0)
  ro=$(printf '%s' "$OUT" | tr -s /) rs=$(printf '%s' "$STATE_DIR" | tr -s /)
  ro=${ro%/} rs=${rs%/}
  case "$rs/" in "$ro/"*) bk_refuse "the state directory is inside the backup directory" \
    "REFUSING: WEBTERM_BACKUP_STATE_DIR ($rs) is the backup directory or inside it — keep it apart — nothing was written." ;; esac
  case "$ro/" in "$rs/"*) bk_refuse "the backup directory is inside the state directory" \
    "REFUSING: WEBTERM_BACKUP_DIR ($ro) is inside WEBTERM_BACKUP_STATE_DIR ($rs) — keep them apart — nothing was written." ;; esac
fi
# H1 (review faza 5): timerul iese aici fără set pe disc sau când nu e scadent — înaintea oricărui
# container, lacăt sau înregistrare; last-ok se deschide doar după ce $STATE_DIR a trecut verificarea
if [ "$OP" = verify-set ] && [ "$IF_DUE" = 1 ]; then
  if [ "$OUT_EXISTS" = 1 ] && [ -L "$OUT/sets" ]; then
    bk_refuse "the set root is a symlink" "REFUSING: $OUT/sets is a symlink — nothing was read."
  fi
  if [ "$OUT_EXISTS" = 0 ] || ! has_set "$OUT/sets"; then
    echo "verify-set: no backup set exists yet — nothing to do"; exit 0
  fi
  if [ "$STATE_EXISTS" = 1 ] && ! verify_due; then
    echo "verify-set: not due (the last passing test is under $DEEP_DAYS days old)"; exit 0
  fi
fi

# R-H1 (recheck PR4): un singur ciclu de viaţă pe instalare — deploy, rollback, upgrade, backup şi
# restore iau acelaşi lacăt (flock pe .deploy.lock din directorul instalării) pe toată rularea; o a
# doua rulare simultană e refuzată, nu pusă la coadă. Copiii îl moştenesc (upgrade.sh → backup.sh /
# deploy.sh, deploy.sh → exec rollback.sh): un fd 9 deja deschis pe ACELAŞI fişier e lacătul
# părintelui (aceeaşi descriere de fişier, deci flock reuşeşte); altfel se deschide şi se ia acum.
lifecycle_lock() {   # lifecycle_lock INSTALL_DIR → returns holding the lock; exits 1 when it is taken
  local f="$1/.deploy.lock" have want
  command -v flock >/dev/null 2>&1 || {
    echo "✗ flock (util-linux) is missing — refusing to run without the lifecycle lock." >&2; exit 1; }
  if [ -e "/proc/$$/fd/9" ] && [ -f "$f" ]; then
    have=$(stat -L -c '%d:%i' "/proc/$$/fd/9" 2>/dev/null || true)
    want=$(stat -c '%d:%i' "$f" 2>/dev/null || true)
    if [ -n "$have" ] && [ "$have" = "$want" ] && flock -n 9; then return 0; fi
  fi
  ( umask 077; : >>"$f" ) 2>/dev/null || {
    echo "✗ cannot create the lifecycle lock $f — refusing." >&2; exit 1; }
  exec 9>>"$f"
  if [ "$OP" = verify-set ] && ! flock -n 9; then
    # H1: noaptea (sau un upgrade) ține lacătul → restore test-ul e amânat, nu eșuat; nimic înregistrat
    BK_RECORDED=1
    echo "verify-set: another backup / restore / upgrade of this installation is running — skipped (busy)"
    exit "$([ "$IF_DUE" = 1 ] && echo 0 || echo 1)"
  fi
  flock -n 9 || {
    echo "✗ another deploy / rollback / upgrade / backup / restore of this installation is running" >&2
    echo "  (it holds $f) — refusing. Wait for it to finish, then run this again." >&2
    exit 1; }
}
lifecycle_lock "$(cd "$BK_SELF_DIR/.." && pwd -P)"

VOLUME="${WEBTERM_VOLUME:-webterm_webterm-data}"
# L2 (review faza 5): fiecare container ajutător are --init și un nume cu volumul și PID-ul acestui
# script: la ieșire (și la INT/TERM) le scoatem pe ale noastre; la pornire, sub lacătul de lifecycle,
# orice ajutor rămas pentru volumul ăsta e al unei rulări ucise (kill -9) — scos, ca lacătul setului
# să nu rămână ținut de un scriitor orfan
HELPER_PFX="webterm-bk-$(printf '%s' "$VOLUME" | tr -c 'a-zA-Z0-9_.-' '_')"
helper_name() { printf '%s-%s-%s' "$HELPER_PFX" "$$" "$RANDOM$RANDOM"; }
# L-a (verificarea fazei 5): numele e doar pentru oameni; găsirea ajutoarelor merge după etichete EXACTE
# (volumul și PID-ul) — un filtru `name=^X` prindea și ajutoarele volumului X-altul, iar `.` era wildcard.
# Etichetele nu sunt `traefik.*`, iar ajutoarele rulează cu --network none.
HL=(--label "webterm.bk.volume=$VOLUME" --label "webterm.bk.pid=$$")
helpers_rm() {   # helpers_rm [PID]: force-remove this volume's helper containers (of PID only, when given)
  local ids f=(--filter "label=webterm.bk.volume=$VOLUME")
  [ -z "${1:-}" ] || f+=(--filter "label=webterm.bk.pid=$1")
  ids=$(docker ps -aq "${f[@]}" 2>/dev/null) || return 0
  [ -z "$ids" ] || printf '%s\n' "$ids" | xargs docker rm -f >/dev/null 2>&1 || true
}
helpers_rm
trap 'exit 143' TERM
trap 'exit 130' INT
KEEP="${WEBTERM_BACKUP_KEEP:-14}"
# Întreg zecimal fără semn, cel mult 18 cifre (încape în aritmetica pe 64 de biţi a bash-ului)
is_uint() { case "$1" in ''|*[!0-9]*) return 1 ;; esac; [ "${#1}" -le 18 ]; }
# R-M1: KEEP e un NUMĂR DE ARHIVE; o valoare nenumerică sau 0 făcea `tail -n +1` → rotaţia
# ştergea toate arhivele, inclusiv pe cea nouă. Refuz înainte de a scrie ceva.
if ! is_uint "$KEEP" || [ "$KEEP" -lt 1 ]; then
  echo "✗ WEBTERM_BACKUP_KEEP must be a whole number of archives, at least 1 (got '$KEEP') — nothing was written." >&2
  exit 2
fi
KEEP=$((10#$KEEP))   # „014" rămâne 14, nu octal
# `WEBTERM_IMAGE` numea şi imaginea asta, dar în restul proiectului (.env, compose,
# deploy.sh, upgrade.sh) el înseamnă IMAGINEA GATEWAY-ULUI. Iar `upgrade.sh` sursează
# `.env` înainte să cheme backupul — deci containerul de backup primea imaginea aplicaţiei
# în loc de `python:3.12-alpine`, fără ca nimeni s-o fi cerut. Un nume de variabilă cu două
# înţelesuri în acelaşi proiect e un bug care aşteaptă contextul potrivit; îi dăm un nume
# propriu. Vezi acelaşi tipar în `restore.sh`, unde greşeala costa mai scump.
# Pinuit pe digest: imaginea asta rulează ca root peste volumul de date, cu cheia seifului
# montată — adică e cel mai puternic container din tot sistemul, şi era singurul care
# accepta orice împingea cineva pe tag-ul `python:3.12-alpine`.
IMAGE="${WEBTERM_TOOL_IMAGE:-python:3.12-alpine@sha256:6d43704baacd1bfbe7c295d7f13079d5d8104ed33568873133f8fc69980419df}"
if [ -z "${WEBTERM_TOOL_IMAGE:-}" ] && [ -n "${WEBTERM_IMAGE:-}" ]; then
  echo "note: WEBTERM_IMAGE is the gateway image and is IGNORED here;" \
       "use WEBTERM_TOOL_IMAGE to change the python image ($IMAGE)." >&2
fi
STAMP="$(date +%Y%m%d-%H%M%S)"

if [ "$SET_PATHS" = 1 ]; then
  # H1 (audit 2026-12-05): creat componentă cu componentă, fiecare reverificată (vezi trusted_dir)
  trusted_dir "$OUT" create || bk_refuse "the backup directory is not safe: $TD_WHY" \
    "REFUSING: WEBTERM_BACKUP_DIR ($OUT): $TD_WHY — nothing was written."
  chmod 700 -- "$OUT"
else
  mkdir -p "$OUT"
  chmod 700 "$OUT" 2>/dev/null || true      # arhivele conțin cheia seifului: dir privat
fi

# One container: online-consistent DB copy + selective tar. /data is rw because
# SQLite may touch -shm to coordinate the WAL read; webterm.db itself is only read.
# `--entrypoint python3`: imaginea aplicaţiei are un entrypoint care face `exec gosu webterm`,
# adică COBOARĂ privilegiile. Rulat aşa, containerul de backup nu poate scrie în $OUT (root, 700)
# şi backupul cade cu PermissionError. Rămâne aici şi după redenumirea variabilei de mai sus:
# cine chiar vrea să folosească imaginea aplicaţiei ca unealtă trebuie să obţină acelaşi
# rezultat, nu o eroare de permisiuni la 03:30 dimineaţa.
# Volumul TREBUIE să existe deja. Docker creează tăcut un volum inexistent, iar de acolo
# totul „reuşeşte": `sqlite3.connect` face un webterm.db gol, `integrity_check` pe el
# întoarce `ok`, arhiva iese cu exit 0 — şi restaurarea ei raportează succes în timp ce
# şterge tot, inclusiv cheia care decriptează credenţialele. Un nume greşit de volum (typo,
# sau o instalare făcută cu `--dir`) e de ajuns. Procedura de verificare din RUNBOOK (timer
# activ, exit 0, arhive care cresc) nu poate distinge cazul ăsta.
# Imaginea-unealtă trebuie să fie DISPONIBILĂ. `docker run` o trage la fiecare rulare, iar dacă
# registry-ul e inaccesibil (host air-gapped, DNS căzut, Docker Hub jos, rate-limit) ieşea
# eroarea crudă a Docker-ului şi exit 125 — fără nicio menţiune a produsului, fără sugestie, şi
# în cazul timer-ului nocturn fără ca cineva să afle. Un backup care nu se face tăcut e mai rău
# decât unul care nu există: crezi că-l ai.
docker image inspect "$IMAGE" >/dev/null 2>&1 || docker pull -q "$IMAGE" >/dev/null 2>&1 || {
  BK_REASON="the helper image is not available (no registry access?)"
  echo "REFUSING: cannot get the helper image '$IMAGE' (no registry access?)." >&2
  echo "         It is only used to run python3 against the data volume. Either pre-pull it" >&2
  echo "         once while you have network:   docker pull $IMAGE" >&2
  echo "         or point WEBTERM_TOOL_IMAGE at an image you already have that has python3." >&2
  exit 1
}

docker volume inspect "$VOLUME" >/dev/null 2>&1 || {
  BK_REASON="the data volume $VOLUME does not exist"
  echo "REFUSING: volume '$VOLUME' does not exist — refusing to write an empty backup." >&2
  echo "         Check WEBTERM_VOLUME (see /etc/default/webterm-backup); 'docker volume ls' lists them." >&2
  exit 1
}

data_mount="$VOLUME:/data"
if [ "$OP" != backup ]; then data_mount="$data_mount:ro"; fi
BK_REASON="the snapshot of the data volume failed"
BK_RUN=$(docker run --rm -i --init --name "$(helper_name)" "${HL[@]}" --entrypoint python3 \
  -v "$data_mount" -v "$OUT":/out -e STAMP="$STAMP" -e CLASSIFY_ONLY="$([ "$OP" = backup ] || echo 1)" \
  "$IMAGE" - <<'PY'
import sqlite3, stat, sys, tarfile, os
stamp = os.environ["STAMP"]
# H1 (review faza 5): comenzile de set doar clasifică volumul — pe un volum legacy nu se scrie nimic
classify = os.environ.get("CLASSIFY_ONLY") == "1"
# WT_DATA/WT_OUT: doar pentru testul hermetic (tests/host_backup_script_test.py); în container
# rămân /data şi /out — nimeni altcineva nu dă -e aici
D, O = os.environ.get("WT_DATA", "/data"), os.environ.get("WT_OUT", "/out")


def regular(name):
    try:
        st = os.lstat(os.path.join(D, name))
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(st.st_mode):
        sys.exit("REFUSING: /data/%s is not a regular file" % name)
    return True


def present(name):
    return os.path.lexists(os.path.join(D, name))


# ...şi conţinutul trebuie să fie al unei instalări reale: fără DB nu există nimic de salvat.
if not regular("webterm.db"):
    sys.exit("REFUSING: /data/webterm.db missing — this volume is not a WebTerm data volume")
# 3.8 (INV-14, docs/design/INVARIANTS.md): un volum PROTEJAT are keys.wtk (cheile învelite sub
# cheia master, inutil fără ea) şi NU mai are `secret`. Arhiva lui ia keys.wtk şi niciodată
# cheia master (master.key, în volum doar la WEBTERM_KEY_IN_VOLUME=1) — cheia stă separat de date,
# altfel protecţia n-ar exista pentru cine are arhiva. Stările intermediare ale protocolului de chei
# (migrare în curs, temporare) nu se arhivează: gateway-ul le termină la pornire.
if regular("keys.wtk"):
    for n in ("migrating.wtm", "migrating.wtm.tmp", "keys.wtk.tmp", "master.key.tmp"):
        if present(n):
            sys.exit("REFUSING: /data/%s — a key operation is unfinished; start the gateway once "
                     "(it completes it), then back up again" % n)
    if present("secret"):
        sys.exit("REFUSING: /data/secret next to keys.wtk — the volume mixes old and new key files "
                 "(docs/INSTALL.md, Encryption at rest: `ambiguous`)")
    # H3 (recenzia PR4): arhiva unui volum protejat NU se face aici cu tar. O scrie gateway-ul
    # (python3 -m app.hostops backup, în imaginea app-ului): inventar prin fd-uri, filtre
    # inode/nlink, perechea de semnare verificată, WTS1 portabil sub WTBK2. Aici doar clasificăm.
    print("kind: %s" % ("reduced" if present("master.key") else "protected"))
    sys.exit(0)
else:
    # fără keys.wtk: 3.7, exact ca înainte. Dar urme ale formatului nou fără manifest = volum
    # inconsistent (acelaşi refuz ca backup.volume_kind în gateway), nu „legacy".
    for n in ("migrating.wtm", "migrating.wtm.tmp", "keys.wtk.tmp", "master.key", "master.key.tmp",
              "erasures.wtj"):
        if present(n):
            sys.exit("REFUSING: /data/%s without keys.wtk — an inconsistent volume; start the "
                     "gateway once and read its log" % n)
    # Fără `secret`, arhiva nu poate decripta nimic la restaurare — e o pierdere totală care
    # arată ca un backup.
    if not regular("secret"):
        sys.exit("REFUSING: /data/secret missing — this volume is not a WebTerm data volume")
    kind = "legacy"
    names = ("secret", "agent-signing.key", "agent-signing.pub", "transcripts")
    if classify:
        print("kind: legacy")
        sys.exit(0)
tmp = "/tmp/webterm-%s.db" % stamp
# sqlite3.connect() nu expune SQLITE_OPEN_NOFOLLOW. Folosim aceeaşi bibliotecă şi API-ul
# de backup online, cu protecţia la deschidere aplicată de SQLite inclusiv bazei în mod WAL.
import ctypes
import time
import _sqlite3
lib = ctypes.CDLL(_sqlite3.__file__)
handle = ctypes.c_void_p
def bind(name, result, *args):
    fn = getattr(lib, name)
    fn.restype, fn.argtypes = result, args
    return fn
cstr, cint = ctypes.c_char_p, ctypes.c_int
db_open = bind("sqlite3_open_v2", cint, cstr, ctypes.POINTER(handle), cint, cstr)
db_close = bind("sqlite3_close", cint, handle)
begin = bind("sqlite3_backup_init", handle, handle, cstr, handle, cstr)
step = bind("sqlite3_backup_step", cint, handle, cint)
finish = bind("sqlite3_backup_finish", cint, handle)
if sqlite3.sqlite_version_info < (3, 31, 0):
    sys.exit("REFUSING: SQLite lacks SQLITE_OPEN_NOFOLLOW")
src, dst = handle(), handle()
try:
    if db_open(os.fsencode(os.path.join(D, "webterm.db")), ctypes.byref(src), 0x01000001, None):
        sys.exit("REFUSING: could not open the source database read-only without following links")
    if db_open(os.fsencode(tmp), ctypes.byref(dst), 0x01000006, None):
        sys.exit("REFUSING: could not create the snapshot database")
    backup = begin(dst, b"main", src, b"main")
    if not backup:
        sys.exit("REFUSING: could not start the SQLite snapshot")
    bind("sqlite3_busy_timeout", cint, handle, cint)(src, 5000)
    try:
        rc = step(backup, -1)
        # Un scriitor poate ţine baza ocupată şi după busy_timeout; păstrăm snapshotul în curs.
        while rc in (5, 6):  # SQLITE_BUSY, SQLITE_LOCKED
            time.sleep(0.25)
            rc = step(backup, -1)
    finally:
        end_rc = finish(backup)
    if rc != 101 or end_rc:
        sys.exit("REFUSING: SQLite could not finish the snapshot")
finally:
    db_close(dst)
    db_close(src)
out = os.path.join(O, "webterm-%s.tar.gz" % stamp)
with tarfile.open(out, "w:gz") as t:
    t.add(tmp, arcname="webterm.db")            # the consistent copy
    # `agent-signing.key/.pub`: fără ele, un restore reface datele dar flota devine
    # NE-actualizabilă — agenţii au pubkey-ul vechi încorporat şi refuză (corect) update-uri
    # semnate cu o cheie nouă. Backupul din UI le includea deja (backup.py); timer-ul systemd,
    # nu. Adică exact copia pe care te bazezi la dezastru era cea incompletă.
    for name in names:
        p = os.path.join(D, name)
        if os.path.exists(p):
            t.add(p, arcname=name)
os.unlink(tmp)
print("backup:", out)
print("kind:", kind)
PY
)
printf '%s\n' "$BK_RUN" | grep -v '^kind: ' || true
VOLKIND=$(printf '%s\n' "$BK_RUN" | sed -n 's/^kind: //p')

# ── volum protejat (3.8): arhiva o scrie gateway-ul, nu tar-ul din shell (H3) ─────────────────
# `python3 -m app.hostops backup` în imaginea app-ului: inventarul prin fd-uri şi filtrele
# inode/nlink ale backup.py (un hardlink spre cheie nu intră), perechea de semnare verificată,
# WTS1 portabil sub WTBK2 (stratul cu parolă în flux, memorie mărginită oricât de mare e volumul). Cu app-ul pornit rulează ÎN el (`docker exec`,
# sub `.maint.lock` partajat); oprit, într-un container nou care ia `.lock`. Arhiva se scrie într-un
# temporar, se verifică cu codul restore-ului şi abia apoi se publică (rename atomic).
# 3.8 PR6c: cu înregistrările criptate active, `--live` cere snapshot-ul gateway-ului prin socket-ul
# lui de control (`/data/.ctl/backup.sock`; peer-ul trebuie să fie uid-ul serviciului, de aici
# `-u $OWNER`). Dacă socket-ul nu răspunde, backup-ul e REFUZAT (exit ≠ 0, cu motivul), niciodată
# citit direct de pe volumul viu.
find_app() {   # → APP_CID ("" = none); 1 when Docker cannot tell
  local ids id m svc
  APP_CID="${WEBTERM_APP_CONTAINER:-}"
  if [ -n "$APP_CID" ]; then
    m=$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Name}}{{end}}{{end}}' "$APP_CID") || return 1
    [ "$m" = "$VOLUME" ] || { APP_ERR="container $APP_CID mounts '${m:-nothing}' at /data, not '$VOLUME'"; return 1; }
    return 0
  fi
  ids=$(docker ps -a -q --filter "volume=$VOLUME") || { APP_ERR="docker ps failed"; return 1; }
  for id in $ids; do
    m=$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Name}}{{end}}{{end}}' "$id") \
      || { APP_ERR="docker inspect failed"; return 1; }
    [ "$m" = "$VOLUME" ] || continue
    svc=$(docker inspect --format '{{index .Config.Labels "com.docker.compose.service"}}' "$id") \
      || { APP_ERR="docker inspect failed"; return 1; }
    [ "$svc" = app ] || continue
    APP_CID=$id
    return 0
  done
  return 0
}
# Aceeaşi construcţie ca în restore.sh: imaginea exactă a app-ului, ca userul serviciului, fără
# reţea; din cheie doar CĂILE (WEBTERM_MASTER_KEY_FILE / WEBTERM_KEY_IN_VOLUME) şi montarea
# read-only a directorului ei. O cheie dată ca valoare (WEBTERM_MASTER_KEY) nu se copiază.
APP_IMG="" KEY_ARGS=()
app_run_args() {
  local envs kf kv tx want mounts typ name src dst found=""
  APP_IMG=$(docker inspect --format '{{.Image}}' "$APP_CID") || { APP_ERR="cannot inspect $APP_CID"; return 1; }
  envs=$(docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$APP_CID") \
    || { APP_ERR="cannot inspect $APP_CID"; return 1; }
  if printf '%s\n' "$envs" | grep -q '^WEBTERM_MASTER_KEY=.'; then
    APP_ERR="the master key is given as a value (WEBTERM_MASTER_KEY) and the app is stopped: start the app (the backup then runs inside it), or use a key file"
    return 1
  fi
  kf=$(printf '%s\n' "$envs" | sed -n 's/^WEBTERM_MASTER_KEY_FILE=//p' | head -n1)
  kv=$(printf '%s\n' "$envs" | sed -n 's/^WEBTERM_KEY_IN_VOLUME=//p' | head -n1)
  KEY_ARGS=(-e "WEBTERM_MASTER_KEY_FILE=$kf" -e "WEBTERM_KEY_IN_VOLUME=$kv")
  # 3.8 PR6c: acelaşi flag de înregistrări criptate ca app-ul, ca backup-ul offline să le includă
  # (fără el, codul refuză un volum care le are, în loc să le piardă în tăcere)
  tx=$(printf '%s\n' "$envs" | sed -n 's/^WEBTERM_TX_RECORDINGS=//p' | head -n1)
  KEY_ARGS+=(-e "WEBTERM_TX_RECORDINGS=$tx")
  want="${kf:-/run/secrets/webterm_master_key}"
  if [ -z "$kf" ] && [ "$kv" = 1 ]; then want=""; fi
  [ -n "$want" ] || return 0
  mounts=$(docker inspect --format '{{range .Mounts}}{{.Type}}|{{.Name}}|{{.Source}}|{{.Destination}}{{println}}{{end}}' "$APP_CID") \
    || { APP_ERR="cannot inspect $APP_CID"; return 1; }
  while IFS='|' read -r typ name src dst; do
    if [ -z "$dst" ] || [ "$dst" = /data ]; then continue; fi
    case "$want" in "$dst"|"$dst"/*) ;; *) continue ;; esac
    [ "$typ" = volume ] && src="$name"
    KEY_ARGS+=(-v "$src:$dst:ro")
    found=1
  done <<<"$mounts"
  if [ -z "$found" ] && [ -n "$kf" ]; then
    APP_ERR="the key file $kf is not on a mount of the app container"
    return 1
  fi
  return 0
}
hostops() {   # hostops live|ro|rw ARGS…
  local mode="$1"; shift
  if [ "$mode" = live ]; then
    docker exec -i -u "$OWNER" -e WEBTERM_BACKUP_PASSPHRASE "$APP_CID" python3 -m app.hostops "$@"
    return
  fi
  local ro=""; [ "$mode" = ro ] && ro=":ro"
  docker run --rm -i --init --name "$(helper_name)" "${HL[@]}" --network none --user "$OWNER" --entrypoint python3 \
    -v "$VOLUME:/data$ro" "${KEY_ARGS[@]}" "${PASS_ARGS[@]}" "$APP_IMG" -m app.hostops "$@"
}

# ── seturi de backup (§12.10.2) ─────────────────────────────────────────────────────────────────
# Scriitorul e un container FĂRĂ chei pe imaginea app-ului, ca userul serviciului, fără reţea: rădăcina
# backup-urilor (rw), directorul de stare (în afara ei) şi — cu app-ul pornit — DOAR `DATA/.ctl`
# read-only (socket-ul de control al gateway-ului). Niciodată volumul, niciodată cheia master. Cu
# app-ul oprit: un container ca ruta single-file oprită (volumul, calea cheii, lacătul de boot).
SET_ROOT="$OUT/sets" STATE_W="$STATE_DIR/set"
CAPS=""
caps_probe() {   # caps_probe: `hostops capabilities` of the app image, once per run (CAPS; "" = none)
  local rc=0
  CAPS=$(hostops "$VMODE" capabilities </dev/null 2>&1) || rc=$?
  [ "$rc" = 0 ] || CAPS=""
}
has_cap() { printf '%s\n' "$CAPS" | grep -qx "$1: 1"; }
CTL_ARGS=()
SUBPATH_OK=""
ctl_mount() {   # → CTL_ARGS: only DATA_DIR/.ctl, read-only; 1 when it cannot be mounted alone
  local mp api ca sa extra v
  mp=$(docker volume inspect --format '{{.Mountpoint}}' "$VOLUME" 2>/dev/null) || return 1
  [ -n "$mp" ] && [ -d "$mp/.ctl" ] && [ ! -L "$mp/.ctl" ] || return 1
  # L-b (verificarea fazei 5): cu Docker ≥ 26 (API ≥ 1.45) montăm .ctl ca subcale a volumului — daemonul
  # o rezolvă înăuntrul volumului, deci un nume schimbat între verificare și montare nu iese din el.
  # Altfel bind-ul căii de pe host (reziduul: rămâne verificarea scriitorului, L3). Întrebat o dată.
  if [ -z "$SUBPATH_OK" ]; then
    # L-f: AMBELE capete — un CLI < 26 nu știe `volume-subpath` chiar dacă daemonul e nou
    SUBPATH_OK=1
    api=$(docker version --format '{{.Client.APIVersion}} {{.Server.APIVersion}}' 2>/dev/null) || api=""
    read -r ca sa extra <<<"$api"
    { [ -n "$ca" ] && [ -n "$sa" ] && [ -z "$extra" ]; } || SUBPATH_OK=0
    for v in "$ca" "$sa"; do
      case "$v" in
        1.*) [ "${v#1.}" -ge 45 ] 2>/dev/null || SUBPATH_OK=0 ;;
        [2-9].*) ;;
        *) SUBPATH_OK=0 ;;
      esac
    done
  fi
  if [ "$SUBPATH_OK" = 1 ]; then
    CTL_ARGS=(--mount "type=volume,source=$VOLUME,volume-subpath=.ctl,target=/data/.ctl,readonly")
  else
    CTL_ARGS=(-v "$mp/.ctl:/data/.ctl:ro")
  fi
}
keyless() {   # keyless ro|rw ARGS…: app image, service user, no network, no key, no data volume
  local ro=""; [ "$1" = ro ] && ro=":ro"; shift
  docker run --rm -i --init --name "$(helper_name)" "${HL[@]}" --network none --user "$OWNER" --entrypoint python3 \
    -v "$SET_ROOT:/backup$ro" -v "$STATE_W:/state" "${KL_EXTRA[@]}" "${PASS_ARGS[@]}" \
    "$APP_IMG" -m app.hostops "$@"
}
KL_EXTRA=()
owned_child() {   # owned_child PARENT NAME: a 0700 directory of the gateway uid, directly under a root-only parent
  local p="$1/$2" o
  if [ ! -e "$p" ] && [ ! -L "$p" ]; then
    # părintele e al root-ului, 0700: între mkdir și chown nimeni altcineva nu poate atinge numele
    mkdir -m 700 -- "$p" && chown -- "$OWNER" "$p" || return 1
  fi
  { [ -d "$p" ] && [ ! -L "$p" ]; } || return 1
  o=$(stat -c '%u:%g' -- "$p") && [ "$o" = "$OWNER" ]
}
take_bundle() {   # take_bundle DIR DST: the one bundle the builder left in DIR (gateway uid) → DST (root-only dir)
  local name n o
  name=$(find "$1" -mindepth 1 -maxdepth 1 -name 'bundle-*.wtbk' -printf '%f\n' 2>/dev/null | head -n1)
  [ -n "$name" ] || return 1
  # rename-ul mută intrarea (un symlink ar rămâne symlink, nu ar fi urmat); după el, DST e într-un
  # director al root-ului: verificat ca fișier obișnuit, o singură legătură, al uid-ului gateway-ului
  mv -T -- "$1/$name" "$2" || return 1
  { [ -f "$2" ] && [ ! -L "$2" ]; } || return 1
  read -r n o < <(stat -c '%h %u:%g' -- "$2") || return 1
  [ "$n" = 1 ] && [ "$o" = "$OWNER" ]
}
set_prepare() {   # H2: $OUT and $STATE_DIR stay root's; the gateway uid gets sets/ and set/ only
  # H1 (audit 2026-12-05): ambele căi au trecut deja trusted_dir înainte de orice operație (sus); aici
  # doar se reverifică (aceeași regulă) și se creează starea, componentă cu componentă
  trusted_dir "$OUT" inspect || bk_refuse "the backup directory is not safe: ${TD_WHY:-it is missing}" \
    "REFUSING: WEBTERM_BACKUP_DIR ($OUT): ${TD_WHY:-it is missing} — nothing was written."
  trusted_dir "$STATE_DIR" create || bk_refuse "the state directory is not safe: $TD_WHY" \
    "REFUSING: WEBTERM_BACKUP_STATE_DIR ($STATE_DIR): $TD_WHY — nothing was written."
  chmod 700 -- "$OUT" "$STATE_DIR"
  # L2: directoare .verify-* rămase de la o rulare ucisă (ale root-ului, în $OUT al root-ului; sub
  # lacătul de lifecycle nicio altă rulare nu le folosește)
  find "$OUT" -mindepth 1 -maxdepth 1 -type d -name '.verify-*' -exec rm -rf -- {} + 2>/dev/null || true
  owned_child "$OUT" sets || bk_refuse "the set root is not the gateway uid's" \
    "REFUSING: $SET_ROOT must be a directory (not a symlink) owned by the gateway uid $OWNER — nothing was written."
  owned_child "$STATE_DIR" set || bk_refuse "the set state is not the gateway uid's" \
    "REFUSING: $STATE_W must be a directory (not a symlink) owned by the gateway uid $OWNER — nothing was written."
}
VS_FAILED=0
verify_outcome() {
  local rc=$1 output=$2 outcome
  outcome=$(awk '/^outcome:/ { count++; value=substr($0,10) } END { if (count==1) print value }' <<<"$output")
  case "$rc:$outcome" in
    0:ok|0:ok-quarantine|3:skipped-lock|3:skipped-space|3:refused-policy|3:needs-original-key)
      echo "$outcome" ;;
    *) echo structural ;;
  esac
}

verify_set() {   # the whole-set restore test, newest index first, serially (§12.10.2); read-only
  local list setname idx priv out rc sha outcome res=() seq run bundle line idxs=() why detail
  # L4: niciun set încă (prima noapte) → nimic de testat, niciun avertisment
  if ! has_set "$SET_ROOT"; then
    echo "verify-set: no backup set yet — nothing to test"
    return 0
  fi
  rc=0
  list=$(KL_EXTRA=(); keyless ro set-list --root /backup 2>&1) || rc=$?
  if [ "$rc" != 0 ]; then
    vf_record warn "whole-set restore test skipped: $(printf '%s' "$list" | tail -n1 | cut -c1-120)"
    VS_FAILED=1
    return 1
  fi
  setname=$(printf '%s\n' "$list" | sed -n 's/^set: //p')
  if [ -z "$setname" ] || [ "$setname" = none ]; then
    why=$(printf '%s\n' "$list" | sed -n 's/^none: //p' | tail -n1)
    detail=$(printf '%s\n' "$list" | sed -n 's/^none-detail: //p' | tail -n1 | cut -c1-100)
    case "$why" in
      empty|abandoned)
        # L-a (audit 2026-12-05): doar inițializări abandonate (o primă noapte eșuată; scriitorul le
        # șterge la rularea următoare, iar eșecul lui e în înregistrarea `backup`) = nimic de testat
        echo "verify-set: no backup set yet${detail:+ ($detail: a first set run did not finish)} — nothing to test"
        return 0 ;;
    esac
    # M1 (audit 2026-12-05): un set care nu e abandonat există pe disc, dar niciunul nu se deschide:
    # nu e „nimic de testat", e un test care n-a putut verifica nimic. Eșec înregistrat, propagat la
    # nightly (VS_FAILED); last-ok și verify.json rămân neatinse. Cauza nu se ghicește: se enumeră.
    # O imagine fără linia `none:` ajunge tot aici (fail closed).
    echo "verify-set: a backup set is on disk but none could be opened${detail:+ ($detail)} — possible causes: the passphrase was changed, a set header is damaged, or an entry named set-* is not a set — nothing could be tested" >&2
    vf_record error "whole-set restore test: no backup set on disk could be opened${detail:+ ($detail)}; possible causes: changed passphrase, damaged set header, a stray set-* entry"
    VS_FAILED=1
    return 1
  fi
  # fără expandare de nume: lista vine dintr-un director pe care îl scrie uid-ul gateway-ului
  mapfile -t idxs < <(printf '%s\n' "$list" | sed -n 's/^index //p')
  for idx in "${idxs[@]}"; do
    seq=$(printf '%s' "$idx" | sed -n 's/^idx-0*\([0-9][0-9]*\)-.*/\1/p')
    run=$(printf '%s' "$idx" | sed -n 's/^idx-[0-9]*-\([0-9a-f]*\)\.wtbi$/\1/p')
    # directorul privat e al root-ului (în $OUT, al root-ului); constructorul primește doar w/, al lui
    priv=$(mktemp -d "$OUT/.verify-XXXXXXXX") || { res+=("$seq:$run:skipped-space"); continue; }
    VPRIV="$priv"                   # L2: șters și de trap, dacă rularea moare la mijloc
    owned_child "$priv" w || { res+=("$seq:$run:skipped-space"); rm -rf -- "$priv"; continue; }
    rc=0
    out=$(KL_EXTRA=(-v "$priv/w:/out"); keyless ro set-bundle --root /backup --set "$setname" --index "$idx" --out /out 2>"$priv/bundle.err") || rc=$?
    if [ "$rc" != 0 ]; then
      outcome=$(verify_outcome "$rc" "$(cat "$priv/bundle.err")")
      res+=("$seq:$run:${outcome:-structural}")
      rm -rf -- "$priv"
      continue
    fi
    line=$(printf '%s\n' "$out" | grep '^index ' | tail -n1)
    sha=$(printf '%s' "$line" | awk '{print $6}')
    bundle="$priv/bundle"
    if ! take_bundle "$priv/w" "$bundle"; then
      res+=("$seq:$run:structural"); rm -rf -- "$priv"; continue
    fi
    rc=0
    out=$(hostops "$VMODE" verify --sha256 "$sha" <"$bundle" 2>"$priv/verify.err") || rc=$?
    if [ "$rc" != 0 ]; then out=$(cat "$priv/verify.err"); fi
    outcome=$(verify_outcome "$rc" "$out")
    res+=("$seq:$run:${outcome:-structural}")
    rm -rf -- "$priv"
  done
  rc=0
  out=$(KL_EXTRA=(); keyless rw set-verify-record --state /state "${res[@]}") || rc=$?
  echo "verify-set: ${res[*]}"
  if [ "$rc" = 0 ] && [ "${#res[@]}" -gt 0 ] && [[ "$out" =~ ^verify:\ ok\ known-good\ (none|[0-9]+:[0-9a-f]{32})$ ]]; then
    # momentul ultimei treceri reușite: în starea root-ului (scadența se citește de aici, nu din verify.json)
    date +%s >"$STATE_DIR/last-ok.tmp" && mv -f -- "$STATE_DIR/last-ok.tmp" "$STATE_DIR/last-ok"
    vf_record ok "whole-set restore test passed (${#res[@]} indexes of $setname)" "{\"indexes\":${#res[@]},\"last_ok\":$(date +%s)}"
    return 0
  fi
  vf_record error "whole-set restore test FAILED: ${res[*]}" "{\"indexes\":${#res[@]}}"
  VS_FAILED=1
  return 1
}
vf_record() {   # vf_record ok|warn|error MESSAGE [DATA] — the whole-set restore test's own record (backup-verify)
  BK_RECORDED=1
  [ -x "$BK_SELF_DIR/host-health.sh" ] || return 0
  "$BK_SELF_DIR/host-health.sh" --record backup-verify "$1" "$(printf '%s' "$2" | cut -c1-190)" ${3:+"$3"} \
    >/dev/null 2>&1 || true
}
rotate_singles() {   # N3: backup.sh deletes its own (root-owned) single files once the set holds KEEP indexes
  local n="$1" stay f
  is_uint "$n" || return 0
  stay=$((KEEP > n ? KEEP - n : 0))
  mapfile -d '' -t BK_OLD < <(
    find "$OUT" -maxdepth 1 -type f \( -name 'webterm-*.wtbk' -o -name 'webterm-*.tar.gz.enc' \
         -o -name 'webterm-*.tar.gz' \) -printf '%T@ %p\0' 2>/dev/null \
      | sort -z -rn | tail -z -n +"$((stay + 1))" | cut -z -d' ' -f2- || true)
  for f in "${BK_OLD[@]}"; do rm -f -- "$f"; done
}
set_mode() {   # the set operations; never returns
  local rc out res inst gc
  BK_LAYOUT="set"
  if [ -z "${APP_IMG:-}" ]; then
    APP_IMG=$(docker inspect --format '{{.Image}}' "$APP_CID") || bk_refuse "cannot inspect the app container" \
      "REFUSING: cannot inspect the app container $APP_CID."
  fi
  if [ "$OP" != backup ]; then   # comenzile de set pe o imagine veche: refuz clar, nu o eroare argparse
    if ! has_cap set || ! has_cap passphrase-file; then
      bk_refuse "the app image cannot work with backup sets" \
        "REFUSING: this app image has no backup-set commands ('hostops capabilities') — upgrade the app first."
    fi
  fi
  set_prepare
  case "$OP" in
    verify-set)
      verify_set && { BK_ARCHIVE="restore test"; BK_ENCRYPTED=true; exit 0; }
      BK_REASON="the whole-set restore test did not pass"; exit 1 ;;
    retire-set)
      rc=0; out=$(KL_EXTRA=(); keyless rw retire-set --root /backup --state /state --set "$SET_ARG" "${FORCE[@]}" 2>&1) || rc=$?
      printf '%s\n' "$out" | grep -v '^report: ' || true
      [ "$rc" = 0 ] || bk_refuse "retire-set was refused" "REFUSING: the set was not retired (see above)."
      BK_ARCHIVE="retired set $SET_ARG"; BK_ENCRYPTED=true; exit 0 ;;
    set-gc)
      rc=0; inst=$(hostops "$VMODE" installation 2>&1) || rc=$?
      inst=$(printf '%s\n' "$inst" | sed -n 's/^installation: //p')
      [ "$rc" = 0 ] && [ -n "$inst" ] || bk_refuse "the installation id could not be read" \
        "REFUSING: the gateway did not report this installation's id — nothing was deleted."
      rc=0; out=$(KL_EXTRA=(); keyless rw set-gc --root /backup --state /state --keep "$KEEP" --installation "$inst" "${ACCEPT[@]}" 2>&1) || rc=$?
      printf '%s\n' "$out" | grep -v '^report: ' || true
      [ "$rc" = 0 ] || bk_refuse "set-gc was refused" "REFUSING: set GC was refused (see above)."
      BK_ARCHIVE="set GC"; BK_ENCRYPTED=true; exit 0 ;;
  esac
  # nightly: the whole-set restore test first when it is due (a failing writer never prevents it)
  if verify_due; then verify_set || true; fi
  if [ "$MODE" = live ]; then
    ctl_mount || bk_refuse "the control socket cannot be mounted alone" \
      "REFUSING: $VOLUME/.ctl cannot be mounted on its own here (not the local volume driver?)."
    rc=0; out=$(KL_EXTRA=("${CTL_ARGS[@]}"); keyless rw set-backup --root /backup --state /state --keep "$KEEP" --live 2>&1) || rc=$?
  else
    rc=0; out=$(docker run --rm -i --init --name "$(helper_name)" "${HL[@]}" --network none --user "$OWNER" --entrypoint python3 \
      -v "$VOLUME:/data" "${KEY_ARGS[@]}" -v "$SET_ROOT:/backup" -v "$STATE_W:/state" "${PASS_ARGS[@]}" \
      "$APP_IMG" -m app.hostops set-backup --root /backup --state /state --keep "$KEEP" 2>&1) || rc=$?
  fi
  printf '%s\n' "$out" | grep -v '^report: ' || true
  res=$(printf '%s\n' "$out" | sed -n 's/^result: //p' | tail -n1)
  case "$res:$rc" in
    committed:0) ;;
    committed:*)
      # L4: indexul e publicat (raportul scriitorului o spune), dar containerul a ieșit cu alt cod
      BK_WARN="the index was committed, but the writer exited $rc — see the journal" ;;
    uncertain:*)
      # L4: exit 4 = rezultat incert (ca hostops), documentat: rularea următoare reinspectează setul
      BK_REASON="the set run's outcome is uncertain (the next run re-inspects)"
      echo "ERROR: the index may or may not be committed (exit $rc): the next run re-inspects the set." >&2
      exit 4 ;;
    *) progress_note "$out"
       bk_refuse "the set run was refused: $(printf '%s\n' "$out" | sed -n 's/^reason: //p' | tail -n1 | cut -c1-120)" \
         "REFUSING: no index was committed (exit $rc) — see above." ;;
  esac
  : >"$STATE_DIR/no-progress" 2>/dev/null || true
  BK_ARCHIVE="set index $(printf '%s\n' "$out" | sed -n 's/^objects-new: //p') new objects"
  BK_ENCRYPTED=true
  gc=$(printf '%s\n' "$out" | sed -n 's/^gc: //p' | tail -n1)
  if [ "$(printf '%s\n' "$out" | sed -n 's/^retention: //p')" = ok ] && [ "$gc" != ok ]; then
    # L1 (review faza 5): rotația a mers, dar spațiul nu s-a recuperat (OSError, lacăt pierdut) — se vede
    BK_WARN="set GC did not run (${gc:-?}): old objects still take space — see the journal"
  fi
  if [ "$(printf '%s\n' "$out" | sed -n 's/^retention: //p')" != ok ]; then
    BK_WARN="retention held ($(printf '%s\n' "$out" | sed -n 's/^retention: //p' | cut -c1-60)): nothing old was deleted — check the doubts (docs/INSTALL.md, backup sets)"
  elif [ "$VS_FAILED" = 0 ] && [ "$(printf '%s\n' "$out" | sed -n 's/^verify-ok: //p')" = 1 ] \
       && [ "$(printf '%s\n' "$out" | sed -n 's/^known-good-kept: //p')" = 1 ]; then
    # M2: arhivele single dispar doar când setul are un index dovedit bun (ultima trecere reușită,
    # known-good-ul ei încă păstrat) — niciodată cât restore test-ul e eșuat sau încă nefăcut
    rotate_singles "$(printf '%s\n' "$out" | sed -n 's/^readable-indexes: //p')"
  elif [ -n "$(find "$OUT" -maxdepth 1 -type f -name 'webterm-*' -print -quit 2>/dev/null)" ]; then
    BK_NOTE="${BK_NOTE:+$BK_NOTE; }single archives kept until the set's restore test has passed"
  fi
  # restore test-ul întregului set era scadent și n-a trecut (eșuat sau sărit): alarma vine prin
  # înregistrarea `backup` (warn → System health), în fiecare noapte până trece — acoperă și „restante"
  if [ "$VS_FAILED" != 0 ]; then
    BK_WARN="${BK_WARN:+$BK_WARN; }the whole-set restore test is due and did not pass (scripts/backup.sh --verify-set)"
  fi
  echo "backup set: committed ($BK_ARCHIVE)"
  [ -z "$BK_NOTE" ] || echo "note: $BK_NOTE"
  [ -z "$BK_WARN" ] || echo "WARNING: $BK_WARN"
  exit 0
}
progress_note() {   # three refused runs in a row without progress (the deadline) → a health alarm
  local f="$STATE_DIR/no-progress" n
  printf '%s' "$1" | grep -q 'deadline' || return 0
  n=$(( $(wc -c <"$f" 2>/dev/null || echo 0) + 1 ))
  printf 'x' >>"$f" 2>/dev/null || true
  [ "$n" -lt 3 ] || BK_WARN="set mode cannot finish inside the pin budget ($n runs): back up with the app stopped, or WEBTERM_BACKUP_LAYOUT=single"
}
layout_choice() {   # → LAYOUT (single|set) and LAYOUT_WHY
  LAYOUT=single LAYOUT_WHY=""
  if [ "$OP" != backup ]; then LAYOUT="set"; return; fi
  [ "${WEBTERM_BACKUP_LAYOUT:-single}" = set ] || return 0
  if [ -n "${WEBTERM_BACKUP_RSYNC:-}${WEBTERM_BACKUP_FTPS:-}${WEBTERM_BACKUP_REMOTE:-}" ]; then
    LAYOUT_WHY="an off-host destination is configured: backup sets are local only, so this run is a single file"
    return 0
  fi
  if ! has_cap set || ! has_cap passphrase-file; then
    LAYOUT_WHY="the app image cannot write backup sets (no 'hostops capabilities'): a single file"
    return 0
  fi
  if [ "$MODE" = live ] && ! ctl_mount; then
    LAYOUT_WHY="the gateway's control socket cannot be mounted alone (.ctl): a single file"
    return 0
  fi
  LAYOUT="set"
}

case "$VOLKIND" in
  legacy)
    [ "$OP" = backup ] || { BK_REASON="backup sets need a protected volume"
                            echo "REFUSING: --$OP works on backup sets, which need a protected volume (keys.wtk)." >&2; exit 1; }
    HOLDS="the vault key (data/secret)"
    ARCHIVE="$OUT/webterm-$STAMP.tar.gz"
    ;;
  protected|reduced)
    HOLDS="the database and the fleet signing key"
    OWNER="${WEBTERM_UID:-10001:10001}"
    # §12.10: o arhivă care pleacă de pe maşină cere DOUĂ secrete (parola + cheia master)
    [ -n "${WEBTERM_BACKUP_PASSPHRASE:-}" ] || bk_refuse "refused: no WEBTERM_BACKUP_PASSPHRASE for a protected volume" \
      "REFUSING: the data volume is protected (keys.wtk): its backup is always encrypted with" \
      "          WEBTERM_BACKUP_PASSPHRASE (and needs the master key to restore). Set it in" \
      "          /etc/default/webterm-backup and run this again."
    # M4 (review faza 5): parola NU intră în `docker run -e` (Config.Env e vizibil prin dockerproxy):
    # un fișier 0444 într-un director 0700 al root-ului, montat read-only, șters la ieșire. `docker exec`
    # (app-ul pornit) o primește în continuare prin -e: mediul unui exec nu e în Config.Env.
    pass_dir || bk_refuse "the passphrase directory is not safe" \
      "REFUSING: $RUN_DIR must be a directory owned by root (not a symlink) — nothing was written."
    (umask 077; printf '%s' "$WEBTERM_BACKUP_PASSPHRASE" >"$PASSDIR/p") \
      || bk_refuse "cannot write the passphrase file" "REFUSING: cannot write $PASSDIR/p."
    chmod 444 -- "$PASSDIR/p"
    PASS_ARGS=(-v "$PASSDIR/p:/run/webterm-backup-pass:ro" -e WEBTERM_BACKUP_PASSPHRASE_FILE=/run/webterm-backup-pass)
    APP_ERR=""
    find_app || bk_refuse "cannot identify the app container" "REFUSING: cannot identify the app container of '$VOLUME' ($APP_ERR)."
    [ -n "$APP_CID" ] || bk_refuse "no app container uses the data volume" \
      "REFUSING: no app container uses volume '$VOLUME': a protected volume is archived by the app's own code."
    STATE=$(docker inspect --format '{{.State.Running}}|{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$APP_CID") \
      || bk_refuse "cannot inspect the app container" "REFUSING: cannot inspect the app container $APP_CID."
    case "$STATE" in
      "true|healthy"|"true|") MODE=live; VMODE=live; LIVE=(--live) ;;
      true*)
        if [ "$OP" = verify-set ]; then
          # L-e: un app nesănătos în timpul timerului e trecător — sărit (warn), nu o eroare critică
          vf_record warn "whole-set restore test skipped: the app is not healthy (${STATE#*|})"
          echo "verify-set: the app is not healthy (${STATE#*|}) — skipped"
          exit "$([ "$IF_DUE" = 1 ] && echo 0 || echo 1)"
        fi
        bk_refuse "the app is not healthy" \
          "REFUSING: the app is running but not healthy (${STATE#*|}): back up once it is healthy." ;;
      *) app_run_args || bk_refuse "the key setup cannot be reproduced" "REFUSING: $APP_ERR."
         MODE=rw; VMODE=ro; LIVE=() ;;
    esac
    # M-1 (verificarea fazei 5): ce știe imaginea app-ului, întrebat O dată pe rulare. Containerele
    # `docker run` primesc parola doar ca fișier (M4): o imagine fără `passphrase-file` (≤ 3.9.2, de
    # pildă după rollback.sh) e refuzată clar — niciodată înapoi la `-e`
    caps_probe
    if [ "$VMODE" = ro ] && ! has_cap passphrase-file; then
      bk_refuse "the app image cannot read the backup passphrase from a file" \
        "REFUSING: the app is stopped and its image is older than these host scripts: it cannot read" \
        "          the backup passphrase from a file (no 'passphrase-file' in 'hostops capabilities')," \
        "          and these scripts never pass it in the container environment. Start the app (the" \
        "          backup then runs inside it), run the scripts that came with that image" \
        "          (scripts/backup.sh.bak after upgrade.sh), or upgrade the image — nothing was written."
    fi
    layout_choice
    if [ "$LAYOUT" = set ]; then set_mode; fi
    if [ -n "$LAYOUT_WHY" ]; then echo "note: $LAYOUT_WHY"; BK_NOTE="$LAYOUT_WHY"; fi
    ARCHIVE="$OUT/webterm-$STAMP.wtbk"
    if [ -e "$ARCHIVE" ] || [ -L "$ARCHIVE" ]; then
      bk_refuse "an archive with the same name exists" \
        "REFUSING: $ARCHIVE already exists (two backups in the same second?) — nothing was published."
    fi
    # Spaţiul destinaţiei, verificat ÎNAINTE de a scrie ceva: estimarea gateway-ului e o margine
    # superioară (datele necomprimate + antetele tar); o arhivă mai mică decât ea încape oricum
    rc=0
    EST_OUT=$(hostops "$VMODE" estimate 2>&1) || rc=$?
    # R-L1: fiecare câmp validat SEPARAT — concatenate, un câmp lipsă trecea testul de cifre
    # dacă celălalt era numeric, iar bash îl socotea apoi 0
    EST=$(printf '%s\n' "$EST_OUT" | sed -n 's/^estimate: //p')
    WORK=$(printf '%s\n' "$EST_OUT" | sed -n 's/^work: //p')
    # R-M1: rezerva gateway-ului are variabila EI; KEEP rămâne numărul de arhive păstrate
    # (WEBTERM_BACKUP_KEEP) — reatribuit din `headroom:`, rotaţia păstra ~10⁹ arhive
    HEADROOM=$(printf '%s\n' "$EST_OUT" | sed -n 's/^headroom: //p')
    VDEV=$(printf '%s\n' "$EST_OUT" | sed -n 's/^device: //p')
    if [ "$rc" != 0 ] || ! is_uint "$EST"; then
      bk_refuse "the backup size could not be estimated" "$(printf '%s' "$EST_OUT" | tail -n3)" \
        "REFUSING: the gateway could not estimate the backup's size (exit $rc) — nothing was written."
    fi
    if ! is_uint "$WORK" || ! is_uint "$HEADROOM"; then
      bk_refuse "the backup size could not be estimated" \
        "REFUSING: the gateway did not report its work space and reserve (an app image older than this script?) — nothing was written."
    fi
    FREE=$(df -B1 --output=avail -- "$OUT" 2>/dev/null | tail -n1 | tr -d ' ') || FREE=""
    is_uint "$FREE" || bk_refuse "the free space of the backup directory is unknown" \
                         "REFUSING: cannot read the free space of $OUT (df) — nothing was written."
    # Codex M2: destinaţia pe ACELAŞI sistem de fişiere cu volumul (în producţie de obicei da: ambele pe
    # discul maşinii) → arhiva creşte cât copia de lucru a gateway-ului (sau spool-ul lui) încă există,
    # şi gateway-ul îşi păstrează rezerva: nevoia e suma. R-L1: un dispozitiv lipsă SAU nenumeric (de
    # oricare parte) = presupus comun — varianta strictă
    ODEV=$(stat -c %d -- "$OUT" 2>/dev/null || true)
    if ! is_uint "$VDEV" || ! is_uint "$ODEV" || [ "$VDEV" = "$ODEV" ]; then
      NEED=$((EST + WORK + HEADROOM))
      if [ "$FREE" -lt "$NEED" ]; then
        bk_refuse "not enough free space in the backup directory" \
          "REFUSING: $OUT is on the same filesystem as the data volume: it has $((FREE >> 20)) MiB free; this" \
          "          backup can take up to $((EST >> 20)) MiB, while the gateway's work copy ($((WORK >> 20)) MiB)" \
          "          still exists and $((HEADROOM >> 20)) MiB stay free for the gateway — nothing was written." \
          "          Free some space, or point WEBTERM_BACKUP_DIR at another disk."
      fi
    fi
    if [ "$FREE" -lt "$EST" ]; then
      bk_refuse "not enough free space in the backup directory" \
        "REFUSING: $OUT has $((FREE >> 20)) MiB free; this backup can take up to $((EST >> 20)) MiB" \
        "          (the volume's data, uncompressed) — nothing was written. Free some space, or point" \
        "          WEBTERM_BACKUP_DIR at a larger disk."
    fi
    # R-L1: temporar UNIC (mktemp, 0600) în acelaşi director: două rulări nu-şi şterg temporarele
    BK_TMP=$(mktemp --suffix=.wtbk.tmp "$OUT/.webterm-$STAMP.XXXXXXXX") \
      || bk_refuse "cannot create a temporary file in $OUT" "REFUSING: cannot create a temporary file in $OUT."
    rc=0
    HO_OUT=$( { (umask 077; hostops "$MODE" backup "${LIVE[@]}" >"$BK_TMP"); } 2>&1 ) || rc=$?
    if [ "$rc" != 0 ]; then
      bk_refuse "the protected backup was refused" "$(printf '%s' "$HO_OUT" | tail -n3)" \
        "REFUSING: the gateway did not write the archive (exit $rc) — nothing was published."
    fi
    SHA_REP=$(printf '%s\n' "$HO_OUT" | sed -n 's/^sha256: //p')
    SHA_GOT=$(sha256sum "$BK_TMP" | cut -d' ' -f1)
    if [ -z "$SHA_REP" ] || [ "$SHA_REP" != "$SHA_GOT" ]; then
      bk_refuse "the archive was truncated in transit" \
        "REFUSING: the archive on disk is not the one the gateway wrote (truncated?) — nothing was published."
    fi
    VOLKIND=$(printf '%s\n' "$HO_OUT" | sed -n 's/^kind: //p')
    rc=0
    V_OUT=$(hostops "$VMODE" verify --sha256 "$SHA_GOT" <"$BK_TMP" 2>&1) || rc=$?
    [ "$rc" = 0 ] || bk_refuse "the new archive failed its restore check" "$(printf '%s' "$V_OUT" | tail -n3)" \
      "REFUSING: the new archive did not pass the restore check — nothing was published."
    chmod 600 "$BK_TMP"
    # R-L1: publicare exclusivă şi durabilă — fsync pe fişier, link() spre numele final (refuzat
    # dacă numele există: nimic nu se suprascrie), temporarul şters, apoi fsync pe director.
    # RC-L1: `-T` = destinaţia e EXACT numele final, niciodată „un director în care pun link-ul”: un
    # director (sau un symlink spre unul) apărut acolo după verificarea de mai sus = refuz, nu o
    # arhivă publicată înăuntrul lui cu succes raportat pentru altă cale
    sync -- "$BK_TMP" || bk_refuse "the archive could not be synced to disk" \
      "REFUSING: the new archive could not be flushed to disk (sync) — nothing was published."
    ln -T -- "$BK_TMP" "$ARCHIVE" 2>/dev/null || bk_refuse "the archive could not be published" \
      "REFUSING: could not publish $ARCHIVE (the name exists, or $OUT does not support hard links) —" \
      "          nothing was published."
    rm -f -- "$BK_TMP"
    BK_TMP=""
    sync -- "$OUT" || bk_refuse "the backup directory could not be synced" \
      "ERROR: $ARCHIVE was written, but $OUT could not be flushed to disk (sync): it may not survive" \
      "       a power loss. Check the disk, then run the backup again."
    BK_ENCRYPTED=true
    # Cheia master NU e în arhivă, cu bună ştiinţă: fără ea arhiva nu se poate restaura.
    echo "ENCRYPTED backup: $ARCHIVE (verified)"
    echo "note: the data volume is protected (keys.wtk): the master key is NOT in this archive."
    if [ "$VOLKIND" = reduced ]; then
      echo "      The key is inside the volume (WEBTERM_KEY_IN_VOLUME=1, /data/master.key): keep a copy"
      echo "      of it apart — the archive cannot be restored anywhere without it."
    else
      echo "      Restoring it needs the same key file (secrets/master-key/master.key in the install"
      echo "      directory): keep a copy off this machine (recovery kit, docs/INSTALL.md)."
    fi
    ;;
  *) BK_REASON="the snapshot did not report the volume kind"; echo "REFUSING: unknown volume kind" >&2; exit 1 ;;
esac

BK_REASON=""
BK_ARCHIVE=$(basename "$ARCHIVE")
chmod 600 "$ARCHIVE" 2>/dev/null || true

# Criptare (recomandat): arhiva conține cheia seifului. Cu o parolă → openssl AES-256;
# fără openssl sau fără parolă → avertizăm zgomotos (arhiva rămâne în clar, doar 0600).
if [ "$VOLKIND" != legacy ]; then
  :   # deja criptată (WTBK2, scrisă de gateway)
elif [ -n "${WEBTERM_BACKUP_PASSPHRASE:-}" ]; then
  if command -v openssl >/dev/null 2>&1; then
    # AES-256-CBC + PBKDF2 (200k). NU e AEAD, şi asta e o limitare a uneltei, nu o scăpare:
    # `openssl enc` refuză din construcţie cifrurile autentificate („AEAD ciphers not
    # supported by the enc utility" — verificat pe OpenSSL 3.0.13). Un audit extern a propus
    # `-aes-256-gcm`; comanda aia eşuează pur şi simplu. Consecinţa reală: o arhivă alterată
    # pe disc se decriptează în gunoi, iar eşecul apare la `integrity_check`-ul SQLite din
    # restore.sh (înainte de a atinge datele vii), nu la graniţa criptografică. Backup-ul din
    # UI/cloud foloseşte formatul WTBK1 (scrypt → AES-GCM), acolo unde avem Python.
    openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -salt \
      -in "$ARCHIVE" -out "$ARCHIVE.enc" -pass env:WEBTERM_BACKUP_PASSPHRASE
    rm -f "$ARCHIVE"
    chmod 600 "$ARCHIVE.enc" 2>/dev/null || true
    ARCHIVE="$ARCHIVE.enc"
    BK_ARCHIVE=$(basename "$ARCHIVE") BK_ENCRYPTED=true
    echo "ENCRYPTED backup: $ARCHIVE"
  else
    echo "WARNING: openssl is missing — the archive stays UNENCRYPTED (it holds $HOLDS)."
  fi
elif [ -t 1 ] || [ "${WEBTERM_BACKUP_ALLOW_PLAINTEXT:-0}" = "1" ]; then
  # rulare INTERACTIVĂ (sau refuz explicit): avertizăm zgomotos şi mergem mai departe
  echo "WARNING: WEBTERM_BACKUP_PASSPHRASE is not set — the archive holds $HOLDS in CLEARTEXT."
  echo "         Set a passphrase (AES encryption), or keep $OUT strictly private and encrypted off-host."
else
  # rulare NEINTERACTIVĂ (timer systemd, cron): un avertisment pe care nu-l citeşte nimeni
  # nu e o măsură. Arhiva conţine `data/secret` — cheia care decriptează TOATE credenţialele
  # SSH — iar /var/backups ajunge des în rsync-uri şi în snapshot-uri. Refuzăm.
  # Semnalat de auditul extern, 2026-08-06.
  rm -f "$ARCHIVE"
  BK_REASON="refused: no WEBTERM_BACKUP_PASSPHRASE for an automated backup"
  echo "REFUSING: an automated backup without WEBTERM_BACKUP_PASSPHRASE." >&2
  echo "       The archive would hold $HOLDS in cleartext; it has been deleted." >&2
  echo "       Put the passphrase in /etc/default/webterm-backup, or, if you really want cleartext," >&2
  echo "       set WEBTERM_BACKUP_ALLOW_PLAINTEXT=1 (not recommended)." >&2
  exit 1
fi

# Copie off-host (Google Drive, Dropbox, S3, B2, OneDrive... — orice remote rclone).
# Un backup care stă doar pe mașina pe care o salvezi nu te apără de pierderea mașinii.
# NU urcăm niciodată o arhivă necriptată: ar însemna să dai cheia seifului (deci toate
# credențialele SSH) unui terț. Configurare: `rclone config` → un remote, apoi
#   WEBTERM_BACKUP_REMOTE=gdrive:webterm-backups
#   WEBTERM_BACKUP_REMOTE_KEEP_DAYS=30   (opțional: șterge copiile mai vechi de-atât)
if [ -n "${WEBTERM_BACKUP_REMOTE:-}" ]; then
  if [ "$BK_ENCRYPTED" != true ]; then
    BK_REASON="refused the off-host copy of an UNENCRYPTED archive"
    echo "REFUSING the off-host upload: the archive is UNENCRYPTED (it holds $HOLDS)." >&2
    echo "                  Set WEBTERM_BACKUP_PASSPHRASE and run it again." >&2
    exit 1
  elif ! command -v rclone >/dev/null 2>&1; then
    echo "WARNING: WEBTERM_BACKUP_REMOTE is set but rclone is missing — the archive stays local only."
    BK_OFFHOST=failed
  else
    BK_REASON="the off-host upload (rclone) failed"
    rclone copy "$ARCHIVE" "$WEBTERM_BACKUP_REMOTE" --no-traverse
    BK_REASON=""
    [ "$BK_OFFHOST" = failed ] || BK_OFFHOST=ok
    echo "backup uploaded: $WEBTERM_BACKUP_REMOTE/$(basename "$ARCHIVE")"
    if [ -n "${WEBTERM_BACKUP_REMOTE_KEEP_DAYS:-}" ]; then
      rclone delete "$WEBTERM_BACKUP_REMOTE" --min-age "${WEBTERM_BACKUP_REMOTE_KEEP_DAYS}d" \
        --include "webterm-*.tar.gz.enc" --include "webterm-*.wtbk"
    fi
  fi
fi

# Copie off-host prin rsync-over-SSH — universală, criptată în tranzit, auth pe cheie, fără rclone
# şi fără `rclone config`. „Toată lumea are rsync + ssh." NU urcăm niciodată necriptat.
#   WEBTERM_BACKUP_RSYNC=user@host:/cale/backups/   (pune-ţi cheia SSH în ~/.ssh; auth pe cheie)
#   WEBTERM_BACKUP_RSYNC_KEEP_DAYS=30               (opţional: şterge pe remote mai vechi de-atât)
if [ -n "${WEBTERM_BACKUP_RSYNC:-}" ]; then
  if [ "$BK_ENCRYPTED" != true ]; then
    BK_REASON="refused the off-host copy of an UNENCRYPTED archive"
    echo "REFUSING the rsync off-host copy: the archive is UNENCRYPTED (it holds $HOLDS)." >&2
    echo "                  Set WEBTERM_BACKUP_PASSPHRASE and run it again." >&2
    exit 1
  elif ! command -v rsync >/dev/null 2>&1; then
    echo "WARNING: WEBTERM_BACKUP_RSYNC is set but rsync is missing — the archive stays local only."
    BK_OFFHOST=failed
  else
    # BatchMode: fără prompt de parolă (doar cheie); accept-new: TOFU, dar respinge o cheie SCHIMBATĂ.
    BK_REASON="the off-host copy (rsync) failed"
    rsync -a -e "ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new" "$ARCHIVE" "$WEBTERM_BACKUP_RSYNC"
    BK_REASON=""
    [ "$BK_OFFHOST" = failed ] || BK_OFFHOST=ok
    echo "backup rsync'd: ${WEBTERM_BACKUP_RSYNC%/}/$(basename "$ARCHIVE")"
    if [ -n "${WEBTERM_BACKUP_RSYNC_KEEP_DAYS:-}" ]; then
      _rh=${WEBTERM_BACKUP_RSYNC%%:*}; _rp=${WEBTERM_BACKUP_RSYNC#*:}
      ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new "$_rh" \
        "find '$_rp' \\( -name 'webterm-*.tar.gz.enc' -o -name 'webterm-*.wtbk' \\) -mtime +${WEBTERM_BACKUP_RSYNC_KEEP_DAYS} -delete" 2>/dev/null || true
    fi
  fi
fi

# Copie off-host prin FTPS (FTP peste TLS) — pentru NAS/hosting fără SSH. `--ssl-reqd` IMPUNE TLS:
# refuză conexiunea dacă serverul nu oferă TLS, ca parola FTP să nu plece niciodată în clar (FTP
# simplu ar scurge-o, iar cine o are îţi poate şterge/înlocui depozitul de backup).
#   WEBTERM_BACKUP_FTPS=ftp://nas.local/backups/    WEBTERM_BACKUP_FTPS_USER=u  WEBTERM_BACKUP_FTPS_PASSWORD=p
if [ -n "${WEBTERM_BACKUP_FTPS:-}" ]; then
  if [ "$BK_ENCRYPTED" != true ]; then
    BK_REASON="refused the off-host copy of an UNENCRYPTED archive"
    echo "REFUSING the FTPS off-host copy: the archive is UNENCRYPTED (it holds $HOLDS)." >&2
    exit 1
  elif ! command -v curl >/dev/null 2>&1; then
    echo "WARNING: WEBTERM_BACKUP_FTPS is set but curl is missing — the archive stays local only."
    BK_OFFHOST=failed
  else
    _furl="${WEBTERM_BACKUP_FTPS%/}/$(basename "$ARCHIVE")"
    if curl -fsS --ssl-reqd --ftp-create-dirs -T "$ARCHIVE" "$_furl" \
         ${WEBTERM_BACKUP_FTPS_USER:+--user "$WEBTERM_BACKUP_FTPS_USER:${WEBTERM_BACKUP_FTPS_PASSWORD:-}"}; then
      echo "backup uploaded (FTPS): $_furl"
      [ "$BK_OFFHOST" = failed ] || BK_OFFHOST=ok
    else
      echo "WARNING: FTPS upload failed (server without TLS, or wrong credentials/path)." >&2
      BK_OFFHOST=failed
    fi
  fi
fi

# Rotaţie: şterge tot ce trece de cele mai noi $KEEP arhive (.tar.gz şi .tar.gz.enc).
# `|| true` NU e cosmetic: cu `set -o pipefail`, dacă unul dintre globuri nu se potriveşte
# cu nimic (tipic: toate arhivele sunt deja criptate, deci `webterm-*.tar.gz` rămâne
# neexpandat), `ls` iese cu 2 şi ar rupe scriptul DUPĂ ce arhiva a fost deja făcută —
# backup raportat ca eşuat şi, mai rău, rotaţia nu s-ar mai executa niciodată.
# Codex L2: căi cu spaţii/ghilimele — lista NUL-delimitată, sortată după mtime, fiecare cale exactă.
mapfile -d '' -t BK_OLD < <(
  find "$OUT" -maxdepth 1 -type f \( -name 'webterm-*.wtbk' -o -name 'webterm-*.tar.gz.enc' \
       -o -name 'webterm-*.tar.gz' \) -printf '%T@ %p\0' 2>/dev/null \
    | sort -z -rn | tail -z -n +"$((KEEP + 1))" | cut -z -d' ' -f2- || true)
for f in "${BK_OLD[@]}"; do rm -f -- "$f"; done

echo "backup: $ARCHIVE (keeping newest $KEEP)"
