#!/usr/bin/env bash
# Restore a WebTerm backup into the data volume — through the gateway's own restore code.
#
#   ./restore.sh [--legacy-import] <archive.wtbk | archive.tar.gz | archive.tar.gz.enc>
#   ./restore.sh --verify [--legacy-import] <archive>
#
# What it does (3.8, docs/INSTALL.md → Encryption at rest):
#   1. makes ONE private copy of the archive (decrypted first for a .enc) and takes its SHA-256;
#      every later step reads that copy and checks the digest again;
#   2. checks it with the APP image (python3 -m app.hostops verify): the same strict extractor,
#      keyring and database checks as Settings → Backup, with the master key this installation
#      is configured with (its key directory bound read-only; the key is never copied into an
#      environment file). A refused archive costs no downtime;
#   3. asks, stops the app, refuses if any other container still uses the volume (or if Docker
#      cannot tell), and STAGES the archive with the gateway's staging code under the data
#      directory's own lock (python3 -m app.hostops stage-restore): a lock held by anything else
#      is refused before anything changes;
#   4. starts the app, whose boot applies the staged set under its lock with the resumable
#      journal (and keeps a safety copy of the previous state). `.lock` and an in-volume
#      `master.key` are never moved.
# The app is restarted after a refusal (nothing changed, exit 3 of the staging) or a committed
# stage (exit 0: the flag published and its directory fsynced); never after a stage that ended in
# an uncertain state (exit 4, or anything else): then it stays stopped and recovery steps are
# printed. Another deploy / rollback / upgrade / backup / restore of this installation running at
# the same time is refused (.deploy.lock in the install directory).
# A pre-3.8 archive is checked by the gateway's own code only (no separate scanner): on a
# protected volume (--legacy-import) the strict extractor plus the proof that its `secret`
# decrypts its own database; on a pre-3.8 volume the 3.7 checks plus the same proof. Both before
# the app is stopped.
#
#   --legacy-import             a pre-3.8 archive (with data/secret) restored onto a PROTECTED
#                               volume (keys.wtk): its vault key becomes this installation's
#                               legacy key, wrapped under the master key (never written raw)
#   WEBTERM_VOLUME              Docker volume name   (default webterm_webterm-data)
#   WEBTERM_UID                 uid:gid the app runs as (default 10001:10001)
#   WEBTERM_APP_CONTAINER       the app container (default: the one that mounts the volume at /data)
#   WEBTERM_BACKUP_PASSPHRASE   required for an encrypted archive (.wtbk, or .enc from a 3.7 backup.sh)
#   TMPDIR                      where the private copy of step 1 goes (default /tmp; it needs the
#                               archive's size free — a 3.8 .wtbk of any size is then read as a
#                               stream, in bounded memory)
#
#   --verify (3.6.8): a restore TEST that changes nothing — the same checks as steps 1–2; the
#   result is recorded for Settings → System health ("restore verified").
#
#   ./restore.sh [--verify] [--unlocked-copy] <backup dir>/set-<id>/idx-<seq>-<run>.wtbi
#   (3.9.x, a backup-set index): step 1 is the keyless bundle builder (`hostops set-bundle` in the
#   app image, the backup directory read-only, under the set's shared lock) writing ONE restore
#   bundle into the private directory; everything after it reads that bundle, as for a .wtbk.
#   --unlocked-copy: a copied set on a read-only location without its lock file.
set -euo pipefail

VERIFY=0 LEGACY_IMPORT=0 UNLOCKED=()
while [ $# -gt 0 ]; do
  case "$1" in
    --verify) VERIFY=1; shift ;;
    --legacy-import) LEGACY_IMPORT=1; shift ;;
    --unlocked-copy) UNLOCKED=(--unlocked-copy); shift ;;
    --) shift; break ;;
    -*) echo "unknown option: $1" >&2; exit 2 ;;
    *) break ;;
  esac
done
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
  flock -n 9 || {
    echo "✗ another deploy / rollback / upgrade / backup / restore of this installation is running" >&2
    echo "  (it holds $f) — refusing. Wait for it to finish, then run this again." >&2
    exit 1; }
}
lifecycle_lock "$(cd "$(dirname "$0")/.." && pwd -P)"

ARCHIVE="${1:?usage: ./restore.sh [--verify] [--legacy-import] <archive.wtbk|.tar.gz|.enc|set-…/idx-….wtbi>}"
SRC_NAME="$ARCHIVE"
[ -f "$ARCHIVE" ] || { echo "not found: $ARCHIVE"; exit 1; }
# §12.10.2: un index de set (`.wtbi` într-un director cu SET) = ruta set; orice altceva = ruta de azi
SET_ROUTE=0 SET_ROOT="" SET_NAME="" SET_INDEX="" IS_WTBK=0
case "$ARCHIVE" in
  *.wtbi)
    SET_DIR=$(cd "$(dirname "$ARCHIVE")" && pwd -P)
    if [ -f "$SET_DIR/SET" ]; then
      SET_ROUTE=1 SET_ROOT=$(dirname "$SET_DIR") SET_NAME=$(basename "$SET_DIR") SET_INDEX=$(basename "$ARCHIVE")
      [ "$LEGACY_IMPORT" = 0 ] || { echo "--legacy-import does not apply to a backup set" >&2; exit 2; }
    fi ;;
esac
if [ "${#UNLOCKED[@]}" -gt 0 ] && [ "$SET_ROUTE" = 0 ]; then
  echo "--unlocked-copy applies only to a backup-set index (set-<id>/idx-….wtbi)" >&2; exit 2
fi
VOLUME="${WEBTERM_VOLUME:-webterm_webterm-data}"
OWNER="${WEBTERM_UID:-10001:10001}"
# Un singur trap: temporarele şi — dacă l-am oprit noi ŞI ştim că volumul e într-o stare bună —
# repornirea app-ului. RESTART_OK=0 cât timp staging-ul rulează: o ieşire în mijlocul lui (Ctrl-C,
# crash) nu porneşte un gateway peste o stare pe care n-o cunoaştem (H2).
PRIV="" APP_CID="" APP_STOPPED=0 RESTART_OK=1
# shellcheck disable=SC2329  # invoked through the EXIT trap
cleanup() {
  if [ "$APP_STOPPED" = 1 ]; then
    if [ "$RESTART_OK" = 1 ]; then
      echo "restarting the app…" >&2
      docker start "$APP_CID" >/dev/null 2>&1 \
        || echo "!! could not restart the app — run: docker start $APP_CID" >&2
    else
      echo "!! the app was NOT restarted: the staging step did not finish cleanly. Read the output" >&2
      echo "   above; the gateway applies only a completely staged set, so starting it is safe once" >&2
      echo "   you have read it:  docker start $APP_CID" >&2
    fi
  fi
  [ -z "${PRIV:-}" ] || rm -rf "$PRIV"
  [ -z "${PASSDIR:-}" ] || rm -rf "$PASSDIR"
}
trap cleanup EXIT
PASSDIR=""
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


# ── 1. copia privată, fixată (M5) ────────────────────────────────────────────
# Tot ce urmează citeşte ACEASTĂ copie (0600 într-un director 0700), iar digestul ei se verifică
# din nou în containerul care o pune în staging: arhiva verificată e arhiva aplicată.
umask 077
PRIV=$(mktemp -d)
chmod 700 "$PRIV"
PINNED="$PRIV/archive"
# M4 (review faza 5): parola ajunge în containerele `docker run` ca fișier montat read-only, nu prin -e
# (Config.Env e vizibil prin dockerproxy); 0444 sub /run/webterm-backup (L-d), șters la ieșire
PASS_ARGS=()
if [ -n "${WEBTERM_BACKUP_PASSPHRASE:-}" ]; then
  pass_dir || { echo "REFUSING: $RUN_DIR must be a directory owned by root (not a symlink) — nothing was changed." >&2; exit 1; }
  printf '%s' "$WEBTERM_BACKUP_PASSPHRASE" >"$PASSDIR/p" && chmod 444 -- "$PASSDIR/p" \
    || { echo "REFUSING: cannot write the passphrase file — nothing was changed." >&2; exit 1; }
  PASS_ARGS=(-v "$PASSDIR/p:/run/webterm-backup-pass:ro" -e WEBTERM_BACKUP_PASSPHRASE_FILE=/run/webterm-backup-pass)
fi
if [ "$SET_ROUTE" = 0 ]; then
# copia privată are mărimea arhivei (o arhivă host 3.8 poate avea zeci de GB): refuz devreme, cu
# indicaţia TMPDIR, în loc de un ENOSPC la jumătatea copiei
NEED=$(stat -L -c %s -- "$ARCHIVE") || { echo "cannot read $ARCHIVE" >&2; exit 1; }
FREE=$(df -B1 --output=avail -- "$PRIV" 2>/dev/null | tail -n1 | tr -d ' ') || FREE=""
case "$FREE" in
  ''|*[!0-9]*) ;;
  *) if [ "$FREE" -lt "$NEED" ]; then
       echo "REFUSING: $PRIV has $((FREE >> 20)) MiB free; the private copy of '$SRC_NAME' needs $((NEED >> 20)) MiB." >&2
       echo "          Point TMPDIR at a filesystem with room (TMPDIR=/var/tmp $0 …) — nothing was changed." >&2
       exit 1
     fi ;;
esac
case "$ARCHIVE" in
  *.enc)
    : "${WEBTERM_BACKUP_PASSPHRASE:?encrypted archive — set WEBTERM_BACKUP_PASSPHRASE}"
    command -v openssl >/dev/null 2>&1 || { echo "openssl is missing (required for .enc)"; exit 1; }
    openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 \
      -in "$ARCHIVE" -out "$PINNED" -pass env:WEBTERM_BACKUP_PASSPHRASE \
      || { echo "decryption failed (wrong passphrase?)"; exit 1; }
    ;;
  *) cp -- "$ARCHIVE" "$PINNED" ;;
esac
chmod 600 "$PINNED"
SHA=$(sha256sum "$PINNED" | cut -d' ' -f1)
MAGIC5=$(head -c 5 "$PINNED")
if [ "$MAGIC5" = WTBK1 ] || [ "$MAGIC5" = WTBK2 ]; then
  IS_WTBK=1
  : "${WEBTERM_BACKUP_PASSPHRASE:?encrypted archive (.wtbk) — set WEBTERM_BACKUP_PASSPHRASE}"
elif [ "$(od -An -tx1 -N2 "$PINNED" | tr -d ' \n')" = 1f8b ]; then
  :   # un tar.gz 3.7: îl verifică doar codul gateway-ului (pasul 2)
else
  echo "REFUSING: '$SRC_NAME' is not a WebTerm backup (neither .wtbk nor a 3.7 tar.gz) — nothing was changed." >&2
  exit 1
fi
fi   # SET_ROUTE=0

# ── containerul app-ului şi felul în care rulăm codul lui ───────────────────────
# Containerul e cel care montează VOLUMUL la /data (nu un nume ghicit). Un `docker` care eşuează
# nu înseamnă „niciunul": e refuz.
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

# Un container nou pe imaginea app-ului (ID-ul exact pe care rulează), ca userul serviciului,
# fără reţea. Cheia: DOAR căile ei (WEBTERM_MASTER_KEY_FILE / WEBTERM_KEY_IN_VOLUME, nume şi căi,
# nu valori secrete) şi montarea read-only a directorului care o conţine (secrets/master-key/).
# Cheia brută într-o variabilă de mediu nu se copiază niciodată (M5): refuz, cu explicaţie.
APP_IMG="" KEY_ARGS=()
app_run_args() {   # → APP_IMG, KEY_ARGS; 1 + APP_ERR when the key setup cannot be reproduced
  local envs kf kv tx want mounts typ name src dst found=""
  APP_IMG=$(docker inspect --format '{{.Image}}' "$APP_CID") || { APP_ERR="cannot inspect $APP_CID"; return 1; }
  envs=$(docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$APP_CID") \
    || { APP_ERR="cannot inspect $APP_CID"; return 1; }
  if printf '%s\n' "$envs" | grep -q '^WEBTERM_MASTER_KEY=.'; then
    APP_ERR="the master key is given as a value (WEBTERM_MASTER_KEY); host scripts never copy it — use a key file (WEBTERM_MASTER_KEY_FILE)"
    return 1
  fi
  kf=$(printf '%s\n' "$envs" | sed -n 's/^WEBTERM_MASTER_KEY_FILE=//p' | head -n1)
  kv=$(printf '%s\n' "$envs" | sed -n 's/^WEBTERM_KEY_IN_VOLUME=//p' | head -n1)
  KEY_ARGS=(-e "WEBTERM_MASTER_KEY_FILE=$kf" -e "WEBTERM_KEY_IN_VOLUME=$kv")
  # 3.8: acelaşi flag de înregistrări criptate ca app-ul (ca în backup.sh). Fără el, staging-ul din
  # containerul nou refuza orice arhivă cu înregistrări WTX1 / jurnal de ştergeri, deşi app-ul care
  # o aplică le are active (repetiţia e2e a activării, 2026-11-26)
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

# hostops live|ro|rw ARGS…  — `python3 -m app.hostops` cu stdin/stdout trecute mai departe.
# live: în containerul app-ului pornit (`docker exec`, ca userul serviciului, cu mediul lui);
# ro/rw: un container nou cu volumul montat read-only / read-write (app_run_args înainte).
hostops() {
  local mode="$1"; shift
  if [ "$mode" = live ]; then
    docker exec -i -u "$OWNER" -e WEBTERM_BACKUP_PASSPHRASE "$APP_CID" python3 -m app.hostops "$@"
    return
  fi
  local ro=""; [ "$mode" = ro ] && ro=":ro"
  docker run --rm -i --network none --user "$OWNER" --entrypoint python3 \
    -v "$VOLUME:/data$ro" "${KEY_ARGS[@]}" "${PASS_ARGS[@]}" "$APP_IMG" -m app.hostops "$@"
}

app_running() {
  [ "$(docker inspect --format '{{.State.Running}}' "$APP_CID" 2>/dev/null || echo false)" = true ]
}

# ── --verify: a restore test that changes nothing ────────────────────────────
RV_SELF_DIR=$(cd "$(dirname "$0")" && pwd -P)
RV_NAME=$(basename "$SRC_NAME")
rv_record() {   # rv_record ok|error MESSAGE
  [ "$VERIFY" = 1 ] || return 0
  if [ -x "$RV_SELF_DIR/host-health.sh" ]; then
    "$RV_SELF_DIR/host-health.sh" --record restore-verify "$1" "$2" \
      "$(printf '{"archive":"%s"}' "$(printf '%s' "$RV_NAME" | tr -cd 'A-Za-z0-9._-' | cut -c1-128)")" \
      >/dev/null 2>&1 || true
  fi
}
refuse() {   # refuse MESSAGE…  — nothing was changed
  printf '%s\n' "$@" >&2
  rv_record error "restore test FAILED for $RV_NAME: $(printf '%s' "$1" | cut -c1-120)"
  exit 1
}
LI=(); [ "$LEGACY_IMPORT" = 1 ] && LI=(--legacy-import)

# Volumul TREBUIE să existe: Docker ar crea tăcut unul gol, iar restore-ul ar „reuşi" într-un
# volum pe care nu-l foloseşte nimic. Doar „confirmat absent" sau eroare: ambele = refuz.
docker volume inspect "$VOLUME" >/dev/null 2>&1 || refuse \
  "REFUSING: volume '$VOLUME' does not exist (or Docker cannot inspect it)." \
  "          The name comes from the install directory: for /opt/webterm2 it is webterm2_webterm-data." \
  "          List them with 'docker volume ls', then:  WEBTERM_VOLUME=<name> $0 $SRC_NAME"

APP_ERR=""
find_app || refuse "REFUSING: cannot identify the app container of '$VOLUME' ($APP_ERR) — nothing was changed."
[ -n "$APP_CID" ] || refuse \
  "REFUSING: no app container uses volume '$VOLUME': the archive is checked and staged with the app's" \
  "          own code. Start the installation once (./deploy.sh), then run this again."

# ── 2. verificarea cu codul gateway-ului ─────────────────────────────────────
if app_running; then VMODE=live; else
  app_run_args || refuse "REFUSING: $APP_ERR — nothing was changed."
  VMODE=ro
fi
# M-1 (verificarea fazei 5): ce știe imaginea app-ului, întrebat o dată. Staging-ul rulează mereu în
# `docker run`, unde parola ajunge doar ca fișier (M4): o imagine fără `passphrase-file` (≤ 3.9.2, de
# pildă după rollback.sh) e refuzată ÎNAINTE de orice oprire sau staging — niciodată înapoi la `-e`
CAPS=""; rc=0
CAPS=$(hostops "$VMODE" capabilities </dev/null 2>&1) || rc=$?   # `exec -i` nu înghite răspunsul y/N
[ "$rc" = 0 ] || CAPS=""
has_cap() { printf '%s\n' "$CAPS" | grep -qx "$1: 1"; }
# L-h: doar unde containerul chiar are nevoie de parolă — un .wtbk sau un set; un tar.gz 3.7 (decriptat
# deja aici, pe host, dacă era .enc) se pune în staging fără ea, deci merge și pe o imagine veche
if [ "${#PASS_ARGS[@]}" -gt 0 ] && { [ "$SET_ROUTE" = 1 ] || [ "$IS_WTBK" = 1 ]; } && ! has_cap passphrase-file; then
  refuse "REFUSING: this app image is older than these host scripts: it cannot read the backup passphrase" \
         "          from a file (no 'passphrase-file' in 'hostops capabilities'), and these scripts never pass" \
         "          it in the container environment. Run the restore.sh that came with that image" \
         "          (scripts/restore.sh.bak after upgrade.sh), or upgrade the image first — nothing was changed."
fi

# ── 1 (set). bundle-ul: constructorul fără chei, rădăcina backup-urilor read-only ───────────────
if [ "$SET_ROUTE" = 1 ]; then
  : "${WEBTERM_BACKUP_PASSPHRASE:?a backup set — set WEBTERM_BACKUP_PASSPHRASE}"
  if ! has_cap set; then
    refuse "REFUSING: this app image cannot restore a backup set (it has no 'hostops capabilities');" \
           "          restore with an image of the version that wrote the set, or newer — nothing was changed."
  fi
  [ -n "${APP_IMG:-}" ] || APP_IMG=$(docker inspect --format '{{.Image}}' "$APP_CID") \
    || refuse "REFUSING: cannot inspect the app container — nothing was changed."
  # M1 (review faza 5): PRIV rămâne al root-ului; constructorul (uid-ul gateway-ului) primește doar
  # PRIV/w, apoi bundle-ul e redenumit în PRIV și verificat (fișier obișnuit, o legătură, al uid-ului
  # gateway-ului) înainte de orice citire — un symlink / hard link lăsat de el nu se urmează niciodată
  { mkdir -m 700 -- "$PRIV/w" && chown -- "$OWNER" "$PRIV/w"; } \
    || refuse "REFUSING: cannot prepare the builder's directory — nothing was changed."
  rc=0
  BOUT=$(docker run --rm --network none --user "$OWNER" --entrypoint python3 \
    -v "$SET_ROOT:/backup:ro" -v "$PRIV/w:/out" "${PASS_ARGS[@]}" "$APP_IMG" \
    -m app.hostops set-bundle --root /backup --set "$SET_NAME" --index "$SET_INDEX" --out /out "${UNLOCKED[@]}" 2>&1) || rc=$?
  [ "$rc" = 0 ] || refuse "$(printf '%s' "$BOUT" | tail -n3)" \
    "REFUSING: the bundle of '$SRC_NAME' could not be built — nothing was changed."
  BNAME=$(find "$PRIV/w" -mindepth 1 -maxdepth 1 -name 'bundle-*.wtbk' -printf '%f\n' | head -n1)
  [ -n "$BNAME" ] || refuse "REFUSING: the bundle builder wrote nothing — nothing was changed."
  mv -T -- "$PRIV/w/$BNAME" "$PINNED" || refuse "REFUSING: cannot take the bundle — nothing was changed."
  { [ -f "$PINNED" ] && [ ! -L "$PINNED" ] && [ "$(stat -c '%h %u:%g' -- "$PINNED")" = "1 $OWNER" ]; } \
    || refuse "REFUSING: the bundle builder did not leave a plain file of its own — nothing was changed."
  chmod 600 "$PINNED"
  SHA=$(sha256sum "$PINNED" | cut -d' ' -f1)
  WANT=$(printf '%s\n' "$BOUT" | sed -n 's/^index .* sha256 \([0-9a-f]*\)$/\1/p')
  [ "$SHA" = "$WANT" ] || refuse "REFUSING: the bundle on disk is not the one the builder reported — nothing was changed."
  echo "backup set: bundle of $SET_INDEX built ($(( $(stat -c %s -- "$PINNED") >> 20 )) MiB)"
fi
rc=0
FR=(); [ "$VERIFY" = 1 ] || FR=(--for-restore)
# M2: în modul restore, lipsa spaţiului pentru staging + aplicare + copia de siguranţă se refuză AICI,
# cu app-ul încă pornit (un restore test doar o notează)
VOUT=$(hostops "$VMODE" verify --sha256 "$SHA" "${LI[@]}" "${FR[@]}" <"$PINNED" 2>&1) || rc=$?
if [ "$rc" != 0 ]; then
  if printf '%s' "$VOUT" | grep -q 'No module named'; then
    VOUT="the app image cannot run app.hostops: it is older than 3.8 — restore with the restore.sh of its own version"
  fi
  refuse "$(printf '%s' "$VOUT" | grep -v '^\(sha256\|volume-key\): ' | tail -n3)" \
         "REFUSING: '$SRC_NAME' was not confirmed restorable on this installation — nothing was changed."
fi
VOLUME_KIND=$(printf '%s\n' "$VOUT" | sed -n 's/^volume: //p')
printf '%s\n' "$VOUT" | grep -v '^\(sha256\|volume-key\|volume\|archive\): ' || true

if [ "$VERIFY" = 1 ]; then
  echo "restore test OK: '$RV_NAME' passes the gateway's restore checks on this installation" \
       "(${VOLUME_KIND:-?} volume)"
  rv_record ok "restore test passed for $RV_NAME"
  exit 0
fi

# ── 3. confirmare, oprire, staging sub lock-ul volumului ──────────────────────
echo "!! This REPLACES all data in volume '$VOLUME' with '$SRC_NAME' (applied when the app starts)."
read -r -p "Continue? [y/N] " ok; [ "$ok" = y ] || { echo "aborted"; exit 1; }

if app_running; then
  docker stop "$APP_CID" >/dev/null || { echo "REFUSING: could not stop the app ($APP_CID) — nothing was changed." >&2; exit 1; }
  APP_STOPPED=1
fi
# SIGURANŢĂ DURĂ: niciun alt container pe volum. Un `docker ps` care eşuează nu dovedeşte nimic.
USERS=$(docker ps -q --filter "volume=$VOLUME") \
  || { echo "REFUSING: cannot list the containers using '$VOLUME' — nothing was changed." >&2; exit 1; }
if [ -n "$USERS" ]; then
  echo "REFUSING: a container is still using volume '$VOLUME' ($(printf '%s' "$USERS" | tr '\n' ' '))" \
       "— nothing was changed. Stop it first." >&2
  exit 1
fi
app_run_args || { echo "REFUSING: $APP_ERR — nothing was changed." >&2; exit 1; }

RESTART_OK=0
rc=0
SOUT=$(hostops rw stage-restore --sha256 "$SHA" "${LI[@]}" <"$PINNED" 2>&1) || rc=$?
# R-M1: 0 = commit confirmat (flag publicat + director fsync-uit); 3 = refuzat înainte de orice
# schimbare; 4 (sau orice altceva) = rezultat incert → app-ul rămâne oprit, cu paşii de recuperare
case "$rc" in
  0) RESTART_OK=1 ;;
  3) RESTART_OK=1
     printf '%s\n' "$SOUT" >&2
     echo "REFUSING: nothing was staged; the data is as it was." >&2
     exit 1 ;;
  *) printf '%s\n' "$SOUT" >&2
     echo "!! the staging step did not confirm its outcome (exit $rc): the data volume may hold a" >&2
     echo "   partly published restore. The app is left STOPPED. Recovery:" >&2
     echo "   1. read the message above (a disk error? a full disk? fix that first);" >&2
     echo "   2. start the app: docker start $APP_CID — its boot applies a restore only when the" >&2
     echo "      staged set is complete and its flag is valid, otherwise it boots the previous data" >&2
     echo "      (an incomplete set is refused and named in its log: docker logs $APP_CID);" >&2
     echo "   3. then run this restore again if the data is not the archive's." >&2
     exit 1 ;;
esac
printf '%s\n' "$SOUT" | grep -v '^sha256: ' || true

# ── 4. pornire: boot-ul aplică setul, sub lock-ul lui ────────────────────────
docker start "$APP_CID" >/dev/null
APP_STOPPED=0
st=starting
for _ in $(seq 1 60); do
  st=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$APP_CID" 2>/dev/null || echo missing)
  [ "$st" = healthy ] && break
  sleep 2
done
if [ "$st" != healthy ]; then
  echo "✗ the app did not report healthy within 120s (status: $st). Its log:" >&2
  docker logs --tail 30 "$APP_CID" 2>&1 | tail -n 30 >&2 || true
  echo "  The staged restore is applied by the app's boot; it stays staged until a boot applies it." >&2
  exit 1
fi
echo "restored from $SRC_NAME (applied by the app at boot)"
echo "  the app kept a safety copy of the previous state in the volume (backups/, see its log)"
