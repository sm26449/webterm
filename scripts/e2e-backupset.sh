#!/usr/bin/env bash
# e2e-backupset.sh — seturile de backup (§12.10.2, faza 5) pe containere REALE, de unică folosinţă.
#
#   IMG=webterm-verify:local [OLD_IMG=ghcr.io/…:v3.9.2] [BSET_RECS=300] sudo scripts/e2e-backupset.sh
#
# Tot ce creează se numeşte `wtci-bset-*` (containere, volume), FĂRĂ etichete (Traefik-ul de producţie
# citeşte orice container etichetat de pe host), cu `--network none`; directorul de lucru e unul
# mktemp şters la ieşire. Nu atinge /opt/*, volumul de producţie sau containerele de producţie. Kitul
# (backup.sh/restore.sh) e o copie FĂRĂ host-health.sh: statusurile host health ale maşinii nu se scriu.
# Ultima linie: `BSET-SUMMARY pass=N fail=M`.
set -uo pipefail

IMG="${IMG:-webterm-verify:local}"
OLD_IMG="${OLD_IMG:-}"
N="${BSET_RECS:-300}"
REPO="$(cd "$(dirname "$0")/.." && pwd -P)"
P=wtci-bset
APP=$P-app VOL=$P-vol VOL2=$P-vol2 APP2=$P-app2 VOL3=$P-vol3 APP3=$P-app3
PASSP="bset-e2e-passphrase"
WORK=$(mktemp -d /var/tmp/wtci-bset.XXXXXXXX)
SMALL="$WORK/small"
PASS=0 FAIL=0

ok() { PASS=$((PASS + 1)); echo "  ✓ $*"; }
no() { FAIL=$((FAIL + 1)); echo "  ✗ $*"; }
secs() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.1f", b - a }'; }
cleanup() {
  docker rm -f $APP $APP2 $APP3 >/dev/null 2>&1 || true
  # ajutoarele numite de backup.sh pentru volumele de test, dacă un kill le-a lăsat (doar ale noastre)
  for v in $VOL $VOL2 $VOL3; do
    for c in $(docker ps -aq --filter "label=webterm.bk.volume=$v" 2>/dev/null); do docker rm -f "$c" >/dev/null 2>&1; done
  done
  docker volume rm -f $VOL $VOL2 $VOL3 >/dev/null 2>&1 || true
  mountpoint -q "$SMALL" 2>/dev/null && umount "$SMALL"
  rm -rf "$WORK"
}
trap cleanup EXIT
[ "$(id -u)" = 0 ] || { echo "run as root (the host scripts are root's)"; exit 2; }
if [ -n "$(docker ps -aq --filter "name=^$P-")" ]; then
  echo "wtci-bset-* containers exist already — refusing"; exit 2
fi

# ── kitul de test şi cheia ───────────────────────────────────────────────────────────────────────
mkdir -p "$WORK/kit/scripts" "$WORK/keys" "$WORK/bk" "$WORK/state" "$WORK/tmp"
cp "$REPO/scripts/backup.sh" "$REPO/scripts/restore.sh" "$WORK/kit/scripts/"
head -c 32 /dev/urandom | base64 > "$WORK/keys/master.key"
chown -R 10001:10001 "$WORK/keys"; chmod 700 "$WORK/keys"; chmod 400 "$WORK/keys/master.key"
export WEBTERM_BACKUP_PASSPHRASE="$PASSP" WEBTERM_BACKUP_DIR="$WORK/bk" WEBTERM_BACKUP_STATE_DIR="$WORK/state"
export TMPDIR="$WORK/tmp"
# L-d: the passphrase files in the work directory, not in this host's /run/webterm-backup
export WEBTERM_BACKUP_RUN_DIR="$WORK/run"
BK="$WORK/kit/scripts/backup.sh" RS="$WORK/kit/scripts/restore.sh"

app_up() {   # app_up NAME VOLUME IMAGE KEYFILE
  docker rm -f "$1" >/dev/null 2>&1 || true
  docker run -d --name "$1" --network none -v "$2:/data" -v "$WORK/keys:/run/wtkeys:ro" \
    -e WEBTERM_MASTER_KEY_FILE="/run/wtkeys/${4:-master.key}" -e WEBTERM_TX_RECORDINGS=1 \
    -e WEBTERM_PUBLIC_URL=http://127.0.0.1:8000 -e WEBTERM_UPDATE_CHECK=0 "$3" >/dev/null
  healthy "$1"
}
healthy() {
  local s=""
  for _ in $(seq 1 60); do
    s=$(docker inspect -f '{{.State.Health.Status}}' "$1" 2>/dev/null)
    [ "$s" = healthy ] && return 0
    sleep 2
  done
  docker logs "$1" 2>&1 | tail -8
  return 1
}
bk() {   # bk VOLUME APP [args] — backup.sh with the test kit; output in $WORK/last.log
  local v="$1" a="$2"; shift 2
  WEBTERM_VOLUME="$v" WEBTERM_APP_CONTAINER="$a" WEBTERM_BACKUP_KEEP="${KEEP:-2}" \
    WEBTERM_BACKUP_LAYOUT="${LAYOUT:-set}" "$BK" "$@" >"$WORK/last.log" 2>&1
}
rs() {   # rs VOLUME APP [args] FILE — restore.sh, answering y
  local v="$1" a="$2"; shift 2
  echo y | WEBTERM_VOLUME="$v" WEBTERM_APP_CONTAINER="$a" "$RS" "$@" >"$WORK/last.log" 2>&1
}
last() { tail -n "${1:-4}" "$WORK/last.log" | sed 's/^/      | /'; }
setdir() { find "$WORK/bk/sets" -maxdepth 1 -type d -name 'set-*' 2>/dev/null | sort | tail -n1; }
idxs() { find "$(setdir)" -maxdepth 1 -name 'idx-*.wtbi' -printf '%f\n' 2>/dev/null | sort; }
in_vol() {   # in_vol VOLUME PYTHON… — read-only python on a stopped volume (counts)
  local v="$1"; shift
  docker run --rm --network none --user 10001:10001 --entrypoint python3 -v "$v:/data:ro" "$IMG" -c "$@"
}
SESS_COUNT='import sqlite3; c=sqlite3.connect("file:/data/webterm.db?mode=ro&immutable=1", uri=True); print(c.execute("select count(*) from sessions").fetchone()[0], c.execute("select count(*) from tx_files").fetchone()[0])'

# ── 1. volumul: boot real, apoi N înregistrări (jumătate v1, jumătate v2) şi una deschisă ─────────
echo "── seed: $N recordings (v1 + v2) and one open"
docker volume create $VOL >/dev/null
app_up $APP $VOL "$IMG" && ok "app booted on a fresh protected volume" || { no "app did not boot"; exit 1; }
docker stop $APP >/dev/null
SEED=$(cat <<'PY'
import asyncio, json, os, sqlite3, sys, time
from app import config, erasure as er, keys, txstore as ts
n = int(sys.argv[1])
res = keys.boot("/data", os.environ)
ring = res.keyring
con = sqlite3.connect(str(config.DB_PATH), isolation_level=None)
LINE = "drwxr-xr-x 2 root root 4096 Nov 30 12:00 %s\r\n"
async def rec(st, k, close=True):
    sid = os.urandom(16).hex()
    con.execute("INSERT INTO sessions(id, host_id, title, state, created, rows, cols) VALUES(?,?,?,?,?,?,?)",
                (sid, 1, "seed-%d" % k, "live", time.time(), 24, 80))
    r = await st.start_recorder(sid, track_agent=False)
    r.feed_cast_only(b'{"version": 2, "width": 80, "height": 24}\n', at=r.received)
    for i in range(6):
        o = "".join(LINE % os.urandom(6).hex() for _ in range(40)).encode() * 4
        r.feed(o, json.dumps([0.1 * i, "o", o.decode()]).encode() + b"\n", at=r.received)
        await r.checkpoint()
    if close:
        await r.close()
        con.execute("UPDATE sessions SET state='closed', closed_at=? WHERE id=?", (time.time(), sid))
async def main():
    k = 0
    for comp, cnt in (("0", n // 2), ("1", n - n // 2)):
        st = ts.Store(transcripts_dir=config.TRANSCRIPT_DIR, kwk=ring.kwk, installation_id=ring.installation_id,
                      real_volume=True, env=dict(os.environ, WEBTERM_TX_COMPRESS=comp))
        await er.boot(st)
        await st.recover()
        for _ in range(cnt):
            await rec(st, k); k += 1
        if comp == "1":
            await rec(st, k, close=False)       # cea deschisă: nesigilată, în afara oricărui set
        await st.shutdown(); st.close(); er.reset()
asyncio.run(main())
res.lock.release()
print("seed-ok")
PY
)
if docker run --rm --network none --user 10001:10001 --entrypoint python3 -v $VOL:/data \
     -v "$WORK/keys:/run/wtkeys:ro" -e WEBTERM_MASTER_KEY_FILE=/run/wtkeys/master.key -e WEBTERM_TX_RECORDINGS=1 \
     "$IMG" -c "$SEED" "$N" >"$WORK/seed.log" 2>&1 && grep -q seed-ok "$WORK/seed.log"; then ok "seeded $N recordings"
else no "seed failed"; tail -n 8 "$WORK/seed.log"; exit 1; fi
echo "      sessions/tx_files: $(in_vol $VOL "$SESS_COUNT")"
docker start $APP >/dev/null; healthy $APP || no "app did not come back after the seed"

# ── 2. referinţa single-file, apoi trei rulări set KEEP=2 (app pornit: helperul viu .ctl) ─────────
# H1 (review faza 5): pe o instalare single, timerul restore test-ului nu face nimic: niciun container,
# niciun chown, nicio stare
echo "── the verify timer on a default (single) install"
b0=$(stat -c %u:%g:%a "$WORK/bk"); c0=$(docker ps -aq | wc -l)
if LAYOUT=single WEBTERM_BACKUP_STATE_DIR="$WORK/state-h1" bk $VOL $APP --verify-set --if-due \
   && grep -q 'nothing to do' "$WORK/last.log" && [ "$(stat -c %u:%g:%a "$WORK/bk")" = "$b0" ] \
   && [ ! -e "$WORK/state-h1" ] && [ ! -e "$WORK/bk/sets" ] && [ "$(docker ps -aq | wc -l)" = "$c0" ]; then
  ok "verify timer, layout single → exit 0, no container, no chown, no state"
else no "verify timer on a single install"; last; fi

echo "── single file vs set (app running, KEEP=2)"
s0=$(date +%s.%N)
LAYOUT=single bk $VOL $APP && ok "single-file backup" || { no "single-file backup"; last; }
s1=$(date +%s.%N)
SINGLE=$(find "$WORK/bk" -maxdepth 1 -name 'webterm-*.wtbk' -printf '%s\n' | head -n1)
echo "      single file: ${SINGLE:-?} bytes, $(secs "$s0" "$s1") s"
for r in 1 2 3; do
  b0=$(du -sb "$WORK/bk" | cut -f1); s0=$(date +%s.%N)
  if bk $VOL $APP && grep -q 'backup set: committed' "$WORK/last.log"; then ok "set run $r committed"; else no "set run $r"; last 6; fi
  s1=$(date +%s.%N); b1=$(du -sb "$WORK/bk" | cut -f1)
  echo "      run $r: +$((b1 - b0)) bytes on disk, $(secs "$s0" "$s1") s, $(grep -o 'objects-new: [0-9]*\|bytes-new: [0-9]*' "$WORK/last.log" | tr '\n' ' ')"
done
[ "$(idxs | wc -l)" -ge 2 ] && ok "KEEP=2 → $(idxs | wc -l) indexes kept" || no "indexes: $(idxs | tr '\n' ' ')"
[ -z "$(find "$WORK/bk" -maxdepth 1 -name 'webterm-*.wtbk')" ] && ok "the single file was rotated once the set held KEEP indexes" \
  || no "single files left: $(find "$WORK/bk" -maxdepth 1 -name 'webterm-*.wtbk' | wc -l)"
# H2: $OUT rămâne al root-ului; doar sets/ e al uid-ului gateway-ului
[ "$(stat -c %u:%a "$WORK/bk")" = 0:700 ] && [ "$(stat -c %u:%a "$WORK/bk/sets")" = 10001:700 ] \
  && ok "backup dir root 0700, sets/ gateway uid 0700" || no "owners: $(stat -c %u:%a "$WORK/bk" "$WORK/bk/sets" | tr '\n' ' ')"
echo "      set on disk: $(du -sb "$(setdir)" | cut -f1) bytes, objects $(find "$(setdir)/objects" -name '*.wtbo' | wc -l)"

# ── 3. kill -9 la fiecare pas (scriitorul ucis la momente diferite), apoi o rulare normală ────────
echo "── kill -9 during the writer"
for d in 0.3 0.8 1.5 2.5 4; do
  # o sesiune proprie: kill -9 pe tot grupul (backup.sh, ajutoarele lui), ca un `kill -9` real
  setsid bash -c "$(declare -f bk); BK='$BK' WORK='$WORK' bk $VOL $APP" & pid=$!
  sleep "$d"
  kill -9 -- "-$pid" 2>/dev/null; wait "$pid" 2>/dev/null
  # un `docker run` ucis NU opreşte containerul lui: ajutorul (scriitorul) ucis şi el, ca la un crash
  # al maşinii; până dispare, lacătul setului îl ţine (o rulare nouă e refuzată: corect)
  # doar ajutoarele etichetate de backup.sh pentru volumul de test (eticheta exactă): nimic altceva
  for _ in $(seq 1 20); do
    left=$(docker ps -q --filter "label=webterm.bk.volume=$VOL")
    [ -z "$left" ] && break
    printf '%s\n' "$left" | xargs docker kill -s KILL >/dev/null 2>&1
    sleep 1
  done
  if bk $VOL $APP && grep -q 'backup set: committed' "$WORK/last.log"; then ok "killed at ${d}s → the next run commits"
  else no "after the kill at ${d}s"; last 14; fi
done
if bk $VOL $APP --verify-set && grep -q ':ok' "$WORK/last.log" && ! grep -q structural "$WORK/last.log"; then
  ok "whole-set restore test after the kills: every index ok ($(idxs | wc -l))"
else no "verify-set after the kills"; last 6; fi
[ -z "$(find "$(setdir)/.tmp" -mindepth 1 2>/dev/null)" ] && ok "no temporary files left in the set" || no ".tmp not empty"

# ── 4. sistem de fişiere mic: spaţiu şi inode-uri ─────────────────────────────────────────────────
echo "── size- and inode-limited backup filesystem"
mkdir -p "$SMALL"
# mode=0700: rădăcina implicită a unui tmpfs e 1777 (scriibilă de toți, sticky), iar backup.sh refuză
# un director de backup scriibil de alții (H1, audit 2026-12-05) — fără mode verificările de mai jos
# treceau prin acel refuz, nu prin cel de spațiu / inode-uri pe care îl caută
mount -t tmpfs -o mode=0700,size=2m,nr_inodes=4096 tmpfs "$SMALL"
if WEBTERM_BACKUP_DIR="$SMALL" WEBTERM_BACKUP_STATE_DIR="$WORK/state-small" bk $VOL $APP; then no "a 2 MiB backup fs accepted the set"
elif grep -q 'not enough space in the backup directory' "$WORK/last.log"; then ok "a 2 MiB backup fs → refused for space"
else no "a 2 MiB backup fs refused for another reason"; last 4; fi
[ -z "$(find "$SMALL" -name 'idx-*' 2>/dev/null)" ] && ok "…no index published there" || no "an index appeared on the small fs"
umount "$SMALL"
# 4 GiB: peste rezerva minimă (HEADROOM_MIN = 1 GiB), ca refuzul să vină de la inode-uri; 20 de
# inode-uri < INODE_SLACK (16) + directoarele unui set nou + cel puțin un obiect + cele deja folosite
mount -t tmpfs -o mode=0700,size=4g,nr_inodes=20 tmpfs "$SMALL"
if WEBTERM_BACKUP_DIR="$SMALL" WEBTERM_BACKUP_STATE_DIR="$WORK/state-small" bk $VOL $APP; then no "a 20-inode backup fs accepted the set"
elif grep -q 'not enough free inodes in the backup directory' "$WORK/last.log"; then ok "a 20-inode backup fs → refused for inodes"
else no "a 20-inode backup fs refused for another reason"; last 4; fi
[ -z "$(find "$SMALL" -name 'idx-*' 2>/dev/null)" ] && ok "…no index published there" || no "an index appeared on the inode-limited fs"
umount "$SMALL"

# ── 5. restore: cel mai nou şi cel mai vechi index, pe acelaşi volum şi pe unul nou ───────────────
echo "── restore newest / oldest, same and fresh volume"
NEWEST="$(setdir)/$(idxs | tail -n1)" OLDEST="$(setdir)/$(idxs | head -n1)"
want=$(in_vol $VOL "$SESS_COUNT" 2>/dev/null || true)
if rs $VOL $APP --verify "$NEWEST" && grep -q 'restore test OK' "$WORK/last.log"; then ok "restore --verify newest"; else no "restore --verify newest"; last; fi
s0=$(date +%s.%N)
if rs $VOL $APP "$OLDEST" && healthy $APP; then ok "restore oldest on the same volume ($(secs "$s0" "$(date +%s.%N)") s), app healthy"
else no "restore oldest (same volume)"; last 6; fi
if rs $VOL $APP "$NEWEST" && healthy $APP; then ok "restore newest on the same volume, app healthy"; else no "restore newest (same volume)"; last 6; fi
docker volume create $VOL2 >/dev/null
app_up $APP2 $VOL2 "$IMG" || no "second app did not boot"
if rs $VOL2 $APP2 "$OLDEST" && healthy $APP2; then ok "restore oldest on a fresh volume, app healthy"; else no "restore oldest (fresh volume)"; last 6; fi
if rs $VOL2 $APP2 "$NEWEST" && healthy $APP2; then ok "restore newest on a fresh volume, app healthy"; else no "restore newest (fresh volume)"; last 6; fi
docker stop $APP2 >/dev/null
got=$(in_vol $VOL2 "$SESS_COUNT" 2>/dev/null || true)
echo "      sessions/tx_files source(at restore time) $want → fresh volume $got"
docker rm -f $APP2 >/dev/null

# ── 6. index pierdut: cel din mijloc, apoi cel mai nou ───────────────────────────────────────────
echo "── a lost index"
KEEP=3 bk $VOL $APP; KEEP=3 bk $VOL $APP
mapfile -t I < <(idxs)
if [ "${#I[@]}" -ge 3 ]; then
  MID="${I[1]}"; MSEQ=$((10#$(printf '%s' "$MID" | sed -n 's/^idx-\([0-9]*\)-.*/\1/p')))
  rm -f "$(setdir)/$MID"
  KEEP=3 bk $VOL $APP
  if grep -q 'retention held' "$WORK/last.log"; then ok "lost middle index (seq $MSEQ) → committed, retention held (pinned doubt)"
  else no "lost middle index"; last 6; fi
  rs $VOL $APP --verify "$(setdir)/$(idxs | tail -n1)" && ok "…the newest index still restores (test)" || { no "newest after the loss"; last; }
  if KEEP=3 bk $VOL $APP --set-gc --accept-loss "$MSEQ" && grep -q 'gc: ok' "$WORK/last.log"; then ok "--set-gc --accept-loss $MSEQ → gc ok"
  else no "--accept-loss"; last 14; fi
  KEEP=3 bk $VOL $APP && ! grep -q 'retention held' "$WORK/last.log" && ok "…the next run's retention runs again" || { no "retention after accept"; last 6; }
  mapfile -t I < <(idxs)
  NEW="${I[-1]}"; NSEQ=$((10#$(printf '%s' "$NEW" | sed -n 's/^idx-\([0-9]*\)-.*/\1/p')))
  rm -f "$(setdir)/$NEW"
  if KEEP=3 bk $VOL $APP && grep -q 'retention held' "$WORK/last.log"; then ok "lost newest index (seq $NSEQ) → next run commits, retention held"
  else no "lost newest index"; last 6; fi
  KEEP=3 bk $VOL $APP --set-gc --accept-loss "$NSEQ" >/dev/null && ok "…acknowledged with --accept-loss $NSEQ" || { no "accept newest"; last 6; }
else
  no "fewer than 3 indexes for the loss test: ${I[*]}"
fi

# ── 7. rotaţia cheii master, apoi testul întregului set ──────────────────────────────────────────
echo "── master key rotation, then the whole-set restore test"
docker stop $APP >/dev/null
head -c 32 /dev/urandom | base64 > "$WORK/keys/master2.key"
chown 10001:10001 "$WORK/keys/master2.key"; chmod 400 "$WORK/keys/master2.key"
ROT='import base64, os
from app import keys
lock = keys.acquire_lock("/data")
rd = lambda p: base64.b64decode(open(p, "rb").read().strip())
keys.rotate_master_key(lock, rd("/run/wtkeys/master.key"), rd("/run/wtkeys/master2.key"), "/run/wtkeys/master2.key")
lock.release(); print("rotated")'
if docker run --rm --network none --user 10001:10001 --entrypoint python3 -v $VOL:/data -v "$WORK/keys:/run/wtkeys:ro" \
     "$IMG" -c "$ROT" 2>&1 | grep -q rotated; then ok "master key rotated"; else no "rotation failed"; fi
docker rm -f $APP >/dev/null
app_up $APP $VOL "$IMG" master2.key || no "app did not boot with the new key"
bk $VOL $APP && ok "a set run after the rotation" || { no "set run after rotation"; last 6; }
if bk $VOL $APP --verify-set; then ok "whole-set test after the rotation passes: $(grep -o 'verify-set: .*' "$WORK/last.log" | cut -c1-200)"
else no "whole-set test after rotation"; last 6; fi
grep -q 'needs-original-key' "$WORK/last.log" && ok "…older indexes report needs-original-key (not a failure)" \
  || echo "      (no index needed the original key: $(grep -o 'verify-set: .*' "$WORK/last.log" | cut -c1-160))"

# ── 8. scriptul nou pe o imagine veche ─────────────────────────────────────────────────────────────
if [ -n "$OLD_IMG" ]; then
  echo "── the new scripts on an old image ($OLD_IMG)"
  docker volume create $VOL3 >/dev/null
  if app_up $APP3 $VOL3 "$OLD_IMG"; then
    if rs $VOL3 $APP3 --verify "$NEWEST"; then no "restore.sh of a set index on the old image"
    else grep -q 'older than these host scripts' "$WORK/last.log" && ok "restore.sh of a set index on the old image → refused" || { no "old image refusal text"; last; }; fi
    LAYOUT=set WEBTERM_BACKUP_DIR="$WORK/bk-old" WEBTERM_BACKUP_STATE_DIR="$WORK/state-old" bk $VOL3 $APP3
    grep -q 'cannot write backup sets' "$WORK/last.log" && [ -n "$(find "$WORK/bk-old" -name 'webterm-*.wtbk')" ] \
      && ok "backup.sh LAYOUT=set on the old image → one archive, with the reason" || { no "old image backup"; last 6; }
  else no "old image app did not boot"; fi
fi

echo "BSET-SUMMARY pass=$PASS fail=$FAIL"
[ "$FAIL" = 0 ]
