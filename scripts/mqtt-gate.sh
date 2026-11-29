#!/usr/bin/env bash
# Poarta `mqtt` (3.9, docs/design/EVENT-PUBLISHING.md §15.2): brokerul inclus REAL, nu simulat.
#
#   scripts/mqtt-gate.sh <imaginea WebTerm>        (ci-local.sh mqtt o cheamă cu $IMG; CI cu webterm-smoke:ci)
#
# Rulează Mosquitto-ul fixat în docker-compose.prod.yml, cu deploy/mosquitto/mosquitto.conf şi
# fişierul Dynamic Security făcut de `app.admin mqtt-provision` (exact calea lui install.sh), plus
# aplicaţia din imagine cu sursa „broker inclus”. Doar containere wtci-mqtt-* de unică folosinţă, pe
# reţele docker private: NICIUN port publicat, NICIO etichetă (Traefik-ul de producţie de pe host
# citeşte orice container etichetat — 2026-11-19). Nu atinge nimic din /opt/webterm.
#
# Verifică: TLS (refuzuri), legarea client id-ului pentru TOATE conturile, drepturile efective
# (default deny, 0x87), Will la DISCONNECT 0x04, limitele de pachet, Message Expiry, conectarea
# aplicaţiei + snapshot + eveniment + test, rotaţia credenţialelor (fişierele gestionate recitite),
# oprirea curată, reţelele (broker fără rută în afară, app cu ruta implicită neschimbată, un consumator
# nu vede aplicaţia), fişierul Dynamic Security nescris de plugin, refuzul re-provizionării fără
# --mqtt-revoke-id, nicio parolă în ieşirea provizionării.
set -uo pipefail

IMG=${1:?usage: mqtt-gate.sh <webterm image>}
REPO=$(cd "$(dirname "$0")/.." && pwd)
MOSQ=$(grep -m1 -o 'docker.io/library/eclipse-mosquitto:[^ ]*@sha256:[0-9a-f]\{64\}' "$REPO/docker-compose.prod.yml")
N=wtci-mqtt; NC=wtci-mqtt-clients; NX=wtci-mqtt-ext
B=wtci-mqtt-broker; A=wtci-mqtt-app; VOL=wtci-mqtt-data
WORK=$(mktemp -d "${TMPDIR:-/tmp}/wtci-mqtt.XXXXXX")
pass=0; fail=0

ok() { printf '  PASS %s\n' "$*"; pass=$((pass+1)); }
no() { printf '  FAIL %s\n' "$*"; fail=$((fail+1)); }
cleanup() {
  docker rm -f $B $A wtci-mqtt-driver >/dev/null 2>&1 || true
  docker network rm $N $NC $NX >/dev/null 2>&1 || true
  docker volume rm $VOL >/dev/null 2>&1 || true
  # fişierele provizionate sunt ale lui root / 1883 / 10001: le şterge un container, nu userul CI-ului
  docker run --rm --network none --user 0:0 --entrypoint sh -v "$WORK:/w" "$IMG" -c 'rm -rf /w/* /w/.[!.]*' \
    >/dev/null 2>&1 || true
  rmdir "$WORK" 2>/dev/null || true
}
trap cleanup EXIT
[ -n "$MOSQ" ] || { echo "the Mosquitto pin (image@sha256) is missing from docker-compose.prod.yml" >&2; exit 2; }
docker image inspect "$IMG" >/dev/null 2>&1 || { echo "image $IMG missing: run the build step first" >&2; exit 2; }

prov() {  # app.admin mqtt-provision într-un container de unică folosinţă, fără reţea (ca install.sh)
  mkdir -p "$WORK/secrets/mosquitto" "$WORK/secrets/mqtt-client"
  # ca deploy.sh (review L8): doar cele două directoare scrise, nu tot secrets/
  docker run --rm --network none --user 0:0 --entrypoint python3 \
    -v "$WORK/secrets/mosquitto:/out/mosquitto" -v "$WORK/secrets/mqtt-client:/out/mqtt-client" "$IMG" \
    -m app.admin mqtt-provision --out /out "$@"
}
drive() {  # $1 = reţeaua, restul = pasul driver-ului (scripts/mqtt-gate.py) în imaginea WebTerm
  local net=$1; shift
  docker run --rm --network "$net" --user 0:0 --entrypoint python3 \
    -v "$REPO/scripts/mqtt-gate.py:/gate.py:ro" -v "$WORK/secrets:/p:ro" \
    -e GATE_APP_MQTT_IP="${APP_MQTT_IP:-}" "$IMG" /gate.py "$@"
}
has_default_route() { docker exec "$1" cat /proc/net/route 2>/dev/null | awk 'NR>1 && $2=="00000000"{f=1} END{exit !f}'; }
sha() { docker run --rm --network none --user 0:0 --entrypoint sha256sum -v "$WORK/secrets:/p:ro" "$IMG" \
          /p/mosquitto/broker/dynamic-security.json | cut -d' ' -f1; }

echo "── provisioning (app.admin mqtt-provision, offline)"
mkdir -p "$WORK/secrets"
if prov --mqtt-name "$B" >"$WORK/prov.log" 2>&1; then ok "mqtt-provision"; else no "mqtt-provision"; cat "$WORK/prov.log"; exit 1; fi
# nicio parolă în ieşire: fiecare fişier de parolă căutat ca text fix în log
if docker run --rm --network none --user 0:0 --entrypoint sh -v "$WORK:/w:ro" "$IMG" -c \
     'for f in /w/secrets/mqtt-client/password /w/secrets/mosquitto/consumers/*.password; do grep -qF -f "$f" /w/prov.log && exit 1; done; exit 0'; then
  ok "the provisioning output names files only (no password)"
else no "a password appears in the provisioning output"; fi
if prov >/dev/null 2>&1; then no "a second provisioning was not refused"
else ok "a second provisioning is refused (once per install)"; fi
NEWID=abcdefghijklmnopqrstuvwxyz
OUTP=$(prov --mqtt-reprovision --mqtt-id "$NEWID" 2>&1); rc=$?
OLDID=$(docker run --rm --network none --user 0:0 --entrypoint cat -v "$WORK/secrets:/p:ro" "$IMG" /p/mqtt-client/id)
if [ $rc = 2 ] && printf '%s' "$OUTP" | grep -q -- "--mqtt-revoke-id $OLDID"; then
  ok "reprovisioning without --mqtt-revoke-id is refused and names the id it would revoke"
else no "reprovisioning without --mqtt-revoke-id was not refused (rc=$rc)"; fi
perm=$(docker run --rm --network none --user 0:0 --entrypoint sh -v "$WORK/secrets:/p:ro" "$IMG" -c \
  'stat -c "%a %u" /p/mosquitto/broker /p/mosquitto/broker/server.key /p/mosquitto/broker/dynamic-security.json /p/mosquitto/ca/ca.key /p/mqtt-client /p/mqtt-client/password | tr "\n" ","')
[ "$perm" = "500 1883,400 1883,400 1883,400 0,700 10001,400 10001," ] && ok "permissions (broker 0500/0400 uid 1883, CA key 0400 root, client 0700/0400 uid 10001)" \
  || no "permissions: $perm"

echo "── networks and the broker"
docker network create --internal $N >/dev/null && docker network create --internal $NC >/dev/null \
  && docker network create $NX >/dev/null || { no "networks"; exit 1; }
docker volume create $VOL >/dev/null
docker run -d --name $B --network $N --network-alias mosquitto --user 1883:1883 --read-only \
  --cap-drop ALL --security-opt no-new-privileges:true --memory 128m --pids-limit 64 \
  -v "$REPO/deploy/mosquitto/mosquitto.conf:/mosquitto/config/mosquitto.conf:ro" \
  -v "$WORK/secrets/mosquitto/broker:/mosquitto/secrets:ro" -v "$VOL:/mosquitto/data" "$MOSQ" >/dev/null \
  && docker network connect --alias mosquitto $NC $B || { no "broker container"; exit 1; }
for _ in $(seq 1 30); do docker logs $B 2>&1 | grep -q 'running' && break; sleep 1; done
docker logs $B 2>&1 | grep -q 'running' && ok "the pinned Mosquitto starts with the shipped config and the provisioned Dynamic Security file" \
  || { no "broker did not start"; docker logs $B 2>&1 | tail -20; exit 1; }
SHA0=$(sha)
[ "$(docker inspect -f '{{json .HostConfig.PortBindings}}' $B)" = "{}" ] && ok "the broker publishes no port" || no "the broker publishes a port"
docker inspect -f '{{json .Config.Labels}}' $B | grep -qi traefik && no "the broker has a traefik label" || ok "the broker has no traefik label"
[ "$(docker network inspect -f '{{.Internal}}' $N)" = true ] && [ "$(docker network inspect -f '{{.Internal}}' $NC)" = true ] \
  && ok "both MQTT networks are internal" || no "an MQTT network is not internal"
has_default_route $B && no "the broker has a route out" || ok "the broker has no route out"

echo "── raw protocol checks (pinned paho ↔ pinned Mosquitto)"
drive $NC raw && ok "raw protocol checks" || no "raw protocol checks"

echo "── the app with the bundled broker (managed source)"
docker run -d --name $A --network $NX -e WEBTERM_KEY_IN_VOLUME=1 -e WEBTERM_SETUP_TOKEN=mqtt-gate-token \
  -e WEBTERM_PUBLIC_URL=http://$A:8000 -e WEBTERM_UPDATE_CHECK=0 -e WEBTERM_CERT_CHECK=0 \
  -v "$WORK/secrets/mqtt-client:/run/webterm-mqtt:ro" "$IMG" >/dev/null || { no "app container"; exit 1; }
has_default_route $A; R0=$?
docker network connect $N $A
has_default_route $A; R1=$?
[ $R0 = 0 ] && [ $R1 = 0 ] && ok "the app keeps its default route with the internal network attached" \
  || no "the app's default route changed (before=$R0 after=$R1)"
_st=starting
for _ in $(seq 1 45); do _st=$(docker inspect -f '{{.State.Health.Status}}' $A 2>/dev/null); [ "$_st" = healthy ] && break; sleep 2; done
[ "$_st" = healthy ] || { no "app not healthy ($_st)"; docker logs $A 2>&1 | tail -20; exit 1; }
APP_MQTT_IP=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$N\").IPAddress}}" $A)
drive $NC consumer-prep && ok "consumer session prepared" || no "consumer session"
drive $NX api-enable && ok "app: enable + test + event" || no "app: enable + test + event"
drive $NC consumer-check && ok "consumer sees status, snapshot, events" || no "consumer view"

echo "── rotation: --rotate, broker restart, the app follows the managed files"
prov --rotate >/dev/null 2>&1 && ok "mqtt-provision --rotate" || no "mqtt-provision --rotate"
docker restart $B >/dev/null
SHA0=$(sha)                              # rotaţia a rescris fişierul; de acum nu-l mai scrie nimeni
# volumul de date: scriibil de 1883 fără niciun chown (un volum nou ia proprietarul din imagine) —
# la oprire brokerul îşi salvează baza de date persistentă acolo
if docker run --rm --network none --entrypoint sh -v "$VOL:/d:ro" "$MOSQ" -c 'test -s /d/mosquitto.db' \
   && ! docker logs $B 2>&1 | grep -qi 'error saving'; then
  ok "the broker's data volume is writable by uid 1883 (mosquitto.db saved at the restart)"
else no "the broker could not save its persistence database"; fi
docker network connect $NX "$(docker create --network $NC --user 0:0 --entrypoint python3 \
  -v "$REPO/scripts/mqtt-gate.py:/gate.py:ro" -v "$WORK/secrets:/p:ro" --name wtci-mqtt-driver "$IMG" /gate.py after-rotate)"
docker start -a wtci-mqtt-driver && ok "the app reconnects with the rotated credential" || no "after rotation"
docker rm -f wtci-mqtt-driver >/dev/null 2>&1

echo "── clean stop"
docker stop -t 15 $A >/dev/null
drive $NC after-stop && ok "clean stop: offline / shutdown" || no "clean stop"
echo "── the Will when the app dies without a DISCONNECT (docker kill)"
docker start $A >/dev/null
for _ in $(seq 1 45); do _st=$(docker inspect -f '{{.State.Health.Status}}' $A 2>/dev/null); [ "$_st" = healthy ] && break; sleep 2; done
docker network connect $NX "$(docker create --network $NC --user 0:0 --entrypoint python3 \
  -v "$REPO/scripts/mqtt-gate.py:/gate.py:ro" -v "$WORK/secrets:/p:ro" --name wtci-mqtt-driver "$IMG" /gate.py after-rotate)"
docker start -a wtci-mqtt-driver >/dev/null && ok "the app reconnects after a restart" || no "the app did not reconnect after a restart"
docker rm -f wtci-mqtt-driver >/dev/null 2>&1
docker kill $A >/dev/null
drive $NC after-kill && ok "docker kill: the broker publishes the Will" || no "Will after docker kill"
SHA1=$(sha)
[ "$SHA0" = "$SHA1" ] && ok "the plugin never wrote its read-only Dynamic Security file" || no "the Dynamic Security file changed"
printf 'MQTT-GATE-SUMMARY pass=%d fail=%d\n' "$pass" "$fail"
exit $((fail > 0 ? 1 : 0))
