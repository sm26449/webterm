# The bundled MQTT broker (optional, 3.9)

EverShell can publish its alert state and security events to an MQTT 5 broker (Settings → Alert
delivery → **Event publishing (MQTT)**, see [docs/ALERTS.md](../../docs/ALERTS.md#event-publishing-mqtt)).
You can use any broker you already run (an *external* broker, below), or this one: an
[Eclipse Mosquitto](https://mosquitto.org/) 2.0 container that ships with the install, behind the
compose profile `mqtt`. Design: [docs/design/EVENT-PUBLISHING.md §14](../../docs/design/EVENT-PUBLISHING.md#14-compose-and-the-bundled-broker-review-m6-s-m5).

What it is, on purpose:

- **TLS only**: one listener, `mqtts://mosquitto:8883`, with a certificate from a private CA made
  for this install. There is no plain 1883 listener and no anonymous access.
- **Dynamic Security, read-only**: three accounts, each **bound to its client id**, default access
  *deny* for publish, receive, subscribe and unsubscribe:

  | Account | Client id | May |
  |---|---|---|
  | `evershell` | `evershell-<id>` | publish on `evershell/<id>/#`, nothing else (EverShell reads nothing back) |
  | `consumer-s` | `<consumer>-s` | subscribe to / receive `evershell/<id>/#` (a consumer's snapshot session) |
  | `consumer-e` | `<consumer>-e` | the same (a consumer's events session) |

  `<id>` is the deployment id (Settings shows it), `<consumer>` defaults to `klopot-evershell`.
  No account may use another one's client id, so a consumer can neither publish nor displace the
  publisher. Nobody gets `$SYS/#` or `$CONTROL/#`; there is no admin account, so nothing can change
  the accounts while the broker runs.
- **Private networks only**: no published port and no labels (Traefik never routes to it). The app
  talks to it on the internal network `mqtt`; consumers join the internal network `mqtt-clients`,
  where they reach the broker and nothing else of the app.
- **Bounded**: 512 KiB packets, 32 connections, 1 000 queued messages / 16 MiB per client, 128 MiB
  of message memory, a 192 MiB container.

## Set it up

```sh
cd /opt/webterm
sudo ./deploy.sh --with-mqtt                       # or: install.sh … --with-mqtt
#   --mqtt-name mqtt.lan --mqtt-name 192.0.2.10    extra names / IPs in the broker certificate
```

This adds `mqtt` to `COMPOSE_PROFILES` in `.env` (next to `authentik`, if you use it) and, **once
per install**, runs `python -m app.admin mqtt-provision` in a throwaway container of the WebTerm
image (no network, no access to the data volume or the master key). It writes:

| Path (under `secrets/`) | Owner, mode | What |
|---|---|---|
| `mosquitto/ca/ca.key`, `ca.crt` | root, 0400 / 0444 (dir 0700) | the private CA (10 years). **Mounted nowhere.** |
| `mosquitto/broker/` | uid 1883, dir 0500 | `server.crt`, `server.key` (0400, 2 years), `dynamic-security.json` (0400, salted PBKDF2-SHA512 hashes only) — mounted read-only into `mosquitto` |
| `mosquitto/consumers/` | root, 0700 | `consumer-s.password`, `consumer-e.password`, `ca.pem` — give these to your consumer |
| `mosquitto/provision.json` | root, 0600 | the deployment id, the consumer name, the certificate names (no secret) |
| `mqtt-client/` | uid 10001, dir 0700 | `url`, `username`, `password`, `ca.pem`, `id` — mounted read-only into `app` at `/run/webterm-mqtt` |

Passwords are 256-bit random values, written to their files and never printed, logged or put on a
command line. The command prints file paths and the deployment id only.

**Publishing stays off.** An Owner opens Settings → Alert delivery → Event publishing (MQTT),
chooses **Use the bundled broker**, and turns publishing on (re-authentication required). The app
re-reads `secrets/mqtt-client/` at every connection, so rotating the credential (below) takes
effect without touching Settings.

`secrets/mqtt-client/` exists on every install, even without the profile (`deploy.sh`,
`upgrade.sh` and `install.sh` create it empty, 0700, owned by 10001): an empty directory means
"no bundled broker". `upgrade.sh` never creates secrets: with `mqtt` in `COMPOSE_PROFILES` but no
`secrets/mosquitto/`, it refuses and prints the command to run.

## Manual maintenance (3.9.0)

Automated renewal and rotation come later. Until then:

```sh
cd /opt/webterm
IMG=$(sudo docker compose -f docker-compose.prod.yml config --images | grep -m1 /webterm)
# only the two directories it writes are mounted, never the rest of secrets/
prov() { sudo docker run --rm --network none --user 0:0 --entrypoint python3 \
           -v "$PWD/secrets/mosquitto:/out/mosquitto" -v "$PWD/secrets/mqtt-client:/out/mqtt-client" \
           "$IMG" -m app.admin mqtt-provision --out /out "$@"; }

# the broker certificate (2 years; System health warns 30 days before): same CA, new key
prov --renew-cert [--mqtt-name another.name]
sudo docker compose -f docker-compose.prod.yml restart mosquitto

# new passwords for the three accounts
prov --rotate
sudo docker compose -f docker-compose.prod.yml restart mosquitto
# then hand the new secrets/mosquitto/consumers/*.password to your consumer
```

The app picks up the rotated password at its next connection (the restart drops the current one).

### After a "separate copy" decision

When a restored instance is declared a **separate copy** in Settings, it gets a new deployment id
and publishing turns off. The bundled broker still has its accounts bound to the old id, so it
refuses the copy until you re-bind it:

```sh
prov --mqtt-reprovision --mqtt-id <new id from Settings>
#   → refuses, and prints the id it would revoke:
prov --mqtt-reprovision --mqtt-id <new id> --mqtt-revoke-id <old id>
sudo docker compose -f docker-compose.prod.yml restart mosquitto
```

Re-provisioning **revokes the old id's publisher** on this broker. Do it only on a broker the
original instance no longer uses. A copy that runs at the same time as the original needs its own
install directory, compose project and broker, never a re-provisioning of the original's.

## Connecting a consumer (Klopot, Home Assistant, Node-RED…)

Consumers need `mqtts://mosquitto:8883`, the CA (`secrets/mosquitto/consumers/ca.pem`), the
account `consumer-s` / `consumer-e` with its password, and the bound client id `<consumer>-s` /
`<consumer>-e`. They subscribe to `evershell/<id>/#` (topics and payloads:
[docs/ALERTS.md](../../docs/ALERTS.md#event-publishing-mqtt), Klopot:
[docs/design/KLOPOT-MQTT-INPUT.md](../../docs/design/KLOPOT-MQTT-INPUT.md)).

**On the same host**, join the clients network (`<project>` is the compose project, `webterm` for
`/opt/webterm`):

```yaml
# in the consumer's compose file
services:
  klopot:
    networks: [evershell-mqtt]
networks:
  evershell-mqtt:
    external: true
    name: webterm_mqtt-clients
```

The consumer reaches the broker on `mosquitto:8883` and nothing of the app (the app is not on that
network). **Never add Traefik labels** to a consumer or a broker container on this host.

**From another host**, publish 8883 on a LAN address with a compose override that you keep next to
the install (never 1883, never through Traefik), and add that address to the certificate:

```yaml
# docker-compose.override.yml (yours; not managed by upgrade.sh)
services:
  mosquitto:
    ports: ["192.0.2.10:8883:8883"]
```

```sh
prov --renew-cert --mqtt-name 192.0.2.10
sudo docker compose -f docker-compose.prod.yml -f docker-compose.override.yml up -d mosquitto
```

The internal networks stay internal: the published port is the only way in.

### Another consumer

The bundled broker has one consumer identity (two sessions). For a second consumer, point it at the
same `consumer-s` / `consumer-e` only if it can use different client ids; otherwise run your own
broker (below), where you can create as many read-only accounts as you need.

## An external broker instead

Leave the profile off. In Settings choose **Custom broker** and give an `mqtts://host[:port]` URL,
an account that may **publish with retain** on `<prefix>/<id>/#` (MQTT 5, QoS 1, Message Expiry),
and the CA bundle if the broker's certificate is private. Settings prints the exact topic lines to
paste into your broker's ACL. Bind the client id `evershell-<id>` to that account where the broker
supports it; a Mosquitto *file* ACL cannot, Dynamic Security can.

## Backup

`mosquitto-data` needs no backup: the snapshot is re-sent within a second of the next connection
and events are transient. `secrets/mosquitto/` and `secrets/mqtt-client/` are part of the install
directory, like the other secrets.
