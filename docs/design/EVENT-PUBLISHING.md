# Event publishing over MQTT (design, 3.9)

**Status:** design only, nothing implemented. Branch `feat/mqtt-events`. Replaces the Klopot
HTTP-push design (branch `archive/klopot-http-push-design`, `docs/design/KLOPOT.md`; reviews in
`.audit/2026-11-28-klopot-design-codex.md`). The Klopot consumer is specified in
[KLOPOT-MQTT-INPUT.md](KLOPOT-MQTT-INPUT.md).

EverShell keeps its alert system as it is (email, webhook, Web Push, in-app bell, per-user
preferences). **Event publishing** is one more destination, off by default, that publishes to an
MQTT broker:

- **state**: one retained topic per condition (host offline, a System health check, a backup, a
  certificate), so a consumer that subscribes sees the current picture at once;
- **events**: one-shots (security and account events), not retained, QoS 1, each with a unique id;
- **status**: whether this EverShell is connected, with a Last Will saying when it is not.

Klopot is one consumer among others (Home Assistant, Node-RED, Telegraf, scripts). EverShell knows
nothing about Klopot templates, episodes or keys.

Why this is simpler than the HTTP design: the broker's retained set *is* the remote state, and
EverShell can read it back. On every (re)connect it compares its own retained state with what it
observes now and publishes the difference. Reused from that design: the `KINDS` mapping,
observation points, typed fields and sentinel tests, canonical links, the restore receipt, the
permission model, the `*_encrypted` credential, HTTPS-only. Dropped: the episode ledger and
closure obligations, the outbox, Klopot A.1–A.4, destination generations, the hand-written HTTP
transport, the template pack.

## 1. Decisions

| Question | Decision |
|---|---|
| Protocol | **MQTT 5** for EverShell's connection (§7.1). Consumers may use 3.1.1 or 5. |
| Transport | `mqtts://` only, every network, verification always on; optional CA bundle that replaces the system store (§9.3). The bundled broker gets a generated private CA (§13). |
| `<id>` | Deployment id: 26 lower-case base32 characters (130 random bits), made on first enable; a copy gets a new one (§3.2, §11). |
| Recovery | A retained `{"state":"ok"}` with a **7-day message expiry**, not a tombstone (§4.4). |
| Reconcile | On every connect: read own `state/#` (bounded, completion marker), diff with truth, publish corrections, then `status = online` (§7.3). |
| ACL forbids the read | Write-only mode against a local **published set**, always kept as a cache, never an obligation (§7.4). |
| Broker down | Events queue **in memory** (1 000 / 2 MiB, drop-oldest); every loss counted and announced by an `events_lost` event (§8). |
| Library | **paho-mqtt 2.2.x** alone, under its BSD-3-Clause option, on the asyncio loop with a pinned dial (§9). |
| Payloads | Versioned (`v: 1`), typed allowlisted fields, local English text, ≤ 4 KiB; never secrets or terminal content. Host names on, account emails and client IPs **off** by default (§4). |
| Restore / clone | A restore receipt holds publishing (no connection at all) until an Owner says "replaces the original" or "separate copy" (new `<id>`) (§11). |
| Permissions | `settings.manage` + `stepup.reauth_for_access_change` for every change; Owner level for the hold decision (§10.3). |
| Bundled broker | Mosquitto, compose profile `mqtt`, pinned, auth + ACL + TLS, internal network, no Traefik labels, own volume, not backed up (§13). |

## 2. Scope

**3.9.0:** settings, routes, Settings card, `alerts.mqtt`; the link, reconcile and event queue;
state for host offline, System health, backup (local, off-host), TLS certificates; the events of
§5.2; the restore receipt and hold; candidate INV-15; the optional Mosquitto service.

**Later:** state for `resource` (in memory today), `update_refused`, `signing_locked`,
`host_key_changed`; client certificates to the broker; MQTT over WebSockets; a configurable `ok`
expiry; acknowledgements back from consumers; Romanian text.

**Separate item:** webhook hardening (pinned dial, no redirects / proxies, the grandfathering of
the HTTP design §8.5 and R3-M3). This design neither needs it nor changes the webhook.

## 3. Topics

### 3.1 Grammar (version 1)

```
prefix  = seg *2( "/" seg )                  ; 1–3 segments, default "evershell"
seg     = 1*32( a-z / 0-9 / "_" / "-" )      ; never starts with "$"
id      = 26( a-z / 2-7 )                    ; RFC 4648 base32, lower case
state   = prefix "/" id "/state/" family "/" subject
family  = "host_offline" | "health" | "backup" | "cert"
subject = host_offline: <host id, decimal>
        | health:       <syshealth check id, [a-z0-9._-]{1,40}>
        | backup:       "local" | "offhost"
        | cert:         <32 hex = first 128 bits of sha256(certificate name)>
event   = prefix "/" id "/events/" kind      ; a KINDS key, "test" or "events_lost"
status  = prefix "/" id "/status"
sync    = prefix "/" id "/sync/" 32HEXDIG    ; reconcile marker only (§7.3)
```

- Subjects are never free text (certificate names are hashed): no topic has `+`, `#`, an extra
  `/`, NUL or a leading `$`. Longest topic **179 bytes**; `mqttevents.topic()` asserts the grammar
  and a 256-byte cap.
- **Versioning:** a mapping change that alters a topic's meaning uses a new family name; the old
  one goes into `RETIRED_FAMILIES`, whose topics the reconcile withdraws.

### 3.2 The deployment id

`app_settings.mqtt_id`, from `secrets.token_bytes` the first time publishing is enabled. It names
this deployment on the broker (`PUBLIC_URL` is display only), is shown read-only in Settings with
the ACL lines to paste (§13.2), and changes only through the "separate copy" decision (§11.2).

## 4. Payloads (schema version 1)

### 4.1 Envelope

UTF-8 JSON, compact, keys sorted, **≤ 4 096 bytes**. Common fields: `v` (`1`; a consumer ignores a
`v` it does not know), `src` (the `<id>`, to check against the topic), `kind` (a `KINDS` key),
`severity` (`info` | `warning` | `critical`), `ts` (publish time, epoch ms; consumers drop a
message older than the last one seen on that topic), `title` (≤ 160, fixed English text from a
local catalogue filled only with typed parameters), `link` (§4.3), `fields` (the typed fields of
§5, all present, `""` / `0` when empty, ≤ 16).

```jsonc
// <p>/<id>/state/host_offline/12   retain, QoS 1, no expiry while bad
{"v":1,"src":"…","kind":"host_offline","family":"host_offline","subject":"12","state":"bad",
 "severity":"warning","since":1795862400,"muted":false,"ts":1795862461123,
 "title":"web-03 is offline","link":"https://wt.example.org/#/h/12",
 "fields":{"host_id":12,"host":"web-03","silent_s":91,"reason":"silent"}}
// recovery: same topic, retain, QoS 1, Message Expiry 604800 s
{"v":1,…,"state":"ok","reason":"recovered","severity":"warning","since":1795866000,…}
// <p>/<id>/events/new_login         not retained, QoS 1, Message Expiry 86400 s
{"v":1,"src":"…","eid":"01JD…","kind":"new_login","group":"account","severity":"warning","ts":…,
 "title":"New sign-in","link":"…","fields":{"user_id":7,"email":"","ip":"","browser":"firefox","os":"linux"}}
// <p>/<id>/status                   retain, QoS 1; the Will: "offline", "reason":"lwt", no ts
{"v":1,"src":"…","status":"online","since":…,"ts":…,"version":"3.9.0","name":"wt.example.org","bad":3}
```

- **State** adds `family`, `subject`, `state` (`bad` | `ok`), `since` (start of the bad episode, or
  the recovery time), `muted` (§6.2), and on `ok` a `reason`: `recovered` (seen healthy) or
  `withdrawn` (subject gone or unwatched, family off). `ok` keeps the last bad severity.
- **Event** adds `eid` (a ULID, 26 characters, time-sortable, 80 random bits) and `group`.
- **Status** adds `status`, `reason` on offline (`lwt` | `shutdown`), `since`, `version`, `name`
  (§10.1) and `bad` (the count of bad state topics).

### 4.2 Field kinds (HTTP design §5.2; H4 / R-M4)

`mqttevents.SCHEMA` lists each family's and kind's fields with a kind; nothing else reaches a
payload. A value that fails its kind becomes `""` / `0` and is counted (`field_rejected`).

| Kind | Rule |
|---|---|
| `int`, `bool`, `enum(…)` | the Python type, bounded per field / one listed value |
| `name` | cut to 256, characters outside `[A-Za-z0-9 ._:@/+-]` dropped, ≤ 64 |
| `ip` | parsed with `ipaddress`, printed canonically |
| `email` | `^[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,189}$` after lower-casing, ≤ 254 |
| `browser` | `enum(chrome, firefox, safari, edge, other)` + `os` enum from the local UA classifier; never the raw User-Agent |
| `fingerprint` | `^SHA256:[A-Za-z0-9+/]{43}$` |
| `text(<key>)` | from a fixed catalogue keyed by message key / `what_key`; unknown key → a fixed generic text |

No remote or free text: backup, provider and agent errors become a `code` enum; health text is the
check's fixed message with its `int`/`enum` parameters; never terminal content (session titles,
replay labels, commands), credentials, tokens, keys, URLs with userinfo or the webhook URL.
**Scrubbing** (`alert_history.scrub`) runs over the encoded payload as a second control; a hit
means a field kind is wrong, so the message is **not sent** and `scrub_hit` is counted.

### 4.3 Links and metadata switches

Links: the canonical origin of `PUBLIC_URL` (computed at boot) + a fixed path: `/#/h/<id>`,
`/#/settings/health`, `/#/settings/backup`, `/#/settings/certificates`,
`/#/settings/notifications` (the `#/settings/<section>` hash route is added to `App.tsx parseHash`
if missing). Three switches decide the personal and infrastructure data on the broker:

| Switch | Default | Off means |
|---|---|---|
| Host and certificate names (`host`, group, cert `name`, agent IPs, `link`) | **on** | ids only, `link = ""` |
| Account emails | **off** | `email = ""`; `user_id` stays |
| Client IP addresses (sign-in, lockout, enrollment source, replay) | **off** | `ip = ""` |

### 4.4 Retained semantics: what a consumer sees

- **On subscribe** to `<p>/<id>/state/#`: every condition bad now, plus every condition recovered
  or withdrawn in the last 7 days (as `ok`); nothing for subjects that were always healthy.
- **`ok`, not a tombstone, on recovery:** a consumer learns *why* it ended (`recovered` vs
  `withdrawn`) and when, and one that joins within 7 days can still close an episode it holds; a
  tombstone says none of that and looks like "someone cleared the broker". The Message Expiry
  lets the broker forget old `ok` topics, so deleted hosts do not accumulate. Bad states never
  expire: staleness is told by `status` (§7.2).
- **Tombstones** (empty retained payload) come only from the reconcile, for an invalid payload on a
  valid topic (§7.3); consumers read one as "closed, withdrawn". **Events are never retained**;
  their 24 h expiry keeps a day-old security event from a persistent consumer session.

## 5. Mapping (every `alert_history.KINDS` entry)

### 5.1 State families

| Family (kind) | Observed in | `bad` | `ok/recovered` | unknown (no change) | `ok/withdrawn` | Severity | Fields |
|---|---|---|---|---|---|---|---|
| `host_offline` (`host_offline`) | `core.sweep_hosts_offline`, every pass, every host that ever sent a heartbeat | silent > `HEARTBEAT_STALE` | heartbeat fresh | never connected; `HEARTBEAT_STALE` after boot | host deleted | warning | `host_id`, `host` name, `silent_s`, `reason` enum(`silent`, `uninstalled`) |
| `health` (`health`; `gateway.disk` → `gateway_disk`, `alerts.delivery` → `alert_delivery`) | `syshealth` after each run, **before** `_maybe_alert` | warning / critical | ok | could not run; not run within 2× its interval | check removed, disabled, or owned elsewhere | the check's | `check` enum, `params` ≤ 8 `int`/`enum` |
| `backup/local` (`backup_failed`) | `backup_api` scheduled tick | snapshot failed | succeeded | — | schedule disabled | critical | `target`, `code` enum(`no_space`, `auth`, `network`, `timeout`, `integrity`, `other`), `last_ok` |
| `backup/offhost` (`backup_failed`) | `cloudbackup` after each upload | fails ≥ the email threshold | an upload succeeded | — | off-host off | critical | as local + `provider` enum, `fails` |
| `cert` (`tls_cert`) | `certmon` per scan and name | `expiring`, `expiring_soon` (warning); `expired`, `default`, `mismatch` (critical) | `ok` | **`error`**: the probe failed; unreachable is not expired | name unmonitored | per state | `name`, `scope` enum(`main`, `forward`), `cert_state`, `days_left` |

- Every family is also `ok/withdrawn` when its switch is turned off. A severity change while bad
  republishes the same topic (the topic is the condition, not a tier).
- **One owner per subject:** a test walks the syshealth catalogue and asserts each check id is in
  `health` or owned elsewhere (`certs.*` → `cert`, `backup.*` → `backup`; `signing.state`,
  `agents.update_blocked`, version checks and `alerts.mqtt` → none).
- `alerts.delivery` (SMTP / webhook failing) **is** published; `alerts.mqtt` (§10.4) never is.

### 5.2 Events

| Kind | Group | Severity | Fields (`*` = cleared by a §4.3 switch) | Default |
|---|---|---|---|---|
| `agent_relocation` | security | critical | `host_id`, `host`*, `agent_instance` | on |
| `host_enrolled` | security | warning | `host_id`, `group`*, `ip`* | on |
| `admin_change` | security | critical / warning by `what_key` | `what_key`, `what` text, `user_id`, `email`*, `ip`* | on |
| `ssh_key` | security | warning | `action` enum(`deployed`, `revoked`), `source_id`, `source`*, `target_id`, `target`*, `fingerprint`, `user_id`, `email`* | on |
| `host_key_changed` | security | critical | `host_id`, `host`*, `fingerprint` (new) | on |
| `lockout` | security | warning | `fails`, `ip`* | on |
| `new_login` | account | warning | `user_id`, `email`*, `ip`*, `browser`, `os` | on |
| `session_attach` | account | warning | as `new_login` + `host_id`, `host`* (never the title) | on |
| `account_change` | account | warning | `what_key`, `what`, `user_id`, `email`*, `ip`* | on |
| `replay_link` | account | warning | `user_id`, `email`*, `ip`*, `hours`, `redact` (never title / label) | on |
| `replay_opened` | account | info | `link_id`, `ip`* | off |
| `host_unlocked` | account | info | `host_id`, `host`*, `user_id`, `email`*, `ip`* | off |
| `agent_ip_change` | hosts | info | `host_id`, `host`*, `old_ip`*, `new_ip`* | off |
| `update_refused` | hosts | warning | `host_id`, `host`*, `code` enum | on |
| `signing_locked` | gateway | critical | `behind` | on |
| `test` / `events_lost` | system | info / warning | `user_id` / `count`, `since`, `reasons` (§8) | — / always |

- **Never:** `session_idle` (a reminder, not an incident), `system`, anything about MQTT itself.
- **Dispatch** is in `email_alerts._fire`'s fan-out, on (kind, message key, severity, `what_key`
  for `security_change`). A tuple not in the table is not sent and is counted (`unmapped`); a test
  drives every call site and asserts zero, and asserts that the message keys owned by a state
  family (`host_offline*`, `host_online`, `health*`, `backup_*`, `cert_*`) never become events.
- **Per-user preferences** (`alert_prefs`) never decide what reaches the broker: it is an
  organisation channel (one account muting `host_offline` must not silence everyone's consumer).
  The switches in Settings decide.

## 6. Observations

- **`observe`.** Producers call `mqttevents.observe(family, subject, state, severity=None,
  fields=…)` with what they just measured, **before** any email mute, dedup or "already notified"
  gate (review M1): `bad` → desired bad; `good` → `ok/recovered`; `gone` → `ok/withdrawn`;
  `unknown` → **no change**. It only updates an in-memory `truth` map and marks the topic dirty: no
  network, no blocking, no exception into the producer; it returns at once when disabled.
- **Mutes** (`alerts_muted`, a System health mute) do not stop publication: state topics are facts.
  The payload carries `"muted": true` and consumers decide (Klopot opens nothing for a muted bad).
  A mute never turns bad into `ok`.
- **Boot.** Observations from before this process are not used. A family is **observed since
  boot** only after its producer's first complete pass (every host swept after `HEARTBEAT_STALE`,
  every enabled check run once, one certmon scan, the first backup result or schedule read); until
  then the reconcile leaves its topics alone. Time-based conditions use `time.monotonic()` and are
  re-evaluated after a restart, never assumed.
- **Authority sweep.** Every 10 minutes, and once per family when it becomes observed, each bad
  topic EverShell knows (published set + last snapshot) is checked against its family's authority
  (hosts, syshealth catalogue, backup settings, certmon's names, the switches); missing → `gone`.
  It covers a lost `observe(gone)`, a check removed by an upgrade, a change made while down.

## 7. Connection and reconcile

### 7.1 Session

- **MQTT 5**, because refusals are then visible (PUBACK `0x87`; in 3.1.1 an ACL-denied QoS 1
  publish is acknowledged as if it worked), plus SUBACK codes, Message Expiry, DISCONNECT reasons.
- Client id `evershell-<id>` (fixed, §7.5); **Clean Start 1, Session Expiry 0**. **Will:**
  `<p>/<id>/status`, retained, QoS 1, Will Delay 0. Keepalive 30 s, connect timeout 10 s, ≤ 20 in
  flight.
- **Reconnect:** backoff 1 s → 5 min with full jitter, reset after 60 s connected. A refusal that
  will not fix itself (CONNACK `0x86` / `0x87` / `0x8C`, TLS verification, address policy) goes
  straight to 5 min and raises `alerts.mqtt` critical.
- **Clean stop:** publish `offline, reason shutdown` (retained), drain events ≤ 3 s, DISCONNECT
  `0x00` (the broker drops the will).

### 7.2 Order on connect

CONNACK → reconcile (§7.3), corrections acknowledged or budget spent → `status online` (retained)
→ dirty state topics → queued events. `online` means "the retained state below is current";
consumers treat state under an `offline` status as last known.

### 7.3 Reconcile

On every connect, and every 6 h while connected (broker-side expiry, tampering, a broker restored
from an old volume).

1. **Read.** SUBSCRIBE `<p>/<id>/state/#` (QoS 1, Retain Handling 0, Retain As Published, No Local
   0). After its SUBACK, SUBSCRIBE `<p>/<id>/sync/<nonce>` (128 random bits) and publish the nonce
   there, not retained. Collect until the nonce has come back **and** 500 ms passed without a state
   message. Limits: **15 s, 10 000 messages, 16 MiB**, 4 096 bytes per payload (larger = invalid);
   a limit hit makes the snapshot **incomplete**. Then UNSUBSCRIBE both.
2. **SUBACK ≥ `0x80`** on `state/#` → write-only mode (§7.4), `alerts.mqtt` warning.
3. **Parse.** "Mine" = the topic parses as grammar v1 under *this* `<id>` and the payload is JSON
   with `v == 1`, `src == <id>`, `state` ∈ {`bad`, `ok`}. Kept, in memory only: `topic → (state,
   severity, muted, digest of the stable fields)` (all but `ts`, `title`, `since`). Remote payloads
   are never logged, stored or displayed.
4. **Foreign** topics (under this `<id>`, not grammar v1, or `v > 1`) are left alone, counted and
   shown, so a newer EverShell's topics survive a downgrade. `RETIRED_FAMILIES` topics are withdrawn.
5. **Diff**, per topic of a family observed since boot; other families wait for their first pass,
   which reruns the diff against the cached remote view:

   | Desired \ Remote | missing | `bad`, same digest | `bad`, other | `ok` | invalid |
   |---|---|---|---|---|---|
   | `bad` | publish bad | — | publish bad | publish bad | publish bad |
   | `ok/recovered` | — | publish ok | publish ok | — | tombstone |
   | `ok/withdrawn` | — | publish ok withdrawn | publish ok withdrawn | — | tombstone |
   | unknown only | — | — | — | — | — |

6. **Incomplete snapshot:** every desired bad is republished and only topics *seen* are corrected;
   absence never causes anything.
7. **Publish** at ≤ 50/s, highest severity first; update the published set.

A correction lost to a disconnect is found again by the next reconcile: nothing is an obligation.

### 7.4 Published set and write-only mode

`mqtt_published(topic PRIMARY KEY, state, digest, expires_at, updated_at)`, ≤ 10 000 rows: what
EverShell last published retained under its current `<id>`, written after each PUBACK; the janitor
drops expired `ok` rows. In **read mode** the snapshot is the authority and the table is rewritten
to match it after a complete reconcile; losing the table costs nothing. In **write-only mode** the
remote view := the table: each connect republishes every desired bad and sends `ok` for each row
whose subject is healthy or gone; what another writer put on the prefix cannot be removed, and the
status says so. Above 5 000 desired-bad topics the excess (lowest severity first) is not published
and `alerts.mqtt` warns `capacity`.

### 7.5 Two writers on one `<id>`

The fixed client id makes a second writer visible: the broker disconnects the older connection
with `0x8E Session taken over`. Three takeovers in 10 minutes → `alerts.mqtt` critical "another
EverShell publishes as this deployment" and a 5-minute backoff, so two instances do not flap each
other's state at full speed. Detection, not a fence (§11.3).

## 8. The event queue

- **In memory**, ≤ **1 000 events / 2 MiB**, drop-oldest; nothing queued while held or disabled.
  Not persisted: a persisted outbox is what made restores dangerous in the HTTP design (R-H2, a
  restored outbox replays what the original sent). The same events reach email, webhook, Web Push
  and the in-app history, which persist; state is re-derived; only one-shots can be lost here.
- **Loss accounting** by reason (`queue_full`, `rate_limited`, `rejected` = PUBACK ≥ `0x80`,
  `scrub_hit`, `field_rejected`, `held`, `shutdown` = left at a clean stop, saved for the next
  boot), shown in Settings and `alerts.mqtt`, and sent as one `events_lost` after the next `status
  online`. A crash loses unsent events uncounted; the next boot finds no clean-stop marker and
  says "events since the last start may be missing".
- **Duplicates:** unacknowledged events go back to the head of the queue on disconnect and are
  resent after the reconcile. Consumers dedupe by `eid`, recommended window **48 h**.
- **Rate limit** before enqueue: 60/min, burst 120, and 20/min per kind (a lockout storm cannot
  starve a host-key alarm). State is coalesced per topic (latest wins); a topic changing > 10 times
  in 10 min is published at most once a minute, ending on its current value.

## 9. Library and transport

### 9.1 Choice

- **paho-mqtt 2.2.x: chosen.** The Eclipse reference client, MQTT 3.1.1 / 5, `Requires-Python >=
  3.9` (the image runs 3.12), no runtime dependencies (`pysocks` only for the unused `proxy`
  extra). Licence `EPL-2.0 OR BSD-3-Clause` (2.2.0 wheel metadata); EverShell takes BSD-3-Clause.
- **aiomqtt 2.5 (BSD-3-Clause): rejected.** It wraps paho-mqtt (`>=2.1,<3`), so the licence is the
  same question plus a dependency, and it builds its paho client internally (no clean place for
  the pinned dial). **In-house: rejected**, a protocol to maintain and review (R-H4, R3-M2).
- Adding it: `scripts/relock-reqs.py paho-mqtt==2.2.<x>`, install the lock, `pip-audit`, full gate.

### 9.2 On the event loop (`gateway/app/mqttlink.py`)

- **DNS is EverShell's:** `loop.getaddrinfo` on a **dedicated one-thread executor**, 5 s
  `wait_for`; a stalled lookup holds that one thread and the next attempt waits for it, so at most
  one thread is ever stuck (`resolver_stalled` warning after 60 s). **Every candidate** must pass
  the address policy (§9.4) or the whole answer is refused.
- **Pinned dial:** `class _PinnedClient(paho.Client)` overrides `_create_socket_connection` (the
  only TCP dial in paho 2.2) with `socket.create_connection((<validated IP literal>, port),
  timeout)`. `self._host` stays the configured name, so `_ssl_wrap_socket` uses it for SNI and
  hostname verification; `_get_proxy` is never called (`mqtt_proxy` / `all_proxy` ignored). A
  private method of a pinned version: a contract test fails if paho stops calling it.
- **Connect** blocks in paho, so it runs on the same executor, bounded by 10 s socket timeouts;
  then paho's external-loop API (`add_reader` → `loop_read`, `add_writer` → `loop_write`, a 1 s
  timer → `loop_misc`). Callbacks only enqueue; no producer awaits the broker.

### 9.3 TLS

- `mqtts://host[:port]` only (default 8883), every network, the bundled broker included; `mqtt://`
  is refused (`settings.mqttTlsRequired`). The HTTP design's lesson (§11.2): credentials, host
  names and security events never cross a network in clear, and the reconcile reads only from an
  authenticated broker.
- `ssl.SSLContext(PROTOCOL_TLS_CLIENT)` (`CERT_REQUIRED`, `check_hostname`, TLS ≥ 1.2), then
  `load_default_certs()` or, with a CA bundle, `load_verify_locations(cadata=…)` **only** (a private
  CA replaces the system store). Bundle on save: ≤ 64 KiB, 1–16 PEM `CERTIFICATE` blocks and
  nothing else, accepted by `load_verify_locations`, else `settings.mqttCaInvalid`. Verification
  cannot be turned off. The peer certificate's `notAfter` < 30 days → warning.

### 9.4 Broker address policy

The broker is set by an administrator after re-auth and nothing is sent before the peer proves the
configured name, so the SSRF surface is small. Still refused for every candidate (IPv4-mapped,
NAT64 and 6to4 normalised first): loopback, link-local (incl. `169.254.169.254`,
`fd00:ec2::254`), unspecified, multicast, broadcast. Private (RFC 1918, ULA, CGNAT) and public
addresses are allowed: brokers live on the LAN. Checked at save (when the name resolves) and before
every connect (`settings.mqttAddressRefused`, `alerts.mqtt` critical).

## 10. Configuration, Settings, routes, health

### 10.1 Settings and environment

Settings win over env **as a whole**, never field by field (HTTP design §3.2). Env is validated at
boot by the save's function; an invalid env value is not used and `alerts.mqtt` is critical.

| Setting | Env | Stored in | Notes |
|---|---|---|---|
| enabled | `WEBTERM_MQTT_ENABLED` | `mqtt_broker.enabled` | default off |
| broker URL | `WEBTERM_MQTT_URL` | `mqtt_broker.url` | `mqtts://host[:port]`; no userinfo, path, query, fragment; ≤ 255 |
| username | `WEBTERM_MQTT_USERNAME` | `mqtt_broker.username` | ≤ 128, no control characters |
| password | `WEBTERM_MQTT_PASSWORD` / `_FILE` | `mqtt_broker.password_encrypted` | `security.encrypt_secret`; a `*_encrypted` column, so `legacyvault`'s inventory covers it (R-M4); the UI gets `has_password` only |
| CA bundle | `WEBTERM_MQTT_CA_FILE` | `mqtt_broker.ca_pem` | optional, not secret |
| prefix, name | `WEBTERM_MQTT_PREFIX`, `_NAME` | `mqtt_broker.prefix`, `.name` | §3.1 (default `evershell`); `status.name` (default the host of `PUBLIC_URL`) |
| switches | — | `app_settings.mqtt_kinds`, `mqtt_meta` | deviations from the §5 defaults; the §4.3 switches |
| id, binding | — | `app_settings.mqtt_id`, `mqtt_binding` | §3.2, §11.1 |

`mqtt_broker` (one row, `CHECK (id = 1)`, with `rev`, `updated_at`) and `mqtt_published` are new
tables in `db.SCHEMA`.

### 10.2 Settings card

A fourth card in `AlertDeliveryTab.tsx`, **Event publishing (MQTT)**: on/off, URL, username,
password ("set" / replace), CA bundle (advanced), prefix, name, the deployment id (copy, ACL
snippet), the metadata switches, per-family / per-kind switches grouped like `KINDS`, **Test
publish**, status lines (connected since or last error code; read or write-only; last reconcile,
corrected N, foreign N; bad topics; queued events; losses in 24 h; broker certificate expiry), and
the hold banner (§11.2). i18n `settings.mqtt.*` and `err.settings.mqtt*` in `en.ts` and `ro.ts`;
`lib/settingsIndex.ts` entry `mqtt` (keywords `mqtt broker mosquitto events publish home assistant
klopot evenimente`); pure logic in `lib/mqttEvents.ts` with its vitest.

### 10.3 Routes

Each gets its Appendix A row in `ROLES-AND-SSH.md` and its `err.*` keys (lockstep); the frontend
wraps mutations in `withAccessReauth`.

| Route | Method | Perm | Re-auth | Guard | Does |
|---|---|---|---|---|---|
| `/api/settings/mqtt` | GET | `settings.manage` | — | — | Config without the password; status; hold. |
| `/api/settings/mqtt` | POST | `settings.manage` | `reauth_for_access_change` | `rev` | Save, including disable and switches (silencing alerts is an attacker goal). Validates URL, address policy, CA, prefix; reachability not required. `notify_security_change(…, fleet=True, what_key="mqtt_changed")`; `audit.detail`: broker host, changed field names, enabled old → new. |
| `/api/settings/mqtt/test` | POST | `settings.manage` | — | — | One `events/test`, waits ≤ 5 s for the PUBACK; answers `ok`, `not_connected`, `not_authorized`, `timeout` or `held`. 1 / 5 s per user. |
| `/api/settings/mqtt/hold` | POST | `settings.manage` + Owner level (`authz.owner_level`) | yes | `hold_rev` | `{decision: "replaces", original_stopped: true}` or `{decision: "copy"}` (§11.2). |

Codes (under `settings.`): `mqttUrlInvalid`, `mqttTlsRequired`, `mqttAddressRefused`,
`mqttCaInvalid`, `mqttPrefixInvalid`, `mqttStale`, `mqttHeld`, `mqttBusy`, `mqttOwnerOnly`. The
password is never revealed, so `require_reauth_for_secret` has nothing to guard.

### 10.4 System health: `alerts.mqtt`

`Check("alerts.mqtt", "fast", …, kind="alert_delivery", critical=True)`, delivered to every channel
**except** MQTT; `alerts.channel` counts MQTT as a configured channel. **Critical:** held; enabled
and disconnected > 5 min; credentials, TLS or address refused; a state publish refused by the ACL;
repeated takeover; invalid env. **Warning:** write-only mode; incomplete reconcile; foreign topics;
capacity; event losses in 24 h; resolver stalled; broker certificate < 30 days; previous stop not
clean. **None** when disabled.

## 11. Restore, copies, INV-15

A restored or moved database must not publish as the original: two writers on one `<id>`
overwrite each other's retained state, and a copy describes another fleet. With nothing to
reconcile but current truth, the HTTP design's restore problem reduces to one question.

### 11.1 Hold triggers

- **Restore receipt** (HTTP design §7.2, R3-L1): `DATA_DIR/restore-receipt.json` (≤ 1 KiB,
  `{"v":1,"id":<128-bit hex>,"at":…,"path":"legacy"|"protected"}`), written with
  `backup._atomic_write` + `_fsync_dir(DATA_DIR)` where a restore becomes irreversible: in
  `backup._apply_protected` after `_write_flag(state="committed")`, before `_finish_restore`, on the
  normal and the committed-resume branch (an existing receipt is kept, the directory re-fsynced);
  in the legacy `apply_pending_restore` after the DB copy is made durable (a file fsync is added)
  and before staging and flag go. A failed write raises first: the boot stops as
  `operation-incomplete` and resumes. Excluded from `keys.is_reserved_name`, `find_reserved`,
  `volume_kind()`, the migration inventory, snapshots and archives. **INV-14 is untouched:** a
  wrong or missing key stops the boot before any apply, so this code never runs.
- **Binding** `mqtt_binding = {id, installation, origin}` (the re-opened keyring's
  `installation_id` or `legacy`; the canonical origin of `PUBLIC_URL`), written when the id is made
  and when a hold is resolved. A boot where either differs holds. `bootkeys.STATE
  ["restore_applied"]` holds the current boot too.

**The receipt is the hold.** It stays until an Owner decides and every boot re-derives the hold
from it, which removes R3-H2's power-loss ordering problem: the decision commits with `PRAGMA
synchronous=FULL` for that transaction, then the receipt is unlinked and the directory fsynced; if
power loss undoes the unlink, the hold comes back (fail closed). An unreadable receipt is a receipt.
A binding mismatch is likewise re-derived each boot until the decision rewrites the binding.
`hold_rev` = the receipt id, or a digest of the mismatching binding.

### 11.2 The hold and the decision

While held, EverShell **does not connect to the broker at all** (no status, will, reconcile, test
or event; events are counted as `held`). Producers keep observing. Saves and tests answer 409
`settings.mqttHeld`; `alerts.mqtt` is critical on the other channels. The banner offers, with Owner
level + re-auth + `hold_rev`, audited and with `notify_security_change`:

- **"This instance replaces the original"** (`original_stopped: true`): the Owner confirms the
  instance the backup came from has stopped for good. The receipt is retired, the binding
  rewritten, and the normal reconcile replaces the original's retained state with this instance's
  truth, family by family. Nothing from the restored DB is replayed: the queue is in memory and the
  published set is a cache.
- **"This is a separate copy"**: a new `<id>`, the published set emptied, the old id's topics left
  untouched (they belong to the original). The banner shows the old id so an operator whose
  original is gone can clear it; with per-id ACLs the card shows the new lines to add.

The UI suggests `copy` when the origin changed and `replaces` otherwise; it never decides.
**Out of scope:** an identical raw copy of a live volume (no restore, same keyring and origin)
cannot be told apart locally; on a shared broker §7.5 detects it and alarms.

### 11.3 Candidate INV-15 (to `INVARIANTS.md` with anchors in the implementation PR)

> **INV-15: published state is current truth, from this instance only (3.9).**
> - A restored or moved instance (restore receipt, another installation id or origin) does not
>   connect to the broker until an Owner, after re-auth, confirms it replaces the original or
>   declares it a copy, which gives it a new deployment id. Every boot re-derives the hold from the
>   receipt until then.
> - Retained state comes only from observations of the running process; `unknown` never changes a
>   topic, and nothing stored in the database is replayed to the broker.
> - Payloads carry only allowlisted typed fields with locally generated text: never a secret,
>   credential, remote error text or terminal content.
> - Out of scope: an identical raw copy of a live volume.

## 12. Security

- **The broker is a trust boundary.** Readers of `<p>/<id>/#` learn fleet health, host names
  (unless off) and the security stream; consumers get read-only accounts. A writer on the prefix
  could forge state or events for consumers, so only EverShell's account may write there. What
  EverShell reads back is untrusted: size caps, a parser that keeps only enums and a digest,
  nothing logged, stored or displayed; a forged retained message costs one correction.
- **Never sent:** secrets, terminal content, remote error text, raw User-Agents (§4.2); personal
  data only on opt-in (§4.3). Credentials are encrypted at rest and appear only in CONNECT.
- **Sentinel tests** (H4 / R-M4): sentinel broker password, CA, webhook and SMTP secrets, host
  credential and session title, and sentinels planted in producer parameters (backup error,
  host-key detail, health parameter, email, User-Agent, replay label); after every path the test
  greps payloads, the published set, the DB (`*_encrypted` decrypted), log, audit, status JSON and
  exceptions. A fake broker echoes sentinels in reason strings and user properties.
- **Audit:** every save and decision (actor, changed field names, broker host, result; never the
  password). Rate limits: §8, and 1 test / 5 s per user. **Bundled broker:** §13 (internal
  network, no published port, no Traefik labels, TLS only, no anonymous access).

## 13. Compose and the bundled broker

### 13.1 Service (`docker-compose.prod.yml`; `docker-compose.yml` for development)

```yaml
  mosquitto:
    image: docker.io/library/eclipse-mosquitto:2.0.<x>  # minor-pinned, like Postgres/Redis
    profiles: [mqtt]
    restart: unless-stopped
    user: "1883:1883"           # + read_only, cap_drop ALL, no-new-privileges, like the others
    volumes:  # no published port and no labels: on purpose (§12)
      - ./deploy/mosquitto/mosquitto.conf:/mosquitto/config/mosquitto.conf:ro
      - ./secrets/mosquitto:/mosquitto/secrets:ro       # passwd, acl, server.crt/.key
      - mosquitto-data:/mosquitto/data
    networks: [mqtt]
networks:
  mqtt: {internal: true}   # app ↔ broker only
volumes:
  mosquitto-data:
```

`app` joins `mqtt` and reads `secrets/mqtt_password` and `secrets/mosquitto/ca.pem` as compose
secrets. A compose test asserts the service has no `labels`, no `ports` and a minor-pinned image.
`deploy/mosquitto/` holds `mosquitto.conf` (`allow_anonymous false`, `per_listener_settings
false`, `password_file` and `acl_file` from `/mosquitto/secrets`, `persistence true`, one
`listener 8883` with `certfile` / `keyfile` and `tls_version tlsv1.2`, `max_packet_size 65536`,
`max_queued_messages 1000`, `max_keepalive 300`, log to stdout), `acl.example` and a `README.md`
(add a consumer, publish a port, rotate).

### 13.2 ACLs

Bundled (one EverShell per broker): `user evershell` / `topic readwrite evershell/#`, and
`user consumer` / `topic read evershell/#`. On a shared broker, one account per deployment scoped
to its id, which the Settings card prints with the real prefix and id: `user evershell-<id>` /
`topic readwrite <prefix>/<id>/#`; consumers get `topic read <prefix>/#` or `<prefix>/<id>/#`.
Nobody gets `$SYS/#`.

### 13.3 Install, deploy, upgrade, backup

- `install.sh --with-mqtt` / `deploy.sh --with-mqtt` add `mqtt` to `COMPOSE_PROFILES` (today
  `deploy.sh` sets it to `authentik` outright; that becomes a merge) and, once per install,
  generate `secrets/mosquitto/`: a private CA (10 years) and a server certificate for `mosquitto`
  plus any `--mqtt-name` (2 years) via `docker run --rm <WebTerm image> python -m app.admin
  mqtt-certs --out …` (the image has `cryptography`; the host needs no openssl; the command touches
  no data directory or key, so INV-14's admin-command rule is unaffected), random passwords for
  `evershell` and `consumer`, the `passwd` file via the broker image's `mosquitto_passwd -b`, and
  the ACL. They set `WEBTERM_MQTT_URL=mqtts://mosquitto:8883`, the username, `_PASSWORD_FILE`,
  `_CA_FILE` and `WEBTERM_MQTT_ENABLED=1`.
- `upgrade.sh` passes profiles through as today (`--profile '*'` in the plan guard), never makes
  secrets, and refuses with the command to run when `mqtt` is on but `secrets/mosquitto/` is
  missing. `deploy.sh --mqtt-renew-cert` re-issues the server certificate. **Exposing the broker**
  on the LAN is the operator's override (a non-internal network, port 8883, never 1883).
- **Backup:** `mosquitto-data` needs none: retained topics are re-derived on connect and events are
  transient. `secrets/mosquitto/` is part of the install directory like the other secrets.

### 13.4 External broker

Leave the profile off; give Settings (or env) the `mqtts://` URL, an account that may publish and
subscribe on `<prefix>/<id>/#` with retain, MQTT 5 and QoS 1, and the CA if private. A broker that
refuses the subscription works in write-only mode (§7.4); one that loses retained messages on
restart gets them back at the next reconcile (its restart disconnects EverShell).

## 14. Test plan

New hermetic suites (in `CI_TESTS`, count in `CONTRIBUTING.md`): `tests/mqtt_events_test.py`
(mapping, payloads, reconcile, queue, hold) and `tests/mqtt_link_test.py` (transport).

- **Brokers.** amqtt (pure Python) speaks MQTT 3.1.1 only (no reason codes, expiry or `0x87`), so
  hermetic tests use a **fake MQTT 5 broker** helper (`tests/mqtt_fake_broker.py`, asyncio on
  127.0.0.1, test CA, the loopback ban relaxed by one injected policy) with configurable CONNACK /
  SUBACK / PUBACK codes, a retained store with expiry, will, takeover and faults (drop, stall,
  oversized, malformed). A gate step `mqtt` (`scripts/ci-local.sh`, plus a CI job) runs the pinned
  `eclipse-mosquitto` with the shipped config on a private docker network (no port, no labels):
  TLS refusals, ACLs (`consumer` cannot publish; Mosquitto 2.0 really returns `0x87`), the will on
  `docker kill`, `ok` expiry, persistence across a broker restart, reconcile after tampering.
- **Contract:** golden payloads in `tests/fixtures/mqtt-v1/` (every family state, event kind,
  status, will), checked byte for byte and against `docs/design/evershell-mqtt-v1.schema.json`
  (written in phase 3); Klopot's tests reuse them. Grammar: longest topic per family, no `+ # $`.
- **Observations / reconcile:** enabling mid-outage; mutes; unobserved families untouched; cert
  `error`; lost deletes withdrawn by the sweep; every cell of §7.3's table; foreign and `v = 2`
  untouched; incomplete snapshots never act on absence; `online` only after corrections. **ACL
  fallback:** SUBACK `0x87` → write-only mode; a state PUBACK `0x87` → critical. **Queue:** caps,
  per-kind limits, requeue (duplicate `eid`), `events_lost`, shutdown count.
- **Transport:** every forbidden address class (mapped, NAT64, 6to4); the socket factory asserts
  the dial targets the validated literal, with no lookup or proxy read by paho; SNI and hostname on
  the name; CA bundle replaces the system store; `mqtt://` refused; a stalled resolver holds one
  thread; takeover storm.
- **Restore and hold** (INV-14): receipt in both protected branches and the legacy path, crashes
  around each fsync; held → no socket at all; binding changes hold; decision needs Owner, re-auth,
  `hold_rev`, `original_stopped`; `copy` gives a new id; power loss between decision and unlink
  holds again; a wrong-key boot leaves the data directory byte-identical.
- **Also:** the sentinel tests (§12) and each field kind's rejection; the lockstep suites
  (`route_auth`, `i18n_catalog`, `rbac_matrix`, `audit_reads`, `import_layers`,
  `migration_failfast`, `invariants`); vitest for `lib/mqttEvents.ts`. **Manual before the tag:**
  Home Assistant (a 3.1.1 client); Klopot's input against a staging EverShell (disposable
  compose, no Traefik labels); a restore onto a second instance, both decisions.

## 15. Phasing for 3.9.0

PRs on `feat/mqtt-events`; nothing ships before all five and the independent security review.

1. **Link and settings:** dependency, `mqttlink.py`, `mqtt_broker`, routes, card with Test publish,
   `alerts.mqtt`, i18n, settingsIndex, Appendix A rows. Publishes only `status` and `test`.
2. **Receipt and hold**, before any state is published: receipt, binding, decision route, INV-15.
3. **State:** `observe` in the four producers, authority sweep, reconcile, published set,
   write-only mode, JSON Schema and fixtures.
4. **Events:** dispatch from `_fire`, queue, rate limits, metadata switches, sentinel tests.
5. **Bundled broker:** compose, `deploy/mosquitto/`, `app.admin mqtt-certs`, install / deploy /
   upgrade, the `mqtt` gate step; docs (`ALERTS.md`, `CONFIGURATION.md`, `INSTALL.md`,
   `RUNBOOK.md`), CHANGELOG.

## 16. Open questions for Stefan

1. `mqtts://` everywhere, including the bundled broker on the internal network, or plain `mqtt://`
   to the bundled `mosquitto` service only?
2. Recovery as retained `ok` with a fixed 7-day expiry, rather than a tombstone or a setting?
3. Host names on, account emails and client IPs off by default? 4. Mutes publish facts
   (`muted: true`) rather than suppressing the topic? 5. In-memory event queue (a crash loses
   unsent events uncounted)? 6. Bundled ACL at prefix level rather than per id?
7. The pinned dial overrides paho's private `_create_socket_connection` (contract-tested): accept,
   or rely on TLS name verification alone? 8. `--with-mqtt` turns publishing on at once, or only
   prepares the broker?

### 16.1 Answers (Stefan, 2026-11-28)

These settle §16 and win over any earlier section that differs.

1. The bundled broker also uses `mqtts://` (TLS from the generated CA). There is one rule: no
   plain `mqtt://` anywhere.
2. The retained `ok` expiry is fixed at 7 days in 3.9.0 (not a setting).
3. Defaults: host names on; account emails and client IPs off.
4. Muted conditions are still published, with `muted: true`. The state stays true and consumers
   decide what to do with it.
5. The in-memory event queue is accepted. State is complete regardless, and events also reach the
   existing channels (email, in-app). A crash can lose unsent events without a count; this is
   documented.
6. A prefix-level ACL on the bundled broker is accepted (one EverShell per bundled broker).
7. The pinned dial through paho's `_create_socket_connection` is accepted: version-pinned, with a
   contract test that fails on a paho upgrade that changes it.
8. `--with-mqtt` only prepares the broker. Publishing is enabled by an Owner in Settings.
