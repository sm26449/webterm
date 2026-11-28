# Event publishing over MQTT (design, 3.9)

**Status:** design only, nothing implemented. Branch `feat/mqtt-events`. **Revision 2
(2026-11-28): the snapshot model**, decided by Stefan after the independent review
(`.audit/2026-11-28-mqtt-design-codex.md`; how each finding is handled: §17). Revision 1
(per-condition retained topics + reconcile-on-connect, `3ee1831`…`a7bfa5e`) is superseded. The
Klopot consumer is specified in [KLOPOT-MQTT-INPUT.md](KLOPOT-MQTT-INPUT.md).

EverShell keeps its alert system as it is (email, webhook, Web Push, in-app bell, per-user
preferences). **Event publishing** is one more destination, off by default, that publishes to an
MQTT 5 broker on three topics:

- **snapshot** (retained): the one authoritative list of every condition that is bad right now,
  with a causal version, a freshness lease and per-family coverage. **Absence from a fresh,
  complete snapshot is recovery.** Republished on every change and every 60 s.
- **events** (not retained, QoS 1): one-shots (security and account events), each with an `eid`.
- **status** (retained, with a Last Will): informational only; freshness comes from the lease.

**EverShell never reads from the broker.** It never subscribes, so there is no reconcile, no read
ACL, no write-only fallback and no local "published set": every publish of the snapshot replaces
the whole remote state with current truth. Klopot is one consumer among others (Home Assistant,
Node-RED, Telegraf, scripts); EverShell knows nothing about Klopot templates or episodes.

Kept from revision 1: the `KINDS` mapping, observation points, typed fields and sentinel tests,
canonical links, the metadata switches, the restore receipt and hold, the permission model, the
`*_encrypted` credential, `mqtts://` only, the pinned dial. Dropped: per-condition retained topics,
`ok` with 7-day expiry, tombstones, reconcile and the `sync` nonce, the `mqtt_published` table,
write-only mode, `ts`-based ordering, "online means current".

## 1. Decisions

| Question | Decision |
|---|---|
| Protocol | **MQTT 5** for EverShell and for the Klopot input (3.1.1 consumers may read the snapshot but get no ordering or limit guarantees from the broker) (§8). |
| Transport | `mqtts://` only, every network, the bundled broker included; verification always on; optional CA bundle that replaces the system store (§10). |
| `<id>` | Deployment id: 26 lower-case base32 characters (130 random bits), made on first enable; a copy gets a new one (§3.2, §12). |
| State | One retained `snapshot` = every bad condition + `unknown` keys + per-family coverage; absence = recovery only where the family is `observed` and `complete` (§4). |
| Version | `rev = {boot, inc, seq}`: durable boot counter, random incarnation, in-memory sequence. Never wall clock (§4.2). |
| Freshness | `valid_until` lease = publish time + 180 s; heartbeat 60 s. A passed lease means "stale", never "recovered" (§4.3). |
| Broker down | Events queue **in memory** (1 000 / 2 MiB, drop-oldest), bound to the route revision; losses counted; a crash loses unsent events uncounted (§9). |
| Retry owner | The application. A new paho client per connection generation, so paho never replays (§8.3). |
| Library | **paho-mqtt 2.2.x**, exact pin, BSD-3-Clause option, on the asyncio loop with a pinned dial (§10). |
| Payloads | Versioned (`v: 1`), typed allowlisted fields gated by the privacy switches *before* rendering; never secrets or terminal content. Host names on, emails and client IPs **off** by default (§5). |
| Restore / clone | The restore receipt holds publishing (no connection at all) until an Owner decides "replaces the original" or "separate copy" (new `<id>`, publishing off) (§12). |
| Destination change | Serialized route revisions; the old destination gets a final `retired` snapshot or a documented manual clean-up (§11.3). |
| Permissions | `settings.manage` + `stepup.reauth_for_access_change` for every change; **Owner level** to enable publishing and for the hold decision (§11.4). |
| Bundled broker | Mosquitto, compose profile `mqtt`, exact pin, TLS, auth, write-only ACL for EverShell, internal network, no ports, no Traefik labels; `--with-mqtt` only prepares it (§14). |

## 2. Scope

**3.9.0:** settings, routes, Settings card, `alerts.mqtt`; the link (§8, §10); the snapshot for
host offline, System health, backup (local, off-host), TLS certificates; the events of §6.2; the
event queue; the restore receipt and hold; route revisions and retirement; candidate INV-15; the
optional Mosquitto service; the Klopot input spec and golden fixtures.

**Later:** per-condition retained topics as an optional best-effort extra for simple consumers
(never authoritative); a bounded "recently withdrawn" hint list in the snapshot; snapshot entries
for `resource`, `update_refused`, `signing_locked`, `host_key_changed`; client certificates; MQTT
over WebSockets; acknowledgements from consumers; Romanian text.

**Cut (review L1):** write-only mode (nothing to fall back from: EverShell never reads);
per-condition topics in 3.9.0; a Klopot MQTT 3.1.1 mode. **Separate item:** webhook hardening.

## 3. Topics

### 3.1 Grammar (version 1)

```
prefix   = seg *2( "/" seg )                 ; 1–3 segments, default "evershell"
seg      = 1*32( a-z / 0-9 / "_" / "-" )     ; never starts with "$"
id       = 26( a-z / 2-7 )                   ; RFC 4648 base32, lower case
snapshot = prefix "/" id "/snapshot"
event    = prefix "/" id "/events/" kind     ; a KINDS key, "test" or "events_lost"
status   = prefix "/" id "/status"
```

Consumers parse **relative to their configured prefix** (it may have up to 3 segments), never by
segment position. Longest topic 149 bytes; `mqttevents.topic()` asserts the grammar and a 256-byte
cap. A mapping change that alters a condition's meaning uses a new family name.

### 3.2 The deployment id

`app_settings.mqtt_id`, from `secrets.token_bytes` the first time publishing is enabled. It names
this deployment on the broker (`PUBLIC_URL` is display only), is shown read-only in Settings with
the ACL lines to paste (§14.2), and changes only through the "separate copy" decision (§12.2).

## 4. The snapshot

### 4.1 Payload

`<p>/<id>/snapshot`, **retained, QoS 1, no Message Expiry** (an old snapshot with a passed lease
tells a consumer more than no snapshot; both mean "stale", neither means "recovered"). UTF-8 JSON,
compact, keys sorted, conditions sorted by `key`.

```jsonc
{"v":1,"src":"<id>","type":"snapshot",
 "rev":{"boot":41,"inc":"9f2c4e1a7b3d5e60","seq":1873},
 "ts":1795862461123,"valid_until":1795862641,"lease_s":180,"retired":false,
 "families":{
   "backup":      {"state":"observed","complete":true,"bad":0,"unknown":0,"included":0},
   "cert":        {"state":"unknown", "complete":true,"bad":0,"unknown":0,"included":0},
   "health":      {"state":"observed","complete":true,"bad":1,"unknown":1,"included":2},
   "host_offline":{"state":"observed","complete":true,"bad":1,"unknown":0,"included":1}},
 "truncated":false,
 "unknown":["health/agents.unreachable"],
 "conditions":[
  {"key":"health/gateway.disk","family":"health","subject":"gateway.disk","kind":"health",
   "severity":"critical","since":1795860000,"muted":false,"title":"Gateway disk is 96% full",
   "link":"https://wt.example.org/#/settings/health","fields":{"check":"gateway.disk","params":{"pct":96}}},
  {"key":"host_offline/12","family":"host_offline","subject":"12","kind":"host_offline",
   "severity":"warning","since":1795862400,"muted":true,"title":"web-03 is offline",
   "link":"https://wt.example.org/#/h/12","fields":{"host":"web-03","host_id":12,"reason":"silent"}}]}
```

- **`families`** lists every family of this schema version, always. `state`: `observed` (the
  producer has completed a full pass since boot, §7.2), `unknown` (not yet, or its producer stopped
  reporting) or `off` (its switch is off in Settings). `bad` / `unknown` count the family's true
  totals; `included` counts what is in this message; `complete` is false when anything of that
  family was left out (§4.4).
- **`conditions`**: the bad conditions, each with `key = family "/" subject` (subjects as in §6.1,
  never free text), `kind`, `severity` (`info` | `warning` | `critical`), `since` (start of the bad
  episode, epoch s, presentation only), `muted` (§7.1), `title`, `link`, `fields`.
- **`unknown`**: keys whose current state EverShell cannot tell (a health check that could not
  run, a certificate probe `error`, a host that has never sent a heartbeat).
  A consumer keeps an episode open for such a key and opens nothing for it.
- **`retired: true`** only on the final snapshot to an abandoned destination (§11.3):
  `conditions` and `unknown` empty, every family `unknown`.

### 4.2 Version

`rev` orders snapshots causally; `ts` and `since` are for display.

- **`boot`**: `app_settings.mqtt_boot`, incremented and committed (on a connection with
  `synchronous=FULL`, §12.1) once per process before its first connect. It only grows on one
  database; a restored database can be lower than what the broker last saw.
- **`inc`**: 64 random bits (16 hex) per process start; tells two processes with the same `boot`
  apart (a raw copy, a restore).
- **`seq`**: in memory, starts at 1, +1 on every snapshot publish of this process.

The consumer rule (Klopot §5.2 specifies it exactly): same `inc` → newer iff `seq` is greater; a
new `inc` with a greater `boot` → a restart, accept; a new `inc` with `boot` ≤ the last one → a
restore or a second writer: the snapshot may **open** but not **close**, the consumer raises its
single "data not trustworthy" condition (`conflict`), and adopts the new incarnation only after
the old one has been silent for two leases. EverShell needs no wall clock and no broker read for
any of this.

### 4.3 Freshness and cadence

- **Lease:** `valid_until = now + lease_s` (180 s = three heartbeats; epoch s). Past it (plus the
  consumer's skew tolerance) the consumer marks the data stale and closes nothing. On a live
  message a consumer also caps the deadline at receipt + `lease_s`, so an EverShell clock running
  ahead cannot stretch it; a clock running behind causes a false stale (noise, not a missed
  alarm), shown in the consumer's input status.
- **When:** on every change of the stable content (families, conditions, unknown, retired; not
  `ts`, `rev`, `valid_until`), coalesced to at most 1/s (1 per 5 s above 64 KiB encoded), and
  every **60 s** as a heartbeat. Conditions carry no volatile counters (no `silent_s`), so a
  steady outage does not rewrite the snapshot every sweep.
- **Clean stop** does not shorten the lease: an upgrade restart (< 3 min) stays fresh; a longer
  stop goes stale on its own.

### 4.4 Bounds and truncation

At most **1 000 conditions + 1 000 unknown keys**, ≤ 2 KiB per condition, ≤ **256 KiB** encoded
and ≤ the broker's CONNACK Maximum Packet Size − 1 KiB, whichever is smaller. Over a bound,
EverShell keeps conditions by severity (critical first), then oldest `since`, then `key`; unknown
keys by `key`; every family that lost an entry gets `complete: false`, and top-level `truncated:
true`. **A consumer never closes on absence in an incomplete family** and raises its "data
incomplete" condition (`truncated`); omitted episodes stay open. A snapshot that cannot fit even
with no conditions (impossible by construction; asserted by a test) is not sent and
`alerts.mqtt` is critical.

### 4.5 What a consumer may conclude

| Snapshot (accepted, lease valid, not `retired`) | Key present | Key in `unknown` | Key absent |
|---|---|---|---|
| family `observed`, `complete` | bad | keep as is | **recovered** |
| family `observed`, not `complete` | bad | keep as is | keep as is |
| family `unknown` or `off` | bad | keep as is | keep as is |

Not accepted (older `rev`), stale, `retired` or `conflict`: open-only or nothing (Klopot §5).
`off` deliberately closes nothing: switching a family off is an administrative act that leaves the
consumer's episodes to its operator (open question §16.2-1).

## 5. Payloads

### 5.1 Common fields and limits

UTF-8 JSON, compact, keys sorted. `v` (`1`; a consumer ignores a `v` it does not know), `src`
(the `<id>`, checked against the topic), `type` (`snapshot` | `event` | `status`), `ts` (publish
time, epoch ms, display). Events ≤ 4 KiB; snapshot §4.4; status ≤ 1 KiB.

```jsonc
// <p>/<id>/events/new_login   not retained, QoS 1, Message Expiry = remaining TTL (§9)
{"v":1,"src":"…","type":"event","eid":"01JD…","kind":"new_login","group":"account",
 "severity":"warning","ts":…,"title":"New sign-in","link":"…",
 "fields":{"browser":"firefox","email":"","ip":"","os":"linux","user_id":7}}
// <p>/<id>/status             retained, QoS 1
{"v":1,"src":"…","type":"status","status":"online","since":…,"ts":…,"version":"3.9.0","name":""}
// the Will, same topic, retained, QoS 1 (built once per connection, no name, no ts)
{"v":1,"src":"…","type":"status","status":"offline","reason":"lwt"}
```

Events add `eid` (a ULID, 26 characters, reused on every retry), `kind`, `group`, `severity`,
`title`, `link`, `fields`. Status: `status`, `reason` on offline (`lwt` | `shutdown` | `retired`),
`since`, `version`, `name` (§5.3). Status says whether EverShell is connected; it never certifies
the snapshot.

### 5.2 Field kinds

`mqttevents.SCHEMA` lists each family's and kind's fields with a kind; nothing else reaches a
payload. A value that fails its kind becomes `""` / `0` and is counted (`field_rejected`).

| Kind | Rule |
|---|---|
| `int`, `bool`, `enum(…)` | the Python type, bounded per field / one listed value |
| `name` | cut to 256, characters outside `[A-Za-z0-9 ._:@/+-]` dropped, ≤ 64 |
| `ip` | parsed with `ipaddress`, printed canonically |
| `email` | `^[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,189}$` after lower-casing, ≤ 254 |
| `browser` / `os` | enums from the local UA classifier; never the raw User-Agent |
| `fingerprint` | `^SHA256:[A-Za-z0-9+/]{43}$` |
| `text(<key>)` | from a fixed catalogue keyed by message key / `what_key`; unknown key → a fixed generic text |

No remote or free text: backup, provider and agent errors become a `code` enum; health text is the
check's fixed message with its `int`/`enum` parameters; never terminal content (session titles,
replay labels, commands), credentials, tokens, keys, URLs with userinfo or the webhook URL.
**Scrubbing** (`alert_history.scrub`) runs over the encoded payload as a second control; a hit
means a field kind is wrong, so the message (or, for the snapshot, that condition, counted and
listed as `unknown`) is **not sent** and `scrub_hit` is counted.

### 5.3 Privacy gates (review M5)

Order is fixed: typed producer arguments → **gates** → `title` / `link` / `fields` rendering →
scrub. The renderer never sees a gated value, so a title cannot leak what a field hides.

| Switch | Default | Off means |
|---|---|---|
| Host and certificate names (`host`, group, cert `name`, agent IPs, `link`, status `name`) | **on** | ids only, `link = ""`, `name = ""`, titles use "host 12" |
| Account emails | **off** | `email = ""`; `user_id` stays |
| Client IP addresses (sign-in, lockout, enrollment source, replay) | **off** | `ip = ""` |

- **Status `name`** defaults to the host of `PUBLIC_URL` only while host names are on; the Will
  never carries a name, so a switch change needs no reconnect.
- **Always leave** (documented in Settings): the deployment id, host / user / link ids, check ids,
  certificate-name hashes, `agent_instance`, SSH key and host-key fingerprints, eids, versions.
- **What opt-out rewrites:** the next snapshot (≤ 1 s) and status replace the retained copies on
  the broker. Events already delivered, consumer databases and broker logs keep what they got.
- **Producer arguments become typed** (today free-form): `notify_host_key_changed` gains
  `fingerprint`; the SSH-key deploy producer gains `source_id` and `target_id`; enrollment passes
  the enrollment source IP separately from the agent IP. Capture happens in `email_alerts._fire`'s
  fan-out before `alert_history` writes and independent of their success and of per-user
  preferences; the other channels' own delivery rules are unchanged.

## 6. Mapping (every `alert_history.KINDS` entry)

### 6.1 Snapshot families

| Family (kind) | Observed in | In `conditions` | In `unknown` | Severity | Fields |
|---|---|---|---|---|---|
| `host_offline` (`host_offline`) | `core.sweep_hosts_offline`, every pass, every host that ever sent a heartbeat | silent > `HEARTBEAT_STALE` | never sent a heartbeat (the family itself is `unknown` until `HEARTBEAT_STALE` after boot) | warning | `host_id`, `host` name, `reason` enum(`silent`, `uninstalled`) |
| `health` (`health`; `gateway.disk` → `gateway_disk`, `alerts.delivery` → `alert_delivery`) | `syshealth` after each run, **before** `_maybe_alert` | warning / critical | could not run; not run within 2× its interval | the check's | `check` enum, `params` ≤ 8 `int`/`enum` |
| `backup/local` (`backup_failed`) | `backup_api` scheduled tick | snapshot failed | — | critical | `target`, `code` enum(`no_space`, `auth`, `network`, `timeout`, `integrity`, `other`), `last_ok` |
| `backup/offhost` (`backup_failed`) | `cloudbackup` after each upload | fails ≥ the email threshold | — | critical | as local + `provider` enum, `fails` |
| `cert` (`tls_cert`) | `certmon` per scan and name | `expiring`, `expiring_soon` (warning); `expired`, `default`, `mismatch` (critical) | `error`: the probe failed (unreachable is not expired) | per state | `name`, `scope` enum(`main`, `forward`), `cert_state`, `days_left` |

Subjects: host id (decimal); syshealth check id `[a-z0-9._-]{1,40}`; `local` | `offhost`; 32 hex =
first 128 bits of sha256(certificate name). A deleted host, a removed check or an unmonitored
name simply leaves the snapshot (recovery). **One owner per subject:** a test walks the syshealth
catalogue and asserts each check id is in `health` or owned elsewhere (`certs.*` → `cert`,
`backup.*` → `backup`; `signing.state`, `agents.update_blocked`, version checks and `alerts.mqtt` →
none). `alerts.delivery` **is** published; `alerts.mqtt` (§11.5) never is.

### 6.2 Events

| Kind | Group | Severity | Fields (`*` = cleared by a §5.3 switch) | Default |
|---|---|---|---|---|
| `agent_relocation` | security | critical | `host_id`, `host`*, `agent_instance` | on |
| `host_enrolled` | security | warning | `host_id`, `group`*, `ip`* (enrollment source) | on |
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
| `test` / `events_lost` | system | info / warning | `user_id` / `count`, `since`, `reasons` (§9) | — / always |

- **Never:** `session_idle`, `system`, anything about MQTT itself.
- **Dispatch** is in `email_alerts._fire`'s fan-out, on (kind, message key, severity, `what_key`
  for `security_change`). A tuple not in the table is not sent and is counted (`unmapped`); a test
  drives every call site and asserts zero, and that message keys owned by a snapshot family
  (`host_offline*`, `host_online`, `health*`, `backup_*`, `cert_*`) never become events.
- **Per-user preferences** (`alert_prefs`) never decide what reaches the broker: it is an
  organisation channel. The switches in Settings decide.

## 7. Observations

### 7.1 `observe`

Producers call `mqttevents.observe(family, subject, state, severity=None, fields=…)` with what they
just measured, **before** any email mute, dedup or "already notified" gate: `bad` → in
`conditions`; `good` / `gone` → removed; `unknown` → moved to `unknown` (a previous bad keeps its
`since` for when it comes back bad). It only updates the in-memory `truth` map and marks the
snapshot dirty: no network, no blocking, no exception into the producer; it returns at once when
disabled. **Mutes** (`alerts_muted`, a System health mute) do not remove a condition: it carries
`"muted": true` and consumers decide; a mute never turns bad into absent.

### 7.2 Boot and coverage

Nothing observed before this process is used. A family becomes `observed` after its producer's
first complete pass (every host swept after `HEARTBEAT_STALE`, every enabled check run once, one
certmon scan, the first backup result or schedule read). A family whose producer has not completed
a pass in 3× its interval goes back to `unknown` (a stuck scheduler is not health).
Time-based conditions use `time.monotonic()` and are re-evaluated after a restart.

### 7.3 Authority sweep and bounds (review M8)

Every 10 minutes, and once per family when it becomes observed, each entry of `truth` is checked
against its family's authority (hosts, syshealth catalogue, backup settings, certmon's names, the
switches); missing → removed. `truth` holds only bad and unknown entries (healthy = absent), capped
at **10 000**; above the cap new entries of that family are counted and the family is marked
`complete: false` until it shrinks, so overflow can only hold episodes open.

## 8. Connection

### 8.1 Session

- **MQTT 5**: refusals are visible (PUBACK `0x87`; 3.1.1 acknowledges an ACL-denied QoS 1 publish
  as if it worked), plus Message Expiry, CONNACK limits, DISCONNECT reasons.
- Client id `evershell-<id>`; **Clean Start 1, Session Expiry 0**; Will = §5.1 offline on
  `<p>/<id>/status`, retained, QoS 1, Will Delay 0. Keepalive 30 s.
- **CONNECT properties:** Maximum Packet Size 16 KiB and Receive Maximum 1 (EverShell never
  subscribes, so it only receives acknowledgements). **CONNACK checks:** Retain Available 0 or
  Maximum QoS 0 → refused (`alerts.mqtt` critical); Receive Maximum caps in-flight (≤ 20);
  Maximum Packet Size caps the snapshot (§4.4) and drops events above it (`too_large`).
- **Order after CONNACK:** status `online` → snapshot → queued events. Nothing waits on a read.
- **Reconnect:** backoff 1 s → 5 min with full jitter, reset after 60 s connected. A refusal that
  will not fix itself (CONNACK `0x86` / `0x87` / `0x8C`, TLS verification, address policy) goes
  straight to 5 min and raises `alerts.mqtt` critical.

### 8.2 Clean stop and collisions (review M2)

- **Clean stop:** publish `offline, reason shutdown` (retained), wait for its PUBACK and drain
  events, ≤ 3 s together; then DISCONNECT `0x00`. Without that PUBACK, DISCONNECT `0x04`
  ("disconnect with Will"), so the broker still publishes the offline Will.
- **Takeover:** the broker disconnects the older holder of a client id with `0x8E`. Three
  takeovers in 10 minutes → **automatic reconnect stops** (`collision`), `alerts.mqtt` critical
  "another EverShell publishes as this deployment". It resumes only on an explicit **Reconnect**
  in Settings (§11.4) or a process restart (one attempt, then the same rule).
- **Not a fence.** A second writer with another client id and the same credentials causes no
  takeover; consumers see it as an `inc` conflict (§4.2). Shared brokers get one account per
  deployment scoped to its id, with the client id bound to the account where the broker supports
  it (Mosquitto dynamic security `clientid`; verified in phase 5). INV-15 says "detected", not
  "prevented".

### 8.3 Acknowledgements and the retry owner (review M4)

- **One retry owner, the application.** Each connection attempt is a new `_PinnedClient` with a
  new **generation**; the old client and its in-flight QoS 1 state are discarded, so paho never
  replays across reconnects. Every publish is tracked by (generation, mid) → operation, through
  the reason-bearing MQTT 5 callbacks; a callback of an older generation is ignored.
- **PUBACK:** `0x00` and `0x10` (no matching subscribers) are success: the broker accepted it,
  nothing more (not subscriber delivery, not fsync). `0x87` on the snapshot or status → critical;
  on an event → counted `rejected`, not retried. Other `≥ 0x80` → counted, not retried.
- **Snapshot:** never retried as such; after a reconnect the *current* snapshot is sent (new
  `seq`), so an old one can never be replayed after a newer state.
- **Events:** unacknowledged ones go back to the head of the queue with the same `eid` (§9).

## 9. The event queue

- **In memory**, ≤ **1 000 events / 2 MiB**, drop-oldest; nothing queued while held, disabled or in
  `collision`. Not persisted: a persisted outbox replays after a restore. The same events reach
  email, webhook, Web Push and the in-app history, which persist.
- An entry is (route revision, kind, eid, monotonic creation time, **typed producer arguments**).
  It is **rendered at send time** under the current switches, so a privacy change applies to what
  is still queued and a kind switched off is dropped (`disabled`).
- **Route binding (review H5):** a route change (§11.3) drops every queued entry (`route_changed`);
  nothing authorized for the old destination reaches the new one.
- **Expiry:** Message Expiry = 86 400 s − age; an entry older than 24 h is dropped (`expired`), so
  retries never renew it.
- **Loss accounting** by reason (`queue_full`, `rate_limited`, `rejected`, `too_large`,
  `scrub_hit`, `field_rejected`, `held`, `disabled`, `route_changed`, `expired`, `shutdown` = left
  at a clean stop, saved for the next boot), shown in Settings and `alerts.mqtt`, and sent as one
  `events_lost` after the next connect. **A crash loses unsent events uncounted** (accepted,
  §16.1-5); the next boot finds no clean-stop marker and says "events since the last start may be
  missing".
- **Duplicates** are possible (lost PUBACK); consumers dedupe by (`src`, `eid`), window ≥ 48 h.
- **Rate limit** before enqueue: 60/min, burst 120, and 20/min per kind.
- **Combined network budget per connection** (review M8): snapshot ≤ 1/s (≤ 1/5 s above 64 KiB),
  events ≤ 2/s, status on change, test 1 / 5 s per user; ≤ 20 in flight. The snapshot is never
  behind events, so a recovery cannot starve behind a storm; it is one message, so no severity
  ordering can delay a lower-severity recovery.

## 10. Library and transport (review M3)

### 10.1 Choice

- **paho-mqtt 2.2.x, exact pin** in `requirements.lock`. The Eclipse reference client, MQTT
  3.1.1 / 5, `Requires-Python >= 3.9`, no runtime dependencies. Licence `EPL-2.0 OR
  BSD-3-Clause`; EverShell takes BSD-3-Clause. aiomqtt (wraps paho, no place for the pinned dial)
  and an in-house client: rejected. Adding it: `scripts/relock-reqs.py paho-mqtt==2.2.<x>`,
  install the lock, `pip-audit`, full gate.

### 10.2 On the event loop (`gateway/app/mqttlink.py`)

- **One supervisor task** owns the link; every step (DNS, connect, publish, callback, timer)
  carries the route revision and generation, and does nothing when either is no longer current.
- **Resolver:** its own one-thread executor, submitted explicitly with `run_in_executor`
  (`loop.getaddrinfo` takes no executor). While a lookup is outstanding a new one is **not
  queued**: the attempt fails `resolver_busy`, so nothing waits behind a stalled thread
  (`resolver_stalled` warning after 60 s). At shutdown `shutdown(wait=False,
  cancel_futures=True)`; a stuck thread is abandoned (daemon) and never touches the client.
- **Address policy (§10.4) on every candidate**, or the whole answer is refused.
- **Pinned dial:** `class _PinnedClient(paho.Client)` overrides `_create_socket_connection` (the
  only TCP dial in paho 2.2) to connect to the validated **numeric sockaddr** (family, literal,
  port; flowinfo and scope 0). `self._host` stays the configured name for SNI and hostname
  verification; `_get_proxy` is never called. A contract test fails if paho stops calling it.
- **End-to-end deadline 15 s** for DNS + TCP + TLS + CONNACK (`asyncio.wait_for` over the whole
  attempt; socket timeouts alone are not a deadline). The blocking TCP/TLS part runs on a second
  one-thread executor; when it returns, the loop thread owns the socket and the worker never
  touches it again. If the generation changed meanwhile, the loop closes the socket and registers
  no watcher. Then paho's external-loop API (`add_reader` → `loop_read`, `add_writer` →
  `loop_write`, a 1 s timer → `loop_misc`). Callbacks only enqueue; no producer awaits the broker.
- **Receive bound:** a contract test sends a packet above the advertised Maximum Packet Size; if
  pinned paho does not refuse it, the socket wrapper closes the connection when a fixed header
  announces more than 16 KiB (fail closed).

### 10.3 TLS

`mqtts://host[:port]` only (default 8883); `mqtt://` is refused (`settings.mqttTlsRequired`).
`ssl.SSLContext(PROTOCOL_TLS_CLIENT)` (`CERT_REQUIRED`, `check_hostname`, TLS ≥ 1.2), then
`load_default_certs()` or, with a CA bundle, `load_verify_locations(cadata=…)` **only**. Bundle on
save: ≤ 64 KiB, 1–16 PEM `CERTIFICATE` blocks and nothing else, else `settings.mqttCaInvalid`.
Verification cannot be turned off. Peer certificate `notAfter` < 30 days → warning.

### 10.4 Broker address policy

Refused for every candidate, after classifying embedded IPv4 (IPv4-mapped, 6to4, NAT64
`64:ff9b::/96`; the classification never rewrites the address that is dialled, so a valid NAT64
endpoint stays usable): loopback, link-local (incl. `169.254.169.254`, `fd00:ec2::254`),
unspecified, multicast, broadcast, and any **scoped** IPv6 address (`%zone`). Private (RFC 1918,
ULA, CGNAT) and public addresses are allowed: brokers live on the LAN. Checked at save (when the
name resolves) and before every connect (`settings.mqttAddressRefused`, `alerts.mqtt` critical).

## 11. Configuration, Settings, routes, health

### 11.1 Settings and environment

Settings win over env **as a whole**, never field by field. Env is validated at boot by the save's
function; an invalid env value is not used and `alerts.mqtt` is critical.

| Setting | Env | Stored in | Notes |
|---|---|---|---|
| enabled | `WEBTERM_MQTT_ENABLED` | `mqtt_broker.enabled` | default off; §11.4 |
| broker URL | `WEBTERM_MQTT_URL` | `mqtt_broker.url` | `mqtts://host[:port]`; no userinfo, path, query, fragment; ≤ 255 |
| username | `WEBTERM_MQTT_USERNAME` | `mqtt_broker.username` | ≤ 128, no control characters |
| password | `WEBTERM_MQTT_PASSWORD` / `_FILE` | `mqtt_broker.password_encrypted` | `security.encrypt_secret`; `legacyvault`'s inventory covers it; the UI gets `has_password` only; a `_FILE` is re-read at each connect (rotation) |
| CA bundle | `WEBTERM_MQTT_CA_FILE` | `mqtt_broker.ca_pem` | optional, not secret |
| prefix, name | `WEBTERM_MQTT_PREFIX`, `_NAME` | `mqtt_broker.prefix`, `.name` | §3.1; §5.3 |
| switches | — | `app_settings.mqtt_kinds`, `mqtt_meta` | deviations from §6 defaults; §5.3 |
| id, binding, boot | — | `app_settings.mqtt_id`, `mqtt_binding`, `mqtt_boot` | §3.2, §12.1, §4.2 |

`mqtt_broker` (one row, `CHECK (id = 1)`, with `rev`, `updated_at`) is a new table in `db.SCHEMA`.

### 11.2 Settings card

A fourth card in `AlertDeliveryTab.tsx`, **Event publishing (MQTT)**: on/off (Owner), URL,
username, password ("set" / replace), CA bundle (advanced), prefix, name, the deployment id (copy,
ACL snippet), the metadata switches with the "always leave" list, per-family / per-kind switches,
**Test publish**, **Reconnect** (shown in `collision`), status lines (connected since or last
error code; snapshot rev, size, last PUBACK; conditions / unknown / truncated; queued events;
losses in 24 h; broker certificate expiry), the retirement result (§11.3) and the hold banner
(§12.2). i18n `settings.mqtt.*` and `err.settings.mqtt*` in `en.ts` and `ro.ts`;
`lib/settingsIndex.ts` entry `mqtt` (keywords `mqtt broker mosquitto events publish home assistant
klopot evenimente`); pure logic in `lib/mqttEvents.ts` with its vitest.

### 11.3 Route revisions and retirement (review H5)

The **route** = (URL, username, password, CA, prefix, `<id>`, enabled). `mqtt_broker.rev` grows on
every change; the save holds the link's lock, so a route change is serialized with DNS, connect,
sends and callbacks (§10.2). On a change, in order:

1. If connected to the old route: publish the **retired snapshot** (§4.1, next `seq`) and status
   `offline, reason retired`, wait ≤ 5 s for both PUBACKs, DISCONNECT `0x00`.
2. Drop the event queue (`route_changed`); bump the generation.
3. Connect to the new route (if enabled).

When step 1 cannot complete (old broker unreachable, refused), Settings shows "the old destination
was not retired" with the exact clean-up (`mosquitto_pub … -r -n -t <old p>/<old id>/snapshot` and
`…/status`), and `alerts.mqtt` warns until an administrator dismisses it. Until then consumers of
the old destination see the lease expire: **stale, not recovered**. A metadata switch change is not
a route change: the next snapshot simply re-renders.

### 11.4 Routes

Each gets its Appendix A row in `ROLES-AND-SSH.md` and its `err.*` keys; the frontend wraps
mutations in `withAccessReauth`.

| Route | Method | Perm | Re-auth | Guard | Does |
|---|---|---|---|---|---|
| `/api/settings/mqtt` | GET | `settings.manage` | — | — | Config without the password; status; hold; retirement result. |
| `/api/settings/mqtt` | POST | `settings.manage`; **Owner level** when `enabled` goes false → true | `reauth_for_access_change` | `rev` | Save, including disable and switches (silencing alerts is an attacker goal). Validates URL, address policy, CA, prefix. `notify_security_change(…, fleet=True, what_key="mqtt_changed")`; `audit.detail`: broker host, changed field names, enabled old → new. |
| `/api/settings/mqtt/test` | POST | `settings.manage` | — | — | One `events/test`, waits ≤ 5 s for the PUBACK: `ok`, `not_connected`, `not_authorized`, `timeout`, `held`. 1 / 5 s per user. |
| `/api/settings/mqtt/reconnect` | POST | `settings.manage` | `reauth_for_access_change` | `rev` | Leaves `collision` (§8.2); audited. |
| `/api/settings/mqtt/retired` | POST | `settings.manage` | — | `rev` | Dismisses the "not retired" warning after a manual clean-up; audited. |
| `/api/settings/mqtt/hold` | POST | `settings.manage` + Owner level (`authz.owner_level`) | yes | `hold_rev` | `{decision: "replaces", original_stopped: true}` or `{decision: "copy"}` (§12.2). |

**Env activation:** `WEBTERM_MQTT_ENABLED=1` is honoured (whoever sets the container's env already
controls the install), but only while no settings row exists, never through a hold, and never
written by `--with-mqtt` (§14.3). Codes (under `settings.`): `mqttUrlInvalid`, `mqttTlsRequired`,
`mqttAddressRefused`, `mqttCaInvalid`, `mqttPrefixInvalid`, `mqttStale`, `mqttHeld`, `mqttBusy`,
`mqttOwnerOnly`.

### 11.5 System health: `alerts.mqtt`

`Check("alerts.mqtt", "fast", …, kind="alert_delivery", critical=True)`, delivered to every channel
**except** MQTT. **Critical:** held; enabled and disconnected > 5 min; credentials, TLS, address
or CONNACK capability refused; a snapshot or status PUBACK refused; `collision`; invalid env.
**Warning:** truncated snapshot; old destination not retired; event losses in 24 h; resolver
stalled; broker certificate < 30 days; previous stop not clean. **None** when disabled.

## 12. Restore, copies, INV-15 (review M1)

A restored or moved database must not publish as the original: two writers on one `<id>` replace
each other's snapshot, and a copy describes another fleet.

### 12.1 Hold triggers and the receipt

- **Receipt** `DATA_DIR/restore-receipt.json` (≤ 1 KiB, `{"v":1,"id":<128-bit hex>,
  "apply":<staged apply id>,"at":…,"path":"legacy"|"protected"}`), written with
  `backup._atomic_write` + `_fsync_dir(DATA_DIR)` where a restore becomes irreversible:
  - protected: in `backup._apply_protected` after `_write_flag(state="committed")`, before
    `_finish_restore`, on the normal and the committed-resume branch;
  - legacy: in `apply_pending_restore`, under its existing process lock (it does not take
    `_restore_lock`; lock order unchanged), after the DB copy is made durable: `_atomic_copy` is
    rename-only today, so the copy gains a file fsync before `os.replace` and `_fsync_dir` after
    it, then the receipt, then staging and flag go.
  - **Identity per staged apply:** an existing receipt is kept only when its `apply` equals the
    apply being resumed (the directory is re-fsynced); any other apply writes a new receipt with a
    new `id`, so a decision made for an earlier restore cannot authorize this one.
  - A failed write raises: the boot stops as `operation-incomplete` and resumes.
  - Excluded by name (the receipt and its `*.tmp*` names) from `keys.is_reserved_name`,
    `find_reserved`, `volume_kind()` format detection, the migration inventory, snapshots and
    archives.
- **Binding** `mqtt_binding = {id, installation, origin}`: the installation id of the keyring that
  `bootkeys` re-opens with the existing master key before any DB access (or `legacy`), and the
  canonical origin of `PUBLIC_URL`; written when the id is made and when a hold is resolved. A boot
  where either differs holds. `bootkeys.STATE["restore_applied"]` holds the current boot too.
- **INV-14 is untouched:** a wrong or missing key stops the boot before any apply or receipt
  operation; a test boots with the wrong master key and asserts the data directory is
  byte-identical and no receipt was read or written.
- **Bounded read:** `O_NOFOLLOW`, regular file, ≤ 1 KiB, JSON with the fields above. An unreadable,
  oversized or malformed receipt **is** a receipt; its `hold_rev` is a fresh random token per boot,
  so no earlier decision can match it.

**The receipt is the hold.** Every boot re-derives the hold from it. The decision: on its
connection, `PRAGMA synchronous=FULL` (set outside the transaction, under the DB write lock so no
other write interleaves), commit (binding, `mqtt_resolved_receipt = id`, and for a copy the new id
with `enabled = 0`), back to `NORMAL`, then unlink the receipt and fsync the directory. If power
loss undoes the unlink, the next boot finds a receipt whose `id` equals `mqtt_resolved_receipt`
and only completes the unlink; any other receipt holds. A binding mismatch is likewise re-derived
until the decision rewrites the binding. `hold_rev` = the receipt id, the per-boot token, or a
digest of the mismatching binding.

**Every connect path is behind the gate:** `mqttlink` has one `_may_connect()` consulted by the
supervisor, the test route, the retirement step and the reconnect route; env-activated
configuration and a restored pre-3.9 backup pass through the same gate (the receipt is written by
the 3.9 restore code whether or not MQTT was configured). Tests have no bypass.

### 12.2 The hold and the decision

While held, EverShell **does not connect to the broker at all** (no status, Will, snapshot, test,
retirement or event; events are counted as `held`). Producers keep observing. Saves and tests
answer 409 `settings.mqttHeld`; `alerts.mqtt` is critical on the other channels. The banner
offers, with Owner level + re-auth + `hold_rev`, audited and with `notify_security_change`:

- **"This instance replaces the original"** (`original_stopped: true`): the Owner confirms the
  source instance has stopped for good. Binding rewritten; publishing resumes as configured. The
  restored `mqtt_boot` may be lower than what consumers saw: they treat it as a `conflict` and
  adopt the new incarnation once the original has been silent for two leases (§4.2).
- **"This is a separate copy"**: a new `<id>`, **publishing off** until an Owner enables it
  (§11.4), the old id's topics left untouched (they belong to the original). The banner shows the
  new ACL lines.

The UI suggests `copy` when the origin changed and `replaces` otherwise; it never decides.
**Out of scope:** an identical raw copy of a live volume cannot be told apart locally; §8.2 and
the consumers' `inc` conflict detect it.

### 12.3 Candidate INV-15 (to `INVARIANTS.md` with anchors in the implementation PR)

> **INV-15: the published snapshot is current truth from this instance only (3.9).**
> - A restored or moved instance (restore receipt, another installation id or origin) does not
>   connect to the broker until an Owner, after re-auth, confirms it replaces the original or
>   declares it a copy (new deployment id, publishing off). Every boot re-derives the hold.
> - The snapshot comes only from observations of the running process. Absence means healthy only
>   for a family marked `observed` and `complete`; `unknown` never closes anything; nothing stored
>   in the database is replayed to the broker.
> - Payloads carry only allowlisted typed fields, gated before rendering: never a secret,
>   credential, remote error text or terminal content.
> - A second writer on the same deployment id is detected (takeover, `inc` conflict), not
>   prevented. Out of scope: an identical raw copy of a live volume.

## 13. Security

- **The broker is a trust boundary.** Readers of `<p>/<id>/#` learn fleet health, host names
  (unless off) and the security stream; consumers get read-only accounts. Only EverShell's account
  may write the prefix, and it may **only write**: EverShell reads nothing back, so a forged
  message can mislead consumers until the next snapshot (≤ 60 s) but never EverShell.
- **Never sent:** secrets, terminal content, remote error text, raw User-Agents (§5.2); personal
  data only on opt-in (§5.3). Credentials are encrypted at rest and appear only in CONNECT.
- **Sentinel tests:** sentinel broker password, CA, webhook and SMTP secrets, host credential and
  session title, and **bare** sentinels (no `key=` context) planted in every producer parameter
  (backup error, host-key detail, health parameter, email, User-Agent, replay label, host name with
  the switch off). After every path the test greps payloads, Will, status, log, audit, status JSON,
  exceptions and the DB; the decrypted `*_encrypted` columns are exempt only for the secret they
  are meant to hold. A fake broker echoes sentinels in reason strings and user properties.
- **Audit:** every save, reconnect, dismissal and decision (actor, changed field names, broker
  host, result; never the password).

## 14. Compose and the bundled broker (review M6)

### 14.1 Service (`docker-compose.prod.yml`; `docker-compose.yml` for development)

```yaml
  mosquitto:
    image: docker.io/library/eclipse-mosquitto:2.0.<x>@sha256:<digest>   # exact pin
    profiles: [mqtt]
    restart: unless-stopped
    user: "1883:1883"            # + read_only, cap_drop ALL, no-new-privileges, mem/pids limits
    volumes:                      # no `ports:` and no `labels:`, on purpose (§13)
      - ./deploy/mosquitto/mosquitto.conf:/mosquitto/config/mosquitto.conf:ro
      - ./secrets/mosquitto/broker:/mosquitto/secrets:ro   # passwd, acl, server.crt, server.key
      - mosquitto-data:/mosquitto/data
    networks: [mqtt]
  app:                            # additions only
    volumes: [./secrets/mqtt-client:/run/webterm-mqtt:ro]  # password, ca.pem; empty = unset
    networks: [webterm, mqtt]
networks:
  mqtt: {internal: true}
volumes:
  mosquitto-data:
```

- **Profile-aware wiring.** Compose refuses a missing `secrets:` file, so the app reads its broker
  password and CA from a **directory** mount (the `secrets/master-key` pattern), which
  `install.sh` / `deploy.sh` always create (0700, owner 10001) and leave empty until `--with-mqtt`.
  The app joins the empty internal `mqtt` network even without the profile; a test renders both
  stacks (`docker compose config` with and without `--profile mqtt`) and asserts that the app's
  default route and DNS are unchanged.
- **Keys and permissions.** `secrets/mosquitto/ca/` (the CA key, 0400 root) is **outside** both
  mounts. `secrets/mosquitto/broker/` is 0500, owner 1883; `server.key` and `passwd` 0400, owner
  1883; `mosquitto-data` is writable by 1883 (an init step chowns a new volume).
- **No plaintext in arguments or logs:** passwords are written to 0600 files with `umask 077` and
  hashed in place with `mosquitto_passwd -U`, never `-b`; the generator prints file paths only.
- **`deploy/mosquitto/mosquitto.conf`:** `allow_anonymous false`, `per_listener_settings false`,
  `password_file` and `acl_file` from `/mosquitto/secrets`, `persistence true`, one `listener
  8883` with `certfile` / `keyfile` and `tls_version tlsv1.2`, `max_packet_size 524288`,
  `max_connections 32`, `max_queued_messages 1000`, `max_queued_bytes 16777216`,
  `persistent_client_expiration 2d`, `max_keepalive 300`, `memory_limit 134217728`, log to stdout.
  Retained storage is bounded by the ACL: only EverShell writes, two retained topics.
- A compose test asserts: no `ports`, no `labels`, an exact `@sha256` pin, the profile, the
  internal network, no secret referenced outside the profile.

### 14.2 ACLs

Bundled (one EverShell per broker, §16.1-6): `user evershell` / `topic write evershell/#`;
`user consumer` / `topic read evershell/#`. Shared broker: one account per deployment, printed by
the Settings card with the real prefix and id: `user evershell-<id>` / `topic write
<prefix>/<id>/#`; consumers `topic read <prefix>/<id>/#`. Nobody gets `$SYS/#`. EverShell needs
**no read permission**.

### 14.3 Install, deploy, upgrade, backup

- `install.sh --with-mqtt` / `deploy.sh --with-mqtt` **merge** `mqtt` into `COMPOSE_PROFILES`
  (today `deploy.sh` line ~268 sets it to `authentik` outright, and the check near line ~836 reads
  it: both become a set merge) and, once per install, generate `secrets/mosquitto/`: a private CA
  (10 years) and a server certificate for `mosquitto` plus any `--mqtt-name` (2 years) via
  `docker run --rm <WebTerm image> python -m app.admin mqtt-certs --out …` (touches no data
  directory or key, so INV-14's admin-command rule is unaffected), the passwords, `passwd`, the ACL,
  and `secrets/mqtt-client/{password,ca.pem}`. They set `WEBTERM_MQTT_URL=mqtts://mosquitto:8883`,
  the username, `_PASSWORD_FILE`, `_CA_FILE`, **never `WEBTERM_MQTT_ENABLED`**: an Owner enables
  publishing in Settings (§16.1-8).
- `deploy.sh --mqtt-renew-cert` re-issues the server certificate and restarts `mosquitto` (a
  restart is cheap: EverShell reconnects and republishes); `--mqtt-rotate` regenerates both
  passwords, restarts the broker, and the app re-reads its password file at the next connect.
- `upgrade.sh` passes profiles through (`--profile '*'` in the plan guard), never makes secrets,
  and refuses with the command to run when `mqtt` is on but `secrets/mosquitto/` is missing.
- **Klopot joining:** on the same host, Klopot's compose declares `networks: {mqtt: {external:
  true, name: <project>_mqtt}}` and uses `mqtts://mosquitto:8883` with the generated CA; from
  another host, the operator's override publishes 8883 on a LAN address (never 1883, never through
  Traefik). `deploy/mosquitto/README.md` shows both, plus adding a consumer and rotating.
- **Backup:** `mosquitto-data` needs none (the snapshot is re-sent within 1 s of connect, events
  are transient). `secrets/mosquitto/` is part of the install directory like the other secrets.

### 14.4 External broker

Leave the profile off; give Settings (or env) the `mqtts://` URL, an account that may **publish**
on `<prefix>/<id>/#` with retain, MQTT 5 and QoS 1, and the CA if private. A broker that loses its
retained store gets the snapshot back at the next heartbeat; until then consumers see no snapshot
(stale), never a recovery.

## 15. Tests, release acceptance, phasing

### 15.1 Hermetic suites

New suites (in `CI_TESTS`, count in `CONTRIBUTING.md`): `tests/mqtt_events_test.py` (mapping,
gates, snapshot, queue, hold) and `tests/mqtt_link_test.py` (transport), with a small **fake MQTT 5
broker** (`tests/mqtt_fake_broker.py`, asyncio on 127.0.0.1, test CA, configurable CONNACK
properties and PUBACK codes, drop / stall / oversize / takeover faults; no retained store or
expiry emulation needed, since EverShell never reads).

- **Contract:** golden fixtures in `tests/fixtures/mqtt-v1/` (snapshot variants, every event kind,
  status, Will) checked byte for byte and against `docs/design/evershell-mqtt-v1.schema.json`;
  **reducer fixtures** (message sequences → expected consumer actions) shared with Klopot (Klopot
  §9). Grammar: longest topic, no `+ # $`.
- **Snapshot:** families `unknown` until the first pass and after a stalled producer; `unknown`
  keys; mutes; truncation order and per-family `complete`; the broker's Maximum Packet Size
  honoured; coalescing and heartbeat; `rev` growth across a restart and with a clock stepped back;
  no volatile field changes the digest.
- **Queue and acks:** caps, per-kind limits, requeue with the same `eid`, remaining-TTL expiry,
  privacy change re-renders, route change drops, `0x87` / `0x10`, generation fencing of callbacks,
  no paho replay across reconnect.
- **Transport:** every forbidden address class (mapped, NAT64, 6to4, scoped); the dial targets the
  validated literal with no lookup or proxy read by paho; SNI on the name; CA bundle replaces the
  system store; `mqtt://` refused; the 15 s deadline; a stalled resolver blocks no later attempt;
  oversize inbound packet; takeover storm → `collision`; clean stop with and without the PUBACK.
- **Route and hold:** retirement on route change (reachable / unreachable); copy starts disabled;
  Owner-only enable. Receipt in both protected branches and the legacy path, crashes around each
  fsync; a second restore while held gets a new id; malformed receipt; held → no socket at all, for
  every connect path; decision needs Owner, re-auth, `hold_rev`, `original_stopped`; power loss
  between decision and unlink; wrong-key boot leaves the data directory byte-identical.
- **Also:** sentinels (§13); the lockstep suites (`route_auth`, `i18n_catalog`, `rbac_matrix`,
  `audit_reads`, `import_layers`, `migration_failfast`, `invariants`); vitest for
  `lib/mqttEvents.ts`.

### 15.2 Release acceptance (gate step `mqtt`, before the tag)

`scripts/ci-local.sh mqtt` (plus a CI job) runs the **pinned paho wheel** against the **pinned
Mosquitto image** with the shipped config and ACLs, on a private docker network (no port, no
labels): TLS refusals; `consumer` cannot publish and EverShell's denied publish returns `0x87`;
the Will on `docker kill`; a broker restart with and without its volume (snapshot back within one
heartbeat, consumer stale meanwhile); a broker volume rolled back to an old snapshot (older `rev`
ignored); a lost PUBACK followed by a recovery; Klopot's reducer fixtures replayed against live
delivery, including consumer downtime of hours; two writers (takeover and different client id);
an EverShell clock stepped back. The restore receipt and SQLite barriers at the real apply
boundaries; a route change and a privacy change with events queued and a snapshot retained.
**Manual:** Home Assistant reading the snapshot; Klopot's input against a staging EverShell
(disposable compose, no Traefik labels); a restore onto a second instance, both decisions.

### 15.3 Phasing for 3.9.0

PRs on `feat/mqtt-events`; nothing ships before all five and the independent security review.

1. **Link and settings:** dependency, `mqttlink.py`, `mqtt_broker`, routes, card with Test
   publish, `alerts.mqtt`, route revisions, i18n, settingsIndex, Appendix A rows. Publishes only
   `status` and `test`.
2. **Receipt and hold**, before any state is published: receipt, binding, decision route, INV-15.
3. **Snapshot:** `observe` in the four producers, coverage, authority sweep, truncation,
   retirement, JSON Schema, golden and reducer fixtures.
4. **Events:** typed producer arguments, dispatch from `_fire`, queue, rate limits, gates,
   sentinel tests.
5. **Bundled broker:** compose, `deploy/mosquitto/`, `app.admin mqtt-certs`, install / deploy /
   upgrade, the `mqtt` gate step; docs (`ALERTS.md`, `CONFIGURATION.md`, `INSTALL.md`,
   `RUNBOOK.md`), CHANGELOG.

## 16. Decisions record

### 16.1 Stefan's answers to revision 1 (2026-11-28), status in revision 2

1. **Kept.** `mqtts://` everywhere, the bundled broker included; no plain `mqtt://` anywhere.
2. **Superseded (moot).** The 7-day `ok` expiry: there are no `ok` topics; recovery is absence
   from the snapshot, freshness is the 60 s heartbeat and 180 s lease.
3. **Kept.** Host names on; account emails and client IPs off (now gated before rendering, §5.3).
4. **Kept.** Muted conditions are published with `muted: true`, now per snapshot condition.
5. **Kept.** In-memory event queue; a crash can lose unsent events uncounted (documented, §9).
6. **Kept, narrowed.** Prefix-level ACL on the bundled broker, now **write-only** for EverShell.
7. **Kept.** The pinned dial through paho's `_create_socket_connection`, exact version pin, contract
   test.
8. **Kept, enforced.** `--with-mqtt` only prepares the broker; enabling needs Owner level in the
   route (§11.4); a copy starts disabled.

Also decided by Stefan on 2026-11-28 (this revision): the snapshot model; EverShell never reads
from the broker; per-condition topics deferred; the restore receipt kept.

### 16.2 Open questions for Stefan

1. A family switched **off** closes nothing at the consumer (fail closed; the operator closes the
   episodes). Alternative: `off` closes them as `withdrawn` silently.
2. Lease 180 s / heartbeat 60 s, fixed in 3.9.0, or a setting?
3. Snapshot cap 1 000 conditions / 256 KiB: enough for the largest fleet you expect?
4. Restore "replaces": accept that consumers show `conflict` for two leases (≈ 6 min) after the
   decision, rather than a wall-clock floor in `boot`?
5. `collision` stops reconnecting until an explicit Reconnect: acceptable, or a slow automatic
   retry (e.g. 1/hour)?

### 16.3 Answers (Stefan, 2026-11-28)

These settle §16.2 and win over any earlier text that differs.

1. A family switched off closes nothing at the consumer: its episodes stay open until a person
   closes them (no silent "withdrawn" close). INV-15 keeps this wording.
2. Lease 180 s and heartbeat 60 s are fixed in 3.9.0 (not settings).
3. The snapshot cap (1 000 conditions / 256 KiB) is accepted.
4. After a "replaces the original" restore, the roughly two-lease conflict window at consumers is
   accepted; no wall-clock floor is added to `boot`.
5. On a confirmed client-id collision, reconnecting stops until an Owner clicks Reconnect (no slow
   automatic retry).

## 17. Review dispositions (`.audit/2026-11-28-mqtt-design-codex.md`)

| Finding | Disposition | Where |
|---|---|---|
| **H1** quiet / echo prove nothing | **Resolved by construction.** No consumer or producer infers completeness from timing: the snapshot is one retained message that *is* the inventory, with per-family `observed` / `complete` and a `truncated` flag. EverShell never subscribes, so there is no scan to be incomplete; a delayed older snapshot loses on `rev`. Absence closes only under §4.5's table. | §4, Klopot §5 |
| **H2** recovery lost when the broker forgets the bad | **Resolved by construction.** Recovery no longer needs the broker to remember a previous bad or `ok`: the next snapshot (≤ 60 s) omits it. A lost retained store → no snapshot → stale, nothing closes, the heartbeat repairs it. A rolled-back store → older `rev`, ignored; a new consumer sees a passed lease → stale. No expiry horizon: consumer downtime of any length is safe. An invalid payload is ignored, never a withdrawal. | §4.2–4.5, §14.4, §15.2 |
| **H3** file ACLs hide retained reads | **Removed.** EverShell needs and has no read ACL; nothing depends on SUBACK or visibility. | §8.1, §14.2 |
| **H4** wall-clock order, online certifies | **Resolved.** `rev = {boot, inc, seq}`, wall time only for display and the lease; coverage per family; stale distinct from recovered; status is informational. | §4.2, §4.3, §5.1 |
| **H5** destination edit / copy | **Resolved.** Serialized route revisions; retired snapshot + status or manual clean-up; queued events bound to the route and rendered at send time; copy starts disabled; Owner-only enable; env activation clarified. | §9, §11.3, §11.4, §12.2 |
| **M1** receipt durability | **Accepted, specified.** FULL decision commit under the write lock, receipt per staged apply, per-boot token for malformed receipts, legacy fsync without lock changes, keyring installation id, exclusions, one gate for every connect path. | §12.1 |
| **M2** takeover is detection | **Accepted.** Stop reconnecting on a takeover loop; offline PUBACK or DISCONNECT `0x04`; consumers detect `inc` conflicts; INV-15 says "detected". | §8.2, §12.3 |
| **M3** transport bounds | **Accepted.** Exact pin, numeric sockaddr, NAT64 without rewrite, scoped refused, 15 s end-to-end deadline, non-queuing resolver, socket ownership, Maximum Packet Size / Receive Maximum both ways. | §8.1, §10 |
| **M4** one retry owner | **Accepted.** The application; new client per generation; (generation, mid) tracking; `0x10` success; same `eid`; remaining-TTL expiry; Klopot acks after durable admission. | §8.3, §9, Klopot §7 |
| **M5** privacy gates, producer inputs | **Accepted.** Gates before rendering incl. status / Will; "always leave" list; typed `fingerprint`, `source_id` / `target_id`, enrollment IP; bare sentinels; encrypted-column exemption. | §5.3, §13 |
| **M6** bundled wiring | **Accepted.** Directory mount instead of compose secrets, CA key outside, UID 1883 perms, limits, exact digest pin, `mosquitto_passwd -U`, profile merge in `deploy.sh`, Klopot network join, both renders tested. | §14 |
| **M7** Klopot reducer / schema | **Accepted; replaced** by the native `mqtt_snapshot` input with an exact reducer, schemas and fixtures. | Klopot (whole page) |
| **M8** bounded maps, budget | **Simplified.** `truth` holds only bad / unknown, capped, overflow → incomplete; one coalesced snapshot cannot starve a recovery; combined budget stated; no volatile fields. | §7.3, §9 |
| **L1** scope | **Accepted.** No write-only mode, no per-condition topics, no Klopot 3.1.1 mode in 3.9.0. Bundled broker stays (optional profile). | §2 |
| **L2** expiry / setup wording | **Moot / fixed.** No state expiry; events' expiry is remaining TTL; crash loss documented; setup no longer enables publishing. | §9, §14.3 |
