# Event publishing over MQTT (design, 3.9)

**Status:** design only, nothing implemented. Branch `feat/mqtt-events`. **Revision 4
(2026-11-28): the snapshot model with incarnation lineage, broker-carried freshness and a
quarantined authority change.** Revision 2 (`c829f0d`…`a5ac92f`) introduced the snapshot after the
first independent review; revision 3 applied the re-review "Re-review a5ac92f"; revision 4 applies
"Re-review e4b789c" (`.audit/2026-11-28-mqtt-design-codex.md`; how each finding is handled: §17).
The implementation plan is §18. Revision 1 (per-condition retained topics + reconcile-on-connect)
is superseded. The Klopot consumer is specified in [KLOPOT-MQTT-INPUT.md](KLOPOT-MQTT-INPUT.md).

EverShell keeps its alert system as it is (email, webhook, Web Push, in-app bell, per-user
preferences). **Event publishing** is one more destination, off by default, that publishes to an
MQTT 5 broker on three topics:

- **snapshot** (retained, Message Expiry = the 180 s lease): the one authoritative list of every
  condition that is bad right now, with an incarnation, a sequence, the incarnations it replaces
  and per-family coverage. **Absence from a fresh, complete snapshot is recovery.** Republished on
  every change and every 60 s.
- **events** (not retained, QoS 1): one-shots (security and account events), each with an `eid`.
- **status** (retained, with a Last Will): informational only, independent of the snapshot.

**EverShell never reads from the broker.** It never subscribes, so there is no reconcile, no read
ACL, no write-only fallback and no local "published set": every publish of the snapshot replaces
the whole remote state with current truth. Klopot is one consumer among others (Home Assistant,
Node-RED, Telegraf, scripts); EverShell knows nothing about Klopot templates or episodes.

Kept from revision 1: the `KINDS` mapping, observation points, typed fields and sentinel tests,
canonical links, the metadata switches, the restore receipt and hold, the permission model, the
`*_encrypted` credential, `mqtts://` only, the pinned dial. Dropped: per-condition retained topics,
`ok` with 7-day expiry, tombstones, reconcile and the `sync` nonce, the `mqtt_published` table,
write-only mode, `ts`-based ordering, "online means current"; in revision 3 also the `boot`
counter and every "greater boot wins" or "silent for two leases" rule.

## 1. Decisions

| Question | Decision |
|---|---|
| Protocol | **MQTT 5** for EverShell and for the Klopot input (3.1.1 consumers may read the snapshot but get no expiry, ordering or limit guarantees from the broker) (§8). |
| Transport | `mqtts://` only, every network, the bundled broker included; verification always on; optional CA bundle that replaces the system store (§10). |
| `<id>` | Deployment id: 26 lower-case base32 characters (130 random bits); a copy gets a new one (§3.2, §12). |
| State | One retained `snapshot` = every bad condition + `unknown` keys + per-family coverage; absence = recovery only where the family is `observed` and `complete` (§4). |
| Version | `rev = {inc, seq}` (random incarnation, in-memory sequence) + `supersedes` = the incarnations this database ran before. **One running writer per deployment id is assumed.** A consumer changes authority **only** to a snapshot that supersedes its current authority, and only after a quarantine (one lease) in which no other writer is seen; anything else is a conflict an operator resolves. Never wall clock (§4.2). |
| Freshness | MQTT **Message Expiry = lease = 180 s** on every snapshot, so the broker never delivers an expired one; heartbeat 60 s; `valid_until` only as a skew check. A passed lease means "stale", never "recovered" (§4.3). |
| Coverage | A family is `complete` only when a sweep accounts for every subject of its authority with a fresh per-subject observation; overflow, encoding rejection or a lost observation clears it until a complete rescan (§7). |
| Broker down | Events queue **in memory** (1 000 / 2 MiB, drop-oldest), bound to the route revision; losses counted; a crash loses unsent events uncounted (§9). |
| Retry owner | The application. A new paho client per connection generation, so paho never replays; one in-flight slot reserved for the snapshot; PUBACK deadline 30 s (§8.3). |
| Library | **paho-mqtt 2.2.0**, exact pin with hash, BSD-3-Clause option, on the asyncio loop with a pinned dial and one connect worker (§10). |
| Payloads | Versioned (`v: 1`), typed allowlisted fields gated by the privacy switches *before* rendering; never secrets or terminal content. Host names on, emails and client IPs **off** by default (§5). |
| Restore / clone | The restore receipt holds publishing (no connection at all, not even a test) until an Owner decides "replaces the original" or "separate copy" (new `<id>`, publishing off) (§12). |
| Destination change | A persisted handoff: the old destination gets a final `retired` snapshot, or Settings shows the unresolved retirement until dismissed, even with publishing off (§11.3). |
| Permissions | `settings.manage` + `stepup.reauth_for_access_change` for every change; **Owner level** to enable publishing, to Reconnect after a collision and for the hold decision (§11.4). |
| Bundled broker | Mosquitto, compose profile `mqtt`, exact pin, TLS, **Dynamic Security** with the client id bound to the EverShell account, publish-only on `evershell/<id>/#`, internal network, no ports, no Traefik labels; managed credential files; `--with-mqtt` only prepares it (§14). |

## 2. Scope

**3.9.0:** settings, routes, Settings card, `alerts.mqtt`; the link (§8, §10); the snapshot for
host offline, System health, backup (local, off-host), TLS certificates; the events of §6.2; the
event queue; the restore receipt and hold; route revisions and retirement; candidate INV-15; the
optional Mosquitto service; the Klopot input spec and golden fixtures.

**Later:** per-condition retained topics as an optional best-effort extra for simple consumers
(never authoritative); a bounded "recently withdrawn" hint list in the snapshot; snapshot entries
for `resource`, `update_refused`, `signing_locked`, `host_key_changed`; client certificates; MQTT
over WebSockets; acknowledgements from consumers; Romanian text; **automated credential rotation
and certificate renewal** for the bundled broker (3.9.0 documents the manual steps, §14.3);
Klopot's severity / drop override rules (Klopot §5.6).

**Cut (review L1, S-L1):** write-only mode (nothing to fall back from: EverShell never reads);
per-condition topics in 3.9.0; a Klopot MQTT 3.1.1 mode; a fake broker in the hermetic tests
(§15.1). **Separate item:** webhook hardening.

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
cap. A mapping change that alters a condition's meaning uses a new family name; **a new family is
a new schema version** (`v`), because v1 consumers check the exact family set (Klopot §3.2).

### 3.2 The deployment id

`app_settings.mqtt_id`, from `secrets.token_bytes` the first time publishing is enabled, or taken
from the managed credential files when the bundled broker was provisioned first (§14.3). It names
this deployment on the broker (`PUBLIC_URL` is display only), is shown read-only in Settings with
the ACL lines to paste (§14.2), and changes only through the "separate copy" decision (§12.2).

## 4. The snapshot

### 4.1 Payload

`<p>/<id>/snapshot`, **retained, QoS 1, Message Expiry Interval = `lease_s`** (180 s). The broker
counts the expiry down while it stores or queues the message and forwards the remainder, so a
retained or queued snapshot older than the lease is never delivered; a stopped EverShell's snapshot
disappears 3 minutes after its last heartbeat (consumers: no snapshot = stale). The only snapshot
without an expiry is the `retired` one (§11.3), which authorizes nothing. UTF-8 JSON, compact, keys
sorted, conditions sorted by `key`.

```jsonc
{"v":1,"src":"<id>","type":"snapshot",
 "rev":{"inc":"9f2c4e1a7b3d5e60","seq":1873},"supersedes":["03ab77c2d19e4f05"],
 "ts":1795862461123,"valid_until":1795862641,"lease_s":180,"retired":false,
 "families":{
   "backup":      {"state":"observed","complete":true,"bad":0,"unknown":0,"included":0},
   "cert":        {"state":"unknown", "complete":false,"bad":0,"unknown":0,"included":0},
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

- **`families`** lists exactly the four families of v1, always. `state`: `observed` (§7 coverage
  holds), `unknown` (not yet, or its producer stopped reporting) or `off` (its switch is off in
  Settings; counts 0). `bad` / `unknown` count the family's true totals; `included` counts what is
  in this message; **`complete: true`** only when `state` is `observed`, the message holds
  **every** bad subject (its entries in `conditions` = `bad`) **and every** unknown one (its entries
  in `unknown` = `unknown`), each checked on its own (review T-M2), and §7.3 holds (an `unknown`
  or `off` family is never complete).
- **`conditions`**: the bad conditions, each with `key = family "/" subject` (subjects as in §6.1,
  never free text), `kind`, `severity` (`info` | `warning` | `critical`), `since` (start of the bad
  episode, epoch s, presentation only), `muted` (§7.1), `title`, `link`, `fields`.
- **`unknown`**: keys whose current state EverShell cannot tell (a health check that could not
  run, a certificate probe `error`, a host that has never sent a heartbeat, a subject without a
  fresh observation, a condition that failed encoding). A consumer keeps an episode open for such
  a key and opens nothing for it.
- **`truncated`**: the size bounds of §4.4 dropped an entry (one cause of `complete: false`).
- **`retired: true`** only on the final snapshot to an abandoned destination (§11.3):
  `conditions` and `unknown` empty, every family `unknown`, no Message Expiry.

### 4.2 Version and authority

`rev` and `supersedes` decide which writer a consumer believes; `ts` and `since` are for display.

- **`inc`**: 64 random bits (16 hex) per process start.
- **`seq`**: in memory, starts at 1, +1 on every snapshot publish of this process.
- **`supersedes`**: the incarnations this database ran **before** the current one, newest first,
  at most 8; never the current `inc` (Klopot rejects that). **Lineage slots** (review T-L1):
  `app_settings.mqtt_lineage` stores at most **9** entries, `[current, up to 8 predecessors]`, and
  `supersedes` is entries 2–9. At startup, after the hold gate passes and before the first connect,
  the new `inc` is prepended (the oldest falls off) and committed through the dedicated
  FULL-synchronous writer (§12.1); a failed commit means **no connection** in this process
  (`alerts.mqtt` critical). Keeping 8 covers processes that crashed before any of their snapshots
  reached the broker; **a longer gap** (more than 8 consecutive incarnations that never reached a
  consumer) breaks the chain, and consumers show a conflict their operator resolves by adopting
  the new incarnation (documented in `RUNBOOK.md`, the same path as a restore without
  `original_inc`).
- **Restore "replaces"** (§12.2): the Owner enters the original's **current** incarnation (shown
  in the original's Settings card and in Klopot's input status); it becomes the newest predecessor
  in the restored lineage. **Deduplicated:** if it is already in the restored lineage it moves to
  the front instead of appearing twice. Without it, the restored database's lineage is older than
  what consumers believe.
- **Single-writer assumption (review T-H1).** EverShell supports exactly one running writer per
  deployment id; the hold (§12) is what keeps a restored or copied database from becoming a
  second one. Lineage proves descent, not uniqueness: a raw copy of a live volume or an old
  database started without a hold names the same predecessor as the genuine restart. Fences are
  consumer policy, not writer exclusion (INV-15: detected where observed).

The consumer rule (Klopot §5.2 is the exact reducer and transition table): a consumer has one
**authority** incarnation. A fresh snapshot whose `supersedes` contains the authority becomes the
**candidate** and passes a **quarantine** of one lease (180 s) in which its snapshots and the
authority's only open episodes; at its first fresh snapshot after the quarantine it becomes the
authority, and the replaced incarnation is **fenced** forever (its late, retained or queued
packets are ignored). A sibling seen during the quarantine (another descendant of the same
predecessor, or the authority still publishing), a descendant seen after another descendant was
promoted, or any other unfenced incarnation is a **conflict**: nobody closes or unsuppresses
anything until an operator adopts one in Klopot, and even the adopted one passes a quarantine.
Because every live EverShell publishes at least every 60 s, a sibling that runs during the
quarantine is always seen before a close; one that starts later is a conflict at its first
snapshot, and only the closes made between the promotion and that snapshot stand. The protocol
cannot tell a late old writer from a legitimate replacement that does not name its predecessor, so
it does not guess. **Cost:** after every restart, recoveries reach consumers up to ~4 minutes late
(the quarantine plus one heartbeat); new bad conditions still open at once. EverShell needs no
wall clock and no broker read for any of this.

### 4.3 Freshness and cadence

- **Lease:** `lease_s = 180` (three heartbeats), carried by the broker as Message Expiry. A
  consumer's deadline is **receipt time on its own monotonic clock + min(remaining expiry,
  `lease_s`) − a transport margin** (Klopot: 5 s), fixed when the whole message is read and
  checked again **when the consumer commits the message's effects**: a snapshot that expires
  between receipt and commit is stale on arrival after all (review T-H4; Message Expiry stops the
  broker from starting an expired delivery, not a delivery or a queued transaction that crosses
  its deadline). Never the producer's wall clock alone. `valid_until = now + lease_s` (epoch s) is a
  cross-check: a value more than `lease_s` + the consumer's skew tolerance ahead, or already
  behind by more than the tolerance, makes the snapshot **stale on arrival** (it raises stale and
  nothing else). A QoS 1 duplicate (same `rev`) neither extends the deadline nor counts for
  anything.
- **When:** on every change of the stable content (families, conditions, unknown, retired; not
  `ts`, `rev`, `valid_until`), coalesced to at most 1/s (1 per 5 s above 64 KiB encoded), and
  every **60 s** as a heartbeat. Conditions carry no volatile counters (no `silent_s`), so a
  steady outage does not rewrite the snapshot every sweep. A transition shorter than the 1 s
  coalescing is unobservable by design.
- **Clean stop** does not shorten the lease: an upgrade restart (< 3 min) stays fresh (the new
  process supersedes the old); a longer stop goes stale on its own.

### 4.4 Bounds and truncation

At most **1 000 conditions + 1 000 unknown keys**, ≤ 2 KiB per condition, and the **whole encoded
PUBLISH packet** (fixed header, topic, properties, payload) ≤ min(256 KiB, the broker's CONNACK
Maximum Packet Size). Over a bound, EverShell keeps conditions by severity (critical first), then
oldest `since`, then `key`; unknown keys by `key`; every family that lost an entry gets
`complete: false`, and top-level `truncated: true`. **A consumer never closes on absence in an
incomplete family** and raises its "data incomplete" condition; omitted episodes stay open. If
the broker's limit cannot hold even a snapshot with no conditions and no unknown keys, EverShell
does not publish the snapshot at all, says so (`alerts.mqtt` critical `broker_limit`, with the
broker's value), and lets the previous lease expire. A subscriber that advertises a smaller
Maximum Packet Size than the snapshot simply does not receive it (the broker discards it): stale,
never recovered.

### 4.5 What a consumer may conclude

| Snapshot (fresh at commit, from the authority, no conflict or quarantine, not `retired`) | Key present | Key in `unknown` | Key absent |
|---|---|---|---|
| family `observed`, `complete` | bad | keep as is | **recovered** |
| family `observed`, not `complete` | bad | keep as is | keep as is |
| family `unknown` or `off` | bad | keep as is | keep as is |

In a conflict or a quarantine: open-only (Klopot §5.2–5.3). Stale on arrival or at commit,
duplicate, fenced or `retired`: nothing but the stale condition. `off` deliberately closes nothing:
switching a family off is an
administrative act that leaves the consumer's episodes to its operator (§16.3-1).

## 5. Payloads

### 5.1 Common fields and limits

UTF-8 JSON, compact, keys sorted. `v` (`1`; a consumer ignores a `v` it does not know), `src`
(the `<id>`, checked against the topic), `type` (`snapshot` | `event` | `status`, the schema
selector, checked against the topic), `ts` (publish time, epoch ms, display). Events ≤ 4 KiB;
snapshot §4.4; status ≤ 1 KiB.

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
the snapshot and is built without the snapshot's state (it may follow later without changing §4).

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
means a field kind is wrong, so the message is **not sent** and `scrub_hit` is counted; for the
snapshot, that condition is listed as `unknown` and its family is not complete (§7.3).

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
- **Always leave** (documented in Settings): the deployment id, incarnations, host / user / link
  ids, check ids, certificate-name hashes, `agent_instance`, SSH key and host-key fingerprints,
  eids, versions.
- **Producer arguments become typed** (today free-form): `notify_host_key_changed` gains
  `fingerprint`; the SSH-key deploy producer gains `source_id` and `target_id`; enrollment passes
  the enrollment source IP separately from the agent IP. Capture happens in `email_alerts._fire`'s
  fan-out before `alert_history` writes and independent of their success and of per-user
  preferences; the other channels' own delivery rules are unchanged.

### 5.4 What a privacy change cannot retract (review S-M7)

A switch change applies to every payload **rendered** after it: queued events (rendered at send
time, §9), the next snapshot (≤ 1 s) and the next status. It cannot unsend:

- packets already serialized and handed to the socket or awaiting PUBACK;
- the retained snapshot and status until they are rewritten (the snapshot ≤ 1 s while connected;
  while disconnected the old snapshot expires within the lease, the old status stays until the
  next connect);
- events already delivered, queued in consumers' persistent sessions, stored by consumers or
  logged by the broker;
- the Will already installed for the current connection (it never carries a name or an address,
  so it holds nothing a switch hides).

Settings says this next to the switches. Publishing is also no defence against an **authorized
but faulty writer** (one holding EverShell's account): it can plant any content and any
`supersedes`; consumers can only detect a second incarnation, not a wrong one (§13).

## 6. Mapping (every `alert_history.KINDS` entry)

### 6.1 Snapshot families

| Family (kind) | Authority (subjects) | Observed in | In `conditions` | In `unknown` | Severity | Fields |
|---|---|---|---|---|---|---|
| `host_offline` (`host_offline`) | every host that ever sent a heartbeat | `core.sweep_hosts_offline`, every pass | silent > `HEARTBEAT_STALE` | never sent a heartbeat; no observation in 3 sweep intervals | warning | `host_id`, `host` name, `reason` enum(`silent`, `uninstalled`) |
| `health` (`health`; `gateway.disk` → `gateway_disk`, `alerts.delivery` → `alert_delivery`) | every enabled check owned by `health` (below) | `syshealth` after each run, **before** `_maybe_alert` | warning / critical | could not run; not run within 2× its interval | the check's | `check` enum, `params` ≤ 8 `int`/`enum` |
| `backup` subject `local` (`backup_failed`) | present while a schedule exists | the scheduled tick's result record (read at startup and after each run) | last run failed | no result for the current schedule; next run overdue by > 1 interval | critical | `target`, `code` enum(`no_space`, `auth`, `network`, `timeout`, `integrity`, `other`), `last_ok` |
| `backup` subject `offhost` (`backup_failed`) | present while an off-host target is configured | `cloudbackup`'s upload result record, separately from `local` | fails ≥ the email threshold | as `local`, for its own record | critical | as local + `provider` enum, `fails` |
| `cert` (`tls_cert`) | every monitored name | `certmon` per scan and name | `expiring`, `expiring_soon` (warning); `expired`, `default`, `mismatch` (critical) | `error`: the probe failed (unreachable is not expired); not scanned in 2 scan intervals | per state | `name`, `scope` enum(`main`, `forward`), `cert_state`, `days_left` |

Subjects (Klopot checks the same grammar): host id `[1-9][0-9]{0,18}`; syshealth check id
`[a-z0-9._-]{1,40}`; `local` | `offhost`; 32 hex = first 128 bits of sha256(certificate name). A
deleted host, a removed check or an unmonitored name leaves the authority and therefore the
snapshot (recovery). **One owner per subject:** a test walks the syshealth catalogue and asserts
each check id is in `health` or owned elsewhere (`certs.*` → `cert`, `backup.*` → `backup`;
`signing.state`, `agents.update_blocked`, version checks and `alerts.mqtt` → none).
`alerts.delivery` **is** published; `alerts.mqtt` (§11.5) never is. The backup result records are
the producers' own records of their last run, read as observations of this process; nothing
previously published is replayed (INV-15).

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

- **Never:** `session_idle` (and `session_idle_closed`, the automatic close of 3.9.2), `system`, anything about MQTT itself.
- **Dispatch** is in `email_alerts._fire`'s fan-out, on (kind, message key, severity, `what_key`
  for `security_change`). A tuple not in the table is not sent and is counted (`unmapped`); a test
  drives every call site and asserts zero, and that message keys owned by a snapshot family
  (`host_offline*`, `host_online`, `health*`, `backup_*`, `cert_*`) never become events.
- **Per-user preferences** (`alert_prefs`) never decide what reaches the broker: it is an
  organisation channel. The switches in Settings decide.

## 7. Observations and coverage

### 7.1 `observe`

Producers call `mqttevents.observe(family, subject, state, severity=None, fields=…)` with what they
just measured, **before** any email mute, dedup or "already notified" gate. `state` is `bad`,
`good`, `unknown` or `gone`. It records `(state, severity, fields, monotonic time)` in the
family's observation map and marks the snapshot dirty: no network, no blocking, no exception into
the producer; it returns at once when disabled. Producers also call `mqttevents.pass_done(family)`
at the end of each full pass. **Mutes** (`alerts_muted`, a System health mute) do not remove a
condition: it carries `"muted": true` and consumers decide; a mute never turns bad into absent.

### 7.2 The authority sweep (review S-H3)

Every snapshot is **built from scratch** by one synchronous function on the loop (no await inside,
so it is atomic with respect to producers): for each family, take its cached authority (§6.1:
hosts, syshealth catalogue, backup settings, certmon's names, the switches), then for **every
subject** of the authority:

- an observation fresher than the family's window (§6.1) → `bad` into `conditions`, `good` → absent;
- otherwise (none, too old, `unknown`) → into `unknown`.

**The authority cache** (review T-M2) is refreshed by an async task every 10 minutes, on every
change event of its source, and at once when a hook may have been missed (below). Each successful
refresh gets a new **membership generation**; the sweep never awaits it. A refresh **error**
invalidates the cache: the family is `unknown` (§7.3-2) until a later refresh succeeds; cached
membership is never reused as complete.

**No observation is dropped silently.** An observation for a subject the cached authority does not
list (a host enrolled a moment ago, a new check) is **kept** as `unlisted`, makes the family
`observed, complete: false`, and schedules an immediate refresh. If the refresh lists it, it is
swept like any other; it is dropped only once a refresh that **started after** the observation
confirms the subject is gone (a deleted host, a removed check, an unmonitored name: recovery by
absence). An observation that cannot be stored at all sets `overflow_at` (§7.3-3). A subject
observed as bad and later unknown keeps its `since` for when it comes back bad. Time-based
conditions use `time.monotonic()`; nothing observed before this process is used except the
producers' own result records named in §6.1.

**Producer generations and first passes.** "A full pass" (§7.3-1) means, per family:

- `host_offline`: `core.sweep_hosts_offline` passes are numbered; a host is judged only after a
  **startup grace** of `HEARTBEAT_STALE` since this process started (until then a host without a
  heartbeat in this process is `unknown`, not offline); a pass counts when it started after the
  grace and covered the membership generation it began with.
- `health`: each check is its own producer on its own schedule, so "first pass" is **per
  subject**: a check is `unknown` until it has run once in this process, and the family's pass is
  complete when every enabled check of the authority has a result in this process within 2× its
  interval.
- `backup`: a result record qualifies only when it carries the **current schedule identity**
  (`local`: the schedule's settings revision) or **target identity** (`offhost`: a hash of
  provider, bucket / host and path, never a secret); a fresh result from a different schedule or
  target is `unknown`. Both subjects are read at startup and after each run.
- `cert`: a scan counts when it covered every name of the membership generation it started
  with; a name added during the scan is `unlisted` until the next scan.

### 7.3 When a family is `complete`

`observed` and `complete: true` need **all** of:

1. the producer has finished at least one full pass in this process (`pass_done`; for `backup`,
   both result records have been read), and the last one within 3× its interval;
2. the last authority refresh succeeded (an error invalidates the cache until a refresh
   succeeds);
3. no **overflow** and no **lost observation** since the last complete rescan: the observation map
   is capped at **10 000 subjects per family**; an `observe` that cannot be stored (cap, bad
   subject grammar, internal error) sets `overflow_at`. `overflow_at` is cleared only when the map
   is under the cap and **every** authority subject has an observation newer than `overflow_at`
   (a complete rescan), never because one slot freed up;
4. no condition of the family failed encoding (scrub hit, size) in this build;
5. nothing of the family was dropped by §4.4;
6. no `unlisted` observation is waiting for a refresh (§7.2).

Otherwise the family is `unknown` (1–2) or `observed, complete: false` (3–6). Every one of these
can only keep episodes open.

## 8. Connection

### 8.1 Session

- **MQTT 5**: refusals are visible (PUBACK `0x87`; 3.1.1 acknowledges an ACL-denied QoS 1 publish
  as if it worked), plus Message Expiry, CONNACK limits, DISCONNECT reasons.
- Client id `evershell-<id>`; **Clean Start 1, Session Expiry 0**; Will = §5.1 offline on
  `<p>/<id>/status`, retained, QoS 1, Will Delay 0. Keepalive 30 s.
- **CONNECT properties:** Maximum Packet Size 16 KiB and Receive Maximum 1 (EverShell never
  subscribes, so it only receives acknowledgements). **CONNACK checks:** Retain Available 0,
  Maximum QoS 0 or a Maximum Packet Size below the minimal snapshot → refused explicitly
  (`alerts.mqtt` critical, the property named); Receive Maximum caps in-flight (≤ 20); Maximum
  Packet Size caps the snapshot (§4.4) and drops events above it (`too_large`), always on the full
  encoded packet.
- **Order after CONNACK:** status `online` → snapshot → queued events. Nothing waits on a read.
- **Reconnect:** backoff 1 s → 5 min with full jitter, reset after 60 s connected. A refusal that
  will not fix itself (CONNACK `0x85` / `0x86` / `0x87` / `0x8C`, TLS verification, address
  policy, broker limits) goes straight to 5 min and raises `alerts.mqtt` critical.

### 8.2 Clean stop and collisions (review M2, S-M5)

- **Clean stop:** publish `offline, reason shutdown` (retained), wait for its PUBACK and drain
  events, ≤ 3 s together; then DISCONNECT `0x00`. Without that PUBACK, DISCONNECT `0x04`
  ("disconnect with Will"), so the broker still publishes the offline Will; the phase 5 gate
  verifies paho flushes it in the external-loop shutdown path.
- **Takeover:** the broker disconnects the older holder of a client id with `0x8E`. Three
  takeovers in 10 minutes → **collision**: automatic reconnect stops, `alerts.mqtt` critical
  "another EverShell publishes as this deployment". The latch is **persisted per route**
  (`mqtt_broker.collision_rev = rev`), so a process restart does not reconnect; it is cleared only
  by an Owner's **Reconnect** (§11.4) or by a route change (a new `rev`).
- **Not a fence.** Where the broker binds the client id to the account (the bundled broker's
  Dynamic Security, §14.2), a second writer with another client id is refused at CONNECT; two
  processes sharing the allowed identity still only take each other over. On other brokers a
  second writer with another client id causes no takeover. Either way consumers see a second
  incarnation as a conflict (§4.2). INV-15 says "detected where observed", not "prevented".

### 8.3 Acknowledgements and the retry owner (review M4, S-M4)

- **One retry owner, the application.** Each connection attempt is a new `_PinnedClient` with a
  new **generation**; the old client and its in-flight QoS 1 state are discarded, so paho never
  replays across reconnects. Every publish is tracked by (generation, mid) → operation, through
  the reason-bearing MQTT 5 callbacks (`CallbackAPIVersion.VERSION2`); a callback of an older
  generation is ignored.
- **Credit:** one in-flight slot is always reserved for the snapshot and status (events use at
  most min(20, Receive Maximum) − 1; with Receive Maximum 1 the next free slot goes to the
  snapshot first). **PUBACK deadline 30 s:** an unacknowledged publish past it closes the
  connection (`puback_timeout`) and the supervisor reconnects with a new generation.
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
- **Route binding (review H5):** a destination move (§11.3) drops every queued entry
  (`route_changed`); nothing authorized for the old destination reaches the new one. A credential
  change on the same destination keeps the queue.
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
  events ≤ 2/s, status on change, test 1 / 5 s per user; ≤ 20 in flight with the reserved slot
  (§8.3). The snapshot is never behind events, so a recovery cannot starve behind a storm.

## 10. Library and transport (review M3, S-M3)

### 10.1 Choice

- **paho-mqtt 2.2.0, exact pin with hash** in `requirements.lock` (the version whose source was
  reviewed; a later 2.2.x only after the contract tests pass on it). The Eclipse reference client,
  MQTT 3.1.1 / 5, `Requires-Python >= 3.9`, no runtime dependencies. Licence `EPL-2.0 OR
  BSD-3-Clause`; EverShell takes BSD-3-Clause. aiomqtt (wraps paho, no place for the pinned dial)
  and an in-house client: rejected. Adding it: `scripts/relock-reqs.py paho-mqtt==2.2.0`, install
  the lock, `pip-audit`, full gate.
- **Contract test** (`tests/mqtt_link_test.py`), against the installed wheel, by behaviour (a
  counting fake `SSLContext` and fake sockets, no network): the version string; `_create_socket()`
  calls `_create_socket_connection()` once and then, with TLS configured, `_ssl_wrap_socket()`
  **exactly once** on that hook's result; `_ssl_wrap_socket` wraps with `server_hostname =
  self._host` and `do_handshake_on_connect=False`, sets `settimeout(self._connect_timeout)` and
  calls `do_handshake()` once; with `check_hostname` on, a context that cannot take
  `server_hostname` fails (paho's no-SNI fallback must raise, never connect unverified);
  `reconnect()` calls `_create_socket()` once, then `setblocking(False)`, the socket-open
  callback and `_send_connect` (so CONNECT, the only packet with credentials, is queued only after
  the handshake returned); `_get_proxy` is never reached through the override; the VERSION2
  reason-bearing callbacks; the external-loop API (`loop_read` / `loop_write` / `loop_misc`,
  socket callbacks); whether inbound Maximum Packet Size is enforced (decides §10.2's guard). A
  paho upgrade that changes any of these fails the test.

### 10.2 On the event loop (`gateway/app/mqttlink.py`)

- **One supervisor task** owns the link and its state machine (connect, publish, retire, stop);
  saves and routes send it messages; every step and callback carries the route revision and
  generation, and does nothing when either is no longer current. Callbacks only enqueue to the
  supervisor and take no lock; no lock is ever held across an await on the broker.
- **One connect worker**: one `threading.Thread(daemon=True, name="mqtt-connect")` created
  explicitly by `mqttlink` (not the loop's default executor, whose threads are joined at
  shutdown), fed one attempt at a time. It runs each attempt's blocking part: `getaddrinfo`, the
  address policy (§10.4) on every candidate (or the whole answer is refused), TCP connect to the
  validated numeric sockaddr, TLS handshake, each with a socket timeout drawn from the attempt's
  **15 s deadline** (DNS cannot be interrupted, so the loop also waits at most the deadline). The
  loop then has the remainder of the 15 s for CONNACK, else it closes the socket.
- **Stuck attempts are contained:** if the worker has not returned at the deadline, the attempt
  is marked abandoned and **no new attempt starts** until the worker returns (`connect_stuck`
  warning after 60 s). Handing the socket to the loop and marking an attempt abandoned happen under
  one small lock; a worker that finishes an abandoned attempt closes its own socket and never
  hands it over. At process exit a stuck worker (a daemon thread) is abandoned and touches nothing.
- **Pinned dial, one TLS owner: paho** (review T-M1). The hook returns a **plain TCP socket**
  connected to the pinned address, and paho does TLS on it exactly once with `server_hostname` =
  the original name. On a new `class _PinnedClient(paho.Client)` per attempt (§8.3), configured
  with `tls_set_context(ctx)` (§10.3's verified context) and `connect_async(name, port, …)` (which
  only stores the parameters):
  1. **Worker:** sets the public `connect_timeout` (paho's `_connect_timeout`) to the attempt's
     remaining deadline and calls
     `paho.Client._create_socket(self)`. That calls the override
     `_create_socket_connection()`, which never calls `_get_proxy` and returns
     `socket.socket(family)` connected (with `settimeout(remaining)`) to the validated numeric
     sockaddr (family, literal, port; flowinfo and scope 0); paho's own `_create_socket()` then
     calls `_ssl_wrap_socket()` once, which wraps it with `server_hostname = self._host` (the
     configured name, for SNI and `check_hostname`) and runs the handshake under
     `settimeout(self._connect_timeout)`. No credential exists on the wire yet: CONNECT is not
     built until step 2. The worker never calls `reconnect()`, `connect()` or any send.
  2. **Hand-over** (under the small lock that also marks abandonment): the verified `SSLSocket`
     is stored as `_prebuilt`, or closed by the worker if the attempt was abandoned.
  3. **Loop:** calls `reconnect()`. `_PinnedClient._create_socket()` is overridden to return
     `_prebuilt` once (and raise if it is absent), so paho's normal path then sets it
     non-blocking, fires the socket-open callback (`add_reader` → `loop_read`), queues CONNECT
     (`add_writer` → `loop_write`) and a 1 s timer drives `loop_misc`. From here only the loop
     thread touches the socket or the client.

  **Stale outbound bytes:** nothing is queued to a client before its CONNACK except CONNECT;
  `reconnect()` clears paho's outgoing deque; an abandoned or closed generation's client is
  discarded with its buffers, and its callbacks are ignored (§8.3); paho's deque never holds more
  than the in-flight cap plus status (§8.3, §9). No producer awaits the broker.
- **Outbound size:** the encoded size of every PUBLISH is computed (fixed header, topic,
  properties, payload) before it is queued to paho (§4.4, §8.1).
- **Receive bound, only if the contract test shows paho does not enforce it:** a socket wrapper
  that reads only MQTT fixed headers (type byte + Remaining Length varint, at packet boundaries)
  and closes the connection when a varint is malformed or announces more than 16 KiB. It never
  parses variable headers or payloads.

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

### 11.1 Settings, environment and the managed source

Settings win over env **as a whole**, never field by field. Env is validated at boot by the save's
function; an invalid env value is not used and `alerts.mqtt` is critical.

| Setting | Env | Stored in | Notes |
|---|---|---|---|
| enabled | `WEBTERM_MQTT_ENABLED` | `mqtt_broker.enabled` | default off; §11.4 |
| credential source | — | `mqtt_broker.source` | `stored` (the fields below) or `managed` (§14.3) |
| broker URL | `WEBTERM_MQTT_URL` | `mqtt_broker.url` | `mqtts://host[:port]`; no userinfo, path, query, fragment; ≤ 255 |
| username | `WEBTERM_MQTT_USERNAME` | `mqtt_broker.username` | ≤ 128, no control characters |
| password | `WEBTERM_MQTT_PASSWORD` / `_FILE` | `mqtt_broker.password_encrypted` | `security.encrypt_secret`; `legacyvault`'s inventory covers it; the UI gets `has_password` only; a `_FILE` is re-read at each connect |
| CA bundle | `WEBTERM_MQTT_CA_FILE` | `mqtt_broker.ca_pem` | optional, not secret |
| prefix, name | `WEBTERM_MQTT_PREFIX`, `_NAME` | `mqtt_broker.prefix`, `.name` | §3.1; §5.3 |
| switches | — | `app_settings.mqtt_kinds`, `mqtt_meta` | deviations from §6 defaults; §5.3 |
| id, binding, lineage | — | `app_settings.mqtt_id`, `mqtt_binding`, `mqtt_lineage` | §3.2, §12.1, §4.2 |

- **Managed source:** when `/run/webterm-mqtt/` holds the files written by `--with-mqtt` (`url`,
  `username`, `password`, `ca.pem`, `id`), Settings offers "use the bundled broker"; saving it
  stores `source = managed` and **no copy of the values**, and every connect re-reads the files.
  So rotation (§14.3) changes the credential in use even after an Owner has activated publishing.
  A missing or unreadable file at connect time → no connection, `alerts.mqtt` critical. The
  managed `id` is used only when this database has no `mqtt_id`; if they differ (a copy), Settings
  shows the re-provisioning command (§14.3).
- `mqtt_broker` (one row, `CHECK (id = 1)`, with `rev`, `updated_at`, `collision_rev`,
  `managed_dest`) and `mqtt_handoff` (§11.3) are new tables in `db.SCHEMA`. Every ciphertext
  column is named `*_encrypted` (`mqtt_broker.password_encrypted`,
  `mqtt_handoff.old_username_encrypted`, `old_password_encrypted`) and is listed in
  `legacyvault`'s credential inventory and in the backup / key-rotation coverage tests.

### 11.2 Settings card

A fourth card in `AlertDeliveryTab.tsx`, **Event publishing (MQTT)**: on/off (Owner), the source
(bundled / custom), URL, username, password ("set" / replace), CA bundle (advanced), prefix, name,
the deployment id (copy, ACL snippet), the current incarnation (copy; needed for a restore,
§12.2), the metadata switches with the "always leave" list and §5.4's limits, per-family /
per-kind switches, **Test publish**, **Reconnect** (Owner, shown in `collision`), status lines
(connected since or last error code; snapshot rev, size, last PUBACK; conditions / unknown /
families not complete; queued events; losses in 24 h; broker certificate expiry), the unresolved
retirement (§11.3, shown even with publishing off) and the hold banner (§12.2). i18n
`settings.mqtt.*` and `err.settings.mqtt*` in `en.ts` and `ro.ts`; `lib/settingsIndex.ts` entry
`mqtt` (keywords `mqtt broker mosquitto events publish home assistant klopot evenimente`); pure
logic in `lib/mqttEvents.ts` with its vitest.

### 11.3 Route revisions, moves and retirement (review H5, S-M2)

The **destination** = (broker host:port, prefix, `<id>`); the **route** = destination + username,
password, CA, source, enabled. `mqtt_broker.rev` grows on every route change.

- **Credential change** (username, password, CA, source; same destination): no retirement, queue
  kept; the supervisor reconnects with a new generation.
- **Move** (destination changed) or **disable**: a persisted handoff, **one operation at a time**
  (review T-L1, T-M3). The save commits, in one transaction **through the FULL writer** (§12.1),
  the new route and an `mqtt_handoff` row that **freezes everything the retirement needs**:
  `op_id` (128-bit random), `mqtt_id` (the deployment id it was created under), `from_rev` /
  `to_rev`, the old destination (URL, prefix, id), the old username and password as
  `*_encrypted`, the old CA, `state = pending`, `created_at`. For a **managed** old source the save
  copies the files' current values into the row; the retirement never re-reads the files, which
  may by then name another endpoint. The supervisor then, holding no lock across the broker waits:
  1. **Checks** that the row's `mqtt_id` equals `app_settings.mqtt_id` and that no hold is in
     force (§12.1); otherwise nothing runs (`state` stays as it is; T-H3). Connects to the old
     route from the row's frozen values (through the hold gate) as its **own operation**: the
     connection generation is tagged with `op_id`, and its callbacks are matched by (`op_id`,
     generation, mid), never discarded by the "old route revision" rule. Publishes the **retired
     snapshot** (§4.1, next `seq`) and status `offline, reason retired`, waits ≤ 5 s for both
     PUBACKs, DISCONNECT `0x00`.
  2. **Commits the result** through the FULL writer: `state = done` or `failed` with the code,
     `finished_at`, and in the same transaction the **wipe** (`old_username_encrypted` and
     `old_password_encrypted` set to NULL). Only after that commit:
  3. drops the event queue (`route_changed`) and bumps the generation;
  4. connects to the new route (if enabled).

  A crash before step 2's commit leaves `pending`, and the next boot runs step 1 again before
  step 4, so the retired route is never resurrected and the warning is never lost (a repeated
  retired snapshot is harmless: its greater `seq` only advances the watermark, Klopot §5.2-4).
- **Ordering:** while a handoff is `pending`, every route save answers 409 `settings.mqttBusy`
  (switches still save); so rapid saves and A→B→A are serialized, each move retiring exactly the
  destination it left. A **managed** source whose files name a different destination than
  `mqtt_broker.managed_dest` at connect time is a move, not a credential change: no connection
  (`alerts.mqtt` critical `managed_moved`) until an Owner re-saves the source, which records the
  handoff (`failed`, `no_credentials`, with the manual clean-up below, because the old managed
  credential is gone) and drops the queue (`route_changed`).
- **Terminal states** `done`, `failed`, `dismissed`, `restored`, `voided` always have the
  credential columns NULL; at most the 20 newest terminal rows are kept.
- `failed` (old broker unreachable, refused): Settings shows "the old destination was not retired"
  with the clean-up (`mosquitto_pub … -r -n -t <old p>/<old id>/status`; the old snapshot expires
  on its own within the lease), even when publishing is now disabled, and `alerts.mqtt` warns until
  an administrator dismisses it (the row is kept, `state = dismissed`). Until the lease runs out,
  consumers of the old destination see that snapshot; then **stale, not recovered**.
- **Restored handoffs** (T-H3): a row restored with a database never runs automatically. Every
  hold decision (§12.2) turns each `pending` row into `restored` and wipes its credentials, in the
  decision's transaction; Settings shows it like `failed`, with the manual clean-up, and leaves the
  decision to the Owner (the destination may by then belong to the original, or production may
  have moved back to it).
- A metadata switch change is not a route change: the next snapshot simply re-renders.

### 11.4 Routes

Each gets its Appendix A row in `ROLES-AND-SSH.md` and its `err.*` keys; the frontend wraps
mutations in `withAccessReauth`.

| Route | Method | Perm | Re-auth | Guard | Does |
|---|---|---|---|---|---|
| `/api/settings/mqtt` | GET | `settings.manage` | — | — | Config without the password; status; hold; handoff state. |
| `/api/settings/mqtt` | POST | `settings.manage`; **Owner level** when `enabled` goes false → true | `reauth_for_access_change` | `rev` | Save, including disable and switches (silencing alerts is an attacker goal). Validates URL, address policy, CA, prefix. `notify_security_change(…, fleet=True, what_key="mqtt_changed")`; `audit.detail`: broker host, changed field names, enabled old → new. |
| `/api/settings/mqtt/test` | POST | `settings.manage` | — | — | One `events/test`, waits ≤ 5 s for the PUBACK: `ok`, `not_connected`, `not_authorized`, `timeout`, `held`. 1 / 5 s per user. |
| `/api/settings/mqtt/reconnect` | POST | `settings.manage` + **Owner level** | `reauth_for_access_change` | `rev` | Clears the persisted `collision` latch (§8.2); audited, `notify_security_change`. |
| `/api/settings/mqtt/retired` | POST | `settings.manage` | — | handoff id | Dismisses the "not retired" warning after a manual clean-up; audited. |
| `/api/settings/mqtt/hold` | POST | `settings.manage` + Owner level (`authz.owner_level`) | yes | `hold_rev` | `{decision: "replaces", original_stopped: true, original_inc?}` or `{decision: "copy"}` (§12.2). |

**Env activation:** `WEBTERM_MQTT_ENABLED=1` is honoured (whoever sets the container's env already
controls the install), but only while no settings row exists, never through a hold, and never
written by `--with-mqtt` (§14.3). Codes (under `settings.`): `mqttUrlInvalid`, `mqttTlsRequired`,
`mqttAddressRefused`, `mqttCaInvalid`, `mqttPrefixInvalid`, `mqttIncInvalid`, `mqttManagedMissing`,
`mqttStale`, `mqttHeld`, `mqttBusy`, `mqttOwnerOnly`, `mqttReceiptUnreadable`.

### 11.5 System health: `alerts.mqtt`

`Check("alerts.mqtt", "fast", …, kind="alert_delivery", critical=True)`, delivered to every channel
**except** MQTT. **Critical:** held; enabled and disconnected > 5 min; credentials, TLS, address,
managed files, CONNACK capability or broker limit refused; a snapshot or status PUBACK refused;
`collision`; the lineage commit failed; invalid env. **Warning:** a family observed but not
complete for > 10 min; old destination not retired (also when disabled); event losses in 24 h;
connect worker stuck; broker certificate < 30 days; previous stop not clean. **None** when
disabled and no handoff is unresolved.

## 12. Restore, copies, INV-15 (review M1, S-M1)

A restored or moved database must not publish as the original: two writers on one `<id>` replace
each other's snapshot, and a copy describes another fleet.

### 12.1 Hold triggers, the receipt and the writer

- **Receipt** `DATA_DIR/restore-receipt.json` (≤ 1 KiB, `{"v":1,"id":<128-bit hex>,
  "apply":<apply id>,"at":…,"path":"legacy"|"protected"}`), written with `backup._atomic_write` +
  `_fsync_dir(DATA_DIR)` where a restore becomes irreversible:
  - protected: in `backup._apply_protected` after `_write_flag(state="committed")`, before
    `_finish_restore`, on the normal and the committed-resume branch; `apply` = the **protected
    flag's set id** (`flag["set"]`), never a value derived from the archive or the manifest.
  - legacy: in `apply_pending_restore`, under its existing process lock (it does not take
    `_restore_lock`; lock order unchanged). **Apply id** = the stage's **legacy apply id**, the
    sidecar `apply-id` (128-bit hex) next to the staged files: 3.9 stages write it when staging; a
    stage without one (staged by an older version) gets it as the apply's first step. Either way
    the sidecar is **durably published before any data is copied**: written to a temporary name,
    file fsync, `os.replace`, then `_fsync_dir` of the staging directory (its parent). So every
    retry of the same stage, after a crash at any point, reads the same id, and older stages stay
    supported. **Durable order:** every copied file (the DB, the key / sidecar files) gains a file
    fsync before `os.replace` and `_fsync_dir` after it (`_atomic_copy` is rename-only today), then
    the receipt, then staging and flag go.
  - **Identity per apply:** an existing receipt is kept only when its `apply` equals the apply
    being resumed (the directory is re-fsynced); any other apply writes a new receipt with a new
    `id`, so a decision made for an earlier restore cannot authorize this one.
  - A failed write raises: the boot stops as `operation-incomplete` and resumes.
  - Excluded by name (the receipt, `apply-id` and their `*.tmp*` names) from
    `keys.is_reserved_name`, `find_reserved`, `volume_kind()` format detection, the migration
    inventory, snapshots and archives.
- **Binding** `mqtt_binding = {id, installation, origin}`: the installation id of the keyring that
  `bootkeys` opens with the process's master key before any DB access (after an apply: the
  re-opened restored ring) (or `legacy`), and the
  canonical origin of `PUBLIC_URL`; written when the id is made and when a hold is resolved. A boot
  where either differs holds. `bootkeys.STATE["restore_applied"]` holds the current boot too.
  Consequence (review of phase 1, L8): migrating a legacy volume to a master key changes
  `installation` from `legacy` to the new keyring's id, so publishing holds until an Owner decides
  (normally *replaces*); `INSTALL.md` and `RUNBOOK.md` say so.
- **INV-14 is untouched; the protected order is kept exactly** (review T-M6): `keys.boot`
  validates the master key against the **live** ring before any apply, receipt or DB operation (a
  wrong or missing key stops the boot there); then `apply_pending_restore` runs (and writes the
  receipt); then, after the apply, `bootkeys.prepare` **re-opens the restored ring** with the
  process's master key, before the vault and `db.connect`. The receipt is read only after that
  (with the DB). A test boots with the wrong master key and asserts the data directory is
  byte-identical and no receipt was read or written.
- **Bounded read:** `O_NOFOLLOW`, regular file, ≤ 1 KiB, JSON with the fields above. An
  oversized, malformed or unreadable receipt **is** a receipt (it holds). Its identity (T-M6):
  - **readable but malformed or oversized** (opened, regular, read): identity =
    `"malformed:" + sha256(st_dev, st_ino, st_size, st_mtime_ns, the first 1 KiB + 1 bytes)`, stable
    across boots while the file is unchanged; `hold_rev` = that identity. A decision binds to it
    exactly as to a parsed `id` (below), and the cleanup unlinks only after re-opening the file and
    recomputing the same identity. A changed file is a new identity and holds again.
  - **unreadable** (open or `fstat` fails, not a regular file, a symlink): no proof is possible, so
    `hold_rev` is a fresh random token per boot and the decision route refuses with 409
    `settings.mqttReceiptUnreadable`; the banner shows the repair (`RUNBOOK.md`: inspect, then
    remove the file by hand as the install's owner). Fail closed: it stays held until then.
- **The writer.** `db.transaction()` is not for gateway code (gateway coroutines share one
  connection), so `mqttevents` opens **one dedicated SQLite connection** at startup
  (`synchronous=FULL`, `busy_timeout`, `BEGIN IMMEDIATE`; SQLite's file lock serializes it against
  the shared connection's writes). It is used only for the lineage commit (§4.2) and the hold
  decision, from one coroutine at a time (an asyncio lock), via the same executor pattern as
  `db.py`. Any failure on it fails closed: no connection (lineage) or the decision answers 500 and
  the hold stays.

**The receipt is the hold.** Every boot re-derives the hold from it. The decision commits through
the writer (binding, `mqtt_resolved_receipt = id` or the malformed identity, the lineage change,
the restored handoffs turned `restored` with their credentials wiped (§11.3), and for a copy the
new id, `enabled = 0` and the wipes of §12.2), then re-reads the receipt and unlinks it **only if
its identity still equals the resolved one**, and fsyncs the directory. If the unlink fails or
power loss undoes it, the next boot finds a receipt whose identity equals
`mqtt_resolved_receipt` and only completes the unlink; any other receipt holds. **The same
process** is not left held by a failed unlink: the remaining receipt matches the committed
resolution, which is exactly the state the next boot completes; `alerts.mqtt` warns
(`receipt_unlink`) until the file is gone. A binding mismatch is likewise re-derived until the
decision rewrites the binding. `hold_rev` = the receipt id, the malformed identity, the per-boot
token, or a digest of the mismatching binding.

**Serialized:** the hold decision, the lineage commit and the supervisor's activation run in that
order under the writer's asyncio lock: decision commit → unlink attempt → the new `inc` prepended
and committed (§4.2) → the supervisor starts (or, for a copy, stays idle with publishing off). A
second decision request waits for the lock and then fails its `hold_rev` check.

**Every connect path is behind the gate:** `mqttlink` has one `_may_connect()` consulted before
**any** socket is opened: the supervisor, the test route, the retirement step and the reconnect
route; env-activated configuration and a restored pre-3.9 backup pass through the same gate (the
receipt is written by the 3.9 restore code whether or not MQTT was configured). It ships in the
same phase as the first connection (§18, phase 1). Tests have no bypass.

### 12.2 The hold and the decision

While held, EverShell **does not connect to the broker at all** (no status, Will, snapshot, test,
retirement or event; events are counted as `held`). Producers keep observing. Saves and tests
answer 409 `settings.mqttHeld`; `alerts.mqtt` is critical on the other channels. The banner
offers, with Owner level + re-auth + `hold_rev`, audited and with `notify_security_change`:

- **"This instance replaces the original"** (`original_stopped: true`): the Owner confirms the
  source instance has stopped for good, and enters the original's current incarnation
  (`original_inc`, 16 hex, from its Settings card or Klopot's input status; `settings.mqttIncInvalid`
  otherwise). It becomes the newest predecessor in the lineage (§4.2), so consumers take the new
  incarnation as the candidate at its first snapshot and adopt it after the quarantine, fencing the
  original (Klopot §5.2); if the original is in fact still publishing, they see a conflict
  instead, which is the check on `original_stopped`. Left empty, the banner warns that consumers
  will show a
  conflict until their operator adopts the new incarnation by hand. Binding rewritten; publishing
  resumes as configured.
- **"This is a separate copy"**: a new `<id>`, an empty lineage, **publishing off** until an Owner
  enables it (§11.4), the old id's topics left untouched (they belong to the original). In the
  decision's transaction, before anything can connect (review T-H3): every `mqtt_handoff` row is
  set to `voided` with its credentials wiped (never `restored`: a copy never retires the
  original's destinations, not even by hand from this instance), and the inherited route
  credentials are wiped (`mqtt_broker.password_encrypted` and `username` NULL, `source = stored`,
  `collision_rev` cleared), so the copy can only connect after an Owner enters credentials for its
  own account. The banner shows the new ACL lines (and, for the bundled broker, the
  re-provisioning command and its ownership rule, §14.3).
- **Under the hold no handoff executes** (the gate refuses every connect), and a handoff whose
  `mqtt_id` is not the current deployment id never runs (§11.3 step 1).

The UI suggests `copy` when the origin changed and `replaces` otherwise; it never decides.
**Out of scope:** an identical raw copy of a live volume cannot be told apart locally; the
broker (§8.2) or consumers (§4.2) detect it when they observe both writers.

### 12.3 Candidate INV-15 (to `INVARIANTS.md` with anchors in the implementation PR)

> **INV-15: the published snapshot is current truth from this instance only (3.9).**
> - A restored or moved instance (restore receipt, another installation id or origin) does not
>   connect to the broker until an Owner, after re-auth, confirms it replaces the original or
>   declares it a copy (new deployment id, publishing off). Every boot re-derives the hold.
> - Restored retirement intents never run on their own: every hold decision quarantines them; a
>   copy voids them and wipes the inherited route credentials before it can connect.
> - The snapshot comes only from observations of the running process (and the producers' own
>   last-result records). Absence means healthy only for a family marked `observed` and
>   `complete`, which requires every subject accounted for; `unknown` never closes anything;
>   nothing previously published is replayed to the broker.
> - Payloads carry only allowlisted typed fields, gated before rendering: never a secret,
>   credential, remote error text or terminal content.
> - A second writer on the same deployment id is not prevented. It is detected only where it is
>   observed: by the broker (client-id takeover, or a client id the account may not use) or by a
>   consumer (an incarnation that does not supersede its authority). Out of scope: an identical
>   raw copy of a live volume until both copies publish.

## 13. Security

- **The broker is a trust boundary.** Readers of `<p>/<id>/#` learn fleet health, host names
  (unless off) and the security stream; consumers get read-only accounts. Only EverShell's account
  may write the prefix, and it may **only write**: EverShell reads nothing back, so a forged
  message can never mislead EverShell. It can mislead consumers: a forged snapshot from an unknown
  incarnation raises a conflict; a writer holding EverShell's credentials can name any
  `supersedes` and take authority (§5.4). The account is the fence.
- **Never sent:** secrets, terminal content, remote error text, raw User-Agents (§5.2); personal
  data only on opt-in (§5.3, with §5.4's limits). Credentials are encrypted at rest and appear only
  in CONNECT.
- **Sentinel tests:** sentinel broker password, CA, webhook and SMTP secrets, host credential and
  session title, and **bare** sentinels (no `key=` context) planted in every producer parameter
  (backup error, host-key detail, health parameter, email, User-Agent, replay label, host name with
  the switch off). After every path the test greps payloads, Will, status, log, audit, status JSON,
  exceptions and the DB; the decrypted `*_encrypted` columns are exempt only for the secret they
  are meant to hold. The scripted peer (§15.1) echoes sentinels in reason strings and user
  properties.
- **Audit:** every save, reconnect, dismissal and decision (actor, changed field names, broker
  host, result; never the password).

## 14. Compose and the bundled broker (review M6, S-M5)

### 14.1 Service (`docker-compose.prod.yml`; `docker-compose.yml` for development)

```yaml
  mosquitto:
    image: docker.io/library/eclipse-mosquitto:2.0.<x>@sha256:<digest>   # exact pin
    profiles: [mqtt]
    restart: unless-stopped
    user: "1883:1883"            # + read_only, cap_drop ALL, no-new-privileges, mem/pids limits
    volumes:                      # no `ports:` and no `labels:`, on purpose (§13)
      - ./deploy/mosquitto/mosquitto.conf:/mosquitto/config/mosquitto.conf:ro
      - ./secrets/mosquitto/broker:/mosquitto/secrets:ro   # dynamic-security.json, server.crt, server.key
      - mosquitto-data:/mosquitto/data
    networks: [mqtt]
  app:                            # additions only
    volumes: [./secrets/mqtt-client:/run/webterm-mqtt:ro]  # managed source; empty = none
    networks: [webterm, mqtt]
networks:
  mqtt: {internal: true}
volumes:
  mosquitto-data:
```

- **Profile-aware wiring.** Compose refuses a missing `secrets:` file, so the app reads its managed
  source from a **directory** mount (the `secrets/master-key` pattern), which `install.sh`,
  `deploy.sh` and `upgrade.sh` create when missing (0700, owner 10001) **even with the profile
  off**, so an upgrade from 3.8 gets it; with plain `docker compose up` and no directory, Docker
  creates an empty root-owned one, which the app reads as "no managed source". The app joins the
  empty internal `mqtt` network even without the profile.
- **Keys and permissions.** `secrets/mosquitto/ca/` (the CA key, 0400 root) is **outside** both
  mounts. `secrets/mosquitto/broker/` is 0500, owner 1883; `server.key` and
  `dynamic-security.json` 0400, owner 1883; `mosquitto-data` is writable by 1883 (an init step
  chowns a new volume).
- **No plaintext in arguments or logs:** passwords are generated in-process and written to 0600
  files with `umask 077`; the Dynamic Security file holds only their salted PBKDF2 hashes; the
  generator prints file paths only.
- **`deploy/mosquitto/mosquitto.conf`:** `allow_anonymous false`, `per_listener_settings false`,
  `plugin /usr/lib/mosquitto_dynamic_security.so` with `plugin_opt_config_file
  /mosquitto/secrets/dynamic-security.json` (no admin client, so nothing can change it at runtime
  through `$CONTROL`), `persistence true`, one `listener 8883` with `certfile` / `keyfile` and
  `tls_version tlsv1.2`, `max_packet_size 524288`, `max_connections 32`, `max_queued_messages
  1000`, `max_queued_bytes 16777216`, `persistent_client_expiration 2d`, `max_keepalive 300`,
  `memory_limit 134217728`, log to stdout. Retained storage is bounded by the ACL (only
  `evershell/<id>/#` is writable, by one account) and `memory_limit`.
- A compose test asserts: no `ports`, no `labels`, an exact `@sha256` pin, the profile, the
  internal network, no secret referenced outside the profile; it renders both stacks (`docker
  compose config` with and without `--profile mqtt`).

### 14.2 Access control

- **Bundled broker: Dynamic Security** (shipped in the pinned Mosquitto 2.0 image), chosen
  because the file ACL cannot bind a client id to an account. Dynamic Security checks the bound
  id only for the account that authenticates, so binding one account does not reserve its id
  against another (review T-M4). **Every account is bound:**
  - `evershell`, **`clientid` = `evershell-<id>`**, role: only `publishClientSend` on
    `evershell/<id>/#`;
  - `consumer-s`, `clientid` = `<consumer>-s`, and `consumer-e`, `clientid` = `<consumer>-e`
    (`<consumer>` = `--mqtt-consumer`, default `klopot-evershell`; Klopot's two sessions, Klopot
    §4.1), role: only `subscribePattern`, `unsubscribePattern` and `publishClientReceive` on
    `evershell/<id>/#`.

  So no account can connect with another account's client id, and a consumer can neither
  publish nor displace the publisher. **Default access** is set to deny for every operation
  (`defaultACLAccess`: `publishClientSend`, `publishClientReceive`, `subscribe`, `unsubscribe`
  all `false`; the plugin's own defaults allow receive and unsubscribe), and the gate tests the
  effective rights of each account, not just the role list. Nobody gets `$SYS/#` or `$CONTROL/#`.
  One EverShell per bundled broker (§16.1-6). **Checked against the pinned image** in the gate:
  the plugin path (`/usr/lib/mosquitto_dynamic_security.so` in 2.0.x), that the plugin never
  writes its read-only config file (no admin client, so nothing changes at runtime), and that the
  file generated offline by `mqtt-provision` (PBKDF2-SHA512 hashes in the plugin's format) loads
  and authenticates.
- **Shared broker:** one account per deployment, printed by the Settings card with the real prefix
  and id: publish on `<prefix>/<id>/#`; consumers read `<prefix>/<id>/#`; bind the client id to
  the account where the broker supports it (on a Mosquitto file ACL it cannot: say so in the
  card). EverShell needs **no read permission**.

### 14.3 Install, deploy, upgrade, backup

- `install.sh --with-mqtt` / `deploy.sh --with-mqtt` **merge** `mqtt` into `COMPOSE_PROFILES`,
  parsed as a comma-separated **set** at both `deploy.sh` sites (today line ~268 sets it to
  `authentik` outright, and the check near line ~836 compares the whole string). Once per install
  they generate, via `docker run --rm <WebTerm image> python -m app.admin mqtt-provision --out …`
  (touches no data directory or key, so INV-14's admin-command rule is unaffected): a deployment
  id, a private CA (10 years), a server certificate for `mosquitto` plus any `--mqtt-name`
  (2 years), the three passwords (`evershell`, `consumer-s`, `consumer-e`),
  `dynamic-security.json`, and the managed source
  `secrets/mqtt-client/{url,username,password,ca.pem,id}`. **Never `WEBTERM_MQTT_ENABLED`**: an
  Owner enables publishing in Settings (§16.1-8). Re-running with `--mqtt-reprovision --mqtt-id
  <id>` (the id shown after a "copy" decision) rewrites the id-bound files only.
- **Reprovision ownership rule** (review T-M4): reprovisioning **replaces** the broker's accounts
  and client-id bindings with the new id's, so it revokes the old id's publisher. It is allowed
  only on a broker the original no longer uses: the command prints the id it will revoke and
  needs `--mqtt-revoke-id <old id>` to proceed. A copy that runs **concurrently** with the original
  needs its **own** broker (its own install directory and compose project, hence its own
  `mosquitto` and `secrets/mosquitto/`), never a reprovision of the original's. Until then the
  bundled broker refuses the copy (§16.4-3), because its account is bound to the old id.
- **Manual in 3.9.0** (automation is later, §2), in `deploy/mosquitto/README.md`: certificate
  renewal (re-run `mqtt-provision --renew-cert`, restart `mosquitto`) and credential rotation
  (`--rotate`, restart `mosquitto`; the app re-reads the managed files at the next connect).
- `upgrade.sh` passes profiles through (`--profile '*'` in the plan guard), creates the empty
  client directory when missing, never makes secrets, and refuses with the command to run when
  `mqtt` is on but `secrets/mosquitto/` is missing.
- **Klopot joining:** on the same host, Klopot's compose declares `networks: {mqtt-clients: {external:
  true, name: <project>_mqtt-clients}}` (never `<project>_mqtt`, which the app is on: §17.7) and uses `mqtts://mosquitto:8883` with the generated CA; from
  another host, the operator's override publishes 8883 on a LAN address (never 1883, never through
  Traefik). `deploy/mosquitto/README.md` shows both, plus adding a consumer.
- **Live network verification** (gate `mqtt`, §15.2), not only rendered config: the app's default
  route and DNS are unchanged with the internal network attached; `mosquitto` has no route out and
  no published port; Traefik sees no router for it; a Klopot container on the external network
  reaches 8883 and nothing else of the app.
- **Backup:** `mosquitto-data` needs none (the snapshot is re-sent within 1 s of connect, events
  are transient). `secrets/mosquitto/` and `secrets/mqtt-client/` are part of the install directory
  like the other secrets.

### 14.4 External broker

Leave the profile off; give Settings (or env) the `mqtts://` URL, an account that may **publish**
on `<prefix>/<id>/#` with retain, MQTT 5, QoS 1 and Message Expiry, and the CA if private. A broker
that loses its retained store gets the snapshot back at the next heartbeat; until then consumers
see no snapshot (stale), never a recovery.

## 15. Tests, release acceptance, phasing

### 15.1 Hermetic suites

New suites (in `CI_TESTS`, count in `CONTRIBUTING.md`): `tests/mqtt_events_test.py` (mapping,
gates, coverage, snapshot, queue, hold) and `tests/mqtt_link_test.py` (transport and the paho
contract). Broker behaviour is **not** emulated: a small **scripted packet peer**
(`tests/mqtt_peer.py`, asyncio on 127.0.0.1, test CA) answers with canned CONNACK / PUBACK /
DISCONNECT bytes and injects drops, stalls, truncation, oversize and takeover; retained store,
expiry, sessions and ACLs are tested only against the real broker (§15.2).

- **Contract:** golden fixtures in `tests/fixtures/mqtt-v1/` (snapshot variants, every event kind,
  status, Will) checked byte for byte and against `docs/design/evershell-mqtt-v1.schema.json`;
  **reducer fixtures** (message sequences → expected consumer actions) shared with Klopot (Klopot
  §9). Grammar: longest topic, no `+ # $`.
- **Coverage:** families `unknown` until the first pass and after a stalled producer; a producer
  stalled mid-pass (stale subjects → `unknown`); off-host failing while local succeeds (both
  subjects separate); the cap: overflow, then one recovery frees a slot → still not complete until
  every subject is re-observed; encoding rejection → `unknown` key + not complete; authority load
  error; deleted host → absent.
- **Snapshot:** mutes; truncation order and per-family `complete`; the full encoded packet against
  the broker limit, and a limit too small for an empty snapshot (refused, nothing sent);
  Message Expiry = 180 s, none on `retired`; coalescing and heartbeat; lineage across restarts,
  a crash before the first publish (still superseded), a lineage commit failure (no connect), a
  clock stepped back (no effect); no volatile field changes the digest.
- **Queue and acks:** caps, per-kind limits, requeue with the same `eid`, remaining-TTL expiry,
  privacy change re-renders, move drops / credential change keeps, `0x87` / `0x10`, generation
  fencing of callbacks, no paho replay across reconnect, the reserved snapshot slot with events
  filling the window, PUBACK deadline → reconnect.
- **Transport:** every forbidden address class (mapped, NAT64, 6to4, scoped); the dial targets the
  validated literal with no lookup or proxy read by paho; SNI on the name; CA bundle replaces the
  system store; `mqtt://` refused; the 15 s deadline; a stuck worker blocks new attempts and its
  late socket is closed, never registered; oversize inbound packet; takeover storm → `collision`
  persisted across a restart, cleared only by Owner Reconnect or a route change; clean stop with
  and without the PUBACK.
- **Route and hold:** move / disable / credential change; crash before and after the retirement
  (pending re-run at boot, never resurrected); unresolved retirement shown while disabled;
  copy starts disabled; Owner-only enable and Reconnect; managed source re-read after rotation and
  surviving activation. Receipt in both protected branches and the legacy path (with and without a
  pre-3.9 stage, retried after a crash → same apply id), crashes around each fsync; a second
  restore while held gets a new id; malformed receipt; held → no socket at all, for every connect
  path including test; decision needs Owner, re-auth, `hold_rev`, `original_stopped`; `original_inc`
  prepended; power loss between decision and unlink; unlink of a receipt whose id changed refused;
  wrong-key boot leaves the data directory byte-identical.
- **Revision 4 (T-*):** TLS wrapped exactly once by paho with SNI on the name and a numeric dial,
  a timeout in each of DNS / TCP / handshake, a worker finishing after abandonment (socket closed,
  never registered), no CONNECT bytes before the handshake returns (T-M1); an authority refresh
  error → `unknown`, a newly enrolled host observed bad before the refresh (kept `unlisted`, not
  complete, then listed), a backup result from another schedule or target (`unknown`), health
  checks on different intervals, host startup grace, swapped bad / unknown counts (T-M2); the
  handoff's frozen values used after the managed files changed, the FULL commit before the
  retirement and before the new route, the wipe on every terminal state, `mqttBusy` while pending,
  A→B→A serialized, the retired publish's ACK accepted under its `op_id`, at most 20 terminal rows,
  a handoff with another `mqtt_id` never run (T-M3, T-H3); a backup containing a pending handoff
  restored and decided both ways (never a socket to its destination; `copy` voids it and wipes the
  route credentials before the first connect), and a replacement from a backup taken before an
  A→B→A move (T-H3); the malformed receipt decided and cleaned up across restarts, an unreadable
  receipt refused, repeated legacy staging with the same apply id, a crash right after the
  sidecar's fsync, a pre-MQTT backup, the protected reopen order (T-M6); lineage of 9 slots,
  `original_inc` already in the lineage deduplicated (T-L1); the reducer fixtures of Klopot §9,
  generated here and replayed against a reference reducer in the test.
- **Also:** sentinels (§13); the lockstep suites (`route_auth`, `i18n_catalog`, `rbac_matrix`,
  `audit_reads`, `import_layers`, `migration_failfast`, `invariants`); vitest for
  `lib/mqttEvents.ts`.

### 15.2 Release acceptance (gate step `mqtt`, before the tag)

`scripts/ci-local.sh mqtt` (plus a CI job) runs the **pinned paho wheel** against the **pinned
Mosquitto image** with the shipped config and Dynamic Security file, on a private docker network
(no port, no labels): TLS refusals; `consumer-s` / `consumer-e` cannot publish, and each of the
three accounts is refused with any client id but its own (the consumers with `evershell-<id>`
included); the effective default-deny rights; EverShell's denied publish returns `0x87`; a wrong
client id refused at CONNECT; `0x04` / Will on `docker kill` and on a
missing shutdown PUBACK; a too-small broker Maximum Packet Size and a too-small subscriber limit;
blocked credit (a consumer that never acks) with the snapshot still delivered; Message Expiry of a
retained and of a queued snapshot; a broker restart with and without its volume (snapshot back
within one heartbeat, consumer stale meanwhile); a broker volume rolled back to an old snapshot
before and after its expiry; a lost PUBACK followed by a recovery; Klopot's reducer fixtures
replayed against live delivery, including consumer downtime of hours, two writers (takeover, a
different client id, a raw copy), a restart and a restore with and without `original_inc`; an
EverShell clock stepped back and forward. The restore receipt and SQLite barriers at the real apply
boundaries, both decisions and a held wrong-key boot; a move and a privacy change with events
queued and a snapshot retained; §14.3's live network checks. **Manual:** Home Assistant reading the
snapshot; Klopot's input against a staging EverShell (disposable compose, no Traefik labels); a
restore onto a second instance, both decisions. **Added in revision 4:** a restored pending
handoff never opens a connection after either decision (checked on the broker's connection log);
a copy reprovision refused without `--mqtt-revoke-id`; the live delivery of the reducer fixtures
for a delayed retired revision, a sibling during the quarantine, a ninth writer, and a snapshot
that expires while Klopot's reducer is held at commit. Release acceptance uses this pinned broker
plus the scripted packet peer (§15.1) for faults, never a simulated broker.

### 15.3 Phasing for 3.9.0

Superseded by the implementation plan in §18 (four phases, each with its tests and a review gate).

## 16. Decisions record

### 16.1 Stefan's answers to revision 1 (2026-11-28), status in revision 3

1. **Kept.** `mqtts://` everywhere, the bundled broker included; no plain `mqtt://` anywhere.
2. **Superseded (moot).** The 7-day `ok` expiry: there are no `ok` topics; recovery is absence
   from the snapshot, freshness is the 60 s heartbeat and the 180 s lease as Message Expiry.
3. **Kept.** Host names on; account emails and client IPs off (now gated before rendering, §5.3).
4. **Kept.** Muted conditions are published with `muted: true`, now per snapshot condition.
5. **Kept.** In-memory event queue; a crash can lose unsent events uncounted (documented, §9).
6. **Kept, narrowed.** One EverShell per bundled broker, now publish-only on its own id through
   Dynamic Security (§14.2).
7. **Kept.** The pinned dial through paho's `_create_socket_connection`, exact version pin, contract
   test.
8. **Kept, enforced.** `--with-mqtt` only prepares the broker; enabling needs Owner level in the
   route (§11.4); a copy starts disabled.

Also decided by Stefan on 2026-11-28 (revision 2): the snapshot model; EverShell never reads
from the broker; per-condition topics deferred; the restore receipt kept.

### 16.2 Open questions for Stefan (revision 2; answered in §16.3)

1. A family switched **off** closes nothing at the consumer, or closes as `withdrawn` silently?
2. Lease 180 s / heartbeat 60 s, fixed in 3.9.0, or a setting?
3. Snapshot cap 1 000 conditions / 256 KiB: enough for the largest fleet you expect?
4. Restore "replaces": accept that consumers show `conflict` for two leases (≈ 6 min)?
5. `collision` stops reconnecting until an explicit Reconnect, or a slow automatic retry?

### 16.3 Answers (Stefan, 2026-11-28)

These settle §16.2 and win over any earlier text that differs.

1. A family switched off closes nothing at the consumer: its episodes stay open until a person
   closes them (no silent "withdrawn" close). INV-15 keeps this wording.
2. Lease 180 s and heartbeat 60 s are fixed in 3.9.0 (not settings).
3. The snapshot cap (1 000 conditions / 256 KiB) is accepted.
4. ~~After a "replaces the original" restore, the roughly two-lease conflict window at consumers
   is accepted; no wall-clock floor is added to `boot`.~~ **Amended in revision 3 (S-H1), to be
   confirmed by Stefan:** there is no automatic adoption after two silent leases. A restore that
   replaces the original is adopted at once when the Owner enters the original's incarnation
   (§12.2); otherwise consumers stay in conflict until their operator adopts the new incarnation.
   Reason: "silent for two leases" cannot tell a legitimate replacement from a late or replayed
   old writer, and while the old rule waited, the incumbent could still close episodes and a
   fenced incarnation could come back through the greater-boot branch. There is no `boot` counter
   any more.
5. On a confirmed client-id collision, reconnecting stops until an Owner clicks Reconnect (no slow
   automatic retry). Revision 3 enforces it: the latch is persisted per route and the route needs
   Owner level (§8.2, §11.4).

### 16.4 Answers (Stefan, 2026-11-28, revision 3)

1. The §16.3-4 amendment is confirmed: no automatic adoption after silent leases. A "replaces the
   original" restore is adopted at once only when the Owner enters the original's current
   incarnation; otherwise a person adopts in Klopot.
2. A conflict never ends on its own, even if the contender goes silent: an operator chooses Adopt
   or Keep current.
3. After a "separate copy" decision on the same install, the bundled broker refuses the copy until
   `--mqtt-reprovision --mqtt-id <id>` is run.

### 16.5 Open question for Stefan (revision 4)

1. **Quarantine before every authority change** (T-H1). Revision 4 makes a consumer wait one
   lease (180 s) with no other writer seen before a new incarnation can close anything: after a
   restart, after a "replaces" restore with `original_inc`, and after an operator's Adopt or Keep.
   New bad conditions still open at once; **recoveries reach consumers up to ~4 minutes late after
   each restart**, and §16.4-1's "adopted at once" becomes "adopted after the quarantine, without a
   person". The alternative the review allows is immediate adoption, with the documented race
   that a sibling starting at the same time can let the first descendant close episodes before it
   is seen. Revision 4 takes the quarantine (the safer option; it also lets consumers catch an
   original that was not in fact stopped). Confirm, or choose immediate adoption.

### 16.6 Answer (Stefan, 2026-11-28, revision 4)

The 180 s quarantine is accepted: a new incarnation (restart, `original_inc` restore, operator
Adopt/Keep) closes nothing until one lease passes with no other writer seen. Recoveries may reach
consumers up to about 4 minutes late after a restart; new bad conditions still open at once.

## 17. Review dispositions (`.audit/2026-11-28-mqtt-design-codex.md`)

### 17.1 First review (revision 1 → 2)

| Finding | Disposition | Where |
|---|---|---|
| **H1** quiet / echo prove nothing | **Resolved by construction.** No consumer or producer infers completeness from timing: the snapshot is one retained message that *is* the inventory, with per-family `observed` / `complete` and a `truncated` flag. EverShell never subscribes, so there is no scan to be incomplete. Absence closes only under §4.5's table. | §4, Klopot §5 |
| **H2** recovery lost when the broker forgets the bad | **Resolved by construction.** Recovery no longer needs the broker to remember a previous bad or `ok`: the next snapshot (≤ 60 s) omits it. A lost retained store → no snapshot → stale, nothing closes, the heartbeat repairs it. A rolled-back store → the old snapshot has expired (Message Expiry) or is older than the authority's `seq`. No expiry horizon: consumer downtime of any length is safe. An invalid payload is ignored, never a withdrawal. | §4.2–4.5, §14.4, §15.2 |
| **H3** file ACLs hide retained reads | **Removed.** EverShell needs and has no read ACL; nothing depends on SUBACK or visibility. | §8.1, §14.2 |
| **H4** wall-clock order, online certifies | **Resolved** (ordering redone in revision 3, S-H1/S-H2). `rev = {inc, seq}` + lineage; wall time only for display and the skew check; coverage per family; stale distinct from recovered; status is informational. | §4.2, §4.3, §5.1 |
| **H5** destination edit / copy | **Resolved** (crash contract in revision 3, S-M2). Serialized route revisions; persisted handoff with retired snapshot + status or manual clean-up; queued events bound to the destination and rendered at send time; copy starts disabled; Owner-only enable; env activation clarified. | §9, §11.3, §11.4, §12.2 |
| **M1** receipt durability | **Accepted, specified** (completed in revision 3, S-M1). | §12.1 |
| **M2** takeover is detection | **Accepted.** Stop reconnecting on a takeover loop; offline PUBACK or DISCONNECT `0x04`; consumers detect incarnation conflicts; INV-15 says "detected where observed". | §8.2, §12.3 |
| **M3** transport bounds | **Accepted** (worker and wire bounds in revision 3, S-M3). | §8.1, §10 |
| **M4** one retry owner | **Accepted.** The application; new client per generation; (generation, mid) tracking; `0x10` success; same `eid`; remaining-TTL expiry; Klopot acks after durable admission. | §8.3, §9, Klopot §7 |
| **M5** privacy gates, producer inputs | **Accepted.** Gates before rendering incl. status / Will; "always leave" list; typed `fingerprint`, `source_id` / `target_id`, enrollment IP; bare sentinels; encrypted-column exemption. | §5.3, §13 |
| **M6** bundled wiring | **Accepted** (access control and managed source in revision 3, S-M5). | §14 |
| **M7** Klopot reducer / schema | **Accepted; replaced** by the native `mqtt_snapshot` input with an exact reducer, schemas and fixtures. | Klopot (whole page) |
| **M8** bounded maps, budget | **Simplified.** Bounded observation maps, overflow → incomplete until a complete rescan; one coalesced snapshot cannot starve a recovery; combined budget with a reserved slot; no volatile fields. | §7.3, §8.3, §9 |
| **L1** scope | **Accepted.** No write-only mode, no per-condition topics, no Klopot 3.1.1 mode in 3.9.0. Bundled broker stays (optional profile). | §2 |
| **L2** expiry / setup wording | **Fixed.** The snapshot's expiry is the lease (broker-side, broker clock); events' expiry is remaining TTL; crash loss documented; setup no longer enables publishing. | §4.1, §9, §14.3 |

### 17.2 Re-review a5ac92f (revision 2 → 3)

| Finding | Disposition | Where |
|---|---|---|
| **S-H1** a conflicting writer can still close | **Resolved, simplified.** No `boot`, no greater-boot branch, no timed adoption. The consumer keeps one authority, a fenced set and a contender set, checked in that order; authority moves only to a snapshot whose `supersedes` names it (normal restart from the DB lineage; restore with the Owner-entered `original_inc`); the replaced one is fenced forever. Anything else is a conflict: open-only for every incarnation until an operator adopts one. §16.3-4 amended. INV-15 scoped to writers the broker or a consumer observes. | §4.2, §12.2, §12.3, §16.3, Klopot §5.2, §9 |
| **S-H2** stale replay can authorize | **Resolved.** Snapshots carry Message Expiry = lease, so the broker never delivers an expired one, retained or queued; the consumer deadline = local monotonic receipt + min(remaining expiry, lease), with `valid_until` only as a skew check; the snapshot session is non-persistent; a duplicate extends nothing and counts for nothing; stale on arrival raises stale only; authority and "seen" are kept apart. | §4.1, §4.3, Klopot §4, §5.1, §6.1 |
| **S-H3** coverage complete while a bad is missing | **Resolved.** Every snapshot is an atomic sweep over each family's authority with per-subject freshness (backup `local` and `offhost` separately; per-check health); overflow, lost observation and encoding rejection clear `complete` and only a complete rescan restores it. Klopot validates the exact family set, unique keys, per-family subject grammar and kind, counts, and `off` / `retired` consistency. | §4.1, §6.1, §7, Klopot §3.2 |
| **S-M1** receipt integration | **Specified.** The gate ships with the first connection (phase 1), test included; per-apply id for legacy stages (written as the first step for older stages); durable copy order; a dedicated FULL writer instead of `db.transaction()`; fail closed on the lineage and decision commits; unlink only of the resolved receipt id. | §12.1, §15.3 |
| **S-M2** retirement and namespace edits | **Specified.** Persisted `mqtt_handoff` (intent → result), re-run at boot, shown while disabled; move vs credential change; supervisor messages instead of a lock across PUBACK waits. Klopot: a namespace edit closes old episodes administratively and starts fresh reducer state; cross-namespace absence is never recovery. | §11.3, §10.2, Klopot §8.1 |
| **S-M3** worker and wire bounds | **Specified.** One connect worker with per-step socket timeouts in a 15 s deadline; no new attempt while one is stuck; late sockets closed by the worker; exact `paho-mqtt==2.2.0` with a contract test; full-packet size computation; unsupported broker limits refused; a fixed-header-only guard if paho does not enforce inbound size. | §8.1, §10 |
| **S-M4** receive credit, ACK order | **Specified.** Klopot: snapshot/status and events on separate sessions with independent credit; generation-bound ACKs; one transaction for reducer, suppression and notification intent; every snapshot applied in order, no coalescing. Publisher: reserved snapshot slot and a 30 s PUBACK deadline. | §8.3, Klopot §4, §5.5 |
| **S-M5** provisioning and collisions | **Specified.** Bundled broker uses Dynamic Security with `clientid` bound to the EverShell account (file ACL cannot); persisted collision latch per route, Owner-only Reconnect; managed-file source that survives activation; client directory created on upgrade from 3.8; profiles parsed as a set at both `deploy.sh` sites; live network checks in the gate. | §8.2, §11.1, §11.4, §14 |
| **S-M6** Klopot edge cases | **Specified** in Klopot: `type` schema selector, event kind vs topic, bounds on timestamps, counters and nesting; RAP 1 on events, QoS 1 required for the snapshot; `unknown_family` stale with a per-authority startup grace that reconnects do not reset; a stale-episode slot outside the cap; bounded dedupe; old-session cleanup on namespace edit; manual close refused at the suppressed-key cap. | Klopot §3.2, §4, §6, §7, §8 |
| **S-M7** privacy cannot retract | **Documented:** what a switch change cannot unsend (in-flight, retained until rewrite or expiry, historical copies, the installed Will) and the faulty-authorized-writer limit. | §5.4, §13 |
| **S-L1** scope | **Accepted.** Rotation and renewal automation and Klopot severity/drop overrides deferred; status/Will kept small and independent of the reducer; scripted packet peer + live Mosquitto gate instead of a fake broker. | §2, §15 |
| **Protocol checks** | **Taken.** `0x87` / `0x10` handling unchanged; Will via `0x04` verified with paho's shutdown path in the gate; Dynamic Security client-id binding is the bundled mechanism, the file ACL is documented as not binding. | §8.2, §14.2, §15.2 |

### 17.3 Re-review e4b789c (revision 3 → 4)

| Finding | Disposition | Where |
|---|---|---|
| **T-H1** lineage is not a unique-successor proof; reducer gaps | **Resolved.** Single-writer assumption stated; fences are consumer policy. Every authority change, the first and operator resolutions included, passes a one-lease **quarantine** as candidate (open-only); a sibling, the authority still publishing, or a descendant seen after another was promoted is a conflict; the remaining race (a sibling that starts after the promotion) is documented exactly. Klopot §5.2 is now one atomic transition table over modes `none` / `normal` / `quarantine` / `conflict`: once conflicted nothing is promoted, whatever it names; a descendant naming the authority and a contender replaces the contender and stays a contender; the ninth writer sets a sticky `overflow`, cleared only by a resolution, which then sets `manual_only`; operator-rejected incarnations live in a separate list bound to the chosen authority, so fence eviction cannot let them back; the fence horizon is defined (an evicted predecessor cannot name the authority, so it conflicts). Adopt / Keep carry `reducer_rev` and the incarnation shown. Fixtures for siblings, tracked contenders, a ninth writer and eviction. **Open for Stefan:** §16.5-1. | §4.2, §12.2, Klopot §5.1, §5.2, §9 |
| **T-H2** retirement bypasses ordering | **Resolved.** Retirement is step 4, after the fenced and watermark checks, so a retired packet at or below the watermark is ignored and retirement only ever advances it. It is incarnation-scoped, never an identity change and never a condition effect; a retired descendant only leaves a retired mark; `retired` is persisted and cleared only by a greater-`seq` ordinary snapshot of the same incarnation or when it stops being the authority. Fixtures: delayed retired, replay after re-enable, descendant, broker rollback, Klopot restart. | Klopot §5.1, §5.2-4, §9; §11.3 |
| **T-H3** restored handoffs reconnect a copy to the original | **Resolved.** No handoff runs under the hold (gate) or with another deployment id (`mqtt_handoff.mqtt_id` checked at step 1). Every hold decision turns restored `pending` rows into `restored` with their credentials wiped (manual clean-up only); a "separate copy" sets them `voided` and wipes the inherited route credentials (`password_encrypted`, `username`, managed source, collision latch) in the decision's transaction, before anything can connect. INV-15 candidate extended. | §11.3, §12.1, §12.2, §12.3, §15.1, §15.2 |
| **T-H4** expiry must hold when effects happen | **Resolved.** Receipt time taken once when the whole PUBLISH is read; deadline `t + min(e, lease) − transport_margin_s` fixed then; checked when the reducer starts and again as the last step before COMMIT (expired → effects discarded, stale on arrival). After a Klopot restart only an exact-watermark duplicate of the current, non-retired authority in `normal` mode may restore a deadline; it never closes stale, alters metadata or refreshes conflict evidence. | §4.3, Klopot §5.2-7, §6.1, §6.2 |
| **T-M1** two TLS owners | **Resolved: paho owns TLS.** The hook returns a plain TCP socket to the pinned numeric address; paho's `_create_socket()` wraps it once in `_ssl_wrap_socket()` with `server_hostname` = the configured name and `connect_timeout` = the remaining deadline, in the explicit daemon worker; the loop then calls `reconnect()` with `_create_socket()` returning that socket, so CONNECT (credentials) is queued only after a verified handshake and only the loop touches the socket after hand-over. Contract test pins each of these paho 2.2.0 behaviours. | §10.1, §10.2, §15.1 |
| **T-M2** coverage vs cache and generations | **Resolved.** A refresh error invalidates the authority cache (family `unknown`); membership generations; an observation of an unlisted subject is kept, makes the family incomplete and triggers a refresh, and is dropped only after a later refresh confirms the subject gone; per-family first-pass rules (host startup grace, per-check health, backup schedule / target identity, cert scan generation); bad and unknown counts checked separately on both sides. | §4.1, §7.2, §7.3, Klopot §3.2 |
| **T-M3** handoff must freeze and order | **Resolved.** One operation at a time; the row freezes old destination and credentials (`*_encrypted`, in the secret inventory; managed values copied at save); FULL commit before the retirement and of the result before the queue drop and new route; credentials wiped on every terminal state; the retired publish is its own operation (`op_id`) so its ACK is not discarded; route saves refused while pending (`mqttBusy`); a managed destination change is a move; 20 terminal rows kept. | §11.1, §11.3 |
| **T-M4** bundled client-id binding is one-way | **Resolved.** Every account bound (`evershell`, `consumer-s`, `consumer-e`; Klopot gets per-session credentials); default access deny for all four operations, effective rights tested; plugin path, read-only config and offline provisioning checked against the pinned image; reprovisioning revokes the old id and needs `--mqtt-revoke-id`, only on a broker the original no longer uses; a concurrent copy needs its own broker. | §14.2, §14.3, §15.2, Klopot §2, §4.1 |
| **T-M5** unchanged payload ≠ unchanged effects | **Resolved.** The digest fast path is removed: every applied snapshot runs the full reduction. Timers run in their own transactions (no first snapshot across reconnects, `unknown_family` without a data change). Open-only only opens: it never changes metadata, mute or unknown flags, so a contender cannot silence the authority's episodes. Messages, timers and operator actions commit under their `input_gen`; terminal rejects are counted and acknowledged (or the session drops). | Klopot §4.1, §5.3, §5.5, §6.2 |
| **T-M6** receipt: malformed path and reopen order | **Resolved.** `apply` = the protected flag's set id or the legacy apply id; the legacy sidecar is published with file and parent-directory fsync before any data copy; the protected order is stated as it is (validate on the live ring → apply → re-open the restored ring → vault and DB). A readable malformed receipt gets a stable file identity that a decision can bind to and clean up; an unreadable one cannot be decided (`mqttReceiptUnreadable`, manual repair, still held). Decision → unlink → lineage → supervisor serialized; a failed unlink does not hold the same process. | §12.1, §12.2 |
| **T-L1** scope and fixtures | **Taken.** Digest shortcut deferred (removed); handoff automation is one persisted operation; the reducer fixture list is closed and named (Klopot §9), with `lease_s: 180` and v1 fields everywhere; lineage = 9 slots (current + 8 predecessors, `supersedes` never holds the current); `original_inc` deduplicated; longer restart gaps → documented manual adoption; release acceptance on the pinned broker plus the packet peer. | §4.2, §15.2, Klopot §3.3, §9 |
| **Release checks** | **Taken** into §15.2: delayed retired revisions, overflow, sibling lineage, expiry during application, same-content authority change (fixture `same-content-after-open-only`), bundled client-id collisions and reprovisioning, a restored pending handoff never connecting after copy, receipt durability before the first publishing phase (§18 phase 1). | §15.2, §18 |

### 17.4 Phase 1 implementation and its review

Where the code differs from the text above, and why (each pinned by a test):

| Item | As implemented | Where |
|---|---|---|
| `connect_timeout` (T-M1) | paho's public setter refuses after `connect_async()`, so the worker sets paho's `_connect_timeout`; the TCP hook resets it to the time left, and a watchdog shuts the raw socket down at the attempt deadline (a total bound, not per `recv`) | `mqttlink._PinnedClient`, `tests/mqtt_link_test.py` |
| Receive bound (§10.2) | paho does not enforce it; `_PinnedClient._sock_recv` refuses a read that makes the full packet (fixed header included) exceed 16 KiB, before any allocation | idem |
| In-flight cap | paho's setter refuses on an open connection; paho keeps its default 20 (= the cap) and `Link._credit` never exceeds the broker's Receive Maximum | `mqttlink.Link._credit` |
| The FULL writer (§12.1) | lives in `mqtthold.WRITER` (there is no `mqttevents` yet); phase 2's lineage commit uses it | `mqtthold.py` |
| Extra codes | `settings.mqttUsernameInvalid`, `settings.mqttTestRate` (429), `settings.mqttHoldInvalid`, `settings.mqttFailed` (500); a held test answers 409 `settings.mqttHeld` (§12.2) rather than the result `held` (§11.4) | `mqtt_api.py` |
| Env route | its collision latch is `app_settings.mqtt_env_collision` = a digest of the env values (no row exists); a `copy` decision writes a disabled settings row, which wins over env | `mqttlink.env_digest`, `mqtthold.decide` |
| Minimal snapshot | `MIN_SNAPSHOT_PACKET = 1024` until phase 2 computes the empty snapshot exactly | `mqttlink.py` |
| Review fixes (phase 1) | M1 copy with an env-only route; M2 supervisor step guard + `alerts.mqtt` critical when the supervisor is not running; L1–L9 | `mqtt_link_test`, `mqtt_events_test` |

### 17.5 Phase 2 implementation (the snapshot publisher)

Where the code differs from the text above, or settles what it left open (each pinned by a test in
`tests/mqtt_events_test.py` or `tests/mqtt_contract_test.py`):

| Item | As implemented | Where |
|---|---|---|
| Observing while disabled (§7.1) | `observe` always records (a few dict writes); a family switched on mid-process starts from real data instead of waiting a pass. Nothing observed is published before a connect, and nothing from an earlier process is used | `mqttevents.observe` |
| Health windows (§6.1) | the fast tier counts as a 60 s interval (30 s sleep + the run itself), so its window is 120 s; config / hourly 2 h; daily 2 days. A check that returns no result (not applicable) is observed `good`; one that raised is `unknown` | `syshealth._mqtt_observe` |
| Health fields (§5.2) | `params` carries only the result's **integer** parameters (no string is an allowlisted enum yet); the title is the check's fixed message formatted with those integers, or a generic line when the message needs a text parameter | `syshealth._mqtt_title`, `mqttevents._render_health` |
| Backup identities (§7.2) | `local`: a hash of the schedule value (`daily` / `weekly`) stored in `backup_last_run.sched`, not a revision counter (daily → weekly → daily makes a daily record current again: it is one of that schedule). `offhost`: a hash of provider + host + port + path (SFTP / FTPS) or provider + account (OAuth: the folder id is created by the first upload), stored in `cloud_last.target`. Records written before 3.9 carry neither, so the subject is `unknown` until the next run | `mqttevents.backup_*_identity`, `cloudbackup.target_identity`, `backup_api.observe_backup_records` |
| Backup cadence | observed after every scheduler tick (hourly, whether a backup ran or not), at startup, and after a schedule or off-host configuration save; window 3 h, pass interval 1 h. `offhost` is bad only at the email threshold (2 consecutive failures) | `backup_api.scheduled_backup_tick` |
| Cert `scope` | the enum also holds `authentik` (certmon monitors that name too) | `mqttevents.CERT_SCOPES` |
| host_offline `since` | the host's last heartbeat (epoch s), stable across sweeps | `core.sweep_hosts_offline` |
| Truncation order across the two lists (§4.4) | when the packet is over the limit, unknown keys go first (key order), then conditions from the tail of the keep order: a family that lost an entry closes nothing either way, and a kept condition can still open | `mqttevents.build` |
| Minimal snapshot (§4.4, §8.1) | computed for the route's topic with the worst-case header (8 predecessors, seq 2⁵³−1, 5-digit counts, `truncated`), replacing phase 1's `MIN_SNAPSHOT_PACKET = 1024`; conservative by a few dozen bytes | `mqttevents.min_snapshot_packet` |
| Snapshot in flight | one at a time: a new build waits for the previous snapshot's PUBACK (the reserved slot serves status and snapshot alike); never retried as such | `mqttlink.Link._snapshot_tick` |
| Route saves (§11.3) | every route-changing save commits through the FULL writer, guarded by `rev` (`Writer.commit(require=…)` raises `StaleWrite` → 409 `settings.mqttStale`), with the `mqttBusy` check inside the writer's lock | `mqtt_api.save_mqtt`, `mqtthold.Writer` |
| When a save is a handoff | only when the old route was enabled, had a host and a deployment id (a route that never published has nothing to retire). An env-only old route is frozen too: its credential is read and encrypted into the row at save | `mqtt_api.save_mqtt` |
| Retirement attempts | one attempt (the 15 s connect deadline, then ≤ 5 s for both PUBACKs); a failure is `failed` with its code and the manual clean-up, never retried automatically | `mqttlink.Link._retire` |
| `/api/settings/mqtt/retired` (§11.4) | **re-auth required** (the table says none): dismissing the warning silences an alert, an attacker goal. An unknown or malformed `op_id`, or a row not `failed` / `restored`, answers 409 `settings.mqttStale` | `mqtt_api.dismiss_retired` |
| Managed source (§11.3) | handoffs from a managed source and `managed_moved` arrive with the managed files in phase 4; the queue drop of step 3 arrives with the queue in phase 3 | — |
| Switches | `app_settings.mqtt_kinds` ({family: false}) and `mqtt_meta` ({names, emails, ips}) are honoured (no UI before phase 4); an unreadable `mqtt_meta` fails closed (names off) | `mqttevents.load_switches` |
| `test` event | carries `fields.user_id` as §6.2 lists it (phase 1 sent `{}`) | `mqttlink.test_payload` |
| Klopot §3.2 nesting | "depth ≤ 4" counts the top-level object as level 0, so a health condition's `fields.params` (level 4) is valid; stated in Klopot §3.2 | `tests/mqtt_contract.py` `_depth` |
| Reducer fixtures (Klopot §9) | the step types, the action vocabulary and the state fields are now described in Klopot §9; interpretations the reference reducer had to choose are listed there too | `tests/mqtt_contract.py` |
| Phase-2 review M1, M2, L5, L6 (reference reducer) | a conflict ends the quarantine (`quarantine_until` null without a candidate); `reducer_rev` never resets (a namespace edit increments it); retired marks are informational (the oldest goes at the 8-mark cap, no `overflow`; a mark goes when its incarnation becomes candidate or authority; the `retired` reason lasts until the authority changes); the quarantine runs from the receipt time; a re-adopt fences the earlier rejected list. Written into Klopot §5.1 and §9.1; fixtures regenerated | `tests/mqtt_contract.py` |
| Build cost (review M3) | a rendered + scrubbed condition is cached per (observation, names switch, `PUBLIC_URL`); bad subjects render in keep order and rendering stops at the 1 000 cap (the rest count as bad and are dropped, so an encoding failure beyond the cap is not detected: it is dropped either way); the size comes from the cached encodings and the payload is encoded once; the link rebuilds only when an observation, pass, refresh or switch changed or when the next observation / pass ages out. Bound: 3 000 bad hosts, warm cache < 50 ms (≈ 10 ms measured) | `mqttevents.build`, `_render_cached`, `mqttlink.Link._snapshot_tick` |
| Pass generations (§7.2) | not implemented as generation checks: host_offline counts any pass that started after the startup grace, cert any completed scan (a skipped or stuck scan calls no `pass_done`), backup any read of both records. A subject added during a pass is covered by the unlisted rule and a removed one by the next refresh; recorded for the final review | `mqttevents.pass_done` and the producers |
| Unpublished checks (§6.1, review L7) | `agents.outdated` and `agents.python` are version checks: no family. `backup.coverage`, `backup.offhost`, `backup.restore` and `backup.inapp` are owned by `backup` but that family publishes only `local` and `offhost`, so they are not published | `syshealth.mqtt_family_of` |
| certmon mapping (review L8) | `ok` → good, `error` (timeouts included) → unknown, the five bad states → bad, anything else → unknown | `certmon.mqtt_observe_item` |
| Retirement hardening (review L2, L3, L4) | no retirement connect while the route is collision-latched (`handoff_blocked`, reason `collision`); a pending handoff under another deployment id can be discarded by an Owner through `/api/settings/mqtt/retired` (re-auth, audited, credentials wiped; GET marks it `blocked`); a retirement attempt keeps the active route's `last_error` and broker certificate expiry | `mqttlink.Link._handoff_step`, `_retire`, `mqtt_api.dismiss_retired` |
| Refresh robustness (review L1, L9) | `refresh_all` refreshes each family on its own; unreadable switches invalidate every family; an observation while a family's cache is invalid requests a refresh | `mqttevents.refresh_all`, `observe` |
| gitleaks (review L10) | the public cert subject hashes are allowed only as the anchored secret `^cert/[0-9a-f]{32}$` in `tests/fixtures/mqtt-v1/` and `docs/design/` | `.gitleaks.toml` |

### 17.6 Phase 3 implementation (events)

Where the code differs from the text above, or settles what it left open (each pinned by a test in
`tests/mqtt_events_test.py`):

| Item | As implemented | Where |
|---|---|---|
| Module | dispatch, typed fields, gates, rendering and the queue live in `gateway/app/mqttqueue.py`; `mqttlink.Link` owns credit, PUBACKs and retries | `mqttqueue.py` |
| `resource` (§6) | not in §6.2 and deferred by §2 ("Later"), so it is explicitly not an event (`not_event`), like the snapshot-owned kinds, `session_idle`, `system` and the `mqtt_*` security changes; anything else outside the table is `unmapped` | `mqttqueue.dispatch` |
| Typed arguments (§5.3) | `email_alerts._fire(…, mqtt=)` carries them; producers build them from their typed parameters, never from `subject` / `body` / `params`. New producer parameters: `notify_host_key_changed(fingerprint=)`, `notify_ssh_key_action(source_id=, user_id=)` (`target_id` = the existing `host_id`), `notify_host_enrolled(source_ip)`, `notify_session_attach(host_id=, host_name=)`, `notify_update_refused(host_name=)`; fleet security changes made by a signed-in account now pass its `user_id` | `email_alerts.py`, call sites |
| `what_key` | every `notify_security_change` call names one (zero `unmapped`): the seven recording / erasure changes got keys (`recording_erased`, `recording_recovered`, `recording_recovered_journal`, `recording_released`, `erasure_dest_retired`, `erasure_conflict_resolved`, `plaintext_discarded`) and granting an Owner-level role is `owner_granted`, critical (it was `role_granted`, warning); in-app texts `alertmsg.what.*` in both catalogs. `what` is a fixed catalogue text per key | `mqttqueue.ADMIN_WHAT`, `ACCOUNT_WHAT` |
| Severities (§6.2) | `account_change` is always warning (also for `totp_disabled` / `passkey_deleted`, critical by email); `admin_change` keeps the producer's severity when the catalogue lists it for that key; `signing_locked` is critical although its email is a warning | `mqttqueue.dispatch` |
| Enums | `update_refused.code`: `signature`, `signature_missing`, `downgrade`, `bad_code`, `bad_version`, `gateway_version`, `other` (never the hint); `browser` / `os` from `mqttqueue.ua_class`; `agent_instance` `[0-9A-Za-z]{1,16}` (`<none>` → `""`) | `mqttqueue.py` |
| Links | `PUBLIC_URL/#/h/<id>` for host events (`ssh_key`: the source host), `""` for the others and for `host_enrolled`; `""` with host names off | `mqttqueue._link` |
| Loss reasons | `field_rejected` as a loss = an entry that cannot be rendered at all; one value that fails its kind is blanked and counted (§5.2) and the event still leaves. Publishing **disabled**: nothing is captured and nothing is counted (nothing was configured to leave); `disabled` counts entries that were queued when publishing was turned off or whose kind was switched off before sending; the first decision at boot drops silently. A kind switched off at capture is not a loss. **Collision** counts as `held` | `mqttqueue.Queue.capture`, `bind` |
| `events_lost` | at the head after every connect, and while connected at most once a minute; the 8 largest reasons (the schema bounds `fields.reasons` at 8 keys, `count` is the total); an `events_lost` that is refused or dropped returns its counts to the pending ones; a reconnect re-sends it with its eid | `Queue.maybe_report`, `result` |
| Clean stop (§8.2) | queued events drain for ≤ 1.5 s within the budget, then `offline, shutdown` with the rest of the 3 s; whatever is left (queued or awaiting PUBACK) is `shutdown`, saved as `app_settings.mqtt_events_lost` `{id, since, reasons}` and read once at the next start, only under the same deployment id | `Link.stop`, `mqttqueue.save_losses`, `load_losses` |
| Route binding | the queue is bound to the destination (host, port, prefix, id); the link rebinds on every supervisor step (a move drops the queue, a credential change keeps it, the id appearing at an env first boot is not a move); the handoff's step 3 drops it again, so events captured during a retirement are `route_changed` too | `Link._bind_queue`, `Queue.bind`, `Link._handoff_step` |
| Switches | event-kind switches share `app_settings.mqtt_kinds` with the families (`{kind: bool}` overrides the §6.2 default); the switches are re-read at every connect (unreadable → every metadata switch off), and the status `name` (also an explicit route name) is `""` with host names off. **Phase 4:** a switch save must call `mqttevents.load_switches()` so that queued events and the next status render under it at once; until then a change applies at the next connect or the 10-minute refresh | `mqttevents.load_switches`, `Link._session`, `Link._status_name` |
| Rate (§9) | a per-kind bucket (burst 20, 20/min) then the global one (burst 120, 60/min), before enqueue; sending ≤ 2/s per connection; a freed slot wakes the session loop, which serves a due snapshot before the queue | `Queue.capture`, `Link._events_tick`, `Link._event_done` |
| Throttles | the producers' own throttles (per IP / host / link) run before `_fire`, so a throttled alert is not captured either (the other channels' rules are unchanged, §5.3) | `email_alerts._throttled` |
| `test` | stays outside the queue (the route waits for its PUBACK) | `Link.test_publish` |
| Review M (Owner grants) | every grant of an Owner-level role (the Owner role, or one carrying an Owner-only permission) is `owner_granted`, critical: a binding (`add_binding`), an account created already holding one (`create_user`, instead of `account_created`), and permissions added to a held role that make it Owner-level (`edit_role`: one alert naming the role and the number of holders, instead of `role_changed`) | `authz.role_owner_level`, `perms_owner_level`, `api.py` |
| Review L1 | the deployment id appearing keeps the queue only on the same host, port and prefix; any other difference is a move | `Queue.bind` |
| Review L2 | drop-oldest never evicts the `events_lost` report at the head; the oldest ordinary entry goes | `Queue._push` |
| Review L3 | in `alerts.mqtt` the event-loss warning comes last (after the receipt, the broker certificate and the unclean stop), and the deliberate `disabled` reason is not counted there | `syshealth.c_mqtt` |
| Review L4 | a scrub hit caused by a name field (host, group, source, target) re-renders the event with the names blanked (counted `field_rejected`) instead of losing it; only a hit that remains is `scrub_hit`. **Host names are published verbatim while the names switch is on** (a name shaped like an email or an address leaves as it is); the Settings card (phase 4) says so next to the switch | `mqttqueue.render` |
| Review L5 | the saved shutdown losses are tied to the deployment id and a `copy` decision deletes them (in its commit) and clears the in-memory counts | `mqtthold.decide`, `mqtt_api.decide_hold` |
| Review L6 | an unreadable `mqtt_kinds` turns every event kind off (`events_lost` stays) and `alerts.mqtt` warns `mqtt_kinds_unreadable` until it is saved again | `mqttevents.load_switches`, `mqttqueue.kind_on` |
| Review L7 | the ChromeOS rule matches the `CrOS` token, not a substring ("Microsoft") | `mqttqueue.ua_class` |

### 17.7 Phase 4 implementation (Settings card, bundled broker)

Where the code differs from the text above, or settles what it left open (pinned by
`tests/mqtt_settings_test.py`, `tests/compose_mqtt_test.py`, `frontend/src/lib/mqttEvents.test.ts`
and the `mqtt` gate step, `scripts/mqtt-gate.sh` + `scripts/mqtt-gate.py`):

| Item | As implemented | Where |
|---|---|---|
| Consumer network (§14.1, §14.3) | **two** internal networks instead of one: `mqtt` (app ↔ broker) and `mqtt-clients` (broker ↔ consumers). With one network, a consumer on `<project>_mqtt` could reach the app's port 8000 directly, past Traefik; now Klopot joins `<project>_mqtt-clients` and reaches 8883 only (checked live in the gate) | both compose files, `deploy/mosquitto/README.md` |
| Password hashes (§14.1) | computed in-process (PBKDF2-HMAC-SHA512, 12-byte salt, 101 iterations = the plugin's default, base64) in the plugin's own format; `mosquitto_passwd -U` writes the file-ACL format, not Dynamic Security's. Passwords are 256-bit random, never on argv, never printed; the gate proves the offline file loads and authenticates on the pinned image | `mqttprovision.dynsec_hash` |
| Provisioning layout | adds `secrets/mosquitto/consumers/` (root 0700: the two consumer passwords and the CA for Klopot) and `secrets/mosquitto/provision.json` (root 0600: id, consumer stem, certificate names; no secret), which `--renew-cert`, `--rotate` and `--mqtt-reprovision` read. CA and server keys are EC P-256; the server certificate carries SKI/AKI and serverAuth (Python's strict verification accepts it, tested) | `mqttprovision.py` |
| Bundled prefix | the bundled ACL allows `evershell/<id>/#` only; the card warns when a managed source is saved with another prefix | `mqttprovision.PREFIX`, card |
| Data volume (§14.1 "an init step chowns") | no init step: a new named volume takes the image directory's owner (`mosquitto`, 1883); the gate checks the broker saved `mosquitto.db` there at a restart | `scripts/mqtt-gate.sh` |
| Managed source (§11.1, §11.3) | the row stores `source = managed`, an empty `url`, NULL username / password / CA and `managed_dest = host:port` (the prefix stays in the row, the id in `app_settings`). Files are read with `O_NOFOLLOW`, regular, bounded, validated like a save. `managed_missing` / `managed_moved` are permanent link errors (no connection, `alerts.mqtt` critical with their own messages and `fix_mqtt_managed`); re-saving a moved source needs **Owner level** (fail closed) and records a `failed / no_credentials` handoff for the saved destination. A move off a managed source freezes the files' values (password encrypted) into the handoff row | `mqttlink.read_managed`, `load_route`, `mqtt_api._handoff_stmt`, `syshealth.c_mqtt` |
| Switch saves (§11.4, carried from §17.6) | no new route: `POST /api/settings/mqtt` with `switches_only: true` saves `mqtt_kinds` (deviations from the §6 defaults only) and `mqtt_meta`, also while a retirement is pending, never creating a route row (an env route stays in force); it is refused under the hold like every save. Every switch save calls `mqttevents.load_switches()` before answering. Unknown keys → 400 `settings.mqttSwitchInvalid`; an unknown `source` → 400 `settings.mqttSourceInvalid` | `mqtt_api.save_mqtt`, `_save_switches` |
| GET additions | `switches` (effective values + the catalogue with defaults, `kinds_unreadable`), `managed` (present / valid / url / username / has_password / id — never the password), `managed_error`, and `health` = the live `syshealth.c_mqtt()` result, so the card shows exactly what System health says | `mqtt_api._route_json` |
| The card | a function component inside `AlertDeliveryTab.tsx` (`settingsIndex.test.ts` reads `data-setting-id` from `*Tab.tsx`); two saves — the connection (footer) and "What is published"; every mutation through `useAccessReauth`; status refreshed every 15 s without touching the form | `AlertDeliveryTab.tsx` `MqttCard`, `lib/mqttEvents.ts` |
| `owner_granted` from `edit_role` (§17.6 review M) | typed params `{role, n, what_variant: "role"}`; the in-app text is `alertmsg.what.owner_granted_role`; the MQTT kind stays `owner_granted` | `api.py`, `lib/alerts.ts` |
| Env passthrough | the compose files did not pass any `WEBTERM_MQTT_*` to the app, so env activation could not work; all eight are passed now (`WEBTERM_MQTT_ENABLED` defaults to empty) | both compose files, `tests/compose_mqtt_test.py` |
| `deploy.sh` provisioning | runs after the pull, from the target image (`--network none`, `--user 0:0`, entrypoint `python3`), only when `secrets/mosquitto/provision.json` is absent; `--mqtt-name` applies to the first provisioning only (later: `--renew-cert --mqtt-name`) | `deploy.sh` |
| `upgrade.sh` | the empty client directory is created right before `deploy.sh` (not in the side-effect-free preflight); the profile check (refusal with the command) is in the preflight | `upgrade.sh` |
| CI job | a step of the existing `build` job (it needs the image that job builds), running the same `scripts/mqtt-gate.sh` as `ci-local.sh mqtt` | `.github/workflows/docker-publish.yml` |
| §15.2 items not in the gate yet | broker restart **without** its volume and a rolled-back volume; a lost PUBACK followed by recovery; blocked consumer credit; a too-small broker Maximum Packet Size against the real broker (the scripted peer covers it); Klopot's reducer fixtures replayed live; two writers live (takeover is covered by the peer); clock steps; the receipt barriers at the real apply boundaries, both decisions and a held wrong-key boot on a live container; a move and a privacy change with events queued against the live broker. They stay release-acceptance items (manual or a later gate extension) | — |
| Final review **H1** (Traefik network) | the app is on two networks, so it now carries `traefik.docker.network=${WEBTERM_TRAEFIK_NETWORK:-${COMPOSE_PROJECT_NAME}_webterm}` (the bundled `authentik-server`, which had a hard-coded `webterm_webterm`, too); without it Traefik v3 could pick the app's address on the internal `mqtt` network and answer 502/504 intermittently. Kept on both networks without the profile (compose has no per-profile networks for a service; the network is empty then). `tests/compose_mqtt_test.py`: every Traefik-labelled service on more than one network names one of its own networks, static and rendered, both stacks, no profile / `mqtt` / every profile | both compose files |
| Final review L1 | the audit of a switch save names each switch and its direction (`emails off → on`, `cert on → off`) | `mqtt_api._switch_detail` |
| Final review L2 | switches have their own revision (`app_settings.mqtt_switches_rev`, in GET as `switches.rev`); a save sends `switches_rev` and commits under a `require` guard, a lost concurrent edit → 409 `settings.mqttStale` | `mqtt_api._save_switches` |
| Final review L3 | unknown top-level fields → 400 `settings.mqttFieldUnknown`; `kinds` / `meta` without `switches_only` → 400 `settings.mqttSwitchesSeparate` (a route save never touches the switches) | `mqtt_api.save_mqtt` |
| Final review L4 | switches committed but `load_switches()` failing → 500 `settings.mqttSwitchesNotApplied`, and in memory names, emails and IPs are off (`mqttevents.switches_fail_closed`) until a reload succeeds | `mqtt_api._save_switches` |
| Final review L5 | GET compares the env route's collision latch with `env_digest()` (it compared with `"1"`) | `mqtt_api._route_json` |
| Final review L6 | §14.3: Klopot joins `<project>_mqtt-clients`, never `<project>_mqtt` | §14.3 |
| Final review L7 | INV-15 states the managed-destination rule; anchors in `read_managed`, `load_route`, `_password_of`, `_handoff_stmt` | `INVARIANTS.md` |
| Final review L8 | provisioning containers mount only `secrets/mosquitto` and `secrets/mqtt-client` (deploy.sh, the gate, README, the card's command), never all of `secrets/` | `deploy.sh`, `scripts/mqtt-gate.sh` |
| Final review L9 | `WEBTERM_MQTT_PASSWORD` set in the environment (it lands in `Config.Env`) → `alerts.mqtt` warning `mqtt_env_password`, also with publishing off | `mqttlink.load_env`, `syshealth.c_mqtt` |
| Final review L10 | the card's re-provisioning commands: two lines, both under `sudo` (the image is resolved with `sudo docker compose`), narrow mounts, and `--mqtt-revoke-id <id-this-broker-revokes>` as a placeholder the operator must fill | `lib/mqttEvents.reprovisionCommand` |

## 18. Implementation plan for 3.9.0

PRs on `feat/mqtt-events`, in order; **nothing ships before all four phases and the final
independent security review**. Each phase ends with its tests green, `PY=… scripts/run-tests.sh
ci`, the gate steps named, and a **review gate**: an independent `webterm-reviewer` read of that
phase's diff (given the code and this page, not our conclusions); every finding fixed or
recorded in §17 before the next phase starts. Lockstep rules apply in the phase that adds the
item: suites in `CI_TESTS` + the `CONTRIBUTING.md` count, Appendix A rows, `err.*` keys in both
catalogs, `db.SCHEMA` tables, INV-15 in `INVARIANTS.md` with its anchors.

1. **Transport and the restore hold gate.** `paho-mqtt==2.2.0` via `relock-reqs.py` (+ `pip-audit`);
   `gateway/app/mqttlink.py`: supervisor, explicit connect worker, `_PinnedClient` (§10.2), TLS
   (§10.3), address policy (§10.4), CONNACK / PUBACK handling and the reserved slot (§8.3),
   collision latch (§8.2), clean stop; `mqtt_broker` table; the receipt in `backup.py` (protected
   set id, legacy apply-id sidecar, the durable copy order, exclusions), the binding, the FULL
   writer, the hold derivation incl. malformed identity, `_may_connect()` on every path; routes
   `GET/POST /api/settings/mqtt`, `test`, `reconnect`, `hold` (API only, UI in phase 4);
   `alerts.mqtt`; INV-15. The only things published are status and `events/test`.
   *Tests:* `tests/mqtt_link_test.py` (paho contract, transport, scripted peer), the hold part of
   `tests/mqtt_events_test.py`, receipt cases in the backup suites, wrong-key boot, the lockstep
   suites. *Gates:* `ci-local.sh unit sig lint build smoke backup`. *Review:* transport and hold
   (security).
2. **Snapshot publisher.** `observe` / `pass_done` in the four producers, authority cache with
   generations and `unlisted` (§7.2), coverage (§7.3), the sweep and bounds (§4.4), coalescing and
   heartbeat, lineage (§4.2), route revisions and the handoff with the retired snapshot (§11.3);
   `docs/design/evershell-mqtt-v1.schema.json`, golden fixtures and the closed reducer fixture list
   (Klopot §3.3, §9), with a test-only reference reducer in `tests/` that produces and checks their
   expected actions (not shipped; Klopot is checked against the fixtures, not this code).
   *Tests:* coverage, snapshot, lineage, route and handoff parts of `tests/mqtt_events_test.py`;
   fixtures byte-exact and schema-valid. *Gates:* `unit build smoke backup features`. *Review:*
   coverage, the reducer fixtures against Klopot §5, handoff and restore (security). **The
   fixtures freeze here**; Klopot's work can start.
3. **Events.** Typed producer arguments at each call site, dispatch in `email_alerts._fire`
   (§6.2), the queue with rate limits, expiry, route binding and loss accounting (§9),
   `events_lost`, the privacy gates before rendering (§5.3). *Tests:* queue and ack parts of
   `tests/mqtt_events_test.py`, the call-site walk (zero `unmapped`), sentinels (§13). *Gates:*
   `unit build smoke e2e`. *Review:* privacy and sentinels (security).
4. **Settings UI and the bundled broker.** The card in `AlertDeliveryTab.tsx`, `lib/mqttEvents.ts`
   + vitest, `settingsIndex` entry, `settings.mqtt.*` keys; compose service and profile
   (§14.1), `deploy/mosquitto/` (config, README), `app.admin mqtt-provision` (three bound accounts,
   `--mqtt-reprovision` with `--mqtt-revoke-id`, `--renew-cert`, `--rotate`), `install.sh` /
   `deploy.sh` / `upgrade.sh`, the compose test, the `mqtt` gate step and its CI job; docs
   (`ALERTS.md`, `CONFIGURATION.md`, `INSTALL.md`, `RUNBOOK.md`), CHANGELOG. *Tests:* vitest, the
   compose test, `ci-local.sh mqtt` (§15.2). *Gates:* the full gate `ci-local.sh all` plus `mqtt`.
   *Review:* the final independent security review of the whole branch, then the manual checks
   of §15.2.

**Klopot's repository** owns the `mqtt_snapshot` input itself: configuration and validation
(Klopot §2), the two sessions with manual, generation-bound ACKs (§4), the reducer state machine,
application, suppression and atomicity (§5), staleness and its timers (§6), event dedupe (§7),
limits, the input status page with Adopt / Keep current, the lifecycle (§8), the optional
`evershell` template pack, and its tests (§9: schema, replay of EverShell's fixtures, live
Mosquitto). EverShell's repository provides the contract only: this page, KLOPOT-MQTT-INPUT.md,
the JSON Schema and the fixtures. The end-to-end check (Klopot against a staging EverShell) is part
of EverShell's manual release acceptance.
