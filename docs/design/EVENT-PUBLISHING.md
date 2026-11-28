# Event publishing over MQTT (design, 3.9)

**Status:** design only, nothing implemented. Branch `feat/mqtt-events`. **Revision 3
(2026-11-28): the snapshot model with incarnation lineage and broker-carried freshness.**
Revision 2 (`c829f0d`…`a5ac92f`) introduced the snapshot after the first independent review;
revision 3 applies the re-review (`.audit/2026-11-28-mqtt-design-codex.md`, "Re-review a5ac92f";
how each finding is handled: §17). Revision 1 (per-condition retained topics + reconcile-on-connect)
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
| Version | `rev = {inc, seq}` (random incarnation, in-memory sequence) + `supersedes` = the incarnations this database ran before. A consumer changes authority **only** to a snapshot that supersedes its current authority; anything else is a conflict an operator resolves. Never wall clock (§4.2). |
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
  in this message; **`complete: true`** only when `state` is `observed`, `included = bad + unknown`
  and §7.3 holds (an `unknown` or `off` family is never complete).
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
- **`supersedes`**: the **lineage**, `app_settings.mqtt_lineage`: the incarnations this database
  ran before the current one, newest first, at most 8. At startup, after the hold gate passes and
  before the first connect, the new `inc` is prepended and committed through the dedicated
  FULL-synchronous writer (§12.1); a failed commit means **no connection** in this process
  (`alerts.mqtt` critical). Keeping 8 instead of 1 covers processes that crashed before any of
  their snapshots reached the broker.
- **Restore "replaces"** (§12.2): the Owner enters the original's **current** incarnation (shown
  in the original's Settings card and in Klopot's input status); it is prepended to the restored
  lineage. Without it, the restored database's lineage is older than what consumers believe.

The consumer rule (Klopot §5.2 is the exact reducer): a consumer has one **authority** incarnation.
A fresh snapshot whose `supersedes` contains the authority replaces it (a restart or a confirmed
takeover), and the replaced incarnation is **fenced** forever: its late, retained or queued
packets are ignored. A fresh snapshot from any other unfenced incarnation is a **conflict**: no
incarnation may close or unsuppress anything until an operator adopts one in Klopot. The protocol
cannot tell a late old writer from a legitimate replacement that does not name its predecessor, so
it does not guess. EverShell needs no wall clock and no broker read for any of this.

### 4.3 Freshness and cadence

- **Lease:** `lease_s = 180` (three heartbeats), carried by the broker as Message Expiry. A
  consumer's deadline is **receipt time on its own monotonic clock + min(remaining expiry,
  `lease_s`)**, never the producer's wall clock alone. `valid_until = now + lease_s` (epoch s) is a
  cross-check: a value more than `lease_s` + the consumer's skew tolerance ahead, or already
  behind by more than the tolerance, makes the snapshot **stale on arrival** (it raises stale and
  nothing else). A QoS 1 duplicate (same `rev`) neither extends the deadline nor counts for anything.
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

| Snapshot (fresh, from the authority, no conflict, not `retired`) | Key present | Key in `unknown` | Key absent |
|---|---|---|---|
| family `observed`, `complete` | bad | keep as is | **recovered** |
| family `observed`, not `complete` | bad | keep as is | keep as is |
| family `unknown` or `off` | bad | keep as is | keep as is |

In a conflict: open-only (Klopot §5.3). Stale on arrival, duplicate, fenced or `retired`: nothing
but the stale condition. `off` deliberately closes nothing: switching a family off is an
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

- **Never:** `session_idle`, `system`, anything about MQTT itself.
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
so it is atomic with respect to producers): for each family, load its authority (§6.1: hosts,
syshealth catalogue, backup settings, certmon's names, the switches; cached, refreshed every
10 minutes and on every change event of that source), then for **every subject** of the authority:

- an observation fresher than the family's window (§6.1) → `bad` into `conditions`, `good` → absent;
- otherwise (none, too old, `unknown`) → into `unknown`.

Observations whose subject is no longer in the authority are dropped. A subject observed as bad
and later unknown keeps its `since` for when it comes back bad. Time-based conditions use
`time.monotonic()`; nothing observed before this process is used except the producers' own
result records named in §6.1.

### 7.3 When a family is `complete`

`observed` and `complete: true` need **all** of:

1. the producer has finished at least one full pass in this process (`pass_done`; for `backup`,
   both result records have been read), and the last one within 3× its interval;
2. the authority loaded without error;
3. no **overflow** and no **lost observation** since the last complete rescan: the observation map
   is capped at **10 000 subjects per family**; an `observe` that cannot be stored (cap, bad
   subject grammar, internal error) sets `overflow_at`. `overflow_at` is cleared only when the map
   is under the cap and **every** authority subject has an observation newer than `overflow_at`
   (a complete rescan), never because one slot freed up;
4. no condition of the family failed encoding (scrub hit, size) in this build;
5. nothing of the family was dropped by §4.4.

Otherwise the family is `unknown` (1–2) or `observed, complete: false` (3–5). Every one of these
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
- **Contract test** (`tests/mqtt_link_test.py`), against the installed wheel: the version string;
  `_create_socket_connection` exists and is the only dial; the VERSION2 reason-bearing callbacks;
  the external-loop API (`loop_read` / `loop_write` / `loop_misc`, socket callbacks); whether
  inbound Maximum Packet Size is enforced (decides §10.2's guard).

### 10.2 On the event loop (`gateway/app/mqttlink.py`)

- **One supervisor task** owns the link and its state machine (connect, publish, retire, stop);
  saves and routes send it messages; every step and callback carries the route revision and
  generation, and does nothing when either is no longer current. Callbacks only enqueue to the
  supervisor and take no lock; no lock is ever held across an await on the broker.
- **One connect worker** (a single thread) runs each attempt's blocking part: `getaddrinfo`, the
  address policy (§10.4) on every candidate (or the whole answer is refused), TCP connect to the
  validated numeric sockaddr, TLS handshake, each with a socket timeout drawn from the attempt's
  **15 s deadline** (DNS cannot be interrupted, so the loop also waits at most the deadline). The
  loop then has the remainder of the 15 s for CONNACK, else it closes the socket.
- **Stuck attempts are contained:** if the worker has not returned at the deadline, the attempt
  is marked abandoned and **no new attempt starts** until the worker returns (`connect_stuck`
  warning after 60 s). Handing the socket to the loop and marking an attempt abandoned happen under
  one small lock; a worker that finishes an abandoned attempt closes its own socket and never
  hands it over. At process exit a stuck worker (a daemon thread) is abandoned and touches nothing.
- **Pinned dial:** `class _PinnedClient(paho.Client)` overrides `_create_socket_connection` to
  return the worker's already connected socket for the validated numeric sockaddr (family,
  literal, port; flowinfo and scope 0). `self._host` stays the configured name for SNI and
  hostname verification; `_get_proxy` is never called. Once handed over, the loop thread owns the
  socket and the worker never touches it again; paho's external-loop API (`add_reader` →
  `loop_read`, `add_writer` → `loop_write`, a 1 s timer → `loop_misc`) drives it. No producer
  awaits the broker.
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
- `mqtt_broker` (one row, `CHECK (id = 1)`, with `rev`, `updated_at`, `collision_rev`) and
  `mqtt_handoff` (§11.3) are new tables in `db.SCHEMA`.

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
- **Move** (destination changed) or **disable**: a persisted handoff. The save commits, in one
  transaction, the new route and an `mqtt_handoff` row (`old destination`, the old credentials
  encrypted, `state = pending`). The supervisor then, holding no lock across the broker waits:
  1. connects to the old route (through the hold gate, §12.1) if not connected, publishes the
     **retired snapshot** (§4.1, next `seq`) and status `offline, reason retired`, waits ≤ 5 s for
     both PUBACKs, DISCONNECT `0x00`; records `state = done` or `failed` with the code;
  2. drops the event queue (`route_changed`) and bumps the generation;
  3. connects to the new route (if enabled).

  A crash at any point leaves `pending`, and the next boot runs step 1 again before step 3, so the
  retired route is never resurrected and the warning is never lost.
- `failed` (old broker unreachable, refused): Settings shows "the old destination was not retired"
  with the clean-up (`mosquitto_pub … -r -n -t <old p>/<old id>/status`; the old snapshot expires
  on its own within the lease), even when publishing is now disabled, and `alerts.mqtt` warns until
  an administrator dismisses it (the row is kept, `state = dismissed`). Until the lease runs out,
  consumers of the old destination see that snapshot; then **stale, not recovered**.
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
`mqttStale`, `mqttHeld`, `mqttBusy`, `mqttOwnerOnly`.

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
    `_finish_restore`, on the normal and the committed-resume branch; `apply` = the flag's set id.
  - legacy: in `apply_pending_restore`, under its existing process lock (it does not take
    `_restore_lock`; lock order unchanged). **Apply id:** 3.9 stages write `apply-id` (128-bit
    hex) next to the staged files; a stage without one (staged by an older version) gets it
    written, fsynced, as the apply's first step, before anything is copied, so every retry of the
    same stage sees the same id and older stages stay supported. **Durable order:** every copied
    file (the DB, the key / sidecar files) gains a file fsync before `os.replace` and
    `_fsync_dir` after it (`_atomic_copy` is rename-only today), then the receipt, then staging
    and flag go.
  - **Identity per apply:** an existing receipt is kept only when its `apply` equals the apply
    being resumed (the directory is re-fsynced); any other apply writes a new receipt with a new
    `id`, so a decision made for an earlier restore cannot authorize this one.
  - A failed write raises: the boot stops as `operation-incomplete` and resumes.
  - Excluded by name (the receipt, `apply-id` and their `*.tmp*` names) from
    `keys.is_reserved_name`, `find_reserved`, `volume_kind()` format detection, the migration
    inventory, snapshots and archives.
- **Binding** `mqtt_binding = {id, installation, origin}`: the installation id of the keyring that
  `bootkeys` re-opens with the existing master key before any DB access (or `legacy`), and the
  canonical origin of `PUBLIC_URL`; written when the id is made and when a hold is resolved. A boot
  where either differs holds. `bootkeys.STATE["restore_applied"]` holds the current boot too.
- **INV-14 is untouched:** bootkeys validates the master key and re-opens the ring before any
  apply, receipt or DB operation; a wrong or missing key stops the boot there; a test boots with
  the wrong master key and asserts the data directory is byte-identical and no receipt was read or
  written.
- **Bounded read:** `O_NOFOLLOW`, regular file, ≤ 1 KiB, JSON with the fields above. An unreadable,
  oversized or malformed receipt **is** a receipt; its `hold_rev` is a fresh random token per boot,
  so no earlier decision can match it.
- **The writer.** `db.transaction()` is not for gateway code (gateway coroutines share one
  connection), so `mqttevents` opens **one dedicated SQLite connection** at startup
  (`synchronous=FULL`, `busy_timeout`, `BEGIN IMMEDIATE`; SQLite's file lock serializes it against
  the shared connection's writes). It is used only for the lineage commit (§4.2) and the hold
  decision, from one coroutine at a time (an asyncio lock), via the same executor pattern as
  `db.py`. Any failure on it fails closed: no connection (lineage) or the decision answers 500 and
  the hold stays.

**The receipt is the hold.** Every boot re-derives the hold from it. The decision commits through
the writer (binding, `mqtt_resolved_receipt = id`, the lineage change, and for a copy the new id
with `enabled = 0`), then re-reads the receipt and unlinks it **only if its `id` still equals the
resolved one**, and fsyncs the directory. If the unlink fails or power loss undoes it, the next
boot finds a receipt whose `id` equals `mqtt_resolved_receipt` and only completes the unlink; any
other receipt holds. A binding mismatch is likewise re-derived until the decision rewrites the
binding. `hold_rev` = the receipt id, the per-boot token, or a digest of the mismatching binding.

**Every connect path is behind the gate:** `mqttlink` has one `_may_connect()` consulted before
**any** socket is opened: the supervisor, the test route, the retirement step and the reconnect
route; env-activated configuration and a restored pre-3.9 backup pass through the same gate (the
receipt is written by the 3.9 restore code whether or not MQTT was configured). It ships in the
same phase as the first connection (§15.3). Tests have no bypass.

### 12.2 The hold and the decision

While held, EverShell **does not connect to the broker at all** (no status, Will, snapshot, test,
retirement or event; events are counted as `held`). Producers keep observing. Saves and tests
answer 409 `settings.mqttHeld`; `alerts.mqtt` is critical on the other channels. The banner
offers, with Owner level + re-auth + `hold_rev`, audited and with `notify_security_change`:

- **"This instance replaces the original"** (`original_stopped: true`): the Owner confirms the
  source instance has stopped for good, and enters the original's current incarnation
  (`original_inc`, 16 hex, from its Settings card or Klopot's input status; `settings.mqttIncInvalid`
  otherwise). It is prepended to the lineage, so consumers adopt the new incarnation at its first
  snapshot and fence the original. Left empty, the banner warns that consumers will show a
  conflict until their operator adopts the new incarnation by hand. Binding rewritten; publishing
  resumes as configured.
- **"This is a separate copy"**: a new `<id>`, an empty lineage, **publishing off** until an Owner
  enables it (§11.4), the old id's topics left untouched (they belong to the original). The banner
  shows the new ACL lines (and, for the bundled broker, the re-provisioning command, §14.3).

The UI suggests `copy` when the origin changed and `replaces` otherwise; it never decides.
**Out of scope:** an identical raw copy of a live volume cannot be told apart locally; the
broker (§8.2) or consumers (§4.2) detect it when they observe both writers.

### 12.3 Candidate INV-15 (to `INVARIANTS.md` with anchors in the implementation PR)

> **INV-15: the published snapshot is current truth from this instance only (3.9).**
> - A restored or moved instance (restore receipt, another installation id or origin) does not
>   connect to the broker until an Owner, after re-auth, confirms it replaces the original or
>   declares it a copy (new deployment id, publishing off). Every boot re-derives the hold.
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
  because the file ACL cannot bind a client id to an account. Clients: `evershell` with
  **`clientid` = `evershell-<id>`** and a role allowing only `publishClientSend` on
  `evershell/<id>/#`; `consumer` with a role allowing only `subscribePattern` / `publishClientReceive`
  on `evershell/<id>/#` (consumer client ids are not bound: collision protection is claimed for
  the publisher only, §8.2). Nobody gets `$SYS/#` or `$CONTROL/#`. One EverShell per bundled
  broker (§16.1-6).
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
  (2 years), both passwords, `dynamic-security.json`, and the managed source
  `secrets/mqtt-client/{url,username,password,ca.pem,id}`. **Never `WEBTERM_MQTT_ENABLED`**: an
  Owner enables publishing in Settings (§16.1-8). Re-running with `--mqtt-reprovision --mqtt-id
  <id>` (the id shown after a "copy" decision) rewrites the id-bound files only.
- **Manual in 3.9.0** (automation is later, §2), in `deploy/mosquitto/README.md`: certificate
  renewal (re-run `mqtt-provision --renew-cert`, restart `mosquitto`) and credential rotation
  (`--rotate`, restart `mosquitto`; the app re-reads the managed files at the next connect).
- `upgrade.sh` passes profiles through (`--profile '*'` in the plan guard), creates the empty
  client directory when missing, never makes secrets, and refuses with the command to run when
  `mqtt` is on but `secrets/mosquitto/` is missing.
- **Klopot joining:** on the same host, Klopot's compose declares `networks: {mqtt: {external:
  true, name: <project>_mqtt}}` and uses `mqtts://mosquitto:8883` with the generated CA; from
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
- **Also:** sentinels (§13); the lockstep suites (`route_auth`, `i18n_catalog`, `rbac_matrix`,
  `audit_reads`, `import_layers`, `migration_failfast`, `invariants`); vitest for
  `lib/mqttEvents.ts`.

### 15.2 Release acceptance (gate step `mqtt`, before the tag)

`scripts/ci-local.sh mqtt` (plus a CI job) runs the **pinned paho wheel** against the **pinned
Mosquitto image** with the shipped config and Dynamic Security file, on a private docker network
(no port, no labels): TLS refusals; `consumer` cannot publish and EverShell's denied publish
returns `0x87`; a wrong client id refused at CONNECT; `0x04` / Will on `docker kill` and on a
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
restore onto a second instance, both decisions.

### 15.3 Phasing for 3.9.0

PRs on `feat/mqtt-events`; nothing ships before all five and the independent security review.

1. **Link, settings and the hold gate:** dependency + contract test, `mqttlink.py`,
   `mqtt_broker`, routes, card with Test publish, `alerts.mqtt`, route revisions and the handoff,
   i18n, settingsIndex, Appendix A rows, **and the receipt, binding, writer and decision route**,
   so the first connection of any kind (status, test) is already behind `_may_connect()`; INV-15.
2. **Snapshot:** `observe` in the four producers, coverage and the authority sweep, lineage,
   truncation, retirement, JSON Schema, golden and reducer fixtures.
3. **Events:** typed producer arguments, dispatch from `_fire`, queue, rate limits, gates,
   sentinel tests.
4. **Bundled broker:** compose, `deploy/mosquitto/`, `app.admin mqtt-provision`, install / deploy /
   upgrade, the `mqtt` gate step.
5. **Docs** (`ALERTS.md`, `CONFIGURATION.md`, `INSTALL.md`, `RUNBOOK.md`), CHANGELOG, the Klopot
   handoff (fixtures + this spec).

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
