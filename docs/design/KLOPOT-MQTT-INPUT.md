# Klopot: a native `mqtt_snapshot` input (spec for the Klopot side)

**Status:** specification for a change in [Klopot](https://github.com/sm26449/klopot), written
alongside EverShell 3.9's [event publishing](EVENT-PUBLISHING.md). **Revision 2 (2026-11-28):**
the snapshot model; it replaces revision 1's `state_topics` mode of the variables-based MQTT
input. Self-contained: a Klopot contributor needs only this page and EverShell's fixtures
(`tests/fixtures/mqtt-v1/` in the EverShell repository).

EverShell publishes, per deployment `<src>` under a prefix:

- `<prefix>/<src>/snapshot`, retained: the **complete list of conditions bad right now**, with a
  causal version, a freshness lease and per-family coverage;
- `<prefix>/<src>/events/<kind>`, not retained, QoS 1: one-shot events with a stable `eid`;
- `<prefix>/<src>/status`, retained, with a Last Will: informational.

Klopot turns that into **episodes** (one per condition key; opened by presence, closed by absence
from an authoritative snapshot), **one-shot alerts** (events, deduplicated), and one **"EverShell
data stale"** episode per input. Nothing is EverShell-specific except the payload schema: any
publisher that follows §3 works.

## 1. Why a native input

Klopot's MQTT input today feeds **variables** evaluated by rules (`variables.source = 'mqtt'`,
one topic per variable, no TLS documented on inputs, no wildcard, no notion of a complete set, no
inbound id for dedupe). A snapshot is not a variable: it is a whole inventory that must be reduced
against open episodes, like a webhook from Alertmanager. So `mqtt_snapshot` is a **new input kind
next to `alertmanager`**, owning its episodes directly (`source_kind = 'mqtt_snapshot'`), with no
variables or rules. It reuses Klopot's existing episode, template, delivery, escalation and
idempotency machinery.

## 2. Configuration

```yaml
kind: mqtt_snapshot
name: evershell-prod                 # VARCHAR(64), unique; "input id" below = inputs.id
config:
  host: mqtt.example.lan             # DNS name or IP; verified against the certificate
  port: 8883
  tls: {ca_ref: KLOPOT_MQTT_CA_FILE, client_cert_ref: null, client_key_ref: null}
  username: consumer
  password_ref: KLOPOT_MQTT_PASSWORD
  client_id: klopot-evershell-prod   # unique per input; ≤ 64
  prefix: evershell                  # 1–3 segments, [a-z0-9_-]{1,32} each
  src: abcdefghijklmnopqrstuvwxyz    # the EverShell deployment id, 26 × [a-z2-7]
  session_expiry_s: 86400            # persistent session for events
  templates:
    prefix: evershell_
    default: evershell_state         # opening type when nothing more specific exists
    event_default: evershell_event
    stale: evershell_stale           # the single data-stale episode (§6)
  overrides: []                      # severity rules, §4.3
  clock_skew_s: 60
  dedupe_window_s: 172800            # 48 h
  limits: {max_payload: 524288, max_conditions: 2000, max_open: 5000, max_suppressed: 5000,
           max_events_per_s: 50}
```

- **Namespace identity** of the input = (`host`, `port`, `prefix`, `src`). One input reads exactly
  one EverShell deployment; there are no wildcards over `src`.
- `ca_ref`, `client_cert_ref`, `client_key_ref`, `password_ref` name environment variables that
  hold file paths or the secret, as `password_ref` does today. TLS is **always on** and cannot be
  turned off; certificate and hostname verification always apply.
- Validation on save: prefix and `src` against §3.1; `client_id` unique among inputs; limits
  within `[1, 10×default]`.

## 3. Wire contract (schema version 1)

### 3.1 Topics

```
prefix   = seg *2( "/" seg ) ;  seg = 1*32( a-z / 0-9 / "_" / "-" ), never "$…"
src      = 26( a-z / 2-7 )
snapshot = prefix "/" src "/snapshot"
event    = prefix "/" src "/events/" kind      ; kind = 1*32( a-z / 0-9 / "_" )
status   = prefix "/" src "/status"
```

Parse **relative to the configured prefix** (strip `prefix + "/" + src + "/"`, then match the
rest), never by segment position. A message whose topic does not match, or whose payload `src`
differs from the configured one, is ignored and counted (`topic_mismatch`, `src_mismatch`).

### 3.2 JSON Schemas

All payloads: UTF-8 JSON objects; unknown top-level keys are ignored; `v` other than `1` →
ignored and counted (`version`). Schemas (JSON Schema 2020-12; EverShell ships the same as
`docs/design/evershell-mqtt-v1.schema.json`):

```json
{"$defs":{
 "key":{"type":"string","pattern":"^[a-z_]{1,32}/[a-z0-9._-]{1,64}$"},
 "sev":{"enum":["info","warning","critical"]},
 "family":{"type":"object","required":["state","complete","bad","unknown","included"],
   "properties":{"state":{"enum":["observed","unknown","off"]},"complete":{"type":"boolean"},
     "bad":{"type":"integer","minimum":0},"unknown":{"type":"integer","minimum":0},
     "included":{"type":"integer","minimum":0}}},
 "condition":{"type":"object",
   "required":["key","family","subject","kind","severity","since","muted","title","link","fields"],
   "properties":{"key":{"$ref":"#/$defs/key"},"family":{"type":"string","pattern":"^[a-z_]{1,32}$"},
     "subject":{"type":"string","pattern":"^[a-z0-9._-]{1,64}$"},"kind":{"type":"string","maxLength":32},
     "severity":{"$ref":"#/$defs/sev"},"since":{"type":"integer"},"muted":{"type":"boolean"},
     "title":{"type":"string","maxLength":160},"link":{"type":"string","maxLength":512},
     "fields":{"type":"object","maxProperties":16}}},
 "snapshot":{"type":"object",
   "required":["v","src","type","rev","ts","valid_until","lease_s","retired","families",
               "truncated","unknown","conditions"],
   "properties":{"v":{"const":1},"src":{"type":"string","pattern":"^[a-z2-7]{26}$"},
     "type":{"const":"snapshot"},
     "rev":{"type":"object","required":["boot","inc","seq"],
       "properties":{"boot":{"type":"integer","minimum":1},
         "inc":{"type":"string","pattern":"^[0-9a-f]{16}$"},"seq":{"type":"integer","minimum":1}}},
     "ts":{"type":"integer"},"valid_until":{"type":"integer"},
     "lease_s":{"type":"integer","minimum":30,"maximum":3600},"retired":{"type":"boolean"},
     "families":{"type":"object","additionalProperties":{"$ref":"#/$defs/family"}},
     "truncated":{"type":"boolean"},
     "unknown":{"type":"array","maxItems":1000,"items":{"$ref":"#/$defs/key"}},
     "conditions":{"type":"array","maxItems":1000,"items":{"$ref":"#/$defs/condition"}}}},
 "event":{"type":"object",
   "required":["v","src","type","eid","kind","group","severity","ts","title","link","fields"],
   "properties":{"v":{"const":1},"type":{"const":"event"},
     "eid":{"type":"string","pattern":"^[0-9A-HJKMNP-TV-Z]{26}$"},"severity":{"$ref":"#/$defs/sev"},
     "title":{"type":"string","maxLength":160},"fields":{"type":"object","maxProperties":16}}},
 "status":{"type":"object","required":["v","src","type","status"],
   "properties":{"v":{"const":1},"type":{"const":"status"},"status":{"enum":["online","offline"]},
     "reason":{"enum":["lwt","shutdown","retired"]}}}}}
```

Additional semantic checks (failure → the whole message is ignored and counted `invalid`; an
invalid snapshot is **never** treated as empty):

- `condition.key == family + "/" + subject`; keys unique across `conditions` and `unknown`;
  every condition's `family` is a key of `families`;
- `families[f].included` equals the number of entries of `f` in `conditions` + `unknown`;
  `complete == false` for any `f` with `included < bad + unknown`; `truncated` equals "some family
  is not complete";
- `retired == true` implies empty `conditions` and `unknown`.

Field values are untrusted data: stored and rendered as data, escaped for each channel's markup,
never evaluated. `link` is rendered only when it is an `https://` URL; otherwise `""`.

### 3.3 Golden fixtures

EverShell's `tests/fixtures/mqtt-v1/` (byte-exact, the source of truth) contains at least:

| File | What |
|---|---|
| `snapshot-empty.json` | all families `observed`, `complete`, no conditions: closes everything open |
| `snapshot-booting.json` | every family `unknown`: closes nothing |
| `snapshot-bad.json` | one condition per family, one `muted`, one `unknown` key |
| `snapshot-truncated.json` | `health` not complete, `truncated: true` |
| `snapshot-off.json` | `cert` family `off` |
| `snapshot-retired.json` | the final snapshot to an abandoned destination |
| `status-online.json`, `status-shutdown.json`, `status-will.json` | status variants |
| `event-<kind>.json` | one per event kind, incl. `test`, `events_lost` |
| `invalid-*.json` | each semantic check above violated once |
| `reducer-*.json` | sequences `[{at, topic, retained, payload}]` → expected `[{action, key, reason}]` (§9) |

`snapshot-bad.json`, abbreviated to the structure:

```json
{"conditions":[{"family":"health","fields":{"check":"gateway.disk","params":{"pct":96}},
  "key":"health/gateway.disk","kind":"health","link":"https://wt.example.org/#/settings/health",
  "muted":false,"severity":"critical","since":1795860000,"subject":"gateway.disk",
  "title":"Gateway disk is 96% full"}],
 "families":{"backup":{"bad":0,"complete":true,"included":0,"state":"observed","unknown":0},
  "cert":{"bad":0,"complete":true,"included":0,"state":"observed","unknown":0},
  "health":{"bad":1,"complete":true,"included":2,"state":"observed","unknown":1},
  "host_offline":{"bad":0,"complete":true,"included":0,"state":"observed","unknown":0}},
 "lease_s":180,"retired":false,"rev":{"boot":41,"inc":"9f2c4e1a7b3d5e60","seq":1873},
 "src":"abcdefghijklmnopqrstuvwxyz","truncated":false,"ts":1795862461123,"type":"snapshot",
 "unknown":["health/agents.unreachable"],"v":1,"valid_until":1795862641}
```

## 4. Connection

### 4.1 Session and subscriptions

- **MQTT 5 only** (no 3.1.1 mode: 3.1.1 cannot report refused publishes or carry Maximum Packet
  Size, and retain handling differs). TLS ≥ 1.2, verification always on.
- **Clean Start 0, Session Expiry `session_expiry_s`** (default 1 day), so QoS 1 events published
  while Klopot is briefly down are queued by the broker (only after the subscription exists, and
  within the broker's queue limits). CONNECT advertises **Maximum Packet Size =
  `limits.max_payload` + 1 KiB** and **Receive Maximum 32**; the client library must enforce the
  former on receive (or the input wraps the socket and drops the connection).
- **Subscriptions**, on every connect (re-subscribing is idempotent):

  | Filter | QoS | Retain Handling | RAP | No Local |
  |---|---|---|---|---|
  | `<prefix>/<src>/snapshot` | 1 | 0 (send retained on subscribe) | 0 | 1 |
  | `<prefix>/<src>/status` | 1 | 0 | 0 | 1 |
  | `<prefix>/<src>/events/+` | 1 | 2 (never send retained) | 0 | 1 |

  SUBACK: a refused snapshot filter (`≥ 0x80`) → input **error** and the stale episode (§6); a
  refused status filter → warning; events granted QoS 0 or refused → warning "events may be lost".
- **Manual acknowledgement:** PUBACK is sent only after the message has been durably applied
  (§5.5, §7). The client library must support it (paho-mqtt 2.x `manual_ack`); otherwise the
  input refuses to start.
- **Reconnect:** backoff 1 s → 5 min with jitter. Klopot never publishes on this input (the
  `consumer` account is read-only).

### 4.2 What the RETAIN flag means here

Only the snapshot and status are retained. The reducer does **not** depend on the RETAIN bit: a
snapshot is judged by its `rev` and lease alone, whether it arrived on subscribe or live. The bit
only selects the freshness rule of §6.1 (retained-on-subscribe vs live).

## 5. The reducer

### 5.1 State per input (durable, in Klopot's DB)

`last_rev {boot, inc, seq}`, `prev_inc` + `prev_inc_last_seen`, `conflict_since`,
`deadline` (§6.1), `last_snapshot_digest`, the open episodes keyed by condition key, the
**suppressed** set (§5.4), `muted_seen` (keys present but muted, for reopening on unmute), counters.
All writes of one snapshot application happen in **one transaction**, committed before the PUBACK.

### 5.2 Accepting a snapshot (version rule)

For snapshot `S` with `rev = (b, i, n)` against `last_rev = (B, I, N)`:

1. **No `last_rev`** (new input or after a namespace change): accept as **authoritative**.
2. **`i == I`:** `n > N` → accept authoritative; otherwise ignore (`older`, a broker replay or
   rollback).
3. **`i != I`, `b > B`:** a restart → accept authoritative; `prev_inc := I`.
4. **`i != I`, `b ≤ B`:** a restored database or a second writer → **conflict**: apply
   **open-only** (§5.3), set `conflict_since` if unset, raise the stale episode with reason
   `conflict`. If `i == prev_inc` (the two incarnations alternate) stay in conflict. **Adopt** `i`
   (`last_rev := S.rev`, conflict cleared) once no snapshot from `I` has arrived for `2 ×
   lease_s` while `i` has published at least twice.

Then the freshness check (§6.1): a snapshot whose own deadline has already passed is applied
**open-only**. `retired: true` → nothing applied; the stale episode opens with reason `retired`.

### 5.3 Applying it

For each condition `c` of an accepted snapshot (authoritative or open-only):

| `c` | No open episode | Open episode |
|---|---|---|
| `muted: false`, key not suppressed | **open**, notify through the template (§5.6) | update `title`, `link`, `fields`; **escalation** (higher effective severity) → close `superseded` (silent) and open at the new severity (notify); lower → stays at its opening severity, no notification |
| `muted: false`, key suppressed | nothing (counted) | — |
| `muted: true` | nothing; add to `muted_seen` | stays open, flagged muted; no repeat, escalation or reminder notifications while muted |

Keys in `unknown`: an open episode stays as is (flagged "unknown" in the UI); nothing opens.

**Absence** (authoritative snapshots only): for every open episode, and every suppressed key, of
family `f` whose key is in neither `conditions` nor `unknown`:

- close (`recovered`, recovery notice if the episode was announced) / un-suppress **only if**
  `families[f].state == "observed"` **and** `families[f].complete == true` and `f` is present in
  `families`;
- otherwise keep it (`off`, `unknown`, incomplete, or a family this snapshot does not list).

Open-only snapshots (conflict, stale on arrival) apply the open column and never close or
un-suppress. A key that was in `muted_seen` and now appears unmuted opens (and notifies) like any
new bad.

### 5.4 Manual close while still bad

An operator may close an episode whose condition is still in the snapshot. Klopot then adds the
key to **suppressed** and does **not reopen** it while it stays bad: it reopens only after the key
has been absent from an authoritative snapshot under §5.3's absence rule (it went ok) and then
appears again. Suppressed keys are listed in the input status with an "unsuppress" action. A
severity escalation of a suppressed key does not reopen it (the operator chose; the UI shows the
current severity).

### 5.5 Coalescing and replay

Snapshots replace each other: when several are waiting, only the one with the greatest accepted
`rev` is applied (the others are acknowledged as `coalesced`). Identical stable content (digest
over `families`, `conditions`, `unknown`, `retired`) only refreshes the deadline. Application is
idempotent, so a QoS 1 redelivery or a Klopot crash between commit and PUBACK repeats nothing:
an open episode is a repeat, never a second notification.

### 5.6 Templates and severity

- **Effective severity:** the first matching `overrides` rule (`{match: {kind?, family?, key?,
  severity?}, set: {severity: info|warning|critical} | {drop: true}}`; `drop` means "track, never
  notify"), else the payload's `severity`. A Klopot template with a fixed severity is applied after
  that, as for other inputs. **Mute wins over every severity**: a muted condition never notifies.
- **Opening type**, first that exists: `<prefix><kind>_<severity>`, `<prefix><kind>`, `default`.
  **Recovery type:** `<prefix><kind>_ok`, then `<default>_ok`. No template at all → tracked
  without notification, counted `unknown_type`.
- **Context:** `title`, `link`, `severity`, `kind`, `family`, `subject`, `key`, `since`, `muted`,
  `src`, `name` (from the last status), and each `fields.<name>` flattened as `fields_<name>`
  (nested objects as compact JSON); missing → `""`.
- Klopot ships an optional pack `evershell` (`evershell_state`, `evershell_state_ok`,
  `evershell_event`, `evershell_stale`, `evershell_stale_ok`) using only that context.

## 6. Staleness: the single "EverShell data stale" episode

### 6.1 Deadline

- A snapshot received on subscribe (RETAIN set): `deadline = valid_until + clock_skew_s`.
- A live snapshot: `deadline = min(valid_until, received_at + lease_s) + clock_skew_s` (an
  EverShell clock running ahead cannot stretch the lease). If `valid_until` is more than `lease_s
  + clock_skew_s` ahead of the local clock, or already behind it on a live message, the input
  status shows "clock skew" with the measured offset.
- No accepted snapshot within `lease_s + clock_skew_s` of connecting counts as passed.

### 6.2 The episode

One episode per input, key `mqtt_snapshot:<input id>:_stale`, template `templates.stale`
(critical). It opens when any of these holds, with the reason in its context (`stale` | `conflict`
| `retired` | `truncated` | `limits` | `disconnected` | `refused`):

- the deadline passed (`stale`); the input lost its broker connection for longer than `lease_s`
  (`disconnected`), since nothing is being watched; the snapshot filter was refused (`refused`);
- §5.2's `conflict` or `retired`; the last authoritative snapshot had `truncated: true`
  (`truncated`) or exceeded a Klopot limit (§8, `limits`).

**It closes nothing else.** Episodes stay open while stale; the next authoritative, fresh,
complete snapshot closes the stale episode (`recovered`) and then reconciles by §5.3. The status
topic (`online` / `offline` / Will) is shown in the input status and the template context only; it
never opens, closes or freezes anything.

## 7. Events → one-shot alerts

- Topic `<prefix>/<src>/events/<kind>`, QoS 1. Type: `<prefix><kind>_<severity>`, then
  `<prefix><kind>`, then `event_default`; `overrides` apply as in §5.6 (with `drop`).
- **Durable dedupe:** table `mqtt_event_seen(input_id, src, eid, seen_at, UNIQUE(input_id, src,
  eid))`. In **one transaction**: insert; on conflict → recorded as a delivery with
  `suppressed_reason = 'duplicate'`, no notification; otherwise create the alert and its
  deliveries. Commit, **then** PUBACK. A crash before the commit means the broker redelivers; after
  it, the redelivery is a duplicate.
- Rows older than `dedupe_window_s` (48 h, twice EverShell's 24 h maximum expiry) are pruned.
- A retained message on the events filter (should not happen; Retain Handling 2 suppresses it on
  subscribe) is ignored and counted. Events are accepted while the snapshot is stale.
- `events_lost` (EverShell's count of events it could not deliver) maps like any other kind; the
  pack gives it a warning template. Events never open episodes.

## 8. Limits and failure handling

- `max_payload` (512 KiB): larger messages are refused by the advertised Maximum Packet Size;
  any that arrive are dropped, counted, and make the snapshot stream `limits` (stale episode).
- `max_conditions` (2 000) per snapshot: above it the snapshot is applied **open-only** for the
  first `max_conditions` entries and the stale episode opens (`limits`).
- `max_open` (5 000) open episodes per input and `max_suppressed` (5 000): at the cap no new
  episode opens or key is suppressed; counted; stale episode (`limits`). Existing episodes still
  update and close.
- `max_events_per_s` (50): events beyond it wait in the client (unacknowledged, so the broker
  holds them); snapshots and status are never queued behind events.
- Malformed JSON, schema or semantic failures, unknown `v`, mismatches: ignored and counted per
  reason; never an alert from the payload itself, never treated as an empty snapshot.
- **Input status** shows: connected / last error / SUBACK results; last accepted `rev`, its
  deadline and authority (authoritative, open-only, conflict); families with state and
  completeness; open, unknown, muted and suppressed counts; clock skew; counters by reason; the
  last status of `src`.

### 8.1 Input lifecycle

- **Edit of templates or overrides:** applies to openings and notifications from then on; open
  episodes keep their type.
- **Edit of the namespace** (`host`, `port`, `prefix`, `src`): the session is dropped (new client
  id suffix, Clean Start 1 once), `last_rev` and conflict state are cleared, episodes and the
  suppressed set are **kept**; the first authoritative snapshot from the new namespace reconciles
  them by key (§5.3). Dedupe rows stay keyed by `src`.
- **Disable:** disconnects; episodes stay; the stale episode opens (`disconnected`) only if the
  operator opts in ("alert while disabled"), default off.
- **Delete:** every open episode of the input is closed `input_deleted` (administrative, no
  notice), the stale episode too; dedupe rows, reducer state and the suppressed set are deleted;
  the persistent session is cleared (one connect with Clean Start 1, Session Expiry 0).
- Episode key: `source_kind = 'mqtt_snapshot'`, `source_key = mqtt_snapshot:<input id>:<key>`
  (≤ 140 characters); `active_source_key` stays unique while open, as for `am` episodes.
  New close reasons: `input_deleted` (administrative); `superseded` and `recovered` exist.

## 9. Tests (Klopot side)

- **Schema:** every EverShell fixture validates; every `invalid-*.json` is rejected for its
  reason and never closes anything.
- **Reducer fixtures** (`reducer-*.json`, from EverShell, replayed byte for byte with a fake
  clock), at least: open on presence; repeat without re-notify across a Klopot restart; close on
  absence from an observed, complete family; no close for `unknown` keys, `unknown` / `off`
  families, incomplete families, truncated snapshots; older `seq` ignored; broker rollback to an
  older snapshot; restart with a higher `boot`; restore with a lower `boot` (conflict, open-only,
  adoption after two silent leases); two alternating incarnations (conflict stays); muted bad
  (no open), unmute (open), mute while open (no notifications, no close); escalation
  (`superseded`) and de-escalation; manual close while bad (no reopen) then absent then bad
  (reopen); stale on deadline (nothing closes) and recovery from stale; retired; a retained stale
  snapshot on a fresh input (open-only + stale).
- **Live, against Mosquitto 2.0 with TLS and the read-only `consumer` ACL:** Retain Handling per
  filter; SUBACK refusals; Maximum Packet Size; event dedupe across a QoS 1 redelivery and a Klopot
  crash between commit and PUBACK; persistent-session delivery of events published while Klopot
  was disconnected; broker restart without its volume (stale, then repaired by the next
  heartbeat); every limit; TLS refusal on a wrong CA or name; namespace edit and delete.
