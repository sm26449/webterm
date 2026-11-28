# Klopot: a native `mqtt_snapshot` input (spec for the Klopot side)

**Status:** specification for a change in [Klopot](https://github.com/sm26449/klopot), written
alongside EverShell 3.9's [event publishing](EVENT-PUBLISHING.md). **Revision 3 (2026-11-28):**
authority by incarnation lineage, broker-carried freshness, strict coverage validation, separate
sessions; it replaces revision 2's "greater boot wins" and "adopt after two silent leases" rules
(and revision 1's `state_topics` mode). Self-contained: a Klopot contributor needs only this page
and EverShell's fixtures (`tests/fixtures/mqtt-v1/` in the EverShell repository).

EverShell publishes, per deployment `<src>` under a prefix:

- `<prefix>/<src>/snapshot`, retained, Message Expiry = its 180 s lease: the **complete list of
  conditions bad right now**, with an incarnation, a sequence, the incarnations it replaces and
  per-family coverage;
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
variables or rules. It reuses Klopot's existing episode, template, delivery and idempotency
machinery.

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
  client_id: klopot-evershell-prod   # unique per input; ≤ 60; sessions use "-s" and "-e"
  prefix: evershell                  # 1–3 segments, [a-z0-9_-]{1,32} each
  src: abcdefghijklmnopqrstuvwxyz    # the EverShell deployment id, 26 × [a-z2-7]
  session_expiry_s: 86400            # the events session only (§4.1)
  templates:
    prefix: evershell_
    default: evershell_state         # opening type when nothing more specific exists
    event_default: evershell_event
    stale: evershell_stale           # the single data-stale episode (§6)
  clock_skew_s: 60
  startup_grace_s: 3600              # ≥ EverShell's longest first pass (cert scan)
  dedupe_window_s: 172800            # 48 h
  limits: {max_payload: 524288, max_event_payload: 8192, max_conditions: 2000, max_open: 5000,
           max_suppressed: 5000, max_events_per_s: 50, max_dedupe_rows: 200000}
```

- **Namespace identity** of the input = (`host`, `port`, `prefix`, `src`). One input reads exactly
  one EverShell deployment; there are no wildcards over `src`.
- `ca_ref`, `client_cert_ref`, `client_key_ref`, `password_ref` name environment variables that
  hold file paths or the secret, as `password_ref` does today. TLS is **always on** and cannot be
  turned off; certificate and hostname verification always apply.
- Validation on save: prefix and `src` against §3.1; `client_id` unique among inputs; limits
  within `[1, 10×default]`.
- **Severity / drop override rules are deferred** (a later Klopot change); 3.9 uses the payload's
  severity and the templates (§5.6).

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

### 3.2 JSON Schemas and semantic checks

All payloads: UTF-8 JSON objects, nesting depth ≤ 4; `v` other than `1` → ignored and counted
(`version`); unknown top-level keys are ignored. **Schema selector:** the topic decides the
schema (`snapshot`, `events/<kind>` → `event`, `status`) and the payload's `type` must equal it,
else `invalid`. Schemas (JSON Schema 2020-12; EverShell ships the same as
`docs/design/evershell-mqtt-v1.schema.json`):

```json
{"$defs":{
 "inc":{"type":"string","pattern":"^[0-9a-f]{16}$"},
 "key":{"type":"string","pattern":"^[a-z_]{1,32}/[a-z0-9._-]{1,64}$"},
 "sev":{"enum":["info","warning","critical"]},
 "count":{"type":"integer","minimum":0,"maximum":1000000},
 "epoch_s":{"type":"integer","minimum":0,"maximum":4102444800},
 "family":{"type":"object","additionalProperties":false,
   "required":["state","complete","bad","unknown","included"],
   "properties":{"state":{"enum":["observed","unknown","off"]},"complete":{"type":"boolean"},
     "bad":{"$ref":"#/$defs/count"},"unknown":{"$ref":"#/$defs/count"},
     "included":{"$ref":"#/$defs/count"}}},
 "fields":{"type":"object","maxProperties":16,"additionalProperties":{"anyOf":[
   {"type":"string","maxLength":256},{"type":"integer"},{"type":"boolean"},
   {"type":"object","maxProperties":8,"additionalProperties":{"anyOf":[
     {"type":"string","maxLength":64},{"type":"integer"}]}}]}},
 "condition":{"type":"object",
   "required":["key","family","subject","kind","severity","since","muted","title","link","fields"],
   "properties":{"key":{"$ref":"#/$defs/key"},"family":{"type":"string","pattern":"^[a-z_]{1,32}$"},
     "subject":{"type":"string","pattern":"^[a-z0-9._-]{1,64}$"},"kind":{"type":"string","maxLength":32},
     "severity":{"$ref":"#/$defs/sev"},"since":{"$ref":"#/$defs/epoch_s"},"muted":{"type":"boolean"},
     "title":{"type":"string","maxLength":160},"link":{"type":"string","maxLength":512},
     "fields":{"$ref":"#/$defs/fields"}}},
 "snapshot":{"type":"object",
   "required":["v","src","type","rev","supersedes","ts","valid_until","lease_s","retired",
               "families","truncated","unknown","conditions"],
   "properties":{"v":{"const":1},"src":{"type":"string","pattern":"^[a-z2-7]{26}$"},
     "type":{"const":"snapshot"},
     "rev":{"type":"object","additionalProperties":false,"required":["inc","seq"],
       "properties":{"inc":{"$ref":"#/$defs/inc"},
         "seq":{"type":"integer","minimum":1,"maximum":9007199254740991}}},
     "supersedes":{"type":"array","maxItems":8,"uniqueItems":true,"items":{"$ref":"#/$defs/inc"}},
     "ts":{"type":"integer"},"valid_until":{"$ref":"#/$defs/epoch_s"},
     "lease_s":{"type":"integer","minimum":30,"maximum":3600},"retired":{"type":"boolean"},
     "families":{"type":"object","additionalProperties":false,
       "required":["backup","cert","health","host_offline"],
       "properties":{"backup":{"$ref":"#/$defs/family"},"cert":{"$ref":"#/$defs/family"},
         "health":{"$ref":"#/$defs/family"},"host_offline":{"$ref":"#/$defs/family"}}},
     "truncated":{"type":"boolean"},
     "unknown":{"type":"array","maxItems":1000,"items":{"$ref":"#/$defs/key"}},
     "conditions":{"type":"array","maxItems":1000,"items":{"$ref":"#/$defs/condition"}}}},
 "event":{"type":"object",
   "required":["v","src","type","eid","kind","group","severity","ts","title","link","fields"],
   "properties":{"v":{"const":1},"type":{"const":"event"},
     "eid":{"type":"string","pattern":"^[0-9A-HJKMNP-TV-Z]{26}$"},
     "kind":{"type":"string","pattern":"^[a-z0-9_]{1,32}$"},"group":{"type":"string","maxLength":16},
     "severity":{"$ref":"#/$defs/sev"},"ts":{"type":"integer"},
     "title":{"type":"string","maxLength":160},"link":{"type":"string","maxLength":512},
     "fields":{"$ref":"#/$defs/fields"}}},
 "status":{"type":"object","required":["v","src","type","status"],
   "properties":{"v":{"const":1},"type":{"const":"status"},"status":{"enum":["online","offline"]},
     "reason":{"enum":["lwt","shutdown","retired"]},"name":{"type":"string","maxLength":64},
     "version":{"type":"string","maxLength":32}}}}}
```

**Semantic checks** (failure → the whole message is ignored and counted `invalid`; an invalid
snapshot is **never** treated as empty and never closes anything):

- **Families:** exactly the four v1 families (the schema enforces it; an empty or partial map is
  invalid). Per family: `included` = its entries in `conditions` + `unknown`; `included ≤ bad +
  unknown`; `complete` ⇒ `state == "observed"` and `included == bad + unknown`; `state ==
  "unknown"` ⇒ not `complete`; `state == "off"` ⇒ `bad == unknown == included == 0` and not
  `complete`.
- **Keys:** `key == family + "/" + subject`; keys unique across `conditions` and `unknown`; every
  key's family is one of the four and its subject matches that family's grammar:
  `host_offline` `^[1-9][0-9]{0,18}$`, `health` `^[a-z0-9._-]{1,40}$`, `backup`
  `^(local|offhost)$`, `cert` `^[0-9a-f]{32}$`; `kind` matches the family (`host_offline` →
  `host_offline`; `health` → `health` | `gateway_disk` | `alert_delivery`; `backup` →
  `backup_failed`; `cert` → `tls_cert`).
- `truncated` ⇒ some family is not complete; `rev.inc` not in `supersedes`.
- `retired == true` ⇒ empty `conditions` and `unknown`, every family `unknown`.
- **Events:** `kind` equals the topic's kind; `ts` within [now − 25 h, now + `clock_skew_s`];
  payload ≤ `max_event_payload`.

Field values are untrusted data: stored and rendered as data, escaped for each channel's markup,
never evaluated. `link` is rendered only when it is an `https://` URL; otherwise `""`.

### 3.3 Golden fixtures

EverShell's `tests/fixtures/mqtt-v1/` (byte-exact, the source of truth) contains at least:

| File | What |
|---|---|
| `snapshot-empty.json` | all families `observed`, `complete`, no conditions: closes everything open |
| `snapshot-booting.json` | every family `unknown`: closes nothing |
| `snapshot-bad.json` | one condition per family, one `muted`, one `unknown` key |
| `snapshot-incomplete.json` | `health` observed but not complete (overflow), `truncated: false` |
| `snapshot-truncated.json` | `health` not complete, `truncated: true` |
| `snapshot-off.json` | `cert` family `off` |
| `snapshot-retired.json` | the final snapshot to an abandoned destination |
| `status-online.json`, `status-shutdown.json`, `status-will.json` | status variants |
| `event-<kind>.json` | one per event kind, incl. `test`, `events_lost` |
| `invalid-*.json` | each semantic check above violated once (incl. empty families, included > total, `off` with counts, wrong subject grammar, kind vs family) |
| `reducer-*.json` | sequences `[{at_mono, topic, retained, expiry, dup, payload}]` (+ operator actions) → expected `[{action, key, reason}]` (§9) |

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
 "lease_s":180,"retired":false,"rev":{"inc":"9f2c4e1a7b3d5e60","seq":1873},
 "src":"abcdefghijklmnopqrstuvwxyz","supersedes":["03ab77c2d19e4f05"],"truncated":false,
 "ts":1795862461123,"type":"snapshot","unknown":["health/agents.unreachable"],"v":1,
 "valid_until":1795862641}
```

## 4. Connection

### 4.1 Two sessions

- **MQTT 5 only** (no 3.1.1 mode: 3.1.1 cannot carry Message Expiry, report refused publishes or
  carry Maximum Packet Size, and retain handling differs). TLS ≥ 1.2, verification always on.
- Snapshot and events use **separate connections**, so each has its own Receive Maximum and a
  storm of unacknowledged events can never hold back the next snapshot:

  | Session | Client id | Clean Start / Session Expiry | Receive Maximum | Filter | QoS | Retain Handling | RAP |
  |---|---|---|---|---|---|---|---|
  | state | `<client_id>-s` | 1 / 0 (nothing queued: only retained + live) | 4 | `<prefix>/<src>/snapshot` | **1, required** | 0 | 1 |
  | | | | | `<prefix>/<src>/status` | 1 | 0 | 1 |
  | events | `<client_id>-e` | 0 / `session_expiry_s` | 32 | `<prefix>/<src>/events/+` | 1 | 2 | 1 |

  The state session never receives historical queued snapshots; the broker only delivers the
  retained one (not yet expired) and live ones. The events session queues QoS 1 events while
  Klopot is briefly down (only after the subscription exists, within the broker's limits).
- CONNECT advertises **Maximum Packet Size** = `limits.max_payload` + 1 KiB (state) and
  `max_event_payload` + 1 KiB (events); the client library must enforce it on receive (or the
  input wraps the socket, reading fixed headers only, and drops the connection).
- **SUBACK:** the snapshot filter refused or granted QoS 0 → input **error** and the stale episode
  (`refused`); status refused → warning; events refused or granted QoS 0 → warning "events may be
  lost".
- **Acknowledgements:** manual (paho-mqtt 2.x `manual_ack`; otherwise the input refuses to start),
  sent only after the message's transaction committed (§5.5, §7), and **bound to the connection
  generation**: a completion whose generation is no longer current sends no PUBACK (the broker
  redelivers on the events session; the state session gets the retained snapshot again).
- **Reconnect:** backoff 1 s → 5 min with jitter, per session. Klopot never publishes on this
  input (the `consumer` account is read-only).

### 4.2 Retain and expiry flags

With RAP 1 the RETAIN bit is the publisher's. A snapshot is judged by validation, authority and
freshness (§5.2, §6.1), never by the RETAIN bit. A message on the events filter with RETAIN set
is ignored and counted (`retained_event`).

## 5. The reducer

### 5.1 State per input (durable, in Klopot's DB)

- **authority** `{inc, seq, first_accepted_at}` (wall clock of Klopot, for the startup grace) and,
  in memory only, its **deadline** on Klopot's monotonic clock (§6.1);
- **fenced**: incarnations that were replaced or rejected; never authority again (the last 256;
  an evicted one that shows up again is treated as unknown, i.e. a conflict: fail closed);
- **contenders**: unfenced incarnations seen while not authority, `{inc, max seq, last receipt}`,
  at most 8 (more are counted); **conflict** = contenders is non-empty, with `conflict_since`;
- the open episodes keyed by condition key, the **suppressed** set (§5.4), `muted_seen` (keys
  present but muted, for reopening on unmute), the last content digest, counters.

"Seen" (contenders, counters) is kept apart from "authoritative" (authority + deadline): seeing a
version never grants it anything.

### 5.2 Accepting a snapshot (authority rule)

For a valid snapshot `S` with `rev = (i, n)`, in this order; the first matching step decides:

1. **Fenced:** `i` in fenced → ignore (`fenced`).
2. **Retired:** `S.retired` from the authority or a snapshot that supersedes it → authority.seq :=
   `n`, the stale episode opens (`retired`), nothing else; from anyone else → ignore. (The
   retired snapshot carries no expiry: it authorizes nothing.)
3. **Freshness** (§6.1): stale on arrival → the stale episode opens (`stale`), nothing else; not
   recorded as a contender.
4. **Duplicate or older:** `i` is the authority and `n ≤ authority.seq`, or a contender and `n ≤`
   its seq → ignore (`duplicate`). It never extends a deadline and never counts for adoption;
   only when no deadline exists (after a Klopot restart) it may set one by §6.1.
5. **First authority** (no authority: a new input or after a namespace edit) → `S` becomes the
   authority.
6. **Authority, newer** (`i` is the authority, `n` greater) → seq and deadline updated.
7. **Supersedes the authority** (`authority.inc ∈ S.supersedes`: a restart, or a restore whose
   Owner named the original) → the old authority is **fenced**, `S` becomes the authority.
8. **Supersedes a contender** (`S.supersedes` contains contender `c`) → `c` is fenced and `S`
   takes its place as a contender.
9. **Anything else** → `S` is a new contender; conflict starts (`conflict_since`), the stale
   episode opens (`conflict`).

Then `S` is **applied** (§5.3): **authoritatively** if it came through 5–7 and there is no
conflict; **open-only** if it came through 6–9 during a conflict. Nothing else is applied.

**Resolving a conflict is an operator action** in the input's status page, which lists the
authority and each contender (inc, last seen, seq, family summary, the conditions they disagree
on): **Adopt** one of them (it becomes the authority, every other listed incarnation is fenced,
conflict cleared; its next fresh snapshot with a greater `seq` applies authoritatively), or
**Keep current** (the same, adopting the authority). Audited. There is no timed or automatic
adoption: the wire protocol cannot tell a late old writer from a replacement that does not name
its predecessor.

### 5.3 Applying it

For each condition `c` of an applied snapshot:

| `c` | No open episode | Open episode, authoritative | Open episode, open-only |
|---|---|---|---|
| `muted: false`, key not suppressed | **open**, notify through the template (§5.6) | update `title`, `link`, `fields`; **escalation** (higher severity) → close `superseded` (silent) and open at the new severity (notify); lower → stays at its opening severity, no notification | update `title`, `link`, `fields`; severity unchanged |
| `muted: false`, key suppressed | nothing (counted) | — | — |
| `muted: true` | nothing; add to `muted_seen` | stays open, flagged muted; no repeat, escalation or reminder notifications while muted | same |

Keys in `unknown`: an open episode stays as is (flagged "unknown" in the UI); nothing opens.

**Absence** (authoritative only): for every open episode, and every suppressed key, of family `f`
whose key is in neither `conditions` nor `unknown`: close (`recovered`, recovery notice if the
episode was announced) / un-suppress **only if** `families[f].state == "observed"` **and**
`families[f].complete`; otherwise keep it (`off`, `unknown`, incomplete).

**Open-only** never closes (neither `recovered` nor `superseded`), never un-suppresses and never
changes an episode's severity. A key that was in `muted_seen` and now appears unmuted opens (and
notifies) like any new bad.

### 5.4 Manual close while still bad

An operator may close an episode whose condition is still in the snapshot. Klopot then adds the
key to **suppressed** and does **not reopen** it while it stays bad: it reopens only after the key
has been absent from an authoritative snapshot under §5.3's absence rule (it went ok) and then
appears again. Suppressed keys are listed in the input status with an "unsuppress" action. A
severity escalation of a suppressed key does not reopen it (the operator chose; the UI shows the
current severity). **At `max_suppressed`** a manual close of a still-bad condition is refused
("suppression list full"; the episode stays open), so it cannot close and immediately reopen.

### 5.5 Order and atomicity

- One reducer worker per input processes the state session's messages **one at a time, in arrival
  order**; every valid snapshot goes through §5.2 (no coalescing, so no good transition between
  two bad snapshots is skipped). Snapshots with the same content digest (over `families`,
  `conditions`, `unknown`, `retired`) only update seq and deadline.
- **One transaction** per message holds every change it causes: authority / fenced / contenders,
  episodes, suppression, `muted_seen`, counters and the **notification intents** (outbox rows that
  Klopot's delivery workers send after commit). Commit, **then** the generation-bound PUBACK. A
  crash before the commit repeats the message; after it, a redelivery is a duplicate (§5.2-4) and
  an open episode is never a second notification.
- What EverShell coalesces (< 1 s) is unobservable by design.

### 5.6 Templates and severity

- **Severity:** the payload's `severity`; a Klopot template with a fixed severity is applied after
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

### 6.1 Freshness and the deadline

A non-retired snapshot is **fresh on arrival** only if all hold:

- it carries a Message Expiry Interval (`no_expiry` otherwise) with remaining `e > 0`;
- its `valid_until` is not more than `lease_s + clock_skew_s` ahead of Klopot's wall clock, and
  not more than `clock_skew_s` behind it (`clock_skew` otherwise, with the measured offset).

Then **deadline = receipt time on Klopot's monotonic clock + min(e, `lease_s`)**. The producer's
wall clock never sets the deadline; it can only make a snapshot stale on arrival. A deadline is
only ever set by a fresh step-5/6/7 snapshot, or by a duplicate when none exists (§5.2-4).

### 6.2 The episode

One episode per input, key `mqtt_snapshot:<input id>:_stale`, template `templates.stale`
(critical), **outside `max_open`** (it can always open). It opens when any of these holds, with the
reason in its context:

- `stale`: the authority's deadline passed, or no deadline exists `lease_s + clock_skew_s` after
  the state session connected (a short reconnect keeps the existing deadline); a snapshot stale on
  arrival;
- `disconnected`: the state session has been down longer than `lease_s`; `refused`: §4.1 SUBACK;
- `conflict` (§5.2), `retired`;
- `incomplete`: a family `observed` but not `complete` in the last authoritative snapshot;
- `unknown_family`: a family still `unknown` in a fresh authoritative snapshot more than
  `startup_grace_s` after `authority.first_accepted_at` (reconnects and Klopot restarts do not
  reset it; a new authority does, because EverShell's families restart with it);
- `limits` (§8).

**It closes nothing else.** Episodes stay open while stale; the stale episode closes
(`recovered`) when none of its reasons holds after an authoritative, fresh snapshot, which then
reconciles by §5.3. The status topic (`online` / `offline` / Will) is shown in the input status
and the template context only; it never opens, closes or freezes anything.

## 7. Events → one-shot alerts

- Topic `<prefix>/<src>/events/<kind>`, QoS 1, on the events session. Type:
  `<prefix><kind>_<severity>`, then `<prefix><kind>`, then `event_default`.
- **Bounded admission:** at most `max_events_per_s`; beyond it messages stay unacknowledged (the
  broker holds them within Receive Maximum 32). This throttles only the events session.
- **Durable dedupe:** table `mqtt_event_seen(input_id, src, eid, seen_at, UNIQUE(input_id, src,
  eid))`. In **one transaction**: insert; on conflict → counted `duplicate`, nothing stored, no
  notification; otherwise create the alert and its delivery intents. Commit, **then** the
  generation-bound PUBACK.
- Rows older than `dedupe_window_s` (48 h, twice EverShell's 24 h maximum expiry) are pruned;
  above `max_dedupe_rows` the oldest go early (counted `dedupe_evicted`; a duplicate may then
  notify twice: noise, never a loss).
- Events are accepted while the snapshot is stale or in conflict. `events_lost` (EverShell's count
  of events it could not deliver) maps like any other kind; the pack gives it a warning template.
  Events never open episodes.

## 8. Limits and failure handling

- `max_payload` (512 KiB) / `max_event_payload` (8 KiB): larger messages are refused by the
  advertised Maximum Packet Size (the broker drops them); any that arrive are dropped, counted,
  and a dropped snapshot opens the stale episode (`limits`).
- `max_conditions` (2 000) per snapshot: above it the snapshot is applied **open-only** for the
  first `max_conditions` entries and the stale episode opens (`limits`).
- `max_open` (5 000) open episodes per input and `max_suppressed` (5 000): at the cap no new
  episode opens or key is suppressed; counted; stale episode (`limits`). Existing episodes still
  update and close.
- Malformed JSON, schema or semantic failures, unknown `v`, mismatches: ignored and counted per
  reason; never an alert from the payload itself, never treated as an empty snapshot.
- **Input status** shows: per session connected / last error / SUBACK results; the authority (inc,
  seq, deadline left, since), contenders and fenced count, conflict with Adopt / Keep current;
  families with state and completeness; open, unknown, muted and suppressed counts; clock skew;
  counters by reason; the last status of `src`.

### 8.1 Input lifecycle

- **Edit of templates:** applies to openings and notifications from then on; open episodes keep
  their type.
- **Edit of credentials** (`username`, password, TLS refs): reconnect, nothing reset.
- **Edit of the namespace** (`host`, `port`, `prefix`, `src`): a different deployment, so
  nothing carries over. In one transaction: every open episode of the input is closed
  `namespace_changed` (administrative, no notice), and the suppressed set, `muted_seen`,
  authority, fenced, contenders and dedupe rows are cleared; the stale episode restarts. The
  **old** events session is cleared with its original client id and route (one connect, Clean
  Start 1, Session Expiry 0); if that fails, it expires after `session_expiry_s` (shown). New
  sessions use a new client id suffix. Absence across namespaces is never recovery.
- **Change broker address only:** a separate, explicit action for an alias of the **same**
  broker (new `host` / `port`, same `prefix` and `src`); the operator asserts it, state is kept,
  audited.
- **Disable:** disconnects; episodes stay; the stale episode opens (`disconnected`) only if the
  operator opts in ("alert while disabled"), default off.
- **Delete:** every open episode of the input is closed `input_deleted` (administrative, no
  notice), the stale episode too; dedupe rows, reducer state and the suppressed set are deleted;
  the events session is cleared as on a namespace edit.
- Episode key: `source_kind = 'mqtt_snapshot'`, `source_key = mqtt_snapshot:<input id>:<key>`
  (≤ 140 characters); `active_source_key` stays unique while open, as for `am` episodes.
  New close reasons: `input_deleted`, `namespace_changed` (administrative); `superseded` and
  `recovered` exist.

## 9. Tests (Klopot side)

- **Schema:** every EverShell fixture validates; every `invalid-*.json` is rejected for its
  reason and never closes anything.
- **Reducer fixtures** (`reducer-*.json`, from EverShell, replayed byte for byte with a fake
  monotonic and wall clock), at least:
  - basics: open on presence; repeat without re-notify across a Klopot restart; close on absence
    from an observed, complete family; no close for `unknown` keys, `unknown` / `off` families,
    incomplete or truncated families; muted bad (no open), unmute (open), mute while open; escalation
    (`superseded`) and de-escalation; manual close while bad (no reopen) then absent then bad
    (reopen); manual close at the suppressed cap refused;
  - authority (S-H1): restart superseding the authority; a crash-looped restart superseding through
    an older lineage entry; restore with `original_inc` (adopted, original fenced) and without (conflict);
    incumbent traffic during a conflict (open-only: no close, no unsuppress, no supersede); retained
    and queued packets of a fenced incarnation after adoption (ignored); a second reboot of the
    replacement; a third contender; a contender that supersedes another; operator Adopt and Keep
    current; fenced-set eviction → conflict;
  - freshness (S-H2): producer clock fast and slow beyond skew (stale on arrival, nothing else);
    Klopot clock steps (deadline unaffected); remaining expiry shorter than the lease; missing
    expiry; QoS 1 duplicate (no extension, no adoption); first consumer after a broker rollback
    (expired snapshot not delivered; unexpired older `seq` ignored); Klopot restart (deadline from a
    duplicate, never extended);
  - coverage (S-H3): included > total, empty families, `off` with counts (invalid); an
    incomplete family holding a known bad open; `unknown_family` after the grace, not reset by a
    reconnect;
  - stale on deadline (nothing closes) and recovery from stale; retired; namespace edit (old
    episodes closed `namespace_changed`, nothing closed as recovered).
- **Live, against Mosquitto 2.0 with TLS and the read-only `consumer` account:** both sessions
  and their filters; SUBACK refusals and a QoS 0 grant on the snapshot; Message Expiry on retained
  delivery; Maximum Packet Size; an event storm with the events session's window full while
  snapshots keep arriving; event dedupe across a QoS 1 redelivery and a Klopot crash between
  commit and PUBACK; a PUBACK completion from a previous connection generation (not sent);
  persistent-session delivery of events published while Klopot was disconnected; broker restart
  without its volume (stale, then repaired by the next heartbeat); every limit; TLS refusal on a
  wrong CA or name; namespace edit (old session cleared) and delete.
