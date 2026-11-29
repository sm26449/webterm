# Klopot: a native `mqtt_snapshot` input (spec for the Klopot side)

**Status:** specification for a change in [Klopot](https://github.com/sm26449/klopot), written
alongside EverShell 3.9's [event publishing](EVENT-PUBLISHING.md). **Revision 4 (2026-11-28):**
an explicit authority state machine (quarantine before any authority change, sticky conflict and
overflow, ordered retirement), freshness checked at commit, no digest shortcut. Revision 3 brought
authority by incarnation lineage, broker-carried freshness, strict coverage validation and separate
sessions; it replaced revision 2's "greater boot wins" and "adopt after two silent leases" rules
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
  username: consumer-s                # the state session's account
  password_ref: KLOPOT_MQTT_PASSWORD
  events_username: consumer-e         # optional; default = username (a broker that binds client
  events_password_ref: KLOPOT_MQTT_EVENTS_PASSWORD  # ids to accounts needs one account per session)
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
  transport_margin_s: 5              # subtracted from every deadline (delivery + commit latency)
  quarantine_s: 180                  # before any authority change (§5.2); ≥ 3 × EverShell's 60 s heartbeat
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
  within `[1, 10×default]`; `quarantine_s` within `[150, 3600]`; `transport_margin_s` within
  `[1, 30]`.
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

All payloads: UTF-8 JSON objects, nesting depth ≤ 4 (the top-level object is level 0, every object
or array inside it one more: a health condition's `fields.params` is level 4); `v` other than `1` → ignored and counted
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
  invalid). Per family `f`, with `nc(f)` = its entries in `conditions` and `nu(f)` = its entries in
  `unknown`, **checked separately** (review T-M2; a combined sum would accept swapped counts):
  `nc(f) ≤ bad`, `nu(f) ≤ unknown`, `included == nc(f) + nu(f)`; `complete` ⇒ `state ==
  "observed"`, `nc(f) == bad` **and** `nu(f) == unknown`; `state == "unknown"` ⇒ not `complete`;
  `state == "off"` ⇒ `bad == unknown == included == 0` and not `complete`.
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
| `invalid-*.json` | each semantic check above violated once (incl. empty families, included > total, bad and unknown counts swapped with a correct sum, `off` with counts, wrong subject grammar, kind vs family, `rev.inc` in `supersedes`, `retired` with conditions) |
| `reducer-*.json` | sequences `[{at_mono, at_wall, topic, retained, expiry, dup, payload}]` plus operator actions (`{op, inc, reducer_rev}`), timer ticks and a commit delay (`commit_at_mono`) → expected `[{action, key, reason}]` and the reducer state after each step (mode, authority, candidate, contenders, overflow, watermarks) (§9) |

The `reducer-*.json` set is the closed list of names in §9 (`reducer-sibling-in-quarantine.json`,
`reducer-retired-delayed.json`, …); the EverShell suite asserts exactly those files exist. Every
fixture uses `lease_s: 180`, the v1 field set of each
kind (EVENT-PUBLISHING §6) and the 60 s heartbeat cadence, so templates and fixtures agree.

`snapshot-bad.json`, abbreviated to its first condition (the file has one per family):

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
  redelivers on the events session; the state session gets the retained snapshot again). Every
  transaction is also scoped to the **input generation** (`input_gen`, §5.1): a commit whose
  `input_gen` is no longer current rolls back and sends nothing.
- **Terminal rejects are acknowledged** (review T-M5): a delivery that is ignored for good
  (invalid, out of scope, `version`, mismatch, `retained_event`, fenced, duplicate, oversize)
  commits its counter in its own `input_gen`-scoped transaction and is then PUBACKed like any
  other, so invalid traffic can never exhaust the Receive Maximum. If that commit fails, the
  session disconnects (the broker redelivers) instead of holding the credit.
- **Accounts:** the state session uses `username`, the events session `events_username` (default:
  the same). A broker that binds client ids to accounts (EverShell's bundled broker, EVENT-PUBLISHING
  §14.2) has one account per session, `consumer-s` bound to `<client_id>-s` and `consumer-e` to
  `<client_id>-e`.
- **Reconnect:** backoff 1 s → 5 min with jitter, per session. Klopot never publishes on this
  input (the `consumer` account is read-only).

### 4.2 Retain and expiry flags

With RAP 1 the RETAIN bit is the publisher's. A snapshot is judged by validation, authority and
freshness (§5.2, §6.1), never by the RETAIN bit. A message on the events filter with RETAIN set
is ignored and counted (`retained_event`).

## 5. The reducer

### 5.1 State per input (durable, in Klopot's DB)

- **mode**: `none` (no authority: a new input, after a namespace edit, after a resolution),
  `normal`, `quarantine` or `conflict` (§5.2);
- **authority** `{inc, seq, first_accepted_at, retired}` (`first_accepted_at` is Klopot's wall
  clock, for the startup grace) and, in memory only, its **deadline** on Klopot's monotonic clock
  (§6.1). `seq` is the incarnation's **watermark**: it only ever grows;
- **candidate** (at most one) `{inc, seq, supersedes, retired}`, plus in memory its
  `quarantine_until` on the monotonic clock. After a Klopot restart the quarantine restarts at the
  candidate's first fresh snapshot (conservative);
- **contenders** (at most 8) `{inc, seq, last_receipt, retired}`, and **`overflow`**: a sticky
  flag set when a ninth contender could not be tracked (retired marks never set it); it is cleared
  only by an operator resolution (§5.2), never by time or by a contender going silent;
- **rejected**: the incarnations an operator decided against, **bound to the authority chosen at
  that resolution** (at most 8 + the `overflow` consequence below). They are never evicted while
  that incarnation is the authority or candidate; when the authority changes they move to
  **fenced**, because none of them can name the new authority (an incarnation's lineage is fixed
  when it starts, before its successor exists);
- **fenced**: predecessors replaced by an automatic promotion, the incarnations in the promoted
  snapshot's `supersedes`, and rejected ones after the authority changed; never authority again;
  the last 256. **Fence horizon:** an evicted predecessor that shows up again does not name the
  current authority (the authority descends from it), so it lands in the "anything else" row of
  §5.2 and is a conflict (fail closed, noise at worst);
- **retired marks** (at most 8) `{inc, seq}` for retired snapshots of incarnations that are not
  otherwise tracked (§5.2 step 4). They are informational: a ninth mark evicts the **oldest** one
  (no `overflow`), and a mark is removed when its incarnation becomes the candidate or the
  authority. The stale reason `retired` a mark raised (step 4, `L` contains the authority) lasts
  until the authority changes;
- **`manual_only`**: set when a resolution happened with `overflow`; while set, a successor of
  the authority enters a conflict instead of a quarantine (an untracked writer might be that
  successor's sibling). Cleared when an operator adopts an incarnation other than the one it was
  set under;
- **`reducer_rev`**: grows on every change of mode, authority, candidate, contenders, rejected,
  `overflow` or `manual_only`, and on a namespace edit; it **never resets** (not even when a
  namespace edit clears the rest of the state), so an operator action prepared before can never
  match a later state; operator actions must carry it (§5.2);
- **`input_gen`**: grows on a namespace edit, a delete and a credential edit; every transaction
  (reducer, timer, operator action) carries the one it started under (§5.5);
- the open episodes keyed by condition key, the **suppressed** set (§5.4), `muted_seen` (keys
  present but muted, for reopening on unmute), counters.

"Seen" (contenders, counters) is kept apart from "authoritative" (authority + deadline): seeing a
version never grants it anything.

### 5.2 Accepting a snapshot (authority rule)

**Single-writer assumption (review T-H1).** EverShell supports exactly **one** running writer per
deployment id. Lineage proves descent, not uniqueness: a raw copy of a live volume, or an old
database restored without a hold decision, names the same predecessor as the genuine restart.
Fences are **consumer policy**, not broker-enforced writer exclusivity. The reducer therefore
never moves authority on lineage alone:

- **Quarantine.** Every authority change (a restart, a restore that names the original, the
  first authority of a new input, an operator resolution) first makes the new incarnation the
  **candidate** for `quarantine_s` (180 s). During it, the candidate's and the authority's
  snapshots are applied **open-only**. Any other unfenced incarnation observed during it (a
  sibling naming the same predecessor, or the authority still publishing a greater `seq`, which
  proves it did not stop) is a **conflict**. The candidate becomes the authority at its **first
  fresh snapshot received after `quarantine_until`**, which is then applied authoritatively.
  Because a live EverShell publishes at least every 60 s, any sibling that is running during the
  window is seen at least twice before a close can happen.
- **The remaining race, exactly.** A sibling that starts publishing **after** the promotion is a
  conflict at its first fresh snapshot (it names a fenced predecessor, not the authority: the
  "anything else" row). Closes the authority made between its promotion and that snapshot stand:
  they followed the authority's own complete data. A sibling whose publishes the broker refuses
  never reaches a consumer and cannot mislead it.
- **Once conflicted**, nothing is promoted automatically, whatever it names, until an operator
  resolves; a conflict never ends on its own (EVENT-PUBLISHING §16.4-2).

For a valid snapshot `S` with `rev = (i, n)`, `supersedes = L`, received at monotonic `t`, in this
order; the first matching step decides:

1. **Fenced or rejected:** `i` is fenced or rejected → ignore (`fenced`).
2. **Watermark:** `i` is the authority, the candidate, a contender or a retired mark, and `n ≤` its
   `seq` → ignore (`duplicate`); the only exception is the restart rule of §6.1. This step comes
   before retirement, so a delayed retired packet can never lower a watermark.
3. **Ancestor:** `i` is not the authority and `i ∈ candidate.supersedes` → ignore (`ancestor`) and
   fence `i` (an older process of the candidate's own database). The authority itself is always
   in the candidate's `supersedes` and is handled by the table (it still publishing is a conflict).
4. **Retired** (`S.retired`; ordered by steps 1–3, review T-H2). Never an identity change and never
   a condition effect:
   - `i` is the authority, the candidate or a contender → its `seq := n` (the watermark advances,
     never falls) and its `retired := true`; for the authority, the deadline is cleared and the
     stale episode opens (`retired`); in `quarantine` or `conflict` the mode is unchanged.
   - Any other `i` (a retired descendant whose ordinary snapshots were never seen, e.g. a new
     process that ran a pending handoff at boot) → a retired mark `{i, n}`, counted; no
     authority, candidate or contender change; the stale episode opens (`retired`) only if `L`
     contains the authority. A later ordinary snapshot of `i` must have a greater `seq` (step 2)
     and is then classified by the table below like any new incarnation.
   - **Clearing:** `retired` is cleared only by a fresh, non-retired snapshot of the **same**
     incarnation with a greater `seq` (the route moved back to this namespace; it is applied by the
     table below as usual), or when that incarnation stops being the authority (promotion of a
     successor, operator resolution). It has no expiry and survives Klopot restarts (persisted);
     after a broker rollback, an old retired retained packet fails step 2.
5. **Freshness** (§6.1): stale on arrival → the stale episode opens (`stale`), nothing else; not
   recorded anywhere (no contender, no `last_receipt`).
6. **Classification** of a fresh, non-retired, new-`seq` `S` by the current mode (one atomic
   transition per message; "conflict {X}" = mode `conflict`, `conflict_since` set if not yet,
   X added to contenders (a candidate named in X stops being the candidate), the authority, if
   any, stays the authority but is **frozen** (nothing authoritative from anyone), the stale
   episode opens `conflict`, `reducer_rev` grows):

| `S` is… | `none` | `normal` (authority A) | `quarantine` (A or none, candidate P) | `conflict` |
|---|---|---|---|---|
| A, greater `seq` | — | `seq`, deadline; **authoritative** | A did not stop → conflict {P}; A's `seq`; open-only | `seq`; open-only |
| P, greater `seq` | — | — | `seq`, deadline. If `t ≥ quarantine_until`: **promote** (A and every inc of `P.supersedes` fenced, `first_accepted_at` := now, mode `normal`), **authoritative**; else open-only | (P is a contender) `seq`; open-only |
| new, `L ∋ A` | — | `manual_only` → conflict {S}; else mode `quarantine`, P := S, `quarantine_until := t + quarantine_s`; open-only | `L ∋ P` (descends the candidate: crash loop) → P fenced, P := S, quarantine restarts; else a sibling → conflict {P, S}; open-only | new contender, as in the last row (never promoted) |
| new, `L` names a contender | — | — | — | every contender named in `L` is fenced; S becomes a contender in their place; open-only |
| new, anything else | P := S, mode `quarantine`; open-only | conflict {S}; open-only | conflict {P, S}; open-only | new contender; at 8 → `overflow`, not tracked; open-only (if tracked) |

   In `conflict`, a new `S` naming both the authority and a contender is in the "names a
   contender" row: it replaces those contenders and is never promoted. A descendant seen after
   another descendant was promoted names a fenced predecessor but not the authority: "anything
   else", a conflict.
7. **Commit-time check** (§6.1, review T-H4): as the transaction's last step before COMMIT, if
   Klopot's monotonic now ≥ `S`'s deadline, every effect computed for `S` is discarded and `S` is
   handled as stale on arrival (step 5) instead.

Nothing else is applied: **authoritatively** only in the two cells marked so, **open-only** in the
cells marked so, nothing at all for steps 1–5.

**Resolving a conflict is an operator action** in the input's status page, which lists the
authority, the candidate and each contender (inc, last seen, seq, family summary, the conditions
they disagree on) and `overflow` ("more writers were seen than listed"). The action carries the
`reducer_rev` and the incarnation the page showed; any mismatch is refused ("the state changed,
review again"). **Adopt X** (any listed incarnation) or **Keep current** (X = the authority):
every other listed incarnation becomes **rejected**, bound to X; contenders and `conflict_since`
clear; if `overflow` was set, `manual_only := true` (bound to X) and `overflow` clears; mode
becomes `quarantine` with **X as the candidate (keeping its watermark) and no authority**, so X still has to pass a
quiet quarantine before it closes anything, and a writer that was not listed re-opens the conflict
if it is live. Audited. There is no timed or automatic adoption: the wire protocol cannot tell a
late old writer from a replacement that does not name its predecessor.

### 5.3 Applying it

For each condition `c` of an applied snapshot:

| `c` | No open episode | Open episode, authoritative | Open episode, open-only |
|---|---|---|---|
| `muted: false`, key not suppressed | **open**, notify through the template (§5.6) | update `title`, `link`, `fields`; **escalation** (higher severity) → close `superseded` (silent) and open at the new severity (notify); lower → stays at its opening severity, no notification | **unchanged** (no metadata, severity, mute or unknown flag change) |
| `muted: false`, key suppressed | nothing (counted) | — | — |
| `muted: true` | nothing; authoritative: add to `muted_seen` (open-only: nothing) | stays open, flagged muted; no repeat, escalation or reminder notifications while muted | unchanged (the existing flag stays) |

Keys in `unknown`: an open episode stays as is (authoritative: flagged "unknown" in the UI;
open-only: no flag change); nothing opens.

**Absence** (authoritative only): for every open episode, and every suppressed key, of family `f`
whose key is in neither `conditions` nor `unknown`: close (`recovered`, recovery notice if the
episode was announced) / un-suppress **only if** `families[f].state == "observed"` **and**
`families[f].complete`; otherwise keep it (`off`, `unknown`, incomplete).

**Open-only** (review T-M5) only opens: it never closes (neither `recovered` nor `superseded`),
never un-suppresses and never touches an existing episode, the suppressed set or `muted_seen`. So
a contender's `muted` or `unknown` flags can never silence or relabel an episode the authority
opened; its only effect is a new episode for a key it reports bad and unmuted. A key that was in
`muted_seen` and now appears unmuted in an authoritative snapshot opens (and notifies) like any
new bad.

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
  two bad snapshots is skipped). **There is no digest shortcut** (review T-M5, T-L1): every
  snapshot that §5.2 applies runs the full §5.3 reduction, even when its content equals the
  previous one, because the effects depend on more than the payload (first authoritative
  application after open-only ones, a resolution, a limit change, a manual unsuppress).
- **One transaction** per message holds every change it causes: mode, authority, candidate,
  contenders, rejected, fenced, retired marks, episodes, suppression, `muted_seen`, counters and
  the **notification intents** (outbox rows that Klopot's delivery workers send after commit).
  Its last step is §5.2-7's commit-time freshness check. Commit, **then** the generation-bound
  PUBACK. A crash before the commit repeats the message; after it, a redelivery is a duplicate
  (§5.2-2) and an open episode is never a second notification.
- **Timers are their own transactions** (review T-M5): the deadline, the no-first-snapshot timer
  and the `unknown_family` grace (§6.2) are evaluated every 5 s by the same worker, independently
  of message arrival, so an input that never receives a valid snapshot, or whose grace runs out
  without any data change, still opens its stale episode.
- **Generation guard:** messages, timers and operator actions (Adopt, Keep current, manual close,
  unsuppress) each commit under the `input_gen` they started with and roll back when it changed
  (§4.1, §8.1).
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

**Receipt time** `t` is taken once, on Klopot's monotonic clock, when the complete PUBLISH has
been read from the socket (before parsing, before the reducer queue). The message's own deadline
is **`d = t + min(e, lease_s) − transport_margin_s`**, where `e` is the remaining Message Expiry
the broker forwarded (the broker already subtracted its own waiting time; the margin covers the
broker→Klopot transfer, a delayed TLS read or callback, the reducer queue and the commit). `d` is
fixed at receipt and used unchanged through admission, the reducer and the commit (review T-H4).

A non-retired snapshot is **fresh on arrival** only if all hold:

- it carries a Message Expiry Interval (`no_expiry` otherwise) with `e > transport_margin_s`;
- its `valid_until` is not more than `lease_s + clock_skew_s` ahead of Klopot's wall clock, and
  not more than `clock_skew_s` behind it (`clock_skew` otherwise, with the measured offset);
- Klopot's monotonic now is before `d` when §5.2 starts on it.

It must still be before `d` at **commit** (§5.2-7): otherwise it is stale on arrival after all
and only the stale episode can change. The producer's wall clock never sets a deadline; it can only
make a snapshot stale. The **input's deadline** becomes `d` when an authoritative or an open-only
snapshot of the authority or the candidate commits (quarantine is not staleness; a conflict has its
own stale reason).

**After a Klopot restart** there is no deadline. A duplicate (§5.2-2) may set it only when all
hold: `i` is the current authority, not `retired`, mode `normal`, `n` equals the persisted
watermark (it is the retained copy of the last snapshot applied), and it is fresh on arrival and at
commit; the deadline is then that message's own `d`. Nothing else about a duplicate counts: a
contender's or candidate's duplicate sets nothing, and a duplicate never closes the stale
episode, never alters episode metadata and never refreshes conflict evidence (`last_receipt`).
Stale and fenced messages likewise change nothing but counters and the stale episode.

### 6.2 The episode

One episode per input, key `mqtt_snapshot:<input id>:_stale`, template `templates.stale`
(critical), **outside `max_open`** (it can always open). It opens when any of these holds, with the
reason in its context:

- `stale`: the input's deadline passed, or no deadline exists `lease_s + clock_skew_s` after the
  state session **first** connected since the input started, since a Klopot restart or since the
  deadline last passed (reconnects never restart this timer; a short reconnect keeps the existing
  deadline); a snapshot stale on arrival or at commit;
- `disconnected`: the state session has been down longer than `lease_s`; `refused`: §4.1 SUBACK;
- `conflict` (§5.2; until an operator resolves it), `retired` (§5.2-4; until cleared there);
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
- **Input status** shows: per session connected / last error / SUBACK results; the mode; the
  authority (inc, seq, deadline left, since, retired); the candidate and its quarantine time left
  ("closes resume at …"); contenders, `overflow`, `manual_only`, rejected, fenced and retired-mark
  counts; conflict with Adopt / Keep current (bound to `reducer_rev`, §5.2);
  families with state and completeness; open, unknown, muted and suppressed counts; clock skew;
  counters by reason; the last status of `src`.

### 8.1 Input lifecycle

- **Edit of templates:** applies to openings and notifications from then on; open episodes keep
  their type.
- **Edit of credentials** (`username`, `events_username`, passwords, TLS refs): reconnect,
  nothing reset (`input_gen` grows, so in-flight work of the old connection rolls back and is
  redelivered).
- **Edit of the namespace** (`host`, `port`, `prefix`, `src`): a different deployment, so
  nothing carries over. In one transaction: every open episode of the input is closed
  `namespace_changed` (administrative, no notice), and the suppressed set, `muted_seen`, mode
  (`none`), authority, candidate, contenders, `overflow`, rejected, fenced, retired marks,
  `manual_only` and dedupe rows are cleared, `input_gen` grows; the stale episode restarts. The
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
- **Reducer fixtures** (`reducer-<name>.json`, from EverShell, replayed byte for byte with a fake
  monotonic and wall clock). **The list is closed for v1**: EverShell's suite asserts that exactly
  these names exist, and Klopot's that each passes:
  - basics: `open-on-presence`, `restart-no-renotify`, `close-on-absence`,
    `no-close-unknown-key`, `no-close-unknown-family`, `no-close-off`, `no-close-incomplete`,
    `no-close-truncated`, `muted-no-open`, `unmute-opens`, `mute-while-open`, `escalation`,
    `de-escalation`, `manual-close-suppress-reopen`, `manual-close-cap-refused`,
    `same-content-after-open-only` (the first authoritative application after open-only ones
    closes what is absent: no digest shortcut), `same-content-after-unsuppress`;
  - authority (S-H1, T-H1): `restart-quarantine-promote` (open-only for 180 s, then
    authoritative), `restart-crash-loop` (a descendant of the candidate restarts the quarantine),
    `restart-lineage-older-entry`, `restore-original-inc` (quarantine, then adopted, original
    fenced), `restore-without-inc` (conflict), `authority-alive-during-quarantine` (conflict),
    `sibling-in-quarantine` (two descendants of one predecessor: conflict, nothing closes),
    `sibling-after-promotion` (conflict at its first snapshot; earlier closes stand),
    `conflict-incumbent-open-only`, `conflict-descendant-of-authority` (contender, never promoted),
    `conflict-names-authority-and-contender`, `contender-supersedes-contender`, `third-contender`,
    `ninth-writer-overflow` (sticky; Adopt sets `manual_only`; the untracked writer re-conflicts),
    `adopt-then-quarantine`, `keep-current-then-quarantine`, `adopt-stale-reducer-rev` (refused),
    `rejected-names-authority` (stays rejected while that authority holds), `fenced-eviction`
    (an evicted predecessor reappears: conflict), `ancestor-of-candidate`, `fenced-retained-queued`;
  - retirement (T-H2): `retired-authority` (watermark advances, stale `retired`, nothing closes),
    `retired-delayed` (accepted 50, retired 45 ignored, ordinary 46 ignored),
    `retired-then-re-enabled`
    (greater `seq` clears it), `retired-replay-after-re-enable` (ignored), `retired-descendant`
    (mark only, no identity change), `retired-descendant-then-active` (quarantine),
    `retired-broker-rollback`, `retired-during-conflict`, `retired-across-klopot-restart`;
  - freshness (S-H2, T-H4): `skew-fast`, `skew-slow`, `klopot-clock-step`, `expiry-short`,
    `expiry-missing`, `expiry-below-margin`, `expires-in-queue` (fresh at receipt, expired at
    reducer start), `expires-at-commit` (effects discarded, stale only), `qos1-duplicate`,
    `broker-rollback-first-consumer`, `restart-deadline-from-duplicate` (authority only, exact
    watermark), `restart-duplicate-contender` (sets nothing), `restart-during-conflict` (no
    deadline, stays stale), `no-first-snapshot-across-reconnects` (stale after the timer, not
    reset);
  - coverage (S-H3, T-M2): `incomplete-holds-bad`, `unknown-family-grace` (opens by timer
    without any data change, not reset by a reconnect);
  - lifecycle: `stale-deadline` (nothing closes), `stale-recovery`, `namespace-edit` (old episodes
    closed `namespace_changed`, nothing closed as recovered), `stale-input-gen` (a commit from
    the old `input_gen` rolls back).
- **Acknowledgements:** an invalid or out-of-scope delivery is PUBACKed after its counter commits;
  a counter commit failure disconnects; a flood of invalid snapshots never blocks a valid one.
- **Live, against Mosquitto 2.0 with TLS and the read-only `consumer-s` / `consumer-e` accounts
  (client ids bound, EVENT-PUBLISHING §14.2):** each account refused with the other's client id;
  both sessions
  and their filters; SUBACK refusals and a QoS 0 grant on the snapshot; Message Expiry on retained
  delivery; Maximum Packet Size; an event storm with the events session's window full while
  snapshots keep arriving; event dedupe across a QoS 1 redelivery and a Klopot crash between
  commit and PUBACK; a PUBACK completion from a previous connection generation (not sent);
  persistent-session delivery of events published while Klopot was disconnected; broker restart
  without its volume (stale, then repaired by the next heartbeat); every limit; TLS refusal on a
  wrong CA or name; namespace edit (old session cleared) and delete.

### 9.1 The reducer fixture format (EverShell phase 2)

Each `reducer-<name>.json` is `{name, what, config, steps}`; `config` is the input configuration of
§2 the steps run under (defaults, `max_suppressed` lowered where a fixture needs the cap). Each step
has a `type`, `at_mono` (Klopot's monotonic second), `at_wall` (Klopot's wall clock, epoch s) and
`expect = {actions, state}` after the step:

- **Steps:** `connect` / `disconnect` (the state session), `restart` (Klopot restarts: the deadline,
  `quarantine_until` and the session are lost; everything else is durable), `namespace_edit`,
  `credentials_edit`, `tick` (the 5 s timers), `op` (`adopt` / `keep` with `inc` and `reducer_rev`,
  `close` / `unsuppress` with `key`), and `message`: `topic`, `retained`, `expiry` (the remaining
  Message Expiry the broker forwarded, `null` = none), `dup`, `payload` (the exact bytes, as a
  UTF-8 string), and optionally `start_at_mono` (when the reducer starts on it), `commit_at_mono`
  (when it commits) and `edit_before_commit` (an `input_gen` change before the commit).
- **Actions** `{action, key, reason}`, in order: `open` (`present`, `escalation`, `unmuted`);
  `close` (`recovered`, `superseded`, `manual`, `namespace_changed`); `suppress` (`manual`);
  `unsuppress` (`absent`, `operator`); `refuse` (`reducer_rev`, `suppressed_full`, `not_open`,
  `max_open`); `ignore` (`invalid`, `version`, `topic_mismatch`, `src_mismatch`, `oversize`,
  `fenced`, `duplicate`, `ancestor`, `untracked`, `retained_event`, `no_expiry`, `expiry_short`,
  `clock_skew`, `expired`); `retired` (`watermark`); `discard` (`expired_at_commit`); `rollback`
  (`input_gen`); `resolve` (`adopt`, `keep`); `event` (`new`, key = the kind); and, with key
  `_stale`, `stale` (each reason as it starts to hold) and `stale_close` (`recovered`,
  `namespace_changed`).
- **State:** `mode`; `authority` / `candidate` `{inc, seq, retired}`; `contenders`; `overflow`;
  `manual_only`; `rejected`; `fenced_count` and `fenced_recent` (the last 8 fenced, oldest first);
  `retired_marks`; `reducer_rev`; `input_gen`; `deadline` and `quarantine_until` (monotonic s);
  `episodes` `{key: {severity, muted, unknown}}`; `suppressed`; `muted_seen`; `stale`
  `{open, reasons}`.

Readings of §5–§6 the fixtures encode (a reviewer checks them against the text above):

- The no-first-snapshot timer starts at the first `connect` after the input started or after a
  restart, or when a deadline passes; reconnects never move it.
- `quarantine_until` = the receipt time `t` of the snapshot that made the candidate + `quarantine_s`
  (§5.2), and promotion happens at the candidate's first fresh snapshot *received* at or after it.
  A conflict ends the quarantine: with no candidate, `quarantine_until` is null.
- Re-adopting another incarnation moves the incarnations rejected at the earlier resolution to
  `fenced` (they were bound to an authority that is no longer chosen).
- The duplicate exception of §6.1 applies only while no deadline was set since the restart.
- In `quarantine`, an authority snapshot with a greater `seq` is a conflict and is applied open-only;
  as the authority's, it sets the input's deadline. A contender's snapshot never does.
- The `retired` reason holds while the authority is retired, or after a retired mark of an
  incarnation that named the current authority, until the authority changes (§5.1).
- After Adopt / Keep current the quarantine runs from the resolution; the chosen incarnation keeps
  its watermark and its `supersedes`. The rejected list moves to `fenced` when an incarnation other
  than the chosen one is promoted.
- A manual close of a key that was not bad in the last authoritative snapshot only closes (no
  suppression). `muted_seen` forgets a key absent from an authoritative snapshot in an observed,
  complete family.
- The stale reasons are recomputed at every step; the episode closes only after a fresh
  authoritative snapshot leaves none holding.

