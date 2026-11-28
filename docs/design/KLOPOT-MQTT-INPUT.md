# Klopot: an MQTT "state topics" input (spec for the Klopot side)

**Status:** specification for a change in [Klopot](https://github.com/sm26449/klopot), written
alongside EverShell 3.9's [event publishing](EVENT-PUBLISHING.md). Self-contained: a Klopot
contributor needs only this page and the EverShell payload fixtures (`tests/fixtures/mqtt-v1/` in
the EverShell repository).

EverShell publishes its conditions as retained MQTT topics, its one-shot events on non-retained
topics, and its own availability on a status topic with a Last Will. Klopot should turn that into
**episodes** (one per condition, opened by `bad`, closed by `ok`), **one-shot alerts** (events,
deduplicated), and an **"EverShell unreachable"** episode. Nothing in it is EverShell-specific
except the payload adapter (§3); the same input works for any publisher that follows the topic
model.

## 1. What Klopot's MQTT input lacks today

From Klopot's `docs/SCHEMA.md`, `EDGE_CASES.md` and `INCIDENTS.md` (2026-11-28):

| Need | Today |
|---|---|
| Episode per topic | MQTT feeds **variables** (`variables.source = 'mqtt'`, `config {topic, json_path, type, stale_after_sec}`) evaluated by rules; incidents are keyed by `rule_id` or by external `source_key` (`fire:…`, `am:…`). No topic-derived episode key. |
| TLS on the input | Not documented: the input `config` is `{host, port, username, password_ref, client_id, qos}`; TLS appears only on the MQTT **output** channel. |
| Wildcards | Not documented (one topic per variable). |
| Retained snapshot | Retained values fill the state cache before the first tick, as values; there is no notion of "the snapshot is complete". |
| Last Will / publisher availability | Not documented. |
| Event dedupe by id | Idempotency is (type, hash of vars) over 5 min (`ALERTD_IDEMPOTENCY_WINDOW_SEC`); there is no inbound id from MQTT. |
| Limits | No MQTT input limits documented (`settings.bridge_max_queue` exists). |

## 2. The new input mode

`inputs.kind = 'mqtt'` gains `config.mode`: `"variables"` (today's behaviour, the default) or
`"state_topics"`. A `state_topics` input has no variables or rules; it owns its episodes directly.

```yaml
kind: mqtt
name: evershell-prod            # VARCHAR(64), unique; the input id below is inputs.id
config:
  mode: state_topics
  host: mqtt.example.lan
  port: 8883
  tls:      {enabled: true, ca_ref: KLOPOT_MQTT_CA_FILE, client_cert_ref: null}  # verify is always on
  username: klopot
  password_ref: KLOPOT_MQTT_PASSWORD
  client_id: klopot-evershell-prod
  protocol: 5                   # 5 (default) or 3.1.1
  session: {persistent: true, expiry_s: 86400}
  adapter: evershell.v1         # payload adapter (§3)
  state_filter:  "evershell/+/state/#"
  status_filter: "evershell/+/status"
  events_filter: "evershell/+/events/#"
  template_prefix: evershell_
  default_template: evershell_state            # used when no specific template exists
  default_event_template: evershell_event
  offline_grace_s: 120
  dedupe_window_s: 172800       # 48 h
  snapshot: {quiet_ms: 2000, max_s: 30, notify: true, close_absent: true}
  limits: {max_topics: 20000, max_payload: 8192, max_topic_len: 512, max_msgs_per_s: 200}
```

- **TLS:** `tls.enabled` defaults to `true`; certificate and hostname verification cannot be turned
  off. `ca_ref` / `client_cert_ref` name environment variables that hold file paths (the same
  pattern as `password_ref`). `mqtts` on port 8883 is the documented default; a plain connection
  needs `tls.enabled: false` explicitly and the admin UI shows it as insecure.
- **Filters** are validated MQTT filters (`+` and a trailing `#` allowed); a filter starting with
  `$` is refused. Each filter is subscribed at QoS 1.
- **Session:** a persistent session (Clean Start 0, Session Expiry 1 day) so QoS 1 events published
  while Klopot is briefly down are queued by the broker. Retained state is re-sent on every
  subscribe anyway (Klopot subscribes on every connect, Retain Handling 0).
- **Reconnect:** exponential backoff 1 s → 5 min with jitter; every reconnect runs the snapshot
  procedure (§5) again, which is idempotent.
- Credentials are read-only on the broker (EverShell's bundled ACL user `consumer`); Klopot never
  publishes on this input.

## 3. The `evershell.v1` adapter

Every payload is JSON, `v == 1` (another `v` → ignored and counted), and `src` must equal the
second topic segment (else ignored and counted).

| Topic | Payload fields used |
|---|---|
| `<prefix>/<src>/state/<family>/<subject>` | `state` (`bad` \| `ok`), `kind`, `severity` (`info` \| `warning` \| `critical`), `muted` (bool), `reason` on ok (`recovered` \| `withdrawn`), `since`, `ts` (ms), `title`, `link`, `fields` (object) |
| `<prefix>/<src>/events/<kind>` | `eid` (26-character ULID), `kind`, `group`, `severity`, `ts`, `title`, `link`, `fields` |
| `<prefix>/<src>/status` | `status` (`online` \| `offline`), `reason` (`lwt` \| `shutdown`), `name`, `version`, `bad` |

An empty retained payload on a state topic is a **tombstone**: it means "closed, withdrawn".
Every payload value is untrusted input from the broker: stored and rendered as data, escaped for
each channel's markup, never evaluated.

## 4. State topics → episodes

- **Episode key** `source_kind = 'mqtt'`, `source_key = mqtt:<input id>:<topic>` (topic ≤ 512
  bytes, so the key fits a `VARCHAR(600)`; if Klopot keeps a shorter column, use
  `mqtt:<input id>:<sha256(topic) hex>` and store the topic separately). `active_source_key` stays
  unique while open, as for `fire` and `am` episodes.
- **Ordering:** Klopot keeps the last `ts` per topic and drops a message with an older or equal
  `ts` (reconnects can replay). Tombstones carry no `ts` and are always applied.

| Message | No open episode | Open episode |
|---|---|---|
| `bad`, `muted: false` | **open** (notify through the template) | repeat (no new notification; escalation continues as today) |
| `bad`, `muted: true` | nothing | stays open (a mute never closes) |
| `bad`, higher severity than the episode's | open | close the episode as `superseded` (silent) and open a new one at the new severity |
| `bad`, lower severity | open | stays open at its opening severity (no notification) |
| `ok`, `reason: recovered` | nothing | **close** `recovered`, recovery notice with `resolved_type` (below) if the episode was announced |
| `ok`, `reason: withdrawn` | nothing | close `withdrawn`: administrative, no recovery notice |
| tombstone | nothing | close `withdrawn` |

`withdrawn` is a new close reason next to `recovered`, `superseded` and `rule_reconfigured`
(administrative, like `rule_reconfigured`).

- **Templates.** Opening type, first that exists: `<template_prefix><kind>_<severity>`, then
  `<template_prefix><kind>`, then `default_template`. Recovery (`resolved_type`):
  `<template_prefix><kind>_ok`, then `<default_template>_ok`. Because a Klopot template fixes the
  severity, the `_<severity>` form lets an operator page on critical only; the generic template
  takes the payload's `severity` as the episode severity. If no template exists at all, the
  episode is tracked without notification and counted as `unknown_type` in the input status.
- **Template context:** `title`, `link`, `severity`, `kind`, `family`, `subject`, `src`, `since`,
  `name` (from the last status of that `src`), and every `fields.<name>` flattened as
  `fields_<name>`. A missing field renders as `""`.
- Klopot ships a small optional pack `evershell` with `evershell_state`, `evershell_state_ok`,
  `evershell_event`, `evershell_unreachable` and `evershell_unreachable_ok`, using only the
  generic context above. EverShell does not generate it and does not depend on it.

## 5. The retained snapshot

On every (re)connect Klopot subscribes and receives the retained set (MQTT gives no end marker).

1. Process every message as in §4. An already-open episode with the same key becomes a repeat, so
   a Klopot restart does not re-notify. A retained `bad` with no open episode opens one and
   notifies (`snapshot.notify`), because it is an outage Klopot did not see.
2. The snapshot is **settled** when `snapshot.quiet_ms` pass without a retained message, or at
   `snapshot.max_s` (then it is **incomplete**).
3. **Absent-close** (`snapshot.close_absent`): after a settled, complete snapshot, every open
   episode of this input whose topic was not in the snapshot is closed `withdrawn` — **only** for a
   `src` whose retained status was received in the same snapshot and is `online`. Never after an
   incomplete snapshot, never for a `src` that is offline or unknown. (EverShell keeps `ok` topics
   for 7 days, so this matters only when Klopot was away longer, or the broker lost its store.)
4. Retained messages on the events filter are ignored and counted: events must not be retained.

## 6. Status and the Last Will → "EverShell unreachable"

- One episode per `src`, key `mqtt:<input id>:<status topic>`.
- `offline` (either reason) that lasts **`offline_grace_s`** (default 120 s) → open, template
  `<template_prefix>unreachable` (critical) with context `name`, `src`, `reason`, `since`. A
  `shutdown` reason is shown as "stopped" in the text, not suppressed.
- `online` → close `recovered`; if it comes back within the grace, nothing opens.
- While a `src` is offline its state episodes are **frozen**: they stay as they are (no absent-close
  in §5), because the last retained state is only "last known".
- Losing Klopot's own broker connection is not an EverShell outage: it is the input's own health
  (shown in Klopot's input status and its existing self-monitoring), never this episode.

## 7. Events → one-shot alerts

- Topic `<prefix>/<src>/events/<kind>`, QoS 1. Type: `<template_prefix><kind>_<severity>`, then
  `<template_prefix><kind>`, then `default_event_template`.
- **Dedupe by `eid`** within `dedupe_window_s` (default 48 h, twice EverShell's 24 h message
  expiry): stored as `deliveries.idempotency_key = mqtt:<input id>:<eid>` (≤ 130 characters). A
  duplicate (QoS 1 redelivery, EverShell resending after a reconnect) is recorded as
  `suppressed_reason = 'duplicate'` and not notified.
- `events_lost` events (EverShell's count of events it could not deliver) map like any other kind;
  the optional pack gives them a warning template.
- Events never open episodes (they have no recovery).

## 8. Limits and failure handling

- `max_payload` (default 8 KiB): larger messages are dropped and counted. `max_topic_len` 512.
- `max_topics` (default 20 000) tracked topics per input; beyond it new topics are ignored, counted,
  and the input status turns warning. Episodes already open are still updated and closed.
- `max_msgs_per_s` (default 200): above it messages are queued up to `settings.bridge_max_queue`
  and then dropped and counted; closes and status messages are never dropped before opens.
- Malformed JSON, unknown `v`, `src` mismatch, topic outside the filters' grammar: ignored and
  counted per reason in the input status; never an alert from the payload itself.
- The input status shows: connected / last error, snapshot complete or not, tracked topics, open
  episodes, counters by reason, last message time per `src`.

## 9. Tests (Klopot side)

- Replay EverShell's golden fixtures (`tests/fixtures/mqtt-v1/`) through the adapter: every family
  state, every event kind, status and will.
- Against a real Mosquitto 2.0 with TLS and the read-only `consumer` ACL: open on bad, repeat on a
  second bad, close on ok (`recovered` with notice, `withdrawn` silent), tombstone close, mute,
  severity escalation (`superseded`) and de-escalation, ordering by `ts`, Klopot restart with
  retained state (no re-notify), a retained bad first seen in a snapshot (notify), absent-close
  only after a complete snapshot with the `src` online, an incomplete snapshot (no closes), the
  will → unreachable after the grace, a reconnect within the grace (nothing), frozen state while
  offline, event dedupe across a QoS 1 redelivery and across a Klopot restart, persistent-session
  delivery of events published while Klopot was disconnected, every limit, and TLS refusal on a
  wrong CA or name.
