# Agent 63 (EverShell 3.9.2)

Agent 63 bundles two agent-side changes into one `AGENT_VERSION` bump: the agent checks the
address of every outbound TCP connection the gateway asks it to open, and it can close an idle
session conditionally, so that the gateway's idle-session policy can close sessions automatically.
This page records the protocol, how the gateway decides what an agent can do, and the failure
modes. The rules themselves are INV-13 (idle close) and the address policy in `docs/HOSTS.md`.

## 1. Capabilities instead of a version number

The agent's `hello` gains a `caps` list. The gateway stores at most 16 short strings from it
(`AgentConnection.caps`) and gates the new behaviour on a capability, not on
`agent_version` (`KILL_IF_QUIET_MIN_AGENT` stays 62 as a floor; the capability decides):

| Capability | Meaning |
|---|---|
| `fwd_addr_policy` | `fwd_open` resolves the name once, classifies every address and connects only to a checked one (section 2). |
| `kill_if_quiet/2` | `kill_if_quiet` with the agent-side request expiry and the marker-free tmux close (section 3). |

**Why 63, not 62.** The rejected 3.7.1 implementation was signed as `AGENT_VERSION = 62` and sat on
`origin/main` for about 11 hours (27f23f4, 1a5c079 "sign agent 62"). Hosts that picked it up report 62,
and agents only ever accept a higher version, so they would never update to a new 62. This release
is therefore agent 63. Those hosts keep the old 62 until they update to 63; without the capabilities
below they get notices only and the gateway's literal check.

Why not the version: the abandoned 3.7.1 work (`feat/agent62-autoclose`) built agents that also
reported 62 with an implementation the audit rejected. A capability string that those builds never
sent keeps them on the old behaviour (no automatic close, gateway literal check only). An agent
that lies about a capability only loosens checks on itself: the checks it claims are the ones it
runs.

Old agents (61 and earlier, or any agent without the capability):

- forwards and `*-jump` targets: the gateway still refuses a blocked *literal* (`netnames`), but a
  DNS name that resolves, inside the host's network, to a blocked address is not caught. The host
  view and System health say "agent update recommended" for those hosts (section 2.4).
- idle sessions: notice only, never an automatic close (as in 3.7.1–3.9.1).

## 2. Address check for agent-side connections (audit 3.9.1, H1)

### 2.1 Where

Every gateway-requested outbound TCP connection in `agent/ptyd.py` goes through `fwd_open`
(HTTP/WebSocket port forwards, the forward reachability probe, telnet-jump, ssh-jump and the
Add-host connection test through a via host). WoL sends a UDP broadcast to a literal and is out of
scope. The agent's own connections to the gateway (`WSClient.connect`, the notify POST) go to the
configured gateway URL, not to a gateway-chosen target, and are unchanged.

### 2.2 Rules

The agent ports `netnames.target_refused(host, direct=False)` and `netnames.classify_ip` to
Python 3.6 stdlib (`ipaddress`, `socket.inet_aton`):

- refused names: the cloud metadata names (`METADATA_NAMES`), any `%` zone, any non-canonical
  numeric form (`2852039166`, `0xa9fea9fe`, `0251.0376.0251.0376`, `169.254.43518`);
- refused address classes: metadata IPs, link-local, unspecified (`0.0.0.0/8`, `::`), multicast,
  broadcast, and the same classes hidden in an IPv6 address (IPv4-mapped, SIIT, IPv4-compatible,
  NAT64 `64:ff9b::/96` and `64:ff9b:1::/48` in both layouts, 6to4, Teredo server and client);
- allowed, as before: loopback and private ranges. A forward to `127.0.0.1:3000` on the host is the
  normal case.

`fwd_open` checks the name first, then resolves it once (on the existing DNS worker thread), checks
**every** address returned, and connects to one of the checked socket addresses without a second
lookup. One refused address among the results refuses the whole request (fail closed, as
`netnames.create_checked_connection` does on the gateway).

The test vectors live in one fixture, `tests/fixtures/netnames/vectors.json`. `tests/blocked_targets_test.py`
runs them against the gateway and `tests/agent_netpolicy_test.py` against the agent, so the two
classifiers cannot drift without a red test.

### 2.3 Protocol

Request (unchanged): `{"op": "fwd_open", "id", "stream", "host", "port"}`.

New refusal (agent 63):
`{"ok": false, "id", "code": "blocked_target", "reason": "<class>", "msg": "<english text>"}` with
`reason` one of `metadata`, `link_local`, `unspecified`, `multicast`, `broadcast`, `scoped`,
`noncanonical`, `unreadable` (a resolved address the agent cannot parse). Nothing is connected. The gateway turns it into `core.ForwardBlocked` (a
`ForwardError`), records an agent event (`forward_target_refused`, visible in the host's agent log)
and an audit detail on the request, and the routes answer the existing `host.blockedTarget`
(forward proxy and probe, telnet/ssh-jump dial, Add-host test).

An old agent never sends `blocked_target`; its errors keep their current mapping.

### 2.4 Showing the gap

The host JSON (`hosts_api._host_json`) exposes `fwd_addr_policy` per agent host (true when the
connected agent has the capability, false for an older connected agent, null when offline). The host view shows "Agent update recommended: this agent cannot check where a host
name used by a forward or jump host points" on agent hosts that lack it, and System health lists
how many connected agents lack it. The gateway's literal check still runs for every agent.

## 3. Conditional close of an idle session (`kill_if_quiet/2`)

### 3.1 What the gateway already guarantees

`gateway/app/idlesess.py` (INV-13) notifies the owner after `notify_days` of inactivity, stores a
deadline only when the source can close conditionally, re-checks the full eligibility under the
agent send lock (`still_ok`) and reserves the hub (`hub.idle_closing`: every attach is refused with
4410) from just before the send until the result is known. The policy defaults to off.

### 3.2 Request and replies

Request: `{"op": "kill_if_quiet", "id", "sid", "quiet_secs"}` (`quiet_secs` ≥ 60; how long the
gateway has seen no activity, plus the lock and send budget).

Replies:

| Reply | Meaning | Gateway |
|---|---|---|
| `{"ok": true}` | tmux ran the kill branch (proved, 3.4) and the session is gone | confirmation on `on_exit`, alert "closed" |
| `code: "active"` | the agent saw activity, a foreign tmux client, or the session cannot be closed atomically here (not tmux, tmux < 3.4, format probe mismatch) | notice cancelled, new idle period, audit 409 |
| `code: "expired"` | the frame was older than `KILL_TTL` when the loop reached it, or its connection was already gone | nothing killed; reservation released, retry later |
| `code: "no_session"` / `"bad_request"` | nothing to do | reservation released |
| `code: "kill_failed"` | the kill branch may have run but its result is not proved | reservation kept until exit or the source changes (3.4) |

### 3.3 Agent side

1. The reader thread stamps each frame with its receive time on `CLOCK_BOOTTIME` (it keeps counting
   while a VM is suspended) and its connection
   (`("__frame__", payload, ws, mono)`); when the connection fails it marks it dead **before**
   queueing the disconnect marker.
2. `kill_if_quiet` refuses with `expired` if the frame's connection is not the current one or is
   marked dead, or if the frame waited more than `KILL_TTL` (10 s, suspend included). This is the fix for the 3.7.1
   finding "a frame already read by the agent outlives the gateway's hold".
3. The window the agent checks is `quiet_secs + QUIET_MARGIN + (time spent in the inbox)`: the
   agent proves silence over a period at least as long as the one the gateway asked for, measured
   from when the frame was sent.
4. Pre-checks as in 3.7.1 (only tmux ≥ 3.4, PTY unread output, monotonic input/output marks, clock
   jump guard, list-clients / list-windows, the capability probe with known answers).
5. The decision and the kill run in one tmux command, with no asynchronous step between them:

   ```
   if-shell -F -t =<name>: '<quiet condition>' 'set-option -g @wt-ic-<sid> <nonce> ; kill-session -t =<name>'
   ```

   3.7.1 used `run-shell "touch <marker>"` in the branch. `run-shell` without `-b` suspends the
   command queue while its subprocess runs, and tmux processes pane output and other clients in
   that pause (Codex recheck 5, High 1, reproduced on tmux 3.4). `set-option` is executed inside the
   server synchronously, so the condition, the proof and the kill are one uninterrupted run of the
   command queue. The nonce is random per attempt (recheck 5, Low 5), hex only, and unset afterwards.
6. Success needs all of: `if-shell` exit 0, `has-session` says the session is gone, and
   `show-options -gv @wt-ic-<sid>` returns this attempt's nonce. If the tmux server exited (the
   session was its last one) the proof is gone with it: the reply is `kill_failed`, the agent does
   not signal its client (the client exits by itself when the server does), and the gateway
   confirms through `on_exit`. Our client is signalled only after a proved close and only if it is
   still our own unreaped child.

### 3.4 Gateway hold (the other half of the expiry)

3.7.1 released the reservation 30 s after an unknown result (`CLOSE_CONFIRM`). A frame could still
sit in the agent's inbox after that. Now, after the frame may have left (`still_ok` said yes),
`AgentConnection._await_kill_reply` waits until the result is settled:

- a reply settles it (table above);
- no reply in 20 s (`KILL_IF_QUIET_REPLY_WAIT`): the gateway sends `{"op": "sync"}` barriers (new in
  agent 63, answers `ok`). The agent handles frames in order and sends replies on one queue, so a
  barrier's answer arrives after the close's answer: once a barrier is answered, the close has been
  handled;
- the connection drops (`AgentGone`), the send times out or the task is cancelled after the send:
  no answer at all, so `idlesess` keeps the reservation until the session exits or the host is back
  on a **new** connection that has sent its `hello` (`_settled_by_new_connection`). The agent marks
  the connection dead before it queues the disconnect, refuses its remaining `kill_if_quiet` frames
  (`expired`), and reconnects only after it has handled every frame of the old connection; it also
  answers `expired` when its last `hb_ack` is older than two heartbeat intervals
  (`KILL_HB_ACK_MAX`), since the gateway may already have dropped the link;
- a last bound, `KILL_IF_QUIET_HOLD_MAX` (10 min) with the connection alive but mute: a timeout,
  then the usual "not confirmed" path (audit 504, released after `CLOSE_CONFIRM`). By then the
  agent's own `KILL_TTL` refuses the frame.

Only after one of these does `idlesess` start its 30 s exit-confirmation window.

The sweep waits for one close at most `CLOSE_INLINE_WAIT` (15 s); after that the close keeps its
reservation and barriers on its own task (`idlesess._close_bounded`, at most one per session) and the
sweep moves on, so one mute agent cannot hold up notices and closes elsewhere.

### 3.5 Failure modes

| Failure | Outcome |
|---|---|
| Agent ≤ 61, or 62 (the rejected 3.7.1 build), or anything without `kill_if_quiet/2` | notice only, no deadline stored |
| Direct PTY backend, tmux < 3.4, probe mismatch | `active` ("cannot close here"), notice only from then on for that hub |
| Output/input/foreign client between the pre-check and the kill | tmux evaluates the condition in the same command queue run as the kill: not killed, `active` |
| Agent backlog / suspended VM after reading the frame | `expired` (TTL or dead connection) |
| Gateway restart after sending | the connection drops; the agent refuses the frame (dead connection) or has already run it; reconcile shows the real state |
| Server exits with the last session | `kill_failed` (not proved), confirmed by `on_exit` |
| Clock jump on the host | `clock jump` → `active`; a jump that returns within the tolerance between two observations is covered by `QUIET_MARGIN` (2 × 30 s + 5 s) |
| Slow tmux | the whole op has a 6 s budget; over it, a refusal (before the kill) or `kill_failed` (after) |

Known residuals (documented, not closed): the loop blocks for up to the 6 s budget during a close;
a browser that attaches during the moment the old connection dies, and types nothing, can see its
session close (the session was idle for the whole period and its owner was notified).

## 4. Version and signing

`AGENT_VERSION = 63`. `agent/ptyd.py.sig` must be re-made by Stefan with the offline key before a
tag (`scripts/sign-agent.py` signs the `ptyd.py` next to the script, so run it from the checkout
that holds the release). Until then CI's main-push signature gate is red, as expected.
