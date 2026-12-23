# Business rules that are easy to get wrong

WebTerm's code is full of checks that look redundant until you know which incident put them
there. This page lists the rules that contributors (people and coding agents) have actually got
wrong, why each rule exists, where the code enforces it and which test fails if it breaks.

Read it before changing anything about hosts, credentials, step-up, shares, roles, the command
guardrail, the agent or forwards. Each rule has an ID. The code enforcing it carries a comment with
that ID (`grep -rn 'INV-03' gateway frontend/src`), and `tests/invariants_test.py` checks that the
IDs in this page and in the code stay in step.

The rules are ordered from "a mistake leaks a secret or grants access" to "a mistake confuses users".

| ID | Rule in one line |
|---|---|
| [INV-01](#inv-01) | A stored secret belongs to a **target**, not to a host row |
| [INV-02](#inv-02) | Connection types live in one table; no type means `agent` |
| [INV-03](#inv-03) | A password never goes to a host key nobody confirmed |
| [INV-04](#inv-04) | Step-up is per user *and* host, short, and capped |
| [INV-05](#inv-05) | Shared access never outlives or exceeds the person who shared |
| [INV-06](#inv-06) | Roles limit what WebTerm lets you reach, not what a shell can do |
| [INV-07](#inv-07) | There is always an Owner who can sign in without SSO |
| [INV-08](#inv-08) | The command guardrail may only add readings, never drop them |
| [INV-09](#inv-09) | The agent is a separately versioned, signed product |
| [INV-10](#inv-10) | The gateway never gains new powers on a host |
| [INV-11](#inv-11) | Every forwarded request is authenticated |
| [INV-12](#inv-12) | An agent host that has connected with its client certificate never goes back to the token alone |
| [INV-13](#inv-13) | Closing an idle session automatically never touches a session that is in use, kept, or unannounced |
| [INV-14](#inv-14) | A protected volume never opens without its own key, and never falls back to the old one (3.8) |
| [INV-15](#inv-15) | The published snapshot is current truth from this instance only (3.9) |
| [INV-16](#inv-16) | A signed launch signs in only to an account linked to it by hand, never an Owner, and asks the account's own second factor |
| [INV-17](#inv-17) | A folder binding never covers subfolders; only an explicit *subtree* binding does |

---

<a id="inv-01"></a>
## INV-01: a stored secret belongs to a target, not to a host row

**Rule.** A saved password (or key passphrase) was given for one destination: protocol, host
name (case-insensitive), port (with the protocol's default) and, for jump types, the `via` host.
If an edit moves the row to another destination, the secret must be typed again. It is never
carried over. Switching to `ask` or to an agent host clears it.

**The misconception.** "Editing a host's address keeps its credentials, like a bookmark." In
3.6.33 that let anyone with `hosts.edit` point a saved root password at a server they control and
read it. The first fix still missed two paths: an `agent` row moved to `ssh`, and a move through
`ask` and back. Both were critical findings in the 3.6.34 review.

Stored SMTP and MQTT credentials are bound to their relay or broker address and port. Moving either endpoint requires a new password or an explicit credential removal where supported.

**Applies equally to** Toolbox database connections, backup SFTP/FTPS destinations (and an OAuth
hop wipes the direct credentials) and the "Test connection" button, which uses a stored password
only on the same target.

**Enforced in**: `hosts_api.py` `[hosts]`: `_conn_target`, `_retargets`, `_has_stored_password`,
`update_host`; `[hosts-test]` `test_host_connection`; `api.py` `[toolbox-db]` `update_connection`;
`cloudbackup.py` `save_config_direct`, `_wipe_direct`; `core.py` `reconcile` (an agent's reported
hostname never replaces the address of a row that holds a stored credential).
**Tests**: `host_edit`, `host_test_connection`, `cloud_direct`, `hostkey_alarm`, `reported_names`.

<a id="inv-02"></a>
## INV-02: connection types live in one table; no type means `agent`

**Rule.** `agent`, `ssh`, `ssh-jump`, `telnet`, `telnet-jump` and their groupings (SSH family,
telnet family, jump, network) are defined only in `gateway/app/conntypes.py` (frontend mirror:
`lib/conntypes.ts`). A row with no type is an agent host. When an agent host's address is
compared as a credential target, it counts as SSH: its password came from SSH provisioning.

**The misconception.** Hand-written tuples such as `("ssh", "ssh-jump")`, repeated about 70
times. The INV-01 bypasses came from a branch that forgot one type.

**Enforced in**: `conntypes.py`. **Tests**: `conntypes` (rejects type lists anywhere else,
including SQL, and checks that backend and frontend lists match).

<a id="inv-03"></a>
## INV-03: a password never goes to a host key nobody confirmed

**Rule.**
- With **password** authentication and no pinned key, the first connection stops before
  authenticating (`HostKeyUnverified`, a `first: true` alarm). A person confirms the fingerprint.
  Accepting is bound to that exact fingerprint: a key that changed in between is refused
  (`ssh.hostKeyStale`).
- With **key** authentication, trust-on-first-use is acceptable: a key signature reveals no
  reusable secret.
- Switching a host from key to password drops a pin that was learnt by TOFU.
- Certificate host keys are pinned as their plain key.
- The backup SFTP probe pins only keys that it actually saw.
- An SSH host created by an automation token (scope `remote`, 3.13) has **no** TOFU at all: the
  request carries the expected host key, pinned at creation. That is the only pin a token ever
  sets. With `hosts` + `remote` a token also reaches SSH hosts a *person* created, so replacing a
  credential never pins a key and never clears a host-key alarm: an SSH host without a pin is
  refused (`409 integration.hostKeyUnpinned`; a person confirms the key in the browser first), a
  `host_key` sent must equal the pin (`409 integration.hostKeyConflict`), and a switch from key to
  password must send it. A token never sets `credential_policy: ask` either: a prompt where people
  type their password, on an address and pin a stolen token chose, is the phishing shape.

**The misconception.** "TOFU is fine for SSH." It is not when the next thing sent is a password:
whoever answers first receives it.

**Enforced in**: `core.py` `[ssh]`: `_needs_first_contact`, `_hostkey_first_contact`,
`peek_host_key`; `hosts_api.py` `[ssh]` `host_hostkey_accept`, `[hosts]`
`integration_create_remote_host`, `integration_set_credential`; `hostmodel.py` `norm_host_key`;
`cloudbackup.py` `_PROBED`.
**Tests**: `hostkey_alarm`, `host_test_connection`, `cloud_direct`, `ssh_jump`, `integration_remote_hosts`.

<a id="inv-04"></a>
## INV-04: step-up is per user and host, short, and capped

**Rule.**
- On a `require_2fa` host, opening a terminal and every risky action (`run`, files, update,
  provision) needs a second factor for **that user on that host**. That includes using it as a
  pivot: creating, re-pointing or testing a jump target through it (`hostmodel.validate_host`).
- Deleting a host clears its windows and unused grants before its numeric ID can be reused.
- A grant is single-use and lasts 120 s (`STEPUP_TTL`).
- The window closes after 5 minutes of inactivity (`STEPUP_WINDOW`) and **never lasts more than
  60 minutes** (`STEPUP_WINDOW_MAX`). At 60 minutes, open terminals lock (`core.sweep_stepup_caps`).
- A terminal opened inside the window is **not** re-checked against the 5-minute idle window.
  This is by design (documented in HOSTS.md and THREAT-MODEL.md), not a bug.
- Background work started inside the window (a host-to-host copy) is treated like such a
  terminal: not re-checked against the 5-minute window, but stopped 60 minutes after the factor
  that authorised it unless a newer window is opened on that host (`stepup.background_stepup_ok`).
  Only a real factor counts (a window the password alone opened never authorises it), turning
  *Require 2FA* on or off forgets the authorisation it started with (`fscopy.require_2fa_changed`),
  and a newer real-factor window, once accepted, carries the copy to that window's own 60 minutes.
- The session list (`/api/sessions`, a passive read) hides a `require_2fa` host's sessions once
  that user's window has closed, **except** the sessions that user is attached to right now:
  attached, unlocked, from this sign-in, as an authenticated (non-guest) client
  (`core.attached_unlocked_sids`, matched on the web-session cookie's hash): they already see
  that terminal live, and hiding it made its tab vanish 5 minutes after the passkey. The exception
  belongs to the sign-in, not the account: another sign-in of the same account (another device, a
  password-only login) does not see these sessions. A stolen copy of THIS sign-in's cookie is the
  same sign-in and does see them, until the hub idle-locks or reaches the 60-minute cap — bounded,
  metadata only, and less than the unlocked attach such a cookie already gets inside the 5-minute
  window. The host's other sessions stay hidden; automation tokens see none.
- A password alone is never a second factor. Turning **Require 2FA** on closes every open step-up
  window on that host (one may have been opened with the password while the host did not need
  2FA) and locks the terminals already attached to it, guests included, until a real factor
  unlocks them (`core.apply_require_2fa`, applied synchronously under the toggle lock; the flag used to be read only at attach; turning it off returns them to normal mode without locking anyone). A window
  opened with the password alone never passes on a `require_2fa` host.
- An SSO step-up needs a fresh `auth_time` from the identity provider.
- Granting durable access (deploy keys and similar) needs a fresh factor even on hosts without
  `require_2fa` (`stepup.require_fresh_factor`).

**The misconceptions.**
- "A terminal must be re-verified every 5 minutes." An external report claimed this. The cap is
  60 minutes on purpose.
- "A password re-entry counts as step-up." It was refused in 3.5.13.

**Enforced in**: `security.py` (grant and window mechanics, `clear_stepup_for_host`); `hosts_api.py`
`set_require_2fa`; `stepup.py` `require_host_stepup`,
`require_fresh_factor`, `consume_factor`, `background_stepup_ok`; `core.py` `sweep_stepup_caps`, `attached_unlocked_sids`; `api.py` `list_sessions`; `oidc.py` `_check_stepup_auth_time`.
**Tests**: `stepup`, `sec_stepup_factor`, `sec_stepup_hardening`, `forward_stepup`, `fs_copy_access`.

<a id="inv-05"></a>
## INV-05: shared access never outlives or exceeds the person who shared

**Rule.**
- A **live share link** is a view of someone's terminal. A guest cannot do step-up, so on a
  `require_2fa` host the link works only while a verified operator is attached. When the operator
  leaves, guests lock (`SessionHub.has_operator` / `sync_guests`).
- Publishing another person’s session or a session without a recorded creator requires ongoing `session.manage` on its host. Enabling Require 2FA revokes existing live and replay links for the host.
- A link to a session that has ended is refused, and cleared.
- Live links die when their creator logs out, changes password or loses `share.live` on that host
  (`share.live_write` for a writable link). The issuer's right is re-checked at every open and
  every revalidation of a guest's socket, and moving a host to another folder or tags re-evaluates
  every link on it at once (`shares.live_share_issuer_ok`, `revoke_derived_on_host`). A link
  with no recorded issuer, or no recorded device (created before 3.9.1), is refused, and the
  periodic sweep revokes such links and those whose device has ended (`shares.sweep_dead_live_links`). A link also dies with the device (web session) it was created
  from: removed under *Devices*, signed out elsewhere, expired or idle (`share_by_session`,
  `revoke_shares_of_web_sessions`).
- **Replay links** show a finished recording. They survive logout, but die on a password change,
  account deletion or loss of `share.replay`. A password change, like logout, revokes only what
  that account issued (its live links, replay links and forward tickets), never other accounts'
  links; the instance-wide panic button is *Revoke all* with a global `shares.manage`. Every public open re-checks the issuer's current
  `share.replay` on the recording's host (disabled account, expired role, narrowed scope), so a
  link stops working at once, without waiting for the scheduled cleanup.
- A root maintenance terminal on the gateway host (certificate renewal, System health fixes) is
  never shared: not live, and not as a replay of its recording.

**The misconception.** "A share is a capability: whoever holds the link can use it." In 3.6.33 a
link on a 2FA host stayed usable after the operator left. Two attach-order races were found in the
same review.

**Enforced in**: `core.py` `[hub]`: `has_operator`, `sync_guests`; `share_api.py` `[share]` + `_replay_issuer_ok`, the
`shared_ws` / `browser_ws` websockets (`api.py` `[ws]`); `sessctl.py`; `shares.py`.
**Tests**: `share_presence`, `replay_links`, `share_ratelimit`, `share_scope`.

<a id="inv-06"></a>
## INV-06: roles limit what WebTerm lets you reach, not what a shell can do

**Rule.**
- A role decides **which hosts** you can reach and **which WebTerm actions** you can take there.
  Inside a host shell, the host's own users and `sudo` decide. Do not build features that pretend
  otherwise.
- Every route declares exactly one permission (`authz.perm(...)`), or an entry with a reason in
  `authz.PUBLIC` / `authz.SELF`. An undeclared route answers 500 (`authz.undeclared`): it fails
  closed instead of being open.
- A host you may not see answers exactly like a host that does not exist (404, `authz.not_found`):
  no oracle.
- List routes filter. They never deny.
- Forward tickets are re-checked against the issuer's **current** grants on every request.
- Automation tokens never act on a `require_2fa` host and never exceed their creator. A token
  may **read** such a host in its list (agent or SSH/telnet, with its online state), and nothing
  more: it never creates one, changes, re-credentials or retires one, never sets or clears the
  flag on an SSH/telnet host, and never pivots through one: a credential write re-checks the jump
  host and refuses it once it has become *Require 2FA*, crown-jewel or left the token's root.

**Enforced in**: `authz.py` (`perm`, `declared`, `not_found`); `forward_api.py` `_forward_authz_ok`;
`hosts_api.py` `[hosts]` `_refuse_2fa_host`, `integration_update_host`,
`integration_create_remote_host`, `integration_set_credential`, `_integration_via`.
**Tests**: `route_auth` (also checks Appendix A of `ROLES-AND-SSH.md`), `rbac_filter`,
`rbac_escalation`, `rbac_crown`, `integration_hosts`, `integration_remote_hosts`.

<a id="inv-07"></a>
## INV-07: there is always an Owner who can sign in without SSO

**Rule.**
- No action may remove the last Owner, or the last Owner who has a local password (break-glass).
  This covers revoking, expiring, SCIM deletion, SSO sync and account deletion.
- Accounts that still have a local password **never** receive roles from SSO groups.
- SCIM never answers 409 when creating a user: Authentik cannot recover from it.
- Sign-in limits must never lock the last Owner out for good. Besides the 15-minute limits (per
  address, per account; the correct password still passes the per-account one), a 1-hour
  per-account limit starts counting wrong passwords once the 15-minute one refuses, and after 50
  it refuses even the correct password. The ways out: an address the account has signed in from
  at least three times over more than a day (IPv6: the same /64) is exempt; a passkey sign-in;
  `python3 -m app.admin unlock-login <email> [--ip <address>]` on the server, which clears the
  account's limits (and its 2FA-code limit) once and exempts the given addresses for 15 minutes;
  or restarting the app container (the limits live in memory). Sign-ins refused by the per-address
  limit never read the database (the unlock markers are read by a background task); the
  per-account one-hour limit looks the account up, bounded by the per-address limit.

**The misconception.** "SSO group membership is the source of truth for every account." In 3.6.2
the review found that an Admin could plant a local account and then have SSO adopt it into Owner.

**Enforced in**: `security.py` (`login_allowed`, `breakglass_ip_ok`, `apply_admin_unlock`,
`unlock_marker_loop`) and `api.py` `login` for the sign-in limits; `owners.py` (the whole rule: `owner_count`, `last_break_glass`,
`is_permanent_owner`, `owner_ids`, and the audited refusals), called from `authz.py`,
`accounts.py`, `scim.py`, `ssomap.py`, `api.py`, `admin.py` and `syshealth.py`;
`ssomap.py` `has_local_password` (no SSO roles for local-password accounts).
**Tests**: `rbac_escalation`, `sso_rolemap`, `scim_protocol`, `multi_account`, `login_hardening`.

<a id="inv-08"></a>
## INV-08: the command guardrail may only add readings, never drop them

**Rule.**
- The guardrail reads what is about to run, from the typed line, the screen and shell
  integration, and asks for confirmation or blocks.
- Every heuristic may only **add** a reading. Shortening, trimming or ignoring part of the input
  to "reduce false positives" is a bypass. When unsure, the result is "unknown", which is
  treated strictly.
- The first matching rule wins, so `block` rules go first.
- A rule that cannot be evaluated in its time budget counts as **matched**: a `block` rule
  blocks and a `confirm` rule asks (`cmdguard.match_guard_rule`). Skipping it let a command built
  to be slow bypass exactly the rule meant to stop it.
- The bracketed-paste mode announced by tmux is not trusted: `termmodes.pasteModeUntrusted`
  allows only `pty` and telnet.
- **Paste is consent.** A pasted or dropped screenshot types its path, exactly like pasted text.
  No extra click.

**The misconception.** "Ignore this byte or this case to stop a false alarm." 3.6.13 needed about
12 review rounds. 3.6.17 shipped a red build because a trimmed key lost sync after a trailing
space.

**Enforced in**: `frontend/src/lib/broadcastGuard.ts`, `lib/commands.ts`, `lib/termmodes.ts`;
`gateway/app/osc133.py` (the hub's scanner); `gateway/app/cmdguard.py` `match_guard_rule`.
**Tests**: `broadcastGuard.test.ts`, `commands.test.ts`, `echo.test.ts`, `termmodes.test.ts`, `guardrail_alerts`.

<a id="inv-09"></a>
## INV-09: the agent is a separately versioned, signed product

**Rule.**
- `AGENT_VERSION` (in `agent/ptyd.py`) is not the WebTerm version.
- Any edit of `ptyd.py` needs a version bump. Stefan then re-signs it with his offline key, and
  every host in the fleet updates. Once a version has been pushed to `main`, the next edit needs
  another bump.
- Bundle agent changes; never ship a refactor alone.
- The agent is Python 3.6+, stdlib only. Older hosts get a portable runtime.
- The agent acts as **its own OS user**. `su` or `sudo` typed in a terminal does not change who
  Files or the Git panel act as. That is why the Git panel isolates repository config: an
  agent running as root reading another user's repository must not execute its config.

**The misconception.** "The agent does what the logged-in shell user could do." The Git config
code-execution findings in 3.6.26–3.6.27 came from that assumption.

**Enforced in**: `core.py` `maybe_upgrade_agent` (signed updates, never downgrade); the CI
main-push gate. **Tests**: `git_panel`, `pyruntime`.

<a id="inv-10"></a>
## INV-10: the gateway never gains new powers on a host

**Rule.**
- When WebTerm cannot fix something from the UI (certificates, disk, Authentik, host timers), it
  **detects, notifies, explains and recommends**.
- It shows the exact command, or opens it typed but not run in a terminal on the gateway host,
  for an Owner after step-up.
- New features must not add privileges, sudo rules or root helpers to the gateway or the agent.
  Root from the browser (Files elevation) was deliberately postponed for this reason.

**Enforced in**: `syshealth.py`; certificate renewal through a typed command.
**Tests**: `syshealth`, `cert_renew_script`.

<a id="inv-11"></a>
## INV-11: every forwarded request is authenticated

**Rule.**
- Port forwards (`<slug>.<forward domain>`) are reachable only with a signed-in session that has
  `forward.use` and `host.view` on the host. This is checked on every request and websocket.
- The `Origin` header is compared in full, port included.
- There are no anonymous or "demo" links. This was decided on 2026-10-23: a bearer link to an
  internal service cannot be made as safe as not having one. Public demos belong outside WebTerm.

**Enforced in**: `forward_api.py` `[forward]`: `_forward_authz_ok`, `_fwd_origin_for_target`.
**Tests**: `forward_stepup`, `forward_proxy_headers`.

## INV-12: a host that has used mTLS never goes back to the token alone

**Rule.**
- After an agent's first successful connection with its client certificate (mTLS), its host is
  marked `mtls_required`. From then on, a connection for that host with the token alone is refused.
  A stolen token is then useless without the certificate's private key.
- Only re-enrolling the host clears the mark, and only when the new install claims the link
  (`api.install_script`), not when the link is generated.
- The requirement is lifted only when mTLS is off on purpose or cannot exist here
  (`edgemtls.enforce_ratchet()`: `WEBTERM_AGENT_MTLS=off`, a CDN in front, no valid agents name, an
  edge directory that is switched off (`WEBTERM_AGENT_LISTS_DIR=off`) or does not exist). That
  is the rollback, and it must work even when the CA cannot be loaded. When mTLS is broken (CA error,
  file not writable, an edge directory that exists but cannot be checked: permission denied, a file
  instead of a directory, a path through a file), the requirement stays and System health raises a
  critical alarm. Only "does not exist" counts as missing; any other error is a failure, and so is a
  broken symlink. A missing directory counts as "cannot exist here" only while no host requires
  mTLS: once one does, a directory that has vanished (a mount that failed after a restart) is a
  failure too. The rollback is then the explicit switch (`WEBTERM_AGENT_MTLS=off` or
  `WEBTERM_AGENT_LISTS_DIR=off`).
- A client certificate counts only when the request came through Traefik's mTLS router, which proves
  it with the installation's secret header. A certificate is public information; the header alone
  proves nothing.

**Enforced in**: `api.py` `[ws]` `agent_ws`; `edgemtls.py` `router_secret_ok`, `intent_off_reason`; `agentca.py` `verify_client_cert`.
**Tests**: `agentmtls`, `agentca`.

<a id="inv-13"></a>
## INV-13: closing an idle session automatically never touches a session that is in use, kept, or unannounced

**Rule.**
- A session is idle only when, for the whole period, nobody typed in it, it printed nothing and no
  browser (owner, other account or share-link guest) was attached. Output counts as use: a build or a
  `tail -f` is never closed.
- Automatic closing is off until an Owner or Admin turns it on for the instance. It only closes a
  session whose owner (or, with no owner, a `session.manage` holder) was notified **while automatic
  closing was on**, and only after the grace period, with no use at all since the notice. Any use
  cancels the notice immediately, not at the next check.
- A session marked **Keep open** is never notified and never closed.
- When anything is unknown it does nothing: no hub watching the session's output, the host offline,
  an unreadable transcript, no one to notify, an error. A missing answer is "don't close".
- A notice counts only once it is **recorded** in the app for an eligible recipient (awaited, not
  fire-and-forget); the close deadline is set only after that, and at close time the recorded
  notice must still exist for a current recipient. A notice that schedules a close is always kept
  in the app, whatever the account's alert preferences (email stays optional).
- Policy changes win at once: turning automatic closing or notices off takes effect in memory
  before it is saved, and **every** change (either switch, the idle threshold or the grace period)
  bumps a policy generation; a deadline set under an older generation never closes anything, and
  the session gets a fresh notice under the new policy, with a full grace period. Turning automatic
  closing on needs a fresh re-authentication.
- The grace period must also have passed on the gateway process's monotonic clock since it saw the
  notice: a wall-clock jump, a restart or a restore never shortens it (after a restart it starts
  again). The hub must have finished the replay of its current attach and been attached for at
  least 10 minutes, so output produced while the agent was away has arrived.
- While the kill is in flight, new attaches (owner or share guest) are refused (close code 4410).
  The close counts as done only when the session's exit arrives; an agent error or no exit within
  30 s is audited as "not confirmed", sends no "closed" alert and is not retried for an hour.
- Closing goes through the source's **conditional** kill (`kill_if_quiet`, an agent that announces the
  `kill_if_quiet/2` capability: agent 63 from 3.9.2, not the rejected 3.7.1 build that was signed as 62), so the
  recording is kept like with the Stop button, and is audited as `system:idle-sessions`. The gateway
  sends how long it has seen no activity (at least 60 s, or the agent answers `bad_request`), padded
  by the longest time the request may wait for the send lock and the send (10 s + 10 s), so the
  window also covers the time it spent queued (a longer window is stricter); the
  agent refuses (`active`) if, within that window **plus** a 65 s margin, it read output from the
  session, received input for it, has input still queued, has output waiting unread on the session's
  PTY, tmux reports activity (`session_activity` or any `window_activity`), or a tmux client other
  than its own is attached. It also refuses when the wall clock moved more than 30 s against the
  continuous clock since the session started (checked at the start and again right before the final
  tmux command), or a tmux timestamp lies in the future (tmux epochs can no longer be trusted). The
  margin covers twice the 30 s tolerance plus 5 s (offset −30 s when tmux stamped the activity and
  +30 s at the check), so an undetected jump cannot hide activity inside the window. Anything it cannot check is a refusal. Every tmux command of the operation, including the cleanup after the decision, gets at most what is left of one 6 s budget (and at most 3 s each); with no budget left the cleanup is skipped (the stale value is an old nonce, never proof), so one close blocks the agent's loop for at most about 6 s.
- Only **tmux** sessions can be closed automatically. A direct-PTY session (no tmux) is always
  refused (`active`, "not a tmux session: cannot close atomically"): its child can write from another
  process between the last check and the signal, and nothing ties the check to the kill. It gets the
  notice only; after the first refusal later notices no longer promise a close.
- On tmux the final check and the kill are **one** tmux command (`if-shell -F` with the condition
  as a format; its true branch is `set-option -g @wt-ic-<sid> <nonce> ; kill-session`), so nothing can
  happen between them. Both branch commands run inside the tmux server in the same pass through its
  command queue: nothing in the branch starts a process or waits. (3.7.1 used `run-shell "touch
  <marker>"`; `run-shell` without `-b` suspends the queue while its child runs, and tmux handled pane
  output and other clients in that pause, then killed without re-checking: Codex recheck 5, High 1,
  reproduced on tmux 3.4.) The nonce is random per attempt, hex only, the option is unset before the
  `if-shell` and after the decision, so a value left by an older attempt is never proof. It needs
  **tmux 3.4 or later** (older tmux: always refused, notice only). Before it, one capability probe must evaluate
  every loop and comparison of the condition separately to a known answer: the window loop prints
  one mark per window (counted with `list-windows`) and nothing when the comparison is true, the
  client loop prints one mark per attached client and one per client with our pid, `session_attached`
  matches, the condition is `0` on an impossible threshold. Any mismatch is a refusal: a loop that
  silently evaluates to nothing must never read as "no activity".
- The close counts as done only if `if-shell` exited 0, `has-session` then reports the session gone
  ("can't find session") and **the option holds this attempt's nonce**. No proof with the session
  alive is `active` (the condition was false); no proof with the session or server gone (including
  the server exiting because it was its last session: the proof leaves with the server), a proof
  with the session still alive, a failed `if-shell` or any unclear result is `kill_failed`, with no
  signal; the close is then confirmed only by the session's exit. The agent then signals its own client only if
  that pid is still its own, running child (not yet reaped; `waitpid(WNOHANG)` returns nothing), so a
  reaped and reused pid is never signalled.
- Accepted residuals: the tmux queries are subprocess calls that block the agent's loop (all PTYs and
  the heartbeat) for up to the 6 s budget; output produced in the microseconds while the tmux server
  itself processes the `if-shell` is covered only by the tmux server's own atomicity.
- An agent that has not watched the session for the whole window (it restarted and adopted the
  session) cannot vouch for it: it refuses with `active` and the reason `unknown: …`, never with an
  invented "output". The gateway audits that as "could not confirm the session was idle", withdraws
  the notice like any refusal, and does not mark the session as one that can never be closed.
- A refusal is use: the notice is withdrawn, the hub's activity moves to now (a new idle period), no
  alert, audit 409.
- **Point of no return:** right before the request leaves, under the agent connection's send lock,
  the gateway recomputes the **full** eligibility with the current policy and clocks (the same
  function as the check before reserving): same generation, the deadline with the *current* grace (a
  grace raised from 2 to 10 days cancels), the current idle threshold plus grace elapsed since the
  last known activity (a threshold raised from 7 to 30 days cancels), the deadline passed on both clocks, the hub attached, its
  replay finished and attached long enough, no client, not kept, no activity since the notice, still
  reserved, same source. If any of it changed, nothing is sent and nothing is recorded. Waiting for
  the send lock is limited to 10 s (then nothing is sent); a send that does not finish in 10 s is an
  unknown result. If the closing task is cancelled, or fails in any way, **before** the frame could
  leave, the reservation is released at once (attaches are accepted again). Once the frame may have
  left, any failure (cancel, send timeout, lost connection, no answer, `kill_failed`, an unknown
  answer) keeps the reservation: attaches stay refused until the session's exit confirms the close
  or 30 s pass after the result is settled, and only then is it audited as "not confirmed" and
  released. Only agent answers that prove nothing was killed (`no_session`, `bad_request`, `expired`)
  release it at once.
- **The request expires at the agent, and the gateway waits for it to be settled** (3.9.2, Codex
  recheck 5, High 2: a frame already read by the agent could outlive the gateway's 30 s hold). The
  agent's reader stamps each frame with its connection and receive time (CLOCK_BOOTTIME, so a
  suspended VM counts) and marks a failed connection dead before it queues the disconnect; `kill_if_quiet` answers `expired` without any tmux
  command if its connection is not the current one or is dead, or if it waited more than `KILL_TTL`
  (10 s) in the inbox, and it widens the quiet window by the time it waited. The gateway does not
  release on a timer while the frame may still run: it waits for the answer while the connection
  lives, and after 20 s sends `sync` barriers (the agent answers in order on the same queue, so a
  barrier's answer means the close was handled). When there is no answer at all (the connection
  dropped, a timeout, a cancel after the send) the reservation stays until the session exits or the
  host comes back on a **new** connection that has sent its `hello` (the agent reconnects only after
  handling every frame of the old one, and refuses those frames). The agent also answers `expired` if
  the gateway has not acknowledged a heartbeat for more than two heartbeat intervals (the gateway may
  already have dropped the link). A 10-minute cap is the last resort; by then `KILL_TTL` has refused
  the frame. Once the frame has been written, turning automatic closing off no longer cancels that
  one close; the agent still re-checks that the session is quiet.
- The notice never promises a close as a certainty: it says the session *may* be closed after the
  grace period if it stays unused, and only if the host confirms it is idle.
- Only sessions whose source is an agent with the `kill_if_quiet/2` capability are ever closed automatically. Older
  agents, SSH, telnet and serial sessions get the notice without a closing date (no deadline is
  stored, the message does not promise a close), and a deadline whose source no longer supports the
  conditional kill is dropped without closing.

**Enforced in**: `idlesess.py` `sweep`, `_notify`, `_close`, `_eligible`, `_closable_now`, `closing_source`, `_host_active`, `close_deadline`, `save_policy`, `last_activity`; `core.py` `[hub]` `_idle_activity`, `[agent]` `kill_if_quiet`, `_await_kill_reply`, `can_kill_if_quiet`, `parse_caps`; `agent/ptyd.py` `session_activity_reason`, `tmux_kill_if_quiet`, `quiet_kill_branch`, `tmux_probe_format`, `pty_output_pending`, `Agent._own_child_running`, `Agent._frame_age`, `Agent._reader`, ops `kill_if_quiet`, `sync`; `api.py` `[ws]` `browser_ws`, `shared_ws`; `alert_history.py` `record_required`.
**Tests**: `session_idle`, `agent_v62`.

<a id="inv-14"></a>
## INV-14: a protected volume never opens without its own key, and never falls back to the old one (3.8)

**Rule** (phase 1 of [ENCRYPTION-AT-REST.md](ENCRYPTION-AT-REST.md) §8: the keys, backups,
snapshots and the boot; session recordings are encrypted only when the operator opts in with
`WEBTERM_TX_RECORDINGS=1`, §12.11, and then the erasure bullet below applies).
- Once a data volume has a key manifest (`keys.wtk`), every boot needs exactly the master key it
  was protected with. A missing, wrong or divergent key, an invalid envelope or a tampered manifest
  stops the boot **before** any clean-up, staged-restore apply, schema change or writer, and the
  data directory is left as it was (only the empty lock files `.lock` and `.maint.lock` may be
  created). Nothing ever falls back to
  `data/secret`, to the in-volume key or to another source.
- A 3.7 volume with **no** key source configured boots exactly as before (legacy state): the
  only difference from 3.7 is in the preflight, which adds the two empty lock files; after it,
  the boot makes 3.7's own writes (staged-restore apply, schema, clean-up). Upgrading the image
  changes nothing else until the operator provides a key. Supported 3.7 layouts: `secret` + the
  database, with `transcripts/` and `backups/` as plain directories or as symlinks to another
  disk (a `transcripts/` symlink boots legacy with a warning, but is not migrated: make it a plain
  directory first). Refused, even without a key: a database without `secret`, a `secret` that is
  not 32 bytes, any name of the new format (`*.wt*`, `.restore`, `master.key`…) or a symlink
  target that cannot be listed. A resolved key source (an env variable, or a key file at the
  default mount path) means migration, whether or not the operator edited `.env` recently.
- A configured key migrates a 3.7 volume once; the old 32-byte key becomes `FK_legacy` only after
  it has been proven on the database. The proof is **at least one stored encrypted value decrypts
  with it** (Stefan's decision, 2026-11-24: one value is enough; the others are not checked one by
  one). The inventory behind it is complete: every row of every `*_encrypted` column and every
  `app_settings` value (JSON at any depth) is classified, without a row limit; only decryption has
  a budget. A database with encrypted values none of which decrypts is refused (a foreign key file
  never becomes `FK_legacy`); a database with no encrypted value at all is eligible. Refused as
  well: a non-empty WAL or hot journal (the probe cannot see it: stop the 3.7 gateway cleanly
  first), any `FK:` value next to a 3.7 `secret` (a mixed set), a value that looks encrypted but
  is not a token, an inventory over the hard cap. A staged 3.7 restore must be complete and its
  own `secret` must prove its own database before anything is touched; it is then applied under
  the old key and migrated in the same boot. The same proof, on the archive's own database, gates
  every restore of a pre-3.8 archive before anything is published: the explicit legacy import
  onto a protected volume, and a 3.7 restore onto a pre-3.8 volume. Both go through one pipeline:
  the route is decided by the archive's **inner** format (a `.wtbk` holding a 3.7 tar is a 3.7
  archive) and the target's policy, the same way in `verify` and in staging (so the verdict comes
  before the app is stopped); one strict reader refuses duplicate, non-canonical (`./`, `//`,
  `..`, absolute) and case-only-colliding names; and the staging proves the exact pair it
  publishes (the staged database with the staged key) again right before publishing.
- Once a boot has started to change the volume (a 3.7 restore applied, a key file published), it
  keeps the data-directory lock until the process exits, on every error path, and reports the
  failure as `operation-incomplete`, never as a preflight refusal.
- A new, empty volume needs an external key, or `WEBTERM_KEY_IN_VOLUME=1` (reduced protection,
  shown as such). One process at a time on the keys: the gateway and `app.admin vacuum` hold the
  same lock on the data directory (`.lock`). The break-glass admin commands that change only
  database rows (`passwd`, `disable-2fa`, `logout-all`, `promote`, `sso-only`, `enable`) run while
  the gateway holds that lock, as in 3.7: they never open, write or publish key material (Stefan's
  decision, 2026-11-24). They use a maintenance connection that never creates the database, runs
  no schema step and changes no journal mode (a schema whose fingerprint — columns with types,
  NOT NULL, primary keys, DEFAULT, COLLATE and CHECK clauses, table CHECKs and options, every index
  with its key and auxiliary columns, sort order and collation, foreign keys, triggers, views —
  differs from the code's is refused, and no connection stays open; the fingerprint is taken on
  the connection the command then uses, inside one read transaction), and take `.maint.lock` shared (both
  lock files are `0600`, owned by the service user, so no other local user can hold them); the boot holds it exclusively through the preflight, a restore, a
  migration and the schema step, so an admin command is refused (not queued) during those. A new
  admin command that writes an encrypted value must open the keyring read-only or take the lock.
- Every backup and snapshot of a protected volume is a `WTS1` container that needs the key held
  apart from the data; it never contains the master key or the old key in clear. Older 3.7 backups
  that do hold the old key are listed in System health until they are deleted.
- Stored secrets name their key: values written on a protected volume carry the `FK:` prefix and
  decrypt only with `FK`; unprefixed values decrypt only with `FK_legacy`. A value that names a key
  the process does not hold is an error, never a retry with another key.
- A pre-3.8 image is never started on a migrated volume: the host scripts check the `/data` mount
  compose will actually start (its effective volume name or bind directory), refuse a divergent
  `WEBTERM_VOLUME`, a remapped mount, an unknown mount or an unreadable config, and any mount they
  do not model (`volume.subpath`, a volume whose `driver_opts` change its device, non-default
  bind propagation / SELinux options, `consistency`, a read-only `/data`); a bind mount is
  checked only with a local Docker daemon (unix socket). Everything runs on the checked image's ID,
  and right before starting the same plan is checked again and compose's `services.app.image`
  must resolve to that same ID (a pull that re-points the tag in between = refusal). The start
  itself uses that ID (`WEBTERM_IMAGE=<sha256 ID>` for the `up` call only, `--pull never
  --no-build`), so a tag re-pointed after the last check changes nothing; an `app` service with
  `build:` or a `pull_policy` other than missing/never is refused, and `upgrade.sh` installs a
  pre-3.8 target only by digest. The gateway's data directory must be `/data`: a pre-3.8 target
  whose effective `WEBTERM_DATA_DIR` (the service environment as compose resolves it, else the
  image's own ENV) is anything else is refused. One lifecycle
  operation runs at a time (`.deploy.lock`, per install directory: one kit per volume). An
  image without a version label is of an unknown version unless the operator declares it 3.8.
- A host-side restore reports one of three outcomes: committed (the flag published and flushed),
  refused before any change, or uncertain; only the first two restart the app.
- **An erasure on any authentic branch wins** (owner decision, 2026-11-26). An erased recording
  never becomes readable again: an erasure seen in any authentic copy of the erasure journal (on
  the volume, in a backup, or at any backup destination, on any branch of a fork) is applied at
  once (the recording's key destroyed, a durable erase intent kept) and survives restarts and
  restores. While the erasure history is unproven or forked, the affected recordings stay
  quarantined and nothing lifts that automatically; only a proof that reaches every known head, an
  audited Owner resolution that adopts a branch containing every seen erasure, or the audited
  retirement of a destination (which keeps its erasures) can. A running server checks its
  destinations on every janitor pass: a newer authentic journal there is adopted at once (an old
  server sharing a destination with a newer one loses the erased recordings within one pass), a
  fork is recorded as a conflict, and a newer object that cannot be authenticated quarantines
  every recording with a critical System health alarm. Owner recovery reads are one at a
  time, audited, and never available for a recording whose key was destroyed.
- Limits (stated, not hidden): until SQLCipher ships, the database file and its WAL are outside
  this rule; a rollback of the whole volume to a 3.7 copy is a genuine 3.7 volume; the forward-token
  HMAC keeps its key derived from `FK_legacy` until the re-encryption job exists.

**Enforced in**: `keys.py` `boot`, `classify`, `resolve_master_key`, `migrate_legacy`, `open_protected`, `acquire_lock`, `acquire_maint_lock`; `bootkeys.py` `prepare`, `check_legacy_staging`; `legacyvault.py` `prove_legacy_key`, `legacy_inventory`; `backup.py` `prove_legacy_secret`, `verify_legacy_import`, `verify_legacy_volume`, `restore_route`, `_extract_legacy_strict`, `StageProgress`; `hostops.py` `cmd_stage`, `_route`; `db.py` `connect_maintenance`, `_schema_of`, `_table_ddl`, `_conflicts`; the host scripts deploy.sh, rollback.sh and upgrade.sh (guard_pre38, render_checked, guard_recheck, up_checked: one identical block, shell, not scanned by the anchor test); `main.py` `lifespan`; `security.py` `init_crypto_keyring`, `decrypt_secret`; `backup.py` `set_boot_protected`, `volume_kind`, `raw_key_copies`; `admin.py` `NEEDS_LOCK`, `DB_ONLY`; `syshealth.py` `c_crypto_protection`, `c_crypto_legacy_copies`; `erasure.py` `_record_conflict`, `observe_destinations`, `_adopt_locked`, `_quarantine_ahead_locked`, `resolve_conflict`, `_release_check`, `_journal_recovery_proof`, `decide_restore`, `try_prove`, `boot`.
**Tests**: `boot_keys`, `keys`, `backup_protected`, `snapshot`, `host_backup_script`, `deploy_script`, `upgrade_script`, `schema_history`, `erasure`.

<a id="inv-15"></a>
## INV-15: the published snapshot is current truth from this instance only (3.9)

**Rule** (event publishing over MQTT, [EVENT-PUBLISHING.md](EVENT-PUBLISHING.md) §12.3; phase 1
of §18 enforces the hold and the connection gate, phase 2 the snapshot and the retirement handoff,
phase 3 the event payloads and the queue).
- A restored or moved instance (a restore receipt, another installation id or origin) does not
  connect to the broker until an Owner, after re-auth, confirms it replaces the original or
  declares it a copy (new deployment id, publishing off). Every boot re-derives the hold from the
  receipt and the binding; nothing is remembered across processes. While held there is no socket
  to any broker at all: no status, Will, snapshot, test, retirement or event. One gate is consulted
  before any socket is opened, on every path (supervisor, test, reconnect, retirement), with no
  bypass, tests included. The receipt is written where a restore becomes irreversible (the
  protected journal's `committed`, the legacy apply after its durable copies), bound to that apply;
  an oversized or malformed receipt holds with a stable identity, an unreadable one holds and cannot
  be decided until it is repaired by hand. A wrong-key boot (INV-14) neither reads nor writes it.
- A copy wipes the inherited route credentials before it can connect (publishing off, a disabled
  settings row that wins over env activation, the collision latches cleared). Restored retirement
  intents never run on their own: every hold decision turns a restored `pending` handoff into
  `restored` (manual clean-up only) and wipes its credentials in the decision's commit; a copy voids
  every handoff. A handoff created under another deployment id never runs, nor does the route
  after it. A move or a disable commits the new route and the handoff (frozen old destination,
  `*_encrypted` credentials) in one FULL transaction; the result and the credential wipe commit
  before the new route connects; route saves are refused while one is pending.
- The snapshot comes only from observations of the running process (and the producers' own
  last-result records, qualified by their schedule / target identity). Absence means healthy only
  for a family marked `observed` and `complete`, which requires every subject of a successfully
  refreshed authority accounted for with a fresh observation, no overflow, no lost or unlisted
  observation and nothing dropped by the bounds; `unknown` never closes anything; nothing
  previously published is replayed to the broker. Every incarnation is committed to the lineage
  (FULL) before this process's first connect; a failed commit means no connection.
- Payloads (events, status, links) carry only the allowlisted typed fields of their kind, built
  from typed producer arguments (never the email text), gated by the metadata switches before
  title, link and fields are rendered (account emails and client IPs off by default, host names
  on): never a secret, credential, remote error text, raw User-Agent or terminal content; the
  scrub over the encoded payload refuses a payload otherwise. An event is captured independently
  of per-user preferences, rendered at send time under the current switches, bound to the
  destination it was captured for (a move drops it, nothing is queued while held, disabled or in
  collision) and retried with the same `eid` and never past its 24 h expiry.
- A second writer on the same deployment id is not prevented. It is detected only where it is
  observed: by the broker (client-id takeover, or a client id the account may not use) or by a
  consumer (an incarnation that does not supersede its authority). Out of scope: an identical
  raw copy of a live volume until both copies publish. Three takeovers in 10 minutes latch the
  route (persisted, cleared only by an Owner's Reconnect or a route change; a latch that cannot be
  stored still stops reconnecting in the running process).
- The bundled broker's managed source (3.9 phase 4) stores no copy of its values, only the
  destination it was saved for (`managed_dest`); every connect re-reads the files (O_NOFOLLOW,
  regular, bounded, validated like a save), so a rotation applies without a save. Files that are
  missing or invalid, or that name **another destination** than the saved one, mean **no
  connection** (a managed-destination move is a move, never a credential change); only an Owner's
  re-save resumes it, and that save records the destination it left as not retired (its credential
  is gone). A move off the managed source freezes the files' current values into the handoff.

**Enforced in**: `mqtt_api.py` `_handoff_stmt`, `_old_dest`; `mqttlink.py` `read_managed`, `load_route`, `_password_of`, `_may_connect`, `Link._connect`, `test_publish`, `clear_collision`, `_latch`, `_handoff_step`, `_retire`, `_snapshot_tick`, `_lineage`; `mqtthold.py` `derive`, `decide`, `ensure_identity`, `Writer`, `PRUNE_HANDOFFS_SQL`; `mqttevents.py` `observe`, `refresh`, `_sweep`, `_pass_ok`, `build`, `ensure_incarnation`, `supersedes`; `backup_api.py` `observe_backup_records`; `backup.py` `write_receipt`, `_legacy_apply_id`, `read_receipt`; `keys.py` `RESTORE_META_NAMES`; `mqtt_api.py` `save_mqtt`, `decide_hold`, `reconnect_mqtt`, `dismiss_retired`; `main.py` `lifespan`; `mqttqueue.py` `dispatch`, `fields_of`, `render`, `capture`, `bind`, `take`, `requeue`; `email_alerts.py` `_fire`; `mqttlink.py` `_events_tick`, `_bind_queue`, `_status_name`.
**Tests**: `mqtt_events`, `mqtt_link`, `mqtt_contract`, `mqtt_settings`, `backup`, `backup_protected`, `boot_keys`.

<a id="inv-16"></a>
## INV-16: a signed launch signs in only to an account linked to it by hand, never an Owner

**Rule** (the signed launch, "Open terminal" from an external control plane such as Kolokat,
[SIGNED-LAUNCH.md](SIGNED-LAUNCH.md), owner decisions D1–D4 of 2026-12-22 and the review fixes).
- A launch maps an external identity (`iss` + `sub`) only to the account that identity was
  **linked to by hand**. There is no match by email and no account created at launch; an unlinked
  identity gets the same refusal as a bad signature. Whoever holds the launcher's private key must
  not be able to sign in as someone who never linked (D2).
- **Linking starts only in EverShell**: the signed-in person re-authenticates in Settings, the
  server binds a single-use nonce (≤10 min) to that account **and that web session**, and the
  launcher must return it signed (`act: link`, `link_nonce`) to the same browser session. A launch
  link received from someone else can never link their identity to your account (the earlier
  "confirm after sign-in" dialog could be phished).
- **Owners are never launched or linked**: checked at every launch, at the continue / second-factor
  step and when linking starts and finishes. Owner-level means Owner @ all, Owner on any scope, or
  any binding with an Owner-only permission. A leaked launcher key never yields an Owner session (D1).
- A launch that **creates** a session never sets the cookie straight away: the page first says which
  account and issuer it signs in as and waits for Continue, or asks the account's TOTP / passkey
  when it has one (D3). Both use a single-use server ticket. An existing session of the same
  account is reused; a session of **another** account in the same browser is a refusal, said by name.
- The assertion is single-use (`jti` claimed by insert), lives at most 60 s, is `EdDSA` only, and
  the trusted keys and the link URL come from the environment or a file, never from Settings (D4).
  Every refusal of an assertion is the same `401 launch.invalid`; the real reason goes only to the
  audit log. The browser takes the host to open only from the server's answer, never from the
  unverified assertion.
- A launch only signs in. Roles, step-up on *Require 2FA* hosts (INV-04, INV-06) and re-auth for
  secrets apply unchanged.

**Enforced in**: `launch.py` `verify`, `claim_jti`, `linked_account`, `owner_level`, `factors`,
`new_link_nonce`, `take_link_nonce`, `new_factor_ticket`; `launch_api.py` `_account_ok`,
`_other_account`, `_finish_link`, `launch_signin`, `launch_verify`, `launch_link_start`.
**Tests**: `signed_launch`.

<a id="inv-17"></a>
## INV-17: a folder binding never covers subfolders; only an explicit subtree binding does

**Rule** (3.13, folders as a tree). Folder names may nest with `/` (`kolokat/project-x/nodes`), and
the sidebar shows them as a tree, but access follows the scope kind, never the display:
- A `folder X` binding (role, SSO mapping or token scope) covers hosts whose folder is **exactly**
  `X`. It never covers `X/Y`. Bindings made before 3.13 kept that meaning, and an upgrade must not
  widen them silently.
- Only a `subtree X` binding covers `X` and every folder under it, compared **segment-wise**: `X/Y`
  is under `X`, `XY` is not. It also covers subfolders created later.
- A `subtree` value must be canonical (no empty part, no leading/trailing `/`, no `.`/`..`, no
  control characters, at most 120 characters); a non-canonical value read from the database covers
  nothing. The host's folder is compared as stored, so an odd legacy name (`/X/Y`) can only fail to
  match, never match more.
- **Granting** (no escalation, also for SSO group mappings and token roles): you may grant over
  `subtree X` only if you hold the role's permissions at `all` or through a `subtree` binding on `X`
  or an ancestor of `X`. A `folder X` binding is not enough, because the grant would also reach
  subfolders you do not hold. Holding `subtree X` lets you grant `folder X/Y` and `subtree X/Y`.
- The root folder of an integration token uses the same helper, so "under the root" means the same
  thing everywhere.

**Enforced in**: `authz.folder_in_subtree`, `authz.Binding.matches`, `authz.normalize_scope`,
`authz._scope_perms`, `hostmodel.norm_folder`, `hosts_api._integration_reachable`.
**Tests**: `folder_tree`.
