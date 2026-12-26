# Alerts — email and webhook (Settings → Alert delivery)

Get told when something happens that you would otherwise only find in a log: an IP locked
out, a login from a new place, a host that stopped reporting, a disk filling up, a backup
that keeps failing. WebTerm sends the same alert to two independent channels — **email
(SMTP)** for the archive and a **webhook** (Slack, Discord, Mattermost, Teams or any JSON
endpoint) for reacting. Configure either, both or neither: with nothing configured every
alert is a silent no-op on the external channels.

Every alert is **also kept in the app**, whether or not a channel is configured: the bell
next to the sidebar search shows the unread count and opens the history (see
[In-app history and per-event preferences](#in-app-history-and-per-event-preferences)).

A third, optional destination is a machine one: **event publishing over MQTT** (3.9) puts the
current alert state and the security events on an MQTT broker for Home Assistant, Node-RED,
[Klopot](design/KLOPOT-MQTT-INPUT.md) or your own scripts — see
[Event publishing (MQTT)](#event-publishing-mqtt).

Alerts are deliberately **rare**. There is no email per failed login (that would be a
mail-bombing vector) — only the signals worth reading, each throttled so a persistent
condition stays one message, not a stream.

## Channels: email and webhook

Both live in **Settings → Alert delivery**, under *Email alerts (SMTP)*.

**Email.** Fields: SMTP host, port (default 587), user, password, *From*, *To*, and *Use
STARTTLS*. An email is sent only when **host, From and To** are all set; the user is
optional (no `login` when it is empty). Mail goes out through a plain SMTP connection
(15 s timeout), upgraded with `STARTTLS` when the box is ticked — and STARTTLS **verifies
the server certificate** (hostname + CA), so a self-signed relay fails. **Port 465** uses
implicit TLS (SMTPS) instead — the connection is TLS from the first byte, with the same
certificate check, and the STARTTLS box is ignored (since 3.5.2). The subject is prefixed `[EverShell] `.

**Webhook.** One URL, independent of SMTP (works with no mail server at all). It must be
`http://` or `https://`; private-network addresses (a Mattermost in your LAN) are fine,
the cloud metadata addresses (`169.254.169.254`, `metadata.google.internal`,
`fd00:ec2::254`) are refused. Every alert is POSTed as JSON (`Content-Type:
application/json`, `User-Agent: WebTerm`, 10 s timeout):

```json
{
  "text":    "[EverShell] <subject>\n<body>",
  "content": "**[EverShell] <subject>**\n<body>",
  "subject": "<subject>",
  "body":    "<body>"
}
```

`text` is what Slack and Mattermost display, `content` is what Discord displays, and
`subject`/`body` are there for your own consumers. There is no Teams-specific card format:
Teams (or anything else) receives the same JSON and shows it only if it reads `text`.

**Saving.** Any change to these fields — including the webhook — asks for your **account
password** (the SMTP server carries the email confirmation codes, and the webhook sends
data out, so both are exfiltration targets for a stolen cookie). Saving without changes
does not ask. The SMTP password is write-only: leave the field empty to keep the stored
one; it is stored encrypted.

**Test.** *Send test email* first **saves** the form (so it tests what you typed, not the
old config), then sends a test message synchronously and shows the SMTP error if it fails.
*Test webhook* (shown when a webhook URL is set, since 3.5.2) does the same for the
webhook: it saves, posts a test alert and shows the error if the POST fails.

**Delivery status.** Under the buttons the tab shows the last email/webhook **sent** and
the last one that **failed** (with the error), persisted by the gateway. A failure newer
than the last success is shown in red. This is how you notice an SMTP relay that died
months ago — delivery itself is best-effort and never blocks the action that triggered it.

## Events

Every alert goes to both channels (whichever are configured). Throttles are in memory, per
key, so a gateway restart resets them.

| Subject (after `[EverShell] `) | Fires when | Throttle |
|---|---|---|
| IP blocked after failed login attempts | An IP reaches the failed-auth cap and is locked out (15 min lockout). Only real IPs, not per-account internal counters. | 1 per IP / 15 min |
| New login on your account | Successful login from an IP never seen for this account. | none (first time per IP only) |
| A new device attached to a live session | Someone attaches to a live session from an IP not seen on a successful login for the account, or a guest attaches through a share link. | 1 per IP / 15 min |
| Security change: … | Account created; automation token created (name + scopes); group enrollment token created; TOTP enabled / disabled; passkey enrolled / deleted; SSH host key re-pinned for a host; account password and/or email changed (3.5.2). **Roles & SSO (3.6.x):** a role granted / removed / expired (and a *your access changed* notice to the affected account); a custom role created / edited / deleted; an SSO group→role mapping created or deleted — a `*` mapping or one carrying Owner-level power is **critical**; a `WEBTERM_OIDC_ROLE_MAP` entry granting `owner` refused at startup (critical); the last permanent Owner kept during an SSO/SCIM sync; a host marked / unmarked a **crown jewel** or a confirmed grant over one; a TLS certificate renewed from the server. **SCIM (3.6.11):** a provisioning token created / rotated / revoked / enabled; an account disabled or reactivated by the IdP; a repeated SCIM auth refusal (critical); an existing account adopted. | none |
| A 2FA-protected host was unlocked | Step-up passed on a host marked *Require 2FA*. | 1 per host+IP / 15 min |
| Public replay link created | A [replay link](FEATURES.md#replay-links) to a closed session's recording was created (expiry, masking on/off, IP). Goes to the creating account only. | none |
| Your replay link was opened | Someone opened (played or read as text) one of your replay links; IP + browser. Goes to the creating account only. | 1 per link / 10 min |
| SSH deploy key DEPLOYED / REVOKED: source → target | A deploy key was added to or removed from a target's `authorized_keys`. | none |
| SSH host key changed — connection refused | An SSH-direct or SSH-jump target offered a host key that does not match the pinned one; the connection was refused. | 1 per host / 15 min |
| Agent rejected: relocation/cloning attempt | A pinned host's agent token was used from a different machine; refused. | 1 per host / 15 min |
| Agent reconnected from a new IP | An agent reconnected from a different IP — only on hosts **not** pinned to a machine (on pinned hosts the change is only logged). | 1 per host / hour |
| A host auto-enrolled into the fleet | A new host registered itself with a group enrollment token. | 1 per group / 10 min |
| [host] host offline | An agent host has not sent a heartbeat for more than 90 s. If the agent reported an uninstall first, the subject is *host offline after an uninstall report* — the alert is never suppressed, only reworded. | once per outage (persisted) |
| [host] host back online | The host reports again **and** an offline alert had been sent. | once per outage |
| [host] CPU / memory / disk at N% (threshold T%) | See [Resource thresholds](#resource-thresholds). | 1 per host+metric / 30 min, plus hysteresis |
| [host] … back to N% | The metric dropped to threshold − 10 points. | — |
| Gateway disk is filling up (N% free) | The gateway's data volume has less than 10 % free (checked every minute). | 1 / 6 h |
| The signing key is locked — agents are NOT updating | The encrypted agent signing key is locked since the last restart **and** at least one agent is on an older version (checked daily). | 1 / 12 h |
| Agent: update REFUSED (code) | An agent refused a signed update, or the gateway refused to push one because `ptyd.py.sig` is missing. | 1 per host / 6 h |
| Off-host backup is FAILING (provider) | The scheduled upload to the off-host destination failed **2 or more times in a row**. | 1 / 12 h |
| Scheduled backup is FAILING | The scheduled local snapshot itself failed (disk full, DB locked, read-only volume). | 1 / 12 h |
| TLS certificate for NAME expires in N days / has EXPIRED / Traefik serves its DEFAULT certificate / does not cover that name | The certificate Traefik serves for the app domain, the forward wildcard or Authentik (checked daily and on **Check now**, Settings → Network & certificates): under 14 days (warning), under 3 days (warning), expired, default or wrong certificate (critical). See [TLS certificates](INSTALL.md#tls-certificates-monitoring-and-renewal). | 1 per threshold per certificate (persisted across restarts), plus one "OK again" |
| System health: … | A [System health](INSTALL.md#system-health) check (3.6.8) crossed into warning or critical — e.g. a failing SSO probe, a stuck signing key, no break-glass Owner, a backup that stopped running — or recovered; and when an Admin mutes a check, a *muted by …* notice to the Owner. The alert carries the same text the panel shows. | per check: on the transition, a daily reminder while still critical, and once on recovery |

The offline sweep runs every 60 s from the session reaper, which waits ~3 minutes after
gateway start so reconnecting agents are not reported as down. Only **agent** hosts are
swept; SSH, telnet and jump hosts have no heartbeat and never raise offline alerts. A host
that has never connected is not "offline". The "already notified" flag is stored on the
host, so a gateway restart does not re-send alerts for hosts that are still down.

Not an alert channel: one-time email confirmation codes go to the **account's** address,
synchronously, and never to the webhook.

## Resource thresholds

Under **Settings → Alert delivery → Resource alerts**: three percentages, **CPU**, **RAM**
and **Disk**, default **90** each, `0` disables that metric, accepted range 0–100. They
apply to every agent host (there are no per-host thresholds) and are evaluated on each
agent heartbeat (every 30 s) from the metrics the agent reports: CPU %, used/total memory,
used/total disk.

- **CPU must stay above the threshold for 3 heartbeats in a row** (about 90 s), so a short
  build spike does not alert. RAM and disk move slowly and alert on the first reading at
  or above the threshold.
- **Single alert.** Once an alert fires for a host+metric, nothing more is sent while the
  value stays high.
- **Recovery.** When the value drops to **threshold − 10 points** or lower (e.g. ≤ 80 % for
  a 90 % threshold), a *back to N%* message is sent and the metric re-arms. A value
  hovering between 80 and 90 neither re-alerts nor recovers — that margin is the
  hysteresis that stops flapping.
- On top of that, at most one threshold alert per host+metric every **30 minutes**.

Saved thresholds take effect at once (the gateway's 30 s cache is invalidated on save).
The breach state is in memory: after a gateway restart a host still above the threshold
alerts once more.

The **gateway's own disk** is separate and not configurable: under 10 % free on the data
volume raises *Gateway disk is filling up*, at most every 6 h.

## Muting

Muting is **per host, for offline alerts only** — it silences *host offline* and *host
back online* for that host. It does not mute threshold, security, update or any other
alert, and there is no global mute other than clearing the channels.

- In the sidebar, the bell next to an **agent** host toggles it: 🔔 (visible on hover) =
  offline alerts on, 🔕 (always visible) = muted. Use it for a machine you switch off on
  purpose.
- **Muting a host that has *Require 2FA* asks for a step-up** — lowering monitoring of a
  protected host must not be possible with just a stolen cookie. Un-muting never does.
- **Un-muting re-arms** the alert: a host that is still offline alerts again on the next
  sweep, so you learn it is still down rather than staying silent by inertia.
- While muted, a host coming back online sends no *back online* message either.

## In-app history and per-event preferences

Since 3.5.11 every alert that is emailed (or would be, if SMTP were set up) is also stored in
the gateway database, so an instance without SMTP or a webhook still shows *a new login*, *a
host went offline* or *a backup is failing*.

**Where.** The bell next to the sidebar search (on a phone: in the menu drawer). The badge is
the number of unread alerts and the button's accessible name says it too (*Alerts — unread:
3*). The panel lists the newest first, with severity (icon + word: *Critical*, *Warning*,
*Info*, *Resolved*), how long ago, the event type, a link to the host when the alert is about
one, and the full text under *Details*. *Mark all read*, *Clear* (asks first) and *Unread
only* act on **your** history only. Opening an alert's details marks it read; nothing is
marked read just because the panel was opened. The count refreshes every 60 s while the tab is
visible (no polling in a background tab).

**On a phone** the bell is inside the drawer, so since 3.5.15 the menu button (☰) that opens
it carries the same indicator — a dot with the count — and its accessible name includes it
(*Open host list — unread alerts: 3*). It reads the same shared counter as the bell: one poll
per page, however many buttons show it.

**Language.** The email and webhook are always in English. Since 3.5.15 the in-app panel shows
each alert in the interface language (English or Romanian): with every alert the gateway
stores a stable message key and its parameters (host, IP, values — passed through the same
redaction as the text) next to the English text, and the panel renders the translation.
Alerts recorded before 3.5.15, and any key this UI version does not know, keep showing the
stored English text.

**Who sees what** (by role, since 3.6 — [ROLES.md](ROLES.md)):

- events about **one account** (sign-in from a new IP, a new device attached to a live
  session, password / email / 2FA / passkey changes, unlocking a 2FA-protected host, replay
  links created / opened, "your access changed") go to that account only;
- events about **one host** (offline, thresholds, host key changed, deploy keys, agent moved,
  auto-enrolment) go to every account that can **see that host**;
- instance events (new accounts, tokens and role changes, backups, the gateway's disk and
  signing key, lockouts) go to accounts with **security.view** — Owners and Admins over all
  hosts.

Each account keeps its own read/unread state. A single-Owner install sees exactly what it saw
before.

**Retention.** The last **500 alerts per account**, for at most **30 days**; older rows are
dropped when a new one arrives. Deleting an account deletes its history and preferences. The
text is the same as the email, with tokens, `password=`-style values, credentials in URLs and
private keys redacted — and so are the message parameters stored for the translated view.

**Per-event preferences** (Settings → My notifications → *Alert events*). For each event type,
per account:

| Toggle | Default | Effect |
|---|---|---|
| **Email** | on | the email **and** the webhook for that event |
| **In app** | on | whether the event is added to your history |

The email goes to one instance-wide inbox (`smtp_to`), not to each account, so: an
**account** event follows that account's choice; a **fleet** event is sent when **at least
one** account still wants it — one account cannot silence an alert another administrator
relies on.

**Security events stay in the history.** For *sign-in from a new IP*, *new device attached*,
*account changes*, *replay link created*, *new account / token / host key re-pinned / shares revoked*, *SSH deploy
key*, *SSH host key changed*, *agent cloning refused* and *auto-enrolled host*, the in-app
toggle is locked on. Their email can be turned off, with a warning: if someone takes over the
account, turning off the email is the first thing they would do — the history is the trace
that remains. *IP blocked* and *2FA host unlocked* are security-relevant but frequent and
expected, so they can be turned off completely.

API (signed-in browser session only — automation tokens get 401, like the rest of the
account API): `GET /api/alerts?limit=&before=&unread=` (each item also carries `msg_key` —
`null` on older rows — and `msg_params`), `GET /api/alerts/unread`,
`POST /api/alerts/read` (`{"ids": [..]}` or `{"all": true}`), `DELETE /api/alerts`,
`GET` / `POST /api/alerts/prefs` (`{"prefs": {"host_offline": {"email": false, "inapp": true}}}`).
Clearing and preference changes are in the audit log; marking as read is not (noise).

## Event publishing (MQTT)

**Settings → Alert delivery → Event publishing (MQTT)** (3.9). Off by default. It publishes to an
**MQTT 5** broker over **TLS only** (`mqtts://`, certificate verification always on), and EverShell
**never reads anything back**: it never subscribes, so nothing a broker or another client sends can
change what EverShell believes. Design: [design/EVENT-PUBLISHING.md](design/EVENT-PUBLISHING.md);
the Klopot consumer: [design/KLOPOT-MQTT-INPUT.md](design/KLOPOT-MQTT-INPUT.md); the payload schema:
[design/evershell-mqtt-v1.schema.json](design/evershell-mqtt-v1.schema.json).

### What is published

Three topics under `<prefix>/<id>/` (prefix default `evershell`, up to 3 segments; `<id>` is this
deployment's id, shown in the card):

| Topic | Retained | What |
|---|---|---|
| `…/snapshot` | yes, **expires after 180 s** | every condition that is bad right now (hosts offline, System health, backups local and off-host, TLS certificates), with per-family coverage. Republished on every change and every 60 s. |
| `…/events/<kind>` | no, QoS 1 | one-shot security and account events (table below), each with an `eid` for de-duplication |
| `…/status` | yes, with a Last Will | `online` / `offline` (reason `shutdown`, `retired` or `lwt`) — informational only |

How a consumer should read it: a condition **absent from a fresh snapshot whose family is
`observed` and `complete` has recovered**. An expired or missing snapshot means *stale* — never
*recovered*. A family that is not complete (still starting, over the 1 000-condition cap, a
producer stalled) closes nothing. Switching a family off closes nothing either: what a consumer
shows stays open until a person closes it.

Events (the switches in the card; the default is the *On* column):

| Kind | Category | On by default |
|---|---|---|
| `agent_relocation` — an agent's token used from another machine | security | yes |
| `host_enrolled` | security | yes |
| `admin_change` — instance security changes (accounts, roles, tokens, Owner grants, MQTT settings, a stored backup deleted, the backup schedule reduced, the off-host backup destination set or removed…) | security | yes |
| `ssh_key` — a deploy key installed or revoked | security | yes |
| `host_key_changed` — an SSH host key did not match (connection refused) | security | yes |
| `lockout` — an IP locked out after failed sign-ins | security | yes |
| `new_login`, `session_attach` | account | yes |
| `account_change` — password, 2FA, passkeys of an account | account | yes |
| `replay_link` (created) | account | yes |
| `replay_opened`, `host_unlocked` | account | no |
| `agent_ip_change` | hosts | no |
| `update_refused` — an agent refused an update | hosts | yes |
| `signing_locked` — the signing key is locked, agents are not updating | gateway | yes |

`events/test` (the **Test publish** button) and `events/events_lost` (how many events could not be
delivered, by reason) are always on.

**Never published:** secrets, credentials, terminal content, remote error text or raw User-Agents.
Personal data only by choice, with three **metadata switches**:

- **Host and certificate names** (on by default). While on, host names are published **exactly as
  they are**: a host named like an email address or an IP address goes out as it is. Off: ids only,
  titles say "host 12", links are empty.
- **Account emails** (off by default): off means the event carries the user id only.
- **Client IP addresses** (off by default): sign-in, lockout, enrollment source, replay.

Always published, whatever the switches: the deployment id, incarnations, host / user / link ids,
check ids, certificate-name hashes, the agent instance, SSH key and host-key fingerprints, event ids
and versions.

**What a switch change cannot take back.** A change applies to everything rendered after it:
queued events, the next snapshot (within a second) and the next status. It cannot unsend packets
already in flight, the retained snapshot and status until they are rewritten (a disconnected
instance's old snapshot expires within the 180 s lease; the old status stays until the next
connection), events consumers already received, queued or stored, or the Will of the current
connection (it never carries a name or an address).

### Setting it up

1. **Choose a broker.**
   - **The bundled broker**: `sudo ./deploy.sh --with-mqtt` (or `install.sh … --with-mqtt`)
     prepares a Mosquitto container with its own CA and three bound accounts —
     [deploy/mosquitto/README.md](../deploy/mosquitto/README.md). In the card, choose
     **Bundled broker**: nothing is copied into the database, the files are re-read at every
     connection.
   - **Your own broker**: choose **Custom broker** and enter the `mqtts://host[:port]` URL, the
     account and, for a private certificate, the CA bundle (it replaces the system trust store). The
     account needs to **publish with retain** on `<prefix>/<id>/#` (MQTT 5, QoS 1, Message Expiry)
     and nothing else; the card shows the ACL lines to paste. A Mosquitto file ACL cannot bind the
     client id `evershell-<id>` to the account; Dynamic Security (and most commercial brokers) can.
2. **Turn on *Publish events* and save.** Only an **Owner** can turn publishing on. Every change
   (including turning it off and every switch) asks you to re-authenticate and is audited and
   announced as a security change, because silencing alerts or redirecting them is an attacker's goal.
3. **Test publish** sends one `events/test` and waits up to 5 s for the broker's acknowledgement
   (*not authorized* means the account may not publish on that prefix and id).

The card shows the connection state and the live `alerts.mqtt` result of System health, the
snapshot (sequence, size, conditions, unknown, last PUBACK), families not yet complete, queued and
lost events, the broker certificate's expiry, the **deployment id** and the **current
incarnation** (copy both somewhere: a restore elsewhere asks for the incarnation).

**Reconnect** appears after a *client id collision*: another EverShell connected with this
deployment's client id. EverShell stops reconnecting (so two instances do not keep displacing each
other) until an Owner has stopped the other one and clicks Reconnect.

**Changing the destination.** Moving to another broker, prefix or id, or turning publishing off,
first **retires** the old destination: a final `retired` snapshot and an `offline, retired` status.
If that is not possible (old broker unreachable, credentials gone), the card lists the old
destination as *not retired* — also when publishing is off — with the command that clears its
retained status; dismiss it once you have cleaned up. Until the lease runs out, that broker's
consumers see the last snapshot; then *stale*, never *recovered*. One change at a time: while a
retirement is running, connection saves answer "still being retired" (the switches still save).

### Restores, copies and migrations

A restored or moved database must not publish as the original. After **any applied restore**, a
start under **another installation id** (for example after [migrating a legacy volume to a master
key](INSTALL.md#encryption-at-rest)) or under **another public address**, publishing is **held**:
nothing connects, not even a test, and `alerts.mqtt` is critical on the other channels. The card
shows the reasons and asks an Owner (re-authentication required):

- **Replaces the original** — confirm that the original instance has stopped for good, and enter its
  *current incarnation* if you have it (16 hex characters, from its card or from Klopot). Consumers
  adopt the new incarnation after a one-lease quarantine (3 minutes); without it they show a
  conflict until their operator adopts it. Normal after an in-place migration or a host move.
- **Separate copy** — a new deployment id, publishing **off**, the inherited broker credentials and
  pending retirements wiped. The original's topics are left alone. With the bundled broker, the
  broker refuses the copy until it is re-provisioned for the new id (the card shows the command).

The card suggests one (*copy* when the address changed) and never decides for you.

### Health

`alerts.mqtt` in System health is critical when publishing is on but held, disconnected for more
than 5 minutes, refused by the broker, in collision, or the bundled broker's files are missing or
moved; it warns for an old destination not retired, families incomplete for 10 minutes, event
losses, a broker certificate expiring within 30 days. Every message and what to do:
[RUNBOOK.md](RUNBOOK.md#event-publishing-mqtt-alertsmqtt). Environment variables:
[CONFIGURATION.md](CONFIGURATION.md#event-publishing-mqtt-39).

## Configuration via environment

Everything in the tab can also be preset from the gateway environment (`/opt/webterm/.env`,
passed through by the compose files). Values saved in the UI are stored in the database
and **take precedence**, field by field:

| Variable | Default | Notes |
|---|---|---|
| `WEBTERM_SMTP_HOST` | empty | Empty = no email. |
| `WEBTERM_SMTP_PORT` | `587` | |
| `WEBTERM_SMTP_USER` | empty | Empty = send without SMTP AUTH. |
| `WEBTERM_SMTP_PASSWORD` | empty | Also `WEBTERM_SMTP_PASSWORD_FILE`. |
| `WEBTERM_SMTP_STARTTLS` | `1` | `1`/`true`/`yes` = on, anything else = off; empty = default (on). |
| `WEBTERM_ALERT_FROM` | `WEBTERM_SMTP_USER` | Sender address; empty falls back to the SMTP user. |
| `WEBTERM_ALERT_TO` | empty | Recipient (the instance's alert mailbox). |
| `WEBTERM_ALERT_WEBHOOK` | empty | Also `WEBTERM_ALERT_WEBHOOK_FILE` — the URL is itself a secret. |

**`_FILE` variants.** For the two secrets, a non-empty `WEBTERM_X` wins; otherwise, if
`WEBTERM_X_FILE` names a readable file, its contents (trimmed) are used. A missing or empty
file means "unset", not an error. This keeps the secret out of the container's
`Config.Env`. `docker-compose.prod.yml` already sets `WEBTERM_SMTP_PASSWORD_FILE=/run/secrets/webterm_smtp_password`;
it does **not** set `WEBTERM_ALERT_WEBHOOK_FILE`, so to use that one add it (and the
secret mount) yourself, or set the webhook in the UI.

**Precedence details** (once the form has been saved, every key exists in the database):

- host, port, From, To and webhook: a non-empty UI value wins; an empty one falls back to
  the environment;
- user and STARTTLS: the UI value wins even when empty/off;
- password: the stored (encrypted) UI password wins; with none stored, the environment
  value is used.

So clearing a field in the UI does not necessarily disable it — if the same variable is set
in `.env`, the environment value comes back. Remove it from `.env` (and redeploy) too.

## Task notifications

Separate from the admin alerts above, **task notifications** are a **per-browser** convenience
(Settings → My notifications → *Task notifications*, like the terminal renderer or theme). They tell you a
long task finished **while you weren't watching** — the tab is in the background, or another split
pane is focused. Nothing is sent when you are looking at the pane.

Two triggers:

- **A failed command.** When a shell command returns a **non-zero exit code** after running longer
  than your threshold (default 30 s), you get a notification. Success is deliberately silent — otherwise
  every `ls` would ping you — which is why the threshold and the exit-code filter exist. This needs
  shell integration on the host (OSC 133; it is enabled automatically, see
  [GUARDRAIL.md](GUARDRAIL.md)). A one-shot agent run (`claude -p …`) that exits non-zero counts here
  too.
- **An explicit notification from a program.** Any program can raise a titled notification with the
  **OSC 777** escape (`notify;<title>;<body>`, the format rxvt/WezTerm/Ghostty use). These always fire
  (the program asked for it), still only while you're away. This is how an **interactive agent** —
  which stays in a REPL and never returns an exit code per turn — signals "done".

### Getting an agent to notify you (Claude Code Stop hook)

Add a `Stop` hook that prints OSC 777 to the terminal. Create `~/.claude/hooks/notify-webterm.sh`:

```bash
#!/usr/bin/env bash
# WebTerm task-done notification via OSC 777 (writes straight to the terminal).
body="${1:-task finished}"
if [ -n "$TMUX" ]; then
  # tmux: wrap in DCS passthrough with ESC doubled (WebTerm panes allow passthrough)
  printf '\033Ptmux;\033\033]%s\007\033\\' "777;notify;Claude Code;${body}" > /dev/tty
else
  printf '\033]%s\007' "777;notify;Claude Code;${body}" > /dev/tty
fi
```

and register it in `~/.claude/settings.json`:

```json
{ "hooks": { "Stop": [ { "hooks": [ { "type": "command", "command": "~/.claude/hooks/notify-webterm.sh" } ] } ] } }
```

The `Notification` hook (Claude is waiting on a permission prompt) can use the same script with a
different body, so you're pinged when approval is pending while you're away.

### Two layers: in-app, and to a closed phone

The toggle above (**while the app is open**) uses the **browser's Notification API**: it arrives while
the WebTerm tab or installed PWA is open, **including in the background**, but not when the phone is
locked or the app is swiped away. It is a **per-browser** preference and its payload, being local to
your own browser, may include a short command snippet.

Under it, **"Also push to this device (even when the app is closed)"** turns on **Web Push**. This one
is driven by the **server**: the gateway's session hub scans the stream even with no browser attached
(`core.SessionHub._detect_task_event`, OSC 133 `C`→`D`), so when a command fails after your threshold
it sends a push that reaches a **locked phone / closed app**. On iPhone this works **only** when WebTerm
is added to the Home Screen (iOS 16.4+), and the permission must be granted from a tap — which is why
the toggle subscribes on click.

Because a Web Push payload travels through the vendor's service (Apple/Google/Mozilla), it is always
**generic** — `Task failed · exit N · host` — and **never** carries command text or terminal output;
the detail stays in-app. The server signs with a **VAPID** key kept at `DATA_DIR/vapid.key` (generated
once, `0600`, like the agent signing key); if it is missing or unreadable, Web Push is simply disabled
and the toggle does not appear (fail-closed). Subscriptions are per account and per device; they are
deleted when the account is disabled or deleted, and a dead endpoint (HTTP 410/404) is pruned on the
next send. Only failed commands (`exit ≠ 0`) are pushed — an interactive agent's explicit OSC 777
notification is in-app only (it has no exit code, and "only on failure" is the chosen filter).

Code. Frontend: `frontend/src/lib/taskNotify.ts` (in-app logic + per-browser preference) wired in
`frontend/src/components/SessionView.tsx`; `frontend/src/lib/push.ts` (Web Push subscribe/prefs/test)
with both toggles in `frontend/src/components/settings/PreferencesTab.tsx`; the `push`/`notificationclick`
handlers in `frontend/public/sw.js`. Backend: `gateway/app/push.py` (VAPID + aes128gcm via `http_ece`
+ `urllib` send), detection in `gateway/app/core.py` + the exit-code reading in `gateway/app/osc133.py`,
endpoints `/api/push/{status,subscribe,unsubscribe,prefs,test}` in `gateway/app/api.py`.

## Maintenance notes

- Backend: `gateway/app/email_alerts.py` (all `notify_*`, `_post_webhook`, `check_metrics`),
  settings routes `/api/settings/smtp`, `/api/settings/smtp/test`, `/api/settings/webhook/test`, `/api/settings/alerts` in
  `gateway/app/api.py`, offline sweep `core.sweep_hosts_offline`, gateway disk / signing-key
  checks in `gateway/app/main.py`; mute = `PATCH /api/hosts/{id}` with `alerts_muted`.
- Frontend: `frontend/src/components/settings/NotificationsTab.tsx`, bell in `Sidebar.tsx`.
