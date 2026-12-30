# Automation tokens (Settings → Access & automation)

API keys for scripts that have no browser and no passkey: a cron job that checks which hosts are
offline, a CI step that runs one command on a host after a deploy, a monitoring probe that reads
the gateway's status. A token is **not an account**: it opens a small, explicit whitelist of
endpoints (four for `read`/`run`, ten more for the separate `enroll` and `hosts` integration
scopes) and nothing else, it always expires, and it can never reach a host marked
*Require 2FA*.

Use a token when a machine needs to ask WebTerm something or run a non-interactive command.
For anything a person does (terminals, files, settings), use the browser.

## What they are for

- **Monitoring** — `GET /api/status` (hosts online/offline, session counts, storage, gateway
  health and versions) and `GET /api/hosts` (per-host `online`, `last_heartbeat`, `metrics`,
  `updates`, `tags`…) from a cron job or an uptime checker.
- **Inventory** — `GET /api/sessions` lists live and recent sessions.
- **Fleet automation** — `POST /api/hosts/{id}/run` runs one non-interactive command on one
  agent host and returns its exit code, stdout and stderr. This is the same endpoint **Run on hosts**
  calls once per host.

Every other route of the API accepts only the browser session cookie.

## Creating a token

1. **Settings → Access & automation → Automation tokens.**
2. **Name** — required, at most 60 characters (longer names are cut). Pick something that tells
   you later what you would be breaking by revoking it (e.g. `cron-uptime`).
3. **days** — lifetime, default 90. The server clamps it to **1–365**; there is no "never
   expires".
4. Tick the **scopes**: `read` (checked by default) and/or `run`; or, for an integration with
   a control plane, any of `enroll`, `hosts` and `remote` with a root folder (see below). At
   least one is required.
5. Enter your **current account password**, then **Create token**. Creating a token is treated
   like enrolling a passkey (it is a durable credential on your account), so after the password
   the server asks for a second factor: your **2FA (TOTP) code** if TOTP is enabled on the
   account (a recovery code also works); without TOTP, an **emailed code** but only when you are
   on a device WebTerm considers new and SMTP is configured. The form prompts for whichever is
   needed and retries.
6. The token (`wt_…`) is shown **once**, with a Copy button. Only its SHA-256 hash is stored; if
   you lose the value, revoke the token and create a new one.

Creating a token sends a security alert by email/webhook (*"an automation token was created
(name, scopes: …)"*) if alerts are configured, the same as a new passkey or account.
With the integration webhook configured, creating and revoking a token also send
`security.token_created` / `security.token_revoked` (the token's id, name and scopes, never its
value); see [INTEGRATION-KOLOKAT.md](INTEGRATION-KOLOKAT.md#security-events).

Send the token in the `Authorization` header on every request:

```
Authorization: Bearer wt_…
```

A missing, unknown or expired token falls through to the normal cookie check and gets
`401 not authenticated`. Bearer requests skip the browser CSRF (Origin) check, because they
carry no ambient cookie.

## Scopes

| Scope | Endpoints | Notes |
|---|---|---|
| `read` | `GET /api/status`, `GET /api/hosts`, `GET /api/sessions` | `/api/sessions` hides **every** session of a host marked *Require 2FA* when called with a token. |
| `run` | `POST /api/hosts/{id}/run` | One command, one host, non-interactive. |
| `enroll` | `POST /api/enroll-tokens`, `GET /api/enroll-tokens`, `DELETE /api/enroll-tokens/{id}`, `POST /api/enroll-tokens/{id}/hosts`, `GET /api/integration/health` (no host counts), `GET /api/integration/tokens/{id}` | Adds **new** machines only, under a root folder fixed on the token. Cannot be combined with `read`/`run` or a role. See [Enrolling new machines](#enrolling-new-machines-scope-enroll). |
| `hosts` | `GET`/`PATCH`/`DELETE /api/integration/hosts…`, `GET /api/integration/hosts/retired`, `GET /api/integration/health`, `GET /api/integration/tokens/{id}` | Keeps the hosts under the same root folder in step and retires them. May share a token with `enroll`, not with `read`/`run`. See [Keeping hosts in step](#keeping-hosts-in-step-scope-hosts). |
| `remote` | `POST /api/integration/hosts`, `PUT /api/integration/hosts/{id}/credential` | Creates SSH and telnet hosts (switches, PDUs, machines without an agent) under the same root folder and replaces their credentials, which it can never read back. May share a token with `enroll` and `hosts`, not with `read`/`run`. See [Creating SSH and telnet hosts](#creating-ssh-and-telnet-hosts-scope-remote). |

A token used on a whitelisted endpoint without the matching scope gets
`403 the token does not have the '<scope>' scope`. A token used on any other endpoint is simply
not recognised there (401).

### Roles: a token never exceeds its creator (3.6)

A token acts **for the account that created it**, and only within what that account can do
**now** ([ROLES.md](ROLES.md#automation-tokens-and-roles)):

- the host list, the session list and the status counters show only the creator's hosts; `/run`
  needs `run` on the host;
- demote the creator and the token shrinks with them; remove their last role and the token sees
  nothing; delete the account and the token stops working;
- when creating a token you can narrow it further with an optional `role` (`viewer`, `operator`,
  `admin`, `owner` — never above your own) and a scope (`scope_kind`: `all` / `folder` / `subtree` /
  `tag` / `host`, plus `scope_value`; `subtree` = the folder and all its subfolders);
- creating tokens needs `tokens.create` over all hosts (Owner, Admin, Operator @ all); seeing and
  revoking other people's tokens needs `tokens.manage`.

Existing tokens keep working after the upgrade: their creators became Owners.

### Enrolling new machines (scope `enroll`)

For a control plane that creates servers and wants each one to appear here by itself
([INTEGRATION-KOLOKAT.md](INTEGRATION-KOLOKAT.md) walks through the whole flow). The automation
token does not install anything and does not see the fleet. It only asks the gateway for a
**short enrollment token**, which the control plane then runs on its new machines.

Creating the automation token (Settings → Access & automation → Automation tokens): tick
**enroll** and enter the **root folder**, for example `kolokat`. Every host this token ever
enrolls lands in that folder or in a subfolder of it. You need `hosts.create` **and**
`hosts.enroll` over all hosts to create it (Owner and Admin have both; a custom role needs both
ticked). The folder is the limit, so the token takes no role and no other
scope.

`POST /api/enroll-tokens`:

| Field | Type | Default | Meaning |
|---|---|---|---|
| `name` | string | `api` | Shown in the audit log and in the enrollment alert. |
| `expires_in_minutes` | integer | `60` | Clamped to **1–60**. |
| `max_uses` | integer | `1` | **1–500** machines. There is no "unlimited". |
| `folder` | string | `""` | Subfolder **under the root**: `project-x/nodes` → `kolokat/project-x/nodes`. Up to 4 parts, each 1–40 characters from letters, digits, `. _ -` and spaces. `..`, a leading dot or anything else → `400 enroll.badFolder`. |
| `require_2fa` | boolean | `false` | New hosts are marked *Require 2FA*. |
| `external_id` | string | `""` | Your id for the machine, stored on the host. Only with `max_uses: 1`. For several machines with one token, add `?external_id=<id>` to each machine's install URL instead. |
| `host_name` | string | `""` | The host's name in EverShell, 1–120 characters. Only with `max_uses: 1`; for several machines add `?name=<name>` to each install URL. Empty: the host takes the machine's hostname when the agent first connects. |

```json
{"id": 12, "token": "…", "expires": 1797000000.0, "max_uses": 3,
 "folder": "kolokat/project-x/nodes",
 "install_url": "https://webterm.example/install/group/….sh",
 "install_command": "curl -fsS https://webterm.example/install/group/….sh | sh"}
```

The token value is returned once. Run `install_command` on each machine (as the user the agent
should run as), or fetch `install_url` yourself. Each run creates one host with its own permanent
agent token, writes an audit entry (actor `group:<name>`) and raises the *host enrolled* alert.

| Status | Code | When |
|---|---|---|
| 403 | `token.missingScope` | The token lacks `enroll`. |
| 403 | `enroll.notAllowed`, `authz.denied` | The token's creator no longer holds `hosts.create` or `hosts.enroll`. |
| 403 | `enroll.tokenOnly` | Called with a browser session. In the browser use **+ host → Many machines**. |
| 400 | `enroll.badFolder`, `enroll.badMaxUses`, `enroll.externalIdSingleUse`, `host.badExternalId`, `integration.badName` | Invalid input. |
| 409 | `host.externalIdTaken` | A host with this `external_id` exists **anywhere in the installation**, not only under the root (also answered by the install URL, without spending a use). |
| 429 | `enroll.rateLimited` | In the last hour this automation token issued 120 enrollment tokens, or tokens for 500 machines in total (the sum of `max_uses`). |

`GET /api/enroll-tokens` lists what this automation token issued (never the values);
`DELETE /api/enroll-tokens/{id}` revokes one (idempotent). Machines already enrolled keep
working. Enrollment tokens also stop working when the automation token is revoked or expires, or
when its creator loses `hosts.create` or `hosts.enroll`. They are not listed under
Settings → Access & automation (that list shows the group tokens people created); the audit log
records each one issued and each machine enrolled.

**Enrolling without the install script.** A control plane that installs the agent from its own
release does not have to run a script the gateway produced, nor put the enrollment token in a
URL. `POST /api/enroll-tokens/{id}/hosts`, with the automation token in the header, spends one
use of an enrollment token **this automation token issued** and answers with data:

```json
{"host_id": 42, "name": null, "folder": "kolokat/project-x/nodes", "external_id": "kolokat:node/17",
 "require_2fa": false, "agent_token": "…", "agent_url": "wss://webterm.example/agent/ws",
 "insecure": false}
```

It is the same enrollment as one run of the install URL: one host with its own permanent agent
token, the same folder, *Require 2FA* flag, limits, audit entry and *host enrolled* alert. The
body may carry `external_id` and `host_name` when the enrollment token does not fix them. The
agent token is returned **once**; write it, with `agent_url` and `insecure`, into the agent's
`~/.webterm/agent.json` (`url`, `token`, `insecure`; mode 0600) on the machine. The enrollment
token itself never has to leave the control plane.

| Status | Code | When |
|---|---|---|
| 404 | `enrollgroup.missing` | No such enrollment token, or one that another automation token (or a person) issued. |
| 409 | `enroll.tokenSpent` | It was revoked, has expired or has no use left. No host is created. |
| 409 | `host.externalIdTaken` | A host with this `external_id` exists. No use is spent. |
| 400 | `host.badExternalId`, `integration.badName` | Invalid input. No use is spent. |

**If this token is stolen:** the thief can register machines *they* control under the root
folder, at most 500 an hour, and each one raises an alert. They can also learn whether a given
`external_id` is already in use (the 409 above) and register an id before the real machine does,
which makes the real enrollment fail with 409 until someone deletes the rogue host. They cannot
read the host list, run a command, open a session, or touch a host that already exists. Pick a root folder that no role
gives people shell habits on (not your production folder), and revoke the token to stop it.

### Keeping hosts in step (scope `hosts`)

The same control plane renames a server, moves it to another project or destroys it, and wants
EverShell to follow. The `hosts` scope uses the **same root folder** as `enroll` and can sit on
the same token (tick both), or on its own. It opens `/api/integration/hosts` and nothing else
(plus the readiness probe `GET /api/integration/health`, which both integration scopes open; see
[INTEGRATION-KOLOKAT.md](INTEGRATION-KOLOKAT.md#running-evershell-as-a-service-313)),
and only for **agent hosts in the root folder or below it** (folder names match exactly,
letter case included). A host anywhere else, and a crown-jewel host even inside the root, answers
`404 host.missing`, exactly like an id that does not exist.

| Call | What it does |
|---|---|
| `GET /api/integration/hosts` | The hosts under the root: `id`, `name`, `note`, `folder`, `tags`, `external_id`, `external_url`, `require_2fa`, `online`, `last_heartbeat`, `hostname`, `agent_version`. `?external_id=<id>` returns the match or `[]`. |
| `GET /api/integration/hosts/{id}` | One host. |
| `PATCH /api/integration/hosts/{id}` | Any of `name` (1–120), `note`, `folder` (a subfolder **under the root**, `""` = the root itself; same rules as for enrollment), `tags` (comma-separated), `external_id`, `external_url` (`""` clears either), `require_2fa` (`true` only). Only the fields you send are written. Answers the host plus `changed`. |
| `GET /api/integration/hosts/retired` | The hosts with an `external_id` that were deleted while under the root, newest first: `external_id`, `host_id` (the id it had), `folder` (at deletion), `retired_at` (Unix seconds), `by` (`token` or `person`). `?external_id=<id>` returns the matches or `[]`. Kept two years. This is how a retirement is **read**: a deleted host's id answers 404 like any id outside the root, and the id is reused by a later host. A host a person deleted in the browser (a *Require 2FA* one, for example) is here too. |
| `DELETE /api/integration/hosts/{id}` | Retires the host: the agent is disconnected and the host is deleted with everything that refers to it; its agent token and client certificate no longer match any host. The audit log is kept. `?dry_run=true` answers `would_retire`, `live_sessions`, `jump_targets`, `online` and changes nothing. Idempotent: a host that does not exist (or is outside the token's reach, which looks the same) answers `{"retired": false}`. |

What it refuses, on purpose:

| Status | Code | When |
|---|---|---|
| 403 | `integration.cannotClear2fa` | `require_2fa: false`. A token can turn it on, never off. |
| 403 | `host.needs2faNoToken` | Any change to, or retiring of, a *Require 2FA* host. A token can read such a host (it is in the list, with its online state) and nothing more; a person changes or deletes it in the browser. |
| 403 | `authz.denied` | The account that created the token sees the host but lacks the permission for this call on it: `host.edit` to change, `host.admin` to retire or to turn *Require 2FA* on. A host is **not** reported as retired in this case. |
| 409 | `host.hasLiveSessions` | Retiring a host while someone has a session open on it. Sessions belong to people; a token does not close them. |
| 409 | `host.hasJumpChildren` | Saved jump targets are routed through this host. |
| 409 | `host.externalIdTaken` | Another host has that `external_id`. |
| 409 | `integration.changedMeanwhile` | The host was moved, flagged or deleted while the request ran; read it again. |
| 400 | `integration.badName`, `enroll.badFolder`, `host.badExternalId`, `host.badExternalUrl` | Invalid input. |

Folder and tags decide **who sees a host**, so moving one is an access change: it takes effect at
once, and live share links of people who no longer reach the host are revoked. The token never
does more than its creator can on that host (`host.edit` to change, `host.admin` to retire).
Uninstalling the agent on the machine is not part of retiring: the control plane that destroys
the machine does that, or it simply stops existing.

**If this token is stolen:** see [THREAT-MODEL.md](THREAT-MODEL.md) item 6. In short: it can
rename, re-tag and retire the hosts under the root folder, and nothing else; it gives no shell.

### Creating SSH and telnet hosts (scope `remote`)

For machines that cannot run the agent: switches, PDUs, serial console servers, appliances. Tick
**remote** when creating the token (same root folder; usually together with **hosts**, so the
same token can list, rename and retire what it created). Creating the token needs
`hosts.create` **and** `hosts.remote` over all hosts (Owner and Admin have both).

`POST /api/integration/hosts` creates one host:

| Field | Type | Default | Meaning |
|---|---|---|---|
| `connection_type` | string | required | `ssh`, `ssh-jump`, `telnet` or `telnet-jump`. Agent hosts are enrolled (`enroll` scope), not created here. |
| `name` | string | required | 1–120 characters. |
| `hostname` | string | required | The address the gateway (or the jump host's agent) connects to. Same checks as **+ host** in the browser: the cloud metadata service and link-local addresses are refused. |
| `ssh_port` | integer | 22 / 23 | 1–65535. |
| `ssh_username` | string | `""` | Required for SSH; the login for telnet (optional). |
| `auth_method` | string | `password` | SSH: `password` or `key`. Telnet: `password` only. |
| `credential` | string | `""` | The password, or the private key (PEM / OpenSSH) for `key`. Write-only. At most 16384 characters. |
| `passphrase` | string | `""` | Only with `key`. Write-only. |
| `credential_policy` | string | `stored` | Only `stored` (an SSH host then needs `credential`). `ask` is refused: a password prompt on an address and host key chosen by a token is what a stolen token would use to collect passwords, so only a person sets `ask`, in the browser. |
| `host_key` | string | required for SSH | The server's **OpenSSH public key line** (`ssh-ed25519 AAAA…`, as printed by `ssh-keyscan` or found in `/etc/ssh/ssh_host_*_key.pub`). A fingerprint or a certificate is refused. Not allowed for telnet. |
| `via_host_id` | integer | `0` | Jump types only: an **agent host under the same root folder**, not marked *Require 2FA*, on which the token's creator holds `forward.manage`. |
| `folder`, `tags`, `note`, `external_id`, `external_url` | | | As for `PATCH` above; the folder is under the root. |
| `require_2fa` | boolean | `false` | `true` is refused: *Require 2FA* on these hosts is set by a person. |

The answer is the host, as `GET /api/integration/hosts/{id}` shows it. SSH and telnet hosts carry
`connection_type`, `ssh_port`, `ssh_username`, `auth_method`, `credential_policy`, `via_host_id`,
`has_credential` (never the credential), `host_key_fingerprint` (`SHA256:…` of the pinned key,
so you can check it is the one you sent) and `host_key_alarm`.

**The host key is pinned at creation.** There is no trust-on-first-use for a host a token
created: if the server later presents another key, the connection stops before anything is sent
and the normal host-key alarm asks a person to review the new fingerprint. Creation is the only
time a token pins a key: it never pins, changes or clears the pin (or the alarm) of an existing
host.

`PUT /api/integration/hosts/{id}/credential` replaces the credential of an SSH or telnet host
under the root: `credential`, `passphrase`, and optionally `auth_method` and `credential_policy`
(unsent = unchanged; the policy must end up `stored`, so a host a person set to `ask` needs
`"credential_policy": "stored"`). It never changes where the host points (address, port, type,
jump host). An SSH host must already have a pinned key: one without (for example added by a
person who has not connected yet) is refused with `409 integration.hostKeyUnpinned` until a
person confirms its key in the browser. A `host_key` you send must equal the pin, and a switch
from `key` to `password` must send it (a key learnt on first use with key authentication is not
trusted for a password without that confirmation). For a jump type, the jump host is checked
again as on create. The new credential is used from the next connection; open sessions are not
touched. Answers the host plus `changed`.

With `hosts` on the same token, `GET`, `PATCH` and `DELETE /api/integration/hosts…` also reach
the SSH and telnet hosts under the root (created by the token or by a person); a `hosts` token
without `remote` keeps seeing agent hosts only. `PATCH` never changes their connection or
credential, and refuses `require_2fa` on them (`403 integration.cannotSet2fa`).

| Status | Code | When |
|---|---|---|
| 400 | `integration.remoteType` | `connection_type` missing, `agent` or unknown. |
| 400 | `integration.hostKeyRequired`, `integration.badHostKey`, `integration.hostKeyNotSsh` | SSH without a usable `host_key`; a `host_key` on a telnet host. |
| 400 | `integration.credentialRequired`, `integration.badKey`, `integration.badCredentialPolicy`, `integration.telnetNoKey`, `integration.credentialTooLong` | The credential does not fit the method, or the policy is not `stored`. |
| 400 | `integration.badVia` | `via_host_id` on a non-jump type, or not an agent host under the root (the same answer for a host that does not exist). On `PUT …/credential`: the host's jump host is no longer usable by the token (now *Require 2FA*, crown-jewel, or outside the root). |
| 400 | `host.hostnameRequired`, `host.blockedTarget`, `ssh.userRequired`, `host.badAuthMethod`, `host.badPort`, `host.badCredentialPolicy`, `integration.badName`, `enroll.badFolder`, `host.badExternalId`, `host.badExternalUrl` | The browser's own checks. |
| 400 | `integration.notRemote` | `PUT …/credential` on an agent host. |
| 403 | `integration.cannotSet2fa` | `require_2fa: true` on create, or a change of the flag on an SSH/telnet host. |
| 403 | `host.needs2faNoToken` | The host (or the jump host) is marked *Require 2FA*. |
| 403 | `authz.denied` | The creator lacks `forward.manage` on the jump host, or `host.edit` on the host. |
| 409 | `host.externalIdTaken` | Another host has that `external_id`; nothing is created. |
| 409 | `integration.hostKeyUnpinned` | `PUT …/credential` on an SSH host with no pinned key yet; a person confirms the key in the browser first. |
| 409 | `integration.hostKeyConflict` | `host_key` differs from the pinned key. |
| 409 | `integration.changedMeanwhile` | A person changed the host (address, folder, pin, 2FA…) while the request ran; nothing was written. |
| 429 | `integration.rateLimited` | 120 hosts created by this token in the last hour (counted in memory; a restart resets it). |

Every creation and replacement is in the audit log (type, address, fingerprint, auth method;
never the secret). A creation also raises the *host enrolled* alert and, when the host has an
`external_id`, the `host.enrolled` webhook event.

**If this token is stolen:** see [THREAT-MODEL.md](THREAT-MODEL.md) item 6. In short: it can add
SSH and telnet hosts that point where the thief wants, with a key and password the thief chose,
in front of the people who have a role on the root folder; and it can overwrite the stored
credentials of the SSH and telnet hosts under the root. It cannot read any credential, repoint a
host, pin or change a key on an existing host, clear a host-key alarm, put a password prompt
(`ask`) on a host, or change a *Require 2FA* host (it can only read one in the list).

### The `run` request body (`RunIn`)

| Field | Type | Default | Meaning |
|---|---|---|---|
| `command` | string | required | The command line. Leading/trailing whitespace is trimmed; empty → `400 empty command`; over 8000 characters → `400 command too long`. |
| `timeout` | integer, seconds | `60` | Clamped to **1–300**. |
| `confirmed` | boolean | `false` | Your explicit "yes" for a command that matches a guardrail **confirm** rule (see [GUARDRAIL.md](GUARDRAIL.md)). |
| `stepup_grant`, `stepup_password` | string | `""` | Used by the browser for hosts with *Require 2FA*. Useless with a token: those hosts refuse tokens before these are looked at. |

The command runs through the agent's `run` op, as the agent's OS user, without a terminal.
Response:

```json
{"exit_code": 0, "timed_out": false, "stdout": "…", "stderr": "", "duration": 0.04}
```

The command is also recorded in the searchable command history with source `fleet` (labelled *Run on hosts* in the UI).

Errors you should handle in a script:

| Status | Code | When |
|---|---|---|
| 403 | `host.needs2faNoToken` | The host has *Require 2FA*. |
| 403 | `run.guardBlocked` | A guardrail **block** rule matched. |
| 409 | `run.guardConfirm` | A guardrail **confirm** rule matched and `confirmed` was not `true`. |
| 409 | `host.offline` | The host is offline, or is not an agent host (SSH/telnet/jump hosts have no `run`). |
| 504 | `host.noAnswer` | The agent did not answer in time. |
| 502 | `run.failed` | The agent reported a failure. |

## Examples

Keep the token out of the command line and shell history, for example in a root-only file:

```bash
export WT=https://webterm.example.com
export WT_TOKEN="$(cat /etc/webterm-token)"     # chmod 600
```

**Gateway status** (`read`):

```bash
curl -fsS -H "Authorization: Bearer $WT_TOKEN" "$WT/api/status" | jq .hosts
# {"total": 12, "online": 11, "offline": 1}
```

**Host list** (`read`) — names of offline hosts:

```bash
curl -fsS -H "Authorization: Bearer $WT_TOKEN" "$WT/api/hosts" \
  | jq -r '.[] | select(.online | not) | .name'
```

**Sessions** (`read`) — live sessions:

```bash
curl -fsS -H "Authorization: Bearer $WT_TOKEN" "$WT/api/sessions" \
  | jq -r '.[] | select(.state == "live") | "\(.host_id) \(.title)"'
```

**Cron health check** (`read`) — mail only when something is offline (cron mails any output):

```bash
# /etc/cron.d/webterm-health
*/10 * * * * root WT_TOKEN=$(cat /etc/webterm-token); \
  curl -fsS -H "Authorization: Bearer $WT_TOKEN" https://webterm.example.com/api/hosts \
  | jq -r '.[] | select(.online | not) | "OFFLINE: \(.name)"'
```

**Run a command on a host** (`run`) — find the id, then call `/run`:

```bash
ID=$(curl -fsS -H "Authorization: Bearer $WT_TOKEN" "$WT/api/hosts" \
     | jq -r '.[] | select(.name == "web-01") | .id')

curl -sS -X POST -H "Authorization: Bearer $WT_TOKEN" -H "Content-Type: application/json" \
  -d '{"command": "systemctl is-active nginx", "timeout": 30}' \
  "$WT/api/hosts/$ID/run" | jq -r '.exit_code, .stdout'
```

**A command a guardrail asks to confirm** — the first call gets `409 run.guardConfirm`; send it
again with `"confirmed": true` only if the script really means it:

```bash
curl -sS -X POST -H "Authorization: Bearer $WT_TOKEN" -H "Content-Type: application/json" \
  -d '{"command": "reboot", "confirmed": true}' "$WT/api/hosts/$ID/run"
```

## What tokens cannot do

Only the endpoints in the scopes table above accept a token (`authz.perm(…, tokens=…)`);
everything else depends on the browser session. In particular a token cannot:

- **Read a stored credential.** The `remote` scope writes SSH and telnet credentials; no route
  ever returns one (`has_credential` only).

- **Read the audit log.** `GET /api/audit` is cookie-only on purpose: its entries hold the full
  text of commands run on the fleet, search queries, and each operator's email and IP. A token
  ends up in CI logs, `.env` files and scripts, which is the wrong place for operational history.
  The same applies to transcripts, previews, search and the agent log.
- **Create, change or delete accounts**, or create/revoke tokens (`/api/tokens` is cookie-only).
- **Touch the agent signing key** (unlock, lock, export).
- **Download backups** (they contain the vault key).
- **Open or create shares.**
- **Reach a host with *Require 2FA*.** Step-up needs a passkey or a person, so `/run` on such a
  host is refused outright (`403 host.needs2faNoToken`) and `/api/sessions` omits that host's
  sessions. (`/api/hosts` still lists the host itself.)
- **Get around the guardrail.** `/run` checks the guardrail rules server-side for every caller,
  tokens included: a **block** rule → `403`, a **confirm** rule → `409` unless the body has
  `"confirmed": true`.
- Open terminals, files, port forwards, Docker, services or anything else that is not `/run`.

## Expiry, revocation and auditing

- **Expiry is mandatory**: 1–365 days, fixed at creation. An expired token stops working at once
  (checked on every request) and stays in the list marked **expired** until you revoke it.
  There is no renewal; create a new token.
- **Expiry warnings.** Once a day the gateway looks for tokens that expire soon. When a token has
  14 days or less left, and again at 3 days or less, it sends one security alert (email and the
  in-app bell, to the accounts that can see instance security alerts, Owners included) and, if the
  integration webhook is configured, one `token.expiring` event. Each warning goes out once (the
  gateway records which one it sent), and a token created with 3 days or less gets only the 3-day
  warning. Revoked and already expired tokens get none. Renewal stays manual: a person signs in
  (password, plus 2FA where required), creates a new token and replaces the old one in the system
  that uses it. Nothing renews or rotates a token by itself.
- **Revoke** (the *revoke* link on the row, after a confirm dialog) deletes the token. It is
  checked on every request, so the next call fails.
- **Reading a revocation.** For a token with an integration scope the gateway keeps, after it is
  gone, its id, its root folder and when it stopped existing (never its hash, name or creator).
  Another token with the **same root folder** reads that with
  `GET /api/integration/tokens/{id}`: `{"id", "state": "active" | "expired" | "revoked",
  "expires_at", "revoked_at"}`. `revoked` covers every way a token stops existing: revoked by a
  person, its creator's account deleted, a restore. A token with another root, a token without
  one and an id never issued all answer the same `404 token.missing`. A token learns its own id
  from `GET /api/integration/health` (`token.id`).
- **Deleting an account** also deletes every token that account created, and the server log
  records how many.
- **last_used** — the list shows *last used* (or *never used*). It is updated at most once a
  minute, so it is accurate to about a minute. Use it to find tokens nothing calls any more.
- **Audit log.** Requests that change something (`POST /api/hosts/{id}/run`) are written to the
  audit log with the actor **`token:<name>`** instead of an email, and the detail
  `cmd: <first 200 characters of the command>`. Refused runs (403/409) are recorded too, with
  their status. The `read` endpoints are plain listings and are not audited, like the same
  calls from the browser. Audit entries are kept `WEBTERM_AUDIT_DAYS` days (default 120).
- Creating and revoking a token are logged in the gateway's server log
  (`automation token created/revoked: …`); creation also triggers the security alert above.

> The [single-account invariant](../README.md#security) applies to whoever creates tokens: anyone
> past login can create a `run` token, which is a shell on every agent host without *Require
> 2FA*. Give tokens the narrowest scope and the shortest lifetime that works.

## Maintenance notes

- Backend: `gateway/app/security.py` (`TOKEN_PREFIX`, `api_token_principal`, `token_scopes`),
  `gateway/app/authz.py` (`perm(…, tokens="read"|"run")`, the token allowlist per route),
  `gateway/app/api.py` (`TOKEN_SCOPES`, `TOKEN_MAX_DAYS`, `/api/tokens*`, `host_run`), audit actor
  in `gateway/app/main.py` (`audit_log` middleware); table `api_tokens`.
- UI: `frontend/src/components/settings/InfrastructureTab.tsx`.
