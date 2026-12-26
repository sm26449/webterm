# Security features

What the gateway does to be safe on the public internet, in detail. The summary is in
the [main README](../README.md#security); what the model defends and what it does not is
in [THREAT-MODEL.md](THREAT-MODEL.md); reporting a vulnerability: [SECURITY.md](../SECURITY.md).

## Overview

Hardened for public exposure: argon2 passwords + passkeys, single-use setup token
(anti-hijack on first start), brute-force lockout on the real client IP (since 3.5.1,
X-Forwarded-For is believed only from the proxy named in `WEBTERM_TRUSTED_PROXY_HOSTS` /
`WEBTERM_TRUSTED_PROXY_CIDRS` — see [CONFIGURATION.md](CONFIGURATION.md); since 3.9.1 also per account,
from any number of IPs, for both the password and the 2FA code, and a sign-in to another account
no longer clears an IP's failures), constant-time login (no account enumeration), `__Host-` HttpOnly/Secure cookie,
Origin check on the WebSocket (anti-CSWSH), CSP + HSTS + anti-clickjacking,
path-traversal blocked. Since 3.7.0, **agents authenticate with a client certificate** as well as
their token (mTLS, checked by Traefik in the TLS handshake; per-installation CA; a host that has used
it refuses the token alone): see [HOSTS.md → Client certificates](HOSTS.md#client-certificates-mtls). On **2FA** hosts, the terminal **locks on inactivity**
(output suppressed + input refused server-side) and resuming requires a **fresh second
factor** (passkey, TOTP code or SSO re-authentication) — protecting against unattended
authenticated sessions (`WEBTERM_IDLE_LOCK_SECS`, default 5 min). Since 3.5.13 a terminal kept
**in use** locks too, **60 minutes after the factor that authorised it** unless a newer step-up
window is open — the same absolute cap every other action on the host already had; the lock
covers share-link guests as well. And the **account password alone is no longer a step-up**: an
account with neither a passkey nor TOTP is told to enrol one before it can open a 2FA host (see
[HOSTS.md](HOSTS.md#require-2fa-step-up)). Since 3.5.15 every route that accepts an inline
step-up (`stepup_grant` / `stepup_password`) also accepts `stepup_totp`, so a TOTP-only account
can step up inline too, and the lock overlay names the factor it will ask for (passkey,
authenticator code, SSO) instead of always saying "passkey". Since 3.9.1 the factor travels only in a JSON body, never in the URL: a request with a password,
TOTP code or step-up grant in its query string is refused (400 `auth.credentialsInUrl`) before
any route runs, so it cannot end up in a proxy's access log. The WebSocket Origin check compares scheme, host and
port (an `http://` page on the same name is not our `https://` origin). An optional **command guardrail**
(Settings → Security policy): regex rules that require **confirmation** or **block**
dangerous commands at Enter (e.g. `rm -rf`, `mkfs`) — editable, and enforced on the
server for `/run` as well, so a command sent with Run on hosts cannot walk around the browser.

**You find out when someone attaches.** A session can be watched by more than one client —
your own second tab, a phone, a share link. The viewer count told you *how many*, silently, so
you learned about a second client only if you were looking at that corner of the toolbar at that
second. Now every client already attached gets a notification (a system one, so it arrives with
the tab in the background), and the viewer list shows the IP and browser of each, next to the
button that removes them. A client attaching from an address never seen on a successful login is
flagged **new device**, its notification is raised to a warning, and an email goes out —
throttled per address, because an alert that fires constantly is an alert nobody reads.

**Credential changes from an unfamiliar device need the account's inbox.** Changing the password
or the email from a session opened on an address never seen on a successful login also requires a
six-digit code mailed to the account address — closing the case where someone who already has your
password rotates it and locks you out. A code rather than a link: links are clickable by anyone who
reaches the inbox, and mail scanners open them on their own. It escalates rather than refuses,
because being blocked from changing a leaked password while travelling is not security. Applies
only when SMTP is configured; without a mail channel it would be a permanent lockout.

**Changing your passkeys needs a second factor too.** With 2FA on, the code from your phone (or
a recovery code); without it, the emailed code from an unfamiliar device. Otherwise whoever has
the password could enrol *their own* passkey — a permanent, phishing-resistant key to your
account. Email is deliberately not accepted in place of the phone: it would make two-factor worth
exactly as much as access to the mailbox.

**And a way back in, from the server.** `docker exec -it webterm-app-1 python3 -m app.admin`
recovers access over SSH: `list`, `passwd`, `disable-2fa`, `logout-all`, and the break-glass
`promote` (make an account Owner over all hosts), `enable` (re-enable an account the IdP disabled
through SCIM), `sso-only`, `roles`, `health` and `vacuum` (all with the gateway running, as
before 3.8; only `vacuum` needs it stopped, since it rewrites the whole database). Every gate above is another way to lock
yourself out; the product can be strict in the browser because this exists, and shell on the
server is a far higher bar than a mailbox. See RUNBOOK §5 and [ROLES.md → break-glass](ROLES.md#break-glass-promote-from-the-server).

**Signed-in devices (Settings → Account & security).** The account lists every browser currently signed
in — device label, when it was last seen, which one is *this* device, and a badge on any
unfamiliar new device. Sign out one device, or **sign out everywhere else** in one click (which
also closes any open step-up windows). It's the in-UI answer to a suspected stolen cookie, short
of rotating the password — and, unlike `logout-all`, it doesn't need shell on the server.

That signal decides **how loud to be, never whether to check**. No device is ever trusted enough
to skip step-up, the idle lock, or 2FA: an IP and a user-agent both travel with a stolen session
cookie, so a "trusted device" exemption would be waved through by exactly the attacker it looks
like it stops.

**Security model:** since **roles** (3.6.0) an account reaches only the hosts its bindings allow,
and gets a shell there only if the role grants it — a Viewer, or an account with no binding yet,
has no shell at all. Where an account *does* get a shell, it has the files and shell of the agent's
user (like SSH), and finer limits inside that host are guardrails, not boundaries. That's why: run
it with a **domain + passkeys** (not just IP/password), install agents as a **dedicated, non-root
user** where you can, give each person the narrowest role that works, and complete setup
immediately after deploy. `tests/security_test.py` and the `tests/rbac_*` suites cover the
protections.

**Off-host backup, from the UI (Settings → Backup).** Connect Google Drive or Dropbox with
one button (OAuth) and scheduled backups leave automatically into your account,
**encrypted with your passphrase** — the provider gets a file it cannot read; with no
passphrase configured we refuse to upload. Least privilege: `drive.file` (only files the
app itself creates) or a Dropbox *App folder* app. Separate remote retention. You can also
point backups at **your own SFTP or FTPS server** from the same screen — for SFTP the host
key is **pinned on first use** (confirm the `SHA256:` fingerprint before Save unlocks; a
later key change is refused), FTPS verifies the server certificate — with credentials stored
encrypted and the archive leaving already encrypted. The server address goes through the same
address check as hosts and alert webhooks: a cloud metadata, link-local, multicast or broadcast
address (or a name that resolves to one) is refused at save and at every connection, while a
backup server on your LAN or on the same machine is fine. See `docs/RUNBOOK.md` for the details.

If cloud OAuth is more than you want, `scripts/backup.sh` copies the encrypted archive off-host
with tools you already have — no `rclone config`: **rsync-over-SSH** (`WEBTERM_BACKUP_RSYNC=user@host:/path/`,
key auth) or **FTPS** (`WEBTERM_BACKUP_FTPS=ftp://host/path/`, `curl --ssl-reqd` — TLS enforced so
the password never crosses in clear; plain FTP is refused). `WEBTERM_BACKUP_REMOTE` (any rclone
backend: S3/B2/…) still works too. Every path refuses to upload an unencrypted archive. The same
`AUTHENTIK_BACKUP_RSYNC`/`_FTPS` options exist for the Authentik backup (`deploy/authentik/backup.sh`).

**Encryption at rest (3.8).** The vault key that encrypts every stored credential is wrapped by
a master key kept outside the data volume (`keys.wtk` in the volume, the key file in
`secrets/master-key/`), so a copy of the volume or of a backup no longer gives the credentials
away. A gateway refuses to start with a missing or wrong key rather than fall back to the old one
(INV-14). Every backup and snapshot the gateway writes is an encrypted container that needs that
key; host archives stream at any size. Opt-in **encrypted recordings** (`WEBTERM_TX_RECORDINGS=1`)
are compressed, then encrypted per session; an Owner **erase** (fresh second factor, typed
confirmation, audited, security e-mail) destroys the recording's key and is journalled off-host
over SFTP/FTPS, so a restore cannot bring it back, and a restore that cannot prove the erasure
history quarantines the recordings instead of serving them. System health shows the protection
state. Not covered: the database file (SQLCipher later) and a compromised running server. See
[INSTALL.md → Encryption at rest](INSTALL.md#encryption-at-rest).

**Accounts (Settings → Account).** You can create more than one account, so each person
signs in with their own password, passkeys and 2FA, and the audit log records *who*. There
are **roles** (3.6.0, [ROLES.md](ROLES.md)): Owner / Admin / Operator / Viewer bound to all
hosts, a folder, a tag or one host. They enforce which hosts an account can reach and whether it
gets a shell there; finer limits inside a host where it has a shell are guardrails, not
boundaries. Roles also bring **time-bound** bindings (access that expires to the second), **crown-jewel** hosts (a grant over one needs explicit confirmation and alerts), and an **Explain access** view — see [ROLES.md](ROLES.md).

**More, since 3.6:**
- **SSO hardening (3.6.5):** `WEBTERM_OIDC_SSO_ONLY` refuses a passkey as the first factor for SSO-only accounts (every sign-in re-reads their groups), and `WEBTERM_OIDC_SESSION_MAX_HOURS` bounds a session's absolute age. See [SSO.md](SSO.md).
- **Certificate monitoring + Owner-only renewal (3.6.7):** TLS expiry is watched and alerted; renewing from a terminal needs `certs.renew` (Owner-only) and a fresh second factor. See [TLS certificates](INSTALL.md#tls-certificates-monitoring-and-renewal).
- **System health (3.6.8):** standing checks for silent failures (SSO reachability, signing key, break-glass Owner, backups, disk, certs, clock) that detect, notify and recommend without taking any new privilege. Muting a check that can turn critical is Owner-only. See [System health](INSTALL.md#system-health).
- **SCIM provisioning (3.6.11):** the IdP can create, update and **disable/delete** accounts over SCIM; a disabled account can no longer authenticate and loses every right at once. The SCIM bearer token is Owner-only and separate from automation tokens. See [SSO.md → SCIM](SSO.md).

**Automation tokens (Settings → Access & automation).** For cron, CI or monitoring: a bearer token
with an explicit scope (`read` for `/api/status`, `/api/hosts` and `/api/sessions`; `run` for
`POST /api/hosts/{id}/run`), mandatory expiry, hashed at rest, revocable in one click, and recorded in the audit log as
`token:<name>`. Since 3.6.10 a token also carries a **role + scope ceiling**: it can never do more
than its creator can *now* (if the creator is demoted or disabled, the token narrows or dies with
them), and a set of actions is **never** reachable by any token — accounts, the signing key,
backups, the audit log. **Hosts marked 2FA refuse tokens** because step-up needs a human with a
passkey. The audit log stays browser-session only, on purpose: it holds full command text,
operator emails and IPs. See [AUTOMATION-TOKENS.md](AUTOMATION-TOKENS.md).

```sh
curl -H "Authorization: Bearer wt_…" https://your-domain/api/status
```

**Audit log (Settings → Audit).** Every request that changes something (POST/PATCH/DELETE
on `/api`) is recorded with actor, IP, path, status and a detail (which command, which
file, share writable or not), together with the reads that take data *out* — file
downloads, transcripts, previews. Request bodies are never stored — passwords and file
contents don't reach the log. `POST /api/history` is skipped (it has its own table), as
are rejected requests with no actor. Retention via `WEBTERM_AUDIT_DAYS` (default 120 days).
The browser session can be tightened with `WEBTERM_SESSION_TTL_DAYS` (default 30) and
`WEBTERM_SESSION_IDLE_HOURS` (default 12).

**Replay links: a recording leaves the instance only on purpose, and you see every open.**
(3.5.12) A public link to the recording of one *closed* session ([FEATURES.md](FEATURES.md#replay-links)).
The token is 256-bit, stored only as a hash and shown once; it travels in the page's URL
fragment and in a request header, never in a request path, so it does not land in proxy logs
or in the audit log. Expiry is mandatory (1 h / 24 h / 7 days). The public endpoints answer an
unknown, expired, revoked or deleted link with one identical 404, are rate-limited per IP
(a run of wrong tokens blocks valid ones too, so the block itself reveals nothing), and send
`Cache-Control: no-store` and `X-Robots-Tag: noindex`. Creating a link needs a browser session
(not an automation token) and, on a 2FA host, step-up — the same gate as reading the transcript —
and raises a security alert; every open is written to the audit log with the client IP and a
truncated user agent, counted in the link list, and alerted in-app to the creator (once per link
per 10 minutes). "Mask likely secrets" is on by default and reuses the alert scrubber's
patterns; it is best-effort and the UI says so. Password change and the dashboard's
*Revoke all* end every replay link; deleting an account ends its links.

**Live share links are rate-limited per IP too** (3.5.15). `/api/shared/{token}` and
`/ws/shared/{token}` had no per-IP limit; they now use the replay links' limiter with a
**separate bucket** (a block on one surface does not block the other): a total cap per IP per
minute (120 — a guest page makes one metadata request and one WebSocket, and a room of viewers
behind one NAT is legitimate) and a miss-based lock — 20 unknown tokens in 10 minutes block the
IP for 10 minutes for **every** token, valid ones included, so the lock is not an oracle. The
metadata endpoint answers `429 share.rateLimited` with `Retry-After`; the WebSocket closes with
code `4429` before looking the token up, and the guest page says to wait and reload.

**Share links on 2FA hosts follow a verified operator** (3.6.34). A guest cannot present a
factor, so on a host that requires 2FA they are served only while a signed-in user who can type
and is unlocked is at the terminal; when the last one leaves, guests are locked at once. A live
link only serves a running session and is cleared when it ends; recordings are shared with
replay links.

**Stored secrets stay with their target** (3.6.34). A saved SSH/telnet password, a backup
destination's password or key and a Toolbox database password are only sent to the server they
were saved for: moving the target (address, port, protocol, jump route, engine) asks for the
secret again. The first connection to an SSH host with a password stops at its host key until a
person confirms the fingerprint, as OpenSSH does; the same applies to SFTP backup destinations.

<a id="signed-agent-updates"></a>
**Signed agent updates (Ed25519).** Agents only accept `ptyd.py` signed with the
key whose public half is pinned inside them (`UPDATE_PUBKEY`, TOFU at install); CI
refuses the build if `agent/ptyd.py` changed without re-signing. There are two ways
to own that key:

- **Per-deployment key (the default — you get one automatically)** — on the first boot
  of an install with no key and no enrolled hosts, the gateway generates its own key,
  substitutes `UPDATE_PUBKEY` in the `ptyd.py` it serves, and re-signs at runtime, so
  your fleet trusts only *your* key. It lives on the gateway (`data/agent-signing.key`)
  and is written **without a passphrase**, because auto-updates must survive a restart
  nobody is watching. **Settings → Access & automation** shows its status; the *generate* and
  *import* buttons there apply only to an install that does not have a key yet (they return
  409 once one exists — so, after the first boot, practically never). To use your own or a
  passphrase-protected key, replace it **before enrolling hosts**: stop the gateway, put
  your PEM (Ed25519, PKCS8) in `data/agent-signing.key` (mode 600) and its public key as 64
  hex characters in `data/agent-signing.pub`, and start it again (or place both before the
  first boot, so nothing is generated). After hosts are enrolled, a new key means
  reinstalling every agent, or the rollover in the design note. Full model: [docs/design/SIGNED-UPDATES.md](design/SIGNED-UPDATES.md).
- **Build-time key (fork & build your own image)** — a key that stays offline, used to
  sign at build/commit time, never on the gateway. A deployment key on the gateway takes
  precedence (the gateway re-signs with it), so this path needs a gateway with no
  `data/agent-signing.key` — set `WEBTERM_SIGNING_AUTOGEN=0` **before the first boot**, so a
  new install doesn't generate one:

  ```sh
  scripts/gen-signing-key.py /secure/path/webterm-signing-key.pem
  git add agent/ptyd.py agent/ptyd.py.sig && git commit -m "own signing key"
  ```
  On every later `ptyd.py` change: `WEBTERM_AGENT_SIGNING_KEY=<key.pem> scripts/sign-agent.py`.

Either way, **keep an offline backup of the private key** — without it, deployed
agents accept no more updates. Honest trade-off: a gateway-resident per-deployment key
means a fully-compromised gateway (with the key *unlocked*) could sign a malicious
update — but the gateway is already the single point of total compromise (see the
[threat model](THREAT-MODEL.md)), so this doesn't widen the blast radius.
