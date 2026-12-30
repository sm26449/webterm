# Threat model

This document states **what WebTerm defends, what it does NOT, and why** — so you
can deploy it with full awareness and tell a security bug apart from a design
decision. Read it before exposing it.

## Who it is designed for

WebTerm is a tool for **one administrator, or a small team where every member is
trusted with the whole fleet** — like the people who share an account on a jump host.
Since v1.0.137 each of them can have their own account (own password, passkeys,
2FA) so the audit log records *who*; but all accounts are equally powerful. It is
NOT a multi-tenant SaaS, and there is no way to give someone partial access. Many
decisions follow from this.

## Components and trust boundaries

```
[ Browser ]  --TLS-->  [ Gateway ]  --TLS-->  [ Agent (as its own user) ]  -->  [ Host: PTY, files, commands, forwards ]
   user                 FastAPI+SQLite          ptyd.py (stdlib)
```

- **Browser ↔ Gateway**: TLS + account (argon2 password / passkeys / TOTP),
  `__Host-` HttpOnly/Secure cookie, Origin verified on the WebSocket
  (anti-CSWSH), CSP, per-IP lockout.
- **Gateway ↔ Agent**: the agent authenticates with a **256-bit token** +
  **instance-pinning** (anti-clone). The gateway authenticates to the agent via
  **TLS** (public CA) or **cert pinning** (`insecure`/self-signed mode).
- **Agent ↔ Host**: the agent runs with its user's privileges and never escalates. The install
  command offered by default creates a dedicated unprivileged `webterm` user; installing as root
  gives it root.
  Filesystem operations and commands are NOT sandboxed.

The edge renderer runs without network access. It regenerates the agent routes from bounded gateway inputs, using the public and forwarding domains from the deployment configuration. Traefik reads the renderer’s output volume. Keep `FORWARD_DOMAIN` aligned with the forwarding domain in Settings when changing the wildcard DNS name. Docker discovery permits container inspection, so credentials belong in mounted secret files.

## What it DEFENDS (invariants to maintain)

- **Authentication & session**: no bypass; constant-time login (no account
  enumeration); lockout on the real IP; 2FA step-up on flagged hosts with a **real second
  factor** (passkey, TOTP or SSO re-authentication — the account password alone is refused
  since 3.5.13); the step-up window slides for 5 min but is capped at **60 min from the
  factor**, and since 3.5.13 that cap also locks a terminal kept in use (every client of it,
  share guests included); idle-lock with re-authentication. Mutations on a 2FA host's
  sessions (rename/note) need the step-up; the global command-history wipe needs the account
  password and is audited; command-history writes for a 2FA host need an open window or an
  unlocked terminal of the same account. The WebSocket Origin must match `WEBTERM_PUBLIC_URL`
  on scheme + host + port.
- **Agent authentication** (3.7.0+, agent 61): each agent holds a client certificate from the
  installation's own CA, checked by Traefik during the TLS handshake on `agents.<domain>`; the gateway
  then checks its host id and serial and still requires the token. Once a host has connected that way,
  the token alone is refused (INV-12), so a copied token is useless without the key. Not defended: a
  copy of the whole `~/.webterm/` directory (token + key) from a compromised host, as before; the
  instance fence still applies. Design: [design/AGENT-MTLS.md](design/AGENT-MTLS.md).
- **SSO / OIDC** (optional, off unless configured): authorization-code + **PKCE
  (S256)**; `id_token` validated with a **fixed RS256 allowlist** (no `alg:none`, no
  algorithm confusion), mandatory `aud`/`iss`/`exp`/`iat`, single-use server-side
  `state`, and `nonce` bound to the token. The redirect URI is derived from
  `WEBTERM_PUBLIC_URL`, **never** taken from a request (anti open-redirect); the
  issuer/JWKS come from config. Linking an SSO identity to an existing local account
  requires the IdP to assert `email_verified` (anti account-takeover). See
  [SSO.md](SSO.md).
- **CSWSH / CSRF / XSS**: Origin verified on all browser WebSockets; CSP without
  `unsafe-eval`; `__Host-` cookies.
- **Injection**: parameterized SQL; `target_host` on an allowlist (anti-ANSI
  injection); filtered proxy headers (anti request-smuggling); OSC 133/52
  filtered from untrusted telnet devices; passwords redacted from the transcript.
- **Path traversal / SSRF**: validated paths (uuid sid); the forward target comes
  from the stored row, not from the URL; static SPA containment-checked.
- **Agent updates**: signed with **ed25519**, anti-rollback; the agent rejects
  any unsigned/old update. The key is **per-deployment** (yours), not an external
  one — see [design/SIGNED-UPDATES.md](design/SIGNED-UPDATES.md).
- **DNS hijack / rogue gateway**: standard TLS (public CA) rejects an invalid
  cert; **cert pinning** covers `insecure` mode; a handshake deadline cuts off a
  hostile gateway that dribbles bytes.
- **Forward isolation**: each on an isolated subdomain, HMAC token bound to the
  slug, `__Host-` cookie, anti-SSRF.
- **Post-incident reconstruction**: every state-changing API request is written to
  the audit log (actor, IP, path, status, detail) by middleware, so a new endpoint
  cannot silently escape it; request bodies are never stored. Two deliberate exceptions:
  `POST /api/history` (which has its own table, so logging it is pure noise) and rejected
  requests with no actor — scanner traffic. A 401/403 that *does* carry an actor is kept,
  because that one says something. With one account it
  buys forensics ("what was done with my stolen cookie"); with several accounts it
  also answers *who* — every account is a distinct identity, and since 3.6 every row also
  carries the account id, the host and the channel (`cookie` / `token:<id>`).

### Public (unauthenticated) surface

Everything reachable without a browser session, and what makes it the credential. The full
list is enforced by `tests/route_auth_test.py` (a new public route must be declared there, with
a reason):

- **Login / setup / SSO / passkey login** — the gates themselves; per-IP lockout, single-use
  setup token.
- **Install links** (`/install/…`) — the enroll token *is* the credential: 24 h, single-use
  (group tokens: opt-in, capped, revocable, audited + alerted).
- **Agent downloads** (`/agent/ptyd.py`, `/agent/shell-integration.sh`, `/agent/python/…`) — since
  3.13 only with the host's agent token (`Authorization: Bearer`, which the install script
  carries); the shell-integration command typed in a session carries a random path capability
  instead (in memory, hashed, 10 minutes, 5 uses). Without a credential each answers exactly like a
  path that does not exist, so an anonymous visitor cannot tell the product or its version from them.
- **Live share links** (`#/shared/<token>`, `/api/shared/…`, `/ws/shared/…`) — 256-bit token,
  stored hashed, expiry ≤ 24 h, revocable; die on logout and password change; refused while
  the 2FA idle-lock holds, and locked with the owner's terminal when its 60-minute step-up cap
  is reached. On a 2FA host a guest is served only while a verified operator (signed in, can
  type, unlocked) is attached, and is locked the moment the last one leaves (3.6.34). A live
  link serves only a running session and dies when it ends.
- **Replay links** (`#/replay/<token>`, `GET /api/replay/{meta,cast,text}`, 3.5.12) — read-only
  access to the recording of **one closed session**. 256-bit token, stored as sha256, shown
  once; carried in the URL **fragment** (never sent to the server on page load, never in a
  `Referer`) and in an `X-Replay-Token` header (never in a request path, so not in proxy access
  logs or `audit_log.path`). Expiry is mandatory (1 h / 24 h / 7 days). Unknown, expired,
  revoked or deleted all return the **same** 404 (status, body and headers), and a per-IP limit
  (60 requests/min; 20 misses in 10 min block the IP for 10 min — for valid tokens too, so the
  block is not an oracle) bounds both scanning and the CPU cost of masking. Responses are
  `no-store` + `noindex`. Created only from a browser session, with 2FA step-up on flagged
  hosts; each open is audited and alerted to the creator.
  *Residual risk, by design:* whoever holds the link sees the recording until it expires or is
  revoked — including any secret the best-effort masking did not recognise. Treat a replay link
  like the recording itself.

See [design/ARCHITECTURE.md](design/ARCHITECTURE.md) for the agent's resilience
(crash, stall, OOM, tmux wedge).

## What it does NOT defend (by design — NOT vulnerabilities)

1. **The agent runs with its user's privileges, and there is no sandbox.** Anyone who gets past
   login has that user's shell and files on **all** hosts — exactly like holding an SSH key for
   it. How much that is worth is entirely your install choice: the default command creates a
   dedicated `webterm` user, so it is that user's access; installing as the current user while
   root makes it root's. The agent itself never escalates. *Recommended mitigation:* keep the
   default dedicated user unless a host genuinely needs more.
   **An agent that runs as root, on a host with other local users.** From agent 65 the file
   operations that change something (upload, save, rename, delete, chmod, new folder) resolve
   the parent folder through descriptors, and follow another user's symbolic link only into
   that user's own folders. Before that, a local user could swap one of his folders for a link
   between two clicks of the operator and have the root agent delete or overwrite elsewhere.
   After such a link the operation must land in a folder that user owns; a root-owned
   subfolder inside his folder is refused through his link, and folders a root agent creates
   there become his. A link in a folder that other users can write to (not sticky) is not
   followed either. What the agent cannot prevent: inside a folder a user owns, that user can
   rename the entries, so an operator working as root *directly* in that folder can be led
   from one entry to a sibling of it. Keep root's own data out of other users' folders.
   What stays as it is, on purpose: *reading* (listing, download, preview) follows links, since
   the content goes to the operator, who holds those rights anyway; commands the operator types
   or runs (`tar`, `git`, scripts) behave as they do in any root shell, so the Git panel's
   stage and commit run the repository's own hooks and filters, exactly like `git` in a
   terminal; and a local user can still make tmux refuse to start by creating
   `/tmp/tmux-<uid>` first. Without `/proc` (not Linux) the path is validated but not pinned.
2. **Roles separate hosts and shell / no-shell — not people sharing a shell.** Since 3.6.0
   every account has role bindings (Owner / Admin / Operator / Viewer over all hosts, a folder,
   a tag or one host — [ROLES.md](ROLES.md)). The gateway enforces two real boundaries: **which
   hosts** an account can see or touch (an out-of-scope host is indistinguishable from a missing
   one; lists, search, history, audit and alerts are filtered), and **whether it gets a shell**
   there. Every check runs in one module (`authz.py`), declared per route, fail-closed for an
   undeclared route, before the 2FA step-up. What roles **cannot** do is limit someone *inside* a
   host where they hold a shell-equivalent permission (⚑): that person has the agent user's full
   power on that host, including reading its keys. Three consequences to keep in mind:
   - anyone with a shell on the host that runs WebTerm (or stores its backups) can become Owner
     — bind only Owners over such hosts;
   - deploy keys and jump hosts spread trust between hosts, so both need the permission on both
     ends;
   - an **Admin** is a co-admin for sessions and tokens: it can take over or kill an Owner's
     sessions and revoke everyone's tokens and links — only backups, the signing key and the
     Owner role itself are out of its reach;
   - **restoring a 3.5 backup** re-seeds every account in it as Owner, including accounts demoted
     since the backup was taken;
   - **rolling back to 3.5 silently makes every account a full administrator again** (3.5 ignores
     the role tables);
   - **custom roles (3.6.2)** are built from the same catalogue and obey the same rule as
     bindings: a role can only contain permissions its editor holds over the whole instance
     (old and new set when editing), built-in roles are immutable, a role in use needs
     `users.manage` to edit and cannot be deleted, and nobody can change the access of an account
     that holds more than they do (`authz.outranked`). A custom role that holds everything an
     Owner holds is **not** an Owner for the last-Owner protection — only the built-in Owner role
     counts there.
3. **The gateway is a single point of total compromise.** It commands every agent, with whatever
   privileges each was installed with. A compromised gateway (RCE) = a compromised fleet. The update
   signature protects the **persistence** of the agent code, but `run`/`fs`
   commands are not individually signed. *Consequence:* protect the gateway like
   the crown jewels.
4. **The agent signing key is a trade-off, not a strict upgrade.** There are two
   channels, and picking one decides *who* can put code on your hosts.

   - **Your own deployment key — this is the default, and it is generated for you.** On the
     first boot of an install that has no key and no enrolled hosts, the gateway generates an
     Ed25519 key pair by itself (`gateway/app/main.py`, `signing.should_autogenerate`). From
     then on it substitutes *your* public half into the `ptyd.py` it serves and signs every
     update with the private half. You are independent of the project's key. The cost, and it
     is the one that matters: **the gateway can sign anything**, so an RCE on it *can* implant
     persistent code on the whole fleet.
   - **No deployment key.** Agents embed the *maintainer's* public key and the gateway can
     only **relay** the blob the project signed — it cannot forge another, because it does not
     hold that private key. A compromised gateway then cannot implant persistent code on your
     hosts. The cost: you trust the project's release key, and every instance without its own
     key shares that trust anchor. You land here only if hosts were enrolled before any key
     existed — auto-generation deliberately refuses to run then, because those agents already
     hold a different public key and would rightly refuse updates signed with a new one.

   **The auto-generated key is stored without a passphrase.** A key nobody can type a password
   for at boot is a key that stops auto-updates dead, so the default trades secrecy at rest for
   a fleet that actually receives updates. It means the "keep it encrypted and locked" advice
   below does **not** describe what your install is doing unless you deliberately made it so.

   Neither is "more secure" in the abstract, and the "independence" is thinner than it
   looks: **you already run the project's container image**. If the project is compromised
   you get a malicious *gateway*, which owns the fleet through `run` and sessions — commands
   are not signed and cannot be. So a deployment key does not save you from a compromised
   project; it only decides who may sign an update pushed through the *update channel*.

   Be precise about what that is worth, because an external audit read the older wording
   ("who may replace the agent binary") as a stronger promise than the code makes. A
   compromised gateway can also write `~/.webterm/ptyd.py` directly — through the file
   manager, through `run`, or by typing into a session — and the next restart executes it,
   with no signature involved. Guarding the file manager alone would be theatre: the same
   actor still holds a shell as that user. The signature protects the *channel*, not the
   file on disk. What it buys is that an update pushed to the **whole fleet at once**
   cannot be forged — a blast-radius control, not per-host integrity.

   Where a deployment key is genuinely needed:
   - **You build or modify the agent yourself.** Change `agent/ptyd.py` and the project's
     signature no longer matches, so the gateway refuses to push anything (fail-closed).
     Your own key is the only way to ship your own agent.
   - **Policy**: "no third-party key may authorize code on our machines", even when the
     practical delta is small.

   An **encrypted** key raises the bar: keep it locked and unlock only when you deliberately
   push an update, and a background RCE cannot sign anything because the key is not in memory.
   Auto-update pauses meanwhile, and the gateway says so in four places (red dot in Settings, a
   log line, an email/webhook alert, and the closing report of `upgrade.sh`).

   Two limits, so nobody plans around a property they do not have:

   - **A passphrase can only be chosen when the key is created.** `/api/signing/generate` and
     `/api/signing/import` both return 409 once a key exists, and there is no endpoint that
     adds a passphrase to one or deletes it. To move an auto-generated key to an encrypted one
     you replace `data/agent-signing.key` on disk yourself — and, because that changes the
     public half, every enrolled agent must then be reinstalled.
   - **Locking is a memory operation, not a durable state.** It drops the key from memory, but
     an unencrypted key is loaded again from disk on the next boot, so any restart — every
     upgrade — undoes it. Locking only means something for a key that is encrypted at rest.

   **Truly offline signing is not what the "generate key" button does.** The gateway must hold
   the private key in memory to sign. Offline means: build your own image with your public key
   substituted into `agent/ptyd.py`, sign it with `scripts/sign-agent.py` on an offline
   machine, and ship that image — the gateway then never holds a private key at all.

   Whatever you choose, **decide before enrolling agents**: agents remember the key from
   install time, so generating a key *after* enrolment makes every existing agent refuse
   updates (correctly) until you reinstall it. The gateway now records that refusal, alerts,
   and tells you the remedy — it used to swallow it.
5. **On a pre-3.8 (legacy) volume, scheduled server-side backups are unencrypted** — the
   server holds the vault key in cleartext anyway. On **download** they are encrypted with your
   passphrase. The ops backup (`scripts/backup.sh`) **is** encrypted with
   `WEBTERM_BACKUP_PASSPHRASE`, which `install.sh` generates: an unattended run without a
   passphrase deletes the archive and exits 1 (only `WEBTERM_BACKUP_ALLOW_PLAINTEXT=1`
   overrides that). On a **protected** volume (3.8, encryption at rest) every backup and snapshot,
   scheduled ones included, is an encrypted `WTS1` container that needs the master key, and the
   host archive's passphrase is mandatory.
   A `.wtsnap` left in `backups/` from before the migration stays listed and verifiable on a
   protected volume, and it is **not authenticated**: whoever can write into that folder can
   place one. Nothing is restored from it without an Owner's restore, and System health counts
   these files so they can be removed. The data volume is one volume; no supported setup gives
   someone write access to `backups/` alone.
6. **Automation tokens bypass 2FA and passkeys by design.** A token is a bearer
   secret: whoever holds it acts without a second factor. That is why they are
   deliberately narrow — an explicit allowlist of read endpoints plus fleet `run`,
   mandatory expiry, hashed at rest, revocable, recorded in the audit log as
   `token:<name>` — and why **hosts marked `require_2fa` refuse them outright**:
   step-up needs a human with a passkey. A token can never create accounts, touch
   the signing key, download backups (they contain the vault key) or open shares.
   If you don't run automation, don't create one.
   **The `enroll` scope (integration with a control plane)** is a separate, narrower token: it
   opens only `/api/enroll-tokens` and cannot be combined with `read`/`run`. What a stolen one
   allows: registering attacker-controlled machines as new hosts, only in the root folder fixed
   on the token (or below it), with short enrollment tokens (≤ 60 minutes, 1–500 uses, at most
   120 issued and 500 machines per hour). It also answers whether an `external_id` is in use
   anywhere in the installation, and lets the holder register an id before the real machine
   does (the real enrollment then fails until the rogue host is deleted). Spending an enrollment
   token through `POST /api/enroll-tokens/{id}/hosts` returns the new host's agent token as data;
   that is the same rogue host the install URL already gave, not a host that existed. It also
   reads its own id, scopes, root and expiry, and whether another token **with the same root**
   is active, expired or revoked (by id; nothing about tokens of another root). What it does not allow: reading the host list, running a command,
   opening a session, or changing, moving or deleting an existing host. The residual risk is a
   **rogue host** shown next to real ones: someone with a role on that folder could open a
   terminal on it and type a secret there. Mitigations: every enrollment is audited and alerted,
   the folder is chosen by a person and not by the token, the enrollment tokens die with the
   automation token or when its creator loses `hosts.create` or `hosts.enroll`, and a host reports its own
   hostname and address in the list. Keep the root folder separate from folders people work in
   by habit.
   **The `hosts` scope** (same integration; it may share a token with `enroll`, never with
   `read`/`run`) opens only `/api/integration/hosts`. What a stolen one allows, on **agent hosts
   in the token's root folder or below it** and nowhere else: reading their name, folder, tags,
   note, external id and online state, and which external ids were retired there in the last two
   years (with the folder they had and when); renaming them; moving them between subfolders of the root
   and changing their tags, which changes **who sees them** (a tag or folder that some role is
   bound to gives those people the host, and removing one takes it away); turning *Require 2FA*
   on (when its creator holds `host.admin` there); and retiring them, which removes the host from EverShell together with its forwards,
   deploy-key records and session history (the audit log stays). That last one is the real
   damage: the second access path to those machines is gone until they are enrolled again. What
   it does not allow: a shell, a command, a file, a session, a credential, turning *Require 2FA*
   off, any change to a *Require 2FA* host (it can only read one), seeing or touching a
   crown-jewel host, closing a live session, or anything on a host outside the root folder (those
   answer exactly like a host that does not exist). A rename has one side effect worth knowing:
   `WEBTERM_OIDC_ROLE_MAP` names hosts by name and resolves them at start, so a token that renames
   a host to a name the map uses can make that entry ambiguous (skipped) or attach it to its own
   host at the next restart, the same as a person with `host.edit` can. It never exceeds what its creator holds on the host. Keep hosts that matter
   out of the root folder or mark them *Require 2FA*.
   **The `remote` scope** (3.13; same integration and root folder, never with `read`/`run`)
   **writes credentials**: it opens `POST /api/integration/hosts` (create an SSH or telnet host)
   and `PUT /api/integration/hosts/{id}/credential`. What a stolen one allows, only under the root
   folder: creating SSH/telnet hosts that point wherever the thief wants, with a host key and a
   password the thief chose (at most 120 an hour; each one audited and alerted), which is the
   same **rogue host** risk as `enroll`, except that no machine has to run the agent; and
   overwriting the stored credential of an SSH or telnet host under the root (people then fail to
   sign in, or sign in to that same pinned server with the thief's account). Credentials are
   encrypted at rest like those typed in the browser and **write-only**: no route returns them,
   the audit log records only the method and the host-key fingerprint. What it does not allow:
   reading a credential, changing where a host points (address, port, type, jump host: INV-01),
   changing or removing a pinned host key (a different key is refused; the dial still stops
   before authenticating on a mismatch and raises the host-key alarm for a person, INV-03),
   pinning a key on an existing host or clearing its host-key alarm (an SSH host without a pin,
   such as one a person added, is refused until a person confirms its key), setting
   `credential_policy: ask` (a password prompt on a target the thief chose), TOFU
   for any host it created (the expected key is required and pinned at creation), creating,
   flagging or touching a *Require 2FA* host or using one as a jump host (INV-04, INV-06), or a
   jump target through anything but an agent host under the same root on which its creator holds
   `forward.manage`. Residual risk: a person who opens a terminal on a rogue host and types a
   secret there gives it to the thief; the mitigations are the same as for `enroll` (a root
   folder kept apart from the folders people work in, the alert, the audit log, revocation).

   **The integration webhook secret** only signs outgoing
   events: with it someone can forge events to the receiver, not act on EverShell. There is no
   launch link and no launcher key in this version.
7. **`insecure` mode** (TLS without validation) — an **opt-in** footgun for
   IP/self-signed deployments. Cert pinning makes it usable, but in production
   use a **domain + public CA**.
8. **With SSO on, the IdP is a trust anchor.** Whoever the IdP lets authenticate
   *and* places in the instance's group gets in. A **new** SSO account starts with no role
   ("no access yet") unless one of its IdP groups is mapped to a role (3.6.2, Settings → Users &
   roles → SSO group mapping), while accounts that existed at the 3.6 upgrade became Owners. With
   a mapping, **IdP group membership grants WebTerm roles**: whoever can add people to a mapped
   group (an IdP admin, or a self-service group in the IdP) can grant that role. Map only groups
   whose membership you control as tightly as the role deserves, and never map a self-service
   group to Owner or Admin. Group roles reach **only accounts without a local password**: an
   account adopted by email keeps its password, and whoever set it (say, an Admin who created the
   account before the person's first SSO sign-in) must not inherit the person's group roles — so
   it gets none until the person removes the password, which also revokes its passkeys and 2FA.
   A `*` mapping with real power is Owner-only and always raises a critical alert. SSO-derived bindings are re-checked at every SSO login and SSO
   step-up; an SSO account that signs in with a **passkey** instead keeps its SSO-derived roles
   until its next SSO sign-in or step-up (remove the mapping or the binding to revoke at once).
   Since 3.6.5, `WEBTERM_OIDC_SSO_ONLY=1` refuses the passkey as first factor for SSO-only
   accounts and `WEBTERM_OIDC_SESSION_MAX_HOURS` bounds a session's absolute age, so the groups
   are re-read at least that often. Automation tokens are not bound by either (revoke them by
   hand); a **forward ticket** issued after `WEBTERM_OIDC_SESSION_MAX_HOURS` took effect is capped
   to the issuing session's remaining age, so it dies with the session rather than outliving it;
   and **SCIM (3.6.11)** lets the IdP push a deactivation that takes hold at once — an account the
   IdP disables (or deletes) can no longer authenticate and loses every right immediately.
   **`WEBTERM_OIDC_ROLE_MAP`** (3.6.5) maps groups to roles from `.env`: whoever can write the
   server's `.env` already holds the database and the vault key, so it is trusted like the server
   admin — but **Owner is never granted from it** (nor a custom role with Owner-only
   permissions, nor `*`), a malformed entry is skipped and grants nothing, and every refusal is
   logged and audited (Owner: critical alert). The default map gives **Admin over all hosts** to
   the IdP group `wt-admins`: whoever administers that group in the IdP administers WebTerm.
   So the IdP's own security is in scope: its MFA, its
   session/consent settings, and **which users you put in the `wt-access` group** and in every
   mapped group.
   WebTerm defends its half (token validation, verified-email adoption, group
   re-check); it cannot vouch for accounts the IdP itself issues. Separate trust
   levels by running **separate instances**, each gated by its own group, and keep
   the **break-glass** local admin's password/passkey safe for when the IdP is down.
9. **A host's identity is its enrolled agent.** Stored secrets that run *on* a host (saved
   database connections in the Toolbox, `stored` policy) are handed to whichever agent is
   enrolled for that host at launch. Re-enrolling the host (a new install link: `host.admin`
   plus step-up on 2FA hosts, audited) on another machine therefore gives that machine those
   secrets at the next launch. What *is* defended (since 3.6.34): moving a saved connection, a
   backup destination or an SSH/telnet host to another server, port or protocol asks for its
   password again, so editing a target cannot redirect a password the editor never saw.
10. **Encryption at rest (3.8) protects copies, not a running server.** With the master key in a
    file outside the data volume, a copy of the volume or of any backup does not give away the
    stored credentials, and (with `WEBTERM_TX_RECORDINGS=1`) not the recordings either. What it
    does **not** defend: code running in the gateway or root on its host (the key is in memory and
    on that host's disk); a copy of the **whole** disk or VM when the key file is on it (keep the
    key off the host if you need that); a memory snapshot; and, in 3.8.0, the SQLite database file
    and its WAL, which stay readable (host names and addresses, accounts, the audit log, command
    history). The system also cannot detect an attacker who replaces the **whole** state with an
    older authentic copy. An erased recording stays erased across restores only while the erasure
    journal reaches an SFTP/FTPS destination; when that cannot be proven the restored recordings are
    quarantined rather than served. The full matrix: [design/ENCRYPTION-AT-REST.md §2](design/ENCRYPTION-AT-REST.md#2-threat-model-and-what-we-promise).
11. **The edge policy still trusts two inputs from the gateway.** The edge renderer writes the
    proxy's routes from fixed templates, so a compromised gateway cannot add routes or services.
    It can still do two things. It chooses the certificate authority that agent mTLS trusts, so it
    could make the proxy accept client certificates from an authority of its own. And when the
    renderer rejects a proposal, the last published policy stays in force with no expiry, so a
    gateway that stops sending valid proposals freezes the allow and deny lists as they were. Both
    need code running in the gateway. Accepted for 3.9.x (audit 2026-12-05, H1); a certificate
    authority provisioned outside the gateway's reach is planned as a separate, install-level
    change.

**The single-gateway lock is checked when it is taken, not afterwards.** At start the gateway
refuses a data directory or `.lock` file that someone other than its own user (or root) could
write, then holds an exclusive lock on that file for as long as it runs. It does not re-check the
permissions later. To get a second gateway onto the same data, someone has to replace the lock
file, which needs write access to the data directory, and whoever has that can already read and
change the database and the key file directly. A second gateway would add data corruption, not
access. Accepted (quality report 2026-12-15, formal model of the lock).

**A leaked signed-launch key signs in as linked accounts.** With the signed launch configured
(`WEBTERM_LAUNCH_ISSUER` + an Ed25519 public key, [SIGNED-LAUNCH.md](design/SIGNED-LAUNCH.md)),
whoever holds the launcher's private key can mint assertions for any identity a person has linked,
and so sign in to those EverShell accounts **without their password**, and without a second factor
when the account has neither TOTP nor a passkey (the person still has to press Continue in that
browser, which an attacker driving their own browser does). Limits that hold even then: no account
that was never linked by hand (linking starts in EverShell, needs re-authentication and a nonce
bound to the person's own browser session, and a link sent to someone else links nothing); never an
Owner account, checked at every launch (INV-16); TOTP or a passkey asked when the account has one;
roles, step-up on *Require 2FA* hosts and re-auth for secrets unchanged; assertions single-use and
≤60 s; every launch sign-in audited and alerted like any new sign-in; the keys come only from the
environment or a file, so a hijacked browser session cannot add a launcher. *Mitigations:* keep the
private key in the launcher's secret store, rotate it (several public keys may be trusted at once),
ask people with access that matters to enable TOTP or a passkey, and remove a key from the
environment to stop every launch at once. Accepted by design (owner decisions D1–D4, 2026-12-22).

## Outbound connections the gateway makes on its own

There is **no telemetry**: nothing the gateway sends carries an identifier, a host list, or
counters about your instance. But "exactly one you did not ask for" stopped being true as
3.6.7–3.6.9 added self-checks, so here is the full list of connections the gateway can make on
its own, each with its schedule and its off switch:

- **Update check** — `GET https://api.github.com/repos/<repo>/tags`, at most **once a day** (plus
  the explicit "check now" button), to answer "is there a newer version?". A failure is cached
  for an hour so a poll loop cannot burn GitHub's unauthenticated rate limit. Off with
  `WEBTERM_UPDATE_CHECK=0` (env wins) or the toggle in Settings → Updates.
- **IdP discovery probe** — only when SSO is configured: an **hourly** fetch of the OIDC discovery
  document and JWKS from your configured issuer, so System health can flag the IdP as unreachable
  before a login does. Goes only to the issuer you set. No SSO configured → never.
- **TLS certificate check** — a **daily** TLS handshake to read the certificate each monitored
  name is actually serving. It goes to **Traefik inside the compose network**; the public name is
  used only as a fallback for the main domain. Off with `WEBTERM_CERT_CHECK=0`.
- **Forward-domain DNS probe** — when a forward domain is configured, a **daily** check that
  `wtcheck.<your forward domain>` resolves, so a broken wildcard is caught before a forwarded app
  fails. (Before 3.6.8 this ran only while the port-forwarding panel was open; it is now a daily
  background check.) It targets your own domain and carries nothing.
- **Portable Python** — the first time you add a host whose own Python is too old, the gateway
  downloads a `python-build-standalone` build from GitHub **on demand** and caches it in its
  volume (so later hosts reuse it). Triggered by an install you initiate, not scheduled.
- **Integration webhook** — **opt-in only**: with `WEBTERM_INTEGRATION_WEBHOOK_URL` and its
  secret set, a signed POST to that URL when a host that has an `external_id` is enrolled, comes
  online, goes offline, is retired or refuses an agent update (host id, external id, name and
  folder, plus agent versions and a fixed refusal code), and nothing about hosts without an
  `external_id`. It also sends the security signals already alerted on (`security.*`: host key
  changed, lockouts, new logins, account/role changes, automation tokens, launch links) and
  `token.expiring` (token id, name, scopes, expiry), with the
  account id and email and the client IP where the alert shows it; never a secret, token value,
  hash, session id or raw User-Agent. Unset → never.
- **Heartbeat (dead-man switch)** — **opt-in only**: with `WEBTERM_HEARTBEAT_URL` set, a periodic
  GET to that URL while the gateway is healthy, so an external monitor notices if it goes silent.
  Unset → never.

External name resolution for all of the above (the IdP, the SMTP relay, GitHub) uses the DNS
servers in the `app` service's `dns:` setting — **8.8.8.8 / 1.1.1.1 by default**, overridable with
`WEBTERM_DNS1`/`WEBTERM_DNS2` to a resolver you control. Docker's embedded resolver still does
service discovery for `traefik`/`dockerproxy`; only the external hop uses these.


Applying a restore invalidates web sessions, live and replay links, API tokens, SCIM credentials and pending agent enrollment tokens. Sign in again and issue fresh credentials for integrations. Already enrolled agents retain their host identities.

The **installer** (not the gateway) makes one more, once: `GET https://api.ipify.org`, to compare
the machine's public IP with what your domain resolves to and warn you before you discover the
mismatch through a failed certificate. It sends nothing about you beyond the request itself, it is
skipped if it fails, and it never runs again after installation.

Every other outbound path exists only because you set it up: SMTP alerts, the alert webhook, cloud
backup (Google Drive / Dropbox, SFTP / FTPS), and the SSH/telnet hosts you added. With encrypted
recordings on (3.8), the gateway also talks to your SFTP / FTPS backup destination on its own:
it uploads the head of the erasure journal after an erasure, reads it back, and lists the
destination on its periodic passes to pick up erasures made by another copy of the installation.
It goes only to the destination you configured and carries only that journal. Unconfigured, none of them
make a connection. For an air-gapped or egress-filtered install, the switches above (and leaving
SSO/heartbeat/backup unset) leave only the daily internal cert handshake.

On a public repo the check needs no credentials. `WEBTERM_UPDATE_CHECK_TOKEN` exists
only for private repos and is deliberately optional: a GitHub token inside the gateway
is reachable by anyone who reaches the gateway.

**There is no telemetry.** WebTerm never reports usage anywhere. Who accessed *your*
instance is answered locally by the audit log, not by us.

## Safe deployment rules

1. **Domain + HTTPS + passkeys** — not just IP/password.
2. **Keep the default dedicated agent user** — do not install as root unless a host needs it.
3. **Decide the signing key before enrolling agents** (see invariant 4): a fresh install
   generates its own unencrypted deployment key on first boot — knowing it lets a compromised
   gateway sign agent code. To use your own or a passphrase-protected key instead, put it in
   place before first boot or before enrolling hosts: `/api/signing/generate` and `/import`
   return 409 once a key exists, so you replace `data/agent-signing.key` and
   `data/agent-signing.pub` on disk and restart the gateway.
4. **Protect the gateway** — it is the security SPOF. Firewall, HSTS, timely updates.
5. **Off-host + encrypted backups**; an **offline** copy of the signing key
   (without it you can no longer sign updates), and on 3.8 an offline copy of the **master key**
   (`secrets/master-key/master.key`): without it neither the installation nor its backups open.
6. **Do not expose `insecure`** in production.

## Reporting an issue

If you find a way to break an invariant from "What it DEFENDS" — or to escalate
without the premises in "What it does NOT defend" (e.g. from unauthenticated) —
see [SECURITY.md](../SECURITY.md). Do not open a public issue.
