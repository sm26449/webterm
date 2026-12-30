# Changelog

All notable changes to EverShell (called WebTerm until 3.7.0). Format based on [Keep a Changelog](https://keepachangelog.com/).
The number in parentheses after *agent* is `AGENT_VERSION` from `agent/ptyd.py` — agents refuse any
update carrying a lower one, so it only ever moves forward.

Entries say **why** a change exists, not only what changed. A fix without its cause tends to come
back.

## [Unreleased]

### Added

- **A control plane can check the token it was handed.** `GET /api/integration/health` now says,
  about the token that asks, its id, every scope it holds, its root folder and when it was
  created, next to the expiry it already gave. A person creates the token in the browser; until
  now the other side could only try a route and see a 200 or a 403, which says nothing about a
  second scope or another root. Never the value, the hash, the name or the creator.
- **A rotation can be read.** `GET /api/integration/tokens/{id}` answers `active`, `expired` or
  `revoked` for a token with the same root folder as the asking one, and the same 404 for
  anything else. Revoking deletes the token, so there was nothing to ask; a control plane had to
  keep the old secret to learn that it no longer worked. The gateway now keeps the id, the root
  and the time of every integration token that stops existing (table `gone_tokens`, written by a
  trigger so account deletion and a restore are covered too).
- **Enrolling without the install script.** `POST /api/enroll-tokens/{id}/hosts` (scope
  `enroll`) spends one use of an enrollment token and returns the new host's id and its agent
  token as data, once. A control plane that installs the agent from its own release no longer
  has to run a script the gateway produced, put the enrollment token in a URL, or cut the agent
  token out of a shell script. It is the same host, alert and limits as one run of the install
  URL; both now go through one function, which counts the use and creates the host in one
  transaction: a failure while the host is written no longer burns a use (it did on the
  install URL, where only the unique-index refusal was compensated).
- **Retired hosts can be read.** `GET /api/integration/hosts/retired` (scope `hosts`) lists the
  hosts with an external id that were deleted under the token's root, by a token or by a person,
  for two years. Retiring deletes the host and host ids are reused, so "that id answers 404"
  never proved a retirement, and the `host.retired` webhook event is lost on a restart. The
  record is written in the same transaction as the delete, from the row that is deleted.

## [3.13.3] — 2026-12-28 · agent (66)

### Changed

- **The agent and its installer say EverShell.** Agent 66 writes `Description=EverShell agent (ptyd)`
  into the systemd unit it creates when you turn on starting at boot, and its `info` and `uninstall`
  messages use the new name. The installer the gateway serves writes the same unit
  description and an `# EverShell shell integration` comment into `~/.bashrc` / `~/.zshrc`. Nothing
  that finds these files changes: the unit is recognised by its `ExecStart`, the shell line by its
  path, so units and rc lines written by older versions keep working and are not rewritten.

### Removed

- **The agent's `shutdown` operation.** No gateway version has ever sent it (audit 2026-12-25,
  D7-6), so it was an untested way to stop an agent remotely. Agent 66 answers it with `bad_op`,
  like the other unused operations removed in agent 57. Stopping an agent stays local
  (`ptyd.py stop`, `systemctl --user stop webterm-agent`) or goes through Uninstall.

## [3.13.2] — 2026-12-26 · agent (65)

### Changed

- **Server messages now say EverShell.** The first-run log line, re-authentication prompts, SCIM
  errors returned to the identity provider, account-created alerts and the `[EverShell]` notes
  written into the terminal still used the old name. Compatibility identifiers keep it on purpose:
  `WEBTERM_*` settings, `X-WebTerm-*` headers, the SCIM `realm`, the cloud-backup folder name and the
  shell-integration line in `~/.bashrc`. `docs/ALERTS.md` now shows the `[EverShell]` subject prefix
  that emails and webhooks have used since the rename.
- **The product name in installers and key docs.** The `install.sh` and `setup.sh` banners, the titles
  of the install guide, the docs index and the runbook, a backup download page and the
  security-report email subject now say EverShell. The agent's systemd description and its
  `~/.bashrc` line keep the old name until the next agent release, so that installer and agent
  write the same text.
- **`SECURITY.md` and the README said that anyone past the login reaches every host.** Roles limit
  which hosts an account reaches. The text now says that the agent user's access applies on the
  hosts where the account has a shell, and on every host only for an Owner, a fleet-wide role or a
  compromised gateway (audit Q7-3).
- **The Kolokat integration page says what Kolokat is**: the author's hosting control plane, not
  public yet. Nothing in the integration is specific to it; any control plane can use it.

### Fixed

- **One stalled browser no longer freezes a shared terminal for everyone else.** Control messages
  sent to all clients of a session (the roster, "someone attached", locked/unlocked) went out one
  client at a time with no deadline. A browser that stopped reading could hold up the others,
  including a second client trying to attach. Each client now gets its own 10-second deadline. A
  client that misses it is dropped: locked at once, removed from the roster, its input refused, and
  its connection handler ended even if the stalled connection never closes. It delays the others
  once, by at most 10 seconds (audit A2-1). The same drop now applies to a client that stops
  answering keepalives, and to a guest the owner kicks: kicking a stalled guest used to freeze the
  owner's own terminal. Message order is unchanged.
- **A slow identity provider no longer freezes the gateway.** "Sign in with SSO" fetched the
  provider's discovery document, exchanged the code and read its keys on the gateway's main loop.
  When Authentik or DNS was slow, every click stalled every terminal and page for up to 10 seconds
  per request. These calls now run on a worker thread.
- **Outbound network calls have their own worker pool.** Alert emails and webhooks, push, cloud
  backup, the update check, MQTT and the DNS lookups for SSH dials shared one small pool with the
  work terminals depend on (replay on attach, history). A DNS outage combined with a burst of alerts
  could fill it and stall every new attach. They now use a separate, bounded pool (audit A5-1).
- **SFTP / FTPS backup servers go through the same address check as everything else.** Hosts,
  forwards, SMTP, MQTT and webhooks already refused cloud metadata, link-local, multicast and
  broadcast addresses; the off-host backup destination did not. It is now refused at save, at probe
  and at every connection, including a name that resolves to such an address. A backup server on
  your LAN or the same machine still works (audit A3-1).
- **Someone with a stolen session could lock you out of managing your passkeys.** Five wrong
  passwords on the passkey enroll/delete screen locked that check for 15 minutes, and during that
  time it refused even your correct password. The step-up and account screens already let the
  correct password through in that situation (so the owner can always change the password and end
  the attacker's session). Both now use one implementation with that rule (audit A1-1).
- **A test for the "locked client cannot keep the terminal awake" rule.** Removing the guard that
  stops a locked client's scroll/mouse presence from postponing the idle lock passed every test;
  now one fails (audit A6-1).
- **The install guide pointed to v3.6.25.** `docs/INSTALL.md` told new operators to check out, and
  deploy, a release from October. It now names the current release. `scripts/check-version-pins.sh`
  checks every `git checkout`, `deploy.sh` and `upgrade.sh` example in README, docs and the site
  against `GATEWAY_VERSION`, in CI and in `ci-local.sh unit`.
- **`_FILE` variants of secret settings reach the gateway.** Both compose files passed only
  `WEBTERM_HEARTBEAT_URL`, the webhook URLs and secret, the update-check token and the launch link
  URL, not their `_FILE` variants, so a setting written only as `_FILE` silently did nothing. Both
  are passed now, and `tests/compose_env_test.py` checks every secret read through `_secret()`. The
  docs now say where a `_FILE` path works: on the standard deploy, only the setup token, the OIDC
  secret and the SMTP password are mounted as files. Keep the others in `.env`.
- **`ci-local.sh lint` matches CI**: Node 24 and a single `npm ci` for eslint and vitest. Before, it
  used Node 20 (npm 10) and installed twice, so a lockfile CI accepted could fail locally.
- **Docs**:
  - `docs/CONFIGURATION.md` now lists the first-Owner bootstrap, `WEBTERM_LOG_FORMAT` and the
    signed-launch settings.
  - `CONTRIBUTING.md` says gitleaks scans the working tree (`--no-git`), not the history.
  - The ci-local step list includes `hscroll` and `mqtt`.
  - The docs index links SIGNED-LAUNCH and AGENT-63.
  - Three recovery commands in `docs/RUNBOOK.md` failed as printed (audit Q7-4): clearing the
    bootstrap marker did not name `docker-compose.prod.yml`; the "lost 2FA and recovery codes"
    fallbacks combined `docker exec -it` with a script on standard input and needed the gateway
    running, although they are meant for when it will not start (now a one-off `run -T`); and the
    broker certificate renewal named a `mqtt-provision` command that a stock install does not have.
  - `docs/FEATURES.md` no longer calls the status-bar clock a server clock (it is the browser's
    clock in the chosen time zone) or promises the full history of everything a host printed
    (history is capped per session) (audit Q7-6).
- **English words in the Romanian interface.** The Add-host "Hostname / IP" label, the serial
  console's Baud / Stop / Flow labels, the forward-domain setup steps, the "owner" badge in the
  session roster, every "exit N" status, the event-loop "max" in Status, the title of a Docker logs
  tab, the theme-import errors and the last-resort crash message now follow the chosen language.

### Removed

- Unused code found by the audit: `alert_history.forget_user` (account deletion already does the
  same two deletes), `txhub.committed_at_db`, `core.fs_size`, `config.email_alerts_enabled`, and in
  the frontend `CollapseLeftIcon`, `loadData`, `hasInsertTarget` and `jobStatusText`. A second pass
  removed `security.require_scope` and `vault_mode`, `stepup.background_stepup_ok` (callers already
  use `background_stepup_at`), `backup._check_staged_signing`, `wtbk.chunks_for`, nine unused
  constants, `isDefaultSessionTitle` and 18 translation strings no screen showed any more.
- A second copy of the capped request-body reader. Login, the CSV host import and signed launch now
  share `errors.read_capped_body`.

## [3.13.1] — 2026-12-24 · agent (65)

### Fixed

- **Scrolling up in a full-screen app no longer looks like lost history.** On reconnect, a terminal
  running Claude Code, vim, less or htop showed only one screen, then the line "history above",
  and above it very old lines (for example `dmesg` from boot). A full-screen app draws on the
  terminal's alternate screen, so its history is never in the terminal, while tmux still hands
  over the shell output from before the app started. The separator line now says so: the app below
  is full-screen, scroll inside it, and the lines above are from before it started. Gateway only;
  the agent is unchanged.
- **The mouse wheel scrolls inside Claude Code and vim again after opening a terminal.** A terminal
  opened in a new tab or on another device often could not scroll inside a full-screen app: the
  wheel moved the browser's own copy of old lines instead. tmux announces mouse support only when
  its client starts or resizes, and that moment had long left the replayed output. On attach the
  gateway now asks tmux whether the mouse is on and, if so, replays tmux's mouse modes first. The
  wheel then reaches the app, or tmux's own scrollback at a shell prompt, as it already did after a
  resize. Gateway only; the agent is unchanged.
- **The "Locking soon for inactivity" warning now matches what actually locks.** It counted down
  from one clock for the whole window, so typing in any terminal reset it, while the server locks
  each terminal on a 2FA host by the input in that terminal. "I'm still here" could not save a 2FA
  terminal in a tab that was not open, and a terminal that was already locked kept bringing the
  warning back after every pause. Each open, unlocked 2FA terminal now reports its own lock time,
  taken from the server, and the warning follows the nearest one. A locked or closed terminal no
  longer counts, and a tab that is not open locks as before and asks for the passkey when you
  return to it. The absolute 60-minute limit since the last sign-in factor is not an inactivity
  lock, so the button cannot extend it.

## [3.13.0] — 2026-12-23 · agent (65)

### Added

- **"Open terminal" from another system (Kolokat).** A person working in the control plane had to
  find the machine again in EverShell and sign in a second time. Now a link
  `https://<gw>/#/x/<external_id>` opens that host's "New session" launcher (after the sign-in page
  if needed), and a **signed launch** (`/launch#a=<assertion>`) also skips the sign-in. The signed
  launch is off until `WEBTERM_LAUNCH_ISSUER` and an Ed25519 public key
  (`WEBTERM_LAUNCH_PUBKEY_FILE`) are set; keys never come from Settings. A launch signs in only an
  account its owner linked by hand, never an Owner. Linking starts in Settings → Account &
  security (password and second factor) and is confirmed by the launcher for that same browser
  session (`WEBTERM_LAUNCH_LINK_URL`), so a launch link sent by someone else can never attach their
  identity to your account and a leaked launcher key alone cannot sign in as anyone who never
  linked. A launch that creates a new session first says which account it signs in as and waits
  for Continue, or asks for TOTP or a passkey when the account has one. Links are listed and
  removed in the same Settings section. Assertions are single-use and live at most 60 seconds; every refusal looks
  the same to the browser and the reason goes to the audit log. Format: the `LaunchAssertion`
  schema in `docs/api/integration-openapi.json`; see docs/INTEGRATION-KOLOKAT.md.
- **SSH and telnet hosts from a control plane.** Switches, PDUs and machines without an agent had
  to be added by hand. Automation tokens get a `remote` scope that creates SSH and telnet hosts
  under the token's root folder and replaces their credentials. No route ever returns a
  credential. An SSH host must come with its expected host key, pinned at creation, so a token
  never trusts a key on first use and never changes a pinned one. Tokens never create, flag or
  touch *Require 2FA* hosts; a jump goes only through an agent host under the same root; every
  creation is audited and alerted, at most 120 an hour per token. An existing `hosts` token does
  not gain this: `remote` is a separate scope and permission (`hosts.remote`).
- **Folders as a tree, and a role over a whole subtree.** `kolokat/project-x/nodes` now nests
  under `kolokat/project-x` and `kolokat` in the sidebar, each level collapsible, and renaming a
  folder moves its subfolders. A new role scope, "Folder and all subfolders" (`subtree:<name>`,
  also in SSO group mappings and token roles), gives a per-project operator the whole tree,
  including subfolders created later. Plain "Folder" bindings stay exact and do not widen on
  upgrade (INV-17); only someone who holds the role over the whole subtree can grant it.
- **More webhook events for the control plane.** `agent.update_failed` (once per host and target
  version, with a fixed reason code) and `security.*` (host key changed, login lockouts, new
  logins, account and role changes, automation tokens created or revoked, launch links), as typed
  fields only. Webhooks are best-effort and lost on restart: poll `GET /api/integration/hosts` as
  the source of truth.
- **Automation tokens warn before they expire.** An expired token silently stopped enrollment and
  retirement. At 14 days and again at 3 days before expiry, administrators get one alert (email
  and in-app) and the webhook one `token.expiring` event. Renewal stays manual on purpose: a token
  that could renew itself would never die if stolen.
- **Running EverShell as a service.** `WEBTERM_BOOTSTRAP_OWNER_EMAIL` +
  `WEBTERM_BOOTSTRAP_OWNER_PASSWORD_FILE` create the first Owner on an empty instance before
  anything is served, so the setup page never opens and nobody can claim the instance first; a bad
  value refuses to start, and the password is accepted from a file only.
  `WEBTERM_LOG_FORMAT=json` writes one JSON object per log line, plus an access line per request
  without query strings, path tokens, headers or cookies. `GET /api/integration/health` (token
  with scope `hosts` or `enroll`) reports version, database, agents online under the token's root,
  webhook queue and the token's own expiry, so an orchestrator can probe readiness while
  `/healthz` stays anonymous and reveals nothing.

### Changed

- **The agent install command is one short line, and the installer is a script you can read.**
  The old command was a long `(U=…; if command -v curl …; elif wget …)` chain that was hard to
  check before pasting it into a root shell. It is now `curl -fsS https://<gw>/install/<token>.sh | sudo sh`
  (or `| sh` for the current user). The installer is its own file with a header that lists every
  step and what it does not do, prints `[n/8]` for each step, and shows its plan before changing
  anything. Run with sudo it asks which user the agent runs as (default: a new user `webterm`
  with no password and no sudo); with no terminal it picks `webterm`. As root it only creates the
  user, enables linger and installs tmux; the agent, its config and its service are set up as the
  agent's user. The UI also shows how to download the script, read it, and run it afterwards.
  A download cut short runs nothing, the install password stays a header, and the command needs
  `curl` on the host.
- **The installer can be driven by automation.** cloud-init and Ansible (Kolokat) cannot read
  messages meant for people. `--json` never asks anything, writes the human output to stderr and
  prints exactly one JSON object on stdout when it exits (success, failure or a signal), and the
  exit codes are now documented and stable (2 usage, 3 unsupported system, 4 download/TLS,
  5 token refused, 6 permission, 7 agent did not start, 8 cancelled). See docs/INSTALL.md.
- **No more blind trust in a self-signed gateway at install time.** `--gateway-ca FILE` verifies
  every download against your CA, and `--gateway-fingerprint HEX` accepts only the gateway key
  you name. In both cases the agent gets that key as its pin before it first connects, instead of
  trusting whatever certificate it sees first.
- **The agent files are no longer public.** `/agent/ptyd.py`, `/agent/shell-integration.sh` and
  the portable Python reveal the product and its version, so they now answer only with the host's
  agent token (the installer sends it from a private file, never on a command line); anyone else
  gets the same answer as a page that does not exist. The "Enable shell integration" command typed
  in a session carries a one-time link instead (10 minutes, 5 downloads). BusyBox `wget`, which can
  send the token only on its command line, is no longer used; the installer downloads with curl,
  GNU wget or python3.
- **Installer hardening.** Alpine hosts (BusyBox `adduser`, no `useradd`) can now get the
  dedicated user; the agent's part of the install runs with a fixed `PATH` instead of root's; and a
  downloaded installer in a group-writable folder is refused like one in a world-writable folder,
  as is one that other users can write to or that belongs to another user. With `--gateway-ca` the
  installer no longer uses GNU wget (it also trusts the system CAs, so the token could reach a
  publicly trusted impostor); a downloaded agent that fails its checksum no longer deletes the
  agent already installed; and only an HTTP 404 counts as "token refused" (exit 5).
- **Folder names are normalised on save.** Empty parts and leading or trailing `/` are dropped,
  and `.`/`..` parts or names over 120 characters are refused (`host.badFolder`), so a folder path
  means one thing to the tree and to roles. Existing folders saved unchanged stay as they are. The
  sidebar's folder chips now show top-level folders, each filtering its whole subtree.
- **Install commands created before the upgrade stop working after it.** They live up to 24 hours,
  and the old installer downloads the agent without the host token the gateway now requires, so it
  fails at the download step. Create a new install command after upgrading.

## [3.12.2] — 2026-12-21 · agent (65)

A frontend-only fix. The agent is unchanged, so hosts keep agent 65 and nothing on them updates.

### Fixed

- **The app no longer slides sideways when many tabs are open.** Each tab carries a hidden status
  label for screen readers. It was placed relative to the page, not to the tab bar, so neither the
  tab bar nor the app clipped it. With many tabs the page became several times wider than the
  screen. A sideways swipe on a touchpad, or focus moving to a tab, then shifted the whole app to
  the left, sidebar included. The labels now stay inside the tab bar. Every hidden screen-reader
  label is also pinned to the corner of its container, so no other one can widen the page this
  way. 3.12.1 fixed a different cause of sideways scrolling (a shared session wider than a narrow
  window). It did not fix this one. Afterwards a browser sweep opened every button and panel at
  three widths (1036 px, 1600 px and a phone) with 19 tabs open. It found no other place where the
  page scrolls sideways.

## [3.12.1] — 2026-12-20 · agent (65)

A frontend-only fix. The agent is unchanged, so hosts keep agent 65 and nothing on them updates.

### Fixed

- **The terminal no longer slides sideways in a narrow window.** When the same session is open in
  a wide window and a narrow one (a phone and a desktop, say), the terminal takes the size of the
  window used last. In the narrow one it was then wider than its pane. The pane hid the extra
  columns but could still be scrolled. A click, a text selection or a sideways swipe shifted the
  terminal to the left, and there was no way to scroll it back. The pane now clips the extra
  columns and cannot scroll. Type in the narrow window and the session resizes to fit it.

## [3.12.0] — 2026-12-16 · agent (65)

An independent security check of two areas an earlier review had only read: backup files the
gateway did not produce, and the agent's file operations on a host with other local users. The
agent changes, so every host updates its agent; nothing changes in how you use the product.

### Security

- **A root agent can no longer be steered into other folders by a local user (agent 65).** The
  file operations checked only the last part of a path for symbolic links. A local user who
  owned a folder on the way could replace it with a link between two clicks of the operator,
  and an agent running as root then deleted, overwrote or changed permissions in the folder
  the link pointed at. Reproduced: a root-only folder deleted, a `0600` file of root replaced,
  and text chosen by the local user saved by the editor into a file of root. Upload, save,
  rename, delete, chmod and new folder now resolve the parent folder step by step and act
  relative to it, so a later swap changes nothing. A link that belongs to another user is
  followed only into folders that user owns; otherwise the operation is refused with a
  message that says so. Links of root and of the agent's own user work as before, unless they
  sit in a folder that other users can write to. A deploy layout such as
  `current -> releases/5` owned by a service user keeps working, and folders a root agent
  creates through such a link now belong to that user. Reading (listing,
  download, preview) is unchanged. It needs three things at once (agent as root, a hostile
  local user, an operator working in that user's folder), so hosts where every local user is
  trusted were not exposed in practice.
- **The temporary file of an upload is private, and cannot stall the agent (agent 65).** It
  was created `0644` next to the destination, readable by anyone who could list the folder
  while the upload ran; it is now `0600` and gets its final permissions when the upload
  completes. It must also be a regular file of the agent's user with no other hard links: a
  FIFO placed at its name froze every session on that host until the watchdog restarted the
  agent, and a hard link there received the uploaded blocks.
- **Permissions and owner when a file is replaced (agent 65).** A file put in place by another
  user no longer lends its permissions to the file uploaded over it (in a shared folder that
  gave the other user write access to it). Saving in the editor as root over another user's
  file keeps it that user's; it used to become `root:root` with the old permission bits, so
  its owner could no longer read it. `chmod` refuses a file that has other hard links.
- **"Download as .tgz" no longer leaves a readable archive next to the folder (agent 65).**
  The temporary archive was `0644` for as long as the download took, so a local user who could
  list the parent folder could read files inside it that they could not read directly. The
  agent now runs the archive command in a plain shell under a private file mask (a login
  profile cannot reset it), so the file is `0600` from the
  moment it appears. A host still on an older agent keeps the old behaviour until it updates.
- **A restored backup could leave the gateway unable to start.** A 3.7 archive holding one
  `.wtx` recording file passed verification and was applied; after that every backup was
  refused and the second restart stopped with "ambiguous" until someone deleted the file on
  the server by hand. Such a member is now refused in a 3.7 archive.
- **Checking the database inside a backup has a time limit.** A 700-byte upload whose `users`
  table had a computed column kept the server busy for hours and held the restore lock, so no
  one else could restore, and a variant of it used gigabytes of memory. The database of an
  uploaded file is now checked in a separate process with a memory ceiling, stopped after
  three minutes (a real 280 MB database takes under three seconds); tables that are virtual
  or have computed columns are refused. The installation's own snapshots are checked as
  before, without a time limit, so a large database can still be backed up and restored.
- **Restore publishes the folder it verified.** The verified files were then used by path; a
  process able to write into `backups/` could replace the folder after verification and have
  its own database applied at the next start. The folder's identity is now checked when it is
  published. Related, same precondition: the temporary file of a scheduled snapshot and a
  stored `.wtsnap` no longer follow symbolic links.

### Fixed

- **One backup check or restore at a time, with room left on the disk.** Each holds the
  uploaded file in memory (up to 512 MiB) and unpacks up to 2 GiB, and several in parallel
  could exhaust both. A second one is refused with "another verification is in progress"
  before its upload is read, and unpacking stops before the volume is left without space
  for the live database.
- **Crafted backup files answer "invalid file" instead of an internal error**: key-derivation
  parameters the library rejects, very deeply nested settings, a creation date that is not a
  number, and file names ending in a line break.
- **FTPS backups were reported as failed after a successful upload** when the server answered
  the timestamp query for some files and not for others; the listing failed while sorting.
  Remote retention on SFTP and FTPS now looks only at scheduled copies
  (`webterm-YYYYMMDD-hhmmss.wtbk`) and orders them by the date in the name, not by the time
  the server reports; a copy you uploaded by hand to the same folder is neither deleted nor
  counted. An FTPS listing is capped at 2000 names, ours first.
- **An upload of a backup file that stalls is dropped** after 60 seconds without data, or one
  hour in total, so it cannot keep every other verification or restore waiting.

### Changed

- As root, an operation through another user's symbolic link that lands in a folder that
  user does not own is refused: open the real folder instead. The same for a link kept in a
  folder that other users can write to.
- A newly uploaded file is at most `0644`, less the agent's umask.

## [3.11.2] — 2026-12-15 · agent (64)

### Fixed

- **Request bodies have a size limit, applied before anything is parsed.** The framework reads
  and parses a request body before the sign-in check runs, so anyone, signed in or not, could
  send tens of megabytes to any JSON route and have the gateway hold them in memory until it
  answered "401". Only `/api/login` had its own limit. Every route now refuses a body over 1 MiB
  (8 MiB for the host import, which now reads its body only after the permission check) with
  `413 req.tooLarge`, counted on the bytes that arrive, not on
  the declared length. File uploads, backup restore and SCIM keep their own, larger limits, and
  forwarded apps are not affected. Found by a second independent review, which reported it for
  two sign-in routes; the cause was general.

- **A number too large for the database no longer answers 500.** An id of 20 or more digits in a
  path (`/api/hosts/<n>/…`), in a query parameter or in a request body reached SQLite, which
  refuses integers beyond 64 bits, and the route answered "Internal Server Error". 58 of the 90
  routes with an id in the path did this. One check in the database layer now answers
  `400 request.numberOutOfRange` everywhere. No data was at risk; an external quality report
  found it.
- **The host CSV import accepts only the digits 0–9 as a port.** A port written as `²` crashed
  the import (500), and digits from other scripts (`٣`, `２２`) were read as a valid port. The
  same check (`isdigit()` followed by `int()`) is tightened in the nine other places that used
  it, among them the ports list in Services, a forwarded app's status line and the TOTP code.
- **Malformed names no longer answer 500.** A path with a NUL byte or a 5000-character segment on
  the app's own page (no sign-in needed), and the same in the name of a stored backup, made the
  file system raise and the server answer 500. Nothing was read or deleted; they now get the app
  page and `400 generic.badName`.
- **A failure in the offline check for one host is logged.** It was swallowed so that one host
  could not stop the check for the others, which also meant that host silently got no offline or
  back-online alert. It is now written to the log once per host.
- The metrics URL of the agent handshake limits (`WEBTERM_AGENT_RL_METRICS_URL`) accepts only
  http(s), like every other URL the gateway fetches.

### Documentation

- `docs/CONFIGURATION.md` names `WEBTERM_DATA_DIR` and each agent handshake setting.
- `docs/THREAT-MODEL.md` records that the single-gateway lock is checked when taken, and why
  that is accepted.

## [3.11.1] — 2026-12-15 · agent (64)

### Fixed

- **3.11.0 was tagged, but its image was never published; 3.11.1 is the first installable
  release with the 3.11 changes below.** The release build stopped at the lint step: it installs
  the newest `ruff`, which reports a loop variable in the restore code that reused the name of an
  import (`field`). The older `ruff` used by the local gate does not report it, so the gate was
  green and the build red. The variable is renamed; nothing behaves differently.

## [3.11.0] — 2026-12-15 · agent (64)

### Added

- **A control plane can enroll its new machines by itself.** An automation token with the new
  `enroll` scope asks the gateway for a short enrollment token (at most an hour, 1–500 uses),
  runs it on the machines it just created, and the hosts appear on their own. The token adds
  machines only under a root folder that a person fixes when creating it; it cannot read the host
  list, run a command or touch an existing host, so a stolen one cannot reach the fleet. Until
  now enrollment tokens could only be created in the browser, which left an integration with a
  long-lived group token to keep. The enrollment can also set the host's name and its id in
  the other system. See `docs/INTEGRATION-KOLOKAT.md`; the routes are described in
  `docs/api/integration-openapi.json` (OpenAPI 3.1, generated from the code and checked by a
  test).
- **The same control plane keeps its hosts in step and retires them.** A token with the `hosts`
  scope (alone or together with `enroll`, same root folder) can rename, move between subfolders
  of the root, re-tag and retire the agent hosts found there, and find one by its `external_id`.
  It gives no shell and reaches nothing outside the root folder. It can turn *Require 2FA* on but
  not off, can only read a *Require 2FA* host, does not see a crown-jewel host and never closes a
  live session, because a token that sits in another system has to be assumed stolen.
- **Host events for a control plane.** With `WEBTERM_INTEGRATION_WEBHOOK_URL` and a secret set,
  the gateway sends `host.enrolled`, `host.online`, `host.offline` and `host.retired` as signed
  JSON (HMAC-SHA256 over the timestamp and the body), retried with backoff. Only hosts that have
  an `external_id` are reported, so nothing leaks about the rest of the fleet. The existing alert
  webhook sends text for people in a chat and is unchanged.
- **Hosts carry an `external_id` and an `external_url`.** The id is the other system's name for
  the machine (unique per installation, `GET /api/hosts?external_id=…` finds it); the URL points
  back to that system's page and accepts only http(s). Both are stored and returned by the API;
  the interface does not show them yet.

## [3.10.3] — 2026-12-08 · agent (64)

### Fixed
- **Reinstalling the agent no longer deletes cron jobs that are not its own.** The installer
  removed every crontab line that contained `webterm/ptyd.py` or `webterm-watchdog` anywhere, so
  a job of yours that only mentioned one of them was deleted too. It now removes exactly the two
  lines it (or the agent) wrote and leaves every other line alone. Found by an independent
  review of 3.10.2.
- **A failing `systemctl --user daemon-reload` no longer leaves the host with no restart
  mechanism.** When moving from cron to systemd the installer removed the cron watchdog first and
  then stopped at the failed reload, with the agent stopped. The old cron lines are now removed
  only after systemd has really started the agent; any failure falls back to cron, and the
  installer says when old cron lines could not be removed.
- **First install on Alpine (BusyBox) uses cron again.** BusyBox answers "can't open: No such
  file or directory" for a user without a crontab; the installer took that for an unreadable
  crontab and left the agent without supervision.
- **Cron entries are not called "starts at boot" when no cron daemon is running.** With systemd
  available the installer then uses the systemd user service instead; without it, it writes the
  entries and says that cron has to be started. A cron that is merely disabled at boot cannot be
  detected, and the host page and the result of an install over SSH still read the entries, not
  the daemon.
- **The dedicated-user install command works again.** Since 3.10.1 it downloaded nothing and
  stopped with "the installer could not be downloaded": `sudo -i` let the login shell expand the
  command's own variables before they were set. It now runs `sudo -u webterm -H sh -c …`.
- **An empty `HOME` is refused.** The agent would have been installed into `/.webterm`.
- **An install over SSH that succeeded is not reported as failed** when the SSH connection drops
  because the new agent connected; and when the agent has not reported yet, the result says so
  instead of showing plain success. System health → Enable says "turned on" only when the agent
  confirms it.
- **A reinstall keeps `NoNewPrivileges=true`** in the service file when an earlier install set it.
- **Smaller installer fixes:** a download that breaks halfway no longer runs the part that
  arrived; the package manager is not started on a host without `timeout`; linger is never
  turned on through a password prompt; the dedicated-user command passes
  `WEBTERM_NO_TMUX_INSTALL` through `sudo -i`; two identical confirmation dialogs in a row no
  longer share the checkbox state.
- **Two statements in the 3.10.2 notes were too broad.** Without tmux, sessions are lost when the
  *agent restarts*; a network drop alone only detaches them. And `~/.webterm/ptyd.log` is also
  written when the agent is started by hand, not only under cron.

## [3.10.2] — 2026-12-08 · agent (64)

### Added
- **The installer installs tmux when it is missing.** A minimal Debian 13 has no tmux, and
  without it sessions do not survive an agent restart or a network drop. The installer now adds
  it with the host's package manager (apt, dnf, yum, zypper, apk, pacman) when it runs as root
  or has passwordless sudo, and says what to run when it cannot. Opt out with the checkbox in
  the **Install agent** dialog or `export WEBTERM_NO_TMUX_INSTALL=1` before the install command.

### Security
- **DOMPurify 3.5.1** (was 3.4.17), for two `SAFE_FOR_TEMPLATES` bypasses (GHSA-qm7q-q8h9-jg8q,
  GHSA-hrxw-jjj6-2g2j). Neither EverShell nor the Monaco editor uses that option, so this was
  not exploitable here; the weekly dependency scan was red until the bump. The built bundle was
  checked to contain only 3.5.1.

### Fixed
- **An agent installed without root now starts again after a reboot.** The installer set up a
  systemd user service, which starts only when that user logs in unless "linger" is on, and
  turning linger on needs root. The installer printed a note about it, but an install over SSH
  hid that note on success, so the host simply stayed offline after its next reboot. The
  installer now tries to turn linger on (also through passwordless sudo) and, when it cannot,
  uses cron, which needs neither. A service that starts only after a login is the last resort.
- **A successful install over SSH now says what is still missing.** "No tmux, so sessions do not
  survive an agent restart" and "starts only after a login" were printed by the installer and
  never shown: the gateway closes the SSH connection as soon as the new agent connects, so the
  installer's output is lost exactly when the install succeeds. The result now comes from what
  the agent itself reports, in a dialog that stays open, with the command to run.
- **System health → Enable no longer reports "turned on" when linger is missing.** It shows the
  command to run as root, as the host page already did.
- **The installer no longer runs two words of a comment as commands.** The systemd unit was
  written through an unquoted here-document whose comment contained backticks, so the shell
  executed `systemctl --user restart` and `process` during every install. Both failed without
  effect, but the comment in the installed unit was left with holes.
- **Error messages point at the right agent log.** Under systemd the agent logs to the journal
  (`journalctl --user -u webterm-agent`); `~/.webterm/ptyd.log` exists only under cron.

## [3.10.1] — 2026-12-07 · agent (64)

### Fixed
- **Installing the agent on a server without curl and wget.** On a minimal Debian 13 the install
  command found neither tool, downloaded nothing and still reported success; over SSH the gateway
  then waited 40 seconds and said only that the agent "did not connect in time". The command and
  the install script now also download with `python3`, which the agent needs anyway. When nothing
  can download, or the download fails, the command says so and stops, and an install over SSH
  shows the installer's own message at once.
- **An install link with a password now works through wget.** The password header was glued to the
  next option, so the download failed.

## [3.10.0] — 2026-12-06 · agent (64)

Fixes from the full security audit of 3.9.4 (25 findings, five independent review rounds). The
minor version moves because the production stack gains a service: see *Upgrade notes*.

### Upgrade notes
- **New service `edge-renderer`, new volume `edge-rendered`.** `upgrade.sh` installs both with the
  new compose file and `deploy/docker-discovery.cfg`; there is nothing to configure. If you keep
  your own compose file, take the `edge-renderer` service, the `edge-rendered` volume, the
  `dockerproxy` entrypoint and the Traefik mount from `docker-compose.prod.yml`.
- **`FORWARD_DOMAIN` in `.env` should match the forward domain in Settings.** The renderer builds
  the agent routes from the deployment configuration and the domain the gateway publishes.
- **Agents update to 64** on their own after the upgrade.
- **After a restore, everyone signs in again** and API, SCIM and enrolment tokens must be issued
  again (below).

### Security
- **The app can no longer write the proxy's configuration.** The gateway wrote its agent allow and
  deny lists straight into the directory Traefik loads as configuration, so code running in the
  app could have added routes of its own. A separate process with no network now validates what
  the gateway proposes and writes the routes from fixed templates into a volume the app cannot
  touch. Docker discovery for Traefik is limited to the read-only calls it needs. Two limits
  remain and are documented in the threat model: the gateway still chooses the certificate
  authority for agent mTLS, and the last published policy has no expiry.
- **A leaked password alone no longer enrols a second factor.** Setting up and activating TOTP now
  both check the account, and an account that already has a passkey must confirm with it.
- **Deleting a host ends everything that was unlocked for it.** Step-up windows and grants were
  keyed by the host's number, which a new host could reuse; a sign-in or passkey confirmation
  started for the old host could also finish on the new one. Windows, grants and ceremonies in
  flight are now tied to that host and die with it.
- **Changing the SMTP or MQTT server asks for the stored password again.** Someone allowed to edit
  settings could point the saved credentials at a server of their own and read them there.
- **Moving an account from a local password to SSO revokes its API tokens** in the same step, so a
  planted local account cannot keep a standing token.
- **A misbehaving agent can no longer break the host list, fill the disk or exhaust memory.**
  Values an agent reports are validated before they are stored (one bad value made `/api/hosts`
  answer 500 for everyone, across restarts). Session adoption is capped per host at 32 an hour and
  64 kept sessions. Replay on attach is bounded to 8 MiB.
- **A resumable upload chunk is limited to 16 MiB**, also while reading the stream, so a client
  with upload rights on one host cannot exhaust the gateway's memory.
- **Sharing someone else's recording needs `session.manage` on that host**, at creation and every
  time the link is opened.
- **Terminal output can no longer write the clipboard without the operator acting.** The short
  clipboard permission now starts only from a real key press or pointer event, and pasted text
  shows escape sequences instead of sending them.
- **A failed backup verification can no longer be recorded as a success.** The nightly script took
  diagnostic text for a result; it now requires one outcome that matches the exit code.
- **A restore invalidates what was valid in the backup.** Web sessions, live and replay links, API,
  SCIM and enrolment tokens and e-mail codes that had been revoked after the backup came back to
  life. They are all cleared when the restore is applied. Enrolled agents keep their tokens and
  accounts keep their recovery factors, so the fleet reconnects; rotate those by hand if the
  restore follows an incident.
- **Turning on 2FA for a host revokes its existing live and replay links** and disconnects their
  guests; issuing a link and changing the policy can no longer interleave.
- **Replacing or revoking a live link removes its guests at once.** A guest still being admitted
  with the old link, typed input waiting to be sent and a cancelled request are all covered. A
  guest with a stalled connection no longer delays the others.
- **Sign-in limits are harder to dodge or to turn against others**: IPv6 addresses share a budget
  per /64, anonymous passkey and SSO requests have per-source quotas, and e-mail codes have a
  resend interval.
- **Refused requests cannot push real changes out of the audit log.** An account's refusals are
  capped at 20 rows a minute; the rest are counted in one `(suppressed)` row.
- **Terminal lock and roster**: only a client that may type renews a terminal's shared 2FA
  authorisation, the participant list goes only to signed-in clients, and resizing or kicking
  another client respects the lock.
- **Port forwards**: HTTP, WebSocket, CSP and CSRF now use one rule for what is a forward host.
- **Host backup script**: the SQLite snapshot opens its source read-only and refuses symlinks.
- **Agent (64): overwriting a file no longer widens its permissions for a moment.** A move over an
  existing file applies the destination's mode through the open file, never by name. Known limit
  for this version: an upload is staged next to the destination with mode 0644, so in a directory
  another local user can write to, the published file can keep wider permissions than the file it
  replaced. Private staging comes with the next agent version.

### Known issues
- **A host that reaches 64 kept adopted sessions stops adopting sessions automatically**, also
  after their recordings expire. Sessions an operator starts are not affected; deleting old closed
  sessions of that host frees slots. An operator action for this is planned for the next version.

## [3.9.4] — 2026-12-05 · agent (63)

### Security
- **Backup sets: the backup and state directories are checked before root touches them.** With
  `WEBTERM_BACKUP_LAYOUT=set`, `backup.sh` created and re-moded the backup directory (and the restore
  test's timer read its timestamp) before checking that the path was safe, so a configuration it then
  refused could already have changed directories on the host. Both paths are now checked first, and
  a symlink anywhere in either path is refused: write the real path. The rules apply whenever
  `WEBTERM_BACKUP_LAYOUT=set` is configured, also on a night that falls back to a single archive
  (for example because an off-host destination is set). With the default layout (`single`),
  backups are unchanged.

### Fixed
- **Backup sets: a set that cannot be opened no longer passes the restore test silently.** When
  sets existed on disk but none opened with the configured passphrase (the passphrase was changed,
  a set header was damaged, or a stray `set-*` entry is there), the whole-set restore test said
  "nothing to test" and exited 0. It now fails, lists those possible causes, and shows in System
  health (*Backup set restore test*, and a warning on the nightly backup), keeping the date of the
  last successful test. A first set run that did not finish leaves only an abandoned start, which
  is still "nothing to test" (the failed run shows on its own record), not a passphrase problem.
- **Backup sets: a backup directory whose name has `[`, `*` or `?` works.** Such a name was read as a
  pattern, so under `backup[1]` the restore test found no set and never ran.
- **A backup in progress at gateway shutdown no longer leaves its temporary file behind** until the
  next start, whether the gateway was still writing it or the backup was reading it.

## [3.9.3] — 2026-12-04 · agent (63)

### Added
- **Incremental host backups ("backup sets")** for protected volumes, opt-in with
  `WEBTERM_BACKUP_LAYOUT=set`. A full archive every night copied every recording again, although a
  sealed recording never changes; a set stores each recording once and adds a small index per night,
  so a night now costs roughly the database plus the new recordings. The writer has no network, no
  master key and no data volume (with the app running it only reaches the gateway's control socket).
  `restore.sh` takes an index like an archive. Off-host destinations, older app images and volumes
  whose control socket cannot be mounted alone keep the single archive, and the log says why.
  Operator guide: docs/INSTALL.md, *Backup sets*.
- **A weekly whole-set restore test** (`webterm-backup-verify.timer`, `backup.sh --verify-set`): a set
  is only as good as every index it can still restore, so each index is rebuilt and checked with the
  gateway's restore code. A test that is due and does not pass turns the nightly backup's status to
  a warning until it passes.
- Backup sets keep the backup directory root's: only its `sets/` subdirectory belongs to the app's
  user, and the host scripts never follow a path inside a directory the app's user owns, so a
  compromised app user cannot turn a root-run backup or restore into a write or read elsewhere.
  The passphrase reaches backup containers as a read-only mounted file, not an environment variable
  (container environments are visible through the Docker socket proxy).
- With the app stopped, or for any restore, the host scripts now refuse an app image older than
  themselves (for instance after `rollback.sh`) with the cause and the remedy, instead of failing
  with "needs WEBTERM_BACKUP_PASSPHRASE": such images cannot read the passphrase file, and the
  scripts never fall back to putting it in the container environment.
- The restore-test timer does nothing on installs without backup sets and never overwrites the
  nightly backup's status; the test has its own line in System health (*Backup set restore test*),
  and a failed `restore.sh --verify` is now shown instead of only "last verified N days ago".
- `backup.sh --set-gc [--accept-loss SEQ]` and `--retire-set ID`: space is never recovered while the
  set cannot prove what an index needs ("doubt"); these let the operator acknowledge a lost index or
  delete an old set, with refusals for the current set and recent sets.

## [3.9.2] — 2026-11-30 · agent (63)

Agent 63. The agent file changes, so every host updates its agent (Settings → Updates; sessions
survive the restart). Hosts on older agents keep working; the two features below need agent 63.

Why 63 and not the planned 62: the 3.7.1 automatic-close attempt, later rejected, was briefly published
on `main` signed as agent 62. A host that picked it up would never accept another 62, so this release
skips to 63. Such a host updates to 63 like any other.

### Security
- **The agent now checks where a host name points before it connects.** Port forwards and
  Telnet-jump / SSH-jump targets reached through an agent are resolved by the agent, in its own
  network. Until now the gateway could only refuse an address written literally, so a DNS name that
  pointed at the cloud metadata service (or another link-local address) inside that network got
  through to anyone allowed to manage forwards there (known issue in 3.9.1). Agent 63 checks the
  name, resolves it once, checks every address it gets with the same rules as the gateway and
  connects only to a checked address; the request is refused with the usual *blocked address*
  message and recorded in the host's agent log. Loopback and private networks stay allowed. Hosts
  still on an older agent show *Agent update recommended*, and System health lists the ones that
  open forwards or jump connections by name. Connections through an SSH bastion (direct-tcpip) are
  resolved by the bastion's SSH server and cannot be checked by EverShell.

### Added
- **Idle sessions can be closed automatically** (Settings → Security policy → Idle sessions, off by
  default). 3.7.1 shipped the notices only, because the host could not yet prove at the moment of
  closing that nothing had happened in the session. With agent 63 and tmux 3.4 or later, a session
  that is still unused the set number of days after its notice is closed like **Stop**: the agent
  checks for output, typing, tmux activity and anyone attached on the host, and the check and the
  close run as one tmux command, so nothing can slip in between. The 3.7.1 reviews found two ways a
  close could still hit a session in use, both fixed here: the proof that the close ran no longer
  pauses tmux between the check and the close, and a close request that waited too long on the host,
  or arrived on a connection that has since dropped, is refused instead of run late. Sessions on
  older agents, without tmux or on older tmux, and SSH, telnet and serial sessions are still only
  notified. **Keep open** in the session's ⋯ menu excludes a session from both.

## [3.9.1] — 2026-11-30 · agent (61)

### Upgrade notes (3.9.0 → 3.9.1)
This release tightens several rules; read these before upgrading.
- **Hosts and forwards can no longer target link-local (APIPA `169.254.0.0/16`, `fe80::/10`),
  metadata, broadcast or unspecified addresses**, nor an IPv4 written in a non-standard form
  (`0xa9fea9fe`, `2852039166`) or hidden in IPv6 (NAT64, 6to4, Teredo, mapped). Existing hosts or
  forwards pointing there stop connecting; re-point them at a routable address. Direct SSH and
  Telnet hosts can no longer point at the EverShell server's own loopback (`127.0.0.1`, `::1`,
  `localhost`) or its own address; saving one is refused. Such a host can still be renamed,
  moved or retagged; only a new destination is checked when you save. Forwards to `127.0.0.1` on an agent's
  host are unaffected. `WEBTERM_ALLOW_LOOPBACK_TARGETS=1` lifts this for test and development
  setups only; do not set it in production.
- **Sessions with no recorded creator** (opened before 3.6, or adopted from a running agent after a
  restore) now need *manage sessions* to type into, rename, kill or publish; others can watch.
- **A live share link ends with the sharer's browser session**: signing out, removing that device,
  or the session expiring disconnects its guests. **Live links created before 3.9.1 stop working
  and are revoked shortly after the upgrade** (they were not tied to a device, so removing the
  device could not end them); create them again if you still need them.
- **Editing a jump target whose bastion requires 2FA asks for a step-up on the bastion**, as
  creating one does.
- **Sign-in from scripts must send JSON** (`Content-Type: application/json`); a request with a
  foreign `Origin` header is refused. `POST /api/backup/cloud/authorize` replaces the GET.
- **Writing snippets needs a role that can open a terminal somewhere**; deleting a backup, turning
  the schedule off or removing the off-host destination asks for the account password.
- **Unix users reported by agents are checked before use**, but dotted and capitalised names
  (`john.doe`, `Admin`, typical on LDAP/AD-joined hosts) are accepted, so the deploy-key Test and
  *ssh config* keep working for them, as do names longer than 32 characters (up to the Linux limit
  of 255) and names that start with a digit. A reported user that starts with `-`, `.` or contains
  `@`, `%`, `$`, `/`, `:`, whitespace or control characters, or that is only digits, is ignored.
  *Move as root* still accepts only plain lower-case names of at most 32 characters.
- **Turning on *Require 2FA* locks the terminals already open on that host** (and their share
  guests); each user unlocks with their own second factor. Turning it off returns them to normal
  (no idle lock, no 60-minute cap) without locking anyone; a terminal already locked unlocks as
  usual.
- **Changing your password ends only your own share links, replay links and port-forward
  tickets**, not every account's. *Revoke all* by an Owner still ends every link in the instance.
- **The 1-hour per-account sign-in limit and its break-glass exemption.** Once the 15-minute
  per-account limit has tripped (5 wrong passwords), further wrong passwords count toward a 1-hour
  limit; after 50 of them the account refuses even the correct password, except from an address it
  has signed in from at least three times over more than a day (or one that just signed in
  successfully). That history is read from the existing
  sign-in records, so most usual addresses are exempt from the first day; IPv6 networks (/64) are
  recorded only from 3.9.1 on, so someone whose IPv6 address rotates may not be exempt yet. A
  shared exit address (office, VPN) locked by the per-address limit blocks everyone behind it.
  If you are locked out, run `python3 -m app.admin unlock-login you@example.com [--ip <address>]`
  on the server (RUNBOOK §5), or restart the app container. It also clears the account's 2FA-code
  limit, and accepts an IPv6 address in any spelling.
- **Importing jump targets from CSV through a bastion that requires 2FA asks for the factor on the
  bastion first**; until it is given, nothing in the file is imported.
- **The alert webhook and the SMTP server are checked like hosts**: an address in a hidden or
  non-standard form, or a known metadata name, is refused when saved; every address a name resolves
  to is checked when an alert is sent, redirects included (a redirect to anything but http/https is
  refused). A local relay on `127.0.0.1` is still accepted.

### Security
- **Blocked addresses cannot be smuggled in another notation.** An IPv4 written as one number,
  in hex or octal (`0xa9fea9fe`, `2852039166`) or hidden inside IPv6 (NAT64, 6to4, Teredo, mapped)
  now counts as the address it means, Alibaba Cloud's metadata address is blocked too, and direct
  SSH/Telnet hosts can no longer reach the EverShell server's own loopback. The connection test of
  a new SSH host checks the address before reading its host key, and refuses the EverShell
  server's own address like a direct connection does (it could otherwise tell which of the
  gateway's own ports were open). A direct SSH or Telnet connection resolves the name once,
  checks the addresses and connects to the checked address (SSH keeps the configured name for the
  host key), so a name that changes its answer between the check and the connection cannot reach
  a blocked address, and a name that does not resolve at the check is refused.
- **Deploy-key targets with an IPv6 zone (`%…`) or an `@` are refused**, closing a way to inject a
  command or redirect the connection through the reported hostname.
- **The per-account sign-in limit now holds for its full hour**, the account owner is alerted when
  it trips, and addresses the account regularly signs in from stay exempt (an established address
  from the sign-in history, which survives restarts and upgrades; IPv6 counted by its /64 network),
  so an attacker cannot easily lock the owner (or the break-glass account) out; for the remaining
  cases (a new network, a shared exit address) `app.admin unlock-login` clears the limits from the
  server. A passkey sign-in or a host test no longer clears another account's failed attempts.
- **The sign-in limits also hold for requests sent all at once.** Each limit was checked before
  the password was verified and the failure counted after it, so dozens of wrong passwords sent at
  the same moment all got through (40 from one address, where the limit is 5). Every attempt now
  takes its place in the count before the password check starts, for the per-address, per-account
  and hourly limits, the 2FA code, passkey sign-in and step-up, in-session password checks, and
  enrolment passwords; an unknown email still behaves exactly like a real one.
- **Share links and step-up windows close two small races**: a guest joining while the link is
  revoked is kept out, and a password step-up that coincides with turning on *Require 2FA* no
  longer opens a window.
- **A live share link now ends with the device it was created from.** Removing a device under
  *Devices*, signing out the other devices, or that device's sign-in expiring left its live links
  working; they now stop at once, and their guests are disconnected.
- **A terminal session with no known owner is no longer anyone's to control.** Sessions adopted
  from a running agent (for example after a restore) or opened before 3.6 have no recorded
  creator, and anyone allowed to open terminals on that host could type into, rename or kill
  them. They now need *manage sessions*; others can still watch.
- **An account without any role can no longer write to the shared snippet library.** A snippet is
  a command someone else will run, yet any signed-in account could add one. Creating, editing or
  deleting a snippet now needs access to a terminal somewhere (*open sessions* on a host) or
  *manage snippets*; reading stays open to everyone signed in.
- **Deploy-key rotation now reports a target where the old key could not be removed.** The
  removal's exit code was not read, so a failed removal was shown as done while the old key
  stayed authorized there; such targets are now listed under *still holding the old key*.
- **API and sign-in responses are no longer kept in the browser cache** (`Cache-Control: no-store`
  instead of `no-cache`), so host lists, session data and transcripts do not stay on disk after
  signing out, and the Content-Security-Policy now limits form submissions to EverShell itself
  (`form-action 'self'`).
- **Editing a role that is in use now asks for the crown-jewel confirmation**, as granting it does.
  Adding a shell permission to a role already bound to people gave them a shell on crown-jewel
  hosts (the gateway's own host, the backup host) without the blocking confirmation the role
  rules require; the change is now refused until confirmed, and the confirmation is audited.
- **A guardrail *block* rule now holds even when its pattern is too slow to evaluate.** A rule
  that ran out of its time budget was skipped, so a command crafted to make the pattern slow got
  past exactly the rule meant to stop it. Such a rule now counts as matched: a *block* rule
  blocks and a *confirm* rule asks.
- **A jump target through a host that requires 2FA now needs a 2FA step-up on that host.**
  Creating, re-pointing or testing an SSH-jump or Telnet-jump target asked only for the right to
  manage forwards on the bastion, so a stolen session could open a network pivot through a host
  marked *Require 2FA* without any factor, while a port forward through it already asked for one.
- **Another website can no longer send sign-in requests in your browser.** The sign-in, first-run
  setup and passkey sign-in endpoints accepted form-like posts from any page, so a malicious site
  could sign a visitor in to an attacker's account or lock the visitor's IP out for 15 minutes with
  a few wrong passwords. These requests are now refused when they come from another site, and
  their body must be JSON. Scripts that call the API without an `Origin` header are unaffected.
- **Revoking a live share link while a guest is joining keeps the guest out.** Without encrypted
  recordings, a revocation that arrived during the few moments a guest was attaching left the guest
  connected until the next check a minute later. The link is now read again right before the guest
  joins the terminal.
- **Hosts and port forwards can no longer point at the cloud metadata service.** Only the
  *Test connection* button refused `169.254.169.254` and similar addresses; an account allowed to
  add hosts could save a telnet host or a forward there and get a raw connection to the machine's
  cloud credentials. Metadata, link-local and unspecified addresses are now refused when a host or
  forward is saved and again at every connection the gateway makes itself, including names that
  resolve to them. For connections an agent or a bastion opens (port forwards, SSH-jump and
  Telnet-jump targets) the gateway checks the address only when it is written as an address: the
  agent resolves a name itself, so a DNS name that resolves to a metadata address in the agent's
  network is not refused until agent 62 (planned for 3.9.2). See *Known issues* below.
- **A live share link stops working as soon as the person who shared loses access to the host.**
  The link was checked only for its token and expiry, so after a host was moved to another folder
  or tags out of the sharer's reach, a guest kept watching (and typing, on a writable link) for up
  to 24 hours. The sharer's right is now re-checked whenever the link is opened and every minute
  while a guest is connected, and moving a host ends the links of everyone who no longer has
  access there. Links without a recorded sharer (created before 3.6) are no longer accepted.
- **Turning on *Require 2FA* now takes effect at once.** A step-up window opened with the account
  password while the host did not need 2FA stayed valid for up to an hour after the host was
  marked, so a stolen cookie and password kept access exactly when the admin hardened the host.
  Enabling the setting now closes every open window on that host, and a window opened with the
  password alone is never accepted on a 2FA host. Terminals already open on the host (and share
  guests on them) lock at once and need a real second factor to unlock; before, they kept working
  with no idle lock and no 60-minute cap.
- **Changing your password no longer ends other people's links.** Any account changing its own
  password ended every live share link, replay link and port-forward ticket in the instance,
  which gave the lowest role a way to disrupt everyone. It now ends what that account issued, as
  signing out and deleting an account already did.
- **Password guessing is now limited per account, not only per IP.** Any successful sign-in from an
  IP cleared that IP's failed attempts, so someone with any account (even one without a role) could
  sign in to it after every few wrong passwords for another account and keep guessing. Failed
  attempts are now also counted per account, from any number of IPs, for the password and for the
  2FA code; a success on a different account no longer clears them. The correct password still
  works during the short lockout, so knowing someone's email is not enough to lock them out.
- **A compromised agent can no longer run commands on another host through deploy keys.** The
  hostname and user an agent reports were stored as given and later placed in the `ssh` command
  (*Test connection*) and the `~/.ssh/config` block written on the deploy key's source host, so a
  value such as `-oProxyCommand=…` or one with a newline ran a command there. Reported names are
  now validated when they arrive and again right before use (`--` also ends the options), and an
  agent can no longer replace the address of a host that holds a stored password.
- **Passwords, 2FA codes and step-up grants are no longer accepted in the URL.** Seven routes (the
  host's session history, port-forward list / probe / delete, database-connection list / delete,
  deploy-key delete) read the step-up factor from the query string. A script that used that put the
  account password or a TOTP code in the URL, where proxy access logs and browser history keep it.
  The web UI never did this: it opens the host's step-up window first. Those routes now pass only
  through an open step-up window (`POST /api/hosts/{id}/stepup`, factor in the JSON body), and any
  `/api/` request with `password`, `current_password`, `stepup_password`, `stepup_totp`,
  `stepup_grant` or a similar name in its query string is refused with **400**
  `auth.credentialsInUrl` before any route runs. A test now fails the build if a route ever takes
  such a parameter from the query string again.
- **The Files and Git panels no longer reveal the working directory of other people's sessions.**
  Asking for a session's current directory needed only *read files* (Files) or *run commands* (Git)
  on the host, for any session id: another user's session, or their private root terminal
  (certificate renewal, System health fix). Files also accepted a session on another host. The
  session must now be on that host and be yours, or you need *watch sessions* there; a private
  root terminal stays its owner's alone. A session with no recorded owner (adopted from a running agent, or opened before 3.6)
  counts as someone else's, so its directory needs *watch sessions*. Serial and telnet sessions now
  record who opened them from the first moment, so their owner keeps the directory.
- **Revoking a replay link now also stops a playback already in progress** on installs without
  encrypted recordings (the default). The link was checked once when the request started and the
  whole recording or text view was then sent, so a request that began just before *Revoke* still
  delivered everything. The link is now re-checked right before the response starts and before
  every 64 KiB chunk, and the raw recording is read from disk chunk by chunk, as encrypted
  recordings already did: a revoked or expired link stops at the next chunk.
- **A host-to-host copy stops when you lose access to either host.** Rights were checked only when
  the copy started or was retried, so a long copy kept reading and writing after a role was
  removed, the account was disabled or the user signed out. A running copy now re-checks *read
  files* on the source, *write files* on the destination, the browser session that started it and
  the 2FA step-up cap whenever roles change and at least every 10 seconds, and stops like a Cancel
  (finished files stay, the partial file is removed) with the reason shown in Transfers and an
  audit entry.
- **Deleting backups or switching them off now needs your account password**, like downloading or
  restoring one already did. With only a session cookie and *manage backups*, someone could delete
  the stored copies, turn the automatic backup off and remove the off-host destination, leaving
  nothing to recover from. Deleting a stored backup, turning the schedule off or making it less
  frequent (or dropping transcripts), and removing the off-host destination now ask for the account
  password (SSO accounts: a passkey or a fresh SSO sign-in), send a security alert to every
  account (also over webhook and MQTT) and are audited. Connecting a Google Drive / Dropbox account
  as the destination now asks for the same re-authentication before the provider's sign-in page
  opens (a stolen session could otherwise re-link backups to another account), and a successful
  connection is alerted and audited. Setting or changing the off-host destination, which already
  asked for the password, now sends the same alert. Turning backups on or
  making them more frequent needs nothing extra.

- **Final-review fixes.** A live guest no longer receives plaintext scrollback when the link is
  revoked while the terminal history is being fetched, and a live link whose sharer's SSO sign-in
  is older than `WEBTERM_OIDC_SESSION_MAX_HOURS` no longer opens. A plaintext replay re-checks
  the link after reading each piece from disk and after recording the open, so a revoke in between
  gives a clean 404 instead of a cut-off response. A host-to-host copy keeps only a real second
  factor as its authorisation (a password window on a host without 2FA no longer carries over when
  *Require 2FA* is turned on), forgets it when the setting changes, and keeps a renewed factor
  until that factor's own 60 minutes. Two concurrent backup-schedule changes can no longer reduce
  the schedule without the password, and the frequency and the transcripts flag are saved together.
  A pending Google Drive / Dropbox authorisation is tied to the browser that started it and to
  the destination it was started for; disconnecting or reconfiguring cancels it. Local-use NAT64
  addresses (`64:ff9b:1::/48`) in the standard layout are no longer refused by mistake. Step-up
  prompts on jump targets ask for the right host: the server now names the host that needs the
  factor, and the web UI uses it (it prompted for the target instead of the bastion, or not at all
  when adding or testing a host).
  From the final reviews: turning *Require 2FA* on applies to every open terminal, copy and forward
  ticket at once, however slow a browser is (one unresponsive tab used to delay the others and
  every password step-up), and a concurrent "off" can no longer undo an "on" without the factor.
  A Google Drive / Dropbox authorisation that was in progress when the destination was disconnected
  or reconfigured, or whose browser session was removed, no longer connects it. Sign-ins refused by the
  per-address limit no longer read the database, whatever email address is tried (the per-account
  one-hour limit still looks the account up, bounded by the per-address limit). Removing a device no longer ends a
  newer share link published from another device on the same terminal. A plaintext replay checks
  the link token as the last step before each piece is sent. IPv6 addresses with two embedded IPv4
  readings are judged by the stricter one. A forward created before 3.9.1 towards an address that
  is now blocked can still be renamed and turned off. The dead-link sweep checks devices in batches
  and no longer waits on slow guests. Agent-reported user names up to 255 characters are accepted.

### Known issues (for 3.9.2)
From the final reviews of this release. The first needs an agent update and is the one to know
about; the others grant no access.
- **Names resolved by an agent are not checked against the blocked addresses.** Port forwards and
  SSH-jump / Telnet-jump targets are checked at the gateway only when written as an address; the
  agent (or the bastion, for SSH direct-tcpip) resolves a name itself, so a DNS name that resolves
  to a cloud metadata or link-local address in the agent's network is reachable by anyone allowed
  to manage forwards on that agent. Agent 62 (planned for 3.9.2) refuses it on the agent side.
  Until then, give forwards an IP address, or keep *manage forwards* to people you trust with the
  agent's network.
- Removing the local password, and a sign-in that simply expires, end a writable guest's access at
  the next check (at most 60 seconds) rather than at once; so do folder and tag changes made
  outside the host editor.
- A guardrail rule whose pattern no longer compiles (only possible with a damaged settings row) is
  skipped; under heavy load a slow rule can block or ask about a harmless command (fail closed,
  audited as "counted as matched").
- Four wrong passwords every 15 minutes never trip the per-account limit, so they never reach
  the hourly limit or its alert.
- Two off-host paths do not use the address classifier: the SFTP backup destination and the
  certificate monitor (both Owner-only and re-authenticated). The alert webhook honours the
  standard proxy environment variables: behind such a proxy, only the proxy's address is checked.
- `app.admin unlock-login`: the gateway picks the marker up within 5 seconds, and `--ip` names one
  address (an IPv6 address is not widened to its /64).
- Editing a jump target when both the target and its bastion require 2FA asks for the second
  factor twice, once per host.

## [3.9.0] — 2026-11-29 · agent (61)

### Added
- **Event publishing over MQTT** (Settings → Alert delivery → *Event publishing (MQTT)*). Email,
  webhook and the bell are made for people; Home Assistant, Node-RED, Klopot or a script need the
  alert state as data they can rely on. EverShell now publishes it to an MQTT 5 broker: one retained
  **snapshot** of everything that is bad right now (hosts offline, System health, backups,
  certificates), refreshed every 60 s and expiring after 3 minutes, so a consumer can tell
  "recovered" (gone from a fresh, complete snapshot) from "EverShell went quiet" (stale); the
  **security and account events** one by one; and a **status** with a Last Will. TLS only, off by
  default, and only an Owner can turn it on; every change asks for re-authentication and is
  announced as a security change, because silencing or redirecting alerts is what an attacker
  wants. EverShell never reads from the broker, so nothing published by others can mislead it.
  Host names are published by default (verbatim — an email- or IP-shaped host name goes out as is),
  emails and client IPs only if you switch them on; switches per family and per event kind apply
  at once. Docs: [ALERTS.md](docs/ALERTS.md#event-publishing-mqtt).
- **A bundled broker, if you have none:** `deploy.sh --with-mqtt` / `install.sh --with-mqtt` adds a
  Mosquitto container with its own CA, TLS on 8883 and three accounts each bound to its client id
  (EverShell may only publish, consumers may only read), on internal networks with no published
  port and no Traefik labels. It only prepares the broker: publishing stays off until an Owner
  enables it in Settings. Rotating its passwords takes effect without touching Settings, because
  the app re-reads the provisioned files at every connection.
  [deploy/mosquitto/README.md](deploy/mosquitto/README.md).
- **A restored or moved instance never publishes as the original.** After a restore, a migration to
  a master key or a move to another address, publishing is held (nothing connects, not even a
  test) until an Owner decides whether this instance *replaces the original* or is a *separate
  copy*, which gets its own identity and starts with publishing off. Two instances writing the same
  snapshot would otherwise silently overwrite each other's truth.
- **Moving to another broker retires the old one** with a final snapshot and status; when that is
  impossible, Settings keeps showing the old destination with the clean-up command until you
  dismiss it, so a consumer is never left trusting a destination nobody updates.
- System health: `alerts.mqtt`, with every message and its action in
  [RUNBOOK.md](docs/RUNBOOK.md#event-publishing-mqtt-alertsmqtt).

### Changed
- `COMPOSE_PROFILES` is now treated as a set by `deploy.sh` and `install.sh`: `--with-authentik`
  used to overwrite it with `authentik`, which would have dropped any other optional service.
- Granting Owner-level permissions to a role that accounts already hold shows, in the in-app
  history, the role and the number of accounts in your language (it showed English text).

## [3.8.2] — 2026-11-28 · agent (61)

### Fixed
- **A tab on a host that requires 2FA no longer disappears on its own.** A terminal you leave in a
  background tab locks after 5 minutes without input, and a locked terminal is hidden from the
  session list until you unlock it. 3.8.1 kept such a tab for at most about an hour after the
  session was last listed, so the tab of a live, locked terminal waiting for your passkey vanished
  while you worked in other tabs. On a 2FA host a tab now stays until you close it or the session
  is known to have ended: it exited, it is gone, the list shows it closed, or you click the tab and
  the server reports it ended or refuses it. Clicking a tab that was not loaded (with many tabs
  open, only the most recent few stay loaded) reconnects it locked and asks for your passkey, as
  before. A tab that keeps failing to reconnect while the session is missing from the list is
  closed too. Signing out, or another account signing in or taking over the browser, now clears the
  open tabs, so the next account never inherits the previous one's 2FA tabs or their titles. When
  your own sign-in expires and you sign in again, your tabs stay. Tabs
  on other hosts still close as soon as their session leaves the list.

## [3.8.1] — 2026-11-27 · agent (61)

### Fixed
- **A terminal on a host that requires 2FA no longer loses its tab a few minutes after you open
  it.** The session list hides a 2FA host's sessions once your 5-minute step-up window closes, and
  typing in the terminal does not keep that window open, so about 5 minutes after the passkey the
  tab of the terminal you were using disappeared and you had to reopen it from the host page. The
  list now keeps the sessions you are attached to right now, unlocked, from this same sign-in; the
  host's other sessions stay hidden until you verify again, a sign-in of the same account in another
  browser does not see them, and automation tokens still see none of them. The same rule keeps
  those panes in an active split view. On a 2FA host, the app also no longer drops an open tab just
  because its session is briefly missing from the list: it keeps the tab (for example while the
  terminal is locked at the 60-minute limit and waits for your passkey) for at most about an hour,
  and closes it as soon as the session has ended, is gone or refuses the connection. Tabs on other
  hosts close as before when their session disappears. A pop-out window no longer switches to
  "session gone" in the same situation.

## [3.8.0] — 2026-11-27 · agent (61)

### Upgrade notes (3.7 → 3.8)
- **Upgrading changes nothing in the data volume.** With no master key configured, 3.8 boots a 3.7
  volume exactly as 3.7 left it, and rolling back to 3.7 still works. Encryption at rest is a
  separate, deliberate step you take afterwards (docs/INSTALL.md, *Upgrading from 3.7 to 3.8* and
  *Encryption at rest*); encrypted recordings are a second opt-in on top of it. New installations
  made with the 3.8 `install.sh` are protected from the start.
- **Turning encryption on is one-way.** Once a volume is migrated, no 3.7 image may start on it
  (the deploy, rollback and upgrade scripts refuse), and the only way back to 3.7 is the backup
  taken before the migration, restored into a new volume (docs/INSTALL.md, *Going back to 3.7*).
- **Keep the master key off the machine.** Without `secrets/master-key/master.key` neither the
  installation nor any backup made after the migration can be opened; it is never inside a backup.
- **What 3.8 does not cover**, so nobody plans around it: the SQLite database file and its WAL are
  not encrypted yet (host names, accounts, the audit log stay readable in the volume; SQLCipher is
  planned for a later release), and a compromised running gateway or root on its host can read the
  key in use. Incremental host backups, which copy only new recordings each night, are planned for
  3.8.1; until then every host archive is a full copy.

### Added
- **Encryption at rest for the data volume.** Until now the key that encrypts every stored
  credential (agent tokens, SSH passwords and keys, TOTP secrets, SMTP and cloud credentials, the
  agents' CA key) sat in the same volume as the data it protected, as `data/secret`: anyone with a
  copy of the volume or of a backup had everything. A volume can now be protected by a **master key
  kept outside it**: the vault key is wrapped in `keys.wtk`, and every backup or snapshot the gateway
  writes (download, scheduled snapshot, cloud / SFTP / FTPS copy, pre-restore copy) is an encrypted
  container that cannot be opened without that key. New installations get a key file from
  `install.sh` / `setup.sh` (`secrets/master-key/master.key`, mounted read-only). Upgraded
  installations opt in with one key file and one line in `.env`; the next start migrates the volume
  once, after proving the old key really decrypts the database, and applies a staged restore first
  if there is one (docs/INSTALL.md, *Encryption at rest*). The rule behind it is INV-14.
- **Encrypted session recordings (opt-in).** Recordings can hold everything typed and shown in a
  terminal, and until now they sat in the volume and in every backup as plaintext. With
  `WEBTERM_TX_RECORDINGS=1` on a protected volume each recording is encrypted under its own key,
  existing plaintext recordings are migrated in the background (the plaintext is deleted only after
  the encrypted copy is verified; a file that cannot be converted is kept and named in System health,
  with Owner *retry* and *discard*), and backups carry the encrypted recordings. It is off by default
  and never turned on by an upgrade: docs/INSTALL.md, *Encrypting session recordings*, lists the
  checks to make first (protected volume, an SFTP/FTPS destination, a fresh backup, free disk).
- **Encrypted recordings are compressed before encryption** (`WTX1` version 2), on by default.
  Encrypted data does not compress, so with recording encryption on, the nightly backup of a real
  installation had grown from 274 MB to 4.1 GB and the volume paid the full plaintext size; now
  both stay close to a gzip of the plaintext. Recordings encrypted by earlier 3.8 builds are
  rewritten in the background and replay byte for byte the same (`WEBTERM_TX_COMPRESS=0` turns it
  off). Before an old recording is replaced it is verified whole, so a damaged one is never swapped
  for a clean copy that would hide the damage: it is left exactly as it is and named in System
  health. Each background pass is bounded by the work it attempts, failures included, so a batch of
  damaged or repeatedly refused recordings cannot saturate the disk in one pass; a transient error
  opening a recording (too many open files, I/O) is retried later instead of marking it damaged.
- **Erasing a recording is final, even across restores.** Deleting a file was never enough: a
  restore of an older backup brought the recording back. An Owner erase (fresh second factor, typed
  confirmation, audited, security e-mail) now destroys the recording's key and writes the erasure to
  a journal whose head is copied to the SFTP/FTPS destination and read back. A restore applies every
  erasure it can see (in the backup, on the volume, at the destination, on any branch of a
  disagreement), and a server that shares the destination with a newer one picks up its erasures on
  its next pass, so an erased recording does not reappear on an old copy either. Google Drive and
  Dropbox cannot hold the attestation yet. An Owner erases a recording with **Erase permanently**
  in the host's session list or the replay player (offered only for an encrypted recording).
- **Quarantine instead of guessing after a restore.** When a restore cannot prove which erasures
  happened since the backup (no destination, a destination that does not answer, a journal that
  cannot be verified, two journals that disagree), the restored recordings are quarantined instead
  of served. The quarantine lifts by itself once the destination proves the history; until then an
  Owner can open one recording at a time (audited, never one whose key was destroyed), resolve a
  disagreement by adopting the branch that holds every erasure, or retire a destination that is gone
  for good. System health says which of these applies, and docs/RUNBOOK.md (*Encryption at rest:
  alarms and what to do*) has the operator action for every message.
- **An Owner panel for encryption at rest** (Settings → Backup → *Encryption at rest*). Until now
  quarantine, recovery, retiring a destination, resolving a journal conflict and failed migrations
  were reachable only through the API, so an Owner who saw the System health alarm had to write
  HTTP requests to act on it. The panel shows the protection and recordings state, migration and
  recompaction progress and the alarms, and every action asks for a confirmation (typed for what
  cannot be undone) and a fresh second factor, as the API does. One new read-only route feeds it:
  `GET /api/recordings/encryption` (Owner only, metadata only).
- **Host backups of a running gateway with encrypted recordings go through the gateway.** A copy of
  the live volume taken from outside would catch the database and the recordings at different
  moments. `scripts/backup.sh` now asks the gateway over a local control socket (root or the app
  user only), which takes the same consistent snapshot as an in-app backup and hands it over only
  once verified; when the socket is unavailable the backup is refused and System health says why,
  instead of reading the live volume.
- **System health shows the protection state** (*Encryption at rest*: protected / reduced / legacy,
  and a warning when the key comes from an environment variable), the progress of the recording
  migration and compression, the erasure journal and its attestation, the backup socket, and
  **counts the older backups that still hold the old vault key in clear**, including the off-host
  archives whose names date from before the migration (listed by name, never downloaded), so they
  can be deleted once no longer needed.

### Changed
- **A gateway refuses to start rather than run with the wrong key.** A protected volume needs exactly
  its own master key: a missing, wrong or badly-permissioned key file stops the boot before anything
  in the data directory is touched (no clean-up, no restore, no schema change), with one log line
  naming the reason and never the key. There is no fallback to the old key. A new, empty volume does
  not start without a key at all (or `WEBTERM_KEY_IN_VOLUME=1` for test setups, shown as reduced
  protection).
- **Host backups of protected volumes work at any size.** The encrypted host archive used to be
  built and encrypted in memory and capped at 2 GiB of data, so a volume with a few GB of
  transcripts could not be backed up at all ("encrypted backup too large"), where 3.7 had streamed
  any size. `backup.sh` now writes a streamed format (`.wtbk`, WTBK2: authenticated 1 MiB chunks)
  and `restore.sh` reads it the same way, in a few MiB of memory whatever the volume's size; both
  refuse early, with the sizes, when the backup directory or the data volume lacks the space.
  Archives written by earlier 3.8 release candidates still restore.
- **Backup and restore scratch lives on the data volume, not in `/tmp`.** The production container
  is read-only with a 64 MiB `/tmp`, so a protected host backup of a real volume failed with "no
  space left". Work files now go to a private, per-operation directory under `backups/.work`, swept
  at boot and before each operation.
- **Host backups and restores no longer fill the disk.** The space checks counted one copy where
  several exist at once (the work copy and the database copy, the archive next to the work copy on
  the same disk, the previous data's safety copy during a restore), so a large database or a small
  archive replacing a large dataset could pass the check and then run the shared disk out of space,
  or leave the app unable to apply the restore at its next start. Every phase is now counted, at
  least max(1 GiB, 5 %) of the disk is kept free for the gateway, a writer that would cross that
  stops and cleans up, `restore.sh` refuses before stopping the app, and the start checks the space
  again before it touches anything (the old data stays). A single file of 8 GiB or more (a very
  large database), which the archive format cannot hold, is now refused at once with its name
  instead of failing partway.
- **The host backup and restore scripts understand protected volumes.** `scripts/backup.sh` on a
  protected volume archives `keys.wtk` instead of `data/secret` and never the master key: keep the
  key file (`secrets/master-key/master.key`) apart, since the archive cannot be restored without
  it. `scripts/restore.sh` accepts such an archive only when the master key this installation is
  configured with opens the archive's `keys.wtk` (checked with the app image before the app is
  stopped), refuses archives that mix `secret` and `keys.wtk` or carry key material, and no
  longer moves the data directory's `.lock` aside. Pre-3.8 volumes and archives work as before.
- **A restore that would be refused is refused before the app is stopped.** `restore.sh`'s check
  covered the archive's structure and database but not the rules the staging applies to encrypted
  recordings, so an archive with encrypted recordings restored onto an installation without them, or
  one whose recording list did not match its database, passed the check, cost a stop of the app, and
  was then refused. The check now runs the staging's own acceptance, and a restore test reports the
  same verdict.
- **A refused deploy leaves the installation as it was.** `deploy.sh <version>` used to write the
  new image into `.env` and the rollback target into `.prev-image` before its checks; when the 3.8
  guard then refused (for example a pre-3.8 image on a migrated volume), the next plain
  `./deploy.sh` or `rollback.sh` worked from a target nobody had approved. Both are now written only
  once the checks pass. `rollback.sh` with no recorded target now points to `./deploy.sh <version>`
  instead of a hand-run `docker compose up`, which would skip those checks.
- **`install.sh` starts the stack only through `./deploy.sh`.** The installer used to run
  `docker compose up` itself, for the first start and again after linking SSO, which skipped the
  checks a deploy makes before starting anything (the data volume, the exact image, no image older
  than 3.8 on a migrated volume). Re-running it on an existing installation could therefore start an
  old image on protected data. Every start, on a new or an existing installation, now goes through
  `./deploy.sh`, and a re-run refuses an `--image` that differs from the installation's own: version
  changes go through `./upgrade.sh` or `./deploy.sh`. `deploy.sh`, `rollback.sh` and `upgrade.sh`
  also delete their temporary compose plan on Ctrl-C, and remove plans left by a run that was killed.
- **`python3 -m app.admin vacuum` now runs with the gateway stopped.** It rewrites the whole database
  file, so it takes the same lock on the data directory as the gateway (one process at a time on
  a protected volume) and, while the gateway runs, refuses and prints the stop / `docker compose
  run` / start commands; the System health "compact the database" command does exactly that. The
  break-glass commands (`passwd`, `disable-2fa`, `logout-all`, `promote`, `enable`, `sso-only`)
  still work with `docker exec` while the gateway runs, as before: being locked out is exactly when
  you cannot afford to stop the service, and they change only database rows, never the keys.

### Fixed
- **An agent is no longer dropped by a busy database at connect.** With encrypted recordings on, a
  write on the shared connection racing another coroutine's open read and the recording store's
  write lock was refused at once ("database is locked", no busy wait), so the hello bookkeeping
  disconnected the agent; such writes now wait and retry, and a busy DB in control-frame
  bookkeeping never closes the connection (only a genuine busy or locked refusal: a schema, I/O or
  full-disk error still ends the connection, as before, instead of being logged as "busy").
- **`WEBTERM_BACKUP_KEEP` can no longer delete every archive.** A value of `0`, or anything that was
  not a number, made the rotation of `scripts/backup.sh` delete all archives, the one just written
  included. It must now be a whole number of at least 1, and anything else is refused before
  anything is written.
- **Backup rotation is safe for any directory name.** Old archives were removed through `xargs`,
  which split a `WEBTERM_BACKUP_DIR` containing spaces or quotes into several paths; the rotation
  now deletes the exact files by their full path, newest `WEBTERM_BACKUP_KEEP` kept.

## [3.7.1] — 2026-11-22 · agent (61)

### Added
- **"New session" first shows the sessions you already have open on that host.** Closing a tab leaves
  the session running, so people ended up with six or eight forgotten shells per host. Now, when you
  have at least one live session of your own on the host that is not already open in a tab here, New
  session opens a launcher tab instead of a shell: **New session** is selected (Enter does what the
  click did before), and below it all your live sessions on that host: first those not open here,
  most recently active first, then those already open in a tab here (marked *Open in a tab here*),
  with when they were last active and whether they are open on another device, shared or kept open.
  Picking one attaches to it, or switches to its tab; nothing new is created. *Close idle…* stops the
  ones idle for over a day (not those kept open, shared, open elsewhere or open in a tab here).
  **Shift+click or Shift+Enter** on New session (sidebar, host page, Dashboard, command palette)
  skips the launcher, a checkbox turns it off per host, and the switch in *Settings → Terminal &
  workspace → New sessions* turns it off everywhere (per browser). Other people's sessions never
  appear there. On a phone it is a full-screen sheet. The command palette follows the same rule:
  Enter on a host no longer always opens a new shell. See
  [docs/FEATURES.md](docs/FEATURES.md#new-session-launcher).
- **Idle sessions are announced.** Sessions survive closing the tab, so shells pile up for weeks.
  When a session has had no typing, no output and no browser attached for 7 days (*Settings →
  Security policy → Idle sessions*, 1–90 days, or off), its owner gets one notice in the alert bell
  and a toast, with **Keep open** and **Close now**; sessions with no owner notify the people who
  manage sessions on that host. Any use cancels the notice. **Keep open** in the session's ⋯ menu
  stops the notices for that session. Nothing is closed automatically: closing a session safely needs
  the host's agent to confirm, at the moment of closing, that nothing happened in it, and that part is
  not ready, so automatic closing is planned for a later release.

### Changed
- **A new default look in the brand colours: EverShell.** Petrol surfaces, cream text and the
  phosphor cursor as the accent, in light and dark, with a matching terminal scheme. It is what a
  browser gets when nobody has picked a theme yet; if you chose one before (Midnight included),
  you keep it. The original look is still there as **Classic** (Midnight / Aurora), and its
  terminal scheme is now called *Classic Dark*. Every text and control in both EverShell modes
  meets WCAG AA contrast.
- **Settings are organised by who they are for.** Three groups instead of ten mixed tabs: *Personal*
  (Account & security, Appearance, Terminal & workspace, My notifications), *Administration* (People &
  roles, Access & automation, Security policy, Network & certificates, Alert delivery, Backup, Updates)
  and *Operations* (System health, Audit log). Your password, passkeys, 2FA, devices and access are now
  in one place; the old *Infrastructure & tokens* drawer is split by topic. Nothing changes in who sees
  what, and links saved from older versions still open the right place. Where each setting moved:
  see [docs/FEATURES.md](docs/FEATURES.md#where-settings-moved-in-371).
- **Settings work on a phone.** They open full screen with a list of categories, then the category
  with a Back button; Connected agents shows cards instead of a wide table; controls are at least 44 px
  on touch screens.
- **Backup reads as a plan:** what is scheduled, where it goes and when it last worked come first;
  manual export and restore follow, and restore sits in a danger zone with its own password field.
  Disabled buttons say why.
- **Notifications are split** into the channels the instance uses (email, webhook, each with its own
  status, save and test), the alert thresholds, and the alerts *you* receive.
- **Alerts come from EverShell:** email subjects start with `[EverShell]`, webhook messages and push
  tests say EverShell, and new passkeys and authenticator entries are labelled EverShell (existing ones
  keep their old label and keep working). Mail filters on `[WebTerm]` need the new prefix.
- The settings gear opens the last category you used instead of whatever needed attention; alarms
  keep their badge.
- Forms have visible labels instead of placeholders, and a selected option no longer looks like the
  main button.

### Fixed
- **Closing idle sessions automatically can no longer close one that was used at the last moment
  (agent 62).** The gateway decides that a session is idle, but between its last check and the moment
  the agent ended the session, new output, a key or a person attached to tmux directly on the host
  could slip in unseen. The close is now conditional on the host: the gateway says how long it has
  seen nothing, and the agent closes the session only if it saw nothing either (no output read, no
  input written, no tmux activity, no other tmux client attached; a tmux query that fails counts as
  use). When the agent says "used", the notice is withdrawn and a new idle period starts, with no
  alert. Only sessions on agents 62 and later are closed automatically; sessions on older agents and
  SSH, telnet or serial sessions still get the notice, without a closing date. Found by an external
  review of 3.7.1.
- **Automatic closing is now limited to sessions where the host can prove the session is idle when it
  closes it: tmux sessions on tmux 3.4 or later.** A session without tmux could print something
  between the agent's last check and the close, so it now gets the notice only, and the notice says a
  session *may* be closed if it stays unused instead of promising a date; a grace period raised (or a
  reconnect) just before the close also cancels it. Found by the third external re-check of 3.7.1.
- **Search in Settings** finds mTLS, client certificates, connected agents and refused connections, and
  "email alerts" finds the per-event choices as well as the mail server; partial words match.
- **A false critical alarm** "Agent mTLS is not working" on installs without the shared edge directory
  (a plain `docker run`): mTLS is reported as unavailable there, not broken.
- Lists of folders, tags and names sort by language (case and accents ignored, numbers in order).
- Long commands in System health, certificates and updates can be reached with the keyboard on phones.
- Every promise in the web app either reports its error or says why it can be ignored; the lint rule
  now refuses new ones.

## [3.7.0] — 2026-11-20 · agent (61)

### Security
- **Agents also authenticate with a client certificate (mTLS, agent 61).** Until now an agent proved
  itself with its token alone, sent after the TLS connection was set up. Traefik could not tell an
  agent from a bot, and whoever copied the token could connect as that host.
  - Each installation now creates its own certificate authority. Every agent from version 61 receives
    its own client certificate over its already authenticated connection and reconnects through
    `agents.<your domain>`.
  - Traefik checks the certificate during the TLS handshake, so a client without one never reaches
    the gateway, whatever the number of addresses.
  - Once a host has connected with its certificate, the token alone is refused for it (INV-12). A
    stolen token is useless without the key.
  - **What hosts need for agent 61:** outbound 443 to `agents.<your domain>` as well as the main name
    (with HTTP-01 certificates, add a DNS record for it), no TLS-intercepting proxy on that path, and
    a roughly correct clock. A host that lacks one stays on its token. An agent with open sessions
    takes the update when they end, so hosts move over one by one.
  - **Reinstalling an agent now gives the host a new token.** When the new install uses its link, the
    previous token stops working and the previous agent is disconnected, so a lost or compromised
    machine keeps nothing that still opens the host.
  - Certificates renew themselves. Deleting or re-enrolling a host revokes them.
  - Turning mTLS off (`WEBTERM_AGENT_MTLS=off`) never locks a host out.
  - See [docs/HOSTS.md](docs/HOSTS.md#client-certificates-mtls) and
    [docs/design/AGENT-MTLS.md](docs/design/AGENT-MTLS.md).

### Added
- **Forgotten sessions get noticed.** Because a session survives closing the tab, shells used to stay
  open for weeks with nobody looking at them. When nobody has typed in a session, it has printed
  nothing and no browser has been attached for 7 days, its owner now gets a notification (alert bell,
  and a toast with **Keep open** / **Close now** while in the app; email only if you turn it on in My
  notifications). A build or `tail -f` that keeps printing is never idle. An Owner or Admin can also
  have such sessions closed automatically, 2 days after the notice if still unused (Settings →
  Security policy → Idle sessions; off by default, both numbers adjustable). Closing works like the
  Stop button and keeps the recording. **Keep open** in a session's ⋯ menu exempts it.
- **WebTerm is now EverShell.** The app shows the new name, logo and tagline (*Close the tab. Keep the
  shell.*): browser tab, installed app (PWA) name and icons, sign-in screen, sidebar and About, which
  links to [evershell.dev](https://evershell.dev). Only the name changed: the repository, the Docker
  image (`ghcr.io/sm26449/webterm`), the `WEBTERM_*` settings, paths and saved preferences stay as
  they are, so nothing needs to change on an existing install.
- **System health → Connected agents.** The whole fleet at a glance: which agents are online, whether
  each one connected with its client certificate (mTLS) or its token, its version, the address it
  connects from, how long it has been connected, how often it reconnected in the last 24 hours and when
  its certificate expires. Search and filters narrow it down; clicking a host opens its connection log,
  which can now be filtered to connections, refusals, updates or mTLS. It shows only the hosts the
  account can see.

### Fixed
- **An agent switching to mTLS could be refused once** (agent 61). Closing the old connection from
  another thread let its reader read from the new connection's socket, so the first mTLS attempt
  failed and the token fallback was refused by the freshly set requirement. The agent now wakes its
  reader before closing, and only the reader closes the socket. Agent 60 never left the maintainer's
  fleet.
- **A burst of agent reconnects could fail some status updates** ("cannot commit transaction"). A
  write that returns its row stayed open between two steps, so another write's commit failed. It now
  runs in one step.
- **A terminal line with thousands of trailing spaces could stall the gateway** for seconds while
  cleaning the scrollback history; the cleanup is now linear. Two similar slow patterns (the telnet
  password prompt, an SSH test result) and the Files panel's path trimming are linear too.
- **Background work started without being kept** (restart after a restore, share-guest sync, the
  task-failed push, telnet autologin) could be dropped mid-run and fail silently; it is now kept until
  it ends and its errors are logged.
- After signing in, a failed reload of the app state left the screen unchanged; the page now reloads.

## [3.6.38] — 2026-11-20 · agent (59)

The public route agents connect to, `/agent/ws`, is now protected against floods in two layers, and
refused requests of every kind finally show up in System health with where they came from. No agent
change.

**Upgrading:** `upgrade.sh` brings a new volume (`edge-lists`) and new Traefik routers with the
compose file. The default limits suit fleets of up to a few hundred agents; behind a CDN, read
[docs/AGENT-HANDSHAKE-LIMITS.md](docs/AGENT-HANDSHAKE-LIMITS.md) first.

### Security
- **A flood of agent handshakes no longer reaches the gateway's database.** `/agent/ws` is the one
  public route agents connect to. A client sending dozens of connections per second, with no token or
  a wrong one, cost the gateway two database reads each, and nothing stopped it. Two layers now:
  - Traefik limits new connections to `/agent/ws` per address and in total, before they reach the
    gateway. Connected agents never count, so a fleet reconnecting after an outage gets through.
  - The gateway keeps the valid token fingerprints in memory. No token is refused at once; a wrong
    token blocks its address after 5 tries, from 10 minutes up to 24 hours on repeat. A valid token
    always passes, even from a blocked address, so agents sharing a NAT with an attacker stay online.
  - The gateway tells Traefik which addresses to trust. Addresses where a valid agent connected get a
    wide limit for 24 hours after the last one. Addresses it blocked are refused by Traefik itself
    until the block ends. The list is a file Traefik reads, written by the gateway: no new service.
  The limits are set in `.env`; see [docs/AGENT-HANDSHAKE-LIMITS.md](docs/AGENT-HANDSHAKE-LIMITS.md).
- **An encoded path (`/agent%2Fws`) no longer slips past the limit.** Traefik's exact match missed it
  and uvicorn decoded it into the agent handler. The gateway now refuses any path that is not the
  literal one, before any lookup.

### Added
- **System health → Refused connections and sign-ins.** For every episode of refused requests: when it
  started, when it was last seen, how long it lasted, how many were refused, by which rule and from
  which addresses. It covers agent handshakes (stopped by Traefik, before authentication, or refused
  by the gateway), failed sign-ins, invalid API tokens and browser WebSockets refused before they
  opened. Before this, none of these showed where they came from. Aggregated, with no database write
  per request.

## [3.6.37] — 2026-11-18 · agent (59)

Fixes from the 2026-11-18 audit: replay links now follow the access of the person who made
them, the image drops pip, and the security policy describes the role model. Gateway and image
only: the agent is unchanged (59), so the fleet does not update.

### Security
- **A replay link stops working as soon as the person who made it loses access.** Opening a
  replay link checked only the link's own expiry; losing the right to share recordings on that
  host (an expired time-bound role, a narrowed scope, a disabled account) removed the link only
  at the next scheduled cleanup, so for that window it still played. Every open now re-checks the
  issuer's current permission and removes the link if it is gone. A link to someone else's
  recording also needs the issuer to still be allowed to manage sessions there, the same rule as
  when it was created. Found in the 2026-11-18 audit.
- **The recording of a maintenance terminal cannot be shared.** Certificate-renewal and System
  health terminals run as root on the gateway host, and their live view was already private, but
  a replay link of the finished recording could still be made. Creating one is now refused, and
  links made before this release no longer open.
- **The replay-link limits hold under concurrent requests.** The 200-per-account and
  20-per-recording limits were counted before a separate insert, so two requests at the same
  moment could both pass. The check and the insert are now one database statement.

### Fixed
- **Closing a tab no longer says an ended session is "still running".** The message after you
  close a tab was the same for every session. Now it says the session is still running only when
  it is; for a session that had ended it says its recording stays available, and for a session
  whose host dropped off (or whose state is unknown) it only says the tab closed. Reopen works as
  before.
- **A role scoped to a tag must name exactly one tag.** A tag scope with a tab or a
  non-breaking space inside (`prod<TAB>db`, easy to paste from a spreadsheet) was saved, but it
  could never match a host, because hosts split their tags on any whitespace: the role looked
  granted and gave nothing, with no error. And a value longer than 32 characters was cut at 32
  before it was checked, so a second tag after that point vanished silently. Both are now
  refused with "Pick a valid scope", the same error as a space or a comma, when you add a role,
  an SSO group mapping in Settings or an automation token. Valid tags are saved exactly as
  before, and existing role assignments are not touched. (`WEBTERM_OIDC_ROLE_MAP` already
  refused such values.)

### Changed
- **The security policy describes WebTerm as it is now.** `SECURITY.md` still said WebTerm was
  built for a single trusted administrator, although accounts have had roles since 3.6. It now
  says that Owners are fully trusted and every other account only as far as its role reaches,
  lists role bypasses and over-reaching share or replay links as in scope, and names the
  supported release channels. The reporting path and response times are unchanged.
- **The image no longer ships pip.** Nothing in the running container installs packages,
  but the Python base image's pip 25.0.1 showed up in image scans with six fixable advisories.
  It is now removed right after the dependencies are installed (with its `ensurepip` copy), so a
  scan of the image lists no Python findings.
- **The "never lock out the last Owner" rule lives in one module** (`gateway/app/owners.py`), moved
  out of five files with no change in behaviour. That rule says WebTerm always keeps a permanent
  Owner, and one with a local password that can still sign in when the identity provider is down.
  It covers revoking and expiring Owner roles, deleting and disabling accounts, SCIM, SSO group
  sync and System health. Each of those paths used to count Owners its own way, two of them with
  their own copy of the same query.

### Contributors
- **`npm run dev` serves the patched DOMPurify too.** 3.6.36 redirected Monaco's bundled
  DOMPurify 3.4.15 to 3.4.17 in the production build only. The dev server pre-bundles Monaco with
  esbuild, which skips Vite's build plugins, so local development still ran the vulnerable copy.
  The same redirect now runs there as well. The shipped image was not affected.
- **Gateway modules no longer reach into each other's private names.** The binding lock, tag
  parsing, binding loading, role rows, the agent lookup and the upload temp name had `_private`
  names but were used from other modules (40+ places); they now have public names
  (`authz.bindings_lock`, `tag_set`, `load_bindings`, `row_role`, `forget_cached`;
  `core.agent_or_raise`, `clip`, `upload_tmp`; `security.stepup_window_record`), so it is clear
  what a module offers and what may change under it. No change in behaviour.
- **The host routes have their own module** (`gateway/app/hosts_api.py`, ~1,300 lines out of the
  12,500-line `api.py`): list, create, edit, delete and uninstall a host, its 2FA / crown-jewel /
  autostart flags, the host-key alarm and the Add-host connection test. What the rest of the API
  shares about hosts (stored credentials, dialling, validate + insert) moved one layer down to
  `hostmodel.py`. Same routes, same permissions, same matching order (checked path by path).
  The tests that read source code (error codes in both languages, audited reads, alert
  messages, route permissions) now cover the new files too, so the split cannot quietly take
  routes out of their reach.
- **One rule for reading host tags, one builder for the install command.** Role scopes match
  hosts by tag (`tag:prod`) with one parser, while hosts were saved with a second copy of the
  same rule; if the two ever drifted, a host could stop matching the scope that names it. Both
  now use `authz.tag_tokens`. Likewise the group enrolment one-liner was a copy of the per-host
  one (the curl → wget fallback was once fixed in only one of them); both now come from
  `hostmodel.install_command`. Same output as before, checked against the old code on 20,000
  random inputs.
- **The port-forward code has its own module** (`gateway/app/forward_api.py`, ~1,100 lines out of
  `api.py`, now ~9,700): the HTTP and WebSocket proxy through the agent tunnel, the subdomain
  routing with its sign-in handshake and step-up ticket, the reachability probe, the forward
  domain settings, and creating / editing / deleting forwards. The five names it shared with the
  rest of the API moved one layer down (`errors.runtime_api_error`, `core.stamp_session`,
  `security.origin_tuple` + `DEFAULT_PORTS`, `security.WS_REVALIDATE_SECS`). Same routes, same permissions, same
  matching order (all 252 routes checked); the function bodies are unchanged (compared as syntax
  trees). The tests that read source code or list routers cover the new module too.
- **Backup and restore have their own module** (`gateway/app/backup_api.py`, ~440 lines out of
  `api.py`, now ~9,200): download, restore and verify, stored backups, the schedule (whose tick
  `main.py` runs) and off-host backup to Google Drive, Dropbox, SFTP or FTPS, with the two
  mappers that turn their errors into codes. The settings reader they shared with the security
  summary moved to `db.get_json_setting`. Same routes, same permissions, same matching order; the
  function bodies are unchanged.
- **The Docker and Services panels have their own modules** (`docker_api.py`, `services_api.py`;
  ~500 lines out of `api.py`, now ~8,700). What they share with the rest of the API moved one layer
  down into two small modules: `cmdguard.py`, the server-side command guardrail that `/run`, the
  git panel and both panels check before sending a command, and `hostcmd.py`, which runs a
  command through the agent and validates Docker container and systemd unit names (also used by
  deploy keys and the Docker Logs / Shell sessions). Same routes, same permissions, same matching
  order; the function bodies are unchanged.
- **Deploy keys have their own module** (`gateway/app/deploy_keys_api.py`, ~700 lines out of
  `api.py`, now ~8,000): generating, deploying, revoking, verifying, testing and rotating the
  host-to-host SSH keys of Toolbox → SSH keys, the ssh config snippet and the deploy-key policy.
  Nothing else had to move. A missing section heading in `api.py` made the session code after it
  look like part of deploy keys; it now has its own `[sessions]` heading. Same routes, same
  permissions, same matching order; the function bodies are unchanged.
- **The file routes have their own module** (`gateway/app/files_api.py`, ~720 lines out of
  `api.py`, now ~7,200). They were spread over four places, one of them without a heading:
  browsing, download, folder archive, resumable upload, mkdir / rename / delete, the editor
  preview, upload-and-move-as-root and the host-to-host copy. The code that turns the agent's
  file errors into codes (and says which user cannot write which folder) moved one layer down to
  `fserrors.py`, because the git panel uses it too. Same routes, same permissions, same matching
  order; the function bodies are unchanged.
- **Session sharing has its own module** (`gateway/app/share_api.py`, ~690 lines out of `api.py`,
  now ~6,500): live share links, the share inventory and the security summary, the guest-side
  link info, transcripts and the public replay links. Two small pieces moved one layer down,
  because the session routes use them too: `sessctl.py` (who may control a session, and the
  private root terminals on the gateway host that nobody else types into or shares) and
  `watermark.py` (the watermark defaults and setting). The guest websocket stays in `api.py`.
  Same routes, same permissions, same matching order; the function bodies are unchanged.

## [3.6.36] — 2026-11-16 · agent (59)

A security patch for the image and the frontend's dependencies, plus the first structural move
from the maintenance backlog. Gateway and image only: the agent is unchanged (59), so the fleet
does not update.

### Security
- **The file editor's HTML sanitiser is patched.** `monaco-editor` 0.57 bundles its own copy of
  DOMPurify 3.4.15, which has five XSS advisories (GHSA-p98j-92pf-mc4p and related; fixed in
  3.4.17). An npm `overrides` entry alone would only have changed what scanners read, because
  Monaco never imports the npm package. So the build now redirects Monaco's import to DOMPurify
  3.4.17, and fails if that redirect ever stops applying. The weekly security scan caught it on
  `main`.
- **The image's Debian packages carry their security fixes.** The pinned `python:3.12-slim`
  digest froze OS packages with fixed HIGH/CRITICAL CVEs (perl, util-linux, OpenSSL, SQLite,
  PCRE2, zlib, apt). The digest moves to the 2026-11-05 image, and every CI build now runs a fresh
  `apt-get upgrade`, because Debian ships fixes (zlib here) before the next official Python image.

### Changed
- **Step-up and re-authentication live in one module** (`gateway/app/stepup.py`), moved out of the
  12k-line `api.py` with no change in behaviour. The rules that decide when a second factor is
  needed were spread across five files, and that is where earlier bypasses came from.

### Contributors
- Gates end with one plain line (`CI-SUMMARY …`, `RUN-TESTS-SUMMARY …`), so the result of a run
  is `tail -1` instead of a hunt through coloured output.
- The counts in the docs are checked by `scripts/check-doc-counts.sh`, run by both CI and
  `ci-local.sh unit`. A wrong count used to show up only in CI, after the push.
- `scripts/wait-ci.sh [ref]` waits for the GitHub Actions runs of a commit and reports which failed.

## [3.6.35] — 2026-11-16 · agent (59)

An internal maintenance release: no new features and no behaviour change intended. It removes
structural traps in the gateway's code: the places where changes most often went wrong, and
where the retarget bypasses fixed in 3.6.34 came from. Gateway only: the agent is unchanged, so
the fleet does not update.

### Fixed
- **The FTPS backup's CA certificate survives saving the Settings form again.** The form says
  "leave empty to keep the stored one", but every save overwrote the CA with the empty field.
  A backup to a self-signed FTPS server then started failing the next night. An empty field now
  keeps the CA for the same destination. A different server clears it, like the stored password:
  that certificate belonged to the old server.

### Changed
- **"Update available" now links to what the new version brings.** The Status panel and
  Settings → Preferences already showed the upgrade command, but the in-app changelog belongs to
  the version you are running. A link now opens the new version's release notes on GitHub.
- **Connection types are defined in one place.** "SSH or SSH-jump", "the jump types", "anything
  except an agent" and "a host with no type is an agent" were spelled out by hand about 70 times
  in the gateway and again in the frontend. The 3.6.34 review found two ways to move a stored
  password to another server, and both sat in that matrix: one branch forgot one type. The rules
  now live in `gateway/app/conntypes.py`, with a frontend mirror in `lib/conntypes.ts`. A test
  rejects any new hand-written list of types, including in SQL, and checks that the two lists
  match. A database row missing the type column now raises an error instead of being treated as
  an agent host. Four queries that compared `connection_type='agent'` now use the same "no
  type = agent" rule as the rest of the code. Since the column defaults to `agent`, that only
  matters for hand-edited data.
- **No gateway module imports the routes module any more.** Account deletion, SSO role sync and
  the system-health checks reached back into `api.py` from inside functions, to get around an
  import cycle. That made the cycle invisible and let a change in `api.py` break them, but only
  when that code path ran. Revoking shares and replay links now lives in `shares.py`, and the
  forward domain in `fwddomain.py`. A test keeps it that way and lists the few remaining
  function-level imports, each with its reason.
- **`api.py` and `core.py` are divided into tagged sections** (`# ── [ssh] …`, `[share]`,
  `[hosts]`…), so one search finds a feature in both files. Comments only.

### Documentation
- **New: `docs/design/INVARIANTS.md`, the business rules that have been got wrong.** Eleven rules,
  each with the mistaken belief behind a past bug, the reason for the rule, the code that enforces
  it and its test. Examples: a saved password belongs to a destination, not to a host entry; a
  password never goes to an unconfirmed host key; a share never outlives the person who made it;
  the guardrail may only add readings. The enforcing code carries matching `INV-NN` comments, and
  a test keeps the page, the comments, the named functions and the cited tests in step.
- **Contributor docs match how the gates actually behave.** CONTRIBUTING said the full local
  gate takes ~10 minutes; it takes about 35. It also suggested running a subset without `build`,
  which silently tests the previous image. Both are fixed, along with the gate lock, the cleanup
  of left-over containers, and running the frontend checks without Node on the host.
- **The doc-count check is spelled out.** CI counts only lines that *start* with `check(` in
  `e2e-session.mjs`, so a plain count gave a different number from the README. DEVELOPMENT.md now
  gives CI's exact commands.
- **The role design's route matrix (Appendix A) no longer carries line numbers.** 190 of the 192
  rows pointed to the wrong place in `api.py`. The doc also claimed the matrix was generated from
  an `authz.ROUTE_PERMS` table. That table never existed: the matrix is kept by hand, and
  `route_auth_test` keeps it in step with the code.

## [3.6.34] — 2026-11-15 · agent (59)

External security reviews of 3.6.33 found ways around several of WebTerm's own rules: a share
link could outlive the person it depended on, and a stored password could be pointed at another
server. Every point was checked against the code first, fixed with a test that fails without the
fix, and the fixes were reviewed independently. Gateway only: the agent is unchanged, so the fleet
does not update.

### Security
- **A share link on a 2FA host now works only while a verified operator is at the terminal.** A guest on a share link cannot do step-up, so on a host that requires 2FA the rule was "the guest sees the terminal only while the owner is attached". The check, though, counted any signed-in client: one that was attached but **locked** (another account without its own step-up) or a **read-only** watcher let a new guest in after the real operator had left, with keyboard access if the link was writable. Guests already connected also stayed until the idle-lock (5 minutes by default, up to 60 with idle-lock off). Now only a signed-in client that can type and is unlocked counts as the operator. When the last one leaves, or loses write access, guests are locked immediately; they unlock with a fresh view when an operator comes back. Hosts without 2FA are unchanged. Found by an external security review.
- **A live share link no longer shows a session that has ended.** A live link to a closed session (made after it ended, or still valid when it ended) had no terminal to guard it, so it skipped the 2FA/presence check and sent the tail of the recording to whoever had the link. In effect it published a recording through the "share live" permission, without "view recordings" or the checks of replay links. A live link now only works while the session runs: the page reports it as invalid otherwise, and creating one on an ended session is refused with a pointer to sharing the recording instead. A session that comes back after a gateway restart is reachable again through its link. Found by the same review.
- **The first connection to an SSH host with a password now asks you to confirm its host key before the password is sent**, as OpenSSH does. Before, WebTerm trusted whatever key the server offered on first contact and signed in over that same connection, so someone in the network path at that moment (the "trust on first use" window) received the password. Now:
  - "Test connection" in Add host stops at the host key and shows its fingerprint. "Trust this key and test sign-in" sends the password only to that exact key; a different key is refused before sign-in.
  - Opening a session on a password host that has no pinned key yet (saved without a successful test) shows a "Verify the host key" dialog. Nothing is sent until you trust it; WebTerm then pins the key and warns you if it ever changes.
  - Hosts saved after a successful test are already pinned and see no dialog. Hosts that sign in with an SSH key keep the old behaviour: a private key never leaves the gateway, so there is nothing to intercept. Because that key-host pin was set without anyone confirming it, switching such a host to a password clears the pin, so the first password connection asks too.
- **Moving an SSH or telnet host to another address, port, protocol or jump route now asks for its password again.** The stored password belonged to the old target, but editing the host kept it and the first connection sent it to the new one (for telnet, in clear text). So anyone allowed to edit a host could redirect its password to a server they control. The rule follows the password actually stored: changing the type, the "ask every time" policy or the sign-in method in the same edit no longer gets around it. Switching a host to "ask every time", or moving an agent host to another address, now deletes the stored secret instead of keeping it for later. "Test connection" on an edited host likewise no longer tries the stored password against a new target. Renaming a host, or moving one that signs in with a key, needs nothing new.
- **Accepting a host key binds to the fingerprint you were shown**: a dialog left open while the key changed again can no longer pin a key nobody looked at. Hosts that present an OpenSSH host certificate can be tested and pinned (the test used to stop at the host key for them).
- **Backup destinations and database connections keep a stored password only for the server it was saved for.** Pointing an SFTP/FTPS backup destination, or a saved database connection in the Toolbox, at another server, port, protocol or engine kept the old password (an empty field meant "keep it"), and the next backup or launch sent it to the new server. Both now ask for the password (or SSH key) again when the target changes. For SFTP with a password, *Probe* now only reads the host key and sends nothing; *Trust this key and test the password* tries the password against that exact key only, and only a key the gateway itself saw at *Probe* can be saved. Switching an SFTP destination between password and SSH key no longer leaves the old secret stored. Both screens need the backup or Toolbox management permission, so the risk was someone with that permission redirecting a password they could not read. Found while fixing the host case above.
- **One signed-in account can no longer block another account's passkey step-up.** Challenges for signed-in requests (passkey step-up and passkey enrolment) shared one store capped at 256 entries, and the oldest entry was dropped first when it filled. An account that requested `/api/webauthn/stepup/options` in a loop (it only needs to see one host) could push out the challenge another user had just received. That user then got "unknown or expired challenge" and could not get past 2FA on hosts that require it. Each challenge is now tied to the account that asked for it, with at most 8 per account. A request that overflows the store only drops a challenge of the account holding the most (the requester itself on a tie, otherwise the one that arrived last), so a flood from one or many accounts no longer reaches someone else's challenge. A challenge is also accepted only from its own account: another account presenting it is refused and the challenge stays valid. Login challenges and signed-in challenges stay in separate stores and can no longer be swapped. Low severity: the attacker already needed an account. Found by an external audit. Also: a deeply nested `clientDataJSON` sent to the unauthenticated `/api/webauthn/login/verify` now gets a 400 instead of a 500. Gateway only, no agent update.
- **Port forwards compare the whole page origin, port included.** The check on a forwarded app's requests and WebSockets compared only the scheme and host name of the `Origin`, so a page served from the same forward subdomain on a different port passed as the forward itself. It now has to match exactly, port included. Only relevant where something else answers on another port of that name. Found by the same external review.

### Tests
- New `tests/share_presence_test.py` (25 checks): share-link guests on a 2FA host, including output
  arriving while a guest or an owner without step-up is still attaching.
- Host-key, host-edit, connection-test, SSH-jump, cloud-backup and Toolbox suites gained the
  bypasses found in review (type/policy/auth flips, the `agent` and OAuth detours, certificate host
  keys, a stale accept); each was checked to fail on the code without the fix.

### Changed
- **Dependencies.** Gateway: fastapi 0.141.1 → 0.162.4, cryptography 50.0.1 → 50.0.2, asyncssh 2.24.0 → 2.24.1, with `requirements.lock` regenerated (hashes). The new fastapi brings one new transitive package, `opentelemetry-api` — the API shim only: without an SDK and an exporter, which WebTerm does not install, it records and sends nothing. Frontend build tooling: autoprefixer, globals, postcss, typescript-eslint. CI: five GitHub Actions moved to newer pinned SHAs. vitest and Playwright were left where they are: vitest 4.1.12's native bundler needs CPU instructions some virtual machines do not expose, and Playwright moves only together with the browser image pinned in CI.
- Dependabot no longer proposes a new Python minor for the image (3.12 → 3.15 arrived labelled "minor"): the hashed lock is generated for the image's interpreter, so that jump is deliberate work, not an automatic PR. Patch updates of the image still arrive. It also stops proposing vitest, for the virtual-machine reason above, until that is resolved.
- **CI installs the frontend with a pinned Node 24** instead of whatever the runner ships. The runner's default Node carries npm 10, while Dependabot regenerates `package-lock.json` with npm 11, which no longer writes nested optional dependencies; npm 10 then refused the lockfile, so every Dependabot npm PR failed at install — in a step named "Lint". The image itself already builds with Node 26. Dependabot also stops proposing Playwright: its version is pinned in eleven places that must move together with the browser image.
- **`scripts/relock-reqs.py`** — bump gateway pins and regenerate the hashed `requirements.lock` in one command (`relock-reqs.py fastapi==0.162.4`). Dependabot can only edit `requirements.txt`, so its pip PRs fail the lock check by design; regenerating the lock automatically on the PR would need a write token in a job that resolves and downloads new packages, so it stays a human step — now a single one. It refuses a Python other than the image's, restores both files on failure, and lists any **new** transitive package separately, to be read before committing.

## [3.6.33] — 2026-11-14 · agent (59)

### Fixed
- **Copy buttons that did nothing are gone.** "Copy selection" — the toolbar button and the row in the `⋯` menu — silently did nothing when no text was selected, with no hint why; on a phone, where the terminal could not be selected at all until 3.6.32, that was every time. The toolbar button is now disabled until there is a selection and says so; the `⋯` row appears only when there is something to copy. In the long-press menu on touch, "Copy" was always greyed out (a long press on a word now selects it, so the menu only opens on empty space) and is shown only when it can act; with a mouse it stays greyed, as in any context menu. And **"Select all" on touch** left the whole terminal selected with no way to copy it short of a keyboard: it now goes through the finger selection, so the Copy bubble appears. "Copy selection" also copies a finger selection the way its bubble does — a command wrapped over several rows as one line.
- **Escape closes the `⋯` menu when the terminal has the focus.** Opening `⋯` with a click leaves the focus in the terminal on purpose, and the terminal stops the keys it handles from reaching the rest of the page — so Escape never reached the menu: it stayed open and the Esc went to the shell instead. The menu now takes the key first, as the right-click menu already did.

### Tests
- Mobile audit, `selectie-text` stage: with nothing selected, neither `⋯` nor the long-press menu offers a copy action; "Select all" from the touch menu brings up the Copy bubble, and `⋯` then offers "Copy selection".

## [3.6.32] — 2026-11-13 · agent (59)

### Added
- **On a phone you can now select and copy part of the terminal, the way you do everywhere else on the phone.** The terminal had no touch selection — a finger scrolls, a long press opened the terminal menu — so the only thing you could copy on a phone was *everything* ("Select all"), not the one command or paragraph you wanted to run somewhere else. Now **press and hold a word**: it is selected in place, with two handles you drag left/right and up/down (the terminal scrolls when you reach its edge) and a small bubble with **Copy**, **Paste** and `⋯` for the rest of the terminal menu. Tapping the terminal dismisses it. There is no new button: a long press on *empty* space still opens the terminal menu as before. The handles are drawn by WebTerm — the terminal is painted on a canvas, so the system's own handles can never appear over it. A "word" is everything between spaces, because in a terminal you want the whole path, URL or flag. A command wrapped over several rows is copied as *one* line — a newline in the middle would run the first half on its own when pasted into another shell.
- **"Select text…" in the terminal menu**, for long passages or while output is still streaming: a snapshot of the terminal as ordinary page text over the pane, where the system's own selection (handles, magnifier, Copy bubble) works. On a tmux host it shows the screen as it is, so scroll back first to reach older output.

### Changed
- Copy-on-select no longer fires for touch: lifting the finger used to copy whatever was selected, which would overwrite the clipboard on every tap while a finger selection is on screen. Mouse selection still copies on release.

### Tests
- `touchsel.test.ts` (point → cell, handle edges, word under the finger, text of a range) and `seltext.test.ts` (row joining, trimming, row cap); a `selectie-text` stage in the mobile audit, required on phones: long press selects the word with two handles and the Copy bubble, dragging the end handle extends the selection to the next row, a tap dismisses it, and a long press on empty space opens the menu whose "Select text…" sheet contains the terminal output. The gestures are synthetic pointer events — how it feels under a real finger is checked on a device.

## [3.6.31] — 2026-11-12 · agent (59)

### Fixed
- **After scrolling on a tmux host, the first Enter no longer opens "Can't check this line yet".** The mouse wheel puts the pane in tmux's copy-mode, and tmux draws its history by scrolling inside the region above its status bar, so the rows pushed off the bottom are *deleted* from the browser terminal, together with the marker that told the command guardrail where the prompt starts. When tmux left the history it repainted the screen exactly as before, but the marker was gone, the line counted as unreadable and the first Enter after typing asked for confirmation (the leftover noted in 3.6.29). Now, on a mouse report that could start copy-mode, and only while the line is known, the browser records where the prompt is on screen and the exact text of the rows from the one above the prompt down to the cursor. The prompt position is put back once, after a repaint, only if all of these hold: the markers were actually deleted (not merely moved), those rows read exactly the same, the row above does not run on into the prompt, the cursor is not higher, the terminal size is the same, and nothing scrolled the buffer since. All the usual checks then run again on top. Any key sent while the line is known, a new prompt or a re-anchor discards the record. Output that arrived while you were in the history, a resize or an edit above the cursor leave the line unknown, as before. Nothing new is read off the screen: the restored state is exactly the one already verified. An independent review found a bypass in the first version: a stale record plus a matching paste could put the prompt mid-line, so the guard judged only the tail. Hence the one-shot, key-invalidated record and the run-on check, with that scenario kept as a regression test. Verified in Chromium, Firefox and WebKit on tmux 3.5a: dangerous commands typed, half-typed, wrapped or recalled after scrolling still hit their rule or the "Can't check" dialog, and background output during copy-mode still gives "Can't check".

## [3.6.30] — 2026-11-08 · agent (59)

### Changed
- **Closing a tab now says the session is still running, with a Reopen button.** Closing a tab (the × on the tab, the tab list or `Alt+W`) only detaches: the session keeps running on the host. But the tab vanished without a trace and the way back (`Alt+T`, or the session in the sidebar) was not obvious, so a misclick looked like a lost session. A toast now names the tab, says the session is still running and reopens it in one click or with `Enter`; it disappears after a few seconds like any other notice. Deliberately a toast and not a confirmation: closing loses nothing, so a dialog on every close would only add friction. Deleting a session shows no such toast, since there is nothing to reopen. Toasts gained an optional separate action button for this; existing clickable toasts are unchanged.

### Tests
- **`transcript_cap_offloop`: the "writes during copy" minimum is now deterministic.** On a slow CI runner the background copy finished after two writer bursts and the check (needs five) failed. The slowed copy in the test now waits after its first slice until five chunks are written, so the catch-up rounds are exercised on any machine. Test-only.

## [3.6.29] — 2026-11-06 · agent (59)

### Fixed
- **After scrolling up, the keyboard brings you back to the prompt — arrows and typing no longer do nothing (agent 59).** On tmux hosts the mouse wheel scrolls tmux's own history by putting the pane in copy-mode, and copy-mode takes the keyboard: arrows move its cursor, letters and Enter are discarded, and the only ways out were `q`/`Esc`/`Ctrl+C` or scrolling all the way down — which nobody who has not used tmux knows. Worse, `Space` is "page down" there and leaves copy-mode by itself at the bottom, so a command typed blind reached the prompt **truncated** (`echo HI` arrived as `HI`). The agent now leaves copy-mode *before* delivering keyboard input, so the key lands at the prompt whole and in order; a single-line paste works too (tmux used to drop a paste made while scrolled). `PgUp`/`PgDn` still page through the history. `Esc` and `Ctrl+C` only return to the prompt and are not forwarded — a `Ctrl+C` pressed to get back must not kill the job running underneath. Terminal reports (mouse, focus, cursor-position replies) are not keyboard, so switching browser tabs does not throw you out of the history.
- **A key that would *run* the line only brings you back — Enter pressed while scrolled never executes anything.** Until agent 58 copy-mode swallowed that Enter; delivering it now would have turned an inert key into "run the line at the prompt", a line you were not looking at. So when Enter, `Ctrl+J` or `Ctrl+O` (or a chunk containing one — a multi-line paste, a snippet) is what leaves the history, the agent returns to the prompt and drops it: you see the line, then press Enter. This is enforced in the agent, so it does not depend on what the browser's guardrail could read off a screen that was showing history.
- **With shell integration and the command guardrail on, that same Enter no longer opens "Can't check this line yet".** There Enter is held in the browser until the guardrail has read the line — and while the screen shows history there is no line to read, so every such Enter opened the confirmation dialog. The browser now first asks the agent (new `scroll_exit` operation, through the gateway) whether the session is in the history; if it is, the session returns to the prompt, the key is not sent, and a notice says so. If it is not, the dialog opens exactly as before. This path can only replace a dialog with "nothing sent"; it never sends a key the guardrail has not judged. The request obeys the same gates as input (a read-only or locked client cannot move the screen; a locked terminal is not touched) and is rate-limited per session.
- **The guardrail dialog and the confirmation dialogs can be driven from the keyboard: `←`/`→` move between Cancel and Run, and `Tab`/`Shift+Tab` no longer depend on the browser.** Arrow keys were not handled at all, and Tab relied on the browser's native tab order, which skips buttons by default in Safari (and in Firefox on macOS without "Keyboard navigation") — there Tab left the dialog instead of reaching the other button. Focus is now moved explicitly. `↑`/`↓` deliberately do nothing and the arrows do not wrap around: the dialog opens over a terminal, where "`↑` then Enter" is the most common reflex, and it must not land on Run. The initial focus stays on the safe button.
- **On tmux older than 3.0, the first session no longer opens with a config error over the terminal (agent 59).** The agent's `tmux.conf` wrote the `word-separators` value — which contains an apostrophe — with the shell idiom `'…'\''…'`. Only tmux 3.0+ understands that; the older parser has no escape outside quotes, so tmux 2.1–2.9 (Ubuntu 16.04/18.04, RHEL 8) rejected the line with "invalid or unknown command" and displayed the error on top of the first session of the server, which also left that pane in a tmux mode until a key dismissed it. A value containing an apostrophe is now written in double quotes with `\`, `"` and `$` escaped, a form every version parses; values without one are written exactly as before, so the generated file differs in that single line. Line breaks in a value are flattened, so a value can never start a new config line. Verified by loading the agent's real config on tmux 2.1, 2.6, 3.0a, 3.4 and 3.5a (no error, value round-trips).
- **Downloading a folder no longer fails now and then with "The folder could not be archived on the host", and a command run from the fleet console no longer reports exit −9 when it succeeded (agent 59).** The agent's non-interactive runner treated "stdout and stderr are closed" as "the command is over" and killed whatever was still alive at that moment. GNU tools (`tar`, `cp`, `ls`…) close their own output in an exit handler, a moment *before* the process exits — so in a few percent of runs a command that had already succeeded was killed in that gap and reported as failed, with no message at all. Measured on the folder download: 16 failures in 320 requests before, 0 in 920 after. The bug is as old as the runner itself (2.0.0); the local release gate caught it on this release, as a first-attempt failure of the folder-download check. The agent now waits for the real exit, within the timeout the caller asked for; a command that closes its output and then never exits is reported as timed out instead of being killed on the spot.

### Changed
- **Why this lives in the agent and not in tmux key bindings.** A `bind -T copy-mode Any …` was tried against seven tmux versions and behaves differently on each: focus events and unbound mouse keys trigger it on 3.2+ (switching tabs would leave the history), paste is dropped on 3.4+, `Any` does not exist below 3.0 — and bindings stay inside the long-lived tmux server after an agent rollback. The agent rule is the same everywhere. tmux is asked about the pane's mode only for the first key after a wheel or drag report (and at most once per 50 ms while more reports are in flight), never on every keystroke. It needs tmux ≥ 2.4 (`send-keys -X cancel`, which targets copy-mode exactly); on tmux 2.1–2.3 nothing changes, because the only alternative there — sending a literal `q` to the pane — can land in a chooser or at the prompt. Verified in a browser against tmux 3.5a and with the real agent code against 2.6, 3.0a, 3.2a, 3.3a and 3.4.

### Known limitations
- With shell integration and the guardrail on, the **first Enter after you come back from the history can still open "Can't check this line yet" once**: tmux repaints the screen when it leaves copy-mode, the prompt marker the guardrail anchors on is gone, and it is only re-established by the next prompt. The dialog is the guardrail failing closed, as before this change (it also appeared after scrolling back down by hand); re-anchoring the prompt after a repaint is a separate piece of guardrail work.
- A multi-line paste made while scrolled is not delivered (see above) — paste it again once you are back at the prompt.

### Tests
- New suite `agent_v59` (159 checks): input classification (terminal reports vs. keys vs. submit keys), arming on wheel/drag only, the copy-mode gate with a mocked tmux (when tmux is asked, the rate cap, what is delivered, when it stays armed), `tmux_copy_mode_exit` (target, `-X cancel` only, tmux < 2.4 untouched, errors), the `scroll_exit` operation, a real tmux on an isolated socket, and the gateway side (agent-version gate, read-only/locked/rate gates, failures that become "was not scrolled"), and the `tmux.conf` quoting (generated line, and the whole config loaded into a real tmux without errors). New `dialogNav` unit tests for the keyboard navigation. The E2E suite runs the agent's pty backend (the image has no tmux), so the browser side of copy-mode is not covered by CI. Also the runner's exit handling, made deterministic: a command that closes its own output, works a little longer and exits with a chosen code must report that code; one that never exits must time out at the requested limit; 150 short runs in a row must all succeed.

## [3.6.28] — 2026-11-04 · agent (58)

### Added
- **When the Git panel can't open a folder, it now says why — and, only for the safe case, offers the exact fix.** Git runs as the agent's own account (often an unprivileged `webterm`), not as whoever you become in the terminal with `su`/`sudo su`, so a repository inside another user's home (e.g. `/home/alice`, mode `0750`) is unreadable to the agent even though the repo itself is world-readable. The panel used to show a generic "permission" message for this *and* for a simple typo. It now diagnoses the real cause as the agent's identity: a **missing** directory is reported as such (no fix suggested), and a directory the agent genuinely cannot traverse is reported with the account that blocks it. For the one safe, obvious case — the blocker is a **real user's home** (owner and group id ≥ 1000, a non-privileged named group) and the agent is not already root — it offers a single scoped command, `usermod -aG <that user's group> <agent>` plus an agent restart, pre-filled with the real names and **typed into your terminal for you to review and run** (bracketed paste at a prompt, never executed for you; Copy otherwise). Anything outside that case — a system path, a root-owned directory, a privileged group (`root`/`sudo`/`docker`/…), or an agent already running as root — gets a plain explanation and **no command**: WebTerm never proposes loosening permissions on arbitrary or system locations. The proposed command is built server-side from validated POSIX names only, so it can never become `usermod -aG root …` or a `chmod` on a system directory. New tests cover every branch of the gate (system path, root agent, privileged/numeric group, low ids, non-POSIX names) and real dropped-privilege `EACCES`/`ENOENT` diagnoses.

## [3.6.27] — 2026-11-03 · agent (58)

### Security
- **Git panel reads now run in full configuration isolation, so a repository can never make a read execute code — closing a privilege-escalation hole in 3.6.26.** 3.6.26 tried to keep reads safe by trusting the repo just enough to read it (`safe.directory`) while disabling known program hooks and, for the one attribute layer with no suppression flag (`.git/info/attributes`), dropping to the git-dir owner. Two gaps remained, both reproduced: (1) the drop keyed off the owner of the `.git` **entry**, so a root-owned `.git` *file* pointing at another user's metadata skipped the drop and a clean filter ran **as root**; (2) an unprivileged agent reading another account's repo ran that repo's filter **as the agent**. The fix removes that whole model: a read is executed against a throwaway, application-controlled Git directory that borrows the real repository's objects, refs, HEAD, index and logs **as data** and never loads its configuration (`config`, `config.worktree`, an `include`, the commondir, or global/system config). A `filter.*.clean`/`.smudge`/`.process`, textconv or external diff driver is therefore never *defined* during a read, so none can run — whatever a `.gitattributes` (in-tree or `info/attributes`) assigns, and whether the agent is root or unprivileged. This also drops the dependency on `--attr-source`, so reads work on older Git. Trade-off (as designed): diff/status compare raw content without custom filters, which can differ for repositories like Git-LFS. Writes are unchanged — they keep Git's normal ownership trust (and abort on a cross-owner repo) and the command guardrail, so a filter there only ever runs for a repo the writer already owns. New regression tests cover the `.git`-file pointer, cross-owner and unprivileged cases.

### Fixed
- **Unstaging a staged rename now fully unstages it.** A rename stages as one porcelain entry (`R  new\0old`); the previous unstage reset only the destination, leaving the original's deletion staged (`D  old.txt`) and the new path untracked. The status parser now keeps the original path and the unstage resets **both** sides (`git reset -q HEAD -- new old`), returning the repo to the expected pre-staging state. Regression tests added on both the parser and the API.

### Added
- **The Git toolbox is now a supervision lens for a repository, not just a status list.** You can point it at any absolute path (e.g. a folder an AI agent is working in) independent of where the terminal session is, or let it follow the terminal's current directory — and that follow now survives `su`/`sudo su`, because the directory is read from the agent (tmux `pane_current_path`) rather than the shell-integration `OSC 7` stream that stops emitting after `su`. A **Live** toggle auto-refreshes while the panel is open and focused. New tabs alongside Changes: **Commits** (recent history; click a commit to see its diff via `git show`), **Branches**, and **Activity** (the reflog — reset/rebase/amend movements are tinted so a reviewer can spot history rewrites). The panel is resizable (drag the left edge, arrow keys, double-click to reset; width is remembered), matching the Files panel. Directory discovery for Git uses the `run` permission and verifies the session belongs to the host, so it does not require `files.read`.

### Security
- **Read-only Git operations can never execute code the repository controls, even when the repo is owned by another user.** Viewing a repo now trusts its config only to read it (`safe.directory`, scoped to the discovered physical worktree root, including linked worktrees), and every avenue by which that config could run a program on a read is closed: textconv, external diff drivers, hooks, the pager, external signature verification and fsmonitor are disabled; and content filters (`filter.*.clean`/`.smudge`/`.process`) are neutralized by reading `.gitattributes` from the empty tree (`--attr-source`), so no path is ever assigned a filter — in-tree, included, global or system config alike. The one attribute layer Git offers no flag to suppress, `$GIT_DIR/info/attributes`, is handled by confinement: a read running as root against a repo whose git dir is owned by another user is re-executed **as that owner** (via `setpriv`), so any filter it could still assign runs with no more privilege than whoever controls the repo — never as root. Writes (stage/commit) keep Git's normal ownership trust and abort on a cross-owner repo. Verified by regression tests, including a cross-owner unprivileged-agent case and the `info/attributes` confinement.
- **The Git API only accepts fixed, structured operations with validated parameters.** Arbitrary argument lists are gone; the former request shape is still accepted but only in its exact, validated forms, which blocks writes-disguised-as-reads such as `diff --output=<file>` (file overwrite) and `reflog expire`/`delete` (history deletion). Paths are literal and root-relative (no options, pathspec magic, `..`, absolute paths or NUL), revisions are hex-only, and commands run from the repo root with status parsed NUL-delimited so Unicode, spaces and quotes in filenames stay literal.
- **Task-completion push notifications re-check the recipient's current access immediately before sending.** A user whose role was revoked, expired, moved out of scope, or whose account was disabled or deleted, no longer receives host metadata in a push; the `session.watch` permission is re-evaluated at dispatch, after loading preferences and subscriptions.
- **Server-side command-completion detection no longer loses an event to transport chunking.** The `OSC 133` C→D transition (a command finished) is observed inside the parser in stream order, so a completion is still detected when its `D` marker and the next prompt arrive in the same chunk; a gap fails closed (pending command invalidated), the per-session rate limit is preserved, and an observer error can never interrupt the parser or the broadcast guardrail.

### Fixed
- **The "working directory must be absolute" Git error now shows its message instead of a raw key.** The UI referenced a translation key that did not exist; it now uses the existing translated string.

### Fixed
- **Hiding the host list on a brand-new install no longer leaves you with no way to bring it back.** The "Hide the host list" button collapses the sidebar completely, and the only control that reopens it (the ☰ in the top bar, which also un-collapses) lived in the terminal and host-overview views. But a fresh install has no hosts, so you land on the dashboard — which has no tab bar (it only appears once a terminal is open) and showed no ☰ on desktop; the mobile "Open host list" button only opened the drawer overlay without clearing the collapsed state. So collapsing the list on the empty dashboard hid it for good, and the state persisted in local storage across reloads. The dashboard now carries the same reopen control as the other views — an "Open host list" button present in every state (including the empty "No hosts yet", no-access and loading screens): always on mobile, and on desktop whenever the list is collapsed — so there is never a dead end. A regression test in the onboarding E2E suite guards it.

### Security
- **pyasn1 bumped 0.6.4 → 0.6.5 to clear four CVEs (CVE-2026-119194/195/196/197).** A transitive dependency (via `pyasn1-modules` → `webauthn`, used for passkeys); the fix is a patch-level version bump with updated hashes in `requirements.lock`, no code change. Caught by the blocking pip-audit release gate.


## [3.6.24] — 2026-10-23 · agent (58)

### Added
- **A toast tells you which terminal just finished — and clicking it takes you there.** Task notifications now raise an in-app toast whenever a command *finishes* in a terminal you're not watching (the tab is backgrounded or another pane is focused), past the same duration threshold — green on success, amber on failure — so "the update in web1 is done" or "the build in web3 failed" reaches you while you work in another pane. Clicking the toast jumps straight to that terminal. It covers ordinary commands through shell integration (OSC 133) and interactive agents through an explicit "done" (OSC 777, e.g. a Claude Code `Stop` hook). This widens the existing feature, which only fired on *failure*: failures still also raise an OS notification while the tab is in the background, and Web Push to a closed phone is unchanged. Turn it on in Settings → Preferences → *Task notifications*.

## [3.6.23] — 2026-10-23 · agent (58)

### Fixed
- **On a phone, typing with the on-screen keyboard open no longer makes the terminal rows paint over each other.** The real cause of the wrap/overlap reported on iPhone was iOS Safari's *zoom-on-focus*: it visually magnifies the page whenever a focused input has a font smaller than 16px — and that includes xterm's hidden input sink (`.xterm-helper-textarea`), which inherited the ~14px terminal font. Tapping the terminal therefore zoomed the page; the zoom shrank the visual viewport, which the app mistook for the keyboard and used to clamp the terminal's height, so it re-fit to the wrong box and consecutive rows overlapped. That is why it looked identical on WebGL, Canvas and DOM (it is a layout/zoom cascade, not a renderer bug) and why the 3.6.22 re-fit change didn't resolve it. The hidden textarea now carries a 16px font on touch devices — it sits at opacity 0 over the cursor, so nothing changes visually and pinch-zoom still works; only the involuntary zoom-on-focus is suppressed. As a second guard, the app now treats a shrinking visual viewport as the keyboard only when the page is not zoomed (`scale ≈ 1`), so a zoom can never again be mistaken for the keyboard. (follows the 3.6.22 iOS keyboard fix)

## [3.6.22] — 2026-10-23 · agent (58)

### Added
- **Task-finished notifications — in the app, and pushed to your phone with the app closed.** When a command fails after running past a threshold (default 30 s) while you're not watching the pane — the tab is backgrounded or another pane is focused — WebTerm notifies you, so a long build or deploy that breaks while you're away doesn't sit unnoticed. Success stays silent (only failures, so a quick typo doesn't ping you), and an interactive agent can raise an explicit in-app notification via an OSC 777 `Stop` hook (snippet in ALERTS.md). *In the app* uses the browser's notifications (works in the background). *To a closed phone* uses **Web Push**: the gateway's session hub scans the stream even with no browser attached, so a failed command reaches a locked phone — on iPhone only when WebTerm is installed to the Home Screen. Push payloads are always generic ("Task failed · exit N · host") and never carry command text or output, since they travel through the vendor's service; the VAPID key is a per-deployment secret, fail-closed if absent, and endpoints are restricted to known push services (no SSRF). Turn it on in Settings → Preferences → *Task notifications*. (independent security review: SSRF + DoS hardening applied before release)
- **In-app help ("?") now reaches the panels added across 3.6.x, and a new SPLIT-VIEWS.md.** The contextual-help registry had grown stale: the newest Settings panels had no "?" at all. Added help entries (title + body in English and Romanian, each linking to the doc for the running version) for **Certificates**, **System health**, **Transfers**, **uploading into a root-owned folder**, **split views**, **time-bound access** and **crown-jewel hosts**, with the "?" placed on the Certificates and System-health headers and the Transfers widget. Three existing help texts were corrected to match the product: automation **tokens** (the role+scope ceiling and "never more than its creator"), **SSO group mapping** (a local password blocks group roles, SCIM re-syncs at once, `*` is Owner-only) and the **command guardrail** (broadcast's "can't check every pane"; turning it off needs the Settings permission). New **docs/SPLIT-VIEWS.md** covers layouts, move/swap/maximize, broadcast + the guardrail, and the paused-pane resync on phones. (FL-D07, FL-D08)

### Docs
- **The security and reference docs are caught up with 3.6.x and the DNS change.** The audit found several docs that pre-dated roles (3.6.0), the broadcast guardrail (3.6.12–3.6.13), System health (3.6.8) and SCIM (3.6.11), so they described a weaker or different product than ships. Updated: GUARDRAIL.md (disabling it needs `settings.manage`, not "anyone signed in"; the guard reads the whole line not just to the cursor; OSC-133 output scan, broadcast "can't check every pane", the echo wait; maintenance notes now name `osc133.py` and `broadcastGuard.ts`) · THREAT-MODEL.md (forward tickets are capped to the SSO session and SCIM pushes deactivation — both were wrongly called "not bound"/"future work"; the "exactly one outbound" claim is now the real list — update check, IdP probe, cert handshake, forward-DNS, portable-Python, heartbeat — plus the `WEBTERM_DNS1/2` resolver note) · CONFIGURATION.md (a "System health & networking" section with the 3.6.8 variables and `WEBTERM_DNS1/2`, the agent-side Python install switches, the fail-closed `SSO_ONLY` parse, `WEBTERM_HEARTBEAT_URL` as a secret file, a "derived, do not set" note) · ALERTS.md (the roles/SSO, SCIM and System-health events added since 3.6.0) · SECURITY-FEATURES.md (the roles-based model, the full admin CLI, the token role+scope ceiling, and a "since 3.6" summary) · ROLES.md (the `enable`/`sso-only` break-glass paths) · AUTHENTIK-UPGRADE.md + `authentik-upgrade.sh` (the script now refuses the 2026.5.x → 2026.8.0–2 jump the doc already warned about). (FL-D01…FL-D06, FL-D09, FL-D10)

### Fixed
- **Typing while scrolled up in the scrollback now jumps to the live prompt, instead of appearing to do nothing.** xterm scrolls to the bottom on input that goes through its own key handler, but the touch keybar, a directly-sent Enter and inserted text (snippets, "run again", pasted paths) go straight to the PTY and bypassed it — so on a phone, or any time you had scrolled up to read, a keystroke seemed to be ignored until you manually scrolled down. Any genuine user input (not mouse/CPR reports) now snaps the view to the prompt; reading scrollback while output streams still doesn't yank you down — only typing does.
- **On a phone, a typed command that wrapped past the visible rows no longer renders under the on-screen keyboard.** On iOS Safari the software keyboard changes only the visual viewport, not the layout box, and the terminal's re-fit was driven solely by a `ResizeObserver` — which could miss the keyboard transition, leaving xterm with more rows than the area above the keyboard. The third wrapped line then landed under the keyboard and appeared to paint over the previous line (the typed bytes were correct, only the display was wrong — it is not a renderer issue, so switching WebGL/Canvas/DOM didn't help). The re-fit is now also driven directly by `visualViewport` (coarse-pointer only) with a trailing fit after the keyboard settles, and the cursor row is scrolled into view.

## [3.6.21] — 2026-10-22 · agent (58)

Audit 2026-10-17 (`docs/audit-2026-10-17/`), tranche P2 — scaling and bundle size. No behaviour or
security change intended; each item keeps the previous result and cuts the work to produce it.

### Performance
- **A SCIM group push bumps the permission epoch once, not once per member.** Why: `_resync` ran the group→role mapping per account and each change called `authz.bump_epoch()`, which clears every account's permission cache and wakes every live socket. A push of a large group (or a group rename, which touches every member) did that N times in one request — on an instance with thousands of users and hundreds of open terminals, hundreds of thousands of queries under the SCIM lock, past Authentik's request timeout (→ retry → doubling). Now each per-account sync runs with `defer_bump=True` (its forward-epoch and derived-session revoke still run) and a single `bump_epoch()` fires at the end only if something changed, and the per-account group read is one batched query instead of N. (SC-03, PF-03)
- **Listing accounts is a constant number of queries, not one per account.** Why: the Accounts page (`GET /api/users`) loaded every account's role bindings with its own SELECT, and SCIM `GET /Users` read every returned user's groups with its own SELECT — both N+1s that grew with the number of accounts (the SCIM list is what Authentik walks on every sync). Both now read all the rows for the page in one batched query (`… IN (…)`, chunked at 500). In addition, SCIM's case-insensitive `userName`/`emails` filters (`lower(col) = lower(?)`), used by the IdP to resolve an existing user, were full table scans — the `email` UNIQUE index is binary and `scim_user_name` had none; there are now expression indexes on `lower(scim_user_name)` and `lower(email)`. (PF-01, SC-14)
- **Language catalogs load on demand, so you no longer download every language on every release.** Why: both the English and Romanian catalogs (~290–310 KB of source each, ~60–80 KB gzip together) were imported eagerly into the main bundle, and because they change every release the browser cache never helped — likely the largest non-vendor chunk. English (the fallback, needed synchronously for any missing key) stays eager; every other language is now its own lazily-imported chunk, loaded for the active language only — the saved language is fetched before the first render, so there is no flash of English. An English user no longer downloads the Romanian catalog at all. (PF-11, UI-24)
- **Upload chunk checksums (CRC-32) run in a Web Worker, off the main thread.** Why: each burst hashed up to ~3 chunks of up to 16 MiB with a byte-by-byte JS loop on the main thread (tens to hundreds of ms, worse on a phone) while the terminal was rendering — periodic micro-freezes during large uploads. The per-chunk CRC now runs in a small stateless worker (the cumulative CRC stays on the main thread and is passed in, so chunks keep their order; the chunk bytes are copied to the worker — a fast memcpy, far cheaper than the hash loop — and the main thread keeps the buffer for the upload). If the browser has no `Worker`, it fails to start, or it dies mid-transfer, it falls back to the same synchronous CRC — the result is identical everywhere, so a resume still verifies. (FS-09)
- **The Files panel no longer re-renders its whole file list on every transfer progress tick.** Why: the panel subscribed to the entire upload store, so any progress update (percent, speed, ETA — published up to ~10×/s, even for a transfer on another host) changed the snapshot reference and reconciled the full list of up to 2,000 rows while a transfer ran, which is exactly the jank felt on a phone/iPad where the panel is a sheet. The panel now subscribes to a signature of its host's jobs by identity and state only (so it re-renders on start/finish/error, not on progress), and the live progress bar is its own small component with its own store subscription — the file list is untouched by progress ticks. (FS-05)
- **System health stops re-running the config checks, and writing the DB, every 30 seconds while idle.** Why: the 30-second health tick re-ran all ~30 checks and wrote a `health_last_run` row every time — ~2,880 write transactions a day (plus WAL churn) on an instance with no users, even though the roles, backup-schedule, SSO-gating and enrolment checks only change on an admin action. Those config checks now run at startup, hourly, and on a manual "Re-check now" (the immediate security alert for the events that matter — a new account, an Owner grant — already fires separately); the dynamic checks (disk, sessions, agents, the SSO probe, certs, heartbeat) still run every tick. "Last checked" is now kept in memory for the UI and the `health_last_run` row is refreshed at most every 10 minutes (and at once on a manual re-check, for the `webterm health --wait` CLI). (PF-02)

### Fixed
- **The app container resolves external names through explicit upstream DNS.** Why: it forwarded external lookups (the IdP for SSO, the SMTP relay, GitHub for the update check) through the host's `systemd-resolved` stub, which intermittently failed with `[Errno -3] Temporary failure in name resolution` — dropping email alerts and flagging SSO "degraded" on the login page. The `app` service now sets `dns:` (default 8.8.8.8 / 1.1.1.1, overridable via `WEBTERM_DNS1`/`WEBTERM_DNS2`); Docker's embedded resolver still does service discovery for `traefik`/`dockerproxy`, so only the flaky external hop is removed.

## [3.6.20] — 2026-10-22 · agent (58)

### Fixed
- **A transient DNS blip no longer makes the SSO button vanish from the login page.** Why: the login page asked `/api/oidc/status` once and, on *any* failure of that request, set the state to `null` — which hides the Authentik button entirely. When the container had a short name-resolution hiccup (`[Errno -3] Temporary failure in name resolution`, the same failure that was dropping email alerts), a page load during the blip showed no SSO option at all, reading as "SSO is broken" even though the backend was healthy. The page now retries the status call a few times and keeps a last-known-good flag, so a passing hiccup never erases the SSO login path; the password form stays the break-glass. (FL-07)
- **A single probe blip no longer flags SSO "degraded" for up to an hour.** Why: `oidc.probe()` recorded the IdP as unreachable on the first failed discovery/JWKS fetch, and the System-health check that reads it only re-ran hourly and — unlike the `failure_stats` path — did not ask for an early re-probe. One transient network error stuck the "degraded" note on the login button long after the network recovered. The probe now retries transient (network/5xx) failures with a short backoff before recording them (a real config error — a kind only the IdP can produce — still fails fast), and a failed probe schedules a re-check within five minutes so the flag self-heals.

### Changed
- The maintainer's name is removed from the UI (login footer, the About dialog's author row and copyright) and from the README acknowledgment; the copyright reads "© {year} WebTerm".

## [3.6.19] — 2026-10-18 · agent (58)

### Changed
- **Settings → Preferences → Terminal: choose the renderer (GPU/WebGL, Canvas, DOM).** Why: a report of overlapping rows in nano under tmux when scrolling line by line on Chrome/Edge for Windows; the terminal buffer is correct in a headless reproduction, so the defect sits in the GPU rendering path of that driver. The choice is per browser, applies to open terminals at once (the renderer addon is swapped live), and gives a way out — Canvas, then DOM — while the driver issue is pinned down.

### Fixed
- **Every remaining password prompt follows the account's real sign-in method.** Why: 3.6.18 taught the access-change forms to decide from the account's own row, but the SCIM token (create / rotate / revoke / enable), "unmark crown jewel" and "clear command history" still asked an SSO-only Owner for a password it never had. They go through the same helper now (password, account-scope passkey, or the SSO round trip; the history route's own `history.ssoReauth` code is honoured). (RB-03)
- **The file editor respects the role.** Why: a role without `files.write` could open a file from Files or from a session and press Save, learning from the 403 afterwards. Files and the session pass their permission gate down; the editor opens read-only with the reason on Save. The server stays the real check. (FL-09)
- **An account switch under an open tab also drops the previous account's tabs and split.** Why: 3.6.18 purged transfers, clipboard and permissions on a poll-detected switch but left the old account's terminal tabs mounted with their sockets; they are closed now and the route returns to the dashboard, like a sign-out followed by a sign-in. (FL-06)
- **The SCIM lockout alert says what to do, in the app and in the email.** Why: the in-app text still read "SCIM: N failed authentications…" without the endpoint, the why or the next step, and the email framed an instance-level event as "On account SCIM (no account): … the account is probably compromised". The alert names `/scim/v2`, tells re-paste vs rotate, and instance-level security changes get their own frame. (SC-04)

## [3.6.18] — 2026-10-18 · agent (58)

Audit 2026-10-17 (`docs/audit-2026-10-17/`), tranche P1 — the visible bugs. Frontend + gateway + host
scripts — no agent change (agent stays 58).

### Security
- **A SCIM delete leaves exactly the state a deactivation leaves.** Why: `DELETE /Users/{id}` removed the account from every SCIM group and re-synced, so an Owner's Re-enable after a delete brought the account back *without* its roles, with a misleading "SSO roles synced … removed" row and a "your access changed" email on the way out. The account is now disabled with its bindings and group memberships kept, only the SCIM link is dropped; the IdP can no longer name it in a group, so its group roles are pruned at the next group-level change for that group. (SC-02)
- **The break-glass invariant holds on every path that could end it.** Why: 3.6.17 stopped the last permanent Owner with a local password from removing that password, but the same account could still be deleted, lose its Owner @ all binding, have it made time-bound, be disabled, be deactivated by SCIM — or lose the binding at its own SSO sign-in or at a routine password change when the other permanent Owner is SSO-only — leaving an instance only the IdP can open. One rule (`authz.last_break_glass`) answers `409 account.lastBreakGlassTarget` on delete / remove binding / expiry, refuses the disable with a critical alert (once an hour) and SCIM with `400 mutability`, and the Owner binding is kept — in the app's password change, in `admin passwd` and in the SSO sign-in sync — while every other permanent Owner is SSO-only. (RB-06)
- **Access changes under an SSO-only account go through the IdP or a passkey, not a password that does not exist.** Why: Add account, grant/remove/make-permanent, re-enable, delete, custom roles, SSO group mappings, Remove local password and automation tokens asked an SSO-only Owner for a password it never had and showed the 403 as text. The client now decides from the account's own row: a local password when there is one, an account-scope passkey ceremony when enrolled (and no TOTP, which would burn the single-use grant), otherwise a confirm and the SSO round trip, which brings you back to the same Settings panel; `/api/tokens` accepts the same account-scope grant as every other access change (a local account still needs its password). (RB-03)
- **Terminal *reports* never leave their pane.** Why: focus/cursor/OSC replies and X10 answers the terminal emits by itself were broadcast to every pane of a split as if typed, so a program in pane A could make pane B receive bytes nobody wrote. `broadcastDecision` drops them at the origin and App drops them again. (SV-02)

### Fixed
- **Sign-in says when the identity provider is down, before you click.** Why: with the IdP unreachable the SSO button just failed; `/api/oidc/status` now exposes the last probe's state, the button shows "(currently unreachable)" and stays clickable, `?sso_error=unavailable` has its own text, and docs/SSO.md explains the lock-out recovery (`app.admin health` / `passwd` / `promote`, keep one break-glass Owner). (FL-07)
- **Files and the session toolbar show what the role can do.** Why: a role without `files.write` / `files.delete` could pick New file, Upload, Rename, Delete, drop files on the terminal, paste a screenshot or press Ctrl+U and learn from the 403 afterwards; Git, Docker and Services opened panels the server refused. Actions are disabled with "Needs files.write on this host" when the role has it elsewhere, hidden when it has it nowhere (context menu, phone sheet, keyboard shortcuts and drops included); same rule for the toolbar (`run`, `docker.view`, `services.view`). The server stays the real check. (FL-09)
- **The first-run tour matches the account.** Why: everyone saw "Add a host" and "Install the agent" — a Viewer or a SCIM-created member cannot — and the done flag was per browser, so the second account on a shared computer never got the tour. Steps come from the account's permissions (a 3-step tour with "Your hosts will show up here" when there is nothing to do), the flag is `wt_walkthrough_done:<user id>` with a one-time migration of the old key, the auto-tour waits up to 1.5 s for the permissions so it never flashes the wrong list, and a same-tab sign-out forgets the previous account's permissions. (UI-06, FL-11)
- **A folder the agent's user cannot create no longer looks like "exists" and then "folder missing".** Why: the mkdir loop swallowed a permission refusal as "already there" and every file under it failed one by one. The refusal is classified (the listed folder is not writable → the whole subtree is skipped and the denied banner with "Pick files and move" appears; a nested folder → only that branch), with one line "N files under … were not uploaded". The root-move refusal names the physical path to open (`pwd -P`, merged-usr `/bin → /usr/bin`) and Files shows the probable one. (FS-04, FS-02 message)
- **A refused upload that already landed bytes keeps its resumable key**, and the orphan row shows the real offset instead of 0 %. (FS-01 leftover)
- **Screenshot paste under tmux without shell integration types the path only within 10 seconds.** Why: tmux hides the alternate-screen switch, so the only reading that proves the pane is still at the same prompt is a shell-integration marker; without one the 30-second window is blind. Documented as a known limit; the agent's `pane_current_command` reading (agent v59) will close it. (FS-03)
- **Escape in a guardrail dialog belongs to its pane.** Why: the dialog listened on the document, so Escape pressed in vim or tmux in another pane closed it and, under broadcast, sent Ctrl+U everywhere; with two dialogs both closed. Escape now acts only on the dialog that has focus (or the action-target pane when focus was lost), "Cancel & clear" is sent only from the dialog, a click on the dialog's text keeps the focus inside it, Tab cycles its buttons. (SV-04)
- **Broadcast fails closed when the origin pane cannot send.** Why: a reconnecting or exited origin still fanned the keystroke out to the other panes, so the one pane you were looking at was the only one that did *not* run it. Nothing is broadcast and a notice says why (once per 3 s). (SV-05)
- **An account switched under an open tab is treated as sign-out + sign-in.** Why: the 5-minute state poll adopted a new `user_id` (login in another tab, SSO re-adoption) without purging the previous account's in-memory Transfers rows and clipboard history; open terminal tabs are not closed by this path (docs/TRANSFERS.md). (FL-06 leftover)
- **System health's "mute until it changes" ignores a moving measurement.** Why: an age, a percentage or a count inside the message changed the signature, so such a mute lifted at the next tick and `changed_at` moved every 30 s; the DB copy was also rewritten every tick, yet the 10-minute refresh the admin CLI relies on never fired. Measurements are out of the signature (also when reading pre-3.6.18 rows), the refresh counts from the last write. (OP-02, OP-13)
- **"Permanent Owner ends in 0 days" is now "1 day"**, with proper plurals in both languages and a signature that does not change daily. (P0 leftover)
- **Docker cleanup reports an unreachable daemon as an error, not as "removed 0".** Why: with Docker down the run logged success with nothing to prune; System health showed a healthy cleanup. The run records `error` ("docker not reachable"), exits 1, and on an install refuses to prune when the preserve set is empty while images are listed. (OP-04)
- **Health → Mute is a real menu**, keyboard-operable and announced (was a bare `<select>` acting on change); focus returns to the button or its row after the reply. (UI-05)
- **Transfers widget: expanding or collapsing with the keyboard moves focus to the counterpart control**, never on an automatic expansion. (UI-07)
- **Focus rings and field borders in the forced-dark zones use the dark tokens on the light themes** (indigo on white was 2.98:1), checked for all 10 variants; forms and scrollbars tell the browser which scheme each zone uses (`color-scheme`, `scrollbar-color`, `<meta name="color-scheme">`). (UI-02, UI-03)
- **Text inputs are at least 16 px on touch devices** (no iOS focus zoom; Monaco's own widgets excluded); `mobile-audit` fails on any smaller visible control. (UI-04)
- **The file editor is always `vs-dark`**: `.wt-editor` is a forced-dark zone, so a light Monaco theme on a light OS theme was wrong by design. (P0 leftover)
- **Two Files panels on one page no longer share element ids** for their permission hints (axe `duplicate-id-aria`). (FL-09 review)
- **Tests:** the Ctrl+U e2e check presses once and asserts roving focus after Backspace instead of retrying (FL-T01); the step-up ordering test proves no OSC 133 frame or byte leaves before the lock decision on a pre-existing hub (FL-T03 1); SCIM `passwd` detach, rename / re-create after delete, same-name rename refusal and the SSO-only token path are pinned (FL-T03 2-4, RB-03); an e2e re-run removes the previous attempt's host so the a11y and mobile audits never land on an offline twin, the split checks count only the split's own sockets (a reconnect of another session under load is not a remount), and the mobile audit closes the sessions each device opened so a full local gate run stays under the 32-session cap.

### Changed
- `docs/ROLES.md` (disabled accounts, break-glass codes and keep rules), `docs/SSO.md` (locked-out recovery, access changes under SSO), `docs/TRANSFERS.md` (paste rules known limit; account switch note), `docs/INSTALL.md` (what "until it changes" means; Docker cleanup errors), `docs/design/SPLIT-VIEWS.md` and `docs/GUARDRAIL.md` (what leaves the origin pane, Escape scope, fail-closed broadcast), `docs/design/DESIGN-SYSTEM.md` (zone tokens, editor theme), `README.md` e2e count 223.

## [3.6.17] — 2026-10-17 · agent (58)

Audit 2026-10-17 (`docs/audit-2026-10-17/`), tranche P0. Frontend + gateway + host scripts — no agent change
(agent stays 58). Every security entry below had two independent adversarial reviews (security + correctness
lens) and a correction round before landing.

### Security
- **SCIM deactivation is never blocked by a colliding email or `externalId`.** Why: when the IdP deactivated a person whose new email (or `externalId`) already belonged to another WebTerm account — a local break-glass account with that address, two people who swapped addresses — the uniqueness check answered 400 *before* the deactivation ran, so the account stayed active with every session and token alive, at every sync. The uniqueness refusals now run inside the same identity guard as every other refused change: with `active: false` the change is dropped, the account is deactivated, audited and alerted (warning, once an hour); without it the 400 stays. A create that links an account by `externalId` while the email now belongs to another account deactivates the *identity-linked* account under its own email and never touches the email-matched one; a re-provisioning create of a still-provisioned account with `active: false` deactivates it first and then answers the usual 400 so the IdP re-links by discovery. (SC-01)
- **Failed SCIM authentications are audited and a lockout alerts.** Why: nine wrong tokens per 15 minutes per address — or a rotation of addresses — left no trace, and a leaked or stale token tried from elsewhere was invisible. One 401 audit row per address and hour (20 rows an hour in total, held-back failures counted in the next row) and a warning alert on the first lockout each hour, both only while a SCIM token is configured (a probe of a closed `/scim/v2` is just another 401). Unauthenticated traffic keeps its own bounded memory (1000 addresses an hour) and can never reset the once-an-hour throttles of the authenticated paths. (SC-04)
- **The guardrail checks every key that runs the line, not only Enter.** Why: `Ctrl+O` (bash `operate-and-get-next`, zsh `accept-line-and-down-history`) and `Alt+A` / `Esc` then `a` (zsh `accept-and-hold`) execute the typed line exactly like Enter but bypassed the command rules — a blocked `rm -rf /` ran on Ctrl+O, locally and across broadcast panes. They are submit keys now on every input path (keydown, onData, mobile keybar, queued input, pasted chunks, snippets whose body is `a`, an `a` after any chunk *ending* in a lone Escape), the held key is `preventDefault`-ed (Ctrl+O would open the browser's file dialog), "Run" re-sends the original key, and "Cancel & clear" sends Ctrl+U twice after a lone Escape (`ESC ^U` only cancels the meta prefix). Unit tests for the key matrix, two e2e checks. (SV-01)
- **A root command on the gateway host always needs a real second factor.** Why: certificate renewal and System health fixes open a root terminal on the host that holds the database and the vault, yet when that host had `require_2fa` off the account password alone — or a step-up window the password had just opened — was enough. The ladder now runs as on a 2FA host regardless of the flag, a window the password opened is not accepted, and an account with no passkey/TOTP is told to set one up in Settings → Sign-in & 2FA (no password oracle). (OP-01)
- **The last break-glass Owner cannot remove its own local password.** Why: `admin sso-only` refuses it, but Your access → Remove local password did not (and the banner recommends it), so an IdP outage could lock every Owner out. Same rule, same definition (a PERMANENT Owner with a local password; time-bound Owners do not count), checked before the second factor and again under the binding lock (`409 account.lastBreakGlass`). (RB-01)
- **Transfer rows belong to the account that started them.** Why: after a session expiry or an account switch in the same browser, the next account saw the previous one's uploads, downloads and host-to-host copies — paths, hosts, errors, and a live Retry with the file still in memory. Any exit from the session drops every row from memory (keys and IndexedDB records stay per user and come back for their owner), a sign-in as another account inherits nothing, and an await resolving after the purge can no longer re-create a row. (FL-06)
- **`authentik-upgrade.sh restore` validates the backup directory before stopping anything.** Why: the directory was checked after the IdP was down, `--backup-dir` was created and `chmod 700`-ed before its path was resolved (a symlink planted by a local user was followed), and a symlinked compose file was replaced by a regular file. The directory must resolve under the backup root and hold all four files with root-safe ownership; `--backup-dir` must be a plain path, checked before it is created, 0700 only on a directory the run made; the compose file is written through the link; the Postgres version is read from the maintenance DB so a `restore` re-run after a failed CREATE proceeds; the restart-on-failure trap is armed before the stop. Root-only tests (CI skips them). (OP-03, OP-10)

### Fixed
- **SSO-given roles cannot be "removed" by hand.** Why: deleting such a binding audited and alerted "lost …", but the next SSO sign-in or SCIM push put it back — a revocation that was an illusion. The × is hidden on those chips, the route answers `409 authz.ssoBinding` (also under the lock, after re-auth), and the tooltip says to change the group mapping or the IdP group. (RB-02)
- **A refused upload no longer comes back as an "orphan 0 %" after a reload.** Why: a definitive refusal (permission denied, read-only, blocked name…) kept its localStorage key, so every reload resurrected a row that could never resume and opened the Transfers widget. The key is removed on a definitive refusal (except disk full, whose partial temp is worth resuming) and on a 403/404 when nothing ever landed; the row keeps its reason and Retry, and a re-drop of the same file reuses it. (FS-01)
- **The file editor is readable on the light themes when opened from the host page.** Why: `.wt-editor` re-declared only its text tokens, so under the host page's light canvas the card was white with light text (1.2:1). It now carries the full dark zone set (surfaces, link, states, focus/field-border, dark glass); checked statically in both mount contexts for all 10 variants and scanned by the a11y gate on every run (136 scans, mocked listing without an agent). (UI-01)
- **System health watches the Owner roles.** Why: before 3.6.10 a time-bound Owner counted as "another Owner", so an instance could be left with none that is permanent, and no check said when every Owner was SSO-only. *Permanent Owner* (warning, critical when the last one ends within 7 days or none is left) and *Break-glass Owner* (warning) print the `app.admin promote` command to type, never run. (FL-14, RB-01)
- **Upgrading from a version before 3.6.9 says that it needs a second run.** Why: the old `upgrade.sh` replaced itself only at its very end, so one run deployed the new gateway but never installed the host kit (host-health, cert-renew, docker-cleanup, authentik-upgrade, timers) — under a green "✓". The freshly synced `deploy.sh` now warns inside that very run (it is the only new code that executes there), the new `upgrade.sh` detects the trace, says why it is installing the kit, verifies the kit on disk at the end and ends with `HOST KIT NOT INSTALLED` + the next step instead of "fully up to date"; the host-helper health check turns into a warning 10 minutes after boot with the same advice; INSTALL.md and RUNBOOK.md say to run it twice. (FL-12)
- **A space typed at the end of an output burst no longer desynchronises the guardrail's echo tracking.** Why: the echo key read the typed line *trimmed*, so under tmux on a slow host a burst ending exactly after `rm -rf ␣` showed no change; the space was confirmed later as a non-text key against the trimmed reference and from the next character on nothing matched any more — dozens of keys stayed "without echo" until the next successful Enter, and any Enter with an editing key in that queue got "Can't check this line yet". The echo key now reads the line exactly as painted (`typedLine`, trailing space included); the judged command stays trimmed. Found by the new SV-01 e2e checks on the CI runner (latent since 3.6.13); unit tests for both readers.

## [3.6.16] — 2026-10-17 · agent (58)

Frontend only — no agent change (agent stays 58), no new gateway route.

### Changed
- **Pasting a screenshot (or dropping files) on a terminal types the path right away, even with a
  program running** (Claude Code, a REPL — tmux-backed sessions included). Why: users pasted a
  screenshot into Claude Code and then had to press **Type into terminal** every time. A Ctrl+V of
  a file *is* a paste into that terminal — a text paste goes straight in whatever program runs — and
  the 3.6.9 rule ("type only at a shell prompt") was protecting against something else: a path typed
  *late*, in the background, into a context the user no longer controls (mc or vim started meanwhile,
  another pane, other keys). So a paste/drop now records its context, and on upload commit the
  quoted path plus a space (never Enter) goes in as a paste — wrapped in `ESC[200~ … ESC[201~` under
  tmux or when the program asked for bracketed paste, plain otherwise — only while that context is
  unchanged: the same terminal (not closed or remounted) is still the active pane and was not left
  and re-entered, the keyboard is still in the terminal (not in the search box, the Files filter, a
  rename field or the palette — and typing never pulls the focus out of such a field), the upload
  finished within 30 s of the paste, nothing else was sent to that terminal since (a key typed in
  between = a different context), the same program is in front (alternate screen, running command,
  prompt and bracketed-paste mode as at the paste), the guardrail is not holding input, and the text
  is safe to type. Several files are typed in selection order once the paste's uploads finish.
  Otherwise the old rules apply (typed at a real shell prompt, else **Type into terminal** + **Copy
  path**), and the row now says *why* it was not typed. Uploads that do not start from
  a paste/drop on the terminal (Files panel, **Insert path**) keep the old rules; the move-as-root
  `sudo` command is still copy-only unless a real prompt is visible. The path goes only into the pane
  that received the paste, never to broadcast peers — the file exists only on that pane's host.
- **Transfers widget rows no longer clip their status or buttons.** Why: a finished paste showed
  name, bar, status, size and three buttons on one line of a 26 rem card with hidden overflow — "Done"
  and **Type into terminal** were cut off and unreadable. A row is now two lines: name (truncated with
  an ellipsis, full name in the tooltip) + progress bar + status, always visible; then the size and
  the actions, which wrap onto another line instead of being cut. Same on the phone sheet.
  Toasts used to sit in the same bottom-right corner *above* the widget (z-50 over z-40), so the
  "path was not typed" toast covered exactly the row it talked about; the toast stack now sits above
  the widget (it publishes its height as `--wt-transfers-top`), capped at 45vh.
- **One paste = one short toast.** Why: a paste left two toasts stacked ("Uploading screenshot…" and
  the result), and the "not typed" one repeated the long explanation already shown in the Transfers
  row — on a phone it covered half the screen. Toasts now take an optional key and a toast with the
  same key replaces the previous one in place (`lib/notify.ts` `upsertToast`); the paste's result
  replaces its "Uploading…" toast, and "not typed" is one line ("Saved screenshot — path not typed
  (see Transfers)"), with the full reason only in the row. While a modal dialog is open, toasts are
  no longer lifted above the widget: they drop back to their low corner position (on phones: the
  top of the screen, away from a bottom sheet's buttons) and are drawn above the dialog, so a result
  reported only by toast (a failed share revoke, a fleet run error) stays readable and the dialog's
  buttons stay usable. Otherwise they rise at most 30vh above the widget on phones.

### Security
- **Typed text refuses every invisible format character.** Why: the "safe to type" check (paths,
  `cd here`, typed commands) listed bidi and zero-width ranges by hand and missed U+061C, U+180E,
  U+2060–2064, U+FFF9–FFFB and the tag block U+E0000–E007F; it now rejects the whole Unicode `Cf`
  category plus the tag block.

## [3.6.15] — 2026-10-16 · agent (58)

Files panel UI/UX. Frontend only — no agent change (agent stays 58), no new gateway route.

### Added
- **Row actions menu** in Files: right-click, `Shift+F10` / the Menu key, or a single 44 px `⋯` per
  row on touch (a bottom sheet). Open / edit, download (`.tgz` for a folder), rename, **duplicate**,
  copy name, copy path, copy to host…, **cd here in the terminal** (session panel), delete; on the
  empty part of the list: new file / folder, upload, reload, copy path, cd here. Why: half of the
  actions (duplicate, copy path, copy to host for one row) were reachable only through multi-select
  or a hidden gesture, and the browser's own menu appeared on right-click. Keyboard-operable
  (WAI-ARIA menu: arrows, Home/End, Esc returns to the row).
- **Duplicate** reuses `POST /api/fs/copy` with source = destination host and `on_conflict:
  rename` (already allowed server-side) → `name (1).ext` / `folder (1)`, the first free name.
- **cd here in the terminal** types `cd -- '<path>'` at the prompt through the existing
  typed-not-run path (bracketed paste / OSC 133 prompt check) and does **not** press Enter, like
  *Insert path*. Always single-quoted, backslash outside the quotes (fish), and refused — not
  stripped — for control, bidi, zero-width or line-separator characters (stripping would `cd`
  somewhere else). Refused with a message when no shell prompt is visible.
- **Breadcrumbs** replace the path field (click a segment to go there; the last segment, the pencil
  or `Mod+L` turn it into the field, where `Tab` completes a folder name from the parent's listing);
  **back / forward** history per panel (‹ ›, `Mod+[` / `Mod+]`, mouse buttons 4/5 — never
  `Alt+←/→`, which switch tabs); the desktop column is **resizable** by its left edge (remembered,
  like the sort order). Why: the size/date columns did not fit in 320 px, and every "where was I"
  meant retyping a path.
- **Keyboard-first list** with a `files` group in the shortcut registry (`?` and
  [SHORTCUTS.md](docs/SHORTCUTS.md#files-list) list it): `F2` rename, `F7` new folder, `Alt+N` new
  file, `Mod+U` upload, `F5`/`Mod+R` reload, `Mod+L` path, `/` filter, type-to-jump, Home/End/PgUp/
  PgDn, `Backspace`/`Alt+↑` (⌘↑) up, `Mod+C` / `Mod+Shift+C` copy name / full path. They act only
  while the list has focus; the browser keys (`Mod+U` view-source, `Mod+R`, `Mod+L`) are taken only
  there. The global `?` and `/` leave the list alone.
- **`Alt+E`** toggles the active session's Files panel (Option-as-Meta only on macOS; never from a
  dialog or the editor, which lives inside the panel, and never while the focused terminal runs a
  program — nano's `M-E`, emacs' `M-e`, mc keep the key. A program is detected by the alternate
  screen, or under tmux (which keeps that switch to itself) by shell integration showing a running
  command; under tmux without shell integration `Alt+E` is still taken). At a shell prompt it is
  taken: unbound in bash/zsh, fish loses "edit the line in `$EDITOR`".
- **Touch**: size and date under the name, a floating `+` (new file / folder / upload) instead of
  three toolbar icons, the selection bar pinned at the bottom; on a phone, Back walks back through
  the folders visited and closes the panel only at the first one.
- **Toasts** after creating a folder, renaming, deleting ("Deleted 3 items") and duplicating.

### Changed
- **Roving focus**: the list keeps the keyboard. It gets the focus when the panel opens and back
  after navigating, rename, mkdir, delete, closing the editor, a dialog or the menu; clicking a row
  focuses it. Why: the focus used to sit on the name button, which unmounts on navigation — focus
  fell to `<body>` and the keys were dead after most mouse actions. Keys from a row's buttons now
  reach the list too, except Enter/Space on a real control (it still activates that control, U09).
- **Double-click / double-tap opens** (folder: enter, file: editor). It used to copy the name
  (triple-click: the path), so opening a file needed the hover pencil or Enter. Copying moved to
  the menu and `Mod+C` / `Mod+Shift+C`.
- **Single-delete confirmation** is focused on **Cancel** (like the bulk confirmation), shows the full
  path, `Esc` cancels and the focus returns to the list (it was not focused at all). Enter in the
  list never confirms it: clicking another row, moving or navigating closes it, so a stray Enter to
  open a row cannot delete (recursively) the folder chosen before. Held-down keys (auto-repeat) do
  not activate Delete, the confirmation buttons or a menu item.
- **Actions stay bound to the folder they were chosen in**: the row menu, the delete confirmation
  and an inline rename remember their folder; the menu closes when the folder changes, and an action
  whose folder is no longer listed (the panel followed the terminal's `cd`, or "open here" moved it)
  is refused with a message instead of hitting the same name in the new folder.
- **The filter is cleared on a directory change** — a filter typed in one folder silently hid most
  of the next one.
- The sidebar host menu / palette → **Files** opens the host page's Files tab — so it now **leaves
  the current session or split view** for the host page (the split stays in the tab bar). The tab
  keeps its gate: with the agent offline or without `files.read` on that host, the page stays on
  Overview with a clear message instead of opening a panel that fails.

### Fixed
- **Status → System**: the "how to update" command sat inside the `<dl>` as a `<div>` without
  `<dt>`/`<dd>` (axe `definition-list`, serious). It only rendered when a newer release existed, so
  the a11y gate went red as soon as one was published; it now sits below the list.

### Removed
- **`FileBrowser`**, the older modal file manager behind the host menu → Files, and its strings.
  Why: a second file UI without multi-select, copy to host, resumable transfers, the denied-write
  help or keyboard support — two places to fix every file bug. The host page's Files tab is the
  same panel as in a session.

## [3.6.14] — 2026-10-16 · agent (58)

### Fixed
- **A screenshot pasted for a CLI such as Claude Code gets its path into the prompt again — with
  one explicit click.** Why: the path is typed by itself only where it is known to be safe (a
  shell prompt), so letters never become commands in mc, vim or less. Under tmux the browser cannot
  see that from the bracketed-paste mode: tmux sends `ESC[?2004h` to its client once, at attach,
  and never forwards the pane's own switches (verified on tmux 3.4), so a reloaded or reattached
  page never sees it; and since 3.6.13 the gateway also tells the browser after a reattach that a
  command is running. The path was then silently not typed — while the toast still said it had
  been added to the prompt. Now the toast says it was not typed and why (no prompt visible,
  characters that cannot be typed, terminal closed, or read-only / muted / disconnected / waiting
  for a guardrail decision), the Transfers widget opens, and the row offers **Type into terminal**
  next to **Copy path**, with the line "WebTerm can't tell whether a shell prompt is waiting — type
  the path only if the program expects text (e.g. a CLI prompt)". The click types the quoted path
  and a space (no Enter) through the same gates as a keystroke — as a bracketed paste under tmux
  (tmux strips the markers when the program did not ask for them), as plain text elsewhere, where
  the mode is exact. It is not offered in a view-only session, and the row then expires like any
  finished upload. Nothing is typed into an unknown program automatically, and the move-as-root
  `sudo` command stays copy-only.
- **Under tmux, the sticky bracketed-paste mode no longer opens two gates.** Why (same tmux
  finding, independent review): a page that had seen tmux attach had the mode "on" for good, so (1)
  a pasted or dropped file's path — and the move-as-root `sudo` command — was typed automatically
  into whatever ran in the pane, mc, vim, less or htop included; and (2) the command guardrail
  treated a `Tab` inside a paste as literal text even when the pane's shell does not do bracketed
  paste (bash ≤ 5.0, busybox sh, zsh without `zle_bracketed_paste`, an old ssh host), where it is
  completion — `rm -rf /tm⇥…` was judged as typed while the shell completed it. The mode is now
  trusted only on an allowlist (agent with the `pty` backend, telnet); elsewhere (agent tmux backend,
  SSH sessions, unknown backend) only shell integration (OSC 133) authorises
  automatic typing, and a `Tab` inside a paste asks "Can't check this input" (fail closed). A path
  is also no longer typed while the guardrail is holding input (echo wait or its dialog).
  Frontend only.

## [3.6.13] — 2026-10-15 · agent (58)

Closes the four residuals the independent reviews left on the 3.6.12 broadcast guardrail. Gateway +
frontend only — no agent change (agent stays 58).

### Fixed
- **The gateway now tells the browser what shell integration it saw live.** Why: after a reattach
  or reconnect the browser only sees the replayed transcript tail, which can hold no OSC 133 mark at
  all (a long output pushed them out — the pane then looked like it had no integration and its line
  was passed unchecked) and can miss the last ~2.5 s not yet written to disk (so the last replayed
  mark proves nothing — every pane asked "Can't check" after every reattach, and ssh / `sudo -i` /
  REPL panes on every broadcast Enter). The session hub now scans the live output stream for
  OSC 133 marks (xterm.js rules, marks split across chunks, bounded buffer, nothing taken from the
  browser) and — exactly at the point where live output starts flowing to a client, after its
  replay — sends a `osc133` message: `integrated`, the kind of the last **live** mark and `synced`
  (the replay ends exactly there, contains that mark, and nothing `read_tail` strips follows it).
  It is never sent before the step-up / lock decision. The browser trusts it narrowly: last `C` → a
  program started from a prompt is running (Enter goes to it, as when that `C` is seen live); last
  `B` + `synced` + its own last replayed mark also `B` → the typed line is read from that `B`, as a
  live prompt would; anything else stays unknown until the next live prompt. Fail closed wherever
  the hub's byte parser and xterm could disagree: invalid UTF-8 that xterm drops, identifiers or
  kinds cut by the 64-byte window, oversized or aborted 133 sequences, a `C` without the prompt →
  `E;<cmd>` before it, marks emitted on the alternate screen of a non-tmux stream (SSH counts as
  non-tmux: finding out would need a second exec on the remote) — all report "unknown". The scanner jumps between
  sequences with C-level searches (≥ 100 MB/s on plain, SGR-dense, `°`-dense and OSC-title-heavy
  output) and has a per-chunk event budget: crafted floods of escape sequences make the state
  "unknown" instead of stalling the shared gateway loop (≤ 0.22 ms per 16 KiB on every flood tried).
- **`Tab` in a chunk that submits a line makes the line unknown.** Why: outside a bracketed paste
  `Tab` is readline completion — `rm -rf /tm⇥⏎` ran `rm -rf /tmp/` but was checked as
  `rm -rf /tm `. It is literal only between `ESC[200~` / `ESC[201~`, and only when every target
  shell asked for bracketed paste (otherwise the markers can come from the pasted text itself).
  Snippets, palette inserts and other inserted texts that end in Enter get the same check (they are
  sent without bracketed paste, so a `Tab` in them is completion).
- **Enter in a single pane waits for the echo too.** Why: without broadcast the guardrail read the
  line immediately, so `Ctrl+P` / `↑` followed by a fast Enter submitted a recalled line it had not
  seen. With guardrail rules active, Enter (and a chunk or inserted text ending in Enter) waits up
  to 150 ms for the echo; if only plain text is still un-echoed (a slow link), the line plus that
  text is checked; if editing keys are still un-echoed, it asks "Can't check this line yet". Its
  Run judges the line again at click time, so a rule matching the line that has meanwhile appeared
  still blocks / asks. After the wait nothing is sent to other panes, even if broadcast was turned
  on meanwhile.
- **The echo test is tighter, and per key.** Why: any output after a keystroke counted as its echo,
  so a clock in the prompt or a tmux status repaint "confirmed" keys whose echo had not arrived —
  and the echo of an earlier key confirmed the latest one (`↑↑⏎` faster than the round trip judged
  the first recalled line while the second ran). Each send is now confirmed on its own: output
  counts only if it changed the typed line or the cursor; a run of plain text is confirmed when the
  line shows it, and a non-text key (`↑`, `Ctrl+P`, `Tab`) at most one per burst of output, once the
  stream has been quiet briefly (nothing left unparsed) with the line unchanged (a redisplay split
  across two chunks no longer confirms two keys); plain text typed right after it is confirmed with
  it. Keys with no visible effect (`Tab`
  with no completion = a bell) settle after max(1 s, 4 × RTT), capped at 5 s; broadcast targets
  additionally need *some* output after the keys, so a stalled host never counts as echoed — never
  looser than 3.6.12. A burst of more than 64 keys without echo is released once the host has
  caught up (not only at a reconnect). Typeahead sent while a command runs is confirmed only when
  the next prompt shows it — until then the check judges the line with it appended. Reports the
  terminal sends by itself (mouse, focus in/out, cursor-position, device-attribute and colour
  replies — exact shapes only, never with a line break, never from a paste) don't count as keys:
  they no longer make a pane "un-echoed" (with tmux mouse and focus events on, clicking a pane and
  pressing Enter used to ask "Can't check"), and they never skip the guardrail.
- **"Copy output" stops at the command's end.** Why: output was handed to the command tracker as it
  ARRIVED, with the tracker's state at that moment, while xterm parses asynchronously — a command's
  `C` and its output arriving before `C` was parsed were never captured, and the fallback (reading
  screen rows) ran to the cursor, copying later prompts and commands into the clipboard. Output is
  now split after each OSC 133 mark and handed over in parse order (the rest of the chunk holding
  `D` still goes to the finished command, as before); the screen fallback never runs to the cursor
  when later commands exist; a line ending in CRLF is no longer dropped from the copied text.
- **A long command line that wraps is read without a stray space at the wrap.** Why: soft-wrapped
  rows were joined with a space, so `rm -rf /tm` + `p` on the next row read as `rm -rf /tm p`.
- **The typed line is read from the right row in long sessions.** Why: the prompt position was an
  absolute buffer row; once the scrollback is full, every scroll trims the top row and shifts all
  rows by one, so at the bottom of the screen the guardrail read the line from the wrong row and saw
  only a fragment. It is now an xterm marker that follows the trimming. The line counts as unknown
  ("Can't check") when the prompt row left the buffer, or moved in a way markers don't follow —
  zsh `Ctrl+L`, a tmux scroll region not starting at row 1, a repaint: the row is below the cursor,
  not contiguous with it, or no longer holds exactly the prompt prefix it had at the first key (a
  right prompt such as zsh RPROMPT / p10k / starship is not part of it). Continuation lines (a
  `for` loop, a heredoc, a trailing `\`) are judged from the first prompt down, without a false
  "Can't check".
- **The guardrail also checks the text after the cursor.** Why: the line was read only up to the
  cursor, so `↑` (`rm -rf /srv/data`) then `Home` + `sudo ` was judged as `sudo `. The line is now
  also read to its end, and the guard always judges the conservative reading — from the shell's own
  prompt mark to the end of the line, uncut, including the rows below the cursor of a multi-line
  buffer (zsh `↑` into a recalled two-line command, Ctrl+V Ctrl+J) — a match only there asks for
  confirmation (it may be a completion list), it never blocks or clears the line; other readings (a right prompt cut off, a line start
  re-anchored under tmux) are only extra variants, and the strictest verdict wins.
- **A session id that already belongs to another host no longer breaks that agent's reconcile.**
  Why: when the same machine is enrolled twice (a second host record, the tmux server survives),
  the new agent reports the old host's sessions. Adopting them hit the `sessions` primary key, and
  the IntegrityError aborted the whole reconcile cycle on every heartbeat — the rest of the
  adoptions and the agent update check on `hello` never ran. Such a session is now skipped and
  stays with its own host (a session never moves between hosts) and does not use up a place under
  the adoption cap, so it cannot crowd out the new host's own sessions or log a false
  `adoption_refused`; the rest of the cycle goes on. Found while root-causing the E2E-sessions flake, whose retry re-enrolls the same container.
- **E2E sessions flake (transfers checks) root-caused — test harness, not product.** Why: the
  "upload onto a read-only FS" check waited for the path *field* to read `/sys`, which happens on
  typing, not for the listing to arrive; the upload went to the previously listed `/tmp` and
  succeeded silently (measured: `/tmp` stays listed ~90 ms after Enter, so the check passed only
  when the file picker happened to be slower). The single retry could then never pass: it reuses
  the container, so `wt_pause.bin` already existed (overwrite prompt, the pause upload never started),
  the forward slug became `e2e-fwd-2`, and the SSH-key seed went to the first `ci-local` host — the
  previous attempt's, offline. That is the "pause / URL / sshkeys" failures seen on the 3.6.11 tag
  CI and locally (a leftover split view did the same to the split checks). The file list now
  carries `data-path` (the listed folder, the upload target) and the test waits for it; per-run
  names and the host id make the retry honest; the test no longer leaves the transfers widget
  expanded (a persisted preference: the growing card covered the file panel's folder row and
  selection bar, failing "folder download" / "Copy to host"); a `page.reload` aborted by an
  in-page navigation is repeated once and logged instead of killing the run; a failed check
  prints what it saw. `scripts/ci-local.sh`: a second container gate (another worktree) used to
  delete the first one's `wtci-*` containers mid-run. Container gates now take a lock in the
  clone's shared git dir (every worktree of the clone sees it; owned by the repo's owner, not a
  `/tmp` file any local user could pre-create or hold), refuse when any `wtci-*` container already
  exists on the docker daemon (names are daemon-global: other clones, other users;
  `WTCI_CLEAN_STALE=1` removes leftovers), refuse when the lock cannot be taken, and set the
  cleanup trap only after every refusal.
- **Buttons whose visible text was missing from their accessible name (WCAG 2.5.3, label in
  name).** Why: axe-core 4.14.0, published the day of the 3.6.13 tag, enabled
  `label-content-name-mismatch` and the blocking accessibility step installed axe unpinned, so the
  tag CI went red while the local gate (still on 4.13) passed. Someone using voice control says what
  they see — "click A minus", "tap Esc" — and these names did not contain it: the terminal toolbar
  `A−` / `A+` (now "A− Smaller font" / "A+ Larger font"; the tooltip is unchanged), the sidebar
  `Ctrl+K` badge ("Open the command palette, Ctrl+K"), the tab-list count (`All open tabs: 3` — axe
  ignores text in parentheses, so `(3)` did not count), the tab-order toggle ("Tab order: manual"
  instead of "Toggle tab order"), the mobile keybar `Esc` / `PgUp` / `PgDn` ("Esc (Escape)",
  "PgUp (Page up)", …), and the session cards on a host page: the button wrapped the terminal
  snapshot too, so arbitrary terminal output counted as its visible text; it now holds only the
  session title and covers the card with a pseudo-element (same click target, focus ring on the card). `@axe-core/playwright` is now pinned to exactly 4.14.0 in
  `frontend/package.json` and in the CI install, so a new axe release is adopted deliberately in
  both places instead of turning a release red unannounced.

## [3.6.12] — 2026-10-15 · agent (58)

Split views, improved: more layouts, every divider draggable, panes you can move and maximize — and
none of it reconnects a terminal. No agent change (agent stays 58).

### Added
- **Layouts for three panes and draggable dividers everywhere.** Why: three sessions used to land
  in a 2 × 2 grid with an empty cell, and only the 2-pane split could be resized. Three panes now
  come as three equal columns, one big pane left + two stacked right (the default), or one big on
  top + two below, picked from a layout button next to the active chip; two columns and the 2 × 2
  grid stay. Every divider drags (mouse, touch with pointer capture, or keyboard: arrows,
  Home/End, `aria-valuetext` "40% / 60%"), and the layout and sizes are saved per split view
  (`layout` + `sizes` columns; the server checks the layout fits the pane count, the number of
  sizes, that each group adds up to 1, and clamps each to 10–90 %; `ratio` stays for older clients).
- **Move, swap and maximize panes.** Why: changing which session sat where meant rebuilding the
  split in the wizard. Drag a pane's title bar onto another pane to swap them, drag a tab onto a
  pane to show that session there (if it is already a pane, the two swap — never the same session
  twice), use the pane's Move to… menu or `Alt+M`; double-click a title or press `Alt+X` to
  maximize a pane for a moment. Inside a split `Alt+←/→` go between panes. Chips reorder by drag or
  `Alt+Shift+←/→`, and the order is saved.
- **Split views on phones**: one pane at a time with a pane switcher above it.

### Fixed
- **Entering a split view now selects and focuses a pane.** Why: switching from a normal tab to a
  split chip left the tab bar highlighting the tab you came from, and the keyboard and the action
  target (search, font, Ctrl+W) only moved into the split after a click in a terminal. Entering —
  from the chip, Alt+D, the wizard or a reload — selects the pane you last used in that split (else
  the first) and focuses its terminal; tabbing into a pane selects it too.
- **No more reconnects when the layout changes.** Why: the split had its own renderer, so entering
  or leaving a split remounted every terminal (new WebSockets, replay curtains), and the two panes
  of a 2-pane split weren't keyed by session, so a swap reconnected both. All terminals now live in
  one list keyed by session; a split only gives its panes a grid area.
- **A failed load no longer kicks you out of a split**, and a split with fewer than 2 sessions you
  can see now leaves with a message instead of an empty screen. Why: a failed `GET /api/split-views`
  was treated as "no split views", and a split whose sessions were hidden (2FA host locked) showed
  nothing at all.
- **Broadcast respects the command guardrail on every pane.** Why: with broadcast on, only the pane
  you typed in was checked; a block or a cancelled confirmation cleared the line only there,
  leaving the dangerous command typed in the other panes, and a confirmed run executed in just one
  of them. The guardrail now checks the typed command of every target
  pane, and block / cancel / run apply to all of them. The focused pane keeps a thicker ring while
  broadcasting.
- **The wizard keeps the panes you didn't touch.** Why: editing a split dropped any pane whose tab
  was closed and reordered the rest by tab order. It now lists the existing panes first, and the
  order you tick is the order of the panes.
- **Resize storms and clipped panes.** Why: dragging a divider re-rendered the app and resized
  every terminal on every frame, and unfocused panes sent their size as passive, so another client
  could keep them clipped. Dragging now only moves CSS variables, the terminals' resize observer is
  debounced, and every visible pane claims its size when a split mounts, changes layout or a divider
  is released. Unfocused but visible panes also rebuild their renderer when the browser tab comes
  back (they could stay blank).
- **Alt+D reuses an identical split view** instead of creating a duplicate, and new split views get
  the first unused "Split N" name.
- Restoring a split on reload no longer connects a terminal twice; pane clicks no longer fill the
  Back history; panes are announced to screen readers as "Pane 2 of 3 — …".

### Security
- **Split views hide panes you can't see right now, without deleting them.** Why: `GET
  /api/split-views` returned the session ids of every pane regardless of the caller's current
  access, and wrote to the database on every poll. It now returns only panes the caller can see —
  the role gives `session.watch` or `session.open` on the host, and on a `require_2fa` host the
  step-up window is open (read passively, like `/api/sessions`) — with a `hidden` count; the layout
  comes back whole after an unlock. While a pane is hidden, changing the panes, layout or sizes is
  refused (`409 splitview.hiddenPanes`) so a partial view can't drop it. GET no longer writes and
  queries only the referenced sessions; dead panes are pruned in the session reaper and right
  after a session or host delete. A pane now needs `session.watch` or `session.open`
  (`recording.view` alone no longer suffices), there is a cap of 50 split views per account
  (`splitview.tooMany`), and `position` is clamped.
- **Independent review of split views: broadcast can't run an unseen command, and four races and
  leaks closed.** Why: on phones the hidden panes of a split paused their stream but still received
  broadcast keys, so the guardrail read a stale line there and a dangerous recalled command (`↑`)
  could run unseen; even on desktop a pane's line lags its keys by the round trip. With broadcast on
  every pane now streams, and Enter waits up to 150 ms for each pane's echo — a pane that is paused
  or still hasn't echoed asks "Can't check every pane — run in all panes anyway?". The same check
  covers a bare Enter from a mobile keyboard (IME) or the keybar, "Paste & run" from the paste
  history (whose Enter reached only one pane), and snippets / palette inserts, which are now typed
  into every pane and refused if a line would match a rule. A pasted `cmd\r` (CR only) hits the
  multi-line paste guard like `\n`, and typing in a watch-only pane no longer broadcasts to the
  others. Server: the 50-per-account cap is atomic (concurrent POSTs created 60 of 50), the dead-pane
  prune no longer overwrites a PATCH that lands mid-prune (compare-and-swap on the panes), and a
  PATCH racing a delete answers 404 instead of 500. Drag and drop onto a pane accepts only drags
  started in this page (another site could drop its own session id). On macOS `Alt+M` / `Alt+X` no
  longer swallow `µ` / `≈` typed with Option; they act only when the key gives the plain letter.
  Re-review: after any history replay (attach, reconnect, a phone pane resumed when broadcast turns
  on) a pane's typed line is unknown until its shell prints a live prompt — the old check read that
  as "no shell integration" and let a command recalled before the reconnect run unchecked; a pane
  whose shell has integration now asks "Can't check every pane" in that state. The origin pane is
  re-read after the echo wait like the others, "Run in all panes" judges every pane again at click
  time (a line that now matches a rule gets the rule's dialog), an IME commit such as `ls⏎` or a
  multi-line paste is checked line by line in every pane, "Paste & run" no longer starts a second
  wait on top of a running one, keys typed during a wait that ends in a dialog are reported instead
  of dropped silently, the wait timer is cleared when a pane closes, and a pane drag left open by a
  vanished source expires. Final review: a "confirm" rule on your own line no longer hides the other
  panes — with `sudo reboot` recalled here and `rm -rf …` (block) or an unseen line in another pane,
  "Run" used to send Enter everywhere. Every pane is now judged first: a block anywhere wins, an
  unreadable pane turns the dialog into "Can't check every pane" (showing the rule hits), and the
  dialog lists every line that matches a rule with the panes it would run in. "Run" on any broadcast
  dialog judges the panes again and runs only if nothing changed; otherwise you get the block or a
  fresh dialog. To keep the guardrail from nagging: a shell counts as integrated only once it
  printed a prompt-end mark, and a pane whose replayed history ends inside a running command (ssh,
  `sudo -i`, a REPL) is treated as running it, while an idle prompt after a replay still asks.
  `Alt+Enter` is checked as Enter on the typed line, not "line + ESC". Verification: a replayed
  history that ends inside a command no longer counts as "running" (the tail can miss the command's
  end, so the pane may really sit at a prompt; ssh / `sudo -i` panes ask after a reattach until
  3.6.13), a dialog opened without broadcast runs only in its own pane, panes are keyed by session
  id (two untitled panes on one host no longer merge), `rm<Tab>-rf` matches `rm\s+-rf`, a pasted
  chunk with editing keys (`Ctrl+U`, Backspace …) asks "Can't check this input", and "Run" escalates
  when another pane became unreadable meanwhile.

## [3.6.11] — 2026-10-14 · agent (58)

SCIM provisioning: the identity provider pushes account creation, deactivation, deletion and group
membership to WebTerm at once; plus a KDE Plasma (Breeze) theme style. No agent change (agent stays 58).

### Added
- **SCIM 2.0 provisioning (`/scim/v2`).** Why: with SSO alone WebTerm learned about a person only
  at their next sign-in — someone deactivated in Authentik kept their WebTerm sessions, open
  terminals and automation tokens until they expired, and a group change waited for the next SSO
  sign-in. The IdP now pushes users and groups (the RFC 7643/7644 subset Authentik's SCIM provider
  uses: Users and Groups with GET/POST/PUT/PATCH/DELETE, `filter=<attr> eq "<value>"`, pagination,
  ServiceProviderConfig, ResourceTypes, Schemas, SCIM errors). A new user becomes an SSO-only
  account (no password), linked to its OIDC identity at the first sign-in by `externalId = sub`
  (Authentik's default), otherwise by the usual verified-email adoption; an existing SSO-only
  account with the same identity is adopted, not duplicated. Group membership re-runs the SSO
  group → role mapping **immediately**, with the sign-in rules. Set it up in Settings → Users &
  roles → SSO groups → **SCIM provisioning** (Owner: create the token, shown once) and in Authentik
  — `provision.sh` with `WEBTERM_SCIM_TOKEN_FILE` creates the SCIM provider, filtered to the WebTerm
  groups and their members, as a backchannel of the WebTerm application. docs/SSO.md has the
  step-by-step setup, what syncs and what never does, and troubleshooting.
- **Disabled accounts.** Why: deprovisioning must cut access without destroying the audit trail.
  SCIM `active: false` or DELETE disables the account: its web sessions are deleted, open terminals
  and forwards close at once, its automation tokens, live shares and replay links are revoked, and
  it has no permission left, while its bindings, history and passkeys stay. It cannot sign in by
  password, passkey or SSO (`auth.accountDisabled`, `sso_error=disabled`). Accounts shows
  **Disabled** and **SCIM** badges; an Owner can **Re-enable** (password + second factor), the IdP
  can reactivate a SCIM account, and `python3 -m app.admin enable <email>` is the break-glass path.
  Everything is audited (`via = scim`) and alerted to the `security.view` holders.
- **Theme style: KDE Plasma (Breeze), light and dark.** Why: 3.6.4 brought macOS, Windows 11 and
  GNOME styles, and KDE users asked for theirs — the design system already named it as the next
  family. Settings → Appearance has a fifth style card: the Breeze palette (window #eff0f1, view
  #fcfcfc, text #232629; Breeze Dark window #202326), an opaque sidebar with a thin panel frame,
  compact 3/4/6px corners and the Breeze highlight #3daee9 as the accent scale. On the light
  variant links and the focus ring use the darker Breeze blue (#2980b9), because #3daee9 on the
  light window colour is 2.2:1 — below the 3:1 a focus ring needs. Font: `Noto Sans` (Plasma's
  default) then the system stack; nothing is downloaded. The terminal follows with a new
  "Breeze (Konsole style)" scheme unless you chose one. Contrast is checked statically for both
  variants (vitest) and by axe in the a11y gate (login, dashboard, session, Appearance, file
  browser, Add host on each); the mobile audit runs a Galaxy S9+ on KDE light. Settings search
  and the command palette find it ("kde", "plasma", "breeze").

### Security
- The SCIM token is a credential of its own: not an automation token, not a session (cookies are
  ignored on `/scim/v2`), created, rotated and revoked by an **Owner** only with re-authentication,
  stored as a SHA-256 hash, compared in constant time, rate-limited per IP (10 failures → 15 min
  lockout), capped at 1200 requests a minute and 1 MiB bodies, and pausable. The router guard
  accepts the SCIM principal only under `/scim/v2/`, so it can never reach another route.
- Strict in what it grants: SCIM never touches an account with a **local password** (break-glass
  accounts are invisible to it; a create with the same identity answers 409), never disables or
  deletes the **last permanent Owner** (403, critical alert; a disabled Owner no longer counts as
  an Owner), and a push never **adds** Owner or a role with Owner-only permissions (added only at an
  interactive SSO sign-in; removals apply at once). The 3.6.2 rule stays: a local password means
  no roles from groups.
- **Fixes from an independent security review before release:**
  - *The SCIM token could re-point an account's identity.* Why: changing the `externalId` or the
    email of a SCIM account that had not signed in yet would let the token holder's own IdP login
    adopt it at the next sign-in — with any role an Owner had given it by hand. `externalId` is
    now write-once, SCIM cannot change the email of a not-yet-linked account that holds manual
    roles, and the `externalId == sub` link also needs the same email.
  - *A local password let a SCIM account escape offboarding.* Why: SCIM never touches accounts
    with a local password, so setting one in Settings detached the account from the IdP. It is now
    refused (`account.scimManaged`); `app.admin passwd` detaches explicitly, audited. A disabled
    Owner no longer counts as a break-glass Owner in `app.admin sso-only` or the boot check.
  - *A refused deactivation of the last Owner still wrote the rest of the request.* Why: the
    Owner check ran after the other changes. It now runs first; nothing is written.
  - Smaller: `startIndex` is bounded (no 500 on a huge value), a create racing an SSO sign-in
    answers 409 instead of 500, the grantable-role check runs under the bindings lock, and
    provision's user filter evaluates the synced `user` object.
- **Independent review of SCIM: the token can no longer take over, disable or re-enable an Owner,
  and nothing it sends is silently ignored.**
  - *SCIM could adopt any SSO-only account, Owners included.* Why: a create whose `externalId`
    equalled an account's OIDC `sub` adopted it without checking the email, rewrote the email,
    and a following `active:false` disabled it. Adopting an existing account now needs its own
    email, is refused (409) for an account holding an Owner-level role given in WebTerm (Owner or
    a role with an Owner-only permission, not from an SSO group), and raises a critical alert
    every time. SCIM changes the email only of accounts it created, and never disables, deletes
    or re-enables an account with an Owner-level role given in WebTerm (403, critical alert) —
    only an Owner takes an Owner out.
  - *SCIM `active:true` restored an Owner without the Owner gate.* Why: the UI's re-enable is
    Owner-only because a re-enable gives back every role. SCIM now re-enables only accounts it
    disabled itself, and never one with an Owner-level role given in WebTerm.
  - *Unknown PATCH paths answered 200 and did nothing.* Why: `urn:…:core:2.0:User:active=false`
    left the account active while the IdP believed it disabled. Fully qualified names now apply;
    any path WebTerm does not recognise is a 400 `invalidPath` (standard attributes it does not
    keep, such as `name.*` or the enterprise extension, are still accepted and ignored).
  - *An Admin could edit or delete an Owner the IdP had disabled.* Why: a disabled account's
    roles read as empty, so it no longer looked like an Owner. Who-may-change-it checks now read
    its roles even while disabled; "the last Owner" still counts active Owners only.
  - *provision's user filter never pushed the deactivation of someone removed from the WebTerm
    groups.* It now always passes a user already pushed (or, on Authentik versions without that
    context, any inactive user). docs/SSO.md: with an older filter, deactivate first.
  - Smaller: a SCIM attempt on a local-password account raises a critical alert; setting a local
    password while SCIM adopts the account is re-checked in the write (409 `account.scimManaged`);
    lockout audit rows are capped at 20 an hour in total with actor `unauthenticated`; group
    enrollment tokens are revoked when their creator is disabled or deleted; automation tokens
    from before creator ids were resolved by email at every use — that resolution is frozen once
    at boot, and a token without a creator id no longer works.
- **Re-review of the SCIM fixes: a deactivation always goes through, and a sync no longer floods
  the alerts.**
  - *An adopted account whose email was renamed in the IdP could never be deactivated by SCIM.*
    Why: Authentik sends the whole user, so `{new email, active:false}` hit the "email cannot
    change" refusal first and nothing applied — the person stayed enabled until a DELETE. A
    refused email / `externalId` change no longer blocks `active:false` (PUT, PATCH or a
    re-provisioning POST): the account is disabled, the identity change is ignored, audited and
    alerted. Without a deactivation the refusal stays a 409.
  - *Disabling an account in WebTerm could be undone by the IdP.* Why: a SCIM `active:false` or
    DELETE rewrote `disabled_by` to SCIM's own, after which SCIM could re-enable it. The reason now
    moves only between SCIM's own (`scim` → `scim-delete`).
  - *A refusal on an Owner-level account raised a critical alert at every sync.* Now once an hour
    per account and action.
  - *A group enrollment token from before creator ids was revoked by its creator's email* — so
    offboarding whoever holds that email now revoked someone else's token. Their creator is
    resolved once at boot; afterwards only the creator's id revokes them. Tokens whose creator is
    gone keep working until they expire or an Owner revokes them; the boot log lists them.
  - *A user inactive in the IdP was created as a (disabled) account*, with a "new account" alert
    at each one — possible when provision's filter falls back to passing inactive users. Nothing
    is created now (400, audited at most once an hour); the account appears once the IdP
    activates the user.
- **Second re-review of SCIM: a refusal no longer stops Authentik's sync, and a deactivation goes
  through on the first push too.**
  - *One refused user could stop the sync of up to 100 others.* Why: WebTerm answered permanent
    refusals (a break-glass or Owner-level account, an email that does not match, an `externalId`
    that cannot change) with 409. Authentik reads 409 as "already exists", searches for the user,
    finds nothing (WebTerm does not list accounts it will not manage) and aborts the rest of that
    sync page; on PUT/PATCH a 409 aborts it too. These are now 400 (`invalidValue` /
    `mutability`) or 403 (an account the IdP may not touch), which Authentik shows as a warning on
    that one user before moving on. 409 is kept only where Authentik's search resolves it.
    docs/SSO.md: how to keep break-glass and Owner accounts out of the provider's scope.
  - *A person deactivated in the IdP stayed enabled when their email had also been renamed there
    and SCIM had never linked their account.* Why: the first push matched the account by its SSO
    identity, saw another email and refused it all. With `active:false` the account is now
    disabled (in place, not handed to SCIM — see the final re-review below) and a warning goes
    out; the Owner, break-glass and last-Owner checks still run first.
  - *A refused identity change wrote an audit row at every full sync.* Now once an hour per
    account, like its alert.
  - *Deleting or disabling an account revoked automation tokens by email too* — including another
    account's tokens whose creator text still showed that address. Now by creator id only.
  - *Group enrollment tokens whose creator account is gone were only in the boot log.* The
    enrollment token list marks them "creator gone", and System health warns about them (with a
    link to the list). They are not revoked automatically.
  - A person re-created in the IdP (new `externalId`) stays disabled in WebTerm until an Owner
    deletes the old account — on purpose (fail closed); the error now says so, and docs/SSO.md
    explains it.
- **Final re-review of SCIM: no page-aborting 409 is left, and the SCIM token cannot take over an
  account it only knows the SSO identity of.**
  - *Two IdP users sharing an email (or a renamed userName whose link Authentik lost) still got a
    409 "already provisioned"*, and Authentik 2026.8.2 cannot read the result of the search it runs
    after a user 409 at all, so any such 409 aborted the rest of the sync page. A user create is
    now never a 409: "already provisioned" and "already linked to another identity-provider user"
    are 400s, per-user warnings, and Authentik's discovery (on by default) re-links its own
    accounts. The rare create race with an SSO sign-in is a 503 + `Retry-After` (Authentik retries
    at its next sync). A group name that already exists is still a 409; Authentik resolves that one.
  - *Whoever held the SCIM token and knew only a person's SSO `sub` could take over their
    account.* A create with that `sub`, another email and `active:false` adopted the account,
    answered with its real email, and a second request with that email and `active:true`
    re-enabled it under SCIM. Now such an account is disabled where it is — never linked to SCIM —
    and the answer is a 400 that names no email. Only an Owner can re-enable it (Settings → Users
    & roles shows why it was disabled); the IdP cannot, whatever it sends later. Audited, and a
    critical alert once an hour.
  - *Each refused SCIM request wrote an audit row at every sync.* Now once an hour per user, email
    and reason.
  - provision's SCIM user filter starts with the `wt-scim-exclude` group, so re-running provision
    keeps it. docs/SSO.md: put only accounts SCIM must never manage there — an already linked user
    in it no longer has their deactivation pushed.
  - System health's "enrollment tokens without a creator" shows how many, no longer their names.
- The SCIM token is powerful — documented: its holder can create an account bound to their own IdP
  identity and put it in any pushed group, reaching every mapped role except Owner. Keep it in the
  IdP only and rotate it like an Admin password.
- Gaps, documented in docs/SSO.md: no Bulk, ETag or sort; only `eq` filters; SCIM membership is
  direct (nested groups are not expanded, so map the groups people are directly in); SCIM needs
  OIDC configured.

## [3.6.10] — 2026-10-14 · agent (58)

Roles, part 2: last sign-in per account, "Explain access", time-bound roles, crown-jewel hosts, automation tokens with a role and a scope. No agent change (agent stays 58).

### Added
- **Last sign-in on every account.** Why: with several people on one instance, an Owner had no way
  to see which accounts are actually used — the first question of any access review. Settings →
  Users & roles → Accounts now shows when each account last signed in and how (password,
  password + 2FA, passkey, SSO), "never", or "not recorded" for accounts older than this release
  (the gateway did not record it before; it now stamps every successful sign-in). Only accounts
  with `users.manage` see it.
- **Explain access.** Why: "why can Ana open files on web01?" (and "why can't I?") had no answer
  short of reading every binding by hand, and SSO mappings made it worse. `GET
  /api/authz/explain?user=&host=` lists the bindings that apply to that host — direct or from
  an SSO group (with the group), role, scope, expiry — what each one allows, the effective set, and
  notes (an expired binding that is ignored, a crown-jewel host, 2FA, capped tokens). The account
  drawer has an **Explain access** panel; every account can ask about itself under **Your
  access**. Asking about someone else needs `users.manage`; the host must be one you can see
  (otherwise 404, the same answer as a host that does not exist), so a scoped admin learns
  nothing about hosts outside their scope.
- **Time-bound roles.** Why: "Operator on prod for the afternoon" used to mean remembering to take
  it away. A new binding can be permanent or last 4 hours, 1 day, 7 days or until a date (at most
  366 days); chips say "expires in …" and offer **Make permanent**
  (`POST /api/users/{uid}/bindings/{bid}/expiry`; making it last longer follows the granting
  rules, ending it sooner the removal rules). Access ends at the second it expires — enforced
  when permissions are read, and open terminals and forwards are re-checked at that moment — and
  within a minute the janitor deletes the row, revokes live shares and replay links the person
  can no longer create, writes "role binding expired" to the audit log and tells the person. What
  you grant cannot outlast your own time-bound right to grant it (see Security). **The last permanent Owner can
  never be made time-bound, removed or deleted** (a time-bound Owner no longer counts as "another
  Owner"), and `python3 -m app.admin promote` turns a time-bound Owner binding into a permanent
  one. SSO-derived bindings stay permanent (they follow the group).
- **Crown-jewel hosts.** Why: the host that runs WebTerm (or holds its backups) is the instance —
  a shell there reads the database and the vault key — yet nothing stopped an Admin from handing
  an Operator role over the folder it sits in. An Owner can now mark a host as a crown jewel (host
  menu; unmarking asks for the password and second factor; both audited and alerted). The mark
  answers with the non-Owner roles that already give a shell there, for review. From then on,
  granting a non-Owner role with any ⚑ permission over a scope that includes it — a binding, a new
  account's role, an SSO group mapping — or moving it into a folder/tag that already has such
  grants is refused (409 `authz.crownJewel` / `authz.crownJewelMove`, naming the hosts) until
  the person confirms in a blocking dialog; the confirmed grant is audited as such. A crown badge
  shows on the host in the sidebar and on dashboard cards for Owners and holders of
  `users.manage` (nobody else, and no token, is told which host is a crown jewel). The host
  picked as the gateway host for certificate renewals gets a "mark it?" hint (Owners only).
- **Automation tokens with a role and a scope.** Why: a token could only be "read" or "run" over
  everything its creator could reach. Creating a token now picks a role (built-in or custom;
  default Viewer — the least) and a scope (all / folder / tag / host); the list shows both. A
  token can do the intersection of its read/run scopes, its role, its scope and what its creator
  can do *now* — demote the creator and the token shrinks on the next request.

### Security
- Tokens can never hold administration or Owner-only permissions, whatever their role: an
  explicit deny-list (`authz.TOKEN_NEVER`: users, roles, settings, tokens, shares, snippets,
  history wipe, backups, signing, certificates, adding/exporting hosts, the audit log, and the host
  permissions that hand out access — deploy keys, live and replay shares, forwards, host
  admin/edit, other people's sessions, saved connections, serial consoles, Wake-on-LAN). The Owner
  role is refused for new tokens. Token routes are unchanged (status, hosts, sessions, run), tokens
  still never pass a 2FA step-up, and tokens created before this release behave exactly as before
  (one created with the Owner role is read as "no role cap", and the boot log lists such tokens).
- Not covered by the crown-jewel confirmation, documented in docs/ROLES.md: mappings from
  `WEBTERM_OIDC_ROLE_MAP` (the server's `.env` — the Owner's own decision on the host), roles
  edited to add a ⚑ permission while already bound over a crown jewel, and hosts newly enrolled
  into a folder (they are never crown jewels until marked).
- **Fixes from two independent reviews before release:**
  - *A time-bound role ended up to 30 s late.* Why: permissions are cached for 30 s, and open
    terminals re-checked only every 60 s. The cache entry now expires at the earliest end of the
    roles it holds, and a timer wakes open terminals and forwards right then.
  - *A grant could outlast the granter.* Why: a time-bound Admin could create a permanent Admin, or
    two time-bound Admins could make each other permanent. When your right to grant comes only
    from time-bound roles (time-bound Owners included), a permanent grant or a later end is
    refused (`403 authz.granterExpires`, naming the end): new roles, Make permanent, a new
    account's first role (the add-account form now has a duration), SSO mappings, and new
    permissions in a custom role that is in use.
  - *Extending a role skipped the crown-jewel confirmation.* Why: Make permanent (or any later end)
    is a grant; it now asks the same blocking question.
  - *Two check-then-write races.* Why: the expiry route and a crown-jewel host move decided on data
    read before re-auth / step-up. Both now re-read under the lock right before writing; a changed
    binding answers `409 authz.bindingChanged`, and the move audits the final exposure list.
  - *The crown-jewel mark was visible to every host viewer and to read tokens.* Why: it names the
    host that runs WebTerm. Only Owners and `users.manage` see it now, in the host list and in
    Explain access.
  - *`admin sso-only` counted a time-bound Owner as a break-glass account.* Why: when it ends, the
    instance would have no Owner with a local password. Only permanent Owners count.
  - *Tokens created with the Owner role before this release stopped working.* Why: they got an
    empty ceiling, contrary to "older tokens behave as before". They work as before now (see
    above).
  - *Tokens could share sessions, create replay links, use serial consoles and wake hosts.* Why:
    the first two hand access to outsiders; none of it is automation's business. Added to
    `authz.TOKEN_NEVER`. No existing token ever had these.
- **Re-review of those fixes (low).** Moving a crown-jewel host by someone who cannot see the mark
  answered with its name and the exposed bindings — the mark the host list hides from them; now a
  generic `403 host.moveNeedsOwner`. A custom role used only by automation tokens counted as
  unused, so a time-bound editor could widen those tokens' cap for good; token use now counts.
  Boot warns when no account holds a permanent Owner role (possible on instances upgraded from
  3.6.2–3.6.9, where a time-bound Owner counted), pointing to `admin promote`.

## [3.6.9] — 2026-10-13 · agent (58)

Uploads into root-owned folders explain why and offer a verified "upload and move as root"; agent errors shown; Python < 3.6 detected; a portable Python for old hosts; upgrade.sh runs the release's own script first. No agent change (agent stays 58).

### Added
- **Uploads into folders the agent cannot write say why — and offer a way in.** Why: an Owner in a
  root shell in `/srv/bin/lists` (`drwxr-xr-x root root`) uploaded there through Files and got
  only "The file operation failed on the host". Files acts as the agent's user (here `webterm`),
  not as the terminal's sudo — by design, but nothing said so. Now: "The agent runs as webterm and
  cannot write in /srv/bin/lists (mode 755)" (the owner is not shown: the agent does not report
  it), a lock on that folder, and three ways out: **Upload and move as root** (the file goes to the
  agent's inbox, then a `sudo sh -c '…' webterm-move …` command that installs it only if its
  SHA-256 matches the upload — see Security — is TYPED, never run, no newline, into your current
  terminal; built server-side from validated, shlex-quoted values that must round-trip, typed
  through the same input path as a keystroke so a read-only view types nothing; audited), a
  `setfacl` command to copy, or the agent's home. Drop
  and paste onto a root shell offer the same. Read-only file systems, a full disk and a missing
  folder are named too, and such definitive refusals are no longer retried 8 times (a minute)
  before the error shows.
- **Agent errors are shown, not hidden.** Why: on the owner's `mailer` (Ubuntu 16.04, Python
  3.5.2) the real cause was not permissions: `with os.scandir(…)` needs Python 3.6, the agent's
  generic handler answered `internal "'__exit__'"`, and the gateway turned that into the same
  generic sentence. An `internal` reply is now "Agent error: '__exit__' — see its log on the host";
  any other unknown file error shows the agent's strerror (sanitised, truncated).
- **Agents on Python < 3.6 are detected** (no agent change: the agent does not report its
  interpreter). Confirmed by that error's fingerprint, suspected from the OS in diagnostics
  (Ubuntu ≤ 16.04, Debian ≤ 9, CentOS/RHEL ≤ 6) and then settled by one `fs_list` probe. Shown as
  a **Python < 3.6** badge on the host card and a System health check (critical when confirmed).
- **Portable Python for old hosts.** Why: some hosts cannot be upgraded, and a second agent kept
  compatible with 3.5/3.4 would be a permanent tax. The install script now detects python3 and the
  machine (`uname -m`, glibc vs musl, glibc ≥ 2.17) and, when python3 is missing or < 3.6 (or with
  `--portable-python`), installs python-build-standalone CPython 3.12.15 into `~/.webterm/python/`
  as the agent's user and runs the agent with it; the system python3 is untouched. The builds
  (5 targets) are pinned by name and SHA-256 in `gateway/app/pyruntime.json`; the gateway serves
  them (`GET /agent/python/<target>.tar.gz`, the host's agent token required) so offline hosts
  work, downloading from the pinned URL once and caching only after the SHA-256 matches (bounded:
  one download per target, two overall, a deadline, a free-space check). The host checks the hash
  again and refuses archive entries with absolute paths, `..` or links leaving the tree. An
  unsupported CPU or a too-old glibc is refused with a clear message (`WEBTERM_PYTHON=` points the
  installer at a Python you installed yourself). The agent token is passed to curl/wget in a 0600
  config file, never on a command line.
### Fixed
- **`cert-renew.sh` backups taken within one second kept a stale one as "newest".** Why: after
  retention removed `acme-<stamp>`, the next backup in that second re-used the freed name, which
  sorts first — so retention deleted it and "latest" (and `--restore` suggestions) pointed at an
  older store. Numbering now continues after the highest `-NN` used that second. This was the
  "intermittent" CI failure of the 3.6.7 tag; the diagnostics added then showed the cause.
- **upgrade.sh now hands over to the release's own upgrade.sh before syncing anything.** Why: it
  replaced itself only at the very end ("active from the next run"), so the 3.6.8 upgrade on prod
  ran with the 3.6.7 script, which synced only the kit files it knew — `host-health.sh`,
  `docker-cleanup.sh` and `authentik-upgrade.sh` never arrived, the host-health timers were not
  installed, no System health list was printed, and the owner got "command not found". Now, when
  the image (digest-pinned, signature-checked when configured) ships a different upgrade.sh, it is
  syntax-checked, the old one kept as `upgrade.sh.bak`, and the new one `exec`'d with the same
  arguments and the resolved tag; `WEBTERM_UPGRADE_REEXEC=1` makes a second switch impossible,
  the backup is not repeated and the image must be the same digest. The final report lists every
  kit file installed or updated in the run. (A host still on 3.6.8's script switches on its next
  upgrade; the first one behaves as before.)
- **System health no longer says "your host scripts predate 3.6.8" right after updating them.**
  Why: a freshly updated backup / certificate check / Docker cleanup timer simply had not fired
  yet (next run hours away), and "never reported" was read as "outdated scripts". host-health.sh
  now reports, per timer, whether its script can report status, since when the script/timer is
  installed, and the next run (`systemctl show NextElapseUSecRealtime`). Outdated script →
  warning "run upgrade.sh"; current but installed less than one interval + 6 h ago → **info**
  "has not run since the update — next run in N h" with a "start it once" command; longer than
  that → warning "check the timer".
- **Docs:** "Supported hosts" in INSTALL.md (Python, tmux, shells, known OSes, what breaks below
  3.6, the portable runtime, an offline/scp procedure for switching an existing install) and
  "Why can't I upload into a root-owned folder?" in TRANSFERS.md.

### Security
Fixes from an independent review of this release's changes, before it shipped.
- **Move as root no longer trusts the inbox (medium).** Why: the staged file belongs to the
  agent's user, who could swap it between the upload and Enter — for a symlink or hardlink to
  `/etc/shadow` (root's `install` followed it and published it 0644), `/dev/zero` (disk fill), a
  FIFO (hang) — and anyone with `files.write` could upload over it, e.g. into `/etc/cron.d`. That
  added nothing when typed into the agent user's own tmux, but the Copy fallback goes into SSH and
  console root shells too. Now the gateway hashes (SHA-256) the bytes it streams into each staged
  file and builds the command only after every upload committed with all of its bytes hashed (a
  second upload id, a one-shot write, a resume after a restart: no command — upload again); while
  the plan is open only its planner may upload into it. The command,
  `sudo sh -c '<fixed script>' webterm-move <agent user> <dir> [<staged> <size> <sha256> <dest>]…`,
  reads each staged file **as the agent's user** (`sudo -u <user> -- head -c <size>`), into a
  root-only `mktemp -d` folder in the target folder, checks the SHA-256, then `chmod 0644` and
  `mv -T` into place; any failure removes the temp file and nothing lands. The staged file is
  removed as the agent's user. The agent's user must be a plain user name, or there is no command.
- **One upload can no longer be fed by another request (medium, re-review).** Why: the in-memory
  state of a chunked upload (offset, CRC, lock, reorder window) was keyed by host + `upload_id`
  only, and the id is visible in the temp file's name (`<file>.wtpart.<id>`, e.g. in the inbox).
  A user with `files.write` could send a block for ANOTHER path with that id, ahead of the
  current offset; it waited in the original upload's window and was written into ITS temp file —
  and into the SHA-256 of a staged move-as-root file. Now the state is keyed by host, path and
  `upload_id`, and a live upload belongs to the user who started it: another user's chunk,
  status, commit or abort for it is refused (409 `files.uploadForeign`).
- **No backslash in a move-as-root command; "Insert path" quotes it for fish (medium,
  re-review).** Why: in fish a backslash inside `'…'` still escapes the quote, so `shlex.quote`'s
  output is not inert there — a file named `a\` followed by one named `x;id>pwn;#` left the quotes
  and ran as root. Folder and file names with a backslash are now refused for move as root
  (400 `files.rootMoveBackslash`; the command text, script included, never contains one, and no
  bare word starts with `%`, which fish expands), and the path typed by "Insert path" (and the
  `setfacl` command) writes a backslash outside the quotes as `\\`, literal in sh, bash, zsh and
  fish alike (checked against a real fish).
- **Move as root writes into a root-only temp folder, not a temp file (low, re-review).** Why:
  `>"$t"`, `sha256sum <"$t"` and `chmod 0644 -- "$t"` each re-resolved the temp file's path, so
  whoever could write the target folder could swap it for a symlink in between — root would then
  truncate or chmod any file. Now `mktemp -d` makes a 0700 folder; a subshell enters it with
  `cd -P`, checks it is still the one created (its exact path, owned by root, mode 0700 — a
  folder swapped in while empty fails), writes, hashes and chmods a fixed name inside it and
  renames that to `../<name>`. Cleanup is `rm -f f` inside the checked folder and an `rmdir`,
  never `rm -rf` as root. Shellcheck-clean (POSIX sh, 0.9 and 0.11); run as root on dash/GNU and
  BusyBox, including swaps of the temp folder and of the target folder.
- **Move-as-root plans no longer evict other users' plans (low, re-review).** Why: plans (512)
  and their hash states (4096 — fewer than 512 plans × 20 files) were capped globally with
  oldest-first eviction, so one user planning repeatedly could drop everyone else's open moves.
  Now a user keeps at most 8 open plans (their own oldest makes room); a host (64) or the gateway
  (512) at its cap refuses a new plan with 429 `files.rootMoveBusy` instead of evicting anyone;
  the hash states have room for every file of every open plan and only expired ones are ever
  evicted (no room → the plan is refused).
- **Move-as-root messages via `printf "%s"` (low, re-review).** dash's `echo` interprets
  backslash escapes in its arguments, so a value echoed by the script could write terminal escape
  sequences; every message is now `printf "webterm: %s" …`.
- **Move as root resolves the target folder once (low, re-review).** Why: the temp file and the
  final rename went through the full folder path, so whoever could write a folder above it could
  swap that folder for a symlink while the command ran. The script now enters the folder with
  `cd -P`, refuses unless its physical path is exactly the folder named, and works relative to it
  from then on. A folder reached through a symlink (e.g. `/var/run`) is therefore refused: open it
  in Files by its real path.
- **Final review (low, all fail closed).** Move as root into a **setgid** folder (shared web or
  project folders) always failed: the temp folder inherited `g+s` and failed the 0700 check; the
  script now clears it inside the checked folder first, and the error names that check too.
  Another spelling of a staged path (`//`, `/./`, `x/..`) and an fscopy job aimed at it no longer
  get past the planner-only rule (they could only break the move: the hash check refused it). A
  plan refused with 429 no longer costs the user their own oldest plan. "Insert path" is for sh,
  bash, zsh and fish — csh/tcsh expand `!` even inside quotes.
- **Typed text only goes to a prompt (low).** Why: typed as keystrokes, the command or a path ran
  as commands of whatever had the foreground — mc, vim, less, htop. The move-as-root command and
  "Insert path" are now typed only at a shell prompt: when the foreground program asked for
  bracketed paste (bash, zsh, fish, readline do; sent wrapped in `ESC[200~ … ESC[201~`), or, under
  tmux (which does not pass that mode on), when shell integration (OSC 133) shows the shell at its
  prompt with no command started. Otherwise nothing is typed and the UI offers Copy with the
  reason.
- **Portable Python extracted as root kept the archive's owners and modes (low).** GNU tar as root
  defaults to `--same-owner`. Now `tar xzof`, `chmod -R go-w`, and `chown -hR root:root` when
  installing as root.
- **Portable Python download robustness (low).** The temp file comes from `mkstemp`; the worker
  thread enforces the total deadline between reads (a slow drip included), stops when the caller
  gives up, and timeouts answer 503 `pyruntime.timeout` instead of 500; a cached file is served
  without re-hashing only while its size, inode and mtime match what was verified.
- **BusyBox wget (low).** It ignores `WGETRC`, so the token could only go on its command line
  (readable in `/proc`). Without curl or GNU wget the installer now stops and asks for curl.
- **Unknown `/agent/*` paths are a 404 (low),** never the SPA's index.html, like `/api/*`.
- **`WEBTERM_PYTHON` under a root install (low).** The interpreter and agent paths are quoted in
  the systemd unit and the crontab and must be plain absolute paths; installing as root, an
  interpreter (or any folder above it) not owned by root or writable by group/others is refused.

## [3.6.8] — 2026-10-13 · agent (58)

3.6.8 — System health: everything that can fail quietly is detected, explained and alerted, with the exact fix command (typed, never run, Owner-only for root). Plus the Authentik upgrade runbook and helper. No agent change.

### Added
- **System health (Settings → System health).** Why: a read-only audit of 3.6.7 found a whole
  class of failures that only ever reached a log nobody reads: the host backup and certificate
  timers reported only to journald; a revoked or expiring Cloudflare DNS token would surface only
  when the wildcard expired; SMTP/webhook failures were visible only inside the Notifications tab
  (so every other alert was silently lost too); the in-app backup was off by default with no
  off-host copy and no restore ever verified; an agent update could stay deferred forever by a
  session nobody closes; agents without autostart stayed offline after a reboot; every SSO
  failure collapsed into `denied`, so an IdP outage looked like a quiet day; Authentik drifted
  away from the pinned version; the Docker cleanup cron lived only on the host; the disk alert
  fired only at 10 % free; startup warnings (http + forwards, SSO without a group gate) went to
  the log; the audit retention swallowed its own exceptions. The principle now: whatever WebTerm
  cannot fix from the UI it detects, notifies, explains and recommends, with the exact command.
  One list (30 checks), sorted by severity, each with why it matters and what to do; alerts on
  transitions only (and "resolved"), mute for 7 / 30 days or until it changes (audited), a
  "N items need attention" dot on the gear, a settings search entry, English and Romanian.
  `python3 -m app.admin health` prints the same rows, and `upgrade.sh` shows them at the end.
- **Commands from an allow-list only** (`healthcmd.py`): a check stores template ids and
  validated parameters, never a command string; the text is rendered (and re-validated) when shown
  or typed. An Owner can have one typed — not run — into a terminal on the gateway host, through
  the same gates as the 3.6.7 certificate renewal, now one shared path (fresh second factor,
  private `health-fix` session). The client names a check and an index, never a command.
- **Host helper `scripts/host-health.sh`** (hourly systemd timer, installed by install.sh /
  upgrade.sh): checks the timers, the Cloudflare token (`/user/tokens/verify`, the token never on
  a command line or in output) and the Authentik image against the version WebTerm pins — the
  `authentik` profile of this install or a separate stack such as `/opt/authentik`, told apart by
  the compose project label. It and the host timers write small status files into the data
  volume; the gateway reads them as untrusted input (fixed names, O_NOFOLLOW, 4 KiB cap, strict
  schema, never executed, never a source of commands). The gateway gets no new privilege.
- **`scripts/docker-cleanup.sh`** + `webterm-docker-cleanup.timer` bring the hand-made host cron
  into the repo: dangling images, unused non-WebTerm images past the retention, WebTerm images
  beyond the last 7 versions (the running one and the rollback target always kept, the same rule
  as upgrade.sh), old build cache. Never volumes, never containers. The old cron file is disabled
  by `host-health.sh --install`.
- **Backup verification**: Settings → Backup → *Verify* (unpack + database integrity check +
  vault key present, nothing restored) and `scripts/restore.sh --verify` on the host; both are
  recorded, so System health can say when a backup was last proven restorable.
- **Dead-man switch**: `WEBTERM_HEARTBEAT_URL` (+ `_MINUTES`) pings an outside monitor while the
  gateway is healthy — the one failure no in-app check can report.
- Configurable disk thresholds `WEBTERM_DISK_WARN_PCT` (early warning, default 20 %) and
  `WEBTERM_DISK_CRIT_PCT` (default 10 %); `WEBTERM_AGENT_OUTDATED_DAYS` (default 7).
- **Authentik upgrade runbook and helper** ([docs/AUTHENTIK-UPGRADE.md](docs/AUTHENTIK-UPGRADE.md),
  `scripts/authentik-upgrade.sh`). Authentik has no downgrade and refuses skipped minors, and
  `./upgrade.sh` moves a bundled Authentik straight to the new pin. The script does one step at a
  time: it checks the hop, takes a verified `pg_dump -Fc`, pulls before the downtime, waits for
  healthy containers and the OIDC discovery documents, and `restore` is the rollback. Rehearsed on
  a disposable copy, including a real WebTerm SSO login. The rehearsal found that 2026.5.7 →
  2026.8.2 crash-loops on a migration-order bug, so go to 2026.8.3 or later.

### Changed
- SSO failures are classified (discovery, token endpoint, invalid_client, clock skew, invalid
  token, IdP config, user) and counted; an unreachable IdP at login now returns to the login page
  instead of a 500, and the IdP is probed hourly.
- The janitor runs each step on its own and records failures; `audit.prune` no longer swallows
  exceptions.
- The alert-delivery problem is reported in the app only (never through the failing channel).
- No agent change (agent stays v58).

### Fixed
- **`provision.py` re-run printed `aplicaţia webterm: 400 … slug already exists`** and skipped the
  application update. The applications list is filtered through each app's policies for the
  token's user, and akadmin is in no `wt-*` group, so the gated app was invisible.
  `superuser_full_list=true` fixes the lookup.

### Security
- **Independent review of System health, all findings fixed before release.** (M1) Anyone could
  raise a false "SSO is broken" — critical with `WEBTERM_OIDC_SSO_ONLY=1` — by sending three
  `/api/oidc/callback` requests with a valid state and `code=bogus`: the IdP's `400 invalid_grant`
  counted as a system failure. Now any 4xx except `invalid_client` (read from the parsed `error`
  field, never a substring) is a user error; system failures have their own window, so a flood of
  user failures cannot evict them; and critical needs confirmation (a kind only the IdP can cause,
  failures from two or more addresses, or a failed IdP probe, which an unconfirmed failure now
  triggers). (L1) An Admin could mute any check for 30 days, even before it failed, and hide it
  from the Owner: a check that is or can become critical is now muted by the Owner only, every
  other mute raises an in-app alert for `security.view`, and the list shows who muted it and until
  when. (L2) The nightly Docker cleanup's `image prune -a` deleted the digest-pinned python image
  `backup.sh` runs, the previous Authentik image a rollback needs, and local WebTerm builds; it now
  builds a preserve set and removes other images one by one. (L3) `authentik-upgrade.sh
  --unlisted-minor` accepted a downgrade (2026.8.3 → 2025.9.0); it now requires a newer
  `(year, minor)`, and `check-hop` tests a hop without Docker. (L4) The Authentik runbook ran
  `provision.py` as root from a user-writable checkout; it now runs the root-owned copy with
  `python3 -I` from `/`, and `authentik-upgrade.sh` ships in the install directory too. (L5) A
  failing `df` made the cleanup write invalid JSON (`"disk_free_pct":,`) and look silent.
  The host-status trust model is documented in docs/INSTALL.md.
- `scripts/authentik-upgrade.sh` refuses to run as root unless it, every parent directory, the
  compose directory, the compose file and its `.env` are owned by root and not writable by group
  or others (sticky parents allowed) — root runs `docker compose` on that file, so whoever could
  write it could run anything. A health mute now takes the same lock as a check run, so a
  running check cannot overwrite it.

## [3.6.7] — 2026-10-13 · agent (58)

3.6.7 — TLS certificate monitoring with alerts, and Owner-only renewal in a terminal (typed, not run). No agent change.

### Added
- **TLS certificate monitoring (Settings → Infrastructure → Certificates).** Why: on 2026-10-12
  the wildcard `*.wt.safegrid.net` expired. It was stored in Traefik's HTTP-01 resolver (`le`,
  acme.json), and HTTP-01 cannot renew a wildcard, so Traefik logged *"Error renewing ACME
  certificate … could not determine solvers"* every day since September. The routers ask for it
  through DNS-01 (`ledns`), but Traefik never requested it there because a certificate for the
  name already existed in `le`. Browsers then coalesced the expired wildcard onto the main domain,
  so users saw an expired certificate on WebTerm itself. Nobody had seen the log. Now the
  gateway reads the certificate Traefik actually **serves** (a TLS handshake to `traefik:443` with
  each name as SNI, the public name as a fallback; the chain is deliberately not validated, so an
  expired or default certificate is seen as such), daily and a minute after start, for the app
  domain, the forward wildcard (DNS-01 installs) and Authentik (on the same stack). It alerts
  through the existing alert path (in-app history, email, webhook; new event type *TLS
  certificate*) at under 14 days, again at under 3, and critically when the certificate has
  expired, when Traefik serves its self-signed default, or when the certificate does not cover
  the name. One alert per threshold per certificate (persisted, so a restart does not repeat
  them), one "OK again" after the fix, every alert in the audit log. Settings shows days left,
  issuer, names, the last error and **Check now** (rate-limited instance-wide). The app gets no
  new privilege for this: no ACME volume, no Docker access.
- **Renew from the UI, without giving the gateway the keys.** `scripts/cert-renew.sh` (installed
  and synced by `install.sh` / `upgrade.sh`) backs up the ACME stores (timestamped, 0600, last 5
  kept), lists which store holds which domain and when it expires (never keys), and with
  `--domain <name>` removes only that name's entries (refusing a name that matches nothing or an
  ambiguous store), stops and starts only Traefik, and waits for a valid certificate;
  `--prune-unrouted` lists (and with `--yes` removes) entries no router asks for; `--restore`
  puts a backup back. In Settings an **Owner** (new Owner-only permission `certs.renew`) gets
  **Renew** next to an expiring certificate: after a fresh second factor it opens a terminal on
  the gateway host they picked once, with `sudo -k /opt/webterm/scripts/cert-renew.sh --domain
  <name>` **typed, not run** — the same "your terminal, your permissions" model as *OS upgrade in
  a terminal*. Why this way: editing Traefik's store and restarting it from the app would mean
  mounting the ACME volume and widening the Docker proxy for the process exposed to the
  internet. The command is built only from names WebTerm monitors, checked against a strict
  hostname rule, and passed to the session as an argument. Without a picked host the UI shows the
  command to copy. When a wildcard is involved, the UI says that a wildcard can only renew via
  DNS-01.
- **`upgrade.sh` reports the certificate stores** after every upgrade (`cert-renew.sh --report`,
  read-only) and warns about a certificate expiring within 14 days, a wildcard sitting in an
  HTTP-01 store, or entries no router uses. It never changes them.

### Security
- **Step-up on a host without 2FA uses the real factor ladder.** Why: `/api/hosts/{id}/stepup`
  on such a host opened the step-up window with the account password alone, even for accounts
  with a passkey or an authenticator app, and silently ignored a TOTP code. That window is what
  the "fresh second factor" gate of deploy keys and certificate renewal accepts, so for those
  accounts the gate was password-only. It now asks for the same factor as everywhere else
  (passkey → SSO → TOTP with lockout → password). A wrong password answers 403 `stepup.password`
  instead of 401.
- **Authenticator-app step-up from the web works.** Why: the browser sent the code as `totp`,
  while every HTTP route reads `stepup_totp`, so an account whose only second factor is an
  authenticator app could not unlock a 2FA host from the web. The terminal's own unlock message
  keeps `totp`.
- From the independent review of this release, before it shipped: `cert-renew.sh` runs from `/`
  with an isolated python (a `json.py` planted in the caller's directory ran as root), refuses an
  install tree (every parent up to `/`, sticky ones excepted), script, `.env` or compose file
  that is not root-owned or is group/world-writable, and never honours its test-only overrides
  for root; the typed command is `sudo -k …` (no cached credentials left behind); a renewal
  terminal is created already owned by its opener (only they may type) and cannot be shared;
  the gateway dials the public name only for the main domain, with one total deadline per
  handshake and a pool of 4 threads.
- `/api/hosts/{id}/stepup` says what it did: `{ok, opened, window}`. Why: a call that opened
  nothing answered `window: 300`, which reads as "stepped up". The browser no longer retries an
  action after a step-up that opened nothing.

## [3.6.6] — 2026-10-12 · agent (58)

3.6.6 — Users & roles in sub-tabs (Accounts · Roles · SSO groups). UI only; no agent change.

### Changed
- **Settings → Users & roles is organised in sub-tabs: Accounts · Roles · SSO groups.** Why: it was
  one page with every account, every binding, the custom roles and the SSO mappings stacked one
  under the other, plus two forms always open; with a few dozen accounts it became an endless
  scroll and the section you wanted was off-screen. Now:
  - a compact **Your access** summary stays on top (everyone sees it; an admin needs their own
    scope while giving access to others), and the sub-tabs below are a real ARIA tablist (arrow
    keys, Home/End, roving tabindex) with a count on each; only the sub-tabs your permissions let
    you use are shown (the same rules as before; nothing moved to the client). The last one you
    opened is remembered in this browser, and Settings search lands on the right sub-tab;
  - **Accounts**: search by email, filters for role, sign-in type (local password / SSO only) and
    *no role*; compact rows with the sign-in type and role chips that expand into the bindings and
    the actions; **Add account** opens its form on demand. Accounts without a role are flagged
    (the same case the server warns about), with a shortcut to list only them; long lists page by 50;
  - **Roles**: the built-in roles read-only with what they allow and where they are used (bindings
    and SSO mappings, from data the page already had), then the custom roles and their editor;
  - **SSO groups**: mappings grouped by group name, the ones from `WEBTERM_OIDC_ROLE_MAP` marked
    **from configuration** without a remove button; when nothing is mapped, the empty state
    explains the default Authentik groups (`wt-access`, `wt-admins`, `wt-readonly`, `wt-db`,
    `wt-network`) and `WEBTERM_OIDC_ROLE_MAP`, with a link to docs/SSO.md.

  UI only: every action keeps its API call, its password prompt and second factor, and its
  confirmation. `UsersTab.tsx` (688 lines) is split into `settings/users/*` (Accounts, Roles, SSO,
  sub-tabs, shared pieces) with the filtering logic in `lib/usersAdmin.ts` (unit-tested).

### Fixed
- Settings search finds the custom-roles section for an account with `users.manage` only, which
  now sees the Roles sub-tab read-only; before, the tab was visible but search could not reach it.
- Romanian UI text uses the correct comma-below ș/ț everywhere (126 strings still had the
  cedilla ş/ţ forms, which some fonts render differently).

## [3.6.5] — 2026-10-12 · agent (58)

3.6.5 — SSO groups out of the box. No agent change.

### Added
- **Default Authentik groups with their roles.** `deploy/authentik/provision.py` creates
  `wt-access` (sign-in only), `wt-admins` (Admin · all hosts), `wt-readonly` (Viewer · all
  hosts), `wt-db` (Operator · tag `db`) and `wt-network` (Operator · tag `network`), binds the
  WebTerm application to an expression policy `wt-groups` that passes for a member of any of them
  (one group per person is enough) and prints the matching `.env` block. `WT_GROUP_PREFIX` (e.g. `wt-prod`) gives each instance
  sharing one Authentik its own groups. Why: until now every instance had to map groups by hand
  in the UI before SSO users could do anything. Owner is never given by a group — it stays the
  local break-glass account.
- **`WEBTERM_OIDC_ROLE_MAP`**: group → role mappings from `.env` (`group=role@scope`), reconciled
  at startup with the mappings it owns (added / removed, with the roles a removed mapping alone
  gave taken away at once, the last Owner kept). Mappings created in the UI are never touched.
  Settings shows these mappings with a **from configuration** badge and they cannot be removed
  there (409 `ssoMap.fromConfig`). `owner`, `*` and malformed entries are refused without
  stopping the boot: logged, audited, and `owner` raises a critical alert.
- **Quick revocation for SSO accounts.** `WEBTERM_OIDC_SSO_ONLY=1`: accounts without a local
  password cannot use a passkey as the first factor (`auth.ssoOnly`), so every sign-in goes
  through the IdP and re-reads the groups. `WEBTERM_OIDC_SESSION_MAX_HOURS`: an absolute session
  age for SSO-linked accounts (provision recommends 12), applied to already-open sessions too;
  their terminals follow the normal session expiry. Both default to the old behaviour; an invalid
  value fails closed. Why: a person removed from a group kept their roles until their next SSO
  sign-in, which a passkey sign-in could postpone indefinitely. SCIM is planned for later.
- **`python3 -m app.admin sso-only <email> [--force]`**: the server-side twin of "remove local
  password" (password, passkeys, TOTP, recovery codes and sessions gone; audited). Refused for an
  account never linked to SSO and for the last Owner that still has a local password.

### Security (independent review before release)
- A custom role used by a `WEBTERM_OIDC_ROLE_MAP` mapping can no longer be edited to include an
  Owner-only permission (409 `role.usedByConfigMap`): the bindings already derived from it would
  have carried that permission until each person's next SSO sign-in.
- Provision never changes the application's policy engine mode: forcing `any` on an existing
  Authentik application would have made other bindings (an MFA or geo policy) optional. Group
  access is one expression policy instead; the other bindings are left alone and listed.
- Provision counts its policy binding only when it is enabled and not negated (a disabled one is
  re-enabled) and removes the old direct `wt-access` binding only after re-reading that the policy
  binding is active and only on the WebTerm application. Before, a binding disabled by an admin
  plus a re-run could leave the app with no active binding, which Authentik treats as open to all.
- Forward tickets of SSO accounts no longer outlive `WEBTERM_OIDC_SESSION_MAX_HOURS`.
- Renaming or deleting a host, or renaming a custom role, named by `WEBTERM_OIDC_ROLE_MAP` is
  logged and audited, since the map is resolved again only at the next restart.

### Fixed
- `provision.py` printed `WEBTERM_OIDC_ALLOWED_GROUPS` nowhere and gated the app on `wt-access`
  only; it now lists all five groups, so someone only in `wt-db` is not refused by WebTerm after
  Authentik let them in.

## [3.6.4] — 2026-10-11 · agent (58)

3.6.4 — OS-style themes, plus the fixes from an independent functional UI audit of 3.6.3. No
agent change; one small server change (forward links keep the gateway's public port).

### Added
- **Theme styles: macOS, Windows 11 and GNOME, each light and dark.** Settings → Appearance now
  has a style picker (cards with a light/dark preview) and a separate Light / Dark / Auto mode;
  Auto follows the system inside the chosen style. macOS style: translucent sidebar with a solid
  fallback, rounder corners, system blue. Windows 11 style: Mica-like tinted base, white cards,
  subtle strokes, 4/8px corners. GNOME style: the libadwaita palette, an opaque sidebar with a
  header-bar strip, accent #3584e4. Fonts are the system's own stacks (SF via `system-ui`,
  Segoe UI Variable, Adwaita Sans/Cantarell/Ubuntu); no OS fonts, logos or assets are shipped and
  the styles carry descriptive names only. Why: people asked for WebTerm to look at home next to
  their other windows; Midnight and Aurora stay exactly as they were (they are the "WebTerm" style).
- **Terminal colours follow the style** unless you chose a scheme yourself: "macOS Terminal
  style", Campbell (Windows Terminal) and Tango (GNOME) are new schemes, and "Match theme" in
  Settings → Appearance returns to the style's default. Anyone who never picked a scheme keeps
  WebTerm Dark on the WebTerm style.
- Settings search finds the style and the mode ("windows", "gnome", "adwaita", "mod întunecat"…);
  the command palette's "Toggle theme" flips light/dark inside the current style.

### Changed
- **Theme architecture.** A theme is family × mode; `<html>` carries `data-theme` (variant),
  `data-family` and `data-mode`. The accent scale (`sky-*`), the radii and the dark workspace
  chrome are now per-family CSS tokens; each family's accent has the same luminance as WebTerm's
  indigo on every step, so measured contrasts carry over. Rules that only depend on "light or
  dark" (input borders, mobile drawer, accent chip, host labels) moved from
  `[data-theme='macos']` to `[data-mode='light']`, and code asks `isLight()` instead of comparing
  with `'macos'` — the Monaco editor, the watermark ink and the palette toggle are correct on every
  light variant. Details and "how to add a family" (KDE next) in DESIGN-SYSTEM.md → Themes.
- With `prefers-reduced-transparency: reduce`, or without `backdrop-filter`, the sidebar, dialogs
  and login card are opaque (all themes).

### Fixed
- **"Auto" theme survived only until the next reload.** Startup wrote the resolved theme back
  into storage, so `auto` became `dark` or `macos` after the first refresh. Startup now only
  paints the stored preference.

### Fixed (functional UI audit of 3.6.3)
- **A failed session list no longer looks like an empty fleet.** Hosts and sessions are loaded
  independently: if `/api/sessions` fails, the Dashboard and sidebar keep the hosts and say that
  sessions could not be refreshed (with Retry), instead of the first-run "No hosts yet / Add a
  host" and "0/0 hosts online". The empty state only appears after a successful host list.
- **Settings opened from a deep link kept its header.** Jumping to a section (Dashboard → "Alert
  channels", Alerts → "Notification settings") scrolled the whole dialog, hiding the title, the
  search and ×; only the content panel scrolls now.
- **Settings search no longer finds "SSO group mapping" when SSO is off** (the tab does not show
  it, so Enter went nowhere).
- **Service and Docker failures show the host's reason** ("systemctl rejected the command on the
  host: Failed to stop cron.service: Access denied"), and a successful action says so in a toast.
- **Split view: pane toolbars fold by pane width**, not window width. In a 2×2 split at 1440px,
  Fullscreen and Stop were clipped out of reach; narrow panes now use the ⋯ menu.
- **Closing the file editor returns focus to the file's row**, not to the page body (the row's
  Edit button is hidden when the pointer is elsewhere).
- **Default session titles are translated** ("Sesiune 3" in Romanian); the server still stores
  "Session N", and titles you set yourself are shown as written.
- **Ctrl+S in the file editor saves and stays open**, with a "Saved" confirmation and the file's new
  modification time (no false conflict on the next save); the editor gets focus when it opens.
- Coach tips appear once in a split (only in the active pane) and "Got it" closes every copy.
- Focus no longer drops to the page after Share → "Generate link" (moves to Copy) or Users & roles
  → "New role" (moves to the name field). Dialogs honour their chosen first field (Add host starts
  on Name), and one Escape closes Add host together with its tip.
- Diagnostics refresh on open when the host is online and the snapshot is older than a minute;
  the "collected … ago" text keeps moving. The offline overlay's duration ticks every second.
- Files: "Show hidden files" is remembered; the date column no longer wraps.
- The Settings button tooltip no longer says "Settings (passkeys)" by default.
- **Port-forwarding domain moved to Settings → Infrastructure & tokens** (from Notifications);
  search and deep links still find it.
- Forward form fields have accessible names; **forward links keep the gateway's port** when
  `PUBLIC_URL` uses a non-default one (`https://app.example.com:8443` → `https://slug.<domain>:8443`).
  Subdomain routing and the forward Origin check already ignored the port, so they accept exactly
  the same requests as before.
- Proper plurals for custom-role permission/usage counts; Romanian uses "hosturi" consistently.
- Error ≠ empty: the SSO mapping section shows its load error instead of vanishing; Run on hosts
  shows only the error, not also "No saved commands yet"; Files, Forwards and Docker list errors
  have Retry.
- AI tools: each directory is listed once per load (it used to be fetched two or three times), and
  missing folders such as `~/.claude/agents` are skipped instead of failing with a 400.
- Phones: the Settings help "?" buttons keep a small circle with a 44px touch area, and the SMTP
  host field no longer clips its placeholder.

### Compatibility
- `wt_theme` values from earlier versions (`dark`, `macos`, `auto`) keep exactly the same look and
  are still written in that format for the WebTerm style, so a rollback to 3.6.3 reads them. New
  styles are stored as `<style>:<mode>` (`win:dark`); 3.6.3 does not know them and falls back to
  Midnight. Unknown values fall back to the default.

### Tests
- `themeModel.test.ts`: migration and parsing of `wt_theme`, auto resolution, `isLight`, the
  theme-color per variant, and that every variant/family defines its full token set.
- `themeContrast.test.ts`: static WCAG check of every variant (text 4.5:1 on all surfaces and the
  sidebar glass, field border / focus / chart colours 3:1, white on the primary button, the dark
  workspace and chrome per family).
- Design guard: no theme-id comparisons outside `lib/theme*.ts`, no new `[data-theme='macos']`
  rules beyond Aurora's tokens.
- Audit regressions: `lib/auditFixes.test.ts` (fleet load: error ≠ empty; `{detail}` in service/
  Docker errors, EN + RO), settings search with SSO off, the forward URL port and Origin check
  (`forward_proxy_headers_test.py`); e2e: the editor stays open after Save, a second Ctrl+S has no
  false conflict, focus returns to the file row; ui_review: sessions 500 ≠ empty fleet, deep-linked
  Settings keep their header, SSO mapping not found with SSO off, Add host starts on Name.
- a11y gate (`tests/ui_review.mjs`): login, dashboard, session, Settings → Appearance, file
  browser and the Add host dialog, plus Escape/focus checks and the painted `data-theme` /
  `theme-color`, on each of the six new variants (112 scans in total). `mobile-audit.mjs` runs
  iPhone 13 on macOS light, Pixel 7 on GNOME dark and Galaxy Tab S4 on Windows 11 light.

## [3.6.3] — 2026-10-11 · agent (58)

3.6.3 — UI finishing: the rest of the October external UI audit (U19–U25) and the last places
where a failed request still looked like success or like "nothing here". No agent change, no API
change.

### Changed
- **Adding a host ends at the first shell.** When the agent of a new host connects, the main
  button is now "Open first terminal" (with "Close" next to it); for a new SSH/Telnet host it is
  "Connect now". It goes through the normal connect flow — 2FA step-up and the credential prompt
  still apply. Why: the task people came for is a shell, not closing a form.
- **Dashboard: "View all N sessions".** The "+N more — search with ⌘K" line could not be tapped
  and pointed phone users at a shortcut they don't have; it is now a button that expands the list
  in place. (Ordering stays newest first: last activity is not known to the browser.)
- **Session "More" is a disclosure, a bottom sheet on phones.** Its items are plain buttons with
  44px targets; the trigger reports expanded/collapsed and Escape closes it and returns focus to
  it. It used to announce itself as a menu without behaving like one.
- **Service actions on touch.** On touch screens each service has one labelled "Actions" button
  that opens a sheet with Start / Stop / Restart; Stop and Restart still ask for confirmation.
  The compact icons stay on desktop.
- **Login and form fields.** The login form has visible labels that stay after you type; text
  inputs in Settings and the sidebar search are 16px on phones, so iOS no longer zooms in on focus.
- **Design system.** `IconButton` has an `active` state and `ghostRaised`/`link` variants, `Badge`
  has `size` and `caps`; the toolbar and host page use them instead of overriding colours, and
  the design guard now fails on colour/size/padding classes passed to these components.
  DESIGN-SYSTEM.md corrects the reasoning behind the 11px floor (11pt is not 11px; the floor is a
  minimum, not the size for operational information) and records why buttons still don't default
  `type`.

### Fixed
- **Deleting a session that the server refused** no longer closes its tab and hides it as if it
  had worked: the row comes back and the error is shown next to the list.
- **Dashboard apps** that failed to load showed no section at all (as if you had none); now the
  error and Retry are shown. A failed refresh keeps the last list, labelled as such.
- **Status → version check**: a failed request left the version row blank, which reads like "up
  to date"; it now says it couldn't check, with Retry. A status refresh that succeeds after a
  failure clears the error, and a failed refresh over loaded data says the data is stale.
- **Services → Logs** was a 20px target (below the 24px WCAG minimum); it is 24px, 44px on touch.
  The mobile audit now loads a mocked service list, so this surface is measured on every device.

## [3.6.2] — 2026-10-11 · agent (58)

Custom roles and SSO group → role mapping — the design's "3.6.1" milestone
(docs/design/ROLES-AND-SSH.md), shipping as 3.6.2. No agent change.

### Added
- **Custom roles** (Settings → Users & roles → Roles, `roles.manage`). Build a role from the
  permission catalogue, grouped as in docs/ROLES.md, with ⚑ on shell-equivalent permissions, a
  "this role can give a shell" banner, the scope note (instance permissions only count over all
  hosts) and two presets (Auditor, Files-only). Custom roles can be given to accounts, used at
  account creation and mapped to SSO groups, like the built-ins. `GET /api/roles` now returns the
  built-ins' ids and the custom roles with their use counts; it is readable with `users.manage`
  or `roles.manage`.
- **SSO group → role mapping** (Settings → Users & roles → SSO group mapping, shown when SSO is
  on). The `oidc_group_roles` table from 3.6.0 is now used: at every SSO login **and every SSO
  step-up** the account's `source: sso` bindings are re-synced to the id_token's `groups` claim —
  added when a mapped group appears, removed at once when it goes; manual bindings are never
  touched. `*` maps every SSO user. Removing a mapping removes the bindings derived from it
  immediately; adding one applies at each person's next SSO sign-in. Why per-login and not on a
  timer: the IdP is only asked at login and step-up (no SCIM), and step-up already returns a fresh
  id_token, so the sensitive moments get fresh group data at no cost.

### Security
- **No escalation through roles.** A role may only contain permissions its editor holds over the
  whole instance (the old and new set when editing); built-in roles are immutable; editing a role
  in use also needs `users.manage` and the target rule for every account that has it; a role in
  use cannot be deleted (409 with counts — the safer choice than cascading a silent mass
  revocation). Every check is repeated under the authz lock right before writing, on the editor's
  rights and the role's definition *at that moment* (the 3.6.0 race-fix pattern), and an edit
  bumps the authz epoch at once (open terminals downgrade or close, forward tickets and derived
  shares are re-checked).
- **Target rule generalised.** "Only an Owner touches an Owner" now also covers custom roles:
  granting, removing a binding or deleting an account fails with `authz.outranked` when the target
  holds a permission the actor does not; deleting an account requires being able to remove each
  of its bindings. Removing a custom-role binding is now checked like a built-in one (3.6.0
  skipped the check because custom roles did not exist).
- **SSO mapping is a grant.** Adding or removing a mapping needs `users.manage`, the same
  no-escalation check as a binding over that scope, and Owner for an Owner mapping; reauth +
  second factor, audited, alerted. Fail-closed edge cases: an **absent** `groups` claim changes
  nothing (logged), a present-but-empty or unreadable one removes SSO bindings; group names match
  exactly (raw, case-sensitive, ≤ 256 printable characters — see the review note below); only the first
  5000 groups are read; the **last Owner** is never removed by a sync (kept, logged, audited,
  critical alert); a host-scoped mapping is deleted with its host; only *mapped* group names are
  stored per account.

- **Security review (before release).** An independent review found an Admin → Owner path: an
  Admin creates a role-less local account with the future SSO user's email and a password he
  knows; at that person's first SSO sign-in the account is adopted by email and the group
  mapping grants it the person's roles, which the Admin then uses with his password. Fixed by
  never **adding** group roles to an account that has a usable local password (removals still
  apply, logged and audited as `sso.sync.skippedLocalPassword`). SSO-provisioned accounts have
  none; others remove it themselves in Settings → Users & roles → Your access, which also revokes
  passkeys, 2FA and other sessions (a planted passkey must not survive); setting a password drops
  SSO-derived roles at once. Accounts from before 3.6.2 count as having a local password
  (fail-closed). Also from the review: removing a mapping is refused when it would strip roles
  from an account that outranks you; group names are matched raw (no trim/NFC — those created
  aliases) and mapping names that normalisation would change are refused; the claim must be a
  list of strings (anything else = no groups, audited); `*` mappings with real power are
  Owner-only and always alert as critical; role names that look like another role (Cyrillic
  `Оwner`, mixed alphabets) are refused.

### Changed
- Role bindings record their source as `manual`, `migration` or `sso`. Adding by hand a binding
  that exists as `sso` turns it into a manual one.
- New columns (`oidc_group_roles.created`, `created_by_id`; `users.sso_groups`, `sso_synced`) are
  additive migrations; rolling back to 3.6.1 ignores them and stops the sync (SSO-derived
  bindings then stay as they are).

### Not in this release
- The design's "3.6.2" items (time-bound bindings with expiry, crown-jewel host warnings,
  deploy-key graph scope warnings), the explain-access endpoint and the
  `WEBTERM_OIDC_ROLE_MAP` env bootstrap are still to come.

## [3.6.1] — 2026-10-10 · agent (58)

UI correctness and trust fixes from an external UI audit (U01–U18). No new features; behaviour,
feedback, contrast and accessibility. No agent change.

### Fixed
- **Host page showed the previous host's sessions** (U01). Switching host A → B kept A's session
  list on B's page until B's request answered, or for good if it failed, and a late answer for A
  could land on B. Loaded data is now bound to the host it was fetched for, reset on every host
  change, late answers for another host are ignored, and the selection/preview reset with it. A
  failed load shows an error with Retry instead of "no sessions"; a failed refresh keeps the last
  list, labelled as not refreshed.
- **Run on hosts could dispatch a command twice** (U02). Continue/Run had no busy state, so a
  double activation while the guardrail and 2FA checks were running started two runs on every
  host. The run is now guarded by a flag set synchronously on the first activation, the button
  shows *Checking targets and authentication…*, and closing the console during those checks no
  longer starts the run afterwards.
- **Closing Run on hosts mid-run lost the results silently** (U05): it now asks first, saying that
  started commands keep running, queued hosts will not start and the results will be lost.
- **Stop** is now *Stop dispatching*, with a permanent hint that commands already started keep
  running (U16) — it never could cancel a request already sent.
- **Sign-in & 2FA hid failures** (U03). A failed load of passkeys looked like "No passkeys
  registered", a failed 2FA status offered *Enable 2FA*, and a failed device sign-out looked like a
  successful one. Each section now has its own loading/error state with Retry, sign-outs and
  passkey removals show a busy state on the row, errors stay in an alert region, and the success
  text appears only after the server confirms. Removing your second-to-last passkey now shows the
  lock-out warning when the host list cannot be loaded, instead of skipping it.
- **Settings forms could overwrite real configuration with defaults** (U04). When a section failed
  to load, its defaults (alert thresholds 90/90/90, an empty SMTP server, the watermark *off*, no
  guardrail rules, the deploy-key policy off, the backup schedule *off*) looked saved, and saving
  wrote them over the server's values — on the guardrail, that deleted every rule. These sections
  now show *Couldn't load the current settings* with Retry, hide the form and refuse to save until
  they are loaded. Same contract for automation tokens, group enrolment tokens, the signing-key
  status, users, and the update check.
- **Failed loads shown as empty lists** (U17/U18): session-history search in the sidebar, the
  Services panel (it showed both the error and "no services"), the snippets menu, and the CSV
  import preview (which marked every row as new when the host list failed). Renaming a folder now
  reports the hosts it could not move instead of silently half-renaming it. The Services filter
  has a permanent accessible name and action errors are announced.
- **Enter on a file row's Download/Delete button opened the selected file** (U09): the file list
  handled Enter/Space for every control inside it. List navigation now applies only when the list
  itself has focus.
- **Focus could escape a modal** (U13). When the focused button disappeared on a phase change
  (Run on hosts: pick → confirm → results), focus fell to the page and Tab left the dialog. Run on
  hosts now moves focus to the new phase's heading, and every modal recovers focus that left it,
  without taking it from legitimate popups (Monaco widgets, help tips, a confirmation on top).
- **Phone drawer clipped Sign out** (U11): the 288px drawer header held the logo and five 44px
  actions. It now keeps *Add host* and *Close*; Run on hosts, Status, Settings and Sign out are
  labelled rows at the bottom of the drawer.
- **Welcome walkthrough at 320px** (U12): seven 44px step dots did not fit and the card had no
  maximum height. It shows *Step 2 of 7* with a progress bar, scrolls inside the screen and stacks
  its buttons on narrow screens.
- **Live share risk was only in a tooltip** (U14): choosing *allow writing* now says inline that
  anyone with the link can run commands with the host user's rights, and an active link's expiry is
  shown on every screen width (it was hidden on phones).

### Accessibility
- Command palette uses the combobox/listbox pattern with `aria-activedescendant` and announces the
  number of results; the file list announces the current row; both have a visible focus ring
  (U10).
- *Run on hosts* confirm button is the primary button (the amber CTA was 1.88:1 on Aurora); the
  warning stays as separate warning-coloured text (U06). Saved-command hover uses the link colour
  instead of white (1.14:1 on Aurora) (U07).
- `--viz-warn` on Aurora is `#b45309` (was `#d97706`, 2.80:1 on hover surfaces), in the root
  palette and the host-page override; Midnight unchanged (U08).

### Docs
- DESIGN-SYSTEM.md: the load/error contract ("error ≠ empty"), `lib/loadable.ts`, `lib/guard.ts`.

## [3.6.0] — 2026-10-10 · agent (58)

> **Upgrading to the 3.6 roles:** a single-user install sees no change. Every existing account
> becomes **Owner over all hosts** at the first start (`source: migration`), so nobody loses
> anything, and existing automation tokens keep working. New accounts — including new SSO users —
> now start with **no access** until an Owner or Admin gives them a role. **Rolling back to 3.5
> silently makes every account a full administrator again** (3.5 ignores the role tables).

### Added
- **Roles and scoped access** ([docs/ROLES.md](docs/ROLES.md), design in
  [docs/design/ROLES-AND-SSH.md](docs/design/ROLES-AND-SSH.md)). Until now every account was a full
  administrator of the whole fleet, so several people could share an instance only if each was
  trusted with every host. Built-in roles **Owner, Admin, Operator, Viewer** are now bound to an
  account over **all hosts, a folder, a tag or one host**; on a host, an account's permissions are
  the union of its matching bindings. Instance permissions (settings, accounts, tokens, audit,
  backups, signing key) count only from a binding over all hosts, so "Admin of folder lab" does not
  administer the instance. Admin is everything except taking it over (backups, the signing key and
  the global history wipe stay with Owners); Operators type only into their own sessions and watch
  others; Viewers watch, read recordings and diagnostics, and cannot read files.
- **Settings → Users & roles**: every account with its bindings as chips, add or remove a binding
  (scope picker with the folders, tags and hosts you can see), a role chosen in the same dialog as
  the account (default *no access yet*). Changes need your password (or a fresh SSO/passkey
  confirmation) plus your second factor, are audited, and alert both the person affected and the
  accounts that see the security summary.
- **Read-only terminals.** With watch rights (Viewer, or an Operator on someone else's session) a
  terminal attaches *watching (read-only)*: the keyboard is inert and the server drops any input,
  resize or kick from that client.
- **"No access yet" / "not found or no access" states** (asking an administrator — the names of
  Owners and Admins are deliberately not disclosed to an account without access), and
  `GET /api/me/permissions` for the UI to hide what you have nowhere and explain (tooltip) what you
  lack on this host. The server enforces regardless; the UI gating is cosmetic.
- **`python3 -m app.admin promote <email>`** (Owner over all hosts — the break-glass path when no
  Owner is left) and **`roles <email>`**; `list` shows each account's roles.
- Automation tokens can be narrowed at creation with an optional role and scope.

### Changed
- **Every route declares its permission.** Authorization lives in one module
  (`gateway/app/authz.py`): each route has exactly one `Depends(authz.perm(...))`, or is listed as
  PUBLIC / SELF with a reason. The order is authenticate → authorize → 2FA step-up, so step-up
  never runs (and never answers) for someone without the permission.
- **Lists are filtered by what you can see**, silently: hosts, sessions, search (filtered in SQL
  *before* any transcript is read), command history, audit log (without `audit.view`: your own
  entries), apps, shares, tokens, accounts, the status counters (the disk and gateway health need
  `security.view`), the security summary, host-key alarms. Alerts fan out by role: host events to
  whoever can see the host, instance events to `security.view` holders.
- **Audit rows carry the account id, the host and the channel** (`cookie` / `token:<id>`), and
  sessions, command history and snippets record who created them.
- **Automation tokens are capped by their creator, live**: token scopes ∩ optional role ∩ what the
  creator can do now. Demote the creator and the token shrinks; remove their roles and it sees
  nothing; delete the account and it dies. The token allowlist (status, hosts, sessions, run) is
  unchanged.
- Snippets record their author (`created_by` in the API); editing or deleting someone else's (or
  a pre-3.6 one) needs `snippets.manage`. A forward's internal target is shown only with `forward.manage`.
- `tests/multi_account_test.py` changed premise: it now checks that two **Owners** are equal.

### Security
- **Fail-closed authorization.** A route that declares no permission answers `500
  authz.undeclared` at runtime (router-level guard on all three routers), and
  `tests/route_auth_test.py` fails CI for it, checks every host locator against the route's real
  parameters, keeps the token allowlist exact, and compares every route with the appendix of the
  design document. `tests/rbac_matrix_test.py` calls every non-public route as six different
  principals, with expectations generated from the declarations.
- **No existence oracle**: a host outside your scope answers with the same `404` body and headers
  as a host that does not exist — for every route, the terminal WebSocket, the forward handshake,
  the passkey and SSO step-up ceremonies.
- **No escalation**: you can grant only what you hold over the scope you grant it on; only Owners
  grant or touch Owners; nobody changes their own access; the **last Owner** cannot be removed or
  deleted, also under concurrent requests (binding changes are serialised).
- **Revocation is immediate**: a role change bumps an in-memory epoch that wakes every open
  terminal and forward socket (a downgrade makes the terminal read-only, a loss closes it), kills
  the account's forward tickets, re-checks `forward.use` on **every** forwarded request, and
  revokes live shares, writable shares and replay links the account may no longer create.
- **Folders and tags decide access**, so changing them needs `hosts.create` over all hosts (not
  just `host.edit`); jump targets need `forward.manage` on their via host; deploy keys need
  `deploykey.manage` on both ends; a writable share needs `share.live_write`.
- A read-only watcher can no longer keep a 2FA terminal awake or re-authorize its 60-minute
  step-up cap — only a client that can type does.
- Fixes from the independent security review of the roles work (each with a regression test in
  `tests/rbac_secreview_test.py`):
  - a read-only watcher could **unlock a 2FA-locked terminal for the writer**; it now gets
    `unlock_failed authz.denied`, and a factor unlocks only the presenting account's clients —
    other accounts without their own step-up window stay locked. A watcher attaching without a
    window used to lock the whole terminal (a DoS on the writer); now only the watcher is locked;
  - `host.edit` on a jump target could **re-target the pivot** (address, port, type) through an
    agent outside the editor's scope; every target field now needs `forward.manage` on the
    effective via host, changed or merely re-sent;
  - **account ids were reused** after deleting the newest account, so a new account inherited the
    old one's audit rows, snippets, live sessions and history. Ids now only grow (a persisted floor,
    no table rebuild) and a deleted account's rows keep a negated id;
  - live shares and replay links could be created or revoked on **someone else's session** with
    just `share.live` / `share.replay`; they now also need your own session or `session.manage`;
  - Wake-on-LAN now picks only neighbour agents you hold `host.wake` on;
  - a role grant is checked again under the lock right before it is written, so an Admin demoted
    during the confirmation cannot land it;
  - a self-service route without an authentication dependency is refused at runtime like an
    undeclared one, and CI checks every non-public route authenticates;
  - a failed forward probe returns `forward.unreachable` instead of the target's raw network
    error (kept in the server log).
- Second review pass:
  - a scrollback resync that was already reading the transcript when the terminal locked could
    still send it; the lock is re-checked right before sending, and an unlock never unlocks (not
    even for an instant) the clients of an account without its own step-up window;
  - a second account that can type, attaching to a 2FA terminal without a window while someone
    is working, now locks only its own view instead of the whole terminal;
  - the account-id floor is validated: a restored or edited value that is not a sane integer is
    ignored with a warning and rebuilt from the real sources (existing ids and a new
    `deleted_accounts` record), so it can neither break account creation nor let an id be
    reused.

## [3.5.18] — 2026-10-09 · agent (58)

### Added
- **GitHub Releases from the CHANGELOG.** The notes lived only in CHANGELOG.md, so the
  repository's Releases page did not carry them and watching releases told nobody. A `v*` tag now also runs
  `release-notes.yml` — a separate workflow, so it can neither hold up nor fail the image — which
  takes that version's section from CHANGELOG.md (`scripts/changelog-section.py`), adds the image
  (`ghcr.io/sm26449/webterm:vX.Y.Z`) and the upgrade command, and creates the release or updates it
  if it exists. The title names the agent when the release changes it (*WebTerm 3.5.16 · agent
  58*). A manual run backfills the newest N tags that have no release (default 10). See
  [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md#github-releases-release-notes).
- **A social preview image** (`docs/social-preview.png`, 1280×640) for links to the repository,
  rendered from `scripts/social-preview/` (HTML + Playwright) so it can be regenerated when the UI
  changes. It has to be uploaded by hand in GitHub's settings.

### Changed
- **Unfinished uploads are remembered per account.** The resumable-upload metadata in localStorage
  (`wt_up_*`) carried no account, so on a shared browser the next person to sign in saw the
  previous account's *Incomplete* rows — names and paths — and a re-drop of the same file could
  try to resume onto a partial that belonged to someone else (refused by the server, but confusing).
  Keys are now `wt_up_u<user id>_…`, like the interrupted downloads in IndexedDB since 3.5.13: only
  the signed-in account's rows are shown, an expired session hides them until the same account
  returns, and an explicit **Sign out** forgets them (and asks the host to delete the partials).
  Keys from 3.5.17 and older have no owner and are dropped on first start.
- **The audit log says what a copy really was.** `POST /api/fs/copy` was recorded as `copy N files`
  even when the selection was folders (since 3.5.16 a folder copies a whole tree). It now reads
  `copy 2 files, 1 folder alpha:/srv → beta:/backup` — the types come from a bounded `fs_stat` on
  the source, falling back to `N items` if the host is slow — and the retry line says the same.

### Fixed
- **A folder copy's progress and summary were unreadable in Transfers.** Reviewing the 3.5.16
  folder-copy UI in screenshots (both themes, desktop and phone) showed the Transfers row on one
  32 px line: the long status (`→ logs/access.log · files 6/14 · folders 2/3`) squeezed the row's
  name — *web-01 → web-02 · 3 items* — to zero width and was itself cut to `40% · 0 B/s · …`; on a
  phone the status is hidden altogether, so the file being copied and the end-of-copy summary
  never showed. The row now keeps the short status (%, speed, *Done*, *Failed*) next to the name,
  which keeps a minimum width, and puts the long part — the file in progress and the counts, the
  summary, the error, an upload's *Incomplete* explanation — on a second line, on phones too.
  The summary also counted a symbolic link left out of a folder twice (*skipped: 1 · not copied:
  1*); *skipped* now means only files that already existed on the destination.
- **The Copy to host dialog scrolls** when its notes do not fit (a small phone with the
  folder note, the older-agent warning and the private-files warning all shown); the buttons were
  cut off below the screen.

### Tests
- `tests/ui_review.mjs` scans the Copy to host dialog in both themes (35 surfaces per theme).
  `scripts/screenshots/run.sh` has an opt-in `ONLY=copy` step that captures the dialog, a folder
  copy in progress and its summary, desktop and phone, for visual review (never part of the README
  set). New hermetic suite `changelog_section` (the release-notes extraction against the real
  CHANGELOG, and the workflow's YAML) — 103 suites; vitest for per-account upload keys, the
  two-line Transfers row and the skipped/not-copied count.

## [3.5.17] — 2026-10-09 · agent (58)

### Fixed
- **Forwarded apps with their own CSRF check work (Grafana charts, Grafana Live).** The proxy sent the
  target `Host: <ip>:<port>` but passed the browser's `Origin` (the forward subdomain) through, so
  Grafana answered `POST /api/ds/query` and `/api/live/ws` with 403 "origin not allowed" — the
  dashboard loaded, the panels stayed empty. WebTerm now checks the Origin itself (it must be the
  forward's own subdomain on the instance's scheme, otherwise 403 — a sibling forward on the same
  site cannot post with the shared SameSite=Lax cookie) and sends the target its own origin.
- **Terminals no longer freeze when a long session's transcript hits its cap.** Past 64 MiB a
  transcript keeps its last 16 MiB — and that copy (16 MiB of `.out` plus 16 MiB of `.cast`) ran on
  the gateway's event loop, so every ~48 MiB of output in ONE session froze EVERY terminal, every
  API call and every agent connection for as long as it took (138–152 ms measured on a 64 MiB
  transcript; longer on a busy disk). In prod, 6 of 166 transcripts had been cut and several sit
  at 60–65 MB — long Claude Code sessions, which is exactly where the freeze landed. A first
  off-loop attempt (v1.0.117) had been reverted: it closed the live file handles while the thread
  worked, and the session's close/exit/lost paths then wrote to a closed handle, dropping the
  agent connection. Now the live handles are never touched during the copy: a worker thread
  builds the truncated file next to the original from its own read descriptors (the original is
  append-only), then catches up with what was written meanwhile; the loop only copies the last
  ≤256 KiB and swaps the file in with `os.replace` in one synchronous step (<1 ms measured, worst
  event-loop stall 6 ms during a 64 MiB cap). The result is byte-identical to before, bytes
  written during the copy follow the kept tail in order, one cap at a time per session, and a
  session closed, killed or archived mid-copy just abandons the copy. A crash mid-copy leaves the
  untouched original plus a temporary file, deleted at the next start.
- **`.cast` gap event timestamp.** The gap event was stamped "now", i.e. after every event of the
  kept tail it precedes, so the recording's timestamps went backwards once per cap. It now takes
  the timestamp of the first kept event.
- **Transcript readers no longer mix two files' sizes.** `read_tail`, the text view and search
  measured the file by path and then opened it; across a cap they could combine the old size with
  the new content and return an empty tail. They now measure the descriptor they opened.

### Tests
- `transcript_cap_offloop` (new suite, 102 in all): identity with the old algorithm, output written
  during the copy through the real output path (including bursts larger than the on-loop
  residual), `.cast` validity and monotonic timestamps, `out_gen` invalidation, no second cap
  while one runs, teardown / exit / lost / archive mid-copy, `read_tail` and `attach_replay`
  hammered across the swap, a contained failure with back-off, crash-mid-copy recovery, and an
  event-loop heartbeat that must stay under 50 ms while a 64 MiB transcript is capped.

## [3.5.16] — 2026-10-08 · agent (58)

**This release updates the agent (57 → 58)** — hosts update on reconnect (deferred while a host has
open sessions; force it from the host card). The gateway keeps working with agents 50–57: the new
behaviour turns on per host, by agent version, and an older agent gets exactly the previous one.

### Added
- **Copy whole folders to another host, with their permissions.** Since 3.5.5 *Copy to host…*
  copied files only: walking a tree with the agent's existing operations would have landed a
  `deploy.sh` without its executable bit and a `0600` key readable by others. Folders are now
  copied with everything in them: the gateway walks the source with `fs_list` (bounded: 1000 files
  and 1000 folders per job, 32 levels, a directory listed truncated is an error rather than a silent
  partial copy), creates the folders on the destination parents first, copies the files through the
  same resumable-upload machinery (CRC-32 before the atomic rename), and applies the **source's
  permission bits** to files and to the folders it created — folders last and deepest first, so a
  read-only folder still receives its files. **setuid, setgid and sticky are never copied.**
  **Symbolic links inside a folder are not copied** (their target is a path on the source host;
  following them could leave the tree or loop) and **special files** are skipped — both listed with
  a note. For a folder that already exists, *Skip* and *Overwrite* merge into it (existing files
  kept or replaced), *Keep both* copies it as `name (1)`. Copying a folder into itself is refused.
  Plain file copies now keep their permissions too. The Transfers row shows the file being copied
  and, at the end, a summary (skipped, links and special files not copied, permissions not
  applied). **Retry** moved to the server (`POST /api/fs/copy/{job_id}/retry`, step-up on both
  hosts): a folder with failures is merged into the very same destination folder — also under
  *Keep both*, where it has another name — skipping what already arrived. See
  [docs/TRANSFERS.md](docs/TRANSFERS.md#copy-to-another-host).
- **Scrollback history with tmux panes.** Since agent 57 a fresh attach fills the scrollback from
  tmux's own history, but a session whose tmux window was split into panes got nothing (the agent
  declined with `multi_pane`), so exactly the sessions with the most going on fell back to a few
  screens of raw output. A **zoomed** pane is now captured like a single pane, and with several
  visible panes the gateway gets the **active pane's** history, marked *history of the active pane
  above (N panes)* since the browser shows the whole layout. The capture now targets the probed
  pane by id, so switching panes between the probe and the capture cannot mix two panes' histories.

### Changed — agent (58)
- **New `fs_chmod` operation.** Applies `mode & 0o777` (setuid/setgid/sticky are stripped by the
  agent, whatever the gateway asks) to a regular file or a directory. It never follows a symbolic
  link: it `lstat`s the path, opens it with `O_NOFOLLOW` (`O_PATH` on Linux, so no read permission
  is needed and a device is never opened), checks it is the same inode, and changes the mode
  through the descriptor. Strict input validation (path string without NUL; integer mode 0–0o7777,
  not a bool). Like every `fs_*` operation it acts as the agent's user, so the operating system
  decides what it may change. The gateway calls it only on agents ≥ 58; with an older destination
  agent a copy still works, without permissions, and the job says *permissions not kept
  (destination agent older than 58)* (`copy.noModes`).
- **`fs_stat` reports `mode`** (the `0o777` bits, as `fs_list` already did), so a single file copy
  knows its permissions without listing the parent folder. With a source agent older than 58 the
  gateway falls back to that listing.
- **`history` accepts `pane: "active"`** and reports `panes` / `zoomed`; the probe reads the active
  pane's id and zoom flag (`#{pane_id} #{window_zoomed_flag}`). Without `pane` the reply is exactly
  agent 57's, so a gateway that does not ask gets no unmarked history. Agent 57 ignores the field
  and keeps declining with `multi_pane`, which the gateway handles as before (silent fallback).

### Tests
- New hermetic suites `agent_v58` (fs_chmod on a real filesystem: masking, symlinks and their
  targets, FIFOs, the no-`O_PATH` path, an inode swapped between `lstat` and `open`; the op's
  validation; the history probe and pane targeting with a mocked tmux, and with a **real tmux on an
  isolated socket** — skipped where tmux is missing; the gateway's seam and fallbacks) and
  `fs_copy_folders` (two fake agents: a full tree with modes, the agent < 58 fallback with no
  `fs_chmod` call, merges, rename, into-itself, limits, unreadable and uncreatable folders, retry
  into the same folder, step-up on retry) — 101 suites. `fs-test.sh` copies a folder between two
  real agents and checks the modes on disk, the executable bit and the skipped symlink.

## [3.5.15] — 2026-10-08 · agent (57)

### Security
- **Live share links are rate-limited per IP.** `/api/shared/{token}` and `/ws/shared/{token}`
  were the only public token endpoints without a per-IP limit (replay links got one in 3.5.12),
  so a scanner could try tokens there for free. The replay limiter is now a reusable
  `PublicLimiter` with a **separate bucket** for live shares: a total cap per IP (120 a minute —
  a guest page makes a metadata request and a WebSocket, and a room of viewers behind one NAT is
  legitimate) and the same miss-based lock (20 unknown tokens in 10 minutes block the IP for 10
  minutes, **valid tokens included**, so the lock is not an oracle). The metadata endpoint
  answers `429 share.rateLimited` with `Retry-After`; the WebSocket closes with `4429` before
  the token is looked up, and the guest page says to wait instead of showing "invalid link".
- **Every inline step-up accepts an authenticator code.** Since 3.5.13 the password alone no
  longer passes a step-up on a 2FA host, but most routes that take an inline step-up
  (`stepup_grant` / `stepup_password` — run, git, docker and service actions, connections,
  forwards, serial, host edits, shares, replay links, deploy-key generate / revoke / verify /
  test, new sessions…) ignored a TOTP code, so a TOTP-only account could only step up through
  the separate `/stepup` call. They now all take `stepup_totp` (body or query, matching the
  route) and pass it to `_require_host_stepup` / `_require_fresh_factor`.

### Added
- **Unread-alerts indicator on the ☰ button (phones).** On a phone the alerts bell lives only in
  the drawer, so a new alert was invisible until you opened the menu. The menu button on the
  dashboard, host page and session header now shows a dot with the count, and its accessible
  name says it (*Open host list — unread alerts: 3*) — not colour alone. It reads the same
  shared 60-second counter as the bell: no second poll.
- **Alerts in the interface language.** The in-app alert panel showed the English email text to
  Romanian users. Each alert now also stores a stable message key and its parameters (new
  `alerts.msg_key` / `msg_params` columns; the parameters go through the same secret scrubber
  as the text), and the panel renders `alertmsg.<key>.title/details` in English or Romanian —
  including the nested bits (metric names, the security-change description, link validity,
  masking on/off, backup age). Emails and webhooks stay in English; alerts recorded before this
  version, and keys a UI does not know yet, keep showing their stored text.
- **The security summary counts replay links.** The *Share links* check looked only at live
  shares, though an active replay link is just as much a public way in. It now also reports
  active replay links instance-wide, labelled separately (*2 live shares · 1 replay link*),
  with how many have secret masking off; any active replay link makes the check *Attention*.

### Changed
- **Docker CPU % is relative to the host.** `docker stats` reports CPU per core, so on an
  8-core host a container using one core read "96%" and was coloured red by thresholds meant
  for the whole machine. The panel now divides by the host's core count (from the agent's
  diagnostics snapshot, returned by the stats endpoint as `host_cpus` — no extra command on
  the host) and colours the normalised value; the tooltip and screen-reader text give both
  (*12% of host · 96% of one core*). Without a known core count it shows the raw value marked
  *per core*.
- **The terminal lock says which factor it wants.** The overlay's button read "Unlock with
  passkey" for every account. It now follows `stepup_method` from `/api/state` (and the code
  of a refused unlock): *Unlock with passkey*, *Unlock with authenticator code*, *Unlock with
  SSO*, or *Set up 2FA to unlock*; the description no longer mentions a passkey.

### Fixed
- **The phone host drawer closes with Escape**, not only by tapping outside it (unless a dialog is open on top).
- **Docker Shell on hosts where only `sudo` reaches the daemon.** The list, stats and live logs
  already fell back to `sudo -n` when the agent's user is not in the `docker` group; the
  container Shell ran a bare `docker exec` and died with "permission denied". It now uses the
  same wrapper as Logs: direct, then `sudo -n` (never a password prompt), else the plain command
  so docker's real error shows, plus a hint.
- README screenshot 06 regenerated: it still showed the old Security tab instead of
  *Sign-in & 2FA*.

## [3.5.14] — 2026-10-08 · agent (57)

### Added
- **Downloads resume after a page reload** (File System Access path — Chrome/Edge). A 40 GB
  download that died with the tab (reload, crash, closed laptop) used to vanish from Transfers and
  start from zero, because nothing remembered where the bytes were going. The job — file handle,
  host, path, size, server validator and a checkpoint — is now kept in IndexedDB, keyed by user id;
  after a reload it shows as **Interrupted — Resume / Discard**. Resume asks to write the file again
  (a browser rule: it needs a click), continues from `min(checkpoint, size on disk)`, and refuses to
  glue new bytes onto old ones if the file changed on the host: the row offers **Start over** into
  the same file instead. Chromium only commits a writable stream on `close()`, so the engine
  checkpoints by closing and reopening it (`keepExistingData` + `seek`) on a **geometric** cadence
  — each reopen copies the partial file, and a fixed 256 MiB step would cost ~160 full copies on
  40 GB; now ~12, bounded by about 3× the file size in local I/O, at the price of losing up to a
  third of the progress on a reload. Pause and a final error checkpoint too. Records expire after
  7 days, are removed on completion / Cancel / Dismiss / Discard and on sign-out. Blob downloads
  (Firefox/Safari, small files) and folder `.tgz` archives are unchanged — no file handle or no
  stable validator.
- `GET /api/hosts/{id}/fs/download` sends a weak `ETag: W/"<size>-<mtime>"` and `Last-Modified`,
  from the `fs_stat` it already did (agent unchanged); `GET /api/state` returns `user_id`.

### Fixed
- **Downloading a symbolic link** sent the link's own length as `Content-Length` (`fs_stat` is an
  `lstat`), which cut the download short or broke it. A link now streams without `Range` — the full
  target, as before 3.2.0 — and is simply not resumable.
- A file download on a 2FA host whose step-up window had expired retried a 403 eight times and ended
  in *Server answered 403*; it now opens the step-up prompt and continues. Non-retryable answers
  (404, 400, 403) fail at once with the server's message instead of after eight retries.

## [3.5.13] — 2026-10-08 · agent (57)

**Upgrade note:** an account with neither a passkey nor an authenticator code (TOTP) can no longer
open hosts marked *Require 2FA* with the password alone: enrol a factor in Settings → Sign-in & 2FA.
With SSO, the identity provider must return `auth_time` (Authentik does); otherwise set
`WEBTERM_OIDC_REQUIRE_AUTH_TIME=0`.

### Security
- **A terminal on a 2FA host now locks 60 minutes after the factor that authorised it, even
  while in use.** The step-up window had an absolute cap of one hour, but the terminal WebSocket
  looked at it only when attaching; its periodic check only revalidated the web session, and the
  idle lock measures inactivity. So a terminal kept busy (or kept alive by a script typing into
  it) stayed unlocked indefinitely, and a writable share-link guest stayed usable for as long as
  the owner kept the session alive. Each terminal now records when it was authorised (the
  opening time of the step-up window it was attached with, or its last unlock) and the 15-second
  lock sweep locks it once 60 minutes have passed, unless an attached owner has opened a newer
  step-up window on that host. The lock is the existing one — processes keep running, input and
  output are held, unlocking needs a fresh factor — and it is per terminal, so it reaches every
  attached client, guests included. The overlay says why (*"Locked: re-confirm 2FA every 60 min
  on this host"*); the `locked` WebSocket message gained an optional `reason`.
- **The account password alone no longer passes a step-up on a 2FA host.** For an account with
  neither a passkey nor TOTP, the last rung of the step-up ladder accepted the password — the
  same factor already given at login, so "Require 2FA" demanded no second factor at all. It now
  answers `403 stepup.needsFactor` (*"set up a passkey or an authenticator code (TOTP) to access
  hosts that require 2FA"*) whatever password is sent, and the UI offers a button to Settings →
  Sign-in & 2FA instead of asking for a password that would be refused. Passkey, TOTP and SSO
  re-authentication are unchanged; the password still works as a `sudo`-style re-auth where no
  2FA is involved (deploying a key to a host without Require 2FA). Turning Require 2FA on is not
  blocked, but answers with a `warning` so the UI can say you will not be able to open the host
  until you enrol a factor. `/api/state` now reports `stepup_method`
  (`passkey`/`sso`/`totp`/`none`), so the step-up prompt asks for the right factor first — a
  TOTP account on a domain install no longer gets a passkey ceremony that cannot succeed — and
  unlocking a terminal now sends the TOTP code and sees a factor enrolled after the terminal
  was opened.
- **Mutations that skipped the step-up.** Renaming a session or editing its note
  (`PATCH /api/sessions/{sid}`) now needs the step-up on a 2FA host, like the other session
  routes. Clearing the whole command history (`DELETE /api/history`) — a global, irreversible
  wipe of traces across all hosts and accounts — now needs the account password (SSO: passkey
  or SSO re-authentication) and is recorded in the audit log with the number of entries.
  Writing a history entry for a 2FA host (`POST /api/history`) now needs an open step-up window
  or an unlocked terminal on that host attached by the same account, so entries from a terminal
  in use are kept while a stolen cookie cannot plant commands in a protected host's history; a
  refusal is an opaque 403.
- **WebSocket Origin check compares the scheme.** The terminal and share WebSockets compared
  only `host:port` with `WEBTERM_PUBLIC_URL`, so an `http://` page on the same name passed as our
  `https://` origin; they now compare scheme, host and port (default ports normalised). The
  port-forward WebSocket compared only the hostname and now also requires the public scheme.
- **Deploying a key to one target now also gates the source host.** The single-target deploy
  checked a fresh factor on the target only; on a source marked Require 2FA it now needs that
  host's step-up window too, consistent with the batch and rotate paths (stable code
  `sshkey.sourceNeeds2fa`, checked before the target's single-use grant is consumed).
- **SSO step-up without `auth_time` is refused by default.** WebTerm sends `max_age=0`, and
  OIDC Core then requires `auth_time` in the id_token; without it the re-authentication was an
  unverifiable `prompt=login` that was accepted with a warning. New
  `WEBTERM_OIDC_REQUIRE_AUTH_TIME` (default `1` = refuse, with a log line telling the admin to
  configure the IdP; `0` = the previous lenient behaviour). Ordinary logins are unaffected.
- **A corrupt password hash is a wrong password, not a server error.** `verify_password` let
  argon2's `InvalidHashError` / `VerificationError` escape, so a damaged hash in the database
  turned login and re-authentication into a 500. It now returns False and logs one warning.

## [3.5.12] — 2026-10-08 · agent (57)

### Added
- **Replay links for closed-session recordings.** Showing a vendor or another team what
  happened in a session meant downloading the `.cast` and mailing it — a copy of everything the
  host printed, with no expiry, no revocation and no idea who watched it. *Share replay* in the
  player of a closed session now creates a public, read-only link (`#/replay/<token>`) that
  renders only that recording's player: mandatory expiry (1 h, 24 h by default, or 7 days),
  optional label, several links per recording. **Mask likely secrets** is on by default — the
  alert scrubber's patterns, extended with AWS / GitHub / GitLab / Slack / Stripe / Google keys,
  `sk-…` keys and JWTs, applied across the whole output stream so a secret split between two
  network chunks is still caught, with same-width replacement that leaves escape sequences and
  timing intact; it is best-effort, and the dialog warns that recordings may contain sensitive
  data. Every open is audited (client IP, truncated user agent), counted in the link list
  (opens, last opened, from where) and raises an in-app alert to the link's creator, at most
  once per link per 10 minutes; creating a link is alerted too (new alert kinds *replay link
  created* / *replay link opened*). Links are listed and revoked per link or all at once in the
  dialog and under *Share links* on the dashboard, and die on password change, account
  deletion, the global *Revoke all* and session deletion — not on logout, since a recording
  with a fixed short lifetime is not a live terminal. Security model as live shares, tightened:
  token hashed and shown once, carried in the URL fragment and an `X-Replay-Token` header (never
  in a request path or the audit log), one identical 404 for unknown / expired / revoked,
  per-IP rate limit, `no-store` + `noindex`, browser session + 2FA step-up to create. New API:
  `POST /api/sessions/{sid}/replay-links`, `GET /api/replay-links`,
  `DELETE /api/replay-links/{id}`, `POST /api/replay-links/revoke-all`, and the public
  `GET /api/replay/{meta,cast,text}`.

### Fixed
- **Unknown `/api/…` paths return 404.** The single-page fallback answered them with the app's HTML
  and status 200, so a mistyped API call looked like a success.
- **Escape closed two dialogs at once.** Every focus-trapped dialog listened for Escape on the
  document, so a dialog opened on top of another (a confirmation over a list, the replay-link
  dialog over the player) closed both. Only the topmost dialog reacts now.

## [3.5.11] — 2026-10-07 · agent (57)

### Added
- **In-app alert history.** Alerts existed only as email or webhook: on an instance without
  SMTP a sign-in from a new IP, a host going offline or a failing backup left no trace in the
  UI. Every event that is emailed (or would be) is now also stored in the gateway database and
  shown behind a bell next to the sidebar search — unread count on the badge (and in the
  button's accessible name, not only as a coloured dot), newest first, severity as icon + word,
  relative time, a link to the host when there is one, full text under *Details*, *Mark all
  read*, *Clear*, *Unread only*. Account events (new sign-in, attach from a new place,
  password / email / 2FA / passkey changes, 2FA host unlock) go to that account only; fleet
  events go to every account, each with its own read state — there are no roles, so "visible
  to admins" means visible to everyone. Last 500 per account and 30 days, pruned on insert;
  the text goes through a scrubber (tokens, `password=`, URL credentials, private keys) before
  it is stored. The badge polls a count-only endpoint every 60 s and stops while the tab is
  hidden. New API: `GET /api/alerts`, `GET /api/alerts/unread`, `POST /api/alerts/read`,
  `DELETE /api/alerts` — browser session only (automation tokens get 401), each query filtered
  on the caller's account.
- **Per-event alert preferences** (Settings → Notifications → *Alert events*, searchable, with
  a `?` help). Per account and per event type: **Email** (also covers the webhook) and **In
  app**; the defaults are today's behaviour (email on, in-app on), and only deviations are
  stored, so a new event type starts on. The email is one inbox for the whole instance, so an
  account event follows that account's choice and a fleet event is sent while **at least
  one** account wants it — one account cannot silence an alert another administrator relies
  on. **Security events always stay in the in-app history** (the toggle is locked, with the
  reason shown): turning off the alert is the first thing someone who took over the account
  would do, and the history is what remains. Their email can still be turned off, with a
  warning. API: `GET` / `POST /api/alerts/prefs`; changes are audited.

### Changed
- `email_alerts._fire` and the `notify_*` helpers take the event kind, severity, host and
  account; call sites pass the host id and the account id where they have them. Deleting an
  account now also deletes its alert history and preferences. `POST /api/alerts/read` is left
  out of the audit log (it would log every time someone reads the bell); clearing is audited.

## [3.5.10] — 2026-10-07 · agent (57)

Docker: **Logs** opens a live terminal (`docker logs -f`, with colours, search and Ctrl+C), like
Services; each running container shows CPU and memory, refreshed every few seconds. No agent change.

### Added
- **CPU and memory per container in the Docker panel.** Each running container shows CPU % and
  memory used / limit (%), coloured with the shared 70 % / 90 % thresholds (`lib/thresholds`).
  New endpoint `GET /api/hosts/{id}/docker/stats`, with the same rules as the container list
  (signed-in browser session, step-up on 2FA hosts; automation tokens get 401). It runs
  `docker stats --no-stream` through the agent's `run` op, so no agent update, and returns
  numbers, not docker's strings: docker prints memory in binary units (`MiB`, `GiB`) and network
  and disk I/O in decimal ones (`kB`, `MB`), and `--` while a container starts or stops; the
  gateway parses all of them into bytes and percents, and anything it cannot read becomes
  `null` instead of a guessed number. The panel polls every 5 s only while it is open on
  Containers and the browser tab is visible. `docker stats` samples for about two seconds and
  gets slower with many containers, so it has a 6 s timeout: past that the cards say *Stats
  unavailable* and polling slows to 30 s, instead of an error every 5 s. Results are shared
  for 3 s with one run in flight per host, so two open tabs do not double the load on the host.

### Changed
- **Docker "Logs" follows the log live, like Services "Logs".** It used to open a modal with a
  snapshot of the last 500 lines, while the button with the same name in Services opened a
  terminal following `journalctl -f`: two behaviours under one label. Docker "Logs" now opens a
  terminal tab running `docker logs --tail 500 --timestamps -f <container>`, so you get colours,
  scrollback, search (Mod+Shift+F) and Ctrl+C to stop. The snapshot modal is removed rather than
  kept as a second option: the live tab starts with the same 500 lines, and for a stopped
  container `docker logs -f` prints them and exits, leaving them in the tab's history, so the
  snapshot showed nothing the tab does not. Its endpoint (`GET /api/hosts/{id}/docker/logs`) is
  gone with it. The container id is validated with the same pattern as the other Docker actions
  and shell-quoted. Where the agent's user cannot reach the Docker socket but has passwordless
  `sudo`, the tab uses `sudo -n` (as the panel's other calls do), never a password prompt. The
  Romanian label is now "Log-uri" in both panels (Services said "Jurnal").

## [3.5.9] — 2026-10-07 · agent (57)

Search in Settings (EN and RO, diacritic-insensitive, jumps to and highlights the section),
and the Security tab split into **Sign-in & 2FA** and **Infrastructure & tokens**. The
Dashboard Security card now opens the exact section. No agent change.

### Added
- **Search in Settings.** A search box at the top of the Settings dialog (or press `/` while the
  dialog has focus and no field is focused). It searches every section by its title, its help
  text and a list of synonyms in English and Romanian ("webhook slack", "yubikey", "bearer",
  "fus orar"), ignoring diacritics, so "setari" finds "setări". Results are grouped by tab;
  choosing one (click, or arrows + Enter) opens that tab, scrolls to the section and outlines it
  briefly (a static outline under reduced motion). Escape clears the search. Settings had grown
  to eight tabs and about thirty sections, and "where is the webhook?" had become a real
  question: it sits under Notifications, inside the SMTP block. The index is
  `frontend/src/lib/settingsIndex.ts`; every section carries a `data-setting-id`, and a unit test
  fails when a section has no index entry or an entry has no section.

### Changed
- **The Security tab is split in two.** It had grown to eight sections that answered two
  different questions. **Sign-in & 2FA** / **Autentificare și 2FA** is about how *you* get in:
  connected devices, passkeys, TOTP. **Infrastructure & tokens** / **Infrastructură și
  tokenuri** is about the fleet and integrations: the agent signing key, automation tokens,
  bulk enrollment, the deploy-key policy and the command guardrail. Each section's code moved
  unchanged. Links into Settings follow: the Dashboard Security card now opens the exact section
  (2FA → passkeys, guardrail, signing key, backup → automatic backup, alerts → email alerts),
  scrolled into view, and the dot on the Settings gear opens the signing key when it is missing
  *or* locked (it used to handle only "missing"). Docs and UI messages that said "Settings →
  Security" now name the new tab. Messages written by the gateway itself (and `upgrade.sh`)
  still say "Settings → Security"; they change with the next gateway release.

## [3.5.8] — 2026-10-07 · agent (57)

One name per idea for "fleet" (Run on hosts / Agent signing key / Bulk enrollment; RO
"infrastructură"), and the sidebar logo no longer truncates. No agent change.

### Changed
- **Wording: one name per idea for "fleet".** The UI used "fleet" for two different things — all
  your servers, and the action of running one command on several hosts — and the action alone had
  five names ("Fleet run", "Run a command across multiple hosts", "Run across multiple hosts",
  "Run on multiple hosts", "Fleet console"). In Romanian "flotă" read as ships. Now:
  - the action (sidebar button, dialog title, tooltips, history label, token scope, snippet
    targets, docs) is **Run on hosts** / **Rulează pe hosturi**;
  - the key that signs agent updates is the **Agent signing key** / **Cheia de semnare a
    agenților** (was "Fleet signing key" / "Cheie de semnare a flotei");
  - group-token onboarding is **Bulk enrollment** / **Înrolare în masă** (was "Fleet enrollment
    (bulk onboarding)" / "Înrolare de flotă (onboarding în masă)");
  - the whole set of servers stays **fleet** in English and becomes **infrastructură** in
    Romanian.

  Only visible text changed: i18n keys, routes, API values (history source `fleet`, token scope
  `run`) and behaviour are the same. `docs/FLEET.md` keeps its file name; its headings are now
  *Run on hosts*, *Saved commands* and *Bulk enrollment*, with the old anchors
  (`#saved-fleet-commands`, `#fleet-scale-onboarding`) kept so existing links still land.

### Fixed
- **Sidebar logo no longer truncated to "WebT…".** Next to the six header buttons the word
  didn't fit at the default 288 px width, and never on phones (44 px touch buttons). The mark
  is always shown; the word appears only when it fits (a CSS container query on the header).
  The button keeps its accessible name and stays at least 32 px (44 px on touch).

## [3.5.7] — 2026-10-07 · agent (57)

A design system: one type scale, three corner radii, shared status colours for both themes,
shared Button/IconButton/Badge/EmptyState/ErrorState/Card components, SVG icons instead of
emoji, and the light theme finished on the host page. Nothing changes functionally. No agent change.

A design system under the whole UI. **Nothing changes functionally**: every button, route,
keyboard shortcut and text does what it did; the screens look more consistent, and the light
theme (Aurora) is finished.

### Changed
- **One type scale, nothing below 11px.** The UI used 12 hand-picked sizes (`text-[9px]` …
  `text-[22px]`), 49 of them under 11px, which is unreadable on 1× screens and below Apple's 11pt
  minimum. All 348 uses now sit on a scale defined in `tailwind.config.js`: `text-2xs` (11px, the
  floor), `xs` 12, `compact` 13, `sm` 14, `base` 16, `lg`, `xl`, `display` 22, `2xl`, `3xl`. Labels
  that were 9–10.5px are now 11px. The only exception is the session thumbnail on the host page,
  an `aria-hidden` picture of a terminal screen.
- **Three corner radii.** Nine radius variants were used for the same kinds of elements (a primary
  button was `rounded`, `rounded-lg` or `rounded-xl` depending on the screen). Now controls are
  6px (`rounded-md`), cards, menus and popovers 12px (`rounded-xl`), dialogs 16px (`rounded-2xl`).
- **SVG icons instead of emoji.** About 170 emoji and Unicode glyphs were used as icons (🔌 🩺 👁
  🔔 ⚠ ✕ ✓ ☰ ⛶ ⌨ ▶ ▸ ⇅ 🕒 📁 …). They rendered differently on every OS, were missing on some
  Android builds and in headless Chromium, and sat badly next to the line icons. They are now SVG
  icons from `Icons.tsx`, in the same style: the status bar (clock, folder, latency), the session
  toolbar (menu, commands, fullscreen, close split, copied), the host page (menu, serial,
  diagnostics, AI tools, play, viewers), the sidebar (alerts, wake, warnings, the host menu), every
  close button, the diagnostics journal, fleet run, files, git, services, transcripts, toasts and
  the idle lock. Content keeps its characters: the © lines, arrows that are notation in a sentence,
  key names in keyboard legends and on the keybar, and all translated texts.
- **Shared components.** `Button` (primary / secondary / danger / ghost, three sizes, loading),
  `IconButton` (an accessible name is required), `Badge`, `EmptyState`, `ErrorState` (the
  "could not load" state; `LoadFailed` now uses it) and `Card`, in `components/ui/`. The sidebar,
  session toolbar, host page, Dashboard, Settings, files panel, transfers and about 50 dialog
  buttons use them, so the same "Save" looks the same everywhere. Primary buttons no longer
  lighten on hover (white on the lighter indigo fell to 4.47:1).
- **One set of threshold colours.** The CPU gauge and the sparkline under it showed the same 70/90%
  thresholds in two different greens and reds. `lib/thresholds.ts` is now the single source for
  the gauges, the sparklines and the toolbar load ring, with chart colours that keep 3:1 on both
  themes.
- **Semantic colour tokens.** `--ok`, `--warn`, `--danger`, `--info`, `--accent` (and chart
  `--viz-*`) are CSS variables with values for both themes, exposed to Tailwind as `text-ok`,
  `bg-danger/10` etc. The existing `.wt-good` / `.wt-warn` / `.wt-danger` classes read them, which
  replaces 13 per-zone colour overrides. On Aurora the green and info blue are a shade darker, so
  they keep AA on tinted badges.

### Fixed
- **Aurora: the host page is light.** It was rendered in the forced-dark palette of the terminal
  area, so choosing Aurora gave a white sidebar next to a black host page. It now follows the
  theme, like the Dashboard; the session previews on it stay dark. The terminal area itself (tabs,
  session toolbar, terminal, status bar, session drawers) stays dark in both themes on purpose —
  see `docs/design/DESIGN-SYSTEM.md`.
- **Aurora contrast.** Status chips and badges that used dark-theme-only colours (the agent update
  badge, the "update blocked" chip, OS-update chips, the diagnostics journal, the changelog's
  current version and inline code, link hovers) now use the semantic tokens and pass AA on both
  themes.

### Added
- **`docs/design/DESIGN-SYSTEM.md`**: the tokens, the components, when to use which, and the
  do/don't for icons and sizes.
- **A regression guard** (`frontend/src/design.guard.test.ts`, runs with the unit tests and
  `npm run lint`) fails on arbitrary `text-[Npx]` sizes, radii outside the scale, and emoji or
  icon glyphs in `.tsx` files, with an allowlist for the deliberate exceptions.

## [3.5.6] — 2026-10-07 · agent (57)

The file editor moves to monaco-editor 0.57 in a slim build: opening a file downloads about
3.4 MB instead of up to 9.8 MB. No agent change.

### Changed
- **The file editor is a slim Monaco build on monaco-editor 0.57.** 3.5.3 held monaco back on
  0.52 because 0.57 changed its package `exports` (`./*` → `./esm/vs/*.js`), so the old
  `monaco-editor/esm/vs/...` imports stopped resolving and the build failed. Instead of only
  fixing the import paths, the editor no longer imports `monaco-editor` whole: it imports the
  editor API (`monaco-editor/editor/editor.api`), only the features you use on a config file,
  and only the basic syntax highlighters for what a sysadmin edits on a host.
  - **Languages:** shell, YAML, JSON/JSONC, INI (also systemd units, `.env`, `.conf`, `.cnf`,
    `.properties`), TOML, Dockerfile, nginx, Python, JavaScript, TypeScript, SQL, XML, HTML, CSS
    (also SCSS/Less), Markdown, Go, Rust, PHP, Ruby, Lua, Perl, PowerShell, C/C++, Java and HCL
    (Terraform). Monaco has no basic highlighter for JSON, TOML or nginx, so WebTerm ships small
    ones of its own. Anything else opens as plain text.
  - **Language detection** works from the full path, not just the extension. It recognizes
    well-known names (`Dockerfile`, `Containerfile`, `Makefile`, `.bashrc`, `.zshrc`, `.env.*`,
    `Gemfile`, `Cargo.lock`…), treats everything under `/etc/nginx/` as nginx (so
    `sites-available/default` is highlighted even without an extension), and falls back to the
    shebang (`#!/usr/bin/env python3`) or an `<?xml` header. The rules live in
    `lib/editorLang.ts` and have unit tests. `Makefile` uses the shell highlighter, because Monaco
    has none for make.
  - **Features kept:** find/replace, folding, bracket matching, multi-cursor, comment toggling
    (`Ctrl+/`), go to line (`Ctrl+G`), the command palette (`F1`), the context menu, line
    operations (move/copy/delete lines, sort, trim), word navigation, smart select and the
    read-only notice. **New:** `Alt+Z` toggles word wrap, also available from the context menu
    and `F1`.
  - **The trade-off: no language-service autocompletion or validation any more.** The
    TypeScript, CSS, HTML and JSON language services and their workers are gone. That means no
    IntelliSense on `.js`/`.ts`, no JSON schema validation, and no CSS/HTML completion or error
    squiggles. The word-based suggestion popup is also gone (it only offered words that were
    already in the file). For an editor whose job is fixing a config on a server, highlighting
    is what matters, and `ts.worker` alone was 5.9 MB. Only `editor.worker` is still bundled.
  - **Sizes** (`vite build`; gzip at level 6, which is what the gateway serves):

    | | before (0.52, full) | after (0.57, slim) |
    |---|---|---|
    | FileEditor chunk | 3.34 MB (859 KB gz) | 3.15 MB (818 KB gz) |
    | FileEditor CSS + codicon font | 214 KB (65 KB gz) | 283 KB (95 KB gz) |
    | editor.worker | 232 KB (71 KB gz) | 276 KB (83 KB gz) |
    | ts / css / html / json workers | 5.9 / 1.0 / 0.67 / 0.36 MB | — |
    | **opening a `.ts` or `.js` file** | **9.8 MB (2.4 MB gz)** | **3.4–3.7 MB (≈0.92–1.0 MB gz)** |
    | opening a `.json` file | 4.2 MB (1.1 MB gz) | same as any other file |
    | opening a config (`.yaml`, `.conf`, `.sh`) | 3.8 MB (1.0 MB gz) | 3.4–3.7 MB (≈0.92–1.0 MB gz) |
    | all built assets (whole app) | 14.5 MB | 5.9 MB |

    The worst case (any JS/TS file) is 62% smaller, and the image is 8.6 MB lighter. A config
    file did **not** get much cheaper: the editor core itself (`editor.api` with no features or
    languages) is ~2.8 MB minified in 0.57. Its widget, text model, view, quick-input and
    diff-engine code is not split into optional modules. The features above add ~0.38 MB. The
    goal of "well under 3 MB raw" for the first open is therefore not met: it is ~3.4 MB, plus
    the 276 KB worker in the rare case that a feature asks for it. The slim setup never starts
    the worker during normal editing. Over the wire (gzip) it is ~0.9–1.0 MB. Getting further
    would mean stubbing Monaco internals (the diff editor, the GPU renderer) through bundler
    aliases, which would break silently on the next Monaco minor, so it was not done.
  - **CSP:** the gateway's policy has no `worker-src`, so workers fall back to
    `script-src 'self'`. The worker is a same-origin file under `/assets/` (no `blob:`, no CDN),
    so it is allowed. A new e2e check loads it under the real CSP and fails on any violation. A
    second new check opens a `.yaml` file and confirms that it is highlighted.
- **The mobile audit now opens the file editor from the phone Files sheet**, on every phone
  profile. It checks that the dialog fits the screen, that there is no horizontal scroll, and
  that a `.yaml` file renders highlighted. Until now no gate had checked the editor on a phone.
  Adding the step surfaced three problems:
  - **Monaco's screen-reader live region sat off-screen.** Monaco creates
    `.monaco-aria-container` once per page, directly in `<body>`, and keeps it for the page's
    lifetime. It is a singleton: removing it when the editor closes would silence announcements
    in the next editor. Its own CSS pushes it to `left:-999em`, so after the editor had been
    opened once, every later screen had an element outside the viewport. It is now styled like
    `.sr-only`: a clipped 1×1 px box inside the viewport, still in the accessibility tree.
  - **Closing the editor less than a second after opening it threw JS errors.** The errors
    were Monaco's intentional cancellations (`Canceled: Canceled`), which ended up as unhandled
    promise rejections. The editor now silences exactly that error and nothing else.
  - **The audit lost the Files button on the iPhone landscape profile.** This was a test bug,
    not a UI bug. The app's own tooltip layer moves a button's `title` into a data attribute
    while a *mouse* hovers it. Playwright clicks with a mouse even on an emulated iPhone, and
    leaves the pointer parked on the button. On the third opening, the toolbar Files button
    therefore had no `title`, and the audit's `button[title=…]` selector waited for nothing.
    Real touch input never triggers that tooltip. The audit now selects toolbar buttons by
    `aria-label`. It also picks the toolbar or "More" path using the same 640 px breakpoint
    as the UI, instead of a non-waiting `isVisible()`.
- monaco-editor 0.52.2 → 0.57.0 (it now depends on `dompurify` and `marked`, which are bundled
  into the editor chunk). Dependabot has no ignore rule for monaco, so future 0.57.x/0.5x
  minors arrive as normal PRs.

## [3.5.5] — 2026-10-07 · agent (57)

Phone experience, a host-offline card in the session view, and file-manager upgrades
(multi-select, folder downloads through Transfers, server-side copy to another host).
No agent change, so no fleet update.

The phone is where "your sessions, anywhere" was weakest — every external UI review said so.
Three phone fixes, plus a "host offline" card in the session view. Then the file manager grows up:
multi-select with bulk download/delete, folder downloads as real Transfers jobs, and copying files
from one host to another through the gateway. Gateway + frontend only; **no agent change**, so no
fleet update (agents stay at 57).

### Changed
- **Session panels are full-screen sheets on phones.** Files, Git, Forwards, Docker, Services,
  Toolbox, AI tools and Commands were desktop side drawers: on a 390 px phone you got a
  panel squeezed beside a terminal sliver, both unusable. Below 640 px (and on a phone in
  landscape) they now cover the screen, with a sticky **← Terminal** button and the panel title
  on top, notch/home-bar safe areas respected, the page behind locked, and list scrolling that no
  longer triggers pull-to-refresh. The **Android back button / swipe-back closes the panel**
  instead of leaving WebTerm: opening a sheet adds a history entry with the same URL, so the
  `#/s/…` routes are untouched. Done once, in the shared drawer hook, for all eight panels.
  Tablets and desktops are unchanged.
- **All tabs, one tap away.** The tab bar scrolls sideways with ~150 px tabs, so a phone showed
  two or three and gave no hint there were more. A tab-count button now sits at the end of the
  bar (always on phones, elsewhere whenever the tabs overflow) and opens a list of every open tab
  with its host, live / closed / lost state and new-output dot; tap to switch, or close a tab
  (the session keeps running). Keyboard: a proper menu with arrow keys, Home/End and Escape.
- **The touch key bar has two rows.** Its single scrolling row hid everything right of `PgDn`.
  Row 1 holds what you always need (`Ctrl`, `Alt`, `Esc`, `Tab`, arrows), row 2 the rest (paste,
  `^C` `^D`, `| / - ~`, Home/End/PgUp/PgDn, …). On short screens (phone in landscape) it collapses
  to row 1 plus a toggle, remembered per device. Key sequences and the Ctrl/Alt latch are
  unchanged; the terminal re-fits when the bar changes height. See
  [docs/SHORTCUTS.md](docs/SHORTCUTS.md#touch-key-bar-phones-and-tablets).

### Added
- **A "host offline" card inside the session.** When the agent of an open session's host
  disconnected, the only signal was "Host offline — reconnecting" in the 11 px status bar (hidden
  entirely in compact landscape), and the terminal silently stopped echoing. Wake-on-LAN and
  Diagnostics lived in the sidebar's ⋯ menu, where nobody looks mid-session. Now a non-modal card
  sits at the top of the terminal: **offline since HH:MM** and for how long, the **reason** when
  the gateway knows it (agent uninstalled, refused as relocated/cloned, restarting for an agent
  update, or the disconnect reason from the connection log; never guessed), and **Diagnostics**,
  **Wake** (same rule and endpoint as the sidebar, now one shared helper), **Open host page** and
  **Dismiss** (until the next outage). It never takes the keyboard focus. When the agent is back
  it disappears and a short "back online" confirmation fades out (aria-live). Jump targets name
  their parent's agent; direct SSH/telnet get a "Connection lost" variant with **Reconnect** for
  telnet. Pop-out windows get the same card; shared (guest) links show none. Frontend only.
  The real-agent E2E now stops and restarts the agent mid-run (169 checks) to prove the card
  appears, dismisses, clears, and that the tmux session streams again afterwards. See
  [docs/HOSTS.md](docs/HOSTS.md#when-a-host-goes-offline-mid-session).
- **Multi-select in the Files panel.** Acting on ten files meant ten hovers and ten confirmations.
  Rows now have checkboxes, with Shift+click ranges, Ctrl/Cmd+click toggles, Space / Shift+↑↓ /
  Ctrl+A / Escape on the keyboard, long-press to start selecting on phones, and a **Select all**
  that selects only what the filter shows (selecting rows you cannot see is how bulk deletes go
  wrong). A selection bar offers **Download** (one Transfers job per item; with the File System
  Access API you pick a folder once), **Delete** (one confirmation with the count, the first names
  and whether folders are deleted recursively; failures reported per item) and **Copy to host…**.
  The selection model is a pure, unit-tested lib. Double/triple-click and drop-on-folder keep
  working. See [docs/TRANSFERS.md](docs/TRANSFERS.md#multi-select-in-the-files-panel).
- **Folder downloads go through Transfers.** The `.tgz` of a folder was a bare link: no progress, no
  cancel, and a failed `tar` showed up as a nameless failed download. It is now a Transfers row:
  *preparing the archive on the host…*, then bytes received (the size is unknown up front, so no
  fake percentage), Cancel (the temp archive on the host is deleted), the server's error, and Retry
  — which restarts, because an archive built on the fly cannot be resumed (the row says so). See
  [docs/TRANSFERS.md](docs/TRANSFERS.md#folder-downloads-tgz).
- **Copy files to another host, server-side.** Moving a file between two of your hosts meant
  downloading it to the device you happen to hold and uploading it again — over a phone link, twice.
  `POST /api/fs/copy` now streams it agent → gateway → agent: the source is read with `fs_read`, the
  destination written through the resumable-upload machinery (in-order blocks, binary frames, CRC-32
  checked before the atomic rename), with a bounded queue so the gateway holds a few chunks per file,
  never the file. Skip / overwrite / keep both (`name (1).ext`), cancel (the destination temp is
  removed, finished files stay), per-file errors, a copy row in the Transfers widget, step-up on
  **both** hosts, cookie only, audited. Copying within one host is allowed. **Limits:** files only —
  folders need an agent `chmod` to keep executable bits and come with the next agent update (they
  did: agent 58, see [Unreleased]); at most
  1000 files per job; special files refused; permissions and ownership are the destination's; jobs
  live in gateway memory (a restart loses running jobs). Tested hermetically with two fake agents
  (`tests/fs_copy_test.py`, 92 suites) and end to end with a second real agent in the smoke container
  (`fs-test.sh`); the E2E (179 checks) covers bulk download, the folder job and a same-host copy
  through the dialog. See [docs/TRANSFERS.md](docs/TRANSFERS.md#copy-to-another-host).

### Fixed
- **Live-sessions badge contrast on Aurora.** The green "N live sessions" count on a sidebar host
  row measured ~4.2:1 on the selected row (below AA at 10 px). The axe gate only caught it once
  the scanned host had live sessions while selected; light themes now use a darker green (~6:1).

## [3.5.4] — 2026-10-07 · agent (57)

Five features the product owner picked from the UI reviews, built one at a time, each
with its own tests, plus two fixes. No agent change, so no fleet update.

### Added
- **Export and import hosts as CSV.** Moving a set of hosts to another gateway meant
  re-typing every one; there was no way to get the list out, or into a spreadsheet and back.
  Export from a folder header in the sidebar or from **Add host → Import CSV → Export hosts…**
  (select by host, folder or tag); import from the new **Import CSV** mode in Add host, with a
  preview that marks each row new / agent (pending) / exists / error before anything is
  created. **No secrets are ever in the file** (no passwords, keys, enrollment or agent
  tokens, host-key pins or share links), formula-looking cells are neutralised against CSV
  injection, and every imported row goes through exactly the validation of Add host — the
  two now share one function — with duplicates skipped by the server. Agent hosts come back
  pending, each with its own install command: a group link cannot attach to hosts that
  already exist. See [docs/HOSTS.md](docs/HOSTS.md#export-and-import-csv).
- **A Security card on the Dashboard** answers "is everything OK right now?" in one glance:
  your 2FA, active share links, the command guardrail, the signing key, hosts requiring 2FA,
  backups, alert channels and agent versions. It used to take four trips through Settings and
  the sessions, and nothing listed the live share links. Every row opens the place where you
  fix it. The card collapses to one line when everything is OK and opens itself when something
  needs attention. TLS expiry is deliberately not a row: the certificate is served by Traefik,
  outside the app, and the gateway cannot see it (the host-side `webterm-cert-check` timer
  does). See [docs/SECURITY-SUMMARY.md](docs/SECURITY-SUMMARY.md).
- **Share-links inventory**: every active link in the fleet, with who created it, read-only or
  writable, expiry and how many guests are connected now, plus per-row **Revoke** and
  **Revoke all**. Revoke all asks for the account password (SSO: a fresh re-authentication),
  disconnects every guest, is audited and sends a security alert. The link URL is never shown
  again: only a hash of its token is stored. Links on 2FA hosts are counted but described
  only while that host is unlocked, like the session list.
- API: `GET /api/security/summary`, `GET /api/shares`, `POST /api/shares/revoke-all`, all
  browser-only (automation tokens get 401).
- **Fleet saved commands are now snippets, stored on the gateway.** They lived only in the
  browser's localStorage, so a command saved on the laptop did not exist on the phone, and
  the terminal's snippets and the fleet's saved commands were two lists for one idea. A saved
  fleet command is now a snippet that can carry **target tags**: picking it selects the online
  hosts with any of those tags and says how many matched; you can still change the selection.
  `{{param}}` placeholders work in the fleet console too. Save offers "remember target tags"
  from the selected hosts; rename and delete edit the snippet itself. Snippet editors (Alt+S,
  Toolbox → Library) show and edit the tags. On first opening the fleet console, commands
  saved in that browser are uploaded once (deduplicated by command); the local copy is
  removed only after all of them made it, so a failed upload is retried next time. See
  [docs/FLEET.md](docs/FLEET.md#saved-fleet-commands).
- API: `/api/snippets` accepts and returns an optional `targets` (`{"tags": [...]}` or
  `null`). Old clients keep working: a PATCH without `targets` leaves them unchanged, and old
  rows list `targets: null`. Tags are normalised like host tags; more than 20 is a 400
  (`snippet.tooManyTags`), a malformed value a 400 (`snippet.badTargets`). Still
  browser-only: automation tokens get 401.
- **Test connection in Add host and Edit host** (SSH, SSH-jump, Telnet, Telnet-jump). A wrong
  port, user or password used to surface only at the first connection, after the host was
  saved. The test runs the gateway's real dial (through the via agent's tunnel for the jump
  types), stops after the login and closes everything; it saves nothing. The result is shown
  per stage (TCP, SSH greeting, host key with its SHA256 fingerprint, authentication), with the
  same messages you get when connecting, and the failing field gets the focus. After a
  successful test the button reads **Save (verified)** and the saved host is **pinned to the
  host key the test saw**, instead of trusting whatever answers the first connection. The
  server accepts only the key its own test saw for that target in the last 10 minutes, so a
  client cannot pin a key of its choosing, and an existing pin on the same target can still
  only change through the host-key alarm. The test can reach any address the gateway can, so
  it is browser-only, capped at 10 seconds and 10 tests a minute per account, refuses the cloud
  metadata address (also when a name resolves to it), and is audited without the credential.
  See [docs/HOSTS.md](docs/HOSTS.md#testing-a-connection).
- **Generate a key for this host, before saving it.** With SSH or SSH-jump and key
  authentication, Add host (and Edit host) creates an Ed25519 key pair on the gateway, keeps the
  private key encrypted in the vault and shows the public key with the exact command to run on
  the target. Test connection uses it; saving makes it the host's stored key. An unused key is
  deleted after an hour, and only the account that generated it can attach it. Before, key
  generation existed only after saving, in Edit host. SSH-jump hosts can now use key
  authentication from the form too.
- API: `POST /api/hosts/test` (`{ok, stages: [{id, ok, ms, code, vars, detail}], hostkey}`),
  `POST /api/hosts/ssh-key/pending`, and `pin_hostkey` / `pending_key_id` on host create and
  update. All browser-only (automation tokens get 401).

### Changed
- `POST /api/hosts` now refuses an empty name (`host.nameRequired`), a port outside 1–65535
  (`host.badPort`) and an SSH auth method other than password/key (`host.badAuthMethod`).
  They were accepted and produced hosts that could never connect; the CSV import made the
  gap easy to hit.
- **The paste picker (`Mod+Shift+V`) now shows one clipboard history shared by every terminal
  in the window.** It used to keep a separate list per terminal, so something copied in one
  tab was missing from the picker in the next one, which is the usual reason to open it. The
  history holds the last 10 copies, newest first (a re-copy moves the entry to the top). Each
  entry shows where it came from and how old it is ("emaildb · 4 min ago") and expires 1 hour
  after it was last copied. Each entry has a ✕, and the picker has a **Clear history** button.
  The history stays in memory only, never in browser storage, because it often holds
  passwords and tokens. It is lost on reload and cleared on idle-lock and on logout or an
  expired web session. Pop-out windows keep their own history. Paste-and-run still holds
  back the Enter when a line matches a guardrail rule.

### Fixed
- **A key generated in Edit host broke the connection to that host.** `/ssh-key/generate`
  stored the bare private key while every reader expected the JSON credential format, so
  connecting failed with a server error, and **Show public key** failed on every pasted key for
  the opposite reason. Both formats are now read, and new keys are stored like any other
  credential.
- **Pausing an upload could take effect only after the in-flight slices finished.** A pause
  pressed while the next slices were being read and checksummed missed them, so they were
  still sent. On a slow machine that delayed the pause by up to a slice's transfer time. This
  was also the root of the last e2e check that failed only in CI: the stuck pause test kept
  the shell busy, which then failed the next check (the special-characters file). Pause and
  cancel are now checked right before each slice is sent.

## [3.5.3] — 2026-10-06 · agent (57)

Fixes from four external UI reviews, each claim checked in the code first (34 of 34 confirmed),
plus the rest of the 3.5.x backlog. No agent change, so no fleet update.

### Fixed: phones and tablets
- The phone ⋯ menu now has **Docker, Services and Toolbox**; they used to be unreachable below
  640 px. **Saved commands** opens as a bottom sheet (on phones the menu item and Alt+S used to
  do nothing).
- **Who's connected** works at every width: 👁 N in the header (it stays visible on a
  landscape phone), a "Connected (N)" item in ⋯, and a bottom sheet on phones. **Kicking a
  viewer asks for confirmation.**
- **The keybar shows on every touch device**, tablets included (before, only below 768 px).
  It adds **Alt** (latched like Ctrl), **Home/End/PgUp/PgDn** with real terminal sequences, and
  modifier codes on the arrow keys. A latched Ctrl/Alt is clearly highlighted.

### Fixed: safety
- **Fleet run:**
  - starts with **no hosts selected** ("Select all (N)" is one click);
  - has a **timeout** field (1–300 s);
  - has a **Stop** button that stops dispatching further hosts;
  - no longer sends `confirmed: true` without a human confirming. If the guardrail rules failed
    to load, server-side confirm rules used to be skipped.
- **Pop-out windows get the guardrail and step-up.** Before, a popped-out terminal had no
  guardrail at all, and its password prompt was an unmasked `window.prompt`.
- **The guardrail's block strip and confirm dialog name the rule** (`/pattern/`). A declined
  confirm shows a neutral "Cancelled — not run" in Git, Docker and Services. Before, Git showed
  a red error and the others showed nothing.
- **Share links:**
  - after a reload the owner still sees that a link is live (read-only/writable, expiry) and can
    revoke it, through a new authenticated `GET /api/sessions/{sid}/share` that never returns
    the URL;
  - Revoke clears the link only when the server actually revoked it.
- **Turning off TOTP or deleting the last passkey** now says what happens to hosts that
  require 2FA.
- **Recovery codes** can be copied or downloaded as .txt.
- **A shield on the sidebar row** marks hosts that require 2FA.

### Fixed: the UI said something untrue
- The walkthrough no longer promises files and serial on SSH hosts, and no longer says "?
  works any time".
- The SSH tip no longer promises persistent sessions. SSH sessions end when the gateway
  restarts; the 3.5.1 wording was wrong.
- The README diagram no longer shows Files over SSH.
- The sidebar empty state pointed at a "+ host" button that didn't exist; it now has a real
  Add host button.
- Smaller text fixes:
  - "Password SSH" in the add-host form;
  - "● ● online" in Diagnostics;
  - untranslated online/offline on the host page;
  - Romanian labels in the English Toolbox library.

### Changed
- **Load failures say so.** Toolbox, History, Devices and Audit show "Couldn't load — Retry"
  instead of an empty list. The ten "error" fallbacks are real sentences.
- Silent failures now show a toast: rename, note save, share revoke.
- **Names and icons:**
  - the host tab "Databases" is now **Toolbox**;
  - Diagnostics is spelled the same everywhere;
  - buttons use sentence case;
  - Rename has its own icon (not Edit's pencil), and Share has its own (not Links' chain);
  - the Commands button reads ❯N instead of ⌘N.
- **Host page:** each session row has an **Open** button.
- **Update pill:** says "Update available: X".
- **"Stop session…"** is a labelled item in ⋯, and the confirm says that closing the tab keeps
  the session running.
- **Settings keeps unsaved edits** when you switch tabs.
- Text the server writes into the terminal (lost-output marker, history seam) is in English.

### Dependencies and CI
- uvicorn 0.54.0, webauthn 3.0.1, PyJWT 2.15.1, websockets 16.1.1, typescript-eslint, globals,
  Playwright 1.63.0 everywhere, and the node image digest. Lockfiles were regenerated (the
  Dependabot PRs had stale lockfiles). monaco-editor stays on 0.52: 0.57 moved its exports and
  breaks the build, so the migration is planned with the 3.6 editor work.
- **The E2E flakiness had two causes, both in the test setup:**
  - a retry couldn't start its agent, because of the agent's single-instance lock, and then
    tested a host that had no agent;
  - CI ran the browser on the runner instead of in the Playwright image that ci-local uses.
  Both are fixed. A failed run now posts its FAIL lines and the agent log as public
  annotations.

## [3.5.2] — 2026-10-06 · agent (57)

The rest of the 3.5.x backlog, including the agent items, so we didn't jump to 3.6. **Agent 57:**
every host updates its agent on reconnect. Hosts with open sessions defer the restart; force
it from the host card.

### Added
- **Full history in the terminal scrollback.** Opening an existing tmux session used to show
  only tens to hundreds of lines, or none. The browser got only the last 256 KiB of the raw
  stream, and tmux scrolls with a scroll region, which xterm never moves into its scrollback.
  The agent now reads the session's real history from tmux (`capture-pane`, with colours,
  compressed, capped at 1 MiB). The scrollback is filled up to 10000 lines on desktop and
  3000 on mobile, the same on a resume after a background tab. A dim line marks where the
  live replay starts; the few lines just below it may repeat. The commands panel works as
  before. Streams without tmux (pty, telnet, serial, closed sessions) replay 2 MiB on
  desktop instead of 256 KiB. Older agents fall back silently to the previous replay.
- **"Starts at boot" per host.** The agent reports whether it comes back after a reboot
  (systemd user unit with linger, a cron `@reboot` line, or nothing). Host overview shows
  it with an Enable/Disable button, and the sidebar warns when a host won't come back.
  Enabling never kills the running agent. When linger needs root, the UI says so.
- **Test webhook** button in Settings → Notifications.
- `WEBTERM_SIGNING_AUTOGEN=0`: skip generating a fleet signing key on first boot, so an
  offline build-time key can be used on a new install.

### Security
- **Guardrail on panel actions.** Services start/stop/restart, Docker start/stop/restart and
  Git add/reset/restore/commit now go through the same server-side check as `/run`, on the
  equivalent shell command, and the panel asks on a `confirm` rule.
- **Guardrail in the terminal.** Shift/Ctrl+Enter and Ctrl+J are checked like Enter. A
  multi-line paste with a guarded line is held back. Paste-and-run pastes without the Enter.
- **Guardrail patterns** that the browser can't compile are refused at save, because the
  terminal would silently skip them.
- **Changing the account password or email sends a security alert.** The alert module had
  promised it from day one, but nothing called it.

### Fixed
- **SMTP on port 465** (implicit TLS) works. It used to wait for a plaintext banner and time
  out.
- **`credential_policy`:** an unknown value is refused (400). It used to be stored and then
  read inconsistently.
- **Agent:** in tmux mode, every session after the first saw the first session's
  `WEBTERM_SESSION` (and `TZ`). They are now passed with `new-session -e` (tmux ≥ 3.1).
- **Agent:** the dead ops `list`, `detach` and `serial_close` were removed. `info` lists the
  `run` and `selftest` subcommands.

### CI
- Every action is on its Node 24 release, pinned by SHA (CodeQL moved off a floating `@v3`).
- Runners are pinned to `ubuntu-24.04` ahead of `ubuntu-latest` becoming Ubuntu 26
  (2026-10-19).
- The E2E step posts its FAIL/[diag] lines as public annotations, and e2e waits for the test
  agent before checks that need it.

## [3.5.1] — 2026-10-06 · agent (56)

A "what we show is what we deliver" pass: every hint, doc and claim was checked against the
code, in both directions. No agent change (AGENT_VERSION stays 56), so no fleet update.

### Security
- **The login lockout counted the proxy's IP, so all users shared one counter.** Since 3.3.0,
  `X-Forwarded-For` is believed only from `WEBTERM_TRUSTED_PROXY_CIDRS`, but no installer set
  it. Behind Traefik/Caddy every client looked like the proxy: 5 bad logins from anyone locked
  out everyone, the audit showed the proxy's IP, and new-IP alerts never fired. New
  `WEBTERM_TRUSTED_PROXY_HOSTS` names the proxy by its compose service name (resolved through
  docker DNS, cached 60 s, fail-closed). The compose files default it to `traefik` / `caddy`, so
  upgrading fixes existing installs with no `.env` change.
- **Guardrail: `block` rules now win over `confirm` rules regardless of order.** The first
  matching rule used to win, so a broad `confirm` (`^rm`) listed above a `block`
  (`rm -rf /`) let `POST /run` with `confirmed: true` through. Server and browser both fixed.

### Added
- **A `?` next to every setting that needs explaining.** Click it (it works on touch) and a
  popover says what the setting is for, gives a copyable example where useful, and links to the
  documentation **for the version you run**. It is in 19 places: tokens, guardrail, signing key,
  enrollment groups, deploy-key policy, SMTP, webhook, resource alerts, forward domain, SFTP/FTPS
  backup, OS-updates badge, tags, 2FA step-up, credential policy, install-link TTL, AI tools,
  Toolbox and forwards SSO. A test checks that every link points to an existing heading.
- **New guides:** [HOSTS](docs/HOSTS.md), [AUTOMATION-TOKENS](docs/AUTOMATION-TOKENS.md),
  [ALERTS](docs/ALERTS.md), [GUARDRAIL](docs/GUARDRAIL.md), [AI-TOOLS](docs/AI-TOOLS.md).
- **"Forget" stored credentials** in Host overview. `POST /api/hosts/{id}/forget-credentials`
  had existed since F-05 with no button. It asks for confirmation, your password, and step-up on
  2FA hosts.
- **About: a "give it a star on GitHub" card.**

### Fixed: the UI said something the code doesn't do
- Tokens: `read` never included the audit log, which is cookie-only on purpose.
- Resource alerts also go to the webhook, not only to SMTP. The SMTP hint listed 2 of about 15
  alert events.
- The guardrail is always enforced on fleet runs and tokens, not only with shell integration.
- The SSH-host tip promised a file browser and a serial console, which are agent-only. The
  sidebar no longer offers Files on SSH/telnet hosts, where it failed with "host offline".
- Host 2FA is a step-up (passkey, SSO, password or TOTP), not passkey-only.
- The reinstall dialog said "expires in 24h"; the server grants 1 hour.
- The command palette matched only English keywords, so searching "setări" found nothing. It
  now matches the translated labels, diacritic-insensitive.
- The `?` cheatsheet and SHORTCUTS.md now list the gestures nobody could find (right-click /
  long-press terminal menu, Ctrl+Shift+C, Shift+Enter in search, Mod+S, Mod+Enter, split
  divider keys, double-click).
- Toolbox history times follow the timezone chosen in Settings. Remaining hardcoded English
  strings are translated. Romanian now uses comma-below ș/ț everywhere.

### Docs
- README/SECURITY/THREAT-MODEL and the guides were corrected against the code:
  - the setup token lives in `/data/setup-token` and is no longer printed in the logs
  - the signing key is auto-generated on first boot, with steps to replace it
  - `backup.sh` refuses unattended plaintext backups
  - transfers appear in the floating widget
  - the Cloudflare token lives in `secrets/`
  - the Toolbox has four tabs and the vault is Fernet
- Env vars that existed but were undocumented: `TRUSTED_PROXY_HOSTS/CIDRS/HOPS`,
  `TRUST_CF_IP`, `ARCHIVE_DAYS`, `CLOSED_ARCHIVE_DAYS`, `TRANSCRIPT_MAX/KEEP_BYTES`,
  `UPDATE_REPO`, the `*_FILE` secret convention, and the agent-side `WEBTERM_INSTANCE_ID` and
  `WEBTERM_SESSION`.

## [3.5.0] — 2026-10-06 · agent (56)

Frontend only, no agent change (AGENT_VERSION stays 56). The 3.4.0 tag never published an image
(GitHub Actions could not assign a runner during an incident), so 3.5.0 is the first image that
includes the 3.4.0 features below.

### Added
- **AI tools: a manager for Claude Code's config files.** A new panel, opened from the terminal's
  right-click menu ("AI tools") or the host page's "AI tools" tab, lists, creates, edits and deletes
  the files coding harnesses read, at their real locations: `CLAUDE.md`, subagents
  (`.claude/agents/<name>.md`), skills (`.claude/skills/<name>/SKILL.md`) and a generic `AGENTS.md`.
  Two scopes: Global (`~/.claude`) and Project. From a terminal, the project is the session's current
  directory (OSC-7). Starter templates cover a blank agent, a code reviewer, a blank skill,
  `CLAUDE.md` and `AGENTS.md`. Names are validated the way Claude Code expects them (lowercase letters,
  digits and hyphens), and an existing file is never overwritten. Everything goes through the existing
  file API and the Monaco editor. The agent writes the files as the same OS user the harness runs as,
  so they belong to that user. WebTerm only manages these files and never runs them. Agent hosts
  only.

### Changed
- **The OS-updates badge is quieter and can be hidden.** In the host list, ordinary updates now show
  as a muted outlined count instead of a filled amber pill. Security updates keep an accent, a red
  dot next to the count, instead of a solid red block. Settings → Preferences → "OS updates badge"
  chooses between all updates, only security updates, or hidden. Each host can also hide its badge,
  from its ⋯ menu or from the updates dialog ("Hide for this host"), and Preferences can bring them all
  back. The host page always shows the count, neutral unless it includes security updates.

## [3.4.0] — 2026-10-05 · agent (56)

### Added
- **A first-run welcome walkthrough.** New sessions show a 7-step overlay (Welcome, Add a host,
  Sessions and the terminal, Paste or drop files, The toolbox, Security, You're all set) with
  Next/Back, "Skip for now" and "Don't show again". It appears once after the first login and is
  re-openable from the `?` help overlay and Settings → Preferences. Illustrations are inline SVG so
  they stay crisp in both themes and never go stale. New users were discovering features by accident;
  this hands them the map up front.
- **File actions in the terminal's right-click menu.** A nested "Files" submenu — anchored on the
  session's current directory (OSC-7, falling back to home) — adds Open files here, Upload here,
  Download, New file and New folder, reusing the existing Files panel, Monaco editor and transfer
  engine (no duplication). Plus a top-level "Clear terminal" (sends Ctrl-L, so it also works under
  tmux, unlike a local clear the server replays) and "Open path in Files" when the selection looks
  like a path. Quick file work no longer means opening the side panel first.
- **Contextual one-time tips.** Small, non-modal, dismissible hints at the right moment: on the
  add-host form tailored to the connection type (agent vs ssh/jump), near the terminal on the first
  session (paste a screenshot or drag & drop a file — it lands on the host and the path is typed),
  and pointing at the toolbar. Each shows once; Settings → Preferences can reset them. They teach in
  context, complementing the upfront walkthrough.

### Changed
- **Opening a very large file now says so plainly.** The editor already capped the preview (full
  edit up to 1 MiB, first 256 KiB read-only beyond that); it now adds a banner with the file's real
  size and a one-time toast, so accidentally opening a multi-gigabyte file is visibly safe, not
  silent.

## [3.3.1] — 2026-10-05 · agent (56)

### Changed
- **Pasting a screenshot into the terminal now explains itself.** It showed only a path in the
  prompt; now a paste/drop of image(s)/file(s) raises an immediate toast ("Uploading the screenshot
  to the inbox…") and, on completion, one that states the result ("Saved to ~/.webterm/inbox; its
  path was added to the prompt — press Enter to send it"), with a session-directory variant, a
  dedicated error toast, and a one-time first-use hint. This is how a screenshot reaches a CLI like
  Claude Code over a web terminal.

### Security
- **Browsing a forward or running a search no longer extends a step-up window.** Two passive reads
  (`forward_auth` and transcript search) still used the sliding `stepup_window_ok`, so keeping a
  forward tab open or repeatedly searching silently kept "sudo" alive on 2FA hosts up to the
  absolute cap. Both now use the read-only `stepup_window_is_open` (completes the fix from the
  2026-10-04 review).


## [3.3.0] — 2026-10-05 · agent (56)

### Changed — agent (56)
- **A malformed control frame no longer crashes the agent.** A frame that was valid JSON but not an
  object (`[]`, `42`, `"x"`) reached the control handler and raised `AttributeError` on `.get()`,
  killing the agent process (systemd restarted it). The agent now checks the frame is an object and
  logs-and-skips anything malformed, mirroring the gateway-side guard. (`agent_v56` suite.)
- **Optional agent hardening, opt-in.** Installing with `WEBTERM_AGENT_HARDENED=1` adds
  `NoNewPrivileges=true` to the agent's systemd unit. It is NOT the default on purpose: the agent
  runs arbitrary shells as its user, and `NoNewPrivileges` disables `sudo` inside sessions — so the
  OS-upgrade button and the Docker `sudo -n` fallback stop working. Documented in the RUNBOOK; the
  operator opts in knowingly. `ProtectSystem`/`SystemCallFilter`/`ProtectHome` are deliberately not
  applied (they would break arbitrary shells and home browsing).


### Changed
- **Transfers are now one floating, collapsible widget in the bottom-right corner** instead of a
  chip in the tab strip (which crowded or overlapped the tabs) plus a separate top strip. It is its
  own layer (below dialogs, above content), collapses to a compact pill and expands to a card that
  lists every transfer with name, size, progress, rate, ETA and actions (retry / pause / resume /
  cancel / copy or insert path). It auto-expands once when a transfer needs attention
  (stalled / failed / incomplete), remembers whether you minimised it, and on mobile sits above the
  key bar. Fixes the earlier chip whose pop-over could render off-screen.


### Security
*(hardening from four independent security reviews of our own gateway — our mirror pentest plus
three external second opinions; every real finding verified in code before fixing, each with a
regression test. Gateway/frontend only; the agent-side items ride the next agent release.)*
- **A closed session's scrollback could be read over the session WebSocket without step-up on a
  2FA host.** The step-up gate sat inside the live-hub branch; a closed session (no hub) streamed
  its transcript to any authenticated cookie. The 2FA requirement is now computed from the host
  regardless of session state — a closed 2FA session starts locked and replays nothing until a
  step-up window is opened.
- **SSH deploy-key batch and rotate wrote `authorized_keys` to target hosts without the target's
  step-up.** Only the source host's fresh factor was required. Each `require_2fa` target now needs
  its own open step-up window or is skipped with `sshkey.targetNeeds2fa`.
- **TOTP was never used as a step-up factor.** A user with TOTP but no passkey opened a 2FA host's
  step-up window with the account password alone, so a flagged host got no real second factor.
  Step-up now goes passkey → SSO → **TOTP (verified and consumed atomically)** → password only when
  no second factor is configured; the UI prompts for the 6-digit code (`stepup.totp`).
- **`stepup_window_ok` extended the window as a side effect of reading it.** Used in passive and
  periodic checks (the forward WebSocket's 60 s revalidation, the history "blocked" computation) it
  let an idle background tab hold step-up open to the absolute cap and let merely listing history
  slide the window on every 2FA host. A read-only `stepup_window_is_open` now backs every passive
  check; the WebSocket **unlock** requires a fresh factor, not a kept-alive window.
- **The generated setup token was printed in full to the application log**, where
  `docker compose logs` (often readable by non-admin operators) exposed it before first setup —
  whoever read it could create the admin account. The generated token is now written to a 0600
  file in the data dir and only a 6-char prefix is logged; recover it with `make token`. When the
  token is supplied via `WEBTERM_SETUP_TOKEN` (install/CI) nothing is logged. The file is deleted
  once setup completes.
- **`delete_session` and `revoke_share` lacked step-up on 2FA hosts** (unlike `kill_session`) —
  destroying transcripts or cutting a share on a protected host needed no second factor. Both now
  require it.
- **Metadata could cross the "API token = no 2FA" line.** A read-scoped token received a 2FA host's
  session list/titles, and `/api/audit` returned executed-command text for 2FA hosts without a
  step-up window. Sessions are now withheld from tokens / filtered by window, and audit detail is
  redacted for hosts the caller has not stepped up to.
- **SSO accounts could not change their e-mail** (the password re-auth always fails for them); they
  now re-authenticate with a fresh SSO window or an account passkey.
- **Revoking a single web session** now clears that user's step-up windows and bumps the forward
  epoch, like "revoke others" already did.
- **Login accepts only a small body (4 KiB) before parsing**, and Caddy caps pre-auth routes at
  256 KB, closing a pre-authentication memory-amplification path.
- **X-Forwarded-For is trusted only from an explicitly configured proxy CIDR.** The default is now
  fail-closed (a private/loopback peer is no longer assumed to be our proxy); set
  `WEBTERM_TRUSTED_PROXY_CIDRS` when running behind one. (Production was already safe — the app
  container's port is not published — but the default should be safe too.)
- **Paths inserted into the terminal are stripped of control bytes** (`\r \n \x1b …`): shell
  quoting stopped shell parsing but raw control bytes still reached the PTY line discipline.
- `totp/disable` now clears step-up windows; `restore.sh` bounds the decompressed size and member
  count of a restored archive (`WEBTERM_RESTORE_MAX_BYTES` / `_MAX_MEMBERS`).
- New hermetic suites: `sec_stepup_hardening`, `sec_login_proxy`, `sec_sso_account`,
  `sec_closed_scrollback`; the X-Forwarded-For tests were updated for the new fail-closed default
  and gained checks for it.
- Deferred to the agent release: hardening the agent's systemd unit (`NoNewPrivileges`, …) and a
  type guard on malformed control frames. Still your call: moving the agent-signing key off the
  gateway host, and making cosign verification mandatory at deploy.


## [3.2.0] — 2026-10-05 · agent (55)

### Changed — agent (55), one bundled rollout
- **Transfers phase 2 (protocol): upload chunks travel as raw binary frames, and the host checksums
  the upload incrementally.** Two costs are removed from every upload, bundled into one agent bump
  because touching `agent/ptyd.py` forces a fleet-wide update.
  - **No more base64 on the gateway→agent hop.** A file block used to be base64-encoded into a JSON
    `fs_write` control message — +33% bytes on the wire and encode/decode CPU on *both* ends (the
    optimization deliberately deferred back in 2.3.0). It now rides a dedicated binary frame
    `FRAME_FSWRITE` (`W`): `rid(8) + offset(8) + path_len(2) + path + raw block`, big-endian, the
    `rid` reusing the normal request/response correlation so the agent still replies with an
    ordinary `{id, ok, written, offset, crc32}` control frame. The same per-write offset-conflict
    guard (append only at the expected size) and `O_NOFOLLOW` guarantees as the old op.
  - **Incremental CRC-32 instead of a full re-read at commit.** The agent now accumulates the
    `.wtpart` CRC (zlib, the same polynomial as the browser and as `fs_crc32`) as it appends each
    block and returns the running value; `fs_upload/status` returns the CRC of the bytes already on
    disk, so a *resumed* upload keeps accumulating from the real offset (previously the client gave
    up integrity verification after a resume). Commit then compares the client CRC to the agent's
    running CRC **without re-reading the file** — the old `fs_crc32` full re-read of a multi-GB temp
    was a multi-minute stall that blocked the PTY loop. The resume seed is computed on the CRC
    worker, never on the event loop.
  - **Backward-compatible during rollout.** The gateway is always upgraded before the agents it
    pushes to, so a v55 gateway speaks *both* protocols: base64 `fs_write` + `fs_crc32`-at-commit to
    a v54 agent, binary frames + incremental CRC to a v55 agent (branched on `agent_version`). A v55
    agent still honors an old-style base64 `fs_write` too, so nothing breaks mid-fleet.

### Added — Transfers phase 2 (gateway + frontend only, no agent change)
- **Pipelined (windowed) uploads.** The browser now sends up to 3 chunks concurrently over HTTP to
  hide round-trip time on high-latency links. Because the agent's `fs_write` is a strict append at the
  current size, the gateway keeps a per-upload **reorder window** (`_UploadWindow`): an out-of-order
  chunk is held in a bounded buffer (≤ `WINDOW_K × max chunk` = 48 MiB/upload) and its request waits;
  the chunk that fills the gap writes everything contiguously, in order, so the agent still sees a pure
  append and its incremental CRC stays correct. Over the cap → **429** (backpressure, the client eases
  off); a duplicate of a landed chunk is idempotent. Hermetic coverage in `upload_window_test.py`.
- **Adaptive chunk size.** Uploads start at 8 MiB and adapt between 2–16 MiB from the measured
  throughput/stability of recent chunks (bigger on fast links, smaller on unstable ones). The gateway
  re-splits each chunk into 1 MiB blocks toward the agent, so the HTTP chunk size is not bounded by the
  16 MiB frame cap. Pure, unit-tested (`nextChunkSize`).
- **Pause / Resume per transfer.** A Pause button stops sending and keeps the `File` + offset in
  memory and the `.wtpart` on the host; Resume re-enters from the real offset via `fs_upload/status`.
- **Downloads through the transfer engine.** `GET /fs/download` now supports HTTP **Range** (206) over
  the existing `fs_read` (no agent change), and host→browser downloads run through the same engine as
  uploads: a `↓` job in the chip/strip with progress, speed, ETA, stall watchdog, retry and in-session
  resume. Large files stream to disk via the File System Access API when available; otherwise a Blob,
  with files over 1 GiB requiring a capable browser. **Deferred:** download resume across a page
  reload, and resumable directory archives.

### Security
- **Authorized white-box pentest of the gateway trust boundary** (login, fake-agent/token forgery,
  forward tickets, CSWSH/CSRF, SQLi, OIDC, scope escalation), run with live PoCs against a
  disposable mirror of the production image. **Every barrier held** — no auth bypass, no forgery,
  no injection. Captured as hermetic regression tests: `pentest_forward_token_test.py` (HMAC
  ticket forgery/replay/epoch), `pentest_xff_lockout_test.py` (X-Forwarded-For trust / lockout),
  `pentest_oidc_alg_test.py` (RS256-only allowlist + step-up auth_time freshness).
- **Upload `upload_id` validated at the API boundary** on all four `/fs/upload*` endpoints (one
  shared `^[0-9a-f]{16,64}$`), before it is ever logged — closes log-line forgery by an
  authenticated account via a crafted `upload_id` (file writes were already blocked by the same
  regex deeper in). One-shot upload temp names widened to 16 hex so the stale-temp GC reclaims
  them (was a slow disk leak). The file-transfer surface (inbox, paste-to-terminal path insertion,
  fs API) was reviewed end to end: path traversal and shell-metacharacter injection into the
  inserted path do not occur (paths are absolute, the quoting allowlist forces single-quoting on
  every shell metacharacter).
- Deployment note: the per-IP lockout can only be bypassed by X-Forwarded-For spoofing when the
  app container is reachable directly; in the standard deploy it sits behind the reverse proxy and
  its port is not host-published, so this does not apply. Set `WEBTERM_TRUSTED_PROXY_CIDRS` to pin
  it explicitly if you expose the container differently.


## [3.1.2] — 2026-10-04 · agent (54)

### Added
- **Transfers phase 1: drop on the terminal, paste → inbox, transfers chip in the tab strip.** The reason is
  screenshots into AI CLIs over a web terminal: Claude Code or aider run *on the host* and cannot
  read the browser's clipboard, so "paste the screenshot" had no path to them. Now a paste with
  an image/file in the clipboard uploads it to `~/.webterm/inbox/<YYYY-MM-DD_HH-mm-ss>[-n].<ext>`
  (named files keep their name, timestamp-prefixed) and types the path at the prompt — quoted
  only when it contains spaces/special characters, followed by a space, no Enter. Text pastes are
  untouched. Dropping files on a terminal uploads them to the session's current directory (OSC 7;
  the home directory when the shell has not reported one — the overlay says which) and inserts the
  path the same way; **Choose another folder…** hands over to the Files panel, where dropping on a
  **folder row** now uploads into that folder. Progress moved out of the always-on strip into a
  **transfers chip in the tab strip** (`↑ file 63% · 24 MB/s · 9m`, or `↑ N transfers · 63%`) whose popover lists
  every job with the existing actions plus **Copy path** / **Insert path**; the strip above the
  workspace now appears only for jobs that need a decision (stalled, failed, incomplete) and goes
  away once resolved. `done`/`failed` raise a browser notification when the tab is hidden.
  Settings → Preferences: *Pasted files go to* (inbox / session directory) and *Inbox retention*
  (7 days, 0 = keep), enforced client-side after each inbox upload (≤ 50 deletions per run, best
  effort). No gateway/agent change — the existing fs API suffices. [docs/TRANSFERS.md](docs/TRANSFERS.md).

## [3.1.1] — 2026-10-04 · agent (54)

### Added
- **Transfers bar + upload watchdog.** A 17 GB drag-and-drop upload to an agent host ran at
  ~24 MB/s for 1578 chunks and then simply stopped: the browser stopped sending (uplink hiccup /
  sleep) while gateway and agent were healthy. Nothing said so — the XHR had a 300 s timeout and
  five retries with 1–8 s backoff, so a hung connection sat silently for many minutes, and the
  only feedback was a row inside the Files panel (closable) plus a 6 s toast. The upload engine
  now lives outside any component (`lib/uploads.ts`, same protocol: 8 MiB chunks, step-up-aware
  status/commit, 409/403 resync, CRC-32 rules) and reports into a global **Transfers bar** under
  the top chrome, visible on every screen. A byte-level watchdog marks a chunk **Stalled** after
  20 s without progress and aborts + resends it after 60 s; each chunk gets up to 8 attempts with
  exponential backoff capped at 15 s; on exhaustion the row shows the translated reason and a
  **Retry** that re-enters the loop from the offset the host confirms (the `File` stays in
  memory). Uploads also resume by themselves on `online` / tab-visible, and a 401 pauses the job
  with "sign in again". The `wt_up_*` localStorage entries now carry JSON metadata (old plain
  upload-id values still work), so after a reload unfinished uploads appear as **Incomplete**
  rows with **Open folder** / **Discard** (deletes the `.wtpart` on the host); dropping the same
  file resumes it. State changes are announced once through a polite live region (no toast
  spam), `beforeunload` guards active transfers, and the gateway logs a rate-limited INFO line
  when a chunk *starts* so a stall mid-body leaves a trace.

## [3.1.0] — 2026-10-04 · agent (54)

**The audit release.** A full nine-section internal audit (2026-10-04) and its first three
remediation phases shipped together: data-integrity and editor fixes (P0), the bundled agent 54
(P1), supply-chain and backup hardening (P2), and the UX + accessibility sweep (P3).

### Added
- **The host page is now a dashboard hub with a left section rail.** A vertical nav (icons +
  labels) on the left — Overview · Sessions · Files · Forwards · Services · Docker · Databases —
  replaces the scattered narrow drawers; on mobile it becomes a horizontal scroll row.
  **Overview is a real dashboard**: a status hero band (big Online/Offline/On-demand with a
  host-colour glow, the address, and fact chips — agent version · backend · OS-updates · tags);
  a row of **metric tiles with ring gauges** (CPU · Memory · Disk, %% threshold-coloured, with
  trend sparklines) plus a Load tile, auto-fitting to fill the width; **live session thumbnails**
  (read-only auto-refreshing `SessionPreview`, click to open, hover for split/pop-out, with a
  "no output yet" placeholder when empty); and host connection/security/agent/apps/note as a
  balanced two-column card grid with coloured icon chips. Sessions keeps the master-detail list +
  live preview + replay; Files/Forwards/Services/Docker/Databases render the existing panels
  **full-width inline** (new `embed` mode — no drawer, no scrim), and Forwards/Services/Docker/
  Databases now lay their entries out as a **responsive card grid** (status dot or engine chip,
  labels, actions in a footer) instead of long single-column lists — uniform with the rest of the
  dashboard, one column in the narrow session drawer and multi-column inline. Agent-only sections
  show only
  when the agent is online; ssh/telnet/jump hosts get Overview + Sessions. Serial and Diagnostics
  live in a **Tools** group at the bottom of the rail. Each panel is lazy-loaded (Files pulls Monaco).
- **Jump targets are saved as children of their agent, added from its ⋯ menu.** "Add SSH / Telnet
  jump…" on an agent host opens Add-host already scoped to that agent: pick the protocol (SSH or
  Telnet), the LAN target, and save. The saved target appears **nested under the agent** in the
  sidebar (`via_host_id` tree), so you can see at a glance what hangs off which host, and one click
  opens its page. Telnet-jump reuses the proven telnet-bastion (gateway speaks telnet over the
  agent's raw-TCP forward — same `ForwardTelnetSource` as forward-telnet; interactive login, no
  stored creds), with the session owned by the telnet-jump host. Agent untouched.
- **Connect once (no save).** The jump form also offers a one-time connection: it creates an
  **ephemeral** target (hidden from the sidebar), opens the session immediately, and a reaper
  deletes it once it has no live sessions — for the quick "just get me onto that switch" case
  without leaving a saved host behind.

### Changed
- **Docker panel: auto-sudo fallback + an actionable fix when the agent lacks access.** When the
  agent's user isn't in the `docker` group, docker commands used to just fail with "cannot reach
  the daemon". The gateway now transparently retries once with `sudo -n` (passwordless sudo, like
  the OS-upgrade button) — so on hosts where the agent can sudo, Docker just works. If that also
  fails, the panel shows a clear remediation card instead of a dead error: the exact command to
  grant access (`sudo usermod -aG docker <agent-user>`, copyable) and a note to restart the agent.
- **Connection failures now say what went wrong, in an in-page error toast.** A failed connect
  used to surface as an empty "cannot connect over SSH:" (a bare `TimeoutError` has no message) or a
  missable OS notification. The gateway now maps each failure to a specific reason — *no SSH greeting
  from host:port (wrong port / not an SSH server / filtered)*, *the target rejected the credentials
  (wrong password, or it wants a key)*, *the agent could not reach host:port* — and the UI shows it
  as a red, dismissible, longer-lived toast (`role="alert"`, 12s) **in the page**, not an OS popup.
  ssh-jump dial failures are also logged at WARNING with target:port + cause (previously only
  asyncssh INFO, with no host/port — invisible). This surfaced from a real "wrong SSH port" case
  that was impossible to diagnose from the UI.
- **Clicking a host in the sidebar now exits an active split-view.** Navigating to a host page used
  to be swallowed while a split-view was active (the split kept render precedence), so the click
  appeared dead until you first clicked a session tab. `selectHost` now leaves the split like
  Home/tab navigation does — the split chip stays in the bar, so you return with one click.
- **File editor is now Monaco (the VS Code editor).** Browsing a host's files and opening one gives
  the authentic VS Code editing surface — syntax highlighting, minimap, multi-cursor, the `vs-dark`
  theme following the app theme — reading and writing through the agent exactly as before (partial-read for big files,
  atomic save with mtime conflict check, step-up retry on 2FA hosts). Monaco and its workers are
  **bundled locally** (no CDN, no phone-home) and **lazy-loaded** — they download only when you open
  a file, never in the main bundle. Replaces the CodeMirror editor (19 deps dropped). Agent untouched.

### Changed — agent (54), one bundled rollout
*(2026-10-04 internal audit; everything below rides a single fleet update)*
- **Big uploads froze the agent and then killed it.** The CRC-32 commit check of a resumable upload
  read the whole file synchronously on the event loop — the gateway waited up to 600 s, but
  `WatchdogSec=45` (and the cron liveness check at 120 s) killed the agent first. CRC now runs in a
  small bounded worker pool (2 workers, queue of 64, `busy` beyond that) so the loop keeps pinging
  the watchdog; file reads refuse anything that is not a regular file (FIFO/device) via
  fstat-after-open, closing the stat→open race on `fs_read` too.
- **A restart of the agent killed every tmux session.** The systemd unit the installer writes had no
  `KillMode=process`, so the tmux server lived in the service cgroup and any crash / watchdog kill /
  `systemctl restart` took all sessions with it — the opposite of what ARCHITECTURE.md promises.
  The installer template now sets `KillMode=process`, and the agent **self-heals existing units**
  at startup and before a self-update re-exec (only the unit whose `ExecStart` points at itself;
  user or system scope; `daemon-reload` best effort).
- **A root agent could kill the `webterm` user's tmux server** on the same host: the tmux cleanup
  (uninstall, "wedged" recovery) matched only the `-L webterm` socket. It now also requires the
  agent's own UID.
- **Hostname forwards blocked the loop on DNS.** `fwd_open` (also behind SSH-jump / telnet-jump) did
  a synchronous `getaddrinfo`; a slow resolver stalled every session on the host. Literal addresses
  connect immediately (IPv4 or IPv6); hostnames resolve in a thread with a 10 s budget (`resolve`
  error on timeout) and count toward the forward cap while pending.
- **Anti-rollback parser was fail-open.** `AGENT_VERSION = 53  # note` (or any unparsable line)
  yielded `None` and the update went through. Both sides now use one strict regex
  (`^AGENT_VERSION\s*=\s*(\d+)\s*(#.*)?$`); the agent refuses with `update_badversion`, and the
  gateway refuses to push a file it cannot version (`gateway_badversion`, blocked once + event).
- **Service accounts with `nologin` got dead panels.** `spawn_client` with a command and the `run`
  op used `$SHELL` as-is, so docker/journal/DB/`run` failed on hosts where the agent user has
  `/usr/sbin/nologin`. One resolver (`_login_shell`) now serves tmux, pty commands and `run`, falls
  back to bash/sh, and is resolved before `fork()`.
- **Serial console accepted any tty** (`/dev/pts/N`, `/dev/tty1`, `/dev/console`). Now an allowlist
  (`ttyUSB/ttyACM/ttyS/ttyAMA/ttyXRUSB`, `serial/by-id`, `serial/by-path` resolved to one of those)
  plus a character-device check on the open fd.
- **Diagnostics: one in flight per agent**, `force` at most every 30 s (busy callers get the last
  snapshot marked `stale`), instead of a thread per request. Gateway side caps the stored blob at
  256 KiB (strings cut at 4 KiB; oversized → `diagnostics_oversized` event, last good kept) and reads
  the OS-updates summary from its own column instead of parsing the whole JSON per host per poll.
- **Refusal hints from the agent are no longer trusted text**: codes map through an allowlist, free
  text is stripped of control/CSI sequences and clipped before it reaches the UI or an e-mail.
- **Docker "no access" card tells the truth**: adding the agent user to `docker` (or `NOPASSWD:ALL`)
  is root-equivalent and removes the unprivileged-agent barrier from the threat model; the card now
  leads with a sudoers rule limited to the docker binary (works at once via the `sudo -n` fallback),
  and the OS-upgrade guide offers `NOPASSWD: <package manager>` instead of `ALL`.
- Shell integration: under `HISTCONTROL=ignorespace` the hook reported the previous command as the
  current one; it now emits no command line when history did not record one (the client falls back
  to screen text).
- Dead code removed from the agent (`_persist_cert_pin`, `tmux_has_session`, `_sys_read`,
  `Session.last_respawn`, `Serial.opened_at`); legacy `cert_pin` reading kept for fleet compat.
  New `agent_v54` (119 checks) and `diagnostics_cap` (21) suites.

### Changed — UX & accessibility sweep (audit P3)
- **No more browser `confirm()` / `prompt()` / `alert()`.** 55 native dialogs (Sidebar 19,
  SessionView 10, Toolbox 7, Security 6, Fleet-run 3, …) are now in-app dialogs through one
  `useConfirm()` provider: themed, translated, focus-trapped, Escape/backdrop cancel, and —
  for destructive actions — **initial focus on Cancel** so a reflex Enter cannot delete anything.
  Native dialogs also froze every live terminal and were silently suppressed by Chromium once
  "don't show again" was ticked (the action then became impossible). Stop/restart of a service or
  container and deleting a split now ask first and name the object.
- **Every dialog and drawer is keyboard-complete.** The 7 dialogs without a focus trap (split
  wizard, host-key card, updates and command dialogs in the sidebar, Docker logs, snippet and
  connection forms, links dialog) got `role="dialog"`, `aria-modal`, labelled titles, Tab trapping,
  Escape and focus return; the 6 side drawers (Files, Forwards, Services, Docker, Toolbox, Git,
  Commands) move focus in on open, back on close, and close on Escape. The command-guard
  `alertdialog` now takes focus (Enter/Escape no longer leak into the shell). Tabs are a real
  `tablist` with roving tabindex; **`Alt+Shift+←/→` reorders the focused tab** — the keyboard
  alternative to drag that WCAG 2.5.7 requires.
- **Screen readers hear what sighted users see.** Toasts are `role="alert"`/`"status"` elements
  whose accessible name is the message (the ✕ used to replace it), announced from live regions
  mounted at start; hovering or focusing the stack pauses dismissal. Every form error is a
  `role="alert"` with `aria-invalid` + `aria-describedby` on the field and focus moved to the
  first invalid one (login, add host, editor, serial, notifications, appearance, backup).
  Login has `autocomplete` for username / current-password / one-time-code. Colour-only status
  dots (sidebar, tabs, host badge, Docker, Forwards probes) now carry text or a shape difference
  plus a screen-reader label.
- **Contrast fixed on the light theme.** 47 token pairs failed 4.5:1 because dark-only Tailwind
  colours (`text-sky/emerald/amber/rose-300|400`) were used unconditionally; they are replaced by
  the theme-aware `.wt-good/.wt-danger/.wt-warn/.wt-accent/.wt-link/.wt-info/.wt-muted` classes,
  whose values were re-measured (all ≥ 4.5:1 on both themes, field borders ≥ 3:1); the dashboard
  canvas honours the light theme instead of forcing Aurora. Button styles come from
  `settings/ui.ts` tokens (primary/secondary/danger/ghost). No text below 11 px. Hover-only row
  actions (files, host cards, commands) are visible on keyboard focus too; all icon-only buttons
  have names; small targets (10 px probe dot, sort buttons, tag chips, status-bar attach) are now
  ≥ 24 px hit areas. Romanian catalog: 100 cedilla characters (ş/ţ) replaced with the correct
  comma-below forms (ș/ț); untranslated leftovers translated.
- **Idle-lock warning (WCAG 2.2.1).** 60 s before the 2FA idle lock a `role="alert"` banner
  counts down with an "I'm still here" button; it hides on any activity.
- **Host-key change is a card, not a toast.** When a jump/SSH host presents a different key, a
  persistent `alertdialog` shows host, pinned vs received fingerprint (copyable), what it can mean,
  and two actions: *Keep blocking* (default) or *I reinstalled this host — trust the new key*
  (step-up gated, re-pins, audited, e-mailed).
- **First run explains itself.** After 45 s of "waiting for the agent" the Add-host dialog shows a
  troubleshooting checklist (outbound 443, whole token, Python minimum, time sync, the
  `journalctl` command) and the host's last agent events — the gateway now records distinct
  handshake rejections (`bad token`, `instance conflict`, `pin mismatch`). The update check shows
  "could not check" with a retry instead of a stale "up to date".
- **SSH keys: results you can see, rotation you can trust.** Multi-target deploy and rotate show a
  per-target result panel (ok / translated error, stays until dismissed, *Retry the failed
  targets*). Rotate now deploys the new key to every target **before** swapping the source key;
  an offline target no longer aborts the loop — it is marked `missing`, keeps the old line, and
  the response lists what was left with the old key.
- **Errors are translated, not Python.** 183 `HTTPException("english prose")` became coded
  `ApiError`s (`host.*`, `session.*`, `files.*`, `backup.*`, `account.*`, `auth.*`, `sshkey.*`,
  `services.*`, `docker.*`, `run.*`, `token.*`, …) with 128 new catalog entries in both languages;
  `str(e)` pass-throughs go through classifiers (`files.permissionDenied / notFound / noSpace /
  crcMismatch / conflict / timeout`, `signing.locked`, `update.refused`, …) and the raw text stays
  in the log. Errors can carry variables (`X-WebTerm-Error-Vars` + `vars` in the body) for the next
  step. Handshake rejections from agents are recorded as `agent_events`
  (`handshake_bad_token`, `handshake_instance_conflict`, rate-limited) and logged with the IP.
  Startup now **refuses to boot on a failed migration** (other than "duplicate column") instead
  of logging and running on a partial schema. New suites: `api_errors`, `hostkey_alarm`,
  `handshake_events`, `migration_failfast`.
- Debounced searches (sidebar, history, audit) ignore stale responses; nested jump targets are
  found when only the child matches (parent shown dimmed); legacy orphans render at top level;
  upload progress re-renders at most 10×/s; every `localStorage` access goes through a guarded
  helper (a `SecurityError` no longer sends the app to the failsafe page).
- **CI accessibility gate rebuilt**: `eslint-plugin-jsx-a11y` (27 rules at error, 4 at warn,
  `no-autofocus` off for modal dialogs), axe with `wcag22aa` + `best-practice`, **any**
  `target-size`/`color-contrast` violation blocks, 15 → 62 scanned surfaces (host hub tabs,
  panels, Toolbox, every Settings tab, Add-host forms, Fleet-run, `?`, palette, ConfirmModal,
  error toast, Monaco with an agent) on both themes, 12 keyboard checks (Tab order, Escape +
  focus return, ConfirmModal cycle, palette, tab reorder), mobile audit blocks on < 24 px targets
  and checks 320 px reflow.

### Changed — deployment & supply chain (audit P2)
- **`upgrade.sh` deploys by digest, not by mutable tag.** It used to pull `ghcr.io/…:vX.Y.Z` and
  then run **root-owned host scripts extracted from that image** — a re-pointed tag or a compromised
  registry meant root on the gateway host. The tag is now resolved to its digest once after the
  pull; version check, signature check, deploy-kit extraction and the deploy itself all use
  `repo@sha256:…`; `.env` records `WEBTERM_IMAGE=<repo@digest>` plus `WEBTERM_IMAGE_TAG` for the
  label; `rollback.sh` returns to the previous *digest*. **cosign** verification runs when `cosign`
  is installed and `WEBTERM_COSIGN_IDENTITY` is set (issuer defaults to GitHub) and fails closed;
  otherwise one explicit `SKIPPED (<reason>)` line — never silent. CI now publishes **provenance
  (`mode=max`) + SBOM** and signs the pushed digest keyless (`cosign-installer` pinned by SHA,
  `id-token: write` only on that job); the verify command is in RUNBOOK. `--allow-unpinned` is the
  escape hatch. New `deploy_script` suite (53 checks) actually executes deploy/rollback/remove with
  a stubbed `docker`.
- **Secrets leave the container environment.** `dockerproxy` with `CONTAINERS=1` let the exposed
  Traefik read `Config.Env` of every container — Cloudflare token, OIDC client secret, SMTP
  password, setup token. The gateway now reads `*_FILE` variants (`WEBTERM_SETUP_TOKEN_FILE`,
  `WEBTERM_OIDC_CLIENT_SECRET_FILE`, `WEBTERM_SMTP_PASSWORD_FILE`, …; the plain variable still wins
  when set), `docker-compose.prod.yml` wires them as file-based `secrets:` from `./secrets/`,
  Traefik gets `CF_DNS_API_TOKEN_FILE`, Postgres `POSTGRES_PASSWORD_FILE`. `install.sh`/`deploy.sh`
  write the files (0700 dir) and **migrate an existing `.env`** on the next run (values blanked in
  `.env` after the files exist). Secrets no longer appear on any command line (`curl -K -` via
  stdin; in-process `.env` rewrite instead of `sed` — which also fixes `&|\` corruption in
  `set_cert_env`).
- **Compose hardening** for every service, not only `app`: `cap_drop: [ALL]` + the minimal
  `cap_add`, `no-new-privileges`, memory/pids limits, json-file log rotation; `read_only` + `tmpfs`
  for dockerproxy, Traefik, Redis (Postgres/Authentik left writable — their writable paths are not
  documented); `postgres:16.15-alpine`, `redis:7.4.11-alpine` pinned to exact minors. Dev Caddy
  hardened the same way. `.dockerignore` now excludes `.env*`, `*.pem`, `*.key`, `secrets/`,
  `.venv/`, `node_modules/`, `tests/` (the image was verified to still build and to carry none of
  them). `remove.sh` removes only this project's image repo and skips images still in use.

### Changed — backups & alerts (audit P2)
- **Scheduled backups could silently never run.** The scheduler checked "is it due?" only one hour
  after boot and against the schedule alone, so a gateway restarting more often than hourly made
  zero backups and raised zero alerts. Due is now computed against the **last successful** backup
  (never ran → due now), the first tick runs 60 s after boot (catch-up), an `asyncio.Lock` prevents
  overlapping runs, and a failure persists `backup_last_error` (stage: local/cloud, destination
  name), lights the existing attention flag and e-mails (12 h throttle).
- **Archives written atomically** (`.tmp` → fsync → `os.replace`, 0600) — a crash mid-write no
  longer leaves a truncated `.wtsnap` that the UI offered for download; stale `.tmp` files are
  pruned. **Off-host uploads have timeouts** (connect / per-operation / close) and go to
  `name.part` then rename, so a half-open SFTP/FTPS server can no longer hang the backup task
  forever and a partial upload is never listed as a valid archive.
- **Settings → Backup shows the truth**: last run (ok/failed, time), the last error in red until
  the next success, next due / overdue, the off-host destination line with its last good copy, and
  a preview (name, size, file date) before a restore. **Settings → Notifications** shows e-mail and
  webhook *last sent / last failed*.

### Changed — gateway security (audit P2, LOW findings closed)
- **Guard-rule regex budget that actually works.** The 0.25 s "budget" per command-guard rule was
  a `wait_for` around a thread, which cannot be interrupted: a pathological rule (`^(a+)+$`) held
  `/run` for 12.9 s and ate a pool thread per call. Matching now runs in a dedicated minimal worker
  process killed on timeout (measured 0.31 s end to end), the rule is logged + audited as over
  budget, and **saving** a pathological rule is rejected with 400 after a short fuzz.
- `X-Webterm-Version` is emitted only for a **valid** session, not for any cookie-shaped value;
  `GET /api/hosts/{id}/connections` is behind the same step-up as forwards on 2FA hosts (the
  Toolbox and Forwards panels now open the passkey prompt instead of showing a bare 403);
  SSO step-up sends `max_age=0` and refuses a stale `auth_time` (absent `auth_time` is accepted
  with one warning — documented in SSO.md); `Trailer` is now really stripped from proxied forward
  requests (`_HOP_BY_HOP` said `trailers`; new `forward_proxy_headers` suite); e-mail addresses are
  validated with one rule at setup, create-user and PATCH /account (`account.badEmail`);
  `tail_altscreen_test` asserts on the real `core.ALT_SCREEN_RE` instead of a stale copy that lacked
  `1048`.

### Fixed
*(from the 2026-10-04 internal audit; everything below is gateway/frontend only,
agent untouched)*
- **Deleting a host left everything that referenced it behind — and the next host inherited it.**
  `hosts.id` is reused by SQLite (no AUTOINCREMENT) and `ON DELETE CASCADE` never ran (foreign keys
  are off), yet delete/uninstall/the ephemeral reaper removed only `connections` + `hosts`. A fresh
  host — the normal case for connect-once targets — appeared with the old host's **active forwards**,
  session history, agent events and update flags, and saved jump targets under a deleted agent
  vanished from the sidebar (rendered only beneath their parent) while staying in the DB, undeletable.
  One `core.purge_host()` now backs all three paths: sessions (transcripts **archived**, not
  orphaned — the reaper used to skip this), forwards (ticket epoch bumped), agent events,
  connections, RAM state; command history keeps its global rows but drops the id link. Deleting an
  agent with **persistent** jump children is refused with 409 `host.hasJumpChildren`; ephemeral
  children go with the parent. SSH deploy-key evidence is **detached, not deleted** (M-6: the key is
  still on the machine): rows move to the negated id, so they stay visible as orphans but can't attach
  to a reborn host. The sidebar also shows legacy orphans (parent missing) at top level so they can be
  deleted. New `host_delete` suite (56 checks).
- **Telnet-jump hosts always read `online: false`**, so their live sessions showed in neither the
  active nor the closed list on the host page. `online` for ssh-jump/telnet-jump now follows the
  parent agent's connection, everywhere the flag is emitted (host JSON, status counts, events, ws init).
- **Host edits could brick a host or break the jump family.** `via_host_id` pointing at the host
  itself, or a cycle (A via B via A), is refused with 400 `sshjump.viaLoop` (bounded chain walk);
  retyping an agent that still has saved jump children is refused; leaving the jump family clears
  `via_host_id`; `POST /api/hosts` rejects an unknown `connection_type` with 400 instead of silently
  coercing it to `agent`; telnet hosts created through the API default to port 23 (the `or 23` could
  never fire because 22 was always written).
- **An agent's whole connection died on a persist error or an odd control frame.** A disk-full or
  "database is locked" on one session's output tore down all sessions and forwards of that host,
  the agent reconnected in seconds, hit the same write and the fleet flapped; `on_output` failures
  now drop the frame and log once per 30 s. Control frames that are valid JSON but not an object
  (`42`, `[]`), or carry wrong types, raised `TypeError`/`KeyError` past the `ValueError`-only guard
  with the same effect — all caught now. `_shutdown()` also cancelled an in-flight `on_exit` when
  an agent with a deferred update re-exec'd right after the last session exited, leaving the session
  `live` in the DB and later "lost" with a Reconnect button for a shell that ended normally;
  exit handling now survives the connection.
- **HTTP forwards on 2FA hosts were an infinite redirect loop (feature dead, fail-closed).** The
  step-up check on the forward subdomain read the main-domain session cookie, which — `__Host-`,
  host-only — never arrives there, then redirected *relatively* to itself; the test faked the cookie.
  The window is now checked against the **user id signed into the forward ticket**, the redirect is
  absolute to the public URL, and `next` is validated (relative path only, never `//`, never
  `/__wtfwd/*`). The **WebSocket** path now enforces the same window at handshake and in the 60 s
  revalidation (close 1008) — previously an open WS to a 2FA host survived up to 55 min after the
  window closed. `fwd-test.sh` gained the end-to-end subdomain GET.
- **The Monaco editor discarded unsaved edits** on Escape, scrim click, Close or page reload — no
  dirty tracking at all — and **Ctrl+S saved twice** (window capture listener + Monaco command).
  Edits are tracked against the saved version (undo back to clean counts as clean); closing while
  dirty asks via ConfirmModal, `beforeunload` guards reloads, an unsaved dot shows in the title, Save
  is disabled when clean; Ctrl+S inside the editor is Monaco's alone. Tab inside Monaco indents
  instead of jumping to the Save button (the focus trap now respects `defaultPrevented`). The theme
  follows the app theme (`vs` on light) and switches live. The legacy file browser (Sidebar ⋯ →
  Files) saved **without the mtime check** and silently overwrote concurrent edits; it now sends
  `if_mtime` and shows the same conflict banner as the file panel.
- **Reconnects were blind, and terminal close codes were ignored.** Keystrokes typed while a session
  was "reconnecting…" (watchdog 60 s, backoff up to 20 s after laptop sleep) vanished silently; the
  terminal now shows an explicit *input paused* curtain that flashes on each dropped key and reports
  the count after reconnect (no blind replay: the gateway replays output only, and a buffered
  `rm` landing in a changed shell is worse than retyping). Gateway close codes 4401 (session
  expired) / 4403 (forbidden) / 4404 (session gone) used to feed the retry loop forever, and an
  expired login swapped the whole app for the login page without a word; they now stop retrying
  and say why, with a *Sign in again* action and a banner above the login form explaining the
  expiry. First connection is labelled *Connecting*, not *Reconnecting*.
- **`Ctrl+Shift+W` / `Ctrl+Shift+T` are reserved by Chromium** (close window / reopen browser tab)
  and could never reach the app. Close tab is now `Alt+W`, reopen `Alt+T`; `shortcut.pastePicker`
  was missing from both catalogs (raw key in the `?` cheatsheet); SHORTCUTS.md now matches
  `lib/shortcuts.ts` exactly (adds `Mod+Shift+V`, `Mod+S` in the editor, `Mod+Enter` in Git).
- **Ephemeral (connect-once) targets leaked into Dashboard, the command palette and Fleet-run**
  with counts — only the sidebar filtered them. One `isEphemeralHost()` predicate now serves all.
- **`install.sh --with-authentik` produced an empty Authentik domain.** The interactive path called
  `ask` with its arguments inverted (`"invalid variable name"`), `err` didn't exit, and the profile
  was written active with `AUTHENTIK_DOMAIN=""`. `ask` gained an optional default (Enter accepts
  `auth.<domain>`) and an empty value now aborts.
- **Scheduled backup/cert-check timers on existing installs had `Persistent=` silently off.** The
  installed units carried `Persistent=true  # comment` on one line; systemd rejects inline comments
  ("Failed to parse boolean value, ignoring") so a missed run was never caught up. The repo units
  were already fixed, but nothing ever re-synced them: `upgrade.sh` now ships the units in the
  deploy kit (Dockerfile) and re-renders them into `/etc/systemd/system` (only units it installed,
  `.bak` kept, `daemon-reload` + re-enable), with 12 new checks in the upgrade suite.
- **Docs that contradicted the code.** SECURITY.md claimed scheduled backups are unencrypted (they
  refuse to run unencrypted; the installer generates the passphrase); README said `git checkout
  v2.0.19` and that image deploys require Cloudflare DNS-01 (HTTP-01 is the default); README
  screenshots are labelled as v2.0.0/CodeMirror until regenerated; PORT-FORWARDING.md called
  SSH-jump "deferred". New **docs/SSH-KEYS.md** and **docs/SSH-JUMP.md** document the 3.0.0 headline
  features (previously undocumented). `scripts/e2e-jump.mjs` — written for 3.0.0 but run nowhere — is
  now a CI step (own container, `jump` in `ci-local.sh`); `unit-tests` gate is 67 suites.

## [3.0.0] — 2026-10-02 · agent (53)

A security- and bastion-focused major. WebTerm becomes a **complete jump host** (SSH to LAN gear
through an agent, host-key pinned by the gateway) and hardens the host→host deploy keys shipped in
2.7.x with an optional policy. Plus day-to-day glue: service-log triage, on-demand diagnostics,
Toolbox polish — all through the existing agent `run` op, so **the agent is unchanged (still 53)**
and no fleet re-sign is needed. pyjwt bumped to 2.15.0 (CVE). Static code scanning (CodeQL) added
alongside the existing Dependabot + Trivy/pip-audit.

### Added
- **SSH-jump: a first-class bastion to LAN gear, with no agent on the target.** A new host type
  `ssh-jump` reaches a device on an agent host's LAN over SSH, tunneled through that agent's
  existing raw-TCP forward — the **gateway runs the asyncssh client and owns the host-key pin**,
  so a man-in-the-middle (even a hostile agent relaying the tunnel) is rejected before auth, and
  a changed host key raises a loud alarm and refuses the session. Reuses the direct-SSH machinery
  (creds in the vault, `known_hosts` pinning, `ask`/`stored` policy); the agent is **untouched**.
  The SSH session's own crypto runs end-to-end gateway→target, so the plaintext LAN tunnel carries
  only ciphertext. Pick "SSH-jump" in Add host, choose the agent to reach through, and the target's
  LAN address. (The same host-key-change alarm now also covers plain direct-SSH hosts.)
- **Deploy-key security policy (Settings → Security, optional, off by default).** Two toggles that
  harden host→host deploy keys. **Require 2FA on source hosts:** a host holding a deploy key can
  reach its targets — the crown jewel — so when on, you can't generate a key on a host until it has
  2FA enabled. **Require restricted keys:** refuse full-shell deploy keys; each must carry a
  restriction. The deploy flow gains a restriction selector — *full shell*, *locked down*
  (`restrict`: no pty/forwarding/agent/X11), or *run only one command* (`restrict,command="…"`) —
  so a stolen key can do only its one job. `from="IP"` still composes alongside. Rotate preserves
  each edge's existing options. The forced command is validated (one printable line, no control
  characters) and escaped for the authorized_keys quoting.
- **Toolbox History shows each command's date/time**; **Library lets you add your own commands**
  (backed by the existing snippets — one list, also reachable from the command palette).
- **Services panel: "why is this box sad" triage.** A **Failed** toggle lists only failed units
  (`systemctl --state=failed`), and a per-service **Logs** button opens a session following
  `journalctl -u <unit> -f` — the same move as Docker logs, live in a real terminal. New library
  recipes for fleet `systemctl --failed` and `list-timers`. All via the `run` op; agent untouched.
- **Diagnostics: on-demand deep probes.** The Storage tab gains **disk health** (lsblk · SMART ·
  ZFS) and the Network tab gains **neighbors & firewall** (`ip neigh` · `nft`/`iptables`), loaded
  on demand and shown as labeled read-only text. Degrades cleanly without root (shows "needs root",
  never a silent empty list). Via the `run` op; agent untouched.
- **Toolbox → SSH keys: host-to-host deploy keys.** A dev host can now `ssh` into other
  fleet hosts (deploy/test on prod) without running AI agents there. The private key is
  **generated on the source host and never leaves it** (`~/.ssh/webterm_ed25519`, via the
  existing `run`/`fs_read` agent ops — the agent itself is untouched, no fleet update);
  WebTerm stores only the public key + fingerprint and the **deployment graph** (which
  targets carry it), so access is inventoried and revocable per edge. Deploying appends the
  key idempotently to the target agent user's `~/.ssh/authorized_keys` (perms 700/600,
  one line per key even across option changes); revoking matches the key **blob**, so a
  manually edited line still gets removed and foreign keys are preserved. Guardrails:
  the public key read back from the host is strictly validated (a compromised source can't
  smuggle extra `authorized_keys` lines onto targets); deploying demands a **fresh**
  2FA/password check even on hosts without `require_2fa` (granting durable SSH access must
  cost a factor — a stolen cookie alone can't plant a key) and sends an email alert; an
  **anti-pivot guard** warns before creating access chains (a host that is both source and
  target); optional `from="IP"` restriction per deployment; automation tokens can't reach
  any of it. Verify reconciles reality (`deployed` / `edited on target` / `missing`), and
  deleting a key refuses while active deployments exist. **Multi-target deploy** (one
  fresh-factor check authorizes the key to N hosts, per-target results), **Test connection**
  (ssh from the source to a target with the deploy key — BatchMode, accept-new TOFU — reports
  reachability without touching the target), an idempotent **~/.ssh/config alias** on the
  source so `ssh <name>` works without `-i`, and a guided **Rotate** (fresh keypair →
  redeploy to every target → drop the old key, no window without access).
- **Connections: InfluxDB 1.x and 2.x.** 1.x uses the ask/stored password model (the client's
  `password:` prompt). 2.x authenticates with an API token: a launcher emits its own hidden
  prompt and passes the token to `influx v1 shell` only through the process environment —
  never the command line or the transcript — so the token can be stored in the vault like any
  password, or left to the host's own `influx config`.

## [2.7.0] — 2026-09-28 · agent (53)

Two headline features: the **Toolbox** (databases, command library, history) and **named split
views**. **This release updates the agent (52→53)** for stored-credential injection; older agents
keep working (they just ignore the new field and fall back to `ask`).

**Toolbox** — a per-host side panel for the day-to-day work that isn't "open a shell and remember
the flags." Three tabs, reached from a host's page or from inside a session.

**Split views** — turn 2–4 open sessions into a **named**, saved layout (2 = a resizable split with
a draggable divider, 3–4 = a 2×2 grid). Each split view rides in the tab bar as its own chip beside
the session tabs; click to switch between layouts and single sessions like tabs (leaving a split
keeps its chip, so you return anytime). Panes are bordered — the focused one gets an accent border —
and **broadcast** types into every pane at once. Create one from the **"+ Split view"** button,
**right-click → Add to split view**, or **Alt+D**. Definitions are saved **server-side** (they
follow you across devices); the same session may appear in a tab and in split views, but only the
view you're on is live, so a session never fights itself for size. Details:
[docs/design/SPLIT-VIEWS.md](docs/design/SPLIT-VIEWS.md).

### Added

- **Connections** — saved database launchers. One click opens a session that runs the right client
  on the host (`psql`/`mysql`/`mongosh`/`clickhouse-client`/`redis-cli`) with host, port, user and db
  pre-filled — no memorizing connection strings. Two credential policies:
  - **Ask** (default): the client prompts for the password; WebTerm stores nothing.
  - **Stored**: the password is encrypted in the vault (same Fernet vault as SSH creds) and the agent
    types it once into the client's password prompt on the PTY. It never appears in argv, the process
    list, the environment, a file, or the transcript. Redis has no password prompt, so it stays on
    *ask*. On a 2FA host, both launching a connection **and** creating/editing/deleting one cost a
    step-up factor — a connection is a credentialed hole into the host, so a stolen cookie can't
    re-target a stored connection to harvest its password.
- **Library** — built-in command recipes (git, docker, systemd, system, db) with `{placeholder}`s.
  Click to copy; paste into any terminal. Works from the host page too, without an open session.
- **History** — the host's own command history (from OSC 133 shell integration), searchable, click to
  copy. 2FA-gated like the rest of the history API.
- **Apps presets** for the database & observability web consoles (Adminer, pgAdmin, phpMyAdmin,
  Mongo Express, Kibana, ClickHouse) so a forward to one gets the right label, colour and glyph.

### Fixed

- Deleting or uninstalling a host now removes its saved connections too — the `ON DELETE CASCADE`
  is inert without `PRAGMA foreign_keys`, and host ids get reused, so an orphaned row could otherwise
  surface a stored credential on a different host.
- The agent type-guards the injected credential field, so a malformed control frame can't crash the
  reader loop.

Verified: full Playwright UI suite (e2e-session 79/79, axe 0 serious, FS API 35, features 8), gateway
suites (connection CRUD step-up + host-delete cleanup + validation, agent injection + type-guard),
i18n en/ro parity.

## [2.6.4] — 2026-09-27 · agent (52)

Dependency maintenance. **No agent change** (still 52). The dependabot group updates were applied
onto current main and each verified, rather than merging the diverged auto-PRs.

### Changed

- **Frontend deps** bumped: CodeMirror 6.x, `@fontsource/jetbrains-mono`, `qrcode-generator`,
  autoprefixer, postcss, typescript-eslint, eslint tooling. The `@xterm/addon-*` minor bumps were
  **held back** — they target xterm 6.x and break the terminal on our xterm 5.5 (caught by e2e); they
  wait for a deliberate xterm 6 upgrade.
- **Gateway deps** bumped: FastAPI 0.139→0.141.1, uvicorn 0.50→0.52.4, cryptography 50.0.0→50.0.1;
  `requirements.lock` regenerated with hashes (pip-audit clean, lock in sync).
- **CI actions** (checkout, docker build-push) and the bundled **Authentik** image pin (2026.8.3)
  bumped.

Verified: full Playwright UI suite (e2e-session 79/79, axe 0 serious, FS API 35, features 8) and the
gateway test suites pass on the new versions.

## [2.6.3] — 2026-09-27 · agent (52)

Polish on the OS-updates feature. **No agent change** (still 52) — gateway + UI only.

### Changed

- **The updates badge is readable now.** It was a translucent 15%-opacity fill with pale text and
  almost no contrast; it's now a solid amber pill (dark text) — red with white text when there are
  security updates — matching the broadcast button's weight.
- **"Upgrade in a terminal" on a host without sudo now shows what to do next.** Instead of a dead-end
  "needs root" line, it lists the options and leaves the choice to you: run it yourself as root, or
  grant the agent user passwordless sudo (with the exact `sudoers.d` command to copy) so the button
  works next time. It runs nothing on its own and drops you into a shell.

## [2.6.2] — 2026-09-27 · agent (52)

Follow-ups to the machine-management features, from continued testing. **This release updates the
agent (51 → 52)** — hosts update on reconnect (deferred while a host has open sessions).

### Fixed

- **The updates badge clears after you upgrade.** The agent's update count was cached for 6h, so the
  sidebar badge lingered even once the host was up to date. An on-demand diagnostics refresh now
  forces a fresh check (bypassing the cache), and finishing an "upgrade in a terminal" session
  triggers that refresh automatically — the badge clears on its own.
- **"Upgrade in a terminal" no longer leaves a lingering root shell.** After the upgrade (or the
  guidance message on a host without sudo) the session ends instead of `exec`-ing a fresh login
  shell — which, on a root agent, was an extra persistent root prompt. The scrollback stays
  readable; open a normal session if you want a shell.
- **dnf hosts can report "up to date".** The dnf update check now distinguishes 0 pending from a
  failed check via the command's exit code (100 = updates, 0 = current), instead of showing nothing.
- A non-numeric `WEBTERM_UPDATES_CHECK_SECS` no longer crashes the agent at startup (falls back to
  the 6h default), and a Wake-on-LAN request with a numeric (not string) MAC/broadcast is reported
  as a clean `wake_error` rather than an internal error.

### Added

- **Pending-updates badge on Arch, openSUSE and Alpine too** — the agent now also counts updates via
  `checkupdates` (pacman), `zypper` and `apk`, not just apt/dnf.

## [2.6.1] — 2026-09-27 · agent (51)

Fixes from a five-reviewer audit of the 2.6.0 machine-management features. **No agent change**
(still 51) — gateway + UI only, no host update.

### Fixed

- **"Upgrade in a terminal" no longer hangs on hosts without sudo.** It is now privilege-aware:
  as root it upgrades directly; with passwordless sudo it uses `sudo sh -c`; otherwise it prints
  the exact command (correctly quoted as one `sudo sh -c '…'`, so the whole `apt-get update &&
  upgrade` runs as root) and drops you into a shell — no unanswerable password prompt. Fixes the
  default dedicated `webterm` user (which has no sudo). README documents which OS/managers the
  agent's features support.
- **A poisoned host can't take down the fleet list.** `_host_updates` and the Wake-on-LAN
  interface parser now type-check the diagnostics JSON before reading it — a compromised or buggy
  agent storing a non-object top-level value (`[1,2]`, `42`, `"x"`) used to raise on every host in
  the listing and 500 the shared `/api/hosts` view.
- **Services / ports panels tell you when the tool is missing.** `systemctl list-units` no longer
  hides its stderr, so a host without systemd returns a clear "systemctl not available" instead of
  a silent empty list; the ports tab does the same for a missing `ss`.
- Updates badge announces the security-update count to screen readers (not just sighted users), and
  the Diagnostics modal resets its Ports tab per host.

### Tests

- `_host_updates` / `_host_ipv4_ifaces` now covered for malformed diagnostics JSON (the 500 path),
  valid parse, and the `count`-as-bool rejection.

## [2.6.0] — 2026-09-26 · agent (51)

Machine management from the same pane: OS updates, systemd services, listening ports — plus the
split view gets a proper home. **This release updates the agent (50 → 51)** — hosts update on
reconnect (deferred while a host has open sessions).

### Added

- **Pending OS updates, surfaced.** The agent counts pending updates (apt / dnf, checked every 6h,
  read-only) and reports them in diagnostics. A host with updates shows a **badge in the sidebar**
  (red when any are security) — you see it without opening the host. Click it to review the count,
  then **Upgrade in a terminal**: WebTerm opens a session running the upgrade command for the
  detected manager. It never installs for you — it's glue to the terminal, not a package-manager UI.
  Off with `WEBTERM_UPDATES_CHECK_SECS=0`.
- **systemd services panel** (toolbar, agent hosts): list units with live state, filter, and
  **start / stop / restart** — through the agent's `run` op, step-up-gated on 2FA hosts. Runs as the
  agent's user, so system units need the right privileges (surfaced, not silently swallowed).
- **Listening ports in Diagnostics.** A new **Ports** tab runs `ss -tulnp` on demand: protocol,
  port, address and the owning process (process names need root).
- **Path-friendly selection at the shell prompt.** tmux `word-separators` now mirror the browser
  terminal's, so with mouse mode on a double-click on `/etc/nginx/nginx.conf` at the prompt selects
  the whole path — matching how it already behaved inside vim / Claude Code.

### Fixed / hardened (agent v51)

- **Wake-on-LAN uses a reliable interface signal.** The agent reports a `physical` flag per NIC
  (has `/sys/class/net/<n>/device`); the gateway filters wake candidates on that instead of guessing
  from the interface name (the name-prefix rule stays as the v50 fallback).
- `fs_stat` derives dir/link from the same `lstat` (no re-stat, no symlink-follow) — a symlink to a
  directory now reports `link=true, dir=false`, consistent with `fs_list`.
- `send_magic_packet` validates the broadcast address (an IPv4 literal — a hostname would block the
  reader thread on DNS) and the port range; a bad port is a clean `wake_error`, not `internal`.

## [2.5.2] — 2026-09-26 · agent (50)

Quality-of-life around alerts, the file manager and multi-terminal, plus the fixes from a
five-reviewer audit of everything shipped in the last week. **No agent change** (still 50).

### Added

- **Mute offline alerts per host.** A bell on the offline host's sidebar row: mute a machine you
  stopped on purpose and it emails nothing while it is down; unmuting re-arms the alert (a host
  still down alerts once again — you asked to know). The sent-once dedup now **persists in the DB**,
  so a gateway restart no longer re-sends an email for every host that was already down — that was
  where the "one more offline email after every deploy" came from. On a 2FA host, muting requires
  **step-up**: silencing monitoring is exactly what a stolen cookie would want to buy.
- **Copy name / path in the file manager.** Double-click a file name copies the name,
  triple-click copies the full path — through the standard copy toast, with the non-HTTPS fallback.
- **Split view instead of the grid strip.** The entry moved where it belongs: a button **in the tab
  bar** (the permanent bar above the workspace is gone — it cost a line of screen even unused).
  Two sessions now make a real **resizable split** (drag the divider; arrow keys; double-click
  resets; persisted), 3–4 keep the 2×2 grid. Broadcast and exit sit next to the button while active.
- **Unicode 11 widths** (Settings → Terminal, off by default): emoji and wide CJK take the right
  number of cells so TUI boxes stay aligned. Lazy-loaded only when enabled. (Font ligatures were
  investigated and dropped: the xterm addon needs Node/Electron APIs — it cannot run in a browser.)

### Fixed

- **Wake-on-LAN on hosts with Docker.** Virtual interfaces (`docker0`, `br-*`, `veth*`, VPNs) no
  longer qualify as wake target or relay peer: the bridge sorts before `eth0` in diagnostics, so
  the old code could pick the bridge MAC and "find" a peer on another physical LAN via 172.17/16 —
  a silent false success. /31–/32 interfaces (no real broadcast) are excluded, peers still on
  agent v49 are skipped during a rollout, and the "neighbour too old" error now says so.
- **The install password is validated** to a shell-safe alphabet (letters/digits/`._-`, max 64) at
  all three intake points — it gets interpolated into the copied one-liner, where a quote or
  `$(…)` would break or alter the very command you paste on the host.
- **Unknown `app_type` is a 400 now**, not a silent coercion that made a promote "succeed" while
  the tile never appeared.
- **Alert sweep is storm-proof.** The offline alert used to be sent before the dedup flag was
  persisted, with the DB write unguarded — a full disk (reads work, writes fail) would have meant
  one email per host per sweep. A RAM backstop plus per-host error isolation closes it.
- **New-file dialog hardened**: the name must be a bare filename (`/` and `..` rejected), and the
  duplicate check re-lists the directory just before creating — a file made in the terminal after
  the last listing can no longer be silently truncated. Dialogs are mutually exclusive and
  keyboard navigation pauses under the delete confirmation.
- Small Track A polish: switching hosts quickly can't show the previous host's app buttons; the
  ⌘K selection no longer shifts when apps load; un-starring then re-starring a forward keeps its
  app type (Proxmox stays orange).

### Docs / tests

- README caught up on: install-link TTL + password (2.4.1), file create/copy, the offline host row.
- New tests: WoL virtual-interface and /32 paths, mute step-up asymmetry, hermetic agent
  `fs_stat` + `fs_write` offset-conflict; the alerts test moved to the persisted-dedup model.

## [2.5.1] — 2026-09-24 · agent (50)

A small file-manager convenience and a cosmetic fix. **No agent change** (still 50) — hosts need no update.

### Added

- **Create a file, not just a folder.** The file manager's new **+📄** opens a small dialog: name the
  file, then either create it **Empty** or **From clipboard** — the latter reads your clipboard and
  writes it straight into the new file, so pasting a config or key is one step instead of upload-a-file.
  Either way the editor opens on it (atomic save, mtime-conflict detection). Clipboard reading needs
  HTTPS and a click; if the browser refuses, the dialog stays open with **Empty** as a fallback.

### Fixed

- **`upgrade.sh` no longer warns after a clean prune.** A trailing test left a non-zero exit that
  tripped the warning path, printing a spurious "prune skipped" even when old images were removed fine.

## [2.5.0] — 2026-09-24 · agent (50)

Reach the tools behind the bastion without leaving it, and wake the machines that are off.
**This release updates the agent (49 → 50)** — hosts update on reconnect (deferred while a host has
open sessions).

### Added

- **App bookmarks for Proxmox / Portainer / Grafana / anything web.** A wizard ("Add app") turns a
  service on a host into a named tile — internally just a `https` port-forward on its own subdomain,
  behind your passkeys, so there's nothing new to secure. Apps show on an **Apps** strip on the
  dashboard, as buttons on the host page, and open by name from ⌘K; any existing forward can be
  promoted (☆). A bookmark is a forward + a little metadata (`app_type`); `/api/apps` aggregates
  them across the fleet without exposing the internal `host:port`. An honest SSO hint (no helper):
  point the app's OIDC at the same Authentik WebTerm uses and it's one login — WebTerm holds no app
  credentials and provisions nothing.
- **Wake-on-LAN.** A **Wake** button on an offline agent host: a neighbouring online agent on the
  same LAN sends the magic packet, so a powered-off machine comes back without a trip to it. The
  MAC comes from the host's last diagnostics; the neighbour is matched by the peers' own LAN IPs
  (not the NAT'd source IP). New agent op; needs `iproute2` on the host and an online peer on the
  same LAN.

### Fixed (agent hardening, v50)

- **Resumable upload: the agent verifies `st_size == offset` before an O_APPEND write** — a mismatch
  (stale gateway cache, partial-chunk retry) is refused as a conflict so the client resyncs, closing
  the blind-append duplication path at its source (the gateway side was fixed in 2.3.x).
- **`fs_stat` — an O(1) size probe.** Resume/GC used a directory listing capped at `FS_MAX_LIST`, so
  a resume silently restarted from 0 in a folder with more than ~2000 entries; it now stats the temp
  directly (falling back to the listing on pre-v50 agents while the fleet updates).

## [2.4.1] — 2026-09-24 · agent (49)

Enrollment hardening and disk hygiene. Gateway/tooling only; agent unchanged.

### Added

- **A configurable validity window and an optional password on install links.** When you add a
  host (or a group enrollment token), you now choose how long the link is valid (15 min / 1 h /
  24 h / 7 d; default 1 h, was a fixed 24 h) and may set a temporary **install password**. The
  password is required at install time and travels as an HTTP header (`X-Enroll-Pass`), never in
  the URL — so a link captured in a proxy/access log can't be used on its own. It's checked before
  the single-use token is claimed (a wrong guess doesn't burn the link) and rate-limited per host/
  group so the URL can't be used as a brute-force oracle. Deliver it out-of-band for real
  defence-in-depth.
- **Unused install links are visible.** A host whose install link is still valid and unclaimed
  shows an "install link active (unused)" badge in the sidebar (flagging whether it's
  password-protected), so a forgotten or leaked link gets noticed; it clears when the agent first
  connects or the link expires.

### Changed

- **`upgrade.sh` now prunes old images**, keeping the last 7 versions (override with
  `WEBTERM_KEEP_IMAGES`) for manual rollback, plus always the running image and the rollback
  target. Every upgrade used to leave the old ~300 MB image on disk forever.

### Notes

- **Rolling the gateway back while agents are ahead is safe by design.** A rolled-back gateway
  never downgrades an agent (it only pushes when the host's version is *older*, and the agent
  refuses downgrades regardless), and agent wire changes are additive, so an older gateway talking
  to a newer agent stays compatible — you simply lose newer features until you roll forward.

## [2.4.0] — 2026-09-24 · agent (49)

A feature release built entirely on the existing agent — **no fleet update** (agent stays at 49).
Docker/tar run through the agent's existing `run` op; container shells reuse the session `cmd` the
agent already supported. Every item was reviewed by adversarial audits and proven end-to-end before
shipping.

### Added

- **Docker panel** (toolbar button, agent hosts). Tabs for **containers / images / volumes /
  networks**, listed by running the host's `docker` CLI through the agent (no new agent op, no extra
  daemon exposure). **Start / stop / restart** a container, view its **logs**, and open a **shell
  inside a running container** in its own terminal tab — `docker exec` with bash and an `sh` fallback
  so it works on minimal images (alpine/busybox) too. The container shell lives in tmux, so it
  survives a reconnect like any session. Reads and actions take the same 2FA step-up as any host
  action; logs (a classic secret store) are gated too.
- **Multi-terminal grid + input broadcast.** Pick 2–4 open sessions into a **2×2 grid**, all live at
  once; toggle **broadcast** to type into every pane simultaneously, with an amber band on each pane
  so there's no doubt where the keys land. A picker chooses exactly which terminals go in the grid.
- **Download a folder (or file) as a `.tgz` archive** from the file panel — tarred on the host and
  streamed down, with the host-side temp cleaned up even if the download is aborted.
- **Resizable sidebar** — drag the edge (or arrow keys on the handle, double-click to reset) to
  trade list detail for terminal width; persisted per browser.
- **Offline hosts** sink to the bottom of their sidebar group with **how long they've been down** and
  an editable **note** ("why is it down"), shown on the Dashboard too; a collapsed group's count
  turns into `alive/total`.

### Changed

- Account-secret prompts (SMTP/backup/signing/passkey/user-delete re-auth) now use a **masked modal**
  instead of `window.prompt`, which showed the password in cleartext.

## [2.3.3] — 2026-09-23 · agent (49)

Sidebar ergonomics for powered-off hosts, plus the fixes from a UI/accessibility audit of the
recent surfaces. Gateway untouched beyond version; agent unchanged.

### Added

- **Offline hosts sink to the bottom of their sidebar group**, with how long they have been down
  (last heartbeat; hover for the exact date) and a **note** — "why is it down" survives the two
  weeks it takes to forget. The ✎ button edits it in place; the note also shows on the Dashboard's
  offline cards. A collapsed group's count turns into `alive/total` so hidden down hosts stay
  visible.

### Fixed

- **Account passwords are no longer typed into `window.prompt()` in cleartext.** Every re-auth
  flow (SMTP settings, user delete, backup and signing-key downloads, TOTP enrolment, passkey
  add/remove) now uses a proper masked modal with focus-trap and Escape; short-lived TOTP/email
  codes deliberately stay visible while typing.
- **Hosts can be selected from the sidebar by keyboard** — the host name is a real button now
  (rows were click-only divs; the ⌘K palette was the only keyboard path).
- The ✎ note/rename buttons were invisible on touch devices (hover-only reveal); the settings-gear
  status dot carried a hard-coded, language-mixed aria-label (dropped — the parent button's
  translated title carries the state); threshold-save errors rendered two sections away from the
  button that caused them.

## [2.3.2] — 2026-09-23 · agent (49)

A seven-day retrospective inspection: three adversarial reviews (upload protocol, the 2.3.1
security fixes themselves, frontend) plus a cross-cutting sweep. Every critical finding was
re-verified against code or a live PoC before fixing. Gateway/interface only; agent unchanged.

### Security

- **The OSC filter closes two ESC+C1 desync bypasses.** A C1 control is an "anywhere" transition
  in the VT parser, so `ESC` followed by `0xC2 0x9D` still starts an OSC — but the filter's
  pass-through branch emitted the bytes raw, and an OSC 52 (clipboard exfiltration) sailed through
  verbatim; same after a benign OSC terminated by a dangling ESC. Both confirmed with PoCs at
  every fragmentation boundary; one new state covers both, with five regression tests.
- **Any SMTP settings change now requires the account password.** Only the webhook re-authed;
  `smtp_host` did not — yet email confirmation codes (the fallback second factor) transit that
  server and the gateway AUTHs to it with the stored credential. A stolen cookie could repoint it
  and receive both. The notifications form also gains the previously-missing password prompt.
- **Uniform second-factor policy on account credential ops.** Rotating the account password,
  moving the recovery email, and deleting a co-admin now go through the same `second_gate` as
  passkeys/tokens/recovery codes (TOTP when enabled; the email-code-on-new-device escalation is
  unified instead of duplicated). The account tab also gains the 2FA prompt for user creation,
  gated in 2.3.1 but never wired into this form.

### Fixed

- **Resumable uploads: the silent-corruption and false-CRC-failure paths are closed.** A chunk
  dying after writing part of its blocks left the offset cache stale; the client's retry then
  passed the fast-path and the agent's blind `O_APPEND` glued the whole chunk after the partial —
  duplicated bytes mid-file, committed without error when CRC was off. And the client folded CRC
  at read time, so any re-sent slice counted twice: commit failed a *false* integrity check and
  deleted the good temp. The cache now invalidates on any chunk exception, and CRC accumulates
  only after a slice has confirmably landed. Also: commit/abort run under the per-upload lock,
  the tracking dicts evict instead of freezing at their cap, GC matches the full id range the
  API accepts, the chunk XHR gets a real timeout (a hung TCP connection froze the upload forever),
  and a mid-upload step-up expiry re-prompts instead of dying as an opaque 403.
- **Uploads survive closing the file panel — visible and cancellable.** The transfer always kept
  running, but invisibly: reopening showed an empty list and re-dropping the same file started a
  second writer on the same upload id. Upload state now lives in a module-level store; reopening
  shows the moving progress bar, cancel works, finished rows clean up.
- **A drop that misses the file panel no longer navigates the page away** (the browser opened the
  local file over the SPA, killing every open session view).
- **The toolbar load ring has a real accessible name** and its tooltip — the only place with the
  exact numbers — is reachable by keyboard, not just hover.

### Docs

- README documents resumable uploads with CRC-32 integrity (the 2.3.0 headline was missing) and
  the toolbar load ring.

## [2.3.1] — 2026-09-22 · agent (49)

Security hardening from an external adversarial audit. Gateway/interface only; agent unchanged at 49.

### Security

- **2FA can no longer be weakened with only the password.** Regenerating recovery codes and minting
  an automation token now require the second factor, not just the password — new recovery codes are
  themselves a valid second factor, and a `run`-scoped token is a persistent shell credential. (This
  also fixed a latent gap where disabling 2FA already required the factor but the UI never prompted
  for it.)
- **A writable share guest can no longer hold a session open past the owner's 2FA idle-lock.** Only
  an authenticated owner's input now counts as operator activity; a guest's keystrokes refresh only
  their own timer, so on a `require_2fa` host the session still locks when the owner steps away.
- **Distributed IPv6 login guessing no longer bypasses the global backstop** (the real-IP vs
  internal-key check was fooled by the `:` in IPv6 addresses).
- **The untrusted-device OSC filter now also catches the 8-bit C1 form** of OSC 52/133 (`0xC2 0x9D` /
  `0xC2 0x9C`), and the serial device path is normalized before the `/dev/` check.
- **Resumable uploads**: a per-upload lock serializes concurrent chunks (a same-offset race could
  duplicate bytes), the in-memory maps are bounded, and the abandoned-temp cleanup is strict.

## [2.3.0] — 2026-09-22 · agent (49)

Carries an agent update (48 → 49, fleet-wide auto-update): a new `fs_crc32` op for upload integrity.

### Added — big-file uploads that survive a dropped connection

- Drag & drop used to be one HTTP request per file: a drop at 90% of a large upload restarted from
  zero, so you reached for scp/rsync. Now the browser **slices the file** (`File.slice`, no RAM) and
  sends each part with an offset under a stable `upload_id`; the gateway appends to a persistent
  `.wtpart` temp and commits with the same **atomic rename**. On any failure — wifi blip, laptop
  sleep, even a **gateway restart** — the client asks how much landed and **resumes from that byte**,
  with per-chunk retry/backoff; a desynced or duplicate chunk gets a 409 and re-syncs instead of
  corrupting. The `upload_id` is kept so re-selecting the same file after a reload resumes it; cancel
  aborts and deletes the temp; abandoned temps are cleaned up after 24h.
- **Integrity check**: the browser computes a **CRC-32** while it reads, and on commit the agent
  CRC-32s the file **before** the atomic rename — a corrupted upload (disk error, truncation) never
  reaches the target. **A real progress bar** replaces the bare percentage (byte-level, colored by
  state). This replaces scp/rsync for reliably pushing a big file or folder; rsync stays better for
  *incremental* sync (only changed blocks) and directory mirroring.

## [2.2.1] — 2026-09-19 · agent (48)

Gateway and interface only; agent unchanged at 48.

### Added — host load at a glance in the toolbar

- The session toolbar now carries a small **dual-arc ring** between the session name and the search
  button: outer arc **CPU**, inner arc **memory**, colored by pressure (green under 70%, amber under
  90%, red above). It reads the metrics already in the 5-second poll — no new requests, no agent
  change — moves only on update (and respects reduced-motion), and shows only for online agent hosts.
  Hover it for exact CPU / memory / load, with a pointer to Diagnostics for swap and the rest.

## [2.2.0] — 2026-09-12 · agent (48)

First release that carries an **agent update** (47 → 48): installed agents update themselves to
it automatically, so the new diagnostics snapshot lights up fleet-wide after the gateway upgrade.

### Added — host diagnostics you can read from the UI

- The **Diagnostics panel** went from "connection state + event log" to a full, tabbed host view:
  **Overview** (system: OS/kernel/uptime/arch; CPU model/cores/load; memory + swap with usage
  bars), **Storage** (every filesystem, not just the fullest, with usage), **Network** (each
  interface with its IPv4/IPv6, MAC, MTU and traffic, plus the **routing table**), and **Logs**
  (the 7-day connection log and the agent log tail, now full-width).
- The agent collects this snapshot from `/proc`, `/sys` and `ip` — pure stdlib, best-effort per
  field, on a worker thread so it never blocks the event loop. It's **pushed on (re)connect and
  hourly**, and on-demand via a **Refresh** button. The gateway **persists the last snapshot**, so
  a host's IPs, routes and disks stay visible **even when it's offline** — labelled "as of …".

### Added — confirm before signing out

- **Sign out** now asks for confirmation (a small dialog). On a terminal app an accidental logout
  means re-authenticating; the prompt notes that tmux sessions keep running and reattach next login.

## [2.1.2] — 2026-09-12 · agent (47)

Gateway and interface only; agent unchanged at 47. No user-facing behaviour change — an internal
refactor of the Settings modal plus a CI robustness fix, released so the cleaner codebase ships.

### Changed — Settings modal broken up

- `SettingsModal.tsx` had grown into a ~2489-line god-component holding ~80 pieces of state across
  every tab. It's now a **94-line shell** (header + category rail + tab dispatch) with each section
  extracted into its own `frontend/src/components/settings/*Tab.tsx` — **AuditTab, PreferencesTab,
  AccountTab, AppearanceTab, NotificationsTab, BackupTab, SecurityTab**. Each tab owns its state and
  loads on mount, so a section's data is fetched when you open it, not eagerly on every modal open.
  Shared class strings and the `downloadBlob` helper live in `settings/ui.ts`. Pure refactor:
  verified per tab with tsc + eslint + i18n parity, and end-to-end (backup round-trip, features,
  accessibility, mobile) with no behaviour change.

### Fixed

- The **E2E-sessions** CI step is now retry-safe (idempotent setup-or-login), so a timing flake in
  that one test can no longer block a release the way it did for 2.1.1.

## [2.1.1] — 2026-09-11 · agent (47)

Gateway and interface only; agent unchanged at 47. A UX / accessibility pass over the 2.1.0
features, from a follow-up frontend audit.

### Changed — fleet onboarding is where you add hosts

- Creating a **group enrollment token** moved from Settings → Security (three levels deep, never
  linked to "+ host") into the Add-host flow: a **"One host / Many machines"** switch, with the
  reusable install one-liner shown in place. The token **list + revoke** stay in Settings → Security
  as the credential-management surface (with a pointer and an empty state). Onboarding a fleet is now
  found where you'd look for it.

### Fixed

- **Hardcoded strings in the sidebar** were showing in English (or, in one case, Romanian) instead
  of going through the translation layer — including one where the translation key already existed,
  unused. Now routed through `t()`; a real bug where **tag filtering was case-sensitive**
  (`Prod` didn't match a search for `prod`) is fixed too.
- **Fleet-run on 2FA-protected hosts** no longer fires a passkey prompt per host in parallel (or an
  SSO redirect that abandoned the whole run). The required hosts are unlocked **serially before**
  the parallel dispatch; a host whose step-up is cancelled is marked skipped.
- **SSH key generation** is no longer a dead end when adding a new host — a hint explains to save
  the host first, then generate the key (generation needs the host to exist).

### Accessibility

- One-time secret reveals (group token, personal automation token) now **announce** to screen
  readers (`role=status`/`aria-live`), and the personal token gained the **copy button** it was
  missing. The terminal region carries a permanent screen-reader hint (how to enable Accessibility
  mode, `Ctrl+M` to leave) so a blind user isn't dropped into silence. Fleet host-selection chips
  got `aria-pressed`; the group-token rows got text alternatives for the folder arrow and 2FA badge.

### Friendly

- Add-host **tag input suggests tags already in use** (stops `web` / `webserver` fragmentation).
  Saved fleet commands use an inline name field (not a browser prompt), **confirm before
  overwriting**, and say they're saved in this browser. The group-token list shows an empty state.

## [2.1.0] — 2026-09-11 · agent (47)

Gateway and interface only: the agent is unchanged at 47, nothing in the fleet needs updating.
Features from a product review — each extends a mechanism that already existed rather than adding a
new subsystem, and each keeps the "single replica, no always-on background state" design.

### Added — fleet-scale onboarding (group enrollment tokens)

- WebTerm called itself a *fleet* manager but hosts were enrolled one at a time. A **group
  enrollment token** gives you one reusable install one-liner to run on many machines: each run
  auto-creates a host with its **own** agent token, so every machine stays individually revocable —
  the per-host trust model is not eroded; the group token only *authorizes* creation. Security-first
  and opt-in: creating one re-auths **and** passes the second factor (it's a provisioning-class
  credential); expiry is mandatory; a max-uses cap is enforced **atomically** (TOCTOU-safe — two
  concurrent installs can't both slip past `max_uses=1`); it's revocable; every auto-enrollment is
  **audited and alerted**. New hosts inherit the group's folder + require-2FA and get a placeholder
  name that the agent's hostname replaces on first connect. Manage under Settings → Security.

### Added — security-event alerts (login/credential events → webhook + email)

- The alert path (`_fire` → email **and** webhook) already fired on new-device logins, credential
  changes, agent relocation, host-offline and more. Three rare-but-critical events were missing and
  now alert too: a **new account** created (a new equal admin), a **new automation token**, and a
  **2FA-protected host unlocked** via step-up. Per-command fleet-run was deliberately *not* added —
  it would be noise and is already in the audit log.

### Added — host tags + tag filtering

- Folders are a single hierarchy; **tags** scale a fleet ("all prod", "all debian"). Set tags when
  adding/editing a host; the sidebar search matches them and each host shows clickable tag chips
  that filter the list by that tag.

### Added — SSH key helpers for direct-SSH hosts

- For a direct-SSH host you can now **generate an Ed25519 key pair** from the UI (the private key is
  stored encrypted in the vault, the public key is shown once to drop into `authorized_keys`) and
  **show the public key** again later (re-derived from the stored key). No more `ssh-keygen` +
  copying files by hand.

### Added — saved fleet commands

- Fleet-run can **save a command under a name** and reload it in one click. Stored per-browser
  (localStorage), deliberately not in the gateway: an in-gateway scheduler would break the
  no-always-on-state design, so this stays a manual, re-runnable convenience over the existing
  guardrail-checked `/run` path.

### Added — installable PWA

- The manifest and icons existed; a small, deploy-safe **service worker** now makes WebTerm
  installable (add to home screen / desktop). It is network-first for navigations and hash-named
  assets (a deploy never serves a stale page) and **bypasses every live path** (`/api`, WebSockets,
  `/agent`, forwards, `/install`) so terminals always hit the network.

### Tests

- New Playwright e2e for the group-token and tag UIs, wired into CI; hermetic backend suites for
  group enrollment, the new security-event alerts, SSH key-gen, and host-tag normalization.

## [2.0.20] — 2026-09-11 · agent (47)

Gateway and interface only: the agent is unchanged at 47, nothing in the fleet needs updating.
Findings from a full audit pass (security, responsive/design, dead code).

### Security — two defense-in-depth gaps closed

- **Creating a second account and disabling TOTP now pass the same second factor as enrolling a
  passkey.** Both were gated by the account password alone; the rest of the credential-changing
  surface (password/email change, passkey enrol/remove) already requires — on a device the session
  has never been seen on, with SMTP configured — a code mailed to the account, or a TOTP/recovery
  code when 2FA is on. So an attacker with a stolen cookie + the known password, from a new device,
  could mint a second admin that survives the victim's "rotate the password" recovery, or strip
  TOTP with the password only. `create_user` and `totp_disable` now go through that same gate
  (`second_gate`).
- **Login timing no longer leaks whether an email exists via an oversized password.** The
  constant-time equaliser (a dummy verify) ran only when the account was missing; a password over
  the length cap short-circuited before the hash for an *existing* account (fast) while a
  non-existent one still hashed (slow). The dummy verify now runs whenever the real one is skipped.

### Added — off-host backup copy over rsync or FTPS (no rclone needed)

- The backup scripts can now push the (already-encrypted) archive off the host over **native
  rsync-over-SSH** (`WEBTERM_BACKUP_RSYNC=user@host:/path/`, key auth, `+_RSYNC_KEEP_DAYS`) or
  **FTPS** (`WEBTERM_BACKUP_FTPS=ftp://host/path/` with `curl --ssl-reqd`, which refuses a server
  that won't do TLS so the FTP password never crosses the wire in clear). Both sit alongside the
  existing rclone remote (S3/B2/Drive/…) — pick any or all. A backup that only lives on the machine
  you are backing up doesn't survive losing that machine; these give an off-host copy with tools
  everyone already has, no `rclone config`. Same guards as before: the copy is **refused unless the
  archive is encrypted**. Applies to both the WebTerm backup (`scripts/backup.sh`) and the Authentik
  backup (`deploy/authentik/backup.sh`).

### Added — configure an SFTP/FTPS backup destination from the UI (no env, no OAuth)

- **Settings → Backup** now offers **SFTP** and **FTPS** next to Google Drive and Dropbox: point the
  (already-encrypted) backup at your own server straight from the browser, no env var and no OAuth
  app to register. The gateway runs in a hardened container with no `rsync`/`ssh`/`curl` binary, so
  this is done in-process — `asyncssh` for SFTP (same SSH transport and security as rsync-over-SSH)
  and `ftplib.FTP_TLS` for FTPS. **Security first:** the SSH host key is **pinned on first use** — a
  probe shows you the `SHA256:` fingerprint to confirm and saving is blocked until you do, so a key
  that later changes is refused (anti-MITM); FTPS always verifies the server certificate (system CAs
  or an optional pinned CA/cert PEM for self-signed) and encrypts both channels. Credentials (SSH
  key / password) are encrypted at rest in the vault and never returned to the UI; both endpoints
  re-auth on the account password and are audited, and removing a destination wipes its credentials.

### Changed — touch targets on modal close buttons

- The ✕ close buttons in the About, Changelog and Keyboard-shortcuts dialogs now meet the 44px
  touch-target minimum on touch devices (they carry `wt-touch`, like the rest of the mobile
  controls). Desktop is unchanged (the rule is `@media (pointer: coarse)`).

### Removed — dead code

- Unused functions (`cloudbackup.forget_all`, `cliphistory.clear`), a dead CSS rule (`.wt-caret` +
  its `@keyframes`), ten unused i18n keys (from both catalogs), and a few unused imports/locals in
  tests. No behaviour change. (The agent is deliberately left byte-identical — a dead-code cleanup
  isn't worth a fleet-wide agent update, so it stays at 47.)

### Hardened — follow-up from a full audit (security / reliability / coverage)

- **The audit log can no longer be poisoned or rotated through `/api/login`.** The attempted email
  was marked as the audit *actor* before the lockout check, so an unauthenticated client could
  (a) inject arbitrary attribution and (b) flood the log — every request, including the `429`
  lockout responses, wrote a row — until genuine incident entries rotated out of the retained
  window. The email is now recorded only *after* passing the lockout gate (so a `429` carries no
  actor), and actor-less `429`s are dropped as scan noise like `401/403/404/405`. A real failed
  login still records the attempted email. Regression test added.
- **Container memory and PID limits** (`mem_limit: 1g`, `pids_limit: 512`) on the gateway in both
  compose files. Without them a leak or runaway output grew RSS unbounded and the kernel OOM-killer
  fired against the *host* — which also runs the reverse proxy (and optionally Authentik), so one
  leak could take the whole front door down. CPU is left uncapped on purpose (the gateway
  multiplexes every terminal; a hard cap would add interactive latency).
- **A failing off-host backup now alerts** instead of failing silently. The scheduled upload only
  recorded a field for the UI; an expired OAuth token or wrong passphrase meant you believed you
  had off-host copies you didn't. After two consecutive failures it emails/webhooks (throttled
  12h), and `/api/backup/cloud` now reports the age of the last successful off-host copy.
- **Log rotation on the default (Caddy) compose stack** — the prod stack already capped
  `json-file` logs (10m×5); the default path didn't, so a long-lived install could fill the disk
  with container logs and corrupt the SQLite WAL. Same cap now on both.
- **`restore.sh` pins its tool image by digest**, like `backup.sh`. Restore runs that image as
  root over the data volume, wiping and rewriting the DB and the vault key — the most destructive
  operation — so a floating tag was exactly the wrong place to trust whatever someone pushed.
- **Three hardcoded UI strings** (`aria-label`/`title` on the toast dismiss, the Add-host port
  field, the Agent section) now go through `t()` — they were English for Romanian users and screen
  readers. The i18n catalog test now also fails on literal `aria-label=`/`title=` so this class of
  miss regresses loudly.
- **Serial console gained tests.** The agent's `_configure_serial` (termios: baud / data bits /
  parity / stop bits / raw) and the raw byte bridge were shipping with zero automated coverage;
  `tests/serial_test.py` exercises them against a PTY.

## [2.0.19] — 2026-09-10 · agent (47)

Gateway and interface only: the agent is unchanged at 47, nothing in the fleet needs updating.

### Added — optional SSO / OpenID Connect (e.g. Authentik)

- WebTerm can now delegate login to an OIDC identity provider. A **"Sign in with &lt;provider&gt;"**
  button appears on the login page **only when SSO is configured** (issuer + client id + secret in
  `.env`); with no config, nothing changes — local email + password, passkeys and TOTP work exactly
  as before. See [docs/SSO.md](docs/SSO.md).

- The flow is authorization-code + **PKCE (S256)**, with single-use `state` **bound to the
  initiating browser** by a `__Host-` cookie (anti login-CSRF / session-fixation), `nonce`, and
  full `id_token` validation (RS256 allowlist — no `alg:none`/confusion, `iss` checked against the
  configured issuer, `aud`/`exp`/`iat`/`nonce`, JWKS via the provider) using PyJWT. The redirect URI
  is always derived from `WEBTERM_PUBLIC_URL`, never taken from a request (anti open-redirect).

- **Break-glass stays.** The local admin keeps its password (and passkey) and can always log in —
  the password form remains on the login page even when SSO is on, so a down IdP never locks you
  out. On first SSO login a user is provisioned; if its email matches an existing local account,
  the SSO identity is **linked** to that account (audited) — but only when the IdP asserts a
  **verified email**, so an unverified address can't be used to claim an existing account (e.g. the
  admin's); otherwise a new SSO user is created with a locked local password.

- **Access control lives in the IdP.** Each WebTerm instance is one OIDC *application*; bind it to
  a group (the reference stack ships `wt-access`) so only that group can reach the instance. An
  optional `WEBTERM_OIDC_ALLOWED_GROUPS` makes WebTerm re-check the group claim on top of the IdP.
  There is still no in-app RBAC — everyone who gets in is a full admin of that instance; separate
  trust levels by running separate instances (see [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md)).

- **2FA hosts under SSO** step up by re-authenticating at the IdP (`prompt=login`); the local
  break-glass admin still steps up with WebTerm's own passkey/password.

- Every login (local and SSO) and each host-session attach is written to the audit log
  (actor = email, IP, time), so per instance you can see who logged in and which hosts they
  reached; the IdP's own event log is the cross-instance "who reached which instance" view.

- **Bundle Authentik with one flag.** `install.sh --with-authentik` (or `deploy.sh --with-authentik`)
  runs Authentik in the same stack behind the same Traefik — via a compose **profile**, so
  standalone stays the default and nothing Authentik-related exists until you ask for it. It
  **generates the Authentik secrets unique to that install** (never shared defaults), waits for
  Authentik, and auto-creates the OIDC application, writing the `WEBTERM_OIDC_*` lines back. Also
  shipped: a separate `deploy/authentik/docker-compose.prod.yml` for the "one central Authentik, N
  WebTerms" topology, and `provision.py`/`provision.sh` that work against **any** existing Authentik.
  Authentik is pinned to a current stable line (`2026.8.x`); the provisioner and blueprint tolerate
  its cross-version model changes (flow slugs, `grant_types`, redirect-URI shape).

### Changed — login page: passkeys and SSO on one row

- The passkey and SSO buttons now sit **side by side on a single row**, each with an icon
  (a key, a shield). When only one method is available it takes the full width and shows its full
  label. The password form is unchanged and still on top.

### Fixed — a stale browser tab no longer breaks after a deploy

- WebTerm keeps your sessions alive across deploys (they live in tmux), so people leave tabs open.
  A deploy changes the hashed names of lazy-loaded chunks, so an old tab that then opened, say, the
  file editor hit *"Failed to fetch dynamically imported module"*. The app now catches Vite's
  `preloadError` and reloads once (throttled) to pick up the fresh assets.

## [2.0.18] — 2026-09-08 · agent (47)

Gateway and interface only: the agent is unchanged at 47, nothing in the fleet needs updating.

### Added — copy feedback and a per-terminal clipboard history with a paste picker

- Every copy now shows a brief "Copied" toast — a single subtle pill, bottom-centre, that
  fades on its own and never stacks. It fires on all copy paths, including a tmux mouse
  selection (OSC 52), which previously gave no feedback at all.

- Each terminal keeps its own clipboard history: everything you copied *in that terminal*,
  newest first, deduplicated, capped. Open the paste picker with Cmd/Ctrl+Shift+V (or the
  toolbar button / right-click) to browse it — ↑↓ to move, Enter to paste, click to paste.
  Entry #1 is your last copy and is preselected, so Cmd+Shift+V then Enter re-pastes the
  last thing. Plain Cmd/Ctrl+V is untouched — it still pastes the real system clipboard, so
  pasting something copied from another app keeps working.

- Pasting from the picker uses bracketed paste (multi-line stays inert — no accidental
  execution). "Paste & run" (the ⏎ button, or Shift+Enter) pastes *and* presses Enter — an
  explicit, clearly-labelled action, opt-in only, because auto-running pasted content is
  exactly what bracketed paste exists to prevent.

- The history is in-memory only, never written to disk or localStorage: the clipboard
  routinely holds passwords and tokens, so a persisted history would be a recoverable
  secret store. It clears on reload — the right trade-off for an infrastructure tool.
  Verified end-to-end in a real browser.

## [2.0.17] — 2026-09-07 · agent (47)

Gateway and interface only: the agent is unchanged at 47, nothing in the fleet needs updating.

### Fixed — switching tabs could revert the clipboard to an old selection

- Copy something, switch to another session tab, and paste — and you'd sometimes get an
  earlier value instead of what you just copied. On tab switch the gateway replays the
  session transcript, and a terminal that had emitted an OSC 52 clipboard write (a tmux
  mouse selection, `set-clipboard on`) has that sequence in its history. The replay
  re-ran it, and because switching tabs is itself fresh input, the 10-second anti-hijack
  window was open exactly then — so the stale selection overwrote the clipboard. The OSC 52
  handler now ignores sequences that arrive during history replay (the same guard the OSC
  133 command tracker already uses), so only a live selection writes the clipboard. The
  anti-hijack window for live output is unchanged. Both directions verified end-to-end in a
  real browser (without the guard the clipboard reverts; with it, it keeps the new value).

## [2.0.16] — 2026-09-03 · agent (47)

### Fixed — a very old tmux rejected the agent's config (`bad key: None`), agent 47

- On an older host the tmux config printed `tmux.conf:2: bad key: None` and other errors:
  `set -g prefix None`, `mouse on`, `set-clipboard`, and `focus-events` were all introduced
  in tmux 2.1 (2015), and an older tmux rejects them. tmux carries on past the errors so the
  session still worked, but with noise and with Ctrl-B still grabbed as the prefix. The agent
  now detects the tmux version (`tmux -V`) and emits those options only on 2.1+, keeping the
  universally-valid ones (`default-shell`, `history-limit`, …) everywhere — so the essential
  behaviour, including the correct login shell, still applies on old tmux, with no errors.
  Guarded by a test that checks version parsing and the config on both old and modern tmux.

## [2.0.15] — 2026-09-03 · agent (46)

The agent moved to 46 — reinstall or let it auto-update; older hosts crash-looping on the f_fsid error need a reinstall.

### Fixed — the agent crashed on connect on older Python (no `f_fsid`), agent 46

- On an older server the agent died the moment it connected, with
  `AttributeError: 'os.statvfs_result' object has no attribute 'f_fsid'`, and never
  started at all. The disk-metrics sampler deduplicated the two filesystems it reports
  (`/` and `~/.webterm`) by `st.f_fsid` — a field older Python builds don't expose on the
  statvfs result (and one that is 0 on many Linux filesystems anyway, so it wouldn't have
  deduplicated correctly). It now keys on `os.stat().st_dev`, which every Python and
  platform provides and which uniquely identifies a filesystem. Reproduced by sampling
  through a statvfs result stripped of `f_fsid`, and guarded by a test. Reinstall the agent
  on any host where it was crash-looping on this.

## [2.0.14] — 2026-09-02 · agent (45)

Gateway and interface only: the agent is unchanged at 45, nothing in the fleet needs updating.

### Added — drag tabs to reorder them, and the order stays put

- Tabs can now be dragged left/right into the order you want, and it persists across
  reloads. Dragging also switches the strip to manual ordering, so the activity sort
  (which reshuffles tabs by last use) stops moving them out from under you — the thing
  that made a tab hard to find once you'd learned its position. The activity toggle is
  still there when you want it; a drag just means "I'll place these myself." Verified
  end-to-end in a real browser. (Reordering is drag-based, so it's a desktop gesture;
  touch devices keep the manual/activity toggle.)

### Changed — a pinned host's IP change no longer emails, on dual-WAN

- A two-WAN server's agent flaps between the two public IPs, and the gateway used to send
  a "reconnected from a new IP" email each time (throttled to one an hour, but still noise
  for a machine that never moved). On a pinned host the anti-clone fence already proved it
  is the same machine, so an IP change there is just a network path — dual-WAN or DHCP, not
  a relocation. The email is now suppressed for pinned hosts; the change is still recorded
  in the agent event log for audit. Unpinned hosts still get the alert. Consistent with the
  conflict-alert suppression from 2.0.13.

## [2.0.13] — 2026-09-02 · agent (45)

Gateway only: the agent is unchanged at 45, nothing in the fleet needs updating.

### Fixed — a dual-WAN host's reconnect froze its open terminals

- On a server with two WANs, the agent re-connects over the second WAN before the first
  connection is detected as dead, so the gateway *supersedes* the old connection with the
  new one. The old connection's teardown then runs a tick later — after the registry
  already points at the new connection — so its `was_current` check is false and it skips
  detaching the hubs. They stay marked attached, the new connection's re-attach is a no-op,
  and the live sessions are never handed to the new transport: the agent shows connected
  but every open terminal is frozen, while new sessions work. `register_agent` now detaches
  the host's hubs on any supersede, so the reconnecting agent re-attaches them cleanly.
  Restarting the gateway (this upgrade) also recovers already-frozen sessions — no need to
  close anything.

- And the "repeated agent replacements — two machines share this token" alert no longer
  fires for a pinned host: the anti-clone fence already refuses a different machine, so a
  supersede on a pinned host is the same machine reconnecting (dual-WAN or a fast reconnect),
  not a shared token. The alert stays for unpinned hosts, where two machines really can
  alternate. Dual-WAN redundancy is now a supported, quiet setup.

## [2.0.12] — 2026-08-29 · agent (45)

Gateway and interface only: the agent is unchanged at 45, nothing in the fleet needs updating.

### Fixed — the Links menu now catches URLs that apps wrap themselves (Claude Code login)

- The Links menu rejoined a URL only when the *terminal* soft-wrapped it (xterm's isWrapped
  flag). But a TUI like Claude Code's login does its own wrapping — it emits the URL as
  separate, box-indented lines that xterm never marks as wrapped — so the menu showed only
  the first fragment (`…mcp_serv`) instead of the whole link. It now also joins a row to the
  next when the row is full to the edge (an app-side wrap), stripping the continuation's
  leading indentation so a boxed URL reassembles cleanly. Guarded so a short line ending in
  a URL isn't glued to the next line. Both the terminal-wrap and the app-wrap cases are
  verified end-to-end in a real browser and covered by unit tests.

## [2.0.11] — 2026-08-28 · agent (45)

Gateway and interface only: the agent is unchanged at 45, so nothing in the fleet needs
updating. A read-it-in-app changelog, a Links menu for URLs the terminal wraps, and the
rename-breaks-the-terminal fix.

### Fixed — renaming a host broke the terminal you already had open

- Renaming a host (or any edit) bounced the agent offline for a few seconds, and the
  terminal you already had open came back with a truncated last line, no cursor, and no
  way to type — while new sessions worked. Two faults compounded. First, the edit form
  always sends `connection_type` even for a pure rename, and the server treated any
  connection field *present* as a connection *change* — so every rename re-pointed the
  host, needlessly disconnecting the agent (and demanding step-up on 2FA hosts). The
  server now compares against the current values and only re-points when something
  actually changes, so a rename no longer touches the connection at all. Second, when a
  real connection change does drop the agent, the edit path pops the source before
  disconnecting it, so the agent's teardown skipped detaching the hubs — they stayed
  marked attached, the reconnect's re-attach was a no-op, and the new agent connection
  was never told to attach those sessions, so keystrokes went nowhere. The edit path now
  detaches the host's hubs explicitly. Both reproduced end-to-end in a real browser (the
  symptom needs the tmux backend, where sessions survive the bounce) and guarded by tests.

### Added — a Links menu that catches URLs the terminal breaks across lines

- Long URLs — an OAuth login link, for instance — wrap across terminal rows, and the
  inline click-to-open only works on a single unbroken line and only when the app isn't
  capturing the mouse (Claude Code's login has mouse tracking on, so clicks go to it, not
  the link). The result was copy-paste, made worse on mobile where a wrapped link is hard
  to tap. A new Links button (in the toolbar on desktop, the ⋯ menu and right-click on
  smaller screens) scans the terminal buffer, rejoins URLs across wrapped rows, and lists
  them — one tap to open in a new tab (noopener) or copy. It lives outside the terminal, so
  it works regardless of mouse mode or wrapping. Only http/https are ever offered, never
  javascript: or other schemes; the extractor is unit-tested and the wrapped-URL case is
  covered end-to-end in a real browser.

### Added — read the changelog inside WebTerm

- About → "What's new" now opens this changelog rendered in the app, so you can see what
  changed without leaving for GitHub. The gateway serves it from the copy baked into the
  image (so it works on an air-gapped deployment too), authenticated like any product view,
  and the current running version's section is highlighted. The Markdown is rendered as
  text nodes, not HTML — no injection surface even though the file is trusted. The changelog
  is parsed by a small purpose-built reader (no Markdown dependency), unit-tested.

## [2.0.10] — 2026-08-28 · agent (45)

A deep review of the resync/uninstall changes shipped in 2.0.9 — the reviewer's sharpest
findings were in that release's own fixes, which is exactly what the review was for — plus an
adversarial security audit of everything since 2.0.5. The agent moved to 45 for the token-leak
and hardening fixes; hosts on 44 keep working until they update.

### Security — a locked client could pull scrollback through the pong-timeout path (agent unaffected)

- The 2FA idle-lock and the ownerless share-viewer lock both withhold scrollback, and the
  sender's resync path checks for it — but `_flow_control` calls `_resync` directly on
  pong-timeout recovery, bypassing that check. A locked share guest could time its own pong
  (hold it past the 20s timeout, answer before the 40s hard cutoff) to land in that path and
  receive up to 256KiB of transcript the lock exists to withhold. `_resync` now refuses on a
  locked client itself — the only correct place, since it has more than one caller.

### Security — `ptyd.py uninstall` leaked the host token to a MITM (agent 45)

- Every agent connection pins the gateway certificate (TOFU) before sending the bearer
  token, so even in insecure mode the token is MITM-protected — except the uninstall
  notification, which used an unverified TLS context with no pin check at all. An on-path
  attacker during an uninstall could capture the host's persistent credential (still valid,
  since uninstall keeps the host on the gateway) and impersonate the agent. The notify now
  pins the certificate on the same socket it sends the token over, and refuses to send if
  insecure mode has no pin configured.

### Security — hardening from the audit

- A backgrounded popout doing a `storage`-driven font sync claimed the shared PTY size from
  the focused device; it now sends a passive resize unless the window actually has focus.
  Session ids are restricted to hex at the agent's `create` op (they become tmux session
  names, and tmux target syntax should never appear there), and the passwd shell is escaped
  when written into the tmux conf. The audit also confirmed clean: the `redraw` op has no
  command injection, and `modeRestoreSeq` emits only hardcoded whitelisted DECSET sequences.

### Security — the offline alert can no longer be silenced by the agent's own report

- Posting `/agent/uninstalled` then killing the agent produced a state indistinguishable
  from a real uninstall, so the "host offline" email was suppressed — an attacker with a
  host shell could buy silence during a teardown. The alert now ALWAYS fires when a host
  goes silent; only its wording adapts. A reported uninstall gets a calmer message (the
  usual `tmux ls` / `ptyd.log` steps are useless — those files are gone — so it points at
  the right action instead) that also says, plainly, that if you didn't run the uninstall
  the agent was stopped by someone with shell access and the machine needs investigating.
  No suppression, no schema change, and a legitimate uninstall still avoids the scary
  wrong-steps incident. The credibility heuristic now gates only the cosmetic UI badge.

### Fixed — resync intent is client state, and every path that deserves "full" gets it

- The lossy/full split stored the intent as queue sentinels — droppable data: a
  slow-client overflow could swallow an unlock's pending "full" and downgrade it, and
  pause's drain could lose it entirely (output missed while locked never arrived until
  unrelated output pushed it). Intent now lives on the client as a level (none < lossy <
  full) that drains cannot touch, combined by max, with a single wake sentinel. The
  pong-timeout recovery was also wrongly demoted to lossy — that client already proved
  its size, so a 20s wifi blip during heavy TUI output re-broke the prompter frame; it
  is full again. And `.cast` is flushed (best-effort) at resume again, so the recording
  no longer lags what the operator just watched.

### Fixed — transcript rewrites are detected by generation, not by size

- The 64MiB cap's head-truncate was detected by "file got shorter", but a cast-triggered
  cap with a small `.out` rewrites it LONGER (gap marker + full content), and a file can
  regrow past the old cutoff (ABA) — both slipped through and could duplicate or drop
  the last pre-cutoff bytes mid-stream. The hub now bumps a generation counter on every
  rewrite; a resync whose captured generation changed falls back to the historical
  dedup. The test that was supposed to catch this was itself vacuous (its fixture never
  reached the stale branch) — rewritten so that deleting the detection fails it.

### Fixed — uninstall markers are judged by what heartbeats did afterwards

- 2.0.9's 300s heartbeat self-clear had it backwards: an attacker who plants the marker
  and then kills the agent keeps it forever (offline alerts silenced for a compromised
  host), while an agent-43 orphan that heartbeats through its own genuine uninstall gets
  its REAL marker erased — recreating the false alert. The marker is now immutable and
  interpreted at read time: credible only if heartbeats stopped right after it was set.
  A planted marker neither silences the offline alert nor shows the "agent removed"
  badge that invites deleting a live host. This also removes the extra per-heartbeat
  UPDATE from the hot path.

### Changed — vendor code ships in its own cacheable chunks

- The main bundle carried React and xterm alongside the app (833KB, over vite's warning
  threshold on every build). `manualChunks` now splits them: the app chunk drops to
  385KB (gzip 237→114KB), and a returning browser re-downloads only WebTerm's own code
  after an upgrade — the vendors, unchanged for months at a time, stay cached.

### Added — the frontend has unit tests

- vitest (config kept out of the image build, no jsdom — the two globals are stubbed by
  hand), wired into `ci-local.sh` and the publish workflow. The first 12 tests pin the
  exact bugs found this cycle: the frozen width-default, A± under blocked localStorage,
  the legacy-key migration, and the DECSET restore sequences. `modeRestoreSeq` moved to
  `lib/termmodes.ts` to be testable.

## [2.0.9] — 2026-08-28 · agent (44)

An adversarial review of everything shipped since 2.0.5, plus one field report. The agent
moved to 44 for the uninstall and login-shell fixes; hosts on 43 keep working, they just
carry those two defects until they update.

### Fixed — switching back to a tab kept the screen but lost the terminal's modes

- Field report after 2.0.8: the prompter frame was healed, but the wheel stopped
  scrolling until a font A±. The resume replay starts with `term.reset()`, which wipes
  the DECSET modes tmux believes are still active — mouse tracking above all (with
  `mouse on`, the wheel *is* tmux copy-mode), but also bracketed paste, focus events and
  application cursor keys. tmux only retransmits modes on attach and on resize (verified
  by capturing the client PTY: `refresh-client` repaints content, not modes) — which is
  precisely why A±, a resize, repaired it. The client now snapshots `term.modes` before
  the reset and re-asserts them before the tail; newer toggles inside the tail still win.

### Fixed — the repaint now also covers page reloads, and only deliberate resyncs

- A fresh attach (F5, or a second same-size device) replayed diffs with no repaint —
  the same missing-frame symptom 2.0.8 fixed for tab switches — because an unchanged
  size never triggers a tmux redraw. The gateway now requests the repaint after fresh
  attaches too. In the other direction, the flush-and-repaint treatment was running on
  *every* resync, including slow-client backlog drops and pong-timeout recovery, where
  the client may be freshly attached at another size (the replay/resize collision
  `read_tail` documents) and where a chronically slow client would loop full-screen
  repaints; those paths are back to the historical lossy behaviour, on a separate marker.

### Fixed — two races that could duplicate output on resume

- The resync cutoff is now taken from the `.out` handle alone (a failure flushing the
  `.cast` file discarded a perfectly valid cutoff), and after the threaded read the
  gateway detects whether the transcript was head-truncated (the 64MiB cap) or the flush
  failed outright — in both cases it falls back to the historical drop-the-queue dedup
  instead of replaying bytes that are also sitting in the queue.

### Fixed — `ptyd.py uninstall` left the daemon running on cron-supervised installs (agent 44)

- `systemctl --user disable --now` is a no-op on the installer's cron fallback, so the
  daemon survived its own uninstall with token and connection in memory: the host stayed
  online, the "agent removed" badge (gated on the host being offline) never appeared, and
  the next reconnect silently erased the uninstall marker — a "live" host with no
  supervision, no tmux and no `~/.webterm`, that even `ptyd.py stop` could no longer find
  (the pid file was deleted). Uninstall now stops the running daemon first, gracefully,
  while the lock file still exists.

### Fixed — a service account's `nologin` no longer becomes tmux's default-shell (agent 44)

- The agent-42 fix took `default-shell` from passwd, the source of truth — but a service
  account's passwd says `/usr/sbin/nologin`, which exists, is executable, and kills every
  new session with "This account is currently not available". Unusable passwd shells now
  fall back to a valid `$SHELL` (how those installs worked before 42), then `/bin/bash`.

### Fixed — decommissioning a host no longer emails a false "host offline" incident

- The offline sweep now skips hosts marked `uninstalled_at`: the silence after a
  deliberate uninstall is not an incident, and the alert it sent suggested diagnostics
  the uninstall had just deleted. Reinstalling clears the marker and re-arms the alert.

### Hardened — `/agent/uninstalled` against planted markers and event spam

- Anyone with shell on a host can read the agent token and POST the endpoint without
  uninstalling anything, leaving a latent "agent removed" badge that surfaces during the
  next offline window and invites deleting a live host. A marker older than 5 minutes on
  a host that is still heartbeating is now cleared automatically (a real uninstall stops
  the daemon within seconds), and repeated POSTs write nothing — no fresh timestamp, no
  new `agent_events`/audit rows.

### Fixed — font preference now reaches popouts, and survives blocked storage

- The `wt-font` event never crosses windows, so a popout kept a stale size and pressing
  A± there rewrote the shared preference backwards from stale state; popouts now follow
  the cross-window `storage` event. And where `localStorage.setItem` throws (Safari
  private mode), A± was a complete no-op and the legacy-key migration could crash the
  session view during render — persistence is now best-effort, the font always moves.

## [2.0.8] — 2026-08-27 · agent (43)

The agent moved to 43, so fleets should update it: the repaint below is an agent-side
operation, and a host still on 42 keeps the old behaviour until its agent updates.

### Fixed — returning to a tab asks tmux to repaint the whole screen (agent 43)

- The 2.0.7 fix closed the data loss on resume, and the symptom survived it: TUI frames
  (the two border lines of Claude Code's prompter) still came back broken. The reason is
  one level deeper — tmux transmits diffs, only the cells that changed. A transcript
  replay reconstructs what was *transmitted*, not what is *on screen*: during a long
  thinking spinner only the spinner's region is retransmitted, so the static border may
  not appear in any replay window at all. After the resume's reset-and-replay, those
  lines are simply absent, and nothing ever redraws them — until a font A± forces a
  resize and tmux repaints everything. That manual repair is now automated: after the
  resume resync the gateway asks the agent for a `tmux refresh-client` — a full-screen
  retransmit with no size change, flowing through the normal pipeline (transcript +
  queues), so it lands after the tail and heals every connected client. Debounced, and
  a fleet still on agent 42 answers with an error that is deliberately ignored — the
  behaviour simply stays as it was until the agent updates.

## [2.0.7] — 2026-08-26 · agent (42)

Gateway only: the agent is unchanged, nothing in the fleet needs updating.

### Fixed — returning to a background tab no longer loses the last seconds of output

- Background tabs pause their stream; on return, the gateway replays the transcript tail —
  but only the bytes already flushed to disk, and the transcript lags by up to 2s/64KiB
  (the checkpoint window). The loss was known and measured (0.6–1.8s per attach). For a
  shell the screen converges on the next output, so nobody noticed; a TUI never redraws
  its static frame, so the border of Claude Code's prompter came back with missing lines
  and stayed that way until a forced redraw (font A±, or a page reload).

  On resume/unlock the gateway now flushes the transcript before reading the tail. The
  historical reason for not doing so — replaying the unflushed window collides with the
  resize redraw when a different-sized device attaches — does not apply here: a resuming
  client already has the session's size, and fresh attaches keep the old behaviour. The
  drain→flush→tell sequence is atomic on the event loop and the tail read is bounded to
  the flush offset, so a checkpoint racing the read can neither drop nor duplicate a
  chunk: everything below the cutoff comes from the tail, everything above from the queue.

## [2.0.6] — 2026-08-25 · agent (42)

The agent moved to 42, so fleets should update it: the reboot/`sh` fix below only reaches an
installed host through the agent update (no re-install and no tmux server restart needed).

### Fixed — terminal font size is now a device preference, and tabs stay in sync

- The A± font size was one value per browser, read by each tab once at mount — and the
  width-based default (phone 9 / tablet 12 / desktop 14) was written to storage on first
  visit, freezing it forever. So tabs opened before and after an adjustment disagreed,
  rotating a phone or resizing a window changed nothing, and the fix was always manual
  A−/A+ until the rendering looked right again.

  The preference is now kept per device class (phone/tablet/desktop, same breakpoints),
  A± overrides only the class you are on, and every mounted tab recalibrates when it
  becomes active, when the viewport crosses a breakpoint, and the moment A± is pressed
  in any other tab. Only a deliberate A± persists anything — the default stays live.
  A background tab that realigns announces its size passively, so it cannot steal the
  PTY size from a device actively using that session. The old single value migrates
  once, as the override of the class it was calibrated on.

### Fixed — a reboot left every new session in `sh` (agent 42)

- After a reboot the prompt collapsed to a bare `#`, with no tab completion and no history:
  the shell was dash, not bash. tmux picks `default-shell` from `$SHELL` first, then the
  passwd entry, then `/bin/sh` — and `$SHELL` is whatever the process that started the tmux
  *server* happened to have. The installer supervises the agent with cron `@reboot` plus a
  watchdog, and cron sets `SHELL=/bin/sh`. So the server came up with dash and every new
  session inherited it, while sessions created before the reboot were fine. The symptom
  appears far from the cause, which is why it survived.

  `default-shell` is now taken from the passwd entry, which is the actual source of truth for
  a user's shell, and it is in the options applied to a running server as well — so an
  existing host is fixed by updating the agent, without killing its tmux server.

### Added — uninstall from the host, confirm in the interface

- `python3 ~/.webterm/ptyd.py uninstall` removes the agent from the machine it runs on:
  daemon, supervision, the WebTerm tmux server, and `~/.webterm`. It asks first; `-y` skips.

  It does not remove the host from WebTerm. It reports that it is gone, and the host list
  shows *agent removed on the server* with a button. From a host you can always remove the
  agent — nobody stops you, it is your machine — but what stays in WebTerm's records is a
  decision made while signed in. Otherwise anyone with a shell on that host could make it
  vanish from the operator's dashboard. And often you are not deleting at all, only
  reinstalling: the notice then clears by itself when the agent reconnects.

  The endpoint is authenticated with the host token and only ever writes a marker. Both
  route-authorisation gates rejected it until it was declared with a reason — once for having
  no user dependency, then again for being a public route that writes.

### Added — the installer says the dedicated user has no sudo

- Installing as `webterm` and then hitting *"Sorry, try again"* on the first `sudo apt
  install` is confusing precisely because it is correct behaviour: the account has no
  password and no sudo, which is the reason to use it. The installer now says so at the end,
  where you are about to hit it, with the command to grant sudo and a link to the narrower
  options. Detected with `sudo -n true`, so root installs stay quiet.

  Generating a password at install time was the obvious alternative and is worse: a password
  alone grants no sudo, so the group change would be needed anyway; it makes the account
  loginable over SSH on every install, which `useradd` deliberately does not; and the
  generated secret has to travel somewhere — the terminal, the scrollback, or the gateway
  itself during one-click provisioning. The gap was missing information, not a missing
  password.

### Added — how to give the dedicated user the rights it needs

- The recommended install creates `webterm` with no password and no sudo, which is the point
  — and which makes the first `sudo apt install` fail confusingly. README now documents the
  three ways to grant it (narrow sudoers entry, full sudo with a password, full passwordless
  sudo), what each costs, and the `dialout` group needed for serial consoles.

## [2.0.5] — 2026-08-12 · agent (41)

Gateway and interface only: the agent is unchanged, so nothing in the fleet needs updating.

### Added — you can see which devices are signed in, and remove one

- Settings → Security lists every browser signed in to the account, with a readable device
  label, when it was last used, which one you are sitting in, and the same *new device* badge
  the session roster uses. Each can be signed out on its own, or all the others at once.
  Until now, suspecting a stolen cookie left two options and nothing in between: change the
  password, which kills every session including yours, or SSH to the server.

  Revoking asks for no password. It is a defensive action, and the worst someone with your
  cookie can do there is sign you out. "Sign out everywhere else" also closes the step-up
  windows — those are keyed per account and host rather than per device, so without it the
  removed device's "sudo" would have survived on yours.

### Changed — the opening diagram shows what the product actually does

- The first diagram is what most visitors read, and often all they read, and it showed a
  narrower product than this is: no direct SSH, no telnet, no port forwarding, no files, no
  serial console, no fleet run, no share links. Telnet appeared only as a tunnel through the
  agent, which suggested the agent is mandatory — the opposite of what the text below it says.
  Rebuilt as three layers: who connects, the three ways to reach a machine, and what you can
  do once there. Forwards are drawn leaving the agent and the SSH host rather than the
  gateway, because drawn from the gateway they would imply it reaches into your network by
  itself, which is backwards and is the invariant the security model rests on.


### Fixed — "forget the credentials" did not forget all of them

- Deleting the stored SSH credential removed the database row and nothing else, while
  `asyncssh` keeps `password` and `client_keys` **in clear text** inside the connection's
  options for as long as that connection lives. So the credential stayed in the gateway's
  memory, sometimes for hours, after the button that promised to remove it. Not an
  escalation — reading it needs code execution in the process, and at that point the vault
  key is there too — but a promise half kept is worse than one not made. Forgetting now also
  closes the live SSH connection, and so does switching a host to the `ephemeral` policy.
  The cost is deliberate: live SSH sessions on that host end. That is the right consequence
  of "forget the credentials", which is pressed once the SSH path is no longer needed.

### Added — the install script verifies the agent it just downloaded

- In insecure mode the first `curl -k` fetches the code that becomes the agent, and the
  certificate pin is only established afterwards; whoever intercepts that one download
  installs their own agent. The Ed25519 signature does not help there — it guards the
  *update* channel, and the agent that would check it is the one being downloaded. The
  script now compares the bytes against a sha256 the gateway computed, the same mechanism
  already used for `shell-integration.sh`.

  It does not close the hole, since the digest travels over the same connection, but it
  moves the attack from "intercept a download" to "intercept the download *and* the script
  that checks it".

  The first version of this hashed `agent/ptyd.py` on disk — and would have rejected every
  install. `/agent/ptyd.py` does not serve that file: with a fleet signing key, which the
  gateway generates by itself on first boot and is therefore the normal case, `UPDATE_PUBKEY`
  is substituted into the source. The digest now measures what actually leaves the endpoint,
  and the test generates a fleet key so the two genuinely differ — without that it passed
  against the broken implementation too.

### Added — the risk you cannot recover from is now stated in the UI

- One passkey plus at least one host marked *require 2FA* is the only combination with no way
  back through the interface: lose the device and those hosts refuse the password for as long
  as a passkey is enrolled, leaving `python3 -m app.admin` on the server. Settings → Security
  now says so while there is still time to enrol a second one.

### Added — a writable share guest leaves an attributable trace

- A guest with write access could type into a terminal and the audit log recorded "someone
  through a share". They have no account, so they cannot be named — but they can carry the
  identity they do have: the client id shown in the viewer list (the same one the kick button
  uses), the address, and the browser. Enough for "who ran this" to have an answer when a
  link went to three people.

### Added — tests for the strongest factor in the system

- An external audit listed `webauthn_api.py` as unexamined. It was examined and is correct:
  single-use challenges, RP-ID and origin validated, user verification required on both login
  and step-up, sign counts propagated. What was missing was a gate keeping it that way, so
  the properties are now asserted — including against the source, so removing
  `require_user_verification` fails the suite even on a path nothing else exercises.

## [2.0.4] — 2026-08-11 · agent (41)

A security release: two external audits, one of them escalating a finding to Critical that
did not survive being tested. The agent changes, so it carries a new signature.

### Fixed — from two external security audits (2026-08-10, 2026-08-11)

Both audits were run against the old private repository, so part of what they reported was
already fixed here. Everything below was verified against this tree before being changed,
and the one finding rated Critical did not survive that check.

- **No CSRF defence on HTTP.** The only control was `SameSite=Lax`, which protects nothing
  here: port-forwards are served on **subdomains of the application's own domain**, and
  subdomains are same-site. A compromised device UI on `cam1.example.com` — content the rest
  of the code already treats as hostile, stripping its terminal escapes — could issue
  credentialed POSTs to the app: agent uninstall, host deletion, session kill, and 21 other
  bodyless endpoints. A `csrf_guard` middleware now requires a same-origin `Origin` on every
  unsafe method and refuses a missing one, the position the WebSocket path already took.
  Bearer-token automation is exempt, since it is not CSRF-able.

  The audit escalated this to Critical, arguing that FastAPI parses a body with no
  `Content-Type` as JSON, which would put `/api/hosts/{id}/run` — arbitrary commands — in
  reach of a request that triggers no preflight. It flagged that as unverified. It is not
  true on the shipped versions: every CORS-simple content type, and no header at all,
  returns 422. `tests/csrf_ratelimit_test.py` asserts this against a real uvicorn, so a
  FastAPI bump that changes it fails CI instead of quietly making the claim true.

  The guard took three rounds to get right, and each wrong version was caught by a test that
  runs the real path rather than by reading the code. The first demanded `Origin` from every
  non-Bearer request, including ones with no cookie at all — which broke scripted
  provisioning and the project's own end-to-end setup. CSRF is about a credential the browser
  attaches *by itself*, so the gate belongs on requests carrying the session cookie; a
  request that presents its credentials explicitly was never at risk. The second compared
  `Origin` only against `WEBTERM_PUBLIC_URL`, so anyone reaching the gateway by IP, or by any
  name other than the configured one, would have been refused on every write. The request's
  own `Host` is now accepted too, which weakens nothing: an attacker cannot choose `Host`,
  and in the one case where they can (DNS rebinding onto our address) our cookie is not sent,
  so the guard does not apply.

  One residual is stated rather than hidden: a not-logged-in browser can still be made to
  POST `/api/login` with an attacker's credentials. On a single-administrator product that
  means landing in someone else's account — immediately visible, with none of your data
  reachable — and blocking it would mean no script could ever authenticate.

- **The global brute-force backstop was an unauthenticated kill switch.** 100 failed logins
  in 15 minutes denied *every* authentication method for *every* IP — passkeys included,
  owner included — with no reset from the UI, recoverable only by restarting the container
  over SSH: the thing WebTerm exists to replace. It now degrades instead of denying: a
  2-second tarpit, with addresses that authenticated successfully recently passing
  untouched. Per-IP limits, which are the real anti-guessing control, are unchanged. Failures
  on internal keys (`reauth:`, `passkey2fa:`) no longer feed the global counter at all, so a
  stolen cookie cannot fill it by typing wrong passwords.

- **The "much wider" hard cap on account re-auth was the same size as the soft one.** Ten
  wrong passwords from a stolen cookie locked the owner out of `/api/account` for 15 minutes
  — the only action that invalidates the attacker's session — and repeating it every quarter
  hour held the door shut indefinitely. The hard cap now has its own budget (50/hour).

- **Password hashing shared asyncio's default thread pool** with transcript `fsync`, tail
  reads, search, backup and signing KDFs. An unauthenticated burst — the rate limit is
  consulted before a failure is recorded, so a concurrent wave all passes — could stall live
  terminal persistence at ~64 MiB per verification. It has a dedicated two-thread executor.

- **`require_2fa` was missing on three host endpoints**: host deletion, the agent connection
  log, and `forget-credentials`. The last one also had no re-authentication of any kind for
  an irreversible action, and took no body, which made it an ideal CSRF target; it now takes
  a body, a step-up and the account password.

- **A 5-minute step-up minted a 12-hour port-forward ticket.** On a 2FA host the ticket is
  now capped at the step-up window, and `route_forward` re-checks that the window is still
  open on every request rather than trusting the cookie for the rest of the day.

  That re-check sits on the path every forwarded request takes, and the first version of it
  queried a table that does not exist (`forwards` rather than `port_forwards`), so it raised
  on each call: eight forwarding tests failed, half of them with 500. It is deliberately not
  wrapped in a `try/except` that returns "allowed" — on a security check, "could not tell, so
  let it through" is a defence in name only. `tests/forward_stepup_test.py` now exercises the
  helper against a real database with the real schema, which is what would have caught a
  wrong table name without needing a container.

- **Forward responses carried no framing headers**, so a device UI was iframe-able from
  anywhere. `X-Frame-Options`, `frame-ancestors 'self'` and `Referrer-Policy` are now sent —
  none of them break device UIs the way a script CSP would. Booting with `http://` while
  forwarding is configured now logs an error: without https the session cookie loses its
  `__Host-` prefix, and a forwarded page can then write a cookie into the app origin.

- **Command-guard regexes ran on the event loop.** Admin-authored patterns are validated only
  for compiling, so one with catastrophic backtracking plus a matching command blocked
  everything. They now run in a thread with a 0.25s budget each.

- **The SMTP host had no validation** while the webhook blocked cloud metadata addresses — an
  asymmetry that is hard to defend when `/api/settings/smtp/test` connects on demand. Same
  guard on both. Private ranges stay allowed on purpose: a Postfix or Mattermost on the LAN
  is a legitimate target for a self-hosted product.

- `deploy.sh` printed the setup token on every run, including upgrades where an account
  already exists and the token is inert (`/api/setup` returns 409). It now asks the running
  instance whether setup is still open.

### Changed

- **THREAT-MODEL is more precise about what signing buys.** It said a deployment key
  "decides who may replace the agent *binary*", and an audit read that as a stronger promise
  than the code makes: a compromised gateway can write `~/.webterm/ptyd.py` directly — via
  the file manager, via `run`, or by typing into a session — and the next restart executes
  it, no signature involved. Guarding the file manager alone would be theatre, since the same
  actor still holds a shell. The signature protects the *channel*, so what it buys is that an
  update pushed to the whole fleet at once cannot be forged: a blast-radius control, not
  per-host integrity.
- `command_history` is documented as client-reported and therefore forgeable; `audit_log`
  remains the record that is not.

### Fixed — certificate pinning, agent 41 (requires re-signing)

- **The agent pinned the leaf certificate**, which an audit flagged as an availability risk.
  Measuring it turned the risk into a certainty: Caddy's internal CA — used by exactly the
  IP/local install where pinning switches on — issues **12-hour** certificates. So the pin
  was not protecting that deployment, it was scheduling a fleet-wide outage before the next
  morning, with the remedy having to travel over the connection the agents had just refused
  and manual SSH to every host as the only recovery.

  Three changes. The pin is now on the **SubjectPublicKeyInfo**, so a renewal that keeps the
  key no longer breaks it. `cert_pins` is a **list**, so a rotation can be loaded before it
  is needed. And a certificate valid for less than 48 hours is **not pinned at all**, with a
  log line saying so — a pin that guarantees an outage is not a defence, and pretending
  otherwise is worse than admitting the deployment has no pin.

  Existing agents keep working: a stored full-certificate pin is still accepted, so nothing
  needs re-enrolling. The mismatch error now prints the observed fingerprint, because the
  previous message told the operator that something was wrong without telling them what to
  trust instead.

  `tests/cert_pin_test.py` generates real certificates with openssl and checks our SPKI
  against openssl's own — which is how a header-length bug in the DER walk was caught, on
  RSA keys where the length is long-form. RSA and EC both verified.

## [2.0.3] — 2026-08-09 · agent (40)

### Changed — a new mark, and the terminal gets its space back

- **New mark.** The three lines that joined the prompt to the hosts were the second-heaviest
  element and were doing the least work; they are now a trail of dots that fades toward the
  prompt, which gives the mark direction — the signal leaves the prompt and grows toward the
  machines. Everything on the right lost weight, and the chevron thinned to match: shrinking
  only one half would have tipped the whole mark. The chevron is now perforated by a grid of
  squares with the tile gradient showing through, so the prompt is made of cells while the
  hosts stay solid — a terminal is made of characters, the machines at the far end are real.
  All icons were regenerated from the one SVG; the maskable one is not that file scaled, since
  platforms crop it to a circle and it needs its own safe zone.
- **The sidebar can be hidden**, and the choice is remembered. The way back matters more than
  the hiding: the ☰ button that was mobile-only now appears on desktop exactly while the
  sidebar is collapsed. A panel that hides with no visible way to return is a trap, so the E2E
  asserts both directions.
- **"New session" moved into the host ⋯ menu**, first item, with a separator before the
  administrative entries. In the row it only appeared on hover and competed with the host name
  and the update badge; in the menu it has full text, the first position, and a rule that keeps
  an absent-minded click off "Uninstall".

Nothing changed on the server or in the agent — this release is the interface and the icons.

## [2.0.2] — 2026-08-09 · agent (40)

### Added — you find out when someone attaches to your terminal

- **Attach notifications.** The viewer count already existed, but it changed *silently*: you
  learned that a second client was on your session only if you happened to be looking at that
  corner of the toolbar at that second — and if you were working, you were not looking. Every
  client already attached now gets an `attached` event, raised to a system notification, so it
  reaches you with the tab in the background.
- **Device identity in the viewer list.** The roster carried a count and a role, which cannot
  tell your own phone apart from a stranger — so there was nothing to act on. It now carries the
  IP and a short browser label per client, next to the existing kick button.
- **Unfamiliar devices are flagged and emailed.** A client attaching from an address never seen
  on a successful login for the account is marked *new device* in the list, its notification is
  raised to a warning, and an email goes out (throttled to one per address per 15 minutes, so
  five tabs from one new place send one message). Attaches from familiar addresses stay quiet —
  an alert that fires constantly is an alert nobody reads, and then the one that mattered is
  unread too. Guests arriving through a share link always count as unfamiliar: the link was
  given deliberately, but the moment it is *used* is exactly what you want to know.

### Added — a password change from an unfamiliar device needs the account's inbox

- **Confirmation code by email.** Changing the password (or the email address) from a session
  that was opened on an address never seen on a successful login now also requires a six-digit
  code mailed to the account address. The attack this closes: someone who already *has* your
  password — reused, leaked, guessed — rotates it and locks you out of your own account. Email
  is the channel they do not have.
- **A code, not a link.** A link is clickable by anyone who reaches the inbox, and mail scanners
  open links on their own, which would consume a single-use token before you ever saw it. A code
  typed into the page you are already on proves both inbox access and that you started the change.
- **It escalates, it does not refuse.** Blocking credential changes outright from an unfamiliar
  address sounds strict until you are travelling, your password has just leaked, and that is
  precisely when you are not allowed to change it. The code lets the legitimate user through in
  thirty seconds and the attacker through never.
- The code is single-use, valid ten minutes, capped at five attempts, and re-issuing invalidates
  the previous one. It is sent to the **account's** address, not the instance alert mailbox, and
  never over the chat webhook — a confirmation code posted to a channel confirms nothing.
- **Only when SMTP is configured.** Without a mail channel, refusing the change would be a
  permanent account lockout rather than a security measure.

### Added — passkey changes need a second factor, and a recovery command

- **Enrolling or removing a passkey now needs more than the password.** It was the hole left by
  the change above: someone with your password could not rotate it any more, but could still
  enrol *their own* passkey — a permanent, phishing-resistant key to your account — or delete
  yours. With TOTP on, the code from the phone is required (a recovery code works too). Without
  TOTP, the emailed code is required from an unfamiliar device; from your usual machine the
  password stays sufficient, as before.
- **Email is not accepted in place of TOTP.** If it were, two-factor would be worth exactly as
  much as access to the mailbox and the phone would defend nothing. For a lost phone there are
  the ten recovery codes, and if those are gone too, the server.
- **`python3 -m app.admin` — recovery over SSH.** `list`, `passwd`, `disable-2fa`, `logout-all`.
  Every gate the UI gains is another way to lock yourself out; a self-hosted product can afford
  to be strict in the browser precisely because this exists. It replaces the hand-written SQL in
  RUNBOOK §5, which hashed correctly but left the open web sessions and share links alive — you
  could rotate the password and leave the intruder logged in. The new password is prompted for,
  never passed as an argument.

### Fixed — found by a four-way audit run against this release

- **Wrong TOTP codes were not counted** on the passkey gate above. Re-authenticating with the
  password calls `record_login_success`, which *clears* the failure counter — so someone who
  already had the password could send (good password + guessed code) forever, each attempt
  wiping its own trace, and brute-force a six-digit code with no lockout at all. It has its own
  counter now, which nothing else resets, and deliberately no "a correct code passes anyway
  during lockout" escape hatch: a guesser needs one lucky hit, so that hatch would delete the
  defence it belongs to.
- **The version header was served before login.** `X-Webterm-Version` went out on every
  `/api/*` response, including the public `/api/login` and `/api/state`, while the comment above
  it claimed the opposite. It now requires a session cookie.
- **Passwords had a floor and no ceiling**, so a multi-megabyte body reached argon2 on a path
  that is free to repeat. Capped at 1024 characters.
- **Traefik, docker-socket-proxy, caddy and the backup tool image floated on mutable tags**
  while the Dockerfile declared a digest-pinning policy. The backup image was the worst of them:
  it runs as root over the data volume with the vault key mounted — the most powerful container
  in the system — and accepted whatever anyone pushed to `python:3.12-alpine`. All pinned by
  digest, and Dependabot now watches the compose files too, which is why they had drifted
  unreviewed.
- **`packages: write` applied to the whole CI workflow**, so the test job ran with a token that
  could write to the registry. Scoped to the job that publishes.

### Fixed — "familiar address" meant "seen once", which defeated itself

Marking a device familiar the first time its address appeared meant an attacker who knew the
password logged in once from home and was familiar on the second attempt — the gate opened
*because* he had attacked twice. Familiar now means an address with history: at least three
logins, first seen more than 24 hours ago. The first visit from a new address already sends the
new-login alert, so that window is not silent — it is the interval in which you can react.
Existing rows are treated as established, so an upgrade does not make every known place strange.

The "new device" verdict is taken at login and frozen on the session (`web_sessions.device_new`).
It has to be: a successful login *records* the address, so a check made later would always answer
"familiar" — the gate would look like it worked while doing nothing. `tests/account_confirm_test.py`
asserts exactly that, so a future rewrite into a live lookup fails the suite.

Device identity here decides **how loud to be, never whether to check**. Nothing in this release
lets a recognised device skip step-up, the idle lock, or 2FA. That is deliberate: an IP and a
user-agent both travel with a stolen session cookie, so a "trusted device" bypass would be
waved through by precisely the attacker it appears to stop — and it would trade the idle lock's
5-minute exposure window for permanent access.

## [2.0.1] — 2026-08-08 · agent (40)

Everything here came out of nine external audits run against 2.0.0 before it was announced.
Two findings could only be found by breaking something on purpose, which is why they had
survived a year of code review.

### Fixed — things that looked like defences and were not

- **The automatic rollback never rolled back.** `deploy.sh` exports `WEBTERM_IMAGE` with the new
  tag and then `exec`s `rollback.sh`; `exec` inherits the environment, and compose prefers it
  over `.env`. So the rollback rewrote `.env`, `up -d app` re-resolved to the image it was
  fleeing, and the container stayed broken — while `.env` and `.prev-image` ended up swapped,
  pointing the manual rollback at the broken image too. RUNBOOK listed this as a defence layer.
- **`restore.sh` restored into a volume nothing used and reported success.** Docker silently
  creates a missing volume; the restore succeeded into it, exit 0, "restore OK", while the live
  app kept its own empty one. The name comes from the install directory, so it is wrong by
  default on any machine that is not `/opt/webterm` — which is exactly the rebuild procedure
  being copied between hosts. `backup.sh` had the guard; `restore.sh` did not.
- **`GET /api/search` read the contents of every transcript and left no audit trail**, while
  the same class of read through `/transcript`, `/fs/download` and `/preview` all did. After a
  stolen cookie, the log answered "nothing".
- **A missing `alive` field closed live sessions.** One loop tolerated it and read `None` as
  falsy, i.e. "it died" — `on_exit` plus `reap`, killing the real tmux session on the host.
- **Uninstalling could delete the user's entire crontab** when `crontab -l` failed for any
  transient reason, because the empty result was written back.
- **Security alerts switched themselves off**: compose passes `WEBTERM_ALERT_FROM` present and
  empty, so it never fell back to `SMTP_USER` and email alerts silently disabled themselves.
- **Deleting an account left its API tokens alive** for up to a year, because revocation keyed
  on the email, which `update_account` can change. Tokens and shares now key on the account id.

### Fixed — resource exhaustion and unbounded growth

- A compromised agent could adopt unlimited sessions (3000 rows and 6000 open files from one
  heartbeat) until the gateway's disk filled — taking the whole fleet with it. Adoption is
  capped per host and refused visibly.
- Agent-reported `hostname`, `user`, `update_blocked` and `metrics` are bounded; metrics are a
  whitelist of finite numbers, because a bare `Infinity` off the wire made the host page 500.
- Transcripts of closed sessions were never reclaimed: the retention only ever applied to
  sessions deleted by hand.
- Ports 80/443 were checked but nothing compressed the frontend: 904 KB on every cold load,
  18.6 s to first paint on 3G. Gzip in the application covers every deployment path.

### Fixed — installs and upgrades

- Installers refuse to start when the ports they would publish are taken, instead of leaving
  half a stack behind, and `setup.sh` asks compose which ports those actually are so the
  documented override recipe works.
- `.env` is parsed, not executed. Sourcing it as root meant a value with spaces broke the
  install and a value with `&&` ran commands.
- A second install can no longer hijack the first one's systemd units, whose names are fixed
  regardless of `--dir` — including the file holding the passphrase that decrypts its archives.
- The update notification pointed at `deploy.sh`, which changes the image only; half the system
  lives on the host and is synced by `upgrade.sh`.
- Getting the setup token wrong now counts down instead of locking you out without warning.

### Fixed — interface

- Romanian plurals go through `Intl.PluralRules`: "1 parametri" and "20 hosturi" are gone.
- Dates follow the chosen language and timezone; both settings existed and neither was applied.
- The file panel got the focus trap the other thirteen modals already had.
- The install command says it appends a line to `~/.bashrc`, on the screen where you copy it.
- Login and 2FA errors are translated; a host without tmux says so in words, where you work.

### Changed

- The published image is pinned by version rather than `:latest`, so a fresh install is
  reproducible and the rollback breadcrumb points at something real.
- `SECURITY.md` commits to a 7-day acknowledgement and a 30-day assessment, offers an address
  for people without a GitHub account, and states a safe harbour.

## [2.0.0] — 2026-08-07 · first public release · agent (37)

WebTerm was developed privately for about a year before this release. This is the first version
published as source, so the history below starts here rather than replaying that development.

Some documents cite `v1.0.x` versions when explaining why a piece of code looks the way it does.
Those tags belong to that private history and do not exist here; they are kept because the
reasoning is worth more than the version number. Any command you can copy and run refers to a
version that does exist.

### What it does

- **Persistent sessions.** Every session is a tmux session on the host. Close the browser, restart
  the gateway, kill the agent — the process keeps running and you reattach from anywhere,
  including a phone, from several devices at once.
- **Nothing listens on your servers.** A single-file Python agent dials *out* to the gateway over
  WebSocket, so a machine behind NAT or on a mobile connection works like one with a public IP.
- **Full history.** Each session records what came back on screen to a raw stream and an asciicast
  you can replay. Input is never recorded, so passwords typed at a prompt do not end up in the
  transcript or in a backup of it. Search runs across every session.
- **Files.** Browse, edit, upload and download over the same agent connection, with atomic saves
  and a conflict check on modification time.
- **Port forwarding.** Expose a service running on a host at its own subdomain, authenticated by
  the gateway, without opening a port on the host.
- **Telnet bastion and serial console.** Reach a switch, router or serial device on a host's
  private network as a normal session, without hopping through a shell first.
- **Fleet view.** Hosts with online status, load and disk, grouped into folders, plus running one
  command across several hosts at once.

### Security posture

- Password login plus **passkeys** (WebAuthn) or TOTP. Hosts can be marked *require 2FA*, which
  demands a second factor for connecting, reading history, browsing files, creating a port forward
  and probing one.
- **Signed agent updates.** Each deployment generates its own Ed25519 key at first boot; the
  gateway substitutes its public half into the agent it serves and signs every update with the
  private half. Agents refuse anything that does not verify, refuse older versions, and validate
  that a new release actually starts before replacing themselves.
- **Credential vault**, encrypted at rest. Backups you download, and those written by the
  installed timer, are encrypted with a passphrase you
  choose, because they contain the vault key.
- An **audit log** of every action that changes something, and of the reads that take data out —
  file downloads, transcripts, previews.
- The honest limits are documented rather than glossed: no roles, the gateway is a single point of
  total compromise, and it is built for one trusted administrator. See
  [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

### Interface

- Terminal rendered with WebGL, falling back to canvas and then DOM.
- Tabs, split view, and popping a session into its own window.
- Works on phones and tablets: ten real device profiles are checked in CI on every build.
- Shell integration (OSC 133) marks commands so you can jump between them, see exit codes and
  copy a command with its output.
- English and Romanian, with the language chosen from the browser and switchable in settings.
  Adding a third is copying one file and translating the values.

### Requirements

A machine with Docker, and `tmux` plus Python 3 on each host you want to reach. Nothing else.
