# Features in depth

The [main README](../README.md#features) has the one-line overview; this is the long
version, with the reasoning behind the design. Per-area guides are linked inline.

## Why

Put a terminal in a browser and the session ends up living in the thing in the
middle. Restart it, deploy over it, lose the network for a minute, and the work
goes with it. That is not a bug in any particular implementation — it is what
happens when the session belongs to the server you happen to be looking through.

WebTerm puts it somewhere else. The session is a `tmux` session **on your own
machine**, on its own socket. The gateway is a window onto it, and windows can be
closed, upgraded and rebuilt without touching what is behind them. Kill the agent
and the session keeps running. Restart the gateway and it is re-adopted by name.
Close the laptop and open a phone.

**Two ways to reach a machine, and the difference is the whole product.**

*With the agent* — a single Python file, stdlib only, that dials **out** over
WebSocket. Nothing listens on your server, so NAT and firewalls are not obstacles
and there is no port to expose. It authenticates with a token bound to that one
machine and, from agent 61, a client certificate from your installation's own CA, and the gateway stores no login for it: there is nothing to steal because
there is nothing to store. Sessions live in tmux and outlive everything above them.

*Direct SSH or telnet* — for a switch, a box you do not own, a machine where you
cannot install anything. Nothing to deploy on the target. The trade is real and
worth knowing: that session lives in the gateway's memory, so a gateway restart
ends it, and any credential you choose to save is kept in the encrypted vault
rather than not kept at all. You can also tell a host to never store one and ask
you each time.

So the agent is not overhead you pay to use this. It is the part that makes a
session something you come back to instead of something you start again.

Around that: everything is bounded (2 MiB of scrollback per session, 32 sessions
per host, stop-and-wait flow control every 256 KiB, rotated logs, capped
transcripts), the agent restarts itself after a kill or a reboot, and idle cost is
close to nothing. It is built to sit on the public internet — what that means, and
what it does not cover, is in [Security](SECURITY-FEATURES.md) and
[docs/THREAT-MODEL.md](THREAT-MODEL.md).

## By area

### Sessions

- Sessions as conversations: title, note, searchable history of the retained output (capped per
  session, oldest output trimmed first), search (what you type is never recorded — see Security)
- Multiple devices at once on the same session (desktop + phone, live)
- **Full scrollback on attach**: opening a live tmux session fills the scrollback from tmux's own
  history (up to 10000 lines on desktop, 3000 on a phone; agent 57), not just the last screens of
  raw output. When you split the session's tmux window into panes (agent 58), you get the
  **active pane's** history, marked as such; a zoomed pane counts as a single pane
  ([details](design/SESSION-LIFECYCLE.md))
- **Typing brings you back to the prompt**: on a tmux host the mouse wheel scrolls tmux's own
  history (copy-mode), which takes over the keyboard — arrows and letters did nothing until you
  scrolled all the way down. From agent 59 (tmux ≥ 2.4) a key leaves the history first and is then
  delivered, like in a desktop terminal; `PgUp`/`PgDn` keep paging; `Esc` and `Ctrl+C` only return
  (they never reach the running program). A key that would *run* the line — Enter, `Ctrl+J`,
  `Ctrl+O`, a multi-line paste — also only returns: you see the prompt first, then press Enter
- **Instant tabs**: recent sessions stay mounted (terminal + buffer), and
  switching is just a visibility change. The stream flows **only** on visible
  panes; background tabs are paused at the gateway and re-sync on return if they
  missed anything
- Named **split views** (2–4 sessions in five layouts, draggable dividers, saved server-side — see Fleet), popout into
  its own window, layout restored on reload
- **History replay**: closed sessions can be replayed in the UI (play/pause,
  seek, 1×/2×/4×), not just downloaded (`.cast`)
- **History as text**: a **Text** tab next to the player renders the transcript with
  control sequences stripped — searchable, and downloadable as `.txt`. Replay is faithful
  but useless when a full-screen app ran inside (it repaints the same screen instead of
  scrolling); text is how that history becomes readable

### Session sharing

- **Share link** for a session: **read-only** or **writable** (the guest can
  type), with **expiry** and **instant revocation**. The guest window mirrors the
  owner's PTY grid (size + its own zoom); on revoke, the broadcast stops and the
  terminal is wiped with a dedicated "403" page
- **Roster** of viewers (how many / who) and **kick** from the session; optional
  watermark over the share

### Replay links

A **replay link** shares the *recording* of one **closed** session with someone who has no
account — a vendor, a colleague on another team, an incident write-up. Open the player
(history replay) on a closed session and choose **Share replay**.

- **What the guest gets**: a page with only the player for that one recording (play/pause,
  seek, speed, the *Text* tab) — no app chrome, no other API, no download button. The page is
  `noindex`, sends no referrer, and the recording is served `Cache-Control: no-store`.
- **Expiry is mandatory**: 1 hour, 24 hours (default) or 7 days. Several links per recording
  are allowed, each with an optional **label** ("vendor ticket 4711") so you know which one
  to revoke.
- **Mask likely secrets** (on by default): values that look like secrets are replaced with
  asterisks — `wt_` tokens, `Bearer …`, `password=` / `token=` / `*_secret_*=` values,
  credentials in URLs, private-key blocks, AWS access key IDs, GitHub / GitLab / Slack /
  Stripe / Google keys, `sk-…` API keys, JWTs. The masking runs over the whole output stream,
  so a secret split across two network chunks is still found; the replacement keeps the same
  width and leaves escape sequences intact, so timing and screen layout do not change.
  **It is best-effort** and the dialog says so: a secret with no recognisable shape, or one a
  full-screen app paints character by character with cursor moves in between, stays visible.
  What you *type* is never recorded in the first place.
- **The link is shown once**: only a hash of the token is stored. The list (in the dialog and
  under *Share links* on the dashboard) shows each link's label, expiry, whether it is masked,
  **how many times it was opened and when / from which IP it was opened last** — with
  **Revoke** per link and **Revoke all my replay links**.
- **Every open is logged and alerted**: an audit-log row (actor `replay-link #N`, client IP,
  truncated user agent) and an in-app alert to the account that created the link — at most
  one per link every 10 minutes. Creating a link is an alert too.
- **Revocation** also happens when you change your password (your own replay links, like your
  live shares), when your account is deleted, with the dashboard's global **Revoke all**, and when
  the session is deleted. Logging out does **not** revoke them (unlike live shares): a replay
  link is a finished recording with a short, fixed lifetime, not a window into a live terminal.
- **2FA hosts**: creating or revoking a link for a session on a host that requires 2FA asks for
  step-up, like reading its transcript. Only a browser session can manage links — automation
  tokens get 401.

### Commands as objects (OSC 133)

[Details](SHELL-INTEGRATION.md).

- With shell integration enabled, every command has identity — exit code,
  duration, its own output. A side panel lists all commands, `Alt+↑/↓` jumps
  between them, green/red gutter decorations
- **Per-command actions**: "Run again" (drops it at the prompt — you run it with
  Enter, nothing re-runs blindly), copy the command / the output / as markdown
  (command + output + exit code, ready to paste into a ticket)
- We re-render nothing → **TUIs stay intact** (vim, htop, Claude Code)

### Keyboard-first

Press `?` for the cheatsheet.

- Command palette (⌘K): sessions, hosts, actions, snippets
- Shortcuts for scrollback search, close/reopen/navigate tabs, split, popout,
  font, snippets — [full map](SHORTCUTS.md)
- **Parametrized snippets** (`{{param}}`): a form at run time, with a preview of
  the final command before execution. Snippets live on the gateway (every device) and
  double as the saved commands of **Run on hosts**, optionally with **target tags** that
  preselect the matching hosts — see [docs/FLEET.md](FLEET.md#saved-commands)

### Fleet

- Per-host metrics (CPU, RAM, disk, load) with a **trend sparkline**, plus a subtle
  **dual-arc load ring** in the session toolbar (CPU + memory of the active host at
  a glance, exact numbers in its tooltip)
- **Threshold alerts** (CPU/RAM/disk) over email and/or webhook, with hysteresis and throttling
- **In-session file manager** (toolbar button): a side panel that **follows the
  terminal's `cd`** (OSC 7), dense listing with sort/filter/keyboard navigation,
  mkdir/rename/delete, **create a file in place** (empty, or filled straight **from
  your clipboard** — paste a config without making a local file first), **clickable
  breadcrumbs** (click the last segment or press `Ctrl+L` to type a path, `Tab` completes a
  folder name), **back / forward** history (‹ ›, `Mod+[` / `Mod+]`, mouse buttons 4/5), a
  **resizable** column (drag its left edge; the width and the sort order are remembered),
  **double-click / double-tap opens** (folder: enter it, file: the editor), a **row actions
  menu** (right-click, `Shift+F10` / the Menu key, or one 44 px `⋯` per row on touch: open, edit,
  download, rename, **duplicate**, copy name / path, copy to host, **cd here in the terminal** —
  typed at the prompt, never run for you — delete), **keyboard-first** list (roving focus;
  `F2` rename, `F7` new folder, `Alt+N` new file, `Ctrl+U` upload, `F5` reload, type a name to
  jump to it, `Ctrl+C` / `Ctrl+Shift+C` copy the name / full path — see
  [SHORTCUTS.md](SHORTCUTS.md#files-list)), a floating `+` (new file / folder / upload) on phones,
  drag&drop upload (including **folders**) with a real progress
  bar + cancel — **resumable**: a dropped connection (or a closed laptop) keeps the
  bytes already uploaded, re-dropping the same file continues where it left off, and
  a **CRC-32 integrity check** guards the commit; every upload also shows up in the
  **Transfers widget** (see below); **download a folder (or file) as a
  `.tgz` archive** (tarred on the host, streamed down as a Transfers job with Cancel);
  **multi-select** (checkboxes, Shift/Ctrl+click, long-press on phones) with bulk
  download / delete and **copy to another host** — files and **whole folders**, agent → gateway →
  agent, the data never passes through your browser; permissions (including the executable bit)
  are kept when the destination runs agent 58 or newer ([details](TRANSFERS.md#copy-to-another-host)); a **Monaco** (VS Code) editor with
  syntax highlighting for what you edit on a server (shell, YAML, JSON, INI/systemd/.env, TOML,
  Dockerfile, nginx, Python, JS/TS, SQL, XML/HTML, CSS, Markdown, Go, Rust, PHP, Ruby, Lua, Perl,
  PowerShell, C/C++, Java, HCL), find/replace, folding, multi-cursor, `Alt+Z` word wrap, large
  files opened view-only (partial-read), atomic save with conflict detection. It is a slim build:
  highlighting only, no language-service autocompletion. Files acts as the **agent's user**, not
  as your terminal's sudo: a folder it cannot write (a root-owned `/srv/bin/lists`) says exactly
  that — "the agent runs as `webterm` and cannot write in /srv/bin/lists (mode 755)" — and offers
  **Upload and move as root** (staged in the agent's inbox, then a hash-checked `sudo` command typed,
  never run, into your terminal), a `setfacl` command to copy, or the agent's home
  ([why and how](TRANSFERS.md#why-cant-i-upload-into-a-root-owned-folder-369))
- **Transfers** — [details](TRANSFERS.md): progress lives in **one floating widget in the
  bottom-right corner** — a compact pill (`file 63%`, `N transfers · 63%`) that expands into a
  card with every job and its actions, and opens by itself when a job needs a decision (stalled,
  failed, incomplete). **Drop files on the terminal** to upload them into the session's current
  directory (OSC 7) and get the path typed at the prompt; **paste a screenshot or a file** into
  the terminal and it lands in the host's inbox (`~/.webterm/inbox/<timestamp>.png`) with its
  path typed for you — AI CLIs (Claude Code, aider, …) cannot read your browser clipboard, so
  WebTerm materialises the file on the host and hands them the path. **A paste is a paste**
  (3.6.16): the path is typed right away — as a paste, no Enter — even with a program running
  (Claude Code, a REPL, under tmux too), as long as the paste's context is unchanged (same terminal,
  still the active pane, done within 30 s, nothing else typed meanwhile). When the context changed,
  or for uploads that did not come from a paste/drop, the old rule applies: typed only at a visible
  shell prompt, otherwise the Transfers row offers **Type into terminal** (an explicit click, no
  Enter) next to **Copy path** and says why, so letters never land in mc or vim unasked. The path
  goes only into the pane that received the paste, never to broadcast peers. Inbox retention is a
  setting (7 days by default). Born from a real incident (a 17 GB drop that
  silently stopped at chunk 1579 while gateway and agent were healthy): a byte-level
  **watchdog** marks the row **Stalled** after 20 s without progress, aborts and re-sends the
  chunk after 60 s, retries each chunk up to 8 times with capped backoff, and resumes by itself
  when the browser comes back online or the tab becomes visible again. When retries run out the
  row turns red with the reason and a **Retry** button (the file stays in memory, so it
  continues from the offset the host confirms — including after a passkey step-up or a new
  sign-in). After a page reload, unfinished uploads are listed as **Incomplete**: drag the same
  file into the same folder to resume, **Open folder** jumps there, **Discard** deletes the
  temporary part on the host. Closing the tab while something is uploading asks for
  confirmation. **Downloads** saved through the File System Access API (Chrome/Edge) survive a
  reload too: they come back as **Interrupted — Resume / Discard**, continue from the last
  checkpoint on disk after you re-allow writing the file, and offer **Start over** if the file
  changed on the host meanwhile (ETag from size + mtime). Blob downloads (Firefox/Safari, small
  files) and folder archives resume only within the session.
- **Git panel** (toolbar button, agent hosts): follows the session directory or accepts a
  pinned absolute path. Shows status, colored diffs, commits, branches and reflog activity;
  stage/unstage and commit stay available. Commands use the repository root, including when
  the terminal is in a subfolder or linked worktree. Merge/rebase/push/checkout stay in the CLI.
  The panel runs as the **agent account**, not as a user reached through `su` inside a terminal:
  that account needs OS permission to read the directory. For a private directory, use the
  intended agent identity or grant narrowly scoped group/ACL access. Read operations run against
  an isolated, application-controlled Git directory that borrows the repository's objects, refs,
  HEAD, index and logs as data but **never loads its configuration** — so a clean/smudge/process
  filter, textconv or external diff driver defined anywhere (the repo's config, an include, or
  `.git/info/attributes`) cannot execute on a read, whatever the agent's privilege. Hooks,
  fsmonitor, global and system config are off for reads too. Writes keep Git's normal ownership
  checks, run their filters only for repositories the writer owns, and pass through command
  guardrails. No global `safe.directory` configuration is changed.
- **Docker panel** (toolbar button, agent hosts): tabs for **containers / images /
  volumes / networks**, **start/stop/restart** a container, and open a **shell inside a
  container** in its own terminal tab (`docker exec`, bash with an sh fallback for minimal
  images). **Logs** opens a terminal tab that follows the container's log live
  (`docker logs --tail 500 --timestamps -f`): colours, scrollback, search (Mod+Shift+F),
  Ctrl+C to stop; for a stopped container it prints the last 500 lines and the tab keeps
  them. Running containers show **CPU %** and **memory used / limit (%)**, from
  `docker stats --no-stream`, refreshed every 5 s while the panel is open and the browser
  tab is visible, coloured with the same 70 % / 90 % thresholds as the host gauges. `docker
  stats` reports CPU per core (400 % = four full cores), so since 3.5.15 the panel divides it
  by the host's core count (from the agent's diagnostics snapshot) and shows the share of the
  host — the colour follows that value, and the tooltip / screen-reader text gives both
  (*12% of host · 96% of one core*); when the core count is not known yet it shows the raw
  value marked *per core*; if
  `docker stats` takes longer than 6 s (many containers, busy host) the cards say *Stats
  unavailable* and the panel retries every 30 s. Runs the host's `docker` CLI through the
  agent — no extra daemon exposure; the same 2FA step-up as any host action. Where the
  agent's user is not in the `docker` group but has passwordless `sudo`, every call (the
  lists, stats, the Logs tab and, since 3.5.15, the container Shell) goes through `sudo -n`,
  never a password prompt; with neither, the tab shows docker's own error plus a hint
- **Database connections** (Toolbox → *Connections*, toolbar + host page, agent hosts):
  saved launchers for **PostgreSQL / MySQL·MariaDB / MongoDB / ClickHouse / Redis**. One
  click opens a session with the right client (`psql` / `mysql` / `mongosh` /
  `clickhouse-client` / `redis-cli`) already pointed at host, port, user and database — no
  connection strings to remember. Two credential policies: **Ask** (the client prompts;
  WebTerm stores nothing) or **Stored** — the password is kept in the same encrypted vault
  as SSH credentials and the agent types it **once** into the client's password prompt on
  the PTY; it never appears in argv, `ps`, the environment, a file, or the transcript. On a
  2FA host, both **launching** and **creating/editing** a connection cost a step-up factor —
  a saved connection is a credentialed hole into the host. [details](DATABASE-TOOLBOX.md)
- **Command library & history** (Toolbox → *Library* / *History*): a built-in **library** of
  command recipes (git, docker, systemd, system, db) with `{placeholder}`s — click to copy,
  paste into any terminal, and it works from the host page with no session open; plus the
  host's own **command history** (from OSC 133), searchable, click to copy
- **systemd services** (toolbar button, agent hosts): list units with live state, filter,
  **Logs** (a terminal tab following `journalctl -u <unit> -f`, the same behaviour as Logs in
  the Docker panel), and **start / stop / restart** — through the agent, step-up-gated on 2FA hosts. Runs as
  the agent's user, so system units need the right privileges (surfaced, not silently swallowed)
- **Port forwarding** (toolbar button): expose web services from the host through
  the browser, protected by your own auth — Docker containers, monitoring, admin
  panels bound to localhost. Reverse-proxy **HTTP + HTTPS + WebSocket** (no
  `ssh -L`, works from an iPad too); on **agent** hosts through the WSS tunnel, on
  **SSH** hosts through a direct-tcpip channel. Each forward on an isolated
  subdomain (`<slug>.<domain>`, domain configurable in Settings), `__Host-`
  cookie, slug-bound HMAC token, anti-SSRF. The connection opens only on real
  traffic. [details](PORT-FORWARDING.md)
- **Telnet bastion** (`telnet` scheme on a forward): the CLI of a device on the
  host's LAN (switch/router) inside a **terminal tab**, tunneled through the agent
  — the host becomes a jump host. Custom IAC shim; password redacted from the
  transcript, OSC 133/52 filtered from the untrusted device; **↻ 1-click
  reconnect** if the agent drops. [details](design/TELNET-BASTION.md)
- **Serial console** (RS232/RS485/USB): a serial device attached to the host,
  inside a **terminal tab** through the agent — with port **discovery** (rich
  metadata: VID:PID, USB serial, driver, physical path, UART type) and **physical
  identification** (unplug/replug the adapter). [details](SERIAL-CONSOLE.md)
- **Run on hosts**: one command → N hosts → a grid of
  live results (state, exit code, output per host), with a deliberate confirmation
  first. **Save a command** under a name and re-run it later: saved commands are server-side
  snippets (since 3.5.4), the same on every device and the same list as the terminal's snippets,
  optionally with **target tags** that preselect the matching hosts.
  "Copy report" as markdown. [details](FLEET.md)
- **Split views — named, saved, several of them**: a "+ Split view" button (or **right-click a
  terminal → Add to split view**, or **Alt+D**) turns 2–4 sessions into a layout you **name**, all
  live at once. **Layouts**: two columns; for three panes **three equal columns**, **one big left +
  two stacked right** or **one big on top + two below** (layout picker next to the chip); a **2×2
  grid** for four. **Every divider drags** (mouse, touch or keyboard — arrows, Home/End) and the
  sizes are saved. **Rearrange** by dragging a pane's title bar onto another pane (swap), dragging a
  tab onto a pane (that session takes the pane), the pane's **Move to…** menu or `Alt+M`;
  **maximize** a pane for a moment with a double-click on its title or `Alt+X`. None of this
  reconnects a terminal — a swap, a layout change or leaving and re-entering the split keeps every
  pane's session attached. Each pane has a title bar and a border; the focused one gets an accent,
  and entering a split selects and focuses a pane (the last one you used there), so the tab bar,
  your keyboard and the action target always agree. Each split view rides in the tab bar as its
  own **chip** (drag or `Alt+Shift+←/→` to reorder): clicking a tab leaves the split, its chip stays
  so you return anytime. Definitions are **saved server-side** (they follow you across devices) and
  the active one is restored on reload; a pane you can't see right now (your role changed, or its
  2FA host is locked) is hidden — never deleted — until it's back. On a phone you see one pane at a
  time with a pane switcher. Toggle **broadcast** to type into every pane simultaneously (an amber
  band marks each pane; the command guardrail checks every pane before Enter goes out) —
  interactive fleet ops, not just one-shot commands. [details](design/SPLIT-VIEWS.md)
- **Bulk enrollment**: a reusable **group enrollment token** — one install
  one-liner run on many machines, each auto-registering as its own host with its own
  agent token (individually revocable). Opt-in, expiring, revocable, use-capped, and
  every auto-enrollment is audited + alerted. [how-to](FLEET.md#bulk-enrollment)
- **App bookmarks** (Proxmox / Portainer / Grafana / anything web): a wizard turns
  "add my Proxmox" into a named tile — internally a `https` port-forward on its own
  subdomain, behind your auth. They show on an **Apps** strip on the dashboard, as
  buttons on the host, and open by name from ⌘K; any forward can be promoted to one.
  **Ready-made presets** for the common database & observability consoles — Adminer,
  pgAdmin, phpMyAdmin, Mongo Express, Kibana, ClickHouse — so a bookmark gets the right
  label, colour and glyph. Point the app's OIDC at the same Authentik and it's single sign-on
- **Wake-on-LAN**: a **Wake** button on an offline agent host — a neighbouring agent on
  the same LAN sends the magic packet (MAC read from the host's last diagnostics)
- **Host tags**: free-form tags on hosts ("prod", "debian") on top of folders; the
  sidebar search matches them and tag chips filter the list in one click
- **SSH key helpers** (direct-SSH hosts): generate an Ed25519 key pair from the UI
  (private key kept in the vault, public key shown to drop into `authorized_keys`), or
  re-show the public key later — no `ssh-keygen` by hand
- **Global command history**: search across every command run — on all hosts and
  sessions, from the command palette. Also a light audit log
- **Pending OS updates, at a glance**: the agent counts pending packages (apt / dnf / zypper /
  pacman / apk, checked every few hours, read-only) and a host with updates shows a **badge in
  the sidebar** — red when any are security — so you see it **without opening the host**. Click
  it to review the count, then **Upgrade in a terminal**: WebTerm opens a session running the
  right upgrade command for the detected manager. It never installs on its own — it's glue to
  the terminal, not a package-manager UI (`WEBTERM_UPDATES_CHECK_SECS=0` turns it off)
- **Host diagnostics** (host menu, available even offline): a tabbed panel with a full
  **host snapshot** — OS/kernel/uptime, CPU model/cores/load, memory + swap, **every
  filesystem**, and **each network interface** (IPv4/IPv6, MAC, MTU) with the **routing
  table**; a **Ports** tab runs `ss -tulnp` on demand (protocol, port, address and the owning
  process). The agent pushes the snapshot on connect and hourly, and you can **Refresh** on
  demand; the last snapshot is **persisted**, so a host's IPs, routes and disks stay visible
  **when it's down** (labelled "as of …"). Plus live link health (**agent↔gateway RTT**,
  uptime/reconnects), an **event timeline** (connect/disconnect + reason) and the **agent
  log** — debugging without SSH
- Time zone synced across sessions; a clock in the status bar (your browser's clock, shown in
  the chosen time zone)

### Data & backup

[Details](RUNBOOK.md).

- **Backup/restore from Settings**, no server access needed: download a
  crash-consistent DB snapshot (`VACUUM INTO`) + the vault key, **encrypted with a
  password you choose** (scrypt → AES-256-GCM). Automatic daily/weekly backup
  (kept 7 days, in-UI notification). Validated restore (password + `integrity_check`)
  with a pre-restore snapshot as a safety net
- **Encryption at rest (3.8)**: the vault key is wrapped by a master key kept outside the data
  volume, every backup and snapshot is an encrypted container that needs it, and host backups
  stream at any size with a free-space reserve. Opt-in **encrypted, compressed recordings**, with
  an Owner erase that a restore cannot undo. The database file is not encrypted yet —
  [INSTALL.md → Encryption at rest](INSTALL.md#encryption-at-rest)

### Appearance & accessibility

- UI themes as **style × mode**: **EverShell** (the brand colours: petrol, cream and the phosphor
  cursor; the default), **Classic** (Midnight dark / Aurora light, the original look), **macOS style**,
  **Windows 11 style**, **GNOME style** and **KDE Plasma style** (Breeze), each in light, dark or Auto (follows the system) —
  system fonts only, matching terminal palette (EverShell, Classic Dark, Terminal.app-like, Campbell, Tango, Breeze) unless you
  pick another; **installable PWA**
  (add to home screen on mobile, install on desktop) with a network-first service worker that
  bypasses every live path, so terminals always reach the network and a deploy never serves stale
- **Custom terminal themes**: scheme editor with live preview, **iTerm2/VS Code
  import**, per-host scheme ("production is reddish")
- **Watermark** optional (Settings → Appearance): a tiled overlay (email/host/time)
  over the workspace **and** over shared sessions (applied server-side) — deters
  leaks / gives traceability
- **Resizable sidebar**: drag its edge (or arrow keys on the handle; double-click to
  reset) to trade list detail for terminal width — persisted per browser
- **Offline hosts sink** to the bottom of their sidebar group, showing **how long
  they've been down** plus an editable **note** ("stopped it myself, waiting for
  parts") and a per-host **mute for offline alerts** — right where you look for them
- Guaranteed minimum contrast (WCAG AA) in the terminal, screen-reader mode
  (opt-in), `Ctrl+M` to Tab out of the terminal
- Desktop-grade copy/paste: Ctrl/Cmd+C on a selection copies (no selection = ^C),
  copy-on-select, right-click context menu, focus events (vim `autoread`)
- **The interface speaks English and Romanian**, picked from the browser and
  switchable in Settings. A third language is one file: copy `frontend/src/lang/en.ts`,
  translate the values, register it — the catalogue is checked in CI, so a missing key
  fails the build rather than showing a raw key to a user

### Roles and scoped access

- **Roles** (3.6): Owner, Admin, Operator and Viewer, each bound to **all hosts, a folder, a tag or
  one host** — so several people can share an instance, each limited to the hosts they look
  after. Settings → **Users & roles** (sub-tabs Accounts · Roles · SSO groups, with search and
  filters for large teams) shows every account with its bindings and adds or removes
  them (password + second factor, audited, alerted). [the guide](ROLES.md)
- What they enforce, honestly: **which hosts** you can see at all (an out-of-scope host looks
  exactly like a missing one; lists, search, history, audit and alerts are filtered) and
  **whether you get a shell** there. Shell-equivalent permissions are flagged ⚑.
- **Watching (read-only)** terminals for Viewers, and for Operators on someone else's session;
  input is dropped server-side, and a demotion takes effect on the open terminal immediately
- **No access yet** state for new accounts and new SSO users, telling them to ask an administrator
- **SCIM provisioning** (3.6.11): the identity provider (Authentik's SCIM provider) pushes new
  accounts, deactivations, deletions and group membership at once — a deactivated person's
  sessions, open terminals and tokens end immediately, and group changes re-sync roles without
  waiting for a sign-in. Owner-managed token; break-glass accounts and the last Owner are never
  touched, and a push never grants Owner. [docs/SSO.md](SSO.md#scim-provisioning-3611)
- Automation tokens are capped by what their creator can do now; the last Owner cannot be removed;
  `python3 -m app.admin promote` is the break-glass path
- Upgrading changes nothing: every existing account becomes Owner over all hosts

### Operating it

- **One-click provisioning**: give WebTerm an existing SSH connection to a host and it
  installs the agent over it — no copying an install command by hand
  (host → *Provision*; the same enrolment token, just delivered for you)
- **Alerts by email *and* webhook** — Slack, Discord, Teams, or any endpoint that
  accepts JSON (`WEBTERM_ALERT_WEBHOOK`, or Settings → Alert delivery). The webhook is
  independent of SMTP: if chat is where you actually look, you never need a mail server.
  Covers resource thresholds **and** security events: login from a new device, a new
  account or automation token, a credential change, an agent going offline, a
  2FA-protected host unlocked, an auto-enrollment, a failing off-host backup
- **In-app alert history** — every alert also lands behind the bell next to the sidebar
  search, with an unread count, severity, a link to the host and the full text — so an
  instance without SMTP or a webhook still sees *new login*, *host offline* or *backup
  failing*. Per account and per event type you choose email (+ webhook) and in-app; security
  events always stay in the history. Last 500 per account, 30 days.
  [how it works](ALERTS.md#in-app-history-and-per-event-preferences)
- **Update notice**: the gateway checks whether a newer release exists and says so in
  the UI — it never updates itself (`WEBTERM_UPDATE_CHECK=0` turns the check off,
  `WEBTERM_UPDATE_COMMAND` sets the command it shows you)
- **Certificate expiry watch**: the installer sets up a `webterm-cert-check` timer that
  warns before the certificate runs out, so a renewal that quietly stopped working is
  noticed while there is still time (`WEBTERM_CERT_MIN_DAYS`, default 15)
- **TLS certificates in Settings** (3.6.7): the gateway reads the certificate Traefik actually
  serves for the app, the forward wildcard and Authentik, shows days left / issuer / names, and
  alerts at under 14 and 3 days (critical when expired or when Traefik's default certificate is
  served), one alert per threshold. An Owner can **Renew**: a terminal on the gateway host opens
  with `sudo -k …/scripts/cert-renew.sh --domain <name>` typed, not run. The app itself never touches
  the certificate store. [how renewal works](INSTALL.md#tls-certificates-monitoring-and-renewal)
- **Clean uninstall**: `./remove.sh` (or `make remove`) takes the gateway back off the
  machine and asks before anything irreversible — it tells you exactly which volumes
  hold your data and refuses to guess on your behalf

## Persistence

**Persistence is tmux.** Without `tmux` on the host the agent falls back to a plain PTY
and says so (Host details → Backend: `pty`), but the fallback is silent in the sense that
matters: sessions still open and still work — they just do not survive an agent restart.
The table below describes the tmux backend.

| Event | Effect |
|---|---|
| Close the tab / browser | nothing — the gateway stays attached and keeps recording |
| Gateway restarts | the agent reconnects, exact reattach from the offset |
| Agent dies (`kill -9`) | tmux keeps the sessions; the new agent re-adopts them |
| Server reboots | sessions are marked "lost"; the conversation & history remain |

History: `<sid>.out` (raw stream, replayed on reconnect) + `<sid>.cast`
(asciicast v2 with timestamps, downloadable). Both hold **output only**: input is
never written to a transcript, so a password typed at an echo-off prompt cannot
leak into a recording or a backup of one. Closed sessions
stay in the sidebar until you delete them.

## New session launcher

Closing a tab leaves the session running, so it is easy to end up with six or eight forgotten
shells on the same host. From 3.7.1, **New session** first shows you what you already have there.

**When it appears.** When you ask for a new session on a host (sidebar, host page, Dashboard, or
Enter on a host in the command palette) and you have at least one live session of your own on that
host that is **not** already open in a tab in this window. If every session you have there is
already a tab here, or you have none, a new shell opens straight away, as before. It never appears
for an offline host or when you may not open sessions there. Other people's sessions never appear
in it, even if your role lets you watch them.

**What you see.** The launcher opens as a tab of its own (`#/new/<host>`); nothing is created
until you choose.

- **New session** at the top, already selected: Enter does exactly what the click did before.
- Below it, a card for **every** live session of yours on the host: first the ones not open in a
  tab here, most recently active first, then the ones already open here. The heading counts all of
  them. Each card shows the title, when it was last active (or how long it has been idle), when it
  was opened, and badges:

  | Badge | Meaning |
  |---|---|
  | *Open in a tab here* | already a tab in this window; picking it switches to that tab |
  | *open on N other devices* | another browser or device is attached right now |
  | *shared link* | a live share link is active |
  | *kept open* | marked **Keep open** (no idle notices) |
  | *idle notice* | the session has had an idle notice |

- Picking a card attaches to that session (or switches to its tab); the launcher tab becomes the
  session's tab, and the browser's Back does not bring the launcher back. If the session ended in
  the meantime, you stay in the launcher with a message.
- More than five cards (four on a phone) collapse behind **View all N**.

**Keyboard.** ↑/↓ move between New session and the cards (Home/End jump to the ends), Enter or
Space picks, **Esc** closes the launcher and returns where you were without creating anything.
**Shift+click** or **Shift+Enter** on any New session button (sidebar, host page, Dashboard,
command palette) skips the launcher and opens a new shell directly.

**Close idle…** Under the list, the launcher counts sessions idle for over a day and offers
**Close idle…**. It asks for confirmation, naming each session, and then stops them (their
processes end), with step-up on a host that requires 2FA. It leaves alone sessions marked Keep
open, sessions with an active share link, sessions attached in another browser or device, and
sessions open in a tab in this window.

**On a phone** the launcher is a full-screen sheet with a **Back** button at the top (the phone's
own Back closes it too); the keyboard hints are hidden and badges sit under each card's title.

### Turning the launcher off

- **Per host:** tick **Don't ask again on &lt;host&gt;** at the bottom of the launcher.
- **Everywhere:** *Settings → Terminal & workspace → New sessions* has the global switch, and
  **Ask again on all hosts** (shown once at least one host has been turned off) clears the
  per-host choices. Shift+click or Shift+Enter still skips it for one session.

Both are saved in this browser only, so another browser or device still asks.

## Idle sessions

Because sessions survive closing the tab, it is easy to leave shells running for weeks. WebTerm
notices them (3.7.1).

**What counts as idle.** For the whole period: nobody typed in the session, it printed nothing, and
no browser (yours, someone else's, or a share-link guest) was attached. A build that keeps printing
or a `tail -f` is never idle. A command that runs silently for days does look idle; the notice and
**Keep open** are there for that case.

**What happens.**

| Setting (Settings → Security policy → Idle sessions) | Default |
|---|---|
| Notify the owner after N days idle | on, 7 days (1–90) |
| Close idle sessions automatically | **off** (an Owner or Admin turns it on for the instance) |
| Close this many days after the notice | 2 days (1–30) |

- The notice goes to the person who opened the session: an entry in the alert bell (with **Keep
  open** and **Close now**), and a toast with the same two buttons while you are in the app. Email
  and webhook follow your per-event choices in **My notifications** ("One of your sessions has not
  been used for days"); email is off by default. Sessions with no owner (opened before roles
  existed) notify the people allowed to manage sessions on that host. The private root terminals on
  the gateway host notify only their owner.
- Each idle period gives one notice. Any use afterwards (a key, any output, a browser attaching)
  cancels it, and the clock starts again.
- With automatic closing on, a session that is still unused the set number of days after its notice
  is closed exactly as if its owner pressed **Stop**: the shell on the host ends, the recording stays
  in the history, and the closing is in the audit log (`system:idle-sessions`). The owner gets a
  second alert. A notice sent while automatic closing was off never leads to a closing; turning it
  on later sends a new notice with the closing date first.
- WebTerm only closes a session it can see. If the host is offline, the session's output is not
  reaching the gateway, or anything is unclear, it waits for the next check (every ~10 minutes).
- **Which sessions can be closed automatically** (since 3.9.2): only **tmux** sessions on an agent
  host whose agent is version 63 or later and whose tmux is **3.4 or later**. The host's agent makes the final
  check, and the check and the close happen in a single tmux command: it closes the session only if
  it has seen no output, no typing and no tmux activity for the whole idle period, and nobody
  attached to the tmux session directly on the host. If it has, the notice is withdrawn and the idle
  period starts again. Sessions on older agents, sessions running without tmux (direct PTY) or on
  older tmux, and SSH, telnet and serial sessions are notified but never closed automatically. The
  notice therefore says a session *may* be closed after the grace period if it stays unused, never
  that it will be; once the host has refused a close, later notices give no closing date. Update the
  agent (Settings → Updates) and tmux to include them.

**Keep a session.** In the session's **⋯** menu, choose **Keep open (never close automatically)**.
It is never notified or closed again; the same menu turns it back off. Only someone who may control
the session (its owner, or a role with `session.manage` on the host) can change it.

## Where settings moved in 3.7.1

Settings are grouped by who they are for: **Personal** (your account and this browser),
**Administration** (instance settings, hidden without the permission) and **Operations** (what is
happening now). Nothing changed in who may see or change what, and links or bookmarks to the old
categories still open the right place.

| Before 3.7.1 | From 3.7.1 |
|---|---|
| Account; Sign-in & 2FA (devices, passkeys, authenticator) | Personal → **Account & security** |
| Users & roles → *Your access* | Personal → **Account & security** |
| Appearance → watermark | Administration → **Security policy** |
| Preferences (time zone, accessibility, tour, tips, terminal, transfers, OS-updates badge) | Personal → **Terminal & workspace** |
| Preferences → task notifications; Notifications → your alert preferences | Personal → **My notifications** |
| Preferences → app update | Administration → **Updates** |
| Users & roles | Administration → **People & roles** |
| Infrastructure & tokens → signing key, tokens, enrollment groups | Administration → **Access & automation** |
| Infrastructure & tokens → command guardrail, deploy-key policy | Administration → **Security policy** |
| Infrastructure & tokens → certificates, forward domain | Administration → **Network & certificates** |
| Notifications → email (SMTP), webhook, resource thresholds | Administration → **Alert delivery** |
| Backup; System health; Audit | unchanged (Administration → Backup; Operations → System health, Audit log) |

New in 3.7.1: *Terminal & workspace → New sessions* (the launcher above) and *Security policy →
Idle sessions*.

- **Search** at the top of Settings finds a section by its name, its description or common
  synonyms in English and Romanian, and jumps straight to it.
- **On a phone** Settings open full screen: first the list of categories, then the chosen
  category with a **Back** button.
