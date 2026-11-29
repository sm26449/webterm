# Transfers

How files move between your browser and a host, and — the part that matters for AI CLIs —
how a screenshot in your clipboard becomes a **path** a tool on the host can open.

Paste and drop (phase 1) use the agent's existing file API (`fs` list / mkdir / upload /
delete) — no gateway or agent change was needed for them, so a host that already runs the agent
has them. The performance work (phase 2, below) did add to both: the binary `FRAME_FSWRITE`
upload frame in agent v55 and the gateway's reorder window (`_UploadWindow`).

## Where transfers show up

Since 3.3.0 all progress lives in **one floating Transfers widget** in the **bottom-right
corner** — on every page (sessions, host pages, the Dashboard), shown only while jobs exist, so a
running transfer is never out of sight when you switch context. (It replaced the earlier tab-strip
chip, its popover and the attention strip under the top chrome.) On a phone it spans the width
between the gutters and sits above the key bar, so it never covers the terminal input.

- **Collapsed** (the default, and remembered): a compact pill — `file 63%` for one job,
  `N transfers · 63%` for several. It pulses only while something is **stalled**, **retrying** or
  **failed** (respects `prefers-reduced-motion`). Click (or Enter) to expand.
- **Expanded**: a card with every job — name, size, progress, speed, ETA — and its actions:
  Retry, Pause / Resume, Cancel, Dismiss, Discard, Open folder, and for finished uploads
  **Copy path** / **Insert path** (insert types the path into the current session when it is on
  the same host; **Type into terminal** when a running program kept the path from being typed —
  see below). **Clear finished** appears once everything has stopped; **–** collapses it back
  to the pill. Each row has two lines: the name (truncated with an ellipsis; the full name and
  destination in its tooltip), the progress bar and the status ("63% · 4 MB/s", "Done") — always
  visible — and below it the size and the actions, which wrap onto another line rather than being
  cut off (desktop, narrow windows and the phone sheet alike). Notifications (toasts) stack above
  the widget instead of covering it.
- When a job newly **needs a decision** — stalled, failed, incomplete after a reload, or a pasted
  path that was not typed because a program is running — the
  widget expands by itself, once (it does not fight you if you collapse it again). State changes
  are announced once through a polite live region; with the tab in the background, *done* and
  *failed* also raise a browser notification.
- **Files panel**: the per-host rows it always had.

## Pipelining, adaptive chunks, pause/resume (phase 2)

**Pipelined upload.** The browser sends up to **3 chunks concurrently** (`UP_WINDOW`) over HTTP, so
the bodies travel up the browser→gateway link in parallel and hide its round-trip time on
high-latency connections — the win grows with latency (roughly one stall per 3 chunks instead of one
per chunk). The catch: the agent's `fs_write` is a **strict append at the current size** (any other
offset is rejected `offset_conflict`), so the gateway may not write chunks out of order. It keeps a
small **reorder window** per upload (`gateway/app/core._UploadWindow`): a chunk that arrives ahead of
its turn has its bytes held in a **bounded buffer** and the request waits; the chunk that fills the
gap writes everything contiguously, in order, and wakes the waiters. Because the agent still sees a
pure append-only sequence, its incremental CRC-32 stays correct. The buffer is capped at
`UPLOAD_WINDOW_MAX` (= `WINDOW_K` × the client's max chunk = **48 MiB per upload**); only *out-of-order*
chunks occupy it (an in-order one is written immediately), so a sequential upload never touches it.
Past the cap the gateway answers **429** and the client eases off and retries that chunk — backpressure,
not an error. A duplicate of an already-landed chunk (a lost ack) is idempotent (returns the current
offset, nothing re-written).

**Adaptive chunk size.** The client starts at **8 MiB** and adjusts each chunk between **2 and 16 MiB**
(`nextChunkSize`): bigger when a chunk finished quickly on a fast, stable link (fewer round-trips),
smaller when it ran long or hit a stall/retry (cheaper retries). The gateway re-splits every chunk
into 1 MiB blocks toward the agent, so the HTTP chunk size is **not** bounded by the 16 MiB agent
frame — only by the reorder-window memory above.

**Pause / Resume.** Each running transfer has a **Pause** button (in the Transfers widget);
pausing stops sending, aborts the in-flight chunks, and keeps the `File` + offset in memory and the
`.wtpart` temp on the host. **Resume** re-enters from the real offset via `fs_upload/status`. A reload
while paused loses the `File` (as always) — the row comes back **Incomplete**; re-drop the same file
to continue.

## Resume semantics

Uploads go in adaptive 2–16 MiB chunks (8 MiB to start) with an explicit offset; the host appends to
`<dest>.wtpart.<id>` and the commit renames atomically with a CRC-32 integrity check. On the gateway→agent hop a block
travels as a raw binary frame (`FRAME_FSWRITE`), not base64 inside JSON — base64 cost +33% bytes
and encode/decode CPU on both ends. The host (agent v55+) accumulates the CRC-32 as it appends
each block, so the commit verifies integrity without re-reading the whole file (a multi-GB re-read
used to stall the host for minutes), and a **resumed** upload gets the CRC of the bytes already on
disk from `fs_upload/status` and keeps verifying from the real offset (older agents fall back to
checking only when the whole file went through one session, and to the base64 op + full-file
re-read at commit — the gateway speaks both protocols during a fleet rollout).
A byte-level watchdog marks a chunk **Stalled** after 20 s without progress and
aborts + resends after 60 s; each chunk gets up to 8 attempts with capped backoff; the job
resumes by itself on `online` / tab visible. After a page reload, unfinished uploads are listed
as **Incomplete** — drop the same file into the same folder to continue from the confirmed
offset; **Discard** deletes the partial on the host. That list is **per account** (3.5.18): the
metadata is keyed by user id, so another account signing in on the same browser neither sees those
rows nor resumes onto another account's partial; an expired session hides them until the same
account signs in again; an explicit **Sign out** forgets them (and asks the host to delete the
partials while the session is still valid — otherwise the server's temp GC removes them). Keys
written by 3.5.17 and older carry no account and are dropped on first start.

## Downloads (host → browser)

The **Download** button on a file row now goes through the **same engine** as uploads, so a download
is a job too: it shows a `↓` row in the Transfers widget with progress, speed and ETA, and can be retried
or paused. The gateway serves `GET /fs/download` with **HTTP Range** support (206) over the existing
`fs_read` (which already reads from any offset) — **no agent change**. The browser fetches from the
current offset, with the same byte-level watchdog (Stalled → abort → retry with backoff); on a blip it
resumes from the bytes already written **within the session**.

Where the file lands:

- with the **File System Access API** (Chrome/Edge): you pick the destination once and the bytes
  **stream to disk** — fine for multi-GB files, and in-session resume continues the open stream;
- otherwise the bytes are collected into a **Blob** and saved at the end. That holds the whole file in
  memory, so a file larger than **1 GiB** needs a browser with the File System Access API — otherwise
  the download is refused with a clear message.

Downloads rely on TLS for integrity; there is no end-to-end CRC check like uploads have.

### Resume after a page reload (3.5.13)

Only on the **File System Access** path (Chrome/Edge — a single large file with the save picker, or
a multi-select download into a folder you picked). There the browser gives us a
`FileSystemFileHandle`, which can be stored in **IndexedDB** (database `webterm-transfers`) together
with the host, the remote path, the total size, the server's **validator** and a **checkpoint** —
the number of bytes known to be on disk. After a reload (or a crash, or a closed laptop) the job
comes back in the Transfers widget as **Interrupted — Resume / Discard**:

- **Resume** asks for permission to write the file again (the browser requires a click for that),
  checks the file on disk and continues from `min(checkpoint, size on disk)` with a `Range` request.
  A 2FA host asks for the step-up first, like any file action.
- If the file **changed on the host** since the download started, the bytes are not glued together:
  the row explains it and offers **Start over** — from zero, into the same file, truncated first.
  The validator is a weak `ETag: W/"<size>-<mtime>"` (plus `Last-Modified`) that `GET /fs/download`
  now sends, built from the `fs_stat` it already does — **no agent change**. It catches a changed
  size or modification time; a rewrite with the same size inside the same second would pass.
- Permission refused → the row says so and Resume asks again. The partial file moved or deleted →
  the row says so; Discard and download again. Host offline, session expired → the usual errors and
  Retry.
- **Discard** forgets the job. The partial file normally stays where you saved it (deleting it
  would need its handle and a permission prompt just for that); it is removed only when the handle
  is already loaded and the browser already allows writing it. **Cancel** on a running download
  deletes the partial file once it holds our bytes (before the first checkpoint the chosen file is
  untouched).

**Why checkpoints, and what they cost.** Chromium writes a `FileSystemWritableFileStream` into a
swap file (`<name>.crswap`) and moves it over the real file only on `close()`. Bytes written but not
closed are **lost** on reload. So the engine periodically closes the stream (the bytes become the
file's), stores the offset, and reopens it with `createWritable({ keepExistingData: true })` +
`truncate` + `seek`. The stored resume point is that committed offset, never the in-flight count.
Reopening copies the existing file into a new swap file (a cheap clone on APFS/btrfs, a real copy on
ext4/NTFS), and `close()` reads the file once for Chromium's safe-browsing check — so every checkpoint
costs I/O proportional to what is already downloaded. A fixed step (every 256 MiB) would be
quadratic: ~160 full copies for a 40 GB file. The step is therefore **geometric**: the next
checkpoint comes after another `max(256 MiB, 50 % of what is committed)` (or after 30 s once at least
64 MiB are pending, for slow links) — about 12 checkpoints for 40 GB, local I/O overhead bounded by
roughly 3× the file size, and a reload loses at most about a third of the progress (the last
≤256 MiB early on). **Pause** and a final error also checkpoint, so a paused download loses nothing
on reload. These costs are estimates from Chromium's implementation; they have not been measured on
every platform.

Checked in a real Chromium (153, headless, with origin-private-file-system handles standing in for
picker handles — the picker itself cannot be driven headless): bytes written without `close()` are
gone after a reload; the handle survives IndexedDB across documents; `keepExistingData` + `truncate`
+ `seek` continues exactly at the checkpoint; `truncate` does not move the write cursor (hence the
`seek`). One caveat found there: in an **off-the-record** profile (Playwright's default context, the
equivalent of an Incognito window) reading a file handle back from IndexedDB **crashed the whole
browser**. So the list shown at start-up never touches the handles — they live in a separate object
store and are read only when you click **Resume** / **Start over**. Whether a real Incognito window
with a picker handle behaves the same has not been verified.

What is stored and when it goes away: host id, path, name, size, ETag, mtime, checkpoint, created /
updated time and, in a separate store, the file handle — no cookies or tokens. Records are keyed by **user id** (another
account in the same browser does not see them), removed on completion, Cancel, Dismiss and Discard,
expire after **7 days** without activity, and are cleared on **sign-out**. A session that merely
expires hides the rows; they come back when the same account signs in again.

If the signed-in account changes under an open tab (the 5-minute state poll sees another user id
without a 401 — a login in another tab, an SSO re-adoption), WebTerm treats it as a sign-out
followed by a sign-in: every in-memory Transfers row (uploads, interrupted downloads, host → host
copies) and the clipboard history of the previous account are dropped, and the new account's
orphans are restored; localStorage keys stay per account as before. Open terminal tabs of the
previous account are not closed by this path.

**Not resumable after a reload:** Blob downloads (Firefox, Safari, and small files in any browser —
there is no file handle, the bytes live in the tab's memory; they still resume **within** the
session), folder `.tgz` archives (generated on the fly, no stable validator), files reached through
a **symbolic link** (the agent's `fs_stat` is an `lstat`, so the gateway has no size for the target —
the link streams without `Range` and without a validator; before this change the link's own
length was sent as `Content-Length`, which broke the download), and hosts with an agent older than v50.

## Folder downloads (`.tgz`)

The download button on a **folder** row packs the folder into a `.tgz` **on the host** (`tar` through
the agent's existing `run` op, next to the folder) and streams it through `GET /fs/archive`. Since
3.5.5 that stream is a Transfers job like any download, not a bare link:

- the row first says **preparing the archive on the host…** while `tar` runs (up to the agent's
  5-minute cap — the byte watchdog only starts once the response begins);
- then it shows the **bytes received** and the speed. The archive is built on the fly, so its size
  is **not known in advance** — there is no percentage, the bar is indeterminate;
- **Cancel** closes the connection; the gateway then deletes the temporary `.wtarch.<id>.tgz` on
  the host;
- on failure the row shows the **server's message** (translated where we have a code: *the folder
  could not be archived*, *permission denied*, *archiving the file-system root is refused* …);
- it is **not resumable** — the row says so. Every request produces a new archive, so there is no
  stable offset to continue from. **Retry** starts it again from zero (the destination is truncated).

Saving follows the file downloads: with the File System Access API you pick the destination and the
archive streams to disk; otherwise it is collected in a Blob, and an archive that grows past
**1 GiB** fails with the *too large for this browser* message.

## Multi-select in the Files panel

Every row has a checkbox. On a desktop:

- **click** a checkbox, or **Ctrl/Cmd+click** a row, toggles it; **Shift+click** selects the range
  from the last row you touched (the *anchor*) to this one; **Ctrl+Shift+click** adds the range to
  the selection;
- **Space** toggles the focused row, **Shift+↑/↓** extends the selection from the anchor,
  **Ctrl/Cmd+A** selects everything visible, **Escape** clears the selection (a second Escape closes
  the panel), **Delete** with a selection asks to delete the selection;
- the checkbox in the sort bar is **Select all**: it selects what you **see** — the filter and the
  hidden-files toggle are respected — and clears those rows on a second press.

On a phone or tablet, **long-press** a row (half a second, without moving) to start selecting; while
something is selected, a tap on a row toggles it instead of opening it. The checkboxes are 24 px
(36 px rows) on touch screens.

The single-row gestures are unchanged: double-click a file name copies the name, triple-click copies
the full path, and dropping files on a folder row uploads into that folder. Clicks on a checkbox
never trigger them. Navigating to another folder clears the selection; reloading the same folder
keeps what still exists.

A **selection bar** appears at the bottom: **N selected · Download · Delete · Copy to host… · Clear**.

- **Download** starts **one Transfers job per item**: files through the download engine (Range,
  pause, retry), folders as `.tgz` archives (above). With the File System Access API you choose a
  **folder once** and every file streams into it (a name that already exists there gets ` (1)`, it is
  never overwritten silently); without it each item is saved as a Blob, and a file over 1 GiB is
  reported instead of started. At most 3 run at a time.
- **Delete** asks **once**, listing the count and the first five names; if folders are included it
  says so — they are deleted **recursively**, the same rule as deleting one folder. Items are deleted
  one by one; failures are **reported per item** (*2 of 7 could not be deleted: …*) and stay
  selected.

## Copy to another host

**Copy to host…** in the selection bar copies the selected **files and folders** to another host
**through the gateway**: agent A → gateway → agent B. The data never passes through your browser (useful from a
phone, or over a slow link), and nothing has to be installed between the two hosts.

The dialog asks for:

- the **destination host** — only hosts with an **online agent**; the source host is listed last as
  *(same host)*: copying within one host (another folder, or a duplicate next to the original) is
  allowed;
- the **destination folder** — a path field plus a small folder browser (it lists the destination
  through the same API as the Files panel, so a 2FA host asks for its step-up there);
- **if a file or folder already exists**: **Skip**, **Overwrite** (atomic replace), or **Keep
  both** — the copy is named `name (1).ext`, `name (2).ext` … (`a.tar.gz` becomes `a (1).tar.gz`,
  `.bashrc` becomes `.bashrc (1)`, a folder `proj` becomes `proj (1)`). Copying a file or folder
  onto itself with *Overwrite* is skipped. For a **folder that already exists**, *Skip* and
  *Overwrite* **merge** into it — files already there are left alone (*Skip*, like `cp -rn`) or
  replaced (*Overwrite*), missing ones are added; *Keep both* copies the whole folder next to it.

The dialog also says, for the chosen destination, whether **permissions are kept** (destination
agent 58 or newer) or not (older agent — it names the host and says that scripts lose their
executable bit).

The job appears in the **Transfers widget** as a **copy A → B** row: percentage over the total
size, speed, the file being copied right now (*→ proj/bin/run.sh*), *files 3/5 · folders 2/2 ·
skipped: 1 · failed: 1*, **Cancel**, and on failure the first error with **Retry**. When it ends
the row keeps a **summary**: what was skipped, how many symbolic links and special files inside
folders were **not copied**, files whose permissions could not be applied, and *permissions not
kept* when the destination agent is older than 58. **Retry** runs on the server
(`POST /api/fs/copy/{job_id}/retry`): it starts a new job with what failed — a failed file at the
top level is copied again; a folder with failures is walked again and **merged into the very same
destination folder** (also with *Keep both*, where it has another name there), skipping what is
already there, i.e. what succeeded the first time. Closing the tab does not stop the copy — it runs
on the server — but a reload loses the row.

**How it works.** `POST /api/fs/copy` `{src_host, paths[], dst_host, dst_dir, on_conflict}` returns
a `job_id`; `GET /api/fs/copy/{job_id}` reports per-file and total bytes, state and errors (`?files=1`
for every file row); `DELETE /api/fs/copy/{job_id}` cancels. The gateway reads each file with the
agent's `fs_read` (as a download does) and writes it with the **upload machinery**: the destination
gets the same `.wtpart.<id>` temporary file, the bytes are applied strictly in order (binary frames
on agent ≥ 55), and the commit checks the **CRC-32** of what was read on the source against the CRC
the destination agent computed on disk **before** the atomic rename — a corrupted copy never appears
under its final name. A file that changes on the source during the copy (size or mtime) fails
instead of landing half old, half new.

**Backpressure and memory.** Each file has one reader and one writer joined by a small bounded
queue: the reader stops when 4 source chunks (256 KiB each) are waiting, and the writer waits for
the destination agent's acknowledgement of every 1 MiB block. The gateway therefore holds a few
megabytes per file in flight, never the file. A job copies **2 files at a time**; at most 4 jobs per
user (16 on the gateway) run at once.

**Cancel** stops the file in flight and **deletes its temporary file on the destination**; files
already copied **stay**. A source read error, a refused file or a CRC mismatch fails **that file**
only; the job continues and ends as *failed* with the per-file errors.

**Losing access stops a copy in flight** (since 3.9.1). The rights a copy started with are
re-checked while it runs, not only at start: whenever roles or bindings change, before every file,
and before every block read or written once the last check is 10 seconds old. The copy stops, the
same way **Cancel** does (temporary file deleted, finished files stay), if you lose *read files* on
the source or *write files* on the destination, your account is disabled, the browser session that
started it ends (sign-out, expiry), or, on a host with **Require 2FA**, one hour has passed since
the step-up that authorised it without a newer step-up on that host. The row then shows
*The copy was stopped: you no longer have access…* (`files.copyAccessRevoked`, `cancel_code` in
`GET /api/fs/copy/{job_id}`), the audit log gets a `system:copy-guard` entry, and **Retry** checks
every right again, so it is refused until access is back. If the check itself cannot run (for
example the database is briefly locked), it is retried once; a second failure still stops the copy,
but with its own message (`files.copyGuardError`: *the server could not re-check your access*), so
it is not mistaken for a removed right.

**Folders** (WebTerm 3.6, agent 58). The gateway walks the source tree with the agent's existing
`fs_list`, before copying anything, so the total is known up front. It then creates the folders on
the destination (`fs_mkdir`, parents before children), copies the files through the same machinery
as above, and finally applies the folders' permissions **deepest first** — a read-only (`0555`)
folder on the source would otherwise refuse the files copied into it. Inside a folder:

- **symbolic links are not copied** (decision for 3.6): a link's target is a path on the *source*
  host, often absolute; on another host it points elsewhere or nowhere, and following it could leave
  the tree or loop. Each one is listed as *skipped* with the note `copy.symlinkSkipped`. A link you
  **select** yourself is still copied as the file it points to, as before;
- **special files** (devices, FIFOs, sockets) are skipped with the note `copy.specialSkipped` (the
  agent's `fs_read` refuses them, the same guard as downloads);
- a subfolder the source agent cannot read fails as **its own row**; the rest is copied. A folder
  that cannot be created on the destination fails with its contents (`copy.parentFailed`), nothing
  is written under it;
- copying a folder **into itself** (same host, destination inside the source) is refused
  (`copy.intoItself`).

**Permissions.** With a destination agent **58 or newer**, every copied file and every folder the
copy created gets the **source's permission bits** (`rwx` for user, group and others — `0o777`).
**setuid, setgid and sticky are never copied**: the gateway masks them and the agent's new
`fs_chmod` operation masks them again. `fs_chmod` works on a file descriptor opened with
`O_NOFOLLOW` (and `O_PATH` on Linux), checks that it is the same inode it `lstat`-ed, accepts only
regular files and directories, and **never follows a symbolic link**. A permission that cannot be
applied leaves the file copied, with the destination's default mode and a note
(`copy.modeFailed`). Folders that already existed (a merge) keep their own permissions. With a
destination agent **older than 58**, files and folders are copied **without** their permissions —
new files get the destination agent's default mode (umask, usually `0644`), so scripts lose their
executable bit — and the job says so (`notes: [copy.noModes]`, *permissions not kept* in the
widget). Ownership is never copied: everything belongs to the destination agent's user.

**Limits**

- at most **1000 files** and **1000 folders** per copy, counting everything inside the selected
  folders, and **32 levels** of nesting; a folder with more than 2000 entries in one directory
  cannot be listed whole and is refused (`copy.folderTooLarge`, `copy.folderTooDeep`) rather than
  copied partially. The total size is unlimited (and shown);
- **special files** you select (devices, FIFOs, sockets — e.g. `/dev/zero`) are refused, the same
  guard as downloads; a **symbolic link you select** is followed and copied as the file it points
  to (links *inside* folders are not copied, see above);
- **permissions** are kept only with a destination agent 58 or newer (see above); **ownership** is
  never copied. With an older destination agent the dialog warns when a selected file is private on
  the source (e.g. `0600`, an SSH key);
- paths must be absolute or `~/…`, without `..` segments or control characters; two sources with
  the same file name in one job are refused.

**Security.** Session cookie only — an automation token gets `401`. Both ends need what reading and
writing files need on their own: the **step-up** of a 2FA host is required on the **source and on
the destination**. Each job is visible and cancellable only by the account that started it. The
audit log records what was selected — `copy 2 files, 1 folder A:/path → B:/dir` (the types come
from a bounded `fs_stat` on the source; `N items` when that is not available) — and the cancel
and the retry.

**Jobs live in the gateway's memory.** A finished job stays queryable for **one hour**. A **gateway
restart loses running jobs**: files already committed stay; the temporary file of the one in
flight is removed by the upload garbage collector after 24 hours (or on the next upload into that
folder). Start the copy again with **Skip** to finish the rest.

## Drop on the terminal → upload to the session directory

Drag files from your desktop onto a terminal. The overlay says where they will land before
you release:

- **the session's current directory** when the shell reports it (OSC 7, i.e. shell integration
  is active — see [SHELL-INTEGRATION](SHELL-INTEGRATION.md));
- otherwise the agent user's **home directory**, and the overlay says so.

Each file becomes its own job (`<dir>/<name>`, existing files are overwritten), and when it
finishes its path is **typed into that terminal** followed by a space — no Enter — as a paste
(see [A paste is a paste](#a-paste-is-a-paste-3616) below). Drop (or click) on
**Choose another folder…** to open the Files panel instead and pick the directory there.
Dropping files on a **folder row** in the Files panel uploads into that folder; dropping
anywhere else in the panel keeps the current-directory behaviour.

## Paste an image or file → inbox + path

Paste (Ctrl/Cmd+V) with an **image or file** in the clipboard while the terminal is focused.
Text pastes are untouched — they still go through xterm's bracketed paste exactly as before.

The file is uploaded to the host's **inbox** and its path is typed at the prompt:

```
~/.webterm/inbox/<YYYY-MM-DD_HH-mm-ss>[-n].<ext>       # unnamed (a pasted screenshot)
~/.webterm/inbox/<YYYY-MM-DD_HH-mm-ss>[-n]_<name>      # a pasted file that had a name
```

- The timestamp is the browser's local time; `-n` (2, 3, …) separates several unnamed items
  pasted in the same second. "Unnamed" means the browser's generic name (`image.png`,
  `Pasted Graphic`) or none at all.
- The extension comes from the MIME type (`png`, `jpg`, `gif`, `webp`, `pdf`, `txt`, …;
  unknown types get `bin`).
- The inbox directory is created with `mkdir -p` before the first upload (once per host per
  page load).
- The inserted path is **shell-quoted only when needed** (spaces or special characters →
  single quotes, `'` inside becomes `'\''`), so a plain path stays plain.
- If the tab that received the paste is closed by the time the upload finishes, nothing is
  typed anywhere (it could be a different host's shell); the row stays in the Transfers widget with
  **Copy path** until you dismiss it.
- **A paste is a paste** (3.6.16) — see the section below: as long as the paste's context is
  unchanged, the path is typed even with a program running (Claude Code, a REPL). The rest of this
  item is what happens when the context changed, or for uploads that did not start from a paste/drop.
- If WebTerm **cannot see a shell prompt** in that terminal (a program is running: a CLI such as
  Claude Code, a REPL — or mc, vim, less), the path is **not typed by itself**: WebTerm cannot tell
  which program it is, and in mc or vim the letters would be commands. Under tmux (the agent's tmux
  backend, and SSH sessions, which start `tmux new -A` when the remote has it) only shell
  integration (OSC 133) can show a waiting prompt: tmux sends `ESC[?2004h` to its client once, at
  attach, and never forwards the pane's own bracketed-paste switches (verified on tmux 3.4), so the
  browser's bracketed-paste mode says nothing about the program in the pane. That mode is trusted
  only for an agent with the `pty` backend and for telnet; any other or unknown backend counts as
  tmux. Known limit: a tmux you start by hand inside a `pty` or telnet session makes the mode just
  as sticky, and the browser cannot detect it. The paste's single toast ("Uploading…") is replaced
  by its result: "Saved screenshot — path not typed (see Transfers)" when a program is in front (the
  full reason is in the Transfers row), or the reason itself when there is no button to offer
  (characters that cannot be typed; terminal closed; read-only, muted, disconnected or waiting for a
  guardrail decision). The Transfers widget opens,
  and the row offers **Type into terminal** next to **Copy path**, with the line "WebTerm can't
  tell whether a shell prompt is waiting — type the path only if the program expects text (e.g. a
  CLI prompt)". The click is the consent: the quoted path plus a space is typed (no Enter) through
  the same gates as a keystroke — refused for read-only, muted or disconnected terminals, while the
  guardrail is holding input, and for text with control characters. Under tmux it goes as a
  bracketed paste (`ESC[200~ … ESC[201~`; tmux strips the markers when the program did not ask for
  them); elsewhere, where the mode is exact and the program did not ask for it, as plain text. It
  is offered only in the active session the file was pasted or dropped into, and not in a
  view-only session; after a successful click the row expires like any finished upload. The
  **move-as-root** command (below) has no such button — a `sudo` command typed into an unknown
  program is riskier than a path; copy it.

### A paste is a paste (3.6.16)

A Ctrl/Cmd+V of a screenshot or file — or a drop of files — on a terminal is your explicit paste
into **that** terminal, exactly like pasting text (which xterm sends at once, whatever program is
running). The only difference is the upload in between: the path exists only after the commit. The
older rule above ("type only at a visible shell prompt") protects against a path typed **late**, in
the background, into a context you no longer control. So the paste records its context when it
happens, and on commit the quoted path plus a space is typed as a paste — never Enter — only if
**all** of these still hold:

1. **Same terminal, still the active one, never left** — the terminal that received the paste is
   still open and was not remounted, it is still the active pane (the visible tab; in a split, the
   focused pane), and it was not switched away from and back in the meantime (an activation counter
   is compared).
2. **Keyboard still there** — the keyboard focus is still in the terminal (or nowhere in
   particular). If you are typing in another field of the page — terminal search, the Files filter,
   a rename box, the command palette — your keys do not reach the terminal, and a path typed into
   the program (plus focus moved into the terminal) would send your next Enter to it.
3. **Quick** — the upload finished within **30 seconds** of the paste (screenshots are small) —
   or within **10 seconds** when rule 5 is blind (see *Known limit* below).
4. **Nothing else typed** — no key, snippet, inserted text or broadcast input was sent to that
   terminal since the paste. Terminal reports (focus, mouse, cursor position) do not count. If you
   kept typing, the path would land in the middle of something else.
5. **Same program in front** — the alternate screen, the running command and the prompt (shell
   integration) and the bracketed-paste mode are what they were at the paste; a different program
   taking over the terminal meanwhile (started by you, another client or a script) changes the context.
   **Known limit (3.6.18):** under tmux — the agent's tmux backend, SSH sessions, any unknown
   backend — *without* shell integration this rule is blind: tmux keeps the alternate-screen switch
   to itself, sends the bracketed-paste mode once at attach and never follows the pane, and without
   OSC 133 there is no "running command" or "prompt" to compare. A program that starts *by itself*
   inside the window (`sleep 20 && vim notes`, a script ending in a pager, a command from another
   tmux client) cannot be detected there; the text would go in as a bracketed paste (tmux strips the
   markers when the program did not ask for them). So in that case the window of rule 3 is 10 seconds
   instead of 30 — a screenshot uploads in a few seconds — and the row says so ("under tmux without
   shell integration…"). With shell integration (a prompt or command marker seen in that pane) or
   without tmux (`pty` backend, telnet) the readings are real and the 30 seconds stay. The agent will
   report `pane_current_command` with its next bump (v59), which closes this limit.
6. **Guardrail not holding input** (an Enter waiting for its echo, or a guardrail dialog open) —
   refused, as for every typed text.
7. **Safe text** — no control, bidi, zero-width or other invisible format characters (Unicode `Cf`,
   tag characters) — the same check as everywhere.

It goes in as a paste: wrapped in `ESC[200~ … ESC[201~` under tmux (tmux removes the markers when
the program in the pane did not ask for bracketed paste — the same as for a text paste) or when the
program asked for bracketed paste; plain text otherwise. Several files from one paste are typed **in
the order you selected them**, after all of the paste's uploads finished, each checked again (a path
typed by the paste itself does not count as "something else typed"). Typing never moves the keyboard
focus out of a field of the page you are typing in.

If any condition fails, the rules above apply: typed only at a real shell prompt, otherwise the row
offers **Type into terminal** + **Copy path**, and the row says why ("you typed in this terminal
while the file was uploading", "you were typing in another field of the page", "you switched to
another tab or pane", "a different program took over this terminal", "the upload took longer than
30 seconds", "the terminal was reopened"). Retrying a failed upload of a paste later (from the
Transfers widget) is no longer a paste: the older rules apply.

Uploads that do **not** start from a paste/drop on the terminal — the Files panel, **Insert path**
from the Transfers widget — keep the older rules. The move-as-root `sudo` command is still typed
only at a real prompt (otherwise copy-only).

**Split views and broadcast:** the path is typed only into the pane that received the paste, never
broadcast to the other panes — the file exists only on that pane's host, so the path would be wrong
(or point at a different file) anywhere else.

**Settings → Terminal & workspace → Transfers** lets you send pasted files to the **session directory**
instead of the inbox (same naming), and sets the **inbox retention** (default **7 days**,
`0` = keep forever). Retention is applied opportunistically and client-side: after each
successful inbox upload, the inbox is listed and files older than N days are deleted — at
most 50 per run, best effort, never the file just uploaded. There is no cron on the host; if you
stop pasting, nothing is cleaned.

## Why: CLI tools that take file paths

Claude Code, aider, and friends run **on the host**, inside the terminal. They cannot read your
browser's clipboard — a screenshot you copied on your laptop simply does not exist on that
machine. WebTerm materialises it there and gives the tool the only thing it understands: a path.

```
$ claude
> Look at this error: ~/.webterm/inbox/2026-10-04_14-03-22.png      ← Ctrl+V did this
```

The same works for `aider --read <path>`, `cat`, `python -c 'open(...)'`, or any command that
takes a filename — paste first, then finish the line.

## Why can't I upload into a root-owned folder? (3.6.9)

Files, uploads, drag-and-drop and paste act as **the agent's user** — the account the agent was
installed as, often an unprivileged `webterm` — never as whoever your terminal has become with
`sudo -i`. That is deliberate: the browser never gets more rights on the host than the agent has.
So in a root shell in `/srv/bin/lists` (`drwxr-xr-x root root`) an upload there is refused, even
though *you* could write there.

What you see instead of "the file operation failed":

> **Files can't write in this folder** — The agent runs as `webterm` and cannot write in
> `/srv/bin/lists` (mode 755).

(The mode comes from the agent; the folder's **owner** is not shown because the agent does not
report it — that would need an agent change.) The folder gets a lock in the path bar for the rest
of the page session, and the panel offers three ways out:

1. **Upload and move as root.** The file goes to the agent's inbox (`~/.webterm/inbox/`, as the
   agent's user, with a name WebTerm generates). While the bytes stream through the gateway it
   computes their SHA-256. Then WebTerm **types** — never runs — a command into **your current
   terminal** for that host (shortened here; the script is a fixed text, the values are its
   arguments):

   ```
   sudo sh -c 'u=$1 d=$2; … cd -P -- "$d" && [ "$(pwd -P)" = "$d" ] || …; … t=$(mktemp -d -- ./.webterm-move.XXXXXX) …; if ( cd -P -- "$t" && … ; { sudo -u "$u" -- head -c "$z" -- "$s"; } >f && x=$(sha256sum <f) && [ "${x%% *}" = "$h" ] && chmod 0644 f && mv -f -T -- f "../$n" ); …' webterm-move webterm /srv/bin/lists /home/webterm/.webterm/inbox/2026-10-13_14-03-22_root-move_1a2b3c4d 1832 5f2c…e91a /srv/bin/lists/list.txt
   ```

   It first enters the target folder once (`cd -P`) and stops unless its real path is exactly the
   folder shown — a folder reached through a symlink (say `/var/run`) is refused: open it in Files
   by its real path. Then, for each file, it reads the staged file **as the agent's user**
   (`sudo -u webterm`), at most the uploaded size, into a root-only (0700) temp folder
   (`mktemp -d`) inside the target folder, after checking that folder is really its own; checks the
   SHA-256 against what you uploaded; only then sets mode `0644` and renames it into place
   (`mv -T`: atomic, never into a directory); and finally removes the staged file, again as the
   agent's user. Every path after the first `cd` is relative to the folder it checked, so nobody
   who can write the target folder (or a folder above it) can redirect a write, a `chmod` or the
   rename while the command runs. Messages are printed with `printf "%s"`, never `echo`. The inbox belongs to the agent's user, so between the upload and your Enter that
   user (or anyone who may upload to the host) could swap the staged file — for other content, a
   symlink or hardlink to `/etc/shadow`, `/dev/zero`. Any such swap fails the read or the hash:
   the command prints `webterm: NOT installed: …`, removes its temp file and stops, and nothing
   lands. This matters most when you paste the command into an SSH or console root shell.

   No newline is sent: you read it and press Enter (`chmod` the file afterwards if it must be
   executable). The gateway builds the text from validated values only — an absolute, normalised
   folder, plain file names, a plain user name, no control/bidi characters and no backslash
   (refused, not stripped: in fish a backslash inside `'…'` still escapes the quote), every token
   `shlex`-quoted and checked to parse back to exactly the intended
   arguments — and only after every upload committed with all of its bytes hashed by the gateway
   (a gateway restart or a second upload into the same staged file means: upload again). While
   the plan is open, only you can upload into its staged files. The browser types it through the
   same path as a keystroke, and only at a **shell prompt**: either the program in front asked for
   bracketed paste (bash, zsh, fish and readline do; the text is then sent as a bracketed paste) —
   not trusted under tmux, which sends that mode to the browser once at attach and never follows
   the pane — or shell integration (OSC 133) shows the shell waiting at its prompt with no command
   started (under tmux the text is still sent as a bracketed paste; tmux strips the markers when
   the shell did not ask for them). mc, vim, less, htop or a
   `sudo -i` shell without shell integration are not prompts: then, or in a read-only or shared
   view, nothing is typed and the command is shown to copy, with the reason. Opened from a host page with no terminal, the command
   is shown to copy. The same rule applies to typing an uploaded file's path ("Insert path").
   Dropping or pasting a file onto a root shell whose folder refuses it offers the same thing.
   sudo on the host is the real gate; anyone who may upload files and type in that session (Owner,
   Admin, Operator on that host) can use it, and every use is in the audit log.
2. **Grant access** — a command to copy and run once as root, e.g.
   `sudo setfacl -m u:webterm:rwx -- /srv/bin/lists`. WebTerm never runs it.
3. **Upload to the agent's home instead** — then move it yourself.

Other write errors are named too: a read-only file system, a full disk or a missing folder say so
with the folder, and an error the agent did not expect shows the agent's own message ("Agent
error: …") plus where its log is, instead of a generic sentence. Such definitive refusals are no
longer retried eight times before the error appears.

## Keys and storage

| Where | Key | Meaning |
|---|---|---|
| localStorage | `wt_paste_dest` | `inbox` (default) or `cwd` |
| localStorage | `wt_inbox_days` | retention in days, `0` = keep |
| localStorage | `wt_up_u<user>_<host>_<dest>_<size>_<mtime>` | resumable-upload metadata, per account (see above) |
| IndexedDB | `webterm-transfers` / `downloads` + `handles`, key `<user>:<host>:<path>` | interrupted File System Access downloads: metadata, and the file handle read only on Resume (see *Resume after a page reload*) |
| host | `~/.webterm/inbox/` | pasted files |
