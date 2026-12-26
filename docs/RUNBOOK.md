# Runbook: recovering when EverShell goes down

Written after the v1.0.11 incident (13 Jul 2026): a frontend bug shipped a
white screen to production, and because the server was being administered
through WebTerm itself, there was no way back from the interface. This
document is plan B — it assumes that **the UI is completely inaccessible**.

## The golden rule

**Terminal sessions are NOT lost.** They live in `tmux` on each host
(a dedicated tmux server, socket `webterm`), not in the gateway. A downed
gateway or a broken image does not kill your shells — only web access to them.

## 1. Get onto the server without WebTerm

Direct SSH (always keep a working SSH key to the server — WebTerm is not a
replacement for it, it is a layer on top of it):

```bash
ssh <user>@<server>
```

## 2. Recover your working sessions (optional, any time)

On any host running a WebTerm agent, the sessions live in the `webterm` tmux
server:

```bash
tmux -L webterm ls                    # list sessions (name = the id shown in the UI)
tmux -L webterm attach -t <nume>      # attach directly to a session
```

Nothing that was running (processes, editors, command queues) has stopped.

## 3. Rollback to the previous version

A deploy that CHANGES the pinned image records its rollback point in
`/opt/webterm/.prev-image` — redeploying the same image has nothing new to write down, and
`make pull` does not go through `deploy.sh` at all, so it neither records a return point nor
runs the health gate. Use `./upgrade.sh vX.Y.Z` or `./deploy.sh vX.Y.Z` when you want both. The rollback needs no network, CI, or GitHub —
the old image already exists locally:

```bash
cd /opt/webterm && sudo ./rollback.sh
```

The script switches the `WEBTERM_IMAGE` pin in `.env`, restarts the container,
and waits for the healthcheck verdict. It is reversible: a second
`./rollback.sh` brings you back (a swap).

**Not across the 3.8 migration.** If the data volume was migrated to encryption at rest (3.8:
`keys.wtk` and friends in it), `rollback.sh` — and the automatic rollback in `deploy.sh`, and
`upgrade.sh` to an older tag — refuse to start an image older than 3.8 and change nothing. A 3.7
gateway would create a new vault key next to the protected one. Stay on 3.8 and deploy a good 3.8.x
image, or go back the documented way: restore the backup taken before the migration into a new
volume (docs/INSTALL.md, *Going back to 3.7*). The volume checked is the one compose will mount at
`/data`; if you renamed or remapped it, or `WEBTERM_VOLUME` names another one, the scripts refuse
until the old container and the compose file agree (`docker compose -f docker-compose.prod.yml rm -sf app`, or restore the
mapping). A `volume.subpath`, `driver_opts` with `device` / `o: bind`, non-default bind options,
`consistency` or a read-only `/data` are refused for a pre-3.8 image (the check only models a whole
named volume or a plain bind), and so is a bind mount when Docker is remote (`DOCKER_HOST`, a
remote context): run the scripts on the Docker host. If the image changes between the check and
the start (a pull re-pointed the tag) or compose would start a different image, nothing starts:
run it again. An image built locally without a version label is refused on a migrated volume unless
you declare it for that run: `sudo WEBTERM_IMAGE_ERA=3.8 ./deploy.sh <image>`. Only one of
`deploy.sh`, `rollback.sh`, `upgrade.sh`, `backup.sh`, `restore.sh` runs at a time (`.deploy.lock`);
a second one says *another deploy … is running* — wait and run it again. That lock lives in the
install directory: run every lifecycle script from the one kit that manages the volume
(`/opt/webterm`), never from a second copy, and don't `docker compose up` the app by hand meanwhile.

**What the pin is.** `upgrade.sh` resolves the tag you asked for to the image's **digest**
once, right after the pull, and from then on uses only that:
`WEBTERM_IMAGE=ghcr.io/sm26449/webterm@sha256:…` in `.env`, the host-side kit
(`deploy.sh`, `backup.sh`, `rollback.sh`, …) extracted from that digest, and the previous
digest in `.prev-image`. The tag it came from is kept as a label in `WEBTERM_IMAGE_TAG`
(what the UI shows) and `.prev-image-tag`. A tag is a moving pointer — this project has
re-pointed release tags after a red CI — so a rollback to a *tag* could pull different bytes
than the ones that were running; a rollback to a digest cannot. `deploy.sh` accepts
`ghcr.io/…/webterm@sha256:…`, `sha256:…` or a tag (`vX.Y.Z`) as its argument.

Manual rollback (if `.prev-image` is missing):

```bash
docker images --digests | grep webterm   # what tags/digests exist locally
# prefer the digest of the image you know was good:
sudo ./deploy.sh ghcr.io/sm26449/webterm@sha256:<digest> --tag vX.Y.Z
# (a tag works too: sudo ./deploy.sh vX.Y.Z — but it is whatever the registry serves NOW)
```

### Verifying an image (digest + signature)

Every image published by CI carries a SLSA provenance attestation, an SBOM and a **keyless
cosign signature** over its digest (identity = the publishing workflow, issuer = GitHub
Actions). To check one by hand:

```bash
# the digest a tag points at right now (compare with WEBTERM_IMAGE in .env)
docker buildx imagetools inspect ghcr.io/sm26449/webterm:vX.Y.Z --format '{{.Manifest.Digest}}'
# who signed it (needs cosign on the host)
cosign verify \
  --certificate-identity-regexp '^https://github.com/sm26449/webterm/.github/workflows/docker-publish.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/sm26449/webterm@sha256:<digest>
# provenance / SBOM
docker buildx imagetools inspect ghcr.io/sm26449/webterm@sha256:<digest> --format '{{json .Provenance}}'
docker buildx imagetools inspect ghcr.io/sm26449/webterm@sha256:<digest> --format '{{json .SBOM}}'
```

`upgrade.sh` runs the same `cosign verify` **before** it executes anything from the image, but
only when `cosign` is installed **and** `WEBTERM_COSIGN_IDENTITY` is set in `.env` (the
regexp above; `WEBTERM_COSIGN_ISSUER` defaults to GitHub's). Otherwise it prints one line —
`signature verification SKIPPED (…)` — on every run; it never skips silently. Images published
before the signing step existed will fail verification, so turn it on after the first signed
release. Fork? Point the identity at your own workflow.

### Secrets live in `/opt/webterm/secrets/`, not in `.env`

Setup token, OIDC client secret, SMTP password, Cloudflare token and the Authentik keys are
files (`secrets/<name>`, directory 0700) mounted read-only at `/run/secrets` — the compose
file lists them. `deploy.sh` creates the directory, moves any such value it still finds in
`.env` into its file and blanks the `.env` line; the first `upgrade.sh` after this change
does that for you and says so. Traefik discovers routes through the Docker socket proxy.
Its allowlist permits container inspection, which exposes environment variables. Mounted
secret files keep their contents out of the inspection response. Running
`docker compose up` by hand before `deploy.sh` has ever run fails with "bind source path does
not exist": run `./deploy.sh` once (or `mkdir -m 700 secrets && touch secrets/{…}`).

## 4. Quick diagnostics

```bash
docker ps                                                  # is the container running? healthy?
docker logs webterm-app-1 --since 15m                      # gateway logs
curl -sk -D- -o /dev/null https://<domeniu>/api/state      # does it respond? which version (x-webterm-version)?
```

With `WEBTERM_LOG_FORMAT=json` every line is one JSON object, which you can filter by level:
`docker logs webterm-app-1 --since 15m 2>&1 | jq -c 'select(.level=="ERROR" or .level=="CRITICAL")'`.
An orchestrator holding an integration token can ask `GET /api/integration/health` for the
version, the database state and how many of its agents are connected. `/healthz` answers only
whether the process and the database are up.

**The gateway refuses to start with `boot refused: bootstrap: …`.** `WEBTERM_BOOTSTRAP_OWNER_EMAIL`
/ `WEBTERM_BOOTSTRAP_OWNER_PASSWORD_FILE` are set on an instance with no account yet, and the line
says what is wrong: one variable missing, the file missing, unreadable or empty, an invalid email,
a password outside 8–1024 characters, or `WEBTERM_BOOTSTRAP_OWNER_PASSWORD` set in the
environment, which is never accepted. Fix it and start again. Nothing was created. Or unset both
variables to use the setup page instead. On an instance that already has accounts, the variables
are ignored and cannot stop it.

**`boot refused: bootstrap: this instance was bootstrapped once already … but has no account now`.**
The bootstrap creates the first Owner once. The database remembers that (the `app_settings` key
`bootstrap_owner_applied`, written in the same transaction as the account), so when every account
is gone later (a database emptied by hand, a partial restore), the gateway does not silently
recreate the Owner from the environment. Decide on purpose: unset both bootstrap variables to use
the setup page, or start from an empty data volume, or delete only that key and start again:
`cd /opt/webterm && docker compose -f docker-compose.prod.yml run --rm --no-deps app python3 -c "import sqlite3; c = sqlite3.connect('/data/webterm.db'); c.execute(\"DELETE FROM app_settings WHERE key='bootstrap_owner_applied'\"); c.commit()"`
(with the gateway stopped). The next start then creates the Owner from the variables again. `FATAL: WEBTERM_LOG_FORMAT=… is not one of: text, json` means
what it says.

The symptom "backend perfectly healthy, but the page dies in the browser"
(the v1.0.11 case) shows up in the logs as loops of `GET / → /api/state → GET /`
with no WebSocket upgrade at all. Since v1.0.14, in this case the page itself
displays a failsafe screen with the error and the rollback instructions (no
more white screen).

## 5. Locked out of your own account

There is **no password-reset email for login** — by design: a self-hosted tool whose only
administrator is you. Recovery means server access, which you have, and there is a command for it:

```sh
docker exec -it webterm-app-1 python3 -m app.admin list
docker exec -it webterm-app-1 python3 -m app.admin passwd you@example.com
docker exec -it webterm-app-1 python3 -m app.admin disable-2fa you@example.com
docker exec -it webterm-app-1 python3 -m app.admin logout-all you@example.com
docker exec -it webterm-app-1 python3 -m app.admin unlock-login you@example.com [--ip 203.0.113.7]
docker exec -it webterm-app-1 python3 -m app.admin roles you@example.com
docker exec -it webterm-app-1 python3 -m app.admin promote you@example.com
```

These run while the gateway is up, as before 3.8, also on a volume with encryption at rest: they
change only rows in the database (argon2 hashes, deleted sessions, role bindings) and never open
or write the keys. The one exception is `vacuum` (System health "compact the database"), which
rewrites the whole database file and so needs the data directory to itself: it takes the
gateway's lock and refuses while the gateway runs. Stop the gateway, run it, start it again:

```sh
cd /opt/webterm
docker compose -f docker-compose.prod.yml stop app
docker compose -f docker-compose.prod.yml run --rm --no-deps app python3 -m app.admin vacuum
docker compose -f docker-compose.prod.yml start app
```

`promote` (3.6) makes the account **Owner over all hosts** — the way back when no Owner is left
(for example after a partial restore). `roles` shows an account's bindings. The running gateway
picks the change up within about a minute; the promotion is recorded in the audit log.

Prefer it over the raw SQL below. It hashes with the application's own argon2 parameters, and it
also **deletes the open web sessions and share links** — the hand-written `UPDATE` did not, so
you could rotate the password and leave the intruder logged in. The new password is prompted for,
never passed on the command line, so it stays out of your shell history.

The SQL remains here for the case where the gateway will not start. It runs in a one-off
container with no terminal (`-T`), because the script comes in on standard input; stop the
gateway first if it is half-running.

Work down this list; stop at the first one that applies.

**The password is right but sign-in answers "too many attempts" (429).** Someone is guessing
your password, or you mistyped it often. The 15-minute limit lets the correct password through;
the 1-hour per-account limit (50 wrong passwords) does not, except from an address the account
has signed in from at least three times over more than a day (IPv6: the same /64), and the
per-address limit (5) blocks everyone behind that address, including a shared office or VPN exit.
`unlock-login` clears the account's limits from the server; add `--ip <your address>` to clear
that address's limit too and exempt it from the 1-hour limit for 15 minutes (any spelling of an
IPv6 address works; it is not widened to its /64). It also clears the account's 2FA-code limit at
sign-in. The gateway picks the marker up within a few seconds and applies it at your next attempt
(within 15 minutes), once; if the guessing goes on, the limits fill up
again, so sign in right away and change the password. Restarting the app container clears every
limit as well (they live in memory).

**You still have a passkey.** Use it. A passkey login issues the session directly — it needs
neither the password nor a 2FA code (it *is* the stronger factor). Once in, set a new password
in Settings → Account.

**You know the password but lost the 2FA device.** Use one of the ten recovery codes printed
when you enabled 2FA; each works once. Then regenerate the set in Settings → Account & security.

**You know the password, lost the 2FA device *and* the recovery codes.** The password alone
cannot get you in — login returns `totp_required`. Disable 2FA from the server:

```sh
cd /opt/webterm
docker compose -f docker-compose.prod.yml run --rm --no-deps -T app python3 - <<'EOF'
import sqlite3, sys; sys.path.insert(0, '/srv/webterm/gateway')
db = sqlite3.connect('/data/webterm.db')
db.execute("UPDATE users SET totp_enabled=0, totp_secret_encrypted=NULL WHERE email=?",
           ('you@example.com',))
db.execute("DELETE FROM recovery_codes")
db.commit()
EOF
```

**You lost the password too.** Same access, one more statement — the hash is produced by the
application's own argon2 parameters, so use its code rather than generating one elsewhere:

```sh
cd /opt/webterm
docker compose -f docker-compose.prod.yml run --rm --no-deps -T app python3 - <<'EOF'
import sqlite3, sys; sys.path.insert(0, '/srv/webterm/gateway')
from app import security
db = sqlite3.connect('/data/webterm.db')
db.execute("UPDATE users SET password_hash=?, totp_enabled=0, totp_secret_encrypted=NULL WHERE email=?",
           (security.hash_password('a-new-strong-password'), 'you@example.com'))
db.execute("DELETE FROM recovery_codes")
db.commit()
EOF
```

No restart is needed — the next login uses the new hash immediately. Verified end to end: with
2FA enabled and both factors lost, these two statements restore access.

**If you also lost the server**, the backup is the answer, and it only helps if it was
encrypted with a passphrase you still have. See *Disaster recovery* below.

Two things worth knowing before you need them:

- **Locking yourself out is easier than losing a password.** Marking a host "require 2FA" while
  having no passkey and no TOTP used to make that host unreachable *and* un-un-markable. The
  account-password fallback exists for exactly that, but it is worth not relying on.
- **Anyone who can run `docker exec` on the gateway can do the above.** That is not a new
  weakness — that person already owns the vault key and every stored credential — but it is the
  reason the gateway host matters as much as the passwords.

## Defense layers (who catches what)

| Layer | Catches | Where |
|---|---|---|
| Smoke test in CI (headless Chromium) | UI that fails to start / JS errors at boot — the image is **not published** | `.github/workflows/docker-publish.yml`, `scripts/smoke-boot.mjs` |
| Agent signature verification | `ptyd.py` modified without re-signing | CI, on every build |
| Deploy health gate + automatic rollback | images that fail to start (crash loop, broken config) | `deploy.sh` |
| `rollback.sh` | any regression noticed after deploy — one command over SSH | `/opt/webterm/rollback.sh` |
| `failsafe.js` + ErrorBoundary | JS crash in the browser → recovery screen instead of a white one | frontend |
| tmux on the hosts | sessions survive any gateway failure | agents |
| TCP keepalive on the gateway socket | gateway vanished without FIN/RST → reconnect in ~2 min (not ~15) | agent (v21+) |
| systemd watchdog (`WatchdogSec` + `WATCHDOG=1`) | agent event loop stalled under systemd → kill+restart | agent (v21+) + unit |
| cron watchdog (G1, stale liveness) | event loop stalled on hosts without systemd | agent + `* * * * * ptyd start` |
| `send_fwd` fragmentation + bounded backlogs | large upload / fast producer → no oversized frame / OOM | gateway + agent |

### Optional agent hardening (opt-in, off by default)

The agent intentionally runs **arbitrary login shells as its own user, including `sudo`** — that is
what the OS-upgrade button and the docker-sudo fallback rely on. So the default systemd unit does
**not** carry `NoNewPrivileges` / `ProtectSystem=strict` / `SystemCallFilter`: those would break
core functionality (and `ProtectHome` would break browsing the user's home in the Files panel).

If you accept the tradeoff, install with the env flag set:

```sh
curl -fsS https://<gw>/install/<token>.sh | WEBTERM_AGENT_HARDENED=1 sh
```

This adds **only** `NoNewPrivileges=true` to the `[Service]` section. The cost: **`sudo` stops
working inside sessions**, so the **OS-upgrade button** and the **docker-sudo fallback** no longer
work — the operator opts in knowingly. Everything else (`KillMode=process`, `WatchdogSec=45`,
session survival) is unchanged. The default install stays exactly as before.

## Agents and client certificates (3.7.0+)

| Symptom | What to do |
|---|---|
| A host stays on *token only* | Its agent is older than 60 (an update with open sessions waits for them to end), or it cannot reach `agents.<domain>`: check DNS and outbound 443 from the host, and the host's events |
| A host on *mTLS, required* cannot connect | Its events say why (`handshake_mtls_missing`: it came without a certificate; `handshake_mtls_revoked`: an old one). Check the agents name and the host's clock. If it cannot be fixed now, set `WEBTERM_AGENT_MTLS=off` in `.env` and recreate the app container: every agent connects with its token |
| System health: *Agent client certificates* is critical | mTLS is broken (the CA cannot be loaded, or the Traefik file cannot be written), and the requirement stays on purpose. Read `docker logs webterm-app-1 2>&1 \| grep edgemtls`; the way out is the same `WEBTERM_AGENT_MTLS=off` |
| A lost or compromised machine | Reinstall its agent elsewhere (host ⋯ → Reinstall agent). When the new install uses the link, the host gets a new token, the old certificate is revoked and the old agent is disconnected |

## Deploy rules (so you never reach steps 1–4)

1. Deploy with `cd /opt/webterm && sudo ./upgrade.sh vX.Y.Z` — it pins the **digest** the tag
   resolves to, verifies the signature when configured, syncs the host-side kit from that
   same digest and records the rollback point automatically. `deploy.sh` alone takes a tag or
   a digest, but syncs nothing on the host. Coming from a version **before 3.6.9**, run
   `./upgrade.sh` **twice**: the old script replaces itself only at the end, and only the
   second run installs the host kit + timers (`systemctl list-timers 'webterm-*'` to check;
   [docs/INSTALL.md](INSTALL.md#upgrading-pre-369)).
2. Do not deploy from inside a WebTerm session without a backup SSH connection
   open in another terminal, at least for frontend/gateway changes.
3. Wait for CI to go green before deploying — since v1.0.14 "green" also
   includes the UI boot smoke test.

## Known ceilings (measured, not assumed — v1.0.29)

Load test (`scripts/load-test.mjs`, real agent): **30 concurrent sessions + 15
concurrent output storms on one host** → healthy gateway: `/api/sessions`
latency p95 ≈ 57ms (baseline 16ms), memory +30 MiB, zero resyncs, sessions
usable afterward. The single SQLite connection is **not** a bottleneck in the
single-admin model (one client polls, not N).

- **Hard limits**: 32 sessions/host (`MAX_SESSIONS`, agent), 2 MiB ring/session,
  1 MiB buffer/browser (forced resync above it), 64 MiB per transcript FILE — and a
  session writes two (`.out` and `.cast`), either of which triggers the cap, so budget
  ~128 MiB per session in the worst case
  (head-truncated cap). When the session ceiling is reached, the API returns
  **409**, not 502 — a normal condition, not a gateway fault.
- **The transcript cap runs off the event loop** (since 3.5.17). The 16 MiB tail is copied on a
  worker thread into `.<sid>.{out,cast}.<token>.cap-tmp` next to the transcript, then swapped in
  with `os.replace`; the loop only does the last few hundred KiB and the rename (<1 ms measured).
  While a copy runs, the file can sit a little above 64 MiB. A `*.cap-tmp` file seen while the
  gateway is running is a copy in progress; one left by a crash is deleted at the next start
  (the original transcript is never removed before the swap). They are skipped by backups.
- **Runaway output costs the HOST, not the gateway** (measured on a real agent, 2026-08-08).
  A single `yes` in one session drives `tmux: server` to ~100% CPU and the agent process to
  ~70–80%. Because one tmux server serves every session on that host, keystroke latency in
  *other* sessions there goes from p50 4ms to p50 8ms / **p95 113ms** while it lasts. The
  gateway itself stays flat (`/healthz` p95 8–13ms, memory unchanged) and the transcript cap
  holds exactly as documented. Expect "this host feels slow", not "WebTerm is down" — the fix
  is on the host: find the session and stop the command.
- **Attaching to a live session can cost up to ~2s of scrollback.** The replay reads only the
  flushed transcript, deliberately: replaying the unflushed window into a small terminal
  collides with the tmux redraw and wipes the visible history. Measured at 0.6–1.8s of output
  missing per attach, with nothing marking the discontinuity. The screen converges on the next
  output; those bytes never reach that client's scrollback.
- **What to watch in `/api/status` → "Gateway health"**: `event_loop_lag`
  (green <50ms; red >250ms = event loop blocked by synchronous I/O), `db_ping`
  (green <20ms), process memory. If the lag keeps climbing, the gateway is
  overloaded — before it stops responding.

<a id="encryption-at-rest-alarms-and-what-to-do"></a>

## Encryption at rest: alarms and what to do (3.8)

How to turn it on, and the boot refusals (`boot refused: <reason>`), are in
[INSTALL.md → Encryption at rest](INSTALL.md#encryption-at-rest). This table is the operator side
of **Settings → System health**: every message the 3.8 checks can show, and what to do about it.
The checks `crypto.erasure`, `crypto.migration` and `crypto.backup_socket` appear only while
encrypted recordings are on (`WEBTERM_TX_RECORDINGS=1`). Restart the app with
`cd /opt/webterm && sudo docker compose -f docker-compose.prod.yml restart app`; change `.env` and
start a new container only with `sudo ./deploy.sh`.

**`crypto.protection` — Encryption at rest**

| Message | Severity | What to do |
|---|---|---|
| *Encryption at rest is on (master key: file)* | ok | Nothing. Keep the copy of `secrets/master-key/master.key` off this machine up to date. |
| *Encryption at rest is off: the vault key is stored in the data volume* | info | A 3.7 volume not migrated yet (legacy). Turn it on when you are ready: INSTALL.md, *Encryption at rest*, steps 1–5. |
| *Reduced protection: the master key is stored in the data volume* | warning | `WEBTERM_KEY_IN_VOLUME=1` (`/data/master.key`): meant for test setups, since every copy of the volume includes the key. There is no in-place switch to a key file in 3.8.0 (a key file next to `/data/master.key` is refused at boot: `conflict`); for production, start from a new installation with a key file. |
| *The master key comes from WEBTERM_MASTER_KEY…* | warning | The key is in the container's environment, which `docker inspect` and docker-socket-proxy can read. Put it in a file (0400, owner 10001), set `WEBTERM_MASTER_KEY_FILE`, remove `WEBTERM_MASTER_KEY`, `sudo ./deploy.sh`. |

**`crypto.legacy_copies` — Backups with the old vault key**

| Message | Severity | What to do |
|---|---|---|
| *N backup file(s) still contain the old vault key in clear* | warning | 3.7 snapshots (`*.wtsnap`) and pre-restore copies (`*.wtsnap.keep`) in `/data/backups`. The `.wtsnap` files expire after 7 days; delete the `.keep` files from Settings → Backup once you no longer need them. Whoever holds one can read the credentials the old key protected. |
| *N off-host backup(s) at … were made before the migration…* | warning | Archives at the configured destination named before the migration (listed by name, never opened). Delete them there once newer backups exist, or let the off-host retention remove them. Treat any other copy made before the migration (downloads, `/var/backups/webterm/*.tar.gz.enc`) the same way. |
| *No stored backup contains the old vault key* | ok | Nothing. |

**`crypto.migration` — Recording migration and compression**

| Message | Severity | What to do |
|---|---|---|
| *Migrating recordings to encrypted storage: n of m done…* | info | Wait. The plaintext of each recording is deleted only after its encrypted copy is verified. Keep free disk at least the size of what is left. |
| *Every recording is encrypted (…)* | ok | Nothing. |
| *N recording file(s) could not be migrated… Sessions: …* | warning | Their plaintext is kept. Read the error in the message and in `docker logs webterm-app-1 2>&1 \| grep -i migrat`. Fix the cause (disk space, permissions), then, as Owner, open Settings → Backup → *Encryption at rest* → *Failed migrations* and **Retry** the session, or **Discard** it to delete the plaintext and erase the session (confirm = the first 8 characters of the session id). Both ask for a fresh second factor. |
| *Compressing encrypted recordings: n done, m left…* | info | Wait: older encrypted recordings are rewritten compressed in the background, a few hundred MB per minute, and replay the same bytes. |
| *N encrypted recordings could not be compressed… still readable* | warning | They stay in the older, uncompressed format and replay as before; a transient error (I/O, too many open files) is retried later. Look at the error (usually disk space or I/O). Nothing is lost. `WEBTERM_TX_COMPRESS=0` plus `sudo ./deploy.sh` stops the rewrite, and new recordings are then written uncompressed too. |
| *N encrypted recording(s) failed their integrity check…* | warning | The listed recordings did not verify whole and were **left untouched**, so the damage stays visible. Check the disk (`dmesg`, SMART). Restore the affected sessions from a backup if you need them; do not delete the files before you have looked. |
| *N encrypted recording(s) are too large to compress in the background…* | info | Nothing to do: they stay readable in the older format. |

**`crypto.erasure` — Erasure journal** (this check can turn critical)

| Message | Severity | What to do |
|---|---|---|
| *Erased recordings are journalled and attested off-host* | ok | Nothing. |
| *Erasures survive restores on this volume only: no off-host destination is configured* | info | Configure an SFTP or FTPS destination (Settings → Backup → *Cloud copy (off-host)*). Google Drive and Dropbox cannot hold the attestation. |
| *Erasure n is not attested on … (since …)* | warning | The destination did not accept or read back the journal head; it is retried with a growing delay (up to 30 minutes between attempts). Check the destination with *Upload now* (credentials, host key, free space, permissions on the folder). |
| *The erasure journal is nearly full* / *is full…* | warning | About one million erasures fit; at the cap new erasures are refused. Report it: there is no rotation command in 3.8.0. |
| *An erasure did not finish (…): erasure is refused until the gateway restarts* | critical | Restart the app. Its boot completes the interrupted erasure (the erase intent is durable). If it comes back, read `docker logs webterm-app-1 2>&1 \| grep -i erasure`. |
| *The erasure journal is damaged (…): every recording is quarantined* | critical | Do not delete or edit `/data/erasures.wtj`. Check the disk. The quarantine lifts once a destination proves the history. Meanwhile an Owner can open one recording at a time: Settings → Backup → *Encryption at rest* → *Quarantine* → **Recover**, confirm = `<first 8 characters of the sid> <the diagnosis shown>` (fresh second factor, audited, a security e-mail). |
| *Erasures after the backup of … cannot be proven: restored recordings stay quarantined* | warning | After a restore. Make sure the destination is reachable: the janitor lifts the quarantine by itself once it proves the history. If the destination is gone for good, retire it (below). Until then Settings → Backup → *Encryption at rest* → *Quarantine* lists the recordings, and an Owner can **Recover** one (confirm = the backup date), download it (an audited read), then **Release** it or **Quarantine again**. |
| *Two erasure journals disagree: the quarantine cannot be lifted* | critical | Two copies of this installation wrote erasures independently (a parallel restore, an old copy still running against the same destination). Stop the copy that should not run. Then, as Owner, Settings → Backup → *Encryption at rest* → *Erasure journal conflict* → **Adopt this branch** on the branch that holds every erasure seen (every erasure on every branch stays applied; anything else is refused). |
| *The erasure attestations on … are older than recorded (rolled back)* | critical | The destination lost newer journal objects (a restore or clean-up of the destination, a retention job deleting them). Find out what removed them. If the destination is gone for good, retire it: Settings → Backup → *Encryption at rest* → *Erasure proof destinations* → **Retire** (Owner, typed destination name, audited; its erasures are kept). |
| *… holds an erasure journal newer than this server's (n=…) that cannot be verified: every recording is quarantined* | critical | Either another server of this installation is ahead of this one (stop the one that should not run, or let this one catch up once the object verifies), or the object at the destination is damaged or not ours. Removing or repairing that object is the way out; the quarantine lifts when the destination answers an authentic journal. |

**`crypto.backup_socket` — Host live backup socket**

| Message | Severity | What to do |
|---|---|---|
| *Host live backups go through the gateway's backup control socket* | ok | Nothing. |
| *The backup control socket is not available, so host live backups… are refused: …* | warning | `scripts/backup.sh` with the app running fails until it is fixed; in-app and scheduled backups still work. The socket lives in `/data/.ctl` (a directory owned by the app user, mode 0700). Read the error, fix ownership or mode, restart the app. As a stop-gap, a backup with the app stopped does not need the socket. |

**Disk space** (`disk`, and the host backup's own refusals). Backups and restores keep at least
**max(1 GiB, 5 % of the filesystem)** free for the gateway (the recording migration and the
background compression need twice the plaintext recording, or once the encrypted one, plus 64 MiB
free, and report `disk` in their System health message otherwise): a host backup
or restore that would cross it is refused up front with the sizes (*… MiB stay free for the
gateway — nothing was written*), and a writer that would cross it while running stops and removes
its partial files. Their scratch is in `/data/backups/.work` on the data volume (never `/tmp`);
whatever an interrupted run leaves there is removed at the next boot and before each operation.
To make room: delete old archives in `WEBTERM_BACKUP_DIR` (or lower `WEBTERM_BACKUP_KEEP`), and
the `.keep` / old snapshot files in Settings → Backup. Disk usage per backup:
[INSTALL.md → Backup sizes and disk space](INSTALL.md#backup-sizes-and-disk-space).

<a id="event-publishing-mqtt-alertsmqtt"></a>
## Event publishing (MQTT): `alerts.mqtt`

System health's **Event publishing (MQTT)** check (`alerts.mqtt`, 3.9) is delivered on every channel
except MQTT itself. It says nothing while publishing is off — except for an old destination that was
not retired. Each message, and what to do (the card is Settings → Alert delivery → Event publishing
(MQTT); background: [ALERTS.md](ALERTS.md#event-publishing-mqtt)):

| Message (`health.msg.*`) | Level | What to do |
|---|---|---|
| `mqtt_held` — held after a restore or a move | critical | Decide in the card: *replaces the original* (the original has stopped for good; enter its incarnation if you have it) or *separate copy*. Normal after a restore, a host move or a [legacy → master key migration](INSTALL.md#encryption-at-rest) (choose *replaces* for an in-place migration). Nothing connects until then. |
| `mqtt_receipt_unreadable` | critical | `DATA_DIR/restore-receipt.json` (inside the data volume, `/data/restore-receipt.json` in the container) cannot be read, so no decision can bind to it. Stop the app, inspect the file, remove it as the install's owner (`docker compose run --rm --no-deps --entrypoint sh app -c 'ls -l /data/restore-receipt.json; rm /data/restore-receipt.json'`), start the app and decide in the card. |
| `mqtt_receipt_unlink` | warning | The decision is stored but the receipt could not be deleted; the next start completes it. If it persists, check the data volume's free space and permissions. |
| `mqtt_env_invalid` — the `WEBTERM_MQTT_*` configuration is invalid (`{code}`) | critical | Fix the variable named by the code ([CONFIGURATION.md](CONFIGURATION.md#event-publishing-mqtt-39)) and redeploy, or configure publishing in the card (Settings win over env as a whole). |
| `mqtt_managed_missing` — the bundled broker's client files are missing or invalid | critical | Check `secrets/mqtt-client/` in the install directory (`url`, `username`, `password`, `ca.pem`, `id`; dir 0700, files 0400, owner 10001). Missing: `sudo ./deploy.sh --with-mqtt`; damaged: restore them from your secrets backup ([deploy/mosquitto/README.md](../deploy/mosquitto/README.md)). |
| `mqtt_managed_moved` — the files name another broker than the one saved | critical | Someone changed `secrets/mqtt-client/url`. If intended, an Owner saves *Bundled broker* again in the card: the old destination is then listed as not retired (clean it up by hand). If not, put the file back. |
| `mqtt_supervisor_down` | critical | The connection supervisor stopped. Restart the app (`docker compose restart app`); if it recurs, collect `docker compose logs app \| grep mqtt` and report it. |
| `mqtt_collision` — another EverShell publishes as this deployment | critical | Two instances share a deployment id (a copy that was never decided, or a raw copy of the volume). Stop the other one (or decide *separate copy* there), then an Owner clicks **Reconnect** in the card. |
| `mqtt_status_refused` / `mqtt_snapshot_refused` — the broker refuses EverShell's publish | critical | The account may connect but not publish on `<prefix>/<id>/#` with retain. Fix the broker's ACL (the card prints the lines); with the bundled broker, check the prefix is `evershell` and the id matches the provisioned one. |
| `mqtt_snapshot_limit` — the broker's maximum packet size cannot hold an empty snapshot | critical | Raise the broker's `max_packet_size` (the bundled broker uses 512 KiB). Nothing is published until then. |
| `mqtt_lineage_failed` — this process's incarnation cannot be stored | critical | The database is not writable (disk full, read-only volume). Fix the volume and restart; EverShell never publishes without a durable incarnation. |
| `mqtt_refused` — the broker refuses the connection (`{code}`) | critical | `tls_verify`: the certificate does not match the name or the CA (upload the right CA bundle; for the bundled broker, the `prov --renew-cert` wrapper in [deploy/mosquitto/README.md](../deploy/mosquitto/README.md), i.e. `app.admin mqtt-provision --out … --renew-cert`). `connack_refused`: wrong account or password, or a client id the account may not use (Dynamic Security binds it). `credentials_missing`: the stored password cannot be decrypted, or a `_FILE` is unreadable — enter it again. `address_refused`: the broker resolves to a refused address (loopback, link-local, metadata). `broker_retain` / `broker_qos` / `broker_limit`: the broker lacks retain, QoS 1 or limits EverShell needs (MQTT 5 required). `config_invalid`: re-save the card. Retries every 5 minutes. |
| `mqtt_disconnected` — disconnected for `{minutes}` min (`{code}`) | critical | The broker is unreachable (`timeout`, `dns`, `connect`, `connection_lost`, `connack_timeout`). Check the broker is up (`docker compose ps mosquitto` for the bundled one) and reachable from the app; consumers see stale data meanwhile, never a recovery. |
| `mqtt_connect_stuck` | warning | A connection attempt has been stuck over a minute (usually DNS). Check the app's resolver (`WEBTERM_DNS1/2`); no new attempt starts until it returns. |
| `mqtt_not_retired` — `{count}` old destination(s) were not retired | warning | For each one, the card shows the command that clears its retained status (`mosquitto_pub … -r -n -t <prefix>/<id>/status`; the old snapshot expires by itself within 3 minutes). Run it against that broker, then **Dismiss** in the card. Shown even with publishing off. |
| `mqtt_handoff_blocked` — a retirement belongs to another deployment id | warning | A retirement restored with a database never runs here. An Owner discards it in the card after cleaning the old destination by hand, if it is still yours. |
| `mqtt_incomplete` — the snapshot has been incomplete for 10 minutes (`{families}`) | warning | A producer is not reporting (agents offline at start, a stalled backup or certificate scan, over 1 000 conditions). Consumers close nothing for those families meanwhile. Check System health for the family named. |
| `mqtt_cert_expiring` — the broker certificate expires in `{days}` day(s) | warning | Bundled broker: the `prov --renew-cert` wrapper (`app.admin mqtt-provision --out … --renew-cert`) and restart `mosquitto` ([deploy/mosquitto/README.md](../deploy/mosquitto/README.md)). External: renew it on the broker. |
| `mqtt_env_password` — the broker password is set as `WEBTERM_MQTT_PASSWORD` | warning | A value in `.env` lands in the container's `Config.Env`, which Traefik can read through the Docker socket proxy. Put the password in a file (`WEBTERM_MQTT_PASSWORD_FILE`, a path inside the container such as one under `/run/webterm-mqtt`), empty `WEBTERM_MQTT_PASSWORD` and redeploy — or store the credential in the card. Shown even with publishing off. |
| `mqtt_unclean_stop` | warning | The previous stop was not clean (a crash or `docker kill`): events queued at that moment were lost uncounted. Nothing to fix; it clears at the next clean stop. |
| `mqtt_kinds_unreadable` | warning | The stored event-kind switches cannot be read, so no event kind is published. Open the card and **Save what is published**. |
| `mqtt_events_lost` — `{count}` event(s) not delivered in 24 h (`{reasons}`) | warning | `queue_full` / `rate_limited`: a burst, or the broker was down for long; `expired`: the broker was unreachable for over a day; `route_changed`: the destination moved; `held`: publishing was held or in collision; `rejected` / `too_large`: the broker refused them (ACL, packet size); `field_rejected` / `scrub_hit`: a value failed its type check and was blanked or dropped; `shutdown`: left queued at a clean stop. Consumers also receive an `events_lost` event. |
| `mqtt_ok` | ok | Connected. |

## Disaster recovery (tested, not assumed)

Full drill verified (v1.0.29): live backup → total deletion of DB + vault key
→ restore → `integrity_check: ok`, account + hosts + **encrypted SSH
credentials** recovered and decryptable.

1. **Backup** (crash-consistent, while the application is running):
   `sudo WEBTERM_BACKUP_PASSPHRASE=... WEBTERM_BACKUP_DIR=/var/backups/webterm ./scripts/backup.sh`
   (or the systemd timer installed by `install.sh`, daily at 03:30 plus up to 15 min of
   jitter — `RandomizedDelaySec`, so a fleet does not hit the same storage at once).
   `WEBTERM_BACKUP_PASSPHRASE` is **mandatory for unattended runs**: without it the
   script deletes the archive it just wrote and exits non-zero, because that archive
   contains the vault key in cleartext and `/var/backups` ends up in rsyncs and
   snapshots. Interactively it only warns. `install.sh` generates the passphrase and
   stores it in `/etc/default/webterm-backup` (mode 0600) — **keep a copy off the
   server; without it the archives are unrecoverable.** The directory is `chmod 700`,
   the archives `chmod 600`.

   **Check that the timer actually runs** — a failed oneshot is silent otherwise:
   ```bash
   systemctl list-timers webterm-backup.timer
   systemctl status webterm-backup.service      # Result: exit-code = no backups
   ls -l /var/backups/webterm                   # should grow daily, files end in .enc (.wtbk when protected)
   ```

   On a protected volume (3.8) the archive is a streamed `.wtbk` of any size, and each one is a
   full copy (recordings included): budget `WEBTERM_BACKUP_KEEP` (default 14) times its size in
   `WEBTERM_BACKUP_DIR`, plus the work copy on the data volume while it runs
   ([INSTALL.md → Backup sizes and disk space](INSTALL.md#backup-sizes-and-disk-space)). With
   encrypted recordings on and the app running, the backup goes through the gateway's control
   socket; if System health shows it unavailable, the run is refused rather than reading the live
   volume. Incremental host backups (only new recordings copied each night) are planned for 3.8.1.
2. **Restore**: `sudo [WEBTERM_BACKUP_PASSPHRASE=...] ./scripts/restore.sh <archive.wtbk|.tar.gz|.enc>` —
   makes one private copy of the archive and checks it with the **app's own restore code**
   (and, for a protected volume, the master key this installation is configured with) before
   anything stops; then it stops the app, refuses if any other container uses the volume or if
   Docker cannot tell, and **stages** the archive with the gateway's staging code under the data
   directory's lock (a lock held by anything else is refused before any change). Starting the app
   applies it, with the gateway's resumable journal and a safety copy of the previous state. The
   app is restarted after a refusal or a committed stage, never after a stage whose outcome is
   uncertain (exit 4: an I/O error after the volume began to change, such as a failed flush after
   the flag was renamed). Then the app stays **stopped** and the script prints what to do: fix the
   disk problem, `docker start <app>` (its boot applies a complete staged set and ignores an
   incomplete one; `docker logs` names it), and restore again if the data is not the archive's.
   A 3.7 archive whose `secret` does not decrypt its own database is refused before the app stops. `.enc`/`.wtbk` archives require the passphrase; a 3.7
   archive on a protected volume needs `--legacy-import`. `--verify <archive>` runs only the checks.
3. **The golden rule**: on a pre-3.8 volume the vault key (`data/secret`) is in the archive.
   Without it, agent tokens and encrypted SSH credentials are UNRECOVERABLE — boot
   explicitly refuses to start with a regenerated key over encrypted data. On a protected
   volume the archive holds `keys.wtk` and **not** the master key: keep
   `secrets/master-key/master.key` apart (docs/INSTALL.md, *Encryption at rest*); without it
   the archive cannot be opened. Periodically verify that you have a copy of the backup off
   the server.

### What the archive does NOT contain

The backup covers the **data volume**. Everything that lives on the *host* is outside
it — which is fine while the host exists, and a disaster the moment you rebuild it.

| In the archive | Not in the archive |
|---|---|
| `webterm.db` — accounts, hosts, sessions, forwards, snippets, audit log | **The archive's own passphrase** (`/etc/default/webterm-backup`) |
| `secret` — the vault key that decrypts every stored credential (pre-3.8 volume); `keys.wtk` on a protected volume (useless without the master key) | `/opt/webterm/.env` — domain, ACME email, `CF_DNS_API_TOKEN`, `WEBTERM_SETUP_TOKEN`, `FORWARD_DOMAIN`, image pin |
| `agent-signing.key` / `.pub` — the fleet key | The TLS certificates (a separate `*_traefik-acme` volume) |
| The agents' CA (3.7.0+, inside `webterm.db`, encrypted with the vault key): agents keep their certificates after a restore | The gateway rewrites the `edge-lists` inputs at start. The isolated renderer publishes the agent routes in `edge-rendered`. |
| `transcripts/` — session recordings | The operator scripts in `/opt/webterm` (they come back with the image, via `upgrade.sh`) |
| | **The master key** of a protected volume (`secrets/master-key/master.key`, or `/data/master.key` with `WEBTERM_KEY_IN_VOLUME=1`): never archived on purpose |

The first row is the one that ends badly. **The passphrase lives on the machine you are
about to wipe.** Lose it and the encrypted archives are mathematically unrecoverable — no
support path, no fallback. The certificates are the mildest: ACME re-issues them, but Let's
Encrypt allows only **5 identical certificates per week**, so repeated rebuild attempts on
the same domain can lock you out of HTTPS for days.

**Copy off the server, before touching anything:**

```bash
mkdir -p ~/webterm-recovery
sudo cp /etc/default/webterm-backup   ~/webterm-recovery/    # THE PASSPHRASE — first
sudo cp -p /opt/webterm/secrets/master-key/master.key ~/webterm-recovery/ 2>/dev/null || true  # 3.8 master key, if protected
sudo cp /opt/webterm/.env             ~/webterm-recovery/
sudo cp /var/backups/webterm/*.enc /var/backups/webterm/*.wtbk ~/webterm-recovery/ 2>/dev/null  # root-only, 600; .wtbk = protected volume
sudo chown -R "$(id -un)" ~/webterm-recovery
```

Then move that directory somewhere that is not this server.

### Rebuilding the machine from scratch

Verified path (it is also how a 1.0.x install moves to 2.0.0 — the database schema is
identical between them, so there is no migration step):

1. **Save the three items above.** Confirm you can read the passphrase file.
2. Rebuild the VM and reinstall with **the same domain**. Agents store the gateway URL;
   a new domain means every host has to be re-enrolled by hand.
3. Let the new install boot **once**. It generates its own signing key, which is correct
   and harmless — it has no hosts yet, and the restore replaces it.
   For a **protected** installation (3.8, `.wtbk` archives) put the original master key file in
   `secrets/master-key/master.key` (0400, owned by 10001) **before** this first boot: the new
   installation is then protected with the same key, which is what the archive needs.
4. `sudo WEBTERM_BACKUP_PASSPHRASE=... WEBTERM_VOLUME=<name> ./scripts/restore.sh <archive>`
   (add `--legacy-import` for a pre-3.8 `.tar.gz.enc` onto a new, protected installation)
   — the volume name comes from the install **directory**, so it is `webterm_webterm-data` only
   for `/opt/webterm`; check with `docker volume ls`. Getting it wrong used to restore into a
   volume nothing uses while the app kept its own, and still report success; the script refuses
   now, but you still have to give it the right name. This
   replaces the whole data volume: database, vault key, fleet key, transcripts.
5. Restore `/opt/webterm/.env` (or re-enter the values), then `./deploy.sh` to pick it up.

What comes back by itself, and why:

- **The agents reconnect without re-enrolment.** The anti-clone pin is stored per host in
  the database (`hosts.instance_id`), not derived from the gateway machine — so the same
  agent on the same host still matches after the rebuild.
- **The fleet keeps accepting updates**, because `agent-signing.key` travelled in the
  archive. Without it the new gateway could only relay maintainer-signed agents, and
  auto-generation deliberately refuses once hosts exist (they hold a different public key
  and would rightly reject updates signed with a new one).
- **Certificates re-issue** on first boot, given the domain resolves here and port 80 is
  reachable (HTTP-01) or the Cloudflare token is present (DNS-01).

After a restore, sign in again and issue fresh automation, SCIM and enrollment tokens. Configure the new SCIM token in the identity provider. Create new live or replay links for recordings that still need to be shared. Already enrolled agents keep their identities.

Verify the restore before you trust it: log in, open **Settings → Hosts** and confirm an
SSH credential still decrypts (a host that connects proves the vault key survived), and
check that an agent host comes back **online** (that proves the token decrypted too).

**The circular dependency.** If the only way you administer the gateway host is through
WebTerm itself, a rebuild leaves you with no way in. Keep SSH access to that machine,
independently, and test it before you need it.

### Backup/restore from the application (v1.0.61+, no shell on the server)

For the "I have no server access, but I have the app" case: **Settings → Backup**.

- **Download**: choose a passphrase (min. 8 characters) → you get an encrypted
  `.wtbk` (scrypt → AES-256-GCM) containing the DB + the vault key. **Keep the
  passphrase** — without it the file is useless. You can enable automatic
  daily/weekly backups (retained 7 days on the server, with a UI notification
  when ready).
- **Recovering a lost VPS**: on the new instance, complete setup, then Settings →
  Backup → *Restore from a backup* → upload the `.wtbk` + passphrase. After
  validation (passphrase + `integrity_check`), the application restarts and
  replaces the DB + key at boot (`apply_pending_restore`, before `db.connect`).
  A **pre-restore** snapshot of the current state is saved automatically to
  `data/backups/` as a safety net.
- CLI equivalent: same result as `scripts/restore.sh`, but triggered from the UI.
- **Removing recovery needs your account password (3.9.1).** Deleting a stored backup, turning the
  automatic backup off or less frequent (or dropping transcripts from it), and removing the off-host
  destination ask for the same account re-authentication as a download or a restore (an SSO
  account confirms with a passkey or a fresh SSO sign-in). Each one sends a security alert
  (`admin_change`: email, webhook, MQTT) and is in the audit log. Over the API, send
  `current_password` (or `stepup_grant`) in the JSON body: `DELETE /api/backup/stored/{name}`,
  `POST /api/backup/schedule`, `POST /api/backup/cloud/disconnect`. Turning the schedule on or
  making it more frequent needs nothing extra.
- **Event publishing (MQTT, 3.9):** every applied restore leaves `data/restore-receipt.json`, and a
  migration of a legacy volume to a master key changes the installation id; either holds event
  publishing (no connection to the broker at all) until an Owner decides in Settings whether this
  instance replaces the original or is a separate copy. An unreadable receipt cannot be decided:
  inspect it and remove it by hand as the install's owner; publishing stays held until then.
- **On a protected volume (3.8)** the download is an encrypted `WTS1` container inside the
  passphrase layer, holding `keys.wtk` and never the master key: restoring it on a new instance
  needs that instance to run with **the same master key** (put the key file in place before its
  first boot), otherwise it is refused with the key id it needs. A download or off-host upload is
  built in memory and limited to 512 MiB (the restore upload limit): a larger one is refused while
  it is produced; leave the transcripts out, or use `scripts/backup.sh`, which streams any size.
  The scheduled copies on the server are `.wts` files that only this installation's keys open.

**Off-host destinations from the UI.** Settings → Backup can push a copy of the same
encrypted `.wtbk` off the box, configured entirely from the interface — no env vars, no
shell:

- **Google Drive / Dropbox** via OAuth (paste your app's client id/secret; the archive
  passphrase is stored encrypted so scheduled uploads can run unattended).
- **Your own SFTP or FTPS server.** For SFTP the server's **host key is pinned on first
  use (TOFU)**: *Probe* shows the `SHA256:` fingerprint and **Save stays disabled until you
  confirm it**; if the host key later changes, the upload is **refused** (anti-MITM). With a
  **password**, *Probe* only reads the host key and sends nothing (since 3.6.34); *Trust this key
  and test the password* then tries the password against that exact key only. Only a key the
  gateway itself saw at *Probe* can be saved. Pointing the destination at another server, port or
  protocol asks for its password or SSH key again: a stored secret only goes to the server it was
  saved for. For
  FTPS the server certificate is verified against the system CAs, or against a CA/cert PEM
  you paste for self-signed servers. Either way the archive leaves **already encrypted** —
  the destination only ever sees ciphertext.
- Credentials (OAuth secret, SSH key, SFTP/FTPS password, archive passphrase) are stored
  **encrypted in the vault and never returned to the UI** — the form clears them after
  save. Configuring a destination **re-authenticates** (it opens a standing channel that
  exfiltrates data) and is written to the audit log; removing it wipes the stored secrets.
  A failing scheduled off-host backup raises a security alert (email + webhook).
