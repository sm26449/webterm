# Development, tests and release gates

How to build and run WebTerm from source, the test suites and the CI chain. Contribution
rules (signing the agent, style, the CI gates you must keep green) are in
[CONTRIBUTING.md](../CONTRIBUTING.md).

## Development

```sh
python3 -m venv .venv && .venv/bin/pip install \
  -r gateway/requirements.txt -r gateway/requirements-dev.txt
cd frontend && npm ci && npm run build && cd ..   # needs Node (the image builds with 26); without it, see below

# backend with reload + frontend vite dev (proxy to :8000)
PYTHONPATH=gateway .venv/bin/uvicorn app.main:app --reload &
cd frontend && npm run dev
```

Since 3.8 a **new** data directory does not start without a master key (encryption at rest,
`docs/INSTALL.md` → *Encryption at rest*). For a throwaway dev `data/`, export
`WEBTERM_KEY_IN_VOLUME=1` (the key is kept in the volume; System health says "reduced"). An existing
`data/` from 3.7 keeps booting as before (legacy) without it. Tests that start a real gateway set
the variable themselves, and so do the gate containers (`scripts/ci-local.sh`, CI).

No Node on the machine? The Playwright image used by the gates has it:

```sh
docker run --rm -v "$PWD/frontend":/work -w /work mcr.microsoft.com/playwright:v1.63.0-noble \
  bash -c 'npx tsc --noEmit && npm run lint && npx vitest run'
```

### Tests

One runner, used by both CI and you — `scripts/run-tests.sh`. The list of suites lives
there, in one place: when it was duplicated, `make test` silently ran 2 files while CI ran
22.

```sh
make test         # hermetic suite — EXACTLY what CI gates the image on
make test-local   # + the suites that need real tmux/agent on this machine
```

The `local` group starts a real agent. It is **sandboxed from any production agent** on the
same box (`tests/tmux_sandbox.py`): `$HOME` does not isolate tmux — the socket lives in
`$TMUX_TMPDIR/tmux-<uid>/`, keyed by UID — so tests get their own `TMUX_TMPDIR` and refuse
to run if the computed socket is the production one while an agent is alive. Without that,
a test run adopts and then kills the live sessions (it did, on 2026-08-05).

Suites needing a running stack (`instance_fence`, `storm`) or system users (`ssh`,
`provision`, which create/delete accounts via sudo) are listed by the runner but not run
automatically.

**E2E in a browser** (Playwright, real agent). CI runs `scripts/e2e-session.mjs`; to run it
locally without Node installed:

```sh
docker run -d --name smoke -p 8000:8000 -e WEBTERM_SETUP_TOKEN=ci-e2e-token \
  -e WEBTERM_PUBLIC_URL=http://127.0.0.1:8000 -e WEBTERM_AGENT_INSECURE=1 webterm-smoke:ci
# tmux inside the container: WITHOUT it the agent falls back to the `pty` backend and the
# E2E tests a different backend than production — that gap hid a whole class of bugs
docker exec -u root smoke sh -c 'apt-get update -qq && apt-get install -y -qq tmux'
docker exec smoke sh -c 'printf "%s" "{\"url\":\"ws://127.0.0.1:8000/agent/ws\",\"token\":\"$TOK\",\"insecure\":true}" > /root/.webterm/agent.json'
# the Playwright image ships the BROWSERS, not the npm package — install it first,
# or the script dies with ERR_MODULE_NOT_FOUND: Cannot find package 'playwright'
docker run --rm --network host -v "$PWD/scripts:/w" -w /w \
  -e AGENT_TOKEN_FILE=/w/token -e E2E_SETUP_TOKEN=ci-e2e-token \
  mcr.microsoft.com/playwright:v1.63.0-noble \
  sh -c 'npm i --no-save playwright@1.63.0 >/dev/null 2>&1 && node e2e-session.mjs http://127.0.0.1:8000 smoke'
```

`AGENT_TOKEN_FILE` makes the script write the enrol token to disk instead of shelling out to
`docker` (it has no Docker CLI inside the Playwright image); start the agent yourself with
that token, as above.

## Layout

The big picture first; every gateway module starts with a docstring that says what it owns.

```
agent/
  ptyd.py                  single-file agent (stdlib, Python 3.6+), Ed25519-signed.
                           class Agent → handle_ctrl (every op the gateway can ask for)
  shell-integration.sh     OSC 133 markers (bash/zsh), installed with the agent (opt out
                           with WEBTERM_NO_SHELL_INTEGRATION=1); appends one line to ~/.bashrc
gateway/app/
  main.py                  FastAPI app, security headers, static files, periodic reapers
  api.py                   the REST routes not yet in their own module + the agent / browser /
                           shared websockets + the installer. 6.5k lines in sections
                           `# ── [tag] Title ──`: list them with `grep -n '^# ── ' gateway/app/api.py`;
                           one feature across files: `grep -n '^# ── \[ssh\]' gateway/app/{api,*_api,core}.py`.
                           Only main.py imports it (tests/import_layers_test.py)
  hosts_api.py             host routes: list / create / update / delete / uninstall, per-host flags,
                           host-key alarm + accept, the Add-host connection test. Own router,
                           mounted in main.py; same `[tag]` sections
  forward_api.py           port forwards: the HTTP and WebSocket proxy through the tunnel, the
                           subdomain routing + auth handshake, the probe, forward-domain settings,
                           forward CRUD; own router, plus the two hooks main.py's middleware calls
  backup_api.py            backup / restore routes, the backup schedule (`scheduled_backup_tick`,
                           run by main.py) and off-host cloud / SFTP / FTPS backup; own router
  docker_api.py            Docker panel: containers / volumes / networks, stats, start / stop / restart
  services_api.py          Services panel: systemd units, listening ports, diagnostics probes
  deploy_keys_api.py       deploy keys (Toolbox → SSH keys): generate / deploy / revoke / rotate…,
                           the deploy-key policy
  files_api.py             files on a host: browse, download, archive, resumable upload, mkdir /
                           rename / delete, preview, upload-and-move-as-root, host→host copy
  fserrors.py              agent file errors → stable codes (Files routes + the git panel)
  share_api.py             live share links, share inventory + security summary, guest link info,
                           transcripts and public replay links (the guest websocket stays in api.py)
  sessctl.py               who may control a session; private root terminals (never shared)
  watermark.py             watermark defaults + `load_watermark`
  cmdguard.py              server-side command guardrail (admin block / confirm rules, time-budgeted
                           matching); every route that sends a command to a host calls it first
  hostcmd.py               host_run (the agent `run` op), Docker / systemd name checks, the Docker
                           Logs / Shell session commands
  hostmodel.py             what api.py and hosts_api.py share about hosts: HostIn, tags, stored
                           credentials, the credential policy, SSH / telnet dial, install
                           one-liners, validate + insert, host-key pins from the Add-host test
  core.py                  runtime: SessionHub, AgentConnection, liveness reconciliation, the
                           per-connection sources (SSH, SSH-jump, telnet, serial), forwards,
                           file transfer; same `[tag]` sections
  conntypes.py             connection types (agent · ssh · ssh-jump · telnet · telnet-jump) and their
                           groupings, in Python and SQL: the only place that lists them
                           (tests/conntypes_test.py; frontend mirror in lib/conntypes.ts)
  shares.py · fwddomain.py revoke live shares / replay links · the forward domain
  db.py · config.py        SQLite (aiosqlite, no ORM) + migrations · env configuration, version
  errors.py · audit.py     API errors with stable codes · audit log of every changing request
  -- identity and access --
  security.py              passwords, web sessions, host tokens, secret vault, brute-force
  authz.py                 roles and scoped bindings: the one place that decides who may do what
  accounts.py              disabled accounts
  totp.py · webauthn_api.py   second factor · passkeys
  oidc.py · oidc_api.py · ssomap.py   SSO (OIDC + PKCE) · its endpoints · group → role mapping
  scim.py                  SCIM 2.0 provisioning
  -- terminal and hosts --
  telnet.py                IAC shim + OSC filter for the telnet bastion (untrusted device)
  osc133.py                shell-integration state seen by the hub (command guardrail)
  replay.py                public read-only replay links
  fscopy.py · rootmove.py  host → host copy · uploads into folders the agent user cannot write
  gitpanel.py              the Git panel's fixed, read-only operations
  pyruntime.py             portable Python for agent hosts
  signing.py               per-deployment agent signing key
  -- operations --
  backup.py · backup_dest.py · cloudbackup.py   backup/restore · SFTP/FTPS · Drive/Dropbox
  email_alerts.py · alert_history.py · push.py  e-mail alerts · in-app history · Web Push
  syshealth.py · healthcmd.py · hoststatus.py · health.py   System health and its fixed commands
  certmon.py               TLS certificate monitoring + renew
  updatecheck.py           "is there a newer version?"
  admin.py                 recovery from the server: python3 -m app.admin …
  -- encryption at rest (3.8, docs/design/ENCRYPTION-AT-REST.md; rule INV-14) --
  keyring.py · keys.py · bootkeys.py   key primitives · key sources, boot contract, lock, keys.wtk ·
                           wired into the real boot (protection state for System health)
  legacyvault.py           the 3.7 vault inventory and the proof of the old key (migration, legacy import)
  snapshot.py · wtbk.py    WTS1 snapshot container (pure codec) · WTBK2 streamed passphrase layer
  hostops.py               backup.sh / restore.sh run this in the app image: backup, verify, stage
  ctlsock.py               local control socket for host backups of a running gateway
  txformat.py · txdesc.py  WTX1 recording codec (v2: compressed records) · recording descriptors
  txstore.py · txhub.py    encrypted recordings: writer, readers, recompaction · wiring into the hub
                           and the transcript / replay / search routes (inert unless WEBTERM_TX_RECORDINGS=1)
  migration.py             background migration of 3.7 plaintext recordings to WTX1
  erasure.py               WTJ1 erasure journal, off-host attestation, quarantine, Owner recovery
frontend/src/
  App.tsx                  shell: tabs, split views, hash routing, toasts, global shortcuts
  components/              one file per surface. SessionView = a terminal pane (the largest);
                           settings/*Tab.tsx = Settings; ui/ = design-system primitives
  lib/                     pure logic, one module per concern, each with <name>.test.ts beside
                           it (vitest): commands (OSC 133), echo + broadcastGuard (guardrail),
                           uploads/downloads/transfers, shortcuts, termtheme, splitLayout,
                           touchsel/seltext (selection), i18n…
  lang/en.ts · lang/ro.ts  the two string catalogs (kept symmetric by tests/i18n_catalog_test.py)
scripts/
  run-tests.sh             THE list of Python suites (ci · local · all) — CI and `make test` use it
  ci-local.sh              the CI job, locally: unit sig lint build smoke e2e a11y fs fwd mobile
                           hscroll sso backup features jump mqtt (or `all`)
  e2e-session.mjs          E2E with a REAL agent (runs in CI)
  e2e-jump.mjs · e2e-features.mjs · e2e-backup.mjs · e2e-restore.mjs   UI flows gated in CI
  e2e-links*.mjs · e2e-clipboard-*.mjs · e2e-tab-reorder.mjs · e2e-host-edit-input.mjs
                           focused browser checks, run by hand
  fs-test.sh · fwd-test.sh file operations · port forwarding (CI)
  mobile-audit.mjs         responsive audit on emulated devices (CI)
  hscroll-audit.mjs        no sideways scrolling: desktop + phone, many tabs, every safe button (CI)
  smoke-boot.mjs           boot smoke test (UI starts with no JS errors)
  sso-login.mjs            SSO login UI contract when OIDC is on (CI)
  sign-agent.py · gen-signing-key.py · check-rollover.py   agent signing (the key stays offline)
  check-reqs-lock.py       requirements.txt ↔ requirements.lock drift (CI)
  relock-reqs.py           bump gateway pins and regenerate the hashed lock (what a Dependabot
                           pip PR cannot do); lists new transitive packages
  changelog-section.py     a release's CHANGELOG section → GitHub Release notes (CI)
  route-matrix.py          every route with its declared permission
  load-test.mjs            load test, by hand
  backup.sh · restore.sh · host-health.sh · cert-check.sh · cert-renew.sh ·
  docker-cleanup.sh · authentik-upgrade.sh   host-side helpers shipped to production
  social-preview/          renders docs/social-preview.png (GitHub social card)
tests/                     <feature>_test.py: plain Python scripts (no pytest), run through
                           scripts/run-tests.sh — a test file that is not listed there fails
                           the runner. ui_review.mjs = the axe-core accessibility gate
docs/                      user and operator docs, indexed in docs/README.md
  design/                  architecture notes: INVARIANTS · ARCHITECTURE · SESSION-LIFECYCLE ·
                           ROLES-AND-SSH · SPLIT-VIEWS · SIGNED-UPDATES · TELNET-BASTION ·
                           AGENT-MTLS · ENCRYPTION-AT-REST · GIT-PANEL-SUPERVISION ·
                           DESIGN-SYSTEM · FUTURE-DIRECTIONS
deploy.sh · upgrade.sh · rollback.sh   production: first install · upgrade (backup, host files,
                           image pin, health gate) · the panic button
```

## Testing & release gates

A broken build must not be able to reach production — least of all on a tool you
administer your servers with. The CI chain, in order:

0. **Unit tests and hygiene** (`unit-tests`, which everything else depends on) —
   the Python + shell suite, `ruff`, a gitleaks scan, a check that the version badge
   matches the code, a `requirements.lock` drift check, and **`pip-audit --strict`**,
   which is blocking.
1. **Agent signature verification** — if `agent/ptyd.py` changed without
   re-signing, the build fails (agents would refuse the update anyway).
2. **Boot smoke test** (`scripts/smoke-boot.mjs`) — the image starts in an
   ephemeral container, a headless Chromium checks that the UI reaches a working
   screen, with no JS errors. Catches exactly the class of bug that produced the
   white screen in v1.0.11.
3. **E2E with a REAL agent** (`scripts/e2e-session.mjs`; the check count is kept in the README, where CI verifies it) — starts an
   agent in a container **with tmux installed, i.e. the backend production uses**,
   opens sessions through the UI, types commands, verifies the output, tab
   switching, pause/re-sync, shortcuts, parametrized snippets, alert thresholds,
   transcript replay, the OSC 133 flow + **block actions**, the file panel,
   **port forwarding**, **Run on hosts**, **command history**, and a **reconnect with
   history replay** (no duplicate entries, no prompts captured as commands, new
   commands still recorded). Running this on the `pty` fallback would test a
   different backend than production — that gap hid a whole class of bugs.
4. **FS API** (`scripts/fs-test.sh`, 53) — end-to-end file operations with a real agent.
5. **Port forwarding** (`scripts/fwd-test.sh`) — auth handshake, HTTP +
   WebSocket proxy + **https targets**, **configurable domain**, **SSH hosts**
   (real sshd), and security tests (slug-bound token, anti-SSRF, the 2FA gate,
   anti-CSWSH).
6. **Mobile audit** (`scripts/mobile-audit.mjs`) — 11 emulated device profiles (iPhone/iPad/
   Android, WebKit + Chromium, plus a 320 px reflow case); any layout regression blocks the image.
   **Horizontal-scroll audit** (`scripts/hscroll-audit.mjs`) — runs right after it on the same
   container. Two desktop widths and a phone, a dozen open tabs. It opens every button that does
   not destroy or change anything, plus the buttons inside each dialog or menu that opens, and
   after each one it swipes sideways and tabs through the page. It fails if the page gets wider
   than the screen, if a positioned element escapes every `overflow` (the 3.12.2 bug: one hidden
   screen-reader label per tab), or if a clipping container moves sideways. Exit 2 means the tool
   could not audit (no online host, or under 80% of the buttons reached), not a pass.
7. **Accessibility** (axe-core, `A11Y_MAX_SERIOUS=0`) — a single serious violation
   fails the build.
8. **SSO login UI** (`scripts/sso-login.mjs`) — the frontend contract when OIDC is on.
9. **Backup UI + restore round-trip** (`scripts/e2e-backup.mjs`, `e2e-restore.mjs`) — against
   SFTP/FTPS fixture servers.
10. **Feature UI** (`scripts/e2e-features.mjs`) — group enrollment tokens and host tags.
11. **Jump-host UI** (`scripts/e2e-jump.mjs`) — nesting, the form, the host hub.

Frontend `eslint` and `vitest` run in the `unit-tests` job with the Python suite. The **counts in
the docs** ("`e2e-session.mjs`, N checks" in README.md, "`unit-tests` job — N suites" in
CONTRIBUTING.md) are checked by `scripts/check-doc-counts.sh`, which both the `unit-tests` job and
`ci-local.sh unit` run; on a mismatch it prints the right number. Only lines that START with
`check(` count, and the suite number is the words in `CI_TESTS` + 1 (`CI_LAST`).

One CI check has no local equivalent in `ci-local.sh`: **`AGENT_VERSION` bumped when `agent/ptyd.py` changed** (`build`, compared with
the previous push).

Run the same chain locally with `scripts/ci-local.sh` (steps: `unit sig lint build smoke e2e a11y
fs fwd mobile hscroll sso backup features jump mqtt`, or `all` — about half an hour). `build` produces the image
the browser steps run against, so repeat it after a code change; `a11y` and `mobile` log in with
the account that `e2e` creates, so run them together with it (`ci-local.sh build e2e mobile`).
Only one gate with containers runs at a time per clone (a lock in the shared git dir); a second
one, or a run that finds `wtci-*` containers left by an interrupted run, exits 2 without touching
anything. Clean up leftovers with `WTCI_CLEAN_STALE=1`. Ports 8000–8006 must be free.
`IMG=webterm-verify:<name>` gives a run its own image tag (default `webterm-verify:local`), so a
`build` from one worktree does not replace the image that another checkout's later steps reuse;
the containers and ports stay shared, which is why the lock exists.
`MOBILE_DEVICES=iphone-13` limits `scripts/mobile-audit.mjs` to one device when you run it
directly; `ci-local.sh` does not pass it on.
The last line of a run is always plain text, for scripts and agents:
`CI-SUMMARY steps="…" pass=N fail=M failed="…"` (`ci-local.sh`) and
`RUN-TESTS-SUMMARY suite=… ran=N failed=K: …` (`run-tests.sh`). After a push,
`scripts/wait-ci.sh [ref]` waits for the GitHub Actions runs of that commit (public API, no `gh`)
and exits 0 green, 1 if a run failed, 2 on timeout; `MIN_RUNS=4` after a tag push.

Only if all pass does the image publish to ghcr. On deploy, `deploy.sh` (which `upgrade.sh` calls after its backup and host-file sync) keeps the
previous image and does an **automatic rollback** if the new container doesn't
become healthy; `rollback.sh` is the panic button over SSH. Full recovery:
[docs/RUNBOOK.md](RUNBOOK.md).

### GitHub Releases (release notes)

Pushing a `v*` tag also runs `.github/workflows/release-notes.yml`, **separately** from the image
workflow (it neither waits for nor gates the image). It takes the tag's `## [x.y.z]` section from
`CHANGELOG.md` with `scripts/changelog-section.py`, joins the hard-wrapped lines, makes
repository-relative links absolute at the tag, appends a footer with the image
(`ghcr.io/sm26449/webterm:vX.Y.Z`) and the upgrade command, and creates the GitHub Release — or
**edits** it if it already exists, so re-running is harmless. The title names the agent only when
the release changes it (`WebTerm 3.5.16 · agent 58`); the newest stable tag is marked *Latest*. A
tag whose version has no CHANGELOG section fails the run (a release without notes is a mistake).

```sh
python3 scripts/changelog-section.py v3.5.16 --title    # WebTerm 3.5.16 · agent 58
python3 scripts/changelog-section.py v3.5.16 --notes    # exactly the release body
```

To create the releases that older tags never got: *Actions → Release notes → Run workflow*, with
`backfill` = how many of the newest tags to look at (default 10); tags that already have a release
are left untouched. `tests/changelog_section_test.py` checks the extraction against the real
CHANGELOG and the workflow's YAML (trigger, permissions, SHA-pinned actions).

### Social preview image

`docs/social-preview.png` (1280×640, < 1 MB) is the card GitHub shows when the repository link is
shared. It is generated, not drawn: `scripts/social-preview/preview.html` lays out the logo mark
(`frontend/public/favicon.svg`), the wordmark in JetBrains Mono, the README's tagline and a crop of
`docs/screenshots/02-terminal-dark.png` on the app's dark palette, and
`scripts/social-preview/run.sh` renders it in the Playwright image and shrinks it with pngquant.
Re-run it after the README screenshots or the tagline change. **GitHub has no API for it:** upload
the PNG by hand in *Settings → General → Social preview*.
