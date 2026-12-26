# Configuration

Everything the gateway reads comes from `.env` next to the compose file
(`.env.example` for a local build, `.env.prod.example` for an image deploy). The
[main README](../README.md#configuration) lists the handful you set on day one; this page
is the full reference.

<a id="gateway-variables"></a>
## Gateway (`.env`)

| Variable | Role |
|---|---|
| `WEBTERM_PUBLIC_URL` | public URL (browser, agents, WebAuthn), e.g. `https://term.example.com` |
| `WEBTERM_DOMAIN` | the domain for TLS (Caddy on a local build, Traefik on an image deploy) |
| `LETSENCRYPT_EMAIL` | email for the Let's Encrypt certificate (Traefik deploy) |
| `CF_DNS_API_TOKEN` | Cloudflare token (Zone:DNS:Edit), **optional**. Empty → Let's Encrypt over HTTP-01, no DNS provider needed (domain resolves here + port 80 reachable). Set it behind the CF proxy or NAT, and for a wildcard covering all forward subdomains |
| `WEBTERM_AGENT_INSECURE` | `1` only for IP access (self-signed). **Local build only** — `docker-compose.prod.yml` deliberately does not pass it, so an image deploy cannot turn off TLS verification toward the agent (`tests/compose_env_test.py` records the exception). It also leaves the **agent bootstrap unauthenticated**: the install one-liner fetches with `curl -k`, and certificate pinning only begins on the first connection — so whoever can intercept that single download installs their own agent, with their own update key, at the rights you run it as. Enrol over a network you trust, or issue a real certificate first. The UI says so next to the command |
| `WEBTERM_SETUP_TOKEN` | fixed for the first account; empty = generated into `/data/setup-token` (owner-only, 0600) inside the container, and only a short prefix is logged. Read it with `make token` |
| `WEBTERM_CLIENT_BUFFER` | per-browser backlog before resync (default 1 MiB) |
| `WEBTERM_MASTER_KEY_FILE` | 3.8, encryption at rest: path of the master key file inside the container (base64 of 32 bytes; mode 0400/0600, owned by the app user, outside the data volume). `install.sh` / `setup.sh` set it to `/run/webterm-key/master.key` on a new install; empty on an upgraded install = legacy until you opt in. See [INSTALL → Encryption at rest](INSTALL.md#encryption-at-rest) |
| `WEBTERM_KEY_IN_VOLUME` | `1` keeps the master key inside the data volume (`/data/master.key`, "reduced protection"): for test setups. Never together with a key file |
| `WEBTERM_MASTER_KEY` | the master key as a value (base64). Discouraged: it is visible in the container's metadata (System health warns); the compose files do not pass it |
| `WEBTERM_TX_RECORDINGS` | `1` encrypts session recordings (3.8, off by default; needs a protected volume, refused at boot otherwise). Existing plaintext recordings are migrated in the background, and erasure becomes final across restores. Read the checks first: [INSTALL → Encrypting session recordings](INSTALL.md#encrypting-session-recordings) |
| `WEBTERM_TX_COMPRESS` | `0` writes encrypted recordings uncompressed and stops the background compression of older ones (default on: records are compressed before encryption, so recordings and backups stay near gzip size). Both forms stay readable |
| `WEBTERM_IMAGE_ERA` | read by `deploy.sh` / `rollback.sh` / `upgrade.sh`, not by the gateway: `3.8` declares a locally built image without a version label as 3.8 for **one run** (`sudo WEBTERM_IMAGE_ERA=3.8 ./deploy.sh <image>`), so the downgrade guard lets it start on a migrated volume. Never put it in `.env` |
| `WEBTERM_TRUSTED_PROXY_HOSTS` | comma-separated proxy **host names** allowed to set `X-Forwarded-For`, resolved through docker DNS to the proxy container's exact IP. The compose files default it to `traefik` (`docker-compose.prod.yml`) and `caddy` (`docker-compose.yml`). With neither this nor the CIDRs set, the header is ignored and the socket peer is used |
| `WEBTERM_TRUSTED_PROXY_CIDRS` | comma-separated CIDRs (e.g. `172.18.0.0/16`) also allowed to set `X-Forwarded-For` — an alternative or addition to the host names |
| `WEBTERM_TRUSTED_PROXY_HOPS` | how many trusted proxies sit in front of the gateway (default 1; Cloudflare → Traefik = 2). The client IP is read that many entries from the right of `X-Forwarded-For` |
| `WEBTERM_TRUST_CF_IP` | `1` to take the client IP from `CF-Connecting-IP` (behind Cloudflare). Honoured only on a request from a trusted proxy (above) |
| `WEBTERM_ARCHIVE_DAYS` | days an archived transcript is kept before it is deleted for good (default 120) |
| `WEBTERM_CLOSED_ARCHIVE_DAYS` | days after which a **closed** session's transcript moves to the archive (default 30; `0` = off) |
| `WEBTERM_TRANSCRIPT_MAX_BYTES` / `WEBTERM_TRANSCRIPT_KEEP_BYTES` | per-session transcript cap: past MAX (default 64 MiB) only the last KEEP bytes (default 16 MiB) are kept, with a gap marker |
| `WEBTERM_INTEGRATION_WEBHOOK_URL`, `WEBTERM_INTEGRATION_WEBHOOK_SECRET` | Where events are sent for an external control plane (`host.*`, `agent.update_failed`, `token.expiring`, `security.*`), and the secret that signs them (HMAC-SHA256). Both are needed; without them nothing is sent. Host events report only hosts that have an `external_id`. See [INTEGRATION-KOLOKAT.md](INTEGRATION-KOLOKAT.md#events-webhook) |
| `WEBTERM_ALERT_WEBHOOK` | Slack/Discord/Teams or any JSON endpoint for security alerts. Independent of SMTP — with chat configured you never need a mail server. Also settable in Settings → Alert delivery |
| `WEBTERM_UPDATE_CHECK` | `0` disables the "a newer version exists" check entirely (it overrides the UI switch). WebTerm never updates itself; the check only tells you |
| `WEBTERM_UPDATE_COMMAND` | the upgrade command the UI **displays** when a new version exists. It is never executed |
| `WEBTERM_UPDATE_REPO` | the GitHub `owner/repo` the version check asks (default `sm26449/webterm`) — set it on a fork |
| `WEBTERM_SIGNING_AUTOGEN` | `1` (default) \| `0` = don't generate an agent signing key on the first boot of a new install — for an offline, build-time key (see [Signed agent updates](SECURITY-FEATURES.md#signed-agent-updates)) |
| `WEBTERM_CERT_MIN_DAYS` | how many days before expiry the `webterm-cert-check` timer starts warning (default 15). **Not read from `.env`** — the timer reads `/etc/default/webterm-cert-check`, which `install.sh` writes |
| `WEBTERM_CERT_RESOLVER` | `le` (HTTP-01, needs port 80 reachable) or `ledns` (DNS-01 via Cloudflare). Written by `install.sh`/`deploy.sh` from whether you gave a Cloudflare token — see the note under `CF_DNS_API_TOKEN`. The app reads it too (3.6.7): only on `ledns` is the forward wildcard checked |
| `WEBTERM_CERT_CHECK` | `1` (default) \| `0` = turn off the gateway's TLS certificate check (Settings → Network & certificates; alerts at < 14 and < 3 days, critical when expired or when Traefik serves its default certificate) |
| `WEBTERM_CERT_CHECK_TARGET` | where the check reaches Traefik inside the compose network (default `traefik:443`); when it is unreachable the public name is used |
| `WEBTERM_CERT_CHECK_FORWARD` | `1` / `0` forces checking the forward wildcard (`cert-check.<forward domain>`) on or off; empty = only with `WEBTERM_CERT_RESOLVER=ledns` |
| `WEBTERM_INSTALL_DIR` | the install directory on the host (default `/opt/webterm`, written by `install.sh`); the app only uses it to **print** `sudo <dir>/scripts/cert-renew.sh --domain …` |
| `WEBTERM_OIDC_ISSUER` | SSO issuer URL, e.g. `https://auth.example.com/application/o/webterm/`. **Optional** — SSO is off until issuer + client id + secret are all set |
| `WEBTERM_OIDC_CLIENT_ID` / `WEBTERM_OIDC_CLIENT_SECRET` | the OIDC client credentials from your IdP (`provision.py` prints them for Authentik) |
| `WEBTERM_OIDC_PROVIDER_NAME` | the button label, e.g. `Authentik` (default `SSO`) |
| `WEBTERM_OIDC_SCOPES` | requested scopes, default `openid email profile` |
| `WEBTERM_OIDC_ALLOWED_GROUPS` | optional, comma-separated; if set, the token's `groups` claim must contain one (defence-in-depth on top of the IdP's own gate) |
| `WEBTERM_OIDC_REQUIRE_AUTH_TIME` | default `1`: an SSO **step-up** whose `id_token` has no `auth_time` claim is refused (WebTerm asks for `max_age=0`, and OIDC Core then requires the claim — without it the "re-authentication" is an unverifiable `prompt=login`). The gateway logs `SSO step-up REFUSED: the IdP did not return auth_time…`: configure the IdP to emit `auth_time` (Authentik does by default). `0` = the pre-3.5.13 lenient behaviour (accept with a warning). Ordinary logins are not affected |

See [SSO.md](SSO.md) for the full single-sign-on model (break-glass, per-instance access, 2FA step-up).

Roles (3.6) have **no environment variables**: they live in the database and are managed in
Settings → People & roles, or with `python3 -m app.admin roles|promote` from the server
([ROLES.md](ROLES.md)). SSO group → role mappings (3.6.2) live in the database too and are edited
in the UI ([ROLES.md → SSO group mapping](ROLES.md#sso-group-mapping)); a new SSO account with no
mapped group starts with no access. Since 3.6.5 three optional variables add to that
([SSO.md → Groups out of the box](SSO.md#groups-out-of-the-box-365)):

| Variable | Role |
|---|---|
| `WEBTERM_OIDC_ROLE_MAP` | group → role mappings, `group=role@scope` separated by commas or newlines (scope `all`, `folder:<name>`, `subtree:<name>`, `tag:<name>`, `host:<name>`; role `admin`/`operator`/`viewer` or a custom role's name). Applied **at startup only**; shown in the UI as "from configuration" and not removable there. `owner` and `*` are refused; bad entries are skipped (logged + audited), never granted |
| `WEBTERM_OIDC_SSO_ONLY` | `1` = accounts without a local password sign in only through SSO (a passkey is refused as the first factor), so every sign-in re-reads their groups. Parsed **fail-closed**: off for empty/`0`/`false`/`no`/`off`, on for `1`/`true`/`yes`/`on`; any other value is treated as **on** and logged (a mistyped security switch must not leave the instance more open than intended) |
| `WEBTERM_OIDC_SESSION_MAX_HOURS` | absolute maximum age of a web session of an SSO-linked account, in hours (e.g. `12`); empty/`0` = off; an invalid value means 12 |

<a id="security-and-sessions"></a>
### Sign-in, sessions, audit

| Variable | Role |
|---|---|
| `WEBTERM_IP_MAX_FAILS` | failed logins per client IP before the lockout (default 5) |
| `WEBTERM_IDLE_LOCK_SECS` | on hosts that require 2FA, the terminal locks after this much inactivity and needs a step-up to resume (default 300) |
| `WEBTERM_SESSION_TTL_DAYS` | maximum life of a browser sign-in (default 30) |
| `WEBTERM_SESSION_IDLE_HOURS` | a browser sign-in unused for this long expires (default 12) |
| `WEBTERM_AUDIT_DAYS` | audit-log retention (default 120) |
| `WEBTERM_LOG_FORMAT` | `json` writes every gateway log line as one JSON object, for a log collector; default `text`. Details: [INSTALL.md](INSTALL.md) "JSON logs" |

<a id="bootstrap-owner"></a>
### First Owner without the setup page (3.13)

| Variable | Role |
|---|---|
| `WEBTERM_BOOTSTRAP_OWNER_EMAIL` | on an empty database, create the first Owner with this email at boot instead of opening the setup page |
| `WEBTERM_BOOTSTRAP_OWNER_PASSWORD_FILE` | a path **inside the container** holding that Owner's password. Only a file is accepted |
| `WEBTERM_BOOTSTRAP_OWNER_PASSWORD` | **refused**: a password in the environment would be readable through container inspection, so the gateway stops boot when it is set. The compose files never pass it |

The rules (when the bootstrap runs, what happens on a non-empty database) are in
[INSTALL.md](INSTALL.md) and [INTEGRATION-KOLOKAT.md](INTEGRATION-KOLOKAT.md).

<a id="signed-launch"></a>
### Signed launch from a control plane (3.13)

| Variable | Role |
|---|---|
| `WEBTERM_LAUNCH_ISSUER` | the control plane's issuer; must equal the assertion's `iss`. Unset = signed launch off |
| `WEBTERM_LAUNCH_PUBKEY` / `_FILE` | its Ed25519 public key(s), PEM; several keys allow rotation. Prefer the file |
| `WEBTERM_LAUNCH_LINK_URL` / `_FILE` | the control-plane page where an account is linked by hand |

Flow, rules and rotation: [INTEGRATION-KOLOKAT.md](INTEGRATION-KOLOKAT.md) and
[design/SIGNED-LAUNCH.md](design/SIGNED-LAUNCH.md) (INV-16).

<a id="email-alerts"></a>
### Email alerts (optional)

With no SMTP host the email alerts are off; everything else works, and the webhook above is
independent of it. Details and the list of events: [ALERTS.md](ALERTS.md).
Alerts are recorded in the app either way (the bell in the sidebar); which event types are
emailed or kept in the history is a per-account choice in Settings → My notifications → *Alert
events*, not an environment variable — see
[ALERTS.md](ALERTS.md#in-app-history-and-per-event-preferences). There is nothing to
configure for the history itself: last 500 alerts per account, 30 days.

| Variable | Role |
|---|---|
| `WEBTERM_SMTP_HOST` / `WEBTERM_SMTP_PORT` | mail server (port default 587) |
| `WEBTERM_SMTP_USER` / `WEBTERM_SMTP_PASSWORD` | credentials (the password is better kept as a file, below) |
| `WEBTERM_SMTP_STARTTLS` | `1` (default) to use STARTTLS |
| `WEBTERM_ALERT_FROM` | sender (defaults to the SMTP user) |
| `WEBTERM_ALERT_TO` | the address that receives the alerts |

<a id="event-publishing-mqtt-39"></a>
### Event publishing (MQTT, 3.9)

Optional; everything can be set in Settings → Alert delivery → Event publishing (MQTT) instead —
see [ALERTS.md](ALERTS.md#event-publishing-mqtt). **Settings win over the environment as a whole**:
once the card has been saved, these variables are ignored (not merged field by field). An invalid
value is not used, and System health shows `alerts.mqtt` critical (`mqtt_env_invalid`).

| Variable | Role |
|---|---|
| `WEBTERM_MQTT_ENABLED` | `1` turns publishing on from the environment — honoured only while no settings row exists, never through a restore hold, and never written by `--with-mqtt` (an Owner enables publishing in Settings) |
| `WEBTERM_MQTT_URL` | `mqtts://host[:port]` (port default 8883); no user, path, query or fragment; `mqtt://` is refused |
| `WEBTERM_MQTT_USERNAME` | the broker account (≤ 128 characters) |
| `WEBTERM_MQTT_PASSWORD` | its password — prefer `WEBTERM_MQTT_PASSWORD_FILE` (a value here lands in the container's `Config.Env`) |
| `WEBTERM_MQTT_PASSWORD_FILE` | a path **inside the container** holding the password, re-read at every connection (for example a file you put in `secrets/mqtt-client/`, mounted at `/run/webterm-mqtt`) |
| `WEBTERM_MQTT_CA_FILE` | a PEM bundle (1–16 certificates, ≤ 64 KiB) that **replaces** the system trust store, for a broker with a private CA |
| `WEBTERM_MQTT_PREFIX` | the topic prefix, 1–3 segments of `a-z 0-9 _ -` (default `evershell`) |
| `WEBTERM_MQTT_NAME` | the name in the `status` payload (default: the host of `WEBTERM_PUBLIC_URL`, only while host names are published) |

The bundled broker (`deploy.sh --with-mqtt`) needs none of these: its client files live in
`secrets/mqtt-client/` (mounted read-only at `/run/webterm-mqtt`) and Settings offers it as **Bundled
broker** — see [deploy/mosquitto/README.md](../deploy/mosquitto/README.md). `COMPOSE_PROFILES` is a
comma-separated set: `authentik,mqtt` runs both optional services.

### Port forwarding

| Variable | Role |
|---|---|
| `FORWARD_DOMAIN` | the parent domain for forward subdomains (`<slug>.<domain>`); defaults to `WEBTERM_DOMAIN`. Also changeable in Settings — see [PORT-FORWARDING.md](PORT-FORWARDING.md) |

<a id="system-health"></a>
### System health & networking (3.6.8 / 3.6.21)

System health ([INSTALL.md → System health](INSTALL.md#system-health)) runs with sensible defaults;
these tune it. All are read by the gateway from `.env` except `WEBTERM_DNS1`/`WEBTERM_DNS2`, which
`docker-compose.prod.yml` consumes to set the container's resolver.

| Variable | Role |
|---|---|
| `WEBTERM_DISK_WARN_PCT` / `WEBTERM_DISK_CRIT_PCT` | the gateway free-disk thresholds, as **percent free** (defaults 20 / 10): below warn → warning, below crit → critical |
| `WEBTERM_AGENT_OUTDATED_DAYS` | how many days behind the current agent an online agent may be before "agents outdated" warns (default 7) |
| `WEBTERM_CERT_CHECK` | `0` turns off the daily TLS certificate check entirely (default on) |
| `WEBTERM_HEARTBEAT_URL` | opt-in dead-man switch: while the gateway is healthy it GETs this URL every few minutes, so an external monitor notices if it goes silent. Unset = off. Treated as a secret; see [Secrets as files](#secrets-as-files) for where a `_FILE` works |
| `WEBTERM_HEARTBEAT_MINUTES` | heartbeat interval in minutes (default 5, clamped to 1–60) |
| `WEBTERM_DNS1` / `WEBTERM_DNS2` | upstream DNS the `app` container uses for **external** names (the IdP, the SMTP relay, GitHub). Defaults `8.8.8.8` / `1.1.1.1`; point them at a resolver you control for an air-gapped or policy-restricted network. Docker's embedded resolver still does service discovery for `traefik`/`dockerproxy` — only the external hop uses these (3.6.21) |

### Agent connections (3.6.38 / 3.7.0)

| Variable | Role |
|---|---|
| `WEBTERM_AGENT_HOST` | the name agents use for mTLS (agent 61+). Empty = `agents.<WEBTERM_DOMAIN>`. It must resolve to this server and be a subdomain of `WEBTERM_DOMAIN`; otherwise mTLS stays off ([HOSTS.md → Client certificates](HOSTS.md#client-certificates-mtls)) |
| `WEBTERM_AGENT_MTLS` | `on` (default in `docker-compose.prod.yml`) or `off`. `off` is the rollback: the mTLS router disappears and every agent, including hosts already on mTLS, connects with its token |
| `WEBTERM_AGENT_RL_*`, `WEBTERM_AGENT_LISTS_DIR`, `WEBTERM_AGENT_ALLOW_*` | the handshake limits and allow/deny lists for `/agent/ws`: [AGENT-HANDSHAKE-LIMITS.md](AGENT-HANDSHAKE-LIMITS.md#thresholds). By name: `WEBTERM_AGENT_RL_METRICS_URL`, `WEBTERM_AGENT_RL_IP_DEPTH`, `WEBTERM_AGENT_ALLOW_TTL`, `WEBTERM_AGENT_ALLOW_AVERAGE`, `WEBTERM_AGENT_ALLOW_BURST` |
| `WEBTERM_DATA_DIR` | where the gateway keeps its database, keys, backups and recordings inside the container (default `data`, i.e. `/data` in the image, the `webterm-data` volume). Set by the compose files; change it only together with the volume mount |

**Derived, do not set.** `docker-compose.prod.yml` passes a few variables into the gateway from the
ones you *do* set — `WEBTERM_AUTHENTIK_DOMAIN` (from `AUTHENTIK_DOMAIN`), `WEBTERM_FORWARD_DOMAIN`
(from `FORWARD_DOMAIN`), `WEBTERM_COMPOSE_PROFILES` (from `COMPOSE_PROFILES`) and
`WEBTERM_IMAGE_REF` (the running image tag). They are internal plumbing; set the source variable,
not these. The image itself sets `WEBTERM_AGENT_FILE` (where the agent the gateway serves lives).

**Tests only.** `WEBTERM_ALLOW_LOOPBACK_TARGETS=1` lets the gateway dial loopback and its own
addresses (see [HOSTS.md](HOSTS.md)). Never set it on a real install.

<a id="secrets-as-files"></a>
## Secrets as files

`WEBTERM_SETUP_TOKEN`, `WEBTERM_OIDC_CLIENT_SECRET`, `WEBTERM_SMTP_PASSWORD`,
`WEBTERM_ALERT_WEBHOOK`, `WEBTERM_INTEGRATION_WEBHOOK_URL`, `WEBTERM_INTEGRATION_WEBHOOK_SECRET`,
`WEBTERM_UPDATE_CHECK_TOKEN`, `WEBTERM_LAUNCH_PUBKEY`, `WEBTERM_LAUNCH_LINK_URL` and
`WEBTERM_HEARTBEAT_URL` can also be read from a file named by the same variable with a `_FILE`
suffix (e.g. `WEBTERM_SETUP_TOKEN_FILE=/run/secrets/webterm_setup_token`), so they stay out of the
container's environment. A non-empty value in the environment wins; a missing or empty file means
"not set". Both compose files pass every `_FILE` variable through (`tests/compose_env_test.py`
checks it), but **the path is read inside the container**, so the file must be mounted there.

On the standard image deploy (`deploy.sh`), three of them are mounted for you: the setup token, the
OIDC secret and the SMTP password live in `/opt/webterm/secrets/` (0700), mounted at `/run/secrets`,
and `deploy.sh` moves any of the three it still finds in `.env` into its file. Traefik reads Docker
discovery metadata through the path allowlist in `deploy/docker-discovery.cfg`, and container
inspection includes every container's environment. That is why these three are files. `deploy.sh`
renders only `docker-compose.prod.yml` (no override file), so on that deploy the other settings
above stay in `.env`: a `_FILE` path for them points at nothing in the container and the gateway
logs that it cannot read it.

<a id="agent-side"></a>
## On the hosts (agent side)

| Variable | Role |
|---|---|
| `WEBTERM_INSTANCE_ID` | overrides the per-machine id the agent derives from `/etc/machine-id` (the gateway fences each host token to that id) — set it on cloned VMs or containers that share a machine-id |
| `WEBTERM_NO_SHELL_INTEGRATION` | `1` before the install one-liner: don't append the shell-integration line to `~/.bashrc` / `~/.zshrc` ([SHELL-INTEGRATION.md](SHELL-INTEGRATION.md)) |
| `WEBTERM_NO_TMUX_INSTALL` | `export WEBTERM_NO_TMUX_INSTALL=1` on its own line before the install one-liner: don't install `tmux` when it is missing (the installer otherwise does, as root or through passwordless sudo, with the host's package manager) |
| `WEBTERM_UPDATES_CHECK_SECS` | how often the agent counts pending OS updates (default 21600 = 6 h; `0` turns the badge off) |
| `WEBTERM_PYTHON` | path to the interpreter the agent runs under (must be 3.6+); set it at install time when the host's own `python3` is too old. See [INSTALL.md → Supported hosts](INSTALL.md#supported-hosts) for the root-ownership rule |
| `WEBTERM_PORTABLE_PYTHON` | `1` at install time: always use the downloaded portable Python, even when the host `python3` is new enough (equivalent to `sh -s -- --portable-python`) |
| `WEBTERM_ALLOW_OLD_PYTHON` | `1` at install time: when no portable build fits the arch/glibc, keep the old `python3` anyway — terminals work, Files does not |
| `WEBTERM_SESSION` | set **by** the agent in every session it starts (the session id), so scripts can tell they run inside WebTerm |

<a id="backup-script"></a>
## Backup script (`scripts/backup.sh`, the scheduled timer)

The timer reads `/etc/default/webterm-backup`, not `.env`.

| Variable | Role |
|---|---|
| `WEBTERM_BACKUP_PASSPHRASE` | encrypts the archive (`.tar.gz.enc`; on a protected volume a streamed `.wtbk`, where it is **mandatory**). Without it a non-interactive run **refuses** — a pre-3.8 archive holds the vault key |
| `WEBTERM_BACKUP_DIR` | where archives go (default `/var/backups/webterm`); preferably another disk than the data volume. Each archive is a full copy, recordings included |
| `WEBTERM_BACKUP_KEEP` | how many archives to keep (default 14). A whole number ≥ 1; anything else is refused before anything is written. Budget KEEP × the archive size ([INSTALL → Backup sizes and disk space](INSTALL.md#backup-sizes-and-disk-space)) |
| `WEBTERM_BACKUP_LAYOUT` | `single` (default) or `set`: on a protected volume, an incremental backup set in `WEBTERM_BACKUP_DIR/sets` (each sealed recording stored once, one index per night; `WEBTERM_BACKUP_KEEP` then counts indexes; `WEBTERM_BACKUP_DIR` must be root's, not a symlink). Falls back to a single archive, with the reason, when an off-host destination is set, the app image predates sets, or `/data/.ctl` cannot be mounted alone ([INSTALL → Backup sets](INSTALL.md#backup-sets)) |
| `WEBTERM_BACKUP_STATE_DIR` | set mode: the set's evidence and restore-test report (default `/var/lib/webterm/backup-state`). Root's, with an app-user `set/` inside; refused when it is a symlink or overlaps the backup directory |
| `WEBTERM_BACKUP_DEEP_DAYS` | set mode: the whole-set restore test runs when the last passing one is older than this many days (default 7) |
| `WEBTERM_VOLUME` | the Docker volume to back up or restore (default `webterm_webterm-data`, which is right only for `/opt/webterm`); `restore.sh` and the lifecycle scripts refuse one that is not the volume compose mounts at `/data` |
| `WEBTERM_BACKUP_ALLOW_PLAINTEXT` | `1` overrides that refusal. Not advised |
| `WEBTERM_BACKUP_RSYNC` | `user@host:/path/` — copy the encrypted archive off-host over rsync/SSH (key auth) |
| `WEBTERM_BACKUP_FTPS` | `ftp://host/path/` — off-host over FTPS (`curl --ssl-reqd`; plain FTP is refused) |
| `WEBTERM_BACKUP_REMOTE` | any rclone remote (S3/B2/…) |

More in [RUNBOOK.md](RUNBOOK.md) and [INSTALL.md → Backup](INSTALL.md#backup).

## Upgrade verification

| Variable | Role |
|---|---|
| `WEBTERM_COSIGN_IDENTITY` | with `cosign` installed, `upgrade.sh` verifies the image's keyless signature against this identity before running anything from it; unset, it says it skipped the check ([RUNBOOK.md](RUNBOOK.md), "Verifying an image") |
