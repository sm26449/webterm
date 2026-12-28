# Installing and operating EverShell

The short path is in the [main README](../README.md#quick-start). This page has the
details: every install route, the image deploy, single sign-on, putting agents on hosts,
the Makefile shortcuts and backups. Recovery procedures live in [RUNBOOK.md](RUNBOOK.md);
every environment variable in [CONFIGURATION.md](CONFIGURATION.md).

## Quick install

Prerequisites: Docker + Docker Compose, a domain (recommended) or an IP, and `make`
if you want the shortcuts below (`make token`, `make upgrade` — everything they wrap
can also be run by hand).

**Architecture.** The published image is `linux/amd64`. On anything else — a Raspberry Pi,
an ARM VPS, an Apple Silicon machine running Docker natively — use `setup.sh`, which builds
from source locally (about half a minute) and never touches the registry; the base images are
multi-arch and nothing in the build is architecture-specific. `install.sh` is the path that
pulls the prebuilt image, so that one wants amd64. The agent is a single stdlib Python file
and runs on any architecture either way.

Ports **80** and **443** must be free: `docker-compose.yml` binds them for TLS. If
something else already holds them, add a `docker-compose.override.yml`. Note the
`!override` tag: compose **concatenates** port lists, so without it 80 and 443 stay
published and the container still fails to start.

```yaml
services:
  caddy:
    ports: !override
      - "8080:80"
      - "8443:443"
```

Then pass the port to `setup.sh` as part of the host — `./setup.sh 192.168.1.10:8443`.
It keeps the port in `WEBTERM_PUBLIC_URL` (the agent install command shown in the UI is
generated from that URL, so it is wrong without it) and strips it from `WEBTERM_DOMAIN`,
which becomes Caddy's site address and must not carry one.

```sh
git clone https://github.com/sm26449/webterm && cd webterm
./setup.sh term.example.com          # or ./setup.sh 192.168.1.10 to test on an IP
```

The script checks Docker, writes `.env`, builds the image, starts everything
(Caddy does TLS automatically for a domain) and prints the **setup token** for
the first account. Open the URL, enter the token + email + password, then add a
passkey from **⚙ Settings**.

Without the interactive script: copy `.env.example` → `.env`, fill it in, and
`docker compose up -d --build`. The setup token:

```sh
make token          # or, without make:
docker compose exec -T app cat /data/setup-token
```

### Installing verifiably

`install.sh` supports a `curl … | sudo bash` form (its header shows it, for cloud-init and
Ansible). It is convenient, and it is also the most privileged thing you will do with this
project: it fetches from `main` — a branch that can move — and runs as root. The path below is
the same script, only one you can read first and pin to a release.

```sh
git clone https://github.com/sm26449/webterm.git
cd webterm
git checkout v3.13.3          # the release tag (see the version badge); a tag cannot move under you, a branch can
less install.sh              # it is meant to be read
sudo ./install.sh --domain term.example.com --email you@example.com
```

Reading it also tells you the one thing that surprises people: the installer contacts
`api.ipify.org` once, to compare your public IP with what the domain resolves to and warn you
early if DNS points somewhere else. It is the only third party the installer touches, and the
check is skipped if the request fails.

## Deploy from an image (production, no build)

Every push to `main` publishes an image to the GitHub Container Registry
(`ghcr.io/sm26449/webterm`). On the server you build nothing: pull the image
and start, with **Traefik** issuing the Let's Encrypt certificate. By default that is
**HTTP-01** — no DNS provider involved; the domain must resolve to this server and
port 80 must be reachable. Give it a Cloudflare token and it switches to **DNS-01**
(`install.sh` and `deploy.sh` both write `WEBTERM_CERT_RESOLVER` from whether the token
is present): that works behind the Cloudflare proxy or through NAT with no port 80
exposed, and it is the only way to get the **wildcard** that port-forward subdomains need.

**One token** for the common case: the app setup token (auto-generated). The Cloudflare
token is optional (see above). Pulling the public image needs no authentication; a GitHub
`read:packages` token is only needed if you **fork and keep your own image private**.

> **Not on Cloudflare?** You do not need it. Leave `CF_DNS_API_TOKEN` empty and Traefik
> uses HTTP-01. The only thing you give up is TLS on port-forward subdomains (they need a
> wildcard, and only DNS-01 can issue one); the application itself gets its certificate
> normally. With HTTP-01, also point **`agents.<your domain>`** at the server: agents from
> version 61 connect through that name with their client certificate
> ([HOSTS.md → Client certificates](HOSTS.md#client-certificates-mtls)). DNS-01's wildcard
> already covers it.

### Clean server? One command: `install.sh`

On a freshly installed Ubuntu/Debian, the installer does the whole chain: Docker
(official repo), runtime files in `/opt/webterm`, `.env` (chmod 600), firewall
(ufw: OpenSSH + 80/443), the Traefik + app stack, daily backup (systemd timer,
03:30, keeps 14 archives) and a health check. Idempotent — running it again keeps
`.env` and the data.
The stack is always started through `./deploy.sh` (the same checked start as a deploy
or an upgrade), so a re-run on an existing installation cannot start an image the data
volume does not accept. A re-run also never changes the image of an existing
installation: `--image` with a different image is refused; change versions with
`./upgrade.sh <version>` or `./deploy.sh <image>`.

```sh
# interactive (asks for domain and email; the Cloudflare token is optional):
git clone https://github.com/sm26449/webterm && cd webterm
sudo ./install.sh

# or non-interactive (cloud-init, Ansible, etc.):
sudo ./install.sh --non-interactive \
  --domain term.example.com --email you@example.com
#   (+ --ghcr-token-file <file> only for a private/forked image; the public one needs no login)
```

**TLS needs no Cloudflare account.** With no token, Let's Encrypt is obtained over
**HTTP-01**: all it needs is that `term.example.com` resolves to this server and that
port 80 is reachable from the internet. Add `--cf-token` only if you are behind the
Cloudflare proxy or behind NAT without port 80 — or if you use **port forwarding**:
those live on subdomains matched by a pattern, so Traefik cannot
derive their names and only a wildcard covers them — and only DNS-01 can issue a wildcard.
On HTTP-01 the application itself gets TLS normally; forwards do not.

`sudo ./install.sh --help` lists all options (`--dir`, `--image`, `--no-ufw`,
`--no-backup`…). At the end you get the URL and the setup token.

### Already have Docker? `deploy.sh`

```sh
# on the server, with Docker installed
git clone https://github.com/sm26449/webterm && cd webterm
cp .env.prod.example .env
#   WEBTERM_DOMAIN      = term.example.com
#   LETSENCRYPT_EMAIL   = you@example.com
#   CF_DNS_API_TOKEN    = (optional) Cloudflare token, Zone:DNS:Edit — leave empty for HTTP-01
#   GHCR_TOKEN_FILE     = (optional) GitHub token, read:packages — only for a private/forked image
./deploy.sh            # or: make deploy
```

`deploy.sh` generates the setup token if missing, authenticates to ghcr.io, pulls
the image and starts the stack (Traefik, its discovery proxy, the agent route renderer and the app). It reuses
the data volume, so moving from a previous Caddy stack keeps SQLite + the
transcripts. Open `https://your-domain`, enter the setup token (`deploy.sh`
prints it), create the account + passkey. Secrets (setup token, Cloudflare token, OIDC
client secret, SMTP password, Authentik keys) live as files in `/opt/webterm/secrets/`
(0700) mounted at `/run/secrets`, not in `.env`: Traefik reads container metadata through
docker-socket-proxy and that metadata includes every container's environment. `deploy.sh`
moves any value it still finds in `.env` into its file.

Update with `./upgrade.sh` — it takes a backup, syncs the host-side scripts and hands off to
`deploy.sh`. (`make pull` exists for a quick image swap, but it bypasses `deploy.sh`, so it
records no rollback point and runs no health gate.) Deploy a specific version
with a recorded rollback point: `./deploy.sh v3.13.3` (or a digest:
`./deploy.sh ghcr.io/sm26449/webterm@sha256:…`) — if the new container does
not become healthy, the script rolls back automatically; any time afterwards,
`./rollback.sh` returns you to the previous image with a single command.

**The 3.8 migration is a one-way boundary for image rollback.** Once a data volume has been
migrated to encryption at rest (it holds `keys.wtk`, `migrating.wtm`, `master.key` or another 3.8
file), no image older than 3.8 may start on it: `deploy.sh` (including its automatic rollback),
`rollback.sh` and `upgrade.sh` read the target image's version label and the volume first, and
refuse with nothing changed. Between 3.8.x versions, and on a volume that was never migrated,
rollback works as before. To go back to 3.7 after a migration, see
[Going back to 3.7](#going-back-to-37).

<a id="upgrading-from-37-to-38"></a>
**Upgrading from 3.7 to 3.8.** `sudo ./upgrade.sh v3.8.x` as usual. It changes nothing in the
data volume: with no master key configured, 3.8 boots a 3.7 volume as 3.7 left it (System health
says *Encryption at rest is off*), and rolling back to 3.7 still works. Encryption at rest is a
separate, deliberate step afterwards ([Encryption at rest](#encryption-at-rest), steps 1–5), and
the point of no return for rollback is that step, not the upgrade. Encrypted recordings are a
second opt-in on top of it ([Encrypting session recordings](#encrypting-session-recordings)). A
new installation made with the 3.8 `install.sh` is protected from the start.

<a id="upgrading"></a>
**Upgrading: one command.** `cd /opt/webterm && sudo ./upgrade.sh` takes the
latest published version; pass a tag to target one. It resolves the version, checks ghcr auth
and disk space, pulls the image, **takes a backup**, **syncs the files that run on the host**
(compose, the operator scripts — `backup.sh`, `restore.sh`, `rollback.sh`, `deploy.sh`,
`remove.sh`, `cert-check.sh`, `cert-renew.sh` — and `upgrade.sh` itself; `/opt/webterm` is not a git checkout, so
otherwise they stay frozen at whatever the installer put there). When `deploy/` holds a newer
`webterm-backup`/`webterm-cert-check` unit than the one installed for this directory in
`/etc/systemd/system`, it re-installs that too (`daemon-reload`, timer re-enabled) — the units
were previously written once by the installer and never touched again. Then it hands off to `deploy.sh`
for the pinned deploy with automatic rollback. The pin is the image **digest**, not the tag:
`upgrade.sh` resolves `vX.Y.Z` to `ghcr.io/…/webterm@sha256:…` once, after the pull, and
everything downstream — the kit it extracts, `.env`, `.prev-image`, the rollback — uses that
(tags can be re-pointed; digests cannot). Published images are signed with keyless cosign and
carry provenance + SBOM; with `cosign` installed and `WEBTERM_COSIGN_IDENTITY` set in `.env`,
`upgrade.sh` verifies the signature before running anything from the image, and otherwise
prints that it skipped it (see [docs/RUNBOOK.md](RUNBOOK.md), "Verifying an image"). The full
recovery procedure (including when the UI is completely unreachable):
[docs/RUNBOOK.md](RUNBOOK.md).

<a id="upgrading-pre-369"></a>
**Upgrading from a version before 3.6.9: run `./upgrade.sh` twice.** The `upgrade.sh` that
runs is the one already on the host. Before 3.6.9 it synced only `backup.sh`, `restore.sh`,
`cert-check.sh` and their units, and replaced itself only at the very end ("active from the next
run") — so a single run from 3.5.x (or any 3.6.x below 3.6.9) deploys the new gateway but leaves
the host kit out: no `scripts/host-health.sh`, `cert-renew.sh`, `docker-cleanup.sh`,
`authentik-upgrade.sh`, no `webterm-host-health` / `webterm-docker-cleanup` timers, and
Settings → System health shows the host checks without data. The second run is made by the
new script: it says why (`the previous upgrade was made by an upgrade.sh older than 3.6.9`),
installs those scripts, runs `host-health.sh --install` (the two timers) and takes the first
host-health reading. Check with `systemctl list-timers 'webterm-*'` — the second run must have
added `webterm-host-health` and `webterm-docker-cleanup` (plus `webterm-backup` /
`webterm-cert-check`, unless the install opted out of them with `--no-backup` /
`--no-cert-check`; the host kit's timers need systemd). From 3.6.9 on, `upgrade.sh` switches
to the release's own script *before* syncing, so one run is enough; if a run ever ends with
`HOST KIT NOT INSTALLED`, run it once more.

**The three tokens, in short:**

| Token | Where | Scope | Role |
|---|---|---|---|
| Cloudflare (optional) | `CF_DNS_API_TOKEN` in `.env` | Zone : DNS : Edit (your zone) | the TLS certificate via DNS-01 (wildcard for forwards); empty → HTTP-01 |
| GitHub *(optional)* | file in `GHCR_TOKEN_FILE` | `read:packages` | only to pull a **private/forked** image |
| Setup | generated by `deploy.sh` in `secrets/webterm_setup_token` | — | the gate for creating the first account |

### Starting without the setup page (3.13)

For a deployment that nobody finishes in a browser (an orchestrator, cloud-init), create the
first Owner from the environment instead of the setup page:

```bash
# a file only the container reads; the password never goes in .env or the environment
install -m 600 /dev/null secrets/webterm_bootstrap_owner_password
printf '%s\n' 'a-long-passphrase' > secrets/webterm_bootstrap_owner_password
# .env
WEBTERM_BOOTSTRAP_OWNER_EMAIL=admin@example.com
WEBTERM_BOOTSTRAP_OWNER_PASSWORD_FILE=/run/secrets/webterm_bootstrap_owner_password
```

Mount the file, for example with a compose `secrets:` entry (the commented example is in
`docker-compose.prod.yml`). On the first start of an **empty** instance, before any request is
served, the gateway creates this account with the Owner role on the whole fleet. That is what
the setup page does, so the setup page never opens and nobody can reach it first. The password
follows the setup page's policy (8 to 1024 characters). Once any account exists, both variables
are ignored for good, so remove the file after the first start. The gateway **refuses to start**
when:
- only one of the two variables is set;
- the file is missing, unreadable or empty;
- the email is invalid or the password fails the policy;
- `WEBTERM_BOOTSTRAP_OWNER_PASSWORD` (the password itself in the environment) is set. The
  environment is readable through the Docker socket proxy, which is why secrets live in files.

The account has a local password, so it is the instance's break-glass Owner. Add a passkey or
TOTP as for any account.

**JSON logs.** `WEBTERM_LOG_FORMAT=json` makes every gateway log line one JSON object (`ts`,
`level`, `logger`, `msg`, `exc`), plus a structured access line per HTTP request, without query
strings or tokens. The default, `text`, is unchanged. Any other value refuses to start. Details
and the orchestrator's readiness probe `GET /api/integration/health` are in
[INTEGRATION-KOLOKAT.md → Running EverShell as a service](INTEGRATION-KOLOKAT.md#running-evershell-as-a-service-313).

### TLS certificates: monitoring and renewal

Traefik gets and renews the Let's Encrypt certificates on its own, through one of two resolvers
(both always defined in `docker-compose.prod.yml`; `WEBTERM_CERT_RESOLVER` picks the one the
routers use):

| Resolver | Store (volume `traefik-acme`) | Challenge | Can issue a wildcard? |
|---|---|---|---|
| `le` | `acme.json` | HTTP-01 (port 80 reachable) | **no** |
| `ledns` | `acme-dns.json` | DNS-01 via Cloudflare | yes: `*.your-domain`, which forwards on subdomains need |

**A wildcard can only be issued and renewed via DNS-01.** The Cloudflare token needs
*Zone : DNS : Edit* on the zone; if you created it with an expiry date, renewals stop when it
expires, so note that date (or create it without one).

**Watching.** The gateway reads the certificate Traefik serves (a TLS handshake to Traefik
inside the stack; the public name as a fallback) for the app domain, the forward wildcard (DNS-01
installs) and Authentik (with the `authentik` profile). Settings → Network &
certificates shows days left, issuer and names, with **Check now**. Alerts (in-app, email,
webhook) go out at under 14 days, again at under 3, and right away when a certificate has
expired, when Traefik serves its self-signed default certificate, or when the served
certificate does not cover the name. One alert per threshold and certificate, plus one when it
is fine again. The app needs no new access for this: no certificate store, no Docker.

**Renewing.** `scripts/cert-renew.sh` runs on the host, as root:

```bash
cd /opt/webterm
sudo ./scripts/cert-renew.sh --report                       # which store holds what (read-only)
sudo ./scripts/cert-renew.sh --domain term.example.com      # force a new certificate for one name
sudo ./scripts/cert-renew.sh --domain '*.term.example.com'  # quote a wildcard
sudo ./scripts/cert-renew.sh --prune-unrouted               # entries no router uses (dry run; --yes applies)
```

`--domain` first copies the store files to `acme-backups/acme-<UTC time>/` (0600; the last 5
are kept), removes **only** the entries naming that domain (it refuses when nothing matches, or
when one store holds more than one match), stops and starts **only** the Traefik container, and
waits up to 3 minutes for a valid certificate. It asks before changing anything (`--yes` skips
the question). In Settings, an **Owner** gets a **Renew** button next to an expiring
certificate: after you pick the gateway host (the enrolled host WebTerm itself runs on), it
asks for your second factor and opens a terminal there with the command **typed, not run**:
you read it and press Enter, and `sudo` on the host decides whether you may. The command is
`sudo -k …`, so the password you type there leaves no cached sudo credentials behind; only you
can type into that terminal and it cannot be shared. Without a picked host it shows the command
to copy.

The script refuses to run unless the install directory, every directory above it (sticky ones
like `/tmp` excepted), `scripts/`, the script itself, `acme-backups/`, `.env` and
`docker-compose.prod.yml` belong to root and are not writable by group or others (`.env` as
`install.sh` writes it: 0600, or 0640 with group root). The environment overrides its test suite
uses are never honoured for root.

One limit to know: the terminal is a tmux session of the agent's Unix user. Anyone with a shell
as that same user on the gateway host can attach to it outside WebTerm. Because the command is
`sudo -k`, they gain nothing from that without the sudo password: no cached credentials are left
behind.

The case this was built for (2026-10-12): a wildcard that ended up in the HTTP-01 store
(`le`). HTTP-01 cannot renew it, so Traefik logged *"Error renewing ACME certificate … could
not determine solvers"* every day, and because a certificate for that name existed in `le` it
never asked `ledns` for one. Browsers then also showed the expired wildcard on the main domain.
`--report` flags it as `WILDCARD-IN-HTTP01`, and `upgrade.sh` warns about it after every upgrade
(read-only: it never changes the stores). The fix is `--domain` with that name.

**Restoring a backup.** `sudo ./scripts/cert-renew.sh --restore acme-backups/acme-<time>`
backs up the current files, puts those back (0600) and restarts Traefik. By hand: stop Traefik
(`docker compose -f docker-compose.prod.yml stop traefik`), copy the file over the one in the
volume (`docker volume inspect webterm_traefik-acme` shows the path), `chmod 600` it, start
Traefik again.

### System health

**Settings → System health** (Owner/Admin, `security.view`) lists everything that can fail
quietly, with why it matters, what to do and — when the fix needs root on the gateway host — the
exact command. The gear icon shows a dot and "N items need attention" for unmuted warnings and
critical items. `python3 -m app.admin health` prints the same list (upgrade.sh runs it at the end).

What is checked: the host timers (backup, certificate check, Docker cleanup), the Cloudflare DNS
token, the Authentik version against the pin, gateway disk (warning at `WEBTERM_DISK_WARN_PCT`,
default 20 %, critical at `WEBTERM_DISK_CRIT_PCT`, default 10 %), alert delivery (in the app only —
never through the failing channel), whether any alert channel exists, agents behind for more than
`WEBTERM_AGENT_OUTDATED_DAYS` (default 7) days, agents that do not start at boot, agents that
refuse updates, agent and gateway clocks, hosts near the 32-session limit, the agent signing key,
SSO (classified failures plus an hourly probe of the IdP; critical with `WEBTERM_OIDC_SSO_ONLY=1`
once confirmed — a failure only the IdP can cause, failures from two or more addresses, or a failed
probe; a rejected login code is a user error and never counts),
risky configuration (forwards on http://, SSO without a group gate), the daily cleanup, database
size, backup coverage / off-host copy / last verification, the TLS certificates, the dead-man
switch, a new WebTerm version, and the forward-domain DNS (daily). Since 3.8, five checks watch
encryption at rest: the protection state, backups that still hold the old vault key, and, with
encrypted recordings on, their migration and compression, the erasure journal and the host backup
socket (what each message means and what to do:
[RUNBOOK → Encryption at rest](RUNBOOK.md#encryption-at-rest-alarms-and-what-to-do)). Two checks watch the roles:
**Permanent Owner** (warning when only time-bound Owners are left, critical when the last one
ends within 7 days or no Owner is left) and **Break-glass Owner** (warning when no permanent
Owner has a local password, so an IdP outage would lock every Owner out); both print the
`python3 -m app.admin promote <email>` command for you to type, never run. The host-helper
check is an info item for the first 10 minutes after the gateway starts and a warning after that
if `scripts/host-health.sh` has never reported — after an upgrade from a version before 3.6.9
in one jump, run `./upgrade.sh` a second time: the old upgrade script does not install the
host kit.

Warnings and critical items alert once per transition (email/webhook and the in-app history,
kind "System health"), and once more when they are resolved. Any item can be muted for 7 days,
30 days, or until it changes (a measurement that merely moves — an age, a percentage, a count — is
not a change; a different severity, message, host set or recommendation is). An item that is, or
can become, critical can be muted only by an
Owner (`certs.renew`); when anyone else mutes an item, everyone with `security.view` gets an in-app
alert, and the list shows who muted it and until when.

**The host helper.** Facts only root on the host can see come from `scripts/host-health.sh`, an
hourly systemd timer (`webterm-host-health.timer`) that install.sh and upgrade.sh install
(`sudo ./scripts/host-health.sh --install` does it by hand; it also installs the nightly
`webterm-docker-cleanup.timer`, which replaces a hand-made `/etc/cron.d/webterm-docker-cleanup`).
The nightly cleanup never touches volumes or containers and keeps every image a container uses,
the tool image, the Authentik images and the WebTerm rollback images; it does remove **other**
unused images created more than 14 days ago (`RETENTION` in `scripts/docker-cleanup.sh`; creation time, not
pull time), so keep an image you need by running a container from it or by tagging it into a
compose file. If the Docker daemon does not answer, the run records status `error` ("docker not
reachable") and System health shows the cleanup as failed instead of "removed 0"; on an install it
also refuses to run with an empty preserve set while images are listed.
It writes small JSON status files into the data volume (`host-status/`) and nothing else; the
gateway gets no new privilege and treats those files as untrusted (fixed names, size cap, schema
check, never executed, never a source of commands). The Cloudflare token is checked against
`/user/tokens/verify` without ever appearing on a command line or in a log.

*Trust model of `host-status/`.* The directory lives in the data volume, which the container user
owns, so a compromised gateway can write a fake "ok" there. That is accepted on purpose: the
gateway is the only reader of these files, and a gateway that is already compromised can show
whatever it likes in its own UI anyway. The other direction is what matters, and it holds: root on
the host only **writes** there (atomically, refusing a symlinked directory and replacing a planted
symlinked file) and never reads anything back from it, so nothing the container writes can steer
what root does.

**Commands.** Every command shown comes from a fixed server-side list of templates with validated
parameters; nothing typed by a client ever reaches it. An Owner who picked the gateway host
(Settings → Network & certificates) can have a command typed — not run — into a terminal
there, after a fresh second factor; the terminal is private to that Owner.

**Verifying a backup.** Settings → Backup → *Verify* unpacks a stored snapshot and runs an
integrity check on the database inside (nothing is restored). On the host:
`sudo ./scripts/restore.sh --verify /var/backups/webterm/<archive>` does the same for a host
archive without touching the app or the volume. Both record the verification for System health.

#### Dead-man switch

Nothing inside WebTerm can report that WebTerm itself is down. Set `WEBTERM_HEARTBEAT_URL` in
`.env` to a ping URL of an outside monitor (healthchecks.io, Uptime Kuma "push", …) and the
gateway sends a GET every `WEBTERM_HEARTBEAT_MINUTES` (default 5) while it is healthy (event
loop and database answer). When the pings stop, the monitor alerts you. The URL is treated as a
secret and never shown or logged. On the standard deploy keep it in `.env`:
`WEBTERM_HEARTBEAT_URL_FILE` is read inside the container, and `deploy.sh` mounts files only for
the setup token, the OIDC secret and the SMTP password (see
[CONFIGURATION.md](CONFIGURATION.md#secrets-as-files)). Apply with
`cd /opt/webterm && ./deploy.sh` (it renders and checks the compose plan before starting it; never
`docker compose up` the app by hand).

### Optional: event publishing over MQTT (3.9)

EverShell can publish its alert state and security events to an MQTT 5 broker (Home Assistant,
Node-RED, Klopot…): [ALERTS.md → Event publishing](ALERTS.md#event-publishing-mqtt). Two ways:

**A) The bundled broker.** One flag adds a Mosquitto container (compose profile `mqtt`) with its
own private CA, TLS on 8883 and three accounts bound to their client ids:

```sh
sudo ./install.sh … --with-mqtt [--mqtt-name mqtt.lan]     # new install
cd /opt/webterm && sudo ./deploy.sh --with-mqtt             # existing install
```

It adds `mqtt` to `COMPOSE_PROFILES` (keeping `authentik` if present), provisions
`secrets/mosquitto/` and `secrets/mqtt-client/` **once** (in a throwaway container of the image, with
no network and no access to the data volume or the key), and starts the broker. It has **no
published port and no labels**; it lives on two internal networks: `mqtt` (app ↔ broker) and
`mqtt-clients` (broker ↔ consumers). **It never turns publishing on**: an Owner opens Settings →
Alert delivery → Event publishing (MQTT), chooses *Bundled broker* and turns it on.

**Klopot (or another consumer) on the same host** joins the clients network and connects to
`mqtts://mosquitto:8883` with the CA and a consumer account from `secrets/mosquitto/consumers/`:

```yaml
networks:
  evershell-mqtt:
    external: true
    name: webterm_mqtt-clients      # <compose project>_mqtt-clients
```

From there it reaches the broker and nothing of the app. From another host, publish 8883 on a LAN
address with your own compose override (never 1883, never through Traefik) and add that address to
the certificate. Certificate renewal and password rotation are manual in 3.9.0; both, and the
re-provisioning after a restore declared a *separate copy*, are in
[deploy/mosquitto/README.md](../deploy/mosquitto/README.md).

**B) An external broker.** Leave the profile off and give Settings (or the `WEBTERM_MQTT_*`
variables, [CONFIGURATION.md](CONFIGURATION.md#event-publishing-mqtt-39)) an `mqtts://` URL, an
account that may publish with retain on `<prefix>/<id>/#` (MQTT 5, QoS 1, Message Expiry) and the
CA if it is private. EverShell needs no read permission.

`upgrade.sh` creates the empty `secrets/mqtt-client/` on every install (the app mounts it, even
without the profile; empty means "no bundled broker"), never creates secrets, and refuses with the
command to run when `mqtt` is in `COMPOSE_PROFILES` but `secrets/mosquitto/` is missing.

**A restore holds publishing.** After any applied restore, a [migration to a master
key](#encryption-at-rest) or a move to another address, publishing stays held until an Owner
decides in Settings whether this instance *replaces the original* or is a *separate copy*
([ALERTS.md](ALERTS.md#restores-copies-and-migrations)).

### Optional: single sign-on with Authentik

WebTerm ships **standalone by default** — nothing above mentions an identity provider, and the
login page shows no SSO button unless you configure one. For central identity + MFA + offboarding
across one or many instances, add [Authentik](https://goauthentik.io/). Three ways in, pick one:

**A) Bundle Authentik with WebTerm (fewest steps).** One flag runs Authentik in the same stack,
behind the same Traefik, generates its secrets **unique to this install**, and auto-creates the
OIDC application:

```sh
# DNS: an A/AAAA record for auth.example.com → this host, then:
sudo ./install.sh --domain term.example.com --email you@example.com \
     --with-authentik --authentik-domain auth.example.com
#   already installed?  cd /opt/webterm && ./deploy.sh --with-authentik   (set AUTHENTIK_DOMAIN in .env)
```

Under the hood it sets `COMPOSE_PROFILES=authentik` in `.env` (so every later `./deploy.sh` /
`./upgrade.sh` keeps Authentik too), generates `AUTHENTIK_*`/`PG_PASS`, waits for Authentik,
then runs the provisioner and writes the `WEBTERM_OIDC_*` lines back. Re-running is safe.

**B) You already run Authentik.** Don't bundle a second one — point WebTerm at yours. Either create
the OIDC application from Authentik's UI (an OAuth2/OpenID provider, confidential, redirect URI
`https://term.example.com/api/oidc/callback`, scopes `openid email profile`) and copy its client id
+ secret into WebTerm's `.env`; **or** let the provisioner do it against your Authentik:

```sh
cd /opt/webterm/deploy/authentik
AUTHENTIK_DOMAIN=auth.yourcompany.com WEBTERM_DOMAIN=term.example.com \
  AUTHENTIK_API_TOKEN=<an Authentik API token> python3 provision.py
#   → prints WEBTERM_OIDC_* ; paste into /opt/webterm/.env, then: ./deploy.sh
#   (WT_GROUP_PREFIX=wt-prod … to give this instance its own wt-prod-* groups)
```

Since 3.6.5 the provisioner also creates five groups — `wt-access` (sign-in only), `wt-admins`
(Admin), `wt-readonly` (Viewer), `wt-db` (Operator on hosts tagged `db`), `wt-network` (Operator
on hosts tagged `network`) — and prints `WEBTERM_OIDC_ALLOWED_GROUPS`, `WEBTERM_OIDC_ROLE_MAP`,
`WEBTERM_OIDC_SSO_ONLY=1` and `WEBTERM_OIDC_SESSION_MAX_HOURS=12`. Copy those too if you want
people to get their role from their group ([SSO.md → Groups out of the box](SSO.md#groups-out-of-the-box-365)).

Set `WEBTERM_OIDC_ISSUER`, `_CLIENT_ID`, `_CLIENT_SECRET`, `_PROVIDER_NAME` (and, for roles from
groups, `_ALLOWED_GROUPS`, `_ROLE_MAP`, `_SSO_ONLY`, `_SESSION_MAX_HOURS`) in `.env` and
`./deploy.sh`. Leave `COMPOSE_PROFILES` empty — you are not running the bundled Authentik.

**C) Central Authentik, many WebTerms (production topology).** Run Authentik once as its own stack
(`deploy/authentik/docker-compose.prod.yml`, behind the same Traefik), then register each WebTerm
against it. See [docs/SSO.md](SSO.md).

**First login & verifying it works** (any of the three): the **"Sign in with &lt;provider&gt;"
button only appears once a local account exists** — WebTerm's first-run always creates the
break-glass admin first. So: open `https://term.example.com`, create the local admin with the
setup token (printed by `install.sh`/`deploy.sh`), *then* the SSO button shows. Add the person you
want to a **`wt-access` group** in Authentik, click **Sign in with Authentik**, authenticate — you
land back provisioned on that instance — with **no access** until an Owner or Admin gives the
account a role in Settings → People & roles, or one of its Authentik groups is mapped to a role
(SSO group mapping; with the provisioner's `WEBTERM_OIDC_ROLE_MAP`, putting the person in
`wt-admins`, `wt-readonly`, `wt-db` or `wt-network` instead of `wt-access` is enough). If the
button is missing, the account
isn't created yet or SSO env isn't set; if the IdP shows "access denied", that user isn't in
`wt-access`.

Whichever you pick: the provisioner gates the app on its groups (`wt-access` and, since 3.6.5, the four role groups; a user reaches the
instance only once you add them to one of them), the local admin stays a **break-glass** account that can
always log in even if Authentik is down, and what each person can do once in is decided by
their role ([ROLES.md](ROLES.md)); separate instances remain the stronger split. To evaluate the whole
flow on one laptop first (localhost, no domain), use `deploy/authentik/docker-compose.yml` (see the
"Try it locally" section of [docs/SSO.md](SSO.md) — it notes the one hostname tweak Docker needs).

> Authentik version: the compose files pin a current stable line (`2026.8.x`). The provisioner and
> the reference blueprint are written to tolerate Authentik's cross-version model changes; if you
> run a much older or newer Authentik and provisioning complains, register the app from the UI.

## Provisioning a server

In the UI: **+ host** → you get a one-line install command, in two forms:

```sh
# recommended: asks which user the agent runs as (default: a new user "webterm")
curl -fsS https://<gw>/install/<token>.sh | sudo sh
# or as the user you are logged in as (the agent's user = the sessions' shell)
curl -fsS https://<gw>/install/<token>.sh | sh
```

Copy/paste → Enter on the server. The installer is a readable shell script
(`gateway/app/installer/agent-install.sh` in the repository): its header lists every step and
what it does **not** do, each step prints `[n/8] …`, and before changing anything it shows one
screen with the plan and asks *Continue? [Y/n]*.

- **Which user.** Run with `sudo`, it asks on the terminal: **1)** the dedicated user `webterm`
  (default, created if missing with `useradd -m`, no password, no sudo), **2)** the user who ran
  `sudo`, or **3)** another existing user. With no terminal (cloud-init, automation) and no
  option, it uses `webterm` when root and the current user otherwise. Options:
  `--user NAME`, `--current-user` (as root: the agent gets root), `--yes` (no questions).
- **What runs as root:** only creating the user, `loginctl enable-linger` for it and installing
  the `tmux` package. Python, the agent, its config, shell integration and the service are set up
  **as the agent's user**, with a clean environment and that user's home folder, in a separate
  session without your terminal (`setsid`, output through a pipe), so nothing the user controls can
  read or type into the root terminal. Python runs with `-s`/`-I` (no user site-packages).
- **Read it first?** `cd ~ && (umask 077; curl -fsS https://<gw>/install/<token>.sh -o evershell-install.sh)`,
  read it, then `sudo sh evershell-install.sh`. The installer refuses to run from a folder every
  user can write to (`/tmp`), where the file could be swapped before it runs as root. The link is single-use, but the downloaded file
  stays valid: it carries the host's permanent agent token (that is also why it should be
  readable only by you, and deleted after the install).
- A link with an install password adds `-H "X-Enroll-Pass: …"` to the `curl` (a header, never
  part of the URL). The whole script is wrapped in functions and only the last line runs them,
  so a download that is cut short runs nothing.
- **Environment variables and `sudo`.** `sudo` clears the environment (`env_reset`), so
  `WEBTERM_…=1 curl … | sudo sh` does not reach the installer. Use the options (`--no-tmux`,
  `--portable-python`), or put the variable after `sudo`: `… | sudo WEBTERM_PYTHON=/opt/py3/bin/python3 sh`.
- **Automation (cloud-init, Ansible): `--json`.** `curl -fsS https://<gw>/install/<token>.sh | sudo sh -s -- --json`
  never asks anything (the same defaults as with no terminal), writes every human message to
  stderr and prints exactly **one JSON object** on stdout when it exits, on success and on failure:
  `{"ok":true,"exit_code":0,"error":null,"message":"…","user":"webterm","home":"/home/webterm","agent_version":65,"steps":[…],"changed":[…]}`.
  No JSON on stdout means the script did not run at all (a truncated download): treat it as a failure.
  Exit codes (stable, also without `--json`):

  | Code | `error` | Meaning |
  |---|---|---|
  | 0 | `null` | installed, the agent is running |
  | 1 | `failed` | any other error |
  | 2 | `usage` | unknown or invalid option |
  | 3 | `unsupported` | unsupported system or missing tool (no usable Python, no curl / GNU wget / python3 to download with…) |
  | 4 | `download` | gateway unreachable, download failed or cut short, checksum or TLS / pin check failed |
  | 5 | `token` | the gateway refused this host's token (re-enrolled or deleted meanwhile) |
  | 6 | `permission` | needs root, user creation failed, unsafe home folder or interpreter |
  | 7 | `not_started` | installed, but the agent did not start |
  | 8 | `cancelled` | answered "no" at the confirmation |
  | 130 / 143 | `interrupted` | SIGINT / SIGTERM |
- **Self-signed or private-CA gateway: `--gateway-ca FILE` / `--gateway-fingerprint HEX`.** Without
  them, an install from a self-signed gateway downloads with TLS verification off and the agent
  pins the gateway's key at its first connection (trust on first use). `--gateway-ca ca.pem`
  verifies every download against that CA, and `--gateway-fingerprint <sha256>` (the SHA-256 of
  the gateway's public key, SPKI, 64 hex digits — e.g.
  `openssl x509 -in cert.pem -pubkey -noout | openssl pkey -pubin -outform der | sha256sum`)
  accepts only that key; both can be given. Either way the agent gets that key as its pin in
  `~/.webterm/agent.json` before its first connection, so it never trusts a first certificate. A
  gateway that later changes its key needs `ptyd.py trust-cert <fingerprint>` on the host (or a
  reinstall). `--gateway-fingerprint` needs curl or python3 (wget cannot check a pin), and so does
  `--gateway-ca` (GNU wget trusts the system CAs next to the given one, so it would not limit trust).
- **The agent downloads need the host's token.** `/agent/ptyd.py`, `/agent/shell-integration.sh` and
  the portable Python answer only to the install script (which sends the host's agent token from a
  0600 file or its environment, never on a command line); without it they answer "not found". So
  BusyBox `wget`, which can send a header only on its command line, is no longer used: the script
  downloads with curl, GNU wget or python3. (Onboarding many machines at once? Use a **group enrollment token** instead — create one
from **+ host → "Many machines"**: a single reusable one-liner, each machine self-registers as its
own host. See [Bulk enrollment](FLEET.md#bulk-enrollment).) The script downloads the agent into `~/.webterm/`, starts it and sets up
automatic restart (systemd `--user` with Restart=always when it will start at boot, otherwise
cron `@reboot` + watchdog; see [Starting at boot](HOSTS.md#starting-at-boot)). It also **appends one line to `~/.bashrc` and `~/.zshrc`** so shell integration
(OSC 133) works — the commands panel, per-command exit codes and `cd` tracking depend on it.
Set `WEBTERM_NO_SHELL_INTEGRATION=1` before running the command to skip that; everything else
works without it. Requires **Python ≥ 3.6** — a host whose `python3` is missing or older gets a
portable Python automatically (see [Supported hosts](#supported-hosts)); **`tmux` is what makes
sessions persistent** — without it the agent runs on a plain PTY and sessions die with it.
When `tmux` is missing, the installer installs it with the host's package manager if it runs as
root or has passwordless sudo (`… | sudo sh -s -- --no-tmux` skips that; the
**Install agent** dialog has the same choice as a checkbox). Otherwise it says what to run.
On-server diagnostics: `python3 ~/.webterm/ptyd.py info`.

### Supported hosts

What a host needs to run the agent, and what happens when it has less:

| | Requirement | When it is missing or too old |
|---|---|---|
| OS | Linux (any distribution) | Windows/macOS hosts: not supported — use SSH to a Linux jump host |
| **Python** | **3.6 or newer** (the agent is one stdlib-only file) | missing or **< 3.6** → the installer puts a **portable Python 3.12** in `~/.webterm/python/` (below) and leaves the system one alone |
| C library (portable Python only) | glibc **≥ 2.17**, or musl (Alpine) | older glibc (CentOS 6) → the installer refuses with a clear message; install Python 3.6+ yourself and pass `WEBTERM_PYTHON=` |
| CPU (portable Python only) | x86_64, aarch64 (glibc or musl), armv7 hard-float (glibc) | anything else → refused with a clear message; same way out |
| tmux | optional, **strongly recommended** | sessions run on a plain PTY and end when the agent restarts |
| Network | outbound TCP 443 to the gateway's domain; **from agent 61 (3.7.0) also to `agents.<domain>`** | the agents name unreachable or behind a TLS-intercepting proxy → the agent stays on its token route ([Client certificates](HOSTS.md#client-certificates-mtls)) |
| Clock (agent 61+) | within a few minutes of the real time | the client certificate fails its validity check; the agent falls back to its token, which a host already on mTLS refuses |
| Shell | `/bin/sh` for the installer; any login shell for sessions | shell integration (OSC 133) is wired for **bash** and **zsh** |
| Fetching | `curl` for the install command; inside the installer `curl`, `wget` or `python3`, plus `sha256sum` or `shasum`, `tar` | no `curl`: the shell says `curl: not found` (Debian/Ubuntu: `apt install curl`); for the rest the installer says which one is missing |
| Fetching the portable Python | `curl`, or GNU `wget` | BusyBox `wget` (minimal Alpine) can send the host's token only on its command line, which other users can read in `/proc` — the installer stops and asks for `apk add curl` |

Known to work: Debian 10–13, Ubuntu 18.04–24.04, RHEL/Rocky/Alma 8–9, Fedora, openSUSE, Arch,
Alpine — with their own python3. **Ubuntu 16.04, Debian 9, Ubuntu 14.04, Debian 8, CentOS 7
without python3** work with the portable Python.

**Why 3.6, and what breaks below it.** On Python 3.5 (Ubuntu 16.04, Debian 9) the agent starts,
connects and runs terminals, but every **file listing fails** (`os.scandir` is used as a context
manager, 3.6+) — and with it the Files panel, uploads and downloads; WebTerm shows "Agent error:
'__exit__'" and marks the host **Python < 3.6** (host card + System health). On 3.4 (Ubuntu 14.04,
Debian 8) the agent does not start at all (`subprocess.run`, `os.set_blocking`). Rather than keep a
second agent compatible with old interpreters, such hosts run the agent on the portable Python.

**The portable Python.** [python-build-standalone](https://github.com/astral-sh/python-build-standalone)
CPython **3.12.15**, release `20261009`, `install_only_stripped` builds. The exact file names and
**SHA-256** of each build are pinned in `gateway/app/pyruntime.json`. The **gateway** downloads a
build from that pinned URL the first time a host asks, checks the SHA-256 **before** caching it
under its data volume (`pyruntime/`, ~25–35 MB per architecture) and serves it to installing hosts
— so hosts without internet access work. The **install script** checks the same SHA-256 again,
refuses archive entries outside `python/`, absolute paths, `..` and links pointing outside, extracts
into a fresh temp directory without the archive's owners (`tar -o`), removes group/world write
permission everywhere (and, when installing as root, gives the whole tree to `root:root`), and moves
it into `~/.webterm/python/`, as the installing user (nothing is escalated). The agent then runs
with `~/.webterm/python/bin/python3`; the systemd unit / cron
lines, its self-update and its restarts all keep using that interpreter (`sys.executable`).

Installer switches (put them after `| `, e.g. `… | WEBTERM_PYTHON=/opt/python3.8/bin/python3 sh`):

| Switch | Effect |
|---|---|
| `WEBTERM_PYTHON=/path/to/python3.x` | use that interpreter (it must be 3.6+, or nothing is installed). An absolute path of plain characters (letters, digits, space, `._/+@=:,-`): it is written, quoted, into the systemd unit and the crontab. **Installing as root**, the interpreter, its resolved path and every folder above them must be owned by root and not group/world-writable (a sticky `/tmp`-style folder above is fine) — otherwise the installer refuses: whoever can write it would get root through the agent |
| `sh -s -- --portable-python` or `WEBTERM_PORTABLE_PYTHON=1` | always use the portable Python, even when python3 is new enough |
| `WEBTERM_ALLOW_OLD_PYTHON=1` | no portable build fits (arch/glibc): keep the old python3 anyway — terminals only, Files will not work |

#### Offline / by hand: portable Python on an existing install

For a host that cannot reach the gateway's download, or an agent **already installed** with an old
system python3 (example: Ubuntu 16.04, Python 3.5.2, x86_64, agent user `webterm`). On a machine
with internet access:

```sh
F='cpython-3.12.15+20261009-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz'
curl -fL -o "$F" 'https://github.com/astral-sh/python-build-standalone/releases/download/20261009/cpython-3.12.15%2B20261009-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz'
echo "ffa8f85f1b56e88b687f08d743d817015524b86a9365fd921243132b80f1a36d  $F" | sha256sum -c -
scp "$F" mailer:/tmp/
```

On the host, **as the agent's user** (`sudo -iu webterm`):

```sh
F='/tmp/cpython-3.12.15+20261009-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz'
echo "ffa8f85f1b56e88b687f08d743d817015524b86a9365fd921243132b80f1a36d  $F" | sha256sum -c -   # must print OK
T=$(mktemp -d ~/.webterm/.pyrt.XXXXXX)
tar xzf "$F" -C "$T"
"$T/python/bin/python3" --version                     # Python 3.12.15
rm -rf ~/.webterm/python && mv "$T/python" ~/.webterm/python && rmdir "$T" && rm -f "$F"

# switch the running agent over (sessions survive: tmux keeps them)
python3 ~/.webterm/ptyd.py info | grep -i -A2 supervision   # systemd or cron?
python3 ~/.webterm/ptyd.py stop
```

Then, **systemd** (`webterm-agent.service`, the installer's default):

```sh
export XDG_RUNTIME_DIR=/run/user/$(id -u)              # needed after sudo -iu
sed -i "s#^ExecStart=[^ ]*#ExecStart=$HOME/.webterm/python/bin/python3#" ~/.config/systemd/user/webterm-agent.service
systemctl --user daemon-reload && systemctl --user restart webterm-agent
```

or **cron** (no systemd --user):

```sh
crontab -l | sed "s#^\(@reboot\|\* \* \* \* \*\) [^ ]*python3[^ ]* #\1 $HOME/.webterm/python/bin/python3 #" | crontab -
~/.webterm/python/bin/python3 ~/.webterm/ptyd.py start
```

Check: `~/.webterm/python/bin/python3 ~/.webterm/ptyd.py status`. In WebTerm the Files panel lists
again, and the **Python < 3.6** mark disappears at the agent's next connect. Re-running a fresh
install command from the host card with `sh -s -- --portable-python` does all of the above by
itself (it downloads through the gateway and rewrites the unit or cron lines).

**Agent OS support.** The agent is Linux-first: the core (sessions, files, port-forwards, serial)
runs on any Linux with **Python ≥ 3.6** (system or portable) and **tmux**. Everything else
**degrades cleanly** by capability rather than failing:

| Feature | Needs | Elsewhere |
|---|---|---|
| Pending-updates badge + "upgrade in a terminal" | `apt-get`, `dnf`, `zypper`, `checkupdates` (pacman) or `apk` | none of these → no badge, feature hidden |
| Database connections (Toolbox) | the DB client on the host (`psql` / `mysql` / `mongosh` / `clickhouse-client` / `redis-cli`) | client missing → a clear "not installed" message |
| Services panel | `systemctl` (systemd) | non-systemd → "systemctl not available" |
| Listening ports (Diagnostics) | `ss` (iproute2) | absent → a clear "ss (iproute2) is not available" message |
| Metrics / network diagnostics | `/proc`, `/sys`, `ip` | partial on non-Linux |

So the full feature set is a **systemd distro** (Debian/Ubuntu, Fedora/RHEL, openSUSE, Arch) — pending-updates detection also covers Alpine (`apk`); on a non-systemd system, a BSD or
a minimal container the terminal and files still work and the rest simply doesn't appear — nothing
crashes. Windows hosts are not supported (use SSH to a Linux jump host instead). The "upgrade in a
terminal" action runs as the agent's user: as root it upgrades directly, otherwise it uses
passwordless sudo if available, and if neither applies it prints the exact command to run yourself
(the default dedicated `webterm` user has no sudo).

The install link itself is hardened: it is **single-use**, expires after a
**configurable TTL** (default 1 hour, 5 min–30 days — set it when creating the
host, renewable from the host card), and can additionally require an **install
password** (letters/digits/`._-`), sent as a header by the one-liner — never in
the URL — hashed at rest and rate-limited against guessing. Both options exist
for group enrollment tokens too. A link that was created but **never used** shows
a badge on the host card, so a forgotten (or leaked) one-liner gets noticed.

### The dedicated user cannot `sudo` — decide what it may do

The recommended install (`… | sudo sh`, choice 1) runs the agent as a dedicated `webterm` user,
which the installer creates with `useradd -m -s /bin/bash webterm`. That user has **no password and no sudo**, which is the
whole point: whoever gets past the login gets that user's access and nothing more. It also
means your first `sudo apt install` in a session fails with *"Sorry, try again"* — sudo is
asking for a password the account does not have.

Grant it deliberately, from a root shell on that host. Three shapes, most restrictive first:

```sh
# 1. Narrow — only the commands you actually need. Best ratio: a compromised gateway
#    gets those commands, not the machine.
sudo tee /etc/sudoers.d/webterm >/dev/null <<'EOF'
webterm ALL=(root) NOPASSWD: /usr/bin/systemctl restart nginx, /usr/bin/journalctl
EOF
sudo chmod 440 /etc/sudoers.d/webterm && sudo visudo -c

# 2. Full sudo, password required — you type it, an attacker with your session cookie
#    cannot become root without it. Use this if you administer the host from WebTerm.
sudo passwd webterm
sudo usermod -aG sudo webterm        # RHEL/Fedora: -aG wheel

# 3. Full sudo, no password — convenient, and gives up most of what the dedicated user
#    bought you: the agent is root again in practice.
echo 'webterm ALL=(ALL) NOPASSWD:ALL' | sudo tee /etc/sudoers.d/webterm
sudo chmod 440 /etc/sudoers.d/webterm
```

Option 2 is worth understanding rather than copying: the password is typed into a WebTerm
terminal. It is **not** written to the transcript — input is never recorded, precisely so
prompts with echo off do not leak — but it is still a password travelling through the
gateway. If that is the wrong trade for a given host, use option 1.

Serial consoles need one more group, since `/dev/ttyUSB*` is not world-readable:

```sh
sudo usermod -aG dialout webterm     # some distros: uucp
```

Group changes apply to **new** sessions; close the tab and open a new one.

### Removing the agent from a host

```sh
python3 ~/.webterm/ptyd.py uninstall        # asks first; -y to skip
```

It stops the agent and its supervision, kills the WebTerm tmux server (sessions on that host
end) and deletes `~/.webterm`. It does **not** remove the host from WebTerm — it tells the
gateway it is gone, and the host list shows *agent removed on the server* with a button to
remove it. Two reasons: you may only be reinstalling, in which case the notice clears by
itself when the agent reconnects; and deleting the host takes its name, forwards and session
links with it, so that decision stays with someone signed in rather than with whoever has a
shell on the machine.

## Commands (Makefile)

```sh
make help      # full list
make up        # build + start (dev)    make logs-app  # gateway logs
make down      # stop                   make token     # the setup token
make restart   # restart gateway        make backup    # data backup to ./backups
make update    # git pull + rebuild     make test      # the test suite
make deploy    # production (image)     make pull      # pull the latest image
#                                        (backup needs WEBTERM_BACKUP_PASSPHRASE)
```

## Encryption at rest

Since 3.8 the data volume can be **protected by a master key kept outside it**. The vault key that
encrypts the stored credentials (agent tokens, SSH passwords and keys, TOTP secrets, SMTP and cloud
credentials, the agents' CA key) is then itself wrapped by that master key in `keys.wtk`, and every
backup or snapshot the gateway writes is an encrypted `WTS1` container that cannot be opened
without it. A copy of the volume alone no longer gives the credentials away.

Limits, stated plainly: the SQLite database file and its WAL are not encrypted yet (metadata
such as host names, users and the audit log stay readable in the volume; whole-file encryption
with SQLCipher is planned for a later release), and session recordings are encrypted only once you
opt in ([Encrypting session recordings](#encrypting-session-recordings)). Encryption at rest
protects **copies**: of the volume, of a backup, of a disk without the key file. It does not
protect against a compromised running gateway or root on the live host, which can read the key
and everything it opens; and a key file on the same disk does not protect a copy of the whole
disk or VM (keep the key off that host if you need that). The agent signing key
(`agent-signing.key`), `vapid.key` and `setup-token` stay plain files in the volume; the signing
key travels inside the encrypted container of every backup.
What each System health alarm means and what to do:
[RUNBOOK → Encryption at rest](RUNBOOK.md#encryption-at-rest-alarms-and-what-to-do).
The rule this follows is
[INV-14](design/INVARIANTS.md#inv-14); the design is in
[design/ENCRYPTION-AT-REST.md](design/ENCRYPTION-AT-REST.md).

Three states, shown in **Settings → System health → Encryption at rest**:

| State | When | What it means |
|---|---|---|
| protected | a key file outside the volume (`WEBTERM_MASTER_KEY_FILE`) | the intended setup |
| reduced | `WEBTERM_KEY_IN_VOLUME=1` | the key is in the volume next to the data: a copy of the volume includes it (test setups) |
| legacy | an installation from before 3.8 with no key configured | exactly as 3.7: the vault key is `data/secret` in the volume |

**New installations.** `install.sh` (and `setup.sh` on the Caddy path) create the key file
`secrets/master-key/master.key` (32 random bytes, base64; directory 0700 and file 0400, both owned
by uid 10001, the app's user) and set `WEBTERM_MASTER_KEY_FILE=/run/webterm-key/master.key`; the
compose file mounts `secrets/master-key/` read-only at `/run/webterm-key`. **Copy the key off the
machine right away** (a password manager is fine): without it, this installation and every backup
it makes cannot be opened. A new, empty volume does not start without a key at all; the log says
`boot refused: no-source`.

**Upgraded installations do not change** until you opt in: with no key configured, a 3.7 volume
boots exactly as before (`upgrade.sh` never creates a key). To turn protection on:

1. Upgrade to 3.8 first and check it is healthy. No 3.7 process may run against the volume.
2. Download a backup (Settings → Backup). It is in the old format and holds the old vault key.
3. Create the key file and keep a copy off the machine:
   ```sh
   cd /opt/webterm
   sudo install -d -m 0700 -o 10001 -g 10001 secrets/master-key
   head -c 32 /dev/urandom | base64 | sudo install -m 0400 -o 10001 -g 10001 /dev/stdin secrets/master-key/master.key
   sudo cat secrets/master-key/master.key     # → your password manager / recovery kit
   ```
   The file must be owned by 10001 and not readable by group or others: the gateway refuses a key
   file with a looser mode (`bad-mode`) or another owner (`bad-owner`). Docker keeps the host
   owner and mode on the bind mount.
4. Add `WEBTERM_MASTER_KEY_FILE=/run/webterm-key/master.key` to `.env` and recreate the app with the
   checked path: `cd /opt/webterm && sudo ./deploy.sh` (it renders the compose plan, checks the image
   and the `/data` mount, and starts exactly that plan; never `docker compose up` the app by hand).
5. Verify: the log shows `encryption at rest: protected (key source file) — migrated from 3.7 on
   this boot`; System health shows *Encryption at rest is on*; `docker exec webterm-app-1 ls /data`
   lists `keys.wtk` and no longer `secret`. Every stored credential still works (the old key became
   `FK_legacy` inside `keys.wtk`; new values are written under a new key).

The migration first proves the old key on the database: **at least one stored encrypted value must
decrypt with it** (the project's rule; one value is enough, the others are not checked one by
one). If the database holds encrypted values and none decrypts, the old key belongs to another
installation and the boot is refused (`legacy-key-unproven`) before anything is written; a
database with no encrypted value at all is migrated as is. A restore staged
before the restart is applied first, then migrated. If the database's WAL was not checkpointed
(an unclean stop), it refuses with `legacy-db-wal-pending`: start once without the key, stop
cleanly, then start with it.

**Event publishing (MQTT, 3.9) is held after the migration.** The migration gives the installation a
new installation id, so if event publishing was configured, the next start holds it (nothing is
published, not even a test) until an Owner decides in Settings → Alert delivery → Event publishing
whether this instance replaces the original or is a separate copy. Choose *replaces* for an
in-place migration; System health shows `alerts.mqtt` until then.

<a id="going-back-to-37"></a>
**Going back to 3.7.** After the migration there is **no way back to 3.7 on the same volume**. A
3.7 image finds no `data/secret`; it refuses when hosts with stored credentials exist, but on an
installation without any it creates a new `data/secret` and starts with a vault that cannot read
the protected values. 3.8 then refuses the volume (`ambiguous`, *secret next to keys.wtk*) until
that stray file is removed. That is why `deploy.sh`, `rollback.sh` and `upgrade.sh` refuse to start
a pre-3.8 image on a migrated volume. The volume they check is the one compose will actually mount
at `/data` (read from `docker compose config --format json`: a named volume with its project prefix);
they refuse when `WEBTERM_VOLUME` names another volume, when the
existing app container mounts something else (a remapped volume), when the mount is of any other
kind, or when the config cannot be read, and check the same plan again right before starting.
Only a whole named volume at `/data` can be checked, so for a pre-3.8 image they also refuse a
**bind mount** at `/data` (a host directory listed by the script need not be what the Docker daemon
mounts: an installation that keeps its data in a bind-mounted directory goes back to 3.7 only by
restoring the pre-migration backup), `volume.subpath`, a volume whose `driver_opts` set `device`
or `o: bind`, `consistency` and a read-only `/data`. The image is checked by its ID: if a pull
re-points the tag between the check and the start, they refuse and ask you to run them again. The
compose configuration is rendered **once**, with the checked image ID, into a private
`.wt-plan.*` file in the install directory (mode 0600, removed when the script ends); the check
and the start (`docker compose -p <project> -f <that file> up -d --pull never --no-build`) use
exactly that file, and `.env` keeps the tag or digest. A compose file in which `WEBTERM_IMAGE`
changes anything other than the `app` image (for example a mount path built from it), or whose
`app` image does not come from `WEBTERM_IMAGE`, is refused for any version; so is an `app` service
with `build:` or a `pull_policy` other than `missing`/`never`. `deploy.sh` also confirms that the
started container runs the checked image ID, and `upgrade.sh` installs a pre-3.8 version only by
digest. A
custom `WEBTERM_DATA_DIR` (anything but `/data`, in the compose environment or the image) is not
supported by the downgrade guard and is refused for a pre-3.8 image. An
image without a version label counts as of an unknown version, which is refused on a migrated
volume; a locally built 3.8 image can be declared for one run with `WEBTERM_IMAGE_ERA=3.8 ./deploy.sh
…` (never put it in `.env`).

**The only way back after the migration** is the backup taken **before** it (step 2, or the
`.tar.gz.enc` that `upgrade.sh` made before installing 3.8, in `/var/backups/webterm`), restored
into a **new volume** with the **3.8 kit's** `scripts/restore.sh`. The alternative is to stay on
3.8 and fix forward (`./deploy.sh <a 3.8.x version>`). `rollback.sh` and `upgrade.sh <3.7.x>`
refuse on the migrated volume and change nothing, and `upgrade.sh` never syncs an older host kit
over the 3.8 one there. The 3.8 `restore.sh` checks and stages the archive with the gateway's own
code, so the new volume is served by the 3.8 image (without a key, in legacy mode) during the
restore, and only then switched to 3.7. Everything goes through `./deploy.sh` (never `docker
compose up` by hand), and the migrated volume is never touched:

```sh
cd /opt/webterm && sudo docker compose -f docker-compose.prod.yml stop   # keep the migrated install as it is
sudo cp -a /opt/webterm /opt/webterm37 && cd /opt/webterm37               # new directory = new compose project = new volume
sudo rm -f .deploy.lock .prev-image .prev-image-tag secrets/master-key/master.key
sudo sed -i '/^WEBTERM_MASTER_KEY_FILE=/d' .env                           # no key: the new volume stays pre-3.8
sudo docker volume create webterm37_webterm-data   # exists → deploy.sh does not create a master key for it
sudo ./deploy.sh ghcr.io/sm26449/webterm@sha256:<3.7.x digest>   # 1. a fresh 3.7 install on the new volume
sudo ./deploy.sh ghcr.io/sm26449/webterm@sha256:<3.8.x digest>   # 2. 3.8 in legacy mode (no key) for the restore
sudo WEBTERM_VOLUME=webterm37_webterm-data WEBTERM_BACKUP_PASSPHRASE=… \
     scripts/restore.sh /var/backups/webterm/<pre-migration archive>.tar.gz.enc   # 3. checked, staged, applied at boot
sudo ./deploy.sh ghcr.io/sm26449/webterm@sha256:<3.7.x digest>   # 4. back on 3.7 with the restored data
```

Step 1 exists because 3.8 does not start on an empty volume without a key, and step 2 because
`restore.sh` runs the restore checks with the app image (`app.hostops`), which 3.7 does not have.
The guard lets 3.7 start in step 4 because the new volume holds no `keys.wtk`. Use the 3.8 kit in
`/opt/webterm37` (`./deploy.sh <digest>`), not `upgrade.sh <3.7.x>`, while you stay on 3.7. The new
directory also gets new Traefik certificates (a new `traefik-acme` volume), and the host timers
(backup, host health) still belong to `/opt/webterm`: point them at the new directory (`WEBTERM_VOLUME`
in `/etc/default/webterm-backup`, the units' `WorkingDirectory`) or re-run the installer there. Remove the old,
migrated volume only once you no longer need it. This path was rehearsed end to end on a
throwaway copy: 3.7.1 → 3.8 legacy → opt-in → refused rollback → the four steps above. Older
backups (`*.wtsnap`, `pre-restore-*.wtsnap.keep`, and any off-host copy made before the migration)
still contain the old vault key in clear; System health counts them, and lists the off-host
archives at the configured destination whose names date from before the migration (by name only,
nothing is downloaded). Scheduled `.wtsnap` files
expire after 7 days; delete the `.keep` files once you no longer need them.

**When the gateway refuses to start**, the log has one line `boot refused: <reason> (<name>)`, with
no key material:

| Reason | Meaning |
|---|---|
| `wrong-key` | the key file is not the one this volume was protected with |
| `missing`, `no-source` | no key file where it is configured, or none at all on a protected volume |
| `bad-mode`, `bad-owner`, `symlink`, `key-in-data-dir` | the key file's permissions or location (see step 3) |
| `legacy-key-unproven` | `data/secret` does not decrypt this database (a mixed or foreign volume) |
| `locked` | another process holds the data directory (a second gateway, or `app.admin vacuum`) |
| `ambiguous` | the volume mixes old and new key files (for example a 3.7 image was started on a migrated volume and created a new `data/secret`) |
| `conflict`, `bad-value` | more than one key source is set (`WEBTERM_MASTER_KEY_FILE`, `WEBTERM_MASTER_KEY`, `WEBTERM_KEY_IN_VOLUME`), a key file is configured next to an in-volume `/data/master.key`, or `WEBTERM_KEY_IN_VOLUME` is not `0`/`1` |
| `bad-encoding`, `unreadable` | the key file is not base64 of 32 bytes, or cannot be read |
| anything else (`manifest-invalid`, `staged-restore-incomplete`, `io-error`…) | the volume or a staged restore is not in a state the boot can prove; the log line says what to do. Do not edit the data directory by hand |

The gateway never falls back to another key. The recovery commands (`python3 -m app.admin
passwd`, `promote`, `disable-2fa`…) still run with the gateway up, as before: they change only
database rows and never touch the keys; only `vacuum` needs the gateway stopped
([RUNBOOK §5](RUNBOOK.md#5-locked-out-of-your-own-account)). Rotating the master key is not
exposed as a command yet.

### Encrypting session recordings

Session recordings (the `.out` / `.cast` files under `/data/transcripts`) stay plaintext until you
turn on `WEBTERM_TX_RECORDINGS=1`. With it, each recording is encrypted with its own key, the
existing plaintext recordings are migrated in the background, and **Erase** removes a recording
for good: the erasure is written to a journal (`/data/erasures.wtj`) whose head is copied to your
off-host destination, so a later restore of an older backup cannot bring the recording back. It is
an opt-in because it changes what a restore may give back, and because it needs the checks below.

**Before you enable it** (all of them):

1. **The volume is protected**: System health → *Encryption at rest is on* (the steps above). The
   flag is refused on a legacy volume (`WEBTERM_TX_RECORDINGS=1 needs a protected volume`).
2. **An SFTP or FTPS off-host destination** is configured in Settings → Backup → *Cloud copy
   (off-host)*, and *Upload now* succeeds. The erasure journal is attested only there: Google Drive and Dropbox
   cannot hold the attestation yet (System health then reports every erasure as *not attested*,
   and an erasure survives restores on this volume only).
3. **A fresh backup** taken right before, with the flag still off:
   `cd /opt/webterm && sudo WEBTERM_BACKUP_PASSPHRASE=… scripts/backup.sh`. It is the way back if
   you change your mind (restore it with the flag off).
4. **Free disk** at least the size of the recordings, since the migration writes each encrypted copy
   before it deletes the plaintext:
   ```sh
   V=$(sudo docker volume inspect webterm_webterm-data -f '{{.Mountpoint}}')
   sudo du -sh "$V/transcripts"; df -h "$V"
   ```

**Enable:** add `WEBTERM_TX_RECORDINGS=1` to `.env` and run `cd /opt/webterm && sudo ./deploy.sh`
(both compose files pass the variable through; empty means off). Never start the app with `docker
compose up` by hand.

**Verify:**

- The log has no `WEBTERM_TX_RECORDINGS=1 refused: …` line (`sudo docker logs webterm-app-1 2>&1 |
  grep -i recordings`); a refusal names the reason (no master key, the journal or the migration not
  ready) and the app does not start until you fix it or remove the flag.
- System health → **crypto.migration**: *Migrating recordings to encrypted storage: N of M done*,
  then *Every recording is encrypted*. **crypto.erasure**: *Erased recordings are journalled and
  attested off-host*; after the first erasure, a warning *Erasure n is not attested on …* means the
  destination did not accept or read back the journal yet (it is retried with backoff). Every
  other message, and what to do about it:
  [RUNBOOK → Encryption at rest](RUNBOOK.md#encryption-at-rest-alarms-and-what-to-do).

**Disk.** Encrypted recordings take about the size of a gzip of their plaintext on the volume and
in every backup (compression is on by default); with `WEBTERM_TX_COMPRESS=0` they take their full
plaintext size. Recordings never shrink a backup: each host archive and each in-app snapshot with
transcripts carries all of them, so size `WEBTERM_BACKUP_KEEP` accordingly
([Backup sizes and disk space](#backup-sizes-and-disk-space)).

**Compression.** Encrypted recordings are compressed before they are encrypted (terminal output
usually shrinks 10–15×), so the volume and the backups stay close to the size of a gzip of the
plaintext. Recordings encrypted by 3.8 rc5 or earlier are rewritten in the background, a few
hundred MB per minute, and replay the same bytes afterwards; System health → **crypto.migration**
shows *Compressing encrypted recordings: n done, m left* until it is finished. Compressed sizes
depend on the content, so someone who can both inject text into a session and watch the stored
size of its recording repeatedly could learn something about what was printed next to it (the
design note, §12.11.14, weighs this). To turn compression off, set `WEBTERM_TX_COMPRESS=0`: new
recordings are then written uncompressed and the background rewrite stops; both forms stay
readable.

**The Owner panel.** **Settings → Backup → Encryption at rest** shows the volume's protection
state, whether recordings are encrypted, the migration and recompaction progress and the
encryption alarms, and holds every Owner action below. Each one asks for a confirmation (a typed
one for anything that cannot be undone) and then a fresh second factor (passkey, authenticator
code or SSO); each is audited and most send a security e-mail. Accounts without the Owner role do
not see the panel. The same actions exist as API routes (listed in
[design/ROLES-AND-SSH.md](design/ROLES-AND-SSH.md), Appendix A) for automation.

**Failed migrations.** A file that cannot be converted keeps its plaintext and is named (first 8
characters of the session) in System health and in the panel's *Failed migrations* list. An Owner
can **Retry** it (the file now under that name is converted) or **Discard** it (the plaintext is
deleted and the session erased; typed confirmation: the first 8 characters of the session id).

**Erase, quarantine and recovery** (Owner only, fresh second factor, audited, a security e-mail):

- **Erase permanently**, on a closed session in the host's session list or in the replay player
  (shown only for an encrypted recording; typed confirmation: the first 8 characters of the session
  id), erases the recording on this volume at once. The message says whether the destination has
  attested the erasure yet.
- After a restore that cannot prove which erasures happened since the backup, the restored
  recordings are **quarantined** (System health: *Erasures after the backup of … cannot be
  proven*). The janitor lifts the quarantine by itself once the destination proves the history.
  Until then the panel's *Quarantine* list shows them: **Recover** (typed confirmation: the backup
  date) opens one for Owners only, its download is an audited read, and **Release** or
  **Quarantine again** close it.
- If the destination holds an erasure journal that cannot be verified, or two journals disagree
  (*Two erasure journals disagree*, critical), every recording stays quarantined until an Owner
  resolves it in the panel: *Erasure journal conflict* → **Adopt this branch** (typed: the entry
  number and the first 16 characters of its MAC) adopts the branch that holds every erasure seen,
  or *Erasure proof destinations* → **Retire** (typed: the destination name) drops a destination
  that is gone for good (its erasures are kept). A second server of the same installation that
  shares the destination (for example an old copy still running) picks up the newer server's
  erasures on its next janitor pass.

The design and the exact rules are in
[design/ENCRYPTION-AT-REST.md §12.11](design/ENCRYPTION-AT-REST.md) and
[INV-14](design/INVARIANTS.md#inv-14).

## Backup

Everything that matters is in the `webterm-data` volume (`/data`): `webterm.db`,
`transcripts/`, `secret`, and `agent-signing.key` — the last being the one artefact whose
loss is irreversible: without it the fleet can never be updated again.

**On a protected volume (3.8, encryption at rest)** `secret` is replaced by `keys.wtk`, and the
host scripts hand the work to the gateway's own code, run in the app image
(`python3 -m app.hostops`): no `tar` and no file swap in the shell.

- `scripts/backup.sh` writes `webterm-<date>.wtbk`: the same encrypted container as a download from
  Settings → Backup (a portable `WTS1` inside the passphrase layer), produced by the gateway's
  protected writer — it walks the volume through file descriptors and never picks up a file that is
  a hard link to a key. The passphrase (`WEBTERM_BACKUP_PASSPHRASE`) is **mandatory** here, and the
  archive never holds the master key (neither `secrets/master-key/master.key` nor, with
  `WEBTERM_KEY_IN_VOLUME=1`, `/data/master.key`). With the app running the backup runs inside it;
  with the app stopped it runs in a fresh container with no network and the key directory mounted
  read-only. The archive is checked with the restore code before it appears under its final name.
- `scripts/restore.sh <archive>` makes one private copy of the archive, checks it with the
  gateway's restore code and the master key this installation is configured with (refusing
  before the app is stopped, with the key id the archive needs), stops the app, and **stages** the
  archive with the gateway's staging code under the data directory's own lock. A lock held by
  anything else, or another container on the volume, is refused before anything changes. The app's
  next boot applies the staged set with its resumable journal. `.lock` and an in-volume
  `master.key` are never moved. A pre-3.8 archive (`.tar.gz[.enc]`, with `data/secret`) restores
  onto a protected volume only with `--legacy-import`, which wraps its vault key under the master
  key. A protected archive does not restore onto a pre-3.8 volume: configure the key and let 3.8
  migrate the volume first.
- A master key given as a value (`WEBTERM_MASTER_KEY`) is never copied by the host scripts: they
  work with a key file only (or run inside the running app).
- A pre-3.8 archive is checked only by the gateway's code, before the app is stopped: with
  `--legacy-import` through the same strict reader that stages it, and on either kind of volume
  its `secret` must decrypt at least one encrypted value of the archive's own database (an archive
  with no encrypted value passes). A valid database packed with another installation's 32-byte
  `secret` is refused.
- The staging step ends in one of three ways: **committed** (the restore flag is published and
  flushed to disk; the app is started and applies it), **refused before any change** (the app is
  started on the old data), or **uncertain** — an I/O error after the volume began to change, such
  as a failed flush after the flag was renamed. Then the app is **left stopped** and the script
  prints the recovery steps: fix the disk problem, start the app (its boot applies a complete
  staged set and ignores an incomplete one), and restore again if needed.
- `deploy.sh`, `rollback.sh`, `upgrade.sh`, `backup.sh` and `restore.sh` take one lock for the
  whole run (`.deploy.lock` in the install directory, `flock`): a second one started meanwhile —
  a nightly backup during an upgrade, two deploys — is refused, not queued. A script started by
  another one (the backup inside `upgrade.sh`, the automatic rollback inside `deploy.sh`) shares
  its lock. The lock belongs to the install directory, not to the volume: manage each data volume
  from **one kit only**, in its canonical directory (`/opt/webterm` for a standard install), and
  never run a copy of the scripts from another directory, or `docker compose up` by hand, against
  the same volume.
- A host-script backup is published only once it is complete: written to a unique temporary file,
  flushed, linked to exactly its final name (never over an existing archive, never into a
  directory of that name), and the directory flushed.
- With encrypted recordings on and the app running, `backup.sh` never reads the live volume: it
  asks the gateway over a local control socket (`/data/.ctl/backup.sock`, root or the app user
  only), which takes the same consistent snapshot as an in-app backup and hands it over once
  verified. If the socket is unavailable (System health, *Host live backup socket*) the run is
  refused; a backup with the app stopped does not need it.
- Rotation keeps the newest `WEBTERM_BACKUP_KEEP` archives (default 14) and deletes the older
  ones by exact path, so a backup directory whose name has spaces or quotes is safe. The value
  must be a whole number of at least 1: anything else (`0`, `two`, empty after a typo) is refused
  before anything is written, because it used to make the rotation delete every archive.

<a id="backup-sizes-and-disk-space"></a>
### Backup sizes and disk space

- **Each host archive is a full copy** of the volume (database, keys, recordings). Budget
  `WEBTERM_BACKUP_KEEP` × the archive size in `WEBTERM_BACKUP_DIR`, ideally on another disk than
  the data volume. On a protected volume, **backup sets** (below) store each sealed recording once
  instead, so a night copies only the recordings that are new.
- **Recordings dominate the size.** Encrypted recordings are compressed before encryption, so an
  archive is close to a gzip of the plaintext (terminal output usually shrinks 10–15×); without
  compression (`WEBTERM_TX_COMPRESS=0`), or with recordings encrypted by an early 3.8 build that the
  background rewrite has not reached yet, it is about the plaintext size. Measure yours with
  `sudo du -sh "$(sudo docker volume inspect webterm_webterm-data -f '{{.Mountpoint}}')/transcripts"`.
- **A free-space reserve is always kept**: backups and restores leave at least
  **max(1 GiB, 5 % of the filesystem)** free for the gateway (the recording migration and the
  background compression check their own need instead: twice the plaintext recording, or once the
  encrypted one, plus 64 MiB; when that is not free they skip the recording with an error in
  System health). Before it writes, `backup.sh`
  counts the archive, its work copy and the database copy on the disks where each will live, and
  refuses with the sizes when that would cross the reserve; `restore.sh` also counts the safety
  copy of the current data and refuses before it stops the app; the boot checks the space again
  before it applies a staged restore (the old data stays). A writer that would cross the reserve
  while running stops and removes its partial files.
- **Scratch is on the data volume**, in `/data/backups/.work` (private, one directory per
  operation, removed at the end, and swept at boot and before each operation), never in `/tmp`
  or in memory. A backup therefore temporarily needs about one archive's worth of space on the data
  volume too.
- **In-app downloads and off-host uploads** of a protected volume are built in memory and limited
  to 512 MiB, the restore upload limit; a larger one is refused while it is produced
  (*exceeds a safety limit*). Leave the transcripts out of it, or use `scripts/backup.sh`. Scheduled
  in-app snapshots (`.wts`) are written to `/data/backups` as a stream and kept 7 days.
- **A single file of 8 GiB or more** (a very large database) cannot be held by the archive format
  and is refused at once, with its name.

<a id="backup-sets"></a>
### Backup sets (incremental host backups, 3.9.x)

A full archive every night copies every recording again, though a sealed recording never changes.
A **backup set** stores each sealed recording once, encrypted under the backup passphrase, and each
night adds one small **index** naming the database, the keys file and the recordings of that night.
Design: [ENCRYPTION-AT-REST.md §12.10.2](design/ENCRYPTION-AT-REST.md#12102-incremental-host-backups-backup-sets-wtbs1-39x).

**Enable it** (protected volumes only; the default stays one archive per night): add
`WEBTERM_BACKUP_LAYOUT=set` to `/etc/default/webterm-backup`. The next nightly run creates
`sets/set-<id>/` in `WEBTERM_BACKUP_DIR`; `WEBTERM_BACKUP_KEEP` then counts indexes, not archives.
`WEBTERM_BACKUP_DIR` must be given as an absolute path with no symlink anywhere in it (write the
real path, not one through a linked folder); the directory itself must be root's and not writable by
group or others, and every directory above it root's and not writable by group or others (a sticky
folder like `/tmp` is fine). The same holds for the state directory. These checks run before the
script creates, re-modes or reads anything in either place, and they apply whenever
`WEBTERM_BACKUP_LAYOUT=set` is configured, also on a night that falls back to one archive (below):
an unsafe path is refused rather than used for the fallback. A run
falls back to one archive, and says why in its log and in System health, when:

- an off-host destination is configured (`WEBTERM_BACKUP_RSYNC`, `_FTPS`, `_REMOTE`): sets are local only;
- the app image predates backup sets (it has no `hostops capabilities`);
- the app runs and its control socket directory (`/data/.ctl`) cannot be mounted on its own (a
  volume driver other than `local`).

How it runs: the set writer is a container on the app image with **no network, no master key and
no data volume**. With the app running it gets only `/data/.ctl` (read-only) and asks the gateway,
over the control socket, for the database snapshot and for each new recording; with the app stopped
it reads the volume like the stopped single-file backup. The backup passphrase reaches these
containers as a read-only mounted file, never as an environment variable.

Who owns what: `WEBTERM_BACKUP_DIR` stays root's (`0700`) and keeps the single archives; only its
`sets/` subdirectory belongs to the app's user. The state directory (`WEBTERM_BACKUP_STATE_DIR`,
default `/var/lib/webterm/backup-state`) is root's too, with an app-user `set/` inside it for
`evidence.json` and `verify.json`. It must be a real directory apart from the backup directory
(neither inside the other): a copy or a restore of the backup directory must not carry the
evidence with it. The script refuses, before writing anything, a backup directory that is not
root's, a symlink in either place, or overlapping directories.

The single archives already in the directory are rotated away only once the set has passed its
whole-set restore test and that test's known-good index is still kept: until then they stay as your
fallback.

**The whole-set restore test.** `webterm-backup-verify.timer` checks each day whether the last
successful test is older than `WEBTERM_BACKUP_DEEP_DAYS` (default 7); if so it builds a restore bundle
for every index, newest first, and checks each with the gateway's restore code (read-only). Without
set mode, or before the first set exists, the timer does nothing at all (no container, no status).
While the nightly backup or an upgrade holds the installation's lock it skips that day. The nightly
backup runs the same test first when it is due. The result has its own line in System health
(*Backup set restore test*): failed is critical, skipped is a warning, no passing test for more than
8 days is overdue. A test that is due and does not pass also turns the nightly backup's status to a
warning until it passes. Run it by hand with `sudo /opt/webterm/scripts/backup.sh --verify-set`.

**Older app images.** The host scripts give the backup passphrase to their helper containers only
as a read-only mounted file (under `/run/webterm-backup`), never as an environment variable. An app
image older than these scripts (3.9.2 or earlier, for instance after `rollback.sh`) cannot read it:
with the app stopped, `backup.sh` refuses, and `restore.sh` always refuses, before anything is
stopped or changed. Start the app (a backup then runs inside it), run the scripts that came with
that image (`scripts/backup.sh.bak` / `restore.sh.bak` after `upgrade.sh`), or upgrade the image.

The timer comes with new installs and is installed by `host-health.sh --install`, which `upgrade.sh`
runs, so an upgraded host gets it with the upgrade. To install it by hand on an existing host:
`sudo /opt/webterm/scripts/host-health.sh --install` (System health lists it under the host timers
until it is active).

**Restore** an index like an archive: `sudo /opt/webterm/scripts/restore.sh
/var/backups/webterm/sets/set-<id>/idx-<seq>-<run>.wtbi` (`--verify` for a test). The script first
builds one restore bundle from the index, without any key and with the set read-only, takes it into
its root-only private directory (refusing anything but a plain file), then checks and stages that
bundle exactly as it does a `.wtbk`. An app image
older than backup sets refuses, before anything changes. For a copy of a set on read-only media,
add `--unlocked-copy`.

**When retention stops ("doubt").** Nothing old is ever deleted while the set cannot prove what an
index needs. The nightly status turns to a warning (*retention held*) and names the doubt:

- a **clearable** doubt (an index that did not read back, an object that failed its check) clears
  on its own once a later run or the restore test proves it;
- a **pinned** doubt does not clear on its own: an index that was committed and is now missing or
  unreadable. The set keeps every older index and object until you decide. If you know the index is
  gone for good (a disk fault, a file deleted by hand), acknowledge it:
  `sudo /opt/webterm/scripts/backup.sh --set-gc --accept-loss <seq>` (the sequence number from the
  warning; repeat `--accept-loss` for several). Space is then recovered under the same rules as a
  nightly run. `--set-gc` without `--accept-loss` only recovers space, and only for sets of this
  installation.

**Retiring an old set.** A new set starts after a key rotation or when the old one cannot be
continued; the old one stays until you retire it:
`sudo /opt/webterm/scripts/backup.sh --retire-set <set-id>`. It refuses the set the current
passphrase opens (`--force-opens`) and a set committed to in the last 30 days (`--force-recent`).
Make sure a newer set has a passing restore test first.

**Recovery.** A run that stopped mid-way (power loss, `kill -9`) leaves only temporary files under
the set's `.tmp/`; the next run inspects the set, repairs what it can prove and continues. Helper
containers are named `webterm-bk-<volume>-<pid>-…`: the script removes its own when it exits or is
stopped, and the next run removes any left by a run that was killed, so none keeps the set locked.
A run whose outcome is uncertain says so (exit 4, recorded as an error): the next run re-inspects.
backup.sh exits 0 when it committed (warnings go to System health), 1 when it refused, 2 on a usage
error. A set GC that could not run is a warning. Three runs in a row that could
not finish within the gateway's pin budget raise a warning: back up once with the app stopped, or go
back to `WEBTERM_BACKUP_LAYOUT=single`. Setting the layout back to `single` never touches an
existing set; its indexes stay restorable.

Pre-3.8 volumes are archived as before (`webterm-<date>.tar.gz[.enc]`), and their archives are
staged through the same gateway code (with the key proof above, and the same atomic, flushed
publication of the staged set and its flag); otherwise a 3.7 → 3.7 restore keeps 3.7's behaviour.

The data directory holds two empty lock files the gateway creates: `.lock` and `.maint.lock`,
both `0600` and owned by the service user (a `.maint.lock` created by a root admin command is
handed to the service user before it is used). Keep the data directory itself closed to other
local users (`0750` or stricter): a user who could open a lock file could hold it and delay a
boot or a restore.

What is **not** in the volume, and therefore not in the archive: the archive's own
passphrase (`/etc/default/webterm-backup`), `/opt/webterm/.env`, and the TLS certificates.
That matters only when you rebuild the machine — and then it matters a great deal, because
the passphrase lives on the machine you are about to wipe. The checklist and the full
rebuild procedure are in [docs/RUNBOOK.md](RUNBOOK.md#what-the-archive-does-not-contain).

`make backup` writes to `./backups`. Set **`WEBTERM_BACKUP_PASSPHRASE`** (in
`/etc/default/webterm-backup` for the scheduled timer) and it writes an encrypted
`.tar.gz.enc` (a `.wtbk` on a protected volume, where the passphrase is required). Without it, an interactive run warns and writes plaintext, but a
**non-interactive run refuses and exits 1** — the archive would contain the vault key
in the clear. That is deliberate; it also means an unconfigured cron job produces
nothing at all. `WEBTERM_BACKUP_ALLOW_PLAINTEXT=1` overrides it, and is not advised.

**From the app (Settings → Backup)** — no server access needed:

- **Download a backup** any time: a crash-consistent DB snapshot (`VACUUM INTO`) +
  the vault key + optionally the transcripts. Because it includes the key (which
  decrypts all credentials), the download is **encrypted with a password you
  choose** (scrypt → AES-256-GCM) — **without the password you cannot restore,
  don't lose it**. On a protected volume it holds `keys.wtk` instead of the vault key, inside an
  encrypted `WTS1` container: restoring it also needs the installation's **master key**, and it is
  limited to 512 MiB ([Backup sizes and disk space](#backup-sizes-and-disk-space)).
- **Automatic backup** daily/weekly, kept 7 days on the server. When it's ready
  you get an in-app notification and can download it (encrypted on download).
- **Restore** from a `.wtbk`: after validation (password + DB integrity), the app
  restarts and replaces the data; a pre-restore snapshot is saved automatically as
  a safety net.

Your job is to move the copies **off-site** — a backup left on the same server
does not protect you from losing the VPS. See [RUNBOOK](RUNBOOK.md).
