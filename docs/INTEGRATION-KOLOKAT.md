# Integration with an external control plane (Kolokat)

**What Kolokat is.** Kolokat is a hosting control plane made by the author of EverShell. It creates
and runs servers (DNS, web and mail) on Proxmox nodes and physical machines, and it deploys
EverShell so that every machine it creates can be reached from the browser. It is not public yet.
It was the first system to use this integration, which is why its name appears on this page and in
examples such as the `kolokat` root folder. **Nothing here is specific to Kolokat:** any control
plane that creates servers can use the same enrollment tokens, host sync, webhook and signed
launch.

How a control plane that creates servers keeps EverShell in step with them. This page describes
what exists today; the parts of the integration that are not built yet are listed at the end, so
nothing here is a promise about them.

The machine-readable description is [`api/integration-openapi.json`](api/integration-openapi.json)
(OpenAPI 3.1: every route, field, error code and the webhook). It is generated from the routes
by `scripts/gen-openapi.py`, and a test fails when the file and the code disagree.

## The flow

1. **Once, by a person.** In EverShell: Settings → Access & automation → Automation tokens →
   tick **enroll**, enter a root folder (for example `kolokat`), create the token. Store the
   `wt_…` value in the control plane's secret store. It expires (1–365 days), so plan the
   rotation.
2. **For each batch of new machines, the control plane asks for an enrollment token.**

   ```sh
   curl -fsS https://webterm.example/api/enroll-tokens \
     -H "Authorization: Bearer wt_…" -H "Content-Type: application/json" \
     -d '{"name": "project-x nodes", "expires_in_minutes": 30, "max_uses": 3,
          "folder": "project-x/nodes"}'
   ```

   The answer carries `install_url` and `install_command` (see
   [AUTOMATION-TOKENS.md](AUTOMATION-TOKENS.md#enrolling-new-machines-scope-enroll) for every
   field and error).
3. **The control plane runs the install on each machine**, through its own agent, as the OS user
   the EverShell agent should run as. With one token for several machines, give each machine its
   id:

   ```sh
   curl -fsS "https://webterm.example/install/group/<token>.sh?external_id=kolokat:node/17" | sh
   ```

   There is no terminal, so the installer asks nothing. Run as root it installs the agent under
   a dedicated user `webterm` (created if missing); add `-s -- --current-user` to keep it as the
   user running the command, or `-s -- --user NAME` for another one.

   For a single machine, put `"external_id"` in step 2 (`max_uses: 1`) and run `install_command`
   unchanged.

   **Name and folder.** The folder is chosen in step 2 (`folder`, under the root) and applies to
   every machine enrolled with that token. The name defaults to the machine's hostname; to choose
   it, send `"host_name"` in step 2 (single machine) or add `&name=node-17` to the install URL
   (one token, several machines). Both can be changed later with the `hosts` scope.
4. **The host appears by itself** in `kolokat/project-x/nodes`, named after the machine's
   hostname, with `external_id` set. People with a role on that folder see it at once.

Running step 3 twice with the same `external_id` answers `409 host.externalIdTaken` and creates
nothing, so a retried job does not leave duplicates.

## Folders

Folders nest with `/`: `kolokat/project-x/nodes` sits under `kolokat/project-x`, which sits under
`kolokat`, and the sidebar shows them as a collapsible tree (since 3.13).

Access follows the scope you bind, not the tree:

- **Folder** (`folder:kolokat/project-x`) covers hosts in exactly that folder, not its subfolders.
  Bindings made before 3.13 keep this meaning.
- **Folder and all subfolders** (`subtree:kolokat/project-x`) covers that folder and everything
  under it, including folders Kolokat creates later. Matching is by whole parts: `kolokat/project-x2`
  is not under `kolokat/project-x`.

For a per-project operator, bind their role to *Folder and all subfolders* on the project folder
(`subtree:kolokat/project-x`). An SSO group mapping can do the same
(`WEBTERM_OIDC_ROLE_MAP="proj-x-ops=operator@subtree:kolokat/project-x"`, or Settings → People &
roles). Only someone who holds those permissions over the whole subtree (at *all hosts*, or through
a subtree binding on that folder or one above it) can grant it.

A workable convention: `<root>/<project>/<kind>` with `kind` one of `hosts`, `nodes`, `servers`.
The token's root folder (`enroll_root`) is matched the same way: a host is "under the root" when its
folder is the root or below it, by whole parts.

## Keeping hosts in step and retiring them

Tick **hosts** as well when creating the token (same root folder). Then:

```sh
# find the host by your id
curl -fsS "https://webterm.example/api/integration/hosts?external_id=kolokat:node/17" \
  -H "Authorization: Bearer wt_…"

# rename it, move it to another project, re-tag it
curl -fsS -X PATCH https://webterm.example/api/integration/hosts/42 \
  -H "Authorization: Bearer wt_…" -H "Content-Type: application/json" \
  -d '{"name": "node-17", "folder": "project-y/nodes", "tags": "proxmox,node",
       "external_url": "https://kolokat.example/nodes/17"}'

# what would retiring do?  then do it
curl -fsS -X DELETE "https://webterm.example/api/integration/hosts/42?dry_run=true" -H "Authorization: Bearer wt_…"
curl -fsS -X DELETE  https://webterm.example/api/integration/hosts/42 -H "Authorization: Bearer wt_…"
```

Every field, answer and refusal is in
[AUTOMATION-TOKENS.md](AUTOMATION-TOKENS.md#keeping-hosts-in-step-scope-hosts). Three refusals
matter for the design of the other side:

- a host marked **Require 2FA** is read-only for a token: it stays in the list with its online
  state, but renaming, moving and retiring it answer `403 host.needs2faNoToken`, and a person
  does that in the browser. Mark only machines you retire rarely and by hand (Proxmox nodes,
  physical servers), **never VMs** your automation creates and destroys, or every teardown stops
  for a person. Set the name, folder and tags you want **before** turning *Require 2FA* on;
- a **crown-jewel** host is invisible to the token, even inside the root folder;
- a host with a **live session** is not retired (`409 host.hasLiveSessions`): retry later. The
  gateway forgets a host only through this `DELETE`: destroying the VM is not enough (the host
  stays offline with its `external_id` taken, so re-enrolling that id answers
  `409 host.externalIdTaken`). Keep retrying until the `DELETE` succeeds, and reconcile: an
  offline host in `GET /api/integration/hosts` whose machine no longer exists on your side should
  be retired;
- the token turns *Require 2FA* on (`"require_2fa": true`), never off.

## SSH and telnet hosts (switches, PDUs, machines without an agent)

Tick **remote** as well when creating the token (same root folder). Then the control plane can
add a device that cannot run the agent, with its credential and its expected SSH host key:

```sh
curl -fsS -X POST https://webterm.example/api/integration/hosts \
  -H "Authorization: Bearer wt_…" -H "Content-Type: application/json" \
  -d '{"connection_type": "ssh", "name": "sw-core-1", "hostname": "10.20.0.2",
       "ssh_username": "admin", "auth_method": "password", "credential": "…",
       "host_key": "ssh-ed25519 AAAAC3Nza…", "folder": "dc1/switches",
       "external_id": "kolokat:switch/2"}'

# rotate the password later (write-only: no route ever returns it)
curl -fsS -X PUT https://webterm.example/api/integration/hosts/57/credential \
  -H "Authorization: Bearer wt_…" -H "Content-Type: application/json" \
  -d '{"credential": "…new…"}'
```

What the other side must know:

- **SSH needs the host key up front.** Send the server's OpenSSH public key line (`ssh-keyscan
  -t ed25519 <ip>` from a trusted network, or the device's own `/etc/ssh/ssh_host_ed25519_key.pub`).
  It is pinned when the host is created; there is no "trust on first connection" for a host a
  token created. If the device is reinstalled and its key changes, EverShell raises the host-key
  alarm and a person reviews it in the browser; the token cannot re-pin. Creation is the only time
  a token pins a key: rotating the credential of an SSH host that has **no** pin yet (for example
  one a person added and nobody has connected to) answers `409 integration.hostKeyUnpinned` until a
  person confirms its key in the browser, and a `host_key` sent with a rotation must equal the pin.
- **Credentials are write-only.** The list and the host show `has_credential: true`, never the
  value. The token can only store a credential (`credential_policy: "stored"`): `ask`, a password
  prompt at connect time, is refused (`400 integration.badCredentialPolicy`), because a prompt on an
  address and key chosen by a stolen token would collect people's passwords. A person sets `ask`
  in the browser.
- **Telnet** (`telnet`, `telnet-jump`) takes an optional login (`ssh_username`) and password, and no
  host key. Telnet sends them in clear on the wire: use it only on a management network.
- **Jump hosts** (`ssh-jump`, `telnet-jump`): the connection leaves from an **agent host under the
  same root folder** (`via_host_id`), on which the token's creator holds `forward.manage`, and
  which is not marked *Require 2FA*. Anything else answers `400 integration.badVia`, also on a
  credential rotation once the jump host has changed (marked *Require 2FA* or moved out).
- *Require 2FA* is a person's decision on these hosts: the token cannot create one with it, set
  it or clear it. It can read a host that has it in the list (as for agent hosts), but never
  changes, re-credentials or retires one.
- With **hosts** on the same token, the list, rename, move and retire calls above also cover the
  SSH and telnet hosts under the root. Retiring one sends `host.retired`; creating one with an
  `external_id` sends `host.enrolled`.

Every field and refusal is in
[AUTOMATION-TOKENS.md](AUTOMATION-TOKENS.md#creating-ssh-and-telnet-hosts-scope-remote).

## Events (webhook)

Set `WEBTERM_INTEGRATION_WEBHOOK_URL` and `WEBTERM_INTEGRATION_WEBHOOK_SECRET` (or
`…_SECRET_FILE`) on the gateway. It then POSTs one JSON event per change. Host events go out
only for hosts that have an `external_id`:

```json
{"id": "5d3c…", "type": "host.offline", "ts": 1797000000,
 "host": {"id": 42, "external_id": "kolokat:node/17", "name": "node-17", "folder": "kolokat/project-y/nodes"}}
```

| `type` | When |
|---|---|
| `host.enrolled` | The install URL created the host (the agent has not connected yet; `name` is a placeholder), or a token with the `remote` scope created an SSH or telnet host. |
| `host.online` | First heartbeat after enrollment, or the host came back. |
| `host.offline` | No heartbeat for 90 seconds, noticed at the next sweep. |
| `host.retired` | The host was deleted, by the token or by a person. |
| `agent.update_failed` | An agent update was refused, by the agent or by the gateway before pushing it. Sent once per host and target version, so a host that keeps reconnecting does not repeat it (a gateway restart may send it once more). |

`agent.update_failed` adds `from_version` (the agent on the host), `to_version` (what the gateway
serves; `null` if it cannot be read) and `reason`, a fixed code: `update_unsigned`,
`update_downgrade`, `update_badcode`, `update_badversion`, `signature_missing`,
`gateway_badversion`, or `unknown` for anything else the agent reports. The agent's own text never
goes out.

### Token expiry

`token.expiring` warns that an automation token (yours, typically) is about to stop working. It
is sent once when the token has 14 days or less left and once more at 3 days or less (a check runs
daily), together with an email alert to the instance's administrators:

```json
{"id": "c41e…", "type": "token.expiring", "ts": 1797000000,
 "token": {"id": 12, "name": "kolokat-prod", "scopes": ["enroll", "hosts"]},
 "expires_at": 1798000000, "days_left": 3}
```

It never carries the token value or its hash. EverShell does not renew tokens and offers no route
to do it with the token itself: a person signs in (password, plus 2FA where required), creates a
new token and gives it to the control plane, then revokes the old one.

### Security events

The gateway also sends the security signals it already alerts on (email, in-app), as typed fields.
They are not new detections, and they are not limited to the token's root folder: an account
change concerns the whole instance. Only `security.host_key_changed` is tied to a host, so it
follows the host rule above (hosts with an `external_id` only).

```json
{"id": "9a1f…", "type": "security.account_changed", "ts": 1797000000,
 "user": {"id": 3, "email": "ana@example.com"}, "ip": "198.51.100.23", "change": "totp_enabled"}
```

| `type` | When | Fields besides `id`, `type`, `ts` |
|---|---|---|
| `security.host_key_changed` | An SSH target offered a different host key than the pinned one; the connection was refused. | `host`, `fingerprint` (the key offered) |
| `security.login_lockout` | An IP was blocked after repeated failed sign-ins (`scope: "ip"`), or an account's sign-in was locked for an hour after repeated wrong passwords (`scope: "account"`). | `scope`, `ip`; `fails` (ip) or `user` (account) |
| `security.new_login` | A successful sign-in from an address never seen for that account (the same rule as the "new login" email). | `user`, `ip`, `browser`, `os` (classified families, never the raw User-Agent) |
| `security.account_changed` | Password, email, 2FA or passkeys changed, or the local password was removed. | `user`, `ip`, `change`: `password_changed`, `email_changed`, `password_email_changed`, `totp_enabled`, `totp_disabled`, `passkey_added`, `passkey_deleted`, `local_password_removed` |
| `security.role_changed` | The account's access changed: a role granted, removed or edited, a time-bound role ended, or SSO changed it. | `user` (the account whose access changed), `ip` (of whoever changed it; absent for expiry), `change`: `access_changed`, `access_expired`, `role_changed_you`, `sso_access_changed` |
| `security.token_created` | An automation token was created. | `user` (who created it), `ip`, `token`: `id`, `name`, `scopes` |
| `security.token_revoked` | An automation token was revoked. | `user` (who revoked it), `token`: `id`, `name` |
| `security.launch_linked` / `security.launch_unlinked` | An account was linked to (or unlinked from) a sign-in from another system. | `user`, `ip` |

`user` is the account id and its sign-in email. No event carries a password, a token value, a
hash, a session id or the raw User-Agent.

Headers: `X-EverShell-Event` (the type), `X-EverShell-Delivery` (the event id, the same on every
retry: use it to ignore duplicates), `X-EverShell-Timestamp` (seconds) and
`X-EverShell-Signature: sha256=<hex>`, the HMAC-SHA256 of `<timestamp>.<raw body>` with the
secret. Verify it over the raw bytes and refuse timestamps older than a few minutes:

```python
want = "sha256=" + hmac.new(secret, ts.encode() + b"." + raw_body, hashlib.sha256).hexdigest()
ok = hmac.compare_digest(want, signature) and abs(time.time() - int(ts)) < 300
```

Delivery: answer any 2xx within 10 seconds. Anything else, a redirect included (redirects are
not followed), is retried after 5 s, 30 s, 2 min and 10 min, then dropped. Events go out one at a
time, so while one is being retried the following ones wait behind it (up to about 13 minutes). Events are sent in order from a queue kept in memory (1000 events, an hour
at most), so a gateway restart loses what was queued, and after a restart the gateway reports
only changes it sees from then on.

**Reconciliation.** Webhooks are lossy: the queue lives in memory, so a gateway restart drops what
was queued, and an event that fails every retry is dropped too. Treat events as hints and
`GET /api/integration/hosts` as the source of truth (the `online` field, the `external_id`s that
still exist): poll it after your own restart and from time to time, and reconcile your state from
it rather than from the event stream.

## Open terminal from another system

Two ways to send a person from the control plane straight to a machine in EverShell.

**A plain link** needs nothing configured: `https://webterm.example/#/x/<external_id>` opens the
"New session" launcher of the host with that `external_id`. If the person is not signed in, the
sign-in page comes first and the host opens right after. A host that does not exist and a host
the person may not see give the same "you don't have access to this host" message.

**A signed launch** also skips the EverShell sign-in. It is off until both settings exist:

```sh
WEBTERM_LAUNCH_ISSUER=https://kolokat.example          # must equal the assertion's `iss`
WEBTERM_LAUNCH_PUBKEY_FILE=/run/secrets/launch_pub.pem # Ed25519 public key(s), PEM; several = rotation
WEBTERM_LAUNCH_LINK_URL=https://kolokat.example/evershell/link   # where linking is confirmed
```

Keys live only in the environment or a file, never in Settings, so a hijacked browser session
cannot add its own launcher. The control plane signs a short assertion with its Ed25519 private
key (JWS compact, `alg: EdDSA`, `kid` = hex SHA-256 of the raw 32-byte public key) and sends the
browser to `https://webterm.example/launch#a=<JWS>`. The assertion goes in the fragment, so it
never reaches access logs or the `Referer` header. Claims: `iss`, `aud` (exactly `WEBTERM_PUBLIC_URL`, as a string: a list is refused, even one
that contains it),
`sub` (the person's stable id in the control plane), `email`, `host` (the `external_id`),
`act: "terminal"`, `jti` (unique), `iat`, `exp` (at most 60 s after `iat`). The full format is the
`LaunchAssertion` schema in the OpenAPI document. In Python with PyJWT:

```python
jwt.encode({"iss": ISS, "aud": GW, "sub": person_id, "email": email, "host": external_id,
            "act": "terminal", "jti": secrets.token_hex(16), "iat": now, "exp": now + 30},
           private_key, algorithm="EdDSA", headers={"kid": kid})
```

**Linking, once per person.** A launch signs in only an account its owner linked by hand. Set
`WEBTERM_LAUNCH_LINK_URL` to a page of the control plane; then:

1. In EverShell, the person opens Settings → Account & security → Sign-ins from other systems →
   **Link account from another system** and re-authenticates.
2. EverShell sends the browser to `WEBTERM_LAUNCH_LINK_URL?nonce=<nonce>&aud=<WEBTERM_PUBLIC_URL>`.
3. The control plane signs the person in on its side and sends the browser back to
   `<aud>/launch#a=<JWS>` with the usual claims (no `host`), `act: "link"` and
   `link_nonce: <nonce>`, within 10 minutes. The nonce works once, only in the browser session
   that asked for it, so a link sent to someone else links nothing.

What the person sees:

- A launch that would create a new session shows "You are being signed in to EverShell as
  <account> via <issuer>" with Continue / Cancel. If the account has TOTP or a passkey, that step
  asks for it instead.
- **Owner accounts can never be launched or linked**; Owners sign in to EverShell directly, so a
  leaked launcher key cannot produce an Owner session.
- If the browser is already signed in to **another** EverShell account, the launch is refused and
  says so. If it is the same account, the host just opens.
- Any other refusal (unlinked, expired, replayed, bad signature, disabled account…) shows "this
  launch link is no longer valid", the normal sign-in page and a hint to link the account in
  Settings. The exact reason is in the audit log.

A launch only signs the person in: roles still decide what they see, hosts marked *Require 2FA*
still ask for step-up, and revealing secrets still asks for re-authentication.

**Rotating the launcher key.** The keys are read when the gateway starts. Put the new public key
in the PEM file next to the old one and restart (redeploy) the gateway; switch the control plane
to the new private key; then remove the old key from the file and restart again. Both keys are
valid between the two restarts; `kid` tells them apart. `WEBTERM_LAUNCH_ISSUER` is a single value,
so keep `iss` unchanged across a key rotation.

**Several EverShell instances.** Each instance is its own trust domain: links are per instance
(a person links once on each), and each instance checks `aud` against its own
`WEBTERM_PUBLIC_URL`. Sign every assertion for exactly one instance. Prefer one key pair per
instance; if you share one, the `aud` check is what keeps an assertion for instance A from
working on instance B, and single-use (`jti`) is enforced per instance only.

**Shared egress address.** Failed launches count against the same per-address limit as failed
password sign-ins (`WEBTERM_IP_MAX_FAILS`, default 5, locks that address for 15 minutes). If all your people reach
EverShell through one VPN or NAT address, one person's failing launches can block sign-in for the
others for that window: make sure your launcher does not retry a refused assertion, and fix
signing errors before rollout. Configure `WEBTERM_TRUSTED_PROXY_*` so the real client address is
used when there is a proxy in front.

## Network layout

Agents and people can use different names. `WEBTERM_PUBLIC_URL` is what browsers open;
`WEBTERM_AGENT_HOST` is the name agents connect to with their client certificate, and it can
resolve to a private (VPN) address. The install script is downloaded from the public URL, so
machines that only have the VPN must be able to resolve and reach that name too.

## Enrolling without running the installer

A control plane that ships the agent in its own release (a fixed version, under its own
signature) does not need the install URL at all. After step 2 it calls
`POST /api/enroll-tokens/<id>/hosts` with the automation token and receives the host's id and
its agent token as data, once
([AUTOMATION-TOKENS.md](AUTOMATION-TOKENS.md#enrolling-new-machines-scope-enroll)). It then writes
`~/.webterm/agent.json` (`url`, `token`, `insecure`, mode 0600) for the agent's user on the
machine and starts the agent. The enrollment token never leaves the control plane, the machine
runs nothing the gateway produced, and the control plane knows the pair (its id, the EverShell
host id) before the agent has connected.

To **read** that a host is gone, ask `GET /api/integration/hosts/retired?external_id=<your id>`
(scope `hosts`). A `404` on the host's old id proves nothing: it is the same answer as for a
host outside the root, and the id is reused by a later host.

## Running the installer from automation

Run the install URL with `--json` from cloud-init or Ansible:
`curl -fsS <install_url> | sudo sh -s -- --json` (add `--gateway-ca /path/ca.pem` or
`--gateway-fingerprint <spki-sha256>` for a gateway without a public certificate). It never asks
anything; stdout is exactly one JSON object (`ok`, `exit_code`, `error`, `message`, `user`, `home`,
`agent_version`, `steps`, `changed`) and the exit code is one of: 0 ok, 1 other error, 2 usage,
3 unsupported system or missing tool, 4 download / TLS / checksum failed, 5 host token refused,
6 permission or user problem, 7 agent installed but not started, 8 cancelled, 130/143
interrupted ([table](INSTALL.md#provisioning-a-server)). Empty stdout means the script never ran
(the `curl` failed, e.g. an expired link answers 404, or the download was cut short): treat it as a
failure. The host appears online within seconds of exit code 0.

## Running EverShell as a service (3.13)

Three settings let an orchestrator start an instance with nobody at the keyboard.

**First Owner without the setup page.** Set `WEBTERM_BOOTSTRAP_OWNER_EMAIL` and
`WEBTERM_BOOTSTRAP_OWNER_PASSWORD_FILE` (a path inside the container, e.g. a compose secret
under `/run/secrets`). On the first start of an empty instance, before any request is served,
the gateway creates that account with the Owner role on the whole fleet. That is exactly what the
setup page does, so the setup page never opens and nobody can claim the instance first. The
password must meet the same policy as the setup page (8 to 1024 characters). Once any account
exists, both variables are ignored for good (one log line per start says so, and the password
file is not read again), so you can remove the file after the first start. The gateway refuses
to start when:
- only one of the two is set;
- the file is missing, unreadable or empty;
- the email is invalid;
- the password fails the policy;
- `WEBTERM_BOOTSTRAP_OWNER_PASSWORD` (the password itself in the environment) is set.

The account has a local password, so it is the break-glass Owner (INV-07). Add a passkey or TOTP
in Settings as with any account. There is no SSO-only bootstrap: an Owner who can only sign in
through SSO would leave the instance without a break-glass account.

**JSON logs.** `WEBTERM_LOG_FORMAT=json` writes every gateway log line as one JSON object on
stderr: `ts` (RFC 3339, UTC), `level`, `logger`, `msg`, and `exc` when there is a traceback.
uvicorn's own lines are included. In this mode the gateway also writes one access line per HTTP
request (logger `webterm.access`) with `method`, `path`, `status`, `duration_ms` and
`client_ip` (the address the gateway computes behind its trusted proxies). The `path` is the
route template (`/api/hosts/{host_id}`), so values in the path such as enrollment or share
tokens are never written. Paths without a route have token-like segments replaced by
`{redacted}`. Requests to a forward subdomain are logged as `(forward)`. Query strings, headers,
cookies and bodies are never logged. The default (`text`, or unset) is unchanged, with no access
log. Any other value stops the gateway at start with a clear message.

**Readiness and version probe.** `GET /api/integration/health` with an automation token that
has the `hosts` or `enroll` scope. `/healthz` stays anonymous and does not reveal the product or
its version:

```json
{"version": "3.13.0", "db": "ok", "agents_online": 3, "agents_total": 4,
 "webhook": {"configured": true, "queue": 0},
 "token": {"id": 12, "scopes": ["hosts"], "root": "kolokat", "created_at": "2026-12-22T10:00:00Z",
           "expires_at": "2027-03-22T10:00:00Z", "days_left": 89}, "started_at": 1767000000.0}
```

`token` describes only the token making the call: its id, **every scope it holds**, its root
folder exactly as stored, when it was created and when it expires (RFC 3339, UTC), and how many
whole days are left. A person creates the token and hands it over, so check it here before using
it: refuse one that has a scope you did not ask for (`remote`, or `enroll` and `hosts` on one
token when you keep two) or another root. A 200 or a 403 on some route does not tell you that.
Watch `days_left` and renew in time. Renewal is manual: create a new token in Settings → Access &
automation and swap it in; then read that the old one is gone with
`GET /api/integration/tokens/<old id>`
([AUTOMATION-TOKENS.md](AUTOMATION-TOKENS.md#expiry-revocation-and-auditing)).

`agents_online` and `agents_total` count the agent hosts under the token's root folder that the
token's creator can see, the same set as `GET /api/integration/hosts`. A token without the
`hosts` scope gets `null` for both, because an `enroll` token does not see existing hosts. If the
database does not answer, the probe returns 503 `gateway.dbUnavailable`. Without a token, or from
a browser session, it answers like the other integration routes (401, or 403 `enroll.tokenOnly`).

## Deploying behind Kolokat's Traefik

`docker-compose.prod.yml` brings its own Traefik. To run EverShell behind a Traefik you already
have, keep the `app` and `edge-renderer` services, drop `traefik` and `dockerproxy`, and give
your Traefik what the bundled one has:

- **Entry point and resolver names.** The labels on `app` use the entry point `websecure` and
  the resolver in `WEBTERM_CERT_RESOLVER` (`le` by default; `ledns` for the DNS-01 wildcard).
  Set `WEBTERM_CERT_RESOLVER` to your resolver's name, and rename `websecure` in the labels if
  your entry point is called something else. The routers are `webterm` (the app,
  `Host(${WEBTERM_DOMAIN})`), `webterm-fwd` (forward subdomains) and `webterm-agent`
  (`/agent/ws`, with rate limits). They share the service `webterm` on port 8000. Keep the
  `traefik.docker.network` label pointing at a network that both your Traefik and `app` are on
  (`WEBTERM_TRAEFIK_NETWORK`).
- **`WEBTERM_PUBLIC_URL`** is what browsers open (`https://${WEBTERM_DOMAIN}` in the prod compose).
  It must be the name your Traefik routes to `app`. Agents, install links and the SSO callback
  are derived from it.
- **Client address.** The app trusts `X-Forwarded-For` only from the proxies you name: set
  `WEBTERM_TRUSTED_PROXY_HOSTS` to your Traefik's container name (default `traefik`) or
  `WEBTERM_TRUSTED_PROXY_CIDRS` to its network. Otherwise every request appears to come from
  Traefik, and sign-in limits apply to it as one address.
- **Agent mTLS (`WEBTERM_AGENT_HOST`, default `agents.${WEBTERM_DOMAIN}`).** Traefik
  **terminates** TLS for this name and requires a client certificate signed by the instance's
  agent CA. This is not TLS passthrough. The gateway writes that router, its TLS options and the
  CA into the `edge-rendered` volume, which the bundled Traefik reads as a file provider
  (`--providers.file.directory=/edge`, volume `edge-rendered:/edge:ro`). Your Traefik needs the
  same mount and flag. The router uses the entry point `websecure` and the service
  `webterm@docker`, so the docker provider must be on and the service name unchanged. The name
  must be a subdomain of the public host, and DNS for it must reach your Traefik directly. A
  proxy or CDN that terminates TLS in front of it drops the client certificate; a layer-4
  (passthrough) hop in front is fine. If your Traefik cannot read the volume, set
  `WEBTERM_AGENT_MTLS=off`. Agents then stay on their token route through `/agent/ws` on the
  public name, which works but loses the client-certificate layer
  ([HOSTS.md → Client certificates](HOSTS.md#client-certificates-mtls)).
- **No labels on anything else.** Traefik reads every labelled container on the Docker host. Do
  not put Traefik labels on test or staging copies that share it.

## Not built yet

- `host.online` / `host.offline` events for SSH and telnet hosts (they have no heartbeat; their
  `online` field means "a connection is open right now").
- Configuring the webhook in Settings (it is environment-only), and choosing which events are sent.
