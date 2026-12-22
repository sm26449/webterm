# Integration with an external control plane (Kolokat)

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

Folders are **flat names**. `kolokat/project-x/nodes` is one folder whose name contains slashes;
the sidebar shows it as one group with that name, and a role bound to the folder `kolokat` does
**not** cover `kolokat/project-x`. To let an operator reach only project X, bind their role to
each of that project's folders. A real tree (nested display, a role over a whole subtree) is not
built.

A workable convention until then: `<root>/<project>/<kind>` with `kind` one of `hosts`, `nodes`,
`servers`.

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

- a host marked **Require 2FA** (do that for Proxmox nodes and physical servers) is read-only
  for a token: it stays in the list with its online state, but renaming, moving and retiring it
  answer `403 host.needs2faNoToken`, and a person does that in the browser. So set the name,
  folder and tags you want **before** turning *Require 2FA* on;
- a **crown-jewel** host is invisible to the token, even inside the root folder;
- a host with a **live session** is not retired (`409 host.hasLiveSessions`): retry later;
- the token turns *Require 2FA* on (`"require_2fa": true`), never off.

## Events (webhook)

Set `WEBTERM_INTEGRATION_WEBHOOK_URL` and `WEBTERM_INTEGRATION_WEBHOOK_SECRET` (or
`…_SECRET_FILE`) on the gateway. It then POSTs one JSON event per change, only for hosts that
have an `external_id`:

```json
{"id": "5d3c…", "type": "host.offline", "ts": 1797000000,
 "host": {"id": 42, "external_id": "kolokat:node/17", "name": "node-17", "folder": "kolokat/project-y/nodes"}}
```

| `type` | When |
|---|---|
| `host.enrolled` | The install URL created the host (the agent has not connected yet; `name` is a placeholder). |
| `host.online` | First heartbeat after enrollment, or the host came back. |
| `host.offline` | No heartbeat for 90 seconds, noticed at the next sweep. |
| `host.retired` | The host was deleted, by the token or by a person. |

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
only changes it sees from then on. Treat events as hints and `GET /api/integration/hosts` (the
`online` field) as the truth; poll it after your own restart and from time to time.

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
never reaches access logs or the `Referer` header. Claims: `iss`, `aud` (= `WEBTERM_PUBLIC_URL`),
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

## Network layout

Agents and people can use different names. `WEBTERM_PUBLIC_URL` is what browsers open;
`WEBTERM_AGENT_HOST` is the name agents connect to with their client certificate, and it can
resolve to a private (VPN) address. The install script is downloaded from the public URL, so
machines that only have the VPN must be able to resolve and reach that name too.

## Not built yet

- Creating SSH/telnet hosts through the API (switches, PDUs).
- Events for `agent.update_failed` and `security.*`; configuring the webhook in Settings (it is
  environment-only).
- A health route for an external probe beyond `GET /healthz` (which answers whether the process
  and its database are up, without version or agent-channel state).
- A non-interactive installer with JSON output and documented exit codes, `--gateway-ca`.
- JSON logs and configuration without the first-run page.
- Folders as a tree (nested display, a role over a whole subtree).
