# Integration with an external control plane (Kolokat)

How a control plane that creates servers keeps EverShell in step with them. This page describes
what exists today; the parts of the integration that are not built yet are listed at the end, so
nothing here is a promise about them.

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

   For a single machine, put `"external_id"` in step 2 (`max_uses: 1`) and run `install_command`
   unchanged.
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

## Looking a host up

`external_id` and `external_url` are fields of a host. With a `read` token (a separate token: the
`enroll` scope stands alone and sees nothing), `GET /api/hosts?external_id=kolokat:node/17`
returns the matching host or `[]`. Both fields can be edited in the browser session API
(`PATCH /api/hosts/{id}`); tokens cannot edit hosts.

## Network layout

Agents and people can use different names. `WEBTERM_PUBLIC_URL` is what browsers open;
`WEBTERM_AGENT_HOST` is the name agents connect to with their client certificate, and it can
resolve to a private (VPN) address. The install script is downloaded from the public URL, so
machines that only have the VPN must be able to resolve and reach that name too.

## Not built yet

- Editing, tagging and retiring hosts with a token (scope `hosts`), and creating SSH/telnet
  hosts through the API.
- Webhooks for `host.enrolled` / `host.online` / `host.offline`, signed with HMAC.
- A health route for an external probe beyond `GET /healthz`, and an OpenAPI document.
- "Open terminal" from the control plane: a deep link by `external_id`, or a signed launch
  assertion.
- A non-interactive installer with JSON output and documented exit codes, `--gateway-ca`.
- JSON logs and configuration without the first-run page.
