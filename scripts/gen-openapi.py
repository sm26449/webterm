#!/usr/bin/env python3
"""Generate docs/api/integration-openapi.json: the OpenAPI document of the integration API.

The gateway does not serve /openapi.json (it would be public and would describe every browser
route). This script builds the document for the integration routes only, from the real FastAPI
routes (paths, parameters, request bodies), and adds what the code does not declare: response
shapes, error codes, the bearer scheme and the webhook. `tests/openapi_integration_test.py` fails
when the committed file differs from what this script produces, so the document cannot drift.

    .venv/bin/python scripts/gen-openapi.py            # rewrite the file
    .venv/bin/python scripts/gen-openapi.py --check    # exit 1 if it is out of date
"""
import json
import os
import sys
import tempfile

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
OUT = os.path.join(ROOT, "docs", "api", "integration-openapi.json")

os.environ.setdefault("WEBTERM_DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("WEBTERM_PUBLIC_URL", "https://webterm.example")
sys.path.insert(0, os.path.join(ROOT, "gateway"))

PATHS = ("/api/enroll-tokens", "/api/enroll-tokens/{gid}", "/api/enroll-tokens/{gid}/hosts",
         "/api/integration/hosts", "/api/integration/hosts/retired", "/api/integration/tokens/{token_id}",
         "/api/integration/hosts/{host_id}", "/api/integration/hosts/{host_id}/credential",
         "/install/group/{group_token}", "/healthz",
         "/api/launch", "/api/integration/health")

ERROR = {"type": "object", "required": ["detail", "code"], "properties": {
    "detail": {"type": "string", "description": "English text for a person; do not parse it."},
    "code": {"type": "string", "description": "Stable machine code, e.g. `host.externalIdTaken`."},
    "vars": {"type": "object", "description": "Values the text mentions (limits, scope).",
             "additionalProperties": True}}}

HOST = {"type": "object", "properties": {
    "id": {"type": "integer"}, "name": {"type": "string"}, "note": {"type": "string"},
    "folder": {"type": "string", "description": "Full folder name, root included."},
    "tags": {"type": "array", "items": {"type": "string"}},
    "external_id": {"type": ["string", "null"]}, "external_url": {"type": ["string", "null"]},
    "require_2fa": {"type": "boolean"},
    "online": {"type": "boolean", "description": "A heartbeat arrived in the last 90 seconds."},
    "last_heartbeat": {"type": ["number", "null"], "description": "Unix seconds."},
    "hostname": {"type": ["string", "null"], "description": "Agent: as reported. SSH/telnet: the target."},
    "agent_version": {"type": ["integer", "null"]},
    "connection_type": {"type": "string", "description": "Filled from `conntypes.ALL` in build()."},
    # câmpurile de mai jos apar doar pe hosturile SSH/telnet (scope `remote`); credenţialul NU apare niciodată
    "ssh_port": {"type": "integer", "description": "SSH/telnet only."},
    "ssh_username": {"type": ["string", "null"], "description": "SSH/telnet only (telnet: the login)."},
    "auth_method": {"type": ["string", "null"], "enum": ["password", "key", None], "description": "SSH/telnet only."},
    "credential_policy": {"type": ["string", "null"], "enum": ["stored", "ask", None], "description": "SSH/telnet only."},
    "via_host_id": {"type": ["integer", "null"], "description": "Jump types only: the agent host the TCP leaves from."},
    "has_credential": {"type": "boolean", "description": "SSH/telnet only. A credential is stored; it is never returned."},
    "host_key_fingerprint": {"type": ["string", "null"], "description": "SSH only: `SHA256:…` of the pinned host key."},
    "host_key_alarm": {"type": "boolean", "description": "SSH only: the server presented another key; a person must review it."}}}

ENROLL_ROW = {"type": "object", "properties": {
    "id": {"type": "integer"}, "name": {"type": "string"}, "created": {"type": "number"},
    "expires": {"type": "number"}, "max_uses": {"type": "integer"}, "uses": {"type": "integer"},
    "folder": {"type": "string"}, "require_2fa": {"type": "boolean"},
    "external_id": {"type": ["string", "null"]}, "host_name": {"type": ["string", "null"]},
    "revoked": {"type": "boolean"}, "expired": {"type": "boolean"}}}

ENROLL_NEW = {"type": "object", "properties": {
    "id": {"type": "integer"},
    "token": {"type": "string", "description": "The enrollment token. Returned once."},
    "expires": {"type": "number", "description": "Unix seconds."},
    "max_uses": {"type": "integer"}, "folder": {"type": "string"},
    "install_url": {"type": "string", "description": "GET it on the machine and pipe it to sh."},
    "install_command": {"type": "string", "description": "Shell one-liner: `curl -fsS <install_url> | sh`."}}}

RETIRE = {"type": "object", "properties": {
    "ok": {"type": "boolean"}, "retired": {"type": "boolean"}, "dry_run": {"type": "boolean"},
    "would_retire": {"type": "boolean", "description": "Only with dry_run=true."},
    "id": {"type": "integer"}, "name": {"type": "string"},
    "external_id": {"type": ["string", "null"]}, "online": {"type": "boolean"},
    "live_sessions": {"type": "integer"}, "jump_targets": {"type": "integer"}}}

EVENT = {"type": "object", "required": ["id", "type", "ts", "host"], "properties": {
    "id": {"type": "string", "description": "The same on every retry; use it to drop duplicates."},
    "type": {"type": "string", "enum": ["host.enrolled", "host.online", "host.offline", "host.retired"]},
    "ts": {"type": "integer", "description": "Unix seconds, when the event was created."},
    "host": {"type": "object", "properties": {
        "id": {"type": "integer"}, "external_id": {"type": "string"},
        "name": {"type": "string"}, "folder": {"type": "string"}}}}}

# 3.13: aceleaşi câmpuri de host; tipurile vin din inthook la generare (în `build`), ca lista din
# document să nu rămână în urma codului.
_EV_HOST = {"type": "object", "properties": {
    "id": {"type": "integer"}, "external_id": {"type": "string"},
    "name": {"type": "string"}, "folder": {"type": "string"}}}

UPDATE_FAILED_EVENT = {
    "type": "object", "required": ["id", "type", "ts", "host", "from_version", "to_version", "reason"],
    "description": "An agent update was refused, by the agent or by the gateway before pushing it. "
                   "Sent once per host and target version (a host that keeps reconnecting does not "
                   "repeat it; a gateway restart may send it once more). Only for hosts with an external_id.",
    "properties": {
        "id": {"type": "string"}, "type": {"type": "string", "enum": ["agent.update_failed"]},
        "ts": {"type": "integer"}, "host": _EV_HOST,
        "from_version": {"type": ["integer", "null"], "description": "The agent version on the host."},
        "to_version": {"type": ["integer", "null"],
                       "description": "The version the gateway serves; null when it cannot be read."},
        "reason": {"type": "string", "enum": None,     # completat în build() din core._REFUSAL_HINTS
                   "description": "A fixed code; anything the agent reports outside the list is `unknown`."}}}

TOKEN_EXPIRING_EVENT = {
    "type": "object", "required": ["id", "type", "ts", "token", "expires_at", "days_left"],
    "description": "An automation token expires soon: sent once at 14 days or less, once more at 3 days "
                   "or less (checked daily). Never the token value or its hash. Renewal is manual.",
    "properties": {
        "id": {"type": "string"}, "type": {"type": "string", "enum": ["token.expiring"]},
        "ts": {"type": "integer"},
        "token": {"type": "object", "properties": {
            "id": {"type": "integer"}, "name": {"type": "string"},
            "scopes": {"type": "array", "items": {"type": "string"}}}},
        "expires_at": {"type": "integer", "description": "Unix seconds."},
        "days_left": {"type": "integer", "description": "Whole days left, rounded up (at least 1)."}}}

SECURITY_EVENT = {
    "type": "object", "required": ["id", "type", "ts"],
    "description": (
        "A security signal that EverShell already alerts on (email / in-app), as typed fields only: "
        "never a password, token value, hash, session id or raw User-Agent. `user` is the account "
        "the event is about (`token_*`: the account that acted). `ip` is the client address, present "
        "where the alert shows it. `security.host_key_changed` is sent only for hosts with an "
        "external_id; the others concern the whole instance."),
    "properties": {
        "id": {"type": "string"}, "type": {"type": "string", "enum": None},   # din inthook.SECURITY_KINDS
        "ts": {"type": "integer"},
        "user": {"type": "object", "properties": {"id": {"type": "integer"},
                                                  "email": {"type": "string", "description": "The sign-in name."}}},
        "ip": {"type": "string"},
        "host": _EV_HOST,
        "fingerprint": {"type": "string", "description": "host_key_changed: the SSH key offered (SHA256:…)."},
        "scope": {"type": "string", "enum": ["ip", "account"],
                  "description": "login_lockout: an IP was blocked, or an account's sign-in was locked."},
        "fails": {"type": ["integer", "null"], "description": "login_lockout (scope ip): failed attempts."},
        "browser": {"type": "string", "description": "new_login: browser family, classified."},
        "os": {"type": "string", "description": "new_login: OS family, classified."},
        "change": {"type": "string", "enum": None,     # din inthook.ACCOUNT_CHANGES + ROLE_CHANGES
                   "description": "account_changed / role_changed: what changed."},
        "token": {"type": "object", "description": "token_created / token_revoked: never the value.",
                  "properties": {"id": {"type": "integer"}, "name": {"type": "string"},
                                 "scopes": {"type": "array", "items": {"type": "string"},
                                            "description": "token_created only."}}}}}

# Lansarea semnată (docs/design/SIGNED-LAUNCH.md): ce semnează lansatorul. Nu e un corp HTTP trimis de
# el — browserul îl postează — dar formatul e contractul lansatorului, deci stă aici, scris de mână.
LAUNCH_ASSERTION = {
    "type": "object", "required": ["iss", "aud", "sub", "jti", "iat", "exp"],
    "description": (
        "The signed launch assertion: a JWS compact token. Header: `alg` = `EdDSA` (Ed25519; no other "
        "algorithm is accepted), `kid` = lowercase hex SHA-256 of the 32 raw bytes of the Ed25519 "
        "public key (several keys may be trusted at once, for rotation), no `crit`. The gateway trusts "
        "the issuer in WEBTERM_LAUNCH_ISSUER and the PEM public key(s) in WEBTERM_LAUNCH_PUBKEY / "
        "WEBTERM_LAUNCH_PUBKEY_FILE; without both, every launch is refused. Send the browser to "
        "`<gateway>/launch#a=<JWS>` (fragment, never the query). Single use; `exp - iat` at most 60 s; "
        "30 s clock skew. It signs in only an account the person linked to `iss` + `sub` by hand, "
        "never an Owner; a new session waits for the person's Continue (or the account's own TOTP "
        "or passkey). LINKING starts in EverShell, never here: Settings sends the browser to "
        "WEBTERM_LAUNCH_LINK_URL?nonce=<nonce>&aud=<gateway URL>; sign the person in on your side and "
        "send the browser back to `<aud>/launch#a=<JWS>` with `act` = `link` and `link_nonce` = the "
        "nonce, without `host`, within 10 minutes. The nonce is single-use and bound to the EverShell "
        "browser session that asked for it."),
    "properties": {
        "iss": {"type": "string", "description": "Exactly WEBTERM_LAUNCH_ISSUER."},
        "aud": {"type": "string", "description": "Exactly the gateway's public URL (WEBTERM_PUBLIC_URL)."},
        "sub": {"type": "string", "maxLength": 200, "description": "Stable id of the person in the launcher."},
        "email": {"type": "string", "description": "Shown to the person when they link the identity; never used to pick an account."},
        "host": {"type": "string", "maxLength": 128,
                 "description": "The host's `external_id`. Required with `act` = `terminal`; absent with `link`."},
        "act": {"type": "string", "enum": ["terminal", "link"], "description": "Default `terminal`."},
        "link_nonce": {"type": "string", "description": "Only with `act` = `link`: the `nonce` EverShell "
                                                        "sent to WEBTERM_LAUNCH_LINK_URL, returned unchanged."},
        "jti": {"type": "string", "pattern": "^[A-Za-z0-9._~:-]{16,128}$", "description": "Unique per assertion."},
        "iat": {"type": "integer", "description": "Unix seconds."},
        "exp": {"type": "integer", "description": "Unix seconds; at most iat + 60."}}}

LAUNCH_RESULT = {"type": "object", "description": (
    "One of: signed in or already signed in (`ok: true`, `next` = `#/new/<host id>` or "
    "`host_denied: true` when the host is missing or not allowed — the same answer for both); "
    "linked (`ok: true, linked: true`, after `act` = `link`); a new session waiting for the person "
    "(`confirm: true` or `second_factor`, with `ticket`, `account` and `issuer`; the cookie is set "
    "only by the page's follow-up call)."),
    "properties": {
        "ok": {"type": "boolean"}, "next": {"type": "string"}, "host_denied": {"type": "boolean"},
        "host_id": {"type": "integer"}, "host_name": {"type": "string"},
        "second_factor": {"type": "object", "properties": {"totp": {"type": "boolean"},
                                                           "passkey": {"type": "boolean"}}},
        "linked": {"type": "boolean"}, "confirm": {"type": "boolean"}, "ticket": {"type": "string"},
        "account": {"type": "string"}, "issuer": {"type": "string"}}}

# (method, path) → (summary, scope or None, success schema, {status: "codes"})
COMMON = {"401": "no valid token", "403": "`token.missingScope`, `enroll.notAllowed`, `enroll.tokenOnly`"}
OPS = {
    ("post", "/api/enroll-tokens"): (
        "Issue a short enrollment token", "enroll", {"$ref": "#/components/schemas/EnrollTokenIssued"},
        {"400": "`enroll.badFolder`, `enroll.badMaxUses`, `enroll.externalIdSingleUse`, "
                "`host.badExternalId`, `integration.badName`",
         "409": "`host.externalIdTaken`", "429": "`enroll.rateLimited`"}),
    ("get", "/api/enroll-tokens"): (
        "List the enrollment tokens this automation token issued", "enroll",
        {"type": "array", "items": {"$ref": "#/components/schemas/EnrollToken"}}, {}),
    ("delete", "/api/enroll-tokens/{gid}"): (
        "Revoke an enrollment token (idempotent)", "enroll",
        {"type": "object", "properties": {"ok": {"type": "boolean"}}}, {"404": "`enrollgroup.missing`"}),
    ("post", "/api/enroll-tokens/{gid}/hosts"): (
        "Spend one use of an enrollment token and receive the new host's id and agent token "
        "(once); for a control plane that installs the agent itself", "enroll",
        {"$ref": "#/components/schemas/EnrolledHost"},
        {"400": "`host.badExternalId`, `integration.badName`", "404": "`enrollgroup.missing`",
         "409": "`host.externalIdTaken` (no use is spent), `enroll.tokenSpent`"}),
    ("get", "/api/integration/hosts/retired"): (
        "List the hosts with an external id that were deleted while under the token's root, "
        "newest first (`?external_id=` filters)", "hosts",
        {"type": "array", "items": {"$ref": "#/components/schemas/RetiredHost"}}, {}),
    ("get", "/api/integration/tokens/{token_id}"): (
        "Whether another automation token with the same root folder still works", "hosts` or `enroll",
        {"$ref": "#/components/schemas/TokenState"}, {"404": "`token.missing`"}),
    ("get", "/api/integration/hosts"): (
        "List the hosts under the token's root folder (agent hosts; SSH/telnet too when the token "
        "also has `remote`)", "hosts",
        {"type": "array", "items": {"$ref": "#/components/schemas/Host"}}, {}),
    ("get", "/api/integration/hosts/{host_id}"): (
        "Read one host", "hosts", {"$ref": "#/components/schemas/Host"}, {"404": "`host.missing`"}),
    ("patch", "/api/integration/hosts/{host_id}"): (
        "Change a host; only the fields sent are written", "hosts",
        {"allOf": [{"$ref": "#/components/schemas/Host"},
                   {"type": "object", "properties": {"changed": {"type": "boolean"}}}]},
        {"400": "`integration.badName`, `enroll.badFolder`, `host.badExternalId`, `host.badExternalUrl`",
         "403": "`host.needs2faNoToken`, `integration.cannotClear2fa`, `integration.cannotSet2fa`, `authz.denied`, "
                "`token.missingScope`, `enroll.notAllowed`, `enroll.tokenOnly`",
         "404": "`host.missing`",
         "409": "`host.externalIdTaken`, `host.hasJumpChildren`, `integration.changedMeanwhile`"}),
    ("delete", "/api/integration/hosts/{host_id}"): (
        "Retire a host (idempotent; `dry_run=true` changes nothing)", "hosts",
        {"$ref": "#/components/schemas/RetireResult"},
        {"403": "`host.needs2faNoToken`, `authz.denied`, `token.missingScope`, `enroll.notAllowed`, "
                "`enroll.tokenOnly`",
         "409": "`host.hasLiveSessions`, `host.hasJumpChildren`, `integration.changedMeanwhile`"}),
    ("get", "/api/integration/health"): (
        "Readiness and version probe for the orchestrator", "hosts` or `enroll",
        {"$ref": "#/components/schemas/IntegrationHealth"}, {"503": "`gateway.dbUnavailable`"}),
    ("post", "/api/integration/hosts"): (
        "Create an SSH or telnet host under the root folder (SSH: `host_key` is required and "
        "pinned; the credential is write-only)", "remote", {"$ref": "#/components/schemas/Host"},
        {"400": "`integration.remoteType`, `integration.badName`, `enroll.badFolder`, "
                "`host.badExternalId`, `host.badExternalUrl`, `integration.hostKeyRequired`, "
                "`integration.badHostKey`, `integration.hostKeyNotSsh`, `integration.badVia`, "
                "`host.hostnameRequired`, `host.blockedTarget`, `ssh.userRequired`, "
                "`host.badAuthMethod`, `host.badPort`, `host.badCredentialPolicy`, "
                "`integration.badCredentialPolicy`, `integration.telnetNoKey`, "
                "`integration.credentialTooLong`, "
                "`integration.credentialRequired`, `integration.badKey`, `sshjump.needsAgent`",
         "403": "`integration.cannotSet2fa`, `host.needs2faNoToken` (jump through a Require 2FA "
                "host), `authz.denied` (the creator lacks `forward.manage` on the jump host), "
                "`token.missingScope`, `enroll.notAllowed`, `enroll.tokenOnly`",
         "409": "`host.externalIdTaken`", "429": "`integration.rateLimited`"}),
    ("put", "/api/integration/hosts/{host_id}/credential"): (
        "Replace the credential of an SSH or telnet host (write-only; never pins a host key: an "
        "SSH host must already have one, confirmed by a person)",
        "remote",
        {"allOf": [{"$ref": "#/components/schemas/Host"},
                   {"type": "object", "properties": {"changed": {"type": "boolean"}}}]},
        {"400": "`integration.notRemote`, `host.badAuthMethod`, `host.badCredentialPolicy`, "
                "`integration.badCredentialPolicy`, `integration.telnetNoKey`, "
                "`integration.credentialTooLong`, "
                "`integration.credentialRequired`, `integration.badKey`, "
                "`integration.hostKeyRequired`, `integration.badHostKey`, `integration.hostKeyNotSsh`, "
                "`integration.badVia` (the jump host is no longer usable by the token)",
         "403": "`host.needs2faNoToken`, `authz.denied`, `token.missingScope`, `enroll.notAllowed`, "
                "`enroll.tokenOnly`",
         "404": "`host.missing`",
         "409": "`integration.hostKeyUnpinned`, `integration.hostKeyConflict`, "
                "`integration.changedMeanwhile`"}),
}

# Sonda de sănătate a orchestratorului (3.13). `/healthz` rămâne anonimă şi fără versiune.
HEALTH = {"type": "object", "required": ["version", "db", "webhook", "token", "started_at"], "properties": {
    "version": {"type": "string", "description": "The gateway version, e.g. `3.13.0`."},
    "db": {"type": "string", "enum": ["ok"], "description": "The database answered (else 503)."},
    "agents_online": {"type": ["integer", "null"],
                      "description": "Agent hosts under the token's root that are connected now. "
                                     "`null` for a token without the `hosts` scope."},
    "agents_total": {"type": ["integer", "null"],
                     "description": "Agent hosts under the token's root that the token's creator sees. "
                                    "`null` for a token without the `hosts` scope."},
    "webhook": {"type": "object", "properties": {
        "configured": {"type": "boolean", "description": "WEBTERM_INTEGRATION_WEBHOOK_URL and its secret are set."},
        "queue": {"type": "integer", "description": "Events waiting for delivery (in memory)."}}},
    "token": {"type": "object", "description": "The calling token only; renewal is manual (Settings).",
              "properties": {
                  "id": {"type": "integer", "description": "The token's id; ids are never reused."},
                  "scopes": {"type": "array", "items": {"type": "string"},
                             "description": "Every scope the token holds, sorted."},
                  "root": {"type": "string", "description": "The root folder fixed on the token, as stored."},
                  "created_at": {"type": ["string", "null"], "format": "date-time"},
                  "expires_at": {"type": ["string", "null"], "format": "date-time",
                                 "description": "RFC 3339 UTC, or null if the token has no expiry."},
                  "days_left": {"type": ["integer", "null"],
                                "description": "Whole days until expiry (0 on the last day), or null."}}},
    "started_at": {"type": "number", "description": "Unix seconds when the gateway process started."}}}

ENROLLED = {"type": "object", "properties": {
    "host_id": {"type": "integer"}, "name": {"type": ["string", "null"],
                                             "description": "null: the machine's hostname, once the agent connects."},
    "folder": {"type": "string"}, "external_id": {"type": ["string", "null"]},
    "require_2fa": {"type": "boolean"},
    "agent_token": {"type": "string", "description": "The host's permanent agent token. Returned once."},
    "agent_url": {"type": "string", "description": "The `url` of the agent's `agent.json`."},
    "insecure": {"type": "boolean", "description": "The `insecure` of the agent's `agent.json`."}}}

RETIRED_HOST = {"type": "object", "properties": {
    "external_id": {"type": "string"},
    "host_id": {"type": "integer", "description": "The id it had. Ids are reused by later hosts."},
    "folder": {"type": "string", "description": "Its folder when it was deleted."},
    "retired_at": {"type": "number", "description": "Unix seconds."},
    "by": {"type": "string", "enum": ["token", "person"]}}}

TOKEN_STATE = {"type": "object", "properties": {
    "id": {"type": "integer"}, "state": {"type": "string", "enum": ["active", "expired", "revoked"]},
    "expires_at": {"type": ["string", "null"], "format": "date-time"},
    "revoked_at": {"type": ["string", "null"], "format": "date-time",
                   "description": "When the token stopped existing (revoked, its creator deleted, a restore)."}}}


def build() -> dict:
    from fastapi.openapi.utils import get_openapi
    from app import config
    from app import api, conntypes, core, hosts_api, inthook, launch_api
    # INV-02: tipurile de conexiune vin din singurul loc care le enumeră
    HOST["properties"]["connection_type"] = {"type": "string", "enum": list(conntypes.ALL)}
    UPDATE_FAILED_EVENT["properties"]["reason"]["enum"] = sorted(core._REFUSAL_HINTS) + ["unknown"]
    SECURITY_EVENT["properties"]["type"]["enum"] = list(inthook.SECURITY_KINDS)
    SECURITY_EVENT["properties"]["change"]["enum"] = list(inthook.ACCOUNT_CHANGES + inthook.ROLE_CHANGES)
    # rutele stau pe routerele modulelor (aplicaţia le montează, nu le copiază în `app.routes`)
    routes = [r for rt in (api.router, hosts_api.router, launch_api.router) for r in rt.routes
              if getattr(r, "path", None) in PATHS]
    doc = get_openapi(
        title="EverShell integration API", version=config.GATEWAY_VERSION, routes=routes,
        description=(
            "What an external control plane needs: enroll new machines, keep the hosts under a "
            "root folder in step, retire them, and receive host events. Every call carries an "
            "automation token (`Authorization: Bearer wt_…`) with the scope named on the "
            "operation; the token works only in the root folder fixed on it. Errors are "
            "`{detail, code, vars}`; branch on `code`. The signed launch (`POST /api/launch`, "
            "schema `LaunchAssertion`) is the exception: the browser calls it, with no token. Full "
            "prose: docs/INTEGRATION-KOLOKAT.md and docs/AUTOMATION-TOKENS.md."))
    doc["servers"] = [{"url": "https://webterm.example", "description": "Your gateway's public URL"}]
    comp = doc.setdefault("components", {})
    comp.setdefault("schemas", {}).update({
        "Error": ERROR, "Host": HOST, "EnrollToken": ENROLL_ROW, "EnrollTokenIssued": ENROLL_NEW,
        "RetireResult": RETIRE, "HostEvent": EVENT, "AgentUpdateFailedEvent": UPDATE_FAILED_EVENT,
        "SecurityEvent": SECURITY_EVENT, "TokenExpiringEvent": TOKEN_EXPIRING_EVENT,
        "LaunchAssertion": LAUNCH_ASSERTION, "LaunchResult": LAUNCH_RESULT, "IntegrationHealth": HEALTH,
        "EnrolledHost": ENROLLED, "RetiredHost": RETIRED_HOST, "TokenState": TOKEN_STATE})
    comp["securitySchemes"] = {"automationToken": {
        "type": "http", "scheme": "bearer",
        "description": "An automation token (`wt_…`) created in Settings → Access & automation "
                       "with the `enroll`, `hosts` and/or `remote` scope and a root folder."}}
    err = {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}
    for (method, path), (summary, scope, ok, errors) in OPS.items():
        op = doc["paths"][path][method]
        op["summary"] = summary
        op["operationId"] = (method + path).replace("/api/", "_").replace("/", "_").replace(
            "{", "").replace("}", "").replace("-", "_")
        op["description"] = "Scope: `%s`." % scope
        op["security"] = [{"automationToken": []}]
        op["responses"] = {"200": {"description": "OK", "content": {"application/json": {"schema": ok}}}}
        for status, codes in sorted({**COMMON, **errors}.items()):
            op["responses"][status] = {"description": codes, "content": err}
    inst = doc["paths"]["/install/group/{group_token}"]["get"]
    inst.update({
        "summary": "Download the install script; each successful GET creates one host",
        "operationId": "install_group",
        "description": "No token header: the enrollment token is in the path (append `.sh`). "
                       "Run on the machine, as the OS user the agent should run as.\n\n"
                       "For automation: `curl -fsS <url> | sudo sh -s -- --json` never asks anything "
                       "and prints exactly one JSON object on stdout (`ok`, `exit_code`, `error`, "
                       "`message`, `user`, `home`, `agent_version`, `steps`, `changed`); no JSON "
                       "means the script did not run (truncated download). Options: `--user NAME`, "
                       "`--current-user`, `--no-tmux`, `--portable-python`, `--gateway-ca FILE` "
                       "(verify the gateway's TLS with this CA; the agent pins the key it saw), "
                       "`--gateway-fingerprint HEX` (SHA-256 of the gateway's public key, SPKI). "
                       "Exit codes: 0 ok, 1 other error, 2 usage, 3 unsupported system or missing "
                       "tool, 4 download / TLS / checksum failed, 5 host token refused, 6 permission "
                       "or user problem, 7 agent installed but not started, 8 cancelled, "
                       "130/143 interrupted.",
        "security": [],
        "parameters": inst.get("parameters", []) + [
            {"name": "external_id", "in": "query", "required": False, "schema": {"type": "string"},
             "description": "Your id for this machine (tokens issued through the API only)."},
            {"name": "name", "in": "query", "required": False, "schema": {"type": "string"},
             "description": "Host name, 1–120 characters; default: the machine's hostname."}],
        "responses": {
            "200": {"description": "The install script", "content": {"text/plain": {"schema": {"type": "string"}}}},
            "400": {"description": "`host.badExternalId`, `integration.badName`", "content": err},
            "404": {"description": "Unknown, expired, revoked or used up: the same answer as a path that "
                                   "does not exist (`{\"detail\": \"Not Found\"}`, no `code`, no "
                                   "`X-Webterm-Error`), so an invalid link reveals nothing",
                    "content": {"application/json": {"schema": {"type": "object", "properties": {
                        "detail": {"type": "string"}}}}}},
            "409": {"description": "`host.externalIdTaken` (no use is spent)", "content": err}}})
    hz = doc["paths"]["/healthz"]["get"]
    hz.update({"summary": "Liveness probe: the process answers and the database is reachable",
               "operationId": "healthz", "security": [],
               "responses": {"200": {"description": "OK", "content": {"application/json": {"schema": {
                   "type": "object", "properties": {"ok": {"type": "boolean"}}}}}},
                   "503": {"description": "`gateway.dbUnavailable`", "content": err}}})
    doc["paths"]["/api/launch"]["post"].update({
        "summary": "Signed launch: sign the browser in and open a host (\"Open terminal\")",
        "operationId": "launch",
        "description": "Called by the gateway's own `/launch` page with the assertion from the URL "
                       "fragment; a launcher does not call it. The assertion format is the "
                       "`LaunchAssertion` schema. Same origin, JSON body, rate-limited like sign-in.",
        "security": [],
        "requestBody": {"required": True, "content": {"application/json": {"schema": {
            "type": "object", "required": ["a"], "properties": {
                "a": {"type": "string", "description": "The JWS compact assertion (`LaunchAssertion`)."}}}}}},
        "responses": {
            "200": {"description": "See `LaunchResult`; no new session cookie is set by this call",
                    "content": {"application/json": {"schema": {"$ref": "#/components/schemas/LaunchResult"}}}},
            "401": {"description": "`launch.invalid`: the same answer for every refusal (signature, key, "
                                   "audience, issuer, expiry, lifetime, replay, unlinked identity, "
                                   "disabled account, Owner, bad or foreign `link_nonce`, launch not "
                                   "configured); the reason is in the gateway's audit log",
                    "content": err},
            "409": {"description": "`launch.otherAccount`: the browser is signed in to another account; "
                                   "`launch.alreadyLinked`: (`act` = `link`) the identity is linked to another account",
                    "content": err},
            "413": {"description": "`req.tooLarge`", "content": err},
            "429": {"description": "`auth.rateLimited`", "content": err}}})
    sig_desc = ("Signed: `X-EverShell-Signature: sha256=<hex>` is HMAC-SHA256(secret, "
                "`<X-EverShell-Timestamp>.<raw body>`). Answer 2xx within 10 seconds; anything else "
                "(redirects included) is retried after 5 s, 30 s, 2 min and 10 min, then dropped. "
                "Delivery is best-effort (an in-memory queue, lost on restart): poll "
                "GET /api/integration/hosts as the source of truth.")

    def hook(summary, first, schema):
        return {"post": {
            "summary": summary, "description": first + " " + sig_desc,
            "parameters": [{"name": n, "in": "header", "required": True, "schema": {"type": "string"}}
                           for n in ("X-EverShell-Event", "X-EverShell-Delivery",
                                     "X-EverShell-Timestamp", "X-EverShell-Signature")],
            "requestBody": {"required": True, "content": {"application/json": {
                "schema": {"$ref": "#/components/schemas/" + schema}}}},
            "responses": {"2XX": {"description": "Received"}}}}
    doc["webhooks"] = {
        "hostEvent": hook("Host event sent to WEBTERM_INTEGRATION_WEBHOOK_URL",
                          "Only for hosts that have an external_id.", "HostEvent"),
        "agentUpdateFailed": hook("Agent update refused (agent.update_failed)",
                                  "Only for hosts that have an external_id.", "AgentUpdateFailedEvent"),
        "tokenExpiring": hook("Automation token expiring (token.expiring)",
                              "Instance-wide.", "TokenExpiringEvent"),
        "securityEvent": hook("Security event (security.*)",
                              "Account events concern the whole instance; host events only hosts with an "
                              "external_id.", "SecurityEvent")}
    return doc


def render() -> str:
    return json.dumps(build(), indent=1, sort_keys=True, ensure_ascii=False) + "\n"


if __name__ == "__main__":
    text = render()
    if "--check" in sys.argv:
        cur = open(OUT, encoding="utf-8").read() if os.path.exists(OUT) else ""
        if cur != text:
            print("docs/api/integration-openapi.json is out of date: run scripts/gen-openapi.py")
            sys.exit(1)
        print("docs/api/integration-openapi.json is up to date")
    else:
        with open(OUT, "w", encoding="utf-8") as f:
            f.write(text)
        print("wrote", os.path.relpath(OUT, ROOT), len(text), "bytes")
