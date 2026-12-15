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

PATHS = ("/api/enroll-tokens", "/api/enroll-tokens/{gid}", "/api/integration/hosts",
         "/api/integration/hosts/{host_id}", "/install/group/{group_token}", "/healthz")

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
    "hostname": {"type": ["string", "null"]}, "agent_version": {"type": ["integer", "null"]}}}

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
    "install_command": {"type": "string", "description": "Shell one-liner: curl, wget or python3."}}}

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
    ("get", "/api/integration/hosts"): (
        "List the agent hosts under the token's root folder", "hosts",
        {"type": "array", "items": {"$ref": "#/components/schemas/Host"}}, {}),
    ("get", "/api/integration/hosts/{host_id}"): (
        "Read one host", "hosts", {"$ref": "#/components/schemas/Host"}, {"404": "`host.missing`"}),
    ("patch", "/api/integration/hosts/{host_id}"): (
        "Change a host; only the fields sent are written", "hosts",
        {"allOf": [{"$ref": "#/components/schemas/Host"},
                   {"type": "object", "properties": {"changed": {"type": "boolean"}}}]},
        {"400": "`integration.badName`, `enroll.badFolder`, `host.badExternalId`, `host.badExternalUrl`",
         "403": "`host.needs2faNoToken`, `integration.cannotClear2fa`, `authz.denied`, "
                "`token.missingScope`, `enroll.notAllowed`, `enroll.tokenOnly`",
         "404": "`host.missing`",
         "409": "`host.externalIdTaken`, `host.hasJumpChildren`, `integration.changedMeanwhile`"}),
    ("delete", "/api/integration/hosts/{host_id}"): (
        "Retire a host (idempotent; `dry_run=true` changes nothing)", "hosts",
        {"$ref": "#/components/schemas/RetireResult"},
        {"403": "`host.needs2faNoToken`, `authz.denied`, `token.missingScope`, `enroll.notAllowed`, "
                "`enroll.tokenOnly`",
         "409": "`host.hasLiveSessions`, `host.hasJumpChildren`, `integration.changedMeanwhile`"}),
}


def build() -> dict:
    from fastapi.openapi.utils import get_openapi
    from app import config
    from app import api, hosts_api
    # rutele stau pe routerele modulelor (aplicaţia le montează, nu le copiază în `app.routes`)
    routes = [r for rt in (api.router, hosts_api.router) for r in rt.routes
              if getattr(r, "path", None) in PATHS]
    doc = get_openapi(
        title="EverShell integration API", version=config.GATEWAY_VERSION, routes=routes,
        description=(
            "What an external control plane needs: enroll new machines, keep the hosts under a "
            "root folder in step, retire them, and receive host events. Every call carries an "
            "automation token (`Authorization: Bearer wt_…`) with the scope named on the "
            "operation; the token works only in the root folder fixed on it. Errors are "
            "`{detail, code, vars}`; branch on `code`. Full prose: docs/INTEGRATION-KOLOKAT.md "
            "and docs/AUTOMATION-TOKENS.md."))
    doc["servers"] = [{"url": "https://webterm.example", "description": "Your gateway's public URL"}]
    comp = doc.setdefault("components", {})
    comp.setdefault("schemas", {}).update({
        "Error": ERROR, "Host": HOST, "EnrollToken": ENROLL_ROW, "EnrollTokenIssued": ENROLL_NEW,
        "RetireResult": RETIRE, "HostEvent": EVENT})
    comp["securitySchemes"] = {"automationToken": {
        "type": "http", "scheme": "bearer",
        "description": "An automation token (`wt_…`) created in Settings → Access & automation "
                       "with the `enroll` and/or `hosts` scope and a root folder."}}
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
                       "Run on the machine, as the OS user the agent should run as.",
        "security": [],
        "parameters": inst.get("parameters", []) + [
            {"name": "external_id", "in": "query", "required": False, "schema": {"type": "string"},
             "description": "Your id for this machine (tokens issued through the API only)."},
            {"name": "name", "in": "query", "required": False, "schema": {"type": "string"},
             "description": "Host name, 1–120 characters; default: the machine's hostname."}],
        "responses": {
            "200": {"description": "The install script", "content": {"text/plain": {"schema": {"type": "string"}}}},
            "400": {"description": "`host.badExternalId`, `integration.badName`", "content": err},
            "404": {"description": "`enroll.invalid`: unknown, expired, revoked or used up", "content": err},
            "409": {"description": "`host.externalIdTaken` (no use is spent)", "content": err}}})
    hz = doc["paths"]["/healthz"]["get"]
    hz.update({"summary": "Liveness probe: the process answers and the database is reachable",
               "operationId": "healthz", "security": [],
               "responses": {"200": {"description": "OK", "content": {"application/json": {"schema": {
                   "type": "object", "properties": {"ok": {"type": "boolean"}}}}}},
                   "503": {"description": "`gateway.dbUnavailable`", "content": err}}})
    doc["webhooks"] = {"hostEvent": {"post": {
        "summary": "Host event sent to WEBTERM_INTEGRATION_WEBHOOK_URL",
        "description": "Only for hosts that have an external_id. Signed: `X-EverShell-Signature: "
                       "sha256=<hex>` is HMAC-SHA256(secret, `<X-EverShell-Timestamp>.<raw body>`). "
                       "Answer 2xx within 10 seconds; anything else (redirects included) is "
                       "retried after 5 s, 30 s, 2 min and 10 min, then dropped.",
        "parameters": [{"name": n, "in": "header", "required": True, "schema": {"type": "string"}}
                       for n in ("X-EverShell-Event", "X-EverShell-Delivery",
                                 "X-EverShell-Timestamp", "X-EverShell-Signature")],
        "requestBody": {"required": True, "content": {"application/json": {
            "schema": {"$ref": "#/components/schemas/HostEvent"}}}},
        "responses": {"2XX": {"description": "Received"}}}}}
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
