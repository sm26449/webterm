"""System health (3.6.8) — one list of everything that can fail silently.

The owner's principle: whatever WebTerm cannot fix from the UI, it DETECTS, NOTIFIES, EXPLAINS and
RECOMMENDS — with the exact command. Before this release each of these failed quietly somewhere:
a host timer that only told journald, a Cloudflare token revoked months ago, an SMTP server that
had been refusing alerts for weeks (visible only in the Notifications tab), an agent update
deferred forever by a session nobody closes, an SSO outage that looked like "denied", an audit
retention that swallowed its own exception…

How it works:
  * a REGISTRY of checks (`CHECKS`), each an async function returning a `Result` (or None = not
    applicable here). Three tiers: `fast` (every 30 s — memory, DB and small-file reads only),
    `hourly` (bounded network: the IdP probe), `daily` (the forward-domain DNS probe). Each check
    runs under its own timeout; a check that raises becomes a visible "the check itself failed"
    row, never a silent "ok";
  * results are persisted in `health_checks` (the admin CLI and upgrade.sh read the same rows:
    one source of truth). A result never holds a command STRING — only template ids + parameters,
    rendered by healthcmd.py when shown or typed;
  * alerting on TRANSITIONS: to warning/critical → one alert (escalation fires again, the same
    level does not, except a daily reminder for critical); back to ok/info → one "resolved".
    Per check `alert` mode: `transition` (default), `none` (another module already alerts —
    certmon, the backup scheduler, the signing-key nag), `inapp` (the alert-delivery check: it
    must NOT go through the channel that is failing, so it writes the in-app history only — no
    email, no webhook, no loop), `version` (once per new EverShell version);
  * mute: 7 days, 30 days or "until it changes" (the result's signature), audited.

What it deliberately does NOT do: run anything privileged. The gateway gets no new privilege —
host facts arrive as status files written by root helpers on the host (hoststatus.py, untrusted
input), and every fix that needs root is a command an Owner copies or has typed (not run) into a
terminal on the gateway host.
"""

from __future__ import annotations

import asyncio
import calendar
import json
import logging
import os
import re
import time
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Optional

# INV-10 (docs/design/INVARIANTS.md): gateway-ul nu capătă puteri noi pe host: detectează, anunță, recomandă comanda.
from . import (agentca, alert_history, backup, bootkeys, config, conntypes, ctlsock, db, edgeguard, edgemtls, erasure,
               migration, fwddomain, healthcmd, hoststatus, mqttevents, mqtthold, mqttlink, netnames, owners)

log = logging.getLogger("webterm")

SEVERITIES = ("ok", "info", "warning", "critical")
RANK = {s: i for i, s in enumerate(SEVERITIES)}
FAST_TICK = 30.0
HOURLY = 3600.0
DAILY = 86400.0
CHECK_TIMEOUT = 10.0             # per check (the network ones bound themselves tighter)
NETWORK_TIMEOUT = 20.0
# the IdP probe may retry a transient blip (oidc.probe, 3.6.20): one slow attempt (discovery +
# JWKS, up to ~20 s) plus a bounded retry budget. Give it headroom over NETWORK_TIMEOUT so a
# legitimate retry sequence is not cancelled mid-flight (which would orphan the to_thread probe).
PROBE_TIMEOUT = 35.0
MANUAL_MIN_INTERVAL = 30.0       # "Re-check now": at most once per 30 s, instance-wide
REMIND_CRITICAL = 24 * 3600.0    # a critical that stays critical is re-sent once a day
MIN_REALERT = 600.0              # a flapping check does not alert more than every 10 min
PERSIST_EVERY = 600.0            # unchanged results: refresh checked_at in the DB every 10 min
SESSION_WARN = 28                # of core.MAX_SESSIONS_HINT (32)
MAX_HOSTS_IN_RESULT = 50
DOCS = {"authentik_upgrade": "docs/AUTHENTIK-UPGRADE.md", "heartbeat": "docs/INSTALL.md#dead-man-switch",
        "host_health": "docs/INSTALL.md#system-health",
        "host_requirements": "docs/INSTALL.md#supported-hosts",
        "break_glass": "docs/ROLES.md#break-glass-promote-from-the-server",
        "encryption": "docs/INSTALL.md#encryption-at-rest"}
# FL-12 (audit 2026-10-17): a helper that has never reported is "not installed yet" for the
# first minutes after the gateway starts (install.sh / upgrade.sh is still running) and a
# warning after that — an upgrade from < 3.6.9 in one jump leaves the host kit uninstalled
# and nothing else says so.
HELPER_GRACE = 600.0
_STARTED = time.time()
OWNER_EXPIRY_SOON = 7 * 86400     # FL-14: the last (time-bound) Owner ends in under a week
K_LAST_RUN = "health_last_run"
K_BEHIND = "health_agent_behind_since"
K_JANITOR = "janitor_state"
K_RESTORE_VERIFIED = "restore_verified_at"
K_UPDATE_ALERTED = "health_update_alerted"


@dataclass
class Result:
    severity: str
    key: str                                     # health.msg.<key> (en.ts / ro.ts / MESSAGES)
    params: dict = field(default_factory=dict)   # scalars only, bounded (see _clean_params)
    rec: str = ""                                # health.rec.<rec>
    commands: list = field(default_factory=list)  # [{"t": template, "p": {...}}] — healthcmd.py
    action: str = ""                             # a UI action id, see ACTIONS
    hosts: list = field(default_factory=list)    # host ids concerned (names resolved per viewer)
    doc: str = ""                                # key of DOCS


ACTIONS = ("settings:notifications", "settings:backup", "settings:signing", "settings:certificates",
           "settings:sso", "agent_update", "autostart", "settings:forward", "about:update",
           "settings:enroll")


@dataclass
class Check:
    id: str
    # fast   = re-evaluated every FAST_TICK (dynamic: disk, sessions, agents, the SSO probe…)
    # config = only changes on an admin action or at boot (roles, backup schedule, enrol tokens):
    #          run at startup + hourly + on a manual "Re-check now", not every 30 s. (PF-02)
    # hourly / daily = their own cadence.
    tier: str                     # fast | config | hourly | daily
    fn: Callable[[], Awaitable[Optional[Result]]]
    source: str = "gateway"       # gateway | host_helper
    alert: str = "transition"     # transition | none | inapp | version
    kind: str = "health"          # alert_history kind (preferences)
    timeout: float = CHECK_TIMEOUT
    # can this check ever return `critical`? Muting such a check needs certs.renew (the Owner):
    # security review 3.6.8 (L1) — an Admin must not silence, even pre-emptively, a check that
    # can turn critical and so hide it from the Owner. tests/syshealth_test.py keeps it honest.
    critical: bool = False


# ── English text (emails, webhook, the admin CLI). The UI uses en.ts / ro.ts with the SAME keys
# (tests/syshealth_test.py keeps them in step). {placeholders} = params.
MESSAGES = {
    # host helpers
    "helper_missing": "The host helper (scripts/host-health.sh) has never reported",
    "helper_stale": "The host helper last reported {age} ago",
    "helper_timers": "Host timers are not active: {timers}",
    "helper_invalid": "A host status file was refused ({file}: {error})",
    "helper_ok": "The host helper reports regularly",
    # roles (audit 2026-10-17: RB-01, FL-14)
    "no_owner": "No active account holds the Owner role over all hosts",
    "no_permanent_owner": "No active account holds a PERMANENT Owner role over all hosts; the last time-bound Owner ends in {days} day(s)",
    "permanent_owner_expiring": "The last Owner over all hosts is time-bound and ends in {days} day(s); nobody holds a permanent Owner role",
    "permanent_owner_ok": "{count} account(s) hold a permanent Owner role over all hosts",
    "no_break_glass": "No active permanent Owner has a local password (no break-glass account)",
    "break_glass_ok": "{count} permanent Owner(s) can sign in with a local password (break-glass)",
    "host_backup_failed": "The host backup failed: {message}",
    "host_backup_stale": "The last host backup report is {age} old",
    "host_backup_missing": "The backup timer is enabled but has never reported",
    "host_backup_pending": "The host backup has not run since the host scripts were updated — next run in {next}",
    "host_backup_ok": "Host backup OK ({age} ago)",
    "cert_check_failed": "The host certificate check failed: {message}",
    "cert_check_stale": "The host certificate check last reported {age} ago",
    "cert_check_missing": "The certificate check timer is enabled but has never reported",
    "cert_check_pending": "The certificate check has not run since the host scripts were updated — next run in {next}",
    "cert_check_ok": "Host certificate check OK",
    "cleanup_failed": "The Docker cleanup failed: {message}",
    "cleanup_stale": "The Docker cleanup last reported {age} ago",
    "cleanup_missing": "The Docker cleanup timer is enabled but has never reported",
    "cleanup_pending": "The Docker cleanup has not run since the host scripts were updated — next run in {next}",
    "cleanup_ok": "Docker cleanup OK ({pct}% free after it)",
    "cf_token_invalid": "The Cloudflare DNS token is {status}",
    "cf_token_expiring": "The Cloudflare DNS token expires on {expires}",
    "cf_token_unknown": "The Cloudflare DNS token could not be checked: {message}",
    "cf_token_stale": "The Cloudflare DNS token was last checked {age} ago",
    "cf_token_ok": "The Cloudflare DNS token is active",
    "authentik_drift": "Authentik (compose project {project}) runs {running}; EverShell pins {pinned}",
    "authentik_ok": "Authentik runs the pinned version ({running})",
    # gateway
    "disk_critical": "The gateway disk has {pct}% free ({free} of {total})",
    "disk_low": "The gateway disk has {pct}% free ({free} of {total})",
    "disk_ok": "Gateway disk: {pct}% free",
    "delivery_email_failed": "Email alerts are failing: {error}",
    "delivery_webhook_failed": "Webhook alerts are failing: {error}",
    "delivery_ok": "Alert delivery works",
    "mqtt_held": "Event publishing (MQTT) is held after a restore or a move: an Owner must decide in Settings",
    "mqtt_receipt_unreadable": "Event publishing (MQTT) is held: the restore receipt cannot be read and needs a manual repair",
    "mqtt_collision": "Another EverShell publishes as this deployment (MQTT client id taken over): reconnecting has stopped",
    "mqtt_refused": "The MQTT broker refuses EverShell's connection ({code})",
    "mqtt_disconnected": "Event publishing (MQTT) has been disconnected for {minutes} min ({code})",
    "mqtt_status_refused": "The MQTT broker refuses EverShell's status publish (not authorized)",
    "mqtt_env_invalid": "The WEBTERM_MQTT_* configuration is invalid ({code}) and is not used",
    "mqtt_connect_stuck": "An MQTT connection attempt has been stuck for over a minute (DNS?)",
    "mqtt_cert_expiring": "The MQTT broker's certificate expires in {days} day(s)",
    "mqtt_unclean_stop": "The previous stop was not clean: events since the last start may be missing",
    "mqtt_receipt_unlink": "The resolved restore receipt could not be removed; it is removed at the next start",
    "mqtt_supervisor_down": "Event publishing (MQTT) is on, but its connection supervisor is not running",
    "mqtt_ok": "Event publishing (MQTT) is connected",
    "mqtt_lineage_failed": "Event publishing (MQTT) cannot store this process's incarnation, so it does not connect",
    "mqtt_snapshot_refused": "The MQTT broker refuses EverShell's snapshot publish (not authorized)",
    "mqtt_snapshot_limit": "The MQTT broker's maximum packet size cannot hold even an empty snapshot: nothing is published",
    "mqtt_not_retired": "{count} old MQTT destination(s) were not retired: clean them up by hand, then dismiss",
    "mqtt_handoff_blocked": "An MQTT destination retirement belongs to another deployment id and does not run",
    "mqtt_incomplete": "The MQTT snapshot has been incomplete for over 10 minutes: {families}",
    "mqtt_kinds_unreadable": "The MQTT event-kind switches cannot be read: no event kind is published until they are saved again",
    "mqtt_events_lost": "{count} MQTT event(s) could not be delivered in the last 24 hours ({reasons})",
    "mqtt_env_password": "The MQTT broker password is set as WEBTERM_MQTT_PASSWORD, so it is visible in the container's environment",
    "mqtt_managed_missing": "Event publishing (MQTT) uses the bundled broker, but its client files are missing or invalid",
    "mqtt_managed_moved": "The bundled broker's client files name another broker than the one saved: publishing stopped until an Owner saves the source again",
    "no_channel": "No external alert channel (email or webhook) is configured",
    "channel_ok": "An external alert channel is configured",
    "agents_outdated": "{count} agent(s) have been behind v{version} for more than {days} days",
    "agents_behind_recent": "{count} agent(s) are not yet on v{version}",
    "agents_current": "Every connected agent is on v{version}",
    "agents_no_autostart": "{count} agent(s) will not start again after a reboot",
    "agents_autostart_ok": "Every agent that reports it starts at boot",
    "agents_python_old": "{count} agent(s) run on a Python older than 3.6 (the agent's minimum): file operations fail there",
    "agents_python_likely": "{count} agent(s) run on an OS whose Python is older than 3.6 (the agent's minimum): file operations will fail there",
    "agents_python_ok": "No agent shows signs of a Python older than 3.6",
    "agents_fwd_policy_gap": "{count} agent(s) open forwards or jump connections to a host name without checking where it points; update to agent 63",
    "agents_fwd_policy_ok": "Every connected agent that opens forwards by name checks where the name points",
    "agents_update_blocked": "{count} agent(s) refuse the signed update",
    "agents_update_ok": "No agent refuses updates",
    "agents_clock_skew": "{count} agent(s) have a clock off by up to {skew} s",
    "agents_clock_ok": "Agent clocks agree with the gateway",
    "mtls_pending": "{count} connected agent(s) still connect with their token only",
    "mtls_expiring": "{count} agent client certificate(s) expire within 30 days and have not renewed",
    "mtls_ca_expiring": "The agent CA expires on {date}",
    "mtls_off": "Agent mTLS is off ({reason})",
    "mtls_broken": "Agent mTLS is not working ({reason} {error}): hosts that require their certificate may be unable to connect",
    "mtls_ok": "Every connected agent uses its client certificate",
    "edge_proxy_ip": "Traefik is refusing agent handshakes over the per-IP limit: {count} since {since} (authentication unknown)",
    "edge_proxy_global": "Traefik is refusing agent handshakes over the global limit: {count} since {since} (authentication unknown)",
    "edge_proxy_deny": "Traefik refused {count} agent handshake(s) from blocked addresses since {since}, before they reached the gateway",
    "edge_auth_refused": "The gateway refused {count} agent handshake(s) for a bad token, instance or path since {since}",
    "edge_telemetry_down": "Agent handshake telemetry from the proxy has been unavailable for {age}",
    "edge_ok": "No agent handshake is being refused",
    "sessions_near_cap": "{count} host(s) are at {threshold}+ of {limit} sessions",
    "sessions_ok": "No host is near its session limit",
    "signing_unsigned": "Agent updates cannot be delivered: no signing key and no signature",
    "signing_locked": "The signing key is locked: {behind} agent(s) cannot update",
    "signing_ok": "Agent updates are signed",
    "sso_broken": "SSO is failing ({kind}): {count} failed sign-in(s) in the last hour",
    "sso_probe_failed": "The identity provider is unreachable ({kind}): {error}",
    "sso_ok": "SSO works",
    "insecure_forwards": "Port forwarding is on while EverShell runs on plain http://",
    "sso_ungated": "SSO is on without WEBTERM_OIDC_ALLOWED_GROUPS",
    "enroll_orphans": "{count} live group enrollment token(s) have no creator account",
    "enroll_ok": "Every live group enrollment token has a creator account",
    "janitor_failed": "The daily cleanup failed: {steps}",
    "janitor_stale": "The daily cleanup last ran {age} ago",
    "janitor_ok": "The daily cleanup runs",
    "db_compact": "The database is {size}, {free_pct}% of it free pages",
    "db_ok": "Database: {size}",
    "backup_none": "No automatic backup is configured",
    "backup_ok": "An automatic backup runs",
    "backup_no_offhost": "No backup leaves this machine",
    "offhost_ok": "Backups are copied off this machine",
    "restore_never_verified": "No backup has ever been verified",
    "restore_verified_old": "A backup was last verified {days} days ago",
    "restore_ok": "A backup was verified {days} days ago",
    "restore_verify_failed": "The last restore test failed: {message}",
    "backup_verify_failed": "The backup set's restore test did not pass: {message}",
    "backup_verify_overdue": "The backup set's restore test last reported {age} ago",
    "backup_verify_ok": "The backup set's restore test passed ({age} ago)",
    "backup_inapp_failed": "The scheduled backup failed ({stage}): {error}",
    "backup_inapp_ok": "The scheduled backup works",
    "cert_ok": "TLS certificate for {name}: {days} days left",
    "cert_expiring": "TLS certificate for {name} expires in {days} days",
    "cert_expired": "TLS certificate for {name} has expired",
    "cert_default": "Traefik serves its default certificate for {name}",
    "cert_mismatch": "The certificate served for {name} does not cover it",
    "cert_error": "The TLS certificate for {name} could not be checked",
    "heartbeat_failing": "The dead-man switch ping is failing: {error}",
    "heartbeat_off": "No dead-man switch (WEBTERM_HEARTBEAT_URL) is configured",
    "heartbeat_ok": "The dead-man switch is pinged every {minutes} min",
    "update_available": "EverShell {latest} is available (running {current})",
    "update_current": "EverShell is up to date ({current})",
    "clock_skew": "The gateway clock is off by {skew} s",
    "clock_ok": "The gateway clock is right",
    "forward_dns_missing": "No DNS record answers for *.{domain}",
    "forward_dns_ok": "Forward DNS for *.{domain} answers",
    "check_failed": "This check could not run: {error}",
    "crypto_legacy": "Encryption at rest is off: the vault key is stored in the data volume",
    "crypto_reduced": "Reduced protection: the master key is stored in the data volume",
    "crypto_env": "The master key comes from WEBTERM_MASTER_KEY, visible in the container's metadata",
    "crypto_protected": "Encryption at rest is on (master key: {source})",
    "crypto_raw_copies": "{count} backup file(s) still contain the old vault key in clear",
    "crypto_raw_copies_offhost": "{offhost} off-host backup(s) at {destination} were made before the migration and may still hold the old vault key",
    "crypto_raw_copies_both": "{count} backup file(s) here still contain the old vault key in clear, and {offhost} off-host backup(s) at {destination} were made before the migration",
    "crypto_raw_copies_ok": "No stored backup contains the old vault key",
    "migration_done": "Every recording is encrypted ({converted} migrated from plaintext)",
    "migration_progress": "Migrating recordings to encrypted storage: {done} of {total} done, {mb} MB left ({one_kind} one-kind, {orphans} orphans)",
    "recompaction_progress": "Compressing encrypted recordings: {done} done, {left} left ({mb} MB), {saved} MB saved so far",
    "recompaction_failed": "{failed} encrypted recordings could not be compressed and stay in the older format, still readable ({error})",
    "recompaction_corrupt": "{failed} encrypted recording(s) failed their integrity check and were left untouched for investigation ({error}). Sessions: {sessions}",
    "recompaction_oversize": "{count} encrypted recording(s) are too large to compress in the background and stay in the older format, still readable",
    "migration_failed": "{failed} recording file(s) could not be migrated and {stray} are outside the inventory; their plaintext is kept ({error}). Sessions: {sessions}",
    "ctl_socket_ok": "Host live backups go through the gateway's backup control socket",
    "ctl_socket_unavailable": "The backup control socket is not available, so host live backups (backup.sh with the app running) are refused: {error}",
    "erasure_ok": "Erased recordings are journalled and attested off-host",
    "erasure_journal_broken": "The erasure journal is damaged ({diag}): every recording is quarantined",
    "erasure_uncertain": "An erasure did not finish ({diag}): erasure is refused until the gateway restarts",
    "erasure_journal_full": "The erasure journal is full ({n} of {cap}): new erasures are refused",
    "erasure_journal_near_cap": "The erasure journal is nearly full ({n} of {cap})",
    "erasure_unproven": "Erasures after the backup of {date} cannot be proven: restored recordings stay quarantined",
    "erasure_conflict": "Two erasure journals disagree: the quarantine cannot be lifted",
    "erasure_local_only": "Erasures survive restores on this volume only: no off-host destination is configured",
    "erasure_unattested": "Erasure {n} is not attested on {destination} (since {since})",
    "erasure_rolled_back": "The erasure attestations on {destination} are older than recorded (rolled back)",
    "erasure_dest_ahead": "{destination} holds an erasure journal newer than this server's (n={n}) that cannot be verified: every recording is quarantined",
}
WHY = {
    "host.helper": "Host timers (backup, certificate check, Docker cleanup) and the Cloudflare token are only visible to EverShell through this helper.",
    "host.backup": "A nightly backup that fails quietly is worse than none: you believe you have one.",
    "host.backup_verify": "A backup set is only as good as the indexes it can still restore; this test rebuilds and checks each one.",
    "host.cert_check": "It is the host-side second opinion on the certificate Traefik serves.",
    "host.docker_cleanup": "Without it old images and build cache fill the disk the database lives on.",
    "host.cloudflare": "DNS-01 certificates (the forward wildcard) renew only with a valid token; a revoked or expired one fails silently until the certificate expires.",
    "host.authentik": "Authentik must be upgraded one release line at a time; a large jump can break its database migration.",
    "gateway.disk": "When the data volume fills up, logins fail with 500 while the container still reports healthy.",
    "alerts.delivery": "If alerts cannot leave, every other alert is silent too. This one is shown in the app only, never through the failing channel.",
    "alerts.channel": "Without email or a webhook, alerts only reach people who open EverShell.",
    "alerts.mqtt": "Consumers of the MQTT snapshot (Klopot, Home Assistant) see stale data when EverShell cannot publish; a restored copy must never publish as the original.",
    "agents.outdated": "An agent defers its update while sessions are open; a session that never closes keeps it on old code forever.",
    "agents.autostart": "After a reboot such a host stays offline until someone starts the agent by hand.",
    "agents.fwd_policy": "EverShell refuses forward targets that are the cloud metadata service or a link-local address. For a host name, only the agent sees what it resolves to; agents before 63 connect without checking, so a name pointing at the metadata service inside that network gets through.",
    "agents.python": "The agent needs Python 3.6+. On 3.5 it connects and runs terminals, but every file listing — and so every upload — fails with an internal error.",
    "agents.update_blocked": "A host that refuses updates stays without the fixes shipped since.",
    "agents.clock": "A wrong clock breaks TOTP codes, SSO tokens and the order of audit entries.",
    "agents.mtls": "With its client certificate, an agent is checked by Traefik during the TLS handshake: a copied token alone no longer opens a connection, and clients without a certificate never reach the gateway.",
    "agents.handshake": "Agents reconnect through one public route; a flood of handshakes there is stopped at the proxy, and you should know when that happens and whether real agents were caught in it.",
    "sessions.cap": "At the limit, new terminals on that host are refused.",
    "signing.state": "Agents only accept signed updates; without a usable key the fleet stays on old code.",
    "oidc.sso": "When SSO fails, every SSO account is locked out; with WEBTERM_OIDC_SSO_ONLY=1 there is no other way in.",
    "roles.permanent_owner": "A time-bound Owner cannot grant beyond its own end: when the last one expires, nobody can administer this EverShell from the UI.",
    "roles.break_glass": "Owners who sign in only through SSO are locked out with the identity provider; one permanent Owner with a local password is the way back in.",
    "config.forwards_http": "Without https the session cookie loses its __Host- prefix, so a forwarded page can plant a session cookie (session fixation).",
    "config.sso_ungated": "EverShell does not re-check the group, so who gets in is decided entirely by the identity provider.",
    "tokens.enroll_orphans": "A group enrollment token adds machines to the fleet. Offboarding revokes the tokens a person created — one whose creator account is gone (created before 3.6.11) is revoked by nobody until it expires.",
    "janitor": "It applies retention (transcripts, audit log); when it stops, the disk fills slowly and old data is kept longer than promised.",
    "db.size": "Deleted rows leave free pages; compacting returns the space.",
    "backup.coverage": "Without an automatic backup, a lost disk loses every host, credential and recording.",
    "backup.offhost": "A backup on the machine it protects does not survive losing that machine.",
    "backup.restore": "A backup that was never restored is a hope, not a backup.",
    "backup.inapp": "Until fixed, the local snapshots age out and there is no fresh copy of the vault.",
    "certs": "Browsers refuse an expired or wrong certificate.",
    "heartbeat": "Nothing inside EverShell can report that EverShell itself is down. An outside monitor that expects a regular ping can.",
    "update.available": "New releases carry security fixes.",
    "clock.gateway": "A wrong clock breaks TOTP codes, SSO tokens and certificate checks.",
    "forward.dns": "Port-forward links open on *.<domain>; without a wildcard DNS record they do not resolve.",
    "crypto.protection": "Backups and snapshots of a protected volume cannot be read without the master key held apart from the data.",
    "crypto.legacy_copies": "A backup made before the migration holds the old vault key in clear: whoever has the file can read the credentials it protected.",
    "crypto.erasure": "An erased recording must stay erased after a restore; that needs the erasure journal intact and a copy of its head off this machine.",
    "crypto.migration": "Until every old recording is migrated, its plaintext copy is still on the disk, readable by whoever can read the volume.",
    "crypto.backup_socket": "A host backup taken while the app runs must go through the app, so the copy of the database and of the encrypted recordings is consistent.",
}
RECS = {
    "install_helper": "Install it on the gateway host: it adds an hourly systemd timer and changes nothing else.",
    "helper_never_ran": "Install it on the gateway host (sudo ./scripts/host-health.sh --install): it adds an hourly systemd timer and changes nothing else. If you upgraded from a version before 3.6.9 in one jump, run ./upgrade.sh a second time: the old upgrade script does not install the host kit (host-health, cert-renew, docker-cleanup).",
    "promote_owner": "Make another account a permanent Owner over all hosts: Settings → People & roles → Accounts (an Owner grants Owner with no end), or on the gateway host, in the EverShell directory: docker compose -f docker-compose.prod.yml exec -u webterm app python3 -m app.admin promote <email>. You type that command; EverShell never runs it.",
    "break_glass_password": "Make an account that signs in with a local password a permanent Owner (Settings → People & roles → Accounts, or on the gateway host, in the EverShell directory: docker compose -f docker-compose.prod.yml exec -u webterm app python3 -m app.admin promote <email>). An SSO-only Owner can get a local password with python3 -m app.admin passwd <email> — it then loses the roles its SSO groups gave. You type these commands; EverShell never runs them.",
    "check_timer": "Look at the unit's journal, then start it once by hand to see it succeed.",
    "mtls_pending": "Agents from version 61 get their certificate by themselves on their next connection; older ones need the agent update. If one stays on its token, look at its events: a network that cannot reach the agents name, or a TLS-intercepting proxy, keeps it there.",
    "mtls_broken": "Look at the gateway log for \"edgemtls\". If it cannot be fixed now, set WEBTERM_AGENT_MTLS=off and recreate the app container: agents fall back to their token until it is fixed.",
    "mtls_renew": "An agent renews its certificate while connected. One that stays offline past the expiry connects with its token again (if it was never required) or needs re-enrolling.",
    "edge_review": "See Refused connections and sign-ins below. A burst right after an outage settles by itself: agents back off up to a minute between tries. A steady stream from many addresses is a flood; the limits keep it away from the gateway.",
    "edge_telemetry": "Check that the Traefik service runs and that WEBTERM_AGENT_RL_METRICS_URL points at its internal metrics entry point; the limits keep working without it, only the counts are missing.",
    "timer_pending": "Nothing is wrong: the timer has not fired since the update. To see it work now, start it once.",
    "run_upgrade": "Your host scripts predate 3.6.8 — run upgrade.sh to refresh them.",
    "cf_token": "Create a new token (Zone:DNS:Edit on the zone) in the Cloudflare dashboard, put it in secrets/cf_dns_api_token, then recreate Traefik.",
    "authentik_steps": "Step through the minor releases, never skip one (2026.5.x must go straight to 2026.8.3 or later), with a database backup first — follow docs/AUTHENTIK-UPGRADE.md, or use scripts/authentik-upgrade.sh.",
    "free_disk": "Run the Docker cleanup, lower WEBTERM_ARCHIVE_DAYS / WEBTERM_TRANSCRIPT_MAX_BYTES, or grow the volume.",
    "fix_channel": "Open Settings → Alert delivery, fix the server or URL and send a test.",
    "fix_mqtt": "Open Settings → Alert delivery → Event publishing (MQTT): check the broker URL, credentials and CA, then send a test.",
    "mqtt_decide": "Open Settings → Alert delivery → Event publishing (MQTT) and decide whether this instance replaces the original or is a separate copy.",
    "mqtt_repair_receipt": "Inspect DATA_DIR/restore-receipt.json on the gateway host and remove it by hand as the install's owner (docs/RUNBOOK.md); publishing stays held until then.",
    "mqtt_reconnect": "Stop the other EverShell that uses this deployment id, then an Owner clicks Reconnect in Settings.",
    "mqtt_password_file": "Move the password to a file (WEBTERM_MQTT_PASSWORD_FILE, a path inside the container such as /run/webterm-mqtt/…), empty WEBTERM_MQTT_PASSWORD in .env and redeploy; or store the credential in Settings.",
    "fix_mqtt_managed": "Check secrets/mqtt-client/ in the install directory (re-run the provisioning if it is missing), then an Owner saves the bundled-broker source again in Settings → Alert delivery → Event publishing (MQTT).",
    "add_channel": "Add an SMTP server or a webhook in Settings → Alert delivery.",
    "force_update": "Update the agent now from its host card (sessions survive the restart).",
    "enable_autostart": "Turn on “starts at boot” for these hosts.",
    "python_side_by_side": "Install Python 3.6 or newer next to the system one and run the agent with it (see “Supported hosts” in the install guide). Terminals keep working meanwhile.",
    "reinstall_agent": "Reinstall the agent on these hosts (they were enrolled before the signing key existed).",
    "fix_agent_clock": "Enable time sync (NTP) on these hosts.",
    "close_sessions": "Close sessions you no longer need on these hosts.",
    "signing_key": "Settings → Access & automation → Agent signing key.",
    "sso_check": "Check the IdP is up and reachable from the gateway, the client secret, and the clock; local accounts and passkeys still work.",
    "use_https": "Serve EverShell over https, or turn port forwarding off.",
    "sso_groups": "Bind the EverShell application to a group in the IdP, or set WEBTERM_OIDC_ALLOWED_GROUPS. If the IdP already gates it, mute this.",
    "revoke_orphan_enroll": "Settings → Access & automation → Bulk enrollment marks them “creator gone”: revoke the ones nobody needs any more (machines already enrolled keep working). If one is still in use, mute this.",
    "janitor_logs": "Look at the gateway log for “janitor”; the next run retries.",
    "compact_db": "Compacting stops the gateway for a moment (it needs the data directory to itself): run it in a quiet minute. If it fails, start the gateway again with docker compose … start app.",
    "enable_backup": "Turn on the scheduled backup in Settings → Backup, or install the host backup timer.",
    "add_offhost": "Add an off-host destination (Settings → Backup → off-host copy) or WEBTERM_BACKUP_RSYNC/REMOTE for the host timer.",
    "verify_backup": "Verify a backup in Settings → Backup (it decrypts it and checks the database, nothing is restored).",
    "fix_backup": "Settings → Backup shows the last error.",
    "renew_cert": "Settings → Network & certificates shows the renewal command.",
    "heartbeat_check": "Check WEBTERM_HEARTBEAT_URL and that the gateway can reach it.",
    "heartbeat_setup": "Set WEBTERM_HEARTBEAT_URL to a healthchecks.io (or similar) ping URL; it alerts you when the pings stop.",
    "upgrade": "Upgrade on the gateway host (it backs up first and rolls back on failure).",
    "fix_clock": "Enable time sync (NTP) on the gateway host.",
    "forward_dns": "Create a wildcard DNS record *.<domain> pointing at this server (Settings → Network & certificates → Port forwarding).",
    "enable_master_key": "Create a master key file outside the data volume, point WEBTERM_MASTER_KEY_FILE at it and restart: the volume migrates once (docs/INSTALL.md, Encryption at rest). Keep a copy of the key off this machine.",
    "key_in_volume": "WEBTERM_KEY_IN_VOLUME=1 keeps the key next to the data it protects: any copy of the volume includes it. New installations should use an external key file.",
    "key_file": "Put the key in a file (mode 0400, owned by the service user) and use WEBTERM_MASTER_KEY_FILE instead of WEBTERM_MASTER_KEY.",
    "raw_copies": "Settings → Backup lists them (.wtsnap and pre-restore .keep files). Scheduled .wtsnap files expire after 7 days; delete the .keep files once you no longer need them, and treat every off-host copy made before the migration as holding the old key.",
    "raw_copies_offhost": "They are encrypted with your backup passphrase, but inside they hold the vault key from before the migration. Delete them at the destination once newer backups exist (the off-host retention removes them in time), and keep the passphrase as safe as the master key until then.",
}


# ── small helpers ────────────────────────────────────────────────────────────────────────────
def _age(seconds: float) -> str:
    s = max(0, int(seconds))
    if s < 3600:
        return "%d min" % max(1, s // 60)
    if s < 2 * 86400:
        return "%d h" % (s // 3600)
    return "%d days" % (s // 86400)


def _gb(n: float) -> str:
    return "%.1f GB" % (n / 1024 ** 3)


def _mb(n: float) -> str:
    return "%.1f MB" % (n / 1024 ** 2)


def _clean_params(p: dict) -> dict:
    """Scalars only, simple names, bounded strings, text scrubbed like alert params."""
    out = {}
    for k, v in (p or {}).items():
        if not isinstance(k, str) or not k.isidentifier() or len(k) > 32:
            continue
        if isinstance(v, bool) or isinstance(v, int):
            out[k] = v
        elif isinstance(v, float):
            out[k] = round(v, 1) if v == v else 0
        elif v is not None:
            out[k] = alert_history.scrub(hoststatus.clean_text(str(v), 200), 200)
    return out


async def _get(key: str, default: str = "") -> str:
    row = await db.fetchone("SELECT value FROM app_settings WHERE key=?", key)
    return row["value"] if row and row["value"] is not None else default


async def _set(key: str, value: str) -> None:
    await db.execute("INSERT INTO app_settings(key, value) VALUES(?,?) "
                     "ON CONFLICT(key) DO UPDATE SET value=excluded.value", key, value)


async def _get_json(key: str) -> dict:
    try:
        v = json.loads(await _get(key, "") or "{}")
        return v if isinstance(v, dict) else {}
    except ValueError:
        return {}


def _unit_cmds(unit: str) -> list:
    return [{"t": "unit_journal", "p": {"unit": unit}}, {"t": "unit_start", "p": {"unit": unit}}]


# ── host helper checks (hoststatus.py; untrusted files, validated there) ─────────────────────
_HOST: dict = {}          # the current snapshot, read once per fast tick by _host_snapshot()


def _host_snapshot() -> dict:
    global _HOST
    _HOST = hoststatus.read_all()
    return _HOST


def _timer(name: str) -> str:
    """enabled | disabled | missing | unknown (no helper report)."""
    hh = _HOST.get("host-health") or {}
    if hh.get("state") != "ok":
        return "unknown"
    return ((hh.get("data") or {}).get("timers") or {}).get(name, "unknown")


async def c_host_helper() -> Optional[Result]:
    snap = _host_snapshot()
    bad = [(sid, st.get("error", "")) for sid, st in snap.items() if st.get("state") == "invalid"]
    if bad:
        sid, err = bad[0]
        return Result("warning", "helper_invalid", {"file": sid + ".json", "error": err},
                      rec="install_helper", commands=[{"t": "host_health", "p": {}}])
    hh = snap.get("host-health") or {}
    if hh.get("state") == "missing":
        # FL-12: info while the gateway has just started, a warning once it has been up for
        # HELPER_GRACE — the host kit is missing (never installed, or an upgrade from < 3.6.9
        # whose old upgrade.sh did not install it)
        late = time.time() - _STARTED > HELPER_GRACE
        return Result("warning" if late else "info", "helper_missing", rec="helper_never_ran",
                      commands=[{"t": "host_health_install", "p": {}}], doc="host_health")
    if hh.get("stale"):
        return Result("warning", "helper_stale", {"age": _age(hh.get("age", 0))}, rec="check_timer",
                      commands=_unit_cmds("webterm-host-health.service"))
    timers = (hh.get("data") or {}).get("timers") or {}
    off = sorted(k for k, v in timers.items() if v != "enabled")
    if off:
        return Result("warning", "helper_timers", {"timers": ", ".join(off)}, rec="install_helper",
                      commands=[{"t": "host_health_install", "p": {}}])
    return Result("ok", "helper_ok")


PENDING_GRACE = 6 * 3600          # a daily timer that has not fired 30 h after an update is late
_KIT_KEY = {"backup": "backup", "cert-check": "cert_check", "docker-cleanup": "cleanup"}


def _never_reported(sid: str, unit: str, k_missing: str, k_pending: str,
                    now: Optional[float] = None) -> Result:
    """The timer is enabled but its status file does not exist. Three different situations
    (3.6.9 — right after an upgrade every daily timer looked broken):
      * the script cannot report (it predates 3.6.8) → warning, run upgrade.sh;
      * current script, installed/updated less than one interval (+ grace) ago → INFO: it has
        simply not fired yet; when it will, and how to run it now;
      * current script for longer than that → warning: the timer really is not running it.
    The kit report comes from host-health.sh ≥ 3.6.9; without it we keep the old wording."""
    now = time.time() if now is None else now
    hh = ((_HOST.get("host-health") or {}).get("data") or {})
    k = _KIT_KEY.get(sid, "")
    reports = hh.get("kit_" + k)
    if reports is None or reports is False:
        return Result("warning", k_missing, rec="run_upgrade", commands=_unit_cmds(unit))
    since = hh.get("since_" + k) or 0
    nxt = hh.get("next_" + k) or 0
    interval = hoststatus.IDS.get(sid) or 86400
    if since and now - since < interval + PENDING_GRACE:
        eta = nxt - now if nxt > now else max(60, since + interval - now)
        return Result("info", k_pending, {"next": _age(eta)}, rec="timer_pending",
                      commands=[{"t": "unit_start", "p": {"unit": unit}}])
    return Result("warning", k_missing, rec="check_timer", commands=_unit_cmds(unit))


def _status_check(sid: str, unit: str, timer: str, keys: tuple, fail_sev: str = "warning",
                  ok_params=None):
    """Shared shape for a timer that reports through a status file: failed / stale / never
    reported while its timer is enabled / ok. Not applicable when neither file nor timer exist."""
    async def fn() -> Optional[Result]:
        st = _HOST.get(sid) or hoststatus.read(sid)
        k_failed, k_stale, k_missing, k_ok = keys
        if st.get("state") != "ok":
            if st.get("state") == "missing" and _timer(timer) == "enabled":
                return _never_reported(sid, unit, k_missing, k_missing.replace("_missing", "_pending"))
            return None                 # not installed here (or refused: host.helper says why)
        if st["status"] in ("error", "warn"):
            # `warn` = it ran but part of it failed (e.g. the off-host copy, one prune step)
            return Result(fail_sev if st["status"] == "error" else "warning", k_failed,
                          {"message": st.get("message") or "?"},
                          rec="check_timer", commands=_unit_cmds(unit))
        if st.get("stale"):
            return Result("warning", k_stale, {"age": _age(st.get("age", 0))}, rec="check_timer",
                          commands=_unit_cmds(unit))
        return Result("ok", k_ok, (ok_params(st) if ok_params else {}))
    return fn


c_host_backup = _status_check(
    "backup", "webterm-backup.service", "webterm-backup.timer",
    ("host_backup_failed", "host_backup_stale", "host_backup_missing", "host_backup_ok"),
    fail_sev="critical", ok_params=lambda st: {"age": _age(st.get("age", 0))})
async def c_host_backup_verify() -> Optional[Result]:
    """3.9.x seturi: restore test-ul întregului set (`backup-verify`, scris de backup.sh). Fără
    înregistrare = nu se aplică (modul single; timerul există pe orice instalare și iese imediat).
    Eșuat / sărit → avertisment, refuzat (`error`) → critic; învechit (> 8 zile) = restant."""
    st = _HOST.get("backup-verify") or hoststatus.read("backup-verify")
    if st.get("state") != "ok":
        return None
    # L-e (verificarea fazei 5): autoritatea asupra modului e ultima înregistrare a backup-ului nocturn;
    # după întoarcerea la `single`, o înregistrare backup-verify rămasă nu mai înseamnă nimic. Timerul nu
    # scrie nimic în modul single (H1), deci nu o „curăță" el — o ignorăm aici.
    bk = _HOST.get("backup") or hoststatus.read("backup")
    bd = bk.get("data") or {}
    # L-g: și când nightly-ul a căzut pe single (off-host, imagine veche, .ctl) dar modul cerut e `set`
    if "set" not in (bd.get("layout"), bd.get("configured_layout")):
        return None
    unit = "webterm-backup-verify.service"
    if st["status"] in ("error", "warn"):
        return Result("critical" if st["status"] == "error" else "warning", "backup_verify_failed",
                      {"message": st.get("message") or "?"}, rec="check_timer", commands=_unit_cmds(unit))
    if st.get("stale"):
        return Result("warning", "backup_verify_overdue", {"age": _age(st.get("age", 0))}, rec="check_timer",
                      commands=_unit_cmds(unit))
    return Result("ok", "backup_verify_ok", {"age": _age(st.get("age", 0))})


c_host_cert_check = _status_check(
    "cert-check", "webterm-cert-check.service", "webterm-cert-check.timer",
    ("cert_check_failed", "cert_check_stale", "cert_check_missing", "cert_check_ok"))
c_host_cleanup = _status_check(
    "docker-cleanup", "webterm-docker-cleanup.service", "webterm-docker-cleanup.timer",
    ("cleanup_failed", "cleanup_stale", "cleanup_missing", "cleanup_ok"),
    ok_params=lambda st: {"pct": (st.get("data") or {}).get("disk_free_pct", "?")})


async def c_host_cloudflare() -> Optional[Result]:
    st = _HOST.get("cloudflare-token") or hoststatus.read("cloudflare-token")
    if st.get("state") != "ok" or st["status"] == "skipped":
        return None
    cmds = [{"t": "cf_token_edit", "p": {}}, {"t": "traefik_recreate", "p": {}},
            {"t": "host_health", "p": {}}]
    data = st.get("data") or {}
    if st.get("stale"):
        return Result("warning", "cf_token_stale", {"age": _age(st.get("age", 0))},
                      rec="check_timer", commands=_unit_cmds("webterm-host-health.service"))
    if st["status"] == "error":
        return Result("critical", "cf_token_invalid",
                      {"status": data.get("token_status") or "invalid"}, rec="cf_token",
                      commands=cmds)
    if st["status"] == "warn":
        if data.get("expires_on"):
            return Result("warning", "cf_token_expiring", {"expires": data["expires_on"]},
                          rec="cf_token", commands=cmds)
        return Result("warning", "cf_token_unknown", {"message": st.get("message") or "?"},
                      commands=[{"t": "host_health", "p": {}}])
    return Result("ok", "cf_token_ok")


async def c_host_authentik() -> Optional[Result]:
    st = _HOST.get("authentik-image") or hoststatus.read("authentik-image")
    if st.get("state") != "ok" or st["status"] == "skipped":
        return None
    data = st.get("data") or {}
    if st["status"] in ("warn", "error"):
        # read-only fact; the upgrade itself is a deliberate, stepwise job for a human
        # (docs/AUTHENTIK-UPGRADE.md, scripts/authentik-upgrade.sh) — no command is offered
        return Result("warning", "authentik_drift", {"running": data.get("running") or "?",
                                                     "pinned": data.get("pinned") or "?",
                                                     "project": data.get("project") or "?"},
                      rec="authentik_steps", doc="authentik_upgrade")
    return Result("ok", "authentik_ok", {"running": data.get("running") or "?"})


# ── gateway checks ───────────────────────────────────────────────────────────────────────────
async def c_disk() -> Optional[Result]:
    try:
        st = await asyncio.to_thread(os.statvfs, config.DATA_DIR)
    except OSError:
        return None
    free, total = st.f_bavail * st.f_frsize, st.f_blocks * st.f_frsize
    if total <= 0:
        return None
    pct = free * 100.0 / total
    p = {"pct": "%.1f" % pct, "free": _gb(free), "total": _gb(total)}
    cmds = [{"t": "unit_start", "p": {"unit": "webterm-docker-cleanup.service"}}]
    if pct < config.DISK_CRIT_PCT:
        return Result("critical", "disk_critical", p, rec="free_disk", commands=cmds)
    if pct < config.DISK_WARN_PCT:
        return Result("warning", "disk_low", p, rec="free_disk", commands=cmds)
    return Result("ok", "disk_ok", {"pct": "%.0f" % pct})


async def c_delivery() -> Optional[Result]:
    from . import email_alerts
    cfg = await email_alerts.load_config()
    st = await email_alerts.alert_status()

    def failing(k_sent, k_failed):
        f = st.get(k_failed) or {}
        s = st.get(k_sent) or {}
        if not f or float(f.get("ts") or 0) <= float(s.get("ts") or 0):
            return None
        return f
    email_ok = bool(cfg.get("host") and cfg.get("to") and cfg.get("from"))
    f = failing(email_alerts.K_EMAIL_LAST_SENT, email_alerts.K_EMAIL_LAST_FAILED) if email_ok else None
    if f:
        return Result("critical", "delivery_email_failed", {"error": f.get("error") or "?"},
                      rec="fix_channel", action="settings:notifications")
    f = failing(email_alerts.K_WEBHOOK_LAST_SENT, email_alerts.K_WEBHOOK_LAST_FAILED) \
        if cfg.get("webhook") else None
    if f:
        return Result("critical", "delivery_webhook_failed", {"error": f.get("error") or "?"},
                      rec="fix_channel", action="settings:notifications")
    if not email_ok and not cfg.get("webhook"):
        return None                     # nothing to deliver through: alerts.channel says so
    return Result("ok", "delivery_ok")


async def c_mqtt() -> Optional[Result]:
    """alerts.mqtt (EVENT-PUBLISHING.md §11.5). None when publishing is disabled and no retirement
    is unresolved (an old destination that was not retired warns even with publishing off)."""
    st = mqttlink.LINK.status()
    if st["env_error"] and not await db.fetchone("SELECT 1 FROM mqtt_broker WHERE id=1"):
        return Result("critical", "mqtt_env_invalid", {"code": st["env_error"]}, rec="fix_mqtt",
                      action="settings:notifications")
    route = await mqttlink.load_route()
    # §11.3 / §11.5: o destinaţie veche neretrasă avertizează şi cu publicarea oprită
    row = await db.fetchone("SELECT COUNT(*) AS n FROM mqtt_handoff WHERE state IN ('failed','restored')")
    unretired = int(row["n"]) if row else 0
    late = None
    if unretired:
        late = Result("warning", "mqtt_not_retired", {"count": unretired}, rec="fix_mqtt",
                      action="settings:notifications")
    elif st["handoff_blocked"]:
        late = Result("warning", "mqtt_handoff_blocked", rec="fix_mqtt", action="settings:notifications")
    # review L9: parola brokerului ca variabilă de mediu ajunge în `Config.Env` (citibil de Traefik prin
    # docker-socket-proxy); avertizăm şi cu publicarea oprită, cât timp variabila e setată
    envpw = (Result("warning", "mqtt_env_password", rec="mqtt_password_file", action="settings:notifications")
             if mqttlink.ENV.get("password_in_env") else None)
    if route is None or not route.enabled:
        return late or envpw
    hold = mqtthold.STATE
    if hold.get("held") or not hold.get("derived"):
        if hold.get("unreadable"):
            return Result("critical", "mqtt_receipt_unreadable", rec="mqtt_repair_receipt",
                          action="settings:notifications")
        return Result("critical", "mqtt_held", rec="mqtt_decide", action="settings:notifications")
    if route.managed_error:
        # §11.1 / §11.3: fișierele brokerului inclus lipsesc / sunt invalide, sau numesc altă destinație
        if route.managed_error == "managed_moved":
            return Result("critical", "mqtt_managed_moved", rec="fix_mqtt_managed", action="settings:notifications")
        return Result("critical", "mqtt_managed_missing", rec="fix_mqtt_managed", action="settings:notifications")
    if not st["supervisor_ok"]:
        # M2: publicarea e pornită, dar supervizorul nu mai rulează / nu mai avansează — fără asta
        # verificarea ar tăcea exact când nimic nu se mai publică
        return Result("critical", "mqtt_supervisor_down", rec="fix_mqtt", action="settings:notifications")
    if route.latched() or st["collision"]:
        return Result("critical", "mqtt_collision", rec="mqtt_reconnect", action="settings:notifications")
    if st["status_refused"]:
        return Result("critical", "mqtt_status_refused", rec="fix_mqtt", action="settings:notifications")
    if st["lineage_failed"]:
        return Result("critical", "mqtt_lineage_failed", rec="fix_mqtt", action="settings:notifications")
    if st["snapshot"]["refused"]:
        return Result("critical", "mqtt_snapshot_refused", rec="fix_mqtt", action="settings:notifications")
    if st["snapshot"]["broker_limit"]:
        return Result("critical", "mqtt_snapshot_limit", rec="fix_mqtt", action="settings:notifications")
    if not st["connected"] and st["last_error"] in mqttlink.PERMANENT_ERRORS:
        return Result("critical", "mqtt_refused", {"code": st["last_error"]}, rec="fix_mqtt",
                      action="settings:notifications")
    if not st["connected"] and st["down_for"] > 300:
        return Result("critical", "mqtt_disconnected", {"minutes": st["down_for"] // 60,
                                                        "code": st["last_error"] or "-"},
                      rec="fix_mqtt", action="settings:notifications")
    if st["connect_stuck"]:
        return Result("warning", "mqtt_connect_stuck", rec="fix_mqtt", action="settings:notifications")
    if late is not None:
        return late
    slow = mqttevents.incomplete_too_long()
    if slow and st["connected"]:
        return Result("warning", "mqtt_incomplete", {"families": ", ".join(slow)}, action="settings:notifications")
    if hold.get("unlink_failed"):
        return Result("warning", "mqtt_receipt_unlink", action="settings:notifications")
    if st["cert_not_after"]:
        days = int((st["cert_not_after"] - time.time()) // 86400)
        if days < mqttlink.CERT_WARN_DAYS:
            return Result("warning", "mqtt_cert_expiring", {"days": max(0, days)}, rec="fix_mqtt",
                          action="settings:notifications")
    if envpw is not None:
        return envpw
    if st["prev_stop_unclean"]:
        return Result("warning", "mqtt_unclean_stop", action="settings:notifications")
    if mqttevents.SWITCHES.get("kinds_unreadable"):
        return Result("warning", "mqtt_kinds_unreadable", action="settings:notifications")
    # §9 / §11.5: pierderile de evenimente din 24 h, pe motive (doar enumerări). La coadă (review L3): nu
    # ascunde celelalte avertismente; `disabled` (un tip / publicarea oprite deliberat) nu e o problemă
    lost = {r: n for r, n in (st.get("events", {}).get("lost_24h") or {}).items() if r != "disabled"}
    if lost:
        return Result("warning", "mqtt_events_lost", {"count": sum(lost.values()),
                                                      "reasons": ", ".join(sorted(lost))},
                      action="settings:notifications")
    if st["connected"]:
        return Result("ok", "mqtt_ok")
    return None                           # se conectează chiar acum: încă nimic de spus


async def c_channel() -> Optional[Result]:
    from . import email_alerts
    cfg = await email_alerts.load_config()
    if (cfg.get("host") and cfg.get("to") and cfg.get("from")) or cfg.get("webhook"):
        return Result("ok", "channel_ok")
    return Result("info", "no_channel", rec="add_channel", action="settings:notifications")


async def _agent_rows():
    return await db.fetchall(
        "SELECT id, agent_version, supervision_summary, update_blocked FROM hosts"
        " WHERE " + conntypes.SQL_IS_AGENT + " AND COALESCE(ephemeral,0)=0"
        " AND uninstalled_at IS NULL ORDER BY id")


async def c_agents_outdated() -> Optional[Result]:
    from . import core
    expected = core.agent_expected().get("version")
    if not expected:
        return None
    now = time.time()
    since = await _get_json(K_BEHIND)
    behind_now = {}
    for r in await _agent_rows():
        v = r["agent_version"]
        if isinstance(v, int) and v < expected:
            behind_now[str(r["id"])] = float(since.get(str(r["id"])) or now)
    if behind_now != {k: float(v) for k, v in since.items() if isinstance(v, (int, float))}:
        await _set(K_BEHIND, json.dumps(behind_now))
    days = config.AGENT_OUTDATED_DAYS
    # only CONNECTED agents count: an offline host updates when it comes back (host_offline says
    # it is offline), and a connected one that stays behind is the "deferred forever" case
    online = {str(h) for h in core.sources}
    old = sorted(int(h) for h, ts in behind_now.items() if now - ts > days * 86400 and h in online)
    recent = sorted(int(h) for h in behind_now if int(h) not in old)
    if old:
        return Result("warning", "agents_outdated", {"count": len(old), "version": expected,
                                                     "days": days},
                      rec="force_update", action="agent_update", hosts=old[:MAX_HOSTS_IN_RESULT])
    if recent:
        return Result("info", "agents_behind_recent", {"count": len(recent), "version": expected},
                      rec="force_update", action="agent_update",
                      hosts=recent[:MAX_HOSTS_IN_RESULT])
    return Result("ok", "agents_current", {"version": expected})


async def c_agents_fwd_policy() -> Optional[Result]:
    """3.9.2 (audit 3.9.1, H1): agenţi CONECTAŢI fără `fwd_addr_policy` (≤ 61) care deschid conexiuni spre
    un NUME (forward cu ţintă nume, sau host jump prin ei). Gateway-ul le verifică doar literalul; un nume
    care rezolvă în reţeaua hostului la metadatele cloud-ului trece. Se închide cu agentul 63."""
    from . import core
    ids = {r["id"] for r in await _agent_rows()}
    online = {h: src for h, src in list(core.sources.items())
              if h in ids and isinstance(src, core.AgentConnection)}
    if not online:
        return None
    by_name = set()
    for r in await db.fetchall("SELECT host_id, target_host FROM port_forwards"):
        if netnames.parse_ip(r["target_host"] or "")[0] is None and (r["target_host"] or "").strip():
            by_name.add(r["host_id"])
    for r in await db.fetchall("SELECT via_host_id, hostname FROM hosts WHERE via_host_id IS NOT NULL"):
        if netnames.parse_ip(r["hostname"] or "")[0] is None and (r["hostname"] or "").strip():
            by_name.add(r["via_host_id"])
    gap = sorted(h for h, src in online.items() if h in by_name and not src.has_cap(core.CAP_FWD_ADDR_POLICY))
    if gap:
        return Result("warning", "agents_fwd_policy_gap", {"count": len(gap)},
                      rec="force_update", action="agent_update", hosts=gap[:MAX_HOSTS_IN_RESULT])
    return Result("ok", "agents_fwd_policy_ok")


async def c_agents_autostart() -> Optional[Result]:
    off, known = [], 0
    for r in await _agent_rows():
        try:
            s = json.loads(r["supervision_summary"] or "null")
        except ValueError:
            s = None
        if not isinstance(s, dict) or not isinstance(s.get("boot"), bool):
            continue
        known += 1
        if not s["boot"]:
            off.append(r["id"])
    if off:
        return Result("warning", "agents_no_autostart", {"count": len(off)},
                      rec="enable_autostart", action="autostart", hosts=off[:MAX_HOSTS_IN_RESULT])
    return Result("ok", "agents_autostart_ok") if known else None


async def c_agents_python() -> Optional[Result]:
    """3.6.9: agents on Python < 3.6. The agent does not report its interpreter (a v59 item), so
    the signal is core.agent_python_old: `confirmed` from the os.scandir fingerprint of a failed
    file operation, `likely` from an OS whose python3 is older (Ubuntu 16.04, Debian 9…)."""
    from . import core
    ids = {r["id"] for r in await _agent_rows()}
    seen = {h: v for h, v in list(core.agent_python_old.items()) if h in ids}
    confirmed = sorted(h for h, v in seen.items() if v == "confirmed")
    likely = sorted(h for h, v in seen.items() if v == "likely")
    if confirmed:
        return Result("critical", "agents_python_old", {"count": len(confirmed)},
                      rec="python_side_by_side", doc="host_requirements",
                      hosts=(confirmed + likely)[:MAX_HOSTS_IN_RESULT])
    if likely:
        # not proven yet (the gateway probes once with fs_list as soon as the OS is reported)
        return Result("warning", "agents_python_likely", {"count": len(likely)},
                      rec="python_side_by_side", doc="host_requirements",
                      hosts=likely[:MAX_HOSTS_IN_RESULT])
    return Result("ok", "agents_python_ok") if ids else None


async def c_agents_blocked() -> Optional[Result]:
    rows = [r["id"] for r in await _agent_rows() if r["update_blocked"]]
    if rows:
        return Result("warning", "agents_update_blocked", {"count": len(rows)},
                      rec="reinstall_agent", hosts=rows[:MAX_HOSTS_IN_RESULT])
    return Result("ok", "agents_update_ok")


AGENT_AHEAD_MAX = 120.0          # an agent clock ahead of ours by more than this is wrong
AGENT_BEHIND_MAX = 300.0         # behind: collecting a snapshot can take a while (package checks)


async def c_agents_clock() -> Optional[Result]:
    from . import core
    now = time.time()
    bad, worst = [], 0.0
    for hid, (skew, at) in list(core.agent_clock.items()):
        if now - at > 2 * 3600 or hid not in core.sources:
            continue
        if skew > AGENT_AHEAD_MAX or skew < -AGENT_BEHIND_MAX:
            bad.append(hid)
            worst = max(worst, abs(skew))
    if bad:
        return Result("warning", "agents_clock_skew", {"count": len(bad), "skew": int(worst)},
                      rec="fix_agent_clock", hosts=sorted(bad)[:MAX_HOSTS_IN_RESULT])
    return Result("ok", "agents_clock_ok") if core.agent_clock else None


async def c_agent_handshakes() -> Optional[Result]:
    """3.6.38: an active episode of refused agent handshakes (edgeguard.py), or proxy telemetry that
    went missing. Reads only edgeguard's in-memory state: no DB, no network."""
    now = time.time()
    op = edgeguard.open_episodes()
    # global întâi: e cea care poate ţine pe dinafară şi agenţii legitimi
    ep = op.get(("proxy", "global"))
    if ep:
        return Result("warning", "edge_proxy_global",
                      {"count": ep["count"], "since": _age(now - ep["started"]) + " ago"}, rec="edge_review")
    ep = op.get(("proxy", "ip"))
    if ep:
        return Result("warning", "edge_proxy_ip",
                      {"count": ep["count"], "since": _age(now - ep["started"]) + " ago"}, rec="edge_review")
    ep = op.get(("proxy", "deny"))
    if ep:
        return Result("info", "edge_proxy_deny",
                      {"count": ep["count"], "since": _age(now - ep["started"]) + " ago"}, rec="edge_review")
    ep = op.get(("gateway", "bad_token")) or op.get(("gateway", "instance_conflict")) or op.get(("gateway", "bad_path")) or op.get(("gateway", "blocked"))
    if ep:
        n = sum(e["count"] for k, e in op.items() if k[0] == "gateway")
        return Result("info", "edge_auth_refused", {"count": n, "since": _age(now - ep["started"]) + " ago"},
                      rec="edge_review")
    st = edgeguard.status(now)
    if st["configured"] and st["error_since"] and now - st["error_since"] > 120:
        return Result("info", "edge_telemetry_down", {"age": _age(now - st["error_since"])}, rec="edge_telemetry")
    return Result("ok", "edge_ok")


async def c_agents_mtls() -> Optional[Result]:
    """3.7.0: agenţii conectaţi fără certificat de client, certificate care n-au reînnoit, CA-ul care
    expiră. Doar memoria (conexiunile) şi o citire a hosturilor cu certificat."""
    if not edgemtls.enabled():
        reason = edgemtls.status.get("reason") or "off"
        if reason not in edgemtls.LIFTS_RATCHET:
            # CA care nu se încarcă / fişier care nu se poate scrie / pornire blocată: clichetul rămâne
            # (eşec închis), deci hosturile pe mTLS pot rămâne fără acces → critic, nu „oprit"
            return Result("critical", "mtls_broken", {"reason": reason, "error": edgemtls.status.get("error") or ""},
                          rec="mtls_broken")
        return Result("ok" if reason == "off" else "info", "mtls_off", {"reason": reason})
    now = time.time()
    ca_end = agentca.ca_not_after()
    if ca_end and ca_end - now < 365 * 86400:
        return Result("warning", "mtls_ca_expiring", {"date": time.strftime("%Y-%m-%d", time.gmtime(ca_end))})
    # inclusiv cele cu o reînnoire trimisă dar nefolosită (review 3.7.0: altfel tocmai blocajul nu se vedea)
    rows = await db.fetchall("SELECT id FROM hosts WHERE mtls_not_after IS NOT NULL AND mtls_not_after < ?",
                             now + 30 * 86400)
    if rows:
        return Result("warning", "mtls_expiring", {"count": len(rows)}, rec="mtls_renew", hosts=[r["id"] for r in rows])
    pending = [hid for hid, src in list(core_sources().items())
               if getattr(src, "agent_version", None) is not None and not getattr(src, "via_mtls", False)]
    if pending:
        return Result("info", "mtls_pending", {"count": len(pending)}, rec="mtls_pending", hosts=pending[:MAX_HOSTS_IN_RESULT])
    return Result("ok", "mtls_ok")


def core_sources() -> dict:
    from . import core           # noqa: PLC0415 — syshealth nu importă core la nivel de modul (straturi)
    return core.sources


async def c_sessions_cap() -> Optional[Result]:
    from . import core
    limit = core.MAX_SESSIONS_HINT
    rows = await db.fetchall(
        "SELECT host_id, COUNT(*) AS c FROM sessions WHERE state IN ('live','creating')"
        " GROUP BY host_id HAVING COUNT(*) >= ?", SESSION_WARN)
    if rows:
        return Result("warning", "sessions_near_cap",
                      {"count": len(rows), "limit": limit, "threshold": SESSION_WARN},
                      rec="close_sessions", hosts=[r["host_id"] for r in rows][:MAX_HOSTS_IN_RESULT])
    return Result("ok", "sessions_ok")


async def c_signing() -> Optional[Result]:
    from . import core, signing
    exp = core.agent_expected()
    if not signing.key_exists() and not exp.get("sig"):
        return Result("critical", "signing_unsigned", rec="signing_key", action="settings:signing")
    if signing.key_exists() and not signing.is_loaded():
        row = await db.fetchone(
            "SELECT COUNT(*) AS c FROM hosts WHERE " + conntypes.SQL_IS_AGENT +
            " AND agent_version IS NOT NULL AND agent_version < ?", exp.get("version") or 0)
        behind = int(row["c"]) if row else 0
        if behind:
            return Result("warning", "signing_locked", {"behind": behind}, rec="signing_key",
                          action="settings:signing")
    return Result("ok", "signing_ok")


SSO_BROKEN_MIN = 3


async def c_sso() -> Optional[Result]:
    from . import oidc
    if not config.OIDC_ENABLED:
        return None
    sev = "critical" if config.OIDC_SSO_ONLY else "warning"
    probe = oidc.probe_status()
    if probe.get("ok") is False:
        # 3.6.20: self-heal. A failed probe used to stick until the next HOURLY run — a transient
        # DNS/network blip kept SSO flagged „degraded" on the login page long after it recovered.
        # Re-probe soon (bounded to PROBE_KICK_MIN), like the failure_stats path already does, so
        # the flag clears within minutes once the IdP is reachable again. Clock skew is local, not
        # a reachability blip, so re-probing it would only spin — skip the kick there.
        if probe.get("kind") != "clock_skew":
            _kick_probe()
        return Result(sev, "sso_probe_failed", {"kind": probe.get("kind") or "discovery",
                                                "error": probe.get("error") or "?",
                                                "sso_only": config.OIDC_SSO_ONLY},
                      rec="sso_check", commands=[{"t": "ntp_status", "p": {}}]
                      if probe.get("kind") == "clock_skew" else [])
    st = oidc.failure_stats()
    # broken = repeated SYSTEM failures with no success since the first of them, or ANY
    # invalid_client / idp_config (a configuration error fails every attempt)
    cfg_err = any(k in st["kinds"] for k in ("invalid_client", "idp_config"))
    if st["count"] and (cfg_err or (st["count"] >= SSO_BROKEN_MIN
                                    and st["last_success"] < st["first_ts"])):
        kind = max(st["kinds"], key=st["kinds"].get)
        cmds = [{"t": "ntp_status", "p": {}}] if kind == "clock_skew" else []
        # Security review 3.6.8 (M1): full severity (critical with SSO_ONLY) only when CONFIRMED
        # — a kind only the IdP can produce, or failures from two or more client addresses.
        # Unconfirmed (e.g. 5xx/network errors all from one caller) stays a warning and asks the
        # IdP probe to run now: if the IdP really is down, the probe fails and `sso_probe_failed`
        # above raises the full severity at the next tick.
        confirmed = bool(st.get("confirmed"))
        if not confirmed:
            _kick_probe()
        return Result(sev if confirmed else "warning", "sso_broken",
                      {"kind": kind, "count": st["count"], "sso_only": config.OIDC_SSO_ONLY,
                       "confirmed": confirmed},
                      rec="sso_check", commands=cmds)
    return Result("ok", "sso_ok")


PROBE_KICK_MIN = 300.0           # an unconfirmed "SSO broken" re-probes the IdP at most every 5 min
_probe_kick = {"at": 0.0, "task": None}


def _kick_probe(now: Optional[float] = None) -> bool:
    """Run the IdP probe now (in the background) unless it ran, or was asked for, recently.
    Bounded: one outbound discovery+JWKS fetch to the CONFIGURED issuer per 5 minutes at most."""
    from . import oidc
    now = time.time() if now is None else now
    if now - _probe_kick["at"] < PROBE_KICK_MIN:
        return False
    if now - float(oidc.probe_status().get("ts") or 0) < PROBE_KICK_MIN:
        return False
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return False
    _probe_kick["at"] = now
    _probe_kick["task"] = loop.create_task(jobs_hourly())   # keep a reference (no early GC)
    return True


async def c_forwards_http() -> Optional[Result]:
    if config.PUBLIC_URL.startswith("http://") and fwddomain.forward_domain():
        if await db.fetchone("SELECT 1 FROM port_forwards LIMIT 1"):
            return Result("critical", "insecure_forwards", rec="use_https")
    return None


async def c_sso_ungated() -> Optional[Result]:
    if config.OIDC_ENABLED and not config.OIDC_ALLOWED_GROUPS:
        return Result("warning", "sso_ungated", rec="sso_groups")
    return None


JANITOR_STALE = 2 * 86400 + 3600


# ── roles: is there a way to administer this instance tomorrow, and when the IdP is down? ────
_OWNER_ALL = ("FROM role_bindings b JOIN roles r ON r.id=b.role_id JOIN users u ON u.id=b.user_id"
              " WHERE r.key='owner' AND b.scope_kind='all' AND COALESCE(u.disabled, 0)=0")


async def _n_users() -> int:
    return int((await db.fetchone("SELECT COUNT(*) AS c FROM users"))["c"])


async def c_roles_permanent_owner() -> Optional[Result]:
    """FL-14 (audit 2026-10-17): before 3.6.10 a time-bound Owner counted as "another Owner",
    so an instance may be left with none that is permanent; the time-bound ones cannot repair
    that (they cannot grant beyond their own end). Boot only logged it — now it is a check:
    warning, critical when the last Owner binding ends in under OWNER_EXPIRY_SOON, critical
    when no Owner is left at all. The fix is typed (app.admin promote), never run."""
    if not await _n_users():
        return None                      # before the first account (setup)
    n = await owners.owner_count()
    if n:
        return Result("ok", "permanent_owner_ok", {"count": n})
    now = time.time()
    row = await db.fetchone("SELECT MAX(b.expires) AS latest " + _OWNER_ALL + " AND b.expires > ?", now)
    latest = float(row["latest"]) if row and row["latest"] else 0.0
    if not latest:
        return Result("critical", "no_owner", rec="promote_owner", doc="break_glass")
    # audit 2026-10-17 P1: rounded UP, never floored — 23 h left said "ends in 0 days" (a binding
    # that is still valid for most of a day is "1 day", the last one); `count` repeats it so the UI
    # picks the plural form (i18n chooses .one/.few/.other on `count`), it is not shown by itself
    days = max(1, -int(-(latest - now) // 86400))
    sev = "critical" if latest - now < OWNER_EXPIRY_SOON else "warning"
    key = "permanent_owner_expiring" if sev == "critical" else "no_permanent_owner"
    return Result(sev, key, {"days": days, "count": days}, rec="promote_owner", doc="break_glass")


async def c_roles_break_glass() -> Optional[Result]:
    """RB-01 (audit 2026-10-17): the break-glass account is a PERMANENT Owner WITH a local
    password — the one that still signs in when the identity provider is down. `admin sso-only`
    and (since this audit) the UI refuse to take the last one away; this check says when there
    is none at all (every Owner SSO-only, or no permanent Owner). Warning, never more: the
    permanent-Owner check carries the escalation."""
    if not await _n_users():
        return None
    n = await owners.owner_count(with_local_password=True)
    if n:
        return Result("ok", "break_glass_ok", {"count": n})
    return Result("warning", "no_break_glass", rec="break_glass_password", doc="break_glass")


async def c_enroll_orphans() -> Optional[Result]:
    """Live group enrollment tokens without a creator account (second re-review 3.6.11). Detect
    and recommend only — never revoked automatically (an enrollment in progress would break)."""
    now = time.time()
    rows = await db.fetchall(
        "SELECT g.id, g.name FROM enroll_groups g WHERE g.revoked=0 AND g.expires>?"
        " AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id=g.created_by_id) ORDER BY g.id", now)
    if rows:
        # a count only (final re-review 3.6.11): /api/health is read by viewers who may not see
        # enrollment tokens; the action opens the list, where hosts.create holders see the names
        return Result("warning", "enroll_orphans", {"count": len(rows)},
                      rec="revoke_orphan_enroll", action="settings:enroll")
    if not await db.fetchone("SELECT 1 FROM enroll_groups WHERE revoked=0 AND expires>? LIMIT 1",
                             now):
        return None
    return Result("ok", "enroll_ok")


async def c_janitor() -> Optional[Result]:
    st = await _get_json(K_JANITOR)
    now = time.time()
    if not st:
        return None                      # first boot: the janitor has not finished yet
    errs = [e for e in (st.get("errors") or []) if isinstance(e, str)][:6]
    if errs:
        return Result("warning", "janitor_failed", {"steps": ", ".join(errs)}, rec="janitor_logs")
    last = float(st.get("last_ok") or 0)
    if last and now - last > JANITOR_STALE:
        return Result("warning", "janitor_stale", {"age": _age(now - last)}, rec="janitor_logs")
    return Result("ok", "janitor_ok")


DB_COMPACT_MIN_FREE = 20 * 1024 * 1024
DB_COMPACT_RATIO = 0.25


async def c_db_size() -> Optional[Result]:
    pc = await db.fetchone("PRAGMA page_count")
    ps = await db.fetchone("PRAGMA page_size")
    fl = await db.fetchone("PRAGMA freelist_count")
    pages, size, free = int(pc[0] or 0), int(ps[0] or 4096), int(fl[0] or 0)
    total = pages * size
    if pages and free * size >= DB_COMPACT_MIN_FREE and free / pages >= DB_COMPACT_RATIO:
        return Result("info", "db_compact", {"size": _mb(total),
                                             "free_pct": "%.0f" % (free * 100.0 / pages)},
                      rec="compact_db", commands=[{"t": "db_vacuum", "p": {}}])
    return Result("ok", "db_ok", {"size": _mb(total)})


def _host_backup_ok() -> Optional[dict]:
    st = _HOST.get("backup") or {}
    if st.get("state") == "ok" and st.get("status") == "ok" and not st.get("stale"):
        return st
    return None


async def c_backup_coverage() -> Optional[Result]:
    sched = await _get("backup_schedule", "off")
    if sched in ("daily", "weekly") or _host_backup_ok() or _timer("webterm-backup.timer") == "enabled":
        return Result("ok", "backup_ok")
    return Result("warning", "backup_none", rec="enable_backup", action="settings:backup")


async def c_backup_offhost() -> Optional[Result]:
    from . import cloudbackup
    hb = _host_backup_ok()
    if hb and (hb.get("data") or {}).get("offhost") == "ok":
        return Result("ok", "offhost_ok")
    try:
        cs = await cloudbackup.status()
    except Exception:                    # noqa: BLE001 — a broken config row is "no off-host"
        cs = {}
    sched = await _get("backup_schedule", "off")
    if cs.get("configured") and cs.get("connected") and sched in ("daily", "weekly"):
        return Result("ok", "offhost_ok")
    return Result("warning", "backup_no_offhost", rec="add_offhost", action="settings:backup")


RESTORE_VERIFY_MAX_DAYS = 180


async def c_backup_restore() -> Optional[Result]:
    try:
        ts = float(await _get(K_RESTORE_VERIFIED, "0") or 0)
    except ValueError:
        ts = 0.0
    rv = _HOST.get("restore-verify") or {}
    if rv.get("state") == "ok" and rv.get("status") == "ok":
        ts = max(ts, float(rv.get("ts") or 0))
    if rv.get("state") == "ok" and rv.get("status") in ("error", "warn") and float(rv.get("ts") or 0) > ts:
        # review faza 5: un restore test eșuat, mai nou decât ultimul reușit, se vede (nu doar „vechi")
        return Result("warning", "restore_verify_failed", {"message": rv.get("message") or "?"},
                      rec="verify_backup", action="settings:backup")
    if not ts:
        return Result("info", "restore_never_verified", rec="verify_backup", action="settings:backup")
    days = int((time.time() - ts) // 86400)
    if days > RESTORE_VERIFY_MAX_DAYS:
        return Result("info", "restore_verified_old", {"days": days}, rec="verify_backup",
                      action="settings:backup")
    return Result("ok", "restore_ok", {"days": days})


async def c_backup_inapp() -> Optional[Result]:
    if await _get("backup_schedule", "off") not in ("daily", "weekly"):
        return None
    err = await _get_json("backup_last_error")
    if err.get("error"):
        return Result("warning", "backup_inapp_failed", {"error": err.get("error"),
                                                         "stage": err.get("stage") or "?"},
                      rec="fix_backup", action="settings:backup")
    return Result("ok", "backup_inapp_ok")


async def c_crypto_protection() -> Optional[Result]:
    """3.8: the protection state of the data volume, as the boot established it (bootkeys)."""
    st = bootkeys.STATE
    mode = st.get("mode")
    if not mode:
        return None
    if mode == "legacy":
        return Result("info", "crypto_legacy", rec="enable_master_key", doc="encryption")
    if mode == "reduced":
        return Result("warning", "crypto_reduced", rec="key_in_volume", doc="encryption")
    if st.get("source") == "env":
        return Result("warning", "crypto_env", rec="key_file", doc="encryption")
    return Result("ok", "crypto_protected", {"source": st.get("source") or "?"})


async def c_crypto_erasure() -> Optional[Result]:
    """3.8 PR6a (§12.11.4, Q2): the erasure journal, its off-host attestation and the continuity
    quarantine. Only while encrypted recordings are active; the most severe item is shown."""
    if not erasure.active():
        return None
    items = erasure.health()
    if not items:
        return Result("ok", "erasure_ok")
    sev, key, params = max(items, key=lambda i: RANK[i[0]])
    return Result(sev, key, {k: str(v) for k, v in params.items()}, doc="encryption")


async def c_crypto_migration() -> Optional[Result]:
    """3.8 PR6b (§12.11.5): the migration of plaintext recordings to WTX1. Only while encrypted
    recordings are active. Never critical: the plaintext is kept, never deleted unverified."""
    d = await migration.status()
    if d is None:
        return None
    if d["failed"] or d["stray"] or d["leftovers"]:
        # PR6c: sesiunile cu rânduri eşuate, numite (primele 8 caractere): Owner-ul le rezolvă cu
        # POST /api/recordings/migration/{sid}/retry sau /discard
        names = ", ".join(x[:8] for x in d.get("failed_sids") or []) or "-"
        return Result("warning", "migration_failed", {"failed": d["failed"] + d["leftovers"],
                                                      "stray": d["stray"], "error": d["error"] or "?",
                                                      "sessions": names},
                      doc="encryption")
    if d["todo"] or d["format"] != "wtx1":
        return Result("info", "migration_progress", {
            "done": d["done"], "total": d["total"], "mb": round(d["left_bytes"] / 1048576, 1),
            "one_kind": d["one_kind"], "orphans": d["orphans"]}, doc="encryption")
    # §12.11.14: rescrierea comprimată a generaţiilor v1 (niciodată critică: v1 rămâne citibil)
    rc = d.get("recompaction") or {}
    if rc.get("corrupt"):
        # Codex M1: sursa n-a trecut verificarea completă; recompactarea a refuzat-o şi n-a
        # schimbat nimic (stare, carantină, fişiere): Owner-ul o investighează, pe nume.
        return Result("warning", "recompaction_corrupt", {
            "failed": rc["corrupt"], "error": rc.get("corrupt_error") or "?",
            "sessions": ", ".join(x[:8] for x in rc.get("corrupt_sids") or []) or "-"}, doc="encryption")
    if rc.get("failed"):
        return Result("warning", "recompaction_failed", {"failed": rc["failed"], "error": rc["error"] or "?"},
                      doc="encryption")
    if rc.get("left", 0) > rc.get("oversize", 0):
        return Result("info", "recompaction_progress", {
            "done": rc["done"], "left": rc["left"], "mb": round(rc["left_bytes"] / 1048576, 1),
            "saved": round(rc["saved_bytes"] / 1048576, 1)}, doc="encryption")
    if rc.get("oversize"):
        return Result("info", "recompaction_oversize", {"count": rc["oversize"]}, doc="encryption")
    return Result("ok", "migration_done", {"converted": d["converted"]})


async def c_crypto_backup_socket() -> Optional[Result]:
    """3.8 PR6c (§12.11.3): the local control socket `hostops backup --live` uses. Only while
    encrypted recordings are active; without it a host live backup is refused (never a direct
    read of the live volume)."""
    if not erasure.active():
        return None
    h = ctlsock.health()
    if h is not None:
        # niciodată critic: terminalele şi backup-urile din aplicaţie merg; doar cel live al hostului e refuzat
        return Result("warning", h[1], h[2], doc="encryption")
    return Result("ok", "ctl_socket_ok") if ctlsock.active() else None


K_PROTECTED_SINCE = "crypto_protected_since"
OFFHOST_LIST_TIMEOUT = 15.0
_ARCHIVE_TS = re.compile(r"^webterm-(\d{8}-\d{6})")


def _archive_time(name: str) -> Optional[float]:
    """UTC time in an archive name (`webterm-YYYYmmdd-HHMMSS…`), None when it has none."""
    m = _ARCHIVE_TS.match(name or "")
    if not m:
        return None
    try:
        return float(calendar.timegm(time.strptime(m.group(1), "%Y%m%d-%H%M%S")))
    except ValueError:
        return None


async def _offhost_pre_migration() -> tuple:
    """(destination label, count) of off-host archives named before this volume was first seen
    protected (or with no date in the name). Listing only, never downloaded or opened. A
    destination that does not answer → ("", 0): nothing is claimed either way."""
    from . import cloudbackup
    try:
        try:
            since = float(await _get(K_PROTECTED_SINCE, "0") or 0)
        except ValueError:
            since = 0.0
        if since <= 0:
            # prima verificare pe volumul protejat: aproximarea migrării (cel mult mai târziu decât
            # ea, deci se avertizează în plus, niciodată în minus)
            since = time.time()
            await _set(K_PROTECTED_SINCE, str(int(since)))
        label, files = await asyncio.wait_for(cloudbackup.list_remote_archives(), OFFHOST_LIST_TIMEOUT)
    except Exception as e:               # noqa: BLE001 — o destinaţie căzută nu e un verdict
        log.info("legacy copies: off-host destination not listed: %s", type(e).__name__)
        return "", 0
    old = 0
    for f in files:
        name = f.get("name", "")
        if not (name.startswith("webterm-") and name.endswith(".wtbk")):
            continue                     # dosarul poate fi al userului: doar arhivele noastre
        t = _archive_time(name)
        if t is None or t < since:
            old += 1
    return label, old


async def c_crypto_legacy_copies() -> Optional[Result]:
    """3.8 wiring item 5: on a migrated volume, 3.7 snapshots (`*.wtsnap`) and pre-restore copies
    (`*.wtsnap.keep`) still hold the raw 3.7 vault key. Counted, never opened. Off-host archives
    (`webterm-*.wtbk`) named before the volume was first seen protected may hold it too (under the
    backup passphrase): listed by name at the configured destination, never downloaded."""
    if bootkeys.STATE.get("mode") in ("", "legacy"):
        return None          # legacy: data/secret is in the volume anyway; nothing extra to say
    n = await asyncio.to_thread(backup.raw_key_copies)
    dest, off = await _offhost_pre_migration()
    if n and off:
        return Result("warning", "crypto_raw_copies_both", {"count": n, "offhost": off, "destination": dest},
                      rec="raw_copies", action="settings:backup", doc="encryption")
    if off:
        return Result("warning", "crypto_raw_copies_offhost", {"offhost": off, "destination": dest},
                      rec="raw_copies_offhost", action="settings:backup", doc="encryption")
    if n:
        return Result("warning", "crypto_raw_copies", {"count": n}, rec="raw_copies",
                      action="settings:backup", doc="encryption")
    return Result("ok", "crypto_raw_copies_ok")


_CERT_SEV = {"ok": "ok", "expiring": "warning", "expiring_soon": "critical", "expired": "critical",
             "default": "critical", "mismatch": "critical", "error": "warning"}


def _cert_check(role: str):
    async def fn() -> Optional[Result]:
        from . import certmon
        items = [i for i in certmon.status()["items"] if i.get("role") == role]
        if not items:
            return None
        it = items[0]
        state = it.get("state") or "error"
        key = {"expiring_soon": "cert_expiring"}.get(state, "cert_" + state)
        if key not in MESSAGES:
            key = "cert_error"
        p = {"name": it.get("name") or "?", "days": int(max(0, it.get("days_left") or 0))}
        cmds = []
        dom = it.get("renew_domain")
        if state != "ok" and dom in certmon.renew_domains(fwddomain.forward_domain()):
            cmds = [{"t": "cert_renew", "p": {"domain": dom}}]
        return Result(_CERT_SEV.get(state, "warning"), key, p,
                      rec="" if state == "ok" else "renew_cert", commands=cmds,
                      action="" if state == "ok" else "settings:certificates")
    return fn


# heartbeat (dead-man switch) state, written by heartbeat_loop
_hb: dict = {"last_ok": 0.0, "last_error": "", "last_try": 0.0}


async def c_heartbeat() -> Optional[Result]:
    if not config.HEARTBEAT_URL:
        return Result("info", "heartbeat_off", rec="heartbeat_setup", doc="heartbeat")
    if _hb["last_error"] and _hb["last_try"] >= _hb["last_ok"]:
        return Result("warning", "heartbeat_failing", {"error": _hb["last_error"]},
                      rec="heartbeat_check", doc="heartbeat")
    if not _hb["last_try"]:
        return None
    return Result("ok", "heartbeat_ok", {"minutes": config.HEARTBEAT_MINUTES})


async def c_update() -> Optional[Result]:
    from . import updatecheck
    data = updatecheck._cache.get("data") or {}
    if not data.get("enabled") or not data.get("latest"):
        return None
    if data.get("update_available"):
        return Result("info", "update_available", {"latest": data["latest"],
                                                   "current": config.GATEWAY_VERSION},
                      rec="upgrade", commands=[{"t": "upgrade", "p": {"tag": data["latest"]}}],
                      action="about:update")
    return Result("ok", "update_current", {"current": config.GATEWAY_VERSION})


CLOCK_WARN = 30.0
CLOCK_CRIT = 120.0


async def c_clock() -> Optional[Result]:
    from . import updatecheck
    c = updatecheck.clock
    if c.get("skew") is None or time.time() - float(c.get("at") or 0) > 3 * 86400:
        return None
    off = abs(float(c["skew"])) - float(c.get("uncertainty") or 0)
    p = {"skew": int(round(float(c["skew"])))}
    cmds = [{"t": "ntp_status", "p": {}}, {"t": "ntp_on", "p": {}}]
    if off > CLOCK_CRIT:
        return Result("critical", "clock_skew", p, rec="fix_clock", commands=cmds)
    if off > CLOCK_WARN:
        return Result("warning", "clock_skew", p, rec="fix_clock", commands=cmds)
    return Result("ok", "clock_ok")


async def c_forward_dns() -> Optional[Result]:
    if not await db.fetchone("SELECT 1 FROM port_forwards WHERE enabled=1 LIMIT 1"):
        return None
    domain = fwddomain.forward_domain()
    if not domain:
        return None
    if not fwddomain.valid_domain(domain):
        return None
    # DNS only (the same `wtcheck.<domain>` name the on-demand probe in Settings resolves) — no
    # outbound TCP/TLS from a background task to a name a settings.manage holder can edit
    import socket

    def resolve() -> bool:
        try:
            return bool(socket.gethostbyname("wtcheck." + domain))
        except OSError:
            return False
    if not await netnames.to_net_thread(resolve):
        return Result("warning", "forward_dns_missing", {"domain": domain}, rec="forward_dns",
                      action="settings:forward")
    return Result("ok", "forward_dns_ok", {"domain": domain})


CHECKS: list = [
    Check("host.helper", "fast", c_host_helper, source="host_helper"),
    Check("host.backup", "fast", c_host_backup, source="host_helper", critical=True),
    Check("host.backup_verify", "fast", c_host_backup_verify, source="host_helper", critical=True),
    Check("host.cert_check", "fast", c_host_cert_check, source="host_helper"),
    Check("host.docker_cleanup", "fast", c_host_cleanup, source="host_helper"),
    Check("host.cloudflare", "fast", c_host_cloudflare, source="host_helper", critical=True),
    Check("host.authentik", "fast", c_host_authentik, source="host_helper"),
    # the 3.6.7 disk alert, now with an early warning; same alert kind (preferences carry over)
    Check("gateway.disk", "fast", c_disk, kind="gateway_disk", critical=True),
    # in-app ONLY: must not go out through the channel that is failing (no loop)
    Check("alerts.delivery", "fast", c_delivery, alert="inapp", kind="alert_delivery", critical=True),
    Check("alerts.channel", "fast", c_channel, alert="none"),
    # 3.9: publicarea pe MQTT (§11.5); ajunge pe toate canalele, MQTT-ul în sine nu (faza 3 nu o publică)
    Check("alerts.mqtt", "fast", c_mqtt, kind="alert_delivery", critical=True),
    Check("agents.outdated", "fast", c_agents_outdated),
    Check("agents.autostart", "fast", c_agents_autostart),
    # 3.9.2: doar în panou (fiecare instalare cu forward-uri pe nume îl vede până se actualizează agenţii)
    Check("agents.fwd_policy", "fast", c_agents_fwd_policy, alert="none"),
    Check("agents.python", "fast", c_agents_python, critical=True),
    Check("agents.update_blocked", "fast", c_agents_blocked, alert="none"),   # update_refused alerts
    Check("agents.clock", "fast", c_agents_clock),
    Check("agents.handshake", "fast", c_agent_handshakes),
    Check("agents.mtls", "fast", c_agents_mtls, critical=True),
    Check("sessions.cap", "fast", c_sessions_cap),
    Check("signing.state", "fast", c_signing, alert="none", critical=True),  # signing_locked alerts
    Check("oidc.sso", "fast", c_sso, critical=True),
    # config tier (PF-02): results change only on an admin action, so run at startup + hourly +
    # on a manual "Re-check now", not every 30 s. The immediate security alert for these events
    # (a new account, an Owner grant) already fires separately via email_alerts; this is the
    # standing posture indicator in the panel.
    Check("roles.permanent_owner", "config", c_roles_permanent_owner, critical=True),
    Check("roles.break_glass", "config", c_roles_break_glass),
    Check("config.forwards_http", "fast", c_forwards_http, critical=True),
    Check("config.sso_ungated", "config", c_sso_ungated),
    Check("tokens.enroll_orphans", "config", c_enroll_orphans),
    Check("janitor", "fast", c_janitor),
    Check("db.size", "hourly", c_db_size, alert="none"),
    Check("backup.coverage", "config", c_backup_coverage),
    Check("backup.offhost", "config", c_backup_offhost),
    Check("backup.restore", "config", c_backup_restore, alert="none"),
    Check("backup.inapp", "config", c_backup_inapp, alert="none"),             # backup_failed alerts
    # 3.8: encryption at rest (state set at boot; the copies change only with backups / deletes)
    Check("crypto.protection", "config", c_crypto_protection, alert="none"),
    Check("crypto.legacy_copies", "config", c_crypto_legacy_copies),
    Check("crypto.erasure", "fast", c_crypto_erasure, critical=True),
    Check("crypto.migration", "fast", c_crypto_migration),
    Check("crypto.backup_socket", "fast", c_crypto_backup_socket),
    Check("certs.main", "fast", _cert_check("main"), alert="none", critical=True),  # certmon alerts
    Check("certs.forward", "fast", _cert_check("forward"), alert="none", critical=True),
    Check("certs.authentik", "fast", _cert_check("authentik"), alert="none", critical=True),
    Check("heartbeat", "fast", c_heartbeat),
    Check("update.available", "fast", c_update, alert="version"),
    Check("clock.gateway", "fast", c_clock, critical=True),
    Check("forward.dns", "daily", c_forward_dns, timeout=NETWORK_TIMEOUT),
]
BY_ID = {c.id: c for c in CHECKS}


# ── state + persistence ──────────────────────────────────────────────────────────────────────
_rows: dict = {}              # id → the persisted row (dict), mirror of health_checks
_persisted_at: dict = {}      # id → when its row was last written to health_checks (OP-13 refresh)
_lock = asyncio.Lock()
_last_manual = 0.0
_last_run = 0.0               # PF-02: when the fast tier last ran (in memory; UI reads this)
_last_run_persisted = 0.0     # when K_LAST_RUN was last written to the DB (PERSIST_EVERY)
_loaded = False


# Params that are MEASUREMENTS of the same situation, not a different situation: an age that
# ticks every minute, a free-disk percentage with one decimal, a clock skew, a count, days left.
# They stay in `params` (shown, persisted) but not in the signature: with them in it, "mute until
# it changes" lifted itself at the next 30 s tick and every such row was UPSERTed every tick
# (audit 2026-10-17, OP-02 + OP-13). A new situation always moves something else — the severity,
# the key, the hosts, a recommendation or a command — and that still changes the signature.
MEASUREMENT_PARAMS = frozenset((
    "age", "next", "pct", "free", "total", "free_pct", "size", "skew", "count", "days",
    "behind", "minutes", "offhost",
))


def _sig(r: Result, measurements: bool = False) -> str:
    """What the result says, WITHOUT its measurement params (above) — the signature `changed_at`
    and "mute until it changes" are compared on; a changed command or action still shows at once.
    `measurements=True` gives the full one (the pre-3.6.18 form, what a row or mute written by an
    older gateway still carries — _stable_sig strips it the same way before _apply compares)."""
    params = r.params if measurements else {k: v for k, v in r.params.items()
                                            if k not in MEASUREMENT_PARAMS}
    return json.dumps([r.severity, r.key, params, sorted(r.hosts), r.rec, r.commands, r.action,
                       r.doc], sort_keys=True, separators=(",", ":"))


def _stable_sig(stored) -> Optional[str]:
    """A signature read back from a row (`sig`, `muted_sig`) in the measurement-free form of
    _sig(). A row or mute written before 3.6.18 carries the full form, with the age/pct/count of
    THAT moment in it — the exact string almost never comes back for the very checks OP-02 is
    about, so the stored one is stripped the same way before it is compared (a `changed_at`
    bump and a lifted "until it changes" mute at the first tick after the upgrade would be the
    old bug once more). Anything that is not a signature comes back as it is."""
    if not isinstance(stored, str) or not stored.startswith("["):
        return stored
    try:
        parts = json.loads(stored)
    except ValueError:
        return stored
    if not isinstance(parts, list) or len(parts) != 8 or not isinstance(parts[2], dict):
        return stored
    parts[2] = {k: v for k, v in parts[2].items() if k not in MEASUREMENT_PARAMS}
    return json.dumps(parts, sort_keys=True, separators=(",", ":"))


async def _load() -> None:
    global _loaded
    if _loaded or not db.connected():
        return
    for r in await db.fetchall("SELECT * FROM health_checks"):
        _rows[r["id"]] = dict(r)
        # the DB copy is as fresh as its checked_at: the periodic refresh counts from there
        _persisted_at[r["id"]] = float(r["checked_at"] or 0)
    _loaded = True


async def _persist(row: dict) -> None:
    cols = ("id", "severity", "message_key", "params", "recommendation_key", "commands",
            "command_where", "requires_root", "action", "source", "hosts", "doc", "checked_at",
            "first_failed_at", "changed_at", "sig", "alerted_severity", "alerted_at",
            "muted_until", "muted_sig", "muted_by")
    await db.execute(
        "INSERT INTO health_checks(%s) VALUES(%s) ON CONFLICT(id) DO UPDATE SET %s"
        % (",".join(cols), ",".join("?" * len(cols)),
           ",".join("%s=excluded.%s" % (c, c) for c in cols[1:])),
        *[row.get(c) for c in cols])
    _persisted_at[row["id"]] = time.time()


def _is_muted(row: dict, now: float) -> bool:
    # safety net (security review 3.6.8, L1): a check not declared critical-capable may be muted
    # by an Admin; should it ever return critical anyway, the mute does not hide it
    if row.get("severity") == "critical" and not getattr(BY_ID.get(row.get("id")), "critical", False):
        return False
    mu = float(row.get("muted_until") or 0)
    if mu == -1:
        return row.get("muted_sig") == row.get("sig")
    return mu > now


# ── 3.9: the `health` family of the MQTT snapshot (EVENT-PUBLISHING.md §6.1) ─────────────────
# Un singur proprietar per subiect: certs.* → familia `cert` (certmon), backup.* → `backup` (tick-ul de
# backup), iar verificările care au propriul canal de alertă sau sunt despre publicare nu se publică.
# agents.outdated / agents.python sunt verificări de versiune (§6.1 → niciuna, review L7)
MQTT_NOT_HEALTH = frozenset({"signing.state", "agents.update_blocked", "update.available", "alerts.mqtt",
                             "agents.outdated", "agents.python"})
_MQTT_TIER_WINDOW = {"fast": 120.0, "config": 2 * HOURLY, "hourly": 2 * HOURLY, "daily": 2 * DAILY}


def mqtt_family_of(check_id: str) -> Optional[str]:
    if check_id.startswith("certs."):
        return "cert"
    if check_id.startswith("backup."):
        return "backup"
    if check_id in MQTT_NOT_HEALTH:
        return None
    return "health"


def _mqtt_title(res: Result) -> str:
    """The check's FIXED message with only its integer parameters (§5.2): a template that needs a
    text parameter falls back to a generic line, so no free text reaches the broker."""
    ints = {k: v for k, v in (res.params or {}).items() if isinstance(v, int) and not isinstance(v, bool)}
    try:
        return MESSAGES.get(res.key, "").format(**ints)
    except (KeyError, IndexError, ValueError):
        return ""


def _mqtt_observe(check: Check, res: Optional[Result], row: dict, now: float) -> None:
    """§7.1: what the check just measured, BEFORE the mute / transition gate of _maybe_alert."""
    if mqtt_family_of(check.id) != "health":
        return
    window = _MQTT_TIER_WINDOW.get(check.tier, 120.0)
    if res is None:
        mqttevents.observe("health", check.id, "good", window=window)   # nu se aplică acum = nimic rău
    elif res.key == "check_failed":
        mqttevents.observe("health", check.id, "unknown", window=window)  # nu a putut rula
    elif RANK.get(res.severity, 0) >= RANK["warning"]:
        mqttevents.observe("health", check.id, "bad", res.severity, kind=check.kind, window=window,
                           muted=_is_muted(row, now), since=int(row.get("first_failed_at") or now),
                           args={"title": _mqtt_title(res), "params": dict(res.params or {})})
    else:
        mqttevents.observe("health", check.id, "good", window=window)


async def _mqtt_health_authority():
    """`health` (§6.1): every check of the catalogue it owns."""
    return [c.id for c in CHECKS if mqtt_family_of(c.id) == "health"]


mqttevents.register_authority("health", _mqtt_health_authority)


async def _apply(check: Check, res: Optional[Result], now: float) -> None:
    """Store one result, then alert on the transition (never for a muted check)."""
    if res is None:
        _mqtt_observe(check, None, {}, now)
        if check.id in _rows:
            _rows.pop(check.id, None)
            _persisted_at.pop(check.id, None)
            await db.execute("DELETE FROM health_checks WHERE id=?", check.id)
        return
    if res.severity not in RANK:
        res.severity = "warning"
    res.params = _clean_params(res.params)
    res.commands = [c for c in res.commands if isinstance(c, dict)][:healthcmd.MAX_COMMANDS]
    if res.action not in ACTIONS:
        res.action = ""
    if res.doc not in DOCS:
        res.doc = ""
    prev = _rows.get(check.id) or {}
    sig = _sig(res)
    row = dict(prev)
    roots = []
    for c in res.commands:
        spec = healthcmd.TEMPLATES.get(c.get("t"))
        if spec:
            roots.append(spec[1])
    row.update({
        "id": check.id, "severity": res.severity, "message_key": res.key,
        "params": json.dumps(res.params, separators=(",", ":")),
        "recommendation_key": res.rec,
        "commands": json.dumps(res.commands, separators=(",", ":")),
        "command_where": "gateway_host" if res.commands else ("ui_action" if res.action else ""),
        "requires_root": int(any(roots)), "action": res.action, "source": check.source,
        "hosts": json.dumps(sorted(set(int(h) for h in res.hosts))[:MAX_HOSTS_IN_RESULT]),
        "doc": res.doc, "checked_at": now, "sig": sig,
    })
    bad = RANK[res.severity] >= RANK["warning"]
    if bad and not prev.get("first_failed_at"):
        row["first_failed_at"] = now
    elif not bad:
        row["first_failed_at"] = None
    # a row written before 3.6.18 carries the full signature (measurements included, as they
    # were then): compared in the stripped form, so the same situation is not "a change" and a
    # mute on it is re-keyed, not lifted (see _stable_sig)
    changed = _stable_sig(prev.get("sig")) != sig
    if changed:
        row["changed_at"] = now
    # mute "until it changes": a different result lifts it; a measurement that moved does not
    if float(row.get("muted_until") or 0) == -1:
        if _stable_sig(row.get("muted_sig")) == sig:
            row["muted_sig"] = sig
        else:
            row.update(muted_until=0, muted_sig=None, muted_by=None)
    elif float(row.get("muted_until") or 0) > 0 and float(row["muted_until"]) <= now:
        row.update(muted_until=0, muted_sig=None, muted_by=None)
    _mqtt_observe(check, res, row, now)
    alerted = await _maybe_alert(check, res, row, now)
    _rows[check.id] = row
    # `params` alone (a measurement moved, the signature did not) is not worth a write every
    # tick: the UI reads the in-memory row, the DB copy (the admin CLI `health` reads it) is
    # refreshed every PERSIST_EVERY (OP-13). Counted from the last WRITE (_persisted_at), not
    # from prev["checked_at"]: that one is the in-memory row's and moves every tick, so the
    # refresh would never fire for a fast-tier check (review of the P1 fix)
    dirty = any(prev.get(k) != v for k, v in row.items() if k not in ("checked_at", "params"))
    if dirty or alerted or not prev or now - _persisted_at.get(check.id, 0.0) > PERSIST_EVERY:
        await _persist(row)


async def _maybe_alert(check: Check, res: Result, row: dict, now: float) -> bool:
    if check.alert == "none" or _is_muted(row, now):
        return False
    sev, prev_sev = res.severity, row.get("alerted_severity") or ""
    last = float(row.get("alerted_at") or 0)
    if check.alert == "version":
        if res.key != "update_available":
            return False
        latest = str(res.params.get("latest") or "")
        if not latest or await _get(K_UPDATE_ALERTED, "") == latest:
            return False
        await _set(K_UPDATE_ALERTED, latest)
        _send(check, res, "info")
        return True
    if RANK[sev] >= RANK["warning"]:
        escalate = RANK.get(prev_sev, 0) < RANK[sev]
        remind = (sev == "critical" and prev_sev == "critical" and now - last > REMIND_CRITICAL)
        if prev_sev and RANK.get(prev_sev, 0) > RANK[sev]:
            row["alerted_severity"] = sev   # de-escalation: remember, do not alert
            return False
        if (escalate and (now - last > MIN_REALERT or sev == "critical")) or remind:
            row.update(alerted_severity=sev, alerted_at=now)
            _send(check, res, sev)
            return True
        return False
    if prev_sev in ("warning", "critical"):
        row.update(alerted_severity=None, alerted_at=now)
        _send(check, res, "ok", resolved=True)
        return True
    return False


def render_text(key: str, params: dict) -> str:
    tpl = MESSAGES.get(key, key)
    try:
        return tpl.format(**{k: v for k, v in (params or {}).items()})
    except (KeyError, IndexError, ValueError):
        return tpl


def _send(check: Check, res: Result, severity: str, resolved: bool = False) -> None:
    from . import email_alerts
    text = render_text(res.key, res.params)
    title = ("Resolved: %s" % text) if resolved else text
    lines = [text, "", WHY.get(_why_key(check.id), "")]
    if res.rec and not resolved:
        lines += ["", RECS.get(res.rec, "")]
    if res.commands and not resolved:
        lines += [""] + ["$ " + c["text"] for c in healthcmd.render_list(res.commands)]
    lines += ["", "Settings → System health shows the details."]
    body = "\n".join(lines).strip()
    params = dict(res.params, check=check.id, msg=res.key)
    if check.alert == "inapp":
        # the delivery check: in-app history ONLY — never through email/webhook (that is what is
        # failing, and a failed send would update the status this check reads: a loop)
        email_alerts.record_inapp_only(check.kind, severity, "System health: " + title, body,
                                       key="health_resolved" if resolved else "health",
                                       params=params)
        return
    email_alerts.notify_health(check.kind, severity, "System health: " + title, body,
                               key="health_resolved" if resolved else "health", params=params)


def _why_key(cid: str) -> str:
    return "certs" if cid.startswith("certs.") else cid


# ── running ──────────────────────────────────────────────────────────────────────────────────
async def _run_one(check: Check, now: float) -> None:
    try:
        res = await asyncio.wait_for(check.fn(), timeout=check.timeout)
    except Exception as e:                  # noqa: BLE001 — a check that breaks is SHOWN, not hidden
        if isinstance(e, asyncio.TimeoutError):
            err = "timed out after %.0f s" % check.timeout
        else:
            err = (str(e) or e.__class__.__name__)[:160]
            log.exception("health check %s failed", check.id)
        res = Result("warning", "check_failed", {"error": err})
        check = Check(check.id, check.tier, check.fn, check.source, "none", check.kind)
    await _apply(check, res, now)


async def run(tiers=("fast",), force_persist_last: bool = False) -> None:
    """Run the checks of the given tiers (serialised; a second caller waits for the first)."""
    if not db.connected():
        return
    global _last_run, _last_run_persisted
    async with _lock:
        await _load()
        now = time.time()
        # both the fast tier and the config tier read host-helper status (_HOST); refresh it for
        # either (a standalone config re-run would otherwise read the last fast tick's snapshot).
        if "fast" in tiers or "config" in tiers:
            _host_snapshot()
        for c in CHECKS:
            if c.tier in tiers:
                await _run_one(c, now)
        if "fast" in tiers:
            # PF-02: "last run" lives in memory and the UI reads it from there (_health_json →
            # last_run()); the DB copy, for the out-of-process admin CLI, is refreshed only every
            # PERSIST_EVERY — not a guaranteed write every FAST_TICK — or at once on a manual run.
            _last_run = now
            if force_persist_last or now - _last_run_persisted >= PERSIST_EVERY:
                await _set(K_LAST_RUN, str(now))
                _last_run_persisted = now


def last_run() -> float:
    """When the fast tier last ran, in memory (0.0 if never). Authoritative in-process."""
    return _last_run


async def jobs_hourly() -> None:
    """Network work that feeds fast-tier checks: the IdP probe."""
    from . import oidc
    if config.OIDC_ENABLED:
        try:
            await asyncio.wait_for(netnames.to_net_thread(oidc.probe), timeout=PROBE_TIMEOUT)
        except Exception as e:              # noqa: BLE001 — the probe result says what failed
            oidc._probe.update(ts=time.time(), ok=False, kind="discovery",
                               error=(str(e) or e.__class__.__name__)[:200])


def manual_retry_after(now: Optional[float] = None) -> int:
    now = time.time() if now is None else now
    left = MANUAL_MIN_INTERVAL - (now - _last_manual)
    return int(left) + 1 if left > 0 else 0


def mark_manual(now: Optional[float] = None) -> None:
    global _last_manual
    _last_manual = time.time() if now is None else now


async def run_all() -> None:
    await jobs_hourly()
    await run(("fast", "config", "hourly", "daily"), force_persist_last=True)


STARTUP_DELAY = 20.0


async def loop() -> None:
    """Background task: fast tier every 30 s, config + hourly + daily on their cadence."""
    await asyncio.sleep(STARTUP_DELAY)
    next_hourly = next_daily = 0.0
    while True:
        now = time.time()
        try:
            tiers = ["fast"]
            if now >= next_hourly:
                await jobs_hourly()
                # config tier runs at startup (next_hourly = 0) and hourly thereafter — its
                # results change only on an admin action, so not every FAST_TICK. (PF-02)
                tiers += ["config", "hourly"]
                next_hourly = now + HOURLY
            if now >= next_daily:
                tiers.append("daily")
                next_daily = now + DAILY
            await run(tuple(tiers))
        except Exception:                   # noqa: BLE001 — the loop must survive anything
            log.exception("system health: the run failed")
        await asyncio.sleep(FAST_TICK)


async def heartbeat_loop() -> None:
    """Dead-man switch: GET WEBTERM_HEARTBEAT_URL every N minutes while the gateway is healthy
    (the event loop runs and the DB answers). Never logs or shows the URL (it embeds a secret)."""
    url = config.HEARTBEAT_URL
    if not url:
        return
    if not url.lower().startswith(("https://", "http://")):
        _hb.update(last_error="WEBTERM_HEARTBEAT_URL must be http(s)", last_try=time.time())
        log.error("WEBTERM_HEARTBEAT_URL is not an http(s) URL — the dead-man switch is off")
        return
    await asyncio.sleep(30)
    while True:
        _hb["last_try"] = time.time()
        try:
            await db.fetchone("SELECT 1")
            await asyncio.wait_for(netnames.to_net_thread(_ping, url), timeout=15)
            _hb.update(last_ok=time.time(), last_error="")
        except Exception as e:              # noqa: BLE001
            # the URL is never part of the message (urllib puts it in some errors)
            msg = (e.__class__.__name__ if url in str(e) else str(e) or e.__class__.__name__)
            _hb["last_error"] = alert_history.scrub(msg, 160)
        await asyncio.sleep(config.HEARTBEAT_MINUTES * 60)


def _ping(url: str) -> None:
    import urllib.request
    req = urllib.request.Request(url, method="GET",  # noqa: S310 — scheme checked by the caller
                                 headers={"User-Agent": "EverShell-heartbeat"})
    with urllib.request.urlopen(req, timeout=10) as r:  # noqa: S310
        r.read(1024)


# ── janitor reporting (main._janitor) ────────────────────────────────────────────────────────
async def janitor_report(errors: list) -> None:
    st = await _get_json(K_JANITOR)
    now = time.time()
    st["last_run"] = now
    st["errors"] = [str(e)[:40] for e in errors][:10]
    if not errors:
        st["last_ok"] = now
    await _set(K_JANITOR, json.dumps(st))


# ── mute ─────────────────────────────────────────────────────────────────────────────────────
MUTE_MODES = {"7d": 7 * 86400, "30d": 30 * 86400, "change": -1, "off": 0}


class MuteDenied(Exception):
    """Muting this check needs certs.renew (the Owner)."""


def mute_needs_owner(check_id: str, row: Optional[dict] = None) -> bool:
    """Security review 3.6.8 (L1). Before, settings.manage (an Admin) could mute ANY check for
    30 days, even pre-emptively while it was ok, and so hide a future critical from the Owner.
    Now a check that is critical NOW or CAN become critical is muted by the Owner only.
    Why not "an Admin may use `change` only": that mode stays on for as long as the result does
    not change, and a critical that stays the same (an expired certificate, a broken SSO) would be
    hidden just as long. Lifting a mute (`off`) is never restricted: it hides nothing."""
    c = BY_ID.get(check_id)
    if c is None or c.critical:
        return True
    return bool(row and row.get("severity") == "critical")


async def mute(check_id: str, mode: str, who: str, owner: bool = False) -> dict:
    await _load()
    # under the same lock as a check run: otherwise a run that copied the row before the mute
    # could store it back afterwards and silently drop the mute (review 3.6.8, INFO)
    async with _lock:
        row = _rows.get(check_id)
        if row is None or mode not in MUTE_MODES:
            raise KeyError(check_id)
        if MUTE_MODES[mode] != 0 and not owner and mute_needs_owner(check_id, row):
            raise MuteDenied(check_id)
        d = MUTE_MODES[mode]
        if d == 0:
            row.update(muted_until=0, muted_sig=None, muted_by=None)
        elif d == -1:
            row.update(muted_until=-1, muted_sig=row.get("sig"), muted_by=who[:200])
        else:
            row.update(muted_until=time.time() + d, muted_sig=None, muted_by=who[:200])
        await _persist(row)
        return row


def notify_muted(check_id: str, mode: str, who: str, row: Optional[dict] = None) -> None:
    """A mute by someone other than the Owner → an in-app alert for everyone with security.view
    (kind admin_change: a security kind, always shown in the app, never switchable off). In-app
    only: a mute is not worth an email, but it must not be invisible to the Owner (L1)."""
    from . import email_alerts
    until = float((row or {}).get("muted_until") or 0)
    when = ("until it changes" if until == -1 else
            time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(until)) if until > 0 else "?")
    params = {"check": check_id, "mode": mode, "email": who or "?",
              "until": int(until) if until > 0 else 0}
    title = "System health: %s muted the check %s (%s)" % (who or "?", check_id, mode)
    body = ("%s muted the System health check %s until %s. Muted checks raise no alert and are "
            "left out of the attention badge. Settings → System health shows it, and an Owner "
            "can unmute it." % (who or "?", check_id, when))
    email_alerts.record_inapp_only("admin_change", "warning", title, body, key="health_muted",
                                   params=params)


# ── views ────────────────────────────────────────────────────────────────────────────────────
def _loads(s, default):
    try:
        v = json.loads(s) if s else default
        return v if isinstance(v, type(default)) else default
    except ValueError:
        return default


def view(row: dict, now: Optional[float] = None, host_names: Optional[dict] = None) -> dict:
    """One row → the API/CLI shape. Commands are rendered HERE from the templates (and dropped if
    they do not validate any more); host ids become names only for hosts the viewer may see."""
    now = time.time() if now is None else now
    hosts = [h for h in _loads(row.get("hosts"), []) if isinstance(h, int)]
    visible = [{"id": h, "name": host_names[h]} for h in hosts if host_names and h in host_names]
    cid = row["id"]
    return {
        "id": cid, "severity": row.get("severity") or "warning",
        "message_key": row.get("message_key") or "", "params": _loads(row.get("params"), {}),
        "why_key": _why_key(cid), "recommendation_key": row.get("recommendation_key") or "",
        "commands": healthcmd.render_list(_loads(row.get("commands"), [])),
        "command_where": row.get("command_where") or "",
        "requires_root": bool(row.get("requires_root")),
        "action": row.get("action") or "", "source": row.get("source") or "gateway",
        "doc": DOCS.get(row.get("doc") or "", ""),
        # only hosts the viewer may see are NAMED (id + name); the others are only counted
        "hosts": visible, "hosts_hidden": len(hosts) - len(visible),
        "checked_at": row.get("checked_at"), "first_failed_at": row.get("first_failed_at"),
        "changed_at": row.get("changed_at"),
        "muted": _is_muted(row, now),
        # -1 = "until it changes"; who muted it is shown to everyone who sees the list (L1)
        "muted_until": row.get("muted_until") or 0,
        "muted_by": (row.get("muted_by") or "") if _is_muted(row, now) else "",
        "mute_owner_only": mute_needs_owner(cid, row),
        "message": render_text(row.get("message_key") or "", _loads(row.get("params"), {})),
    }


async def rows() -> list:
    await _load()
    return [dict(r) for r in _rows.values()]


def attention(rs: list, now: Optional[float] = None) -> dict:
    """{count, severity}: warning/critical rows that are not muted (the badge)."""
    now = time.time() if now is None else now
    n, top = 0, "ok"
    for r in rs:
        sev = r.get("severity") or "ok"
        if RANK.get(sev, 0) >= RANK["warning"] and not _is_muted(r, now):
            n += 1
            if RANK[sev] > RANK[top]:
                top = sev
    return {"count": n, "severity": top}


def reset_for_tests() -> None:
    global _loaded, _last_manual, _HOST, _last_run, _last_run_persisted
    _rows.clear()
    _persisted_at.clear()
    _loaded = False
    _last_manual = 0.0
    _last_run = 0.0
    _last_run_persisted = 0.0
    _HOST = {}
    _hb.update(last_ok=0.0, last_error="", last_try=0.0)
    _probe_kick.update(at=0.0, task=None)
