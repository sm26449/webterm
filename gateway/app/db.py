"""SQLite access layer (aiosqlite, no ORM)."""

import asyncio
import contextlib
import contextvars
import json
import logging
import re
import sqlite3
import time
import urllib.parse

import aiosqlite

from . import config

log = logging.getLogger("webterm")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS web_sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    created REAL NOT NULL,
    expires REAL NOT NULL,
    user_agent TEXT DEFAULT '',
    last_seen REAL
);
-- Cod de confirmare trimis pe email, pentru schimbări de credenţiale iniţiate de pe un
-- dispozitiv necunoscut. Un singur challenge viu per (cont, scop): un al doilea „trimite-mi
-- codul" îl înlocuieşte pe primul, ca să nu se acumuleze coduri valide în inbox.
CREATE TABLE IF NOT EXISTS email_challenges (
    user_id INTEGER NOT NULL,
    purpose TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    created REAL NOT NULL,
    expires REAL NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, purpose)
);
CREATE TABLE IF NOT EXISTS webauthn_credentials (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    credential_id BLOB NOT NULL,
    public_key BLOB NOT NULL,
    sign_count INTEGER NOT NULL DEFAULT 0,
    transports TEXT DEFAULT '',
    name TEXT DEFAULT '',
    created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS hosts (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    note TEXT DEFAULT '',
    token_hash TEXT UNIQUE NOT NULL,
    token_encrypted TEXT NOT NULL,
    enroll_token TEXT,
    enroll_expires REAL,
    instance_id TEXT,                        -- id de mașină pinat (anti-clonă: refuză al 2-lea host pe același token)
    agent_version INTEGER,
    backend TEXT,
    hostname TEXT,
    agent_user TEXT,
    last_heartbeat REAL,
    connection_type TEXT DEFAULT 'agent',   -- agent | ssh | telnet
    ssh_username TEXT,
    ssh_port INTEGER DEFAULT 22,
    auth_method TEXT,                        -- password | key
    credential_encrypted TEXT,               -- Fernet(JSON): {password} sau {key,passphrase}
    known_hosts TEXT,                        -- amprenta host key-ului pinată (TOFU)
    require_2fa INTEGER DEFAULT 0,
    credential_policy TEXT DEFAULT 'stored', -- stored | ask | ephemeral
    created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    host_id INTEGER NOT NULL,
    title TEXT DEFAULT '',
    note TEXT DEFAULT '',
    state TEXT NOT NULL,              -- creating | live | closed | lost
    created REAL NOT NULL,
    closed_at REAL,
    exit_status INTEGER,
    close_reason TEXT,
    rows INTEGER DEFAULT 24,
    cols INTEGER DEFAULT 80,
    agent_epoch TEXT,
    agent_offset INTEGER DEFAULT 0,
    kind TEXT DEFAULT 'shell',        -- shell | telnet (bastion telnet-via-agent)
    -- ținta telnet-bastion, păstrată ca reconectarea (după căderea agentului) să
    -- redeschidă un telnet nou spre același device fără a depinde de forward-ul-sursă
    target_host TEXT,
    target_port INTEGER
);
CREATE INDEX IF NOT EXISTS idx_sessions_host ON sessions(host_id, created);
CREATE INDEX IF NOT EXISTS idx_sessions_state ON sessions(state, created);
CREATE INDEX IF NOT EXISTS idx_sessions_created ON sessions(created);
CREATE TABLE IF NOT EXISTS snippets (
    id INTEGER PRIMARY KEY,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS recovery_codes (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    code_hash TEXT NOT NULL,          -- sha256 al codului; single-use
    used REAL,                        -- epoch când a fost folosit, altfel NULL
    created REAL NOT NULL
);
-- IP-urile de pe care s-a autentificat cu succes (hash), pt. alerta „login nou"
CREATE TABLE IF NOT EXISTS seen_logins (
    user_id INTEGER NOT NULL,
    ip_hash TEXT NOT NULL,
    created REAL NOT NULL,
    PRIMARY KEY (user_id, ip_hash)
);
-- setări editabile din UI (ex. SMTP); valorile sensibile se stochează criptate
CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value TEXT
);
-- port forwards: proxy HTTP(S) prin agent către un serviciu de pe host. `slug`
-- e eticheta de subdomeniu (unic). Ținta e declarată de admin (anti-SSRF: nu vine
-- niciodată din URL). enabled=0 implicit → ruta nu proxyează până nu o pornești.
CREATE TABLE IF NOT EXISTS port_forwards (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id INTEGER NOT NULL,
    label TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    target_host TEXT NOT NULL DEFAULT '127.0.0.1',
    target_port INTEGER NOT NULL,
    scheme TEXT NOT NULL DEFAULT 'http',
    description TEXT DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 0,
    created REAL NOT NULL
);

-- istoric global de comenzi (căutabil, audit-lite): comenzi finalizate raportate
-- de client din marcajele OSC 133 + comenzi rulate pe flotă. source: 'session'|'fleet'.
CREATE TABLE IF NOT EXISTS command_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id INTEGER,
    host_name TEXT DEFAULT '',
    command TEXT NOT NULL,
    exit_code INTEGER,
    cwd TEXT DEFAULT '',
    source TEXT NOT NULL DEFAULT 'session',
    created REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cmdhist_created ON command_history(created);

-- Jurnal de evenimente de conexiune ale agentului (observabilitate/debug): connect,
-- disconnect (cu motiv), update pushed/deferred/applied, conflict. Retenţie 7 zile.
CREATE TABLE IF NOT EXISTS agent_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id INTEGER NOT NULL,
    ts REAL NOT NULL,
    event TEXT NOT NULL,          -- connect / disconnect / update_pushed / update_deferred / update_applied / conflict
    reason TEXT DEFAULT '',       -- heartbeat_stale / superseded / ws_error / closed / instance_refused / ...
    detail TEXT DEFAULT ''        -- ex. versiune agent, instanţă scurtă
);
CREATE INDEX IF NOT EXISTS idx_agent_events_host ON agent_events(host_id, ts);
-- 3.6.38: episoade de refuz la handshake-ul agentului (edgeguard.py). UN rând pe episod, nu pe cerere:
-- `source` = 'proxy' (limită aplicată de Traefik, autentificare necunoscută) 'web' (login, token API sau WebSocket refuzat) sau 'gateway' (refuz de
-- autentificare înregistrat aici); `rule` = 'ip' / 'global' / 'bad_token' / 'instance_conflict'.
CREATE TABLE IF NOT EXISTS edge_episodes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    rule TEXT NOT NULL,
    started REAL NOT NULL,
    last_seen REAL NOT NULL,
    ended REAL,                   -- NULL = episod în curs
    count INTEGER NOT NULL DEFAULT 0,
    sources TEXT DEFAULT ''        -- JSON {adresă[ /cale]: număr}, cele mai frecvente TOP_SOURCES + „other"
);
CREATE INDEX IF NOT EXISTS idx_edge_episodes_seen ON edge_episodes(last_seen);

-- jurnal de audit: o linie per cerere care schimbă ceva (POST/PATCH/PUT/DELETE pe /api).
-- Umplut automat din middleware (vezi audit.py) — nu din apeluri manuale, ca să nu rămână
-- în urma endpoint-urilor noi. NU conține corpuri de cerere (parole, conținut de fișier).
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    actor TEXT DEFAULT '',        -- emailul contului (gol = cerere neautentificată, ex. login eșuat)
    ip TEXT DEFAULT '',           -- IP-ul clientului, așa cum îl vede gateway-ul (vezi TRUSTED_PROXY_HOPS)
    method TEXT NOT NULL,
    path TEXT NOT NULL,           -- calea, fără query string (poate conține token de share/enroll)
    status INTEGER NOT NULL,      -- codul HTTP: >=400 = acțiune respinsă
    detail TEXT DEFAULT ''        -- contextul atașat de endpoint (comandă, fișier, host)
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);

-- token-uri de automatizare (cron, CI, monitorizare). NU sunt „conturi fără parolă": merg
-- DOAR pe o listă albă mică de endpoint-uri, cu scope explicit, expirare obligatorie şi fără
-- acces la hosturile cu 2FA (step-up-ul cere passkey, un token nu-l poate satisface).
-- Stocăm doar hash-ul; valoarea în clar se arată o singură dată, la creare.
CREATE TABLE IF NOT EXISTS api_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    token_hash TEXT UNIQUE NOT NULL,
    scopes TEXT NOT NULL DEFAULT 'read',   -- listă separată prin virgulă: read | run
    created REAL NOT NULL,
    created_by TEXT DEFAULT '',            -- emailul contului care l-a emis
    expires REAL NOT NULL,                 -- expirarea e OBLIGATORIE
    last_used REAL
);
-- Token de înrolare DE GRUP: onboarding la scară de flotă. Un singur one-liner rulat pe N
-- maşini; la fiecare `/install/group/<token>` gateway-ul AUTO-CREEAZĂ un host nou cu PROPRIUL
-- token permanent (deci fiecare maşină e revocabilă individual — modelul per-host nu se erodează).
-- Tokenul de grup doar AUTORIZEAZĂ crearea: opt-in, expiră OBLIGATORIU, revocabil, plafon de
-- utilizări, iar fiecare auto-enroll e auditat + alertat.
CREATE TABLE IF NOT EXISTS enroll_groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    token_hash TEXT UNIQUE NOT NULL,       -- sha256 al tokenului (valoarea se arată o singură dată)
    created REAL NOT NULL,
    created_by TEXT DEFAULT '',
    expires REAL NOT NULL,                 -- expirarea e OBLIGATORIE (ca la api_tokens)
    max_uses INTEGER NOT NULL DEFAULT 0,   -- 0 = nelimitat (dar tot expiră)
    uses INTEGER NOT NULL DEFAULT 0,
    folder TEXT DEFAULT '',                -- hosturile noi aterizează aici
    require_2fa INTEGER NOT NULL DEFAULT 0,-- hosturile noi moştenesc asta
    revoked INTEGER NOT NULL DEFAULT 0
);

-- Integration tokens (a root folder on them) that no longer exist: revoked, their creator
-- deleted, or dropped by a restore. Written by the trigger `note_gone_integration_tokens`, so
-- every delete lands here. Lets a control plane READ that the token it replaced is gone
-- (`GET /api/integration/tokens/{id}`) instead of keeping the old secret to try it. No hash, no
-- name, no creator. `api_tokens.id` is AUTOINCREMENT, so an id here never names another token.
CREATE TABLE IF NOT EXISTS gone_tokens (
    token_id INTEGER PRIMARY KEY,
    enroll_root TEXT NOT NULL,
    expires REAL NOT NULL,
    gone REAL NOT NULL
);
-- Hosts with an external id that were deleted (`core.purge_host`), by a token or by a person.
-- `hosts.id` is REUSED after a delete, so "that id answers 404" proves nothing to a control
-- plane; this row does: `GET /api/integration/hosts/retired`. Key: `external_id`. The folder
-- and the connection type are the ones at deletion; they decide which token may read the row.
CREATE TABLE IF NOT EXISTS retired_hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id INTEGER NOT NULL,
    external_id TEXT NOT NULL,
    folder TEXT NOT NULL DEFAULT '',
    connection_type TEXT NOT NULL DEFAULT 'agent',
    retired REAL NOT NULL,
    by TEXT NOT NULL DEFAULT 'person'         -- token | person
);
CREATE INDEX IF NOT EXISTS idx_retired_hosts_ext ON retired_hosts(external_id, retired);

-- Lansatoare de conexiuni DB: o conexiune salvată → o sesiune care rulează CLI-ul potrivit
-- (psql/mysql/mongosh/clickhouse-client/redis-cli) pe HOSTUL agentului, cu ţinta pre-completată.
-- Lansator, nu client. `cred_policy`='ask' (implicit, clientul cere parola — zero secrete stocate)
-- | 'stored' (parolă în vault criptat, injectată prin env la copil — slice 2) | 'ephemeral'.
CREATE TABLE IF NOT EXISTS connections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id INTEGER NOT NULL,               -- hostul de agent care rulează clientul
    label TEXT NOT NULL,
    engine TEXT NOT NULL,                    -- postgres|mysql|mongodb|clickhouse|redis
    target_host TEXT DEFAULT '',             -- gol => localhost pe hostul agentului
    target_port INTEGER,
    username TEXT DEFAULT '',
    dbname TEXT DEFAULT '',
    extra_args TEXT DEFAULT '',              -- flaguri opţionale (validate server-side)
    cred_policy TEXT DEFAULT 'ask',          -- ask | stored | ephemeral
    credential_encrypted TEXT,               -- doar pentru 'stored' (vault, slice 2)
    created REAL NOT NULL,
    FOREIGN KEY(host_id) REFERENCES hosts(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS split_views (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,                -- proprietarul layout-ului (izolare multi-account)
    name TEXT NOT NULL,
    panes TEXT NOT NULL DEFAULT '[]',        -- JSON: 2-4 sid-uri DISTINCTE (sessions.id e TEXT)
    ratio REAL DEFAULT 0.5,                  -- divider pt. 2 panouri (0.15..0.85); compat (3.6.12: + layout/sizes, vezi MIGRATIONS)
    broadcast INTEGER DEFAULT 0,             -- tastare difuzată în toate panourile
    position INTEGER DEFAULT 0,              -- ordinea în bara de taburi
    created REAL NOT NULL,
    updated REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_split_views_user ON split_views(user_id, position);

-- Chei de deploy host→host (Toolbox → SSH keys): PRIVATA se naşte şi RĂMÂNE pe hostul
-- sursă (~/.ssh/webterm_ed25519, generată de agent prin op-ul `run`); aici ţinem DOAR
-- materialul public + graful de unde-e-deployată, ca accesul să fie inventariat şi
-- revocabil per-muchie. O cheie per host sursă (UNIQUE) — fără fişiere derivate din label.
CREATE TABLE IF NOT EXISTS ssh_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id INTEGER NOT NULL UNIQUE,        -- hostul SURSĂ (unde stă privata)
    public_key TEXT NOT NULL,               -- linia publică validată strict (o singură linie)
    fingerprint TEXT NOT NULL,              -- SHA256:… calculat în gateway din blob
    comment TEXT DEFAULT '',
    created REAL NOT NULL,
    created_by TEXT DEFAULT ''
);

-- O muchie sursă→ţintă: linia EXACT aşa cum a fost scrisă în authorized_keys (cu opţiunile
-- ei), ca UI-ul să poată arăta diff-ul; revocarea potriveşte pe BLOB (câmpul 2), nu pe linie,
-- ca o editare manuală a opţiunilor pe ţintă să nu lase cheia validă dar „revocată".
CREATE TABLE IF NOT EXISTS ssh_key_deployments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key_id INTEGER NOT NULL,
    target_host_id INTEGER NOT NULL,
    options TEXT DEFAULT '',                -- '' | 'from="…"' (validat strict server-side)
    line TEXT NOT NULL,                     -- linia scrisă (options + public_key)
    status TEXT DEFAULT 'deployed',         -- deployed | edited | missing | revoked
    deployed_at REAL NOT NULL,
    deployed_by TEXT DEFAULT '',
    revoked_at REAL,
    UNIQUE(key_id, target_host_id)
);
CREATE INDEX IF NOT EXISTS idx_sshdep_target ON ssh_key_deployments(target_host_id);

-- Chei SSH generate din formularul Add host ÎNAINTE ca hostul să existe (3.5.4): privata e
-- criptată cu seiful (acelaşi blob ca `hosts.credential_encrypted`), legată de userul care a
-- generat-o; un create/update de host o „consumă" (rândul se şterge), altfel expiră în ~1h
-- (core.PENDING_KEY_TTL). `id` e un token aleator, nu un autoincrement ghicibil.
CREATE TABLE IF NOT EXISTS pending_ssh_keys (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    credential_encrypted TEXT NOT NULL,
    public_key TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    created REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pending_keys_user ON pending_ssh_keys(user_id, created);

-- Istoricul de alerte ÎN APLICAŢIE (3.5.11): fiecare eveniment care pleacă (sau ar pleca) pe
-- email/webhook se înregistrează şi aici, câte un rând PER CONT căruia îi priveşte. Fără SMTP
-- alertele erau invizibile. Evenimentele de cont (login nou, parolă, 2FA) → doar contul lui;
-- cele de flotă/instanţă → fiecare cont (nu există roluri: toate conturile sunt admin).
-- Retenţie: ultimele 500 per cont şi maxim 30 de zile, tăiate la inserare (email_alerts).
-- `details` e corpul alertei trecut prin `email_alerts.scrub` — fără tokenuri/parole.
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    ts REAL NOT NULL,
    kind TEXT NOT NULL,                     -- id stabil din email_alerts.KINDS
    severity TEXT NOT NULL DEFAULT 'info',  -- critical | warning | info | ok
    title TEXT NOT NULL,
    details TEXT DEFAULT '',
    host_id INTEGER,                        -- hostul la care se referă, dacă e cazul
    read INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_alerts_user ON alerts(user_id, id);
CREATE INDEX IF NOT EXISTS idx_alerts_unread ON alerts(user_id, read);

-- Preferinţe per cont şi per tip de eveniment: email (email + webhook) on/off, în aplicaţie
-- on/off. Doar ABATERILE de la implicit stau aici (lipsă rând = email on, în aplicaţie on), deci
-- un tip nou de alertă porneşte cu comportamentul de azi fără migrare de date.
CREATE TABLE IF NOT EXISTS alert_prefs (
    user_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    email INTEGER NOT NULL DEFAULT 1,
    inapp INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (user_id, kind)
);

-- Link-uri de replay (3.5.12): acces PUBLIC, doar-citire, la înregistrarea unei sesiuni ÎNCHISE.
-- Tokenul stă HASH-uit (sha256, ca share-urile live şi tokenurile de automatizare): URL-ul se
-- arată o singură dată, la creare. Expirarea e obligatorie (max 7 zile). `user_id` = contul care
-- l-a creat — singurul care îl vede în listă şi îl poate revoca (plus revocările globale).
CREATE TABLE IF NOT EXISTS replay_links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash TEXT UNIQUE NOT NULL,
    sid TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    label TEXT DEFAULT '',
    redact INTEGER NOT NULL DEFAULT 1,      -- „ascunde secretele probabile" (best-effort)
    created REAL NOT NULL,
    expires REAL NOT NULL,
    open_count INTEGER NOT NULL DEFAULT 0,
    last_opened REAL,
    last_ip TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_replay_links_user ON replay_links(user_id, expires);
CREATE INDEX IF NOT EXISTS idx_replay_links_sid ON replay_links(sid);

-- Jurnalul de deschideri al unui link de replay (cine, când, de unde) — ultimele 50 per link;
-- pleacă odată cu link-ul. Copia durabilă e în audit_log.
CREATE TABLE IF NOT EXISTS replay_opens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    link_id INTEGER NOT NULL,
    ts REAL NOT NULL,
    ip TEXT DEFAULT '',
    user_agent TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_replay_opens_link ON replay_opens(link_id, id);

-- Roluri şi legături (3.6.0, docs/design/ROLES-AND-SSH.md §A.3). Un ROL = un set de permisiuni
-- („ce"); o LEGĂTURĂ = (cont, rol, scope: all | folder | tag | host) („unde"). Pe un host,
-- permisiunile efective = reuniunea legăturilor al căror scope se potriveşte. Rolurile
-- predefinite (builtin=1) sunt re-scrise la FIECARE boot din catalogul din cod (authz.py), deci
-- o permisiune nouă ajunge la ele fără migrare; rândurile builtin sunt read-only.
CREATE TABLE IF NOT EXISTS roles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key TEXT UNIQUE,                        -- owner|admin|operator|viewer; NULL = rol custom (3.6.1)
    name TEXT NOT NULL,
    description TEXT DEFAULT '',
    perms TEXT NOT NULL DEFAULT '[]',       -- JSON: id-uri din catalog (validate la citire)
    builtin INTEGER NOT NULL DEFAULT 0,
    created REAL NOT NULL,
    updated REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS role_bindings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    role_id INTEGER NOT NULL,
    scope_kind TEXT NOT NULL,               -- all | folder | tag | host
    scope_value TEXT NOT NULL DEFAULT '',   -- '' pt. all; numele folderului; tag (lowercase); id host
    source TEXT NOT NULL DEFAULT 'manual',  -- manual | sso | migration
    expires REAL,                           -- NULL = permanentă; rezervat (legături temporare, 3.6.2)
    created REAL NOT NULL,
    created_by_id INTEGER,
    UNIQUE(user_id, role_id, scope_kind, scope_value)
);
CREATE INDEX IF NOT EXISTS idx_rb_user ON role_bindings(user_id);
CREATE INDEX IF NOT EXISTS idx_rb_scope ON role_bindings(scope_kind, scope_value);
-- Id-urile conturilor şterse (3.6): sursă DURABILĂ a pragului de id (pe lângă `user_id_floor`),
-- ca un prag pierdut/stricat într-un backup să nu permită refolosirea unui id. Nu se curăţă.
CREATE TABLE IF NOT EXISTS deleted_accounts (
    id INTEGER PRIMARY KEY,
    email TEXT DEFAULT '',
    deleted REAL NOT NULL
);
-- grup OIDC → (rol, scope) (3.6.2, ssomap.py): la fiecare login / step-up SSO legăturile cu
-- source='sso' ale contului se re-sincronizează după grupurile din id_token. Coloanele
-- created/created_by_id vin din MIGRATIONS (tabela exista deja în 3.6.0).
CREATE TABLE IF NOT EXISTS oidc_group_roles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    grp TEXT NOT NULL,
    role_id INTEGER NOT NULL,
    scope_kind TEXT NOT NULL,
    scope_value TEXT NOT NULL DEFAULT '',
    UNIQUE(grp, role_id, scope_kind, scope_value)
);
-- System health (3.6.8, syshealth.py): the last result of each check. NO command strings: only
-- template ids + parameters (`commands`, JSON), rendered by healthcmd.py when shown or typed.
-- `alerted_severity` = what was last alerted (dedup across restarts); `muted_until`: 0 = not
-- muted, >0 = until that time, -1 = until the result changes (`muted_sig` = the result then).
-- SCIM 2.0 (3.6.11, scim.py): grupurile împinse de IdP şi membrii lor (DOAR conturi SCIM).
-- `display_name` = EXACT numele pe care îl trimite şi claim-ul OIDC `groups` (comparat octet cu
-- octet de maparea grup → rol, ca la login). Apartenenţa re-sincronizează imediat legăturile SSO.
CREATE TABLE IF NOT EXISTS scim_groups (
    id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    external_id TEXT,
    created REAL NOT NULL,
    updated REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS scim_group_members (
    group_id TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    PRIMARY KEY (group_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_scim_members_user ON scim_group_members(user_id);
CREATE TABLE IF NOT EXISTS health_checks (
    id TEXT PRIMARY KEY,
    severity TEXT NOT NULL,
    message_key TEXT NOT NULL DEFAULT '',
    params TEXT,
    recommendation_key TEXT DEFAULT '',
    commands TEXT,
    command_where TEXT DEFAULT '',
    requires_root INTEGER DEFAULT 0,
    action TEXT DEFAULT '',
    source TEXT DEFAULT 'gateway',
    hosts TEXT,
    doc TEXT DEFAULT '',
    checked_at REAL,
    first_failed_at REAL,
    changed_at REAL,
    sig TEXT,
    alerted_severity TEXT,
    alerted_at REAL,
    muted_until REAL DEFAULT 0,
    muted_sig TEXT,
    muted_by TEXT
);
-- Web Push: abonamentele browserului (per cont, per dispozitiv). `endpoint` e URL-ul serviciului
-- de push (Apple/Google/Mozilla) — unic. `p256dh`/`auth` sunt cheile clientului pentru criptarea
-- payload-ului (aes128gcm). Fără FK formal (ca restul schemei); ștergerea contului le curăță în cod.
CREATE TABLE IF NOT EXISTS push_subscriptions (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    endpoint TEXT UNIQUE NOT NULL,
    p256dh TEXT NOT NULL,
    auth TEXT NOT NULL,
    ua TEXT DEFAULT '',
    created REAL NOT NULL,
    last_ok REAL,
    last_fail REAL,
    fail_count INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_push_subs_user ON push_subscriptions(user_id);
-- 3.8 înregistrări criptate (ENCRYPTION-AT-REST.md §12.11.0). Create mereu, folosite doar de
-- txstore.py când WEBTERM_TX_RECORDINGS=1 (dezactivat implicit; în PR5 doar pe volume de test).
-- Fără FK spre sessions: o înregistrare trăieşte mai mult decât rândul sesiunii.
-- session_keys: plicul RK (tip 6, sub KWK). Ştergerea rândului = distrugerea cheii.
CREATE TABLE IF NOT EXISTS session_keys (
    sid TEXT PRIMARY KEY,
    envelope BLOB NOT NULL,
    created REAL NOT NULL,
    origin TEXT NOT NULL DEFAULT 'session'      -- session | migrated | orphan
);
-- tx_descriptors: lista autentificată de generaţii (WTD1) per (sid, kind). `version` trebuie să fie
-- cea din blob; restul coloanelor sunt indicii neautentificate (UI, retenţie, recuperare).
-- list_epoch = `out_gen` de azi (crescut doar de cap / migrarea unei sesiuni vii).
CREATE TABLE IF NOT EXISTS tx_descriptors (
    sid TEXT NOT NULL,
    kind TEXT NOT NULL,                         -- out | cast
    blob BLOB NOT NULL,
    version INTEGER NOT NULL,
    list_epoch INTEGER NOT NULL DEFAULT 0,
    committed_at REAL,
    archived_at REAL,
    status TEXT NOT NULL DEFAULT 'ok',          -- ok | quarantined | recovery | damaged | absent
    PRIMARY KEY (sid, kind)
);
-- tx_files: registrul fiecărui gen_id rezervat vreodată. Doar un rând `created` (un O_EXCL făcut de
-- noi, cu inode-ul notat) dă dreptul de unlink, şi doar pentru acel inode.
CREATE TABLE IF NOT EXISTS tx_files (
    gen_id TEXT PRIMARY KEY,
    sid TEXT NOT NULL,
    kind TEXT NOT NULL,
    state TEXT NOT NULL,                        -- reserved | created | collision | published | retired | gone
    dev INTEGER,
    ino INTEGER,
    created REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tx_files_sid ON tx_files(sid);
-- tx_migration: inventarul durabil al înregistrărilor în clar (§12.11.5), luat o singură dată.
CREATE TABLE IF NOT EXISTS tx_migration (
    sid TEXT NOT NULL,
    kind TEXT NOT NULL,
    dir TEXT NOT NULL,                          -- transcripts | arhiva
    name TEXT NOT NULL,
    dev INTEGER,
    ino INTEGER,
    size INTEGER,
    mtime_ns INTEGER,
    sha256 TEXT,
    state TEXT NOT NULL,                        -- pending | converted | unlinked | missing | failed | orphan
    error TEXT,
    PRIMARY KEY (sid, kind)
);
CREATE TABLE IF NOT EXISTS tx_state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
-- tx_gaps: fiecare GAP_MARKER al unei înregistrări criptate (§12.11.10), scris în ACEEAŞI tranzacţie
-- cu octeţii markerului, ca asocierea marker ↔ epoch ↔ interval upstream să supravieţuiască unui
-- crash şi auditul să o poată referi după gap_id. published_at NULL = pierdere al cărei marker nu
-- s-a putut publica (alarmată transcript.gapUnrecorded).
-- gap_id = H(sid, epoch, upstream_start, upstream_size, op_nonce) (R2-M1): identitatea operaţiei şi a
-- intervalului, nu a motivului afişat sau a proiecţiei; op_nonce e aleator per operaţie şi stocat aici.
-- out_pos/cast_pos sunt ISTORICE (poziţiile logice la publicare): un cap/merge ulterior nu le rescrie.
-- Retenţie: rândurile rămân cât există înregistrarea sid-ului; se şterg odată cu ea la erasure/purge
-- (PR6). Tabela e nouă în 3.8 (nelansată), de aceea op_nonce e în CREATE, nu într-o migrare.
CREATE TABLE IF NOT EXISTS tx_gaps (
    sid TEXT NOT NULL,
    gap_id TEXT NOT NULL,
    epoch TEXT,
    upstream_start INTEGER,
    upstream_size INTEGER NOT NULL,
    reason TEXT NOT NULL,                       -- skip:<why> | epoch-cut | close
    op_nonce TEXT NOT NULL,
    out_pos INTEGER,
    cast_pos INTEGER,
    published_at REAL,
    PRIMARY KEY (sid, gap_id)
);
-- tx_quarantine: DE CE e o înregistrare în carantină (§12.11.4, PR6a). `status` din tx_descriptors
-- nu-şi codifică motivul; Owner recovery deschide doar reason='continuity' (restore fără dovada
-- continuităţii ştergerilor), niciodată un jurnal stricat (`journal:<diag>`) sau un motiv absent.
CREATE TABLE IF NOT EXISTS tx_quarantine (
    sid TEXT NOT NULL,
    kind TEXT NOT NULL,
    reason TEXT NOT NULL,                       -- continuity | journal:<diag>
    since REAL NOT NULL,
    PRIMARY KEY (sid, kind)
);
-- tx_erase_intents: intenţia durabilă a unei ştergeri (R2-H1, §12.11.4), comisă ÎNAINTE de intrarea din
-- jurnal şi ştearsă în tranzacţia pasului 2. Boot-ul completează orice intenţie rămasă (un jurnal pierdut
-- nu ascunde ştergerea), iar recuperarea Owner refuză sid-ul. Tabelă nouă în 3.8 (nelansată).
CREATE TABLE IF NOT EXISTS tx_erase_intents (
    sid TEXT PRIMARY KEY,
    kinds TEXT NOT NULL,                        -- out,cast (cele cunoscute la cerere)
    since REAL NOT NULL
);
-- mqtt_broker (3.9, EVENT-PUBLISHING.md §11.1): destinaţia publicării evenimentelor, un singur rând.
-- `rev` creşte la fiecare schimbare a rutei (destinaţie, credenţiale, CA, sursă, enabled);
-- `collision_rev = rev` = zăvorul de coliziune persistat (§8.2): reconectarea automată rămâne
-- oprită până la Reconnect-ul unui Owner sau o rută nouă. Parola: doar `password_encrypted`
-- (security.encrypt_secret; inventarul legacyvault vede orice coloană *_encrypted).
CREATE TABLE IF NOT EXISTS mqtt_broker (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    enabled INTEGER NOT NULL DEFAULT 0,
    source TEXT NOT NULL DEFAULT 'stored',      -- stored | managed (§14.3)
    url TEXT NOT NULL DEFAULT '',               -- mqtts://host[:port]
    username TEXT,
    password_encrypted TEXT,
    ca_pem TEXT,                                -- opţional, nu e secret; înlocuieşte depozitul sistemului
    prefix TEXT NOT NULL DEFAULT 'evershell',
    name TEXT NOT NULL DEFAULT '',
    rev INTEGER NOT NULL DEFAULT 1,
    updated_at REAL NOT NULL DEFAULT 0,
    collision_rev INTEGER,
    managed_dest TEXT
);
-- mqtt_handoff (3.9, EVENT-PUBLISHING.md §11.3): retragerea unei destinaţii abandonate (mutare sau
-- dezactivare), O operaţie persistată: rândul îngheaţă tot ce-i trebuie retragerii (destinaţia veche,
-- credenţialele ca *_encrypted, CA-ul), comis FULL împreună cu ruta nouă; rezultatul (done / failed)
-- se comite tot FULL, cu ştergerea credenţialelor. Stările terminale (done, failed, dismissed,
-- restored, voided) au mereu coloanele de credenţiale NULL; se păstrează cele mai noi 20.
CREATE TABLE IF NOT EXISTS mqtt_handoff (
    op_id TEXT PRIMARY KEY,                     -- 128 biţi aleatori, hex
    mqtt_id TEXT NOT NULL,                      -- id-ul de deployment sub care s-a creat
    from_rev INTEGER NOT NULL,
    to_rev INTEGER NOT NULL,
    old_url TEXT NOT NULL,
    old_prefix TEXT NOT NULL,
    old_username_encrypted TEXT,
    old_password_encrypted TEXT,
    old_ca_pem TEXT,
    state TEXT NOT NULL DEFAULT 'pending',      -- pending | done | failed | dismissed | restored | voided
    code TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    finished_at REAL
);
-- Lansarea semnată (docs/design/SIGNED-LAUNCH.md): `jti`-ul fiecărei aserţiuni folosite. Inserarea
-- E revendicarea (cheie primară: a doua folosire = replay); rândurile mor după `exp` (janitor).
CREATE TABLE IF NOT EXISTS launch_jti (
    jti TEXT PRIMARY KEY,
    exp REAL NOT NULL
);
-- janitorul şterge `WHERE exp < ?` la fiecare trecere: fără index, scanare completă
CREATE INDEX IF NOT EXISTS launch_jti_exp ON launch_jti(exp);
-- Identitatea externă (iss + sub) legată O DATĂ, de mână, de un cont (D2 (b)): fără rând aici,
-- o lansare nu deschide niciun cont. Ştergerea contului le şterge explicit (api.py, fără FK activ).
CREATE TABLE IF NOT EXISTS launch_links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    iss TEXT NOT NULL,
    sub TEXT NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    email TEXT NOT NULL DEFAULT '',
    created REAL NOT NULL,
    UNIQUE(iss, sub)
);
"""

# additive migrations for DBs created by an older version
MIGRATIONS = [
    "ALTER TABLE hosts ADD COLUMN folder TEXT DEFAULT ''",
    # „Sesiunea asta s-a deschis de pe un loc nemaivăzut." Se ştampilează O DATĂ, la login,
    # şi NU se recalculează după: login-ul reuşit înregistrează IP-ul în `seen_logins`, deci
    # o verificare făcută mai târziu ar găsi mereu adresa „cunoscută" — verdictul trebuie
    # îngheţat exact în momentul în care era încă adevărat.
    "ALTER TABLE web_sessions ADD COLUMN device_new INTEGER DEFAULT 0",
    # Agentul a fost scos de pe host cu `ptyd.py uninstall`. NU ştergem hostul aici:
    # asta ar duce decizia distructivă la cine are shell pe maşină, iar hostul ar putea
    # dispărea din tabloul operatorului fără ca el să afle. Marcăm, şi UI-ul întreabă.
    "ALTER TABLE hosts ADD COLUMN uninstalled_at REAL",
    # De câte ori s-a logat contul de la adresa asta. „Văzută o dată" nu e un loc
    # obişnuit — un atacator care ştie parola şi se loghează de două ori de la el
    # de-acasă şi-ar declara singur adresa drept cunoscută. DEFAULT 3, ca instalările
    # existente să nu-şi piardă dintr-odată toate locurile familiare: rândurile care
    # există deja chiar reprezintă login-uri reale, doar că nu le numărasem.
    "ALTER TABLE seen_logins ADD COLUMN logins INTEGER NOT NULL DEFAULT 3",
    # Revocarea era cheiată pe EMAIL, care e mutabil: schimbi emailul, iar ştergerea contului
    # nu mai prinde nici tokenurile lui, nici share-urile — tokenul trăia până la 365 de zile.
    # Emailul rămâne, pentru afişare şi pentru rândurile vechi; decizia se ia pe id.
    "ALTER TABLE api_tokens ADD COLUMN created_by_id INTEGER",
    "ALTER TABLE sessions ADD COLUMN share_by_id INTEGER",
    "ALTER TABLE sessions ADD COLUMN share_token TEXT",
    "ALTER TABLE sessions ADD COLUMN share_expires REAL",
    "ALTER TABLE sessions ADD COLUMN share_writable INTEGER DEFAULT 0",
    "ALTER TABLE sessions ADD COLUMN serial_config TEXT",   # JSON: device/baud/biți/paritate/stop/flow
    "ALTER TABLE sessions ADD COLUMN kind TEXT DEFAULT 'shell'",
    # conectare directă SSH/Telnet
    "ALTER TABLE hosts ADD COLUMN connection_type TEXT DEFAULT 'agent'",
    "ALTER TABLE hosts ADD COLUMN ssh_username TEXT",
    "ALTER TABLE hosts ADD COLUMN ssh_port INTEGER DEFAULT 22",
    "ALTER TABLE hosts ADD COLUMN auth_method TEXT",
    "ALTER TABLE hosts ADD COLUMN credential_encrypted TEXT",
    "ALTER TABLE hosts ADD COLUMN known_hosts TEXT",
    "ALTER TABLE hosts ADD COLUMN agent_ip TEXT",   # ultimul IP sursă văzut al agentului (observabilitate)
    "ALTER TABLE hosts ADD COLUMN require_2fa INTEGER DEFAULT 0",
    "ALTER TABLE hosts ADD COLUMN credential_policy TEXT DEFAULT 'stored'",
    "ALTER TABLE hosts ADD COLUMN instance_id TEXT",
    # 2FA prin TOTP (opțional, activat de user)
    # cu mai multe conturi, watermark-ul ${email} de pe un share trebuie să arate cine l-a
    # creat, nu „primul cont din tabelă"
    "ALTER TABLE sessions ADD COLUMN share_by TEXT",
    # de ce agentul nu se poate actualiza (cod de refuz). În RAM nu ajungea: nici UI-ul după
    # un restart, nici `upgrade.sh`, care întreabă DB-ul dintr-un proces separat. Un audit de
    # ciclu de viaţă a arătat că starea era vizibilă doar în log — invizibilă din cron.
    "ALTER TABLE hosts ADD COLUMN update_blocked TEXT",
    "ALTER TABLE users ADD COLUMN totp_secret_encrypted TEXT",
    "ALTER TABLE users ADD COLUMN totp_enabled INTEGER DEFAULT 0",
    # anti-replay TOTP: ultimul pas de timp (counter) consumat cu succes
    "ALTER TABLE users ADD COLUMN totp_last_counter INTEGER DEFAULT 0",
    # ținta telnet-bastion, pt. reconectarea sesiunii după căderea agentului
    "ALTER TABLE sessions ADD COLUMN target_host TEXT",
    "ALTER TABLE sessions ADD COLUMN target_port INTEGER",
    "ALTER TABLE web_sessions ADD COLUMN last_seen REAL",   # L2: idle-expiry pe sesiunile web
    # SSO/OIDC: `sub`-ul stabil al userului la IdP (ex. Authentik). NULL = cont local
    # (break-glass). Potrivim după `sub` (imutabil), emailul rămâne pentru afişare/audit.
    "ALTER TABLE users ADD COLUMN sso_subject TEXT",
    # O identitate IdP (`sub`) = cel mult un cont. Index unic parţial (NULL-urile nu se ciocnesc)
    # — gard la nivel de DB peste check-then-act din provizionarea SSO, ca două callback-uri
    # concurente pentru acelaşi `sub` să nu poată dubla contul.
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_sso_subject ON users(sso_subject) "
    "WHERE sso_subject IS NOT NULL",
    # Host auto-înrolat printr-un token de grup: numele e un placeholder până când agentul
    # raportează hostname-ul la prima conectare, moment în care îl adoptăm ŞI stingem flagul
    # (deci o redenumire ulterioară din UI rămâne). Vezi `/install/group` + reconcile.
    "ALTER TABLE hosts ADD COLUMN name_auto INTEGER NOT NULL DEFAULT 0",
    # Etichete libere pe host (listă separată prin virgulă, normalizată lowercase): filtrare la
    # scară de flotă („all prod", „all debian") mai flexibilă decât folderul (o singură ierarhie).
    "ALTER TABLE hosts ADD COLUMN tags TEXT DEFAULT ''",
    # Ultimul snapshot de diagnostic (JSON: sistem/cpu/mem/storage/reţea+rute), pushat de agent la
    # conectare + orar, plus on-demand. Persistat ca să rămână VIZIBIL când hostul e down (vezi ce
    # IP-uri/rute avea), cu `diagnostics_at` = momentul colectării pentru eticheta „acum X".
    "ALTER TABLE hosts ADD COLUMN diagnostics TEXT",
    "ALTER TABLE hosts ADD COLUMN diagnostics_at REAL",
    # Parolă temporară OPŢIONALĂ pe link-ul de înrolare: hash-ul (argon2) al unei parole cerute la
    # instalare, pe lângă token-ul din URL. Livrată pe alt canal → un URL scurs singur nu ajunge.
    # NULL = fără parolă (comportamentul clasic). Se stinge odată cu token-ul, la revendicare.
    "ALTER TABLE hosts ADD COLUMN enroll_pass_hash TEXT",
    # Aceeaşi parolă opţională, dar pe token-ul de GRUP (reutilizabil): cerută la fiecare instalare.
    "ALTER TABLE enroll_groups ADD COLUMN pass_hash TEXT",
    # Un forward promovat la „app" (bookmark): tip aplicaţie (proxmox/portainer/custom) pentru icon
    # + agregare pe dashboard. Gol = forward obişnuit. Un bookmark E un forward + puţină metadată.
    "ALTER TABLE port_forwards ADD COLUMN app_type TEXT DEFAULT ''",
    # Alerte de host offline: `alerts_muted` le opreşte per-host (ex. o maşină oprită
    # intenţionat); `offline_notified` persistă dedup-ul „am trimis deja alerta de cădere"
    # (înainte trăia doar în RAM → o repornire de gateway re-trimitea pentru fiecare host tăcut).
    "ALTER TABLE hosts ADD COLUMN alerts_muted INTEGER DEFAULT 0",
    "ALTER TABLE hosts ADD COLUMN offline_notified INTEGER DEFAULT 0",
    # SSH-jump (bastion de prim rang): un host de tip `ssh-jump` e un host SSH-direct al cărui
    # TCP trece prin tunelul agentului `via_host_id` (open_forward), nu printr-un socket direct.
    # Gateway-ul rulează clientul asyncssh peste tunel → DEŢINE pinning-ul de host-key (anti-MITM).
    "ALTER TABLE hosts ADD COLUMN via_host_id INTEGER",
    # Host EFEMER (conectare „o singură dată", fără salvare): o ţintă ssh-jump/telnet-jump
    # creată doar ca să deschizi o sesiune acum. Ascuns din sidebar; un reaper îl şterge
    # când nu mai are sesiuni vii (vezi core.sweep_ephemeral_hosts).
    "ALTER TABLE hosts ADD COLUMN ephemeral INTEGER DEFAULT 0",
    # Rezumatul {count, security, manager} al update-urilor OS, extras din diagnostic LA PRIMIRE
    # (core.updates_summary): listarea hosturilor îl citeşte direct, în loc să parseze tot blobul
    # de diagnostic per host la fiecare poll (audit 2026-10-04, S-03). '' = snapshot fără
    # update-uri raportate; NULL = rând de dinaintea coloanei (fallback pe blob, mărginit).
    "ALTER TABLE hosts ADD COLUMN updates_summary TEXT",
    # alarma de host-key schimbat (SSH direct / jump): JSON {old_fp, new_fp, new_key, changed_at}.
    # Persistă până la „accept" (re-pin după verificare out-of-band) sau până la resetarea
    # pinului (PATCH cu hostname/port nou). Cât e setată, conectarea e REFUZATĂ fără dial.
    "ALTER TABLE hosts ADD COLUMN hostkey_alarm TEXT",
    # Cum revine agentul după un reboot (agent v57+): JSON {mode, linger, boot[, scope, watchdog]},
    # extras din diagnostic LA PRIMIRE (core.supervision_summary) şi rescris direct de comutarea
    # din UI (POST /api/hosts/{id}/autostart). '' = snapshot fără raportare (agent < 57);
    # NULL = rând de dinaintea coloanei. Ambele → „necunoscut" în UI.
    "ALTER TABLE hosts ADD COLUMN supervision_summary TEXT",
    # Ţintele implicite ale unui snippet (3.5.4): comenzile salvate din consola de flotă au trăit
    # doar în localStorage (per-browser) — acum un „saved command" de flotă ESTE un snippet, cu
    # etichete de host opţionale. JSON {"tags": ["prod","web"]}; NULL = fără ţinte (rândurile
    # vechi şi snippet-urile de terminal obişnuite).
    "ALTER TABLE snippets ADD COLUMN targets TEXT",
    # Alerte localizabile (3.5.15): cheia STABILĂ a mesajului + parametrii lui (JSON, trecuţi prin
    # `alert_history.scrub`), ca panoul din aplicaţie să le afişeze în limba interfeţei.
    # `title`/`details` rămân textul englezesc al emailului; NULL = rând vechi → textul stocat.
    "ALTER TABLE alerts ADD COLUMN msg_key TEXT",
    "ALTER TABLE alerts ADD COLUMN msg_params TEXT",
    # 3.6.0 — roluri (docs/design/ROLES-AND-SSH.md §A.3): tokenurile primesc un plafon de rol +
    # scope; atribuirea în audit/istoric/sesiuni/snippet-uri devine pe ID de cont, nu pe email.
    "ALTER TABLE api_tokens ADD COLUMN role_id INTEGER",            # NULL = token vechi (doar scopes)
    "ALTER TABLE api_tokens ADD COLUMN scope_kind TEXT DEFAULT 'all'",
    "ALTER TABLE api_tokens ADD COLUMN scope_value TEXT DEFAULT ''",
    "ALTER TABLE sessions ADD COLUMN created_by_id INTEGER",        # cine a deschis-o (NULL = pre-3.6)
    "ALTER TABLE sessions ADD COLUMN origin TEXT DEFAULT 'web'",    # web | token | ssh (3.7)
    "ALTER TABLE command_history ADD COLUMN user_id INTEGER",
    "ALTER TABLE audit_log ADD COLUMN actor_id INTEGER",
    "ALTER TABLE audit_log ADD COLUMN host_id INTEGER",             # completat de authz pe rutele de host
    "ALTER TABLE audit_log ADD COLUMN via TEXT DEFAULT ''",         # cookie | token:<id>
    "ALTER TABLE snippets ADD COLUMN created_by_id INTEGER",
    "ALTER TABLE hosts ADD COLUMN crown_jewel INTEGER DEFAULT 0",   # rezervat (§A.11, 3.6.2)
    "CREATE INDEX IF NOT EXISTS idx_audit_host ON audit_log(host_id, ts)",
    "CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor_id, ts)",
    # 3.6.2 — roluri custom + maparea grupurilor SSO (design „3.6.1", §A.7). Tabelele `roles` şi
    # `oidc_group_roles` există din 3.6.0; aici doar atribuirea maparelor şi grupurile văzute la
    # ultima sincronizare SSO (DOAR cele mapate — necesare ca ştergerea unei mapări să retragă
    # imediat legăturile derivate; nu ţinem lista completă de grupuri a IdP-ului).
    "ALTER TABLE oidc_group_roles ADD COLUMN created REAL DEFAULT 0",
    "ALTER TABLE oidc_group_roles ADD COLUMN created_by_id INTEGER",
    "ALTER TABLE users ADD COLUMN sso_groups TEXT",
    "ALTER TABLE users ADD COLUMN sso_synced REAL",
    "CREATE INDEX IF NOT EXISTS idx_rb_role ON role_bindings(role_id)",
    # revizuirea 3.6.2: are contul o parolă LOCALĂ utilizabilă? 1 = da (implicit, inclusiv TOATE
    # conturile de dinainte — fail-closed: nu ştim care cont SSO a fost provizionat şi care
    # adoptat). Doar provizionarea SSO şi „scoate parola locală" pun 0. Cu 1, maparea grupurilor
    # SSO nu-i ADAUGĂ niciun rol (ssomap.sync_user).
    "ALTER TABLE users ADD COLUMN local_password INTEGER DEFAULT 1",
    # 3.6.5 — de unde vine o mapare SSO: 'ui' (Setări, implicit — inclusiv toate cele vechi) sau
    # 'config' (WEBTERM_OIDC_ROLE_MAP, reconciliată la pornire; neştearsă/needitabilă din UI).
    "ALTER TABLE oidc_group_roles ADD COLUMN source TEXT DEFAULT 'ui'",
    # 3.6.10 — ultima autentificare reuşită a contului şi CUM (password | password_2fa | passkey
    # | sso), ştampilate de security.create_web_session. Doar pentru cine are users.manage (UI-ul
    # Accounts). Conturile de dinainte rămân NULL: „neînregistrat încă", nu „niciodată".
    "ALTER TABLE users ADD COLUMN last_login REAL",
    "ALTER TABLE users ADD COLUMN last_login_method TEXT",
    # 3.6.11 — conturi DEZACTIVATE (SCIM `active:false` / DELETE): contul rămâne (istoricul de
    # audit, legăturile, passkey-urile), dar nu se mai poate autentifica şi nu mai are niciun drept
    # (authz.grants_for_user → gol). `disabled_by`: 'scim' (active:false) | 'scim-delete'
    # | 'scim-identity' (active:false potrivit doar după `sub`, cont nelegat de SCIM: doar un Owner îl
    # reactivează).
    # Îl reactivează un Owner din Setări (auditat) sau SCIM cu active:true (doar conturile SCIM).
    "ALTER TABLE users ADD COLUMN disabled INTEGER DEFAULT 0",
    "ALTER TABLE users ADD COLUMN disabled_at REAL",
    "ALTER TABLE users ADD COLUMN disabled_by TEXT",
    # 3.6.11 — SCIM: contul e administrat de IdP (`scim_managed=1`, rămâne şi după un DELETE SCIM);
    # `scim_id` = id-ul resursei SCIM (al nostru, uuid; NULL după DELETE), `scim_external_id` =
    # externalId-ul IdP-ului (Authentik: uid-ul userului = `sub`-ul OIDC implicit, hashed_user_id).
    "ALTER TABLE users ADD COLUMN scim_managed INTEGER DEFAULT 0",
    "ALTER TABLE users ADD COLUMN scim_id TEXT",
    "ALTER TABLE users ADD COLUMN scim_external_id TEXT",
    "ALTER TABLE users ADD COLUMN scim_user_name TEXT",
    "ALTER TABLE users ADD COLUMN scim_display_name TEXT",
    "ALTER TABLE users ADD COLUMN scim_updated REAL",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_scim_id ON users(scim_id) WHERE scim_id IS NOT NULL",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_scim_ext ON users(scim_external_id)"
    " WHERE scim_external_id IS NOT NULL",
    # 3.6.11 (revizuirea independentă) — contul a fost CREAT de SCIM (1), nu adoptat (0): SCIM
    # poate schimba emailul doar conturilor create de el. Cele de dinainte: 0 (fail-closed).
    "ALTER TABLE users ADD COLUMN scim_created INTEGER DEFAULT 0",
    # cine a creat un token de grup (id, nu doar email): revocat la dezactivarea/ştergerea contului
    "ALTER TABLE enroll_groups ADD COLUMN created_by_id INTEGER",
    # 3.6.12 — split-views: forma layout-ului (`cols2` | `cols3` | `main-left` | `main-top` | `grid`;
    # gol = implicitul pentru numărul de panouri) şi dimensiunile (JSON: fracţii, pe grupuri care
    # însumează 1 — vezi api._SPLIT_LAYOUTS). `ratio` rămâne pentru clienţii vechi (= sizes[0] la cols2).
    "ALTER TABLE split_views ADD COLUMN layout TEXT DEFAULT ''",
    "ALTER TABLE split_views ADD COLUMN sizes TEXT DEFAULT ''",
    # 3.6.21 (PF-01/SC-14) — SCIM `GET /Users?filter=userName|emails eq "…"` caută fără a ţine
    # cont de litere mari/mici (`lower(col)=lower(?)`); indexul UNIQUE de pe `email` e binar, iar
    # `scim_user_name` n-avea niciun index. Indecşi pe expresia exactă din WHERE, ca IdP-ul să nu
    # scaneze toată tabela la fiecare resolve (zeci de mii de conturi în scenariul de scalare).
    "CREATE INDEX IF NOT EXISTS idx_users_scim_user_name_lower ON users(lower(scim_user_name))",
    "CREATE INDEX IF NOT EXISTS idx_users_email_lower ON users(lower(email))",
    # 3.6.x — Web Push (notificări pe telefon cu aplicația închisă): preferință PER-CONT, fiindcă
    # push-ul e condus de SERVER (hub-ul detectează task-ul terminat cu browserul închis), deci nu
    # poate sta în localStorage ca preferința locală din Faza 1. Oprit implicit (opt-in, cere
    # permisiune din gestul utilizatorului). Pragul în secunde, ca la Faza 1.
    "ALTER TABLE users ADD COLUMN push_task_enabled INTEGER DEFAULT 0",
    "ALTER TABLE users ADD COLUMN push_task_min_seconds INTEGER DEFAULT 30",
    # limba aleasă la abonare — textul push-ului e generat server-side (app închisă), deci nu poate
    # folosi catalogul din browser; vezi push._STRINGS (en/ro).
    "ALTER TABLE users ADD COLUMN push_lang TEXT DEFAULT 'en'",
    # 3.7.0 — mTLS pentru agenţi (agentca.py): serialul certificatului curent (hex) şi, în timpul unei
    # reînnoiri, cel nou; expirarea; clichetul (după prima conexiune mTLS, hostul nu mai acceptă doar token)
    "ALTER TABLE hosts ADD COLUMN mtls_serial TEXT",
    "ALTER TABLE hosts ADD COLUMN mtls_serial_next TEXT",
    "ALTER TABLE hosts ADD COLUMN mtls_not_after REAL",
    "ALTER TABLE hosts ADD COLUMN mtls_required INTEGER DEFAULT 0",
    "ALTER TABLE hosts ADD COLUMN mtls_last REAL",
    "ALTER TABLE hosts ADD COLUMN mtls_next_at REAL",          # când s-a trimis certificatul reînnoit
    # 3.7.1 — igiena sesiunilor inactive (idlesess.py): ultima activitate persistată GROSIER (cel mult
    # la ~10 min + la plecarea unui client), ca un restart să nu repornească ceasul; momentul
    # notificării; termenul de închidere fixat la notificare (doar dacă închiderea automată era
    # pornită atunci); „Păstrează deschisă" = nu se notifică şi nu se închide niciodată
    "ALTER TABLE sessions ADD COLUMN last_active REAL",
    "ALTER TABLE sessions ADD COLUMN idle_notified_at REAL",
    "ALTER TABLE sessions ADD COLUMN idle_close_after REAL",
    "ALTER TABLE sessions ADD COLUMN keep_open INTEGER DEFAULT 0",
    # 3.7.1 (auditul Codex): generaţia politicii sub care s-a fixat termenul — un termen dintr-o
    # generaţie mai veche (închidere oprită/pornită, notificare oprită între timp) nu închide nimic
    "ALTER TABLE sessions ADD COLUMN idle_close_gen INTEGER",
    # 3.9.1 (audit 2026-11-29, INV-05): sesiunea WEB (hash-ul cookie-ului) din care s-a creat linkul
    # live — scoaterea dispozitivului sau expirarea lui omoară şi linkurile date de pe el
    "ALTER TABLE sessions ADD COLUMN share_by_session TEXT",
    "ALTER TABLE sessions ADD COLUMN adopted_at REAL",
    # Integrare cu un sistem extern (Kolokat): id-ul lui pentru host (unic pe instalare, căutat cu
    # `GET /api/hosts?external_id=`) şi linkul înapoi spre pagina lui
    "ALTER TABLE hosts ADD COLUMN external_id TEXT",
    "ALTER TABLE hosts ADD COLUMN external_url TEXT",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_hosts_external_id ON hosts(external_id)"
    " WHERE external_id IS NOT NULL",
    # scope-ul `enroll` al tokenurilor de automatizare: folderul-rădăcină sub care tokenul poate
    # înrola (fixat de omul care l-a creat), iar pe tokenul de înrolare emis prin API: cine l-a
    # emis (moare odată cu el) şi id-ul extern al maşinii (doar la o singură utilizare)
    "ALTER TABLE api_tokens ADD COLUMN enroll_root TEXT",
    "ALTER TABLE enroll_groups ADD COLUMN api_token_id INTEGER",
    "ALTER TABLE enroll_groups ADD COLUMN external_id TEXT",
    # numele hostului, ales de sistemul extern la emiterea unui token cu o singură utilizare
    "ALTER TABLE enroll_groups ADD COLUMN host_name TEXT",
    # 3.13 (tokenexpiry.py): pragul de expirare deja anunţat pentru un token de automatizare —
    # 0 = niciunul, 14 = avertizat la 14 zile, 3 = avertizat la 3 zile; fiecare prag pleacă o dată
    "ALTER TABLE api_tokens ADD COLUMN expiry_warned INTEGER DEFAULT 0",
]

# tabele adăugate ulterior (executeScript de mai sus le creează pe DB-uri noi;
# pentru DB-uri vechi, CREATE TABLE IF NOT EXISTS e idempotent la fiecare boot)

_conn: aiosqlite.Connection = None


class MigrationError(RuntimeError):
    """O migrație a eșuat cu altceva decât „duplicate column" — boot-ul se refuză (G-16)."""


def connected() -> bool:
    """True dacă DB-ul e conectat. Căile best-effort care rulează în task-uri de fundal
    (ex. alertele email la lockout) o folosesc ca să nu arunce NoneType.execute dacă
    nimeresc un moment de startup/shutdown când `_conn` e încă/deja None."""
    return _conn is not None


async def connect() -> None:
    global _conn
    config.ensure_dirs()
    _conn = await aiosqlite.connect(config.DB_PATH)
    _conn.row_factory = aiosqlite.Row
    # busy_timeout ÎNAINTE de migrații: `python3 -m app.admin` (care face și el db.connect())
    # sau un backup în curs țin un lock scurt; fără timeout, un ALTER TABLE pica instant cu
    # „database is locked" — iar cu fail-fast-ul de mai jos asta ar fi oprit boot-ul degeaba.
    await _conn.execute("PRAGMA busy_timeout=5000")
    await _conn.executescript(SCHEMA)
    for stmt in MIGRATIONS:
        try:
            await _conn.execute(stmt)
        except Exception as e:
            # migrațiile aditive re-rulate lovesc „duplicate column" — normal, îl ignorăm.
            # ORICE altă eroare (FS read-only, DB corupt, schema drift real) OPREȘTE boot-ul:
            # înainte era doar un WARNING și gateway-ul pornea cu o coloană lipsă → fiecare
            # cerere care o atingea dădea 500 „la întâmplare", fără niciun semnal clar la
            # pornire (audit gateway-logic G-16). Siguranța datelor bate disponibilitatea:
            # un boot refuzat cu mesaj explicit se repară în minute; o schemă parțială în
            # producție se descoperă din loguri de 500 după ore.
            if "duplicate column" in str(e).lower():
                continue
            log.error("MIGRATION FAILED — refusing to start with a partial schema.\n"
                      "  statement: %s\n  error: %s: %s\n"
                      "  Fix the cause (disk full / read-only data dir / corrupt DB → restore a "
                      "backup) and restart.", stmt, type(e).__name__, e)
            await _conn.close()
            _conn = None
            raise MigrationError("%s: %s (statement: %s)" % (type(e).__name__, e, stmt)) from e
    # Curăţăm scalarile invalide persistate de agenţi înainte de validarea la intrare.
    await _conn.execute("UPDATE hosts SET agent_version=NULL WHERE agent_version IS NOT NULL AND "
                        "(typeof(agent_version)!='integer' OR agent_version NOT BETWEEN 0 AND 2147483647)")
    await _conn.execute("UPDATE sessions SET created=COALESCE(closed_at,0) WHERE "
                        "typeof(created) NOT IN ('integer','real') OR created NOT BETWEEN 0 AND 9007199254740991")
    for field, fallback in (("rows", 24), ("cols", 80), ("exit_status", None)):
        await _conn.execute(f"UPDATE sessions SET {field}=? WHERE {field} IS NOT NULL AND "
                            f"(typeof({field})!='integer' OR {field} NOT BETWEEN 0 AND 2147483647)", (fallback,))
    await _conn.commit()
    # index pt. lookup-ul pe share_token (endpoint PUBLIC /ws/shared/{token} + shared_meta):
    # coloana vine dintr-o migrație, deci indexul se creează DUPĂ. Fără el, fiecare cerere
    # (inclusiv cu token invalid) scanează toată tabela sessions (~120z istoric) — amplificare
    # ieftină pt. un atacator care lovește tokenuri aleatoare. Parțial → mic (doar sesiuni share-uite).
    for stmt in POST_MIGRATION_DDL:
        await _conn.execute(stmt)
    await _conn.execute("PRAGMA journal_mode=WAL")
    # synchronous=NORMAL: sub WAL, durabil la crash de proces (doar un crash de OS/kernel
    # în fereastra dintre commit și checkpoint poate pierde ultima tranzacție — acceptabil
    # pt. state-ul ăsta). Elimină un fsync per commit pe calea caldă (heartbeat, checkpoint,
    # istoric) → câștig mare de I/O pe HDD/SD. (busy_timeout e setat mai sus, înainte de migrații.)
    await _conn.execute("PRAGMA synchronous=NORMAL")
    # Roluri: rolurile predefinite + (o singură dată) fiecare cont existent → Owner @ all. ÎNAINTE
    # de orice cerere: un upgrade nu are voie să lase nicio clipă un cont fără drepturi.
    from . import authz
    try:
        await authz.seed(_conn)
        await repair_user_id_floor(_conn)
    except Exception as e:
        log.error("ROLE SEEDING FAILED — refusing to start: %s: %s", type(e).__name__, e)
        await _conn.close()
        _conn = None
        raise MigrationError("role seeding: %s: %s" % (type(e).__name__, e)) from e
    # 3.6.10: de când se înregistrează ultima autentificare (o singură dată; un cont creat ÎNAINTE
    # şi fără ştampilă = „neînregistrat de la <data asta>", nu „niciodată")
    await _conn.execute("INSERT OR IGNORE INTO app_settings(key, value) VALUES('last_login_since', ?)",
                        (str(int(now())),))
    # curăță sesiunile web expirate (altfel tabelul crește la nesfârșit)
    await _conn.execute("DELETE FROM web_sessions WHERE expires < ?", (now(),))
    await _conn.commit()


class MaintenanceRefused(RuntimeError):
    """The maintenance connection (admin DB-only commands) cannot open this database as is."""


# DDL pe care connect() îl rulează DUPĂ migraţii (coloana vine dintr-o migraţie); face parte din
# schema aşteptată (R-M3), deci o singură listă pentru boot şi pentru amprentă.
POST_MIGRATION_DDL = (
    "CREATE TRIGGER IF NOT EXISTS revoke_local_api_tokens AFTER UPDATE OF local_password ON users "
    "WHEN OLD.local_password=1 AND NEW.local_password=0 BEGIN "
    "DELETE FROM api_tokens WHERE created_by_id=NEW.id; END",
    # every way an integration token stops existing (revoke, account deletion, the trigger above)
    # leaves its id, root and expiry behind; see the table `gone_tokens`
    "CREATE TRIGGER IF NOT EXISTS note_gone_integration_tokens AFTER DELETE ON api_tokens "
    "WHEN COALESCE(OLD.enroll_root, '')<>'' BEGIN "
    "INSERT OR REPLACE INTO gone_tokens(token_id, enroll_root, expires, gone) "
    "VALUES(OLD.id, OLD.enroll_root, OLD.expires, CAST(strftime('%s','now') AS REAL)); END",
    "CREATE INDEX IF NOT EXISTS idx_audit_actor_denied ON audit_log(actor_id,ts) WHERE status BETWEEN 400 AND 499",
    "CREATE INDEX IF NOT EXISTS idx_sessions_share ON sessions(share_token) "
    "WHERE share_token IS NOT NULL",
)


def expected_schema() -> dict:
    """The schema fingerprint (_schema_of) the code's SCHEMA + MIGRATIONS + POST_MIGRATION_DDL
    produce, built in memory (no file touched). The maintenance connection compares the live
    database against it (M3, R-M3)."""
    con = sqlite3.connect(":memory:")
    try:
        con.executescript(SCHEMA)
        for stmt in MIGRATIONS:
            try:
                con.execute(stmt)
            except sqlite3.Error as e:
                if "duplicate column" not in str(e).lower():
                    raise
        for stmt in POST_MIGRATION_DDL:
            con.execute(stmt)
        return _schema_of(con)
    finally:
        con.close()


def _q(name) -> str:
    return '"%s"' % str(name).replace('"', '""')


# RC-M2: tokenizatorul SQL al amprentei. Literalii ('…', x'…') şi identificatorii între ghilimele
# rămân EXACT cum sunt; în afara lor se normalizează doar spaţiile (tokenii se reunesc cu un spaţiu),
# comentariile (scoase) şi majusculele cuvintelor (cuvintele-cheie şi identificatorii simpli din
# SQLite nu ţin cont de majuscule). Vechiul `" ".join(sql.split()).lower()` modifica şi literalii.
_SQL_TOKEN = re.compile(r"""
    (?P<ws>\s+)
  | (?P<lc>--[^\n]*)
  | (?P<bc>/\*.*?(?:\*/|\Z))
  | (?P<blob>[xX]'[0-9A-Fa-f]*')
  | (?P<str>'(?:''|[^'])*'?)
  | (?P<qid>"(?:""|[^"])*"?|`(?:``|[^`])*`?|\[[^\]]*\]?)
  | (?P<num>\d+(?:\.\d*)?(?:[eE][+-]?\d+)?|\.\d+(?:[eE][+-]?\d+)?)
  | (?P<word>[A-Za-z_][A-Za-z0-9_$]*)
  | (?P<op>\|\||<<|>>|<=|>=|==|!=|<>|->>|->|.)
""", re.S | re.X)


def _sql_tokens(sql) -> list:
    """[(kind, text)] without whitespace and comments; words upper-cased, everything else verbatim."""
    out = []
    for m in _SQL_TOKEN.finditer(str(sql or "")):
        kind = m.lastgroup
        if kind in ("ws", "lc", "bc"):
            continue
        t = m.group()
        out.append((kind, t.upper() if kind == "word" else t))
    return out


def _norm_sql(sql) -> str:
    """DDL text compared by tokens: string literals and quoted names exact; spacing, comments and
    keyword case normalised; `IF NOT EXISTS` after CREATE dropped (sqlite_master may keep it)."""
    toks = [t for _k, t in _sql_tokens(sql)]
    if toks[:1] == ["CREATE"]:
        for i in range(1, min(len(toks), 6)):
            if toks[i:i + 3] == ["IF", "NOT", "EXISTS"]:
                del toks[i:i + 3]
                break
    return " ".join(toks)


def _unquote(kind, t) -> str:
    if kind == "qid":
        q = t[0]
        body = t[1:-1] if len(t) > 1 else ""
        return body if q == "[" else body.replace(q + q, q)
    return t


# RC2-M1: rezoluţiile unei clauze ON CONFLICT; lipsa ei = ABORT (comportamentul implicit al SQLite),
# deci `UNIQUE` şi `UNIQUE ON CONFLICT ABORT` au aceeaşi amprentă, iar `… ON CONFLICT REPLACE` alta
_CONFLICT = ("ROLLBACK", "ABORT", "FAIL", "IGNORE", "REPLACE")


def _conflicts(seq) -> tuple:
    """RC2-M1: the conflict clause of each NOT NULL / UNIQUE / PRIMARY KEY constraint in a column
    definition or table constraint (tokens outside parenthesised groups) → sorted ((kind, resolution))."""
    out, kind, depth, i = [], None, 0, 0
    while i < len(seq):
        k, t = seq[i]
        if (k, t) == ("op", "("):
            depth += 1
        elif (k, t) == ("op", ")"):
            depth -= 1
        elif depth == 0 and k == "word":
            nxt = seq[i + 1] if i + 1 < len(seq) else None
            if t == "PRIMARY" and nxt == ("word", "KEY"):
                kind = "PRIMARY KEY"
                out.append([kind, "ABORT"])
            elif t == "NOT" and nxt == ("word", "NULL"):
                kind = "NOT NULL"
                out.append([kind, "ABORT"])
            elif t == "UNIQUE":
                kind = "UNIQUE"
                out.append([kind, "ABORT"])
            elif t == "ON" and nxt == ("word", "CONFLICT") and i + 2 < len(seq):
                res = seq[i + 2][1]
                # o clauză fără constrângere înaintea ei sau cu o rezoluţie necunoscută rămâne vizibilă
                if kind and out and res in _CONFLICT:
                    out[-1][1] = res
                else:
                    out.append(["?", " ".join(t for _k, t in seq[i:i + 3])])
                i += 3
                continue
        i += 1
    return tuple(sorted(tuple(x) for x in out))


def _table_ddl(sql):
    """RC-M2: what PRAGMA table_info does not say, read from the CREATE TABLE text (ALTER TABLE ADD
    COLUMN appends its column definition there, so migrated columns are included): per column
    (case-folded name) its COLLATE and CHECK clauses and (RC2-M1) the conflict clause of each of
    its NOT NULL / UNIQUE / PRIMARY KEY constraints; the table-level CHECK constraints and
    PRIMARY KEY / UNIQUE constraints (kind, case-folded columns, conflict resolution); the options
    after the column list (WITHOUT ROWID, STRICT). → (cols, checks, keys, options)."""
    toks = _sql_tokens(sql)
    try:
        start = next(i for i, (k, t) in enumerate(toks) if k == "op" and t == "(")
    except StopIteration:
        return {}, (), (), ""
    parts, cur, depth, end = [], [], 0, len(toks)
    for j in range(start + 1, len(toks)):
        k, t = toks[j]
        if k == "op" and t == "(":
            depth += 1
        elif k == "op" and t == ")":
            if depth == 0:
                end = j
                break
            depth -= 1
        elif k == "op" and t == "," and depth == 0:
            parts.append(cur)
            cur = []
            continue
        cur.append((k, t))
    parts.append(cur)

    def group(seq, i):
        # grupul parantezat care începe la seq[i] == "(" → (text normalizat, indicele de după el)
        d, j = 0, i
        while j < len(seq):
            if seq[j] == ("op", "("):
                d += 1
            elif seq[j] == ("op", ")"):
                d -= 1
                if d == 0:
                    break
            j += 1
        return " ".join(t for _k, t in seq[i:j + 1]), j + 1

    cols, checks, keys = {}, [], []
    for part in parts:
        if not part:
            continue
        head = part[0][1] if part[0][0] == "word" else ""
        if head in ("CONSTRAINT", "PRIMARY", "UNIQUE", "CHECK", "FOREIGN"):
            if any(t == ("word", "CHECK") for t in part):
                checks.append(" ".join(t for _k, t in part))
            # RC2-M1: PRIMARY KEY / UNIQUE la nivel de tabelă: coloanele (primul nume din fiecare
            # element al listei) + rezoluţia conflictului; numele constrângerii nu contează
            body = part[2:] if head == "CONSTRAINT" else part
            if body[:1] in ([("word", "PRIMARY")], [("word", "UNIQUE")]):
                try:
                    a = body.index(("op", "("))
                except ValueError:
                    a = -1
                names = []
                if a >= 0:
                    _txt, b = group(body, a)
                    item, d = [], 0
                    for tk in body[a + 1:b - 1] + [("op", ",")]:
                        if tk == ("op", "(") or tk == ("op", ")"):
                            d += 1 if tk[1] == "(" else -1
                        if tk == ("op", ",") and d == 0:
                            names.append(_unquote(*item[0]).casefold() if item else "")
                            item = []
                            continue
                        item.append(tk)
                    rest = body[b:]
                else:
                    rest = body
                kind = "PRIMARY KEY" if body[0][1] == "PRIMARY" else "UNIQUE"
                conf = _conflicts(body[:1] + ([("word", "KEY")] if kind == "PRIMARY KEY" else []) + rest)
                keys.append((kind, tuple(names), conf))
            continue
        name = _unquote(*part[0]).casefold()
        collate, cchecks, i = "", [], 1
        while i < len(part):
            k, t = part[i]
            if (k, t) == ("word", "COLLATE") and i + 1 < len(part):
                collate = _unquote(*part[i + 1]).upper()
                i += 2
                continue
            if (k, t) == ("word", "CHECK") and i + 1 < len(part) and part[i + 1] == ("op", "("):
                txt, i = group(part, i + 1)
                cchecks.append(txt)
                continue
            if (k, t) == ("op", "("):
                _txt, i = group(part, i)        # tipul (VARCHAR(10)), DEFAULT (…), AS (…)
                continue
            i += 1
        cols[name] = (collate, tuple(sorted(cchecks)), _conflicts(part[1:]))
    return cols, tuple(sorted(checks)), tuple(sorted(keys)), " ".join(t for _k, t in toks[end + 1:])


def _schema_of(con) -> dict:
    """R-M3 / RC-M2: what the admin DB-only commands rely on, per table — columns (order-free: a
    migrated database has the added columns last) with declared type, NOT NULL, primary-key
    position, DEFAULT (as written, normalised by tokens), COLLATE and CHECK clauses, the ON CONFLICT
    resolution of each NOT NULL / UNIQUE / PRIMARY KEY (RC2-M1: absent = ABORT); table-level
    CHECK constraints, PRIMARY KEY / UNIQUE constraints with their conflict resolution, and table
    options (WITHOUT ROWID, STRICT); every index from index_xinfo
    (key AND auxiliary columns, sort order, collation; explicit ones also: name, uniqueness,
    partial flag and normalised DDL; implicit UNIQUE / PRIMARY KEY ones: origin, uniqueness);
    every foreign key (target table, columns, ON UPDATE / ON DELETE, MATCH); every trigger and
    view with its normalised DDL. It proves the database has the constraints this version's
    statements assume (a revocation that relies on a UNIQUE or a cascade behaves as written) and
    nothing extra that reacts to writes (a trigger). Limits (ENCRYPTION-AT-REST.md §12.9): it does
    not prove the data is valid, does not compare the implementation of a collation sequence or a
    CHECK's meaning beyond its text, and does not stop a process that ignores `.maint.lock`."""
    out = {}
    master = con.execute("SELECT type, name, sql FROM sqlite_master").fetchall()
    tables = sorted(r[1] for r in master if r[0] == "table" and not str(r[1]).startswith("sqlite_"))
    idx_sql = {r[1]: r[2] for r in master if r[0] == "index"}
    tbl_sql = {r[1]: r[2] for r in master if r[0] == "table"}
    for t in tables:
        qt = _q(t)
        ddl_cols, tchecks, tkeys, topts = _table_ddl(tbl_sql.get(t))
        cols = []
        for r in con.execute("PRAGMA table_info(%s)" % qt).fetchall():
            collate, cchecks, conf = ddl_cols.get(str(r[1]).casefold(), ("", (), ()))
            cols.append((r[1], " ".join(str(r[2] or "").upper().split()), int(r[3]), int(r[5]),
                         "" if r[4] is None else _norm_sql(r[4]), collate, cchecks, conf))
        idx = []
        for r in con.execute("PRAGMA index_list(%s)" % qt).fetchall():
            name, unique, origin, partial = r[1], int(r[2]), r[3], int(r[4])
            xcols = tuple((int(x[0]), x[2] if x[2] is not None else ("<rowid>" if x[1] == -1 else "<expr>"),
                           int(x[3]), str(x[4] or "").upper(), int(x[5]))
                          for x in con.execute("PRAGMA index_xinfo(%s)" % _q(name)).fetchall())
            if origin == "c":
                idx.append(("c", name, unique, partial, xcols, _norm_sql(idx_sql.get(name))))
            else:
                idx.append((origin, "", unique, partial, xcols, ""))
        fks = tuple(sorted((r[2], r[1], r[3], r[4], r[5], r[6], r[7])
                           for r in con.execute("PRAGMA foreign_key_list(%s)" % qt).fetchall()))
        out[t] = (tuple(sorted(cols)), tuple(sorted(idx)), fks, tchecks, tkeys, topts)
    out[" triggers"] = tuple(sorted((r[1], _norm_sql(r[2])) for r in master if r[0] == "trigger"))
    out[" views"] = tuple(sorted((r[1], _norm_sql(r[2])) for r in master if r[0] == "view"))
    return out


async def connect_maintenance() -> None:
    """M3: the connection of the admin DB-only commands (`python3 -m app.admin`). Unlike
    connect(): never creates the file (mode=rw: a missing database is a refusal), runs no
    SCHEMA / migration / seeding / clean-up, and switches no journal mode (the gateway's WAL
    setting stays as the file has it). R-M3 / RC-M2: the schema fingerprint (_schema_of) is taken
    on THIS connection — the one the command then uses, so no other file can be swapped in
    between two opens — inside one read transaction (BEGIN … COMMIT: every pragma of the
    fingerprint sees the same schema). The transaction ends before the command runs: `passwd`
    prompts with the connection open, and a held lock or snapshot would block or fail the running
    gateway's writes. For the rest of the command the schema stays put because the caller holds
    `.maint.lock` (shared), which the gateway's schema / migration phase takes exclusively. It must
    equal the code's exactly (expected_schema); otherwise MaintenanceRefused and no connection
    stays open — start the gateway once (it migrates), or use the matching image."""
    global _conn
    uri = "file:%s?mode=rw" % urllib.parse.quote(str(config.DB_PATH), safe="/")
    try:
        conn = await aiosqlite.connect(uri, uri=True)
    except Exception as e:
        raise MaintenanceRefused("the database %s cannot be opened (%s): it is never created by an "
                                 "admin command" % (config.DB_PATH, e)) from None
    try:
        try:
            await conn.execute("PRAGMA busy_timeout=5000")
            await conn.execute("BEGIN")
            # pe firul conexiunii aiosqlite: aceeaşi conexiune sqlite3, aceeaşi tranzacţie
            live = await conn._execute(_schema_of, conn._conn)
        except Exception as e:
            raise MaintenanceRefused("the database %s cannot be opened or read (%s): it is never created "
                                     "by an admin command" % (config.DB_PATH, e)) from None
        want = expected_schema()
        if live != want:
            diff = sorted(set(want) ^ set(live)) or sorted(t for t in want if want[t] != live.get(t))
            raise MaintenanceRefused("the database schema differs from this version's (%s): start the "
                                     "gateway of this version once (it migrates the schema), or run the "
                                     "command from the image that matches the database"
                                     % ", ".join(x.strip() for x in diff[:5]))
        await conn.commit()
        conn.row_factory = aiosqlite.Row
    except BaseException:
        await conn.close()
        raise
    _conn = conn


async def close() -> None:
    global _conn
    if _conn:
        await _conn.close()
        _conn = None


class IntOutOfRange(ValueError):
    """Un întreg legat la o interogare nu încape în INTEGER-ul SQLite (64 de biţi cu semn)."""


_INT_MIN, _INT_MAX = -(2 ** 63), 2 ** 63 - 1


def _check_ints(args) -> None:
    """Refuză ÎNAINTE de SQLite un întreg în afara celor 64 de biţi. sqlite3 ridică `OverflowError`
    („Python int too large to convert to SQLite INTEGER") din firul bazei, iar ruta răspundea 500:
    un id de 22 de cifre în cale (`/api/hosts/<n>/…`), într-un parametru sau în corp. Un singur loc
    pentru toate rutele; `main.py` îl traduce în 400. `bool` e subclasă de int şi încape mereu."""
    for a in args:
        if type(a) is int and not _INT_MIN <= a <= _INT_MAX:
            raise IntOutOfRange("integer out of range for the database")


async def fetchone(sql: str, *args):
    _check_ints(args)
    async with _conn.execute(sql, args) as cur:
        return await cur.fetchone()


async def fetchall(sql: str, *args):
    _check_ints(args)
    async with _conn.execute(sql, args) as cur:
        return await cur.fetchall()


# 3.8: o tranzacţie de scriere pentru un proces cu UN SINGUR flux (CLI-ul admin), vezi `transaction`.
_txn = contextvars.ContextVar("webterm_db_txn", default=None)


@contextlib.asynccontextmanager
async def transaction():
    """ONE write transaction for a single-flow process (`python3 -m app.admin`): the first write
    opens it (BEGIN IMMEDIATE, so a prompt before it holds no lock on the gateway's database),
    every `execute` inside joins it, the end commits and an exception rolls everything back.
    Never in the gateway: its coroutines share one connection."""
    state = {"open": False}
    tok = _txn.set(state)
    try:
        yield
        if state["open"]:
            await _conn.commit()
    except BaseException:
        if state["open"]:
            await _conn.rollback()
        raise
    finally:
        _txn.reset(tok)


async def _joined() -> bool:
    state = _txn.get()
    if state is None:
        return False
    if not state["open"]:
        await _conn.execute("BEGIN IMMEDIATE")
        state["open"] = True
    return True


async def _end_dangling() -> None:
    """After a failed write outside `transaction()`: end the implicit transaction it left open.
    Commit first (the other coroutines' finished writes in it are kept, as their own commit would),
    rollback only if the commit itself fails."""
    if _conn is None or not _conn.in_transaction:
        return
    try:
        await _conn.commit()
    except Exception:                          # noqa: BLE001 — ultima plasă; eroarea originală urcă
        try:
            await _conn.rollback()
        except Exception:                      # noqa: BLE001
            log.exception("db: could not end a dangling transaction")


# 3.8 (producţie, rc5, 2026-11-27 07:03: „agent ws error host=9: database is locked" la 17 ms după
# connect; 07:22 la fel în reconcile): conexiunea PARTAJATĂ e folosită de multe corutine. Un SELECT
# al alteia, între `execute` şi `fetchone` (două await-uri), ţine deschis un snapshot de citire pe
# aceeaşi conexiune; o scriere a noastră trebuie atunci să-l ridice la scriere, iar dacă alt
# conector (Store-ul txstore, BEGIN IMMEDIATE pe conexiunea lui) ţine sau tocmai a eliberat lock-ul
# de scriere, SQLite refuză PE LOC (fără busy_timeout: altfel ar fi deadlock) cu „database is
# locked". Instrucţiunea nu s-a aplicat; cititorul termină în câteva ms. Reîncercăm doar acest caz
# (refuz rapid al instrucţiunii, NU al commit-ului), cu pauze scurte care lasă bucla să ruleze.
BUSY_RETRY_SECS = 5.0
_BUSY_FAST = 0.5          # un refuz mai lent a aşteptat deja busy_timeout: nu-l mai repetăm


SQLITE_BUSY = 5
SQLITE_LOCKED = 6
# Fără cod (o excepţie construită de mână, nu ridicată de SQLite): doar mesajele primare exacte.
_CONTENTION_MSG = {SQLITE_BUSY: "database is locked", SQLITE_LOCKED: "database table is locked"}


def _primary_code(e, codes) -> bool:
    if not isinstance(e, sqlite3.OperationalError):
        return False
    # Codul rezultatului SQLite (Python ≥ 3.11), primar = octetul de jos (BUSY_SNAPSHOT 517 → 5).
    # Mesajul poate fi tradus / schimbat între versiuni; codul nu.
    code = getattr(e, "sqlite_errorcode", None)
    if isinstance(code, int):
        return (code & 0xFF) in codes
    return any(str(e).startswith(_CONTENTION_MSG[c]) for c in codes)


def _is_busy(e) -> bool:
    """SQLITE_BUSY: the statement was refused because another connection holds the lock."""
    return _primary_code(e, (SQLITE_BUSY,))


def is_contention(e) -> bool:
    """A genuine busy / locked refusal (SQLITE_BUSY or SQLITE_LOCKED, by primary result code).
    Schema, I/O, full-disk, corrupt… OperationalErrors are NOT contention."""
    return _primary_code(e, (SQLITE_BUSY, SQLITE_LOCKED))


async def _write(step):
    """Run `step()` (the statement) then commit; the statement is retried while SQLite refuses it
    at once as busy (see above). Outside `transaction()` only: inside it the CLI holds BEGIN
    IMMEDIATE and a refusal is the caller's."""
    joined = await _joined()
    deadline, delay = None, 0.01
    while True:
        t0 = time.monotonic()
        try:
            res = await step()
        except BaseException as e:
            if not joined:
                await _end_dangling()
            now = time.monotonic()
            deadline = deadline or now + BUSY_RETRY_SECS
            if joined or not _is_busy(e) or now - t0 > _BUSY_FAST or now >= deadline:
                raise
            await asyncio.sleep(delay)
            delay = min(delay * 2, 0.2)
            continue
        # 3.8 (repetiţia e2e a activării, 2026-11-26): o scriere eşuată (BUSY, „SQL statements in
        # progress" la commit, constrângere) lăsa tranzacţia implicită a conexiunii PARTAJATE deschisă;
        # citirile următoare fixau un snapshot în ea, iar după primul commit al conexiunii Store-ului
        # (txstore, alt conector pe acelaşi DB) ORICE scriere a gateway-ului pica pe loc cu „database is
        # locked" (SQLITE_BUSY_SNAPSHOT), pentru totdeauna: login 500, health/janitor/reaper eşuate.
        # Închidem tranzacţia la eşec, ca prima eroare să rămână una singură. Un commit eşuat NU se
        # reîncearcă: instrucţiunea poate fi deja aplicată.
        try:
            if not joined:
                await _conn.commit()
        except BaseException:
            if not joined:
                await _end_dangling()
            raise
        return res


async def execute(sql: str, *args) -> int:
    _check_ints(args)

    async def step():
        return (await _conn.execute(sql, args)).lastrowid
    return await _write(step)


async def execute_returning(sql: str, *args):
    """Run a write with a RETURNING clause and return the row (or None). The
    UPDATE + read is a single serialized statement, so concurrent callers can't
    both claim the same row (used for single-use enroll tokens)."""
    # Execuţie + citire într-UN SINGUR pas pe firul bazei (`execute_fetchall`): cu `execute` urmat de
    # `fetchone`, instrucţiunea de scriere rămânea deschisă între cele două await-uri, iar commit-ul
    # oricărei alte corutine din acel interval eşua cu „cannot commit transaction - SQL statements in
    # progress" (văzut în producţie pe 3.7.0-rc2: reconciliere eşuată la reconectarea în masă a
    # agenţilor; reprodus: 200 din 400 de scrieri concurente).
    rows = await execute_returning_all(sql, *args)
    return rows[0] if rows else None


async def execute_returning_all(sql: str, *args) -> list:
    """`execute_returning` for a write that may touch several rows: every RETURNING row, in the
    same single serialized step (used where the caller must act on EXACTLY the rows it changed)."""
    _check_ints(args)

    async def step():
        return list(await _conn.execute_fetchall(sql, args))
    return await _write(step)          # ca la `execute`: nicio tranzacţie lăsată deschisă


class NoChange(Exception):
    """`execute_atomic`: a statement listed in `require` changed no row; nothing was written."""

    def __init__(self, index: int):
        super().__init__("statement %d changed nothing; the transaction was rolled back" % index)
        self.index = index


def _atomic_sync(statements, require) -> list:
    con = sqlite3.connect(str(config.DB_PATH), isolation_level=None, timeout=5.0)
    try:
        con.execute("BEGIN IMMEDIATE")
        try:
            counts = []
            for i, (sql, args) in enumerate(statements):
                n = con.execute(sql, tuple(args)).rowcount
                if i in require and (n or 0) < 1:
                    raise NoChange(i)
                counts.append(n)
            con.execute("COMMIT")
            return counts
        except BaseException:
            con.execute("ROLLBACK")
            raise
    finally:
        con.close()


async def execute_atomic(statements, require=()) -> list:
    """Several writes as ONE transaction (all or nothing): every (sql, args) of `statements` in a
    BEGIN IMMEDIATE … COMMIT on a short-lived connection of its own. Each index in `require` must
    change at least one row, else everything rolls back and `NoChange(index)` is raised.
    Returns the row counts. For the rare gateway write whose parts must never exist apart (the first
    account and its Owner binding)."""
    # De ce o conexiune proprie: cea PARTAJATĂ nu poate ţine o tranzacţie peste mai multe await-uri
    # (instrucţiunile altor corutine ar intra în ea, iar commit-ul lor ar comite jumătatea noastră;
    # vezi `transaction`). Modelul e cel din erasure.py / mqtthold.py. busy timeout 5 s, ca `connect`.
    for _, args in statements:
        _check_ints(args)
    return await asyncio.to_thread(_atomic_sync, list(statements), frozenset(require))


# 3.6 (roluri): id-ul unui cont e cheia de proprietate pentru audit (`actor_id`), sesiuni,
# snippet-uri, istoric, joburi de copiere şi bilete de forward. Tabela `users` e `INTEGER PRIMARY
# KEY` fără AUTOINCREMENT, deci SQLite REFOLOSEA id-ul celui mai nou cont şters — iar contul nou
# moştenea urmele şi proprietatea celui vechi. Fără reconstrucţie de tabelă: un prag monoton în
# app_settings (`user_id_floor`, ridicat la fiecare ştergere) + id explicit la inserare, calculat
# în ACEEAŞI instrucţiune SQL (atomic, fără cursă între două creări concurente).
USER_ID_FLOOR_MAX = 2 ** 53
# Pragul stocat, DOAR dacă e un întreg zecimal sănătos în [0, 2^53]; altfel 0 (ignorat). Un prag
# restaurat dintr-un backup sau scris de mână („abc", „-5", „1e300", 2^63) nu are voie nici să
# crape crearea de cont (overflow → 500), nici să coboare pragul real.
_FLOOR_OK = (
    "(SELECT CASE WHEN value GLOB '[0-9]*' AND value NOT GLOB '*[^0-9]*' AND length(value) <= 16"
    " AND CAST(value AS INTEGER) <= %d THEN CAST(value AS INTEGER) ELSE 0 END"
    " FROM app_settings WHERE key='user_id_floor')" % USER_ID_FLOOR_MAX)
# Celelalte surse ale pragului: tabela `deleted_accounts` şi id-urile NEGATE lăsate de ştergerea
# unui cont (audit, snippet-uri, sesiuni, istoric) — chiar cu pragul pierdut sau stricat, un id
# deja folosit nu se mai dă.
_TOMBSTONES = (
    "(SELECT MAX(COALESCE((SELECT MAX(id) FROM deleted_accounts), 0),"
    " COALESCE(-(SELECT MIN(actor_id) FROM audit_log), 0),"
    " COALESCE(-(SELECT MIN(created_by_id) FROM snippets), 0),"
    " COALESCE(-(SELECT MIN(created_by_id) FROM sessions), 0),"
    " COALESCE(-(SELECT MIN(user_id) FROM command_history), 0)))")
NEXT_USER_ID_SQL = (
    "(SELECT MAX(COALESCE((SELECT MAX(id) FROM users), 0), COALESCE(" + _FLOOR_OK + ", 0),"
    " " + _TOMBSTONES + ") + 1)")


async def raise_user_id_floor(uid: int, email: str = "") -> None:
    """Un id de cont folosit o dată nu mai e dat niciodată altui cont."""
    uid = int(uid)
    if not 0 < uid <= USER_ID_FLOOR_MAX:
        return
    await execute("INSERT OR IGNORE INTO deleted_accounts(id, email, deleted) VALUES(?,?,?)",
                  uid, (email or "")[:200], time.time())
    await execute(
        "INSERT INTO app_settings(key, value) VALUES('user_id_floor', ?)"
        " ON CONFLICT(key) DO UPDATE SET value=CAST(MAX(COALESCE(" + _FLOOR_OK + ", 0), ?) AS TEXT)",
        str(uid), uid)


async def repair_user_id_floor(conn) -> None:
    """La pornire: un prag invalid (non-întreg, negativ, > 2^53 — ex. dintr-un backup restaurat
    sau editat) e ignorat cu avertisment şi înlocuit cu maximul surselor reale (MAX(id) şi id-urile
    negate ale conturilor şterse). Un prag valid, dar sub acele surse, e doar ridicat."""
    cur = await conn.execute("SELECT value FROM app_settings WHERE key='user_id_floor'")
    row = await cur.fetchone()
    await cur.close()
    cur = await conn.execute(
        "SELECT MAX(COALESCE((SELECT MAX(id) FROM users), 0), " + _TOMBSTONES + ")")
    real = int((await cur.fetchone())[0] or 0)
    await cur.close()
    raw = row[0] if row else None
    ok = (isinstance(raw, str) and raw.isascii() and raw.isdigit() and len(raw) <= 16
          and int(raw) <= USER_ID_FLOOR_MAX)
    if row is not None and not ok:
        log.warning("user_id_floor %r is invalid (restored or edited?) — ignored, reset to %d",
                    str(raw)[:40], real)
    want = max(real, int(raw) if ok else 0)
    if row is None and want == 0:
        return
    if not ok or int(raw) != want:
        await conn.execute(
            "INSERT INTO app_settings(key, value) VALUES('user_id_floor', ?)"
            " ON CONFLICT(key) DO UPDATE SET value=excluded.value", (str(want),))


def now() -> float:
    return time.time()


async def set_setting(key: str, value) -> None:
    await execute(
        "INSERT INTO app_settings(key, value) VALUES(?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value", key, value)


async def get_setting(key: str, default=None):
    row = await fetchone("SELECT value FROM app_settings WHERE key=?", key)
    return row["value"] if row else default


async def get_json_setting(key: str) -> dict:
    try:
        return json.loads(await get_setting(key, "") or "") or {}
    except ValueError:
        return {}
