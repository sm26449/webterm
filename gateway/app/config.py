"""Gateway configuration from environment variables."""

import logging
import os
import secrets
import time
from pathlib import Path

log = logging.getLogger("webterm")


def _str(name, default):
    """Şir din mediu, tolerant la valoarea GOALĂ — perechea lui `_num`.

    Aceeaşi capcană, partea de şiruri: compose pasează `${VAR:-}`, deci variabila ajunge
    PREZENTĂ şi goală, iar `os.environ.get(name, default)` întoarce default DOAR când lipseşte.
    Numericele au fost reparate după ce un `int("")` a doborât gateway-ul la pornire; şirurile
    au rămas, şi eşuează mai urât fiindcă nu crapă — se comportă greşit în tăcere:
    `WEBTERM_UPDATE_REPO` gol → verificarea de versiuni interoghează un repo inexistent, deci
    nimeni nu mai află de un release de securitate; `WEBTERM_DATA_DIR` gol → `Path("")` se
    rezolvă la directorul CURENT, nu la `data/`; `WEBTERM_SMTP_STARTTLS` gol → criptarea la
    trimiterea mailului se stinge singură."""
    return (os.environ.get(name) or "").strip() or default


def _secret(name, default=""):
    """Secret din mediu SAU din fişier (`<NAME>_FILE`), în ordinea asta.

    Motivul e M1 din auditul de deploy (2026-10-04): Traefik vorbeşte cu Docker printr-un
    docker-socket-proxy cu `CONTAINERS=1`, iar `GET /containers/<id>/json` întoarce `Config.Env`
    al ORICĂRUI container — adică tokenul de setup, secretul OIDC şi parola SMTP, citibile de
    procesul expus pe internet. Un fişier montat (`secrets:` din compose, bind read-only sub
    /run/secrets) nu apare în `Config.Env`; apare doar calea lui.
    Reguli: valoarea din mediu, dacă e NE-goală, câştigă (instalările existente ţin secretul în
    `.env` şi nu trebuie să se rupă); altfel, dacă `<NAME>_FILE` e setat şi fişierul există, luăm
    conţinutul lui fără spaţii/newline de la capete; un fişier lipsă sau gol înseamnă „nesetat",
    nu eroare — `deploy.sh` creează fişierele goale pentru secretele nefolosite, ca `secrets:`
    să nu refuze pornirea containerului."""
    val = (os.environ.get(name) or "").strip()
    if val:
        return val
    path = (os.environ.get(name + "_FILE") or "").strip()
    if path:
        try:
            return Path(path).read_text(encoding="utf-8").strip() or default
        except OSError as e:
            log.warning("%s_FILE=%r cannot be read (%s) — treating as unset", name, path, e)
    return default


GATEWAY_VERSION = "3.13.0"

# Referința imaginii care rulează (setată la deploy prin compose), afișată în UI
# ca să știi mereu ce versiune e live. Gol în dev (rulare din surse).
IMAGE_REF = os.environ.get("WEBTERM_IMAGE_REF", "")

# Verificare „există versiune nouă?" — singura conexiune pe care gateway-ul o
# inițiază singur spre exterior. Pe repo public merge fără niciun secret; pe repo
# privat cere un token read-only (opțional, scope minim: metadata read).
# WEBTERM_UPDATE_CHECK=0 o oprește complet (există și comutator în Setări).
UPDATE_CHECK = _str("WEBTERM_UPDATE_CHECK", "1") != "0"
UPDATE_CHECK_TOKEN = _secret("WEBTERM_UPDATE_CHECK_TOKEN")
UPDATE_REPO = _str("WEBTERM_UPDATE_REPO", "sm26449/webterm")
# Generarea AUTOMATĂ a cheii de semnare la prima pornire (instalare nouă). `0` o opreşte, ca o
# cheie ţinută OFFLINE (semnare la build, `scripts/gen-signing-key.py`) să poată fi folosită pe o
# instalare nouă: cu generarea automată, gateway-ul avea mereu o cheie de deployment, care are
# prioritate, deci calea „cheie offline" era inaccesibilă (3.5.2).
SIGNING_AUTOGEN = os.environ.get("WEBTERM_SIGNING_AUTOGEN", "1").lower() not in ("0", "false", "no")
# Ce trebuie rulat ca să iei versiunea nouă. UI-ul o AFIȘEAZĂ, nu o execută: un buton
# care repornește aplicația din interiorul ei ar cere gateway-ului drept de creare de
# containere, adică root pe host. Update-ul rămâne o decizie dată de la tastatură.
# `{version}` se înlocuiește cu tag-ul găsit.
# `or` nu `get(default)`: compose trimite variabila GOALĂ când nu e setată în .env,
# iar `get` ar întoarce "" și am rămâne fără comandă de afișat.
#
# `upgrade.sh`, nu `deploy.sh`. Sugera `deploy.sh`, care schimbă DOAR imaginea — iar
# jumătate din sistem rulează pe HOST, nu în container: `backup.sh`, `restore.sh`,
# `rollback.sh`, compose-ul şi `upgrade.sh` însuşi. `/opt/webterm` nu e un checkout git,
# deci ele rămân îngheţate la ce a pus instalatorul. README-ul spune exact asta şi
# recomandă `upgrade.sh`; notificarea din UI recomanda contrariul, adică fix drumul
# despre care documentaţia avertizează. În plus `upgrade.sh` face backup ÎNAINTE de
# upgrade — omul care urmează sugestia aplicaţiei merita şi plasa aia.
UPDATE_COMMAND = (os.environ.get("WEBTERM_UPDATE_COMMAND", "").strip()
                  or "cd /opt/webterm && sudo ./upgrade.sh {version}")

DATA_DIR = Path(_str("WEBTERM_DATA_DIR", "data")).resolve()
TRANSCRIPT_DIR = DATA_DIR / "transcripts"
# transcripturile sesiunilor șterse se mută aici, se păstrează o vreme, apoi se curăță
ARCHIVE_DIR = TRANSCRIPT_DIR / "arhiva"
DB_PATH = DATA_DIR / "webterm.db"


def _num(name, default, cast=int):
    """Numeric din mediu, tolerant la valoarea GOALĂ.

    `os.environ.get(name, default)` întoarce default DOAR când variabila lipseşte. Compose o
    pasează cu `${VAR:-}`, adică PREZENTĂ şi goală când n-o pui în `.env` — iar `int("")` ridică
    ValueError la import, deci gateway-ul nici nu porneşte. S-a întâmplat exact aşa la deploy-ul
    1.0.153: passthrough-urile adăugate în compose au scos la iveală citirile astea şi containerul
    a intrat în buclă de restart (failsafe-ul a făcut rollback, dar producţia a fost jos).
    O valoare invalidă (nu doar goală) cade tot pe default, cu avertisment: un typo în `.env` nu
    trebuie să doboare serviciul."""
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return default
    try:
        return cast(raw)
    except ValueError:
        log.warning("%s=%r is not a valid number — using %s", name, raw, default)
        return default


# câte zile păstrăm transcripturile arhivate înainte de ștergerea definitivă
ARCHIVE_RETENTION_DAYS = _num("WEBTERM_ARCHIVE_DAYS", 120)
# După câte zile o sesiune ÎNCHISĂ îşi mută transcriptul în arhivă (de unde îl şterge
# retenţia de mai sus). Arhivarea se făcea DOAR la ştergerea manuală a sesiunii, deci o
# sesiune pur şi simplu închisă îşi păstra cele două fişiere la nesfârşit — până la 64 MiB
# fiecare. Singura creştere nemărginită din produs, găsită de un audit extern: 120 de
# sesiuni închise = 240 de fişiere pe care nimeni nu le mai atingea. 0 dezactivează.
CLOSED_ARCHIVE_DAYS = _num("WEBTERM_CLOSED_ARCHIVE_DAYS", 30)
# jurnalul de audit (cine/ce/când/de la ce IP pe fiecare cerere care schimbă ceva).
# Aceeași fereastră ca arhiva: destul cât să reconstitui un incident, nu la infinit.
AUDIT_RETENTION_DAYS = _num("WEBTERM_AUDIT_DAYS", 120)

# Public URL the browser and the agents use to reach the gateway.
PUBLIC_URL = _str("WEBTERM_PUBLIC_URL", "http://localhost:8000").rstrip("/")

# Bake "insecure": true into agent configs (self-signed TLS on the gateway).
AGENT_INSECURE = os.environ.get("WEBTERM_AGENT_INSECURE", "") == "1"

# Optional fixed setup token; if unset, one is generated on first boot and
# printed to the logs. Required to create the first account (anti-hijack).
# `_secret`: acceptă şi WEBTERM_SETUP_TOKEN_FILE (docker secret), ca tokenul să nu stea în Config.Env.
SETUP_TOKEN = _secret("WEBTERM_SETUP_TOKEN") or None

# 3.13 — instalare FĂRĂ pagina de setup (un orchestrator, ex. Kolokat, porneşte EverShell fără om):
# primul Owner din mediu, aplicat de bootstrap.py la pornire DOAR cât timp DB-ul nu are niciun cont,
# înainte ca aplicaţia să servească vreo cerere (deci nimeni nu câştigă cursa la /setup). Parola
# vine NUMAI din fişier: `WEBTERM_BOOTSTRAP_OWNER_PASSWORD` direct în mediu ar sta în `Config.Env`,
# citibil prin docker-socket-proxy (vezi `_secret`), deci varianta aia refuză pornirea. Calea, nu
# conţinutul: fişierul se citeşte abia când chiar e nevoie (instalare goală), nu la fiecare boot.
BOOTSTRAP_OWNER_EMAIL = _str("WEBTERM_BOOTSTRAP_OWNER_EMAIL", "")
BOOTSTRAP_OWNER_PASSWORD_FILE = _str("WEBTERM_BOOTSTRAP_OWNER_PASSWORD_FILE", "")
BOOTSTRAP_OWNER_PASSWORD_IN_ENV = bool((os.environ.get("WEBTERM_BOOTSTRAP_OWNER_PASSWORD") or "").strip())

# Momentul pornirii procesului (epoch), raportat orchestratorului de `/api/integration/health`.
STARTED_AT = time.time()

# `WEBTERM_LOG_FORMAT` (text | json) NU se citeşte aici: îl aplică `logfmt.configure()` din main.py
# înaintea importului acestui modul, ca şi avertismentele de mai sus să iasă în formatul ales.

# --- SSO / OIDC (opţional; ex. Authentik) --------------------------------------------------
# Login federat: userii vin printr-un IdP (OIDC), provizionaţi la primul login, admin complet
# pe ACEASTĂ instanţă (WebTerm n-are RBAC intern — vezi THREAT-MODEL). Adminul local rămâne
# break-glass. „Cine ajunge pe care instanţă" se decide în IdP (aplicaţie + grup) ŞI, ca
# apărare în adâncime, prin `OIDC_ALLOWED_GROUPS` de mai jos. SSO e activ DOAR dacă issuer +
# client_id + client_secret sunt toate setate; altfel WebTerm rulează exact ca înainte (local).
OIDC_ISSUER = _str("WEBTERM_OIDC_ISSUER", "").rstrip("/")
OIDC_CLIENT_ID = _str("WEBTERM_OIDC_CLIENT_ID", "")
OIDC_CLIENT_SECRET = _secret("WEBTERM_OIDC_CLIENT_SECRET")
OIDC_PROVIDER_NAME = _str("WEBTERM_OIDC_PROVIDER_NAME", "SSO")
OIDC_SCOPES = _str("WEBTERM_OIDC_SCOPES", "openid email profile")
# grupuri cerute (virgulă): dacă e ne-gol, tokenul TREBUIE să conţină cel puţin unul, altfel
# accesul e refuzat chiar dacă IdP-ul a emis tokenul. Gol = ne bazăm doar pe gating-ul din IdP.
OIDC_ALLOWED_GROUPS = [g.strip() for g in _str("WEBTERM_OIDC_ALLOWED_GROUPS", "").split(",") if g.strip()]
OIDC_ENABLED = bool(OIDC_ISSUER and OIDC_CLIENT_ID and OIDC_CLIENT_SECRET)
# Step-up SSO: cerem `max_age=0`, deci după spec (OIDC Core §2) id_token-ul TREBUIE să poarte
# `auth_time`. Implicit (1) un step-up fără claim e REFUZAT — altfel „re-autentificarea" e doar
# `prompt=login`, o rugăminte fără dovadă. `0` = comportamentul vechi, permisiv (acceptă cu un
# warning), pentru un IdP care nu poate emite claim-ul; adminul îl alege conştient.
OIDC_REQUIRE_AUTH_TIME = _str("WEBTERM_OIDC_REQUIRE_AUTH_TIME", "1").lower() not in ("0", "false", "no")
# redirect_uri fix, derivat din PUBLIC_URL — niciodată din input de request (anti open-redirect)
OIDC_REDIRECT_URI = PUBLIC_URL + "/api/oidc/callback"
# 3.6.5 — „grupuri SSO din cutie". Maparea grup → rol din .env: intrări `grup=rol@scope`,
# separate prin virgulă sau rând nou. Citită (şi reconciliată cu maparea din DB, source='config')
# DOAR la pornire, de ssomap.reconcile_config(); parsarea şi refuzurile (Owner, sintaxă, rol
# necunoscut) sunt acolo. Brut aici: nu are default şi nu se normalizează.
OIDC_ROLE_MAP = os.environ.get("WEBTERM_OIDC_ROLE_MAP") or ""


def _flag_fail_closed(name: str) -> bool:
    """Comutator de SECURITATE: 1/true/yes = pornit, 0/false/no/gol = oprit; ORICE altceva (un
    typo) = PORNIT, cu eroare în jurnal — un buton de securitate scris greşit nu are voie să lase
    instanţa mai deschisă decât a cerut operatorul."""
    raw = (os.environ.get(name) or "").strip().lower()
    if raw in ("", "0", "false", "no", "off"):
        return False
    if raw not in ("1", "true", "yes", "on"):
        log.error("%s=%r is not 0/1 — treating it as ON (fail closed)", name, raw)
    return True


def _hours_fail_closed(name: str, fallback: float) -> float:
    """Ore (>0) sau 0/gol = oprit. O valoare invalidă (text, negativă, nan/inf, peste un an) NU
    opreşte limita: se foloseşte `fallback`, cu eroare în jurnal (fail closed)."""
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return 0.0
    try:
        v = float(raw)
    except ValueError:
        v = float("nan")
    if v == 0:
        return 0.0
    if not (0 < v <= 24 * 366):            # nan pică şi el aici
        log.error("%s=%r is not a number of hours in (0, 8784] — using %s h (fail closed)",
                  name, raw, fallback)
        return fallback
    return v


# Conturile SSO-only (fără parolă locală) intră DOAR prin SSO: login-ul cu passkey ca prim factor
# e refuzat, deci fiecare intrare re-sincronizează grupurile (revocare rapidă). Passkey-urile
# rămân al doilea factor / step-up, după regulile existente. Implicit oprit (comportamentul vechi).
OIDC_SSO_ONLY = _flag_fail_closed("WEBTERM_OIDC_SSO_ONLY")
# Vârsta ABSOLUTĂ maximă a unei sesiuni web a unui cont legat de SSO (`sso_subject`); după ea
# trebuie un login SSO proaspăt (→ re-sincronizarea grupurilor). 0/gol = fără limită în plus
# (rămân TTL-ul şi idle-ul obişnuite). provision.py recomandă 12.
OIDC_SESSION_MAX_HOURS = _hours_fail_closed("WEBTERM_OIDC_SESSION_MAX_HOURS", 12.0)

AGENT_FILE = Path(os.environ.get(
    "WEBTERM_AGENT_FILE",
    Path(__file__).resolve().parent.parent.parent / "agent" / "ptyd.py"))

# CHANGELOG-ul, servit în UI (About → „Ce e nou") ca utilizatorul să vadă noutăţile fără
# să plece pe GitHub. Cale FIXĂ (fără override de mediu — spre deosebire de AGENT_FILE):
# fişierul e mereu în imagine, la aceeaşi rădăcină ca agentul (/srv/webterm în imagine,
# rădăcina repo-ului în dev), deci n-are de ce să fie configurabil. Copiat de Dockerfile.
CHANGELOG_FILE = Path(__file__).resolve().parent.parent.parent / "CHANGELOG.md"

HEARTBEAT_STALE = 90.0          # seconds without heartbeat -> host offline
# Sesiunea de browser: TTL absolut + expirare pe inactivitate. Uşa din faţă e un root shell pe
# toată flota, deci cine vrea o fereastră mai strânsă (device furat, laptop împrumutat) trebuie
# s-o poată strânge fără rebuild. Default-urile rămân cele istorice: 30 zile / 12 ore.
WEB_SESSION_TTL = int(_num("WEBTERM_SESSION_TTL_DAYS", 30, float) * 24 * 3600)
WEB_SESSION_IDLE = int(_num("WEBTERM_SESSION_IDLE_HOURS", 12, float) * 3600)
# idle-lock de securitate: pe host-urile cu require_2fa, blochează terminalul (output
# suprimat + input refuzat) după atâtea secunde fără input de operator; reluarea cere
# un step-up passkey. 0 = dezactivat. Apără de sesiuni autentificate nesupravegheate.
IDLE_LOCK_SECS = _num("WEBTERM_IDLE_LOCK_SECS", 300)
BROWSER_TAIL_BYTES = 256 * 1024  # transcript tail replayed to a connecting browser
# Fereastra MARE de replay: doar pentru fluxuri fără tmux (backend pty, SSH/telnet direct, sesiuni
# închise) şi doar pentru browsere cu scrollback mare (desktop, vezi `core.replay_tail_limit`).
# Sub tmux, istoricul vine din `capture-pane` (op-ul `history`), nu dintr-un transcript mai lung.
BROWSER_TAIL_BYTES_LARGE = 2 * 1024 * 1024
# per-session transcript cap: when .out passes MAX, keep only the last KEEP bytes
# (head-truncated, gap-marked) so a runaway `cat`/`yes` can't fill the disk.
TRANSCRIPT_MAX_BYTES = _num("WEBTERM_TRANSCRIPT_MAX_BYTES", 64 * 1024 * 1024)
TRANSCRIPT_KEEP_BYTES = _num("WEBTERM_TRANSCRIPT_KEEP_BYTES", 16 * 1024 * 1024)
# reverse-proxy topology for real-client-IP (rate-limit/lockout correctness).
# X-Forwarded-For is spoofable on the left; only the proxies you actually run
# are authoritative. Number of trusted hops in front of the gateway: Caddy=1,
# Cloudflare→Traefik=2. Cloudflare users can instead trust CF-Connecting-IP.
TRUSTED_PROXY_HOPS = max(1, _num("WEBTERM_TRUSTED_PROXY_HOPS", 1))
TRUST_CF_CONNECTING_IP = os.environ.get("WEBTERM_TRUST_CF_IP", "").lower() in ("1", "true", "yes")
# Cine are voie să scrie X-Forwarded-For. Fără nimic setat: NIMENI (fail-closed, audit
# 2026-10-05) — se foloseşte peer-ul socketului. Două feluri de a numi proxy-ul:
#  - CIDR-uri explicite, ex. `172.18.0.0/16` sau `10.1.2.3/32`;
#  - nume de host rezolvate prin DNS, ex. `traefik` — numele serviciului din compose. Docker îl
#    rezolvă EXACT la IP-ul containerului proxy, deci e mai strict decât un CIDR şi nu depinde de
#    subnetul (aleatoriu) al reţelei. Compose-urile îl setează implicit (`traefik` / `caddy`):
#    până în 3.5.1 nimic nu seta CIDR-ul, aşa că lockout-ul număra IP-ul proxy-ului şi toţi
#    clienţii împărţeau acelaşi contor.
TRUSTED_PROXY_CIDRS = [c.strip() for c in
                       os.environ.get("WEBTERM_TRUSTED_PROXY_CIDRS", "").split(",") if c.strip()]
TRUSTED_PROXY_HOSTS = [h.strip() for h in
                       os.environ.get("WEBTERM_TRUSTED_PROXY_HOSTS", "").split(",") if h.strip()]
CLIENT_BUFFER_LIMIT = _num("WEBTERM_CLIENT_BUFFER", 1024 * 1024)  # per-browser-ws backlog before forced resync

# Brute-force: câte eșecuri per IP în fereastră înainte de lockout. Implicit 5
# (era 8); pe un tool cu un singur admin, prea jos (2-3) te blochează pe typo.
IP_MAX_FAILS = max(1, _num("WEBTERM_IP_MAX_FAILS", 5))

# ── Alerte pe email (opțional). Fără SMTP host → totul e no-op. ───────────────
# Trimite: lockout de IP (throttled) și login reușit de pe un IP nou.
SMTP_HOST = os.environ.get("WEBTERM_SMTP_HOST", "")
SMTP_PORT = _num("WEBTERM_SMTP_PORT", 587)
SMTP_USER = os.environ.get("WEBTERM_SMTP_USER", "")
SMTP_PASSWORD = _secret("WEBTERM_SMTP_PASSWORD")
SMTP_STARTTLS = _str("WEBTERM_SMTP_STARTTLS", "1").lower() in ("1", "true", "yes")
# expeditor și destinatar (adresa de admin care primește alertele)
# `_str`, nu `get`: compose pasează `${WEBTERM_ALERT_FROM:-}`, deci variabila ajunge
# PREZENTĂ şi GOALĂ, iar `get(name, default)` cade pe default doar când LIPSEŞTE. Aici
# default-ul e altă valoare de config (`SMTP_USER`), deci rezultatul era "" — şi
# `email_alerts_enabled()` devenea False. Operatorul care punea SMTP în `.env` fără
# `WEBTERM_ALERT_FROM` nu mai primea alertele de lockout şi de login de pe IP nou,
# fără nicio eroare. Exact capcana pentru care există `_str`.
ALERT_FROM = _str("WEBTERM_ALERT_FROM", SMTP_USER)
ALERT_TO = os.environ.get("WEBTERM_ALERT_TO", "")
# Alerte şi pe webhook (Slack/Discord/Teams/orice endpoint JSON). Independent de SMTP:
# emailul e bun de arhivă, dar prost pentru reacţie — la un lockout sau la o flotă care
# cade vrei un ping în chat, nu un mail citit peste trei ore.
# URL-ul de webhook E un secret (Slack/Discord îl tratează ca token) → acceptă şi `_FILE`.
ALERT_WEBHOOK = _secret("WEBTERM_ALERT_WEBHOOK")
# Webhook-ul de integrare (inthook.py): evenimente despre hosturi (`host.enrolled`, `host.online`,
# `host.offline`, `host.retired`), `agent.update_failed`, `token.expiring` şi `security.*` (3.13) către un control
# plane extern, semnate HMAC cu secretul de mai jos. Fără ambele valori nu pleacă nimic. Secretul
# acceptă `_FILE`.
INTEGRATION_WEBHOOK_URL = _secret("WEBTERM_INTEGRATION_WEBHOOK_URL")
INTEGRATION_WEBHOOK_SECRET = _secret("WEBTERM_INTEGRATION_WEBHOOK_SECRET")
# Lansarea semnată („Open terminal" din Kolokat, docs/design/SIGNED-LAUNCH.md, decizia D4 (a)):
# emitentul de încredere şi cheia (cheile) lui publice Ed25519, în PEM. Doar din mediu / fişier,
# NICIODATĂ din Setări: cine preia o sesiune de Owner în browser nu-şi poate adăuga propriul
# lansator. Mai multe chei PEM în acelaşi text = rotaţie. Fără AMBELE valori, funcţia e oprită.
LAUNCH_ISSUER = _str("WEBTERM_LAUNCH_ISSUER", "")
LAUNCH_PUBKEY = _secret("WEBTERM_LAUNCH_PUBKEY")
# Unde trimitem omul ca să-şi lege contul din lansator (M1 din revizuire): legarea porneşte DOAR din
# EverShell (Settings, cu re-auth), lansatorul o confirmă întorcând nonce-ul semnat. Gol = fără legare.
LAUNCH_LINK_URL = _secret("WEBTERM_LAUNCH_LINK_URL")

# ── TLS certificate monitoring (3.6.7, certmon.py) ─────────────────────────────────────────
# Incident 2026-10-12: the forward wildcard expired while Traefik logged a renewal error every day
# for weeks and nobody looked. The gateway now reads the certificate Traefik actually SERVES and
# alerts before it expires. Read-only: it opens a TLS handshake, nothing more — no ACME store, no
# docker socket. 0 disables the check entirely.
CERT_CHECK = _str("WEBTERM_CERT_CHECK", "1") != "0"
# where Traefik answers inside the compose network (service name:port); when it does not resolve
# or refuses (dev stack with Caddy, a proxy outside compose) the check falls back to the public name
CERT_CHECK_TARGET = _str("WEBTERM_CERT_CHECK_TARGET", "traefik:443")
# 3.6.38 — protecţia handshake-ului de agent (edgeguard.py). Limitele le aplică TRAEFIK (routerul
# `webterm-agent` din docker-compose.prod.yml), înainte ca o cerere să ajungă aici. Gateway-ul doar
# CITEŞTE contoarele lui Traefik (endpoint Prometheus pe o intrare internă, nepublicată) ca să arate
# administratorului episoadele. Gol = fără telemetrie de proxy (stack cu Caddy, proxy în afara
# compose); refuzurile de autentificare înregistrate de gateway se văd oricum.
AGENT_RL_METRICS_URL = _str("WEBTERM_AGENT_RL_METRICS_URL", "http://traefik:8082/metrics")
# routerele lui /agent/ws în metrici (`<router>@<provider>`), cele din etichetele docker-compose.prod.yml
AGENT_RL_ROUTERS = ("webterm-agent@docker", "webterm-agent-allow@file", "webterm-agent-deny@file",
                    "webterm-agent-mtls@file")
# Listele allow/deny pentru /agent/ws, scrise de gateway pentru Traefik (edgelists.py). Directorul e un
# volum comun: scris aici, montat read-only în Traefik ca director al providerului `file`. `off` = fără.
AGENT_LISTS_DIR = _str("WEBTERM_AGENT_LISTS_DIR", "/edge")
AGENT_ALLOW_TTL = _num("WEBTERM_AGENT_ALLOW_TTL", 86400, float)   # după ultima conexiune validă
AGENT_ALLOW_AVERAGE = _num("WEBTERM_AGENT_ALLOW_AVERAGE", 600)     # pe minut, per adresă din allow
AGENT_ALLOW_BURST = _num("WEBTERM_AGENT_ALLOW_BURST", 300)
# aceeaşi valoare ca în etichetele compose (sursa adresei în spatele unui CDN de încredere)
AGENT_RL_IP_DEPTH = _num("WEBTERM_AGENT_RL_IP_DEPTH", 0)
# 3.7.0 — mTLS pentru agenţi (agentca.py, edgemtls.py, docs/design/AGENT-MTLS.md). Numele dedicat pe care
# se conectează agenţii cu certificat de client; gol = `agents.<domeniul principal>`. `off` opreşte mTLS:
# agenţii rămân pe ruta cu token. Un host deja trecut pe mTLS (clichet) cere în continuare certificatul.
AGENT_HOST = _str("WEBTERM_AGENT_HOST", "")
AGENT_MTLS = _str("WEBTERM_AGENT_MTLS", "on")
# `le` (HTTP-01) / `ledns` (DNS-01): written to .env by install.sh/deploy.sh. Forwards on
# subdomains only get a certificate with DNS-01, so the forward name is checked only there
# (WEBTERM_CERT_CHECK_FORWARD=1/0 overrides that guess).
CERT_RESOLVER = _str("WEBTERM_CERT_RESOLVER", "")
CERT_CHECK_FORWARD = _str("WEBTERM_CERT_CHECK_FORWARD", "")
# Authentik on the SAME Traefik (compose profile `authentik`): its domain is checked too.
AUTHENTIK_DOMAIN = _str("WEBTERM_AUTHENTIK_DOMAIN", "").lower().rstrip(".")
COMPOSE_PROFILES = [p.strip() for p in _str("WEBTERM_COMPOSE_PROFILES", "").split(",") if p.strip()]
# the install directory ON THE HOST (only used to print `sudo <dir>/scripts/cert-renew.sh`)
INSTALL_DIR = _str("WEBTERM_INSTALL_DIR", "/opt/webterm").rstrip("/") or "/opt/webterm"

# ── System health (3.6.8, syshealth.py) ─────────────────────────────────────────────────────
# Free space on the data volume: an early warning, then critical. Until 3.6.7 there was only the
# critical alert at 10 % — by then a busy instance is hours from "database or disk is full".
DISK_WARN_PCT = min(90.0, max(1.0, _num("WEBTERM_DISK_WARN_PCT", 20.0, float)))
DISK_CRIT_PCT = min(DISK_WARN_PCT, max(0.5, _num("WEBTERM_DISK_CRIT_PCT", 10.0, float)))
# An agent may defer its update while sessions are open; after this many days behind it is a
# warning (the open sessions may never close on their own).
AGENT_OUTDATED_DAYS = max(1, _num("WEBTERM_AGENT_OUTDATED_DAYS", 7))
# Dead-man switch: an outbound GET every N minutes to a monitor (healthchecks.io, Uptime Kuma
# push, …). When the gateway dies, the PINGS stop and the monitor alerts — the one failure no
# in-app check can report. The URL usually embeds a secret id → `_FILE` accepted, never shown.
HEARTBEAT_URL = _secret("WEBTERM_HEARTBEAT_URL")
HEARTBEAT_MINUTES = min(60, max(1, _num("WEBTERM_HEARTBEAT_MINUTES", 5)))


def email_alerts_enabled() -> bool:
    return bool(SMTP_HOST and ALERT_TO and ALERT_FROM)


def ws_public_url() -> str:
    if PUBLIC_URL.startswith("https://"):
        return "wss://" + PUBLIC_URL[len("https://"):]
    return "ws://" + PUBLIC_URL[len("http://"):]


def ensure_dirs() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    TRANSCRIPT_DIR.mkdir(parents=True, exist_ok=True)
    ARCHIVE_DIR.mkdir(parents=True, exist_ok=True)


# Set when load_secret() had to mint a brand-new key (i.e. the file was absent).
# Startup uses this to refuse booting against an existing encrypted vault with a
# fresh key, which would silently make every stored secret undecryptable.
secret_was_generated = False


def load_secret() -> bytes:
    """Cookie-signing / crypto secret, generated once and kept in data/."""
    global secret_was_generated
    ensure_dirs()
    path = DATA_DIR / "secret"
    if path.exists():
        return path.read_bytes()
    secret = secrets.token_bytes(32)
    path.write_bytes(secret)
    path.chmod(0o600)
    secret_was_generated = True
    return secret
