"""WebTerm gateway entrypoint."""

import asyncio
import logging
import re
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from urllib.parse import urlparse

from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.staticfiles import StaticFiles

# Formatul jurnalului (text | json) ÎNAINTEA oricărui modul al aplicaţiei: `config` şi celelalte
# scriu avertismente chiar la import, iar într-un boot JSON şi acelea trebuie să iasă în JSON.
# O valoare invalidă opreşte aici procesul (SystemExit 2), înainte să servească ceva.
from . import logfmt
logfmt.configure()

from .errors import ApiError  # noqa: E402  (după logfmt.configure, intenţionat)
from . import (api, audit, authz, backup_api, bootkeys, bootstrap, certmon, config, conntypes, core, ctlsock, db, edgeguard, edgelists, edgemtls,
               deploy_keys_api, docker_api, email_alerts, files_api, forward_api, fwddomain, health,
               hosts_api, idlesess, launch, launch_api, mqtt_api, mqttevents, mqtthold, mqttlink, oidc_api, scim, security, services_api, share_api,
               shares, signing, ssomap, syshealth, tokenexpiry, txhub, webauthn_api)

log = logging.getLogger("webterm")

_JANITOR_INTERVAL = 24 * 3600      # curățare arhivă o dată pe zi




async def _warn_if_insecure_forwards() -> None:
    """F-08: pe http://, `COOKIE_NAME` pierde prefixul `__Host-`, iar un cookie fără el poate
    fi scris de pe un subdomeniu cu `domain=.exemplu.com`. Cu forward-urile pornite, asta
    înseamnă că o pagină de echipament poate INJECTA o sesiune în originea aplicaţiei —
    fixare de sesiune. Nu refuzăm pornirea (o instalare de laborator pe IP e legitimă), dar
    o spunem tare: tăcerea aici e cea care lasă pe cineva să creadă că e în regulă."""
    if config.PUBLIC_URL.startswith("http://") and fwddomain.forward_domain():
        log.error(
            "INSECURE: WEBTERM_PUBLIC_URL is http:// while port-forwarding is configured. "
            "Without https the session cookie loses its __Host- prefix, so a forwarded page "
            "on a subdomain can write a cookie into the app origin (session fixation). "
            "Use https, or disable forwarding.")


async def _warn_if_sso_ungated() -> None:
    """SSO activ dar fără `WEBTERM_OIDC_ALLOWED_GROUPS`: WebTerm nu re-verifică grupul, deci
    controlul „cine intră" cade ÎN ÎNTREGIME pe IdP. Dacă acolo aplicaţia nu e legată de un grup
    (ex. binding-ul `wt-access` pe care-l face provision.py) ŞI IdP-ul permite auto-înregistrare,
    oricine se poate provisiona ca admin. Nu refuzăm pornirea (gating-ul în IdP e un design
    valid, cel implicit al nostru), dar o spunem tare."""
    if config.OIDC_ENABLED and not config.OIDC_ALLOWED_GROUPS:
        log.warning(
            "SSO is on but WEBTERM_OIDC_ALLOWED_GROUPS is empty: WebTerm does not re-check the "
            "group, so access control relies ENTIRELY on your IdP. Make sure the EverShell "
            "application is bound to a group there (provision.sh binds `wt-access`), or set "
            "WEBTERM_OIDC_ALLOWED_GROUPS — otherwise anyone the IdP admits becomes a full admin.")


async def _warn_if_signing_locked() -> None:
    """Cheie de semnare blocată + agenţi în urmă → alertă (throttled la 12h).

    Punctul roşu din UI ajută pe cineva care se uită la UI. Dar upgrade-urile se dau din cron
    sau de la distanţă, iar flota rămâne tăcut pe o versiune veche. Alertăm doar dacă există
    şi consecinţă (agenţi efectiv în urmă), nu doar pentru că o cheie e blocată."""
    if not (signing.key_exists() and not signing.is_loaded()):
        return
    expected = core.agent_expected().get("version")
    if not expected:
        return
    row = await db.fetchone(
        "SELECT COUNT(*) AS c FROM hosts WHERE " + conntypes.SQL_IS_AGENT +
        " AND agent_version IS NOT NULL AND agent_version < ?", expected)
    if row and row["c"]:
        email_alerts.notify_signing_locked(row["c"])


async def _janitor() -> None:
    """Șterge periodic transcripturile arhivate mai vechi de retenție."""
    while True:
        await _janitor_once()
        await asyncio.sleep(_JANITOR_INTERVAL)


async def _janitor_once() -> list:
    """One janitor pass. 3.6.8: each step on its own — one failing step no longer skips the
    others (an exception in the archive step used to skip the audit retention too) — and the
    outcome is RECORDED (`syshealth.janitor_report`): System health shows a janitor that fails or
    stopped running, where before there was only a log line nobody read."""
    errors = []

    async def step(name, coro_fn):
        try:
            return await coro_fn()
        except Exception:
            log.exception("the janitor failed at %s", name)
            errors.append(name)
            return None

    archived = await step("archive", core.archive_closed_transcripts)
    # 3.8 PR6c: cu înregistrările criptate active, retenţia e pe `archived_at` (txhub, fără
    # tombstone); altfel calea 3.7, neschimbată
    removed = await step("purge", lambda: txhub.purge_archived() if txhub.active()
                         else asyncio.to_thread(core.purge_archive))
    await step("audit", audit.prune)             # aceeași fereastră de retenție ca arhiva
    await step("signing", _warn_if_signing_locked)
    await step("forwards", _warn_if_insecure_forwards)
    await step("sso", _warn_if_sso_ungated)
    await step("launch", launch.sweep_jti)       # jti-urile lansării semnate, după expirare
    await step("tokens", tokenexpiry.check)       # 3.13: tokenuri de automatizare care expiră (14 / 3 zile)
    if archived:
        log.info("janitor: archived %d transcripts of sessions closed >%d days ago",
                 archived, config.CLOSED_ARCHIVE_DAYS)
    if removed:
        log.info("janitor: deleted %d archived transcripts (>%d days)",
                 removed, config.ARCHIVE_RETENTION_DAYS)
    try:
        await syshealth.janitor_report(errors)
    except Exception:
        log.exception("the janitor could not record its outcome")
    return errors


_REAPER_INTERVAL = 60.0        # cât de des verificăm liveness-ul sesiunilor
_REAPER_GRACE = 180.0          # nu reapa în primele ~3 min după pornire: lasă agenții
                               # să reconecteze (heartbeat proaspăt) și reconcile() să ruleze


async def _session_reaper() -> None:
    """Reconciliază starea 'live' din DB cu realitatea backendului: sesiuni fantomă
    (telnet fără sursă, shell de pe hosturi offline) → 'lost'. Vezi
    core.sweep_stale_sessions. Grație de pornire ca să nu marcheze prematur sesiuni ale
    unui agent care tocmai reconectează."""
    await asyncio.sleep(_REAPER_GRACE)
    while True:
        try:
            await core.sweep_stale_sessions()
            await core.sweep_ephemeral_hosts()   # „conectează o dată": şterge ţintele moarte
            await core.prune_split_views()       # 3.6.12: panourile sesiunilor dispărute (GET nu mai scrie)
            await core.prune_agent_events()      # retenţie 7 zile pe jurnalul de conexiune agent
            await core.purge_pending_ssh_keys()  # chei generate în Add host şi nefolosite (~1h)
            await core.sweep_hosts_offline()     # alertă la host căzut / revenit
            # 3.6.8: discul gateway-ului e acum check-ul `gateway.disk` din System health (la 30 s,
            # avertisment la WEBTERM_DISK_WARN_PCT, critic la WEBTERM_DISK_CRIT_PCT)
            await authz.poll_external_epoch()    # legături schimbate din `python3 -m app.admin`
            # 3.6.10: legăturile temporare expirate — accesul s-a terminat deja la citire; aici
            # doar le ştergem, cu audit, epocă nouă şi retragerea accesului derivat
            await api.sweep_expired_bindings()
            # 3.9.1 (L1): linkuri live fără dispozitiv valid (vechi, dinainte de 3.9.1, sau cu dispozitivul
            # încheiat) — revocate de tot, ca inventarul să nu le mai arate active
            await shares.sweep_dead_live_links()
        except Exception:
            log.exception("the session reaper failed")
        await asyncio.sleep(_REAPER_INTERVAL)


_IDLE_LOCK_INTERVAL = 15.0     # cât de des verificăm idle-lock-ul (host cu 2FA)


async def _idle_lock_sweep() -> None:
    """Blochează sesiunile 2FA idle > prag (output suprimat + input refuzat până la passkey).
    Vezi core.sweep_idle_locks. Cadenţă mică → lock la max ~15s după atingerea pragului."""
    while True:
        try:
            await core.sweep_idle_locks()
        except Exception:
            log.exception("the idle-lock sweep failed")
        try:
            # plafonul absolut de step-up (60 min de la factor) pe terminalele 2FA în uz — aceeaşi
            # cadenţă de 15 s, deci un terminal expirat se blochează la cel mult ~15 s după plafon
            await core.sweep_stepup_caps()
        except Exception:
            log.exception("the step-up cap sweep failed")
        await asyncio.sleep(_IDLE_LOCK_INTERVAL)

async def _idle_session_sweep() -> None:
    """Igiena sesiunilor inactive (3.7.1, idlesess.py): la ~10 min persistă activitatea, notifică
    sesiunile nefolosite şi, dacă instanţa a pornit-o, le închide pe cele notificate după grație.
    Pauză la pornire: reconcilierea agenţilor re-ataşează întâi hub-urile (fără ele nu vedem output-ul)."""
    await asyncio.sleep(idlesess.SWEEP_STARTUP_GRACE)
    while True:
        try:
            stats = await idlesess.sweep()
            if stats["notified"] or stats["closed"]:
                log.info("idle sessions: %d notified, %d closed", stats["notified"], stats["closed"])
        except Exception:
            log.exception("the idle-session sweep failed")
        await asyncio.sleep(idlesess.SWEEP_INTERVAL)


FRONTEND_DIST = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"

# App-level so the headers travel with any deployment (Docker+Caddy or bare
# uvicorn). HSTS is left to the TLS terminator (Caddy) since it's https-only.
CSP = (
    "default-src 'self'; "
    "connect-src 'self'; "                 # 'self' acoperă și WS same-origin (ws/wss) pe
                                           # browsere moderne; wildcardul ws:/wss: permitea
                                           # exfiltrare WS către orice host la un XSS. e2e-ul
                                           # din CI deschide o sesiune WS reală → verifică.
    "img-src 'self' data:; "
    "style-src 'self' 'unsafe-inline'; "   # xterm sets inline element styles
    "script-src 'self' 'wasm-unsafe-eval'; "   # WASM pt. addon-ul de imagini (sixel); NU permite eval()
    "font-src 'self' data:; "
    "base-uri 'none'; object-src 'none'; frame-ancestors 'none'; "
    # audit 2026-11-29 (Low): fără `form-action`, un <form> injectat (HTML în ceva randat) putea
    # trimite oriunde; aplicaţia nu postează formulare spre alte origini (OIDC pleacă prin GET)
    "form-action 'self'"
)


_BACKUP_TICK = 3600.0          # verificăm o dată pe oră dacă e timpul de un backup programat
_BACKUP_BOOT_DELAY = 60.0      # prima verificare la scurt timp DUPĂ boot, nu după un tick întreg


async def _scheduled_backup() -> None:
    """Backup automat (off/daily/weekly), scris necriptat în data/backups/ (serverul are
    oricum cheia). Retenție 7 zile. Logica (scadenţă faţă de ultimul backup REUŞIT, gardă de
    suprapunere, `backup_last_error`, alertă) stă în `backup_api.scheduled_backup_tick`.

    De ce prima verificare e la 60 s şi nu la 1 h: cu `sleep(TICK)` la ÎNCEPUTUL buclei, un
    gateway care reporneşte mai des decât o oră (crash-loop, health-gate la deploy, upgrade-uri
    dese) nu ajungea NICIODATĂ la verificare → zero backup-uri şi zero alerte (audit G-13).
    Scadenţa e calculată faţă de ultimul succes, deci o rulare pierdută se recuperează la
    primul tick (catch-up), nu la următoarea oră fixă."""
    await asyncio.sleep(_BACKUP_BOOT_DELAY)
    while True:
        try:
            await backup_api.scheduled_backup_tick()
        except Exception:
            log.exception("the scheduled backup tick failed")
        await asyncio.sleep(_BACKUP_TICK)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # 3.8 (ENCRYPTION-AT-REST.md §12.9 Wiring checklist): cheile ÎNAINTEA oricărei scrieri în
    # DATA_DIR. bootkeys.prepare() ia lock-ul procesului, inventariază volumul, verifică sursa
    # cheii şi abia apoi aplică un restore din staging (sub lock), migrează un volum 3.7 când i
    # s-a dat o cheie şi încarcă seiful. Un volum 3.7 fără cheie configurată porneşte EXACT ca
    # înainte (starea legacy, nimic scris în afară de `.lock` şi `.maint.lock`).
    # M3: `.maint.lock` (exclusiv) rămâne luat până după db.connect(): comenzile admin doar-DB
    # (lacăt partajat, fără `.lock`) nu rulează în timpul restore-ului, migrării sau schemei.
    # INV-14 (docs/design/INVARIANTS.md): o cheie lipsă/greşită/divergentă opreşte boot-ul aici,
    # înainte de clean-up, restore, schemă şi orice scriitor.
    try:
        bootkeys.prepare(hold_maintenance=True)
    except Exception as e:
        # O linie clară (cod + nume, niciodată material de cheie), apoi ieşire cu cod ≠ 0: uvicorn
        # opreşte procesul când lifespan-ul eşuează. Un restore PORNIT dar neterminat rămâne în
        # staging/jurnal şi se reia la repornire; nu servim niciodată o stare pe jumătate.
        log.critical(bootkeys.describe_refusal(e))
        raise RuntimeError("boot refused (see the line above)") from None
    config.ensure_dirs()
    # temporarele unui plafon de transcript întrerupt (crash/oprire în timpul copierii off-loop):
    # originalele sunt intacte, temporarele sunt doar spaţiu ocupat
    core.cleanup_cap_temps()
    await db.connect()
    bootkeys.end_maintenance()
    # 3.8 (ENCRYPTION-AT-REST.md §12.11 PR5/PR6): înregistrările criptate — oprite implicit. Cu
    # flag-ul oprit şi înregistrări criptate pe volum → refuz (nu le citim drept absente); pornit
    # pe un volum care nu e de test → refuz. Crash recovery ÎNAINTE de reconcile şi de orice hub.
    try:
        await txhub.boot(bootkeys.protected_keyring())
    except txhub.BootRefused as e:
        log.critical("boot refused: %s", e)
        await db.close()
        raise RuntimeError("boot refused (see the line above)") from None
    if txhub.active():
        # PR6c (§12.11.3): socket-ul de control pentru `hostops backup --live`, după crash recovery,
        # înainte ca rutele să servească. Indisponibil → alarmă; backup-ul live al hostului e refuzat
        await ctlsock.start()
    # Instalare NOUĂ → cheie proprie din prima secundă. Sursa publică a agentului are încorporată
    # cheia MENTAINERULUI; fără o cheie de deployment, fiecare instalare din lume ar împărţi
    # aceeaşi ancoră de încredere pentru update-uri, iar o scurgere a acelei chei ar însemna cod
    # arbitrar pe toate flotele. O generăm automat DOAR cât timp nu e înrolat niciun host: după
    # aceea agenţii au deja alt pubkey încorporat şi ar refuza (corect) update-urile semnate cu
    # cheia nouă, iar reparaţia e reinstalarea fiecărui agent — deci rotaţia rămâne o decizie
    # explicită a operatorului, semnalată în UI prin `signing_missing`.
    if not signing.key_exists():
        has_hosts = bool(await db.fetchone("SELECT 1 FROM hosts LIMIT 1"))
        if not config.SIGNING_AUTOGEN:
            log.info("no fleet signing key and WEBTERM_SIGNING_AUTOGEN=0: not generating one "
                     "(agents keep the key embedded at build time)")
        elif not signing.should_autogenerate(has_hosts):
            log.warning("no fleet signing key, but hosts are already enrolled: "
                        "the agents use the maintainer's key. Generating one now would then require "
                        "reinstalling every agent — see Settings → Access & automation")
        else:
            try:
                pub = await asyncio.to_thread(signing.generate, None)
                log.info("fleet signing key generated automatically (new install): %s", pub)
            except Exception:
                log.exception("automatic generation of the signing key failed — the agents will "
                              "stay on the maintainer's key")
    # Cheia de semnare a flotei, dacă e stocată FĂRĂ parolă, se încarcă la pornire.
    # Altfel `signing.load()` era chemat doar din endpoint-ul de deblocare, deci după orice
    # repornire (adică după fiecare upgrade) auto-update-ul agenţilor rămânea mort până
    # apăsa cineva un buton — fără niciun semnal, fiindcă UI-ul marchează „blocată" doar
    # cheile CRIPTATE. O cheie fără parolă nu are ce debloca: e disponibilă, deci o folosim.
    # Cheile criptate rămân blocate până la deblocare manuală — ăsta e chiar rostul lor.
    if signing.key_exists() and not signing.is_encrypted():
        if await asyncio.to_thread(signing.load, None):
            log.info("the fleet signing key (no passphrase) is loaded — agents can update")
        else:
            log.warning("the fleet signing key exists but could not be loaded — "
                        "agents will NOT be able to update")
    elif signing.key_exists():
        log.warning("the fleet signing key is ENCRYPTED and locked — agent auto-update "
                    "is paused until you unlock it in Settings → Access & automation")
    # 3.13: primul Owner din mediu, ÎNAINTEA tokenului de setup şi înainte să servim ceva —
    # cu bootstrap-ul configurat, pagina de setup nu se deschide niciodată pentru altcineva.
    try:
        await bootstrap.apply()
    except bootstrap.Refused as e:
        log.critical("boot refused: bootstrap: %s", e)
        await db.close()
        raise RuntimeError("boot refused (see the line above)") from None
    await api.init_setup_token()
    await fwddomain.load_forward_domain()           # domeniul de forward configurabil din Settings
    await api.seed_default_snippets()          # snippet-uri de transfer gata făcute (o singură dată)
    await core.reconcile_telnet_on_start()     # sesiunile telnet nu supraviețuiesc restartului → lost
    # 3.6.5: mapările SSO din WEBTERM_OIDC_ROLE_MAP (source='config') = exact ce scrie în .env,
    # DOAR la pornire. Nu aruncă: o intrare greşită e sărită (nu acordă nimic), cu jurnal + audit.
    if config.OIDC_ROLE_MAP.strip() or await db.fetchone(
            "SELECT 1 FROM oidc_group_roles WHERE source='config' LIMIT 1"):
        await ssomap.reconcile_config()
    if config.OIDC_SSO_ONLY:
        log.info("WEBTERM_OIDC_SSO_ONLY=1: SSO-only accounts sign in through SSO only")
    if config.OIDC_SESSION_MAX_HOURS:
        log.info("WEBTERM_OIDC_SESSION_MAX_HOURS=%g: web sessions of SSO accounts end after "
                 "%g h", config.OIDC_SESSION_MAX_HOURS, config.OIDC_SESSION_MAX_HOURS)
    janitor = asyncio.create_task(_janitor())
    reaper = asyncio.create_task(_session_reaper())   # reconciliere liveness sesiuni 'live'
    idlelock = asyncio.create_task(_idle_lock_sweep())  # blocare terminal idle pe host 2FA
    # 3.9.1 (M4): marcajele `app.admin unlock-login`, citite periodic — porţile de login nu ating DB-ul
    unlockt = asyncio.create_task(security.unlock_marker_loop())
    idlesesst = asyncio.create_task(_idle_session_sweep())  # 3.7.1: sesiuni nefolosite de zile
    lagmon = asyncio.create_task(health.loop_lag_monitor())   # sănătatea gateway-ului
    backupt = asyncio.create_task(_scheduled_backup())        # backup-uri programate (off/daily/weekly)
    # 3.6.7: the TLS certificate Traefik serves (read-only handshake; alerts before expiry)
    certt = asyncio.create_task(certmon.loop(fwddomain.forward_domain))
    # 3.6.8: System health (every check, alerting on transitions) + the optional dead-man switch
    healtht = asyncio.create_task(syshealth.loop())
    heartbeatt = asyncio.create_task(syshealth.heartbeat_loop())
    # 3.6.38: episoadele de handshake de agent refuzat (contoarele lui Traefik + refuzurile gateway-ului)
    edget = asyncio.create_task(edgeguard.loop())
    # 3.6.38: listele allow/deny pentru Traefik
    listst = asyncio.create_task(edgelists.loop())
    # 3.7.0: CA-ul agenţilor + configuraţia mTLS pentru Traefik
    await edgemtls.startup()      # CA + secret + fişier ÎNAINTE să acceptăm agenţi
    mtlst = asyncio.create_task(edgemtls.loop())
    # 3.9 (EVENT-PUBLISHING.md §12.1): oprirea publicării MQTT după un restore / o mutare se derivă
    # ACUM — după cheile INV-14, după aplicarea restore-ului şi db.connect() — apoi scriitorul FULL şi
    # supervizorul. INV-15 (docs/design/INVARIANTS.md): până la derive() poarta refuză orice conexiune.
    await mqtthold.derive()
    try:
        await mqtthold.WRITER.open()
    except Exception as e:                     # noqa: BLE001 — fără scriitor: nicio decizie, nicio conexiune nouă
        log.error("mqtt: the dedicated writer could not be opened (%s)", type(e).__name__)
    # faza 2: cache-ul autorităţii snapshot-ului (la pornire, la 10 min, la cerere) şi prima citire a
    # înregistrărilor de backup (§6.1: „read at startup and after each run”)
    await mqttevents.start()
    try:
        await backup_api.observe_backup_records()
    except Exception as e:                     # noqa: BLE001 — familia rămâne unknown până la tick
        log.error("mqtt: the backup records could not be observed (%s)", type(e).__name__)
    await mqttlink.LINK.start()
    yield
    await audit.flush_on_shutdown()    # refuzurile numărate doar în memorie nu se pierd la restart
    await mqttlink.LINK.stop()    # oprire curată: offline + PUBACK, altfel DISCONNECT 0x04 (Will)
    await mqttevents.stop()
    await mqtthold.WRITER.close()
    await ctlsock.stop()
    await txhub.shutdown()        # no-op când înregistrările criptate sunt oprite
    listst.cancel()
    mtlst.cancel()
    edget.cancel()
    healtht.cancel()
    heartbeatt.cancel()
    certt.cancel()
    janitor.cancel()
    reaper.cancel()
    idlelock.cancel()
    unlockt.cancel()
    idlesesst.cancel()
    lagmon.cancel()
    backupt.cancel()
    await db.close()


# `/docs`, `/redoc` şi `/openapi.json` sunt PUBLICE la FastAPI implicit, iar aici asta
# însemna 98 de căi cu tot cu scheme de request, servite oricui, fără cont. Nu e o gaură
# (rutele rămân păzite), dar e o hartă completă a suprafeţei de atac oferită gratis pe un
# produs care e root-shell pe o flotă — şi nu apărea în niciun test, fiindcă rutele nu sunt
# într-un router al nostru. Le stingem: schema se generează oricând local, din cod.
app = FastAPI(title="EverShell", lifespan=lifespan,
              docs_url=None, redoc_url=None, openapi_url=None)


# ── Plafon de mărime pentru corpul cererilor ─────────────────────────────────────────────────────
# FastAPI citeşte şi parsează corpul ÎNAINTE de dependenţe, deci înainte de autentificare: fără un
# plafon, oricine (şi neautentificat) putea trimite zeci de MB oricărei rute JSON şi serverul le
# ţinea în memorie până la „401". Doar `/api/login` avea plafon propriu (4 KiB). Aici e unul
# general, numărat pe octeţii care CURG (`Content-Length` poate lipsi sau minţi).
# Rutele care primesc fişiere îşi citesc singure fluxul, cu plafonul lor, şi sunt lăsate în pace.
# Cererile de forward (subdomenii) nu ajung aici: middleware-ul de forward le serveşte mai în afară.
BODY_MAX_DEFAULT = 1024 * 1024              # o cerere JSON obişnuită are sub 10 KiB
# importul îşi citeşte corpul în handler, DUPĂ autentificare; aici e doar tavanul lui
BODY_MAX_BY_PATH = {"/api/hosts/import": api.HOSTS_IMPORT_BODY_MAX}
# `[0-9]` şi `\Z`, nu `\d` şi `$`: `\d` acceptă cifre Unicode, `$` şi un „\n" la coadă
_BODY_OWN_CAP = re.compile(
    r"\A/(?:api/hosts/[0-9]+/fs/upload|api/backup/restore|api/backup/verify)\Z|\A/scim/")


class BodyCapMiddleware:
    def __init__(self, inner):
        self.inner = inner

    async def __call__(self, scope, receive, send):
        if (scope["type"] != "http" or scope.get("method") in ("GET", "HEAD", "OPTIONS")
                or _BODY_OWN_CAP.search(scope.get("path") or "")):
            return await self.inner(scope, receive, send)
        cap = BODY_MAX_BY_PATH.get(scope.get("path") or "", BODY_MAX_DEFAULT)
        for name, value in scope.get("headers") or ():
            if name == b"content-length":
                # declarat peste plafon: refuzat fără să citim nimic
                if value.isdigit() and (len(value) > 12 or int(value) > cap):
                    return await self._refuse(send)
        seen = 0

        async def capped_receive():
            nonlocal seen
            msg = await receive()
            if msg["type"] == "http.request":
                seen += len(msg.get("body") or b"")
                if seen > cap:
                    # tradusă în 413 de handler-ul de ApiError, care e mai în interior decât noi
                    # (şi când corpul îl citeşte FastAPI, şi când îl citeşte handler-ul rutei)
                    raise ApiError(413, "req.tooLarge", "request body too large")
            return msg

        await self.inner(scope, capped_receive, send)

    @staticmethod
    async def _refuse(send):
        body = b'{"detail":"request body too large","code":"req.tooLarge"}'
        await send({"type": "http.response.start", "status": 413,
                    "headers": [(b"content-type", b"application/json"),
                                (b"content-length", str(len(body)).encode()),
                                (b"x-webterm-error", b"req.tooLarge"), (b"connection", b"close")]})
        await send({"type": "http.response.body", "body": body})


# primul adăugat = cel mai din interior (lângă router): tot ce e înregistrat mai jos îl înfăşoară
app.add_middleware(BodyCapMiddleware)


@app.exception_handler(ApiError)
async def _api_error_handler(request: Request, exc: ApiError):
    # Handlerul implicit al FastAPI scrie doar `{"detail": ...}` — codul ajungea DOAR în antet.
    # curl/scripturile/tokenurile de automatizare nu citesc antete, deci pentru ele codul stabil
    # nu exista. Îl punem şi în corp (+ `vars`), cu antetele neschimbate; `detail` rămâne acelaşi.
    body = {"detail": exc.detail, "code": exc.code}
    if exc.vars:
        body["vars"] = exc.vars
    return JSONResponse(body, status_code=exc.status_code, headers=exc.headers)


@app.exception_handler(db.IntOutOfRange)
async def _int_out_of_range_handler(request: Request, exc: db.IntOutOfRange):
    # Un număr din cerere (id în cale, parametru, câmp din corp) care nu încape în 64 de biţi: e o
    # cerere greşită, nu o eroare a serverului. Până la 3.11.2 ajungea la SQLite şi răspundea 500.
    err = ApiError(400, "request.numberOutOfRange", "a number in the request is too large")
    return JSONResponse({"detail": err.detail, "code": err.code}, status_code=400)


@app.exception_handler(scim.ScimError)
async def _scim_error_handler(request: Request, exc: scim.ScimError):
    # 3.6.11: SCIM clients (the IdP) expect the SCIM error schema, not our {detail, code}
    return scim.error_response(exc)


_AUDIT_METHODS = ("POST", "PUT", "PATCH", "DELETE")


@app.middleware("http")
async def no_credentials_in_url(request: Request, call_next):
    # Parola / codul TOTP / grantul de step-up în query string ajung în jurnalele de acces ale
    # proxy-urilor. O singură poartă pentru TOATE rutele /api/, nu câte un if pe rută: o rută nouă
    # care uită regula e prinsă aici, iar `tests/no_creds_in_url_test.py` interzice semnăturile.
    # Înregistrat ÎNAINTEA lui `audit_log` (deci în interiorul lui), ca refuzul să apară în jurnal
    # (doar calea, fără query); `forward_router` rămâne în exterior, deci aplicaţiile de pe
    # subdomeniile de forward (ex. Grafana, cu propriul /api/) nu trec pe aici.
    try:
        security.refuse_credentials_in_url(request)
        security.refuse_cross_site_auth(request)      # audit 2026-11-29 #8
    except ApiError as e:
        return await _api_error_handler(request, e)
    return await call_next(request)


@app.middleware("http")
async def audit_log(request: Request, call_next):
    # Cel mai INTERIOR middleware după `no_credentials_in_url`: cererile către subdomeniile de
    # forward sunt scurtcircuitate mai sus de `forward_router`, deci aplicația de pe host
    # nu ne umple jurnalul cu propriile ei /api/*.
    resp = await call_next(request)
    # Metodele care SCHIMBĂ ceva, plus citirile care SCOT DATE (transcript, download, preview,
    # jurnal de agent). Doar-mutaţiile lăsau exfiltrarea invizibilă — exact scenariul pentru
    # care există jurnalul: „mi-a fost furat cookie-ul, ce a scos de aici?".
    path = request.url.path
    if not path.startswith("/api/"):
        return resp
    if request.method not in _AUDIT_METHODS and not (
            request.method == "GET" and audit.audited_read(path)):
        return resp
    try:
        actor = getattr(request.state, "audit_actor", "")
        # 3.6 (§A.6.9): atribuirea pe ID, nu doar pe email — `authz.perm` pune principalul pe
        # cerere (cont sau token → creatorul lui) şi hostul rutei, deci jurnalul răspunde la „cine,
        # pe ce host, prin ce canal" fără a re-deriva nimic din cale.
        principal = getattr(request.state, "principal", None)
        actor_id = principal.user_id if principal is not None else None
        via = principal.via if principal is not None else ""
        if not actor and principal is not None:
            actor = principal.email
        if not actor:
            user = await security.user_for_token(request.cookies.get(security.COOKIE_NAME))
            actor = user["email"] if user else ""
            if user is not None:
                actor_id, via = user["id"], "cookie"
        if not actor:
            # cererile de automatizare poartă Bearer, nu cookie: în jurnal apar ca
            # „token:<nume>", ca să nu pară acţiuni anonime
            tok = await security.api_token_principal(request)
            actor = ("token:" + tok["name"]) if tok else ""
            if tok:
                actor_id, via = tok.get("created_by_id"), "token:%d" % tok["id"]
        await audit.record(time.time(), actor, security.client_ip(request),
                           request.method, request.url.path, resp.status_code,
                           getattr(request.state, "audit_detail", ""),
                           actor_id=actor_id, host_id=getattr(request.state, "audit_host", None),
                           via=via)
    except Exception:                       # noqa: BLE001 — auditul nu rupe cererea
        log.exception("writing the audit log failed")
    return resp


@app.middleware("http")
async def forward_router(request: Request, call_next):
    # Subdomeniile de forward (<slug>.<domeniu>) sunt tratate separat: auth +
    # proxy către serviciul de pe host. Se întorc FĂRĂ CSP-ul WebTerm (care ar
    # bloca app-ul forwardat) și pe origin izolat.
    # NB: `security_headers` e înregistrat DUPĂ acesta, deci ACELA e cel exterior — comentariul
    # de aici susţinea invers. Funcţionează fiindcă `security_headers` sare peste gazdele de
    # forward; cine mută middleware-urile bazându-se pe vechea afirmaţie ar rupe izolarea.
    try:
        resp = await forward_api.route_forward(request)
    except HTTPException as e:
        # Rulăm ca middleware ASGI, deci ÎN AFARA stivei de excepţii a FastAPI: orice
        # `raise HTTPException` din proxy ajungea la handler-ul de erori de server şi ieşea ca
        # „500 Internal Server Error" cu traceback în log. Mesajele scrise anume pentru om —
        # „host-ul e offline", „corp prea mare pentru forward" — nu ajungeau niciodată la el.
        return PlainTextResponse(str(e.detail), status_code=e.status_code)
    if resp is not None:
        return resp
    return await call_next(request)


@app.middleware("http")
async def csrf_guard(request: Request, call_next):
    """Refuză cererile care schimbă ceva şi vin de pe alt origin.

    Până acum singura apărare CSRF pe HTTP era `SameSite=Lax` — iar asta nu apără NIMIC
    aici, fiindcă produsul îşi serveşte deliberat forward-urile pe SUBDOMENII ale propriului
    domeniu, iar subdomeniile sunt *same-site*. Deci o pagină de pe `cam1.term.example.com`
    — un UI de echipament, exact conţinutul pe care restul codului îl tratează ca ostil
    (`telnet.py` îi taie secvenţele OSC) — putea trimite POST-uri cu cookie-ul de sesiune
    către `term.example.com`. Fără să citească răspunsul, dar cu efect: dezinstalare de
    agent, ştergere de host, uitarea credenţialelor SSH, omorârea sesiunilor.

    NU acoperă endpointurile cu body JSON: acelea cer `Content-Type: application/json`, care
    declanşează un preflight CORS pe care noi nu-l onorăm — verificat pe versiunile livrate
    (fastapi 0.139.0 / starlette 1.3.1): un body fără antet, sau cu `text/plain`, întoarce
    422, nu e parsat ca JSON. Un audit extern a susţinut contrariul; testul l-a infirmat.
    Verificarea de mai jos e oricum generală, ca să nu depindem de comportamentul acela.

    `Origin` lipsă = refuz, nu permisiune. Browserele moderne îl trimit mereu la cererile
    care schimbă ceva; aceeaşi poziţie o are deja `_origin_ok` pentru WebSocket. Clienţii
    non-browser (curl, scripturi, CI) nu folosesc cookie-uri, ci `Authorization: Bearer`,
    deci nu trec pe aici — iar cine trimite şi cookie, şi Bearer, primeşte refuz corect."""
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        host = (request.headers.get("host") or "").split(":")[0].lower()
        forwarded = fwddomain.is_forward_host(host, edgemtls.agent_host())
        # Subdomeniile de forward nu sunt API-ul nostru: cererile lor merg la echipament.
        if not forwarded and request.url.path.startswith(("/api/", "/__wtfwd/")):
            # Poarta se aplică DOAR cererilor care poartă o credenţială AMBIENTALĂ — adică
            # un cookie de sesiune, singurul lucru pe care browserul îl ataşează singur.
            # Asta e chiar definiţia CSRF-ului: fără cookie nu există autoritate de furat, iar
            # o cerere care îşi trimite explicit credenţialele (login, setup cu token, Bearer)
            # n-a fost niciodată în pericol. Fără condiţia asta rupeam provisioning-ul scriptat
            # şi orice `curl` de bootstrap — inclusiv propriul nostru E2E, care creează contul
            # cu `fetch` din Node. O apărare care rupe calea de instalare se scoate, nu se
            # tolerează.
            #
            # Rest: un atacator poate încă face un browser NELOGAT să trimită /api/login cu
            # credenţialele LUI (login CSRF). Pe un produs cu un singur administrator asta
            # înseamnă „te trezeşti în contul altuia", vizibil imediat şi fără acces la datele
            # tale — iar preţul blocării ar fi ca niciun script să nu se mai poată autentifica.
            auth = (request.headers.get("authorization") or "").lower()
            has_cookie = bool(request.cookies.get(security.COOKIE_NAME))
            if has_cookie and not auth.startswith("bearer "):
                origin = request.headers.get("origin") or request.headers.get("referer") or ""
                # Acceptăm originea proprie declarată (PUBLIC_URL) SAU chiar gazda pe care a
                # venit cererea. A doua nu slăbeşte nimic — un atacator nu poate alege `Host`,
                # browserul îl completează din URL, deci pagina lui rămâne cu alt `Origin`
                # decât `Host`-ul nostru. Iar dacă cineva chiar face `Host` să fie domeniul
                # LUI (rebinding), cookie-ul nostru nu mai pleacă, deci poarta nici nu se
                # aplică. Fără ramura asta, cine intră pe IP în loc de domeniu — sau pe orice
                # nume alternativ — primea 403 la fiecare scriere. Prins de `fwd-test`, care
                # se conectează pe 127.0.0.1 în timp ce PUBLIC_URL e alt hostname.
                host_hdr = (request.headers.get("host") or "").lower()
                ours = {urlparse(config.PUBLIC_URL).netloc.lower()}
                if host_hdr:
                    ours.add(host_hdr)
                if not origin or urlparse(origin).netloc.lower() not in ours:
                    log.warning("CSRF refused: %s %s origin=%r",
                                request.method, request.url.path, origin or None)
                    return PlainTextResponse("cross-origin request refused", status_code=403)
    return await call_next(request)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    # Răspunsurile de forward (subdomenii <slug>.<domeniu>) sunt ALT origin / altă
    # aplicație — NU le aplicăm CSP-ul/headerele WebTerm. CSP-ul nostru (fără
    # unsafe-inline/unsafe-eval) rupe UI-uri de echipamente (ex. MikroTik Webfig
    # folosește inline scripts + eval). Izolarea rămâne prin subdomeniu + cookie
    # __Host-; echipamentul își aduce propriile headere de securitate.
    host = (request.headers.get("host") or "").split(":")[0].lower()
    if fwddomain.is_forward_host(host, edgemtls.agent_host()):
        # F-08: CSP-ul nostru rupe UI-uri de echipamente, dar ASTEA trei nu rup nimic —
        # niciun UI de router nu are nevoie să fie încadrat de alt site sau să scurgă
        # referrer. Fără ele, o pagină forwardată e „iframe-abilă" de oriunde.
        resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        resp.headers.setdefault("Content-Security-Policy", "frame-ancestors 'self'")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        return resp
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
    resp.headers.setdefault("Content-Security-Policy", CSP)
    # frontend-ul compară versiunea cu cea văzută la pornire; la deploy nou
    # afișează bannerul „Versiune nouă — Reîncarcă" (vezi lib/api.ts).
    #
    # „Doar pe /api/" NU însemna „doar pentru cine e autentificat", deşi asta spunea intenţia:
    # `/api/login` şi `/api/state` sunt publice, deci oricine putea citi versiunea exactă a
    # gateway-ului fără să aibă cont — adică putea potrivi o instalaţie cu un CVE viitor
    # înainte să încerce ceva. Cerem cookie-ul de sesiune: bannerul de versiune îl vede oricum
    # doar cine e logat. Semnalat de un audit extern, 2026-08-09.
    #
    # „Cerem cookie-ul" însemna PREZENŢA lui, nu validitatea: `Cookie: __Host-wt_session=x`
    # inventat de oricine primea versiunea exactă (audit 2026-10-04). Acum sesiunea trebuie să
    # VALIDEZE — `session_valid` e calea ieftină (un SELECT, fără slide de `last_seen`, acelaşi
    # test ca revalidarea WS-urilor). Orice eroare (DB încă neconectat la boot) = neautentificat.
    if request.url.path.startswith("/api/"):
        tok = request.cookies.get(security.COOKIE_NAME)
        try:
            authed = bool(tok) and await security.session_valid(tok)
        except Exception:                      # noqa: BLE001 — antetul e opţional, răspunsul nu
            authed = False
        if authed:
            resp.headers.setdefault("X-Webterm-Version", config.GATEWAY_VERSION)
    # asset-urile au nume cu hash → cache lung; restul (index.html, API) revalidate
    # mereu, ca un deploy nou să apară imediat fără hard-refresh
    if request.url.path.startswith("/assets/"):
        resp.headers.setdefault("Cache-Control", "public, max-age=31536000, immutable")
    elif request.url.path.startswith(("/api/", "/callback", "/__wtfwd/")):
        # audit 2026-11-29 (Low): răspunsurile API / de autentificare poartă date de sesiune,
        # liste de hosturi, transcripturi — `no-cache` le lăsa în cache-ul de disc al browserului
        # (şi al unui proxy), unde rămân după logout. `no-store`: nu se scriu nicăieri.
        resp.headers.setdefault("Cache-Control", "no-store")
    else:
        resp.headers.setdefault("Cache-Control", "no-cache")
    return resp


# WebSocket-urile către subdomeniile de forward: middleware-ul HTTP nu vede scope-ul
# „websocket", deci le prindem la nivel ASGI și le proxy-ăm prin tunel.
class ForwardWSMiddleware:
    def __init__(self, asgi_app):
        self.app = asgi_app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "websocket":
            hdrs = dict(scope.get("headers", []))
            host = hdrs.get(b"host", b"").decode("latin1").split(":")[0].lower()

            # 3.7.0: numele de agenţi (`agents.<domeniu>`, mTLS) e şi el un subdomeniu al domeniului de
            # forward, dar NU e un forward: fără excepţia asta, WebSocket-ul agentului ajungea la un
            # forward inexistent (403) înainte de agent_ws — prins în staging.
            if fwddomain.is_forward_host(host, edgemtls.agent_host()):
                await forward_api.handle_forward_ws(scope, receive, send)
                return
        await self.app(scope, receive, send)


# Nimic nu comprima nimic: nici aplicaţia, nici `Caddyfile`, nici Traefik (care are un singur
# middleware, cel de HSTS). Deci fiecare încărcare la rece căra 904 KB pe sârmă. Măsurat de un
# audit extern cu throttling de browser: 113 ms fără limitare, dar 4,7 s pe Slow-4G şi **18,6 s**
# pe Regular-3G până la prima randare — pentru un produs a cărui promisiune de bază e „îl verifici
# de pe telefon". Compresia dă 3,46× pe calea critică (902 KB → 261 KB).
# Aici, în aplicaţie, nu în proxy: acoperă TOATE căile de deploy (Caddy, Traefik, direct), nu doar
# pe cea configurată azi. `minimum_size` sare peste răspunsurile mici, unde antetele costă mai
# mult decât economisesc.
# `compresslevel=6`, nu 9 (implicit). Starlette comprimă în `send`, adică PE EVENT-LOOP, iar
# middleware-ul prinde fiecare răspuns HTTP — inclusiv descărcările de fişiere şi proxy-ul de
# forward, nu doar bundle-ul SPA pentru care a fost măsurat câştigul. Nivelul 9 pe un fişier de
# sute de MB ar consuma bucla care multiplexează toate terminalele. La 6, raportul pe bundle
# rămâne practic acelaşi (măsurat: 3,5x vs 3,55x) pentru o fracţiune din CPU.
class WsRefusalMiddleware:
    """3.6.38: un WebSocket închis ÎNAINTE de accept (fără sesiune, Origin greşit, rută inexistentă)
    nu lăsa nicio urmă: nici în audit (anonim, omis intenţionat), nici cu adresa clientului (linia
    uvicorn arată IP-ul lui Traefik). Pe 2026-11-19, 498 de reîncercări pe `/api/live/ws` (o rută care
    nici nu e a noastră) au trecut nevăzute. Numărăm doar în memorie (edgeguard, episoade agregate,
    primele două segmente ale căii, niciodată un token). /agent/ws îşi are numărătoarea lui."""

    def __init__(self, asgi_app):
        self.app = asgi_app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "websocket" or scope.get("path") == "/agent/ws":
            await self.app(scope, receive, send)
            return
        state = {"accepted": False, "noted": False}

        async def watch(message):
            t = message.get("type")
            if t == "websocket.accept":
                state["accepted"] = True
            elif t in ("websocket.close", "websocket.http.response.start") and not state["accepted"] \
                    and not state["noted"]:
                state["noted"] = True
                try:
                    from starlette.websockets import WebSocket
                    edgeguard.note_web_refusal("ws_refused", security.client_ip_ws(WebSocket(scope, receive, send)),
                                               scope.get("path", ""))
                except Exception:          # noqa: BLE001 — numărătoarea nu strică niciodată răspunsul
                    pass
            await send(message)

        await self.app(scope, receive, watch)


app.add_middleware(GZipMiddleware, minimum_size=1024, compresslevel=6)
# ForwardWS rămâne cel mai din afară: un WebSocket de forward nu trece prin WsRefusal, deci căile
# aplicaţiilor din forward (care pot conţine nume sau identificatori) nu ajung în System health.
app.add_middleware(WsRefusalMiddleware)
app.add_middleware(ForwardWSMiddleware)


def _access_client_ip(scope) -> str:
    return security.client_ip(Request(scope))


def _access_is_forward(scope) -> bool:
    for k, v in scope.get("headers") or ():
        if k == b"host":
            host = v.decode("latin-1").split(":")[0].lower()
            return fwddomain.is_forward_host(host, edgemtls.agent_host())
    return False


# 3.13: jurnalul de acces structurat există DOAR în modul JSON (în text rămâne `--no-access-log`,
# exact ca înainte). Cel mai din afară, ca durata şi statusul să fie ale răspunsului întreg.
if logfmt.json_mode():
    app.add_middleware(logfmt.AccessLogMiddleware, client_ip=_access_client_ip,
                       is_forward=_access_is_forward)

app.include_router(api.router)
app.include_router(hosts_api.router)
app.include_router(forward_api.router)
app.include_router(backup_api.router)
app.include_router(docker_api.router)
app.include_router(services_api.router)
app.include_router(deploy_keys_api.router)
app.include_router(files_api.router)
app.include_router(share_api.router)
app.include_router(mqtt_api.router)
app.include_router(webauthn_api.router)
app.include_router(oidc_api.router)
app.include_router(launch_api.router)
app.include_router(scim.router)

def spa_reserved(path: str) -> bool:
    """Prefixes that belong to the API, the agent and the installer endpoints: an unknown path under
    them is a 404, never the SPA page with 200 (clients, install scripts and tests would mistake HTML
    for an answer — e.g. `/agent/python/../../etc/passwd` used to get index.html when the UI was
    built). `install`: an invalid install link answers exactly like an unknown path (api.py
    `_as_unknown_path`), and `curl … | sh` must never receive the HTML page as a script."""
    p = path.lstrip("/")
    return any(p == pre or p.startswith(pre + "/") for pre in ("api", "agent", "scim", "install"))


if FRONTEND_DIST.exists():
    app.mount("/assets", StaticFiles(directory=FRONTEND_DIST / "assets"), name="assets")
    _DIST = FRONTEND_DIST.resolve()

    @app.get("/{path:path}", include_in_schema=False)
    async def spa(path: str):
        # resolve and contain: '..' segments must not escape the dist dir
        # (raw ASGI clients don't normalize the path for us)
        # an unknown /api/* or /agent/* route is a 404, not the SPA page with 200 (clients and
        # tests would mistake HTML for a response)
        if spa_reserved(path):
            raise HTTPException(404, "Not Found")
        # un octet NUL sau un segment mai lung decât acceptă sistemul de fişiere ridică
        # ValueError / OSError din `resolve()` / `is_file()`: fără `try`, un vizitator neautentificat
        # primea 500. Nu există un asemenea fişier, deci răspunsul e pagina aplicaţiei, ca pentru
        # orice altă cale necunoscută.
        try:
            target = (_DIST / path).resolve()
            if path and target.is_file() and target.is_relative_to(_DIST):
                return FileResponse(target)
        except (ValueError, OSError):
            pass
        return FileResponse(_DIST / "index.html")
