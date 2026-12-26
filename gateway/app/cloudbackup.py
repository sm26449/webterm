"""Backup off-host către un cloud personal (Google Drive / Dropbox), configurat din UI.

De ce: un backup care stă pe mașina pe care o salvezi nu te apără de pierderea mașinii.
`scripts/backup.sh` acoperă asta pe partea de ops (rclone), dar cere linie de comandă;
aici e varianta la îndemână — te conectezi cu un buton, iar backup-ul programat pleacă
singur în contul tău.

Reguli care NU se negociază:
- **Se urcă doar arhive CRIPTATE.** Snapshot-ul brut conține `data/secret` (cheia seifului,
  deci toate credențialele SSH) și cheia de semnare a flotei. Îl criptăm cu parola ta
  (scrypt→AES-GCM, `backup.encrypt`) ÎNAINTE de upload; fără parolă configurată, refuzăm.
- **Cel mai mic scope posibil.** Drive: `drive.file` — aplicația vede exclusiv fișierele
  pe care le-a creat ea, nu restul Drive-ului. Dropbox: aplicație de tip *App folder*, deci
  scrie doar în `/Apps/<numele-aplicației-tale>`.
- **Secretele stau criptate** cu cheia seifului (ca parolele SSH), niciodată în clar în DB.

Fără dependințe noi: HTTP prin `urllib` (ca `updatecheck.py`), apelat din `asyncio.to_thread`
— providerul e la capătul internetului, nu vrem să blocăm event-loop-ul.
"""

import asyncio
import json
import logging
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from . import backup, backup_dest, config, db, email_alerts, erasure, mqttevents, netnames, security

log = logging.getLogger("webterm")

_TIMEOUT = 30
# Plafon pe TOT upload-ul (snapshot criptat → provider → retenţie). backup_dest are timeout-uri
# per operaţie; aici e plasa de siguranţă pentru providerii OAuth (urllib pe thread) şi pentru
# orice caz neprevăzut: task-ul de backup programat NU trebuie să rămână blocat (audit G-14).
UPLOAD_TOTAL_TIMEOUT = 1800
_UA = "WebTerm/%s" % config.GATEWAY_VERSION

# chei în app_settings (valorile sensibile sunt criptate cu cheia seifului)
K_PROVIDER = "cloud_provider"          # "" | "gdrive" | "dropbox" | "sftp" | "ftps"
K_CLIENT_ID = "cloud_client_id"
K_CLIENT_SECRET = "cloud_client_secret"        # criptat
K_REFRESH = "cloud_refresh_token"              # criptat
K_PASSPHRASE = "cloud_passphrase"              # criptat
K_FOLDER = "cloud_folder"                      # id (Drive) / cale (Dropbox)
K_KEEP = "cloud_keep"                          # câte arhive păstrăm la distanță
K_ACCOUNT = "cloud_account"                    # afișat în UI (email / nume cont)
K_LAST = "cloud_last"                          # JSON: {ts, ok, name, error}
K_LAST_OK = "cloud_last_ok"                     # ts al ultimului upload off-host REUŞIT (vârsta copiei)
K_UPLOAD_FAILS = "cloud_upload_fails"           # eşecuri consecutive pe calea PROGRAMATĂ (pt. alertă)
K_INCLUDE_TX = "cloud_include_tx"
# destinaţii DIRECTE (sftp/ftps): host/port/user/cale + credenţiale criptate + ancoră de încredere
K_HOST = "cloud_host"
K_PORT = "cloud_port"
K_USER = "cloud_user"
K_PATH = "cloud_path"                           # calea pe serverul remote
K_SSH_KEY = "cloud_ssh_key"                    # criptat (SFTP, auth pe cheie)
K_PASSWORD = "cloud_password"                  # criptat (SFTP parolă / FTPS parolă)
K_HOSTKEY = "cloud_hostkey"                     # cheia de host SSH PINUITĂ (publică, TOFU)
K_CA = "cloud_ca"                               # CA/cert PEM pinuit pentru FTPS self-signed (public)

DEFAULT_KEEP = 14
FOLDER_NAME = "WebTerm Backups"


# ── HTTP mic și explicit (stdlib) ───────────────────────────────────────────────

def _request(method: str, url: str, *, headers=None, data=None, form=None, timeout=_TIMEOUT):
    """Întoarce (status, headers, body_bytes). Ridică CloudError pe eșec HTTP, cu textul
    providerului păstrat — mesajele Google/Dropbox spun exact ce lipsește din configurare."""
    h = {"User-Agent": _UA}
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        h["Content-Type"] = "application/x-www-form-urlencoded"
    h.update(headers or {})
    if not url.lower().startswith(("https://", "http://")):   # anti-SSRF: fără file://, gopher://…
        raise ValueError("backup endpoint URL must be http(s)")
    req = urllib.request.Request(url, data=data, headers=h, method=method)  # noqa: S310 — schemă validată mai sus
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        body = e.read()[:800].decode("utf-8", "replace")
        raise CloudError("%s %s: %s" % (e.code, e.reason, body)) from None
    except OSError as e:
        raise CloudError("network: %s" % e) from None


def _json(method: str, url: str, **kw):
    _, _, body = _request(method, url, **kw)
    return json.loads(body or b"{}")


class CloudError(Exception):
    """Eroare de provider, cu mesaj destinat UI-ului (nu stack trace)."""


# ── provideri ───────────────────────────────────────────────────────────────────

class Provider:
    id = ""
    label = ""
    console_url = ""          # de unde își ia userul client id/secret
    app_type = ""             # ce fel de aplicație trebuie creată acolo

    def authorize_url(self, client_id: str, redirect_uri: str, state: str) -> str: ...
    def exchange(self, cid, secret, code, redirect_uri) -> dict: ...
    def refresh(self, cid, secret, refresh_token) -> str: ...
    def account(self, token: str) -> str: ...
    def ensure_folder(self, token: str, current: str) -> str: ...
    def upload(self, token: str, folder: str, name: str, data: bytes) -> None: ...
    def list_files(self, token: str, folder: str) -> list: ...   # [{id, name, ts}] recente întâi
    def delete(self, token: str, file_id: str) -> None: ...


class GoogleDrive(Provider):
    id = "gdrive"
    label = "Google Drive"
    console_url = "https://console.cloud.google.com/apis/credentials"
    app_type = "OAuth client ID → Web application"
    SCOPE = "https://www.googleapis.com/auth/drive.file"

    def authorize_url(self, client_id, redirect_uri, state):
        q = {
            "client_id": client_id, "redirect_uri": redirect_uri, "response_type": "code",
            "scope": self.SCOPE, "state": state,
            # offline + consent: fără ele Google NU dă refresh token la a doua autorizare,
            # iar backup-ul programat ar muri tăcut când expiră access token-ul (1h)
            "access_type": "offline", "prompt": "consent",
            "include_granted_scopes": "true",
        }
        return "https://accounts.google.com/o/oauth2/v2/auth?" + urllib.parse.urlencode(q)

    def exchange(self, cid, secret, code, redirect_uri):
        d = _json("POST", "https://oauth2.googleapis.com/token", form={
            "client_id": cid, "client_secret": secret, "code": code,
            "grant_type": "authorization_code", "redirect_uri": redirect_uri})
        if not d.get("refresh_token"):
            raise CloudError("Google returned no refresh token — reauthorize with "
                             "access_type=offline and prompt=consent")
        return {"refresh": d["refresh_token"], "access": d.get("access_token", "")}

    def refresh(self, cid, secret, refresh_token):
        d = _json("POST", "https://oauth2.googleapis.com/token", form={
            "client_id": cid, "client_secret": secret,
            "refresh_token": refresh_token, "grant_type": "refresh_token"})
        return d["access_token"]

    def account(self, token):
        d = _json("GET", "https://www.googleapis.com/drive/v3/about?fields=user(emailAddress)",
                  headers={"Authorization": "Bearer " + token})
        return (d.get("user") or {}).get("emailAddress", "")

    def ensure_folder(self, token, current):
        auth = {"Authorization": "Bearer " + token}
        if current:
            try:                       # dosarul poate fi șters/mutat la coș din Drive între rulări
                d = _json("GET",
                          "https://www.googleapis.com/drive/v3/files/%s?fields=id,trashed" % current,
                          headers=auth)
                # la coş = invizibil pentru user şi golit automat după 30 de zile: ar însemna
                # backup-uri care „se fac" şi dispar tăcut. Facem unul nou.
                if not d.get("trashed"):
                    return current
            except CloudError:
                pass
        d = _json("POST", "https://www.googleapis.com/drive/v3/files",
                  headers=dict(auth, **{"Content-Type": "application/json"}),
                  data=json.dumps({"name": FOLDER_NAME,
                                   "mimeType": "application/vnd.google-apps.folder"}).encode())
        return d["id"]

    def upload(self, token, folder, name, data):
        # resumable: init (metadate) → PUT (conținut). Multipart e limitat la 5 MB, iar
        # arhivele cresc cu transcripturile — nu vrem să pice tăcut peste un prag.
        st, hdrs, _ = _request(
            "POST", "https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable",
            headers={"Authorization": "Bearer " + token, "Content-Type": "application/json",
                     "X-Upload-Content-Type": "application/octet-stream",
                     "X-Upload-Content-Length": str(len(data))},
            data=json.dumps({"name": name, "parents": [folder]}).encode())
        session = hdrs.get("Location") or hdrs.get("location")
        if not session:
            raise CloudError("Drive did not open the upload session")
        _request("PUT", session, data=data,
                 headers={"Content-Type": "application/octet-stream",
                          "Content-Length": str(len(data))}, timeout=300)

    def list_files(self, token, folder):
        q = urllib.parse.quote("'%s' in parents and trashed=false" % folder)
        d = _json("GET", "https://www.googleapis.com/drive/v3/files"
                         "?q=%s&fields=files(id,name,createdTime)&orderBy=createdTime desc" % q,
                  headers={"Authorization": "Bearer " + token})
        return [{"id": f["id"], "name": f["name"], "ts": f.get("createdTime", "")}
                for f in d.get("files", [])]

    def delete(self, token, file_id):
        _request("DELETE", "https://www.googleapis.com/drive/v3/files/" + file_id,
                 headers={"Authorization": "Bearer " + token})


class Dropbox(Provider):
    id = "dropbox"
    label = "Dropbox"
    console_url = "https://www.dropbox.com/developers/apps"
    app_type = "Scoped access → App folder (files.content.write + files.content.read)"

    def authorize_url(self, client_id, redirect_uri, state):
        q = {"client_id": client_id, "redirect_uri": redirect_uri, "response_type": "code",
             "state": state,
             # offline: altfel Dropbox dă doar un access token de 4h, iar programarea moare
             "token_access_type": "offline"}
        return "https://www.dropbox.com/oauth2/authorize?" + urllib.parse.urlencode(q)

    def exchange(self, cid, secret, code, redirect_uri):
        d = _json("POST", "https://api.dropboxapi.com/oauth2/token", form={
            "client_id": cid, "client_secret": secret, "code": code,
            "grant_type": "authorization_code", "redirect_uri": redirect_uri})
        if not d.get("refresh_token"):
            raise CloudError("Dropbox returned no refresh token (token_access_type=offline)")
        return {"refresh": d["refresh_token"], "access": d.get("access_token", "")}

    def refresh(self, cid, secret, refresh_token):
        d = _json("POST", "https://api.dropboxapi.com/oauth2/token", form={
            "client_id": cid, "client_secret": secret,
            "refresh_token": refresh_token, "grant_type": "refresh_token"})
        return d["access_token"]

    def account(self, token):
        d = _json("POST", "https://api.dropboxapi.com/2/users/get_current_account",
                  headers={"Authorization": "Bearer " + token})
        return (d.get("email") or (d.get("name") or {}).get("display_name") or "")

    def ensure_folder(self, token, current):
        return ""      # aplicație de tip App folder: rădăcina ei E dosarul nostru

    def upload(self, token, folder, name, data):
        arg = json.dumps({"path": "/" + name, "mode": "add", "autorename": True, "mute": True})
        _request("POST", "https://content.dropboxapi.com/2/files/upload", data=data,
                 headers={"Authorization": "Bearer " + token, "Dropbox-API-Arg": arg,
                          "Content-Type": "application/octet-stream"}, timeout=300)

    def list_files(self, token, folder):
        d = _json("POST", "https://api.dropboxapi.com/2/files/list_folder",
                  headers={"Authorization": "Bearer " + token,
                           "Content-Type": "application/json"},
                  data=json.dumps({"path": "", "limit": 200}).encode())
        out = [{"id": e["path_lower"], "name": e["name"],
                "ts": e.get("server_modified", "")}
               for e in d.get("entries", []) if e.get(".tag") == "file"]
        out.sort(key=lambda f: f["ts"], reverse=True)
        return out

    def delete(self, token, file_id):
        _json("POST", "https://api.dropboxapi.com/2/files/delete_v2",
              headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
              data=json.dumps({"path": file_id}).encode())


PROVIDERS = {p.id: p for p in (GoogleDrive(), Dropbox())}


def provider_catalog() -> list:
    """Ce arătăm în UI ca să știe userul ce să creeze la providerul lui."""
    return [{"id": p.id, "label": p.label, "console_url": p.console_url,
             "app_type": p.app_type} for p in PROVIDERS.values()]


def redirect_uri() -> str:
    """Trebuie pusă EXACT așa în consola providerului (Google/Dropbox compară literal)."""
    return config.PUBLIC_URL + "/api/backup/cloud/callback"


# ── configurare (app_settings, secretele criptate cu cheia seifului) ────────────

async def _get(key, default=""):
    row = await db.fetchone("SELECT value FROM app_settings WHERE key=?", key)
    return row["value"] if row and row["value"] is not None else default


async def _set(key, value):
    await db.execute("INSERT INTO app_settings(key, value) VALUES(?,?) "
                     "ON CONFLICT(key) DO UPDATE SET value=excluded.value", key, str(value))


async def _get_secret(key):
    v = await _get(key)
    if not v:
        return ""
    try:
        return security.decrypt_secret(v)
    except Exception:                      # noqa: BLE001 — cheie schimbată / restore parțial
        return ""


async def get_config() -> dict:
    pid = await _get(K_PROVIDER)
    return {
        "provider": pid,
        "client_id": await _get(K_CLIENT_ID),
        "client_secret": await _get_secret(K_CLIENT_SECRET),
        "refresh": await _get_secret(K_REFRESH),
        "passphrase": await _get_secret(K_PASSPHRASE),
        "folder": await _get(K_FOLDER),
        "keep": int(await _get(K_KEEP, str(DEFAULT_KEEP)) or DEFAULT_KEEP),
        "account": await _get(K_ACCOUNT),
        "include_transcripts": (await _get(K_INCLUDE_TX, "0")) == "1",
        # destinaţii directe (sftp/ftps)
        "host": await _get(K_HOST),
        "port": int(await _get(K_PORT, "0") or 0),
        "user": await _get(K_USER),
        "path": await _get(K_PATH),
        "ssh_key": await _get_secret(K_SSH_KEY),
        "password": await _get_secret(K_PASSWORD),
        "hostkey": await _get(K_HOSTKEY),
        "ca": await _get(K_CA),
    }


def _is_direct(provider: str) -> bool:
    return provider in ("sftp", "ftps")


def target_identity(c: dict) -> str:
    """3.9 (EVENT-PUBLISHING.md §7.2): which off-host target a result record (K_LAST) belongs to — a
    hash of provider, host and path (direct) or provider and account (OAuth), never a secret. A
    record of another target is `unknown` in the snapshot."""
    if _is_direct(c.get("provider") or ""):
        return mqttevents.backup_target_identity(c.get("provider"), c.get("host"), c.get("port"), c.get("path"))
    return mqttevents.backup_target_identity(c.get("provider"), c.get("account") or "", 0, "")


def is_connected(c: dict) -> bool:
    if not c.get("provider"):
        return False
    if _is_direct(c["provider"]):
        return bool(c.get("host") and (c.get("ssh_key") or c.get("password")))
    return bool(c.get("refresh"))


async def _direct_cfg(c: dict) -> dict:
    """Config gata de folosit de backup_dest (secretele deja decriptate din seif)."""
    return {"host": c["host"], "port": c["port"] or (22 if c["provider"] == "sftp" else 21),
            "user": c["user"], "path": c["path"], "ssh_key": c["ssh_key"],
            "password": c["password"], "hostkey": c["hostkey"], "ca": c["ca"]}


async def status() -> dict:
    """Ce vede UI-ul — fără niciun secret (nici măcar mascat: nu le trimitem înapoi)."""
    c = await get_config()
    try:
        last = json.loads(await _get(K_LAST, "") or "{}")
    except ValueError:
        last = {}
    direct = _is_direct(c["provider"])
    has_cred = bool(c["ssh_key"] or c["password"])
    return {
        "provider": c["provider"],
        # OAuth: configurat = client id/secret; direct: host/user + o credenţială + host-key (sftp)
        "configured": (bool(c["host"] and c["user"] and has_cred
                            and (c["provider"] == "ftps" or c["hostkey"]))
                       if direct else bool(c["provider"] and c["client_id"] and c["client_secret"])),
        "connected": (bool(c["host"] and has_cred) if direct else bool(c["refresh"])),
        "has_passphrase": bool(c["passphrase"]),
        "account": (("%s@%s" % (c["user"], c["host"])) if direct else c["account"]),
        "keep": c["keep"],
        "include_transcripts": c["include_transcripts"],
        "last": last,
        "last_ok": float(await _get(K_LAST_OK, "0") or 0),   # ts ultimul upload reuşit (vârsta copiei)
        "redirect_uri": redirect_uri(),
        "providers": provider_catalog(),
        # destinaţii directe — pentru prefill în UI (NICIODATĂ secretele: cheia SSH / parola)
        "direct": {"host": c["host"], "port": c["port"], "user": c["user"], "path": c["path"],
                   "has_key": bool(c["ssh_key"]), "has_password": bool(c["password"]),
                   "hostkey": c["hostkey"], "has_ca": bool(c["ca"])},
    }


def _dport(kind: str, port) -> int:
    """Portul efectiv al unei destinaţii directe: 0/gol = implicitul protocolului (ca la conectare)."""
    p = int(port or 0)
    return p or (21 if kind == "ftps" else 22)


async def _wipe_direct() -> None:
    """Credenţialele + ancora de încredere ale destinaţiei directe. Rămase după trecerea pe OAuth,
    reveneau la o destinaţie directă nouă fără să fie cerute din nou (review lot 3, H)."""
    for k in (K_HOST, K_PORT, K_USER, K_PATH, K_SSH_KEY, K_PASSWORD, K_HOSTKEY, K_CA):
        await _set(k, "")


async def save_config(provider: str, client_id: str, client_secret: str,
                      passphrase: str, keep: int, include_transcripts: bool) -> None:
    if provider not in PROVIDERS:
        raise CloudError("provider necunoscut")
    if len(passphrase) < 8:
        raise CloudError("the encryption passphrase must be at least 8 characters")
    async with DEST_LOCK:                  # M3: aceeaşi secţiune cu scrierea finală a unui flux OAuth
        await _save_config_locked(provider, client_id, client_secret, passphrase, keep, include_transcripts)


async def _save_config_locked(provider: str, client_id: str, client_secret: str,
                              passphrase: str, keep: int, include_transcripts: bool) -> None:
    drop_pending_states()                  # L6: reconfigurare = autorizările în aşteptare nu mai valorează
    prev = await get_config()
    if _is_direct(prev["provider"]):
        await _wipe_direct()               # OAuth nu le foloseşte: nu le ţinem pentru mai târziu
    # schimbarea providerului/clientului invalidează autorizarea existentă
    if prev["provider"] != provider or prev["client_id"] != client_id:
        await _set(K_REFRESH, "")
        await _set(K_ACCOUNT, "")
        await _set(K_FOLDER, "")
    await _set(K_PROVIDER, provider)
    await _set(K_CLIENT_ID, client_id.strip())
    if client_secret:                      # gol la salvare = păstrează secretul existent
        await _set(K_CLIENT_SECRET, security.encrypt_secret(client_secret.strip()))
    await _set(K_PASSPHRASE, security.encrypt_secret(passphrase))
    await _set(K_KEEP, max(1, min(365, int(keep))))
    await _set(K_INCLUDE_TX, "1" if include_transcripts else "0")


# INV-01 (docs/design/INVARIANTS.md): secretul unei destinații de backup nu urmează o destinație mutată.
async def save_config_direct(kind: str, host: str, port: int, user: str, path: str,
                             ssh_key: str, password: str, hostkey: str, ca: str,
                             passphrase: str, keep: int, include_transcripts: bool) -> None:
    """Salvează o destinaţie DIRECTĂ (sftp/ftps). Secretele (cheie SSH / parolă) se criptează cu
    seiful; host-key-ul pinuit şi CA-ul sunt publice. Câmpurile de secret goale = păstrează ce e."""
    if kind not in ("sftp", "ftps"):
        raise CloudError("destinaţie necunoscută")
    if len(passphrase) < 8:
        raise CloudError("the encryption passphrase must be at least 8 characters")
    if not host.strip() or not user.strip():
        raise CloudError("host and user are required")
    # A3-1: refuz încă de la salvare (cu mesaj clar), nu abia la primul backup programat
    # Un nume care nu se rezolvă acum se poate salva (salvarea nu conectează nimic); poarta strictă,
    # fail-closed, e la fiecare conectare (backup_dest._check_dest / _ftps_op).
    why = await netnames.dest_refused(host.strip(), _dport(kind, port))
    if why and why != "unresolved":
        raise CloudError("destination refused (%s)" % why)
    async with DEST_LOCK:                  # M3
        await _save_direct_locked(kind, host, port, user, path, ssh_key, password, hostkey, ca,
                                  passphrase, keep, include_transcripts)


async def _save_direct_locked(kind: str, host: str, port: int, user: str, path: str,
                              ssh_key: str, password: str, hostkey: str, ca: str,
                              passphrase: str, keep: int, include_transcripts: bool) -> None:
    drop_pending_states()                  # L6
    # Lot 3 (raport de securitate 2026-11): secretul şi pinul aparţin destinaţiei pentru care au
    # fost salvate. Gol = „păstrează" era corect pe ACEEAŞI destinaţie; mutată pe alt server, parola
    # (sau cheia) veche pleca la noul server la primul backup, iar pinul vechi rămânea al altei maşini.
    # Ţinta veche se citeşte din câmpurile STOCATE, oricare ar fi providerul de acum: un ocol prin
    # OAuth (gdrive) şi înapoi lăsa K_HOST/K_PASSWORD pe loc, dar „providerul vechi" nu mai era
    # direct, deci mutarea nu se vedea (review lot 3, H). Provider ne-direct = ţintă necunoscută.
    old_kind = (await _get(K_PROVIDER)) or ""
    old = (old_kind, ((await _get(K_HOST)) or "").strip().lower(),
           _dport(old_kind, (await _get(K_PORT)) or 0))
    new = (kind, host.strip().lower(), _dport(kind, port))
    moved = not _is_direct(old_kind) or old != new
    if moved and not (password or ssh_key) and ((await _get(K_PASSWORD)) or (await _get(K_SSH_KEY))):
        raise CloudError("the destination changed — enter its password or SSH key again")
    if kind == "sftp":
        prev = await _get(K_HOSTKEY)
        hk = " ".join(hostkey.split()[:2])
        if not hk and (not prev or moved):
            raise CloudError("confirm the server host key first (probe)")
        # şi la o destinaţie MUTATĂ: pinul vechi e al altei maşini — se pinuieşte doar ce a văzut
        # Probe pe noul server (review lot 3, M)
        if hk and (moved or hk != " ".join((prev or "").split()[:2])):
            # o cheie NOUĂ se pinuieşte doar dacă gateway-ul chiar a văzut-o la Probe pe acest
            # server, recent — nu una adusă de client (un MITM ar fi pinuit cheia lui)
            seen = _PROBED.get((host.strip().lower(), _dport("sftp", port)))
            if not seen or seen[0] != hk or time.time() - seen[1] > PROBE_TTL:
                raise CloudError("confirm the server host key with Probe — that key was not seen for this server")
    await _set(K_PROVIDER, kind)
    await _set(K_HOST, host.strip())
    await _set(K_PORT, int(port) if port else 0)
    await _set(K_USER, user.strip())
    await _set(K_PATH, path.strip())
    if ssh_key:                            # gol = păstrează secretul existent
        await _set(K_SSH_KEY, security.encrypt_secret(ssh_key))
        await _set(K_PASSWORD, "")         # metodele sunt exclusive: nu ţinem şi parola veche
    if password:
        await _set(K_PASSWORD, security.encrypt_secret(password))
        await _set(K_SSH_KEY, "")
    if kind == "sftp" and hostkey.strip():
        await _set(K_HOSTKEY, " ".join(hostkey.split()[:2]))
    # CA-ul FTPS: UI-ul spune „gol = păstrează" (settings.direct.caKeep), dar aici se scria
    # necondiţionat, deci orice re-salvare din Settings îl ştergea şi backup-ul spre un server
    # self-signed începea să pice. Ca secretul (INV-01): pe ACEEAŞI destinaţie FTPS, gol =
    # păstrează; mutată (sau trecută pe SFTP), CA-ul vechi era al altui server → se goleşte.
    if ca.strip():
        await _set(K_CA, ca.strip())
    elif moved or kind != "ftps":
        await _set(K_CA, "")
    await _set(K_PASSPHRASE, security.encrypt_secret(passphrase))
    await _set(K_KEEP, max(1, min(365, int(keep))))
    await _set(K_INCLUDE_TX, "1" if include_transcripts else "0")
    # o destinaţie directă nu foloseşte tokenul OAuth — îl golim ca statusul să fie coerent
    await _set(K_REFRESH, "")


# cheile de host VĂZUTE de gateway la Probe: (host, port) → (cheie, moment). Salvarea pinuieşte doar
# una de aici (lot 3): clientul nu poate aduce o cheie proprie. În memorie, ca la /api/hosts/test.
_PROBED: dict = {}
PROBE_TTL = 600


async def probe(host: str, port: int, user: str, ssh_key: str = "", password: str = "",
                trust_hostkey: str = "") -> dict:
    """SFTP: cheia de host de confirmat (cu parolă, fără autentificare până la `trust_hostkey`)."""
    try:
        res = await backup_dest.probe_hostkey(host.strip(), _dport("sftp", port), user, ssh_key,
                                              password, trust_hostkey)
    except backup_dest.DestError as e:
        raise CloudError(str(e))
    if len(_PROBED) > 64:
        _PROBED.clear()
    _PROBED[(host.strip().lower(), _dport("sftp", port))] = (res["hostkey"], time.time())
    return res


async def disconnect() -> None:
    """OAuth: uită autorizarea (tokenul), păstrează client id/secret ca să te poți reconecta.
    Direct (sftp/ftps): nu există „token” de uitat — şterge toată destinaţia, inclusiv credenţialele
    (cheie SSH / parolă) şi ancora de încredere (host-key / CA), şi resetează providerul."""
    async with DEST_LOCK:                  # M3: un schimb OAuth în zbor nu mai scrie după noi
        drop_pending_states()              # L6: o filă OAuth veche nu mai poate relega destinaţia
        if _is_direct(await _get(K_PROVIDER)):
            await _set(K_PROVIDER, "")
        await _wipe_direct()               # mereu: şi resturile unei destinaţii directe de dinainte
        await _set(K_REFRESH, "")
        await _set(K_ACCOUNT, "")
        await _set(K_FOLDER, "")


# ── flux OAuth ─────────────────────────────────────────────────────────────────

# state -> (user_id, expiră_la, hash-ul sesiunii web care l-a cerut, (provider, client_id) de atunci)
# L6 (audit 3.9.1): un `state` în aşteptare supravieţuia deconectării destinaţiei şi se putea
# termina din ALT browser al aceluiaşi cont: întoarcerea dintr-o filă veche a providerului relega
# destinaţia fără o nouă re-autentificare. Acum e legat de browser şi de configuraţie, şi orice
# deconectare / reconfigurare le anulează pe toate (`drop_pending_states`).
_states: dict = {}
_STATE_TTL = 600

# M3 (verificare finală 3.9.1): `state`-ul e scos din dicţionar la începutul callback-ului, iar
# schimbul cu providerul (I/O lent) vine după. O deconectare sau o reconfigurare făcută între timp
# golea `_states` şi câmpurile, raporta succes — şi schimbul în zbor scria apoi tokenul. Acum:
# fiecare deconectare / reconfigurare avansează generaţia destinaţiei, iar scrierea finală a
# fluxului se face sub ACELAŞI lock, doar dacă generaţia e încă cea de la pornirea fluxului.
DEST_LOCK = asyncio.Lock()
_dest_gen = 0


def _sweep_states(now: float) -> None:
    for s, v in list(_states.items()):
        if v[1] < now:
            _states.pop(s, None)


def drop_pending_states() -> None:
    """Toate autorizările în aşteptare (şi cele în zbor, prin generaţie) nu mai valorează."""
    global _dest_gen
    _states.clear()
    _dest_gen += 1


async def authorize_url(user_id: int, web_hash: str = "") -> str:
    c = await get_config()
    p = PROVIDERS.get(c["provider"])
    if not p or not c["client_id"] or not c["client_secret"]:
        raise CloudError("save the Client ID and Client Secret first")
    now = time.time()
    _sweep_states(now)
    state = security.new_token()
    _states[state] = (user_id, now + _STATE_TTL, web_hash, (c["provider"], c["client_id"]), _dest_gen)
    return p.authorize_url(c["client_id"], redirect_uri(), state)


async def finish_authorization(user_id: int, code: str, state: str, web_hash: str = "",
                               still_allowed=None) -> str:
    """Schimbă `code` pe refresh token. `state` e legat de userul care a pornit fluxul —
    fără el, un link fabricat ar putea lega contul TĂU de Drive-ul altcuiva — şi (L6) de browserul
    care l-a cerut şi de configuraţia de atunci. M3: scrierea finală, sub `DEST_LOCK`, doar dacă nicio
    deconectare / reconfigurare n-a avut loc de la pornirea fluxului şi `still_allowed()` (sesiunea
    web care l-a pornit + dreptul `backups.manage`, verificate de rută) încă e adevărat."""
    owner = _states.pop(state, None)
    if not owner or owner[0] != user_id or owner[1] < time.time() \
            or not owner[2] or not security.tokens_equal(owner[2], web_hash or ""):
        raise CloudError("authorization expired or invalid — connect again")
    c = await get_config()
    if (c["provider"], c["client_id"]) != owner[3]:
        raise CloudError("authorization expired or invalid — connect again")
    gen = owner[4] if len(owner) > 4 else None
    if gen != _dest_gen:
        raise CloudError("authorization expired or invalid — connect again")
    p = PROVIDERS[c["provider"]]
    tok = await _to_thread(p.exchange, c["client_id"], c["client_secret"], code, redirect_uri())
    access = tok["access"] or await _to_thread(p.refresh, c["client_id"], c["client_secret"],
                                               tok["refresh"])
    try:
        account = await _to_thread(p.account, access)
    except CloudError:
        account = None                      # contul e doar cosmetic în UI
    async with DEST_LOCK:
        # tot I/O-ul cu providerul s-a terminat; de aici până la scriere nimic nu poate interveni
        c2 = await get_config()
        if gen != _dest_gen or (c2["provider"], c2["client_id"]) != owner[3] \
                or (still_allowed is not None and not await still_allowed()):
            raise CloudError("authorization expired or invalid — connect again")
        await _set(K_REFRESH, security.encrypt_secret(tok["refresh"]))
        if account is not None:
            await _set(K_ACCOUNT, account)
    return c["provider"]


async def _to_thread(fn, *a):
    return await netnames.to_net_thread(fn, *a)   # A5-1: reţea → pool-ul ei


async def _access_token(c: dict) -> str:
    p = PROVIDERS[c["provider"]]
    return await _to_thread(p.refresh, c["client_id"], c["client_secret"], c["refresh"])


# ── upload ─────────────────────────────────────────────────────────────────────

async def upload_backup(data: bytes | None = None, name: str = "") -> str:
    """Criptează (dacă nu e deja) și urcă o arhivă, apoi aplică retenția la distanță.
    `data` gol = facem un snapshot nou. Întoarce numele urcat."""
    c = await get_config()
    direct = _is_direct(c["provider"])
    connected = (c["host"] and (c["ssh_key"] or c["password"])) if direct else c["refresh"]
    if not c["provider"] or not connected:
        raise CloudError("you are not connected to a backup destination")
    if not c["passphrase"]:
        # invariantul: arhiva conține cheia seifului; necriptată la un terț = joc încheiat
        raise CloudError("the encryption passphrase is missing — unencrypted archives are not uploaded")
    if data is None:
        name = "webterm-%s.wtbk" % time.strftime("%Y%m%d-%H%M%S", time.gmtime())
        # legacy: WTBK1(tar.gz), ca înainte; volum protejat: WTBK1(WTS1 portabil), parola obligatorie
        data = await asyncio.to_thread(backup.make_encrypted, c["passphrase"], c["include_transcripts"])
    async def _do_upload():
        if direct:
            cfg = await _direct_cfg(c)
            try:
                await backup_dest.upload(c["provider"], cfg, name, data)
                await _prune_remote_direct(c["provider"], cfg, c["keep"])
            except backup_dest.DestError as e:
                raise CloudError(str(e))
        else:
            p = PROVIDERS[c["provider"]]
            token = await _access_token(c)
            folder = await _to_thread(p.ensure_folder, token, c["folder"])
            if folder != c["folder"]:
                await _set(K_FOLDER, folder)
            await _to_thread(p.upload, token, folder, name, data)
            await _prune_remote(p, token, folder, c["keep"])
    try:
        await asyncio.wait_for(_do_upload(), timeout=UPLOAD_TOTAL_TIMEOUT)
    except asyncio.TimeoutError:
        raise CloudError("upload to %s did not finish in %d s" % (c["provider"], UPLOAD_TOTAL_TIMEOUT))
    now = time.time()
    await _set(K_LAST, json.dumps({"ts": now, "ok": True, "name": name,
                                   "size": len(data), "error": "", "target": target_identity(c)}))
    # orice succes (manual SAU programat) resetează contorul de eşecuri şi marchează vârsta copiei
    await _set(K_LAST_OK, str(now))
    await _set(K_UPLOAD_FAILS, "0")
    return name


_SCHEDULED_NAME = re.compile(r"\Awebterm-[0-9]{8}-[0-9]{6}\.wtbk\Z")


async def _prune_remote_direct(kind: str, cfg: dict, keep: int) -> None:
    """Retenţie la distanţă pe sftp/ftps: păstrăm cele mai recente `keep` arhive `webterm-*.wtbk`."""
    try:
        # Doar copiile PROGRAMATE (webterm-AAAALLZZ-hhmmss.wtbk), ordonate după data din nume, nu
        # după ora spusă de server (o oră greşită făcea retenţia să şteargă tocmai copiile noi).
        # O copie manuală (`webterm-backup-<dată>.wtbk`, numele descărcării din interfaţă) pusă în
        # acelaşi dosar nu e a retenţiei: nici nu se şterge, nici nu ocupă un loc din `keep`.
        files = [f for f in await backup_dest.list_backups(kind, cfg) if _SCHEDULED_NAME.match(f["name"])]
        files.sort(key=lambda f: f["name"], reverse=True)
        for f in files[keep:]:
            await backup_dest.delete(kind, cfg, f["name"])
    except Exception as e:  # noqa: BLE001 — retenţia e best-effort: backup-ul urcat rămâne valid,
        # iar o eroare neaşteptată aici nu are voie să-l raporteze drept eşuat
        log.warning("remote retention (direct) failed: %s", e)


async def _prune_remote(p: Provider, token: str, folder: str, keep: int) -> None:
    """Retenție la distanță: păstrăm cele mai recente `keep` arhive DE-ALE NOASTRE.
    Ștergem doar fișiere `webterm-*.wtbk` — dosarul poate fi al userului, nu al nostru."""
    try:
        # ca la sftp/ftps: doar copiile programate, după data din nume (o copie manuală
        # `webterm-backup-<dată>.wtbk` din acelaşi dosar nici nu se şterge, nici nu ocupă un loc)
        files = [f for f in await _to_thread(p.list_files, token, folder) if _SCHEDULED_NAME.match(f["name"])]
        files.sort(key=lambda f: f["name"], reverse=True)
        for f in files[keep:]:
            await _to_thread(p.delete, token, f["id"])
    except CloudError as e:
        log.warning("remote retention failed: %s", e)   # backup-ul urcat rămâne valid


async def upload_scheduled(local_name: str) -> str:
    """Chemat după backup-ul programat: urcă ACEA arhivă, criptată. Eșecul se
    înregistrează pentru UI, dar nu rupe programarea locală. Întoarce "" la succes / fără
    destinaţie, sau mesajul de eroare prefixat cu destinaţia — apelantul (scheduler-ul) îl
    persistă în `backup_last_error`, ca eşecul să fie vizibil şi în secţiunea de backup, nu
    doar în cea de cloud."""
    c = await get_config()
    connected = (c["host"] and (c["ssh_key"] or c["password"])) if _is_direct(c["provider"]) else c["refresh"]
    if not c["provider"] or not connected:
        return ""
    try:
        if not c["passphrase"]:
            raise CloudError("the encryption passphrase is missing")
        blob = await asyncio.to_thread(backup.encrypt_stored, local_name, c["passphrase"])
        await upload_backup(blob, backup.remote_name(local_name))
        log.info("backup uploaded to %s: %s", c["provider"], local_name)
        return ""
    except Exception as e:                  # noqa: BLE001 — orice eșec e informativ, nu fatal
        log.warning("cloud upload failed: %s", e)
        await _set(K_LAST, json.dumps({"ts": time.time(), "ok": False, "name": local_name,
                                       "error": str(e)[:300], "target": target_identity(c)}))
        # Eşecul pe calea PROGRAMATĂ era COMPLET tăcut (doar K_LAST pt. UI): OAuth expirat sau
        # passphrase greşit → operatorul crede că are copii off-host pe care nu le are. Alertăm
        # după 2 eşecuri consecutive (un blip de reţea nu deranjează), throttle-uit în email_alerts.
        try:
            fails = int(await _get(K_UPLOAD_FAILS, "0") or 0) + 1
            await _set(K_UPLOAD_FAILS, str(fails))
            if fails >= 2:
                last_ok = await _get(K_LAST_OK)
                email_alerts.notify_backup_failed(c["provider"], fails,
                                                  float(last_ok) if last_ok else 0.0, str(e)[:300])
        except Exception:                   # noqa: BLE001 — alerta nu rupe programarea
            log.exception("backup-failure alert could not be sent")
        return "%s: %s" % (c["provider"], str(e)[:300])


async def list_remote_archives() -> tuple:
    """(label, [{name, ts}]) of the `webterm-*.wtbk` archives at the configured off-host
    destination; ("", []) when none is configured or connected. Names only: nothing is
    downloaded, nothing created (an OAuth destination without its folder lists nothing).
    Raises CloudError when the destination does not answer."""
    c = await get_config()
    if not c["provider"]:
        return "", []
    label = ("%s %s" % (c["provider"], c["account"] or "")).strip()[:120]
    if _is_direct(c["provider"]):
        if not (c["host"] and (c["ssh_key"] or c["password"])):
            return "", []
        try:
            files = await backup_dest.list_backups(c["provider"], await _direct_cfg(c))
        except backup_dest.DestError as e:
            raise CloudError(str(e)) from None
    else:
        if not c["refresh"] or not c["folder"] or c["provider"] not in PROVIDERS:
            return "", []
        p = PROVIDERS[c["provider"]]
        token = await _access_token(c)
        files = await _to_thread(p.list_files, token, c["folder"])
    return label, [f for f in files if f["name"].startswith("webterm-") and f["name"].endswith(".wtbk")]


# ── 3.8 PR6a: destinaţia off-host ca loc de ATESTARE a jurnalului de ştergeri (§12.11.4) ────────
# Un obiect mic per cap (`<installation>.erasures.<n>.wtj`), scris o singură dată şi citit înapoi.
# Retenţia (`_prune_remote*`) atinge doar `webterm-*.wtbk`, deci obiectele astea nu sunt şterse.
ATTEST_MAX = 128 * 1024 * 1024


class _AttestDest:
    """SFTP (refuză suprascrierea: O_EXCL) sau FTPS (nu poate: un nume nou per încărcare)."""

    def __init__(self, did: str, kind: str, cfg: dict):
        self.id = did
        self._kind = kind
        self._cfg = cfg
        self.refuses_overwrite = kind == "sftp"

    async def put_new(self, name: str, data: bytes) -> None:
        try:
            await backup_dest.put_new(self._kind, self._cfg, name, data)
        except backup_dest.Exists:
            raise erasure.DestExists(name) from None

    async def list(self) -> list:
        return [f["name"] for f in await backup_dest.list_backups(self._kind, self._cfg)]

    async def get(self, name: str) -> bytes:
        return await backup_dest.get(self._kind, self._cfg, name, ATTEST_MAX)


class _UnsupportedDest:
    """Drive / Dropbox: nicio citire înapoi implementată încă → niciodată atestat (fail closed:
    System health spune „not attested", un restore fără J_v rămâne în carantină)."""

    refuses_overwrite = True

    def __init__(self, did: str):
        self.id = did

    async def _no(self, *_a):
        raise CloudError("this destination cannot hold erasure attestations yet (SFTP or FTPS can)")

    put_new = list = get = _no


async def attest_destinations() -> list:
    """The configured off-host destination as an attestation target ([] = none configured)."""
    c = await get_config()
    if not c["provider"]:
        return []
    did = erasure.dest_id_from_settings({
        "cloud_provider": c["provider"], "cloud_host": c["host"], "cloud_port": c["port"],
        "cloud_user": c["user"], "cloud_path": c["path"], "cloud_folder": c["folder"]})
    if _is_direct(c["provider"]):
        if not (c["host"] and c["user"] and (c["ssh_key"] or c["password"])):
            return [_UnsupportedDest(did)]
        return [_AttestDest(did, c["provider"], await _direct_cfg(c))]
    return [_UnsupportedDest(did)]
