"""Hosts: the model and the helpers shared by the host routes (`hosts_api.py`) and the rest of the
API (`api.py`): the HostIn body, tags, stored credentials (encrypt / decode / resolve, INV-01),
the credential policy, direct SSH / telnet dialling, online / updates summaries, the install
one-liners, validate + insert of a new host, and the host-key pins verified by the Add-host test
(INV-02) that a later create picks up. No routes here, and nothing here imports api.py.
"""
import asyncio
import json
import logging
import re
import time

import asyncssh

from pydantic import BaseModel
from typing import Optional


from .errors import ApiError, rate_limited
from . import (authz, config, core,
               db, netnames, security, conntypes, stepup)

log = logging.getLogger("webterm")


def hostkey_alarm(row):
    """Alarma de host-key schimbat de pe rândul hostului → dict pentru UI (fără cheia brută),
    sau None. `hostkey_alarm` vine dintr-o migraţie, deci verificăm prezenţa coloanei."""
    raw = row["hostkey_alarm"] if "hostkey_alarm" in row.keys() else None
    if not raw:
        return None
    try:
        a = json.loads(raw)
    except ValueError:
        return None
    return {"old_fp": a.get("old_fp") or "", "new_fp": a.get("new_fp") or "",
            "changed_at": a.get("changed_at"),
            # primul contact (lot 2): nu e o schimbare, e o amprentă de confirmat înainte de parolă
            "first": bool(a.get("first"))}


# Parola de instalare ajunge INTERPOLATĂ în one-liner-ul copiat de admin (curl -H "X-Enroll-Pass: …"):
# o ghilimea, un apostrof sau `$(…)` ar rupe/altera exact comanda
# pe care o lipeşti pe host. Alfabet strict + plafon de lungime (argon2 pe input nelimitat = CPU
# gratuit pentru oricine loveşte endpointul). Face adevărat comentariul „generată/validată" de la
# emitere, care până acum promitea o validare inexistentă (audit 2026-09).
_ENROLL_PASS_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")


def clean_enroll_pass(raw: str) -> str:
    p = (raw or "").strip()
    if p and not _ENROLL_PASS_RE.fullmatch(p):
        raise ApiError(400, "enroll.badPassChars",
                       "install password: letters, digits, . _ - only, max 64 characters")
    return p


class HostIn(BaseModel):
    name: str
    note: str = ""
    folder: str = ""
    # conectare directă (agent = comportamentul clasic, fără câmpurile de mai jos)
    connection_type: str = "agent"       # agent | ssh | ssh-jump | telnet
    hostname: str = ""
    ssh_username: str = ""
    # None = „portul implicit al protocolului" (22 ssh, 23 telnet), hotărât server-side în
    # create_host. Era `int = 22` necondiţionat, iar `host_row["ssh_port"] or 23` din core nu se
    # declanşa niciodată → telnet/telnet-jump create prin API sunau la 22. UI-ul trimite mereu
    # portul explicit (AddHostModal pune 23 la telnet), deci contractul lui nu se schimbă.
    ssh_port: Optional[int] = None
    via_host_id: int = 0                 # ssh-jump: hostul-agent prin al cărui tunel ajungem
    auth_method: str = "password"        # password | key
    credential: str = ""                 # write-only: parola sau cheia privată
    passphrase: str = ""                 # write-only: passphrase-ul cheii
    require_2fa: bool = False
    credential_policy: str = "stored"    # stored | ask | ephemeral
    tags: str = ""                       # etichete libere, virgulă/spaţiu separat (normalizate)
    # „Conectează o dată" (fără salvare): creează o ţintă ssh-jump/telnet-jump EFEMERĂ, doar
    # ca să deschizi o sesiune acum. Ascunsă din sidebar; reaper-ul o şterge când moare sesiunea.
    ephemeral: bool = False
    # Înrolare (doar agent): cât e valid link-ul + o parolă temporară OPŢIONALĂ cerută la instalare
    enroll_ttl: int = 3600               # secunde; implicit 1h (plafonat 5min..30 zile)
    enroll_password: str = ""            # write-only; gol = fără parolă
    # Testul de conexiune (POST /api/hosts/test): cheia de host văzută de test. Serverul o
    # acceptă DOAR dacă e exact cea din cache-ul testului (user + ţintă, ~10 min) — altfel un
    # client ar putea pina o cheie arbitrară. Gol = TOFU la prima conectare, ca până acum.
    pin_hostkey: str = ""
    # Cheia generată în formular (POST /api/hosts/ssh-key/pending): privata, deja în seif, devine
    # credenţialul stocat al hostului (auth key, politica `stored`); rândul în aşteptare se şterge.
    pending_key_id: str = ""


MAX_TAGS = 20


def tag_list(s: str, limit: Optional[int] = MAX_TAGS) -> list:
    """Lista de etichete normalizate: lowercase, fără spaţii/duplicate, max 32 de caractere
    fiecare. `limit=None` NU taie — ţintele de snippet vor să ştie câte au venit, ca să refuze
    peste plafon în loc să piardă în tăcere etichetele de la coadă."""
    seen, out = set(), []
    for tag in authz.tag_tokens(s):    # acelaşi tokenizer ca potrivirea scope-urilor (authz)
        if tag not in seen:
            seen.add(tag)
            out.append(tag)
        if limit is not None and len(out) >= limit:
            break
    return out


def norm_tags(s: str) -> str:
    """Normalizează etichetele: lowercase, fără spaţii/duplicate, plafon de număr şi lungime
    (un host compromis... nu, hosturile nu-şi setează tag-urile — dar UI-ul poate trimite orice)."""
    return ",".join(tag_list(s))


# Integrare cu un sistem extern (Kolokat): id-ul LUI pentru acest host şi linkul înapoi spre pagina
# lui. Id-ul e doar o etichetă de căutare, unică pe instalare; nu decide accesul (folderul şi
# etichetele o fac). Setul de caractere e strâns ca id-ul să încapă neschimbat într-un query string,
# într-un jurnal şi într-un payload de webhook.
_EXTERNAL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$")
EXTERNAL_URL_MAX = 500


def norm_external_id(raw) -> Optional[str]:
    """`None`/gol = fără id extern. Altfel exact textul primit (fără normalizare de majuscule:
    sistemul extern compară octet cu octet), sau 400."""
    val = (raw or "").strip()
    if not val:
        return None
    if not _EXTERNAL_ID_RE.match(val):
        raise ApiError(400, "host.badExternalId",
                       "external_id: 1-128 characters from letters, digits and . _ : @ / -, "
                       "starting with a letter or digit")
    return val


def norm_external_url(raw) -> Optional[str]:
    """Linkul e afişat ca ancoră în UI: doar http(s), fără spaţii sau caractere de control
    (un `javascript:` aici ar fi XSS stocat din partea oricui poate edita hostul)."""
    val = (raw or "").strip()
    if not val:
        return None
    if (len(val) > EXTERNAL_URL_MAX or not re.match(r"^https?://[^\s/?#]+", val, re.I)
            or re.search(r"[\s\x00-\x1f\x7f<>\"'`]", val)):
        raise ApiError(400, "host.badExternalUrl",
                       "external_url must be an http(s) URL of at most %d characters" % EXTERNAL_URL_MAX)
    return val


HOST_NAME_MAX = 120


def norm_host_name(raw, required: bool = False) -> Optional[str]:
    """Numele dat unui host de o integrare (la înrolare sau la PATCH). `None` = nedat. Fără
    caractere de control: numele ajunge în liste, jurnale şi în payload-ul webhook-ului."""
    val = (raw or "").strip()
    if not val and not required:
        return None
    if not val or len(val) > HOST_NAME_MAX or re.search(r"[\x00-\x1f\x7f]", val):
        raise ApiError(400, "integration.badName",
                       "name: 1-%d characters, no control characters" % HOST_NAME_MAX,
                       vars={"max": HOST_NAME_MAX})
    return val


ENROLL_ROOT_MAX = 60
_ENROLL_SEG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ -]{0,39}$")
ENROLL_SUB_DEPTH = 4


def norm_enroll_root(raw) -> str:
    """Folderul-rădăcină al unui token cu scope `enroll`, ales de omul care creează tokenul.
    Obligatoriu: fără el tokenul ar putea pune maşini în ORICE folder, deci în faţa oricui are
    un rol acolo."""
    val = "/".join(seg.strip() for seg in (raw or "").strip().strip("/").split("/"))
    if (not val or len(val) > ENROLL_ROOT_MAX
            or not all(_ENROLL_SEG_RE.match(seg) for seg in val.split("/"))):
        raise ApiError(400, "token.enrollRootRequired",
                       "the enroll scope needs a root folder (letters, digits, . _ - and spaces, "
                       "parts separated by /, at most %d characters)" % ENROLL_ROOT_MAX)
    return val


def enroll_folder(root: str, sub) -> str:
    """Folderul în care aterizează hosturile: rădăcina, sau `rădăcină/sub`. `sub` vine de la
    automatizare, deci e validat strâns: segmentele încep cu literă/cifră (fără `..`), cel mult
    ENROLL_SUB_DEPTH niveluri. Rezultatul începe MEREU cu `rădăcină/` sau e chiar rădăcina."""
    val = (sub or "").strip().strip("/")
    if not val:
        return root
    segs = [seg.strip() for seg in val.split("/")]
    out = root + "/" + "/".join(segs)
    # Rezultatul trece şi prin regula oricărui folder de host (authz.folder_parts: canonic, cel mult
    # FOLDER_MAX): rădăcina (60) + 4 segmente de 40 depăşesc 120. Crearea refuza prin `norm_folder`,
    # dar PATCH-ul de integrare şi înrolarea îl scriau direct — un nume pe care UI-ul nu-l mai acceptă
    # la editare. Acelaşi cod pe toate rutele, cel documentat deja.
    if (len(segs) > ENROLL_SUB_DEPTH or not all(_ENROLL_SEG_RE.match(seg) for seg in segs)
            or authz.folder_parts(out) is None):
        raise ApiError(400, "enroll.badFolder",
                       "folder: up to %d parts separated by /, each 1-40 characters from letters, "
                       "digits, . _ - and spaces, starting with a letter or digit; the whole folder "
                       "(root included) at most %d characters" % (ENROLL_SUB_DEPTH, authz.FOLDER_MAX),
                       vars={"max": authz.FOLDER_MAX})
    return out


# scope-urile de integrare ale tokenurilor de automatizare → permisiunea pe care o cere fiecare
INTEGRATION_SCOPES = {"enroll": "hosts.enroll", "hosts": "hosts.sync", "remote": "hosts.remote"}


HOST_KEY_MAX = 8192


def norm_host_key(raw) -> str:
    """Cheia de host AŞTEPTATĂ, trimisă de o integrare la crearea unui host SSH: o linie de cheie
    publică OpenSSH (`ssh-ed25519 AAAA… [comentariu]`), normalizată exact cum o scrie dial-ul în
    `known_hosts` (tip + blob, fără comentariu). Amprenta singură nu ajunge: pinul stocat e cheia,
    iar asyncssh o compară pe ea. Certificatele de host sunt refuzate (INV-03 le pinează ca cheie
    simplă: trimiteţi cheia simplă). Orice altceva = 400, niciodată TOFU în locul ei."""
    val = (raw or "").strip()
    if not val:
        raise ApiError(400, "integration.hostKeyRequired",
                       "an SSH host needs host_key: the server's OpenSSH public key line "
                       "(ssh-keyscan or /etc/ssh/ssh_host_*_key.pub); it is pinned at creation")
    parts = val.split()
    if (len(val) > HOST_KEY_MAX or len(parts) < 2 or "-cert-" in parts[0]
            or re.search(r"[\x00-\x1f\x7f]", val)):
        raise ApiError(400, "integration.badHostKey",
                       "host_key must be one OpenSSH public key line (type and base64 key), not a "
                       "fingerprint or a certificate")
    try:
        key = asyncssh.import_public_key(parts[0] + " " + parts[1])
        line = key.export_public_key().decode().strip()
    except Exception:       # noqa: BLE001 — orice cheie nedecodabilă e acelaşi refuz
        raise ApiError(400, "integration.badHostKey",
                       "host_key must be one OpenSSH public key line (type and base64 key), not a "
                       "fingerprint or a certificate")
    if not same_hostkey(line, val):
        # export-ul a schimbat tipul (ex. alt format de intrare): nu pinăm altceva decât s-a trimis
        raise ApiError(400, "integration.badHostKey",
                       "host_key must be one OpenSSH public key line (type and base64 key), not a "
                       "fingerprint or a certificate")
    return line


def creator_may(creator, perm: str) -> bool:
    """Creatorul unui token de integrare trebuie să aibă ACUM şi `hosts.create` (tokenul pune şi
    mută hosturi în foldere), şi permisiunea scope-ului: una singură pierdută opreşte tokenul."""
    return creator is not None and creator.has_global("hosts.create") and creator.has_global(perm)


async def integration_token(request, user, scope: str) -> dict:
    """Rândul tokenului de automatizare care face cererea pe o rută de integrare, sau refuz.
    Rutele sunt DOAR pentru tokenuri: din browser aceleaşi acţiuni cer parola şi al doilea factor
    pe rutele lor obişnuite, iar aici nu le cere nimeni. Fără folder-rădăcină nu facem nimic
    (fail closed)."""
    if not (isinstance(user, dict) and user.get("is_token")):     # cookie: `user` e un rând din DB
        raise ApiError(403, "enroll.tokenOnly",
                       "this route is for automation tokens with an integration scope; in the "
                       "browser use the normal host actions")
    tok = await db.fetchone("SELECT * FROM api_tokens WHERE id=?", user["token_id"])
    root = (tok["enroll_root"] or "") if tok else ""
    creator = getattr(authz.grants_of(request), "creator", None)
    if not root or not creator_may(creator, INTEGRATION_SCOPES[scope]):
        raise ApiError(403, "enroll.notAllowed",
                       "this token can no longer act (no root folder, or its creator lost the "
                       "permission behind it)")
    return dict(tok)


def norm_folder(raw, current=None) -> str:
    """Folderul unui host, la salvare: segmente fără spaţii la margini, fără `/` la capete şi fără
    `//` (rescrise), refuz pentru `.`/`..`, caractere de control şi peste authz.FOLDER_MAX. Arborele
    din sidebar şi scope-ul `subtree` citesc folderul pe segmente: un nume canonic arată exact
    unde stă. `current` = folderul de acum al hostului: retrimis neschimbat (formularul de editare
    îl trimite mereu) rămâne cum e, ca un host vechi cu un nume ciudat să poată fi editat."""
    val = (raw or "").strip()
    if current is not None and val == (current or ""):
        return val
    if not val:
        return ""
    val = "/".join(seg.strip() for seg in val.split("/") if seg.strip())
    if val and authz.folder_parts(val) is None:
        raise ApiError(400, "host.badFolder",
                       "folder: parts separated by /, no . or .. part, no control characters, "
                       "at most %d characters" % authz.FOLDER_MAX, vars={"max": authz.FOLDER_MAX})
    return val


# Politicile de credenţiale cunoscute. Serverul accepta ORICE text: un `credential_policy` scris
# greşit printr-un client API (`"Ask"`, `"never"`) era tratat ca `stored` în unele locuri şi ca
# altceva în altele (3.5.2). Refuzăm la intrare, cu cod.
_CRED_POLICIES = ("stored", "ask", "ephemeral")


def check_cred_policy(policy: str) -> None:
    if policy not in _CRED_POLICIES:
        raise ApiError(400, "host.badCredentialPolicy",
                       "credential_policy must be one of: %s" % ", ".join(_CRED_POLICIES),
                       vars={"allowed": ", ".join(_CRED_POLICIES)})


def credential_blob(h: "HostIn"):
    """Fernet blob holding the credentials, or None (agent host / `ask` policy / empty)."""
    if h.connection_type == "agent" or h.credential_policy == "ask" or not h.credential:
        return None
    if h.auth_method == "key":
        payload = {"key": h.credential}
        if h.passphrase:
            payload["passphrase"] = h.passphrase
    else:
        payload = {"password": h.credential}
    return security.encrypt_secret(json.dumps(payload))


def decode_credential(blob: str) -> dict:
    """Blobul de credenţiale din seif → {password} / {key, passphrase?}.
    Formatul e JSON (vezi `credential_blob`). EXCEPŢIE moştenită: `/ssh-key/generate` scria până
    în 3.5.4 PEM-ul GOL, nu JSON — iar conectarea cu un astfel de host crăpa cu JSONDecodeError
    (500) la `json.loads`. Rândurile vechi rămân citibile: un PEM gol devine {key}."""
    raw = security.decrypt_secret(blob)
    try:
        cred = json.loads(raw)
    except ValueError:
        cred = None
    if isinstance(cred, dict):
        return cred
    if raw.lstrip().startswith("-----BEGIN"):
        return {"key": raw}
    raise ApiError(400, "sshkey.badKey", "the stored credential is unreadable")


def _resolve_credential(row, body_credential="", body_passphrase=""):
    """Credențialele de folosit la conectare: din request (politică `ask`) sau
    decriptate din seif. Returnează dict {password} sau {key, passphrase?}."""
    if row["credential_policy"] == "ask":
        if not body_credential:
            raise ApiError(400, "host.credentialsRequired", "credentials required (policy: ask every time)")
        if row["auth_method"] == "key":
            return {"key": body_credential, "passphrase": body_passphrase or None}
        return {"password": body_credential}
    if not row["credential_encrypted"]:
        raise ApiError(400, "host.noStoredCredentials", "no stored credentials for this host")
    return decode_credential(row["credential_encrypted"])


async def connect_direct(row, request, body_credential="", body_passphrase=""):
    """Ensure a connected SSH source for the host (dial + pin the host key). Rate-limited.
    `ssh-jump` dials over the agent tunnel (dial_ssh_jump); plain `ssh` dials a direct socket."""
    if isinstance(core.sources.get(row["id"]), core.SshSource):
        return
    ip = security.client_ip(request)
    allowed, retry = security.login_allowed(ip)
    if not allowed:
        raise rate_limited(retry)
    await security.apply_global_tarpit(retry)   # F-02: frână, nu poartă
    # Alarmă de host-key NEREZOLVATĂ → refuz FĂRĂ dial. Fail-closed era deja (dial-ul pica la
    # fiecare încercare), dar redialul (a) retrimitea cererea spre o ţintă suspectă la fiecare
    # click şi (b) făcea starea invizibilă între două toast-uri. Acum hostul stă blocat, cu
    # amprentele la vedere, până când omul le verifică out-of-band şi apasă „accept" (sau
    # resetează pinul mutând hostul). (audit UX §6.e1/§6.e2)
    alarm = hostkey_alarm(row)
    if alarm and alarm["first"]:
        raise ApiError(409, "ssh.hostKeyUnverified",
                       "first connection: confirm the host key fingerprint %s before signing in"
                       % (alarm["new_fp"] or "?"), vars={"new_fp": alarm["new_fp"]})
    if alarm:
        raise ApiError(409, "ssh.hostKeyChanged",
                       "the host key fingerprint changed (%s → %s) — possible MITM; connection "
                       "refused until the new key is reviewed" % (alarm["old_fp"] or "?", alarm["new_fp"] or "?"),
                       vars={"old_fp": alarm["old_fp"], "new_fp": alarm["new_fp"]})
    cred = _resolve_credential(row, body_credential, body_passphrase)
    jump = (row["connection_type"] or "") == "ssh-jump"
    try:
        if jump:
            await core.dial_ssh_jump(row, cred)
        else:
            await core.dial_ssh(row, cred)
    except (core.ForwardError, core.HostKeyMismatch, asyncssh.Error, OSError,
            asyncio.TimeoutError) as e:
        if isinstance(e, asyncssh.PermissionDenied):
            security.record_login_failure(ip)
        raise ssh_dial_error(e, row)
    # un dial reuşit spre un HOST nu e un login în WebTerm: nu şterge eşecurile de login ale IP-ului
    security.record_login_success(ip, "hostdial")


def ssh_dial_error(e: BaseException, row) -> ApiError:
    """Clasificatorul COMUN al eşecurilor de dial SSH (direct / jump): conectarea reală
    (`connect_direct`) şi testul de conexiune (`POST /api/hosts/test`) dau ACELAŞI cod pentru
    aceeaşi cauză, deci omul vede acelaşi mesaj în formular şi la prima conectare."""
    if isinstance(e, core.ForwardBlocked):
        # v62: agentul a rezolvat numele la o adresă interzisă (metadate, link-local…), sau literalul
        return ApiError(400, "host.blockedTarget",
                        "that address is the cloud metadata service, a link-local, broadcast or unspecified "
                        "address, or a non-standard way of writing one")
    if isinstance(e, core.ForwardError):
        # agentul nu poate deschide TCP spre ţintă (refuzat / fără rută / gazdă greşită)
        return ApiError(502, "sshjump.unreachable",
                        "the agent could not reach %s:%s — %s"
                        % (row["hostname"], row["ssh_port"] or 22, e))
    if isinstance(e, core.HostKeyUnverified) and not e.new_fp:
        # serverul n-a prezentat o cheie pe care s-o putem arăta: nimic de confirmat, nimic trimis
        return ApiError(502, "ssh.hostKeyUnreadable",
                        "the server did not present a host key EverShell can show — nothing was sent")
    if isinstance(e, core.HostKeyUnverified):
        return ApiError(409, "ssh.hostKeyUnverified",
                        "first connection: confirm the host key fingerprint %s before signing in"
                        % (e.new_fp or "?"), vars={"new_fp": e.new_fp})
    if isinstance(e, core.HostKeyMismatch):
        return ApiError(409, "ssh.hostKeyChanged",
                        "the host key fingerprint changed (%s → %s) — possible MITM; connection refused"
                        % (e.old_fp or "?", e.new_fp or "?"),
                        vars={"old_fp": e.old_fp, "new_fp": e.new_fp})
    if isinstance(e, asyncssh.PermissionDenied):
        # ţinta a răspuns, dar a RESPINS credenţialele (user/parolă greşite ori metodă nepotrivită)
        return ApiError(401, "ssh.authFailed",
                        "%s@%s rejected the credentials — wrong password, or the server wants a key"
                        % (row["ssh_username"] or "", row["hostname"]))
    if isinstance(e, asyncio.TimeoutError):
        # TCP s-a conectat, dar NICIUN banner SSH în SSH_CONNECT_TIMEOUT: aproape sigur
        # portul e greşit / nu e un server SSH acolo / e filtrat. `str(TimeoutError)` e gol,
        # deci construim noi un mesaj cu sens (altfel UI-ul arăta „cannot connect: ").
        return ApiError(504, "ssh.noBanner",
                        "no SSH greeting from %s:%s within %ds — wrong port, not an SSH server, "
                        "or filtered" % (row["hostname"], row["ssh_port"] or 22, core.SSH_CONNECT_TIMEOUT))
    return ApiError(502, "ssh.connectFailed", f"cannot connect over SSH: {e or type(e).__name__}")


async def connect_telnet(row, request, body_credential=""):
    """Asigură o sursă Telnet conectată (dial + auto-login best-effort). Rate-limited."""
    if isinstance(core.sources.get(row["id"]), core.TelnetSource):
        return
    ip = security.client_ip(request)
    allowed, retry = security.login_allowed(ip)
    if not allowed:
        raise rate_limited(retry)
    await security.apply_global_tarpit(retry)   # F-02: frână, nu poartă
    password = ""
    if row["credential_policy"] == "ask":
        password = body_credential or ""
    elif row["credential_encrypted"]:
        password = decode_credential(row["credential_encrypted"]).get("password", "")
    creds = {"username": row["ssh_username"] or "", "password": password}
    try:
        await core.dial_telnet(row, creds)
    except (OSError, asyncio.TimeoutError, ConnectionRefusedError) as e:
        raise ApiError(502, "telnet.connectFailed", f"cannot connect over Telnet: {e or type(e).__name__}")
    # un dial reuşit spre un HOST nu e un login în WebTerm: nu şterge eşecurile de login ale IP-ului
    security.record_login_success(ip, "hostdial")


def host_updates(row) -> dict | None:
    """Rezumatul update-urilor OS (agent v51+): {count, security, manager}, pentru badge-ul din
    sidebar — număr, fără lista pachetelor (aia se cere la deschiderea panoului).
    Citit din coloana `updates_summary`, scrisă la primirea diagnosticului (core.updates_summary):
    listarea hosturilor e poll la 5 s per client şi parsa tot blobul de diagnostic pentru FIECARE
    host — un agent compromis cu un snapshot mare scumpea fiecare poll (audit 2026-10-04, S-03).
    None dacă agentul nu raportează încă (v50) sau verificarea e dezactivată pe host.
    Fallback: rând de dinaintea coloanei (NULL) → parsăm blobul vechi, dar DOAR sub plafon."""
    keys = row.keys()
    if "updates_summary" in keys and row["updates_summary"] is not None:
        if not row["updates_summary"]:
            return None
        try:
            u = json.loads(row["updates_summary"])
        except (TypeError, ValueError):
            return None
        return u if isinstance(u, dict) and isinstance(u.get("count"), int) else None
    if "diagnostics" not in keys or not row["diagnostics"]:
        return None
    if len(row["diagnostics"]) > core.DIAG_MAX_BYTES:
        return None        # blob moştenit peste plafon: nu-l re-parsăm la fiecare poll
    try:
        d = json.loads(row["diagnostics"])
    except (TypeError, ValueError):
        return None
    # un agent compromis/buggy poate fi stocat un JSON top-level NON-obiect (`[1,2]`, `42`):
    # core.updates_summary verifică tipul înainte de .get — altfel un singur host otrăvit dădea
    # 500 pe toată lista.
    return core.updates_summary(d)


def host_online(row) -> bool:
    """Hostul e „online" = i se poate deschide o sesiune ACUM. Pentru agent/ssh/telnet direct
    înseamnă o sursă proprie în `core.sources`. Pentru familia jump (ssh-jump, telnet-jump)
    sesiunile se deschid prin tunelul AGENTULUI `via_host_id` (core.create_telnet_jump_session /
    dial_ssh_jump), iar telnet-jump nu înregistrează NIMIC sub propriul id (sursa e per-sesiune,
    în `session_sources`) → `online` era permanent False, deci `isSessionLive` din client
    ascundea/înnegrea sesiunile lui LIVE în toată aplicaţia (Sessions, tab-uri, Dashboard).
    Regula corectă: jump = agentul părinte conectat (sau sursa proprie, pentru ssh-jump activ).
    Primeşte orice rând cu `id`, `connection_type`, `via_host_id` (nu doar `SELECT *`)."""
    if row["id"] in core.sources:
        return True
    ctype = conntypes.of(row["connection_type"] if "connection_type" in row.keys() else None)
    via = row["via_host_id"] if "via_host_id" in row.keys() else None
    if ctype in conntypes.JUMP and via:
        return isinstance(core.sources.get(via), core.AgentConnection)
    return False


AGENT_USER = "webterm"          # userul dedicat propus în varianta cu privilegii minime


def _install_fetch(enroll_token: str, password: str = "", group: bool = False) -> str:
    """`curl … <URL>`: partea comună a celor două comenzi (per-host şi grup, utilizator curent şi
    dedicat), ca o reparaţie să nu ajungă doar într-una."""
    # gateway self-signed: chiar primul fetch trebuie să sară verificarea certificatului
    flags = "-fsSk" if config.AGENT_INSECURE else "-fsS"
    url = "%s/install/%s%s.sh" % (config.PUBLIC_URL, "group/" if group else "", enroll_token)
    # Parola temporară călătoreşte ca HEADER, nu în URL: un proxy/access-log înregistrează
    # metoda+URL-ul, nu anteturile, deci un URL scurs acolo NU conţine parola. Alfabetul ei e
    # strict (`_ENROLL_PASS_RE`), fără ghilimele sau `$` — dar o punem între ghilimele oricum.
    # Fără `-L`: la o redirecţionare curl ar trimite antetul cu parola şi către ALT host.
    ph = ' -H "X-Enroll-Pass: %s"' % password if password else ""
    return "curl %s%s %s" % (flags, ph, url)


def install_command(enroll_token: str, password: str = "", group: bool = False,
                    install_tmux: bool = True) -> str:
    """The install one-liner for one host (`/install/<token>.sh`) or, with `group=True`, for a
    group enrolment token (`/install/group/<token>.sh`: run it on N machines, the gateway
    creates one host per run), as the CURRENT user: `curl -fsS <url> | sh`.

    Decizie Stefan (2026-12-22): doar curl, fără lanţul de rezervă wget/python3 în comanda afişată.
    Siguranţa la o descărcare ruptă stă în SCRIPT (installer/agent-install.sh): tot e în funcţii,
    iar singura comandă e ultima linie, cu un marcaj de final."""
    # refuzul operatorului de a instala tmux (bifa din „Install agent") e o opţiune a scriptului
    tail = "" if install_tmux else " -s -- --no-tmux"
    return "%s | sh%s" % (_install_fetch(enroll_token, password, group), tail)


def install_command_dedicated(enroll_token: str, password: str = "") -> str:
    """Varianta recomandată: `curl … | sudo sh`.

    Scriptul, rulat ca root, întreabă pe terminal sub ce user rulează agentul (implicit userul
    dedicat `webterm`, fără parolă şi fără sudo) şi arată planul înainte să facă ceva; fără
    terminal (automatizare) alege `webterm`. Ca root face DOAR userul, linger şi pachetul tmux;
    restul rulează ca userul agentului. Rulat ca root, agentul ar însemna root shell pe host: cine
    compromite gateway-ul sau contul tău ar avea hostul. Sub `webterm`, are doar ce are `webterm`."""
    return "%s | sudo sh" % _install_fetch(enroll_token, password)


def install_command_provision(enroll_token: str, install_tmux: bool = True) -> str:
    """Comanda rulată de GATEWAY prin SSH („Install agent" pe un host SSH), nu afişată.

    Instalează ca userul cu care s-a logat SSH-ul (`--current-user`, fără întrebări: nu există
    terminal). Scriptul se aduce întâi într-un fişier temporar 0600 (are tokenul agentului) şi abia
    apoi rulează: `curl | sh` cu o descărcare eşuată dă lui `sh` o intrare goală şi iese cu 0, iar
    gateway-ul ar aştepta 40 s un agent care nu vine. Aşa, orice eşec iese cu 1 şi un mesaj clar.
    Director temporar PRIVAT (`mktemp -d`, 0700), nu un fişier direct în /tmp: installerul refuză
    să ruleze dintr-un folder în care oricine poate scrie (altcineva ar putea schimba scriptul între
    descărcare şi rulare), iar /tmp e exact un asemenea folder (review 2026-12-22)."""
    opts = " --current-user --yes" + ("" if install_tmux else " --no-tmux")
    return ('command -v curl >/dev/null 2>&1 || { echo "ERROR: curl is not installed on this server, so the'
            ' installer cannot be downloaded. Install it (Debian/Ubuntu: apt install curl) and try again." >&2;'
            ' exit 1; }; d=$(mktemp -d) || exit 1; trap \'rm -rf "$d"\' EXIT; f="$d/evershell-install.sh";'
            ' %s -o "$f" || { echo "ERROR: the installer could not be downloaded from %s (check DNS, the'
            ' firewall and the clock on this server)." >&2; exit 1; }; sh "$f"%s'
            % (_install_fetch(enroll_token), config.PUBLIC_URL, opts))


async def validate_host(host: HostIn, user, grants=None) -> dict:
    """SINGURA cale de validare pentru un host nou — `POST /api/hosts` şi importul CSV trec
    amândouă pe aici, ca un rând de CSV să nu poată crea ceva ce formularul ar refuza (sau
    invers). Întoarce valorile normalizate pe care le scrie `insert_host`."""
    ctype = conntypes.of(host.connection_type)
    # Un tip necunoscut („SSH", typo de script) era coerce TĂCUT la agent: 200 cu un host agent
    # şi credenţialul aruncat de credential_blob. PATCH-ul dădea deja 400 — acum şi POST-ul.
    if ctype not in conntypes.ALL:
        raise ApiError(400, "host.badType", "unknown connection type")
    # Numele gol trecea: UI-ul are `required`, dar API-ul (şi acum CSV-ul) nu — un host fără
    # nume e un rând pe care nu-l mai găseşti în sidebar.
    if not host.name.strip():
        raise ApiError(400, "host.nameRequired", "a host name is required")
    folder = norm_folder(host.folder)
    check_cred_policy(host.credential_policy)
    if ctype in conntypes.NETWORK and not host.hostname.strip():
        raise ApiError(400, "host.hostnameRequired", "hostname required for a direct connection")
    # review 3.9.1 (L-1): o ţintă DIRECTĂ (nu jump) e dialată de gateway — loopback refuzat de la salvare
    if ctype in conntypes.NETWORK and netnames.blocked_target(host.hostname.strip(),
                                                              direct=ctype not in conntypes.JUMP):
        # audit 2026-11-29 #6: metadatele cloud (credenţialele maşinii) şi link-local nu se salvează
        # ca ţintă; numele care se REZOLVĂ acolo sunt prinse la conectare (core)
        raise ApiError(400, "host.blockedTarget",
                       "that address is the cloud metadata service or a link-local address")
    if ctype in conntypes.SSH_FAMILY and not host.ssh_username.strip():
        raise ApiError(400, "ssh.userRequired", "an SSH username is required")
    # metoda de autentificare era scrisă orbeşte; un „pasword" dintr-un CSV ar fi dat un host
    # care nu se mai conectează niciodată, fără nicio explicaţie
    if ctype in conntypes.SSH_FAMILY and host.auth_method not in ("password", "key"):
        raise ApiError(400, "host.badAuthMethod", "auth_method must be password or key")
    if host.ssh_port is not None and not 1 <= host.ssh_port <= 65535:
        raise ApiError(400, "host.badPort", "the port must be between 1 and 65535")
    if ctype in conntypes.JUMP:
        # 3.6 (§A.11.4): o ţintă jump deschide TCP DIN hostul `via` — un pivot de reţea, deci
        # cere `forward.manage` acolo. Verificat înaintea existenţei: un `via` invizibil dă
        # acelaşi 404 ca unul inexistent. `grants=None` doar din apelanţi interni fără cerere.
        if grants is None:
            raise authz.not_found("host_id")
        await authz.require_on(grants, host.via_host_id, "forward.manage")
        via = await db.fetchone("SELECT connection_type FROM hosts WHERE id=?", host.via_host_id)
        if not via or not conntypes.is_agent(via):
            raise ApiError(400, "sshjump.needsAgent", "pick an agent host to reach the target through")
        # audit 2026-11-29 #9 / INV-04: ca la `create_forward` — un pivot prin un via `require_2fa`
        # cere factor PE via (fereastra lui de step-up), nu doar `forward.manage`
        await stepup.require_host_stepup(host.via_host_id, user)
    port = host.ssh_port or conntypes.default_port(ctype)
    # pin din testul de conexiune: doar cheia pe care TESTUL a văzut-o pe aceeaşi ţintă
    known = None
    if host.pin_hostkey:
        if ctype not in conntypes.SSH_FAMILY:
            raise ApiError(400, "hosttest.pinMismatch", "only SSH hosts have a host key to pin")
        known = verified_pin(user["id"], ctype, host.hostname, port, host.via_host_id, host.pin_hostkey)
    if host.pending_key_id and ctype not in conntypes.SSH_FAMILY:
        raise ApiError(400, "sshkey.notSsh", "SSH key generation is only for SSH hosts")
    return {"ctype": ctype, "port": port, "known": known, "folder": folder}


async def insert_host(host: HostIn, user, v: dict):
    """Scrie hostul validat de `validate_host`. Întoarce (rândul, tokenul de enroll, parola)."""
    ctype, port, known = v["ctype"], v["port"], v["known"]
    cred_blob, auth_method, policy = credential_blob(host), host.auth_method, host.credential_policy
    if host.pending_key_id:
        # revendicare ATOMICĂ (DELETE … RETURNING): cheia se leagă o singură dată, doar de userul ei
        cred_blob = await claim_pending_key(user["id"], host.pending_key_id)
        auth_method, policy = "key", "stored"
    token = security.new_token()
    enroll = security.new_token()[:32]
    ttl = max(300, min(30 * 86400, int(host.enroll_ttl or 3600)))   # 5 min .. 30 zile, implicit 1h
    pw = clean_enroll_pass(host.enroll_password)
    pass_hash = await security.hash_password_async(pw) if pw else None
    host_id = await db.execute(
        # `folder` lipsea din INSERT deşi `HostIn` îl acceptă: hostul creat direct într-un grup
        # ieşea mereu în afara lui, fără nicio eroare. Aceeaşi clasă cu PATCH-ul care accepta
        # câmpuri de conexiune şi le ignora.
        "INSERT INTO hosts(name, note, folder, token_hash, token_encrypted, enroll_token,"
        " enroll_expires, enroll_pass_hash, created, connection_type, hostname, ssh_username,"
        " ssh_port, auth_method, credential_encrypted, require_2fa, credential_policy, tags,"
        " via_host_id, ephemeral, known_hosts)"
        " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        host.name.strip(), host.note, v["folder"], security.sha256_hex(token),
        security.encrypt_secret(token), enroll,
        time.time() + ttl, pass_hash, time.time(),
        ctype, host.hostname.strip() or None, host.ssh_username.strip() or None,
        port, auth_method, cred_blob,
        int(host.require_2fa), policy, norm_tags(host.tags),
        host.via_host_id if ctype in conntypes.JUMP else None,
        1 if (host.ephemeral and ctype in conntypes.JUMP) else 0, known)
    security.clear_stepup_for_host(host_id)
    row = await db.fetchone("SELECT * FROM hosts WHERE id=?", host_id)
    return row, enroll, pw


# Cheia de host văzută de ultimul test, per (user, ţintă). Create/update acceptă `pin_hostkey`
# DOAR dacă e exact cheia de aici: clientul nu poate „inventa" un pin, poate doar confirma ce a
# văzut serverul. RAM, ~10 min — un restart îl goleşte (salvarea cade atunci pe TOFU).
HOSTKEY_TEST_TTL = 600.0


tested_hostkeys: dict = {}     # (user_id, via, host, port) -> (keyline, fingerprint, monotonic)


def test_target(user_id, ctype: str, hostname: str, port, via) -> tuple:
    jump = ctype in conntypes.JUMP
    return (user_id, int(via or 0) if jump else 0, (hostname or "").strip().lower(), int(port or 0))


def same_hostkey(a: str, b: str) -> bool:
    """Două linii de cheie publică OpenSSH sunt aceeaşi cheie (tip + blob; comentariul nu contează)."""
    pa, pb = (a or "").split(), (b or "").split()
    return len(pa) >= 2 and len(pb) >= 2 and pa[:2] == pb[:2]


def verified_pin(user_id, ctype: str, hostname: str, port, via, pin: str) -> str:
    """Linia de cheie de pinat (cea văzută de server, NU textul clientului) — sau 400. `pin` poate
    fi linia publică întoarsă de test sau amprenta ei SHA256."""
    ent = tested_hostkeys.get(test_target(user_id, ctype, hostname, port, via))
    pin = (pin or "").strip()
    if (ent and time.monotonic() - ent[2] <= HOSTKEY_TEST_TTL
            and (pin == ent[1] or same_hostkey(pin, ent[0]))):
        return ent[0]
    raise ApiError(400, "hosttest.pinMismatch",
                   "pin_hostkey does not match the host key seen by a recent connection test "
                   "of this target — run the test again")


async def claim_pending_key(user_id, pending_id: str) -> str:
    """Revendicare ATOMICĂ (DELETE … RETURNING): blobul criptat al privatei, o singură dată."""
    row = await db.execute_returning(
        "DELETE FROM pending_ssh_keys WHERE id=? AND user_id=? AND created>=? "
        "RETURNING credential_encrypted",
        pending_id, user_id, time.time() - core.PENDING_KEY_TTL)
    if not row:
        raise ApiError(400, "sshkey.pendingMissing",
                       "the generated key expired or does not exist — generate a new one")
    return row["credential_encrypted"]


# 3.7.0 — re-enrolarea unui host şterge starea lui mTLS, ca pe pin-ul de instanţă (INV-12): clichetul cade
# (noua instalare se conectează întâi cu tokenul) şi serialele vechi nu mai sunt valabile (certificatul
# de pe vechea maşină e revocat). Fragment SQL comun celor două căi de re-enrolare.
MTLS_RESET = ("mtls_required=0, mtls_serial=NULL, mtls_serial_next=NULL, mtls_not_after=NULL, "
              "mtls_last=NULL, mtls_next_at=NULL")

