"""Primul Owner din mediu (3.13): o instalare pornită de un orchestrator, fără pagina de setup.

Ce face pagina de setup (`api.py` `[setup]` `/api/setup`) şi deci ce face şi asta, nimic în plus:
creează primul cont (email + parolă locală, aceeaşi politică de parolă şi aceeaşi validare de
email) şi îi dă rolul Owner peste toată flota. Nimic altceva nu se configurează acolo.

Reguli (fail closed):
- Se aplică DOAR când DB-ul nu are niciun cont, şi o singură dată: INSERT condiţionat atomic de
  „niciun user", la fel ca setup-ul, în aceeaşi tranzacţie cu legătura Owner şi cu marcajul
  APPLIED_KEY. Marcaj prezent + niciun cont → pornirea e REFUZATĂ (nu se recreează Owner-ul). După aceea variabilele sunt ignorate pentru totdeauna (o
  linie de jurnal la fiecare pornire, ca operatorul să ştie că poate scoate fişierul cu parola).
- Rulează în lifespan, ÎNAINTEA lui `api.init_setup_token()` şi înainte ca uvicorn să accepte
  vreo conexiune: nimeni nu poate câştiga cursa la /setup cât timp bootstrap-ul e configurat.
- Parola vine NUMAI dintr-un fişier (`WEBTERM_BOOTSTRAP_OWNER_PASSWORD_FILE`). Parola direct în
  mediu refuză pornirea, oricând: ar fi citibilă din `Config.Env` (vezi `config._secret`).
- Configuraţie incompletă, fişier lipsă/gol/ilizibil, email invalid sau parolă care nu trece
  politica → pornirea e REFUZATĂ (instalarea goală nu deschide setup-ul în locul ei: cine a cerut
  bootstrap nu se aşteaptă la o pagină de setup deschisă oricui ajunge primul).
- Contul creat are parolă locală → e break-glass (INV-07); fără 2FA, exact ca setup-ul.
- Nu există un bootstrap „doar SSO" (Owner desemnat prin email la primul login OIDC): codul de SSO
  nu are conceptul, iar un Owner fără parolă locală ar încălca INV-07.
"""

import logging
import time
from pathlib import Path

from . import audit, authz, config, db, owners, security
from .errors import ApiError

log = logging.getLogger("webterm")

ENV_EMAIL = "WEBTERM_BOOTSTRAP_OWNER_EMAIL"
ENV_PASSWORD_FILE = "WEBTERM_BOOTSTRAP_OWNER_PASSWORD_FILE"
ENV_PASSWORD = "WEBTERM_BOOTSTRAP_OWNER_PASSWORD"
APPLIED_KEY = "bootstrap_owner_applied"


class Refused(Exception):
    """Configuraţia de bootstrap nu poate fi aplicată → pornirea se opreşte (mesaj fără secrete)."""


def configured() -> bool:
    return bool(config.BOOTSTRAP_OWNER_EMAIL or config.BOOTSTRAP_OWNER_PASSWORD_FILE)


def _read_password(path: str) -> str:
    try:
        raw = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise Refused("%s=%r cannot be read (%s)" % (ENV_PASSWORD_FILE, path, type(e).__name__)) from None
    # doar newline-ul de la capăt (echo > fişier); spaţiile din interior sau de la capete pot fi
    # parte din parolă — pagina de setup nu le taie nici ea
    pw = raw.rstrip("\r\n")
    if not pw:
        raise Refused("%s=%r is empty" % (ENV_PASSWORD_FILE, path))
    return pw


async def apply() -> bool:
    """True dacă a creat Owner-ul acum. Ridică Refused când pornirea trebuie oprită."""
    if config.BOOTSTRAP_OWNER_PASSWORD_IN_ENV:
        raise Refused("%s is set: the bootstrap password is read from a file only "
                      "(%s), never from the environment — remove it" % (ENV_PASSWORD, ENV_PASSWORD_FILE))
    if not configured():
        return False
    has_users = await db.fetchone("SELECT id FROM users LIMIT 1")
    if not has_users and await db.get_setting(APPLIED_KEY):
        # „O singură dată" real: marcajul spune că bootstrap-ul a creat deja Owner-ul, dar nu mai e
        # niciun cont (DB golit de mână, restaurare parţială). Recrearea tăcută a Owner-ului din
        # mediu ar fi o a doua aplicare pe care nimeni n-a cerut-o → refuz; operatorul decide.
        raise Refused("this instance was bootstrapped once already (app_settings key %r) but has "
                      "no account now; the Owner is not recreated silently. To bootstrap again on "
                      "purpose, delete that key from the database (or start from an empty data "
                      "volume); to use the setup page instead, unset %s and %s"
                      % (APPLIED_KEY, ENV_EMAIL, ENV_PASSWORD_FILE))
    if has_users:
        # aplicat deja (sau instalare configurată din UI): ignorat pentru totdeauna, fără să citim
        # fişierul cu parola şi fără să refuzăm pornirea unei instalări care merge
        if await db.get_setting(APPLIED_KEY):
            log.info("bootstrap: %s is set but the instance already has accounts — ignored "
                     "(applied once already; the password file can be removed)", ENV_EMAIL)
        else:
            log.info("bootstrap: %s is set but the instance already has accounts — ignored",
                     ENV_EMAIL)
        return False
    email = (config.BOOTSTRAP_OWNER_EMAIL or "").strip().lower()
    path = config.BOOTSTRAP_OWNER_PASSWORD_FILE
    if not email or not path:
        raise Refused("set both %s and %s, or neither" % (ENV_EMAIL, ENV_PASSWORD_FILE))
    if not security.valid_email(email):
        raise Refused("%s is not a valid email address" % ENV_EMAIL)
    pw = _read_password(path)
    try:
        security.check_password_policy(pw, "bootstrap password")
    except ApiError as e:
        raise Refused("%s: %s" % (ENV_PASSWORD_FILE, e.detail)) from None
    pw_hash = await security.hash_password_async(pw)
    del pw
    now = time.time()
    # Aceeaşi revendicare ATOMICĂ ca /api/setup (owners.create_first_owner): contul, legătura
    # Owner @ all (INV-07: are parolă locală) şi marcajul „aplicat o dată" într-o singură
    # tranzacţie — fie toate trei, fie nimic (un cont fără drepturi ar închide setup-ul degeaba).
    marker = ("INSERT INTO app_settings(key, value) VALUES(?,?) "
              "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (APPLIED_KEY, str(now)))
    try:
        uid = await owners.create_first_owner(email, pw_hash, now, extra=[marker])
    except owners.FirstOwnerFailed:
        raise Refused("the Owner role could not be bound to the bootstrap account; nothing was created") from None
    if uid is None:
        raise Refused("another account appeared during bootstrap — refusing to continue")
    authz.bump_epoch()
    await audit.record(now, email, "", "BOOT", "/bootstrap", 201,
                       "first Owner created from the environment (%s)" % ENV_EMAIL,
                       actor_id=uid)
    log.warning("bootstrap: created the first Owner %s from %s — the setup page is closed",
                email, ENV_EMAIL)
    return True
