"""Avertizarea la expirarea tokenurilor de automatizare (3.13, decizia ownerului).

Un token de automatizare expiră OBLIGATORIU (cel mult TOKEN_MAX_DAYS) şi nu se reînnoieşte singur:
reînnoirea rămâne manuală — un om cu parolă (şi 2FA, unde e cerut) creează un token nou şi îl pune
în sistemul extern. Fără avertizare, integraţia (Kolokat) se opreşte în ziua expirării şi nimeni
nu află de ce. Aici, o dată pe zi (janitor-ul din main.py), pentru fiecare token încă valid:

- la cel mult 14 zile până la expirare, apoi din nou la cel mult 3 zile, pleacă O DATĂ per prag:
  o alertă de instanţă (email + în aplicaţie, la cei cu `security.view`, ca orice `admin_change`)
  şi evenimentul de webhook `token.expiring`;
- pragul anunţat se ţine în `api_tokens.expiry_warned` (0 / 14 / 3), revendicat ATOMIC înainte de
  trimitere, ca o repornire sau două treceri suprapuse să nu dubleze anunţul;
- tokenurile revocate nu mai există (revocarea şterge rândul), cele deja expirate sunt sărite.

Nimic din token nu pleacă: doar id-ul rândului, numele, scopurile, expirarea.
"""
from __future__ import annotations

import logging
import math
import time

from . import db, email_alerts, inthook

log = logging.getLogger("webterm")

THRESHOLDS = (14, 3)          # zile; descrescător
DAY = 86400.0


def _due(days_left: float) -> int:
    """Cel mai strâns prag atins (3 înainte de 14); 0 = niciunul."""
    due = 0
    for t in THRESHOLDS:
        if days_left <= t:
            due = t
    return due


async def check(now: float | None = None) -> int:
    """O trecere. Întoarce câte avertizări au plecat."""
    now = time.time() if now is None else now
    rows = await db.fetchall(
        "SELECT id, name, scopes, expires, COALESCE(expiry_warned, 0) AS warned FROM api_tokens"
        " WHERE expires > ? AND expires <= ?", now, now + max(THRESHOLDS) * DAY)
    sent = 0
    for r in rows:
        days_left = (r["expires"] - now) / DAY
        due = _due(days_left)
        # deja anunţat la pragul ăsta sau la unul mai strâns (un token creat cu 2 zile primeşte
        # direct anunţul de 3 zile, nu şi pe cel de 14)
        if not due or (r["warned"] and r["warned"] <= due):
            continue
        claimed = await db.execute_returning(
            "UPDATE api_tokens SET expiry_warned=? WHERE id=? AND COALESCE(expiry_warned, 0)=?"
            " RETURNING id", due, r["id"], r["warned"])
        if claimed is None:
            continue                # altă trecere l-a anunţat între timp
        days = max(1, math.ceil(days_left))
        scopes = [s for s in (r["scopes"] or "").split(",") if s]
        log.warning("automation token %s expires in %d day(s); renew it by hand", r["name"], days)
        email_alerts.notify_security_change(
            "the automation token '%s' (scopes: %s) expires in %d day(s); create a new one and "
            "update the system that uses it" % (r["name"], ",".join(scopes), days),
            "-", "", fleet=True, what_key="api_token_expiring",
            what_params={"name": r["name"], "scopes": ",".join(scopes), "days": days},
            advice="Tokens are not renewed automatically: a person signs in, creates a new token "
                   "and replaces the old one in the system that uses it.")
        inthook.token_expiring(r["id"], r["name"], scopes, int(r["expires"]), days)
        sent += 1
    return sent
