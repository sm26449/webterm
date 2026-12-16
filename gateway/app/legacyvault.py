"""The 3.7 vault inventory and the FK_legacy proof (3.8, encryption at rest; H4, R-H2).

One place for "does this 32-byte legacy key really open this database": the boot's migration
(bootkeys.prove_legacy_key on the live volume and on a 3.7 staged set) and every restore of a
pre-3.8 archive (backup: the legacy import onto a protected volume, a 3.7 restore onto a legacy
volume, and the host-side `hostops verify`) run exactly this code on exactly the database they
will publish. A low module (config, keys only): backup.py and security.py import it, bootkeys
re-exports it.

INV-14 (docs/design/INVARIANTS.md): a foreign 32-byte file never becomes FK_legacy.
"""
import base64
import os
import sqlite3
import stat
import urllib.parse

from cryptography.fernet import Fernet, InvalidToken

from . import config, dbprobe, keys

DB_NAME = "webterm.db"
# Constantele, clasificarea şi inventarul stau în dbprobe.py (doar biblioteca standard), ca
# inventarul unei baze ÎNCĂRCATE să poată rula într-un proces separat; aici rămân numele lor.
from .dbprobe import (FK_PREFIX, FK_LEGACY_PREFIX, _FERNET_RE, _DECRYPT_BUDGET,  # noqa: E402,F401
                      _FIRST_PER_SOURCE, _MAX_VAULT_VALUES, _JSON_DEPTH, _Unclassifiable,
                      VaultInventory, _vault_value, _classify_column, _walk_json,
                      _classify_setting_str, _classify_setting, legacy_inventory, legacy_candidates)

# ── item 3: FK_legacy proven on the database ────────────────────────────────


def _db_uri(dir_fd, base_path=None) -> str:
    # prin fd-ul fixat al directorului (nu printr-o nouă rezolvare a căii): acelaşi director pe
    # care l-a inventariat lock-ul. immutable=1: SQLite nu creează -wal/-shm şi nu ia lock-uri,
    # deci proba nu scrie nimic în volum (garanţia „refuz = nimic schimbat”). Fiindcă immutable
    # ignoră WAL-ul, un WAL nevid e refuzat ÎNAINTE de citire (H4).
    return "file:%s?mode=ro&immutable=1" % urllib.parse.quote(_db_path(dir_fd, base_path), safe="/")


def _db_path(dir_fd, base_path=None) -> str:
    base = "/proc/self/fd/%d" % dir_fd
    return os.path.join(base if os.path.isdir(base) else str(base_path or config.DATA_DIR), DB_NAME)


def _side_file_pending(dir_fd, name) -> bool:
    try:
        return os.stat(name, dir_fd=dir_fd, follow_symlinks=False).st_size > 0
    except FileNotFoundError:
        return False
    except OSError:
        return True                     # nu ştim → tratat ca nescris în fişier (mai strict)


def prove_legacy_key(dir_fd, secret: bytes, kind: str = keys.KIND_INVALID_KEY, base_path=None,
                     isolated=None) -> str:
    """§12.9 checklist item 3 + 9, H4. Before `secret` becomes FK_legacy:
      - a non-empty `webterm.db-wal` (or a hot `-journal`) → refuse (`legacy-db-wal-pending`)
        BEFORE any read: the probe reads the file only (immutable, writes nothing), so values
        still in the WAL would be invisible. Stop the 3.7 gateway cleanly first (a clean stop
        checkpoints the WAL), or start once without the key and stop it;
      - the complete inventory (legacy_inventory): a value with the 3.8 FK prefix → refuse
        (`legacy-db-has-protected-values`, a mixed set is never migrated); an unclassifiable
        value → `legacy-db-unclassifiable`; over the cap → `legacy-db-inventory-too-large`;
      - encrypted values present → at least one of the decryption budget must decrypt with
        `secret` ("proven"); none → refuse (`legacy-key-unproven`): a foreign 32-byte file
        never becomes FK_legacy;
      - no encrypted value at all → eligible ("no-ciphertext").
    Returns "proven" or "no-ciphertext"; refuses with BootRefused(kind)."""
    try:
        st = os.stat(DB_NAME, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        if _side_file_pending(dir_fd, DB_NAME + "-wal"):
            raise keys.BootRefused("legacy-db-wal-pending", DB_NAME + "-wal", kind) from None
        return "no-ciphertext"
    except OSError as e:
        raise keys.BootRefused("legacy-db-unreadable", "%s: %s" % (DB_NAME, e.strerror), kind) from None
    if not stat.S_ISREG(st.st_mode):
        raise keys.BootRefused("legacy-db-not-regular", DB_NAME, kind)
    for side in ("-wal", "-journal"):
        if _side_file_pending(dir_fd, DB_NAME + side):
            raise keys.BootRefused("legacy-db-wal-pending", DB_NAME + side, kind)
    if isolated is not None:
        # `isolated` (secunde) îl dă doar verificarea unui fişier ÎNCĂRCAT: baza lui e intrare
        # străină, iar inventarul (interogări pe schema ei, JSON din app_settings) poate fi făcut
        # oricât de scump în timp şi memorie. Rulează deci în proces separat, cu memorie plafonată,
        # oprit la termen (dbprobe.py); cheia NU ajunge acolo, decriptarea rămâne aici. Volumul
        # propriu, la pornire, rămâne în proces şi fără termen (o bază mare trebuie să pornească).
        try:
            # calea reală a directorului (`/proc/self/fd/N` e al acestui proces, nu al copilului);
            # apelantul dă un director de lucru privat
            count, tried = dbprobe.inventory_in_child(
                os.path.join(str(base_path or config.DATA_DIR), DB_NAME), isolated)
        except dbprobe.ProbeLimit:
            raise keys.BootRefused("legacy-db-check-timeout", DB_NAME, kind) from None
        except _Unclassifiable as e:
            raise keys.BootRefused(e.reason, e.where, kind) from None
        except dbprobe.Refused:
            raise keys.BootRefused("legacy-db-unreadable", DB_NAME, kind) from None
    else:
        try:
            con = sqlite3.connect(_db_uri(dir_fd, base_path), uri=True, timeout=2)
            try:
                inv = legacy_inventory(con)
            finally:
                con.close()
        except _Unclassifiable as e:
            raise keys.BootRefused(e.reason, e.where, kind) from None
        except sqlite3.Error:
            raise keys.BootRefused("legacy-db-unreadable", DB_NAME, kind) from None
        count, tried = inv.count, inv.budget()
    if not count:
        return "no-ciphertext"
    f = Fernet(base64.urlsafe_b64encode(secret))
    for v in tried:
        if v.startswith(FK_LEGACY_PREFIX):
            v = v[len(FK_LEGACY_PREFIX):]
        try:
            f.decrypt(v.encode())
            return "proven"
        except (InvalidToken, ValueError, TypeError):
            continue
    raise keys.BootRefused("legacy-key-unproven", "%s does not decrypt any of %d (of %d) encrypted "
                           "value(s)" % (keys.LEGACY_SECRET, len(tried), count), kind)
