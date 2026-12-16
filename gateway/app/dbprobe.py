"""Verificarea unei baze SQLite venite dintr-un backup: integritate, schema minimă, vechime.

De ce e un modul separat, doar cu biblioteca standard: baza dintr-o arhivă ÎNCĂRCATĂ e intrare
străină, iar schema ei poate face verificarea oricât de scumpă. `PRAGMA integrity_check`
recalculează expresiile indexurilor; o expresie fără salturi (`f(a)+f(a)+…`) e un singur pas al
maşinii SQLite, deci un termen pus pe handler-ul de progres nu o întrerupe, iar valorile
intermediare ţin gigabyţi de memorie (revizuirea din 2026-12-16: 874 de octeţi încărcaţi, 73 s şi
5 GB). Singura limită care ţine e a sistemului de operare: verificarea unei baze străine rulează
într-un proces-copil (`python dbprobe.py <cale>`), cu memorie plafonată şi oprit la termen de
părinte. Bazele proprii (snapshot-urile instalaţiei) se verifică în proces, cu `check()`.
"""
import json
import re
import sqlite3
import sys
import urllib.parse

REQUIRED_TABLES = ("users", "hosts", "sessions", "app_settings")
CHILD_MEM = 512 * 1024 * 1024       # o bază reală se verifică în câţiva MB (cache-ul SQLite e mic)


class Refused(ValueError):
    """`reason`: "corrupt" | "missing" | "not-ordinary"; `detail`: numele tabelelor."""

    def __init__(self, reason, detail=""):
        super().__init__(reason)
        self.reason, self.detail = reason, detail


def check(path, hook=None, step=200):
    """→ MIN(users.created) ca număr finit, sau None. Ridică Refused.
    `hook`: handler de progres SQLite (întoarce nenul ca să oprească); o oprire de către el iese
    tot ca Refused("corrupt"), apelantul ştie dacă el a oprit."""
    # immutable=1: SQLite nu creează -wal/-shm lângă fişier şi nu ia lock-uri
    con = sqlite3.connect("file:%s?mode=ro&immutable=1" % urllib.parse.quote(path, safe="/"), uri=True)
    if hook is not None:
        con.set_progress_handler(hook, step)
    try:
        try:
            con.execute("PRAGMA trusted_schema=OFF")
            r = con.execute("PRAGMA integrity_check").fetchone()[0]
        except sqlite3.Error:
            r = None
        if r != "ok":
            raise Refused("corrupt")
        try:
            tables = {row[0]: row[1] for row in
                      con.execute("SELECT name, sql FROM sqlite_master WHERE type='table'")}
        except sqlite3.Error:
            raise Refused("corrupt") from None
        missing = [t for t in REQUIRED_TABLES if t not in tables]
        if missing:
            raise Refused("missing", ", ".join(missing))
        # Tabelele pe care le citim trebuie să fie tabele obişnuite: fără tabele virtuale (fts5,
        # rtree) şi fără coloane generate sau ascunse. Schema gateway-ului nu are niciuna.
        for t in REQUIRED_TABLES:
            try:
                plain = str(tables[t] or "").lstrip().upper().startswith("CREATE TABLE") and all(
                    row[6] == 0 for row in con.execute('PRAGMA table_xinfo("%s")' % t))
            except sqlite3.Error:
                plain = False
            if not plain:
                raise Refused("not-ordinary", t)
        try:
            since = con.execute("SELECT MIN(created) FROM users").fetchone()[0]
        except sqlite3.Error:
            return None
        # ajunge într-un răspuns JSON: doar un număr finit
        if isinstance(since, bool) or not isinstance(since, (int, float)) or since != since \
                or since in (float("inf"), float("-inf")):
            return None
        return since
    finally:
        con.close()


# ── inventarul valorilor criptate ale unei baze 3.7 (mutat din legacyvault.py) ─────────────────
# 3.8 (ENCRYPTION-AT-REST.md §12.2): prefixul numeşte cheia valorii (security le re-exportă)
FK_PREFIX = "FK:"
FK_LEGACY_PREFIX = "FKL:"
# Un token Fernet: versiunea 0x80 → base64 url-safe începe cu „gA”; minim ~100 de caractere.
_FERNET_RE = re.compile(r"^gA[A-Za-z0-9_-]{60,}={0,2}$")
# H4: INVENTARUL e complet (fiecare rând al fiecărei coloane `*_encrypted` şi al app_settings,
# citit în flux, fără LIMIT înaintea clasificării); doar DECRIPTAREA are buget. Plafonul
# inventarului e un refuz explicit, niciodată „no-ciphertext”.
_DECRYPT_BUDGET = 256         # valori încercate cel mult (regula „măcar una se decriptează”)
_FIRST_PER_SOURCE = 4         # primele valori ale fiecărei surse intră în buget înaintea restului
_MAX_VAULT_VALUES = 500_000   # valori de seif clasificate; peste → refuz legacy-db-inventory-too-large
_JSON_DEPTH = 16


class _Unclassifiable(Exception):
    def __init__(self, reason, where):
        super().__init__(where)
        self.reason = reason
        self.where = where


class VaultInventory:
    """H4: what the 3.7 schema can hold encrypted, classified exhaustively. `count` = every
    vault-shaped value seen; `candidates` = the decryption budget (first values of each source
    first, then the rest in order). A `FK:` value anywhere, an unclassifiable value or an
    inventory over the cap raise _Unclassifiable while scanning."""

    def __init__(self):
        self.count = 0
        self.candidates = []
        self._rest = []
        self._per_source = {}

    def add(self, v, where):
        self.count += 1
        if self.count > _MAX_VAULT_VALUES:
            raise _Unclassifiable("legacy-db-inventory-too-large", "more than %d encrypted values"
                                  % _MAX_VAULT_VALUES)
        n = self._per_source.get(where, 0)
        self._per_source[where] = n + 1
        if n < _FIRST_PER_SOURCE:
            if len(self.candidates) < _DECRYPT_BUDGET:
                self.candidates.append(v)
        elif len(self.candidates) + len(self._rest) < _DECRYPT_BUDGET:
            self._rest.append(v)

    def budget(self):
        return (self.candidates + self._rest)[:_DECRYPT_BUDGET]


def _vault_value(v: str):
    """Classify one string: "fk" (3.8 FK: prefix), "candidate" (a Fernet token, optionally with
    the FKL: prefix), "bad" (vault-shaped but not a token: a broken FKL: value or a damaged
    token), or None (not a vault value: a placeholder, plain text)."""
    if v.startswith(FK_PREFIX):
        return "fk"
    if v.startswith(FK_LEGACY_PREFIX):
        return "candidate" if _FERNET_RE.match(v[len(FK_LEGACY_PREFIX):]) else "bad"
    if _FERNET_RE.match(v):
        return "candidate"
    return None


def _classify_column(inv, v, where):
    if v is None or v == "":
        return
    if not isinstance(v, str):
        # 3.7 scrie doar text în coloanele *_encrypted: un BLOB/număr nu se poate clasifica
        raise _Unclassifiable("legacy-db-unclassifiable", where)
    kind = _vault_value(v)
    if kind == "fk":
        raise _Unclassifiable("legacy-db-has-protected-values", where)
    if kind == "candidate":
        inv.add(v, where)
    elif kind == "bad" or v.startswith("gA"):
        # „arată” a token (prefixul versiunii Fernet) dar nu e unul întreg: nu ştim ce e → refuz
        raise _Unclassifiable("legacy-db-unclassifiable", where)
    # altfel: placeholder / text fără formă de seif — nu dovedeşte şi nu infirmă cheia


def _walk_json(inv, doc, where, depth=0):
    if depth > _JSON_DEPTH:
        raise _Unclassifiable("legacy-db-unclassifiable", where)
    if isinstance(doc, dict):
        items = doc.values()
    elif isinstance(doc, list):
        items = doc
    else:
        items = (doc,)
    for x in items:
        if isinstance(x, (dict, list)):
            _walk_json(inv, x, where, depth + 1)
        elif isinstance(x, str):
            _classify_setting_str(inv, x, where)


def _classify_setting_str(inv, v, where):
    kind = _vault_value(v.strip())
    if kind == "fk":
        raise _Unclassifiable("legacy-db-has-protected-values", where)
    if kind == "bad":
        raise _Unclassifiable("legacy-db-unclassifiable", where)
    if kind == "candidate":
        inv.add(v.strip(), where)


def _classify_setting(inv, key, value):
    where = "app_settings[%s]" % str(key)[:64]
    if value is None or value == "":
        return
    if isinstance(value, (bytes, bytearray, memoryview)):
        b = bytes(value)
        if b"gA" in b or FK_PREFIX.encode() in b:
            raise _Unclassifiable("legacy-db-unclassifiable", where)
        return
    if not isinstance(value, str):
        return                                  # număr: nu e valoare de seif
    v = value.strip()
    if v[:1] in ("{", "["):
        try:
            doc = json.loads(v)
        except RecursionError:
            # imbricare absurdă: nu o putem parcurge, deci nu putem spune că nu ascunde o valoare
            raise _Unclassifiable("legacy-db-unclassifiable", where) from None
        except ValueError:
            doc = None
        if doc is None and v not in ("null",):
            # nu se parsează, dar poate ascunde un token / un FK: → nu-l putem clasifica
            if "gA" in v or FK_PREFIX in v:
                raise _Unclassifiable("legacy-db-unclassifiable", where)
            return
        _walk_json(inv, doc, where)
        return
    _classify_setting_str(inv, v, where)


def legacy_inventory(con) -> VaultInventory:
    """H4: every encrypted value the 3.7 schema can hold, without knowing the schema version:
    each `*_encrypted` column of each table (every non-empty row, streamed) and every
    app_settings value that is, or holds as JSON at any depth, a Fernet token (SMTP password,
    cloud credentials, the agents' CA key). Raises _Unclassifiable (see VaultInventory)."""
    inv = VaultInventory()
    tables = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")]
    for t in tables:
        qt = '"%s"' % t.replace('"', '""')
        cols = [r[1] for r in con.execute("PRAGMA table_info(%s)" % qt)]
        for c in cols:
            if not str(c).endswith("_encrypted"):
                continue
            qc = '"%s"' % str(c).replace('"', '""')
            where = "%s.%s" % (t, c)
            # fără LIMIT: cursorul curge rând cu rând, clasificarea vede tot
            for (v,) in con.execute("SELECT %s FROM %s WHERE %s IS NOT NULL" % (qc, qt, qc)):
                _classify_column(inv, v, where)
    if "app_settings" in tables:
        for k, v in con.execute("SELECT key, value FROM app_settings"):
            _classify_setting(inv, k, v)
    return inv


def legacy_candidates(con) -> list:
    """The decryption budget of legacy_inventory (kept for callers and tests)."""
    return legacy_inventory(con).budget()


class ProbeLimit(Exception):
    """Copilul a depăşit termenul sau memoria (ori nu a putut porni): baza nu se poate verifica
    în limite."""


# Un token poate fi mare: o cheie SSH RSA-4096 criptată are ~4,6 KiB, iar 120 de hosturi cu chei
# RSA-2048 umplu bugetul cu 256 de tokenuri de câte 2,4 KiB. Deci nu refuzăm pe mărime: copilul
# sare peste un token uriaş şi se opreşte din adăugat la buget când acesta ajunge la BUDGET_BYTES
# (numărul de valori rămâne exact).
_TOKEN_MAX = 64 * 1024
BUDGET_BYTES = 256 * 1024
OUT_MAX = 2 * BUDGET_BYTES           # bugetul, plus ghilimele/virgule JSON şi câmpurile mici


def _run_child(mode, path, secs):
    """Rulează acest fişier ca script (`-I`: fără mediu Python, fără directorul curent în calea de
    import). → dict-ul JSON scris de copil. ProbeLimit la termen, la memorie sau la orice eşec."""
    import subprocess
    try:
        # env gol: copilul nu moşteneşte mediul gateway-ului (acolo pot sta chei puse prin valoare)
        r = subprocess.run([sys.executable, "-I", __file__, mode, path], stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=secs, close_fds=True,
                           env={})
    except (subprocess.TimeoutExpired, OSError):
        raise ProbeLimit() from None
    if r.returncode != 0 or len(r.stdout) > OUT_MAX:
        raise ProbeLimit()
    try:
        out = json.loads(r.stdout.decode("utf-8"))
    except ValueError:
        raise ProbeLimit() from None
    if not isinstance(out, dict) or out.get("limit"):
        raise ProbeLimit()
    return out


def check_in_child(path, secs):
    """`check(path)` într-un proces separat. → MIN(users.created) sau None; Refused; ProbeLimit."""
    out = _run_child("check", path, secs)
    if not out.get("ok"):
        raise Refused(str(out.get("reason")), str(out.get("detail") or "")[:200])
    since = out.get("since")
    return since if isinstance(since, (int, float)) and not isinstance(since, bool) else None


def inventory_in_child(path, secs):
    """`legacy_inventory` într-un proces separat. → (număr de valori, bugetul de decriptare).
    Ridică _Unclassifiable (ca inventarul în proces), Refused (baza nu se citeşte), ProbeLimit."""
    out = _run_child("inventory", path, secs)
    if not out.get("ok"):
        if out.get("unclassifiable"):
            raise _Unclassifiable(str(out.get("reason"))[:64], str(out.get("where") or "")[:200])
        raise Refused("corrupt")
    count, budget = out.get("count"), out.get("budget")
    if (not isinstance(count, int) or isinstance(count, bool) or count < 0 or not isinstance(budget, list)
            or len(budget) > _DECRYPT_BUDGET
            or not all(isinstance(v, str) and len(v) <= _TOKEN_MAX for v in budget)):
        raise ProbeLimit()
    return count, budget


_VIRTUAL_RE = re.compile(r"\s*CREATE\s+VIRTUAL\b", re.I)


def _child_inventory(path):
    con = sqlite3.connect("file:%s?mode=ro&immutable=1" % urllib.parse.quote(path, safe="/"), uri=True, timeout=2)
    try:
        con.execute("PRAGMA trusted_schema=OFF")
        # o bază 3.7 nu are tabele virtuale; una (fts5 peste un view cu o expresie grea) făcea din
        # citirea unei coloane un calcul oricât de scump
        # ce spune SQLite însuşi despre tabele (un comentariu între CREATE şi VIRTUAL păcălea
        # potrivirea pe text); pe un SQLite fără `table_list` (< 3.37) rămâne textul
        try:
            kinds = [str(row[2]) for row in con.execute("PRAGMA table_list")]
        except sqlite3.Error:
            kinds = []
        if "virtual" in kinds:
            raise _Unclassifiable("legacy-db-unclassifiable", "virtual table")
        for (sql,) in con.execute("SELECT sql FROM sqlite_master WHERE type='table'"):
            if _VIRTUAL_RE.match(str(sql or "")):
                raise _Unclassifiable("legacy-db-unclassifiable", "virtual table")
        inv = legacy_inventory(con)
    finally:
        con.close()
    budget, used = [], 0
    for v in inv.budget():
        if len(v) > _TOKEN_MAX:
            continue
        if used + len(v) > BUDGET_BYTES:
            break
        budget.append(v)
        used += len(v)
    return {"ok": True, "count": inv.count, "budget": budget}


def main(argv):
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (CHILD_MEM, CHILD_MEM))
    except (ImportError, ValueError, OSError):
        pass
    mode, path = argv[1], argv[2]
    try:
        if mode == "inventory":
            out = _child_inventory(path)
        else:
            out = {"ok": True, "since": check(path)}
    except Refused as e:
        out = {"ok": False, "reason": e.reason, "detail": e.detail}
    except _Unclassifiable as e:
        out = {"ok": False, "unclassifiable": True, "reason": e.reason, "where": str(e.where)[:200]}
    except sqlite3.Error:
        out = {"ok": False, "reason": "corrupt", "detail": ""}
    except (MemoryError, RecursionError):
        out = {"limit": True}
    sys.stdout.write(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
