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
        except (sqlite3.Error, MemoryError):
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


def main(argv):
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (CHILD_MEM, CHILD_MEM))
    except (ImportError, ValueError, OSError):
        pass
    try:
        out = {"ok": True, "since": check(argv[1])}
    except Refused as e:
        out = {"ok": False, "reason": e.reason, "detail": e.detail}
    except MemoryError:
        out = {"ok": False, "reason": "corrupt", "detail": ""}
    sys.stdout.write(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
