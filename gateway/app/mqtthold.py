"""The restore hold of MQTT event publishing (3.9, docs/design/EVENT-PUBLISHING.md §12).

A restored or moved database must not publish as the original: two writers on one deployment id
replace each other's snapshot, and a copy describes another fleet. This module decides, at every
boot, whether publishing is **held**, and owns the one place that lifts the hold (the Owner's
decision). `mqttlink._may_connect()` consults `STATE` before any socket is opened.

The hold is re-derived from durable facts only, never remembered:

- **the receipt** `DATA_DIR/restore-receipt.json` (written by `backup.write_receipt` where a restore
  became irreversible). Parsed → identity = its id; readable but malformed → a stable file identity
  a decision can bind to; unreadable → no proof possible, a per-boot token, the decision refuses
  (`settings.mqttReceiptUnreadable`). A receipt whose identity equals `mqtt_resolved_receipt` was
  already decided: the boot only completes its unlink.
- **the binding** `app_settings.mqtt_binding = {id, installation, origin}`: the installation id of
  the keyring this process opened (after an apply: the re-opened restored ring; `legacy` on a 3.7
  volume) and the canonical origin of `PUBLIC_URL`. A deployment id without a matching binding holds.
- `bootkeys.STATE["restore_applied"]`: the current boot applied a restore (also held when, for any
  reason, no receipt is found).

The decision commits through **the writer**: one dedicated SQLite connection with
`synchronous=FULL` and `BEGIN IMMEDIATE` (the shared connection is NORMAL and shared by every
coroutine, so `db.transaction()` is not for this), used from one coroutine at a time under
`WRITER.lock`. Order (serialized under that lock): decision commit → re-read the receipt and unlink
it only if its identity still is the resolved one → the supervisor is told, and its first
connect commits the new incarnation (`mqttevents.ensure_incarnation`, under the same lock).

INV-15 (docs/design/INVARIANTS.md): a restored or moved instance does not connect to the broker until
an Owner decides; every boot re-derives the hold; nothing here is cached across processes.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import os
import re
import secrets
import time
import urllib.parse

import aiosqlite

from . import backup, bootkeys, config, db

log = logging.getLogger("webterm")

K_ID = "mqtt_id"
K_EVENTS_LOST = "mqtt_events_lost"            # mqttqueue.K_LOST (pierderile lăsate la oprirea curată)
K_BINDING = "mqtt_binding"
K_LINEAGE = "mqtt_lineage"
K_RESOLVED = "mqtt_resolved_receipt"
LINEAGE_MAX = 9                       # [current, ≤ 8 predecessors] (§4.2)
_INC = re.compile(r"^[0-9a-f]{16}$")
_MQTT_ID = re.compile(r"^[a-z2-7]{26}$")

# Starea curentă a opririi. `derived` False = încă necalculată → mqttlink refuză orice conexiune.
STATE: dict = {"derived": False, "held": True, "reasons": (), "hold_rev": "", "receipt": "none",
               "unreadable": False, "unlink_failed": False, "suggest": "", "binding_mismatch": ()}
# un token per proces: hold_rev pentru ce nu are identitate durabilă (chitanţă ilizibilă, restore
# aplicat fără chitanţă găsită) — o decizie veche, dintr-un alt boot, nu-l poate nimeri
_BOOT_TOKEN = secrets.token_hex(16)
# decizia luată ÎN acest proces pentru un restore aplicat la boot-ul lui (restore_applied rămâne
# True în bootkeys.STATE până la ieşire; fără asta procesul ar rămâne oprit după decizie)
_decided_this_boot = {"done": False}


def new_mqtt_id() -> str:
    """26 lower-case base32 characters, 130 random bits (§3.2)."""
    return base64.b32encode(secrets.token_bytes(17)).decode("ascii").lower()[:26]


def valid_mqtt_id(v) -> bool:
    return isinstance(v, str) and bool(_MQTT_ID.match(v))


def canonical_origin(url: str) -> str:
    """scheme://host[:port] in lower case, the scheme's default port dropped."""
    u = urllib.parse.urlsplit((url or "").strip())
    scheme = (u.scheme or "").lower()
    host = (u.hostname or "").lower()
    try:
        port = u.port
    except ValueError:
        port = None
    if ":" in host:
        host = "[" + host + "]"
    if port is None or (scheme, port) in (("http", 80), ("https", 443)):
        return "%s://%s" % (scheme, host)
    return "%s://%s:%d" % (scheme, host, port)


def current_installation() -> str:
    ring = bootkeys.protected_keyring()
    return ring.installation_id.hex() if ring is not None else "legacy"


def current_binding(mqtt_id: str) -> dict:
    return {"id": mqtt_id, "installation": current_installation(), "origin": canonical_origin(config.PUBLIC_URL)}


def _canon(doc) -> str:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"))


async def _json_setting(key: str):
    raw = await db.get_setting(key)
    if raw is None:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return {"_unparsable": True}


# ── the writer (§12.1) ──────────────────────────────────────────────────────


class StaleWrite(Exception):
    """A guarded statement of a writer transaction changed no row: rolled back, nothing stored."""


class Writer:
    """One dedicated SQLite connection, synchronous=FULL, BEGIN IMMEDIATE; used only for the hold
    decision, the lineage commit (mqttevents) and the route revisions with their handoff
    (mqtt_api, mqttlink), under `lock`. Any failure raises (fail closed)."""

    def __init__(self):
        self.lock = asyncio.Lock()
        self._conn = None

    async def open(self) -> None:
        if self._conn is not None:
            return
        conn = await aiosqlite.connect(str(config.DB_PATH), isolation_level=None)
        try:
            await conn.execute("PRAGMA busy_timeout=5000")
            await conn.execute("PRAGMA synchronous=FULL")
            cur = await conn.execute("PRAGMA synchronous")
            row = await cur.fetchone()
            if not row or int(row[0]) != 2:
                raise RuntimeError("the MQTT writer could not set synchronous=FULL")
        except BaseException:
            await conn.close()
            raise
        self._conn = conn

    async def close(self) -> None:
        if self._conn is not None:
            conn, self._conn = self._conn, None
            await conn.close()

    async def commit(self, statements, require=()) -> None:
        """Every (sql, args) of `statements` in one BEGIN IMMEDIATE … COMMIT (FULL). Each index in
        `require` must change at least one row, else the whole transaction rolls back and
        `StaleWrite` is raised (a guarded write lost to a concurrent one)."""
        if not self.lock.locked():
            raise RuntimeError("the MQTT writer is used only under its lock")
        await self.open()
        conn = self._conn
        await conn.execute("BEGIN IMMEDIATE")
        try:
            for i, (sql, args) in enumerate(statements):
                cur = await conn.execute(sql, tuple(args))
                if i in require and (cur.rowcount or 0) < 1:
                    raise StaleWrite("a guarded MQTT write changed nothing")
            await conn.execute("COMMIT")
        except BaseException:
            try:
                await conn.execute("ROLLBACK")
            except Exception:                     # noqa: BLE001 — commit-ul a eşuat deja
                pass
            raise


WRITER = Writer()


HANDOFF_KEEP = 20                     # §11.3: cel mult cele mai noi 20 de rânduri terminale
PRUNE_HANDOFFS_SQL = ("DELETE FROM mqtt_handoff WHERE state != 'pending' AND op_id NOT IN "
                      "(SELECT op_id FROM mqtt_handoff WHERE state != 'pending' "
                      "ORDER BY created_at DESC, op_id DESC LIMIT ?)", (HANDOFF_KEEP,))


def set_setting_sql(key: str, value) -> tuple:
    return ("INSERT INTO app_settings(key, value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))


def del_setting_sql(key: str) -> tuple:
    return ("DELETE FROM app_settings WHERE key=?", (key,))


# ── the hold (§12.1, §12.2) ────────────────────────────────────────────────


def _fsync_dir(d) -> None:
    fd = os.open(str(d), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _unlink_if_identity(identity: str) -> bool:
    """Re-reads the receipt and unlinks it only if its identity is still `identity`; fsyncs the
    directory. True when no such receipt is left (gone already, or removed now)."""
    cur = backup.read_receipt()
    if cur["kind"] == "none":
        return True
    if cur.get("identity") != identity:
        return False                              # alt fişier acum: nu e al deciziei noastre
    try:
        os.unlink(str(config.DATA_DIR / backup.RECEIPT_NAME))
        _fsync_dir(config.DATA_DIR)
    except FileNotFoundError:
        return True
    except OSError as e:
        log.warning("mqtt: the resolved restore receipt could not be removed (%s); the next boot "
                    "completes it", e.strerror or e)
        return False
    return True


async def derive() -> dict:
    """Re-derives the hold from the receipt, the binding and the boot state (§12.1). Called at
    startup after db.connect() (so after INV-14's key checks and any restore apply), and after a
    decision. Never raises for a bad file: anything unexpected holds."""
    reasons, hold_rev, receipt_kind, unreadable, unlink_failed = [], "", "none", False, False
    mismatch = ()
    try:
        rec = await asyncio.to_thread(backup.read_receipt)
        resolved = await db.get_setting(K_RESOLVED) or ""
        mqtt_id = await db.get_setting(K_ID) or ""
        binding = await _json_setting(K_BINDING)
    except Exception as e:                        # noqa: BLE001 — fail closed
        log.error("mqtt: the restore hold could not be derived (%s): publishing stays held", type(e).__name__)
        STATE.update(derived=True, held=True, reasons=("error",), hold_rev=_BOOT_TOKEN, receipt="unknown",
                     unreadable=True, unlink_failed=False, suggest="", binding_mismatch=())
        return dict(STATE)
    receipt_kind = rec["kind"]
    if rec["kind"] != "none":
        ident = rec.get("identity")
        if ident and resolved and ident == resolved:
            # deja decisă: doar completăm ştergerea (un unlink eşuat / anulat de o cădere de curent)
            unlink_failed = not await asyncio.to_thread(_unlink_if_identity, ident)
            receipt_kind = "resolved"
        else:
            reasons.append("receipt")
            if rec["kind"] == "unreadable":
                unreadable = True
                hold_rev = "unreadable:" + _BOOT_TOKEN
            else:
                hold_rev = ident
    if bootkeys.STATE.get("restore_applied") and not _decided_this_boot["done"] and "receipt" not in reasons:
        reasons.append("restore_applied")
        hold_rev = hold_rev or "boot:" + _BOOT_TOKEN
    if mqtt_id:
        want = current_binding(mqtt_id)
        if not isinstance(binding, dict) or binding.get("_unparsable"):
            mismatch = ("missing",)
        else:
            mismatch = tuple(k for k in ("id", "installation", "origin") if binding.get(k) != want[k])
        if mismatch:
            reasons.append("binding")
            if not hold_rev:
                hold_rev = "binding:" + hashlib.sha256(
                    (_canon(binding if isinstance(binding, dict) else None) + "|" + _canon(want)).encode()
                ).hexdigest()[:32]
    suggest = ""
    if reasons:
        # UI-ul doar SUGEREAZĂ: copie dacă originea s-a schimbat, altfel înlocuire (§12.2)
        suggest = "copy" if "origin" in mismatch else "replaces"
    STATE.update(derived=True, held=bool(reasons), reasons=tuple(reasons), hold_rev=hold_rev if reasons else "",
                 receipt=receipt_kind, unreadable=unreadable, unlink_failed=unlink_failed, suggest=suggest,
                 binding_mismatch=mismatch)
    if reasons:
        log.warning("mqtt: event publishing is HELD (%s) until an Owner decides in Settings", ", ".join(reasons))
    return dict(STATE)


def lineage_with_original(lineage, original_inc: str) -> list:
    """§4.2: the Owner-entered `original_inc` becomes the newest predecessor (moved to the front if
    already present). At most LINEAGE_MAX − 1 entries, so the next start's own `inc` fits."""
    cur = [x for x in (lineage if isinstance(lineage, list) else []) if isinstance(x, str) and _INC.match(x)]
    if original_inc:
        cur = [original_inc] + [x for x in cur if x != original_inc]
    return cur[:LINEAGE_MAX - 1]


class HoldError(Exception):
    """A decision refused: `code` is the ApiError code (string literal at the raise site)."""

    def __init__(self, status: int, code: str, detail: str):
        super().__init__(detail)
        self.status, self.code, self.detail = status, code, detail


async def decide(decision: str, hold_rev: str, original_inc: str = "", on_decided=None) -> dict:
    """The Owner's decision (§12.2); the route has already checked Owner level, re-auth and the
    shape of the body. Under WRITER.lock: the hold is re-derived and `hold_rev` must match, the
    decision commits (FULL), then the receipt is unlinked if its identity still matches, then
    `on_decided()` (the supervisor) runs. Returns {"mqtt_id", "decision", "unlink_failed"}."""
    if decision not in ("replaces", "copy"):
        raise HoldError(400, "settings.mqttHoldInvalid", "decision must be replaces or copy")
    if original_inc and not _INC.match(original_inc):
        raise HoldError(400, "settings.mqttIncInvalid", "the original incarnation is 16 hex characters")
    async with WRITER.lock:
        st = await derive()
        if not st["held"]:
            raise HoldError(409, "settings.mqttStale", "publishing is not held (any more)")
        if st["unreadable"]:
            raise HoldError(409, "settings.mqttReceiptUnreadable",
                            "the restore receipt cannot be read; repair it by hand (see RUNBOOK.md)")
        if not hold_rev or not secrets.compare_digest(str(hold_rev), str(st["hold_rev"])):
            raise HoldError(409, "settings.mqttStale", "the hold changed since the page was loaded; reload")
        mqtt_id = await db.get_setting(K_ID) or ""
        lineage = await _json_setting(K_LINEAGE)
        stmts = []
        if decision == "copy":
            # o copie: id nou, linie goală, publicarea OPRITĂ, credenţialele moştenite şterse ÎNAINTE de
            # orice conexiune (§12.2, T-H3) — copia se conectează doar cu un cont al ei
            mqtt_id = new_mqtt_id()
            stmts.append(set_setting_sql(K_ID, mqtt_id))
            stmts.append(set_setting_sql(K_LINEAGE, "[]"))
            # review L5 (faza 3): pierderile de evenimente salvate de original nu sunt ale copiei
            stmts.append(del_setting_sql(K_EVENTS_LOST))
            # M1: un rând DEZACTIVAT chiar dacă nu exista (ruta venea doar din env): setările câştigă în
            # faţa env-ului ca întreg (§11.1), deci o copie activată din env nu mai poate porni singură
            stmts.append(("INSERT INTO mqtt_broker(id, enabled, source, url, prefix, name, rev, updated_at) "
                          "VALUES(1, 0, 'stored', '', 'evershell', '', 1, ?) "
                          "ON CONFLICT(id) DO UPDATE SET enabled=0, password_encrypted=NULL, username=NULL, "
                          "source='stored', collision_rev=NULL, managed_dest=NULL, rev=rev+1, "
                          "updated_at=excluded.updated_at", (time.time(),)))
            stmts.append(del_setting_sql("mqtt_env_collision"))
        else:
            if original_inc or lineage is not None:
                stmts.append(set_setting_sql(K_LINEAGE, _canon(lineage_with_original(lineage, original_inc))))
        if mqtt_id:
            stmts.append(set_setting_sql(K_BINDING, _canon(current_binding(mqtt_id))))
        else:
            # nicio identitate încă (MQTT nefolosit): nimic de legat; legătura se scrie la crearea id-ului
            stmts.append(del_setting_sql(K_BINDING))
        ident = st["hold_rev"] if "receipt" in st["reasons"] else ""
        if ident:
            stmts.append(set_setting_sql(K_RESOLVED, ident))
        # §11.3 / §12.2 (T-H3): retragerile restaurate NU rulează niciodată singure. Orice decizie
        # le pune în carantină (`restored`, curăţare manuală) şi le şterge credenţialele, în ACEEAŞI
        # tranzacţie; o copie le anulează pe toate (`voided`): o copie nu retrage niciodată
        # destinaţiile originalului, nici manual de aici.
        now = time.time()
        if decision == "copy":
            stmts.append(("UPDATE mqtt_handoff SET state='voided', old_username_encrypted=NULL, "
                          "old_password_encrypted=NULL, finished_at=COALESCE(finished_at, ?)", (now,)))
        else:
            stmts.append(("UPDATE mqtt_handoff SET state='restored', code='restored', old_username_encrypted=NULL, "
                          "old_password_encrypted=NULL, finished_at=? WHERE state='pending'", (now,)))
        stmts.append(PRUNE_HANDOFFS_SQL)
        await WRITER.commit(stmts)
        _decided_this_boot["done"] = True
        unlink_failed = False
        if ident:
            unlink_failed = not await asyncio.to_thread(_unlink_if_identity, ident)
        await derive()
        if unlink_failed:
            STATE["unlink_failed"] = True
        if on_decided is not None:
            on_decided()
        return {"mqtt_id": mqtt_id, "decision": decision, "unlink_failed": unlink_failed}


async def ensure_identity(prefer: str = "") -> str:
    """The deployment id, created (with its binding, through the writer) the first time publishing
    is enabled (§3.2), or taken from the managed credential files (`prefer`) when the bundled broker
    was provisioned first; an existing id always wins (a different managed id = a copy, §11.1).
    Refuses while held: a held instance never gets an identity of its own."""
    async with WRITER.lock:
        cur = await db.get_setting(K_ID) or ""
        if cur:
            return cur
        st = await derive()
        if st["held"]:
            raise HoldError(409, "settings.mqttHeld", "publishing is held after a restore or a move")
        mqtt_id = prefer if valid_mqtt_id(prefer) else new_mqtt_id()
        await WRITER.commit([set_setting_sql(K_ID, mqtt_id),
                             set_setting_sql(K_BINDING, _canon(current_binding(mqtt_id))),
                             set_setting_sql(K_LINEAGE, "[]")])
        return mqtt_id


def public_state() -> dict:
    """What GET /api/settings/mqtt shows of the hold (never a path or a file content)."""
    return {"held": bool(STATE["held"]), "derived": bool(STATE["derived"]), "reasons": list(STATE["reasons"]),
            "hold_rev": STATE["hold_rev"], "unreadable": bool(STATE["unreadable"]),
            "unlink_failed": bool(STATE["unlink_failed"]), "suggest": STATE["suggest"],
            "binding_mismatch": list(STATE["binding_mismatch"])}


def reset_for_tests() -> None:
    STATE.update(derived=False, held=True, reasons=(), hold_rev="", receipt="none", unreadable=False,
                 unlink_failed=False, suggest="", binding_mismatch=())
    _decided_this_boot["done"] = False
