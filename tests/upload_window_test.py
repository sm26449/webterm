"""Fereastra de reordonare a upload-ului PIPELINED (transfers phase 2, gateway core).

Hermetic: fără agent real, fără pty, fără reţea. Un `FakeAgent` ţine temp-ul în RAM şi se poartă
EXACT ca agentul v55 — `fs_write_bin` adaugă la offset şi REFUZĂ cu `offset_conflict` orice scriere
la offset != dimensiunea curentă (constrângerea care obligă gateway-ul să aplice feliile în ordine),
şi întoarce CRC-ul incremental al octeţilor de pe disc.

Acoperă: aplicarea ÎN ORDINE a feliilor secvenţiale, o felie DEZORDONATĂ ţinută în buffer apoi
flush-uită când se umple gap-ul, CRC-ul incremental corect după reordonare, bufferul MĂRGINIT
(peste plafon → UploadBusy/429), idempotenţa unui retry al unei felii deja aterizate, refuzul IMEDIAT
al unei felii suprapuse parţial şi expirarea ferestrei (WINDOW_WAIT) cu un timer controlat — ca
testul de integrare (`scripts/fs-test.sh`) să nu mai aştepte 300 s după un 409 (audit 2026-11-18).
"""
import asyncio
import os
import sys
import zlib

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "gateway"))
from app import core  # noqa: E402

ok_n = 0
total = 0


def check(name, cond, detail=""):
    global ok_n, total
    total += 1
    ok_n += 1 if cond else 0
    print("  %s %s%s" % ("PASS" if cond else "FAIL", name, "" if cond else "  --  %s" % detail))


class FakeAgent(core.AgentConnection):
    """Agent v55 fals: temp în RAM, fs_write_bin strict-append + offset_conflict, CRC incremental."""

    def __init__(self, host_id, ver=55):
        self.host_id = host_id
        self.agent_version = ver
        self.files = {}          # path -> bytearray

    async def fs_write_bin(self, path, offset, block, timeout=60.0):
        cur = len(self.files.get(path, b""))
        if offset != cur:        # EXACT constrângerea agentului: append strict la dimensiune
            return {"ok": False, "code": "offset_conflict",
                    "msg": "size %d != offset %d" % (cur, offset)}
        self.files.setdefault(path, bytearray()).extend(block)
        return {"ok": True, "written": len(block), "offset": cur + len(block),
                "crc32": zlib.crc32(bytes(self.files[path])) & 0xffffffff}

    async def request(self, op, timeout=20.0, **kw):
        if op == "fs_stat":
            p = kw["path"]
            if p in self.files:
                return {"ok": True, "exists": True, "size": len(self.files[p]), "dir": False}
            return {"ok": True, "exists": False, "size": 0}
        if op == "fs_rename":
            self.files[kw["to"]] = self.files.pop(kw["path"], bytearray())
            return {"ok": True, "path": kw["to"]}
        if op == "fs_delete":
            self.files.pop(kw["path"], None)
            return {"ok": True}
        return {"ok": True}


def _cleanup(hid, uid, dest):
    key = core._upload_key(hid, dest, uid)
    core.sources.pop(hid, None)
    core._upload_offset.pop(key, None)
    core._upload_crc.pop(key, None)
    core._upload_locks.pop(key, None)
    core._upload_windows.pop(key, None)


async def one_chunk(hid, dest, uid, offset, data):
    async def src():
        yield data
    return await core.fs_upload_chunk(hid, dest, uid, offset, src())


async def t_in_order():
    hid, uid, dest = 7001, "a" * 32, "/home/u/seq.bin"
    fake = FakeAgent(hid)
    core.sources[hid] = fake
    tmp = core.upload_tmp(dest, uid)
    payload = bytes((i * 7 + 3) % 256 for i in range(2500))
    C = 1000
    try:
        off = await one_chunk(hid, dest, uid, 0, payload[0:C])
        off = await one_chunk(hid, dest, uid, C, payload[C:2 * C])
        off = await one_chunk(hid, dest, uid, 2 * C, payload[2 * C:])
        landed = bytes(fake.files[tmp])
        check("secvenţial: toate feliile aplicate în ordine, octeţi corecţi", landed == payload, len(landed))
        check("secvenţial: offset final == dimensiunea fişierului", off == len(payload), off)
        check("secvenţial: CRC incremental de pe gateway == zlib al întregului fişier",
              core._upload_crc.get(core._upload_key(hid, dest, uid)) == zlib.crc32(payload) & 0xffffffff)
    finally:
        _cleanup(hid, uid, dest)


async def t_out_of_order():
    """Felia a doua soseşte PRIMA (offset > curent): e ţinută în buffer; felia 0 umple gap-ul şi le
    scrie pe ambele, în ordine. Octeţii şi CRC-ul rămân corecţi, deşi cererile au venit răsturnat."""
    hid, uid, dest = 7002, "b" * 32, "/home/u/ooo.bin"
    fake = FakeAgent(hid)
    core.sources[hid] = fake
    tmp = core.upload_tmp(dest, uid)
    payload = bytes((i * 13 + 1) % 256 for i in range(2000))
    C = 1000
    try:
        # felia @C porneşte prima şi se PARCHEAZĂ (gap înaintea ei neumplut)
        task_b = asyncio.create_task(one_chunk(hid, dest, uid, C, payload[C:]))
        # îi dăm timp să depună în pending şi să intre în aşteptare
        for _ in range(50):
            await asyncio.sleep(0.005)
            win = core._upload_windows.get(core._upload_key(hid, dest, uid))
            if win and C in win.pending:
                break
        win = core._upload_windows.get(core._upload_key(hid, dest, uid))
        held = bool(win and C in win.pending) and bytes(fake.files.get(tmp, b"")) == b""
        check("dezordonat: felia sosită înaintea rândului e ŢINUTĂ în buffer, nescrisă încă", held,
              "pending=%s files=%d" % (list(win.pending) if win else None, len(fake.files.get(tmp, b""))))
        check("dezordonat: bufferul contorizează octeţii ţinuţi", win and win.buffered == C, win.buffered if win else None)
        # felia 0 umple gap-ul → drain în ordine → ambele aterizează, task_b se trezeşte
        off0 = await one_chunk(hid, dest, uid, 0, payload[0:C])
        off_b = await task_b
        landed = bytes(fake.files[tmp])
        check("dezordonat: după umplerea gap-ului, fişierul e complet şi în ordine", landed == payload, len(landed))
        check("dezordonat: ambele cereri raportează offset-ul final", off0 == len(payload) and off_b == len(payload),
              "off0=%s off_b=%s" % (off0, off_b))
        check("dezordonat: CRC incremental corect (octeţii au ajuns la agent în ordine)",
              core._upload_crc.get(core._upload_key(hid, dest, uid)) == zlib.crc32(payload) & 0xffffffff)
        check("dezordonat: bufferul s-a golit la zero după flush", core._upload_windows[core._upload_key(hid, dest, uid)].buffered == 0)
    finally:
        _cleanup(hid, uid, dest)


async def t_bounded_buffer():
    """Peste plafonul ferestrei → UploadBusy (429). Micşorăm plafonul ca testul să rămână ieftin."""
    hid, uid, dest = 7003, "c" * 32, "/home/u/big.bin"
    fake = FakeAgent(hid)
    core.sources[hid] = fake
    saved = core.UPLOAD_WINDOW_MAX
    core.UPLOAD_WINDOW_MAX = 150        # plafon minuscul pentru test
    try:
        # o felie dezordonată de 100 octeţi (offset 500 > curent 0) încape
        task = asyncio.create_task(one_chunk(hid, dest, uid, 500, b"x" * 100))
        for _ in range(50):
            await asyncio.sleep(0.005)
            win = core._upload_windows.get(core._upload_key(hid, dest, uid))
            if win and 500 in win.pending:
                break
        # a doua felie dezordonată (încă 100) ar depăşi 150 → UploadBusy
        busy = False
        try:
            await one_chunk(hid, dest, uid, 700, b"y" * 100)
        except core.UploadBusy:
            busy = True
        check("plafon: a doua felie peste prag → UploadBusy (429)", busy)
        # curăţăm task-ul parcat (altfel atârnă până la WINDOW_WAIT)
        win = core._upload_windows.get(core._upload_key(hid, dest, uid))
        if win:
            win.pending.pop(500, None)
            async with win.cond:
                win.cond.notify_all()
        task.cancel()
        try:
            await task
        except (asyncio.CancelledError, core.FileError):
            pass
    finally:
        core.UPLOAD_WINDOW_MAX = saved
        _cleanup(hid, uid, dest)


async def t_idempotent_dup():
    """Un retry al unei felii DEJA aterizate (ack pierdut) e idempotent: întoarce offset-ul curent,
    NU rescrie octeţii (fără dublare în temp, CRC neschimbat)."""
    hid, uid, dest = 7004, "d" * 32, "/home/u/dup.bin"
    fake = FakeAgent(hid)
    core.sources[hid] = fake
    tmp = core.upload_tmp(dest, uid)
    data = b"felia-unu-" * 50
    try:
        off1 = await one_chunk(hid, dest, uid, 0, data)
        crc1 = core._upload_crc.get(core._upload_key(hid, dest, uid))
        off2 = await one_chunk(hid, dest, uid, 0, data)      # EXACT aceeaşi felie, din nou
        check("idempotent: retry-ul feliei aterizate întoarce acelaşi offset", off1 == off2 == len(data),
              "%s %s" % (off1, off2))
        check("idempotent: temp-ul NU s-a dublat", bytes(fake.files[tmp]) == data, len(fake.files[tmp]))
        check("idempotent: CRC neschimbat după retry", core._upload_crc.get(core._upload_key(hid, dest, uid)) == crc1)
    finally:
        _cleanup(hid, uid, dest)


async def t_partial_overlap():
    """O felie care începe ÎNAINTEA offset-ului aterizat şi trece de el → FileConflict (409) pe loc,
    fără să aştepte fereastra, iar temp-ul şi CRC-ul rămân neatinse."""
    hid, uid, dest = 7005, "e" * 32, "/home/u/overlap.bin"
    fake = FakeAgent(hid)
    core.sources[hid] = fake
    tmp = core.upload_tmp(dest, uid)
    try:
        await one_chunk(hid, dest, uid, 0, b"PART-ONE-")
        crc1 = core._upload_crc.get(core._upload_key(hid, dest, uid))
        t0 = asyncio.get_running_loop().time()
        conflict = False
        try:
            await one_chunk(hid, dest, uid, 6, b"XXXXXXXXXXXX")
        except core.FileConflict:
            conflict = True
        took = asyncio.get_running_loop().time() - t0
        check("suprapunere parţială: FileConflict (409) imediat", conflict and took < 1.0, (conflict, took))
        check("suprapunere parţială: temp-ul neatins", bytes(fake.files[tmp]) == b"PART-ONE-", fake.files[tmp])
        check("suprapunere parţială: CRC neschimbat",
              core._upload_crc.get(core._upload_key(hid, dest, uid)) == crc1)
        off = await one_chunk(hid, dest, uid, 9, b"part-two-END")
        check("suprapunere parţială: felia corectă de după continuă upload-ul",
              off == 21 and bytes(fake.files[tmp]) == b"PART-ONE-part-two-END", fake.files[tmp])
    finally:
        _cleanup(hid, uid, dest)


async def t_reorder_timeout():
    """O felie dezordonată al cărei gap nu se umple NICIODATĂ: după WINDOW_WAIT → FileConflict (409),
    iar bufferul e eliberat (nu rămâne rezervat). Timer controlat: WINDOW_WAIT micşorat."""
    hid, uid, dest = 7006, "f" * 32, "/home/u/gap.bin"
    fake = FakeAgent(hid)
    core.sources[hid] = fake
    saved = core.WINDOW_WAIT
    core.WINDOW_WAIT = 0.2
    try:
        await one_chunk(hid, dest, uid, 0, b"abc")
        conflict = False
        try:
            await one_chunk(hid, dest, uid, 999, b"z" * 40)
        except core.FileConflict:
            conflict = True
        win = core._upload_windows.get(core._upload_key(hid, dest, uid))
        check("gap neumplut: după WINDOW_WAIT → FileConflict (409)", conflict)
        check("gap neumplut: felia a ieşit din buffer, octeţii eliberaţi",
              win is not None and 999 not in win.pending and win.buffered == 0,
              (win.pending.keys(), win.buffered) if win else None)
        check("gap neumplut: nimic scris la agent", bytes(fake.files[core.upload_tmp(dest, uid)]) == b"abc")
    finally:
        core.WINDOW_WAIT = saved
        _cleanup(hid, uid, dest)


async def main():
    hid, uid, path = 7010, "0" * 32, "/home/u/limited.bin"
    core.sources[hid] = FakeAgent(hid)
    limit = core.UPLOAD_CHUNK_MAX
    core.UPLOAD_CHUNK_MAX = 8
    try:
        async def oversized():
            yield b"12345"
            yield b"6789"
            raise AssertionError("continued reading after the limit")
        try:
            await core.fs_upload_chunk(hid, path, uid, 0, oversized())
        except core.UploadTooLarge:
            check("oversized chunk rejected before writing", not core.sources[hid].files)
        else:
            check("oversized chunk rejected", False)
    finally:
        core.UPLOAD_CHUNK_MAX = limit
        _cleanup(hid, uid, path)
    await t_in_order()
    await t_out_of_order()
    await t_bounded_buffer()
    await t_idempotent_dup()
    await t_partial_overlap()
    await t_reorder_timeout()


asyncio.run(main())
print("\n%d/%d checks passed" % (ok_n, total))
sys.exit(0 if ok_n == total else 1)
