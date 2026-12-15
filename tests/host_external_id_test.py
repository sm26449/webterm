"""`external_id` / `external_url` pe hosturi: legătura cu un sistem extern (Kolokat).

De ce există fişierul: un control plane extern îşi ţine propria listă de maşini şi trebuie să
regăsească hostul WebTerm după id-ul LUI, fără un pas manual. Două lucruri pot merge prost tăcut:

  1. două hosturi cu acelaşi id extern (căutarea ar întoarce maşina greşită);
  2. un link extern care nu e http(s) — e afişat ca ancoră, deci `javascript:` ar fi XSS stocat.

Căutarea trece prin acelaşi filtru de vizibilitate ca lista întreagă (`authz.in_visible`), deci un
host nevăzut arată ca unul inexistent; filtrul însuşi e acoperit de testele de roluri.
"""
import asyncio
import os
import sys
import tempfile

os.environ["WEBTERM_DATA_DIR"] = tempfile.mkdtemp()
os.environ["WEBTERM_SETUP_TOKEN"] = "test-setup"
os.environ["WEBTERM_PUBLIC_URL"] = "http://localhost:8000"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "gateway"))

import httpx  # noqa: E402
from app import api, config, db, security  # noqa: E402

_ORIGIN = {"origin": os.environ["WEBTERM_PUBLIC_URL"]}
from app.main import app  # noqa: E402

ok = 0
total = 0
PW = "parolabuna1"


def check(name, cond, detail=""):
    global ok, total
    total += 1
    ok += 1 if cond else 0
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + ("" if cond else f"  --  {detail}"))


async def main():
    config.ensure_dirs()
    security.init_crypto(config.load_secret())
    await db.connect()
    await api.init_setup_token()

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t", timeout=30, headers=_ORIGIN) as c:
        await c.post("/api/setup", json={"email": "a@b.co", "password": PW,
                                         "setup_token": "test-setup"})
        a = (await c.post("/api/hosts", json={"name": "a"})).json()["id"]
        b = (await c.post("/api/hosts", json={"name": "b"})).json()["id"]

        async def get(hid):
            return next(h for h in (await c.get("/api/hosts")).json() if h["id"] == hid)

        h = await get(a)
        check("host nou: fără id extern", h["external_id"] is None and h["external_url"] is None, repr(h))

        r = await c.patch(f"/api/hosts/{a}", json={"external_id": "kolokat:host/42",
                                                   "external_url": "https://kolokat.example/hosts/42"})
        check("setare → 200", r.status_code == 200, r.text)
        h = await get(a)
        check("id-ul e păstrat exact", h["external_id"] == "kolokat:host/42", repr(h["external_id"]))
        check("linkul e păstrat", h["external_url"] == "https://kolokat.example/hosts/42", repr(h["external_url"]))
        check("restul hostului neatins", h["name"] == "a", h["name"])

        r = await c.get("/api/hosts", params={"external_id": "kolokat:host/42"})
        check("căutare după id → exact hostul", [x["id"] for x in r.json()] == [a], r.text)
        r = await c.get("/api/hosts", params={"external_id": "kolokat:host/43"})
        check("id necunoscut → listă goală, nu eroare", r.status_code == 200 and r.json() == [], r.text)
        r = await c.get("/api/hosts", params={"external_id": ""})
        check("id gol nu întoarce toată lista", r.json() == [], r.text)

        # 1. unicitate
        r = await c.patch(f"/api/hosts/{b}", json={"external_id": "kolokat:host/42"})
        check("acelaşi id pe alt host → 409", r.status_code == 409
              and r.json().get("code") == "host.externalIdTaken", r.text)
        check("celălalt host a rămas fără id", (await get(b))["external_id"] is None)
        r = await c.patch(f"/api/hosts/{a}", json={"external_id": "kolokat:host/42"})
        check("acelaşi id retrimis pe acelaşi host → 200 (idempotent)", r.status_code == 200, r.text)
        try:
            await db.execute("UPDATE hosts SET external_id=? WHERE id=?", "kolokat:host/42", b)
            dup = True
        except Exception:
            dup = False
        check("indexul unic din DB refuză dublura şi fără rută", not dup)

        # forme refuzate
        for bad in ("are spatiu", "-incepe-cu-minus", "x" * 129, "a\nb", "a?b=c", "ă"):
            r = await c.patch(f"/api/hosts/{b}", json={"external_id": bad})
            check("id refuzat: %r" % bad[:20], r.status_code == 400
                  and r.json().get("code") == "host.badExternalId", r.text)
        # 2. linkul
        for bad in ("javascript:alert(1)", "ftp://x/y", "//x/y", "https://", "https://x/ y",
                    "https://x/\"><script>", "data:text/html,x", "https://x/" + "a" * 500):
            r = await c.patch(f"/api/hosts/{b}", json={"external_url": bad})
            check("link refuzat: %r" % bad[:24], r.status_code == 400
                  and r.json().get("code") == "host.badExternalUrl", r.text)
        check("nimic scris de încercările refuzate", (await get(b))["external_url"] is None)

        # ştergere cu ""
        r = await c.patch(f"/api/hosts/{a}", json={"external_id": "", "external_url": ""})
        h = await get(a)
        check("\"\" şterge id-ul şi linkul", r.status_code == 200 and h["external_id"] is None
              and h["external_url"] is None, repr(h))
        r = await c.patch(f"/api/hosts/{b}", json={"external_id": "kolokat:host/42"})
        check("id-ul eliberat se poate refolosi", r.status_code == 200, r.text)
        # două hosturi FĂRĂ id nu se ciocnesc în indexul unic
        r = await c.patch(f"/api/hosts/{a}", json={"name": "a2"})
        check("host fără id se editează normal", r.status_code == 200, r.text)

    print(f"\n{ok}/{total}")
    return ok == total


async def run():
    try:
        return await main()
    finally:
        await db.close()


if __name__ == "__main__":
    sys.exit(0 if asyncio.run(run()) else 1)
