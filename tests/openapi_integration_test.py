"""docs/api/integration-openapi.json descrie API-ul de integrare REAL.

De ce există fişierul: un sistem extern (Kolokat) îşi scrie clientul după acest document. Dacă o
rută de integrare apare, dispare sau îşi schimbă câmpurile fără ca documentul să fie regenerat,
clientul lor se strică în producţie, nu la noi. Două verificări:

  1. fişierul comis este exact ce produce `scripts/gen-openapi.py` din rutele de acum;
  2. fiecare rută care acceptă un token cu scope de integrare (`enroll`, `hosts`) e în document.
"""
import importlib.util
import json
import os
import sys
import tempfile

os.environ["WEBTERM_DATA_DIR"] = tempfile.mkdtemp()
os.environ["WEBTERM_PUBLIC_URL"] = "https://webterm.example"
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "gateway"))

spec = importlib.util.spec_from_file_location("gen_openapi", os.path.join(ROOT, "scripts", "gen-openapi.py"))
gen = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gen)

from app import api, authz, hosts_api  # noqa: E402

ok = 0
total = 0


def check(name, cond, detail=""):
    global ok, total
    total += 1
    ok += 1 if cond else 0
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + ("" if cond else f"  --  {detail}"))


text = gen.render()
cur = open(gen.OUT, encoding="utf-8").read() if os.path.exists(gen.OUT) else ""
check("fişierul comis e la zi (altfel: .venv/bin/python scripts/gen-openapi.py)", cur == text,
      "docs/api/integration-openapi.json diferă de ce generează scriptul")
doc = json.loads(text)
check("OpenAPI 3.1, cu schema de autentificare şi webhook-ul", doc["openapi"].startswith("3.1")
      and "automationToken" in doc["components"]["securitySchemes"] and "hostEvent" in doc["webhooks"])

missing, undocumented = [], []
for rt in (api.router, hosts_api.router):
    for r in rt.routes:
        kind, s = authz.route_spec(r)
        if kind == "perm" and s.tokens in ("enroll", "hosts"):
            for m in r.methods - {"HEAD", "OPTIONS"}:
                op = doc["paths"].get(r.path, {}).get(m.lower())
                if op is None:
                    missing.append("%s %s" % (m, r.path))
                elif op.get("security") != [{"automationToken": []}] or "Scope: `%s`" % s.tokens not in op.get("description", ""):
                    undocumented.append("%s %s" % (m, r.path))
check("fiecare rută de integrare e în document", not missing, str(missing))
check("…cu scope-ul ei şi cu autentificarea prin token", not undocumented, str(undocumented))
no_summary = [p for p, ops in doc["paths"].items() for m, op in ops.items() if not op.get("summary")]
check("fiecare operaţie are un rezumat", not no_summary, str(no_summary))
refs = set()


def walk(o):
    if isinstance(o, dict):
        if "$ref" in o:
            refs.add(o["$ref"].rsplit("/", 1)[1])
        for v in o.values():
            walk(v)
    elif isinstance(o, list):
        for v in o:
            walk(v)


walk(doc)
check("toate referinţele au o schemă", refs <= set(doc["components"]["schemas"]),
      str(refs - set(doc["components"]["schemas"])))

print(f"\n{ok}/{total}")
sys.exit(0 if ok == total else 1)
