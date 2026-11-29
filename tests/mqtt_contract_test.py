"""The v1 wire contract of event publishing (3.9, EVENT-PUBLISHING.md §15.1, KLOPOT-MQTT-INPUT.md §3, §9).

Verifică: schema livrată (`docs/design/evershell-mqtt-v1.schema.json`) = cea din Klopot §3.2;
fixture-urile din `tests/fixtures/mqtt-v1/` sunt EXACT (octet cu octet) ce generează codul — snapshot-urile
prin producătorul gateway-ului (`mqttevents.build`), nu scrise de mână; fiecare payload valid trece
schema (validatorul nostru + `jsonschema` când e instalat) şi verificările semantice; fiecare
`invalid-*.json` e respins exact pentru verificarea din numele lui; lista `reducer-*.json` e EXACT
lista închisă din Klopot §9, fiecare reluată prin reducerul de referinţă dă acţiunile şi starea
scrise în ea, iar afirmaţiile scrise de mână ale fiecărui scenariu (ce trebuie / nu trebuie să se
întâmple) ţin; evenimentele acoperă fiecare tip din §6.2 cu exact câmpurile lui.

Regenerare (după o schimbare intenţionată a contractului): `python tests/mqtt_contract.py --write`.
"""
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "gateway"))
os.environ.setdefault("WEBTERM_DATA_DIR", __import__("tempfile").mkdtemp())
os.environ.setdefault("WEBTERM_PUBLIC_URL", "http://localhost:8000")

import mqtt_contract as M  # noqa: E402
from app import config, mqttlink  # noqa: E402
from app import mqttevents as ME  # noqa: E402

ok = 0
total = 0


def check(name, cond, detail=""):
    global ok, total
    total += 1
    ok += 1 if cond else 0
    print(f"  {'PASS' if cond else 'FAIL'} {name}" + ("" if cond else f"  --  {str(detail)[:400]}"))


INC = "9f2c4e1a7b3d5e60"
SUP = ["03ab77c2d19e4f05"]
WALL = 1795862461.123
TOPIC = "evershell/%s/snapshot" % M.SRC
CERT = ME.cert_subject("wt.example.org")


def _auth(fixed):
    async def fn():
        return list(fixed)
    return fn


def build_snapshot(kind: str) -> bytes:
    """The snapshot-* fixtures, produced by the gateway's own sweep (observe → build)."""
    import asyncio
    saved = dict(ME.PROVIDERS_FN)
    url = config.PUBLIC_URL
    old = ME.MAX_CONDITIONS
    config.PUBLIC_URL = "https://wt.example.org"
    try:
        ME.reset_for_tests()
        if kind == "retired":
            return ME.retired_payload(M.SRC, INC, 1874, SUP, wall=WALL)
        auth = {"host_offline": ["12"], "health": ["agents.unreachable", "gateway.disk"], "backup": ["local"],
                "cert": [CERT]}
        for f in ME.FAMILIES:
            ME.PROVIDERS_FN[f] = _auth(auth[f])
        if kind != "booting":
            for f in ME.FAMILIES:
                asyncio.run(ME.refresh(f))
        good = kind in ("empty", "off")
        if kind == "booting":
            pass
        elif good:
            ME.observe("host_offline", 12, "good")
            ME.observe("health", "agents.unreachable", "good")
            ME.observe("health", "gateway.disk", "good")
            ME.observe("backup", "local", "good")
            ME.observe("cert", CERT, "good")
        else:
            ME.observe("host_offline", 12, "bad", "warning", muted=True, since=1795862400,
                       args={"host_id": 12, "host": "web-03", "reason": "silent"})
            ME.observe("health", "gateway.disk", "bad", "critical", since=1795860000,
                       args={"title": "Gateway disk is 96% full", "params": {"pct": 96}})
            if kind in ("bad", "incomplete"):
                ME.observe("health", "agents.unreachable", "unknown")
            else:
                ME.observe("health", "agents.unreachable", "bad", "warning", since=1795861000,
                           args={"title": "2 agent(s) are unreachable", "params": {"count": 2}})
            ME.observe("backup", "local", "bad", "critical", since=1795855000,
                       args={"code": "network", "last_ok": 1795770000})
            ME.observe("cert", CERT, "bad", "critical", since=1795850000,
                       args={"name": "wt.example.org", "scope": "main", "cert_state": "expired", "days_left": -2})
            if kind == "incomplete":
                ME.observe("health", "NOT A SUBJECT", "good")        # pierdută → overflow_at (§7.3-3)
            if kind == "truncated":
                ME.MAX_CONDITIONS = 3
        for f in ("host_offline", "backup", "cert"):
            if kind != "booting":
                ME.pass_done(f)
        if kind == "off":
            ME.SWITCHES["families"] = {"cert": False}
        b = ME.build(M.SRC, INC, 1873, SUP, TOPIC, 256 * 1024, wall=WALL)
        return b.payload
    finally:
        ME.MAX_CONDITIONS = old
        config.PUBLIC_URL = url
        ME.reset_for_tests()
        ME.PROVIDERS_FN.clear()
        ME.PROVIDERS_FN.update(saved)


def generate() -> dict:
    return M.all_fixtures(build_snapshot)


def topic_for(name: str) -> str:
    if name.startswith("snapshot-") or name.startswith("invalid-"):
        return TOPIC
    if name.startswith("status-"):
        return "evershell/%s/status" % M.SRC
    if name.startswith("event-"):
        return "evershell/%s/events/%s" % (M.SRC, name[len("event-"):-len(".json")])
    raise ValueError(name)


INVALID_REASON = {   # the semantic check each invalid fixture violates ("schema" = rejected by the schema)
    "families-empty": "schema", "families-partial": "schema", "included-over-total": "included",
    "counts-swapped": "count_over_total", "off-with-counts": "off_counts", "subject-grammar": "subject_grammar",
    "kind-family": "kind_family", "inc-in-supersedes": "inc_in_supersedes", "retired-with-conditions": "retired_content",
    "complete-not-observed": "complete_counts", "unknown-complete": "complete_counts",
    "complete-missing-bad": "complete_counts", "key-mismatch": "key_mismatch", "duplicate-key": "duplicate_key",
    "truncated-all-complete": "truncated_complete", "retired-family-observed": "retired_content",
    "type-mismatch": "schema", "nc-over-bad": "count_over_total",
}


def event_table() -> dict:
    """kind → field names of EVENT-PUBLISHING.md §6.2 (the `*` gate marks dropped)."""
    text = (M.ROOT / "docs" / "design" / "EVENT-PUBLISHING.md").read_text(encoding="utf-8")
    sec = text[text.index("### 6.2 Events"):text.index("## 7. Observations")]
    out = {}
    for line in sec.splitlines():
        if not line.startswith("| `"):
            continue
        cols = [c.strip() for c in line.strip("|").split("|")]
        kinds = re.findall(r"`([a-z_]+)`", cols[0])
        parts = cols[3].split(" / ") if len(kinds) == 2 else [cols[3]]
        for k, part in zip(kinds, parts):
            part = re.sub(r"\([^()]*\)", "", part)     # enum(…) / (§9): values, not field names
            base = []
            m = re.match(r"as `([a-z_]+)` \+", part)
            if m:
                base = out[m.group(1)]
                part = part[m.end():]
            out[k] = sorted(set(base) | set(re.findall(r"`([a-z_]+)`", part)))
    return out


def main():
    schema = M.load_schema()
    print("── the schema")
    src = (M.ROOT / "docs" / "design" / "KLOPOT-MQTT-INPUT.md").read_text(encoding="utf-8")
    i = src.index('```json\n{"$defs"')
    klopot = json.loads(src[i + 8:src.index("```", i + 8)])
    check("evershell-mqtt-v1.schema.json = the schema of Klopot §3.2", schema["$defs"] == klopot["$defs"])
    check("…declares JSON Schema 2020-12", schema.get("$schema") == "https://json-schema.org/draft/2020-12/schema")
    try:
        import jsonschema
    except ImportError:
        jsonschema = None
        print("  (jsonschema not installed: only the subset validator runs)")

    def js_ok(sel, doc):
        if jsonschema is None:
            return None
        sub = dict(schema["$defs"][sel], **{"$defs": schema["$defs"]})
        return jsonschema.Draft202012Validator(sub).is_valid(doc)

    print("── the fixtures are byte-exact")
    t0 = time.monotonic()
    gen = generate()
    on_disk = {p.name: p.read_bytes() for p in M.FIXTURES.glob("*.json")}
    check("fixtures regenerated (%d files, %.1f s)" % (len(gen), time.monotonic() - t0), len(gen) > 100, len(gen))
    check("the directory holds exactly the generated set", sorted(on_disk) == sorted(gen),
          sorted(set(on_disk) ^ set(gen))[:10])
    diff = sorted(n for n in gen if on_disk.get(n) != gen[n])
    check("every fixture equals its regeneration byte for byte (else: python tests/mqtt_contract.py --write)",
          not diff, diff[:10])
    size = sum(len(b) for b in gen.values())
    check("the fixture set stays small (< 2 MiB)", size < 2 * 1024 * 1024, size)

    print("── payload fixtures: canonical, schema-valid, semantics")
    names = sorted(n for n in gen if not n.startswith("reducer-"))
    for kind in ("empty", "booting", "bad", "incomplete", "truncated", "off", "retired"):
        check("snapshot-%s.json exists" % kind, "snapshot-%s.json" % kind in gen)
    for n in ("status-online.json", "status-shutdown.json", "status-will.json"):
        check("%s exists" % n, n in gen)
    bad_valid, bad_canon, bad_js = [], [], []
    for n in names:
        raw = gen[n]
        doc = json.loads(raw)
        if raw != M.canon(doc):
            bad_canon.append(n)
        if n.startswith("invalid-"):
            continue
        sel = M.selector(topic_for(n))
        if M.validate(topic_for(n), raw.decode(), schema):
            bad_valid.append((n, M.validate(topic_for(n), raw.decode(), schema),
                              M.schema_errors(doc, schema["$defs"][sel], schema)[:3]))
        if js_ok(sel, doc) is False:
            bad_js.append(n)
    check("every payload fixture is canonical (sorted keys, compact, UTF-8)", not bad_canon, bad_canon)
    check("every valid payload fixture passes the schema and the semantic checks", not bad_valid, bad_valid)
    check("…and jsonschema agrees (when installed)", not bad_js, bad_js)
    d = {n: json.loads(gen[n]) for n in names if n.startswith("snapshot-")}
    check("every snapshot fixture: lease_s 180, the four families", all(
        x["lease_s"] == 180 and sorted(x["families"]) == list(M.FAMILIES) for x in d.values()))
    F = d["snapshot-empty.json"]["families"]
    check("snapshot-empty: every family observed + complete, no conditions", all(
        v["state"] == "observed" and v["complete"] for v in F.values()) and not d["snapshot-empty.json"]["conditions"])
    check("snapshot-booting: every family unknown", all(v["state"] == "unknown"
                                                        for v in d["snapshot-booting.json"]["families"].values()))
    sb = d["snapshot-bad.json"]
    check("snapshot-bad: one condition per family, one muted, one unknown key",
          sorted(c["family"] for c in sb["conditions"]) == list(M.FAMILIES)
          and sum(c["muted"] for c in sb["conditions"]) == 1 and sb["unknown"] == ["health/agents.unreachable"], sb)
    disk = [c for c in sb["conditions"] if c["key"] == "health/gateway.disk"]
    check("snapshot-bad matches the Klopot §3.3 example condition", disk and disk[0] == {
        "family": "health", "fields": {"check": "gateway.disk", "params": {"pct": 96}}, "key": "health/gateway.disk",
        "kind": "health", "link": "https://wt.example.org/#/settings/health", "muted": False, "severity": "critical",
        "since": 1795860000, "subject": "gateway.disk", "title": "Gateway disk is 96% full"}, disk)
    check("snapshot-bad: rev, supersedes, ts, valid_until as in Klopot §3.3", sb["rev"] == {
        "inc": INC, "seq": 1873} and sb["supersedes"] == SUP and sb["ts"] == 1795862461123
          and sb["valid_until"] == 1795862641 and sb["families"]["health"] == {
              "bad": 1, "complete": True, "included": 2, "state": "observed", "unknown": 1}, sb["families"]["health"])
    hi = d["snapshot-incomplete.json"]["families"]["health"]
    check("snapshot-incomplete: health observed, not complete, not truncated", hi["state"] == "observed"
          and not hi["complete"] and not d["snapshot-incomplete.json"]["truncated"], hi)
    ht = d["snapshot-truncated.json"]
    check("snapshot-truncated: health not complete, truncated", ht["truncated"] and not ht["families"]["health"]["complete"]
          and ht["families"]["health"]["included"] < ht["families"]["health"]["bad"], ht["families"])
    check("snapshot-off: cert off", d["snapshot-off.json"]["families"]["cert"]["state"] == "off")
    r = d["snapshot-retired.json"]
    check("snapshot-retired: retired, empty, every family unknown", r["retired"] and not r["conditions"]
          and not r["unknown"] and all(v["state"] == "unknown" for v in r["families"].values()))

    live = json.loads(mqttlink.status_payload(M.SRC, "online", 1, "x"))
    check("status-online has exactly the fields mqttlink publishes", sorted(live) == sorted(json.loads(gen["status-online.json"])))
    live = json.loads(mqttlink.status_payload(M.SRC, "offline", reason="shutdown"))
    check("status-shutdown has exactly the fields mqttlink publishes", sorted(live) == sorted(json.loads(gen["status-shutdown.json"])))
    check("status-will = the Will mqttlink installs", gen["status-will.json"] == mqttlink.will_payload(M.SRC))
    live = json.loads(mqttlink.test_payload(M.SRC, 7))
    fx = json.loads(gen["event-test.json"])
    check("event-test has the fields of mqttlink's test publish", sorted(live) == sorted(fx)
          and sorted(live["fields"]) == sorted(fx["fields"]), (live, fx))

    table = event_table()
    have = {n[len("event-"):-len(".json")]: json.loads(gen[n]) for n in names if n.startswith("event-")}
    check("one event fixture per §6.2 kind (test and events_lost included)", sorted(have) == sorted(table),
          sorted(set(have) ^ set(table)))
    wrong = [k for k, v in have.items() if sorted(v["fields"]) != table.get(k)]
    check("…each with exactly its §6.2 field set", not wrong, [(k, sorted(have[k]["fields"]), table.get(k)) for k in wrong])
    check("…gated fields (email, ip) are empty by default (§5.3)", all(
        v["fields"].get(f, "") == "" for v in have.values() for f in ("email", "ip", "old_ip", "new_ip")))

    print("── invalid fixtures: each rejected for its own check")
    inv = sorted(n for n in names if n.startswith("invalid-"))
    check("one invalid fixture per check", sorted(n[len("invalid-"):-len(".json")] for n in inv) == sorted(INVALID_REASON),
          inv)
    wrong = []
    for n in inv:
        key = n[len("invalid-"):-len(".json")]
        doc = json.loads(gen[n])
        why = M.validate(TOPIC, gen[n].decode(), schema)
        want = INVALID_REASON[key]
        sch_err = M.schema_errors(doc, schema["$defs"]["snapshot"], schema) if isinstance(doc, dict) else ["x"]
        if want == "schema":
            good = why == "invalid" and bool(sch_err) and js_ok("snapshot", doc) is not True
        else:
            good = why == "invalid" and not sch_err and M.semantic_errors(doc) == want and js_ok("snapshot", doc) is not False
        if not good:
            wrong.append((n, why, M.semantic_errors(doc) if not sch_err else sch_err[:2]))
    check("every invalid-* fails exactly the check it names (schema-valid when the check is semantic)", not wrong, wrong)

    print("── reducer fixtures: the closed list, replayed")
    closed = M.klopot_closed_list()
    red = sorted(n[len("reducer-"):-len(".json")] for n in gen if n.startswith("reducer-"))
    check("exactly the closed list of Klopot §9 (%d names)" % len(closed), red == closed, sorted(set(red) ^ set(closed)))
    mism, invalid_payload, failed_claims = [], [], []
    for sc in M.scenarios():
        doc = json.loads(on_disk.get("reducer-%s.json" % sc.name, b"{}") or b"{}")
        rd = M.Reducer(doc.get("config"))
        for k, stp in enumerate(doc.get("steps", [])):
            exp = stp.pop("expect")
            a = rd.step(stp)
            if a != exp["actions"] or rd.state() != exp["state"]:
                mism.append((sc.name, k))
                break
            if stp["type"] == "message" and M.validate(stp["topic"], stp["payload"], schema):
                invalid_payload.append((sc.name, k, M.validate(stp["topic"], stp["payload"], schema)))
            if stp["type"] == "message" and stp["topic"].endswith("/snapshot"):
                p = json.loads(stp["payload"])
                if p["lease_s"] != 180:
                    invalid_payload.append((sc.name, k, "lease"))
        _steps, res = M.run(sc)
        for what, fn in sc.claims:
            try:
                good = fn(res)
            except Exception as e:                # noqa: BLE001
                good, what = False, "%s (%r)" % (what, e)
            if not good:
                failed_claims.append((sc.name, what))
    check("replaying every reducer fixture gives its expected actions and states", not mism, mism[:5])
    noq = [(sc.name, k) for sc in M.scenarios() for k, (_a, stt, _f) in enumerate(M.run(sc)[1])
           if stt["candidate"] is None and stt["quarantine_until"] is not None]
    check("M1: no state holds a quarantine_until without a candidate", not noq, noq[:5])
    revs = [sc.name for sc in M.scenarios()
            if any(b[1]["reducer_rev"] < a[1]["reducer_rev"] for a, b in zip(M.run(sc)[1], M.run(sc)[1][1:]))]
    check("M2: reducer_rev never decreases", not revs, revs)
    rd = M.Reducer()
    rd.step({"type": "connect", "at_mono": 0.0, "at_wall": M.WALL0})
    for k in range(10):
        p = M.canon(M.snapshot(M.inc_of("R%d" % k), 1, [], retired=True)).decode()
        rd.step({"type": "message", "at_mono": float(k), "at_wall": M.WALL0 + k, "topic": TOPIC, "retained": False,
                 "expiry": None, "dup": False, "payload": p})
    st_ = rd.state()
    check("M2: at the 8-mark cap the OLDEST retired mark goes, no overflow",
          len(st_["retired_marks"]) == 8 and not st_["overflow"]
          and M.inc_of("R0") not in [m["inc"] for m in st_["retired_marks"]]
          and M.inc_of("R9") in [m["inc"] for m in st_["retired_marks"]], st_["retired_marks"])
    check("every message of a reducer fixture is a valid v1 payload with lease_s 180", not invalid_payload, invalid_payload[:5])
    check("every scenario's hand-written claims hold (what must and must not happen)", not failed_claims, failed_claims[:5])
    check("no reducer fixture closes anything while the stale or conflict rules forbid it (spot: restore-without-inc)",
          not any(a["action"] == "close" for s in json.loads(gen["reducer-restore-without-inc.json"])["steps"]
                  for a in s["expect"]["actions"]))

    print(f"\n{ok}/{total} passed")
    raise SystemExit(0 if ok == total else 1)


if __name__ == "__main__":
    main()
