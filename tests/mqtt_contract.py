"""The v1 wire contract of event publishing — fixtures, validator and the reference reducer.

NOT a test suite and NOT shipped: `tests/mqtt_contract_test.py` uses it, and
`python tests/mqtt_contract.py --write` regenerates `tests/fixtures/mqtt-v1/` (the source of truth
that Klopot replays, docs/design/KLOPOT-MQTT-INPUT.md §3.3, §9).

- `validate(topic, payload)` = the schema (a small validator for the JSON Schema subset the v1
  schema uses; `jsonschema` cross-checks it in the test when it is installed) + the semantic checks
  of Klopot §3.2. Returns "" or the reason.
- `Reducer` = a reference implementation of Klopot §5–§6 (authority state machine, application,
  suppression, staleness), written from the spec text to produce the expected actions and states of
  the `reducer-*.json` fixtures. Klopot is checked against the fixtures, never against this code.
- `SCENARIOS` = the closed list of reducer fixtures (Klopot §9), each with CLAIMS written by hand
  (what must and must not happen), so the reducer's output is checked against the intent and not
  only against itself.

De ce un reducer de referinţă aici: fixture-urile îngheaţă la faza 2 (EVENT-PUBLISHING.md §18) şi
Klopot le reia octet cu octet; fără un model executabil, acţiunile aşteptate ar fi scrise de mână
şi ar diverge în tăcere de tabelul de tranziţii.
"""
from __future__ import annotations

import copy
import hashlib
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures" / "mqtt-v1"
SCHEMA_PATH = ROOT / "docs" / "design" / "evershell-mqtt-v1.schema.json"

PREFIX = "evershell"
SRC = "abcdefghijklmnopqrstuvwxyz"
FAMILIES = ("backup", "cert", "health", "host_offline")
LEASE = 180
WALL0 = 1795862400                     # 2026-11-28 08:00:00 UTC (epoch s)
SUBJECT = {"host_offline": r"^[1-9][0-9]{0,18}$", "health": r"^[a-z0-9._-]{1,40}$",
           "backup": r"^(local|offhost)$", "cert": r"^[0-9a-f]{32}$"}
KIND = {"host_offline": ("host_offline",), "health": ("health", "gateway_disk", "alert_delivery"),
        "backup": ("backup_failed",), "cert": ("tls_cert",)}
SEV_RANK = {"info": 0, "warning": 1, "critical": 2}


def canon(doc) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def inc_of(label: str) -> str:
    """A stable 16-hex incarnation per fixture label (readable scenarios, valid on the wire)."""
    return hashlib.sha256(("inc:" + label).encode()).hexdigest()[:16]


# ── the schema subset validator ────────────────────────────────────────────────────────────────


def load_schema() -> dict:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _type_ok(v, t) -> bool:
    if t == "object":
        return isinstance(v, dict)
    if t == "array":
        return isinstance(v, list)
    if t == "string":
        return isinstance(v, str)
    if t == "integer":
        return isinstance(v, int) and not isinstance(v, bool)
    if t == "boolean":
        return isinstance(v, bool)
    raise ValueError("schema type not supported by the subset validator: %s" % t)


SUPPORTED = {"$ref", "type", "enum", "const", "pattern", "required", "properties", "additionalProperties",
             "maxProperties", "maxItems", "uniqueItems", "items", "minimum", "maximum", "maxLength", "anyOf"}


def schema_errors(v, sch, root, path="$") -> list:
    """Every violation of `sch` (a v1-schema subset) at `path`."""
    unknown = set(sch) - SUPPORTED
    if unknown:
        raise ValueError("schema keyword not supported: %s" % sorted(unknown))
    if "$ref" in sch:
        ref = sch["$ref"]
        assert ref.startswith("#/$defs/"), ref
        return schema_errors(v, root["$defs"][ref.split("/")[-1]], root, path)
    errs = []
    if "type" in sch and not _type_ok(v, sch["type"]):
        return ["%s: not %s" % (path, sch["type"])]
    if "enum" in sch and v not in sch["enum"]:
        errs.append("%s: not in enum" % path)
    if "const" in sch and (v != sch["const"] or type(v) is not type(sch["const"])):
        errs.append("%s: not const" % path)
    if isinstance(v, str):
        if "pattern" in sch and not re.search(sch["pattern"], v):
            errs.append("%s: pattern" % path)
        if "maxLength" in sch and len(v) > sch["maxLength"]:
            errs.append("%s: maxLength" % path)
    if isinstance(v, int) and not isinstance(v, bool):
        if "minimum" in sch and v < sch["minimum"]:
            errs.append("%s: minimum" % path)
        if "maximum" in sch and v > sch["maximum"]:
            errs.append("%s: maximum" % path)
    if isinstance(v, dict):
        for k in sch.get("required", []):
            if k not in v:
                errs.append("%s: missing %s" % (path, k))
        if "maxProperties" in sch and len(v) > sch["maxProperties"]:
            errs.append("%s: maxProperties" % path)
        props = sch.get("properties", {})
        for k, x in v.items():
            if k in props:
                errs += schema_errors(x, props[k], root, "%s.%s" % (path, k))
            elif "additionalProperties" in sch:
                ap = sch["additionalProperties"]
                if ap is False:
                    errs.append("%s: additional %s" % (path, k))
                elif isinstance(ap, dict):
                    errs += schema_errors(x, ap, root, "%s.%s" % (path, k))
    if isinstance(v, list):
        if "maxItems" in sch and len(v) > sch["maxItems"]:
            errs.append("%s: maxItems" % path)
        if sch.get("uniqueItems") and len({canon(x) for x in v}) != len(v):
            errs.append("%s: uniqueItems" % path)
        if "items" in sch:
            for i, x in enumerate(v):
                errs += schema_errors(x, sch["items"], root, "%s[%d]" % (path, i))
    if "anyOf" in sch and not any(not schema_errors(v, s, root, path) for s in sch["anyOf"]):
        errs.append("%s: anyOf" % path)
    return errs


def _depth(v) -> int:
    """Nesting depth as Klopot §3.2 counts it: the top-level object is level 0, every object or array
    nested in it one more (a health condition's `fields.params` is level 4, the deepest v1 allows)."""
    kids = [x for x in (v.values() if isinstance(v, dict) else v if isinstance(v, list) else [])
            if isinstance(x, (dict, list))]
    return 1 + max(_depth(x) for x in kids) if kids else 0


def selector(topic: str, prefix=PREFIX, src=SRC) -> str:
    head = "%s/%s/" % (prefix, src)
    if not topic.startswith(head):
        return ""
    rest = topic[len(head):]
    if rest in ("snapshot", "status"):
        return rest
    if rest.startswith("events/") and re.match(r"^[a-z0-9_]{1,32}$", rest[7:]):
        return "event"
    return ""


def semantic_errors(doc: dict) -> str:
    """Klopot §3.2 semantic checks of a schema-valid snapshot: "" or the first failed check."""
    fams = doc["families"]
    keys = set()
    nc = {f: 0 for f in FAMILIES}
    nu = {f: 0 for f in FAMILIES}
    for c in doc["conditions"]:
        f = c["family"]
        if f not in FAMILIES or not re.match(SUBJECT[f], c["subject"]):
            return "subject_grammar"
        if c["key"] != "%s/%s" % (f, c["subject"]):
            return "key_mismatch"
        if c["kind"] not in KIND[f]:
            return "kind_family"
        if c["key"] in keys:
            return "duplicate_key"
        keys.add(c["key"])
        nc[f] += 1
    for k in doc["unknown"]:
        f, _, s = k.partition("/")
        if f not in FAMILIES or not re.match(SUBJECT[f], s):
            return "subject_grammar"
        if k in keys:
            return "duplicate_key"
        keys.add(k)
        nu[f] += 1
    for f in FAMILIES:
        v = fams[f]
        if nc[f] > v["bad"] or nu[f] > v["unknown"]:
            return "count_over_total"
        if v["included"] != nc[f] + nu[f]:
            return "included"
        if v["complete"] and (v["state"] != "observed" or nc[f] != v["bad"] or nu[f] != v["unknown"]):
            return "complete_counts"
        if v["state"] == "unknown" and v["complete"]:
            return "unknown_complete"
        if v["state"] == "off" and (v["bad"] or v["unknown"] or v["included"] or v["complete"]):
            return "off_counts"
    if doc["truncated"] and all(fams[f]["complete"] for f in FAMILIES):
        return "truncated_complete"
    if doc["rev"]["inc"] in doc["supersedes"]:
        return "inc_in_supersedes"
    if doc["retired"] and (doc["conditions"] or doc["unknown"] or any(fams[f]["state"] != "unknown" for f in FAMILIES)):
        return "retired_content"
    return ""


def validate(topic: str, payload: str, schema=None, prefix=PREFIX, src=SRC) -> str:
    """"" or the reason the message is ignored (Klopot §3.1–3.2)."""
    sel = selector(topic, prefix, src)
    if not sel:
        return "topic_mismatch"
    try:
        doc = json.loads(payload)
    except ValueError:
        return "invalid"
    if not isinstance(doc, dict) or _depth(doc) > 4:
        return "invalid"
    if doc.get("v") != 1:
        return "version"
    if doc.get("type") != sel:
        return "invalid"
    if doc.get("src") != src:
        return "src_mismatch"
    schema = schema or load_schema()
    if schema_errors(doc, schema["$defs"][sel], schema):
        return "invalid"
    if sel == "snapshot" and semantic_errors(doc):
        return "invalid"
    if sel == "event" and doc["kind"] != topic.rsplit("/", 1)[1]:
        return "invalid"
    return ""


# ── snapshots for the fixtures ─────────────────────────────────────────────────────────────────


def cond(key: str, severity="warning", muted=False, since=WALL0 - 600, kind=None, title=None) -> dict:
    f, _, s = key.partition("/")
    fields = {"host_offline": {"host": "web-%s" % s, "host_id": int(s) if s.isdigit() else 0, "reason": "silent"},
              "health": {"check": s, "params": {}},
              "backup": {"code": "network", "last_ok": WALL0 - 86400, "target": s},
              "cert": {"cert_state": "expired", "days_left": 0, "name": "wt.example.org", "scope": "main"}}[f]
    if f == "backup" and s == "offhost":
        fields.update(provider="sftp", fails=2)
    return {"key": key, "family": f, "subject": s, "kind": kind or KIND[f][0], "severity": severity,
            "since": since, "muted": muted, "title": title or ("%s is bad" % key), "link": "", "fields": fields}


def snapshot(inc, seq, sup=(), conds=(), unknown=(), fams=None, retired=False, wall=WALL0, truncated=None) -> dict:
    """A v1 snapshot; families default to observed + complete with the true counts."""
    conds = sorted((c if isinstance(c, dict) else cond(c) for c in conds), key=lambda c: c["key"])
    unknown = sorted(unknown)
    over = fams or {}
    out = {}
    for f in FAMILIES:
        nc = sum(1 for c in conds if c["family"] == f)
        nu = sum(1 for k in unknown if k.startswith(f + "/"))
        o = dict(over.get(f, {}))
        st = "unknown" if retired else o.pop("state", "observed")
        v = {"state": st, "complete": st == "observed", "bad": nc, "unknown": nu, "included": nc + nu}
        if st == "off":
            v = {"state": "off", "complete": False, "bad": 0, "unknown": 0, "included": 0}
        v.update(o)
        out[f] = v
    if truncated is None:
        truncated = any(not out[f]["complete"] and out[f]["state"] == "observed" and
                        out[f]["bad"] + out[f]["unknown"] > out[f]["included"] for f in FAMILIES)
    return {"v": 1, "src": SRC, "type": "snapshot", "rev": {"inc": inc, "seq": seq}, "supersedes": list(sup),
            "ts": wall * 1000, "valid_until": wall + LEASE, "lease_s": LEASE, "retired": bool(retired),
            "families": out, "truncated": bool(truncated), "unknown": unknown, "conditions": conds}


# ── the reference reducer (Klopot §5–§6) ────────────────────────────────────────────────────────

DEFAULT_CFG = {"prefix": PREFIX, "src": SRC, "quarantine_s": 180, "transport_margin_s": 5, "clock_skew_s": 60,
               "startup_grace_s": 3600, "lease_s": LEASE,
               "limits": {"max_payload": 524288, "max_conditions": 2000, "max_open": 5000, "max_suppressed": 5000}}
FENCE_CAP = 256
TRACK_CAP = 8


class Reducer:
    """One input. `step(s)` → the actions of one fixture step; `state()` → the comparable state."""

    def __init__(self, cfg=None):
        self.cfg = copy.deepcopy(DEFAULT_CFG)
        for k, v in (cfg or {}).items():
            if k == "limits":
                self.cfg["limits"].update(v)
            else:
                self.cfg[k] = v
        self.schema = load_schema()
        self._reset_identity()
        self.input_gen = 0
        self.episodes, self.suppressed, self.muted_seen = {}, set(), set()
        self.stale_open, self.reasons = False, set()
        self.connected, self.down_since, self.nodl_base = False, None, None
        self.after_restart = False
        self.events_seen = set()
        self.last_status = None

    def _reset_identity(self):
        self.mode = "none"
        self.auth = None                    # {inc, seq, retired, first_accepted_at, supersedes}
        self.cand = None                    # {inc, seq, retired, supersedes}
        self.cont = {}                      # inc → {seq, retired, supersedes}
        self.overflow = False
        self.manual_only = None
        self.rejected = {"bound": None, "incs": []}
        self.fenced = []
        self.marks = {}
        self.retired_mark_auth = None
        self.reducer_rev = 0
        self.deadline = None
        self.qu = None
        self.stale_flag = False
        self.limit_flag = False
        self.last_auth_fams = None
        self.last_bad = set()

    # ── comparable state ──
    def _sig(self):
        return (self.mode, self.auth and self.auth["inc"], self.cand and self.cand["inc"], tuple(sorted(self.cont)),
                tuple(self.rejected["incs"]), self.overflow, self.manual_only)

    def state(self) -> dict:
        def tr(x):
            return None if x is None else {"inc": x["inc"], "seq": x["seq"], "retired": x["retired"]}
        return {"mode": self.mode, "authority": tr(self.auth), "candidate": tr(self.cand),
                "contenders": [{"inc": i, "seq": c["seq"], "retired": c["retired"]} for i, c in sorted(self.cont.items())],
                "overflow": self.overflow, "manual_only": self.manual_only is not None,
                "rejected": sorted(self.rejected["incs"]), "fenced_count": len(self.fenced),
                "fenced_recent": self.fenced[-8:],
                "retired_marks": [{"inc": i, "seq": s} for i, s in sorted(self.marks.items())],
                "reducer_rev": self.reducer_rev, "input_gen": self.input_gen,
                "deadline": self.deadline, "quarantine_until": self.qu,
                "episodes": {k: dict(v) for k, v in sorted(self.episodes.items())},
                "suppressed": sorted(self.suppressed), "muted_seen": sorted(self.muted_seen),
                "stale": {"open": self.stale_open, "reasons": sorted(self.reasons)}}

    # ── staleness (§6) ──
    def _holding(self, now, wall) -> set:
        r = set()
        if self.stale_flag:
            r.add("stale")
        if not self.connected and self.down_since is not None and now - self.down_since > self.cfg["lease_s"]:
            r.add("disconnected")
        if self.mode == "conflict":
            r.add("conflict")
        if self.auth and (self.auth["retired"] or self.retired_mark_auth == self.auth["inc"]):
            r.add("retired")
        fams = self.last_auth_fams or {}
        if any(v["state"] == "observed" and not v["complete"] for v in fams.values()):
            r.add("incomplete")
        if self.auth and any(v["state"] == "unknown" for v in fams.values()) and \
                wall - self.auth["first_accepted_at"] > self.cfg["startup_grace_s"]:
            r.add("unknown_family")
        if self.limit_flag:
            r.add("limits")
        return r

    def _stale(self, now, wall, out, authoritative=False):
        r = self._holding(now, wall)
        for x in sorted(r - self.reasons):
            out.append({"action": "stale", "key": "_stale", "reason": x})
            self.stale_open = True
        self.reasons = r
        if authoritative and not r and self.stale_open:
            self.stale_open = False
            out.append({"action": "stale_close", "key": "_stale", "reason": "recovered"})

    def _timers(self, now):
        lease, skew = self.cfg["lease_s"], self.cfg["clock_skew_s"]
        if self.deadline is not None and now >= self.deadline:
            self.deadline = None
            self.after_restart = False
            self.stale_flag = True
            self.nodl_base = now
        if self.deadline is None and self.nodl_base is not None and now >= self.nodl_base + lease + skew:
            self.stale_flag = True

    def _set_deadline(self, d):
        self.deadline = d
        self.after_restart = False
        self.stale_flag = False
        self.nodl_base = None

    # ── one fixture step ──
    def step(self, s: dict) -> list:
        out = []
        now, wall = s.get("at_mono", 0.0), s.get("at_wall", WALL0)
        before = self._sig()
        t = s["type"]
        if t == "connect":
            self.connected, self.down_since = True, None
            if self.nodl_base is None and self.deadline is None:
                self.nodl_base = now
        elif t == "disconnect":
            self.connected, self.down_since = False, now
        elif t == "restart":
            # §5.1 / §6.1: în memorie se pierd termenul, quarantine_until şi sesiunea
            self.deadline, self.qu = None, None
            self.connected, self.down_since, self.nodl_base = False, None, None
            self.after_restart = True
        elif t == "namespace_edit":
            for k in sorted(self.episodes):
                out.append({"action": "close", "key": k, "reason": "namespace_changed"})
            if self.stale_open:
                out.append({"action": "stale_close", "key": "_stale", "reason": "namespace_changed"})
            # M2 (a): reducer_rev nu se resetează NICIODATĂ (o acţiune de operator dinaintea editării nu
            # poate nimeri o stare nouă cu acelaşi număr); input_gen creşte
            gen, rev = self.input_gen + 1, self.reducer_rev + 1
            self.__init__(self.cfg)
            self.input_gen, self.reducer_rev = gen, rev
            return out
        elif t == "credentials_edit":
            self.input_gen += 1
        elif t == "op":
            self._timers(now)
            self._op(s, now, wall, out)
        elif t == "message":
            self._timers(now)
            self._message(s, out)
        elif t == "tick":
            self._timers(now)
        else:
            raise ValueError(t)
        if self._sig() != before:
            self.reducer_rev += 1
        if t not in ("message",):
            self._stale(now, wall, out)
        return out

    # ── operator actions (§5.2, §5.4) ──
    def _op(self, s, now, wall, out):
        op = s["op"]
        if op in ("adopt", "keep"):
            listed = [x["inc"] for x in (self.auth, self.cand) if x] + sorted(self.cont)
            x = s.get("inc")
            if op == "keep":
                x = self.auth["inc"] if self.auth else None
            if self.mode != "conflict" or s.get("reducer_rev") != self.reducer_rev or x not in listed \
                    or (op == "keep" and s.get("inc") != x):
                out.append({"action": "refuse", "key": "", "reason": "reducer_rev"})
                return
            if x == (self.auth or {}).get("inc"):
                src = self.auth
            elif x == (self.cand or {}).get("inc"):
                src = self.cand
            else:
                src = dict(self.cont[x], inc=x)
            others = [i for i in listed if i != x]
            if self.rejected["bound"] == x:
                self.rejected = {"bound": x, "incs": sorted(set(self.rejected["incs"]) | set(others))}
            else:
                # L6 (§5.1): cei respinşi la o rezolvare anterioară trec în `fenced`, nu dispar
                for r_ in self.rejected["incs"]:
                    if r_ != x:
                        self._fence(r_)
                self.rejected = {"bound": x, "incs": sorted(others)}
            self.marks.pop(x, None)
            self.retired_mark_auth = None
            if self.manual_only is not None and self.manual_only != x:
                self.manual_only = None
            if self.overflow:
                self.manual_only, self.overflow = x, False
            self.cont = {}
            self.cand = {"inc": x, "seq": src["seq"], "retired": src.get("retired", False),
                         "supersedes": list(src.get("supersedes", []))}
            self.auth = None
            self.mode = "quarantine"
            self.qu = now + self.cfg["quarantine_s"]
            out.append({"action": "resolve", "key": "", "reason": op})
        elif op == "close":
            k = s["key"]
            if k not in self.episodes:
                out.append({"action": "refuse", "key": k, "reason": "not_open"})
                return
            if k in self.last_bad:
                if len(self.suppressed) >= self.cfg["limits"]["max_suppressed"]:
                    out.append({"action": "refuse", "key": k, "reason": "suppressed_full"})
                    return
                self.suppressed.add(k)
                del self.episodes[k]
                out.append({"action": "close", "key": k, "reason": "manual"})
                out.append({"action": "suppress", "key": k, "reason": "manual"})
            else:
                del self.episodes[k]
                out.append({"action": "close", "key": k, "reason": "manual"})
        elif op == "unsuppress":
            k = s["key"]
            if k in self.suppressed:
                self.suppressed.discard(k)
                out.append({"action": "unsuppress", "key": k, "reason": "operator"})
        else:
            raise ValueError(op)

    # ── messages ──
    def _message(self, s, out):
        cfg = self.cfg
        now = s["at_mono"]
        start = s.get("start_at_mono", now)
        commit = s.get("commit_at_mono", start)
        wall = s.get("at_wall", WALL0)
        topic, payload = s["topic"], s["payload"]
        if len(payload.encode("utf-8")) > cfg["limits"]["max_payload"]:
            out.append({"action": "ignore", "key": "", "reason": "oversize"})
            self.limit_flag = True
            self._stale(now, wall, out)
            return
        why = validate(topic, payload, self.schema, cfg["prefix"], cfg["src"])
        if why:
            out.append({"action": "ignore", "key": "", "reason": why})
            self._stale(now, wall, out)
            return
        doc = json.loads(payload)
        sel = selector(topic, cfg["prefix"], cfg["src"])
        if sel == "status":
            self.last_status = doc["status"]
            self._stale(now, wall, out)
            return
        if sel == "event":
            if s.get("retained"):
                out.append({"action": "ignore", "key": "", "reason": "retained_event"})
            elif doc["eid"] in self.events_seen:
                out.append({"action": "ignore", "key": "", "reason": "duplicate"})
            else:
                self.events_seen.add(doc["eid"])
                out.append({"action": "event", "key": doc["kind"], "reason": "new"})
            self._stale(now, wall, out)
            return
        saved = copy.deepcopy(self.__dict__)
        eff = []
        mode = self._snapshot(doc, s, now, start, wall, eff)
        if mode in ("authoritative", "open_only", "deadline"):
            d = self._d(s)
            if s.get("edit_before_commit"):
                # §5.5: a commit under an old input_gen rolls back and sends nothing
                self.__dict__.update(saved)
                self.input_gen += 1
                out.append({"action": "rollback", "key": "", "reason": "input_gen"})
                self._stale(now, wall, out)
                return
            if d is None or commit >= d:
                # §5.2-7: expired at commit → every effect discarded, stale on arrival instead
                self.__dict__.update(saved)
                out.append({"action": "discard", "key": "", "reason": "expired_at_commit"})
                self.stale_flag = True
                self._stale(commit, wall, out)
                return
        out.extend(eff)
        self._stale(commit, wall, out, authoritative=(mode == "authoritative"))

    def _d(self, s):
        e = s.get("expiry")
        if e is None:
            return None
        return s["at_mono"] + min(e, self.cfg["lease_s"]) - self.cfg["transport_margin_s"]

    def _fresh(self, doc, s, start, wall) -> str:
        cfg = self.cfg
        e = s.get("expiry")
        if e is None:
            return "no_expiry"
        if e <= cfg["transport_margin_s"]:
            return "expiry_short"
        vu = doc["valid_until"]
        if vu > wall + cfg["lease_s"] + cfg["clock_skew_s"] or vu < wall - cfg["clock_skew_s"]:
            return "clock_skew"
        if start >= self._d(s):
            return "expired"
        return ""

    def _tracked(self, i):
        if self.auth and self.auth["inc"] == i:
            return self.auth
        if self.cand and self.cand["inc"] == i:
            return self.cand
        return self.cont.get(i)

    def _fence(self, i):
        if i and i not in self.fenced:
            self.fenced.append(i)
            while len(self.fenced) > FENCE_CAP:
                self.fenced.pop(0)

    def _conflict(self, xs, out):
        self.mode = "conflict"
        self.qu = None                      # M1: fără candidat nu există carantină
        for x in xs:
            if self.cand and self.cand["inc"] == x["inc"]:
                self.cand = None
            if x["inc"] in self.cont or len(self.cont) < TRACK_CAP:
                self.cont[x["inc"]] = {"seq": x["seq"], "retired": x.get("retired", False),
                                       "supersedes": list(x.get("supersedes", []))}
            else:
                self.overflow = True
        if self.cand is not None:
            self.cand = None

    def _snapshot(self, doc, s, now, start, wall, out) -> str:
        i, n, L = doc["rev"]["inc"], doc["rev"]["seq"], doc["supersedes"]
        A = self.auth["inc"] if self.auth else None
        P = self.cand["inc"] if self.cand else None
        # 1. fenced or rejected
        if i in self.fenced or i in self.rejected["incs"]:
            out.append({"action": "ignore", "key": "", "reason": "fenced"})
            return ""
        # 2. watermark
        tr = self._tracked(i)
        wm = tr["seq"] if tr is not None else self.marks.get(i)
        if wm is not None and n <= wm:
            if (self.after_restart and self.deadline is None and i == A and not self.auth["retired"]
                    and self.mode == "normal" and n == wm and not doc["retired"] and not self._fresh(doc, s, start, wall)):
                # §6.1: după o repornire Klopot, doar duplicatul exact al autorităţii repune termenul
                out.append({"action": "ignore", "key": "", "reason": "duplicate"})
                self._set_deadline(self._d(s))
                return "deadline"
            out.append({"action": "ignore", "key": "", "reason": "duplicate"})
            return ""
        # 3. ancestor of the candidate
        if i != A and self.cand and i in self.cand["supersedes"]:
            self._fence(i)
            out.append({"action": "ignore", "key": "", "reason": "ancestor"})
            return ""
        # 4. retired
        if doc["retired"]:
            if tr is not None:
                tr["seq"], tr["retired"] = n, True
                if tr is self.auth:
                    self.deadline = None
                    self.after_restart = False
            else:
                # M2 (b): semnele sunt informative — la plafon cade cel mai VECHI, fără overflow
                if i not in self.marks and len(self.marks) >= TRACK_CAP:
                    self.marks.pop(next(iter(self.marks)))
                self.marks[i] = n
                if A and A in L:
                    self.retired_mark_auth = A
            out.append({"action": "retired", "key": "", "reason": "watermark"})
            return ""
        # 5. freshness on arrival
        why = self._fresh(doc, s, start, wall)
        if why:
            out.append({"action": "ignore", "key": "", "reason": why})
            self.stale_flag = True
            return ""
        d = self._d(s)
        # 6. classification
        mode = self.mode
        if tr is not None and tr.get("retired"):
            tr["retired"] = False       # §5.2-4: a greater-seq ordinary snapshot of the same incarnation clears it
        if i == A:
            self.auth["seq"] = n
            self._set_deadline(d)
            if mode == "normal":
                self._apply(doc, out, authoritative=True)
                return "authoritative"
            if mode == "quarantine":
                self._conflict([self.cand], out)
            self._apply(doc, out, authoritative=False)
            return "open_only"
        if i == P:
            self.cand["seq"] = n
            self._set_deadline(d)
            if self.qu is None:
                self.qu = now + self.cfg["quarantine_s"]      # repornire Klopot: carantina reîncepe
            elif now >= self.qu:
                for x in [A] + list(self.cand["supersedes"]):
                    self._fence(x)
                if self.rejected["bound"] != i and self.rejected["incs"]:
                    for x in self.rejected["incs"]:
                        self._fence(x)
                    self.rejected = {"bound": None, "incs": []}
                self.auth = {"inc": i, "seq": n, "retired": False, "first_accepted_at": wall,
                             "supersedes": list(self.cand["supersedes"])}
                self.cand, self.qu, self.mode = None, None, "normal"
                self.retired_mark_auth = None
                self.marks.pop(i, None)
                self._apply(doc, out, authoritative=True)
                return "authoritative"
            self._apply(doc, out, authoritative=False)
            return "open_only"
        if i in self.cont:
            self.cont[i]["seq"] = n
            self._apply(doc, out, authoritative=False)
            return "open_only"
        new = {"inc": i, "seq": n, "supersedes": list(L)}
        if mode == "none":
            self.cand = dict(new, retired=False)
            self.marks.pop(i, None)
            self.mode, self.qu = "quarantine", now + self.cfg["quarantine_s"]
            self._set_deadline(d)
        elif mode == "normal":
            if A in L and self.manual_only is None:
                self.cand = dict(new, retired=False)
                self.marks.pop(i, None)
                self.mode, self.qu = "quarantine", now + self.cfg["quarantine_s"]
                self._set_deadline(d)
            else:
                self._conflict([new], out)
        elif mode == "quarantine":
            if P in L:
                self._fence(P)
                self.cand = dict(new, retired=False)
                self.marks.pop(i, None)
                self.qu = now + self.cfg["quarantine_s"]
                self._set_deadline(d)
            else:
                self._conflict([dict(self.cand), new], out)
        else:  # conflict
            named = [c for c in self.cont if c in L]
            if named:
                for c in named:
                    del self.cont[c]
                    self._fence(c)
                self.cont[i] = {"seq": n, "retired": False, "supersedes": list(L)}
            elif len(self.cont) < TRACK_CAP:
                self.cont[i] = {"seq": n, "retired": False, "supersedes": list(L)}
            else:
                self.overflow = True
                out.append({"action": "ignore", "key": "", "reason": "untracked"})
                return ""
        self._apply(doc, out, authoritative=False)
        return "open_only"

    # ── application (§5.3) ──
    def _apply(self, doc, out, authoritative: bool):
        lim = self.cfg["limits"]
        conds = doc["conditions"]
        if len(conds) > lim["max_conditions"]:
            conds = conds[:lim["max_conditions"]]
            authoritative = False
            self.limit_flag = True
        fams = doc["families"]
        present = {c["key"]: c for c in conds}
        unknown = set(doc["unknown"])
        for k in sorted(present):
            c = present[k]
            ep = self.episodes.get(k)
            if not authoritative:
                if not c["muted"] and k not in self.suppressed and ep is None:
                    self._open(k, c, "present", out)
                continue
            if c["muted"]:
                if ep is not None:
                    ep["muted"] = True
                    ep["unknown"] = False
                else:
                    self.muted_seen.add(k)
                continue
            if k in self.suppressed:
                continue
            if ep is None:
                why = "unmuted" if k in self.muted_seen else "present"
                self.muted_seen.discard(k)
                self._open(k, c, why, out)
                continue
            ep["muted"] = False
            ep["unknown"] = False
            if SEV_RANK[c["severity"]] > SEV_RANK[ep["severity"]]:
                out.append({"action": "close", "key": k, "reason": "superseded"})
                del self.episodes[k]
                self._open(k, c, "escalation", out)
        if not authoritative:
            return
        for k in unknown:
            if k in self.episodes:
                self.episodes[k]["unknown"] = True
        for k in sorted(set(self.episodes) | self.suppressed | self.muted_seen):
            if k in present or k in unknown:
                continue
            f = k.split("/", 1)[0]
            if not (fams[f]["state"] == "observed" and fams[f]["complete"]):
                continue
            if k in self.episodes:
                del self.episodes[k]
                out.append({"action": "close", "key": k, "reason": "recovered"})
            if k in self.suppressed:
                self.suppressed.discard(k)
                out.append({"action": "unsuppress", "key": k, "reason": "absent"})
            self.muted_seen.discard(k)
        self.last_auth_fams = copy.deepcopy(fams)
        self.last_bad = set(present)
        self.limit_flag = len(doc["conditions"]) > lim["max_conditions"]

    def _open(self, k, c, why, out):
        if len(self.episodes) >= self.cfg["limits"]["max_open"]:
            self.limit_flag = True
            out.append({"action": "refuse", "key": k, "reason": "max_open"})
            return
        self.episodes[k] = {"severity": c["severity"], "muted": False, "unknown": False}
        out.append({"action": "open", "key": k, "reason": why})


# ── scenarios: the closed list of Klopot §9 ─────────────────────────────────────────────────────


class Sc:
    """A reducer fixture under construction. `at` is Klopot's monotonic second; its wall clock is
    WALL0 + at unless a step says otherwise."""

    def __init__(self, name, what, cfg=None):
        self.name, self.what, self.cfg = name, what, cfg or {}
        self.steps, self.claims = [], []
        self.steps.append({"type": "connect", "at_mono": 0.0, "at_wall": WALL0})

    def _wall(self, at, wall):
        return int(WALL0 + at) if wall is None else int(wall)

    def snap(self, at, inc, seq, sup=(), conds=(), unknown=(), fams=None, retired=False, expiry=LEASE,
             skew=0, wall=None, dup=False, retained=False, start=None, commit=None, edit=False, topic=None,
             raw=None, truncated=None):
        w = self._wall(at, wall)
        doc = snapshot(inc, seq, sup, conds, unknown, fams, retired, wall=w + skew, truncated=truncated)
        st = {"type": "message", "at_mono": float(at), "at_wall": w,
              "topic": topic or "%s/%s/snapshot" % (PREFIX, SRC), "retained": retained,
              "expiry": None if retired and expiry == LEASE else expiry, "dup": dup,
              "payload": raw if raw is not None else canon(doc).decode("utf-8")}
        if start is not None:
            st["start_at_mono"] = float(start)
        if commit is not None:
            st["commit_at_mono"] = float(commit)
        if edit:
            st["edit_before_commit"] = "credentials"
        self.steps.append(st)
        return len(self.steps) - 1

    def again(self, at, idx, retained=True, expiry=None, dup=False, wall=None):
        """The very bytes of step `idx` delivered again (a QoS 1 duplicate, a retained copy, a
        broker rollback): only the delivery metadata differ."""
        old = self.steps[idx]
        st = dict(old, at_mono=float(at), at_wall=self._wall(at, wall), retained=retained, dup=dup,
                  expiry=old["expiry"] if expiry is None else expiry)
        for k in ("start_at_mono", "commit_at_mono", "edit_before_commit"):
            st.pop(k, None)
        self.steps.append(st)
        return len(self.steps) - 1

    def raw(self, at, topic, payload, retained=False, expiry=None, wall=None):
        self.steps.append({"type": "message", "at_mono": float(at), "at_wall": self._wall(at, wall), "topic": topic,
                           "retained": retained, "expiry": expiry, "dup": False, "payload": payload})
        return len(self.steps) - 1

    def ev(self, kind, at, wall=None):
        self.steps.append({"type": kind, "at_mono": float(at), "at_wall": self._wall(at, wall)})
        return len(self.steps) - 1

    def op(self, at, op, inc=None, key=None, rev=None, wall=None):
        st = {"type": "op", "op": op, "at_mono": float(at), "at_wall": self._wall(at, wall)}
        if inc is not None:
            st["inc"] = inc
        if key is not None:
            st["key"] = key
        if rev is not None:
            st["reducer_rev"] = rev
        self.steps.append(st)
        return len(self.steps) - 1

    def claim(self, what, fn):
        """fn(results) → bool; results[i] = (actions, state) after step i."""
        self.claims.append((what, fn))


def acts(res, i, action=None, key=None, reason=None):
    return [a for a in res[i][0] if (action is None or a["action"] == action) and (key is None or a["key"] == key)
            and (reason is None or a["reason"] == reason)]


def never(res, action, reason=None):
    return not any(a["action"] == action and (reason is None or a["reason"] == reason) for r in res for a in r[0])


def st(res, i):
    return res[i][1]


def fz(res, i):
    """The whole fence list after step i (the fixture state carries only its count and the last 8)."""
    return res[i][2]


A, B, C, D, E, X = (inc_of(x) for x in "ABCDEX")
H12, H13, DISK = "host_offline/12", "host_offline/13", "health/gateway.disk"


def _promoted(sc, inc, at=0, seq0=1, sup=(), conds=(), **kw):
    """`inc` becomes the authority: first snapshot (quarantine), then one after the quarantine."""
    sc.snap(at, inc, seq0, sup, conds, **kw)
    return sc.snap(at + 181, inc, seq0 + 1, sup, conds, **kw)


def scenarios() -> list:
    out = []

    def add(sc):
        out.append(sc)
        return sc

    # ── basics ──
    s = add(Sc("open-on-presence", "a bad condition opens an episode, even in the first (open-only) snapshot"))
    i = s.snap(0, A, 1, conds=[H12])
    s.claim("opens at once while the new authority is a candidate", lambda r, i=i: acts(r, i, "open", H12)
            and st(r, i)["mode"] == "quarantine")

    s = add(Sc("restart-no-renotify", "after an EverShell restart the same bad condition does not open twice"))
    _promoted(s, A, conds=[H12])
    i = s.snap(400, B, 1, [A], conds=[H12])
    j = s.snap(600, B, 2, [A], conds=[H12])
    s.claim("one open in the whole sequence", lambda r: sum(len(acts(r, k, "open")) for k in range(len(r))) == 1)
    s.claim("B is promoted with A fenced", lambda r, j=j: st(r, j)["authority"]["inc"] == B and A in fz(r, j))

    s = add(Sc("close-on-absence", "absence from an authoritative, observed, complete family closes (recovered)"))
    _promoted(s, A, conds=[H12, DISK])
    i = s.snap(240, A, 3, conds=[DISK])
    s.claim("host 12 recovered, disk stays", lambda r, i=i: acts(r, i, "close", H12, "recovered")
            and DISK in st(r, i)["episodes"])

    s = add(Sc("no-close-unknown-key", "a key listed in unknown keeps its episode open"))
    _promoted(s, A, conds=[H12])
    i = s.snap(240, A, 3, unknown=[H12])
    s.claim("not closed, flagged unknown", lambda r, i=i: not acts(r, i, "close") and st(r, i)["episodes"][H12]["unknown"])

    s = add(Sc("no-close-unknown-family", "absence in a family whose state is unknown closes nothing"))
    _promoted(s, A, conds=[H12])
    i = s.snap(240, A, 3, fams={"host_offline": {"state": "unknown"}})
    s.claim("nothing closes", lambda r, i=i: not acts(r, i, "close") and H12 in st(r, i)["episodes"])

    s = add(Sc("no-close-off", "a family switched off closes nothing (EVENT-PUBLISHING §16.3-1)"))
    _promoted(s, A, conds=[H12])
    i = s.snap(240, A, 3, fams={"host_offline": {"state": "off"}})
    s.claim("nothing closes", lambda r, i=i: not acts(r, i, "close") and H12 in st(r, i)["episodes"])

    s = add(Sc("no-close-incomplete", "absence in an observed but incomplete family closes nothing"))
    _promoted(s, A, conds=[H12])
    i = s.snap(240, A, 3, fams={"host_offline": {"complete": False}})
    s.claim("nothing closes; stale reason incomplete", lambda r, i=i: not acts(r, i, "close")
            and "incomplete" in st(r, i)["stale"]["reasons"])

    s = add(Sc("no-close-truncated", "a truncated snapshot closes nothing in the families that lost entries"))
    _promoted(s, A, conds=[H12, H13])
    i = s.snap(240, A, 3, conds=[H13], fams={"host_offline": {"complete": False, "bad": 2}}, truncated=True)
    s.claim("host 12 stays open", lambda r, i=i: not acts(r, i, "close") and H12 in st(r, i)["episodes"])

    s = add(Sc("muted-no-open", "a muted condition opens nothing"))
    _promoted(s, A)
    i = s.snap(240, A, 3, conds=[cond(H12, muted=True)])
    s.claim("no episode, remembered as muted_seen", lambda r, i=i: not acts(r, i, "open")
            and st(r, i)["muted_seen"] == [H12])

    s = add(Sc("unmute-opens", "a key seen muted opens (and notifies) when it appears unmuted"))
    _promoted(s, A)
    s.snap(240, A, 3, conds=[cond(H12, muted=True)])
    i = s.snap(300, A, 4, conds=[H12])
    s.claim("opens with reason unmuted", lambda r, i=i: acts(r, i, "open", H12, "unmuted"))

    s = add(Sc("mute-while-open", "an open episode that becomes muted stays open, flagged muted"))
    _promoted(s, A, conds=[H12])
    i = s.snap(240, A, 3, conds=[cond(H12, muted=True)])
    s.claim("stays open, muted", lambda r, i=i: not acts(r, i) and st(r, i)["episodes"][H12]["muted"])

    s = add(Sc("escalation", "a higher severity closes the episode (superseded) and opens at the new one"))
    _promoted(s, A, conds=[cond(DISK, "warning")])
    i = s.snap(240, A, 3, conds=[cond(DISK, "critical")])
    s.claim("superseded then open escalation", lambda r, i=i: acts(r, i, "close", DISK, "superseded")
            and acts(r, i, "open", DISK, "escalation") and st(r, i)["episodes"][DISK]["severity"] == "critical")

    s = add(Sc("de-escalation", "a lower severity changes nothing (no notification)"))
    _promoted(s, A, conds=[cond(DISK, "critical")])
    i = s.snap(240, A, 3, conds=[cond(DISK, "warning")])
    s.claim("no action, opening severity kept", lambda r, i=i: not acts(r, i)
            and st(r, i)["episodes"][DISK]["severity"] == "critical")

    s = add(Sc("manual-close-suppress-reopen", "a manual close of a still-bad key suppresses it until it went ok"))
    _promoted(s, A, conds=[H12])
    c1 = s.op(200, "close", key=H12)
    i = s.snap(240, A, 3, conds=[H12])
    j = s.snap(300, A, 4)
    k = s.snap(360, A, 5, conds=[H12])
    s.claim("closed manually and suppressed", lambda r, c1=c1: acts(r, c1, "suppress", H12))
    s.claim("no reopen while still bad", lambda r, i=i: not acts(r, i, "open"))
    s.claim("absence unsuppresses", lambda r, j=j: acts(r, j, "unsuppress", H12, "absent"))
    s.claim("bad again reopens", lambda r, k=k: acts(r, k, "open", H12))

    s = add(Sc("manual-close-cap-refused", "at max_suppressed a manual close of a still-bad key is refused",
               cfg={"limits": {"max_suppressed": 1}}))
    _promoted(s, A, conds=[H12, H13])
    s.op(200, "close", key=H12)
    i = s.op(201, "close", key=H13)
    s.claim("refused, the episode stays open", lambda r, i=i: acts(r, i, "refuse", H13, "suppressed_full")
            and H13 in st(r, i)["episodes"])

    s = add(Sc("same-content-after-open-only", "the first authoritative application after open-only ones closes what is absent (no digest shortcut)"))
    s.snap(0, A, 1, conds=[H12])
    s.snap(60, A, 2)
    s.snap(120, A, 3)
    i = s.snap(181, A, 4)
    s.claim("open-only snapshots never close", lambda r: not acts(r, 2, "close") and not acts(r, 3, "close"))
    s.claim("the authoritative one with the same content closes host 12", lambda r, i=i: acts(r, i, "close", H12, "recovered"))

    s = add(Sc("same-content-after-unsuppress", "after an unsuppress the same content opens the key again"))
    _promoted(s, A, conds=[H12])
    s.op(200, "close", key=H12)
    s.snap(240, A, 3, conds=[H12])
    s.op(250, "unsuppress", key=H12)
    i = s.snap(300, A, 4, conds=[H12])
    s.claim("reopens on unchanged content", lambda r, i=i: acts(r, i, "open", H12))

    # ── authority ──
    s = add(Sc("restart-quarantine-promote", "a successor is open-only for 180 s, then authoritative"))
    _promoted(s, A, conds=[H12])
    i = s.snap(300, B, 1, [A])
    j = s.snap(420, B, 2, [A])
    k = s.snap(481, B, 3, [A])
    s.claim("quarantine: no close", lambda r, i=i, j=j: not acts(r, i, "close") and not acts(r, j, "close")
            and st(r, j)["mode"] == "quarantine")
    s.claim("promoted after 180 s and closes", lambda r, k=k: st(r, k)["authority"]["inc"] == B
            and acts(r, k, "close", H12, "recovered") and A in fz(r, k))

    s = add(Sc("restart-crash-loop", "a descendant of the candidate replaces it and restarts the quarantine"))
    _promoted(s, A, conds=[H12])
    s.snap(300, B, 1, [A])
    i = s.snap(360, C, 1, [B, A])
    j = s.snap(500, C, 2, [B, A])
    k = s.snap(541, C, 3, [B, A])
    s.claim("C is the candidate, B fenced, quarantine restarted", lambda r, i=i: st(r, i)["candidate"]["inc"] == C
            and B in fz(r, i) and st(r, i)["quarantine_until"] == 540.0)
    s.claim("not promoted before the restarted quarantine ends", lambda r, j=j: st(r, j)["mode"] == "quarantine")
    s.claim("promoted after it", lambda r, k=k: st(r, k)["authority"]["inc"] == C and acts(r, k, "close", H12))

    s = add(Sc("restart-lineage-older-entry", "a successor naming the authority deeper in its lineage is still a successor"))
    _promoted(s, A, conds=[H12])
    i = s.snap(300, C, 1, [B, A])
    k = s.snap(481, C, 2, [B, A])
    s.claim("quarantine then promotion, A and B fenced", lambda r, i=i, k=k: st(r, i)["mode"] == "quarantine"
            and st(r, k)["authority"]["inc"] == C and A in fz(r, k) and B in fz(r, k))

    s = add(Sc("restore-original-inc", "a restore that names the original's incarnation is adopted after the quarantine"))
    _promoted(s, A, conds=[H12])
    i = s.snap(300, D, 1, [A, X])
    k = s.snap(481, D, 2, [A, X])
    s.claim("quarantine, then D the authority with A fenced", lambda r, i=i, k=k: st(r, i)["mode"] == "quarantine"
            and st(r, k)["authority"]["inc"] == D and A in fz(r, k))

    s = add(Sc("restore-without-inc", "a restore that does not name the authority is a conflict"))
    _promoted(s, A, conds=[H12])
    i = s.snap(300, D, 1, [X])
    j = s.snap(600, D, 2, [X])
    s.claim("conflict, nothing closes", lambda r, i=i, j=j: st(r, i)["mode"] == "conflict"
            and st(r, j)["mode"] == "conflict" and never(r, "close") and acts(r, i, "stale", "_stale", "conflict"))

    s = add(Sc("authority-alive-during-quarantine", "the authority publishing during the quarantine is a conflict"))
    _promoted(s, A, conds=[H12])
    s.snap(300, B, 1, [A])
    i = s.snap(330, A, 3, conds=[H12])
    j = s.snap(500, B, 2, [A])
    s.claim("conflict at A's snapshot; B never promoted", lambda r, i=i, j=j: st(r, i)["mode"] == "conflict"
            and st(r, j)["mode"] == "conflict" and st(r, j)["authority"]["inc"] == A and never(r, "close"))

    s = add(Sc("sibling-in-quarantine", "two descendants of one predecessor: conflict, nothing closes"))
    _promoted(s, A, conds=[H12])
    s.snap(300, B, 1, [A])
    i = s.snap(320, C, 1, [A])
    j = s.snap(600, B, 2, [A])
    s.claim("conflict with both as contenders", lambda r, i=i: st(r, i)["mode"] == "conflict"
            and {c["inc"] for c in st(r, i)["contenders"]} == {B, C})
    s.claim("nothing closes, nobody promoted", lambda r, j=j: never(r, "close") and st(r, j)["authority"]["inc"] == A)

    s = add(Sc("sibling-after-promotion", "a sibling seen after the promotion conflicts; earlier closes stand"))
    _promoted(s, A, conds=[H12])
    s.snap(300, B, 1, [A], conds=[H12])
    k = s.snap(481, B, 2, [A])
    i = s.snap(520, C, 1, [A], conds=[H13])
    s.claim("the promotion's close stands", lambda r, k=k: acts(r, k, "close", H12, "recovered"))
    s.claim("the late sibling is a conflict (open-only)", lambda r, i=i: st(r, i)["mode"] == "conflict"
            and acts(r, i, "open", H13) and H12 not in st(r, i)["episodes"])

    s = add(Sc("conflict-incumbent-open-only", "in a conflict the incumbent authority is applied open-only"))
    _promoted(s, A, conds=[H12])
    s.snap(300, X, 1, [])
    i = s.snap(360, A, 3, conds=[H13])
    s.claim("opens host 13, closes nothing", lambda r, i=i: acts(r, i, "open", H13) and not acts(r, i, "close")
            and H12 in st(r, i)["episodes"])

    s = add(Sc("conflict-descendant-of-authority", "in a conflict a descendant of the authority is a contender, never promoted"))
    _promoted(s, A, conds=[H12])
    s.snap(300, X, 1, [])
    i = s.snap(360, B, 1, [A])
    j = s.snap(600, B, 2, [A])
    s.claim("contender, still conflict, nothing closes", lambda r, j=j: st(r, j)["mode"] == "conflict"
            and B in [c["inc"] for c in st(r, j)["contenders"]] and never(r, "close"))

    s = add(Sc("conflict-names-authority-and-contender", "a new snapshot naming the authority and a contender replaces that contender"))
    _promoted(s, A, conds=[H12])
    s.snap(300, X, 1, [])
    i = s.snap(360, B, 1, [X, A])
    s.claim("X fenced, B the contender, never promoted", lambda r, i=i: X in fz(r, i)
            and [c["inc"] for c in st(r, i)["contenders"]] == [B] and st(r, i)["mode"] == "conflict")

    s = add(Sc("contender-supersedes-contender", "a contender's descendant replaces it"))
    _promoted(s, A, conds=[H12])
    s.snap(300, X, 1, [])
    i = s.snap(360, E, 1, [X])
    s.claim("X fenced, E contender", lambda r, i=i: X in fz(r, i)
            and [c["inc"] for c in st(r, i)["contenders"]] == [E])

    s = add(Sc("third-contender", "an unrelated third writer joins the contenders"))
    _promoted(s, A, conds=[H12])
    s.snap(300, X, 1, [])
    i = s.snap(360, E, 1, [])
    s.claim("two contenders", lambda r, i=i: sorted(c["inc"] for c in st(r, i)["contenders"]) == sorted([X, E]))

    s = add(Sc("ninth-writer-overflow", "a ninth writer sets a sticky overflow; Adopt sets manual_only; the untracked writer re-conflicts"))
    _promoted(s, A, conds=[H12])
    ws = [inc_of("W%d" % k) for k in range(9)]
    for k, w in enumerate(ws):
        s.snap(300 + k, w, 1, [])
    i = len(s.steps) - 1
    s.claim("overflow after the ninth", lambda r, i=i: st(r, i)["overflow"] and len(st(r, i)["contenders"]) == 8)
    s.claim("…the ninth is not tracked", lambda r, i=i, w=ws[8]: acts(r, i, "ignore", "", "untracked")
            and w not in [c["inc"] for c in st(r, i)["contenders"]])
    s.steps.append({"type": "op", "op": "adopt", "inc": ws[0], "at_mono": 320.0, "at_wall": WALL0 + 320,
                    "reducer_rev": "__REV__"})
    j = len(s.steps) - 1
    s.claim("adopt: manual_only, overflow cleared, quarantine", lambda r, j=j: st(r, j)["manual_only"]
            and not st(r, j)["overflow"] and st(r, j)["mode"] == "quarantine")
    k = s.snap(330, ws[8], 2, [])
    s.claim("the untracked writer re-opens the conflict", lambda r, k=k: st(r, k)["mode"] == "conflict")

    s = add(Sc("adopt-then-quarantine", "Adopt makes X the candidate; it closes nothing before the quarantine"))
    _promoted(s, A, conds=[H12])
    s.snap(300, X, 1, [])
    s.steps.append({"type": "op", "op": "adopt", "inc": X, "at_mono": 310.0, "at_wall": WALL0 + 310,
                    "reducer_rev": "__REV__"})
    j = len(s.steps) - 1
    i = s.snap(360, X, 2, [])
    k = s.snap(491, X, 3, [])
    s.claim("X candidate, A rejected", lambda r, j=j: st(r, j)["candidate"]["inc"] == X and A in st(r, j)["rejected"])
    s.claim("no close during the quarantine", lambda r, i=i: not acts(r, i, "close"))
    s.claim("promoted after it and closes", lambda r, k=k: st(r, k)["authority"]["inc"] == X and acts(r, k, "close", H12))

    s = add(Sc("keep-current-then-quarantine", "Keep current makes the authority the candidate again"))
    _promoted(s, A, conds=[H12])
    s.snap(300, X, 1, [])
    s.steps.append({"type": "op", "op": "keep", "inc": A, "at_mono": 310.0, "at_wall": WALL0 + 310,
                    "reducer_rev": "__REV__"})
    j = len(s.steps) - 1
    k = s.snap(491, A, 3, [])
    s.claim("A candidate, X rejected", lambda r, j=j: st(r, j)["candidate"]["inc"] == A and X in st(r, j)["rejected"]
            and st(r, j)["authority"] is None)
    s.claim("A back as authority after the quarantine", lambda r, k=k: st(r, k)["authority"]["inc"] == A
            and acts(r, k, "close", H12))

    s = add(Sc("adopt-stale-reducer-rev", "an Adopt carrying an old reducer_rev is refused"))
    _promoted(s, A, conds=[H12])
    s.snap(300, X, 1, [])
    i = s.op(310, "adopt", inc=X, rev=0)
    s.claim("refused, still conflict", lambda r, i=i: acts(r, i, "refuse", "", "reducer_rev") and st(r, i)["mode"] == "conflict")

    s = add(Sc("rejected-names-authority", "a rejected incarnation stays rejected while the chosen authority holds, even naming it"))
    _promoted(s, A, conds=[H12])
    s.snap(300, B, 1, [A])
    s.snap(310, A, 3, conds=[H12])
    s.steps.append({"type": "op", "op": "keep", "inc": A, "at_mono": 320.0, "at_wall": WALL0 + 320,
                    "reducer_rev": "__REV__"})
    s.snap(501, A, 4, conds=[H12])
    i = s.snap(520, B, 2, [A])
    s.claim("B ignored as rejected/fenced, A stays", lambda r, i=i: acts(r, i, "ignore", "", "fenced")
            and st(r, i)["authority"]["inc"] == A and st(r, i)["mode"] == "normal")

    s = add(Sc("fenced-eviction", "a predecessor evicted from the 256-entry fence list reappears: a conflict"))
    at, cnt = 0, 0
    first = inc_of("F0")
    cur = first
    _promoted(s, cur, at=at)
    at += 200
    chain = [cur]
    while cnt < 260:
        extra = [inc_of("F%d-%d" % (len(chain), k)) for k in range(7)]
        nxt = inc_of("F%d" % len(chain))
        s.snap(at, nxt, 1, [cur] + extra)
        s.snap(at + 181, nxt, 2, [cur] + extra)
        at += 200
        cnt += 8
        chain.append(nxt)
        cur = nxt
    i = s.snap(at, first, 99, [])
    s.claim("the first incarnation was evicted from the fence list", lambda r, i=i: first not in fz(r, i - 1))
    s.claim("…and reappearing it is a conflict, never authority", lambda r, i=i: st(r, i)["mode"] == "conflict"
            and st(r, i)["authority"]["inc"] != first)

    s = add(Sc("ancestor-of-candidate", "an older process of the candidate's own database is ignored and fenced"))
    _promoted(s, A, conds=[H12])
    s.snap(300, C, 1, [B, A])
    i = s.snap(320, B, 7, [A])
    s.claim("B ignored (ancestor) and fenced, C still the candidate", lambda r, i=i: acts(r, i, "ignore", "", "ancestor")
            and B in fz(r, i) and st(r, i)["candidate"]["inc"] == C)

    s = add(Sc("fenced-retained-queued", "late, retained or queued packets of a fenced incarnation are ignored"))
    _promoted(s, A, conds=[H12])
    s.snap(300, B, 1, [A])
    s.snap(481, B, 2, [A])
    i = s.snap(500, A, 9, conds=[H13], retained=True)
    s.claim("ignored as fenced", lambda r, i=i: acts(r, i, "ignore", "", "fenced") and not acts(r, i, "open"))

    # ── retirement ──
    s = add(Sc("retired-authority", "a retired snapshot of the authority advances the watermark, raises stale retired, closes nothing"))
    _promoted(s, A, conds=[H12])
    i = s.snap(240, A, 3, retired=True)
    s.claim("watermark 3, retired, stale retired, nothing closed", lambda r, i=i: st(r, i)["authority"] == {
        "inc": A, "seq": 3, "retired": True} and "retired" in st(r, i)["stale"]["reasons"] and never(r, "close")
        and st(r, i)["deadline"] is None)

    s = add(Sc("retired-delayed", "accepted 50, then a delayed retired 45 and an ordinary 46 are ignored"))
    s.snap(0, A, 49)
    s.snap(181, A, 50, conds=[H12])
    i = s.snap(200, A, 45, retired=True)
    j = s.snap(210, A, 46)
    s.claim("both ignored as duplicates, nothing closes", lambda r, i=i, j=j: acts(r, i, "ignore", "", "duplicate")
            and acts(r, j, "ignore", "", "duplicate") and not st(r, j)["authority"]["retired"] and H12 in st(r, j)["episodes"])

    s = add(Sc("retired-then-re-enabled", "a greater-seq ordinary snapshot of the same incarnation clears retired"))
    _promoted(s, A, conds=[H12])
    s.snap(240, A, 3, retired=True)
    i = s.snap(300, A, 4)
    s.claim("retired cleared, authoritative again", lambda r, i=i: not st(r, i)["authority"]["retired"]
            and acts(r, i, "close", H12, "recovered"))

    s = add(Sc("retired-replay-after-re-enable", "a replayed retired packet after the re-enable is ignored"))
    _promoted(s, A)
    r3 = s.snap(240, A, 3, retired=True)
    s.snap(300, A, 4)
    i = s.again(310, r3, retained=False)
    s.claim("ignored, not retired", lambda r, i=i: acts(r, i, "ignore", "", "duplicate") and not st(r, i)["authority"]["retired"])

    s = add(Sc("retired-descendant", "a retired snapshot of an unseen descendant only leaves a retired mark"))
    _promoted(s, A, conds=[H12])
    i = s.snap(240, B, 1, [A], retired=True)
    s.claim("mark, no identity change, stale retired (names the authority)", lambda r, i=i: st(r, i)["retired_marks"] == [
        {"inc": B, "seq": 1}] and st(r, i)["authority"]["inc"] == A and st(r, i)["mode"] == "normal"
        and "retired" in st(r, i)["stale"]["reasons"])

    s = add(Sc("retired-descendant-then-active", "the marked descendant later publishing normally enters the quarantine"))
    _promoted(s, A, conds=[H12])
    s.snap(240, B, 1, [A], retired=True)
    i = s.snap(300, B, 2, [A])
    s.claim("quarantine with B the candidate", lambda r, i=i: st(r, i)["mode"] == "quarantine" and st(r, i)["candidate"]["inc"] == B)
    s.claim("…its retired mark is removed (the retired reason lasts until the authority changes)",
            lambda r, i=i: st(r, i)["retired_marks"] == [] and "retired" in st(r, i)["stale"]["reasons"])
    k = s.snap(481, B, 3, [A])
    s.claim("…promotion of B ends the retired reason", lambda r, k=k: st(r, k)["authority"]["inc"] == B
            and "retired" not in st(r, k)["stale"]["reasons"])

    s = add(Sc("retired-broker-rollback", "after a broker rollback an old retired retained packet fails the watermark"))
    _promoted(s, A)
    r3 = s.snap(240, A, 3, retired=True)
    s.snap(300, A, 4)
    s.snap(360, A, 5)
    i = s.again(370, r3)
    s.claim("ignored", lambda r, i=i: acts(r, i, "ignore", "", "duplicate") and not st(r, i)["authority"]["retired"])

    s = add(Sc("retired-during-conflict", "a retired snapshot in a conflict marks the incarnation, the mode is unchanged"))
    _promoted(s, A, conds=[H12])
    s.snap(300, X, 1, [])
    i = s.snap(360, X, 2, [], retired=True)
    s.claim("X retired, still conflict", lambda r, i=i: st(r, i)["mode"] == "conflict"
            and [c for c in st(r, i)["contenders"] if c["inc"] == X][0]["retired"])

    s = add(Sc("retired-across-klopot-restart", "retired survives a Klopot restart; the retained retired copy is a duplicate"))
    _promoted(s, A, conds=[H12])
    r3 = s.snap(240, A, 3, retired=True)
    s.ev("restart", 250)
    s.ev("connect", 251)
    i = s.again(252, r3)
    s.claim("still retired, stale retired, no deadline", lambda r, i=i: st(r, i)["authority"]["retired"]
            and "retired" in st(r, i)["stale"]["reasons"] and st(r, i)["deadline"] is None)

    # ── freshness ──
    s = add(Sc("skew-fast", "a producer clock far ahead makes the snapshot stale on arrival"))
    _promoted(s, A, conds=[H12])
    i = s.snap(240, A, 3, skew=300)
    s.claim("clock_skew, stale, nothing closes", lambda r, i=i: acts(r, i, "ignore", "", "clock_skew")
            and "stale" in st(r, i)["stale"]["reasons"] and H12 in st(r, i)["episodes"])

    s = add(Sc("skew-slow", "a producer clock far behind makes the snapshot stale on arrival"))
    _promoted(s, A, conds=[H12])
    i = s.snap(240, A, 3, skew=-300)
    s.claim("clock_skew", lambda r, i=i: acts(r, i, "ignore", "", "clock_skew") and H12 in st(r, i)["episodes"])

    s = add(Sc("klopot-clock-step", "Klopot's wall clock stepping does not move deadlines (monotonic)"))
    _promoted(s, A, conds=[H12])
    i = s.snap(240, A, 3, conds=[H12], wall=WALL0 + 240 + 30, skew=-30)
    j = s.ev("tick", 300, wall=WALL0 - 3600)
    s.claim("the deadline is monotonic receipt + 175 s, unaffected by the wall step", lambda r, i=i, j=j:
            st(r, i)["deadline"] == 415.0 and st(r, j)["deadline"] == 415.0 and "stale" not in st(r, j)["stale"]["reasons"])

    s = add(Sc("expiry-short", "a remaining expiry shorter than the lease shortens the deadline"))
    _promoted(s, A, conds=[H12])
    i = s.snap(240, A, 3, conds=[H12], expiry=30)
    j = s.ev("tick", 266)
    s.claim("deadline = receipt + 30 − 5; stale when it passes", lambda r, i=i, j=j: st(r, i)["deadline"] == 265.0
            and acts(r, j, "stale", "_stale", "stale"))

    s = add(Sc("expiry-missing", "a snapshot without Message Expiry is stale on arrival"))
    _promoted(s, A, conds=[H12])
    i = s.snap(240, A, 3, expiry=None)
    s.claim("no_expiry, nothing closes", lambda r, i=i: acts(r, i, "ignore", "", "no_expiry") and H12 in st(r, i)["episodes"])

    s = add(Sc("expiry-below-margin", "a remaining expiry at or below the transport margin is stale on arrival"))
    _promoted(s, A, conds=[H12])
    i = s.snap(240, A, 3, expiry=5)
    s.claim("expiry_short", lambda r, i=i: acts(r, i, "ignore", "", "expiry_short") and H12 in st(r, i)["episodes"])

    s = add(Sc("expires-in-queue", "fresh at receipt, expired when the reducer starts on it"))
    _promoted(s, A, conds=[H12])
    i = s.snap(240, A, 3, start=420)
    s.claim("expired, nothing closes", lambda r, i=i: acts(r, i, "ignore", "", "expired") and H12 in st(r, i)["episodes"])

    s = add(Sc("expires-at-commit", "fresh at the start, expired at commit: effects discarded, stale only"))
    _promoted(s, A, conds=[H12])
    i = s.snap(240, A, 3, conds=[H13], start=241, commit=416)
    s.claim("discarded: no close of 12, no open of 13", lambda r, i=i: acts(r, i, "discard", "", "expired_at_commit")
            and not acts(r, i, "close") and not acts(r, i, "open") and H12 in st(r, i)["episodes"]
            and "stale" in st(r, i)["stale"]["reasons"])

    s = add(Sc("qos1-duplicate", "a QoS 1 duplicate (same rev) counts for nothing"))
    _promoted(s, A, conds=[H12])
    o = s.snap(240, A, 3, conds=[H12])
    i = s.again(250, o, retained=False, dup=True, expiry=170)
    s.claim("duplicate, deadline not extended", lambda r, i=i: acts(r, i, "ignore", "", "duplicate")
            and st(r, i)["deadline"] == st(r, i - 1)["deadline"])

    s = add(Sc("broker-rollback-first-consumer", "a first consumer after a broker rollback gets an old retained snapshot: open-only, quarantine"))
    i = s.snap(0, A, 40, conds=[H12], retained=True, expiry=60)
    j = s.snap(30, A, 41, retained=False)
    s.claim("the first snapshot only opens; nothing closes during the quarantine", lambda r, i=i, j=j:
            acts(r, i, "open", H12) and st(r, j)["mode"] == "quarantine" and never(r, "close"))

    s = add(Sc("restart-deadline-from-duplicate", "after a Klopot restart only the authority's exact-watermark duplicate restores the deadline"))
    _promoted(s, A, conds=[H12])
    o = s.snap(240, A, 3, conds=[H12])
    s.ev("restart", 250)
    s.ev("connect", 251)
    i = s.again(252, o, expiry=168)
    s.claim("deadline restored from its own expiry, nothing else", lambda r, i=i: st(r, i)["deadline"] == 252 + 168 - 5
            and not acts(r, i, "close") and not acts(r, i, "open"))

    s = add(Sc("restart-duplicate-contender", "after a Klopot restart a contender's duplicate sets nothing"))
    _promoted(s, A, conds=[H12])
    o = s.snap(300, X, 1, [])
    s.ev("restart", 310)
    s.ev("connect", 311)
    i = s.again(312, o, expiry=168)
    s.claim("no deadline", lambda r, i=i: st(r, i)["deadline"] is None and acts(r, i, "ignore", "", "duplicate"))

    s = add(Sc("restart-during-conflict", "a Klopot restart during a conflict: no deadline, stays stale"))
    _promoted(s, A, conds=[H12])
    s.snap(300, X, 1, [])
    o = s.snap(305, A, 3, conds=[H12])
    s.ev("restart", 310)
    s.ev("connect", 311)
    j = s.again(312, o, expiry=173)
    i = s.ev("tick", 311 + 241)
    s.claim("the authority's retained duplicate sets no deadline in a conflict", lambda r, j=j: st(r, j)["deadline"] is None)
    s.claim("conflict and stale persist", lambda r, i=i: st(r, i)["mode"] == "conflict" and st(r, i)["stale"]["open"]
            and "stale" in st(r, i)["stale"]["reasons"])

    s = add(Sc("no-first-snapshot-across-reconnects", "no snapshot lease + skew after the first connect: stale, not reset by reconnects"))
    s.ev("disconnect", 100)
    s.ev("connect", 110)
    s.ev("disconnect", 200)
    s.ev("connect", 210)
    i = s.ev("tick", 241)
    s.claim("stale at 240 s after the FIRST connect", lambda r, i=i: acts(r, i, "stale", "_stale", "stale"))
    s.claim("not before", lambda r, i=i: not any(a["action"] == "stale" for k in range(i) for a in r[k][0]))

    # ── coverage ──
    s = add(Sc("incomplete-holds-bad", "an incomplete family keeps its bad episodes open and raises incomplete"))
    _promoted(s, A, conds=[H12, H13])
    i = s.snap(240, A, 3, conds=[H13], fams={"host_offline": {"complete": False}})
    s.claim("12 stays, stale incomplete", lambda r, i=i: H12 in st(r, i)["episodes"]
            and acts(r, i, "stale", "_stale", "incomplete"))

    s = add(Sc("unknown-family-grace", "a family still unknown after the startup grace opens stale by timer"))
    _promoted(s, A, fams={"cert": {"state": "unknown"}})
    s.ev("disconnect", 300)
    s.ev("connect", 301)
    i = s.ev("tick", 3790)
    s.claim("unknown_family at the timer, not reset by a reconnect", lambda r, i=i: acts(r, i, "stale", "_stale", "unknown_family"))

    # ── lifecycle ──
    s = add(Sc("stale-deadline", "a passed deadline opens stale and closes nothing"))
    _promoted(s, A, conds=[H12])
    i = s.ev("tick", 181 + 176)
    s.claim("stale, 12 still open", lambda r, i=i: acts(r, i, "stale", "_stale", "stale") and H12 in st(r, i)["episodes"])

    s = add(Sc("stale-recovery", "the stale episode closes at the next fresh authoritative snapshot"))
    _promoted(s, A, conds=[H12])
    s.ev("tick", 400)
    i = s.snap(410, A, 3, conds=[H12])
    s.claim("stale closed (recovered)", lambda r, i=i: acts(r, i, "stale_close", "_stale", "recovered")
            and not st(r, i)["stale"]["open"])

    s = add(Sc("namespace-edit", "a namespace edit closes every episode administratively, never as recovered"))
    _promoted(s, A, conds=[H12, H13])
    s.snap(300, X, 1, [])
    i = s.ev("namespace_edit", 301)
    s.claim("closed namespace_changed, state reset", lambda r, i=i: len(acts(r, i, "close", None, "namespace_changed")) == 2
            and never(r, "close", "recovered") and st(r, i)["mode"] == "none" and st(r, i)["input_gen"] == 1)
    s.claim("reducer_rev never resets: the edit increments it", lambda r, i=i: st(r, i)["reducer_rev"] == st(r, i - 1)["reducer_rev"] + 1
            and st(r, i - 1)["reducer_rev"] > 0)

    s = add(Sc("stale-input-gen", "a commit from an old input_gen rolls back"))
    _promoted(s, A, conds=[H12])
    i = s.snap(240, A, 3, conds=[H13], edit=True)
    s.claim("rolled back: nothing applied", lambda r, i=i: acts(r, i, "rollback", "", "input_gen") and not acts(r, i, "open")
            and H12 in st(r, i)["episodes"] and st(r, i)["input_gen"] == 1)
    return out


def run(sc: Sc) -> tuple:
    """Replays the steps; resolves the "__REV__" placeholder of operator actions to the current
    reducer_rev (what the status page showed). Returns (steps, results)."""
    red = Reducer(sc.cfg)
    steps, results = [], []
    for s in sc.steps:
        s = dict(s)
        if s.get("reducer_rev") == "__REV__":
            s["reducer_rev"] = red.reducer_rev
        a = red.step(s)
        steps.append(s)
        results.append((a, red.state(), set(red.fenced)))
    return steps, results


def reducer_fixture(sc: Sc) -> tuple:
    steps, results = run(sc)
    doc = {"name": sc.name, "what": sc.what, "config": dict(Reducer(sc.cfg).cfg),
           "steps": [dict(step, expect={"actions": a, "state": s}) for step, (a, s, _f) in zip(steps, results)]}
    return doc, results


def fixture_bytes(doc) -> bytes:
    return (json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


# ── the payload fixtures ─────────────────────────────────────────────────────────────────────────

EVENT_FIELDS = {
    # kind: (group, severity, fields) — EVENT-PUBLISHING.md §6.2, names and gated values as defaults
    "agent_relocation": ("security", "critical", {"agent_instance": "4f1c2d3e", "host": "web-03", "host_id": 12}),
    "host_enrolled": ("security", "warning", {"group": "prod", "host_id": 12, "ip": ""}),
    "admin_change": ("security", "critical", {"email": "", "ip": "", "user_id": 7, "what": "An Owner role was granted",
                                              "what_key": "owner_granted"}),
    "ssh_key": ("security", "warning", {"action": "deployed", "email": "", "fingerprint": "SHA256:" + "A" * 43,
                                        "source": "web-03", "source_id": 12, "target": "db-01", "target_id": 13,
                                        "user_id": 7}),
    "host_key_changed": ("security", "critical", {"fingerprint": "SHA256:" + "B" * 43, "host": "web-03", "host_id": 12}),
    "lockout": ("security", "warning", {"fails": 10, "ip": ""}),
    "new_login": ("account", "warning", {"browser": "firefox", "email": "", "ip": "", "os": "linux", "user_id": 7}),
    "session_attach": ("account", "warning", {"browser": "firefox", "email": "", "host": "web-03", "host_id": 12,
                                              "ip": "", "os": "linux", "user_id": 7}),
    "account_change": ("account", "warning", {"email": "", "ip": "", "user_id": 7, "what": "The password was changed",
                                              "what_key": "password_changed"}),
    "replay_link": ("account", "warning", {"email": "", "hours": 24, "ip": "", "redact": True, "user_id": 7}),
    "replay_opened": ("account", "info", {"ip": "", "link_id": 31}),
    "host_unlocked": ("account", "info", {"email": "", "host": "web-03", "host_id": 12, "ip": "", "user_id": 7}),
    "agent_ip_change": ("hosts", "info", {"host": "web-03", "host_id": 12, "new_ip": "", "old_ip": ""}),
    "update_refused": ("hosts", "warning", {"code": "signature", "host": "web-03", "host_id": 12}),
    "signing_locked": ("gateway", "critical", {"behind": 2}),
    "test": ("system", "info", {"user_id": 7}),
    "events_lost": ("system", "warning", {"count": 12, "reasons": {"queue_full": 10, "rate_limited": 2},
                                          "since": WALL0 - 3600}),
}
EVENT_TITLES = {"agent_relocation": "The agent of web-03 moved to another machine", "host_enrolled": "A host was enrolled",
                "admin_change": "An Owner role was granted", "ssh_key": "An SSH key was deployed",
                "host_key_changed": "The SSH host key of web-03 changed", "lockout": "Sign-in locked after failed attempts",
                "new_login": "New sign-in", "session_attach": "A session was attached from a new place",
                "account_change": "The password was changed", "replay_link": "A replay link was created",
                "replay_opened": "A replay link was opened", "host_unlocked": "A host was unlocked",
                "agent_ip_change": "The agent address of web-03 changed", "update_refused": "An agent update was refused",
                "signing_locked": "Agent signing is locked", "test": "Test event",
                "events_lost": "Events could not be delivered"}

# invalid-<check>.json → the reason a consumer gives (all "invalid": the check named in the file name)
INVALID_CHECKS = ("families-empty", "families-partial", "included-over-total", "counts-swapped", "off-with-counts",
                  "subject-grammar", "kind-family", "inc-in-supersedes", "retired-with-conditions",
                  "complete-not-observed", "unknown-complete", "complete-missing-bad", "key-mismatch",
                  "duplicate-key", "truncated-all-complete", "retired-family-observed", "type-mismatch",
                  "nc-over-bad")


def invalid_docs() -> dict:
    base = lambda: snapshot(A, 7, [B], [cond(H12)], ["health/agents.unreachable"])   # noqa: E731
    out = {}
    d = base()
    d["families"] = {}
    out["families-empty"] = d
    d = base()
    del d["families"]["cert"]
    out["families-partial"] = d
    d = base()
    d["families"]["host_offline"]["included"] = 2
    out["included-over-total"] = d
    d = snapshot(A, 7, [B], [cond(H12)], ["host_offline/13", "host_offline/14"])
    d["families"]["host_offline"].update(bad=2, unknown=1)          # sumă corectă (3), numărători inversate
    out["counts-swapped"] = d
    d = base()
    d["families"]["cert"] = {"state": "off", "complete": False, "bad": 1, "unknown": 0, "included": 0}
    out["off-with-counts"] = d
    d = base()
    c = d["conditions"][0]
    c.update(subject="web03", key="host_offline/web03")
    out["subject-grammar"] = d
    d = base()
    d["conditions"][0]["kind"] = "tls_cert"
    out["kind-family"] = d
    d = base()
    d["supersedes"] = [A]
    out["inc-in-supersedes"] = d
    d = snapshot(A, 7, [B], retired=True)
    d["conditions"] = [cond(H12)]
    d["families"]["host_offline"].update(bad=1, included=1)
    out["retired-with-conditions"] = d
    d = base()
    d["families"]["cert"]["state"] = "unknown"
    out["complete-not-observed"] = d
    d = base()
    d["families"]["backup"].update(state="unknown", complete=True)
    out["unknown-complete"] = d
    d = base()
    d["families"]["host_offline"].update(bad=2)
    out["complete-missing-bad"] = d
    d = base()
    d["conditions"][0]["key"] = "host_offline/13"
    out["key-mismatch"] = d
    d = snapshot(A, 7, [B], [cond(H12)], [H12])
    out["duplicate-key"] = d
    d = base()
    d["truncated"] = True
    out["truncated-all-complete"] = d
    d = snapshot(A, 7, [B], retired=True)
    d["families"]["health"]["state"] = "observed"
    out["retired-family-observed"] = d
    d = base()
    d["type"] = "event"
    out["type-mismatch"] = d
    d = snapshot(A, 7, [B], [cond(H12), cond(H13)])
    d["families"]["host_offline"].update(bad=1, complete=False)
    out["nc-over-bad"] = d
    assert sorted(out) == sorted(INVALID_CHECKS)
    return out


def payload_fixtures(build_snapshot) -> dict:
    """name → exact payload bytes. `build_snapshot(kind)` gives the snapshot-* ones from the gateway's
    own producer (mqttevents.build), so the fixtures are what EverShell really emits."""
    out = {}
    for kind in ("empty", "booting", "bad", "incomplete", "truncated", "off", "retired"):
        out["snapshot-%s.json" % kind] = build_snapshot(kind)
    out["status-online.json"] = canon({"v": 1, "src": SRC, "type": "status", "status": "online", "since": WALL0 - 300,
                                       "ts": (WALL0 + 1) * 1000, "version": "3.9.0", "name": "wt.example.org"})
    out["status-shutdown.json"] = canon({"v": 1, "src": SRC, "type": "status", "status": "offline",
                                         "reason": "shutdown", "ts": (WALL0 + 2) * 1000})
    out["status-will.json"] = canon({"v": 1, "src": SRC, "type": "status", "status": "offline", "reason": "lwt"})
    for n, kind in enumerate(sorted(EVENT_FIELDS)):
        group, sev, fields = EVENT_FIELDS[kind]
        eid = "01JD%022d" % n
        out["event-%s.json" % kind] = canon({"v": 1, "src": SRC, "type": "event", "eid": eid, "kind": kind,
                                             "group": group, "severity": sev, "ts": (WALL0 + 10 + n) * 1000,
                                             "title": EVENT_TITLES[kind], "link": "", "fields": fields})
    for name, d in invalid_docs().items():
        out["invalid-%s.json" % name] = canon(d)
    return out


def klopot_closed_list() -> list:
    """The reducer fixture names of KLOPOT-MQTT-INPUT.md §9 (the closed list)."""
    text = (ROOT / "docs" / "design" / "KLOPOT-MQTT-INPUT.md").read_text(encoding="utf-8")
    sec = text[text.index("## 9. Tests (Klopot side)"):]
    sec = sec[sec.index("- **Reducer fixtures**"):sec.index("- **Acknowledgements:**")]
    sec = sec[sec.index("basics"):]
    sec = re.sub(r"\([^()]*\)", "", sec)          # the remarks in parentheses name fields, not fixtures
    names = re.findall(r"`([a-z0-9-]+)`", sec)
    return sorted(set(names))


def all_fixtures(build_snapshot) -> dict:
    out = {n: b for n, b in payload_fixtures(build_snapshot).items()}
    for sc in scenarios():
        doc, _ = reducer_fixture(sc)
        out["reducer-%s.json" % sc.name] = fixture_bytes(doc)
    return out


if __name__ == "__main__":
    if "--write" not in sys.argv:
        print("usage: python tests/mqtt_contract.py --write   (regenerates tests/fixtures/mqtt-v1/)")
        sys.exit(2)
    sys.path.insert(0, str(ROOT / "tests"))
    import mqtt_contract_test as T      # noqa: E402  (the gateway producer builds the snapshot-* fixtures)
    files = T.generate()
    FIXTURES.mkdir(parents=True, exist_ok=True)
    for old in FIXTURES.glob("*.json"):
        if old.name not in files:
            old.unlink()
    for name, data in sorted(files.items()):
        (FIXTURES / name).write_bytes(data)
    print("wrote %d fixtures to %s" % (len(files), FIXTURES))
