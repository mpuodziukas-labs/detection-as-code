"""Rule loading, lint, evaluation over JSONL events, and the per-rule suite check."""
import calendar
import json
import re
from datetime import datetime
from pathlib import Path

from . import yaml_mini

SEVERITIES = ("low", "medium", "high", "critical")
OPS = ("eq", "ne", "in", "not_in", "contains", "startswith", "gte")
TYPES = ("event", "threshold", "travel")
ID_RE = re.compile(r"^DAC-[0-9]{3}\Z")
ATTACK_RE = re.compile(r"^T[0-9]{4}(\.[0-9]{3})?\Z")
TS_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
RULE_KEYS = ("id", "title", "severity", "attack", "detection")
DETECTION_KEYS = {
    "event": ("type", "filters"),
    "threshold": ("type", "filters", "group_by", "count", "window_seconds"),
    "travel": ("type", "filters", "group_by", "distinct_field", "window_seconds"),
}


def parse_ts(s):
    if not isinstance(s, str):
        raise ValueError("ts must be a string, got %r" % (s,))
    if not TS_RE.fullmatch(s):
        raise ValueError("ts must look like 2026-01-01T00:00:00Z, got %r" % (s,))
    return calendar.timegm(datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").timetuple())


def read_jsonl(path):
    path = Path(path)
    out = []
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as e:
        raise ValueError("%s: not utf-8 (%s)" % (path.name, e))
    # split on \n only: str.splitlines also breaks on U+2028, U+0085, \x0c, which are legal inside JSON strings
    for n, line in enumerate(text.split("\n"), 1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except (ValueError, RecursionError):
            raise ValueError("%s:%d: invalid JSON" % (path.name, n))
        if not isinstance(obj, dict):
            raise ValueError("%s:%d: not a JSON object" % (path.name, n))
        out.append(obj)
    return out


def _num(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def _eq(x, v):
    """Equality that never lets a JSON boolean equal 0 or 1 (Python's True == 1)."""
    if isinstance(x, bool) != isinstance(v, bool):
        return False
    return x == v


def _match(event, f):
    field = f["field"]
    if field not in event:
        return False
    x, v, op = event[field], f["value"], f["op"]
    if op == "eq":
        return _eq(x, v)
    if op == "ne":
        return not _eq(x, v)
    if op == "in":
        return any(_eq(x, y) for y in v)
    if op == "not_in":
        return not any(_eq(x, y) for y in v)
    if op == "contains":
        return isinstance(x, str) and v in x
    if op == "startswith":
        return isinstance(x, str) and x.startswith(v)
    if op == "gte":
        return _num(x) and x >= v
    raise ValueError("unknown op %r" % op)


def _grouped(selected, group_by):
    groups = {}
    for e in selected:
        key = e.get(group_by)
        if key is None:
            continue  # absent or null: treated as missing, never as the string "None"
        if isinstance(key, (list, dict)):
            raise ValueError("group field %r holds a list or object" % group_by)
        groups.setdefault(json.dumps(key), []).append((parse_ts(e.get("ts")), e))
    for g in groups.values():
        g.sort(key=lambda p: p[0])
    return groups


def run_rule(rule, events):
    d = rule["detection"]
    sel = [e for e in events if all(_match(e, f) for f in d["filters"])]
    rid, t = rule["id"], d["type"]
    alerts = []
    if t == "event":
        return [{"rule": rid, "key": None, "ts": e.get("ts")} for e in sel]
    groups = _grouped(sel, d["group_by"])
    for key in sorted(groups):
        g = groups[key]
        if t == "threshold":
            n, w = d["count"], d["window_seconds"]
            for j in range(len(g) - n + 1):
                if g[j + n - 1][0] - g[j][0] <= w:
                    alerts.append({"rule": rid, "key": key, "ts": g[j][1]["ts"]})
                    break
        elif t == "travel":
            fld = d["distinct_field"]
            g = [p for p in g if p[1].get(fld) is not None]
            for a, b in zip(g, g[1:]):
                if a[1][fld] != b[1][fld] and b[0] - a[0] <= d["window_seconds"]:
                    alerts.append({"rule": rid, "key": key, "ts": b[1]["ts"]})
                    break
    return alerts


def _pos_int(x):
    return isinstance(x, int) and not isinstance(x, bool) and x >= 1


def lint_rule(rule, fixtures_dir):
    errs = []
    if not isinstance(rule, dict):
        return ["rule is not a mapping"]
    for k in ("id", "title", "severity", "attack", "detection"):
        if k not in rule or rule[k] in (None, "", [], {}):
            errs.append("missing %s" % k)
    if errs:
        return errs
    if not isinstance(rule["id"], str) or not ID_RE.match(rule["id"]):
        errs.append("bad id %r" % (rule["id"],))
    if not isinstance(rule["title"], str):
        errs.append("title not a string")
    if rule["severity"] not in SEVERITIES:
        errs.append("bad severity %r" % (rule["severity"],))
    if not isinstance(rule["attack"], str) or not ATTACK_RE.match(rule["attack"]):
        errs.append("bad attack id %r" % (rule["attack"],))
    d = rule["detection"]
    if not isinstance(d, dict):
        return errs + ["detection not a mapping"]
    for k in rule:
        if k not in RULE_KEYS:
            errs.append("unknown key %r" % (k,))
    if d.get("type") not in TYPES:
        errs.append("bad detection type %r" % (d.get("type"),))
    else:
        for k in d:
            if k not in DETECTION_KEYS[d["type"]]:
                errs.append("unknown detection key %r for type %s" % (k, d["type"]))
    fl = d.get("filters")
    if not isinstance(fl, list) or not fl:
        errs.append("filters must be a non-empty list")
    else:
        for i, f in enumerate(fl):
            if not isinstance(f, dict) or not isinstance(f.get("field"), str) \
                    or f.get("op") not in OPS or "value" not in f:
                errs.append("filter %d malformed" % i)
                continue
            for k in f:
                if k not in ("field", "op", "value"):
                    errs.append("filter %d: unknown key %r" % (i, k))
            if f["op"] in ("in", "not_in") and not isinstance(f["value"], list):
                errs.append("filter %d: %s needs a list" % (i, f["op"]))
            if f["op"] == "gte" and not _num(f["value"]):
                errs.append("filter %d: gte needs a number" % i)
            if f["op"] in ("contains", "startswith") and not isinstance(f["value"], str):
                errs.append("filter %d: %s needs a string" % (i, f["op"]))
    t = d.get("type")
    if t in ("threshold", "travel"):
        if not isinstance(d.get("group_by"), str):
            errs.append("group_by required")
        if not _pos_int(d.get("window_seconds")):
            errs.append("window_seconds must be a positive integer")
    if t == "threshold" and not _pos_int(d.get("count")):
        errs.append("count must be a positive integer")
    if t == "travel" and not isinstance(d.get("distinct_field"), str):
        errs.append("distinct_field required")
    if isinstance(rule["id"], str):
        for kind in ("pos", "neg"):
            p = Path(fixtures_dir) / ("%s.%s.jsonl" % (rule["id"], kind))
            if not p.is_file() or not p.read_bytes().strip():
                errs.append("fixture %s missing or empty" % p.name)
    return errs


def load_rule_files(rules_dir):
    """Return [(path, rule_or_None, load_error_or_None)] sorted by file name."""
    out = []
    for p in sorted(Path(rules_dir).iterdir()):
        if p.name == ".DS_Store":
            continue
        if p.suffix not in (".yml", ".yaml") or not p.is_file():
            out.append((p, None, "%s is not a .yml or .yaml rule file" % p.name))
            continue
        try:
            out.append((p, yaml_mini.loads(p.read_text(encoding="utf-8")), None))
        except (yaml_mini.YamlError, UnicodeDecodeError, RecursionError) as e:
            out.append((p, None, str(e)))
    return out


def check_suite(rules_dir, fixtures_dir):
    """Lint every rule, then check positive fires and negative is silent."""
    res = {"lint": [], "positive": [], "negative": []}
    entries = load_rule_files(rules_dir) if Path(rules_dir).is_dir() else []
    if not entries:
        res["lint"].append(("rules", False, "no rule files found"))
        return res
    counts = {}
    for _, r, _e in entries:
        if isinstance(r, dict) and isinstance(r.get("id"), str):
            counts[r["id"]] = counts.get(r["id"], 0) + 1
    for path, rule, err in entries:
        name = rule["id"] if isinstance(rule, dict) and isinstance(rule.get("id"), str) else path.stem
        errs = [err] if err else lint_rule(rule, fixtures_dir)
        if not err and counts.get(name, 0) > 1:
            errs.append("duplicate id")
        res["lint"].append((name, not errs, "; ".join(errs)))
        for kind, group in (("pos", "positive"), ("neg", "negative")):
            if errs:
                res[group].append((name, False, "lint failed"))
                continue
            try:
                events = read_jsonl(Path(fixtures_dir) / ("%s.%s.jsonl" % (name, kind)))
                if not events:
                    raise ValueError("%s.%s.jsonl: no events" % (name, kind))
                n = len(run_rule(rule, events))
            except ValueError as e:
                res[group].append((name, False, str(e)))
                continue
            if kind == "neg":
                ok = n == 0
            elif rule["detection"]["type"] == "event":
                ok = n == len(events)  # every positive line must fire, so each in-list value is exercised
            else:
                ok = n > 0
            res[group].append((name, ok, "%d alerts" % n))
    return res
