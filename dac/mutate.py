"""Mutation self-check: each rule gets a weakened copy; the suite must go RED."""
import copy
import shutil
from pathlib import Path

from . import engine, yaml_mini


def weaken(rule):
    """Weakened copy: threshold rules get a much higher count, others lose their
    last filter. Returns None when no valid weakening exists."""
    w = copy.deepcopy(rule)
    d = w["detection"]
    if d["type"] == "threshold":
        d["count"] += 1000
    elif len(d["filters"]) >= 2:
        d["filters"] = d["filters"][:-1]
    else:
        return None
    return w


_INVERT = {"eq": "ne", "ne": "eq", "in": "not_in", "not_in": "in"}


def variants(rule):
    """[(label, weakened_copy)]: every mutation that applies to this rule.

    Each one is a plausible bad edit: a threshold off by one or wildly off, a window
    shortened or widened by one second or stretched a thousandfold, a condition
    dropped, a field compare inverted, one value dropped from an in-list, the group
    field replaced by one every event shares."""
    out = []
    d = rule["detection"]

    def add(label, fn):
        w = copy.deepcopy(rule)
        fn(w["detection"])
        out.append((label, w))

    if d["type"] == "threshold":
        add("count+1000", lambda x: x.__setitem__("count", x["count"] + 1000))
        add("count+1", lambda x: x.__setitem__("count", x["count"] + 1))
        if d["count"] > 1:
            add("count-1", lambda x: x.__setitem__("count", x["count"] - 1))
    if d["type"] in ("threshold", "travel"):
        if d["window_seconds"] > 1:
            add("window-1s", lambda x: x.__setitem__("window_seconds", x["window_seconds"] - 1))
        add("window+1s", lambda x: x.__setitem__("window_seconds", x["window_seconds"] + 1))
        add("window*1000", lambda x: x.__setitem__("window_seconds", x["window_seconds"] * 1000))
        add("group_by-action", lambda x: x.__setitem__("group_by", "action"))
    if len(d["filters"]) >= 2:
        add("drop-last-filter", lambda x: x.__setitem__("filters", x["filters"][:-1]))
        add("drop-first-filter", lambda x: x.__setitem__("filters", x["filters"][1:]))
    for i, f in enumerate(d["filters"]):
        if f["op"] in _INVERT:
            add("invert-filter-%d" % i, lambda x, i=i: x["filters"][i].__setitem__("op", _INVERT[x["filters"][i]["op"]]))
        if f["op"] == "in" and len(f["value"]) > 1:
            for v in f["value"]:
                add("drop-value-%d-%s" % (i, v),
                    lambda x, i=i, v=v: x["filters"][i].__setitem__("value", [y for y in x["filters"][i]["value"] if y != v]))
    return out


def _all_green(suite):
    return all(ok for g in suite.values() for _, ok, _ in g)


def run_mutants(rules_dir, fixtures_dir, work_dir):
    work = Path(work_dir)
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    if not Path(rules_dir).is_dir():
        return {"control_ok": False, "killed": 0, "total": 0, "survivors": []}
    entries = [(p, r) for p, r, e in engine.load_rule_files(rules_dir) if r is not None]
    total = sum(len(variants(r)) or 1 for _, r in entries)
    control = work / "control"
    shutil.copytree(rules_dir, control, symlinks=True)
    control_ok = _all_green(engine.check_suite(control, fixtures_dir))
    out = {"control_ok": control_ok, "killed": 0, "total": total, "survivors": []}
    if not control_ok:
        out["survivors"] = [r.get("id", p.stem) for p, r in entries]
        return out
    for path, rule in entries:
        rid = rule["id"]
        vs = variants(rule)
        if not vs:
            out["survivors"].append(rid + ":no-mutant")
            continue
        for k, (label, weak) in enumerate(vs):
            d = work / ("mut-%s-%d-%s" % (rid, k, _slug(label)))
            shutil.copytree(rules_dir, d, symlinks=True)
            (d / path.name).write_text(yaml_mini.dumps(weak))
            suite = engine.check_suite(d, fixtures_dir)
            lint_ok = all(ok for _, ok, _ in suite["lint"])
            # killed = the mutant is a valid rule whose behaviour no longer passes
            if lint_ok and not _all_green(suite):
                out["killed"] += 1
            else:
                out["survivors"].append("%s:%s" % (rid, label))
    return out


def _slug(label):
    return "".join(c if c.isalnum() else "_" for c in label)
