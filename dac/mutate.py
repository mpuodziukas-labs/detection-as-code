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
    total = len(entries)
    control = work / "control"
    shutil.copytree(rules_dir, control)
    control_ok = _all_green(engine.check_suite(control, fixtures_dir))
    out = {"control_ok": control_ok, "killed": 0, "total": total, "survivors": []}
    if not control_ok:
        out["survivors"] = [r.get("id", p.stem) for p, r in entries]
        return out
    for path, rule in entries:
        rid = rule["id"]
        weak = weaken(rule)
        d = work / ("mut-" + rid)
        shutil.copytree(rules_dir, d)
        if weak is None:
            out["survivors"].append(rid)
            continue
        (d / path.name).write_text(yaml_mini.dumps(weak))
        suite = engine.check_suite(d, fixtures_dir)
        lint_ok = all(ok for _, ok, _ in suite["lint"])
        # killed = the mutant is a valid rule whose behaviour no longer passes
        if lint_ok and not _all_green(suite):
            out["killed"] += 1
        else:
            out["survivors"].append(rid)
    return out
