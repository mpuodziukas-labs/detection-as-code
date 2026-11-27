"""One command: /usr/bin/python3 -I verify.py   (add --no-unit to skip the unit tests)."""
import io
import os
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from dac import engine, mutate  # noqa: E402


def root():
    return Path(os.environ.get("DAC_ROOT", str(HERE)))


def groups(r):
    """[(label, ok, total, [failure lines])] for the rule/fixture/mutant checks."""
    s = engine.check_suite(r / "rules", r / "fixtures")
    m = mutate.run_mutants(r / "rules", r / "fixtures", r / ".tmp" / "mutants")
    out = []
    for label, key in (("lint", "lint"), ("positive", "positive"), ("negative", "negative")):
        g = s[key]
        out.append((label, sum(1 for _, ok, _ in g if ok), len(g),
                    ["%s %s: %s" % (label, n, msg) for n, ok, msg in g if not ok]))
    out.append(("control", 1 if m["control_ok"] else 0, 1,
                [] if m["control_ok"] else ["control suite not green"]))
    out.append(("mutants killed", m["killed"], m["total"],
                ["survivor %s" % x for x in m["survivors"]]))
    return out


def group_lines(r):
    return ["%s %d/%d" % (label, ok, total) for label, ok, total, _ in groups(r)]


def run_unit_tests():
    d = str(HERE / "tests")
    sys.path.insert(0, d)
    suite = unittest.defaultTestLoader.discover(d, top_level_dir=d)
    buf = io.StringIO()
    res = unittest.TextTestRunner(stream=buf, verbosity=0).run(suite)
    bad = len(res.failures) + len(res.errors)
    if bad:
        sys.stderr.write(buf.getvalue())
    return res.testsRun - bad, res.testsRun


def main(argv):
    if any(a != "--no-unit" for a in argv):
        sys.stderr.write("usage: verify.py [--no-unit]\n")
        return 2
    rows = groups(root())
    ok = sum(r[1] for r in rows)
    total = sum(r[2] for r in rows)
    for label, g_ok, g_total, fails in rows:
        print("%s %d/%d" % (label, g_ok, g_total))
        for f in fails:
            print("  MISS " + f)
    if "--no-unit" not in argv:
        u_ok, u_total = run_unit_tests()
        print("unit tests %d/%d" % (u_ok, u_total))
        ok += u_ok
        total += u_total
        if u_total == 0:
            total += 1
    print("VERIFY %d/%d%s" % (ok, total, " (units skipped)" if "--no-unit" in argv else ""))
    return 0 if ok == total and total > 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
