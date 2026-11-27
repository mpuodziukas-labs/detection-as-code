import os
import re
import subprocess
import sys
import unittest

from common import ROOT, copy_tree, fresh_dir

LAST = re.compile(r"^VERIFY (\d+)/(\d+)( \(units skipped\))?$")


def run(root):
    env = dict(os.environ, DAC_ROOT=str(root))
    p = subprocess.run([sys.executable, "-I", str(ROOT / "verify.py"), "--no-unit"],
                       capture_output=True, text=True, env=env, timeout=120, cwd=str(root))
    last = p.stdout.strip().splitlines()[-1] if p.stdout.strip() else ""
    return p.returncode, last, p.stdout


class Verify(unittest.TestCase):
    def test_R12_green_on_real_repo(self):
        rc, last, out = run(ROOT)
        m = LAST.match(last)
        self.assertTrue(m, out)
        self.assertEqual(m.group(1), m.group(2))
        self.assertEqual(rc, 0)
        self.assertIn("mutants killed 49/49", out)

    def test_R12_nonzero_on_planted_miss(self):
        d = copy_tree("t-ver-miss")
        (d / "fixtures" / "DAC-002.pos.jsonl").write_text(
            (d / "fixtures" / "DAC-002.neg.jsonl").read_text())
        rc, last, out = run(d)
        m = LAST.match(last)
        self.assertTrue(m, out)
        self.assertLess(int(m.group(1)), int(m.group(2)))
        self.assertEqual(rc, 1)

    def test_R12_no_unit_is_flagged_on_the_last_line(self):
        rc, last, out = run(ROOT)
        self.assertTrue(last.endswith("(units skipped)"), last)

    def test_R12_unknown_argument_exits_2(self):
        p = subprocess.run([sys.executable, "-I", str(ROOT / "verify.py"), "--no-unt"],
                           capture_output=True, text=True, timeout=120, cwd=str(ROOT))
        self.assertEqual(p.returncode, 2)

    def test_R12_nonzero_on_empty_rules(self):
        d = fresh_dir("t-ver-empty")
        (d / "rules").mkdir()
        (d / "fixtures").mkdir()
        rc, last, out = run(d)
        self.assertTrue(LAST.match(last), out)
        self.assertEqual(rc, 1)

    def test_R12_nonzero_on_missing_dirs(self):
        d = fresh_dir("t-ver-none")
        rc, last, out = run(d)
        self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
