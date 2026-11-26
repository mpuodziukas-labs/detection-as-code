import re
import unittest

from common import ROOT
import verify
from dac import engine

TEXT = (ROOT / "README.md").read_text()


class Readme(unittest.TestCase):
    def test_R13_line_three_is_proves(self):
        lines = TEXT.splitlines()
        self.assertEqual(lines[0], "# detection-as-code")
        self.assertEqual(lines[1], "")
        self.assertTrue(lines[2].startswith("Proves: "))

    def test_R13_synthetic_stated_once(self):
        self.assertEqual(len(re.findall(r"synthetic", TEXT, re.I)), 1)

    def test_R13_results_block_matches_verify_output(self):
        m = re.search(r"## Results\n+```\n(.*?)\n```", TEXT, re.S)
        self.assertTrue(m)
        want = "\n".join(verify.group_lines(ROOT))
        self.assertEqual(m.group(1), want)

    def test_R13_table_lists_every_rule_with_attack_id(self):
        rules = [r for _, r, _ in engine.load_rule_files(ROOT / "rules") if r]
        self.assertGreaterEqual(len(rules), 6)
        section = TEXT.split("## Rules")[1].split("## Planted cases")[0]
        for r in rules:
            row = [l for l in section.splitlines() if l.startswith("|") and r["id"] in l]
            self.assertEqual(len(row), 1, r["id"])
            self.assertIn(r["attack"], row[0])
            self.assertIn(r["severity"], row[0])

    def test_R13_sections_present(self):
        for h in ("## Quickstart", "## Rules", "## Planted cases", "## Honesty Statement", "## Limitations", "## Results"):
            self.assertIn(h, TEXT)


if __name__ == "__main__":
    unittest.main()
