import unittest

from common import ROOT, copy_tree, fresh_dir
from dac import engine, yaml_mini

EXPECTED = {
    "DAC-001": "T1078",
    "DAC-002": "T1110",
    "DAC-003": "T1098",
    "DAC-004": "T1530",
    "DAC-005": "T1567",
    "DAC-006": "T1562.008",
}


def real_rules():
    return [r for _, r, err in engine.load_rule_files(ROOT / "rules") if r]


class Rules(unittest.TestCase):
    def test_R8_rule_count_and_coverage(self):
        rules = real_rules()
        self.assertTrue(6 <= len(rules) <= 8)
        self.assertEqual({r["id"]: r["attack"] for r in rules}, EXPECTED)

    def test_R10_every_rule_fires_on_positive_silent_on_negative(self):
        rules = real_rules()
        self.assertGreaterEqual(len(rules), 6)
        for r in rules:
            with self.subTest(r["id"]):
                pos = engine.read_jsonl(ROOT / "fixtures" / (r["id"] + ".pos.jsonl"))
                neg = engine.read_jsonl(ROOT / "fixtures" / (r["id"] + ".neg.jsonl"))
                self.assertTrue(pos and neg)
                self.assertTrue(engine.run_rule(r, pos))
                self.assertEqual(engine.run_rule(r, neg), [])

    def test_R10_check_suite_all_green_on_real_rules(self):
        s = engine.check_suite(ROOT / "rules", ROOT / "fixtures")
        for group in ("lint", "positive", "negative"):
            self.assertEqual(len(s[group]), len(EXPECTED))
            self.assertTrue(all(ok for _, ok, _ in s[group]), s[group])

    def _suite(self, name, files):
        d = fresh_dir(name)
        (d / "rules").mkdir()
        for fn, text in files.items():
            (d / "rules" / fn).write_text(text)
        return engine.check_suite(d / "rules", ROOT / "fixtures")

    def _base(self):
        return [r for r in real_rules() if r["id"] == "DAC-003"][0]

    def _lint_fails(self, mutate_fn, extra=None):
        r = self._base()
        mutate_fn(r)
        files = {"a.yml": yaml_mini.dumps(r)}
        if extra:
            files.update(extra)
        s = self._suite("t-lint", files)
        return any(not ok for _, ok, _ in s["lint"])

    def test_R9_lint_control_valid_rule_passes(self):
        s = self._suite("t-lint-ok", {"a.yml": yaml_mini.dumps(self._base())})
        self.assertTrue(all(ok for _, ok, _ in s["lint"]))

    def test_R9_lint_catches_planted_defects(self):
        def drop(k):
            return lambda r: r.pop(k)

        def det(k, v):
            return lambda r: r["detection"].__setitem__(k, v)

        planted = {
            "missing title": drop("title"),
            "missing attack": drop("attack"),
            "missing detection": drop("detection"),
            "bad severity": lambda r: r.__setitem__("severity", "urgent"),
            "bad attack id": lambda r: r.__setitem__("attack", "T12"),
            "bad id shape": lambda r: r.__setitem__("id", "rule-3"),
            "no fixtures": lambda r: r.__setitem__("id", "DAC-999"),
            "unknown type": det("type", "magic"),
            "empty filters": det("filters", []),
            "unknown op": det("filters", [{"field": "a", "op": "regex", "value": "x"}]),
            "in needs list": det("filters", [{"field": "a", "op": "in", "value": "x"}]),
            "filter no value": det("filters", [{"field": "a", "op": "eq"}]),
        }
        for name, fn in planted.items():
            with self.subTest(name):
                self.assertTrue(self._lint_fails(fn))

    def test_R9_lint_catches_bad_threshold_and_travel_params(self):
        r = self._base()
        r["detection"] = {"type": "threshold", "filters": [{"field": "a", "op": "eq", "value": 1}],
                          "group_by": "ip", "count": 0, "window_seconds": 10}
        s = self._suite("t-thr0", {"a.yml": yaml_mini.dumps(r)})
        self.assertTrue(any(not ok for _, ok, _ in s["lint"]))
        r["detection"] = {"type": "travel", "filters": [{"field": "a", "op": "eq", "value": 1}],
                          "group_by": "user", "window_seconds": 10}
        s = self._suite("t-trv", {"a.yml": yaml_mini.dumps(r)})
        self.assertTrue(any(not ok for _, ok, _ in s["lint"]))

    def test_R9_lint_catches_duplicate_ids(self):
        text = yaml_mini.dumps(self._base())
        s = self._suite("t-dup", {"a.yml": text, "b.yml": text})
        self.assertTrue(any(not ok for _, ok, _ in s["lint"]))

    def test_R9_lint_catches_unparseable_rule_file(self):
        s = self._suite("t-bad-yaml", {"a.yml": "id: x\nid: y\n"})
        self.assertTrue(any(not ok for _, ok, _ in s["lint"]))

    def test_R14_empty_rules_dir_is_a_failure_not_a_pass(self):
        s = self._suite("t-empty", {})
        self.assertTrue(any(not ok for _, ok, _ in s["lint"]))

    def test_R10_swapped_fixture_turns_positive_red(self):
        d = copy_tree("t-swap")
        (d / "fixtures" / "DAC-003.pos.jsonl").write_text(
            (ROOT / "fixtures" / "DAC-003.neg.jsonl").read_text())
        s = engine.check_suite(d / "rules", d / "fixtures")
        self.assertIn(("DAC-003", False), [(n, ok) for n, ok, _ in s["positive"]])


if __name__ == "__main__":
    unittest.main()
