import unittest

from common import ROOT, copy_tree, fresh_dir
from dac import engine, mutate


class Mutants(unittest.TestCase):
    def test_R11_control_green_and_every_mutant_killed(self):
        work = fresh_dir("t-mut")
        res = mutate.run_mutants(ROOT / "rules", ROOT / "fixtures", work)
        self.assertTrue(res["control_ok"])
        self.assertEqual(res["total"], 49)
        self.assertEqual(res["killed"], res["total"], res["survivors"])

    def test_R11_every_mutator_kind_is_exercised(self):
        labels = set()
        for _, rule, _ in engine.load_rule_files(ROOT / "rules"):
            labels.update(l for l, _ in mutate.variants(rule))
        for want in ("count+1000", "count+1", "count-1", "window-1s", "window*1000",
                     "drop-last-filter", "drop-first-filter", "invert-filter-0",
                     "window+1s", "group_by-action", "drop-value-1-owner"):
            self.assertIn(want, labels)

    def test_R11_every_variant_differs_and_lints_clean(self):
        for _, rule, _ in engine.load_rule_files(ROOT / "rules"):
            for label, weak in mutate.variants(rule):
                with self.subTest(rule["id"] + label):
                    self.assertNotEqual(weak, rule)
                    self.assertEqual(engine.lint_rule(weak, ROOT / "fixtures"), [])

    def _survivors(self, name, edit):
        d = copy_tree(name)
        edit(d)
        res = mutate.run_mutants(d / "rules", d / "fixtures", fresh_dir(name + "-work"))
        self.assertTrue(res["control_ok"])
        return res["survivors"]

    def test_R11_off_by_one_threshold_survives_a_loose_positive_fixture(self):
        # 6 failures 8 s apart: fires at count 5 and also at count 6, so count+1 cannot be told apart
        lines = ['{"action": "login", "outcome": "failure", "src_ip": "203.0.113.9", '
                 '"ts": "2026-03-01T08:00:%02dZ", "user": "svc"}' % (8 * i) for i in range(6)]
        s = self._survivors("t-loose2", lambda d: (d / "fixtures" / "DAC-002.pos.jsonl").write_text("\n".join(lines) + "\n"))
        self.assertIn("DAC-002:count+1", s)
        self.assertIn("DAC-002:window-1s", s)
        self.assertNotIn("DAC-002:count+1000", s)

    def test_R11_tight_positive_fixture_kills_the_same_mutants(self):
        s = self._survivors("t-tight2", lambda d: None)
        self.assertEqual(s, [])

    def test_R11_dropped_condition_survives_when_negative_lacks_the_decoy(self):
        keep = [l for l in (ROOT / "fixtures" / "DAC-005.neg.jsonl").read_text().splitlines()
                if '"model_call"' not in l or "http_post" not in l]
        s = self._survivors("t-decoy", lambda d: (d / "fixtures" / "DAC-005.neg.jsonl").write_text("\n".join(keep) + "\n"))
        self.assertIn("DAC-005:drop-first-filter", s)

    def test_R11_wider_window_survives_when_negative_lacks_the_far_apart_case(self):
        def edit(d):
            p = d / "fixtures" / "DAC-001.neg.jsonl"
            p.write_text("\n".join(l for l in p.read_text().splitlines() if "2026-03-02" not in l and "hank" not in l) + "\n")
        self.assertIn("DAC-001:window*1000", self._survivors("t-farwin", edit))

    def test_R11_wider_window_survives_without_the_boundary_negative(self):
        def edit(d):
            p = d / "fixtures" / "DAC-004.neg.jsonl"
            p.write_text("\n".join(l for l in p.read_text().splitlines() if "ivan" not in l) + "\n")
        self.assertIn("DAC-004:window+1s", self._survivors("t-w1", edit))

    def test_R11_narrowed_list_survives_without_one_positive_line_per_value(self):
        def edit(d):
            p = d / "fixtures" / "DAC-003.pos.jsonl"
            p.write_text("\n".join(l for l in p.read_text().splitlines() if '"owner"' not in l) + "\n")
        self.assertIn("DAC-003:drop-value-1-owner", self._survivors("t-inl", edit))

    def test_R11_weakened_rule_differs_and_is_still_valid(self):
        for _, rule, _ in engine.load_rule_files(ROOT / "rules"):
            with self.subTest(rule["id"]):
                weak = mutate.weaken(rule)
                self.assertIsNotNone(weak)
                self.assertNotEqual(weak, rule)
                self.assertEqual(engine.lint_rule(weak, ROOT / "fixtures"), [])

    def test_R11_survivor_is_reported_when_fixture_does_not_discriminate(self):
        d = copy_tree("t-surv")
        # negative fixture that no weakened DAC-003 would match either
        (d / "fixtures" / "DAC-003.neg.jsonl").write_text(
            '{"ts": "2026-01-01T00:00:00Z", "action": "role_revoke", "role": "admin"}\n')
        res = mutate.run_mutants(d / "rules", d / "fixtures", fresh_dir("t-surv-work"))
        self.assertLess(res["killed"], res["total"])
        self.assertIn("DAC-003:drop-last-filter", res["survivors"])

    def test_R11_red_control_kills_nothing(self):
        d = copy_tree("t-redctl")
        (d / "fixtures" / "DAC-001.pos.jsonl").write_text(
            (d / "fixtures" / "DAC-001.neg.jsonl").read_text())
        res = mutate.run_mutants(d / "rules", d / "fixtures", fresh_dir("t-redctl-work"))
        self.assertFalse(res["control_ok"])
        self.assertEqual(res["killed"], 0)

    def test_R11_work_files_live_under_given_work_dir(self):
        work = fresh_dir("t-mut-loc")
        mutate.run_mutants(ROOT / "rules", ROOT / "fixtures", work)
        self.assertTrue(any(work.iterdir()))


if __name__ == "__main__":
    unittest.main()
