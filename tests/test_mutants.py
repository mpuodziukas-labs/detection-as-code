import unittest

from common import ROOT, copy_tree, fresh_dir
from dac import engine, mutate


class Mutants(unittest.TestCase):
    def test_R11_control_green_and_every_mutant_killed(self):
        work = fresh_dir("t-mut")
        res = mutate.run_mutants(ROOT / "rules", ROOT / "fixtures", work)
        self.assertTrue(res["control_ok"])
        self.assertEqual(res["total"], 6)
        self.assertEqual(res["killed"], res["total"], res["survivors"])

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
        self.assertEqual(res["killed"], res["total"] - 1)
        self.assertIn("DAC-003", res["survivors"])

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
