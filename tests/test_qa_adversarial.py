"""Adversarial QA lane tests.

Plain tests pin behaviour that is already right (each has a clean control beside it).
Tests marked expectedFailure pin a confirmed defect: they pass today as expected
failures, and flip to unexpected successes once the defect is fixed (drop the
decorator then).
"""
import json
import time
import unittest

from common import ROOT, copy_tree, fresh_dir
from dac import engine, yaml_mini

BASE = engine.parse_ts("2026-03-01T00:00:00Z")


def ts(sec):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(BASE + sec))


def rule(rid):
    for _, r, _ in engine.load_rule_files(ROOT / "rules"):
        if r and r["id"] == rid:
            return r
    raise AssertionError("no rule " + rid)


def login(sec, user="u", country="US", outcome="success", ip="198.51.100.1"):
    return {"action": "login", "user": user, "country": country, "outcome": outcome, "src_ip": ip, "ts": ts(sec)}


def edit_rule(d, fn, edit):
    p = d / "rules" / fn
    r = yaml_mini.loads(p.read_text())
    edit(r)
    p.write_text(yaml_mini.dumps(r))
    return r


def weak_is_killed(name, fn, edit):
    """True when the edited copy still lints clean and the suite no longer passes."""
    d = copy_tree(name)
    edit_rule(d, fn, edit)
    s = engine.check_suite(d / "rules", d / "fixtures")
    lint_ok = all(ok for _, ok, _ in s["lint"])
    green = all(ok for g in s.values() for _, ok, _ in g)
    return lint_ok and not green


def set_detection(key, value):
    return lambda r: r["detection"].__setitem__(key, value)


class Boundaries(unittest.TestCase):
    def test_dac002_exactly_60s_fires_61s_silent(self):
        r = rule("DAC-002")
        fire = [login(i * 15, outcome="failure") for i in range(5)]
        self.assertEqual(len(engine.run_rule(r, fire)), 1)
        miss = fire[:4] + [login(61, outcome="failure")]
        self.assertEqual(engine.run_rule(r, miss), [])

    def test_dac001_exactly_3600s_fires_3601s_silent(self):
        r = rule("DAC-001")
        self.assertEqual(len(engine.run_rule(r, [login(0), login(3600, country="RO")])), 1)
        self.assertEqual(engine.run_rule(r, [login(0), login(3601, country="RO")]), [])

    def test_dac004_exactly_300s_fires_301s_silent(self):
        r = rule("DAC-004")

        def dl(sec):
            return {"action": "download", "user": "u", "ts": ts(sec)}
        self.assertEqual(len(engine.run_rule(r, [dl(0)] * 19 + [dl(300)])), 1)
        self.assertEqual(engine.run_rule(r, [dl(0)] * 19 + [dl(301)]), [])
        self.assertEqual(engine.run_rule(r, [dl(0)] * 19), [])

    def test_every_rule_is_silent_on_an_empty_log(self):
        for _, r, _ in engine.load_rule_files(ROOT / "rules"):
            with self.subTest(r["id"]):
                self.assertEqual(engine.run_rule(r, []), [])


class ExactMatch(unittest.TestCase):
    def test_homoglyph_and_case_do_not_match_admin_but_ascii_does(self):
        r = rule("DAC-003")
        ev = {"action": "role_grant", "ts": ts(0)}
        self.assertEqual(len(engine.run_rule(r, [dict(ev, role="admin")])), 1)
        for bad in ("\u0430dmin", "Admin", "admin\u200b", "admin "):
            with self.subTest(repr(bad)):
                self.assertEqual(engine.run_rule(r, [dict(ev, role=bad)]), [])


class HostileInput(unittest.TestCase):
    def test_five_megabyte_line_is_read(self):
        d = fresh_dir("t-qa-big")
        line = json.dumps({"ts": ts(0), "pad": "x" * 5000000})
        (d / "x.jsonl").write_text(line + "\n", encoding="utf-8")
        self.assertEqual(len(engine.read_jsonl(d / "x.jsonl")), 1)

    def test_duplicate_id_fails_lint_and_unique_control_passes(self):
        text = (ROOT / "rules" / "dac-003-new-admin-grant.yml").read_text()
        d = copy_tree("t-qa-dup")
        s = engine.check_suite(d / "rules", d / "fixtures")
        self.assertTrue(all(ok for _, ok, _ in s["lint"]))
        (d / "rules" / "dac-003-copy.yml").write_text(text)
        s = engine.check_suite(d / "rules", d / "fixtures")
        self.assertTrue(any(m == "duplicate id" for _, ok, m in s["lint"] if not ok))

    def test_unicode_event_values_survive_jsonl_roundtrip(self):
        d = fresh_dir("t-qa-uni")
        rec = {"ts": ts(0), "user": "j\u00fcrgen \u2603 \U0001f510", "role": "admin"}
        (d / "x.jsonl").write_text(json.dumps(rec, ensure_ascii=False) + "\n", encoding="utf-8")
        self.assertEqual(engine.read_jsonl(d / "x.jsonl")[0]["user"], rec["user"])

    def test_clean_rule_dir_is_green_control(self):
        d = copy_tree("t-qa-ctl")
        s = engine.check_suite(d / "rules", d / "fixtures")
        self.assertTrue(all(ok for g in s.values() for _, ok, _ in g))


class KnownDefects(unittest.TestCase):
    """Each test states the behaviour the README implies. All fail today."""

    def test_travel_missing_country_event_must_not_break_the_chain(self):
        # US 09:00, login with no country 09:20, RO 09:40: a 40 minute change must alert
        evs = [login(0), {k: v for k, v in login(1200).items() if k != "country"}, login(2400, country="RO")]
        self.assertEqual(len(engine.run_rule(rule("DAC-001"), evs)), 1)

    def test_widening_a_window_by_one_second_turns_the_suite_red(self):
        for rid, fn in (("DAC-001", "dac-001-impossible-travel.yml"),
                        ("DAC-002", "dac-002-brute-force-burst.yml"),
                        ("DAC-004", "dac-004-mass-download.yml")):
            with self.subTest(rid):
                w = rule(rid)["detection"]["window_seconds"] + 1
                self.assertTrue(weak_is_killed("t-qa-w1" + rid, fn, set_detection("window_seconds", w)))

    def test_narrowing_the_admin_role_list_turns_the_suite_red(self):
        self.assertTrue(weak_is_killed(
            "t-qa-inlist", "dac-003-new-admin-grant.yml",
            lambda r: r["detection"]["filters"][1].__setitem__("value", ["admin"])))

    def test_regrouping_brute_force_by_user_turns_the_suite_red(self):
        self.assertTrue(weak_is_killed("t-qa-grp2", "dac-002-brute-force-burst.yml", set_detection("group_by", "user")))

    def test_regrouping_mass_download_by_object_turns_the_suite_red(self):
        self.assertTrue(weak_is_killed("t-qa-grp4", "dac-004-mass-download.yml", set_detection("group_by", "object")))

    @unittest.expectedFailure
    def test_event_rule_rejects_a_garbage_timestamp_like_threshold_rules_do(self):
        with self.assertRaises(ValueError):
            engine.run_rule(rule("DAC-003"), [{"action": "role_grant", "role": "admin", "ts": "garbage"}])

    def test_dotfile_rule_in_rules_dir_is_a_lint_failure(self):
        d = copy_tree("t-qa-dot")
        (d / "rules" / ".hidden.yml").write_text("garbage: [\n")
        s = engine.check_suite(d / "rules", d / "fixtures")
        self.assertTrue(any(not ok for _, ok, _ in s["lint"]))

    @unittest.expectedFailure
    def test_whitespace_only_negative_fixture_fails_lint(self):
        d = copy_tree("t-qa-nbsp")
        (d / "fixtures" / "DAC-003.neg.jsonl").write_text("\u00a0\n", encoding="utf-8")
        s = engine.check_suite(d / "rules", d / "fixtures")
        self.assertTrue(any(not ok for _, ok, _ in s["lint"]))

    @unittest.expectedFailure
    def test_yaml_float_and_capital_bool_are_rejected_not_kept_as_strings(self):
        for text in ("a: 1.5\n", "a: True\n"):
            with self.subTest(text), self.assertRaises(yaml_mini.YamlError):
                yaml_mini.loads(text)

    def test_attack_id_with_trailing_newline_fails_lint(self):
        r = dict(rule("DAC-003"), attack="T1078\n")
        self.assertTrue(engine.lint_rule(r, ROOT / "fixtures"))

    def test_deeply_nested_jsonl_is_a_value_error_not_a_crash(self):
        d = fresh_dir("t-qa-deepj")
        (d / "x.jsonl").write_text("[" * 5000 + "]" * 5000 + "\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            engine.read_jsonl(d / "x.jsonl")

    def test_deeply_nested_yaml_is_a_yaml_error_not_a_crash(self):
        text = "".join("%sa:\n" % (" " * i) for i in range(1500)) + " " * 1500 + "b: 1\n"
        with self.assertRaises(yaml_mini.YamlError):
            yaml_mini.loads(text)


if __name__ == "__main__":
    unittest.main()
