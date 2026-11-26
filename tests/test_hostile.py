"""Hostile inputs. Each case must either error loudly or match correctly, never skip silently."""
import unittest

from common import ROOT, copy_tree, fresh_dir
from dac import engine, yaml_mini

TS0 = "2026-01-01T00:00:00Z"


def thr(count=2, window=60, group="u"):
    return {"id": "DAC-900", "detection": {
        "type": "threshold", "filters": [{"field": "a", "op": "eq", "value": 1}],
        "group_by": group, "window_seconds": window, "count": count}}


def evt(op, value, field="a"):
    return {"id": "DAC-901", "detection": {
        "type": "event", "filters": [{"field": field, "op": op, "value": value}]}}


class YamlHostile(unittest.TestCase):
    def test_list_inside_list_is_an_error_not_a_string(self):
        with self.assertRaises(yaml_mini.YamlError):
            yaml_mini.loads("a:\n  - - 1\n")

    def test_tab_indent_anchor_alias_flow_map_error(self):
        for text in ("a:\n\t- b\n", "a: &x 1\n", "a: *x\n", "a: {b: 1}\n", "a: |\n  x\n"):
            with self.subTest(text), self.assertRaises(yaml_mini.YamlError):
                yaml_mini.loads(text)

    def test_empty_comment_only_bom_multidoc_error(self):
        for text in ("", "\n\n", "# only a comment\n", "\ufeffid: DAC-001\n", "a: 1\n---\nb: 2\n"):
            with self.subTest(text), self.assertRaises(yaml_mini.YamlError):
                yaml_mini.loads(text)

    def test_duplicate_keys_error_at_any_depth(self):
        for text in ("a: 1\na: 2\n", "a:\n  b: 1\n  b: 2\n", "- x: 1\n  x: 2\n"):
            with self.subTest(text), self.assertRaises(yaml_mini.YamlError):
                yaml_mini.loads(text)

    def test_quote_forms(self):
        self.assertEqual(yaml_mini.loads('a: "he said \\"hi\\""\n'), {"a": 'he said "hi"'})
        self.assertEqual(yaml_mini.loads("a: 'it''s'\n"), {"a": "it's"})
        self.assertEqual(yaml_mini.loads('a: "x # y"\n'), {"a": "x # y"})
        self.assertEqual(yaml_mini.loads('a: "x\\" # y"\n'), {"a": 'x" # y'})
        for text in ('a: "x" junk\n', "a: 'x' junk\n", 'a: "x\n', 'a: "\\q"\n'):
            with self.subTest(text), self.assertRaises(yaml_mini.YamlError):
                yaml_mini.loads(text)

    def test_escaped_quote_followed_by_comma_inside_inline_list(self):
        self.assertEqual(yaml_mini.loads('a: ["a\\",b", c]\n'), {"a": ['a",b', "c"]})

    def test_unicode_and_long_lines(self):
        self.assertEqual(yaml_mini.loads('a: "caf\u00e9"\nb: caf\u00e9\n'), {"a": "caf\u00e9", "b": "caf\u00e9"})
        big = "x" * 300000
        self.assertEqual(yaml_mini.loads("a: %s\n" % big), {"a": big})

    def test_line_separator_inside_quoted_scalar_is_not_a_line_break(self):
        self.assertEqual(yaml_mini.loads('a: "x\u2028y"\nb: 1\n'), {"a": "x\u2028y", "b": 1})

    def test_crlf(self):
        self.assertEqual(yaml_mini.loads("a: 1\r\nb: [x, y]\r\n"), {"a": 1, "b": ["x", "y"]})


class JsonlHostile(unittest.TestCase):
    def read(self, text):
        d = fresh_dir("t-jsonl")
        p = d / "x.jsonl"
        p.write_text(text, encoding="utf-8")
        return engine.read_jsonl(p)

    def test_valid_line_with_line_separator_inside_string_is_kept(self):
        got = self.read('{"ts": "%s", "m": "a\u2028b\u0085c"}\n{"ts": "%s"}\n' % (TS0, TS0))
        self.assertEqual(len(got), 2)
        self.assertEqual(got[0]["m"], "a\u2028b\u0085c")

    def test_malformed_lines_error_with_line_number(self):
        for text, n in (('{"a": 1}\n{"a": \n', "2"), ("[1]\n", "1"), ('{"a": 1}\n"s"\n', "2"),
                        ('{"a": 1} {"b": 2}\n', "1"), ("\ufeff{\"a\": 1}\n", "1")):
            with self.subTest(text), self.assertRaises(ValueError) as cm:
                self.read(text)
            self.assertIn(":" + n + ":", str(cm.exception))

    def test_blank_lines_ignored_and_crlf_ok(self):
        self.assertEqual(len(self.read('\n{"a": 1}\r\n\r\n{"a": 2}\r\n')), 2)

    def test_non_utf8_errors(self):
        d = fresh_dir("t-jsonl-bin")
        (d / "x.jsonl").write_bytes(b'{"a": "\xff"}\n')
        with self.assertRaises(ValueError):
            engine.read_jsonl(d / "x.jsonl")


class TimestampHostile(unittest.TestCase):
    def test_only_canonical_utc_accepted(self):
        for bad in ("2026-01-01t00:00:00z", "2026-01-01T00:00:00z", "2026-1-1T0:0:0Z",
                    "2026-01-01 00:00:00Z", "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00",
                    "\u0662026-01-01T00:00:00Z", "2026-01-01T00:00:00Z ", "", None, 5):
            with self.subTest(repr(bad)), self.assertRaises(ValueError):
                engine.parse_ts(bad)
        self.assertEqual(engine.parse_ts("1970-01-01T00:01:00Z"), 60)

    def test_arabic_indic_digits_rejected(self):
        with self.assertRaises(ValueError):
            engine.parse_ts("\u0662\u0660\u0662\u0666-01-01T00:00:00Z")


class MatchHostile(unittest.TestCase):
    def test_bool_never_equals_int(self):
        self.assertEqual(engine.run_rule(evt("eq", 1), [{"a": True}]), [])
        self.assertEqual(engine.run_rule(evt("eq", False), [{"a": 0}]), [])
        self.assertEqual(len(engine.run_rule(evt("ne", 1), [{"a": True}])), 1)
        self.assertEqual(engine.run_rule(evt("in", [1]), [{"a": True}]), [])
        self.assertEqual(len(engine.run_rule(evt("eq", True), [{"a": True}])), 1)
        self.assertEqual(len(engine.run_rule(evt("eq", 1), [{"a": 1.0}])), 1)

    def test_null_group_value_is_missing_not_the_string_none(self):
        evs = [{"ts": TS0, "a": 1, "u": None}, {"ts": "2026-01-01T00:00:01Z", "a": 1, "u": "None"}]
        self.assertEqual(engine.run_rule(thr(), evs), [])

    def test_structured_group_value_errors(self):
        evs = [{"ts": TS0, "a": 1, "u": [1]}, {"ts": TS0, "a": 1, "u": [1]}]
        with self.assertRaises(ValueError):
            engine.run_rule(thr(), evs)

    def test_null_country_is_not_a_country_change(self):
        tv = {"id": "T", "detection": {"type": "travel", "filters": [], "group_by": "u",
                                         "distinct_field": "c", "window_seconds": 3600}}
        evs = [{"ts": TS0, "u": "a", "c": "US"}, {"ts": "2026-01-01T00:10:00Z", "u": "a", "c": None}]
        self.assertEqual(engine.run_rule(tv, evs), [])

    def test_unicode_contains(self):
        self.assertEqual(len(engine.run_rule(evt("contains", "caf\u00e9"), [{"a": "un caf\u00e9 noir"}])), 1)
        self.assertEqual(engine.run_rule(evt("contains", "cafe"), [{"a": "un caf\u00e9 noir"}]), [])


class LintHostile(unittest.TestCase):
    def rule(self):
        return {"id": "DAC-001", "title": "t", "severity": "low", "attack": "T1078",
                "detection": {"type": "event", "filters": [{"field": "a", "op": "eq", "value": 1}]}}

    def test_unknown_keys_rejected_everywhere(self):
        r = self.rule(); r["enabled"] = False
        self.assertTrue(any("unknown" in e for e in engine.lint_rule(r, ROOT / "fixtures")))
        r = self.rule(); r["detection"]["count"] = 5
        self.assertTrue(any("unknown" in e for e in engine.lint_rule(r, ROOT / "fixtures")))
        r = self.rule(); r["detection"]["filters"][0]["case_insensitive"] = True
        self.assertTrue(any("unknown" in e for e in engine.lint_rule(r, ROOT / "fixtures")))

    def test_clean_control_has_no_unknown_key_error(self):
        self.assertEqual(engine.lint_rule(self.rule(), ROOT / "fixtures"), [])


class SuiteHostile(unittest.TestCase):
    def go(self, name, edit):
        d = copy_tree(name)
        edit(d)
        s = engine.check_suite(d / "rules", d / "fixtures")
        return [msg for g in s.values() for _, ok, msg in g if not ok]

    def test_yaml_extension_rule_is_loaded_not_skipped(self):
        def edit(d):
            src = (d / "rules" / "dac-003-new-admin-grant.yml").read_text()
            (d / "rules" / "dac-003-new-admin-grant.yml").rename(d / "rules" / "dac-003.yaml")
            (d / "fixtures" / "DAC-003.pos.jsonl").write_text('{"action": "other"}\n')
            self.assertIn("role_grant", src)
        self.assertTrue(self.go("t-yaml-ext", edit))

    def test_clean_control_yaml_extension_still_green(self):
        def edit(d):
            (d / "rules" / "dac-003-new-admin-grant.yml").rename(d / "rules" / "dac-003.yaml")
        self.assertEqual(self.go("t-yaml-ext-ok", edit), [])

    def test_stray_file_in_rules_dir_is_reported(self):
        self.assertTrue(self.go("t-stray", lambda d: (d / "rules" / "notes.txt").write_text("x")))

    def test_rule_missing_id_is_reported(self):
        def edit(d):
            p = d / "rules" / "dac-003-new-admin-grant.yml"
            p.write_text(p.read_text().replace("id: DAC-003\n", ""))
        self.assertTrue(any("missing id" in m for m in self.go("t-noid", edit)))

    def test_empty_rule_file_and_dup_key_file_are_reported(self):
        self.assertTrue(self.go("t-emptyrule", lambda d: (d / "rules" / "dac-001-impossible-travel.yml").write_text("")))
        def edit(d):
            p = d / "rules" / "dac-001-impossible-travel.yml"
            p.write_text(p.read_text() + "severity: low\n")
        self.assertTrue(any("duplicate key" in m for m in self.go("t-dupkey", edit)))

    def test_bad_timestamp_in_fixture_is_loud(self):
        def edit(d):
            p = d / "fixtures" / "DAC-002.pos.jsonl"
            p.write_text(p.read_text().replace("2026-03-01T08:00:00Z", "2026-03-01t08:00:00z"))
        self.assertTrue(self.go("t-badts", edit))

    def test_zero_rule_files_checked_is_not_green(self):
        d = fresh_dir("t-zero"); (d / "rules").mkdir(); (d / "fixtures").mkdir()
        s = engine.check_suite(d / "rules", d / "fixtures")
        self.assertTrue(any(not ok for _, ok, _ in s["lint"]))


if __name__ == "__main__":
    unittest.main()
