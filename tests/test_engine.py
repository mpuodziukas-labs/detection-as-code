import json
import unittest

from common import ev, fresh_dir
from dac import engine


def rule(det):
    return {"id": "DAC-900", "title": "t", "severity": "low", "attack": "T1078", "detection": det}


def flt(field, op, value):
    return {"field": field, "op": op, "value": value}


class Engine(unittest.TestCase):
    def test_R4_event_ops(self):
        events = [
            ev("2026-01-01T00:00:00Z", action="a", role="admin", n=5, name="alpha-1"),
            ev("2026-01-01T00:00:01Z", action="a", role="viewer", n=1, name="beta"),
            ev("2026-01-01T00:00:02Z", action="b"),
        ]
        cases = [
            ([flt("action", "eq", "a")], 2),
            ([flt("role", "in", ["admin", "owner"])], 1),
            ([flt("role", "not_in", ["admin"])], 1),
            ([flt("role", "ne", "admin")], 1),
            ([flt("n", "gte", 5)], 1),
            ([flt("name", "contains", "lph")], 1),
            ([flt("name", "startswith", "beta")], 1),
            ([flt("name", "startswith", "alpha")], 1),
            ([flt("name", "startswith", "-1")], 0),
        ]
        for filters, want in cases:
            with self.subTest(filters=filters):
                got = engine.run_rule(rule({"type": "event", "filters": filters}), events)
                self.assertEqual(len(got), want)

    def test_R4_missing_field_never_matches(self):
        events = [ev("2026-01-01T00:00:00Z", action="b")]
        for op, val in (("ne", "x"), ("not_in", ["x"]), ("eq", "x"), ("gte", 1)):
            with self.subTest(op=op):
                r = rule({"type": "event", "filters": [flt("role", op, val)]})
                self.assertEqual(engine.run_rule(r, events), [])

    def test_R4_gte_ignores_bool_and_strings(self):
        events = [ev("2026-01-01T00:00:00Z", n=True), ev("2026-01-01T00:00:01Z", n="9")]
        r = rule({"type": "event", "filters": [flt("n", "gte", 1)]})
        self.assertEqual(engine.run_rule(r, events), [])

    def _thr(self, count=3, window=10):
        return rule({
            "type": "threshold",
            "filters": [flt("action", "eq", "x")],
            "group_by": "ip",
            "count": count,
            "window_seconds": window,
        })

    def test_R5_threshold_fires_at_count_inside_window(self):
        events = [ev("2026-01-01T00:00:0%dZ" % i, action="x", ip="1") for i in range(3)]
        got = engine.run_rule(self._thr(), events)
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["rule"], "DAC-900")
        self.assertEqual(got[0]["key"], '"1"')

    def test_R5_threshold_silent_below_count_or_outside_window(self):
        two = [ev("2026-01-01T00:00:0%dZ" % i, action="x", ip="1") for i in range(2)]
        self.assertEqual(engine.run_rule(self._thr(), two), [])
        spread = [ev("2026-01-01T00:%02d:00Z" % i, action="x", ip="1") for i in range(3)]
        self.assertEqual(engine.run_rule(self._thr(), spread), [])

    def test_R5_threshold_boundary_inclusive(self):
        events = [ev("2026-01-01T00:00:00Z", action="x", ip="1"),
                  ev("2026-01-01T00:00:05Z", action="x", ip="1"),
                  ev("2026-01-01T00:00:10Z", action="x", ip="1")]
        self.assertEqual(len(engine.run_rule(self._thr(), events)), 1)
        events[2] = ev("2026-01-01T00:00:11Z", action="x", ip="1")
        self.assertEqual(engine.run_rule(self._thr(), events), [])

    def test_R5_threshold_groups_are_separate(self):
        events = []
        for ip in ("1", "2"):
            events += [ev("2026-01-01T00:00:0%dZ" % i, action="x", ip=ip) for i in range(2)]
        self.assertEqual(engine.run_rule(self._thr(), events), [])

    def test_R5_threshold_out_of_order_input_is_sorted(self):
        events = [ev("2026-01-01T00:00:02Z", action="x", ip="1"),
                  ev("2026-01-01T00:00:00Z", action="x", ip="1"),
                  ev("2026-01-01T00:00:01Z", action="x", ip="1")]
        self.assertEqual(len(engine.run_rule(self._thr(), events)), 1)

    def test_R5_threshold_events_without_group_field_are_dropped(self):
        events = [ev("2026-01-01T00:00:0%dZ" % i, action="x") for i in range(5)]
        self.assertEqual(engine.run_rule(self._thr(), events), [])

    def _travel(self):
        return rule({
            "type": "travel",
            "filters": [flt("action", "eq", "login")],
            "group_by": "user",
            "distinct_field": "country",
            "window_seconds": 3600,
        })

    def test_R6_travel_fires_on_country_change_inside_window(self):
        events = [ev("2026-01-01T09:00:00Z", action="login", user="a", country="US"),
                  ev("2026-01-01T09:20:00Z", action="login", user="a", country="RO")]
        self.assertEqual(len(engine.run_rule(self._travel(), events)), 1)

    def test_R6_travel_silent_same_country_late_or_other_user(self):
        same = [ev("2026-01-01T09:00:00Z", action="login", user="a", country="US"),
                ev("2026-01-01T09:20:00Z", action="login", user="a", country="US")]
        late = [ev("2026-01-01T09:00:00Z", action="login", user="a", country="US"),
                ev("2026-01-01T11:00:00Z", action="login", user="a", country="RO")]
        other = [ev("2026-01-01T09:00:00Z", action="login", user="a", country="US"),
                 ev("2026-01-01T09:20:00Z", action="login", user="b", country="RO")]
        for name, events in (("same", same), ("late", late), ("other", other)):
            with self.subTest(name):
                self.assertEqual(engine.run_rule(self._travel(), events), [])

    def test_R7_read_jsonl_hostile(self):
        d = fresh_dir("t-jsonl")
        (d / "empty.jsonl").write_text("")
        self.assertEqual(engine.read_jsonl(d / "empty.jsonl"), [])
        (d / "blank.jsonl").write_text('\n{"a": 1}\n\n')
        self.assertEqual(engine.read_jsonl(d / "blank.jsonl"), [{"a": 1}])
        (d / "badjson.jsonl").write_text('{"a": 1}\n{oops\n')
        with self.assertRaisesRegex(ValueError, r"badjson\.jsonl:2"):
            engine.read_jsonl(d / "badjson.jsonl")
        (d / "notobj.jsonl").write_text("[1, 2]\n")
        with self.assertRaisesRegex(ValueError, r"notobj\.jsonl:1"):
            engine.read_jsonl(d / "notobj.jsonl")
        (d / "bytes.jsonl").write_bytes(b'{"a": "\xff"}\n')
        with self.assertRaises(ValueError):
            engine.read_jsonl(d / "bytes.jsonl")

    def test_R7_bad_or_missing_ts_raises_for_windowed_rules(self):
        for bad in ({"action": "x", "ip": "1"},
                    {"ts": 123, "action": "x", "ip": "1"},
                    {"ts": "yesterday", "action": "x", "ip": "1"}):
            with self.subTest(bad=json.dumps(bad)):
                with self.assertRaises(ValueError):
                    engine.run_rule(self._thr(count=1), [bad])

    def test_R14_empty_events_no_alerts(self):
        for r in (self._thr(), self._travel(), rule({"type": "event", "filters": [flt("a", "eq", 1)]})):
            self.assertEqual(engine.run_rule(r, []), [])

    def test_R14_repeated_identical_events_count_each(self):
        e = ev("2026-01-01T00:00:00Z", action="x", ip="1")
        self.assertEqual(len(engine.run_rule(self._thr(), [e, e, e])), 1)


if __name__ == "__main__":
    unittest.main()
