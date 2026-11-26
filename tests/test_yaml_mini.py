import unittest

import common  # noqa: F401
from dac import yaml_mini as y


class YamlMini(unittest.TestCase):
    def test_R1_mapping_and_scalars(self):
        d = y.loads(
            'a: 1\nb: true\nc: no\nd: "x: y"\ne: \'it\'\'s\'\nf: null\n'
            "g: hello world\nh: -3\ni: false\n"
        )
        self.assertEqual(
            d,
            {"a": 1, "b": True, "c": "no", "d": "x: y", "e": "it's",
             "f": None, "g": "hello world", "h": -3, "i": False},
        )

    def test_R1_nested_list_of_mappings_inline_lists_comments(self):
        text = (
            "# header comment\n"
            "id: X\n"
            "detection:\n"
            "  filters:\n"
            "    - field: action\n"
            "      op: eq\n"
            "      value: login\n"
            "    - field: role\n"
            "      op: in\n"
            '      value: [admin, "owner", 3]\n'
            "  count: 5 # trailing\n"
            "tags:\n"
            "  - a\n"
            "  - b\n"
        )
        self.assertEqual(
            y.loads(text),
            {
                "id": "X",
                "detection": {
                    "filters": [
                        {"field": "action", "op": "eq", "value": "login"},
                        {"field": "role", "op": "in", "value": ["admin", "owner", 3]},
                    ],
                    "count": 5,
                },
                "tags": ["a", "b"],
            },
        )

    def test_R1_top_level_list_and_empty_inline_list(self):
        self.assertEqual(y.loads("- a\n- b\n"), ["a", "b"])
        self.assertEqual(y.loads("k: []\n"), {"k": []})

    def test_R1_hash_inside_quotes_is_not_a_comment(self):
        self.assertEqual(y.loads('k: "a # b"\n'), {"k": "a # b"})

    def test_R2_rejects_malformed(self):
        bad = {
            "duplicate key": "a: 1\na: 2\n",
            "tab indent": "a:\n\tb: 1\n",
            "stray indent": "a: 1\n  b: 2\n",
            "empty": "",
            "comment only": "# nothing\n\n",
            "flow mapping": "a: {x: 1}\n",
            "nested inline list": "a: [1, [2]]\n",
            "unterminated dq": 'a: "oops\n',
            "unterminated sq": "a: 'oops\n",
            "bare text": "just text\n",
            "same-indent list": "k:\n- a\n",
            "anchor": "a: &x 1\n",
            "block scalar": "a: |\n  text\n",
            "unterminated list": "a: [1, 2\n",
        }
        for name, text in bad.items():
            with self.subTest(name):
                with self.assertRaises(y.YamlError):
                    y.loads(text)

    def test_R3_dumps_round_trips(self):
        obj = {
            "id": "DAC-001",
            "n": 5,
            "ok": True,
            "none": None,
            "s": 'quote " and # hash: colon',
            "tags": ["a", "b c"],
            "empty": [],
            "detection": {
                "filters": [
                    {"field": "f", "op": "in", "value": ["x", "y"]},
                    {"field": "g", "op": "eq", "value": 2},
                ],
                "window_seconds": 60,
            },
        }
        self.assertEqual(y.loads(y.dumps(obj)), obj)

    def test_R3_dumps_refuses_unsupported(self):
        with self.assertRaises(TypeError):
            y.dumps({"a": {}})
        with self.assertRaises(TypeError):
            y.dumps({"a": object()})


if __name__ == "__main__":
    unittest.main()
