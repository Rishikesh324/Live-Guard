import json
import unittest
from unittest.mock import patch

from datasets import independent as bench
from datasets.check_sdk import load
from llm_sast.flow import LimitReached


class EvaluationTests(unittest.TestCase):
    def test_labels_include_negative_lines(self):
        rows = bench.cases("control", "a", "# ruleid: flow\nsink(source)\n# ok: flow\nsink(0)")
        self.assertEqual(rows, [("a#2", True, True), ("a#4", False, False)])

    def test_no_silent_skips(self):
        for text in ["", "# ok: flow\npass", "sink(0)", "# ok: flow\nsink(0); sink(1)", "sink("]:
            with self.subTest(text=text), self.assertRaises(ValueError):
                bench.cases("control", "a", text)
        with self.assertRaises(ValueError):
            bench.cases("prompts", "x/no_label/test.py", "pass")
        for rows in [[], [("x", True, False)] * 2]:
            with self.assertRaises(ValueError):
                bench.score(rows)

    def test_incomplete_analysis_fails(self):
        with patch.object(bench.FixtureFlow, "tick", side_effect=LimitReached):
            with self.assertRaisesRegex(ValueError, "Incomplete flow"):
                bench.cases("control", "a", "# ruleid: flow\nsink(source)")

    def test_upstream_data_is_inert_and_integrity_checked(self):
        rows = bench.cases("prompts", "a/negatives/test.py", "raise AssertionError")
        self.assertFalse(rows[0][-1])
        with self.assertRaises(ValueError):
            load({"blob": "bad", "path": "test.py"}, {"bad": "pass"})

    def test_preserve_case_identity_and_direction(self):
        def report(wrong, names="ab"):
            rows = [(key, True, key != wrong) for key in names]
            return {"suite": dict(files=2, **bench.score(rows))}
        baseline = report("a")
        self.assertEqual(baseline["suite"]["recall"], 0.5)
        self.assertIsNone(bench.score([("a", False, False)])["precision"])
        bench.verify(report(None), baseline)
        for changed in [report("b"), report(None, "ac"), report(None, "a"), {}]:
            with self.assertRaises(ValueError):
                bench.verify(changed, baseline)

    def test_frozen_pre_upgrade_counts(self):
        data = json.loads((bench.HERE / "baseline-1.6.json").read_text(encoding="utf8"))
        for group, counts in [("control", (21, 9, 0, 16)), ("prompts", (9, 6, 12, 3))]:
            self.assertEqual(tuple(data[group][k] for k in ("tp", "fp", "fn", "tn")), counts)
