import unittest

import compare_ablations as ca


class PairedTest(unittest.TestCase):
    def test_effect_is_base_minus_run(self):
        base = {1: 0.90, 2: 0.92, 3: 0.91}
        run = {1: 0.80, 2: 0.85, 3: 0.86}
        p = ca.paired(base, run)
        self.assertAlmostEqual(p["mean"], (0.10 + 0.07 + 0.05) / 3)
        self.assertAlmostEqual(p["min"], 0.05)
        self.assertAlmostEqual(p["max"], 0.10)
        self.assertEqual(p["same_sign"], 3)
        self.assertAlmostEqual(p["base_spread"], 0.02)
        self.assertEqual(p["verdict"], "clear")

    def test_fix_is_run_minus_base(self):
        base = {1: 0.10, 2: 0.12, 3: 0.11}
        run = {1: 0.05, 2: 0.06, 3: 0.08}
        p = ca.paired(base, run, fix=True)
        self.assertAlmostEqual(p["mean"], -(0.05 + 0.06 + 0.03) / 3)
        self.assertAlmostEqual(p["min"], -0.06)
        self.assertAlmostEqual(p["max"], -0.03)
        self.assertAlmostEqual(p["base_spread"], 0.02)  # the spread of the base, not of the run
        self.assertEqual(p["verdict"], "clear")

    def test_only_common_seeds(self):
        p = ca.paired({1: 0.5, 2: 0.6}, {2: 0.4, 3: 0.1})
        self.assertEqual(p["seeds"], 1)
        self.assertIsNone(ca.paired({1: 0.5}, {2: 0.5}))


class RuleValuesTest(unittest.TestCase):
    def test_both_layouts(self):
        results = {
            "validation": [{"seed": 1, "distinct": {"C_or_rule": {"detection": 0.9}}}],
            "logs": {"body": {"seeds": [
                {"seed": 1, "distinct": {"C": {"model_or_rule": {"detection": 0.8,
                                                                 "false_alarms": None}}}}]}},
        }
        self.assertEqual(ca.rule_values(results, "validation", None, "detection"), {1: 0.9})
        self.assertEqual(ca.rule_values(results, "logs", "body", "detection"), {1: 0.8})
        self.assertEqual(ca.rule_values(results, "logs", "body", "false_alarms"), {})


class RunMethodTest(unittest.TestCase):
    def test_method_effect_inside_one_run(self):
        results = {"validation": [
            {"seed": 1, "distinct": {"C": {"false_alarms": 0.010}},
             "request": {"C": {"false_alarms": 0.007}}},
            {"seed": 2, "distinct": {"C": {"false_alarms": 0.012}},
             "request": {"C": {"false_alarms": 0.008}}}]}
        b = ca.seed_values(results, "validation", None, "C", "false_alarms", "distinct")
        r = ca.seed_values(results, "validation", None, "C", "false_alarms", "request")
        p = ca.paired(b, r, fix=True)
        self.assertAlmostEqual(p["mean"], -0.0035)
        self.assertEqual(p["same_sign"], 2)


class VerdictTest(unittest.TestCase):
    def test_clear_needs_sign_and_size(self):
        self.assertEqual(ca.verdict([0.05, 0.04, 0.06, 0.05, -0.01], 0.02), "clear")
        self.assertEqual(ca.verdict([0.05, 0.04, -0.06, 0.05, -0.01], 0.02), "not measurable")

    def test_all_agree_but_below_spread_is_not_measurable(self):
        self.assertEqual(ca.verdict([0.01, 0.01, 0.02, 0.01, 0.01], 0.05), "not measurable")

    def test_zero_effect(self):
        self.assertEqual(ca.verdict([0.0, 0.0, 0.0], 0.01), "not measurable")

    def test_negative_effect(self):
        self.assertEqual(ca.verdict([-0.05, -0.04, -0.06, -0.05, -0.03], 0.02), "clear")


if __name__ == "__main__":
    unittest.main()
