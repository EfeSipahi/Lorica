"""Tests for scripts/combine_scores.py (the combinations, the paired effect and the decision
rule). No model files are needed."""

import sys
import unittest
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import combine_scores as cs  # noqa: E402
import train_model as tm  # noqa: E402


class CombinationTest(unittest.TestCase):
    def test_field_scores(self):
        s4, sc = np.array([0.0, 2.0, -tm.NO_FIELD]), np.array([0.0, -2.0, 1.0])
        f = cs.field_scores(s4, sc)
        self.assertEqual(sorted(f), sorted(cs.FIELD_COMBOS))
        np.testing.assert_allclose(f["mean_prob"][:2], [0.5, 0.5])
        np.testing.assert_allclose(f["mean_logit"][:2], [0.0, 0.0])
        self.assertIs(f["v4"], s4)
        self.assertIs(f["cnn"], sc)

    def test_mean_prob_is_max_over_fields(self):
        requests = [[["query", "a", "abcd"], ["query", "b", "efgh"]]]
        table = tm.FieldTable(requests, min_chars=3)
        f = cs.field_scores(np.array([3.0, -1.0]), np.array([-3.0, 2.0]))
        best, _ = table.request_scores(f["mean_prob"])
        # field 1: (0.953 + 0.047) / 2 = 0.5; field 2: (0.269 + 0.881) / 2 = 0.575
        self.assertAlmostEqual(best["C"][0], 0.575, places=3)

    def test_request_combos(self):
        best4 = np.array([2.0, 2.0, 0.5, tm.NO_FIELD])
        bestc = np.array([1.0, -1.0, 3.0, tm.NO_FIELD])
        r = cs.request_combos(best4, bestc, t4=1.0, tc=0.0)
        self.assertEqual(list(r["and"][:3] > 0), [True, False, False])  # alarm only when both
        np.testing.assert_allclose(r["and"][:3], [1.0, -1.0, -0.5])
        self.assertEqual(r["and"][3], tm.NO_FIELD)
        self.assertEqual(r["mean_request"][3], tm.NO_FIELD)
        self.assertAlmostEqual(r["mean_request"][1], 0.575, places=3)  # (0.881 + 0.269) / 2

    def test_pair_keys(self):
        k = cs.pair_keys(np.array([1, 1, 2, 1]), np.array([5, 6, 5, 5]))
        self.assertEqual(list(k), [0, 1, 2, 0])


class DecisionTest(unittest.TestCase):
    def test_effect_strict_rule(self):
        base = {2026: 0.90, 2027: 0.91, 2028: 0.92}
        e = cs.effect(base, {2026: 0.95, 2027: 0.96, 2028: 0.97}, spread=0.02)
        self.assertEqual(e["verdict"], "clear")
        self.assertAlmostEqual(e["mean"], 0.05)
        e = cs.effect(base, {2026: 0.95, 2027: 0.96, 2028: 0.91}, spread=0.02)
        self.assertEqual(e["verdict"], "not measurable")  # one seed against the sign
        e = cs.effect(base, {2026: 0.93, 2027: 0.94, 2028: 0.95}, spread=0.04)
        self.assertEqual(e["verdict"], "not measurable")  # not larger than the spread
        self.assertIsNone(cs.effect(base, {2030: 1.0}, spread=0.0))

    def test_decide(self):
        def eff(mean, verdict):
            return {"mean": mean, "verdict": verdict}

        effects = {
            "a": {"validation": {"detection": eff(0.01, "clear"), "false_alarms": eff(0.0, "")},
                  "injected-test": {"detection": eff(0.0, ""), "false_alarms": eff(0.001, "")}},
            "b": {"validation": {"detection": eff(0.02, "clear")},
                  "injected-test": {"false_alarms": eff(0.002, "clear")}},  # clearly worse
            "c": {"validation": {"detection": eff(0.01, "clear")},
                  "injected-test": {"false_alarms": eff(-0.001, "clear")}},  # better: kept
        }
        means = {"a": {"validation": {"detection": 0.99}, "injected-test": {"false_alarms": 0.004}},
                 "b": {"validation": {"detection": 0.995}, "injected-test": {"false_alarms": 0.009}},
                 "c": {"validation": {"detection": 0.99}, "injected-test": {"false_alarms": 0.003}}}
        d = cs.decide(effects, means)
        self.assertEqual(d["rejected"], {"b": ["injected-test false_alarms"]})
        self.assertEqual(d["kept"], ["c", "a"])  # same validation detection: fewer false alarms
        self.assertEqual(d["chosen"], "c")
        self.assertIsNone(cs.decide({"b": effects["b"]}, means)["chosen"])

    def test_effect_one_against_rule(self):
        base = {s: 0.90 + 0.001 * i for i, s in enumerate(range(2026, 2031))}
        run = {2026: 0.95, 2027: 0.96, 2028: 0.97, 2029: 0.98, 2030: 0.89}  # one seed against
        self.assertEqual(cs.effect(base, run, spread=0.004)["verdict"], "not measurable")
        e = cs.effect(base, run, spread=0.004, rule="one-against")
        self.assertEqual((e["verdict"], e["same_sign"]), ("clear", 4))
        run[2029] = 0.88  # two seeds against
        self.assertEqual(cs.effect(base, run, 0.004, "one-against")["verdict"], "not measurable")

    def test_decide_injected_guard(self):
        effects = {"cnn": {"validation": {"false_alarms": {"mean": 0.01, "verdict": "clear"}},
                           "injected-test": {"false_alarms": {"mean": 0.0, "verdict": ""}}}}
        means = {"cnn": {"validation": {"detection": 0.99}, "injected-test": {"false_alarms": 0}}}
        self.assertEqual(cs.decide(effects, means)["rejected"], {"cnn": ["validation false_alarms"]})
        self.assertEqual(cs.decide(effects, means, cs.GUARDS["injected"])["chosen"], "cnn")


if __name__ == "__main__":
    unittest.main()
