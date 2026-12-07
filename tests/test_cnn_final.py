"""Tests for scripts/cnn_final.py (the seed rule and the one-seed results) and the --cnn-run
thresholds of scripts/compare_openappsec.py. No model files are needed."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import cnn_final as cfin
import compare_openappsec as co
import model_features as mf


def row(seed, det, fa, t):
    c = {"detection": det, "false_alarms": fa}
    return {"seed": seed, "distinct": {"C": c, "B": c},
            "thresholds": {"distinct": {"C": t, "B": t}, "request": {"C": 0.0, "B": 0.0}}}


class SeedRuleTest(unittest.TestCase):
    def test_highest_detection(self):
        rows = [row(1, 0.9965, 0.0031, 0.36), row(2, 0.9952, 0.0019, 5.9), row(3, 0.9855, 0.0012, 6.1)]
        seed, table = cfin.choose_seed(rows)
        self.assertEqual(seed, 1)  # 0.13 points ahead: no tie
        self.assertEqual(table["median_threshold"], 5.9)
        self.assertEqual([x["tied_with_best"] for x in table["seeds"]], [True, False, False])

    def test_ties(self):
        # within 0.05 points: the lower false alarms win
        rows = [row(1, 0.9965, 0.0031, 0.36), row(2, 0.9961, 0.0019, 5.9), row(3, 0.9855, 0.0012, 6.1)]
        self.assertEqual(cfin.choose_seed(rows)[0], 2)
        # same false alarms: the threshold closest to the median (5.0)
        rows = [row(1, 0.9965, 0.002, 0.5), row(2, 0.9962, 0.002, 4.0), row(3, 0.98, 0.001, 5.0),
                row(4, 0.97, 0.001, 9.0), row(5, 0.97, 0.001, 8.0)]
        self.assertEqual(cfin.choose_seed(rows)[0], 2)
        # 0.06 points behind is not a tie
        rows = [row(1, 0.9965, 0.0031, 0.36), row(2, 0.9959, 0.0001, 5.9)]
        self.assertEqual(cfin.choose_seed(rows)[0], 1)

    def test_seed_results(self):
        res = {"main_method": "distinct", "validation": [{"seed": 1}, {"seed": 2}],
               "validation_path_rule": {"detection": 0.1},
               "atrdf": {"original": {"requests": {"normal": 3}, "seeds": [{"seed": 1}, {"seed": 2}]}}}
        out = cfin.seed_results(res, 2)
        self.assertEqual(out["validation"], [{"seed": 2}])
        self.assertEqual(out["atrdf"]["original"], {"requests": {"normal": 3}, "seeds": [{"seed": 2}]})
        self.assertEqual(out["validation_path_rule"], {"detection": 0.1})
        self.assertEqual(out["main_method"], "distinct")


class CnnRunTest(unittest.TestCase):
    def test_thresholds(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp) / "cnn-final"
            run.mkdir()
            man = {"seeds": [2026], "results": {"main_method": "distinct",
                                               "validation": [row(2026, 0.99, 0.003, 0.36)]}}
            (run / "manifest.json").write_text(json.dumps(man), encoding="utf-8")
            with mock.patch.object(mf, "MODEL_DIR", Path(tmp)):
                path, score_dir, th, name = co.cnn_thresholds("cnn-final")
                self.assertEqual(score_dir, "cnn-final-scores/seed-2026")
                self.assertEqual(th, {"B": 0.36, "C": 0.36})
                man["seeds"] = [2026, 2027]
                (run / "manifest.json").write_text(json.dumps(man), encoding="utf-8")
                with self.assertRaises(SystemExit):
                    co.cnn_thresholds("cnn-final")


if __name__ == "__main__":
    unittest.main()
