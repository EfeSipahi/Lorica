"""Tests for the bigger validation set (docs/model-results.md, "Bigger validation set"): the build
option --val-from-train / --test-from of build_training_set.py, and the site-balanced thresholds
of site_false_alarms.py."""

import json
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import numpy as np

import build_training_set as bts
import common_format as cf
import model_features as mf
import site_false_alarms as sfa
import train_model as tm
from test_step_b1 import _fixture


class ThresholdTest(unittest.TestCase):
    def test_equal_weights_is_threshold_at(self):
        rng = np.random.default_rng(1)
        for n in (1, 7, 99, 100, 101, 1500):
            s = rng.normal(size=n)
            s[: n // 5] = s[0]  # some ties
            self.assertEqual(sfa.weighted_threshold(s, np.ones(n)), tm.threshold_at(s), n)
            self.assertEqual(sfa.weighted_threshold(s, np.full(n, 0.3)), tm.threshold_at(s), n)

    def test_weighted(self):
        s = np.array([5.0, 4.0, 3.0, 2.0, 1.0])
        # 2% of the weight may be above: only the top score (weight 0.01 of 1.0)
        self.assertEqual(sfa.weighted_threshold(s, [0.01, 0.5, 0.29, 0.1, 0.1], 0.02), 4.0)
        self.assertEqual(sfa.weighted_threshold(s, [0.03, 0.5, 0.27, 0.1, 0.1], 0.02), 5.0)

    def test_each_site_counts_equally(self):
        # site a: 200 distinct values with low scores; site b: one value with a high score
        scores = np.r_[np.linspace(0, 1, 200), [9.0]]
        keys = np.arange(201)
        sites = ["a"] * 200 + ["b"]
        # distinct: 201 values, 2 may be above, so b and the top value of a are above
        self.assertEqual(tm.distinct_threshold(scores, keys), scores[198])
        # site-distinct: b has half of the weight, so nothing may be above
        self.assertEqual(sfa.site_distinct_threshold(scores, keys, sites), 9.0)
        self.assertEqual(sfa.site_request_threshold(scores, sites), 9.0)
        # with 200 equal sites the rule is the distinct rule again
        sites = [f"s{i}" for i in range(201)]
        self.assertEqual(sfa.site_distinct_threshold(scores, keys, sites), scores[198])

    def test_site_distinct_counts_a_value_once_per_site(self):
        scores = np.array([3.0, 3.0, 3.0, 1.0, 2.0])
        keys = np.array([7, 7, 7, 8, 9])
        sites = ["a", "a", "a", "a", "b"]
        # (a, 7): 3.0 weight 1/2, (a, 8): 1.0 weight 1/2, (b, 9): 2.0 weight 1
        self.assertEqual(sfa.site_distinct_threshold(scores, keys, sites, fpr=0.25), 2.0)
        self.assertEqual(sfa.site_distinct_threshold(scores, keys, sites, fpr=0.2), 3.0)

    def test_site_spread(self):
        s = sfa.site_spread(["a"] * 6 + ["b"] * 2 + ["c", "d"])
        self.assertEqual((s["false_alarms"], s["sites"]), (10, 4))
        self.assertAlmostEqual(s["top1_share"], 0.6)
        self.assertAlmostEqual(s["top3_share"], 0.9)
        self.assertEqual(sfa.site_spread([])["top1_share"], None)


class BuildVal30Test(unittest.TestCase):
    """--val-from-train moves train-split sites to validation; --test-from keeps the injected
    test byte for byte; the attack-value split does not change."""

    def test_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            fpath, vpath = _fixture(tmp)
            model_dir = tmp / "model"
            small = ["--eval-normal", "5", "--eval-attack", "3", "--eval-swap", "3"]

            def build(name, *extra):
                argv = ["build_training_set.py", "--name", name, *small, *extra]
                with mock.patch.object(bts, "LEGIT_FIELDS", fpath), \
                        mock.patch.object(bts, "VALUES", vpath), \
                        mock.patch.object(mf, "MODEL_DIR", model_dir), \
                        mock.patch.object(sys, "argv", argv), \
                        mock.patch("builtins.print"):
                    bts.main()
                return model_dir / name

            base = build("base")
            val30 = build("val30", "--val-from-train", "25", "--test-from", "base")
            m0 = json.loads((base / "manifest.json").read_text(encoding="utf-8"))
            m1 = json.loads((val30 / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual((base / "test-requests.jsonl.gz").read_bytes(),
                             (val30 / "test-requests.jsonl.gz").read_bytes())
            self.assertEqual(m0["sites"]["test"], m1["sites"]["test"])
            all_sites = {f"site-{k}.example" for k in range(60)}
            moved = set(m1["sites"]["val"]) - set(m0["sites"]["val"])
            self.assertTrue(moved)
            self.assertTrue(set(m0["sites"]["val"]) <= set(m1["sites"]["val"]))
            for site in all_sites:
                in_train0 = bts.split_of(site) == "train"
                self.assertEqual(site in moved, in_train0 and bts.moved_to_val(site, 25))
            info = m1["val_from_train"]
            self.assertEqual(info["moved_sites"], len(moved))
            self.assertEqual(info["test_copy"]["sha256"], cf.sha256_file(
                base / "test-requests.jsonl.gz"))
            # no training field of a moved site (the fixture puts the site number in the cookie)
            moved_k = {int(re.search(r"\d+", s).group()) for s in moved}
            for r in cf.read_jsonl(val30 / "train-fields.jsonl.gz"):
                if r["origin"] == "openappsec" and r["location"] == "cookie":
                    m = re.fullmatch(r"abc(\d+)x\d+yz", r["value"])
                    if m:
                        self.assertNotIn(int(m.group(1)), moved_k)
            val = list(cf.read_jsonl(val30 / "val-requests.jsonl.gz"))
            self.assertTrue({r["site"] for r in val} <= set(m1["sites"]["val"]))
            # the attack values keep their split
            values = {v["value_id"]: v["value"] for v in cf.read_jsonl(vpath)}
            for r in val:
                if r["kind"] == "attack":
                    self.assertEqual(bts.split_of(bts.skeleton(values[r["value_id"]])), "val")
            # a changed source file is refused
            with open(base / "test-requests.jsonl.gz", "ab") as f:
                f.write(b"x")
            with self.assertRaises(SystemExit):
                build("val30-bad", "--val-from-train", "25", "--test-from", "base")

    def test_versions(self):
        v, v5 = bts.VERSIONS["v5-val30"], bts.VERSIONS["v5"]
        new = ("name", "val_from_train", "test_from", "eval_normal", "eval_attack", "eval_swap")
        self.assertEqual({k: v[k] for k in v if k not in new},
                         {k: v5[k] for k in v5 if k != "name"})
        self.assertEqual(v["test_from"], v5["name"])
        self.assertNotIn("val_from_train", bts.VERSIONS["v5"])


if __name__ == "__main__":
    unittest.main()
