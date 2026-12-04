"""Tests for step 1: the feature cache and the seed runner."""

import gzip
import json
import random
import tempfile
import unittest
from pathlib import Path

import numpy as np
from sklearn.linear_model import SGDClassifier

import evaluate_model as em
import feature_cache as fc
import model_features as mf
import seed_runs as sr
import train_model as tm

VALUES = ["shoes", "1' or 1=1--", "%253Cscript%253E", "&lt;b&gt;x", "a+b c", "/x/../../etc/passwd",
          "  ab  ", "", "x" * 5000, "€ ünïcödé", "\ud8cf broken", "${jndi:ldap://a/b}",
          "Mozilla/5.0 (Windows NT 10.0)", "sid=a8f3k2", "%u0041%u0042", "q=" + "%41" * 900]
LOCS = sorted(mf.LOCATIONS)
TYPES = ["sqli", "xss", "cmdi", "path-traversal", "ssti"]


def same(A, B):
    return (A.shape == B.shape
            and np.array_equal(np.asarray(A.indptr, np.int64), np.asarray(B.indptr, np.int64))
            and np.array_equal(A.indices.astype(np.int64), B.indices.astype(np.int64))
            and np.array_equal(A.data, B.data) and A.data.dtype == B.data.dtype)


def write_fields(path, n=240, seed=1):
    rng = random.Random(seed)
    rows = []
    for i in range(n):
        label = int(rng.random() < 0.3)
        rows.append({"location": rng.choice(LOCS), "value": rng.choice(VALUES) + str(i % 7),
                     "label": label, "attack_type": rng.choice(TYPES) if label else None,
                     "origin": "attack-value" if label else rng.choice(["openappsec", "swap"]),
                     "value_id": None, "count": rng.randint(1, 50)})
    with gzip.open(path, "wt", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    return rows


class FeatureCacheTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dir = Path(cls.tmp.name)
        cls.src = cls.dir / "train-fields.jsonl.gz"
        cls.rows = write_fields(cls.src)
        cls.pairs = [(r["location"], r["value"]) for r in cls.rows]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_rows_equal_transform(self):
        for norm, workers in ((1, 1), (2, 2)):
            folder = self.dir / f"c{norm}"
            fc.build(self.src, folder, norm, workers=workers, chunk=50)
            cache = fc.FeatureCache(folder, check_file=self.src)
            idx = np.random.default_rng(norm).permutation(len(self.pairs))[:150]
            for fv in (1, 2):
                A = cache.rows(idx, fv)
                B = mf.transform([self.pairs[i] for i in idx], norm, fv)
                self.assertTrue(same(A, B), (norm, fv))

    def test_columns(self):
        folder = self.dir / "meta"
        info = fc.build(self.src, folder, 2, workers=1, chunk=64)
        cache = fc.FeatureCache(folder)
        self.assertEqual(info["rows"], len(self.rows))
        c = cache.columns
        self.assertEqual(list(c["label"]), [r["label"] for r in self.rows])
        self.assertEqual(list(c["copies"]), [r["count"] for r in self.rows])
        self.assertEqual(list(c["strip_len"]), [len(r["value"].strip()) for r in self.rows])
        self.assertEqual([info["origins"][o] for o in c["origin"]], [r["origin"] for r in self.rows])
        self.assertEqual([info["attack_types"][t] for t in c["attack_type"]],
                         [r["attack_type"] for r in self.rows])

    def test_other_file_is_refused(self):
        folder = self.dir / "check"
        fc.build(self.src, folder, 2, workers=1)
        other = self.dir / "other.jsonl.gz"
        write_fields(other, n=20, seed=9)
        with self.assertRaises(ValueError):
            fc.FeatureCache(folder, check_file=other)

    def test_drop_columns(self):
        pairs = [("query", "%253Cb%253E"), ("cookie", "plain")]
        base = mf.N_HASH + len(mf.LOCATIONS)
        X = fc.drop_columns(mf.transform(pairs, feature_version=2), ["passes"], 2)
        self.assertEqual(sorted(set(X.indices[X.indices >= base] - base)), [3])
        X = fc.drop_columns(mf.transform(pairs, feature_version=2), ["length"], 2)
        self.assertNotIn(base + 3, set(X.indices))
        with self.assertRaises(ValueError):
            fc.drop_columns(mf.transform(pairs, feature_version=1), ["length"], 1)

    def test_delete_only_in_cache_dir(self):
        with self.assertRaises(SystemExit):
            fc.delete(self.dir)


class SeedRunTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.src = Path(cls.tmp.name) / "train-fields.jsonl.gz"
        cls.rows = write_fields(cls.src, n=400, seed=3)
        fc.build(cls.src, Path(cls.tmp.name) / "c", 2, workers=1, chunk=100)
        cls.cache = fc.FeatureCache(Path(cls.tmp.name) / "c")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def settings(self, **kw):
        s = dict(sr.PRESETS["v3"])
        s.update(kw)
        return s

    def test_training_rows_like_train_model(self):
        s = self.settings(exclude_origin=["swap"])
        rows, y, w, info = sr.training_rows(self.cache, s)
        keep = [i for i, r in enumerate(self.rows)
                if len(r["value"].strip()) >= 3 and r["origin"] != "swap"]
        self.assertEqual(list(rows), keep)
        yy = np.array([self.rows[i]["label"] for i in keep], dtype=np.int8)
        copies = np.array([self.rows[i]["count"] for i in keep], dtype=np.float64)
        attack = np.nonzero(yy == 1)[0]
        types = [self.rows[keep[i]]["attack_type"] for i in attack]
        factors = tm.type_cap_factors(types, np.ones(len(attack)), s["type_cap"])
        ww = tm.normal_weights(copies, yy, "sqrt")
        ww[attack] *= np.array([factors[t] for t in types])
        ww = tm.balance(ww, yy)
        self.assertTrue(np.array_equal(y, yy))
        self.assertTrue(np.array_equal(w, ww))
        self.assertGreater(info["excluded_by_origin"]["swap"], 0)

    def test_training_from_cache_equals_training_from_transform(self):
        s = self.settings(epochs=2)
        rows, y, w, _ = sr.training_rows(self.cache, s)
        model = sr.train_seed(self.cache, rows, y, w, s, seed=7, batch=64)
        pairs = [(self.rows[i]["location"], self.rows[i]["value"]) for i in rows]
        ref = SGDClassifier(loss="log_loss", alpha=s["alpha"], random_state=7)
        rng, order = random.Random(7), list(range(len(rows)))
        for _ in range(2):
            rng.shuffle(order)
            for i in range(0, len(order), 64):
                idx = order[i:i + 64]
                X = mf.transform([pairs[j] for j in idx], 2, 2)
                ref.partial_fit(X, y[idx], classes=[0, 1], sample_weight=w[idx])
        self.assertTrue(np.array_equal(model.coef_, ref.coef_))
        self.assertTrue(np.array_equal(model.intercept_, ref.intercept_))

    def test_quick_metrics_match_evaluate_model(self):
        rng = np.random.default_rng(5)
        n = 500
        labels = (rng.random(n) < 0.4).astype(np.int8)
        scores = rng.normal(size=n) + labels
        types = [tuple(rng.choice(["sqli", "xss"], size=int(rng.integers(0, 3)), replace=False))
                 if lab else () for lab in labels]
        rule = rng.random(n) < 0.05
        ref = em.metrics(labels, scores, types, [None] * n, 0.5, rule=list(rule))
        mine = sr.quick_metrics(labels, scores, 0.5, rule=rule, groups=sr.type_groups(labels, types))
        for k in sr.METRICS:
            self.assertEqual(ref[k], mine[k], k)
        self.assertEqual(ref["model_or_rule"], mine["model_or_rule"])
        self.assertEqual({k: v["detection"] for k, v in ref["per_attack_type"].items()},
                         mine["per_attack_type"])

    def test_stats(self):
        st = sr.stats([0.5, 0.7, None, 0.6])
        self.assertEqual((st["mean"], st["min"], st["max"], st["range"]), (0.6, 0.5, 0.7, 0.2))
        self.assertAlmostEqual(st["std"], 0.1)
        self.assertIsNone(sr.stats([None]))


if __name__ == "__main__":
    unittest.main()
