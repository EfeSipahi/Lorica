"""Tests for the baseline-v3 changes: features, base64, path rule, thresholds, weights, rows."""

import base64
import math
import random
import unittest

import numpy as np

import build_training_set as bts
import evaluate_model as em
import model_features as mf
import path_rules as pr
import train_model as tm


class FeatureVersionTest(unittest.TestCase):
    def test_version_1_is_unchanged(self):
        pairs = [("query", "1' or 1=1--"), ("cookie", "%253Cb%253E")]
        X = mf.transform(pairs, feature_version=1)
        self.assertEqual(X.shape[1], mf.N_HASH + len(mf.LOCATIONS))
        self.assertEqual((X != mf.transform(pairs)).nnz, 0)  # the default is version 1

    def test_version_2_adds_passes_and_length(self):
        pairs = [("query", "plain"), ("query", "%3Cb%3E"), ("query", "%253Cb%253E")]
        X = mf.transform(pairs, feature_version=2).toarray()
        base = mf.N_HASH + len(mf.LOCATIONS)
        self.assertEqual(X.shape[1], mf.n_columns(2))
        self.assertEqual(X.shape[1], base + 4)
        self.assertEqual(list(X[0, base:base + 3]), [1, 0, 0])  # no extra decoding
        self.assertEqual(list(X[1, base:base + 3]), [0, 1, 0])
        self.assertEqual(list(X[2, base:base + 3]), [0, 0, 1])  # two extra passes
        self.assertAlmostEqual(X[0, base + 3], math.log1p(5) / 8, places=6)
        # the n-gram and location columns are the same as in version 1
        X1 = mf.transform(pairs, feature_version=1).toarray()
        self.assertTrue(np.array_equal(X[:, :base], X1))

    def test_normalize_passes(self):
        self.assertEqual(mf.normalize_passes("abc"), ("abc", 0))
        self.assertEqual(mf.normalize_passes("%253Cb%253E"), ("<b>", 2))
        self.assertEqual(mf.normalize_passes("&lt;b&gt;"), ("<b>", 1))
        self.assertEqual(mf.normalize("%253Cb%253E"), "<b>")

    def test_parallel_transform_version_2(self):
        pairs = [("query", f"value {i} <b>") for i in range(5000)]
        with mf.ParallelTransform(2, feature_version=2) as pt:
            self.assertEqual((pt(pairs) != mf.transform(pairs, feature_version=2)).nnz, 0)

    def test_unknown_version(self):
        with self.assertRaises(ValueError):
            mf.transform([("query", "a")], feature_version=7)


class Base64Test(unittest.TestCase):
    def test_json_in_a_token(self):
        token = base64.b64encode(b'{"user":"admin","role":"x"}').decode()
        self.assertEqual(mf.base64_text(token), '{"user":"admin","role":"x"}')
        self.assertEqual(mf.base64_text("jwt " + token.rstrip("=") + ".sig"),
                         '{"user":"admin","role":"x"}')

    def test_url_safe_alphabet(self):
        token = base64.urlsafe_b64encode(b"<script>alert(1)</script>??>>").decode()
        self.assertIn("_", token + "_")  # the test text gives - or _ characters
        self.assertEqual(mf.base64_text(token), "<script>alert(1)</script>??>>")

    def test_words_from_binary_data(self):
        blob = b"\x80\x04\x95\x1d\x00\x8c\x05posix\x94\x8c\x06system\x94\x93\x8c\x0bcurl x.sh\x94"
        text = mf.base64_text(base64.b64encode(blob).decode())
        self.assertIn("system", text)
        self.assertIn("curl x.sh", text)

    def test_no_text(self):
        self.assertIsNone(mf.base64_text("short"))

    def test_base64_tokens_fixed_order(self):
        # Five tokens of the same length: the three first in text order are used, in that order,
        # in every process (a set of strings has no fixed order).
        words = ("select_from_users1", "union_all_select_2", "cat_etc_passwd_333",
                 "script_alert_44444", "normal_text_here55")
        tokens = {base64.b64encode(w.encode()).decode(): w for w in words}
        expected = " ".join(tokens[k] for k in sorted(tokens)[:mf.B64_MAX_TOKENS])
        self.assertEqual(mf.base64_text(" ".join(tokens)), expected)
        self.assertIsNone(mf.base64_text("4e66155bc1d254a9b3d2a891b65877a7"))  # hex id
        self.assertIsNone(mf.base64_text("12345678901234567890"))
        self.assertIsNone(mf.base64_text("/wp-content/themes_twenty"))  # mixed alphabets
        rnd = random.Random(1)
        self.assertIsNone(mf.base64_text(base64.b64encode(
            bytes(rnd.choice(range(128, 256)) for _ in range(48))).decode()))


class PathRuleTest(unittest.TestCase):
    def test_sensitive_paths(self):
        for path in ("/.env", "/app/.env.production", "/.git/config", "/.svn/entries",
                     "/wp-config.php.bak", "/.DS_Store", "/server-status", "/backup.sql",
                     "/.aws/credentials", "/id_rsa", "/phpinfo.php", "/%2e%65nv",
                     "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"):
            self.assertIsNotNone(pr.match(path), path)

    def test_normal_paths(self):
        for path in ("/", "/static/app.js", "/environment", "/.well-known/assetlinks.json",
                     "/api/v1/env-settings", "/products/old-town", "/blog/git-tips",
                     "/images/a.png"):
            self.assertIsNone(pr.match(path), path)

    def test_request_match_uses_only_the_path(self):
        self.assertEqual(pr.request_match([["path", None, "/.git/HEAD"], ["query", "f", "x"]]), "vcs")
        self.assertIsNone(pr.request_match([["path", None, "/"], ["query", "f", "/.env"]]))


class FieldTableTest(unittest.TestCase):
    class Length:  # score = number of non-zero features
        def decision_function(self, X):
            return np.diff(X.indptr).astype(float)

    def test_same_pair_is_scored_once(self):
        reqs = [[["query", "q", "abcdef"]], [["query", "x", "abcdef"], ["cookie", "c", "abcdef"]]]
        table = tm.FieldTable(reqs)
        self.assertEqual(len(table.pairs), 2)  # (query, abcdef) and (cookie, abcdef)
        self.assertEqual(len(table.pid), 3)

    def test_base64_text_is_one_more_value(self):
        token = base64.b64encode(b"<script>alert(document.cookie)</script>").decode()
        reqs = [[["cookie", "c", token]]]
        plain = tm.score_requests(self.Length(), mf.transform, reqs)[0]["C"][0]
        both, top, _ = tm.score_requests(self.Length(), mf.transform, reqs, decode_base64=True)
        self.assertGreaterEqual(both["C"][0], plain)
        self.assertEqual(len(tm.FieldTable(reqs, decode_base64=True).pairs), 2)

    def test_equal_scores_later_field_wins(self):
        class Fixed:
            def decision_function(self, X):
                return np.ones(X.shape[0])
        reqs = [[["query", "a", "first", 0], ["query", "b", "second", 1]]]
        _, top, _ = tm.score_requests(Fixed(), mf.transform, reqs)
        self.assertEqual(top["C"][0], ("query", 1, "second"))

    def test_top_keys_use_the_normalized_value(self):
        reqs = [[["query", "q", "ABC%20d"]], [["query", "q", "abc d"]], [["cookie", "c", "/"]]]
        table = tm.FieldTable(reqs, min_chars=3)
        s = table.pair_scores([self.Length()], mf.transform)[0]
        _, top = table.request_scores(s)
        keys = table.top_keys(top["C"])
        self.assertEqual(keys[0], keys[1])
        self.assertEqual(keys[2], -1)  # no scored field


class ThresholdTest(unittest.TestCase):
    def test_distinct_threshold_counts_a_value_once(self):
        # 300 requests share one value with score 5; 100 other values score 0..99 (as -1..-100)
        scores = [5.0] * 300 + [-float(i) for i in range(1, 101)]
        keys = [0] * 300 + list(range(1, 101))
        self.assertEqual(tm.threshold_at(scores), 5.0)  # the common value sets it
        self.assertEqual(tm.distinct_threshold(scores, keys), -1.0)

    def test_set_thresholds_methods(self):
        best = {o: np.array([3.0, 3.0, 3.0, 1.0]) for o in mf.HEADER_OPTIONS}
        keys = {o: np.array([7, 7, 7, 8]) for o in mf.HEADER_OPTIONS}
        normal = np.ones(4, dtype=bool)
        self.assertEqual(tm.set_thresholds(best, keys, normal, "request", fpr=0.25)["C"], 3.0)
        self.assertEqual(tm.set_thresholds(best, keys, normal, "distinct", fpr=0.5)["C"], 1.0)
        with self.assertRaises(ValueError):
            tm.set_thresholds(best, keys, normal, "other")


class WeightTest(unittest.TestCase):
    def test_type_cap(self):
        types = ["pt"] * 60 + ["sqli"] * 30 + ["xss"] * 10
        f = tm.type_cap_factors(types, np.ones(100), 0.5)
        share = {t: n * f[t] / 100 for t, n in (("pt", 60), ("sqli", 30), ("xss", 10))}
        self.assertAlmostEqual(share["pt"], 0.5)
        self.assertAlmostEqual(sum(share.values()), 1.0)
        self.assertAlmostEqual(share["sqli"] / share["xss"], 3.0)  # the others keep their ratio

    def test_type_cap_more_rounds(self):
        types = ["a"] * 50 + ["b"] * 40 + ["c"] * 6 + ["d"] * 4
        f = tm.type_cap_factors(types, np.ones(100), 0.3)
        share = {t: types.count(t) * f[t] / 100 for t in "abcd"}
        self.assertAlmostEqual(share["a"], 0.3)
        self.assertAlmostEqual(share["b"], 0.3)
        self.assertAlmostEqual(sum(share.values()), 1.0)
        self.assertLessEqual(max(share.values()), 0.3 + 1e-9)

    def test_no_cap(self):
        self.assertEqual(tm.type_cap_factors(["a", "b", "a"], np.ones(3), 0), {"a": 1.0, "b": 1.0})
        with self.assertRaises(ValueError):
            tm.type_cap_factors(["a", "b", "c"], np.ones(3), 0.2)

    def test_normal_weights_and_balance(self):
        labels = np.array([0, 0, 1, 1, 1], dtype=np.int8)
        copies = np.array([1.0, 100.0, 1.0, 1.0, 1.0])
        self.assertAlmostEqual(tm.normal_weights(copies, labels, "log")[1], 1 + math.log(100))
        self.assertAlmostEqual(tm.normal_weights(copies, labels, "sqrt")[1], 10.0)
        self.assertEqual(list(tm.normal_weights(copies, labels, "none")), [1.0] * 5)
        w = tm.balance(tm.normal_weights(copies, labels, "sqrt"), labels)
        self.assertAlmostEqual(w[labels == 0].sum(), 2.5)
        self.assertAlmostEqual(w[labels == 1].sum(), 2.5)


class GridChoiceTest(unittest.TestCase):
    @staticmethod
    def row(fa, swap, same_detection, auc=0.99):
        return {"C": {"false_alarms": fa, "swap_false_alarms": swap, "detection": 0.99},
                "request_method_C": {"detection": same_detection, "roc_auc": auc}}

    def test_same_false_alarms_decide(self):
        loose = self.row(0.019, 0.01, 0.95)  # high detection at its own threshold does not count
        tight = self.row(0.004, 0.004, 0.97)
        self.assertGreater(tm.choice_key(tight), tm.choice_key(loose))

    def test_too_many_false_alarms_lose(self):
        self.assertGreater(tm.choice_key(self.row(0.01, 0.01, 0.90)),
                           tm.choice_key(self.row(0.03, 0.01, 0.99)))
        self.assertGreater(tm.choice_key(self.row(0.01, 0.01, 0.90)),
                           tm.choice_key(self.row(0.01, 0.025, 0.99)))


class TrainingRowsTest(unittest.TestCase):
    def test_request_urls(self):
        fields = [["referer-host", None, "shop.com"], ["referer-path", None, "/a/b"],
                  ["cookie", "u", "http://www.example.com"], ["query", "q", "shoes"],
                  ["header", "Origin", "https://shop.com"]]
        self.assertEqual(sorted(bts.request_urls(fields)),
                         ["http://www.example.com", "https://shop.com", "https://shop.com/a/b"])

    def test_swap_value_path_uses_another_site(self):
        rng = random.Random(1)
        pool = [("site-a", "path", "/x/summer-sale")]
        dirs = [("site-a", "/a/"), ("site-b", "/shop/")]
        for _ in range(20):
            self.assertEqual(bts.swap_value(rng, "path", pool, dirs), "/shop/summer-sale")
        self.assertEqual(bts.swap_value(rng, "query", [("s", "cookie", "abc")], dirs), "abc")
        self.assertIsNone(bts.swap_value(rng, "path", pool, [("site-a", "/a/")]))


class BundleSettingsTest(unittest.TestCase):
    def test_old_model_files(self):
        self.assertEqual(em.bundle_settings({}), {"min_chars": 0, "norm_version": 1,
                                                  "feature_version": 1, "decode_base64": False})
        v2 = {"min_chars": 3, "norm_version": 2}
        self.assertEqual(em.bundle_settings(v2)["feature_version"], 1)
        self.assertFalse(em.bundle_settings(v2)["decode_base64"])

    def test_rule_metrics(self):
        res = em.metrics([0, 0, 1, 1], [0.0, 5.0, 5.0, 0.0], [(), (), ("x",), ("y",)],
                         [None] * 4, 1.0, rule=[False, False, False, True])
        self.assertEqual(res["path_rule"], {"detection": 0.5, "false_alarms": 0.0})
        self.assertEqual(res["model_or_rule"], {"detection": 1.0, "false_alarms": 0.5})


if __name__ == "__main__":
    unittest.main()
