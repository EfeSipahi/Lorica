"""Tests for the model steps: features, injection and thresholds."""

import random
import tempfile
import unittest
from pathlib import Path

import numpy as np

import build_training_set as bts
import model_features as mf
import train_model as tm


class NormalizeTest(unittest.TestCase):
    def test_two_more_decoding_passes(self):
        self.assertEqual(mf.normalize("%253Cscript%253E"), "<script>")
        self.assertEqual(mf.normalize("%25253Cb%25253E"), "%3cb%3e")  # only two more passes

    def test_html_entities_and_iis_encoding(self):
        self.assertEqual(mf.normalize("&lt;IMG src=x&gt;"), "<img src=x>")
        self.assertEqual(mf.normalize("%u003Cb%u003E"), "<b>")

    def test_lower_case_and_white_space(self):
        self.assertEqual(mf.normalize("UNION\t\n SELECT"), "union select")

    def test_long_value_keeps_head_and_tail(self):
        text = mf.normalize("a" * 3000 + "<script>")
        self.assertEqual(len(text), mf.MAX_CHARS)
        self.assertTrue(text.endswith("<script>"))

    def test_lone_surrogates_are_replaced(self):
        self.assertEqual(mf.normalize("a\ud8cfb"), "a�b")
        self.assertEqual(mf.normalize("%uD8CF"), "�")
        mf.transform([("body-json", "\ud8cf")])  # must not raise

    def test_plus_is_a_space_in_version_2(self):
        self.assertEqual(mf.normalize("x%29+UNION+ALL+select+NULL+--+"), "x) union all select null -- ")
        self.assertEqual(mf.normalize("a+b", version=1), "a+b")

    def test_plain_value_is_not_changed(self):
        self.assertEqual(mf.normalize("100% sure"), "100% sure")


class HeaderOptionTest(unittest.TestCase):
    def test_option_a_only_user_agent(self):
        self.assertTrue(mf.scored("header", "User-Agent", "A"))
        self.assertFalse(mf.scored("header", "X-Forwarded-For", "A"))
        self.assertTrue(mf.scored("cookie", "sid", "A"))
        self.assertTrue(mf.scored("referer-query", "q", "A"))

    def test_option_c_scores_every_header(self):
        self.assertTrue(mf.scored("header", "Accept-Encoding", "C"))
        self.assertTrue(mf.scored("header", "Sec-Fetch-Dest", "C"))

    def test_option_b_skips_fixed_headers(self):
        self.assertTrue(mf.scored("header", "X-Forwarded-For", "B"))
        self.assertFalse(mf.scored("header", "Accept-Encoding", "B"))
        self.assertFalse(mf.scored("header", "sec-ch-ua", "B"))
        self.assertFalse(mf.scored("header", "Sec-Fetch-Mode", "B"))


class TransformTest(unittest.TestCase):
    def test_shape_and_location_column(self):
        X = mf.transform([("query", "1' or 1=1--"), ("cookie", "abc")])
        self.assertEqual(X.shape, (2, mf.N_HASH + len(mf.LOCATIONS)))
        self.assertEqual(X[0, mf.N_HASH + mf.LOCATION_INDEX["query"]], 1.0)
        self.assertEqual(X[1, mf.N_HASH + mf.LOCATION_INDEX["cookie"]], 1.0)

    def test_parallel_gives_same_matrix(self):
        pairs = [("query", f"value {i} <b>") for i in range(5000)]
        with mf.ParallelTransform(2) as pt:
            self.assertEqual((pt(pairs) != mf.transform(pairs)).nnz, 0)

    def test_model_dir_guard(self):
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(SystemExit):
            mf.prepare_model_dir(Path(tmp), force=True)


class InjectionTest(unittest.TestCase):
    FIELDS = [["path", None, "/shop/item.php"], ["query", "id", "7"], ["query", "q", "shoes"],
              ["cookie", "sid", "abc"], ["header", "User-Agent", "Mozilla/5.0"],
              ["body-form", "user", "bob"]]

    def test_replace_keeps_other_fields(self):
        new, info = bts.place(self.FIELDS, "query", "' OR 1=1--", random.Random(1))
        self.assertEqual(info["mode"], "replace")
        self.assertEqual(len(new), len(self.FIELDS))
        self.assertEqual(sum(f[2] == "' OR 1=1--" for f in new), 1)
        self.assertEqual(self.FIELDS[1][2], "7")  # the input is not changed

    def test_missing_location_adds_query_parameter(self):
        new, info = bts.place(self.FIELDS, "body-json", "<b>", random.Random(1), new_name="q2")
        self.assertEqual(info, {"location": "query", "name": "q2", "mode": "add"})
        self.assertEqual(new[-1], ["query", "q2", "<b>"])

    def test_path_keeps_folder(self):
        new, _ = bts.place(self.FIELDS, "path", "../../etc/passwd", random.Random(1))
        self.assertEqual(new[0][2], "/shop/../../etc/passwd")

    def test_body_raw_replaces_body_fields(self):
        new, info = bts.place(self.FIELDS, "body-raw", "<!DOCTYPE x>", random.Random(1))
        self.assertEqual(info["mode"], "replace-body")
        self.assertEqual([f for f in new if f[0].startswith("body-")],
                         [["body-raw", None, "<!DOCTYPE x>"]])

    def test_header_replace_or_add(self):
        _, info = bts.place(self.FIELDS, "header", "${jndi:x}", random.Random(1),
                            header_name="user-agent")
        self.assertEqual(info["mode"], "replace")
        new, info = bts.place(self.FIELDS, "header", "${jndi:x}", random.Random(1),
                              header_name="X-Api-Version")
        self.assertEqual((info["mode"], new[-1]), ("add", ["header", "X-Api-Version", "${jndi:x}"]))

    def test_bare_path_goes_only_into_parameters(self):
        rng = random.Random(3)
        locs = {bts.location_for(rng, "path-traversal", ["bare-path"]) for _ in range(300)}
        self.assertEqual(locs, {"query", "body-form", "body-json"})


class SplitTest(unittest.TestCase):
    def test_skeleton_joins_near_copies(self):
        self.assertEqual(bts.skeleton("UNION  SELECT 1,2"), bts.skeleton("union select 3,44"))

    def test_split_is_stable(self):
        self.assertEqual(bts.split_of("browsing_2024_4shared"), bts.split_of("browsing_2024_4shared"))
        shares = [bts.split_of(f"site{i}") for i in range(5000)]
        self.assertAlmostEqual(shares.count("train") / 5000, 0.8, delta=0.03)

    def test_training_fields_caps(self):
        fields = [["cookie", f"c{i}", str(i)] for i in range(10)]
        fields += [["header", "Accept", "*/*"], ["header", "User-Agent", "ua"]]
        out = bts.train_normal_fields(fields, random.Random(1), max_cookies=4, max_json=20,
                                      headers="B")
        self.assertEqual(sum(loc == "cookie" for loc, _ in out), 4)
        self.assertIn(("header", "ua"), out)
        self.assertNotIn(("header", "*/*"), out)
        out = bts.train_normal_fields(fields, random.Random(1), max_cookies=4, max_json=20)
        self.assertIn(("header", "*/*"), out)  # option C (the default) keeps fixed headers


class ShortValueTest(unittest.TestCase):
    def test_min_chars(self):
        self.assertTrue(tm.short("/", 3))
        self.assertTrue(tm.short(" = ", 3))
        self.assertFalse(tm.short("/et", 3))
        self.assertFalse(tm.short("/", 0))  # v1: every value is scored

    def test_short_fields_are_not_scored(self):
        class Fixed:  # a model that gives every field the score 1
            def decision_function(self, X):
                return np.ones(X.shape[0])
        reqs = [[["cookie", "a", "/"]], [["cookie", "a", "/"], ["query", "q", "abc"]]]
        best, _, _ = tm.score_requests(Fixed(), mf.transform, reqs, min_chars=3)
        self.assertEqual(best["B"][0], tm.NO_FIELD)
        self.assertEqual(best["B"][1], 1.0)


class ScoreRequestsTest(unittest.TestCase):
    class Length:  # a model whose score is the number of non-zero features
        def decision_function(self, X):
            return np.diff(X.indptr).astype(float)

    def test_options_top_field_and_attack_scores(self):
        req = [["query", "q", "ab cd", 0],
               ["header", "Accept-Encoding", "gzip, deflate, br${jndi:ldap://x}", 1],
               ["header", "User-Agent", "Mozilla", 0]]
        best, top, attack = tm.score_requests(self.Length(), mf.transform, [req])
        self.assertLess(best["A"][0], best["C"][0])  # A and B do not score Accept-Encoding
        self.assertEqual(best["A"][0], best["B"][0])
        self.assertEqual(top["C"][0], ("header", 1, "gzip, deflate, br${jndi:ldap://x}"))
        self.assertEqual(len(attack[0]), 1)


class ThresholdTest(unittest.TestCase):
    def test_one_percent(self):
        normal = np.arange(1000, dtype=float)
        t = tm.threshold_at(normal)
        self.assertEqual(int((normal > t).sum()), 10)

    def test_ties_give_fewer_alarms(self):
        t = tm.threshold_at(np.zeros(500))
        self.assertEqual(int((np.zeros(500) > t).sum()), 0)


if __name__ == "__main__":
    unittest.main()
