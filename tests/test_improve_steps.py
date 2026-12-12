"""Tests for the pure parts of improvement steps 1 and 2 (error analysis, shape threshold key)."""

import random
import unittest

import numpy as np

import error_analysis as ea
import threshold_shape as ts


class ShapeKeyTest(unittest.TestCase):
    def test_digit_runs_become_one_zero(self):
        self.assertEqual(ts.shape("is{$b$6/optimized/360546_fpx.tif}"),
                         "is{$b$0/optimized/0_fpx.tif}")
        self.assertEqual(ts.shape("<=462"), "<=0")
        self.assertEqual(ts.shape("abc"), "abc")

    def test_per_key_max(self):
        scores = np.array([1.0, 5.0, 2.0, 3.0, -1.0])
        keys = np.array([0, 0, 1, 1, 2])
        self.assertEqual(sorted(ts.per_key_max(scores, keys).tolist()), [-1.0, 3.0, 5.0])
        self.assertEqual(len(ts.per_key_max(np.empty(0), np.empty(0, dtype=np.int64))), 0)

    def test_near_copies_count_once(self):
        # 100 near-copies at a high score and 100 other values: with "distinct" the copies fill
        # the 1% line; with "shape" they are one key and the threshold is lower.
        scores = np.r_[np.full(100, 6.0), np.linspace(-5, 0, 100)]
        distinct = np.arange(200)
        shaped = np.r_[np.zeros(100, dtype=np.int64), np.arange(1, 101)]
        self.assertEqual(ts.threshold("distinct", scores, distinct), 6.0)
        self.assertLess(ts.threshold("shape", scores, shaped), 6.0)

    def test_half_is_stable(self):
        self.assertEqual(ts.half_of("site-a"), ts.half_of("site-a"))
        self.assertIn(ts.half_of("site-b"), (0, 1))


class ErrorAnalysisTest(unittest.TestCase):
    def test_groups(self):
        self.assertEqual(ea.group_of([("query", "id", "1' or '1'='1", 1)], 2), "sql")
        self.assertEqual(ea.group_of([("query", "q", "<script>alert(1)</script>", 1)], 2), "xss")
        self.assertEqual(ea.group_of([("path", None, "/../../etc/passwd", None)], 2), "traversal")
        self.assertEqual(ea.group_of([("query", "a", "x;cat /etc/hosts", 1)], 2), "cmd")
        self.assertEqual(ea.group_of([("query", "tel", "12a45", 1)], 2), "plain")
        self.assertEqual(ea.group_of([], 2), "no fields")

    def test_plain_headers_are_skipped_without_labels(self):
        fields = [("header", "User-Agent", "Mozilla/5.0 (X11; Linux)", None),
                  ("query", "tel", "555", None)]
        self.assertEqual(ea.group_of(fields, 2), "plain")

    def test_sample_is_seeded_and_bounded(self):
        a, b = ea.Sample(3, random.Random(1)), ea.Sample(3, random.Random(1))
        for i in range(50):
            a.add(i)
            b.add(i)
        self.assertEqual(a.items, b.items)
        self.assertEqual(len(a.items), 3)
        self.assertEqual(a.n, 50)



class DeserStrictTest(unittest.TestCase):
    @staticmethod
    def stream(*names):
        import base64
        b = b"\xac\xed\x00\x05\x73"
        for n in names:
            b += b"\x72\x00" + bytes([len(n)]) + n.encode() + b"\x00" * 8 + b"\x02\x00\x00\x78"
        return base64.b64encode(b + b"\x70").decode()

    def test_class_names(self):
        import base64
        import deser_strict as dz
        raw = base64.b64decode(self.stream("java.util.HashMap", "org.example.Gadget"))
        self.assertEqual(dz.java_classes(raw), ["java.util.HashMap", "org.example.Gadget"])

    def test_plain_data_clears_only_plain_streams(self):
        import deser_strict as dz
        self.assertEqual(dz.field_verdicts(self.stream("java.util.HashMap", "java.lang.String"))[:2],
                         (True, False))
        self.assertEqual(dz.field_verdicts(self.stream("java.util.HashMap", "java.net.URL"))[:2],
                         (True, True))
        self.assertEqual(dz.field_verdicts("hello world")[:2], (False, False))


class SiteProfileTest(unittest.TestCase):
    def test_stage2_lowers_only_known_shapes(self):
        import collections
        import site_profile as sp
        prof = collections.Counter({("s", "query", "id=0"): 5, ("s", "cookie", "x"): 1})
        alarm_sets = [None, {("s", "query", "id=0")}, {("s", "query", "id=0"), ("s", "cookie", "x")},
                      {("t", "query", "id=0")}]
        self.assertEqual(sp.stage2(alarm_sets, prof, 3), [False, False, True, True])
        self.assertEqual(sp.stage2(alarm_sets, prof, 1), [False, False, False, True])

    def test_learn_counts_requests(self):
        import site_profile as sp
        prof = sp.learn([{("s", "q", "a")}, {("s", "q", "a"), ("s", "q", "b")}])
        self.assertEqual(prof[("s", "q", "a")], 2)
        self.assertEqual(prof[("s", "q", "b")], 1)


class SiteProfileFinalTest(unittest.TestCase):
    """The final site profile component (site_profile_final.py) and the M2x mechanism."""

    T = 1.0

    def req(self, value="abc", score=1.5, rule=False, name="id", template="/p"):
        import site_profile_final as spf
        f = spf.Field("query", name, value, score)
        return spf.ScoredRequest(template, rule, score, (f,))

    def test_needs_k_distinct_clients(self):
        import site_profile_final as spf
        prof = spf.SiteProfile(self.T, k=3, cap_offset=1.0)
        for _ in range(5):
            prof.learn("s", "c1", self.req())
        self.assertEqual(prof.review("s", self.req()), spf.ALARM)
        prof.learn("s", "c2", self.req())
        prof.learn("s", "c3", self.req())
        self.assertEqual(prof.review("s", self.req()), spf.LOW)
        self.assertEqual(prof.review("other-site", self.req()), spf.ALARM)

    def test_cap_rule_and_unknown_values_are_never_lowered(self):
        import site_profile_final as spf
        prof = spf.SiteProfile(self.T, k=1, cap_offset=1.0)
        prof.learn("s", "c1", self.req())
        self.assertEqual(prof.review("s", self.req(score=2.5)), spf.ALARM)   # above the cap
        self.assertEqual(prof.review("s", self.req(rule=True)), spf.ALARM)
        self.assertEqual(prof.review("s", self.req(value="abd")), spf.ALARM)
        self.assertEqual(prof.review("s", self.req(name="other")), spf.ALARM)
        self.assertEqual(prof.review("s", self.req(score=0.5, value="new")), spf.NONE)

    def test_bad_client_is_forgotten(self):
        import site_profile_final as spf
        prof = spf.SiteProfile(self.T, k=1, cap_offset=1.0)
        prof.learn("s", "c1", self.req())
        self.assertEqual(prof.review("s", self.req()), spf.LOW)
        self.assertFalse(prof.learn("s", "c1", self.req(value="x", score=3.0)))   # above the cap
        self.assertEqual(prof.review("s", self.req()), spf.ALARM)
        self.assertFalse(prof.learn("s", "c1", self.req()))
        self.assertFalse(prof.learn("s", "c2", self.req(rule=True)))
        self.assertEqual(prof.review("s", self.req()), spf.ALARM)

    def test_m2x_needs_the_exact_value(self):
        import scipy.sparse as sparse
        import model_features as mf
        import site_profile_lib as sl
        import train_model as tm
        reqs = [[["query", "id", "item17"]] for _ in range(3)] + [[["query", "id", "item42"]]]
        table = tm.FieldTable(reqs, keep_names=True)
        keys = sl.entry_keys(table, ["s"] * 4, ["/p"] * 4, 3)
        contrib = (np.full(len(table.pairs), -1), sparse.csr_matrix((0, mf.N_HASH)))
        scores = np.zeros(len(table.req))
        learn = np.nonzero(table.req < 3)[0]
        prof = sl.Profile(keys, learn, table.req[learn], scores, contrib, 3)
        last = np.nonzero(table.req == 3)[0]
        first = np.nonzero(table.req == 0)[0]
        self.assertTrue(prof.entry_ok("M2", keys, last, scores, contrib, 0.0).all())
        self.assertFalse(prof.entry_ok("M2x", keys, last, scores, contrib, 0.0).any())
        self.assertTrue(prof.entry_ok("M2x", keys, first, scores, contrib, 0.0).all())


if __name__ == "__main__":
    unittest.main()
