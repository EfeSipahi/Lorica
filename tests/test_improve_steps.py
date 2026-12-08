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


if __name__ == "__main__":
    unittest.main()
