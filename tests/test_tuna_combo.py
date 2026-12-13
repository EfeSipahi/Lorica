"""Tests for scripts/hand_features_tuna.py (Tuna's hand features on this branch's text) and the
pure parts of scripts/tuna_combo.py. No model files and no data files are needed."""

import sys
import unittest
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import hand_features_tuna as hf  # noqa: E402
import model_features as mf  # noqa: E402
import tuna_combo as tc  # noqa: E402

SAMPLES = [
    "plain text", "' OR 1=1--", "%27%20UNION%20SELECT%20password%20FROM%20users--",
    "%253Cscript%253Ealert(1)%253C/script%253E", "a+b+c", "&lt;img src=x onerror=alert(1)&gt;",
    "line1\r\nline2\n\n\tline3", "tab\there", "${jndi:ldap://example.com/a}", "../../etc/passwd",
    "Mozilla/5.0 (X11; Linux x86_64)", "x" * 5000, "%u0041%u0042", "Ünïcödé Straße",
    "\ud83d lone surrogate", "",
]


class HandTextTest(unittest.TestCase):
    def test_lower_case_text_is_the_v6_text(self):
        for v in SAMPLES:
            with self.subTest(v=v[:30]):
                text, passes = hf.hand_text(v)
                self.assertEqual(text.lower(), mf.normalize(v, 3))
                self.assertEqual(passes, mf.normalize_passes(v, 3)[1])

    def test_case_is_kept(self):
        self.assertEqual(hf.hand_text("SeLeCt")[0], "SeLeCt")

    def test_line_break_is_one_newline(self):
        text, _ = hf.hand_text("a\r\n\r\nb\tc")
        self.assertEqual(text, "a\nb c")

    def test_known_difference_for_letters_whose_lower_case_is_longer(self):
        # "İ".lower() has two characters. v6 cuts a long value after the lower case, this text
        # before it, so the two cuts can differ by a character (1 of 20,000 training values).
        v = "İ" * 3000
        self.assertNotEqual(len(hf.hand_text(v)[0].lower()), len(mf.normalize(v, 3)))


class HandFeaturesTest(unittest.TestCase):
    def test_names_and_length(self):
        self.assertEqual(len(hf.NAMES), 78)
        self.assertEqual(hf.NAMES[hf.LOCATION_INDEX], "location")
        for v in SAMPLES:
            self.assertEqual(len(hf.hand_features("query", v)), len(hf.NAMES))

    def test_location_code(self):
        row = hf.hand_features("cookie", "abc")
        self.assertEqual(row[hf.LOCATION_INDEX], mf.LOCATION_INDEX["cookie"])
        self.assertEqual(hf.hand_features("nowhere", "abc")[hf.LOCATION_INDEX], -1)

    def test_attack_counts(self):
        f = dict(zip(hf.NAMES, hf.hand_features("query", "' OR 1=1--")))
        self.assertEqual(f["count_'"], 1)
        self.assertEqual(f["count_--"], 1)
        self.assertEqual(f["kw_sql"], 1)
        f = dict(zip(hf.NAMES, hf.hand_features("query", "%2e%2e%2f%2e%2e%2fetc%2fpasswd")))
        self.assertEqual(f["passes"], 1)
        self.assertEqual(f["count_../"], 2)
        self.assertEqual(f["kw_file"], 1)

    def test_newline_mark_is_counted(self):
        f = dict(zip(hf.NAMES, hf.hand_features("header", "a\r\nSet-Cookie: x=1")))
        self.assertEqual((f["count_newline"], f["count_cr"], f["count_tab"]), (1, 0, 0))

    def test_shapes(self):
        f = dict(zip(hf.NAMES, hf.hand_features("query", "123e4567-e89b-12d3-a456-426614174000")))
        self.assertEqual(f["is_uuid"], 1)
        f = dict(zip(hf.NAMES, hf.hand_features("query", "")))
        self.assertEqual(f["norm_length"], 0)
        self.assertEqual(sum(f[k] for k in hf.NAMES if k.startswith("is_")), 0)

    def test_upper_share(self):
        f = dict(zip(hf.NAMES, hf.hand_features("query", "ABcd")))
        self.assertAlmostEqual(f["upper_share"], 0.5)

    def test_matrix_and_pool(self):
        pairs = [("query", v) for v in SAMPLES] * 200
        X = hf.matrix(pairs)
        self.assertEqual(X.shape, (len(pairs), len(hf.NAMES)))
        self.assertEqual(X.dtype, np.float32)
        with hf.HandPool(1) as hp:
            np.testing.assert_array_equal(hp(pairs), X)


class ChoiceTest(unittest.TestCase):
    def test_grid(self):
        self.assertEqual(len(tc.GRID), 8)
        self.assertEqual(len({tuple(sorted(g.items())) for g in tc.GRID}), 8)

    def test_choose_highest_then_earlier(self):
        rows = [{"join_detection_at_0.1pct": d} for d in (0.5, 0.7, 0.7, 0.6)]
        self.assertEqual(tc.choose(rows), 1)


if __name__ == "__main__":
    unittest.main()
