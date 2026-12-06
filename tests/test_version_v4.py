"""Tests for the v4 version: the build options, the training setting and the seed preset agree,
and v3 stays the default."""

import unittest

import build_training_set as bts
import seed_runs as sr
import train_model as tm


class VersionV4Test(unittest.TestCase):
    def test_v3_is_the_default(self):
        self.assertEqual(bts.VERSIONS["v3"], {})
        self.assertEqual(tm.VERSIONS["v3"], {})

    def test_build_v4_has_b1_cmdi_log4shell_and_no_deser(self):
        v = bts.VERSIONS["v4"]
        self.assertEqual(v["name"], "training-set-v4")
        for key in ("http_urls", "header_values", "b4_cmdi", "b4_log4shell"):
            self.assertGreater(v[key], 0)
        self.assertNotIn("b4_deser", v)

    def test_seed_preset_is_the_v3_setting_on_the_v4_set(self):
        v3, v4 = sr.PRESETS["v3"], sr.PRESETS["v4"]
        self.assertEqual({k for k in v3 if v3[k] != v4[k]}, {"set", "baseline"})
        self.assertEqual(v4["set"], bts.VERSIONS["v4"]["name"])
        self.assertEqual(v4["baseline"], tm.VERSIONS["v4"]["name"])

    def test_training_setting_matches_the_preset(self):
        t, p = tm.VERSIONS["v4"], sr.PRESETS["v4"]
        self.assertEqual(t["set"], p["set"])
        self.assertEqual(t["normal_weight"], [p["normal_weight"]])
        self.assertEqual(t["alpha"], [p["alpha"]])
        self.assertEqual(t["epochs"], p["epochs"])
        self.assertEqual(t["pick"], "last")


if __name__ == "__main__":
    unittest.main()
