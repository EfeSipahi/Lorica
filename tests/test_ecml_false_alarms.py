"""Tests of the helpers of scripts/ecml_false_alarms.py (no data files needed)."""

import collections
import unittest

import ecml_false_alarms as efa
import model_features as mf


class ValueFormTest(unittest.TestCase):
    def test_runs(self):
        self.assertEqual(efa.value_form('$Version="382"'), '$a="9"')
        self.assertEqual(efa.value_form("epf='n'"), "a='a'")
        self.assertEqual(efa.value_form("tisrP3n5mopsy"), "x")
        self.assertEqual(efa.value_form("a  b\tc"), "a a a")

    def test_limit(self):
        self.assertTrue(efa.value_form("a;" * 50).endswith("..."))


class WordClassTest(unittest.TestCase):
    def test_classes(self):
        vocabulary = {"cache", "version"}
        self.assertEqual(efa.word_class("no-cache", vocabulary), "known")
        self.assertEqual(efa.word_class("tisrP3n5mopsy", vocabulary), "random")
        self.assertEqual(efa.word_class("h='w'", vocabulary), "no word")
        self.assertEqual(efa.word_class(None, vocabulary), "no name")


class GramColumnTest(unittest.TestCase):
    def test_same_columns_as_hasher(self):
        text = mf.normalize("Pragma h='w' e\\el yboot.ini ünï")
        grams = collections.Counter(mf._COUNTER.build_analyzer()(text))
        cols = collections.Counter()
        for g, c in grams.items():
            cols[efa.gram_column(g, mf.N_HASH)] += c
        row = mf._COUNTER.transform([text])
        self.assertEqual(dict(zip(row.indices.tolist(), row.data.tolist())),
                         {k: float(v) for k, v in cols.items()})


if __name__ == "__main__":
    unittest.main()
