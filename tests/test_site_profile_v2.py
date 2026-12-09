"""Tests for the site profile, version 2 (scripts/site_profile_lib.py)."""

import unittest

import numpy as np
import scipy.sparse as sp

import model_features as mf
import site_profile_lib as sl
import train_model as tm


class HelpersTest(unittest.TestCase):
    def test_value_types(self):
        cases = {"": "empty", "123": "digits", "-1.5": "number", "3f2a9c1d0b": "hex",
                 "123e4567-e89b-12d3-a456-426614174000": "uuid", "https://example.com/a": "url",
                 "a@example.com": "email", '{"a":1}': "json", "/a/b": "path", "abc_def-1": "token",
                 "red and blue": "words", "x' or 'a'='a": "text"}
        for text, name in cases.items():
            self.assertEqual(sl.TYPES[sl.value_type(text)], name, text)

    def test_punct_and_bucket(self):
        m = sl.punct_mask("a'b=c\n")
        self.assertEqual({c for c in sl.PUNCT if m >> sl.PUNCT.index(c) & 1}, {"'", "=", "\n"})
        self.assertEqual(sl.length_bucket(""), 0)
        self.assertEqual(sl.length_bucket("abc"), 2)

    def test_piece_columns_match_the_vectorizer(self):
        text = "x' or 'a'='a -- union select"
        cols = set(mf._COUNTER.transform([text]).indices)
        self.assertEqual({sl.piece_col(g) for g in sl._ANALYZER(text)}, cols)
        some = sorted(cols)[:5]
        found = sl.piece_texts(text, some)
        self.assertEqual(set(found), set(some))

    def test_unit_counts_and_lookup(self):
        table = sl.unit_counts([1, 1, 2, 2, 2], [5, 5, 6, 7, 7])
        self.assertEqual(list(sl.lookup(table, [1, 2, 3])), [1, 2, 0])
        self.assertEqual(list(sl.lookup(sl.unit_counts([], []), [1])), [0])

    def test_kth_level(self):
        keys = np.array([1, 1, 1, 1, 2])
        units = np.array([10, 10, 11, 12, 10])
        scores = np.array([3.0, 0.5, 2.0, 1.0, 9.0])
        self.assertEqual(sl.kth_level(keys, units, scores, 2), {1: 2.0})
        self.assertEqual(sl.kth_level(keys, units, scores, 3), {1: 1.0})


class FieldTableNamesTest(unittest.TestCase):
    def test_names_follow_the_entries(self):
        reqs = [[["path", None, "/a"], ["query", "q", "x"], ["header", "User-Agent", "ua"]],
                [["query", "id", "7"]]]
        t = tm.FieldTable(reqs, 0, True, 3, keep_names=True)
        self.assertEqual(len(t.names), len(t.req))
        for j in range(len(t.req)):
            loc, value = t.pairs[t.pid[j]]
            self.assertIn([loc, t.names[j], value], [f for f in reqs[t.req[j]]])
        self.assertIsNone(tm.FieldTable(reqs, 0, True, 3).names)


class MechanismTest(unittest.TestCase):
    """Two sites; site s learned the cookie value from 3 requests, site u never."""

    def setUp(self):
        learn = [[["path", None, "/p/1"], ["cookie", "c", "(min-width: 1px) and x"]],
                 [["path", None, "/p/2"], ["cookie", "c", "(min-width: 22px) and x"]],
                 [["path", None, "/p/3"], ["cookie", "c", "(min-width: 3px) and x"]]]
        evals = [[["path", None, "/p/9"], ["cookie", "c", "(min-width: 9px) and x"]],   # s, known
                 [["path", None, "/p/9"], ["cookie", "c", "' or 1=1"]],                 # s, new
                 [["path", None, "/p/9"], ["cookie", "c", "(min-width: 9px) and x"]]]   # u
        self.reqs = learn + evals
        self.sites = ["s"] * 5 + ["u"]
        self.t = tm.FieldTable(self.reqs, 0, False, 3, keep_names=True)
        tmpl = [sl.path_template(r[0][2], 3) for r in self.reqs]
        self.keys = sl.entry_keys(self.t, self.sites, tmpl, 3)
        # every cookie field scores 2.0 (above t = 1.0); paths score -1
        self.scores_pair = np.array([2.0 if loc == "cookie" else -1.0 for loc, _ in self.t.pairs])
        self.scores = self.scores_pair[self.t.pid]
        self.contrib = (np.full(len(self.t.pairs), -1, dtype=np.int64), sp.csr_matrix((0, mf.N_HASH)))
        e_learn = np.nonzero(self.t.req < 3)[0]
        self.prof = sl.Profile(self.keys, e_learn, self.t.req[e_learn], self.scores, self.contrib, 3)
        self.high = np.nonzero(self.scores > 1.0)[0]
        best, _ = self.t.request_scores(self.scores_pair)
        self.top = best["C"]

    def run_mech(self, m, cap=np.inf):
        return list(sl.lowered(self.prof, m, self.keys, self.t.req, self.high, self.t.n, self.top,
                               cap, self.scores, self.contrib, 1.0, [3, 4, 5]))

    def test_shape_mechanisms(self):
        self.assertEqual(self.run_mech("M1"), [True, False, False])
        self.assertEqual(self.run_mech("M2"), [True, False, False])

    def test_level_mechanism(self):
        self.assertEqual(self.run_mech("M4"), [True, True, False])

    def test_cap(self):
        self.assertEqual(self.run_mech("M1", cap=1.5), [False, False, False])

    def test_needs_k_units(self):
        e_learn = np.nonzero(self.t.req < 2)[0]
        prof = sl.Profile(self.keys, e_learn, self.t.req[e_learn], self.scores, self.contrib, 3)
        e = self.high[np.isin(self.t.req[self.high], [3])]
        self.assertFalse(prof.entry_ok("M1", self.keys, e, self.scores, self.contrib, 1.0).any())
        # the same request three times from ONE unit does not count three times
        prof = sl.Profile(self.keys, e_learn, np.zeros(len(e_learn), dtype=np.int64), self.scores,
                          self.contrib, 1)
        self.assertEqual(int(sl.lookup(prof.f1, self.keys["f1"][e])[0]), 1)

    def test_piece_mechanism(self):
        # one stored row per cookie pair: piece column 5 gives 1.5 of the score in all of them
        cookie = [i for i, (loc, _) in enumerate(self.t.pairs) if loc == "cookie"]
        row_of = np.full(len(self.t.pairs), -1, dtype=np.int64)
        row_of[cookie] = np.arange(len(cookie))
        C = sp.csr_matrix((np.full(len(cookie), 1.5), (np.arange(len(cookie)), np.full(len(cookie), 5))),
                          shape=(len(cookie), mf.N_HASH))
        contrib = (row_of, C)
        e_learn = np.nonzero(self.t.req < 3)[0]
        prof = sl.Profile(self.keys, e_learn, self.t.req[e_learn], self.scores, contrib, 3)
        out = sl.lowered(prof, "M3", self.keys, self.t.req, self.high, self.t.n, self.top, np.inf,
                         self.scores, contrib, 1.0, [3, 4, 5])
        # site s knows piece 5 in cookie c, so 2.0 - 1.5 = 0.5 <= 1.0 for both s requests
        self.assertEqual(list(out), [True, True, False])
        out = sl.lowered(prof, "M5", self.keys, self.t.req, self.high, self.t.n, self.top, np.inf,
                         self.scores, contrib, 1.0, [3, 4, 5])
        # M5 also needs the F3 type and punctuation: "' or 1=1" is new text with "'" and "="
        self.assertEqual(list(out), [True, False, False])


if __name__ == "__main__":
    unittest.main()
