"""Features and mechanisms of the site profile, version 2 (stage 2 after the model).

The plan is in docs/site-profile.md. A profile is learned from "units": in the validation study a
unit is one request (our data has one browser session per site); in the source simulation a unit
is one simulated client. Each count below is a number of DIFFERENT units, so one unit that sends a
value many times counts once.

Features (keys of the scored fields; shape = normalized value with each digit run as "0"):
    F0  (site, path template) and (site, path template, parameter name)        request level
    F1  (site, location, shape)                                                the v1 prototype
    F2  (site, path template, location, name, shape)
    F2x (site, path template, location, name, exact normalized value): the final configuration
    F3  (site, path template, location, name) -> value type, length bucket, punctuation
    F4  (site, location, name, model piece): the n-gram columns that raise a field's score
    F5  (site, location, name) -> score level that at least k units reached

Mechanisms (each one only LOWERS a model alarm, never a rule alarm, never above the cap):
    M1  every field above the threshold has a known F1 key
    M2  every field above the threshold has a known F2 key
    M3  score again without the known F4 pieces; every field is then at or below the threshold
    M4  every field above the threshold is at or below its F5 level
    M5  M3, and every field above the threshold fits its F3 type, length and punctuation
    M2x every field above the threshold has a known F2x key (M2 with exact values; the final
        configuration of site_profile_final.py, not part of the v2 grid in MECHANISMS)
"""

from __future__ import annotations

import math
import re
import string
import sys
from pathlib import Path

import numpy as np
from sklearn.utils import murmurhash3_32

sys.path.insert(0, str(Path(__file__).resolve().parent))
import model_features as mf  # noqa: E402
import threshold_shape as ts  # noqa: E402

MECHANISMS = ("M1", "M2", "M3", "M4", "M5")
TYPES = ("empty", "digits", "number", "uuid", "hex", "url", "email", "json", "path", "token",
         "b64", "words", "text")
PUNCT = string.punctuation + "\n"
_PUNCT_BIT = {c: i for i, c in enumerate(PUNCT)}
_NUMBER = re.compile(r"[+-]?\d+(?:[.,]\d+)*(?:e[+-]?\d+)?")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_HEX = re.compile(r"[0-9a-f]{8,}")
_EMAIL = re.compile(r"[^@\s]+@[^@\s]+\.[a-z]{2,}")
_TOKEN = re.compile(r"[a-z0-9_.-]+")
_B64 = re.compile(r"[a-z0-9+/=_-]{16,}")
_WORDS = re.compile(r"[^\W\d_]+(?: [^\W\d_]+)*")
_ANALYZER = mf._VECTORIZER.build_analyzer()


def value_type(text: str) -> int:
    """Index in TYPES of a normalized value."""
    if not text:
        return 0
    if text.isdigit():
        return 1
    if _NUMBER.fullmatch(text):
        return 2
    if _UUID.fullmatch(text):
        return 3
    if _HEX.fullmatch(text):
        return 4
    if text.startswith(("http://", "https://", "//")):
        return 5
    if _EMAIL.fullmatch(text):
        return 6
    if text[0] in "{[":
        return 7
    if text[0] == "/":
        return 8
    if _TOKEN.fullmatch(text):
        return 9
    if _B64.fullmatch(text):
        return 10
    if _WORDS.fullmatch(text):
        return 11
    return 12


def length_bucket(text: str) -> int:
    return min(15, int(math.log2(len(text) + 1)))


def punct_mask(text: str) -> int:
    m = 0
    for c in set(text):
        b = _PUNCT_BIT.get(c)
        if b is not None:
            m |= 1 << b
    return m


def path_template(path_value: str, version: int) -> str:
    return ts.shape(mf.normalize(path_value, version))


def piece_texts(text: str, cols) -> dict:
    """The n-gram text of each hashed column in cols, for a normalized text (first match)."""
    want = set(int(c) for c in cols)
    out = {}
    for g in _ANALYZER(text):
        col = piece_col(g)
        if col in want and col not in out:
            out[col] = g
    return out


def piece_col(gram: str) -> int:
    """The hashed column of one n-gram, as HashingVectorizer computes it."""
    return abs(murmurhash3_32(gram, seed=0)) % mf.N_HASH


class Ids:
    """Maps hashable keys to dense integer ids."""

    def __init__(self):
        self.ids = {}

    def __call__(self, key) -> int:
        return self.ids.setdefault(key, len(self.ids))

    def __len__(self):
        return len(self.ids)


def entry_keys(table, site_of_req, template_of_req, version):
    """Integer key arrays for each entry of a FieldTable made with keep_names=True."""
    n = len(table.req)
    norm = [mf.normalize(v, version) for _, v in table.pairs]
    shape = [ts.shape(t) for t in norm]
    ptype = np.fromiter((value_type(t) for t in norm), dtype=np.int8, count=len(norm))
    pbucket = np.fromiter((length_bucket(t) for t in norm), dtype=np.int8, count=len(norm))
    ppunct = np.fromiter((punct_mask(t) for t in norm), dtype=np.int64, count=len(norm))
    ids = {k: Ids() for k in ("exact", "f1", "f2", "f2x", "f3", "f45")}
    out = {k: np.empty(n, dtype=np.int64) for k in ids}
    for j in range(n):
        r, p = table.req[j], table.pid[j]
        loc = table.pairs[p][0]
        name = table.names[j]
        site, tmpl = site_of_req[r], template_of_req[r]
        out["exact"][j] = ids["exact"]((site, loc, norm[p]))
        out["f1"][j] = ids["f1"]((site, loc, shape[p]))
        out["f2"][j] = ids["f2"]((site, tmpl, loc, name, shape[p]))
        out["f2x"][j] = ids["f2x"]((site, tmpl, loc, name, norm[p]))
        out["f3"][j] = ids["f3"]((site, tmpl, loc, name))
        out["f45"][j] = ids["f45"]((site, loc, name))
    out["type"] = ptype[table.pid].astype(np.int64)
    out["bucket"] = pbucket[table.pid].astype(np.int64)
    out["punct"] = ppunct[table.pid]
    out["pid"] = table.pid
    out["sizes"] = {k: len(v) for k, v in ids.items()}
    return out


# ---------------------------------------------------------------------------------------------
# Learning: distinct-unit counts

def unit_counts(keys, units):
    """(sorted distinct keys, number of different units of each key)."""
    keys = np.asarray(keys, dtype=np.int64)
    units = np.asarray(units, dtype=np.int64)
    if len(keys) == 0:
        return np.empty(0, dtype=np.int64), np.empty(0, dtype=np.int64)
    m = int(units.max()) + 1
    if int(keys.max()) < (2 ** 62) // m:
        both = np.unique(keys * m + units)
        uk, counts = np.unique(both // m, return_counts=True)
    else:
        pairs = np.unique(np.stack([keys, units], axis=1), axis=0)
        uk, counts = np.unique(pairs[:, 0], return_counts=True)
    return uk, counts


def lookup(table, query):
    """Counts of the query keys in a unit_counts() table (0 when absent)."""
    uk, counts = table
    query = np.asarray(query, dtype=np.int64)
    if len(uk) == 0:
        return np.zeros(len(query), dtype=np.int64)
    i = np.searchsorted(uk, query)
    i = np.minimum(i, len(uk) - 1)
    return np.where(uk[i] == query, counts[i], 0)


def punct_pairs(keys, masks, units):
    """(key * 64 + punctuation bit, unit) for each punctuation character of each entry."""
    ks, us = [], []
    for b in range(len(PUNCT)):
        sel = ((masks >> b) & 1).astype(bool)
        if sel.any():
            ks.append(keys[sel] * 64 + b)
            us.append(units[sel])
    if not ks:
        return np.empty(0, dtype=np.int64), np.empty(0, dtype=np.int64)
    return np.concatenate(ks), np.concatenate(us)


def piece_rows(contrib, pids):
    """For entries with these pair ids: (entry position, column, contribution) of every positive
    piece (pairs without a stored row have none)."""
    row_of_pair, C = contrib
    rows = row_of_pair[pids]
    has = np.nonzero(rows >= 0)[0]
    if len(has) == 0 or C.shape[0] == 0:
        z = np.empty(0, dtype=np.int64)
        return z, z, np.empty(0)
    sub = C[rows[has]]
    pos = np.repeat(has, np.diff(sub.indptr))
    return pos, sub.indices.astype(np.int64), sub.data.astype(np.float64)


def kth_level(keys, units, scores, k):
    """For each key: the k-th highest of the per-unit highest scores ({key: level})."""
    if len(keys) == 0:
        return {}
    order = np.lexsort((units, keys))
    keys, units, scores = keys[order], units[order], scores[order]
    start = np.r_[True, (keys[1:] != keys[:-1]) | (units[1:] != units[:-1])]
    idx = np.nonzero(start)[0]
    best = np.maximum.reduceat(scores, idx)
    ku = keys[idx]
    order = np.lexsort((-best, ku))
    ku, best = ku[order], best[order]
    first = np.r_[True, ku[1:] != ku[:-1]]
    starts = np.nonzero(first)[0]
    ends = np.r_[starts[1:], len(ku)]
    out = {}
    for s, e in zip(starts, ends):
        if e - s >= k:
            out[int(ku[s])] = float(best[s + k - 1])
    return out


class Profile:
    """A learned profile for one model: the counts of all features from the learning entries."""

    def __init__(self, keys, entries, units, scores, contrib, k):
        """keys: entry_keys(); entries: entry indices to learn from (clean units only);
        units: unit id of each of these entries; scores: field score of each entry (this model);
        contrib: (row of each pair or -1, CSR of positive piece contributions)."""
        self.k = k
        e = np.asarray(entries, dtype=np.int64)
        u = np.asarray(units, dtype=np.int64)
        self.exact = unit_counts(keys["exact"][e], u)
        self.f1 = unit_counts(keys["f1"][e], u)
        self.f2 = unit_counts(keys["f2"][e], u)
        self.f2x = unit_counts(keys["f2x"][e], u) if "f2x" in keys else None
        f3 = keys["f3"][e]
        self.f3 = unit_counts(f3, u)
        self.f3type = unit_counts(f3 * 16 + keys["type"][e], u)
        self.f3bucket = unit_counts(f3 * 16 + keys["bucket"][e], u)
        self.f3punct = unit_counts(*punct_pairs(f3, keys["punct"][e], u))
        f45 = keys["f45"][e]
        self._f5_data = (f45, u, np.asarray(scores[e], dtype=np.float64))
        self.f5 = kth_level(*self._f5_data, k)
        sel = np.nonzero(scores[e] > 0)[0]
        pos, cols, _ = piece_rows(contrib, keys["pid"][e[sel]])
        self.f4 = unit_counts(f45[sel][pos] * mf.N_HASH + cols, u[sel][pos])

    def set_k(self, k):
        """Use another k with the same counts."""
        if k != self.k:
            self.k = k
            self.f5 = kth_level(*self._f5_data, k)
        return self

    def f3_fit(self, keys, e):
        """Boolean per entry index in e: the F3 key, type, length bucket and every punctuation
        character were each seen from at least k units."""
        k = self.k
        f3 = keys["f3"][e]
        ok = (lookup(self.f3, f3) >= k) & (lookup(self.f3type, f3 * 16 + keys["type"][e]) >= k)
        ok &= lookup(self.f3bucket, f3 * 16 + keys["bucket"][e]) >= k
        masks = keys["punct"][e]
        for b in range(len(PUNCT)):
            has = ((masks >> b) & 1).astype(bool)
            if has.any():
                ok[has] &= lookup(self.f3punct, f3[has] * 64 + b) >= k
        return ok

    def rescored(self, keys, e, scores, contrib):
        """M3: the score of each entry in e without the contributions of its known F4 pieces."""
        out = scores[e].astype(np.float64).copy()
        pos, cols, vals = piece_rows(contrib, keys["pid"][e])
        if len(pos):
            known = lookup(self.f4, keys["f45"][e][pos] * mf.N_HASH + cols) >= self.k
            out -= np.bincount(pos, weights=vals * known, minlength=len(e))
        return out

    def entry_ok(self, mechanism, keys, e, scores, contrib, t):
        """Boolean per entry index in e (entries above the threshold): may this field be
        lowered?"""
        k = self.k
        if mechanism == "M1":
            return lookup(self.f1, keys["f1"][e]) >= k
        if mechanism == "M2":
            return lookup(self.f2, keys["f2"][e]) >= k
        if mechanism == "M2x":
            return lookup(self.f2x, keys["f2x"][e]) >= k
        if mechanism == "M4":
            lv = np.array([self.f5.get(int(x), -np.inf) for x in keys["f45"][e]])
            return scores[e] <= lv
        ok = self.rescored(keys, e, scores, contrib) <= t
        if mechanism == "M5":
            ok &= self.f3_fit(keys, e)
        return ok


def lowered(profile, mechanism, keys, table_req, high, n_req, top_score, cap, scores, contrib,
            t, requests):
    """Boolean per request in requests: the model alarm is lowered by stage 2.

    high: entry indices above the threshold (option C) of all requests; top_score: highest
    field score per request."""
    requests = np.asarray(requests, dtype=np.int64)
    want = np.zeros(n_req, dtype=bool)
    want[requests] = True
    e = high[want[table_req[high]]]
    bad = np.zeros(n_req, dtype=bool)
    if len(e):
        ok = profile.entry_ok(mechanism, keys, e, scores, contrib, t)
        bad[table_req[e[~ok]]] = True
    alarm = top_score[requests] > t
    return alarm & ~bad[requests] & (top_score[requests] <= cap)
