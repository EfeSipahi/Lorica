"""Steps B2 and B3 of docs/improvement-plan.md: score the saved models of a seed run again, in
another way. No new training set and no training.

Input:   data/processed/model/<models>/models.joblib and manifest.json   a seed run (seed_runs.py)
         the validation and test requests of its training set, and the six test sets
Output:  data/processed/model/<folder>/manifest.json   one folder for each variant. The results
         have the format of seed_runs.py (threshold methods "request" and "distinct"), so
         compare_ablations.py --base <models> --runs <folder> compares them with the seed run,
         paired by seed. No models are written: a variant uses the models of the seed run.

Variants (each one alone; the folder names are the defaults):
  location      (B2, b2-location-thresholds) a threshold for each location, all set on validation
  parts-window  (B3, b3-long-parts-window) a value of more than 100 characters is also scored in
                windows, and the field gets the highest score (value_parts.py)
  parts-split   (B3, b3-long-parts-split) the same with parts cut at delimiters
  parts-split-jndi  (b3-split-jndi) the parts of parts-split, only for values that hold "${" after
                the normalization of the model; all other values are scored without parts
The thresholds of each variant, seed and method come from the untouched normal requests of
validation. Test sets never set a threshold. Both threshold methods of seed_runs.py are given:
"distinct" is the main method (v3); "request" (1% of the normal validation requests) compares the
variants at the same false-alarm rate on validation.

Check: the script also scores in the way of seed_runs.py (one threshold for each option, no parts)
and compares each number with the manifest of the seed run. They must be equal; each manifest
records the check.

Thresholds for each location (B2). The budget of the one threshold is shared among the locations:
each location gets the same share q of its distinct normal values above its threshold.
  1. For each location, the distinct (location, normalized value) keys of all scored fields of the
     normal validation requests, each with its highest score.
  2. t_L(q) = threshold_at(scores of the keys of L, q). A location with fewer than MIN_KEYS keys
     takes the threshold of all keys together at the same q.
  3. The budget: the number of keys above the one threshold (method distinct of seed_runs.py).
     q is the highest share with which at most this number of keys is above the threshold of its
     location (bisection). So B2 marks as many distinct normal values as v3, but the same share
     in each location, not mostly in the locations with high normal scores.
  4. A request is an alarm when one of its fields is above the threshold of its location: request
     score = max over the fields of (score - t_L), alarm when it is above 0. Method "distinct":
     these thresholds. Method "request": all thresholds move by the same amount, so that 1% of
     the normal validation requests are above (threshold_at on the request scores).
The request score of step 4 also gives the AUC and the ranking metrics. (A first try counted the
groups of the distinct method on the request scores of step 4. Most requests then got their top
field in the location with the lowest threshold, the groups fell from thousands to a few hundred,
and the budget of 1% of them was too small to compare.)

Long values in parts (B3): each part is one more scored value of the same field (the location of
the field), as the base64 text is. Only the value gets parts, not its base64 text. The thresholds
are set again with the parts, with the methods of seed_runs.py.

Run from the repository root (all variants on one seed run: about 17 minutes; location alone: 7):
    .venv/bin/python -I scripts/scoring_runs.py --models b1-both \\
        --variants location parts-window parts-split
    .venv/bin/python -I scripts/scoring_runs.py --models seeds-v3 --variants location --suffix=-v3
"""

from __future__ import annotations

import argparse
import json
import math
import sys
import time
from pathlib import Path

import joblib
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402
import evaluate_model as em  # noqa: E402
import feature_cache as fc  # noqa: E402
import model_features as mf  # noqa: E402
import path_rules as pr  # noqa: E402
import seed_runs as sr  # noqa: E402
import train_model as tm  # noqa: E402
import value_parts as vp  # noqa: E402

VARIANTS = {"location": "b2-location-thresholds", "parts-window": "b3-long-parts-window",
            "parts-split": "b3-long-parts-split", "parts-split-jndi": "b3-split-jndi"}
METHOD = "distinct"            # the main threshold method (v3)
METHODS = sr.METHODS           # ("request", "distinct")
MIN_KEYS = 2000   # a location with fewer distinct normal keys takes the threshold of all keys
Q_LOW = 1e-6      # the bisection of the tail share q runs between Q_LOW and the budget
BISECTIONS = 40
LOC_INDEX = mf.LOCATION_INDEX
N_LOC = len(mf.LOCATIONS)


# ---------------------------------------------------------------------------
# Request scores from the entries of a FieldTable

class Entries:
    """Arrays over the entries of a FieldTable, for fast request scores. The entries are in the
    order of the requests (FieldTable makes them so)."""

    def __init__(self, table: tm.FieldTable):
        self.table = table
        self.n = table.n
        req = table.req
        if len(req) and np.any(req[1:] < req[:-1]):
            raise ValueError("entries are not in request order")
        self.req = req
        pair_loc = np.fromiter((LOC_INDEX[loc] for loc, _ in table.pairs), dtype=np.int64,
                               count=len(table.pairs))
        self.loc = pair_loc[table.pid] if len(table.pid) else np.zeros(0, dtype=np.int64)
        bounds = np.searchsorted(req, np.arange(self.n + 1))
        self.nonempty = bounds[1:] > bounds[:-1]
        self.starts = bounds[:-1][self.nonempty]

    def use(self, kinds) -> np.ndarray:
        return np.isin(self.table.kind, list(kinds))

    def best(self, pair_scores, use, offsets=None, want_top=False):
        """best[option]: highest (field score - threshold of its location) of each request, over
        the entries in use (offsets None: no threshold is taken off). NO_FIELD when none.
        top[option]: index of that entry (-1 when none); with equal scores the later entry wins,
        as in FieldTable.request_scores."""
        s = pair_scores[self.table.pid]
        idx = np.arange(len(s))
        best, top = {}, {}
        for k, o in enumerate(mf.HEADER_OPTIONS):
            b = np.full(self.n, tm.NO_FIELD)
            t = np.full(self.n, -1, dtype=np.int64)
            mask = use & self.table.mem[:, k]
            if len(s) and mask.any():
                v = s - offsets[o][self.loc] if offsets is not None else s
                v = np.where(mask, v, -np.inf)
                m = np.maximum.reduceat(v, self.starts)
                b[self.nonempty] = np.where(np.isfinite(m), m, tm.NO_FIELD)
                if want_top:
                    full = np.full(self.n, -np.inf)
                    full[self.nonempty] = m
                    hit = mask & (v == full[self.req])
                    t[self.nonempty] = np.maximum.reduceat(np.where(hit, idx, -1), self.starts)
            best[o], top[o] = b, t
        return (best, top) if want_top else best


def group_counts(best, keys, normal, threshold):
    """The groups of the distinct method (normal requests by top key; -1 when no field) and how
    many of them have a request above the threshold."""
    sc, kk = best[normal], keys[normal]
    uk, inv = np.unique(kk, return_inverse=True)
    gmax = np.full(len(uk), -np.inf)
    np.maximum.at(gmax, inv, sc)
    return {"groups": int(len(uk)), "group_alarms": int((gmax > threshold).sum())}


# ---------------------------------------------------------------------------
# B2: a threshold for each location

def _at(sorted_scores, q):
    """threshold_at() on scores that are already sorted."""
    allowed = int(np.floor(len(sorted_scores) * q))
    return float(sorted_scores[len(sorted_scores) - allowed - 1])


def fit_location_thresholds(ent: Entries, pair_scores, use, normal, one_thresholds,
                            fpr=tm.TARGET_FPR, min_keys=MIN_KEYS):
    """Thresholds for each location, method and option from the normal requests (boolean mask),
    with the same tail share q in each location (see the module text). one_thresholds: {option:
    threshold of the one-threshold scoring, method distinct}. Returns
    {method: ({option: array over LOCATIONS}, {option: info})}."""
    keys_all = ent.table.keys()
    out = {m: ({}, {}) for m in METHODS}
    n_normal = int(normal.sum())
    for k, o in enumerate(mf.HEADER_OPTIONS):
        sel = use & ent.table.mem[:, k] & normal[ent.req]
        e_s = pair_scores[ent.table.pid[sel]]
        e_loc = ent.loc[sel]
        e_key = keys_all[ent.table.pid[sel]]
        e_req = ent.req[sel]
        # 1. the distinct keys with their highest score, and their location
        uk, inv = np.unique(e_key, return_inverse=True)
        kmax = np.full(len(uk), -np.inf)
        np.maximum.at(kmax, inv, e_s)
        kloc = np.zeros(len(uk), dtype=np.int64)
        kloc[inv] = e_loc
        pooled = np.sort(kmax)
        per_loc = {L: np.sort(kmax[kloc == L]) for L in range(N_LOC)}
        own = {L: len(v) >= min_keys for L, v in per_loc.items()}

        def thresholds(q):
            t = np.empty(N_LOC)
            for L in range(N_LOC):
                t[L] = _at(per_loc[L], q) if own[L] else _at(pooled, q)
            return t

        def keys_above(t):
            return int((kmax > t[kloc]).sum())

        # 2. the budget: as many keys above their threshold as above the one threshold
        budget = keys_above(np.full(N_LOC, one_thresholds[o]))
        lo, hi = math.log(Q_LOW), math.log(fpr)
        if keys_above(thresholds(Q_LOW)) > budget:
            raise ValueError(f"option {o}: q={Q_LOW} is above the budget")
        if keys_above(thresholds(fpr)) <= budget:
            lo = hi
        else:
            for _ in range(BISECTIONS):
                mid = (lo + hi) / 2
                if keys_above(thresholds(math.exp(mid))) <= budget:
                    lo = mid
                else:
                    hi = mid
        q = math.exp(lo)
        t = thresholds(q)

        # 3. the request scores of the normal requests (NO_FIELD when none) and their groups
        r_ids, r_starts = np.unique(e_req, return_index=True)
        seg = np.repeat(np.arange(len(r_ids)), np.diff(np.r_[r_starts, len(e_s)]))
        v = e_s - t[e_loc]
        m = np.maximum.reduceat(v, r_starts) if len(v) else np.zeros(0)
        top = (np.maximum.reduceat(np.where(v == m[seg], np.arange(len(v)), -1), r_starts)
               if len(v) else np.zeros(0, dtype=np.int64))
        r = np.full(n_normal, tm.NO_FIELD)
        r_pos = np.searchsorted(np.nonzero(normal)[0], r_ids)
        r[r_pos] = m
        r_key = np.full(n_normal, -1, dtype=np.int64)
        r_key[r_pos] = e_key[top]
        shift = tm.threshold_at(r, fpr)  # method request: 1% of the normal requests above
        for method, extra in (("distinct", 0.0), ("request", shift)):
            tt = t + extra
            g = group_counts(r, r_key, np.ones(n_normal, dtype=bool), extra)
            out[method][0][o] = tt
            out[method][1][o] = {
                "tail_share": q, "keys_all": int(len(kmax)), "keys_budget": budget,
                "keys_above": keys_above(tt), "shift": extra,
                "request_alarms": int((r > extra).sum()), **g,
                "locations": {mf.LOCATIONS[L]: {
                    "threshold": float(tt[L]), "keys": int(len(per_loc[L])),
                    "own_threshold": bool(own[L]), "keys_above": int((per_loc[L] > tt[L]).sum())}
                    for L in range(N_LOC) if len(per_loc[L])}}
    return out


# ---------------------------------------------------------------------------
# Scoring of the data sets with all variants

def make_table(fields_list, s, part_methods):
    fn = (lambda v: vp.parts(v, part_methods)) if part_methods else None
    return tm.FieldTable(fields_list, s["min_chars"], s["base64"], s["norm_version"], parts=fn)


def kinds_of(variant):
    return {"same": (0, 1), "location": (0, 1), "parts-window": (0, 1, vp.KIND["window"]),
            "parts-split": (0, 1, vp.KIND["split"]),
            "parts-split-jndi": (0, 1, vp.KIND["split-jndi"])}[variant]


def table_counts(table):
    kinds = {int(k): int(c) for k, c in zip(*np.unique(table.kind, return_counts=True))}
    return {"entries_by_kind": kinds, "pairs": len(table.pairs),
            "pair_chars": int(sum(len(v) for _, v in table.pairs))}


def variant_scores(ent, p, use, st):
    """{method: best} of one variant and seed. st: {method: (thresholds, offsets)}. Without
    offsets both methods share one score."""
    if all(st[m][1] is None for m in METHODS):
        best = ent.best(p, use)
        return {m: best for m in METHODS}
    return {m: ent.best(p, use, st[m][1]) for m in METHODS}


def validation(val, models, score, s, seeds, variants, part_methods):
    kinds = np.array([r["kind"] for r in val])
    normal = kinds == "normal"
    table = make_table([r["fields"] for r in val], s, part_methods)
    ent = Entries(table)
    ps = table.pair_scores(models, score)
    rule = np.array([pr.request_match(r["fields"]) is not None for r in val])
    out = {v: [] for v in variants}
    state = {v: [] for v in variants}  # per seed: {method: (thresholds, offsets)}
    for v in variants:
        use = ent.use(kinds_of(v))
        for seed, p in zip(seeds, ps):
            row = {"seed": seed, "thresholds": {}}
            st, bests = {}, {}
            if v == "location":
                best, top = ent.best(p, use, want_top=True)
                keys = {o: table.top_keys(top[o]) for o in top}
                one = tm.set_thresholds(best, keys, normal, METHOD)
                fit = fit_location_thresholds(ent, p, use, normal, one)
                row["location_thresholds"] = {}
                for m in METHODS:
                    offsets, info = fit[m]
                    st[m] = ({o: 0.0 for o in mf.HEADER_OPTIONS}, offsets)
                    bests[m] = ent.best(p, use, offsets)
                    row["location_thresholds"][m] = info
            else:
                best, top = ent.best(p, use, want_top=True)
                keys = {o: table.top_keys(top[o]) for o in top}
                row["groups"] = {}
                for m in METHODS:
                    th = tm.set_thresholds(best, keys, normal, m)
                    st[m], bests[m] = (th, None), best
                row["groups"] = {o: group_counts(best[o], keys[o], normal, st[METHOD][0][o])
                                 for o in sr.OPTIONS}
            for m in METHODS:
                th, best = st[m][0], bests[m]
                row["thresholds"][m] = th
                res, _ = tm.eval_injected(val, best, th)
                row[m] = sr.lean_injected(res, per_type=(m == METHOD))
                either = rule | (best["C"] > th["C"])
                row[m]["C_or_rule"] = {"detection": tm.rate(either[kinds == "attack"]),
                                       "false_alarms": tm.rate(either[normal]),
                                       "swap_false_alarms": tm.rate(either[kinds == "swap"])}
            out[v].append(row)
            state[v].append(st)
    rule_res = {"detection": tm.rate(rule[kinds == "attack"]),
                "false_alarms": tm.rate(rule[normal]),
                "swap_false_alarms": tm.rate(rule[kinds == "swap"])}
    return out, state, rule_res, table_counts(table)


def injected_test(test, models, score, s, seeds, variants, part_methods, state):
    kinds = np.array([r["kind"] for r in test])
    table = make_table([r["fields"] for r in test], s, part_methods)
    ent = Entries(table)
    ps = table.pair_scores(models, score)
    rule = np.array([pr.request_match(r["fields"]) is not None for r in test])
    out = {v: [] for v in variants}
    for v in variants:
        use = ent.use(kinds_of(v))
        for seed, p, st in zip(seeds, ps, state[v]):
            bests = variant_scores(ent, p, use, st)
            row = {"seed": seed}
            for m in METHODS:
                th, best = st[m][0], bests[m]
                res, _ = tm.eval_injected(test, best, th)
                row[m] = sr.lean_injected(res)
                either = rule | (best["C"] > th["C"])
                row[m]["C_or_rule"] = {"detection": tm.rate(either[kinds == "attack"]),
                                       "false_alarms": tm.rate(either[kinds == "normal"])}
            out[v].append(row)
    rule_res = {"detection": tm.rate(rule[kinds == "attack"]),
                "false_alarms": tm.rate(rule[kinds == "normal"]),
                "swap_false_alarms": tm.rate(rule[kinds == "swap"])}
    return out, rule_res, table_counts(table)


def source_scores(source, models, score, s, variants, part_methods, state, batch_fields=200000):
    """Request ids, info, scores[variant][method][seed, option, request] (the methods share one
    array when the variant has no location thresholds), the path rule and counts."""
    info = em.load_request_info(source)
    ids = list(info)
    pos = {sid: i for i, sid in enumerate(ids)}
    shape = (len(models), len(sr.OPTIONS), len(ids))
    scores = {}
    for v in variants:
        if v == "location":
            scores[v] = {m: np.full(shape, tm.NO_FIELD) for m in METHODS}
        else:
            one = np.full(shape, tm.NO_FIELD)
            scores[v] = {m: one for m in METHODS}
    rule = np.zeros(len(ids), dtype=bool)
    counts = {"entries_by_kind": {}, "pairs": 0, "pair_chars": 0}
    batch, n_fields = [], 0

    def flush():
        table = make_table([f for _, f in batch], s, part_methods)
        ent = Entries(table)
        ps = table.pair_scores(models, score)
        c = table_counts(table)
        for kd, n in c["entries_by_kind"].items():
            counts["entries_by_kind"][kd] = counts["entries_by_kind"].get(kd, 0) + n
        counts["pairs"] += c["pairs"]
        counts["pair_chars"] += c["pair_chars"]
        p_idx = np.array([pos[sid] for sid, _ in batch])
        for v in variants:
            use = ent.use(kinds_of(v))
            for k, p in enumerate(ps):
                bests = variant_scores(ent, p, use, state[v][k])
                for m in METHODS:
                    for j, o in enumerate(sr.OPTIONS):
                        scores[v][m][k, j, p_idx] = bests[m][o]
        for (_, fields), i in zip(batch, p_idx):
            if pr.request_match(fields):
                rule[i] = True
        batch.clear()

    for sid, fields in em.iter_requests(cf.COMMON_DIR / f"{source}-fields-v1" / "fields.jsonl.gz"):
        if sid not in pos:
            continue
        batch.append((sid, fields))
        n_fields += len(fields)
        if n_fields >= batch_fields:
            flush()
            n_fields = 0
    if batch:
        flush()
    counts["entries_by_kind"] = dict(sorted(counts["entries_by_kind"].items()))
    return ids, info, scores, rule, counts


def source_results(source, ids, info, scores, rule, seeds, state):
    """seed_runs.source_results for both methods, each with its own scores."""
    out = None
    for m in METHODS:
        th = [{m: st[m][0]} for st in state]
        res = sr.source_results(source, ids, info, scores[m], rule, seeds, th, METHOD,
                                methods=(m,))
        if out is None:
            out = res
            continue
        for name, node in res.items():
            for row, new in zip(out[name]["seeds"], node["seeds"]):
                row[m] = new[m]
    for node in out.values():  # the method order of seed_runs.py
        node["seeds"] = [{"seed": r["seed"], **{m: r[m] for m in METHODS}} for r in node["seeds"]]
    return out


# ---------------------------------------------------------------------------
# The check against the seed run

def compare(a, b, path, diffs, counter):
    """Counts the leaves of b and compares them with a; adds the different ones to diffs."""
    if isinstance(b, dict):
        for k, v in b.items():
            compare(a.get(k) if isinstance(a, dict) else None, v, path + [k], diffs, counter)
        return
    counter[0] += 1
    if a != b:
        diffs.append([".".join(map(str, path)), a, b])


def check_same(base_results, same):
    """same: the results of the variant "same". Compares both methods and the thresholds with the
    seed run's manifest."""
    diffs, counter = [], [0]
    for key in ("validation", "injected-test"):
        for mine, theirs in zip(same[key], base_results[key]):
            if mine["seed"] != theirs["seed"]:
                diffs.append([key, "seed order", mine["seed"], theirs["seed"]])
                continue
            for m in METHODS:
                compare(theirs[m], mine[m], [key, mine["seed"], m], diffs, counter)
            if key == "validation":
                compare(theirs["thresholds"], mine["thresholds"],
                        [key, mine["seed"], "thresholds"], diffs, counter)
    for key in ("validation_path_rule", "injected-test_path_rule"):
        compare(base_results[key], same[key], [key], diffs, counter)
    for source in em.TEST_SOURCES:
        if source not in same:
            continue
        for variant, res in same[source].items():
            theirs = base_results[source][variant]
            compare(theirs["requests"], res["requests"], [source, variant, "requests"], diffs,
                    counter)
            compare(theirs["path_rule"], res["path_rule"], [source, variant, "path_rule"], diffs,
                    counter)
            for mine, th in zip(res["seeds"], theirs["seeds"]):
                for m in METHODS:
                    compare(th[m], mine[m], [source, variant, mine["seed"], m], diffs, counter)
    return {"values_compared": counter[0], "values_different": len(diffs), "first_differences":
            diffs[:20], "equal": not diffs}


# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--models", required=True, help="folder of a seed run (models.joblib)")
    ap.add_argument("--variants", nargs="+", choices=sorted(VARIANTS), required=True)
    ap.add_argument("--suffix", default="", help="added to the folder names, e.g. --suffix=-v3")
    ap.add_argument("--force", action="store_true", help="replace existing output folders")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--sources", nargs="+", default=["all"],
                    help="test sets: all, none (validation and injected test only), or names")
    args = ap.parse_args()

    base_dir = mf.MODEL_DIR / args.models
    bundle = joblib.load(base_dir / "models.joblib")  # made in this repository by seed_runs.py
    base = json.loads((base_dir / "manifest.json").read_text(encoding="utf-8"))
    s, seeds = bundle["settings"], bundle["seeds"]
    models = [m["model"] for m in bundle["models"]]
    sources = (em.TEST_SOURCES if args.sources == ["all"] else
               [] if args.sources == ["none"] else args.sources)
    for src in sources:
        if src not in em.TEST_SOURCES:
            sys.exit(f"unknown test set {src}")
    variants = ["same"] + list(dict.fromkeys(args.variants))
    part_methods = [m for m in vp.METHODS if f"parts-{m}" in variants]
    out_dirs = {v: mf.prepare_model_dir(mf.MODEL_DIR / (VARIANTS[v] + args.suffix), args.force)
                for v in variants if v != "same"}
    set_dir = mf.MODEL_DIR / s["set"]
    times, counts, results = {}, {}, {v: {"main_method": METHOD} for v in variants}
    t0 = time.time()
    with mf.ParallelTransform(args.workers, s["norm_version"], s["feature_version"]) as pt:
        score = pt
        if s["drop_features"]:
            def score(pairs):
                return fc.drop_columns(pt(pairs), s["drop_features"], s["feature_version"])
        t1 = time.time()
        val = tm.load_requests(set_dir / "val-requests.jsonl.gz")
        out, state, rule_res, counts["validation"] = validation(
            val, models, score, s, seeds, variants, part_methods)
        del val
        for v in variants:
            results[v]["validation"] = out[v]
            results[v]["validation_path_rule"] = rule_res
        times["validation"] = round(time.time() - t1)
        print(f"validation: {times['validation']} s", flush=True)
        t1 = time.time()
        test = tm.load_requests(set_dir / "test-requests.jsonl.gz")
        out, rule_res, counts["injected-test"] = injected_test(
            test, models, score, s, seeds, variants, part_methods, state)
        del test
        for v in variants:
            results[v]["injected-test"] = out[v]
            results[v]["injected-test_path_rule"] = rule_res
        times["injected-test"] = round(time.time() - t1)
        print(f"injected-test: {times['injected-test']} s", flush=True)
        for source in sources:
            t1 = time.time()
            ids, info, sc, rule, counts[source] = source_scores(
                source, models, score, s, variants, part_methods, state)
            for v in variants:
                results[v][source] = source_results(source, ids, info, sc[v], rule, seeds,
                                                    state[v])
            del sc
            times[source] = round(time.time() - t1)
            print(f"{source}: {len(ids):,} requests in {times[source]} s", flush=True)
    times["total"] = round(time.time() - t0)

    check = check_same(base["results"], results["same"])
    print(f"check against {args.models}: {check['values_compared']} values, "
          f"{check['values_different']} different", flush=True)
    inputs = [base_dir / "models.joblib", base_dir / "manifest.json",
              set_dir / "val-requests.jsonl.gz", set_dir / "test-requests.jsonl.gz",
              Path(mf.__file__), Path(pr.__file__), Path(tm.__file__), Path(em.__file__),
              Path(sr.__file__), Path(vp.__file__)]
    for source in sources:
        inputs += [cf.COMMON_DIR / f"{source}-v1" / "requests.jsonl.gz",
                   cf.COMMON_DIR / f"{source}-fields-v1" / "fields.jsonl.gz"]
    for v, out_dir in out_dirs.items():
        summ = sr.summary(results[v], seeds)
        extra = {"models": args.models, "variant": v, "settings": s, "seeds": seeds,
                 "changed_from_preset": [f"scoring: {v}"], "training": base.get("training"),
                 "check_against_models": check, "seconds": times, "table_counts": counts,
                 "summary": summ, "results": results[v]}
        notes = ["The models of the seed run in 'models', scored again; no training.",
                 "Thresholds per seed and method on the normal validation requests; the main "
                 "method is distinct.",
                 "check_against_models: the scoring of seed_runs.py, done here again, compared "
                 "with the seed run's manifest (must be equal).",
                 "table_counts: entries by kind (0 value, 1 base64 text, 2 window part, 3 split "
                 "part), distinct pairs and their characters, for all variants of the run."]
        if v == "location":
            extra["location_rule"] = {"min_keys": MIN_KEYS, "budget": tm.TARGET_FPR,
                                      "q_low": Q_LOW, "bisections": BISECTIONS}
            notes.append("location: the 'threshold' of the results is 0 on the request score "
                         "max(field score - threshold of its location); the thresholds per "
                         "location are in each validation row (location_thresholds).")
        else:
            extra["parts"] = {"method": v.split("-", 1)[1], "long_value": vp.LONG_VALUE,
                              "part_chars": vp.PART_CHARS, "max_parts": vp.MAX_PARTS}
            notes.append("groups (validation rows): the groups of the distinct method and the "
                         "groups with an alarm, per option.")
        cf.write_manifest(out_dir, script=Path(__file__), inputs=inputs,
                          counts={"seeds": len(seeds)}, notes=notes, extra=extra)
        print(f"wrote {cf.rel(out_dir / 'manifest.json')}")
        for source in ["validation", "injected-test"] + sources:
            node = summ.get(source, {})
            for variant, sub in ([("", node)] if source in ("validation", "injected-test")
                                 else node.items()):
                for m in METHODS:
                    x = sub.get(m, {}).get("C", {})
                    print(f"  {source:15} {variant:12} {m:8} C: detection "
                          f"{sr._span(x.get('detection'))}  false alarms "
                          f"{sr._span(x.get('false_alarms'))}")
    if not check["equal"]:
        sys.exit("the check against the seed run found differences (see the manifests)")


if __name__ == "__main__":
    main()
