"""Plan B: join the TUNA hand-feature model with v6 and test the join with the rules of this
branch (docs/tuna-efe-comparison.md, "What we can take from TUNA").

The TUNA model: HistGradientBoosting on Tuna's 78 hand features of each value
(hand_features_tuna.py, ported from the TUNA branch, commit a51f9d7), with Tuna's training
settings (up to 1,000 rounds, early stopping on 10% of the training rows after 20 rounds without
gain, the location as a category) and Tuna's 8-setting grid (learning rate 0.05 / 0.1, 31 / 127
leaves, L2 0 / 1). It is trained here on the v6 training rows: the same fields, labels and sample
weights as the linear v6 model (seed_runs.training_rows with the v6 preset).

Input:   data/processed/model/training-set-v6/ (train-fields, val-requests, test-requests)
         data/processed/model/cache/training-set-v6-norm3/ (cache-info.json and rows.npz only)
         data/processed/model/seeds-v6/models.joblib and manifest.json (the 5 v6 seed models)
         data/processed/common/<source>-v1/requests.jsonl.gz, <source>-fields-v1/fields.jsonl.gz
Output:  data/processed/model/<name>/ (default tuna-combo-v6)
    models.joblib   the TUNA model of each seed, the chosen setting and the feature names
    manifest.json   the grid, the results of every join for each seed, the effects against v6,
                    the decision and the checks

Steps:
  1. Hand features of the v6 training rows (file order, the rows that v6 trains on).
  2. Grid, seed 2026, validation only: each setting is trained, and the join mean_logit with the
     v6 model of seed 2026 scores the untouched validation requests. Chosen: the highest
     detection at 0.1% request false alarms on the untouched validation requests (Tuna chose on
     detection at 0.1% too); a tie keeps the earlier setting. Test sets play no part.
  3. The chosen setting is trained with seeds 2026-2030 (random_state = seed: the early-stopping
     rows change with the seed).
  4. The joins of combine_scores.py, each TUNA seed model with the v6 model of the same seed:
       v4 (= v6 here)  v6 alone (field logit; request score = max over fields)
       cnn (= TUNA)    the TUNA model alone (field log-odds)
       mean_logit      field score = mean of the two log-odds (Tuna's join in TUNA phase 6b)
       mean_prob       field score = mean of the two probabilities
       and             alarm only when both request scores are above their own threshold
       mean_request    mean of the two request probabilities
     The names "v4" and "cnn" are the slot names of combine_scores.py; the manifest gives the
     real names ("names"). Thresholds: method distinct, 1% of the untouched validation requests,
     option C. Test sets never set anything; the path and deserialization rules are added
     ("C_or_deser_or_path" / "model_or_deser_or_path") as for the main system.
  5. Decision rule (set before the run, the form of the B steps and combine_scores.py with 5
     seeds): a join is kept when it is not clearly worse than v6 alone on validation and
     injected-test detection and false alarms; clear = all but one seed have the sign of the
     mean and |mean| > the spread of the 5 seeds of seeds-v6. Chosen: the kept join with the
     highest validation detection, then the lowest injected-test false alarms. The group
     presents the joint model in any case; the rule says whether the join replaces v6 as the
     recommended model.
Check: v6 alone in this run must give the results of seeds-v6 (the manifest records it).

Run from the repository root, with the memory limit (README); about 1-3 hours:
    .venv/bin/python -I scripts/tuna_combo.py [--name tuna-combo-v6] [--sources all]
Quick check (small training sample, no test sets, not a result):
    .venv/bin/python -I scripts/tuna_combo.py --name tuna-combo-smoke --train-limit 50000 \
        --max-iter 30 --seeds 2026 2027 --sources none --force
"""

from __future__ import annotations

import argparse
import json
import resource
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import joblib
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier

sys.path.insert(0, str(Path(__file__).resolve().parent))
import combine_scores as cs  # noqa: E402
import common_format as cf  # noqa: E402
import deser_rules as dr  # noqa: E402
import evaluate_model as em  # noqa: E402
import feature_cache as fc  # noqa: E402
import hand_features_tuna as hf  # noqa: E402
import model_features as mf  # noqa: E402
import path_rules as pr  # noqa: E402
import seed_runs as sr  # noqa: E402
import train_model as tm  # noqa: E402

V6 = sr.PRESETS["v6"]
GRID = [{"learning_rate": lr, "max_leaf_nodes": leaves, "l2_regularization": l2}
        for lr in (0.05, 0.1) for leaves in (31, 127) for l2 in (0.0, 1.0)]
BOOST_FIXED = {"early_stopping": True, "validation_fraction": 0.1, "n_iter_no_change": 20}
GRID_FPR = 0.001
NAMES = {"v4": "v6 (seeds-v6)", "cnn": "TUNA hand-feature model",
         "mean_logit": "mean of the two log-odds (Tuna's join)",
         "mean_prob": "mean of the two probabilities", "and": "both above their thresholds",
         "mean_request": "mean of the two request probabilities"}


# ---------------------------------------------------------------------------
# Training

def light_cache(training_set: str, norm_version: int):
    """The per-row columns of the feature cache (rows.npz and cache-info.json), without the
    n-gram counts (about 4 GB), for seed_runs.training_rows()."""
    folder = fc.cache_dir(training_set, norm_version)
    info = json.loads((folder / fc.INFO).read_text(encoding="utf-8"))
    with np.load(folder / "rows.npz") as z:
        columns = {k: z[k] for k in z.files}
    return SimpleNamespace(info=info, columns=columns, n=len(columns["label"]))


def training_matrix(path: Path, rows, n_rows: int, hp, chunk: int = 100000) -> np.ndarray:
    """Hand features of the training rows `rows` (sorted indices of the lines of path)."""
    keep = np.zeros(n_rows, dtype=bool)
    keep[rows] = True
    parts, pairs, n = [], [], 0
    for i, f in enumerate(cf.read_jsonl(path)):
        n += 1
        if keep[i]:
            pairs.append((f["location"], f["value"]))
            if len(pairs) == chunk:
                parts.append(hp(pairs))
                pairs = []
    if pairs:
        parts.append(hp(pairs))
    if n != n_rows:
        sys.exit(f"{path}: {n} lines, the cache has {n_rows} rows")
    X = np.vstack(parts) if parts else np.zeros((0, len(hf.NAMES)), dtype=np.float32)
    assert len(X) == len(rows)
    return X


def train_boost(X, y, w, setting: dict, seed: int, max_iter: int):
    model = HistGradientBoostingClassifier(
        **setting, **BOOST_FIXED, max_iter=max_iter,
        categorical_features=[hf.LOCATION_INDEX], random_state=seed)
    model.fit(X, y, sample_weight=w)
    return model


# ---------------------------------------------------------------------------
# Scoring (combine_scores.py with the v6 settings and the hand features in place of the CNN)

def score_table(requests, v6_models, boost_models, pt, hp, batch=50000):
    """The FieldTable of some requests (v6 settings) and the field scores of each seed."""
    table = tm.FieldTable(requests, V6["min_chars"], V6["base64"], V6["norm_version"])
    n, k = len(table.pairs), len(v6_models)
    s6, sb = np.empty((k, n)), np.empty((k, n))
    for i in range(0, n, batch):
        pairs = table.pairs[i:i + batch]
        X = pt(pairs)
        for j, m in enumerate(v6_models):
            s6[j, i:i + batch] = m.decision_function(X)
        H = hp(pairs)
        for j, m in enumerate(boost_models):
            sb[j, i:i + batch] = m.decision_function(H)
    return table, s6, sb


def score_source(source, v6_models, boost_models, pt, hp, thresholds, batch_fields=200000):
    """combine_scores.score_source() with score_table() above."""
    info = em.load_request_info(source)
    ids = list(info)
    pos = {sid: i for i, sid in enumerate(ids)}
    k = len(v6_models)
    scores = {c: np.full((k, len(ids)), tm.NO_FIELD) for c in cs.COMBOS}
    path = np.zeros(len(ids), dtype=bool)
    deser = np.zeros(len(ids), dtype=bool)
    batch, n_fields = [], 0

    def flush():
        reqs = [f for _, f in batch]
        table, s6, sb = score_table(reqs, v6_models, boost_models, pt, hp)
        per, _ = cs.all_scores(table, s6, sb, thresholds)
        p = np.array([pos[sid] for sid, _ in batch])
        for j, sj in enumerate(per):
            for c in cs.COMBOS:
                scores[c][j, p] = sj[c]
        path[p], deser[p] = cs.rules(reqs)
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
    out = {c: {} for c in cs.COMBOS}
    for name, sel, labels, groups in cs.variants(source, ids, info):
        for c in cs.COMBOS:
            rows = []
            for j in range(k):
                rows.append({"seed": None, "distinct": {"C": cs.set_metrics(
                    labels, scores[c][j, sel], thresholds[j][c], path[sel], deser[sel],
                    groups)}})
            out[c][name] = {"requests": {"normal": int((labels == 0).sum()),
                                         "attack": int((labels == 1).sum())}, "seeds": rows}
    return out


def low_fa_detection(table, field_scores, kinds, fpr=GRID_FPR):
    """Detection (option C) at fpr of the untouched validation requests (method request)."""
    best, _ = table.request_scores(field_scores)
    r = best["C"]
    t = tm.threshold_at(r[kinds == "normal"], fpr)
    return tm.rate(r[kinds == "attack"] > t), t


def choose(grid_rows):
    """Index of the chosen grid row: highest detection at 0.1%; a tie keeps the earlier one."""
    return max(range(len(grid_rows)), key=lambda i: (grid_rows[i]["join_detection_at_0.1pct"], -i))


# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--seeds", type=int, nargs="+", default=sr.DEFAULT_SEEDS)
    ap.add_argument("--name", default="tuna-combo-v6")
    ap.add_argument("--sources", nargs="+", default=["all"])
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--linear", default="seeds-v6", help="seed run of the linear model")
    ap.add_argument("--rule", choices=["all", "one-against"], default="one-against")
    ap.add_argument("--guard", choices=sorted(cs.GUARDS), default="validation-and-injected")
    ap.add_argument("--candidates", nargs="+", choices=[c for c in cs.COMBOS if c not in ("v4", "cnn")],
                    default=list(cs.CANDIDATES))
    ap.add_argument("--max-iter", type=int, default=1000)
    ap.add_argument("--train-limit", type=int, help="random sample of the training rows "
                    "(quick checks only; not a result)")
    args = ap.parse_args()

    seeds = list(dict.fromkeys(args.seeds))
    grid_seed = seeds[0]
    sources = (em.TEST_SOURCES if args.sources == ["all"] else
               [] if args.sources == ["none"] else args.sources)
    set_dir = mf.MODEL_DIR / V6["set"]
    train_path = set_dir / "train-fields.jsonl.gz"
    out_dir = mf.prepare_model_dir(mf.MODEL_DIR / args.name, args.force)
    t0, times = time.time(), {}

    cache = light_cache(V6["set"], V6["norm_version"])
    if (train_path.stat().st_size != cache.info["training_file_bytes"]
            or cf.sha256_file(train_path) != cache.info["training_file_sha256"]):
        sys.exit("the feature cache was made from another training file")
    rows, y, w, train_info = sr.training_rows(cache, V6)

    v6_path = mf.MODEL_DIR / args.linear / "models.joblib"
    bundle = joblib.load(v6_path)  # made by seed_runs.py in this repository
    by_seed = {m["seed"]: m for m in bundle["models"]}
    missing = [s for s in seeds if s not in by_seed]
    if missing:
        sys.exit(f"{args.linear} has no model for seeds {missing}")
    v6_models = [by_seed[s]["model"] for s in seeds]

    results = {c: {} for c in cs.COMBOS}
    checks, grid_rows = {}, []
    with mf.ParallelTransform(args.workers, V6["norm_version"], V6["feature_version"]) as pt, \
            hf.HandPool(args.workers) as hp:
        # 1. Hand features of the training rows.
        t1 = time.time()
        if args.train_limit and args.train_limit < len(y):
            pick = np.sort(np.random.default_rng(grid_seed).choice(len(y), args.train_limit,
                                                                   replace=False))
            rows, y, w = rows[pick], y[pick], tm.balance(w[pick].copy(), y[pick])
        X = training_matrix(train_path, rows, cache.n, hp)
        times["training_features"] = round(time.time() - t1)
        print(f"training features: {X.shape}, {times['training_features']} s", flush=True)

        # Validation: v6 field scores of every seed and the hand features, one time.
        t1 = time.time()
        val = tm.load_requests(set_dir / "val-requests.jsonl.gz")
        kinds = np.array([r["kind"] for r in val])
        normal = kinds == "normal"
        table = tm.FieldTable([r["fields"] for r in val], V6["min_chars"], V6["base64"],
                              V6["norm_version"])
        path, deser = cs.rules([r["fields"] for r in val])
        del val
        n = len(table.pairs)
        s6 = np.empty((len(seeds), n))
        H_val = np.empty((n, len(hf.NAMES)), dtype=np.float32)
        for i in range(0, n, 50000):
            pairs = table.pairs[i:i + 50000]
            Xv = pt(pairs)
            for j, m in enumerate(v6_models):
                s6[j, i:i + 50000] = m.decision_function(Xv)
            H_val[i:i + 50000] = hp(pairs)
        times["validation_features"] = round(time.time() - t1)

        # 2. Grid (seed grid_seed, validation only).
        t1 = time.time()
        grid_models = []
        for g in GRID:
            t2 = time.time()
            m = train_boost(X, y, w, g, grid_seed, args.max_iter)
            sb = m.decision_function(H_val)
            det_join, t_join = low_fa_detection(table, (s6[0] + sb) / 2, kinds)
            det_alone, _ = low_fa_detection(table, sb, kinds)
            grid_rows.append({"setting": g, "iterations": int(m.n_iter_),
                              "join_detection_at_0.1pct": det_join, "join_threshold": t_join,
                              "tuna_alone_detection_at_0.1pct": det_alone,
                              "seconds": round(time.time() - t2)})
            grid_models.append(m)
            print(f"grid {g}: {m.n_iter_} rounds, join {det_join:.4f}, alone {det_alone:.4f}, "
                  f"{grid_rows[-1]['seconds']} s", flush=True)
        best = choose(grid_rows)
        setting = GRID[best]
        times["grid"] = round(time.time() - t1)
        print(f"chosen setting: {setting}", flush=True)

        # 3. The chosen setting for every seed.
        t1 = time.time()
        boost = {grid_seed: grid_models[best]}
        del grid_models
        for s in seeds[1:]:
            boost[s] = train_boost(X, y, w, setting, s, args.max_iter)
            print(f"seed {s}: {boost[s].n_iter_} rounds", flush=True)
        boost_models = [boost[s] for s in seeds]
        del X
        times["seed_training"] = round(time.time() - t1)
        joblib.dump({"setting": setting, "fixed": BOOST_FIXED, "max_iter": args.max_iter,
                     "feature_names": hf.NAMES, "seeds": seeds,
                     "models": [{"seed": s, "model": boost[s], "iterations": int(boost[s].n_iter_)}
                                for s in seeds]},
                    out_dir / "models.joblib")

        # 4. Validation thresholds and results.
        sb = np.vstack([m.decision_function(H_val) for m in boost_models])
        del H_val
        per, keys = cs.all_scores(table, s6, sb, with_keys=True)
        thresholds = []
        for j, seed in enumerate(seeds):
            th = {c: tm.distinct_threshold(per[j][c][normal], keys[j][c][normal])
                  for c in cs.FIELD_COMBOS + ("mean_request",)}
            th["and"] = 0.0
            thresholds.append(th)
            checks[str(seed)] = {"v6_threshold": th["v4"],
                                 "seeds_v6_threshold": by_seed[seed]["thresholds"]["distinct"]["C"]}
        per, _ = cs.all_scores(table, s6, sb, thresholds)
        for c in cs.COMBOS:
            results[c]["validation"] = [
                {"seed": seed, "distinct": {"C": cs.injected_metrics(
                    kinds, per[j][c], thresholds[j][c], path, deser)}}
                for j, seed in enumerate(seeds)]
        del table, s6, sb, per, keys

        # Injected test.
        t1 = time.time()
        test = tm.load_requests(set_dir / "test-requests.jsonl.gz")
        kinds = np.array([r["kind"] for r in test])
        table, s6, sb = score_table([r["fields"] for r in test], v6_models, boost_models, pt, hp)
        path, deser = cs.rules([r["fields"] for r in test])
        del test
        per, _ = cs.all_scores(table, s6, sb, thresholds)
        for c in cs.COMBOS:
            results[c]["injected-test"] = [
                {"seed": seed, "distinct": {"C": cs.injected_metrics(
                    kinds, per[j][c], thresholds[j][c], path, deser)}}
                for j, seed in enumerate(seeds)]
        del table, s6, sb, per
        times["injected-test"] = round(time.time() - t1)
        print(f"injected test: {times['injected-test']} s", flush=True)

        for source in sources:
            t1 = time.time()
            res = score_source(source, v6_models, boost_models, pt, hp, thresholds)
            for c in cs.COMBOS:
                for variant in res[c].values():
                    for j, row in enumerate(variant["seeds"]):
                        row["seed"] = seeds[j]
                results[c][source] = res[c]
            times[source] = round(time.time() - t1)
            print(f"{source}: {times[source]} s", flush=True)
    times["total"] = round(time.time() - t0)

    # 5. Effects against v6, the decision and the check.
    base5 = cs.seeds_v4_values(args.linear)
    effects, means = cs.compare(results, base5, args.rule)
    decision = cs.decide({c: effects[c] for c in args.candidates}, means, cs.GUARDS[args.guard])
    diffs = []
    for (source, variant, m), v in base5.items():
        mine = cs.values(results["v4"], source, variant, m) if source in results["v4"] else {}
        diffs += [[source, variant, m, s, v[s], mine[s]] for s in mine if s in v and mine[s] != v[s]]
    checks["v6_equals_seeds_v6"] = {"different": diffs[:20], "count": len(diffs)}

    inputs = [v6_path, mf.MODEL_DIR / args.linear / "manifest.json", train_path,
              fc.cache_dir(V6["set"], V6["norm_version"]) / "rows.npz",
              set_dir / "val-requests.jsonl.gz", set_dir / "test-requests.jsonl.gz"]
    for source in sources:
        inputs += [cf.COMMON_DIR / f"{source}-v1" / "requests.jsonl.gz",
                   cf.COMMON_DIR / f"{source}-fields-v1" / "fields.jsonl.gz"]
    inputs += [Path(m.__file__) for m in (cs, hf, mf, tm, sr, em, pr, dr, fc)]
    cf.write_manifest(
        out_dir, script=Path(__file__), inputs=inputs,
        counts={"seeds": len(seeds), "training_rows": int(len(y)),
                "training_attack_rows": int(y.sum())},
        notes=["Plan B: the TUNA hand-feature model (HistGradientBoosting on Tuna's 78 hand "
               "features, ported from the TUNA branch, commit a51f9d7) joined with v6.",
               "Slot names of combine_scores.py: 'v4' is v6 (seeds-v6) and 'cnn' is the TUNA "
               "model; see 'names'.",
               "Grid: seed " + str(grid_seed) + ", validation only; chosen = highest detection "
               "of mean_logit at 0.1% of the untouched validation requests (method request).",
               "Option C, threshold method distinct (1% of the untouched validation requests); "
               "'and' uses the distinct thresholds of v6 and the TUNA model.",
               "effect = join minus v6, paired by seed; clear = "
               + ("all seeds have" if args.rule == "all" else "all but one seed have")
               + " the sign of the mean and |mean| > the spread of the 5 seeds of seeds-v6.",
               "Decision rule (set before the run): kept = not clearly worse than v6 on "
               + ("validation and " if args.guard != "injected" else "")
               + "injected-test detection and false alarms; chosen = highest validation "
               "detection, then lowest injected-test false alarms. The group presents the "
               "joint model in any case; the rule says whether it replaces v6.",
               "detection_at_1pct_on_this_set sets a threshold on the test set: ranking only."]
              + (["--train-limit: a sample of the training rows; a quick check, not a result."]
                 if args.train_limit else []),
        extra={"names": NAMES, "linear": args.linear, "set": V6["set"], "seeds": seeds,
               "training": train_info, "train_limit": args.train_limit,
               "max_iter": args.max_iter, "fixed": BOOST_FIXED, "grid": grid_rows,
               "setting": setting, "combinations": list(cs.COMBOS),
               "candidates": args.candidates, "rule": args.rule, "guard": args.guard,
               "thresholds": {str(s): th for s, th in zip(seeds, thresholds)},
               "decision": decision, "checks": checks, "means": means, "effects": effects,
               "seconds": times,
               "memory": {"process_peak_rss_mb": round(
                   resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024)},
               "results": results})
    print(f"decision: {decision}")
    print(f"v6 check: {checks['v6_equals_seeds_v6']['count']} different values")
    for key, _, _ in cs.SETS:
        line = [f"{key:16}"]
        for c in cs.COMBOS:
            m = means[c].get(key)
            if m:
                fa = m.get("false_alarms")
                label = {"v4": "v6", "cnn": "tuna"}.get(c, c)
                line.append(f"{label} {m['detection'] * 100:.2f}/"
                            + ("-" if fa is None else f"{fa * 100:.2f}"))
        print("  ".join(line))


if __name__ == "__main__":
    main()
