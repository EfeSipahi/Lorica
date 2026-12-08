"""Step 1 of docs/improvement-plan.md: train one fixed setting with several seeds, and compare
versions and changes by the mean and the range over the seeds, not by one run.

Input:   data/processed/model/cache/<set>-norm<v>/   the feature cache (scripts/feature_cache.py)
         data/processed/model/<set>/val-requests.jsonl.gz and test-requests.jsonl.gz
         data/processed/common/<source>-v1/requests.jsonl.gz, <source>-fields-v1/fields.jsonl.gz
Output:  data/processed/model/<name>/
    models.joblib   one model per seed, with its validation thresholds and the settings
    manifest.json   per seed: validation and test-set results; a summary over the seeds (mean,
                    min, max and standard deviation) per test set, threshold method and option

Training reads the cache, so the n-grams are made one time for all passes and seeds. Each seed
sets the training order (random.Random(seed).shuffle of the rows before each pass, as in
train_model.py) and the SGD random_state. The training set stays the same. With seed 2026 and an
unchanged preset, the model is exactly the baseline model (the manifest records this check).

Scoring makes the features of each batch one time and scores it with all seed models. Each seed
gets its own thresholds on validation (both methods; the preset gives the main one). Test sets
never set a threshold. Options B and C are given; C is the main option.

Presets (the settings of the baselines; baseline-v3: the setting that its grid chose):
    v2  training-set-v2, normal weight log, alpha 2e-6, 3 passes, no type cap, feature version 1,
        no base64, threshold method "request"
    v3  training-set-v3, normal weight sqrt, alpha 1e-6, 3 passes, type cap 0.25, feature version
        2, base64, threshold method "distinct"
    v4  the v3 setting on training-set-v4 (step B1 fixes, step B4 cmdi and log4shell values)
    v5  the v3 setting on training-set-v5 (v4 and the step B5 normal values)

Switches for one change at a time (no rebuild of the training set):
    --exclude-origin swap url-value base64-decoded   leave out training rows of these origins
    --type-cap 0, --normal-weight log|none, --alpha, --epochs
    --feature-version 1, --drop-features passes length   (extra columns of feature version 2)
    --no-base64 (do not score the text inside base64 values), --threshold-method request
Changes to the attack values, the injection or the normal sample need a new training set
(build_training_set.py) and a new cache.

Run from the repository root (first: feature_cache.py build --set <set>):
    .venv/bin/python -I scripts/seed_runs.py --preset v3 [--name seeds-v3] [--seeds 2026 ...]
    .venv/bin/python -I scripts/seed_runs.py --preset v3 --exclude-origin swap --name seeds-v3-no-swap
"""

from __future__ import annotations

import argparse
import json
import random
import statistics
import sys
import time
from pathlib import Path

import joblib
import numpy as np
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import roc_auc_score

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402
import evaluate_model as em  # noqa: E402
import feature_cache as fc  # noqa: E402
import model_features as mf  # noqa: E402
import path_rules as pr  # noqa: E402
import train_model as tm  # noqa: E402

PRESETS = {
    "v2": {"set": "training-set-v2", "normal_weight": "log", "alpha": 2e-6, "epochs": 3,
           "type_cap": 0.0, "feature_version": 1, "base64": False, "threshold_method": "request",
           "min_chars": 3, "norm_version": 2, "exclude_origin": [], "drop_features": [],
           "baseline": "baseline-v2"},
    "v3": {"set": "training-set-v3", "normal_weight": "sqrt", "alpha": 1e-6, "epochs": 3,
           "type_cap": 0.25, "feature_version": 2, "base64": True, "threshold_method": "distinct",
           "min_chars": 3, "norm_version": 2, "exclude_origin": [], "drop_features": [],
           "baseline": "baseline-v3"},
}
# v4: the v3 setting on training-set-v4 (B1 fixes, B4 cmdi and log4shell values)
PRESETS["v4"] = dict(PRESETS["v3"], set="training-set-v4", baseline="baseline-v4")
# v5: the v4 setting on training-set-v5 (step B5); seed 2026 is baseline-v5.
PRESETS["v5"] = dict(PRESETS["v4"], set="training-set-v5", baseline="baseline-v5")
# v6: the v5 setting with normalization 3 (line breaks kept) on training-set-v6 (step B6);
# the baseline model is made after the keep decision, so the check is not done here.
PRESETS["v6"] = dict(PRESETS["v5"], set="training-set-v6", norm_version=3, baseline=None)
DEFAULT_SEEDS = [2026, 2027, 2028, 2029, 2030]
METHODS = ("request", "distinct")
OPTIONS = ("B", "C")  # C is the main option
METRICS = ("detection", "false_alarms", "roc_auc", "detection_at_1pct_on_this_set")


# ---------------------------------------------------------------------------
# Training

def training_rows(cache, s):
    """Rows of the cache that are trained (file order), labels and sample weights, computed as
    in train_model.py."""
    c = cache.columns
    keep = np.ones(cache.n, dtype=bool)
    if s["min_chars"] > 0:
        keep &= c["strip_len"] >= s["min_chars"]
    origins = cache.info["origins"]
    excluded = {}
    for name in s["exclude_origin"]:
        if name not in origins:
            sys.exit(f"unknown origin {name!r}; the training set has {origins}")
        hit = c["origin"] == origins.index(name)
        excluded[name] = int((hit & keep).sum())
        keep &= ~hit
    rows = np.nonzero(keep)[0]
    y = c["label"][rows].astype(np.int8)
    copies = c["copies"][rows].astype(np.float64)
    attack_rows = np.nonzero(y == 1)[0]
    names = cache.info["attack_types"]
    types = [names[t] for t in c["attack_type"][rows[attack_rows]]]
    factors = tm.type_cap_factors(types, np.ones(len(attack_rows)), s["type_cap"])
    w = tm.normal_weights(copies, y, s["normal_weight"])
    w[attack_rows] *= np.array([factors[t] for t in types])
    w = tm.balance(w, y)
    info = {"rows": int(len(rows)), "normal": int((y == 0).sum()), "attack": int((y == 1).sum()),
            "skipped_short": int((c["strip_len"] < s["min_chars"]).sum()) if s["min_chars"] else 0,
            "excluded_by_origin": excluded, "type_cap_factors": factors}
    return rows, y, w, info


def train_seed(cache, rows, y, w, s, seed, batch):
    rng = random.Random(seed)
    order = list(range(len(rows)))
    model = SGDClassifier(loss="log_loss", alpha=s["alpha"], random_state=seed)
    for _ in range(s["epochs"]):
        rng.shuffle(order)
        for i in range(0, len(order), batch):
            idx = order[i:i + batch]
            X = cache.rows(rows[idx], s["feature_version"], s["drop_features"])
            model.partial_fit(X, y[idx], classes=[0, 1], sample_weight=w[idx])
    return model


# ---------------------------------------------------------------------------
# Metrics (the same definitions as evaluate_model.metrics, in numpy)

def type_groups(labels, types):
    """Attack request indices per attack type ("(none)" when a request has no type)."""
    groups = {}
    for i in np.nonzero(labels == 1)[0]:
        for name in types[i] or ("(none)",):
            groups.setdefault(name, []).append(i)
    return {k: np.asarray(v) for k, v in sorted(groups.items())}


def quick_metrics(labels, scores, t, rule=None, groups=None):
    normal, attack = scores[labels == 0], scores[labels == 1]
    res = {"detection": tm.rate(attack > t), "false_alarms": tm.rate(normal > t)}
    if len(normal) and len(attack):
        res["roc_auc"] = round(float(roc_auc_score(labels, scores)), 4)
        res["detection_at_1pct_on_this_set"] = tm.rate(attack > tm.threshold_at(normal))
    if rule is not None:
        either = rule | (scores > t)
        res["model_or_rule"] = {"detection": tm.rate(either[labels == 1]),
                                "false_alarms": tm.rate(either[labels == 0])}
    if groups is not None:
        res["per_attack_type"] = {k: tm.rate(scores[v] > t) for k, v in groups.items()}
    return res


def lean_injected(res, per_type=False):
    keep = ("threshold", "detection", "false_alarms", "swap_false_alarms", "roc_auc")
    out = {}
    for o in OPTIONS:
        out[o] = {k: res[o][k] for k in keep}
        if per_type:
            out[o]["per_attack_type"] = {k: v["detection"]
                                         for k, v in res[o]["per_attack_type"].items()}
    return out


# ---------------------------------------------------------------------------
# Scoring with all seeds

def score_tables(requests, models, score, s):
    """best[k][option]: request scores of seed model k (one transform for all models)."""
    table = tm.FieldTable(requests, s["min_chars"], s["base64"], s["norm_version"])
    ps = table.pair_scores(models, score)
    return table, [table.request_scores(p) for p in ps]


def validation(val, models, score, s, seeds):
    kinds = np.array([r["kind"] for r in val])
    normal = kinds == "normal"
    table, per = score_tables([r["fields"] for r in val], models, score, s)
    rule = np.array([pr.request_match(r["fields"]) is not None for r in val])
    out, thresholds = [], []
    for seed, (best, top) in zip(seeds, per):
        keys = {o: table.top_keys(top[o]) for o in top}
        th = {m: tm.set_thresholds(best, keys, normal, m) for m in METHODS}
        row = {"seed": seed, "thresholds": th}
        for m in METHODS:
            res, _ = tm.eval_injected(val, best, th[m])
            row[m] = lean_injected(res, per_type=(m == s["threshold_method"]))
            either = rule | (best["C"] > th[m]["C"])
            row[m]["C_or_rule"] = {"detection": tm.rate(either[kinds == "attack"]),
                                   "false_alarms": tm.rate(either[normal]),
                                   "swap_false_alarms": tm.rate(either[kinds == "swap"])}
        out.append(row)
        thresholds.append(th)
    rule_res = {"detection": tm.rate(rule[kinds == "attack"]),
                "false_alarms": tm.rate(rule[normal]),
                "swap_false_alarms": tm.rate(rule[kinds == "swap"])}
    return out, thresholds, rule_res


def injected_test(test, models, score, s, seeds, thresholds):
    kinds = np.array([r["kind"] for r in test])
    _, per = score_tables([r["fields"] for r in test], models, score, s)
    rule = np.array([pr.request_match(r["fields"]) is not None for r in test])
    out = []
    for seed, (best, _), th in zip(seeds, per, thresholds):
        row = {"seed": seed}
        for m in METHODS:
            res, _ = tm.eval_injected(test, best, th[m])
            row[m] = lean_injected(res)
            either = rule | (best["C"] > th[m]["C"])
            row[m]["C_or_rule"] = {"detection": tm.rate(either[kinds == "attack"]),
                                   "false_alarms": tm.rate(either[kinds == "normal"])}
        out.append(row)
    rule_res = {"detection": tm.rate(rule[kinds == "attack"]),
                "false_alarms": tm.rate(rule[kinds == "normal"]),
                "swap_false_alarms": tm.rate(rule[kinds == "swap"])}
    return out, rule_res


def source_scores(source, models, score, s, batch_fields=200000):
    """Request ids, request info, scores[seed, option, request] and the path rule."""
    info = em.load_request_info(source)
    ids = list(info)
    pos = {sid: i for i, sid in enumerate(ids)}
    scores = np.full((len(models), len(OPTIONS), len(ids)), tm.NO_FIELD)
    rule = np.zeros(len(ids), dtype=bool)
    batch, n_fields = [], 0

    def flush():
        _, per = score_tables([f for _, f in batch], models, score, s)
        p = np.array([pos[sid] for sid, _ in batch])
        for k, (best, _) in enumerate(per):
            for j, o in enumerate(OPTIONS):
                scores[k, j, p] = best[o]
        for (_, fields), i in zip(batch, p):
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
    return ids, info, scores, rule


def source_results(source, ids, info, scores, rule, seeds, thresholds, main_method,
                   methods=METHODS):
    """Results per seed on one test set. scores[seed, option, request]; thresholds[seed][method]
    [option]. scoring_runs.py gives only the method "distinct"."""
    variants = {"original": None}
    if source == "srbh-2020":
        variants["x-wad"] = None
    if source == "modsec-logs":
        variants = {"body logged": lambda sid: not info[sid][3]}
    out = {}
    for name, keep in variants.items():
        sel = np.arange(len(ids)) if keep is None else np.array(
            [i for i, sid in enumerate(ids) if keep(sid)], dtype=np.int64)
        labels = np.array([info[ids[i]][0] for i in sel], dtype=np.int8)
        types = [info[ids[i]][1] for i in sel]
        if name == "x-wad":
            xw = np.array([info[ids[i]][2] for i in sel])
            labels = np.where(xw, 1, labels).astype(np.int8)
            types = [("x-wad",) if x else t for x, t in zip(xw, types)]
        groups = type_groups(labels, types)
        r = rule[sel]
        res = {"requests": {"normal": int((labels == 0).sum()), "attack": int((labels == 1).sum())},
               "path_rule": {"detection": tm.rate(r[labels == 1]),
                             "false_alarms": tm.rate(r[labels == 0])},
               "seeds": []}
        for k, seed in enumerate(seeds):
            row = {"seed": seed}
            for m in methods:
                row[m] = {o: quick_metrics(labels, scores[k, j, sel], thresholds[k][m][o],
                                           rule=r if o == "C" else None,
                                           groups=groups if (o == "C" and m == main_method)
                                           else None)
                          for j, o in enumerate(OPTIONS)}
            res["seeds"].append(row)
        out[name] = res
    return out


# ---------------------------------------------------------------------------
# Summary over the seeds

def stats(values):
    v = [x for x in values if x is not None]
    if not v:
        return None
    out = {"mean": round(statistics.fmean(v), 4), "min": min(v), "max": max(v),
           "range": round(max(v) - min(v), 4)}
    out["std"] = round(statistics.stdev(v), 4) if len(v) > 1 else 0.0
    return out


def summarize_rows(rows, keys):
    """rows: per-seed dicts; keys: paths to numbers, for example ("distinct", "C", "detection")."""
    out = {}
    for path in keys:
        vals = []
        for r in rows:
            x = r
            for p in path:
                x = None if x is None else x.get(p)
            vals.append(x)
        st = stats(vals)
        if st is not None:
            node = out
            for p in path[:-1]:
                node = node.setdefault(p, {})
            node[path[-1]] = st
    return out


def summary(results, seeds):
    paths_val = [(m, o, k) for m in METHODS for o in ("B", "C")
                 for k in ("threshold", "detection", "false_alarms", "swap_false_alarms", "roc_auc")]
    paths_val += [(m, "C_or_rule", k) for m in METHODS for k in ("detection", "false_alarms")]
    out = {"validation": summarize_rows(results["validation"], paths_val),
           "injected-test": summarize_rows(results["injected-test"], paths_val)}
    paths = [(m, o, k) for m in METHODS for o in OPTIONS for k in METRICS]
    paths += [(m, "C", "model_or_rule", k) for m in METHODS for k in ("detection", "false_alarms")]
    for source in em.TEST_SOURCES:
        if source not in results:
            continue
        out[source] = {}
        for variant, res in results[source].items():
            out[source][variant] = summarize_rows(res["seeds"], paths)
            types = res["seeds"][0][results["main_method"]]["C"].get("per_attack_type") or {}
            out[source][variant]["per_attack_type_C"] = {
                t: stats([r[results["main_method"]]["C"]["per_attack_type"][t]
                          for r in res["seeds"]]) for t in types}
    return out


# ---------------------------------------------------------------------------
# Checks against the baseline model (seed 2026, unchanged preset)

def baseline_check(s, models, seeds, thresholds, results):
    if not s.get("baseline"):
        return {"done": False, "reason": "the preset has no baseline model"}
    if 2026 not in seeds:
        return {"done": False, "reason": "seed 2026 not in the run"}
    k = seeds.index(2026)
    bundle = joblib.load(mf.MODEL_DIR / s["baseline"] / "model.joblib")  # made in this repository
    base = bundle["model"]
    out = {"done": True, "baseline": s["baseline"],
           "coef_equal": bool(np.array_equal(base.coef_, models[k].coef_)
                              and np.array_equal(base.intercept_, models[k].intercept_)),
           "max_coef_difference": float(np.max(np.abs(base.coef_ - models[k].coef_))),
           "thresholds_equal": {o: thresholds[k][s["threshold_method"]][o] ==
                                bundle["thresholds"][o] for o in mf.HEADER_OPTIONS
                                if o in bundle["thresholds"]}}
    ev = mf.MODEL_DIR / s["baseline"] / "eval" / "manifest.json"
    if ev.exists():
        base_res = json.loads(ev.read_text(encoding="utf-8"))["results"]
        diffs, compared, missing = [], 0, 0
        for source in em.TEST_SOURCES:
            for variant, res in results.get(source, {}).items():
                mine = res["seeds"][k][s["threshold_method"]]
                for o in OPTIONS:
                    theirs = base_res.get(source, {}).get(variant, {}).get(o)
                    if theirs is None:
                        continue
                    pairs = [(key, theirs.get(key), mine[o].get(key)) for key in METRICS]
                    if o == "C":
                        pairs.append(("model_or_rule", theirs.get("model_or_rule"),
                                      mine[o].get("model_or_rule")))
                        pairs += [(f"type {t}", v["detection"],
                                   (mine[o].get("per_attack_type") or {}).get(t))
                                  for t, v in theirs.get("per_attack_type", {}).items()]
                    for key, a, b in pairs:
                        if a is None:  # older eval manifests have no model_or_rule
                            missing += 1
                            continue
                        compared += 1
                        if a != b:
                            diffs.append([source, variant, o, key, a, b])
        out["test_metrics_compared"] = compared
        out["test_metrics_not_in_baseline"] = missing
        out["test_metrics_different"] = diffs[:20]
    return out


# ---------------------------------------------------------------------------

def _span(st):
    if not st or st.get("mean") is None:
        return "-"
    return f"{st['mean']:.4f} [{st['min']:.4f}, {st['max']:.4f}]"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--preset", choices=sorted(PRESETS), required=True)
    ap.add_argument("--name", help="output folder (default seeds-<preset>)")
    ap.add_argument("--seeds", type=int, nargs="+", default=DEFAULT_SEEDS)
    ap.add_argument("--force", action="store_true", help="replace an existing output folder")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--batch", type=int, default=50000)
    ap.add_argument("--sources", nargs="+", default=["all"],
                    help="test sets to score: all, none (validation and injected test only), or names")
    ap.add_argument("--set")
    ap.add_argument("--normal-weight", choices=["none", "log", "sqrt"])
    ap.add_argument("--alpha", type=float)
    ap.add_argument("--epochs", type=int)
    ap.add_argument("--type-cap", type=float)
    ap.add_argument("--feature-version", type=int, choices=[1, 2])
    ap.add_argument("--base64", action=argparse.BooleanOptionalAction, default=None)
    ap.add_argument("--threshold-method", choices=list(METHODS))
    ap.add_argument("--min-chars", type=int)
    ap.add_argument("--exclude-origin", nargs="+", default=None)
    ap.add_argument("--drop-features", nargs="+", choices=sorted(fc.FEATURE_COLUMNS), default=None)
    args = ap.parse_args()

    s = dict(PRESETS[args.preset])
    for key in ("set", "normal_weight", "alpha", "epochs", "type_cap", "feature_version",
                "base64", "threshold_method", "min_chars", "exclude_origin", "drop_features"):
        v = getattr(args, key)
        if v is not None:
            s[key] = sorted(v) if isinstance(v, list) else v
    changed = sorted(k for k in s if s[k] != PRESETS[args.preset][k])
    if s["drop_features"] and s["feature_version"] != 2:
        sys.exit("--drop-features needs feature version 2")
    sources = (em.TEST_SOURCES if args.sources == ["all"] else
               [] if args.sources == ["none"] else args.sources)
    for src in sources:
        if src not in em.TEST_SOURCES:
            sys.exit(f"unknown test set {src}")
    seeds = list(dict.fromkeys(args.seeds))
    set_dir = mf.MODEL_DIR / s["set"]
    train_path = set_dir / "train-fields.jsonl.gz"
    cache_path = fc.cache_dir(s["set"], s["norm_version"])
    if not (cache_path / fc.INFO).exists():
        sys.exit(f"missing cache {cf.rel(cache_path)}: run feature_cache.py build --set {s['set']}"
                 f" --norm-version {s['norm_version']}")
    out_dir = mf.prepare_model_dir(mf.MODEL_DIR / (args.name or f"seeds-{args.preset}"), args.force)
    times = {}

    t0 = time.time()
    cache = fc.FeatureCache(cache_path, check_file=train_path)
    cache_info = dict(cache.info)
    times["load_cache"] = round(time.time() - t0)
    rows, y, w, train_info = training_rows(cache, s)
    print(f"cache: {cache.n:,} rows, {cache_info['nnz']:,} non-zeros, loaded in "
          f"{times['load_cache']} s; training rows {train_info['rows']:,} "
          f"({train_info['normal']:,} normal, {train_info['attack']:,} attack)", flush=True)
    models, times["train_seeds"] = [], {}
    for seed in seeds:
        t1 = time.time()
        models.append(train_seed(cache, rows, y, w, s, seed, args.batch))
        times["train_seeds"][str(seed)] = round(time.time() - t1)
        print(f"seed {seed}: trained in {times['train_seeds'][str(seed)]} s", flush=True)
    del cache, rows, y, w

    results = {"main_method": s["threshold_method"]}
    t1 = time.time()
    with mf.ParallelTransform(args.workers, s["norm_version"], s["feature_version"]) as pt:
        score = pt
        if s["drop_features"]:
            def score(pairs):
                return fc.drop_columns(pt(pairs), s["drop_features"], s["feature_version"])
        val = tm.load_requests(set_dir / "val-requests.jsonl.gz")
        results["validation"], thresholds, results["validation_path_rule"] = validation(
            val, models, score, s, seeds)
        del val
        times["validation"] = round(time.time() - t1)
        print(f"validation: {times['validation']} s", flush=True)
        t1 = time.time()
        test = tm.load_requests(set_dir / "test-requests.jsonl.gz")
        results["injected-test"], results["injected-test_path_rule"] = injected_test(
            test, models, score, s, seeds, thresholds)
        del test
        times["injected-test"] = round(time.time() - t1)
        for source in sources:
            t1 = time.time()
            ids, info, sc, rule = source_scores(source, models, score, s)
            results[source] = source_results(source, ids, info, sc, rule, seeds, thresholds,
                                             s["threshold_method"])
            times[source] = round(time.time() - t1)
            print(f"{source}: {len(ids):,} requests in {times[source]} s", flush=True)
    times["total"] = round(time.time() - t0)

    check = (baseline_check(s, models, seeds, thresholds, results) if not changed
             else {"done": False, "reason": f"settings changed: {changed}"})
    summ = summary(results, seeds)
    joblib.dump({"settings": s, "seeds": seeds,
                 "models": [{"seed": sd, "model": m, "thresholds": th}
                            for sd, m, th in zip(seeds, models, thresholds)]},
                out_dir / "models.joblib", compress=3)
    inputs = [train_path, set_dir / "val-requests.jsonl.gz", set_dir / "test-requests.jsonl.gz",
              Path(mf.__file__), Path(fc.__file__), Path(pr.__file__), Path(tm.__file__),
              Path(em.__file__)]
    for source in sources:
        inputs += [cf.COMMON_DIR / f"{source}-v1" / "requests.jsonl.gz",
                   cf.COMMON_DIR / f"{source}-fields-v1" / "fields.jsonl.gz"]
    cf.write_manifest(
        out_dir, script=Path(__file__), inputs=inputs,
        counts={"seeds": len(seeds), "train_rows": train_info["rows"],
                "train_normal": train_info["normal"], "train_attack": train_info["attack"]},
        notes=["Each seed: its own training order and SGD random_state; the same training set.",
               "Thresholds per seed on validation, both methods; 'main_method' is the preset's.",
               "Summary: mean, min, max, range and standard deviation (n - 1) over the seeds.",
               "Option C is the main option; srbh-2020 x-wad counts the X-WAD rows as attacks; "
               "modsec-logs gives only the requests with a logged body.",
               "detection_at_1pct_on_this_set sets a threshold on the test set: ranking only."],
        extra={"preset": args.preset, "settings": s, "changed_from_preset": changed,
               "seeds": seeds, "cache": {k: cache_info[k] for k in
                                         ("rows", "nnz", "bytes", "seconds", "norm_version",
                                          "training_file_sha256")},
               "training": train_info, "baseline_check": check, "seconds": times,
               "summary": summ, "results": results})
    print(f"baseline check: {check}")
    for source in ["validation", "injected-test"] + sources:
        for variant, node in ([("", summ[source])] if source in ("validation", "injected-test")
                              else summ[source].items()):
            m = node.get(s["threshold_method"], {}).get("C", {})
            print(f"{source:15} {variant:12} C: detection {_span(m.get('detection'))}  "
                  f"false alarms {_span(m.get('false_alarms'))}")


if __name__ == "__main__":
    main()
