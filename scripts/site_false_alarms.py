"""False alarms per site on validation and on the injected test, and site-balanced thresholds
(docs/model-results.md, "Bigger validation set"). No training; nothing is chosen from the
injected test.

The models score the validation and injected-test requests of a training set
(train_model.FieldTable with the v4/v5 settings, option C). A false alarm is an untouched normal
request above the threshold. For each model and set: the false alarms, the number of sites with a
false alarm, and how concentrated they are (the share of the top 1 and top 3 sites).

Thresholds, all from the untouched validation requests (1%):
    distinct       the method of v3-v5: each (location, normalized value) of the top field counts
                   once (train_model.distinct_threshold)
    site-distinct  each site counts equally: the distinct top values of a site share the weight 1
                   of that site, and at most 1% of the total weight is above the threshold
    site-request   each site counts equally: the normal requests of a site share its weight 1
The site-balanced thresholds are chosen on validation only; the injected test only shows the
effect. Each seed is paired with the same seed of the base family (--base, default the linear
runs): clear = at least 4 of 5 seeds have the sign of the mean and the mean is larger than the
spread of the base seeds (compare_ablations.verdict).

Input:   data/processed/model/<run>/manifest.json and model-<seed>.pt (CNN runs, cnn_train.py)
         data/processed/model/<linear>/models.joblib (seed_runs.py)
         data/processed/model/<set>/val-requests.jsonl.gz and test-requests.jsonl.gz
Output:  data/processed/model/<name>/manifest.json

Run from the repository root (GPU for the CNN), with a memory limit (README):
    .venv/bin/python -I scripts/site_false_alarms.py --set training-set-v5 --linear seeds-v5 \
        --runs cnn-v5 cnn-v5-seeds --name site-false-alarms-v5
"""

from __future__ import annotations

import argparse
import collections
import json
import resource
import statistics
import sys
import time
from pathlib import Path

import joblib
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402
import compare_ablations as ca  # noqa: E402
import model_features as mf  # noqa: E402
import seed_runs as sr  # noqa: E402
import train_model as tm  # noqa: E402

V5 = sr.PRESETS["v4"]  # the scoring settings of v4 and v5 are the same
METHODS = ("distinct", "site-distinct", "site-request")


# ---------------------------------------------------------------------------
# Thresholds and site counts (pure functions; tests/test_site_false_alarms.py)

def weighted_threshold(scores, weights, fpr=tm.TARGET_FPR) -> float:
    """Lowest threshold t (one of the scores) with at most fpr of the total weight above t
    (alarm: score > t). With equal weights it is train_model.threshold_at()."""
    s = np.asarray(scores, dtype=np.float64)
    w = np.asarray(weights, dtype=np.float64)
    order = np.argsort(-s, kind="stable")
    s, w = s[order], w[order]
    cum = np.cumsum(w)
    allowed = fpr * cum[-1]
    m = int(np.searchsorted(cum, allowed + 1e-9 * cum[-1], side="right"))
    # ties: an alarm needs score > t, so the threshold may not split equal scores
    return float(s[min(m, len(s) - 1)])


def site_distinct_threshold(scores, keys, sites, fpr=tm.TARGET_FPR) -> float:
    """Each site has the weight 1, shared by its distinct top keys (highest score per key)."""
    per = {}
    for sc, k, site in zip(np.asarray(scores, dtype=np.float64), keys, sites):
        if sc > per.get((site, k), -np.inf):
            per[(site, k)] = sc
    n = collections.Counter(site for site, _ in per)
    return weighted_threshold(list(per.values()), [1.0 / n[site] for site, _ in per], fpr)


def site_request_threshold(scores, sites, fpr=tm.TARGET_FPR) -> float:
    """Each site has the weight 1, shared by its normal requests."""
    n = collections.Counter(sites)
    return weighted_threshold(scores, [1.0 / n[s] for s in sites], fpr)


def site_spread(alarm_sites) -> dict:
    """How the false alarms are spread over the sites (alarm_sites: the site of each one)."""
    c = collections.Counter(alarm_sites)
    total = sum(c.values())
    top = [n for _, n in c.most_common(3)]
    return {"false_alarms": total, "sites": len(c),
            "top1_share": round(top[0] / total, 4) if total else None,
            "top3_share": round(sum(top) / total, 4) if total else None,
            "top_sites": dict(c.most_common(5))}


def thresholds(best, keys, sites, normal) -> dict:
    s, k, st = best[normal], keys[normal], [x for x, n in zip(sites, normal) if n]
    return {"distinct": tm.distinct_threshold(s, k),
            "site-distinct": site_distinct_threshold(s, k, st),
            "site-request": site_request_threshold(s, st)}


def set_result(best, kinds, sites, t) -> dict:
    normal, attack, swap = kinds == "normal", kinds == "attack", kinds == "swap"
    fa = normal & (best > t)
    return {"false_alarms": tm.rate(best[normal] > t), "detection": tm.rate(best[attack] > t),
            "swap_false_alarms": tm.rate(best[swap] > t),
            "per_site": site_spread([s for s, a in zip(sites, fa) if a])}


# ---------------------------------------------------------------------------

def load_set(path):
    requests = tm.load_requests(path)
    kinds = np.array([r["kind"] for r in requests])
    sites = [r["site"] for r in requests]
    table = tm.FieldTable([r["fields"] for r in requests], V5["min_chars"], V5["base64"],
                          V5["norm_version"])
    return table, kinds, sites


def score(table, cnn, linear, workers):
    """Option C request scores and top keys of each model."""
    import cnn_data as cd
    with cd.EncodePool(workers, V5["norm_version"]) as pool:
        ps = table.pair_scores([m[3] for m in cnn], pool) if cnn else []
    with mf.ParallelTransform(workers, V5["norm_version"], V5["feature_version"]) as pt:
        ps += table.pair_scores([m[3] for m in linear], pt) if linear else []
    out = []
    for p in ps:
        best, top = table.request_scores(p)
        out.append((best["C"], table.top_keys(top["C"])))
    return out


def summary(results, families, base_family):
    """Means over the seeds per family and method, and the effects against the base family
    (distinct threshold), paired by seed."""
    out = {}
    metrics = [("validation", "false_alarms"), ("validation", "detection"),
               ("injected-test", "false_alarms"), ("injected-test", "detection")]
    for fam, runs in families.items():
        rows = [r for run in runs for r in results[run].values()]
        out[fam] = {}
        for m in METHODS:
            res = {f"{s} {k}": statistics.fmean(r[m][s][k] for r in rows) for s, k in metrics}
            for s in ("validation", "injected-test"):
                per = [r[m][s]["per_site"] for r in rows]
                res[f"{s} sites"] = statistics.fmean(p["sites"] for p in per)
                shares = [p["top1_share"] for p in per if p["top1_share"] is not None]
                res[f"{s} top1_share"] = statistics.fmean(shares) if shares else None
                shares = [p["top3_share"] for p in per if p["top3_share"] is not None]
                res[f"{s} top3_share"] = statistics.fmean(shares) if shares else None
            out[fam][m] = res
    base = {int(seed): r for run in families[base_family]
            for seed, r in results[run].items()}
    effects = {}
    for fam, runs in families.items():
        run_rows = {int(seed): r for run in runs for seed, r in results[run].items()}
        for m in METHODS:
            if fam == base_family and m == "distinct":
                continue
            for s, k in metrics:
                b = {seed: r["distinct"][s][k] for seed, r in base.items()}
                x = {seed: r[m][s][k] for seed, r in run_rows.items()}
                p = ca.paired(b, x, fix=True)
                if p:
                    effects.setdefault(f"{fam} {m}", {})[f"{s} {k}"] = p
    return out, effects


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--set", default="training-set-v5")
    ap.add_argument("--runs", nargs="*", default=["cnn-v5", "cnn-v5-seeds"], help="CNN runs")
    ap.add_argument("--linear", nargs="*", default=["seeds-v5"], help="seed runs (linear)")
    ap.add_argument("--name", default="site-false-alarms-v5")
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    import cnn_model as cm
    import torch

    torch.set_num_threads(2)
    device = "cuda" if torch.cuda.is_available() else "cpu"
    t0 = time.time()
    out_dir = mf.prepare_model_dir(mf.MODEL_DIR / args.name, args.force)
    set_dir = mf.MODEL_DIR / args.set
    cnn, linear, inputs = [], [], []  # (run, seed, stored distinct threshold, model)
    for run in args.runs:
        man = json.loads((mf.MODEL_DIR / run / "manifest.json").read_text(encoding="utf-8"))
        th = {r["seed"]: r["thresholds"]["distinct"]["C"] for r in man["results"]["validation"]}
        for seed in man["seeds"]:
            p = mf.MODEL_DIR / run / f"model-{seed}.pt"  # a file of this repository
            cnn.append((run, seed, th[seed], cm.load_scorer(p, man["model_config"], device)))
            inputs.append(p)
    for run in args.linear:
        p = mf.MODEL_DIR / run / "models.joblib"  # made by seed_runs.py in this repository
        bundle = joblib.load(p)
        if bundle["settings"]["feature_version"] != V5["feature_version"]:
            sys.exit(f"{run}: other feature version")
        linear += [(run, m["seed"], m["thresholds"]["distinct"]["C"], m["model"])
                   for m in bundle["models"]]
        inputs.append(p)
    models = cnn + linear
    sets = {}
    for key, fname in (("validation", "val-requests.jsonl.gz"),
                       ("injected-test", "test-requests.jsonl.gz")):
        table, kinds, sites = load_set(set_dir / fname)
        sets[key] = (kinds, sites, score(table, cnn, linear, args.workers))
        inputs.append(set_dir / fname)
        del table
        print(f"{key}: scored ({round(time.time() - t0)} s)", flush=True)
    vk, vs, vscores = sets["validation"]
    tk, ts, tscores = sets["injected-test"]
    vnormal = vk == "normal"
    results, checks = {}, []
    for j, (run, seed, stored, _) in enumerate(models):
        th = thresholds(vscores[j][0], vscores[j][1], vs, vnormal)
        checks.append(abs(th["distinct"] - stored))
        results.setdefault(run, {})[str(seed)] = {
            m: {"threshold": th[m],
                "validation": set_result(vscores[j][0], vk, vs, th[m]),
                "injected-test": set_result(tscores[j][0], tk, ts, th[m])} for m in METHODS}
        r = results[run][str(seed)]
        print(f"{run} {seed}: " + "; ".join(
            f"{m} val {r[m]['validation']['false_alarms']} test {r[m]['injected-test']['false_alarms']}"
            f"/{r[m]['injected-test']['detection']}" for m in METHODS), flush=True)
    families = {"linear": args.linear, "cnn": args.runs}
    families = {k: v for k, v in families.items() if v}
    means, effects = summary(results, families, "linear" if args.linear else "cnn")
    counts = {f"{k} {n}": int((kinds == n).sum()) for k, (kinds, _, _) in sets.items()
              for n in ("normal", "attack", "swap")}
    counts.update({f"{k} sites": len({s for s, n in zip(st, kinds == "normal") if n})
                   for k, (kinds, st, _) in sets.items()})
    cf.write_manifest(
        out_dir, script=Path(__file__), inputs=inputs + [Path(mf.__file__), Path(tm.__file__)],
        counts=counts,
        notes=["Option C. False alarm: an untouched normal request above the threshold.",
               "Thresholds from the untouched validation requests (1%): distinct (v3-v5 method), "
               "site-distinct (each site weight 1, shared by its distinct top values), "
               "site-request (each site weight 1, shared by its requests).",
               "per_site: sites with a false alarm, the share of the top 1 and top 3 sites.",
               "effects: family and method minus the base family with the method distinct, "
               "paired by seed; clear = at least 4 of 5 seeds have the sign of the mean and "
               "|mean| > the spread of the base seeds. The injected test chooses nothing."],
        extra={"set": args.set, "runs": args.runs, "linear": args.linear, "results": results,
               "means": means, "effects": effects,
               "checks": {"distinct_threshold_max_difference_to_run": max(checks)},
               "seconds": round(time.time() - t0),
               "memory": {"process_peak_rss_mb": round(
                   resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024)}})
    for fam, by_m in means.items():
        for m, res in by_m.items():
            print(fam, m, {k: (round(v, 4) if isinstance(v, float) else v) for k, v in res.items()})
    for k, e in effects.items():
        print(k, {m: f"{p['mean']:+.4f} {p['same_sign']}/{p['seeds']} {p['verdict']}"
                  for m, p in e.items()})


if __name__ == "__main__":
    main()
