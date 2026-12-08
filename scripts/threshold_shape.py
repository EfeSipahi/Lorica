"""A distinct threshold key that near-copies of one site cannot fill (improvement step 2).

The method "distinct" counts each (location, normalized value) of the top field once. Values that
differ only in digits (image numbers, ids, dates) still count as many values, so many near-copies
of one validation site can fill the 1% line and set the threshold (docs/model-results.md, "Why
seed 2026 has a threshold of 0.36"). The method "shape" uses the same key, but each run of digits
is one "0". The method "request" (1% of the normal requests) is shown for comparison.

Validation only: no test set is read. Option C. For each seed of a seed run:
    full       threshold on all normal validation requests; false alarms (normal, swap) and
               detection on validation
    top_keys   the normal keys above the threshold: how many, and the share of the largest site
    halves     the validation sites in two halves (sha256 of the site name): threshold on one
               half, false alarms and detection on the other half, both ways
    bootstrap  200 resamples of the validation sites (with replacement): the spread of the
               threshold

Decision rule (set before the run): "shape" is kept when, in both seed runs, (1) the bootstrap
standard deviation of the threshold is lower than with "distinct" for at least 4 of the 5 seeds,
(2) the mean gap between the two half thresholds is lower, and (3) the mean validation false
alarms (full) stay at most 2.5%. Then the injected test is a guard only (model alone, main seed:
false alarms at most 1.0%); it is checked in a separate step.

Output: data/processed/model/<name>/manifest.json (default threshold-shape-v1)

Run from the repository root:
    .venv/bin/python -I scripts/threshold_shape.py [--runs seeds-v5 seeds-v5-val30] [--force]
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
import time
from pathlib import Path

import joblib
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402
import feature_cache as fc  # noqa: E402
import model_features as mf  # noqa: E402
import train_model as tm  # noqa: E402

METHODS = ("request", "distinct", "shape")
BOOTSTRAP = 200
_DIGITS = re.compile(r"\d+")


def shape(text: str) -> str:
    """The shape of a normalized value: each run of digits is one "0"."""
    return _DIGITS.sub("0", text)


def pair_key_ids(table, version, use_shape):
    """Key id of each distinct pair of the table: (location, normalized value or its shape)."""
    ids = {}
    out = np.empty(len(table.pairs), dtype=np.int64)
    for i, (loc, v) in enumerate(table.pairs):
        n = mf.normalize(v, version)
        out[i] = ids.setdefault((loc, shape(n) if use_shape else n), len(ids))
    return out


def per_key_max(scores, keys):
    """Highest score of each key (keys: int array)."""
    if not len(keys):
        return np.empty(0)
    order = np.lexsort((scores, keys))
    k = keys[order]
    last = np.r_[k[1:] != k[:-1], True]
    return scores[order][last]


def threshold(method, scores, keys):
    if method == "request":
        return tm.threshold_at(scores)
    return tm.threshold_at(per_key_max(scores, keys))


def rate(mask):
    return round(float(np.mean(mask)), 4) if len(mask) else None


def half_of(site):
    return int(hashlib.sha256(site.encode()).hexdigest(), 16) % 2


def seed_results(best, keys, kinds, sites, rng_seed):
    """Results of the three methods for one model (option C scores in best)."""
    normal, attack, swap = kinds == "normal", kinds == "attack", kinds == "swap"
    halves = np.array([half_of(s) for s in sites])
    normal_sites = sorted(set(sites[normal]))
    site_index = {s: np.nonzero(normal & (sites == s))[0] for s in normal_sites}
    out = {}
    for m in METHODS:
        k = keys[m]
        t = threshold(m, best[normal], k[normal])
        res = {"threshold": round(t, 4), "false_alarms": rate(best[normal] > t),
               "swap_false_alarms": rate(best[swap] > t), "detection": rate(best[attack] > t)}
        if m != "request":
            above = normal & (best > t)
            key_site = {}
            for i in np.nonzero(above)[0]:
                if k[i] not in key_site or best[i] > best[key_site[k[i]]]:
                    key_site[k[i]] = i
            owners = [sites[i] for i in key_site.values()]
            if owners:
                top, n = max(((s, owners.count(s)) for s in set(owners)), key=lambda x: x[1])
                res["top_keys"] = {"keys": len(owners), "sites": len(set(owners)),
                                   "largest_site_share": round(n / len(owners), 3)}
        hs = {}
        for h in (0, 1):
            fit, other = normal & (halves == h), halves != h
            th = threshold(m, best[fit], k[fit])
            hs[f"set_on_half_{h}"] = {
                "threshold": round(th, 4),
                "false_alarms_other_half": rate(best[normal & other] > th),
                "detection_other_half": rate(best[attack & other] > th)}
        hs["threshold_gap"] = round(abs(hs["set_on_half_0"]["threshold"]
                                        - hs["set_on_half_1"]["threshold"]), 4)
        res["halves"] = hs
        rng = np.random.default_rng(rng_seed)
        ths = []
        for _ in range(BOOTSTRAP):
            pick = rng.integers(0, len(normal_sites), len(normal_sites))
            idx = np.concatenate([site_index[normal_sites[p]] for p in pick])
            ths.append(threshold(m, best[idx], k[idx]))
        ths = np.array(ths)
        res["bootstrap"] = {"std": round(float(ths.std()), 4),
                            "p05": round(float(np.percentile(ths, 5)), 4),
                            "p95": round(float(np.percentile(ths, 95)), 4)}
        out[m] = res
    return out


def run(name, workers):
    path = mf.MODEL_DIR / name / "models.joblib"
    bundle = joblib.load(path)  # only files made by seed_runs.py in this repository
    s = bundle["settings"]
    set_dir = mf.MODEL_DIR / s["set"]
    val_path = set_dir / "val-requests.jsonl.gz"
    val = tm.load_requests(val_path)
    kinds = np.array([r["kind"] for r in val])
    sites = np.array([r.get("site") or "" for r in val])
    table = tm.FieldTable([r["fields"] for r in val], s["min_chars"], s["base64"],
                          s["norm_version"])
    del val
    models = [m["model"] for m in bundle["models"]]
    t0 = time.time()
    with mf.ParallelTransform(workers, s["norm_version"], s["feature_version"]) as pt:
        score = pt
        if s.get("drop_features"):
            def score(pairs):
                return fc.drop_columns(pt(pairs), s["drop_features"], s["feature_version"])
        pair_scores = table.pair_scores(models, score)
    print(f"{name}: {len(models)} models scored in {time.time() - t0:.0f} s", flush=True)
    pair_keys = {"distinct": pair_key_ids(table, s["norm_version"], False),
                 "shape": pair_key_ids(table, s["norm_version"], True)}
    counts = {"val_requests": len(kinds), "normal": int((kinds == "normal").sum()),
              "sites": len(set(sites[kinds == "normal"])),
              "distinct_keys": int(pair_keys["distinct"].max() + 1),
              "shape_keys": int(pair_keys["shape"].max() + 1)}
    per_seed = {}
    for m, ps in zip(bundle["models"], pair_scores):
        best, top = table.request_scores(ps)
        b, tc = best["C"], top["C"]
        keys = {"request": np.zeros(len(b), dtype=np.int64)}
        for meth, pk in pair_keys.items():
            keys[meth] = np.where(tc >= 0, pk[table.pid[np.maximum(tc, 0)]], -1)
        per_seed[str(m["seed"])] = seed_results(b, keys, kinds, sites, m["seed"])
        r = per_seed[str(m["seed"])]
        print(f"  seed {m['seed']}: " + "  ".join(
            f"{meth} t={r[meth]['threshold']:.2f} fa={r[meth]['false_alarms']} "
            f"det={r[meth]['detection']} sd={r[meth]['bootstrap']['std']:.2f} "
            f"gap={r[meth]['halves']['threshold_gap']:.2f}" for meth in METHODS), flush=True)
    return {"set": s["set"], "counts": counts, "seeds": per_seed}, [path, val_path]


def decide(results):
    out = {}
    for name, res in results.items():
        seeds = list(res["seeds"].values())
        lower_sd = sum(r["shape"]["bootstrap"]["std"] < r["distinct"]["bootstrap"]["std"]
                       for r in seeds)
        gap = {m: float(np.mean([r[m]["halves"]["threshold_gap"] for r in seeds]))
               for m in METHODS}
        fa = {m: float(np.mean([r[m]["false_alarms"] for r in seeds])) for m in METHODS}
        det = {m: float(np.mean([r[m]["detection"] for r in seeds])) for m in METHODS}
        held = {m: {"false_alarms": float(np.mean(
                        [r[m]["halves"][f"set_on_half_{h}"]["false_alarms_other_half"]
                         for r in seeds for h in (0, 1)])),
                    "detection": float(np.mean(
                        [r[m]["halves"][f"set_on_half_{h}"]["detection_other_half"]
                         for r in seeds for h in (0, 1)]))} for m in METHODS}
        ok = lower_sd >= 4 and gap["shape"] < gap["distinct"] and fa["shape"] <= 0.025
        out[name] = {"seeds_with_lower_bootstrap_std": f"{lower_sd}/{len(seeds)}",
                     "mean_half_gap": {m: round(v, 4) for m, v in gap.items()},
                     "mean_false_alarms": {m: round(v, 4) for m, v in fa.items()},
                     "mean_detection": {m: round(v, 4) for m, v in det.items()},
                     "mean_held_out_half": {m: {k: round(v, 4) for k, v in d.items()}
                                            for m, d in held.items()},
                     "passes": bool(ok)}
    out["keep_shape"] = all(v["passes"] for v in out.values() if isinstance(v, dict))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--runs", nargs="+", default=["seeds-v5", "seeds-v5-val30"])
    ap.add_argument("--name", default="threshold-shape-v1", help="output folder")
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--force", action="store_true", help="replace an existing output folder")
    args = ap.parse_args()
    for r in args.runs:
        if not (mf.MODEL_DIR / r / "models.joblib").exists():
            sys.exit(f"missing {cf.rel(mf.MODEL_DIR / r / 'models.joblib')}")
    out_dir = mf.prepare_model_dir(mf.MODEL_DIR / args.name, args.force)
    results, inputs = {}, []
    for r in args.runs:
        results[r], paths = run(r, args.workers)
        inputs += paths
    decision = decide(results)
    print(decision, flush=True)
    cf.write_manifest(
        out_dir, script=Path(__file__), inputs=inputs + [Path(tm.__file__), Path(mf.__file__)],
        counts={r: v["counts"] for r, v in results.items()},
        notes=["Validation only; option C. shape = distinct key with each run of digits as 0.",
               "halves: threshold on the normal requests of one half of the validation sites, "
               "false alarms and detection on the other half.",
               f"bootstrap: {BOOTSTRAP} resamples of the validation sites with replacement.",
               "Decision rule set before the run; the injected test is a later guard only."],
        extra={"decision": decision, "results": results})


if __name__ == "__main__":
    main()
