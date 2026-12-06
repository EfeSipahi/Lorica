"""The false alarms of CNN and linear seed models on the injected test (or validation): which
normal values give them (docs/cnn-model.md). For understanding only: nothing is chosen from it.

Each model scores the requests of the set (train_model.FieldTable with the v4/v5 settings). A
false alarm is an untouched normal request with an option C score above the model's validation
threshold (method distinct, from its manifest or models.joblib). For each model: the number of
false alarms, the sites with the most false alarms, and the location and normalized value of the
top field of each false alarm (count of requests and of sites). The values that are false alarms in several seeds are listed too.

Input:   data/processed/model/<run>/manifest.json and model-<seed>.pt (CNN runs)
         data/processed/model/<linear>/models.joblib (seed_runs.py)
         data/processed/model/<set>/test-requests.jsonl.gz (or val-requests)
Output:  data/processed/model/<name>/manifest.json

Run from the repository root (GPU for the CNN):
    .venv/bin/python -I scripts/cnn_false_alarms.py --runs cnn-v1 cnn-v1-seeds cnn-v5 \
        cnn-v5-seeds --linear seeds-v5 --name cnn-v5-injected-false-alarms
"""

from __future__ import annotations

import argparse
import collections
import json
import sys
import time
from pathlib import Path

import joblib
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402
import model_features as mf  # noqa: E402
import seed_runs as sr  # noqa: E402
import train_model as tm  # noqa: E402

V5 = sr.PRESETS["v4"]  # the scoring settings of v4 and v5 are the same


def top_values(requests, table, best, top, t, normal, n_top):
    """False alarms (untouched normal requests above t) and their top fields."""
    fa = np.nonzero(normal & (best > t))[0]
    vals, sites, locs = collections.Counter(), collections.defaultdict(set), collections.Counter()
    by_site = collections.Counter(requests[i].get("site") for i in fa)
    for i in fa:
        loc, _, value = table.field(top[i])
        key = (loc, mf.normalize(value)[:80])
        vals[key] += 1
        sites[key].add(requests[i].get("site"))
        locs[loc] += 1
    return {"false_alarms": int(len(fa)), "rate": tm.rate(best[normal] > t),
            "top_locations": dict(locs.most_common()), "sites": len(by_site),
            "top_sites": dict(by_site.most_common(5)),
            "top_values": [{"location": k[0], "value": k[1], "requests": n,
                            "sites": len(sites[k])} for k, n in vals.most_common(n_top)]}, vals


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--runs", nargs="*", default=["cnn-v5"], help="CNN runs (cnn_train.py)")
    ap.add_argument("--linear", nargs="*", default=["seeds-v5"], help="seed runs (seed_runs.py)")
    ap.add_argument("--set", default="training-set-v5")
    ap.add_argument("--requests", choices=["test", "val"], default="test")
    ap.add_argument("--name", default="cnn-v5-injected-false-alarms")
    ap.add_argument("--top", type=int, default=12)
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    import cnn_data as cd
    import cnn_model as cm
    import torch

    torch.set_num_threads(2)
    device = "cuda" if torch.cuda.is_available() else "cpu"
    t0 = time.time()
    path = mf.MODEL_DIR / args.set / f"{args.requests}-requests.jsonl.gz"
    requests = tm.load_requests(path)
    kinds = np.array([r["kind"] for r in requests])
    normal = kinds == "normal"
    table = tm.FieldTable([r["fields"] for r in requests], V5["min_chars"], V5["base64"],
                          V5["norm_version"])
    for r in requests:
        r.pop("fields")
    out_dir = mf.prepare_model_dir(mf.MODEL_DIR / args.name, args.force)
    models, inputs = [], [path]
    for run in args.runs:  # (name, seed, threshold, scorer)
        man = json.loads((mf.MODEL_DIR / run / "manifest.json").read_text(encoding="utf-8"))
        th = {row["seed"]: row["thresholds"]["distinct"]["C"] for row in man["results"]["validation"]}
        for seed in man["seeds"]:
            p = mf.MODEL_DIR / run / f"model-{seed}.pt"  # a file of this repository
            models.append((run, seed, th[seed], cm.load_scorer(p, man["model_config"], device)))
            inputs.append(p)
    linear = []
    for run in args.linear:
        p = mf.MODEL_DIR / run / "models.joblib"  # made by seed_runs.py in this repository
        bundle = joblib.load(p)
        if bundle["settings"]["feature_version"] != V5["feature_version"]:
            sys.exit(f"{run}: other feature version")
        linear += [(run, m["seed"], m["thresholds"]["distinct"]["C"], m["model"])
                   for m in bundle["models"]]
        inputs.append(p)
    results, per_value = {}, collections.defaultdict(dict)
    with cd.EncodePool(args.workers, V5["norm_version"]) as pool:
        cnn_scores = table.pair_scores([m[3] for m in models], pool)
    with mf.ParallelTransform(args.workers, V5["norm_version"], V5["feature_version"]) as pt:
        lin_scores = table.pair_scores([m[3] for m in linear], pt) if linear else []
    for (run, seed, t, _), ps in list(zip(models, cnn_scores)) + list(zip(linear, lin_scores)):
        best, top = table.request_scores(ps)
        res, vals = top_values(requests, table, best["C"], top["C"], t, normal, args.top)
        res["threshold"] = t
        results.setdefault(run, {})[str(seed)] = res
        for k, n in vals.items():
            per_value[k][f"{run}/{seed}"] = n
        print(f"{run} {seed}: {res['false_alarms']} false alarms ({res['rate']}), "
              f"{res['top_locations']}", flush=True)
    shared = sorted(per_value.items(), key=lambda kv: (-len(kv[1]), -sum(kv[1].values())))
    shared = [{"location": k[0], "value": k[1], "models": v} for k, v in shared if len(v) > 1][:40]
    cf.write_manifest(
        out_dir, script=Path(__file__), inputs=inputs + [Path(mf.__file__), Path(tm.__file__)],
        counts={"requests": len(requests), "normal": int(normal.sum()), "models": len(results)},
        notes=["False alarm: an untouched normal request with an option C score above the "
               "model's validation threshold (method distinct). For understanding only.",
               "top_values: the normalized top field (first 80 characters) of the false alarms; "
               "sites: how many open-appsec sites have these requests.",
               "shared_values: top values that are false alarms of more than one model."],
        extra={"set": args.set, "requests_file": cf.rel(path), "results": results,
               "shared_values": shared, "seconds": round(time.time() - t0)})


if __name__ == "__main__":
    main()
