"""Compare the two threshold methods ("request" and "distinct") on the validation set of models.

For each model, the validation requests of its training set are scored with the settings of the
model file. Both methods set a threshold per header option on the untouched validation requests:
    request   1% of the requests are above the threshold (baseline-v1 and v2)
    distinct  each distinct (location, normalized value) of the highest-scoring field counts once
              (baseline-v3)
The results give the threshold, the false alarms on all untouched requests, the detection and the
swap false alarms, and the values of the false alarms.

Output: data/processed/model/<name>/manifest.json (default threshold-methods-v1)

Run from the repository root:
    .venv/bin/python -I scripts/compare_thresholds.py --models baseline-v2 baseline-v3 [--force]
"""

from __future__ import annotations

import argparse
import collections
import sys
from pathlib import Path

import joblib
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402
import evaluate_model as em  # noqa: E402
import model_features as mf  # noqa: E402
import train_model as tm  # noqa: E402


def compare(model_name, workers):
    path = mf.MODEL_DIR / model_name / "model.joblib"
    bundle = joblib.load(path)  # only files made by train_model.py in this repository
    st = em.bundle_settings(bundle)
    val_path = mf.MODEL_DIR / bundle.get("training_set", "training-set-v1") / "val-requests.jsonl.gz"
    val = list(cf.read_jsonl(val_path))
    kinds = np.array([r["kind"] for r in val])
    normal = kinds == "normal"
    table = tm.FieldTable([r["fields"] for r in val], st["min_chars"], st["decode_base64"],
                          st["norm_version"])
    with mf.ParallelTransform(workers, st["norm_version"], st["feature_version"]) as pt:
        ps = table.pair_scores([bundle["model"]], pt)[0]
    best, top = table.request_scores(ps)
    keys = {o: table.top_keys(top[o]) for o in top}
    out = {}
    for method in ("request", "distinct"):
        th = tm.set_thresholds(best, keys, normal, method)
        res, _ = tm.eval_injected(val, best, th)
        out[method] = {}
        for o in mf.HEADER_OPTIONS:
            values = collections.Counter()
            for i in np.nonzero(normal & (best[o] > th[o]))[0]:
                loc, _, value = table.field(top[o][i])
                values[f"{loc}: {mf.normalize(value, st['norm_version'])[:60]}"] += 1
            out[method][o] = {k: res[o][k] for k in ("threshold", "false_alarms", "detection",
                                                      "swap_false_alarms", "roc_auc")}
            out[method][o]["distinct_top_values"] = int(len(set(keys[o][normal])))
            out[method][o]["false_alarm_values"] = dict(values.most_common(8))
            print(f"{model_name} {method:8} {o}: threshold {th[o]:.3f}  false alarms "
                  f"{res[o]['false_alarms']}  detection {res[o]['detection']}  swap "
                  f"{res[o]['swap_false_alarms']}", flush=True)
    return out, [path, val_path]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--models", nargs="+", default=["baseline-v2", "baseline-v3"])
    ap.add_argument("--name", default="threshold-methods-v1", help="output folder")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--force", action="store_true", help="replace an existing output folder")
    args = ap.parse_args()
    for m in args.models:
        if not (mf.MODEL_DIR / m / "model.joblib").exists():
            sys.exit(f"missing {cf.rel(mf.MODEL_DIR / m / 'model.joblib')}")
    out_dir = mf.prepare_model_dir(mf.MODEL_DIR / args.name, args.force)
    results, inputs = {}, []
    for m in args.models:
        results[m], paths = compare(m, args.workers)
        inputs += paths
    cf.write_manifest(
        out_dir, script=Path(__file__), inputs=inputs, counts={"models": len(args.models)},
        notes=["request: 1% of the untouched validation requests above the threshold.",
               "distinct: each distinct (location, normalized value) of the highest-scoring "
               "field counts once; false alarms are still counted per request."],
        extra={"results": results})


if __name__ == "__main__":
    main()
