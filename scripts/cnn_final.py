"""One final CNN model from a CNN seed run (docs/cnn-model.md, "Final CNN"). No training and no
scoring: the seed is chosen on validation only, and its files and results are copied.

Seed rule (set before the choice): the highest validation detection (option C, the main threshold
method, at the seed's own threshold); seeds within 0.05 points of the best are tied, and the tie
goes to the lower validation false alarms, then to the threshold closest to the median threshold of
all seeds. The injected test and the test sets choose nothing.

Input:   data/processed/model/<run>/manifest.json, model-<seed>.pt, training-<seed>.json
         data/processed/model/<run>-scores/seed-<seed>/eval/scores-<source>.jsonl.gz
         data/processed/model/<linear>/manifest.json   (seed_runs.py; the same seed, for a paired
                                                        view only)
Output:  data/processed/model/<name>/   manifest.json (the format of cnn_train.py, one seed),
                                        model-<seed>.pt, training-<seed>.json
         data/processed/model/<name>-scores/seed-<seed>/eval/   the score files (git ignores them)
So cnn_rules.py, combine_scores.py and compare_openappsec.py --cnn-run can read the final model.

Run from the repository root:
    .venv/bin/python -I scripts/cnn_final.py --run cnn-v5-val30 --linear seeds-v5-val30 \
        --name cnn-final-val30
"""

from __future__ import annotations

import argparse
import json
import shutil
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402
import model_features as mf  # noqa: E402

TIE = 0.0005  # 0.05 points


def choose_seed(rows, method="distinct", option="C"):
    """rows: the validation rows of a CNN or seed-run manifest. Returns (seed, table)."""
    table = [{"seed": r["seed"], "detection": r[method][option]["detection"],
              "false_alarms": r[method][option]["false_alarms"],
              "threshold": r["thresholds"][method][option]} for r in rows]
    median = statistics.median(x["threshold"] for x in table)
    best = max(x["detection"] for x in table)
    tied = [x for x in table if x["detection"] >= best - TIE - 1e-12]
    tied.sort(key=lambda x: (x["false_alarms"], abs(x["threshold"] - median), x["seed"]))
    for x in table:
        x["tied_with_best"] = x in tied
    return tied[0]["seed"], {"median_threshold": median, "seeds": table}


def seed_results(results: dict, seed: int) -> dict:
    """The results of one seed, in the same layout (lists and 'seeds' lists keep one row)."""
    out = {}
    for key, value in results.items():
        if isinstance(value, list):
            out[key] = [r for r in value if r.get("seed") == seed]
        elif isinstance(value, dict) and all(isinstance(v, dict) and "seeds" in v
                                             for v in value.values()) and value:
            out[key] = {var: dict(res, seeds=[r for r in res["seeds"] if r.get("seed") == seed])
                        for var, res in value.items()}
        else:
            out[key] = value
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--run", default="cnn-v5-val30", help="CNN seed run (cnn_train.py)")
    ap.add_argument("--linear", default="seeds-v5-val30", help="linear seed run, paired view")
    ap.add_argument("--name", default="cnn-final-val30")
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    run_dir = mf.MODEL_DIR / args.run
    man = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    method = man["results"]["main_method"]
    seed, table = choose_seed(man["results"]["validation"], method)
    out_dir = mf.prepare_model_dir(mf.MODEL_DIR / args.name, args.force)
    for f in (f"model-{seed}.pt", f"training-{seed}.json"):
        shutil.copyfile(run_dir / f, out_dir / f)
    src = mf.MODEL_DIR / f"{args.run}-scores" / f"seed-{seed}" / "eval"
    dst = mf.MODEL_DIR / f"{args.name}-scores" / f"seed-{seed}" / "eval"
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)
    lin_path = mf.MODEL_DIR / args.linear / "manifest.json"
    lin = json.loads(lin_path.read_text(encoding="utf-8"))
    keep = ("settings", "model_config", "training_args", "parameters", "environment")
    cf.write_manifest(
        out_dir, script=Path(__file__),
        inputs=[run_dir / "manifest.json", run_dir / f"model-{seed}.pt", lin_path]
        + sorted(src.glob("scores-*.jsonl.gz")),
        counts={"seeds_compared": len(table["seeds"])},
        notes=[f"Seed {seed} of {args.run}, chosen on validation only: the highest validation "
               f"detection (option C, method {method}); seeds within 0.05 points tie, then the "
               "lower validation false alarms, then the threshold closest to the median.",
               "results: the results of this seed in the format of cnn_train.py (no new "
               "scoring); linear_same_seed: the same seed of the linear run, for a paired view.",
               f"Score files: {args.name}-scores/seed-{seed}/eval/ (copies, not in git)."],
        extra={**{k: man[k] for k in keep if k in man}, "from_run": args.run, "seeds": [seed],
               "seed_choice": dict(table, chosen=seed), "linear": args.linear,
               "results": seed_results(man["results"], seed),
               "linear_same_seed": seed_results(lin["results"], seed)})
    print(f"chosen seed {seed}: " + json.dumps(table))


if __name__ == "__main__":
    main()
