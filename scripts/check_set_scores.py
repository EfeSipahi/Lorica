"""Step B4 of docs/improvement-plan.md: detection of the B4 check set by the seed models of several
runs. For reporting only: no threshold and no choice comes from the check set.

Input:   data/processed/model/<set>/b4-check-requests.jsonl.gz   one injected val-split B4 value
         per validation-site request (build_training_set.py with the B4 switches)
         data/processed/model/<run>/models.joblib   the seed models and their validation thresholds
         (scripts/seed_runs.py; made in this repository)
Output:  data/processed/model/<name>/manifest.json
    results   per run and seed: detection per B4 type (and all together) with the thresholds of
              that seed, both threshold methods, options B and C
    summary   per run: mean, lowest and highest over the seeds
    effects   each run minus the base run (the first of --runs), paired by seed, with the verdict
              rule of scripts/compare_ablations.py (clear: at least 4 of 5 seeds have the sign of
              the mean, and the mean is larger than the seed spread of the base)

Step B5: --check-file b5-check-requests.jsonl.gz scores the B5 check set (normal requests, each
with one val-split B5 value; grouped by meta b5_type). There every request is normal, so
"detection" is the false-alarm rate of that group.

Run from the repository root:
    .venv/bin/python -I scripts/check_set_scores.py --set training-set-v3-b4 --name b4-check-set \
        --runs b1-both b4-deser b4-cmdi b4-log4shell b4-all
    .venv/bin/python -I scripts/check_set_scores.py --set training-set-v5 --name b5-check-set \
        --check-file b5-check-requests.jsonl.gz --runs seeds-v4 seeds-v5
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

import joblib
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402
import compare_ablations as ca  # noqa: E402
import feature_cache as fc  # noqa: E402
import model_features as mf  # noqa: E402
import seed_runs as sr  # noqa: E402
import train_model as tm  # noqa: E402

CHECK_FILE = "b4-check-requests.jsonl.gz"


def detection_by_type(best, thresholds, groups):
    """{method: {option: {type: detection}}} for one seed model."""
    return {m: {o: {t: tm.rate(best[o][idx] > thresholds[m][o]) for t, idx in groups.items()}
                for o in sr.OPTIONS} for m in sr.METHODS}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--set", default="training-set-v3-b4")
    ap.add_argument("--runs", nargs="+", required=True, help="seed runs; the first is the base")
    ap.add_argument("--name", default="b4-check-set")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--check-file", default=CHECK_FILE,
                    help="check requests in the set folder (b5-check-requests.jsonl.gz: step B5)")
    args = ap.parse_args()
    check_path = mf.MODEL_DIR / args.set / args.check_file
    paths = [mf.MODEL_DIR / run / "models.joblib" for run in args.runs]
    for p in [check_path] + paths:
        if not p.exists():
            sys.exit(f"missing {cf.rel(p)}")
    out_dir = mf.prepare_model_dir(mf.MODEL_DIR / args.name, args.force)
    reqs = tm.load_requests(check_path)
    kind = [r.get("b5_type") or r["attack_type"] for r in reqs]
    types = sorted(set(kind))
    groups = {t: np.array([i for i, k in enumerate(kind) if k == t]) for t in types}
    groups["all"] = np.arange(len(reqs))
    results, seconds, seeds_of = {}, {}, {}
    for run, path in zip(args.runs, paths):
        t0 = time.time()
        bundle = joblib.load(path)  # made in this repository by seed_runs.py
        s = bundle["settings"]
        models = [m["model"] for m in bundle["models"]]
        with mf.ParallelTransform(args.workers, s["norm_version"], s["feature_version"]) as pt:
            score = pt
            if s["drop_features"]:
                def score(pairs):
                    return fc.drop_columns(pt(pairs), s["drop_features"], s["feature_version"])
            _, per = sr.score_tables([r["fields"] for r in reqs], models, score, s)
        results[run] = [dict(seed=m["seed"], **detection_by_type(best, m["thresholds"], groups))
                        for m, (best, _) in zip(bundle["models"], per)]
        seeds_of[run] = [m["seed"] for m in bundle["models"]]
        seconds[run] = round(time.time() - t0)
        print(f"{run}: {len(models)} models in {seconds[run]} s", flush=True)

    summary, effects = {}, {}
    base = args.runs[0]
    for run in args.runs:
        summary[run] = sr.summarize_rows(results[run], [(m, o, t) for m in sr.METHODS
                                                        for o in sr.OPTIONS for t in groups])
        if run == base:
            continue
        effects[run] = {}
        for m in sr.METHODS:
            for o in sr.OPTIONS:
                for t in groups:
                    b = {r["seed"]: r[m][o][t] for r in results[base]}
                    x = {r["seed"]: r[m][o][t] for r in results[run]}
                    effects[run][f"{m} {o} {t}"] = ca.paired(b, x, fix=True)
    for run in args.runs:
        row = summary[run]["distinct"]["C"]
        print(f"{run:16} C distinct: " + ", ".join(
            f"{t} {row[t]['mean'] * 100:.1f} [{row[t]['min'] * 100:.1f}, {row[t]['max'] * 100:.1f}]"
            for t in groups))
    cf.write_manifest(
        out_dir, script=Path(__file__), inputs=[check_path] + paths,
        counts={"requests": len(reqs), **{f"requests:{t}": int(len(groups[t])) for t in types}},
        notes=["Detection = share of the check requests with a score above the validation "
               "threshold of each seed (option and method as named). Reporting only. In a check "
               "set of normal requests (B5) this share is the false-alarm rate.",
               f"effects: run minus {base}, paired by seed; verdict as in compare_ablations.py"],
        extra={"set": args.set, "runs": args.runs, "base": base, "seeds": seeds_of,
               "seconds": seconds, "results": results, "summary": summary, "effects": effects})
    print(f"wrote {cf.rel(out_dir / 'manifest.json')}")


if __name__ == "__main__":
    main()
