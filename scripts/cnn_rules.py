"""The deserialization rule beside the character CNN (docs/cnn-model.md), as deser_rules.py does
it for baseline-v4: rule alone, CNN alone, CNN OR rule, and CNN OR rule OR path rule, option C,
at the validation threshold (method distinct) of each seed. Test sets only; they set nothing.

Input:   data/processed/model/<run>/manifest.json and
         data/processed/model/<run>-scores/seed-<seed>/eval/scores-<source>.jsonl.gz (cnn_train.py),
         data/processed/common/<source>-v1/ and <source>-fields-v1/
Output:  data/processed/model/<run>-deser-rule/manifest.json

Run from the repository root (after cnn_train.py):
    .venv/bin/python -I scripts/cnn_rules.py --run cnn-v1
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402
import deser_rules as dr  # noqa: E402
import evaluate_model as em  # noqa: E402
import model_features as mf  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--run", default="cnn-v1")
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    run_dir = mf.MODEL_DIR / args.run
    manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    method = manifest["results"]["main_method"]
    thresholds = {row["seed"]: row["thresholds"][method]["C"]
                  for row in manifest["results"]["validation"]}
    sources = [s for s in em.TEST_SOURCES if s in manifest["results"]]
    out_dir = mf.prepare_model_dir(mf.MODEL_DIR / f"{args.run}-deser-rule", args.force)
    t0 = time.time()
    results = {str(seed): {} for seed in thresholds}
    with concurrent.futures.ProcessPoolExecutor(args.workers) as ex:
        futures = {ex.submit(dr.evaluate_source, s, f"{args.run}-scores/seed-{seed}", t): seed
                   for seed, t in thresholds.items() for s in sources}
        for fut in concurrent.futures.as_completed(futures):
            source, res = fut.result()
            results[str(futures[fut])][source] = res
            print(f"seed {futures[fut]} {source}: {res['seconds']} s", flush=True)
    results = {seed: {s: r[s] for s in sources} for seed, r in results.items()}
    inputs = [run_dir / "manifest.json", Path(dr.__file__)]
    for seed in thresholds:
        folder = mf.MODEL_DIR / f"{args.run}-scores" / f"seed-{seed}" / "eval"
        inputs += [folder / f"scores-{s}.jsonl.gz" for s in sources]
    cf.write_manifest(
        out_dir, script=Path(__file__), inputs=inputs, counts={"seeds": len(thresholds)},
        notes=["deser_rules.evaluate_source() with the CNN scores: rule alone, model alone, "
               "model OR rule, model OR rule OR path rule; option C, validation threshold "
               f"(method {method}) of each seed.", "Test sets never set a threshold."],
        extra={"run": args.run, "rule_version": dr.RULE_VERSION, "method": method,
               "thresholds_C": {str(k): v for k, v in thresholds.items()}, "results": results,
               "seconds": round(time.time() - t0)})
    for seed, res in results.items():
        for source in sources:
            for variant, r in res[source].items():
                if isinstance(r, dict) and "model" in r:
                    print(f"seed {seed} {source:15} {variant:12} model {r['model']}  "
                          f"OR rule {r['model_or_rule']}")


if __name__ == "__main__":
    main()
