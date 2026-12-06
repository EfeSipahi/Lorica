"""Compare the character CNN with baseline-v4, paired by seed (docs/cnn-model.md).

Input:   data/processed/model/<run>/manifest.json   CNN runs of cnn_train.py (seeds are merged)
         data/processed/model/seeds-v4/manifest.json  v4, seeds 2026-2030 (seed_runs.py)
Output:  data/processed/model/<name>/manifest.json   (default cnn-v1-vs-v4)

Effect = CNN minus v4 for each seed that both have, then the mean, the lowest and the highest.
The helpers of compare_ablations.py read the values (option C, threshold method distinct, or
--method request). Rule for "clear": every paired seed has the sign of the mean, and the mean is
larger than the seed spread of v4 on that set (highest minus lowest of all v4 seeds). With 5 seeds
compare_ablations.py allows one seed against the sign; with 3 seeds this script allows none.
Only validation may choose anything; the test sets only show the effect.

--rule one-against (5 seeds) uses the rule of compare_ablations.py instead: at least all but one
of the paired seeds have the sign of the mean, and the mean is larger than the spread of the base.

--base may name several runs (for example the CNN runs cnn-v1 cnn-v1-seeds); their seeds are
merged as for --runs, and the spread is the spread of these base seeds ("v4" in the output is then
the base).

Run from the repository root:
    .venv/bin/python -I scripts/cnn_compare.py --runs cnn-v1 cnn-v1-seeds
    .venv/bin/python -I scripts/cnn_compare.py --runs cnn-v5 --base cnn-v1 cnn-v1-seeds \
        --name cnn-v5-vs-v1
    .venv/bin/python -I scripts/cnn_compare.py --runs cnn-v5 cnn-v5-seeds --base seeds-v5 \
        --rule one-against --name cnn-v5-vs-v5-linear
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402
import compare_ablations as ca  # noqa: E402
import model_features as mf  # noqa: E402

SETS = ca.SETS + [("srbh-2020 original", "srbh-2020", "original")]
METRICS = ca.FIX_METRICS


def merge(manifests):
    """One results dict with the seeds of all runs (each seed once)."""
    out, seen = {}, set()
    for m in manifests:
        new = [s for s in m["seeds"] if s not in seen]
        if len(new) != len(m["seeds"]):
            sys.exit(f"seed in two runs: {m['seeds']}")
        seen |= set(new)
        for key, value in m["results"].items():
            if key in ("validation", "injected-test"):
                out.setdefault(key, []).extend(value)
            elif isinstance(value, dict) and key not in ("validation_path_rule",
                                                          "injected-test_path_rule"):
                for variant, res in value.items():
                    node = out.setdefault(key, {}).setdefault(variant, {"seeds": []})
                    node["seeds"].extend(res["seeds"])
    return out, sorted(seen)


def effect(base: dict, run: dict, rule: str = "all") -> dict | None:
    """rule "all": every paired seed has the sign of the mean; "one-against": all but one
    (compare_ablations.verdict). Both: |mean| > the spread of base."""
    p = ca.paired(base, run, fix=True)
    if p is None:
        return None
    need = p["seeds"] if rule == "all" else p["seeds"] - 1
    clear = p["same_sign"] >= need and p["same_sign"] > 0 and abs(p["mean"]) > p["base_spread"]
    seeds = sorted(set(base) & set(run))
    p.update({"verdict": "clear" if clear else "not measurable",
              "cnn_mean": statistics.fmean(run[s] for s in seeds),
              "v4_mean_same_seeds": statistics.fmean(base[s] for s in seeds),
              "v4_mean_all_seeds": statistics.fmean(base.values()),
              "cnn_by_seed": {str(s): run[s] for s in seeds},
              "v4_by_seed": {str(s): base[s] for s in seeds}})
    return p


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--runs", nargs="+", default=["cnn-v1"])
    ap.add_argument("--base", nargs="+", default=["seeds-v4"])
    ap.add_argument("--name", default="cnn-v1-vs-v4")
    ap.add_argument("--method", choices=["distinct", "request"], default="distinct")
    ap.add_argument("--rule", choices=["all", "one-against"], default="all",
                    help="clear: all paired seeds agree (3 seeds), or all but one (5 seeds)")
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    paths = [mf.MODEL_DIR / r / "manifest.json" for r in args.runs]
    base_paths = [mf.MODEL_DIR / b / "manifest.json" for b in args.base]
    run, seeds = merge([json.loads(p.read_text(encoding="utf-8")) for p in paths])
    if len(base_paths) == 1:
        base = json.loads(base_paths[0].read_text(encoding="utf-8"))["results"]
    else:
        base, _ = merge([json.loads(p.read_text(encoding="utf-8")) for p in base_paths])
    out_dir = mf.prepare_model_dir(mf.MODEL_DIR / args.name, args.force)
    effects, lines = {}, []
    for key, source, variant in SETS:
        if source not in run:
            continue
        effects[key] = {}
        for metric in METRICS:
            if variant is None and metric == "detection_at_1pct_on_this_set":
                continue
            p = effect(ca.seed_values(base, source, variant, "C", metric, args.method),
                       ca.seed_values(run, source, variant, "C", metric, args.method), args.rule)
            if p is not None:
                effects[key][metric] = p
        if variant is not None:
            for metric in ("detection", "false_alarms"):
                p = effect(ca.rule_values(base, source, variant, metric, args.method),
                           ca.rule_values(run, source, variant, metric, args.method), args.rule)
                if p is not None:
                    effects[key][f"or_path_rule_{metric}"] = p
            if args.method == "distinct":
                b_types, r_types = ca.type_values(base, source, variant), ca.type_values(
                    run, source, variant)
                effects[key]["per_attack_type"] = {
                    t: effect(b_types[t], r_types[t], args.rule)
                    for t in sorted(r_types) if t in b_types}
        row = [key]
        for metric in ("detection", "false_alarms"):
            p = effects[key].get(metric)
            if p:
                row.append(f"{p['v4_mean_same_seeds'] * 100:.2f} -> {p['cnn_mean'] * 100:.2f} "
                           f"({p['mean'] * 100:+.2f}, {p['same_sign']}/{p['seeds']}, "
                           f"{p['verdict']})")
        lines.append(" | ".join(row))
    cf.write_manifest(
        out_dir, script=Path(__file__), inputs=paths + base_paths + [Path(ca.__file__)],
        counts={"seeds": len(seeds)},
        notes=[f"effect = run minus base ({' '.join(args.base)}; 'v4' in the keys), paired by "
               f"seed; option C; threshold method {args.method}.",
               ("clear = every paired seed" if args.rule == "all" else
                "clear = all but one of the paired seeds") + " has the sign of the mean and "
               "|mean| > the spread of all base seeds on that set; otherwise not measurable.",
               "detection_at_1pct_on_this_set sets a threshold on the test set: ranking only."],
        extra={"runs": args.runs, "base": args.base, "seeds": seeds, "method": args.method,
               "rule": args.rule, "effects": effects})
    print("\n".join(lines))


if __name__ == "__main__":
    main()
