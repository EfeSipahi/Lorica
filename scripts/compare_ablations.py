"""Step A of docs/improvement-plan.md: compare v3 with runs that turn off one v3 change, paired by
seed.

Input:   data/processed/model/seeds-v3/manifest.json        v3, 5 seeds (scripts/seed_runs.py)
         data/processed/model/ablation-v3-<name>/manifest.json   v3 with one change off, same seeds
Output:  data/processed/model/ablations-v3/manifest.json    the paired differences and verdicts

The effect of a v3 change is v3 minus the run without it, for each seed, and then the mean, the
lowest and the highest of the 5 differences. So a positive detection effect means that the change
helped detection, and a positive false-alarm effect means that the change made more false alarms.

An effect is "clear" when at least 4 of 5 seeds have the sign of the mean and the mean is larger
than the seed spread of v3 on that set (highest minus lowest of the 5 v3 seeds). Otherwise it is
"not measurable", also when all 5 seeds agree but the mean is not larger than the spread (the sign
count stays in the output). Validation is the only set that may choose a setting; the test sets
only show the effect.

The manifest also has three effects inside seeds-v3, with the same seeds, which need no extra
run: the threshold method (distinct minus request), the option (C minus B) and the path rule
(model OR rule minus the model alone, option C).

Fixes (step B and later): with --runs, each run ADDS a change to v3, and the effect is the run
minus v3 (fix minus v3), paired by seed, with the same verdict rule and the same v3 spread. So a
positive detection effect means that the fix helped detection, and a negative false-alarm effect
means that the fix removed false alarms. --base gives another base run (for example b1-both: v3
with the B1 fixes), and the spread is then the spread of that base. --method request compares
with the thresholds of the method "request" (1% of the normal validation requests). Fix runs
also get the effect on each attack type of the test sets (option C, method distinct only: the
seed runs keep the types only for the main method). --run-method gives the runs another threshold
method than the base (for example base distinct, runs request); the run may then be the base
folder itself, so that the effect is the change of the threshold method alone.

Run from the repository root, after the runs:
    .venv/bin/python -I scripts/compare_ablations.py
    .venv/bin/python -I scripts/compare_ablations.py --name b1-vs-v3 \
        --runs b1-http-urls b1-header-values b1-both
    .venv/bin/python -I scripts/compare_ablations.py --name b2-b3-vs-b1 --base b1-both \
        --runs b2-location-thresholds b3-long-parts-window b3-long-parts-split
    .venv/bin/python -I scripts/compare_ablations.py --name v4-request-vs-distinct --base seeds-v4 \
        --runs seeds-v4 b3-split-jndi-v4 --run-method request
"""

from __future__ import annotations

import argparse
import statistics
import sys
from pathlib import Path

import json

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402
import model_features as mf  # noqa: E402

BASE = "seeds-v3"
# (short name, output folder, the v3 change that the run turns off)
RUNS = [
    ("no-url", "ablation-v3-no-url", "URL values in training (origin url-value)"),
    ("no-swap", "ablation-v3-no-swap", "swap values in training (origin swap)"),
    ("no-typecap", "ablation-v3-no-typecap", "type cap 0.25 (run: no cap)"),
    ("no-passes", "ablation-v3-no-passes", "decoding-pass feature (3 columns)"),
    ("no-length", "ablation-v3-no-length", "length feature (1 column)"),
    ("no-base64", "ablation-v3-no-base64",
     "base64: decoded normal base64 text in training (origin base64-decoded) and the decoded "
     "text as an extra scored value"),
    ("log-weight", "ablation-v3-log-weight", "normal weight sqrt(copies) (run: v2 weight log)"),
    ("alpha-2e-6", "ablation-v3-alpha-2e-6", "alpha 1e-6 (run: v2 alpha 2e-6)"),
    # One combined run: the three changes that pushed ECML false alarms up in the single runs.
    ("fa-trio", "ablation-v3-fa-trio",
     "together: swap values, normal weight sqrt and alpha 1e-6 (run: no swap, log, 2e-6)"),
]
# (key, source in the manifest, variant; None for the lists validation and injected-test)
SETS = [
    ("validation", "validation", None),
    ("injected-test", "injected-test", None),
    ("modsec-wp", "modsec-wp", "original"),
    ("ecml-pkdd-2007", "ecml-pkdd-2007", "original"),
    ("srbh-2020 x-wad", "srbh-2020", "x-wad"),
    ("atrdf", "atrdf", "original"),
    ("csic-2010", "csic-2010", "original"),
    ("modsec-logs", "modsec-logs", "body logged"),
]
METHOD = "distinct"  # the v3 threshold method
OPTIONS = ("C", "B")
METRICS = ("detection", "false_alarms", "roc_auc")
# Fix runs also get the ranking metric (detection at 1% false alarms, threshold on the test set).
FIX_METRICS = METRICS + ("detection_at_1pct_on_this_set",)


def seed_values(results: dict, source: str, variant, option: str, metric: str,
                method: str = METHOD) -> dict:
    """{seed: value} for one set, option and metric (default: the v3 threshold method)."""
    entries = results[source] if variant is None else results[source][variant]["seeds"]
    out = {}
    for e in entries:
        v = e[method][option].get(metric)
        if v is not None:
            out[e["seed"]] = v
    return out


def rule_values(results: dict, source: str, variant, metric: str, method: str = METHOD) -> dict:
    """{seed: value} of "model OR path rule", option C (default: the v3 threshold method)."""
    if variant is None:  # validation and injected-test
        return {e["seed"]: e[method]["C_or_rule"][metric] for e in results[source]
                if e[method]["C_or_rule"].get(metric) is not None}
    return {e["seed"]: e[method]["C"]["model_or_rule"][metric]
            for e in results[source][variant]["seeds"]
            if e[method]["C"]["model_or_rule"].get(metric) is not None}


def type_values(results: dict, source: str, variant) -> dict:
    """{attack type: {seed: detection}}, option C, method distinct (test sets only)."""
    out = {}
    if variant is None:
        return out
    for e in results[source][variant]["seeds"]:
        for t, v in (e.get(METHOD, {}).get("C", {}).get("per_attack_type") or {}).items():
            if v is not None:
                out.setdefault(t, {})[e["seed"]] = v
    return out


def paired(base: dict, run: dict, fix: bool = False) -> dict | None:
    """The effect of the change per seed, for the seeds in both: base minus run (an ablation run
    turns a change off), or with fix run minus base (a fix run adds a change). The spread is
    always the spread of base."""
    seeds = sorted(set(base) & set(run))
    if not seeds:
        return None
    diffs = [(run[s] - base[s]) if fix else (base[s] - run[s]) for s in seeds]
    mean = statistics.fmean(diffs)
    sign = (mean > 0) - (mean < 0)
    same = sum(1 for d in diffs if sign and (d > 0) - (d < 0) == sign)
    spread = max(base.values()) - min(base.values())
    return {"seeds": len(seeds), "mean": mean, "min": min(diffs), "max": max(diffs),
            "same_sign": same, "base_spread": spread, "verdict": verdict(diffs, spread)}


def verdict(diffs, spread: float) -> str:
    mean = statistics.fmean(diffs)
    sign = (mean > 0) - (mean < 0)
    same = sum(1 for d in diffs if sign and (d > 0) - (d < 0) == sign)
    if sign and same >= len(diffs) - 1 and abs(mean) > spread:
        return "clear"
    return "not measurable"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--name", default="ablations-v3")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--runs", nargs="+",
                    help="fix runs (folders) that each add a change to v3: effect = run minus v3")
    ap.add_argument("--base", default=BASE, help="base run of the fix runs (default seeds-v3)")
    ap.add_argument("--method", choices=["distinct", "request"], default=METHOD,
                    help="threshold method of the fix comparison (default distinct)")
    ap.add_argument("--run-method", choices=["distinct", "request"], default=None,
                    help="threshold method of the runs (default: --method)")
    args = ap.parse_args()
    fix = bool(args.runs)
    if fix and args.name == "ablations-v3":
        sys.exit("give --name for a comparison of fix runs")
    if not fix and (args.base != BASE or args.method != METHOD):
        sys.exit("--base and --method are for fix runs (--runs)")
    if not fix and args.run_method:
        sys.exit("--run-method is for fix runs (--runs)")
    base_name, method = args.base, args.method
    run_method = args.run_method or method
    run_list = [(f, f, f"added to {base_name}") for f in args.runs] if fix else RUNS

    base_path = mf.MODEL_DIR / base_name / "manifest.json"
    base = json.loads(base_path.read_text(encoding="utf-8"))
    inputs, effects, runs = [base_path], {}, {}
    for short, folder, change in run_list:
        path = mf.MODEL_DIR / folder / "manifest.json"
        if not path.exists():
            sys.exit(f"missing {cf.rel(path)}")
        run = json.loads(path.read_text(encoding="utf-8"))
        if run["seeds"] != base["seeds"]:
            sys.exit(f"{folder}: seeds {run['seeds']} differ from {base_name} {base['seeds']}")
        inputs.append(path)
        runs[short] = {"folder": folder, ("change_added" if fix else "change_turned_off"): change,
                       "changed_from_preset": run.get("changed_from_preset"),
                       "training": {k: run["training"].get(k) for k in
                                    ("rows", "normal", "attack", "excluded_by_origin")},
                       "seconds": run.get("seconds")}
        effects[short] = {}
        for key, source, variant in SETS:
            effects[short][key] = {}
            for o in OPTIONS:
                for metric in (FIX_METRICS if fix else METRICS):
                    b = seed_values(base["results"], source, variant, o, metric, method)
                    r = seed_values(run["results"], source, variant, o, metric, run_method)
                    p = paired(b, r, fix)
                    if p is not None:
                        effects[short][key][f"{o} {metric}"] = p
            if source == "modsec-logs":
                effects[short][key]["C model_or_rule detection"] = paired(
                    rule_values(base["results"], source, variant, "detection", method),
                    rule_values(run["results"], source, variant, "detection", run_method), fix)
            if fix and method == METHOD and run_method == METHOD:
                bt = type_values(base["results"], source, variant)
                rt = type_values(run["results"], source, variant)
                for typ in sorted(set(bt) & set(rt)):
                    p = paired(bt[typ], rt[typ], fix)
                    if p is not None:
                        effects[short][key][f"C type {typ}"] = p

    if fix:
        for short in effects:
            for o in OPTIONS:
                print(f"\n== {short} minus {base_name}, option {o}, method {method} "
                      f"(runs: {run_method}), points (AUC as AUC)")
                for key, _, _ in SETS:
                    row = []
                    for metric in FIX_METRICS:
                        p = effects[short][key].get(f"{o} {metric}")
                        if p:
                            scale = 1 if metric == "roc_auc" else 100
                            row.append(f"{metric} {p['mean'] * scale:+.2f} [{p['min'] * scale:+.2f}"
                                       f", {p['max'] * scale:+.2f}] {p['same_sign']}/{p['seeds']} "
                                       f"{p['verdict']}")
                    print(f"  {key:16} " + " | ".join(row))
            if method == METHOD and run_method == METHOD:
                print(f"\n== {short} minus {base_name}: detection per attack type, option C, "
                      "points")
                for key, _, _ in SETS:
                    row = [f"{name[7:]} {p['mean'] * 100:+.1f} {p['same_sign']}/{p['seeds']}"
                           f"{'*' if p['verdict'] == 'clear' else ''}"
                           for name, p in effects[short][key].items() if name.startswith("C type ")]
                    if row:
                        print(f"  {key:16} " + ", ".join(row))
        out_dir = mf.prepare_model_dir(mf.MODEL_DIR / args.name, args.force)
        cf.write_manifest(
            out_dir, script=Path(__file__), inputs=inputs,
            counts={"runs": len(run_list), "seeds": len(base["seeds"])},
            notes=[f"effect = the fix run minus the base ({base_name}), paired by seed; "
                   f"threshold method {method} (runs: {run_method}); detection and false alarms "
                   "as rates, AUC as AUC",
                   "verdict: clear = at least 4 of 5 seeds have the sign of the mean and the mean "
                   "is larger than the seed spread of the base on that set; else not measurable",
                   "detection_at_1pct_on_this_set sets a threshold on the test set: ranking only",
                   "C type <t>: detection of attack type t on a test set, option C, method "
                   "distinct (only when the comparison uses the method distinct)"],
            extra={"base": base_name, "seeds": base["seeds"], "method": method,
                   "run_method": run_method, "direction":
                   "run minus base", "runs": runs, "effects": effects})
        print(f"\nwrote {cf.rel(out_dir / 'manifest.json')}")
        return

    # The threshold method: distinct minus request, inside seeds-v3 (no extra run).
    method_effect = {}
    for key, source, variant in SETS:
        method_effect[key] = {}
        for o in OPTIONS:
            for metric in METRICS:
                d = seed_values(base["results"], source, variant, o, metric, "distinct")
                r = seed_values(base["results"], source, variant, o, metric, "request")
                p = paired(d, r)
                if p is not None:
                    method_effect[key][f"{o} {metric}"] = p
    # The option (C minus B) and the path rule (model OR rule minus model, option C).
    option_effect, rule_effect = {}, {}
    for key, source, variant in SETS:
        option_effect[key], rule_effect[key] = {}, {}
        for metric in METRICS:
            p = paired(seed_values(base["results"], source, variant, "C", metric),
                       seed_values(base["results"], source, variant, "B", metric))
            if p is not None:
                option_effect[key][metric] = p
        for metric in ("detection", "false_alarms"):
            p = paired(rule_values(base["results"], source, variant, metric),
                       seed_values(base["results"], source, variant, "C", metric))
            if p is not None:
                rule_effect[key][metric] = p
    effects_all = dict(effects, **{"distinct-method": method_effect})

    for short in effects_all:
        for o in OPTIONS:
            print(f"\n== {short}: effect of the v3 change, option {o}, points (AUC as AUC)")
            for key, _, _ in SETS:
                row = []
                for metric in METRICS:
                    p = effects_all[short][key].get(f"{o} {metric}")
                    if p:
                        scale = 1 if metric == "roc_auc" else 100
                        row.append(f"{metric} {p['mean'] * scale:+.2f} [{p['min'] * scale:+.2f}, "
                                   f"{p['max'] * scale:+.2f}] {p['same_sign']}/{p['seeds']} "
                                   f"{p['verdict']}")
                print(f"  {key:16} " + " | ".join(row))
    for title, eff in (("option C minus option B", option_effect),
                       ("model OR path rule minus model, option C", rule_effect)):
        print(f"\n== {title}, points (AUC as AUC)")
        for key, _, _ in SETS:
            row = []
            for metric, p in eff[key].items():
                scale = 1 if metric == "roc_auc" else 100
                row.append(f"{metric} {p['mean'] * scale:+.2f} [{p['min'] * scale:+.2f}, "
                           f"{p['max'] * scale:+.2f}] {p['same_sign']}/{p['seeds']} {p['verdict']}")
            print(f"  {key:16} " + " | ".join(row))

    out_dir = mf.prepare_model_dir(mf.MODEL_DIR / args.name, args.force)
    cf.write_manifest(
        out_dir, script=Path(__file__), inputs=inputs,
        counts={"runs": len(RUNS), "seeds": len(base["seeds"])},
        notes=["effect = v3 (seeds-v3) minus the run without the change, paired by seed; "
               f"threshold method {METHOD}; detection and false alarms as rates, AUC as AUC",
               "verdict: clear = at least 4 of 5 seeds have the sign of the mean and the mean is "
               "larger than the v3 seed spread on that set; else not measurable",
               "threshold_method_effect = distinct minus request inside seeds-v3, same seeds",
               "option_effect = option C minus option B inside seeds-v3 (distinct)",
               "path_rule_effect = model OR path rule minus the model alone, option C, inside "
               "seeds-v3 (distinct)"],
        extra={"base": BASE, "seeds": base["seeds"], "method": METHOD, "runs": runs,
               "effects": effects, "threshold_method_effect": method_effect,
               "option_effect": option_effect, "path_rule_effect": rule_effect})
    print(f"\nwrote {cf.rel(out_dir / 'manifest.json')}")


if __name__ == "__main__":
    main()
