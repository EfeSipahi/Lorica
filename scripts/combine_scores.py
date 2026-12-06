"""v4 and the character CNN together (docs/cnn-model.md, "v4 + CNN"). No training.

Input:   data/processed/model/seeds-v4/models.joblib      the v4 seed models (seed_runs.py)
         data/processed/model/cnn-v1/, cnn-v1-seeds/         model-<seed>.pt and manifest.json
         data/processed/model/training-set-v4/ (val-requests, test-requests .jsonl.gz)
         data/processed/common/<source>-v1/requests.jsonl.gz, <source>-fields-v1/fields.jsonl.gz
Output:  data/processed/model/<name>/manifest.json (default v4-cnn-combo)

For each seed (default 2026-2028), both models score the same fields (train_model.FieldTable with
the v4 settings: at least 3 characters, base64 text as one more value). Scores, option C:
    v4            v4 alone (field logit; request score = max over fields)
    cnn           the CNN alone (the same)
    mean_prob     (a) field score = mean of the two probabilities; request score = max over fields
    mean_logit    (b) field score = mean of the two logits; request score = max over fields
    and           (c) alarm only when both request scores are above their own threshold; the
                  score is min(v4 - t_v4, cnn - t_cnn), so the threshold is 0
    mean_request  (d) mean of the two request probabilities
Thresholds: method distinct on the untouched validation requests (1%). The distinct key is the
(location, normalized value) of the top field; for mean_request the pair of the two top keys;
"and" uses the distinct thresholds of v4 and the CNN. Test sets never set anything.

Each combination is compared with v4, paired by seed. Clear: every seed has the sign of the mean,
and the mean is larger than the spread of the v4 seeds (the 5 seeds of seeds-v4 when the metric
is there, else the seeds of this run). Decision rule (set before the run): a combination is kept
only when it is not clearly worse than v4 on validation and on the injected test (detection and
false alarms); among the kept ones, the best validation detection wins, then the lowest
injected-test false alarms.

Other runs (step B5): --linear gives the seed run of the linear model (its models.joblib and
manifest.json; "v4" in the output is then this linear model), --cnn-runs the CNN runs and --set
the training set of the validation and injected-test requests.

Bigger validation set: --rule one-against uses the 5-seed rule of compare_ablations.py (clear =
at least all but one seed have the sign of the mean). --guard injected checks only the injected
test (detection and false alarms) in the decision rule, and --candidates gives the candidates
(for example cnn mean_prob and).

Run from the repository root, with a memory limit (README):
    .venv/bin/python -I scripts/combine_scores.py [--seeds 2026 2027 2028] [--sources all]
    .venv/bin/python -I scripts/combine_scores.py --linear seeds-v5 --cnn-runs cnn-v5 \
        --set training-set-v5 --name v5-cnn-combo
    .venv/bin/python -I scripts/combine_scores.py --linear seeds-v5-val30 \
        --cnn-runs cnn-v5-val30 --set training-set-v5-val30 --seeds 2026 2027 2028 2029 2030 \
        --rule one-against --guard injected --candidates cnn mean_prob and \
        --name v5-cnn-combo-val30
"""

from __future__ import annotations

import argparse
import json
import resource
import statistics
import sys
import time
from pathlib import Path

import joblib
import numpy as np
from scipy.special import expit
from sklearn.metrics import roc_auc_score

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402
import evaluate_model as em  # noqa: E402
import model_features as mf  # noqa: E402
import path_rules as pr  # noqa: E402
import seed_runs as sr  # noqa: E402
import train_model as tm  # noqa: E402

FIELD_COMBOS = ("v4", "cnn", "mean_prob", "mean_logit")
REQUEST_COMBOS = ("and", "mean_request")
COMBOS = FIELD_COMBOS + REQUEST_COMBOS
CANDIDATES = ("mean_prob", "mean_logit", "and", "mean_request")
CNN_RUNS = ("cnn-v1", "cnn-v1-seeds")
# (set, metric, +1 when higher is better): the guard of the decision rule
GUARD = (("validation", "detection", 1), ("validation", "false_alarms", -1),
         ("injected-test", "detection", 1), ("injected-test", "false_alarms", -1))
GUARDS = {"validation-and-injected": GUARD, "injected": GUARD[2:]}
V4 = sr.PRESETS["v4"]


# ---------------------------------------------------------------------------
# Combinations (pure functions; tests/test_combine_scores.py)

def field_scores(s4, sc):
    """Field-level scores of v4, the CNN and the field combinations (arrays of logits)."""
    return {"v4": s4, "cnn": sc, "mean_prob": (expit(s4) + expit(sc)) / 2,
            "mean_logit": (s4 + sc) / 2}


def request_combos(best4, bestc, t4, tc):
    """Request-level combinations from the request scores of v4 and the CNN. A request with no
    scored field keeps tm.NO_FIELD."""
    none = (best4 <= tm.NO_FIELD) & (bestc <= tm.NO_FIELD)
    both = np.minimum(best4 - t4, bestc - tc)
    mean = (expit(best4) + expit(bestc)) / 2
    return {"and": np.where(none, tm.NO_FIELD, both),
            "mean_request": np.where(none, tm.NO_FIELD, mean)}


def pair_keys(k1, k2):
    """One id for each distinct pair (k1[i], k2[i])."""
    ids = {}
    return np.fromiter((ids.setdefault((a, b), len(ids)) for a, b in zip(k1, k2)),
                       dtype=np.int64, count=len(k1))


def effect(base: dict, run: dict, spread: float, rule: str = "all") -> dict | None:
    """run - base per seed (seeds in both). Clear: all seeds (rule "one-against": all but one)
    have the sign of the mean and |mean| > spread."""
    seeds = sorted(set(base) & set(run))
    if not seeds:
        return None
    diffs = [run[s] - base[s] for s in seeds]
    mean = statistics.fmean(diffs)
    sign = (mean > 0) - (mean < 0)
    same = sum(1 for d in diffs if sign and (d > 0) - (d < 0) == sign)
    need = len(diffs) if rule == "all" else len(diffs) - 1
    clear = bool(sign) and same >= need and abs(mean) > spread
    return {"seeds": len(seeds), "mean": mean, "min": min(diffs), "max": max(diffs),
            "same_sign": same, "base_spread": spread,
            "verdict": "clear" if clear else "not measurable",
            "base_mean": statistics.fmean(base[s] for s in seeds),
            "run_mean": statistics.fmean(run[s] for s in seeds)}


def decide(effects: dict, means: dict, guard=GUARD) -> dict:
    """effects[combo][set][metric] (effect dicts); means[combo][set][metric] (mean values).
    Kept: no clear effect against v4 in the wrong direction on the guard. Chosen: the kept one
    with the highest validation detection, then the lowest injected-test false alarms."""
    kept, rejected = [], {}
    for c in effects:
        bad = [f"{s} {m}" for s, m, good in guard
               if (e := effects[c].get(s, {}).get(m)) and e["verdict"] == "clear"
               and e["mean"] * good < 0]
        if bad:
            rejected[c] = bad
        else:
            kept.append(c)
    order = sorted(kept, key=lambda c: (-means[c]["validation"]["detection"],
                                        means[c]["injected-test"]["false_alarms"]))
    return {"kept": order, "rejected": rejected, "chosen": order[0] if order else None}


# ---------------------------------------------------------------------------
# Scoring

def score_table(requests, v4_models, cnn_models, pt, pool, batch=50000):
    """The FieldTable of some requests and the field scores of each seed: s4[k], sc[k]."""
    table = tm.FieldTable(requests, V4["min_chars"], V4["base64"], V4["norm_version"])
    n, k = len(table.pairs), len(v4_models)
    s4, sc = np.empty((k, n)), np.empty((k, n))
    for i in range(0, n, batch):
        pairs = table.pairs[i:i + batch]
        X = pt(pairs)
        for j, m in enumerate(v4_models):
            s4[j, i:i + batch] = m.decision_function(X)
        E = pool(pairs)
        for j, m in enumerate(cnn_models):
            sc[j, i:i + batch] = m.decision_function(E)
    return table, s4, sc


def all_scores(table, s4, sc, thresholds=None, with_keys=False):
    """Request scores (option C) of every combination for each seed: out[k][combo]; with_keys:
    also the distinct keys keys[k][combo] (not for "and")."""
    out, keys = [], []
    for j in range(len(s4)):
        sc_j, ky = {}, {}
        for c, f in field_scores(s4[j], sc[j]).items():
            best, top = table.request_scores(f)
            sc_j[c] = best["C"]
            if with_keys:
                ky[c] = table.top_keys(top["C"])
        if with_keys:
            ky["mean_request"] = pair_keys(ky["v4"], ky["cnn"])
        t4, tc = (thresholds[j]["v4"], thresholds[j]["cnn"]) if thresholds else (0.0, 0.0)
        sc_j.update(request_combos(sc_j["v4"], sc_j["cnn"], t4, tc))
        out.append(sc_j)
        keys.append(ky)
    return out, keys


def rules(requests):
    """Path rule and deserialization rule of each request (boolean arrays)."""
    import deser_rules as dr
    path = np.array([pr.request_match(f) is not None for f in requests], dtype=bool)
    deser = np.array([dr.request_scan(f)[0] is not None for f in requests], dtype=bool)
    return path, deser


def injected_metrics(kinds, scores, t, path, deser):
    normal, attack, swap = kinds == "normal", kinds == "attack", kinds == "swap"
    lab = np.r_[np.zeros(normal.sum()), np.ones(attack.sum())]
    res = {"threshold": float(t), "detection": tm.rate(scores[attack] > t),
           "false_alarms": tm.rate(scores[normal] > t),
           "swap_false_alarms": tm.rate(scores[swap] > t),
           "roc_auc": round(float(roc_auc_score(lab, np.r_[scores[normal], scores[attack]])), 4)}
    for name, extra in (("C_or_rule", path), ("C_or_deser_or_path", path | deser)):
        either = extra | (scores > t)
        res[name] = {"detection": tm.rate(either[attack]), "false_alarms": tm.rate(either[normal]),
                     "swap_false_alarms": tm.rate(either[swap])}
    return res


def set_metrics(labels, scores, t, path, deser, groups):
    res = sr.quick_metrics(labels, scores, t, rule=path, groups=groups)
    either = path | deser | (scores > t)
    res["model_or_deser_or_path"] = {"detection": tm.rate(either[labels == 1]),
                                     "false_alarms": tm.rate(either[labels == 0])}
    return res


def variants(source, ids, info):
    """(name, rows, labels, attack-type groups) of the variants of a test set, as
    seed_runs.source_results."""
    out = [("original", None)]
    if source == "srbh-2020":
        out.append(("x-wad", None))
    if source == "modsec-logs":
        out = [("body logged", lambda sid: not info[sid][3])]
    for name, keep in out:
        sel = np.arange(len(ids)) if keep is None else np.array(
            [i for i, sid in enumerate(ids) if keep(sid)], dtype=np.int64)
        labels = np.array([info[ids[i]][0] for i in sel], dtype=np.int8)
        types = [info[ids[i]][1] for i in sel]
        if name == "x-wad":
            xw = np.array([info[ids[i]][2] for i in sel])
            labels = np.where(xw, 1, labels).astype(np.int8)
            types = [("x-wad",) if x else t for x, t in zip(xw, types)]
        yield name, sel, labels, sr.type_groups(labels, types)


def score_source(source, v4_models, cnn_models, pt, pool, thresholds, batch_fields=200000):
    info = em.load_request_info(source)
    ids = list(info)
    pos = {sid: i for i, sid in enumerate(ids)}
    k = len(v4_models)
    scores = {c: np.full((k, len(ids)), tm.NO_FIELD) for c in COMBOS}
    path = np.zeros(len(ids), dtype=bool)
    deser = np.zeros(len(ids), dtype=bool)
    batch, n_fields = [], 0

    def flush():
        reqs = [f for _, f in batch]
        table, s4, sc = score_table(reqs, v4_models, cnn_models, pt, pool)
        per, _ = all_scores(table, s4, sc, thresholds)
        p = np.array([pos[sid] for sid, _ in batch])
        for j, sj in enumerate(per):
            for c in COMBOS:
                scores[c][j, p] = sj[c]
        path[p], deser[p] = rules(reqs)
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
    out = {c: {} for c in COMBOS}
    for name, sel, labels, groups in variants(source, ids, info):
        for c in COMBOS:
            rows = []
            for j in range(k):
                t = thresholds[j][c]
                rows.append({"seed": None, "distinct": {"C": set_metrics(
                    labels, scores[c][j, sel], t, path[sel], deser[sel], groups)}})
            out[c][name] = {"requests": {"normal": int((labels == 0).sum()),
                                         "attack": int((labels == 1).sum())}, "seeds": rows}
    return out


# ---------------------------------------------------------------------------

def load_cnn(seeds, device, runs=CNN_RUNS):
    import cnn_model as cm
    out, inputs = {}, []
    for run in runs:
        folder = mf.MODEL_DIR / run
        man = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
        for s in man["seeds"]:
            if s in seeds:
                path = folder / f"model-{s}.pt"  # a file of this repository
                out[s] = cm.load_scorer(path, man["model_config"], device)
                inputs.append(path)
    missing = [s for s in seeds if s not in out]
    if missing:
        sys.exit(f"no CNN model for seeds {missing}")
    return [out[s] for s in seeds], inputs


def values(results, source, variant, metric, sub=None):
    """{seed: value} of one combination (option C, method distinct)."""
    rows = results[source] if variant is None else results[source][variant]["seeds"]
    out = {}
    for e in rows:
        x = e["distinct"]["C"] if sub is None else e["distinct"]["C"].get(sub, {})
        if x.get(metric) is not None:
            out[e["seed"]] = x[metric]
    return out


SETS = [("validation", "validation", None), ("injected-test", "injected-test", None),
        ("csic-2010", "csic-2010", "original"), ("srbh-2020", "srbh-2020", "original"),
        ("srbh-2020 x-wad", "srbh-2020", "x-wad"), ("ecml-pkdd-2007", "ecml-pkdd-2007", "original"),
        ("modsec-wp", "modsec-wp", "original"), ("atrdf", "atrdf", "original"),
        ("modsec-logs", "modsec-logs", "body logged")]
METRICS = ("detection", "false_alarms", "roc_auc", "detection_at_1pct_on_this_set")


def compare(results, base5, rule="all"):
    """Effects of every combination against v4 (this run), and the means."""
    effects, means = {}, {}
    for c in COMBOS:
        effects[c], means[c] = {}, {}
        for key, source, variant in SETS:
            if source not in results[c]:
                continue
            effects[c][key], means[c][key] = {}, {}
            subs = [(m, None) for m in METRICS]
            subs += [(m, "C_or_deser_or_path" if variant is None else "model_or_deser_or_path")
                     for m in ("detection", "false_alarms")]
            for metric, sub in subs:
                run = values(results[c], source, variant, metric, sub)
                base = values(results["v4"], source, variant, metric, sub)
                if not run:
                    continue
                name = metric if sub is None else f"or_deser_or_path_{metric}"
                means[c][key][name] = statistics.fmean(run.values())
                b5 = base5.get((source, variant, metric)) if sub is None else None
                spread = max(b5.values()) - min(b5.values()) if b5 else (
                    max(base.values()) - min(base.values()))
                if c != "v4":
                    effects[c][key][name] = effect(base, run, spread, rule)
    return effects, means


def seeds_v4_values(linear="seeds-v4"):
    """{(source, variant, metric): {seed: value}} of a linear seed run (seeds-v4: 5 seeds),
    option C, distinct."""
    res = json.loads((mf.MODEL_DIR / linear / "manifest.json").read_text(
        encoding="utf-8"))["results"]
    out = {}
    for _, source, variant in SETS:
        if source not in res:
            continue
        for m in METRICS:
            rows = res[source] if variant is None else res[source][variant]["seeds"]
            v = {e["seed"]: e["distinct"]["C"].get(m) for e in rows}
            v = {s: x for s, x in v.items() if x is not None}
            if v:
                out[(source, variant, m)] = v
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--seeds", type=int, nargs="+", default=[2026, 2027, 2028])
    ap.add_argument("--name", default="v4-cnn-combo")
    ap.add_argument("--sources", nargs="+", default=["all"])
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--linear", default="seeds-v4", help="seed run of the linear model")
    ap.add_argument("--cnn-runs", nargs="+", default=list(CNN_RUNS), help="CNN runs")
    ap.add_argument("--set", default=V4["set"], help="training set (validation, injected test)")
    ap.add_argument("--rule", choices=["all", "one-against"], default="all",
                    help="clear: all seeds agree (3 seeds), or all but one (5 seeds)")
    ap.add_argument("--guard", choices=sorted(GUARDS), default="validation-and-injected",
                    help="the sets and metrics of the decision rule")
    ap.add_argument("--candidates", nargs="+", choices=[c for c in COMBOS if c != "v4"],
                    default=list(CANDIDATES))
    args = ap.parse_args()
    import cnn_data as cd
    import torch

    torch.set_num_threads(2)
    device = "cuda" if torch.cuda.is_available() else "cpu"
    seeds = list(dict.fromkeys(args.seeds))
    sources = (em.TEST_SOURCES if args.sources == ["all"] else
               [] if args.sources == ["none"] else args.sources)
    set_dir = mf.MODEL_DIR / args.set
    out_dir = mf.prepare_model_dir(mf.MODEL_DIR / args.name, args.force)
    t0, times = time.time(), {}
    v4_path = mf.MODEL_DIR / args.linear / "models.joblib"
    bundle = joblib.load(v4_path)  # made by seed_runs.py in this repository
    by_seed = {m["seed"]: m for m in bundle["models"]}
    v4_models = [by_seed[s]["model"] for s in seeds]
    cnn_models, cnn_inputs = load_cnn(seeds, device, args.cnn_runs)

    results = {c: {} for c in COMBOS}
    checks = {}
    with mf.ParallelTransform(args.workers, V4["norm_version"], V4["feature_version"]) as pt, \
            cd.EncodePool(args.workers, V4["norm_version"]) as pool:
        t1 = time.time()
        val = tm.load_requests(set_dir / "val-requests.jsonl.gz")
        kinds = np.array([r["kind"] for r in val])
        normal = kinds == "normal"
        table, s4, sc = score_table([r["fields"] for r in val], v4_models, cnn_models, pt, pool)
        path, deser = rules([r["fields"] for r in val])
        del val
        per, keys = all_scores(table, s4, sc, with_keys=True)
        thresholds = []
        for j, seed in enumerate(seeds):
            th = {c: tm.distinct_threshold(per[j][c][normal], keys[j][c][normal])
                  for c in FIELD_COMBOS + ("mean_request",)}
            th["and"] = 0.0
            thresholds.append(th)
            checks[str(seed)] = {"v4_threshold": th["v4"],
                                 "seeds_v4_threshold": by_seed[seed]["thresholds"]["distinct"]["C"]}
        per, _ = all_scores(table, s4, sc, thresholds)  # "and" with the thresholds
        for c in COMBOS:
            results[c]["validation"] = [
                {"seed": seed, "distinct": {"C": injected_metrics(kinds, per[j][c],
                                                                  thresholds[j][c], path, deser)}}
                for j, seed in enumerate(seeds)]
        del table, s4, sc, per, keys
        times["validation"] = round(time.time() - t1)
        print(f"validation: {times['validation']} s; thresholds {thresholds}", flush=True)

        t1 = time.time()
        test = tm.load_requests(set_dir / "test-requests.jsonl.gz")
        kinds = np.array([r["kind"] for r in test])
        table, s4, sc = score_table([r["fields"] for r in test], v4_models, cnn_models, pt, pool)
        path, deser = rules([r["fields"] for r in test])
        del test
        per, _ = all_scores(table, s4, sc, thresholds)
        for c in COMBOS:
            results[c]["injected-test"] = [
                {"seed": seed, "distinct": {"C": injected_metrics(kinds, per[j][c],
                                                                  thresholds[j][c], path, deser)}}
                for j, seed in enumerate(seeds)]
        del table, s4, sc, per
        times["injected-test"] = round(time.time() - t1)
        print(f"injected test: {times['injected-test']} s", flush=True)

        for source in sources:
            t1 = time.time()
            res = score_source(source, v4_models, cnn_models, pt, pool, thresholds)
            for c in COMBOS:
                for variant in res[c].values():
                    for j, row in enumerate(variant["seeds"]):
                        row["seed"] = seeds[j]
                results[c][source] = res[c]
            times[source] = round(time.time() - t1)
            print(f"{source}: {times[source]} s", flush=True)
    times["total"] = round(time.time() - t0)

    base5 = seeds_v4_values(args.linear)
    effects, means = compare(results, base5, args.rule)
    decision = decide({c: effects[c] for c in args.candidates}, means, GUARDS[args.guard])
    # Check: v4 alone in this run gives the results of seeds-v4.
    diffs = []
    for (source, variant, m), v in base5.items():
        mine = values(results["v4"], source, variant, m) if source in results["v4"] else {}
        diffs += [[source, variant, m, s, v[s], mine[s]] for s in mine if s in v and mine[s] != v[s]]
    checks["v4_equals_seeds_v4"] = {"different": diffs[:20], "count": len(diffs)}

    inputs = [v4_path] + cnn_inputs + [mf.MODEL_DIR / r / "manifest.json" for r in args.cnn_runs]
    inputs += [set_dir / "val-requests.jsonl.gz", set_dir / "test-requests.jsonl.gz",
               mf.MODEL_DIR / args.linear / "manifest.json"]
    for source in sources:
        inputs += [cf.COMMON_DIR / f"{source}-v1" / "requests.jsonl.gz",
                   cf.COMMON_DIR / f"{source}-fields-v1" / "fields.jsonl.gz"]
    inputs += [Path(m.__file__) for m in (mf, tm, sr, em, pr, cd)]
    cf.write_manifest(
        out_dir, script=Path(__file__), inputs=inputs, counts={"seeds": len(seeds)},
        notes=["Option C, threshold method distinct (1% of the untouched validation requests); "
               "'and' uses the distinct thresholds of v4 and the CNN (score min(v4 - t_v4, "
               "cnn - t_cnn), threshold 0).",
               "effect = combination minus v4, paired by seed; clear = "
               + ("all seeds have" if args.rule == "all" else "all but one seed have")
               + " the sign of the mean and |mean| > the spread of the v4 seeds (5 seeds of "
               "seeds-v4 when there).",
               "Decision rule (set before the run): kept = not clearly worse than v4 on "
               + ("validation and " if args.guard != "injected" else "")
               + "injected-test detection and false alarms; chosen = highest validation "
               "detection, then lowest injected-test false alarms.",
               "Validation cannot see false alarms that come from normal values of other sites.",
               "detection_at_1pct_on_this_set sets a threshold on the test set: ranking only."],
        extra={"linear": args.linear, "cnn_runs": args.cnn_runs, "set": args.set,
               "seeds": seeds, "combinations": list(COMBOS), "candidates": args.candidates,
               "rule": args.rule, "guard": args.guard,
               "thresholds": {str(s): th for s, th in zip(seeds, thresholds)},
               "decision": decision, "checks": checks, "means": means, "effects": effects,
               "seconds": times,
               "memory": {"process_peak_rss_mb": round(
                   resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024)},
               "results": results})
    print(f"decision: {decision}")
    print(f"v4 check: {checks['v4_equals_seeds_v4']['count']} different values")
    for key, _, _ in SETS:
        line = [f"{key:16}"]
        for c in COMBOS:
            m = means[c].get(key)
            if m:
                fa = m.get("false_alarms")
                line.append(f"{c} {m['detection'] * 100:.2f}/" + ("-" if fa is None else f"{fa * 100:.2f}"))
        print("  ".join(line))


if __name__ == "__main__":
    main()
