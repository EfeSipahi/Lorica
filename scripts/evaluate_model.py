"""Step M3: score a trained model on the injected test requests and on the six test sets.

Input:   data/processed/model/<model>/model.joblib (thresholds from validation)
         data/processed/model/training-set-v1/test-requests.jsonl.gz
         data/processed/common/<source>-v1/requests.jsonl.gz and <source>-fields-v1/fields.jsonl.gz
Output:  data/processed/model/<model>/eval/
    scores-<source>.jsonl.gz   request scores (options A, B and C), the top field location and
                               the sensitive-path rule (path_rule: pattern name or null)
    manifest.json              results per test set, option, attack type and location; the path
                               rule alone and "model OR rule" are given apart from the model

The thresholds are never set on a test set. For test sets with normal requests, the detection
rate at 1% false alarms on that test set is also given, only to compare the ranking.

Run from the repository root:
    .venv/bin/python -I scripts/evaluate_model.py [--model baseline-v3] [--force]
    .venv/bin/python -I scripts/evaluate_model.py --model baseline-v4

The model file gives the training set, the short-value rule, the normalization and feature
versions and the base64 setting. A file without a feature version or a base64 setting is scored
as baseline-v1 and v2 were (feature version 1, no base64).
"""

from __future__ import annotations

import argparse
import collections
import sys
import time
from pathlib import Path

import joblib
import numpy as np
from sklearn.metrics import roc_auc_score

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402
import model_features as mf  # noqa: E402
import path_rules as pr  # noqa: E402
import train_model as tm  # noqa: E402

TEST_SOURCES = ["csic-2010", "srbh-2020", "ecml-pkdd-2007", "modsec-wp", "atrdf", "modsec-logs"]
FIELD_LABEL_SOURCES = {"ecml-pkdd-2007", "modsec-logs"}


def iter_requests(path):
    """Yield (sample_id, [[location, name, value, label], ...]) from a fields file."""
    current, fields = None, []
    for f in cf.read_jsonl(path):
        if f["sample_id"] != current:
            if current is not None:
                yield current, fields
            current, fields = f["sample_id"], []
        fields.append((f["location"], f["name"], f["value"], f["label"]))
    if current is not None:
        yield current, fields


def bundle_settings(bundle):
    """Scoring settings of a model file. Older files miss some keys: they are scored as when
    they were made (baseline-v1: min_chars 0, normalization 1; v1 and v2: feature version 1,
    no base64)."""
    return {"min_chars": bundle.get("min_chars", 0), "norm_version": bundle.get("norm_version", 1),
            "feature_version": bundle.get("feature_version", 1),
            "decode_base64": bundle.get("decode_base64", False)}


def load_request_info(source):
    info = {}
    for r in cf.read_jsonl(cf.COMMON_DIR / f"{source}-v1" / "requests.jsonl.gz"):
        meta = r["meta"]
        info[r["sample_id"]] = (r["label"], tuple(r["attack_types"]),
                                bool(meta.get("xwad_mislabeled")), bool(meta.get("body_not_logged")))
    return info


def metrics(labels, scores, types, top_locs, t, fpr=tm.TARGET_FPR, rule=None):
    labels, scores = np.asarray(labels), np.asarray(scores)
    normal, attack = scores[labels == 0], scores[labels == 1]
    res = {"requests": {"normal": int(len(normal)), "attack": int(len(attack))},
           "detection": tm.rate(attack > t), "false_alarms": tm.rate(normal > t)}
    if rule is not None:
        rule = np.asarray(rule, dtype=bool)
        either = rule | (scores > t)
        res["path_rule"] = {"detection": tm.rate(rule[labels == 1]),
                            "false_alarms": tm.rate(rule[labels == 0])}
        res["model_or_rule"] = {"detection": tm.rate(either[labels == 1]),
                                "false_alarms": tm.rate(either[labels == 0])}
        by_type_rule = collections.defaultdict(list)
        for lab, e, ty in zip(labels, either, types):
            if lab == 1:
                for name in ty or ("(none)",):
                    by_type_rule[name].append(e)
        res["per_attack_type_model_or_rule"] = {k: tm.rate(v) for k, v in sorted(by_type_rule.items())}
    if len(normal) and len(attack):
        res["roc_auc"] = round(float(roc_auc_score(labels, scores)), 4)
        own_t = tm.threshold_at(normal, fpr)
        res["detection_at_1pct_on_this_set"] = tm.rate(attack > own_t)
    by_type = collections.defaultdict(list)
    for lab, sc, ty in zip(labels, scores, types):
        if lab == 1:
            for name in ty or ("(none)",):
                by_type[name].append(sc > t)
    res["per_attack_type"] = {k: {"n": len(v), "detection": tm.rate(v)}
                              for k, v in sorted(by_type.items())}
    fa = collections.Counter(loc for lab, sc, loc in zip(labels, scores, top_locs)
                             if lab == 0 and sc > t)
    res["false_alarm_top_locations"] = dict(fa.most_common(8))
    return res


def evaluate_source(source, model, pt, thresholds, out_dir, min_chars, batch_fields=200000,
                    decode_base64=False, norm_version=mf.NORM_VERSION):
    t0 = time.time()
    info = load_request_info(source)
    opts = mf.HEADER_OPTIONS
    rows = {}  # sample_id -> ({option: score}, {option: (top location, top label)}, attack scores)
    rule = {}  # sample_id -> name of the matched path pattern
    batch, n_fields = [], 0

    def flush():
        best, top, attack = tm.score_requests(model, pt, [f for _, f in batch], min_chars,
                                              decode_base64=decode_base64, version=norm_version)
        for i, (sid, fields) in enumerate(batch):
            rows[sid] = ({o: float(best[o][i]) for o in opts},
                         {o: top[o][i] or (None, None) for o in opts}, attack[i])
            hit = pr.request_match(fields)
            if hit:
                rule[sid] = hit
        batch.clear()

    for sid, fields in iter_requests(cf.COMMON_DIR / f"{source}-fields-v1" / "fields.jsonl.gz"):
        batch.append((sid, fields))
        n_fields += len(fields)
        if n_fields >= batch_fields:
            flush()
            n_fields = 0
    if batch:
        flush()

    empty = ({o: tm.NO_FIELD for o in opts}, {o: (None, None) for o in opts}, [])
    ids = list(info)
    with cf.JsonlWriter(out_dir / f"scores-{source}.jsonl.gz", lambda r: None) as w:
        for sid in ids:
            label, types, _, _ = info[sid]
            best, top, _ = rows.get(sid, empty)
            rec = {"sample_id": sid, "label": label, "attack_types": list(types)}
            rec.update({f"score_{o}": best[o] for o in opts})
            rec["top_location_C"] = top["C"][0]
            rec["path_rule"] = rule.get(sid)
            w.write(rec)

    results = {}
    variants = {"original": lambda sid: True}
    if source == "srbh-2020":
        variants["x-wad"] = lambda sid: True
    if source == "modsec-logs":
        variants = {"body logged": lambda sid: not info[sid][3],
                    "body_not_logged": lambda sid: info[sid][3]}
    for name, keep in variants.items():
        sel = [sid for sid in ids if keep(sid)]
        labels = [info[s][0] for s in sel]
        types = [info[s][1] for s in sel]
        if name == "x-wad":
            labels = [1 if info[s][2] else info[s][0] for s in sel]
            types = [("x-wad",) if info[s][2] else info[s][1] for s in sel]
        results[name] = {}
        for opt in opts:
            got = [rows.get(s, empty) for s in sel]
            results[name][opt] = metrics(labels, [g[0][opt] for g in got], types,
                                         [g[1][opt][0] for g in got], thresholds[opt],
                                         rule=[s in rule for s in sel])
        patterns = collections.Counter(f"label {info[s][0]}: {rule[s]}" for s in sel if s in rule)
        results[name]["path_rule_patterns"] = dict(patterns.most_common())
    if source in FIELD_LABEL_SOURCES:
        t = thresholds["C"]
        with_fields = [rows[s] for s in ids if s in rows and rows[s][2]]
        detected = [r for r in with_fields if r[0]["C"] > t]
        results["field_level_C"] = {
            "attack_requests_with_label1_field": len(with_fields),
            "label1_field_detected": tm.rate([max(r[2]) > t for r in with_fields]),
            "top_field_is_label1_when_detected": tm.rate([r[1]["C"][1] == 1 for r in detected]),
        }
    print(f"  {source}: {len(ids):,} requests in {time.time() - t0:.0f}s", flush=True)
    return results


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--model", default="baseline-v3", help="folder under data/processed/model")
    ap.add_argument("--source", choices=TEST_SOURCES + ["all"], default="all")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--force", action="store_true", help="replace an existing output folder")
    args = ap.parse_args()
    model_dir = (mf.MODEL_DIR / args.model).resolve()
    if mf.MODEL_DIR.resolve() not in model_dir.parents:
        sys.exit("the model folder must be under data/processed/model/")
    model_path = model_dir / "model.joblib"
    if not model_path.exists():
        sys.exit(f"missing {cf.rel(model_path)}")
    bundle = joblib.load(model_path)  # only files made by train_model.py in this repository
    model, thresholds = bundle["model"], bundle["thresholds"]
    settings = bundle_settings(bundle)
    min_chars, norm_version = settings["min_chars"], settings["norm_version"]
    feature_version, decode_base64 = settings["feature_version"], settings["decode_base64"]
    test_path = mf.MODEL_DIR / bundle.get("training_set", "training-set-v1") / "test-requests.jsonl.gz"
    missing = [o for o in mf.HEADER_OPTIONS if o not in thresholds]
    if missing:
        sys.exit(f"the model has no threshold for header option(s) {missing}: train it again")
    out_dir = mf.prepare_model_dir(model_dir / "eval", args.force)
    sources = TEST_SOURCES if args.source == "all" else [args.source]
    inputs = [model_path, test_path]
    results = {}
    t0 = time.time()
    with mf.ParallelTransform(args.workers, norm_version, feature_version) as pt:
        test = list(cf.read_jsonl(test_path))
        best, _, _ = tm.score_requests(model, pt, [r["fields"] for r in test], min_chars,
                                       decode_base64=decode_base64, version=norm_version)
        results["injected-test"], _ = tm.eval_injected(test, best, thresholds)
        test_rule = np.array([pr.request_match(r["fields"]) is not None for r in test])
        test_kinds = np.array([r["kind"] for r in test])
        results["injected-test-path-rule"] = {
            "false_alarms": tm.rate(test_rule[test_kinds == "normal"]),
            "swap_false_alarms": tm.rate(test_rule[test_kinds == "swap"]),
            "detection": tm.rate(test_rule[test_kinds == "attack"])}
        print(f"  injected test: {len(test):,} requests", flush=True)
        del test
        for source in sources:
            inputs += [cf.COMMON_DIR / f"{source}-v1" / "requests.jsonl.gz",
                       cf.COMMON_DIR / f"{source}-fields-v1" / "fields.jsonl.gz"]
            results[source] = evaluate_source(source, model, pt, thresholds, out_dir, min_chars,
                                              decode_base64=decode_base64,
                                              norm_version=norm_version)

    cf.write_manifest(
        out_dir, script=Path(__file__), inputs=inputs, counts={"sources": len(sources)},
        notes=["Thresholds from validation (1% false alarms on untouched validation requests).",
               "detection_at_1pct_on_this_set uses a threshold set on the test set itself; it "
               "only compares the ranking and is not a fair result.",
               "srbh-2020 x-wad: the X-WAD rows count as attacks.",
               "modsec-logs: attacks only; body_not_logged requests are given apart."],
        extra={"model": cf.rel(model_path), "thresholds": thresholds, "min_chars": min_chars,
               "norm_version": norm_version, "feature_version": feature_version,
               "decode_base64": decode_base64, "path_rule_version": pr.RULE_VERSION,
               "results": results,
               "seconds": round(time.time() - t0)})
    for source, res in results.items():
        if source == "injected-test-path-rule":
            print(f"{source}: {res}")
            continue
        for variant, by_opt in (res.items() if source != "injected-test" else [("", res)]):
            if variant.startswith("field_level"):
                print(f"{source:16} field level: {by_opt}")
                continue
            for opt, m in by_opt.items():
                if opt not in mf.HEADER_OPTIONS:
                    continue
                print(f"{source:16} {variant:16} {opt}: detection {m['detection']}  "
                      f"false alarms {m['false_alarms']}  AUC {m.get('roc_auc')}  "
                      f"at 1% on set {m.get('detection_at_1pct_on_this_set')}")


if __name__ == "__main__":
    main()
