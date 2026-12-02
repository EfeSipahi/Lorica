"""Step M2: train the baseline field model and set the request thresholds on validation.

Input:   data/processed/model/<set>/ (train-fields.jsonl.gz, val-requests.jsonl.gz)
Output:  data/processed/model/<name>/
    model.joblib            the classifier, feature settings and thresholds for options A and B
    val-scores.jsonl.gz     request scores on validation
    manifest.json           validation results

Model: hashed character 1-5 grams + location (scripts/model_features.py) into SGD logistic
regression. Classes are balanced with sample weights. A request score is the highest score of
its scored fields; the threshold gives 1% false alarms on untouched validation requests.

Settings of the two versions:
    baseline-v1: --set training-set-v1 --normal-weight none --min-chars 0 --norm-version 1
    baseline-v2: --set training-set-v2 --normal-weight log --min-chars 3 (the defaults)
--normal-weight log gives a normal field the weight 1 + ln(copies). --min-chars N does not score
(and does not train on) values with fewer than N characters after strip.

Run from the repository root:
    .venv/bin/python -I scripts/train_model.py [--set training-set-v2] [--name baseline-v2] [--force]
"""

from __future__ import annotations

import argparse
import collections
import random
import sys
import time
from pathlib import Path

import joblib
import numpy as np
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import roc_auc_score

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402
import model_features as mf  # noqa: E402

TARGET_FPR = 0.01
NO_FIELD = -1e9  # score of a request with no scored field


def threshold_at(normal_scores, fpr=TARGET_FPR) -> float:
    """Highest threshold t with at most fpr of normal scores above t (alarm: score > t)."""
    s = np.sort(np.asarray(normal_scores, dtype=np.float64))
    allowed = int(np.floor(len(s) * fpr))
    return float(s[len(s) - allowed - 1])


def score_fields(model, pt, pairs, batch=50000):
    out = np.empty(len(pairs), dtype=np.float64)
    for i in range(0, len(pairs), batch):
        out[i:i + batch] = model.decision_function(pt(pairs[i:i + batch]))
    return out


def short(value: str, min_chars: int) -> bool:
    """True when a value is too short to be scored (min_chars 0: never)."""
    return min_chars > 0 and len(value.strip()) < min_chars


def score_requests(model, pt, requests, min_chars=0, batch_fields=200000):
    """Score requests for every header option.

    requests: list of field lists; a field is [location, name, value] or
    [location, name, value, label]. Returns:
      best[option]   highest field score of each request (NO_FIELD when none is scored)
      top[option]    (location, label) of the highest-scoring field of each request
      attack[r]      scores of the label-1 fields of request r
    """
    opts = mf.HEADER_OPTIONS
    n = len(requests)
    best = {o: np.full(n, NO_FIELD) for o in opts}
    top = {o: [None] * n for o in opts}
    attack = [[] for _ in range(n)]
    pairs, owner, member, labels = [], [], [], []

    def flush():
        if not pairs:
            return
        s = score_fields(model, pt, pairs)
        own = np.asarray(owner)
        mem = np.asarray(member, dtype=bool)
        for k, o in enumerate(opts):
            if mem[:, k].any():
                np.maximum.at(best[o], own[mem[:, k]], s[mem[:, k]])
        for j, r in enumerate(owner):
            for k, o in enumerate(opts):
                if member[j][k] and s[j] >= best[o][r]:
                    top[o][r] = (pairs[j][0], labels[j])
            if labels[j] == 1:
                attack[r].append(float(s[j]))
        pairs.clear(), owner.clear(), member.clear(), labels.clear()

    for r, fields in enumerate(requests):
        for f in fields:
            loc, name, value = f[0], f[1], f[2]
            if short(value, min_chars):
                continue
            mem = tuple(mf.scored(loc, name, o) for o in opts)
            if not any(mem):
                continue
            pairs.append((loc, value))
            owner.append(r)
            member.append(mem)
            labels.append(f[3] if len(f) > 3 else None)
        if len(pairs) >= batch_fields:  # only between requests
            flush()
    flush()
    return best, top, attack


def rate(mask) -> float:
    mask = np.asarray(mask)
    return round(float(mask.mean()), 4) if len(mask) else None


def eval_injected(records, best, thresholds=None):
    """Results on a val/test request set. thresholds: {option: t}; None sets them here."""
    kinds = np.array([r["kind"] for r in records])
    out, thresholds = {}, dict(thresholds or {})
    for opt in mf.HEADER_OPTIONS:
        s = best[opt]
        normal, attack, swap = s[kinds == "normal"], s[kinds == "attack"], s[kinds == "swap"]
        if opt not in thresholds:
            thresholds[opt] = threshold_at(normal)
        t = thresholds[opt]
        res = {"threshold": t, "requests": {"normal": len(normal), "attack": len(attack),
                                            "swap": len(swap)},
               "false_alarms": rate(normal > t), "detection": rate(attack > t),
               "swap_false_alarms": rate(swap > t),
               "roc_auc": round(float(roc_auc_score(
                   np.r_[np.zeros(len(normal)), np.ones(len(attack))], np.r_[normal, attack])), 4)}
        by_type, by_loc = collections.defaultdict(list), collections.defaultdict(list)
        for r, sc in zip(records, s):
            if r["kind"] == "attack":
                by_type[r["attack_type"]].append(sc > t)
                by_loc[r["injected"]["location"]].append(sc > t)
        res["per_attack_type"] = {k: {"n": len(v), "detection": rate(v)}
                                  for k, v in sorted(by_type.items())}
        res["per_location"] = {k: {"n": len(v), "detection": rate(v)}
                               for k, v in sorted(by_loc.items())}
        out[opt] = res
    return out, thresholds


def load_requests(path):
    return list(cf.read_jsonl(path))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--force", action="store_true", help="replace an existing output folder")
    ap.add_argument("--alpha", type=float, default=2e-6)
    ap.add_argument("--epochs", type=int, default=3)
    ap.add_argument("--batch", type=int, default=50000)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--set", default="training-set-v2", help="training set folder")
    ap.add_argument("--name", default="baseline-v2", help="output folder")
    ap.add_argument("--normal-weight", choices=["none", "log"], default="log")
    ap.add_argument("--min-chars", type=int, default=3)
    ap.add_argument("--norm-version", type=int, choices=[1, 2], default=mf.NORM_VERSION)
    args = ap.parse_args()
    train_path = mf.MODEL_DIR / args.set / "train-fields.jsonl.gz"
    val_path = mf.MODEL_DIR / args.set / "val-requests.jsonl.gz"
    for p in (train_path, val_path):
        if not p.exists():
            sys.exit(f"missing {cf.rel(p)}")
    out_dir = mf.prepare_model_dir(mf.MODEL_DIR / args.name, args.force)
    rng = random.Random(args.seed)

    t0 = time.time()
    pairs, labels, base_w = [], [], []
    skipped_short = 0
    for f in cf.read_jsonl(train_path):
        if short(f["value"], args.min_chars):
            skipped_short += 1
            continue
        pairs.append((f["location"], f["value"]))
        labels.append(f["label"])
        copies = f.get("count", 1) if args.normal_weight == "log" and f["label"] == 0 else 1
        base_w.append(1.0 + np.log(copies))
    y_all = np.asarray(labels, dtype=np.int8)
    w_all = np.asarray(base_w, dtype=np.float64)
    del labels, base_w
    n_pos, n_neg = int(y_all.sum()), int(len(y_all) - y_all.sum())
    # Balance the classes on the sum of the weights: each class has half of the total.
    half = len(y_all) / 2
    w_all[y_all == 0] *= half / w_all[y_all == 0].sum()
    w_all[y_all == 1] *= half / w_all[y_all == 1].sum()
    print(f"{len(pairs):,} training fields ({n_neg:,} normal, {n_pos:,} attack), "
          f"read in {time.time() - t0:.0f}s", flush=True)

    model = SGDClassifier(loss="log_loss", alpha=args.alpha, random_state=args.seed)
    order = list(range(len(pairs)))
    with mf.ParallelTransform(args.workers, args.norm_version) as pt:
        for epoch in range(args.epochs):
            t1 = time.time()
            rng.shuffle(order)
            for i in range(0, len(order), args.batch):
                idx = order[i:i + args.batch]
                X = pt([pairs[j] for j in idx])
                y = y_all[idx]
                model.partial_fit(X, y, classes=[0, 1], sample_weight=w_all[idx])
            print(f"epoch {epoch + 1}: {time.time() - t1:.0f}s", flush=True)
        joblib.dump({"model": model, "thresholds": None}, out_dir / "model.joblib", compress=3)
        train_scores = score_fields(model, pt, pairs[:200000])
        train_check = {"fields": len(train_scores),
                       "accuracy_at_0": rate((train_scores > 0) == (y_all[:200000] == 1))}
        del pairs

        val = load_requests(val_path)
        best, top, _ = score_requests(model, pt, [r["fields"] for r in val], args.min_chars)
    results, thresholds = eval_injected(val, best)
    for opt, res in results.items():
        print(f"option {opt}: threshold {res['threshold']:.3f}  detection {res['detection']}  "
              f"false alarms {res['false_alarms']}  swap {res['swap_false_alarms']}  "
              f"AUC {res['roc_auc']}")

    with cf.JsonlWriter(out_dir / "val-scores.jsonl.gz", lambda r: None) as w:
        for i, r in enumerate(val):
            w.write({"request_id": r["request_id"], "kind": r["kind"], "label": r["label"],
                     "attack_type": r["attack_type"], "score_A": best["A"][i],
                     "score_B": best["B"][i], "score_C": best["C"][i],
                     "top_location_C": (top["C"][i] or (None,))[0]})
    false_alarm_locs = collections.Counter(
        top["C"][i][0] for i, r in enumerate(val)
        if r["kind"] == "normal" and best["C"][i] > thresholds["C"])
    joblib.dump({"model": model, "thresholds": thresholds, "target_fpr": TARGET_FPR,
                 "min_chars": args.min_chars, "training_set": args.set,
                 "norm_version": args.norm_version,
                 "features": {"n_hash": mf.N_HASH, "ngrams": mf.NGRAMS,
                              "max_chars": mf.MAX_CHARS, "locations": mf.LOCATIONS}},
                out_dir / "model.joblib", compress=3)
    cf.write_manifest(
        out_dir, script=Path(__file__), inputs=[train_path, val_path,
                                                Path(mf.__file__)],
        counts={"train_fields": len(y_all), "train_attack": n_pos, "train_normal": n_neg,
                "train_skipped_short": skipped_short, "val_requests": len(val)},
        notes=["Request score = highest score of the scored fields; alarm = score > threshold.",
               "Thresholds give 1% false alarms on untouched validation requests.",
               "Option A scores only the User-Agent header; option B all but fixed headers; "
               "option C all headers."],
        extra={"args": vars(args), "thresholds": thresholds, "train_check": train_check,
               "validation": results,
               "validation_false_alarm_top_locations_C": dict(false_alarm_locs.most_common()),
               "seconds": round(time.time() - t0)})


if __name__ == "__main__":
    main()
