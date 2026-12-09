"""Step M2: train the baseline field model and set the request thresholds on validation.

Input:   data/processed/model/<set>/ (train-fields.jsonl.gz, val-requests.jsonl.gz)
Output:  data/processed/model/<name>/
    model.joblib            the classifier, feature settings and thresholds for options A, B and C
    val-scores.jsonl.gz     request scores on validation
    manifest.json           validation results (and the grid of settings tried)

Model: hashed character 1-5 grams + location (scripts/model_features.py) into SGD logistic
regression. Classes are balanced with sample weights. A request score is the highest score of
its scored fields.

Grid (baseline-v3): every --alpha with every --normal-weight is trained on the same batches, and
each is scored on validation after every pass (up to --epochs). The settings are compared at the
same false-alarm rate: the chosen setting has the best option C detection on validation at 1%
false alarms on untouched requests (the "request" threshold), among the settings with at most 2%
false alarms on untouched and on swap validation requests at their own threshold (the
--threshold-method). Only validation decides.

Thresholds (--threshold-method):
    request   1% false alarms on untouched validation requests (baseline-v1 and v2)
    distinct  the same, but each distinct (location, normalized value) of the highest-scoring field
              counts once, so one common value cannot set the threshold (baseline-v3)

Settings of the versions:
    baseline-v1: --set training-set-v1 --name baseline-v1 --normal-weight none --min-chars 0
                 --norm-version 1 --alpha 2e-6 --epochs 3 --pick last --type-cap 0
                 --feature-version 1 --no-base64 --threshold-method request
    baseline-v2: --set training-set-v2 --name baseline-v2 --normal-weight log --alpha 2e-6
                 --epochs 3 --pick last --type-cap 0 --feature-version 1 --no-base64
                 --threshold-method request
    baseline-v3: the defaults
    baseline-v4: --version v4 (= --set training-set-v4 --name baseline-v4 --normal-weight sqrt
                 --alpha 1e-6 --epochs 3 --pick last: the setting that the v3 grid chose, no grid)
    baseline-v5: --version v5 (the same setting on training-set-v5, step B5)
--normal-weight log gives a normal field the weight 1 + ln(copies), sqrt gives sqrt(copies).
--min-chars N does not score (and does not train on) values with fewer than N characters after
strip. --type-cap C: no attack type has more than C of the attack weight.

Run from the repository root:
    .venv/bin/python -I scripts/train_model.py [--set training-set-v3] [--name baseline-v3] [--force]
"""

from __future__ import annotations

import argparse
import collections
import copy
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
import path_rules as pr  # noqa: E402

TARGET_FPR = 0.01
NO_FIELD = -1e9  # score of a request with no scored field
MAX_FALSE_ALARMS = 0.02  # a grid setting with more (untouched or swap) is not chosen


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


class FieldTable:
    """The scored fields of a list of requests. Each distinct (location, value) is scored once.

    requests: list of field lists; a field is [location, name, value] or
    [location, name, value, label]. A field is scored when its value has at least min_chars
    characters and at least one header option scores it. With decode_base64, the readable text
    inside a base64 value (model_features.base64_text) is one more scored value of the same field.
    parts: None, or a function value -> list of (kind, part) (value_parts.parts); each part is one
    more scored value of the same field. kind[j] tells what entry j is: 0 the value, 1 the base64
    text, 2 or more a part. request_scores() uses all entries. With keep_names, names[j] is the
    field name of entry j (None for the path and a raw body); else names is None.
    """

    def __init__(self, requests, min_chars=0, decode_base64=False, version=mf.NORM_VERSION,
                 parts=None, keep_names=False):
        opts = mf.HEADER_OPTIONS
        self.n = len(requests)
        self.version = version
        index, self.pairs = {}, []
        req, pid, mem, lab, kind = [], [], [], [], []
        names = [] if keep_names else None
        for r, fields in enumerate(requests):
            for f in fields:
                loc, name, value = f[0], f[1], f[2]
                if short(value, min_chars):
                    continue
                m = tuple(mf.scored(loc, name, o) for o in opts)
                if not any(m):
                    continue
                values = [(0, value)]
                if decode_base64:
                    text = mf.base64_text(value)
                    if text is not None and not short(text, min_chars):
                        values.append((1, text))
                if parts is not None:
                    values += [(kd, p) for kd, p in parts(value) if not short(p, min_chars)]
                for kd, v in values:
                    k = index.setdefault((loc, v), len(self.pairs))
                    if k == len(self.pairs):
                        self.pairs.append((loc, v))
                    req.append(r)
                    pid.append(k)
                    mem.append(m)
                    lab.append(-1 if len(f) < 4 or f[3] is None else int(f[3]))
                    kind.append(kd)
                    if keep_names:
                        names.append(name)
        self.req = np.asarray(req, dtype=np.int64)
        self.pid = np.asarray(pid, dtype=np.int64)
        self.mem = np.asarray(mem, dtype=bool).reshape(-1, len(opts))
        self.lab = np.asarray(lab, dtype=np.int8)
        self.kind = np.asarray(kind, dtype=np.int8)
        self.names = names
        self._keys = None

    def pair_scores(self, models, pt, batch=50000):
        """Scores of the distinct pairs, one array per model (one transform for all models)."""
        out = [np.empty(len(self.pairs), dtype=np.float64) for _ in models]
        for i in range(0, len(self.pairs), batch):
            X = pt(self.pairs[i:i + batch])
            for o, model in zip(out, models):
                o[i:i + batch] = model.decision_function(X)
        return out

    def request_scores(self, pair_scores):
        """best[option]: highest field score of each request (NO_FIELD when none is scored);
        top[option]: field index of that field (-1 when none). With equal scores, the later
        field wins."""
        s = pair_scores[self.pid]
        best, top = {}, {}
        for k, o in enumerate(mf.HEADER_OPTIONS):
            b = np.full(self.n, NO_FIELD)
            t = np.full(self.n, -1, dtype=np.int64)
            occ = np.nonzero(self.mem[:, k])[0]
            if len(occ):
                order = occ[np.lexsort((occ, s[occ], self.req[occ]))]
                r = self.req[order]
                sel = order[np.r_[r[1:] != r[:-1], True]]
                b[self.req[sel]] = s[sel]
                t[self.req[sel]] = sel
            best[o], top[o] = b, t
        return best, top

    def field(self, j):
        """(location, label, value) of field j; label None when the field has no label."""
        loc, value = self.pairs[self.pid[j]]
        return loc, (None if self.lab[j] < 0 else int(self.lab[j])), value

    def keys(self):
        """Key id of each distinct pair: (location, normalized value)."""
        if self._keys is None:
            ids = {}
            self._keys = np.fromiter(
                (ids.setdefault((loc, mf.normalize(v, self.version)), len(ids))
                 for loc, v in self.pairs), dtype=np.int64, count=len(self.pairs))
        return self._keys

    def top_keys(self, top):
        """Key id of the top field of each request (-1 when none) for one option."""
        keys = self.keys()
        return np.where(top >= 0, keys[self.pid[np.maximum(top, 0)]], -1)

    def attack_scores(self, pair_scores):
        """attack[r]: scores of the label-1 fields of request r."""
        attack = [[] for _ in range(self.n)]
        for j in np.nonzero(self.lab == 1)[0]:
            attack[self.req[j]].append(float(pair_scores[self.pid[j]]))
        return attack


def score_requests(model, pt, requests, min_chars=0, batch_fields=200000, decode_base64=False,
                   version=mf.NORM_VERSION):
    """Score requests for every header option.

    requests: list of field lists; a field is [location, name, value] or
    [location, name, value, label]. Returns:
      best[option]   highest field score of each request (NO_FIELD when none is scored)
      top[option]    (location, label, value) of the highest-scoring field of each request
      attack[r]      scores of the label-1 fields of request r
    """
    table = FieldTable(requests, min_chars, decode_base64, version)
    s = table.pair_scores([model], pt)[0]
    best, top_idx = table.request_scores(s)
    top = {o: [table.field(j) if j >= 0 else None for j in top_idx[o]] for o in top_idx}
    return best, top, table.attack_scores(s)


def distinct_threshold(scores, keys, fpr=TARGET_FPR) -> float:
    """threshold_at() over distinct keys: each key counts once, with its highest score."""
    per = {}
    for sc, k in zip(np.asarray(scores, dtype=np.float64), np.asarray(keys)):
        if sc > per.get(k, -np.inf):
            per[k] = sc
    return threshold_at(list(per.values()), fpr)


def set_thresholds(best, top_keys, normal, method, fpr=TARGET_FPR):
    """Thresholds per header option from the normal requests (boolean mask).

    method "request": 1% of the normal requests are above the threshold.
    method "distinct": the requests are grouped by the (location, normalized value) of their
    highest-scoring field, and 1% of these groups are above the threshold. So one common value
    cannot set the threshold."""
    out = {}
    for o in mf.HEADER_OPTIONS:
        if method == "request":
            out[o] = threshold_at(best[o][normal], fpr)
        elif method == "distinct":
            out[o] = distinct_threshold(best[o][normal], top_keys[o][normal], fpr)
        else:
            raise ValueError(method)
    return out


def type_cap_factors(types, weights, cap):
    """Factors per attack type so that no type has more than cap of the attack weight.

    The weight above the cap goes to the other types, in proportion to their weight."""
    total = collections.Counter()
    for t, w in zip(types, weights):
        total[t] += w
    if not cap or not total:
        return {t: 1.0 for t in total}
    if cap * len(total) < 1:
        raise ValueError(f"cap {cap} is too small for {len(total)} attack types")
    whole = sum(total.values())
    share = {t: w / whole for t, w in total.items()}
    capped = set()
    while True:
        free = sum(v for t, v in share.items() if t not in capped)
        room = 1.0 - cap * len(capped)
        new = {t: cap if t in capped else share[t] * room / free for t in share}
        over = {t for t in share if t not in capped and new[t] > cap + 1e-12}
        if not over:
            return {t: new[t] / share[t] for t in share}
        capped |= over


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


def normal_weights(copies, labels, name):
    """Base weight of each training field before the class balance."""
    w = np.ones(len(labels), dtype=np.float64)
    normal = labels == 0
    if name == "log":
        w[normal] = 1.0 + np.log(copies[normal])
    elif name == "sqrt":
        w[normal] = np.sqrt(copies[normal])
    elif name != "none":
        raise ValueError(name)
    return w


def balance(w, labels):
    """Each class gets half of the total weight."""
    half = len(labels) / 2
    w[labels == 0] *= half / w[labels == 0].sum()
    w[labels == 1] *= half / w[labels == 1].sum()
    return w


def summary(records, kinds, best, thresholds, options=("B", "C")):
    """Short validation result for the grid."""
    out = {}
    for o in options:
        s, t = best[o], thresholds[o]
        normal, attack, swap = s[kinds == "normal"], s[kinds == "attack"], s[kinds == "swap"]
        out[o] = {"threshold": round(t, 4), "detection": rate(attack > t),
                  "false_alarms": rate(normal > t), "swap_false_alarms": rate(swap > t),
                  "roc_auc": round(float(roc_auc_score(
                      np.r_[np.zeros(len(normal)), np.ones(len(attack))],
                      np.r_[normal, attack])), 4)}
    return out


def choice_key(row):
    """Grid order: allowed false alarms at the threshold of the method first, then option C
    detection and AUC at the same false-alarm rate (the request threshold)."""
    c, same = row["C"], row["request_method_C"]
    ok = c["false_alarms"] <= MAX_FALSE_ALARMS and c["swap_false_alarms"] <= MAX_FALSE_ALARMS
    return (ok, same["detection"], same["roc_auc"])


# Defaults per version; v3 (the grid) is the default of every option.
VERSIONS = {
    "v3": {},
    "v4": {"set": "training-set-v4", "name": "baseline-v4", "normal_weight": ["sqrt"],
           "alpha": [1e-6], "epochs": 3, "pick": "last"},
}
VERSIONS["v5"] = dict(VERSIONS["v4"], set="training-set-v5", name="baseline-v5")
VERSIONS["v6"] = dict(VERSIONS["v5"], set="training-set-v6", name="baseline-v6", norm_version=3)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--force", action="store_true", help="replace an existing output folder")
    ap.add_argument("--alpha", type=float, nargs="+", default=[1e-6, 2e-6, 5e-6],
                    help="regularization values of the grid")
    ap.add_argument("--normal-weight", choices=["none", "log", "sqrt"], nargs="+",
                    default=["log", "sqrt"], help="weights of the normal fields in the grid")
    ap.add_argument("--epochs", type=int, default=6, help="passes over the training set")
    ap.add_argument("--pick", choices=["best", "last"], default="best",
                    help="best: the best grid setting and pass on validation; last: the last pass "
                         "of the first setting (baseline-v1 and v2)")
    ap.add_argument("--batch", type=int, default=50000)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--set", default="training-set-v3", help="training set folder")
    ap.add_argument("--name", default="baseline-v3", help="output folder")
    ap.add_argument("--min-chars", type=int, default=3)
    ap.add_argument("--norm-version", type=int, choices=list(mf.NORM_VERSIONS), default=mf.NORM_VERSION)
    ap.add_argument("--feature-version", type=int, choices=[1, 2], default=mf.FEATURE_VERSION)
    ap.add_argument("--base64", action=argparse.BooleanOptionalAction, default=True,
                    help="also score the readable text inside base64 values")
    ap.add_argument("--type-cap", type=float, default=0.25,
                    help="largest share of the attack weight per attack type (0: no cap)")
    ap.add_argument("--threshold-method", choices=["request", "distinct"], default="distinct")
    ap.add_argument("--version", choices=sorted(VERSIONS), default="v3",
                    help="defaults of a version (v4: training-set-v4 with the fixed v3 setting; "
                         "v5: the same on training-set-v5)")
    ap.set_defaults(**VERSIONS[ap.parse_known_args()[0].version])
    args = ap.parse_args()
    train_path = mf.MODEL_DIR / args.set / "train-fields.jsonl.gz"
    val_path = mf.MODEL_DIR / args.set / "val-requests.jsonl.gz"
    for p in (train_path, val_path):
        if not p.exists():
            sys.exit(f"missing {cf.rel(p)}")
    out_dir = mf.prepare_model_dir(mf.MODEL_DIR / args.name, args.force)
    rng = random.Random(args.seed)

    t0 = time.time()
    pairs, labels, copies, types = [], [], [], []
    skipped_short = 0
    origins = collections.Counter()
    for f in cf.read_jsonl(train_path):
        if short(f["value"], args.min_chars):
            skipped_short += 1
            continue
        pairs.append((f["location"], f["value"]))
        labels.append(f["label"])
        copies.append(f.get("count", 1))
        types.append(f["attack_type"])
        origins[f.get("origin")] += 1
    y_all = np.asarray(labels, dtype=np.int8)
    copies = np.asarray(copies, dtype=np.float64)
    del labels
    n_pos, n_neg = int(y_all.sum()), int(len(y_all) - y_all.sum())
    attack_rows = np.nonzero(y_all == 1)[0]
    factors = type_cap_factors([types[i] for i in attack_rows], np.ones(len(attack_rows)),
                               args.type_cap)
    type_factor = np.array([factors[types[i]] for i in attack_rows])
    weights = {}
    for name in args.normal_weight:
        w = normal_weights(copies, y_all, name)
        w[attack_rows] *= type_factor
        weights[name] = balance(w, y_all)
    del types, copies
    print(f"{len(pairs):,} training fields ({n_neg:,} normal, {n_pos:,} attack), "
          f"read in {time.time() - t0:.0f}s", flush=True)

    grid_keys = [(w, a) for w in args.normal_weight for a in args.alpha]
    models = {g: SGDClassifier(loss="log_loss", alpha=g[1], random_state=args.seed)
              for g in grid_keys}
    val = load_requests(val_path)
    kinds = np.array([r["kind"] for r in val])
    normal_mask = kinds == "normal"
    grid, chosen = [], None
    order = list(range(len(pairs)))
    with mf.ParallelTransform(args.workers, args.norm_version, args.feature_version) as pt:
        table = FieldTable([r["fields"] for r in val], args.min_chars, args.base64,
                           args.norm_version)
        print(f"validation: {len(val):,} requests, {len(table.pid):,} scored fields, "
              f"{len(table.pairs):,} distinct", flush=True)
        for epoch in range(1, args.epochs + 1):
            t1 = time.time()
            rng.shuffle(order)
            for i in range(0, len(order), args.batch):
                idx = order[i:i + args.batch]
                X = pt([pairs[j] for j in idx])
                y = y_all[idx]
                for g, model in models.items():
                    model.partial_fit(X, y, classes=[0, 1], sample_weight=weights[g[0]][idx])
            print(f"epoch {epoch}: {time.time() - t1:.0f}s", flush=True)
            if args.pick == "last" and epoch < args.epochs:
                continue
            for (g, model), ps in zip(models.items(), table.pair_scores(list(models.values()), pt)):
                best, top = table.request_scores(ps)
                keys = {o: table.top_keys(top[o]) for o in top}
                th = set_thresholds(best, keys, normal_mask, args.threshold_method)
                res = summary(val, kinds, best, th)
                row = {"normal_weight": g[0], "alpha": g[1], "epoch": epoch, **res}
                th_r = set_thresholds(best, keys, normal_mask, "request")
                row["request_method_C"] = summary(val, kinds, best, th_r, ("C",))["C"]
                grid.append(row)
                print(f"  {g[0]:4} alpha {g[1]:g} epoch {epoch}: C {res['C']} | at 1%: "
                      f"{row['request_method_C']['detection']}", flush=True)
                if args.pick == "last" and g != grid_keys[0]:
                    continue
                if chosen is None or args.pick == "last" or choice_key(row) > choice_key(chosen[3]):
                    chosen = (g, epoch, copy.deepcopy(model), row)
            joblib.dump({"model": chosen[2], "thresholds": None}, out_dir / "model.joblib",
                        compress=3)
            print(f"  chosen so far: {chosen[0]} epoch {chosen[1]} ({time.time() - t1:.0f}s)",
                  flush=True)
        (weight_name, alpha), epochs, model, _ = chosen
        del models
        train_scores = score_fields(model, pt, pairs[:200000])
        train_check = {"fields": len(train_scores),
                       "accuracy_at_0": rate((train_scores > 0) == (y_all[:200000] == 1))}
        del pairs
        ps = table.pair_scores([model], pt)[0]
    best, top = table.request_scores(ps)
    keys = {o: table.top_keys(top[o]) for o in top}
    thresholds = set_thresholds(best, keys, normal_mask, args.threshold_method)
    by_method = {}
    for method in ("request", "distinct"):
        th = set_thresholds(best, keys, normal_mask, method)
        by_method[method], _ = eval_injected(val, best, th)
        for o in mf.HEADER_OPTIONS:
            by_method[method][o]["distinct_top_values"] = int(len(set(keys[o][normal_mask])))
    results = by_method[args.threshold_method]
    for opt, res in results.items():
        print(f"option {opt}: threshold {res['threshold']:.3f}  detection {res['detection']}  "
              f"false alarms {res['false_alarms']}  swap {res['swap_false_alarms']}  "
              f"AUC {res['roc_auc']}")

    rule = np.array([pr.request_match(r["fields"]) is not None for r in val])
    rule_res = {"false_alarms": rate(rule[normal_mask]),
                "swap_false_alarms": rate(rule[kinds == "swap"]),
                "detection": rate(rule[kinds == "attack"]),
                "model_or_rule_C": {
                    "false_alarms": rate((rule | (best["C"] > thresholds["C"]))[normal_mask]),
                    "detection": rate((rule | (best["C"] > thresholds["C"]))[kinds == "attack"])}}
    print(f"path rule on validation: {rule_res}")

    def top_value(j):
        return None if j < 0 else mf.normalize(table.field(j)[2], args.norm_version)[:200]

    with cf.JsonlWriter(out_dir / "val-scores.jsonl.gz", lambda r: None) as w:
        for i, r in enumerate(val):
            j = top["C"][i]
            w.write({"request_id": r["request_id"], "kind": r["kind"], "label": r["label"],
                     "attack_type": r["attack_type"], "score_A": best["A"][i],
                     "score_B": best["B"][i], "score_C": best["C"][i],
                     "top_location_C": table.field(j)[0] if j >= 0 else None,
                     "top_value_C": top_value(j), "path_rule": bool(rule[i])})
    false_alarms = {}
    for o in mf.HEADER_OPTIONS:
        hits = collections.Counter()
        for i in np.nonzero(normal_mask & (best[o] > thresholds[o]))[0]:
            j = top[o][i]
            hits[(table.field(j)[0], top_value(j)[:80]) if j >= 0 else ("-", "")] += 1
        false_alarms[o] = [{"location": k[0], "value": k[1], "requests": n}
                           for k, n in hits.most_common(15)]
    bundle = {"model": model, "thresholds": thresholds, "threshold_method": args.threshold_method,
              "thresholds_by_method": {m: {o: by_method[m][o]["threshold"]
                                           for o in mf.HEADER_OPTIONS} for m in by_method},
              "target_fpr": TARGET_FPR, "min_chars": args.min_chars, "training_set": args.set,
              "norm_version": args.norm_version, "feature_version": args.feature_version,
              "decode_base64": args.base64, "normal_weight": weight_name, "alpha": alpha,
              "epochs": epochs, "type_cap": args.type_cap,
              "features": {"n_hash": mf.N_HASH, "ngrams": mf.NGRAMS, "max_chars": mf.MAX_CHARS,
                           "locations": mf.LOCATIONS,
                           "columns": mf.n_columns(args.feature_version)}}
    joblib.dump(bundle, out_dir / "model.joblib", compress=3)
    cf.write_manifest(
        out_dir, script=Path(__file__), inputs=[train_path, val_path, Path(mf.__file__),
                                                Path(pr.__file__)],
        counts={"train_fields": len(y_all), "train_attack": n_pos, "train_normal": n_neg,
                "train_skipped_short": skipped_short, "val_requests": len(val),
                "val_scored_fields": int(len(table.pid)), "val_distinct_fields": len(table.pairs)},
        notes=["Request score = highest score of the scored fields; alarm = score > threshold.",
               f"Thresholds: method '{args.threshold_method}' on untouched validation requests "
               "(target 1%). 'validation_by_method' gives both methods for the chosen model.",
               "Option A scores only the User-Agent header; option B all but fixed headers; "
               "option C all headers.",
               "Grid: chosen by option C validation detection and AUC at the request threshold "
               "(the same 1% false alarms for every setting), among settings with at most "
               f"{MAX_FALSE_ALARMS:.0%} false alarms on untouched and swap requests at the "
               "threshold of the method."],
        extra={"args": vars(args), "chosen": {"normal_weight": weight_name, "alpha": alpha,
                                              "epochs": epochs},
               "thresholds": thresholds, "train_origins": dict(origins.most_common()),
               "type_cap_factors": factors, "train_check": train_check,
               "validation": results, "validation_by_method": by_method,
               "validation_path_rule": rule_res,
               "validation_false_alarm_top_values": false_alarms, "grid": grid,
               "seconds": round(time.time() - t0)})


if __name__ == "__main__":
    main()
