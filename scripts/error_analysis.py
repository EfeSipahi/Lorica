"""Error analysis of the main system on the test sets (improvement step 1).

Main system: linear model (option C, validation threshold) OR path rule OR deserialization rule.
The model scores come from the saved files of evaluate_model.py (eval/scores-<source>.jsonl.gz);
the deserialization rule runs again on the request fields (static checks only, deser_rules.py).
srbh-2020 uses the x-wad labels and modsec-logs the "body logged" requests, as in the main table.

Per test set:
    totals        detection and false alarms of the main system (a check against the table)
    misses        missed attacks per attack type, and a rough syntax group of each miss
                  (sql, xss, traversal, cmd, special characters, plain): a regex helper for
                  sorting only, not a detector
    false alarms  per alarm source (model, path rule, deser rule) and top location of the model
    samples       a seeded random sample of misses and of false alarms with their fields and the
                  top field of the model (scored again for the sample only)

Caution: these are test sets. The findings may only guide new generated training data by
category (as B5 did); a change is judged on validation with the seed rule, and the report must
say which test sets were looked at.

Output: data/processed/model/<name>/manifest.json (default error-analysis-v5)

Run from the repository root (after evaluate_model.py --model baseline-v5):
    .venv/bin/python -I scripts/error_analysis.py [--model baseline-v5] [--sample 15] [--force]
"""

from __future__ import annotations

import argparse
import collections
import gzip
import json
import random
import re
import sys
import time
from pathlib import Path

import joblib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402
import deser_rules as ds  # noqa: E402
import evaluate_model as em  # noqa: E402
import model_features as mf  # noqa: E402
import train_model as tm  # noqa: E402

GROUPS = [
    ("sql", re.compile(r"union[\s/*+]+(all[\s/*+]+)?select|select\s.*\sfrom\s|'\s*(or|and)\b|"
                       r"\bor\s+\d+\s*=\s*\d+|--\s|#\s*$|;\s*(drop|insert|update|delete|exec)\b|"
                       r"sleep\s*\(|benchmark\s*\(|waitfor\s+delay|information_schema")),
    ("xss", re.compile(r"<\s*/?\s*(script|img|svg|iframe|body|a|div|input|style)\b|"
                       r"\bon[a-z]+\s*=|javascript:|alert\s*\(")),
    ("traversal", re.compile(r"\.\./|\.\.\\|/etc/passwd|win\.ini|boot\.ini")),
    ("cmd", re.compile(r"[;|`&]\s*(cat|ls|id|whoami|wget|curl|nc|ping|echo|uname)\b|\$\(|\$\{")),
    ("special", re.compile(r"[<>'\"`;{}|\\]")),
]
VALUE_CHARS = 160


def group_of(fields, version):
    """Rough syntax group of a request: label-1 fields, or all fields but plain headers."""
    if not fields:
        return "no fields"
    marked = [f for f in fields if len(f) > 3 and f[3] == 1]
    use = marked or [f for f in fields if f[0] != "header"]
    text = " ".join(mf.normalize(f[2], version) for f in use)
    for name, rx in GROUPS:
        if rx.search(text):
            return name
    return "plain"


def show(fields):
    return [[f[0], f[1], f[2][:VALUE_CHARS]] + ([f[3]] if len(f) > 3 else []) for f in fields]


class Sample:
    """Seeded reservoir sample."""

    def __init__(self, k, rng):
        self.k, self.rng, self.n, self.items = k, rng, 0, []

    def add(self, item):
        self.n += 1
        if len(self.items) < self.k:
            self.items.append(item)
        else:
            j = self.rng.randrange(self.n)
            if j < self.k:
                self.items[j] = item


def analyse(source, t, version, k, rng):
    info = em.load_request_info(source)
    scores = {}
    with gzip.open(mf.MODEL_DIR / ARGS.model / "eval" / f"scores-{source}.jsonl.gz", "rt") as f:
        for line in f:
            r = json.loads(line)
            scores[r["sample_id"]] = (r["score_C"], bool(r["path_rule"]), r["top_location_C"])
    n = collections.Counter()
    miss_type, att_type = collections.Counter(), collections.Counter()
    miss_group, fa_source, fa_loc = collections.Counter(), collections.Counter(), collections.Counter()
    misses, fas = Sample(k, rng), Sample(k, rng)
    seen = set()

    def requests():
        for sid, fields in em.iter_requests(
                cf.COMMON_DIR / f"{source}-fields-v1" / "fields.jsonl.gz"):
            seen.add(sid)
            yield sid, fields
        for sid in info:  # requests without fields: no score, no rule (as in evaluate_model.py)
            if sid not in seen:
                yield sid, []

    for sid, fields in requests():
        if sid not in info:
            continue
        label, types, xwad, no_body = info[sid]
        if source == "modsec-logs" and no_body:
            continue
        if source == "srbh-2020" and xwad:
            label, types = 1, ("x-wad",)
        sc, path, loc = scores.get(sid, (tm.NO_FIELD, False, None))
        model = sc > t
        deser = False
        if not model and not path:
            deser = ds.request_scan(fields)[0] is not None
        alarm = model or path or deser
        n[(label, alarm)] += 1
        if label == 1:
            for ty in types or ("(none)",):
                att_type[ty] += 1
                if not alarm:
                    miss_type[ty] += 1
            if not alarm:
                g = group_of(fields, version)
                miss_group[g] += 1
                misses.add({"sample_id": sid, "types": list(types), "group": g,
                            "score_C": round(sc, 3), "fields": fields})
        elif alarm:
            src = "model" if model else ("path rule" if path else "deser rule")
            fa_source[src] += 1
            if model:
                fa_loc[loc] += 1
            fas.add({"sample_id": sid, "alarm": src, "score_C": round(sc, 3), "fields": fields})
    attacks, normals = n[(1, True)] + n[(1, False)], n[(0, True)] + n[(0, False)]
    res = {"totals": {"attack": attacks, "normal": normals,
                      "detection": round(n[(1, True)] / attacks, 4) if attacks else None,
                      "false_alarms": round(n[(0, True)] / normals, 4) if normals else None},
           "misses_per_type": {ty: {"attacks": att_type[ty], "missed": miss_type[ty],
                                    "missed_share": round(miss_type[ty] / att_type[ty], 3)}
                               for ty in sorted(att_type)},
           "miss_groups": dict(miss_group.most_common()),
           "false_alarm_sources": dict(fa_source.most_common()),
           "false_alarm_model_locations": dict(fa_loc.most_common(8))}
    return res, misses.items, fas.items


def top_fields(model, settings, workers, items):
    """Top field (location, value, score) of each sampled request, scored again."""
    if not items:
        return
    with mf.ParallelTransform(workers, settings["norm_version"], settings["feature_version"]) as pt:
        best, top, _ = tm.score_requests(model, pt, [it["fields"] for it in items],
                                         settings["min_chars"],
                                         decode_base64=settings["decode_base64"],
                                         version=settings["norm_version"])
    for i, it in enumerate(items):
        tf = top["C"][i]
        it["top_field"] = None if tf is None else [tf[0], tf[2][:VALUE_CHARS],
                                                   round(float(best["C"][i]), 3)]
        it["fields"] = show(it["fields"])


def main():
    global ARGS
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--model", default="baseline-v5", help="folder under data/processed/model")
    ap.add_argument("--sample", type=int, default=15, help="misses and false alarms per set")
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--name", default="error-analysis-v5", help="output folder")
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--force", action="store_true", help="replace an existing output folder")
    ARGS = args = ap.parse_args()
    model_path = mf.MODEL_DIR / args.model / "model.joblib"
    if not model_path.exists():
        sys.exit(f"missing {cf.rel(model_path)}")
    out_dir = mf.prepare_model_dir(mf.MODEL_DIR / args.name, args.force)
    bundle = joblib.load(model_path)  # only files made by train_model.py in this repository
    st = em.bundle_settings(bundle)
    t = bundle["thresholds"]["C"]
    rng = random.Random(args.seed)
    results, inputs = {}, [model_path, Path(ds.__file__), Path(em.__file__)]
    for source in em.TEST_SOURCES:
        t0 = time.time()
        res, misses, fas = analyse(source, t, st["norm_version"], args.sample, rng)
        top_fields(bundle["model"], st, args.workers, misses + fas)
        res["sample_misses"], res["sample_false_alarms"] = misses, fas
        results[source] = res
        inputs += [mf.MODEL_DIR / args.model / "eval" / f"scores-{source}.jsonl.gz",
                   cf.COMMON_DIR / f"{source}-v1" / "requests.jsonl.gz",
                   cf.COMMON_DIR / f"{source}-fields-v1" / "fields.jsonl.gz"]
        print(f"{source}: {res['totals']}  misses {res['miss_groups']}  "
              f"false alarms {res['false_alarm_sources']}  ({time.time() - t0:.0f} s)", flush=True)
    cf.write_manifest(
        out_dir, script=Path(__file__), inputs=inputs,
        counts={s: r["totals"] for s, r in results.items()},
        notes=["Main system: model (option C, validation threshold) OR path rule OR deser rule.",
               "srbh-2020: x-wad labels; modsec-logs: body logged requests only.",
               "Groups are a rough regex sort of the missed requests, not a detector.",
               "Test sets: findings may guide generated training data by category only; "
               "changes are judged on validation."],
        extra={"model": args.model, "threshold_C": t, "results": results})


if __name__ == "__main__":
    main()
