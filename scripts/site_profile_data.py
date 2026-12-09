"""Site profile v2, step 1: the data and a study of the validation sites (no decision).

Data: all requests of the validation-split open-appsec sites, in file order (each site file is one
recorded browser session). For each site the first half is the learning half, the second half the
evaluation half. Added requests, all made from evaluation-half or learning-half requests with
attack values of the val split (as build_training_set.make_eval_set):

    attack        --attacks requests: an attack value placed as in the model's validation set
    attack-hard   --attacks requests: an attack value APPENDED to the value of an existing
                  parameter (query, form, JSON or cookie) of the request, so it sits in a field
                  that the site uses
    contam        --contam-rate of the learning requests, each with an attack value placed as for
                  "attack"; step 3 learns once with these in place of the original requests

All fields are scored once with the 5 models of a seed run (default seeds-v6; seed 2026 is
baseline-v6). The script keeps the field table, the scores, the rule alarms, and the n-gram rows of
the pairs with a positive score of any model (for the piece mechanism of step 3).

Study (reporting only, guides step 2):
    per-site sizes; coverage of the second half by each feature key for learning prefixes of 10, 25
    and 50% of each site; the model's false alarms (locations, the pieces that raise them); the
    score bins of the attacks; detection and false alarms of each seed model.

No test set is read. Output: data/processed/model/<name>/ (default site-profile-data-v1); only
manifest.json goes into git.

Run from the repository root:
    .venv/bin/python -I scripts/site_profile_data.py [--force]
"""

from __future__ import annotations

import argparse
import collections
import json
import random
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import scipy.sparse as sp

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_training_set as bts  # noqa: E402
import common_format as cf  # noqa: E402
import deser_rules as ds  # noqa: E402
import model_features as mf  # noqa: E402
import path_rules as pr  # noqa: E402
import site_profile_lib as sl  # noqa: E402
import train_model as tm  # noqa: E402

PARAM_LOCATIONS = ("query", "body-form", "body-json", "cookie")
FRACTIONS = (0.10, 0.25, 0.50)
OPT_C = mf.HEADER_OPTIONS.index("C")


def inject(rng, fields, v):
    loc = bts.location_for(rng, v["attack_type"], v["meta"].get("flags"))
    new_name = rng.choice(bts.FILE_NAMES if "bare-path" in v["meta"].get("flags", ())
                          else bts.NEW_NAMES)
    new, info = bts.place(fields, loc, v["value"], rng,
                          header_name=bts.weighted(rng, bts.HEADER_NAMES), new_name=new_name)
    return new, info


def param_fields(fields):
    return [i for i, f in enumerate(fields)
            if f[0] in PARAM_LOCATIONS and f[2] and mf.scored(f[0], f[1], "C")]


def inject_hard(rng, fields, v):
    """Append the attack value to the value of one existing parameter."""
    fields = [list(f) for f in fields]
    i = rng.choice(param_fields(fields))
    fields[i][2] = fields[i][2] + v["value"]
    return fields, {"location": fields[i][0], "name": fields[i][1], "mode": "append"}


def load(args, counts):
    per_site = collections.defaultdict(list)
    for sid, site, fields in bts.iter_requests(bts.LEGIT_FIELDS):
        if bts.split_of(site) == "val":
            per_site[site].append((sid, fields))
    reqs, fields_list = [], []
    for site in sorted(per_site):
        rows = per_site[site]
        half = len(rows) // 2
        for i, (sid, fields) in enumerate(rows):
            reqs.append({"id": sid, "site": site, "part": "learn" if i < half else "eval",
                         "kind": "normal", "pos": i, "n_site": len(rows), "attack_type": None,
                         "value_id": None, "replaces": None, "injected": None})
            fields_list.append(fields)
    del per_site
    attacks, _ = bts.load_values(counts)
    pool = attacks["val"]
    rng = random.Random(f"{args.seed}-site-profile-data")
    n_base = len(reqs)
    eval_idx = [i for i in range(n_base) if reqs[i]["part"] == "eval"]
    learn_idx = [i for i in range(n_base) if reqs[i]["part"] == "learn"]
    hard_ok = [i for i in eval_idx if param_fields(fields_list[i])]
    plans = [("attack", rng.sample(eval_idx, min(args.attacks, len(eval_idx))), inject),
             ("attack-hard", rng.sample(hard_ok, min(args.attacks, len(hard_ok))), inject_hard),
             ("contam", rng.sample(learn_idx, int(len(learn_idx) * args.contam_rate)), inject)]
    for kind, idx, fn in plans:
        for i in idx:
            v = rng.choice(pool)
            new, info = fn(rng, fields_list[i], v)
            base = reqs[i]
            reqs.append({"id": f"{base['id']}+{kind}", "site": base["site"], "part": base["part"],
                         "kind": kind, "pos": base["pos"], "n_site": base["n_site"],
                         "attack_type": v["attack_type"], "value_id": v["value_id"],
                         "replaces": i if kind == "contam" else None, "injected": info})
            fields_list.append(new)
            counts[f"requests_{kind}"] += 1
    counts["requests_normal"] = n_base
    counts["requests_normal_learn"] = len(learn_idx)
    counts["requests_normal_eval"] = len(eval_idx)
    counts["requests_eval_with_parameter"] = len(hard_ok)
    counts["attack_values_val_pool"] = len(pool)
    return reqs, fields_list


def bins(top, t):
    edges = [("missed (<= t)", -np.inf, t), ("t to t+0.5", t, t + 0.5), ("t+0.5 to t+1", t + 0.5, t + 1),
             ("t+1 to t+2", t + 1, t + 2), ("above t+2", t + 2, np.inf)]
    n = len(top)
    return {name: round(float(np.mean((top > lo) & (top <= hi))), 4) if n else None
            for name, lo, hi in edges}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--models", default="seeds-v6", help="seed run with models.joblib")
    ap.add_argument("--attacks", type=int, default=15000)
    ap.add_argument("--contam-rate", type=float, default=0.005)
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--name", default="site-profile-data-v1", help="output folder")
    ap.add_argument("--force", action="store_true", help="replace an existing output folder")
    args = ap.parse_args()
    model_path = mf.MODEL_DIR / args.models / "models.joblib"
    if not model_path.exists():
        sys.exit(f"missing {cf.rel(model_path)}")
    out_dir = mf.prepare_model_dir(mf.MODEL_DIR / args.name, args.force)
    t0 = time.time()
    bundle = joblib.load(model_path)  # made in this repository by seed_runs.py
    s = bundle["settings"]
    if s.get("drop_features"):
        sys.exit("models with dropped features are not supported")
    models = [m["model"] for m in bundle["models"]]
    seeds = [m["seed"] for m in bundle["models"]]
    thr = [float(m["thresholds"]["distinct"]["C"]) for m in bundle["models"]]
    base_path = mf.MODEL_DIR / "baseline-v6" / "model.joblib"
    if base_path.exists() and args.models == "seeds-v6":
        b = joblib.load(base_path)  # made in this repository by train_model.py
        assert abs(b["thresholds"]["C"] - thr[seeds.index(2026)]) < 1e-9, "baseline-v6 differs"
    counts = collections.Counter()
    reqs, fields_list = load(args, counts)
    print(f"requests: {dict(counts)} ({time.time() - t0:.0f} s)", flush=True)

    for r, fields in zip(reqs, fields_list):
        r["rule_path"] = pr.request_match(fields)
        hit = ds.request_scan(fields)[0]
        r["rule_deser"] = None if hit is None else f"{hit[2]} {hit[3]}"
    print(f"rules ({time.time() - t0:.0f} s)", flush=True)
    table = tm.FieldTable(fields_list, s["min_chars"], s["base64"], s["norm_version"],
                          keep_names=True)
    with mf.ParallelTransform(args.workers, s["norm_version"], s["feature_version"]) as pt:
        scores = table.pair_scores(models, pt)
        stored = np.nonzero(np.max(np.stack(scores), axis=0) > 0)[0]
        X = sp.vstack([pt([table.pairs[i] for i in stored[a:a + 50000]])[:, :mf.N_HASH]
                       for a in range(0, len(stored), 50000)], format="csr")
    print(f"scored {len(table.pairs):,} pairs, kept {len(stored):,} rows "
          f"({time.time() - t0:.0f} s)", flush=True)

    with _Writer(out_dir / "requests.jsonl.gz") as w:
        for i, (r, fields) in enumerate(zip(reqs, fields_list)):
            w.write(dict(r, i=i, fields=fields))
    names = sl.Ids()
    name_id = np.fromiter((names(n) for n in table.names), dtype=np.int64, count=len(table.names))
    np.savez_compressed(out_dir / "table.npz", req=table.req, pid=table.pid,
                        memC=table.mem[:, OPT_C], kind=table.kind, name_id=name_id,
                        scores=np.stack(scores).astype(np.float32), stored=stored)
    (out_dir / "names.json").write_text(json.dumps(list(names.ids)), encoding="utf-8")
    with _Writer(out_dir / "pairs.jsonl.gz") as w:
        for loc, v in table.pairs:
            w.write([loc, v])
    sp.save_npz(out_dir / "xrows.npz", X)
    print(f"saved ({time.time() - t0:.0f} s)", flush=True)

    study = run_study(reqs, fields_list, table, scores, thr, seeds, stored, X, models, s)
    print(json.dumps(study["detection_by_seed"]), flush=True)
    cf.write_manifest(
        out_dir, script=Path(__file__),
        inputs=[bts.LEGIT_FIELDS, bts.VALUES, model_path, Path(sl.__file__)],
        counts=dict(counts),
        notes=["Validation-split open-appsec sites only; no test set is read. Per site: first half "
               "(file order) = learning half, second half = evaluation half.",
               "attack: placed as in the model's validation set; attack-hard: appended to an "
               "existing parameter value; contam: learning requests with an attack value.",
               "Scores: the 5 models of the seed run; seed 2026 is baseline-v6.",
               "Big files (requests, table, pairs, n-gram rows) stay out of git."],
        extra={"models": args.models, "seeds": seeds, "thresholds": thr, "settings": {
            k: s[k] for k in ("min_chars", "base64", "norm_version", "feature_version")},
            "pairs": len(table.pairs), "entries": int(len(table.req)),
            "stored_rows": int(len(stored)), "study": study,
            "seconds": round(time.time() - t0)})


class _Writer:
    """A small gzip JSON-lines writer."""

    def __init__(self, path):
        import gzip
        self.f = gzip.open(path, "wt", encoding="utf-8")

    def write(self, obj):
        self.f.write(json.dumps(obj) + "\n")  # ASCII escapes keep lone surrogates

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.f.close()


def templates(reqs, fields_list, version):
    out = []
    for fields in fields_list:
        p = next((f[2] for f in fields if f[0] == "path"), "")
        out.append(sl.path_template(p, version))
    return out


def run_study(reqs, fields_list, table, scores, thr, seeds, stored, X, models, s):
    version = s["norm_version"]
    n = len(reqs)
    site_of = [r["site"] for r in reqs]
    tmpl_of = templates(reqs, fields_list, version)
    keys = sl.entry_keys(table, site_of, tmpl_of, version)
    kind = np.array([r["kind"] for r in reqs])
    part = np.array([r["part"] for r in reqs])
    pos = np.array([r["pos"] for r in reqs])
    nsite = np.array([r["n_site"] for r in reqs])
    rule = np.array([bool(r["rule_path"] or r["rule_deser"]) for r in reqs])
    memC = table.mem[:, OPT_C]
    normal_eval = np.nonzero((kind == "normal") & (part == "eval"))[0]
    study = {}

    # per-site sizes
    sizes = collections.Counter(site_of[i] for i in range(n) if kind[i] == "normal")
    tm_per_site = collections.defaultdict(set)
    for i in range(n):
        if kind[i] == "normal":
            tm_per_site[site_of[i]].add(tmpl_of[i])
    vals = sorted(sizes.values())
    study["sites"] = {"count": len(sizes), "requests_min": vals[0], "requests_median": vals[len(vals) // 2],
                      "requests_max": vals[-1],
                      "path_templates_median": sorted(len(v) for v in tm_per_site.values())[len(tm_per_site) // 2],
                      "feature_keys": keys["sizes"]}

    # coverage of the evaluation-half normal fields by each feature, for learning prefixes
    dummy = (np.full(len(table.pairs), -1, dtype=np.int64), sp.csr_matrix((0, mf.N_HASH)))
    e_eval = np.nonzero(memC & np.isin(table.req, normal_eval))[0]
    sc0, t0 = scores[0], thr[0]
    e_fa = e_eval[sc0[table.pid[e_eval]] > t0]
    cov = {}
    for f in FRACTIONS:
        learn_req = (kind == "normal") & (part == "learn") & (pos < f * nsite)
        e_learn = np.nonzero(memC & learn_req[table.req])[0]
        prof = sl.Profile(keys, e_learn, table.req[e_learn], np.zeros(len(table.req)), dummy, 1)
        row = {}
        for name, e in (("all fields", e_eval), ("false-alarm fields", e_fa)):
            for k in (1, 3):
                prof.k = k
                row[f"{name}, k={k}"] = {
                    "exact value": round(float(np.mean(sl.lookup(prof.exact, keys["exact"][e]) >= k)), 4),
                    "F1": round(float(np.mean(sl.lookup(prof.f1, keys["f1"][e]) >= k)), 4),
                    "F2": round(float(np.mean(sl.lookup(prof.f2, keys["f2"][e]) >= k)), 4),
                    "F3 fit": round(float(np.mean(prof.f3_fit(keys, e))), 4)}
        # F0: page and parameter names of each evaluation request
        tcount = collections.Counter()
        pcount = collections.Counter()
        for i in np.nonzero(learn_req)[0]:
            tcount[(site_of[i], tmpl_of[i])] += 1
            for nm in {fl[1] for fl in fields_list[i] if fl[0] in ("query", "body-form", "body-json")}:
                pcount[(site_of[i], tmpl_of[i], nm)] += 1
        for k in (1, 3):
            ok = [tcount[(site_of[i], tmpl_of[i])] >= k and all(
                pcount[(site_of[i], tmpl_of[i], fl[1])] >= k for fl in fields_list[i]
                if fl[0] in ("query", "body-form", "body-json")) for i in normal_eval]
            row[f"F0 request, k={k}"] = round(float(np.mean(ok)), 4)
        cov[f"learn {int(f * 100)}% of each site"] = row
    study["coverage"] = cov
    study["coverage_note"] = ("share of evaluation-half normal fields (option C) whose key was "
                              "seen in at least k learning requests; 'false-alarm fields' are "
                              "those above the threshold of seed 2026")

    # detection and false alarms of each seed model, model alone and with the rules
    det = {}
    tops = []
    for k_m, (sc, t) in enumerate(zip(scores, thr)):
        best, top = table.request_scores(sc)
        tops.append((best["C"], top["C"]))
        row = {}
        for name in ("normal", "attack", "attack-hard"):
            sel = (kind == name) & (part == "eval") if name == "normal" else kind == name
            model = best["C"][sel] > t
            row[name] = {"model": round(float(model.mean()), 4),
                         "model_or_rules": round(float((model | rule[sel]).mean()), 4)}
        det[str(seeds[k_m])] = row
    study["detection_by_seed"] = det
    best0, top0 = tops[0]
    study["score_bins_seed_2026"] = {
        name: bins(best0[(kind == name) & ((part == "eval") if name == "normal" else True)], t0)
        for name in ("normal", "attack", "attack-hard")}

    # the model's false alarms (seed 2026): locations and the pieces that raise them
    fa = normal_eval[best0[normal_eval] > t0]
    w = models[0].coef_.ravel()[:mf.N_HASH]
    row_of = np.full(len(table.pairs), -1, dtype=np.int64)
    row_of[stored] = np.arange(len(stored))
    locs, fields_c, pieces = collections.Counter(), collections.Counter(), collections.Counter()
    for r in fa:
        j = top0[r]
        p = table.pid[j]
        loc = table.pairs[p][0]
        locs[loc] += 1
        fields_c[f"{loc} {table.names[j]}"] += 1
        x = X[row_of[p]]
        c = x.multiply(w).tocsr()
        order = np.argsort(-c.data)[:3]
        cols = c.indices[order]
        txt = sl.piece_texts(mf.normalize(table.pairs[p][1], version), cols)
        for col in cols:
            pieces[repr(txt.get(int(col), "?"))] += 1
    study["false_alarms_seed_2026"] = {
        "requests": int(len(fa)), "rate": round(float(len(fa) / len(normal_eval)), 4),
        "sites": len({site_of[r] for r in fa}),
        "top_sites": collections.Counter(site_of[r] for r in fa).most_common(5),
        "top_field_locations": dict(locs.most_common()),
        "top_fields": dict(fields_c.most_common(20)),
        "top_pieces": dict(pieces.most_common(30))}
    study["rule_alarms"] = {name: int(rule[kind == name].sum())
                            for name in ("normal", "attack", "attack-hard", "contam")}
    return study


if __name__ == "__main__":
    main()
