"""Site profile v2, step 7: one report of stage 2 on the test sets (reporting only, after the
validation decision of site_profile_eval.py). Nothing here may change a decision.

Each test set is one site. Stage 1 is baseline-v6 (option C, its validation threshold) OR path rule
OR deser rule. Stage 2 is one combination (mechanism, k, cap) from site-profile-eval: the chosen
candidate, or, when there is none, the combination with the largest false-alarm cut that passes
conditions (2) and (3) for seed 2026 (reported as "not a candidate"). Units are requests (no
sources in these sets).

Learning and evaluation:
    CSIC 2010       learning = normalTrafficTraining (normal by design); evaluation = the two
                    test files
    other sets      learning = the first half of the requests in file order, attacks included
                    (as in real traffic); evaluation = the second half. Also reported: learning
                    from the normal-labeled requests of the first half only (an upper bound)
Big sets are thinned to --max-requests by keeping every n-th request (file order kept).

7b, CSIC only: the "add an alarm" mode. From normalTrafficTraining the profile learns the path
templates, the parameter names of each template and the F3 type, length and punctuation of each
parameter (query and body). A test request gets a new alarm when its template, a parameter name or
a parameter value is not in the profile (seen in at least k training requests).

--explain SET (one set, after the report): which attacks stage 2 lowers when it learns from the
normal-labeled requests, and why: their attack types, the (location, name) of their fields above
the threshold, the share of those fields whose exact value was in a learned request, and samples.
Output then: site-profile-testsets-explain-v1.

--combo "MECH k=K cap=+OFF": report this combination in place of the one from site-profile-eval
(used by the final configuration, fixed in site_profile_final.py before any run; reported as
"not a candidate").

Output: data/processed/model/<name>/manifest.json (default site-profile-testsets-v1)

Run from the repository root:
    .venv/bin/python -I scripts/site_profile_testsets.py [--force]
"""

from __future__ import annotations

import argparse
import collections
import json
import math
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import scipy.sparse as sp
from sklearn.utils import murmurhash3_32

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402
import deser_rules as ds  # noqa: E402
import evaluate_model as em  # noqa: E402
import model_features as mf  # noqa: E402
import path_rules as pr  # noqa: E402
import site_profile_lib as sl  # noqa: E402
import train_model as tm  # noqa: E402

SETS = ("csic-2010", "ecml-pkdd-2007", "modsec-wp", "atrdf", "srbh-2020")
PARAMS = ("query", "body-form", "body-json")
OPT_C = mf.HEADER_OPTIONS.index("C")


def load_set(source, max_req):
    info = em.load_request_info(source)
    step = max(1, math.ceil(len(info) / max_req))
    out, i = [], 0
    for sid, fields in em.iter_requests(cf.COMMON_DIR / f"{source}-fields-v1" / "fields.jsonl.gz"):
        if sid not in info:
            continue
        if i % step == 0:
            label, types, xwad, _ = info[sid]
            if source == "srbh-2020" and xwad:
                label = 1
            out.append((sid, fields, int(label)))
        i += 1
    return out, step, len(info)


def choose(eval_man):
    dec = eval_man["decision"]
    grid = eval_man["grid"][str(eval_man["seeds"][0])]
    if dec["chosen"]:
        return dec["chosen"], True
    ok = [nm for nm, r in grid.items() if r["c2"] and r["c3"]]
    pick = max(ok or grid, key=lambda nm: grid[nm]["fa_cut"])
    return pick, False


def rates(alarm, labels):
    a = alarm[labels == 1]
    n = alarm[labels == 0]
    return {"detection": round(float(a.mean()), 4) if len(a) else None,
            "false_alarms": round(float(n.mean()), 4) if len(n) else None,
            "attacks": int(len(a)), "normal": int(len(n))}


def add_alarm_mode(rows, learn_idx, eval_idx, t, version, k):
    """7b: alarms for a new template, a new parameter name or a value outside its F3 profile."""
    tmpl = [sl.path_template(next((f[2] for f in fl if f[0] == "path"), ""), version)
            for _, fl, _ in rows]
    tc, pc, ty, bk, pu = (collections.Counter() for _ in range(5))
    for i in learn_idx:
        tc[tmpl[i]] += 1
        seen = set()
        for loc, name, value in (f[:3] for f in rows[i][1] if f[0] in PARAMS):
            key = (tmpl[i], loc, name)
            norm = mf.normalize(value, version)
            for item, ctr in ((key, pc), (key + (sl.value_type(norm),), ty),
                              (key + (sl.length_bucket(norm),), bk)):
                if item not in seen:
                    ctr[item] += 1
                    seen.add(item)
            for c in set(norm) & set(sl.PUNCT):
                item = key + ("p", c)
                if item not in seen:
                    pu[item] += 1
                    seen.add(item)
    out = np.zeros(len(eval_idx), dtype=bool)
    why = collections.Counter()
    for j, i in enumerate(eval_idx):
        if tc[tmpl[i]] < k:
            out[j] = True
            why["new page"] += 1
            continue
        for loc, name, value in (f[:3] for f in rows[i][1] if f[0] in PARAMS):
            key = (tmpl[i], loc, name)
            norm = mf.normalize(value, version)
            if pc[key] < k:
                reason = "new parameter"
            elif ty[key + (sl.value_type(norm),)] < k:
                reason = "new value type"
            elif bk[key + (sl.length_bucket(norm),)] < k:
                reason = "new length"
            elif any(pu[key + ("p", c)] < k for c in set(norm) & set(sl.PUNCT)):
                reason = "new punctuation"
            else:
                continue
            out[j] = True
            why[reason] += 1
            break
    return out, why


def explain_lowered(rows, lowered, table, high, keys, prof, es, t, learn_idx, contrib,
                    version):
    """Why stage 2 lowers these attack requests (request indexes)."""
    types, locs = collections.Counter(), collections.Counter()
    in_learn, total, samples = 0, 0, []
    ent = high[np.isin(table.req[high], lowered)]
    seen = sl.lookup(prof.exact, keys["exact"][ent]) >= 1
    for j, e in enumerate(ent):
        locs[f"{table.pairs[table.pid[e]][0]} {table.names[e]}"] += 1
        total += 1
        in_learn += bool(seen[j])
    for i in lowered[:2000]:
        sid, fields, _ = rows[i]
        types.update(em_types(sid))
    for i in lowered[:8]:
        sid, fields, _ = rows[i]
        e = ent[table.req[ent] == i]
        top = e[np.argmax(es[e])] if len(e) else None
        samples.append({"sample_id": sid, "top_field_name": table.names[top] if top is not None
                        else None, "top_score": round(float(es[top]), 3) if top is not None
                        else None, "fields": [[f[0], f[1], f[2][:120]] for f in fields][:12]})
    return {"lowered_attacks": int(len(lowered)), "attack_types": dict(types.most_common(10)),
            "high_fields_by_location_name": dict(locs.most_common(15)),
            "high_fields": total, "high_fields_exact_value_in_learning": in_learn,
            "learning_requests": int(len(learn_idx)), "samples": samples,
            "m3": explain_m3(ent, table, keys, prof, es, contrib, version)}


def explain_m3(ent, table, keys, prof, es, contrib, version):
    """M3 on these high entries: the score before and after, the share of the positive
    contribution that M3 removes, and the known n-grams with the largest removed contribution."""
    after = prof.rescored(keys, ent, es, contrib)
    pos, cols, vals = sl.piece_rows(contrib, keys["pid"][ent])
    known = sl.lookup(prof.f4, keys["f45"][ent][pos] * mf.N_HASH + cols) >= prof.k
    total = np.bincount(pos, weights=vals, minlength=len(ent))
    removed = np.bincount(pos, weights=vals * known, minlength=len(ent))
    by_col = collections.Counter()
    for c, v in zip(cols[known].tolist(), vals[known].tolist()):
        by_col[c] += v
    analyzer = mf._COUNTER.build_analyzer()
    names = collections.defaultdict(collections.Counter)
    for e in ent[:300]:
        text = mf.normalize_passes(table.pairs[table.pid[e]][1], version)[0]
        for g in analyzer(text):
            names[abs(murmurhash3_32(g, seed=0)) % mf.N_HASH][g] += 1
    q = lambda a: [round(float(x), 3) for x in np.quantile(a, (0.1, 0.5, 0.9))]  # noqa: E731
    return {"fields": int(len(ent)), "score_q10_50_90": q(es[ent]), "after_m3_q10_50_90": q(after),
            "removed_share_q10_50_90": q(removed / np.maximum(total, 1e-12)),
            "pieces_known": int(known.sum()), "pieces_unknown": int((~known).sum()),
            "top_known_pieces": [[names[c].most_common(1)[0][0] if names[c] else f"col {c}",
                                  round(v, 2)] for c, v in by_col.most_common(25)]}


_INFO = {}


def em_types(sid):
    return _INFO.get(sid, ("(unknown)",))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--model", default="baseline-v6")
    ap.add_argument("--eval", default="site-profile-eval-v1")
    ap.add_argument("--max-requests", type=int, default=200000)
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--name", default="site-profile-testsets-v1", help="output folder")
    ap.add_argument("--force", action="store_true", help="replace an existing output folder")
    ap.add_argument("--explain", choices=SETS, default=None)
    ap.add_argument("--combo", default=None, help='e.g. "M2x k=3 cap=+1.0"')
    args = ap.parse_args()
    if args.explain and args.name == "site-profile-testsets-v1":
        args.name = "site-profile-testsets-explain-v1"
    model_path = mf.MODEL_DIR / args.model / "model.joblib"
    eval_path = mf.MODEL_DIR / args.eval / "manifest.json"
    for p in (model_path, eval_path):
        if not p.exists():
            sys.exit(f"missing {cf.rel(p)}")
    out_dir = mf.prepare_model_dir(mf.MODEL_DIR / args.name, args.force)
    t0 = time.time()
    eval_man = json.loads(eval_path.read_text(encoding="utf-8"))
    combo, is_candidate = (args.combo, False) if args.combo else choose(eval_man)
    mech, k_s, cap_s = combo.split()
    k, cap_off = int(k_s[2:]), float(cap_s[5:])
    bundle = joblib.load(model_path)  # made in this repository by train_model.py
    st = em.bundle_settings(bundle)
    t, version = bundle["thresholds"]["C"], st["norm_version"]
    cap = t + cap_off
    w = bundle["model"].coef_.ravel()
    results = {}
    explain = {}
    for source in ([args.explain] if args.explain else SETS):
        rows, step, total = load_set(source, args.max_requests)
        if args.explain:
            _INFO.update({k: v[1] or ("(none)",) for k, v in em.load_request_info(source).items()})
        n = len(rows)
        if source == "csic-2010":
            learn = [i for i, (sid, _, _) in enumerate(rows) if ":normalTrafficTraining:" in sid]
            evals = [i for i, (sid, _, _) in enumerate(rows) if ":normalTrafficTraining:" not in sid]
        else:
            learn, evals = list(range(n // 2)), list(range(n // 2, n))
        labels = np.array([lab for _, _, lab in rows])
        rule = np.array([bool(pr.request_match(fl)) or ds.request_scan(fl)[0] is not None
                         for _, fl, _ in rows])
        table = tm.FieldTable([fl for _, fl, _ in rows], st["min_chars"], st["decode_base64"],
                              version, keep_names=True)
        with mf.ParallelTransform(args.workers, version, st["feature_version"]) as pt:
            ps = table.pair_scores([bundle["model"]], pt)[0]
            stored = np.nonzero(ps > 0)[0]
            X = sp.vstack([pt([table.pairs[i] for i in stored[a:a + 50000]])[:, :mf.N_HASH]
                           for a in range(0, len(stored), 50000)] or
                          [sp.csr_matrix((0, mf.N_HASH))], format="csr")
        C = (X @ sp.diags(w[:mf.N_HASH].astype(np.float64))).tocsr()
        C.data[C.data < 0] = 0
        C.eliminate_zeros()
        row_of = np.full(len(table.pairs), -1, dtype=np.int64)
        row_of[stored] = np.arange(len(stored))
        contrib = (row_of, C)
        tmpl = [sl.path_template(next((f[2] for f in fl if f[0] == "path"), ""), version)
                for _, fl, _ in rows]
        keys = sl.entry_keys(table, [source] * n, tmpl, version)
        es = ps[table.pid]
        memC = table.mem[:, OPT_C]
        top = np.full(n, tm.NO_FIELD)
        np.maximum.at(top, table.req[memC], es[memC])
        high = np.nonzero(memC & (es > t))[0]
        ev = np.array(evals, dtype=np.int64)
        base = (top[ev] > t) | rule[ev]
        res = {"requests_total": total, "kept_every": step, "learning_requests": len(learn),
               "evaluation_requests": len(evals),
               "attack_share_learning": round(float(labels[learn].mean()), 4) if learn else None,
               "attack_share_evaluation": round(float(labels[ev].mean()), 4) if len(ev) else None,
               "stage1": rates(base, labels[ev])}
        variants = [("learn all", learn)]
        if source != "csic-2010":
            variants.append(("learn normal-labeled only", [i for i in learn if labels[i] == 0]))
        for vname, lr in variants:
            lr = np.array(lr, dtype=np.int64)
            clean = lr[(top[lr] <= cap) & ~rule[lr]]
            mask = np.zeros(n, dtype=bool)
            mask[clean] = True
            e = np.nonzero(memC & mask[table.req])[0]
            prof = sl.Profile(keys, e, table.req[e], es, contrib, k)
            low = sl.lowered(prof, mech, keys, table.req, high, n, top, cap, es, contrib, t, ev)
            final = base & ~(low & ~rule[ev])
            res[vname] = rates(final, labels[ev])
            if args.explain and vname == "learn normal-labeled only":
                explain = explain_lowered(rows, ev[low & ~rule[ev] & (labels[ev] == 1)], table,
                                          high, keys, prof, es, t, lr, contrib,
                                          version)
        if source == "csic-2010":
            for kk in (1, 3):
                add, why = add_alarm_mode(rows, learn, evals, t, version, kk)
                res[f"7b add-alarm k={kk}"] = {"mode alone": rates(add, labels[ev]),
                                               "stage 1 OR mode": rates(base | add, labels[ev]),
                                               "reasons": dict(why.most_common())}
        results[source] = res
        print(f"{source}: {json.dumps(res)} ({time.time() - t0:.0f} s)", flush=True)
        del rows, table, X, C, keys
    if args.explain:
        results = {args.explain: dict(results[args.explain], explain=explain)}
    cf.write_manifest(
        out_dir, script=Path(__file__), inputs=[model_path, eval_path, Path(sl.__file__)],
        counts={s: results[s]["evaluation_requests"] for s in results},
        notes=["Reporting only, after the validation decision; no setting comes from here.",
               "Each test set is one site; units are requests (no sources).",
               "CSIC learns from normalTrafficTraining; the others from the first half in file "
               "order, attacks included, and (upper bound) from its normal-labeled requests."],
        extra={"model": args.model, "threshold_C": t, "combination": combo,
               "is_candidate": is_candidate, "results": results,
               "seconds": round(time.time() - t0)})


if __name__ == "__main__":
    main()
