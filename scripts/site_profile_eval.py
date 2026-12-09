"""Site profile v2, steps 3 to 5: evaluate the mechanisms on validation, simulate sources and
poisoning, and decide (night-plan style rule, written here before the run).

Input: the data of site_profile_data.py (default site-profile-data-v1): the validation sites (first
half of each site = learning, second half = evaluation), the attack requests, the contaminated
learning requests, the field scores of the 5 seed models (seeds-v6; seed 2026 = baseline-v6).

Step 3 (units = requests; our data has one browser session per site). For each seed model, each
mechanism M1-M5 (site_profile_lib.py), each k in KS and each cap in CAP_OFFSETS (a model alarm with
a request score above threshold + offset is never lowered, and such learning requests are not
learned; rule alarms are never lowered and their requests are not learned):
    false alarms on the evaluation-half normal requests (model OR rules, then stage 2), also
    without the 2 sites with the most lowered alarms; detection of "attack" and "attack-hard";
    detection of "attack" with the profile learned from the contaminated learning half; the share
    of lowered false alarms whose values were never seen in learning.

Step 4 (simulation): units = simulated clients (C clients per site, uniform or heavy-user
assignment of the learning requests). A client is clean when none of its learning requests has a
rule alarm or a score above the cap. False-alarm cut with client counting; poisoning: up to 200
detected attack requests (at most one per site in each round) that the profile does not lower;
each gets m new attacker clients that send it during learning (m in ATTACKERS); hidden = lowered.

Step 5, decision rule (written before the run). A combination (mechanism, k, cap) becomes a
shadow-mode candidate only if:
    (1) seed 2026: the false alarms fall by at least 1/3, and by at least 1/4 without the 2 sites
        with the most lowered alarms;
    (2) seed 2026: detection falls by at most 0.5 points on "attack" and 1.0 point on "attack-hard";
    (3) seed 2026: with the contaminated learning half, detection of "attack" falls by at most 0.5
        points;
    (4) simulation (C = 50, uniform, K = k clients): attackers with fewer than K clients hide no
        attack;
    (5) (1)-(3) hold for at least 4 of the 5 seed models.
Among the combinations that pass (1)-(3) and (5), the largest false-alarm cut wins (equal cut:
the simpler mechanism in SIMPLE_ORDER, then the larger k, then the lower cap); (4) is then
checked for it, and for the next ones if it fails. Even a candidate does NOT go into the main
system: the source counting is simulated.

Output: data/processed/model/<name>/manifest.json (default site-profile-eval-v1).

--simulate COMBO ...: run only the step 4 simulation for the named combinations (seed 2026), for
the report (default output site-profile-sim-v1). Run v1 simulated the best combination of each
mechanism, which was always k = 1; with k = 1 one client is enough, so that simulation cannot
show a poisoning effect.

Run from the repository root:
    .venv/bin/python -I scripts/site_profile_eval.py [--force]
"""

from __future__ import annotations

import argparse
import collections
import gzip
import json
import random
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import scipy.sparse as sp

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402
import model_features as mf  # noqa: E402
import site_profile_lib as sl  # noqa: E402
import train_model as tm  # noqa: E402

KS = (1, 3, 5, 10)
CAP_OFFSETS = (0.5, 1.0, 2.0, float("inf"))
SIMPLE_ORDER = ("M1", "M2", "M4", "M3", "M5")
CLIENTS = (20, 50, 200)
ATTACKERS = (1, 2, 5, 10, 20, 50)
MAX_TARGETS = 200


class Tbl:
    pass


def load(folder: Path):
    man = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    version = man["settings"]["norm_version"]
    meta = []
    with gzip.open(folder / "requests.jsonl.gz", "rt", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            path = next((x[2] for x in r["fields"] if x[0] == "path"), "")
            meta.append({"site": r["site"], "part": r["part"], "kind": r["kind"],
                         "replaces": r["replaces"], "rule": bool(r["rule_path"] or r["rule_deser"]),
                         "tmpl": sl.path_template(path, version)})
    z = np.load(folder / "table.npz")
    names = json.loads((folder / "names.json").read_text(encoding="utf-8"))
    t = Tbl()
    t.req, t.pid, t.memC = z["req"], z["pid"], z["memC"].astype(bool)
    t.names = [names[i] for i in z["name_id"]]
    with gzip.open(folder / "pairs.jsonl.gz", "rt", encoding="utf-8") as f:
        t.pairs = [tuple(json.loads(line)) for line in f]
    scores, stored = z["scores"].astype(np.float64), z["stored"]
    X = sp.load_npz(folder / "xrows.npz").tocsr()
    return man, meta, t, scores, stored, X


def contributions(X, stored, n_pairs, w):
    C = (X @ sp.diags(w[:mf.N_HASH].astype(np.float64))).tocsr()
    C.data[C.data < 0] = 0
    C.eliminate_zeros()
    row_of = np.full(n_pairs, -1, dtype=np.int64)
    row_of[stored] = np.arange(len(stored))
    return row_of, C


class ModelView:
    """Scores and the learning sets of one seed model."""

    def __init__(self, t, meta, keys, pair_scores, thr, contrib, n):
        self.t, self.keys, self.thr, self.contrib, self.n = t, keys, thr, contrib, n
        self.es = pair_scores[t.pid]
        self.top = np.full(n, tm.NO_FIELD)
        np.maximum.at(self.top, t.req[t.memC], self.es[t.memC])
        self.high = np.nonzero(t.memC & (self.es > thr))[0]

    def profile(self, learn_reqs, units_of_req, cap, k, rule):
        """Profile from the clean learning requests (units: one id per request)."""
        learn = np.zeros(self.n, dtype=bool)
        learn[learn_reqs] = True
        unit = units_of_req
        bad_units = set(unit[learn & ((self.top > cap) | rule)].tolist())
        clean_req = learn & ~np.isin(unit, list(bad_units)) if bad_units else learn
        e = np.nonzero(self.t.memC & clean_req[self.t.req])[0]
        return sl.Profile(self.keys, e, unit[self.t.req[e]], self.es, self.contrib, k)

    def final(self, prof, mech, cap, reqs, rule):
        low = sl.lowered(prof, mech, self.keys, self.t.req, self.high, self.n, self.top, cap,
                         self.es, self.contrib, self.thr, reqs)
        alarm = (self.top[reqs] > self.thr) | rule[reqs]
        return alarm, alarm & ~(low & ~rule[reqs]), low & ~rule[reqs]


def rate(x):
    return float(np.mean(x)) if len(x) else 0.0


def evaluate(view, prof, prof_c, mech, cap, sets, rule, site_arr):
    N, A, H = sets
    out = {}
    base, fin, low = view.final(prof, mech, cap, N, rule)
    out["fa_base"], out["fa"] = rate(base), rate(fin)
    out["fa_cut"] = 1 - out["fa"] / out["fa_base"] if out["fa_base"] else 0.0
    per_site = collections.Counter(site_arr[N][low].tolist())
    top2 = [s for s, _ in per_site.most_common(2)]
    keep = ~np.isin(site_arr[N], top2)
    b2, f2 = rate(base[keep]), rate(fin[keep])
    out["fa_cut_without_top2"] = 1 - f2 / b2 if b2 else 0.0
    out["sites_with_lowered"] = len(per_site)
    out["top_sites"] = per_site.most_common(3)
    lowered_reqs = N[low]
    if len(lowered_reqs):
        e = view.high[np.isin(view.t.req[view.high], lowered_reqs)]
        seen = sl.lookup(prof.exact, view.keys["exact"][e]) >= 1
        not_seen = set(view.t.req[e[~seen]].tolist())
        out["lowered_new_value_share"] = len(not_seen) / len(lowered_reqs)
    else:
        out["lowered_new_value_share"] = None
    for name, R in (("attack", A), ("attack-hard", H)):
        b, f, _ = view.final(prof, mech, cap, R, rule)
        out[f"det_base_{name}"], out[f"det_{name}"] = rate(b), rate(f)
    b, f, _ = view.final(prof_c, mech, cap, A, rule)
    out["det_contam_attack"] = rate(f)
    out["loss_attack"] = out["det_base_attack"] - out["det_attack"]
    out["loss_hard"] = out["det_base_attack-hard"] - out["det_attack-hard"]
    out["loss_contam"] = out["det_base_attack"] - out["det_contam_attack"]
    return out


def passes(r):
    return {"c1": r["fa_cut"] >= 1 / 3 and r["fa_cut_without_top2"] >= 1 / 4,
            "c2": r["loss_attack"] <= 0.005 and r["loss_hard"] <= 0.010,
            "c3": r["loss_contam"] <= 0.005}


def simulate(view, meta_arr, cand, sets, rule, rng_seed, learn_reqs, site_ids):
    """Client counting and poisoning for one candidate (seed 2026)."""
    mech, k, cap_off = cand
    cap = view.thr + cap_off
    N, A, _ = sets
    n = view.n
    out = {"fa_cut_by_clients": {}}
    units_cache = {}
    for C in CLIENTS:
        for mode in ("uniform", "heavy"):
            rng = random.Random(f"{rng_seed}-clients-{C}-{mode}")
            unit = np.arange(n, dtype=np.int64) + 10 ** 6   # not learned: own unit (unused)
            weights = [1.0 / (i + 1) for i in range(C)]
            for r in learn_reqs:
                c = rng.randrange(C) if mode == "uniform" else rng.choices(range(C), weights)[0]
                unit[r] = site_ids[r] * 1000 + c
            units_cache[(C, mode)] = unit
            prof = view.profile(learn_reqs, unit, cap, k, rule)
            base, fin, _ = view.final(prof, mech, cap, N, rule)
            b, f, _ = view.final(prof, mech, cap, A, rule)
            out["fa_cut_by_clients"][f"C={C} {mode}"] = {
                "fa_cut": round(1 - rate(fin) / rate(base), 4) if rate(base) else 0.0,
                "loss_attack": round(rate(b) - rate(f), 4)}
    # poisoning, C = 50 uniform
    unit = units_cache[(50, "uniform")]
    prof0 = view.profile(learn_reqs, unit, cap, k, rule)
    _, _, low0 = view.final(prof0, mech, cap, A, rule)
    cand_t = [int(r) for r, lw in zip(A, low0)
              if view.top[r] > view.thr and view.top[r] <= cap and not lw and not rule[r]]
    rng = random.Random(f"{rng_seed}-targets")
    rng.shuffle(cand_t)
    by_site = collections.defaultdict(list)
    for r in cand_t:
        by_site[site_ids[r]].append(r)
    rounds, total = [], 0
    while total < MAX_TARGETS and any(by_site.values()):
        rnd = []
        for s in sorted(by_site):
            if by_site[s] and total < MAX_TARGETS:
                rnd.append(by_site[s].pop())
                total += 1
        rounds.append(rnd)
    learn = np.zeros(n, dtype=bool)
    learn[learn_reqs] = True
    hidden = {}
    base_e = None
    for m in ATTACKERS:
        h = 0
        for rnd in rounds:
            # clean learning entries of the normal clients + the targets' entries per attacker
            if base_e is None:
                bad = set(unit[learn & ((view.top > cap) | rule)].tolist())
                ok_req = learn & ~np.isin(unit, list(bad)) if bad else learn
                base_e = np.nonzero(view.t.memC & ok_req[view.t.req])[0]
            pe, pu = [base_e], [unit[view.t.req[base_e]]]
            for i, r in enumerate(rnd):
                er = np.nonzero(view.t.memC & (view.t.req == r))[0]
                for a in range(m):
                    pe.append(er)
                    # attacker clients: ids above all normal clients (site * 1000 + c)
                    pu.append(np.full(len(er), 10 ** 5 + i * 64 + a, dtype=np.int64))
            prof = sl.Profile(view.keys, np.concatenate(pe), np.concatenate(pu), view.es,
                              view.contrib, k)
            _, _, low = view.final(prof, mech, cap, np.array(rnd, dtype=np.int64), rule)
            h += int(low.sum())
        hidden[str(m)] = h
    out["poison_targets"] = total
    out["hidden_by_attacker_clients"] = hidden
    out["c4"] = all(hidden[str(m)] == 0 for m in ATTACKERS if m < k)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", default="site-profile-data-v1")
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--name", default="site-profile-eval-v1", help="output folder")
    ap.add_argument("--force", action="store_true", help="replace an existing output folder")
    ap.add_argument("--simulate", nargs="+", metavar="COMBO",
                    help='only the simulation, e.g. "M1 k=3 cap=+1.0"')
    args = ap.parse_args()
    if args.simulate and args.name == "site-profile-eval-v1":
        args.name = "site-profile-sim-v1"
    folder = mf.MODEL_DIR / args.data
    if not (folder / "manifest.json").exists():
        sys.exit(f"missing {cf.rel(folder)}/manifest.json")
    out_dir = mf.prepare_model_dir(mf.MODEL_DIR / args.name, args.force)
    t0 = time.time()
    man, meta, t, scores, stored, X = load(folder)
    n = len(meta)
    bundle = joblib.load(mf.MODEL_DIR / man["models"] / "models.joblib")  # made by seed_runs.py
    seeds, thr = man["seeds"], man["thresholds"]
    version = man["settings"]["norm_version"]
    keys = sl.entry_keys(t, [m["site"] for m in meta], [m["tmpl"] for m in meta], version)
    print(f"loaded {n:,} requests, {len(t.req):,} entries ({time.time() - t0:.0f} s)", flush=True)

    kind = np.array([m["kind"] for m in meta])
    part = np.array([m["part"] for m in meta])
    rule = np.array([m["rule"] for m in meta])
    site_arr = np.array([m["site"] for m in meta])
    site_index = {s: i for i, s in enumerate(sorted(set(site_arr.tolist())))}
    site_ids = np.array([site_index[s] for s in site_arr], dtype=np.int64)
    N = np.nonzero((kind == "normal") & (part == "eval"))[0]
    A = np.nonzero(kind == "attack")[0]
    H = np.nonzero(kind == "attack-hard")[0]
    L = np.nonzero((kind == "normal") & (part == "learn"))[0]
    replaced = {m["replaces"] for m in meta if m["kind"] == "contam"}
    Lc = np.array(sorted((set(L.tolist()) - replaced) | set(np.nonzero(kind == "contam")[0].tolist())))
    req_units = np.arange(n, dtype=np.int64)
    sets = (N, A, H)

    def parse(name):
        mech, k, cap = name.split()
        return mech, int(k[2:]), float(cap[5:])

    if args.simulate:
        w = bundle["models"][0]["model"].coef_.ravel()
        view = ModelView(t, meta, keys, scores[0], thr[0], contributions(X, stored, len(t.pairs), w), n)
        sims = {}
        for name in args.simulate:
            sims[name] = simulate(view, meta, parse(name), sets, rule, args.seed, L, site_ids)
            print(f"simulation {name}: {sims[name]} ({time.time() - t0:.0f} s)", flush=True)
        cf.write_manifest(
            out_dir, script=Path(__file__), inputs=[folder / "manifest.json", Path(sl.__file__)],
            counts={"requests": n, "learn": int(len(L))},
            notes=["Step 4 simulation only (seed 2026), for the report; no decision.",
                   "hidden_by_attacker_clients: targets lowered after m attacker clients sent "
                   "them during learning (targets are not lowered without poisoning)."],
            extra={"data": args.data, "seed_model": seeds[0], "threshold": thr[0],
                   "simulations": sims, "seconds": round(time.time() - t0)})
        return

    grid = {}
    views = []
    for mi, (seed, th) in enumerate(zip(seeds, thr)):
        w = bundle["models"][mi]["model"].coef_.ravel()
        contrib = contributions(X, stored, len(t.pairs), w)
        view = ModelView(t, meta, keys, scores[mi], th, contrib, n)
        views.append(view)
        rows = {}
        for off in CAP_OFFSETS:
            cap = th + off
            prof = view.profile(L, req_units, cap, KS[0], rule)
            prof_c = view.profile(Lc, req_units, cap, KS[0], rule)
            for k in KS:
                prof.set_k(k)
                prof_c.set_k(k)
                for mech in sl.MECHANISMS:
                    r = evaluate(view, prof, prof_c, mech, cap, sets, rule, site_arr)
                    r.update(passes(r))
                    rows[f"{mech} k={k} cap=+{off}"] = r
        grid[str(seed)] = rows
        print(f"seed {seed}: {len(rows)} combinations ({time.time() - t0:.0f} s)", flush=True)

    s0 = str(seeds[0])
    order = {m: i for i, m in enumerate(SIMPLE_ORDER)}

    ok = []
    for name, r in grid[s0].items():
        if r["c1"] and r["c2"] and r["c3"]:
            n_ok = sum(1 for s in grid if grid[s][name]["c1"] and grid[s][name]["c2"]
                       and grid[s][name]["c3"])
            if n_ok >= 4:
                ok.append(name)
    ok.sort(key=lambda nm: (-round(grid[s0][nm]["fa_cut"], 6), order[parse(nm)[0]],
                            -parse(nm)[1], parse(nm)[2]))
    print(f"pass (1)-(3) and (5): {len(ok)}; first: {ok[:5]}", flush=True)

    sims, chosen = {}, None
    for name in ok[:5]:
        mech, k, off = parse(name)
        sims[name] = simulate(views[0], meta, (mech, k, off), sets, rule, args.seed, L, site_ids)
        print(f"simulation {name}: {sims[name]} ({time.time() - t0:.0f} s)", flush=True)
        if sims[name]["c4"]:
            chosen = name
            break
    # for the report: the best combination of each mechanism by false-alarm cut (seed 2026),
    # with its simulation, also when it fails the rule
    best_each = {}
    for mech in sl.MECHANISMS:
        names = [nm for nm in grid[s0] if nm.startswith(mech + " ")]
        good = [nm for nm in names if grid[s0][nm]["c2"]]
        pick = max(good or names, key=lambda nm: grid[s0][nm]["fa_cut"])
        best_each[mech] = pick
        if pick not in sims:
            m_, k_, o_ = parse(pick)
            sims[pick] = simulate(views[0], meta, (m_, k_, o_), sets, rule, args.seed, L, site_ids)
            print(f"simulation {pick}: {sims[pick]} ({time.time() - t0:.0f} s)", flush=True)

    def rnd(r):
        return {k_: (round(v, 4) if isinstance(v, float) else v) for k_, v in r.items()}

    decision = {"passing_1_2_3_5": ok, "chosen": chosen,
                "shadow_mode_candidate": chosen is not None,
                "note": "a candidate is not added to the main system (simulated sources)"}
    print(json.dumps(decision), flush=True)
    cf.write_manifest(
        out_dir, script=Path(__file__), inputs=[folder / "manifest.json", Path(sl.__file__)],
        counts={"requests": n, "eval_normal": int(len(N)), "attack": int(len(A)),
                "attack_hard": int(len(H)), "learn": int(len(L)), "learn_contaminated": int(len(Lc))},
        notes=["Validation sites only; units = requests in step 3, simulated clients in step 4.",
               "Decision rule in the script docstring, written before the run.",
               "fa = model OR rules, then stage 2; rule alarms are never lowered."],
        extra={"data": args.data, "seeds": seeds, "thresholds": thr, "ks": list(KS),
               "cap_offsets": [str(c) for c in CAP_OFFSETS],
               "grid": {s: {nm: rnd(r) for nm, r in rows.items()} for s, rows in grid.items()},
               "best_of_each_mechanism": best_each, "simulations": sims,
               "decision": decision, "seconds": round(time.time() - t0)})


if __name__ == "__main__":
    main()
