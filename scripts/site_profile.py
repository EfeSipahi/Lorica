"""Site profile as a second stage after the model (night plan, step 3): the open-appsec idea,
tested on validation sites only.

Stage 1 is the model (option C, its validation threshold). Stage 2 is a profile of each site,
learned from that site's own normal traffic: the shapes (normalized value, each run of digits as
"0") seen at each location, with the number of learning requests that had them. Stage 2 can only
LOWER alarms: a request keeps its alarm unless EVERY field above the threshold has a shape that
the profile saw in at least k learning requests of the same site and location.

Data: all requests of the validation-split open-appsec sites (not only the 15,000 sampled ones),
in file order. For each site the first half is the learning half and the second half the
evaluation half. Evaluation: up to --normal normal requests and --attacks attack requests (an
attack value of the val split injected as in build_training_set.make_eval_set), both from the
evaluation half. No test set is read.

Poisoning check (targeted, the worst case): --poison-rate of the learning requests are replaced
by copies of evaluation attack requests. Each chosen attack request is copied --poison-repeat
times into the learning half of its own site (the same fields and the same attack field), as when
the attacker sends the later request during learning. Run v1 (site-profile-v1) put each copy at a
random site and location, so the copies almost never reached the attacked site: that check could
not fail, and v2 replaces it.

Decision rule (set before the run), for k = 3: stage 2 is kept as a reported option beside the
main system if (1) the false alarms on the normal evaluation requests fall by at least a third,
(2) the detection falls by at most 0.5 points, and (3) the poisoned profile
hides no poisoned attack request that the model alone finds (the approved plan: "attacks mixed
into the learning half at 1% must not be hidden"; run v1 used "detection falls by at most 1
point", which cannot fail when only 0.7% of the attack requests are poisoned). Without user or
address data the profile counts requests, not sources; a deployment must count distinct sources
(see docs).

Output: data/processed/model/<name>/manifest.json (default site-profile-v2)

Run from the repository root:
    .venv/bin/python -I scripts/site_profile.py [--model baseline-v5] [--force]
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

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_training_set as bts  # noqa: E402
import common_format as cf  # noqa: E402
import evaluate_model as em  # noqa: E402
import model_features as mf  # noqa: E402
import threshold_shape as ts  # noqa: E402
import train_model as tm  # noqa: E402

KS = (2, 3, 5, 10)
MAIN_K = 3
OPT_C = mf.HEADER_OPTIONS.index("C")


def profile_keys(table, site_of_request, version):
    """Set of (site, location, shape) per request of a FieldTable (all scored entries)."""
    keys = [set() for _ in range(table.n)]
    shapes = [ts.shape(mf.normalize(v, version)) for _, v in table.pairs]
    for j in range(len(table.req)):
        if table.mem[j, OPT_C]:
            r = table.req[j]
            loc = table.pairs[table.pid[j]][0]
            keys[r].add((site_of_request[r], loc, shapes[table.pid[j]]))
    return keys


def learn(keys):
    prof = collections.Counter()
    for ks in keys:
        prof.update(ks)
    return prof


def alarms(table, scores, t, site_of_request, version):
    """For each request: None (no alarm) or the set of (site, location, shape) of its fields
    above the threshold."""
    out = [None] * table.n
    shapes = {}
    for j in np.nonzero(table.mem[:, OPT_C] & (scores[table.pid] > t))[0]:
        r, p = table.req[j], table.pid[j]
        if p not in shapes:
            shapes[p] = ts.shape(mf.normalize(table.pairs[p][1], version))
        if out[r] is None:
            out[r] = set()
        out[r].add((site_of_request[r], table.pairs[p][0], shapes[p]))
    return out


def rate(flags):
    return round(float(np.mean(flags)), 4) if len(flags) else None


def stage2(alarm_sets, prof, k):
    return [a is not None and not all(prof[x] >= k for x in a) for a in alarm_sets]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--model", default="baseline-v5")
    ap.add_argument("--normal", type=int, default=40000)
    ap.add_argument("--attacks", type=int, default=15000)
    ap.add_argument("--poison-rate", type=float, default=0.01)
    ap.add_argument("--poison-repeat", type=int, default=5)
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--name", default="site-profile-v2", help="output folder")
    ap.add_argument("--force", action="store_true", help="replace an existing output folder")
    args = ap.parse_args()
    model_path = mf.MODEL_DIR / args.model / "model.joblib"
    if not model_path.exists():
        sys.exit(f"missing {cf.rel(model_path)}")
    out_dir = mf.prepare_model_dir(mf.MODEL_DIR / args.name, args.force)
    bundle = joblib.load(model_path)  # only files made by train_model.py in this repository
    st = em.bundle_settings(bundle)
    t, version = bundle["thresholds"]["C"], st["norm_version"]
    rng = random.Random(f"{args.seed}-site-profile")
    t0 = time.time()

    per_site = collections.defaultdict(list)
    for sid, site, fields in bts.iter_requests(bts.LEGIT_FIELDS):
        if bts.split_of(site) == "val":
            per_site[site].append((sid, site, fields))
    learn_reqs, eval_reqs = [], []
    for site in sorted(per_site):
        reqs = per_site[site]
        h = len(reqs) // 2
        learn_reqs += reqs[:h]
        eval_reqs += reqs[h:]
    del per_site
    counts = collections.Counter()
    attacks, _ = bts.load_values(counts)
    pool = attacks["val"]

    rng.shuffle(eval_reqs)
    normal = eval_reqs[:args.normal]
    carriers = eval_reqs[args.normal:args.normal + args.attacks]
    attack_reqs, attack_values = [], []
    for (sid, site, fields), v in zip(carriers, rng.choices(pool, k=len(carriers))):
        loc = bts.location_for(rng, v["attack_type"], v["meta"].get("flags"))
        new, _ = bts.place(fields, loc, v["value"], rng,
                           header_name=bts.weighted(rng, bts.HEADER_NAMES),
                           new_name=rng.choice(bts.NEW_NAMES))
        attack_reqs.append((sid, site, new))
        attack_values.append(v)
    # the poisoned learning half: each chosen evaluation attack request, poison_repeat times, in
    # the learning half of its own site
    n_poison = int(len(learn_reqs) * args.poison_rate)
    chosen = rng.sample(range(len(attack_reqs)), max(1, n_poison // args.poison_repeat))
    by_site = collections.defaultdict(list)
    for i, (_, site, _) in enumerate(learn_reqs):
        by_site[site].append(i)
    poisoned = list(learn_reqs)
    slots, poisoned_attacks = [], set()
    for a in chosen:
        sid, site, fields = attack_reqs[a]
        used = set(slots)
        free = [i for i in by_site[site] if i not in used]
        for slot in rng.sample(free, min(len(free), args.poison_repeat)):
            poisoned[slot] = (poisoned[slot][0], site, fields)
            slots.append(slot)
        poisoned_attacks.add(a)
    print(f"val sites: learning {len(learn_reqs):,}, normal {len(normal):,}, attacks "
          f"{len(attack_reqs):,}, poison slots {len(slots):,} ({time.time() - t0:.0f} s)",
          flush=True)

    def table_of(reqs):
        return tm.FieldTable([f for _, _, f in reqs], st["min_chars"], st["decode_base64"],
                             version)

    prof = learn(profile_keys(table_of(learn_reqs), [s for _, s, _ in learn_reqs], version))
    prof_p = learn(profile_keys(table_of(poisoned), [s for _, s, _ in poisoned], version))
    res = {}
    with mf.ParallelTransform(args.workers, version, st["feature_version"]) as pt:
        for name, reqs in (("normal", normal), ("attack", attack_reqs)):
            table = table_of(reqs)
            scores = table.pair_scores([bundle["model"]], pt)[0]
            res[name] = alarms(table, scores, t, [s for _, s, _ in reqs], version)
    print(f"scored ({time.time() - t0:.0f} s)", flush=True)

    out = {"model_alone": {"false_alarms": rate([a is not None for a in res["normal"]]),
                           "detection": rate([a is not None for a in res["attack"]])}}
    for k in KS:
        out[f"k={k}"] = {
            "false_alarms": rate(stage2(res["normal"], prof, k)),
            "detection": rate(stage2(res["attack"], prof, k)),
            "detection_poisoned": rate(stage2(res["attack"], prof_p, k)),
            "poisoned_requests_hidden": sum(
                1 for a in poisoned_attacks
                if res["attack"][a] is not None and not stage2([res["attack"][a]], prof_p, k)[0])}
    fa_sites = collections.Counter()
    for (sid, site, _), a, kept in zip(normal, res["normal"], stage2(res["normal"], prof, MAIN_K)):
        if a is not None:
            fa_sites[f"{site}: {'kept' if kept else 'cleared'}"] += 1
    base, main_k = out["model_alone"], out[f"k={MAIN_K}"]
    decision = {
        "false_alarms_fall_by_a_third": main_k["false_alarms"] <= base["false_alarms"] * 2 / 3,
        "detection_loss_at_most_0.5_points": base["detection"] - main_k["detection"] <= 0.005,
        "no_poisoned_attack_hidden": main_k["poisoned_requests_hidden"] == 0}
    decision["keep_as_option"] = all(decision.values())
    print(out, decision, flush=True)
    cf.write_manifest(
        out_dir, script=Path(__file__), inputs=[bts.LEGIT_FIELDS, bts.VALUES, model_path],
        counts={"sites": len({s for _, s, _ in learn_reqs}), "learning_requests": len(learn_reqs),
                "normal_requests": len(normal), "attack_requests": len(attack_reqs),
                "poison_requests": len(slots), "poisoned_attack_requests": len(poisoned_attacks),
                "profile_keys": len(prof)},
        notes=["Validation-split open-appsec sites only; per site the first half of its requests "
               "(file order) is the learning half, the second half the evaluation half.",
               "Stage 2 lowers an alarm only when every field above the threshold has a shape "
               "(normalized value, digit runs as 0) seen in at least k learning requests of the "
               "same site and location.",
               "Poisoning (targeted): each chosen evaluation attack request copied "
               f"{args.poison_repeat} times into the learning half of its own site "
               f"({args.poison_rate:.0%} of the learning requests).",
               "Decision rule set before the run (k = 3)."],
        extra={"model": args.model, "threshold_C": t, "results": out, "decision": decision,
               "false_alarms_by_site": dict(fa_sites.most_common(30)),
               "seconds": round(time.time() - t0)})


if __name__ == "__main__":
    main()
