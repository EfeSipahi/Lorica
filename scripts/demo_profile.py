"""Live demo of the site profile (stage 2, final configuration) on one validation site.

It uses the data of site_profile_data.py (default site-profile-data-v1: the open-appsec validation
sites, their injected attacks, the field scores of the seeds-v6 models) and the final component
site_profile_final.SiteProfile with seed 2026 (= baseline-v6). It reads no test set and trains
nothing.

    Phase 1  the model alone: alarms on the normal requests of the evaluation half of the site
             (all of them are false alarms: the data is recorded normal browser traffic) and on
             the attack requests of the site
    Phase 2  learning: the profile learns the learning half (first half of the site); each request
             comes from one of --clients simulated clients
    Phase 3  protection: phase 1 again, with stage 2
    Phase 4  poisoning: a detected attack (score at or below the cap) is sent during learning by m
             new attacker clients; with m < k nothing changes. An attack above the cap stays an
             alarm, also with many attacker clients.

Default site: the validation site with the most model false alarms (not a typical site; the output
says so and gives the result for all 80 sites from site-profile-final-v1 when it exists).

Run from the repository root:
    .venv/bin/python -I scripts/demo_profile.py [--site NAME] [--clients 50]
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

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402
import model_features as mf  # noqa: E402
import site_profile_final as spf  # noqa: E402
import site_profile_lib as sl  # noqa: E402
import train_model as tm  # noqa: E402

MANY = 50


def where(f):
    return f.location if f.name is None else f"{f.location} {short(f.name, 24)}"


def short(text, n=48):
    text = str(text).replace("\n", "\\n")
    return text if len(text) <= n else text[:n - 3] + "..."


def load(folder: Path):
    """The requests (meta), the option-C entries and the seed 2026 scores (no n-gram rows)."""
    man = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    version = man["settings"]["norm_version"]
    meta = []
    with gzip.open(folder / "requests.jsonl.gz", "rt", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            path = next((x[2] for x in r["fields"] if x[0] == "path"), "")
            meta.append({"site": r["site"], "part": r["part"], "kind": r["kind"],
                         "rule": bool(r["rule_path"] or r["rule_deser"]),
                         "tmpl": sl.path_template(path, version)})
    z = np.load(folder / "table.npz")
    names = json.loads((folder / "names.json").read_text(encoding="utf-8"))
    with gzip.open(folder / "pairs.jsonl.gz", "rt", encoding="utf-8") as f:
        pairs = [tuple(json.loads(line)) for line in f]
    memC = z["memC"].astype(bool)
    req, pid, name_id = z["req"][memC], z["pid"][memC], z["name_id"][memC]
    es = z["scores"][0].astype(np.float64)[pid]          # seed 2026 = baseline-v6
    return man, version, meta, req, pid, name_id, es, names, pairs


def scored(i, meta, entries, pid, name_id, es, names, pairs, version):
    fields = tuple(spf.Field(pairs[pid[j]][0], names[name_id[j]],
                             mf.normalize(pairs[pid[j]][1], version), float(es[j]))
                   for j in entries.get(i, ()))
    top = max((f.score for f in fields), default=tm.NO_FIELD)
    return spf.ScoredRequest(meta[i]["tmpl"], meta[i]["rule"], top, fields)


def learn_all(prof, site, learn, reqs, clients, extra=()):
    for i in learn:
        prof.learn(site, clients[i], reqs[i])
    for client, r in extra:
        prof.learn(site, client, r)
    return prof


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", default="site-profile-data-v1")
    ap.add_argument("--site", default=None, help="a validation site name (default: most false alarms)")
    ap.add_argument("--clients", type=int, default=50, help="simulated clients of the site")
    args = ap.parse_args()
    folder = mf.MODEL_DIR / args.data
    if not (folder / "manifest.json").exists():
        sys.exit(f"missing {cf.rel(folder)}/manifest.json")
    t0 = time.time()
    man, version, meta, req, pid, name_id, es, names, pairs = load(folder)
    thr = float(man["thresholds"][0])
    cap = thr + spf.CAP_OFFSET
    top = np.full(len(meta), tm.NO_FIELD)
    np.maximum.at(top, req, es)

    fa_site = collections.Counter(m["site"] for i, m in enumerate(meta)
                                  if m["kind"] == "normal" and m["part"] == "eval"
                                  and top[i] > thr and not m["rule"])
    site = args.site or fa_site.most_common(1)[0][0]
    idx = [i for i, m in enumerate(meta) if m["site"] == site and m["kind"] != "contam"]
    if not idx:
        sys.exit(f"unknown site: {site}")
    idx_set = set(idx)
    entries = collections.defaultdict(list)
    for j in np.nonzero(np.isin(req, idx))[0]:
        entries[int(req[j])].append(j)
    reqs = {i: scored(i, meta, entries, pid, name_id, es, names, pairs, version) for i in idx}
    learn = [i for i in idx if meta[i]["kind"] == "normal" and meta[i]["part"] == "learn"]
    normal = [i for i in idx if meta[i]["kind"] == "normal" and meta[i]["part"] == "eval"]
    attacks = [i for i in idx if meta[i]["kind"] in ("attack", "attack-hard")]
    rng = random.Random(f"demo-{site}-{args.clients}")
    clients = {i: f"client-{rng.randrange(args.clients)}" for i in learn}

    print(f"Lorica site profile demo: final configuration {spf.COMBO}")
    print(f"  (exact values per site, page, location and name; a value is known when at least "
          f"{spf.K} clients sent it; cap = threshold + {spf.CAP_OFFSET})")
    print(f"Model: baseline-v6 (seed 2026), threshold {thr:.2f}, cap {cap:.2f}")
    note = " (the validation site with the most model false alarms: not a typical site)" \
        if args.site is None else ""
    print(f"Site: {site}{note}")
    print(f"  {len(learn):,} learning requests, {len(normal):,} normal and {len(attacks):,} attack "
          f"requests in the evaluation half ({time.time() - t0:.0f} s to load)\n")

    def count(prof, reqs_idx):
        c = collections.Counter()
        for i in reqs_idx:
            c[prof.review(site, reqs[i]) if prof else
              (spf.ALARM if reqs[i].rule or reqs[i].top > thr else spf.NONE)] += 1
        return c

    def line(label, c, total):
        al = c[spf.ALARM]
        return f"  {label:<26} {al:>6,} of {total:,} ({100 * al / total:.1f}%)" if total else \
            f"  {label:<26} -"

    print("Phase 1: the model alone")
    c_n1, c_a1 = count(None, normal), count(None, attacks)
    print(line("false alarms", c_n1, len(normal)))
    print(line("attacks detected", c_a1, len(attacks)))

    print(f"\nPhase 2: learning ({len(learn):,} requests from up to {args.clients} simulated clients)")
    prof = learn_all(spf.SiteProfile(thr), site, learn, reqs, clients)
    known = sum(1 for key, cl in prof._clients.items() if key[0] == site and len(cl) >= spf.K)
    print(f"  clients not learned (rule alarm or score above the cap): {len(prof.bad_clients)}")
    print(f"  known values (from at least {spf.K} clients): {known:,}")

    print("\nPhase 3: protection (the model, then the profile)")
    c_n3, c_a3 = count(prof, normal), count(prof, attacks)
    print(line("false alarms", c_n3, len(normal)) + f"   low priority: {c_n3[spf.LOW]:,}")
    print(line("attacks detected", c_a3, len(attacks)) + f"   low priority: {c_a3[spf.LOW]:,}")
    if c_a3[spf.LOW]:
        print(f"  the {c_a3[spf.LOW]:,} attack requests with low priority: every field above the "
              f"threshold is a known normal value\n    of this site, so the attack value itself "
              f"scored at or below the threshold (the model had missed\n    it; the alarm came "
              f"only from known normal values). Without poisoning (phase 4), an attack value above\n    "
              f"the threshold is never lowered.")
    ex = next((i for i in normal if prof.review(site, reqs[i]) == spf.LOW), None)
    if ex is not None:
        f = max(reqs[ex].fields, key=lambda x: x.score)
        n_cl = len(prof._clients[spf.SiteProfile.key(site, reqs[ex], f)])
        print(f"  example of a lowered false alarm: {where(f)} = "
              f"{short(f.value)}\n    score {f.score:.2f} (above {thr:.2f}), value known from "
              f"{n_cl} clients")
    ex = next((i for i in attacks if prof.review(site, reqs[i]) == spf.ALARM
               and not reqs[i].rule), None)
    if ex is not None:
        f = prof.unknown_fields(site, reqs[ex])[0]
        print(f"  example of an attack that stays an alarm: {where(f)} = "
              f"{short(f.value)}\n    score {f.score:.2f}, value never learned")

    print("\nPhase 4: poisoning (an attacker sends the attack during learning first)")
    targets = [i for i in attacks if not reqs[i].rule and thr < reqs[i].top <= cap
               and prof.review(site, reqs[i]) == spf.ALARM]
    if targets:
        tgt = targets[0]
        f = max(reqs[tgt].fields, key=lambda x: x.score)
        print(f"  target: {where(f)} = {short(f.value)} "
              f"(score {reqs[tgt].top:.2f}, at or below the cap)")
        for m in (1, 2, spf.K, 10):
            extra = [(f"attacker-{a}", reqs[tgt]) for a in range(m)]
            p = learn_all(spf.SiteProfile(thr), site, learn, reqs, clients, extra)
            print(f"  {m:>2} attacker client(s): {p.review(site, reqs[tgt])}")
        print(f"  -> the attacker needs {spf.K} different clients; count real clients "
              f"(and choose k from the expected attacker size)")
    else:
        print("  no detected attack at or below the cap on this site")
    above = [i for i in attacks if not reqs[i].rule and reqs[i].top > cap]
    if above:
        a = above[0]
        extra = [(f"attacker-{x}", reqs[a]) for x in range(MANY)]
        p = learn_all(spf.SiteProfile(thr), site, learn, reqs, clients, extra)
        print(f"  attack above the cap (score {reqs[a].top:.2f} > {cap:.2f}), {MANY} attacker "
              f"clients: {p.review(site, reqs[a])}")
        share = len(above) / max(1, sum(1 for i in attacks if reqs[i].top > thr))
        print(f"  {100 * share:.0f}% of the detected attacks of this site score above the cap: "
              f"no poisoning can lower them")

    fin = mf.MODEL_DIR / "site-profile-final-v1" / "manifest.json"
    if fin.exists():
        r = json.loads(fin.read_text(encoding="utf-8"))["by_seed"]["2026"][spf.COMBO]
        print(f"\nAll 80 validation sites (site-profile-final-v1, units = requests): false alarms "
              f"{100 * r['fa_base']:.2f}% -> {100 * r['fa']:.2f}%, attack detection "
              f"{100 * r['det_base_attack']:.2f}% -> {100 * r['det_attack']:.2f}%")
    print("Stage 2 is experimental: it is not part of the main system "
          "(baseline-v6 OR path rule OR deser rule).")


if __name__ == "__main__":
    main()
