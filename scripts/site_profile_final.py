"""Site profile, final configuration (stage 2 after the model): the component and its report.

The configuration is fixed here BEFORE any run. It comes from the design rules that site profile
v2 wrote down (docs/site-profile.md, "What a deployment would need"); no test set and no new search
chose it:

    key        F2x = (site, path template, location, name, exact normalized value)
    mechanism  M2x: a MODEL alarm is lowered only when every field above the threshold has a
               known F2x key; a rule alarm is never lowered
    known      seen from at least K = 3 different clients
    cap        threshold + 1: an alarm with a request score above the cap is never lowered
    learning   a client with any learning request that has a rule alarm or a score above the cap
               is not learned at all
    result     "low priority", not a deleted alarm

SiteProfile is the component: learn() and review() take one request at a time. score_request()
scores a raw request (a common-format field list) with a model file of this repository, so the
component also works on new requests.

Report (validation sites only, data of site_profile_data.py, default site-profile-data-v1):
    1. units = requests (as the v2 grid), the 5 seed models of v6: false alarms before and after,
       the cut without the 2 sites with the most lowered alarms, detection of "attack" and
       "attack-hard", detection of "attack" with the contaminated learning half. M1 and M2 with
       the same k and cap are given for comparison. The v2 conditions (1)-(3) are shown for
       information only.
    2. simulation and poisoning (site_profile_eval.simulate, seed 2026): client counting with C
       simulated clients, and m attacker clients that send detected attacks during learning.
    3. component check: SiteProfile, run request by request on the seed 2026 data (units =
       requests), must lower exactly the same requests as the vectorized code.

Rule written before the run: the numbers are reported as they are, and they do not change the main
system (baseline-v6 OR path rule OR deser rule). If attackers with fewer than K clients hide any
attack in the simulation, or the component check differs, this is a bug: the script stops with an
error and writes no manifest.

Test sets (reporting only, after this run):
    .venv/bin/python -I scripts/site_profile_testsets.py --combo "M2x k=3 cap=+1.0" \
        --name site-profile-final-testsets-v1

Output: data/processed/model/<name>/manifest.json (default site-profile-final-v1).

Run from the repository root:
    .venv/bin/python -I scripts/site_profile_final.py [--force]
"""

from __future__ import annotations

import argparse
import collections
import sys
import time
from pathlib import Path
from typing import NamedTuple

import joblib
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402
import deser_rules as ds  # noqa: E402
import evaluate_model as em  # noqa: E402
import model_features as mf  # noqa: E402
import path_rules as pr  # noqa: E402
import site_profile_eval as se  # noqa: E402
import site_profile_lib as sl  # noqa: E402
import train_model as tm  # noqa: E402

MECHANISM = "M2x"
K = 3
CAP_OFFSET = 1.0
COMBO = f"{MECHANISM} k={K} cap=+{CAP_OFFSET}"
COMPARE = ("M1", "M2")
OPT_C = mf.HEADER_OPTIONS.index("C")

ALARM, LOW, NONE = "alarm", "low priority", "no alarm"


class Field(NamedTuple):
    location: str
    name: str | None
    value: str          # normalized value (model_features.normalize)
    score: float


class ScoredRequest(NamedTuple):
    template: str       # path template (site_profile_lib.path_template)
    rule: bool          # path rule or deser rule alarm
    top: float          # highest field score (option C); train_model.NO_FIELD when none
    fields: tuple       # Field for each scored entry (option C)


class SiteProfile:
    """Stage 2 for one model: learns known exact values per site and lowers model alarms whose
    fields above the threshold are all known (final configuration, see the module docstring)."""

    def __init__(self, threshold: float, k: int = K, cap_offset: float = CAP_OFFSET):
        self.threshold = threshold
        self.k = k
        self.cap = threshold + cap_offset
        self._clients = collections.defaultdict(set)    # F2x key -> clients that sent it
        self._keys_of = collections.defaultdict(set)    # client -> keys it added
        self.bad_clients = set()

    @staticmethod
    def key(site, req: ScoredRequest, f: Field):
        return (site, req.template, f.location, f.name, f.value)

    def learn(self, site, client, req: ScoredRequest) -> bool:
        """Learn one request of the learning phase. A request with a rule alarm or a score above
        the cap marks its client as bad: nothing of that client is learned, also afterwards.
        Returns True when the request was learned."""
        c = (site, client)
        if c in self.bad_clients:
            return False
        if req.rule or req.top > self.cap:
            self.bad_clients.add(c)
            for key in self._keys_of.pop(c, ()):
                self._clients[key].discard(c)
            return False
        for f in req.fields:
            key = self.key(site, req, f)
            self._clients[key].add(c)
            self._keys_of[c].add(key)
        return True

    def known(self, site, req: ScoredRequest, f: Field) -> bool:
        return len(self._clients.get(self.key(site, req, f), ())) >= self.k

    def review(self, site, req: ScoredRequest) -> str:
        """ALARM, LOW (a model alarm lowered by the profile) or NONE."""
        if req.rule:
            return ALARM
        if req.top <= self.threshold:
            return NONE
        if req.top > self.cap:
            return ALARM
        for f in req.fields:
            if f.score > self.threshold and not self.known(site, req, f):
                return ALARM
        return LOW

    def unknown_fields(self, site, req: ScoredRequest):
        """The fields above the threshold that are not known (why an alarm stays)."""
        return [f for f in req.fields if f.score > self.threshold and not self.known(site, req, f)]


def score_request(fields, bundle) -> ScoredRequest:
    """Score one raw request (common-format field list) with a model file (train_model.py)."""
    st = em.bundle_settings(bundle)
    version = st["norm_version"]
    table = tm.FieldTable([fields], st["min_chars"], st["decode_base64"], version,
                          keep_names=True)
    out, top = [], tm.NO_FIELD
    if table.pairs:
        X = mf.transform(table.pairs, version, st["feature_version"])
        ps = bundle["model"].decision_function(X)
        for j in np.nonzero(table.mem[:, OPT_C])[0]:
            loc, v = table.pairs[table.pid[j]]
            s = float(ps[table.pid[j]])
            out.append(Field(loc, table.names[j], mf.normalize(v, version), s))
            top = max(top, s)
    path = next((f[2] for f in fields if f[0] == "path"), "")
    rule = bool(pr.request_match(fields)) or ds.request_scan(fields)[0] is not None
    return ScoredRequest(sl.path_template(path, version), rule, top, tuple(out))


def stored_requests(view, meta, version):
    """ScoredRequest of every request of the site-profile data, for one seed model."""
    t = view.t
    norm = {}
    per_req = collections.defaultdict(list)
    for j in np.nonzero(t.memC)[0]:
        p = int(t.pid[j])
        if p not in norm:
            norm[p] = mf.normalize(t.pairs[p][1], version)
        per_req[int(t.req[j])].append(Field(t.pairs[p][0], t.names[j], norm[p], float(view.es[j])))
    return [ScoredRequest(m["tmpl"], m["rule"], float(view.top[i]), tuple(per_req.get(i, ())))
            for i, m in enumerate(meta)]


def component_check(view, meta, version, learn_reqs, test_reqs, rule):
    """Run SiteProfile request by request (units = requests) and compare with the vectorized
    code. Returns (number of requests compared, differences, lowered by the component)."""
    reqs = stored_requests(view, meta, version)
    comp = SiteProfile(view.thr)
    for i in learn_reqs:
        comp.learn(meta[i]["site"], int(i), reqs[i])
    got = np.array([comp.review(meta[i]["site"], reqs[i]) == LOW for i in test_reqs])
    prof = view.profile(learn_reqs, np.arange(view.n, dtype=np.int64), view.thr + CAP_OFFSET, K,
                        rule)
    _, _, want = view.final(prof, MECHANISM, view.thr + CAP_OFFSET, test_reqs, rule)
    return len(test_reqs), int(np.sum(got != want)), int(got.sum())


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", default="site-profile-data-v1")
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--name", default="site-profile-final-v1", help="output folder")
    ap.add_argument("--force", action="store_true", help="replace an existing output folder")
    args = ap.parse_args()
    folder = mf.MODEL_DIR / args.data
    if not (folder / "manifest.json").exists():
        sys.exit(f"missing {cf.rel(folder)}/manifest.json")
    out_dir = mf.prepare_model_dir(mf.MODEL_DIR / args.name, args.force)
    t0 = time.time()
    man, meta, t, scores, stored, X = se.load(folder)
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

    def rnd(r):
        return {k_: (round(v, 4) if isinstance(v, float) else v) for k_, v in r.items()}

    by_seed, view0 = {}, None
    for mi, (seed, th) in enumerate(zip(seeds, thr)):
        w = bundle["models"][mi]["model"].coef_.ravel()
        view = se.ModelView(t, meta, keys, scores[mi], th, se.contributions(X, stored, len(t.pairs), w), n)
        if mi == 0:
            view0 = view
        cap = th + CAP_OFFSET
        prof = view.profile(L, req_units, cap, K, rule)
        prof_c = view.profile(Lc, req_units, cap, K, rule)
        rows = {}
        for mech in (MECHANISM,) + COMPARE:
            r = se.evaluate(view, prof, prof_c, mech, cap, sets, rule, site_arr)
            r.update({"v2_" + c: v for c, v in se.passes(r).items()})
            rows[f"{mech} k={K} cap=+{CAP_OFFSET}"] = rnd(r)
        by_seed[str(seed)] = rows
        print(f"seed {seed}: {rows[COMBO]} ({time.time() - t0:.0f} s)", flush=True)

    vals = {f: [by_seed[s][COMBO][f] for s in by_seed]
            for f in ("fa_base", "fa", "fa_cut", "fa_cut_without_top2", "loss_attack", "loss_hard",
                      "loss_contam")}
    seed_summary = {f: {"mean": round(float(np.mean(v)), 4), "min": round(float(np.min(v)), 4),
                        "max": round(float(np.max(v)), 4)} for f, v in vals.items()}

    n_cmp, diff, n_low = component_check(view0, meta, version, L, np.concatenate([N, A, H]), rule)
    print(f"component check: {n_cmp:,} requests, {diff} differences, {n_low:,} lowered "
          f"({time.time() - t0:.0f} s)", flush=True)
    if diff:
        sys.exit(f"bug: the component differs from the vectorized code on {diff} requests")

    sim = se.simulate(view0, meta, (MECHANISM, K, CAP_OFFSET), sets, rule, args.seed, L, site_ids)
    print(f"simulation: {sim} ({time.time() - t0:.0f} s)", flush=True)
    if not sim["c4"]:
        sys.exit(f"bug: attackers with fewer than {K} clients hid attacks: "
                 f"{sim['hidden_by_attacker_clients']}")

    cf.write_manifest(
        out_dir, script=Path(__file__), inputs=[folder / "manifest.json", Path(sl.__file__),
                                                Path(se.__file__)],
        counts={"requests": n, "eval_normal": int(len(N)), "attack": int(len(A)),
                "attack_hard": int(len(H)), "learn": int(len(L)), "learn_contaminated": int(len(Lc))},
        notes=["Final configuration, fixed in the script before the run (v2 design rules); "
               "validation sites only. It does not change the main system.",
               "Units = requests in by_seed; simulated clients in simulation.",
               "fa = model OR rules, then stage 2; rule alarms are never lowered.",
               "v2_c1..c3: the v2 shadow-mode conditions, for information only."],
        extra={"data": args.data, "configuration": {"mechanism": MECHANISM, "key": "F2x", "k": K,
                                                    "cap_offset": CAP_OFFSET, "combo": COMBO},
               "seeds": seeds, "thresholds": thr, "by_seed": by_seed,
               "seed_summary": seed_summary,
               "component_check": {"requests": n_cmp, "differences": diff, "lowered": n_low},
               "simulation": sim, "seconds": round(time.time() - t0)})


if __name__ == "__main__":
    main()
