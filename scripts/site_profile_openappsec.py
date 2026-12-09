"""Site profile v2, step 6: open-appsec's own learning (its unsupervised part) on the validation
sites, compared with our stage 2 on the same requests. Reporting only: the validation decision of
site_profile_eval.py stands.

The local stack in tools/openappsec/ must be up (detect-learn, X-Lorica-Id is the source). Phases,
run in this order (each one is a separate call, --phase NAME):

  build   The learning set: the learning half of the 80 validation sites (the split of
          site-profile-data-v1). The evaluation set: the evaluation half (normal) and attack
          requests built at the raw level from evaluation-half requests, with values of the val
          pool: --attacks "attack" requests (the value replaces a value at a location chosen as in
          build_training_set.py; body locations and requests without the location get a new query
          parameter) and --attacks "hard" requests (the value is appended, percent-encoded, to an
          existing query, form or cookie value).
  before  The evaluation set on the stack as it starts (no learned state, default learning
          settings); each request is a new source.
  reset   Stop the stack, move its runtime folders to --backup-dir, start it again (run this
          with --interval 0 before "before": open-appsec defaults), and with --interval > 0 write
          waapParameters into the generated policy (learning.intervalDuration = --interval
          minutes, remoteSync = false) and restart only the HTTP transaction handlers (a container
          restart writes the policy again from local_policy.yaml). open-appsec's defaults are
          120 minutes and at least 5 intervals; the shorter interval only makes the time shorter.
  learn   The learning set again and again for --learn-minutes; each request comes from one of
          --clients clients of its site (X-Lorica-Id = site number * 1000 + client, uniform), so
          a value is "trusted" by open-appsec only when several clients sent it. At the end it
          waits for the next interval, so the last learning data is processed.
  after   The evaluation set again, with new source ids.
  report  Our side on the same requests: stage 1 (baseline-v6 OR path rule OR deser rule) and
          stage 2 (M1 and M3, k = 3, cap = threshold + 1) learned from the learning half with the
          client ids of the first learning round. Only requests delivered (status 200) in both
          open-appsec phases are counted.

Output: data/processed/model/<name>/manifest.json (default site-profile-openappsec-v1); the work
files (requests, replay rows, events) are in <name>-work/ (not in git).

Run from the repository root (docker through "sudo -n docker"):
    .venv/bin/python -I scripts/site_profile_openappsec.py --phase build
    ... --phase before, reset, learn, after, report
"""

from __future__ import annotations

import argparse
import collections
import gzip
import json
import random
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

import joblib
import numpy as np
import scipy.sparse as sp

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_training_set as bts  # noqa: E402
import common_format as cf  # noqa: E402
import compare_openappsec as co  # noqa: E402
import deser_rules as ds  # noqa: E402
import model_features as mf  # noqa: E402
import path_rules as pr  # noqa: E402
import site_profile_lib as sl  # noqa: E402
import split_fields as spf  # noqa: E402
import train_model as tm  # noqa: E402

LEGIT_REQUESTS = cf.COMMON_DIR / "openappsec-legit-v1" / "requests.jsonl.gz"
RUNTIME = ("appsec-config", "appsec-data", "appsec-logs", "appsec-smartsync-storage",
           "appsec-postgres-data")
BEFORE_BASE, AFTER_BASE = 1_000_000, 3_000_000
LEVELS = ("Medium", "High")
OPT_C = mf.HEADER_OPTIONS.index("C")
STAGE2 = (("M1", 3, 1.0), ("M3", 3, 1.0))


# ---------------------------------------------------------------------------
# raw-level placement

def _replace_pair(text, sep, rng, value, append):
    """Replace (or append to) the value of one name=value pair; None if there is no pair."""
    parts = text.split(sep)
    idx = [i for i, p in enumerate(parts) if "=" in p and p.split("=", 1)[0].strip()]
    if not idx:
        return None, None
    i = rng.choice(idx)
    name, old = parts[i].split("=", 1)
    parts[i] = f"{name}={old + value if append else value}"
    return sep.join(parts), name.strip()


def place_raw(rec, location, value, rng, append=False):
    """A copy of the request record with value placed; (record, info) or (None, None)."""
    rec = json.loads(json.dumps(rec))
    enc_q = quote(value, safe="")
    path, q, query = rec["request_target"].partition("?")
    headers = rec["headers"]
    ctype = (cf.header_value(headers, "content-type") or "").lower()
    if append:
        options = []
        if query and "=" in query:
            options.append("query")
        if rec["body"] and "x-www-form-urlencoded" in ctype and "=" in rec["body"]:
            options.append("body-form")
        if any(h[0].lower() == "cookie" and "=" in h[1] for h in headers):
            options.append("cookie")
        if not options:
            return None, None
        location = rng.choice(options)
    if location == "header":
        name = bts.weighted(rng, bts.HEADER_NAMES)
        for h in headers:
            if h[0].lower() == name.lower():
                h[1] = value
                break
        else:
            headers.append([name, value])
        return rec, {"location": "header", "name": name}
    if location == "path":
        rec["request_target"] = bts.path_dir(path) + quote(value, safe="/") + q + query
        return rec, {"location": "path", "name": None}
    if location == "cookie":
        for h in headers:
            if h[0].lower() == "cookie":
                new, name = _replace_pair(h[1], ";", rng, enc_q, append)
                if new is not None:
                    h[1] = new
                    return rec, {"location": "cookie", "name": name}
        if append:
            return None, None
        name = rng.choice(bts.NEW_NAMES)
        headers.append(["Cookie", f"{name}={enc_q}"])
        return rec, {"location": "cookie", "name": name}
    if location == "body-form" and rec["body"] and "x-www-form-urlencoded" in ctype:
        new, name = _replace_pair(rec["body"], "&", rng, enc_q, append)
        if new is not None:
            rec["body"] = new
            return rec, {"location": "body-form", "name": name}
    if location in ("query", "body-form") and query:
        new, name = _replace_pair(query, "&", rng, enc_q, append)
        if new is not None:
            rec["request_target"] = path + "?" + new
            return rec, {"location": "query", "name": name}
    if append:
        return None, None
    name = rng.choice(bts.NEW_NAMES)
    rec["request_target"] = f"{path}?{query + '&' if query else ''}{name}={enc_q}"
    return rec, {"location": "query", "name": name, "mode": "add"}


# ---------------------------------------------------------------------------
# phases

def phase_build(args, work):
    split = {}
    with gzip.open(mf.MODEL_DIR / args.data / "requests.jsonl.gz", "rt", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r["kind"] == "normal":
                split[r["id"]] = r["part"]
    sites = sorted({sid.split(":")[1] for sid in split})
    site_no = {s: i + 1 for i, s in enumerate(sites)}
    learn, evals = [], []
    for rec in cf.read_jsonl(LEGIT_REQUESTS):
        part = split.get(rec["sample_id"])
        if part is None:
            continue
        rec["label"] = 0
        rec["site_no"] = site_no[rec["group"]]
        (learn if part == "learn" else evals).append(rec)
    counts = collections.Counter()
    attacks, _ = bts.load_values(counts)
    pool = attacks["val"]
    rng = random.Random(f"{args.seed}-site-profile-openappsec")
    built = []
    for kind in ("attack", "hard"):
        n = 0
        while n < args.attacks:
            base = rng.choice(evals)
            v = rng.choice(pool)
            loc = bts.location_for(rng, v["attack_type"], v["meta"].get("flags"))
            rec, info = place_raw(base, loc, v["value"], rng, append=(kind == "hard"))
            if rec is None:
                continue
            rec["sample_id"] = f"{base['sample_id']}+{kind}{n}"
            rec["kind"], rec["attack_type"], rec["injected"] = kind, v["attack_type"], info
            built.append(rec)
            n += 1
    for rec in evals:
        rec["kind"] = "normal"
    plan = evals + built
    random.Random(f"{args.seed}-oas-order").shuffle(plan)
    for name, recs in (("learn", learn), ("eval", plan)):
        with gzip.open(work / f"{name}.jsonl.gz", "wt", encoding="utf-8") as f:
            for r in recs:
                f.write(json.dumps(r) + "\n")
    print(f"learn {len(learn):,}, eval {len(plan):,} ({len(evals):,} normal, "
          f"{len(built):,} attack)", flush=True)
    (work / "build.json").write_text(json.dumps({"learn": len(learn), "eval_normal": len(evals),
                                                 "attacks": len(built), "sites": len(sites)}))


def read_work(work, name):
    with gzip.open(work / f"{name}.jsonl.gz", "rt", encoding="utf-8") as f:
        return [json.loads(line) for line in f]


def phase_replay(args, work, phase):
    plan = read_work(work, "eval")
    base = BEFORE_BASE if phase == "before" else AFTER_BASE
    info = co.agent_info(args.docker)
    if not info.get("AI model version"):
        sys.exit("open-appsec agent not reachable")
    for k in range(40):
        co.send_raw(f"GET /lorica-warmup HTTP/1.1\r\nHost: lorica.test\r\nX-Lorica-Id: "
                    f"{co.WARMUP_BASE + k}\r\nConnection: close\r\n\r\n".encode(), args.host,
                    args.port, 30)
    time.sleep(2)
    start = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]
    rows, t0 = [], time.time()
    for i, rec in enumerate(plan):
        if i % 250 == 0:
            cid = co.CANARY_BASE + base // 1000 + i // 250
            status, _ = co.send_raw(co.canary_request(cid), args.host, args.port, 30)
            rows.append({"lorica_id": cid, "canary": True, "status": status})
        lid = base + i
        raw, changes = co.build_request(rec, lid)
        status, error = co.send_raw(raw, args.host, args.port, 30)
        rows.append({"lorica_id": lid, "i": i, "status": status, "error": error,
                     "t": round(time.time() - t0, 1)})
        if (i + 1) % 10000 == 0:
            print(f"  {phase}: sent {i + 1:,}/{len(plan):,} ({(i + 1) / (time.time() - t0):.0f}/s)",
                  flush=True)
    seconds = round(time.time() - t0)
    ids = {r["lorica_id"] for r in rows}
    last, stable = -1, 0
    logs = co.OAS_DIR / "appsec-logs"
    for _ in range(60):
        time.sleep(15)
        events, log_info = co.collect_events(logs, ids, start)
        stable = stable + 1 if len(events) == last else 0
        last = len(events)
        if stable >= 2:
            break
    info.update({"started_utc": start, "send_seconds": seconds, **log_info})
    with gzip.open(work / f"{phase}-replay.jsonl.gz", "wt", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    with gzip.open(work / f"{phase}-events.jsonl.gz", "wt", encoding="utf-8") as f:
        for lid in sorted(events):
            f.write(json.dumps(events[lid]) + "\n")
    canaries = [r for r in rows if r.get("canary")]
    info["canaries_logged"] = sum(r["lorica_id"] in events for r in canaries)
    info["canaries"] = len(canaries)
    (work / f"{phase}-info.json").write_text(json.dumps(info, indent=2))
    print(f"{phase}: {len(plan):,} sent in {seconds}s, {len(events):,} requests with events, "
          f"canaries {info['canaries_logged']}/{len(canaries)}, logs cover: "
          f"{info['logs_cover_replay']}", flush=True)


def sudo(cmd, **kw):
    return subprocess.run(["sudo", "-n"] + cmd, check=True, **kw)


def wait_ready(args, need_policy=True):
    for _ in range(120):
        ok = "Simple model" in subprocess.run(
            args.docker.split() + ["exec", "appsec-agent", "open-appsec-ctl", "-s"],
            capture_output=True, text=True).stdout
        pol = subprocess.run(["sudo", "-n", "test", "-f",
                              str(co.OAS_DIR / "appsec-config/waap/waap.policy")]).returncode == 0
        if ok and (pol or not need_policy):
            return
        time.sleep(5)
    sys.exit("agent not ready")


def phase_reset(args, work):
    compose = args.docker.split() + ["compose", "--env-file", "lorica.env"]
    subprocess.run(compose + ["down"], cwd=co.OAS_DIR, check=True)
    backup = Path(args.backup_dir) / f"oas-runtime-{int(time.time())}"
    backup.mkdir(parents=True)
    for name in RUNTIME:
        if (co.OAS_DIR / name).exists():
            sudo(["mv", str(co.OAS_DIR / name), str(backup / name)])
    subprocess.run(compose + ["up", "-d"], cwd=co.OAS_DIR, check=True)
    wait_ready(args)
    time.sleep(20)
    if args.interval <= 0:
        (work / "reset-fresh.json").write_text(json.dumps({"waapParameters": "defaults"}))
        print("reset done, default learning settings", flush=True)
        return
    params = [{"key": "learning.intervalDuration", "value": str(args.interval)},
              {"key": "remoteSync", "value": "false"}]
    text = json.dumps(params).replace("/", "\\/")
    for f in ("appsec-config/policy.json", "appsec-config/waap/waap.policy"):
        sudo(["sed", "-i", f's/"waapParameters": *\\[\\]/"waapParameters": {text}/',
              str(co.OAS_DIR / f)])
        out = subprocess.run(["sudo", "-n", "grep", "-c", "learning.intervalDuration",
                              str(co.OAS_DIR / f)], capture_output=True, text=True).stdout.strip()
        if out != "1":
            sys.exit(f"waapParameters not written into {f}")
    subprocess.run(args.docker.split() + ["exec", "appsec-agent", "pkill", "-f",
                                          "cp-nano-http-transaction-handler"])
    time.sleep(45)
    wait_ready(args)
    (work / "reset.json").write_text(json.dumps({"backup": cf.rel(backup) if str(backup).startswith(
        str(cf.REPO_ROOT)) else "outside the repository", "waapParameters": params}))
    print(f"reset done, waapParameters {params}", flush=True)


def client_of(rng, rec, clients):
    return rec["site_no"] * 1000 + rng.randrange(clients)


def phase_learn(args, work):
    learn = read_work(work, "learn")
    rng = random.Random(f"{args.seed}-oas-learn")
    end = time.time() + args.learn_minutes * 60
    rounds, sent, statuses = 0, 0, collections.Counter()
    first = {}
    while time.time() < end:
        order = list(range(len(learn)))
        rng.shuffle(order)
        for j in order:
            cid = client_of(rng, learn[j], args.clients)
            if rounds == 0:
                first[learn[j]["sample_id"]] = cid
            raw, _ = co.build_request(learn[j], cid)
            status, _ = co.send_raw(raw, args.host, args.port, 30)
            statuses[status] += 1
            sent += 1
            if time.time() > end:
                break
        rounds += 1
        print(f"  learn: round {rounds} done, {sent:,} sent", flush=True)
    step = args.interval * 60
    time.sleep(step - time.time() % step + 30)  # the next interval processes the last data
    files = subprocess.run(["sudo", "-n", "find", str(co.OAS_DIR / "appsec-config/waap"), "-type",
                            "f", "-printf", "%TY-%Tm-%TdT%TT %s %P\n"],
                           capture_output=True, text=True).stdout.splitlines()
    (work / "learn.json").write_text(json.dumps(
        {"rounds": rounds, "sent": sent, "statuses": {str(k): v for k, v in statuses.items()},
         "minutes": args.learn_minutes, "clients": args.clients, "first_round_clients": first,
         "learning_files": sorted(files)}, indent=1))
    print(f"learn: {rounds} rounds (last one partial), {sent:,} requests", flush=True)


# ---------------------------------------------------------------------------
# report

def our_side(args, learn, plan, first_clients):
    bundle = joblib.load(mf.MODEL_DIR / args.model / "model.joblib")  # made in this repository
    st = em_settings(bundle)
    t, version = bundle["thresholds"]["C"], st["norm_version"]
    splitter = spf.Splitter()
    recs = learn + plan
    fields = [[[f["location"], f["name"], f["value"]] for f in splitter.split(r)] for r in recs]
    n, n_learn = len(recs), len(learn)
    rule = np.array([bool(pr.request_match(fl)) or ds.request_scan(fl)[0] is not None
                     for fl in fields])
    table = tm.FieldTable(fields, st["min_chars"], st["decode_base64"], version, keep_names=True)
    with mf.ParallelTransform(args.workers, version, st["feature_version"]) as ptf:
        ps = table.pair_scores([bundle["model"]], ptf)[0]
        stored = np.nonzero(ps > 0)[0]
        X = sp.vstack([ptf([table.pairs[i] for i in stored[a:a + 50000]])[:, :mf.N_HASH]
                       for a in range(0, len(stored), 50000)], format="csr")
    w = bundle["model"].coef_.ravel()
    C = (X @ sp.diags(w[:mf.N_HASH].astype(np.float64))).tocsr()
    C.data[C.data < 0] = 0
    C.eliminate_zeros()
    row_of = np.full(len(table.pairs), -1, dtype=np.int64)
    row_of[stored] = np.arange(len(stored))
    contrib = (row_of, C)
    tmpl = [sl.path_template(next((f[2] for f in fl if f[0] == "path"), ""), version)
            for fl in fields]
    keys = sl.entry_keys(table, [r["group"] for r in recs], tmpl, version)
    es = ps[table.pid]
    memC = table.mem[:, OPT_C]
    top = np.full(n, tm.NO_FIELD)
    np.maximum.at(top, table.req[memC], es[memC])
    high = np.nonzero(memC & (es > t))[0]
    ev = np.arange(n_learn, n, dtype=np.int64)
    stage1 = (top[ev] > t) | rule[ev]
    unit = np.arange(n, dtype=np.int64) + 10 ** 6
    for i, r in enumerate(learn):
        unit[i] = first_clients.get(r["sample_id"], 10 ** 6 + i)
    out = {"stage1": stage1}
    for mech, k, off in STAGE2:
        cap = t + off
        lr = np.arange(n_learn)
        bad = set(unit[lr[(top[lr] > cap) | rule[lr]]].tolist())
        ok = np.array([u not in bad for u in unit[:n_learn]])
        mask = np.zeros(n, dtype=bool)
        mask[:n_learn] = ok
        e = np.nonzero(memC & mask[table.req])[0]
        prof = sl.Profile(keys, e, unit[table.req[e]], es, contrib, k)
        low = sl.lowered(prof, mech, keys, table.req, high, n, top, cap, es, contrib, t, ev)
        out[f"{mech} k={k} cap=+{off}"] = stage1 & ~(low & ~rule[ev])
    return out, t


def em_settings(bundle):
    import evaluate_model as em  # noqa: PLC0415
    return em.bundle_settings(bundle)


def phase_report(args, work, out_dir):
    plan = read_work(work, "eval")
    learn = read_work(work, "learn")
    learn_info = json.loads((work / "learn.json").read_text())
    res = {}
    delivered = np.ones(len(plan), dtype=bool)
    oas = {}
    for phase, base in (("before", BEFORE_BASE), ("after", AFTER_BASE)):
        rows = {}
        with gzip.open(work / f"{phase}-replay.jsonl.gz", "rt") as f:
            for line in f:
                r = json.loads(line)
                if "i" in r:
                    rows[r["i"]] = r["status"]
        delivered &= np.array([rows.get(i) == 200 for i in range(len(plan))])
        ev = {}
        with gzip.open(work / f"{phase}-events.jsonl.gz", "rt") as f:
            for line in f:
                e = json.loads(line)
                ev[e["lorica_id"] - base] = e
        oas[phase] = ev
    kinds = np.array([r["kind"] for r in plan])
    ours, t = our_side(args, learn, plan, learn_info["first_round_clients"])
    for name in ("normal", "attack", "hard"):
        m = (kinds == name) & delivered
        row = {"requests": int(m.sum())}
        first = np.arange(len(plan)) < len(plan) // 2
        for phase in ("before", "after"):
            for level in LEVELS:
                flag = np.array([co.conf_rank((oas[phase].get(i) or {}).get("eventConfidence"))
                                 >= co.CONF_RANK[level] for i in range(len(plan))])
                row[f"open-appsec {phase}, {level}+"] = round(float(flag[m].mean()), 4)
                if level == "High":  # a check: learning during the phase would change the halves
                    row[f"open-appsec {phase}, High+, first half sent"] = round(
                        float(flag[m & first].mean()), 4)
                    row[f"open-appsec {phase}, High+, second half sent"] = round(
                        float(flag[m & ~first].mean()), 4)
            row[f"open-appsec {phase}, learned indicators"] = int(sum(
                bool((oas[phase].get(i) or {}).get("learned_indicators")) for i in np.nonzero(m)[0]))
        for key, alarm in ours.items():
            row[f"ours {key}"] = round(float(alarm[m].mean()), 4)
        res[name] = row
        print(name, json.dumps(row), flush=True)
    # where open-appsec changed: per site and location for normal requests (High+)
    hi = co.CONF_RANK["High"]
    changed = collections.Counter()
    for i in np.nonzero((kinds == "normal") & delivered)[0]:
        b = co.conf_rank((oas["before"].get(i) or {}).get("eventConfidence")) >= hi
        a = co.conf_rank((oas["after"].get(i) or {}).get("eventConfidence")) >= hi
        if b != a:
            changed[(plan[i]["group"], "cleared" if b else "new")] += 1
    infos = {p: json.loads((work / f"{p}-info.json").read_text()) for p in ("before", "after")}
    cf.write_manifest(
        out_dir, script=Path(__file__),
        inputs=[mf.MODEL_DIR / args.data / "manifest.json", LEGIT_REQUESTS,
                mf.MODEL_DIR / args.model / "model.joblib", Path(sl.__file__)],
        counts={"eval_requests": len(plan), "delivered_both": int(delivered.sum()),
                "learn_requests": len(learn), "learn_sent": learn_info["sent"]},
        notes=["Reporting only, validation sites; the decision of site_profile_eval.py stands.",
               "open-appsec learning interval shortened with waapParameters (see the docstring).",
               "Rates count only requests delivered (status 200) in both open-appsec phases."],
        extra={"threshold_C": t, "results": res, "clients_per_site": args.clients,
               "learn": {k: v for k, v in learn_info.items() if k != "first_round_clients"},
               "reset": json.loads((work / "reset.json").read_text()),
               "openappsec_info": infos,
               "high_changes_on_normal_by_site": {f"{s} {d}": c for (s, d), c in
                                                  changed.most_common(15)}})


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--phase", required=True,
                    choices=("build", "before", "reset", "learn", "after", "report"))
    ap.add_argument("--data", default="site-profile-data-v1")
    ap.add_argument("--model", default="baseline-v6")
    ap.add_argument("--attacks", type=int, default=5000, help="requests of each attack kind")
    ap.add_argument("--clients", type=int, default=12, help="clients per site in the learning")
    ap.add_argument("--interval", type=int, default=5, help="learning interval, minutes")
    ap.add_argument("--learn-minutes", type=float, default=45)
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8088)
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--docker", default="sudo -n docker")
    ap.add_argument("--backup-dir", required=False, default=None,
                    help="where reset moves the runtime folders")
    ap.add_argument("--name", default="site-profile-openappsec-v1", help="output folder")
    args = ap.parse_args()
    out_dir = mf.MODEL_DIR / args.name
    work = mf.MODEL_DIR / f"{args.name}-work"
    if args.phase == "build":
        if work.exists():
            shutil.rmtree(work)
        work.mkdir(parents=True)
        phase_build(args, work)
    elif args.phase in ("before", "after"):
        phase_replay(args, work, args.phase)
    elif args.phase == "reset":
        if not args.backup_dir:
            sys.exit("--backup-dir is required for reset")
        phase_reset(args, work)
    elif args.phase == "learn":
        phase_learn(args, work)
    else:
        phase_report(args, work, mf.prepare_model_dir(out_dir, True))


if __name__ == "__main__":
    main()
