"""Train the character CNN (scripts/cnn_model.py) on a training set and score it exactly as the
seed runs of baseline-v4 (docs/cnn-model.md).

Input:   data/processed/model/<set>/ (train-fields, val-requests, test-requests .jsonl.gz)
         data/processed/model/cnn-cache-v1-<set>/ (cnn_data.py; made here when it is missing)
         data/processed/common/<source>-v1/requests.jsonl.gz, <source>-fields-v1/fields.jsonl.gz
Output:  data/processed/model/<name>/ (git keeps only manifest.json)
    model-<seed>.pt   state_dict of the chosen epoch (load with torch.load(weights_only=True))
    training-<seed>.json   the epochs of each seed (validation per epoch, the chosen epoch)
    manifest.json     settings, model config, epochs, time, memory, and the results in the
                      format of seed_runs.py (per seed; summary over the seeds)
         data/processed/model/<name>-scores/seed-<seed>/eval/scores-<source>.jsonl.gz
                      request scores of the test sets (format of evaluate_model.py), for
                      cnn_rules.py (the deserialization rule); git ignores this folder

Training data and weights are the ones of the v4 preset of seed_runs.py: the rows with at least
3 characters after strip, normal weight sqrt(copies), type cap 0.25 on the attack weight, then
each class gets half of the total weight. Loss: binary cross-entropy with these weights, AdamW,
float32 (--amp gives float16 mixed precision; on the GTX 1660 Ti it is slower). Each epoch is
scored on validation; the chosen epoch is the best by the rule of the train_model.py grid
(tm.choice_key: at most 2% false alarms on untouched and swap validation requests at the
"distinct" threshold, then option C detection and AUC at the "request" threshold). Only validation chooses; training stops when an epoch is not better (--patience).

Scoring reuses seed_runs.py: validation (thresholds per seed, methods request and distinct),
the injected test, the six test sets, options B and C, the path rule and "model OR rule".
Test sets never set a threshold, an epoch or any other choice.

Run from the repository root, with a memory limit (README):
    .venv/bin/python -I scripts/cnn_train.py --seeds 2026 --name cnn-v1
    .venv/bin/python -I scripts/cnn_train.py --seeds 2027 2028 --name cnn-v1-seeds
    smoke run: --limit 100000 --epochs 1 --sources none --name cnn-smoke
"""

from __future__ import annotations

import argparse
import json
import math
import platform
import resource
import sys
import time
from pathlib import Path

import numpy as np
import torch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cnn_data as cd  # noqa: E402
import cnn_model as cm  # noqa: E402
import common_format as cf  # noqa: E402
import evaluate_model as em  # noqa: E402
import model_features as mf  # noqa: E402
import path_rules as pr  # noqa: E402
import seed_runs as sr  # noqa: E402
import train_model as tm  # noqa: E402

# The scoring settings of the v4 preset (seed_runs.PRESETS["v4"]).
V4 = sr.PRESETS["v4"]


def memory_info():
    """Peak memory: this process (RSS) and the cgroup of the run (with the memory limit)."""
    out = {"process_peak_rss_mb": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024)}
    try:
        rel_path = Path("/proc/self/cgroup").read_text().strip().split("::")[-1]
        g = Path("/sys/fs/cgroup") / rel_path.lstrip("/")
        for name in ("memory.peak", "memory.swap.peak"):
            if (g / name).exists():
                out[f"cgroup_{name.replace('.', '_')}_mb"] = round(int((g / name).read_text()) / 2**20)
    except (OSError, ValueError):
        pass
    if torch.cuda.is_available():
        out["gpu_peak_allocated_mb"] = round(torch.cuda.max_memory_allocated() / 2**20)
        out["gpu_peak_reserved_mb"] = round(torch.cuda.max_memory_reserved() / 2**20)
    return out


def training_weights(cache: cd.TrainCache, s: dict, rows):
    """Labels and sample weights of the training rows, as seed_runs.training_rows()."""
    r = cache.rows
    y = r["label"][rows].astype(np.int8)
    copies = r["copies"][rows].astype(np.float64)
    attack = np.nonzero(y == 1)[0]
    names = cache.info["attack_types"]
    types = [names[t] for t in r["attack_type"][rows[attack]]]
    factors = tm.type_cap_factors(types, np.ones(len(attack)), s["type_cap"])
    w = tm.normal_weights(copies, y, s["normal_weight"])
    w[attack] *= np.array([factors[t] for t in types])
    return y, tm.balance(w, y), factors


def epoch_row(table, kinds, normal, ps, epoch):
    """Validation result of one epoch, as a row of the train_model.py grid."""
    best, top = table.request_scores(ps)
    keys = {o: table.top_keys(top[o]) for o in top}
    th = tm.set_thresholds(best, keys, normal, "distinct")
    row = {"epoch": epoch, **tm.summary(None, kinds, best, th)}
    th_r = tm.set_thresholds(best, keys, normal, "request")
    row["request_method_C"] = tm.summary(None, kinds, best, th_r, ("C",))["C"]
    return row


def train_seed(seed, enc, y, w, val_table, val_enc, kinds, normal, cfg, a, device, out_dir):
    torch.manual_seed(seed)
    rng = np.random.default_rng(seed)
    model = cm.make_model(cfg).to(device)
    opt = torch.optim.AdamW(model.parameters(), lr=a.lr, weight_decay=a.weight_decay)
    amp = a.amp and device.type == "cuda"
    scaler = torch.amp.GradScaler(device.type, enabled=amp)
    scorer = cm.CNNScorer(model, device, amp=amp)
    yt = torch.from_numpy(y.astype(np.float32))
    wt = torch.from_numpy(w.astype(np.float32))
    n_batches = len(cm.length_batches(enc.lengths, cfg["max_bytes"], a.max_tokens, a.max_rows,
                                      np.random.default_rng(0)))
    total = n_batches * a.epochs
    warmup = min(a.warmup, total // 10)

    def lr_at(step):
        if step < warmup:
            return (step + 1) / warmup
        p = (step - warmup) / max(1, total - warmup)
        return 0.05 + 0.95 * 0.5 * (1 + math.cos(math.pi * min(p, 1.0)))

    sched = torch.optim.lr_scheduler.LambdaLR(opt, lr_at)
    loss_fn = torch.nn.BCEWithLogitsLoss(reduction="none")
    epochs, chosen, step, worse = [], None, 0, 0
    for epoch in range(1, a.epochs + 1):
        t1 = time.time()
        model.train()
        run_loss, run_rows, t_log = torch.zeros((), device=device), 0, time.time()
        for b, rows in enumerate(cm.length_batches(enc.lengths, cfg["max_bytes"], a.max_tokens,
                                                   a.max_rows, rng)):
            x = cm.to_device(enc, rows, cfg["max_bytes"], device)
            yb = yt[rows].to(device, non_blocking=True)
            wb = wt[rows].to(device, non_blocking=True)
            with torch.autocast(device_type=device.type, dtype=torch.float16, enabled=amp):
                logits = model(**x)
            loss = (loss_fn(logits.float(), yb) * wb).sum() / a.max_rows
            opt.zero_grad(set_to_none=True)
            scaler.scale(loss).backward()
            scaler.unscale_(opt)
            torch.nn.utils.clip_grad_norm_(model.parameters(), a.clip)
            scaler.step(opt)
            scaler.update()
            sched.step()
            step += 1
            run_loss += loss.detach() * a.max_rows
            run_rows += len(rows)
            if (b + 1) % a.log_every == 0:
                print(f"  seed {seed} epoch {epoch} batch {b + 1}/{n_batches}: loss "
                      f"{float(run_loss) / run_rows:.4f}, {run_rows / (time.time() - t_log):,.0f} rows/s",
                      flush=True)
                run_loss, run_rows, t_log = torch.zeros((), device=device), 0, time.time()
        train_s = time.time() - t1
        t2 = time.time()
        ps = scorer.decision_function(val_enc)
        row = epoch_row(val_table, kinds, normal, ps, epoch)
        row["train_seconds"] = round(train_s)
        row["validation_seconds"] = round(time.time() - t2)
        row["lr_end"] = sched.get_last_lr()[0]
        epochs.append(row)
        better = chosen is None or tm.choice_key(row) > tm.choice_key(chosen[1])
        print(f"seed {seed} epoch {epoch}: {train_s:.0f} s; validation C {row['C']} | at 1% "
              f"(request): {row['request_method_C']['detection']} | "
              f"{'chosen' if better else 'not better'}", flush=True)
        if better:
            chosen = ({k: v.detach().cpu().clone() for k, v in model.state_dict().items()}, row)
            worse = 0
        else:
            worse += 1
            if worse >= a.patience:
                break
    torch.save(chosen[0], out_dir / f"model-{seed}.pt")
    model.load_state_dict(chosen[0])
    return scorer, {"seed": seed, "epochs": epochs, "chosen_epoch": chosen[1]["epoch"],
                    "batches_per_epoch": n_batches}


def write_scores(scores_dir, seeds, source, ids, info, scores, rule):
    """Request scores of each seed in the format of evaluate_model.py (options B and C; path_rule
    is true or null), in <name>-scores/seed-<seed>/eval/, for deser_rules.evaluate_source()."""
    for k, seed in enumerate(seeds):
        folder = scores_dir / f"seed-{seed}" / "eval"
        folder.mkdir(parents=True, exist_ok=True)
        with cf.JsonlWriter(folder / f"scores-{source}.jsonl.gz", lambda r: None) as w:
            for i, sid in enumerate(ids):
                w.write({"sample_id": sid, "label": info[sid][0],
                         "attack_types": list(info[sid][1]),
                         **{f"score_{o}": float(scores[k, j, i]) for j, o in enumerate(sr.OPTIONS)},
                         "path_rule": True if rule[i] else None})


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--set", default=V4["set"])
    ap.add_argument("--name", default="cnn-v1", help="output folder under data/processed/model")
    ap.add_argument("--seeds", type=int, nargs="+", default=[2026])
    ap.add_argument("--force", action="store_true", help="replace an existing output folder")
    ap.add_argument("--epochs", type=int, default=5, help="largest number of epochs")
    ap.add_argument("--patience", type=int, default=2,
                    help="stop after this many epochs that are not better on validation")
    ap.add_argument("--lr", type=float, default=2e-3)
    ap.add_argument("--weight-decay", type=float, default=0.01)
    ap.add_argument("--warmup", type=int, default=500, help="warm-up steps of the learning rate")
    ap.add_argument("--clip", type=float, default=1.0, help="gradient norm clip")
    ap.add_argument("--max-rows", type=int, default=512, help="rows per training batch")
    ap.add_argument("--max-tokens", type=int, default=131072,
                    help="padded bytes per training batch (long values: fewer rows)")
    ap.add_argument("--amp", action=argparse.BooleanOptionalAction, default=False,
                    help="mixed precision (float16); on the GTX 1660 Ti it was 2-3 times slower "
                         "than float32, so it is off")
    for k, v in cm.DEFAULT_CONFIG.items():
        if isinstance(v, list):
            ap.add_argument(f"--{k.replace('_', '-')}", type=type(v[0]), nargs="+", default=v)
        else:
            ap.add_argument(f"--{k.replace('_', '-')}", type=type(v), default=v)
    ap.add_argument("--limit", type=int, default=0,
                    help="train on a random sample of this many rows (smoke run)")
    ap.add_argument("--sources", nargs="+", default=["all"],
                    help="test sets: all, none (validation and injected test only), or names")
    ap.add_argument("--workers", type=int, default=3, help="processes that encode the values")
    ap.add_argument("--log-every", type=int, default=500)
    args = ap.parse_args()

    if not torch.cuda.is_available():
        print("warning: CUDA is not available; the CNN runs on the CPU (slow)", flush=True)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    torch.set_num_threads(2)
    torch.backends.cudnn.benchmark = True
    s = dict(V4, set=args.set)
    cfg = {k: getattr(args, k) for k in cm.DEFAULT_CONFIG}
    sources = (em.TEST_SOURCES if args.sources == ["all"] else
               [] if args.sources == ["none"] else args.sources)
    for src in sources:
        if src not in em.TEST_SOURCES:
            sys.exit(f"unknown test set {src}")
    seeds = list(dict.fromkeys(args.seeds))
    set_dir = mf.MODEL_DIR / s["set"]
    train_path = set_dir / "train-fields.jsonl.gz"
    out_dir = mf.prepare_model_dir(mf.MODEL_DIR / args.name, args.force)
    scores_dir = mf.prepare_model_dir(mf.MODEL_DIR / f"{args.name}-scores", args.force)
    times = {}
    t0 = time.time()

    cache_path = cd.cache_dir(s["set"])
    if not (cache_path / "info.json").exists():
        cd.build_cache(s["set"], s["min_chars"], s["norm_version"], args.workers)
    cache = cd.TrainCache(cache_path, check_file=train_path)
    if cache.info["min_chars"] != s["min_chars"] or cache.info["norm_version"] != s["norm_version"]:
        sys.exit("the cache has other min_chars or norm_version settings")
    cache_info = {"folder": cf.rel(cache_path), **{k: v for k, v in cache.info.items()
                                                    if k not in ("attack_types", "origins")}}
    rows = np.arange(cache.n)
    if args.limit and args.limit < cache.n:
        rows = np.sort(np.random.default_rng(0).choice(cache.n, args.limit, replace=False))
    enc = cd.subset(cache.encoded(), rows)
    y, w, factors = training_weights(cache, s, rows)
    times["cache"] = round(time.time() - t0)
    train_info = {"rows": int(len(rows)), "normal": int((y == 0).sum()),
                  "attack": int((y == 1).sum()), "limit": args.limit,
                  "skipped_short": cache.info["skipped_short"],
                  "cut_rows_at_max_bytes": int((enc.lengths > cfg["max_bytes"]).sum()),
                  "type_cap_factors": factors}
    print(f"training rows {train_info['rows']:,} ({train_info['normal']:,} normal, "
          f"{train_info['attack']:,} attack), cache {times['cache']} s", flush=True)

    results = {"main_method": s["threshold_method"]}
    with cd.EncodePool(args.workers, s["norm_version"]) as pool:
        t1 = time.time()
        val = tm.load_requests(set_dir / "val-requests.jsonl.gz")
        kinds = np.array([r["kind"] for r in val])
        normal = kinds == "normal"
        table = tm.FieldTable([r["fields"] for r in val], s["min_chars"], s["base64"],
                              s["norm_version"])
        del val
        val_enc = pool(table.pairs)
        times["validation_encode"] = round(time.time() - t1)
        print(f"validation: {len(table.pairs):,} distinct fields encoded in "
              f"{times['validation_encode']} s", flush=True)

        models, seed_info = [], []
        for seed in seeds:
            t1 = time.time()
            scorer, info = train_seed(seed, enc, y, w, table, val_enc, kinds, normal, cfg, args,
                                      device, out_dir)
            info["seconds"] = round(time.time() - t1)
            (out_dir / f"training-{seed}.json").write_text(json.dumps(info, indent=1) + "\n",
                                                          encoding="utf-8")
            models.append(scorer)
            seed_info.append(info)
        del enc, cache, val_enc, table
        times["train"] = {str(i["seed"]): i["seconds"] for i in seed_info}

        t1 = time.time()
        val = tm.load_requests(set_dir / "val-requests.jsonl.gz")
        results["validation"], thresholds, results["validation_path_rule"] = sr.validation(
            val, models, pool, s, seeds)
        del val
        times["validation"] = round(time.time() - t1)
        t1 = time.time()
        test = tm.load_requests(set_dir / "test-requests.jsonl.gz")
        results["injected-test"], results["injected-test_path_rule"] = sr.injected_test(
            test, models, pool, s, seeds, thresholds)
        del test
        times["injected-test"] = round(time.time() - t1)
        print(f"validation and injected test scored ({times['validation']} s, "
              f"{times['injected-test']} s)", flush=True)
        for source in sources:
            t1 = time.time()
            ids, info, sc, rule = sr.source_scores(source, models, pool, s)
            write_scores(scores_dir, seeds, source, ids, info, sc, rule)
            results[source] = sr.source_results(source, ids, info, sc, rule, seeds, thresholds,
                                                s["threshold_method"])
            times[source] = round(time.time() - t1)
            print(f"{source}: {len(ids):,} requests in {times[source]} s", flush=True)
    times["total"] = round(time.time() - t0)
    summ = sr.summary(results, seeds)

    inputs = [train_path, set_dir / "val-requests.jsonl.gz", set_dir / "test-requests.jsonl.gz",
              Path(cd.__file__), Path(cm.__file__), Path(mf.__file__), Path(pr.__file__),
              Path(tm.__file__), Path(sr.__file__), Path(em.__file__)]
    for source in sources:
        inputs += [cf.COMMON_DIR / f"{source}-v1" / "requests.jsonl.gz",
                   cf.COMMON_DIR / f"{source}-fields-v1" / "fields.jsonl.gz"]
    gpu = torch.cuda.get_device_name(0) if torch.cuda.is_available() else None
    cf.write_manifest(
        out_dir, script=Path(__file__), inputs=inputs,
        counts={"seeds": len(seeds), "train_rows": train_info["rows"],
                "train_normal": train_info["normal"], "train_attack": train_info["attack"]},
        notes=["Character CNN on the normalized field value (docs/cnn-model.md); request score "
               "= highest field score (logit); options B and C as in seed_runs.py.",
               "Epoch chosen on validation only (train_model.choice_key); thresholds per seed on "
               "validation, methods request and distinct; 'main_method' is distinct (v4).",
               "Summary: mean, min, max, range and standard deviation (n - 1) over the seeds.",
               "srbh-2020 x-wad counts the X-WAD rows as attacks; modsec-logs gives only the "
               "requests with a logged body.",
               "detection_at_1pct_on_this_set sets a threshold on the test set: ranking only.",
               "Load model-<seed>.pt only with torch.load(weights_only=True)."],
        extra={"settings": s, "model_config": cfg,
               "training_args": {k: getattr(args, k) for k in
                                 ("epochs", "patience", "lr", "weight_decay", "warmup", "clip",
                                  "max_rows", "max_tokens", "amp", "limit")},
               "seeds": seeds, "cache": cache_info,
               "training": train_info, "seed_training": seed_info,
               "parameters": sum(p.numel() for p in models[0].model.parameters()),
               "environment": {"torch": torch.__version__, "cuda": torch.version.cuda,
                               "gpu": gpu, "python": platform.python_version()},
               "seconds": times, "memory": memory_info(), "summary": summ, "results": results})
    print(f"memory: {memory_info()}")
    for source in ["validation", "injected-test"] + sources:
        for variant, node in ([("", summ[source])] if source in ("validation", "injected-test")
                              else summ[source].items()):
            m = node.get(s["threshold_method"], {}).get("C", {})
            print(f"{source:15} {variant:12} C: detection {sr._span(m.get('detection'))}  "
                  f"false alarms {sr._span(m.get('false_alarms'))}")


if __name__ == "__main__":
    main()
