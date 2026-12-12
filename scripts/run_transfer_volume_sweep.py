"""Controlled training-volume sweep for the 2018 -> 2017 transfer models.

This isolates the effect of source training volume from the class ratio:

- a fixed positive:negative ratio (default 1:3);
- positive budgets from 1k to 250k;
- three model families (Random Forest, HistGradientBoosting, Logistic);
- frozen 2018 thresholds plus target-fitted best-F1 and 1% FPR diagnostics;
- for brute force, a source-deduped arm and a no-dedup arm.

The source is the per-type 2018 cache built by ``transfer --build-source``.
The 2017 target is loaded once per arm and scored for every volume/model.

Examples:

    python scripts/run_transfer_volume_sweep.py
    python scripts/run_transfer_volume_sweep.py --types ddos --models rf histgb
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.preprocessing import MinMaxScaler

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.flowclassifier.config import load_config  # noqa: E402
from src.flowclassifier.cross_dataset import stratified_train_val_split  # noqa: E402
from src.flowclassifier.schema import prepare_features  # noqa: E402
from src.flowclassifier.train import (  # noqa: E402
    _apply_calibration,
    _best_f1_threshold,
    _json_default,
    _metrics_at,
    _threshold_for_fpr,
    _threshold_table,
)
from src.flowclassifier.transfer import (  # noqa: E402
    build_type_source,
    canonical_family,
    load_target,
    load_type_frame,
    sample_train_frame,
    source_cache_path,
)

DEFAULT_POSITIVES = {
    "brute_force": [1_000, 5_000, 25_000, 75_000],
    "dos": [1_000, 5_000, 25_000, 75_000, 250_000],
    "ddos": [1_000, 5_000, 25_000, 75_000, 250_000],
    "web": [100, 200, 350],
    "infiltration": [1_000, 5_000, 11_000],
    "botnet": [1_000, 5_000, 25_000, 75_000, 100_000],
}
KEY_FAMILY = {
    "brute_force": "ssh-patator",
    "dos": "dos hulk",
    "ddos": "ddos",
    "web": "web attack - brute force",
    "infiltration": "infiltration - portscan",
    "botnet": "botnet",
}


def _model_kwargs(cfg: dict[str, Any], seed: int) -> dict[str, Any]:
    model_cfg = cfg["model"]
    return {
        "n_estimators": int(model_cfg.get("n_estimators", 150)),
        "max_depth": model_cfg.get("max_depth"),
        "min_samples_leaf": int(model_cfg.get("min_samples_leaf", 50)),
        "max_leaf_nodes": model_cfg.get("max_leaf_nodes"),
        "max_features": model_cfg.get("max_features", "sqrt"),
        "class_weight": model_cfg.get("class_weight"),
        "bootstrap": bool(model_cfg.get("bootstrap", True)),
        "n_jobs": 1,
        "random_state": seed,
    }


def fit_model(
    kind: str,
    cfg: dict[str, Any],
    *,
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
    X_target: np.ndarray,
    seed: int,
) -> tuple[dict[str, Any], np.ndarray]:
    """Fit one model, calibrate it on validation and score the target."""
    if kind == "rf":
        model = RandomForestClassifier(**_model_kwargs(cfg, seed))
        model.fit(X_train, y_train)
        p_val_raw = model.predict_proba(X_val)[:, 1]
        p_target_raw = model.predict_proba(X_target)[:, 1]
    elif kind == "histgb":
        kwargs = dict(
            max_iter=200,
            learning_rate=0.1,
            max_leaf_nodes=31,
            min_samples_leaf=20,
            l2_regularization=0.0,
            early_stopping=False,
            random_state=seed,
        )
        try:
            model = HistGradientBoostingClassifier(class_weight="balanced", **kwargs)
        except TypeError:
            model = HistGradientBoostingClassifier(**kwargs)
        model.fit(X_train, y_train)
        p_val_raw = model.predict_proba(X_val)[:, 1]
        p_target_raw = model.predict_proba(X_target)[:, 1]
    elif kind == "logreg":
        scaler = MinMaxScaler().fit(X_train)
        model = LogisticRegression(
            max_iter=1000, class_weight="balanced", random_state=seed
        )
        model.fit(scaler.transform(X_train), y_train)
        p_val_raw = model.predict_proba(scaler.transform(X_val))[:, 1]
        p_target_raw = model.predict_proba(scaler.transform(X_target))[:, 1]
    else:
        raise ValueError(f"Unknown model kind: {kind}")

    rng = np.random.default_rng(seed)
    max_points = int(cfg.get("calibration", {}).get("max_points", 200_000))
    if len(p_val_raw) > max_points:
        idx = rng.choice(len(p_val_raw), size=max_points, replace=False)
        cal_y, cal_p = y_val[idx], p_val_raw[idx]
    else:
        cal_y, cal_p = y_val, p_val_raw
    calibrator = IsotonicRegression(out_of_bounds="clip", y_min=0.0, y_max=1.0)
    calibrator.fit(cal_p, cal_y)

    p_val = _apply_calibration(p_val_raw, calibrator)
    p_target = _apply_calibration(p_target_raw, calibrator)
    thresholds = _threshold_table(y_val, p_val, cfg.get("threshold", {}))
    return thresholds, p_target


def evaluate(
    y: np.ndarray,
    probabilities: np.ndarray,
    family: np.ndarray,
    families: set[str],
    thresholds: dict[str, Any],
) -> dict[str, Any]:
    benign = y == 0
    masks = {
        "matching_family": benign | np.isin(family, list(families)),
        "all_attacks": np.ones(len(y), dtype=bool),
    }
    views: dict[str, Any] = {}
    for name, mask in masks.items():
        yv = y[mask]
        pv = probabilities[mask]
        frozen = _metrics_at(yv, pv, float(thresholds["f1"]["threshold"]))
        fixed = _metrics_at(yv, pv, 0.5)
        oracle = None
        oracle_best_f1 = None
        if len(np.unique(yv)) == 2:
            oracle = _metrics_at(
                yv, pv, _threshold_for_fpr(yv, pv, 0.01)
            )
            oracle_best_f1 = _metrics_at(
                yv, pv, _best_f1_threshold(yv, pv)
            )
        views[name] = {
            "rows": int(mask.sum()),
            "attacks": int(yv.sum()),
            "at_frozen_f1": frozen,
            "at_fixed_0_5": fixed,
            "at_target_best_f1_oracle": oracle_best_f1,
            "at_target_fpr_1pct_oracle": oracle,
        }
    return views


def sample_fixed_ratio(
    train_frame: pd.DataFrame,
    *,
    positives: int,
    neg_ratio: int,
    seed: int,
) -> tuple[pd.DataFrame, int, int]:
    pos = train_frame[train_frame["binary_label"] == 1]
    neg = train_frame[train_frame["binary_label"] == 0]
    actual_pos = min(positives, len(pos))
    actual_neg = min(actual_pos * neg_ratio, len(neg))
    sampled = pd.concat(
        [
            pos.sample(n=actual_pos, random_state=seed),
            neg.sample(n=actual_neg, random_state=seed),
        ]
    )
    return sampled.sample(frac=1.0, random_state=seed).reset_index(drop=True), actual_pos, actual_neg


def _fmt(value: Any, digits: int = 4) -> str:
    if value is None:
        return "—"
    if isinstance(value, float) and np.isnan(value):
        return "—"
    if isinstance(value, float):
        return f"{value:.{digits}f}"
    return str(value)


def _pct(value: Any) -> str:
    if value is None:
        return "—"
    return f"{value:.2%}"


def write_report(results: list[dict[str, Any]], output: Path) -> None:
    lines = [
        "# Controlled training-volume sweep: 2018 → 2017",
        "",
        "Fixed positive:negative ratio; only the positive budget changes. Each",
        "model is calibrated on the same stratified 20% validation slice and",
        "scored on the full 2017 target. `frozen` is the 2018 best-F1 threshold;",
        "`target` rows are oracle diagnostics fitted on 2017 labels.",
        "",
    ]
    for type_name in sorted({row["type"] for row in results}):
        arms = sorted({row["arm"] for row in results if row["type"] == type_name})
        for arm in arms:
            subset = [
                row
                for row in results
                if row["type"] == type_name and row["arm"] == arm
            ]
            lines += [
                f"## {type_name} — {arm} source",
                "",
                "| Requested positives | Actual pos | Actual neg | Model | Match AUC "
                "| Match F1 (frozen) | Match recall | Match FPR | Match target best-F1 "
                "| Match target R @ 1% FPR | Key-family AUC | All AUC | All target "
                "best-F1 |",
                "|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
            ]
            for row in sorted(
                subset, key=lambda item: (item["positives"], item["model"])
            ):
                m = row["views"]["matching_family"]
                a = row["views"]["all_attacks"]
                frozen = m["at_frozen_f1"]
                best = m["at_target_best_f1_oracle"]
                oracle = m["at_target_fpr_1pct_oracle"]
                lines.append(
                    "| "
                    + " | ".join(
                        [
                            f"{row['positives']:,}",
                            f"{row['actual_positives']:,}",
                            f"{row['actual_negatives']:,}",
                            row["model"],
                            _fmt(m["at_frozen_f1"]["roc_auc"]),
                            _fmt(frozen["f1"], 3),
                            _fmt(frozen["recall"], 3),
                            _pct(frozen["fpr"]),
                            _fmt(best["f1"], 3) if best else "—",
                            _fmt(oracle["recall"], 3) if oracle else "—",
                            _fmt(row["key_family_auc"]),
                            _fmt(a["at_frozen_f1"]["roc_auc"]),
                            _fmt(
                                a["at_target_best_f1_oracle"]["f1"], 3
                            )
                            if a["at_target_best_f1_oracle"]
                            else "—",
                        ]
                    )
                    + " |"
                )
            lines.append("")

    lines += [
        "## How to read this",
        "",
        "- Compare rows within one type/arm across the positive budget. A falling",
        "  AUC as volume grows is source overfitting.",
        "- `frozen` uses the 2018 validation threshold unchanged. `target` columns",
        "  are oracle diagnostics that separate ranking from threshold transport.",
        "- The no-dedup arm intentionally keeps exact source duplicates. The 2017",
        "  target still anti-joins all source hashes, so no target row is in train.",
        "- The key-family AUC uses the largest matching 2017 family: `ssh-patator`",
        "  for brute force, `dos hulk` for DoS, `ddos`, `web attack - brute force`,",
        "  `infiltration - portscan` and `botnet`.",
        "",
    ]
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[sweep] wrote {output}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default=str(ROOT / "configs" / "transfer.yaml"))
    parser.add_argument(
        "--types",
        nargs="+",
        default=["brute_force", "dos", "ddos", "web", "infiltration", "botnet"],
    )
    parser.add_argument("--models", nargs="+", default=["rf", "histgb", "logreg"])
    parser.add_argument("--positives", type=int, nargs="+", default=None)
    parser.add_argument("--neg-ratio", type=int, default=3)
    parser.add_argument("--val-frac", type=float, default=0.2)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--json", default="experiments/transfer-volume-sweep/volume_sweep.json"
    )
    parser.add_argument(
        "--report", default="reports/transfer-by-attack-type/volume-sweep.md"
    )
    args = parser.parse_args()

    cfg = load_config(args.config)
    types = list(args.types)
    models = list(args.models)
    results: list[dict[str, Any]] = []
    start = time.time()

    for type_name in types:
        families = {
            canonical_family(value)
            for value in cfg["transfer"]["types"][type_name]["families"]
        }
        positives_list = (
            list(args.positives)
            if args.positives
            else DEFAULT_POSITIVES.get(type_name, [1_000, 5_000, 25_000, 75_000])
        )
        arms = ["dedup", "raw"] if type_name == "brute_force" else ["dedup"]
        for arm in arms:
            dedup = arm == "dedup"
            cache = source_cache_path(cfg, type_name, dedup=dedup)
            if not cache.exists():
                build_type_source(cfg, type_name, dedup=dedup)
            frame = load_type_frame(cfg, type_name, dedup=dedup)
            train_frame, val_frame = stratified_train_val_split(
                frame, val_frac=args.val_frac, seed=args.seed
            )
            del frame
            print(
                f"[sweep] {type_name}/{arm}: source train={len(train_frame):,} "
                f"val={len(val_frame):,} positives={int(train_frame['binary_label'].sum()):,}"
            )
            X_val = prepare_features(
                val_frame, sentinel=float(cfg["model"].get("sentinel", -999.0))
            )
            y_val = val_frame["binary_label"].to_numpy(dtype=np.int8)

            target, target_report = load_target(
                cfg, type_name, cache_path=cache
            )
            X_target = prepare_features(
                target, sentinel=float(cfg["model"].get("sentinel", -999.0))
            )
            y_target = target["binary_label"].to_numpy(dtype=np.int8)
            family = target["family"].to_numpy()
            key_family = KEY_FAMILY.get(type_name)
            key_mask = (
                (y_target == 0) | (family == key_family)
                if key_family
                else np.ones(len(y_target), dtype=bool)
            )

            for positives in positives_list:
                sample, actual_pos, actual_neg = sample_fixed_ratio(
                    train_frame,
                    positives=positives,
                    neg_ratio=args.neg_ratio,
                    seed=args.seed,
                )
                X_train = prepare_features(
                    sample, sentinel=float(cfg["model"].get("sentinel", -999.0))
                )
                y_train = sample["binary_label"].to_numpy(dtype=np.int8)
                for kind in models:
                    fit_start = time.time()
                    thresholds, probabilities = fit_model(
                        kind,
                        cfg,
                        X_train=X_train,
                        y_train=y_train,
                        X_val=X_val,
                        y_val=y_val,
                        X_target=X_target,
                        seed=args.seed,
                    )
                    views = evaluate(
                        y_target, probabilities, family, families, thresholds
                    )
                    key_auc = (
                        float(roc_auc_score(y_target[key_mask], probabilities[key_mask]))
                        if len(np.unique(y_target[key_mask])) == 2
                        else None
                    )
                    result = {
                        "type": type_name,
                        "arm": arm,
                        "model": kind,
                        "positives": int(positives),
                        "actual_positives": int(actual_pos),
                        "actual_negatives": int(actual_neg),
                        "neg_ratio": int(args.neg_ratio),
                        "threshold": float(thresholds["f1"]["threshold"]),
                        "target": target_report,
                        "key_family": key_family,
                        "key_family_auc": key_auc,
                        "views": views,
                        "seconds": round(time.time() - fit_start, 1),
                    }
                    results.append(result)
                    matching = views["matching_family"]["at_frozen_f1"]
                    key_text = f"{key_auc:.4f}" if key_auc is not None else "—"
                    print(
                        f"[sweep] {type_name}/{arm} pos={actual_pos:,} "
                        f"{kind}: matchAUC={matching['roc_auc']:.4f} "
                        f"keyAUC={key_text} "
                        f"allAUC={views['all_attacks']['at_frozen_f1']['roc_auc']:.4f} "
                        f"({result['seconds']:.0f}s)"
                    )
                del X_train, sample
            del train_frame, val_frame, X_val, target, X_target
            print(
                f"[sweep] {type_name}/{arm}: target rows={len(y_target):,} "
                f"removed={target_report['removed_rows']:,}"
            )

    payload = {
        "config": {
            "types": types,
            "models": models,
            "neg_ratio": int(args.neg_ratio),
            "val_frac": float(args.val_frac),
            "seed": int(args.seed),
        },
        "results": results,
    }
    json_path = Path(args.json)
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(
        json.dumps(payload, indent=2, default=_json_default) + "\n",
        encoding="utf-8",
    )
    print(f"[sweep] wrote {json_path}")
    write_report(results, Path(args.report))
    print(f"[sweep] done in {time.time() - start:.0f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
