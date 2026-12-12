"""Derive flow thresholds on the 2018 validation split in raw score space.

The saved artifacts carry thresholds on isotonic-calibrated probabilities. Those
calibrators were fitted on 2018 and collapse on 2017, so this script recomputes
the operating point before calibration:

- rebuild the same 2018 validation split used during training
  (``val_frac`` and ``seed`` from the sweep);
- score the validation rows with the artifact's raw model, bypassing the
  calibrator;
- record the raw score at 1% benign FPR and at best F1.

The result is a JSON file consumed by ``scripts/run_fusion_eval.py`` with
``--score-space raw --thresholds-json ...``. No 2017 data is used.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.flowclassifier.config import load_config  # noqa: E402
from src.flowclassifier.cross_dataset import stratified_train_val_split  # noqa: E402
from src.flowclassifier.schema import prepare_features  # noqa: E402
from src.flowclassifier.train import (  # noqa: E402
    _best_f1_threshold,
    _json_default,
    _metrics_at,
    _threshold_for_fpr,
)
from src.flowclassifier.transfer import load_type_frame  # noqa: E402

ARTIFACTS = {
    "ddos": "runs/20261212-integration-scorers/ddos-dtree-dedup-pos1374/model.joblib",
    "dos": "runs/20261212-integration-scorers/dos-histgb-dedup-pos1840/model.joblib",
    "brute_force": "runs/20261212-integration-scorers/brute_force-gb-dedup-pos942/model.joblib",
    "botnet": "runs/20261212-integration-scorers/botnet-histgb-dedup-pos1431/model.joblib",
    "infiltration": "runs/20261212-integration-scorers/infiltration-histgb-dedup-pos147/model.joblib",
}


def raw_probabilities(model, frame: pd.DataFrame, sentinel: float) -> np.ndarray:
    X = prepare_features(frame, sentinel=sentinel)
    if hasattr(model, "predict_proba"):
        return model.predict_proba(X)[:, 1]
    return model.decision_function(X)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default=str(ROOT / "configs" / "transfer.yaml"))
    parser.add_argument("--val-frac", type=float, default=0.2)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--out", default="reports/fusion/thresholds-raw-2018.json")
    args = parser.parse_args()

    cfg = load_config(args.config)
    sentinel = float(cfg["model"].get("sentinel", -999.0))
    report: dict = {
        "seed": int(args.seed),
        "val_frac": float(args.val_frac),
        "score_space": "raw (pre-calibration)",
        "by_type": {},
    }

    for type_name, artifact_path in ARTIFACTS.items():
        start = time.time()
        artifact = joblib.load(artifact_path)
        frame = load_type_frame(cfg, type_name, dedup=True)
        _, val_frame = stratified_train_val_split(
            frame, val_frac=args.val_frac, seed=args.seed
        )
        del frame
        y_val = val_frame["binary_label"].to_numpy(dtype=np.int8)
        p_val = raw_probabilities(artifact["model"], val_frame, sentinel)
        del val_frame

        fpr_threshold = _threshold_for_fpr(y_val, p_val, 0.01)
        f1_threshold = _best_f1_threshold(y_val, p_val)
        report["by_type"][type_name] = {
            "artifact": artifact_path,
            "model": type(artifact["model"]).__name__,
            "val_rows": int(len(y_val)),
            "val_positives": int(y_val.sum()),
            "thresholds": {
                "fpr_0.01": float(fpr_threshold),
                "best_f1": float(f1_threshold),
            },
            "val_at_fpr_0.01": _metrics_at(y_val, p_val, float(fpr_threshold)),
            "val_at_best_f1": _metrics_at(y_val, p_val, float(f1_threshold)),
            "calibrated_thresholds": artifact.get("thresholds", {}),
            "seconds": round(time.time() - start, 1),
        }
        entry = report["by_type"][type_name]
        print(
            f"[raw-threshold] {type_name:<13} {entry['model']:<30} "
            f"fpr1%={fpr_threshold:.4g} bestF1={f1_threshold:.4g} "
            f"valFPR@1%={entry['val_at_fpr_0.01']['fpr']:.2%} "
            f"valR@1%={entry['val_at_fpr_0.01']['recall']:.2%} "
            f"({entry['seconds']:.0f}s)"
        )

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps(report, indent=2, default=_json_default) + "\n", encoding="utf-8"
    )
    print(f"[raw-threshold] wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
