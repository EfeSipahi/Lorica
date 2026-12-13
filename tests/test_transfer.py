"""Tests for the per-attack-type 2018 -> 2017 transfer experiment."""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd

from src.flowclassifier.schema import FEATURE_COLUMNS, RAW_FEATURES
from src.flowclassifier.transfer import (
    build_type_source,
    canonical_family,
    load_target,
    run_transfer,
    sample_train_frame,
)


def _config(tmp_path):
    return {
        "_root": str(tmp_path),
        "seed": 42,
        "paths": {
            "raw": str(tmp_path / "raw"),
            "processed": str(tmp_path / "processed"),
            "runs": str(tmp_path / "runs"),
        },
        "datasets": {
            "cic-ids-2018": {
                "enabled": True,
                "glob": str(tmp_path / "raw" / "*.csv"),
                "timestamp_format": None,
            }
        },
        "transfer": {
            "source_dataset": "cic-ids-2018",
            "target_dataset": "cic-ids-2017",
            "target_parquet": str(tmp_path / "target.parquet"),
            "source_dir": str(tmp_path / "processed" / "source"),
            "report_path": str(tmp_path / "report.md"),
            "val_frac": 0.2,
            "max_train_rows": 1_000_000,
            "max_positive_rows": 250_000,
            "types": {
                "dos": {
                    "files": [str(tmp_path / "raw" / "DoS-*.csv")],
                    "families": ["dos hulk"],
                }
            },
        },
        "model": {
            "type": "random_forest",
            "n_estimators": 3,
            "max_depth": 3,
            "min_samples_leaf": 1,
            "max_leaf_nodes": 32,
            "max_features": "sqrt",
            "class_weight": "balanced_subsample",
            "bootstrap": True,
            "n_jobs": 1,
            "random_state": 42,
            "sentinel": -999.0,
        },
        "calibration": {"method": "isotonic", "max_points": 10_000},
        "threshold": {"primary": "f1", "fixed": 0.5},
        "evaluation": {"fpr_targets": [0.01, 0.001]},
        "duckdb": {"memory_limit": "1GB", "threads": 1},
    }


def _raw_frame(rows: int = 46) -> pd.DataFrame:
    data = {column: np.zeros(rows, dtype=float) for column in RAW_FEATURES}
    data["Protocol"] = np.full(rows, 6.0)
    data["Flow ID"] = [f"10.0.0.1-10.0.0.2-{1000 + i}-80-6" for i in range(rows)]
    data["Timestamp"] = pd.date_range("2018-02-15 10:00:00", periods=rows, freq="s")
    labels = (
        ["BENIGN"] * 20
        + ["DoS Hulk"] * 21
        + ["FTP-BruteForce - Attempted"] * 5
    )
    data["Label"] = labels
    frame = pd.DataFrame(data)
    # Make every row a distinct feature vector except the deliberate duplicate.
    for i in range(rows):
        frame.loc[i, "Flow Duration"] = float(1000 + i)
        frame.loc[i, "Total Fwd Packet"] = float(1 + i)
    # Exact duplicate of the first DoS Hulk row (index 20) at index 40.
    frame.loc[40, :] = frame.loc[20, :]
    frame.loc[40, "Flow ID"] = "duplicate-flow-id"
    return frame


def _target_frame() -> pd.DataFrame:
    rows = 60
    data = {column: np.zeros(rows, dtype=float) for column in FEATURE_COLUMNS}
    data["Flow Duration"] = np.arange(rows, dtype=float) * 10.0
    data["Total Fwd Packet"] = np.arange(rows, dtype=float) + 1.0
    frame = pd.DataFrame(data)
    frame["binary_label"] = np.array([0] * 30 + [1] * 30, dtype="int8")
    frame["original_label"] = ["BENIGN"] * 30 + ["DoS Hulk"] * 30
    frame["date"] = pd.Timestamp("2017-07-05")
    frame["split_day"] = "test"
    frame["source_file"] = "DoS-Wednesday.csv"
    frame["dataset"] = "cic-ids-2017"
    return frame


def test_canonical_family_normalises_attempted_and_case():
    assert canonical_family("DoS Hulk - Attempted") == "dos hulk"
    assert canonical_family("  FTP-BruteForce - Attempted ") == "ftp-bruteforce"
    assert canonical_family("Web Attack - SQL Injection") == "web attack - sql injection"
    assert canonical_family("BENIGN") == "benign"


def test_sample_train_frame_caps_positives_and_total():
    frame = pd.DataFrame(
        {
            "binary_label": np.array([1] * 100 + [0] * 900, dtype="int8"),
            "feature": np.arange(1000),
        }
    )
    sampled = sample_train_frame(
        frame, max_train_rows=200, max_positive_rows=50, seed=7
    )
    assert len(sampled) == 200
    assert int(sampled["binary_label"].sum()) == 50

    unlimited = sample_train_frame(
        frame, max_train_rows=0, max_positive_rows=0, seed=7
    )
    assert len(unlimited) == 1000


def test_build_type_source_filters_other_families_and_dedups(tmp_path):
    raw_dir = tmp_path / "raw"
    raw_dir.mkdir()
    _raw_frame().to_csv(raw_dir / "DoS-15-02-2018.csv", index=False)
    cfg = _config(tmp_path)

    report = build_type_source(cfg, "dos", force=True)
    assert report["rows"] == 40  # 20 benign + 20 target attacks; FTP rows dropped
    assert report["attacks"] == 20
    assert report["benign"] == 20

    cache = pd.read_parquet(report["cache"])
    labels = set(cache["original_label"].astype(str))
    assert "FTP-BruteForce - Attempted" not in labels
    assert "DoS Hulk" in labels
    assert cache["row_hash"].is_unique


def test_build_type_source_raw_keeps_duplicates(tmp_path):
    raw_dir = tmp_path / "raw"
    raw_dir.mkdir()
    _raw_frame().to_csv(raw_dir / "DoS-15-02-2018.csv", index=False)
    cfg = _config(tmp_path)

    report = build_type_source(cfg, "dos", force=True, dedup=False)
    # 20 benign + 21 target rows (the deliberate duplicate is retained)
    assert report["rows"] == 41
    assert report["attacks"] == 21
    assert report["benign"] == 20
    assert report["cache"].endswith("dos_raw.parquet")

    cache = pd.read_parquet(report["cache"])
    assert not cache["row_hash"].is_unique


def test_load_target_removes_shared_feature_hashes(tmp_path):
    raw_dir = tmp_path / "raw"
    raw_dir.mkdir()
    _raw_frame().to_csv(raw_dir / "DoS-15-02-2018.csv", index=False)
    cfg = _config(tmp_path)
    build_type_source(cfg, "dos", force=True)

    target = _target_frame()
    # Give one target row exactly the features of a cached source row.
    source_path = Path(cfg["transfer"]["source_dir"]) / "dos.parquet"
    source = pd.read_parquet(source_path)
    for column in FEATURE_COLUMNS:
        target.loc[0, column] = source.loc[0, column]
    target.to_parquet(cfg["transfer"]["target_parquet"], index=False)

    frame, report = load_target(cfg, "dos")
    assert report["removed_rows"] == 1
    assert len(frame) == len(target) - 1
    assert "family" in frame.columns
    assert set(frame["family"]) == {"benign", "dos hulk"}


def test_run_transfer_end_to_end(tmp_path):
    raw_dir = tmp_path / "raw"
    raw_dir.mkdir()
    _raw_frame().to_csv(raw_dir / "DoS-15-02-2018.csv", index=False)
    cfg = _config(tmp_path)
    build_type_source(cfg, "dos", force=True)

    target = _target_frame()
    target.to_parquet(cfg["transfer"]["target_parquet"], index=False)

    result = run_transfer(
        cfg,
        "dos",
        trees=3,
        max_train_rows=30,
        max_positive_rows=10,
        val_frac=0.25,
        seed=7,
    )
    run_dir = Path(result["run_dir"])
    for name in (
        "model.joblib",
        "transfer.json",
        "metrics.json",
        "per_group.json",
        "thresholds.json",
        "feature_importance.csv",
        "roc_curve.png",
        "run.json",
    ):
        assert (run_dir / name).exists()
    payload = json.loads((run_dir / "transfer.json").read_text(encoding="utf-8"))
    assert payload["threshold"] == payload["thresholds"]["f1"]["threshold"]
    assert payload["views"]["matching_family"]["at_frozen_f1"]["rows"] > 0
    assert payload["views"]["cross_family"]
