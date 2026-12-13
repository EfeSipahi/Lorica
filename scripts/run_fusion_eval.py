"""Score a paired CIC-IDS2017 flow + HTTP dataset with the fusion model.

Inputs are the outputs of ``scripts/build_cic2017_fusion.py``:
``flows.jsonl.gz`` and ``requests.jsonl.gz``.

Flow side: one or more ``--flow-model`` artifacts are scored on the CICFlowMeter
feature row. The ensemble probability is the maximum across models and the
ensemble alarm is the union of each model's own threshold alarm.

Text side: the EFE adapter scores the HTTP request fields. The request label is
``margin > threshold`` using the threshold stored in the EFE bundle. A
probability is only produced when a calibrator is available: an EFE bundle
calibrator, ``--val-scores``/``--calibrator``, other 2017 days
(``--calib-pair-dirs``), or grouped cross-fitting inside the evaluation day
(``--calib-self-folds``).

Calibration of the text model only uses HTTP-layer attack labels. CIC labels
network attacks (DDoS, DoS, botnet) as attack on every request inside the flow;
feeding those to an HTTP value model as "malicious requests" is wrong and
inverts the calibration.

Fusion: noisy-OR of the ensemble flow probability and the calibrated text
probability, plus an uncalibrated OR-of-alarms view.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import math
import sys
import time
from pathlib import Path
from typing import Any, Iterable, Sequence

import numpy as np
import pandas as pd
import joblib
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    precision_recall_curve,
    roc_auc_score,
)

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.flowclassifier.predict import FlowScorer  # noqa: E402
from src.flowclassifier.schema import prepare_features  # noqa: E402
from src.fusion.text_scorer import EFETextScorer, _efe, fit_isotonic  # noqa: E402
from src.fusion.lorica_text import MODES as TEXT_MODES, RULE_MARGIN, LoricaTextScorer  # noqa: E402

BENIGN = "BENIGN"


def read_jsonl_gz(path: Path) -> list[dict[str, Any]]:
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def metrics_at(y: np.ndarray, p: np.ndarray, threshold: float) -> dict[str, Any]:
    """Probability metrics; AUC fields are None for a single-class target."""
    predicted = (p >= threshold).astype(np.int8)
    result = binary_metrics(y, predicted)
    result["threshold"] = float(threshold)
    if len(np.unique(y)) < 2:
        result["roc_auc"] = None
        result["pr_auc"] = None
    else:
        result["roc_auc"] = float(roc_auc_score(y, p))
        result["pr_auc"] = float(average_precision_score(y, p))
    return result


def binary_metrics(y: np.ndarray, predicted: np.ndarray) -> dict[str, Any]:
    tn, fp, fn, tp = confusion_matrix(y, predicted, labels=[0, 1]).ravel()
    precision = tp / max(tp + fp, 1)
    recall = tp / max(tp + fn, 1)
    f1 = 2 * precision * recall / max(precision + recall, 1e-12)
    return {
        "rows": int(len(y)),
        "positives": int(y.sum()),
        "negatives": int(len(y) - y.sum()),
        "tp": int(tp),
        "fp": int(fp),
        "tn": int(tn),
        "fn": int(fn),
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1),
        "fpr": float(fp / max(fp + tn, 1)),
    }


def best_f1(y: np.ndarray, p: np.ndarray) -> dict[str, Any]:
    if len(np.unique(y)) < 2:
        return metrics_at(y, p, 0.5)
    precision, recall, thresholds = precision_recall_curve(y, p)
    f1 = 2 * precision * recall / np.maximum(precision + recall, 1e-12)
    index = int(np.nanargmax(f1[:-1])) if len(thresholds) else 0
    threshold = float(thresholds[index]) if len(thresholds) else 0.5
    return metrics_at(y, p, threshold)


def auc_or_none(y: np.ndarray, p: np.ndarray) -> float | None:
    if len(np.unique(y)) < 2:
        return None
    return float(roc_auc_score(y, p))


def resolve_flow_threshold(scorer: FlowScorer, source: str) -> float:
    if source == "default":
        return float(scorer.threshold)
    key = "fpr_0.01" if source == "val-fpr-1pct" else "f1"
    block = scorer.thresholds.get(key)
    if not block:
        return float(scorer.threshold)
    return float(block["threshold"])


def request_margins(
    text_scorer: EFETextScorer,
    requests: Sequence[dict[str, Any]],
    *,
    batch: int,
    label: str,
) -> dict[str, float | None]:
    """Score requests in batches and return ``sample_id -> margin``."""
    _, tm, Splitter = _efe()
    splitter = Splitter()
    transform = text_scorer._transform()
    option = text_scorer.header_option
    settings = text_scorer.settings
    margins: dict[str, float | None] = {}
    start_time = time.time()
    for start in range(0, len(requests), batch):
        chunk = requests[start : start + batch]
        field_lists: list[list[list[str]]] = []
        ids: list[str] = []
        for request in chunk:
            prepared = dict(request)
            prepared.setdefault("label", 0)
            prepared.setdefault("meta", {})
            prepared.setdefault("group", None)
            fields = splitter.split(prepared)
            field_lists.append(
                [[field["location"], field["name"], field["value"]] for field in fields]
            )
            ids.append(request["sample_id"])
        if hasattr(text_scorer, "batch_margins"):
            values = text_scorer.batch_margins(field_lists)
        else:
            best, _, _ = tm.score_requests(
                text_scorer.model,
                transform,
                field_lists,
                settings["min_chars"],
                decode_base64=settings["decode_base64"],
                version=settings["norm_version"],
            )
            values = best[option]
        for sample_id, value in zip(ids, values):
            value = float(value)
            margins[sample_id] = value if math.isfinite(value) else None
        if start and start % (batch * 10) == 0:
            print(f"[fusion] {label}: {start:,}/{len(requests):,} requests")
    print(
        f"[fusion] {label}: scored {len(requests):,} requests "
        f"in {time.time() - start_time:.1f}s"
    )
    return margins


def cached_margins(
    pair_dir: Path,
    text_scorer: EFETextScorer,
    cache_dir: Path | None,
) -> dict[str, float | None]:
    """Margins for a paired day, cached because scoring is the slow step."""
    cache_path = None
    meta = {
        "model": str(text_scorer.model_path),
        "threshold": float(text_scorer.threshold),
        "header_option": text_scorer.header_option,
        "settings": text_scorer.settings,
    }
    if cache_dir is not None:
        cache_path = cache_dir / f"{pair_dir.name}__{text_scorer.header_option}.jsonl.gz"
        if cache_path.exists():
            with gzip.open(cache_path, "rt", encoding="utf-8") as handle:
                first = json.loads(handle.readline())
                if first.get("_meta") == meta:
                    margins = {}
                    for line in handle:
                        record = json.loads(line)
                        margins[record["sample_id"]] = record["margin"]
                    print(f"[fusion] cache hit: {cache_path}")
                    return margins
                print(f"[fusion] cache metadata mismatch, rescoring {pair_dir.name}")
    requests = read_jsonl_gz(pair_dir / "requests.jsonl.gz")
    margins = request_margins(
        text_scorer, requests, batch=5000, label=pair_dir.name
    )
    if cache_path is not None:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        with gzip.open(cache_path, "wt", encoding="utf-8") as handle:
            handle.write(json.dumps({"_meta": meta}) + "\n")
            for sample_id, margin in margins.items():
                handle.write(
                    json.dumps({"sample_id": sample_id, "margin": margin}) + "\n"
                )
        print(f"[fusion] cached margins: {cache_path}")
    return margins


def calibration_label(label_name: str, positive_prefixes: Sequence[str]) -> int | None:
    """1 for an HTTP-layer attack, 0 for benign, None for anything else."""
    if label_name == BENIGN:
        return 0
    if any(label_name.startswith(prefix) for prefix in positive_prefixes):
        return 1
    return None


def calibration_samples(
    pair_dir: Path,
    text_scorer: EFETextScorer,
    cache_dir: Path | None,
    positive_prefixes: Sequence[str],
) -> tuple[list[float], list[int], dict[str, Any]]:
    requests = read_jsonl_gz(pair_dir / "requests.jsonl.gz")
    margins = cached_margins(pair_dir, text_scorer, cache_dir)
    scores: list[float] = []
    labels: list[int] = []
    skipped = 0
    for request in requests:
        margin = margins.get(request["sample_id"])
        name = str(request.get("label_name") or "")
        target = calibration_label(name, positive_prefixes)
        if target is None or margin is None:
            skipped += 1
            continue
        scores.append(float(margin))
        labels.append(int(target))
    info = {
        "requests": len(requests),
        "used": len(scores),
        "positives": int(sum(labels)),
        "negatives": int(len(labels) - sum(labels)),
        "skipped": skipped,
    }
    return scores, labels, info


def fit_from_days(
    pair_dirs: Iterable[str],
    text_scorer: EFETextScorer,
    cache_dir: Path | None,
    positive_prefixes: Sequence[str],
) -> tuple[Any, dict[str, Any]]:
    scores: list[float] = []
    labels: list[int] = []
    used: dict[str, Any] = {}
    for pair_dir in pair_dirs:
        path = Path(pair_dir)
        day_scores, day_labels, info = calibration_samples(
            path, text_scorer, cache_dir, positive_prefixes
        )
        scores += day_scores
        labels += day_labels
        used[path.name] = info
    return fit_isotonic(scores, labels), {"days": used, "source": "2017 other days"}


def fit_grouped_folds(
    pair_dir: Path,
    text_scorer: EFETextScorer,
    cache_dir: Path | None,
    positive_prefixes: Sequence[str],
    folds: int,
) -> tuple[list[Any], dict[str, int], dict[str, Any]]:
    """Cross-fit inside one day, grouped by flow so requests of a flow stay together."""
    requests = read_jsonl_gz(pair_dir / "requests.jsonl.gz")
    margins = cached_margins(pair_dir, text_scorer, cache_dir)
    fold_of: dict[str, int] = {}
    samples: list[tuple[int, float, int]] = []
    for request in requests:
        flow_id = str(request.get("meta", {}).get("flow_id") or request["sample_id"])
        fold = int(hashlib.sha256(flow_id.encode()).hexdigest()[:8], 16) % folds
        fold_of[request["sample_id"]] = fold
        margin = margins.get(request["sample_id"])
        target = calibration_label(
            str(request.get("label_name") or ""), positive_prefixes
        )
        if margin is None or target is None:
            continue
        samples.append((fold, float(margin), int(target)))
    calibrators = []
    for fold in range(folds):
        scores = [score for f, score, _ in samples if f != fold]
        labels = [label for f, _, label in samples if f != fold]
        calibrators.append(fit_isotonic(scores, labels))
    info = {
        "source": f"{folds}-fold grouped cross-fit inside day",
        "requests": len(requests),
        "used": len(samples),
        "positives": int(sum(label for _, _, label in samples)),
        "negatives": int(sum(1 - label for _, _, label in samples)),
        "folds": folds,
    }
    return calibrators, fold_of, info


def calibrate(calibrator: Any, margin: float | None) -> float:
    if margin is None or calibrator is None:
        return 0.0
    return float(np.clip(calibrator.predict([margin])[0], 0.0, 1.0))


def alarm_rates_by_label(
    flows: Sequence[dict[str, Any]],
    alarm: np.ndarray,
) -> dict[str, dict[str, Any]]:
    table: dict[str, dict[str, Any]] = {}
    for flow, flag in zip(flows, alarm):
        name = str(flow.get("label_name") or "unknown")
        entry = table.setdefault(name, {"flows": 0, "alarms": 0})
        entry["flows"] += 1
        entry["alarms"] += int(bool(flag))
    for entry in table.values():
        entry["rate"] = entry["alarms"] / max(entry["flows"], 1)
    return dict(sorted(table.items(), key=lambda item: -item[1]["flows"]))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pair-dir", required=True)
    parser.add_argument(
        "--flow-model",
        nargs="+",
        required=True,
        help="One or more FlowScorer artifacts; the ensemble takes the maximum",
    )
    parser.add_argument(
        "--flow-threshold-source",
        default="val-f1",
        choices=["val-fpr-1pct", "val-f1", "default"],
        help="Per-model threshold used for the union alarm",
    )
    parser.add_argument(
        "--score-space",
        default="calibrated",
        choices=["calibrated", "raw"],
        help="Flow score space: isotonic-calibrated probability or raw model score",
    )
    parser.add_argument(
        "--raw-threshold",
        type=float,
        default=0.5,
        help="Threshold applied to raw flow scores when --score-space raw",
    )
    parser.add_argument(
        "--flow-thresholds",
        default=None,
        help="JSON mapping artifact type to a raw threshold",
    )
    parser.add_argument(
        "--aggregate-k",
        type=int,
        default=0,
        help="Keep an alarm only if its source has at least k alarms in the window",
    )
    parser.add_argument(
        "--aggregate-window",
        type=int,
        default=60,
        help="Aggregation window in seconds",
    )
    parser.add_argument(
        "--aggregate-types",
        nargs="+",
        default=None,
        help="Only aggregate these artifact types (default: all)",
    )
    parser.add_argument("--text-model", default=None)
    parser.add_argument("--val-scores", default=None)
    parser.add_argument("--calibrator", default=None)
    parser.add_argument(
        "--calib-pair-dirs",
        nargs="+",
        default=None,
        help="Other days used to fit the text isotonic calibration",
    )
    parser.add_argument(
        "--calib-self-folds",
        type=int,
        default=0,
        help="Grouped cross-fitting folds inside the evaluation day",
    )
    parser.add_argument(
        "--calib-positive-prefixes",
        nargs="+",
        default=["Web Attack"],
        help="Request label-name prefixes treated as HTTP-layer attacks",
    )
    parser.add_argument(
        "--margin-cache-dir",
        default="data/processed/fusion/_text-margins",
    )
    parser.add_argument("--header-option", default="C")
    parser.add_argument(
        "--text-mode",
        choices=TEXT_MODES,
        default="v6",
        help="HTTP text side: v6 alone, v6 + EFE rules, or the joint model + rules "
        "(src/fusion/lorica_text.py)",
    )
    parser.add_argument("--seed", type=int, default=2026)
    parser.add_argument("--dataset-parquet", default=None)
    parser.add_argument("--dataset", default="cic-ids-2017")
    parser.add_argument(
        "--split-column",
        default="split_time",
        choices=["split_time", "split_day"],
        help="Split column in dataset.parquet; use split_day for the rf_day model",
    )
    parser.add_argument(
        "--split",
        default=None,
        choices=["train", "val", "test"],
        help="Keep only flows in this split of the flow model's training data",
    )
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    pair_dir = Path(args.pair_dir)
    cache_dir = Path(args.margin_cache_dir) if args.margin_cache_dir else None
    flows = read_jsonl_gz(pair_dir / "flows.jsonl.gz")
    requests = read_jsonl_gz(pair_dir / "requests.jsonl.gz")
    if not flows:
        raise SystemExit(f"No flows in {pair_dir}")

    if args.dataset_parquet and args.split:
        parquet = pd.read_parquet(
            args.dataset_parquet,
            columns=["dataset", "flow_id", "timestamp", args.split_column],
        )
        parquet = parquet[parquet["dataset"] == args.dataset].copy()
        parquet["timestamp"] = pd.to_datetime(parquet["timestamp"])
        parquet = parquet.drop_duplicates(["flow_id", "timestamp"])
        meta = pd.DataFrame(
            [
                {
                    "flow_id": flow["flow_id"],
                    "timestamp": pd.to_datetime(flow["timestamp"]),
                }
                for flow in flows
            ]
        )
        merged = meta.merge(parquet, on=["flow_id", "timestamp"], how="left")
        keep = merged[args.split_column].eq(args.split).to_numpy()
        print(
            f"[fusion] split {args.split_column}={args.split}: "
            f"{int(keep.sum()):,}/{len(keep):,} flows kept"
        )
        flows = [flow for flow, flag in zip(flows, keep) if flag]
        if not flows:
            raise SystemExit("No flows survived the split filter")
        kept_ids = {flow["flow_id"] for flow in flows}
        requests = [
            request
            for request in requests
            if request.get("meta", {}).get("flow_id") in kept_ids
        ]
        if not requests:
            raise SystemExit("No HTTP requests survived the split filter")

    flow_frame = pd.DataFrame(
        [
            {**flow["features"], "flow_id": flow["flow_id"], "label": flow["label"]}
            for flow in flows
        ]
    )
    labels = flow_frame["label"].to_numpy(dtype=np.int8)
    available = labels >= 0
    y = labels[available]

    scorer_rows: list[dict[str, Any]] = []
    probability_columns: list[np.ndarray] = []
    alarm_columns: list[np.ndarray] = []
    raw_matrix = None
    thresholds_map: dict[str, float] = {}
    if args.flow_thresholds:
        thresholds_map = json.loads(
            Path(args.flow_thresholds).read_text(encoding="utf-8-sig")
        )
    sources = None
    buckets = None
    if args.aggregate_k > 0:
        timestamps = pd.to_datetime(
            [flow["timestamp"] for flow in flows], format="mixed"
        )
        sources = np.asarray(
            [str(flow["flow_id"]).split("-")[0] for flow in flows]
        )
        buckets = timestamps.floor(f"{args.aggregate_window}s").astype(str)
    for path in args.flow_model:
        if args.score_space == "raw":
            artifact = joblib.load(path)
            model = artifact["model"]
            version = artifact.get("model_version", Path(path).parent.name)
            if raw_matrix is None:
                raw_matrix = prepare_features(
                    flow_frame,
                    sentinel=float(artifact.get("sentinel", -999.0)),
                )
            if not hasattr(model, "predict_proba"):
                raise SystemExit(f"Artifact {path} has no predict_proba")
            p = model.predict_proba(raw_matrix)[:, 1].astype(np.float64)
            artifact_type = str(artifact.get("type") or "")
            threshold = float(
                thresholds_map.get(artifact_type, args.raw_threshold)
            )
            threshold_source = "raw-json" if thresholds_map else "raw"
        else:
            scorer = FlowScorer(path)
            scored = scorer.score_frame(flow_frame)
            p = scored["attack_probability"].to_numpy(dtype=np.float64)
            version = scorer.model_version
            threshold = resolve_flow_threshold(scorer, args.flow_threshold_source)
            threshold_source = args.flow_threshold_source
            artifact_type = str(joblib.load(path).get("type") or "")
        alarm = (p >= threshold).astype(np.int8)
        if args.aggregate_k > 0 and (
            args.aggregate_types is None
            or artifact_type in args.aggregate_types
        ):
            counts = (
                pd.DataFrame(
                    {"source": sources, "bucket": buckets, "alarm": alarm}
                )
                .groupby(["source", "bucket"])["alarm"]
                .transform("sum")
                .to_numpy()
            )
            alarm = (
                (alarm == 1) & (counts >= args.aggregate_k)
            ).astype(np.int8)
        scorer_rows.append(
            {
                "model": version,
                "path": str(path),
                "threshold": threshold,
                "threshold_source": threshold_source,
                "score_space": args.score_space,
                "alarm_rate": float(alarm.mean()),
                "alarms": int(alarm.sum()),
                "roc_auc": auc_or_none(y, p[available]),
            }
        )
        probability_columns.append(p)
        alarm_columns.append(alarm)
    p_flow = np.max(np.vstack(probability_columns), axis=0)
    alarm_union = (np.sum(np.vstack(alarm_columns), axis=0) > 0).astype(np.int8)

    aggregation = None
    if args.aggregate_k > 0:
        aggregation = {
            "k": int(args.aggregate_k),
            "window_seconds": int(args.aggregate_window),
            "types": list(args.aggregate_types) if args.aggregate_types else "all",
        }

    text_scorer = None
    request_probability: dict[str, float] = {}
    request_margin: dict[str, float | None] = {}
    calibration_info: dict[str, Any] | None = None
    if args.text_model:
        text_scorer = LoricaTextScorer(
            args.text_model,
            mode=args.text_mode,
            header_option=args.header_option,
            seed=args.seed,
            val_scores_path=args.val_scores,
            calibrator_path=args.calibrator,
        )
        request_margin = cached_margins(pair_dir, text_scorer, cache_dir)
        if text_scorer.calibrator is not None:
            for sample_id, margin in request_margin.items():
                request_probability[sample_id] = calibrate(
                    text_scorer.calibrator, margin
                )
            calibration_info = {"source": "efe-bundle"}
        elif args.calib_self_folds:
            calibrators, fold_of, calibration_info = fit_grouped_folds(
                pair_dir,
                text_scorer,
                cache_dir,
                args.calib_positive_prefixes,
                args.calib_self_folds,
            )
            for sample_id, margin in request_margin.items():
                request_probability[sample_id] = calibrate(
                    calibrators[fold_of[sample_id]], margin
                )
        elif args.calib_pair_dirs:
            calibrator, calibration_info = fit_from_days(
                args.calib_pair_dirs,
                text_scorer,
                cache_dir,
                args.calib_positive_prefixes,
            )
            for sample_id, margin in request_margin.items():
                request_probability[sample_id] = calibrate(calibrator, margin)

    flow_margin: list[float | None] = []
    flow_text_probability: list[float] = []
    flow_text_fixed_alarm: list[int] = []
    for flow in flows:
        ids = flow.get("request_ids") or []
        margins = [
            request_margin[sample_id]
            for sample_id in ids
            if sample_id in request_margin
        ]
        margins = [value for value in margins if value is not None]
        flow_margin.append(max(margins) if margins else None)
        probabilities = [
            request_probability[sample_id]
            for sample_id in ids
            if sample_id in request_probability
        ]
        flow_text_probability.append(max(probabilities) if probabilities else 0.0)
        if text_scorer is not None and margins:
            flow_text_fixed_alarm.append(int(max(margins) > text_scorer.threshold))
        else:
            flow_text_fixed_alarm.append(0)
    margin_array = np.asarray(
        [np.nan if value is None else value for value in flow_margin],
        dtype=np.float64,
    )
    text_probability = np.asarray(flow_text_probability, dtype=np.float64)
    text_fixed_alarm = np.asarray(flow_text_fixed_alarm, dtype=np.int8)

    p_fused = 1.0 - (1.0 - p_flow) * (1.0 - text_probability)
    fused_or = ((alarm_union == 1) | (text_fixed_alarm == 1)).astype(np.int8)

    result: dict[str, Any] = {
        "pair_dir": str(pair_dir),
        "flows": len(flows),
        "requests": len(requests),
        "labeled_flows": int(available.sum()),
        "positives": int(y.sum()),
        "flows_with_http": int(np.isfinite(margin_array).sum()),
        "flow_models": scorer_rows,
        "flow_threshold_source": args.flow_threshold_source,
        "score_space": args.score_space,
        "raw_threshold": float(args.raw_threshold) if args.score_space == "raw" else None,
        "aggregation": aggregation,
        "flow": {
            "ranking_auc": auc_or_none(y, p_flow[available]),
            "max_probability_best_f1": best_f1(y, p_flow[available]),
            "union": binary_metrics(y, alarm_union[available]),
        },
        "flow_alarms_by_label": alarm_rates_by_label(flows, alarm_union),
    }
    if text_scorer is not None:
        result["text_model"] = str(args.text_model)
        result["text_threshold"] = float(text_scorer.threshold)
        result["text_mode"] = text_scorer.mode
        if text_scorer.rules:
            # Requests of this day where a rule fired (they carry RULE_MARGIN or more).
            result["text_rule_alarms"] = sum(
                1 for m in request_margin.values() if m is not None and m >= RULE_MARGIN
            )
        result["text_calibration"] = calibration_info
        finite_margin = np.isfinite(margin_array)
        text_only = available & finite_margin
        result["text"] = {
            "fixed_margin_auc": auc_or_none(y[text_only], margin_array[text_only]),
            "fixed_margin": binary_metrics(y, text_fixed_alarm[available]),
            "calibrated_at_0_5": metrics_at(y, text_probability[available], 0.5),
            "calibrated_best_f1": best_f1(y, text_probability[available]),
        }
        result["fused"] = {
            "at_0_5": metrics_at(y, p_fused[available], 0.5),
            "best_f1": best_f1(y, p_fused[available]),
            "or_of_alarms": binary_metrics(y, fused_or[available]),
        }
        result["fused_alarms_by_label"] = alarm_rates_by_label(flows, fused_or)

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "metrics.json").write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8"
    )

    lines = [
        "# Flow + HTTP fusion evaluation",
        "",
        f"- Pair directory: `{pair_dir}`",
        f"- Flows: {len(flows):,} (labeled {int(available.sum()):,}, "
        f"positives {int(y.sum()):,})",
        f"- HTTP requests: {len(requests):,}",
        f"- Flows with HTTP text: {int(np.isfinite(margin_array).sum()):,}",
        f"- Flow threshold source: `{args.flow_threshold_source}`",
        f"- Flow score space: `{args.score_space}`"
        + (f" (raw threshold {args.raw_threshold})" if args.score_space == "raw" else ""),
        (
            f"- Aggregation: k ≥ {args.aggregate_k} alarms per source in "
            f"{args.aggregate_window}s"
            if args.aggregate_k > 0
            else "- Aggregation: none"
        ),
        "",
        "## Flow models",
        "",
        "| Model | Threshold | AUC | Alarm rate | Alarms |",
        "|---|---:|---:|---:|---:|",
    ]
    for row in scorer_rows:
        auc = f"{row['roc_auc']:.4f}" if row["roc_auc"] is not None else "-"
        lines.append(
            f"| {row['model']} | {row['threshold']:.4f} | {auc} | "
            f"{row['alarm_rate']:.2%} | {row['alarms']:,} |"
        )
    flow = result["flow"]
    flow_auc = f"{flow['ranking_auc']:.4f}" if flow["ranking_auc"] is not None else "-"
    union = flow["union"]
    lines += [
        "",
        "## Flow ensemble (max probability, union alarm)",
        "",
        f"- Ranking AUC: {flow_auc}",
        f"- Union alarm: F1 {union['f1']:.3f}, precision {union['precision']:.3f}, "
        f"recall {union['recall']:.3f}, FPR {union['fpr']:.2%}",
        "",
        "| Label | Flows | Alarms | Rate |",
        "|---|---:|---:|---:|",
    ]
    for name, row in result["flow_alarms_by_label"].items():
        lines.append(
            f"| {name} | {row['flows']:,} | {row['alarms']:,} | {row['rate']:.2%} |"
        )

    if text_scorer is not None:
        text = result["text"]
        fused = result["fused"]
        fixed = text["fixed_margin"]
        cal = text["calibrated_at_0_5"]
        lines += [
            "",
            f"## Text ({result['text_mode']})",
            "",
            f"- Margin threshold: {result['text_threshold']:.4f}",
            f"- Calibration: {json.dumps(calibration_info)}",
            f"- Fixed-margin alarm: precision {fixed['precision']:.3f}, "
            f"recall {fixed['recall']:.3f}, F1 {fixed['f1']:.3f}, "
            f"FPR {fixed['fpr']:.2%}",
        ]
        if cal["roc_auc"] is not None:
            lines.append(
                f"- Calibrated @0.5: precision {cal['precision']:.3f}, "
                f"recall {cal['recall']:.3f}, F1 {cal['f1']:.3f}, "
                f"FPR {cal['fpr']:.2%}"
            )
        lines += [
            "",
            "## Fused",
            "",
            "| Arm | Threshold | AUC | F1 | Precision | Recall | FPR |",
            "|---|---:|---:|---:|---:|---:|---:|",
        ]
        for name, block in (("fused @0.5", fused["at_0_5"]),):
            auc = f"{block['roc_auc']:.4f}" if block["roc_auc"] is not None else "-"
            lines.append(
                f"| {name} | {block['threshold']:.4f} | {auc} | {block['f1']:.3f} | "
                f"{block['precision']:.3f} | {block['recall']:.3f} | "
                f"{block['fpr']:.2%} |"
            )
        best = fused["best_f1"]
        auc = f"{best['roc_auc']:.4f}" if best["roc_auc"] is not None else "-"
        lines.append(
            f"| fused best-F1 | {best['threshold']:.4f} | {auc} | {best['f1']:.3f} | "
            f"{best['precision']:.3f} | {best['recall']:.3f} | {best['fpr']:.2%} |"
        )
        fused_or = fused["or_of_alarms"]
        lines.append(
            f"| OR of alarms | - | - | {fused_or['f1']:.3f} | "
            f"{fused_or['precision']:.3f} | {fused_or['recall']:.3f} | "
            f"{fused_or['fpr']:.2%} |"
        )
        lines += [
            "",
            "| Label | Flows | Fused alarms | Rate |",
            "|---|---:|---:|---:|",
        ]
        for name, row in result["fused_alarms_by_label"].items():
            lines.append(
                f"| {name} | {row['flows']:,} | {row['alarms']:,} | {row['rate']:.2%} |"
            )
    (out_dir / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
