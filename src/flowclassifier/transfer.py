"""Per-attack-type cross-year transfer: CSE-CIC-IDS2018 -> CIC-IDS2017.

Each experiment trains a binary Random Forest on the 2018 capture day(s) where a
single attack type occurs, with same-day benign traffic as the negative class.
The model is calibrated and thresholded on a stratified 20% validation slice of
that day (never on the target), then evaluated on CIC-IDS2017.

The 2018 source is read directly from the day/attack specific CSV files under
``data/raw/cse-cic-ids-2018``; no global parquet is built and the default
``data/processed/dataset.parquet`` is only used as the 2017 target.
"""
from __future__ import annotations

import glob as glob_module
import gc
import json
import re
import time
from pathlib import Path
from typing import Any

import duckdb
import numpy as np
import pandas as pd

from .config import ensure_directories
from .cross_dataset import group_metrics, stratified_train_val_split
from .ingest import _configure, _p, _q, _s, feature_select_sql, timestamp_expr
from .schema import FEATURE_COLUMNS, prepare_features
from .train import (
    _apply_calibration,
    _choose_threshold,
    _json_default,
    _metrics_at,
    _per_group,
    _threshold_for_fpr,
    fit_random_forest,
    save_run,
)

ATTEMPTED_SUFFIX = re.compile(r"\s*-\s*attempted\s*$", re.IGNORECASE)
WHITESPACE = re.compile(r"\s+")


def canonical_family(value: object) -> str:
    """Normalise an original label for cross-year family matching.

    ``"DoS Hulk - Attempted"`` and ``"dos hulk"`` both become ``"dos hulk"``.
    """
    text = WHITESPACE.sub(" ", str(value).strip()).lower()
    return ATTEMPTED_SUFFIX.sub("", text).strip()


def _root(cfg: dict[str, Any]) -> Path:
    return Path(cfg.get("_root", "."))


def _resolve(cfg: dict[str, Any], path: str | Path) -> Path:
    candidate = Path(path)
    return candidate if candidate.is_absolute() else _root(cfg) / candidate


def _settings(cfg: dict[str, Any]) -> dict[str, Any]:
    return cfg["transfer"]


def resolve_types(cfg: dict[str, Any], requested: list[str] | None) -> list[str]:
    """Expand ``["all"]`` and validate type names against the config."""
    specs = _settings(cfg)["types"]
    if not requested or "all" in requested:
        return list(specs)
    unknown = [name for name in requested if name not in specs]
    if unknown:
        raise ValueError(
            "Unknown transfer type(s): " + ", ".join(unknown)
            + ". Available: " + ", ".join(specs)
        )
    return list(requested)


def _type_files(cfg: dict[str, Any], type_name: str) -> list[Path]:
    spec = _settings(cfg)["types"][type_name]
    files: list[Path] = []
    for pattern in spec["files"]:
        matches = sorted(glob_module.glob(str(_resolve(cfg, pattern))))
        files.extend(Path(match) for match in matches)
    if not files:
        raise FileNotFoundError(
            f"No CSV files matched for type {type_name!r}: {spec['files']}"
        )
    return files


def _family_sql(cfg: dict[str, Any], type_name: str) -> str:
    families = [
        canonical_family(value)
        for value in _settings(cfg)["types"][type_name]["families"]
    ]
    return ", ".join(_s(value) for value in families)


def source_cache_path(
    cfg: dict[str, Any], type_name: str, *, dedup: bool = True
) -> Path:
    source_dir = _resolve(cfg, _settings(cfg)["source_dir"])
    suffix = "" if dedup else "_raw"
    return source_dir / f"{type_name}{suffix}.parquet"


def _cache_stats(
    con: duckdb.DuckDBPyConnection, cache: Path
) -> dict[str, Any]:
    rows, attacks, benign = con.execute(
        f"""
        SELECT
            COUNT(*),
            COALESCE(SUM(binary_label), 0),
            COALESCE(SUM(CASE WHEN binary_label = 0 THEN 1 ELSE 0 END), 0)
        FROM read_parquet({_p(cache)})
        """
    ).fetchone()
    labels = con.execute(
        f"""
        SELECT original_label, binary_label, COUNT(*) AS n
        FROM read_parquet({_p(cache)})
        GROUP BY original_label, binary_label
        ORDER BY n DESC
        """
    ).fetchdf()
    return {
        "rows": int(rows),
        "attacks": int(attacks),
        "benign": int(benign),
        "labels": labels.astype(object).where(pd.notnull(labels), None).to_dict(
            orient="records"
        ),
    }


def build_type_source(
    cfg: dict[str, Any],
    type_name: str,
    *,
    force: bool = False,
    dedup: bool = True,
) -> dict[str, Any]:
    """Read the type's CSVs, keep benign + target-family rows and optionally dedup."""
    cache = source_cache_path(cfg, type_name, dedup=dedup)
    cache.parent.mkdir(parents=True, exist_ok=True)
    con = duckdb.connect()
    _configure(con, cfg)
    files = _type_files(cfg, type_name)

    try:
        if cache.exists() and not force:
            stats = _cache_stats(con, cache)
            print(
                f"[transfer] {type_name} (dedup={dedup}): cache exists "
                f"({stats['rows']:,} rows), use --force to rebuild"
            )
            return {
                "type": type_name,
                "dedup": dedup,
                "files": [str(path) for path in files],
                "cache": str(cache),
                "skipped": True,
                "raw_rows": None,
                "removed_rows": None,
                **stats,
            }

        paths_sql = "[" + ", ".join(_p(path) for path in files) + "]"
        read_csv = (
            f"read_csv({paths_sql}, header=true, union_by_name=true, filename=true)"
        )
        raw_rows = int(con.execute(f"SELECT COUNT(*) FROM {read_csv}").fetchone()[0])

        family_expr = (
            "regexp_replace(lower(trim(original_label)), "
            "'\\s*-\\s*attempted$', '')"
        )
        hash_columns = ", ".join(_q(column) for column in FEATURE_COLUMNS)
        if dedup:
            final_select = f"""
            hashed AS (
                SELECT *, hash({hash_columns}) AS row_hash FROM filtered
            ),
            conflicts AS (
                SELECT row_hash FROM hashed
                GROUP BY row_hash
                HAVING COUNT(DISTINCT binary_label) > 1
            ),
            ranked AS (
                SELECT *,
                       ROW_NUMBER() OVER (
                           PARTITION BY row_hash
                           ORDER BY timestamp NULLS LAST, flow_id
                       ) AS rn
                FROM hashed
                WHERE row_hash NOT IN (SELECT row_hash FROM conflicts)
            )
            SELECT * EXCLUDE (rn, family)
            FROM ranked
            WHERE rn = 1
            """
        else:
            final_select = f"""
            hashed AS (
                SELECT *, hash({hash_columns}) AS row_hash FROM filtered
            )
            SELECT * EXCLUDE (family) FROM hashed
            """
        sql = f"""
        COPY (
            WITH src AS (
                SELECT
                    {_s(str(_settings(cfg)['source_dataset']))} AS dataset,
                    parse_filename(filename) AS source_file,
                    {timestamp_expr(None)} AS timestamp,
                    CAST({_q('Flow ID')} AS VARCHAR) AS flow_id,
                    TRIM(CAST({_q('Label')} AS VARCHAR)) AS original_label,
                    CASE
                        WHEN lower(trim(CAST({_q('Label')} AS VARCHAR))) = 'benign'
                        THEN 0 ELSE 1
                    END::TINYINT AS binary_label,
                    {feature_select_sql()}
                FROM {read_csv}
            ),
            typed AS (
                SELECT
                    *,
                    CAST(timestamp AS DATE) AS date,
                    {family_expr} AS family
                FROM src
            ),
            filtered AS (
                SELECT * FROM typed
                WHERE binary_label = 0 OR family IN ({_family_sql(cfg, type_name)})
            ),
            {final_select}
        ) TO {_p(cache)} (FORMAT PARQUET, COMPRESSION ZSTD)
        """
        print(
            f"[transfer] {type_name} (dedup={dedup}): reading {len(files)} CSV(s), "
            f"{raw_rows:,} raw rows"
        )
        start = time.time()
        con.execute(sql)
        elapsed = time.time() - start
        stats = _cache_stats(con, cache)
        print(
            f"[transfer] {type_name} (dedup={dedup}): wrote {stats['rows']:,} rows "
            f"({stats['attacks']:,} attacks, {stats['benign']:,} benign) "
            f"in {elapsed:.0f}s"
        )
        return {
            "type": type_name,
            "dedup": dedup,
            "files": [str(path) for path in files],
            "cache": str(cache),
            "skipped": False,
            "raw_rows": raw_rows,
            "removed_rows": raw_rows - stats["rows"],
            "seconds": round(elapsed, 1),
            **stats,
        }
    finally:
        con.close()


def build_sources(
    cfg: dict[str, Any],
    types: list[str],
    *,
    force: bool = False,
) -> dict[str, Any]:
    """Build every requested type cache and write a consolidated audit."""
    directories = ensure_directories(cfg)
    reports = [build_type_source(cfg, name, force=force) for name in types]
    audit = {
        "source_dataset": _settings(cfg)["source_dataset"],
        "target_dataset": _settings(cfg)["target_dataset"],
        "types": {report["type"]: report for report in reports},
    }
    audit_path = directories["processed"] / "source" / "audit.json"
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    audit_path.write_text(
        json.dumps(audit, indent=2, default=_json_default) + "\n", encoding="utf-8"
    )
    print(f"[transfer] wrote {audit_path}")
    return audit


def load_type_frame(
    cfg: dict[str, Any], type_name: str, *, dedup: bool = True
) -> pd.DataFrame:
    cache = source_cache_path(cfg, type_name, dedup=dedup)
    if not cache.exists():
        raise FileNotFoundError(
            f"Missing type cache {cache}. Run transfer --build-source first."
        )
    columns = FEATURE_COLUMNS + ["binary_label", "row_hash"]
    frame = pd.read_parquet(cache, columns=columns)
    frame["binary_label"] = frame["binary_label"].astype("int8")
    return frame.reset_index(drop=True)


def sample_train_frame(
    frame: pd.DataFrame,
    *,
    max_train_rows: int | None,
    max_positive_rows: int | None,
    seed: int,
) -> pd.DataFrame:
    """Keep up to ``max_positive_rows`` attacks and fill with benign rows.

    A value of 0 or ``None`` disables the corresponding cap.  Validation is
    never passed through this function, so it keeps the natural day prevalence.
    """
    positives = frame[frame["binary_label"] == 1]
    negatives = frame[frame["binary_label"] == 0]

    if max_positive_rows and len(positives) > max_positive_rows:
        positives = positives.sample(n=max_positive_rows, random_state=seed)

    if not max_train_rows:
        return frame

    remaining = max_train_rows - len(positives)
    if remaining <= 0:
        sampled = positives.sample(
            n=min(max_train_rows, len(positives)), random_state=seed
        )
    else:
        if len(negatives) > remaining:
            negatives = negatives.sample(n=remaining, random_state=seed)
        sampled = pd.concat([positives, negatives])
    return sampled.sample(frac=1.0, random_state=seed).reset_index(drop=True)


def _target_path(cfg: dict[str, Any]) -> Path:
    return _resolve(cfg, _settings(cfg)["target_parquet"])


def load_target(
    cfg: dict[str, Any],
    type_name: str,
    *,
    cache_path: str | Path | None = None,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Load 2017 and remove rows whose feature hash is in the type cache."""
    cache = (
        Path(cache_path)
        if cache_path is not None
        else source_cache_path(cfg, type_name)
    )
    target_path = _target_path(cfg)
    if not target_path.exists():
        raise FileNotFoundError(f"Missing target parquet: {target_path}")
    target_dataset = str(_settings(cfg)["target_dataset"])
    columns = FEATURE_COLUMNS + [
        "binary_label",
        "original_label",
        "date",
        "split_day",
        "source_file",
    ]
    select = ", ".join(_q(column) for column in columns)
    hash_expr = "hash(" + ", ".join(
        f"CAST({_q(column)} AS REAL)" for column in FEATURE_COLUMNS
    ) + ")"

    con = duckdb.connect()
    _configure(con, cfg)
    try:
        cte = f"""
        WITH target AS (
            SELECT *, {hash_expr} AS feature_hash
            FROM read_parquet({_p(target_path)})
            WHERE dataset = {_s(target_dataset)}
        ),
        source_hashes AS (
            SELECT DISTINCT row_hash AS feature_hash
            FROM read_parquet({_p(cache)})
        )
        """
        removed_rows, removed_attacks, removed_benign = con.execute(
            cte
            + """
            SELECT
                COUNT(*),
                COALESCE(SUM(t.binary_label), 0),
                COALESCE(SUM(CASE WHEN t.binary_label = 0 THEN 1 ELSE 0 END), 0)
            FROM target t
            SEMI JOIN source_hashes s ON t.feature_hash = s.feature_hash
            """
        ).fetchone()
        raw_rows = int(
            con.execute(
                f"SELECT COUNT(*) FROM read_parquet({_p(target_path)}) "
                f"WHERE dataset = {_s(target_dataset)}"
            ).fetchone()[0]
        )
        frame = con.execute(
            cte
            + f"""
            SELECT {select}
            FROM target t
            ANTI JOIN source_hashes s ON t.feature_hash = s.feature_hash
            """
        ).fetchdf()
    finally:
        con.close()

    if frame.empty:
        raise ValueError("No 2017 target rows remained after the leakage anti-join")
    frame["dataset"] = target_dataset
    frame["family"] = frame["original_label"].map(canonical_family)
    frame = frame.reset_index(drop=True)
    report = {
        "raw_rows": raw_rows,
        "rows": int(len(frame)),
        "removed_rows": int(removed_rows),
        "removed_attacks": int(removed_attacks),
        "removed_benign": int(removed_benign),
    }
    return frame, report


def _view_metrics(
    y: np.ndarray,
    probabilities: np.ndarray,
    thresholds: dict[str, Any],
) -> dict[str, Any]:
    def point(threshold: float) -> dict[str, Any]:
        return _metrics_at(y, probabilities, float(threshold))

    view = {
        "at_frozen_f1": point(thresholds["f1"]["threshold"]),
        "at_fixed_0_5": point(0.5),
        "at_frozen_fpr_1pct": point(thresholds["fpr_0.01"]["threshold"]),
        "at_frozen_fpr_0_1pct": point(thresholds["fpr_0.001"]["threshold"]),
    }
    if len(np.unique(y)) == 2:
        oracle = _threshold_for_fpr(y, probabilities, 0.01)
        view["at_target_fpr_1pct_oracle"] = {
            **point(oracle),
            "oracle": True,
        }
    else:
        view["at_target_fpr_1pct_oracle"] = None
    return view


def evaluate_views(
    cfg: dict[str, Any],
    type_name: str,
    target: pd.DataFrame,
    probabilities: np.ndarray,
    thresholds: dict[str, Any],
) -> dict[str, Any]:
    y = target["binary_label"].to_numpy(dtype=np.int8)
    families = {
        canonical_family(value)
        for value in _settings(cfg)["types"][type_name]["families"]
    }
    family = target["family"].to_numpy()
    benign = y == 0
    matching = benign | np.isin(family, list(families))

    matching_view = _view_metrics(y[matching], probabilities[matching], thresholds)
    all_view = _view_metrics(y, probabilities, thresholds)

    cross_family: list[dict[str, Any]] = []
    for name, positions in target.groupby("family", observed=True).indices.items():
        rows = np.asarray(positions)
        attacks = int(y[rows].sum())
        mask = benign | (family == name)
        metrics = _metrics_at(y[mask], probabilities[mask], float(thresholds["f1"]["threshold"]))
        cross_family.append(
            {
                "family": str(name),
                "rows": int(mask.sum()),
                "attacks": attacks,
                "roc_auc": metrics["roc_auc"],
                "pr_auc": metrics["pr_auc"],
                "f1": metrics["f1"],
                "recall": metrics["recall"],
                "fpr": metrics["fpr"],
                "mean_probability": float(probabilities[mask].mean()),
            }
        )
    cross_family.sort(key=lambda item: item["attacks"], reverse=True)

    per_day = group_metrics(
        target, probabilities, float(thresholds["f1"]["threshold"]), "date"
    )
    per_family = group_metrics(
        target, probabilities, float(thresholds["f1"]["threshold"]), "family"
    )
    return {
        "matching_family": {
            "rows": int(matching.sum()),
            "attacks": int(y[matching].sum()),
            "source_threshold": float(thresholds["f1"]["threshold"]),
            **matching_view,
        },
        "all_attacks": {
            "rows": int(len(y)),
            "attacks": int(y.sum()),
            "source_threshold": float(thresholds["f1"]["threshold"]),
            **all_view,
        },
        "cross_family": cross_family,
        "per_day": per_day,
        "per_family": per_family,
    }


def run_transfer(
    cfg: dict[str, Any],
    type_name: str,
    *,
    trees: int | None = None,
    max_train_rows: int | None = None,
    max_positive_rows: int | None = None,
    val_frac: float | None = None,
    seed: int | None = None,
    n_jobs: int | None = None,
) -> dict[str, Any]:
    """Fit one type-specific model and evaluate it on 2017."""
    settings = _settings(cfg)
    if n_jobs is not None:
        cfg.setdefault("model", {})["n_jobs"] = int(n_jobs)
    val_frac = float(settings.get("val_frac", 0.2) if val_frac is None else val_frac)
    seed = int(cfg.get("seed", 42) if seed is None else seed)
    max_train_rows = int(
        settings.get("max_train_rows", 1_000_000)
        if max_train_rows is None
        else max_train_rows
    )
    max_positive_rows = int(
        settings.get("max_positive_rows", 250_000)
        if max_positive_rows is None
        else max_positive_rows
    )

    frame = load_type_frame(cfg, type_name)
    source_rows = len(frame)
    train_frame, val_frame = stratified_train_val_split(
        frame, val_frac=val_frac, seed=seed
    )
    del frame
    train_sample = sample_train_frame(
        train_frame,
        max_train_rows=max_train_rows,
        max_positive_rows=max_positive_rows,
        seed=seed,
    )
    source_train_rows = len(train_frame)
    val_info = {
        "rows": int(len(val_frame)),
        "attacks": int(val_frame["binary_label"].sum()),
        "benign": int((val_frame["binary_label"] == 0).sum()),
    }
    train_info = {
        "rows": int(len(train_sample)),
        "attacks": int(train_sample["binary_label"].sum()),
        "benign": int((train_sample["binary_label"] == 0).sum()),
        "source_train_rows": int(source_train_rows),
    }
    del train_frame
    gc.collect()
    print(
        f"[transfer] {type_name}: source={source_rows:,} "
        f"train={len(train_sample):,} val={len(val_frame):,} "
        f"(train attacks={int(train_sample['binary_label'].sum()):,})"
    )

    forest, calibrator, meta = fit_random_forest(
        cfg, train_sample, val_frame, n_estimators=trees, max_train_rows=None
    )
    threshold = _choose_threshold(cfg, meta["thresholds"])
    del train_sample, val_frame
    gc.collect()

    target, target_report = load_target(cfg, type_name)
    X_target = prepare_features(
        target, sentinel=float(cfg["model"].get("sentinel", -999.0))
    )
    y_target = target["binary_label"].to_numpy(dtype=np.int8)
    probabilities = _apply_calibration(
        forest.predict_proba(X_target)[:, 1], calibrator
    )
    print(
        f"[transfer] {type_name}: target={len(target):,} "
        f"attacks={int(y_target.sum()):,} removed_overlap={target_report['removed_rows']:,}"
    )

    views = evaluate_views(cfg, type_name, target, probabilities, meta["thresholds"])
    all_metrics = dict(views["all_attacks"]["at_frozen_f1"])
    all_metrics["_y_true"] = y_target
    all_metrics["_p"] = probabilities
    per_group = _per_group(
        target,
        probabilities,
        threshold,
        f"{_settings(cfg)['target_dataset']}_from_{type_name}",
    )

    run_dir = save_run(
        cfg,
        f"transfer_{type_name}_2018_to_2017",
        forest,
        calibrator,
        meta,
        all_metrics,
        per_group,
        threshold,
        test_rows=len(target),
    )

    payload = {
        "protocol": {
            "source_dataset": _settings(cfg)["source_dataset"],
            "target_dataset": _settings(cfg)["target_dataset"],
            "type": type_name,
            "families": [
                canonical_family(value)
                for value in _settings(cfg)["types"][type_name]["families"]
            ],
            "val_frac": val_frac,
            "max_train_rows": max_train_rows,
            "max_positive_rows": max_positive_rows,
            "seed": seed,
            "trees": int(meta["n_estimators"]),
        },
        "source": _source_summary(cfg, type_name),
        "train": train_info,
        "validation": val_info,
        "threshold": float(threshold),
        "thresholds": meta["thresholds"],
        "target": target_report,
        "views": views,
    }
    (run_dir / "transfer.json").write_text(
        json.dumps(payload, indent=2, default=_json_default) + "\n",
        encoding="utf-8",
    )
    payload["run_dir"] = str(run_dir)
    print(
        f"[transfer] {type_name}: matching AUC="
        f"{views['matching_family']['at_frozen_f1']['roc_auc']} "
        f"all AUC={views['all_attacks']['at_frozen_f1']['roc_auc']} "
        f"-> {run_dir}"
    )
    return payload


def _source_summary(cfg: dict[str, Any], type_name: str) -> dict[str, Any]:
    cache = source_cache_path(cfg, type_name)
    con = duckdb.connect()
    _configure(con, cfg)
    try:
        stats = _cache_stats(con, cache)
    finally:
        con.close()
    return {
        "files": [str(path) for path in _type_files(cfg, type_name)],
        "cache": str(cache),
        **stats,
    }


def _fmt(value: Any, digits: int = 4) -> str:
    if value is None:
        return "—"
    if isinstance(value, float):
        if np.isnan(value):
            return "—"
        return f"{value:.{digits}f}"
    return str(value)


def _pct(value: Any) -> str:
    if value is None or (isinstance(value, float) and np.isnan(value)):
        return "—"
    return f"{value:.2%}"


def _markdown_table(headers: list[str], rows: list[list[str]]) -> str:
    lines = [
        "| " + " | ".join(headers) + " |",
        "|" + "|".join("---" for _ in headers) + "|",
    ]
    lines.extend("| " + " | ".join(row) + " |" for row in rows)
    return "\n".join(lines)


def write_summary_report(
    results: list[dict[str, Any]],
    output: str | Path,
    *,
    cfg: dict[str, Any] | None = None,
) -> Path:
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    usable = [result for result in results if "error" not in result]

    lines = [
        "# Per-attack-type transfer: CSE-CIC-IDS2018 → CIC-IDS2017",
        "",
        "Each model is trained only on the 2018 capture day(s) where one attack",
        "type occurs. Positives are that type's attack flows; negatives are benign",
        "flows from the same day(s). Every other family on those days is dropped.",
        "The model is calibrated and thresholded on a stratified 20% validation",
        "slice of the same day(s), then applied unchanged to CIC-IDS2017.",
        "",
    ]

    if len(usable) != len(results):
        failed = [result for result in results if "error" in result]
        lines += ["## Failed types", ""]
        lines += [f"- `{item['type']}`: {item['error']}" for item in failed]
        lines.append("")

    lines += ["## Source and training", ""]
    rows = []
    for item in usable:
        source = item["source"]
        train = item["train"]
        val = item["validation"]
        rows.append(
            [
                item["protocol"]["type"],
                str(len(source["files"])),
                f"{source['rows']:,}",
                f"{source['attacks']:,}",
                f"{train['rows']:,}",
                f"{train['attacks']:,}",
                f"{val['rows']:,}",
                f"{val['attacks']:,}",
                f"{item['threshold']:.3f}",
            ]
        )
    lines += [
        _markdown_table(
            [
                "Type",
                "Files",
                "Rows",
                "Attacks",
                "Train rows",
                "Train attacks",
                "Val rows",
                "Val attacks",
                "Threshold",
            ],
            rows,
        ),
        "",
    ]

    lines += ["## Matching 2017 family vs 2017 benign", ""]
    rows = []
    for item in usable:
        view = item["views"]["matching_family"]["at_frozen_f1"]
        oracle = item["views"]["matching_family"]["at_target_fpr_1pct_oracle"]
        rows.append(
            [
                item["protocol"]["type"],
                f"{item['views']['matching_family']['attacks']:,}",
                _fmt(view["roc_auc"]),
                _fmt(view["pr_auc"]),
                _fmt(view["f1"], 3),
                _fmt(view["precision"], 3),
                _fmt(view["recall"], 3),
                _pct(view["fpr"]),
                _fmt(item["views"]["matching_family"]["at_fixed_0_5"]["f1"], 3),
                _fmt(view["brier"]),
                _fmt(oracle["recall"], 3) if oracle else "—",
            ]
        )
    lines += [
        _markdown_table(
            [
                "Type",
                "Target attacks",
                "ROC-AUC",
                "PR-AUC",
                "F1",
                "Precision",
                "Recall",
                "FPR",
                "F1 @ 0.5",
                "Brier",
                "Recall @ 1% target FPR (oracle)",
            ],
            rows,
        ),
        "",
    ]

    lines += ["## All 2017 attacks vs 2017 benign", ""]
    rows = []
    for item in usable:
        view = item["views"]["all_attacks"]["at_frozen_f1"]
        rows.append(
            [
                item["protocol"]["type"],
                f"{item['views']['all_attacks']['attacks']:,}",
                _fmt(view["roc_auc"]),
                _fmt(view["pr_auc"]),
                _fmt(view["f1"], 3),
                _fmt(view["precision"], 3),
                _fmt(view["recall"], 3),
                _pct(view["fpr"]),
            ]
        )
    lines += [
        _markdown_table(
            [
                "Type",
                "Target attacks",
                "ROC-AUC",
                "PR-AUC",
                "F1",
                "Precision",
                "Recall",
                "FPR",
            ],
            rows,
        ),
        "",
    ]

    if usable:
        families: dict[str, int] = {}
        for item in usable:
            for row in item["views"]["cross_family"]:
                if row["attacks"] >= 100:
                    families[row["family"]] = max(
                        families.get(row["family"], 0), row["attacks"]
                    )
        ordered = sorted(families, key=lambda name: families[name], reverse=True)
        lookup = {
            item["protocol"]["type"]: {
                row["family"]: row for row in item["views"]["cross_family"]
            }
            for item in usable
        }
        headers = ["2017 family", "Attacks"] + [
            item["protocol"]["type"] for item in usable
        ]
        rows = []
        for family in ordered:
            row = [family, f"{families[family]:,}"]
            for item in usable:
                value = lookup[item["protocol"]["type"]].get(family)
                row.append(_fmt(value["roc_auc"]) if value else "—")
            rows.append(row)
        lines += [
            "## Cross-family ROC-AUC matrix",
            "",
            "Each column is one 2018-trained model; each row is a 2017 family scored",
            "against all 2017 benign flows. Families with fewer than 100 attacks are",
            "omitted. This is a ranking diagnostic, not an operating point.",
            "",
            _markdown_table(headers, rows),
            "",
        ]

        lines += ["## Per-day recall at the frozen threshold", ""]
        headers = ["2017 date"] + [item["protocol"]["type"] for item in usable]
        days: list[str] = []
        for item in usable:
            for row in item["views"]["per_day"]:
                day = str(row["group"])[:10]
                if day not in days:
                    days.append(day)
        lookup = {
            item["protocol"]["type"]: {
                str(row["group"])[:10]: row for row in item["views"]["per_day"]
            }
            for item in usable
        }
        rows = []
        for day in sorted(days):
            row = [day]
            for item in usable:
                value = lookup[item["protocol"]["type"]].get(day)
                if not value or value["attacks"] == 0:
                    row.append("FPR " + _pct(value["fpr"]) if value else "—")
                else:
                    row.append(_fmt(value["recall"], 3))
            rows.append(row)
        lines += [_markdown_table(headers, rows), ""]

    lines += ["## Leakage audit", ""]
    rows = []
    for item in usable:
        target = item["target"]
        rows.append(
            [
                item["protocol"]["type"],
                f"{target['raw_rows']:,}",
                f"{target['removed_rows']:,}",
                f"{target['removed_attacks']:,}",
                f"{target['removed_benign']:,}",
                f"{target['rows']:,}",
            ]
        )
    lines += [
        _markdown_table(
            [
                "Type",
                "2017 rows",
                "Removed shared hashes",
                "Removed attacks",
                "Removed benign",
                "Scored rows",
            ],
            rows,
        ),
        "",
        "The anti-join removes 2017 rows whose 77-feature hash also appears in that",
        "type's 2018 cache. Near-duplicates that are not bit-identical cannot be",
        "detected this way and remain a stated limitation.",
        "",
        "## Caveats",
        "",
        "- The web model is trained on 438 attack flows; treat its numbers as",
        "  indicative only, not as a stable transfer result.",
        "- Exact dedup collapses the 2018 FTP brute-force family to 46 unique",
        "  feature vectors, so the brute_force model is effectively SSH-only.",
        "  The cross-family matrix makes this visible.",
        "- Each type uses one 20% validation slice to fit calibration and pick every",
        "  threshold. The frozen operating point is therefore not robust to a",
        "  different validation day.",
        "- The 2018 source is the raw day files, so prevalence is the capture's own;",
        "  the training sample is capped at 1,000,000 rows (250,000 positives) to",
        "  keep fitting tractable.",
        "- The 1% target-FPR row is an oracle diagnostic: its threshold is fitted on",
        "  2017 labels and must not be read as a deployable result.",
        "- The `infiltration` matching view is dominated by `Infiltration -",
        "  Portscan` (4,697 of 4,778 target attacks). The pure `Infiltration`",
        "  family has only 81 target attacks, so its numbers are noisy.",
        "- A validation best-F1 threshold can collapse to 1.0 (no alarms) when the",
        "  validation F1 is maximised by predicting nothing. Read the AUC and the",
        "  cross-family matrix alongside the frozen-threshold row.",
        "- A training-volume diagnostic (`training-volume-diagnostic.md`) re-runs the",
        "  degenerate brute-force and DDoS types at 5,000 positives: DDoS matching",
        "  AUC rises from 0.4998 to 0.9787 and SSH-Patator from 0.4997 to 0.9651.",
        "  Large source samples overfit the 2018 environment; the paper's best-case",
        "  tree models use 0.1–1% training volume.",
        "- The controlled sweep (`volume-sweep.md`, `volume-sweep-findings.md`)",
        "  covers all six types and shows the collapse is type- and model-specific:",
        "  DDoS HistGB stays at AUC 0.9996 at 250k positives while RF drops to",
        "  0.4998; RF declines only slightly on DoS and improves on botnet and",
        "  infiltration; source dedup is essential for tree models on brute force.",
        "  Threshold transport remains a separate failure even when ranking is",
        "  near-perfect.",
        "",
    ]

    output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[transfer] wrote {output}")
    return output


def run_suite(
    cfg: dict[str, Any],
    types: list[str],
    *,
    trees: int | None = None,
    max_train_rows: int | None = None,
    max_positive_rows: int | None = None,
    val_frac: float | None = None,
    seed: int | None = None,
    n_jobs: int | None = None,
    report_path: str | Path | None = None,
    write_report: bool = True,
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for type_name in types:
        try:
            results.append(
                run_transfer(
                    cfg,
                    type_name,
                    trees=trees,
                    max_train_rows=max_train_rows,
                    max_positive_rows=max_positive_rows,
                    val_frac=val_frac,
                    seed=seed,
                    n_jobs=n_jobs,
                )
            )
        except Exception as exc:  # keep the remaining types running
            print(f"[transfer] {type_name}: FAILED — {exc}")
            results.append({"type": type_name, "error": str(exc)})
    if report_path is None:
        report_path = _settings(cfg).get(
            "report_path", "reports/transfer-by-attack-type/summary.md"
        )
    if write_report:
        write_summary_report(results, _resolve(cfg, report_path), cfg=cfg)
    return results
