"""Run the per-attack-type 2018 -> 2017 transfer suite.

Examples (from the repository root):

    python scripts/run_transfer_suite.py --build-source
    python scripts/run_transfer_suite.py
    python scripts/run_transfer_suite.py --types dos ddos --trees 100
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.flowclassifier.config import DEFAULT_CONFIG, load_config  # noqa: E402
from src.flowclassifier.transfer import (  # noqa: E402
    build_sources,
    resolve_types,
    run_suite,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default=str(DEFAULT_CONFIG))
    parser.add_argument("--types", nargs="+", default=["all"])
    parser.add_argument(
        "--build-source",
        action="store_true",
        help="Build the per-type source caches before training",
    )
    parser.add_argument(
        "--build-only",
        action="store_true",
        help="Only build source caches, do not train",
    )
    parser.add_argument("--force", action="store_true", help="Rebuild source caches")
    parser.add_argument("--trees", type=int, default=None)
    parser.add_argument("--max-train-rows", type=int, default=None)
    parser.add_argument("--max-positive-rows", type=int, default=None)
    parser.add_argument("--val-frac", type=float, default=None)
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("--n-jobs", type=int, default=None)
    parser.add_argument("--report", default=None)
    args = parser.parse_args()

    cfg = load_config(args.config)
    types = resolve_types(cfg, args.types)
    if args.build_source or args.build_only:
        build_sources(cfg, types, force=args.force)
    if args.build_only:
        return 0

    results = run_suite(
        cfg,
        types,
        trees=args.trees,
        max_train_rows=args.max_train_rows,
        max_positive_rows=args.max_positive_rows,
        val_frac=args.val_frac,
        seed=args.seed,
        n_jobs=args.n_jobs,
        report_path=args.report,
    )
    summary = [
        {
            "type": item.get("type"),
            "error": item.get("error"),
            "run_dir": item.get("run_dir"),
            "matching_auc": (
                item.get("views", {})
                .get("matching_family", {})
                .get("at_frozen_f1", {})
                .get("roc_auc")
            ),
            "all_auc": (
                item.get("views", {})
                .get("all_attacks", {})
                .get("at_frozen_f1", {})
                .get("roc_auc")
            ),
        }
        for item in results
    ]
    print(json.dumps(summary, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
