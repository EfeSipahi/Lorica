"""Merge volume-sweep result JSONs and regenerate the Markdown report.

Useful when the sweep is run in batches (e.g. brute/DDoS first, then the
remaining types). Rows are deduplicated by (type, arm, model, positives).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from run_transfer_volume_sweep import write_report  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", nargs="+", help="Volume-sweep JSON files to merge")
    parser.add_argument(
        "--json",
        default="experiments/transfer-volume-sweep/volume_sweep.json",
        help="Merged JSON output",
    )
    parser.add_argument(
        "--report",
        default="reports/transfer-by-attack-type/volume-sweep.md",
        help="Markdown report output",
    )
    args = parser.parse_args()

    results: list[dict] = []
    for path in args.inputs:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        results.extend(payload.get("results", []))
    if not results:
        raise SystemExit("No results found in the input files")

    merged: dict[tuple, dict] = {}
    for row in results:
        key = (row["type"], row["arm"], row["model"], row["positives"])
        merged[key] = row
    ordered = sorted(
        merged.values(),
        key=lambda row: (
            row["type"],
            row["arm"],
            row["model"],
            row["positives"],
        ),
    )

    output = {
        "config": {
            "inputs": [str(path) for path in args.inputs],
            "rows": len(ordered),
        },
        "results": ordered,
    }
    json_path = Path(args.json)
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(
        json.dumps(output, indent=2, default=str) + "\n", encoding="utf-8"
    )
    print(f"[merge] wrote {json_path} ({len(ordered)} rows)")
    write_report(ordered, Path(args.report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
