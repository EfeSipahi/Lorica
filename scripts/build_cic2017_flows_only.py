"""Build flow-only records for a CIC-IDS2017 day from its labelled CSV.

Tuesday (FTP/SSH brute force) and Wednesday (DoS) are network-layer days: the
HTTP side of the fusion model does not apply, and the PCAPs are not needed to
evaluate the flow specialists. This script reads the already-normalised rows
from ``data/processed/dataset.parquet`` and writes the same files the fusion
evaluation expects:

- ``flows.jsonl.gz``: one record per flow with the 77 canonical features and an
  empty ``request_ids`` list;
- ``requests.jsonl.gz``: empty, so the text arm contributes nothing;
- ``join_report.json``: counts and the source file.
"""
from __future__ import annotations

import argparse
import gzip
import json
import shutil
import sys
from pathlib import Path

import duckdb
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.flowclassifier.schema import FEATURE_COLUMNS  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parquet", default="data/processed/dataset.parquet")
    parser.add_argument("--source-file", required=True)
    parser.add_argument("--day", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument(
        "--paired-dir",
        default=None,
        help="Existing paired day whose request_ids are attached by (flow_id, timestamp)",
    )
    args = parser.parse_args()

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    columns = ", ".join(f'"{name}"' for name in FEATURE_COLUMNS)
    con = duckdb.connect()
    frame = con.execute(
        f"""
        SELECT timestamp, flow_id, original_label, binary_label, {columns}
        FROM '{args.parquet}'
        WHERE source_file = ?
        ORDER BY timestamp, flow_id
        """,
        [args.source_file],
    ).fetchdf()
    if frame.empty:
        raise SystemExit(f"No rows for {args.source_file} in {args.parquet}")

    frame = frame.where(pd.notnull(frame), None)
    paired_map: dict[tuple[str, str], list[str]] = {}
    if args.paired_dir:
        paired_dir = Path(args.paired_dir)
        with gzip.open(paired_dir / "flows.jsonl.gz", "rt", encoding="utf-8") as handle:
            for line in handle:
                record = json.loads(line)
                paired_map[(record["flow_id"], record["timestamp"])] = record.get(
                    "request_ids", []
                )
    labels: dict[str, int] = {}
    attacks = 0
    with_http = 0
    with gzip.open(out_dir / "flows.jsonl.gz", "wt", encoding="utf-8") as handle:
        for index, row in frame.iterrows():
            label = int(row["binary_label"])
            name = row["original_label"]
            labels[name] = labels.get(name, 0) + 1
            attacks += label
            timestamp = row["timestamp"]
            timestamp_text = timestamp.isoformat() if timestamp is not None else None
            flow_id = row["flow_id"] or f"{args.source_file}:{index}"
            request_ids = paired_map.get((flow_id, timestamp_text), [])
            if request_ids:
                with_http += 1
            record = {
                "flow_id": flow_id,
                "timestamp": timestamp_text,
                "label": label,
                "label_name": name,
                "features": {
                    name_: (None if row[name_] is None else float(row[name_]))
                    for name_ in FEATURE_COLUMNS
                },
                "request_ids": request_ids,
            }
            handle.write(json.dumps(record) + "\n")

    if args.paired_dir:
        shutil.copyfile(
            Path(args.paired_dir) / "requests.jsonl.gz",
            out_dir / "requests.jsonl.gz",
        )
    else:
        with gzip.open(out_dir / "requests.jsonl.gz", "wt", encoding="utf-8") as handle:
            handle.write("")

    report = {
        "day": args.day,
        "source_file": args.source_file,
        "mode": "full-day flows from the official labelled CSV",
        "flows": int(len(frame)),
        "attacks": int(attacks),
        "flows_with_http": int(with_http),
        "requests": (
            sum(len(ids) for ids in paired_map.values()) if args.paired_dir else 0
        ),
        "paired_dir": args.paired_dir,
        "label_counts": dict(sorted(labels.items(), key=lambda item: -item[1])),
    }
    (out_dir / "join_report.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    print(
        f"[flows-only] {args.day}: {len(frame):,} flows, {attacks:,} attacks -> {out_dir}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
