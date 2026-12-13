"""Build paired CIC-IDS2017 flow + HTTP records from one PCAP.

Example (Thursday, web attacks + infiltration):

    python scripts/build_cic2017_fusion.py `
      --pcap data/raw/cic-ids-2017/Thursday-WorkingHours.pcap `
      --csv data/raw/cic-ids-2017/Infiltration-Webattacks-Thursday.csv `
      --day 2017-07-06 `
      --out data/processed/fusion/cic-ids-2017-thursday
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.fusion.cic2017 import build  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pcap", required=True)
    parser.add_argument("--csv", required=True)
    parser.add_argument("--day", required=True, help="Label for the day, e.g. 2017-07-06")
    parser.add_argument("--out", required=True)
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--image", default="zeek/zeek:latest")
    parser.add_argument("--time-window", type=float, default=120.0)
    parser.add_argument(
        "--time-offset-hours",
        type=float,
        default=0.0,
        help="Offset added to Zeek UTC timestamps; CIC CSVs are UTC (default 0)",
    )
    args = parser.parse_args()
    build(
        Path(args.pcap),
        Path(args.csv),
        Path(args.out),
        day=args.day,
        force=args.force,
        image=args.image,
        time_window=args.time_window,
        time_offset_hours=args.time_offset_hours,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
