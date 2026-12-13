"""Build paired CIC-IDS2017 flow + HTTP request records from a PCAP.

The PCAP is processed with Zeek in Docker.  Zeek writes ``conn.log`` (flow
metadata) and ``http_fields.log`` (HTTP method, target, headers and body).  This
module joins both to the generated CIC CSV labels by 5-tuple and local time,
then writes:

- ``requests.jsonl.gz``: common-format request records for the EFE adapter.
- ``flows.jsonl.gz``: one record per matched CIC flow, with its 77 raw flow
  features and the request ids that belong to it.
- ``join_report.json``: counts and unmatched examples.

The CIC CSV timestamps are UTC; Zeek timestamps are UTC.  The default offset is
0.  Use ``--time-offset-hours`` only if a source uses local time.
"""
from __future__ import annotations

import csv
import gzip
import json
import re
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable
from zoneinfo import ZoneInfo

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
ZEEK_SCRIPT = ROOT / "src" / "fusion" / "zeek" / "http_fields.zeek"
ZEEK_IMAGE = "zeek/zeek:latest"
LOCAL_TZ = ZoneInfo("America/New_York")

META_COLUMNS = {
    "id",
    "Flow ID",
    "Src IP",
    "Src Port",
    "Dst IP",
    "Dst Port",
    "Timestamp",
    "Label",
    "Attempted Category",
}


def _unescape(text: str) -> str:
    text = text.replace("\\\\", "\\")
    return re.sub(
        r"\\x([0-9A-Fa-f]{2})",
        lambda match: chr(int(match.group(1), 16)),
        text,
    )


def read_zeek_log(path: Path) -> list[dict[str, str]]:
    """Read a Zeek TSV log into a list of dicts."""
    if not path.exists():
        return []
    fields: list[str] | None = None
    separator = "\t"
    set_separator = ","
    empty = "-"
    rows: list[dict[str, str]] = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if line.startswith("#separator"):
                separator = _unescape(line.rstrip("\n").split(None, 1)[1])
                continue
            if line.startswith("#set_separator"):
                set_separator = _unescape(line.rstrip("\n").split(None, 1)[1])
                continue
            if line.startswith("#empty_field"):
                empty = line.rstrip("\n").split(None, 1)[1]
                continue
            if line.startswith("#fields"):
                fields = line.rstrip("\n").split(separator)[1:]
                continue
            if line.startswith("#") or not line.strip():
                continue
            if fields is None:
                raise ValueError(f"No #fields header in {path}")
            parts = line.rstrip("\n").split(separator)
            row = dict(zip(fields, parts))
            for key, value in row.items():
                row[key] = "" if value == empty else value
            rows.append(row)
    return rows


def _proto_number(value: str) -> int:
    value = value.strip().lower()
    if value.isdigit():
        return int(value)
    return {"tcp": 6, "udp": 17, "icmp": 1}.get(value, 0)


def _local_time(ts: float, offset_hours: float | None) -> datetime:
    if offset_hours is not None:
        return datetime.fromtimestamp(ts, tz=timezone.utc).replace(
            tzinfo=None
        ) + timedelta(hours=offset_hours)
    return (
        datetime.fromtimestamp(ts, tz=timezone.utc)
        .astimezone(LOCAL_TZ)
        .replace(tzinfo=None)
    )


@dataclass
class CicFlow:
    flow_id: str
    timestamp: datetime
    label: int
    label_name: str
    features: dict[str, Any]
    key: tuple[str, str, int, int, int]
    reverse_key: tuple[str, str, int, int, int]


def _parse_flow_key(flow_id: str) -> tuple[str, str, int, int, int] | None:
    parts = flow_id.rsplit("-", 4)
    if len(parts) != 5:
        return None
    src, dst, sport, dport, proto = parts
    try:
        return (src, dst, int(sport), int(dport), int(proto))
    except ValueError:
        return None


def load_cic_flows(csv_path: Path) -> list[CicFlow]:
    frame = pd.read_csv(csv_path, low_memory=False)
    flows: list[CicFlow] = []
    for record in frame.to_dict(orient="records"):
        flow_id = str(record.get("Flow ID", ""))
        key = _parse_flow_key(flow_id)
        if key is None:
            continue
        timestamp = pd.to_datetime(record.get("Timestamp"), errors="coerce")
        if pd.isna(timestamp):
            continue
        label_name = str(record.get("Label", "")).strip()
        label = 0 if label_name.lower() == "benign" else 1
        src, dst, sport, dport, proto = key
        features = {
            key: value
            for key, value in record.items()
            if key not in META_COLUMNS
        }
        flows.append(
            CicFlow(
                flow_id=flow_id,
                timestamp=timestamp.to_pydatetime(),
                label=label,
                label_name=label_name,
                features=features,
                key=key,
                reverse_key=(dst, src, dport, sport, proto),
            )
        )
    return flows


def index_flows(
    flows: Iterable[CicFlow],
) -> dict[tuple[str, str, int, int, int], list[CicFlow]]:
    index: dict[tuple[str, str, int, int, int], list[CicFlow]] = defaultdict(list)
    for flow in flows:
        index[flow.key].append(flow)
    return index


def find_flow(
    index: dict[tuple[str, str, int, int, int], list[CicFlow]],
    key: tuple[str, str, int, int, int],
    timestamp: datetime,
    window_seconds: float,
) -> tuple[CicFlow | None, float | None]:
    candidates = index.get(key, [])
    if not candidates:
        return None, None
    best = min(candidates, key=lambda flow: abs((flow.timestamp - timestamp).total_seconds()))
    delta = abs((best.timestamp - timestamp).total_seconds())
    if delta > window_seconds:
        return None, delta
    return best, delta


def run_zeek(
    pcap: Path,
    out_dir: Path,
    *,
    image: str = ZEEK_IMAGE,
    force: bool = False,
) -> Path:
    """Run Zeek in Docker and return the log directory."""
    if force and out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    if (out_dir / "http_fields.log").exists() and not force:
        return out_dir
    if not pcap.exists():
        raise FileNotFoundError(f"PCAP not found: {pcap}")
    pcap_dir = pcap.resolve().parent
    work_dir = out_dir.resolve()
    script_dir = ZEEK_SCRIPT.resolve().parent
    command = [
        "docker",
        "run",
        "--rm",
        "-v",
        f"{pcap_dir}:/pcap:ro",
        "-v",
        f"{work_dir}:/out",
        "-v",
        f"{script_dir}:/zeek:ro",
        image,
        "zeek",
        "-r",
        f"/pcap/{pcap.name}",
        "/zeek/http_fields.zeek",
    ]
    # Zeek needs its default local scripts for the HTTP analyzer.
    command = [
        "docker",
        "run",
        "--rm",
        "-w",
        "/out",
        "-v",
        f"{pcap_dir}:/pcap:ro",
        "-v",
        f"{work_dir}:/out",
        "-v",
        f"{script_dir}:/zeek:ro",
        image,
        "zeek",
        "-r",
        f"/pcap/{pcap.name}",
        "/usr/local/zeek/share/zeek/site/local.zeek",
        "/zeek/http_fields.zeek",
    ]
    print("[cic2017] " + " ".join(command))
    subprocess.run(command, check=True)
    return out_dir


def build_requests(
    zeek_dir: Path,
    csv_path: Path,
    *,
    day: str,
    time_window: float = 120.0,
    time_offset_hours: float | None = 0.0,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    """Join Zeek HTTP requests to CIC flow labels."""
    conn_rows = read_zeek_log(zeek_dir / "conn.log")
    conn = {row["uid"]: row for row in conn_rows if row.get("uid")}
    http_rows = read_zeek_log(zeek_dir / "http_fields.log")
    if not http_rows:
        raise FileNotFoundError(
            f"No http_fields.log in {zeek_dir}; check the Zeek script and image"
        )
    flows = load_cic_flows(csv_path)
    index = index_flows(flows)
    requests: list[dict[str, Any]] = []
    flows_out: dict[str, dict[str, Any]] = {}
    unmatched = 0
    deltas: list[float] = []
    label_counts = Counter()

    for i, row in enumerate(http_rows):
        uid = _unescape(row.get("uid", ""))
        conn_row = conn.get(uid, {})
        orig_h = _unescape(conn_row.get("id.orig_h", row.get("orig_h", "")))
        orig_p = _unescape(conn_row.get("id.orig_p", row.get("orig_p", "0")))
        resp_h = _unescape(conn_row.get("id.resp_h", row.get("resp_h", "")))
        resp_p = _unescape(conn_row.get("id.resp_p", row.get("resp_p", "0")))
        proto = _proto_number(_unescape(conn_row.get("proto", "tcp")))
        try:
            key = (orig_h, resp_h, int(float(orig_p)), int(float(resp_p)), proto)
        except ValueError:
            key = None
        ts = float(_unescape(conn_row.get("ts", row.get("ts", "0.0"))) or 0.0)
        local = _local_time(ts, time_offset_hours)
        flow = None
        delta = None
        if key is not None:
            flow, delta = find_flow(index, key, local, time_window)
            if flow is None:
                reverse = (key[1], key[0], key[3], key[2], key[4])
                flow, delta = find_flow(index, reverse, local, time_window)
        if flow is None:
            unmatched += 1
            label = None
            attack_types: list[str] = []
            flow_id = None
        else:
            deltas.append(float(delta or 0.0))
            label_counts[flow.label_name] += 1
            label = flow.label
            attack_types = [] if flow.label == 0 else [flow.label_name]
            flow_id = flow.flow_id
            if flow_id not in flows_out:
                flows_out[flow_id] = {
                    "flow_id": flow_id,
                    "timestamp": flow.timestamp.isoformat(),
                    "label": flow.label,
                    "label_name": flow.label_name,
                    "features": flow.features,
                    "request_ids": [],
                }
        headers = []
        raw_headers = row.get("headers", "")
        for part in raw_headers.split(",") if raw_headers else []:
            name, sep, value = _unescape(part).partition(":")
            if sep:
                headers.append([name.strip(), value.strip()])
        uri = _unescape(row.get("uri", ""))
        version = _unescape(row.get("version", ""))
        method = _unescape(row.get("method", ""))
        sample_id = f"cic-ids-2017:{day}:{uid or 'nouid'}:{i}"
        request = {
            "sample_id": sample_id,
            "source": "cic-ids-2017",
            "group": day,
            "method": method,
            "request_target": uri,
            "http_version": version,
            "headers": headers,
            "body": _unescape(row.get("body", "")),
            "label": label,
            "label_name": flow.label_name if flow else None,
            "attack_types": attack_types,
            "meta": {
                "uid": uid,
                "orig_h": orig_h,
                "orig_p": orig_p,
                "resp_h": resp_h,
                "resp_p": resp_p,
                "proto": proto,
                "local_time": local.isoformat(),
                "flow_id": flow_id,
                "match_delta_seconds": delta,
            },
        }
        requests.append(request)
        if flow_id is not None and flow_id in flows_out:
            flows_out[flow_id]["request_ids"].append(sample_id)

    report = {
        "day": day,
        "http_requests": len(requests),
        "matched_requests": len(requests) - unmatched,
        "unmatched_requests": unmatched,
        "matched_flows": len(flows_out),
        "label_counts": dict(label_counts),
        "delta_seconds": {
            "min": min(deltas) if deltas else None,
            "max": max(deltas) if deltas else None,
            "mean": sum(deltas) / len(deltas) if deltas else None,
        },
        "time_window_seconds": time_window,
        "time_offset_hours": time_offset_hours,
    }
    return requests, list(flows_out.values()), report


def write_jsonl_gz(path: Path, records: Iterable[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(path, "wt", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")


def build(
    pcap: Path,
    csv_path: Path,
    out_dir: Path,
    *,
    day: str,
    force: bool = False,
    image: str = ZEEK_IMAGE,
    time_window: float = 120.0,
    time_offset_hours: float | None = 0.0,
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    zeek_dir = out_dir / "zeek"
    run_zeek(pcap, zeek_dir, image=image, force=force)
    requests, flows, report = build_requests(
        zeek_dir,
        csv_path,
        day=day,
        time_window=time_window,
        time_offset_hours=time_offset_hours,
    )
    write_jsonl_gz(out_dir / "requests.jsonl.gz", requests)
    write_jsonl_gz(out_dir / "flows.jsonl.gz", flows)
    (out_dir / "join_report.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    print(f"[cic2017] {json.dumps(report, indent=2)}")
    return report
