"""Optional CICFlowMeter runner for new PCAPs.

The CIC-IDS2017 CSVs used by the main experiment are already CICFlowMeter
output.  When a PCAP has no labelled CSV, run CICFlowMeter yourself and use its
77-feature table as the flow side.  Zeek is still needed for HTTP requests; this
module only produces the flow features.

The default command assumes the Python ``cicflowmeter`` CLI is installed:

    cicflowmeter -f input.pcap -c flows.csv

Any command template with ``{pcap}`` and ``{out}`` placeholders can be supplied,
including a Docker invocation.
"""
from __future__ import annotations

import shlex
import subprocess
from pathlib import Path

import pandas as pd

DEFAULT_COMMAND = "cicflowmeter -f {pcap} -c {out}"


def run_cicflowmeter(
    pcap: str | Path,
    out_csv: str | Path,
    *,
    command: str = DEFAULT_COMMAND,
    timeout: float | None = None,
) -> Path:
    """Run CICFlowMeter on one PCAP and return the output CSV path."""
    pcap = Path(pcap)
    out_csv = Path(out_csv)
    if not pcap.exists():
        raise FileNotFoundError(f"PCAP not found: {pcap}")
    out_csv.parent.mkdir(parents=True, exist_ok=True)
    rendered = command.format(pcap=str(pcap), out=str(out_csv))
    print(f"[cicflowmeter] {rendered}")
    subprocess.run(
        shlex.split(rendered, posix=False),
        check=True,
        timeout=timeout,
    )
    if not out_csv.exists():
        raise FileNotFoundError(
            f"CICFlowMeter did not write {out_csv}; check the command template"
        )
    return out_csv


def load_flows(path: str | Path) -> pd.DataFrame:
    """Load a CICFlowMeter CSV."""
    return pd.read_csv(path, low_memory=False)
