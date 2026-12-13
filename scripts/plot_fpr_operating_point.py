"""Plot the false-positive operating point of the fusion system."""
from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "reports" / "fusion" / "fpr-operating-point.png"

days = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday"]
baseline = [2.31, 2.27, 2.72, 2.80, 2.55]
threshold_only = [1.40, 1.61, 1.65, 2.12, 1.78]
aggregated = [1.21, 1.38, 1.34, 1.80, 1.52]
recall = [None, 41.4, 60.7, 58.7, 99.0]

x = np.arange(len(days))
width = 0.26

fig, (ax1, ax2) = plt.subplots(
    1, 2, figsize=(11.5, 4.4), gridspec_kw={"width_ratios": [1.55, 1]}
)

ax1.bar(x - width, baseline, width, label="All thresholds 0.5", color="#9db4d6")
ax1.bar(x, threshold_only, width, label="Infiltration 0.997", color="#5b7fb5")
ax1.bar(x + width, aggregated, width, label="+ DDoS/DoS/botnet aggregation (k≥3)", color="#1f3864")

for offset, values in ((-width, baseline), (0, threshold_only), (width, aggregated)):
    for xi, value in zip(x, values):
        ax1.text(xi + offset, value + 0.05, f"{value:.2f}", ha="center", va="bottom", fontsize=7.5)

ax1.set_xticks(x)
ax1.set_xticklabels(days)
ax1.set_ylabel("Benign false-positive rate (%)")
ax1.set_title("FPR by operating configuration")
ax1.set_ylim(0, 3.3)
ax1.legend(fontsize=8, loc="upper left", frameon=False)
ax1.grid(axis="y", alpha=0.25, linewidth=0.6)
ax1.set_axisbelow(True)

recall_days = [d for d, r in zip(days, recall) if r is not None]
recall_values = [r for r in recall if r is not None]
bars = ax2.bar(np.arange(len(recall_days)), recall_values, color="#2e5c8a", width=0.55)
for bar, value in zip(bars, recall_values):
    ax2.text(bar.get_x() + bar.get_width() / 2, value + 1, f"{value:.1f}%", ha="center", fontsize=8)
ax2.set_xticks(np.arange(len(recall_days)))
ax2.set_xticklabels(recall_days)
ax2.set_ylabel("Attack recall (%)")
ax2.set_title("Recall with DDoS/DoS/botnet aggregation")
ax2.set_ylim(0, 110)
ax2.grid(axis="y", alpha=0.25, linewidth=0.6)
ax2.set_axisbelow(True)

fig.tight_layout()
OUTPUT.parent.mkdir(parents=True, exist_ok=True)
fig.savefig(OUTPUT, dpi=200)
print(f"[plot] {OUTPUT}")
