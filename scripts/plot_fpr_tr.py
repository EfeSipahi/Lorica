"""Turkish version of the fusion false-positive operating-point figure."""
from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "sunum" / "fpr-operating-point-tr.png"

days = ["Pzt", "Sal", "Çar", "Per", "Cum"]
baseline = [2.31, 2.27, 2.72, 2.80, 2.55]
mixed = [1.14, 1.26, 1.28, 1.70, 1.43]
aggregated = [1.02, 1.10, 1.10, 1.54, 1.28]
recall_days = ["Sal", "Çar", "Per", "Cum"]
recall = [41.4, 60.7, 58.7, 98.4]

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 11,
    "axes.titlesize": 13,
    "axes.labelsize": 11,
    "xtick.labelsize": 11,
    "ytick.labelsize": 10,
})

x = np.arange(len(days))
width = 0.26

fig, (ax1, ax2) = plt.subplots(
    1, 2, figsize=(11.6, 4.25), gridspec_kw={"width_ratios": [1.6, 1]}
)

ax1.bar(x - width, baseline, width, label="0,5 (all)", color="#9DB4D6")
ax1.bar(x, mixed, width, label="Infiltration 0,997", color="#5B7FB5")
ax1.bar(x + width, aggregated, width, label="0,997 + aggregation", color="#142B4F")

for offset, values in ((-width, baseline), (0, mixed), (width, aggregated)):
    for xi, value in zip(x, values):
        ax1.text(xi + offset, value + 0.06, f"{value:.2f}".replace(".", ","),
                 ha="center", va="bottom", fontsize=7.5)

ax1.set_xticks(x)
ax1.set_xticklabels(days)
ax1.set_ylabel("False positive rate (%)")
ax1.set_title("Daily false positive rate")
ax1.set_ylim(0, 3.35)
ax1.legend(fontsize=8.5, loc="upper left", frameon=False)
ax1.grid(axis="y", alpha=0.22, linewidth=0.6)
ax1.set_axisbelow(True)
for spine in ("top", "right"):
    ax1.spines[spine].set_visible(False)

bars = ax2.bar(np.arange(len(recall_days)), recall, color="#1F7A6B", width=0.55)
for bar, value in zip(bars, recall):
    ax2.text(bar.get_x() + bar.get_width() / 2, value + 1.5,
             f"{value:.1f}".replace(".", ","), ha="center", fontsize=8.5)

ax2.set_xticks(np.arange(len(recall_days)))
ax2.set_xticklabels(recall_days)
ax2.set_ylabel("Flow recall (%)")
ax2.set_title("Flow recall at final operating point")
ax2.set_ylim(0, 110)
ax2.grid(axis="y", alpha=0.22, linewidth=0.6)
ax2.set_axisbelow(True)
for spine in ("top", "right"):
    ax2.spines[spine].set_visible(False)

fig.tight_layout()
OUTPUT.parent.mkdir(parents=True, exist_ok=True)
fig.savefig(OUTPUT, dpi=220, facecolor="white")
print(f"[plot] {OUTPUT}")
