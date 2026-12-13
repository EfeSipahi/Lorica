"""Paper-style version of the fusion operating-point figure."""
from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "sunum" / "fpr-operating-point-paper.png"

PAPER = "#F7F4EE"
INK = "#1B1B1B"
MUTED = "#6E665B"
RULE = "#D9D1C3"
ACCENT = "#B34A2C"
TEAL = "#2C6A63"
BLUE = "#7C93A8"
SAND = "#D8C9BA"

days = ["Pzt", "Sal", "Çar", "Per", "Cum"]
baseline = [2.31, 2.27, 2.72, 2.80, 2.55]
mixed = [1.14, 1.26, 1.28, 1.70, 1.43]
aggregated = [1.02, 1.10, 1.10, 1.54, 1.28]
recall_days = ["Sal", "Çar", "Per", "Cum"]
recall = [41.4, 60.7, 58.7, 98.4]

plt.rcParams.update({
    "font.family": "Calibri",
    "font.size": 10,
    "axes.edgecolor": RULE,
    "axes.labelcolor": MUTED,
    "xtick.color": MUTED,
    "ytick.color": MUTED,
    "text.color": INK,
})

x = np.arange(len(days))
width = 0.26

fig, (ax1, ax2) = plt.subplots(
    1, 2, figsize=(11.8, 4.1), gridspec_kw={"width_ratios": [1.7, 1]}
)
fig.patch.set_facecolor(PAPER)
for ax in (ax1, ax2):
    ax.set_facecolor(PAPER)

ax1.bar(x - width, baseline, width, label="0,5 (all)", color=SAND, edgecolor="none")
ax1.bar(x, mixed, width, label="Infiltration 0,997", color=BLUE, edgecolor="none")
ax1.bar(x + width, aggregated, width, label="0,997 + aggregation", color=ACCENT,
        edgecolor="none")

for offset, values in ((-width, baseline), (0, mixed), (width, aggregated)):
    for xi, value in zip(x, values):
        ax1.text(xi + offset, value + 0.06, f"{value:.2f}".replace(".", ","),
                 ha="center", va="bottom", fontsize=7, color=MUTED)

ax1.set_xticks(x)
ax1.set_xticklabels(days, fontsize=10)
ax1.set_ylabel("False positive rate (%)", fontsize=9.5)
ax1.set_title("Daily false positive rate", loc="left", fontsize=12.5,
              fontfamily="Georgia", color=INK, pad=10)
ax1.set_ylim(0, 3.35)
ax1.legend(fontsize=7.8, loc="upper left", frameon=False, labelcolor=MUTED,
           handlelength=1.2)
ax1.grid(axis="y", color=RULE, alpha=0.65, linewidth=0.6)
ax1.set_axisbelow(True)
for spine in ("top", "right"):
    ax1.spines[spine].set_visible(False)
ax1.spines["left"].set_color(RULE)
ax1.spines["bottom"].set_color(RULE)
ax1.tick_params(length=0)

bars = ax2.bar(np.arange(len(recall_days)), recall, color=TEAL, width=0.52,
               edgecolor="none")
for bar, value in zip(bars, recall):
    ax2.text(bar.get_x() + bar.get_width() / 2, value + 1.5,
             f"{value:.1f}".replace(".", ","), ha="center", fontsize=8,
             color=MUTED)

ax2.set_xticks(np.arange(len(recall_days)))
ax2.set_xticklabels(recall_days, fontsize=10)
ax2.set_ylabel("Flow recall (%)", fontsize=9.5)
ax2.set_title("Flow recall at final operating point", loc="left", fontsize=12.5,
              fontfamily="Georgia", color=INK, pad=10)
ax2.set_ylim(0, 112)
ax2.grid(axis="y", color=RULE, alpha=0.65, linewidth=0.6)
ax2.set_axisbelow(True)
for spine in ("top", "right"):
    ax2.spines[spine].set_visible(False)
ax2.spines["left"].set_color(RULE)
ax2.spines["bottom"].set_color(RULE)
ax2.tick_params(length=0)

fig.tight_layout()
OUTPUT.parent.mkdir(parents=True, exist_ok=True)
fig.savefig(OUTPUT, dpi=220, facecolor=PAPER)
print(f"[plot] {OUTPUT}")
