"""Draw the flow + HTTP fusion architecture diagram."""
from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "reports" / "fusion" / "architecture.png"

fig, ax = plt.subplots(figsize=(12.5, 4.4))
ax.set_xlim(0, 14.4)
ax.set_ylim(0, 5)
ax.axis("off")

BLUE = "#dbe5f1"
DARK = "#1f3864"


def box(x, y, w, h, text):
    patch = FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle="round,pad=0.04,rounding_size=0.12",
        linewidth=1.0,
        edgecolor=DARK,
        facecolor=BLUE,
    )
    ax.add_patch(patch)
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=10)


def arrow(x1, y1, x2, y2):
    ax.add_patch(
        FancyArrowPatch(
            (x1, y1),
            (x2, y2),
            arrowstyle="-|>",
            mutation_scale=12,
            linewidth=1.1,
            color=DARK,
        )
    )


# Lane 1: flow
box(0.2, 3.2, 2.3, 1.0, "Etiketli CSV")
box(3.0, 3.2, 2.6, 1.0, "77 akış özniteliği")
box(6.1, 3.2, 2.6, 1.0, "Beş akış modeli")
box(9.2, 3.2, 2.4, 1.0, "Maksimum /\nbirleşim")
arrow(2.5, 3.7, 3.0, 3.7)
arrow(5.6, 3.7, 6.1, 3.7)
arrow(8.7, 3.7, 9.2, 3.7)

# Lane 2: HTTP
box(0.2, 0.9, 2.3, 1.0, "PCAP")
box(3.0, 0.9, 2.6, 1.0, "Zeek HTTP")
box(6.1, 0.9, 2.6, 1.0, "EFE baseline-v6")
box(9.2, 0.9, 2.4, 1.0, "İstek puanı")
arrow(2.5, 1.4, 3.0, 1.4)
arrow(5.6, 1.4, 6.1, 1.4)
arrow(8.7, 1.4, 9.2, 1.4)

# Fusion
box(12.0, 2.05, 2.1, 1.2, "Füzyon kararı\n(OR)")
arrow(11.6, 3.7, 12.0, 2.95)
arrow(11.6, 1.4, 12.0, 2.35)

ax.text(6.2, 4.75, "Akış katmanı", ha="center", fontsize=10, color=DARK)
ax.text(6.2, 0.35, "Uygulama katmanı", ha="center", fontsize=10, color=DARK)

fig.tight_layout()
OUTPUT.parent.mkdir(parents=True, exist_ok=True)
fig.savefig(OUTPUT, dpi=200)
print(f"[plot] {OUTPUT}")
