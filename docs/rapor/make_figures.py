"""Diagrams of the Turkish project report (docs/rapor/sekiller/*.png).

Run: .venv/bin/python -I docs/rapor/make_figures.py
"""
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.font_manager import findfont, FontProperties  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402

OUT = Path(__file__).resolve().parent / "sekiller"
BORDER, FILL, ARROW, ACCENT = "#2E6E9E", "#F6F7F9", "#2E6E9E", "#E8F0F7"
FONT = "Liberation Serif" if "Liberation" in findfont(FontProperties(family="Liberation Serif")) \
    else "DejaVu Serif"
plt.rcParams.update({"font.family": FONT, "font.size": 10})


class Diagram:
    def __init__(self, w, h):
        self.fig, self.ax = plt.subplots(figsize=(w, h), dpi=200)
        self.ax.set_xlim(-0.1, w + 0.1)
        self.ax.set_ylim(-0.45, h + 0.4)
        self.ax.axis("off")
        self.boxes = {}

    def box(self, key, x, y, text, w=2.6, h=0.62, accent=False, bold=False):
        """Box centred at (x, y)."""
        self.ax.add_patch(FancyBboxPatch((x - w / 2, y - h / 2), w, h,
                                         boxstyle="round,pad=0.02,rounding_size=0.06",
                                         fc=ACCENT if accent else FILL, ec=BORDER, lw=1.1,
                                         clip_on=False))
        self.ax.text(x, y, text, ha="center", va="center", fontsize=9.5,
                     fontweight="bold" if bold else "normal", linespacing=1.25, clip_on=False)
        self.boxes[key] = (x, y, w, h)

    def _edge(self, key, side):
        x, y, w, h = self.boxes[key]
        return {"top": (x, y + h / 2), "bottom": (x, y - h / 2),
                "left": (x - w / 2, y), "right": (x + w / 2, y)}[side]

    def arrow(self, a, b, sa="bottom", sb="top", rad=0.0, label=None):
        p, q = self._edge(a, sa), self._edge(b, sb)
        self.ax.add_patch(FancyArrowPatch(p, q, arrowstyle="-|>", mutation_scale=11, lw=1.1,
                                          color=ARROW, connectionstyle=f"arc3,rad={rad}",
                                          shrinkA=1, shrinkB=1, clip_on=False))
        if label:
            self.ax.text((p[0] + q[0]) / 2 + 0.08, (p[1] + q[1]) / 2, label, fontsize=8.5,
                         color="#333333", ha="left", va="center")

    def save(self, name):
        self.fig.savefig(OUT / name, bbox_inches="tight", pad_inches=0.05, facecolor="white")
        plt.close(self.fig)


def architecture():
    d = Diagram(7.2, 6.0)
    d.box("in", 3.6, 5.6, "Ağ trafiği (PCAP ve akış kayıtları)", w=3.6, bold=True)
    d.box("flowfeat", 1.65, 4.6, "Akış özellikleri\n(77 sayısal özellik)", w=2.9, h=0.75)
    d.box("zeek", 5.55, 4.6, "HTTP istekleri\n(Zeek ile çıkarılır)", w=2.9, h=0.75)
    d.box("flow", 1.65, 3.4, "Akış katmanı (Yiğit)\n5 ikili model: DDoS, DoS,\nbrute force, botnet, infiltration",
          w=2.9, h=1.0, accent=True)
    d.box("split", 5.55, 3.55, "İstek ayırıcı\n(konum, ad, değer) alanları", w=2.9, h=0.75)
    d.box("http", 5.55, 2.3, "HTTP katmanı\nv6 (Efe), el yapımı özellik modeli\n(Tuna), ortak model, iki kural",
          w=2.9, h=1.0, accent=True)
    d.box("or", 3.6, 1.05, "VEYA birleşimi (OR-of-alarms)", w=3.4)
    d.box("out", 3.6, 0.2, "Akış başına karar ve alarmı veren alan", w=3.9, bold=True)
    d.arrow("in", "flowfeat", rad=0.15)
    d.arrow("in", "zeek", rad=-0.15)
    d.arrow("flowfeat", "flow")
    d.arrow("zeek", "split")
    d.arrow("split", "http")
    d.arrow("flow", "or", rad=0.2)
    d.arrow("http", "or", rad=-0.2)
    d.arrow("or", "out")
    d.save("sekil-3-1-mimari.png")


def data_pipeline():
    d = Diagram(7.2, 5.2)
    d.box("raw", 3.6, 4.85, "13 açık veri kümesi", w=3.0, bold=True)
    d.box("fmt", 3.6, 4.0, "Ortak JSON Lines biçimi\n(her klasörde manifest.json: sayılar ve özetler)", w=4.4, h=0.75)
    d.box("normal", 1.75, 2.85, "Normal trafik: 1.040.242 istek,\n692 site → 531 eğitim, 80 doğrulama,\n81 test sitesi",
          w=3.4, h=1.0)
    d.box("attack", 5.45, 2.85, "Saldırı değerleri (yaklaşık 112.000)\ntest kümeleriyle çakışma kontrolü:\n1.723 değer çıkarıldı",
          w=3.4, h=1.0)
    d.box("inj", 5.45, 1.45, "Enjeksiyon: normal isteğin\nbir alanına saldırı değeri", w=3.2, h=0.75, accent=True)
    d.box("swap", 1.75, 1.45, "Takas kontrolü: alana başka\nsitenin normal değeri", w=3.2, h=0.75, accent=True)
    d.box("train", 3.6, 0.3, "Alan düzeyinde eğitim ve doğrulama verisi", w=4.2, bold=True)
    d.arrow("raw", "fmt")
    d.arrow("fmt", "normal", rad=0.12)
    d.arrow("fmt", "attack", rad=-0.12)
    d.arrow("normal", "swap")
    d.arrow("attack", "inj")
    d.arrow("normal", "inj", sa="bottom", sb="left", rad=0.1)
    d.arrow("swap", "train", rad=0.15)
    d.arrow("inj", "train", rad=-0.15)
    d.save("sekil-3-2-veri-hatti.png")


def request_scoring():
    d = Diagram(7.2, 7.4)
    d.box("req", 2.6, 7.3, "HTTP isteği", w=2.4, bold=True)
    d.box("split", 2.6, 6.3, "Alanlara ayırma: yol, parametreler,\nçerezler, başlıklar, gövde", w=3.6, h=0.75)
    d.box("norm", 2.6, 5.1, "Normalleştirme: URL ve HTML çözme,\nsatır sonu işareti, 3 karakterden kısa\ndeğerler puanlanmaz",
          w=3.6, h=1.0)
    d.box("feat", 2.6, 3.9, "Karakter 1-5-gram özellikleri\n(hashing)", w=3.6, h=0.75)
    d.box("lr", 2.6, 2.85, "Lojistik regresyon: alan puanı", w=3.6, accent=True)
    d.box("max", 2.6, 1.8, "İstek puanı = en yüksek alan puanı\neşik: doğrulama normallerinde %1", w=3.6, h=0.75)
    d.box("rules", 6.0, 3.9, "İki kural\n\nYol kuralı: /.env, /.git/\ngibi dosya yoklamaları\n\nSeri nesne kuralı:\npickle, Java, PHP, .NET\nnesne yapısı",
          w=2.3, h=2.6)
    d.box("or", 4.3, 0.75, "VEYA", w=1.4)
    d.box("out", 4.3, -0.15, "Karar ve sorumlu alan", w=3.0, bold=True)
    for a, b in (("req", "split"), ("split", "norm"), ("norm", "feat"), ("feat", "lr"), ("lr", "max")):
        d.arrow(a, b)
    d.arrow("split", "rules", sa="right", sb="top", rad=-0.3)
    d.arrow("max", "or", sa="bottom", sb="left", rad=0.2)
    d.arrow("rules", "or", sa="bottom", sb="right", rad=-0.2)
    d.arrow("or", "out")
    d.save("sekil-3-3-istek-puanlama.png")


def cnn():
    d = Diagram(7.2, 6.4)
    d.box("in", 3.6, 6.1, "Alan değeri (normalleştirilmiş, en çok 2048 bayt)", w=5.6, bold=True)
    d.box("emb", 3.6, 5.25, "Bayt gömme katmanı (257 x 48)", w=3.6)
    d.box("c3", 1.4, 4.2, "Conv1d, genişlik 3\n256 filtre, ReLU", w=2.1, h=0.75, accent=True)
    d.box("c5", 3.6, 4.2, "Conv1d, genişlik 5\n256 filtre, ReLU", w=2.1, h=0.75, accent=True)
    d.box("c7", 5.8, 4.2, "Conv1d, genişlik 7\n256 filtre, ReLU", w=2.1, h=0.75, accent=True)
    d.box("pool", 3.6, 3.1, "Maskeli global max pooling (3 x 256 = 768)", w=4.4)
    d.box("cat", 3.6, 2.15, "Birleştirme: konum gömmesi (16), çözme geçişleri,\nuzunluk özelliği", w=4.6, h=0.75)
    d.box("dense", 3.6, 1.1, "Yoğun katman (256), ReLU, dropout 0,2", w=4.0, accent=True)
    d.box("out", 3.6, 0.25, "Tek çıktı: alan puanı (logit)", w=3.4, bold=True)
    d.arrow("in", "emb")
    for c, r in (("c3", 0.15), ("c5", 0.0), ("c7", -0.15)):
        d.arrow("emb", c, rad=r)
        d.arrow(c, "pool")
    d.arrow("pool", "cat")
    d.arrow("cat", "dense")
    d.arrow("dense", "out")
    d.save("sekil-3-4-cnn.png")


def versions():
    """Detection per test set for v1-v6 (option C), read from docs/final-results.md section 1."""
    lines = (OUT.parents[1] / "final-results.md").read_text(encoding="utf-8").splitlines()
    start = next(i for i, l in enumerate(lines) if l.startswith("## 1."))
    rows = []
    for l in lines[start:]:
        if l.startswith("| v"):
            rows.append([c.strip() for c in l.strip("|").split("|")])
        elif rows and not l.startswith("|"):
            break
    header = next(l for l in lines[start:] if l.startswith("| Version"))
    cols = [c.strip() for c in header.strip("|").split("|")]
    sets = {"CSIC 2010": "CSIC 2010", "SR-BH 2020 (X-WAD)": "SR-BH 2020 (X-WAD)",
            "ECML/PKDD 2007": "ECML/PKDD 2007", "ModSec-WP": "ModSec-WP", "ATRDF": "ATRDF",
            "modsec-logs (attacks only)": "ModSecurity kayıtları"}
    palette = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17"]
    markers = ["o", "s", "^", "D", "v", "P"]
    xs = [r[0].split()[0] for r in rows]
    fig, ax = plt.subplots(figsize=(6.4, 3.6), dpi=200)
    for k, (col, name) in enumerate(sets.items()):
        j = cols.index(col)
        ys = [float(r[j].split("%")[0]) for r in rows]
        ax.plot(xs, ys, color=palette[k], lw=2, marker=markers[k], ms=6, label=name,
                markeredgecolor="white", markeredgewidth=0.8)
    ax.set_ylim(0, 100)
    ax.set_xlabel("Model sürümü")
    ax.set_ylabel("Tespit oranı (%)")
    ax.grid(axis="y", color="#e3e6ea", lw=0.8)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color("#9aa3ad")
    ax.tick_params(colors="#3d4650")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.2), ncol=3, frameon=False, fontsize=9)
    fig.savefig(OUT / "sekil-4-1-surumler.png", bbox_inches="tight", pad_inches=0.05,
                facecolor="white")
    plt.close(fig)


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    architecture()
    data_pipeline()
    request_scoring()
    cnn()
    versions()
    print("font:", FONT)
