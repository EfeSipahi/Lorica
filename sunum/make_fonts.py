"""Makes the small web fonts that sunum/build_sunum.py puts into the presentation.

The sources are the Noto variable fonts of the system (Fedora: google-noto-vf). The script keeps
only the characters that a Turkish academic talk needs (Latin, Turkish letters, Greek letters for
formulas, arrows, math signs) and the weight range 400-700, and writes WOFF files to sunum/fonts/.
Run once: .venv/bin/python -I sunum/make_fonts.py [font folder]
"""
import sys
from pathlib import Path

from fontTools import subset
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer

SRC = Path(sys.argv[1] if len(sys.argv) > 1 else "/usr/share/fonts/google-noto-vf")
OUT = Path(__file__).resolve().parent / "fonts"
FONTS = {
    "noto-serif.woff": "NotoSerif[wght].ttf",
    "noto-serif-italic.woff": "NotoSerif-Italic[wght].ttf",
    "noto-sans.woff": "NotoSans[wght].ttf",
    "noto-sans-italic.woff": "NotoSans-Italic[wght].ttf",
    "noto-sans-mono.woff": "NotoSansMono[wght].ttf",
}
UNICODES = (list(range(0x20, 0x7F)) + list(range(0xA0, 0x180)) + list(range(0x391, 0x3CA))
            + list(range(0x2000, 0x2070)) + list(range(0x2070, 0x20A0)) + [0x20AC]
            + list(range(0x2190, 0x21A0)) + [0x2016, 0x2026, 0x2122, 0x2212, 0x2215, 0x221A,
                                             0x221E, 0x2248, 0x2260, 0x2264, 0x2265, 0x22C5])

OUT.mkdir(exist_ok=True)
for out_name, src_name in FONTS.items():
    font = TTFont(SRC / src_name, lazy=False)
    opts = subset.Options()
    opts.flavor = "woff"
    opts.layout_features = ["kern", "liga", "calt", "ccmp", "locl", "mark", "mkmk", "tnum", "lnum"]
    opts.name_IDs = ["*"]
    opts.notdef_outline = True
    sub = subset.Subsetter(options=opts)
    sub.populate(unicodes=UNICODES)
    sub.subset(font)
    font = instancer.instantiateVariableFont(font, {"wght": (400, 700)})
    subset.save_font(font, OUT / out_name, opts)
    print(out_name, (OUT / out_name).stat().st_size)
