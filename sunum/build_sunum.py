"""Builds sunum/lorica-sunum.html: one file that works offline (fonts, pictures and scripts inside).

Source: sunum/kaynak/ (index.html, deck.css, deck.js, charts.js), sunum/fonts/*.woff and the
figures in docs/rapor/sekiller/. Run from the repository root:
    .venv/bin/python -I sunum/build_sunum.py
"""
import base64
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE / "kaynak"
OUT = HERE / "lorica-sunum.html"
MIME = {".woff": "font/woff", ".png": "image/png", ".jpg": "image/jpeg", ".svg": "image/svg+xml"}


def data_uri(path: Path) -> str:
    return f"data:{MIME[path.suffix]};base64," + base64.b64encode(path.read_bytes()).decode("ascii")


def inline_css(css: str, base: Path) -> str:
    def repl(m):
        ref = m.group(1)
        return f'url("{data_uri((base / ref).resolve())}")'
    return re.sub(r'url\("([^"]+\.woff)"\)', repl, css)


def main() -> None:
    html = (SRC / "index.html").read_text(encoding="utf-8")

    def css_repl(m):
        css = (SRC / m.group(1)).read_text(encoding="utf-8")
        return "<style>\n" + inline_css(css, SRC) + "\n</style>"
    html, n_css = re.subn(r'<link rel="stylesheet" href="([^"]+)">', css_repl, html)

    def js_repl(m):
        js = (SRC / m.group(1)).read_text(encoding="utf-8")
        assert "</script" not in js
        return "<script>\n" + js + "\n</script>"
    html, n_js = re.subn(r'<script src="([^"]+)"></script>', js_repl, html)

    cache = {}

    def img_repl(m):
        ref = m.group(1)
        if ref not in cache:
            cache[ref] = data_uri((SRC / ref).resolve())
        return f'src="{cache[ref]}"'
    html, n_img = re.subn(r'src="(\.\./[^"]+\.(?:png|jpg|svg))"', img_repl, html)

    leftover = re.findall(r'(?:src|href)="(?!data:|#|https?:)[^"]+"', html)
    assert not leftover, leftover
    OUT.write_text(html, encoding="utf-8")
    print(f"{OUT.name}: {OUT.stat().st_size / 1024:.0f} KB (css {n_css}, js {n_js}, resim {n_img}, farklı resim {len(cache)})")


if __name__ == "__main__":
    main()
