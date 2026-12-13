"""Page of each heading of lorica-rapor.md in a PDF of the report (for the table of contents).

Usage: python -I toc_pages.py <report.pdf> <pages.json>
Body pages are numbered from 1 at the first chapter, as in the Word footer.
"""
import json
import re
import subprocess
import sys
from pathlib import Path

pdf, out = sys.argv[1], sys.argv[2]
heads = [m.group(2).strip() for m in re.finditer(r"^(#{1,2}) (.*)$",
         (Path(__file__).parent / "lorica-rapor.md").read_text(encoding="utf-8"), re.M)]
text = subprocess.run(["pdftotext", "-layout", pdf, "-"], capture_output=True, text=True,
                      check=True).stdout
pages = [[" ".join(l.split()) for l in p.splitlines()] for p in text.split("\f")]
found, start = {}, None
for i, lines in enumerate(pages):
    for line in lines:
        for h in heads:
            # A heading line is exactly the heading; a contents line ends with a page number.
            if h not in found and line == " ".join(h.split()):
                if start is None and h == heads[0]:
                    start = i
                if start is not None:
                    found[h] = i - start + 1
missing = [h for h in heads if h not in found]
if missing:
    sys.exit(f"headings not found: {missing}")
Path(out).write_text(json.dumps(found, ensure_ascii=False, indent=1), encoding="utf-8")
print(f"{len(found)} headings, body pages {len(pages) - start - 1 if pages[-1] == [''] else len(pages) - start}")
