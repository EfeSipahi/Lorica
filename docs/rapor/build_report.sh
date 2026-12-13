#!/bin/bash
# Builds Lorica-Proje-Raporu.docx and .pdf in docs/rapor (two passes for the page numbers of
# the table of contents). Needs node with the "docx" package (NODE_PATH), LibreOffice, poppler.
# Usage: docs/rapor/build_report.sh [python]
set -euo pipefail
cd "$(dirname "$0")"
PY=${1:-python3}
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
LO="-env:UserInstallation=file://$TMP/lo"
node build_report.js "$TMP/pass1.docx"
soffice --headless "$LO" --convert-to pdf --outdir "$TMP" "$TMP/pass1.docx" >/dev/null
"$PY" -I toc_pages.py "$TMP/pass1.pdf" "$TMP/pages.json"
node build_report.js Lorica-Proje-Raporu.docx "$TMP/pages.json"
zip -q -d Lorica-Proje-Raporu.docx '*/' >/dev/null 2>&1 || true
soffice --headless "$LO" --convert-to pdf --outdir . Lorica-Proje-Raporu.docx >/dev/null
"$PY" -I toc_pages.py Lorica-Proje-Raporu.pdf "$TMP/check.json"
cmp -s <("$PY" -c 'import json,sys; print(json.load(open(sys.argv[1])))' "$TMP/pages.json") \
       <("$PY" -c 'import json,sys; print(json.load(open(sys.argv[1])))' "$TMP/check.json") \
  && echo "contents page numbers: ok" || echo "contents page numbers: CHANGED, run again"
pdfinfo Lorica-Proje-Raporu.pdf | grep Pages
