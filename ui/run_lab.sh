#!/bin/bash
# Lorica Lab, on this computer only. Then open http://localhost:8501 in a browser.
# PYTHON: the project's Python (default .venv/bin/python); LORICA_DATA: folder with the
# converted test sets (default data/processed/common) for the "Veri" page samples.
cd "$(dirname "$0")/.." || exit 1
PY=${PYTHON:-.venv/bin/python}
exec "$PY" -I -m streamlit run ui/lorica_lab.py --server.address 127.0.0.1 \
  --server.port "${PORT:-8501}" --server.headless true --browser.gatherUsageStats false \
  --client.toolbarMode viewer "$@"
