# Lorica

An HTTP intrusion detection model. The model examines each value in an HTTP request (query and
body values, path, some headers) and gives it a label: normal or attack.

## Status (3 December 2026)

Data preparation is complete (9 of 9 steps). All datasets are in one common format, and each
request is split into fields. A first model (baseline v2) is trained on open-appsec normal
traffic with injected attack values and scored on the six test sets.

- [Common format](docs/common-format.md): the request, value and field records.
- [Data preparation plan](docs/data-preparation-plan.md): the 9 steps, the decisions and the results.
- [Attack values review](docs/attack-values-review.md): the labeling rules for the payload lists.
- [Model plan](docs/model-plan.md): injection, features, model, metric and the versions.
- [Model results](docs/model-results.md): results of baseline v1 and v2 and the next steps.
- [open-appsec comparison](docs/openappsec-comparison.md): the open-appsec basic model against
  baseline v2 on samples of the six test sets. The WAF stack is in `tools/openappsec/`.

To make the processed data again (from the project root, after the download):

```bash
.venv/bin/python -I scripts/convert_openappsec_legit.py
.venv/bin/python -I scripts/convert_attack_values.py --source all
.venv/bin/python -I scripts/merge_attack_values.py
.venv/bin/python -I scripts/convert_test_sets.py --source all
.venv/bin/python -I scripts/split_fields.py data/processed/common/<source>-v1/requests.jsonl.gz
.venv/bin/python -I scripts/check_overlap.py
```

Run the splitter one time for each request folder: `openappsec-legit` and the six test sets.
The outputs go to `data/processed/common/` (about 5.6 GB). Git keeps only their `manifest.json`
files. To check a rebuild, compare the `outputs` in your manifests with the committed ones: use
`content_sha256` for `.gz` files and `sha256` for other files. The compressed bytes of a `.gz`
file can be different on another machine, because zlib versions compress differently.

To make the training set, train the model and score it (about 25 minutes, 4.4 GB RAM at most):

```bash
.venv/bin/python -I scripts/build_training_set.py
.venv/bin/python -I scripts/train_model.py
.venv/bin/python -I scripts/evaluate_model.py
```

The outputs go to `data/processed/model/` (about 840 MB for one version). Git keeps only their
`manifest.json` files.

Run the tests with `PYTHONPATH=scripts .venv/bin/python -m unittest discover -s tests`.

## Layout

```text
Lorica/
├── data/raw/        # Downloaded datasets (not in git, see below)
├── data/processed/  # Converted data (not in git; the manifests are in git)
├── docs/            # Format, plan and review notes for the new work
├── scripts/         # Data preparation and model scripts
├── tests/           # Tests for the scripts
├── reports/         # Dataset research report
├── research_notes/  # Dataset research notes
├── archive/         # First experiment: 1,000 CSIC requests, 4 models (complete)
└── requirements.txt # Python package versions
```

## Setup

```bash
git clone https://github.com/EfeSipahi/Lorica.git
cd Lorica
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

The project uses Python 3.14.7 and scikit-learn 1.9.1 on Linux. `requirements.txt` gives all package
versions. The saved models in `archive/models/` load only with scikit-learn 1.9.1.

The ATRDF converter also needs the `7z` program (Fedora: `sudo dnf install 7zip`).

## Data

`data/raw/` is not in git. [data/raw/DATASETS.md](data/raw/DATASETS.md) describes the 13 datasets
(2.2 GB). `data/raw/download_datasets.sh` downloads them and checks each file.

## Rules

- Do not change `data/raw/`. Write each output to a new folder.
- Do not change the scripts in `archive/scripts/`. The 4 saved models record their hashes.
- Load `.joblib` files only from this repository. A `.joblib` file can run code when it loads.
- Keep personal notes in `local/`. Git ignores this folder.
- Use paths relative to the project root, not full paths such as `/home/...`.
- When you add a package, update `requirements.txt` with `python -m pip freeze > requirements.txt`.

## First experiment (archive)

[archive/README.md](archive/README.md) describes the first experiment (in Turkish). The best model,
Random Forest v2, got F1 70.05% and a false alarm rate of 29.00% on 199 test requests. Run its
commands from the `archive/` folder.
