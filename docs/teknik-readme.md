# Lorica: technical README

This is the technical README (English): setup, data, scripts and all result documents. The short
Turkish README for readers of the project is [README.md](../README.md) in the top folder.

An HTTP intrusion detection model. The model examines each value in an HTTP request (query and
body values, path, some headers) and gives it a label: normal or attack.

## The main branch (EFE+YİĞİT+TUNA)

The `main` branch is the joint branch `EFE+YİĞİT+TUNA` (since 15 December 2026). It joins the work
of the three group members. The `EFE`, `YİĞİT` and `TUNA` branches stay
as they are; this branch only brings the parts together.

- HTTP layer (EFE branch, described in the rest of this README): the request-value model
  `baseline-v6` and its two rules. It reads the text of each HTTP request.
- Flow layer and fusion (YİĞİT branch, by Yiğit): five flow models, one for each attack family
  (DDoS, DoS, brute force, botnet, infiltration), trained on CSE-CIC-IDS2018. They read the shape of
  each connection (77 CICFlowMeter features) and never the request text. The fusion scores a
  CIC-IDS2017 day: the flow models score every connection, `baseline-v6` scores the HTTP requests
  inside it, and a connection is an alarm when either side raises one. Code: `src/flowclassifier/`,
  `src/fusion/`, `scripts/run_fusion_eval.py`; flow models: `runs/20261212-integration-scorers/`;
  results: `reports/fusion/`. Yiğit's full README is in
  [docs/yigit-fusion-readme.md](yigit-fusion-readme.md).

- Tuna's part (from the TUNA branch, by Tuna): the hand-feature model, 78 features per value with
  gradient boosting, ported in `scripts/hand_features_tuna.py` (TUNA branch, commit `a51f9d7`), and
  the joint HTTP model of plan B, the average of the `baseline-v6` score and the score of Tuna's
  model (`scripts/tuna_combo.py`, retrained on the v6 training data). Results: [model
  results](model-results.md#plan-b-the-tuna-hand-feature-model-joined-with-v6). The rest of the
  TUNA branch (its own data pipeline) is not in this branch.

All three parts together on CIC-IDS2017 (v6, v6 + rules, Tuna's model and the joint model, each
with Yiğit's flow models): [fusion results](fusion-lorica-results.md), made with
`scripts/run_fusion_eval.py --text-mode ...` (`src/fusion/lorica_text.py`).

The group's Turkish project report for the Machine Learning course (44 pages, in the layout of
the course example): [Lorica-Proje-Raporu.pdf](../Lorica-Proje-Raporu.pdf) (top folder), with
an editable `.docx` next to it. `docs/rapor/build_report.sh` builds both from
`docs/rapor/lorica-rapor.md`. The logistic regression (v6) is the main work; the report also
describes how Tuna's and Yiğit's models were developed.

**Lorica Lab** is a small local web UI (Streamlit) for the HTTP model: write or pick an HTTP
request and see the decision, the score of each field and which characters raised the score
(the n-gram contributions add up exactly to the model's score). Other pages show the datasets,
real requests from the test sets, and the result tables and charts. Install
`requirements-ui.txt`, then run `ui/run_lab.sh` and open http://localhost:8501 (it binds to
127.0.0.1 only). Set `LORICA_DATA` to a folder with the converted test sets for the data samples.

The flow side needs a few more packages: `.venv/bin/python -m pip install -r requirements-flow.txt`.
The CIC-IDS2017 fusion files (`data/processed/fusion/cic-ids-2017-<day>-full/`) are not in git.

## Status (12 December 2026, final)

All models are finished and evaluated; all final numbers are in
[final results](final-results.md) (generated from the manifests).

- **Main system:** `baseline-v6` (field-level logistic regression on character n-grams, option C,
  "distinct" threshold) OR the sensitive-path rule OR the deserialization rule. Warning: v6 has more
  validation false alarms than v5 (0.92% → 2.01%, the mean of 5 seeds), and it finds clearly more
  on ATRDF, CSIC and the ModSecurity logs ([baseline v6](model-results.md#baseline-v6)).
- **Second model:** the byte CNN `cnn-final-val30` (GPU). It finds more on ATRDF and SR-BH, but it
  fails the injected-test false-alarm guard (1.53%) ([final CNN](model-results.md#final-cnn-cnn-final-val30)).
- **Site profile (experimental stage 2):** a learning stage after the model (the open-appsec idea),
  final configuration `M2x k=3 cap=+1.0` with a component, tests and a demo
  (`scripts/demo_profile.py`). Validation false alarms 2.13% → 0.88% with almost no detection
  loss, and 1–2 attacker clients cannot poison it; but most of the gain is one site's cookies, so it
  is not in the main system ([site profile](site-profile.md#final-configuration)).
- **Joint model (plan B, 13 December):** `baseline-v6` joined with Tuna's hand-feature model
  (TUNA branch, retrained on the v6 training data; `scripts/tuna_combo.py`). It finds more on
  SR-BH, ATRDF and ECML but raises more false alarms on unseen sites, so the written rule did not
  keep it; it is the group's shared experiment. See [model results](model-results.md#plan-b-the-tuna-hand-feature-model-joined-with-v6).
- **Model file in git:** only `data/processed/model/baseline-v6/model.joblib` (3.9 MB) is in the
  repository; check it with the SHA-256 in `baseline-v6/manifest.json` before you load it. All
  other model files are made again by the scripts.
- **Reports:** the [course report](course-report.md) (final state) and the
  [development report](project-development-report.md) (how the project was developed, with
  presenter notes).

- [Common format](common-format.md): the request, value and field records.
- [Data preparation plan](data-preparation-plan.md): the 9 steps, the decisions and the results.
- [Attack values review](attack-values-review.md): the labeling rules for the payload lists.
- [Model plan](model-plan.md): injection, features, model, metric and the versions.
- [Model results](model-results.md): results of baseline v1 to v6 and the next steps.
- [open-appsec comparison](openappsec-comparison.md): the open-appsec basic model against
  baselines v2, v3, v4 and v5 on samples of the six test sets. The WAF stack is in `tools/openappsec/`.
- [Improvement plan](improvement-plan.md): the known causes of missed attacks and false
  alarms after v3, the fix for each cause, the test method (step 1), and which fixes went into
  v4.
- [Course report](course-report.md): the project report (BIL4107). Fill in the
  placeholders on the title page and the repository URL in Appendix A.
- [Development report](project-development-report.md): the phases of the project (problem,
  attempt, result, decision), the design choices, and presenter notes with likely questions.
- [Development summary](development-summary.md): a short, plain-language story of the
  project: what we changed step by step, the problems we met, and how we solved them.
- [TUNA and EFE](tuna-efe-comparison.md): what the TUNA branch built, how it differs from
  the EFE branch, and why the EFE system is the main one (PDF: docs/Lorica-TUNA-vs-EFE.pdf).
- [Final results](final-results.md): all final numbers in one file, made by
  `scripts/final_results.py`.
- [Character CNN](cnn-model.md): the first non-linear model (GPU), compared with v4.
- [Site profile](site-profile.md): the design of a per-site second stage after the model,
  why the first prototype was not kept (poisoning), version 2 (five mechanisms, simulated
  sources; no candidate), and the final configuration (component and demo).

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

To make the training set, train the model and score it. v4 (the current version, one fixed
setting) takes about 30 minutes: build 10, training 11, evaluation 7. The largest process
needs about 4.9 GB. The B4 values file comes from `scripts/attack_samples.py`:

```bash
.venv/bin/python -I scripts/attack_samples.py
.venv/bin/python -I scripts/build_training_set.py --version v4
.venv/bin/python -I scripts/train_model.py --version v4
.venv/bin/python -I scripts/evaluate_model.py --model baseline-v4
.venv/bin/python -I scripts/compare_thresholds.py --models baseline-v2 baseline-v3 baseline-v4 \
  --name threshold-methods-v2
```

The defaults of the scripts still make v3 (a grid of 6 settings, 6 passes; about 40 minutes:
build 10, training 22, evaluation 7). The v3 training needs about 7.5 GB of memory: 6.2 GB of RAM
and 1.3 GB of swap with the limit below:

```bash
.venv/bin/python -I scripts/build_training_set.py
.venv/bin/python -I scripts/train_model.py
.venv/bin/python -I scripts/evaluate_model.py
.venv/bin/python -I scripts/compare_thresholds.py --models baseline-v2 baseline-v3
```

Run a long step with a memory limit. If the step uses too much memory, only that step stops;
without a limit, the machine can swap and stop responding for hours. Set `MemoryMax` about
1.5–2 GB below the RAM of the machine. With 8 GB of RAM, let the step use some swap:

```bash
export XDG_RUNTIME_DIR=/run/user/$(id -u)   # only needed in a shell without a login session
systemd-run --user --scope --slice=lorica.slice -p MemoryMax=6200M -p MemorySwapMax=1536M \
  .venv/bin/python -I scripts/train_model.py
```

Keep `--slice=lorica.slice`. Without it, the scope goes to `app.slice`, and on some starts of
WSL the memory controller is not on there: then the limit does nothing. To check the limit,
run `systemd-run --user --scope --slice=lorica.slice -p MemoryMax=300M -p MemorySwapMax=0
.venv/bin/python -c "bytearray(600 * 2**20)"`. This test must stop with "Killed".

The defaults make `training-set-v3` and `baseline-v3`; `--version v4` makes `training-set-v4`
and `baseline-v4`. The [model plan](model-plan.md#versions) gives the commands for v1 and
v2. The outputs go to `data/processed/model/` (about 860 MB for v3). Git keeps only their
`manifest.json` files.

To compare versions or one change, use seed runs ([test method](model-plan.md#test-method-seed-runs)).
Make the feature cache of the training set one time, train one fixed setting with 5 seeds and
score all seeds together, then delete the cache. For v3 this takes about 16 minutes (cache 3,
5 seeds with scoring 13; v4: 14 minutes), and the cache needs about 3.7 GB of disk. Keep only one cache on disk.
Run each step with the memory limit above (peak 6.2 GB with the file cache, 0.1 GB swap):

```bash
.venv/bin/python -I scripts/feature_cache.py build --set training-set-v4
.venv/bin/python -I scripts/seed_runs.py --preset v4      # after train_model.py --version v4
.venv/bin/python -I scripts/feature_cache.py delete --set training-set-v4
.venv/bin/python -I scripts/feature_cache.py build --set training-set-v3
.venv/bin/python -I scripts/seed_runs.py --preset v3
.venv/bin/python -I scripts/seed_runs.py --preset v3 --exclude-origin swap --name seeds-v3-no-swap
.venv/bin/python -I scripts/feature_cache.py delete --set training-set-v3
```

A fix that adds new training rows needs a new training set and its own cache. Step B1 shows how,
in [fix runs](model-plan.md#fix-runs-step-b1). Step B4 adds attack rows: first
`.venv/bin/python -I scripts/attack_samples.py` makes the inert deserialization, cmdi and log4shell
samples, then the build takes them with `--b4-deser`, `--b4-cmdi` and `--b4-log4shell`, and
`scripts/check_set_scores.py` scores the small B4 check set
([fix runs with attack data](model-plan.md#fix-runs-with-attack-data-step-b4)). A change of the scoring (steps B2 and B3)
needs no training: `scripts/scoring_runs.py` scores the saved seed models again, in
[scoring runs](model-plan.md#scoring-runs-steps-b2-and-b3). The deserialization rule
(`scripts/deser_rules.py`) is reported beside the model, like the sensitive-path rule; it needs the
scores of `evaluate_model.py` (about 2 minutes):

```bash
.venv/bin/python -I scripts/scoring_runs.py --models seeds-v4 --variants parts-window parts-split \
  --suffix=-v4
.venv/bin/python -I scripts/scoring_runs.py --models seeds-v4 --variants parts-split-jndi --suffix=-v4
.venv/bin/python -I scripts/deser_rules.py --model baseline-v4
.venv/bin/python -I scripts/compare_openappsec.py --analyze-only --model baseline-v4 --deser-rule \
  --results-name openappsec-compare-v4-rules
.venv/bin/python -I scripts/compare_ablations.py --name v4-request-vs-distinct --base seeds-v4 \
  --runs seeds-v4 b3-split-jndi-v4 --run-method request
.venv/bin/python -I scripts/ecml_false_alarms.py --model baseline-v4
```

Step B5 (normal values, `training-set-v5`, seed runs and the CNN on v5; the commands with their
order are in [fix runs with normal data](model-plan.md#fix-runs-with-normal-data-step-b5)):

```bash
.venv/bin/python -I scripts/normal_values.py
.venv/bin/python -I scripts/build_training_set.py --version v5
.venv/bin/python -I scripts/feature_cache.py build --set training-set-v5
.venv/bin/python -I scripts/seed_runs.py --preset v5
.venv/bin/python -I scripts/feature_cache.py delete --set training-set-v5
.venv/bin/python -I scripts/cnn_train.py --set training-set-v5 --seeds 2026 2027 2028 --name cnn-v5
```

Bigger validation set (the full list and the order are in
[bigger validation set](model-plan.md#bigger-validation-set)):

```bash
.venv/bin/python -I scripts/site_false_alarms.py --set training-set-v5 --linear seeds-v5 \
  --runs cnn-v5 cnn-v5-seeds --name site-false-alarms-v5
.venv/bin/python -I scripts/build_training_set.py --version v5-val30
.venv/bin/python -I scripts/feature_cache.py build --set training-set-v5-val30 --workers 2
.venv/bin/python -I scripts/seed_runs.py --preset v5 --set training-set-v5-val30 \
  --name seeds-v5-val30 --workers 1
.venv/bin/python -I scripts/feature_cache.py delete --set training-set-v5-val30
.venv/bin/python -I scripts/cnn_train.py --set training-set-v5-val30 \
  --seeds 2026 2027 2028 2029 2030 --name cnn-v5-val30
.venv/bin/python -I scripts/cnn_compare.py --runs cnn-v5-val30 --base seeds-v5-val30 \
  --rule one-against --name val30-cnn-vs-linear
.venv/bin/python -I scripts/combine_scores.py --linear seeds-v5-val30 --cnn-runs cnn-v5-val30 \
  --set training-set-v5-val30 --seeds 2026 2027 2028 2029 2030 --rule one-against \
  --guard injected --candidates cnn mean_prob and --name v5-cnn-combo-val30
```

Run each long step alone with the 8 GB limit (a CNN run beside a training-set build used too
much memory). The final CNN (seed chosen on validation), its rules and the open-appsec sample:

```bash
.venv/bin/python -I scripts/cnn_final.py --run cnn-v5-val30 --linear seeds-v5-val30 \
  --name cnn-final-val30
.venv/bin/python -I scripts/cnn_rules.py --run cnn-final-val30
.venv/bin/python -I scripts/compare_openappsec.py --analyze-only --cnn-run cnn-final-val30 \
  --deser-rule --results-name openappsec-compare-cnn-final-rules
```

The final model v5 ([baseline-v5](model-plan.md#baseline-v5); training needs 1 worker under
a 5 GB memory limit):

```bash
.venv/bin/python -I scripts/train_model.py --version v5 --workers 1
.venv/bin/python -I scripts/evaluate_model.py --model baseline-v5
.venv/bin/python -I scripts/deser_rules.py --model baseline-v5 --name deser-rule-v1-v5
.venv/bin/python -I scripts/compare_openappsec.py --analyze-only --model baseline-v5 --deser-rule \
  --results-name openappsec-compare-v5-rules
```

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

The project uses Python 3.14.3 and scikit-learn 1.9.1 on Linux. `requirements.txt` gives all package
versions. The saved models in `archive/models/` load only with scikit-learn 1.9.1.

The ATRDF converter also needs the `7z` program (Fedora: `sudo dnf install 7zip`).

GPU model: the character CNN ([docs/cnn-model.md](cnn-model.md), `scripts/cnn_*.py`) needs
PyTorch with CUDA and an NVIDIA GPU. `requirements-gpu.txt` gives the extra packages (PyTorch
2.15.0, CUDA 13.2 build; the driver must support CUDA 13.2 or later). Install them on top of
`requirements.txt`:

```bash
python -m pip install -r requirements-gpu.txt --extra-index-url https://download.pytorch.org/whl/cu132
```

On WSL2, the driver of Windows gives the GPU (`/usr/lib/wsl/lib/nvidia-smi`). The tests of the
CNN are skipped without PyTorch, and its GPU test without CUDA.

## Data

`data/raw/` is not in git. [data/raw/DATASETS.md](../data/raw/DATASETS.md) describes the 13 datasets
(2.2 GB). `data/raw/download_datasets.sh` downloads them and checks each file.

## Rules

- Do not change `data/raw/`. Write each output to a new folder.
- Do not change the scripts in `archive/scripts/`. The 4 saved models record their hashes.
- Load `.joblib` files only from this repository. A `.joblib` file can run code when it loads.
- Keep personal notes in `local/`. Git ignores this folder.
- Use paths relative to the project root, not full paths such as `/home/...`.
- When you add a package, update `requirements.txt` with `python -m pip freeze > requirements.txt`.

## First experiment (archive)

[archive/README.md](../archive/README.md) describes the first experiment (in Turkish). The best model,
Random Forest v2, got F1 70.05% and a false alarm rate of 29.00% on 199 test requests. Run its
commands from the `archive/` folder.
