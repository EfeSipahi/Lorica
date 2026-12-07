# Character CNN (cnn-v1) against baseline v4

On 6 December 2026. Question: does a non-linear model on the bytes of a field value do better
than baseline v4 (a linear model on hashed character 1–5 grams), with the same data and the same
evaluation?

## Short answer

**Update (7 December 2026):** with a bigger validation set (203 sites), the 5 CNN seeds pass the
injected-test rule against the linear model on the same split
([bigger validation set](#bigger-validation-set-the-cnn-with-the-new-thresholds)). But the one
final CNN, chosen on validation (seed 2026), has 1.53% injected-test false alarms, so linear v5 +
rules stays the main system ([final CNN](#final-cnn-cnn-final-val30)). The answer below is the
first result (cnn-v1 against v4).

**Mixed.** In the mean of 3 seeds (2026–2028, paired with `seeds-v4`), the CNN finds more
attacks on validation (+0.76 points, clear), the injected test (+0.39, clear), ModSec-WP (+2.6,
clear), SR-BH (+14.3 with X-WAD labels, clear) and ATRDF (+17.5, clear), with large gains on
sqli, cmdi and log4shell. But at the validation threshold it gives more false alarms on every test
set with normal requests, and it is not stable: each seed has its own frequent normal value that
it scores as an attack (ModSec-WP false alarms 3.8%, 3.4% and 50.7% for the three seeds; v4: 0.3–
0.8%). Some new detections also come from values that are in normal and in attack requests of the
same test set (User-Agent values, the SR-BH blog paths). So the CNN does not replace v4 now. The
details and the next steps are below.

v4 and the CNN together ([v4 + CNN](#v4--cnn)): by the rule set before the run, the mean of the
two field logits is the best combination (validation 99.53 / 0.36, injected test 99.57 / 0.47).
But validation cannot see the false alarms on other sites: with one seed it gives an alarm on
every CSIC request. v4 stays the main model.

## Design

Code: `scripts/cnn_data.py` (input encoding, training cache), `scripts/cnn_model.py` (model and
scorer), `scripts/cnn_train.py` (training and scoring), `scripts/cnn_rules.py` (deserialization
rule), `scripts/cnn_compare.py` (paired comparison). Tests: `tests/test_cnn_model.py`.

### Input

- One field = (location, value), as in v4. The value goes through `model_features.normalize_passes()`
  (the v4 normalization: lower case, up to two more decoding passes, `+` to a space, white space as
  one space, the v4 cut of 1,536 + 512 characters).
- The text is encoded as UTF-8 bytes and cut again to 2,048 bytes (the first 1,536 and the last
  512; for ASCII text this is the v4 cut). 26,806 training rows (1.5%) have the full 2,048 bytes.
  Byte b is token b + 1; 0 is padding.
- Other inputs (the extra columns of feature version 2): the location (11 values), the number of
  extra decoding passes (0, 1 or 2, one-hot) and log(1 + raw length) / 8.
- Rows with fewer than 3 characters after strip are not trained and not scored (v4: `min_chars`
  3). The readable text in base64 values is scored as one more value of the field (v4: base64).

### Model

| Part | Setting |
|---|---|
| Byte embedding | 257 × 48 (0 = padding, fixed at zero) |
| Convolutions | widths 3, 5 and 7, 256 filters each, ReLU, "same" padding |
| Pooling | global max over the real bytes of the value (padding masked) |
| Other inputs | location embedding (16), passes one-hot (3), length (1) |
| Head | dense 256, ReLU, dropout 0.2, then one logit |
| Parameters | 399,841 |

The field score is the logit, and the request score is the highest field score, as in v4. The
masked max pool makes the score of a value independent of the other values in its batch (a test
checks this).

### Training

- Data: `training-set-v4` (not rebuilt): 1,734,818 training fields (1,545,852 normal, 188,966
  attack), the same rows as `baseline-v4`.
- Sample weights as v4 (`seed_runs.training_rows`): normal weight sqrt(copies), type cap 25% of the
  attack weight, then each class gets half of the total weight.
- Loss: binary cross-entropy with these weights. AdamW, learning rate 2e-3, weight decay 0.01,
  500 warm-up steps, then cosine decay to 5%; gradient clip 1.0; float32.
- Batches of values of about the same length: at most 512 rows and at most 131,072 padded bytes
  (long values: fewer rows). The seed sets the batch order, the initial weights and the dropout.
- Epochs: at most 5. After each epoch, validation is scored, and the epoch is chosen with the rule
  of the v4 grid (`train_model.choice_key`): at most 2% false alarms on untouched and swap
  validation requests at the threshold of the method distinct, then the best option C detection
  and AUC at 1% false alarms (method request). Training stops after 2 epochs that are not better.
  Only validation chooses; no test set is used.

### Scoring

The scoring is the scoring of the v4 seed runs: `cnn_train.py` calls `seed_runs.validation`,
`seed_runs.injected_test`, `seed_runs.source_scores` and `seed_runs.source_results` with the CNN
as the model (`train_model.FieldTable` scores each distinct (location, value) one time). So the
thresholds (methods distinct and request, 1% on untouched validation requests), options B and C,
the path rule, "model OR rule", AUC and "detection at 1% on the set" have the same definitions as
in `seeds-v4`. The main option is C, the main threshold method is distinct (as v4).
`cnn_rules.py` adds the deserialization rule with `deser_rules.evaluate_source()`.

## Commands

From the repository root, each step with the memory limit of the README (`MemoryMax=4G
MemorySwapMax=1G` was used here). The GPU packages are in `requirements-gpu.txt` (README, Setup).

```bash
.venv/bin/python -I scripts/cnn_data.py --set training-set-v4      # cache, 2 minutes
.venv/bin/python -I scripts/cnn_train.py --seeds 2026 --name cnn-v1
.venv/bin/python -I scripts/cnn_train.py --seeds 2027 2028 --name cnn-v1-seeds
.venv/bin/python -I scripts/cnn_rules.py --run cnn-v1
.venv/bin/python -I scripts/cnn_rules.py --run cnn-v1-seeds
.venv/bin/python -I scripts/cnn_compare.py --runs cnn-v1 cnn-v1-seeds --name cnn-v1-vs-v4
.venv/bin/python -I scripts/combine_scores.py                      # v4 + CNN, below
```

Outputs (git keeps only the `manifest.json` files):

| Folder | Content |
|---|---|
| `data/processed/model/cnn-cache-v1-training-set-v4/` | encoded training values (205 MB), not in git |
| `data/processed/model/cnn-v1/` | `model-2026.pt` (state_dict), `training-2026.json`, manifest |
| `data/processed/model/cnn-v1-seeds/` | seeds 2027 and 2028 |
| `data/processed/model/cnn-v1-scores/`, `cnn-v1-seeds-scores/` | request scores of the test sets (for the deserialization rule), not in git |
| `data/processed/model/cnn-v1-deser-rule/`, `cnn-v1-seeds-deser-rule/` | deserialization rule beside the CNN |
| `data/processed/model/cnn-v1-vs-v4/` | the paired comparison with `seeds-v4` |
| `data/processed/model/v4-cnn-combo/` | v4 and the CNN together (section v4 + CNN) |

Load a `.pt` file only with `torch.load(path, weights_only=True)` (`cnn_model.load_scorer` does
this), and only files of this repository.

## Time and memory

GPU: NVIDIA GTX 1660 Ti (6 GB), PyTorch 2.15.0 (CUDA 13.2), WSL2.

| Step | Time |
|---|---|
| Training cache (one time) | 2 minutes (3 processes) |
| One epoch (1.73 million fields) | 143 seconds (first epoch 173 seconds), about 12,000 fields per second |
| Validation after each epoch (127,793 distinct fields) | 4 seconds (16 the first time) |
| Seed 2026: 5 epochs | 13 minutes |
| Scoring: validation, injected test and the six test sets | 8 minutes (ATRDF 3.1, SR-BH 2.2) |
| `cnn-v1` in total | 21 minutes |
| `cnn-v1-seeds`: seed 2027 (5 epochs) 13 minutes, seed 2028 (3 epochs) 7 minutes, scoring of both 9 minutes | 30 minutes |
| Deserialization rule (`cnn_rules.py`, 2 processes) | 3 minutes per seed |

Memory (with the limit): the largest process used 3.1 GB of RAM (cgroup peak 2.7 GB, no swap); the
GPU used at most 5.0 GB. Float16 mixed precision was 2–3 times slower than float32 on this GPU
(no tensor cores), so the runs use float32.

## Results

All numbers: option C, threshold method distinct, in %. v4 seed 2026 is `baseline-v4`.

### Seed 2026 (`cnn-v1` against `baseline-v4`)

The CNN chose epoch 5 (validation detection at 1% false alarms, method request: 99.43, 99.56,
99.36, 99.64, 99.67 after epochs 1–5; epoch 3 had 2.5% false alarms at the distinct threshold).
Distinct threshold 0.115 (request threshold −0.225).

| Set | Detection v4 | Detection CNN | False alarms v4 | False alarms CNN | AUC v4 | AUC CNN | Det. at 1% on the set v4 | Det. at 1% on the set CNN |
|---|---|---|---|---|---|---|---|---|
| Validation | 98.61 | 99.67 | 0.46 | 0.47 | 0.9987 | 0.9994 | – | – |
| Injected test | 98.88 | 99.75 | 0.21 | 0.47 | 0.9992 | 0.9996 | – | – |
| CSIC 2010 | 19.54 | 19.33 | 0.06 | 0.35 | 0.6064 | 0.6612 | 20.22 | 22.63 |
| SR-BH 2020 | 48.49 | 67.56 | 6.50 | 11.44 | 0.8403 | 0.8568 | 11.62 | 12.67 |
| SR-BH 2020, X-WAD labels | 42.94 | 61.14 | 0.32 | 1.90 | 0.8994 | 0.9116 | 49.28 | 59.93 |
| ECML/PKDD 2007 | 92.63 | 96.52 | 13.24 | 20.86 | 0.9589 | 0.9751 | 60.68 | 80.62 |
| ModSec-WP | 92.96 | 96.53 | 0.27 | 3.78 | 0.9841 | 0.9780 | 94.64 | 92.07 |
| ATRDF 2023 | 39.01 | 55.70 | 0.01 | 2.80 | 0.7850 | 0.8149 | 40.98 | 53.33 |
| ModSecurity logs (body logged, attacks only) | 33.36 | 71.65 | – | – | – | – | – | – |

With the method request (1% of the normal validation requests), the CNN gets 99.67 / 0.51 on
validation (v4: 99.01 / 0.92), and on the test sets about the same as with distinct (for example
ATRDF 58.50 / 2.80, ModSec-WP 96.55 / 3.78). Option B with the distinct threshold is not usable for
the CNN: its validation false alarms are 2.63% (threshold −1.42), because a few frequent values
count only once.

### Three seeds (2026–2028), paired with `seeds-v4`

`cnn-v1` (seed 2026) and `cnn-v1-seeds` (2027, 2028) against the same seeds of `seeds-v4`
(`cnn-v1-vs-v4`). Each cell: the mean of the 3 seeds. Effect = CNN − v4 per seed; **clear** = all
3 seeds have the sign of the mean, and the mean is larger than the spread of the 5 v4 seeds
(stricter than the 4-of-5 rule of `compare_ablations.py`). The chosen epochs were 5, 3 and 1.

| Set | Detection v4 | Detection CNN | Effect | False alarms v4 | False alarms CNN | Effect | AUC v4 | AUC CNN | Det. at 1% on the set v4 | CNN |
|---|---|---|---|---|---|---|---|---|---|---|
| Validation | 98.69 | 99.45 | **+0.76** | 1.05 | 0.33 | −0.73 (2/3) | 0.9986 | 0.9993 | – | – |
| Injected test | 98.98 | 99.37 | **+0.39** | 0.32 | 0.47 | +0.15 (2/3) | 0.9992 | 0.9994 | – | – |
| CSIC 2010 | 19.51 | 18.94 | **−0.57** | 0.05 | 0.45 | **+0.40** | 0.6113 | 0.4350 | 20.43 | 20.31 |
| SR-BH 2020 | 50.41 | 64.83 | **+14.42** | 7.07 | 11.48 | **+4.41** | 0.8487 | 0.8606 | 11.50 | 12.14 |
| SR-BH 2020, X-WAD labels | 44.93 | 59.22 | **+14.29** | 0.37 | 1.78 | **+1.41** | 0.9123 | 0.9200 | 50.89 | **59.28** |
| ECML/PKDD 2007 | 92.77 | 92.71 | −0.06 (1/3) | 12.87 | 14.99 | +2.12 (2/3) | 0.9611 | 0.9639 | 61.58 | **70.03** |
| ModSec-WP | 92.82 | 95.43 | **+2.61** | 0.51 | 19.27 | **+18.75** | 0.9842 | **0.9660** | 93.81 | **77.15** |
| ATRDF 2023 | 38.92 | 56.41 | **+17.49** | 0.46 | 1.87 | +1.41 (2/3) | 0.8106 | 0.8168 | 40.01 | **56.14** |
| ModSecurity logs (body logged, attacks only) | 38.39 | 41.10 | +2.70 (1/3) | – | – | – | – | – | – | – |

Per seed, the CNN results on the test sets differ much more than the v4 results. Detection:
ModSecurity logs 71.65, 23.08 and 28.56 (v4 seeds 2026–2028: 33.36, 32.38 and 49.44); ECML 96.52, 88.56 and
93.06. False alarms: ModSec-WP 3.78, 3.36 and 50.66; ATRDF 2.80, 2.79 and 0.01; ECML 20.86, 10.47
and 13.65. Validation is stable (detection 99.23–99.67, false alarms 0.23–0.47).

Clear per attack type (option C, mean of 3 seeds, v4 → CNN): ATRDF sqli 57.2 → 97.5, cmdi 46.9 →
91.7, log4shell 31.6 → 67.4; SR-BH X-WAD sqli 61.3 → 81.6; ECML cmdi 78.3 → 90.1, ssi 92.4 →
99.6, sqli 93.2 → 96.4; ModSec-WP cmdi 59.2 → 69.4, sqli 95.8 → 98.8. Clear losses: ECML ldapi
96.9 → 83.0 and xpathi 100.0 → 89.8.

### Rules beside the model (seed 2026)

Over the three seeds, CNN OR deserialization rule on ATRDF: 75.73, 76.86 and 77.42 (false alarms
2.80, 2.79 and 0.01); v4 (`baseline-v4`): 59.69 / 0.01.


| Set | v4 OR path rule | CNN OR path rule | v4 OR deser rule | CNN OR deser rule |
|---|---|---|---|---|
| ATRDF | 39.01 / 0.01 | 55.70 / 2.80 | 59.69 / 0.01 | 75.73 / 2.80 |
| ModSecurity logs (detection) | 91.79 | 93.59 | 33.38 | 71.66 |
| CSIC 2010 | 24.49 / 0.06 | 24.28 / 0.35 | 19.54 / 0.06 | 19.33 / 0.35 |
| ECML/PKDD 2007 | 92.84 / 15.48 | 96.62 / 22.88 | 92.63 / 13.24 | 96.52 / 20.86 |

The deserialization rule gives no alarm on the validation requests. Its ATRDF detections (20.7%)
add to the CNN as they add to v4.

### Per attack type (seed 2026, test sets)

Detection v4 → CNN: ATRDF sqli 57.3 → 96.9, log4shell 32.3 → 74.7, cmdi 46.9 → 75.1, xss 50.1 →
51.5; SR-BH sqli 58.6 → 85.6, cmdi 85.4 → 94.4, crlf 11.7 → 19.8; ModSec-WP cmdi 61.3 → 76.1, sqli
95.8 → 99.0; ECML cmdi 78.7 → 92.9, ssi 92.5 → 100, path traversal 91.5 → 97.7, ldapi 95.9 → 89.3
(the only large loss). The three-seed means are in the section above.

### Where the new false alarms and detections come from

A sample of the false alarms of seed 2026 (up to 400 requests per set), by the field with the
highest score:

- **ModSec-WP:** 276 of the 345 false alarms (80%) are one User-Agent,
  `sqlmap/1.8.3#stable (https://sqlmap.org)`. The set has this value in 276 normal and 514 attack
  requests. Without it, the CNN false alarms on this set would be about 0.8%. Of the attacks that
  only the CNN finds, about one fifth have this User-Agent as the top field.
- **ATRDF:** all 400 sampled false alarms (of 10,964) are one old browser User-Agent,
  `Mozilla/5.0 (Windows NT 6.1; WOW64; rv:31.0) Gecko/20130401 Firefox/31…`. The set has it in
  10,937 normal and 2,007 attack requests; it is the top field of about 8% of the attacks that only
  the CNN finds. The other new detections are real payloads: SQL injection in the query, template
  injection in the path (`{{get_flashed_messages.__globals__…`) and log4shell.
- **CSIC 2010:** the false alarms are Spanish names with accents (`sarrià de ter`, `máximo`): the
  open-appsec normal traffic has few such bytes.
- **SR-BH 2020:** 384 of 400 sampled attacks that only the CNN finds have a path as the top field,
  mostly blog post paths with Latin words (`/blog/index.php/2020/03/23/fuga-aut-recusandae-…`) and
  some paths with SQL injection. The blog paths are also in normal requests, so a part of the
  SR-BH gain is the same kind of effect as the v3 cookie value (see the model results, step B1).
- **ModSecurity logs:** the new detections are sensitive paths (`/.git/config`, `/.env`). The path
  rule already finds these, so with the rule the gain is small (91.79 → 93.59). Seeds 2027 and
  2028 find only 23.1 and 28.6 (v4 seeds 2026–2028: 32.4–49.4): the CNN learned these paths only in seed 2026.
- **Seed 2028, ModSec-WP (50.7% false alarms):** 369 of 400 sampled false alarms are the
  User-Agent of WordPress itself (`WordPress/6.6.1; http://192.168.171.131`), a value with a web
  address and a private IP address. This seed chose epoch 1. Seed 2026 does not alarm on it.
- **Seed 2027, CSIC 2010:** few false alarms (0.18%), again accented names, but AUC 0.19: most
  normal requests score higher than most attacks. The AUC of CSIC (0.66, 0.19, 0.45) changes much
  between seeds; v4 seeds: 0.61.

## Decision

**Mixed; the CNN does not replace v4 now.**

- For the CNN (mean of 3 seeds): higher validation and injected-test detection (clear) at the
  same validation false-alarm rate, much higher detection on SR-BH and ATRDF (clear), AUC higher on
  SR-BH, ECML and ATRDF, and large gains on attack types that v4 finds badly (ATRDF sqli, log4shell
  and cmdi).
- Against the CNN: at the validation threshold, more false alarms on every test set with normal
  requests (mean of 3 seeds: ModSec-WP 0.51 → 19.27, SR-BH X-WAD 0.37 → 1.78, ATRDF 0.46 → 1.87,
  ECML 12.87 → 14.99, CSIC 0.05 → 0.45). Most of these false alarms come from one value per set
  and seed, which the open-appsec normal traffic does not have (old browser strings, the WordPress
  User-Agent, accented names). Which value it is changes with the seed, so the test-set results of
  one CNN cannot be predicted from validation: on validation, all seeds look better than v4.
- The ranking on the test sets is better for ATRDF, ECML and SR-BH X-WAD (detection at 1% false
  alarms on the set: clear), but worse for ModSec-WP (93.81 → 77.15, clear) and not stable for CSIC.
- Validation and the injected test cannot show this problem: their normal requests come from the
  same open-appsec traffic as the training data.

## Next steps

1. Normal data from more kinds of traffic (more User-Agent strings, also old ones and tool
   strings; non-ASCII text such as accented names), then train the CNN again. This is the main
   cause of the new false alarms. **Done (step B5):** see [CNN on training-set-v5](#cnn-on-training-set-v5).
2. Score both models: v4 and the CNN together (for example an alarm only when both agree, or the
   mean of the two ranks). The CNN finds what v4 misses, and v4 has fewer false alarms.
3. Decide how to count scanner User-Agents such as sqlmap: ModSec-WP labels some requests with
   this value as normal.
4. Check SR-BH only with the blog paths in mind (as the v3 cookie value).
5. If the CNN is kept: 5 seeds (as `seeds-v4`), a fixed number of epochs or a patience of more
   than 2 (seed 2028 stopped after epoch 3 and kept epoch 1), and a smaller learning rate (the
   false alarms at the distinct threshold go up and down between epochs).
6. The validation set cannot show this problem, because its normal requests come from the same
   open-appsec traffic as the training data. A held-out group of open-appsec sites for validation
   would show it better.

## v4 + CNN

No training: `scripts/combine_scores.py` (tests: `tests/test_combine_scores.py`) scores the same
fields with the v4 seed models (`seeds-v4/models.joblib`) and the CNN seeds, for seeds 2026–2028,
and combines the two scores. Output: `data/processed/model/v4-cnn-combo/manifest.json`. Run (15
minutes, 2.7 GB of RAM, limit `MemoryMax=6G MemorySwapMax=1G`):

```bash
.venv/bin/python -I scripts/combine_scores.py
```

The combinations (option C):

| Name | Field score | Request score | Threshold (distinct, validation) |
|---|---|---|---|
| (a) mean prob. | mean of the two probabilities | max over the fields | its own |
| (b) mean logit | mean of the two logits | max over the fields | its own |
| (c) AND | – | alarm only when v4 and the CNN are both above their own threshold | each model its own |
| (d) mean request | – | mean of the two request probabilities | its own (key: the pair of top fields) |

For (c) the score is min(v4 − t_v4, CNN − t_CNN), so AUC and "detection at 1% on the set" are on
this score. v4 alone in this run gives exactly the `seeds-v4` results (0 different values).

### Results (mean of seeds 2026–2028)

Detection / false alarms in %, option C, threshold method distinct. **Bold**: clear effect against
v4 (all 3 seeds have the sign of the mean, and the mean is larger than the spread of the v4 seeds).

| Set | v4 | CNN | (a) mean prob. | (b) mean logit | (c) AND | (d) mean request |
|---|---|---|---|---|---|---|
| Validation | 98.69 / 1.05 | **99.45** / 0.33 | **99.52** / 0.46 | **99.53** / 0.36 | 98.59 / 0.11 | **99.59** / 0.64 |
| Injected test | 98.98 / 0.32 | **99.37** / 0.47 | **99.64** / 0.42 | **99.57** / 0.47 | **98.74** / **0.07** | **99.68** / **0.60** |
| CSIC 2010 | 19.51 / 0.05 | **18.94** / **0.45** | 46.04 / **33.44** | 45.87 / **33.58** | **17.20** / **0.01** | **47.34** / **33.82** |
| SR-BH 2020 | 50.41 / 7.07 | **64.83** / **11.48** | **64.12** / **10.61** | **64.41** / **10.92** | 49.44 / 6.83 | **70.99** / **15.47** |
| SR-BH 2020, X-WAD labels | 44.93 / 0.37 | **59.22** / **1.78** | **57.88** / **1.67** | **58.47** / **1.61** | 43.98 / 0.34 | **66.86** / **3.20** |
| ECML/PKDD 2007 | 92.77 / 12.87 | 92.71 / 14.99 | **97.02** / **23.17** | **96.11** / **17.66** | **88.11** / **6.06** | **98.21** / **32.56** |
| ModSec-WP | 92.82 / 0.51 | **95.43** / **19.27** | **95.86** / **3.58** | **95.84** / **3.53** | **92.12** / 0.19 | **96.46** / **7.44** |
| ATRDF 2023 | 38.92 / 0.46 | **56.41** / 1.87 | **51.03** / 0.96 | **52.78** / 0.94 | 38.89 / 0.00 | **55.07** / 3.27 |
| ModSecurity logs (detection) | 38.39 | 41.10 | **64.61** | 50.92 | 26.15 | **67.87** |

AUC / detection at 1% false alarms on the set (ranking only):

| Set | v4 | CNN | (a) | (b) | (c) | (d) |
|---|---|---|---|---|---|---|
| CSIC 2010 | 0.6113 / 20.43 | 0.4344 / 20.31 | **0.3550** / **21.80** | **0.3632** / 21.74 | 0.5761 / 20.26 | 0.4619 / 21.26 |
| SR-BH 2020, X-WAD labels | 0.9123 / 50.89 | 0.9200 / **59.28** | 0.9192 / 56.60 | 0.9364 / **59.04** | 0.9366 / **56.88** | 0.9285 / **60.05** |
| ECML/PKDD 2007 | 0.9611 / 61.58 | 0.9639 / **70.03** | **0.9712** / **69.15** | **0.9743** / **73.75** | 0.9654 / **67.73** | **0.9706** / **68.41** |
| ModSec-WP | 0.9842 / 93.81 | **0.9660** / **77.15** | **0.9784** / 94.13 | **0.9726** / **84.45** | **0.9751** / 93.95 | **0.9790** / 94.28 |
| ATRDF 2023 | 0.8106 / 40.01 | 0.8168 / **56.14** | 0.8323 / **55.59** | 0.8102 / **55.75** | 0.8150 / **54.83** | 0.8328 / **55.04** |

With the deserialization rule and the path rule (model OR deser OR path), detection / false alarms:
ATRDF v4 59.60 / 0.46, (a) 71.49 / 0.96, (b) 73.24 / 0.94, (c) 59.56 / 0.00, (d) 74.92 / 3.27;
ModSecurity logs v4 91.76, (a) 93.24, (b) 92.56, (c) 90.93, (d) 93.37. On the other sets the rules
change little (the full table is in the manifest, `means`).

### What the combinations show

- **The CSIC false alarms (33%) are one seed.** With seed 2027, (a), (b) and (d) give an alarm on
  every CSIC request (normal and attack): the CSIC User-Agent `Mozilla/5.0 (compatible;
  Konqueror/3.5; Linux) KHTML/3.5.8 (like Gecko)` gets CNN logit 4.33, just below the CNN
  threshold (4.52), and v4 logit −0.88. The mean (1.72) is above the threshold of (b) (1.26). The
  other two seeds give 0.05–1.0% on CSIC. So a mean adds the CNN's doubt about a value that
  neither model alone would report.
- **Why the mean thresholds are low:** on validation, both models give low scores to almost all
  normal values, so the 1% point of the mean is lower than the two thresholds alone (seed 2026, as
  probabilities: v4 0.785, CNN 0.529, mean 0.461). A value of another site with middle scores from
  both models is then an alarm.
- The means (a), (b) and (d) keep most of the CNN detections (ATRDF, SR-BH, ModSec logs) and lower
  the CNN false alarms of ModSec-WP (19.3 → 3.5), but they add ECML false alarms (12.9 → 17.7 for
  (b), 23.2 for (a), 32.6 for (d)) and the CSIC problem.
- (c) AND is the only combination with fewer false alarms than v4 on every test set (CSIC 0.01,
  ECML 6.06, ModSec-WP 0.19, ATRDF 0.00), but it also finds less: injected test −0.24 (clear),
  ECML 88.1 (v4 92.8), ModSecurity logs 26.2 (v4 38.4).

### Decision

The rule (set before the run): a combination is kept only when it is not clearly worse than v4 on
validation and on the injected test (detection and false alarms); among the kept ones, the best
validation detection wins, then the lowest injected-test false alarms.

- Kept: (b) mean logit and (a) mean prob. Rejected: (c) AND (injected-test detection −0.24, clear)
  and (d) mean request (injected-test false alarms +0.28, clear).
- Chosen by the rule: **(b) mean logit** (validation 99.53 / 0.36 against (a) 99.52 / 0.46). (a)
  and (b) tie on validation (0.01 points); (b) is also the simplest (the sum of the two logits).
- **Limit:** validation cannot see the false alarms of the CNN on other sites, because they come
  from normal values that are not in the open-appsec traffic (old or rare User-Agents, accented
  names). Validation and the injected test use the same open-appsec normal traffic as the
  training. The test sets show this limit: with (b), CSIC false alarms are 33.6% (one seed: all
  requests) and ECML false alarms rise clearly (12.9 → 17.7).
- Recommendation: by the rule (b) is the best combination, but it is not safe to use as the main
  model while the validation set has only open-appsec traffic. v4 stays the main model. Before
  the CNN or a combination can replace v4, the validation needs normal requests of sites that the
  training does not have (next step 6 above), and the CNN needs more varied normal values (next
  step 1). If false alarms are the main concern, (c) AND is the safe choice for a second opinion
  on the alarms of v4.

## CNN on training-set-v5

On 6 December 2026, step B5 ([model results](model-results.md#step-b5-more-varied-normal-values)):
`training-set-v5` is `training-set-v4` plus 52,862 normal rows of the kinds that gave the CNN false
alarms (next step 1 above): User-Agents of many formats and versions (old browsers, WordPress,
crawlers, HTTP libraries; no scanner agents), `Pragma` and `Cache-Control` directives and other
standard header values, text with accented letters (raw and percent-encoded), and short values
with an apostrophe or a backslash. The kinds were chosen from the test-set error analysis, so the
test-set gains are optimistic; no test value was copied (overlap removal by text and skeleton).

The `cnn-v1` settings, seeds 2026–2028 (`cnn-v5`), paired with `cnn-v1` and `cnn-v1-seeds`
(`cnn-v5-vs-v1`; clear = all 3 seeds have the sign of the mean and the mean is larger than the
spread of the `cnn-v1` seeds). Chosen epochs 5, 3 and 3. Means in %, option C, distinct:

| Set | Detection cnn-v1 → cnn-v5 | False alarms cnn-v1 → cnn-v5 |
|---|---|---|
| Validation | 99.45 → 99.54 | 0.33 → 0.31 |
| Injected test | 99.37 → 99.50 | 0.47 → 0.96 (2 of 3 seeds higher) |
| CSIC 2010 | 18.94 → 18.72 | 0.45 → 0.06 (AUC 0.44 → 0.72) |
| SR-BH 2020, X-WAD labels | 59.22 → 60.93 | 1.78 → 2.12 |
| ECML/PKDD 2007 | 92.71 → 94.79 | 14.99 → 16.43 |
| ModSec-WP | 95.43 → 93.48 | 19.27 → 4.22 |
| ATRDF 2023 | 56.41 → 58.00 | 1.87 → 0.03 |
| ModSecurity logs (detection) | 41.10 → 44.02 | – |

- With 3 seeds and the large spread of `cnn-v1`, only ATRDF sqli (97.5 → 99.1) is clear.
- The false alarms on other sites are now low in every seed: ModSec-WP 3.3–5.5% (`cnn-v1`
  3.4–50.7), ATRDF 0.00–0.07% (0.01–2.80), CSIC 0.01–0.12% (0.18–0.83); the CSIC AUC is
  0.70–0.74 (0.19–0.66). So the main cause found in `cnn-v1` (one unseen normal value per set and
  seed) is much smaller.
- Not fixed: ECML (14.99 → 16.43) and the injected test (0.47 → 0.96; seed 2026: 1.93).
- Decision by the B5 rule (not clearly worse on validation and on the injected test): kept. The
  CNN still does not replace v5 (linear): the injected-test false alarms must be checked with more
  seeds first.

Commands (52 minutes; limit `MemoryMax=6G`; largest process 2.9 GB, GPU 5.0 GB). The CNN cache
`data/processed/model/cnn-cache-v1-training-set-v5/` is 269 MB (not in git):

```bash
.venv/bin/python -I scripts/cnn_train.py --set training-set-v5 --seeds 2026 2027 2028 --name cnn-v5
.venv/bin/python -I scripts/cnn_compare.py --runs cnn-v5 --base cnn-v1 cnn-v1-seeds --name cnn-v5-vs-v1
```

### v5 linear + cnn-v5

`combine_scores.py` now takes `--linear`, `--cnn-runs` and `--set`. With the v5 runs (15 minutes;
`v5-cnn-combo`; "v4" in its output is the v5 linear model) the rule keeps (a) mean prob. and (c)
AND and chooses (a): validation 99.54 / 0.58, injected test 99.69 / 0.46, CSIC 19.01 / 0.08 (with
v4 + cnn-v1 one seed gave an alarm on every CSIC request), ECML 96.36 / 18.09, ModSec-WP 95.57 /
4.28, ATRDF 50.93 / 0.18. The table is in
[model results](model-results.md#v5-linear-and-cnn-v5-together).

```bash
.venv/bin/python -I scripts/combine_scores.py --linear seeds-v5 --cnn-runs cnn-v5 \
  --set training-set-v5 --name v5-cnn-combo
```

### Five seeds: cnn-v5 against v5 (linear)

On 7 December 2026, seeds 2029 and 2030 were trained with the same settings on `training-set-v5`
(`cnn-v5-seeds`; chosen epochs 3 and 3). So `cnn-v5` has 5 seeds, as `seeds-v5`. Paired by seed
with `seeds-v5` (`cnn-v5-vs-v5-linear`), with the rule of `compare_ablations.py`: **clear** = at
least 4 of 5 seeds have the sign of the mean, and the mean is larger than the spread of the 5
`seeds-v5` seeds. Means of the 5 seeds in %, option C, distinct:

| Set | Detection v5 → CNN | Effect | False alarms v5 → CNN | Effect | AUC v5 → CNN | Det. at 1% on the set v5 → CNN |
|---|---|---|---|---|---|---|
| Validation | 98.79 → 99.54 | **+0.75 (5/5)** | 0.92 → 0.36 | −0.57 (4/5) | 0.9986 → 0.9993 | – |
| Injected test | 99.06 → 99.54 | **+0.48 (5/5)** | 0.28 → 1.02 | **+0.74 (5/5)** | 0.9991 → 0.9995 | – |
| CSIC 2010 | 19.36 → 18.85 | −0.51 (4/5) | 0.04 → 0.09 | **+0.05 (4/5)** | 0.7116 → 0.7228 | 20.49 → 23.69 |
| SR-BH 2020 | 48.57 → 66.82 | **+18.25 (5/5)** | 7.00 → 10.94 | **+3.94 (5/5)** | 0.8567 → 0.8497 | 11.13 → 13.91 |
| SR-BH 2020, X-WAD labels | 43.51 → 60.29 | **+16.77 (5/5)** | 0.33 → 1.62 | **+1.29 (5/5)** | 0.9170 → 0.8979 | 54.34 → 61.40 |
| ECML/PKDD 2007 | 92.27 → 93.99 | +1.72 (5/5) | 11.72 → 16.24 | **+4.52 (4/5)** | 0.9622 → 0.9683 | 61.77 → 74.31 |
| ModSec-WP | 91.57 → 94.36 | +2.79 (4/5) | 0.40 → 3.98 | **+3.58 (5/5)** | 0.9884 → 0.9794 | 94.31 → 82.65 |
| ATRDF 2023 | 39.50 → 57.22 | **+17.72 (5/5)** | 0.04 → 0.02 | −0.02 (3/5) | 0.8076 → 0.8160 | 41.33 → 58.96 |
| ModSecurity logs (detection) | 31.47 → 51.46 | **+19.98 (4/5)** | – | – | – | – |

- The CNN finds clearly more on validation, the injected test, SR-BH, ATRDF (sqli 58.8 → 96.5,
  cmdi 46.9 → 100, log4shell 34.1 → 76.6) and the ModSecurity logs (but 28.7–68.4 by seed).
- It has clearly more false alarms on the injected test (+0.74, all 5 seeds) and on four test sets
  (ModSec-WP 3.3–5.5% in every seed, ECML 8.5–21.6%, SR-BH X-WAD). The CSIC and ATRDF false alarms
  are now low (0.09 and 0.02; the B5 values fixed them), though CSIC is still clearly above v5.
- The ranking is worse than v5 on ModSec-WP (detection at 1% on the set 94.31 → 82.65) and the AUC
  is lower on SR-BH.

### Injected-test false alarms: is the rise real?

The injected test has 15,000 untouched normal requests of open-appsec sites that are not in the
training or validation data (the split is by site). False alarms in % at the validation threshold
(distinct), per seed (`cnn-v5-injected-false-alarms`, made by `scripts/cnn_false_alarms.py`; the
numbers are the same as in the run manifests):

| Seed | cnn-v1 | cnn-v5 | v5 (linear) | cnn-v5 without its top site | v5 without its top site |
|---|---|---|---|---|---|
| 2026 | 0.47 | 1.93 | 0.30 | 0.73 | 0.18 |
| 2027 | 0.23 | 0.63 | 0.34 | 0.39 | 0.22 |
| 2028 | 0.72 | 0.31 | 0.30 | 0.19 | 0.20 |
| 2029 | – | 1.33 | 0.19 | 0.37 | 0.17 |
| 2030 | – | 0.90 | 0.29 | 0.71 | 0.17 |
| Mean | 0.47 | 1.02 | 0.28 | 0.48 | 0.19 |

- **cnn-v1 → cnn-v5 (seeds 2026–2028): not a stable rise.** Two of three seeds are higher (+1.46
  and +0.40), one is lower (−0.41); the mean (+0.48) is not larger than the `cnn-v1` spread
  (0.49).
- **Most of the rise is one site.** In seeds 2026 and 2029, one site gives 180 of 290 and 144 of
  200 false alarms. Its top fields are cookie values with runs of punctuation, such as
  `b)*) czzzb~$- }/czzzkqlrnkqpsomjszzz]fc]e` (one value per visit) and `0@@@003@@@all`. The other
  seeds do not alarm on them. Other frequent CNN false alarms: `https://google.com` in a JSON body
  (20 requests, 9 sites; also `cnn-v1` seed 2026), the cookie `111|--||--|t` (seeds 2028 and 2030)
  and filter expressions in the query (`(type eq "header-banner" and language co "en") and …`;
  v5 has these too).
- **CNN against v5 (linear): real.** The CNN has more injected-test false alarms than v5 in all 5
  seeds (+0.74, clear), and also without the top site of each model (0.48 against 0.19). v5 has
  about the same few values in every seed (the cookie `/pc/` of one site in 3 seeds, filter
  expressions); the CNN alarms on other values in each seed.
- So the CNN is less sure about normal values of sites that it has not seen, as on the test sets
  (step B5 removed the kinds that the test sets showed, not this). Validation cannot show it: its
  sites are other sites, and the threshold is set on them. This analysis chooses nothing.

### v5 linear + cnn-v5 with 5 seeds

Not run: `combine_scores.py` with 3 seeds took 15 minutes (`v5-cnn-combo`); with 5 seeds it needs
about 20 minutes or more (two more CNN and linear scorings of every set), and the CPU is shared
with another job. The 3-seed result above stays.

Commands (`cnn-v5-seeds`: 38 minutes with `MemoryMax=4G MemorySwapMax=1G`: largest process 2.7
GB, cgroup 3.3 GB and 0.6 GB of swap, GPU 5.0 GB; the first epoch of seed 2029 took 274 seconds
because of CPU load from another job, the others 145):

```bash
.venv/bin/python -I scripts/cnn_train.py --set training-set-v5 --seeds 2029 2030 --name cnn-v5-seeds
.venv/bin/python -I scripts/cnn_compare.py --runs cnn-v5 cnn-v5-seeds --base seeds-v5 \
  --rule one-against --name cnn-v5-vs-v5-linear
.venv/bin/python -I scripts/cnn_false_alarms.py --runs cnn-v1 cnn-v1-seeds cnn-v5 cnn-v5-seeds \
  --linear seeds-v4 seeds-v5 --name cnn-v5-injected-false-alarms     # 1 minute
```

### Bigger validation set: the CNN with the new thresholds

On 7 December 2026 ([model results](model-results.md#bigger-validation-set)).

- **Step 1a** (`site-false-alarms-v5`, no training): the `cnn-v5` false alarms on the injected
  test come from 14–33 of its 81 sites (v5: 16–20); one site gives 21–72% of them by seed. A
  site-balanced threshold, chosen on validation, does not fix them (1.02 → 1.08 and 1.53).
- **New split** `training-set-v5-val30`: 203 validation sites instead of 80, the same injected
  test, 25% fewer training sites. `cnn-v5-val30` (the `cnn-v5` settings, seeds 2026–2030; chosen
  epochs 4, 3, 3, 4, 3) against `seeds-v5-val30`, both with thresholds from the new validation.
  Means in %, option C, distinct:

| Set | Linear (new split) | CNN (new split) | Clear effects |
|---|---|---|---|
| Validation | 98.90 / 1.27 | 99.19 / 0.20 | AUC +0.0005 |
| Injected test | 99.16 / 0.43 | 99.18 / 0.51 | AUC +0.0004 (no clear effect on detection or false alarms) |
| CSIC 2010 | 19.62 / 0.05 | 16.88 / 0.03 | detection −2.74 |
| SR-BH 2020, X-WAD labels | 47.98 / 0.45 | 55.81 / 0.72 | detection +7.83, false alarms +0.27 |
| ECML/PKDD 2007 | 92.40 / 13.19 | 84.66 / 7.42 | detection −7.74, false alarms −5.77 |
| ModSec-WP | 93.16 / 0.62 | 90.71 / 2.16 | none (false alarms 3.3–3.5% in 3 seeds) |
| ATRDF 2023 | 39.83 / 0.81 | 53.83 / 0.00 | detection +14.00 |

- The new validation gives the CNN higher thresholds in 4 of 5 seeds (4.7–6.1). The injected-test
  false alarms are 0.07–0.48% in these seeds; seed 2026 (threshold 0.36) has 1.53%.
- **Decision** (rule set before the runs: injected-test false alarms not clearly higher and
  detection not clearly lower than the new-split linear model): the CNN and v5 + CNN AND pass,
  mean prob. fails (false alarms +0.33, clear). The order of `combine_scores.py` (validation
  detection first) chooses the CNN. So the CNN setting, trained on the new split, is now the
  recommended main model, with the deserialization and path rules. It is not stable over seeds.
  The final single CNN (below) fails the guard.

Commands: [model plan](model-plan.md#bigger-validation-set).

### Final CNN (`cnn-final-val30`)

On 7 December 2026 ([model results](model-results.md#final-cnn-cnn-final-val30)).

- **Seed 2026 threshold (0.36, others 4.7–6.1): no bug.** The stored and recomputed thresholds
  are the same, and the logits have the same scale in all seeds. The validation normal requests
  have only 3,269–4,817 distinct top values, so 1% is 32–48 values. In three seeds the
  image-server values of one site (`is{$b$…/optimized/…_fpx.tif}`) fill this part and set the
  threshold near 6; seed 2026 scores them lower, so its line falls at 0.36. The level also moves
  between epochs of one seed (seed 2026: 7.79 to 0.35).
- **Seed choice** (validation only; highest validation detection, ties within 0.05 points by
  false alarms, then by the threshold closest to the median): seed 2026 (99.65%; next 2029,
  99.52%). `cnn_final.py` copies its files to `cnn-final-val30/`.
- **Results** (detection / false alarms, %; linear = `seeds-v5-val30` seed 2026): injected test
  99.68 / 1.53 (linear 99.27 / 0.49); ATRDF 52.81 / 0.00 (40.48 / 0.08), with the deser rule 73.50;
  SR-BH X-WAD 58.68 / 0.72 (45.57 / 0.41); ECML 93.18 / 15.28 (93.61 / 12.65); ModSec-WP 87.65 /
  3.48 (93.66 / 0.56); CSIC 18.52 / 0.05 (19.62 / 0.06). On the open-appsec sample, at
  open-appsec's false alarms, CNN OR both rules: ATRDF 81.5% (v5 82.4%), ModSec-WP 97.2% (95.0%),
  SR-BH X-WAD 65.4% (55.8%).
- **Decision** (rule set before the choice): the injected-test false alarms (1.53%) are clearly
  higher than the new-split linear model (0.27–0.51%), so the CNN does not become the main
  system. It stays an evaluated second model.

## Problems

- The first full run stopped at the end: `common_format.write_manifest` reads every entry of the
  output folder, and the folder had a subfolder with the score files. The score files now go to
  `<name>-scores/`, and the run was made again (21 minutes). The two runs of seed 2026 are not the
  same: the GPU kernels (`cudnn.benchmark`, the embedding gradient) are not deterministic, so a
  seed does not give exactly the same model again (epoch 1: 98.27 against 99.29 validation
  detection at the distinct threshold).
- `training.cut_rows_at_max_bytes` in the CNN manifests is 0, because the cache has already cut the
  values to 2,048 bytes; the cache (`cache.cut_rows`) gives the right count, 26,806.
- Mixed precision (float16) was slower than float32 on the GTX 1660 Ti, so it is off.
