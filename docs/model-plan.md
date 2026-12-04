# Model plan: injection, baseline training and evaluation

This plan starts after the [data preparation plan](data-preparation-plan.md). It makes the
training set by injection, trains a first (baseline) model and scores it on the six test sets.
The work is on the `EFE` branch.

## Decisions

| Topic | Decision | Why |
|---|---|---|
| Unit of the model | One field (`location` + `value`). The request score is the highest field score | Same as the [common format](common-format.md#field-records). The report can show which field caused an alarm |
| Normal training data | Fields of open-appsec requests from the training sites | The only real normal traffic that is not a test set |
| Attack training data | Attack values from `overlap-v1/attack-values.jsonl` (label 1), put into a field location | The payload lists have no request around them |
| Injection | Field-level: replace the value of one field of a real request, or add one new field. The other fields stay as they are | The model sees only the decoded value and the location, so the request does not have to be written again as raw HTTP |
| Location of an attack | From a table per attack type (below) | A payload must go to a place where that attack is possible |
| Split | Sites: 80% train, 10% validation, 10% injected test, by a hash of the site file. Attack values: the same 80/10/10, by a hash of a payload "skeleton" (lower case, digits as `0`, white space as one space), so near-copies stay together | No site and no payload is on both sides |
| Swap control | Validation also has "swap" requests: one field gets a normal value from another site, by the same steps as an attack | If swap requests get more alarms than untouched requests, the model learned the injection, not the attack |
| Headers | The model is scored with three header options. v1 was trained with option B, v2 and v3 with option C. From v3, option C is the main result | Option A: only `User-Agent`, `Referer` and `Cookie`. Option B: all headers except fixed browser headers. Option C: all headers. Option C was added after v1: ATRDF puts log4shell payloads into `Sec-Fetch-Dest`, `Accept-Encoding` and other fixed headers |
| Metric | Detection rate at a 1% false-alarm rate per request. The threshold comes from validation, never from a test set. ROC AUC beside it. From v3, the threshold counts each distinct value once (see [v3](#baseline-v3)) | False alarms count per request, and a request has about 55 fields |
| Test sets | All six, used only for scores, never for training or tuning | See the data preparation plan |

### Location table

| Attack type | Locations (weight) |
|---|---|
| sqli, xss, cmdi, ssti, ssi, nosqli, ldapi, crlf, open-redirect, other | query 40, body-form 15, body-json 15, cookie 10, header 8, referer-query 7, path 5 |
| path-traversal | query 45, body-form 15, body-json 15, path 25 |
| path-traversal with the `bare-path` flag | query 60, body-form 20, body-json 20 |
| log4shell | header 50, query 25, body-json 15, cookie 10 |
| xxe | body-raw 60, query 20, body-form 20 |

- When the carrier request has no field in the selected location, the value goes into a new
  query parameter.
- Header injection goes into `User-Agent` (60%), `X-Forwarded-For` (20%) or `X-Api-Version`
  (20%). Option A scores only `User-Agent`, so it can miss the other two. This is correct,
  because option A cannot see them.
- Path injection keeps the folder of the real path and adds the payload at the end
  (`/static/js/` + `../../etc/passwd`).
- Attack values longer than 4,096 characters (the padded GoTestWAF payloads) are not used.
- The 230 values with label 0 go into the training data as normal fields.

## Features and model (baseline)

- Each value is changed to lower case, then decoded up to two more times (percent and HTML
  entities). Values longer than 2,048 characters keep the first 1,536 and the last 512.
  Lower case removes the HttpParams problem (all its values are lower case).
- Character 1–5 grams, hashed to 2^20 columns, plus one column for each location.
- SGD logistic regression (`SGDClassifier`, `log_loss`), classes balanced on the sum of the
  sample weights, 3 passes over the training set.

## Versions

| Setting | baseline-v1 | baseline-v2 | Why v2 changed it |
|---|---|---|---|
| Training set | `training-set-v1` | `training-set-v2` | |
| Normal header fields in training | Option B | Option C | Option C needs the normal values of the fixed headers |
| Weight of a normal field | 1 (copies removed) | 1 + ln(copies) | In v1, the value `/` (cookie `_landing_page=/`, in thousands of requests) counted once. It got a high score and set the threshold |
| Values with fewer than 3 characters | Scored | Not scored, not trained | The same rule as for attack values: such values cannot carry an attack. In v1, `/` and `=` gave false alarms |
| `+` in a value | Kept | Changed to a space (normalization version 2) | The splitter does not form-decode the path. SR-BH SQL injection in the path (`+UNION+ALL+select+NULL+--+`) was missed |

The model file stores these settings (`min_chars`, `norm_version`, `training_set`), so
`evaluate_model.py` scores an older model the same way as when it was trained.

Commands for v1:

```bash
.venv/bin/python -I scripts/build_training_set.py --name training-set-v1 --train-headers B --url-values 0 --swap-rate 0 --no-base64
.venv/bin/python -I scripts/train_model.py --set training-set-v1 --name baseline-v1 --normal-weight none --min-chars 0 --norm-version 1 --alpha 2e-6 --epochs 3 --pick last --type-cap 0 --feature-version 1 --no-base64 --threshold-method request
```

Commands for v2 (the defaults are now the v3 settings):

```bash
.venv/bin/python -I scripts/build_training_set.py --name training-set-v2 --url-values 0 --swap-rate 0 --no-base64
.venv/bin/python -I scripts/train_model.py --set training-set-v2 --name baseline-v2 --normal-weight log --alpha 2e-6 --epochs 3 --pick last --type-cap 0 --feature-version 1 --no-base64 --threshold-method request
```

Note: the v1 model file was made before normalization versions and option C existed. A v1
retrained with the current code gets a threshold for option C too.

### baseline-v3

v3 makes nine changes. Each one comes from a measured problem of v2 (see
[model results](model-results.md)). The data, the split, the injection of attack values, the
short-value rule, the normalization and the evaluation stay the same. The validation and test
requests of `training-set-v3` are the same as those of `training-set-v2` (the v3 additions use
their own random generator), so v2 and v3 compare directly.

| # | Setting | baseline-v2 | baseline-v3 | Why |
|---|---|---|---|---|
| 1 | Threshold | 1% of the untouched validation requests | 1% of the distinct (location, normalized value) of the highest-scoring field: each distinct value counts once (`--threshold-method distinct`) | One common value set the v2 thresholds: `Accept: */*` for option C, one consent cookie of one site for A and B |
| 2 | Main header option | B | C | ATRDF puts log4shell into `Sec-Fetch-*` and `Accept-Encoding`. A and B are still reported |
| 3 | Sensitive-path rule | – | A short list of sensitive paths (`scripts/path_rules.py`), reported apart from the model | File probes such as `/.env` have no payload |
| 4 | URL values | – | 50,000 distinct URL values of training requests (Origin, Referer as `https://host/path`, URL values of fields) as normal query, cookie and body-form fields | The value `http://www.example.com` got 2.33 in v2 |
| 5 | Swap values in training | Only in validation and test | Normal values of training sites, placed like attack values (the same location table), label 0, 0.5 per attack field | Teaches that an odd value in an odd place is not an attack by itself |
| 6 | Attack types | No limit (path traversal 40%) | Sample weights: no type has more than 25% of the attack weight (`--type-cap 0.25`). No value is dropped | The model learned that `/` is suspect |
| 7 | Features | n-grams + location (feature version 1) | + extra decoding passes (0, 1, 2) and log(1 + length) / 8 (feature version 2) | A value encoded two times is a strong attack sign; the n-gram row has no length |
| 8 | base64 | – | The readable text inside base64 values is one more value of the field (field score = max). Normal training values get their decoded text as normal fields too | Hidden payloads, for example in cookies |
| 9 | alpha, passes, normal weight | 2e-6, 3 passes, 1 + ln(copies), fixed | A grid on validation: alpha 1e-6, 2e-6, 5e-6; weight 1 + ln(copies) or sqrt(copies); after each of 6 passes | One fixed value was not tuned |

Choice in the grid: among the settings with at most 2% false alarms on untouched and on swap
validation requests at their distinct threshold, the best option C detection on validation at 1%
false alarms on untouched requests. So all settings are compared at the same false-alarm rate. The
manifest of `baseline-v3` has the whole grid.

Result of the grid: weight sqrt(copies), alpha 1e-6, 3 passes. At 1% false alarms on untouched
validation requests, it finds 98.99% of the attacks (option C). The setting nearest to v2 (weight
1 + ln(copies), alpha 2e-6, 3 passes) finds 98.73%. The best setting with alpha 5e-6 finds 98.19%.

The type cap of 25% was set before training, not on validation: the validation attack values have
the same type mix as the training values, so validation always prefers no cap.

The sensitive-path list was written from general knowledge (scanner probes and the OWASP Web
Security Testing Guide on old and backup files), before the v3 test results. It matched none of
the 794,077 training and 110,065 validation requests of open-appsec.

Commands for v3 (the defaults):

```bash
.venv/bin/python -I scripts/build_training_set.py
.venv/bin/python -I scripts/train_model.py
.venv/bin/python -I scripts/evaluate_model.py
.venv/bin/python -I scripts/compare_thresholds.py --models baseline-v2 baseline-v3
```

## Steps

| # | Step | Script | Output | Done when |
|---|---|---|---|---|
| M1 | Training set | `scripts/build_training_set.py` | `data/processed/model/training-set-v1/` | Train fields, and validation and injected-test requests (normal, attack, swap), with a manifest |
| M2 | Baseline | `scripts/train_model.py` | `data/processed/model/baseline-v1/` | Model file, thresholds for options A and B, validation results |
| M3 | Evaluation | `scripts/evaluate_model.py` | `data/processed/model/baseline-v1/eval/` | Scores on the six test sets |
| M4 | Results | `docs/model-results.md` | | Tables per test set, attack type and location, and what to do next |

The scripts have names that differ from the TUNA scripts, so that a later merge has no name
conflicts.

## How to read the test results

- **SR-BH:** two results. One uses the original labels. The other uses the X-WAD fix, which
  makes the 126,003 marked "normal" rows attacks.
- **ModSecurity logs:** attacks only. So only the detection rate at the validation threshold.
  The 1,541 requests with `body_not_logged` are left out.
- **CSIC:** many "attacks" are bad values with no attack text (a letter in a postal code). A
  model that learns attack text cannot find them. This is a known limit of the approach.
- **Field level:** ECML/PKDD and the ModSecurity logs show which field holds the attack. For
  these, the report also shows how often the highest-scoring field is the attack field.
