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
| Headers | The model is scored with three header options. v1 was trained with option B, v2 with option C | Option A: only `User-Agent`, `Referer` and `Cookie`. Option B: all headers except fixed browser headers. Option C: all headers. Option C was added after v1: ATRDF puts log4shell payloads into `Sec-Fetch-Dest`, `Accept-Encoding` and other fixed headers |
| Metric | Detection rate at a 1% false-alarm rate per request. The threshold comes from validation, never from a test set. ROC AUC beside it | False alarms count per request, and a request has about 55 fields |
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
.venv/bin/python -I scripts/build_training_set.py --name training-set-v1 --train-headers B
.venv/bin/python -I scripts/train_model.py --set training-set-v1 --name baseline-v1 --normal-weight none --min-chars 0 --norm-version 1
```

Note: the v1 model file was made before normalization versions and option C existed. A v1
retrained with the current code gets a threshold for option C too.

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
