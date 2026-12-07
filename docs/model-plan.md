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
| Split | Sites: 80% train, 10% validation, 10% injected test, by a hash of the site file. Attack values: the same 80/10/10, by a hash of a payload "skeleton" (lower case, digits as `0`, white space as one space), so near-copies stay together. `training-set-v5-val30` moves a quarter of the train sites to validation (60/30/10; [bigger validation set](#bigger-validation-set)) | No site and no payload is on both sides |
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
| deserialization (step B4 only) | cookie 40, body-raw 25, body-form 20, header 15 |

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

### baseline-v4

v4 is v3 with the fixes that the improvement plan kept (decisions of 6 December 2026). The
setting is the one that the v3 grid chose (weight sqrt(copies), alpha 1e-6, 3 passes, type cap
25%, feature version 2, base64, threshold method distinct). v4 has no grid. The validation and
injected-test requests of `training-set-v4` are the same as those of `training-set-v3` (the new
rows use their own random generators and are put in after all other rows), so v3 and v4 compare
directly.

| # | Change from v3 | Origin | Training rows | Why |
|---|---|---|---|---|
| 1 | `http://` forms of the training URLs (step B1) | `url-http` | 50,000 | The cookie value `http://www.example.com` gave most SR-BH false alarms |
| 2 | Normal values of the standard request headers (step B1) | `header-std` | 49,962 | ECML false alarms on `Cookie2: $Version="2"` |
| 3 | Inert cmdi samples (step B4) | `b4-cmdi` | 7,998 | cmdi was weak (ModSec-WP, SR-BH, check set) |
| 4 | Inert log4shell samples with web addresses (step B4) | `b4-log4shell` | 3,198 | ATRDF log4shell was almost never found |

Not in v4: the deserialization samples of step B4 (the model learned only one class name, and a
real Java cookie became a false alarm), the threshold for each location (step B2, much worse) and
the scoring of long values in parts (step B3, no effect). The reasons are in the
[improvement plan](improvement-plan.md).

`--version v4` sets the defaults of `build_training_set.py` and `train_model.py`; options given
on the command line still win. The default of both scripts stays v3. `seed_runs.py --preset v4`
trains the same setting on `training-set-v4`. Train `baseline-v4` before the seed runs: the
seed runs compare seed 2026 with it.

Commands for v4 (`attack_samples.py` makes the B4 values file, if it is not there):

```bash
.venv/bin/python -I scripts/attack_samples.py
.venv/bin/python -I scripts/build_training_set.py --version v4
.venv/bin/python -I scripts/train_model.py --version v4
.venv/bin/python -I scripts/evaluate_model.py --model baseline-v4
.venv/bin/python -I scripts/compare_thresholds.py --models baseline-v2 baseline-v3 baseline-v4 \
  --name threshold-methods-v2
.venv/bin/python -I scripts/feature_cache.py build --set training-set-v4
.venv/bin/python -I scripts/seed_runs.py --preset v4
.venv/bin/python -I scripts/feature_cache.py delete --set training-set-v4
```

### baseline-v5

v5 is v4 with the step B5 normal values (`training-set-v5`; see
[fix runs with normal data](#fix-runs-with-normal-data-step-b5)), with the same fixed setting.
B5 was kept by its rule, so `baseline-v5` is the main linear model since 7 December 2026.
`--version v5` sets the defaults of `build_training_set.py` and `train_model.py`;
`seed_runs.py --preset v5` trains the same setting and compares seed 2026 with `baseline-v5`.
Train `baseline-v5` with 1 worker under a 5 GB memory limit (it uses 5.0 GB; with 2 workers the
limit stopped it):

```bash
.venv/bin/python -I scripts/train_model.py --version v5 --workers 1        # 26 minutes
.venv/bin/python -I scripts/evaluate_model.py --model baseline-v5 --workers 2
.venv/bin/python -I scripts/compare_thresholds.py --models baseline-v2 baseline-v3 baseline-v4 \
  baseline-v5 --name threshold-methods-v3 --workers 2
.venv/bin/python -I scripts/deser_rules.py --model baseline-v5 --name deser-rule-v1-v5 --workers 2
.venv/bin/python -I scripts/compare_openappsec.py --analyze-only --model baseline-v5 --deser-rule \
  --results-name openappsec-compare-v5-rules
```

The results are in [model results](model-results.md#baseline-v5).

## Test method: seed runs

This is step 1 of the [improvement plan](improvement-plan.md#step-1-the-test-method). One
training run is not enough to compare two versions: a different training order alone can move a
test result by several points. So we train one fixed setting with several seeds, and we compare
the mean and the range over the seeds.

### Feature cache

`scripts/feature_cache.py` makes the n-grams and the hashes of a training set one time, and keeps
them on disk. Every pass, seed and setting then reads the cache.

- The cache keeps the n-gram counts of each training field (before the L2 norm), and per field:
  the location, the extra decoding passes, the length, the label, the copies, the attack type and
  the origin. The script makes the columns of feature version 1 or 2 from these.
- The rows from the cache are exactly the rows of `model_features.transform()`.
  `tests/test_seed_runs.py` checks this, and checks that a model trained from the cache has
  exactly the coefficients of a model trained from `transform()`.
- Folder: `data/processed/model/cache/<training set>-norm<version>/`. Git ignores it. Size: about
  6 bytes per non-zero (`training-set-v2`: 3.29 GB, `training-set-v3`: 3.68 GB).
- Keep only one cache on disk. `build` refuses to start when another cache exists, and stops when
  less than 2 GB of disk is free. Delete the cache after the runs.
- The cache stores the training file and its sha256. If the training file changes, the cache is
  refused, and you must make it again.

### Seed runs

`scripts/seed_runs.py` trains one fixed setting (a preset, no grid) with several seeds. The
default seeds are 2026–2030.

- The seed sets the training order (a new shuffle before each pass) and the `random_state` of
  `SGDClassifier`. The training set stays the same.
- Seed 2026 with an unchanged preset gives exactly the baseline model. The manifest records this
  check (`baseline_check`).
- Each seed gets its own thresholds on validation, with both threshold methods (`request` and
  `distinct`). The preset gives the main method. Test sets never set a threshold.
- Scoring makes the features of each test batch one time, and scores them with all the seed
  models.
- Output: `data/processed/model/<name>/` (default `seeds-<preset>`): `models.joblib` and
  `manifest.json`. The manifest has the results of each seed, and a summary per test set,
  threshold method and option (B and C): mean, lowest, highest, range and standard deviation.
  For v3 it also has the path rule alone and "model OR rule".

| Preset | Training set | Normal weight | alpha | Passes | Type cap | Features | base64 | Threshold |
|---|---|---|---|---|---|---|---|---|
| v2 | `training-set-v2` | 1 + ln(copies) | 2e-6 | 3 | none | version 1 | no | request |
| v3 | `training-set-v3` | sqrt(copies) | 1e-6 | 3 | 25% | version 2 | yes | distinct |
| v4 | `training-set-v4` | sqrt(copies) | 1e-6 | 3 | 25% | version 2 | yes | distinct |

### One change at a time

These switches change one setting of a preset. They do not need a new training set or a new cache:

| Switch | Change |
|---|---|
| `--exclude-origin swap url-value base64-decoded` | Leave out the training rows of these origins (v3 additions; with `training-set-v3-b1` also `url-http` and `header-std`; with `training-set-v3-b4` also `b4-deser`, `b4-cmdi` and `b4-log4shell`) |
| `--type-cap 0` | No type cap |
| `--normal-weight log`, `sqrt` or `none` | Weight of a normal field |
| `--alpha`, `--epochs` | Model settings |
| `--feature-version 1` | No extra columns |
| `--drop-features passes` or `length` | Set one group of extra columns (feature version 2) to 0 |
| `--no-base64` | Do not score the text inside base64 values. To leave out the decoded training rows too, add `--exclude-origin base64-decoded` |
| `--threshold-method request` or `distinct` | The main threshold method. Both methods are always in the manifest |

These changes need a new training set (`build_training_set.py`) and then a new cache: other
attack values, another injection or location table, another normal sample, and new kinds of
training rows (for example normal `http://` URLs, header values, deserialization or cmdi data).
A change of the normalization version needs a new cache only.

Compare a change with the same seeds as its preset. A difference that is smaller than the range
over the seeds is not a measured gain.

Commands (one change, the v3 cache must exist):

```bash
.venv/bin/python -I scripts/feature_cache.py build --set training-set-v3
.venv/bin/python -I scripts/seed_runs.py --preset v3
.venv/bin/python -I scripts/seed_runs.py --preset v3 --exclude-origin swap --name seeds-v3-no-swap
.venv/bin/python -I scripts/feature_cache.py delete --set training-set-v3
```

The ablation runs of step A (each run turns off one v3 change; the v3 cache must exist):

```bash
P=".venv/bin/python -I scripts/seed_runs.py --preset v3"
$P --name ablation-v3-no-url --exclude-origin url-value
$P --name ablation-v3-no-swap --exclude-origin swap
$P --name ablation-v3-no-typecap --type-cap 0
$P --name ablation-v3-no-passes --drop-features passes
$P --name ablation-v3-no-length --drop-features length
$P --name ablation-v3-no-base64 --exclude-origin base64-decoded --no-base64
$P --name ablation-v3-log-weight --normal-weight log
$P --name ablation-v3-alpha-2e-6 --alpha 2e-6
$P --name ablation-v3-fa-trio --exclude-origin swap --normal-weight log --alpha 2e-6
.venv/bin/python -I scripts/compare_ablations.py
```

`compare_ablations.py` compares each run with `seeds-v3`, paired by seed, and writes
`data/processed/model/ablations-v3/manifest.json`. It also gives the effect of the threshold
method (distinct against request), from `seeds-v3` alone.

### Fix runs (step B1)

A fix that adds new training rows needs a new training set. `build_training_set.py` makes the
new rows with a third random generator and puts them in at random places after the order of all
other rows is final. With the new origins left out (`--exclude-origin`), the training rows are
exactly the rows of the old set, in the same order, so a run without them reproduces `seeds-v3`
exactly (seed 2026 gives `baseline-v3`). `tests/test_step_b1.py` checks this on a small set.

Step B1 adds two origins, both off by default:

| Switch of `build_training_set.py` | Origin | Rows |
|---|---|---|
| `--http-urls 50000` | `url-http` | `http://` forms of the training URLs, with and without `www.`, with paths and query parameters of training URLs, some percent-encoded; query, cookie or body-form |
| `--header-values 50000` | `header-std` | Values of standard request headers from `scripts/header_values.py` (RFC 9110, 9111, 7234, 7617, 6750, 7616, 2965); location header |

```bash
.venv/bin/python -I scripts/build_training_set.py --name training-set-v3-b1 --http-urls 50000 --header-values 50000
.venv/bin/python -I scripts/feature_cache.py build --set training-set-v3-b1
P=".venv/bin/python -I scripts/seed_runs.py --preset v3 --set training-set-v3-b1"
$P --name b1-http-urls --exclude-origin header-std
$P --name b1-header-values --exclude-origin url-http
$P --name b1-both
.venv/bin/python -I scripts/compare_ablations.py --name b1-vs-v3 --runs b1-http-urls b1-header-values b1-both
.venv/bin/python -I scripts/feature_cache.py delete --set training-set-v3-b1
```

The check that the old rows did not change: `$P --name b1-check-2026 --exclude-origin url-http
header-std --seeds 2026 --sources none` must give exactly the coefficients of `baseline-v3`.

With `--runs`, `compare_ablations.py` gives the effect as the fix run minus `seeds-v3` (fix minus
v3), paired by seed, with the same verdict rule and the v3 seed spread. It also adds the
detection at 1% false alarms on each test set (a ranking metric).

Run each step with the memory limit of the README. The results are in
[model results](model-results.md#seed-runs),
[ablations](model-results.md#ablations-one-change-at-a-time) and
[step B1](model-results.md#step-b1-http-urls-and-standard-header-values).

### Fix runs with attack data (step B4)

Step B4 adds new attack (label 1) rows for three weak types. `scripts/attack_samples.py` makes
the values, and writes them to `data/processed/common/b4-attack-values-v1/` (git keeps the
manifest). The values are inert samples for a detector:

- Hosts: only the reserved example domains and names (`example.com`, `.net`, `.org`,
  `*.example`, `*.test`, `*.invalid`) and the documentation addresses (`192.0.2.0/24`,
  `198.51.100.0/24`, `203.0.113.0/24`).
- cmdi: only the commands `id`, `whoami`, `hostname`, `uname -a`, `echo <text>` and
  `sleep <n>`. Only the syntax varies: `;`, `|`, `||`, `&&`, `&`, new lines, `$( )`, backticks,
  `${IFS}`, quotes inside the command name, and percent-encoding.
- log4shell: the public lookup syntax `${jndi:<protocol>://<host>[:<port>]/<path>}` with ldap,
  ldaps, rmi, dns, iiop, http and https, short and long random paths, and the documented
  obfuscations (`${lower:j}`, `${::-j}`, `${env:NAME:-j}`, `${date:'j'}`, lookups such as
  `${env:USER}` before the host). Alone, after a User-Agent, as a parameter of a URL, or with text.
- Deserialization: samples that do not work. They have only what a detector sees: the format
  markers (Java `rO0AB` and `aced0005`, PHP `O:<n>:"<Class>":<k>:{…}`, Python pickle `gASV`,
  `gAJ` and protocol-0 text, .NET `AAEAAAD/////` and JSON `$type`, Node `_$$ND_FUNC$$_`),
  well-known class names as text, and random filler. The pickle samples have no opcode that
  calls or builds an object (a test checks this with a static disassembler).

The same rules as for the other attack values: the labeling rules of the
[attack values review](attack-values-review.md), at most 4,096 characters, and the 80/10/10
split by the keyed skeleton hash. A value is removed when it is already an attack value, or when
a field of a test set (any label) has the same text or the same skeleton
(`check_overlap.scan_test_sets`).

`build_training_set.py` adds the train part as new rows, each value `--copies` (2) times:

| Switch | Origin | Type | Locations |
|---|---|---|---|
| `--b4-deser N` | `b4-deser` | `deserialization` (new type) | cookie 40, body-raw 25, body-form 20, header 15. A base64 sample also gives its readable text (what the base64 scoring reads) as a row of the same location |
| `--b4-cmdi N` | `b4-cmdi` | `cmdi` | the table of cmdi |
| `--b4-log4shell N` | `b4-log4shell` | `log4shell` | the table of log4shell (header 50) |

N is the most train values of that type. Each origin has its own random generator, and the new
rows are put in with one more generator after all other rows (B1 included) are in their final
order. So with `--exclude-origin b4-deser b4-cmdi b4-log4shell`, the rows are exactly those of
`training-set-v3-b1`, and seed 2026 gives exactly seed 2026 of `b1-both`. The type cap (25%)
stays: the new types share the attack weight that the capped types leave.

The val part of the new values makes a small check set (`b4-check-requests.jsonl.gz`): one
injected value in a validation-site request each. It is only for reporting, and the validation
and test requests do not change. `scripts/check_set_scores.py` scores it with the seed models
of several runs and their validation thresholds.

```bash
.venv/bin/python -I scripts/attack_samples.py
.venv/bin/python -I scripts/build_training_set.py --name training-set-v3-b4 --http-urls 50000 \
  --header-values 50000 --b4-deser 1500 --b4-cmdi 5000 --b4-log4shell 2000
.venv/bin/python -I scripts/feature_cache.py build --set training-set-v3-b4
P=".venv/bin/python -I scripts/seed_runs.py --preset v3 --set training-set-v3-b4"
$P --name b4-check-2026 --exclude-origin b4-deser b4-cmdi b4-log4shell --seeds 2026 --sources none
$P --name b4-deser --exclude-origin b4-cmdi b4-log4shell
$P --name b4-cmdi --exclude-origin b4-deser b4-log4shell
$P --name b4-log4shell --exclude-origin b4-deser b4-cmdi
$P --name b4-all
.venv/bin/python -I scripts/check_set_scores.py --set training-set-v3-b4 --name b4-check-set \
  --runs b1-both b4-deser b4-cmdi b4-log4shell b4-all
C=".venv/bin/python -I scripts/compare_ablations.py --base b1-both"
$C --name b4-vs-b1 --runs b4-deser b4-cmdi b4-log4shell b4-all
$C --name b4-vs-b1-request --method request --runs b4-deser b4-cmdi b4-log4shell b4-all
.venv/bin/python -I scripts/feature_cache.py delete --set training-set-v3-b4
```

The results are in [step B4](model-results.md#step-b4-attack-data-for-deserialization-cmdi-and-log4shell).

### Fix runs with normal data (step B5)

Step B5 adds new normal (label 0) rows of four kinds. The error analysis of v4 (ECML) and of the
character CNN ([CNN model](cnn-model.md)) showed false alarms on normal values that the
open-appsec training traffic does not have. `scripts/normal_values.py` makes the values from
public knowledge of the formats (it reads no file) and writes them to
`data/processed/common/b5-normal-values-v1/` (git keeps the manifest):

- `ua`: User-Agent strings of many formats and versions: desktop and mobile browsers from old to
  new (Firefox, Chrome, Internet Explorer / Trident, Edge, Safari, Opera, Konqueror, text
  browsers, Android and iOS web views), crawlers and link-preview agents, and CMS and HTTP-library
  clients (`WordPress/<v>; <url>`, curl, Wget, python-requests, Java, Go-http-client, okhttp, …).
  Never a scanner or attack-tool agent (sqlmap, Nikto, Nmap, Acunetix, …; a test checks this).
- `headers`: `Pragma` and `Cache-Control` directives of RFC 9111 (also extension directives with
  a token or a quoted string), and standard request headers that the B1 values do not have:
  `Forwarded` (RFC 7239), `Keep-Alive`, `Priority`, `Sec-Fetch-*`, client hints (`Sec-CH-UA` with
  its GREASE brands such as `"Not)A;Brand"`), CORS preflight, WebSocket and Trace Context headers.
  No B1 value is made again.
- `text`: names, words, search phrases, addresses and cities with accented letters (Spanish,
  Turkish, German, French, Portuguese, Italian, Polish, Czech, Nordic), as raw UTF-8, as
  percent-encoded UTF-8 and as percent-encoded Latin-1.
- `quote`: short values with an apostrophe or a backslash: names (`O'Brien`, `d'Arc`), words
  (`don't`, `l'école`), sizes, Windows paths and accounts (`C:\Users\…`, `CORP\alice`) and escaped
  text (`\n`, `\"`).

Hosts are only the reserved example domains and the documentation addresses, also in crawler and
WordPress strings. A value is removed when it has the same text or skeleton as an attack value
(overlap-v1 label 1, or a B4 value), or as a field of one of the six test sets (any label). The
values are split 80/10/10 by the keyed skeleton hash; training uses the train split, and the val
split goes into a check set of normal validation-site requests (`b5-check-requests.jsonl.gz`,
reporting only). Important: the four kinds were chosen from the error analysis of test-set false
alarms (ECML, CSIC, ModSec-WP, ATRDF). The values come from public knowledge and the overlap
removal makes sure that no test value is copied, but the test-set gains are optimistic.

`build_training_set.py` takes them with `--b5-ua`, `--b5-headers`, `--b5-text` and `--b5-quote`
(the largest number of train-split values; default 0, so v4 does not change). The new rows use
their own random generators and are put in after all other rows, so the other rows and the
validation and test requests stay those of v4. `--version v5` is v4 with all four. The seed-run
preset `v5` is the v4 setting on `training-set-v5`. Decision rule, set before the run: B5 is kept
if it is not clearly worse than v4 on validation and on the injected test (detection and false
alarms, the clear rule).

```bash
.venv/bin/python -I scripts/normal_values.py                      # 2.5 minutes
.venv/bin/python -I scripts/build_training_set.py --version v5
.venv/bin/python -I scripts/feature_cache.py build --set training-set-v5
.venv/bin/python -I scripts/seed_runs.py --preset v5
C=".venv/bin/python -I scripts/compare_ablations.py --base seeds-v4"
$C --name v5-vs-v4 --runs seeds-v5
$C --name v5-vs-v4-request --method request --runs seeds-v5
.venv/bin/python -I scripts/check_set_scores.py --set training-set-v5 --name b5-check-set \
  --check-file b5-check-requests.jsonl.gz --runs seeds-v4 seeds-v5
.venv/bin/python -I scripts/feature_cache.py delete --set training-set-v5
.venv/bin/python -I scripts/cnn_train.py --set training-set-v5 --seeds 2026 2027 2028 --name cnn-v5
.venv/bin/python -I scripts/cnn_compare.py --runs cnn-v5 --base cnn-v1 cnn-v1-seeds \
  --name cnn-v5-vs-v1
.venv/bin/python -I scripts/combine_scores.py --linear seeds-v5 --cnn-runs cnn-v5 \
  --set training-set-v5 --name v5-cnn-combo
```

The results are in [model results](model-results.md#step-b5-more-varied-normal-values) and
[CNN model](cnn-model.md#cnn-on-training-set-v5). Decision: B5 is kept (no clear change on
validation and on the injected test), so v5 is the main linear setting: see
[baseline-v5](#baseline-v5).

### Scoring runs (steps B2 and B3)

A change of the scoring needs no training. `scripts/scoring_runs.py` loads the 5 seed models of
a seed run (`models.joblib`), scores validation, the injected test and the six test sets again,
and writes one folder for each variant, with the results in the format of `seed_runs.py` (both
threshold methods). Each variant sets its thresholds again on the normal validation requests.

| Variant | Folder | What changes |
|---|---|---|
| `location` | `b2-location-thresholds` | A threshold for each location. Each location gets the same share of its distinct normal values above its threshold; the budget is the number of distinct normal values above the one threshold. A location with fewer than 2,000 distinct normal values takes the threshold of all values together |
| `parts-window` | `b3-long-parts-window` | A value of more than 100 characters is also scored in windows of 100 characters with half overlap (at most 64; longer windows for very long values). The field gets the highest score |
| `parts-split` | `b3-long-parts-split` | The same with parts cut at `&`, `;`, `,` and white space and joined again up to 100 characters; a `${...}` expression is a part alone (`scripts/value_parts.py`) |

The script also scores in the way of `seed_runs.py` and compares each number with the manifest of
the seed run (the check must find no difference). The details of the two methods are in the
module text of `scripts/scoring_runs.py` and `scripts/value_parts.py`.

```bash
.venv/bin/python -I scripts/scoring_runs.py --models b1-both --variants location parts-window parts-split
.venv/bin/python -I scripts/scoring_runs.py --models seeds-v3 --variants location --suffix=-v3
C=".venv/bin/python -I scripts/compare_ablations.py"
$C --name b2-b3-vs-b1 --base b1-both --runs b2-location-thresholds b3-long-parts-window b3-long-parts-split
$C --name b2-b3-vs-b1-request --base b1-both --method request --runs b2-location-thresholds b3-long-parts-window b3-long-parts-split
$C --name b2-vs-v3 --runs b2-location-thresholds-v3
```

B3 on the v4 seed models (17 minutes; the results are in
[model results](model-results.md#step-b3-on-v4-long-values-in-parts)):

```bash
.venv/bin/python -I scripts/scoring_runs.py --models seeds-v4 --variants parts-window parts-split \
  --suffix=-v4
C=".venv/bin/python -I scripts/compare_ablations.py --base seeds-v4"
$C --name b3-vs-v4 --runs b3-long-parts-window-v4 b3-long-parts-split-v4
$C --name b3-vs-v4-request --method request --runs b3-long-parts-window-v4 b3-long-parts-split-v4
```

The variant `parts-split-jndi` uses the split parts only for values whose normalized form holds
`${` (`value_parts.py`, method `split-jndi`); all other values get no parts (8 minutes):

```bash
.venv/bin/python -I scripts/scoring_runs.py --models seeds-v4 --variants parts-split-jndi --suffix=-v4
$C --name b3-jndi-vs-v4 --runs b3-split-jndi-v4
$C --name b3-jndi-vs-v4-request --method request --runs b3-split-jndi-v4
```

With `--base`, `compare_ablations.py` compares the fix runs with another base run, and the
verdict uses the seed spread of that base. With `--method request`, it uses the thresholds of the
method "request" (1% of the normal validation requests): this compares the variants at the same
false-alarm rate on validation. Fix runs also get the effect on each attack type (option C,
method distinct).

### Deserialization rule

`scripts/deser_rules.py` is a second rule beside the model, like the sensitive-path rule: a
request is an alarm when a field value holds a serialized object (Python pickle with a global
lookup and a call or build opcode, Java object stream, PHP object, .NET BinaryFormatter header or
JSON `$type`, node-serialize function). It reads the structure of the format, not class names, and
it parses only statically: `pickletools.genops` lists the opcodes and runs nothing. It tries the
same decodings as the model (percent and HTML, base64) and hex. The rule has no threshold. Its
false alarms on the normal validation requests decide whether it is usable (an allow-list would be
chosen there, never on a test set). The results are reported as rule alone, model alone, model OR
rule and model OR rule OR path rule, with the scores of `evaluate_model.py`:

```bash
.venv/bin/python -I scripts/deser_rules.py --model baseline-v4   # about 2 minutes
```

Output: `data/processed/model/deser-rule-v1/manifest.json`. The results are in
[model results](model-results.md#deserialization-rule).

### Threshold method (v4.1 decision)

The two threshold methods and split-jndi scoring on the same v4 seed models, paired by seed with
the base `seeds-v4` (method distinct). `--run-method request` reads the runs with the thresholds
of the method request; a run may be the base folder itself, so that the effect is the method
alone. The rule, set before the run: v4.1 = v4 with the method request and `parts-split-jndi`
scoring if this is not worse on validation and on the injected test. The deserialization rule
with the request threshold of `baseline-v4`:

```bash
.venv/bin/python -I scripts/compare_ablations.py --name v4-request-vs-distinct --base seeds-v4 \
  --runs seeds-v4 b3-split-jndi-v4 --run-method request
.venv/bin/python -I scripts/deser_rules.py --method request --name deser-rule-v1-request --workers 2
```

Result: not met (injected-test false alarms +0.25 points, clear), so v4 stays and there is no
v4.1 preset. Details: [model results](model-results.md#threshold-method-and-v41).

### ECML error analysis

`scripts/ecml_false_alarms.py` describes the false alarms of `baseline-v4` on ECML/PKDD 2007
(option C, validation threshold): top fields, value forms, random or real-looking values, the
overlap with the path rule and the n-gram parts of the linear score. It sets nothing; each fix
that it suggests must be tested on validation (22 seconds):

```bash
.venv/bin/python -I scripts/ecml_false_alarms.py --model baseline-v4 --workers 2
```

Output: `data/processed/model/ecml-false-alarms-v4/manifest.json`. The results are in
[model results](model-results.md#ecml-false-alarms).

### Bigger validation set

Validation has only 10% of the sites (80), so it rarely has the unusual sites that give the CNN
its injected-test false alarms. Two steps:

- **Step 1a (no training):** `scripts/site_false_alarms.py` gives the false alarms per site on
  validation and on the injected test, and two site-balanced thresholds, chosen on validation
  only: "site-distinct" (each site has the weight 1, shared by its distinct top values) and
  "site-request" (shared by its requests).
- **Step 1b:** `training-set-v5-val30` (`build_training_set.py --version v5-val30`) moves 25% of
  the train-split sites to validation by a second keyed hash of the site file (key
  `lorica-val30-v1`). Sites: about 60% train, 30% validation, 10% injected test. The test-split
  sites, the attack-value split and the B4/B5 value splits do not change, and the B5 rows stay
  in training. `test-requests.jsonl.gz` is copied byte for byte from `training-set-v5` (the
  sha256 is checked against its manifest and recorded). Validation sample: the rule of v5 (a
  uniform sample of the requests of all validation sites), with 38,000 normal, 19,000 attack and
  19,000 swap requests: about the same share of each site as in v5 (13.6%), so validation gets
  more sites, not more requests of the same sites. The default builds do not change
  (`--val-from-train 0`).
- **Step 2:** the v5 linear setting and the `cnn-v5` setting, 5 seeds each, on the new split;
  thresholds from the new validation (method distinct). `combine_scores.py` compares the CNN and
  v5 + CNN (mean prob. and AND) with the new linear model, with the 5-seed clear rule
  (`--rule one-against`). Decision rule, set before the runs: v5 + CNN (or the CNN) becomes the
  recommended main model only if its injected-test false alarms are not clearly higher than the
  new-split linear model and its injected-test detection is not clearly lower
  (`--guard injected`). The six test sets are reported for information.

```bash
.venv/bin/python -I scripts/site_false_alarms.py --set training-set-v5 --linear seeds-v5 \
  --runs cnn-v5 cnn-v5-seeds --name site-false-alarms-v5                # 2 minutes
.venv/bin/python -I scripts/build_training_set.py --version v5-val30    # 10 minutes, 6.4 GB
# one long job at a time, limit 8 GB (the linear run used 4.3 GB with 1 worker):
.venv/bin/python -I scripts/feature_cache.py build --set training-set-v5-val30 --workers 2
.venv/bin/python -I scripts/seed_runs.py --preset v5 --set training-set-v5-val30 \
  --name seeds-v5-val30 --workers 1
.venv/bin/python -I scripts/feature_cache.py delete --set training-set-v5-val30
.venv/bin/python -I scripts/cnn_train.py --set training-set-v5-val30 \
  --seeds 2026 2027 2028 2029 2030 --name cnn-v5-val30
# comparisons
.venv/bin/python -I scripts/compare_ablations.py --base seeds-v5 --runs seeds-v5-val30 \
  --name val30-linear-vs-v5
.venv/bin/python -I scripts/cnn_compare.py --runs cnn-v5-val30 --base seeds-v5-val30 \
  --rule one-against --name val30-cnn-vs-linear
.venv/bin/python -I scripts/combine_scores.py --linear seeds-v5-val30 --cnn-runs cnn-v5-val30 \
  --set training-set-v5-val30 --seeds 2026 2027 2028 2029 2030 --rule one-against \
  --guard injected --candidates cnn mean_prob and --name v5-cnn-combo-val30
.venv/bin/python -I scripts/site_false_alarms.py --set training-set-v5-val30 \
  --linear seeds-v5-val30 --runs cnn-v5-val30 --name site-false-alarms-val30
```

Status (7 December 2026): done. Run each long step alone (limit 8 GB): the first CNN run beside
a training-set build was stopped for low memory. Decision: the 5 CNN seeds pass the rule.

**Final CNN.** `cnn_final.py` chooses one seed on validation only (the highest validation
detection, option C, distinct; seeds within 0.05 points tie, then the lower validation false
alarms, then the threshold closest to the median) and copies its files to `cnn-final-val30/` (the
format of `cnn_train.py`, one seed). Rule for the main system, set before the choice: "final CNN +
deser rule + path rule" only if the threshold check finds no defect, its injected-test false
alarms are not clearly higher than the new-split linear model (0.43%, spread 0.24) and its
injected-test detection is not lower. Result: seed 2026, 1.53% false alarms, so linear v5 + rules
stays the main system.

```bash
.venv/bin/python -I scripts/cnn_final.py --run cnn-v5-val30 --linear seeds-v5-val30 \
  --name cnn-final-val30
.venv/bin/python -I scripts/cnn_rules.py --run cnn-final-val30                      # 2 minutes
.venv/bin/python -I scripts/compare_openappsec.py --analyze-only --cnn-run cnn-final-val30 \
  --deser-rule --results-name openappsec-compare-cnn-final-rules                   # 1.5 minutes
```

The results are in
[model results](model-results.md#bigger-validation-set).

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
