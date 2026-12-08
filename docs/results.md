# Results

Main metric: **detection at 1% request-level false alarms**, with the threshold set on each set's
own normal requests. A request's score is the highest score among its values.

Current main model (chosen 2026-12-08): **phase 6d**, the phase 6b combination (`models/lodo`:
character n-gram linear model + boosted hand-feature model, scores averaged) scored with a
per-site profile (`scripts/profile_eval.py`, full shift, novelty weight 2, `--min-length 3`)
and one global threshold. It needs a learning period of a site's normal traffic (thousands of
requests for large sites). Until a site has one, use `models/lodo` alone with a threshold set on
that site's own normal traffic (phase 6b). Phase 7 (`models/phase7`, `evaluation/phase7-min3`)
and phase 5 (`models/baseline`) are kept for comparison.

Running it on a site (`scripts/score_site.py`):

```bash
python scripts/score_site.py config                      # once: writes models/lodo/site_profile.json
python scripts/score_site.py learn --normal SITE_NORMAL.jsonl.gz --out site.json
python scripts/score_site.py score --requests NEW.jsonl.gz --out scored.jsonl.gz --profile site.json
```

Requests are in the common format. Each output row has the request score, whether it is an
alert at the global threshold (4.17), and the value behind the score with its model score,
shift and novelty. Checked on CSIC: learning from the train part and scoring the test part
gives 0.01% false alarms and 0.386 detection, the same as `profile_eval.py`.

## Phase 6d: a learning period per site (idea 3)

Run: 2026-12-08, `scripts/profile_eval.py` on the phase 6b combination (`models/lodo`).
Numbers from `data/processed/profile*/manifest.json` and `settings.jsonl.gz`.

### Method

A deployed model first watches each site's normal traffic (no labels). Per site and
parameter (location + name) it keeps the 99th percentile q of the model's scores on normal
values, the values' coarse shapes (letters as a, digits as 0), the symbols seen and the
spread of their lengths. A value is then scored as

    model score − shift + β · novelty

with shift 0 ("none"), max(q, 0) ("down") or q ("full"), and novelty = new shape + new symbols
(up to 5, halved) + an unusual-length term. Parameters with fewer than 20 normal values use the
site's q and no novelty. **One global threshold** is set at 1% false alarms on injected
validation (each validation site learns from half its normal requests) and used unchanged on
every set.

Learning data: ECML, CSIC, ATRDF learn from their train part's normal requests (the model
never trained on these sets); ModSec-WP (deduplicated, brute force left out) and SR-BH learn
from half their normal requests and are scored on the other half plus all attacks. The 30-day
logs have no normal traffic, so they cannot be scored this way.

### One global threshold, full learning period

False alarms / detection at the global threshold, and detection at each set's own 1%
threshold in brackets. ECML, CSIC and ATRDF are their test parts.

| Set | No profile (phase 6b) | Shift only (full, β 0) | **Shift + novelty (full, β 2)** |
|---|---|---|---|
| ECML | 74.4% / 0.971 (0.843) | 1.9% / 0.868 (0.849) | **0.8% / 0.843 (0.856)** |
| CSIC | 0.06% / 0.214 (0.268) | 0.0% / 0.269 (0.461) | **0.01% / 0.386 (0.610)** |
| ATRDF | 0.01% / 0.397 (0.520) | 0.02% / 0.411 (0.553) | **0.05% / 0.488 (0.576)** |
| ModSec-WP | 16.6% / 0.980 (0.956) | 0.3% / 0.940 (0.953) | **0.2% / 0.927 (0.948)** |
| SR-BH † | 10.0% / 0.625 (0.171) | 0.2% / 0.063 (0.183) | **0.09% / 0.108 (0.354)** |
| Swap gap, validation (limit 2 points) | 0.3 | 4.3 (fail) | 20.7 (fail) |

† SR-BH labels are unreliable.

The pre-set rule (best select-part detection with false alarms ≤ 3% and a passing swap gap) found
no setting that passes the swap gap; its fallback picked β 4 (lowest false alarms, detection
ECML 0.690, CSIC 0.455, ATRDF 0.533, ModSec-WP 0.904, SR-BH 0.156). β 2 is shown as the more
balanced point.

### Learning period length (full shift)

| Learning requests per site | β 0: worst false alarms | β 2: worst false alarms | β 2: ECML / CSIC detection |
|---|---|---|---|
| 100 | SR-BH 7.9% | SR-BH 7.8% | 0.352 / 0.159 |
| 1,000 | SR-BH 9.7% | ATRDF 15.7%, SR-BH 13.5% | 0.828 / 0.369 |
| all (ModSec-WP 558, ECML 21k, CSIC 43k, ATRDF 234k, SR-BH 263k) | ECML 1.9% | ECML 0.8% | 0.843 / 0.386 |

### Findings

- **The threshold problem is solved by measuring each parameter against its own normal
  level.** With a full learning period, one threshold gives at most 1.9% false alarms on every
  set (0.8% with novelty), where the plain model gave 74% on ECML and 17% on ModSec-WP.
- **Novelty catches attacks the attack model cannot see.** At each set's own threshold, CSIC
  rises from 0.268 to 0.610 and SR-BH from 0.171 to 0.354: many of their attacks are values
  that are wrong for the parameter rather than injection payloads.
- **Costs.** (1) The swap control fails: a harmless value that is new to its parameter is
  flagged, by design. Real held-out normal traffic stays under 1%, but a site whose parameter
  starts receiving a new kind of value will see alarms until the profile is updated.
  (2) Large or varied sites need a long learning period: 1,000 requests leave ATRDF and SR-BH
  at 13–16% false alarms. (3) Sites with no normal traffic to learn from (the 30-day logs) get
  no profile.
- The global threshold, set on validation at 1%, lands at 0.01–0.8% on the other sets, so it is
  conservative; detection could be traded back by lowering it.

## Phase 6c: more varied normal traffic (idea 2)

Run: 2026-12-08, same leave-one-dataset-out protocol as phase 6b, injected data only (weight
0), every model with the extra values below at weight 1. Numbers from
`data/processed/{lodo,lodo-sites,lodo-hard,lodo-both}/manifest.json` and
`evaluation/lodo-hard-held`.

### Extra normal values

- **More sites** (`scripts/extra_normal_values.py`): the 536 open-appsec site files phase 2 left
  out (`convert_openappsec_legit.py --rest`, at most 500 requests per site; 258,210 requests).
  One value per shape and location, at most 20,000 per location: 125,155 values.
- **Hard harmless values** (`scripts/hard_benign.py`): 27,633 generated values of 12 kinds
  (tokens and JWTs, passwords with symbols, names like O'Brien and AT&T, reviews with
  punctuation and emoji, searches with quotes and plain SQL words, math, Windows paths, nested
  encoded URLs, JSON, Markdown and CSS, contact details, analytics cookies). A sample was read by
  hand.
- Both sets drop any value that occurs in a test set or has the shape of an attack payload.

### Results

Selection (mean detection at 1% false alarms on the left-out select parts, best setting):

| Training adds | Best setting | Mean detection | ECML / CSIC / ATRDF |
|---|---|---|---|
| nothing (phase 6b) | combo a=1e-6 b1 | 0.548 | 0.849 / 0.253 / 0.543 |
| more sites | combo a=1e-5 b0 | 0.523 | 0.827 / 0.270 / 0.473 |
| **hard values** | combo a=1e-5 b1 | **0.568** | 0.871 / 0.263 / 0.569 |
| both | combo a=1e-5 b1 | 0.552 | 0.855 / 0.238 / 0.563 |

Same setting (combo a=1e-5 b1), left-out test parts: without / with hard values ECML 0.834 /
0.861, CSIC 0.261 / 0.279, ATRDF 0.529 / 0.561. The boosted model alone gains most (ECML
0.692 → 0.771 for b0).

Never-trained sets, final model with hard values (`models/lodo-hard`) against phase 6b's
combination (`models/lodo`): ModSec-WP 0.953 vs 0.959, SR-BH 0.141 vs 0.170 †, 30-day logs
0.568 vs 0.572. At the validation threshold ModSec-WP false alarms stay at 18%.

### Findings

- **More sites do not help** and lower ATRDF detection. The extra values are mostly site ids,
  tokens and tracking strings, which the base data already covers.
- **Hard values help a little on the rotated sets** (+2 to +3 points on all three test parts)
  but not on the never-trained sets (SR-BH −3, others level). Not a clear win, so not adopted.
- **Threshold transfer does not improve.** Moving one threshold across datasets still gives
  ECML false alarms above 90% for the combinations. Varied normal data is not enough: ECML's
  normal traffic is random strings full of symbols, unlike any real site's. A threshold or
  profile per site (idea 3) is the remaining lever.
- Memory: these runs peaked at 6.3 GB of the 7 GB machine; bigger extra sets need streaming.

## Phase 6b: choosing models on datasets they never saw (leave one dataset out)

Run: 2026-12-08. Tuning on the injected validation split rewards fitting our own injection
setup (phase 6 M2 showed this), so models are now chosen by how they do on real datasets they
were not trained on. Numbers from `data/processed/lodo/manifest.json` and
`data/processed/evaluation/{phase7,phase6-m1,lodo-w0,lodo-w1}-testparts` and `lodo-w{0,1}-held`.

### Setup

- `scripts/slice_sets.py` splits ECML, CSIC and ATRDF into train / select / test parts
  (60 / 20 / 20, seeded). Normal requests by id; attack requests by the payload group of their
  attack value, so near-copies stay in one part. Exact values and payload groups do not cross
  parts (common normal values such as page paths are kept).
- Value labels: ECML from its attack spans. CSIC and ATRDF only label requests, so the attack
  value is the one value never seen in that set's normal traffic (same field, digits as 0;
  free-form fields such as session ids excluded), and only if it carries injection
  characters. Distinct attack values in the train parts: ECML 6,645, CSIC 470, ATRDF 8,208.
  - The first run had no injection-character rule. CSIC's labels were then mostly page probes
    (`/tienda1/publico/x.bak`), the model learned that CSIC's own pages are suspicious, and at
    one threshold it flagged every CSIC normal request. Fixed and rerun; only the rerun is
    reported.
- `scripts/lodo.py`: three folds, each leaving one of the three sets out. Settings: linear
  model (alpha 1e-6, 1e-5), boosted hand-feature model (the phase 6 M1 and M2 settings), the
  average of one linear and one boosted score ("combination"), and the weight of the other
  two sets' train parts (0 = injected data only, 1, 3). Chosen by mean detection at 1% false
  alarms on the left-out set's select part, swap gap required to pass. The chosen setting's
  fold models are then scored once on the left-out test part.
- ModSec-WP, the 30-day logs and SR-BH are never trained on.

### Choice

Chosen: **combination of linear (alpha 1e-6) and boosted (lr 0.1, 31 leaves, L2 1), no
outside data** (`models/lodo`). Mean select detection 0.548, against 0.451 for the phase 7
recipe and 0.460 for M1's. Every combination beats every single model. Adding the other
datasets (weight 1 or 3) never helps on the left-out set (best with outside data: 0.542).

### Datasets the model never saw (test parts, honest)

Detection at 1% false alarms (ROC AUC). Each column is the same recipe with no outside data,
so the left-out set is unseen in every case.

| Left-out set | Phase 7 recipe | M1 recipe | **Combination** |
|---|---|---|---|
| ECML | 0.750 (0.933) | 0.692 (0.951) | **0.843 (0.956)** |
| CSIC | 0.204 (0.633) | **0.284** (0.683) | 0.268 (**0.688**) |
| ATRDF | 0.401 (0.752) | 0.421 (0.792) | **0.520 (0.776)** |

On the never-trained sets (full sets, same as earlier phases):

| Set | Phase 7 + min3 | M1 | **Combination** | Combination + outside data |
|---|---|---|---|---|
| ModSec-WP (deduplicated) | 0.957 (0.988) | 0.960 (0.997) | **0.959 (0.995)** | 0.965 (0.994) |
| SR-BH 2020 † | 0.145 (0.886) | 0.181 (0.900) | **0.170 (0.908)** | 0.139 (0.915) |
| 30-day logs, non-probe (val threshold) | 0.555 | 0.567 | **0.572** | 0.567 |

† SR-BH labels are unreliable.

### Findings

- **The combination generalizes best**: +9 points on ECML, +6 on CSIC and +12 on ATRDF over
  the phase 7 recipe on data it never saw, and level or slightly better on the three
  never-trained sets. The linear model catches what the hand features miss (ECML LDAP and
  XPath) and the reverse (ATRDF RCE and log forging, CSIC injection-like attacks).
- **Training on other datasets does not help a new dataset.** Training on a dataset's own
  traffic helps that dataset a lot: with outside data, the test parts of the seen sets reach
  ECML 0.947, CSIC 0.337, ATRDF 0.566, and ECML false alarms at the validation threshold drop
  to 0.7%. A model gets better at a site by seeing that site's normal traffic, not other sites'.
- **The single threshold still does not carry over** for any model that uses the hand
  features. At the threshold set on injected validation, false alarms with the combination
  are ECML 75%, ModSec-WP 18%, SR-BH 10%; phase 7 gets 7%, 0.7% and 2.8%. (An earlier message
  said outside data fixed this; that came from the CSIC label flaw and does not hold.)
- Next steps that follow: per-site calibration or a per-parameter normal profile (learned
  from each site's own traffic, which the finding above supports), and more varied normal
  values (idea 2) to make the hand features less touchy about odd but harmless strings.

## Phase 6: gradient boosting on hand features

Run: 2026-12-07, on the phase 7 training data (same values, sampling and seed), all scored with
`--min-length 3`. Numbers from `data/processed/evaluation/phase6-*-min3/manifest.json` and
`data/processed/models/phase6-*/manifest.json`. Each test set was scored once per model.

### What was built

- `scripts/hand_features.py`: 78 numbers per value on the normalized text: lengths, decode
  passes, location, counts of 30 attack characters and 14 multi-character marks (`--`, `/*`,
  `../`, `${`, ...), control characters, character class shares, entropy, longest symbol run,
  token counts, shape flags (digits, hex, base64, UUID, email, date, URL, path, words) and
  six short keyword families (SQL, HTML/JS, shell, file paths, JNDI/template, LDAP/XPath).
- `scripts/train_boost.py`: HistGradientBoosting, 8-setting grid (learning rate 0.05/0.1, 31/127
  leaves, L2 0/1), early stopping on 10% of training, chosen on validation by detection at 0.1%
  false alarms.
  - **M1** (`models/phase6-m1`): hand features only. Chosen: lr 0.05, 31 leaves, L2 0.
  - **M2** (`models/phase6-m2`): hand features + phase 7 linear score (5-fold out of fold on
    training). Chosen: lr 0.1, 31 leaves, L2 1.
  - **M1 + path** (`models/phase6-m1-path`): M1 trained on `injected-path`, where SQLi and XSS go
    to the path with weight 0.3 instead of 0.1 (path attacks 2,984 → 5,430 in train). Validated
    and tested on the usual injected splits.
- `evaluate.py` loads boosted models and reports detection at 0.1% false alarms on the injected
  splits. `inject.py`, `train_baseline.py` and `evaluate.py` take `--name`/`--injected` options;
  defaults are unchanged.

### Summary

Detection at 1% false alarms (ROC AUC), threshold set on each set's own normal requests.

| Test set | Phase 7 + min3 | **M1** | M2 | M1 + path |
|---|---|---|---|---|
| Injected validation | 0.986 (0.999) | **0.991 (0.999)** | 0.997 (1.000) | 0.989 (0.999) |
| Injected validation, at 0.1% FA | 0.979 | **0.982** | 0.992 | 0.981 |
| Injected test | 0.981 (0.998) | **0.988 (0.999)** | 0.994 (0.999) | 0.990 (0.998) |
| Injected test, at 0.1% FA | 0.960 | **0.942** | 0.985 | 0.941 |
| Swap gap, test (limit 2 points) | 0.23 | **1.40** | **5.65 (fail)** | 1.07 |
| ModSec-WP (deduplicated) | 0.957 (0.988) | **0.960 (0.997)** | 0.939 (0.986) | 0.960 (0.993) |
| ECML/PKDD 2007 | 0.753 (0.939) | **0.676 (0.947)** | 0.733 (0.930) | 0.620 (0.939) |
| ATRDF (train files) | 0.414 (0.772) | **0.554 (0.797)** | 0.401 (0.814) | 0.599 (0.804) |
| SR-BH 2020 † | 0.145 (0.886) | **0.181 (0.900)** | 0.116 (0.899) | 0.106 (0.907) |
| CSIC 2010 | 0.184 (0.630) | **0.284 (0.736)** | 0.227 (0.614) | 0.249 (0.693) |
| CSIC, injection-like attacks | 0.598 (0.877) | **0.842 (0.976)** | 0.740 (0.871) | 0.755 (0.957) |
| 30-day logs, non-probe (val threshold) | 0.555 | **0.567** | 0.589 | 0.558 |

† SR-BH labels are unreliable; read SR-BH numbers as rough.

### Findings

- **M1 is the best model on outside traffic by the main metric**: CSIC +10 points (injection-like
  attacks +24), ATRDF +14, SR-BH +4, ModSec-WP and 30-day logs level. It wins on validation at
  both 1% and 0.1% false alarms, so it meets the phase 6 "done when".
  - ATRDF gains: RCE 0.74 → 1.00, SQLi 0.71 → 0.86, log forging 0.00 → 0.65 (control characters
    are now a feature), Log4j 0.01 → 0.11. Cookie injection stays at 0.01.
  - 30-day logs: path traversal 0.04 → 0.76.
  - ModSec-WP RCE 0.50 → 0.60.
- **M1 loses ECML** (0.753 → 0.676): LDAP injection 0.71 → 0.24 and XPath 0.91 → 0.68. ECML's
  normal traffic is random strings full of `\`, quotes and brackets, which the hand features
  read as attack-like. SR-BH code injection also drops (0.64 → 0.11).
- **M1's threshold does not travel.** With the threshold picked on validation, false alarms are
  ECML 55.5% (phase 7: 7.0%), ModSec-WP 17.8% (0.7%), SR-BH 12.0% (2.8%); CSIC 0.1% and ATRDF 0%.
  The main metric resets the threshold per set, so it hides this. A deployed model has one
  threshold, so M1 would need a threshold per site or a calibration step.
- **M1 at 0.1% false alarms on the test split** is below phase 7 (0.942 vs 0.960), though above
  it on validation. The gain at very low false-alarm rates is not settled.
- **M2 is rejected.** It is best on the injected splits but fails the swap gap on test (5.65
  points; body-form swaps 33%) and is worse than phase 7 outside. It learned the injection
  setup through the stacked linear score, which is the overfitting the swap control exists to
  catch.
- **The path variant does not help.** SR-BH SQLi gets worse (M1 0.20 → 0.11), so SR-BH's SQLi gap is
  not about where the payload sits in training. ATRDF improves (0.554 → 0.599), but ECML, CSIC and
  30-day path traversal drop. Not adopted.
- The character CNN was not tried (needs PyTorch).

### Run cost (user's machine)

Training: M1 5 min (1.0 GB peak), M2 4 min (2.3 GB). Evaluation: 6–11 min per model (0.9–1.1 GB).
Path variant: data 3.5 min, training 4 min, evaluation 5 min.

## Phase 7: more attack data, and short values left out of scoring

Run: 2026-12-06. Same model as phase 5 (character 1–5 grams, SGD logistic regression, alpha 1e-6
chosen on validation), retrained on more attack data. Numbers from
`data/processed/evaluation/{baseline,baseline-min3,phase7,phase7-min3}/manifest.json`.

### What changed

- **New attack data:** SecLists `Fuzzing/` (commit c2920da8) and PayloadsAllTheThings `Intruder/`
  files plus its CRLF list and Log4Shell JNDI strings (commit b3b51d72), both MIT, in
  `data/raw/seclists-p7` and `data/raw/payloadsallthethings-p7`. `scripts/convert_payload_lists.py`
  maps each file to an attack type. Four files were dropped after hand review (Web-files,
  php-filter-iconv, SQL-Injection, XSS-With-Context). 61,793 payloads, 40,379 of them new:
  path traversal 41k, XSS 13k, SQLi 3k, command injection 2.9k, CRLF 17, Log4j 10. Commix command
  injection variants are grouped (`meta.group`) so near-copies stay in one split.
- **Injection:** cookie and header each get 8% of injected attacks (was 5%); CRLF is allowed in
  cookies.
- **Short-value rule (`evaluate.py --min-length 3`):** values shorter than 3 characters are left
  out of a request's score. A one-character value has a single feature, so its score is the full
  weight of that character. ECML's normal traffic often sends a lone `)`, `<`, `>`, `%` or `'`
  as a parameter value, and the phase 7 model scores a lone `)` at about 12. That set ECML's 1%
  threshold (4.91) and caused most of ECML's drop. Only 99 training payloads are 3 characters or
  shorter. Trying to teach the model short benign values instead (swap values such as `)`, `)(`,
  `()`, `*`) fixed `)` but broke LDAP and code injection, and was reverted.

### Summary

Detection at 1% false alarms (ROC AUC).

| Test set | Phase 5 | Phase 5 + min3 | Phase 7 | **Phase 7 + min3** |
|---|---|---|---|---|
| Injected validation* | 0.991 (0.999) | 0.955 (0.994) | 0.986 (0.999) | **0.986 (0.999)** |
| Injected test* | 0.988 (0.998) | 0.948 (0.992) | 0.980 (0.998) | **0.980 (0.998)** |
| ModSec-WP (deduplicated) | 0.961 (0.987) | 0.962 (0.987) | 0.957 (0.987) | **0.957 (0.988)** |
| ECML/PKDD 2007 | 0.610 (0.939) | 0.761 (0.946) | 0.424 (0.930) | **0.753 (0.939)** |
| ATRDF (train files) | 0.394 (0.807) | 0.394 (0.808) | 0.415 (0.766) | **0.415 (0.772)** |
| SR-BH 2020 † | 0.185 (0.771) | 0.185 (0.877) | 0.145 (0.747) | **0.145 (0.886)** |
| CSIC 2010 | 0.164 (0.624) | 0.164 (0.620) | 0.184 (0.632) | **0.184 (0.630)** |
| CSIC, injection-like attacks | 0.579 (0.844) | 0.579 (0.844) | 0.598 (0.881) | **0.598 (0.877)** |
| 30-day logs, non-probe (val threshold) | 0.401 | 0.401 | 0.556 | **0.555** |

\* The phase 5 column was scored on the phase 5 injected splits; the other three on the phase 7
splits, which add attack types phase 5 never trained on (open redirect 0.10, SSTI 0.45 for phase 5
+ min3). Only phase 7 vs phase 7 + min3 is a like-for-like comparison here, and there the rule
changes nothing to 4 decimals.

† SR-BH labels are unreliable (see below); read SR-BH numbers as rough.

Swap gap on injected test: 0.23 points for phase 7 + min3 (limit 2). Validation swap gap 0.75 points.
Pass.

### Why phase 7 + min3 is the main model

- With the short-value rule, phase 5 and phase 7 are level on ECML (0.761 vs 0.753) and ModSec-WP.
- Phase 7 is clearly better on command injection: 30-day logs 0.28 → 0.73, ATRDF RCE 0.47 → 0.74,
  SR-BH OS command injection 0.48 → 0.56, ECML cmdi 0.58 → 0.56 (level).
- Phase 7 is better on the 30-day logs (0.40 → 0.56), CSIC (0.164 → 0.184) and ATRDF (0.394 → 0.415).
- Phase 7 is worse on SR-BH (0.185 → 0.145; code injection 0.81 → 0.64, SQLi 0.16 → 0.10), the
  set whose labels we trust least.

### Short-value rule: what it costs

- ECML: 90 of 15,110 attacks were caught only through a 1–2 character value (`%`, `)`, `<`, `>`,
  `'`). Net effect is still +33 points at 1% false alarms. At the validation threshold, ECML false
  alarms drop from 10.4% to 7.0%.
- SR-BH: a few hundred attacks whose only flagged value is a lone `'`, `(` or `)` path piece; the
  1% detection does not move, and ROC AUC rises from 0.75 to 0.89.
- A lone quote probe (`'`) is no longer flagged by the model. That is a known limit, and simple to
  cover with a rule outside the model if needed.

### Still missed after phase 7

- ATRDF cookie injection 0.00, Log4j 0.01, log forging 0.00: the new lists hold only 17 CRLF and 10
  Log4j payloads.
- Request-level attacks (SR-BH verb tampering, smuggling, scanning; ModSec-WP brute force) remain
  out of scope for a value model.
- SR-BH SQLi: most SR-BH attacks sit in URL path segments, where the model scores obvious SQLi below
  0. Our injection puts SQLi in the path only about 10% of the time. Worth addressing in phase 6.

### SR-BH labels (X-WAD check)

50 SR-BH rows that X-WAD relabeled were checked by hand:
- Of 25 that X-WAD marks normal, most are clear attacks (`/etc/passwd`, `UNION SELECT`,
  `sleep(15)`, ShellShock).
- Of 25 that SR-BH marks normal, many are also attacks (SSI, `;cat /etc/passwd;`, open redirects);
  the rest are plain .js and .css requests.

Neither label set is reliable, so SR-BH numbers (either version) need a caveat in the write-up.

## Phase 5: baseline on the full test suite

Model: character 1–5 gram hashing + SGD logistic regression (phase 4 baseline), retrained after the
phase 5 overlap check. A request's score is the highest score among its values. **Main metric:
detection at 1% request-level false alarms**, with the threshold set on each set's own normal
requests. "Val threshold" is the threshold chosen on the injected validation split (0.574), applied
unchanged to show how the false-alarm rate moves on new traffic.

Run: 2026-12-01, alpha 1e-6 (chosen on validation). Numbers from
`data/processed/evaluation/baseline/manifest.json`.

### Summary (phase 5)

| Test set | Requests (normal / attack) | Detection at 1% FA | ROC AUC | At val threshold: FA / detection |
|---|---|---|---|---|
| Injected validation | 35,115 / 5,600 | 0.991 | 0.999 | 0.6% / 0.991 |
| Injected test | 27,461 / 5,595 | 0.987 (own threshold) | 0.998 | 1.2% / 0.988 |
| ModSec-WP (deduplicated) | 1,148 / 15,444 | **0.961** | 0.987 | 0.5% / 0.949 |
| ECML/PKDD 2007 | 35,006 / 15,110 | 0.610 | 0.939 | 5.0% / 0.855 |
| ATRDF (train files) | 391,747 / 67,302 | 0.394 | 0.807 | 0.0% / 0.353 |
| SR-BH 2020 | 525,195 / 382,620 | 0.185 | 0.771 | 2.4% / 0.353 |
| CSIC 2010 | 72,000 / 25,065 | 0.164 | 0.624 | 0.0% / 0.164 |
| 30-day ModSec logs (attacks only) | 0 / 58,184 | n/a | n/a | – / 0.401 (non-probe) |

Swap gap (false alarms on swap requests minus untouched normal requests): 0.06 points on
validation, 0.38 on test. Both pass (limit 2 points). Validation and test are slightly lower than in
phase 4 (0.995 / 0.993) because the wider overlap check removed more training data (2,632 ids
instead of 1,102).

### What the model catches and what it misses

The model is strong when the attack is a classic injection payload in a parameter value, and close
to blind when the attack has no attack characters or sits in a part of the request it was never
trained on.

Caught well (≥ 0.8):
- ModSec-WP SQLi 0.98, XSS 0.98, file inclusion 0.95.
- ATRDF directory traversal 1.00.
- SR-BH path traversal 0.87, code injection 0.81.
- 30-day logs: XSS 0.79 at the val threshold.

Partly caught (0.4–0.8):
- SQLi: ATRDF 0.74, ECML 0.67, 30-day logs 0.58.
- Command injection / RCE: ModSec-WP 0.48, ATRDF 0.47, SR-BH 0.47, ECML 0.51.
- XSS: ATRDF 0.50.

Missed (< 0.2):
- **Attacks with no injection characters:** CSIC (only 6,660 of 25,065 attacks contain them;
  on those, detection is 0.58, AUC 0.84), ModSec-WP brute-force logins (0.00).
- **Request-level attacks a value model cannot see:** SR-BH verb tampering, request smuggling,
  protocol manipulation, faked source data, scanning (all ≈ 0).
- **Attack types thin or absent in training:** ATRDF cookie injection 0.00, Log4j 0.01, log forging
  0.02; SR-BH response splitting 0.001.
- **File probing:** 30-day logs, 48,212 requests flagged only by CRS rule 930130 (plain paths like
  `/.env`): 0.001. Expected, since these paths look benign character by character.

### Per test set

**ModSec-WP.** The 9,105 normal transactions hold only 1,148 distinct requests, so the main number
is after removing duplicates. Without deduplication: 0.943 (AUC 0.978). Brute-force logins (1,887
after deduplication) are reported apart; at the main threshold none are caught, as expected.

**ECML/PKDD 2007.** Value-level AUC 0.966. Of the detected attacks whose attack span is in a scored
value, the highest-scoring value is the attack value in 9,102 of 9,200. The 1% threshold (3.61) is
set by a tail of random-string values in ECML's normal requests; at the val threshold the model
catches 85.5% with 5% false alarms. 710 attacks have no scored value at their span (detection 0.01).

**ATRDF.** Normal traffic is clean and scores low (1% threshold −1.25; 0 false alarms at the val
threshold). The low overall number comes from three attack types the model does not know (cookie
injection, Log4j, log forging), which are 41% of ATRDF's attacks.

**SR-BH 2020.** The 1% threshold is high (1.91), so some normal requests score like attacks. SQLi, the
largest class (250,311), is caught only 16% of the time, far below other sets; with the val
threshold detection is 0.35 at 2.4% false alarms. With X-WAD labels it gets worse (0.019, AUC 0.72):
the 1% threshold jumps to 8.98, meaning the top 1% of X-WAD "normal" requests score like strong
attacks. That suggests many of X-WAD's attack→normal flips are real attacks, or SR-BH labels are
noisy in both versions. Worth a look before trusting either SR-BH number.

**CSIC 2010.** Same picture as phase 4 (0.164 vs 0.185). On injection-like attacks only: 0.579
(AUC 0.844). Scoring only CSIC's test files changes nothing (0.164).

**30-day ModSecurity logs.** No normal traffic and no ground truth, so only detection at the val
threshold. Non-probe attacks: 0.401. Agreement with the values CRS flagged: for `ARGS` matches the
flagged value scores above threshold 9,608 times and below 4,360 times (69%); file-path matches
(`REQUEST_FILENAME`) almost never (51 of 49,016).

### CSIC-normal check

Retrained with CSIC's `normalTrafficTraining.txt` values added as normal (74,717 distinct values),
scored on CSIC's test files only:

| Model | Detection at 1% FA | ROC AUC | Injection-like only: detection / AUC |
|---|---|---|---|
| Baseline | 0.164 | 0.624 | 0.579 / 0.844 |
| + CSIC normal traffic | 0.185 | 0.605 | 0.607 / 0.816 |

Seeing CSIC's normal traffic gains 2–3 points at 1% false alarms but lowers AUC. **The CSIC gap is
not about unfamiliar normal traffic; it is about attacks the model cannot see as attacks.** Adding
CSIC normal traffic is not worth it.

### Implications for phase 6 and 7

1. More and broader attack data (phase 7) is the clearest lever: command injection, CRLF/log forging,
   Log4j-style JNDI strings and cookie attacks are thin in training.
2. Header and cookie values need attack injections that match real attacks (ATRDF cookie injection,
   Log4j in headers).
3. Request-level attacks (verb tampering, smuggling, scanning, brute force) are out of scope for a
   value model and should be listed as such in the write-up.
4. SR-BH labels need a check before its numbers are reported.

### Data notes

- Overlap check (training vs all six test sets) excluded 2,632 ids: 1,196 attack values and 1,436
  open-appsec normal requests. 1,126 of the attack values also appear in ModSec-WP.
- Artifact probe: mechanics AUC 0.499 (pass); with length 0.874, unchanged from phase 3. The length
  check shows no length shortcut in the model (swap values ≤ 1% above threshold in every bucket).
- Run times on the user's machine: data steps 4 min (1.2 GB peak), training 1.5 min (2.0 GB),
  evaluation 7 min (1.1 GB).
