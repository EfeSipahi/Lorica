# Flow + HTTP integration on CIC-IDS2017

Evaluation of the YIGIT network-flow specialists fused with the EFE HTTP value
model (`baseline-v6`) on the paired 2017 captures.

> **Update:** Tuesday (FTP/SSH brute force) and Wednesday (DoS) are now included
> as flow-only days built from the official labelled CSVs. They change the
> verdicts for brute force and DoS; see "Tuesday and Wednesday" and "Revised
> verdicts" at the end. Monday/Thursday/Friday contain only flows that carried
> HTTP, which is a meaningful selection effect for botnet and portscan.

- Flow side: five saved artifacts, scored per flow, ensemble probability =
  `max(p_i)`, ensemble alarm = union of each model's own threshold alarm.
- Flow thresholds: the saved 2018 best-F1 threshold (`val-f1`). The 2018 1% FPR
  thresholds were also measured; they are worse on 2017 benign traffic and are
  shown in the comparison section.
- Text side: EFE `baseline-v6`, header option C, margin threshold `1.2164`.
  A request alarms when `margin > 1.2164`.
- Fusion: noisy-OR of `p_flow` and a calibrated `p_text`, plus an uncalibrated
  OR-of-alarms view.
- Calibration: isotonic on the text margin. Only HTTP-layer labels are used
  (`Web Attack*` positive, `BENIGN` negative). DDoS/DoS/botnet requests are
  excluded: CIC marks every request inside those flows as attack, which would
  teach the HTTP model that normal traffic is malicious.
  - Thursday: 5-fold grouped cross-fit inside the day (by flow).
  - Friday: calibrated on Thursday + Monday.
  - Monday: calibrated on Thursday + Friday.

## Artifacts

| Type | Artifact | Threshold | Pos | Neg |
|---|---|---:|---:|---:|
| DDoS | `ddos-dtree-dedup-pos1374` | 0.9991 | 1,374 | 4,122 |
| DoS | `dos-rf-dedup-pos18396` | 0.7333 | 18,396 | 55,188 |
| Brute force | `brute_force-gb-dedup-pos942` | 1.0000 | 942 | 2,826 |
| Botnet | `botnet-histgb-dedup-pos1431` | 0.5000 | 1,431 | 4,293 |
| Infiltration | `infiltration-histgb-dedup-pos147` | 0.3279 | 147 | 441 |

Located under `runs/20261212-integration-scorers/`.

## Monday (25,265 flows, all benign)

| Arm | FPR | Alarms |
|---|---:|---:|
| All five, union | **15.29%** | 3,862 |
| All five except DoS RF | **0.00%** | 0 |
| DoS RF alone | 15.29% | 3,862 |
| Text, fixed margin | 0.60% | 152 |
| Fusion, five + text | 15.80% | 3,993 |
| Fusion, four + text | **0.60%** | 152 |

Every flow false alarm comes from DoS RF. The other four models have zero
alarms on 25,265 benign flows.

## Thursday (21,435 flows: 189 web attacks, 81 portscan, 21,165 benign)

| Arm | FPR | Attack recall | F1 |
|---|---:|---:|---:|
| Flow, all five, union | 9.25% | 13.33% | 0.032 |
| Flow, four (no DoS RF) | 0.04% | 0.00% | 0.000 |
| Text, fixed margin | 0.71% | 52.22% | 0.496 |
| Fusion OR, five + text | 9.86% | 53.33% | 0.115 |
| Fusion OR, four + text | **0.75%** | **52.22%** | **0.496** |
| Fusion, calibrated, best-F1 | 9.85% | 66.7% | 0.142 |

Text detection by label (fixed margin, 0.71% benign FPR):

| Label | Flows | Text alarms | Rate |
|---|---:|---:|---:|
| Web Attack - Brute Force | 72 | 72 | 100.00% |
| Web Attack - XSS | 18 | 18 | 100.00% |
| Web Attack - SQL Injection | 13 | 11 | 84.62% |
| Web Attack - Brute Force - Attempted | 78 | 37 | 47.44% |
| Web Attack - XSS - Attempted | 4 | 2 | 50.00% |
| Web Attack - SQL Injection - Attempted | 4 | 1 | 25.00% |
| Infiltration - Portscan | 81 | 0 | 0.00% |

Web-attack recall is **74.6% (141/189)**. Portscan is invisible to the HTTP
model because portscan flows carry no HTTP requests, and the flow specialists
do not fire on them.

## Friday (67,696 flows: 45,549 attacks)

| Arm | FPR | Attack recall | F1 |
|---|---:|---:|---:|
| Flow, all five, union | 12.94% | 98.38% | 0.961 |
| Flow, four (no DoS RF) | 0.00% | 98.38% | 0.992 |
| Text, fixed margin | 0.76% | 0.04% | 0.001 |
| Fusion OR, five + text | 13.61% | 98.42% | 0.960 |
| Fusion OR, four + text | **0.76%** | **98.42%** | **0.990** |
| Fusion, calibrated, best-F1 | 11.90% | 98.4% | 0.964 |

Per attack type (four-model flow + text):

| Label | Flows | Alarms | Rate |
|---|---:|---:|---:|
| DDoS | 44,724 | 44,724 | 100.00% |
| Portscan | 103 | 56 | 54.37% |
| Botnet | 722 | 48 | 6.65% |
| BENIGN | 22,147 | 169 | 0.76% |

Text is correctly silent on Friday: these attacks are network-layer, and the
0.04% text recall is noise at its 0.76% operating FPR.

## The DoS RF problem

DoS RF is the only model that transports badly to 2017 benign traffic:

| Day | Benign flows | DoS RF false alarms | FPR |
|---|---:|---:|---:|
| Monday | 25,265 | 3,862 | 15.29% |
| Thursday | 21,165 | 1,950 | 9.21% |
| Friday | 22,147 | 2,865 | 12.94% |

Its 2018 best-F1 threshold is 0.7333; the 2018 1% FPR threshold (0.0051) is
worse still, alarming 53.68% of Monday benign flows. Because the ensemble alarm
is a union, DoS RF alone sets the system FPR. Removing it leaves the other four
models at 0.00-0.04% benign FPR.

## Calibrated fusion does not help

The isotonic probability is worse than the native margin for this dataset:

| Day | Text fixed margin | Text calibrated @0.5 |
|---|---|---|
| Thursday | FPR 0.71%, recall 52.2% | FPR 10.54%, recall 67.8% |
| Friday | FPR 0.76%, recall 0.04% | FPR 2.21%, recall 0.00% |
| Monday | FPR 0.60% | FPR 18.4% (fused) |

Two causes:

1. The EFE threshold `1.2164` is already a 1% false-alarm operating point
   against web-style traffic. Re-fitting a probability on a few thousand CIC
   web requests moves that point.
2. The calibrated probability is used by noisy-OR, which cannot lower a flow
   score, only raise it. With an over-eager calibration it adds false alarms
   without adding true detections.

The OR-of-alarms view is the reliable one.

## Conclusions

1. **The integration works.** Flow and text artifacts load through the same
   interfaces and score the paired PCAP data end to end.
2. **Text is the only effective detector for web attacks.** 74.6% of web
   attacks at 0.71% benign FPR, including 100% of brute force and XSS.
3. **DoS RF must be dropped or recalibrated.** It contributes zero detections
   on these days and 9-15% benign FPR.
4. **The four-model flow ensemble is clean and strong.** 0.00% benign FPR on
   Monday and Friday, 98.4% attack recall on Friday (DDoS 100%).
5. **Fusion with text adds web detection without meaningful FPR cost** once DoS
   RF is removed: Thursday 52.2% recall at 0.75% FPR; Friday 98.4% at 0.76%.
6. **Remaining holes:** botnet (6.7% on Friday), portscan (54%), and
   infiltration portscan (0%).
7. **Calibrated noisy-OR is not justified yet.** Use the native EFE margin and
   an OR rule until a calibration set exists that matches the EFE validation
   distribution.

## Tuesday and Wednesday (flow-only, full day)

These two days have no HTTP path worth modelling (FTP/SSH brute force is not
HTTP; the text model is not a DoS detector), so they are built from the official
labelled CSVs with every flow, not the HTTP subset. They finally give the brute
force and DoS models their own positives.

### Tuesday, 2017-07-04: 296,842 flows, 6,972 attacks (FTP/SSH-Patator)

| Model | AUC | Threshold | Recall @thr | Precision | FPR | Recall @1% FPR |
|---|---:|---:|---:|---:|---:|---:|
| Brute GB | **0.9518** | **1.0000** | **0.0%** | 0.0% | 0.00% | **42.0%** |
| DoS RF | 0.9234 | 0.7333 | 0.0% | 0.0% | 0.90% | 0.0% |
| DDoS DTree | 0.4998 | 0.9991 | 0.0% | 0.0% | 0.04% | 0.0% |
| Infiltration HistGB | 0.6163 | 0.3279 | 0.0% | 0.0% | 0.00% | 0.5% |

Brute force is not a ranking failure: AUC 0.952 and 42% recall at 1% FPR. The
stored threshold of exactly 1.0 is the reason it alarms nothing. That threshold
is the 2018 validation best-F1 value and does not transport.

### Wednesday, 2017-07-05: 459,363 flows, 177,067 attacks (DoS)

| Model | AUC | Threshold | Recall @thr | Precision | FPR | Recall @1% FPR |
|---|---:|---:|---:|---:|---:|---:|
| DoS RF | **0.9457** | 0.7333 | **41.5%** | **96.7%** | **0.90%** | **42.4%** |
| DDoS DTree | 0.5028 | 0.9991 | 0.6% | 86.3% | 0.06% | 0.6% |
| Infiltration HistGB | 0.7790 | 0.3279 | 0.0% | 0.0% | 0.00% | 3.0% |
| Brute GB | 0.6687 | 1.0000 | 0.0% | 0.0% | 0.00% | 0.0% |

Per DoS type at the stored threshold:

| Label | Flows | Alarms | Recall |
|---|---:|---:|---:|
| DoS Slowloris | 3,592 | 3,164 | 88.08% |
| DoS Slowhttptest | 1,730 | 1,485 | 85.84% |
| DoS GoldenEye | 7,567 | 4,926 | 65.10% |
| DoS Hulk | 158,449 | 64,346 | 40.61% |
| DoS Slowhttptest - Attempted | 3,361 | 553 | 16.45% |
| DoS Slowloris - Attempted | 1,705 | 70 | 4.11% |
| DoS Hulk - Attempted | 575 | 2 | 0.35% |

Union on Wednesday: precision 0.961, recall 0.421, F1 0.586, benign FPR 1.07%.
DoS RF is a real detector at a usable operating point.

## Why the HTTP subset changes the picture

Monday/Thursday/Friday contain only flows that carried HTTP, because the build
joins Zeek HTTP to the labelled CSV. That is correct for fusion, but it is not
the full-day population the flow specialists were trained for.

| Model | Recall @1% FPR, full CSV day | Recall @1% FPR, HTTP subset |
|---|---:|---:|
| Botnet HistGB | **61.8%** | 7.5% (722 flows) |
| Infiltration HistGB | **89.4%** | 6.2% (81 flows) |
| DoS RF benign FPR | **0.90%** (Wed) | 15.29% (Mon) |

The HTTP subsets are small and unrepresentative: 722 botnet flows with HTTP out
of 830, and 81 portscan flows with HTTP out of 4,738. An HTTP model detects
web attacks on those flows, but the flow specialists are being judged on a
traffic mix they do not see in training.

## Revised verdicts after full coverage

| Model | Earlier verdict | Revised verdict |
|---|---|---|
| DDoS DTree | Works | **Works** (unchanged) |
| DoS RF | Unusable | **Works on DoS: 42% recall at 0.9% FPR, precision 0.97.** Its Monday false-alarm rate is an HTTP-subset effect, not a broken model. |
| Brute GB | Untested, silent | **Works in ranking (AUC 0.952); the 1.0 threshold is the only reason it detects nothing.** At 1% FPR it recovers 42%. |
| Botnet HistGB | Ranking failure | **Works on full traffic (61.8% at 1% FPR); weak on the HTTP subset (7.5%).** |
| Infiltration HistGB | Weak | **Works on full traffic (89.4%); weak on the 81 HTTP portscan flows.** |
| Text | Works for web | **Works for web** (unchanged) |

The calibration layer is still a liability: isotopic fits from 2018 validation
collapse 2017 scores (botnet 0.956 to 0.772 on full CSV, 0.949 to 0.522 on the
HTTP subset). Thresholds and calibrators should be re-derived on full-day
benign traffic at the target FPR, not reused from 2018 best-F1.

## Reproduce

```powershell
$models = @(
  'runs\20261212-integration-scorers\ddos-dtree-dedup-pos1374\model.joblib',
  'runs\20261212-integration-scorers\dos-rf-dedup-pos18396\model.joblib',
  'runs\20261212-integration-scorers\brute_force-gb-dedup-pos942\model.joblib',
  'runs\20261212-integration-scorers\botnet-histgb-dedup-pos1431\model.joblib',
  'runs\20261212-integration-scorers\infiltration-histgb-dedup-pos147\model.joblib'
)
.venv\Scripts\python.exe scripts\run_fusion_eval.py `
  --pair-dir data\processed\fusion\cic-ids-2017-thursday `
  --flow-model @models --flow-threshold-source val-f1 `
  --text-model data\processed\model\baseline-v6\model.joblib `
  --calib-self-folds 5 `
  --out reports\fusion\cic-ids-2017-thursday
```

Per-day outputs: `reports/fusion/cic-ids-2017-{monday,thursday,friday}/`.
Text margins are cached in `data/processed/fusion/_text-margins/`.
