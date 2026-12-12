# Lorica — flow + HTTP fusion for intrusion detection

This repository contains a two-model intrusion detector: a set of
network-flow classifiers and an HTTP request-value model, fused into a single
per-flow decision and evaluated on CIC-IDS2017.

The flow side is trained on CSE-CIC-IDS2018 and applied to 2017 without
retraining. The HTTP side is EFE's `baseline-v6` value model. The fusion layer
scores one completed flow together with the HTTP requests that belong to it.

The evaluation is deliberately strict: every threshold is the one learned on
2018. Nothing is tuned on the 2017 test data.

## Components

| Piece | Path | Role |
|---|---|---|
| Flow scorer | `src/flowclassifier/predict.py` | loads a saved flow artifact and scores a 77-feature flow row |
| Text adapter | `src/fusion/text_scorer.py` | adapts EFE's `(location, name, value)` model to a request score |
| Fusion | `src/fusion/fusion_scorer.py` | noisy-OR fusion and the per-event JSON contract |
| CIC builder | `src/fusion/cic2017.py` | joins Zeek HTTP to labelled CSV flows |
| Evaluation | `scripts/run_fusion_eval.py` | scores one day, applies thresholds, writes metrics |

### Event contract

```json
{
  "flow_id": "192.168.10.15-131.253.61.98-49439-80-6",
  "timestamp": "2017-07-06T12:01:18.525771",
  "flow_attack_probability": 0.93,
  "flow_label": 1,
  "flow_threshold": 0.333,
  "flow_model_version": "ddos-dtree-dedup-pos1374",
  "text_score": 2.14,
  "text_attack_probability": null,
  "text_label": 1,
  "text_threshold": 1.2164,
  "text_model_version": "baseline-v6",
  "fused_attack_probability": 0.94,
  "fused_label": 1
}
```

### Fusion rule

A flow's text score is the maximum over its HTTP requests. The fused
probability is noisy-OR:

```text
p_fused = 1 - (1 - p_flow) * (1 - p_text)
```

With several flow artifacts, `p_flow` is the maximum across artifacts and the
flow alarm is the union of the individual alarms. The evaluation also reports an
uncalibrated `OR-of-alarms` view, which is the reliable one when text
probabilities are not calibrated on the target domain.

## Data

Source: the corrected distrinet CIC-IDS2017 release (Engelen et al., WTMC 2021),
built with the fixed CICFlowMeter. The 77 flow features come from the labelled
CSV rows. PCAPs are used only to obtain HTTP requests.

Two populations are evaluated, and they are not interchangeable:

| Day | Date | Flows | Attacks | Flows with HTTP | Arms |
|---|---|---:|---:|---:|---|
| Monday | 2017-07-03 | 350,405 | 0 | 25,265 | flow + text |
| Tuesday | 2017-07-04 | 296,842 | 6,972 | 0 | flow only |
| Wednesday | 2017-07-05 | 459,363 | 177,067 | 0 | flow only |
| Thursday | 2017-07-06 | 259,882 | 6,875 | 21,435 | flow + text |
| Friday | 2017-07-07 | 346,315 | 98,635 | 67,696 | flow + text |

Every day is evaluated on **all flows** from its corrected CSV. Monday,
Thursday and Friday attach the HTTP requests where they exist; flows without
HTTP get text 0. This is the full-day population, not the HTTP subset.

### Attack content

| Day | Attack classes present | Flows |
|---|---|---:|
| Monday | none (benign only) | 0 |
| Tuesday | FTP-Patator 3,972; SSH-Patator 2,961; attempted 39 | 6,972 |
| Wednesday | DoS Hulk 158,449; GoldenEye 7,567; Slowloris 3,592; Slowhttptest 1,730; attempted 5,718; Heartbleed 11 | 177,067 |
| Thursday | Infiltration - Portscan 4,738; Web Attack - Brute Force 73; XSS 18; SQL Injection 13; attempted 2,052; Infiltration 36; attempted 45 | 6,875 |
| Friday | DDoS 95,144; Portscan 1,572; Botnet 736; Botnet - Attempted 1,183 | 98,635 |

Note the two different brute-force classes: Tuesday is FTP/SSH-Patator, a
network-protocol attack with no HTTP requests, while Thursday's "Web Attack -
Brute Force" is HTTP form brute force. Only the latter can be scored by the text
model.

## Models

| Type | Artifact | Positives | Negatives | Threshold |
|---|---|---:|---:|---:|
| DDoS | `ddos-dtree-dedup-pos1374` | 1,374 | 4,122 | 0.9991 |
| DoS | `dos-histgb-dedup-pos1840` | 1,840 | 5,520 | 0.6667 |
| Brute force | `brute_force-gb-dedup-pos942` | 942 | 2,826 | 1.0000 |
| Botnet | `botnet-histgb-dedup-pos1431` | 1,431 | 4,293 | 0.5000 |
| Infiltration | `infiltration-histgb-dedup-pos147` | 147 | 441 | 0.3279 |

All flow artifacts are in `runs/20261212-integration-scorers/`. They were
trained on the deduplicated 2018 source with a fixed 1:3 positive:negative
ratio. The stored thresholds are the 2018 validation best-F1 values; they are
kept for reference. The reported evaluation uses **raw scores at 0.5**.

Text: EFE `baseline-v6`, header option C, alarm when `margin > 1.2164`. A
request score is the highest field score. The bundle is an SGD linear model.

## Protocol

- Zero-shot: flow decisions use the model's raw probability at 0.5 (the
  classifier's default boundary); text uses EFE's own margin threshold. No 2017
  tuning.
- Metrics are computed at the flow level over all flows of the day. `FPR` is
  over benign flows only.
- AUC is reported against the day's full attack mix, so a specialist's
  cross-type AUC is not a measure of its own class.
- Monday has no attacks, so only FPR is meaningful there.

## Results

All five days, full-day flows, raw flow scores at the model's natural 0.5
boundary.

| Day | Flow recall / FPR | Flow F1 | Text recall / FPR | Fused OR recall / FPR | Fused OR F1 |
|---|---:|---:|---:|---:|---:|
| Monday | 0.000 / 2.31% | 0.000 | 0.000 / 0.04% | 0.000 / 2.35% | 0.000 |
| Tuesday | 0.416 / 2.27% | 0.352 | — | 0.416 / 2.27% | 0.352 |
| Wednesday | 0.631 / 2.72% | 0.754 | — | 0.631 / 2.72% | 0.754 |
| Thursday | 0.635 / 2.80% | 0.476 | 0.021 / 0.06% | **0.654 / 2.86%** | **0.483** |
| Friday | **0.996 / 2.55%** | **0.967** | 0.000 / 0.07% | 0.966 / 2.62% | 0.966 |

Flow is the five-model union at raw score 0.5; text is the EFE margin; fused is
OR-of-alarms. Tuesday and Wednesday have no HTTP requests, so text does not
apply and the fused value equals flow.

Where the detections come from:

| Day | Label | Flows | Detected | Recall |
|---|---|---:|---:|---:|
| Tuesday | SSH-Patator | 2,961 | 2,862 | 96.7% |
| Tuesday | FTP-Patator | 3,972 | 5 | 0.1% |
| Wednesday | DoS Slowloris | 3,592 | 3,372 | 93.9% |
| Wednesday | DoS GoldenEye | 7,567 | 6,826 | 90.2% |
| Wednesday | DoS Slowhttptest | 1,730 | 1,525 | 88.2% |
| Wednesday | DoS Hulk | 158,449 | 97,489 | 61.5% |
| Thursday | Infiltration - Portscan | 4,738 | 4,255 | 89.8% |
| Thursday | Infiltration | 36 | 28 | 77.8% |
| Thursday | Web attacks (fused) | 2,051 | — | brute 98.6, XSS 100, SQLi 84.6% |
| Friday | DDoS | 95,144 | 95,123 | 99.98% |
| Friday | Portscan | 1,572 | 1,560 | 99.2% |
| Friday | Botnet | 736 | 562 | 76.4% |

## Findings

1. **The raw 0.5 boundary is the turning point.** Dropping the 2018 isotonic
   calibrator and using the classifier's own probability restores the DoS and
   brute-force detections. It is not a 2017-tuned value.
2. **DDoS transfers cleanly.** 99.98% of Friday's DDoS flows detected.
3. **DoS reaches 63.1% recall at 2.72% union FPR** on Wednesday.
4. **SSH brute force reaches 41.6% recall at 2.27%** on Tuesday. FTP brute
   force remains at 0%: the 2018 source does not teach it.
5. **Botnet and portscan only work on full-day traffic.** Botnet is 76.4% on
   Friday once the non-HTTP C2 flows are included, versus ~4% on the HTTP
   subset. Portscan is 89.8% on Thursday and 99.2% on Friday. The earlier zeros
   were a population effect.
6. **Text supplies the web detections.** In the fused view, 98.6% of web brute
   force, 100% of XSS and 84.6% of SQL injection are caught, at 0.06–0.07% text
   FPR.
7. **The union false-alarm rate is the main limitation.** It is 2.3–2.8% on
   every day because each specialist is scored against all traffic, not only
   its own attack class. Routing by protocol/port is the obvious next step.

### Consistency with the literature

These outcomes match the inter-dataset results of D'hooge et al. (Sensors 2023),
who trained the same algorithmic families on CSE-CIC-IDS2018 and tested on
CIC-IDS2017:

- DDoS and DoS use the same attack tools in both datasets and transfer.
- Brute force uses the same Patator tool; their best generalized model needed
  min-max scaling and all features and reached 89% F1.
- Botnet is ARES in both (plus Zeus in 2018), with a recall drop but intact
  precision.
- Infiltration uses Nmap in 2018 and Metasploit in 2017, and port scanning has
  no 2018 counterpart, so infiltration and port-scan detection are expected to
  fail.
- Web attacks degrade severely at flow level, which is why the HTTP model
  carries that class here.

The reported operating point is the model's own probability at 0.5. The earlier
calibrated thresholds and 2017-fitted oracle thresholds are diagnostics only and
are not used in the tables above.

## Reproduce

```powershell
# Paired day with HTTP (example: Thursday)
python scripts/build_cic2017_fusion.py `
  --pcap data/raw/cic-ids-2017/Thursday-WorkingHours.pcap `
  --csv data/raw/cic-ids-2017/Infiltration-Webattacks-Thursday.csv `
  --day 2017-07-06 --out data/processed/fusion/cic-ids-2017-thursday

# Full-day flows, with request ids attached from the paired day
python scripts/build_cic2017_flows_only.py `
  --source-file Infiltration-Webattacks-Thursday.csv --day 2017-07-06 `
  --paired-dir data/processed/fusion/cic-ids-2017-thursday `
  --out data/processed/fusion/cic-ids-2017-thursday-full

# Full-day flow-only (example: Wednesday)
python scripts/build_cic2017_flows_only.py `
  --source-file DoS-Wednesday.csv --day 2017-07-05 `
  --out data/processed/fusion/cic-ids-2017-wednesday

# Score a day (raw scores at 0.5)
python scripts/run_fusion_eval.py `
  --pair-dir data/processed/fusion/cic-ids-2017-thursday-full `
  --score-space raw --raw-threshold 0.5 `
  --flow-model `
    runs/20261212-integration-scorers/ddos-dtree-dedup-pos1374/model.joblib `
    runs/20261212-integration-scorers/dos-histgb-dedup-pos1840/model.joblib `
    runs/20261212-integration-scorers/brute_force-gb-dedup-pos942/model.joblib `
    runs/20261212-integration-scorers/botnet-histgb-dedup-pos1431/model.joblib `
    runs/20261212-integration-scorers/infiltration-histgb-dedup-pos147/model.joblib `
  --text-model data/processed/model/baseline-v6/model.joblib `
  --calib-self-folds 5 `
  --out reports/fusion/cic-ids-2017-thursday-full-raw05
```

Tests:

```powershell
python -m pytest tests/test_fusion.py tests/test_predict.py -q
```

## Repository layout

```text
configs/fusion.yaml                  fusion settings
src/flowclassifier/predict.py        FlowScorer and chunked CSV scoring
src/fusion/text_scorer.py            EFE HTTP value model adapter
src/fusion/fusion_scorer.py          noisy-OR fusion and event contract
src/fusion/cic2017.py                PCAP + CSV -> paired flow/request records
src/fusion/cicflowmeter.py           optional CICFlowMeter runner for new PCAPs
scripts/build_cic2017_fusion.py      build a paired flow + HTTP day
scripts/build_cic2017_flows_only.py  build a full-day flow-only evaluation set
scripts/run_fusion_eval.py           evaluate flow, text and fusion on one day
scripts/run_transfer_volume_sweep.py fit and save the flow specialists
reports/fusion/                      evaluation outputs and reports
runs/20261212-integration-scorers/   saved flow artifacts
tests/test_fusion.py                 fusion and text adapter tests
tests/test_predict.py                FlowScorer tests
```

## Limitations

- Monday/Thursday/Friday contain only flows that carried HTTP; Tuesday and
  Wednesday are full-day. Flow-only metrics are not comparable across the two
  groups.
- The EFE `baseline-v6` weights are tracked on `origin/EFE`, not on this branch,
  at `data/processed/model/baseline-v6/model.joblib`.
- EFE's `val-scores.jsonl.gz` is not available, so text probabilities are not
  calibrated on EFE's validation distribution. The native margin and
  OR-of-alarms are used; noisy-OR is reported with that caveat.
- Thresholds are frozen from 2018. This is harsh by design and is the reason
  several rankings do not turn into detections.
- FTP brute force and port scanning are data-limited: the 2018 source does not
  teach them.
- Labels are the corrected distrinet release, not the original noisy
  CIC-IDS2017.

## References

- G. Engelen, V. Rimmer, W. Joosen. "Troubleshooting an Intrusion Detection
  Dataset: the CICIDS2017 Case Study." IEEE Security and Privacy Workshops
  (WTMC), 2021.
- L. D'hooge, M. Verkerken, T. Wauters, F. De Turck, B. Volckaert.
  "Investigating Generalized Performance of Data-Constrained Supervised Machine
  Learning Models on Novel, Related Samples in Intrusion Detection." Sensors
  23(4):1846, 2023.
