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

| Day | Date | Full-day flows | Evaluated flows | Attacks | Population | Arms |
|---|---|---:|---:|---:|---|---|
| Monday | 2017-07-03 | 350,405 | 25,265 | 0 | HTTP subset | flow + text |
| Tuesday | 2017-07-04 | 296,842 | 296,842 | 6,972 | full day | flow only |
| Wednesday | 2017-07-05 | 459,363 | 459,363 | 177,067 | full day | flow only |
| Thursday | 2017-07-06 | 259,882 | 21,435 | 270 | HTTP subset | flow + text |
| Friday | 2017-07-07 | 346,315 | 67,696 | 45,549 | HTTP subset | flow + text |

"HTTP subset" means only flows that carried at least one Zeek-matched HTTP
request. Tuesday and Wednesday have no relevant HTTP content, so they are
evaluated flow-only over every flow.

### Attack content

| Day | Attack classes present | Flows |
|---|---|---:|
| Monday | none (benign only) | 0 |
| Tuesday | FTP-Patator 3,972; SSH-Patator 2,961; attempted 39 | 6,972 |
| Wednesday | DoS Hulk 158,449; GoldenEye 7,567; Slowloris 3,592; Slowhttptest 1,730; attempted 5,718; Heartbleed 11 | 177,067 |
| Thursday | Web Attack - Brute Force 72; XSS 18; SQL Injection 13; attempted 86; Infiltration - Portscan 81 | 270 |
| Friday | DDoS 44,724; Botnet 722; Portscan 103 | 45,549 |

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
ratio. The thresholds are the 2018 validation best-F1 values.

Text: EFE `baseline-v6`, header option C, alarm when `margin > 1.2164`. A
request score is the highest field score. The bundle is an SGD linear model.

## Protocol

- Zero-shot: flow thresholds are the saved 2018 values; text uses EFE's own
  margin threshold. No 2017 tuning.
- Metrics are computed at the flow level. `FPR` is over benign flows only.
- AUC is reported against the day's full attack mix, so a specialist's
  cross-type AUC is not a measure of its own class.
- Monday has no attacks, so only FPR is meaningful there.

## Results

Only the days with both arms are shown.

| Day | Flow recall / FPR | Flow F1 | Text recall / FPR | Fused OR recall / FPR | Fused OR F1 |
|---|---:|---:|---:|---:|---:|
| Monday | 0.000 / 5.92% | 0.000 | 0.000 / 0.60% | 0.000 / 6.51% | 0.000 |
| Tuesday | 0.000 / 0.60% | 0.000 | — | — | — |
| Wednesday | 0.142 / 0.77% | 0.246 | — | — | — |
| Thursday | 0.015 / 5.84% | 0.005 | **0.522 / 0.71%** | **0.530 / 6.54%** | 0.159 |
| Friday | **0.984 / 6.20%** | **0.977** | 0.000 / 0.76% | **0.985 / 6.96%** | **0.976** |

Flow is the five-model union at saved thresholds; text is the EFE margin;
fused is OR-of-alarms. Tuesday (brute force) and Wednesday (DoS) have no HTTP
requests, so text and fusion do not apply there; their flow F1 is reported in
the Flow F1 column.

On Thursday the text model detects 141 of 189 web attacks (74.6%) at 0.71%
benign FPR; 108 of those flows are missed by every flow specialist.

## Findings

1. **DDoS transfers cleanly.** 44,724/44,724 at zero benign false alarms.
2. **DoS ranks well but its threshold does not transport.** AUC 0.975; 13.6%
   recall at the saved threshold, 0.52% FPR.
3. **SSH brute force is strong but silenced by its threshold.** AUC 0.995; the
   saved threshold is exactly 1.0, so it raises no alarms. FTP brute force is
   not learned from the 2018 source (0% recall at any FPR up to 10%).
4. **Text is the only effective web detector.** 74.6% of web attacks at 0.71%
   FPR, and most are missed by the flow models.
5. **Botnet and infiltration are population-limited.** They show no detections
   on the HTTP-subset days; their full-day ranking is healthy (0.95/0.98), but
   the calibrated probabilities collapse and the HTTP subsets are small.
6. **The ensemble FPR on HTTP days is set by DoS HistGB** (5.9–6.2%).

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

Diagnostic ceilings, computed with thresholds fitted at 1% FPR on 2017 benign
and therefore **not** part of the zero-shot results: DoS 65% (0.52% FPR),
SSH brute 98.9%, botnet 61.8% and infiltration 89.4% on full-day traffic.

## Reproduce

```powershell
# Paired day with HTTP (example: Thursday)
python scripts/build_cic2017_fusion.py `
  --pcap data/raw/cic-ids-2017/Thursday-WorkingHours.pcap `
  --csv data/raw/cic-ids-2017/Infiltration-Webattacks-Thursday.csv `
  --day 2017-07-06 --out data/processed/fusion/cic-ids-2017-thursday

# Full-day flow-only (example: Wednesday)
python scripts/build_cic2017_flows_only.py `
  --source-file DoS-Wednesday.csv --day 2017-07-05 `
  --out data/processed/fusion/cic-ids-2017-wednesday

# Score a day
python scripts/run_fusion_eval.py `
  --pair-dir data/processed/fusion/cic-ids-2017-thursday `
  --flow-model `
    runs/20261212-integration-scorers/ddos-dtree-dedup-pos1374/model.joblib `
    runs/20261212-integration-scorers/dos-histgb-dedup-pos1840/model.joblib `
    runs/20261212-integration-scorers/brute_force-gb-dedup-pos942/model.joblib `
    runs/20261212-integration-scorers/botnet-histgb-dedup-pos1431/model.joblib `
    runs/20261212-integration-scorers/infiltration-histgb-dedup-pos147/model.joblib `
  --text-model data/processed/model/baseline-v6/model.joblib `
  --calib-self-folds 5 `
  --out reports/fusion/cic-ids-2017-thursday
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
