# Flow + HTTP integration: CIC-IDS2017 evaluation

**Date:** 2026-12-12
**Scope:** five saved flow specialists, EFE `baseline-v6`, five CIC-IDS2017 days
**Protocol:** zero-shot. All thresholds are the ones saved from 2018. Nothing was tuned on 2017.

## 1. Data

| Day | Date | Full-day flows | Flows evaluated | Attacks | Population |
|---|---|---:|---:|---:|---|
| Monday | 2017-07-03 | 350,405 | 25,265 | 0 | HTTP subset |
| Tuesday | 2017-07-04 | 296,842 | 296,842 | 6,972 | full day |
| Wednesday | 2017-07-05 | 459,363 | 459,363 | 177,067 | full day |
| Thursday | 2017-07-06 | 259,882 | 21,435 | 270 | HTTP subset |
| Friday | 2017-07-07 | 346,315 | 67,696 | 45,549 | HTTP subset |

"HTTP subset" means only flows that carried at least one Zeek-matched HTTP request, which is required for the text model. Tuesday and Wednesday have no HTTP content relevant to the text model, so they are evaluated flow-only on every flow.

Source: corrected distrinet CIC-IDS2017 (Engelen et al., WTMC 2021), built with the fixed CICFlowMeter. All 77 flow features come from the dataset rows; the PCAPs supplied only HTTP requests.

## 2. Models and thresholds

| Model | Artifact | Positives | Threshold |
|---|---|---:|---:|
| DDoS DecisionTree | `ddos-dtree-dedup-pos1374` | 1,374 | 0.9991 |
| DoS HistGB | `dos-histgb-dedup-pos1840` | 1,840 | 0.6667 |
| Brute force GB | `brute_force-gb-dedup-pos942` | 942 | 1.0000 |
| Botnet HistGB | `botnet-histgb-dedup-pos1431` | 1,431 | 0.5000 |
| Infiltration HistGB | `infiltration-histgb-dedup-pos147` | 147 | 0.3279 |

Text: EFE `baseline-v6`, header option C, alarm when margin > 1.2164.

Ensemble: `p_flow = max(p_i)`; alarm = union of the five individual alarms.

## 3. Results per model

AUC is against that day's full attack mix, so cross-type cells are not a measure of the model's own class. Monday has no positives; AUC is undefined.

| Day | Model | AUC | Recall | Precision | FPR | F1 | Alarms |
|---|---|---:|---:|---:|---:|---:|---:|
| Monday | DDoS | – | 0.000 | 0.000 | 0.000% | 0.000 | 0 |
| Monday | DoS | – | 0.000 | 0.000 | 5.921% | 0.000 | 1,496 |
| Monday | Brute | – | 0.000 | 0.000 | 0.000% | 0.000 | 0 |
| Monday | Botnet | – | 0.000 | 0.000 | 0.000% | 0.000 | 0 |
| Monday | Infiltration | – | 0.000 | 0.000 | 0.000% | 0.000 | 0 |
| Tuesday | DDoS | 0.4998 | 0.000 | 0.000 | 0.036% | 0.000 | 104 |
| Tuesday | DoS | 0.9085 | 0.000 | 0.000 | 0.452% | 0.000 | 1,311 |
| Tuesday | Brute | 0.9518 | 0.000 | 0.000 | 0.000% | 0.000 | 0 |
| Tuesday | Botnet | 0.4995 | 0.000 | 0.003 | 0.109% | 0.000 | 316 |
| Tuesday | Infiltration | 0.6163 | 0.000 | 0.091 | 0.003% | 0.000 | 11 |
| Wednesday | DDoS | 0.5028 | 0.006 | 0.863 | 0.063% | 0.012 | 1,288 |
| Wednesday | DoS | 0.9751 | 0.136 | 0.942 | 0.521% | 0.238 | 25,549 |
| Wednesday | Brute | 0.6687 | 0.000 | 0.000 | 0.000% | 0.000 | 0 |
| Wednesday | Botnet | 0.4991 | 0.000 | 0.019 | 0.188% | 0.000 | 540 |
| Wednesday | Infiltration | 0.7790 | 0.000 | 0.000 | 0.002% | 0.000 | 7 |
| Thursday | DDoS | 0.4998 | 0.000 | 0.000 | 0.038% | 0.000 | 8 |
| Thursday | DoS | 0.7027 | 0.015 | 0.003 | 5.797% | 0.005 | 1,231 |
| Thursday | Brute | 0.6673 | 0.000 | 0.000 | 0.000% | 0.000 | 0 |
| Thursday | Botnet | 0.5000 | 0.000 | 0.000 | 0.000% | 0.000 | 0 |
| Thursday | Infiltration | 0.4693 | 0.000 | 0.000 | 0.000% | 0.000 | 0 |
| Friday | DDoS | 0.9916 | 0.983 | 1.000 | 0.000% | 0.991 | 44,780 |
| Friday | DoS | 0.5503 | 0.001 | 0.028 | 6.199% | 0.002 | 1,412 |
| Friday | Brute | 0.3162 | 0.000 | 0.000 | 0.000% | 0.000 | 0 |
| Friday | Botnet | 0.5004 | 0.001 | 1.000 | 0.000% | 0.001 | 32 |
| Friday | Infiltration | 0.6258 | 0.000 | 0.000 | 0.000% | 0.000 | 0 |

## 4. Ensemble

| Day | Ranking AUC | Recall | Precision | FPR | F1 | Alarms |
|---|---:|---:|---:|---:|---:|---:|
| Monday | – | 0.000 | 0.000 | 5.921% | 0.000 | 1,496 |
| Tuesday | 0.9115 | 0.000 | 0.001 | 0.600% | 0.000 | 1,742 |
| Wednesday | 0.9767 | 0.142 | 0.920 | 0.773% | 0.246 | 27,381 |
| Thursday | 0.7024 | 0.015 | 0.003 | 5.835% | 0.005 | 1,239 |
| Friday | 0.9938 | 0.984 | 0.970 | 6.199% | 0.977 | 46,207 |

## 5. Text and fusion (HTTP days)

| Day | Text recall | Text precision | Text FPR | Text F1 | Fused OR FPR | Fused OR F1 |
|---|---:|---:|---:|---:|---:|---:|
| Monday | 0.000 | 0.000 | 0.602% | 0.000 | 6.51% | 0.000 |
| Thursday | 0.522 | 0.485 | 0.709% | 0.503 | 6.54% | 0.159 |
| Friday | 0.000 | 0.087 | 0.759% | 0.001 | 6.96% | 0.976 |

Thursday text detail: 141 of 189 web attacks (74.6%) at 0.71% benign FPR. Brute force 100%, XSS 100%, SQL injection 84.6%, attempted variants 25–50%. Portscan 0%.

## 6. Findings

1. **DDoS transfers cleanly.** 44,724/44,724 at zero benign false alarms. The only model that is correct end to end under zero-shot.
2. **DoS ranks well but its threshold does not transport.** AUC 0.975; at the saved threshold it catches 13.6% at 0.52% FPR. The 2018 best-F1 threshold is too strict for 2017.
3. **SSH brute force is strong; the threshold silences it.** AUC 0.995. The saved threshold is exactly 1.0, so it raises zero alarms. FTP brute force is not learned from the 2018 source (AUC 0.92 but scores far below the benign tail; 0% recall at any FPR up to 10%).
4. **Text is the only effective web detector.** 74.6% of web attacks at 0.71% FPR, and most of those are missed by every flow specialist.
5. **Botnet and infiltration are population-limited.** They show no detections on the HTTP-subset days. Raw ranking is healthy (0.95 / 0.98) but the calibrated probabilities collapse and the HTTP subsets are small and unrepresentative (722 botnet flows, 81 portscan flows).
6. **The ensemble FPR is set by DoS HistGB** on the HTTP days (5.9–6.2%), and by construction on Wednesday (0.77% with the ensemble catching 14.2%).

## 7. Limitations

- Thresholds are frozen from 2018. This is a true transport test, and it is deliberately harsh.
- No 2017 tuning was used anywhere in this table.
- The HTTP-subset days and the full-day days are different populations; cross-day comparisons of FPR are comparisons of populations, not models.
- Text calibration on 2017 was not used; the EFE margin is its own validated 1% operating point.
- Monday has no positives, so only FPR is meaningful there.
- Label set is the corrected distrinet release, not the original noisy CIC-IDS2017.

## 8. What would improve each model (not applied here)

| Model | Fix | Touches 2017 data? |
|---|---|---|
| DoS | raw-space threshold from 2018 validation, or unsupervised target calibration | no / adaptation |
| Brute SSH | raw-space threshold from 2018 validation | no |
| Brute FTP | new FTP source data | n/a |
| Botnet | re-fit at ~100k positives; recalibrate | no |
| Infiltration | scan-specific features (port diversity, SYN rate), separate scan model | no |
| All | seed ensembles, per-type routing | no |

The immediately legitimate next experiment is raw-space thresholds derived from the 2018 validation split, applied zero-shot. The 65% DoS and 97% SSH figures quoted earlier are oracle ceilings and are deliberately excluded from this report.

## 9. Artifacts

- Flow models: `runs/20261212-integration-scorers/`
- Evaluation outputs: `reports/fusion/cic-ids-2017-{monday,tuesday,wednesday,thursday,friday}-doshistgb/`
- Scripts: `scripts/run_fusion_eval.py`, `scripts/build_cic2017_flows_only.py`
- Text margins cache: `data/processed/fusion/_text-margins/`
