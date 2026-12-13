# Flow + HTTP fusion evaluation

- Pair directory: `data\processed\fusion\cic-ids-2017-tuesday`
- Flows: 296,842 (labeled 296,842, positives 6,972)
- HTTP requests: 0
- Flows with HTTP text: 0
- Flow threshold source: `val-f1`
- Flow score space: `raw` (raw threshold 0.5)
- Aggregation: k ≥ 3 alarms per source in 60s

## Flow models

| Model | Threshold | AUC | Alarm rate | Alarms |
|---|---:|---:|---:|---:|
| ddos-dtree-dedup-pos1374 | 0.5000 | 0.4998 | 0.02% | 59 |
| dos-histgb-dedup-pos1840 | 0.5000 | 0.9011 | 0.68% | 2,009 |
| brute_force-gb-dedup-pos942 | 0.5000 | 0.9497 | 1.22% | 3,618 |
| botnet-histgb-dedup-pos1431 | 0.5000 | 0.6386 | 0.00% | 13 |
| infiltration-histgb-dedup-pos147 | 0.9970 | 0.7186 | 0.41% | 1,210 |

## Flow ensemble (max probability, union alarm)

- Ranking AUC: 0.9289
- Union alarm: F1 0.416, precision 0.418, recall 0.414, FPR 1.38%

| Label | Flows | Alarms | Rate |
|---|---:|---:|---:|
| BENIGN | 289,870 | 4,010 | 1.38% |
| FTP-Patator | 3,972 | 0 | 0.00% |
| SSH-Patator | 2,961 | 2,862 | 96.66% |
| SSH-Patator - Attempted | 27 | 17 | 62.96% |
| FTP-Patator - Attempted | 12 | 6 | 50.00% |

## Text (EFE baseline-v6)

- Margin threshold: 1.2164
- Calibration: null
- Fixed-margin alarm: precision 0.000, recall 0.000, F1 0.000, FPR 0.00%
- Calibrated @0.5: precision 0.000, recall 0.000, F1 0.000, FPR 0.00%

## Fused

| Arm | Threshold | AUC | F1 | Precision | Recall | FPR |
|---|---:|---:|---:|---:|---:|---:|
| fused @0.5 | 0.5000 | 0.9289 | 0.352 | 0.306 | 0.416 | 2.27% |
| fused best-F1 | 0.6136 | 0.9289 | 0.365 | 0.325 | 0.416 | 2.07% |
| OR of alarms | - | - | 0.416 | 0.418 | 0.414 | 1.38% |

| Label | Flows | Fused alarms | Rate |
|---|---:|---:|---:|
| BENIGN | 289,870 | 4,010 | 1.38% |
| FTP-Patator | 3,972 | 0 | 0.00% |
| SSH-Patator | 2,961 | 2,862 | 96.66% |
| SSH-Patator - Attempted | 27 | 17 | 62.96% |
| FTP-Patator - Attempted | 12 | 6 | 50.00% |
