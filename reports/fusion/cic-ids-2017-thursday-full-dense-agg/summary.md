# Flow + HTTP fusion evaluation

- Pair directory: `data\processed\fusion\cic-ids-2017-thursday-full`
- Flows: 259,882 (labeled 259,882, positives 6,875)
- HTTP requests: 53,339
- Flows with HTTP text: 21,435
- Flow threshold source: `val-f1`
- Flow score space: `raw` (raw threshold 0.5)
- Aggregation: k ≥ 3 alarms per source in 60s

## Flow models

| Model | Threshold | AUC | Alarm rate | Alarms |
|---|---:|---:|---:|---:|
| ddos-dtree-dedup-pos1374 | 0.5000 | 0.5002 | 0.00% | 0 |
| dos-histgb-dedup-pos1840 | 0.5000 | 0.6699 | 0.83% | 2,165 |
| brute_force-gb-dedup-pos942 | 0.5000 | 0.6189 | 0.02% | 46 |
| botnet-histgb-dedup-pos1431 | 0.5000 | 0.8797 | 1.85% | 4,800 |
| infiltration-histgb-dedup-pos147 | 0.9970 | 0.9591 | 2.13% | 5,525 |

## Flow ensemble (max probability, union alarm)

- Ranking AUC: 0.9549
- Union alarm: F1 0.530, precision 0.483, recall 0.586, FPR 1.70%

| Label | Flows | Alarms | Rate |
|---|---:|---:|---:|
| BENIGN | 253,007 | 4,311 | 1.70% |
| Infiltration - Portscan | 4,738 | 3,973 | 83.85% |
| Web Attack - Brute Force - Attempted | 1,292 | 0 | 0.00% |
| Web Attack - XSS - Attempted | 655 | 0 | 0.00% |
| Web Attack - Brute Force | 73 | 0 | 0.00% |
| Infiltration - Attempted | 45 | 40 | 88.89% |
| Infiltration | 36 | 12 | 33.33% |
| Web Attack - XSS | 18 | 0 | 0.00% |
| Web Attack - SQL Injection | 13 | 7 | 53.85% |
| Web Attack - SQL Injection - Attempted | 5 | 0 | 0.00% |

## Text (EFE baseline-v6)

- Margin threshold: 1.2164
- Calibration: {"source": "5-fold grouped cross-fit inside day", "requests": 53339, "used": 53258, "positives": 9046, "negatives": 44212, "folds": 5}
- Fixed-margin alarm: precision 0.485, recall 0.021, F1 0.039, FPR 0.06%
- Calibrated @0.5: precision 0.076, recall 0.027, F1 0.039, FPR 0.88%

## Fused

| Arm | Threshold | AUC | F1 | Precision | Recall | FPR |
|---|---:|---:|---:|---:|---:|---:|
| fused @0.5 | 0.5000 | 0.9528 | 0.440 | 0.330 | 0.660 | 3.64% |
| fused best-F1 | 0.9999 | 0.9528 | 0.629 | 0.761 | 0.535 | 0.46% |
| OR of alarms | - | - | 0.538 | 0.483 | 0.606 | 1.76% |

| Label | Flows | Fused alarms | Rate |
|---|---:|---:|---:|
| BENIGN | 253,007 | 4,460 | 1.76% |
| Infiltration - Portscan | 4,738 | 3,973 | 83.85% |
| Web Attack - Brute Force - Attempted | 1,292 | 37 | 2.86% |
| Web Attack - XSS - Attempted | 655 | 2 | 0.31% |
| Web Attack - Brute Force | 73 | 72 | 98.63% |
| Infiltration - Attempted | 45 | 40 | 88.89% |
| Infiltration | 36 | 12 | 33.33% |
| Web Attack - XSS | 18 | 18 | 100.00% |
| Web Attack - SQL Injection | 13 | 11 | 84.62% |
| Web Attack - SQL Injection - Attempted | 5 | 1 | 20.00% |
