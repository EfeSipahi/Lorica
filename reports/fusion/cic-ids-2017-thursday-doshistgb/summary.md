# Flow + HTTP fusion evaluation

- Pair directory: `data\processed\fusion\cic-ids-2017-thursday`
- Flows: 21,435 (labeled 21,435, positives 270)
- HTTP requests: 53,339
- Flows with HTTP text: 21,435
- Flow threshold source: `val-f1`

## Flow models

| Model | Threshold | AUC | Alarm rate | Alarms |
|---|---:|---:|---:|---:|
| ddos-dtree-dedup-pos1374 | 0.9991 | 0.4998 | 0.04% | 8 |
| dos-histgb-dedup-pos1840 | 0.6667 | 0.7027 | 5.74% | 1,231 |
| brute_force-gb-dedup-pos942 | 1.0000 | 0.6673 | 0.00% | 0 |
| botnet-histgb-dedup-pos1431 | 0.5000 | 0.5000 | 0.00% | 0 |
| infiltration-histgb-dedup-pos147 | 0.3279 | 0.4693 | 0.00% | 0 |

## Flow ensemble (max probability, union alarm)

- Ranking AUC: 0.7024
- Union alarm: F1 0.005, precision 0.003, recall 0.015, FPR 5.84%

| Label | Flows | Alarms | Rate |
|---|---:|---:|---:|
| BENIGN | 21,165 | 1,235 | 5.84% |
| Infiltration - Portscan | 81 | 0 | 0.00% |
| Web Attack - Brute Force - Attempted | 78 | 1 | 1.28% |
| Web Attack - Brute Force | 72 | 0 | 0.00% |
| Web Attack - XSS | 18 | 0 | 0.00% |
| Web Attack - SQL Injection | 13 | 2 | 15.38% |
| Web Attack - XSS - Attempted | 4 | 1 | 25.00% |
| Web Attack - SQL Injection - Attempted | 4 | 0 | 0.00% |

## Text (EFE baseline-v6)

- Margin threshold: 1.2164
- Calibration: {"source": "5-fold grouped cross-fit inside day", "requests": 53339, "used": 53258, "positives": 9046, "negatives": 44212, "folds": 5}
- Fixed-margin alarm: precision 0.485, recall 0.522, F1 0.503, FPR 0.71%
- Calibrated @0.5: precision 0.076, recall 0.678, F1 0.136, FPR 10.54%

## Fused

| Arm | Threshold | AUC | F1 | Precision | Recall | FPR |
|---|---:|---:|---:|---:|---:|---:|
| fused @0.5 | 0.5000 | 0.7656 | 0.092 | 0.049 | 0.685 | 16.81% |
| fused best-F1 | 0.9461 | 0.7656 | 0.527 | 0.532 | 0.522 | 0.59% |
| OR of alarms | - | - | 0.159 | 0.094 | 0.530 | 6.54% |

| Label | Flows | Fused alarms | Rate |
|---|---:|---:|---:|
| BENIGN | 21,165 | 1,385 | 6.54% |
| Infiltration - Portscan | 81 | 0 | 0.00% |
| Web Attack - Brute Force - Attempted | 78 | 38 | 48.72% |
| Web Attack - Brute Force | 72 | 72 | 100.00% |
| Web Attack - XSS | 18 | 18 | 100.00% |
| Web Attack - SQL Injection | 13 | 11 | 84.62% |
| Web Attack - XSS - Attempted | 4 | 3 | 75.00% |
| Web Attack - SQL Injection - Attempted | 4 | 1 | 25.00% |
