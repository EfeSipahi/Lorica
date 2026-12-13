# Flow + HTTP fusion evaluation

- Pair directory: `data/raw/yigit-fusion/cic-ids-2017-thursday-full`
- Flows: 259,882 (labeled 259,882, positives 6,875)
- HTTP requests: 53,339
- Flows with HTTP text: 21,435
- Flow threshold source: `val-f1`
- Flow score space: `raw` (raw threshold 0.5)
- Aggregation: none

## Flow models

| Model | Threshold | AUC | Alarm rate | Alarms |
|---|---:|---:|---:|---:|
| ddos-dtree-dedup-pos1374 | 0.5000 | 0.5002 | 0.02% | 43 |
| dos-histgb-dedup-pos1840 | 0.5000 | 0.6699 | 0.93% | 2,424 |
| brute_force-gb-dedup-pos942 | 0.5000 | 0.6189 | 0.31% | 816 |
| botnet-histgb-dedup-pos1431 | 0.5000 | 0.8797 | 1.85% | 4,800 |
| infiltration-histgb-dedup-pos147 | 0.5000 | 0.9591 | 3.14% | 8,155 |

## Flow ensemble (max probability, union alarm)

- Ranking AUC: 0.9549
- Union alarm: F1 0.476, precision 0.381, recall 0.635, FPR 2.80%

| Label | Flows | Alarms | Rate |
|---|---:|---:|---:|
| BENIGN | 253,007 | 7,086 | 2.80% |
| Infiltration - Portscan | 4,738 | 4,255 | 89.81% |
| Web Attack - Brute Force - Attempted | 1,292 | 25 | 1.93% |
| Web Attack - XSS - Attempted | 655 | 8 | 1.22% |
| Web Attack - Brute Force | 73 | 0 | 0.00% |
| Infiltration - Attempted | 45 | 40 | 88.89% |
| Infiltration | 36 | 28 | 77.78% |
| Web Attack - XSS | 18 | 0 | 0.00% |
| Web Attack - SQL Injection | 13 | 9 | 69.23% |
| Web Attack - SQL Injection - Attempted | 5 | 1 | 20.00% |

## Text (tuna)

- Margin threshold: 4.3959
- Calibration: {"source": "5-fold grouped cross-fit inside day", "requests": 53339, "used": 53258, "positives": 9046, "negatives": 44212, "folds": 5}
- Fixed-margin alarm: precision 0.227, recall 0.004, F1 0.008, FPR 0.04%
- Calibrated @0.5: precision 0.061, recall 0.030, F1 0.040, FPR 1.23%

## Fused

| Arm | Threshold | AUC | F1 | Precision | Recall | FPR |
|---|---:|---:|---:|---:|---:|---:|
| fused @0.5 | 0.5000 | 0.9522 | 0.423 | 0.310 | 0.663 | 4.00% |
| fused best-F1 | 0.9999 | 0.9522 | 0.631 | 0.762 | 0.538 | 0.46% |
| OR of alarms | - | - | 0.476 | 0.379 | 0.638 | 2.84% |

| Label | Flows | Fused alarms | Rate |
|---|---:|---:|---:|
| BENIGN | 253,007 | 7,185 | 2.84% |
| Infiltration - Portscan | 4,738 | 4,255 | 89.81% |
| Web Attack - Brute Force - Attempted | 1,292 | 25 | 1.93% |
| Web Attack - XSS - Attempted | 655 | 8 | 1.22% |
| Web Attack - Brute Force | 73 | 0 | 0.00% |
| Infiltration - Attempted | 45 | 40 | 88.89% |
| Infiltration | 36 | 28 | 77.78% |
| Web Attack - XSS | 18 | 18 | 100.00% |
| Web Attack - SQL Injection | 13 | 11 | 84.62% |
| Web Attack - SQL Injection - Attempted | 5 | 1 | 20.00% |
