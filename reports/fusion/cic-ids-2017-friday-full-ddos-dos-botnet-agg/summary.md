# Flow + HTTP fusion evaluation

- Pair directory: `data\processed\fusion\cic-ids-2017-friday-full`
- Flows: 346,315 (labeled 346,315, positives 98,635)
- HTTP requests: 145,137
- Flows with HTTP text: 67,696
- Flow threshold source: `val-f1`
- Flow score space: `raw` (raw threshold 0.5)
- Aggregation: k ≥ 3 alarms per source in 60s

## Flow models

| Model | Threshold | AUC | Alarm rate | Alarms |
|---|---:|---:|---:|---:|
| ddos-dtree-dedup-pos1374 | 0.5000 | 0.9824 | 27.48% | 95,181 |
| dos-histgb-dedup-pos1840 | 0.5000 | 0.8442 | 0.66% | 2,270 |
| brute_force-gb-dedup-pos942 | 0.5000 | 0.4400 | 0.19% | 674 |
| botnet-histgb-dedup-pos1431 | 0.5000 | 0.4728 | 0.56% | 1,928 |
| infiltration-histgb-dedup-pos147 | 0.9970 | 0.8534 | 0.95% | 3,295 |

## Flow ensemble (max probability, union alarm)

- Ranking AUC: 0.9993
- Union alarm: F1 0.976, precision 0.963, recall 0.990, FPR 1.52%

| Label | Flows | Alarms | Rate |
|---|---:|---:|---:|
| BENIGN | 247,680 | 3,754 | 1.52% |
| DDoS | 95,144 | 95,122 | 99.98% |
| Portscan | 1,572 | 1,516 | 96.44% |
| Botnet - Attempted | 1,183 | 1,014 | 85.71% |
| Botnet | 736 | 0 | 0.00% |

## Text (EFE baseline-v6)

- Margin threshold: 1.2164
- Calibration: null
- Fixed-margin alarm: precision 0.087, recall 0.000, F1 0.000, FPR 0.07%
- Calibrated @0.5: precision 0.000, recall 0.000, F1 0.000, FPR 0.00%

## Fused

| Arm | Threshold | AUC | F1 | Precision | Recall | FPR |
|---|---:|---:|---:|---:|---:|---:|
| fused @0.5 | 0.5000 | 0.9993 | 0.967 | 0.940 | 0.996 | 2.55% |
| fused best-F1 | 0.9999 | 0.9993 | 0.991 | 0.991 | 0.990 | 0.34% |
| OR of alarms | - | - | 0.976 | 0.961 | 0.990 | 1.58% |

| Label | Flows | Fused alarms | Rate |
|---|---:|---:|---:|
| BENIGN | 247,680 | 3,922 | 1.58% |
| DDoS | 95,144 | 95,122 | 99.98% |
| Portscan | 1,572 | 1,516 | 96.44% |
| Botnet - Attempted | 1,183 | 1,014 | 85.71% |
| Botnet | 736 | 16 | 2.17% |
