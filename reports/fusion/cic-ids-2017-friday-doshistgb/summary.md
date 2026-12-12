# Flow + HTTP fusion evaluation

- Pair directory: `data\processed\fusion\cic-ids-2017-friday`
- Flows: 67,696 (labeled 67,696, positives 45,549)
- HTTP requests: 145,137
- Flows with HTTP text: 67,696
- Flow threshold source: `val-f1`

## Flow models

| Model | Threshold | AUC | Alarm rate | Alarms |
|---|---:|---:|---:|---:|
| ddos-dtree-dedup-pos1374 | 0.9991 | 0.9916 | 66.15% | 44,780 |
| dos-histgb-dedup-pos1840 | 0.6667 | 0.5503 | 2.09% | 1,412 |
| brute_force-gb-dedup-pos942 | 1.0000 | 0.3162 | 0.00% | 0 |
| botnet-histgb-dedup-pos1431 | 0.5000 | 0.5004 | 0.05% | 32 |
| infiltration-histgb-dedup-pos147 | 0.3279 | 0.6258 | 0.00% | 0 |

## Flow ensemble (max probability, union alarm)

- Ranking AUC: 0.9938
- Union alarm: F1 0.977, precision 0.970, recall 0.984, FPR 6.20%

| Label | Flows | Alarms | Rate |
|---|---:|---:|---:|
| DDoS | 44,724 | 44,724 | 100.00% |
| BENIGN | 22,147 | 1,373 | 6.20% |
| Botnet | 722 | 32 | 4.43% |
| Portscan | 103 | 78 | 75.73% |

## Text (EFE baseline-v6)

- Margin threshold: 1.2164
- Calibration: {"days": {"cic-ids-2017-thursday": {"requests": 53339, "used": 53258, "positives": 9046, "negatives": 44212, "skipped": 81}, "cic-ids-2017-monday": {"requests": 50380, "used": 50380, "positives": 0, "negatives": 50380, "skipped": 0}}, "source": "2017 other days"}
- Fixed-margin alarm: precision 0.087, recall 0.000, F1 0.001, FPR 0.76%
- Calibrated @0.5: precision 0.032, recall 0.000, F1 0.001, FPR 2.21%

## Fused

| Arm | Threshold | AUC | F1 | Precision | Recall | FPR |
|---|---:|---:|---:|---:|---:|---:|
| fused @0.5 | 0.5000 | 0.9939 | 0.971 | 0.957 | 0.985 | 9.14% |
| fused best-F1 | 0.9947 | 0.9939 | 0.992 | 1.000 | 0.984 | 0.00% |
| OR of alarms | - | - | 0.976 | 0.967 | 0.985 | 6.96% |

| Label | Flows | Fused alarms | Rate |
|---|---:|---:|---:|
| DDoS | 44,724 | 44,724 | 100.00% |
| BENIGN | 22,147 | 1,541 | 6.96% |
| Botnet | 722 | 48 | 6.65% |
| Portscan | 103 | 78 | 75.73% |
