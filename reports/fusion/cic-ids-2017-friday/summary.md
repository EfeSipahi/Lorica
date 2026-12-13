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
| dos-rf-dedup-pos18396 | 0.7333 | 0.2875 | 4.23% | 2,865 |
| brute_force-gb-dedup-pos942 | 1.0000 | 0.3162 | 0.00% | 0 |
| botnet-histgb-dedup-pos1431 | 0.5000 | 0.5004 | 0.05% | 32 |
| infiltration-histgb-dedup-pos147 | 0.3279 | 0.6258 | 0.00% | 0 |

## Flow ensemble (max probability, union alarm)

- Ranking AUC: 0.8757
- Union alarm: F1 0.961, precision 0.940, recall 0.984, FPR 12.94%

| Label | Flows | Alarms | Rate |
|---|---:|---:|---:|
| DDoS | 44,724 | 44,724 | 100.00% |
| BENIGN | 22,147 | 2,865 | 12.94% |
| Botnet | 722 | 32 | 4.43% |
| Portscan | 103 | 56 | 54.37% |

## Text (EFE baseline-v6)

- Margin threshold: 1.2164
- Calibration: {"days": {"cic-ids-2017-thursday": {"requests": 53339, "used": 53258, "positives": 9046, "negatives": 44212, "skipped": 81}, "cic-ids-2017-monday": {"requests": 50380, "used": 50380, "positives": 0, "negatives": 50380, "skipped": 0}}, "source": "2017 other days"}
- Fixed-margin alarm: precision 0.087, recall 0.000, F1 0.001, FPR 0.76%
- Calibrated @0.5: precision 0.032, recall 0.000, F1 0.001, FPR 2.21%

## Fused

| Arm | Threshold | AUC | F1 | Precision | Recall | FPR |
|---|---:|---:|---:|---:|---:|---:|
| fused @0.5 | 0.5000 | 0.8758 | 0.957 | 0.931 | 0.984 | 15.04% |
| fused best-F1 | 0.9947 | 0.8758 | 0.964 | 0.944 | 0.984 | 11.90% |
| OR of alarms | - | - | 0.960 | 0.937 | 0.984 | 13.61% |

| Label | Flows | Fused alarms | Rate |
|---|---:|---:|---:|
| DDoS | 44,724 | 44,724 | 100.00% |
| BENIGN | 22,147 | 3,015 | 13.61% |
| Botnet | 722 | 48 | 6.65% |
| Portscan | 103 | 56 | 54.37% |
