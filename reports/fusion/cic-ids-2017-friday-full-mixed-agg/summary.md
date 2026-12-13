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
| ddos-dtree-dedup-pos1374 | 0.5000 | 0.9824 | 27.50% | 95,223 |
| dos-histgb-dedup-pos1840 | 0.5000 | 0.8442 | 0.70% | 2,439 |
| brute_force-gb-dedup-pos942 | 0.5000 | 0.4400 | 0.19% | 674 |
| botnet-histgb-dedup-pos1431 | 0.5000 | 0.4728 | 0.86% | 2,993 |
| infiltration-histgb-dedup-pos147 | 0.9970 | 0.8534 | 0.95% | 3,295 |

## Flow ensemble (max probability, union alarm)

- Ranking AUC: 0.9993
- Union alarm: F1 0.976, precision 0.968, recall 0.984, FPR 1.28%

| Label | Flows | Alarms | Rate |
|---|---:|---:|---:|
| BENIGN | 247,680 | 3,180 | 1.28% |
| DDoS | 95,144 | 95,122 | 99.98% |
| Portscan | 1,572 | 1,513 | 96.25% |
| Botnet - Attempted | 1,183 | 465 | 39.31% |
| Botnet | 736 | 4 | 0.54% |

## Text (EFE baseline-v6)

- Margin threshold: 1.2164
- Calibration: {"days": {"cic-ids-2017-thursday-full": {"requests": 53339, "used": 53258, "positives": 9046, "negatives": 44212, "skipped": 81}, "cic-ids-2017-monday-full": {"requests": 50380, "used": 50380, "positives": 0, "negatives": 50380, "skipped": 0}}, "source": "2017 other days"}
- Fixed-margin alarm: precision 0.087, recall 0.000, F1 0.000, FPR 0.07%
- Calibrated @0.5: precision 0.032, recall 0.000, F1 0.000, FPR 0.20%

## Fused

| Arm | Threshold | AUC | F1 | Precision | Recall | FPR |
|---|---:|---:|---:|---:|---:|---:|
| fused @0.5 | 0.5000 | 0.9993 | 0.965 | 0.935 | 0.996 | 2.76% |
| fused best-F1 | 0.9999 | 0.9993 | 0.991 | 0.991 | 0.990 | 0.34% |
| OR of alarms | - | - | 0.976 | 0.967 | 0.985 | 1.35% |

| Label | Flows | Fused alarms | Rate |
|---|---:|---:|---:|
| BENIGN | 247,680 | 3,348 | 1.35% |
| DDoS | 95,144 | 95,122 | 99.98% |
| Portscan | 1,572 | 1,513 | 96.25% |
| Botnet - Attempted | 1,183 | 465 | 39.31% |
| Botnet | 736 | 20 | 2.72% |
