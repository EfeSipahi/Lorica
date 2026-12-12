# Flow + HTTP fusion evaluation

- Pair directory: `data\processed\fusion\cic-ids-2017-monday`
- Flows: 25,265 (labeled 25,265, positives 0)
- HTTP requests: 50,380
- Flows with HTTP text: 25,265
- Flow threshold source: `val-f1`

## Flow models

| Model | Threshold | AUC | Alarm rate | Alarms |
|---|---:|---:|---:|---:|
| ddos-dtree-dedup-pos1374 | 0.9991 | - | 0.00% | 0 |
| dos-rf-dedup-pos18396 | 0.7333 | - | 15.29% | 3,862 |
| brute_force-gb-dedup-pos942 | 1.0000 | - | 0.00% | 0 |
| botnet-histgb-dedup-pos1431 | 0.5000 | - | 0.00% | 0 |
| infiltration-histgb-dedup-pos147 | 0.3279 | - | 0.00% | 0 |

## Flow ensemble (max probability, union alarm)

- Ranking AUC: -
- Union alarm: F1 0.000, precision 0.000, recall 0.000, FPR 15.29%

| Label | Flows | Alarms | Rate |
|---|---:|---:|---:|
| BENIGN | 25,265 | 3,862 | 15.29% |

## Text (EFE baseline-v6)

- Margin threshold: 1.2164
- Calibration: {"days": {"cic-ids-2017-thursday": {"requests": 53339, "used": 53258, "positives": 9046, "negatives": 44212, "skipped": 81}, "cic-ids-2017-friday": {"requests": 145137, "used": 49605, "positives": 0, "negatives": 49605, "skipped": 95532}}, "source": "2017 other days"}
- Fixed-margin alarm: precision 0.000, recall 0.000, F1 0.000, FPR 0.60%

## Fused

| Arm | Threshold | AUC | F1 | Precision | Recall | FPR |
|---|---:|---:|---:|---:|---:|---:|
| fused @0.5 | 0.5000 | - | 0.000 | 0.000 | 0.000 | 18.36% |
| fused best-F1 | 0.5000 | - | 0.000 | 0.000 | 0.000 | 18.36% |
| OR of alarms | - | - | 0.000 | 0.000 | 0.000 | 15.80% |

| Label | Flows | Fused alarms | Rate |
|---|---:|---:|---:|
| BENIGN | 25,265 | 3,993 | 15.80% |
