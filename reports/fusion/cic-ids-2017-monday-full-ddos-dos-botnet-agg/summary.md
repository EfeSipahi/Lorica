# Flow + HTTP fusion evaluation

- Pair directory: `data\processed\fusion\cic-ids-2017-monday-full`
- Flows: 350,405 (labeled 350,405, positives 0)
- HTTP requests: 50,380
- Flows with HTTP text: 25,265
- Flow threshold source: `val-f1`
- Flow score space: `raw` (raw threshold 0.5)
- Aggregation: k ≥ 3 alarms per source in 60s

## Flow models

| Model | Threshold | AUC | Alarm rate | Alarms |
|---|---:|---:|---:|---:|
| ddos-dtree-dedup-pos1374 | 0.5000 | - | 0.00% | 0 |
| dos-histgb-dedup-pos1840 | 0.5000 | - | 0.73% | 2,542 |
| brute_force-gb-dedup-pos942 | 0.5000 | - | 0.19% | 670 |
| botnet-histgb-dedup-pos1431 | 0.5000 | - | 0.00% | 7 |
| infiltration-histgb-dedup-pos147 | 0.9970 | - | 0.29% | 1,015 |

## Flow ensemble (max probability, union alarm)

- Ranking AUC: -
- Union alarm: F1 0.000, precision 0.000, recall 0.000, FPR 1.21%

| Label | Flows | Alarms | Rate |
|---|---:|---:|---:|
| BENIGN | 350,405 | 4,234 | 1.21% |

## Text (EFE baseline-v6)

- Margin threshold: 1.2164
- Calibration: null
- Fixed-margin alarm: precision 0.000, recall 0.000, F1 0.000, FPR 0.04%

## Fused

| Arm | Threshold | AUC | F1 | Precision | Recall | FPR |
|---|---:|---:|---:|---:|---:|---:|
| fused @0.5 | 0.5000 | - | 0.000 | 0.000 | 0.000 | 2.31% |
| fused best-F1 | 0.5000 | - | 0.000 | 0.000 | 0.000 | 2.31% |
| OR of alarms | - | - | 0.000 | 0.000 | 0.000 | 1.25% |

| Label | Flows | Fused alarms | Rate |
|---|---:|---:|---:|
| BENIGN | 350,405 | 4,376 | 1.25% |
