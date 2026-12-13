# Flow + HTTP fusion evaluation

- Pair directory: `data\processed\fusion\cic-ids-2017-wednesday`
- Flows: 459,363 (labeled 459,363, positives 177,067)
- HTTP requests: 0
- Flows with HTTP text: 0
- Flow threshold source: `val-f1`
- Flow score space: `raw` (raw threshold 0.5)
- Aggregation: k ≥ 3 alarms per source in 60s

## Flow models

| Model | Threshold | AUC | Alarm rate | Alarms |
|---|---:|---:|---:|---:|
| ddos-dtree-dedup-pos1374 | 0.5000 | 0.5028 | 0.27% | 1,224 |
| dos-histgb-dedup-pos1840 | 0.5000 | 0.9832 | 23.55% | 108,181 |
| brute_force-gb-dedup-pos942 | 0.5000 | 0.6660 | 0.16% | 756 |
| botnet-histgb-dedup-pos1431 | 0.5000 | 0.8202 | 0.00% | 16 |
| infiltration-histgb-dedup-pos147 | 0.9970 | 0.8790 | 0.30% | 1,394 |

## Flow ensemble (max probability, union alarm)

- Ranking AUC: 0.9700
- Union alarm: F1 0.745, precision 0.966, recall 0.607, FPR 1.34%

| Label | Flows | Alarms | Rate |
|---|---:|---:|---:|
| BENIGN | 282,296 | 3,795 | 1.34% |
| DoS Hulk | 158,449 | 97,480 | 61.52% |
| DoS GoldenEye | 7,567 | 6,818 | 90.10% |
| DoS Slowloris | 3,592 | 1,388 | 38.64% |
| DoS Slowhttptest - Attempted | 3,361 | 553 | 16.45% |
| DoS Slowhttptest | 1,730 | 924 | 53.41% |
| DoS Slowloris - Attempted | 1,705 | 71 | 4.16% |
| DoS Hulk - Attempted | 575 | 145 | 25.22% |
| DoS GoldenEye - Attempted | 77 | 75 | 97.40% |
| Heartbleed | 11 | 0 | 0.00% |

## Text (EFE baseline-v6)

- Margin threshold: 1.2164
- Calibration: null
- Fixed-margin alarm: precision 0.000, recall 0.000, F1 0.000, FPR 0.00%
- Calibrated @0.5: precision 0.000, recall 0.000, F1 0.000, FPR 0.00%

## Fused

| Arm | Threshold | AUC | F1 | Precision | Recall | FPR |
|---|---:|---:|---:|---:|---:|---:|
| fused @0.5 | 0.5000 | 0.9700 | 0.754 | 0.936 | 0.631 | 2.72% |
| fused best-F1 | 0.1221 | 0.9700 | 0.924 | 0.931 | 0.917 | 4.25% |
| OR of alarms | - | - | 0.745 | 0.966 | 0.607 | 1.34% |

| Label | Flows | Fused alarms | Rate |
|---|---:|---:|---:|
| BENIGN | 282,296 | 3,795 | 1.34% |
| DoS Hulk | 158,449 | 97,480 | 61.52% |
| DoS GoldenEye | 7,567 | 6,818 | 90.10% |
| DoS Slowloris | 3,592 | 1,388 | 38.64% |
| DoS Slowhttptest - Attempted | 3,361 | 553 | 16.45% |
| DoS Slowhttptest | 1,730 | 924 | 53.41% |
| DoS Slowloris - Attempted | 1,705 | 71 | 4.16% |
| DoS Hulk - Attempted | 575 | 145 | 25.22% |
| DoS GoldenEye - Attempted | 77 | 75 | 97.40% |
| Heartbleed | 11 | 0 | 0.00% |
