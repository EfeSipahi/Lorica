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
| ddos-dtree-dedup-pos1374 | 0.5000 | 0.5028 | 0.28% | 1,288 |
| dos-histgb-dedup-pos1840 | 0.5000 | 0.9832 | 23.61% | 108,436 |
| brute_force-gb-dedup-pos942 | 0.5000 | 0.6660 | 0.16% | 756 |
| botnet-histgb-dedup-pos1431 | 0.5000 | 0.8202 | 0.12% | 563 |
| infiltration-histgb-dedup-pos147 | 0.9970 | 0.8790 | 0.30% | 1,394 |

## Flow ensemble (max probability, union alarm)

- Ranking AUC: 0.9700
- Union alarm: F1 0.747, precision 0.972, recall 0.607, FPR 1.10%

| Label | Flows | Alarms | Rate |
|---|---:|---:|---:|
| BENIGN | 282,296 | 3,107 | 1.10% |
| DoS Hulk | 158,449 | 97,480 | 61.52% |
| DoS GoldenEye | 7,567 | 6,818 | 90.10% |
| DoS Slowloris | 3,592 | 1,390 | 38.70% |
| DoS Slowhttptest - Attempted | 3,361 | 553 | 16.45% |
| DoS Slowhttptest | 1,730 | 924 | 53.41% |
| DoS Slowloris - Attempted | 1,705 | 72 | 4.22% |
| DoS Hulk - Attempted | 575 | 147 | 25.57% |
| DoS GoldenEye - Attempted | 77 | 75 | 97.40% |
| Heartbleed | 11 | 0 | 0.00% |
