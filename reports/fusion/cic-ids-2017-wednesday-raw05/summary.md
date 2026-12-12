# Flow + HTTP fusion evaluation

- Pair directory: `data\processed\fusion\cic-ids-2017-wednesday`
- Flows: 459,363 (labeled 459,363, positives 177,067)
- HTTP requests: 0
- Flows with HTTP text: 0
- Flow threshold source: `val-f1`
- Flow score space: `raw` (raw threshold 0.5)

## Flow models

| Model | Threshold | AUC | Alarm rate | Alarms |
|---|---:|---:|---:|---:|
| ddos-dtree-dedup-pos1374 | 0.5000 | 0.5028 | 0.28% | 1,288 |
| dos-histgb-dedup-pos1840 | 0.5000 | 0.9832 | 23.61% | 108,436 |
| brute_force-gb-dedup-pos942 | 0.5000 | 0.6660 | 0.16% | 756 |
| botnet-histgb-dedup-pos1431 | 0.5000 | 0.8202 | 0.12% | 563 |
| infiltration-histgb-dedup-pos147 | 0.5000 | 0.8790 | 2.11% | 9,670 |

## Flow ensemble (max probability, union alarm)

- Ranking AUC: 0.9700
- Union alarm: F1 0.754, precision 0.936, recall 0.631, FPR 2.72%

| Label | Flows | Alarms | Rate |
|---|---:|---:|---:|
| BENIGN | 282,296 | 7,685 | 2.72% |
| DoS Hulk | 158,449 | 97,489 | 61.53% |
| DoS GoldenEye | 7,567 | 6,826 | 90.21% |
| DoS Slowloris | 3,592 | 3,372 | 93.88% |
| DoS Slowhttptest - Attempted | 3,361 | 568 | 16.90% |
| DoS Slowhttptest | 1,730 | 1,525 | 88.15% |
| DoS Slowloris - Attempted | 1,705 | 1,697 | 99.53% |
| DoS Hulk - Attempted | 575 | 148 | 25.74% |
| DoS GoldenEye - Attempted | 77 | 75 | 97.40% |
| Heartbleed | 11 | 0 | 0.00% |
