# Flow + HTTP fusion evaluation

- Pair directory: `data\processed\fusion\cic-ids-2017-wednesday`
- Flows: 459,363 (labeled 459,363, positives 177,067)
- HTTP requests: 0
- Flows with HTTP text: 0
- Flow threshold source: `val-f1`

## Flow models

| Model | Threshold | AUC | Alarm rate | Alarms |
|---|---:|---:|---:|---:|
| ddos-dtree-dedup-pos1374 | 0.9991 | 0.5028 | 0.28% | 1,288 |
| dos-rf-dedup-pos18396 | 0.7333 | 0.9457 | 16.54% | 75,957 |
| brute_force-gb-dedup-pos942 | 1.0000 | 0.6687 | 0.00% | 0 |
| botnet-histgb-dedup-pos1431 | 0.5000 | 0.4991 | 0.12% | 540 |
| infiltration-histgb-dedup-pos147 | 0.3279 | 0.7790 | 0.00% | 7 |

## Flow ensemble (max probability, union alarm)

- Ranking AUC: 0.9470
- Union alarm: F1 0.586, precision 0.961, recall 0.421, FPR 1.07%

| Label | Flows | Alarms | Rate |
|---|---:|---:|---:|
| BENIGN | 282,296 | 3,009 | 1.07% |
| DoS Hulk | 158,449 | 64,346 | 40.61% |
| DoS GoldenEye | 7,567 | 4,926 | 65.10% |
| DoS Slowloris | 3,592 | 3,164 | 88.08% |
| DoS Slowhttptest - Attempted | 3,361 | 553 | 16.45% |
| DoS Slowhttptest | 1,730 | 1,485 | 85.84% |
| DoS Slowloris - Attempted | 1,705 | 70 | 4.11% |
| DoS Hulk - Attempted | 575 | 2 | 0.35% |
| DoS GoldenEye - Attempted | 77 | 0 | 0.00% |
| Heartbleed | 11 | 0 | 0.00% |
