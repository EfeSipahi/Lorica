# Flow + HTTP fusion evaluation

- Pair directory: `data\processed\fusion\cic-ids-2017-tuesday`
- Flows: 296,842 (labeled 296,842, positives 6,972)
- HTTP requests: 0
- Flows with HTTP text: 0
- Flow threshold source: `val-f1`

## Flow models

| Model | Threshold | AUC | Alarm rate | Alarms |
|---|---:|---:|---:|---:|
| ddos-dtree-dedup-pos1374 | 0.9991 | 0.4998 | 0.04% | 104 |
| dos-histgb-dedup-pos1840 | 0.6667 | 0.9085 | 0.44% | 1,311 |
| brute_force-gb-dedup-pos942 | 1.0000 | 0.9518 | 0.00% | 0 |
| botnet-histgb-dedup-pos1431 | 0.5000 | 0.4995 | 0.11% | 316 |
| infiltration-histgb-dedup-pos147 | 0.3279 | 0.6163 | 0.00% | 11 |

## Flow ensemble (max probability, union alarm)

- Ranking AUC: 0.9115
- Union alarm: F1 0.000, precision 0.001, recall 0.000, FPR 0.60%

| Label | Flows | Alarms | Rate |
|---|---:|---:|---:|
| BENIGN | 289,870 | 1,740 | 0.60% |
| FTP-Patator | 3,972 | 0 | 0.00% |
| SSH-Patator | 2,961 | 0 | 0.00% |
| SSH-Patator - Attempted | 27 | 2 | 7.41% |
| FTP-Patator - Attempted | 12 | 0 | 0.00% |
