# Flow + HTTP fusion evaluation

- Pair directory: `data\processed\fusion\cic-ids-2017-friday`
- Flows: 67,696 (labeled 67,696)
- HTTP requests: 145,137
- Flows with HTTP text: 0

| View | Threshold | ROC-AUC | PR-AUC | F1 | Precision | Recall | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| flow (at_frozen) | 0.3356 | 0.9757 | 0.9774 | 0.981 | 0.978 | 0.985 | 4.59% |
| flow (at_0_5) | 0.5000 | 0.9757 | 0.9774 | 0.000 | 0.000 | 0.000 | 0.00% |
| flow (best_f1) | 0.3610 | 0.9757 | 0.9774 | 0.982 | 0.978 | 0.985 | 4.53% |
