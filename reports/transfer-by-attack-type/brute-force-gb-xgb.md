# Controlled training-volume sweep: 2018 → 2017

Fixed positive:negative ratio; only the positive budget changes. Each
model is calibrated on the same stratified 20% validation slice and
scored on the full 2017 target. `frozen` is the 2018 best-F1 threshold;
`val 1% FPR` is the validation 1% FPR threshold. `target` rows are
oracle diagnostics fitted on 2017 labels.

## brute_force — dedup source

| Requested positives | Actual pos | Actual neg | Model | Match AUC | Match F1 (frozen) | Match recall | Match FPR | Match F1 @ val 1% FPR | Match R @ val 1% FPR | Match target best-F1 | Match target R @ 1% FPR | Key-family AUC | All AUC | All target best-F1 |
|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 94 | 94 | 282 | ada | 0.7002 | 0.155 | 0.420 | 1.96% | 0.000 | 0.000 | 0.155 | 0.000 | 0.9802 | 0.4955 | 0.290 |
| 94 | 94 | 282 | dtree | 0.7002 | 0.155 | 0.420 | 1.96% | 0.000 | 0.000 | 0.155 | 0.000 | 0.9802 | 0.4955 | 0.290 |
| 94 | 94 | 282 | gb | 0.7034 | 0.204 | 0.420 | 1.32% | 0.204 | 0.420 | 0.204 | 0.000 | 0.9834 | 0.4987 | 0.290 |
| 94 | 94 | 282 | knn | 0.4694 | 0.000 | 0.000 | 0.40% | 0.000 | 0.000 | 0.010 | 0.000 | 0.4694 | 0.4705 | 0.290 |
| 94 | 94 | 282 | ncentroid | 0.2520 | 0.000 | 0.000 | 1.30% | 0.000 | 0.000 | 0.010 | 0.000 | 0.2539 | 0.2628 | 0.290 |
| 94 | 94 | 282 | svm | 0.6936 | 0.099 | 0.422 | 3.47% | 0.000 | 0.000 | 0.103 | 0.000 | 0.9779 | 0.4874 | 0.290 |
| 94 | 94 | 282 | xgb | 0.7022 | 0.209 | 0.420 | 1.28% | 0.209 | 0.420 | 0.209 | 0.000 | 0.9826 | 0.4972 | 0.290 |
| 942 | 942 | 2,826 | ada | 0.6923 | 0.000 | 0.000 | 0.61% | 0.099 | 0.422 | 0.126 | 0.158 | 0.9781 | 0.6274 | 0.397 |
| 942 | 942 | 2,826 | dtree | 0.5249 | 0.054 | 0.055 | 0.47% | 0.054 | 0.055 | 0.054 | 0.055 | 0.5613 | 0.4984 | 0.290 |
| 942 | 942 | 2,826 | gb | 0.9518 | 0.000 | 0.000 | 0.00% | 0.000 | 0.000 | 0.424 | 0.410 | 0.9929 | 0.5948 | 0.327 |
| 942 | 942 | 2,826 | knn | 0.4949 | 0.000 | 0.000 | 0.37% | 0.000 | 0.000 | 0.010 | 0.000 | 0.4949 | 0.4950 | 0.290 |
| 942 | 942 | 2,826 | ncentroid | 0.2531 | 0.000 | 0.000 | 0.59% | 0.000 | 0.000 | 0.010 | 0.000 | 0.2550 | 0.2639 | 0.290 |
| 942 | 942 | 2,826 | svm | 0.4877 | 0.001 | 0.003 | 2.78% | 0.001 | 0.003 | 0.010 | 0.000 | 0.4899 | 0.4888 | 0.290 |
| 942 | 942 | 2,826 | xgb | 0.9478 | 0.000 | 0.000 | 0.07% | 0.079 | 0.996 | 0.517 | 0.420 | 0.9966 | 0.5939 | 0.333 |
| 10,367 | 10,367 | 31,101 | ada | 0.4988 | 0.000 | 0.000 | 0.01% | 0.000 | 0.000 | 0.010 | 0.000 | 0.4988 | 0.4997 | 0.290 |
| 10,367 | 10,367 | 31,101 | dtree | 0.4996 | 0.000 | 0.000 | 0.09% | 0.000 | 0.000 | 0.010 | 0.000 | 0.4996 | 0.4999 | 0.290 |
| 10,367 | 10,367 | 31,101 | gb | 0.7066 | 0.000 | 0.000 | 0.01% | 0.000 | 0.000 | 0.330 | 0.420 | 0.9863 | 0.5025 | 0.290 |
| 10,367 | 10,367 | 31,101 | knn | 0.4934 | 0.000 | 0.000 | 0.48% | 0.000 | 0.000 | 0.010 | 0.000 | 0.4934 | 0.4996 | 0.290 |
| 10,367 | 10,367 | 31,101 | ncentroid | 0.2564 | 0.000 | 0.000 | 0.53% | 0.000 | 0.000 | 0.010 | 0.000 | 0.2582 | 0.2671 | 0.290 |
| 10,367 | 10,367 | 31,101 | svm | 0.4907 | 0.001 | 0.004 | 2.27% | 0.001 | 0.004 | 0.010 | 0.000 | 0.4934 | 0.4910 | 0.290 |
| 10,367 | 10,367 | 31,101 | xgb | 0.4984 | 0.000 | 0.000 | 0.07% | 0.000 | 0.000 | 0.010 | 0.000 | 0.4984 | 0.4989 | 0.290 |

## How to read this

- Compare rows within one type/arm across the positive budget. A falling
  AUC as volume grows is source overfitting.
- `frozen` uses the 2018 validation threshold unchanged. `target` columns
  are oracle diagnostics that separate ranking from threshold transport.
- The no-dedup arm intentionally keeps exact source duplicates. The 2017
  target still anti-joins all source hashes, so no target row is in train.
- The key-family AUC uses the largest matching 2017 family: `ssh-patator`
  for brute force, `dos hulk` for DoS, `ddos`, `web attack - brute force`,
  `infiltration - portscan` and `botnet`.

