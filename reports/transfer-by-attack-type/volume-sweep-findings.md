# Controlled volume sweep — findings (all six types)

Full tables: [`volume-sweep.md`](volume-sweep.md). Raw results:
`experiments/transfer-volume-sweep/volume_sweep.json` (87 fits).

Protocol: fixed positive:negative ratio (1:3), stratified **same-day 20%**
validation, same 2017 target for every row. `frozen` is the 2018 best-F1
threshold applied unchanged. `target best-F1` and `target R @ 1% FPR` are
oracle diagnostics that fit the threshold on 2017 labels; they separate
ranking from threshold transport.

## Volume response by type (matching AUC)

| Type | RF | HistGB | LogReg | Shape |
|---|---|---|---|---|
| `brute_force` | 0.692 → 0.706 → **0.500** | 0.655 → 0.492 → **0.707** | 0.516 → 0.682 → 0.675 | RF collapses at 75k; HistGB is erratic and recovers at 75k; LogReg stable |
| `dos` | 0.978 → 0.950 → **0.937** | 0.948 → 0.948 → **0.722** | 0.927 → 0.916 → **0.852** | RF slight decline; HistGB collapses at 250k; LogReg stable |
| `ddos` | 0.993 → 0.981 → **0.500** | 0.744 → 0.999 → **0.9996** | 0.986 → 0.977 → **0.861** | RF collapses at 75k; HistGB improves and stays near-perfect; LogReg stable |
| `web` | 0.523 → 0.504 | 0.500 → 0.500 | 0.516 → 0.512 | No signal at any volume; data-limited |
| `infiltration` | 0.978 → 0.986 | 0.980 → 0.900 | 0.957 → 0.937 | RF improves with volume; HistGB declines; LogReg mildly declines |
| `botnet` | 0.721 → 0.755 | 0.757 → 0.754 | 0.749 → **0.897** | All improve or hold; LogReg ranks best but is badly calibrated |

The arrows are the smallest, a mid volume, and the largest volume for that
type. They are not uniformly monotonic; the non-monotonic HistGB curve on
brute force is the clearest example.

## Best matching-family point per type

Selected by matching AUC; this is a best-case analysis, not a deployable
selection rule because it uses 2017 labels.

| Type | Config | Match AUC | Frozen F1 | Recall | FPR | Target best-F1 | Target R @ 1% FPR | All AUC |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `brute_force` | HistGB, 75k | 0.707 | 0.330 | 0.420 | 0.55% | 0.330 | 0.420 | 0.503 |
| `dos` | RF, 250k (main) | 0.937 | 0.461 | 0.316 | 0.70% | 0.644 | 0.461 | 0.749 |
| `dos` (high-F1, high-FPR) | RF, 1k | 0.978 | 0.794 | 0.923 | 5.01% | 0.805 | 0.377 | 0.909 |
| `ddos` | HistGB, 5k | **0.9998** | **0.997** | 0.996 | 0.02% | 0.998 | 1.000 | 0.666 |
| `web` | RF, 100 | 0.523 | 0.001 | 0.000 | 0.00% | 0.009 | 0.000 | 0.491 |
| `infiltration` | HistGB, 1k | 0.980 | 0.325 | 0.196 | 0.00% | 0.829 | 0.810 | 0.944 |
| `infiltration` | RF, 11k | 0.986 | 0.028 | 0.014 | 0.00% | 0.809 | 0.743 | 0.973 |
| `botnet` | HistGB, 100k | 0.754 | **0.643** | 0.473 | 0.00% | 0.673 | 0.508 | 0.502 |
| `botnet` | LogReg, 75k | 0.897 | 0.000 | 0.000 | 0.71% | 0.028 | 0.000 | 0.474 |

## What the sweep establishes

1. **There is no universal "too much data" law.** The volume response is
   type- and model-specific. RF collapses at 75k for brute force and DDoS but
   only declines slightly for DoS and *improves* for botnet and infiltration.
   HistGB is near-perfect on DDoS at 250k but collapses on DoS at 250k. LogReg
   is the most stable ranker.
2. **RF is the most volume-sensitive family here.** Its 25k → 75k drop on
   DDoS (0.981 → 0.500) and brute force (0.706 → 0.500) is the cleanest
   overfitting signal. HistGB and LogReg do not follow the same curve.
3. **Dedup matters most for tree models.** In the brute-force no-dedup arm,
   RF and HistGB stay at chance at every volume (AUC 0.493–0.500), while
   LogReg still recovers SSH (0.89–0.98). Dedup is better for LogReg at high
   volume too (SSH 0.945 at 75k versus 0.889 raw).
4. **Threshold transport is the dominant deployability problem.** Many rows
   have high AUC but low frozen F1: DDoS HistGB at 250k (AUC 0.9996, frozen
   F1 0.321), infiltration RF at 11k (AUC 0.986, frozen F1 0.028), botnet
   LogReg at 75k (AUC 0.897, frozen F1 0.000). The target best-F1 and target
   1% FPR columns show the ranking ceiling; the 2018 validation threshold does
   not transport.
5. **Web is data-limited, not volume-limited.** With 438 source attacks (350
   training positives), every model is at chance at every volume. This is not
   a valid transfer result.
6. **The paper's pattern is reproduced in kind, not in magnitude.** The best
   cross-dataset points are specific model/volume combinations (HistGB at 5k
   for DDoS, HistGB at 75k for brute force), not the largest RF. That is the
   same selection effect D'hooge et al. report; it is not evidence that the
   77 features are useless.

## Best deployable-looking points

These are the points where the frozen threshold is actually usable on 2017:

- **DDoS — HistGB, 5,000 positives:** AUC 0.9998, frozen F1 0.997, FPR
  0.02%, target 1% FPR recall 1.000. This is the strongest result in the
  whole suite.
- **DoS — RF, 250,000 positives:** AUC 0.937, frozen F1 0.461, FPR 0.70%.
  If a higher F1 is worth a 5% FPR, RF at 1k gives F1 0.794.
- **Infiltration — HistGB, 1,000 positives:** AUC 0.980, frozen F1 0.325,
  FPR 0.00%, target best-F1 0.829 and target 1% FPR recall 0.810. RF at 11k
  ranks better (AUC 0.986) but its frozen threshold collapses.
- **Botnet — HistGB, 100,000 positives:** AUC 0.754, frozen F1 0.643, FPR
  0.00%. LogReg ranks better (0.897) but is unusable at the frozen threshold.
- **Brute force — HistGB, 75,000 positives:** SSH-Patator AUC 0.987, frozen
  F1 0.330, FPR 0.55%. FTP remains unlearnable after dedup (46 unique
  vectors).
- **Web:** no usable point.

## Caveats

- The "best" points are selected on 2017 AUC, so they are best-case analysis.
  A deployment needs a target-unlabeled or source-held-out selection rule.
- Validation is a stratified 20% of the **same 2018 day(s)**, not a held-out
  day. Calibration and threshold quality are likely optimistic.
- The no-dedup arm exists only for brute force; its validation can contain
  exact duplicates of training rows by design.
- The target anti-joins all exact source hashes, so no 2017 row is in training
  or validation in any arm.
