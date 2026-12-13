# Training-volume diagnostic: why the full-size tree models overfit

The main per-attack-type report trains each model on up to 1,000,000 rows
(250,000 positives). That is much larger than the source fractions used by the
best cross-dataset tree models in D'hooge et al., *Sensors* 23(4):1846 (2023).
Their best generalized brute-force row is a GradientBoosting model trained on
**0.1%** of the source, with a 94.61 F1; the best generalized DoS row uses
**11%** and the paper explicitly reports sharp performance drops as tree
training volume grows.

This diagnostic re-runs the two degenerate types with a much smaller positive
budget. It is not a clean volume sweep — the negative count and the
positive:negative ratio also change — but it isolates the direction of the
effect.

| Type | Train rows | Positives | Matching AUC | Key family AUC | All-attacks AUC | Frozen F1 (recall) | Fixed 0.5 F1 (recall) | Oracle recall @ 1% FPR |
|---|---:|---:|---:|---|---:|---:|---:|---:|
| `brute_force` | 1,000,000 | 75,394 | 0.4997 | SSH 0.4997; FTP 0.4997 | 0.4998 | 0.000 (0.000) | 0.000 (0.000) | 0.000 |
| `brute_force` | 20,000 | 5,000 | **0.6864** | SSH **0.9651**; FTP 0.4773 | 0.4830 | 0.000 (0.000) | 0.000 (0.000) | 0.000 |
| `ddos` | 1,000,000 | 250,000 | 0.4998 | DDoS 0.4998 | 0.4998 | 0.000 (0.000) | 0.000 (0.000) | 0.000 |
| `ddos` | 20,000 | 5,000 | **0.9787** | DDoS **0.9787** | 0.6856 | 0.002 (0.001) | 0.293 (0.174) | 0.247 |

Artifacts:

- `runs/20261211-230310_transfer_brute_force_2018_to_2017/`
- `runs/20261211-233307_transfer_ddos_2018_to_2017/`

## Reading the table

1. **DDoS ranking jumps from chance to 0.979** when the positive budget drops
   from 250k to 5k. The same 150-tree Random Forest, same features, same day
   pair. The large sample lets the forest fit 2018-specific flood patterns;
   the small sample forces a coarser boundary that happens to capture the 2017
   DDoS family.
2. **Brute force recovers SSH but not FTP.** SSH-Patator AUC goes from 0.4997 to
   0.9651. FTP-Patator stays at 0.4773 because exact dedup collapses the 2018
   FTP family to 46 unique feature vectors; there is almost nothing to learn
   from it. The paper's raw 380,949-row brute-force subset retains duplicates,
   so its best-case model can memorize the repeated FTP signature.
3. **A good ranking does not fix the threshold.** At 5k positives the DDoS
   frozen best-F1 threshold (0.6665) still yields 0.1% recall; at fixed 0.5 the
   F1 is 0.293 (recall 0.174), and at the oracle 1% target FPR recall is 0.247.
   Calibration and threshold transport remain the deployment bottleneck even
   when AUC is 0.979.
4. **Small data is not automatically better.** The 5k DDoS model still has
   AUC 0.686 on all 2017 attacks, and the brute-force 5k model has all-attacks
   AUC 0.483. The gain is specific to the matching family, not general attack
   detection.

## Why this matches the paper

The paper's own conclusion is not "these models generalize well"; it is that
generalized performance is erratic and that in-dataset scores overestimate it.
Its best-case table is a best-of-12-algorithms, best-of-volume, best-of-scaling
selection. For brute force the selected rows are GradientBoosting/DecisionTree
at 0.1–1.0% training volume; for DoS the best row is AdaBoost at 11%. Our
single-RF, 1M-row protocol lands in the overfit regime the paper warns about.

## Next step: a controlled sweep

To make the volume claim rigorous and to reproduce the paper's best case:

- Hold the positive:negative ratio fixed (e.g. 1:3) and vary positives at
  1k, 5k, 25k, 75k (and for DDoS 1k, 5k, 25k, 250k).
- Train RF, HistGradientBoosting and LogisticRegression at each volume.
- Report matching-family AUC, all-attacks AUC, frozen-threshold F1, and
  oracle 1% target-FPR recall.
- For brute force, repeat with and without source dedup, clearly labelled.

That separates "training volume" from "class ratio" and from "model family",
and shows directly whether the repo can reproduce the paper's 94.6% brute-force
best case under its best-case configuration.
