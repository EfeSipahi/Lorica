# Per-attack-type transfer: CSE-CIC-IDS2018 → CIC-IDS2017

Each model is trained only on the 2018 capture day(s) where one attack
type occurs. Positives are that type's attack flows; negatives are benign
flows from the same day(s). Every other family on those days is dropped.
The model is calibrated and thresholded on a stratified 20% validation
slice of the same day(s), then applied unchanged to CIC-IDS2017.

## Source and training

| Type | Files | Rows | Attacks | Train rows | Train attacks | Val rows | Val attacks | Threshold |
|---|---|---|---|---|---|---|---|---|
| brute_force | 1 | 4,249,723 | 94,243 | 1,000,000 | 75,394 | 849,945 | 18,849 | 1.000 |
| dos | 2 | 9,642,899 | 1,839,623 | 1,000,000 | 250,000 | 1,928,580 | 367,925 | 0.500 |
| ddos | 2 | 9,909,542 | 1,374,371 | 1,000,000 | 250,000 | 1,981,909 | 274,874 | 0.055 |
| web | 2 | 8,924,483 | 438 | 1,000,000 | 350 | 1,784,897 | 88 | 0.053 |
| infiltration | 2 | 10,011,919 | 14,685 | 1,000,000 | 11,748 | 2,002,384 | 2,937 | 0.342 |
| botnet | 1 | 5,093,181 | 143,129 | 1,000,000 | 114,503 | 1,018,637 | 28,626 | 0.040 |

## Matching 2017 family vs 2017 benign

| Type | Target attacks | ROC-AUC | PR-AUC | F1 | Precision | Recall | FPR | F1 @ 0.5 | Brier | Recall @ 1% target FPR (oracle) |
|---|---|---|---|---|---|---|---|---|---|---|
| brute_force | 6,972 | 0.4997 | 0.0049 | 0.000 | 0.000 | 0.000 | 0.06% | 0.000 | 0.0054 | 0.000 |
| dos | 177,051 | 0.9369 | 0.6246 | 0.461 | 0.849 | 0.316 | 0.70% | 0.461 | 0.0719 | 0.461 |
| ddos | 95,144 | 0.4998 | 0.0628 | 0.000 | 0.000 | 0.000 | 0.03% | 0.000 | 0.0628 | 0.000 |
| web | 2,056 | 0.5000 | 0.0014 | 0.000 | 0.000 | 0.000 | 0.00% | 0.000 | 0.0014 | 0.000 |
| infiltration | 4,778 | 0.9795 | 0.7285 | 0.027 | 1.000 | 0.014 | 0.00% | 0.017 | 0.0033 | 0.840 |
| botnet | 1,787 | 0.7559 | 0.4963 | 0.365 | 0.283 | 0.511 | 0.16% | 0.538 | 0.0010 | 0.513 |

## All 2017 attacks vs 2017 benign

| Type | Target attacks | ROC-AUC | PR-AUC | F1 | Precision | Recall | FPR |
|---|---|---|---|---|---|---|---|
| brute_force | 289,513 | 0.4998 | 0.1693 | 0.000 | 0.052 | 0.000 | 0.06% |
| dos | 289,495 | 0.7486 | 0.4552 | 0.315 | 0.849 | 0.194 | 0.70% |
| ddos | 289,501 | 0.4998 | 0.1693 | 0.000 | 0.003 | 0.000 | 0.03% |
| web | 289,505 | 0.5000 | 0.1693 | 0.000 | 0.000 | 0.000 | 0.00% |
| infiltration | 289,440 | 0.9169 | 0.5839 | 0.001 | 1.000 | 0.001 | 0.00% |
| botnet | 289,386 | 0.5009 | 0.1720 | 0.007 | 0.300 | 0.003 | 0.16% |

## Cross-family ROC-AUC matrix

Each column is one 2018-trained model; each row is a 2017 family scored
against all 2017 benign flows. Families with fewer than 100 attacks are
omitted. This is a ranking diagnostic, not an operating point.

| 2017 family | Attacks | brute_force | dos | ddos | web | infiltration | botnet |
|---|---|---|---|---|---|---|---|
| dos hulk | 159,024 | 0.4997 | 0.9498 | 0.4998 | 0.5000 | 0.9302 | 0.4992 |
| ddos | 95,144 | 0.4997 | 0.4371 | 0.4998 | 0.5000 | 0.9315 | 0.4992 |
| dos goldeneye | 7,644 | 0.4997 | 0.9867 | 0.4998 | 0.5000 | 0.9313 | 0.4992 |
| dos slowloris | 5,297 | 0.4997 | 0.8073 | 0.4998 | 0.5000 | 0.6710 | 0.4992 |
| dos slowhttptest | 5,091 | 0.4997 | 0.5935 | 0.4998 | 0.5000 | 0.6534 | 0.4992 |
| infiltration - portscan | 4,735 | 0.4997 | 0.4371 | 0.4998 | 0.5000 | 0.9796 | 0.4992 |
| ftp-patator | 3,984 | 0.4997 | 0.4376 | 0.4998 | 0.5000 | 0.9303 | 0.4992 |
| ssh-patator | 2,988 | 0.4997 | 0.9425 | 0.4998 | 0.5000 | 0.4355 | 0.4992 |
| botnet | 1,919 | 0.4997 | 0.4371 | 0.4998 | 0.5000 | 0.9555 | 0.7559 |
| portscan | 1,547 | 0.5137 | 0.4801 | 0.4998 | 0.5000 | 0.9457 | 0.5121 |
| web attack - brute force | 1,365 | 0.4997 | 0.4956 | 0.4998 | 0.5000 | 0.9041 | 0.4992 |
| web attack - xss | 673 | 0.4997 | 0.4561 | 0.4998 | 0.5000 | 0.9308 | 0.4992 |

## Per-day recall at the frozen threshold

| 2017 date | brute_force | dos | ddos | web | infiltration | botnet |
|---|---|---|---|---|---|---|
| 2017-07-03 | FPR 0.03% | FPR 0.76% | FPR 0.02% | FPR 0.00% | FPR 0.00% | FPR 0.12% |
| 2017-07-04 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 |
| 2017-07-05 | 0.000 | 0.316 | 0.000 | 0.000 | 0.000 | 0.000 |
| 2017-07-06 | 0.000 | 0.002 | 0.000 | 0.000 | 0.010 | 0.005 |
| 2017-07-07 | 0.000 | 0.000 | 0.000 | 0.000 | 0.001 | 0.010 |

## Leakage audit

| Type | 2017 rows | Removed shared hashes | Removed attacks | Removed benign | Scored rows |
|---|---|---|---|---|---|
| brute_force | 1,712,807 | 2,455 | 36 | 2,419 | 1,710,352 |
| dos | 1,712,807 | 3,855 | 54 | 3,801 | 1,708,952 |
| ddos | 1,712,807 | 3,218 | 48 | 3,170 | 1,709,589 |
| web | 1,712,807 | 3,173 | 44 | 3,129 | 1,709,634 |
| infiltration | 1,712,807 | 3,429 | 109 | 3,320 | 1,709,378 |
| botnet | 1,712,807 | 2,669 | 163 | 2,506 | 1,710,138 |

The anti-join removes 2017 rows whose 77-feature hash also appears in that
type's 2018 cache. Near-duplicates that are not bit-identical cannot be
detected this way and remain a stated limitation.

## Caveats

- The web model is trained on 438 attack flows; treat its numbers as
  indicative only, not as a stable transfer result.
- Exact dedup collapses the 2018 FTP brute-force family to 46 unique
  feature vectors, so the brute_force model is effectively SSH-only.
  The cross-family matrix makes this visible.
- Each type uses one 20% validation slice to fit calibration and pick every
  threshold. The frozen operating point is therefore not robust to a
  different validation day.
- The 2018 source is the raw day files, so prevalence is the capture's own;
  the training sample is capped at 1,000,000 rows (250,000 positives) to
  keep fitting tractable.
- The 1% target-FPR row is an oracle diagnostic: its threshold is fitted on
  2017 labels and must not be read as a deployable result.
- The `infiltration` matching view is dominated by `Infiltration -
  Portscan` (4,697 of 4,778 target attacks). The pure `Infiltration`
  family has only 81 target attacks, so its numbers are noisy.
- A validation best-F1 threshold can collapse to 1.0 (no alarms) when the
  validation F1 is maximised by predicting nothing. Read the AUC and the
  cross-family matrix alongside the frozen-threshold row.
- A training-volume diagnostic (`training-volume-diagnostic.md`) re-runs the
  degenerate brute-force and DDoS types at 5,000 positives: DDoS matching
  AUC rises from 0.4998 to 0.9787 and SSH-Patator from 0.4997 to 0.9651.
  Large source samples overfit the 2018 environment; the paper's best-case
  tree models use 0.1–1% training volume.
- The controlled sweep (`volume-sweep.md`, `volume-sweep-findings.md`)
  covers all six types and shows the collapse is type- and model-specific:
  DDoS HistGB stays at AUC 0.9996 at 250k positives while RF drops to
  0.4998; RF declines only slightly on DoS and improves on botnet and
  infiltration; source dedup is essential for tree models on brute force.
  Threshold transport remains a separate failure even when ranking is
  near-perfect.

