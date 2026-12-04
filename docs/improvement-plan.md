# Improvement plan (after v3)

Date: 4 December 2026. This plan comes from the v3 results in [model results](model-results.md)
and the [open-appsec comparison](openappsec-comparison.md). It lists the known causes of missed
attacks and false alarms, and a fix for each cause. The fixes are not done yet. Each fix will be
tested alone, after step 1.

A **false alarm** is a normal request that the model marks as an attack. **Detection** is the
share of attacks that the model finds.

## Decisions

- **CSIC 2010 is not a target.** Many CSIC "attacks" have no attack text: for example a letter
  in a postal code, or a changed parameter name. open-appsec also finds only about 21%. The
  labels do not look reliable. We still report CSIC, but we do not change the model for it.
- **Step 1 comes first:** a test method that can show whether a change helps. Then the fixes,
  one at a time.

## Step 1: the test method

1. **Several seeds.** One small change of the training set (18 fields) changed the training
   order, and ModSec-WP went from 82.5% to 91.9% (option C). Validation changed only from
   98.45% to 98.61%. So we train each version 3–5 times with different seeds, and we compare
   the mean and the range, not one run.
2. **One change at a time.** v3 had 9 changes together, so we could not measure most of them
   alone. Each new change gets its own run, with the seeds.
3. **Faster training.** Measured on v3, one pass over 1.62 M training fields takes about
   195 s:

   | Work | Per pass | Share |
   |---|---|---|
   | Make the n-grams and the hashes (4 processes) | about 123 s | 63% |
   | Train the 6 grid models (`partial_fit`) | about 53 s | 27% |
   | Check validation after the pass | about 15 s | 8% |

   - Make the features one time, keep them on disk, and use them again in each pass and each
     seed run.
   - For repeat runs, train only the setting that the grid chose (no grid).
   - Score all seed models in one pass over each test set.

   **The GPU does not help this model.** The slow part is text work in Python (n-grams and
   hashes), which a GPU cannot do. The model calculation is only about 27% of the time, and
   scikit-learn has no GPU support. The GPU becomes useful for a neural model, such as a
   character CNN.
4. **Take care with the test sets.** We found most problems below by looking at test-set
   errors. If we fix exactly these cases, the test results become too good. So each fix must
   be general, each choice comes from validation, and the report must say that we used the
   test errors for the analysis.

## Fewer false alarms

| Problem (v3) | Where | Fix |
|---|---|---|
| `http://www.example.com` in a WordPress cookie scores 3.95. The URL values that v3 added are almost all `https://` | SR-BH: 383 of 400 sampled false alarms | Add normal `http://` URLs too, and URLs with paths and parameters |
| `Cookie2: $Version="2"`: the `$`, `"` and `=` look like an injection | ECML: most of its 11.9% | Train with normal values of all standard headers, including the old cookie syntax (`$Version`, `$Path`) |
| The cookie `ckm-ctx-sf=%2F`: the feature "decoded 1 time" makes it suspect | Validation: 31 requests | Remove the decoding-pass feature. It did not help detection ("decoded 2 times" got a negative weight) |
| One threshold for all locations | All sets | A threshold for each location (query, cookie, header, …), all set on validation |

## Better detection

| Problem (v3) | Where | Fix |
|---|---|---|
| log4shell inside a long URL: the many normal pieces of the URL outweigh the few attack pieces (the payload alone scores 4.55, inside the URL −3.42) | ATRDF log4shell: 1.7% | Score long values in parts (windows of about 100 characters, or split at `${`, `;` and `&`), and keep the highest part score |
| No deserialization attacks in training, so the decoded base64 text gets a low score (−2.45) | ATRDF cookie attacks | Add deserialization payloads from public lists: Java `rO0AB…`, PHP `O:8:"…"`, Python pickle |
| cmdi is still weak | ModSec-WP cmdi: 53% | More kinds of cmdi in training (`;`, `\|`, `$( )` and backticks in different forms) |
| A linear model scores each piece alone | All sets | Later: a non-linear model (gradient boosting, or a character CNN on the GPU) |

## Order

1. Step 1: faster training, several seeds, one change at a time.
2. The cheap fixes with the largest expected effect: `http://` URLs and normal header values
   (false alarms), long values in parts (log4shell), no decoding-pass feature.
3. Deserialization and cmdi data.
4. Later: a non-linear model.
