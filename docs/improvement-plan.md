# Improvement plan (after v3)

## Site profile v2 summary (9 December 2026)

The approved plan "site profile v2" ran all steps, 1 to 8 (the optional open-appsec replay,
step 6, ran last). All jobs ran one at a time under the 8 GB limit (peak 4.2 GB, the step 6
report).
Details: [site profile](site-profile.md#version-2-which-features-and-which-mechanism) and
[model results](model-results.md#site-profile-v2).

| Step | What ran | Result | Commits |
|---|---|---|---|
| 1–2 | Data of the 80 validation sites (learning and evaluation halves, attack, hard attack and contamination), one scoring pass with 5 seeds; features F0–F5, mechanisms M1–M5, 11 tests | Three cookies give 81% of the validation false alarms; 68% of the false-alarm values were seen exactly in learning | `9d0933b` |
| 3–5 | 400 combinations on validation; decision by the rule in the script | **No shadow-mode candidate**: the cut reaches 72%, but at most 24% without the 2 largest-gain sites (rule: 25%) | `2b3ecf2` |
| 4 | Simulated clients (C = 20/50/200) and poisoning | Client counting works exactly for M1; M3 and M4 leak below k; the cap protects most attacks | `9b29620` |
| 7, 7b | Test-set report (after the decision) | Detection falls on every set (up to −15 points on SR-BH); CSIC "add an alarm": 96.7% detection but 11.2% false alarms | `9b29620` |
| 7 (cause) | Why SR-BH loses detection | M3 removes the known short n-grams of the path (median 41% of the positive score); the SQL pieces alone stay below the threshold. Not exact values: only 30 of 2,177 were seen in learning | `85b43a5` |
| 6 | open-appsec learning on the same data (45 minutes, interval 5 minutes, 12 simulated ids per site) | open-appsec High+ false alarms 26.5% → 14.0%, detection −1.6/−1.8 points; ours 2.07% → 0.74% (M1), detection 99.0% / 79.7% (hard: open-appsec 87.3%) | `ac64931` |
| 8 | Docs | – | the docs commit after `9b29620` |

Check first: the profile remembers repeated values of one browser session; it does not
generalize. A useful test needs real traffic of many users with a client identity. Until then, no
stage 2 goes into the main system.

## Morning summary (night of 8 to 9 December 2026)

The approved night plan ran from 02:41 to about 04:20. All planned jobs ended without an error under the
8 GB memory limit, one at a time. Nothing was pushed to main, no pull request was opened, and the
course report did not change. The validation sets made every decision; the test sets are only
reported.

| Step | What ran | Decision | Commits |
|---|---|---|---|
| 1. B6 | Normalization 3 (line breaks stay visible); 11,986 new attack values (CRLF, SQL with words, out-of-band commands, template injection); `training-set-v6`, 5 seeds, check sets; the final `baseline-v6` with the test evaluation, both rules, the open-appsec sample and the error analysis | **Kept by the written rule**: v6 replaces v5 as the main linear model (main system: `baseline-v6` OR path rule OR deser rule). **Warning:** the validation false alarms rose in every seed (0.92% → 2.01%); the rule does not call it clear only because the v5 seeds spread widely | `e67fd60`, `27110a8`, `5fc22c0` |
| 2. Stricter deser rule | `deser_strict.py` on 904,142 non-test normal requests and the B4 check set | **No change**: the normal traffic has no Java stream (no evidence), and the variant loses 4 of 160 check attacks | `d765817` |
| 3. Site profile | Design document ([site profile](site-profile.md)) and a validation prototype | **Not kept**: false alarms 2.07% → 0.69% with no detection loss, but a targeted poisoning hides 109 of 110 attacks (the profile counts requests, not sources). My first poisoning check had a fault (it could not fail); v2 corrects it before the decision | `d35f0aa` |
| 4. Docs | This summary, [model results](model-results.md#step-b6-line-breaks-and-syntax-gaps), [site profile](site-profile.md), a short v6 note in the README | – | the docs commit after `d35f0aa` |

Check first:

1. **The cost of v6.** About 1 point more validation false alarms (seed 2026: 1.51% → 1.85%).
   Most new ones are normal text with SQL-like words (`… and (max-aspect-ratio: 1/1)`, `order
   lookup`), not line breaks. On the test sets (reporting only): ATRDF false alarms 0.05% → 1.78%
   (paths `/login/admin/password/<number>`), SR-BH 6.97% → 8.00%, ModSec-WP cmdi 61.8% → 48.3%.
2. **The gains of v6** (test sets, optimistic because the kinds came from test-set misses): SR-BH
   X-WAD 43.5% → 51.6%, ATRDF with the deser rule 59.6% → 66.8% (cmdi 100%), CSIC 19.6% → 23.7%,
   ModSecurity logs (model alone) 30.1% → 58.3%. The B6 check set: 54.2% → 95.6%. ATRDF CRLF stays
   low (12.7%): its log-injection lines look normal after the line break.
3. **Your decision:** move the course report to v6, or keep v5 there because of the false alarms.
   A possible next step: normal values with SQL-like words (as B5 did), tested on validation with
   the same rule.

Written on 4 December 2026, updated on 9 December 2026. This plan comes from the v3 results in
[model results](model-results.md) and the [open-appsec comparison](openappsec-comparison.md). It
lists the known causes of missed attacks and false alarms, and a fix for each cause.

Status: step 1 (the test method), step A and steps B1–B4 are done. Each fix was tested alone with
5 seeds. Baseline v4 has the fixes that were kept: both B1 fixes and the cmdi and log4shell data
of B4 (see [baseline v4](#baseline-v4-done-6-december-2026)). Not kept: B2, B3 (also not on v4,
and not only for `${` values) and the deserialization data of B4. A deserialization rule on the
decoded structure is reported beside the model. The threshold method stays "distinct": the
method "request" with split scoring for `${` values adds injected-test false alarms, so there is no
v4.1 (see [threshold method](#threshold-method-and-ecml-false-alarms-done-6-december-2026)). An
error analysis of the ECML false alarms gives the next false-alarm fixes. Step B5 (more varied
normal values) is kept by its rule: v5 replaces v4 as the main linear setting (see
[step B5](#step-b5-more-varied-normal-values-done-6-december-2026)), and `baseline-v5` is the final
model since 7 December 2026 ([baseline v5](model-results.md#baseline-v5)). Step B6 (line breaks
and syntax gaps, 9 December 2026) is kept by its rule, with a warning about validation false
alarms: `baseline-v6` is now the main linear model ([baseline v6](model-results.md#baseline-v6)).
A stricter deserialization rule and a site profile (two versions) were tested on validation and
not kept. Open: the other ECML
fixes and the CNN with more seeds. The character CNN and v4 + CNN (6 December 2026) do not replace v4: the mean of the two
logits wins on validation, but gives many false alarms on other sites (CSIC, ECML), which
validation cannot see ([v4 + CNN](model-results.md#v4--cnn)).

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

### Step 1: done (4 December 2026)

- **Feature cache** (`scripts/feature_cache.py`): the n-gram counts of each training field, made
  one time and kept on disk (git ignores the folder). The rows are exactly the rows of
  `model_features.transform()` (tested). Size: 3.29 GB for `training-set-v2`, 3.68 GB for
  `training-set-v3`. Only one cache is on disk at a time. After the runs we deleted it.
- **Seed runs** (`scripts/seed_runs.py`): one fixed setting (a preset), no grid, 5 seeds. The
  seed sets the training order and the `random_state` of the model. Each seed gets its own
  thresholds on validation. All seed models score each test set in one pass.
- **Check:** seed 2026 gives exactly baseline-v2 and baseline-v3 (the same coefficients,
  thresholds and test results).
- **One change at a time:** switches for origins, type cap, weights, alpha, passes, extra feature
  columns, base64 and the threshold method. None of them needs a new training set. New training
  data (the fixes below) needs a new training set and a new cache. See the
  [test method](model-plan.md#test-method-seed-runs). Step A (below) ran them.
- **Results:** [seed runs](model-results.md#seed-runs).

Measured times. The memory peak includes the file cache; the limit was 6.2 GB of RAM and
1.5 GB of swap.

| Work | v2 | v3 | Before |
|---|---|---|---|
| Make the cache (4 processes) | 130 s | 159 s | About 123 s in each pass |
| Load the cache | 23 s | 31 s | – |
| Train one seed (3 passes) | 44–46 s | 45–59 s | Grid of v3: 22.3 min |
| Validation and injected test, 5 seeds | 49 s | 64 s | – |
| Six test sets, 5 seeds | 369 s | 403 s | 7 min for one model |
| Seed run in all (5 models) | 11.3 min | 12.8 min | v3 grid and scoring of one model: about 29 min |
| Memory peak: cache / seed run | 5.6 / 5.8 GB, swap 0 / 0.06 GB | 5.2 / 6.2 GB, swap 0 / 0.1 GB | Training: 7.5 GB with swap |

So 5 v3 models, scored on all test sets, now take about 16 minutes with the cache. Before, the
v3 grid and the scoring of the chosen model took about 29 minutes.

What the seed runs show:

- One run is not enough. v2 option C on SR-BH found 32–73% over the 5 seeds. v3 on the
  ModSecurity logs found 17–31%.
- With v3, a gain of less than about 1 point on validation, or 2–3 points on most test sets, is
  inside the seed spread. A fix must give more than this to count as a gain.
- The first v3 run (ModSec-WP 82.5%) is outside the range of the 5 seeds (90.3–92.7%). That run
  had 18 fewer training fields. So small changes of the training set can matter more than the
  seed, or 5 seeds are not enough. We cannot tell which yet.

### Step A: done (4 December 2026)

We trained v3 again 8 times, each time with one v3 change turned off, with the same 5 seeds as
`seeds-v3` (2026–2030). One more run turned off three changes together. Each run took 12–15
minutes; with the cache (159 s), all runs took about 2 hours. The threshold method, options B and
C and the path rule needed no run: `seeds-v3` has them. Details and tables:
[ablations](model-results.md#ablations-one-change-at-a-time). Commands:
[one change at a time](model-plan.md#one-change-at-a-time).

An effect is "clear" when at least 4 of 5 seeds agree in sign and the mean is larger than the
v3 seed spread. What the ablations show:

- **ECML false alarms (option B, 7.8% → 11.6%):** no single change is a clear cause. Swap values,
  the sqrt weight and alpha 1e-6 cause it together: with all three off, ECML false alarms fall to
  3.1%. But then the validation threshold goes back to the v2 level, and detection falls
  everywhere (validation option C 98.4% → 91.2%, ModSec-WP option B 92.1% → 78.3%). Any one of
  the three keeps the threshold low, so a single run shows only a small effect. Of the three,
  alpha 1e-6 has the most stable single effect (all 5 seeds, and a lower ECML AUC with option B).
- **ModSec-WP (option B, 81% → 92%):** swap values are the clear single cause (+3.6 points with
  option B, +7.3 with option C). With option C, the type cap (+4.2) and alpha 1e-6 (+3.1) are
  clear too.
- **No measurable effect:** the decoding-pass feature and the length feature. URL values give
  only fewer option B false alarms on ModSec-WP and ATRDF; base64 gives only a small AUC loss on
  SR-BH X-WAD (test sets only).
- **Validation:** no single change hurts it measurably. The three changes together clearly help
  it (option C detection +7.2 points, AUC +0.014).
- **v4 base: v3 as it is** (not trained; it is the same as v3). The fixes below are measured
  against it. Fewer ECML false alarms must come from the fixes (normal header values), because
  undoing the three changes also removes the detection.
- **For the test method:** one change at a time can hide changes that stand in for each other.
  Test such groups together too. Inside v3, the ECML false alarms of each seed follow its
  validation threshold.
- **Memory limit:** after a restart of WSL, the limit of the README did nothing. The command now
  has `--slice=lorica.slice` and a test.

### Step B1: done (5 December 2026)

Two fixes for false alarms: normal `http://` URLs (origin `url-http`) and normal values of
standard request headers (origin `header-std`, made from the HTTP standards by
`scripts/header_values.py`). Both are new normal training rows in `training-set-v3-b1`. Without
the two origins, the training rows are exactly those of `training-set-v3` (checked row by row,
and seed 2026 gives exactly `baseline-v3`). Three runs with the 5 seeds of `seeds-v3`: each fix
alone and both. Each run took about 12.5 minutes. The cache, the check run, the three runs and
the comparison took 43 minutes together, plus the build of the training set. Details and tables:
[step B1](model-results.md#step-b1-http-urls-and-standard-header-values). Commands:
[fix runs](model-plan.md#fix-runs-step-b1).

What B1 shows:

- **SR-BH:** the cookie `http://www.example.com` is no longer a false alarm in any seed. SR-BH
  X-WAD false alarms fall from 3.90% to 0.31% (both fixes, clear).
- **But about half of the v3 SR-BH detection came from this normal cookie.** Many SR-BH attack
  requests carry the same cookie, and v3 marked them because of it. With the fix, SR-BH X-WAD
  detection falls from 72.1% to 42.3% (clear): this is the real detection of the payloads. At
  1% false alarms on the set, the model now finds 47.2% instead of 24.5% (clear). So the v3
  SR-BH numbers were too high, and later runs must compare SR-BH only with runs that have the
  `http://` fix.
- **ECML:** with header values, no seed has the `Cookie2: $Version="2"` false alarms (v3: 3 of 5
  seeds, about 1,000 requests each). The ECML false-alarm rate does not fall measurably: the
  other ECML false alarms are random synthetic values, not standard header values. So the
  earlier claim that `Cookie2` made most of the ECML false alarms of v3 (11.8% for
  `baseline-v3` on the whole test set) was wrong: `Cookie2` was about 2.8 points of it.
- **Validation:** no measurable change of detection. Option B false alarms rise by about 1 point
  with each fix alone (clear), mainly because one frequent consent cookie is above the threshold
  in more seeds.
- **Other test sets:** no measurable change.
- **Recommendation (open for a decision):** take both fixes into the v4 base. **Decision:**
  both are in v4.

### Steps B2 and B3: done (5 December 2026)

Two changes of the scoring, with no training: a threshold for each location (B2) and long values
scored in parts (B3). `scripts/scoring_runs.py` scored the 5 seed models of `b1-both` again (all
variants, 17 minutes) and the 5 models of `seeds-v3` (B2 only, 7 minutes). Memory peak: 2.0 GB
for the main process, plus about 0.2 GB for each of the 4 worker processes.
The script also scores in the old way, and all 1,264 compared numbers are equal to the seed
runs. Details and tables: [steps B2 and B3](model-results.md#steps-b2-and-b3-a-threshold-for-each-location-long-values-in-parts).
Commands: [scoring runs](model-plan.md#scoring-runs-steps-b2-and-b3).

How B2 shares the budget: with the one threshold, 16–35 distinct normal validation values are
above it (option C, per seed). B2 allows the same number, and each location gets the same share
of its own distinct values above its threshold (0.025–0.05%). Locations with fewer than 2,000
distinct normal values take the threshold of all values together.

What B2 and B3 show:

- **B2 makes the false alarms much worse.** The normal validation headers have few distinct
  values and low scores, so the header threshold falls far below the one threshold (−1.8 to 0.6
  against 0.9 to 3.2). Then any header value that validation does not have is an alarm: ECML
  false alarms 10.9% → 73.7% (`Cookie2: $Version="0"`–`"9"`), CSIC 0.02% → 80% (one old
  User-Agent in all requests), SR-BH X-WAD 0.3% → 8.6%, all clear. The AUC falls on all sets.
  The same with the `seeds-v3` models (ECML 11.1% → 92.0%) and with the method request.
  Validation shows only +0.7 points of false alarms. **Recommendation: do not take it.**
- **B3 does not fix ATRDF log4shell** (0.7% → 0.3% window, 0.6% split). The plan expected that
  the payload alone scores high. But the ATRDF payloads have a long web address inside the
  expression (`${jndi:ldaphttps://<site>/uploads/<hash>.exe}`), and the expression alone scores
  −2.5 to 0.0 (median per seed), below the threshold. A short `${jndi:ldap://evil.example.com/a}`
  scores 2.4–5.1. The training set has only 98 log4shell rows, mostly `fake.domain`, so the
  fix belongs to the attack data (step B4). After B1 the same short payload scores 0.4–3.5
  points lower than with v3 (mean 2.2), probably because the normal `http://` URLs made web
  addresses look more normal.
- **B3 costs detection with the v3 threshold method:** parts of long normal values score higher,
  so the thresholds rise (seed 2026: 1.34 → 2.62 window, 2.45 split), and detection falls
  (validation −1.2 / −0.9, ModSec-WP −9.2 / −8.0, both clear). At the same validation
  false-alarm rate (method request), no change is measurable. Of the two methods, validation
  chooses split (it loses less), but the difference is small. **Recommendation: do not take
  it now.**
- **v4 base: unchanged** by B2 and B3 (`b1-both` if the B1 fixes are taken).

### Step B4: done (6 December 2026)

New attack training data for three weak types, each as its own origin of `training-set-v3-b4`
(`b1-both` plus the new rows): deserialization (`b4-deser`, 3,622 rows, a new type), cmdi
(`b4-cmdi`, 7,998 rows) and log4shell (`b4-log4shell`, 3,198 rows). All public cmdi lists in
`data/raw` were already in use, so `scripts/attack_samples.py` makes all values: inert samples
with reserved hosts, harmless commands, and deserialization samples that do not work (format
markers, class names as text, random filler). After the labeling rules and the removal of
attack-value copies (19) and test-set matches (17, same text or skeleton): 1,500
deserialization, 4,964 cmdi and 2,000 log4shell values, split 80/10/10 by skeleton. The val part
makes a small check set (865 requests) for reporting. Without the B4 origins, the rows are those
of `training-set-v3-b1`, and seed 2026 gives exactly seed 2026 of `b1-both`. Four runs with the 5
seeds: each addition alone and all three (12–14 minutes each; all steps about 70 minutes).
The three types were chosen from test-set errors, so the test results of this step are not a
fair estimate. Details and tables:
[step B4](model-results.md#step-b4-attack-data-for-deserialization-cmdi-and-log4shell).
Commands: [fix runs with attack data](model-plan.md#fix-runs-with-attack-data-step-b4).

What B4 shows:

- **Validation does not change measurably** with any addition. It has only 6 log4shell
  requests and no deserialization request, so the evidence is the check set and the test sets.
- **log4shell:** ATRDF log4shell 0.7% → 36.8% (clear). The ATRDF expression alone now scores
  high (found in 80–85%); the rest of the misses are the long URLs around it (the B3 problem).
  Check set 18% → 99%. No clear cost except a small ModSec-WP AUC loss (−0.0039).
- **cmdi:** SR-BH X-WAD cmdi +6.4 (clear), SR-BH and ModSecurity logs gains (clear with option
  B), check set 49% → 97%. Costs: ECML detection at 1% false alarms on the set −6.9 (clear),
  small ATRDF and CSIC false-alarm rises.
- **deser:** the ATRDF cookie attacks are found (0% → 99.8%), but only through the name
  `builtins.eval` in the pickle (13,921 of the 13,954 attacks have it; 7 train values too).
  Pickle objects with other names are found in 0–17.5%. And a real Java object in a cookie of
  one injected-test site becomes a false alarm (injected-test false alarms 0.30% → 1.48%,
  clear). Also SR-BH cmdi −14.8 and ECML ranking −9.4 (clear).
- **All three:** worse than cmdi and log4shell: the deser costs stay, and the log4shell gain
  halves, because the types share the same 25% of the attack weight under the type cap.
- **Recommendation (open for a decision):** take the cmdi and log4shell rows into the v4 base,
  after one confirmation run of the two together; do not take deser in this form. Next for
  log4shell: the B3 split scoring on the new models (scoring only).
- **Decision (6 December 2026):** cmdi and log4shell are in v4; deser is not. cmdi and log4shell
  each had a clear gain on the type they were made for (SR-BH cmdi, ATRDF log4shell) and on the
  check set, and only small costs. deser is dropped because the model learned only one class
  name (`builtins.eval`), not the format, and because a real Java object in a cookie became a
  false alarm (a clear cost on the injected test).

### Baseline v4: done (6 December 2026)

v4 is the v3 setting (no grid) on `training-set-v4`: the B1 fixes (`url-http`, `header-std`) and
the B4 cmdi and log4shell rows. `--version v4` of `build_training_set.py` and `train_model.py`
and `seed_runs.py --preset v4` make it; the defaults stay v3. 5 seeds (`seeds-v4`), the final
model `baseline-v4` (seed 2026, the same as seed 2026 of the seeds), and the open-appsec sample.
Details: [baseline v4](model-results.md#baseline-v4).

- **cmdi and log4shell work together:** ATRDF log4shell 0.65% → 32.10% against `b1-both`
  (clear), check set cmdi 96.5% and log4shell 98.1%.
- **Costs against `b1-both` (clear):** ECML detection at 1% false alarms on the set −7.0,
  ModSec-WP AUC −0.0058, ATRDF false alarms +0.25 and CSIC false alarms +0.04.
- **Against v3:** SR-BH X-WAD detection −28.5 and false alarms −3.55 (clear; the B1 cookie
  effect), ATRDF detection +3.8 (clear), validation +0.34 (not measurable).

### B3 on v4 and the deserialization rule: done (6 December 2026)

- **B3 on v4 (scoring only, 17 minutes): not kept.** Split scoring finds the ATRDF log4shell
  expression now (32.10% → 58.29%, +26.19, clear), but with the v4 threshold method it lowers
  validation detection clearly (−0.91, 5/5) and costs detection on ModSec-WP (−7.44), ECML
  (−6.06) and CSIC (−2.21). With the method request, only the ATRDF ranking gain is clear (+4.43
  at 1% on the set). The clear loss on validation, the only fair set, decides: B3 stays out.
  Details: [B3 on v4](model-results.md#step-b3-on-v4-long-values-in-parts).
- **Split only for values with `${` (`b3-split-jndi-v4`): not kept, by a small margin.** ATRDF
  log4shell 32.10% → 69.06% (+36.96, clear), ATRDF +3.51 (distinct) and +4.11 (request), both
  clear. But with the v4 threshold method, validation detection falls by 0.19 (5/5, spread 0.18:
  clear), because normal template values with `${` get parts that raise the distinct threshold.
  With the method request, validation does not change and no other set changes measurably. A
  "v4.1" (v4 with this scoring, no new training) needs a decision on the threshold method first.
- **open-appsec sample with the rules** (`openappsec-compare-v4-rules`): ATRDF 32.0% → 54.6% with
  the deserialization rule, no false alarm; at open-appsec's false alarms 70.5% (open-appsec
  63.9%). No change on the other sets.
- **Deserialization rule (`scripts/deser_rules.py`): reported beside the model.** It flags a
  serialized object by its structure (pickle with a global lookup and a call, Java object stream,
  PHP object, .NET BinaryFormatter or `$type`, node-serialize), with static parsing only. No
  alarm on validation and on the training fields, so no allow-list. ATRDF: 39.01% → 59.69% with
  v4 OR rule (the cookie attacks 0.09% → 99.84%), no new false alarm. No alarm on four other
  sets; 18 more attacks in the ModSecurity logs. Cost: the real Java cookie of one injected-test
  site (1.27% false alarms there). Details:
  [deserialization rule](model-results.md#deserialization-rule).

### Threshold method and ECML false alarms: done (6 December 2026)

- **Threshold method: v4 stays, no v4.1.** On the 5 v4 seed models, (b) the method request and
  (c) the method request with split-jndi scoring, each minus (a) v4 with the method distinct,
  paired by seed (`v4-request-vs-distinct`). (b): no measurable effect on any set, and its
  threshold moves much more between seeds (range 1.895 against 0.286). (c): ATRDF +4.19 (clear),
  but injected-test false alarms +0.25 (4/5, larger than the spread 0.18: clear). The rule set
  before the run needed (c) not worse on validation and on the injected test, so v4 keeps the
  method distinct. Details: [threshold method](model-results.md#threshold-method-and-v41).
- **ECML false alarms (analysis only, `ecml-false-alarms-v4`).** 4,635 of 35,006 normal requests
  (13.24%). In 92.7% only one field is above the threshold. Top fields: query 38.3%, headers
  27.7% (`Pragma` 20.2%, `Cache-Control` 4.5%, `User-Agent` 2.9%), cookies 18.7%, form body 14.9%.
  1,128 top values have the form `name='value'` (single quotes); 29.0% hold an attack word inside
  a random word (`boot.ini`, `etc`, `echo`). At most 324 (7.0%) are real-looking values. The
  single characters `'`, `\`, `)`, `<` have the largest score parts. The path rule adds 785 other
  normal requests (all `.mdb` files, pattern `db-dump`). The fixes below come from this analysis;
  each must be tested on validation. Details: [ECML false alarms](model-results.md#ecml-false-alarms).

### Character CNN (cnn-v1): done (6 December 2026)

A byte-level character CNN (`scripts/cnn_*.py`, PyTorch on the GPU) with the same training rows,
weights, normalization, threshold method (distinct) and scoring as v4. Seeds 2026–2028, paired
with the same seeds of `seeds-v4` (`cnn-v1-vs-v4`). Detection / false alarms in %, option C:

| Set | v4 | CNN |
|---|---|---|
| Validation | 98.69 / 1.05 | 99.45 / 0.33 |
| Injected test | 98.98 / 0.32 | 99.37 / 0.47 |
| ModSec-WP | 92.82 / 0.51 | 95.43 / 19.27 |
| ECML | 92.77 / 12.87 | 92.71 / 14.99 |
| SR-BH X-WAD | 44.93 / 0.37 | 59.22 / 1.78 |
| ATRDF | 38.92 / 0.46 | 56.41 / 1.87 |
| CSIC | 19.51 / 0.05 | 18.94 / 0.45 |

**Verdict: mixed, the CNN does not replace v4.** It is better on validation and finds clearly
more on ATRDF (sqli 57 → 97, cmdi 47 → 92, log4shell 32 → 67) and SR-BH X-WAD, but each seed
marks one frequent normal value that it did not see in training as an attack (old Firefox and
WordPress User-Agents, accented CSIC names), so the false alarms on the test sets rise and change
much between seeds. Next: more varied normal training values, v4 combined with the CNN, and
5 seeds with a fixed number of epochs. Details: [character CNN](cnn-model.md).

### Step B5: more varied normal values: done (6 December 2026)

Both models gave false alarms on normal values that the open-appsec training traffic does not
have. `scripts/normal_values.py` makes such values from public knowledge (it reads no file):
User-Agents of many formats and versions (no scanner agents), `Pragma` and `Cache-Control`
directives and other standard header values, accented text (raw and percent-encoded), and short
values with an apostrophe or a backslash. Values with the same text or skeleton as a test-set field
or an attack value are removed. `training-set-v5` = v4 + 52,862 normal rows (the same validation
and test requests). **Caveat:** the kinds were chosen from the test-set error analysis, so the
test-set gains are optimistic.

Rule (set before the runs): kept when not clearly worse than the base on validation and on the
injected test.

| Set (option C, %) | v4 → v5 (5 seeds) | cnn-v1 → cnn-v5 (3 seeds) |
|---|---|---|
| Validation | 98.70 / 1.05 → 98.79 / 0.92 | 99.45 / 0.33 → 99.54 / 0.31 |
| Injected test | 98.99 / 0.33 → 99.06 / 0.28 | 99.37 / 0.47 → 99.50 / 0.96 |
| ECML | 92.84 / 12.87 → 92.27 / **11.72** | 92.71 / 14.99 → 94.79 / 16.43 |
| ModSec-WP | 92.69 / 0.47 → 91.57 / 0.40 | 95.43 / 19.27 → 93.48 / 4.22 |
| ATRDF | 39.03 / 0.29 → 39.50 / 0.04 | 56.41 / 1.87 → 58.00 / 0.03 |
| CSIC | 19.56 / 0.05 → 19.36 / 0.04 (AUC **0.61 → 0.71**) | 18.94 / 0.45 → 18.72 / 0.06 (AUC 0.44 → 0.72) |

- **Linear: kept.** No clear effect on validation or the injected test; clear: ECML false alarms
  −1.14 and CSIC AUC +0.10. On the B5 check set (unseen B5 values in normal requests) the false
  alarms fall from 8.45% to 0.99% (apostrophe and backslash values: 46.6% → 1.8%).
- **CNN: kept by the rule**, nothing clear with 3 seeds. Its false alarms on other sites are now
  low in every seed (ModSec-WP 3.3–5.5% instead of 3.4–50.7%), but the injected-test false alarms
  rose in 2 of 3 seeds. Details: [step B5](model-results.md#step-b5-more-varied-normal-values).

- **v5 linear + cnn-v5** (`v5-cnn-combo`, no training): the mean of the two probabilities is the
  best combination by its rule (validation 99.54 / 0.58, injected test 99.69 / 0.46), and with the
  v5 data it no longer fails on CSIC (0.08% false alarms). It still adds ECML false alarms (11.70 →
  18.09, clear), so the linear model stays the main model.

### Baseline v5: done (7 December 2026)

`baseline-v5` is seed 2026 of `seeds-v5` (the same coefficients and thresholds). On the whole test
sets, option C, against `baseline-v4`: ECML 92.63 / 13.24 → 92.82 / 11.01, CSIC AUC 0.61 → 0.74,
SR-BH X-WAD 42.94 / 0.32 → 43.49 / 0.32, ModSec-WP 92.96 / 0.27 → 93.21 / 0.54, ATRDF 39.01 /
0.01 → 38.96 / 0.05. With the deserialization rule, ATRDF 59.64 / 0.05. On the open-appsec sample,
at open-appsec's false alarms, v5 OR both rules finds 82.4% of ATRDF (v4 70.5%, open-appsec 63.9%).
Its validation false alarms are 1.51% (one cookie value gives 1.0 point; the seed range of v5 is
0.38–1.67%). Details: [baseline v5](model-results.md#baseline-v5).

### Bigger validation set: done (7 December 2026)

Step 1a: per-site false alarms of v5 and `cnn-v5` (5 seeds each); a site-balanced threshold does
not fix the CNN injected-test false alarms (1.02 → 1.08; v5 0.28). Step 1b:
`training-set-v5-val30` (sites 59/29/12: 203 validation sites instead of 80; the injected test is
the same file). The linear model on it (`seeds-v5-val30`) has no clear change on the injected
test against `seeds-v5` (0.28 → 0.43 false alarms, 4 of 5 seeds). Step 2, both models on the new
split with thresholds from its validation: the CNN 99.18 / 0.51 against the linear model 99.16 /
0.43 (no clear effect); v5 + CNN mean prob. has clearly more injected-test false alarms (0.76),
AND clearly fewer (0.08). By the rule set before the runs, the CNN is now the recommended main
model (with the deserialization and path rules). It is not stable over seeds (one seed 1.53%
injected-test false alarms), and on the test sets it finds more on ATRDF and SR-BH and less on
ECML and CSIC. Details: [bigger validation set](model-results.md#bigger-validation-set).

### Final CNN: done (7 December 2026)

Seed 2026 of `cnn-v5-val30` has a low threshold (0.36) because no block of near-copies sits at its
1% line; in three other seeds one validation site's image-server values set the threshold near 6.
No bug. By the validation rule, seed 2026 is the final CNN (`cnn-final-val30`). Its injected-test
false alarms are 1.53% (new-split linear 0.27–0.51%), clearly higher, so **linear v5 + rules stays
the main system**; the CNN is an evaluated second model (ATRDF 52.8%, 73.5% with the deser rule;
SR-BH X-WAD 58.7%; ModSec-WP false alarms 3.5%). Details:
[final CNN](model-results.md#final-cnn-cnn-final-val30).

### Step B6 and baseline v6: done (9 December 2026)

Normalization 3 keeps a line break as one `\n` mark, and 11,986 generated attack values fill the
syntax gaps of the error analysis (CRLF and log lines, SQL with words, out-of-band commands,
template injection; reserved hosts, harmless commands). By the rule set before the run, v6 is kept:
the B6 check set rises from 54.2% to 95.6% (clear), and validation, the B4 and B5 check sets and
the injected test have no clear loss. But the validation false alarms rose in all 5 seeds (0.92% →
2.01%); the rule does not call it clear because the v5 spread is 1.29 points. `baseline-v6` (seed
2026): validation 98.80 / 1.85 (v5 98.77 / 1.51); SR-BH X-WAD 43.49 → 51.55; ATRDF with the deser
rule 59.64 / 0.05 → 66.80 / 1.78; CSIC 19.64 → 23.73. Details:
[step B6](model-results.md#step-b6-line-breaks-and-syntax-gaps) and
[baseline v6](model-results.md#baseline-v6).

### Stricter deserialization rule: done (9 December 2026)

A Java branch that alarms only for classes outside plain JDK data classes. No Java stream in
904,142 non-test normal requests, so no evidence; the variant also loses 4 of 160 B4 check attacks.
The rule does not change. Details:
[stricter deserialization rule](model-results.md#a-stricter-deserialization-rule).

### Site profile prototype: done (9 December 2026)

A per-site profile after the model that only lowers alarms (the open-appsec idea), on validation
sites. It removes two thirds of the false alarms, but a targeted poisoning hides almost every
poisoned attack, because it counts requests and not sources. Not kept; the design of a safe
profile (distinct sources, trusted sources) and of the CSIC mode is in [site profile](site-profile.md).

## Fewer false alarms

| Problem (v3) | Where | Fix |
|---|---|---|
| `http://www.example.com` in a WordPress cookie scores 3.95. The URL values that v3 added are almost all `https://` | SR-BH: 383 of 400 sampled false alarms | Add normal `http://` URLs too, and URLs with paths and parameters. **Done (B1):** no more such false alarms |
| `Cookie2: $Version="2"`: the `$`, `"` and `=` look like an injection | ECML: about 2.8 points of its 11.8% (`baseline-v3`, whole test set), in 3 of 5 seeds | Train with normal values of all standard headers, including the old cookie syntax (`$Version`, `$Path`). **Done (B1):** the `Cookie2` false alarms are gone with header values alone, but the ECML rate does not fall measurably |
| The cookie `ckm-ctx-sf=%2F`: the feature "decoded 1 time" makes it suspect | Validation: 31 requests | Remove the decoding-pass feature. It did not help detection ("decoded 2 times" got a negative weight). Step A: without it, no measurable change |
| One threshold for all locations | All sets | A threshold for each location (query, cookie, header, …), all set on validation. **Tried (B2): much worse.** The header threshold falls far below the others, and ECML and CSIC false alarms rise to 74–80% |
| Short random values with one `'`, `\`, `)` or `<` score high: single characters have large coefficients, and a short value has few n-grams | ECML (v4): the largest score parts of the 4,635 false alarms | Test on validation: a lower weight for 1-grams, n-grams of 2–5 characters, or a higher `min_chars` |
| `Pragma` and `Cache-Control` directives `name='value'`; old Mozilla `User-Agent` strings | ECML (v4): 934, 208 and 135 false alarms | Normal training values for these forms, like B1. Test on validation |
| Attack words inside random words (`yboot.ini`, `etct`) | ECML (v4): 1,343 false alarms | Normal values with words that hold attack words; a non-linear model. Test on validation |
| The path rule `db-dump` marks `.mdb` files | ECML (v4): 785 more normal requests | Narrow the pattern. Test on validation and the injected test |

## Better detection

| Problem (v3) | Where | Fix |
|---|---|---|
| log4shell inside a long URL: the many normal pieces of the URL outweigh the few attack pieces (the payload alone scores 4.55, inside the URL −3.42) | ATRDF log4shell: 1.7% (`b1-both`: 0.7%) | Score long values in parts (windows of about 100 characters, or split at `${`, `;` and `&`), and keep the highest part score. **Tried (B3): no effect.** The ATRDF expression itself has a long web address and scores low alone. **B4:** log4shell payloads with web addresses in training: ATRDF log4shell 0.7% → 36.8%, the expression alone is found in 80–85%. **B3 on v4:** split scoring finds 58.29% (+26.19, clear), but costs validation detection (−0.91, clear). Not kept |
| No deserialization attacks in training, so the decoded base64 text gets a low score (−2.45) | ATRDF cookie attacks | Add deserialization payloads from public lists: Java `rO0AB…`, PHP `O:8:"…"`, Python pickle. **Tried (B4):** ATRDF cookie attacks 0% → 99.8%, but only through the name `builtins.eval`; other pickle names 0–17.5%; a real Java cookie becomes a false alarm. Not recommended in this form. **Done instead:** a rule on the decoded structure (`scripts/deser_rules.py`): ATRDF cookie attacks 99.76% with no false alarm on validation or ATRDF |
| cmdi is still weak | ModSec-WP cmdi: 53% | More kinds of cmdi in training (`;`, `\|`, `$( )` and backticks in different forms). **Done (B4):** SR-BH cmdi +6.4 (clear), ModSec-WP cmdi +4.6 (not measurable), check set 49% → 97% |
| A linear model scores each piece alone | All sets | Later: a non-linear model (gradient boosting, or a character CNN on the GPU) |

## Order

1. Step 1: faster training, several seeds, one change at a time. Done, with step A.
2. The cheap fixes with the largest expected effect: `http://` URLs and normal header values
   (false alarms; done, step B1), a threshold for each location and long values in parts
   (done, steps B2 and B3; recommendation: take neither), no decoding-pass feature.
3. Attack data (step B4): deserialization, cmdi, and log4shell with web addresses. Done;
   cmdi and log4shell kept, deserialization dropped.
4. Baseline v4: v3 with the kept fixes (B1, B4 cmdi and log4shell). Done.
5. B3 split scoring on the v4 models (not kept) and a deserialization rule on the decoded
   structure (reported beside the model). Done.
6. Parts only for values with `${` (not kept: a small clear loss on validation with the
   distinct threshold), and the open-appsec sample with the rules. Done.
7. The threshold method: v4 keeps the method distinct; no v4.1 (request + `${` parts adds
   injected-test false alarms). The ECML false-alarm analysis. Done.
8. Step B5: more varied normal values (User-Agents, header directives, accented text,
   apostrophes and backslashes). Kept: v5 is the main linear setting. Done.
9. The final model `baseline-v5` (seed 2026 of `seeds-v5`): evaluation, thresholds, the
   deserialization rule and the open-appsec sample. Done (7 December 2026).
10. Next: the other ECML false-alarm fixes (tested on validation); the CNN with 5 seeds and a
    check of its injected-test false alarms; an allow-list per site for real serialized
    objects.
11. A bigger validation set (`training-set-v5-val30`) and the CNN with its thresholds. Done:
    the 5 CNN seeds pass the injected-test rule.
12. One final CNN (seed 2026, chosen on validation) with its evaluation, the rules and the
    open-appsec sample. Done: it fails the injected-test guard; linear v5 + rules stays main.
13. Next: a threshold rule that near-copies of one site cannot set (for example digits as `0` in
    the distinct key), tested on validation; a more stable CNN training (the seeds differ).
14. The threshold key "shape" (digits as `0`), on the 10 linear seed models, validation only.
    Done: not kept (it passes on the val30 split, not on the v5 split); "distinct" stays.
15. An error analysis of the main system on the test sets (`error_analysis.py`): misses and
    false alarms per set, to choose the next generated training data by category.
16. Step B6: normalization 3 and generated values for CRLF, SQL with words, out-of-band commands
    and template injection. Done (9 December 2026): kept by its rule, with a warning about
    validation false alarms.
17. The final model `baseline-v6`: evaluation, both rules, the open-appsec sample and the error
    analysis. Done.
18. A stricter deserialization rule (validation evidence only). Done: no change.
19. A site profile after the model (validation prototype and design). Done: not kept (poisoning).
20. Next: normal values with SQL-like words, to remove the new v6 false alarms (validation, the
    same rule); a site profile that counts distinct sources, when data with sources exists.
21. Site profile v2: six features, five mechanisms, simulated sources and poisoning, a test-set
    report and the CSIC "add an alarm" mode. Done (9 December 2026): no shadow-mode candidate (the
    gain is one site's repeated cookies). Next only with real multi-user traffic: exact values,
    M1, distinct clients and a cap.
