# Lorica: how we developed the project

**Development report and presenter notes, BIL4107** (12 December 2026)

This report tells the story of the project: what we tried, in which order, what happened, and why
we kept or dropped each step. The [course report](course-report.md) gives the method and the
results in the usual paper form, and [final results](final-results.md) gives all final numbers in
one file (generated from the manifests). Section 9 has the presenter notes: a talk outline, a
slide list and likely questions with answers.

All numbers are per request, in %, as **detection / false alarms** at the validation threshold,
unless a line says otherwise.

## 1. The project in one page

**Goal.** Find web attacks (SQL injection, XSS, command injection, path traversal, log4shell and
others) inside HTTP requests, with few false alarms on real normal traffic, on datasets that the
model never saw, and say which part of the request caused the alarm. Lorica is a detector only; it
does not block traffic.

**Idea.** A splitter cuts each request into **fields** (the path, each parameter, each cookie,
each header). A model scores each field, and the **request score** is the highest field score. So
an alarm always names the field that caused it.

**Data.** Normal training traffic: 1.04 million real browsing requests from 692 websites
(open-appsec WAF Comparison Project). Attack training data: about 111,000 public attack values,
which we **inject** into one field of a real normal request. Six public test sets (CSIC 2010,
SR-BH 2020, ECML/PKDD 2007, ModSec-WP, ATRDF, 30-day ModSecurity logs) only give scores; they never
set a threshold or a choice.

**Final system** (the "main system"):

```
request -> splitter -> fields -> normalize -> char 1-5-grams -> logistic regression (baseline-v6)
        -> request score = max field score -> alarm if score > threshold (1% on validation)
        OR sensitive-path rule (file probes such as /.env)
        OR deserialization rule (serialized objects, static structure check)
```

Beside it: a **byte CNN** on the GPU (second model) and a **site profile** (an experimental
learning stage after the model, the open-appsec idea).

**Final numbers of the main system** (`baseline-v6` OR both rules, seed 2026; from
[final results](final-results.md)):

| Set | Detection / false alarms |
|---|---|
| Validation (80 sites) | 98.8% / 1.85% |
| Injected test (81 other sites) | 99.2% / 1.65% (model alone 0.39%) |
| ModSec-WP | 92.7% / 0.47% |
| ECML/PKDD 2007 | 92.6% / 12.18% |
| ATRDF | 66.8% / 1.78% |
| SR-BH 2020 (X-WAD labels) | 52.1% / 0.55% |
| CSIC 2010 | 28.7% / 0.03% |
| ModSecurity logs (attacks only) | 92.5% |

**Against open-appsec** (same 5,000 + 5,000 samples per set, open-appsec at its default blocking
level High): Lorica finds more on CSIC (29.2% against 20.8%), ModSec-WP (92.6% against 86.7%) and
ECML (92.5% against 20.2%, but with 12.6% false alarms), about the same on ATRDF (62.8% against
63.9%) with far fewer false alarms (1.98% against 12.74%), and fewer false alarms on every set
except ECML. open-appsec finds more on SR-BH (63.2% against 53.4%).

**What we are most proud of** is the method around the model: one common data format, an exact
overlap check against all test sets, thresholds from validation only, a "swap" control, and a
paired 5-seed test with a decision rule written before each run. This method found a dataset
shortcut (Section 3.8) that a single run had hidden.

## 2. Timeline

From the git history of the repository (56 commits up to 9 December, then this final phase).

| Date (2026) | Phase | Result |
|---|---|---|
| 6–13 Oct | First small experiment (now in `archive/`): a logistic regression with a parameter search | 69.7% recall, but 29% false alarms |
| 30 Oct | Dataset research, download script, the name "Lorica" | The list of candidate datasets |
| 14–24 Nov | Common data format, data preparation plan, value extraction, converters, splitter decisions | One format for all datasets |
| 30 Nov–2 Dec | Attack and swap requests (split by site and payload group); converters, test sets, overlap check | The training set design |
| 3 Dec | Field-level injection, **baseline v1 and v2**, evaluation script | First field-level models |
| 4 Dec | open-appsec comparison; **v3** (distinct threshold, option C, path rule); feature cache; **seed runs**; step A ablations | The evaluation method |
| 5 Dec | Steps **B1** (found the SR-BH shortcut), **B2** and **B3** (not kept) | Honest SR-BH number |
| 6 Dec | **B4** inert samples → **v4**; deserialization rule; threshold methods; **CNN v1**; **B5** → **v5**; course report draft | Rules beside the model; CNN |
| 7 Dec | CNN with 5 seeds; v5 final with rules and open-appsec; bigger validation set (val30); **final CNN** | v5 + rules stays main; CNN second |
| 9 Dec | Error analysis; shape threshold (not kept); **B6** → **v6**; stricter deser rule (no change); **site profile v1 and v2** | v6 main; profile not in main |
| 12 Dec | **Final site profile** configuration, component and demo; final results file; final reports | This report |

## 3. The phases: problem → what we tried → result → decision

### 3.1 First experiment and dataset research (October)

- **Problem.** The first small experiment found 69.7% of the attacks, but with 29% false alarms.
  Our dataset research showed that at a real attack rate of about 0.77%, this gives a precision of
  only about 1.8%: almost every alarm would be false.
- **What we learned.** The public HTTP datasets are small, old or have wrong labels, and each one
  has its own shape (header order, generator artefacts). A model can learn that shape and not the
  attack. The false-alarm rate matters as much as the detection rate.
- **Decision.** Start again with (1) real normal traffic from many sites, (2) many datasets in one
  format, (3) test sets that never decide anything, and (4) a fixed false-alarm rate. The old
  experiment moved to `archive/`.

### 3.2 Data: 13 datasets in one common format (November – 2 December)

- **What we did.** Converters for 13 public datasets into JSON Lines records (requests, attack
  values, fields). Each output folder has a `manifest.json` with hashes and counts, so the data can
  be rebuilt and compared. Git keeps only the manifests (size, and several sources have no
  license).
- **Attack values.** Six payload sources. We read random samples of each source and type and made
  every fix a rule (never a hand edit). The merge keeps 112,730 attack values.
- **Overlap check.** Exact text against all six test sets: 1,723 attack values removed (1,467
  because of ModSec-WP, which was probably built from the same public lists). No open-appsec request
  equals a test request.
- **Why it matters.** Without this check, a test score can be a memory score.

### 3.3 Field-level injection and baseline v1, v2 (3 December)

- **Design.** The 692 sites are split 80/10/10 into training, validation and injected-test sites
  (531 / 80 / 81). The attack values are split 80/10/10 by a hash of a payload "skeleton" (lower
  case, digits as `0`), so near-copies stay on one side. An attack value replaces the value of one
  field of a real request (a table gives the locations for each attack type).
- **Swap control.** Validation and the injected test also have **swap** requests: one field gets a
  normal value from another site by the same steps. If swap requests gave more alarms than
  untouched ones, the model would have learned "something was replaced", not "attack". It passed
  (v2: 0.6% against 0.45%).
- **Model.** Logistic regression (SGD, log loss) on hashed character 1–5-grams of the normalized
  value, plus one column per location.
- **v1 → v2.** No scoring of values shorter than 3 characters (the cookie value `/` had set the v1
  threshold), `+` as a space (SR-BH SQL injection in the path: about 5% → 89%), normal header values
  in training. SR-BH X-WAD 8.9% → 72.6%, ECML 65.2% → 87.7%.

### 3.4 open-appsec comparison (4 December)

- **What we did.** Replayed 55,000 sampled requests (5,000 normal and 5,000 attacks per test set)
  through open-appsec (NGINX, web-attack engine only), with canary requests to check that no event
  was lost. Later models are scored on the same saved replay.
- **Limits.** The training data of open-appsec's model is unknown; its online learning saw the test
  traffic; "at open-appsec's false alarms" sets our threshold on the test sample, which favours us.

### 3.5 Baseline v3 (4 December)

Nine changes, each for a measured v2 problem. The most important:

- **The "distinct" threshold.** In v2, one common value set the 1% threshold (`Accept: */*`, whose
  `/*` and `*/` look like SQL comments). Now each distinct (location, value) of the top field counts
  once, so one frequent value cannot set the threshold.
- **Option C: all headers.** ATRDF puts log4shell into fixed headers such as `Sec-Fetch-Dest`.
- **Sensitive-path rule.** File probes such as `/.env` have no payload; a value model cannot see
  them. A short list, written from general knowledge before the v3 test results.
- Swap values and normal URL values in training, a cap of 25% per attack type, decoding-pass and
  length features, base64 decoding, a small grid on validation.

### 3.6 Seed runs and the "clear" rule (4 December)

- **Problem.** v3 was trained twice by accident, with only 18 more fields in the second training
  set. Validation moved from 98.45% to 98.61%, but ModSec-WP moved from 82.5% to 91.9%. One run
  is not enough to compare versions.
- **What we did.** Every version or change is trained with 5 seeds (2026–2030). The effect of a
  change is paired by seed. An effect is **clear** only when at least 4 of 5 seeds agree and the
  mean is larger than the seed spread of the base. A **feature cache** made this affordable (5 v3
  models on all test sets: about 16 minutes instead of about 29 for one model).
- **Decision rules are written before each run** (in the script docstring or the plan), so a result
  cannot change the rule.

### 3.7 Step A: ablations of v3 (4 December)

- Each run turned off one v3 change. Swap values, the type cap and the distinct threshold helped
  clearly; the path rule added 64.9 points on the ModSecurity logs but 2.3 points of ECML false
  alarms.
- **Lesson.** Three changes (swap values, sqrt weight, alpha 1e-6) **stand in for each other**:
  alone each shows a small effect, together they give +7.2 points of validation detection, and the
  ECML false alarms (1.4% → 11.1%) are the price. So fewer false alarms had to come from data fixes.

### 3.8 Step B1 and the dataset shortcut (5 December)

- **What we did.** Normal `http://` URLs (v3 had almost only `https://`) and standard header values
  from the HTTP standards.
- **What we found.** In v3, the normal WordPress cookie
  `comment_author_url_<hash>=http://www.example.com` was the top field of about 15,000 SR-BH false
  alarms per seed, **and the top field of 195,600 of 373,896 detected attack requests**. Many SR-BH
  attack requests carry this normal cookie. With the fix, SR-BH X-WAD detection fell from 72.1% to
  42.3% and the false alarms from 3.90% to 0.31%, but the ranking became much better (detection at
  1% on the set 24.5% → 47.2%).
- **Lesson.** A lower number can be the honest one. The AUC did not show the problem; reading the
  top field of the alarms did. Field-level explanation found a shortcut that a request-level model
  would hide.

### 3.9 Steps B2 and B3: not kept (5 December)

- **B2, a threshold per location.** The validation headers have few distinct values, so the header
  threshold fell far down: ECML false alarms 10.9% → 73.7%, CSIC 0.02% → 80%. Dropped.
- **B3, long values in parts** (for log4shell inside long ATRDF values): no gain, and detection fell
  on ModSec-WP (−8 to −9 points). Dropped.

### 3.10 Step B4, baseline v4 and the deserialization rule (6 December)

- **Problem.** Three weak types: ATRDF cookie attacks (base64 Python pickle objects, 0%), ATRDF
  log4shell (0.7%), ModSec-WP cmdi (50%). The public lists had no more examples.
- **What we did.** A generator made **inert samples**: reserved example hosts only, harmless
  commands, deserialization samples that cannot work. A check set from the same generator.
- **Result.** log4shell kept (ATRDF log4shell 0.7% → 36.8%), cmdi kept (SR-BH cmdi +6.4).
  **Deserialization samples dropped:** the model learned one class name (`builtins.eval` in
  13,921 of 13,954 ATRDF attacks), not the format, and a real Java object in a cookie of one
  injected-test site became a false alarm in all 5 seeds.
- **Decision.** v4 = B1 + cmdi + log4shell. For serialized objects, a **static rule** that reads the
  structure of the format (pickle opcodes listed with `pickletools.genops`, Java stream headers, PHP
  object syntax, .NET markers), never runs a deserializer. ATRDF: 39.0% → 59.7% with no rule false
  alarm on validation or ATRDF.

### 3.11 Threshold methods and ECML false alarms (6 December)

- We compared the "request" and "distinct" threshold methods with seeds; "distinct" stays (the
  later shape-threshold study found it 2–3 times more stable over seeds than "request"). ECML false alarms come from synthetic random values with quotes and
  brackets; real normal data cannot teach that they are normal.

### 3.12 The character CNN (6–7 December)

- **Why.** A linear model scores each n-gram alone; a CNN can see order and context.
- **What we did.** A byte CNN on the GPU (GTX 1660 Ti), same fields, same thresholds, same rules.
- **Result.** More detection on ATRDF and SR-BH, but each seed marked some frequent unseen normal
  values as attacks (ModSec-WP false alarms up to 50% in one seed before B5).
- **Bigger validation set (val30).** The CNN false alarms on unseen sites came from 14–33 of the 81
  injected-test sites, and validation had only 80 sites. A new split moved a quarter of the
  training sites to validation (203 sites). With it, the CNN seeds passed the injected-test rule.
- **Final CNN** (`cnn-final-val30`, seed 2026, chosen on validation only): 1.53% injected-test false
  alarms, clearly more than the linear model on the same split, so by the rule written before the
  choice it is the **second model**, not the main one. With the rules it finds 73.5% of ATRDF (main
  system 66.8%) but has 3.50% false alarms on ModSec-WP.

### 3.13 Step B5 and baseline v5 (6–7 December)

- **Problem.** Both models gave false alarms on normal values that the open-appsec traffic does not
  have (old User-Agents, cache headers, accented text, short values with `'` or `\`).
- **What we did.** 52,862 normal rows from public knowledge; values that a test set has were removed.
- **Result.** Kept by the rule: ECML false alarms 12.9% → 11.7% (clear), CSIC AUC 0.61 → 0.71
  (clear). On normal values with an apostrophe or backslash, v4 marks 46.6%, v5 1.8%.

### 3.14 Error analysis and the shape threshold (9 December)

- **Error analysis of the main system** (v5): CRLF injection was **invisible** (normalization changed
  a line break into a space; about 24,300 misses); syntax gaps (SQL with words, out-of-band
  commands, template injection); 93% of CSIC misses have no attack syntax at all (wrong values, not
  attack text); ATRDF XSS samples have no payload; SR-BH labels are noisy.
- **Shape threshold** (digit runs as `0` in the distinct key): passed only on one split (5/5 seeds
  on val30, 1/5 on the v5 split). Not kept.

### 3.15 Step B6 and baseline v6 (9 December)

- **What we did.** Normalization version 3 keeps line breaks visible (one `\n` mark), and 11,986
  generated attack values for CRLF, SQL with words, out-of-band commands and template injection.
- **Result (5 seeds).** Clear gains: ATRDF +6.1 (cmdi +53), CSIC +3.8, ModSecurity logs +13.2.
  B6 check set 54% → 96%.
- **Cost.** Validation false alarms rose in every seed (mean 0.92% → 2.01%; seed 2026 1.51% →
  1.85%) and ATRDF false alarms 0.05% → 1.78% (path values). The rule does not call the
  validation rise "clear" only because two v5 seeds are high.
- **Decision.** Kept by the written rule, with this warning in all documents: v6 buys more
  detection with about 1 point more validation false alarms. Most new false alarms are normal text
  with SQL-like words (for example a CSS media query cookie `(min-width: 1024px) and (...)`). A
  possible fix (B7: normal values with such words) is future work.

### 3.16 A stricter deserialization rule (9 December)

- Tested a stricter variant. No change on normal traffic (it has no Java streams), and it lost 4 of
  160 check attacks. Not kept.

### 3.17 The site profile: a learning stage after the model (9–12 December)

- **Idea** (from open-appsec). Many false alarms are the same normal values of one site again and
  again. A second stage can learn the normal values of each site and **lower** a model alarm on a
  known value. It never lowers a rule alarm, and never an alarm far above the threshold (the
  **cap**), so a strong attack cannot be learned away.
- **v1 prototype: not kept.** A poisoning test (attack requests mixed into learning) hid 109 of 110
  attacks. Lesson: a learning stage needs protection against poisoning.
- **v2: a full study.** 80 validation sites, learning half and evaluation half, features F0–F5,
  mechanisms M1–M5, simulated clients (C = 20/50/200), poisoning tests, test-set report, comparison
  with open-appsec's own learning. Result: false alarms 2.07% → 0.74% at best, but the written rule
  needed a cut of 25% **without the 2 sites with the largest gain**, and the best was 24%. **No
  shadow-mode candidate.** Why: the gain comes from a few cookies of one or two sites; the profile
  remembers exact values and does not generalize; n-gram mechanisms (M3) lose detection (SR-BH
  −15 points) because they subtract short common n-grams.
- **Final configuration (12 December).** The safest design that v2 wrote down, fixed before the
  run: **exact values** per (site, page template, location, name), known from at least **k = 3
  different clients**, **cap = threshold + 1**, rule alarms never lowered, a client with any
  suspicious learning request is not learned at all. Implemented as a component
  (`scripts/site_profile_final.py`, class `SiteProfile`) and a live demo
  (`scripts/demo_profile.py`). Validation false alarms 2.13% → 0.88% with 0.01 points of detection
  loss; 1–2 attacker clients hide nothing; the test sets change by at most 0.19 points. Details:
  Section 6.3.
- **Status.** Experimental and honest: it works on our data, but it is **not in the main system**,
  because the validation gain is one recorded browser session per site; real multi-user traffic is
  needed to measure it.

## 4. Design choices and why

| Choice | Why | What it costs |
|---|---|---|
| Score each field, request score = max | Real normal traffic + injected payloads become training data; each alarm names its field; less dataset shape | More fields = more chances for a false alarm (20 fields × 0.1% ≈ 2%) |
| Inject public payloads into real normal requests | No public dataset has real requests with labelled attack positions at scale | The model learns what the injection makes; the swap control checks it |
| Split by site and by payload skeleton | No site and no near-copy payload on both sides; no leak | Smaller training set |
| Exact overlap check with all test sets | A test score must not be a memory score | 1,723 attack values lost |
| Thresholds from validation only, 1% | Test sets measure transfer; they never decide | The test-set false-alarm rate is not fixed |
| "distinct" threshold | One frequent value cannot set the threshold | The validation false alarms vary per seed |
| Linear model as the main model | Fast on a CPU, explainable (n-gram weights), stable | Scores each n-gram alone (no context) |
| Rules only for what a value model cannot see | File probes and serialized objects have no attack text | Two small rules to maintain |
| Static rules (no code runs) | Safety: never run a deserializer on untrusted data | Truncated objects give no alarm |
| 5 seeds, paired, "clear" rule, rules written first | One run can move a test set by 9 points; prevents keeping noise | 5× the training time (feature cache helps) |
| Inert generated samples, reserved hosts only | Safe attack data; nothing can execute | The model learns the generator's forms |
| Manifests with hashes for every output | Anyone can rebuild and compare | Some bookkeeping |

## 5. What did not work, and what we learned

| Attempt | What happened | Lesson |
|---|---|---|
| v2 "request" threshold | One value (`Accept: */*`) set it | Count distinct values |
| One training run per version | ModSec-WP moved 9 points with 18 more fields | Use 5 seeds |
| Turning off v3 changes one by one | Each looked useless alone | Changes can stand in for each other |
| v3 SR-BH 72% | Half came from a normal cookie | Read the top fields; a lower honest number is better |
| B2 per-location thresholds | ECML false alarms 73.7% | Few distinct validation values make a bad threshold |
| B3 long values in parts | No gain, less detection | The payload itself had a long URL |
| B4 deserialization samples | Learned one class name | Use a structural rule, not samples |
| CNN as main model | Unstable, failed the injected-test guard | A better model needs a better validation set first |
| Shape threshold | Passed on one split only | Check a change on more than one split |
| Stricter deser rule | No change, lost 4 check attacks | Simpler is enough |
| Site profile v1 | Poisoning hid 109 of 110 attacks | A learning stage needs a cap and client counting |
| Site profile v2 | Gain = one site's cookie | Measure without the largest-gain sites |

## 6. Final results

All final numbers: [final results](final-results.md). The most important ones:

### 6.1 The linear model from v1 to v6 (option C, seed 2026)

| Version | Validation | CSIC | SR-BH X-WAD | ECML | ModSec-WP | ATRDF |
|---|---|---|---|---|---|---|
| v1 (option B) | 91.3 / 0.39 | 8.5 / 0.00 | 8.9 / 0.10 | 65.2 / 3.62 | 74.2 / 0.05 | 26.6 / 0.00 |
| v2 | 96.3 / 0.35 | 15.2 / 0.00 | 33.2 / 0.17 | 85.5 / 3.60 | 78.4 / 0.04 | 32.7 / 0.00 |
| v3 | 98.6 / 0.45 | 24.3 / 0.02 | 74.0 / 3.95 | 93.1 / 14.13 | 91.9 / 0.44 | 37.7 / 0.01 |
| v4 | 98.6 / 0.46 | 24.5 / 0.06 | 43.5 / 0.40 | 92.8 / 15.48 | 93.0 / 0.28 | 39.0 / 0.01 |
| v5 | 98.8 / 1.51 | 24.6 / 0.05 | 44.0 / 0.40 | 93.0 / 13.31 | 93.2 / 0.55 | 39.0 / 0.05 |
| v6 | 98.8 / 1.85 | 28.7 / 0.03 | 52.1 / 0.55 | 92.6 / 12.18 | 92.7 / 0.47 | 46.1 / 1.78 |

(Model OR path rule from v3 on; without the deserialization rule. v3 SR-BH includes the cookie
shortcut of Section 3.8.)

### 6.2 Main system, CNN and open-appsec

See Section 1 and [final results](final-results.md), tables 2 and 3.

### 6.3 Site profile, final configuration

Configuration `M2x k=3 cap=+1.0`, 80 validation sites, 5 seed models of v6 (all numbers in
[final results](final-results.md), table 4, and [site profile](site-profile.md#final-configuration)):

| Measure | Result |
|---|---|
| False alarms before → after (mean of 5 seeds) | 2.13% → 0.88% (cut 54–61%) |
| Cut without the 2 sites with the most lowered alarms | 5–10% (the v2 rule needs 25%) |
| Detection loss: attacks / hard attacks / contaminated learning | 0.01 / 0.27 / 0.01 points |
| Simulated clients C = 20, 50, 200 | cut 57–58% |
| Poisoning: attacks hidden by 1 / 2 / 5+ attacker clients (of 118) | 0 / 0 / all 118 |
| Component check (request by request against the vectorized code) | 0 differences in 85,054 requests |
| Test sets (reporting only) | detection loss at most 0.19 points; almost no false alarm removed |

How to explain it:

- **It is safe by design.** Exact values only, k = 3 different clients, a cap, and rule alarms are
  never lowered. Without poisoning, an attack value is never "known", so the only attacks that lose
  their alarm are requests whose attack value was already below the threshold (the alarm came from a
  known normal cookie).
- **Client counting works exactly.** 1 or 2 attacker clients hide nothing; with k clients every
  target is hidden, so k must fit the expected attacker size, and clients must be real (address or
  session).
- **Its gain is local.** One site gives 565 of the 708 lowered false alarms (seed 2026). On the test
  sets it removes almost nothing, because their false alarms are not repeated exact values.
- **Status:** a finished, tested component with a demo; experimental; not in the main system until
  shadow mode on real multi-user traffic measures it.

## 7. Limits

- **CSIC 2010 (28.7%).** Most CSIC "attacks" are wrong values with no attack text. A value model
  cannot find them; a model of the normal values of each parameter could (the site profile's
  "add alarm" mode found 96.7%, but with 11.2% false alarms).
- **ECML false alarms (12.2%).** ECML normal values are synthetic random strings with quotes and
  brackets.
- **v6 false alarms.** About 1 point more on validation than v5, and 1.78% on ATRDF.
- **The deserialization rule** marks a real Java object in a cookie of one injected-test site
  (injected-test false alarms 0.39% → 1.65%). A per-site allow-list would fix it.
- **Test-set errors guided some fixes** (B4, B5, B6), so those test gains are optimistic.
- **The site profile** was measured on recorded single-user sessions, not on real multi-user
  traffic, and its client counting is simulated.

## 8. Future work

1. B7: normal values with SQL-like words, to lower the v6 false alarms (same rule as B6).
2. A per-site allow-list for real serialized objects (deserialization rule).
3. The site profile on real multi-user traffic, in shadow mode first.
4. A CNN threshold that near-copies of one site cannot set, and a more stable CNN training.
5. Normal profiles per parameter (CSIC), parameter names as inputs (NoSQL `$ne`).
6. Side-by-side fusion with a flow-based model (network features), joined by connection and time.

## 9. Presenter notes

### 9.1 Talk outline (12–15 minutes)

| Minute | Part | Main message |
|---|---|---|
| 0–1 | Problem | Attacks hide inside normal-looking HTTP requests; rule WAFs need upkeep, ML WAFs learn dataset quirks |
| 1–3 | Data | 13 datasets in one format; real normal traffic from 692 sites; public payloads injected into single fields; 6 test sets never decide |
| 3–5 | Method | Splitter → fields → n-grams → logistic regression → max → threshold at 1% on validation; two small rules |
| 5–7 | How we evaluate | Validation-only thresholds, swap control, overlap check, 5 seeds with a "clear" rule written before each run |
| 7–9 | Development story | v1 → v6; the SR-BH cookie shortcut; what we dropped and why |
| 9–11 | Results | Main system table; open-appsec comparison; CNN as second model |
| 11–13 | Site profile + demo | Learning stage: idea, live demo, results, why it is not in the main system yet |
| 13–15 | Limits and future work | CSIC, ECML, v6 false alarms; B7, allow-list, real traffic |

### 9.2 Slides (one line = one slide)

1. **Title.** Lorica: field-level detection of web attacks in HTTP requests. Names, course, date.
2. **The problem.** Example request with an SQL injection in one parameter. Goal: find it, few false
   alarms, works on unseen datasets, names the field.
3. **Why false alarms matter.** At 0.77% real attacks, 29% false alarms → 1.8% precision (our first
   experiment). So we fix the false-alarm rate (1%) and report detection.
4. **Data.** Table of the 13 datasets (roles: normal traffic, attack values, test sets). 1.04 M
   normal requests from 692 sites; 112,730 attack values after review; 1,723 removed by the overlap
   check.
5. **Field-level idea.** Diagram: request → fields (path, query, cookie, header) → score each → max.
   Injection of one payload into one field of a real request. Swap control.
6. **Model and threshold.** Char 1–5-grams, hashed (2^20), logistic regression; "distinct" 1%
   threshold from validation; option C (all headers); path rule and deser rule.
7. **Evaluation method.** Splits by site and payload skeleton; 5 seeds; "clear" = 4/5 seeds agree
   and mean > seed spread; decision rule written before the run. Show the 82.5% → 91.9% example.
8. **Development story.** Table v1 → v6 (Section 6.1 of this report): CSIC 8.5 → 28.7, SR-BH
   8.9 → 52.1, ATRDF 26.6 → 46.1 (66.8 with the deser rule).
9. **The shortcut we found.** SR-BH: a normal WordPress cookie was the top field of 195,600 of
   373,896 detected attacks. Honest number 42% instead of 72%, better ranking (24.5 → 47.2 at 1%).
10. **Final results.** Main system table (Section 1) + open-appsec table (final results, table 3).
11. **Second model: CNN.** More on ATRDF (73.5%) and SR-BH (59.2%), but 1.53% injected-test false
    alarms and 3.5% on ModSec-WP → second model.
12. **Site profile (learning stage).** Idea, the safety rules (cap, k clients, rules never lowered),
    the numbers (Section 6.3), and the honest status. Then the live demo.
13. **Limits and future work.** CSIC (no attack text), ECML (synthetic), v6 false alarms, B7,
    allow-list, real multi-user traffic, fusion with a flow model.
14. **Thank you / questions.**

### 9.3 Live demo

```bash
.venv/bin/python -I scripts/demo_profile.py            # one validation site, about 1 minute
.venv/bin/python -I scripts/demo_profile.py --site <name>
```

It prints four phases: (1) the model alone (false alarms of the site), (2) learning, (3) protection
(the false alarms go down; the attacks stay alarms), (4) poisoning (1 or 2 attacker clients change
nothing; an attack above the cap stays an alarm even with 50 attacker clients). The default site is
the one with the most false alarms; say so, and give the all-sites number that the demo prints at
the end. Run it once before the talk (the first run reads the data from disk).

### 9.4 Numbers to remember

- 13 datasets, 692 normal sites, 1.04 M normal requests, about 111,000 attack values.
- Main system: validation 98.8% / 1.85%; injected test 99.2%; ModSec-WP 92.7% / 0.47%; ATRDF
  66.8%; SR-BH 52.1%; CSIC 28.7%.
- Seed rule: 5 seeds, 4 of 5 agree, mean > spread.
- Shortcut: 195,600 of 373,896 SR-BH detections came from one normal cookie.
- Site profile: validation false alarms 2.13% → 0.88%, detection loss 0.01 points; 1–2 attacker
  clients hide 0 of 118 attacks; but without the 2 top sites the cut is only 5–10%.

### 9.5 Likely questions and short answers

1. **Why a linear model and not deep learning?** It is fast on a CPU, its n-gram weights explain
   each alarm, and it is stable over seeds. We did train a byte CNN on the GPU: it finds more on
   ATRDF and SR-BH, but it is less stable and failed our injected-test false-alarm guard (1.53%), so
   it is the second model.
2. **Why 1% false alarms?** A WAF sees far more normal than attack requests, so we fix the
   false-alarm rate on validation and compare detection at that point. 1% is a common working point;
   the threshold comes from validation only.
3. **How do you know there is no data leak?** Sites are split (no site in two splits), payloads are
   split by skeleton (no near-copy in two splits), and an exact overlap check removed every attack
   value that a test set contains. Test sets never set a threshold or a choice.
4. **Why are the CSIC results low?** 93% of the CSIC attacks we miss have no attack syntax: they are
   wrong values (a wrong type or length), not attack text. A value model cannot see them; a profile
   of normal values per parameter could (our "add alarm" test found 96.7%, but with 11.2% false
   alarms).
5. **Why are the ECML false alarms high (12%)?** ECML normal values are synthetic random strings with
   quotes and brackets. Real normal traffic cannot teach the model that they are normal.
6. **What is the swap control?** Requests where one field gets a normal value from another site by
   the same injection steps. If they gave more alarms than untouched requests, the model would detect
   "something replaced", not attacks. They do not.
7. **Why 5 seeds?** One retraining with 18 more fields moved ModSec-WP from 82.5% to 91.9%. With 5
   seeds and the "clear" rule we keep only changes that are larger than this noise.
8. **v6 has more false alarms than v5. Why is it the main model?** Our rule, written before the run,
   keeps a change when its target gain is clear and nothing gets clearly worse. v6 passed, with a
   warning: about 1 point more validation false alarms. The new false alarms are normal text with
   SQL-like words; B7 would address them.
9. **Why the rules? Is that not cheating?** The rules cover what a value model cannot see: file
   probes have no payload, and serialized objects are binary formats. They were written from general
   knowledge, run statically (no deserializer runs), and are reported apart from the model.
10. **How does Lorica compare to open-appsec?** On the same samples it finds more on CSIC, ModSec-WP
    and ECML, about the same on ATRDF with far fewer false alarms, and less on SR-BH. The comparison
    has limits: open-appsec's training data is unknown and its online learning saw the test traffic.
11. **What is the site profile, and why is it not in the main system?** A second stage that learns
    the normal exact values of each site and lowers a model alarm on a known value. It is protected
    (cap, k different clients, rule alarms never lowered). On our data it cuts many false alarms, but
    most of the gain comes from one or two sites, and our data has one recorded session per site.
    It needs real multi-user traffic before use.
12. **Can an attacker poison the profile?** Only an attack that scores just above the threshold and
    below the cap can be lowered, and only when at least k = 3 different clients sent it during
    learning. Our poisoning test shows that 1 or 2 attacker clients change nothing. Most attacks
    score above the cap and can never be lowered.
13. **What about attacks split across fields, or in parameter names?** Each field looks normal alone,
    so Lorica misses them. Parameter names as inputs are future work.
14. **What was the hardest problem?** False alarms on rare normal values of one site, and keeping
    the evaluation honest (the SR-BH shortcut). Several fixes that looked good were dropped by the
    seed rule.
15. **How long does training take?** One linear model: about 25 minutes on a 4-core CPU with an 8 GB
    memory limit; 5 seeds with the feature cache: about 13 minutes for training and scoring.
16. **Can it run in real time?** Scoring is a hash of n-grams and one dot product per field, so it is
    fast; we did not build a production server.
17. **Did you use AI tools?** Answer as the course rules require, and say which tools you used and
    for what.

### 9.6 How to reproduce the final numbers

```bash
.venv/bin/python -I scripts/final_results.py --check   # docs/final-results.md is up to date
PYTHONPATH=scripts .venv/bin/python -m unittest discover -s tests
```

The full pipeline (data, training, evaluation) is in Appendix A of the [course report](course-report.md).
