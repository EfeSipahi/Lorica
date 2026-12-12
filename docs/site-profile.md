# Site profile: a second stage after the model (design)

Written on 9 December 2026 (night plan, step 3). This is the design of a per-site profile, the idea
of the unsupervised part of open-appsec, and the result of a first prototype on validation sites.
The prototype numbers are in [model results](model-results.md#site-profile-stage-2-prototype).
[Version 2](#version-2-which-features-and-which-mechanism) (the same day) compares six features and
five mechanisms on validation, simulates source counting and poisoning, and reports the test sets.
**Result of both versions: no profile is kept; there is no shadow-mode candidate.**

## Idea

The model (stage 1) is the same for every site. It cannot know that a value that looks like an
attack is normal on one site: for example the cookie `(min-width: 1024px) and (max-aspect-ratio:
1/1)` of one validation site, which the v6 model marks on 27 requests. A site profile (stage 2)
learns the normal values of each site from its own traffic and then changes the decision of
stage 1 for that site.

```
request ──► stage 1: model + rules ──► alarm? ──► stage 2: profile of this site ──► final alarm
```

## Mode 1: lower the alarm (prototype tested)

- **Key:** (site, location, shape). The shape is the normalized value with each run of digits as
  `0`, so `/login/admin/password/3398` and `/login/admin/password/9881` are one key. The prototype
  has no path and no parameter name in the key; a deployment should add both (a finer key clears
  fewer alarms but is easier to explain).
- **Learning:** count how often each key is seen in the learning period.
- **Decision:** stage 2 removes an alarm only when every field above the threshold has a known key
  (count ≥ k). It never adds an alarm. The rules (path, deserialization) are not changed by it.

Prototype result (validation sites, `baseline-v6`): false alarms 2.07% → 0.69% at k = 3 with no
detection loss. But a targeted poisoning test hides 109 of 110 attacks: the attacker sends the same
request 5 times during learning, and the profile then knows it. **Not kept.**

### What a safe profile needs

1. **Count sources, not requests.** A key becomes known only when at least k distinct sources
   (client addresses, sessions or users) sent it. One attacker must then control k sources. The
   data sets here have no usable source data, so this was not tested.
2. **Trusted sources.** An administrator can mark sources (for example the office network or a
   monitoring job) whose traffic counts more; open-appsec has this as admin feedback.
3. **Do not learn from suspicious sources.** A source with other alarms (from the model or the
   rules) in the learning period does not add keys.
4. **Limits.** A minimum learning time, a maximum share of alarms that stage 2 may remove for one
   key, and a decay so that old keys are forgotten.
5. **Show it.** Each removed alarm is logged with its key and its count, so an analyst can see
   what stage 2 hid.

A next prototype needs data with a source for each request (for example our own test site with
several simulated clients). The rule for it, set before the run: false alarms fall by at least a
third, detection falls by at most 0.5 points, and a poisoning attacker with fewer than k sources
hides no attack. Version 2 (below) uses this rule with simulated clients.

## Mode 2: add alarms for wrong values (design only)

Most CSIC "attacks" have no attack text: a letter in a postal code, a changed parameter name
(see the [error analysis](model-results.md#error-analysis-of-the-main-system)). The model cannot see
them; only a profile of the expected values can.

- **Key:** (site, path, parameter name).
- **Learning:** the type of the values (only digits, letters, an e-mail, a date, a fixed list), the
  length range and the character set; and the set of parameter names of each path.
- **Decision:** a new alarm (a low level, apart from the model's alarms) when a value breaks the
  learned type (letters in a field that had only digits) or a parameter name is new for the path.
- **Risks:** many false alarms when the site changes (a new form, a new parameter); it needs clean
  learning traffic and a long learning period. The same poisoning risk as mode 1.

This mode is not tested on validation: validation has no such wrong values, and CSIC is a test
set and not a target of this project (see the [improvement plan](improvement-plan.md#decisions)).
Version 2 only reports it on CSIC ([step 7b](#test-sets-reporting-only)).

## Version 2: which features and which mechanism

Written on 9 December 2026 (approved plan "site profile v2"). Scripts:
`scripts/site_profile_data.py` (data and study), `scripts/site_profile_lib.py` (features and
mechanisms), `scripts/site_profile_eval.py` (evaluation, simulation, decision) and
`scripts/site_profile_testsets.py` (test-set report) and `scripts/site_profile_openappsec.py`
(open-appsec learning). Outputs: `site-profile-data-v1`, `site-profile-eval-v1`,
`site-profile-sim-v1`, `site-profile-testsets-v1`, `site-profile-testsets-explain-v1`,
`site-profile-openappsec-v1`. All numbers are in
[model results](model-results.md#site-profile-v2).

### Data

Each open-appsec normal file is one recorded browser session of one site. It has no client
address and no time, and the file order is the order of the requests. So the validation data can
only simulate source counting.

- 80 validation sites, 110,065 normal requests (128 to 4,801 for each site, median 1,244). The
  first half of each site is the learning half (55,011), the second half is the evaluation half
  (55,054).
- 15,000 injected attack requests (as `make_eval_set.py`) and 15,000 "hard" attack requests: the
  attack value is appended to the value of a parameter that the request already has.
- Contamination: 275 learning requests (0.5%) are replaced by attack requests.
- The 5 seed models of v6 (seed 2026 = `baseline-v6`). The test sets are not read in steps 1 to 5.

### Features

The path template is the normalized path with each run of digits as `0`.

| Feature | Key | What it learns |
|---|---|---|
| F0 | (site, path template) | the parameter names of the page |
| F1 | (site, location, shape) | the v1 key: the value with digits as `0` |
| F2 | (site, path template, location, name, shape) | F1 for one parameter of one page |
| F3 | (site, path template, location, name) | the value type (13 types: digits, UUID, URL, JSON, words, and so on), the length (log2 bucket) and the punctuation characters |
| F4 | (site, location, name, n-gram) | the model's n-grams that raise the score of this field |
| F5 | (site, location, name) | the k-th highest model score seen |

### Mechanisms

All mechanisms only lower a **model** alarm. They never lower a rule alarm, and never an alarm
with a score above the cap (threshold + 0.5, 1, 2 or no cap). The result is "low priority", not a
deleted alarm. A learning request (or client) with a rule alarm or a score above the cap is not
learned. "Known" means seen in at least k units (requests in step 3, clients in step 4).

| Mechanism | An alarm is lowered when every field above the threshold … |
|---|---|
| M1 | has a known F1 key |
| M2 | has a known F2 key |
| M3 | falls to the threshold or below when it is scored again without its known F4 n-grams |
| M4 | has a score at or below its F5 level |
| M5 | passes M3 and fits its F3 type, length and punctuation |

### What the data shows

- **A few cookies make most false alarms.** `baseline-v6` has 1,137 false alarms on the evaluation
  half (2.07%), on 40 of 80 sites. Three cookies give 919 of them (81%): `eupubconsent-v2` on one
  site (587; the top n-grams are runs of `a` in a long consent string), `ckm-ctx-sf` on a second
  site (232) and `fuiMatchMedia` on a third site (100).
- **The false alarms are the same values again.** With the full learning half, 68% of the
  false-alarm field values were seen exactly in learning. The shape (F1) adds almost nothing
  (68.1% against 68.0%); F2 and F3 find fewer.
- **The cap keeps most attacks out of reach.** 96.4% of the injected attacks score above
  threshold + 2; of the normal requests, 1.52% score between the threshold and threshold + 1.

### Result on validation

Rule (in the script before the run), a shadow-mode candidate only if: (1) false alarms fall by at
least 1/3, and by at least 1/4 without the 2 sites with the most lowered alarms; (2) detection
falls by at most 0.5 points (attack) and 1.0 point (hard attack); (3) with the contaminated
learning half, detection falls by at most 0.5 points; (4) in the simulation, an attacker with
fewer than k clients hides no attack; (5) 1 to 3 hold for at least 4 of 5 seeds.

400 combinations (5 mechanisms, k = 1, 3, 5, 10, 4 caps, 5 seeds) ran. **No combination passes
condition 1.** The total cut reaches 72%, but without the 2 largest-gain sites it is at most 24%
(the rule needs 25%). The best combination that also passes conditions 2 and 3 (M5, k = 1, no cap) has 23%.
**Decision: no shadow-mode candidate.**

Why:

1. **The gain comes from one site.** The consent cookie of one site is about half of all false
   alarms, and every mechanism learns it at once.
2. **The profile remembers; it does not generalize.** For seed 2026, only 0% to 4% of the lowered
   alarms had a value that was not seen exactly in learning. A list of known exact values per
   (site, location, name) gives almost the same result. The shape, the template, the type and the
   n-grams add little.
3. **Real traffic would give less.** One browser session repeats its own cookie values. Many real
   users have different consent strings and session values, so an exact profile would know fewer
   of them.
4. **No cap is unsafe.** M3 and M4 with k = 1 and no cap lose 3.5 and 9.8 points of detection with the
   contaminated learning half: the attack requests teach n-grams (M3) and raise the score levels
   (M4).

### Simulated sources and poisoning

Each learning request was given to one of C simulated clients of its site (C = 20, 50 or 200;
uniform, or "heavy users" with weight 1/rank). Seed 2026, cap = threshold + 1.

- **Client counting changes the cut very little** (M1, k = 3: 63% to 65%; k = 10: 60% to 63%),
  because the simulation spreads one session over many clients. Real clients would give less (see
  point 3 above).
- **Poisoning.** The targets are detected attack requests with a score at or below the cap that the
  clean profile does not lower (111 to 117 targets; most attacks score above the cap). Each target
  is sent during learning by m new attacker clients.

| Combination | m = 1 | m = 2 | m = 5 | m = 10 | m ≥ 20 |
|---|---|---|---|---|---|
| M1, k = 3 | 0 | 0 | all 117 | all | all |
| M1, k = 10 | 0 | 0 | 0 | all 117 | all |
| M3, k = 3 | 2 of 111 | 6 | all 111 | all | all |
| M4, k = 3 | 0 | 1 of 115 | all 115 | all | all |
| M3 or M4, k = 10 | 0 | 0 | 0 | all 117 | all |

Counting distinct clients works exactly for M1: the attacker needs k clients, and with k clients
every target is hidden. **M3 and M4 leak below k**: they add the attacker's n-grams or scores to
those of normal clients (an n-gram from 2 normal clients and 1 attacker reaches k = 3). The cap is
the stronger protection: an attack that scores above it can never be lowered.

### Test sets (reporting only)

After the decision, one combination was reported on the test sets: M3, k = 1, cap = threshold + 2
(the largest cut that passes conditions 2 and 3 for seed 2026; **not a candidate**). Each test set
is one site. Big sets were thinned (ATRDF every 3rd, SR-BH every 5th request). Learning: CSIC
from `normalTrafficTraining`, the others from the first half in file order, with its attacks.

| Set | Learning half | Stage 1: detection / false alarms | Stage 2, learn all | Stage 2, learn normal-labeled only |
|---|---|---|---|---|
| CSIC 2010 | 36,000 normal | 28.7% / 0.02% | 26.6% / 0.02% | – |
| ECML/PKDD 2007 | 0% attacks | 92.6% / 12.0% | 92.1% / 9.6% | the same |
| ModSec-WP | 82% attacks | 89.2% / 0.45% | 87.3% / 0.23% | 87.3% / 0.23% |
| ATRDF | 10% attacks | 63.7% / 0.51% | 58.7% / 0.00% | 62.2% / 0.00% |
| SR-BH 2020 (X-WAD labels) | 95% attacks | 70.4% / 0.17% | 55.3% / 0.08% | 56.5% / 0.08% |

Stage 1 here is only the evaluation half, so it differs from the main table. The profile removes
false alarms (ECML 20%, ATRDF all, the `/login/admin/password/<n>` paths) but loses detection on
every set, up to 15 points on SR-BH even when it learns only from normal-labeled requests. This
agrees with the validation decision.

**Why SR-BH loses 14 points** (`--explain srbh-2020`, output `site-profile-testsets-explain-v1`,
learning from the 4,626 normal-labeled requests of the first half). Stage 2 hides 2,162 attack
requests. Their high fields are all in the URL path (2,162 of 2,177), and almost all are SQL
injection (1,971 of the first 2,000), for example `/blog')+UNION+ALL+SELECT+NULL,NULL,…--+-/…`.
Only 30 of the 2,177 path values were seen exactly in learning, and no normal-labeled learning
path has SQL text. **The cause is M3, not exact values.** M3 subtracts the positive pieces whose
n-gram is known for (site, path). Here these are short, common n-grams: `/`, space, `)`, `'`,
`nul`, `null`, `log`, `php`. They carry 38–75% (median 41%) of the positive score of these paths.
M3 keeps the negative pieces of the normal part of the path (`/blog/index.php/2020/03/…`), so the
median score falls from 2.81 to −0.40, far below the threshold (1.22). The SQL pieces (`union`,
`select`) stay, but alone they do not reach the threshold. With k = 1, one learning request with
such an n-gram is enough, and the cap + 2 (3.22) is above most of these scores (median 2.81).
This is one more reason to use exact values and M1: M1 cannot lower a value that it never saw.
M1 was not run on the test sets.

**Step 7b, CSIC "add an alarm" (mode 2, reporting only).** The profile learns from
`normalTrafficTraining` the path templates (F0), the parameter names and the F3 type, length and
punctuation of each parameter. A new template, a new name or a value outside its F3 profile is an
alarm. Alone: detection 96.7%, false alarms 11.2% (k = 1; k = 3: 96.8% and 11.3%). Stage 1 OR this
mode: 96.7% and 11.2% (stage 1 alone: 28.7% and 0.02%). The reasons: a new value type (8,260
requests), a new length (6,730), a new parameter (6,414), a new page (5,508), new punctuation
(1,354). This confirms that most CSIC "attacks" are wrong values, not attack text. But 11% false
alarms is far too many for use, and CSIC is synthetic (its normal test requests come from the same
generator as its training requests), so this number is optimistic. CSIC stays "not a target".

### open-appsec learning on the same data (step 6, reporting only)

Question: how much does the learning of open-appsec help on the same sites, and how does it
compare with stage 2? Script `scripts/site_profile_openappsec.py`, output
`site-profile-openappsec-v1`.

- **Before.** A fresh open-appsec stack (no learned state: the runtime folders were moved away)
  received the evaluation set in a random order: the 55,054 normal requests of the evaluation
  halves, 5,000 injected attack requests and 5,000 hard attack requests (appended to an existing
  query, form or cookie value).
- **Learning.** The 55,011 requests of the learning halves, sent again and again for 45 minutes
  (9 rounds, 487,363 requests, all with status 200). Each request has a simulated client id in
  `X-Lorica-Id` (12 per site, 960 in all; the policy uses this header as the source). The default
  learning of open-appsec needs at least 5 intervals of 120 minutes (about 10 hours), so the
  interval was set to 5 minutes and the remote sync was turned off (`waapParameters`
  `learning.intervalDuration` = 5 and `remoteSync` = false). The saved learning files show the
  5-minute saves.
- **After.** The same evaluation set again. Then our stage 1 (`baseline-v6` OR the rules) and
  stage 2 (M1 and M3, k = 3, cap = threshold + 1) on the same requests. Stage 2 learns from the
  same learning halves and counts the same simulated client ids.

Only requests that open-appsec delivered (status 200) in both phases count: 55,054 normal,
4,883 attack and 5,000 hard attack requests (117 attack requests got status 400 in both phases).

| System | False alarms (normal) | Detection, attack | Detection, hard attack |
|---|---|---|---|
| open-appsec before learning, Medium+ | 96.9% | 99.9% | 99.9% |
| open-appsec before learning, High+ | 26.5% | 93.8% | 89.1% |
| open-appsec after learning, Medium+ | 18.8% | 94.4% | 88.7% |
| open-appsec after learning, High+ | 14.0% | 92.2% | 87.3% |
| Ours, stage 1 (`baseline-v6` OR the rules) | 2.07% | 99.0% | 79.9% |
| Ours, stage 2 M1 (k = 3, cap + 1) | 0.74% | 99.0% | 79.7% |
| Ours, stage 2 M3 (k = 3, cap + 1) | 0.71% | 99.0% | 79.6% |

1. **The learning of open-appsec works, but it costs detection.** It removes 81% of its Medium+
   false alarms and 47% of its High+ false alarms. Detection falls by 5.5 points (attack) and
   11.2 points (hard attack) at Medium+, and by 1.6 and 1.8 points at High+.
2. **After learning, open-appsec still has 14.0% false alarms at High+.** This is 7 times stage 1
   and 19 times stage 2. The stage 2 cut (64–66%) is larger than the High+ cut of open-appsec
   (47%), and it costs 0 points on attacks and about 0.3 points on hard attacks.
3. **Hard attacks are our weak point**: stage 1 finds 79.9%, open-appsec 87.3% at High+ after
   learning. This is a model problem (a short payload after a long normal value), not a profile
   problem.
4. **The gain of open-appsec is spread over many sites.** The 2 sites with the most cleared High+
   alarms give at most 16% of them (1,110 of at least 6,838). The stage 2 gain comes mostly from
   the repeated cookies of a few sites (see the decision above). open-appsec learns which keywords
   are normal in each parameter, not exact values, so it generalizes better. But the 14% that
   stay are still far too many.
5. The first and the second half of the evaluation set give the same rates (within 0.8 points),
   so open-appsec did not change much during the "after" replay. In the "after" events, 567
   normal, 9 attack and 55 hard attack requests have a `learnedIndicators` field.

Limits:

- **The client ids are simulated.** The values of each site come from one browsing session, and
  12 ids make the source counts easy to reach (open-appsec needs 3 sources, stage 2 needs k = 3).
  Both systems get the same advantage. On real traffic both cuts can be smaller.
- **The interval is not the default.** The confidence of open-appsec grows per interval, so
  9 intervals of 5 minutes must give a state similar to 9 intervals of 120 minutes. This was not
  proven.
- **The two systems do not work at the same false-alarm level**, so compare the changes, not one
  row with another.
- The automatic log check of the "after" replay said "the logs do not cover the replay". This was
  a fault in the check: after the handler restarts, the log files start with a blank line, and the
  check read only line 1. All 261 canaries were logged, and the oldest event in each log instance
  (12:46–12:48 UTC) is before the start of the replay (13:10:40 UTC), so no events were lost.
  `compare_openappsec.oldest_event_time` now reads the first line with an event (commit
  `ac64931`).

### What a deployment would need

Version 2 does not change the design rules above; it makes them sharper:

1. Use **exact values** (F2 with the value, not the shape) and **M1** (or M2). They are the
   simplest, explainable, and the only mechanisms where client counting works exactly.
2. Count **real distinct clients** (or sessions), with k chosen from the expected number of
   attacker clients, and keep a **cap** (threshold + 1): it keeps most attacks out of reach of
   any poisoning.
3. Measure the gain on **real traffic of many users** before any use: the validation gain here is
   one session's repeated cookies.
4. Mode 2 needs a separate, low-priority alarm channel and a long learning time; on a real site its
   false alarms must be measured first.

## Final configuration

Written on 12 December 2026 (approved plan "finish all models"). Script
`scripts/site_profile_final.py`, output `site-profile-final-v1`; demo `scripts/demo_profile.py`.
The configuration follows the design rules above and was fixed in the script **before the run**;
no test set and no new search chose it:

| Setting | Value |
|---|---|
| Key (F2x) | (site, path template, location, name, **exact** normalized value) |
| Mechanism (M2x) | a **model** alarm is lowered only when every field above the threshold has a known key |
| Known | sent by at least **k = 3 different clients** |
| Cap | threshold + 1: an alarm above it is never lowered |
| Rule alarms | never lowered |
| Learning | a client with any learning request that has a rule alarm or a score above the cap is not learned at all |
| Result | "low priority", not a deleted alarm |

M2x is M2 with the exact value in place of the shape: it cannot lower a value that it never saw.

**The component.** `SiteProfile` (in `site_profile_final.py`) has `learn(site, client, request)`
and `review(site, request)`, which returns "alarm", "low priority" or "no alarm".
`score_request()` scores a raw request with `baseline-v6` and both rules, so it also works on new
requests. Tests: `SiteProfileFinalTest` in `tests/test_improve_steps.py` (k different clients,
the cap, rule alarms, unknown values and names, a bad client is forgotten, M2x needs the exact
value).

**Rule written before the run:** the numbers are reported as they are; they do not change the main
system. If attackers with fewer than k clients hide an attack, or the component differs from the
vectorized code, the run is a bug and stops.

### Results on validation

80 validation sites, the 5 seed models of v6, units = requests (one recorded session per site).
False alarms = model OR rules, then stage 2.

| Seed | False alarms before → after | Cut | Cut without the 2 top sites | Attack detection before → after | Hard attacks before → after | Attacks, contaminated learning |
|---|---|---|---|---|---|---|
| 2026 | 2.08% → 0.87% | 58% | 9% | 98.85% → 98.83% | 80.80% → 80.54% | 98.83% |
| 2027 | 2.11% → 0.84% | 60% | 5% | 98.81% → 98.81% | 80.30% → 80.01% | 98.81% |
| 2028 | 2.18% → 0.86% | 60% | 10% | 98.74% → 98.73% | 81.33% → 81.03% | 98.73% |
| 2029 | 2.08% → 0.81% | 61% | 5% | 98.42% → 98.41% | 80.45% → 80.17% | 98.41% |
| 2030 | 2.22% → 1.02% | 54% | 8% | 98.87% → 98.87% | 83.07% → 82.84% | 98.87% |

- **Stable over seeds:** the false alarms fall from 2.13% to 0.88% (mean; cut 54–61%), and the
  detection falls by 0.01 points (attacks) and 0.23–0.30 points (hard attacks). Contamination of
  the learning half changes nothing.
- **The same limit as v2:** without the 2 sites with the most lowered alarms, the cut is only
  5–10%. One site (`browsing_2024_groceries_ni`) gives 565 of the 708 lowered false alarms of seed
  2026. The v2 shadow-mode condition (1) still fails; conditions (2) and (3) pass.
- **Which attacks lose their alarm.** Without poisoning, an attack value is never a known value
  (it would need 3 learning clients). So a lowered attack request is one where every field above
  the threshold is a known normal value: the attack value itself scored at or below the threshold,
  and the alarm came only from a normal value such as the consent cookie. The detection loss is of
  this kind (the demo shows 34 such requests on the site with the most false alarms).
- **Exact values cost almost nothing** against shapes: with the same k and cap, M2 (shapes) gives
  0.87% and M1 (shapes, no page and name) 0.74% (seed 2026), with a slightly larger detection loss
  for M1 (0.02 points).

**Component check:** `SiteProfile`, run request by request on the seed 2026 data, lowered 708 of
85,054 requests (evaluation normals and both attack sets), with **0 differences** from the
vectorized code.

### Simulated clients and poisoning

Seed 2026, each learning request is given to one of C simulated clients of its site.

| Clients | C = 20 | C = 50 | C = 200 |
|---|---|---|---|
| Cut, uniform / heavy users | 58% / 57% | 58% / 58% | 58% / 58% |

Poisoning: 118 detected attacks score at or below the cap and are not lowered by the clean profile.
Each one is sent during learning by m new attacker clients.

| Attacker clients m | 1 | 2 | 5 | 10 | 20 | 50 |
|---|---|---|---|---|---|---|
| Attacks hidden (of 118) | 0 | 0 | 118 | 118 | 118 | 118 |

The client counting works exactly: below k = 3 clients nothing is hidden; with k clients every
target is hidden. So k must come from the expected number of attacker clients, and the clients
must be real (an address or a session, not a header that the attacker writes). The cap protects
the rest: 96.4% of the injected attacks score above threshold + 2 (v2 study), and no number of
attacker clients can lower an alarm above the cap.

### Test sets (reporting only)

`site-profile-final-testsets-v1` (`site_profile_testsets.py --combo "M2x k=3 cap=+1.0"`), after the
validation run; nothing here changes a setting. Each test set is one site, units = requests, the
same learning and evaluation halves as in v2.

| Set | Attacks in the learning half | Stage 1 | Stage 2, learn all | Stage 2, learn normal-labeled only |
|---|---|---|---|---|
| CSIC 2010 | 0% (normalTrafficTraining) | 28.7% / 0.02% | 28.7% / 0.02% | – |
| ECML/PKDD 2007 | 0% | 92.6% / 12.0% | 92.6% / 12.0% | 92.6% / 12.0% |
| ModSec-WP | 82% | 89.2% / 0.45% | 89.0% / 0.39% | 89.0% / 0.39% |
| ATRDF | 10% | 63.7% / 0.51% | 63.7% / 0.51% | 63.7% / 0.51% |
| SR-BH 2020 (X-WAD labels) | 95% | 70.4% / 0.17% | 70.2% / 0.16% | 70.4% / 0.17% |

**Safe, but almost no gain here.** The largest detection loss is 0.19 points (ModSec-WP, and SR-BH
when it learns from all requests), against up to 15 points for M3 in v2: exact values cannot lower
an attack value that was never seen, and an attack value would need 3 learning requests. But it
also removes almost no false alarm: the test-set false alarms are not exact repeats of learned
values (ECML values are random strings). This agrees with the validation result: the profile
helps where one site repeats the same normal values, and only there.

### Status

The final configuration is a finished, tested component with a demo, and it is safe by design
(exact values, k clients, cap, rule alarms never lowered). It is **not part of the main system**,
because its validation gain is the repeated cookies of a few sites in one recorded session each.
The next step is shadow mode on real multi-user traffic: log what it would lower, and measure the
gain and the missed attacks there.

```bash
.venv/bin/python -I scripts/site_profile_final.py                       # about 11 minutes
.venv/bin/python -I scripts/site_profile_testsets.py --combo "M2x k=3 cap=+1.0" \
  --name site-profile-final-testsets-v1
.venv/bin/python -I scripts/demo_profile.py                             # live demo, one site
```
