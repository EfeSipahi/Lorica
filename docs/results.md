# Results

Main metric: **detection at 1% request-level false alarms**, with the threshold set on each set's
own normal requests. A request's score is the highest score among its values.

Current main model: **phase 7 (`models/phase7`) scored with `--min-length 3`**
(`evaluation/phase7-min3`). Phase 5 (`models/baseline`) is kept for comparison.

## Phase 7: more attack data, and short values left out of scoring

Run: 2026-12-06. Same model as phase 5 (character 1–5 grams, SGD logistic regression, alpha 1e-6
chosen on validation), retrained on more attack data. Numbers from
`data/processed/evaluation/{baseline,baseline-min3,phase7,phase7-min3}/manifest.json`.

### What changed

- **New attack data:** SecLists `Fuzzing/` (commit c2920da8) and PayloadsAllTheThings `Intruder/`
  files plus its CRLF list and Log4Shell JNDI strings (commit b3b51d72), both MIT, in
  `data/raw/seclists-p7` and `data/raw/payloadsallthethings-p7`. `scripts/convert_payload_lists.py`
  maps each file to an attack type. Four files were dropped after hand review (Web-files,
  php-filter-iconv, SQL-Injection, XSS-With-Context). 61,793 payloads, 40,379 of them new:
  path traversal 41k, XSS 13k, SQLi 3k, command injection 2.9k, CRLF 17, Log4j 10. Commix command
  injection variants are grouped (`meta.group`) so near-copies stay in one split.
- **Injection:** cookie and header each get 8% of injected attacks (was 5%); CRLF is allowed in
  cookies.
- **Short-value rule (`evaluate.py --min-length 3`):** values shorter than 3 characters are left
  out of a request's score. A one-character value has a single feature, so its score is the full
  weight of that character. ECML's normal traffic often sends a lone `)`, `<`, `>`, `%` or `'`
  as a parameter value, and the phase 7 model scores a lone `)` at about 12. That set ECML's 1%
  threshold (4.91) and caused most of ECML's drop. Only 99 training payloads are 3 characters or
  shorter. Trying to teach the model short benign values instead (swap values such as `)`, `)(`,
  `()`, `*`) fixed `)` but broke LDAP and code injection, and was reverted.

### Summary

Detection at 1% false alarms (ROC AUC).

| Test set | Phase 5 | Phase 5 + min3 | Phase 7 | **Phase 7 + min3** |
|---|---|---|---|---|
| Injected validation* | 0.991 (0.999) | 0.955 (0.994) | 0.986 (0.999) | **0.986 (0.999)** |
| Injected test* | 0.988 (0.998) | 0.948 (0.992) | 0.980 (0.998) | **0.980 (0.998)** |
| ModSec-WP (deduplicated) | 0.961 (0.987) | 0.962 (0.987) | 0.957 (0.987) | **0.957 (0.988)** |
| ECML/PKDD 2007 | 0.610 (0.939) | 0.761 (0.946) | 0.424 (0.930) | **0.753 (0.939)** |
| ATRDF (train files) | 0.394 (0.807) | 0.394 (0.808) | 0.415 (0.766) | **0.415 (0.772)** |
| SR-BH 2020 † | 0.185 (0.771) | 0.185 (0.877) | 0.145 (0.747) | **0.145 (0.886)** |
| CSIC 2010 | 0.164 (0.624) | 0.164 (0.620) | 0.184 (0.632) | **0.184 (0.630)** |
| CSIC, injection-like attacks | 0.579 (0.844) | 0.579 (0.844) | 0.598 (0.881) | **0.598 (0.877)** |
| 30-day logs, non-probe (val threshold) | 0.401 | 0.401 | 0.556 | **0.555** |

\* The phase 5 column was scored on the phase 5 injected splits; the other three on the phase 7
splits, which add attack types phase 5 never trained on (open redirect 0.10, SSTI 0.45 for phase 5
+ min3). Only phase 7 vs phase 7 + min3 is a like-for-like comparison here, and there the rule
changes nothing to 4 decimals.

† SR-BH labels are unreliable (see below); read SR-BH numbers as rough.

Swap gap on injected test: 0.23 points for phase 7 + min3 (limit 2). Validation swap gap 0.75 points.
Pass.

### Why phase 7 + min3 is the main model

- With the short-value rule, phase 5 and phase 7 are level on ECML (0.761 vs 0.753) and ModSec-WP.
- Phase 7 is clearly better on command injection: 30-day logs 0.28 → 0.73, ATRDF RCE 0.47 → 0.74,
  SR-BH OS command injection 0.48 → 0.56, ECML cmdi 0.58 → 0.56 (level).
- Phase 7 is better on the 30-day logs (0.40 → 0.56), CSIC (0.164 → 0.184) and ATRDF (0.394 → 0.415).
- Phase 7 is worse on SR-BH (0.185 → 0.145; code injection 0.81 → 0.64, SQLi 0.16 → 0.10), the
  set whose labels we trust least.

### Short-value rule: what it costs

- ECML: 90 of 15,110 attacks were caught only through a 1–2 character value (`%`, `)`, `<`, `>`,
  `'`). Net effect is still +33 points at 1% false alarms. At the validation threshold, ECML false
  alarms drop from 10.4% to 7.0%.
- SR-BH: a few hundred attacks whose only flagged value is a lone `'`, `(` or `)` path piece; the
  1% detection does not move, and ROC AUC rises from 0.75 to 0.89.
- A lone quote probe (`'`) is no longer flagged by the model. That is a known limit, and simple to
  cover with a rule outside the model if needed.

### Still missed after phase 7

- ATRDF cookie injection 0.00, Log4j 0.01, log forging 0.00: the new lists hold only 17 CRLF and 10
  Log4j payloads.
- Request-level attacks (SR-BH verb tampering, smuggling, scanning; ModSec-WP brute force) remain
  out of scope for a value model.
- SR-BH SQLi: most SR-BH attacks sit in URL path segments, where the model scores obvious SQLi below
  0. Our injection puts SQLi in the path only about 10% of the time. Worth addressing in phase 6.

### SR-BH labels (X-WAD check)

50 SR-BH rows that X-WAD relabeled were checked by hand:
- Of 25 that X-WAD marks normal, most are clear attacks (`/etc/passwd`, `UNION SELECT`,
  `sleep(15)`, ShellShock).
- Of 25 that SR-BH marks normal, many are also attacks (SSI, `;cat /etc/passwd;`, open redirects);
  the rest are plain .js and .css requests.

Neither label set is reliable, so SR-BH numbers (either version) need a caveat in the write-up.

## Phase 5: baseline on the full test suite

Model: character 1–5 gram hashing + SGD logistic regression (phase 4 baseline), retrained after the
phase 5 overlap check. A request's score is the highest score among its values. **Main metric:
detection at 1% request-level false alarms**, with the threshold set on each set's own normal
requests. "Val threshold" is the threshold chosen on the injected validation split (0.574), applied
unchanged to show how the false-alarm rate moves on new traffic.

Run: 2026-12-01, alpha 1e-6 (chosen on validation). Numbers from
`data/processed/evaluation/baseline/manifest.json`.

### Summary (phase 5)

| Test set | Requests (normal / attack) | Detection at 1% FA | ROC AUC | At val threshold: FA / detection |
|---|---|---|---|---|
| Injected validation | 35,115 / 5,600 | 0.991 | 0.999 | 0.6% / 0.991 |
| Injected test | 27,461 / 5,595 | 0.987 (own threshold) | 0.998 | 1.2% / 0.988 |
| ModSec-WP (deduplicated) | 1,148 / 15,444 | **0.961** | 0.987 | 0.5% / 0.949 |
| ECML/PKDD 2007 | 35,006 / 15,110 | 0.610 | 0.939 | 5.0% / 0.855 |
| ATRDF (train files) | 391,747 / 67,302 | 0.394 | 0.807 | 0.0% / 0.353 |
| SR-BH 2020 | 525,195 / 382,620 | 0.185 | 0.771 | 2.4% / 0.353 |
| CSIC 2010 | 72,000 / 25,065 | 0.164 | 0.624 | 0.0% / 0.164 |
| 30-day ModSec logs (attacks only) | 0 / 58,184 | n/a | n/a | – / 0.401 (non-probe) |

Swap gap (false alarms on swap requests minus untouched normal requests): 0.06 points on
validation, 0.38 on test. Both pass (limit 2 points). Validation and test are slightly lower than in
phase 4 (0.995 / 0.993) because the wider overlap check removed more training data (2,632 ids
instead of 1,102).

### What the model catches and what it misses

The model is strong when the attack is a classic injection payload in a parameter value, and close
to blind when the attack has no attack characters or sits in a part of the request it was never
trained on.

Caught well (≥ 0.8):
- ModSec-WP SQLi 0.98, XSS 0.98, file inclusion 0.95.
- ATRDF directory traversal 1.00.
- SR-BH path traversal 0.87, code injection 0.81.
- 30-day logs: XSS 0.79 at the val threshold.

Partly caught (0.4–0.8):
- SQLi: ATRDF 0.74, ECML 0.67, 30-day logs 0.58.
- Command injection / RCE: ModSec-WP 0.48, ATRDF 0.47, SR-BH 0.47, ECML 0.51.
- XSS: ATRDF 0.50.

Missed (< 0.2):
- **Attacks with no injection characters:** CSIC (only 6,660 of 25,065 attacks contain them;
  on those, detection is 0.58, AUC 0.84), ModSec-WP brute-force logins (0.00).
- **Request-level attacks a value model cannot see:** SR-BH verb tampering, request smuggling,
  protocol manipulation, faked source data, scanning (all ≈ 0).
- **Attack types thin or absent in training:** ATRDF cookie injection 0.00, Log4j 0.01, log forging
  0.02; SR-BH response splitting 0.001.
- **File probing:** 30-day logs, 48,212 requests flagged only by CRS rule 930130 (plain paths like
  `/.env`): 0.001. Expected, since these paths look benign character by character.

### Per test set

**ModSec-WP.** The 9,105 normal transactions hold only 1,148 distinct requests, so the main number
is after removing duplicates. Without deduplication: 0.943 (AUC 0.978). Brute-force logins (1,887
after deduplication) are reported apart; at the main threshold none are caught, as expected.

**ECML/PKDD 2007.** Value-level AUC 0.966. Of the detected attacks whose attack span is in a scored
value, the highest-scoring value is the attack value in 9,102 of 9,200. The 1% threshold (3.61) is
set by a tail of random-string values in ECML's normal requests; at the val threshold the model
catches 85.5% with 5% false alarms. 710 attacks have no scored value at their span (detection 0.01).

**ATRDF.** Normal traffic is clean and scores low (1% threshold −1.25; 0 false alarms at the val
threshold). The low overall number comes from three attack types the model does not know (cookie
injection, Log4j, log forging), which are 41% of ATRDF's attacks.

**SR-BH 2020.** The 1% threshold is high (1.91), so some normal requests score like attacks. SQLi, the
largest class (250,311), is caught only 16% of the time, far below other sets; with the val
threshold detection is 0.35 at 2.4% false alarms. With X-WAD labels it gets worse (0.019, AUC 0.72):
the 1% threshold jumps to 8.98, meaning the top 1% of X-WAD "normal" requests score like strong
attacks. That suggests many of X-WAD's attack→normal flips are real attacks, or SR-BH labels are
noisy in both versions. Worth a look before trusting either SR-BH number.

**CSIC 2010.** Same picture as phase 4 (0.164 vs 0.185). On injection-like attacks only: 0.579
(AUC 0.844). Scoring only CSIC's test files changes nothing (0.164).

**30-day ModSecurity logs.** No normal traffic and no ground truth, so only detection at the val
threshold. Non-probe attacks: 0.401. Agreement with the values CRS flagged: for `ARGS` matches the
flagged value scores above threshold 9,608 times and below 4,360 times (69%); file-path matches
(`REQUEST_FILENAME`) almost never (51 of 49,016).

### CSIC-normal check

Retrained with CSIC's `normalTrafficTraining.txt` values added as normal (74,717 distinct values),
scored on CSIC's test files only:

| Model | Detection at 1% FA | ROC AUC | Injection-like only: detection / AUC |
|---|---|---|---|
| Baseline | 0.164 | 0.624 | 0.579 / 0.844 |
| + CSIC normal traffic | 0.185 | 0.605 | 0.607 / 0.816 |

Seeing CSIC's normal traffic gains 2–3 points at 1% false alarms but lowers AUC. **The CSIC gap is
not about unfamiliar normal traffic; it is about attacks the model cannot see as attacks.** Adding
CSIC normal traffic is not worth it.

### Implications for phase 6 and 7

1. More and broader attack data (phase 7) is the clearest lever: command injection, CRLF/log forging,
   Log4j-style JNDI strings and cookie attacks are thin in training.
2. Header and cookie values need attack injections that match real attacks (ATRDF cookie injection,
   Log4j in headers).
3. Request-level attacks (verb tampering, smuggling, scanning, brute force) are out of scope for a
   value model and should be listed as such in the write-up.
4. SR-BH labels need a check before its numbers are reported.

### Data notes

- Overlap check (training vs all six test sets) excluded 2,632 ids: 1,196 attack values and 1,436
  open-appsec normal requests. 1,126 of the attack values also appear in ModSec-WP.
- Artifact probe: mechanics AUC 0.499 (pass); with length 0.874, unchanged from phase 3. The length
  check shows no length shortcut in the model (swap values ≤ 1% above threshold in every bucket).
- Run times on the user's machine: data steps 4 min (1.2 GB peak), training 1.5 min (2.0 GB),
  evaluation 7 min (1.1 GB).
