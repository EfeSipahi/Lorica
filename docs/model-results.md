# Model results: baseline v1 and v2

Results of steps M1–M3 of the [model plan](model-plan.md), 3 December 2026. The numbers come
from `data/processed/model/baseline-v{1,2}/manifest.json` and `.../eval/manifest.json`.

## How to read the tables

- **Detection** and **false alarms** are per request, at the threshold from validation (1%
  false alarms on untouched validation requests). The test sets never set a threshold.
- **AUC** is the ROC AUC per request (normal against attack).
- **At 1% on the set** uses a threshold set on that test set. It only compares the ranking,
  for example with the TUNA baseline. It is not a fair result.
- Option A scores only the `User-Agent` header. Option B scores all headers except the fixed
  browser headers. Option C scores all headers.

## Summary (v2, option B)

| Test set | Detection | False alarms | AUC | At 1% on the set |
|---|---|---|---|---|
| Injected test (81 open-appsec sites) | 98.5% | 0.25% | 0.999 | – |
| ModSec-WP | 80.3% | 0.09% | 0.981 | 84.4% |
| ECML/PKDD 2007 | 87.7% | 6.8% | 0.940 | 68.1% |
| SR-BH 2020, X-WAD labels | 72.6% | 3.9% | 0.873 | 39.1% |
| SR-BH 2020, original labels | 74.2% | 19.1% | 0.820 | 12.1% |
| ATRDF | 34.2% | 0.01% | 0.747 | 34.6% |
| CSIC 2010 | 19.1% | 0.02% | 0.606 | 21.2% |
| ModSecurity logs (attacks only, body logged) | 14.9% | – | – | – |

For comparison, the TUNA baseline gave 18.5% on CSIC (AUC 0.61) and 56.2% on ECML (AUC 0.93),
both at 1% on the set.

## v1 against v2

Option B. The changes from v1 to v2 are in the [model plan](model-plan.md#versions).

| Test set | v1 detection | v1 false alarms | v1 AUC | v2 detection | v2 false alarms | v2 AUC |
|---|---|---|---|---|---|---|
| Injected test | 90.6% | 0.87% | 0.992 | 98.5% | 0.25% | 0.999 |
| ModSec-WP | 74.2% | 0.05% | 0.975 | 80.3% | 0.09% | 0.981 |
| ECML/PKDD 2007 | 65.2% | 3.6% | 0.885 | 87.7% | 6.8% | 0.940 |
| SR-BH 2020, X-WAD | 8.9% | 0.1% | 0.281 | 72.6% | 3.9% | 0.873 |
| ATRDF | 26.6% | 0% | 0.703 | 34.2% | 0.01% | 0.747 |
| CSIC 2010 | 8.5% | 0% | 0.602 | 19.1% | 0.02% | 0.606 |
| ModSecurity logs | 5.0% | – | – | 14.9% | – | – |

The thresholds: v1 4.26 (A and B); v2 1.94 (A and B) and 2.99 (C).

## Header options (v2)

| Test set | A detection / false alarms | B detection / false alarms | C detection / false alarms |
|---|---|---|---|
| Injected test | 96.8% / 0.25% | 98.5% / 0.25% | 96.5% / 0.09% |
| ECML/PKDD 2007 | 87.7% / 6.6% | 87.7% / 6.8% | 85.5% / 3.6% |
| SR-BH 2020, X-WAD | 72.5% / 3.9% | 72.6% / 3.9% | 33.2% / 0.17% |
| ATRDF | 34.2% / 0% | 34.2% / 0.01% | 32.7% / 0% |
| ModSecurity logs | 14.9% | 14.9% | 8.3% |

Option C is worse now, for a reason that can be fixed (finding 4 below).

## Per attack type (v2, option B)

| Test set | Good | Weak |
|---|---|---|
| SR-BH (X-WAD) | path-traversal 93.7%, cmdi 91.0%, sqli 89.1%, crlf 82.3% | other 15.5%; X-WAD rows 67.4% |
| ECML/PKDD | xss 95.5%, xpathi 95.1%, ldapi 94.7%, ssi 87.1%, path-traversal 86.0%, sqli 84.9% | cmdi 72.4% |
| ModSec-WP | sqli 95.4%, path-traversal 95.8%, xss 82.9% | cmdi 31.9%, other 0% |
| ATRDF | path-traversal 100% | sqli 50.3%, xss 50.0%, cmdi 46.9%, log4shell 0%, crlf 0%, other 0% |
| ModSecurity logs | sqli 89.1%, path-traversal 74.5%, xss 72.7% | cmdi 24.3%, other (file probes) 9.2% |

## Findings

1. **Short values caused false alarms in v1.** The value `/` (cookie `_landing_page=/`) and
   `=` got high scores. v2 does not score values with fewer than 3 characters, the same rule
   as for the attack values.
2. **`+` in the path hid SQL injection.** The splitter does not form-decode the path, so SR-BH
   attacks such as `/blog/index.php/registration%29+UNION+ALL+select+NULL+--+` reached the
   model as `+union+all+select+`. v2 changes `+` to a space. SR-BH sqli went from about 5% to
   89%.
3. **Many SR-BH "normal" rows are attacks.** Normal paths with false alarms contain
   `<script>alert(1)`, `/etc/passwd` and `..%2F..%2F`. With the X-WAD labels, the false
   alarms go from 19.1% to 3.9%. Use the X-WAD result as the SR-BH result.
4. **One common value can set the threshold.** The threshold is the score of the request at
   the 99th percentile. When one value is in many requests, its score becomes the threshold:
   - Option C: the header `Accept: */*` gets 2.99, because `/*` and `*/` look like SQL
     comments. It is in almost every request.
   - Options A and B: one consent cookie (`eupubconsent-v2`) of one validation site, in 151
     requests, gets 1.94. This threshold is too low for other sites.
5. **URLs in values look like attacks.** In SR-BH, the WordPress cookie
   `comment_author_url_<hash>=http://www.example.com` gets 2.33, above the threshold of 1.94.
   It causes 15,043 of the SR-BH false alarms. Open-redirect and file-inclusion payloads are
   URLs, and the model learned that a URL is suspect.
6. **ATRDF has attacks that this design cannot see:**
   - Cookie injection (13,954 "other"): the payload is a Python pickle in base64
     (`gASV...`). The model sees only base64 text.
   - log4shell (6,862): the payload `${jndi:...}` is in `Sec-Fetch-Dest`,
     `Sec-Fetch-Site` and `Accept-Encoding`. Options A and B do not score these headers, and
     option C has a high threshold (finding 4).
   - Log forging (crlf, 7,142): `val=8567%0ASIGNOUT: user Esther`. A new line and normal
     words, with no attack signs.
7. **The ModSecurity logs are mostly file probes.** 50,613 of the attacks are requests for
   files such as `/.env` and `/.git/config`. They contain no payload. A value model cannot find
   them; a list of sensitive paths can.
8. **CSIC stays low (AUC 0.61).** Many CSIC "attacks" are bad values with no attack text, for
   example a letter in a postal code. This is the same result as TUNA. Only a model that knows
   the normal values of each parameter can find them (see the `CSIC2010` branch idea).
9. **ECML has 6.8% false alarms.** ECML normal values are random synthetic strings, which do
   not look like real traffic.
10. **The injection controls passed.** Swap requests got 0.6% false alarms and untouched
    requests 0.45% (option B, validation). So the model did not learn the injection itself.

## Next steps (v3 candidates)

| # | Change | For finding |
|---|---|---|
| 1 | Set the threshold so that one value cannot set it: for example, count each distinct (location, value) once, or cap its share of the validation requests | 4 |
| 2 | Give common normal values more weight, or more training passes and a tuned `alpha` (on validation only) | 4, 5 |
| 3 | Add normal URL values to training: URLs in cookies, parameters and the Referer | 5 |
| 4 | Decode base64 when a value is base64, and score the decoded text too | 6 |
| 5 | A small rule list for sensitive paths (`/.env`, `/.git/`, `wp-config.php`, …), reported apart from the model | 7 |
| 6 | A stronger model: hand features (special characters, decoding depth, entropy) with gradient boosting, or a small character CNN | all |
