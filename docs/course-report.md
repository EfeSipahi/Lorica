# Lorica: Field-Level Detection of Web Attacks in HTTP Requests

**Course project report, BIL4107**

| | |
|---|---|
| Group members | [Group members] |
| Instructor | [Instructor] |
| Date | [Date] |
| Status | Final (12 December 2026) |

## Abstract

Web applications receive attacks inside HTTP requests that look normal from the outside. Lorica is a
defensive intrusion detection model. It scores each input of a request (the path, each parameter,
cookie and header value) and marks the request as an attack when its highest field score is above a
threshold. We converted 13 public datasets into one common format. The training data has real normal
traffic from 692 websites (open-appsec, 1.04 million requests) and about 111,000 public attack
values, which we inject into single fields of these requests, plus generated inert samples for rare
attack forms. The model is a logistic regression on hashed character 1–5-grams. Thresholds come from
normal validation requests; six public test sets never set a threshold or a choice. A paired test
over 5 training seeds decides whether a change helps. The final system (baseline v6 with a
sensitive-path rule and a static deserialization rule) finds 99.2% of the injected attacks, 92.7% of
the ModSec-WP attacks with 0.47% false alarms and 66.8% of ATRDF, but only 28.7% on CSIC 2010, and it
has 1.85% false alarms on validation. The paired tests also found a dataset shortcut: about half of
the v3 detection on SR-BH 2020 came from a normal WordPress cookie. A byte-level CNN finds more on
ATRDF and SR-BH but fails our false-alarm guard, so it is a second model. A site profile, a learning
stage after the model, lowers the validation false alarms from 2.08% to 0.87% with almost no
detection loss and resists poisoning by fewer than 3 clients, but most of its gain comes from one
site, so it stays experimental.

## 1. Introduction

### 1.1 The problem and the goal

Most attacks on web applications arrive inside ordinary HTTP requests: an SQL injection in a query
parameter, a cross-site scripting (XSS) payload in a form value, a log4shell lookup in a header.
A web application firewall (WAF) inspects
requests before they reach the application. Rule-based WAFs need expert upkeep and can give many
false alarms. Machine-learning (ML) WAFs learn from examples, but the public HTTP datasets are
small, old or have wrong labels (Section 2.3), so a model can learn a property of one dataset
instead of a property of attacks.

Lorica must find injection attacks, keep false alarms low on real normal traffic, work on datasets
that it did not see in training, and tell which part of the request caused an alarm. Lorica is a
detector only. It does not block traffic.

### 1.2 Why field-level detection

A **splitter** cuts each request into **fields**: the path, each query or form parameter, each
JSON leaf, each cookie and each header. The **location** of a field tells where it is (for example
`query` or `cookie`). The model scores each field, and the **request score** is the highest field
score. This design has three advantages:

1. **Training data.** The public payload lists have no request around them. A payload can go into
   one field of a real normal request (injection), and the rest of the request stays real.
2. **Explanation.** An alarm names the field that caused it.
3. **Less dataset shape.** The model sees one decoded value and its location, not the number or
   the order of the headers, which differ between datasets.

The design has limits. A format error with no attack text, an attack split across two fields, or
an attack inside a parameter name (`user[$ne]=1`) looks normal in each field. And each field is one
more chance for a false alarm (with 0.1% per field, a request with 20 fields has about 2%), so
Lorica sets its thresholds per request.

### 1.3 Contributions

1. Converters for 13 public datasets into one common format, with a field splitter.
2. A training set made by injection of reviewed public attack values into real normal traffic,
   with a "swap" control and an exact overlap check against all test sets.
3. A field-level linear model, evaluated on six public test sets that never set a threshold or a
   choice.
4. A paired 5-seed test method with a fixed "clear" rule, and a series of measured changes. One of
   them found a dataset shortcut in SR-BH 2020.
5. A comparison with the open-appsec WAF.
6. An error analysis of the misses of the main system, which led to step B6 (visible line breaks and
   new generated attack forms) and baseline v6.
7. A byte-level CNN on the GPU, compared on the same splits, thresholds and rules.
8. A site profile (a learning stage after the model, the open-appsec idea) with a cap,
   distinct-client counting and poisoning tests, as a tested component and a demo.

## 2. Background and related work

### 2.1 Signature and machine-learning WAFs

A signature WAF, such as ModSecurity with the OWASP Core Rule Set (CRS), compares each request with
rules for attack text, protocol errors or access to sensitive files. Rules are easy to explain,
but their false-alarm rate depends on the application: one study measured CRS at 39.69% false
alarms on real Drupal traffic (Riverol et al.).

ML detectors range from Random Forests on hand-made features to embedding and transformer models
(for example HTTP2vec and WADBERT). Many report F1 scores of 96–99.9% on CSIC 2010, but from random
splits of a dataset with many copies: 74% of the CSIC normal test records repeat normal training
content. On a new application, results fall sharply: one Random Forest went from a detection rate
of 1.00 in training to 0.22 on the application it had to protect (Riverol et al.). Our first,
archived experiment showed the same problem on a small scale: on 1,000 CSIC requests with a
content-grouped split, the best model (Random Forest v2) got F1 70.05% and 29.00% false alarms on
199 test requests.

### 2.2 open-appsec

open-appsec is an open-source WAF with a machine-learning engine and two models:

- The **basic model** ("Simple model V1.0") runs locally and needs no account. It reads the full
  raw request and gives it one of four confidence levels (Low, Medium, High, Very High). The
  default setting blocks High and Very High ("High+"). In "detect-learn" mode, an unsupervised part
  also learns from the traffic.
- The **advanced model** needs an account on the open-appsec portal. open-appsec says that it is
  more accurate. We did not test it.

### 2.3 Public datasets and their label problems

Only five public datasets store whole, labeled HTTP requests, and each has a flaw:

- **CSIC 2010** is mostly copies, and every PUT request is anomalous. Its maintainers "do not know
  how real attacks and anomalous traffic distribute" in it. Many "anomalous" requests are valid
  requests with a typing error or a badly formatted value, with no attack text.
- **ECML/PKDD 2007** replaced all URLs, names, values and headers with random strings. Its seven
  attack classes are almost equal in size, which points to generated attacks.
- **SR-BH 2020** is real traffic to one WordPress site, labeled from CRS alerts and then reviewed.
  The X-WAD audit estimates that about 13.8% of the rows have a wrong label and lists 126,003
  normal rows that are attacks. Another audit (WAMM) estimates 5.3%.
- **open-appsec:** each attack request is `GET /?p=<payload>` with two headers; each normal request
  has 10–20 real browser headers. A classifier trained on this pair can learn to count headers.
- **ATRDF** is synthetic traffic to a local JSON API.

## 3. Datasets

### 3.1 The 13 datasets

| Dataset | Role in Lorica | Size used | License |
|---|---|---|---|
| open-appsec WAF Comparison Project | Normal training traffic; payloads of its attack requests | 1,040,242 normal requests (692 sites); 73,924 attack requests | Apache-2.0 / "mostly MIT" |
| modsec-learn (SQLi side) | Attack values | 19,623 values | None |
| HttpParams | Attack values (`anom` rows only) | 11,763 of 31,067 rows | MIT |
| GoTestWAF | Attack values; benign texts that look like attacks | about 170 payloads, 47 texts | MIT |
| SecLists (`Fuzzing/`) | Attack values | about 70 files | MIT |
| PayloadsAllTheThings | Attack values (`Intruder/` lists) | about 37,000 lines | MIT |
| CSIC 2010 | Test set | 97,065 requests | None |
| SR-BH 2020 with X-WAD fixes | Test set | 907,813 requests | CC0 / Apache-2.0 |
| ECML/PKDD 2007 | Test set | 50,116 requests | None |
| ModSec-WP | Test set | 27,686 requests | CC-BY-4.0 |
| ATRDF | Test set | 459,049 requests | None, local use only |
| 30-day ModSecurity logs | Test set, attacks only | 61,036 requests | CC-BY-4.0 |
| Fwaf | Not used (low trust) | – | None |

Because of size and because several sources have no license, git keeps only the manifests of the
converted data.

### 3.2 Training data and test sets

The **normal training data** is the open-appsec traffic, recorded while browsing real websites. The
splitter makes 56,876,593 fields from its 1,040,242 requests, about 55 per request, because
browsing traffic has many cookies. The **attack training data** comes from the six payload sources
in rows 1–6 of the table (from HttpParams only the attack rows, because its normal side comes from
CSIC). We use only the payloads of open-appsec's attack requests, because of the header
shortcut in Section 2.3.

| Test set | Requests | Normal | Attack | Fields | Attack position |
|---|---|---|---|---|---|
| CSIC 2010 | 97,065 | 72,000 | 25,065 | 1,401,775 | Not known |
| SR-BH 2020 | 907,813 | 525,193 | 382,620 | 6,515,476 | Not known |
| ECML/PKDD 2007 | 50,116 | 35,006 | 15,110 | 2,627,862 | 15,973 fields with label 1 |
| ModSec-WP | 27,686 | 9,125 | 18,561 | 136,776 | Not known |
| ATRDF | 459,049 | 391,747 | 67,302 | 6,511,295 | Not known |
| ModSecurity logs (30 days) | 61,036 | 0 | 61,036 | 435,974 | 61,415 fields with label 1 |

- **SR-BH** has two results: with the original labels, and with the X-WAD labels, which make the
  126,003 marked normal rows attacks. The X-WAD result is the main SR-BH result.
- **ModSec-WP** has one row per CRS message (108,883 rows), grouped into 27,686 requests.
- **ModSecurity logs:** of 151,845 transactions, we keep the 61,036 with a CRS injection tag, as
  attacks. 50,613 of them are file probes (for example `/.env`). The 1,541 requests whose attack
  was in a body that the log did not keep are left out of the evaluation.

### 3.3 The common format

Every dataset becomes JSON Lines records: **request records** (method, target, headers in their
original order, body, label and attack types), **value records** (one payload with its label and
type) and **field records** from the splitter. Network, timing, session and response fields are not
kept, and attack types are only for reports. Every output folder has a `manifest.json` with the
hashes and counts, so anyone can rebuild the data and compare.

### 3.4 Attack values: review, merge and overlap check

We read random samples of each source and type and turned every finding into a rule for a file, a
section or a pattern, never a hand edit. The merge removes exact copies and four values
with conflicting labels. It keeps 112,730 attack values, 246 benign values and 6,810 values with no
label. Path traversal is 40% of the attack values, and some types are very rare (log4shell 110,
crlf 7).

The **overlap check** compares exact text with all six test sets. It removes 1,723 attack values
that are also test-set field values, 1,467 of them because of ModSec-WP, which was probably built
from the same public lists. 118,063 values stay, 111,349 of them attacks. No open-appsec request
equals a test request, and no open-appsec field equals a label-1 test field.

## 4. Method

### 4.1 Request splitter and fields

| Location | One field for | Decoding |
|---|---|---|
| `path` | The full path, not split at `/` | Percent-decode one time |
| `query`, `body-form` | Each parameter | Form-decode one time |
| `body-json` | Each JSON leaf value | JSON parse |
| `body-raw` | Any other body (multipart, XML, text) | None |
| `cookie` | Each cookie pair | Percent-decode one time |
| `header` | Each header except `Cookie` and `Referer` | None |
| `referer-*` | The parts of a Referer URL, or the whole Referer | As for a URL |

Empty values are skipped. A field label is 0 in a normal request, 1 for an injected field, and "not
known" when the source does not show the attack position. Parameter names are never model inputs.

### 4.2 Injection and the training set

The 692 sites are split 80/10/10 into training, validation and injected-test sites (531, 80 and
81). The attack values are split 80/10/10 by a hash of a payload "skeleton" (lower case, digits as
`0`), so near-copies stay together. No site and no payload is on both sides.

An attack value replaces the value of one field of a real request, or becomes one new field. A
table gives the locations for each attack type: for example, SQL injection goes mostly to the
query, and log4shell mostly to headers. In v3, the 794,077 training requests give 1,280,556
distinct normal fields, and each of the 88,885 training attack values is used two times (177,770
attack rows).

Validation and the injected test each have 15,000 untouched normal requests, 7,500 attack requests
(one injected field each) and 7,500 **swap** requests, in which one field gets a normal value from
another site by the same steps. More alarms on swap than on untouched requests would show that the
model learned the injection, not the attack. The **injected test** measures the model on data like
its training data; the six test sets measure transfer.

### 4.3 Normalization and features

Each value is changed to lower case and decoded up to two more times (percent and HTML entities).
From v2, `+` becomes a space, and values with fewer than 3 characters are not scored and not
trained. The features are **character 1–5-grams**, hashed to 2^20 columns and scaled to length 1,
plus **one column for each location**. v3 adds the number of extra decoding passes and the length,
and it also scores the readable text inside **base64** values.

### 4.4 Model

The model is a logistic regression trained with stochastic gradient descent (scikit-learn
`SGDClassifier`, log loss), with balanced classes. In v3, a normal field weighs sqrt(copies), so a
common normal value counts more; no attack type has more than 25% of the attack weight (the **type
cap**); alpha is 1e-6, with 3 passes. A grid on validation only chose these settings, and v4 keeps
them. A linear model is fast and its n-gram weights show what it learned, but it scores each n-gram
alone.

### 4.5 Request score and thresholds

A request is an alarm when its score is above the threshold. **Every threshold comes from the
normal validation requests.**

- **Method "request"** (v1, v2): 1% of the 15,000 untouched validation requests are above the
  threshold. In v2, one common value set it: `Accept: */*` (`/*` and `*/` look like SQL comments),
  or one consent cookie of one site.
- **Method "distinct"** (from v3): each distinct (location, normalized value) of the
  highest-scoring field counts once, and 1% of these values are above the threshold. One common
  value cannot set the threshold, but the request false-alarm rate on validation is then not
  exactly 1% (0.45–1.61% over the v3 seeds).

### 4.6 Header options A, B and C

**Option A** scores only `User-Agent`, `Referer` and `Cookie`, as in the project brief. **Option B**
scores all headers except fixed browser headers (`Host`, `Accept`, `sec-fetch-*` and others).
**Option C** scores all headers. From v3, option C is the main result, because ATRDF puts log4shell
payloads into `Sec-Fetch-Dest`, `Accept-Encoding` and other fixed headers.

### 4.7 The sensitive-path rule

File probes such as `/.env` have no payload, so a value model cannot find them. v3 adds a short list
of sensitive paths, written from general knowledge (scanner probes, and old and backup files from
the OWASP Web Security Testing Guide) before the v3 test results. It matches none of the training
and validation requests. The rule is reported apart from the model, and as "model OR rule".

### 4.8 The deserialization rule

A second rule, added after v4, flags a field value that holds a serialized object. It reads the
structure of the format, not class names: a Python pickle with a global lookup and a call or build
opcode, a Java object stream (`aced0005`, base64 `rO0AB`) with a class descriptor, a PHP object
`O:<n>:"<class>"` with a consistent length, a .NET BinaryFormatter header or JSON `$type`, and the
node-serialize function marker. It tries the decodings of the model (percent, HTML, base64) and hex.
The parsing is static: pickle opcodes are listed with `pickletools.genops`, and no deserializer runs.
Truncated data gives no alarm. Like the path rule, it is reported as "model OR rule".

## 5. Evaluation method

### 5.1 Metrics and the role of the test sets

**Detection** is the share of attack requests that are alarms, and **false alarms** the share of
normal requests that are alarms, both at the validation threshold. **AUC** is the ROC AUC per
request; it does not depend on the threshold. **Detection at 1% on the set** puts the threshold on
the test set itself, so it only compares how well models rank requests. The ModSecurity logs give
detection only.

All thresholds and settings come from validation; the test sets give scores only. We did read
test-set errors to find the causes of problems, so every fix must be general. In step B4, test
errors chose the attack types, so its test results are not a fair estimate.

### 5.2 Seed runs and the "clear" rule

One run is not enough to compare versions. v3 was trained twice by accident, with 18 more fields in
the second training set. Validation moved only from 98.45% to 98.61%, but ModSec-WP moved from
82.5% to 91.9%: a group of similar attacks can sit near the threshold and move together.

So we train each version or change with 5 **seeds** (2026–2030). The seed sets the training order
and the random state of the model; the data stays the same. Each seed gets its own validation
thresholds. The **effect** of a change is the change minus its base, **paired by seed**. The **seed
spread** is the highest minus the lowest result of the base. An effect is **clear** when at least 4
of 5 seeds have the sign of the mean and the mean is larger than the seed spread on that set. All
other effects are "not measurable". With v3, a gain of less than about 1 point on validation, 2 on
ECML, or 3 on CSIC, SR-BH, ModSec-WP or ATRDF is inside the spread; on the ModSecurity logs, even
14 points are.

Seed 2026 with the base setting gives exactly the baseline model. New training rows go in after all
old rows are in their final order, so a run without them reproduces the old run exactly.

### 5.3 The feature cache

Making the n-grams and hashes took about 63% of each training pass, and a GPU does not help this
text work. The feature cache makes them one time and keeps them on disk (3.68 GB for v3); tests
check that it gives exactly the same model. With the cache, 5 v3 models scored on all test sets take
about 16 minutes, against about 29 minutes for the v3 grid and the scoring of one model.

## 6. Results

All results are per request, in %: detection / false alarms ("det." / "FA").

### 6.1 From v1 to v3

v2 changed four settings of v1: no scoring of values shorter than 3 characters (the cookie value
`/` had set the v1 threshold), `+` as a space (SR-BH SQL injection in the path went from about 5%
to 89%), normal header values in training, and a normal weight of 1 + ln(copies).

| Test set (option B, one run) | v1 det. / FA | v2 det. / FA | v2 AUC |
|---|---|---|---|
| Injected test | 90.6 / 0.87 | 98.5 / 0.25 | 0.999 |
| ModSec-WP | 74.2 / 0.05 | 80.3 / 0.09 | 0.981 |
| ECML/PKDD 2007 | 65.2 / 3.6 | 87.7 / 6.8 | 0.940 |
| SR-BH 2020, X-WAD | 8.9 / 0.1 | 72.6 / 3.9 | 0.873 |
| ATRDF | 26.6 / 0 | 34.2 / 0.01 | 0.747 |
| CSIC 2010 | 8.5 / 0 | 19.1 / 0.02 | 0.606 |
| ModSecurity logs | 5.0 | 14.9 | – |

The swap control passed: 0.6% false alarms on swap requests, 0.45% on untouched ones (v2,
validation). v3 then made nine changes, each for a measured v2 problem: the distinct threshold,
option C, the sensitive-path rule, normal URL values and swap values in training, the type cap,
the decoding-pass and length features, base64 decoding, and the grid.

### 6.2 Seed runs: v2 against v3

Option C, mean over 5 seeds (for v3 detection also the lowest and highest seed).

| Test set | v2 det. / FA | v3 det. (range) | v3 FA | v3 AUC |
|---|---|---|---|---|
| Validation | 96.48 / 0.32 | 98.37 (97.76–98.61) | 0.76 | 0.9986 |
| Injected test | 96.60 / 0.11 | 98.77 (98.11–99.07) | 0.24 | 0.9993 |
| ModSec-WP | 78.69 / 0.05 | 91.58 (90.26–92.73) | 0.34 | 0.9777 |
| ECML/PKDD 2007 | 86.30 / 3.99 | 92.43 (91.48–93.03) | 11.11 | 0.9603 |
| SR-BH 2020, X-WAD | 38.48 / 0.88 | 72.09 (70.70–73.51) | 3.90 | 0.8994 |
| ATRDF | 32.98 / 0.00 | 35.27 (34.29–37.73) | 0.00 | 0.7979 |
| CSIC 2010 | 15.01 / 0.00 | 18.68 (17.34–19.57) | 0.02 | 0.6117 |
| ModSecurity logs | 8.50 | 25.85 (17.09–31.09) | – | – |

On every test set except SR-BH, the lowest v3 seed finds more than the highest v2 seed, but v3 gives
more false alarms (ECML 11.1% against 4.0%). The **path rule** finds 80.2% of the ModSecurity logs
alone, and model OR rule 90.8%; on ECML it adds about 2.3 points of false alarms (its `db-dump`
pattern matches random ECML paths). The SR-BH numbers of v3 are too high (Section 6.4).

### 6.3 Step A: ablations

Each run turns off one v3 change, with the same 5 seeds. The effect is v3 minus the run.

| v3 change | Verdict | Clear effects |
|---|---|---|
| Swap values | Helped | ModSec-WP detection +7.34 (C), +3.60 (B) |
| Type cap 25% | Helped | ModSec-WP detection +4.18 (C) |
| alpha 1e-6 | Helped and hurt | ModSec-WP +3.13 (C); lower ECML AUC (B) |
| Distinct threshold | Helped | Fewer option C false alarms on three test sets |
| URL values | Helped a little | Fewer option B false alarms on ModSec-WP and ATRDF |
| Path rule | Helped, with a cost | ModSecurity logs +64.93, CSIC +4.95; ECML false alarms +2.30 |
| base64 | Hurt a little | SR-BH X-WAD AUC −0.0136 |
| Decoding passes, length, sqrt weight | No measurable effect alone | – |

No single change explained the higher ECML false alarms. One more run turned off swap values, the
sqrt weight and alpha 1e-6 together, with a much larger effect than the sum of the single ones:

| Mean of 5 seeds | v2 | v3 | v3 without the three |
|---|---|---|---|
| Validation, option C | 96.48 / 0.32 | 98.37 / 0.76 | 91.20 / 0.02 |
| ModSec-WP detection, option C | 78.69 | 91.58 | 75.48 |
| ECML false alarms, option C | 3.99 | 11.11 | 1.38 |
| SR-BH X-WAD detection, option C | 38.48 | 72.09 | 19.45 |

The three changes **stand in for each other**: any one of them keeps the validation threshold low,
so each single run shows only a small effect. Together they clearly raise validation detection
(+7.17 points), and the ECML false alarms are the price. So fewer false alarms had to come from data
fixes.

### 6.4 Step B1: `http://` URLs and standard header values

B1 added two kinds of normal training rows: 50,000 **`http://` URLs** made from the training-site
URLs (the v3 URL values were almost all `https://`), and 49,962 **standard header values** made from
the grammar and examples of the HTTP standards. Section 7.2 gives the 5-seed means of v3 and of
both fixes together (`b1-both`).

1. **The SR-BH cookie false alarms disappear.** In v3, the cookie
   `comment_author_url_<hash>=http://www.example.com` was the top field of 14,771–15,015 of the
   15,361–16,207 SR-BH false alarms of each seed; with the fix, of none. SR-BH X-WAD false alarms
   fall from 3.90% to 0.31% (clear).
2. **About half of the v3 SR-BH detection came from this normal cookie.** Many SR-BH attack requests
   carry it. In v3 seed 2026, it was the top field of 195,600 of the 373,896 detected attack
   requests. With the fix, the model must find the payload, and detection falls from 72.1% to 42.3%
   (clear). At 1% false alarms on the set, it finds 47.2% instead of 24.5% (clear): the ranking
   became much better.
3. **The header values remove the ECML `Cookie2: $Version="2"` false alarms**, but the ECML rate
   does not fall measurably: other random ECML values take their place.

Validation detection, ATRDF, CSIC and the ModSecurity logs do not change measurably. From B1 on, we
compare SR-BH results only with runs that have the `http://` fix.

### 6.5 Steps B2 and B3: not kept

Both steps change only the scoring of the 5 `b1-both` models.

**B2, a threshold for each location.** The validation headers have few distinct values (5,992 in
15,000 requests) and low scores, so the header threshold falls far below the others, and every
header value that validation does not have becomes an alarm: ECML false alarms 10.9% → 73.7%, CSIC
0.02% → 80% (one old User-Agent in all requests), all clear. Validation shows only +0.68 points.

**B3, long values in parts** of about 100 characters, for log4shell inside long ATRDF values. ATRDF
log4shell stayed at 0.3–0.6% (0.7% before): the expression itself holds a long web address
(`${jndi:ldaphttps://<site>/uploads/<hash>.exe}`) and scores low even alone. Parts of long normal
values also raise the thresholds, so detection falls (ModSec-WP −8.0 to −9.2, clear).

### 6.6 Step B4: attack data for deserialization, cmdi and log4shell

Three types were weak on the test sets: ATRDF cookie attacks (base64 Python pickle objects, 0%),
ATRDF log4shell (0.7%) and ModSec-WP cmdi (50%). The public lists had no more usable examples, so
a generator made **inert samples**: reserved example hosts only, cmdi with harmless commands (`id`,
`whoami`, `echo`, `sleep` and a few others), log4shell in the public lookup syntax, and
deserialization samples that do not work (format markers, class names as text, random filler).
1,500 deserialization, 4,964 cmdi and 2,000 log4shell values stayed. Their validation part makes a
**check set** of 865 injected requests, free of the test sets but made by the same generator.

| Option C, mean of 5 seeds | `b1-both` | + deser | + cmdi | + log4shell | all three |
|---|---|---|---|---|---|
| Injected test FA | 0.30 | 1.48 | 0.41 | 0.34 | 1.32 |
| ATRDF log4shell | 0.7 | 1.7 | 0.9 | 36.8 | 20.1 |
| ATRDF cookie injection | 0.0 | 99.8 | 0.0 | 0.1 | 80.3 |
| SR-BH X-WAD cmdi | 83.0 | 68.3 | 89.5 | 82.8 | 70.4 |
| Check set, 865 requests | 32.8 | 47.9 | 62.4 | 57.6 | 94.6 |

**Validation does not change measurably** with any addition: it has only 6 log4shell requests and
no deserialization request.

- **log4shell: kept.** ATRDF log4shell 0.7% → 36.8% (clear); the long URL around the expression
  causes the other misses. Check set 18% → 99%.
- **cmdi: kept.** SR-BH X-WAD cmdi +6.4 (clear), check set 49% → 97%. Costs: a lower ECML ranking
  (−6.9 at 1% on the set, clear) and small false-alarm rises.
- **deser: dropped.** It finds the ATRDF cookie attacks (0% → 99.8%), but only through one name:
  13,921 of the 13,954 attacks contain `builtins.eval`, and 7 training values have it too. New
  pickle objects with another module name are found in only 0–17.5%. A real Java serialized object
  in a cookie of one injected-test site becomes a false alarm in all 5 seeds (0.30% → 1.48%, clear),
  and SR-BH cmdi falls by 14.8 points (clear).
- **All three together** are worse than cmdi and log4shell: the deser costs stay, and the log4shell
  gain halves.

### 6.7 Comparison with open-appsec: method

We replayed 55,000 sampled requests (5,000 normal and 5,000 attack requests per test set) through
the open-appsec basic model, with only the web-attack engine on. Canary requests and a repeat check
found no missed events. NGINX rejected 983 requests (1.8%) before the WAF; they are left out on both
sides. Later models are scored on the same saved replay, with no new WAF run. Section 7.5 gives the
table for v3 and v4.

The comparison has limits: the training data of the basic model is unknown, its online learning saw
the test traffic (we kept this small), and "at open-appsec's false alarms" sets our threshold on the
test set, which favours us. The two models find different attacks: with v2, either model finds 91.4%
on ECML.

## 7. Baseline v4 and the later steps

### 7.1 What v4 contains

Baseline v4 is v3 with the fixes that steps B1 and B4 kept (decisions of 6 December 2026). It uses
the v3 setting without a new grid, and the same validation and injected-test requests as v3, so v3
and v4 compare directly. Its new training rows:

| Change from v3 | Origin | Training rows |
|---|---|---|
| `http://` forms of the training URLs (B1) | `url-http` | 50,000 |
| Normal values of the standard request headers (B1) | `header-std` | 49,962 |
| Inert cmdi samples (B4) | `b4-cmdi` | 7,998 |
| Inert log4shell samples with web addresses (B4) | `b4-log4shell` | 3,198 |

v4 has no deserialization samples, no threshold for each location (B2) and no scoring in parts (B3).
Its 5 seeds are also the confirmation run of cmdi and log4shell together, and seed 2026 gives
exactly the model `baseline-v4`. Build, training and evaluation take about 30 minutes; the
largest process uses at most 4.9 GB.

### 7.2 Seed runs: v3, `b1-both` and v4

Option C, method distinct, mean of the 5 seeds (2026–2030); for v4 also the lowest and highest seed.

| Set | v3 | `b1-both` | v4 | v4 detection (range) |
|---|---|---|---|---|
| Validation | 98.37 / 0.76 | 98.44 / 1.22 | 98.70 / 1.05 | 98.61–98.79 |
| Injected test | 98.77 / 0.24 | 98.85 / 0.30 | 98.99 / 0.33 | 98.88–99.05 |
| ModSec-WP | 91.58 / 0.34 | 91.91 / 0.97 | 92.69 / 0.47 | 92.33–92.96 |
| ECML/PKDD 2007 | 92.43 / 11.11 | 92.23 / 10.86 | 92.84 / 12.87 | 92.59–93.09 |
| SR-BH X-WAD | 72.09 / 3.90 | 42.29 / 0.31 | 43.59 / 0.35 | 39.97–49.24 |
| ATRDF | 35.27 / 0.00 | 35.79 / 0.04 | 39.03 / 0.29 | 38.60–39.30 |
| CSIC 2010 | 18.68 / 0.02 | 18.36 / 0.02 | 19.56 / 0.05 | 19.48–19.72 |
| ModSecurity logs | 25.85 | 24.93 | 36.08 | 30.80–49.44 |

### 7.3 Clear effects

**v4 against `b1-both`** shows the effect of the B4 cmdi and log4shell rows together:

- ATRDF log4shell 0.65% → 32.10% (+31.45, clear; log4shell rows alone gave 36.8%). On the check
  set, v4 finds 96.5% of the cmdi (49.4% before) and 98.1% of the log4shell requests (17.9%
  before).
- The costs of B4 stay, all clear: ECML detection at 1% on the set −7.03, ModSec-WP AUC −0.0058, and
  small false-alarm rises on ATRDF (+0.25) and CSIC (+0.04).
- Validation does not change measurably (+0.26). ModSec-WP cmdi +9.5 is inside its spread (15.9).

**v4 against v3** shows B1 and B4 together:

- SR-BH X-WAD detection −28.50 and false alarms 3.90% → 0.35% (both clear). This is the B1 cookie
  shortcut, now gone (SR-BH sqli −28.62, crlf −70.02, X-WAD rows −39.49, all clear). At 1% on the
  set, v4 finds 25.41 points more (clear): it ranks the SR-BH requests much better.
- ATRDF detection +3.77 (clear), with ATRDF sqli +5.55 (clear).
- Validation +0.34 and the ModSecurity logs +10.23 are not measurable.

The test results are not a fair estimate of the gain, because test-set errors chose the B4 types.

**ATRDF cmdi depends on the seed.** Each model finds either 74.1% or 46.9% of the ATRDF cmdi
attacks: one v3 seed (2026), two `b1-both` seeds and no v4 seed have 74.1%. So the drop of the final
model (`baseline-v3` 74.1% → `baseline-v4` 46.9%) is not a measured effect.

### 7.4 The final models v4 and v5

`baseline-v4` (seed 2026), option C, whole test sets, against the single `baseline-v3` model. Read
it with the seed table above. Since 7 December 2026 the final model is `baseline-v5` (seed 2026 of
the v5 seeds, Section 7.9); its columns are on the right. Since 9 December 2026 the final model is
`baseline-v6` (Section 7.12).

| Test set | v3 C | v4 C | v4 AUC | v4 det. at 1% on the set | v4 C OR rule | v5 C | v5 AUC | v5 C OR rule |
|---|---|---|---|---|---|---|---|---|
| Injected test | 99.07 / 0.21 | 98.88 / 0.21 | 0.9992 | – | – | 99.00 / 0.30 | 0.9992 | – |
| ModSec-WP | 91.89 / 0.43 | 92.96 / 0.27 | 0.9841 | 94.64 | 92.96 / 0.28 | 93.21 / 0.54 | 0.9898 | 93.21 / 0.55 |
| ECML/PKDD 2007 | 92.95 / 11.84 | 92.63 / 13.24 | 0.9589 | 60.68 | 92.84 / 15.48 | 92.82 / 11.01 | 0.9656 | 93.02 / 13.31 |
| SR-BH X-WAD | 73.51 / 3.88 | 42.94 / 0.32 | 0.8994 | 49.28 | 43.46 / 0.40 | 43.49 / 0.32 | 0.9419 | 44.01 / 0.40 |
| ATRDF | 37.73 / 0.01 | 39.01 / 0.01 | 0.7850 | 40.98 | 39.01 / 0.01 | 38.96 / 0.05 | 0.7811 | 38.96 / 0.05 |
| CSIC 2010 | 19.40 / 0.02 | 19.54 / 0.06 | 0.6064 | 20.22 | 24.49 / 0.06 | 19.64 / 0.05 | 0.7393 | 24.59 / 0.05 |
| ModSecurity logs | 29.84 | 33.36 | – | – | 91.79 | 30.14 | – | 91.24 |

v5 on validation: threshold 1.288, detection 98.77%, false alarms 1.51% (one cookie value gives 1.0
point; the v5 seeds have 0.38–1.67%). With the deserialization rule, v5 finds 59.64% of ATRDF with
0.05% false alarms.

On validation, v4 has the threshold 1.295 and finds 98.61% with 0.46% false alarms on untouched and
0.47% on swap requests (AUC 0.9987). Per attack type, against `baseline-v3`: ATRDF log4shell 1.7% →
32.3%, ModSec-WP cmdi 48.4% → 61.3%, SR-BH X-WAD cmdi 92.0% → 85.4%, and ATRDF cmdi 74.1% → 46.9%
(the seed effect above).

### 7.5 v3, v4 and v5 against open-appsec

The same 55,000 sampled requests and open-appsec events (Section 6.7); one model each (seed 2026).

| Test set | open-appsec High+ | v3 C | v4 C | v4 C OR deser rule | v4 C OR both rules | At open-appsec's FA: v3 C → v4 C → v4 C OR both rules | v5 C | v5 C OR both rules | At open-appsec's FA: v5 C → v5 C OR both rules |
|---|---|---|---|---|---|---|---|---|---|
| ModSec-WP | 86.7 / 4.4 | 91.8 / 0.40 | 92.7 / 0.28 | 92.7 / 0.28 | 92.7 / 0.28 | 94.3 → 95.8 → 95.8 | 93.1 / 0.54 | 93.1 / 0.54 | 95.0 → 95.0 |
| ECML/PKDD 2007 | 20.2 / 0.3 | 92.9 / 11.9 | 92.2 / 13.2 | 92.2 / 13.2 | 92.3 / 15.6 | 53.2 → 42.7 → – | 92.5 / 10.9 | 92.6 / 13.3 | 44.7 → – |
| SR-BH 2020, X-WAD | 63.2 / 1.1 | 74.2 / 3.7 | 44.3 / 0.13 | 44.3 / 0.13 | 44.8 / 0.24 | 30.6 → 51.0 → 51.3 | 44.5 / 0.16 | 44.9 / 0.27 | 56.2 → 55.8 |
| ATRDF | 63.9 / 12.7 | 30.5 / 0 | 32.0 / 0 | 54.6 / 0 | 54.6 / 0 | 54.3 → 49.2 → 70.5 | 31.9 / 0.02 | 54.5 / 0.02 | 59.8 → 82.4 |
| CSIC 2010 | 20.8 / 2.6 | 19.6 / 0.02 | 19.6 / 0.10 | 19.6 / 0.10 | 25.0 / 0.10 | 22.6 → 21.8 → 27.2 | 19.8 / 0.08 | 25.1 / 0.08 | 22.9 → 28.2 |
| ModSecurity logs | 87.4 | 28.8 | 32.8 | 32.9 | 92.8 | – | 29.1 | 92.2 | – |

The v5 columns (the final model from 7 to 9 December 2026, `openappsec-compare-v5-rules`): at
open-appsec's false alarms, v5 OR both rules finds 82.4% of the ATRDF sample (v4 70.5%,
open-appsec 63.9%).

"Both rules" is the deserialization rule (Section 4.8) and the path rule (Section 4.7). On ECML the
path rule alone has more false alarms than open-appsec, so that cell is empty.

- **SR-BH:** at its validation threshold, v4 finds fewer attacks than v3 (44.3% against 74.2%), but
  it has far fewer false alarms (0.13%; open-appsec 1.1%). At open-appsec's false alarms, v4 finds
  51.0% (v3 30.6%, open-appsec 63.2%).
- **ATRDF:** with the deserialization rule, v4 finds 54.6% with no false alarm, and 70.5% at
  open-appsec's false alarms (open-appsec 63.9%). The cookie attacks: open-appsec 16.9%, v4 OR rule
  99.8%. open-appsec is still much better on log4shell (v4 36.1%, open-appsec 96.7%), sqli (55.3%
  against 100%) and cmdi (45.9% against 100%; the v4 number depends on the seed).
- **ECML:** at open-appsec's false alarms, v4 finds 42.7% (v3 53.2%): the cmdi rows cost ranking on
  ECML, as in the seed runs. It is still more than open-appsec (20.2%).

### 7.6 What v4 does not fix

In ATRDF log4shell, the long URL around the expression still hides it (32.10% found; split scoring
of `${` values finds 69.06%, but it is not kept, Section 7.7). The ATRDF
cookie attacks are not found by the model, because v4 has no deserialization data. The ECML false
alarms stay high (12.87%), and the ECML ranking fell.

### 7.7 After v4: B3 on v4 and the deserialization rule

**B3 split scoring on the v4 seed models** (no training) finds the log4shell expression now: ATRDF
log4shell 32.10% → 58.29% (clear). But with the v4 threshold method, validation detection falls
clearly (−0.91 points, 5 of 5 seeds), and detection falls on ModSec-WP (−7.44), ECML (−6.06) and
CSIC (−2.21), because parts of long normal values raise the threshold. With the request method only
the ATRDF ranking gain is clear. Not kept: the loss on validation decides.

**Split only for values with `${`** (all other values as in v4): ATRDF log4shell 32.10% → 69.06%
and ATRDF +3.51 points (both clear). But normal template values with `${` also get parts, and they
raise the distinct threshold: validation detection −0.19 (5 of 5 seeds; the spread is 0.18). With
the request method nothing on validation changes and ATRDF gains +4.11 (clear). Not kept, by a
small margin; Section 7.8 decides the threshold method.

**The deserialization rule** (Section 4.8) gives no alarm on the normal validation requests and on
the training fields. Detection / false alarms of `baseline-v4` (option C) alone and OR the rule:

| Set | v4 | v4 OR rule |
|---|---|---|
| ATRDF | 39.01% / 0.01% | 59.69% / 0.01% |
| Injected test | 98.88% / 0.21% | 98.88% / 1.48% |
| ModSecurity logs | 33.36% | 33.38% |
| ModSec-WP, ECML, SR-BH, CSIC | – | no alarm, no change |

The rule finds 13,921 of the 13,954 ATRDF cookie attacks (pickles with a global lookup and a call),
which the model found in 0.09%. Its cost is one injected-test site that sends a real Java object
in a normal cookie: 190 of 15,000 requests (1.27%). Such a site needs its own allow-list.

### 7.8 The threshold method and the ECML false alarms

**Threshold method.** On the 5 v4 seed models, paired by seed against v4 (method distinct): the
method request alone has no measurable effect on any set, and its threshold moves much more between
seeds (0.524 to 2.419, against 1.274 to 1.560). The method request with split scoring of `${`
values keeps the ATRDF gain (+4.19, clear) but adds injected-test false alarms (+0.25 points, 4 of
5 seeds, clear). The rule set before the run needed no loss on validation and on the injected
test, so v4 stays and there is no v4.1.

**ECML false alarms** (analysis only; ECML sets nothing). `baseline-v4` marks 4,635 of 35,006
normal ECML requests (13.24%). In 92.7% of them only one field is above the threshold. The top
field is in the query (38.3%), a header (27.7%; `Pragma` alone 20.2%), a cookie (18.7%) or the
form body (14.9%). Most top values are short random strings: at most 7.0% look like real values.
1,128 have the form `name='value'`, and 29.0% hold an attack word inside a random word (`yboot.ini`,
`etct`). The largest score parts come from single characters: `'`, `\`, `)` and `<`. The fixes
(a lower weight for 1-grams, normal header directives, normal words that hold attack words) must
be tested on validation.

### 7.9 Step B5: more varied normal values

Both v4 and the character CNN gave false alarms on normal values that the open-appsec training
traffic does not have. Step B5 adds 52,862 normal training rows made from public knowledge: old and
rare User-Agents (no scanner agents), `Pragma` and `Cache-Control` directives, accented text (raw
and percent-encoded) and short values with an apostrophe or a backslash. Values that a test set or
an attack list has (same text or skeleton) are removed. The value kinds came from the test-set
error analysis, so the test-set gains are optimistic.

By the rule set before the runs (not clearly worse on validation and on the injected test), B5 is
kept, and v5 replaces v4 as the main linear setting. With 5 seeds, v5 changes nothing clearly on
validation (98.79% / 0.92% against 98.70% / 1.05%) or on the injected test, and lowers the ECML
false alarms (12.87% → 11.72%, clear) and raises the CSIC AUC (0.61 → 0.71, clear). On normal
requests with unseen B5 values, v4 marks 46.6% of the apostrophe and backslash values, v5 1.8%. The
CNN trained on v5 (3 seeds) has low false alarms on other sites in every seed (ModSec-WP 3.3–5.5%
instead of 3.4–50.7%), but its injected-test false alarms rose in 2 of 3 seeds (0.47% → 0.96%).

### 7.10 A bigger validation set and the CNN

With 5 seeds, the CNN had clearly more injected-test false alarms than v5 (1.02% against 0.28%),
although its validation false alarms were low (0.36%). The validation set had only 80 sites, and
the CNN false alarms on unseen sites came from 14–33 of the 81 injected-test sites. A threshold
that gives each validation site the same weight did not help. So a new split moves a quarter of
the training sites to validation (203 validation sites; the injected test and the attack-value
split stay the same), and both models are trained again with 5 seeds. With thresholds from this
validation, the CNN has about the same injected-test results as the linear model on the same split
(detection 99.18% against 99.16%, false alarms 0.51% against 0.43%; neither is clear), so the CNN
passed that rule. It finds much more on ATRDF (39.8% → 53.8%) and SR-BH X-WAD (48.0% → 55.8%) but
less on ECML (92.4% → 84.7%, with false alarms 13.2% → 7.4%) and CSIC, and it is not stable over
seeds. One final CNN was then chosen on validation only (the highest validation detection): seed
2026. Its low threshold is not a bug: in three other seeds, many near-copies of one validation
site (image-server values that differ only in digits) set the threshold, which shows a limit of the
"distinct" threshold. The final CNN has 1.53% injected-test false alarms, clearly more than the
linear model on the same split, so by the rule set before the choice the main system stays linear
v5 with the two rules. The final CNN is a second model: with the deserialization rule it finds
73.5% of ATRDF (v5 with the rules 59.6%), but it has 3.5% false alarms on ModSec-WP.

### 7.11 Error analysis of the main system and the shape threshold

On 9 December 2026 we read the misses of the main system (v5 OR both rules) on every test set
(`scripts/error_analysis.py`, output `error-analysis-v5`). It runs the deserialization rule again
on each missed request, groups the misses by attack syntax and scores the top fields again.

- **CRLF injection was invisible.** Normalization 2 changes every run of white space, line breaks
  included, into one space, so `%0d%0aSet-Cookie:` looked like normal text (about 24,300 misses).
- **Syntax gaps.** SQL injection with words (`x' or 'a'='a`), out-of-band commands (backticks,
  `$(…)` with network tools) and template injection were rare in the attack values.
- **CSIC: 93% of the misses have no attack syntax.** They are wrong values (type, length or
  characters), not attack text.
- **ATRDF XSS** samples have no payload in the logged fields, and some SR-BH labels are noisy.

**The shape threshold.** One more threshold key was tested: digit runs as `0` in the distinct key,
so that near-copies of one value (image names that differ only in digits) count once. It passed the
rule on the val30 split (5 of 5 seeds) but not on the v5 split (1 of 5), so it was not kept
(`threshold-shape-v1`).

### 7.12 Step B6 and baseline v6

Step B6 fixes the first two causes with general changes:

- **Normalization version 3:** a run of white space that has `\r` or `\n` becomes one `\n` mark; other
  runs become one space. Old models score as before.
- **11,986 generated attack values** (`scripts/b6_samples.py`, from public knowledge of the forms,
  reserved hosts only, harmless network tools only): CRLF (3,000), SQL injection with words (3,990),
  out-of-band commands (3,000) and template injection (1,996). Values with the same skeleton as a
  test-set field were removed. Their validation part is the B6 check set (1,180 requests).

The forms came from test-set misses, so the test-set gains are optimistic. The rule, written before
the run: the B6 check set rises clearly, and validation, the B4/B5 check sets and the injected-test
false alarms (at most 1.0%) do not get clearly worse.

| Option C, mean of 5 seeds | v5 | v6 |
|---|---|---|
| Validation | 98.79 / 0.92 | 98.74 / 2.01 |
| Injected test | 99.06 / 0.28 | 99.09 / 0.41 |
| CSIC 2010 | 19.36 / 0.04 | **23.11** / 0.03 |
| SR-BH 2020, X-WAD | 43.51 / 0.33 | 49.77 / 0.39 |
| ECML/PKDD 2007 | 92.27 / 11.72 | 91.91 / 10.84 |
| ModSec-WP | 91.57 / 0.40 | 92.82 / 0.36 |
| ATRDF | 39.50 / 0.04 | **45.60** / **1.37** |
| ModSecurity logs (body logged) | 31.47 | **44.69** |
| B6 check set (detection) | 54.2 | **95.6** |

Bold: a clear effect. **B6 is kept by the rule, and `baseline-v6` (seed 2026) is the main linear
model.** ATRDF cmdi rises by 53 points and CRLF by 9 points. **Warning:** the validation false alarms
rose in every seed (all five v6 seeds, 1.85–2.10%, are above all five v5 seeds, 0.38–1.67%); the rule
does not call it clear only because two v5 seeds are high. The ATRDF false alarms rise from 0.05% to
1.78% (path values). Most new validation false alarms are normal text with SQL-like words, for
example a cookie that holds a CSS media query `(min-width: 1024px) and (max-aspect-ratio: 1/1)`; only
4 of 66 new ones have a line break. So v6 buys the new detection with about 1 point more validation
false alarms.

`baseline-v6` on validation: threshold 1.216, detection 98.80%, false alarms 1.85% (v5: 98.77%,
1.51%). With both rules it finds 66.8% of ATRDF (v5 59.6%), 28.7% of CSIC (v5 24.6%) and 52.1% of
SR-BH X-WAD (v5 44.0%). All final numbers are in [final results](final-results.md).

### 7.13 A stricter deserialization rule

On the injected test, most rule false alarms come from one site's real Java cookie. A stricter
variant ("plain-data") alarms on a Java stream only when a class name is outside a short list of
plain JDK data classes. It was judged without the test sets: on all 904,142 requests of the training
and validation sites the rule has no Java alarm (3 alarms in total, none Java), so there is no
evidence for the variant, and it loses 4 of the 160 B4 deserialization check attacks (85.0% →
82.5%). The rule does not change (`deser-strict-v1`); the real Java cookie is seen only in a test
set, so it must not set the rule.

### 7.14 The site profile: a learning stage after the model

Most false alarms on validation are the same normal values of one site again and again (in v6,
three cookies give 81% of the false alarms of the evaluation half). The open-appsec WAF learns the
traffic of each protected site. Our site profile tests this idea as a **second stage after the
model**: it learns the normal values of each site and **lowers** a model alarm (to "low priority",
not deleted) when the values that caused it are known. It never lowers a rule alarm, and never an
alarm above a **cap** (threshold + 1), so a strong attack cannot be learned away. Full text:
[site profile](site-profile.md).

**Data.** Each open-appsec site file is one recorded browser session. On the 80 validation sites,
the first half of each site is the learning half and the second half the evaluation half (110,065
normal requests), with 15,000 injected attack requests, 15,000 "hard" attack requests (the attack
value appended to an existing parameter) and a contaminated learning half (0.5% attack requests).
The test sets are only reported, after the decision.

**v1 (not kept).** A first prototype counted known value shapes per site. A poisoning test hid 109
of 110 attacks: a learning stage needs a cap and counting of different clients.

**v2.** Six features (page parameters, value shapes, value types, model n-grams, score levels) and
five mechanisms, with k = 1–10 units and four caps, over 5 seeds, plus simulated clients and
poisoning. The rule, written before the run, asked for a false-alarm cut of at least 1/3, and of at
least 1/4 without the 2 sites with the most lowered alarms. The cut reached 72%, but at most 24%
without the 2 sites: **no shadow-mode candidate**. The profile remembers exact values and does not
generalize, and the n-gram mechanism lost up to 15 points of detection on SR-BH, because it
subtracts short common n-grams such as `'`, `)` and `null` from SQL injection paths.

**Final configuration** (fixed before its run from the v2 design rules; `site_profile_final.py`):
a model alarm is lowered only when every field above the threshold has a known **exact** value for
its (site, page template, location, name), sent by at least **k = 3 different clients**; cap =
threshold + 1; a client with any learning request above the cap or with a rule alarm is not
learned. The script has a component (`SiteProfile`, with `learn` and `review`) and a demo.

| Final configuration, 5 seeds of v6 | Result |
|---|---|
| Validation false alarms (model OR rules) | 2.13% → 0.88% (cut 54–61%) |
| Cut without the 2 sites with the most lowered alarms | 5–10% |
| Detection loss: attacks / hard attacks / contaminated learning | 0.01 / 0.27 / 0.01 points |
| Simulated clients (C = 20, 50, 200; seed 2026) | cut 57–58% |
| Poisoning: attacks hidden by m attacker clients (of 118) | m = 1, 2: 0; m ≥ 5: all |
| Test sets (reporting only) | detection loss at most 0.19 points; almost no false alarm removed |

The client counting works exactly (fewer than k attacker clients hide nothing), and the cap keeps
most attacks out of reach (96.4% of the injected attacks score above threshold + 2). Without
poisoning, an attack value is never known, so a lowered attack request is one whose attack value
was already below the threshold; its alarm came only from a known normal value. **But the gain is
one site's repeated cookies** (one site gives 565 of the 708 lowered false alarms of seed 2026), and
our data has one session per site, so the client counting is simulated. The final configuration is
a tested component, **not part of the main system**; its next step is shadow mode on real
multi-user traffic.

**open-appsec's own learning** on the same validation data (reporting only) lowers its High+ false
alarms from 26.5% to 14.0%. Its gain is spread over many sites, because it learns which keywords
are normal in each parameter, not exact values.

### 7.15 The final system

| Part | Final version | Role |
|---|---|---|
| Linear model | `baseline-v6` (option C, distinct threshold 1.216) | Main model |
| Sensitive-path rule | version 1 | Main system (OR) |
| Deserialization rule | version 1 | Main system (OR) |
| Byte CNN | `cnn-final-val30` (seed 2026) | Second model (fails the injected-test guard) |
| Site profile | `M2x k=3 cap=+1.0` (`site-profile-final-v1`) | Experimental stage 2, not in the main system |

| Set | Main system: v6 OR both rules | CNN final OR both rules | open-appsec High (sample) |
|---|---|---|---|
| Validation | 98.8 / 1.85 | 99.7 / 0.31 (val30 set, path rule only) | – |
| Injected test | 99.2 / 1.65 | 99.7 / 1.53 (path rule only) | – |
| CSIC 2010 | 28.7 / 0.03 | 23.5 / 0.05 | 20.8 / 2.62 |
| SR-BH 2020, X-WAD | 52.1 / 0.55 | 59.2 / 0.80 | 63.2 / 1.10 |
| ECML/PKDD 2007 | 92.6 / 12.18 | 93.4 / 17.49 | 20.2 / 0.32 |
| ModSec-WP | 92.7 / 0.47 | 87.6 / 3.50 | 86.7 / 4.44 |
| ATRDF | 66.8 / 1.78 | 73.5 / 0.00 | 63.9 / 12.74 |
| ModSecurity logs | 92.5 | 92.2 | 87.4 |

The open-appsec column is on the 5,000 + 5,000 sample of each set, not the whole set. On the
injected test, the deserialization rule marks 1.27% of the normal requests (a real Java object in a
cookie of one injected-test site), so the main system has 1.65% there (model alone 0.39%). The table
is generated from the manifests in [final results](final-results.md).

## 8. Discussion

### 8.1 False alarms against detection

A WAF sees far more normal requests than attacks, so even a small false-alarm rate gives many
alarms. For the archived experiment, our dataset research shows that at a real attack rate of about
0.77%, a recall of 69.7% and 29% false alarms give a precision of about 1.8%. So Lorica fixes the
false-alarm rate on validation and reports detection at that point.

The trade-off shows in two places. The three v3 changes that raised detection on every set also
raised the ECML false alarms (1.38% without them, 11.11% with them; 12.87% in v4). And the distinct
threshold removes the problem of one common value, but the validation false-alarm rate then varies
between seeds (v3 0.45–1.61%, v4 0.46–2.15%). One frequent but unusual normal value of a site, such
as a real Java object in a cookie, can give many false alarms, and the validation sites cannot show
every such value.

v6 shows the trade-off again: the B6 forms raised the detection on four test sets, and the
validation false alarms rose from 1.51% to 1.85% (seed 2026; 5-seed means 0.92% → 2.01%). The site
profile (Section 7.14) is a second way to lower false alarms after the model, without retraining.

### 8.2 Where the model is weak

With the final system (v6 OR both rules) the numbers are higher than below (ATRDF 66.8%, CSIC
28.7%, ECML false alarms 12.2%), but the causes stay the same.

- **ATRDF** (39.0% with v4). Many of its attacks are outside what a value model sees: pickle objects
  in base64 cookies (the deserialization rule finds them: 59.7% with v4 OR rule), log4shell inside
  long URLs, and log forging with a new line and normal words.
- **log4shell with long URLs.** The n-gram row is scaled to length 1, so the many normal-looking
  n-grams of a URL outweigh the few `${jndi:` n-grams. After B4 the expression alone scores high,
  but v4 still finds only 32.10% of the ATRDF log4shell requests.
- **CSIC 2010** (19.6% with v4, AUC about 0.61). Most CSIC "attacks" are bad values with no attack
  text. Only a model that knows the normal values of each parameter can find them.
- **Synthetic ECML values.** ECML normal values and headers are random strings with quotes and
  brackets, and real normal data cannot teach the model that they are normal. Short random values
  with one `'` or `\` and random words that hold attack words cause most v4 false alarms there
  (Section 7.8).

### 8.3 Variance between seeds

The v3 spread is 0.9 points on validation, 1.6–3.4 points on the test sets and 14 points on the
ModSecurity logs. The v4 seeds are closer together on most sets, but not on SR-BH (39.97–49.24%) and
the ModSecurity logs (30.80–49.44%). ATRDF cmdi has only two values, 74.1% or 46.9%, and the seed
decides which. Many differences that a single run would report as gains are inside this spread. The
"clear" rule is strict, but it stopped us from keeping changes on noise.

### 8.4 The dataset shortcut found in B1

v3 seemed to find 72% of the SR-BH attacks, but about half of these detections came from a normal
WordPress cookie that many attack requests carry. This is the kind of shortcut that our dataset
research warned about, and it appeared even though Lorica scores one field at a time. A false-alarm
fix can lower the detection, and the lower number can be the honest one. The AUC did not show the
problem: the cookie was more frequent in attack requests, so it raised the AUC. Reading the top
field of the alarms showed it. v4 keeps the honest number (43.6%) and ranks the SR-BH requests much
better (Section 7.3).

### 8.5 Limits of the inert B4 samples and other threats

The B4 samples are safe by design, but the model learns what the generator varies. For
deserialization it learned names such as `builtins.eval`, not the format. The check set comes from
the same generator, so its high results (v4: cmdi 96.5%, log4shell 98.1%) show that the model
learned these forms, not that the forms are general, and the test sets chose the three types. Also,
validation has few rare attack types (6 log4shell requests), so it cannot choose settings for them;
some test labels come from CRS and can be wrong; and test-set errors guided which problems we fixed.
The same holds for the B6 samples (Section 7.12): their check set comes from the B6 generator.

### 8.6 A learning stage needs real traffic

The site profile works on our data, but the data limits what it can show. Each open-appsec site file
is one recorded browser session with no client address, so the client counting is simulated, and
the profile mostly remembers the repeated cookies of that session. Most of its gain comes from one
site's consent cookie. On real traffic, many users have different consent strings and session
values, so an exact profile would know fewer of them. This is why the profile stays experimental
and why its next step is shadow mode on real multi-user traffic, not a change of the main system.

## 9. Conclusion and future work

Lorica shows that a simple field-level model, trained only on real normal traffic and injected
public payloads, can transfer to other datasets: on the open-appsec sample, the final system (v6
with both rules) finds more ModSec-WP attacks than the open-appsec basic model (92.6% against 86.7%)
with fewer false alarms (0.52% against 4.4%), and at open-appsec's false-alarm level it finds more
ATRDF attacks (80.7% against 63.9%). It also shows the limits of the approach: attacks without
attack text (CSIC), payloads inside long normal values (ATRDF log4shell) and synthetic normal data
(ECML). The most useful part of the project was the method around the model: one common format, an
exact overlap check, thresholds from validation only, and a paired 5-seed test with rules written
before each run. This method found a dataset shortcut that a single run had hidden, showed that the
ATRDF cmdi drop of `baseline-v4` is a seed effect, kept the CNN as a second model, and kept the site
profile out of the main system until real traffic can measure it.

Future work:

1. **B7, normal values with SQL-like words** (as in B5), to lower the v6 false alarms (Section
   7.12), tested on validation with the same rule.
2. **The ECML false-alarm fixes** of Section 7.8, each tested on validation.
3. **An allow-list per site** for real serialized objects in normal traffic, for the
   deserialization rule (the injected-test Java cookie).
4. **The site profile on real multi-user traffic**, in shadow mode first, with real distinct-client
   counting (Section 7.14).
5. **The CNN:** a threshold that near-copies of one site cannot set, and a more stable training
   (Section 7.10).
6. **Better data:** normal profiles per parameter (CSIC), parameter names as inputs (NoSQL `$ne`),
   and real traffic from Biblio-US17.
7. **Combine with other detectors:** open-appsec and Lorica find different attacks, and a
   flow-based model (network features) sees other attacks again; an alarm when either flags, joined
   by connection and time, could be tested, with its false alarms measured on validation.

## 10. References

Datasets:

- open-appsec WAF Comparison Project. <https://github.com/openappsec/waf-comparison-project>
- SR-BH 2020. Harvard Dataverse, <https://doi.org/10.7910/DVN/OGOIXX>
- X-WAD (SR-BH label fixes). <https://github.com/mattebit/x-wad>; paper <https://arxiv.org/abs/2608.27172>
- CSIC 2010 and ECML/PKDD 2007 (mirror). <https://github.com/msudol/Web-Application-Attack-Datasets>
- ECML/PKDD 2007 challenge page. <https://www.lirmm.fr/pkdd2007-challenge/>
- ModSec-WP, WordPress audit logs. <https://zenodo.org/records/21872151>
- 30-day ModSecurity production logs. <https://zenodo.org/records/17178461> (DOI 10.5281/zenodo.17178461)
- ATRDF (Cisco and Ariel University API security challenge). <https://github.com/ArielCyber/Cisco_Ariel_Uni_API_security_challenge>
- HttpParams. <https://github.com/Morzeux/HttpParamsDataset>
- modsec-learn dataset. <https://github.com/pralab/modsec-learn-dataset>
- GoTestWAF. <https://github.com/wallarm/gotestwaf>
- PayloadsAllTheThings. <https://github.com/swisskyrepo/PayloadsAllTheThings>
- SecLists. <https://github.com/danielmiessler/SecLists>
- Fwaf. <https://github.com/faizann24/Fwaf-Machine-Learning-driven-Web-Application-Firewall>
- Biblio-US17 (not used). <https://idus.us.es/handle/11441/148254>

Tools and standards:

- open-appsec agent `1.1.38-open-source`, basic "Simple model V1.0", with NGINX and Docker Compose
  (image `ghcr.io/openappsec/agent`).
- ModSecurity with the OWASP Core Rule Set (the source of the SR-BH and ModSecurity log labels).
- Python 3.14.3 and scikit-learn 1.9.1 (`SGDClassifier`).
- OWASP Web Security Testing Guide (for the sensitive-path list).
- HTTP standards for the header values: RFC 9110, 9111, 7234, 7617, 6750, 7616 and 2965.

Papers cited from the dataset research:

- Riverol et al. 2024. <https://arxiv.org/abs/2407.18445>
- Gniewkowski et al. 2021 (HTTP2vec). <https://arxiv.org/abs/2108.01763>
- WADBERT. <https://arxiv.org/abs/2601.21893>
- WAMM. <https://arxiv.org/abs/2512.23610>

## Appendix A. How to reproduce

All commands run from the project root on Linux, with Python 3.14.3 and scikit-learn 1.9.1.
`requirements.txt` gives all package versions; the ATRDF converter also needs the `7z` program.

```bash
git clone [repository URL]
cd Lorica
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

`data/raw/download_datasets.sh` downloads the 13 datasets (2.2 GB) and checks each file. Then make
the processed data (about 5.6 GB). Run the splitter one time for `openappsec-legit` and for each of
the six test sets:

```bash
.venv/bin/python -I scripts/convert_openappsec_legit.py
.venv/bin/python -I scripts/convert_attack_values.py --source all
.venv/bin/python -I scripts/merge_attack_values.py
.venv/bin/python -I scripts/convert_test_sets.py --source all
.venv/bin/python -I scripts/split_fields.py data/processed/common/<source>-v1/requests.jsonl.gz
.venv/bin/python -I scripts/check_overlap.py
```

To check a rebuild, compare the `outputs` of your manifests with the committed ones
(`content_sha256` for `.gz` files, `sha256` for other files).

**v4** (about 30 minutes: build 10, training 11, evaluation 7; the largest process
needs about 4.9 GB). `attack_samples.py` makes the B4 values file:

```bash
.venv/bin/python -I scripts/attack_samples.py
.venv/bin/python -I scripts/build_training_set.py --version v4
.venv/bin/python -I scripts/train_model.py --version v4
.venv/bin/python -I scripts/evaluate_model.py --model baseline-v4
.venv/bin/python -I scripts/compare_thresholds.py --models baseline-v2 baseline-v3 baseline-v4 \
  --name threshold-methods-v2
```

The defaults of the scripts still make v3 (about 40 minutes and about 7.5 GB of memory with swap):

```bash
.venv/bin/python -I scripts/build_training_set.py
.venv/bin/python -I scripts/train_model.py
.venv/bin/python -I scripts/evaluate_model.py
.venv/bin/python -I scripts/compare_thresholds.py --models baseline-v2 baseline-v3
```

Run each long step with a memory limit, so that only that step stops when it uses too much memory:

```bash
export XDG_RUNTIME_DIR=/run/user/$(id -u)   # only needed in a shell without a login session
systemd-run --user --scope --slice=lorica.slice -p MemoryMax=6200M -p MemorySwapMax=1536M \
  .venv/bin/python -I scripts/train_model.py --version v4
```

**Seed runs** (v4: about 14 minutes; the cache needs about 3.7 GB of disk; keep only one cache on
disk). Train `baseline-v4` first, because the seed run compares seed 2026 with it:

```bash
.venv/bin/python -I scripts/feature_cache.py build --set training-set-v4
.venv/bin/python -I scripts/seed_runs.py --preset v4
.venv/bin/python -I scripts/feature_cache.py delete --set training-set-v4
```

`seed_runs.py --preset v3` with the cache of `training-set-v3` gives the v3 seeds. A fix that adds
training rows needs a new training set and its own cache (B1: `--http-urls` and `--header-values`;
B4: `--b4-deser`, `--b4-cmdi` and `--b4-log4shell`). A scoring change (B2, B3) needs no training:
`scripts/scoring_runs.py` scores the saved seed models again. `docs/model-plan.md` gives the full
commands of each step.

**open-appsec comparison** of v4 on the saved replay (no WAF needed):

```bash
.venv/bin/python -I scripts/compare_openappsec.py --analyze-only --model baseline-v4 \
  --results-name openappsec-compare-v4
```

**v6, the final model** (`b6_samples.py` makes the B6 values; training 25 minutes with 1 worker,
evaluation about 9 minutes):

```bash
.venv/bin/python -I scripts/b6_samples.py
.venv/bin/python -I scripts/build_training_set.py --version v6
.venv/bin/python -I scripts/train_model.py --version v6 --workers 1
.venv/bin/python -I scripts/evaluate_model.py --model baseline-v6 --workers 2
.venv/bin/python -I scripts/deser_rules.py --model baseline-v6 --name deser-rule-v1-v6 --workers 2
.venv/bin/python -I scripts/compare_openappsec.py --analyze-only --model baseline-v6 --deser-rule \
  --results-name openappsec-compare-v6-rules
```

**Site profile, final configuration** (needs `seeds-v6`; `docs/site-profile.md` gives the v2
commands):

```bash
.venv/bin/python -I scripts/site_profile_data.py
.venv/bin/python -I scripts/site_profile_final.py
.venv/bin/python -I scripts/site_profile_testsets.py --combo "M2x k=3 cap=+1.0" \
  --name site-profile-final-testsets-v1
.venv/bin/python -I scripts/demo_profile.py
```

**All final numbers** in one file, from the manifests:

```bash
.venv/bin/python -I scripts/final_results.py
```

Tests:

```bash
PYTHONPATH=scripts .venv/bin/python -m unittest discover -s tests
```

## Appendix B. Notes on the sources

Where the project documents disagree, this report uses the conversion manifests:

- **ModSec-WP size.** The dataset list and the research report give "108,823 transactions"; the
  conversion counts 108,883 rows (one per CRS message) in 27,686 transactions.
- **ModSecurity logs size.** The research report (written before the download) gives 139,840
  transactions; the conversion counts 151,845.
- **SR-BH size.** The dataset list and the research report give 907,814 requests (525,195 normal,
  382,619 attack); the conversion writes 907,813 (525,193 and 382,620) and skips 2 rows.
