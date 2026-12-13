# Lorica: how the project developed

BIL4107, December 2026

Lorica looks at HTTP requests and decides whether they carry a web attack (SQL injection, XSS,
command injection, path traversal, log4shell and similar). It also says which part of the request
caused the alarm. This document tells the story of how we built it: what we changed at each step,
what went wrong, and how we fixed it. The numbers come from `docs/final-results.md`, and the full
details are in the [course report](course-report.md) and the longer
[development report](project-development-report.md).

Unless a line says otherwise, a pair of numbers such as 92.7% / 0.47% means detection / false
alarms per request.

## Where we started

Our first attempt in October was a small logistic regression on one dataset. It found 69.7% of the
attacks, which looked fine until we checked the false alarms: 29%. Real traffic has very few
attacks (about 0.77% in the numbers we found), so at that rate almost every alarm would have been
false. We also saw that public HTTP datasets are small, old, or labelled in odd ways, and each has
its own "shape" that a model can learn instead of the attack.

So we started again with a few fixed ideas: train on real normal traffic from many websites, put
every dataset into one format, never let a test set choose anything, and always set the threshold
for a fixed false-alarm rate (1% on validation).

## Building the data (November)

We wrote converters for 13 public datasets into one JSON Lines format. Every output folder has a
`manifest.json` with counts and hashes, so anyone can rebuild the data and check it.

The normal traffic is 1.04 million real browsing requests from 692 websites (the open-appsec WAF
comparison project). We split the sites into training, validation and test sites (531 / 80 / 81),
so no website is on two sides. For attacks we collected about 112,000 public attack values. We
compared them with all six test sets and removed 1,723 values that also appear there. Most of
those (1,467) came from ModSec-WP, which was probably built from the same public lists. Without
this check, part of a test score would have been memory, not detection.

The main design idea came here. Instead of scoring a whole request, we cut it into fields (the
path, each parameter, each cookie, each header) and score each field. The request score is the
highest field score. To make attack data, we take a real normal request and put an attack value
into one field. We also make "swap" requests, where a field gets a normal value from another site
in the same way. If the swap requests got many alarms, the model would only have learned that
"something was replaced". They did not, so the model learned the attack text.

## First models: v1 and v2

The model is a logistic regression on character 1 to 5-grams of each field value. Version 1 had a
silly problem: the cookie value `/` was so common that it set the threshold. In v2 we stopped
scoring values shorter than 3 characters, read `+` as a space (SR-BH puts SQL injection in the path
with `+` between words), and added normal header values. SR-BH went from 8.9% to 33.2% and ECML
from 65.2% to 85.5%.

## v3, and a fair way to compare versions

The threshold had a second problem. In v2, one very common value (`Accept: */*`, where `/*` and
`*/` look like SQL comments) still decided where the 1% line was. In v3 every distinct value counts
only once when we set the threshold (the "distinct" method). v3 also scores all headers, because
ATRDF hides log4shell in headers such as `Sec-Fetch-Dest`. We added a small rule for file probes
like `/.env`, because those requests have no attack text that a value model could see.

Then something surprising happened. We trained v3 twice by accident, with only 18 more fields the
second time. Validation barely moved (98.45% against 98.61%), but ModSec-WP jumped from 82.5% to
91.9%. One training run was clearly not enough to compare two versions. From then on, every change
was trained with 5 seeds (2026 to 2030), and we called an effect "clear" only when at least 4 of
the 5 seeds agreed and the mean was larger than the normal seed spread. We also wrote the decision
rule into the script before each run, so a result could not change the rule after the fact. A
feature cache made the 5 runs affordable.

## The shortcut we found (B1)

v3 found 72% of the SR-BH attacks. When we read which field caused each alarm, we found that a
normal WordPress cookie, `comment_author_url_<hash>=http://www.example.com`, was the top field of
195,600 of the 373,896 detected SR-BH attacks. Many SR-BH attack requests simply carry this cookie,
and our training data had almost no normal `http://` URLs. So the model had learned "http:// in a
cookie means attack".

We added normal `http://` URLs and standard header values. SR-BH detection fell from 72.1% to
42.3%, and its false alarms from 3.90% to 0.31%. The lower number was the honest one. The ROC AUC
had not shown the problem at all. Reading the fields behind the alarms did, and that is only
possible because the model works field by field.

## Ideas that did not work (B2, B3)

A separate threshold for each location (B2) sounded reasonable, but validation has very few
distinct header values, so the header threshold dropped far down and ECML false alarms went from
10.9% to 73.7%. Splitting long values into parts (B3), to catch log4shell inside long ATRDF values,
brought no gain and cost 8 to 9 points on ModSec-WP. We dropped both.

## New attack data, and a rule for serialized objects (B4, v4)

Three attack types were weak: log4shell on ATRDF (0.7%), command injection on ModSec-WP (50%), and
serialized objects in ATRDF cookies (0%). The public lists had nothing more, so we wrote a
generator for inert samples (only reserved example hosts, only harmless commands, and serialized
samples that cannot run). log4shell on ATRDF rose to 36.8% and we kept it, together with the
command-injection samples.

The serialized samples failed in an instructive way. The model learned one class name,
`builtins.eval`, which appears in 13,921 of 13,954 ATRDF attacks, instead of the format. It also
started to flag a real Java object in a cookie of one test site. So we removed those samples and
wrote a static rule instead. It reads the structure of the format (pickle opcodes, the Java stream
header, PHP and .NET object syntax) and never runs a deserializer. With it, ATRDF went from 39.0%
to 59.7%, with no new false alarm on validation.

## A second model: the CNN

A linear model looks at each n-gram on its own, so we tried a byte-level CNN on the GPU, which can
see order and context. It found more on ATRDF and SR-BH, but it was unstable: some seeds flagged
frequent normal values on new websites (one seed reached 50% false alarms on ModSec-WP before
B5). Our validation set had only 80 sites, so we built a bigger one with 203 sites (val30). The
final CNN, chosen on that validation set, still had 1.53% false alarms on the injected test,
clearly more than the linear model. By the rule we wrote before the choice, it became the second
model, not the main one.

## Better normal data (B5, v5)

Both models flagged normal values that our training websites rarely send: old User-Agent strings,
cache headers, accented text, and short values with `'` or `\`. We generated 52,862 normal rows of
this kind. On values with an apostrophe or a backslash, false alarms fell from 46.6% (v4) to 1.8%
(v5), and ECML false alarms fell from 12.9% to 11.7%.

## Looking closely at the mistakes

On 9 December we went through the misses and false alarms of the main system one set at a time.
The biggest finding was a bug in our own design: the normalization turned every line break into a
space, so CRLF injection was invisible. That alone explained about 24,300 misses. We also found
gaps in the attack data (SQL tautologies with words, commands that call out to another host,
template injection), and that 93% of the CSIC misses contain no attack syntax at all. Those are
wrong values, such as letters in a phone number, which only a model that knows each site's
parameters could catch.

We also tried counting values that differ only in digits as one value when setting the threshold.
It helped on one validation split and not on the other, so we did not keep it.

## v6: making line breaks visible (B6)

Version 6 keeps line breaks as a visible mark and adds 11,986 generated attack values for the gaps
above. Over 5 seeds the gains were clear: ATRDF +6.1 points (command injection +53), CSIC +3.8, the
ModSecurity logs +13.2. On a check set of the new attack kinds, detection rose from 54% to 96%.

There was a cost. Validation false alarms rose in every seed (mean 0.92% to 2.01%), and ATRDF false
alarms went from 0.05% to 1.78%. Most of the new false alarms are normal text with SQL-like words,
for example the CSS cookie `(min-width: 1024px) and (...)`. The written rule kept v6, and we put
this warning in every document. We should also be honest that the B6 attack kinds came from test
set misses, so the test-set gains of v6 are optimistic.

A stricter version of the deserialization rule changed nothing on normal traffic and missed 4 of
160 check attacks, so the simple rule stayed.

## Learning per site (the site profile)

open-appsec learns the normal traffic of each site, and many of our false alarms are the same
normal value of one site again and again. So we built a second stage that remembers the normal
values of each site and can lower a model alarm on a value it knows. It never lowers a rule alarm,
and never an alarm far above the threshold.

The first prototype failed a poisoning test: attack requests sent during the learning period hid
109 of 110 attacks. The second, larger study measured many variants, but the gain came mostly from
a few cookies of one or two websites, so no variant passed our rule. The final configuration only
trusts exact values seen from at least 3 different clients, caps how far it can lower a score, and
ignores a client that sent anything suspicious while learning. On validation it cuts false alarms
from about 2.1% to 0.9% and loses almost no detection, and one or two attacker clients cannot hide
anything. We still kept it out of the main system, because our data has only one recorded browser
session per site, and the idea needs real traffic from many users to be measured properly.

## Where we ended

The main system is the v6 linear model plus the file-probe rule and the deserialization rule. The
CNN is a second model, and the site profile is an experiment.

| Test set | Main system (v6 + rules) | open-appsec on the same sample |
|---|---|---|
| Injected test (81 unseen sites) | 99.2% / 1.65% (model alone 0.39%) | not measured |
| ModSec-WP | 92.7% / 0.47% | 86.7% / 4.44% |
| ModSecurity logs (attacks only) | 92.5% | 87.4% |
| ECML/PKDD 2007 | 92.6% / 12.18% | 20.2% / 0.32% |
| ATRDF | 66.8% / 1.78% | 63.9% / 12.74% |
| SR-BH 2020 (X-WAD labels) | 52.1% / 0.55% | 63.2% / 1.10% |
| CSIC 2010 | 28.7% / 0.03% | 20.8% / 2.62% |

The open-appsec column comes from a sample of 5,000 attacks and 5,000 normal requests per set; our
main-system column is the full set. Most of the 1.65% injected-test false alarms (1.27 points)
come from one test site that sends a real Java object in a cookie.

Looking back, the method mattered more than the model. The overlap check, thresholds taken only
from validation, the swap control, and the 5-seed rule written before each run kept us from
trusting numbers that were not real. The clearest case was the WordPress cookie in SR-BH: a single
run had hidden it, and our score dropped by 30 points once we fixed it.

The next things we would try are normal training values with SQL-like words (to win back the
false alarms that v6 added), a per-parameter model for the CSIC kind of wrong values, and the site
profile on real traffic from many users.
