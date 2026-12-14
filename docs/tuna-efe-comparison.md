# Lorica: the TUNA and EFE branches

BIL4107, December 2026

Two branches of Lorica built an HTTP attack detector from the same group design, side by side, in November and December 2026. This document explains what the TUNA branch built, what the EFE branch built, where the two differ, and why we kept the EFE system as the main one. TUNA numbers come from `docs/results.md` on the TUNA branch, except the test on 535 unseen sites, which comes from Tuna's revision of the group report (14 December, Section 4.4). EFE numbers come from [the final results](final-results.md) on the EFE branch. A pair such as 92.7% / 0.47% means detection / false alarms per request.

## The common starting point

Both branches start from the same group documents. A request is cut into values (the path, each parameter, each cookie, each header), each value gets a score, and the request score is the highest value score. Training attacks are made by putting a known attack value into a real normal request from the open-appsec traffic. "Swap" requests, where a value is replaced by a normal value from another site, check that the model learns the attack text and not the fact that something was replaced. Sites and payload groups never cross the train, validation and test splits, and attack values that also appear in a test set are removed from training. Both branches also start with the same model: a logistic regression (SGD) on hashed character 1 to 5-grams.

The paths split on 22 and 23 November. The EFE branch followed the group plan: convert all 13 datasets, check them, and only then train. The TUNA branch wrote its own roadmap: build a working model end to end on a few sources first, then add data and improve the model. On 1 December the TUNA branch was merged into main. The merge was undone the next day, because the two branches used different data formats and had scripts with the same names, so they could not share one tree. After that the two went on separately.

## What the TUNA branch built

The first data used 5 attack sources and 156 of the 692 open-appsec sites. The baseline was ready on 30 November and the full test suite on 1 December (phase 5). Phase 7 (6 December) added about 40,000 new payloads from SecLists and PayloadsAllTheThings, and a short-value rule: values shorter than 3 characters are not scored, because ECML often sends a lone `)` or `'` as a normal value.

Phase 6 (7 December) added a second kind of model: gradient boosting on 78 hand-made features per value, such as counts of attack characters, marks like `--` and `../`, entropy, decode depth and keyword families. It caught more on CSIC (+10 points) and ATRDF (+14), and path traversal in the ModSecurity logs went from 4% to 76%. It lost on ECML, whose normal traffic is random strings full of symbols. A stacked version was rejected because it failed the swap control.

Phase 6b changed how models are chosen. ECML, CSIC and ATRDF were each split into train, select and test parts (60/20/20), and a model was chosen by how well it did on the dataset it had not seen (leave one dataset out). The winner was the average of the linear score and the boosted score. Phase 6c tried more varied normal traffic (the other 536 sites, and 27,633 generated harmless values). It did not help clearly and was not kept.

Phase 6d on 8 December was at first the TUNA main model. Each site first has a learning period. The system watches the site's normal traffic and keeps, per parameter, the usual score level, the shapes of the values, the symbols seen and the lengths. A value's score is then lowered by its parameter's usual level and raised for anything new ("novelty"). With one global threshold this gave very low false alarms on every set (ECML 0.8%, ModSec-WP 0.2%), and it caught more of the CSIC attacks that are wrong values rather than attack text (38.6% against 21.4% without the profile).

Later, Tuna tested 6b and 6d on the traffic of 535 open-appsec sites that neither model had seen (about 400,000 requests, all normal). The first half of each site's traffic was for learning and the second half was scored. No threshold came from the scored requests, so this test is closer to a real site than the numbers above. Because these sites have no attacks, the test shows only false alarms per request.

| Model and threshold | All requests | Median site | Sites above 5% |
|---|---|---|---|
| 6b, validation threshold | 3.8% | 0.24% | 51 |
| 6b, each site's own 1% threshold | 1.8% | 0.93% | 39 |
| 6d, learning from 100 requests | 15.3% | 4.0% | 242 |
| 6d, learning from 1,000 requests | 6.1% | 1.3% | 133 |
| 6d, learning from the whole first half | 4.5% | 1.2% | 125 |

Even with the longest learning period, 6d raised alarms on 4.5% of the requests. Most of these alarms came from Referer addresses of pages that were not seen in learning, from JSON analytics fields and from paths. The test sets did not show this, because their parameters are stable. The final recommendation of the TUNA branch is therefore 6b with a threshold for each site, not 6d. Most of the 535 sites are v6 training sites, so this test cannot measure the EFE model. The code of this test is not on the TUNA branch yet.

## What the EFE branch built

The EFE branch spent November on data: converters for 13 datasets, all 692 sites (1.04 million normal requests), about 112,000 attack values, and an overlap check that removed 1,723 values. Then it improved one linear model through six versions: no scores for very short values (v2), a "distinct" threshold so that one very common value cannot set the 1% line (v3), normal `http://` URLs after we found that the model had learned a WordPress cookie as a sign of attack (B1), generated log4shell and command-injection data (v4), harder normal values (v5) and visible line breaks for CRLF injection (v6). Two small rules sit beside the model, one for file probes such as `/.env` and a static check for serialized objects. A byte CNN on the GPU became the second model, and a per-site profile stayed an experiment.

Two working rules shaped all of this. The threshold is set once, at 1% false alarms on validation normals, and used unchanged on every test set. And every change was trained with 5 seeds and judged by a rule written before the run, because a second run of v3 with only 18 more fields had moved ModSec-WP from 82.5% to 91.9%.

## Where the two branches differ

| Topic | TUNA branch | EFE branch |
|---|---|---|
| Order of work | Model first on a few sources, data added later | All 13 datasets converted and checked first |
| Normal training traffic | 156 sites | 692 sites, 1.04 million requests |
| Main metric | Detection at 1% false alarms, threshold set on each test set's own normal requests | Detection and false alarms at one threshold fixed on validation |
| Use of test sets | Parts of ECML, CSIC and ATRDF choose the model; normal traffic of each test set teaches the site profile | All six test sets stay untouched; they never set a threshold or a choice |
| Model | Linear + boosted hand features, averaged | One linear model (v6) + two small rules |
| Learning per site | Main part of the system (shift + novelty) | Experimental stage that can only lower model alarms, with exact values seen from 3 or more clients |
| Runs per decision | One run per setting | 5 seeds, decision rule written before the run |
| SR-BH labels | Original labels; a hand check found the X-WAD labels unreliable too | X-WAD labels as the main version |

The two branches also found several of the same things on their own. Both stopped scoring values shorter than 3 characters. Both saw that harder normal values (names with apostrophes, text with odd symbols) help. Both found that most CSIC misses are wrong values without any attack text, and both ended with the idea of learning each site's normal traffic.

## The numbers side by side

The branches measure in different ways, so we compare twice. The first table uses the TUNA metric: detection when the threshold gives 1% false alarms on each test set's own normal requests, with ROC AUC in brackets. It shows how well a model ranks attacks above normal requests, but a real system cannot set its threshold this way. These are model scores only, without rules.

| Set | TUNA phase 7 (linear) | TUNA 6b (linear + boosted) | EFE v6 (linear) |
|---|---|---|---|
| ModSec-WP | 95.7% (0.988) | 95.9% (0.995) | 93.9% (0.983) |
| ECML/PKDD 2007 | 75.3% (0.939) | 84.3% (0.956) ¹ | 69.8% (0.968) |
| ATRDF | 41.5% (0.772) | 52.0% (0.776) ¹ | 43.9% (0.849) |
| CSIC 2010 | 18.4% (0.630) | 26.8% (0.688) ¹ | 24.5% (0.772) |
| SR-BH 2020, original labels | 14.5% (0.886) | 17.0% (0.908) | 12.4% (0.889) |

¹ Only the 20% test part of the set. TUNA uses ModSec-WP without duplicates and only the ATRDF train files, so each row is close but not exactly the same data.

At the strict 1% point the TUNA combination is better than EFE v6 on all five sets. The two linear models are close: EFE v6 is ahead on ATRDF and CSIC, TUNA phase 7 on the other three. Over the whole range (AUC) the EFE model is the highest on ECML, ATRDF and CSIC.

The second table shows what happens with one fixed threshold, the way a deployed system works. Each branch set its threshold on its own injected validation set and used it unchanged. The TUNA 6d column also needs a learning period on each set's own normal traffic.

| Set | TUNA 6b, no profile | TUNA 6d, with site profile | EFE main system (v6 + rules) |
|---|---|---|---|
| ModSec-WP | 98.0% / 16.6% | 92.7% / 0.2% | 92.7% / 0.47% |
| ECML/PKDD 2007 | 97.1% / 74.4% | 84.3% / 0.8% | 92.6% / 12.18% |
| ATRDF | 39.7% / 0.01% | 48.8% / 0.05% | 66.8% / 1.78% |
| CSIC 2010 | 21.4% / 0.06% | 38.6% / 0.01% | 28.7% / 0.03% |
| SR-BH 2020, original labels | 62.5% / 10.0% | 10.8% / 0.09% | 58.7% / 8.06% |

In both TUNA columns, ECML, CSIC and ATRDF are only the 20% test part of the set.

With a full learning period, TUNA 6d has the lowest false alarms on four of the five sets and the best CSIC detection. Without it, the same TUNA model raises an alarm on 74% of ECML's normal requests. The EFE system needs no learning. Its false alarms sit between the two TUNA columns on four sets, and it has the best ATRDF detection because of the serialized-object rule, at 1.78% false alarms.

## Which one we chose, and why

We kept the EFE system (v6 + two rules) as the main Lorica system. The main reason is that it works on a new site from the first request. TUNA 6d needs thousands of normal requests from each site before its numbers hold: with 1,000 learning requests, ATRDF false alarms were 15.7% and SR-BH 13.5%. Until a site has a profile, the TUNA plan uses the 6b model with a threshold set on that site's own normal traffic, which again needs traffic from the site first. With the fixed validation threshold, the 6b model raises alarms on 74.4% of ECML normal requests and 16.6% of ModSec-WP. Tuna's later test on 535 unseen sites agrees: even after a full learning period, 6d raised alarms on 4.5% of the requests there.

The second reason is that the EFE test numbers are clean. No test set chose a model, a threshold or a profile. In the best TUNA numbers, parts of ECML, CSIC and ATRDF chose the model, and the profile learned from normal traffic of the same datasets it was then tested on. For a real site that is fine, since the site's own traffic is what a profile should learn from, but it means those tests are no longer fully unseen. EFE decisions also hold over 5 seeds, where TUNA made one training run per setting.

The third reason is safety. A learning period can be poisoned. When attack requests were sent during learning, our first profile prototype hid 109 of 110 attacks. The TUNA profile lowers each parameter's scores by its usual level in a similar way, and it was only tested with clean normal traffic in the learning period. The TUNA profile also flags any new kind of value on purpose, which is why it fails the swap control (20.7 points against a limit of 2): a harmless value that is new to its parameter becomes an alarm.

The choice has a cost, and we should say so. On the five test sets, with a learning period, and on CSIC-style wrong values, TUNA 6d is better than our system, and our ECML false alarms (12.18%) are too high for blocking. The 535-site test shows that the 6d result does not carry over to every new site.

## Joining the two models (plan B)

To make the HTTP layer a group result, we joined the two models the way Tuna did in phase 6b: each value's score is the average of the v6 score and the score of Tuna's hand-feature model, trained again with Tuna's settings on the EFE training data. The thresholds come from validation, 5 seeds were trained, and the keep rule was written before the run (details in `docs/model-results.md`, "Plan B").

| Set (with the two rules, mean of 5 seeds) | v6 | Joint model |
|---|---|---|
| Injected test (81 unseen sites), model alone | 99.09% / 0.41% | 99.70% / 1.57% |
| SR-BH 2020, X-WAD labels | 50.28% / 0.47% | 65.91% / 1.15% |
| ATRDF | 66.28% / 1.37% | 79.31% / 0.00% |
| ECML/PKDD 2007 | 92.15% / 13.15% | 97.45% / 21.67% |
| ModSec-WP | 92.82% / 0.37% | 85.90% / 4.25% |

The joint model finds clearly more attacks on SR-BH (+15.6 points), ATRDF (+13.0, with no false alarms left there) and ECML (+5.3), is level on CSIC, and ranks attacks better on four of five sets (ROC AUC). But on websites it has not seen it raises more false alarms: 0.41% to 1.57% on the 81 injected-test sites in all 5 seeds, and 0.37% to 4.25% on ModSec-WP. By the written rule the join is not kept as the recommended system, and v6 with the two rules stays the main one. It is the lesson of TUNA phase 6 again: the hand features rank well, but one fixed threshold does not carry over to new websites. We present the joint model as the group's shared experiment, with both sides of the result.
