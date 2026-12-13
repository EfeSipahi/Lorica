# CIC-IDS2017 with all three parts of Lorica

This page tests the HTTP models of Efe and Tuna together with the flow models of Yiğit on the three
CIC-IDS2017 days that carry HTTP traffic (Monday, Thursday, Friday). It uses Yiğit's evaluation
(`scripts/run_fusion_eval.py`) with his five flow models and his settings: raw flow threshold 0.5,
text calibration on folds of the same day for Thursday and on the other two days for Monday and
Friday. Only the HTTP text side changes, through the new option `--text-mode`
(`src/fusion/lorica_text.py`):

| Mode | HTTP text side | Threshold (seed 2026, from validation) |
|---|---|---|
| `v6` | baseline-v6 alone. This is Yiğit's original Efe + Yiğit test. | 1.2164 |
| `v6-rules` | baseline-v6 or the path rule or the deserialization rule (the EFE main system) | 1.2164 |
| `tuna` | Tuna's hand-feature model alone (Tuna + Yiğit) | 4.3959 |
| `joint-rules` | the joint model of plan B (v6 and Tuna) or the two rules (Efe + Tuna + Yiğit) | 0.3914 |

The `v6` runs give exactly the numbers in Yiğit's reports (`reports/fusion/*-full-raw05`), with
no difference on any of the three days, so the new code does not change his results. All
results are in `reports/fusion-lorica/`. No threshold was set on these days.

## False alarms of the HTTP side

These are the normal flows with HTTP that the text side alone flags. Yiğit's reports give the same
alarms as a share of all normal flows, which is why his rates (0.04% to 0.07%) look smaller.

| Text side | Monday (25,265 flows) | Thursday (21,165) | Friday (22,147) |
|---|---|---|---|
| v6 | 152 (0.60%) | 150 (0.71%) | 168 (0.76%) |
| v6 + rules | 152 (0.60%) | 154 (0.73%) | 168 (0.76%) |
| Tuna | 52 (0.21%) | 99 (0.47%) | 63 (0.28%) |
| Joint + rules | 150 (0.59%) | 207 (0.98%) | 170 (0.77%) |

Tuna's model raises the fewest false alarms on all three days, between a third and two thirds of
the v6 count. The joint model is level with v6 on Monday and Friday and has 57 more on Thursday.
This is the same pattern that plan B showed on the 81 unseen injected-test sites. The two rules
fired on 4 Thursday requests, all for `/.git/HEAD`, which the dataset labels normal.

## Web attacks on Thursday

Thursday is the only day with web attacks. These are the attack flows with HTTP that the text side
flags.

| Text side | XSS (18) | SQL injection (13) | Brute force (72) | Attempted attacks (86) |
|---|---|---|---|---|
| v6 | 18 | 11 | 72 | 40 |
| v6 + rules | 18 | 11 | 72 | 40 |
| Tuna | 18 | 11 | 0 | 0 |
| Joint + rules | 18 | 11 | 0 | 0 |

On the attacks that carry attack text, XSS and SQL injection, the three HTTP models find the
same 29 of 31 flows. The whole difference is in brute force, and it needs a warning. v6 flags
those flows because of one value: `username=admin` in the login form scores 1.75, just above
its threshold, and the passwords score below it. 1,757 of the 7,111 brute-force requests carry
that value, and every brute-force flow has at least one of them. No normal request on any of the
three days has a username of `admin`, so in this dataset the value looks like an attack. On a
real website, each normal admin login would raise the same alarm. The v6 result on brute force is
therefore a property of this dataset, not attack detection that will carry over to other sites. A
brute-force attack is a pattern over many requests, and a model that reads one request at a time
should not be expected to see it. The 40 attempted attacks that v6 flags have the same cause: 37 of
them are brute-force attempts with `username=admin`.

## The whole system

With the flow models added (an alarm from any flow model or from the text side):

| Text side | Normal flows flagged, Mon / Thu / Fri | Attack flows found, Thu / Fri | Successful web attacks found (Thu, 104) |
|---|---|---|---|
| v6 | 2.35% / 2.86% / 2.62% | 65.43% / 99.63% | 101 |
| v6 + rules | 2.35% / 2.86% / 2.62% | 65.43% / 99.63% | 101 |
| Tuna | 2.32% / 2.84% / 2.58% | 63.80% / 99.63% | 29 |
| Joint + rules | 2.35% / 2.88% / 2.62% | 63.80% / 99.63% | 29 |

Almost all false alarms of the whole system come from the flow models. The choice of HTTP model
moves them by 0.04 points at most. The flow models find none of the successful web attacks, so on
those the system depends on the HTTP side alone. One of the 104 flows has no HTTP text.

## What this means for the group

The three parts work together, and Yiğit's Efe + Yiğit numbers hold. For the report, XSS and SQL
injection are the fair measure of the HTTP side on CIC-IDS2017, and all three HTTP models score the
same there (29 of 31). Brute force should be reported apart, with the `username=admin` cause.
The headline of 97.1% of successful web attacks rests mostly on that value. Tuna's model is the
quietest HTTP model on this dataset. Its fixed threshold came from the same EFE validation data, so
this is a fair result in its favour, though on the injected-test sites v6 had fewer false alarms
than Tuna's model (0.41% against 1.48%). The rules add nothing on CIC-IDS2017.
