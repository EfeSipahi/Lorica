# Site profile: a second stage after the model (design)

Written on 9 December 2026 (night plan, step 3). This is the design of a per-site profile, the idea
of the unsupervised part of open-appsec, and the result of a first prototype on validation sites.
The prototype numbers are in [model results](model-results.md#site-profile-stage-2-prototype).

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
hides no attack.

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

This mode is not tested: CSIC is a test set and not a target of this project (see the
[improvement plan](improvement-plan.md#decisions)), and validation has no such wrong values.
