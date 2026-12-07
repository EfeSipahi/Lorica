# open-appsec comparison (basic model)

This note compares the open-appsec WAF (basic "Simple model", local, no cloud account) with our
baseline v2 on samples of the six test sets, and then baselines v3 and v4 on the same saved
replay ([v3 and v4 section](#baseline-v3-and-v4-against-open-appsec)). Date: 4 December 2026 (v4:
6 December 2026). The numbers come from
`data/processed/model/openappsec-compare-v1/manifest.json` (v2),
`data/processed/model/openappsec-compare-v3/manifest.json` (v3) and
`data/processed/model/openappsec-compare-v4/manifest.json` (v4),
`data/processed/model/openappsec-compare-v4-rules/manifest.json` (v4 with the rules) and
`data/processed/model/openappsec-compare-v5-rules/manifest.json` (the final model v5 with the
rules, 7 December 2026: [v5 section](#v5-with-the-rules)).

## Summary

- **open-appsec finds more attacks at its default setting** on three sets: ModSecurity logs
  (87.4% against our 14.4%), ATRDF (63.9% against 26.1%) and ModSec-WP (86.7% against 80.6%).
  But its false alarms are higher: ATRDF 12.7% (ours 0%), ModSec-WP 4.4% (ours 0.10%), CSIC
  2.6% (ours 0.02%).
- **On SR-BH (X-WAD labels), we find more** (73.1% against 63.2%), but with more false alarms
  (3.7% against 1.1%).
- **Baseline v2 is much better on ECML/PKDD:** 87.3% against 20.2%. At the same false alarms
  (0.3%), we find 43.9%.
- **At the same false alarms** (our threshold set on the test set), we are better on ModSec-WP
  (94.6% against 86.7%) and ECML (43.9% against 20.2%), equal on CSIC (22.6% against 20.8%), and
  worse on SR-BH (39.7% against 63.2%) and ATRDF (42.5% against 63.9%).
- **CSIC is hard for both models** (about 21%). This agrees with finding 8 of the
  [model results](model-results.md): most CSIC "attacks" have no attack text.
- **The two models find different attacks.** On SR-BH, either one finds 79.1% (open-appsec 63.2%,
  ours 73.1%). On ECML, 91.4%.
- **The largest gaps have known causes:** file probes such as `/.env` (ModSecurity logs),
  log4shell in fixed headers (ATRDF), and the `Set-Cookie` request header of ATRDF (open-appsec
  false alarms).

## baseline v3 and v4 against open-appsec

The same 55,000 sampled requests and the same open-appsec events; only our scores changed (no
second WAF run). v3 and v4 use option C as their main result and have the sensitive-path rule
(see the [model results](model-results.md)). Detection / false alarms.

| Test set | open-appsec High+ (default) | v2 B, validation threshold | v3 C, validation threshold | v3 C OR rule | v4 C, validation threshold | v4 C OR rule | Ours at open-appsec's High+ false alarms: v2 B → v3 C → v4 C |
|---|---|---|---|---|---|---|---|
| ModSec-WP | 86.7% / 4.4% | 80.6% / 0.10% | 91.8% / 0.40% | 91.8% / 0.40% | 92.7% / 0.28% | 92.7% / 0.28% | 94.6% → 94.3% → 95.8% |
| ECML/PKDD 2007 | 20.2% / 0.3% | 87.3% / 7.0% | 92.9% / 11.9% | 93.0% / 14.4% | 92.2% / 13.2% | 92.3% / 15.6% | 43.9% → 53.2% → 42.7% |
| SR-BH 2020, X-WAD labels | 63.2% / 1.1% | 73.1% / 3.7% | 74.2% / 3.7% | 74.6% / 3.8% | 44.3% / 0.13% | 44.8% / 0.24% | 39.7% → 30.6% → 51.0% |
| ATRDF | 63.9% / 12.7% | 26.1% / 0% | 30.5% / 0% | 30.5% / 0% | 32.0% / 0% | 32.0% / 0% | 42.5% → 54.3% → 49.2% |
| CSIC 2010 | 20.8% / 2.6% | 19.3% / 0.02% | 19.6% / 0.02% | 25.0% / 0.02% | 19.6% / 0.10% | 25.0% / 0.10% | 22.6% → 22.6% → 21.8% |
| ModSecurity logs (attacks only) | 87.4% | 14.4% | 28.8% | 92.4% | 32.8% | 92.8% | – |

- **The ModSecurity logs:** with the rule, v3 finds more than open-appsec (92.4% against
  87.4%). File probes: 95.2% against 89.5%.
- **CSIC:** with the rule, v3 finds 25.0% with 0.02% false alarms; open-appsec 20.8% with 2.6%.
- **ModSec-WP:** at its validation threshold, v3 finds more than open-appsec (91.8% against
  86.7%) with fewer false alarms (0.40% against 4.4%). This result changes between training runs
  (see [model results](model-results.md#two-v3-runs)).
- **ECML:** the gap grows (53.2% against 20.2% at the same false alarms), but v3 has 11.9% false
  alarms at its validation threshold on this sample (11.8% on the whole ECML test set; 11.11% is
  the mean of the 5 v3 seeds on the whole test set).
- **SR-BH:** at the validation threshold v3 finds more (74.2% against 63.2%), but with more false
  alarms (3.7% against 1.1%). At open-appsec's false alarms, v3 is worse than v2 (30.6% against
  39.7%) and than open-appsec. Most v3 false alarms are the cookie value `http://www.example.com`.
- **ATRDF:** the gap stays. log4shell 2.7% against 96.7%, sqli 50.9% against 100%, cmdi 75.7%
  against 100%.
- **Either model:** with v3 (option B), either model finds 96.7% on ModSec-WP, 93.1% on ECML,
  79.8% on SR-BH (X-WAD) and 88.7% on the ModSecurity logs.

v4 (6 December 2026) is v3 with `http://` URLs, standard header values, and inert cmdi and
log4shell samples in training (see [baseline v4](model-results.md#baseline-v4)). One model each
(seed 2026); the [seed runs](model-results.md#baseline-v4) show how much one model can differ.

- **v4, SR-BH:** fewer detections at the validation threshold (44.3% against 74.2% for v3), but
  far fewer false alarms (0.13% against 3.7%; open-appsec 1.1%). At open-appsec's false alarms,
  v4 finds 51.0% (v3 30.6%, open-appsec 63.2%). About half of the v3 detections there came from
  the cookie value `http://www.example.com`, a normal value that many attack requests carry too.
- **v4, ATRDF:** log4shell 36.1% (v3 2.7%, open-appsec 96.7%). cmdi 45.9% (v3 75.7%): this rate
  depends on the training seed (see the model results). sqli 55.3% (v3 50.9%, open-appsec 100%).
- **v4, ModSec-WP:** more found (92.7%) with fewer false alarms (0.28%) than v3 and open-appsec.
- **v4, ECML:** at open-appsec's false alarms (0.3%), v4 finds 42.7% (v3 53.2%): the cmdi rows
  cost ranking on ECML, as in the seed runs. Still more than open-appsec (20.2%).

### v4 with the rules

The deserialization rule (`scripts/deser_rules.py`, see the
[model results](model-results.md#deserialization-rule)) on the same sample, beside the path rule
(`openappsec-compare-v4-rules`, option `--deser-rule`). Detection / false alarms in %. The last
column is our detection at open-appsec's High+ false alarms: the model threshold is set on the
normal sample so that model OR rules has at most as many false alarms as open-appsec.

| Test set | open-appsec High+ | v3 C | v4 C | v4 C OR deser rule | v4 C OR deser OR path rule | At open-appsec's FA: v4 C → v4 C OR both rules |
|---|---|---|---|---|---|---|
| ModSec-WP | 86.7 / 4.4 | 91.8 / 0.40 | 92.7 / 0.28 | 92.7 / 0.28 | 92.7 / 0.28 | 95.8 → 95.8 |
| ECML/PKDD 2007 | 20.2 / 0.3 | 92.9 / 11.9 | 92.2 / 13.2 | 92.2 / 13.2 | 92.3 / 15.6 | 42.7 → – (the path rule alone has more) |
| SR-BH 2020, X-WAD labels | 63.2 / 1.1 | 74.2 / 3.7 | 44.3 / 0.13 | 44.3 / 0.13 | 44.8 / 0.24 | 51.0 → 51.3 |
| ATRDF | 63.9 / 12.7 | 30.5 / 0 | 32.0 / 0 | 54.6 / 0 | 54.6 / 0 | 49.2 → 70.5 |
| CSIC 2010 | 20.8 / 2.6 | 19.6 / 0.02 | 19.6 / 0.10 | 19.6 / 0.10 | 25.0 / 0.10 | 21.8 → 27.2 |
| ModSecurity logs (attacks only) | 87.4 | 28.8 | 32.8 | 32.9 | 92.8 | – |

- **ATRDF:** the deserialization rule alone finds 22.6% of the sampled attacks with no false alarm.
  The cookie attacks of type "other" (1,015 in the sample): open-appsec 16.9%, v4 0.1%, v4 OR
  deser rule 99.8%. log4shell (548) stays the gap: v4 36.1% (the rule does not find it),
  open-appsec 96.7%. At open-appsec's false alarms (12.7%), v4 with the rules finds 70.5%, more
  than open-appsec (63.9%).
- **The other sets:** the deserialization rule gives no alarm, so nothing changes; the path rule
  adds CSIC and the ModSecurity logs, as before.
- Without `--deser-rule`, the script gives exactly the results of `openappsec-compare-v4`.

To make the v3 and v4 results again (no WAF needed; the replay and the events stay in
`openappsec-compare-v1`):

```bash
.venv/bin/python -I scripts/compare_openappsec.py --analyze-only --model baseline-v3 \
  --results-name openappsec-compare-v3
.venv/bin/python -I scripts/compare_openappsec.py --analyze-only --model baseline-v4 \
  --results-name openappsec-compare-v4
.venv/bin/python -I scripts/compare_openappsec.py --analyze-only --model baseline-v4 \
  --deser-rule --results-name openappsec-compare-v4-rules
```

### v5 with the rules

On 7 December 2026, the final model `baseline-v5` ([model results](model-results.md#baseline-v5))
on the same sample, with the same rules (`openappsec-compare-v5-rules`). Detection / false alarms in
%. The last column is our detection at open-appsec's High+ false alarms (the model threshold set on
the normal sample so that the model, or model OR both rules, has at most as many false alarms).

| Test set | open-appsec High+ | v4 C | v5 C | v5 C OR deser rule | v5 C OR deser OR path rule | At open-appsec's FA: v4 C → v5 C → v5 C OR both rules (v4 C OR both rules) |
|---|---|---|---|---|---|---|
| ModSec-WP | 86.7 / 4.4 | 92.7 / 0.28 | 93.1 / 0.54 | 93.1 / 0.54 | 93.1 / 0.54 | 95.8 → 95.0 → 95.0 (95.8) |
| ECML/PKDD 2007 | 20.2 / 0.3 | 92.2 / 13.2 | 92.5 / 10.9 | 92.5 / 10.9 | 92.6 / 13.3 | 42.7 → 44.7 → – (–) |
| SR-BH 2020, X-WAD labels | 63.2 / 1.1 | 44.3 / 0.13 | 44.5 / 0.16 | 44.5 / 0.16 | 44.9 / 0.27 | 51.0 → 56.2 → 55.8 (51.3) |
| SR-BH 2020, original labels | 68.4 / 11.5 | 48.9 / 6.6 | 48.6 / 7.0 | 48.6 / 7.0 | 49.2 / 7.1 | 58.2 → 63.9 → 64.4 (58.7) |
| ATRDF | 63.9 / 12.7 | 32.0 / 0 | 31.9 / 0.02 | 54.5 / 0.02 | 54.5 / 0.02 | 49.2 → 59.8 → 82.4 (70.5) |
| CSIC 2010 | 20.8 / 2.6 | 19.6 / 0.10 | 19.8 / 0.08 | 19.8 / 0.08 | 25.1 / 0.08 | 21.8 → 22.9 → 28.2 (27.2) |
| ModSecurity logs (attacks only) | 87.4 | 32.8 | 29.1 | 29.2 | 92.2 | – |

- **ATRDF:** at open-appsec's false alarms (12.7%), v5 OR both rules finds 82.4% (v4 70.5%,
  open-appsec 63.9%). Per type at the validation threshold, v5 → v5 OR deser rule (open-appsec
  High+): the cookie attacks "other" (1,015) 0.1% → 99.8% (16.9%), log4shell (548) 36.5% (96.7%),
  sqli (1,027) 54.4% (100%), cmdi (543) 45.9% (100%), xss (846) 49.5% (60.3%), crlf (500) 0% (16.2%).
- **SR-BH and ECML:** at open-appsec's false alarms, v5 ranks better than v4 (SR-BH X-WAD 51.0 →
  56.2, ECML 42.7 → 44.7). On ECML the path rule alone has more false alarms than open-appsec, so
  that cell is empty.
- **ModSec-WP:** v5 has more false alarms at its validation threshold (0.54% against 0.28%) and
  ranks a little lower (95.0% against 95.8%), still above open-appsec (86.7%).

```bash
.venv/bin/python -I scripts/compare_openappsec.py --analyze-only --model baseline-v5 \
  --deser-rule --results-name openappsec-compare-v5-rules
```

### Final CNN with the rules

On 7 December 2026, the final CNN `cnn-final-val30` (seed 2026 of `cnn-v5-val30`, chosen on
validation; [model results](model-results.md#final-cnn-cnn-final-val30)) on the same sample, with
the same rules (`openappsec-compare-cnn-final-rules`; `--cnn-run` reads the thresholds from its
manifest and the scores from `cnn-final-val30-scores/`). Detection / false alarms in %. The last
column is the detection at open-appsec's High+ false alarms (threshold set on the normal sample).

| Test set | open-appsec High+ | v5 C | v5 C OR both rules | CNN C | CNN C OR deser rule | CNN C OR both rules | At open-appsec's FA: v5 C → CNN C; v5 OR both → CNN OR both |
|---|---|---|---|---|---|---|---|
| ModSec-WP | 86.7 / 4.4 | 93.1 / 0.5 | 93.1 / 0.5 | 88.0 / 3.4 | 88.0 / 3.4 | 88.0 / 3.4 | 95.0 → 97.2; 95.0 → 97.2 |
| ECML/PKDD 2007 | 20.2 / 0.3 | 92.5 / 10.9 | 92.6 / 13.3 | 93.5 / 15.8 | 93.5 / 15.8 | 93.7 / 18.2 | 44.7 → 61.0; – → – |
| SR-BH 2020, X-WAD labels | 63.2 / 1.1 | 44.5 / 0.2 | 44.9 / 0.3 | 59.9 / 0.7 | 59.9 / 0.7 | 60.4 / 0.8 | 56.2 → 65.9; 55.8 → 65.4 |
| SR-BH 2020, original labels | 68.4 / 11.5 | 48.6 / 7.0 | 49.2 / 7.1 | 65.6 / 9.8 | 65.6 / 9.8 | 66.2 / 9.9 | 63.9 → 71.7; 64.4 → 72.2 |
| ATRDF | 63.9 / 12.7 | 31.9 / 0.0 | 54.5 / 0.0 | 48.0 / 0.0 | 70.6 / 0.0 | 70.6 / 0.0 | 59.8 → 60.9; 82.4 → 81.5 |
| CSIC 2010 | 20.8 / 2.6 | 19.8 / 0.1 | 25.1 / 0.1 | 18.5 / 0.1 | 18.5 / 0.1 | 23.8 / 0.1 | 22.9 → 28.3; 28.2 → 33.7 |
| ModSecurity logs (attacks only) | 87.4 | 29.1 | 92.2 | 44.5 | 44.5 | 92.9 | – |

- At its validation threshold the CNN finds more than v5 on ATRDF, SR-BH and the ModSecurity logs,
  and less on ModSec-WP and CSIC; its ModSec-WP false alarms (3.4%) are near open-appsec's (4.4%).
- At open-appsec's false alarms, the CNN ranks better than v5 on every set except ATRDF with both
  rules (81.5% against 82.4%). On SR-BH X-WAD it is above open-appsec (65.4% against 63.2%).
- ATRDF per type at the validation threshold (CNN; open-appsec High+): cmdi 100% (100%), sqli
  80.6% (100%), log4shell 65.5% (96.7%), xss 49.5% (60.3%), the cookie attacks "other" 0.1% → 99.8% with
  the deser rule (16.9%), crlf 0% (16.2%).

```bash
.venv/bin/python -I scripts/compare_openappsec.py --analyze-only --cnn-run cnn-final-val30 \
  --deser-rule --results-name openappsec-compare-cnn-final-rules
```

## Results

Each cell gives detection / false alarms, per request, for the delivered requests. "Medium+"
means any event: no request got an event with "Low" confidence. The 95% interval of a rate near
50% is about ±1.4 points (5,000 requests); near 1%, about ±0.3 points.

| Test set | Normal / attack | open-appsec Medium+ | open-appsec High+ (default) | open-appsec Very High | Ours B, validation threshold | Ours C, validation threshold | Ours B AUC |
|---|---|---|---|---|---|---|---|
| ModSec-WP | 5,000 / 5,000 | 87.3% / 4.7% | 86.7% / 4.4% | 84.3% / 1.0% | 80.6% / 0.10% | 78.8% / 0.06% | 0.981 |
| ECML/PKDD 2007 | 4,940 / 4,785 | 20.4% / 0.6% | 20.2% / 0.3% | 17.8% / 0.04% | 87.3% / 7.0% | 84.6% / 3.7% | 0.937 |
| SR-BH 2020, X-WAD labels | 3,727 / 6,086 | 66.8% / 1.6% | 63.2% / 1.1% | 49.5% / 0.05% | 73.1% / 3.7% | 33.0% / 0.05% | 0.876 |
| SR-BH 2020, original labels | 4,955 / 4,858 | 72.5% / 12.2% | 68.4% / 11.5% | 55.0% / 7.0% | 74.6% / 19.5% | 36.2% / 5.1% | 0.819 |
| ATRDF | 5,000 / 4,479 | 68.4% / 35.4% | 63.9% / 12.7% | 44.9% / 1.1% | 26.1% / 0% | 24.4% / 0% | 0.708 |
| CSIC 2010 | 5,000 / 5,000 | 27.3% / 3.3% | 20.8% / 2.6% | 17.5% / 0% | 19.3% / 0.02% | 15.5% / 0% | 0.605 |
| ModSecurity logs (attacks only) | 0 / 5,000 | 88.1% | 87.4% | 67.7% | 14.4% | 8.6% | – |

Our results on these samples agree with the full test sets (for example ModSec-WP 80.3% /
0.09% on the full set, 80.6% / 0.10% here).

### At the same false alarms

Our threshold is set on the normal sample of the set, so that we have at most as many false
alarms as open-appsec at that level. The false-alarm rate is in brackets. This favours us a
little: open-appsec's levels are fixed, our threshold is not.

| Test set | open-appsec High+ | Ours B | Ours C | open-appsec Very High | Ours B | Ours C |
|---|---|---|---|---|---|---|
| ModSec-WP | 86.7% (4.4%) | 94.6% | 94.6% | 84.3% (1.0%) | 83.3% | 83.3% |
| ECML/PKDD 2007 | 20.2% (0.3%) | 43.9% | 45.6% | 17.8% (0.04%) | 29.7% | 30.9% |
| SR-BH 2020, X-WAD labels | 63.2% (1.1%) | 39.7% | 33.0% | 49.5% (0.05%) | 34.0% | 33.0% |
| ATRDF | 63.9% (12.7%) | 42.5% | 24.4% | 44.9% (1.1%) | 26.6% | 24.4% |
| CSIC 2010 | 20.8% (2.6%) | 22.6% | 22.6% | 17.5% (0%) | 17.8% | 17.8% |

### Which attacks each model finds

Attacks found by open-appsec (High+) and by us (option B, validation threshold):

| Test set | Both | Only open-appsec | Only ours | Neither | Either |
|---|---|---|---|---|---|
| ModSec-WP | 4,028 | 307 | 2 | 663 | 86.7% |
| ECML/PKDD 2007 | 769 | 198 | 3,407 | 411 | 91.4% |
| SR-BH 2020, X-WAD labels | 3,481 | 368 | 967 | 1,270 | 79.1% |
| ATRDF | 1,169 | 1,693 | 0 | 1,617 | 63.9% |
| CSIC 2010 | 842 | 196 | 124 | 3,838 | 23.2% |
| ModSecurity logs | 674 | 3,697 | 46 | 583 | 88.3% |

### Per attack type

open-appsec High+ / ours B at the validation threshold / ours B at open-appsec's High+ false
alarms. The number of attacks is in brackets.

| Test set | Types |
|---|---|
| ModSec-WP | sqli (3,472) 97.9 / 95.1 / 97.9; xss (435) 93.1 / 82.5 / 87.1; path-traversal (272) 98.5 / 95.2 / 98.5; cmdi (323) 81.4 / 34.4 / 58.2; other (498) 0 / 0 / 99.4 |
| ECML/PKDD 2007 | xpathi (759) 11.6 / 95.8 / 39.9; xss (599) 13.7 / 95.2 / 55.1; ldapi (727) 18.8 / 93.7 / 5.9; ssi (617) 38.4 / 87.7 / 46.8; path-traversal (775) 23.0 / 87.2 / 67.9; sqli (689) 20.0 / 81.9 / 49.5; cmdi (619) 17.3 / 67.4 / 43.1 |
| SR-BH 2020, X-WAD labels | sqli (3,301) 82.0 / 90.0 / 53.3; cmdi (275) 98.6 / 93.5 / 74.9; path-traversal (147) 90.5 / 89.1 / 88.4; crlf (263) 75.7 / 78.7 / 8.0; other (957) 9.6 / 14.5 / 7.1; X-WAD rows (1,228) 43.0 / 67.3 / 24.8 |
| ATRDF | sqli (1,027) 100 / 48.8 / 72.9; cmdi (543) 100 / 45.9 / 100; xss (846) 60.3 / 49.5 / 52.0; log4shell (548) 96.7 / 0 / 13.5; crlf (500) 16.2 / 0 / 7.2; other (1,015) 16.9 / 0 / 6.1. No path-traversal: NGINX rejected all of them |
| CSIC 2010 | no types: 20.8 / 19.3 / 22.6 |
| ModSecurity logs | other, file probes (4,316) 89.5 / 8.5 / –; sqli (249) 87.2 / 89.6 / –; path-traversal (136) 80.9 / 78.7 / –; cmdi (379) 70.5 / 28.0 / –; xss (11) 63.6 / 45.5 / – |

## Findings

1. **File probes are the largest gap.** In the ModSecurity logs, 4,316 of the 5,000 attacks are
   requests for files such as `/.env` and `/.git/config`. open-appsec flags 89.5% of them, on
   the URL (3,854 events, mostly "Remote Code Execution"). We find 8.5%. This is finding 7 of
   the model results, and v3 candidate 5 (a list of sensitive paths) addresses it. On the
   payload types, the two models are close (sqli 87.2% against 89.6%, path traversal 80.9%
   against 78.7%).
2. **log4shell in fixed headers.** ATRDF puts `${jndi:...}` in `Sec-Fetch-*` and
   `Accept-Encoding`. open-appsec finds 96.7%. Option B does not score these headers, and the
   option C threshold is too high (finding 4 of the model results).
3. **ATRDF sqli and cmdi.** open-appsec finds 100%, we find about 47%. At open-appsec's false
   alarms (12.7%), we find 72.9% and 100%.
4. **open-appsec's false alarms have few causes:**
   - ATRDF: 587 of 637 are on the request header `Set-Cookie`. ATRDF normal requests carry
     this header with a Python list as its text. 50 are on the parameter `val`.
   - ModSec-WP: 147 of 222 are on the parameter `requests` (WordPress `admin-ajax.php`).
   - CSIC: 130 of 131 are in the body.
   - SR-BH, original labels: 541 of 569 are in the URL. With the X-WAD labels, only 41 false
     alarms stay, so most of them are rows that X-WAD marks as attacks. open-appsec agrees
     with X-WAD.
5. **ECML/PKDD is the opposite case.** open-appsec finds about 20% of every type. We find 67%
   to 96%, with 7% false alarms (finding 9 of the model results: ECML normal values are
   random strings). We did not examine why open-appsec misses ECML attacks.
6. **SR-BH crlf.** open-appsec 75.7%, ours 78.7% at the validation threshold, but only 8.0% at
   open-appsec's false alarms (1.1%). Our crlf detections are near the threshold.
7. **The models are complementary.** On ECML, SR-BH and ATRDF, many attacks are found by only
   one model. A combination (for example an alarm when either model flags) could be a later
   experiment, with its false alarms measured on validation.

## Health checks

| Check | Result |
|---|---|
| Canaries (one XSS request every 250 requests) | 220 of 220 logged, in both halves of the replay |
| Repeat check (1,000 delivered requests sent again at the end) | The same result for all 1,000: 365 logged both times, at the same level |
| Log files | They cover the whole replay (oldest event at agent start). 29,975 "Web Request" lines for 21,089 request IDs (with canaries and repeats): some requests get more than one event. The script keeps the one with the highest confidence |
| Online learning | No event has `learnedIndicators`; `waapOverride` is "None" in all events |
| Events on requests that NGINX rejected | 0 |
| Time | 55,220 requests in 222 seconds, one at a time |

## Requests left out

983 of the 55,000 requests (1.8%) did not get the backend's 200. NGINX rejected them before the
WAF saw them, so they are left out on both sides.

| Test set | Left out | Reason (NGINX answer) |
|---|---|---|
| ECML/PKDD 2007 | 275 (60 normal, 215 attacks) | 400: the target does not start with `/` (135 attacks); a bad percent code in the path, such as `%uC` (60 normal, 72 attacks); a `..` path above the root (8 attacks) |
| SR-BH 2020 | 187 (45 normal, 142 attacks) | 400: a `..` path above the root (134 attacks, 2 normal); `%00` in the path (26 normal); 405: `TRACE` (17 normal, 2 attacks) and `CONNECT` (6 attacks) |
| ATRDF | 521 (all attacks) | 400: a `..` path above the root. These are all the sampled ATRDF path-traversal attacks |
| ModSec-WP, CSIC 2010, ModSecurity logs | 0 | |

Changes to the requests (see [Method](#method)): ECML lost a random `Transfer-Encoding` header in
9,720 requests and `Expect: 100-continue` in 4,821. 91 ECML requests lost a Host port above
65,535. 188 targets were percent-encoded (181 ECML, 6 ATRDF, 1 ModSec-WP).

## Problems found during the setup

| Problem | Fix |
|---|---|
| No security event in the logs | `logToAgent: true` in the policy (the upstream example has `false` and logs to the cloud) |
| `docker logs appsec-agent` showed only some events (15 of 20 canaries) | Read the log files of the four handler instances |
| The agent rotates these files about once a minute (`.logN.0.gz`, ...) | Read the `.gz` parts too; the script checks that the files reach back to the start of the replay |
| The first requests after a start pass without inspection (fail-open while NGINX registers to the agent) | 40 warm-up requests |
| All requests came from one IP address, so the per-source reputation went down | `sourceIdentifiers`: the `X-Lorica-Id` header is the source |
| ECML requests got 412 from the backend (`If-Match`, `If-Unmodified-Since`) | The WAF NGINX does not send conditional headers to the backend |
| Sending with 8 parallel workers lost 1 of 22 canaries once | One worker; canaries and the repeat check measure it |

## Setup

| Item | Value |
|---|---|
| open-appsec agent | `1.1.38-open-source`, "AI model version: Simple model V1.0", local management |
| Images | `ghcr.io/openappsec/agent`, `nginx-attachment`, `smartsync`, `smartsync-shared-files`, `smartsync-tuning` (tag `latest`), `postgres:18`, `nginx:alpine`. The digests are in the manifest (`openappsec.images`) |
| Deployment | The official Docker Compose file for NGINX (`deployment/docker-compose/nginx/`), `COMPOSE_PROFILES=standalone`, no token. Files and commands: [tools/openappsec/](../tools/openappsec/README.md) |
| Network | The WAF listens only on `127.0.0.1:8088`. Behind it, an `nginx:alpine` backend answers 200 to every request |
| Policy | `detect-learn` (log, never block), `minimumConfidence: medium`. Only the web-attack engine is on: IPS, file security, Snort, schema validation, anti-bot and rate limit are inactive |
| Source of a request | The header `X-Lorica-Id`. So each test request is a new source, and the per-source reputation does not carry from one request to the next |
| Events | JSON, in the log files of the four HTTP transaction handler instances (`logToAgent: true`) |
| Our model | baseline v2 (`data/processed/model/baseline-v2/`): the scores from `eval/scores-<set>.jsonl.gz`, the thresholds from `model.joblib` (B 1.936, C 2.986) |

The four confidence levels of open-appsec come from the score of a request (source:
`Waf2Util.cc`, `WaapConversions.cc`, `appsec_practice_section.cc`):

| `eventConfidence` | Threat level | Prevent mode blocks it when `minimumConfidence` is |
|---|---|---|
| Low | THREAT_INFO | never |
| Medium | LOW_THREAT | medium |
| High | MEDIUM_THREAT | medium, high (the default) |
| Very High | HIGH_THREAT | medium, high, critical |

So **"High+"** (High or Very High) is what open-appsec blocks with its default setting. The
tables use it as the main open-appsec result.

## Method

1. **Sample.** With a fixed seed, 5,000 normal and 5,000 attack requests from each test set.
   ModSecurity logs: 5,000 attacks only, without the requests marked `body_not_logged`. SR-BH:
   the normal sample includes the rows that X-WAD marks as attacks, so both label sets can be
   scored.
2. **Replay.** All 55,000 requests go in one shuffled order, one at a time, as raw HTTP/1.1 to the
   WAF. Each request gets the header `X-Lorica-Id: <n>`. The method, target, headers and body
   stay as in the common format, with only these changes:
   - `Content-Length`, `Transfer-Encoding`, `Connection` and `Expect: 100-continue` are
     replaced (the body is sent as it is, with a correct length).
   - A missing `Host` is added. A second `Host` is removed. A `Host` port above 65,535 is
     removed (ECML has random ports, and NGINX rejects them).
   - Characters that a request line cannot hold (space, control characters, non-ASCII) are
     percent-encoded.
   - The WAF NGINX does not send `If-Match`, `If-None-Match`, `If-Modified-Since`,
     `If-Unmodified-Since`, `If-Range` and `Range` to the backend. The WAF still sees them.
3. **Delivered requests only.** A request that does not get the backend's 200 did not go
   through the WAF. These requests are left out on both sides (see
   [Requests left out](#requests-left-out)).
4. **Health checks.**
   - 40 plain warm-up requests before the replay (a new NGINX worker lets its first requests
     pass while it registers to the agent).
   - A known XSS canary every 250 requests. All canaries must be logged.
   - At the end, 1,000 delivered requests are sent a second time with new IDs. The two results
     must be the same.
5. **Events.** A request is flagged at a level when it has a "Web Request" event with
   `eventConfidence` at that level or higher.
6. **Our side.** The request score is the highest field score (as in
   [model results](model-results.md)). We give:
   - detection and false alarms at the validation threshold (options B and C);
   - detection at the same false alarms as open-appsec: our threshold is set on the normal
     sample of that set, so that we have at most as many false alarms as open-appsec at that
     level. This uses the test set, so it compares only the ranking;
   - ROC AUC.

To run it again (about 6 minutes, the stack must be up, start it with no learned state):

```bash
.venv/bin/python -I scripts/compare_openappsec.py                 # sample, replay, results
.venv/bin/python -I scripts/compare_openappsec.py --analyze-only  # results from the saved files
.venv/bin/python -I scripts/compare_openappsec.py --collect-only --logs-dir DIR
                                                    # read the events again from a log copy
```

For the results in this note, the first version of the script read only the current log files and
missed the rotated `.gz` parts. The log files (all parts) were copied right after the replay,
and the events were read again from the copy with `--collect-only`. The copy starts at the
agent start, so no event is missing (all 220 canaries are logged).

## Limits

1. **Unknown training data.** The data of the Simple model is not published. It can contain the
   public test sets (CSIC 2010 and ECML/PKDD are old and well known), or traffic like them. We
   cannot check this. Our model was trained on the normal traffic that open-appsec published.
2. **Online learning saw the test traffic.** open-appsec ran in detect-learn mode, so its
   unsupervised model could learn from the test requests. To make this small, the stack started
   with no learned state, the replay took 4 minutes, and each request was a new source. No
   event shows learned indicators, and the repeat check at the end gave the same results. But we
   cannot rule out all effects.
3. **Full request context.** open-appsec reads the full raw request with its own parser (URL,
   all headers, body) and uses request-level scores. Our model sees the fields of our splitter,
   one value at a time, and options A and B ignore some headers. Also, the replay changed some
   framing headers, and NGINX rejected 1.8% of the requests (most of them path traversal), so
   these attacks are not in either result.
4. **Basic model only.** We tested the free "Simple model". The advanced model needs an account
   on the open-appsec portal, and open-appsec says that it is more accurate. Only the
   web-attack engine was on: no IPS, Snort or other engines.
5. **Thresholds.** open-appsec has four fixed levels. Our "same false alarms" results set our
   threshold on the test set, which is optimistic for us. The results at the validation
   threshold are the fair ones.
6. **Samples.** 5,000 normal and 5,000 attack requests per set, not the full sets.
