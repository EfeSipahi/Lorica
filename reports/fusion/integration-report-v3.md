# Flow + HTTP fusion: full-day CIC-IDS2017 evaluation

**Protocol:** zero-shot. Flow decisions use the model's raw probability at 0.5;
text uses `baseline-v6`'s own margin threshold. No 2017 tuning.

This supersedes `integration-report-v2.md`, which evaluated Monday/Thursday/
Friday on the HTTP-carrying subset only. Here every day is evaluated on all
flows from its corrected CSV, with HTTP requests attached where they exist.

## Data

| Day | Date | Flows | Attacks | Flows with HTTP |
|---|---|---:|---:|---:|
| Monday | 2017-07-03 | 350,405 | 0 | 25,265 |
| Tuesday | 2017-07-04 | 296,842 | 6,972 | 0 |
| Wednesday | 2017-07-05 | 459,363 | 177,067 | 0 |
| Thursday | 2017-07-06 | 259,882 | 6,875 | 21,435 |
| Friday | 2017-07-07 | 346,315 | 98,635 | 67,696 |

Source: corrected distrinet CIC-IDS2017 (Engelen et al., WTMC 2021). Flow
features are the CSV rows; the PCAPs supplied only HTTP requests. Request IDs
were attached by exact `(flow_id, timestamp)` match.

## Method

- Five flow artifacts trained on the deduplicated 2018 source with a fixed 1:3
  positive:negative ratio.
- Flow score: raw `predict_proba`, threshold 0.5. The isotonic calibrators and
  the stored 2018 thresholds are **not** used in the reported numbers.
- Ensemble: `p_flow = max(p_i)`; alarm = union of the five alarms.
- Text: `baseline-v6`, header option C, margin > 1.2164; a flow's text score is the
  maximum over its requests.
- Fusion: OR-of-alarms. Flows without HTTP contribute text 0.

## Results

| Day | Flow recall / FPR | Flow F1 | Text recall / FPR | Fused OR recall / FPR | Fused OR F1 |
|---|---:|---:|---:|---:|---:|
| Monday | 0.000 / 2.31% | 0.000 | 0.000 / 0.04% | 0.000 / 2.35% | 0.000 |
| Tuesday | 0.416 / 2.27% | 0.352 | — | — | — |
| Wednesday | 0.631 / 2.72% | 0.754 | — | — | — |
| Thursday | 0.635 / 2.80% | 0.476 | 0.021 / 0.06% | **0.654 / 2.86%** | **0.483** |
| Friday | **0.996 / 2.55%** | **0.967** | 0.000 / 0.07% | **0.996 / 2.62%** | 0.966 |

## Where the detections come from

Tuesday flow union:

| Label | Flows | Alarms | Recall |
|---|---:|---:|---:|
| SSH-Patator | 2,961 | 2,862 | 96.7% |
| SSH-Patator - Attempted | 27 | 19 | 70.4% |
| FTP-Patator | 3,972 | 5 | 0.1% |
| FTP-Patator - Attempted | 12 | 11 | 91.7% |

Wednesday flow union:

| Label | Flows | Alarms | Recall |
|---|---:|---:|---:|
| DoS Slowloris | 3,592 | 3,372 | 93.9% |
| DoS GoldenEye | 7,567 | 6,826 | 90.2% |
| DoS Slowhttptest | 1,730 | 1,525 | 88.2% |
| DoS Hulk | 158,449 | 97,489 | 61.5% |
| DoS Slowloris - Attempted | 1,705 | 1,697 | 99.5% |
| DoS Slowhttptest - Attempted | 3,361 | 568 | 16.9% |
| DoS Hulk - Attempted | 575 | 148 | 25.7% |

Thursday flow union:

| Label | Flows | Alarms | Recall |
|---|---:|---:|---:|
| Infiltration - Portscan | 4,738 | 4,255 | 89.8% |
| Infiltration | 36 | 28 | 77.8% |
| Infiltration - Attempted | 45 | 40 | 88.9% |
| Web attacks | 2,056 | 43 | 2.1% |

Thursday fused OR adds the web attacks: brute force 98.6%, XSS 100%, SQL
injection 84.6%.

Friday flow union:

| Label | Flows | Alarms | Recall |
|---|---:|---:|---:|
| DDoS | 95,144 | 95,123 | 99.98% |
| Portscan | 1,572 | 1,560 | 99.2% |
| Botnet | 736 | 562 | 76.4% |
| Botnet - Attempted | 1,183 | 1,022 | 86.4% |

## Findings

1. **Removing the calibrator and using 0.5 is the decisive change.** It restores
   DoS (63.1%) and SSH brute force (41.6%) without touching 2017.
2. **Full-day evaluation restores botnet and portscan.** Botnet is 76.4% and
   portscan 89.8–99.2%; on the HTTP subset they were near zero. The earlier
   zeros were a population effect.
3. **DDoS remains essentially perfect:** 99.98%.
4. **Text is the web detector:** 98.6% brute force, 100% XSS, 84.6% SQL
   injection in the fused view, at 0.06% text FPR.
5. **The union FPR is the main limitation:** 2.3–2.8% on every day, because each
   specialist is applied to all traffic. Routing by protocol/port is the obvious
   next step.
6. **FTP brute force is still 0%.** The 2018 source does not teach it.

## Caveats

- 0.5 is the classifier default, not a tuned value; no 2017 data was used.
- The text calibration fitted on 2017 days is used only for the noisy-OR
  probability arm, which is not the headline. The OR-of-alarms view is reported.
- The HTTP-subset results in v2 are retained for comparison but are not the
  deployment population.
- Flow features come from the corrected CSV, not from re-extracting the PCAPs.

## Artifacts

- Reports: `reports/fusion/cic-ids-2017-{monday-full,tuesday,wednesday,thursday-full,friday-full}-raw05/`
- Models: `runs/20261212-integration-scorers/`
- Raw-threshold diagnostic: `reports/fusion/thresholds-raw-2018.json`
