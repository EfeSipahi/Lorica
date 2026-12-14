# Lorica — flow + HTTP fusion for intrusion detection

A two-model detector for CIC-IDS2017: five network-flow classifiers trained on
CSE-CIC-IDS2018 and an HTTP request-value model (`baseline-v6`), fused into one
per-flow decision.

The flow side runs on all flows of a day. The HTTP side runs on the requests that
belong to each flow. A flow without HTTP keeps its flow decision and contributes
no text evidence.

## Headline

Full-day CIC-IDS2017, corrected labels, flow decisions at the model's raw 0.5
boundary, no threshold fitted on 2017.

| Attack | Result |
|---|---|
| DDoS | **99.98%** recall (95,123 / 95,144) |
| DoS | **63.1%** recall, F1 0.754 |
| SSH brute force | **96.7%** |
| FTP brute force | 0.1% (data-limited) |
| Portscan | **89.8%** (Thursday), **99.2%** (Friday) |
| Botnet | **76.4%** |
| Infiltration | 77.8% |
| Web attacks, successful | **97.1%** |
| Web attacks, attempted | 3.8% |
| HTTP text FPR | 0.04–0.07% |

Unless stated otherwise, numbers are the raw 0.5 baseline. The two web rows use the
fused OR because the text branch is the web detector.

The system's union false-alarm rate is **2.3–2.8%** on every day at the raw 0.5
baseline. That is the main open problem: each specialist is applied to all
traffic instead of being routed by protocol/port. The tuned operating point
(infiltration 0.997 plus DDoS/DoS/botnet aggregation) lowers it to **1.21–1.80%**
(flow; **1.25–1.86%** fused); see
[False-positive operating point](#false-positive-operating-point).

## Presentation

The current deck is `sunum/yigit_sunum_v5.pptx` (19 slides), with a PDF export at
`sunum/yigit_sunum_v5.pdf`. It covers only two topics: the five attack-type
specialists and the flow + HTTP fusion experiment. The Turkish prose keeps
technical terms in English (`flow`, `threshold`, `recall`, `aggregation`,
`operating point`).

The design is an editorial paper layout: warm paper background, Georgia display
type, Calibri body, thin rules and asymmetric columns. The deck is rebuilt from
source:

```powershell
python scripts/plot_fpr_paper.py
python scripts/build_yigit_sunum_v5.py
```

Earlier drafts (`v2`–`v4`) are retained for comparison.

## Pipeline

```text
CIC-IDS2017 CSV ──> 77 features ──> five flow classifiers ──> flow score
PCAP ──> Zeek HTTP ──> baseline-v6 ──> request score
flow score + request score ──> fused decision
```

Flow features come from the corrected distrinet CSV rows. The PCAP is used only
to extract HTTP requests with Zeek. This is not yet a packet-to-alert pipeline:
that would require running CICFlowMeter on the capture.

## Components

| Piece | Path | Role |
|---|---|---|
| Flow scorer | `src/flowclassifier/predict.py` | loads a saved flow artifact and scores a 77-feature row |
| Text adapter | `src/fusion/text_scorer.py` | adapts the `baseline-v6` `(location, name, value)` model to a request score |
| Fusion | `src/fusion/fusion_scorer.py` | noisy-OR fusion and the per-event contract |
| CIC builder | `src/fusion/cic2017.py` | joins Zeek HTTP to labelled CSV flows |
| Evaluation | `scripts/run_fusion_eval.py` | scores a day, applies thresholds, writes metrics |

### Event contract

```json
{
  "flow_id": "192.168.10.15-131.253.61.98-49439-80-6",
  "timestamp": "2017-07-06T12:01:18.525771",
  "flow_attack_probability": 0.93,
  "flow_label": 1,
  "flow_threshold": 0.5,
  "flow_model_version": "ddos-dtree-dedup-pos1374",
  "text_score": 2.14,
  "text_attack_probability": null,
  "text_label": 1,
  "text_threshold": 1.2164,
  "text_model_version": "baseline-v6",
  "fused_attack_probability": 0.94,
  "fused_label": 1
}
```

`text_attack_probability` is null because no `baseline-v6` validation-score file
is available; the text decision uses the margin threshold. The reported fusion
rule is OR-of-alarms, so this does not affect the headline.

### Fusion rule

A flow's text score is the maximum over its HTTP requests. The fused probability
is noisy-OR:

```text
p_fused = 1 - (1 - p_flow) * (1 - p_text)
```

With several flow artifacts, `p_flow` is the maximum across artifacts and the
flow alarm is the union of the individual alarms. The reported decision is the
union of the flow alarm and the text margin alarm. Noisy-OR is reported as a
secondary arm because text probabilities are not calibrated on the target.

## Data

Source: the corrected distrinet CIC-IDS2017 release (Engelen et al., WTMC 2021),
built with the fixed CICFlowMeter.

| Day | Date | Flows | Attacks | Flows with HTTP |
|---|---|---:|---:|---:|
| Monday | 2017-07-03 | 350,405 | 0 | 25,265 |
| Tuesday | 2017-07-04 | 296,842 | 6,972 | 0 |
| Wednesday | 2017-07-05 | 459,363 | 177,067 | 0 |
| Thursday | 2017-07-06 | 259,882 | 6,875 | 21,435 |
| Friday | 2017-07-07 | 346,315 | 98,635 | 67,696 |

Every day is evaluated on **all flows** from its corrected CSV. Monday, Thursday
and Friday attach the HTTP requests where they exist; flows without HTTP get
text 0.

### Attack content

| Day | Attack classes | Attacks |
|---|---|---:|
| Monday | none (benign only) | 0 |
| Tuesday | FTP-Patator 3,972; SSH-Patator 2,961; attempted 39 | 6,972 |
| Wednesday | Hulk 158,449; GoldenEye 7,567; Slowloris 3,592; Slowhttptest 1,730; attempted 5,718; Heartbleed 11 | 177,067 |
| Thursday | Infiltration - Portscan 4,738; web brute force 73; XSS 18; SQL injection 13; web attempted 1,952; infiltration 36; infiltration attempted 45 | 6,875 |
| Friday | DDoS 95,144; Portscan 1,572; Botnet 736; Botnet attempted 1,183 | 98,635 |

Two different brute-force classes exist. Tuesday is FTP/SSH-Patator, a
network-protocol attack with no HTTP requests. Thursday's "Web Attack - Brute
Force" is HTTP form brute force and is visible to the text model.

## Models

| Type | Artifact | Positives | Negatives | Stored threshold |
|---|---|---:|---:|---:|
| DDoS | `ddos-dtree-dedup-pos1374` | 1,374 | 4,122 | 0.9991 |
| DoS | `dos-histgb-dedup-pos1840` | 1,840 | 5,520 | 0.6667 |
| Brute force | `brute_force-gb-dedup-pos942` | 942 | 2,826 | 1.0000 |
| Botnet | `botnet-histgb-dedup-pos1431` | 1,431 | 4,293 | 0.5000 |
| Infiltration | `infiltration-histgb-dedup-pos147` | 147 | 441 | 0.3279 |

Artifacts live in `runs/20261212-integration-scorers/`. They were trained on the
deduplicated 2018 source with a fixed 1:3 positive:negative ratio. The stored
thresholds are the 2018 validation best-F1 values; they are shown for reference.
The reported evaluation uses the raw model probability at 0.5.

Text: `baseline-v6`, header option C, alarm when `margin > 1.2164`. A request
score is the highest field score. The bundle is an SGD linear model.

## Protocol

- Flow decisions use the raw `predict_proba` at **0.5**, the classifier's default
  boundary. No flow threshold is fitted on 2017.
- Text decisions use `baseline-v6`'s own margin threshold, also not fitted on 2017.
- Metrics are computed at flow level over all flows of the day. `FPR` is over
  benign flows only.
- AUC is reported against the day's full attack mix, so a specialist's
  cross-type AUC is not a measure of its own class.
- Monday has no attacks, so only FPR is meaningful there.

### What "zero-shot" does and does not mean here

Thresholds are not tuned on 2017. **Model selection was**: each specialist was
chosen from the 2017 volume sweep by its 2017 score. The reported numbers are
therefore an upper bound for this model family on CIC-IDS2017, not a blind
generalisation estimate.

## Results (raw 0.5 baseline)

| Day | Flow recall / FPR | Flow F1 | Text recall / FPR | Fused OR recall / FPR | Fused F1 |
|---|---:|---:|---:|---:|---:|
| Monday | 0.000 / 2.31% | 0.000 | 0.000 / 0.04% | 0.000 / 2.35% | 0.000 |
| Tuesday | 0.416 / 2.27% | 0.352 | — | 0.416 / 2.27% | 0.352 |
| Wednesday | 0.631 / 2.72% | 0.754 | — | 0.631 / 2.72% | 0.754 |
| Thursday | 0.635 / 2.80% | 0.476 | 0.021 / 0.06% | **0.654 / 2.86%** | **0.483** |
| Friday | **0.996 / 2.55%** | **0.967** | 0.000 / 0.07% | **0.996 / 2.62%** | 0.966 |

Flow is the five-model union at raw 0.5; text is the `baseline-v6` margin; fused
is OR-of-alarms. Tuesday/Wednesday have no HTTP, so text does not apply and fused
equals flow.

### Per attack type (raw 0.5 baseline)

| Day | Arm | Label | Flows | Detected | Recall |
|---|---|---|---:|---:|---:|
| Tuesday | Flow union | SSH-Patator | 2,961 | 2,862 | 96.7% |
| Tuesday | Flow union | FTP-Patator | 3,972 | 5 | 0.1% |
| Wednesday | Flow union | DoS Slowloris | 3,592 | 3,372 | 93.9% |
| Wednesday | Flow union | DoS GoldenEye | 7,567 | 6,826 | 90.2% |
| Wednesday | Flow union | DoS Slowhttptest | 1,730 | 1,525 | 88.2% |
| Wednesday | Flow union | DoS Hulk | 158,449 | 97,489 | 61.5% |
| Thursday | Flow union | Infiltration - Portscan | 4,738 | 4,255 | 89.8% |
| Thursday | Flow union | Infiltration | 36 | 28 | 77.8% |
| Thursday | Fused OR | Web, successful | 104 | 101 | **97.1%** |
| Thursday | Fused OR | Web, attempted | 1,952 | 74 | **3.8%** |
| Friday | Flow union | DDoS | 95,144 | 95,123 | 99.98% |
| Friday | Flow union | Portscan | 1,572 | 1,560 | 99.2% |
| Friday | Flow union | Botnet | 736 | 562 | 76.4% |

The flow union catches 9 of 104 successful web attacks (8.7%); the fused OR
raises that to 101 (97.1%). At the final operating point, successful web stays at
97.1% and attempted web falls to 2.0%; Slowloris and botnet fall to 38.6% and
2.2%, as the operating-point section shows.

Thursday's overall 65% is composition, not a web-detection failure. The
attempted web attacks are 28% of the day's attacks and 79% of all misses. They
are incomplete requests that rarely carry a usable malicious value. Successful
web attacks are detected at 97.1%.

### False-positive operating point

![FPR and recall by operating configuration](sunum/fpr-operating-point-paper.png)

The baseline uses 0.5 for every specialist. Raising only the infiltration
threshold to 0.997 (its source-derived 1% FPR threshold) and requiring at least
three alarms from the same source in a 60-second window for **DDoS, DoS and
botnet** lowers the fused FPR from 2.35–2.86% to 1.25–1.86%. Friday fused recall
stays at 99.0% and Thursday is 60.7%. On the flow branch, Monday FPR falls from
2.31% to 1.21% and Friday recall stays at 99.0%; the chart shows that branch.

Final operating point (infiltration 0.997 + DDoS/DoS/botnet aggregation):

| Day | Flow recall / FPR | Fusion recall / FPR | Fusion F1 |
|---|---:|---:|---:|
| Monday | 0.000 / 1.21% | 0.000 / 1.25% | 0.000 |
| Tuesday | 0.414 / 1.38% | 0.414 / 1.38% | 0.416 |
| Wednesday | 0.607 / 1.34% | 0.607 / 1.34% | 0.745 |
| Thursday | 0.587 / 1.80% | 0.607 / 1.86% | 0.530 |
| Friday | 0.990 / 1.52% | 0.990 / 1.58% | 0.976 |

Flow is the five-model union; fusion is OR-of-alarms. FPR is over benign flows
only. Tuesday and Wednesday have no HTTP, so fusion equals the flow decision.

### Per attack type (final operating point)

![Per-class detection at the final operating point](reports/fusion/table-5-7-per-class-detection.png)

These are the per-class results from the report's Table 5.7. Web rows include
the fused HTTP branch.

| Day | Class | Flows | Recall |
|---|---|---:|---:|
| Tuesday | SSH-Patator | 2,961 | 96.7% |
| Tuesday | FTP-Patator | 3,972 | 0.0% |
| Wednesday | DoS Hulk | 158,449 | 61.5% |
| Wednesday | DoS GoldenEye | 7,567 | 90.1% |
| Wednesday | DoS Slowloris | 3,592 | 38.6% |
| Wednesday | DoS Slowhttptest | 1,730 | 53.4% |
| Thursday | Infiltration - Portscan | 4,738 | 83.9% |
| Thursday | Infiltration | 36 | 41.7% |
| Thursday | Web brute force | 73 | 98.6% |
| Thursday | XSS | 18 | 100.0% |
| Thursday | SQL injection | 13 | 84.6% |
| Friday | DDoS | 95,144 | 99.98% |
| Friday | Portscan | 1,572 | 96.4% |
| Friday | Botnet | 736 | 2.2% |
| Friday | Botnet - Attempted | 1,183 | 85.7% |

The cost is concentrated in sparse attacks: Slowloris 93.9% → 38.6%,
Slowhttptest 88.2% → 53.4%, Friday portscan 99.2% → 96.4% (Thursday 89.8% →
83.9%), botnet 76.4% → 2.2%, pure infiltration 77.8% → 41.7%, and attempted web
3.8% → 2.0%. The remaining FPR stays the main open problem, and routing by
protocol/port is the next step.

## Findings

1. **Raw 0.5 restores the broken classes.** Dropping the 2018 isotonic calibrator
   and using the classifier's own boundary lifts DoS from 13.6% to 63.1% and SSH
   brute from 0% to 96.7%, without touching 2017.
2. **Full-day evaluation restores botnet and portscan.** Botnet is 76.4% and
   portscan 89.8–99.2% once all flows are included. The earlier zeros came from
   the HTTP-carrying subset, not from the models.
3. **DDoS transfers essentially perfectly:** 99.98%.
4. **Text is the web detector.** Successful web attacks are caught at 97.1%
   overall; in the fused per-type view, 98.6% of brute force, 100% of XSS and
   84.6% of SQL injection.
5. **The union FPR is the main limitation:** 2.3–2.8% at the raw 0.5 baseline,
   and 1.21–1.80% after infiltration 0.997 and DDoS/DoS/botnet aggregation. Routing by
   protocol/port is the obvious next step.

## Quick start

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# baseline-v6 weights are not tracked on this branch. The model branch is still
# named origin/EFE for historical reasons; restore the weights from it.
git restore --source=origin/EFE --worktree -- data/processed/model/baseline-v6/model.joblib
```

## Reproduce

```powershell
# Paired day with HTTP (example: Thursday)
python scripts/build_cic2017_fusion.py `
  --pcap data/raw/cic-ids-2017/Thursday-WorkingHours.pcap `
  --csv data/raw/cic-ids-2017/Infiltration-Webattacks-Thursday.csv `
  --day 2017-07-06 --out data/processed/fusion/cic-ids-2017-thursday

# Full-day flows, with request ids attached from the paired day
python scripts/build_cic2017_flows_only.py `
  --source-file Infiltration-Webattacks-Thursday.csv --day 2017-07-06 `
  --paired-dir data/processed/fusion/cic-ids-2017-thursday `
  --out data/processed/fusion/cic-ids-2017-thursday-full

# Full-day flow-only (example: Wednesday)
python scripts/build_cic2017_flows_only.py `
  --source-file DoS-Wednesday.csv --day 2017-07-05 `
  --out data/processed/fusion/cic-ids-2017-wednesday

# Score a day (raw scores at 0.5)
python scripts/run_fusion_eval.py `
  --pair-dir data/processed/fusion/cic-ids-2017-thursday-full `
  --score-space raw --raw-threshold 0.5 `
  --flow-model `
    runs/20261212-integration-scorers/ddos-dtree-dedup-pos1374/model.joblib `
    runs/20261212-integration-scorers/dos-histgb-dedup-pos1840/model.joblib `
    runs/20261212-integration-scorers/brute_force-gb-dedup-pos942/model.joblib `
    runs/20261212-integration-scorers/botnet-histgb-dedup-pos1431/model.joblib `
    runs/20261212-integration-scorers/infiltration-histgb-dedup-pos147/model.joblib `
  --text-model data/processed/model/baseline-v6/model.joblib `
  --calib-self-folds 5 `
  --out reports/fusion/cic-ids-2017-thursday-full-raw05
```

Tests:

```powershell
python -m pytest tests/test_fusion.py tests/test_predict.py -q
```

## Repository layout

```text
configs/fusion.yaml                  fusion settings
src/flowclassifier/predict.py        FlowScorer and chunked CSV scoring
src/fusion/text_scorer.py            baseline-v6 HTTP value model adapter
src/fusion/fusion_scorer.py          noisy-OR fusion and event contract
src/fusion/cic2017.py                PCAP + CSV -> paired flow/request records
src/fusion/cicflowmeter.py           optional CICFlowMeter runner for new PCAPs
scripts/build_cic2017_fusion.py      build a paired flow + HTTP day
scripts/build_cic2017_flows_only.py  build a full-day flow set, optionally attaching requests
scripts/run_fusion_eval.py           evaluate flow, text and fusion on one day
scripts/refit_thresholds_raw.py      source-side raw-threshold diagnostic
scripts/run_transfer_volume_sweep.py fit and save the flow specialists
scripts/build_yigit_sunum_v5.py      build the current 19-slide presentation
scripts/plot_fpr_paper.py            paper-style FPR figure for the deck
reports/fusion/                      evaluation outputs and reports
sunum/yigit_sunum_v5.pptx            current presentation (19 slides)
sunum/yigit_sunum_v5.pdf             PDF export of the current presentation
runs/20261212-integration-scorers/   saved flow artifacts
tests/test_fusion.py                 fusion and text adapter tests
tests/test_predict.py                FlowScorer tests
```

## Threats to validity

- **Model selection used 2017.** Each specialist was chosen because it scored
  best on the target in the volume sweep. The results are an upper bound, not a
  blind generalisation estimate.
- **Union FPR is 2.3–2.8% at raw 0.5, and 1.21–1.80% after infiltration 0.997
  plus DDoS/DoS/botnet aggregation.** Every specialist sees all traffic, so cross-type false
  alarms accumulate.
- **Flow features come from the CSV, not from the PCAP.** The HTTP side is
  packet-derived; the flow side is dataset-derived.
- **Text probabilities are not calibrated on `baseline-v6`'s validation
  distribution.** Its `val-scores.jsonl.gz` is unavailable, so the headline uses
  the native margin and OR-of-alarms.
- **Attempted web attacks dominate Thursday's misses** (1,878 of 2,377). They are
  incomplete requests, often without a usable payload.
- **FTP brute force is data-limited.** The 2018 source does not teach it.
- **Labels are the corrected distrinet release**, not the original noisy
  CIC-IDS2017; comparisons to results on the original labels are approximate.
- **One capture per attack type**, so there is no day-to-day variance estimate.

## References

- G. Engelen, V. Rimmer, W. Joosen. "Troubleshooting an Intrusion Detection
  Dataset: the CICIDS2017 Case Study." IEEE Security and Privacy Workshops
  (WTMC), 2021.
