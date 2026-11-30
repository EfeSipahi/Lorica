"""Evaluate the baseline model: validation, swap gap, length check, CSIC, ECML and test split.

Main metric everywhere: detection rate at 1% request-level false alarms, with the threshold
set on that set's own normal requests. For CSIC, ECML and the test split the threshold
chosen on validation is also applied, to show how far the false-alarm rate moves on new
traffic.

- Validation (from models/baseline/val_scores.jsonl.gz): detection per attack type and
  location; swap gap (false alarms on swap requests minus untouched normal requests, per
  location and swap pool; fails above 2 points); length check (how often injected values of
  each length bucket score above the threshold).
- CSIC 2010: request level, all three files; normals from both normal files.
- ECML/PKDD 2007: request level per attack type and in/out of context, plus value level
  from the attack spans; attacks with no scored value at their span are counted.
- Injected test split: same report as validation. Run this once per model.

Output: data/processed/evaluation/baseline/scores.jsonl.gz (set, sample_id, label, score)
and manifest.json with every metric.

Usage: python scripts/evaluate.py
"""

import argparse
import collections
import math
import os
import pickle
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Output, read_jsonl  # noqa: E402
from features import (RequestScorer, detection, false_alarms, request_score,  # noqa: E402
                      threshold_at)

NAME = 'evaluation/baseline'
FPR = 0.01
SWAP_GAP_LIMIT = 0.02
LENGTH_BUCKETS = ((0, 16), (16, 64), (64, 256), (256, 10 ** 9))


def r4(x):
    return None if x is None else round(x, 4)


def auc(labels, scores):
    from sklearn.metrics import roc_auc_score
    pairs = [(l, s if math.isfinite(s) else -1e9) for l, s in zip(labels, scores)]
    if len({l for l, _ in pairs}) < 2:
        return None
    return r4(roc_auc_score([l for l, _ in pairs], [s for _, s in pairs]))


def by_group(rows, key, threshold, score='score'):
    groups = collections.defaultdict(list)
    for r in rows:
        groups[r[key]].append(r[score])
    return {str(k): dict(n=len(v), rate=r4(detection(v, threshold)))
            for k, v in sorted(groups.items(), key=lambda kv: str(kv[0]))}


def length_bucket(n):
    for lo, hi in LENGTH_BUCKETS:
        if lo <= n < hi:
            return f'{lo}-{hi - 1}' if hi < 10 ** 9 else f'{lo}+'
    return '?'


def injected_report(rows, threshold=None):
    """Metrics for an injected split. threshold None: set on its own normal requests."""
    normal = [r['score'] for r in rows if r['kind'] == 'normal']
    attacks = [r for r in rows if r['kind'] == 'attack']
    swaps = [r for r in rows if r['kind'] == 'swap']
    own = threshold_at(normal, FPR)
    used = own if threshold is None else threshold
    normal_fpr = false_alarms(normal, used)
    swap_fpr = false_alarms([r['score'] for r in swaps], used)
    for r in attacks + swaps:
        r['length_bucket'] = length_bucket(r['injected_length'])
    report = dict(
        threshold=used, requests=dict(normal=len(normal), attack=len(attacks), swap=len(swaps)),
        detection=r4(detection([r['score'] for r in attacks], used)),
        false_alarms=r4(normal_fpr),
        roc_auc=auc([1] * len(attacks) + [0] * len(normal),
                    [r['score'] for r in attacks] + normal),
        per_attack_type=by_group(attacks, 'attack_type', used),
        per_location=by_group(attacks, 'location', used),
        swap=dict(false_alarms=r4(swap_fpr),
                  gap=r4(swap_fpr - normal_fpr) if swaps else None,
                  passed=(swap_fpr - normal_fpr) <= SWAP_GAP_LIMIT if swaps else None,
                  per_location=by_group(swaps, 'location', used),
                  per_pool=by_group(swaps, 'pool', used)),
        length_check=dict(
            attack_value_above=by_group(attacks, 'length_bucket', used, 'injected_score'),
            swap_value_above=by_group(swaps, 'length_bucket', used, 'injected_score')),
        false_alarm_top_locations=dict(collections.Counter(
            r['top_location'] for r in rows if r['kind'] == 'normal' and r['score'] > used)))
    if threshold is not None:
        report['own_threshold'] = dict(threshold=own, detection=r4(detection(
            [r['score'] for r in attacks], own)))
    return report


def injected_rows(scorer, path):
    rows = []
    for request, values, scores in scorer.score_requests(read_jsonl(path)):
        info = (request.get('meta') or {}).get('injection')
        top = max(range(len(values)), key=lambda i: scores[i][0]) if values else None
        rows.append(dict(sample_id=request['sample_id'], label=request['label'],
                         kind=info['kind'] if info else 'normal',
                         score=request_score(scores),
                         injected_score=scores[info['value_index']][0] if info else None,
                         injected_length=info['value_length'] if info else None,
                         location=info['location'] if info else None,
                         pool=info.get('pool') if info else None,
                         attack_type=(request.get('attack_types') or [None])[0],
                         top_location=values[top]['location'] if values else None))
    return rows


def overlaps(span, attack_spans):
    if not span:
        return False
    part, start, end = span
    return any(p == part and start < e and s < end for p, s, e in attack_spans)


def request_report(normal, attacks, val_threshold):
    own = threshold_at(normal, FPR)
    return dict(
        requests=dict(normal=len(normal), attack=len(attacks)),
        threshold=own, detection=r4(detection(attacks, own)),
        roc_auc=auc([1] * len(attacks) + [0] * len(normal), attacks + normal),
        with_val_threshold=dict(threshold=val_threshold,
                                false_alarms=r4(false_alarms(normal, val_threshold)),
                                detection=r4(detection(attacks, val_threshold))))


def csic(scorer, path, val_threshold, out):
    rows = []
    for request, values, scores in scorer.score_requests(read_jsonl(path)):
        top = max(range(len(values)), key=lambda i: scores[i][0]) if values else None
        rows.append((request['label'], request_score(scores),
                     values[top]['location'] if values else None))
        out.write(dict(set='csic-2010', sample_id=request['sample_id'], label=request['label'],
                       score=rows[-1][1]))
    normal = [s for l, s, _ in rows if l == 0]
    report = request_report(normal, [s for l, s, _ in rows if l == 1], val_threshold)
    report['false_alarm_top_locations'] = dict(collections.Counter(
        loc for l, s, loc in rows if l == 0 and s > report['threshold']))
    return report


def ecml(scorer, path, val_threshold, out):
    rows, value_labels, value_scores = [], [], []
    located = collections.Counter()
    for request, values, scores in scorer.score_requests(read_jsonl(path)):
        spans = (request.get('meta') or {}).get('attack_spans') or []
        labels = [int(overlaps(v['span'], spans)) for v in values]
        value_labels.extend(labels)
        value_scores.extend(s[0] for s in scores)
        score = request_score(scores)
        meta = request.get('meta') or {}
        rows.append(dict(label=request['label'], score=score,
                         attack_type=(request.get('attack_types') or ['normal'])[0],
                         in_context=meta.get('in_context'),
                         scored_span=any(labels), labels=labels,
                         top=max(range(len(values)), key=lambda i: scores[i][0])
                         if values else None))
        out.write(dict(set='ecml-pkdd-2007', sample_id=request['sample_id'],
                       label=request['label'], score=score))
    normal = [r['score'] for r in rows if r['label'] == 0]
    attacks = [r for r in rows if r['label'] == 1]
    report = request_report(normal, [r['score'] for r in attacks], val_threshold)
    used = report['threshold']
    report['per_attack_type'] = by_group(attacks, 'attack_type', used)
    report['in_context'] = by_group(attacks, 'in_context', used)
    report['attack_span_scored'] = by_group(attacks, 'scored_span', used)
    for r in attacks:
        if r['score'] > used and r['scored_span']:
            located['top_value_is_attack' if r['labels'][r['top']] else 'top_value_other'] += 1
    report['detected_with_scored_span'] = dict(located)
    report['value_level'] = dict(values=len(value_labels), attack_values=sum(value_labels),
                                 roc_auc=auc(value_labels, value_scores))
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--root', default='data/processed')
    parser.add_argument('--model', default='models/baseline')
    parser.add_argument('--skip-test', action='store_true', help='leave out the test split')
    args = parser.parse_args(argv)
    start = time.time()
    model_dir = os.path.join(args.root, args.model)
    with open(os.path.join(model_dir, 'model.pkl'), 'rb') as f:
        saved = pickle.load(f)
    scorer = RequestScorer([saved['model']])
    val_path = os.path.join(model_dir, 'val_scores.jsonl.gz')
    csic_path = os.path.join(args.root, 'csic-2010', 'requests.jsonl.gz')
    ecml_path = os.path.join(args.root, 'ecml-pkdd-2007', 'requests.jsonl.gz')
    test_path = os.path.join(args.root, 'injected', 'test', 'requests.jsonl.gz')
    inputs = [os.path.join(model_dir, 'model.pkl'), val_path, csic_path, ecml_path]
    if not args.skip_test:
        inputs.append(test_path)
    notes = [f'main metric: detection at {FPR:.0%} request-level false alarms, threshold set '
             'on each set\'s own normal requests',
             f'swap gap fails above {SWAP_GAP_LIMIT:.0%}', f'model alpha {saved["alpha"]}']
    with Output(NAME, 'scores.jsonl.gz', __file__, inputs, args.root, notes) as out:
        val_rows = list(read_jsonl(val_path))
        out.read(len(val_rows))
        validation = injected_report(val_rows)
        val_threshold = validation['threshold']
        print('validation done', flush=True)
        report = dict(validation=validation)
        report['csic_2010'] = csic(scorer, csic_path, val_threshold, out)
        print(f'csic done, {time.time() - start:.0f} s', flush=True)
        report['ecml_pkdd_2007'] = ecml(scorer, ecml_path, val_threshold, out)
        print(f'ecml done, {time.time() - start:.0f} s', flush=True)
        if not args.skip_test:
            test_rows = injected_rows(scorer, test_path)
            for r in test_rows:
                out.write(dict(set='injected-test', sample_id=r['sample_id'], label=r['label'],
                               score=r['score']))
            report['injected_test'] = injected_report(test_rows, val_threshold)
            print(f'test done, {time.time() - start:.0f} s', flush=True)
        report['seconds'] = round(time.time() - start)
        out.extra = report
    summary = {k: dict(detection=v.get('detection'), roc_auc=v.get('roc_auc'))
               for k, v in report.items() if isinstance(v, dict)}
    summary['swap_gap'] = validation['swap']['gap']
    import json
    print(json.dumps(summary, indent=1))


if __name__ == '__main__':
    main()
