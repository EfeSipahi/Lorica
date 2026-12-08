"""Evaluate the baseline model: validation, swap gap, length check, CSIC, ECML and test split.

Main metric everywhere: detection rate at 1% request-level false alarms, with the threshold
set on that set's own normal requests. For CSIC, ECML and the test split the threshold
chosen on validation is also applied, to show how far the false-alarm rate moves on new
traffic.

- Validation (from models/baseline/val_scores.jsonl.gz): detection per attack type and
  location; swap gap (false alarms on swap requests minus untouched normal requests, per
  location and swap pool; fails above 2 points); length check (how often injected values of
  each length bucket score above the threshold).
- CSIC 2010: request level, all three files; normals from both normal files. Also on the
  injection-like attacks only (a scored value holds quote, <>, ;, (), |, `, $, {}, \\, ../,
  --, /*, # or a control character), and on the two test files only (for comparison with a
  model trained on normalTrafficTraining).
- ECML/PKDD 2007: request level per attack type and in/out of context, plus value level
  from the attack spans; attacks with no scored value at their span are counted.
- ModSec-WP: request level after removing duplicate requests (main) and in full; per
  scenario; brute-force logins reported on their own and left out of the main number.
- SR-BH 2020: request level with the original labels (per CAPEC class) and with X-WAD labels.
- ATRDF: request level per Attack_Tag (labeled train files only).
- 30-day ModSecurity logs: attacks only (no normal traffic), so detection at the validation
  threshold, split by file probing vs the rest and by attack type, plus per-value agreement
  with the variables CRS flagged.
- Injected test split: same report as validation. Run this once per model.

Sets whose converted file is missing are skipped and listed in the manifest.

The model can be a linear one (train_baseline.py) or a phase 6 boosted one (train_boost.py,
model.pkl kind boost, scored on hand_features.BoostFeaturizer). Injected splits also report
detection at 0.1% false alarms (own threshold), where validation still has room.

--min-length N leaves values shorter than N characters out of every score (they count as
-inf): a request's score is then its highest value of at least N characters. With N > 1 the
validation split is scored again with the same rule, so the validation threshold matches.

Output: data/processed/<--name, default evaluation/baseline>/scores.jsonl.gz (set, sample_id, label, score)
and manifest.json with every metric.

Usage: python scripts/evaluate.py [--model models/baseline] [--sets csic-2010 ...]
                                  [--min-length 3]
"""

import argparse
import collections
import json
import math
import os
import pickle
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Output, read_jsonl  # noqa: E402
from features import (RequestScorer, detection, false_alarms, normalize, request_score,  # noqa: E402
                      threshold_at)

NAME = 'evaluation/baseline'
FPR = 0.01
SWAP_GAP_LIMIT = 0.02
LENGTH_BUCKETS = ((0, 16), (16, 64), (64, 256), (256, 10 ** 9))


class MinLengthScorer:
    """Wraps a RequestScorer: values shorter than min_length score -inf for every model."""

    def __init__(self, scorer, min_length):
        self.scorer, self.min_length = scorer, min_length

    def score_requests(self, requests):
        for request, values, scores in self.scorer.score_requests(requests):
            yield request, values, [
                s if len(v['value']) >= self.min_length else (float('-inf'),) * len(s)
                for v, s in zip(values, scores)]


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
        detection_at_0_1pct=r4(detection([r['score'] for r in attacks],
                                         threshold_at(normal, 0.001))),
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


SPECIAL = set('\'"<>;()|`${}\\')
MARKERS = ('../', '..\\', '--', '/*', '#')
INJECTION_LOCATIONS = ('query', 'query-bare', 'body-form', 'body-json', 'body-multipart',
                       'body-raw', 'path')


def injection_like(values):
    """True if a scored value carries characters typical of injection attacks."""
    for v in values:
        if v['location'] not in INJECTION_LOCATIONS:
            continue
        text = normalize(v['value'])[0]
        if any(c in SPECIAL for c in text) or any(m in text for m in MARKERS) \
                or any(ord(c) < 32 for c in text):
            return True
    return False


def per_key(attacks, keys, threshold):
    """Detection per key, where each attack row may carry several keys."""
    groups = collections.defaultdict(list)
    for r in attacks:
        for k in r[keys] or ['none']:
            groups[k].append(r['score'])
    return {str(k): dict(n=len(v), rate=r4(detection(v, threshold)))
            for k, v in sorted(groups.items())}


def scored_rows(scorer, path, out, set_name, extra):
    """Score every request of a set; extra(request, values, scores) adds fields per row."""
    rows = []
    for request, values, scores in scorer.score_requests(read_jsonl(path)):
        row = dict(label=request['label'], score=request_score(scores))
        row.update(extra(request, values, scores))
        rows.append(row)
        out.write(dict(set=set_name, sample_id=request['sample_id'], label=request['label'],
                       score=row['score']))
    return rows


def csic(scorer, path, val_threshold, out):
    rows = scored_rows(scorer, path, out, 'csic-2010', lambda q, v, s: dict(
        file=(q.get('meta') or {}).get('file'),
        injection=q['label'] == 1 and injection_like(v),
        top=v[max(range(len(v)), key=lambda i: s[i][0])]['location'] if v else None))
    normal = [r['score'] for r in rows if r['label'] == 0]
    attacks = [r['score'] for r in rows if r['label'] == 1]
    report = request_report(normal, attacks, val_threshold)
    report['false_alarm_top_locations'] = dict(collections.Counter(
        r['top'] for r in rows if r['label'] == 0 and r['score'] > report['threshold']))
    report['injection_like_only'] = request_report(
        normal, [r['score'] for r in rows if r['injection']], val_threshold)
    test_normal = [r['score'] for r in rows if r['file'] == 'normalTrafficTest.txt']
    report['test_files_only'] = request_report(test_normal, attacks, val_threshold)
    report['test_files_only']['injection_like_only'] = request_report(
        test_normal, [r['score'] for r in rows if r['injection']], val_threshold)
    return report


def modsec_wp(scorer, path, val_threshold, out):
    rows = scored_rows(scorer, path, out, 'modsec-wp', lambda q, v, s: dict(
        scenarios=q['meta'].get('scenarios') or [], bruteforce=q['meta'].get('bruteforce'),
        dup_key=q['meta'].get('dup_key')))
    seen, unique = set(), []
    for r in rows:
        key = (r['label'], r['dup_key'])
        if key not in seen:
            seen.add(key)
            unique.append(r)
    report = {}
    for name, group in (('deduplicated', unique), ('all_transactions', rows)):
        normal = [r['score'] for r in group if r['label'] == 0]
        attacks = [r for r in group if r['label'] == 1 and not r['bruteforce']]
        rep = request_report(normal, [r['score'] for r in attacks], val_threshold)
        rep['per_scenario'] = per_key(attacks, 'scenarios', rep['threshold'])
        rep['bruteforce'] = dict(n=sum(1 for r in group if r['bruteforce']), rate=r4(detection(
            [r['score'] for r in group if r['bruteforce']], rep['threshold'])))
        report[name] = rep
    report['threshold'] = report['deduplicated']['threshold']
    report['detection'] = report['deduplicated']['detection']
    report['roc_auc'] = report['deduplicated']['roc_auc']
    return report


def srbh(scorer, path, val_threshold, out):
    rows = scored_rows(scorer, path, out, 'sr-bh-2020', lambda q, v, s: dict(
        capec=q['meta'].get('capec') or [], xwad=q['meta'].get('xwad_label')))
    normal = [r['score'] for r in rows if r['label'] == 0]
    attacks = [r for r in rows if r['label'] == 1]
    report = request_report(normal, [r['score'] for r in attacks], val_threshold)
    report['per_capec'] = per_key(attacks, 'capec', report['threshold'])
    report['xwad'] = request_report([r['score'] for r in rows if r['xwad'] == 0],
                                    [r['score'] for r in rows if r['xwad'] == 1], val_threshold)
    return report


def atrdf(scorer, path, val_threshold, out):
    rows = scored_rows(scorer, path, out, 'atrdf', lambda q, v, s: dict(
        tags=[q['label_name']] if q['label'] == 1 else []))
    normal = [r['score'] for r in rows if r['label'] == 0]
    attacks = [r for r in rows if r['label'] == 1]
    report = request_report(normal, [r['score'] for r in attacks], val_threshold)
    report['per_attack_tag'] = per_key(attacks, 'tags', report['threshold'])
    return report


def crs_value_index(values, variable):
    """Indexes of the values a CRS variable (e.g. ARGS:id, REQUEST_HEADERS:Referer) names."""
    kind, _, name = variable.partition(':')
    if kind in ('ARGS', 'ARGS_GET', 'ARGS_POST'):
        return [i for i, v in enumerate(values) if v['name'] == name and v['location'] in
                ('query', 'body-form', 'body-json', 'body-multipart')]
    if kind == 'REQUEST_HEADERS':
        return [i for i, v in enumerate(values) if v['location'] == 'header'
                and (v['name'] or '').lower() == name.lower()]
    if kind in ('REQUEST_FILENAME', 'REQUEST_BASENAME', 'REQUEST_URI', 'REQUEST_URI_RAW'):
        return [i for i, v in enumerate(values) if v['location'] == 'path']
    if kind in ('REQUEST_BODY', 'XML'):
        return [i for i, v in enumerate(values) if v['location'] == 'body-raw']
    return []


def modsec_30day(scorer, path, val_threshold, out):
    agreement = collections.Counter()

    def extra(request, values, scores):
        for _, attack_type, variable in request['meta'].get('crs_matches') or []:
            kind = (variable or 'none').split(':')[0]
            hits = crs_value_index(values, variable) if variable else []
            if not hits:
                agreement[f'unmapped:{kind}'] += 1
                continue
            above = any(scores[i][0] > val_threshold for i in hits)
            agreement[f'{kind}:{"above" if above else "below"}'] += 1
        return dict(types=request.get('attack_types') or [],
                    probe=request['meta'].get('file_probe_only'))

    rows = scored_rows(scorer, path, out, 'modsec-30day', extra)
    report = dict(threshold=val_threshold, note='attacks only; validation threshold')
    for name, group in (('all', rows), ('file_probe_only', [r for r in rows if r['probe']]),
                        ('other_attacks', [r for r in rows if not r['probe']])):
        report[name] = dict(n=len(group), detection=r4(detection([r['score'] for r in group],
                                                                 val_threshold)))
    report['per_attack_type'] = per_key(rows, 'types', val_threshold)
    report['value_agreement'] = dict(sorted(agreement.items()))
    report['detection'] = report['other_attacks']['detection']
    return report


SETS = {
    'csic-2010': csic, 'ecml-pkdd-2007': ecml, 'modsec-wp': modsec_wp,
    'sr-bh-2020': srbh, 'atrdf': atrdf, 'modsec-30day': modsec_30day,
}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--root', default='data/processed')
    parser.add_argument('--model', default='models/baseline')
    parser.add_argument('--name', default=NAME, help='output folder under the root')
    parser.add_argument('--sets', nargs='+', choices=list(SETS), default=list(SETS))
    parser.add_argument('--skip-test', action='store_true', help='leave out the test split')
    parser.add_argument('--sets-dir', help='folder holding the sets (default: the root); '
                        'e.g. data/processed/slices/test for the test parts')
    parser.add_argument('--injected', default='injected',
                        help='injected splits folder for validation and test')
    parser.add_argument('--min-length', type=int, default=1,
                        help='leave values shorter than this out of request scores')
    args = parser.parse_args(argv)
    start = time.time()
    model_dir = os.path.join(args.root, args.model)
    with open(os.path.join(model_dir, 'model.pkl'), 'rb') as f:
        saved = pickle.load(f)
    if saved.get('kind') == 'boost':
        from hand_features import BoostFeaturizer
        scorer = RequestScorer([saved['model']], BoostFeaturizer(saved.get('linear')))
    else:
        scorer = RequestScorer([saved['model']])
    if args.min_length > 1:
        scorer = MinLengthScorer(scorer, args.min_length)
        val_path = os.path.join(args.root, args.injected, 'val', 'requests.jsonl.gz')
    else:
        val_path = os.path.join(model_dir, 'val_scores.jsonl.gz')
    test_path = os.path.join(args.root, args.injected, 'test', 'requests.jsonl.gz')
    sets_dir = args.sets_dir or args.root
    paths = {s: os.path.join(sets_dir, s, 'requests.jsonl.gz') for s in args.sets}
    missing = sorted(s for s, p in paths.items() if not os.path.exists(p))
    paths = {s: p for s, p in paths.items() if s not in missing}
    inputs = [os.path.join(model_dir, 'model.pkl'), val_path] + list(paths.values())
    if not args.skip_test:
        inputs.append(test_path)
    notes = [f'main metric: detection at {FPR:.0%} request-level false alarms, threshold set '
             'on each set\'s own normal requests',
             f'swap gap fails above {SWAP_GAP_LIMIT:.0%}', f'model {args.model}, alpha '
             f'{saved["alpha"]}', f'values shorter than {args.min_length} characters left out '
             'of request scores' if args.min_length > 1 else 'all values scored']
    if missing:
        notes.append('skipped, not converted: ' + ', '.join(missing))
    with Output(args.name, 'scores.jsonl.gz', __file__, inputs, args.root, notes) as out:
        if args.min_length > 1:
            val_rows = injected_rows(scorer, val_path)
        else:
            val_rows = list(read_jsonl(val_path))
        out.read(len(val_rows))
        validation = injected_report(val_rows)
        val_threshold = validation['threshold']
        print('validation done', flush=True)
        report = dict(validation=validation)
        for name, path in paths.items():
            report[name.replace('-', '_')] = SETS[name](scorer, path, val_threshold, out)
            print(f'{name} done, {time.time() - start:.0f} s', flush=True)
        if not args.skip_test:
            test_rows = injected_rows(scorer, test_path)
            for r in test_rows:
                out.write(dict(set='injected-test', sample_id=r['sample_id'], label=r['label'],
                               score=r['score']))
            report['injected_test'] = injected_report(test_rows, val_threshold)
            print(f'test done, {time.time() - start:.0f} s', flush=True)
        report['skipped_sets'] = missing
        report['min_length'] = args.min_length
        report['seconds'] = round(time.time() - start)
        out.extra = report
    summary = {k: dict(detection=v.get('detection'), roc_auc=v.get('roc_auc'))
               for k, v in report.items() if isinstance(v, dict)}
    summary['swap_gap'] = validation['swap']['gap']
    print(json.dumps(summary, indent=1))
    return report


if __name__ == '__main__':
    main()
