"""Train the baseline value model and pick its regularization on the validation split.

Training values come from data/processed/injected/train:
- the injected value of each attack request (label 1, all kept);
- the injected value of each swap request (label 0, all kept);
- every other value is label 0 and sampled per location (at most --per-location each), so
  cookies do not swamp the rest.
- with --extra-normal SET[:FILE], the distinct values of that converted set's normal
  requests (only those from FILE when given, matched on meta.file) are added as label 0.
  Used for the CSIC check: csic-2010:normalTrafficTraining.txt.

Features are from features.py; the model is logistic regression trained with SGD. One model
is trained per alpha; each is scored on the validation split at request level (score =
highest value score), and the alpha with the best detection at 1% false alarms on untouched
normal requests wins.

Output: data/processed/<--name, default models/baseline>/val_scores.jsonl.gz (one row per validation request,
chosen model), manifest.json, and model.pkl.

Usage: python scripts/train_baseline.py [--alphas 1e-6 1e-5 1e-4] [--per-location 30000]
       [--extra-normal csic-2010:normalTrafficTraining.txt --name models/csic-normal]
"""

import argparse
import collections
import math
import os
import pickle
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Output, read_jsonl  # noqa: E402
from extract_values import extract  # noqa: E402
from features import (Featurizer, RequestScorer, detection, request_score,  # noqa: E402
                      threshold_at)
from inject import Reservoir  # noqa: E402

NAME = 'models/baseline'
FPR = 0.01


def training_values(path, per_location, seed):
    rnd = random.Random(seed)
    kept, benign = [], collections.defaultdict(lambda: Reservoir(per_location, rnd))
    stats = collections.Counter()
    for request in read_jsonl(path):
        info = (request.get('meta') or {}).get('injection')
        index = info['value_index'] if info else None
        for v in extract(request):
            key = (v['location'], v['value'])
            if v['value_index'] == index:
                label = 1 if info['kind'] == 'attack' else 0
                kept.append((key, label))
                stats[f'{info["kind"]}_values'] += 1
            else:
                benign[v['location']].add(key)
                stats['other_values_seen'] += 1
    per_loc = {}
    for location, reservoir in sorted(benign.items()):
        kept.extend((key, 0) for key in reservoir.items)
        per_loc[location] = len(reservoir.items)
    stats['other_values_kept'] = sum(per_loc.values())
    return kept, dict(stats), per_loc


def extra_normal_values(root, spec):
    """Distinct (location, value) keys of a converted set's normal requests."""
    name, _, file = spec.partition(':')
    path = os.path.join(root, name, 'requests.jsonl.gz')
    keys, requests = set(), 0
    for request in read_jsonl(path):
        if request['label'] != 0:
            continue
        if file and (request.get('meta') or {}).get('file') != file:
            continue
        requests += 1
        keys.update((v['location'], v['value']) for v in extract(request))
    if not requests:
        raise ValueError(f'no normal requests for --extra-normal {spec}')
    return path, sorted(keys), requests


def top_location(values, scores, model):
    """Location of the highest-scoring value, or None for a request with no values."""
    if not values:
        return None
    return values[max(range(len(values)), key=lambda i: scores[i][model])]['location']


def request_kind(request):
    info = (request.get('meta') or {}).get('injection')
    return info['kind'] if info else 'normal', info


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--root', default='data/processed')
    parser.add_argument('--alphas', type=float, nargs='+', default=[1e-6, 1e-5, 1e-4])
    parser.add_argument('--per-location', type=int, default=30000)
    parser.add_argument('--epochs', type=int, default=20)
    parser.add_argument('--seed', type=int, default=2026)
    parser.add_argument('--extra-normal', help='SET[:FILE] whose normal values join training')
    parser.add_argument('--name', default=NAME, help='output folder under the root')
    parser.add_argument('--injected', default='injected', help='injected splits folder')
    args = parser.parse_args(argv)
    from sklearn.linear_model import SGDClassifier
    from sklearn.metrics import roc_auc_score
    import numpy

    train_path = os.path.join(args.root, args.injected, 'train', 'requests.jsonl.gz')
    val_path = os.path.join(args.root, args.injected, 'val', 'requests.jsonl.gz')
    start = time.time()
    data, stats, per_loc = training_values(train_path, args.per_location, args.seed)
    inputs = [train_path, val_path]
    if args.extra_normal:
        extra_path, extra_keys, extra_requests = extra_normal_values(args.root, args.extra_normal)
        data.extend((key, 0) for key in extra_keys)
        inputs.append(extra_path)
        stats.update(extra_normal_requests=extra_requests, extra_normal_values=len(extra_keys))
    random.Random(args.seed).shuffle(data)
    featurizer = Featurizer()
    X = featurizer.transform([key for key, _ in data])
    y = numpy.array([label for _, label in data])
    print(f'training values: {len(y)} ({int(y.sum())} attack), {time.time() - start:.0f} s',
          flush=True)
    models = []
    for alpha in args.alphas:
        model = SGDClassifier(loss='log_loss', alpha=alpha, max_iter=args.epochs, tol=1e-4,
                              random_state=0)
        model.fit(X, y)
        models.append(model)
        print(f'alpha {alpha}: trained, {time.time() - start:.0f} s', flush=True)
    del X

    scorer = RequestScorer(models, featurizer)
    rows = []
    for request, values, scores in scorer.score_requests(read_jsonl(val_path)):
        kind, info = request_kind(request)
        rows.append(dict(
            sample_id=request['sample_id'], kind=kind, label=request['label'],
            scores=[request_score(scores, m) for m in range(len(models))],
            injected=list(scores[info['value_index']]) if info else None,
            top_location=[top_location(values, scores, m) for m in range(len(models))],
            location=info['location'] if info else None,
            attack_type=(request.get('attack_types') or [None])[0],
            pool=info.get('pool') if info else None,
            injected_length=info['value_length'] if info else None,
            slot_added=info['slot_added'] if info else None,
            n_values=len(values)))
    print(f'validation scored: {len(rows)} requests, {time.time() - start:.0f} s', flush=True)

    results = []
    for m, alpha in enumerate(args.alphas):
        normal = [r['scores'][m] for r in rows if r['kind'] == 'normal']
        attack = [r['scores'][m] for r in rows if r['kind'] == 'attack']
        threshold = threshold_at(normal, FPR)
        finite = [(r['label'], r['scores'][m]) for r in rows if r['kind'] != 'swap'
                  and math.isfinite(r['scores'][m])]
        auc = roc_auc_score([l for l, _ in finite], [s for _, s in finite])
        results.append(dict(alpha=alpha, detection_at_1pct=round(detection(attack, threshold), 4),
                            roc_auc=round(auc, 4), threshold=threshold,
                            iterations=int(models[m].n_iter_)))
    best = max(range(len(results)),
               key=lambda m: (results[m]['detection_at_1pct'], results[m]['roc_auc']))
    print(results, flush=True)

    notes = [f'training values: all injected attack and swap values, other values sampled up '
             f'to {args.per_location} per location; seed {args.seed}',
             'alpha chosen on validation by detection at 1% request-level false alarms on '
             'untouched normal requests',
             'val_scores rows hold the chosen model\'s request score (score) and injected '
             'value score (injected_score)']
    if args.extra_normal:
        notes.append(f'extra normal values from {args.extra_normal}: '
                     f'{stats["extra_normal_values"]} distinct values')
    with Output(args.name, 'val_scores.jsonl.gz', __file__, inputs, args.root, notes) as out:
        out.read(len(rows))
        for r in rows:
            out.write(dict({k: v for k, v in r.items() if k not in ('scores', 'injected',
                                                                      'top_location')},
                           score=r['scores'][best],
                           injected_score=r['injected'][best] if r['injected'] else None,
                           top_location=r['top_location'][best]))
        out.extra = dict(chosen_alpha=args.alphas[best], alphas=results,
                         training=dict(stats, per_location=per_loc, rows=len(y),
                                       attack_rows=int(y.sum())),
                         seconds=round(time.time() - start))
    with open(os.path.join(args.root, args.name, 'model.pkl'), 'wb') as f:
        pickle.dump(dict(model=models[best], alpha=args.alphas[best],
                         threshold_val=results[best]['threshold'],
                         features='features.Featurizer (char 1-5 grams, 2**20, + extra)'), f)
    print(f'chosen alpha {args.alphas[best]}; done in {time.time() - start:.0f} s')


if __name__ == '__main__':
    main()
