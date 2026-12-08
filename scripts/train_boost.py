"""Train the phase 6 gradient boosting value models and pick their settings on validation.

Training values are the same as for the linear model (train_baseline.training_values, same
sampling and seed). Two kinds of model:

- m1: HistGradientBoosting on the hand features only (hand_features.NAMES).
- m2: HistGradientBoosting on the hand features plus the score of the linear model given by
  --linear (phase 7). On training, that score is computed out of fold (--folds linear
  models with the linear model's alpha, each scoring the part it did not see), so the
  booster never learns from a score that has seen the value's own label. At scoring time
  the saved linear model is used.

A small grid (learning rate x max leaf nodes x L2) is fit, with early stopping on a random
10% of training. Every candidate and the linear model are scored on the validation split at
request level (score = highest value score; values shorter than --min-length characters
left out, as in evaluate.py). The candidate with the best detection at 0.1% false alarms
on untouched normal requests wins (ties: detection at 1%, then ROC AUC).

Output: data/processed/<--name>/val_scores.jsonl.gz (chosen model), manifest.json with every
candidate's validation numbers, and model.pkl ({kind: boost, model, linear, ...}), which
evaluate.py loads.

Usage: python scripts/train_boost.py --kind m1 --name models/phase6-m1
       python scripts/train_boost.py --kind m2 --name models/phase6-m2 [--linear models/phase7]
"""

import argparse
import itertools
import math
import os
import pickle
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Output, read_jsonl  # noqa: E402
from evaluate import MinLengthScorer  # noqa: E402
from features import (Featurizer, RequestScorer, detection, request_score,  # noqa: E402
                      threshold_at)
from hand_features import LOCATION_INDEX, NAMES, BoostFeaturizer, ColumnModel  # noqa: E402
from train_baseline import request_kind, top_location, training_values  # noqa: E402

FPRS = (0.01, 0.001)


def out_of_fold_scores(X, y, alpha, folds, seed, epochs):
    """Linear scores for every training row from models that did not see that row."""
    import numpy
    from sklearn.linear_model import SGDClassifier
    from sklearn.model_selection import StratifiedKFold
    scores = numpy.zeros(len(y), dtype=numpy.float32)
    for train_idx, test_idx in StratifiedKFold(folds, shuffle=True,
                                               random_state=seed).split(X, y):
        model = SGDClassifier(loss='log_loss', alpha=alpha, max_iter=epochs, tol=1e-4,
                              random_state=0)
        model.fit(X[train_idx], y[train_idx])
        scores[test_idx] = model.decision_function(X[test_idx])
    return scores


def val_metrics(rows, m):
    from sklearn.metrics import roc_auc_score
    normal = [r['scores'][m] for r in rows if r['kind'] == 'normal']
    attack = [r['scores'][m] for r in rows if r['kind'] == 'attack']
    swap = [r['scores'][m] for r in rows if r['kind'] == 'swap']
    out = {}
    for fpr in FPRS:
        t = threshold_at(normal, fpr)
        out[f'detection_at_{fpr:g}'] = round(detection(attack, t), 4)
        out[f'threshold_at_{fpr:g}'] = t
    t = out['threshold_at_0.01']
    out['swap_gap'] = round(sum(s > t for s in swap) / len(swap)
                            - sum(s > t for s in normal) / len(normal), 4)
    finite = [(1, s) for s in attack] + [(0, s) for s in normal]
    finite = [(l, s if math.isfinite(s) else -1e9) for l, s in finite]
    out['roc_auc'] = round(roc_auc_score([l for l, _ in finite], [s for _, s in finite]), 4)
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--root', default='data/processed')
    parser.add_argument('--kind', choices=['m1', 'm2'], required=True)
    parser.add_argument('--name', required=True, help='output folder under the root')
    parser.add_argument('--linear', default='models/phase7',
                        help='linear model folder (its score is a feature for m2, and it is '
                             'scored on validation for comparison)')
    parser.add_argument('--injected', default='injected',
                        help='injected splits folder for training (validation always uses '
                             '--val-injected)')
    parser.add_argument('--val-injected', default='injected')
    parser.add_argument('--per-location', type=int, default=30000)
    parser.add_argument('--epochs', type=int, default=20)
    parser.add_argument('--folds', type=int, default=5)
    parser.add_argument('--seed', type=int, default=2026)
    parser.add_argument('--min-length', type=int, default=3)
    parser.add_argument('--learning-rates', type=float, nargs='+', default=[0.05, 0.1])
    parser.add_argument('--leaf-nodes', type=int, nargs='+', default=[31, 127])
    parser.add_argument('--l2', type=float, nargs='+', default=[0.0, 1.0])
    parser.add_argument('--max-iter', type=int, default=1000)
    parser.add_argument('--train-limit', type=int, help='use only this many training rows '
                        '(for quick checks)')
    args = parser.parse_args(argv)
    import numpy
    from sklearn.ensemble import HistGradientBoostingClassifier

    start = time.time()
    train_path = os.path.join(args.root, args.injected, 'train', 'requests.jsonl.gz')
    val_path = os.path.join(args.root, args.val_injected, 'val', 'requests.jsonl.gz')
    linear_path = os.path.join(args.root, args.linear, 'model.pkl')
    with open(linear_path, 'rb') as f:
        linear = pickle.load(f)

    data, stats, per_loc = training_values(train_path, args.per_location, args.seed)
    random.Random(args.seed).shuffle(data)
    if args.train_limit:
        data = data[:args.train_limit]
    keys = [key for key, _ in data]
    y = numpy.array([label for _, label in data])
    H = BoostFeaturizer().transform(keys)
    print(f'training values: {len(y)} ({int(y.sum())} attack), hand features '
          f'{time.time() - start:.0f} s', flush=True)
    if args.kind == 'm2':
        X = Featurizer().transform(keys)
        oof = out_of_fold_scores(X, y, linear['alpha'], args.folds, args.seed, args.epochs)
        del X
        H = numpy.hstack([H, oof[:, None]])
        print(f'out-of-fold linear scores: {time.time() - start:.0f} s', flush=True)
    n_columns = H.shape[1]

    grid = list(itertools.product(args.learning_rates, args.leaf_nodes, args.l2))
    candidates = []
    for lr, leaves, l2 in grid:
        model = HistGradientBoostingClassifier(
            learning_rate=lr, max_leaf_nodes=leaves, l2_regularization=l2,
            max_iter=args.max_iter, early_stopping=True, validation_fraction=0.1,
            n_iter_no_change=20, categorical_features=[LOCATION_INDEX], random_state=0)
        model.fit(H, y)
        candidates.append(dict(params=dict(learning_rate=lr, max_leaf_nodes=leaves,
                                           l2_regularization=l2),
                               iterations=int(model.n_iter_), model=model))
        print(f'fit lr={lr} leaves={leaves} l2={l2}: {model.n_iter_} iterations, '
              f'{time.time() - start:.0f} s', flush=True)
    del H

    # One pass over validation: the linear model, then every candidate.
    models = [ColumnModel(None)] + [ColumnModel(c['model'], n_columns) for c in candidates]
    scorer = RequestScorer(models, BoostFeaturizer(linear['model']))
    if args.min_length > 1:
        scorer = MinLengthScorer(scorer, args.min_length)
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

    linear_metrics = val_metrics(rows, 0)
    for i, c in enumerate(candidates):
        c['validation'] = val_metrics(rows, i + 1)
        print(c['params'], c['validation'], flush=True)
    print('linear', linear_metrics, flush=True)
    best = max(range(len(candidates)), key=lambda i: (
        candidates[i]['validation']['detection_at_0.001'],
        candidates[i]['validation']['detection_at_0.01'],
        candidates[i]['validation']['roc_auc']))
    chosen = candidates[best]
    m = best + 1

    notes = [f'kind {args.kind}: HistGradientBoosting on hand features'
             + (f' + out-of-fold linear score ({args.folds} folds, alpha {linear["alpha"]})'
                if args.kind == 'm2' else ''),
             f'training values as train_baseline.py: per location {args.per_location}, '
             f'seed {args.seed}',
             f'validation request scores leave out values shorter than {args.min_length} '
             'characters',
             'chosen by detection at 0.1% false alarms on validation (ties: 1%, ROC AUC)']
    inputs = [train_path, val_path, linear_path]
    with Output(args.name, 'val_scores.jsonl.gz', __file__, inputs, args.root, notes) as out:
        out.read(len(rows))
        for r in rows:
            out.write(dict({k: v for k, v in r.items() if k not in ('scores', 'injected',
                                                                      'top_location')},
                           score=r['scores'][m],
                           injected_score=r['injected'][m] if r['injected'] else None,
                           top_location=r['top_location'][m]))
        out.extra = dict(
            kind=args.kind, chosen=chosen['params'], features=NAMES
            + (['linear_score'] if args.kind == 'm2' else []),
            candidates=[{k: v for k, v in c.items() if k != 'model'} for c in candidates],
            linear_validation=dict(model=args.linear, **linear_metrics),
            training=dict(stats, per_location=per_loc, rows=len(y), attack_rows=int(y.sum())),
            seconds=round(time.time() - start))
    with open(os.path.join(args.root, args.name, 'model.pkl'), 'wb') as f:
        pickle.dump(dict(kind='boost', model=ColumnModel(chosen['model'], n_columns),
                         linear=linear['model'] if args.kind == 'm2' else None,
                         alpha=f'boost {chosen["params"]}',
                         threshold_val=chosen['validation']['threshold_at_0.01'],
                         features='hand_features.BoostFeaturizer'), f)
    print(f'chosen {chosen["params"]}; done in {time.time() - start:.0f} s')


if __name__ == '__main__':
    main()
