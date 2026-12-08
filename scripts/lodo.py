"""Choose a model by leave-one-dataset-out (LODO) runs, then train the final model.

Rotated sets: ECML, CSIC and ATRDF, split by slice_sets.py into train, select and test parts.

Settings tried (all on values; request score = highest score among values of at least
--min-length characters):
- weight w of the outside training values: 0 (injected training data only), 1 or 3;
- linear model (character 1-5 grams, SGD logistic regression) with alpha 1e-6 or 1e-5;
- HistGradientBoosting on hand features, two settings (phase 6 M1 and M2 choices);
- combination: the average of one linear and one boosted score (log-odds), 4 pairs.

For each left-out set C (a fold) and weight w, the models train on the injected training
values plus the train-part values of the two other rotated sets (weighted w), leaving out
any value whose text or payload group occurs in C's select or test part. They are scored on:
- C's select part: detection at 1% false alarms (own threshold) and ROC AUC;
- the transfer threshold: the highest of the 1% thresholds on injected validation and on the
  two other sets' select parts; false alarms and detection on C's select part at it;
- injected validation: swap gap (limit 2 points).

Selection rule (fixed before any run): the setting with the highest mean detection over the
three folds on the select parts, among settings whose swap gap passes in every fold
(ties: mean ROC AUC). The chosen setting's fold models are then scored on C's test part:
these "unseen dataset" numbers are never used for any choice.

Final model: the chosen setting trained on the injected training values plus the train
parts of all three rotated sets. Saved as model.pkl (kind boost) for evaluate.py.

Output: data/processed/<--name, default lodo>/folds.jsonl.gz (one row per setting and fold),
manifest.json (selection table, chosen setting, unseen-dataset numbers) and
data/processed/models/<--model-name, default lodo>/model.pkl + manifest.json.

--final WEIGHT CANDIDATE skips the folds and trains only a final model for that setting
(e.g. --final 1 'combo a=1e-06 b1' --model-name models/lodo-w1).

Usage: python scripts/lodo.py [--weights 0 1 3] [--min-length 3]
"""

import argparse
import collections
import itertools
import math
import os
import pickle
import random
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Output, read_jsonl  # noqa: E402
from extract_values import extract  # noqa: E402
from features import Featurizer, detection, false_alarms, threshold_at  # noqa: E402
from hand_features import (LOCATION_INDEX, NAMES, BoostFeaturizer, ColumnModel,  # noqa: E402
                           ComboModel)
from train_baseline import training_values  # noqa: E402

SETS = ('ecml-pkdd-2007', 'csic-2010', 'atrdf')
FPR = 0.01
SWAP_GAP_LIMIT = 0.02
ALPHAS = (1e-6, 1e-5)
BOOSTS = (dict(learning_rate=0.05, max_leaf_nodes=31, l2_regularization=0.0),
          dict(learning_rate=0.1, max_leaf_nodes=31, l2_regularization=1.0))
DIGITS = re.compile(r'\d+')
CHUNK = 20000


def shape(text):
    return DIGITS.sub('0', text.lower())


def r4(x):
    return None if x is None else round(x, 4)


def mean(values):
    """Mean, counting a missing value (no attacks or no normals) as 0."""
    values = [v or 0 for v in values]
    return r4(sum(values) / len(values)) if values else None


def auc(labels, scores):
    from sklearn.metrics import roc_auc_score
    if len(set(labels)) < 2:
        return None
    return r4(roc_auc_score(labels, [s if math.isfinite(s) else -1e9 for s in scores]))


# ---------- data ----------

def load_training(root, per_location, seed, sets=SETS, extra=()):
    """Rows (location, value, label, source, group): injected train, extra values files
    (label 0, always used with weight 1, like the injected data) and rotated train parts."""
    path = os.path.join(root, 'injected', 'train', 'requests.jsonl.gz')
    data, _, _ = training_values(path, per_location, seed)
    random.Random(seed).shuffle(data)
    rows = [(loc, value, label, 'injected', shape(value) if label else None)
            for (loc, value), label in data]
    for path in extra:
        name = 'extra:' + os.path.basename(os.path.dirname(path))
        for r in read_jsonl(path):
            rows.append((r['location'], r['value'], r['label'], name, None))
    for s in sets:
        for r in read_jsonl(os.path.join(root, 'slices', 'train-values', s, 'values.jsonl.gz')):
            rows.append((r['location'], r['value'], r['label'], s, r['group']))
    return rows


def held(root, set_name):
    """Value keys and payload groups of a set's select and test parts."""
    keys, groups = set(), set()
    for part in ('select', 'test'):
        for request in read_jsonl(os.path.join(root, 'slices', part, set_name,
                                               'requests.jsonl.gz')):
            for v in extract(request):
                keys.add((v['location'], v['value']))
                groups.add(shape(v['value']))
    return keys, groups


def load_requests(path, min_length):
    """Requests as (kind, label, [value keys of at least min_length characters])."""
    out = []
    for request in read_jsonl(path):
        info = (request.get('meta') or {}).get('injection')
        kind = info['kind'] if info else ('attack' if request['label'] == 1 else 'normal')
        keys = [(v['location'], v['value']) for v in extract(request)
                if len(v['value']) >= min_length]
        out.append((kind, request['label'], keys))
    return out


# ---------- models ----------

def fit_models(X, H, y, weights, seed, epochs):
    """Linear models (one per alpha) and boosted models (one per setting)."""
    from sklearn.ensemble import HistGradientBoostingClassifier
    from sklearn.linear_model import SGDClassifier
    linear, boosted = [], []
    for alpha in ALPHAS:
        m = SGDClassifier(loss='log_loss', alpha=alpha, max_iter=epochs, tol=1e-4,
                          random_state=0)
        m.fit(X, y, sample_weight=weights)
        linear.append(m)
    for params in BOOSTS:
        m = HistGradientBoostingClassifier(max_iter=1000, early_stopping=True,
                                           validation_fraction=0.1, n_iter_no_change=20,
                                           categorical_features=[LOCATION_INDEX],
                                           random_state=seed, **params)
        m.fit(H, y, sample_weight=weights)
        boosted.append(m)
    return linear, boosted


def candidates():
    """Candidate names, each as (linear index or None, boost index or None)."""
    out = {}
    for a in range(len(ALPHAS)):
        out[f'linear a={ALPHAS[a]:g}'] = (a, None)
    for b in range(len(BOOSTS)):
        out[f'boost b{b}'] = (None, b)
    for a, b in itertools.product(range(len(ALPHAS)), range(len(BOOSTS))):
        out[f'combo a={ALPHAS[a]:g} b{b}'] = (a, b)
    return out


def score_values(keys, model_sets):
    """Score matrix (one row per distinct value key, one column per model).

    Columns are ordered [set0 linear..., set0 boosted..., set1 linear..., ...].
    """
    import numpy
    featurizer, hand = Featurizer(), BoostFeaturizer()
    blocks = []
    for start in range(0, len(keys), CHUNK):
        chunk = keys[start:start + CHUNK]
        X, H = featurizer.transform(chunk), hand.transform(chunk)
        cols = []
        for linear, boosted in model_sets:
            cols += [m.decision_function(X) for m in linear]
            cols += [m.decision_function(H) for m in boosted]
        blocks.append(numpy.column_stack(cols).astype(numpy.float32))
    width = sum(len(lin) + len(bo) for lin, bo in model_sets)
    return numpy.vstack(blocks) if blocks else numpy.zeros((0, width), numpy.float32)


class RequestIndex:
    """Maps the values of many requests onto rows of a score matrix, for fast max-pooling."""

    def __init__(self, requests):
        import numpy
        self.np = numpy
        index, flat, starts, self.nonempty = {}, [], [], []
        for i, (_, _, keys) in enumerate(requests):
            if not keys:
                continue
            self.nonempty.append(i)
            starts.append(len(flat))
            for k in keys:
                flat.append(index.setdefault(k, len(index)))
        self.keys = list(index)
        self.flat = numpy.array(flat, dtype=numpy.int64)
        self.starts = numpy.array(starts, dtype=numpy.int64)
        self.n = len(requests)

    def pool(self, column):
        """Highest value score per request (-inf for a request with no scored value)."""
        out = self.np.full(self.n, -self.np.inf)
        if len(self.flat):
            out[self.nonempty] = self.np.maximum.reduceat(column[self.flat], self.starts)
        return out


def candidate_column(matrix, offset, linear_index, boost_index, n_linear):
    if boost_index is None:
        return matrix[:, offset + linear_index]
    if linear_index is None:
        return matrix[:, offset + n_linear + boost_index]
    return (matrix[:, offset + linear_index] + matrix[:, offset + n_linear + boost_index]) / 2


def split_scores(requests, scores):
    normal = [s for (kind, _, _), s in zip(requests, scores) if kind == 'normal']
    attack = [s for (kind, _, _), s in zip(requests, scores) if kind == 'attack']
    swap = [s for (kind, _, _), s in zip(requests, scores) if kind == 'swap']
    return normal, attack, swap


def report(normal, attack, transfer=None):
    t = threshold_at(normal, FPR)
    out = dict(detection=r4(detection(attack, t)), threshold=t,
               roc_auc=auc([1] * len(attack) + [0] * len(normal), attack + normal),
               requests=dict(normal=len(normal), attack=len(attack)))
    if transfer is not None:
        out['transfer'] = dict(threshold=transfer, false_alarms=r4(false_alarms(normal, transfer)),
                               detection=r4(detection(attack, transfer)))
    return out


def train_final(args, chosen, cands, rows, source, base, X, H, y, inputs):
    """Final model: the chosen setting, trained on everything allowed."""
    import numpy
    w = chosen['weight']
    a, b = cands[chosen['candidate']]
    mask = numpy.ones(len(rows), bool) if w > 0 else base
    idx = numpy.flatnonzero(mask)
    weights = numpy.where(base, 1.0, w)[idx]
    linear, boosted = fit_models(X[idx], H[idx], y[idx], weights, args.seed, args.epochs)
    if b is None:
        model, lin = ColumnModel(None), linear[a]
    elif a is None:
        model, lin = ColumnModel(boosted[b], len(NAMES)), None
    else:
        model, lin = ComboModel(boosted[b], len(NAMES)), linear[a]
    folder = os.path.join(args.root, args.model_name)
    with Output(args.model_name, 'training_rows.jsonl.gz', __file__, inputs, args.root,
                [f'final model: weight {w:g}, {chosen["candidate"]}, trained on injected '
                 'training values' + (' + ' + ', '.join(args.extra) if args.extra else '') + (' + train parts of ' + ', '.join(args.sets)
                                      if w > 0 else '')]) as out:
        out.write(dict(rows=int(len(idx)), attack=int(y[idx].sum()),
                       per_source=dict(collections.Counter(source[idx].tolist()))))
        out.extra = dict(chosen=chosen)
    with open(os.path.join(folder, 'model.pkl'), 'wb') as f:
        pickle.dump(dict(kind='boost', model=model, linear=lin,
                         alpha=f'lodo weight {w:g} {chosen["candidate"]}',
                         features='hand_features.BoostFeaturizer'), f)


# ---------- main ----------

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--root', default='data/processed')
    parser.add_argument('--name', default='lodo')
    parser.add_argument('--model-name', default='models/lodo')
    parser.add_argument('--weights', type=float, nargs='+', default=[0, 1, 3])
    parser.add_argument('--per-location', type=int, default=30000)
    parser.add_argument('--epochs', type=int, default=20)
    parser.add_argument('--seed', type=int, default=2026)
    parser.add_argument('--min-length', type=int, default=3)
    parser.add_argument('--sets', nargs='+', default=list(SETS), choices=SETS)
    parser.add_argument('--extra', nargs='+', default=[],
                        help='values.jsonl.gz files of extra normal values (idea 2), used in '
                             'every model with weight 1; they must not occur in any test set')
    parser.add_argument('--final', nargs=2, metavar=('WEIGHT', 'CANDIDATE'),
                        help='train only the final model for this setting')
    args = parser.parse_args(argv)
    import numpy
    start = time.time()

    def log(msg):
        print(f'[{time.time() - start:5.0f} s] {msg}', flush=True)

    rows = load_training(args.root, args.per_location, args.seed, args.sets, args.extra)
    base = numpy.array([s == 'injected' or s.startswith('extra:') for s in
                        (r[3] for r in rows)])
    keys = [(loc, value) for loc, value, *_ in rows]
    y = numpy.array([r[2] for r in rows])
    source = numpy.array([r[3] for r in rows])
    X = Featurizer().transform(keys)
    H = BoostFeaturizer().transform(keys)
    log(f'training rows {len(rows)}: ' + str(dict(collections.Counter(
        (r[3], r[2]) for r in rows))))
    cands = candidates()
    inputs = [os.path.join(args.root, 'slices', 'train-values', s, 'values.jsonl.gz')
              for s in args.sets] + list(args.extra)
    if args.final:
        chosen = dict(weight=float(args.final[0]), candidate=args.final[1], source='--final')
        train_final(args, chosen, cands, rows, source, base, X, H, y, inputs)
        log('final model saved')
        return
    held_sets = {s: held(args.root, s) for s in args.sets}
    log('held parts read')

    # Model sets: ('w0', None) shared by every fold; (w, C) per fold for w > 0.
    plans = []
    for w in args.weights:
        for fold in ([None] if w == 0 else args.sets):
            plans.append((w, fold))
    model_sets, row_counts = [], {}
    for w, fold in plans:
        if w == 0:
            mask = base.copy()
        else:
            mask = base | numpy.array([s in args.sets and s != fold for s in source])
            hk, hg = held_sets[fold]
            mask &= numpy.array([not ((loc, value) in hk or (group is not None and group in hg))
                                 for loc, value, _, _, group in rows])
        weights = numpy.where(base, 1.0, w)[mask]
        idx = numpy.flatnonzero(mask)
        row_counts[f'w={w:g} fold={fold}'] = dict(rows=int(len(idx)),
                                                  attack=int(y[idx].sum()))
        model_sets.append(fit_models(X[idx], H[idx], y[idx], weights, args.seed, args.epochs))
        log(f'models trained: w={w:g}, left out {fold} ({len(idx)} rows)')

    # Score every evaluation source with every model set.
    sources = {'injected-val': os.path.join(args.root, 'injected', 'val', 'requests.jsonl.gz')}
    for s in args.sets:
        for part in ('select', 'test'):
            sources[f'{s}:{part}'] = os.path.join(args.root, 'slices', part, s,
                                                  'requests.jsonl.gz')
    per_set = len(ALPHAS) + len(BOOSTS)
    request_table = {}  # (source, plan index, candidate) -> request scores
    loaded = {}
    for name, path in sources.items():
        requests = load_requests(path, args.min_length)
        loaded[name] = requests
        index = RequestIndex(requests)
        matrix = score_values(index.keys, model_sets)
        for p in range(len(plans)):
            for cname, (a, b) in cands.items():
                request_table[name, p, cname] = index.pool(
                    candidate_column(matrix, p * per_set, a, b, len(ALPHAS)))
        del matrix
        log(f'scored {name}: {len(requests)} requests, {len(index.keys)} distinct values')

    # Fold metrics.
    fold_rows = []
    for p, (w, plan_fold) in enumerate(plans):
        for fold in (args.sets if plan_fold is None else [plan_fold]):
            others = [s for s in args.sets if s != fold]
            for cname in cands:
                val_normal, _, val_swap = split_scores(loaded['injected-val'],
                                                       request_table['injected-val', p, cname])
                val_t = threshold_at(val_normal, FPR)
                gap = false_alarms(val_swap, val_t) - false_alarms(val_normal, val_t)
                transfer = max([val_t] + [threshold_at(split_scores(
                    loaded[f'{o}:select'], request_table[f'{o}:select', p, cname])[0], FPR)
                    for o in others])
                row = dict(weight=w, fold=fold, candidate=cname, swap_gap=r4(gap))
                for part in ('select', 'test'):
                    normal, attack, _ = split_scores(loaded[f'{fold}:{part}'],
                                                     request_table[f'{fold}:{part}', p, cname])
                    row[part] = report(normal, attack, transfer)
                fold_rows.append(row)

    # Selection on the select parts only.
    by_setting = collections.defaultdict(list)
    for row in fold_rows:
        by_setting[row['weight'], row['candidate']].append(row)
    table = []
    for (w, cname), rs in by_setting.items():
        table.append(dict(
            weight=w, candidate=cname,
            mean_detection=mean(r['select']['detection'] for r in rs),
            mean_roc_auc=mean(r['select']['roc_auc'] for r in rs),
            worst_detection=min(r['select']['detection'] or 0 for r in rs),
            mean_transfer_false_alarms=mean(r['select']['transfer']['false_alarms']
                                            for r in rs),
            swap_passed=all(r['swap_gap'] <= SWAP_GAP_LIMIT for r in rs),
            per_fold={r['fold']: r['select']['detection'] for r in rs}))
    table.sort(key=lambda t: (t['swap_passed'], t['mean_detection'], t['mean_roc_auc']),
               reverse=True)
    chosen = table[0]
    log(f'chosen: weight {chosen["weight"]:g}, {chosen["candidate"]}, mean detection '
        f'{chosen["mean_detection"]}')
    unseen = {r['fold']: dict(r['test'], swap_gap=r['swap_gap'])
              for r in by_setting[chosen['weight'], chosen['candidate']]}
    baseline_unseen = {}
    for cname in ('linear a=1e-06', 'boost b0'):  # phase 7 and M1 recipes, w = 0
        if (0, cname) in by_setting:
            baseline_unseen[cname] = {r['fold']: r['test'] for r in by_setting[0, cname]}

    inputs = list(sources.values()) + inputs
    notes = ['selection: highest mean detection at 1% false alarms on the left-out sets\' '
             'select parts, among settings whose swap gap passes in every fold',
             'unseen-dataset numbers: the chosen setting\'s fold models on the left-out test part',
             f'values shorter than {args.min_length} characters left out of request scores']
    with Output(args.name, 'folds.jsonl.gz', __file__, inputs, args.root, notes) as out:
        for row in fold_rows:
            out.write(row)
        out.extra = dict(chosen=chosen, selection_table=table, unseen_dataset=unseen,
                         unseen_dataset_w0_recipes=baseline_unseen, training_rows=row_counts,
                         seconds=round(time.time() - start))

    train_final(args, chosen, cands, rows, source, base, X, H, y, inputs)
    log('final model saved')
    print(chosen)
    print({k: (v['detection'], v['roc_auc'], v['transfer']['false_alarms'])
           for k, v in unseen.items()})


if __name__ == '__main__':
    main()
