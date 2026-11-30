"""Artifact probe: can a model tell attack requests from swap requests without the text?

Both kinds go through the same injection, so anything other than the inserted text should
carry no signal. A gradient-boosting model is trained on train and scored on val with two
feature sets:
- mechanics: location, slot added, encoding style, method changed, envelope size. This is
  the gate: ROC AUC must stay under 0.6.
- with length: mechanics plus the inserted value's length and the request size change.
  Reported only, because length is partly content (attacks tend to be longer).

Output: data/processed/probe/features.jsonl.gz (one row per feature with its own AUC)
and manifest.json with both AUCs and the verdict.

Usage: python scripts/probe_artifacts.py  (needs scikit-learn and numpy)
"""

import argparse
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Output, read_jsonl  # noqa: E402
from inject import LOCATIONS  # noqa: E402

NAME = 'probe'
GATE = 0.6
ENCODINGS = ('none', 'minimal', 'full', 'json', 'path', 'cookie')
MECHANICS = ([f'location={loc}' for loc in LOCATIONS] + [f'encoding={e}' for e in ENCODINGS]
             + ['slot_added', 'method_changed', 'log_envelope_size'])
LENGTH = ['log_value_length', 'log_size_delta']


def features(info):
    row = {f'location={loc}': float(info['location'] == loc) for loc in LOCATIONS}
    row.update({f'encoding={e}': float(info['encoding'] == e) for e in ENCODINGS})
    row.update(slot_added=float(info['slot_added']), method_changed=float(info['method_changed']),
               log_envelope_size=math.log1p(info['envelope_size']),
               log_value_length=math.log1p(info['value_length']),
               log_size_delta=math.copysign(math.log1p(abs(info['size_delta'])),
                                            info['size_delta']))
    return row


def load(path):
    rows, labels, locations = [], [], []
    for request in read_jsonl(path):
        info = (request.get('meta') or {}).get('injection')
        if info:
            rows.append(features(info))
            labels.append(1 if info['kind'] == 'attack' else 0)
            locations.append(info['location'])
    return rows, labels, locations


def matrix(rows, names):
    import numpy as np
    return np.array([[r[n] for n in names] for r in rows], dtype=float)


def fit_auc(train, val, names):
    from sklearn.ensemble import HistGradientBoostingClassifier
    from sklearn.metrics import roc_auc_score
    model = HistGradientBoostingClassifier(max_iter=200, random_state=0)
    model.fit(matrix(train[0], names), train[1])
    scores = model.predict_proba(matrix(val[0], names))[:, 1]
    return roc_auc_score(val[1], scores), scores


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--root', default='data/processed')
    args = parser.parse_args(argv)
    try:
        from sklearn.metrics import roc_auc_score
    except ImportError:
        sys.exit('probe_artifacts.py needs scikit-learn: pip install scikit-learn')
    paths = [os.path.join(args.root, 'injected', s, 'requests.jsonl.gz') for s in ('train', 'val')]
    train, val = load(paths[0]), load(paths[1])
    notes = [f'attack vs swap requests; train on train, ROC AUC on val; gate: mechanics AUC '
             f'under {GATE}']
    with Output(NAME, 'features.jsonl.gz', __file__, paths, args.root, notes) as out:
        out.read(len(train[0]) + len(val[0]))
        auc_mech, _ = fit_auc(train, val, MECHANICS)
        auc_len, scores = fit_auc(train, val, MECHANICS + LENGTH)
        for name in MECHANICS + LENGTH:
            column = [r[name] for r in val[0]]
            if len(set(column)) < 2:
                auc = 0.5
            else:
                auc = roc_auc_score(val[1], column)
            out.write(dict(feature=name, set='mechanics' if name in MECHANICS else 'length',
                           auc=round(max(auc, 1 - auc), 4), label=None))
        per_location = {}
        for loc in LOCATIONS:
            idx = [i for i, l in enumerate(val[2]) if l == loc]
            ys = [val[1][i] for i in idx]
            if len(set(ys)) == 2:
                per_location[loc] = round(roc_auc_score(ys, [scores[i] for i in idx]), 4)
        out.extra = dict(auc_mechanics=round(auc_mech, 4), auc_with_length=round(auc_len, 4),
                         auc_with_length_per_location=per_location,
                         passed=auc_mech < GATE, train_size=len(train[0]), val_size=len(val[0]))
    print(dict(auc_mechanics=round(auc_mech, 4), auc_with_length=round(auc_len, 4),
               passed=auc_mech < GATE))


if __name__ == '__main__':
    main()
