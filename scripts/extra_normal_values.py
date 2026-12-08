"""Extra normal training values from the open-appsec sites phase 2 left out (idea 2).

Reads data/processed/openappsec-extra (convert_openappsec_legit.py --rest), extracts every
value and keeps a varied sample:
- one value per shape (lower case, digit runs as 0) per location, so a million product ids
  count once;
- at most --per-location values per location (seeded sample of the shapes);
- dropped: values with unpaired surrogates (not valid UTF-8), and any value that occurs anywhere in a test set (CSIC, ECML, ATRDF, SR-BH, ModSec-WP,
  30-day logs) or whose shape equals an attack payload's shape in attack-values.

Output: data/processed/extra-normal/values.jsonl.gz, rows {location, value, label: 0,
source: openappsec-extra, kind}, and manifest.json.

Usage: python scripts/extra_normal_values.py [--per-location 20000] [--seed 2026]
"""

import argparse
import collections
import os
import random
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Output, read_jsonl  # noqa: E402
from extract_values import extract  # noqa: E402
from inject import has_surrogate  # noqa: E402

NAME = 'extra-normal'
TEST_SETS = ('csic-2010', 'ecml-pkdd-2007', 'atrdf', 'sr-bh-2020', 'modsec-wp', 'modsec-30day')
DIGITS = re.compile(r'\d+')


def shape(text):
    return DIGITS.sub('0', text.lower())


def test_values(root):
    """Every (location, value) in the test sets, and the paths read."""
    keys, paths = set(), []
    for name in TEST_SETS:
        path = os.path.join(root, name, 'requests.jsonl.gz')
        if not os.path.exists(path):
            continue
        paths.append(path)
        for request in read_jsonl(path):
            keys.update((v['location'], v['value']) for v in extract(request))
    return keys, paths


def attack_shapes(root):
    path = os.path.join(root, 'attack-values', 'values.jsonl.gz')
    return {shape(r['value']) for r in read_jsonl(path) if r['label'] == 1}, path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--root', default='data/processed')
    parser.add_argument('--per-location', type=int, default=20000)
    parser.add_argument('--seed', type=int, default=2026)
    args = parser.parse_args(argv)
    held, held_paths = test_values(args.root)
    attacks, attack_path = attack_shapes(args.root)
    print(f'test values: {len(held)}, attack shapes: {len(attacks)}', flush=True)
    src = os.path.join(args.root, 'openappsec-extra', 'requests.jsonl.gz')
    by_location = collections.defaultdict(dict)  # location -> shape -> value
    stats = collections.Counter()
    for request in read_jsonl(src):
        for v in extract(request):
            key = (v['location'], v['value'])
            stats['values'] += 1
            if key in held:
                stats['dropped_in_test_set'] += 1
                continue
            if has_surrogate(v['value']):
                stats['dropped_bad_unicode'] += 1
                continue
            s = shape(v['value'])
            if s in attacks:
                stats['dropped_attack_shape'] += 1
                continue
            by_location[v['location']].setdefault(s, v['value'])
    rnd = random.Random(args.seed)
    rows, per_loc = [], {}
    for location in sorted(by_location):
        values = sorted(by_location[location].values())
        if len(values) > args.per_location:
            values = rnd.sample(values, args.per_location)
        per_loc[location] = dict(shapes=len(by_location[location]), kept=len(values))
        rows.extend(dict(location=location, value=v, label=0, source='openappsec-extra',
                         kind='site') for v in values)
    notes = [f'one value per shape and location, at most {args.per_location} per location '
             f'(seed {args.seed})', 'values that occur in any test set, or share an attack '
             'payload\'s shape, are dropped']
    with Output(NAME, 'values.jsonl.gz', __file__, [src, attack_path] + held_paths, args.root,
                notes) as out:
        out.read(stats['values'])
        for r in rows:
            out.write(r)
        for reason in ('dropped_in_test_set', 'dropped_attack_shape', 'dropped_bad_unicode'):
            out.skip(reason, stats[reason])
        out.extra = dict(per_location=per_loc)
    print(dict(rows=len(rows), per_location=per_loc, **stats))


if __name__ == '__main__':
    main()
