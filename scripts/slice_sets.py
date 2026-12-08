"""Split ECML, CSIC and ATRDF into train, select and test parts, and label their values.

Used for leave-one-dataset-out model selection (lodo.py). For each rotated set:

1. Normal requests go to a part by a seeded hash of their sample_id (60 / 20 / 20).
2. Attack values are found per request:
   - ECML: every value that overlaps an attack span (exact labels).
   - CSIC and ATRDF (request labels only): the values that were never seen in the set's
     train-part normal traffic for the same location and name, compared in shape (lower case,
     digit runs as 0). Free-form fields, where more than half of the normal values are
     distinct in shape (session ids, dates, tokens), are never candidates. A request with
     exactly one candidate gets that value as its attack value; other attack requests are
     "unresolved": they are still scored in select and test, but give no training label.
     A resolved value becomes a label only if it carries injection characters after
     decoding (quote, angle bracket, semicolon, brackets, pipe, backtick, dollar, braces,
     backslash, ../, --, /*, # or a control character). Without them a "new value" is mostly
     a plain file probe or an odd but harmless word (CSIC's /tienda1/....bak pages); labeling
     those as attacks taught the model that the site's own pages are suspicious.
3. Resolved attack requests go to a part by their attack value's payload group (lower case,
   digit runs as 0), so near-copies stay in one part; unresolved ones by sample_id.
4. Training values of a set (train part only):
   - label 1: resolved attack values;
   - label 0: every value of a normal request, sampled to at most --per-location per location;
   - dropped: any attack value whose text or payload group also occurs in the set's select
     or test part, and any normal value that occurs there unless it is common (in at least
     --common normal train requests: page paths, user agents, form buttons). Common values
     are a site's vocabulary; rare ones could be memorized.

Output under data/processed/slices/:
- <part>/<set>/requests.jsonl.gz: the requests of that part (same format as the converted
  set, so evaluate.py can score a part with --sets-dir);
- train-values/<set>/values.jsonl.gz: {location, value, label, attack_type, group};
- each folder has manifest.json; the train-values manifest holds resolution counts.

Usage: python scripts/slice_sets.py [--sets ecml-pkdd-2007 csic-2010 atrdf] [--seed 2026]
"""

import argparse
import collections
import hashlib
import os
import random
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Output, read_jsonl  # noqa: E402
from evaluate import MARKERS, SPECIAL, overlaps  # noqa: E402
from extract_values import extract  # noqa: E402
from features import normalize  # noqa: E402
from inject import Reservoir  # noqa: E402

NAME = 'slices'
SETS = ('ecml-pkdd-2007', 'csic-2010', 'atrdf')
PARTS = (('train', 0.6), ('select', 0.2), ('test', 0.2))
DIGITS = re.compile(r'\d+')
FREE_FORM_SHARE = 0.5


def shape(text):
    return DIGITS.sub('0', text.lower())


def part_of(key, seed):
    digest = hashlib.sha256(f'{seed}:{key}'.encode('utf-8')).digest()
    point = int.from_bytes(digest[:8], 'big') / 2 ** 64
    total = 0.0
    for name, share in PARTS:
        total += share
        if point < total:
            return name
    return PARTS[-1][0]


def injection_like(text):
    text = normalize(text)[0]
    return (any(c in SPECIAL for c in text) or any(m in text for m in MARKERS)
            or any(ord(c) < 32 for c in text))


def field(v):
    return (v['location'], v['name'])


class NormalProfile:
    """Shapes seen per (location, name) in normal traffic, and which fields are free-form."""

    def __init__(self):
        self.seen = collections.defaultdict(set)
        self.count = collections.Counter()

    def add(self, values):
        for v in values:
            self.seen[field(v)].add(shape(v['value']))
            self.count[field(v)] += 1

    def free_form(self, key):
        n = self.count[key]
        return n == 0 or len(self.seen[key]) / n > FREE_FORM_SHARE

    def candidates(self, values):
        """Indexes of values never seen in normal traffic, outside free-form fields."""
        out = []
        for i, v in enumerate(values):
            key = field(v)
            if key in self.count and not self.free_form(key) \
                    and shape(v['value']) not in self.seen[key]:
                out.append(i)
            elif key not in self.count and v['location'] != 'header':
                out.append(i)  # a field normal traffic never has, e.g. an added parameter
        return out


def attack_indexes(set_name, request, values, profile):
    """(indexes of the attack values, reason) for one attack request."""
    if set_name == 'ecml-pkdd-2007':
        spans = (request.get('meta') or {}).get('attack_spans') or []
        found = [i for i, v in enumerate(values) if overlaps(v['span'], spans)]
        return found, 'span' if found else 'no_scored_span'
    found = profile.candidates(values)
    if len(found) == 1:
        if not injection_like(values[found[0]]['value']):
            return [], 'single_new_value_plain'
        return found, 'single_new_value'
    return [], 'no_new_value' if not found else 'several_new_values'


def slice_set(set_name, root, seed, per_location, stats):
    """Returns parts {sample_id: part}, attack values {sample_id: [indexes]}."""
    path = os.path.join(root, set_name, 'requests.jsonl.gz')
    parts, attacks, profile = {}, {}, NormalProfile()
    for request in read_jsonl(path):
        if request['label'] == 0:
            part = part_of(request['sample_id'], seed)
            parts[request['sample_id']] = part
            if part == 'train':
                profile.add(extract(request))
    for request in read_jsonl(path):
        if request['label'] != 1:
            continue
        values = extract(request)
        found, reason = attack_indexes(set_name, request, values, profile)
        attack_type = (request.get('attack_types') or ['other'])[0]
        stats['resolution'][f'{attack_type}:{reason}'] += 1
        if found:
            attacks[request['sample_id']] = found
            group = shape(values[found[0]]['value'])
            parts[request['sample_id']] = part_of('payload:' + group, seed)
        else:
            parts[request['sample_id']] = part_of(request['sample_id'], seed)
    return parts, attacks


def write_parts(set_name, root, parts, notes):
    path = os.path.join(root, set_name, 'requests.jsonl.gz')
    outputs = {p: Output(f'{NAME}/{p}/{set_name}', 'requests.jsonl.gz', __file__, [path], root,
                         notes) for p, _ in PARTS}
    for out in outputs.values():
        out.__enter__()
    held_values, held_groups = set(), set()
    try:
        for request in read_jsonl(path):
            part = parts[request['sample_id']]
            outputs[part].read()
            outputs[part].write(request)
            if part != 'train':
                for v in extract(request):
                    held_values.add((v['location'], v['value']))
                    held_groups.add(shape(v['value']))
    except BaseException as exc:
        for out in outputs.values():
            out.__exit__(type(exc), exc, exc.__traceback__)
        raise
    for out in outputs.values():
        out.__exit__(None, None, None)
    return held_values, held_groups


def train_values(set_name, root, parts, attacks, held_values, held_groups, per_location, seed,
                 stats, common):
    rnd = random.Random(seed)
    path = os.path.join(root, set_name, 'requests.jsonl.gz')
    rows, normal = [], collections.defaultdict(lambda: Reservoir(per_location, rnd))
    counts, added = collections.Counter(), set()
    for request in read_jsonl(path):
        if parts[request['sample_id']] == 'train' and request['label'] == 0:
            counts.update({(v['location'], v['value']) for v in extract(request)})
    for request in read_jsonl(path):
        if parts[request['sample_id']] != 'train':
            continue
        values = extract(request)
        if request['label'] == 1:
            attack_type = (request.get('attack_types') or ['other'])[0]
            for i in attacks.get(request['sample_id'], ()):
                v = values[i]
                group = shape(v['value'])
                if (v['location'], v['value']) in held_values or group in held_groups:
                    stats['dropped']['attack_in_held_parts'] += 1
                    continue
                rows.append(dict(location=v['location'], value=v['value'], label=1,
                                 attack_type=attack_type, group=group))
            continue
        for v in values:
            key = (v['location'], v['value'])
            if key in held_values and counts[key] < common:
                stats['dropped']['normal_in_held_parts'] += 1
                continue
            if key not in added:  # each distinct value once, so common ones do not crowd out
                added.add(key)
                normal[v['location']].add(key)
    attack_keys = set()
    unique = []
    for r in rows:  # one row per distinct attack value
        key = (r['location'], r['value'])
        if key not in attack_keys:
            attack_keys.add(key)
            unique.append(r)
    stats['dropped']['attack_duplicates'] += len(rows) - len(unique)
    rows = unique
    per_loc = {}
    for location, reservoir in sorted(normal.items()):
        kept = [k for k in dict.fromkeys(reservoir.items) if k not in attack_keys]
        per_loc[location] = len(kept)
        rows.extend(dict(location=loc, value=value, label=0, attack_type=None, group=None)
                    for loc, value in kept)
    return rows, per_loc


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--root', default='data/processed')
    parser.add_argument('--sets', nargs='+', choices=SETS, default=list(SETS))
    parser.add_argument('--seed', type=int, default=2026)
    parser.add_argument('--per-location', type=int, default=15000)
    parser.add_argument('--common', type=int, default=3)
    args = parser.parse_args(argv)
    for set_name in args.sets:
        stats = dict(resolution=collections.Counter(), dropped=collections.Counter())
        parts, attacks = slice_set(set_name, args.root, args.seed, args.per_location, stats)
        notes = [f'parts {dict(PARTS)} by seeded hash (seed {args.seed}); normal requests by '
                 'sample_id, resolved attack requests by payload group of the attack value']
        held_values, held_groups = write_parts(set_name, args.root, parts, notes)
        rows, per_loc = train_values(set_name, args.root, parts, attacks, held_values,
                                     held_groups, args.per_location, args.seed, stats,
                                     args.common)
        src = os.path.join(args.root, set_name, 'requests.jsonl.gz')
        with Output(f'{NAME}/train-values/{set_name}', 'values.jsonl.gz', __file__, [src],
                    args.root, notes + [
                        f'normal values sampled up to {args.per_location} per location; '
                        f'normal values in held parts kept if in >= {args.common} train requests',
                        f'free-form field: more than {FREE_FORM_SHARE:.0%} distinct shapes']) as out:
            out.read(len(rows))
            for r in rows:
                out.write(r)
            out.extra = dict(
                resolution=dict(sorted(stats['resolution'].items())),
                dropped=dict(stats['dropped']), normal_per_location=per_loc,
                resolved_attack_requests=len(attacks))
        print(set_name, dict(rows=len(rows), attack=sum(r['label'] for r in rows),
                             dropped=dict(stats['dropped'])), flush=True)


if __name__ == '__main__':
    main()
