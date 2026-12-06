"""Assign sites and attack payloads to train, validation and test, and list dropped requests.

- Sites (the request group) are split by a seeded hash, so a site sits in one split only.
- Payloads are split by payload group (meta.group when a converter sets one, else): the value lowercased with every digit run replaced
  by 0, so near-copies such as 1' OR 1=1 and 2' OR 2=2 land in the same split.
- Normal requests listed by the overlap check are dropped, and so is every exact duplicate
  after its first copy (same method, target, headers and body).

Output: data/processed/splits/assignments.jsonl.gz, one row per site, payload or dropped
request: {kind: site|payload|drop, id, split or reason, ...}.

Usage: python scripts/split.py [--seed 2026]
"""

import argparse
import collections
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Output, read_jsonl  # noqa: E402

NAME = 'splits'
SHARES = (('train', 0.70), ('val', 0.15), ('test', 0.15))
DIGITS = re.compile(r'\d+')


def payload_group(value):
    return DIGITS.sub('0', value.lower())


def split_of(key, seed):
    """train, val or test for a key, from a seeded hash (stable across runs and machines)."""
    digest = hashlib.sha256(f'{seed}:{key}'.encode('utf-8')).digest()
    point = int.from_bytes(digest[:8], 'big') / 2 ** 64
    total = 0.0
    for name, share in SHARES:
        total += share
        if point < total:
            return name
    return SHARES[-1][0]


def request_key(request):
    return hashlib.sha1(json.dumps(
        [request['method'], request['request_target'], request['body'], request['headers']],
        ensure_ascii=False).encode('utf-8')).digest()


def load_splits(root):
    """Read assignments back: (site -> split, payload id -> (split, group), dropped ids)."""
    sites, payloads, dropped = {}, {}, set()
    for row in read_jsonl(os.path.join(root, NAME, 'assignments.jsonl.gz')):
        if row['kind'] == 'site':
            sites[row['id']] = row['split']
        elif row['kind'] == 'payload':
            payloads[row['id']] = (row['split'], row['group'])
        else:
            dropped.add(row['id'])
    return sites, payloads, dropped


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--seed', type=int, default=2026)
    parser.add_argument('--root', default='data/processed')
    args = parser.parse_args(argv)
    legit_path = os.path.join(args.root, 'openappsec-legit', 'requests.jsonl.gz')
    values_path = os.path.join(args.root, 'attack-values', 'values.jsonl.gz')
    excluded_path = os.path.join(args.root, 'overlap', 'excluded.jsonl.gz')
    excluded = {r['id']: r['reason'] for r in read_jsonl(excluded_path)}
    notes = [f'seeded hash split {dict(SHARES)}, seed {args.seed}; sites by group, payloads '
             'by lowercased value with digit runs replaced by 0',
             'dropped: overlap-check ids and exact duplicate normal requests after the first']
    per_split = collections.defaultdict(collections.Counter)
    with Output(NAME, 'assignments.jsonl.gz', __file__, [legit_path, values_path, excluded_path],
                args.root, notes) as out:
        sites = {}
        seen = set()
        for request in read_jsonl(legit_path):
            out.read()
            site = request['group']
            if site not in sites:
                sites[site] = split_of('site:' + site, args.seed)
                out.write(dict(kind='site', id=site, split=sites[site], label=None))
            key = request_key(request)
            if request['sample_id'] in excluded:
                reason = excluded[request['sample_id']]
            elif key in seen:
                reason = 'exact_duplicate'
            else:
                reason = None
            seen.add(key)
            if reason:
                out.skip(reason)
                out.write(dict(kind='drop', id=request['sample_id'], reason=reason, label=None))
            else:
                per_split[sites[site]]['normal_requests'] += 1
        for record in read_jsonl(values_path):
            out.read()
            if record['value_id'] in excluded:
                out.skip('payload_in_test_set')
                continue
            group = (record.get('meta') or {}).get('group') or payload_group(record['value'])
            split = split_of('payload:' + group, args.seed)
            per_split[split]['payloads_label_%s' % record['label']] += 1
            out.write(dict(kind='payload', id=record['value_id'], split=split,
                           group=hashlib.sha1(group.encode('utf-8')).hexdigest()[:16],
                           label=record['label'], attack_type=record['attack_type']))
        site_counts = collections.Counter(sites.values())
        for split in site_counts:
            per_split[split]['sites'] = site_counts[split]
        out.extra = dict(per_split={k: dict(v) for k, v in sorted(per_split.items())})
    print(json.dumps(out.extra, indent=1))


if __name__ == '__main__':
    main()
