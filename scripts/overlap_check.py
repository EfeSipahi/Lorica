"""Find training data that also appears in a test set (CSIC, ECML, ModSec-WP, SR-BH, ATRDF,
30-day ModSec logs).

Two checks:
- attack values: a merged attack value equal to any value extracted from a test request
  (decoded once, same rules as the model) is excluded;
- normal requests: an open-appsec request with the same method, target and body as a test
  request is excluded.

The training side is held in memory as hashes and the test sets are streamed, so the large
test sets fit. Test sets not converted yet are skipped and listed in the manifest.

Nothing is deleted. The excluded ids are written to data/processed/overlap/excluded.jsonl.gz
and later steps skip them.

Usage: python scripts/overlap_check.py
"""

import argparse
import collections
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Output, read_jsonl  # noqa: E402
from extract_values import extract  # noqa: E402

TEST_SETS = ['csic-2010', 'ecml-pkdd-2007', 'modsec-wp', 'sr-bh-2020', 'atrdf', 'modsec-30day']
NAME = 'overlap'


def request_key(request):
    return (request['method'], request['request_target'], request['body'])


def digest(obj):
    text = obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False)
    return hashlib.blake2b(text.encode('utf-8', 'surrogatepass'), digest_size=12).digest()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--root', default='data/processed')
    args = parser.parse_args(argv)
    test_paths = {t: os.path.join(args.root, t, 'requests.jsonl.gz') for t in TEST_SETS}
    missing = [t for t, p in test_paths.items() if not os.path.exists(p)]
    test_paths = {t: p for t, p in test_paths.items() if t not in missing}
    attack_path = os.path.join(args.root, 'attack-values', 'values.jsonl.gz')
    legit_path = os.path.join(args.root, 'openappsec-legit', 'requests.jsonl.gz')
    attack_ids, legit_ids = collections.defaultdict(list), collections.defaultdict(list)
    attack_text = {}
    for record in read_jsonl(attack_path):
        key = digest(record['value'])
        attack_ids[key].append(record['value_id'])
        attack_text.setdefault(key, record['value'][:200])
    for request in read_jsonl(legit_path):
        legit_ids[digest(request_key(request))].append(request['sample_id'])
    attack_hits, legit_hits = collections.defaultdict(set), collections.defaultdict(set)
    test_requests = collections.Counter()
    for name, path in test_paths.items():
        for request in read_jsonl(path):
            test_requests[name] += 1
            key = digest(request_key(request))
            if key in legit_ids:
                legit_hits[key].add(name)
            for value in extract(request):
                key = digest(value['value'])
                if key in attack_ids:
                    attack_hits[key].add(name)
        print(f'{name}: {test_requests[name]} requests read', flush=True)
    by_reason = collections.Counter()
    examples = collections.defaultdict(list)
    notes = ['ids listed here are excluded from training; source files are not changed']
    if missing:
        notes.append('test sets not converted, not checked: ' + ', '.join(missing))
    with Output(NAME, 'excluded.jsonl.gz', __file__,
                [attack_path, legit_path] + list(test_paths.values()), args.root, notes) as out:
        out.read(sum(test_requests.values()))
        for key, sets in attack_hits.items():
            reason = 'attack_value_in_' + '+'.join(sorted(sets))
            by_reason[reason] += len(attack_ids[key])
            if len(examples[reason]) < 10:
                examples[reason].append(attack_text[key])
            for value_id in attack_ids[key]:
                out.write(dict(id=value_id, kind='attack-value', reason=reason, label=None))
        for key, sets in legit_hits.items():
            reason = 'legit_request_in_' + '+'.join(sorted(sets))
            by_reason[reason] += len(legit_ids[key])
            for sample_id in legit_ids[key]:
                out.write(dict(id=sample_id, kind='request', reason=reason, label=None))
        out.extra = dict(excluded_by_reason=dict(sorted(by_reason.items())),
                         examples=dict(examples), test_requests=dict(test_requests),
                         skipped_sets=missing)
    print(dict(by_reason))


if __name__ == '__main__':
    main()
