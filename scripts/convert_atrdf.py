"""Convert ATRDF (Cisco/Ariel API security challenge) to request records (test set).

Only the four train archives (dataset_{1..4}_train.7z) are read: the val archives have no
labels. Each archive holds one JSON array of {request, response} records. The label is
request.Attack_Tag (absent means benign); label_name keeps the tag. Absolute URLs are reduced
to path and query (kept verbatim, '#' included), header dicts become header lists, and the response is dropped.

The archives are read with py7zr, one at a time; the largest needs about 1.6 GB of memory.

Usage: python scripts/convert_atrdf.py [--raw data/raw/atrdf]
"""

import argparse
import collections
import json
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Output, request_record  # noqa: E402

NAME = 'atrdf'
RAW = 'data/raw/atrdf'
ORIGIN = re.compile(r'^[A-Za-z][A-Za-z0-9+.-]*://[^/?#]*')
ARCHIVE = re.compile(r'^dataset_(\d+)_train\.7z$')
TYPES = {'SQL Injection': 'sqli', 'XSS': 'xss', 'RCE': 'cmdi',
         'Directory Traversal': 'path-traversal', 'Log Forging': 'crlf',
         'LOG4J': 'log4shell', 'Cookie Injection': 'other'}


def relative_target(url):
    """Strip scheme and host and keep the rest verbatim (urlsplit would drop text after an
    unencoded '#', which attack payloads often hold)."""
    match = ORIGIN.match(url)
    if not match:
        return url, False
    rest = url[match.end():]
    return rest if rest.startswith('/') else '/' + rest, True


def read_archive(path):
    """The parsed JSON array held by a one-file .7z archive (extracted to a temporary
    folder, since py7zr 1.x has no in-memory read)."""
    import py7zr
    with tempfile.TemporaryDirectory() as tmp:
        with py7zr.SevenZipFile(path, mode='r') as archive:
            names = [n for n in archive.getnames() if n.endswith('.json')]
            if len(names) != 1:
                raise ValueError(f'{path}: expected one .json member, found {names}')
            archive.extract(path=tmp, targets=names)
        with open(os.path.join(tmp, names[0]), encoding='utf-8') as f:
            return json.load(f)


def convert(record, sample_id, dataset):
    """A request record from one ATRDF record, or None if it has no request."""
    request = record.get('request')
    if not isinstance(request, dict):
        return None
    tag = request.get('Attack_Tag')
    target, was_absolute = relative_target(request.get('url') or '')
    headers = [[n, v] for n, v in (request.get('headers') or {}).items()]
    meta = dict(dataset=dataset)
    if was_absolute:
        meta['original_target'] = request.get('url')
    return request_record(
        sample_id=sample_id, source=NAME, method=request.get('method') or '',
        request_target=target, headers=headers, body=request.get('body') or '',
        label=1 if tag else 0, label_name=tag or 'benign',
        attack_types=[TYPES.get(tag, 'other')] if tag else [], meta=meta)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--raw', default=RAW)
    parser.add_argument('--root', default='data/processed')
    args = parser.parse_args(argv)
    archives = sorted((int(m.group(1)), os.path.join(args.raw, n))
                      for n in os.listdir(args.raw) for m in [ARCHIVE.match(n)] if m)
    if not archives:
        raise FileNotFoundError(f'no dataset_N_train.7z in {args.raw}')
    notes = ['train archives only (val labels are hidden); label = request.Attack_Tag, '
             'absent = benign', 'absolute URLs reduced to path and query; response dropped']
    tags = collections.Counter()
    with Output(NAME, 'requests.jsonl.gz', __file__, [p for _, p in archives], args.root,
                notes) as out:
        for dataset, path in archives:
            records = read_archive(path)
            for n, record in enumerate(records):
                out.read()
                converted = convert(record, f'{NAME}:{dataset}:{n}', dataset)
                if converted is None:
                    out.skip('no_request')
                    continue
                tags[f'{dataset}:{converted["label_name"]}'] += 1
                out.write(converted)
            del records
            print(f'dataset {dataset} done', flush=True)
        out.extra = dict(per_dataset_tag=dict(sorted(tags.items())))


if __name__ == '__main__':
    main()
