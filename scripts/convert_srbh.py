"""Convert SR-BH 2020 (CSV, multi-label CAPEC columns) to request records, with X-WAD labels.

Each row becomes one request: method, request_http_request as the target, the header
columns as headers (empty ones left out) and request_body. label is 1 when any attack
column is set (000 - Normal never combines with an attack). meta.capec lists the CAPEC
names; attack_types maps them to the common vocabulary (unmappable ones become other).

X-WAD (mislabeled_indexes.csv) lists 0-based row positions whose label it flips; it gives
no new attack type. meta.xwad_label holds the label after the flip for every row, so the
evaluation can score both label sets.

Usage: python scripts/convert_srbh.py [--raw data/raw/sr-bh-2020]
"""

import argparse
import collections
import csv
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Output, find_files, request_record  # noqa: E402

NAME = 'sr-bh-2020'
RAW = 'data/raw/sr-bh-2020'
HEADERS = [('host', 'Host'), ('user_agent', 'User-Agent'), ('referer', 'Referer'),
           ('origin', 'Origin'), ('cookie', 'Cookie'), ('content_type', 'Content-Type'),
           ('accept', 'Accept'), ('accept_language', 'Accept-Language'),
           ('accept_encoding', 'Accept-Encoding'), ('do_not_track', 'DNT'),
           ('connection', 'Connection')]
NORMAL = '000 - Normal'
TYPES = {'066': 'sqli', '126': 'path-traversal', '034': 'crlf', '088': 'cmdi', '248': 'cmdi',
         '242': 'other', '194': 'other', '272': 'other', '274': 'other', '310': 'other',
         '153': 'other', '016': 'other', '033': 'other'}


def capec_code(column):
    return column.split(' - ', 1)[0].strip().zfill(3)


def read_flips(path):
    with open(path, newline='', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        return {int(row['original_index']) for row in reader}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--raw', default=RAW)
    parser.add_argument('--root', default='data/processed')
    args = parser.parse_args(argv)
    data_path = find_files(args.raw, 'data_capec_multilabel.csv')[0]
    flips_path = find_files(args.raw, 'mislabeled_indexes.csv')[0]
    flips = read_flips(flips_path)
    csv.field_size_limit(1 << 30)
    notes = ['label 1 when any CAPEC attack column is set; meta.capec keeps the names',
             'meta.xwad_label: label after the X-WAD flip (mislabeled_indexes.csv, 0-based '
             'row positions); X-WAD gives no attack type',
             'header columns become headers; other headers were not stored in the data']
    flip_counts = collections.Counter()
    with Output(NAME, 'requests.jsonl.gz', __file__, [data_path, flips_path], args.root,
                notes) as out:
        with open(data_path, newline='', encoding='utf-8', errors='replace') as f:
            reader = csv.DictReader(f)
            label_columns = [c for c in reader.fieldnames if c[:3].strip().isdigit()]
            if NORMAL not in label_columns:
                raise ValueError(f'{NORMAL!r} column not found')
            for index, row in enumerate(reader):
                out.read()
                capec = [c for c in label_columns if c != NORMAL and row[c].strip() == '1']
                label = 1 if capec else 0
                xwad = 1 - label if index in flips else label
                if index in flips:
                    flip_counts[f'{label}->{xwad}'] += 1
                headers = [[name, row[col]] for col, name in HEADERS if row.get(col)]
                out.write(request_record(
                    sample_id=f'{NAME}:{index}', source=NAME,
                    method=row.get('request_http_method') or '',
                    request_target=row.get('request_http_request') or '',
                    headers=headers, body=row.get('request_body') or '', label=label,
                    label_name='attack' if label else 'normal',
                    http_version=row.get('request_http_protocol') or None,
                    attack_types=sorted({TYPES.get(capec_code(c), 'other') for c in capec}),
                    meta=dict(capec=capec, xwad_label=xwad)))
        out.extra = dict(xwad_flips=dict(flip_counts), xwad_ids=len(flips))


if __name__ == '__main__':
    main()
