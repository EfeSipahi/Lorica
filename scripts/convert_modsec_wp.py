"""Convert ModSec-WP (one xlsx, one row per ModSecurity message) to request records.

Rows are grouped by transaction_id into one request each. Only the request line, Host,
User-Agent and body are in the data. The label column is per attack scenario: a
transaction is an attack if any of its rows has a label other than normal (20 transactions
mix normal and rce rows). Brute-force logins are kept with meta.bruteforce so they can be
reported on their own. meta.dup_key (hash of method, URL and body) lets the evaluation
drop the heavy duplication (9,105 normal transactions hold only 1,148 distinct requests).
meta.crs_matches holds [rule id, attack type, matched variable] from full_message_line.

Read with the standard library: the xlsx is a zip; the sheet is streamed with iterparse.

Usage: python scripts/convert_modsec_wp.py [--raw data/raw/modsec-wp]
"""

import argparse
import collections
import hashlib
import json
import os
import re
import sys
import zipfile
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Output, request_record  # noqa: E402
from convert_modsec_logs import parse_message  # noqa: E402

NAME = 'modsec-wp'
RAW = 'data/raw/modsec-wp'
NS = '{http://schemas.openxmlformats.org/spreadsheetml/2006/main}'
KEEP = ('request_line', 'request_line_method', 'request_line_url', 'request_line_protocol',
        'request_host', 'request_useragent', 'request_body')
CELL_REF = re.compile(r'([A-Z]+)\d+')
TYPES = {'sqli': 'sqli', 'xss': 'xss', 'rce': 'cmdi', 'fileinclusion-ldf': 'path-traversal',
         'bruteforce': 'other'}


def shared_strings(archive):
    if 'xl/sharedStrings.xml' not in archive.namelist():
        return []
    root = ET.fromstring(archive.read('xl/sharedStrings.xml'))
    return [''.join(t.text or '' for t in si.iter(NS + 't')) for si in root.iter(NS + 'si')]


def sheet_rows(path):
    """Yield each sheet row as a dict {header: text}."""
    with zipfile.ZipFile(path) as archive:
        strings = shared_strings(archive)
        sheets = sorted(n for n in archive.namelist() if n.startswith('xl/worksheets/sheet'))
        header = None
        with archive.open(sheets[0]) as f:
            for _, element in ET.iterparse(f, events=('end',)):
                if element.tag != NS + 'row':
                    continue
                cells = {}
                for c in element.iter(NS + 'c'):
                    column = CELL_REF.match(c.get('r', '')).group(1)
                    if c.get('t') == 'inlineStr':
                        text = ''.join(t.text or '' for t in c.iter(NS + 't'))
                    else:
                        v = c.find(NS + 'v')
                        text = v.text if v is not None else ''
                        if c.get('t') == 's' and text:
                            text = strings[int(text)]
                    cells[column] = text or ''
                element.clear()
                if header is None:
                    header = cells
                    continue
                yield {name: cells.get(column, '') for column, name in header.items()}


def blank(text):
    return '' if text in (None, '-') else text


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--raw', default=RAW)
    parser.add_argument('--root', default='data/processed')
    args = parser.parse_args(argv)
    paths = sorted(os.path.join(args.raw, n) for n in os.listdir(args.raw) if n.endswith('.xlsx'))
    if len(paths) != 1:
        raise FileNotFoundError(f'expected one .xlsx in {args.raw}, found {paths}')
    first, labels, matches, order = {}, collections.defaultdict(set), collections.defaultdict(list), []
    rows = 0
    for row in sheet_rows(paths[0]):
        rows += 1
        tx = row['transaction_id']
        if tx not in first:  # keep only request fields; response bodies are large
            first[tx] = {k: row.get(k, '') for k in KEEP}
            order.append(tx)
        labels[tx].add(row['label'].strip().lower())
        match = parse_message(row.get('full_message_line', ''))
        if match[1]:
            matches[tx].append(list(match))
    notes = ['one request per transaction_id; attack if any row label is not normal',
             'only request line, Host, User-Agent and body exist in the data',
             'meta.bruteforce marks brute-force logins; meta.dup_key marks duplicates']
    with Output(NAME, 'requests.jsonl.gz', __file__, paths, args.root, notes) as out:
        out.read(rows)
        mixed = 0
        for tx in order:
            row = first[tx]
            attacks = sorted(labels[tx] - {'normal'})
            unknown = [a for a in attacks if a not in TYPES]
            if unknown:
                out.skip('unknown_label')
                continue
            mixed += bool(attacks) and 'normal' in labels[tx]
            method = row['request_line_method'] or row['request_line'].split(' ')[0]
            target = row['request_line_url']
            body = blank(row.get('request_body'))
            headers = [['Host', row['request_host']], ['User-Agent', row['request_useragent']]]
            headers = [h for h in headers if blank(h[1])]
            key = hashlib.sha1(json.dumps([method, target, body]).encode('utf-8')).hexdigest()[:16]
            out.write(request_record(
                sample_id=f'{NAME}:{tx}', source=NAME, method=method, request_target=target,
                headers=headers, body=body, label=1 if attacks else 0,
                label_name='+'.join(attacks) if attacks else 'normal',
                http_version=blank(row.get('request_line_protocol')) or None,
                attack_types=sorted({TYPES[a] for a in attacks}),
                meta=dict(scenarios=attacks, bruteforce=attacks == ['bruteforce'],
                          dup_key=key, crs_matches=matches[tx])))
        out.extra = dict(rows=rows, transactions=len(order), mixed_normal_and_attack=mixed)


if __name__ == '__main__':
    main()
