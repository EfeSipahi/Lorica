"""Convert the 30-day ModSecurity audit logs to request records (test set, detection only).

The logs (ModSecurity 2.9.3 native format, CRS 3.2.3) hold only transactions that matched
some rule, and there is no ground-truth label. A transaction counts as an attack when a
CRS rule tagged with a real attack class matched (sqli, xss, rce, lfi, rfi, php, nodejs,
generic, fixation). Protocol and scanner tags alone do not count, and transactions matched
only by the custom bad-bot rule (444444) or with no attack tag are skipped. There are no
normal requests, so this set gets detection and per-value agreement only.

meta.crs_matches keeps, per matching attack rule, [rule id, attack type, matched variable]
so values can be labeled later (see value_matches). meta.file_probe_only marks transactions
whose only attack hits are rule 930130 on the file path (scanners probing for files).

Usage: python scripts/convert_modsec_logs.py [--raw data/raw/owasp]
"""

import argparse
import collections
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Output, find_files, request_record  # noqa: E402

NAME = 'modsec-30day'
RAW = 'data/raw/owasp'
SECTION = re.compile(r'^--([0-9a-fA-F]{8})-([A-Z])--$')
RULE_ID = re.compile(r'\[id "(\d+)"\]')
TAG = re.compile(r'\[tag "([^"]*)"\]')
VARIABLE = re.compile(r'(?:found within|\bat) ((?:ARGS|ARGS_GET|ARGS_POST|ARGS_NAMES|REQUEST_HEADERS|'
                      r'REQUEST_COOKIES|REQUEST_COOKIES_NAMES|REQUEST_FILENAME|REQUEST_BASENAME|'
                      r'REQUEST_URI|REQUEST_URI_RAW|REQUEST_LINE|QUERY_STRING|REQUEST_BODY|XML|'
                      r'FILES|FILES_NAMES|TX)(?::[^\s]*?)?)(?:[.:]?\s|[.:]?$)')
TYPES = {'attack-sqli': 'sqli', 'attack-xss': 'xss', 'attack-rce': 'cmdi',
         'attack-lfi': 'path-traversal', 'attack-rfi': 'other',
         'attack-injection-php': 'other', 'attack-nodejs': 'other',
         'attack-generic': 'other', 'attack-fixation': 'other'}
FILE_PROBE_RULE = '930130'


def parse_message(line):
    """(rule id, attack type or None, matched variable or None) of one ModSecurity message."""
    rule = RULE_ID.search(line)
    types = [TYPES[t] for t in TAG.findall(line) if t in TYPES]
    variable = VARIABLE.search(line)
    return (rule.group(1) if rule else None, types[0] if types else None,
            variable.group(1).rstrip(':.') if variable else None)


def transactions(path):
    """Yield {section letter: [lines]} for each transaction in an audit log file."""
    current, letter = None, None
    with open(path, encoding='utf-8', errors='replace', newline='') as f:
        for raw in f:
            line = raw.rstrip('\n')
            match = SECTION.match(line)
            if match:
                letter = match.group(2)
                if letter == 'A':
                    current = collections.defaultdict(list)
                elif letter == 'Z':
                    if current is not None:
                        yield current
                    current = None
                continue
            if current is not None and letter:
                current[letter].append(line)


def request_from_section_b(lines):
    """(method, target, http version, headers) from section B lines."""
    lines = [l for l in lines]
    while lines and not lines[-1].strip():
        lines.pop()
    first = lines[0].split(' ') if lines else ['']
    method = first[0]
    version = first[-1] if len(first) > 2 and first[-1].startswith('HTTP/') else None
    target = ' '.join(first[1:-1] if version else first[1:])
    headers = []
    for line in lines[1:]:
        if ':' in line:
            name, value = line.split(':', 1)
            headers.append([name.strip(), value.lstrip()])
    return method, target, version, headers


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--raw', default=RAW)
    parser.add_argument('--root', default='data/processed')
    args = parser.parse_args(argv)
    paths = find_files(args.raw, 'modsec_audit.anon.log')
    notes = ['no ground truth: attack = at least one CRS rule with a real attack tag; '
             'transactions without one are skipped, so there are no normal requests',
             'meta.crs_matches: [rule id, attack type, matched variable] per attack message',
             'meta.file_probe_only: only rule 930130 on the file path matched']
    variables = collections.Counter()
    with Output(NAME, 'requests.jsonl.gz', __file__, paths, args.root, notes) as out:
        for path in paths:
            day = os.path.basename(os.path.dirname(path))
            for n, tx in enumerate(transactions(path)):
                out.read()
                if 'B' not in tx:
                    out.skip('no_request_section')
                    continue
                matches = [parse_message(l) for l in tx.get('H', []) if l.startswith('Message:')]
                attack = [m for m in matches if m[1]]
                if not attack:
                    rules = {m[0] for m in matches}
                    out.skip('bad_bot_rule_only' if rules == {'444444'} else 'no_attack_tag')
                    continue
                method, target, version, headers = request_from_section_b(tx['B'])
                body = '\n'.join(tx.get('C', [])).rstrip('\n')
                file_probe = all(m[0] == FILE_PROBE_RULE for m in attack)
                variables.update((m[2] or 'none').split(':')[0] for m in attack)
                out.write(request_record(
                    sample_id=f'{NAME}:{day}:{n}', source=NAME, method=method,
                    request_target=target, headers=headers, body=body, label=1,
                    label_name='crs-attack', http_version=version,
                    attack_types=sorted({m[1] for m in attack}),
                    meta=dict(crs_matches=[list(m) for m in attack],
                              file_probe_only=file_probe, day=day)))
        out.extra = dict(attack_variables=dict(variables.most_common()))


if __name__ == '__main__':
    main()
