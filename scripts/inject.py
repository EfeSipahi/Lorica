"""Build training requests: real normal requests with one value replaced.

Three kinds of request go into each split (train, val, test):
- normal: every kept open-appsec request, untouched, label 0;
- attack: a copy of a normal request with one value replaced by an attack payload, label 1;
- swap: the same injection with a benign value instead of a payload, label 0 (the control
  set: if a model flags these, it learned the injection, not the attack).

Envelopes, payloads and swap values all come from the same split, so no site and no
payload group crosses splits. Every injected request has meta.injection, which names the
replaced value by its value_index in extract_values.extract(request); phase 4 labels that
value 1 (attacks) and every other value 0.

Output: data/processed/injected/<split>/requests.jsonl.gz and manifest.json.

--path-weight W sets the path's location weight to W for the --path-types attack types only
(default sqli and xss; phase 6 variant), and --name writes to another folder.

Usage: python scripts/inject.py [--seed 2026] [--path-weight 0.3 --name injected-path]
"""

import argparse
import bisect
import collections
import copy
import json
import os
import random
import sys
from urllib.parse import quote, quote_plus
from xml.sax.saxutils import escape as xml_escape

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import ATTACK_TYPES, Output, read_jsonl  # noqa: E402
from extract_values import extract, percent_decode  # noqa: E402
from split import SHARES, load_splits  # noqa: E402

NAME = 'injected'
SPLITS = [name for name, _ in SHARES]

# Where payloads go: target share and the attack types allowed there (design doc section 5).
LOCATIONS = {
    'query': (0.39, ATTACK_TYPES - {'xxe'}),
    'body-form': (0.20, ATTACK_TYPES - {'xxe'}),
    'body-json': (0.10, ATTACK_TYPES - {'xxe', 'ssi'}),
    'path': (0.10, {'path-traversal', 'xss', 'sqli', 'cmdi', 'crlf', 'other'}),
    'cookie': (0.08, {'sqli', 'xss', 'cmdi', 'path-traversal', 'log4shell', 'crlf'}),
    'header': (0.08, {'cmdi', 'log4shell', 'sqli', 'xss', 'crlf'}),
    'body-raw': (0.05, {'xxe'}),
}
INJECT_HEADERS = ('User-Agent', 'Referer', 'X-Api-Version')
TRAIN_CAP = 8000          # payloads per attack type in train; val and test scale by share
RARE = 500                # a type with fewer payloads in a split is used twice
MINIMAL_SHARE = 0.3       # query and form payloads with minimal encoding
SWAP_RATIO = 0.5          # swap requests per attack request
POOLS = (('out-of-place', 0.45), ('length-matched', 0.45), ('hard', 0.10))
HARD_MAX_USES = 10
BANK_SIZE = 20000         # benign values kept per split and location for swaps
COOKIE_SAFE = "!#$&'()*/:<=>?@[]^`{|}~"


# ---------- encoding ----------

def encode_form(value, minimal):
    """Form-encode a value. Minimal encoding escapes only what would break the pair."""
    if not minimal:
        return quote_plus(value, safe='')
    out = []
    for ch in value:
        if ch == ' ':
            out.append('+')
        elif ch in '%&#+' or ord(ch) < 0x21 or ord(ch) > 0x7e:
            out.append(quote(ch, safe=''))
        else:
            out.append(ch)
    return ''.join(out)


def encode_cookie(value):
    return quote(value, safe=COOKIE_SAFE)


def encode_path(value):
    return quote(value, safe='/')


def has_surrogate(text):
    """True if text holds an unpaired surrogate (from a JSON \\uD8xx escape); such text
    cannot be written as UTF-8."""
    return any('\ud800' <= ch <= '\udfff' for ch in text)


def header_safe(value):
    return not any(ch in value for ch in '\r\n\0')


# ---------- request edits ----------

def find_header(headers, name):
    for i, (n, _) in enumerate(headers):
        if n.lower() == name.lower():
            return i
    return -1


def set_header(headers, name, value):
    """Replace the first header with this name, or add it. Returns True if it was added."""
    i = find_header(headers, name)
    if i >= 0:
        headers[i] = [headers[i][0], value]
        return False
    headers.append([name, value])
    return True


def fix_length(request):
    i = find_header(request['headers'], 'Content-Length')
    if i >= 0:
        request['headers'][i][1] = str(len(request['body'].encode('utf-8')))


def json_name(path):
    name = ''
    for key in path:
        if isinstance(key, int):
            name += f'[{key}]'
        else:
            name = f'{name}.{key}' if name else str(key)
    return name or None


def json_leaves(node, path=()):
    if isinstance(node, dict):
        for key, child in node.items():
            yield from json_leaves(child, path + (key,))
    elif isinstance(node, list):
        for i, child in enumerate(node):
            yield from json_leaves(child, path + (i,))
    elif node is not None:
        yield path


def replace_pair(text, rnd, encoded):
    """Replace the value of one random name=value token in an &-separated text."""
    tokens = text.split('&')
    slots = [i for i, t in enumerate(tokens) if '=' in t and t.split('=', 1)[0]]
    if not slots:
        return None, None
    i = rnd.choice(slots)
    name = tokens[i].split('=', 1)[0]
    tokens[i] = name + '=' + encoded
    return '&'.join(tokens), percent_decode(name, True)[0]


def inject(request, location, value, rnd, names):
    """Return (new request, expected (location, name), info) or None if the slot is missing.

    names: query parameter names of the envelope's site, used when a query has no pair.
    """
    new = copy.deepcopy(request)
    info = dict(location=location, slot_added=False, encoding='none', method_changed=False)
    expect_name = None
    if location in ('query', 'body-form'):
        minimal = rnd.random() < MINIMAL_SHARE
        info['encoding'] = 'minimal' if minimal else 'full'
        encoded = encode_form(value, minimal)
        if location == 'query':
            target = new['request_target']
            path, _, query = target.partition('?')
            replaced, expect_name = replace_pair(query, rnd, encoded) if query else (None, None)
            if replaced is None:
                if not names:
                    return None
                expect_name = rnd.choice(names)
                replaced = (query + '&' if query else '') + quote_plus(expect_name, safe='') \
                    + '=' + encoded
                info['slot_added'] = True
            new['request_target'] = path + '?' + replaced
        else:
            replaced, expect_name = replace_pair(new['body'], rnd, encoded)
            if replaced is None:
                return None
            new['body'] = replaced
    elif location == 'body-json':
        try:
            data = json.loads(new['body'].strip())
        except ValueError:
            return None
        leaves = list(json_leaves(data))
        if not leaves or not isinstance(data, (dict, list)):
            return None
        path = rnd.choice(leaves)
        node = data
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = value
        new['body'] = json.dumps(data, ensure_ascii=False, separators=(',', ':'))
        info['encoding'] = 'json'
        expect_name = json_name(path)
    elif location == 'path':
        path, sep, query = new['request_target'].partition('?')
        head = path.rsplit('/', 1)[0] if '/' in path else ''
        new['request_target'] = head + '/' + encode_path(value) + sep + query
        info['encoding'] = 'path'
    elif location == 'cookie':
        i = find_header(new['headers'], 'Cookie')
        if i < 0:
            return None
        tokens = new['headers'][i][1].split(';')
        slots = [k for k, t in enumerate(tokens) if '=' in t and t.split('=', 1)[0].strip()]
        if not slots:
            return None
        k = rnd.choice(slots)
        name = tokens[k].split('=', 1)[0]
        tokens[k] = name + '=' + encode_cookie(value)
        new['headers'][i][1] = ';'.join(tokens)
        info['encoding'] = 'cookie'
        expect_name = percent_decode(name.strip(), True)[0]
    elif location == 'header':
        if not header_safe(value):
            return None
        name = rnd.choice(INJECT_HEADERS)
        info['slot_added'] = set_header(new['headers'], name, value)
        expect_name = name
    elif location == 'body-raw':
        new['body'] = value
        set_header(new['headers'], 'Content-Type', 'application/xml')
        if new['method'] in ('GET', 'HEAD'):
            new['method'] = 'POST'
            info['method_changed'] = True
    else:
        raise ValueError(location)
    texts = [new['request_target'], new['body']] + [v for _, v in new['headers']]
    if any(has_surrogate(t) for t in texts):
        return None
    if new['body'] != request['body']:
        fix_length(new)
    return new, (location, expect_name), info


def locate(new, location, name, value):
    """value_index of the injected value in extract(new), or None if it is not found."""
    for v in extract(new):
        if v['location'] != location:
            continue
        if location == 'path':
            if v['value'].endswith(value):
                return v['value_index']
        elif location == 'header':
            if v['name'].lower() == name.lower() and v['value'] == value:
                return v['value_index']
        elif location == 'body-raw':
            if v['value'] == value:
                return v['value_index']
        elif v['name'] == name and v['value'] == value:
            return v['value_index']
    return None


# ---------- pass 1: envelopes, names and a bank of benign values ----------

class Reservoir:
    def __init__(self, size, rnd):
        self.size, self.rnd, self.seen, self.items = size, rnd, 0, []

    def add(self, item):
        self.seen += 1
        if len(self.items) < self.size:
            self.items.append(item)
        else:
            j = self.rnd.randrange(self.seen)
            if j < self.size:
                self.items[j] = item


def scan(legit_path, sites, dropped, rnd):
    slots = {s: collections.defaultdict(list) for s in SPLITS}
    names = collections.defaultdict(set)
    bank = {s: collections.defaultdict(lambda: Reservoir(BANK_SIZE, rnd)) for s in SPLITS}
    for index, request in enumerate(read_jsonl(legit_path)):
        if request['sample_id'] in dropped:
            continue
        site = request['group']
        split = sites[site]
        locations = set()
        for v in extract(request):
            locations.add(v['location'])
            if v['location'] == 'query' and len(names[site]) < 200:
                names[site].add(v['name'])
            if not has_surrogate(v['value']):
                bank[split][v['location']].add((v['value'], site))
        for location in LOCATIONS:
            if location in ('query', 'path', 'header', 'body-raw') or location in locations:
                slots[split][location].append(index)
    return slots, {k: sorted(v) for k, v in names.items()}, bank


# ---------- jobs ----------

def location_weight(location, attack_type, path_weight=None, path_types=()):
    if location == 'path' and path_weight is not None and attack_type in path_types:
        return path_weight
    return LOCATIONS[location][0]


def payload_jobs(split, payloads, slots, rnd, stats, path_weight=None, path_types=()):
    cap = round(TRAIN_CAP * dict(SHARES)[split] / dict(SHARES)['train'])
    by_type = collections.defaultdict(list)
    for p in payloads:
        by_type[p['attack_type']].append(p)
    jobs = []
    for attack_type in sorted(by_type):
        items = by_type[attack_type][:]
        rnd.shuffle(items)
        items = items[:cap]
        rounds = 2 if len(by_type[attack_type]) < RARE else 1
        for _ in range(rounds):
            for p in items:
                allowed = [loc for loc, (_, types) in LOCATIONS.items()
                           if attack_type in types and slots[loc]
                           and (loc != 'header' or header_safe(p['value']))]
                if not allowed:
                    stats['no_location_for_type'] += 1
                    continue
                location = rnd.choices(allowed, [location_weight(loc, attack_type, path_weight,
                                                                 path_types)
                                                 for loc in allowed])[0]
                jobs.append(dict(kind='attack', location=location, value=p['value'],
                                 attack_type=attack_type, payload_id=p['value_id'],
                                 envelope=rnd.choice(slots[location])))
    return jobs


class SwapValues:
    """Benign values for swap requests, from three pools."""

    def __init__(self, bank, hard, attack_lengths, rnd):
        self.bank, self.rnd = bank, rnd
        self.hard = list(hard)
        self.hard_uses = collections.Counter()
        merged = sorted((len(v), v, site) for r in bank.values() for v, site in r.items)
        self.by_length = merged
        self.lengths = [m[0] for m in merged]
        self.attack_lengths = attack_lengths

    def out_of_place(self, location, site):
        items = self.bank.get('query' if location == 'body-raw' else location)
        items = items.items if items else []
        for _ in range(20):
            if not items:
                break
            value, other = self.rnd.choice(items)
            if other != site:
                return value
        return None

    def length_matched(self):
        if not self.lengths:
            return None
        target = self.rnd.choice(self.attack_lengths)
        lo = bisect.bisect_left(self.lengths, int(target * 0.8))
        hi = bisect.bisect_right(self.lengths, int(target * 1.25) + 1)
        if lo >= hi:
            lo = min(lo, len(self.lengths) - 1)
            hi = lo + 1
        return self.by_length[self.rnd.randrange(lo, hi)][1]

    def hard_value(self, location):
        options = [h for h in self.hard if self.hard_uses[h['value_id']] < HARD_MAX_USES
                   and (location != 'header' or header_safe(h['value']))]
        if not options:
            return None, None
        h = self.rnd.choice(options)
        self.hard_uses[h['value_id']] += 1
        return h['value'], h['value_id']

    def pick(self, location, site):
        pool = self.rnd.choices([p for p, _ in POOLS], [w for _, w in POOLS])[0]
        value, value_id = None, None
        if pool == 'hard':
            value, value_id = self.hard_value(location)
            if value is None:
                pool = 'out-of-place'
        if pool == 'length-matched':
            value = self.length_matched()
        if pool == 'out-of-place':
            value = self.out_of_place(location, site)
        if value is not None and location == 'body-raw':
            value = ('<?xml version="1.0" encoding="UTF-8"?>\n<data>' + xml_escape(value)
                     + '</data>')
        return pool, value, value_id


def swap_jobs(split, attack_jobs, slots, rnd):
    jobs = []
    for _ in range(int(len(attack_jobs) * SWAP_RATIO)):
        location = rnd.choice(attack_jobs)['location']
        jobs.append(dict(kind='swap', location=location, envelope=rnd.choice(slots[location])))
    return jobs


# ---------- main ----------

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--seed', type=int, default=2026)
    parser.add_argument('--root', default='data/processed')
    parser.add_argument('--name', default=NAME, help='output folder under the root')
    parser.add_argument('--path-weight', type=float,
                        help='path location weight for --path-types (default: unchanged)')
    parser.add_argument('--path-types', nargs='+', default=['sqli', 'xss'])
    args = parser.parse_args(argv)
    rnd = random.Random(args.seed)
    legit_path = os.path.join(args.root, 'openappsec-legit', 'requests.jsonl.gz')
    values_path = os.path.join(args.root, 'attack-values', 'values.jsonl.gz')
    splits_path = os.path.join(args.root, 'splits', 'assignments.jsonl.gz')
    sites, payload_split, dropped = load_splits(args.root)

    payloads = {s: [] for s in SPLITS}
    hard = {s: [] for s in SPLITS}
    for record in read_jsonl(values_path):
        if record['value_id'] not in payload_split:
            continue  # excluded by the overlap check
        split = payload_split[record['value_id']][0]
        (payloads if record['label'] == 1 else hard)[split].append(record)

    print('pass 1: scanning envelopes', flush=True)
    slots, names, bank = scan(legit_path, sites, dropped, rnd)
    stats = {s: collections.Counter() for s in SPLITS}
    jobs = collections.defaultdict(list)
    plan = {}
    for split in SPLITS:
        attacks = payload_jobs(split, payloads[split], slots[split], rnd, stats[split],
                               args.path_weight, set(args.path_types))
        swaps = swap_jobs(split, attacks, slots[split], rnd)
        pool = SwapValues(bank[split], hard[split], [len(a['value']) for a in attacks], rnd)
        plan[split] = pool
        for n, job in enumerate(attacks + swaps):
            job['id'] = n
            job['split'] = split
            jobs[job['envelope']].append(job)

    print('pass 2: writing requests', flush=True)
    notes = [f'seed {args.seed}; location mix {{{", ".join(f"{k}: {v[0]}" for k, v in LOCATIONS.items())}}}',
             f'types capped at {TRAIN_CAP} payloads in train (scaled by share in val/test); '
             f'types with fewer than {RARE} payloads in a split are used twice',
             f'swap requests: {SWAP_RATIO} per attack request; pools {dict(POOLS)}; '
             f'hard values used at most {HARD_MAX_USES} times',
             'meta.injection.value_index points at the replaced value in '
             'extract_values.extract(request)']
    if args.path_weight is not None:
        notes.append(f'path weight {args.path_weight} for {", ".join(sorted(args.path_types))}')
    inputs = [legit_path, values_path, splits_path]
    outputs = {s: Output(f'{args.name}/{s}', 'requests.jsonl.gz', __file__, inputs, args.root, notes)
               for s in SPLITS}
    failures = {s: [] for s in SPLITS}
    per = {s: collections.defaultdict(collections.Counter) for s in SPLITS}
    for out in outputs.values():
        out.__enter__()
    try:
        for index, request in enumerate(read_jsonl(legit_path)):
            if request['sample_id'] in dropped:
                continue
            split = sites[request['group']]
            out = outputs[split]
            out.read()
            out.write(request)
            for job in jobs.get(index, ()):
                job_rnd = random.Random(f'{args.seed}:{split}:{job["kind"]}:{job["id"]}')
                location = job['location']
                if job['kind'] == 'attack':
                    value, pool, value_id = job['value'], None, job['payload_id']
                else:
                    pool, value, value_id = plan[split].pick(location, request['group'])
                    if value is None:
                        stats[split]['swap_no_value'] += 1
                        continue
                result = inject(request, location, value, job_rnd, names.get(request['group']))
                if result is None:
                    stats[split][f'{job["kind"]}_no_slot'] += 1
                    continue
                new, (loc, name), info = result
                value_index = locate(new, loc, name, value)
                if value_index is None:
                    stats[split][f'{job["kind"]}_not_found'] += 1
                    if len(failures[split]) < 5:
                        failures[split].append(dict(location=loc, name=name,
                                                    value=value[:200]))
                    continue
                attack = job['kind'] == 'attack'
                info.update(kind=job['kind'], name=name, value_index=value_index,
                            envelope_id=request['sample_id'], value_id=value_id, pool=pool,
                            value_length=len(value),
                            envelope_size=len(request['request_target']) + len(request['body']),
                            size_delta=len(new['request_target']) + len(new['body'])
                            - len(request['request_target']) - len(request['body']))
                new.update(sample_id=f'{request["sample_id"]}:{job["kind"]}{job["id"]}',
                           label=1 if attack else 0,
                           label_name='injected' if attack else 'swap',
                           attack_types=[job['attack_type']] if attack else [],
                           meta=dict(request.get('meta') or {}, injection=info))
                out.write(new)
                per[split][job['kind']][loc] += 1
                if not attack:
                    per[split]['swap_pool'][pool] += 1
                per[split]['slot_added_' + job['kind']][str(info['slot_added'])] += 1
        for split, out in outputs.items():
            for reason, n in stats[split].items():
                out.skip(reason, n)
            out.extra = dict(
                attack_locations=dict(per[split]['attack']),
                swap_locations=dict(per[split]['swap']),
                swap_pools=dict(per[split]['swap_pool']),
                slot_added=dict(attack=dict(per[split]['slot_added_attack']),
                                swap=dict(per[split]['slot_added_swap'])),
                not_found_examples=failures[split])
    except BaseException as exc:
        for out in outputs.values():
            out.__exit__(type(exc), exc, exc.__traceback__)
        raise
    for out in outputs.values():
        out.__exit__(None, None, None)
    print(json.dumps({s: dict(written=outputs[s].counts['written'],
                              labels=dict(outputs[s].labels),
                              skipped=dict(outputs[s].skipped)) for s in SPLITS}, indent=1))


if __name__ == '__main__':
    main()
