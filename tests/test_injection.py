"""Splits, injection and the swap set, on small hand-made data."""

import collections
import contextlib
import copy
import gzip
import io
import json
import os
import random
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

import inject  # noqa: E402
import split  # noqa: E402
from common import read_jsonl, request_record, value_record  # noqa: E402
from extract_values import extract, percent_decode  # noqa: E402

PAYLOADS = [
    ("1' OR 1=1--", 'sqli'), ("2' OR 2=2--", 'sqli'), ('a&b=c d+e%f#g', 'sqli'),
    ('<script>alert(1)</script>', 'xss'), ('"><img src=x onerror=alert(2)>', 'xss'),
    ('../../etc/passwd', 'path-traversal'), ('..%2f..%2fwin.ini', 'path-traversal'),
    ('; cat /etc/passwd', 'cmdi'), ('${jndi:ldap://x/a}', 'log4shell'),
    ('<?xml version="1.0"?><!DOCTYPE a [<!ENTITY e SYSTEM "file:///etc/passwd">]><a>&e;</a>',
     'xxe'),
    ('Jamón; ñ', 'xss'),
]


def envelope(site, i):
    kind = i % 4
    headers = [['Host', site], ['User-Agent', 'Mozilla/5.0'],
               ['Cookie', f'sid=abc{i}; theme=dark']]
    body, target, method = '', f'/app/page{i}', 'GET'
    if kind == 0:
        target += f'?id={i}&q=shoes+red'
    elif kind == 1:
        method, body = 'POST', f'name=bob{i}&city=paris'
        headers.append(['Content-Type', 'application/x-www-form-urlencoded'])
        headers.append(['Content-Length', str(len(body))])
    elif kind == 2:
        method, body = 'POST', json.dumps({'user': {'id': i, 'tags': ['a', 'b']}, 'ok': True})
        headers.append(['Content-Type', 'application/json'])
    return request_record(f'openappsec-legit:{site}:{i}', 'openappsec-legit', method, target,
                          headers, body, 0, 'normal', group=site)


def write_jsonl(path, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with gzip.open(path, 'wt', encoding='utf-8') as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + '\n')


class EncodingTests(unittest.TestCase):
    def test_form_round_trip(self):
        for value, _ in PAYLOADS:
            for minimal in (False, True):
                encoded = inject.encode_form(value, minimal)
                self.assertNotIn('&', encoded)
                self.assertEqual(percent_decode(encoded, True)[0], value)

    def test_minimal_keeps_readable_characters(self):
        self.assertEqual(inject.encode_form("<a b='1'>", True), "<a+b='1'>")

    def test_cookie_round_trip(self):
        for value, _ in PAYLOADS:
            encoded = inject.encode_cookie(value)
            self.assertNotIn(';', encoded)
            self.assertNotIn(' ', encoded)
            self.assertEqual(percent_decode(encoded, True)[0], value)


class InjectTests(unittest.TestCase):
    def check(self, request, location, value, names=('id',)):
        before = copy.deepcopy(request)
        for seed in range(5):
            result = inject.inject(request, location, value, random.Random(seed), list(names))
            self.assertIsNotNone(result, (location, value))
            new, (loc, name), info = result
            index = inject.locate(new, loc, name, value)
            self.assertIsNotNone(index, (location, value, new))
            found = extract(new)[index]
            self.assertEqual(found['location'], location)
            if location == 'path':
                self.assertTrue(found['value'].endswith(value))
            else:
                self.assertEqual(found['value'], value)
            self.assertEqual(request, before)  # the envelope is not changed
        return new, info

    def test_every_location(self):
        query, form, js, plain = (envelope('s1', i) for i in range(4))
        for value, _ in PAYLOADS[:-2]:
            self.check(query, 'query', value)
            self.check(form, 'body-form', value)
            self.check(js, 'body-json', value)
            self.check(plain, 'path', value)
            self.check(plain, 'cookie', value)
            self.check(plain, 'header', value)
        new, info = self.check(plain, 'body-raw', PAYLOADS[-2][0])
        self.assertEqual(new['method'], 'POST')
        self.assertTrue(info['method_changed'])

    def test_query_slot_added_only_without_pairs(self):
        plain = envelope('s1', 3)
        new, info = self.check(plain, 'query', 'x y', names=('page',))
        self.assertTrue(info['slot_added'])
        self.assertIn('?page=', new['request_target'])
        self.assertIsNone(inject.inject(plain, 'query', 'x', random.Random(0), []))
        _, info = self.check(envelope('s1', 0), 'query', 'x y')
        self.assertFalse(info['slot_added'])

    def test_header_refuses_newlines(self):
        self.assertIsNone(inject.inject(envelope('s1', 3), 'header', 'a\r\nb', random.Random(0),
                                        []))

    def test_unpaired_surrogate_is_refused(self):
        request = envelope('s1', 2)
        request = dict(request, body='{"a":"\\ud8cf","b":"x"}')
        self.assertIsNone(inject.inject(request, 'body-json', 'v', random.Random(0), []))
        self.assertTrue(inject.has_surrogate(json.loads(request['body'])['a']))
        self.assertFalse(inject.has_surrogate('Jamón \U0001F600'))

    def test_content_length_follows_body(self):
        new, _ = self.check(envelope('s1', 1), 'body-form', 'ü' * 10)
        length = dict(new['headers'])['Content-Length']
        self.assertEqual(int(length), len(new['body'].encode('utf-8')))


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        requests = [envelope(f'site{s}', i) for s in range(12) for i in range(12)]
        requests.append(dict(requests[0], sample_id='openappsec-legit:site0:dup'))
        write_jsonl(os.path.join(self.root, 'openappsec-legit', 'requests.jsonl.gz'), requests)
        values = [value_record(f'v{n}', 'test', 'f', v, 1, t) for n, (v, t) in
                  enumerate(PAYLOADS)]
        values += [value_record(f'v{n + 100}', 'test', 'f', f"1' or {n}={n}", 1, 'sqli')
                   for n in range(40)]
        values += [value_record(f'h{n}', 'test', 'f', f'select a drop of water {n}', 0, None)
                   for n in range(5)]
        write_jsonl(os.path.join(self.root, 'attack-values', 'values.jsonl.gz'), values)
        write_jsonl(os.path.join(self.root, 'overlap', 'excluded.jsonl.gz'), [
            dict(id='v1', kind='attack-value', reason='attack_value_in_csic-2010', label=None),
            dict(id='openappsec-legit:site1:1', kind='request', reason='legit_request_in_csic-2010',
                 label=None)])
        with contextlib.redirect_stdout(io.StringIO()):
            split.main(['--root', self.root])
            inject.main(['--root', self.root])

    def tearDown(self):
        self.tmp.cleanup()

    def rows(self, name):
        return list(read_jsonl(os.path.join(self.root, 'injected', name, 'requests.jsonl.gz')))

    def test_splits_and_drops(self):
        sites, payloads, dropped = split.load_splits(self.root)
        self.assertEqual(len(sites), 12)
        self.assertIn('openappsec-legit:site0:dup', dropped)
        self.assertIn('openappsec-legit:site1:1', dropped)
        self.assertNotIn('v1', payloads)
        self.assertEqual(split.payload_group("1' OR 1=1--"), split.payload_group("2' or 2=2--"))
        self.assertEqual(payloads['v0'][0], split.split_of(
            'payload:' + split.payload_group(PAYLOADS[0][0]), 2026))

    def test_injected_requests(self):
        sites, payloads, dropped = split.load_splits(self.root)
        values = {r['value_id']: r for r in
                  read_jsonl(os.path.join(self.root, 'attack-values', 'values.jsonl.gz'))}
        kinds = collections.Counter()
        for name in ('train', 'val', 'test'):
            for request in self.rows(name):
                self.assertEqual(sites[request['group']], name)
                self.assertNotIn(request['sample_id'], dropped)
                info = request['meta'].get('injection')
                if not info:
                    self.assertEqual(request['label'], 0)
                    kinds['normal'] += 1
                    continue
                kinds[info['kind']] += 1
                value = extract(request)[info['value_index']]
                self.assertEqual(value['location'], info['location'])
                if info['kind'] == 'attack':
                    self.assertEqual(request['label'], 1)
                    self.assertEqual(payloads[info['value_id']][0], name)
                    payload = values[info['value_id']]['value']
                    self.assertTrue(value['value'].endswith(payload))
                    self.assertEqual(request['attack_types'],
                                     [values[info['value_id']]['attack_type']])
                else:
                    self.assertEqual(request['label'], 0)
                    self.assertIn(info['pool'], dict(inject.POOLS))
        self.assertEqual(kinds['normal'], 12 * 12 - 1)
        self.assertGreater(kinds['attack'], 20)
        self.assertGreater(kinds['swap'], 5)

    def test_reproducible(self):
        first = self.rows('train')
        with contextlib.redirect_stdout(io.StringIO()):
            inject.main(['--root', self.root])
        self.assertEqual(first, self.rows('train'))


class ProbeFeatureTests(unittest.TestCase):
    def test_features(self):
        import probe_artifacts
        info = dict(location='query', encoding='minimal', slot_added=True, method_changed=False,
                    envelope_size=99, value_length=10, size_delta=-3)
        row = probe_artifacts.features(info)
        self.assertEqual(row['location=query'], 1.0)
        self.assertEqual(row['encoding=minimal'], 1.0)
        self.assertLess(row['log_size_delta'], 0)
        self.assertEqual(set(row), set(probe_artifacts.MECHANICS + probe_artifacts.LENGTH))


if __name__ == '__main__':
    unittest.main()
