"""Phase 5: converters for the new test sets, the evaluation handlers and the training options,
run on small hand-made copies of each raw format."""

import contextlib
import io
import os
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

import convert_atrdf  # noqa: E402
import convert_modsec_logs  # noqa: E402
import convert_modsec_wp  # noqa: E402
import convert_srbh  # noqa: E402
import evaluate  # noqa: E402
import train_baseline  # noqa: E402
from common import read_jsonl, request_record  # noqa: E402
from extract_values import extract  # noqa: E402

AUDIT_LOG = '''--1a2b3c4d-A--
[27/Jul/2025:10:00:00 +0000] x 1.2.3.4 1 5.6.7.8 80
--1a2b3c4d-B--
GET /shop/item.php?id=1%27+or+1%3D1 HTTP/1.1
Host: example.org
User-Agent: sqlmap

--1a2b3c4d-H--
Message: Warning. detected SQLi using libinjection with fingerprint 's&1' [file "x.conf"] [line "45"] [id "942100"] [msg "SQL Injection Attack Detected via libinjection"] [data "Matched Data: s&1 found within ARGS:id: 1' or 1=1"] [tag "application-multi"] [tag "attack-sqli"]
Message: Warning. Matched phrase "sqlmap" at REQUEST_HEADERS:User-Agent. [id "913100"] [tag "attack-reputation-scanner"]

--1a2b3c4d-Z--

--5e6f7a8b-A--
[27/Jul/2025:10:00:01 +0000] y 1.2.3.4 1 5.6.7.8 80
--5e6f7a8b-B--
GET / HTTP/1.1
User-Agent: BadBot

--5e6f7a8b-H--
Message: Access denied. [id "444444"] [msg "bad bot"]

--5e6f7a8b-Z--

--9c0d1e2f-A--
[27/Jul/2025:10:00:02 +0000] z 1.2.3.4 1 5.6.7.8 80
--9c0d1e2f-B--
POST /.env HTTP/1.1
Host: example.org

--9c0d1e2f-C--
a=1
--9c0d1e2f-H--
Message: Warning. Matched phrase ".env" at REQUEST_FILENAME. [id "930130"] [tag "attack-lfi"]

--9c0d1e2f-Z--
'''

SRBH_CSV = (
    'request_http_method,request_http_request,request_http_protocol,host,user_agent,cookie,'
    'request_body,000 - Normal,066 - SQL Injection,126 - Path Traversal,272 - Protocol\n'
    'GET,/index.php?a=1,HTTP/1.1,test-site.com,Mozilla,,,1,0,0,0\n'
    'GET,/index.php?a=1%27--,HTTP/1.1,test-site.com,Mozilla,s=1,,0,1,0,0\n'
    'POST,/f.php,HTTP/1.1,test-site.com,,,"x=../../etc/passwd",0,0,1,1\n'
)


def quiet(function, *args):
    with contextlib.redirect_stdout(io.StringIO()):
        return function(*args)


def sheet_xml(rows):
    """A worksheet with inline strings, except cells marked ('s', index) use sharedStrings."""
    out = ['<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
           '<sheetData>']
    for r, row in enumerate(rows, 1):
        out.append(f'<row r="{r}">')
        for c, cell in enumerate(row):
            ref = f'{chr(65 + c)}{r}'
            if isinstance(cell, tuple):
                out.append(f'<c r="{ref}" t="s"><v>{cell[1]}</v></c>')
            elif cell != '':
                cell = cell.replace('&', '&amp;').replace('<', '&lt;')
                out.append(f'<c r="{ref}" t="inlineStr"><is><t>{cell}</t></is></c>')
        out.append('</row>')
    return ''.join(out) + '</sheetData></worksheet>'


class FakeScorer:
    """Scores a value 1.0 when it holds a quote, '<' or '../', else 0.1 (0.2 for paths)."""

    def score_requests(self, requests):
        for request in requests:
            values = extract(request)
            scores = []
            for v in values:
                text = v['value']
                hit = "'" in text or '<' in text or '../' in text
                scores.append([1.0 if hit else (0.2 if v['location'] == 'path' else 0.1)])
            yield request, values, scores


class Sink:
    def __init__(self):
        self.rows = []

    def write(self, row):
        self.rows.append(row)


def write_set(root, name, requests):
    from common import Output
    with Output(name, 'requests.jsonl.gz', __file__, [], root, []) as out:
        for r in requests:
            out.write(r)


class ConverterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self.tmp.name, 'processed')
        self.raw = os.path.join(self.tmp.name, 'raw')
        os.makedirs(self.raw)

    def tearDown(self):
        self.tmp.cleanup()

    def records(self, name):
        return list(read_jsonl(os.path.join(self.root, name, 'requests.jsonl.gz')))

    def test_parse_message(self):
        line = ('Message: Warning. Pattern match at ARGS:q. [id "941100"] '
                '[tag "attack-xss"] [tag "paranoia-level/1"]')
        self.assertEqual(convert_modsec_logs.parse_message(line), ('941100', 'xss', 'ARGS:q'))
        self.assertEqual(convert_modsec_logs.parse_message('[id "920350"] [tag "attack-protocol"]'),
                         ('920350', None, None))

    def test_modsec_logs(self):
        day = os.path.join(self.raw, '27-Jul-2025')
        os.makedirs(day)
        with open(os.path.join(day, 'modsec_audit.anon.log'), 'w') as f:
            f.write(AUDIT_LOG)
        quiet(convert_modsec_logs.main, ['--raw', self.raw, '--root', self.root])
        records = self.records('modsec-30day')
        self.assertEqual(len(records), 2)
        sqli, probe = records
        self.assertEqual(sqli['request_target'], '/shop/item.php?id=1%27+or+1%3D1')
        self.assertEqual(sqli['http_version'], 'HTTP/1.1')
        self.assertEqual(sqli['attack_types'], ['sqli'])
        self.assertEqual(sqli['meta']['crs_matches'], [['942100', 'sqli', 'ARGS:id']])
        self.assertFalse(sqli['meta']['file_probe_only'])
        self.assertEqual(sqli['meta']['day'], '27-Jul-2025')
        self.assertTrue(probe['meta']['file_probe_only'])
        self.assertEqual(probe['body'], 'a=1')
        self.assertEqual(probe['attack_types'], ['path-traversal'])

    def test_modsec_wp(self):
        header = ['transaction_id', 'request_line', 'request_line_method', 'request_line_url',
                  'request_line_protocol', 'request_host', 'request_useragent', 'request_body',
                  'label', 'full_message_line']
        rows = [header,
                ['t1', 'GET /?p=1 HTTP/1.1', 'GET', '/?p=1', 'HTTP/1.1', 'wp.local', 'UA', '-',
                 ('s', 0), ''],
                ['t2', 'GET /?s=<x> HTTP/1.1', 'GET', '/?s=<x>', 'HTTP/1.1', 'wp.local', 'UA',
                 '-', 'xss', '[id "941100"] at ARGS:s. [tag "attack-xss"]'],
                ['t2', '', '', '', '', '', '', '', 'normal', '[id "949110"]'],
                ['t3', 'POST /wp-login.php HTTP/1.1', 'POST', '/wp-login.php', 'HTTP/1.1',
                 'wp.local', '-', 'log=a&pwd=b', 'bruteforce', ''],
                ['t4', 'GET /?p=1 HTTP/1.1', 'GET', '/?p=1', 'HTTP/1.1', 'wp.local', 'UA', '-',
                 'normal', ''],
                ['t5', 'GET /x HTTP/1.1', 'GET', '/x', 'HTTP/1.1', '', '', '', 'weird', '']]
        path = os.path.join(self.raw, 'data.xlsx')
        with zipfile.ZipFile(path, 'w') as z:
            z.writestr('xl/sharedStrings.xml',
                       '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                       '<si><t>normal</t></si></sst>')
            z.writestr('xl/worksheets/sheet1.xml', sheet_xml(rows))
        quiet(convert_modsec_wp.main, ['--raw', self.raw, '--root', self.root])
        records = {r['sample_id']: r for r in self.records('modsec-wp')}
        self.assertEqual(sorted(records), ['modsec-wp:t1', 'modsec-wp:t2', 'modsec-wp:t3',
                                           'modsec-wp:t4'])
        t1, t2, t3, t4 = (records[f'modsec-wp:t{i}'] for i in range(1, 5))
        self.assertEqual((t1['label'], t1['body'], t1['headers']),
                         (0, '', [['Host', 'wp.local'], ['User-Agent', 'UA']]))
        self.assertEqual((t2['label'], t2['label_name'], t2['attack_types']), (1, 'xss', ['xss']))
        self.assertEqual(t2['meta']['crs_matches'], [['941100', 'xss', 'ARGS:s']])
        self.assertTrue(t3['meta']['bruteforce'])
        self.assertEqual(t3['headers'], [['Host', 'wp.local']])
        self.assertEqual(t1['meta']['dup_key'], t4['meta']['dup_key'])
        self.assertNotEqual(t1['meta']['dup_key'], t2['meta']['dup_key'])

    def test_srbh(self):
        with open(os.path.join(self.raw, 'data_capec_multilabel.csv'), 'w') as f:
            f.write(SRBH_CSV)
        with open(os.path.join(self.raw, 'mislabeled_indexes.csv'), 'w') as f:
            f.write(',original_index\n0,0\n1,2\n')
        quiet(convert_srbh.main, ['--raw', self.raw, '--root', self.root])
        normal, sqli, multi = self.records('sr-bh-2020')
        self.assertEqual((normal['label'], normal['meta']['xwad_label']), (0, 1))
        self.assertEqual((sqli['label'], sqli['meta']['xwad_label']), (1, 1))
        self.assertEqual((multi['label'], multi['meta']['xwad_label']), (1, 0))
        self.assertEqual(sqli['attack_types'], ['sqli'])
        self.assertIn(['Cookie', 's=1'], sqli['headers'])
        self.assertNotIn('Cookie', [h[0] for h in normal['headers']])
        self.assertEqual(multi['attack_types'], ['other', 'path-traversal'])
        self.assertEqual(multi['meta']['capec'], ['126 - Path Traversal', '272 - Protocol'])
        self.assertEqual(multi['body'], 'x=../../etc/passwd')

    def test_atrdf_target(self):
        self.assertEqual(convert_atrdf.relative_target('http://127.0.0.1:5000/a?id=1%27#--'),
                         ('/a?id=1%27#--', True))
        self.assertEqual(convert_atrdf.relative_target('http://h:1?x=1'), ('/?x=1', True))
        self.assertEqual(convert_atrdf.relative_target('/b'), ('/b', False))

    def test_atrdf(self):
        data = {
            1: [{'request': {'method': 'GET', 'url': 'http://127.0.0.1:5000/a?q=1',
                             'headers': {'Host': '127.0.0.1:5000', 'User-Agent': 'x'},
                             'body': 'tok'}, 'response': {'body': 'big'}},
                {'request': {'method': 'GET', 'url': 'http://127.0.0.1:5000/a?q=%27',
                             'headers': {}, 'Attack_Tag': 'SQL Injection'}},
                {'response': {}}],
            2: [{'request': {'method': 'GET', 'url': 'http://h/', 'headers': {},
                             'Attack_Tag': 'Cookie Injection'}}],
        }
        for name in ('dataset_1_train.7z', 'dataset_2_train.7z', 'dataset_1_val.7z'):
            open(os.path.join(self.raw, name), 'w').close()

        def fake(path):
            return data[int(os.path.basename(path).split('_')[1])]
        with mock.patch.object(convert_atrdf, 'read_archive', fake):
            quiet(convert_atrdf.main, ['--raw', self.raw, '--root', self.root])
        benign, sqli, cookie = self.records('atrdf')
        self.assertEqual((benign['label'], benign['request_target'], benign['body']),
                         (0, '/a?q=1', 'tok'))
        self.assertEqual(benign['headers'][0], ['Host', '127.0.0.1:5000'])
        self.assertEqual((sqli['label'], sqli['label_name'], sqli['attack_types']),
                         (1, 'SQL Injection', ['sqli']))
        self.assertEqual((cookie['sample_id'], cookie['attack_types']), ('atrdf:2:0', ['other']))


class EvaluationHandlerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def path(self, name):
        return os.path.join(self.root, name, 'requests.jsonl.gz')

    def test_modsec_wp_dedup_and_bruteforce(self):
        rows = [request_record(f'w:n{i}', 'modsec-wp', 'GET', f'/?p={i % 3}', [], '', 0,
                               'normal', meta=dict(dup_key=f'k{i % 3}', scenarios=[],
                                                   bruteforce=False)) for i in range(9)]
        rows += [request_record(f'w:x{i}', 'modsec-wp', 'GET', f"/?s=<x{i}>", [], '', 1, 'xss',
                                attack_types=['xss'],
                                meta=dict(dup_key=f'x{i}', scenarios=['xss'], bruteforce=False))
                 for i in range(4)]
        rows.append(request_record('w:b', 'modsec-wp', 'POST', '/wp-login.php', [], 'pwd=a', 1,
                                   'bruteforce', attack_types=['other'],
                                   meta=dict(dup_key='b', scenarios=['bruteforce'],
                                             bruteforce=True)))
        write_set(self.root, 'modsec-wp', rows)
        sink = Sink()
        report = evaluate.modsec_wp(FakeScorer(), self.path('modsec-wp'), 0.5, sink)
        self.assertEqual(report['deduplicated']['requests'], dict(normal=3, attack=4))
        self.assertEqual(report['all_transactions']['requests'], dict(normal=9, attack=4))
        self.assertEqual(report['detection'], 1.0)
        self.assertEqual(report['deduplicated']['per_scenario']['xss'], dict(n=4, rate=1.0))
        self.assertEqual(report['deduplicated']['bruteforce'], dict(n=1, rate=0.0))
        self.assertEqual(len(sink.rows), 14)

    def test_srbh_xwad(self):
        rows = [request_record('s:0', 'sr-bh-2020', 'GET', '/?a=1', [], '', 0, 'normal',
                               meta=dict(capec=[], xwad_label=0)),
                request_record('s:1', 'sr-bh-2020', 'GET', "/?a='", [], '', 1, 'attack',
                               attack_types=['sqli'],
                               meta=dict(capec=['066 - SQL Injection'], xwad_label=1)),
                request_record('s:2', 'sr-bh-2020', 'GET', '/?a=2', [], '', 1, 'attack',
                               attack_types=['other'],
                               meta=dict(capec=['272 - Protocol'], xwad_label=0))]
        write_set(self.root, 'sr-bh-2020', rows)
        report = evaluate.srbh(FakeScorer(), self.path('sr-bh-2020'), 0.5, Sink())
        self.assertEqual(report['requests'], dict(normal=1, attack=2))
        self.assertEqual(report['per_capec']['066 - SQL Injection'], dict(n=1, rate=1.0))
        self.assertEqual(report['per_capec']['272 - Protocol'], dict(n=1, rate=0.0))
        self.assertEqual(report['xwad']['requests'], dict(normal=2, attack=1))
        self.assertEqual(report['xwad']['detection'], 1.0)

    def test_modsec_30day_value_agreement(self):
        rows = [request_record('m:0', 'modsec-30day', 'GET', "/i.php?id=1'&q=2",
                               [['Referer', 'http://a/']], '', 1, 'crs-attack',
                               attack_types=['sqli'],
                               meta=dict(crs_matches=[['942100', 'sqli', 'ARGS:id'],
                                                      ['942200', 'sqli', 'ARGS:q'],
                                                      ['932100', 'cmdi', 'TX:x']],
                                         file_probe_only=False)),
                request_record('m:1', 'modsec-30day', 'GET', '/.env', [], '', 1, 'crs-attack',
                               attack_types=['path-traversal'],
                               meta=dict(crs_matches=[['930130', 'path-traversal',
                                                       'REQUEST_FILENAME']],
                                         file_probe_only=True))]
        write_set(self.root, 'modsec-30day', rows)
        report = evaluate.modsec_30day(FakeScorer(), self.path('modsec-30day'), 0.5, Sink())
        self.assertEqual(report['value_agreement'],
                         {'ARGS:above': 1, 'ARGS:below': 1, 'REQUEST_FILENAME:below': 1,
                          'unmapped:TX': 1})
        self.assertEqual(report['file_probe_only'], dict(n=1, detection=0.0))
        self.assertEqual(report['other_attacks'], dict(n=1, detection=1.0))
        self.assertEqual(report['detection'], 1.0)

    def test_crs_value_index(self):
        request = request_record('r', 's', 'POST', '/p?a=1', [['Referer', 'r'], ['Host', 'h']],
                                 'b=2', 0, 'n', meta={})
        request['headers'].append(['Content-Type', 'application/x-www-form-urlencoded'])
        values = extract(request)
        by = {(v['location'], v['name']): v['value_index'] for v in values}
        self.assertEqual(evaluate.crs_value_index(values, 'ARGS:b'), [by[('body-form', 'b')]])
        self.assertEqual(evaluate.crs_value_index(values, 'ARGS_GET:a'), [by[('query', 'a')]])
        self.assertEqual(evaluate.crs_value_index(values, 'REQUEST_HEADERS:referer'),
                         [by[('header', 'Referer')]])
        self.assertEqual(evaluate.crs_value_index(values, 'REQUEST_FILENAME'),
                         [by[('path', None)]])
        self.assertEqual(evaluate.crs_value_index(values, 'ARGS:zzz'), [])

    def test_csic_test_files_only(self):
        rows = [request_record(f'c:{i}', 'csic-2010', 'GET', f'/t?x={i}', [], '', 0, 'normal',
                               meta=dict(file='normalTrafficTraining.txt' if i < 5
                                         else 'normalTrafficTest.txt')) for i in range(10)]
        rows += [request_record('c:a', 'csic-2010', 'GET', "/t?x='", [], '', 1, 'anomalous',
                                meta=dict(file='anomalousTrafficTest.txt')),
                 request_record('c:b', 'csic-2010', 'GET', '/t?zz=1', [], '', 1, 'anomalous',
                                meta=dict(file='anomalousTrafficTest.txt'))]
        write_set(self.root, 'csic-2010', rows)
        report = evaluate.csic(FakeScorer(), self.path('csic-2010'), 0.5, Sink())
        self.assertEqual(report['requests'], dict(normal=10, attack=2))
        self.assertEqual(report['test_files_only']['requests'], dict(normal=5, attack=2))
        self.assertEqual(report['injection_like_only']['requests'], dict(normal=10, attack=1))
        self.assertEqual(report['injection_like_only']['detection'], 1.0)


class TrainingOptionTests(unittest.TestCase):
    def test_extra_normal_values(self):
        with tempfile.TemporaryDirectory() as root:
            rows = [request_record('c:0', 'csic-2010', 'GET', '/t?x=1', [], '', 0, 'normal',
                                   meta=dict(file='normalTrafficTraining.txt')),
                    request_record('c:1', 'csic-2010', 'GET', '/t?x=1', [], '', 0, 'normal',
                                   meta=dict(file='normalTrafficTraining.txt')),
                    request_record('c:2', 'csic-2010', 'GET', '/t?y=2', [], '', 0, 'normal',
                                   meta=dict(file='normalTrafficTest.txt')),
                    request_record('c:3', 'csic-2010', 'GET', "/t?x='", [], '', 1, 'anomalous',
                                   meta=dict(file='normalTrafficTraining.txt'))]
            write_set(root, 'csic-2010', rows)
            _, keys, n = train_baseline.extra_normal_values(
                root, 'csic-2010:normalTrafficTraining.txt')
            self.assertEqual(n, 2)
            self.assertEqual(keys, [('path', '/t'), ('query', '1')])
            _, keys, n = train_baseline.extra_normal_values(root, 'csic-2010')
            self.assertEqual(n, 3)
            with self.assertRaises(ValueError):
                train_baseline.extra_normal_values(root, 'csic-2010:nothing.txt')


if __name__ == '__main__':
    unittest.main()
