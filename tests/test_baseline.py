"""Features, baseline training and evaluation, end to end on small hand-made data."""

import contextlib
import io
import json
import os
import random
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))
sys.path.insert(0, os.path.dirname(__file__))

import evaluate  # noqa: E402
import features  # noqa: E402
import inject  # noqa: E402
import split  # noqa: E402
import train_baseline  # noqa: E402
from common import read_jsonl, request_record, value_record  # noqa: E402
from test_injection import PAYLOADS, envelope, write_jsonl  # noqa: E402


def letters(n):
    """n spelled with letters, so payload groups (which replace digits) stay distinct."""
    return ''.join(chr(97 + int(d)) for d in str(n))


class NormalizeTests(unittest.TestCase):
    def test_passes(self):
        self.assertEqual(features.normalize('abc'), ('abc', 0))
        self.assertEqual(features.normalize('%3Cb%3E'), ('<b>', 1))
        self.assertEqual(features.normalize('%253Cb%253E'), ('<b>', 2))
        self.assertEqual(features.normalize('&lt;b&gt;'), ('<b>', 1))
        self.assertEqual(features.normalize('\\u003cb'), ('<b', 1))

    def test_surrogates_and_length(self):
        text, _ = features.normalize('\\ud800x')
        text.encode('utf-8')  # must not raise
        self.assertEqual(len(features.normalize('a' * 9000)[0]), features.MAX_LEN)

    def test_threshold(self):
        normal = list(range(100))
        t = features.threshold_at(normal, 0.01)
        self.assertEqual(features.false_alarms(normal, t), 0.01)
        self.assertEqual(features.detection([t, t + 1], t), 0.5)


class PipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = cls.root = cls.tmp.name
        rnd = random.Random(3)
        requests = [envelope(f'site{s}', i) for s in range(40) for i in range(20)]
        write_jsonl(os.path.join(root, 'openappsec-legit', 'requests.jsonl.gz'), requests)
        values = [value_record(f'v{n}', 't', 'f', f'{v} {letters(n)}', 1, t)
                  for n in range(400) for v, t in [PAYLOADS[n % 10]]]
        values += [value_record(f'h{n}', 't', 'f', f'select the {n} drop', 0, None)
                   for n in range(10)]
        write_jsonl(os.path.join(root, 'attack-values', 'values.jsonl.gz'), values)
        write_jsonl(os.path.join(root, 'overlap', 'excluded.jsonl.gz'), [])
        csic = [request_record(f'csic:{i}', 'csic-2010', 'GET',
                               f'/tienda1/a.jsp?id={i}&nombre=Jam%F3n', [['Host', 'x']], '',
                               0, 'normal') for i in range(200)]
        csic += [request_record(f'csic:a{i}', 'csic-2010', 'GET',
                                f'/tienda1/a.jsp?id=%27+or+1%3D1--{i}', [['Host', 'x']], '', 1,
                                'anomalous') for i in range(50)]
        write_jsonl(os.path.join(root, 'csic-2010', 'requests.jsonl.gz'), csic)
        ecml = [request_record(f'ecml:{i}', 'ecml-pkdd-2007', 'GET', f'/a?b={i}x',
                               [['Host', 'x']], '', 0, 'normal') for i in range(200)]
        for i in range(40):
            target = f'/a?b=1&c=%3Cscript%3E{i}'
            start = target.index('c=') + 2
            ecml.append(request_record(
                f'ecml:a{i}', 'ecml-pkdd-2007', 'GET', target, [['Host', 'x']], '', 1, 'attack',
                attack_types=['xss'],
                meta=dict(attack_spans=[['target', start, len(target)]], in_context=i % 2 == 0)))
        write_jsonl(os.path.join(root, 'ecml-pkdd-2007', 'requests.jsonl.gz'), ecml)
        with contextlib.redirect_stdout(io.StringIO()):
            split.main(['--root', root])
            inject.main(['--root', root])
            train_baseline.main(['--root', root, '--per-location', '500', '--alphas', '1e-5',
                                 '1e-4'])
            evaluate.main(['--root', root])
        del rnd

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def manifest(self, name):
        with open(os.path.join(self.root, name, 'manifest.json'), encoding='utf-8') as f:
            return json.load(f)

    def test_training_manifest(self):
        m = self.manifest('models/baseline')
        self.assertIn(m['chosen_alpha'], (1e-5, 1e-4))
        self.assertEqual(len(m['alphas']), 2)
        self.assertGreater(m['training']['attack_rows'], 0)
        self.assertLessEqual(max(m['training']['per_location'].values()), 500)
        rows = list(read_jsonl(os.path.join(self.root, 'models/baseline/val_scores.jsonl.gz')))
        self.assertEqual({r['kind'] for r in rows}, {'normal', 'attack', 'swap'})
        self.assertTrue(os.path.exists(os.path.join(self.root, 'models/baseline/model.pkl')))

    def test_evaluation_report(self):
        m = self.manifest('evaluation/baseline')
        for key in ('validation', 'csic_2010', 'ecml_pkdd_2007', 'injected_test'):
            self.assertIn(key, m)
        val = m['validation']
        self.assertIsNotNone(val['swap']['gap'])
        self.assertGreater(val['detection'], 0.5)
        self.assertEqual(m['ecml_pkdd_2007']['value_level']['attack_values'], 40)
        self.assertEqual(m['ecml_pkdd_2007']['requests'], dict(normal=200, attack=40))
        self.assertEqual(m['csic_2010']['requests'], dict(normal=200, attack=50))
        self.assertIn('with_val_threshold', m['csic_2010'])
        self.assertIn('own_threshold', m['injected_test'])
        sets = {r['set'] for r in read_jsonl(os.path.join(
            self.root, 'evaluation/baseline/scores.jsonl.gz'))}
        self.assertEqual(sets, {'csic-2010', 'ecml-pkdd-2007', 'injected-test'})


class OverlapTests(unittest.TestCase):
    def test_overlaps(self):
        self.assertTrue(evaluate.overlaps(['target', 5, 9], [['target', 8, 12]]))
        self.assertFalse(evaluate.overlaps(['target', 5, 8], [['target', 8, 12]]))
        self.assertFalse(evaluate.overlaps(['body', 5, 9], [['target', 5, 9]]))
        self.assertFalse(evaluate.overlaps(None, [['target', 5, 9]]))


if __name__ == '__main__':
    unittest.main()
