"""Phase 6: hand features, boosted model training and their evaluation, on small data."""

import collections
import contextlib
import io
import json
import os
import pickle
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))
sys.path.insert(0, os.path.dirname(__file__))

import evaluate  # noqa: E402
import hand_features as hf  # noqa: E402
import train_boost  # noqa: E402
from common import read_jsonl  # noqa: E402
import test_baseline  # noqa: E402


def feature(location, text, name):
    return hf.hand_features(location, text)[hf.NAMES.index(name)]


class HandFeatureTests(unittest.TestCase):
    def test_length_and_names(self):
        for text in ('', 'a', "1' or 1=1--", '\0\r\n', '日本語', '\\ud800x', 'x' * 9000):
            self.assertEqual(len(hf.hand_features('query', text)), len(hf.NAMES))
        self.assertEqual(len(set(hf.NAMES)), len(hf.NAMES))

    def test_decoding(self):
        self.assertEqual(feature('query', '%253Cscript%253E', 'passes'), 2)
        self.assertEqual(feature('query', '%253Cscript%253E', 'count_<'), 1)
        self.assertEqual(feature('query', '%253Cscript%253E', 'kw_html'), 1)
        self.assertEqual(feature('query', '%0d%0aSet-Cookie:x', 'count_cr'), 1)

    def test_keywords_whole_words(self):
        self.assertEqual(feature('query', "1 UNION SELECT a FROM b", 'kw_sql'), 3)
        self.assertEqual(feature('query', 'selection fromage', 'kw_sql'), 0)
        self.assertEqual(feature('query', ';cat /etc/passwd', 'kw_shell'), 1)
        self.assertEqual(feature('query', ';cat /etc/passwd', 'kw_file'), 1)
        self.assertEqual(feature('header', '${jndi:ldap://a/b}', 'kw_template'), 2)
        self.assertEqual(feature('query', '${jndi:ldap://a/b}', 'count_${'), 1)

    def test_shapes(self):
        self.assertEqual(feature('query', '12345', 'is_digits'), 1)
        self.assertEqual(feature('cookie', 'a3f9c0e2-1b2c-4d5e-8f90-123456789abc', 'is_uuid'), 1)
        self.assertEqual(feature('query', 'a@b.com', 'is_email'), 1)
        self.assertEqual(feature('query', '2026-12-07', 'is_date'), 1)
        self.assertEqual(feature('query', 'https://a.b/c?d=e', 'is_url'), 1)
        self.assertEqual(feature('query', "1' or 1=1", 'is_words'), 0)

    def test_location_code(self):
        self.assertEqual(feature('cookie', 'x', 'location'), hf.LOCATIONS.index('cookie'))
        self.assertEqual(feature('nowhere', 'x', 'location'), -1)
        self.assertEqual(hf.NAMES[hf.LOCATION_INDEX], 'location')


class LinearStub:
    def decision_function(self, X):
        return X[:, 0].toarray().ravel() * 0 + 7.0


class FeaturizerTests(unittest.TestCase):
    def test_shapes(self):
        values = [('query', 'a'), ('path', '../x')]
        self.assertEqual(hf.BoostFeaturizer().transform(values).shape, (2, len(hf.NAMES)))
        X = hf.BoostFeaturizer(LinearStub()).transform(values)
        self.assertEqual(X.shape, (2, len(hf.NAMES) + 1))
        self.assertTrue((X[:, -1] == 7.0).all())
        self.assertEqual(hf.BoostFeaturizer().transform([]).shape, (0, len(hf.NAMES)))

    def test_column_model(self):
        import numpy
        X = numpy.arange(12, dtype=float).reshape(3, 4)
        self.assertEqual(list(hf.ColumnModel(None).decision_function(X)), [3, 7, 11])

        class Width:
            def decision_function(self, X):
                return X.sum(axis=1) * 0 + X.shape[1]
        self.assertEqual(list(hf.ColumnModel(Width(), 2).decision_function(X)), [2, 2, 2])

    def test_out_of_fold(self):
        import numpy
        from scipy import sparse
        rng = numpy.random.default_rng(0)
        y = numpy.array([0, 1] * 50)
        X = sparse.csr_matrix(numpy.c_[y + rng.normal(0, 0.1, 100), rng.normal(0, 1, 100)])
        scores = train_boost.out_of_fold_scores(X, y, 1e-4, 5, 0, 20)
        self.assertEqual(len(scores), 100)
        self.assertGreater(scores[y == 1].mean(), scores[y == 0].mean())


class BoostPipelineTests(unittest.TestCase):
    """Reuses the small pipeline of test_baseline, then trains and evaluates m1 and m2."""

    @classmethod
    def setUpClass(cls):
        test_baseline.PipelineTests.setUpClass()
        cls.root = test_baseline.PipelineTests.root
        with contextlib.redirect_stdout(io.StringIO()):
            for kind in ('m1', 'm2'):
                train_boost.main(['--root', cls.root, '--kind', kind, '--name',
                                  f'models/{kind}', '--linear', 'models/baseline',
                                  '--per-location', '500', '--folds', '3',
                                  '--learning-rates', '0.1', '--leaf-nodes', '7',
                                  '--l2', '0', '1', '--max-iter', '50'])
                evaluate.main(['--root', cls.root, '--model', f'models/{kind}', '--name',
                               f'evaluation/{kind}', '--min-length', '3'])

    @classmethod
    def tearDownClass(cls):
        test_baseline.PipelineTests.tearDownClass()

    def manifest(self, name):
        with open(os.path.join(self.root, name, 'manifest.json'), encoding='utf-8') as f:
            return json.load(f)

    def test_training(self):
        for kind, width in (('m1', len(hf.NAMES)), ('m2', len(hf.NAMES) + 1)):
            m = self.manifest(f'models/{kind}')
            self.assertEqual(len(m['candidates']), 2)
            self.assertEqual(len(m['features']), width)
            self.assertIn('detection_at_0.001', m['linear_validation'])
            with open(os.path.join(self.root, f'models/{kind}/model.pkl'), 'rb') as f:
                saved = pickle.load(f)
            self.assertEqual(saved['kind'], 'boost')
            self.assertEqual(saved['linear'] is None, kind == 'm1')
            rows = list(read_jsonl(os.path.join(self.root, f'models/{kind}/val_scores.jsonl.gz')))
            self.assertEqual({r['kind'] for r in rows}, {'normal', 'attack', 'swap'})

    def test_evaluation(self):
        for kind in ('m1', 'm2'):
            m = self.manifest(f'evaluation/{kind}')
            self.assertIn('detection_at_0_1pct', m['validation'])
            self.assertGreater(m['validation']['detection'], 0.5)
            self.assertEqual(m['csic_2010']['requests'], dict(normal=200, attack=50))


if __name__ == '__main__':
    unittest.main()


class SliceTests(unittest.TestCase):
    def test_profile_candidates(self):
        import slice_sets
        profile = slice_sets.NormalProfile()
        normal = [dict(location='query', name='id', value=str(i)) for i in range(10)]
        normal += [dict(location='cookie', name='sid', value='tok' + chr(97 + i) * (i + 1)) for i in range(10)]
        for v in normal:
            profile.add([v])
        self.assertTrue(profile.free_form(('cookie', 'sid')))
        self.assertFalse(profile.free_form(('query', 'id')))
        values = [dict(location='query', name='id', value='99'),            # same shape: seen
                  dict(location='query', name='id', value="1' or 1=1"),     # new
                  dict(location='cookie', name='sid', value='<script>'),    # free-form field
                  dict(location='header', name='X-New', value='abc')]       # unknown header
        self.assertEqual(profile.candidates(values), [1])

    def test_parts_are_stable(self):
        import slice_sets
        self.assertEqual(slice_sets.part_of('a', 1), slice_sets.part_of('a', 1))
        parts = collections.Counter(slice_sets.part_of(str(i), 1) for i in range(3000))
        self.assertAlmostEqual(parts['train'] / 3000, 0.6, delta=0.05)


class LodoPipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import lodo
        import slice_sets
        test_baseline.PipelineTests.setUpClass()
        cls.root = test_baseline.PipelineTests.root
        with contextlib.redirect_stdout(io.StringIO()):
            slice_sets.main(['--root', cls.root, '--sets', 'ecml-pkdd-2007', 'csic-2010',
                             '--per-location', '200'])
            lodo.main(['--root', cls.root, '--sets', 'ecml-pkdd-2007', 'csic-2010',
                       '--weights', '0', '1', '--per-location', '500'])
            evaluate.main(['--root', cls.root, '--model', 'models/lodo', '--name',
                           'evaluation/lodo-test-parts', '--min-length', '3', '--sets-dir',
                           os.path.join(cls.root, 'slices', 'test'), '--sets',
                           'ecml-pkdd-2007', 'csic-2010'])

    @classmethod
    def tearDownClass(cls):
        test_baseline.PipelineTests.tearDownClass()

    def manifest(self, name):
        with open(os.path.join(self.root, name, 'manifest.json'), encoding='utf-8') as f:
            return json.load(f)

    def test_parts_cover_every_request(self):
        for s, n in (('ecml-pkdd-2007', 240), ('csic-2010', 250)):
            total = sum(self.manifest(f'slices/{p}/{s}')['counts']['written']
                        for p in ('train', 'select', 'test'))
            self.assertEqual(total, n)
        m = self.manifest('slices/train-values/ecml-pkdd-2007')
        self.assertGreater(m['labels'].get('1', 0), 0)

    def test_selection(self):
        m = self.manifest('lodo')
        # 8 candidates x (w=0 + w=1), two folds each
        self.assertEqual(len(m['selection_table']), 16)
        self.assertEqual(set(m['unseen_dataset']), {'ecml-pkdd-2007', 'csic-2010'})
        rows = list(read_jsonl(os.path.join(self.root, 'lodo', 'folds.jsonl.gz')))
        self.assertEqual(len(rows), 32)
        self.assertIn('transfer', rows[0]['select'])

    def test_final_model(self):
        with open(os.path.join(self.root, 'models/lodo/model.pkl'), 'rb') as f:
            self.assertEqual(pickle.load(f)['kind'], 'boost')
        m = self.manifest('evaluation/lodo-test-parts')
        self.assertIn('ecml_pkdd_2007', m)


class HardBenignTests(unittest.TestCase):
    def test_generate(self):
        import hard_benign
        rows = hard_benign.generate(50, 1)
        kinds = collections.Counter(r['kind'] for r in rows)
        self.assertEqual(set(kinds), set(hard_benign.KINDS))
        self.assertTrue(all(n <= 50 for n in kinds.values()))
        self.assertEqual(rows, hard_benign.generate(50, 1))  # seeded
        for r in rows:
            self.assertIn(r['location'], hard_benign.KINDS[r['kind']][1])
            self.assertTrue(r['value'])


class ExtraTrainingTests(unittest.TestCase):
    def test_extra_rows_are_base(self):
        import tempfile
        import lodo
        from common import Output
        with tempfile.TemporaryDirectory() as root:
            test_baseline.PipelineTests.setUpClass()
            try:
                src = test_baseline.PipelineTests.root
                with Output('extra-normal', 'values.jsonl.gz', __file__, [], root) as out:
                    out.write(dict(location='query', value="O'Brien", label=0))
                path = os.path.join(root, 'extra-normal', 'values.jsonl.gz')
                rows = lodo.load_training(src, 100, 1, sets=(), extra=[path])
                self.assertIn(('query', "O'Brien", 0, 'extra:extra-normal', None), rows)
            finally:
                test_baseline.PipelineTests.tearDownClass()


class ProfileTests(unittest.TestCase):
    def test_shapes_and_novelty(self):
        import profile_eval as pe
        self.assertEqual(pe.coarse_shape('Jamón 12'), pe.coarse_shape('Abc 7'))
        self.assertNotEqual(pe.coarse_shape("a' or 1=1"), pe.coarse_shape('abc'))
        site = pe.SiteProfile(min_count=5)
        for i in range(30):
            site.add(dict(location='query', name='q', value=f'word{i}'), -5.0 + i / 10)
        site.finish()
        q, nov = site.judge(dict(location='query', name='q', value='word99'))
        self.assertEqual(nov, 0.0)
        self.assertGreater(q, -3.0)
        _, nov = site.judge(dict(location='query', name='q', value="x' OR '1'='1"))
        self.assertEqual(nov, 1 + 2 / 2)  # new shape and two new symbols (' and =)
        q, nov = site.judge(dict(location='query', name='other', value='x'))
        self.assertEqual((q, nov), (site.site_q, 0.0))  # unknown parameter: site level

    def test_request_scores(self):
        import profile_eval as pe
        scored = pe.Scored()

        class Flat:
            def judge(self, v):
                return 2.0, 1.0
        scored.add_request('normal', 0, [dict(value='abc'), dict(value='ab')], [(1.0,), (9.0,)],
                           Flat(), 3)
        scored.add_request('attack', 1, [], [], Flat(), 3)
        cache = {}
        none = scored.request_scores('none', 0.0, cache)
        self.assertEqual(none[0], 1.0)  # the 2-character value is left out
        self.assertEqual(none[1], float('-inf'))
        self.assertEqual(scored.request_scores('full', 2.0, cache)[0], 1.0 - 2.0 + 2.0)
        self.assertEqual(scored.request_scores('down', 0.0, cache)[0], -1.0)


class ProfilePipelineTests(unittest.TestCase):
    def test_end_to_end(self):
        import lodo
        import profile_eval
        import slice_sets
        test_baseline.PipelineTests.setUpClass()
        root = test_baseline.PipelineTests.root
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                slice_sets.main(['--root', root, '--sets', 'ecml-pkdd-2007', 'csic-2010',
                                 '--per-location', '200'])
                lodo.main(['--root', root, '--sets', 'ecml-pkdd-2007', 'csic-2010',
                           '--weights', '0', '--per-location', '500'])
                profile_eval.main(['--root', root, '--min-count', '3', '--sets',
                                   'ecml-pkdd-2007', 'csic-2010', 'modsec-wp'])
            with open(os.path.join(root, 'profile', 'manifest.json'), encoding='utf-8') as f:
                m = json.load(f)
            self.assertIn('ecml-pkdd-2007:test', m['chosen']['sets'])
            rows = list(read_jsonl(os.path.join(root, 'profile', 'settings.jsonl.gz')))
            self.assertEqual(len(rows), len(profile_eval.MODES) * len(profile_eval.BETAS))
        finally:
            test_baseline.PipelineTests.tearDownClass()


class ScoreSiteTests(unittest.TestCase):
    def test_profile_json_round_trip(self):
        import profile_eval as pe
        site = pe.SiteProfile(min_count=3)
        for i in range(10):
            site.add(dict(location='query', name='id', value=f'{i}abc'), -4.0 + i / 5)
            site.add(dict(location='path', name=None, value=f'/shop/item{i}.html'), -6.0)
        site.finish()
        back = pe.SiteProfile.from_json(json.loads(json.dumps(site.to_json())))
        for v in (dict(location='query', name='id', value="1' or 1=1"),
                  dict(location='path', name=None, value='/shop/../../etc/passwd'),
                  dict(location='cookie', name='sid', value='zzz')):
            self.assertEqual(site.judge(v), back.judge(v))

    def test_end_to_end(self):
        import lodo
        import profile_eval
        import score_site
        import slice_sets
        test_baseline.PipelineTests.setUpClass()
        root = test_baseline.PipelineTests.root
        try:
            normal = os.path.join(root, 'slices', 'train', 'csic-2010', 'requests.jsonl.gz')
            test = os.path.join(root, 'slices', 'test', 'csic-2010', 'requests.jsonl.gz')
            prof = os.path.join(root, 'csic.json')
            out = os.path.join(root, 'scored.jsonl')
            with contextlib.redirect_stdout(io.StringIO()):
                slice_sets.main(['--root', root, '--sets', 'ecml-pkdd-2007', 'csic-2010',
                                 '--per-location', '200'])
                lodo.main(['--root', root, '--sets', 'ecml-pkdd-2007', 'csic-2010',
                           '--weights', '0', '--per-location', '500'])
                profile_eval.main(['--root', root, '--min-count', '3', '--sets',
                                   'ecml-pkdd-2007', 'csic-2010'])
                score_site.main(['--root', root, 'config', '--min-count', '3'])
                data = score_site.main(['--root', root, 'learn', '--normal', normal,
                                        '--out', prof])
                n, alerts = score_site.main(['--root', root, 'score', '--requests', test,
                                             '--out', out, '--profile', prof])
                with self.assertRaises(SystemExit):  # no profile and no threshold
                    score_site.main(['--root', root, 'score', '--requests', test, '--out', out])
            self.assertGreater(data['learning_requests'], 0)
            rows = list(read_jsonl(out))
            self.assertEqual(len(rows), n)
            self.assertEqual(sum(r['alert'] for r in rows), alerts)
            self.assertTrue(all(r['top'] is None or 'novelty' in r['top'] for r in rows))
        finally:
            test_baseline.PipelineTests.tearDownClass()
