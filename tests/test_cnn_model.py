"""Tests for the character CNN (scripts/cnn_data.py, scripts/cnn_model.py). CPU only; the GPU
test is skipped when CUDA is not available."""

import sys
import tempfile
import unittest
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

try:
    import torch
except ImportError:  # requirements-gpu.txt is not installed
    torch = None

import model_features as mf  # noqa: E402
import train_model as tm  # noqa: E402

if torch is not None:
    import cnn_data as cd  # noqa: E402
    import cnn_model as cm  # noqa: E402

PAIRS = [("query", "1 UNION SELECT password FROM users--"), ("path", "/a%2527b"),
         ("header", "Mozilla/5.0 " + "x" * 3000), ("cookie", "é+z"), ("body-json", "abc")]
SMALL = {"emb": 8, "filters": 6, "widths": [3, 5], "hidden": 7, "loc_dim": 4, "dropout": 0.0}


@unittest.skipIf(torch is None, "torch is not installed (requirements-gpu.txt)")
class EncodingTest(unittest.TestCase):
    def test_encode_value_uses_v4_normalization(self):
        for _, v in PAIRS:
            text, passes = mf.normalize_passes(v)
            b, p = cd.encode_value(v)
            self.assertEqual(p, passes)
            self.assertEqual(b, cd.cut_bytes(text.encode("utf-8")))
        self.assertEqual(cd.encode_value("/a%2527b"), (b"/a'b", 2))
        self.assertEqual(cd.encode_value("A+B")[0], b"a b")
        self.assertEqual(cd.encode_value("é")[0], "é".encode("utf-8"))

    def test_cut_keeps_head_and_tail(self):
        b = bytes(range(256)) * 10
        out = cd.cut_bytes(b)
        self.assertEqual(len(out), cd.CACHE_BYTES)
        self.assertEqual(out[:cd.HEAD_BYTES], b[:cd.HEAD_BYTES])
        self.assertEqual(out[cd.HEAD_BYTES:], b[-cd.TAIL_BYTES:])
        self.assertEqual(cd.cut_bytes(b"short"), b"short")

    def test_encode_pairs_is_deterministic(self):
        a, b = cd.encode_pairs(PAIRS), cd.encode_pairs(list(PAIRS))
        for k in ("flat", "offsets", "lengths", "loc", "passes", "length_feature"):
            np.testing.assert_array_equal(getattr(a, k), getattr(b, k))
        self.assertEqual(list(a.lengths), [len(cd.encode_value(v)[0]) for _, v in PAIRS])
        self.assertEqual(list(a.loc), [mf.LOCATION_INDEX[loc] for loc, _ in PAIRS])
        self.assertAlmostEqual(float(a.length_feature[4]), np.log1p(3) / mf.LENGTH_SCALE, places=6)
        with cd.EncodePool(1) as pool:  # one process: the same function
            c = pool(PAIRS)
        np.testing.assert_array_equal(a.flat, c.flat)

    def test_concat_and_subset(self):
        a, b = cd.encode_pairs(PAIRS[:2]), cd.encode_pairs(PAIRS[2:])
        whole = cd.encode_pairs(PAIRS)
        both = cd.concat([a, b])
        np.testing.assert_array_equal(both.flat, whole.flat)
        np.testing.assert_array_equal(both.offsets, whole.offsets)
        sub = cd.subset(whole, [3, 0])
        d1, l1 = cd.gather_bytes(sub.flat, sub.offsets, sub.lengths, 64)
        self.assertEqual(bytes(d1[0][:l1[0]]), "é z".encode("utf-8"))
        self.assertEqual(bytes(d1[1][:l1[1]]), b"1 union select password from users--")

    def test_gather_bytes_pads_and_cuts(self):
        e = cd.encode_pairs([("query", "abc"), ("query", "a" * 100 + "b" * 100)])
        data, lengths = cd.gather_bytes(e.flat, e.offsets, e.lengths, 8, width=16)
        self.assertEqual(data.shape, (2, 16))
        self.assertEqual(data.dtype, np.uint8)
        self.assertEqual(list(lengths), [3, 8])
        self.assertEqual(bytes(data[0]), b"abc" + bytes(13))
        self.assertEqual(bytes(data[1][:8]), b"aaaaaabb")  # 3/4 head, 1/4 tail
        self.assertEqual(bytes(data[1][8:]), bytes(8))


@unittest.skipIf(torch is None, "torch is not installed (requirements-gpu.txt)")
class ModelTest(unittest.TestCase):
    def setUp(self):
        torch.manual_seed(0)
        self.model = cm.make_model(SMALL)
        self.scorer = cm.CNNScorer(self.model, "cpu", amp=False)

    def test_forward_shapes(self):
        e = cd.encode_pairs(PAIRS)
        x = cm.to_device(e, np.arange(len(e)), self.model.max_bytes, torch.device("cpu"))
        self.assertEqual(x["data"].shape, (5, 2048))
        out = self.model(**x)
        self.assertEqual(out.shape, (5,))
        self.assertEqual(out.dtype, torch.float32)
        s = self.scorer.decision_function(e)
        self.assertEqual(s.shape, (5,))
        self.assertEqual(s.dtype, np.float64)
        self.assertTrue(np.all(np.isfinite(s)))

    def test_score_does_not_depend_on_the_batch(self):
        e = cd.encode_pairs(PAIRS)
        together = self.scorer.decision_function(e)
        for i in range(len(PAIRS)):
            alone = self.scorer.decision_function(cd.subset(e, [i]))
            self.assertAlmostEqual(float(alone[0]), float(together[i]), places=5)
        self.model.eval()
        with torch.no_grad():  # wider padding than needed gives the same logit
            d, lengths = cd.gather_bytes(e.flat, e.offsets[:1], e.lengths[:1], 2048, width=512)
            wide = self.model(torch.from_numpy(d), torch.from_numpy(lengths.astype(np.int64)),
                              torch.tensor([int(e.loc[0])]), torch.tensor([int(e.passes[0])]),
                              torch.from_numpy(e.length_feature[:1]))
        self.assertAlmostEqual(float(wide[0]), float(together[0]), places=5)

    def test_length_batches(self):
        lengths = np.array([5, 40, 3000, 17, 900, 2, 64, 65, 1500] * 7)
        for rng in (None, np.random.default_rng(1)):
            batches = cm.length_batches(lengths, 2048, max_tokens=4096, max_rows=10, rng=rng)
            rows = np.concatenate(batches)
            self.assertEqual(sorted(rows.tolist()), list(range(len(lengths))))
            for b in batches:
                width = cm.batch_width(int(np.minimum(lengths[b], 2048).max()))
                self.assertLessEqual(len(b), 10)
                self.assertTrue(len(b) == 1 or len(b) * width <= 4096)
        a = cm.length_batches(lengths, 2048, 4096, 10, np.random.default_rng(3))
        b = cm.length_batches(lengths, 2048, 4096, 10, np.random.default_rng(3))
        self.assertEqual([x.tolist() for x in a], [x.tolist() for x in b])

    def test_field_table_scoring(self):
        requests = [[["query", "q", "abc"], ["header", "Accept", "text/html"]],
                    [["query", "id", "1 UNION SELECT 1--"], ["query", "q", "abc"]],
                    [["query", "x", "ab"]]]  # too short: no scored field
        table = tm.FieldTable(requests, min_chars=3, decode_base64=True)
        ps = table.pair_scores([self.scorer], cd.encode_pairs)[0]
        best, _ = table.request_scores(ps)
        self.assertEqual(best["C"].shape, (3,))
        self.assertEqual(best["C"][2], tm.NO_FIELD)
        alone = self.scorer.decision_function(cd.encode_pairs([("query", "abc")]))[0]
        self.assertGreaterEqual(best["C"][1], alone - 1e-6)

    def test_save_and_load_weights_only(self):
        e = cd.encode_pairs(PAIRS)
        before = self.scorer.decision_function(e)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "model.pt"
            torch.save(self.model.state_dict(), path)
            loaded = cm.load_scorer(path, SMALL, "cpu", amp=False)
        np.testing.assert_allclose(loaded.decision_function(e), before, rtol=0, atol=1e-6)

    @unittest.skipUnless(torch is not None and torch.cuda.is_available(), "CUDA not available")
    def test_gpu_matches_cpu(self):
        e = cd.encode_pairs(PAIRS)
        cpu = self.scorer.decision_function(e)
        gpu = cm.CNNScorer(cm.make_model(SMALL).to("cuda"), "cuda", amp=False)
        gpu.model.load_state_dict(self.model.state_dict())
        np.testing.assert_allclose(gpu.decision_function(e), cpu, rtol=1e-4, atol=1e-4)


if __name__ == "__main__":
    unittest.main()
