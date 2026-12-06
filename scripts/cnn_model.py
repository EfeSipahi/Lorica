"""The character CNN for field values (docs/cnn-model.md).

Input of one field (scripts/cnn_data.py): the bytes of the normalized value, the location, the
extra decoding passes and the length feature. Model:

    byte embedding (257 x emb, 0 = padding)
    -> parallel 1-D convolutions of widths 3, 5 and 7 (filters each, ReLU, "same" padding)
    -> global max pool over the real bytes of the value (padding is masked)
    -> concatenate with the location embedding, the passes (one-hot) and the length feature
    -> dense layer (hidden, ReLU, dropout) -> one logit

The score of a field is the logit (as SGDClassifier.decision_function for baseline-v4), so the
request score, the thresholds and the results of train_model.py, seed_runs.py and
evaluate_model.py stay the same. The masked max pool makes the score of a value independent of
the other values in its batch (up to float rounding of the GPU kernels).

CNNScorer wraps a model for train_model.FieldTable.pair_scores(): the "transform" there is
cnn_data.EncodePool (pairs -> Encoded), and CNNScorer.decision_function(Encoded) gives the logits.

Load saved weights only with torch.load(path, weights_only=True), and only files of this
repository (load_scorer does this).
"""

from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import torch
from torch import nn

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cnn_data as cd  # noqa: E402
import model_features as mf  # noqa: E402

DEFAULT_CONFIG = {"emb": 48, "filters": 256, "widths": [3, 5, 7], "hidden": 256, "loc_dim": 16,
                  "dropout": 0.2, "max_bytes": cd.CACHE_BYTES}
# Batch widths: a batch is padded to the smallest of these that holds its longest value, so the
# GPU sees few shapes (cudnn.benchmark) and the padding stays below about one third.
WIDTH_STEPS = (16, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096)


class ByteCNN(nn.Module):
    def __init__(self, emb=48, filters=256, widths=(3, 5, 7), hidden=256, loc_dim=16,
                 dropout=0.2, max_bytes=cd.CACHE_BYTES, n_locations=len(mf.LOCATIONS)):
        super().__init__()
        self.max_bytes = max_bytes
        self.embed = nn.Embedding(cd.N_TOKENS, emb, padding_idx=0)
        self.convs = nn.ModuleList(nn.Conv1d(emb, filters, w, padding=w // 2) for w in widths)
        self.loc = nn.Embedding(n_locations, loc_dim)
        n_in = filters * len(widths) + loc_dim + cd.N_PASSES + 1
        self.head = nn.Sequential(nn.Linear(n_in, hidden), nn.ReLU(), nn.Dropout(dropout),
                                  nn.Linear(hidden, 1))

    def forward(self, data, lengths, loc, passes, length_feature):
        """data: uint8 (batch x width), 0 after the end of each value; lengths: int (batch).
        Returns the logits (float32, batch)."""
        pos = torch.arange(data.shape[1], device=data.device)
        valid = pos[None, :] < lengths.clamp(min=1)[:, None]
        tokens = torch.where(valid, data.long() + 1, 0)
        x = self.embed(tokens).transpose(1, 2)  # batch x emb x width
        mask = valid[:, None, :].to(x.dtype)
        # ReLU output >= 0, so multiplying the padding by 0 gives the max over the real bytes.
        pooled = [(torch.relu(conv(x)) * mask).amax(dim=2) for conv in self.convs]
        with torch.autocast(device_type=data.device.type, enabled=False):
            feats = torch.cat([p.float() for p in pooled]
                              + [self.loc(loc).float(),
                                 nn.functional.one_hot(passes, cd.N_PASSES).float(),
                                 length_feature.float()[:, None]], dim=1)
            return self.head(feats).squeeze(1)


def make_model(config: dict) -> ByteCNN:
    c = dict(DEFAULT_CONFIG, **config)
    return ByteCNN(c["emb"], c["filters"], tuple(c["widths"]), c["hidden"], c["loc_dim"],
                   c["dropout"], c["max_bytes"])


def batch_width(n: int) -> int:
    for w in WIDTH_STEPS:
        if n <= w:
            return w
    return n


def length_batches(lengths, max_len, max_tokens, max_rows, rng=None):
    """Batches (arrays of row indices) of values of about the same length. Each batch has at most
    max_rows rows and at most max_tokens padded bytes. With rng: the rows of each width group are
    shuffled and the batch order is random (training); without: sorted by length (scoring)."""
    cut = np.minimum(np.asarray(lengths), max_len)
    widths = np.array([batch_width(int(c)) for c in range(int(cut.max()) + 1)]
                      if len(cut) else [], dtype=np.int64)
    group = widths[cut] if len(cut) else np.zeros(0, dtype=np.int64)
    batches = []
    for w in np.unique(group):
        rows = np.nonzero(group == w)[0]
        if rng is not None:
            rows = rows[rng.permutation(len(rows))]
        else:
            rows = rows[np.argsort(cut[rows], kind="stable")]
        size = max(1, min(max_rows, max_tokens // int(w)))
        batches += [rows[i:i + size] for i in range(0, len(rows), size)]
    if rng is not None:
        batches = [batches[i] for i in rng.permutation(len(batches))]
    return batches


def to_device(enc: cd.Encoded, rows, max_len, device):
    """Model inputs of some rows of an Encoded, on the device."""
    rows = np.asarray(rows)
    cut = np.minimum(enc.lengths[rows], max_len)
    data, lengths = cd.gather_bytes(enc.flat, enc.offsets[rows], enc.lengths[rows], max_len,
                                    width=batch_width(int(cut.max())))
    t = {"data": torch.from_numpy(data), "lengths": torch.from_numpy(lengths.astype(np.int64)),
         "loc": torch.from_numpy(enc.loc[rows].astype(np.int64)),
         "passes": torch.from_numpy(enc.passes[rows].astype(np.int64)),
         "length_feature": torch.from_numpy(enc.length_feature[rows].astype(np.float32))}
    if device.type == "cuda":
        return {k: v.pin_memory().to(device, non_blocking=True) for k, v in t.items()}
    return t


class CNNScorer:
    """decision_function() for train_model.FieldTable.pair_scores(): logits of an Encoded."""

    def __init__(self, model: ByteCNN, device, amp=False, max_tokens=262144, max_rows=2048):
        self.model, self.device = model, torch.device(device)
        self.amp = amp and self.device.type == "cuda"
        self.max_tokens, self.max_rows = max_tokens, max_rows

    @torch.no_grad()
    def decision_function(self, enc: cd.Encoded) -> np.ndarray:
        out = np.empty(len(enc), dtype=np.float64)
        if not len(enc):
            return out
        was_training = self.model.training
        self.model.eval()
        for rows in length_batches(enc.lengths, self.model.max_bytes, self.max_tokens,
                                   self.max_rows):
            x = to_device(enc, rows, self.model.max_bytes, self.device)
            with torch.autocast(device_type=self.device.type, dtype=torch.float16,
                                enabled=self.amp):
                out[rows] = self.model(**x).double().cpu().numpy()
        self.model.train(was_training)
        return out


def load_scorer(path: Path, config: dict, device, **kw) -> CNNScorer:
    """A saved state_dict (a file of this repository) as a CNNScorer."""
    model = make_model(config)
    model.load_state_dict(torch.load(path, map_location="cpu", weights_only=True))
    return CNNScorer(model.to(device), device, **kw)
