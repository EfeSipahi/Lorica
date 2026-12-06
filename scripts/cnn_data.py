"""Input encoding and the training cache of the character CNN (docs/cnn-model.md).

A field value goes into the CNN as bytes: model_features.normalize_passes() (the same
normalization as baseline-v4: lower case, up to two more decoding passes, "+" to a space, white
space as one space), then UTF-8, then a head/tail cut to CACHE_BYTES (the first HEAD_BYTES and the
last TAIL_BYTES; for ASCII text this is the v4 cut of 1,536 + 512 characters). A smaller cut
(--max-bytes of cnn_train.py) is made when a batch is made (gather_bytes), with the same 3:1 split.
Byte b is token b + 1 in the model; 0 is padding.

The other inputs of a value are the ones of feature version 2: the location (11 values), the
extra decoding passes (0, 1 or 2) and log(1 + length of the raw value) / 8.

Encoded: values in flat form (one byte array, offsets and lengths), so a list of values needs no
padding until a batch is made.

Training cache (one time per training set; git ignores it):
    data/processed/model/cnn-cache-v<CACHE_VERSION>-<training set>/
        bytes.u8     the encoded values, one after the other
        rows.npz     per row: offsets, lengths, loc, passes, length_feature, label, copies,
                     attack_type, origin (codes; the names are in info.json)
        info.json    counts, the training file and its sha256, the cut and the code hash
Rows with fewer than min_chars characters after strip are not in the cache (as in
train_model.py). The cache is not under data/processed/model/cache/, so feature_cache.py does not
see it.

Run from the repository root (cnn_train.py also makes the cache when it is missing):
    .venv/bin/python -I scripts/cnn_data.py --set training-set-v4
"""

from __future__ import annotations

import argparse
import json
import math
import multiprocessing
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402
import model_features as mf  # noqa: E402

CACHE_VERSION = 1
CACHE_BYTES = 2048
HEAD_BYTES, TAIL_BYTES = 1536, 512
HEAD_SHARE = HEAD_BYTES / CACHE_BYTES
N_TOKENS = 257  # 256 bytes + padding
N_PASSES = mf.EXTRA_DECODE_PASSES + 1


@dataclass
class Encoded:
    """Values in flat form. Value i is flat[offsets[i]:offsets[i] + lengths[i]]."""
    flat: np.ndarray            # uint8
    offsets: np.ndarray         # int64
    lengths: np.ndarray         # int32
    loc: np.ndarray             # int64, index in model_features.LOCATIONS
    passes: np.ndarray          # int64, 0..N_PASSES - 1
    length_feature: np.ndarray  # float32, log(1 + raw length) / 8

    def __len__(self):
        return len(self.lengths)


def cut_bytes(b: bytes, limit: int = CACHE_BYTES) -> bytes:
    """Head/tail cut: the first 3/4 and the last 1/4 of limit bytes."""
    if len(b) <= limit:
        return b
    head = int(limit * HEAD_SHARE)
    return b[:head] + b[len(b) - (limit - head):]


def encode_value(value: str, version: int = mf.NORM_VERSION):
    """(bytes, extra decoding passes) of one value."""
    text, passes = mf.normalize_passes(value, version)
    return cut_bytes(text.encode("utf-8")), passes


def length_feature(raw_length: int) -> float:
    return math.log1p(raw_length) / mf.LENGTH_SCALE


def encode_pairs(pairs, version: int = mf.NORM_VERSION) -> Encoded:
    """pairs: list of (location, value)."""
    n = len(pairs)
    parts, lengths = [], np.empty(n, dtype=np.int32)
    passes = np.empty(n, dtype=np.int64)
    for i, (_, v) in enumerate(pairs):
        b, p = encode_value(v, version)
        parts.append(b)
        lengths[i] = len(b)
        passes[i] = p
    offsets = np.zeros(n, dtype=np.int64)
    if n:
        np.cumsum(lengths[:-1], out=offsets[1:])
    flat = np.frombuffer(b"".join(parts), dtype=np.uint8)
    loc = np.fromiter((mf.LOCATION_INDEX[loc] for loc, _ in pairs), dtype=np.int64, count=n)
    lf = np.fromiter((length_feature(len(v)) for _, v in pairs), dtype=np.float32, count=n)
    return Encoded(flat, offsets, lengths, loc, passes, lf)


def concat(parts) -> Encoded:
    flats, offsets, shift = [], [], 0
    for e in parts:
        flats.append(e.flat)
        offsets.append(e.offsets + shift)
        shift += len(e.flat)
    return Encoded(np.concatenate(flats) if flats else np.zeros(0, np.uint8),
                   np.concatenate(offsets) if offsets else np.zeros(0, np.int64),
                   *(np.concatenate([getattr(e, k) for e in parts]) for k in
                     ("lengths", "loc", "passes", "length_feature")))


def subset(e: Encoded, rows) -> Encoded:
    """Rows of e; the flat array is shared."""
    return Encoded(e.flat, e.offsets[rows], e.lengths[rows], e.loc[rows], e.passes[rows],
                   e.length_feature[rows])


def gather_bytes(flat, offsets, lengths, max_len: int, width: int | None = None):
    """Padded byte matrix (rows x width, uint8) and the cut lengths (int32) of some values.
    A value longer than max_len keeps its first 3/4 and its last 1/4 of max_len bytes (as
    cut_bytes). Padding is 0; the lengths tell the model which bytes are real."""
    lengths = np.asarray(lengths, dtype=np.int64)
    cut = np.minimum(lengths, max_len)
    w = int(cut.max()) if width is None else width
    pos = np.arange(w, dtype=np.int64)[None, :]
    head = int(max_len * HEAD_SHARE)
    skip = (lengths - cut)[:, None]  # bytes left out in the middle of a long value
    idx = np.asarray(offsets, dtype=np.int64)[:, None] + pos + np.where(pos >= head, skip, 0)
    valid = pos < cut[:, None]
    out = np.where(valid, flat[np.minimum(idx, max(len(flat) - 1, 0))] if len(flat) else 0, 0)
    return out.astype(np.uint8), cut.astype(np.int32)


class EncodePool:
    """encode_pairs() on several processes ("forkserver", as model_features.ParallelTransform).
    Use as a context manager; the call gives one Encoded for the whole list."""

    def __init__(self, workers: int = 3, version: int = mf.NORM_VERSION):
        self.workers, self.version, self.pool = workers, version, None

    def __enter__(self):
        if self.workers > 1:
            self.pool = multiprocessing.get_context("forkserver").Pool(self.workers)
        return self

    def __exit__(self, *exc):
        if self.pool:
            self.pool.close()
            self.pool.join()

    def __call__(self, pairs) -> Encoded:
        if not self.pool or len(pairs) < 4000:
            return encode_pairs(pairs, self.version)
        step = -(-len(pairs) // (self.workers * 4))
        chunks = [pairs[i:i + step] for i in range(0, len(pairs), step)]
        return concat(self.pool.starmap(encode_pairs, [(c, self.version) for c in chunks]))


# ---------------------------------------------------------------------------
# Training cache

def cache_dir(training_set: str) -> Path:
    return mf.MODEL_DIR / f"cnn-cache-v{CACHE_VERSION}-{training_set}"


class TrainCache:
    """The encoded training rows (bytes.u8 is memory-mapped)."""

    def __init__(self, folder: Path, check_file: Path | None = None):
        self.folder = Path(folder)
        self.info = json.loads((self.folder / "info.json").read_text(encoding="utf-8"))
        if check_file is not None and self.info["training_file_sha256"] != cf.sha256_file(check_file):
            raise ValueError(f"{cf.rel(self.folder)} was made from another version of "
                             f"{check_file.name}: build it again")
        if self.info["cache_version"] != CACHE_VERSION or self.info["cache_bytes"] != CACHE_BYTES:
            raise ValueError(f"{cf.rel(self.folder)} has another cache version: build it again")
        self.flat = np.memmap(self.folder / "bytes.u8", dtype=np.uint8, mode="r")
        with np.load(self.folder / "rows.npz") as z:
            self.rows = {k: z[k] for k in z.files}
        self.n = len(self.rows["lengths"])

    def encoded(self) -> Encoded:
        r = self.rows
        return Encoded(self.flat, r["offsets"], r["lengths"], r["loc"].astype(np.int64),
                       r["passes"].astype(np.int64), r["length_feature"])


def build_cache(training_set: str, min_chars: int = 3, version: int = mf.NORM_VERSION,
                workers: int = 3, chunk: int = 50000) -> Path:
    """Encode train-fields.jsonl.gz of a training set into its cache folder."""
    src = mf.MODEL_DIR / training_set / "train-fields.jsonl.gz"
    out = cache_dir(training_set)
    if out.exists():
        sys.exit(f"{cf.rel(out)} already exists; delete it to build it again")
    tmp = out.with_name(out.name + ".part")
    if tmp.exists():
        for p in tmp.iterdir():
            p.unlink()
    tmp.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    types, origins = {}, {}
    cols = {k: [] for k in ("lengths", "loc", "passes", "length_feature", "label", "copies",
                            "attack_type", "origin")}
    skipped, pos = 0, 0
    pairs, meta = [], []
    offsets = []

    def flush(fh, pool):
        nonlocal pos
        e = pool(pairs)
        fh.write(e.flat.tobytes())
        offsets.append(e.offsets + pos)
        pos += len(e.flat)
        for k in ("lengths", "loc", "passes", "length_feature"):
            cols[k].append(getattr(e, k))
        m = np.asarray(meta, dtype=np.float64).reshape(-1, 4)
        cols["label"].append(m[:, 0].astype(np.int8))
        cols["copies"].append(m[:, 1].astype(np.float32))
        cols["attack_type"].append(m[:, 2].astype(np.int16))
        cols["origin"].append(m[:, 3].astype(np.int16))
        pairs.clear()
        meta.clear()

    with open(tmp / "bytes.u8", "wb") as fh, EncodePool(workers, version) as pool:
        for f in cf.read_jsonl(src):
            if min_chars > 0 and len(f["value"].strip()) < min_chars:
                skipped += 1
                continue
            pairs.append((f["location"], f["value"]))
            t = types.setdefault(f["attack_type"], len(types))
            o = origins.setdefault(f.get("origin"), len(origins))
            meta.append((f["label"], f.get("count", 1), t, o))
            if len(pairs) >= chunk:
                flush(fh, pool)
        if pairs:
            flush(fh, pool)
    rows = {k: np.concatenate(v) for k, v in cols.items()}
    rows["offsets"] = np.concatenate(offsets)
    np.savez(tmp / "rows.npz", **rows)
    info = {"cache_version": CACHE_VERSION, "cache_bytes": CACHE_BYTES, "head_bytes": HEAD_BYTES,
            "tail_bytes": TAIL_BYTES, "training_set": training_set,
            "training_file": cf.rel(src), "training_file_sha256": cf.sha256_file(src),
            "code_sha256": cf.sha256_file(Path(__file__)), "norm_version": version,
            "min_chars": min_chars, "rows": int(len(rows["lengths"])), "skipped_short": skipped,
            "bytes": int(pos), "cut_rows": int((rows["lengths"] >= CACHE_BYTES).sum()),
            "attack_types": list(types), "origins": list(origins),
            "seconds": round(time.time() - t0)}
    (tmp / "info.json").write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
    tmp.rename(out)
    print(f"cache {cf.rel(out)}: {info['rows']:,} rows, {info['bytes']:,} bytes, "
          f"{info['seconds']} s", flush=True)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--set", default="training-set-v4")
    ap.add_argument("--min-chars", type=int, default=3)
    ap.add_argument("--workers", type=int, default=3)
    args = ap.parse_args()
    build_cache(args.set, args.min_chars, workers=args.workers)


if __name__ == "__main__":
    main()
