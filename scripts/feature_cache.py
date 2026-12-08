"""Feature cache: the hashed features of a training set, made one time (step 1 of
docs/improvement-plan.md).

Making the character n-grams and their hashes is about 63% of a training pass. The cache stores
the n-gram counts of every training field one time, so every pass, seed and setting reads them.
The rows that the cache gives are exactly the rows of model_features.transform(): the same
counts, the same L2 norm and the same columns (tests/test_seed_runs.py checks this).

Folder: data/processed/model/cache/<training set>-norm<version>/ (git ignores it):
    cache-info.json   rows, non-zeros, sizes, the training file and its sha256, code hash
    indptr.bin        int64, rows + 1: where the counts of each row start
    indices.bin       int32: n-gram column of each count (sorted inside a row, as the hasher)
    counts.bin        uint16: n-gram counts before the L2 norm
    rows.npz          per row: location, passes, length, strip_len (length after strip), label,
                      copies, attack_type and origin (codes; the names are in cache-info.json)
The location, the extra decoding passes and the length give the other columns of each feature
version. So one cache serves feature versions 1 and 2. The normalization version is part of the
folder name, because it changes the n-grams.

Size: about 6 bytes per non-zero (training-set-v3: about 3.6 GB). Keep only one cache on disk
and delete it after the runs.

Run from the repository root:
    .venv/bin/python -I scripts/feature_cache.py build --set training-set-v3 [--norm-version 2]
    .venv/bin/python -I scripts/feature_cache.py info
    .venv/bin/python -I scripts/feature_cache.py delete --set training-set-v3 [--norm-version 2]
"""

from __future__ import annotations

import argparse
import functools
import json
import multiprocessing
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import scipy.sparse as sp

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402
import model_features as mf  # noqa: E402

CACHE_DIR = mf.MODEL_DIR / "cache"
INFO = "cache-info.json"
FORMAT = 1
MIN_FREE_BYTES = 2 * 1024 ** 3  # stop the build when less disk space is left
FEATURE_COLUMNS = {"passes": [0, 1, 2], "length": [3]}  # extra columns of feature version 2


def cache_dir(training_set: str, norm_version: int) -> Path:
    return CACHE_DIR / f"{training_set}-norm{norm_version}"


def file_sha256(path: Path) -> str:
    return cf.sha256_file(path)


def _raw_chunk(pairs, version):
    counts, loc, passes, lengths = mf.raw_features(pairs, version)
    data = counts.data
    if len(data) and (data.max() > np.iinfo(np.uint16).max or not np.all(data == np.round(data))):
        raise ValueError("an n-gram count does not fit in uint16")
    return (np.diff(counts.indptr).astype(np.int64), counts.indices.astype(np.int32),
            data.astype(np.uint16), loc.astype(np.uint8), passes.astype(np.uint8),
            lengths.astype(np.int64))


def _chunks(path, size, meta):
    """Yield lists of (location, value); fill meta (the per-row columns) on the way."""
    pairs = []
    for f in cf.read_jsonl(path):
        value = f["value"]
        pairs.append((f["location"], value))
        meta["label"].append(f["label"])
        meta["copies"].append(f.get("count", 1))
        meta["strip_len"].append(len(value.strip()))
        meta["attack_type"].append(meta["_types"].setdefault(f.get("attack_type"),
                                                             len(meta["_types"])))
        meta["origin"].append(meta["_origins"].setdefault(f.get("origin"), len(meta["_origins"])))
        if len(pairs) == size:
            yield pairs
            pairs = []
    if pairs:
        yield pairs


def build(train_path: Path, out_dir: Path, norm_version: int = mf.NORM_VERSION, workers: int = 4,
          chunk: int = 20000, min_free_bytes: int = MIN_FREE_BYTES) -> dict:
    """Write the cache of one train-fields file to out_dir (a new, empty folder)."""
    t0 = time.time()
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True)
    meta = {k: [] for k in ("label", "copies", "strip_len", "attack_type", "origin")}
    meta["_types"], meta["_origins"] = {}, {}
    row_nnz, loc, passes, lengths = [], [], [], []
    nnz = 0
    fn = functools.partial(_raw_chunk, version=norm_version)
    try:
        with open(out_dir / "indices.bin", "wb") as fi, open(out_dir / "counts.bin", "wb") as fc:
            ctx = multiprocessing.get_context("forkserver")
            with (ctx.Pool(workers) if workers > 1 else _NoPool()) as pool:
                for k, (rn, ind, cnt, lc, ps, ln) in enumerate(
                        pool.imap(fn, _chunks(train_path, chunk, meta))):
                    ind.tofile(fi)
                    cnt.tofile(fc)
                    row_nnz.append(rn)
                    loc.append(lc)
                    passes.append(ps)
                    lengths.append(ln)
                    nnz += len(ind)
                    if k % 10 == 0 and shutil.disk_usage(out_dir).free < min_free_bytes:
                        raise RuntimeError("less than the minimum free disk space is left")
        indptr = np.zeros(sum(len(r) for r in row_nnz) + 1, dtype=np.int64)
        np.cumsum(np.concatenate(row_nnz) if row_nnz else [], out=indptr[1:])
        indptr.tofile(out_dir / "indptr.bin")
        types = [None] * len(meta["_types"])
        for name, code in meta["_types"].items():
            types[code] = name
        origins = [None] * len(meta["_origins"])
        for name, code in meta["_origins"].items():
            origins[code] = name
        np.savez(out_dir / "rows.npz",
                 location=np.concatenate(loc) if loc else np.zeros(0, np.uint8),
                 passes=np.concatenate(passes) if passes else np.zeros(0, np.uint8),
                 length=np.concatenate(lengths) if lengths else np.zeros(0, np.int64),
                 strip_len=np.asarray(meta["strip_len"], dtype=np.int64),
                 label=np.asarray(meta["label"], dtype=np.int8),
                 copies=np.asarray(meta["copies"], dtype=np.float64),
                 attack_type=np.asarray(meta["attack_type"], dtype=np.int16),
                 origin=np.asarray(meta["origin"], dtype=np.int16))
        info = {"format": FORMAT, "training_file": cf.rel(train_path),
                "training_file_sha256": file_sha256(train_path),
                "training_file_bytes": train_path.stat().st_size,
                "norm_version": norm_version, "rows": int(len(indptr) - 1), "nnz": int(nnz),
                "attack_types": types, "origins": origins,
                "model_features_sha256": file_sha256(Path(mf.__file__)),
                "n_hash": mf.N_HASH, "ngrams": list(mf.NGRAMS), "max_chars": mf.MAX_CHARS,
                "bytes": sum(p.stat().st_size for p in out_dir.iterdir()),
                "seconds": round(time.time() - t0),
                "created_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat()}
        (out_dir / INFO).write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
        return info
    except BaseException:
        shutil.rmtree(out_dir, ignore_errors=True)
        raise


class _NoPool:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def imap(self, fn, it):
        return map(fn, it)


class FeatureCache:
    """The rows of a cache folder, in memory (about 6 bytes per non-zero)."""

    def __init__(self, folder: Path, check_file: Path | None = None):
        folder = Path(folder)
        self.info = json.loads((folder / INFO).read_text(encoding="utf-8"))
        if self.info.get("format") != FORMAT:
            raise ValueError(f"{folder}: unknown cache format")
        if check_file is not None:
            check_file = Path(check_file)
            if (check_file.stat().st_size != self.info["training_file_bytes"]
                    or file_sha256(check_file) != self.info["training_file_sha256"]):
                raise ValueError(f"{folder} was made from another version of {check_file.name}: "
                                 "build the cache again")
        self.norm_version = self.info["norm_version"]
        self.indptr = np.fromfile(folder / "indptr.bin", dtype=np.int64)
        self.indices = np.fromfile(folder / "indices.bin", dtype=np.int32)
        self.counts = np.fromfile(folder / "counts.bin", dtype=np.uint16)
        with np.load(folder / "rows.npz") as z:
            self.columns = {k: z[k] for k in z.files}
        self.n = len(self.indptr) - 1
        if len(self.indices) != self.indptr[-1] or len(self.counts) != self.indptr[-1]:
            raise ValueError(f"{folder}: the files do not agree; build the cache again")

    def rows(self, idx, feature_version: int = 1, drop=()) -> sp.csr_matrix:
        """CSR rows idx (in this order), equal to mf.transform() of these training fields."""
        idx = np.asarray(idx, dtype=np.int64)
        starts, ends = self.indptr[idx], self.indptr[idx + 1]
        lens = ends - starts
        indptr = np.zeros(len(idx) + 1, dtype=np.int64)
        np.cumsum(lens, out=indptr[1:])
        pos = np.repeat(starts - indptr[:-1], lens) + np.arange(indptr[-1], dtype=np.int64)
        itype = np.int32 if indptr[-1] < np.iinfo(np.int32).max else np.int64
        counts = sp.csr_matrix((self.counts[pos].astype(np.float32), self.indices[pos],
                                indptr.astype(itype)), shape=(len(idx), mf.N_HASH))
        c = self.columns
        X = mf.assemble(counts, c["location"][idx], c["passes"][idx], c["length"][idx],
                        feature_version)
        return drop_columns(X, drop, feature_version)


def drop_columns(X: sp.csr_matrix, drop, feature_version: int) -> sp.csr_matrix:
    """Set extra feature columns to zero (an ablation switch): "passes" and/or "length" of
    feature version 2. A column that is always zero gets no weight in training."""
    if not drop:
        return X
    if feature_version != 2:
        raise ValueError("only feature version 2 has extra columns to drop")
    base = mf.N_HASH + len(mf.LOCATIONS)
    cols = [base + c for name in drop for c in FEATURE_COLUMNS[name]]
    hit = np.isin(X.indices, cols)
    if hit.any():
        X.data[hit] = 0
        X.eliminate_zeros()
    return X


def delete(folder: Path) -> bool:
    folder = Path(folder).resolve()
    if CACHE_DIR.resolve() not in folder.parents:
        sys.exit(f"refusing to delete {folder}: it is not under {cf.rel(CACHE_DIR)}")
    if not folder.exists():
        return False
    shutil.rmtree(folder)
    return True


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("action", choices=["build", "info", "delete"])
    ap.add_argument("--set", default="training-set-v3", help="training set folder")
    ap.add_argument("--norm-version", type=int, choices=list(mf.NORM_VERSIONS), default=mf.NORM_VERSION)
    ap.add_argument("--workers", type=int, default=4)
    args = ap.parse_args()
    folder = cache_dir(args.set, args.norm_version)
    if args.action == "info":
        found = sorted(CACHE_DIR.glob(f"*/{INFO}")) if CACHE_DIR.exists() else []
        for p in found:
            i = json.loads(p.read_text(encoding="utf-8"))
            print(f"{cf.rel(p.parent)}: {i['rows']:,} rows, {i['nnz']:,} non-zeros, "
                  f"{i['bytes'] / 1e9:.2f} GB, made in {i['seconds']} s")
        if not found:
            print("no cache")
        return
    if args.action == "delete":
        print(("deleted " if delete(folder) else "no cache at ") + cf.rel(folder))
        return
    train_path = mf.MODEL_DIR / args.set / "train-fields.jsonl.gz"
    if not train_path.exists():
        sys.exit(f"missing {cf.rel(train_path)}")
    others = [p.parent for p in CACHE_DIR.glob(f"*/{INFO}")] if CACHE_DIR.exists() else []
    if others:
        sys.exit("a cache is already on disk (keep only one): "
                 + ", ".join(cf.rel(p) for p in others) + "; delete it first")
    info = build(train_path, folder, args.norm_version, args.workers)
    print(f"{cf.rel(folder)}: {info['rows']:,} rows, {info['nnz']:,} non-zeros, "
          f"{info['bytes'] / 1e9:.2f} GB in {info['seconds']} s")


if __name__ == "__main__":
    main()
