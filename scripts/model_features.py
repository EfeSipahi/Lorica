"""Feature extraction for the field model (shared by training and evaluation).

A field is (location, value). The value is the text after the one decoding pass of the
splitter. Here it is normalized (lower case, up to two more decoding passes, length limit) and
turned into hashed character 1-5 grams, plus one column for the location.

Header options (which header fields are scored; see docs/model-plan.md):
    A: only User-Agent (Referer and Cookie have their own locations and are always scored)
    B: all headers except fixed browser headers
    C: all headers (attackers also put payloads into fixed headers such as Accept-Encoding)

Normalization version 2 (baseline-v2 and later) also changes "+" to a space, because the
splitter does not form-decode the path and the Referer path.
"""

from __future__ import annotations

import functools
import html
import multiprocessing
import re
import shutil
import sys
from pathlib import Path
from urllib.parse import unquote

import numpy as np
import scipy.sparse as sp
from sklearn.feature_extraction.text import HashingVectorizer

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402

MODEL_DIR = cf.REPO_ROOT / "data" / "processed" / "model"
LOCATIONS = sorted(cf.LOCATIONS)
LOCATION_INDEX = {name: i for i, name in enumerate(LOCATIONS)}
N_HASH = 2 ** 20
NGRAMS = (1, 5)
MAX_CHARS = 2048
HEAD, TAIL = 1536, 512
EXTRA_DECODE_PASSES = 2

# Headers that browsers set to fixed or random values. Option B does not score them.
FIXED_HEADERS = frozenset({
    "host", "content-length", "connection", "accept", "accept-encoding", "accept-language",
    "cache-control", "pragma", "upgrade-insecure-requests", "dnt", "te", "priority", "sec-gpc",
    "if-none-match", "if-modified-since", "keep-alive", "purpose", "save-data",
})
HEADER_OPTIONS = ("A", "B", "C")
NORM_VERSION = 2  # 1: baseline-v1 (no "+" change); a model file stores its version

_WS = re.compile(r"\s+")
_PERCENT = re.compile(r"%[0-9A-Fa-f]{2}|%u[0-9A-Fa-f]{4}")
_ENTITY = re.compile(r"&(#\d+|#[xX][0-9A-Fa-f]+|[A-Za-z]+);")
_SURROGATE = re.compile("[\ud800-\udfff]")

_VECTORIZER = HashingVectorizer(analyzer="char", ngram_range=NGRAMS, n_features=N_HASH,
                                alternate_sign=False, norm="l2", lowercase=False,
                                dtype=np.float32)


def prepare_model_dir(out_dir: Path, force: bool) -> Path:
    """Like common_format.prepare_output_dir, for folders under data/processed/model/."""
    out_dir = Path(out_dir).resolve()
    if out_dir.exists():
        if not force:
            sys.exit(f"{cf.rel(out_dir)} already exists. Use --force to replace it.")
        if MODEL_DIR.resolve() not in out_dir.parents:
            sys.exit(f"refusing to delete {out_dir}: it is not under {cf.rel(MODEL_DIR)}")
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)
    return out_dir


def scored(location: str, name, option: str) -> bool:
    """True when a field is scored under header option A or B."""
    if location != "header" or option == "C":
        return True
    n = (name or "").lower()
    if option == "A":
        return n == "user-agent"
    return n not in FIXED_HEADERS and not n.startswith(("sec-ch-", "sec-fetch-"))


def _unquote_u(text: str) -> str:
    # %uXXXX is an old IIS encoding that attackers still use.
    return re.sub(r"%u([0-9A-Fa-f]{4})", lambda m: chr(int(m.group(1), 16)), text)


def normalize(value: str, version: int = NORM_VERSION) -> str:
    """Lower case, up to two more decoding passes, white space as one space, length limit.
    Version 2 also changes "+" to a space."""
    text = value
    for _ in range(EXTRA_DECODE_PASSES):
        before = text
        if _PERCENT.search(text):
            text = unquote(_unquote_u(text), errors="replace")
        if _ENTITY.search(text):
            text = html.unescape(text)
        if text == before:
            break
    text = text.lower()
    if version >= 2:
        text = text.replace("+", " ")
    text = _WS.sub(" ", text)
    if _SURROGATE.search(text):  # lone surrogates (JSON "\ud8cf", %uD8CF) cannot be hashed
        text = _SURROGATE.sub("�", text)
    if len(text) > MAX_CHARS:
        text = text[:HEAD] + text[-TAIL:]
    return text


def transform(pairs, version: int = NORM_VERSION) -> sp.csr_matrix:
    """pairs: list of (location, value). Returns a CSR matrix with N_HASH + 11 columns."""
    texts = [normalize(v, version) for _, v in pairs]
    grams = _VECTORIZER.transform(texts)
    n = len(pairs)
    cols = np.fromiter((LOCATION_INDEX[loc] for loc, _ in pairs), dtype=np.int32, count=n)
    loc = sp.csr_matrix((np.ones(n, dtype=np.float32), (np.arange(n), cols)),
                        shape=(n, len(LOCATIONS)))
    return sp.hstack([grams, loc], format="csr", dtype=np.float32)


class ParallelTransform:
    """Runs transform() on several processes. Use as a context manager."""

    def __init__(self, workers: int = 4, version: int = NORM_VERSION):
        self.workers = workers
        self.pool = None
        self.fn = functools.partial(transform, version=version)

    def __enter__(self):
        if self.workers > 1:
            self.pool = multiprocessing.get_context("fork").Pool(self.workers)
        return self

    def __exit__(self, *exc):
        if self.pool:
            self.pool.close()
            self.pool.join()

    def __call__(self, pairs) -> sp.csr_matrix:
        if not self.pool or len(pairs) < 2000:
            return self.fn(pairs)
        step = -(-len(pairs) // (self.workers * 4))
        chunks = [pairs[i:i + step] for i in range(0, len(pairs), step)]
        return sp.vstack(self.pool.map(self.fn, chunks), format="csr")
