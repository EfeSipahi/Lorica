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

Feature version 2 (baseline-v3) adds four columns after the location columns: the number of
extra decoding passes that changed the text (0, 1 or 2, one column each) and log(1 + length) / 8
of the value. Feature version 1 (baseline-v1 and v2) has only the n-grams and the location.
A model file stores its feature version; a file without one has version 1.

base64_text() finds base64 tokens in a value and returns the readable text inside them. From
baseline-v3, such text is scored as one more value at the same location (field score = max).
"""

from __future__ import annotations

import base64
import binascii
import functools
import html
import multiprocessing
import re
import shutil
import sys
from pathlib import Path
from urllib.parse import unquote

import math

import numpy as np
import scipy.sparse as sp
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.preprocessing import normalize as sk_normalize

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
# 3 (step B6): a run of white space with a line break (\r or \n) becomes one "\n" mark;
# versions 1 and 2 change it to a space, so CRLF injection was invisible.
NORM_VERSIONS = (1, 2, 3)
FEATURE_VERSION = 2  # 1: baseline-v1 and v2; 2: baseline-v3 (decoding passes and length)
EXTRA_COLUMNS = {1: 0, 2: EXTRA_DECODE_PASSES + 1 + 1}
LENGTH_SCALE = 8.0

_WS = re.compile(r"\s+")
_PERCENT = re.compile(r"%[0-9A-Fa-f]{2}|%u[0-9A-Fa-f]{4}")
_ENTITY = re.compile(r"&(#\d+|#[xX][0-9A-Fa-f]+|[A-Za-z]+);")
_SURROGATE = re.compile("[\ud800-\udfff]")
# base64: a run of 16 or more characters of the standard or the URL-safe alphabet.
_B64_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_HEX_OR_DIGITS = re.compile(r"[0-9A-Fa-f]+")
_READABLE_RUN = re.compile(r"[\x20-\x7e]{5,}")
_WORDISH = re.compile(r"[A-Za-z0-9 ./_:-]")
B64_MIN_TEXT = 8      # readable characters needed to accept the decoded text
B64_WORDISH = 0.9     # share of letters, digits, space and ./_:- in a kept binary run
B64_MAX_TOKENS = 3    # the longest tokens of a value that are tried
B64_MAX_VALUE = 16384  # longer values are not searched

_VECTORIZER = HashingVectorizer(analyzer="char", ngram_range=NGRAMS, n_features=N_HASH,
                                alternate_sign=False, norm="l2", lowercase=False,
                                dtype=np.float32)
# The same hasher without the norm: n-gram counts (raw_features, feature cache).
_COUNTER = HashingVectorizer(analyzer="char", ngram_range=NGRAMS, n_features=N_HASH,
                             alternate_sign=False, norm=None, lowercase=False, dtype=np.float32)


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


def _ws_mark(m) -> str:
    """Normalization version 3: one "\n" for white space with a line break, else one space."""
    w = m.group()
    return "\n" if ("\n" in w or "\r" in w) else " "


def normalize(value: str, version: int = NORM_VERSION) -> str:
    """Lower case, up to two more decoding passes, white space as one space, length limit.
    Version 2 also changes "+" to a space. Version 3 also keeps line breaks: a run of white
    space with \r or \n in it becomes one "\n"."""
    return normalize_passes(value, version)[0]


def normalize_passes(value: str, version: int = NORM_VERSION):
    """normalize() and the number of extra decoding passes that changed the text (0-2)."""
    text = value
    passes = 0
    for _ in range(EXTRA_DECODE_PASSES):
        before = text
        if _PERCENT.search(text):
            text = unquote(_unquote_u(text), errors="replace")
        if _ENTITY.search(text):
            text = html.unescape(text)
        if text == before:
            break
        passes += 1
    text = text.lower()
    if version >= 2:
        text = text.replace("+", " ")
    if version >= 3:
        text = _WS.sub(_ws_mark, text)
    else:
        text = _WS.sub(" ", text)
    if _SURROGATE.search(text):  # lone surrogates (JSON "\ud8cf", %uD8CF) cannot be hashed
        text = _SURROGATE.sub("�", text)
    if len(text) > MAX_CHARS:
        text = text[:HEAD] + text[-TAIL:]
    return text, passes


def n_columns(feature_version: int = 1) -> int:
    return N_HASH + len(LOCATIONS) + EXTRA_COLUMNS[feature_version]


def raw_features(pairs, version: int = NORM_VERSION):
    """The parts of transform() before the L2 norm, for the feature cache (feature_cache.py):
    n-gram counts (CSR, float32, sorted columns in each row), location index, extra decoding
    passes and length of each value."""
    done = [normalize_passes(v, version) for _, v in pairs]
    counts = _COUNTER.transform([t for t, _ in done])
    n = len(pairs)
    loc = np.fromiter((LOCATION_INDEX[loc] for loc, _ in pairs), dtype=np.int32, count=n)
    passes = np.fromiter((p for _, p in done), dtype=np.int32, count=n)
    lengths = np.fromiter((len(v) for _, v in pairs), dtype=np.int64, count=n)
    return counts, loc, passes, lengths


def assemble(counts, loc, passes, lengths, feature_version: int = 1) -> sp.csr_matrix:
    """The rows of transform() from raw_features(). counts is changed in place (L2 norm), as
    HashingVectorizer(norm="l2") does it."""
    if feature_version not in EXTRA_COLUMNS:
        raise ValueError(f"unknown feature version {feature_version}")
    grams = sk_normalize(counts, norm="l2", copy=False)
    n = grams.shape[0]
    rows = np.arange(n)
    loc_m = sp.csr_matrix((np.ones(n, dtype=np.float32), (rows, np.asarray(loc, dtype=np.int32))),
                          shape=(n, len(LOCATIONS)))
    if feature_version == 1:
        return sp.hstack([grams, loc_m], format="csr", dtype=np.float32)
    k = EXTRA_DECODE_PASSES + 1
    passes_m = sp.csr_matrix((np.ones(n, dtype=np.float32),
                              (rows, np.asarray(passes, dtype=np.int32))), shape=(n, k))
    length = np.fromiter((math.log1p(int(x)) / LENGTH_SCALE for x in lengths),
                         dtype=np.float32, count=n)
    return sp.hstack([grams, loc_m, passes_m, sp.csr_matrix(length.reshape(-1, 1))],
                     format="csr", dtype=np.float32)


def transform(pairs, version: int = NORM_VERSION, feature_version: int = 1) -> sp.csr_matrix:
    """pairs: list of (location, value). Returns a CSR matrix with n_columns() columns:
    N_HASH n-gram columns, 11 location columns, and for feature version 2 three columns for the
    decoding passes and one for the length.

    The n-gram part is the same as _VECTORIZER.transform(): HashingVectorizer counts the
    n-grams and then applies the L2 norm; here the two steps are apart (raw_features, assemble),
    so the feature cache can store the counts and give exactly the same rows."""
    if feature_version not in EXTRA_COLUMNS:
        raise ValueError(f"unknown feature version {feature_version}")
    return assemble(*raw_features(pairs, version), feature_version=feature_version)


def _decode_b64(token: str):
    core = token.rstrip("=")
    if len(core) % 4 == 1 or _HEX_OR_DIGITS.fullmatch(core):
        return None  # not base64 length, or a hex string / number (ids, hashes)
    url_safe = "-" in core or "_" in core
    if url_safe and ("+" in core or "/" in core):
        return None  # mixed alphabets: a path or a word, not base64
    try:
        return base64.b64decode(core + "=" * (-len(core) % 4),
                                altchars=b"-_" if url_safe else None, validate=True)
    except (binascii.Error, ValueError):
        return None


def base64_text(value: str):
    """The readable text inside the base64 tokens of a value, or None.

    At most the B64_MAX_TOKENS longest tokens (16 or more characters) are decoded. Text that is
    valid UTF-8 and mostly printable is kept whole. From other bytes (binary formats such as
    serialized objects) the runs of 5 or more printable ASCII characters that are mostly letters,
    digits, spaces and ./_:- (names, paths, commands) are kept, joined by spaces. The result needs
    at least B64_MIN_TEXT characters, so random ids and binary data usually give None."""
    if len(value) < 16 or len(value) > B64_MAX_VALUE:
        return None
    # Longest first; equal lengths in text order. A set alone has no fixed order (str hashes
    # change per process), so without the second key two runs could pick other tokens.
    tokens = sorted(set(_B64_TOKEN.findall(value)), key=lambda s: (-len(s), s))[:B64_MAX_TOKENS]
    parts = []
    for token in tokens:
        raw = _decode_b64(token)
        if not raw:
            continue
        try:
            text = raw.decode("utf-8")
            if sum(c.isprintable() or c in "\t\r\n" for c in text) >= 0.9 * len(text):
                parts.append(text)
                continue
        except UnicodeDecodeError:
            pass
        parts.extend(run for run in _READABLE_RUN.findall(raw.decode("latin-1"))
                     if len(_WORDISH.findall(run)) >= B64_WORDISH * len(run))
    text = " ".join(parts)
    if sum(not c.isspace() for c in text) < B64_MIN_TEXT:
        return None
    return text


class ParallelTransform:
    """Runs transform() on several processes. Use as a context manager."""

    def __init__(self, workers: int = 4, version: int = NORM_VERSION, feature_version: int = 1):
        self.workers = workers
        self.pool = None
        self.fn = functools.partial(transform, version=version, feature_version=feature_version)

    def __enter__(self):
        # "forkserver", not "fork": a forked worker starts as a copy of the caller. The caller
        # often holds GB of loaded data, and Python touches those pages, so each worker
        # slowly got its own copy (v3 training: 4 workers of 1.5-2.6 GB, out of memory).
        # The hashing is the same in every process, so the results do not change.
        if self.workers > 1:
            self.pool = multiprocessing.get_context("forkserver").Pool(self.workers)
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
