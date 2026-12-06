"""Step B3 of docs/improvement-plan.md: cut a long value into parts, so that a short attack inside a
long normal value can get a high score alone.

A value with more than LONG_VALUE characters gets parts; a shorter value gets none. The model
scores the whole value and each part, and the field gets the highest of these scores (see
train_model.FieldTable, argument parts). Two methods:

window  windows of PART_CHARS characters; each window starts PART_CHARS // 2 characters after the
        one before it (half overlap), and the last window ends at the end of the value. So every
        piece of up to PART_CHARS // 2 characters is complete in at least one window.
split   the value is cut at the delimiters & ; , and white space, and the pieces are joined again
        (with the delimiters between them, as in the value) into parts of at most PART_CHARS
        characters. A "${" always starts a new part and the "}" that closes it ends the part, so a
        ${...} expression is a part alone. A piece that is longer than PART_CHARS is cut into
        windows as in the method window.

A value never gets more than MAX_PARTS parts. When it needs more, the parts get longer: the window
grows so that MAX_PARTS windows with half overlap cover the value (method window), and the parts
of the method split may have up to that length.

split-jndi  the parts of the method split, but only for a value whose normalized form
        (model_features.normalize: percent and HTML decoding, lower case) holds "${". All other
        values get no parts, so they are scored as without parts.

The parts are cut from the value as it is in the request. The model normalizes each part as it
normalizes a value.
"""

from __future__ import annotations

import math
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import model_features as mf  # noqa: E402

LONG_VALUE = 100   # a value with more characters gets parts
PART_CHARS = 100   # length of a part (method split: the highest length)
MAX_PARTS = 64     # parts of one value, at most
METHODS = ("window", "split", "split-jndi")
KIND = {"window": 2, "split": 3, "split-jndi": 4}  # kind codes in train_model.FieldTable
# (0 value, 1 base64 text)

# A delimiter run, a "${" (starts a part) or a "}" (ends a part).
_CUT = re.compile(r"[&;,\s]+|\$\{|\}")


def part_size(n: int) -> int:
    """Length of the windows (and the highest length of a split part) for a value of n
    characters: PART_CHARS, or more when MAX_PARTS windows of PART_CHARS do not cover it."""
    size = PART_CHARS
    if n > size and math.ceil((n - size) / (size // 2)) + 1 > MAX_PARTS:
        stride = math.ceil((n - size) / (MAX_PARTS - 1))
        size = max(size, 2 * stride)
        # The rounding can still leave one window too many; make it a bit longer then.
        while math.ceil((n - size) / (size // 2)) + 1 > MAX_PARTS:
            size += 2
    return size


def _windows(start: int, end: int, size: int):
    """(start, end) of the windows over value[start:end] (one window when it fits)."""
    n = end - start
    if n <= size:
        return [(start, end)]
    stride = size // 2
    k = math.ceil((n - size) / stride) + 1
    out = [(start + i * stride, start + i * stride + size) for i in range(k - 1)]
    out.append((end - size, end))
    return out


def window_parts(value: str) -> list[str]:
    n = len(value)
    if n <= LONG_VALUE:
        return []
    return [value[a:b] for a, b in _windows(0, n, part_size(n))]


def _pieces(value: str):
    """(start, end, kind) of the pieces between the cuts. kind: "open" for a piece that starts
    with "${", "close" for a piece that ends with its "}", else "plain". A piece keeps its own
    "${" and "}", so the parts show them."""
    out, start, open_at, depth = [], 0, None, 0
    for m in _CUT.finditer(value):
        tok = m.group()
        if tok == "${":
            if open_at is None:
                if m.start() > start:
                    out.append((start, m.start(), "plain"))
                start, open_at = m.start(), m.start()
            depth += 1  # ${${lower:j}ndi:...}: the outer expression is the part
        elif tok == "}":
            if open_at is not None:
                depth -= 1
                if depth == 0:
                    out.append((open_at, m.end(), "close"))
                    start, open_at = m.end(), None
        elif open_at is None:
            if m.start() > start:
                out.append((start, m.start(), "plain"))
            start = m.end()
    if open_at is not None:  # a "${" with no "}" runs to the end of the value
        out.append((open_at, len(value), "close"))
    elif start < len(value):
        out.append((start, len(value), "plain"))
    return out


def split_parts(value: str) -> list[str]:
    n = len(value)
    if n <= LONG_VALUE:
        return []
    size = part_size(n)
    spans = []  # (start, end) of the parts
    cur = None  # (start, end) of the part that is being joined
    for a, b, kind in _pieces(value):
        if kind == "close":  # a ${...} expression: a part alone
            if cur:
                spans.append(cur)
                cur = None
            spans += _windows(a, b, size)
            continue
        if b - a > size:
            if cur:
                spans.append(cur)
                cur = None
            spans += _windows(a, b, size)
            continue
        if cur and b - cur[0] <= size:
            cur = (cur[0], b)
        else:
            if cur:
                spans.append(cur)
            cur = (a, b)
    if cur:
        spans.append(cur)
    if len(spans) > MAX_PARTS:  # many ${...} or long pieces: join neighbors, keep the order
        per = math.ceil(len(spans) / MAX_PARTS)
        spans = [(spans[i][0], spans[min(i + per, len(spans)) - 1][1])
                 for i in range(0, len(spans), per)]
    return [value[a:b] for a, b in spans]


def parts(value: str, methods) -> list[tuple[int, str]]:
    """(kind code, part) of the parts of value for each method in methods."""
    out = []
    for m in methods:
        if m == "window":
            out += [(KIND[m], p) for p in window_parts(value)]
        elif m == "split":
            out += [(KIND[m], p) for p in split_parts(value)]
        elif m == "split-jndi":
            if len(value) > LONG_VALUE and "${" in mf.normalize(value):
                out += [(KIND[m], p) for p in split_parts(value)]
        else:
            raise ValueError(m)
    return out
