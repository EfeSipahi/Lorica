"""Hand-made features of one value, ported from the TUNA branch (plan B: join the TUNA model
with v6, docs/tuna-efe-comparison.md).

Source: scripts/hand_features.py on the TUNA branch, commit a51f9d7 ("Phase 6: boosted
hand-feature model ..."), written by Tuna for the gradient boosting models of TUNA phase 6 and 6b.
The 78 features, their order (NAMES), the character lists, the keyword families and the shape
patterns are Tuna's, unchanged. Three things are changed so that the features fit this branch:
  1. Text: the decoding of model_features.normalize_passes() with normalization version 3 (up to
     two extra percent / HTML-entity passes, "+" as a space, a run of white space with a line
     break as one "\n", other white space as one space, the same length limit), but the case is
     kept, because some features count upper-case letters. So hand_text(v)[0].lower() is the text
     that v6 sees (tests/test_tuna_combo.py checks this). A line break is the visible "\n" mark
     of v6, so count_newline counts it; "\r" and tab are gone after the white-space rule.
  2. Location: the code is the index in model_features.LOCATIONS (this branch's 11 locations).
  3. No linear-score column: the join with v6 is done on the scores (tuna_combo.py).

Each value becomes a row of 78 numbers (see NAMES): sizes and decoding passes, the location,
counts of attack characters and marks (--, /*, ../, ${ ...), control characters, character class
shares, entropy, runs and tokens, shape flags (digits, hex, base64, UUID, email, date, URL, path,
words) and six keyword families (SQL, HTML/JS, shell, file paths, JNDI/template, LDAP/XPath).
HandPool computes the rows of many (location, value) pairs on several processes.
"""

from __future__ import annotations

import html
import math
import multiprocessing
import re
import sys
from pathlib import Path
from urllib.parse import unquote

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import model_features as mf  # noqa: E402

SINGLE = list('\'"<>;|&$`(){}[]\\/%#=*!~^,@:?+')
MULTI = ['--', '/*', '*/', '../', '..\\', '${', '{{', '<%', '#{', '||', '&&', '0x', '\\x', '<!']
KEYWORDS = {
    'sql': r'select|union|insert|update|delete|drop|from|where|order\s+by|group\s+by|having|'
           r'sleep|benchmark|waitfor|delay|information_schema|concat|char|null|or|and|xor|'
           r'like|exec|cast|convert|substring|ascii|version|database|table|limit|offset',
    'html': r'script|onerror|onload|onmouseover|onfocus|on\w+\s*=|alert|prompt|confirm|'
            r'javascript|vbscript|iframe|svg|img|src|href|document|cookie|eval|window|'
            r'location|innerhtml|fromcharcode|style|expression|body|object|embed',
    'shell': r'cat|ls|wget|curl|bash|sh|cmd|powershell|whoami|id|uname|nc|netcat|ping|echo|'
             r'chmod|rm|kill|nslookup|sleep|perl|python|php|exec|system|passthru|popen',
    'file': r'etc/passwd|etc/shadow|win\.ini|boot\.ini|system32|proc/self|/bin/|/dev/|'
            r'web-inf|\.htaccess|\.env|\.git|php://|file://|data:|expect://|zip://',
    'template': r'jndi|ldap|rmi|dns|lower|upper|env:|sys:|class|runtime|getclass|'
                r'constructor|__proto__|prototype|import|require|process',
    'query_lang': r'objectclass|cn=|uid=|count\(|name\(|text\(|contains\(|position\(|'
                  r'string-length|doc\(|xpath',
}
KEYWORD_RE = {k: re.compile(r'(?<![a-z0-9_])(?:' + v + r')(?![a-z0-9_])') for k, v in
              KEYWORDS.items()}
SHAPES = {
    'is_digits': re.compile(r'[+-]?\d+(?:[.,]\d+)*'),
    'is_hex': re.compile(r'(?:0x)?[0-9a-fA-F]{8,}'),
    'is_base64': re.compile(r'[A-Za-z0-9+/_-]{16,}={0,2}'),
    'is_uuid': re.compile(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-'
                          r'[0-9a-fA-F]{12}'),
    'is_email': re.compile(r'[\w.+-]+@[\w-]+(?:\.[\w-]+)+'),
    'is_date': re.compile(r'\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4}(?:[ T]\d{1,2}:\d{2}(?::\d{2})?.*)?'),
    'is_url': re.compile(r'(?:https?|ftp)://[\w.-]+(?::\d+)?(?:/[\w./%+-]*)?'
                         r'(?:\?[\w.%+=&-]*)?'),
    'is_path': re.compile(r'/?(?:[\w.-]+/)*[\w.-]*'),
    'is_words': re.compile(r'[A-Za-z][A-Za-z\'-]*(?:[ +][A-Za-z][A-Za-z\'-]*)*'),
}
TOKEN = re.compile(r'[A-Za-z0-9_]+')
NON_ALNUM_RUN = re.compile(r'[^A-Za-z0-9_\s]+')

NAMES = (['length', 'norm_length', 'passes', 'location']
         + [f'count_{c}' for c in SINGLE] + [f'count_{m}' for m in MULTI]
         + ['count_newline', 'count_cr', 'count_tab', 'count_nul', 'count_other_control',
            'special_share', 'letter_share', 'digit_share', 'upper_share', 'space_share',
            'non_ascii_share', 'entropy', 'longest_non_alnum_run', 'tokens', 'longest_token',
            'class_changes']
         + list(SHAPES) + [f'kw_{k}' for k in KEYWORDS])
LOCATION_INDEX = 3  # column of the location code, for HistGradientBoosting's categorical list
NORM_VERSION = 3    # the normalization of v6


def hand_text(value: str):
    """(text, extra decoding passes): model_features.normalize_passes(value, 3) without the
    lower case."""
    text, passes = value, 0
    for _ in range(mf.EXTRA_DECODE_PASSES):
        before = text
        if mf._PERCENT.search(text):
            text = unquote(mf._unquote_u(text), errors="replace")
        if mf._ENTITY.search(text):
            text = html.unescape(text)
        if text == before:
            break
        passes += 1
    text = text.replace("+", " ")
    text = mf._WS.sub(mf._ws_mark, text)
    if mf._SURROGATE.search(text):
        text = mf._SURROGATE.sub("�", text)
    if len(text) > mf.MAX_CHARS:
        text = text[:mf.HEAD] + text[-mf.TAIL:]
    return text, passes


def char_class(c):
    if c.isalpha():
        return 0
    if c.isdigit():
        return 1
    if c.isspace():
        return 2
    return 3


def hand_features(location, value):
    """The feature list (in NAMES order) of one value (Tuna's code; text from hand_text)."""
    norm, passes = hand_text(value)
    n = len(norm)
    lower = norm.lower()
    row = [len(value), n, passes, mf.LOCATION_INDEX.get(location, -1)]
    row += [norm.count(c) for c in SINGLE]
    row += [lower.count(m) for m in MULTI]
    controls = sum(1 for c in norm if ord(c) < 32 or ord(c) == 127)
    newline, cr, tab, nul = norm.count('\n'), norm.count('\r'), norm.count('\t'), norm.count('\0')
    row += [newline, cr, tab, nul, controls - newline - cr - tab - nul]
    if n:
        counts = {}
        letters = digits = upper = spaces = non_ascii = changes = 0
        last = None
        for c in norm:
            counts[c] = counts.get(c, 0) + 1
            if c.isalpha():
                letters += 1
                upper += c.isupper()
            elif c.isdigit():
                digits += 1
            elif c.isspace():
                spaces += 1
            if ord(c) > 127:
                non_ascii += 1
            cls = char_class(c)
            changes += last is not None and cls != last
            last = cls
        entropy = -sum(k / n * math.log2(k / n) for k in counts.values())
        special = n - letters - digits - spaces
        tokens = TOKEN.findall(norm)
        runs = NON_ALNUM_RUN.findall(norm)
        row += [special / n, letters / n, digits / n, upper / max(letters, 1), spaces / n,
                non_ascii / n, entropy, max(map(len, runs), default=0), len(tokens),
                max(map(len, tokens), default=0), changes / n]
    else:
        row += [0.0] * 11
    stripped = norm.strip()
    row += [1 if stripped and shape.fullmatch(stripped) else 0 for shape in SHAPES.values()]
    row += [len(pattern.findall(lower)) for pattern in KEYWORD_RE.values()]
    return row


def matrix(pairs) -> np.ndarray:
    """float32 matrix (len(pairs) x len(NAMES)) of (location, value) pairs."""
    return np.array([hand_features(loc, v) for loc, v in pairs],
                    dtype=np.float32).reshape(len(pairs), len(NAMES))


class HandPool:
    """matrix() on several processes (forkserver, as model_features.ParallelTransform). Use as a
    context manager; call it with a list of (location, value) pairs."""

    def __init__(self, workers: int = 4):
        self.workers = workers
        self.pool = None

    def __enter__(self):
        if self.workers > 1:
            self.pool = multiprocessing.get_context("forkserver").Pool(self.workers)
        return self

    def __exit__(self, *exc):
        if self.pool:
            self.pool.close()
            self.pool.join()

    def __call__(self, pairs) -> np.ndarray:
        if not self.pool or len(pairs) < 2000:
            return matrix(pairs)
        step = -(-len(pairs) // (self.workers * 4))
        chunks = [pairs[i:i + step] for i in range(0, len(pairs), step)]
        return np.vstack(self.pool.map(matrix, chunks))
