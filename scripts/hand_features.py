"""Hand-made features for one value, for the gradient boosting models of phase 6.

Each value becomes a short dense row of numbers (see NAMES), computed on the same
normalized text that features.py uses (up to 2 extra decoding passes, cut at 4,096
characters):

- size and decoding: raw length, normalized length, decode passes, location code;
- attack characters: a count for each of ' " < > ; | & $ ` ( ) { } [ ] \\ / % # = * ! ~ ^ ,
  @ : ? + and for multi-character marks (--, /*, ../, ${, {{, <%, ||, &&, 0x, \\x);
  control characters (newline, carriage return, tab, NUL and the rest);
- character classes: share of letters, digits, upper case, spaces, punctuation and
  non-ASCII; Shannon entropy; longest run of non-alphanumeric characters; token count
  and longest token; class changes per character;
- shape flags: all digits, hex, base64-like, UUID, email, date, URL, plain path, word list;
- keyword counts per family (SQL, HTML/JS, shell, file paths, JNDI/template, LDAP/XPath).
  The keyword lists are short and kept here on purpose, so it is clear which features are
  rule-like.

BoostFeaturizer turns (location, text) pairs into a numpy matrix: the hand features, plus
the score of a linear model (phase 7) when one is given. It has the same transform()
interface as features.Featurizer, so features.RequestScorer works with either.

Needs numpy (and scikit-learn for the linear score).
"""

import math
import re

from features import LOCATIONS, normalize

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


def char_class(c):
    if c.isalpha():
        return 0
    if c.isdigit():
        return 1
    if c.isspace():
        return 2
    return 3


def hand_features(location, text):
    """Return the feature list (in NAMES order) for one value."""
    norm, passes = normalize(text)
    n = len(norm)
    lower = norm.lower()
    row = [len(text), n, passes, LOCATIONS.index(location) if location in LOCATIONS else -1]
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


class BoostFeaturizer:
    """(location, text) pairs -> numpy matrix of hand features [+ linear model score]."""

    def __init__(self, linear=None):
        import numpy
        self.np = numpy
        self.linear = linear
        self.featurizer = None
        if linear is not None:
            from features import Featurizer
            self.featurizer = Featurizer()

    @property
    def names(self):
        return NAMES + (['linear_score'] if self.linear is not None else [])

    def transform(self, values):
        X = self.np.array([hand_features(location, text) for location, text in values],
                          dtype=self.np.float32).reshape(len(values), len(NAMES))
        if self.linear is None:
            return X
        score = self.linear.decision_function(self.featurizer.transform(values))
        return self.np.hstack([X, score.astype(self.np.float32)[:, None]])



class ColumnModel:
    """A fitted model that reads only the first n columns of a BoostFeaturizer matrix.

    With model None it returns the last column (the linear score) unchanged, which lets
    the phase 7 linear model be scored in the same pass as the boosted models.
    """

    def __init__(self, model, n_columns=None):
        self.model, self.n_columns = model, n_columns

    def decision_function(self, X):
        if self.model is None:
            return X[:, -1]
        return self.model.decision_function(X[:, :self.n_columns])


class ComboModel:
    """Average of a boosted model on the hand features and the linear score (last column).

    Both are log-odds, so the average is a log-odds score too.
    """

    def __init__(self, model, n_columns=len(NAMES)):
        self.model, self.n_columns = model, n_columns

    def decision_function(self, X):
        return (self.model.decision_function(X[:, :self.n_columns]) + X[:, -1]) / 2
