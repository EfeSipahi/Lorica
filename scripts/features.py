"""Turn values into model features, and score requests as the highest value score.

Features for one value:
- character 1-5 grams of its normalized text, lowercased and hashed into 2**20 columns;
- its location (one-hot), the number of extra decoding passes that changed it (0, 1 or 2)
  and log length.

Normalizing runs up to 2 more decoding passes (percent escapes, HTML entities, \\uXXXX),
so double-encoded attacks look like plain ones; the pass count keeps the signal that the
value was encoded more than once. Values are cut at 4,096 characters.

Needs scikit-learn, numpy and scipy.
"""

import html
import math
import re

from extract_values import extract, percent_decode

MAX_LEN = 4096
PASSES = 2
N_FEATURES = 2 ** 20
LOCATIONS = ('path', 'query', 'query-bare', 'body-form', 'body-json', 'body-multipart',
             'body-raw', 'cookie', 'header')
UNICODE_ESCAPE = re.compile(r'\\u([0-9a-fA-F]{4})')
EXTRA = len(LOCATIONS) + PASSES + 2  # locations, pass count one-hot (1, 2), log length, bias


def clean(text):
    """Replace unpaired surrogates, which cannot be hashed as UTF-8."""
    return text.encode('utf-8', 'surrogatepass').decode('utf-8', 'replace')


def normalize(text):
    """Return (normalized text, number of passes that changed it)."""
    text = text[:MAX_LEN]
    passes = 0
    for _ in range(PASSES):
        decoded = percent_decode(text)[0]
        decoded = html.unescape(decoded)
        decoded = UNICODE_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), decoded)
        if decoded == text:
            break
        text, passes = decoded[:MAX_LEN], passes + 1
    return clean(text), passes


class Featurizer:
    def __init__(self):
        from sklearn.feature_extraction.text import HashingVectorizer
        import numpy
        self.np = numpy
        self.hasher = HashingVectorizer(analyzer='char', ngram_range=(1, 5), lowercase=True,
                                        n_features=N_FEATURES, alternate_sign=False,
                                        norm='l2', dtype=numpy.float32)

    def transform(self, values):
        """values: list of (location, text). Returns a sparse matrix, one row per value."""
        from scipy import sparse
        texts, extra = [], self.np.zeros((len(values), EXTRA), dtype=self.np.float32)
        for i, (location, text) in enumerate(values):
            norm, passes = normalize(text)
            texts.append(norm)
            if location in LOCATIONS:
                extra[i, LOCATIONS.index(location)] = 1
            if passes:
                extra[i, len(LOCATIONS) + passes - 1] = 1
            extra[i, -2] = math.log1p(len(text)) / 8
            extra[i, -1] = 1
        return sparse.hstack([self.hasher.transform(texts), sparse.csr_matrix(extra)],
                             format='csr')


class RequestScorer:
    """Scores the values of many requests in batches, caching repeated values.

    models: list of fitted linear models; each request gets one score per model.
    """

    def __init__(self, models, featurizer=None, batch=20000, cache_size=1_000_000):
        self.models = models
        self.featurizer = featurizer or Featurizer()
        self.batch = batch
        self.cache = {}
        self.cache_size = cache_size

    def score_values(self, keys):
        missing = [k for k in dict.fromkeys(keys) if k not in self.cache]
        for start in range(0, len(missing), self.batch):
            chunk = missing[start:start + self.batch]
            X = self.featurizer.transform(chunk)
            scores = [m.decision_function(X) for m in self.models]
            if len(self.cache) + len(chunk) > self.cache_size:
                self.cache.clear()
            for i, key in enumerate(chunk):
                self.cache[key] = tuple(float(s[i]) for s in scores)
        out = [self.cache.get(k) for k in keys]
        if any(o is None for o in out):  # cache was cleared mid-way; score the rest directly
            X = self.featurizer.transform(keys)
            scores = [m.decision_function(X) for m in self.models]
            out = [tuple(float(s[i]) for s in scores) for i in range(len(keys))]
        return out

    def score_requests(self, requests):
        """Yield (request, values, value scores) for each request, batching internally."""
        pending, keys = [], []
        for request in requests:
            values = extract(request)
            pending.append((request, values))
            keys.extend((v['location'], v['value']) for v in values)
            if len(keys) >= self.batch:
                yield from self._flush(pending, keys)
                pending, keys = [], []
        if pending:
            yield from self._flush(pending, keys)

    def _flush(self, pending, keys):
        scores = self.score_values(keys)
        pos = 0
        for request, values in pending:
            yield request, values, scores[pos:pos + len(values)]
            pos += len(values)


def request_score(value_scores, model=0):
    """Highest value score for one model; a request with no values scores -inf."""
    return max((s[model] for s in value_scores), default=float('-inf'))


def threshold_at(normal_scores, fpr=0.01):
    """Smallest threshold with at most fpr of normal scores above it."""
    ranked = sorted(normal_scores, reverse=True)
    k = int(math.floor(fpr * len(ranked)))
    if not ranked:
        return float('inf')
    return ranked[k] if k < len(ranked) else ranked[-1]


def detection(attack_scores, threshold):
    return sum(s > threshold for s in attack_scores) / len(attack_scores) if attack_scores else None


def false_alarms(normal_scores, threshold):
    return sum(s > threshold for s in normal_scores) / len(normal_scores) if normal_scores else None
