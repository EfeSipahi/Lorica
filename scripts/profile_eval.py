"""Idea 3: judge each value against its site's normal traffic, with one global threshold.

A deployed model gets a learning period on each site's normal traffic (no labels). From it,
a profile per site and parameter (location + name) records:
- q: the 99th percentile of the model's scores on that parameter's normal values;
- shapes: coarse shapes of the values (letters -> a, digits -> 0, runs collapsed);
- chars: the non-alphanumeric characters seen;
- length: mean and spread of log length.
Parameters with fewer than --min-count normal values use the site-level q and get no novelty.

Each value's score is then
    score = model score - shift + beta * novelty
- shift mode "none": 0; "down": max(q, 0) (only noisy parameters are pulled down);
  "full": q (every parameter is measured from its own normal level);
- novelty = [new coarse shape] + min(new symbol characters, 5) / 2
            + min(max(length z-score - 3, 0), 3) / 3.
A request's score is the highest score among its values of at least --min-length characters.

Sites and learning data (normal requests only):
- injected validation (sets the global threshold): each open-appsec site; half of its normal
  requests (seeded hash) are the learning period, the other half plus all attack and swap
  requests are scored;
- ECML, CSIC, ATRDF (one site each): learning from the train part's normal requests (from
  slice_sets.py); select parts tune the setting, test parts report;
- ModSec-WP (deduplicated, brute force left out) and SR-BH: half of the distinct normal
  requests learn, the other half and all attacks are scored;
- 30-day logs: no normal traffic, so no profile; non-probe attacks scored with shift 0 and
  novelty 0 at the global threshold.

Setting choice (on the select parts only): for every shift mode and beta, the global
threshold is the 1% false-alarm threshold on injected validation; the setting with the best
mean detection at that threshold over the three select parts wins, among settings whose
false alarms stay at or under --max-fa on every select part and whose swap gap passes (if
none qualifies, the one with the lowest worst false-alarm rate).

--learning N limits every site's learning period to N normal requests (the rest of the
learning half is not scored), to show how long a learning period needs to be.

Output: data/processed/<--name, default profile>/manifest.json (every setting's numbers, the
choice, and the report per set).

Usage: python scripts/profile_eval.py [--model models/lodo] [--learning 100]
"""

import argparse
import collections
import hashlib
import math
import os
import pickle
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Output, read_jsonl  # noqa: E402
from extract_values import extract  # noqa: E402
from features import RequestScorer, detection, false_alarms, threshold_at  # noqa: E402
from hand_features import BoostFeaturizer  # noqa: E402

MODES = ('none', 'down', 'full')
BETAS = (0.0, 0.5, 1.0, 2.0, 4.0)
FPR = 0.01
SWAP_GAP_LIMIT = 0.02
ROTATED = ('ecml-pkdd-2007', 'csic-2010', 'atrdf')
LETTERS = re.compile(r'[^\W\d_]+')
DIGITS = re.compile(r'\d+')
SPACES = re.compile(r'\s+')


def coarse_shape(text):
    return SPACES.sub(' ', DIGITS.sub('0', LETTERS.sub('a', text)))[:64]


def symbols(text):
    return {c for c in text if not c.isalnum() and not c.isspace()}


def half(key, seed):
    digest = hashlib.sha256(f'{seed}:{key}'.encode('utf-8')).digest()
    return 'learn' if digest[0] < 128 else 'score'


class ParamProfile:
    __slots__ = ('scores', 'shapes', 'chars', 'logs')

    def __init__(self):
        self.scores, self.shapes, self.chars, self.logs = [], set(), set(), []

    def add(self, text, score):
        self.scores.append(score)
        self.shapes.add(coarse_shape(text))
        self.chars |= symbols(text)
        self.logs.append(math.log1p(len(text)))


class SiteProfile:
    """Profiles of one site's parameters, built from normal values and their model scores."""

    def __init__(self, min_count):
        self.params = collections.defaultdict(ParamProfile)
        self.min_count = min_count
        self.ready = False

    def add(self, value, score):
        self.params[(value['location'], value['name'])].add(value['value'], score)

    def finish(self):
        all_scores = sorted(s for p in self.params.values() for s in p.scores)
        self.site_q = quantile(all_scores, 0.99) if all_scores else 0.0
        self.stats = {}
        for key, p in self.params.items():
            if len(p.scores) < self.min_count:
                continue
            mean = sum(p.logs) / len(p.logs)
            spread = math.sqrt(sum((x - mean) ** 2 for x in p.logs) / len(p.logs))
            self.stats[key] = (quantile(sorted(p.scores), 0.99), mean, spread + 0.25)
        self.ready = True

    def judge(self, value):
        """(q, novelty) for a value."""
        key = (value['location'], value['name'])
        if key not in self.stats:
            return self.site_q, 0.0
        q, mean, spread = self.stats[key]
        p = self.params[key]
        text = value['value']
        novelty = float(coarse_shape(text) not in p.shapes)
        novelty += min(len(symbols(text) - p.chars), 5) / 2
        z = abs(math.log1p(len(text)) - mean) / spread
        novelty += min(max(z - 3, 0), 3) / 3
        return q, novelty

    def to_json(self):
        """A plain dict (JSON-safe) of what judge() needs; raw scores are not kept."""
        return dict(min_count=self.min_count, site_q=self.site_q, params=[
            dict(location=loc, name=name, q=q, mean=mean, spread=spread,
                 count=len(self.params[(loc, name)].scores),
                 shapes=sorted(self.params[(loc, name)].shapes),
                 chars=''.join(sorted(self.params[(loc, name)].chars)))
            for (loc, name), (q, mean, spread) in sorted(
                self.stats.items(), key=lambda kv: (kv[0][0], str(kv[0][1])))])

    @classmethod
    def from_json(cls, data):
        profile = cls(data['min_count'])
        profile.site_q = data['site_q']
        profile.stats = {}
        for p in data['params']:
            key = (p['location'], p['name'])
            profile.stats[key] = (p['q'], p['mean'], p['spread'])
            param = profile.params[key]
            param.shapes = set(p['shapes'])
            param.chars = set(p['chars'])
        profile.ready = True
        return profile


def quantile(sorted_values, q):
    if not sorted_values:
        return 0.0
    return sorted_values[min(len(sorted_values) - 1, int(q * len(sorted_values)))]


class Scored:
    """Per-value arrays for one evaluation set: request index, score, q, novelty, length."""

    def __init__(self):
        self.req, self.score, self.q, self.nov, self.ok = [], [], [], [], []
        self.requests = []  # (kind, label, extra dict)

    def add_request(self, kind, label, values, scores, profile, min_length, extra=None):
        i = len(self.requests)
        self.requests.append((kind, label, extra or {}))
        for v, s in zip(values, scores):
            if len(v['value']) < min_length:
                continue
            q, nov = profile.judge(v) if profile is not None else (0.0, 0.0)
            self.req.append(i)
            self.score.append(s[0])
            self.q.append(q)
            self.nov.append(nov)

    def arrays(self):
        import numpy
        return (numpy.array(self.req, dtype=numpy.int64),
                numpy.array(self.score, dtype=numpy.float64),
                numpy.array(self.q, dtype=numpy.float64),
                numpy.array(self.nov, dtype=numpy.float64))

    def request_scores(self, mode, beta, cache):
        import numpy
        if 'arr' not in cache:
            cache['arr'] = self.arrays()
        req, score, q, nov = cache['arr']
        shift = {'none': 0.0, 'down': numpy.maximum(q, 0.0), 'full': q}[mode]
        value = score - shift + beta * nov
        out = numpy.full(len(self.requests), -numpy.inf)
        numpy.maximum.at(out, req, value)
        return out


# ---------- reading the sets ----------

def build_profiles(scorer, requests, site_of, min_count, limit=None):
    """Learn one SiteProfile per site from normal requests (at most limit per site)."""
    profiles, counts = {}, collections.Counter()

    def kept():
        for request in requests:
            site = site_of(request)
            if limit is not None and counts[site] >= limit:
                continue
            counts[site] += 1
            yield request

    for request, values, scores in scorer.score_requests(kept()):
        site = site_of(request)
        profile = profiles.setdefault(site, SiteProfile(min_count))
        for v, s in zip(values, scores):
            profile.add(v, s[0])
    for p in profiles.values():
        p.finish()
    return profiles, dict(counts)


def injected_val(scorer, root, seed, min_count, min_length, limit):
    path = os.path.join(root, 'injected', 'val', 'requests.jsonl.gz')

    def learning(r):
        return not (r.get('meta') or {}).get('injection') and half(r['sample_id'], seed) == 'learn'

    profiles, counts = build_profiles(scorer, (r for r in read_jsonl(path) if learning(r)),
                                      lambda r: r['group'], min_count, limit)
    out = Scored()
    rest = (r for r in read_jsonl(path) if not learning(r))
    for request, values, scores in scorer.score_requests(rest):
        info = (request.get('meta') or {}).get('injection')
        kind = info['kind'] if info else 'normal'
        out.add_request(kind, request['label'], values, scores, profiles.get(request['group']),
                        min_length)
    return out, counts


def rotated(scorer, root, name, part, min_count, min_length, limit, profile_cache):
    if name not in profile_cache:
        learn = [r for r in read_jsonl(os.path.join(root, 'slices', 'train', name,
                                                    'requests.jsonl.gz')) if r['label'] == 0]
        profile_cache[name] = build_profiles(scorer, learn, lambda r: name, min_count, limit)
    profiles, counts = profile_cache[name]
    out = Scored()
    path = os.path.join(root, 'slices', part, name, 'requests.jsonl.gz')
    for request, values, scores in scorer.score_requests(read_jsonl(path)):
        kind = 'attack' if request['label'] == 1 else 'normal'
        out.add_request(kind, request['label'], values, scores, profiles.get(name), min_length)
    return out, counts


def halved(scorer, root, name, seed, min_count, min_length, limit):
    """ModSec-WP (deduplicated, no brute force) or SR-BH: half the normals learn."""
    path = os.path.join(root, name, 'requests.jsonl.gz')

    def tagged():
        seen = set()
        for r in read_jsonl(path):
            meta = r.get('meta') or {}
            if name == 'modsec-wp':
                if meta.get('bruteforce'):
                    continue
                key = (r['label'], meta.get('dup_key'))
                if key in seen:
                    continue
                seen.add(key)
                hkey = meta.get('dup_key')
            else:
                hkey = r['sample_id']
            yield r, r['label'] == 0 and half(hkey, seed) == 'learn'

    profiles, counts = build_profiles(scorer, (r for r, learn in tagged() if learn),
                                      lambda r: name, min_count, limit)
    out = Scored()
    rest = (r for r, learn in tagged() if not learn)
    for request, values, scores in scorer.score_requests(rest):
        kind = 'attack' if request['label'] == 1 else 'normal'
        out.add_request(kind, request['label'], values, scores, profiles.get(name), min_length)
    return out, counts


def modsec_30day(scorer, root, min_length):
    out = Scored()
    path = os.path.join(root, 'modsec-30day', 'requests.jsonl.gz')
    requests = [r for r in read_jsonl(path) if not (r.get('meta') or {}).get('file_probe_only')]
    for request, values, scores in scorer.score_requests(requests):
        out.add_request('attack', 1, values, scores, None, min_length)
    return out


# ---------- metrics ----------

def split(scored, scores):
    normal = [s for (k, _, _), s in zip(scored.requests, scores) if k == 'normal']
    attack = [s for (k, _, _), s in zip(scored.requests, scores) if k == 'attack']
    swap = [s for (k, _, _), s in zip(scored.requests, scores) if k == 'swap']
    return normal, attack, swap


def r4(x):
    return None if x is None else round(float(x), 4)


def set_report(scored, scores, threshold):
    from sklearn.metrics import roc_auc_score
    normal, attack, _ = split(scored, scores)
    out = dict(requests=dict(normal=len(normal), attack=len(attack)),
               at_global=dict(false_alarms=r4(false_alarms(normal, threshold)),
                              detection=r4(detection(attack, threshold))))
    if normal:
        own = threshold_at(normal, FPR)
        out['own_threshold'] = dict(threshold=r4(own), detection=r4(detection(attack, own)))
        finite = [(1, s) for s in attack] + [(0, s) for s in normal]
        out['roc_auc'] = r4(roc_auc_score([l for l, _ in finite],
                                          [s if math.isfinite(s) else -1e9 for _, s in finite]))
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--root', default='data/processed')
    parser.add_argument('--model', default='models/lodo')
    parser.add_argument('--name', default='profile')
    parser.add_argument('--seed', type=int, default=2026)
    parser.add_argument('--min-count', type=int, default=20)
    parser.add_argument('--min-length', type=int, default=3)
    parser.add_argument('--max-fa', type=float, default=0.03)
    parser.add_argument('--learning', type=int, help='normal requests per site to learn from')
    parser.add_argument('--setting', nargs=2, metavar=('MODE', 'BETA'),
                        help='skip the choice and report this setting')
    parser.add_argument('--sets', nargs='+', default=list(ROTATED) + ['modsec-wp', 'sr-bh-2020',
                                                                      'modsec-30day'])
    args = parser.parse_args(argv)
    start = time.time()

    def log(msg):
        print(f'[{time.time() - start:5.0f} s] {msg}', flush=True)

    model_path = os.path.join(args.root, args.model, 'model.pkl')
    with open(model_path, 'rb') as f:
        saved = pickle.load(f)
    if saved.get('kind') == 'boost':
        scorer = RequestScorer([saved['model']], BoostFeaturizer(saved.get('linear')))
    else:
        scorer = RequestScorer([saved['model']])

    sets, counts, cache = {}, {}, {}
    sets['injected-val'], counts['injected-val'] = injected_val(
        scorer, args.root, args.seed, args.min_count, args.min_length, args.learning)
    log('injected validation scored')
    for name in args.sets:
        if not os.path.exists(os.path.join(args.root, name, 'requests.jsonl.gz')):
            log(f'{name} skipped: not converted')
            continue
        if name in ROTATED:
            for part in ('select', 'test'):
                sets[f'{name}:{part}'], counts[name] = rotated(
                    scorer, args.root, name, part, args.min_count, args.min_length,
                    args.learning, cache)
        elif name == 'modsec-30day':
            sets[name] = modsec_30day(scorer, args.root, args.min_length)
        else:
            sets[name], counts[name] = halved(scorer, args.root, name, args.seed,
                                              args.min_count, args.min_length, args.learning)
        log(f'{name} scored')

    settings = [(m, b) for m in MODES for b in BETAS]
    if args.setting:
        settings = [(args.setting[0], float(args.setting[1]))]
    table = []
    caches = collections.defaultdict(dict)
    for mode, beta in settings:
        scores = {k: s.request_scores(mode, beta, caches[k]) for k, s in sets.items()}
        val_normal, val_attack, val_swap = split(sets['injected-val'], scores['injected-val'])
        t = threshold_at(val_normal, FPR)
        gap = false_alarms(val_swap, t) - false_alarms(val_normal, t)
        row = dict(mode=mode, beta=beta, threshold=r4(t), swap_gap=r4(gap),
                   validation=dict(detection=r4(detection(val_attack, t))), sets={})
        for k, s in sets.items():
            if k != 'injected-val':
                row['sets'][k] = set_report(s, scores[k], t)
        selects = [row['sets'][f'{n}:select'] for n in ROTATED if f'{n}:select' in row['sets']]
        if selects:
            row['select_mean_detection'] = r4(sum(x['at_global']['detection'] or 0 for x in selects)
                                              / len(selects))
            row['select_worst_false_alarms'] = r4(max(x['at_global']['false_alarms'] or 0
                                                      for x in selects))
        table.append(row)
        log(f'{mode} beta={beta}: threshold {t:.3f}, select detection '
            f'{row.get("select_mean_detection")}, worst FA {row.get("select_worst_false_alarms")}')

    ok = [r for r in table if r.get('select_worst_false_alarms') is not None
          and r['select_worst_false_alarms'] <= args.max_fa and r['swap_gap'] <= SWAP_GAP_LIMIT]
    if ok:
        chosen = max(ok, key=lambda r: r['select_mean_detection'])
    else:
        chosen = min(table, key=lambda r: (r.get('select_worst_false_alarms') or 0,
                                           -(r.get('select_mean_detection') or 0)))
    log(f'chosen: {chosen["mode"]} beta={chosen["beta"]}')
    notes = [f'profiles: parameters with at least {args.min_count} normal values; learning '
             f'period {"all" if args.learning is None else args.learning} normal requests per site',
             'global threshold: 1% false alarms on injected validation (scored half)',
             f'choice: best mean detection at the global threshold on the select parts, false '
             f'alarms <= {args.max_fa:.0%} on each and swap gap passing']
    with Output(args.name, 'settings.jsonl.gz', __file__, [model_path], args.root,
                notes) as out:
        for row in table:
            out.write(row)
        out.extra = dict(chosen=chosen, learning_requests=counts,
                         seconds=round(time.time() - start))
    for k, v in chosen['sets'].items():
        print(k, v['at_global'], v.get('own_threshold', {}).get('detection'), v.get('roc_auc'))


if __name__ == '__main__':
    main()
