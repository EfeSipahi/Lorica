"""Run the main model (phase 6d) on one site: learn its normal profile, then score requests.

Phase 6d = the phase 6b combination model (models/lodo) + a per-site profile with one global
threshold (see profile_eval.py and docs/results.md). Three commands:

  config   Write the 6d settings next to the model (site_profile.json): shift mode, novelty
           weight, minimum value length, minimum values per parameter and the global
           threshold, read from a profile_eval.py run (default: data/processed/profile, the
           full-shift, weight-2 row).
  learn    Build a site's profile from its normal traffic (request records, .jsonl or
           .jsonl.gz, common format). Writes a JSON profile. Warns when the learning period
           is short: below about 5,000 requests large sites showed 8-16% false alarms.
  score    Score requests with the model and the profile; one output row per request:
           {sample_id, score, alert, top: {location, name, value, model_score, shift,
           novelty}}. Without --profile the plain model score is used (phase 6b) and
           --threshold must be set from that site's own normal traffic.

Profiles are JSON, never pickle. The model is loaded from model.pkl, so only load models
built in this repository.

Usage:
  python scripts/score_site.py config [--model models/lodo] [--from profile] [--mode full --beta 2]
  python scripts/score_site.py learn --normal NORMAL.jsonl.gz --out site.json [--model models/lodo]
  python scripts/score_site.py score --requests IN.jsonl.gz --out OUT.jsonl.gz --profile site.json
"""

import argparse
import gzip
import json
import os
import pickle
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import read_jsonl  # noqa: E402
from features import RequestScorer  # noqa: E402
from hand_features import BoostFeaturizer  # noqa: E402
from profile_eval import SiteProfile  # noqa: E402

CONFIG = 'site_profile.json'
SHORT_LEARNING = 5000


def load_scorer(root, model):
    with open(os.path.join(root, model, 'model.pkl'), 'rb') as f:
        saved = pickle.load(f)
    if saved.get('kind') == 'boost':
        return RequestScorer([saved['model']], BoostFeaturizer(saved.get('linear')))
    return RequestScorer([saved['model']])


def load_config(root, model):
    path = os.path.join(root, model, CONFIG)
    if not os.path.exists(path):
        raise SystemExit(f'{path} is missing: run "score_site.py config" first')
    with open(path, encoding='utf-8') as f:
        return json.load(f)


def config(args):
    rows = read_jsonl(os.path.join(args.root, args.source, 'settings.jsonl.gz'))
    row = next((r for r in rows if r['mode'] == args.mode and r['beta'] == args.beta), None)
    if row is None:
        raise SystemExit(f'no {args.mode} / {args.beta} row in {args.source}')
    with open(os.path.join(args.root, args.source, 'manifest.json'), encoding='utf-8') as f:
        notes = json.load(f)['notes']
    cfg = dict(mode=args.mode, beta=args.beta, threshold=row['threshold'],
               min_length=args.min_length, min_count=args.min_count,
               source=f'{args.source} ({row["mode"]}, beta {row["beta"]})', source_notes=notes)
    path = os.path.join(args.root, args.model, CONFIG)
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(cfg, f, indent=2)
        f.write('\n')
    print(f'wrote {path}: threshold {cfg["threshold"]}')


def learn(args):
    cfg = load_config(args.root, args.model)
    scorer = load_scorer(args.root, args.model)
    profile = SiteProfile(cfg['min_count'])
    n = 0
    requests = (r for r in read_jsonl(args.normal) if r.get('label', 0) == 0)
    for _, values, scores in scorer.score_requests(requests):
        n += 1
        for v, s in zip(values, scores):
            profile.add(v, s[0])
    if not n:
        raise SystemExit('no normal requests to learn from')
    profile.finish()
    data = dict(profile.to_json(), learning_requests=n, model=args.model)
    with open(args.out, 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False)
    print(f'learned {len(data["params"])} parameters from {n} normal requests -> {args.out}')
    if n < SHORT_LEARNING:
        print(f'warning: short learning period ({n} requests). Large or varied sites need '
              f'thousands; expect more false alarms until the profile is rebuilt with more.')
    return data


def judge_request(values, scores, profile, cfg):
    """(request score, top value details) under the 6d rule, or plain scores without profile."""
    best, top = float('-inf'), None
    shift_full = cfg['mode'] == 'full'
    for v, s in zip(values, scores):
        if len(v['value']) < cfg['min_length']:
            continue
        model_score = s[0]
        if profile is None:
            shift, novelty = 0.0, 0.0
        else:
            q, novelty = profile.judge(v)
            shift = q if shift_full else (max(q, 0.0) if cfg['mode'] == 'down' else 0.0)
        score = model_score - shift + cfg['beta'] * novelty
        if score > best:
            best = score
            top = dict(location=v['location'], name=v['name'], value=v['value'][:200],
                       model_score=round(model_score, 4), shift=round(shift, 4),
                       novelty=round(novelty, 4))
    return best, top


def score(args):
    cfg = load_config(args.root, args.model)
    profile = None
    if args.profile:
        with open(args.profile, encoding='utf-8') as f:
            profile = SiteProfile.from_json(json.load(f))
        threshold = cfg['threshold'] if args.threshold is None else args.threshold
    else:
        if args.threshold is None:
            raise SystemExit('without --profile, set --threshold from the site\'s own normal '
                             'traffic (phase 6b)')
        threshold = args.threshold
        cfg = dict(cfg, mode='none', beta=0.0)
    scorer = load_scorer(args.root, args.model)
    opener = gzip.open if args.out.endswith('.gz') else open
    n = alerts = 0
    with opener(args.out, 'wt', encoding='utf-8') as out:
        for request, values, scores in scorer.score_requests(read_jsonl(args.requests)):
            s, top = judge_request(values, scores, profile, cfg)
            alert = s > threshold
            n += 1
            alerts += alert
            out.write(json.dumps(dict(sample_id=request.get('sample_id'),
                                      score=None if s == float('-inf') else round(s, 4),
                                      alert=bool(alert), top=top), ensure_ascii=False) + '\n')
    print(f'scored {n} requests, {alerts} alerts (threshold {threshold}) -> {args.out}')
    return n, alerts


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--root', default='data/processed')
    parser.add_argument('--model', default='models/lodo')
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('config', help='write the 6d settings next to the model')
    p.add_argument('--source', default='profile', help='profile_eval.py output folder')
    p.add_argument('--mode', default='full', choices=['none', 'down', 'full'])
    p.add_argument('--beta', type=float, default=2.0)
    p.add_argument('--min-length', type=int, default=3)
    p.add_argument('--min-count', type=int, default=20)
    p = sub.add_parser('learn', help='build a site profile from normal traffic')
    p.add_argument('--normal', required=True, help='normal requests (.jsonl or .jsonl.gz)')
    p.add_argument('--out', required=True, help='profile JSON to write')
    p = sub.add_parser('score', help='score requests')
    p.add_argument('--requests', required=True)
    p.add_argument('--out', required=True, help='.jsonl or .jsonl.gz')
    p.add_argument('--profile', help='site profile JSON (from learn)')
    p.add_argument('--threshold', type=float,
                   help='override the global threshold (required without --profile)')
    args = parser.parse_args(argv)
    return dict(config=config, learn=learn, score=score)[args.command](args)


if __name__ == '__main__':
    main()
