"""Generate hard harmless values: real kinds of normal input that look odd (idea 2).

Each kind is a kind of value real sites receive and that carries characters an attack
model may over-react to. Values are built from small word lists and seeded randomness, and
are generic: none is modeled on a test set's normal traffic.

Kinds (location in brackets):
- token: JWT, base64 / base64url, hex digest, UUID, API key (query, cookie, header, body-json)
- password: 8-24 characters including symbols (body-form, body-json)
- name: names and company names with apostrophes, hyphens, ampersands (query, body-form)
- text: comments and reviews with punctuation, quotes, brackets, emoji (body-form, body-json)
- search: search queries with quotes, operators, SQL-like words used plainly (query)
- math: prices, fractions, percentages, formulas (query, body-form)
- file_path: Windows and Unix paths with spaces and brackets (body-form, body-json)
- url: nested and percent-encoded URLs, redirect targets (query, header Referer)
- json: small JSON documents sent as a parameter value (query, body-form)
- markup: Markdown, a < b comparisons, CSS values, colors (body-form, body-json)
- contact: phone numbers, addresses with # and apostrophes, emails with + (body-form)
- analytics: tracking cookie and consent strings (cookie)

Values whose shape (lower case, digits as 0) equals an attack payload's are dropped, and so
are values that occur in any test set.

Output: data/processed/hard-benign/values.jsonl.gz, rows {location, value, label: 0,
source: hard-benign, kind}, and manifest.json.

Usage: python scripts/hard_benign.py [--per-kind 2500] [--seed 2026]
"""

import argparse
import base64
import collections
import hashlib
import json
import os
import random
import string
import sys
import uuid
from urllib.parse import quote, quote_plus

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Output  # noqa: E402
from extra_normal_values import attack_shapes, shape, test_values  # noqa: E402

NAME = 'hard-benign'
FIRST = ['Liam', 'Olivia', 'Noah', 'Emma', 'Mateo', 'Sofia', 'Yuki', 'Aisha', 'Chen', 'Lars',
         'Zoë', 'José', 'Ana-María', 'Jean-Luc', 'Siobhan', 'Ngozi', 'Priya', 'Omar', 'Hana']
LAST = ["O'Brien", "D'Angelo", "O'Neil", 'Smith-Jones', 'van der Berg', 'García', 'Müller',
        "N'Diaye", 'Nakamura', "Dell'Acqua", 'Al-Sayed', 'MacDonald', 'Kowalski', 'Øster']
COMPANY = ['Smith & Sons', 'AT&T', 'Procter & Gamble', "Macy's", "Ben & Jerry's",
           'Johnson & Johnson', 'H&M', "Trader Joe's", 'Barnes & Noble', 'Toys"R"Us',
           'Yahoo!', 'E*TRADE', 'C&A', 'Marks & Spencer', "McDonald's"]
WORDS = ('great product works well fast shipping price size color fits small large love it '
         'would buy again not sure about the battery screen quality customer service order '
         'arrived late box was damaged but item fine recommend gift daughter son kitchen '
         'office garden travel bag shoes coffee table lamp book phone case').split()
PLAIN_SQL_WORDS = ['select box', 'drop down menu', 'union station', 'order by price',
                   'delete my account', 'insert coin', 'update profile', 'table lamp',
                   'drop shipping', 'select all', 'where to buy', 'union jack flag',
                   'from 9 to 5', 'alter ego', 'create account', 'join us', 'execute order',
                   'script writing course', 'alert sound settings', 'admin panel help']
EMOJI = ['🙂', '👍', '❤️', '😂', '🎉', '✨', '🙏', '🔥']
EXT = ['docx', 'pdf', 'xlsx', 'png', 'jpg', 'txt', 'csv', 'zip', 'mp4', 'pptx']
DOMAINS = ['example.com', 'shop.example.org', 'news.example.net', 'cdn.example.io',
           'accounts.example.co.uk', 'm.example.de']


def b64(rnd, n, url=False):
    raw = bytes(rnd.getrandbits(8) for _ in range(n))
    text = base64.urlsafe_b64encode(raw) if url else base64.b64encode(raw)
    return text.decode('ascii')


def token(rnd):
    kind = rnd.randrange(6)
    if kind == 0:
        header = base64.urlsafe_b64encode(json.dumps(
            {'alg': rnd.choice(['HS256', 'RS256']), 'typ': 'JWT'}).encode()).decode().rstrip('=')
        payload = base64.urlsafe_b64encode(json.dumps(
            {'sub': str(rnd.randrange(10 ** 6)), 'iat': 1700000000 + rnd.randrange(10 ** 7),
             'name': f'{rnd.choice(FIRST)} {rnd.choice(LAST)}'}).encode()).decode().rstrip('=')
        return f'{header}.{payload}.{b64(rnd, 32, True).rstrip("=")}'
    if kind == 1:
        return b64(rnd, rnd.randrange(12, 90))
    if kind == 2:
        return b64(rnd, rnd.randrange(12, 60), url=True)
    if kind == 3:
        algo = rnd.choice([hashlib.md5, hashlib.sha1, hashlib.sha256])
        return algo(str(rnd.random()).encode()).hexdigest()
    if kind == 4:
        return str(uuid.UUID(int=rnd.getrandbits(128), version=4))
    prefix = rnd.choice(['sk_live_', 'pk_test_', 'AKIA', 'ghp_', 'xoxb-', 'key-'])
    return prefix + ''.join(rnd.choices(string.ascii_letters + string.digits, k=rnd.randrange(16, 40)))


def password(rnd):
    pool = string.ascii_letters + string.digits + '!@#$%^&*()_+-=[]{};:\'",.<>/?\\|`~'
    n = rnd.randrange(8, 25)
    return ''.join(rnd.choices(pool, k=n))


def name(rnd):
    kind = rnd.randrange(3)
    if kind == 0:
        return f'{rnd.choice(FIRST)} {rnd.choice(LAST)}'
    if kind == 1:
        return rnd.choice(COMPANY) + rnd.choice(['', ' Inc.', ', Ltd.', ' (UK)', ' Co.'])
    return f'{rnd.choice(LAST)}, {rnd.choice(FIRST)}'


def sentence(rnd):
    words = rnd.choices(WORDS, k=rnd.randrange(4, 14))
    text = ' '.join(words).capitalize()
    extras = [lambda t: f'{t}!!', lambda t: f'{t}...', lambda t: f'{t} :)',
              lambda t: f'{t} (size {rnd.choice(["S", "M", "L", "XL"])})',
              lambda t: f'"{t}" - {rnd.choice(FIRST)}', lambda t: f'{t}; {rnd.choice(WORDS)} too',
              lambda t: f'{t} {rnd.choice(EMOJI)}', lambda t: f"{t}, isn't it?",
              lambda t: f'{t} -- {rnd.choice(WORDS)}', lambda t: f'{t} [edited]',
              lambda t: f'{t} 5/5 #{rnd.choice(WORDS)}', lambda t: f'{t} & {rnd.choice(WORDS)}']
    for _ in range(rnd.randrange(1, 3)):
        text = rnd.choice(extras)(text)
    return text


def search(rnd):
    kind = rnd.randrange(5)
    if kind == 0:
        return f'"{rnd.choice(WORDS)} {rnd.choice(WORDS)}" -{rnd.choice(WORDS)}'
    if kind == 1:
        return f'site:{rnd.choice(DOMAINS)} {rnd.choice(WORDS)}'
    if kind == 2:
        return rnd.choice(PLAIN_SQL_WORDS)
    if kind == 3:
        return f'{rnd.choice(WORDS)} OR {rnd.choice(WORDS)}'
    return f'{rnd.choice(WORDS)} {rnd.choice(WORDS)} (2024)'


def math(rnd):
    a, b, c = rnd.randrange(1, 100), rnd.randrange(1, 100), rnd.randrange(1, 10)
    forms = [f'({a}+{b})*{c}', f'{a}/{b}', f'{a}% off', f'${a}.{b:02d}', f'{c}/{c + 1} cup',
             f'x^2 + y^2 = {a}', f'{a} - {b} = {a - b}', f'{a}x{b}', f'>= {a}', f'{a}-{b}',
             f'{a}*{b}', f'sqrt({a})', f'€{a},{b:02d}', f'{a}°C', f'{c} 1/2']
    return rnd.choice(forms)


def file_path(rnd):
    base = f'{rnd.choice(WORDS)} {rnd.choice(WORDS)}'
    ext = rnd.choice(EXT)
    forms = [f'C:\\Users\\{rnd.choice(FIRST)}\\Documents\\{base} ({rnd.randrange(1, 9)}).{ext}',
             f'D:\\Projects\\{base}\\final_v{rnd.randrange(1, 9)}.{ext}',
             f'/home/{rnd.choice(FIRST).lower()}/My Files/{base}.{ext}',
             f'~/Downloads/{base}-{rnd.randrange(2000, 2026)}.{ext}',
             f'{base} [{rnd.randrange(1, 9)}].{ext}']
    return rnd.choice(forms)


def url(rnd):
    target = f'https://{rnd.choice(DOMAINS)}/{rnd.choice(WORDS)}/{rnd.choice(WORDS)}' \
             f'?id={rnd.randrange(10 ** 5)}&ref={rnd.choice(WORDS)}'
    kind = rnd.randrange(4)
    if kind == 0:
        return quote(target, safe='')
    if kind == 1:
        return quote(quote(target, safe=''), safe='')
    if kind == 2:
        return target
    return f'https://{rnd.choice(DOMAINS)}/login?next={quote_plus(target)}'


def json_value(rnd):
    doc = {'id': rnd.randrange(10 ** 6), 'name': name(rnd), 'tags': rnd.sample(WORDS, 3),
           'qty': rnd.randrange(1, 9), 'note': sentence(rnd)}
    keys = rnd.sample(list(doc), rnd.randrange(2, 5))
    return json.dumps({k: doc[k] for k in keys}, ensure_ascii=rnd.random() < 0.5)


def markup(rnd):
    w = rnd.choice(WORDS)
    forms = [f'**{w}** and _{rnd.choice(WORDS)}_', f'`{w}`', f'[{w}](https://{rnd.choice(DOMAINS)}/{w})',
             f'{rnd.randrange(9)} < {rnd.randrange(10, 99)}', f'a > b && b > c',
             f'#{rnd.getrandbits(24):06x}', f'rgb({rnd.randrange(256)}, {rnd.randrange(256)}, '
             f'{rnd.randrange(256)})', 'font-family: "Open Sans", sans-serif',
             f'- {w}\n- {rnd.choice(WORDS)}', f'> {sentence(rnd)}', f'<3 {w}', f'{w} -> {rnd.choice(WORDS)}']
    return rnd.choice(forms)


def contact(rnd):
    forms = [f'+1 ({rnd.randrange(200, 999)}) {rnd.randrange(100, 999)}-{rnd.randrange(1000, 9999)}',
             f'+44 20 {rnd.randrange(1000, 9999)} {rnd.randrange(1000, 9999)}',
             f"Apt #{rnd.randrange(1, 40)}, {rnd.randrange(1, 300)} O'Connell St.",
             f'{rnd.randrange(1, 999)} {rnd.choice(LAST)} Rd., Suite {rnd.randrange(100, 999)}',
             f'{rnd.choice(FIRST).lower()}+{rnd.choice(WORDS)}@{rnd.choice(DOMAINS)}',
             f'"{rnd.choice(FIRST)} {rnd.choice(LAST)}" <{rnd.choice(FIRST).lower()}@{rnd.choice(DOMAINS)}>']
    return rnd.choice(forms)


def analytics(rnd):
    forms = [f'GA1.2.{rnd.randrange(10 ** 9)}.{1700000000 + rnd.randrange(10 ** 7)}',
             f'fb.1.{rnd.randrange(10 ** 13)}.{rnd.randrange(10 ** 9)}',
             '1~' + '.'.join(str(rnd.randrange(1, 3000)) for _ in range(rnd.randrange(5, 30))),
             'CP' + b64(rnd, 30, True).replace('=', '').upper(),
             json.dumps({'necessary': True, 'analytics': rnd.random() < 0.5,
                         'marketing': rnd.random() < 0.5}),
             f'{{"lang":"{rnd.choice(["en", "de", "tr", "fr"])}","currency":"{rnd.choice(["USD", "EUR"])}"}}']
    return rnd.choice(forms)


KINDS = {
    'token': (token, ['query', 'cookie', 'header', 'body-json']),
    'password': (password, ['body-form', 'body-json']),
    'name': (name, ['query', 'body-form']),
    'text': (sentence, ['body-form', 'body-json']),
    'search': (search, ['query']),
    'math': (math, ['query', 'body-form']),
    'file_path': (file_path, ['body-form', 'body-json']),
    'url': (url, ['query', 'header']),
    'json': (json_value, ['query', 'body-form']),
    'markup': (markup, ['body-form', 'body-json']),
    'contact': (contact, ['body-form']),
    'analytics': (analytics, ['cookie']),
}


def generate(per_kind, seed):
    """Distinct rows {location, value, kind}, up to per_kind per kind."""
    rows = []
    for kind, (make, locations) in KINDS.items():
        rnd = random.Random(f'{seed}:{kind}')
        seen = set()
        for _ in range(per_kind * 20):
            if len(seen) >= per_kind:
                break
            value = make(rnd)
            if value in seen:
                continue
            seen.add(value)
            rows.append(dict(location=rnd.choice(locations), value=value, kind=kind))
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--root', default='data/processed')
    parser.add_argument('--per-kind', type=int, default=2500)
    parser.add_argument('--seed', type=int, default=2026)
    parser.add_argument('--skip-test-check', action='store_true',
                        help='do not read the test sets (for quick looks only)')
    args = parser.parse_args(argv)
    rows = generate(args.per_kind, args.seed)
    attacks, attack_path = attack_shapes(args.root)
    held, held_paths = (set(), []) if args.skip_test_check else test_values(args.root)
    stats = collections.Counter()
    kept = []
    for r in rows:
        if shape(r['value']) in attacks:
            stats['dropped_attack_shape'] += 1
        elif (r['location'], r['value']) in held:
            stats['dropped_in_test_set'] += 1
        else:
            kept.append(r)
    notes = [f'{len(KINDS)} kinds, up to {args.per_kind} distinct values each, seed {args.seed}']
    with Output(NAME, 'values.jsonl.gz', __file__, [attack_path] + held_paths, args.root,
                notes) as out:
        out.read(len(rows))
        for r in kept:
            out.write(dict(location=r['location'], value=r['value'], label=0,
                           source=NAME, kind=r['kind']))
        for reason, n in stats.items():
            out.skip(reason, n)
        out.extra = dict(per_kind=dict(collections.Counter(r['kind'] for r in kept)))
    print(dict(rows=len(kept), **stats))


if __name__ == '__main__':
    main()
