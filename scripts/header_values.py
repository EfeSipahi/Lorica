"""Normal values of standard HTTP request headers, made from the HTTP standards (step B1 of
docs/improvement-plan.md).

The values follow the grammar and the examples of RFC 9110 (HTTP semantics), RFC 9111 (caching),
RFC 7234 section 5.5 (Warning), X-Forwarded-For (a de facto header that RFC 7239 describes),
RFC 7617 (Basic), RFC 6750 (Bearer), RFC 7616 (Digest) and RFC 2965 (Cookie2: $Version="1",
the value that section 3.3.4 gives). They are training
data of the location "header" with label 0 (origin "header-std"), so that the model learns that
q-values, ETags, dates, quoted strings and `$Version="1"` are normal header text.

This module reads no file: no value comes from a test set. Host names use the reserved example
domains of RFC 2606 and the documentation addresses of RFC 5737 and RFC 3849.

Use:  header_values.generate(n, seed) -> [(value, copies), ...]: n distinct values in a fixed
      order; copies = how many times the generators made the value (a training field's count).
"""

from __future__ import annotations

import base64
import random
import string

DOMAINS = ("example.com", "example.org", "example.net")
SUBDOMAINS = ("www", "api", "cdn", "static", "shop", "mail", "app", "img", "m", "proxy")
MEDIA = ("text/html", "application/xhtml+xml", "application/xml", "text/plain", "text/css",
         "application/json", "application/javascript", "image/webp", "image/avif", "image/png",
         "image/jpeg", "image/svg+xml", "image/apng", "image/*", "audio/*", "video/*",
         "application/signed-exchange;v=b3", "text/*", "application/octet-stream", "*/*")
CHARSETS = ("utf-8", "iso-8859-1", "iso-8859-5", "windows-1252", "us-ascii", "utf-16",
            "unicode-1-1", "*")
CODINGS = ("gzip", "deflate", "br", "zstd", "compress", "identity", "*")
LANGS = ("en-US", "en", "en-GB", "tr-TR", "tr", "de-DE", "de", "fr-FR", "fr", "es-ES", "es",
         "it", "nl", "pt-BR", "ru", "ja", "zh-CN", "ar", "da", "en-gb", "sv", "pl", "*")
CC_FLAGS = ("no-cache", "no-store", "no-transform", "only-if-cached")
CC_ARGS = ("max-age", "max-stale", "min-fresh")
DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
LONG_DAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
PROTOCOLS = ("websocket", "h2c", "HTTP/2.0", "SHTTP/1.3", "IRC/6.9", "RTA/x11", "TLS/1.2")
WARN_TEXT = ("Response is stale", "Revalidation failed", "Disconnected operation",
             "Heuristic expiration", "Miscellaneous warning", "Transformation applied",
             "Miscellaneous persistent warning")
WARN_CODES = ("110", "111", "112", "113", "199", "214", "299")
PRODUCTS = ("Apache/2.4", "nginx/1.25", "squid/6.6", "Varnish/7.4", "HAProxy/2.8", "envoy",
            "cloudfront", "1.1 vegur")
FORM_TYPES = ("application/x-www-form-urlencoded", "multipart/form-data", "application/json",
              "text/plain", "application/xml", "application/octet-stream")
TOKEN_CHARS = string.ascii_letters + string.digits
TOKEN68_CHARS = string.ascii_letters + string.digits + "-._~+/"
WORDS = ("alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy",
         "mallory", "oscar", "peggy", "trent", "victor", "walter", "user", "admin", "guest",
         "test", "demo", "service", "Mufasa", "Aladdin", "john.doe", "jane")


def _q(rng):
    """A qvalue (RFC 9110 section 12.4.2): 0 to 1 with at most three decimals."""
    r = rng.random()
    if r < 0.05:
        return "1"
    if r < 0.08:
        return "0"
    digits = rng.choice((1, 1, 1, 2, 3))
    return f"0.{rng.randrange(1, 10 ** digits):0{digits}d}".rstrip("0") or "0"


def _list_with_q(rng, items, k_max=5, space=True):
    k = rng.randint(1, min(k_max, len(items)))
    parts = []
    for item in rng.sample(items, k):
        parts.append(item + (f";q={_q(rng)}" if rng.random() < 0.5 else ""))
    return (", " if space else ",").join(parts)


def _host(rng):
    d = rng.choice(DOMAINS)
    return d if rng.random() < 0.3 else f"{rng.choice(SUBDOMAINS)}.{d}"


def _token(rng, lo=8, hi=24, chars=TOKEN_CHARS):
    return "".join(rng.choice(chars) for _ in range(rng.randint(lo, hi)))


def _etag(rng):
    tag = _token(rng, 6, 20, string.ascii_letters + string.digits + "-")
    return ("W/" if rng.random() < 0.4 else "") + f'"{tag}"'


def _date(rng):
    """An HTTP-date (RFC 9110 section 5.6.7): IMF-fixdate, or the obsolete RFC 850 and asctime
    forms that a recipient must accept."""
    year = rng.randint(1995, 2026)
    month = rng.randrange(12)
    day = rng.randint(1, 28)
    h, m, s = rng.randrange(24), rng.randrange(60), rng.randrange(60)
    wd = rng.randrange(7)
    r = rng.random()
    if r < 0.85:
        return f"{DAYS[wd]}, {day:02d} {MONTHS[month]} {year} {h:02d}:{m:02d}:{s:02d} GMT"
    if r < 0.93:
        return (f"{LONG_DAYS[wd]}, {day:02d}-{MONTHS[month]}-{year % 100:02d} "
                f"{h:02d}:{m:02d}:{s:02d} GMT")
    return f"{DAYS[wd]} {MONTHS[month]} {day:2d} {h:02d}:{m:02d}:{s:02d} {year}"


def _ipv4(rng):
    nets = ((192, 0, 2), (198, 51, 100), (203, 0, 113))  # RFC 5737 documentation ranges
    a, b, c = rng.choice(nets)
    return f"{a}.{b}.{c}.{rng.randint(1, 254)}"


def _ipv6(rng):
    return "2001:db8:" + ":".join(f"{rng.randrange(65536):x}" for _ in range(rng.randint(1, 4))) \
        + "::" + f"{rng.randrange(1, 65536):x}"


def accept(rng):
    return _list_with_q(rng, MEDIA, 6, space=rng.random() < 0.3)


def accept_charset(rng):
    return _list_with_q(rng, CHARSETS, 3)


def accept_encoding(rng):
    return _list_with_q(rng, CODINGS, 4)


def accept_language(rng):
    return _list_with_q(rng, LANGS, 5, space=rng.random() < 0.3)


def cache_control(rng):
    parts = []
    for _ in range(rng.randint(1, 3)):
        if rng.random() < 0.5:
            parts.append(rng.choice(CC_FLAGS))
        else:
            arg = rng.choice(CC_ARGS)
            parts.append(arg if arg == "max-stale" and rng.random() < 0.2
                         else f"{arg}={rng.choice((0, 60, 300, 3600, 86400, rng.randint(1, 99999)))}")
    return ", ".join(dict.fromkeys(parts))


def connection(rng):
    return rng.choice(("keep-alive", "close", "Upgrade", "TE", "keep-alive, Upgrade",
                       "close, TE"))


def te(rng):
    return _list_with_q(rng, ("trailers", "gzip", "deflate", "compress", "chunked"), 3)


def pragma(rng):
    return "no-cache"


def if_match(rng):
    if rng.random() < 0.1:
        return "*"
    return ", ".join(_etag(rng) for _ in range(rng.randint(1, 3)))


def if_range(rng):
    return _etag(rng) if rng.random() < 0.5 else _date(rng)


def date(rng):
    return _date(rng)


def byte_range(rng):
    parts = []
    for _ in range(rng.randint(1, 3)):
        a = rng.randrange(0, 100000)
        r = rng.random()
        parts.append(f"{a}-{a + rng.randrange(1, 50000)}" if r < 0.6
                     else f"{a}-" if r < 0.8 else f"-{rng.randrange(1, 5000)}")
    return "bytes=" + ",".join(parts)


def max_forwards(rng):
    return str(rng.randint(0, 70))


def via(rng):
    hops = []
    for _ in range(rng.randint(1, 3)):
        proto = rng.choice(("1.0", "1.1", "HTTP/1.1", "2", "HTTP/2.0"))
        who = _host(rng) if rng.random() < 0.6 else _ipv4(rng)
        if rng.random() < 0.3:
            who += f":{rng.choice((80, 8080, 3128, 8443))}"
        hop = f"{proto} {who}"
        if rng.random() < 0.3:
            hop += f" ({rng.choice(PRODUCTS)})"
        hops.append(hop)
    return ", ".join(hops)


def warning(rng):
    code = rng.choice(WARN_CODES)
    agent = rng.choice(("-", _host(rng), f"{_host(rng)}:{rng.choice((80, 8080))}"))
    text = f'"{rng.choice(WARN_TEXT)}"'
    out = f"{code} {agent} {text}"
    if rng.random() < 0.3:
        out += f' "{_date(rng)}"'
    return out


def from_(rng):
    return f"{rng.choice(WORDS).lower().replace(' ', '')}@{rng.choice(DOMAINS)}"


def upgrade(rng):
    return ", ".join(rng.sample(PROTOCOLS, rng.randint(1, 3)))


def content_type(rng):
    t = rng.choice(FORM_TYPES)
    if t == "multipart/form-data":
        return f"{t}; boundary=----WebKitFormBoundary{_token(rng, 16, 16)}"
    if t in ("application/json", "text/plain", "application/xml") and rng.random() < 0.7:
        return f"{t}; charset={rng.choice(('utf-8', 'UTF-8', 'iso-8859-1'))}"
    return t


def authorization(rng):
    r = rng.random()
    if r < 0.4:
        user = rng.choice(WORDS)
        pw = _token(rng, 6, 14)
        cred = base64.b64encode(f"{user}:{pw}".encode()).decode()
        return f"Basic {cred}"
    if r < 0.75:
        return f"Bearer {_token(rng, 20, 60, TOKEN68_CHARS)}"
    user = rng.choice(WORDS)
    realm = rng.choice(("api@" + rng.choice(DOMAINS), "users@" + rng.choice(DOMAINS),
                        "testrealm@host.com", "http-auth@example.org"))
    uri = "/" + "/".join(_token(rng, 3, 8, string.ascii_lowercase) for _ in range(rng.randint(1, 3)))
    hexs = "0123456789abcdef"
    return (f'Digest username="{user}", realm="{realm}", nonce="{_token(rng, 32, 32, hexs)}", '
            f'uri="{uri}", qop=auth, nc={rng.randint(1, 99):08x}, '
            f'cnonce="{_token(rng, 16, 16, hexs)}", response="{_token(rng, 32, 32, hexs)}", '
            f'opaque="{_token(rng, 32, 32, hexs)}"'
            + (", algorithm=SHA-256" if rng.random() < 0.5 else ""))


def x_forwarded_for(rng):
    ips = [(_ipv4(rng) if rng.random() < 0.85 else _ipv6(rng)) for _ in range(rng.randint(1, 4))]
    return ", ".join(ips)


def cookie2(rng):
    """RFC 2965 section 3.3.4: a client that understands Version 1 cookies sends
    Cookie2: $Version="1". Version is 1 in that RFC; the value may be a token or a quoted string."""
    return '$Version="1"' if rng.random() < 0.7 else "$Version=1"


def expect(rng):
    return "100-continue"


# (generator, weight). Weights give more values to headers with many forms.
KINDS = (
    (accept, 12), (accept_charset, 5), (accept_encoding, 5), (accept_language, 10),
    (cache_control, 6), (connection, 1), (te, 2), (pragma, 1), (if_match, 6), (if_range, 4),
    (date, 8), (byte_range, 5), (max_forwards, 1), (via, 6), (warning, 4), (from_, 2),
    (upgrade, 2), (content_type, 3), (authorization, 8), (x_forwarded_for, 6), (cookie2, 1),
    (expect, 1),
)


def generate(n: int, seed: int | str = 2026, min_chars: int = 3) -> list[tuple[str, int]]:
    """n distinct header values with their copies, in a fixed order (fewer values when the
    generators cannot make more). Each draw picks a header by its weight and makes one value; a
    value that comes again adds one copy. Values shorter than min_chars after strip are not used,
    as in training."""
    rng = random.Random(f"header-values-{seed}")
    gens = [g for g, _ in KINDS]
    weights = [w for _, w in KINDS]
    copies = {}
    tries = 0
    while len(copies) < n and tries < 20 * n + 1000:
        tries += 1
        value = rng.choices(gens, weights)[0](rng)
        if len(value.strip()) < min_chars:
            continue
        copies[value] = copies.get(value, 0) + 1
    return list(copies.items())
