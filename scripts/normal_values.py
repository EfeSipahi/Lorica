"""Normal values for step B5 of docs/improvement-plan.md: more kinds of normal (label 0) text than
the open-appsec training traffic has.

The kinds come from the error analysis of v4 and of the character CNN (docs/model-results.md, ECML
false alarms; docs/cnn-model.md): both models give false alarms on normal values that they never saw
in training. The values themselves come from public knowledge of the formats, not from any data
file:

    ua        User-Agent strings of many real formats and versions: desktop and mobile browsers from
              old to new (Firefox, Chrome, Internet Explorer / Trident, Edge, Safari, Opera,
              Konqueror, text browsers, Android and iOS web views), search and preview crawlers, and
              CMS and HTTP-library clients (WordPress/<v>; <url>, curl, Wget, python-requests, Java,
              Go-http-client, okhttp, ...). Never a scanner or attack-tool agent (FORBIDDEN_AGENTS).
    headers   Pragma and Cache-Control directives of RFC 9111 (also extension directives with a
              token or a quoted string), and standard request headers that the B1 values
              (scripts/header_values.py) do not have: Forwarded (RFC 7239), Keep-Alive, Priority
              (RFC 9218), Sec-Fetch-*, client hints (sec-ch-ua with its GREASE brands), CORS
              preflight, WebSocket, Trace Context (traceparent, tracestate, baggage) and others.
              B1 values are not made again.
    text      normal text with accented letters (Spanish, Turkish, German, French, Portuguese,
              Italian, Polish, Czech, Nordic): names, words, search phrases, addresses and cities,
              as raw UTF-8, as percent-encoded UTF-8 and as percent-encoded Latin-1 (when the text
              has a Latin-1 form), with "+" or "%20" for spaces in some.
    quote     short normal values with an apostrophe or a backslash: names (O'Brien, d'Arc),
              words (don't, l'école), sizes (5'11"), Windows paths (C:\\Users\\...) and escaped text
              (\\n, \\", \\').

Hosts are only the reserved example domains (RFC 2606, RFC 6761) and the documentation addresses
(RFC 5737, RFC 3849), also in crawler and CMS strings.

generate() reads no file. main() writes the B5 values file after the removal of values that are an
attack value (same text or same skeleton as a value of overlap-v1 or of the B4 values) and of values
that a test-set field has (same text or same skeleton: scripts/check_overlap.py scans the six test
sets), as scripts/attack_samples.py does for B4:

    data/processed/common/b5-normal-values-v1/
        values.jsonl          the kept values in the value format of docs/common-format.md
                              (label 0); meta.b5_type is the kind, meta.form the form, meta.header
                              the header name (ua, headers), meta.split the 80/10/10 skeleton split
                              of build_training_set.py
        removed-values.jsonl  each removed value and the reason
        manifest.json

Use:     generate(kind, n, seed) -> [(value, form, header), ...]: n distinct values, at most
         SKELETON_CAP[kind] with the same skeleton, in a fixed order
Run from the repository root:
    .venv/bin/python -I scripts/normal_values.py [--ua 24000 --headers 12000 --text 24000
        --quote 10000] [--force]
"""

from __future__ import annotations

import argparse
import base64
import collections
import random
import string
import sys
import urllib.parse
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_training_set as bts  # noqa: E402
import common_format as cf  # noqa: E402
import header_values as hv  # noqa: E402

KINDS = ("ua", "headers", "text", "quote")
GENERATOR_VERSION = 1
# At most this many values with the same skeleton (lower case, digit runs as 0). User-Agents
# differ mostly in their version numbers, so they may have more.
SKELETON_CAP = {"ua": 30, "headers": 5, "text": 3, "quote": 3}
FORM_CAP = 0.35  # at most this share of the values of a kind has one form
MAX_CHARS = 1024
OUT_DIR = cf.COMMON_DIR / "b5-normal-values-v1"
ATTACK_VALUES = cf.COMMON_DIR / "overlap-v1" / "attack-values.jsonl"
B4_VALUES = cf.COMMON_DIR / "b4-attack-values-v1" / "values.jsonl"

# Agents of scanners and attack tools: never a B5 normal value (test: FORBIDDEN_AGENTS).
FORBIDDEN_AGENTS = ("sqlmap", "nikto", "nmap", "acunetix", "masscan", "zgrab", "nuclei", "wpscan",
                    "dirbuster", "gobuster", "dirb/", "burp", "openvas", "nessus", "w3af", "hydra",
                    "zmeu", "morfeus", "netsparker", "appscan", "webinspect", "arachni", "skipfish",
                    "havij", "commix", "fimap", "wfuzz", "ffuf", "feroxbuster", "metasploit",
                    "qualys", "jaeles", "xsser", "whatweb", "zap/")

DOMAINS = ("example.com", "example.org", "example.net")
TLDS = ("example", "test")
DOC_NETS = ("192.0.2", "198.51.100", "203.0.113")
NAMES = ("www", "blog", "shop", "news", "app", "api", "cdn", "my", "portal", "store", "wiki",
         "forum", "mail", "static", "dev", "staging", "intranet", "docs", "help", "media")
LOWER = string.ascii_lowercase
ALNUM = string.ascii_letters + string.digits
HEX = "0123456789abcdef"
LANGS = ("en-US", "en-GB", "en", "de-DE", "de", "fr-FR", "fr", "es-ES", "es", "tr-TR", "tr",
         "it-IT", "pt-BR", "pt-PT", "nl-NL", "pl-PL", "cs-CZ", "sv-SE", "da-DK", "ru-RU", "ja-JP",
         "zh-CN", "ko-KR", "en-us", "de-de", "fr-fr", "es-es")


def host(rng) -> str:
    r = rng.random()
    if r < 0.6:
        return f"{rng.choice(NAMES)}.{rng.choice(DOMAINS)}" if rng.random() < 0.7 else \
            rng.choice(DOMAINS)
    if r < 0.8:
        return f"{rng.choice(NAMES)}.{rng.choice(TLDS)}"
    return ip(rng)


def ip(rng) -> str:
    return f"{rng.choice(DOC_NETS)}.{rng.randint(1, 254)}"


def ipv6(rng) -> str:
    return "2001:db8:" + ":".join(f"{rng.randint(0, 0xffff):x}" for _ in range(rng.randint(1, 4)))


def _tok(rng, lo, hi, chars=ALNUM) -> str:
    return "".join(rng.choice(chars) for _ in range(rng.randint(lo, hi)))


def _ver(rng, *spans) -> str:
    """A version such as 4.12.3: one number from each (lo, hi) span."""
    return ".".join(str(rng.randint(lo, hi)) for lo, hi in spans)


# ---------------------------------------------------------------------------------------------
# User-Agent strings

def _windows(rng, old=False) -> str:
    nt = rng.choice(("5.0", "5.1", "5.1", "6.0", "6.1", "6.1") if old else
                    ("6.1", "6.1", "6.2", "6.3", "10.0", "10.0", "10.0"))
    arch = rng.choice(("", "", "; WOW64", "; Win64; x64") if not old else ("", "", "; WOW64"))
    return f"Windows NT {nt}{arch}"


def _mac(rng, sep="_") -> str:
    major = rng.choice((10, 10, 10, 11, 12, 13, 14))
    minor = rng.randint(4, 15) if major == 10 else rng.randint(0, 7)
    parts = [str(major), str(minor)] + ([str(rng.randint(1, 8))] if rng.random() < 0.5 else [])
    return f"Macintosh; Intel Mac OS X {sep.join(parts)}"


def _linux(rng) -> str:
    return rng.choice(("X11; Linux x86_64", "X11; Linux i686", "X11; Ubuntu; Linux x86_64",
                       "X11; Fedora; Linux x86_64", "X11; Linux armv7l", "X11; Linux aarch64",
                       f"X11; CrOS x86_64 {rng.randint(10000, 15999)}.{rng.randint(0, 99)}.0",
                       "X11; FreeBSD amd64", "X11; OpenBSD amd64"))


def _desktop(rng, old=False) -> str:
    r = rng.random()
    return _windows(rng, old) if r < 0.55 else _mac(rng, rng.choice("_.")) if r < 0.8 else _linux(rng)


def _gecko_date(rng) -> str:
    return f"20{rng.randint(5, 16):02d}{rng.randint(1, 12):02d}{rng.randint(1, 28):02d}"


def firefox(rng):
    v = rng.randint(1, 132)
    if v <= 3:  # Firefox 1.5-3.6: Gecko 1.8/1.9 with the "U" token and a build date
        rv = rng.choice(("1.8.0.12", "1.8.1.20", "1.9.0.10", "1.9.1.9", "1.9.2.28", "1.9.2.3"))
        fx = {"1.8.0": "1.5.0", "1.8.1": "2.0.0", "1.9.0": "3.0", "1.9.1": "3.5",
              "1.9.2": "3.6"}[rv.rsplit(".", 1)[0]] + "." + rv.rsplit(".", 1)[1]
        plat = rng.choice((f"Windows; U; {_windows(rng, True)}", "X11; U; Linux i686",
                           "Macintosh; U; Intel Mac OS X 10.5"))
        return (f"Mozilla/5.0 ({plat}; {rng.choice(LANGS)}; rv:{rv}) Gecko/{_gecko_date(rng)} "
                f"Firefox/{fx}"), "firefox-old"
    gecko = "20100101" if v > 16 or rng.random() < 0.5 else _gecko_date(rng)
    ver = f"{v}.0" if rng.random() < 0.8 else f"{v}.0.{rng.randint(1, 3)}"
    out = f"Mozilla/5.0 ({_desktop(rng, v < 30)}; rv:{v}.0) Gecko/{gecko} Firefox/{ver}"
    if v < 60 and rng.random() < 0.08:
        out += rng.choice((f" SeaMonkey/2.{rng.randint(1, 53)}", f" Iceweasel/{v}.0",
                           f" Waterfox/{v}.0", f" PaleMoon/{rng.randint(25, 33)}.{rng.randint(0, 9)}"))
    return out, "firefox"


def _chrome_version(rng, major) -> str:
    if major >= 100 and rng.random() < 0.6:
        return f"{major}.0.0.0"
    return f"{major}.0.{rng.randint(200, 6800)}.{rng.randint(0, 250)}"


def chrome(rng):
    major = rng.randint(5, 131)
    wk = "537.36" if major >= 28 else rng.choice(("534.24", "535.1", "535.19", "536.5", "537.17"))
    out = (f"Mozilla/5.0 ({_desktop(rng, major < 50)}) AppleWebKit/{wk} (KHTML, like Gecko) "
           f"Chrome/{_chrome_version(rng, major)} Safari/{wk}")
    r = rng.random()
    if major >= 79 and r < 0.15:
        return out + f" Edg/{_chrome_version(rng, major)}", "edge"
    if major >= 30 and r < 0.25:
        return out + f" OPR/{max(15, major - 14)}.0.{rng.randint(1000, 5500)}.{rng.randint(0, 200)}", \
            "opera"
    if major >= 70 and r < 0.3:
        return out + rng.choice((f" Vivaldi/{rng.randint(2, 6)}.{rng.randint(0, 9)}."
                                 f"{rng.randint(100, 3300)}.{rng.randint(10, 60)}",
                                 f" YaBrowser/{rng.randint(17, 24)}.{rng.randint(1, 12)}.0.0")), \
            "chromium-other"
    return out, "chrome"


def edge_legacy(rng):
    major = rng.randint(39, 70)
    return (f"Mozilla/5.0 (Windows NT 10.0{rng.choice(('', '; Win64; x64'))}) AppleWebKit/537.36 "
            f"(KHTML, like Gecko) Chrome/{major}.0.{rng.randint(2000, 3600)}.{rng.randint(0, 200)} "
            f"Safari/537.36 Edge/{rng.randint(12, 18)}.{rng.randint(10000, 19999)}"), "edge-legacy"


def internet_explorer(rng):
    v = rng.choice(("5.0", "5.5", "6.0", "6.0", "7.0", "7.0", "8.0", "8.0", "9.0", "10.0", "11"))
    if v == "11":
        return (f"Mozilla/5.0 ({_windows(rng)}; Trident/7.0; "
                f"{rng.choice(('', 'Touch; ', 'MALCJS; ', 'MANM; '))}rv:11.0) like Gecko"), "ie"
    if v in ("9.0", "10.0"):
        trident = {"9.0": "5.0", "10.0": "6.0"}[v]
        return (f"Mozilla/5.0 (compatible; MSIE {v}; {_windows(rng)}; Trident/{trident}"
                f"{rng.choice(('', '; Touch', '; MASMJS'))})"), "ie"
    tokens = [f"MSIE {v}", rng.choice(("Windows 98", "Windows NT 5.0", _windows(rng, True)))]
    if v == "8.0":
        tokens.append("Trident/4.0")
    extra = [".NET CLR 1.1.4322", ".NET CLR 2.0.50727", ".NET CLR 3.0.4506.2152",
             ".NET CLR 3.5.30729", "InfoPath.2", "Media Center PC 5.0", "SV1", "GTB7.4"]
    tokens += rng.sample(extra, rng.randint(0, 3))
    return f"Mozilla/4.0 (compatible; {'; '.join(tokens)})", "ie"


def safari(rng):
    if rng.random() < 0.3:
        wk = rng.choice(("525.19", "528.16", "531.21.10", "533.21.1", "534.57.2"))
        ver = rng.choice(("3.1.2", "4.0", "4.0.4", "5.0.5", "5.1.7"))
        plat = rng.choice((f"Macintosh; U; Intel Mac OS X 10_{rng.randint(4, 7)}_{rng.randint(0, 8)}",
                           f"Windows; U; {_windows(rng, True)}"))
        return (f"Mozilla/5.0 ({plat}; {rng.choice(LANGS).lower()}) AppleWebKit/{wk} "
                f"(KHTML, like Gecko) Version/{ver} Safari/{wk}"), "safari-old"
    ver = f"{rng.randint(9, 17)}.{rng.randint(0, 6)}" + (f".{rng.randint(1, 3)}" if rng.random() < 0.3
                                                         else "")
    wk = rng.choice(("605.1.15", "605.1.15", "604.1.38", "603.3.8", "601.7.7"))
    return (f"Mozilla/5.0 ({_mac(rng)}) AppleWebKit/{wk} (KHTML, like Gecko) Version/{ver} "
            f"Safari/{wk}"), "safari"


def opera_presto(rng):
    lang = rng.choice(LANGS)
    plat = rng.choice((_windows(rng, True), "X11; Linux i686", "X11; Linux x86_64",
                       "Macintosh; Intel Mac OS X 10.6.8"))
    r = rng.random()
    if r < 0.6:
        return (f"Opera/9.80 ({plat}; U; {lang}) Presto/2.{rng.randint(2, 12)}.{rng.randint(100, 400)} "
                f"Version/{rng.randint(10, 12)}.{rng.randint(0, 18):02d}"), "opera-presto"
    if r < 0.85:
        return f"Opera/9.{rng.randint(0, 64):02d} ({plat}; U; {lang})", "opera-presto"
    return (f"Mozilla/4.0 (compatible; MSIE 6.0; {plat}; {lang}) Opera "
            f"{rng.randint(7, 9)}.{rng.randint(0, 60):02d}"), "opera-presto"


def konqueror(rng):
    r = rng.random()
    if r < 0.6:
        v = rng.choice(("3.4", "3.5", "3.5", "4.0", "4.2", "4.4", "4.8", "4.10"))
        khtml = f"{v}.{rng.randint(0, 10)}"
        extra = rng.choice(("Linux", "Linux; X11", f"Linux 2.6.{rng.randint(10, 32)}; X11; i686; "
                            f"{rng.choice(('en_US', 'de', 'fr', 'tr'))}", "FreeBSD"))
        tail = rng.choice(("", " (Debian)", " (Kubuntu)", " SUSE"))
        return (f"Mozilla/5.0 (compatible; Konqueror/{v}; {extra}) KHTML/{khtml} "
                f"(like Gecko){tail}"), "konqueror"
    v = rng.choice(("4.14", "5", "5.0", "19.12", "22.12"))
    return (f"Mozilla/5.0 ({_linux(rng)}) KHTML/{rng.randint(4, 5)}.{rng.randint(10, 115)}.0 "
            f"(like Gecko) Konqueror/{v}"), "konqueror"


def text_browser(rng):
    r = rng.random()
    if r < 0.35:
        return (f"Lynx/2.8.{rng.randint(5, 9)}rel.{rng.randint(1, 4)} libwww-FM/2.14 "
                f"SSL-MM/1.4.1 OpenSSL/{rng.choice(('0.9.8', '1.0.2', '1.1.1', '3.0.2'))}"), "text"
    if r < 0.6:
        return (f"Links (2.{rng.randint(1, 29)}; Linux {rng.randint(2, 6)}.{rng.randint(0, 19)}"
                f".{rng.randint(0, 99)} x86_64; GNU C {rng.randint(4, 13)}.{rng.randint(0, 3)}; "
                "text)"), "text"
    if r < 0.8:
        return f"ELinks/0.{rng.randint(11, 13)}.{rng.randint(0, 9)} (textmode; Linux; 80x24-2)", "text"
    return f"w3m/0.5.{rng.randint(1, 3)}", "text"


def netscape_old(rng):
    return rng.choice((
        f"Mozilla/4.{rng.randint(0, 8)}{rng.randint(0, 9)} [{rng.choice(('en', 'de', 'fr'))}] "
        f"({rng.choice(('Win98', 'WinNT', 'Windows NT 5.0', 'X11'))}; U)",
        f"Mozilla/5.0 (Windows; U; {_windows(rng, True)}; en-US; rv:1.8.1.12) "
        f"Gecko/{_gecko_date(rng)} Netscape/{rng.choice(('7.2', '8.1', '9.0.0.6'))}",
        f"Mozilla/5.0 (Macintosh; U; PPC Mac OS X; en) AppleWebKit/{rng.randint(85, 125)}.{rng.randint(1, 9)} "
        f"(KHTML, like Gecko) Safari/{rng.randint(85, 125)}.{rng.randint(1, 9)}",
        f"Mozilla/5.0 (Macintosh; U; Intel Mac OS X 10.4; en-US; rv:1.9.0.{rng.randint(1, 19)}) "
        f"Gecko/{_gecko_date(rng)} Camino/2.0.{rng.randint(1, 9)}")), "old"


ANDROID_DEVICES = ("SM-G991B", "SM-A515F", "SM-G973F", "SM-N960F", "SM-T510", "Pixel 7",
                   "Pixel 4a", "Pixel 8 Pro", "Nexus 5X", "Nexus 7", "Redmi Note 9 Pro",
                   "M2101K6G", "CPH2211", "ONEPLUS A6013", "moto g(7) power", "LM-Q720",
                   "HUAWEI P30", "ELE-L29", "GT-I9300", "GT-S5830", "LG-D855", "XT1068", "K")
ANDROID_BUILDS = ("RP1A.200720.012", "QP1A.190711.020", "TP1A.220624.014", "UP1A.231005.007",
                  "JZO54K", "KOT49H", "LMY47V", "MMB29P", "NRD90M", "PPR1.180610.011", "IML74K")


def android(rng):
    av = rng.choice(("4.0.3", "4.1.2", "4.4.2", "5.0", "5.1.1", "6.0.1", "7.0", "8.0.0", "8.1.0",
                     "9", "10", "11", "12", "13", "14"))
    dev = rng.choice(ANDROID_DEVICES)
    major = rng.randint(30, 131)
    ch = _chrome_version(rng, major)
    r = rng.random()
    if r < 0.4:
        return (f"Mozilla/5.0 (Linux; Android {av}; {dev}) AppleWebKit/537.36 (KHTML, like Gecko) "
                f"Chrome/{ch} Mobile Safari/537.36"), "android-chrome"
    if r < 0.55:
        return (f"Mozilla/5.0 (Linux; Android {av}; {dev}) AppleWebKit/537.36 (KHTML, like Gecko) "
                f"SamsungBrowser/{rng.randint(4, 25)}.{rng.randint(0, 2)} Chrome/{ch} "
                "Mobile Safari/537.36"), "android-samsung"
    if r < 0.75:
        app = rng.choice(("", "", f" [FB_IAB/FB4A;FBAV/{rng.randint(100, 460)}.0.0."
                          f"{rng.randint(1, 60)}.{rng.randint(10, 120)};]",
                          f" Instagram {rng.randint(100, 320)}.0.0.{rng.randint(10, 40)}."
                          f"{rng.randint(100, 120)} Android"))
        return (f"Mozilla/5.0 (Linux; Android {av}; {dev} Build/{rng.choice(ANDROID_BUILDS)}; wv) "
                f"AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/{ch} Mobile "
                f"Safari/537.36{app}"), "android-webview"
    if r < 0.88:
        old = rng.choice(("2.2", "2.3.6", "4.0.3", "4.1.2", "4.2.2", "4.4.2"))
        return (f"Mozilla/5.0 (Linux; U; Android {old}; {rng.choice(LANGS).lower()}; {dev} "
                f"Build/{rng.choice(ANDROID_BUILDS)}) AppleWebKit/{rng.choice(('533.1', '534.30'))} "
                f"(KHTML, like Gecko) Version/4.0 Mobile Safari/{rng.choice(('533.1', '534.30'))}"), \
            "android-old"
    fv = rng.randint(68, 132)
    return (f"Mozilla/5.0 (Android {av}; {rng.choice(('Mobile', 'Tablet'))}; rv:{fv}.0) "
            f"Gecko/{fv}.0 Firefox/{fv}.0"), "android-firefox"


def ios(rng):
    major = rng.randint(7, 17)
    v = f"{major}_{rng.randint(0, 6)}" + (f"_{rng.randint(1, 3)}" if rng.random() < 0.3 else "")
    dev = rng.choice(("iPhone; CPU iPhone OS", "iPhone; CPU iPhone OS", "iPad; CPU OS"))
    wk = "605.1.15" if major >= 11 else rng.choice(("601.1.46", "602.1.50", "603.1.30"))
    build = rng.choice(("15E148", "14E304", "13G36", "16D57", "11D257"))
    head = f"Mozilla/5.0 ({dev} {v} like Mac OS X) AppleWebKit/{wk} (KHTML, like Gecko)"
    r = rng.random()
    if r < 0.45:
        return f"{head} Version/{major}.{rng.randint(0, 6)} Mobile/{build} Safari/604.1", "ios-safari"
    if r < 0.65:
        return f"{head} Mobile/{build}", "ios-webview"
    if r < 0.8:
        return (f"{head} CriOS/{_chrome_version(rng, rng.randint(40, 131))} Mobile/{build} "
                "Safari/604.1"), "ios-chrome"
    if r < 0.9:
        return f"{head} FxiOS/{rng.randint(10, 132)}.{rng.randint(0, 3)} Mobile/{build} Safari/605.1.15", \
            "ios-firefox"
    return (f"{head} Mobile/{build} [FBAN/FBIOS;FBAV/{rng.randint(100, 460)}.0.0.{rng.randint(10, 60)}"
            f".{rng.randint(10, 120)};FBBV/{rng.randint(100000000, 600000000)};FBDV/iPhone"
            f"{rng.randint(9, 16)},{rng.randint(1, 8)};FBMD/iPhone;FBSN/iOS;FBSV/{v.replace('_', '.')};"
            f"FBSS/3;FBID/phone;FBLC/{rng.choice(LANGS).replace('-', '_')};FBOP/5]"), "ios-app"


def mobile_old(rng):
    return rng.choice((
        (f"Opera/9.80 (J2ME/MIDP; Opera Mini/{rng.randint(4, 9)}.{rng.randint(0, 80)}."
         f"{rng.randint(100, 35000)}/{rng.randint(20, 191)}.{rng.randint(100, 300)}; U; "
         f"{rng.choice(('en', 'tr', 'es', 'de'))}) Presto/2.{rng.randint(4, 12)}.{rng.randint(100, 400)} "
         f"Version/12.{rng.randint(10, 18)}", "opera-mini"),
        (f"BlackBerry{rng.choice(('9700', '9800', '8520', '9900'))}/{rng.randint(5, 7)}.0.0."
         f"{rng.randint(100, 900)} Profile/MIDP-2.1 Configuration/CLDC-1.1 VendorID/{rng.randint(100, 700)}",
         "blackberry"),
        (f"Mozilla/5.0 (compatible; MSIE {rng.choice(('9.0', '10.0'))}; Windows Phone "
         f"{rng.choice(('7.5', '8.0'))}; Trident/{rng.choice(('5.0', '6.0'))}; IEMobile/"
         f"{rng.choice(('9.0', '10.0'))}; ARM; Touch; NOKIA; Lumia {rng.choice(('520', '920', '1020'))})",
         "windows-phone"),
        (f"Nokia{rng.choice(('6230i', '6300', 'N95', 'E71', '3110c'))}/2.0 ({rng.randint(3, 9)}."
         f"{rng.randint(10, 99)}) Profile/MIDP-2.0 Configuration/CLDC-1.1", "nokia"),
        (f"Mozilla/5.0 (Series40; Nokia{rng.choice(('200', '311', '501'))}/{rng.randint(10, 14)}."
         f"{rng.randint(10, 99)}; Profile/MIDP-2.1 Configuration/CLDC-1.1) Gecko/20100401 "
         f"S40OviBrowser/{rng.randint(2, 5)}.{rng.randint(0, 9)}.{rng.randint(0, 9)}.{rng.randint(10, 99)}",
         "nokia"),
        (f"Mozilla/5.0 (Mobile; rv:{rng.randint(28, 48)}.0) Gecko/{rng.randint(28, 48)}.0 "
         f"Firefox/{rng.randint(28, 48)}.0 KAIOS/2.5", "kaios"),
    ))


BOTS = (  # (name, versions, url path)
    ("Googlebot", ("2.1",), "/bot.html"), ("Googlebot-Image", ("1.0",), "/bot.html"),
    ("bingbot", ("2.0",), "/bingbot.htm"), ("msnbot", ("1.1", "2.0b"), "/msnbot.htm"),
    ("DuckDuckBot", ("1.0", "1.1"), "/duckduckbot.html"), ("Baiduspider", ("2.0",), "/search/spider.html"),
    ("YandexBot", ("3.0",), "/bots"), ("YandexImages", ("3.0",), "/bots"),
    ("Applebot", ("0.1",), "/go/applebot"), ("AhrefsBot", ("7.0",), "/robot/"),
    ("SemrushBot", ("7~bl",), "/bot.html"), ("MJ12bot", ("v1.4.8",), "/"),
    ("PetalBot", ("",), "/petalbot"), ("Exabot", ("3.0",), "/go/robot"),
    ("SeznamBot", ("4.0",), "/"), ("CCBot", ("2.0",), "/faq"), ("DotBot", ("1.2",), "/dotbot"),
    ("archive.org_bot", ("",), "/details/archive.org_bot"), ("Qwantify", ("2.4w",), "/"),
)


def crawler(rng):
    name, vers, path = rng.choice(BOTS)
    ver = rng.choice(vers)
    url = f"{rng.choice(('http', 'https'))}://{rng.choice(NAMES)}.{rng.choice(DOMAINS)}{path}"
    r = rng.random()
    token = f"{name}/{ver}" if ver else name
    if r < 0.6:
        return f"Mozilla/5.0 (compatible; {token}; +{url})", "crawler"
    if r < 0.8:
        return (f"Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 "
                f"(KHTML, like Gecko) Chrome/{_chrome_version(rng, rng.randint(80, 131))} Mobile "
                f"Safari/537.36 (compatible; {token}; +{url})"), "crawler"
    return rng.choice((
        (f"facebookexternalhit/1.1 (+{url})", "preview"), ("Twitterbot/1.0", "preview"),
        (f"LinkedInBot/1.0 (compatible; Mozilla/5.0; Apache-HttpClient +{url})", "preview"),
        (f"Slackbot-LinkExpanding 1.0 (+{url})", "preview"),
        (f"WhatsApp/2.{rng.randint(19, 24)}.{rng.randint(1, 25)}.{rng.randint(1, 80)} A", "preview"),
        ("TelegramBot (like TwitterBot)", "preview"),
        (f"Mozilla/5.0 (compatible; Discordbot/2.0; +{url})", "preview"),
        (f"Feedly/1.0 (+{url}; {rng.randint(1, 900)} subscribers)", "feed"),
        (f"UptimeRobot/2.0 (+{url})", "monitor"),
        (f"Mozilla/5.0 (compatible; Yahoo! Slurp; {url})", "crawler"),
        (f"Sogou web spider/4.0(+{url})", "crawler"),
        (f"ia_archiver (+{url}; crawler@{rng.choice(DOMAINS)})", "crawler"),
    ))


def cms_client(rng):
    r = rng.random()
    scheme = rng.choice(("http", "https"))
    if r < 0.4:
        v = f"{rng.randint(3, 6)}.{rng.randint(0, 9)}" + (f".{rng.randint(1, 9)}" if rng.random() < 0.6
                                                          else "")
        site = host(rng) + rng.choice(("", "", "", "/blog", "/wordpress", "/wp", "/news"))
        if rng.random() < 0.2:
            site = f"{ip(rng)}" + rng.choice(("", f":{rng.choice((8080, 8000, 8888))}"))
        return f"WordPress/{v}; {scheme}://{site}", "wordpress"
    return rng.choice((
        (f"Drupal (+{scheme}://{host(rng)}/)", "cms"),
        (f"Drupal Command (+{scheme}://{rng.choice(DOMAINS)}/)", "cms"),
        (f"Joomla! {rng.randint(3, 5)}.{rng.randint(0, 10)} - Open Source Content Management", "cms"),
        (f"MediaWiki/1.{rng.randint(27, 42)}.{rng.randint(0, 9)}", "cms"),
        (f"WP-URLDetails/{rng.randint(1, 3)}.0 (+{scheme}://{rng.choice(DOMAINS)}/)", "cms"),
        (f"TYPO3/{rng.randint(9, 13)}.{rng.randint(0, 5)}.{rng.randint(0, 30)}", "cms"),
        (f"Ghost/{rng.randint(3, 5)}.{rng.randint(0, 90)}.{rng.randint(0, 9)} (+https://{host(rng)})",
         "cms"),
        (f"PrestaShop/{rng.randint(1, 8)}.{rng.randint(0, 7)}", "cms"),
        ("Nextcloud Server Crawler", "cms"),
        (f"Mastodon/{rng.randint(3, 4)}.{rng.randint(0, 5)}.{rng.randint(0, 9)} (http.rb/"
         f"{rng.randint(4, 5)}.{rng.randint(0, 4)}.{rng.randint(0, 9)}; +https://{host(rng)}/)", "cms"),
    ))


def library(rng):
    java = rng.choice((f"1.{rng.randint(6, 8)}.0_{rng.randint(20, 402)}",
                       f"{rng.choice((11, 17, 21))}.0.{rng.randint(1, 23)}"))
    curl = f"{rng.choice((7, 7, 8))}.{rng.randint(19, 88)}.{rng.randint(0, 2)}"
    py = f"3.{rng.randint(5, 13)}"
    return rng.choice((
        (f"curl/{curl}", "curl"),
        (f"Wget/1.{rng.randint(11, 21)}{rng.choice(('', '.1', '.2', '.3'))}"
         f"{rng.choice(('', ' (linux-gnu)', ' (darwin)', ' (mingw32)'))}", "wget"),
        (f"python-requests/2.{rng.randint(4, 32)}.{rng.randint(0, 3)}", "python"),
        (f"Python-urllib/{py}", "python"),
        (f"python-httpx/0.{rng.randint(15, 27)}.{rng.randint(0, 2)}", "python"),
        (f"Python/{py} aiohttp/3.{rng.randint(5, 10)}.{rng.randint(0, 5)}", "python"),
        (f"Java/{java}", "java"),
        (f"Apache-HttpClient/4.5.{rng.randint(1, 14)} (Java/{java})", "java"),
        (f"Apache-HttpClient/5.{rng.randint(0, 3)}.{rng.randint(0, 4)} (Java/{java})", "java"),
        (f"okhttp/{rng.choice((3, 4, 4, 5))}.{rng.randint(0, 12)}.{rng.randint(0, 3)}", "okhttp"),
        (f"Dalvik/2.1.0 (Linux; U; Android {rng.randint(5, 14)}; {rng.choice(ANDROID_DEVICES)} "
         f"Build/{rng.choice(ANDROID_BUILDS)})", "okhttp"),
        (f"Go-http-client/{rng.choice(('1.1', '2.0'))}", "go"),
        (f"node-fetch/1.0 (+https://{rng.choice(DOMAINS)}/node-fetch)", "node"),
        ("node-fetch", "node"),
        (f"axios/{rng.choice((0, 1))}.{rng.randint(1, 27)}.{rng.randint(0, 9)}", "node"),
        ("undici", "node"),
        (f"Dart/{rng.randint(2, 3)}.{rng.randint(0, 19)} (dart:io)", "dart"),
        (f"PostmanRuntime/7.{rng.randint(20, 42)}.{rng.randint(0, 9)}", "tool"),
        (f"insomnia/20{rng.randint(20, 24)}.{rng.randint(1, 8)}.{rng.randint(0, 3)}", "tool"),
        (f"HTTPie/{rng.randint(1, 3)}.{rng.randint(0, 9)}.{rng.randint(0, 9)}", "tool"),
        (f"libwww-perl/6.{rng.randint(10, 77)}", "perl"),
        (f"GuzzleHttp/{rng.randint(6, 7)}", "php"),
        (f"GuzzleHttp/6.{rng.randint(2, 5)}.{rng.randint(0, 9)} curl/{curl} PHP/"
         f"{rng.randint(5, 8)}.{rng.randint(0, 4)}.{rng.randint(0, 30)}", "php"),
        ("Ruby", "ruby"),
        (f"Faraday v{rng.randint(0, 2)}.{rng.randint(9, 12)}.{rng.randint(0, 9)}", "ruby"),
        (f"RestSharp/{rng.randint(100, 110)}.{rng.randint(0, 15)}.{rng.randint(0, 9)}.0", "dotnet"),
        (f"Microsoft-CryptoAPI/{rng.choice(('6.1', '6.3', '10.0'))}", "os"),
        (f"Windows-Update-Agent/10.0.10011.16384 Client-Protocol/{rng.choice(('1.40', '2.0', '2.33'))}",
         "os"),
        (f"Mozilla/5.0 (Windows NT; Windows NT 10.0; {rng.choice(LANGS)}) WindowsPowerShell/5.1."
         f"{rng.randint(14000, 22621)}.{rng.randint(1, 3500)}", "os"),
        (f"Debian APT-HTTP/1.3 ({rng.randint(1, 2)}.{rng.randint(0, 9)}.{rng.randint(0, 15)})", "os"),
        (f"Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0.{rng.randint(4000, 17000)}; "
         "Pro)", "os"),
        (f"MyApp/{rng.randint(1, 9)}.{rng.randint(0, 20)}.{rng.randint(0, 9)} CFNetwork/"
         f"{rng.randint(700, 1500)}.{rng.randint(0, 9)}.{rng.randint(1, 9)} Darwin/"
         f"{rng.randint(15, 23)}.{rng.randint(0, 6)}.0", "ios-app"),
    ))


UA_MAKERS = ((firefox, 14), (chrome, 18), (edge_legacy, 3), (internet_explorer, 8), (safari, 7),
             (opera_presto, 4), (konqueror, 4), (text_browser, 2), (netscape_old, 2),
             (android, 12), (ios, 9), (mobile_old, 4), (crawler, 7), (cms_client, 6),
             (library, 10))


def user_agent(rng):
    maker = rng.choices([m for m, _ in UA_MAKERS], [w for _, w in UA_MAKERS])[0]
    value, form = maker(rng)
    return value, form, "User-Agent"


# ---------------------------------------------------------------------------------------------
# Header values (RFC 9111 directives and standard headers that B1 does not make)

CC_REQUEST = ("no-cache", "no-store", "no-transform", "only-if-cached")
CC_RESPONSE = ("must-revalidate", "proxy-revalidate", "private", "public", "immutable",
               "must-understand")
CC_SECONDS = ("max-age", "max-stale", "min-fresh", "s-maxage", "stale-while-revalidate",
              "stale-if-error")
EXT_NAMES = ("community", "debug", "edge-control", "origin-pull", "cache-tag", "x-cache-key",
             "x-check-cacheable", "x-get-cache-key", "nocache", "x-feature", "variant", "ttl")
EXT_WORDS = ("UCI", "on", "off", "true", "false", "home", "beta", "eu-west", "v2", "mobile",
             "full", "short")
PRAGMA_VENDOR = ("akamai-x-cache-on", "akamai-x-cache-remote-on", "akamai-x-check-cacheable",
                 "akamai-x-get-cache-key", "akamai-x-get-true-cache-key",
                 "akamai-x-get-extracted-values", "akamai-x-get-request-id",
                 "akamai-x-serial-no", "akamai-x-get-ssl-client-session-id",
                 "x-get-checked-cacheable", "x-cache-on")
GREASE = ("Not_A Brand", "Not A(Brand", "Not)A;Brand", "Not/A)Brand", "Not.A/Brand",
          "Not-A.Brand", "Not;A=Brand", "Not A;Brand", "Not:A-Brand", "Not?A_Brand")
BRANDS = ("Google Chrome", "Chromium", "Microsoft Edge", "Opera", "Brave", "Vivaldi",
          "YaBrowser", "Samsung Internet")


def _seconds(rng) -> int:
    return rng.choice((0, 1, 30, 60, 120, 300, 600, 3600, 86400, 604800, 31536000,
                       rng.randint(1, 999999)))


def _extension(rng) -> str:
    """cache-extension / extension-pragma of RFC 9111: token [ "=" ( token / quoted-string ) ]."""
    name = rng.choice(EXT_NAMES)
    r = rng.random()
    if r < 0.3:
        return name
    if r < 0.65:
        return f"{name}={rng.choice(EXT_WORDS + (str(rng.randint(1, 9999)),))}"
    return f'{name}="{rng.choice(EXT_WORDS + ("a b", "x, y", "Set-Cookie"))}"'


def cache_control(rng):
    parts = []
    for _ in range(rng.randint(1, 4)):
        r = rng.random()
        if r < 0.3:
            parts.append(rng.choice(CC_REQUEST))
        elif r < 0.5:
            parts.append(rng.choice(CC_RESPONSE))
        elif r < 0.8:
            parts.append(f"{rng.choice(CC_SECONDS)}={_seconds(rng)}")
        elif r < 0.9:
            fields = ", ".join(rng.sample(("Set-Cookie", "Authorization", "X-Request-Id",
                                           "Content-Language"), rng.randint(1, 2)))
            parts.append(f'{rng.choice(("no-cache", "private"))}="{fields}"')
        else:
            parts.append(_extension(rng))
    sep = rng.choice((", ", ",", ", "))
    return sep.join(dict.fromkeys(parts)), "cache-control", "Cache-Control"


def pragma(rng):
    r = rng.random()
    if r < 0.4:
        items = rng.sample(PRAGMA_VENDOR, rng.randint(1, 6))
    elif r < 0.8:
        items = ["no-cache"] * (rng.random() < 0.6) + [_extension(rng)
                                                        for _ in range(rng.randint(1, 3))]
    else:
        items = [_extension(rng) for _ in range(rng.randint(1, 2))]
    return ", ".join(dict.fromkeys(items)), "pragma", "Pragma"


def forwarded(rng):
    hops = []
    for _ in range(rng.randint(1, 3)):
        pairs = []
        for key in rng.sample(("for", "proto", "by", "host"), rng.randint(1, 4)):
            if key in ("for", "by"):
                r = rng.random()
                val = (ip(rng) if r < 0.5 else f'"[{ipv6(rng)}]:{rng.randint(1024, 65535)}"'
                       if r < 0.7 else f'"{ip(rng)}:{rng.randint(1024, 65535)}"' if r < 0.85
                       else rng.choice(("unknown", "_hidden", "_proxy1")))
            elif key == "proto":
                val = rng.choice(("http", "https"))
            else:
                val = host(rng)
            pairs.append(f"{key}={val}")
        hops.append(";".join(pairs))
    return ", ".join(hops), "forwarded", "Forwarded"


def sec_ch_ua(rng):
    major = rng.randint(89, 131)
    brands = [rng.choice(GREASE), "Chromium", rng.choice(BRANDS)]
    rng.shuffle(brands)
    full = rng.random() < 0.3
    ver = (lambda b: f"{rng.randint(8, 99)}.0.0.0" if b in GREASE else
           f"{major}.0.{rng.randint(4000, 6800)}.{rng.randint(0, 200)}") if full else \
        (lambda b: str(rng.choice((8, 24, 99))) if b in GREASE else str(major))
    value = ", ".join(f'"{b}";v="{ver(b)}"' for b in dict.fromkeys(brands))
    return value, "client-hints", ("Sec-CH-UA-Full-Version-List" if full else "Sec-CH-UA")


def other_header(rng):
    r = rng.randrange(21)
    if r == 0:
        return f"timeout={rng.randint(1, 300)}, max={rng.randint(1, 1000)}", "Keep-Alive"
    if r == 1:
        return rng.choice(("u=0", "u=1", "u=2", "u=3", "u=4", "u=5", "u=0, i", "u=1, i",
                           "u=3, i", "i")), "Priority"
    if r == 2:
        return rng.choice(("document", "empty", "image", "script", "style", "font", "iframe",
                           "manifest", "worker", "video", "audio", "object", "embed")), \
            "Sec-Fetch-Dest"
    if r == 3:
        return rng.choice(("navigate", "cors", "no-cors", "same-origin", "websocket")), \
            "Sec-Fetch-Mode"
    if r == 4:
        return rng.choice(("same-origin", "same-site", "cross-site", "none")), "Sec-Fetch-Site"
    if r == 5:
        return f'"{rng.choice(("Windows", "macOS", "Linux", "Android", "Chrome OS", "iOS"))}"', \
            "Sec-CH-UA-Platform"
    if r == 6:
        return f'"{rng.choice(ANDROID_DEVICES)}"', "Sec-CH-UA-Model"
    if r == 7:
        return rng.choice(("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")), \
            "Access-Control-Request-Method"
    if r == 8:
        names = ("content-type", "authorization", "x-requested-with", "x-csrf-token",
                 "accept", "x-api-key", "cache-control", "x-request-id")
        sep = rng.choice((",", ", "))
        return sep.join(rng.sample(names, rng.randint(1, 4))), "Access-Control-Request-Headers"
    if r == 9:
        return base64.b64encode(rng.randbytes(16)).decode(), "Sec-WebSocket-Key"
    if r == 10:
        return rng.choice(("permessage-deflate; client_max_window_bits",
                           "permessage-deflate", "x-webkit-deflate-frame",
                           "permessage-deflate; client_max_window_bits=15")), \
            "Sec-WebSocket-Extensions"
    if r == 11:
        return ", ".join(rng.sample(("chat", "superchat", "graphql-ws", "graphql-transport-ws",
                                     "mqtt", "wamp.2.json", "v10.stomp"), rng.randint(1, 2))), \
            "Sec-WebSocket-Protocol"
    if r == 12:
        return (f"00-{_tok(rng, 32, 32, HEX)}-{_tok(rng, 16, 16, HEX)}-"
                f"{rng.choice(('00', '01'))}"), "traceparent"
    if r == 13:
        vendors = ("congo", "rojo", "dd", "sentry", "es", "ot")
        return ",".join(f"{v}={_tok(rng, 6, 16)}" for v in rng.sample(vendors, rng.randint(1, 3))), \
            "tracestate"
    if r == 14:
        items = [f"userId={rng.choice(hv.WORDS).lower()}", f"serverNode=DF%20{rng.randint(1, 99)}",
                 f"isProduction={rng.choice(('true', 'false'))}", f"region={rng.choice(EXT_WORDS)}"]
        return ",".join(rng.sample(items, rng.randint(1, 3))), "baggage"
    if r == 15:
        return (f"Root=1-{rng.randint(0x60000000, 0x6fffffff):08x}-{_tok(rng, 24, 24, HEX)}"
                + (f";Parent={_tok(rng, 16, 16, HEX)};Sampled={rng.randint(0, 1)}"
                   if rng.random() < 0.5 else "")), "X-Amzn-Trace-Id"
    if r == 16:
        return str(uuid.UUID(int=rng.getrandbits(128), version=4)), "X-Request-ID"
    if r == 17:
        return rng.choice(("XMLHttpRequest", "com.example.app", "Fetch")), "X-Requested-With"
    if r == 18:
        return rng.choice(("prefetch", "prefetch;prerender", "prefetch;anonymous-client-ip")), \
            "Sec-Purpose"
    if r == 19:
        return f"{host(rng)}{rng.choice(('', ':443', ':8443'))}", "Alt-Used"
    return rng.choice(("https", "http")) if rng.random() < 0.3 else host(rng), \
        rng.choice(("X-Forwarded-Proto", "X-Forwarded-Host"))


def header_value(rng):
    r = rng.random()
    if r < 0.3:
        return pragma(rng)
    if r < 0.6:
        return cache_control(rng)
    if r < 0.68:
        return forwarded(rng)
    if r < 0.78:
        return sec_ch_ua(rng)
    value, name = other_header(rng)
    return value, "standard", name


# ---------------------------------------------------------------------------------------------
# Text with accented letters

FIRST = ("José", "María", "Jesús", "Ángel", "Sofía", "Lucía", "Martín", "Inés", "Raúl", "Iñaki",
         "Çağla", "Gökhan", "Şule", "Ömer", "Ayşe", "Gülşen", "İsmail", "Ilgın", "Büşra", "Uğur",
         "Jürgen", "Jörg", "Björn", "Günther", "Käthe", "Müge", "Françoise", "Hélène", "Jérôme",
         "Benoît", "Anaïs", "Gaëlle", "Loïc", "João", "Conceição", "Estêvão", "Niccolò", "Mattè",
         "Łukasz", "Michał", "Agnieszka", "Paweł", "Jiří", "Tomáš", "Lenka", "Žofie", "Søren",
         "Åsa", "Øystein", "Bjørn", "Þóra", "Zoë", "Chloé", "Renée", "Noël")
LAST = ("García", "Martínez", "Núñez", "Peñalosa", "Ibáñez", "Gutiérrez", "Muñoz", "Álvarez",
        "Öztürk", "Yılmaz", "Çelik", "Şahin", "Doğan", "Aydın", "Güneş", "Ünal", "Kılıç",
        "Müller", "Schäfer", "Größmann", "Köhler", "Weiß", "Bäcker", "Lefèvre", "Bérénger",
        "Dupré", "Lemaître", "Gonçalves", "Simões", "Magalhães", "Brandão", "Nicolò", "Fabbrì",
        "Wójcik", "Kowalczyk", "Wałęsa", "Dvořák", "Novák", "Černý", "Jørgensen", "Ångström",
        "Sørensen", "Håkansson")
CITIES = ("Málaga", "Córdoba", "León", "Cádiz", "Logroño", "A Coruña", "İstanbul", "İzmir",
          "Eskişehir", "Muğla", "Çanakkale", "Şanlıurfa", "Diyarbakır", "München", "Köln",
          "Düsseldorf", "Nürnberg", "Zürich", "Besançon", "Orléans", "Nîmes", "Brăila",
          "São Paulo", "Brasília", "Kraków", "Łódź", "Gdańsk", "Plzeň", "Brno-střed", "Tromsø",
          "Malmö", "Göteborg", "Århus", "Reykjavík", "Forlì", "Cefalù")
STREETS = ("Calle de Alcalá", "Avenida de la Constitución", "Plaza Mayor", "Atatürk Caddesi",
           "İstiklal Caddesi", "Gül Sokak", "Bağdat Caddesi", "Hauptstraße", "Königsallee",
           "Bahnhofstraße", "Mühlenweg", "Rue de l'Église", "Boulevard Saint-Michel",
           "Place de la Gare", "Rua Augusta", "Avenida da Liberdade", "Via Garibaldi",
           "ulica Długa", "Václavské náměstí", "Søndergade", "Storgatan")
PHRASES = ("café con leche", "niño pequeño", "jamón ibérico", "año nuevo", "canción", "corazón",
           "pequeña tienda", "küçük çanta", "şehir merkezi", "güzel ev", "öğrenci indirimi",
           "çocuk ayakkabısı", "kış lastiği", "hızlı teslimat", "Größe 42", "Gemüse kaufen",
           "schöne Grüße", "Brötchen", "Straßenbahn", "Frühstück", "crème brûlée",
           "pâte à crêpes", "hôtel à Paris", "déjà vu", "fenêtre", "maçã verde", "pão de queijo",
           "ação", "città", "perché no", "più grande", "zażółć gęślą jaźń", "příliš žluťoučký kůň",
           "smørrebrød", "blåbær", "kött och potatis", "über uns", "naïve", "façade", "résumé",
           "jalapeño", "piñata", "señorita", "Ångström units")
TEXT_WORDS = ("tienda", "precio", "envío", "ayuda", "ürün", "fiyat", "sepet", "arama", "preis",
              "suche", "warenkorb", "prix", "panier", "recherche", "preço", "carrinho", "cerca",
              "cena", "košík", "pris", "søg")
TEXT_FORMS = {"utf8": 45, "percent-utf8": 30, "percent-latin1": 25}


def _text_content(rng) -> tuple[str, str]:
    r = rng.random()
    if r < 0.3:
        name = f"{rng.choice(FIRST)} {rng.choice(LAST)}"
        if rng.random() < 0.2:
            name += f" {rng.choice(LAST)}"
        return name, "name"
    if r < 0.45:
        return rng.choice(FIRST if rng.random() < 0.5 else LAST), "name"
    if r < 0.6:
        street = f"{rng.choice(STREETS)} {rng.randint(1, 250)}"
        if rng.random() < 0.6:
            street += f", {rng.randint(1000, 99999):05d} {rng.choice(CITIES)}"
        return street, "address"
    if r < 0.72:
        return rng.choice(CITIES), "city"
    if r < 0.92:
        p = rng.choice(PHRASES)
        if rng.random() < 0.3:
            p += f" {rng.choice(TEXT_WORDS)}"
        return p, "phrase"
    return f"{rng.choice(TEXT_WORDS)} {rng.choice(PHRASES)}", "phrase"


def text_value(rng):
    content, what = _text_content(rng)
    while content.isascii():  # some streets and phrases have no accented letter
        content, what = _text_content(rng)
    if rng.random() < 0.15:
        content = content.lower()
    form = bts.weighted(rng, TEXT_FORMS)
    plus = rng.random() < 0.4
    if form == "utf8":
        value = content.replace(" ", "+") if plus and rng.random() < 0.3 else content
        return value, f"{what}:{form}", None
    enc = "utf-8" if form == "percent-utf8" else "latin-1"
    try:
        content.encode(enc)
    except UnicodeEncodeError:  # no Latin-1 form (for example ş, ğ, ł): UTF-8
        form, enc = "percent-utf8", "utf-8"
    if rng.random() < 0.3:  # some clients encode only the spaces and the non-ASCII letters
        value = "".join(("+" if plus else "%20") if c == " " else c if ord(c) < 128
                        else urllib.parse.quote(c.encode(enc)) for c in content)
    else:
        raw = content.encode(enc)
        value = (urllib.parse.quote_plus(raw, safe="") if plus else
                 urllib.parse.quote(raw, safe=""))
    return value, f"{what}:{form}", None


# ---------------------------------------------------------------------------------------------
# Short values with an apostrophe or a backslash

APOS_NAMES = ("O'Brien", "O'Connor", "O'Neill", "O'Reilly", "O'Sullivan", "O'Hara", "O'Donnell",
              "D'Angelo", "D'Amico", "D'Souza", "d'Arc", "d'Alembert", "d'Artagnan", "D'Arcy",
              "N'Diaye", "N'Golo", "Dell'Orto", "Sant'Anna", "dell'Acqua", "L'Estrange",
              "Mc'Kay", "Ni'ihau", "Hawai'i", "M'Bala", "De'Ath")
FIRST_ASCII = ("Sean", "Mary", "John", "Kate", "Liam", "Aoife", "Marco", "Lucia", "Ahmed",
               "Fatou", "Joan", "Pierre", "Anne", "Patrick", "Siobhan")
APOS_WORDS = ("don't", "it's", "I'm", "can't", "won't", "that's", "let's", "o'clock", "y'all",
              "ma'am", "rock'n'roll", "rock 'n' roll", "'til", "l'école", "l'été", "aujourd'hui",
              "c'est", "qu'il", "jusqu'à", "l'amour", "dell'arte", "un'altra", "men's",
              "women's", "kids' shoes", "McDonald's", "Macy's", "Children's Hospital",
              "St. John's", "Ben & Jerry's", "Toys'R'Us", "Lowe's", "Hershey's", "I've",
              "we're", "you'll", "she'd", "Côte d'Ivoire", "Val d'Isère", "Ca' d'Oro")
SIZES = ("5'11\"", "6'2\"", "5' 8\"", "6'", "5'4", "12' x 10'", "3' 6\"")
WIN_DIRS = ("Users", "Documents", "Downloads", "Desktop", "Pictures", "Projects", "Program Files",
            "ProgramData", "temp", "Work", "Backup", "Reports", "Invoices", "Music")
WIN_FILES = ("report", "invoice", "cv", "photo", "notes", "budget", "thesis", "letter", "plan",
             "scan", "draft", "summary")
WIN_EXT = ("docx", "pdf", "xlsx", "txt", "jpg", "png", "csv", "pptx", "zip", "odt")
ESCAPED = ("say \\\"hello\\\"", "line one\\nline two", "a\\tb\\tc", "it\\'s fine",
           "don\\'t know", "first\\nsecond\\nthird", "\\\"quoted\\\" text", "50\\% off",
           "path\\\\to\\\\file", "tab\\there", "end of line\\r\\n", "Hello,\\nWorld",
           "price: 10\\$", "see C\\\\temp")


def _win_path(rng) -> str:
    drive = rng.choice("CCCDE")
    parts = [f"{drive}:"]
    if rng.random() < 0.6:
        parts += ["Users", rng.choice(FIRST_ASCII + ("alice", "bob", "admin.user"))]
    parts += rng.sample(WIN_DIRS, rng.randint(0, 2))
    name = f"{rng.choice(WIN_FILES)}{rng.choice(('', '_2024', ' (1)', '-final', '_v2'))}"
    parts.append(f"{name}.{rng.choice(WIN_EXT)}")
    sep = "\\\\" if rng.random() < 0.15 else "\\"  # JSON-escaped form
    return sep.join(parts)


IRISH = ("Brien", "Connor", "Neill", "Reilly", "Sullivan", "Hara", "Donnell", "Keefe",
         "Mahony", "Shea", "Toole", "Leary", "Dwyer", "Grady", "Rourke", "Malley", "Callaghan",
         "Driscoll", "Gorman", "Kelly", "Doherty", "Flaherty", "Meara", "Hare")
ITALIAN = ("Angelo", "Amico", "Agostino", "Alessandro", "Andrea", "Antonio", "Onofrio",
           "Ambrosio", "Alessio", "Amato", "Urso", "Orazio")
FRENCH = ("Arc", "Alembert", "Artagnan", "Orsay", "Estaing", "Aubigné", "Harcourt", "Ormesson")
NOUNS = ("Joe", "Mom", "Bob", "Ann", "Pat", "Sam", "Kim", "Dad", "Tom", "Ella", "Max", "Lily",
         "Rosa", "Hans", "Ali", "Mia", "Leo", "Nina")
SHOPS = ("Pizza", "Bakery", "Garage", "Books", "Diner", "Cafe", "Shop", "Kitchen", "Market",
         "Bar", "Deli", "Toys")
FR_NOUNS = ("hôtel", "eau", "école", "été", "accord", "œuvre", "île", "amour", "Opéra", "Orsay",
            "abord", "avion", "entrée", "usine")
DOMAINS_NT = ("CORP", "EXAMPLE", "OFFICE", "LAB", "HQ", "SALES", "WORKGROUP", "AD")


def _apostrophe_name(rng) -> str:
    r = rng.random()
    if r < 0.4:
        last = f"O'{rng.choice(IRISH)}"
    elif r < 0.65:
        last = f"D'{rng.choice(ITALIAN)}" if rng.random() < 0.6 else f"d'{rng.choice(FRENCH)}"
    else:
        last = rng.choice(APOS_NAMES)
    if rng.random() < 0.15:
        last = last.lower()
    r = rng.random()
    return (last if r < 0.4 else f"{rng.choice(FIRST_ASCII)} {last}" if r < 0.8
            else f"{last}, {rng.choice(FIRST_ASCII)}")


def _apostrophe_word(rng) -> str:
    r = rng.random()
    if r < 0.4:
        return rng.choice(APOS_WORDS)
    if r < 0.7:
        return f"{rng.choice(NOUNS)}'s{rng.choice(('', ' ' + rng.choice(SHOPS)))}"
    if r < 0.9:
        return f"{rng.choice(('l', 'd', 'L', 'D'))}'{rng.choice(FR_NOUNS)}"
    return f"{rng.choice(APOS_WORDS)} {rng.choice(('today', 'please', 'size 9', 'menu', 'open'))}"


def _escaped(rng) -> str:
    if rng.random() < 0.4:
        return rng.choice(ESCAPED)
    a, b = rng.sample(FR_NOUNS[:6] + NOUNS[:6] + ("hello", "world", "note", "item"), 2)
    return rng.choice((f"{a}\\n{b}", f"{a}\\t{b}", f'{a} \\"{b}\\"', f"{a}\\'s {b}",
                       f"{a}\\\\{b}", f"{a}\\r\\n{b}"))


def quote_value(rng):
    r = rng.random()
    if r < 0.3:
        return _apostrophe_name(rng), "apostrophe-name", None
    if r < 0.55:
        return _apostrophe_word(rng), "apostrophe-word", None
    if r < 0.58:
        return rng.choice(SIZES), "apostrophe-size", None
    if r < 0.7:
        user = rng.choice(FIRST_ASCII + NOUNS).lower() + rng.choice(("", "", ".smith", "1", "_adm"))
        return f"{rng.choice(DOMAINS_NT)}\\{user}", "backslash-account", None
    if r < 0.72:
        return "¯\\_(ツ)_/¯", "backslash-text", None
    if r < 0.88:
        return _win_path(rng), "backslash-path", None
    if r < 0.92:
        return (f"\\\\{rng.choice(('files', 'nas', 'share'))}.{rng.choice(DOMAINS)}\\"
                f"{rng.choice(WIN_DIRS)}\\{rng.choice(WIN_FILES)}.{rng.choice(WIN_EXT)}"), \
            "backslash-unc", None
    return _escaped(rng), "backslash-escape", None


MAKERS = {"ua": user_agent, "headers": header_value, "text": text_value, "quote": quote_value}


def forbidden(value: str) -> bool:
    low = value.lower()
    return any(a in low for a in FORBIDDEN_AGENTS)


def generate(kind: str, n: int, seed: int | str = 2026) -> list[tuple[str, str, str | None]]:
    """n distinct values of one kind (at most SKELETON_CAP[kind] with the same skeleton, at most
    FORM_CAP * n with the same form), in a fixed order: [(value, form, header name or None), ...].
    B1 header values are not made again. Fewer values when the makers cannot make more."""
    rng = random.Random(f"{seed}-b5-{kind}")
    b1 = set(v for v, _ in hv.generate(50000, seed)) if kind == "headers" else set()
    out, seen, per_skeleton, per_form = [], set(), collections.Counter(), collections.Counter()
    form_cap = max(1, int(FORM_CAP * n))
    for _ in range(60 * n):
        if len(out) >= n:
            break
        value, form, name = MAKERS[kind](rng)
        if (value in seen or value in b1 or len(value.strip()) < 3 or len(value) > MAX_CHARS
                or forbidden(value)):
            continue
        key = bts.skeleton(value)
        if per_skeleton[key] >= SKELETON_CAP[kind] or per_form[form] >= form_cap:
            continue
        seen.add(value)
        per_skeleton[key] += 1
        per_form[form] += 1
        out.append((value, form, name))
    return out


class _Index:
    """Exact text and skeleton of a set of values, for the attack-value check."""

    def __init__(self, values):
        self.exact = set(values)
        self.skeletons = {bts.skeleton(v) for v in self.exact}

    def match(self, value):
        if value in self.exact:
            return "exact"
        return "skeleton" if bts.skeleton(value) in self.skeletons else None


def main():
    import attack_samples as asm
    import check_overlap as co

    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--ua", type=int, default=24000)
    ap.add_argument("--headers", type=int, default=12000)
    ap.add_argument("--text", type=int, default=24000)
    ap.add_argument("--quote", type=int, default=10000)
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--force", action="store_true", help="replace an existing output folder")
    args = ap.parse_args()
    for p in (ATTACK_VALUES, B4_VALUES):
        if not p.exists():
            sys.exit(f"missing {cf.rel(p)}")
    out_dir = cf.prepare_output_dir(OUT_DIR, args.force)
    counts = collections.Counter()
    attack = _Index([v["value"] for v in cf.read_jsonl(ATTACK_VALUES) if v.get("label") == 1]
                    + [v["value"] for v in cf.read_jsonl(B4_VALUES)])
    records, removed = [], []
    for kind in KINDS:
        made = generate(kind, getattr(args, kind), args.seed)
        counts[f"{kind}_generated"] = len(made)
        for i, (value, form, name) in enumerate(made):
            meta = {"b5_type": kind, "form": form, "split": bts.split_of(bts.skeleton(value)),
                    "generator_version": GENERATOR_VERSION}
            if name:
                meta["header"] = name
            rec = {"value_id": f"b5-samples:{kind}:{i}", "source": "b5-samples",
                   "source_file": "scripts/normal_values.py", "value": value, "label": 0,
                   "attack_type": None, "meta": meta}
            hit = attack.match(value)
            if hit:
                counts[f"{kind}_removed_attack_value_{hit}"] += 1
                removed.append(dict(rec, reason=f"attack value (overlap-v1 or B4), same {hit}"))
                continue
            records.append(rec)
    print(f"{len(records):,} values; scanning the test sets", flush=True)
    index = asm.SkeletonIndex([r["value"] for r in records])
    inputs = [ATTACK_VALUES, B4_VALUES]
    matches, *_ = co.scan_test_sets(index, inputs)
    test_table = collections.Counter()
    with cf.JsonlWriter(out_dir / "values.jsonl", cf.validate_value) as w:
        for rec in records:
            kind, value = rec["meta"]["b5_type"], rec["value"]
            m = matches.get(bts.skeleton(value))
            if m:
                exact = index.exact_hits[value] > 0
                for (src, lab), _n in m.items():
                    test_table[f"{kind} -> {src} (label {lab})"] += 1
                counts[f"{kind}_removed_test_overlap_{'exact' if exact else 'skeleton'}"] += 1
                removed.append(dict(rec, reason="same text or skeleton as a test-set field",
                                    exact=exact, matches=[{"test_source": s, "test_label": lab,
                                                           "fields": c}
                                                          for (s, lab), c in sorted(m.items())]))
                continue
            w.write(rec)
            counts[f"{kind}_kept"] += 1
            counts[f"{kind}_kept_{rec['meta']['split']}"] += 1
            counts[f"{kind}_form:{rec['meta']['form']}"] += 1
    with cf.JsonlWriter(out_dir / "removed-values.jsonl", lambda r: None) as w:
        for rec in removed:
            w.write(rec)
    cf.write_manifest(
        out_dir, script=Path(__file__), inputs=inputs, counts=dict(sorted(counts.items())),
        labels={0: sum(counts[f"{k}_kept"] for k in KINDS)},
        decoding="none: the generator writes the values as they are (the text kind has "
                 "percent-encoded forms on purpose)",
        notes=["Normal values made by scripts/normal_values.py (step B5) from public knowledge of "
               "the formats; generate() reads no file. Reserved hosts and documentation "
               "addresses only. No scanner or attack-tool agent (FORBIDDEN_AGENTS).",
               "The kinds (old and rare User-Agents, Pragma and Cache-Control directives, "
               "accented text, short values with an apostrophe or a backslash) were chosen from "
               "the error analysis of test-set false alarms, so test-set gains are optimistic.",
               "Removed: a value with the same text or skeleton as a label-1 value of overlap-v1 "
               "or a B4 value; a value with the same text or skeleton as a field of a test set "
               "(any label; check_overlap.scan_test_sets).",
               "meta.split: the keyed 80/10/10 skeleton split of build_training_set.py; training "
               "uses the train split, the val split goes into the B5 check set."],
        extra={"args": vars(args), "generator_version": GENERATOR_VERSION,
               "skeleton_cap": SKELETON_CAP,
               "test_overlap_kind_to_test_source": dict(test_table.most_common())})
    print({k: v for k, v in sorted(counts.items()) if "form:" not in k})


if __name__ == "__main__":
    main()
