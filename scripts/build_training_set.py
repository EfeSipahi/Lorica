"""Step M1: make the training set by field-level injection (see docs/model-plan.md).

Inputs:  data/processed/common/openappsec-legit-fields-v1/fields.jsonl.gz (normal fields)
         data/processed/common/overlap-v1/attack-values.jsonl (attack values after step 9)
Output:  data/processed/model/<name>/ (default training-set-v3)
    train-fields.jsonl.gz   shuffled training fields: {location, value, label, attack_type, origin,
                            value_id, count}; count = copies of a normal field before deduplication
    val-requests.jsonl.gz   validation requests: normal, attack (one injected field), swap
    test-requests.jsonl.gz  injected test requests, same kinds
    manifest.json

Split: sites (open-appsec site files) and attack values both go 80/10/10 into train, val and
test by a keyed hash. Attack values are hashed by their skeleton, so near-copies stay together.

training-set-v3 adds three kinds of normal (label 0) training fields, all from training sites:
    url-value        URL values (Origin headers, Referer URLs, URL values of fields), put into a
                     query, cookie or body-form field (--url-values)
    swap             normal values from other training sites, placed like attack values
                     (--swap-rate per attack field)
    base64-decoded   the readable text inside base64 values (model_features.base64_text)
These use their own random generator, so the validation and test requests are the same as in
training-set-v2.

Step B1 of docs/improvement-plan.md (off by default) adds two more kinds of normal fields:
    url-http         http:// forms of the training URLs, with and without "www.", with paths and
                     query parameters of training URLs, some percent-encoded; put into a query,
                     cookie or body-form field (--http-urls)
    header-std       normal values of standard request headers, made from the HTTP standards by
                     scripts/header_values.py (--header-values); location "header"
They use a third random generator and are put in at random places AFTER the order of all other
rows is final. A B1 value that is already a training field is not added. So the rows of the other
origins are exactly the rows of training-set-v3, in the same order, and the validation and test
requests do not change.

Step B4 (off by default) adds attack (label 1) fields from the B4 values file
(data/processed/common/b4-attack-values-v1/values.jsonl, made by scripts/attack_samples.py):
    b4-deser         deserialization samples (--b4-deser): cookie, body-raw, body-form, header;
                     a base64 sample also gives its readable text (model_features.base64_text)
                     as a field of the same location
    b4-cmdi          cmdi samples (--b4-cmdi): the location table of cmdi
    b4-log4shell     log4shell samples (--b4-log4shell): the location table of log4shell
Only values of the train split are used (at most the given number per origin), each --copies
times. Each origin has its own random generator, and the new rows are put in with one more
generator AFTER all other rows (B1 included) are in their final order. So without the B4 origins
the rows are those of the build without B4, and the validation and test requests do not change.
The val split of the B4 values goes into a small check set (b4-check-requests.jsonl.gz, one
injected value in a validation-site request each), for reporting only.

Step B5 (off by default) adds normal (label 0) fields from the B5 values file
(data/processed/common/b5-normal-values-v1/values.jsonl, made by scripts/normal_values.py):
    b5-ua            User-Agent strings of many formats and versions (--b5-ua): location header
    b5-headers       Pragma and Cache-Control directives and other standard header values
                     (--b5-headers): location header
    b5-text          text with accented letters, raw and percent-encoded (--b5-text): query,
                     body-form, cookie
    b5-quote         short values with an apostrophe or a backslash (--b5-quote): query,
                     body-form, cookie, body-json
Only values of the train split are used (at most the given number per origin), once each. A value
that is already a training field (at the same location) is not added. Each origin has its own
random generator, and the new rows are put in with one more generator AFTER all other rows (B4
included) are in their final order. So without the B5 origins the rows are those of the build
without B5, and the validation and test requests do not change. The val split of the B5 values
goes into a small check set (b5-check-requests.jsonl.gz: one val-split value in a normal
validation-site request each), for reporting only.

Versions (--version, default v3): v4 sets the defaults of the B1 and B4 options below (B1 fixes
and the B4 cmdi and log4shell values, no deserialization) and the name training-set-v4; v5 is v4
with all B5 values (train split) and the name training-set-v5; v5-val30 is v5 with a bigger
validation set (below). Options given on the command line still win.

Bigger validation set (--val-from-train P, default 0): P% of the train-split sites go to
validation, by a second keyed hash of the site file (key lorica-val30-v1). The test-split sites,
the attack-value split and the B4/B5 value splits do not change. With P = 25 the sites go about
60/30/10 into train, validation and injected test. --test-from SET takes test-requests.jsonl.gz
byte for byte from another build (its sha256 must match the manifest of SET, and its sites must be
test-split sites), so the injected test stays exactly the same. The validation sample keeps the
rule of v5 (a uniform sample of the requests of all validation sites), and v5-val30 takes about
the same share of each site as v5 (38,000 normal, 19,000 attack and 19,000 swap requests from
about 2.5 times as many validation requests). So validation gets more sites, not only more
requests of the same sites.

Run from the repository root:
    .venv/bin/python -I scripts/build_training_set.py [--force]
    training-set-v4: --version v4 (= --name training-set-v4 --http-urls 50000
        --header-values 50000 --b4-cmdi 5000 --b4-log4shell 2000)
    training-set-v5: --version v5 (= v4 with --name training-set-v5 --b5-ua 30000
        --b5-headers 30000 --b5-text 30000 --b5-quote 30000)
    training-set-v5-val30: --version v5-val30 (= v5 with --name training-set-v5-val30
        --val-from-train 25 --test-from training-set-v5 --eval-normal 38000 --eval-attack 19000
        --eval-swap 19000)
    training-set-v2: --name training-set-v2 --url-values 0 --swap-rate 0 --no-base64
    training-set-v3-b1: --name training-set-v3-b1 --http-urls 50000 --header-values 50000
    training-set-v3-b4: --name training-set-v3-b4 --http-urls 50000 --header-values 50000
        --b4-deser 1500 --b4-cmdi 5000 --b4-log4shell 2000
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import random
import re
import shutil
import sys
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402
import header_values as hv  # noqa: E402
import model_features as mf  # noqa: E402
import path_rules as pr  # noqa: E402

# Defaults per version; v3 is the default of every option.
VERSIONS = {
    "v3": {},
    "v4": {"name": "training-set-v4", "http_urls": 50000, "header_values": 50000,
           "b4_cmdi": 5000, "b4_log4shell": 2000},
}
VERSIONS["v5"] = dict(VERSIONS["v4"], name="training-set-v5", b5_ua=30000, b5_headers=30000,
                      b5_text=30000, b5_quote=30000)
VERSIONS["v6"] = dict(VERSIONS["v5"], name="training-set-v6", b6_crlf=5000, b6_sqli=5000,
                      b6_cmd=5000, b6_ssti=5000)
VERSIONS["v5-val30"] = dict(VERSIONS["v5"], name="training-set-v5-val30", val_from_train=25,
                            test_from="training-set-v5", eval_normal=38000, eval_attack=19000,
                            eval_swap=19000)

LEGIT_FIELDS = cf.COMMON_DIR / "openappsec-legit-fields-v1" / "fields.jsonl.gz"
VALUES = cf.COMMON_DIR / "overlap-v1" / "attack-values.jsonl"
B4_VALUES = cf.COMMON_DIR / "b4-attack-values-v1" / "values.jsonl"
B5_VALUES = cf.COMMON_DIR / "b5-normal-values-v1" / "values.jsonl"
B6_VALUES = cf.COMMON_DIR / "b6-attack-values-v1" / "values.jsonl"

SPLIT_KEY = b"lorica-split-v1"
SPLITS = (("train", 80), ("val", 10), ("test", 10))
VAL_MOVE_KEY = b"lorica-val30-v1"  # second hash: train-split sites that go to validation
MAX_VALUE_CHARS = 4096

GENERIC = {"query": 40, "body-form": 15, "body-json": 15, "cookie": 10, "header": 8,
           "referer-query": 7, "path": 5}
LOCATION_WEIGHTS = {
    "path-traversal": {"query": 45, "body-form": 15, "body-json": 15, "path": 25},
    "bare-path": {"query": 60, "body-form": 20, "body-json": 20},
    "log4shell": {"header": 50, "query": 25, "body-json": 15, "cookie": 10},
    "xxe": {"body-raw": 60, "query": 20, "body-form": 20},
}
HEADER_NAMES = (("User-Agent", 60), ("X-Forwarded-For", 20), ("X-Api-Version", 20))
NEW_NAMES = ("id", "q", "page", "search", "name", "item", "cat", "ref")
FILE_NAMES = ("file", "path", "page", "doc", "template", "include")

URL_LOCATIONS = {"query": 50, "cookie": 25, "body-form": 25}
SWAP_POOL = 200000
_DIGITS = re.compile(r"\d+")
_WS = re.compile(r"\s+")
_URL = re.compile(r"^(?:https?:)?//[^\s/?#]+", re.IGNORECASE)
MAX_URL_CHARS = 2048
_URL_PARTS = re.compile(r"^(?:https?:)?//([^\s/?#]+)([^?#]*)(\?[^#]*)?", re.IGNORECASE)
_IP_HOST = re.compile(r"^[\d.:\[\]]+$")
HTTP_URL_ROUNDS = 4  # at most this many variants per training URL
# Step B4: (type in meta.b4_type, origin, switch). Deserialization has its own location table;
# cmdi and log4shell use the tables above.
B4_ORIGINS = (("deserialization", "b4-deser", "b4_deser"), ("cmdi", "b4-cmdi", "b4_cmdi"),
              ("log4shell", "b4-log4shell", "b4_log4shell"))
B4_LOCATIONS = {"deserialization": {"cookie": 40, "body-raw": 25, "body-form": 20, "header": 15}}
# Step B5: (type in meta.b5_type, origin, switch) and the locations of each type.
B5_ORIGINS = (("ua", "b5-ua", "b5_ua"), ("headers", "b5-headers", "b5_headers"),
              ("text", "b5-text", "b5_text"), ("quote", "b5-quote", "b5_quote"))
B5_LOCATIONS = {"ua": {"header": 1}, "headers": {"header": 1},
                "text": {"query": 50, "body-form": 30, "cookie": 20},
                "quote": {"query": 45, "body-form": 30, "cookie": 15, "body-json": 10}}
# Step B6: (type in meta.b6_type, origin, switch) and the locations of each type.
B6_ORIGINS = (("crlf", "b6-crlf", "b6_crlf"), ("sqli-word", "b6-sqli", "b6_sqli"),
              ("cmd-oob", "b6-cmd", "b6_cmd"), ("ssti", "b6-ssti", "b6_ssti"))
B6_LOCATIONS = {"crlf": {"query": 40, "header": 25, "cookie": 15, "body-form": 10, "path": 10},
                "sqli-word": {"query": 45, "body-form": 20, "body-json": 10, "cookie": 10,
                              "path": 10, "header": 5},
                "cmd-oob": {"query": 45, "body-form": 20, "body-json": 10, "header": 15,
                            "cookie": 5, "path": 5},
                "ssti": {"query": 40, "body-form": 20, "body-json": 20, "path": 15, "cookie": 5}}


def split_of(key: str) -> str:
    h = int.from_bytes(hashlib.blake2b(key.encode("utf-8", "surrogatepass"), key=SPLIT_KEY,
                                       digest_size=8).digest(), "big") % 100
    for name, share in SPLITS:
        if h < share:
            return name
        h -= share
    raise AssertionError


def moved_to_val(site: str, share: int) -> bool:
    """True for about share% of the sites, by a second keyed hash (--val-from-train)."""
    h = int.from_bytes(hashlib.blake2b(site.encode("utf-8", "surrogatepass"), key=VAL_MOVE_KEY,
                                       digest_size=8).digest(), "big") % 100
    return h < share


def copy_test_requests(source: str, out_dir: Path, test_sites) -> dict:
    """Copy test-requests.jsonl.gz of another build byte for byte. Its sha256 must be the one in
    the manifest of that build, and its sites must be test-split sites."""
    folder = mf.MODEL_DIR / source
    man = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    want = {o["path"]: o["sha256"] for o in man["outputs"]}.get("test-requests.jsonl.gz")
    src = folder / "test-requests.jsonl.gz"
    got = cf.sha256_file(src)
    if want is None or got != want:
        sys.exit(f"{cf.rel(src)}: sha256 is not the one in its manifest")
    sites = {r["site"] for r in cf.read_jsonl(src)}
    if not sites <= set(test_sites):
        sys.exit(f"{cf.rel(src)}: {len(sites - set(test_sites))} sites are not test-split sites")
    shutil.copyfile(src, out_dir / "test-requests.jsonl.gz")
    return {"from": source, "sha256": got, "sites": len(sites)}


def skeleton(value: str) -> str:
    """Lower case, digit runs as 0, white space as one space: near-copies get one key."""
    return _WS.sub(" ", _DIGITS.sub("0", value.lower())).strip()


def weighted(rng: random.Random, table) -> str:
    items = list(table.items()) if isinstance(table, dict) else list(table)
    return rng.choices([k for k, _ in items], weights=[w for _, w in items])[0]


def location_for(rng, attack_type, flags) -> str:
    if "bare-path" in (flags or ()):
        return weighted(rng, LOCATION_WEIGHTS["bare-path"])
    return weighted(rng, LOCATION_WEIGHTS.get(attack_type, GENERIC))


def b4_location(rng, b4_type) -> str:
    return weighted(rng, B4_LOCATIONS.get(b4_type) or LOCATION_WEIGHTS.get(b4_type, GENERIC))


def load_b4_values(path, counts):
    """B4 values with label 1 per type and split: {type: {split: [value records]}}."""
    out = {t: {name: [] for name, _ in SPLITS} for t, _, _ in B4_ORIGINS}
    for v in cf.read_jsonl(path):
        t = v["meta"]["b4_type"]
        if v["label"] != 1 or len(v["value"]) > MAX_VALUE_CHARS:
            counts[f"b4_values_skipped:{t}"] += 1
            continue
        out[t][v["meta"]["split"]].append(v)
    for t, splits in out.items():
        for name, vals in splits.items():
            counts[f"b4_values_{name}:{t}"] = len(vals)
    return out


def make_b4_check_set(carriers, b4_values, types, rng, counts):
    """One injected request per val-split B4 value, in a validation-site request (for
    reporting only: the thresholds come from the normal validation requests)."""
    out = []
    for t in types:
        for v in b4_values[t]["val"]:
            sid, site, fields = rng.choice(carriers)
            new, info = place(fields, b4_location(rng, t), v["value"], rng,
                              header_name=weighted(rng, HEADER_NAMES),
                              new_name=rng.choice(NEW_NAMES))
            counts[f"b4_check_location:{t}:{info['location']}"] += 1
            out.append({"request_id": f"{sid}+{v['value_id']}", "kind": "attack", "label": 1,
                        "site": site, "attack_type": t, "value_id": v["value_id"],
                        "injected": info, "fields": new})
        counts[f"b4_check_requests:{t}"] = len(b4_values[t]["val"])
    return out


def load_b5_values(path, counts):
    """B5 values with label 0 per type and split: {type: {split: [value records]}}."""
    out = {t: {name: [] for name, _ in SPLITS} for t, _, _ in B5_ORIGINS}
    for v in cf.read_jsonl(path):
        t = v["meta"]["b5_type"]
        if v["label"] != 0 or t not in out:
            counts[f"b5_values_skipped:{t}"] += 1
            continue
        out[t][v["meta"]["split"]].append(v)
    for t in out:
        for name, vals in out[t].items():
            counts[f"b5_values_{name}:{t}"] = len(vals)
    return out


def make_b5_check_set(carriers, b5_values, types, rng, counts):
    """One normal validation-site request per val-split B5 value, with the value in one field
    (for reporting only: a score above the validation threshold is a false alarm)."""
    out = []
    for t in types:
        for v in b5_values[t]["val"]:
            sid, site, fields = rng.choice(carriers)
            new, info = place(fields, weighted(rng, B5_LOCATIONS[t]), v["value"], rng,
                              header_name=v["meta"].get("header") or "User-Agent",
                              new_name=rng.choice(NEW_NAMES))
            counts[f"b5_check_location:{t}:{info['location']}"] += 1
            out.append({"request_id": f"{sid}+{v['value_id']}", "kind": "normal", "label": 0,
                        "site": site, "attack_type": None, "b5_type": t,
                        "value_id": v["value_id"], "injected": info, "fields": new})
        counts[f"b5_check_requests:{t}"] = len(b5_values[t]["val"])
    return out


def load_b6_values(path, counts):
    """B6 values with label 1 per type and split: {type: {split: [value records]}}."""
    out = {t: {name: [] for name, _ in SPLITS} for t, _, _ in B6_ORIGINS}
    for v in cf.read_jsonl(path):
        t = v["meta"]["b6_type"]
        if v["label"] != 1 or t not in out or len(v["value"]) > MAX_VALUE_CHARS:
            counts[f"b6_values_skipped:{t}"] += 1
            continue
        out[t][v["meta"]["split"]].append(v)
    for t in out:
        for name, vals in out[t].items():
            counts[f"b6_values_{name}:{t}"] = len(vals)
    return out


def make_b6_check_set(carriers, b6_values, types, rng, counts):
    """One injected request per val-split B6 value, in a validation-site request (for
    reporting only: the thresholds come from the normal validation requests)."""
    out = []
    for t in types:
        for v in b6_values[t]["val"]:
            sid, site, fields = rng.choice(carriers)
            new, info = place(fields, weighted(rng, B6_LOCATIONS[t]), v["value"], rng,
                              header_name=weighted(rng, HEADER_NAMES),
                              new_name=rng.choice(NEW_NAMES))
            counts[f"b6_check_location:{t}:{info['location']}"] += 1
            out.append({"request_id": f"{sid}+{v['value_id']}", "kind": "attack", "label": 1,
                        "site": site, "attack_type": t, "value_id": v["value_id"],
                        "injected": info, "fields": new})
        counts[f"b6_check_requests:{t}"] = len(b6_values[t]["val"])
    return out


def path_dir(path: str) -> str:
    return path[:path.rfind("/") + 1] or "/"


def place(fields, location, value, rng, *, header_name="User-Agent", new_name="id"):
    """Put value into one field at location: replace a field there, or add one.

    fields: list of [location, name, value]. Returns (new fields, info).
    When the request has no field at that location, the value goes into a new query parameter.
    """
    fields = [list(f) for f in fields]
    if location == "body-raw":
        rest = [f for f in fields if not f[0].startswith("body-")]
        mode = "replace-body" if len(rest) < len(fields) else "add-body"
        return rest + [["body-raw", None, value]], {"location": "body-raw", "name": None, "mode": mode}
    if location == "header":
        idx = [i for i, f in enumerate(fields)
               if f[0] == "header" and (f[1] or "").lower() == header_name.lower()]
        if idx:
            fields[rng.choice(idx)][2] = value
            return fields, {"location": "header", "name": header_name, "mode": "replace"}
        fields.append(["header", header_name, value])
        return fields, {"location": "header", "name": header_name, "mode": "add"}
    idx = [i for i, f in enumerate(fields) if f[0] == location]
    if idx:
        i = rng.choice(idx)
        if location == "path":
            fields[i][2] = path_dir(fields[i][2]) + value
        else:
            fields[i][2] = value
        return fields, {"location": location, "name": fields[i][1], "mode": "replace"}
    fields.append(["query", new_name, value])
    return fields, {"location": "query", "name": new_name, "mode": "add"}


def load_values(counts):
    """Attack values per split, and benign (label 0) values for training."""
    attacks = {name: [] for name, _ in SPLITS}
    benign = []
    for v in cf.read_jsonl(VALUES):
        if v["label"] is None:
            counts["values_skipped_label_null"] += 1
            continue
        if len(v["value"]) > MAX_VALUE_CHARS:
            counts["values_skipped_longer_than_4096"] += 1
            continue
        if v["label"] == 0:
            benign.append(v)
            continue
        attacks[split_of(skeleton(v["value"]))].append(v)
    for name, vals in attacks.items():
        counts[f"attack_values_{name}"] = len(vals)
    counts["benign_values"] = len(benign)
    return attacks, benign


def iter_requests(path):
    """Yield (sample_id, group, [[location, name, value], ...]) from a fields file."""
    current, group, fields = None, None, []
    for f in cf.read_jsonl(path):
        if f["sample_id"] != current:
            if current is not None:
                yield current, group, fields
            current, group, fields = f["sample_id"], f["group"], []
        fields.append([f["location"], f["name"], f["value"]])
    if current is not None:
        yield current, group, fields


class Reservoir:
    def __init__(self, size, rng):
        self.size, self.rng, self.items, self.seen = size, rng, [], 0

    def add(self, item):
        self.seen += 1
        if len(self.items) < self.size:
            self.items.append(item)
        else:
            j = self.rng.randrange(self.seen)
            if j < self.size:
                self.items[j] = item


def train_normal_fields(fields, rng, max_cookies, max_json, headers="C"):
    """The fields of one training request that go into the training set."""
    out, cookies, leaves = [], [], []
    for loc, name, value in fields:
        if not mf.scored(loc, name, headers):
            continue
        if loc == "cookie":
            cookies.append((loc, value))
        elif loc == "body-json":
            leaves.append((loc, value))
        else:
            out.append((loc, value))
    out += rng.sample(cookies, min(max_cookies, len(cookies)))
    out += rng.sample(leaves, min(max_json, len(leaves)))
    return out


def request_urls(fields):
    """URL values of one request: Origin, the Referer as https://host/path, and field values
    that are URLs."""
    out, host, path = [], None, ""
    for loc, name, value in fields:
        if loc == "referer-host":
            host = value
        elif loc == "referer-path":
            path = value
        elif _URL.match(value) and len(value) <= MAX_URL_CHARS:
            out.append(value)
    if host:
        out.append(f"https://{host}{path}")
    return out


def url_parts(url: str):
    """(host, path, query) of an absolute or scheme-relative URL; None when it is not one."""
    m = _URL_PARTS.match(url)
    if not m:
        return None
    return m.group(1), m.group(2), m.group(3) or ""


def bare_domain(host: str) -> bool:
    """True for a registered domain without a subdomain (example.com, example.co.uk): the only
    hosts that get "www." in front."""
    name = host.split(":")[0].lower()
    if _IP_HOST.match(name):
        return False
    parts = name.split(".")
    return len(parts) == 2 or (len(parts) == 3 and len(parts[2]) == 2 and len(parts[1]) <= 3)


def http_variant(rng, url, paths, queries):
    """An http:// form of a training URL: "www." added or removed, the path kept, removed or
    taken from another training URL, sometimes a query of a training URL, sometimes
    percent-encoded as a whole (as URL values in query and cookie fields often are)."""
    parts = url_parts(url)
    if parts is None:
        return None
    host, path, query = parts
    if rng.random() < 0.5:
        if host.lower().startswith("www."):
            host = host[4:]
        elif bare_domain(host):
            host = "www." + host
    r = rng.random()
    if r < 0.3:
        path = ""
    elif r < 0.45:
        path = "/"
    elif r >= 0.8 or not path:
        path = rng.choice(paths) if paths else "/"
    r = rng.random()
    if r < 0.3:
        query = query or (rng.choice(queries) if queries else "")
    elif r < 0.45 and queries:
        query = rng.choice(queries)
    else:
        query = ""
    if query and not path:
        path = "/"
    value = f"http://{host}{path}{query}"
    if rng.random() < 0.2:
        value = urllib.parse.quote(value, safe="")
    return value if len(value) <= MAX_URL_CHARS else None


def insert_rows(rows, new, rng):
    """rows with the items of new put in at random places. The order inside rows and the order
    inside new do not change, so removing the new items gives rows again."""
    slots = sorted(rng.randrange(len(rows) + 1) for _ in range(len(new)))
    out, k = [], 0
    for pos, item in zip(slots, new):
        out.extend(rows[k:pos])
        out.append(item)
        k = pos
    out.extend(rows[k:])
    return out


def swap_value(rng, location, pool, dirs):
    """A normal value from the pool, placed at location like an attack value. For the path, a
    folder of another site gets the last part of the donor value. None when no donor fits."""
    site, loc, value = rng.choice(pool)
    if location != "path":
        return value
    if loc == "path":
        value = value[value.rfind("/") + 1:]
    for _ in range(20):
        d_site, d = rng.choice(dirs)
        if d_site != site:
            return d + value if value.strip() else None
    return None


def make_eval_set(split, carriers, attack_values, rng, n_normal, n_attack, n_swap, counts):
    """Normal, attack and swap requests from one split's carrier requests."""
    rng.shuffle(carriers)
    normal = carriers[:n_normal]
    attack_carriers = carriers[n_normal:n_normal + n_attack]
    swap_carriers = carriers[n_normal + n_attack:n_normal + n_attack + n_swap]
    donors = collections.defaultdict(list)  # location -> [(site, value)]
    for sid, site, fields in normal:
        for loc, _, value in fields:
            donors[loc].append((site, value))
    out = []
    for sid, site, fields in normal:
        out.append({"request_id": sid, "kind": "normal", "label": 0, "site": site,
                    "attack_type": None, "value_id": None, "injected": None, "fields": fields})
    for (sid, site, fields), v in zip(attack_carriers, rng.choices(attack_values, k=len(attack_carriers))):
        loc = location_for(rng, v["attack_type"], v["meta"].get("flags"))
        new_name = rng.choice(FILE_NAMES if "bare-path" in v["meta"].get("flags", ()) else NEW_NAMES)
        new, info = place(fields, loc, v["value"], rng, header_name=weighted(rng, HEADER_NAMES),
                          new_name=new_name)
        counts[f"{split}_attack_location:{info['location']}:{info['mode']}"] += 1
        out.append({"request_id": sid + "+attack", "kind": "attack", "label": 1, "site": site,
                    "attack_type": v["attack_type"], "value_id": v["value_id"], "injected": info,
                    "fields": new})
    for sid, site, fields in swap_carriers:
        loc = weighted(rng, GENERIC)
        pool = donors.get(loc) or donors.get("query", [])
        donor = None
        for _ in range(50):  # a value from another site
            if pool:
                d_site, d_value = rng.choice(pool)
                if d_site != site:
                    donor = d_value
                    break
        if donor is None:
            counts[f"{split}_swap_no_donor"] += 1
            continue
        if loc == "path":
            donor = donor[donor.rfind("/") + 1:] or donor
        new, info = place(fields, loc, donor, rng, header_name=weighted(rng, HEADER_NAMES),
                          new_name=rng.choice(NEW_NAMES))
        out.append({"request_id": sid + "+swap", "kind": "swap", "label": 0, "site": site,
                    "attack_type": None, "value_id": None, "injected": info, "fields": new})
    for kind in ("normal", "attack", "swap"):
        counts[f"{split}_requests_{kind}"] = sum(r["kind"] == kind for r in out)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--force", action="store_true", help="replace an existing output folder")
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--train-request-rate", type=float, default=1.0,
                    help="share of training requests whose fields are used (default 1.0)")
    ap.add_argument("--max-cookies", type=int, default=4, help="cookies per training request")
    ap.add_argument("--max-json", type=int, default=20, help="JSON leaves per training request")
    ap.add_argument("--copies", type=int, default=2, help="training samples per attack value")
    ap.add_argument("--eval-normal", type=int, default=15000)
    ap.add_argument("--eval-attack", type=int, default=7500)
    ap.add_argument("--eval-swap", type=int, default=7500)
    ap.add_argument("--limit-requests", type=int, default=0, help="for tests: stop early")
    ap.add_argument("--name", default="training-set-v3", help="output folder under data/processed/model")
    ap.add_argument("--train-headers", choices=mf.HEADER_OPTIONS, default="C",
                    help="header fields used as normal training data (training-set-v1: B)")
    ap.add_argument("--url-values", type=int, default=50000,
                    help="distinct URL values added as normal fields (0: none; v2: 0)")
    ap.add_argument("--swap-rate", type=float, default=0.5,
                    help="normal swap fields per attack field (0: none; v2: 0)")
    ap.add_argument("--base64", action=argparse.BooleanOptionalAction, default=True,
                    help="add the decoded text of base64 normal values (v2: --no-base64)")
    ap.add_argument("--http-urls", type=int, default=0,
                    help="step B1: distinct http:// URL variants added as normal fields (0: none)")
    ap.add_argument("--header-values", type=int, default=0,
                    help="step B1: distinct standard header values added as normal fields (0: none)")
    ap.add_argument("--b4-deser", type=int, default=0,
                    help="step B4: train-split deserialization values added as attack fields")
    ap.add_argument("--b4-cmdi", type=int, default=0,
                    help="step B4: train-split cmdi values added as attack fields")
    ap.add_argument("--b4-log4shell", type=int, default=0,
                    help="step B4: train-split log4shell values added as attack fields")
    for _, origin, key in B5_ORIGINS:
        ap.add_argument(f"--{origin}", dest=key, type=int, default=0,
                        help=f"step B5: train-split {origin[3:]} values added as normal fields")
    for _, origin, key in B6_ORIGINS:
        ap.add_argument(f"--{origin}", dest=key, type=int, default=0,
                        help=f"step B6: train-split {origin[3:]} values added as attack fields")
    ap.add_argument("--val-from-train", type=int, default=0,
                    help="move this share (%%) of the train-split sites to validation")
    ap.add_argument("--test-from", default=None,
                    help="take test-requests.jsonl.gz unchanged from this training set")
    ap.add_argument("--version", choices=sorted(VERSIONS), default="v3",
                    help="defaults of a version (v4: B1 fixes, B4 cmdi and log4shell; v5: v4 "
                         "and B5; v6: v5 and B6; v5-val30: v5 with a bigger validation set)")
    ap.set_defaults(**VERSIONS[ap.parse_known_args()[0].version])
    args = ap.parse_args()
    b4_on = [(t, origin, getattr(args, key)) for t, origin, key in B4_ORIGINS if getattr(args, key)]
    b5_on = [(t, origin, getattr(args, key)) for t, origin, key in B5_ORIGINS if getattr(args, key)]
    b6_on = [(t, origin, getattr(args, key)) for t, origin, key in B6_ORIGINS if getattr(args, key)]
    for p in (LEGIT_FIELDS, VALUES) + ((B4_VALUES,) if b4_on else ()) + \
            ((B5_VALUES,) if b5_on else ()) + ((B6_VALUES,) if b6_on else ()):
        if not p.exists():
            sys.exit(f"missing {cf.rel(p)}")
    out_dir = mf.prepare_model_dir(mf.MODEL_DIR / args.name, args.force)
    rng = random.Random(args.seed)
    xrng = random.Random(f"{args.seed}-training-set-v3")  # v3 additions only
    counts = collections.Counter()
    attacks, benign = load_values(counts)

    index = {}  # digest of (location, value) -> position in train
    train = []  # (location, value, label, attack_type, origin, value_id)
    occurrences = []  # copies of each normal training field before deduplication
    path_dirs = Reservoir(50000, rng)
    swap_pool = Reservoir(SWAP_POOL, xrng)  # (site, location, value) of training normal fields
    swap_dirs = Reservoir(50000, xrng)  # (site, folder of a path)
    urls = {}  # distinct URL values of training requests, in file order
    rule_hits = collections.Counter()
    eval_size = args.eval_normal + args.eval_attack + args.eval_swap
    carriers = {"val": Reservoir(eval_size, rng), "test": Reservoir(eval_size, rng)}
    sites = {name: set() for name, _ in SPLITS}
    moved = set()  # train-split sites in validation (--val-from-train)
    for n, (sid, site, fields) in enumerate(iter_requests(LEGIT_FIELDS), 1):
        split = split_of(site)
        if split == "train" and args.val_from_train and moved_to_val(site, args.val_from_train):
            split = "val"
            moved.add(site)
        sites[split].add(site)
        counts[f"requests_{split}"] += 1
        if split == "train":
            for loc, _, value in fields:
                if loc == "path":
                    path_dirs.add(path_dir(value))
                    if args.swap_rate:
                        swap_dirs.add((site, path_dir(value)))
            hit = pr.request_match(fields)
            if hit:
                rule_hits[hit] += 1
            if args.url_values or args.http_urls:
                for u in request_urls(fields):
                    urls.setdefault(u, None)
            if rng.random() < args.train_request_rate:
                counts["train_requests_used"] += 1
                for loc, value in train_normal_fields(fields, rng, args.max_cookies, args.max_json,
                                                     args.train_headers):
                    counts["train_normal_fields_before_dedup"] += 1
                    if args.swap_rate and len(value.strip()) >= 3:
                        swap_pool.add((site, loc, value))
                    key = hashlib.blake2b(f"{loc}\0{value}".encode("utf-8", "surrogatepass"),
                                          digest_size=8).digest()
                    i = index.get(key)
                    if i is not None:
                        occurrences[i] += 1
                        continue
                    index[key] = len(train)
                    train.append((loc, value, 0, None, "openappsec", None))
                    occurrences.append(1)
        elif not (split == "test" and args.test_from):
            carriers[split].add((sid, site, fields))
        if n % 100000 == 0:
            print(f"  {n:,} requests, {len(train):,} training fields", flush=True)
        if args.limit_requests and n >= args.limit_requests:
            break
    counts["train_normal_fields"] = len(train)
    counts["path_rule_train_requests"] = sum(rule_hits.values())

    # v3 additions: normal fields in a separate list, so that the main random generator makes the
    # same calls as for training-set-v2.
    extra, extra_occ = [], []

    def add_extra(loc, value, origin, copies):
        key = hashlib.blake2b(f"{loc}\0{value}".encode("utf-8", "surrogatepass"),
                              digest_size=8).digest()
        i = index.get(key)
        if i is not None:  # already a training field: count the copies there
            if i >= 0:
                occurrences[i] += copies
            else:
                extra_occ[-i - 1] += copies
            counts[f"{origin}_already_present"] += 1
            return
        index[key] = -len(extra) - 1
        extra.append((loc, value, 0, None, origin, None))
        extra_occ.append(copies)
        counts[f"{origin}_fields"] += 1

    if args.base64:
        for i in range(len(train)):
            loc, value = train[i][0], train[i][1]
            text = mf.base64_text(value)
            if text and len(text.strip()) >= 3:
                add_extra(loc, text, "base64-decoded", occurrences[i])
    url_list = list(urls)
    if args.url_values:
        counts["url_values_distinct"] = len(urls)
        for u in xrng.sample(url_list, min(args.url_values, len(url_list))):
            add_extra(weighted(xrng, URL_LOCATIONS), u, "url-value", 1)
    del urls
    for name in sites:
        counts[f"sites_{name}"] = len(sites[name])

    dirs = path_dirs.items or ["/"]
    for v in benign:
        loc = weighted(rng, {"query": 50, "body-form": 25, "body-json": 25})
        train.append((loc, v["value"], 0, None, "benign-value", v["value_id"]))
    attack_locations = collections.Counter()
    for v in attacks["train"]:
        for _ in range(args.copies):
            loc = location_for(rng, v["attack_type"], v["meta"].get("flags"))
            value = rng.choice(dirs) + v["value"] if loc == "path" else v["value"]
            train.append((loc, value, 1, v["attack_type"], "attack-value", v["value_id"]))
            attack_locations[loc] += 1
    occurrences += [1] * (len(train) - len(occurrences))
    if args.swap_rate and swap_pool.items:
        n_swap = round(args.swap_rate * sum(attack_locations.values()))
        pool, sdirs = swap_pool.items, swap_dirs.items or [("", "/")]
        swap_locations = collections.Counter()
        for _ in range(3 * n_swap):
            if counts["swap_fields"] >= n_swap:
                break
            v = xrng.choice(attacks["train"])
            loc = location_for(xrng, v["attack_type"], v["meta"].get("flags"))
            value = swap_value(xrng, loc, pool, sdirs)
            if value is None or len(value.strip()) < 3:
                counts["swap_skipped"] += 1
                continue
            extra.append((loc, value, 0, None, "swap", None))
            extra_occ.append(1)
            counts["swap_fields"] += 1
            swap_locations[loc] += 1
        counts.update({f"swap_location:{k}": n for k, n in swap_locations.items()})
    order = list(range(len(train)))
    rng.shuffle(order)  # same permutation as shuffling train itself
    rows = [(train, occurrences, i) for i in order]
    if extra:  # mix the v3 fields in with their own generator
        rows += [(extra, extra_occ, j) for j in range(len(extra))]
        xrng.shuffle(rows)
    # Step B1: new normal fields with a third generator, put in after the order above is final.
    b1, b1_occ = [], []
    if args.http_urls or args.header_values:
        brng = random.Random(f"{args.seed}-training-set-b1")

        def add_b1(loc, value, origin, copies):
            key = hashlib.blake2b(f"{loc}\0{value}".encode("utf-8", "surrogatepass"),
                                  digest_size=8).digest()
            if key in index or len(value.strip()) < 3:  # never change a v3 row
                counts[f"{origin}_already_present"] += 1
                return
            index[key] = None
            b1.append((loc, value, 0, None, origin, None))
            b1_occ.append(copies)
            counts[f"{origin}_fields"] += 1

        if args.http_urls and url_list:
            parsed = [url_parts(u) for u in url_list]
            paths = sorted({p[1] for p in parsed if p and p[1] not in ("", "/")})
            queries = sorted({p[2] for p in parsed if p and p[2]})
            counts["url-http_training_urls"] = len(url_list)
            for _ in range(HTTP_URL_ROUNDS):
                if counts["url-http_fields"] >= args.http_urls:
                    break
                for u in brng.sample(url_list, len(url_list)):
                    if counts["url-http_fields"] >= args.http_urls:
                        break
                    value = http_variant(brng, u, paths, queries)
                    if value is not None:
                        add_b1(weighted(brng, URL_LOCATIONS), value, "url-http", 1)
        if args.header_values:
            for value, copies in hv.generate(args.header_values, args.seed):
                add_b1("header", value, "header-std", copies)
        new = [(b1, b1_occ, j) for j in range(len(b1))]
        brng.shuffle(new)
        rows = insert_rows(rows, new, brng)
    # Step B4: new attack fields, one generator per origin, put in after all rows above are in
    # their final order (with one more generator).
    b4, b4_values, b4_locations = [], None, collections.Counter()
    if b4_on:
        b4_values = load_b4_values(B4_VALUES, counts)

        def add_b4(loc, value, b4_type, origin, value_id, what):
            key = hashlib.blake2b(f"{loc}\0{value}".encode("utf-8", "surrogatepass"),
                                  digest_size=8).digest()
            if key in index or len(value.strip()) < 3:  # never a normal training field
                counts[f"{origin}_skipped_normal_or_short"] += 1
                return
            b4.append((loc, value, 1, b4_type, origin, value_id))
            counts[f"{origin}_{what}"] += 1
            b4_locations[f"{origin}:{loc}"] += 1

        for b4_type, origin, limit in b4_on:
            grng = random.Random(f"{args.seed}-training-set-b4-{origin}")
            chosen = b4_values[b4_type]["train"][:limit]
            counts[f"{origin}_values"] = len(chosen)
            for v in chosen:
                text = mf.base64_text(v["value"]) if b4_type == "deserialization" else None
                for _ in range(args.copies):
                    loc = b4_location(grng, b4_type)
                    value = grng.choice(dirs) + v["value"] if loc == "path" else v["value"]
                    add_b4(loc, value, b4_type, origin, v["value_id"], "fields")
                    if text and len(text.strip()) >= 3:  # what the base64 scoring reads
                        add_b4(loc, text, b4_type, origin, v["value_id"], "decoded_fields")
        irng = random.Random(f"{args.seed}-training-set-b4")
        b4_occ = [1] * len(b4)
        new = [(b4, b4_occ, j) for j in range(len(b4))]
        irng.shuffle(new)
        rows = insert_rows(rows, new, irng)
    # Step B5: new normal fields, one generator per origin, put in after all rows above are in
    # their final order (with one more generator).
    b5, b5_values, b5_locations = [], None, collections.Counter()
    if b5_on:
        b5_values = load_b5_values(B5_VALUES, counts)
        attack_keys = {hashlib.blake2b(f"{t[0]}\0{t[1]}".encode("utf-8", "surrogatepass"),
                                       digest_size=8).digest() for t in b4}

        def add_b5(loc, value, origin, value_id):
            key = hashlib.blake2b(f"{loc}\0{value}".encode("utf-8", "surrogatepass"),
                                  digest_size=8).digest()
            if key in index or key in attack_keys or len(value.strip()) < 3:
                counts[f"{origin}_already_present"] += 1
                return
            index[key] = None
            b5.append((loc, value, 0, None, origin, value_id))
            counts[f"{origin}_fields"] += 1
            b5_locations[f"{origin}:{loc}"] += 1

        for b5_type, origin, limit in b5_on:
            grng = random.Random(f"{args.seed}-training-set-b5-{origin}")
            chosen = b5_values[b5_type]["train"][:limit]
            counts[f"{origin}_values"] = len(chosen)
            for v in chosen:
                add_b5(weighted(grng, B5_LOCATIONS[b5_type]), v["value"], origin, v["value_id"])
        irng = random.Random(f"{args.seed}-training-set-b5")
        b5_occ = [1] * len(b5)
        new = [(b5, b5_occ, j) for j in range(len(b5))]
        irng.shuffle(new)
        rows = insert_rows(rows, new, irng)
    # Step B6: new attack fields, one generator per origin, put in after all rows above are in
    # their final order (with one more generator).
    b6, b6_values, b6_locations = [], None, collections.Counter()
    if b6_on:
        b6_values = load_b6_values(B6_VALUES, counts)

        def add_b6(loc, value, b6_type, origin, value_id):
            key = hashlib.blake2b(f"{loc}\0{value}".encode("utf-8", "surrogatepass"),
                                  digest_size=8).digest()
            if key in index or len(value.strip()) < 3:  # never a normal training field
                counts[f"{origin}_skipped_normal_or_short"] += 1
                return
            b6.append((loc, value, 1, b6_type, origin, value_id))
            counts[f"{origin}_fields"] += 1
            b6_locations[f"{origin}:{loc}"] += 1

        for b6_type, origin, limit in b6_on:
            grng = random.Random(f"{args.seed}-training-set-b6-{origin}")
            chosen = b6_values[b6_type]["train"][:limit]
            counts[f"{origin}_values"] = len(chosen)
            for v in chosen:
                for _ in range(args.copies):
                    loc = weighted(grng, B6_LOCATIONS[b6_type])
                    value = grng.choice(dirs) + v["value"] if loc == "path" else v["value"]
                    add_b6(loc, value, b6_type, origin, v["value_id"])
        irng = random.Random(f"{args.seed}-training-set-b6")
        b6_occ = [1] * len(b6)
        new = [(b6, b6_occ, j) for j in range(len(b6))]
        irng.shuffle(new)
        rows = insert_rows(rows, new, irng)
    del index
    labels = (collections.Counter(t[2] for t in train) + collections.Counter(t[2] for t in extra)
              + collections.Counter(t[2] for t in b1) + collections.Counter(t[2] for t in b4)
              + collections.Counter(t[2] for t in b5) + collections.Counter(t[2] for t in b6))
    types = (collections.Counter(t[3] for t in train if t[2] == 1)
             + collections.Counter(t[3] for t in b4) + collections.Counter(t[3] for t in b6))
    origins = (collections.Counter(t[4] for t in train) + collections.Counter(t[4] for t in extra)
               + collections.Counter(t[4] for t in b1) + collections.Counter(t[4] for t in b4)
               + collections.Counter(t[4] for t in b5) + collections.Counter(t[4] for t in b6))
    with cf.JsonlWriter(out_dir / "train-fields.jsonl.gz", lambda r: None) as w:
        for table, occ, i in rows:
            loc, value, label, attack_type, origin, value_id = table[i]
            w.write({"location": loc, "value": value, "label": label, "attack_type": attack_type,
                     "origin": origin, "value_id": value_id, "count": occ[i]})
    del train, occurrences, extra, extra_occ, b1, b1_occ, b4, b5, b6, rows
    print(f"train: {dict(labels)}")

    test_copy = None
    for split in ("val", "test"):
        if split == "test" and args.test_from:
            test_copy = copy_test_requests(args.test_from, out_dir, sites["test"])
            print(f"test: copied from {args.test_from}")
            continue
        reqs = make_eval_set(split, carriers[split].items, attacks[split], rng, args.eval_normal,
                             args.eval_attack, args.eval_swap, counts)
        with cf.JsonlWriter(out_dir / f"{split}-requests.jsonl.gz", lambda r: None) as w:
            for r in reqs:
                w.write(r)
        print(f"{split}: {len(reqs):,} requests")
    if b4_on:  # step B4 check set: its own generator, after validation and test are final
        reqs = make_b4_check_set(carriers["val"].items, b4_values, [t for t, _, _ in b4_on],
                                 random.Random(f"{args.seed}-training-set-b4-check"), counts)
        with cf.JsonlWriter(out_dir / "b4-check-requests.jsonl.gz", lambda r: None) as w:
            for r in reqs:
                w.write(r)
        print(f"b4 check set: {len(reqs):,} requests")
    if b5_on:  # step B5 check set: its own generator, after validation and test are final
        reqs = make_b5_check_set(carriers["val"].items, b5_values, [t for t, _, _ in b5_on],
                                 random.Random(f"{args.seed}-training-set-b5-check"), counts)
        with cf.JsonlWriter(out_dir / "b5-check-requests.jsonl.gz", lambda r: None) as w:
            for r in reqs:
                w.write(r)
        print(f"b5 check set: {len(reqs):,} requests")
    if b6_on:  # step B6 check set: its own generator, after validation and test are final
        reqs = make_b6_check_set(carriers["val"].items, b6_values, [t for t, _, _ in b6_on],
                                 random.Random(f"{args.seed}-training-set-b6-check"), counts)
        with cf.JsonlWriter(out_dir / "b6-check-requests.jsonl.gz", lambda r: None) as w:
            for r in reqs:
                w.write(r)
        print(f"b6 check set: {len(reqs):,} requests")
    notes, extra_manifest = [], {}
    if b4_on:
        notes = ["Step B4 attack fields (origins b4-deser, b4-cmdi, b4-log4shell; off by "
                 "default) come from the train split of the B4 values file, use one random "
                 "generator per origin and are put in with one more generator after all other "
                 "rows are in their final order; without them the rows are those of the build "
                 "without B4. b4-check-requests.jsonl.gz: one injected val-split B4 value per "
                 "validation-site request, for reporting only."]
        extra_manifest = {"b4_locations": dict(b4_locations.most_common()),
                          "b4_location_tables": {t: B4_LOCATIONS.get(t) or
                                                 LOCATION_WEIGHTS.get(t, GENERIC)
                                                 for t, _, _ in b4_on}}

    if b5_on:
        notes.append("Step B5 normal fields (origins b5-ua, b5-headers, b5-text, b5-quote; off by "
                     "default) come from the train split of the B5 values file, once each, use "
                     "one random generator per origin and are put in with one more generator "
                     "after all other rows are in their final order; without them the rows are "
                     "those of the build without B5. b5-check-requests.jsonl.gz: one val-split "
                     "B5 value per normal validation-site request, for reporting only.")
        extra_manifest.update({"b5_locations": dict(b5_locations.most_common()),
                               "b5_location_tables": {t: B5_LOCATIONS[t] for t, _, _ in b5_on}})
    if b6_on:
        notes.append("Step B6 attack fields (origins b6-crlf, b6-sqli, b6-cmd, b6-ssti; off by "
                     "default) come from the train split of the B6 values file, use one random "
                     "generator per origin and are put in with one more generator after all other "
                     "rows are in their final order; without them the rows are those of the build "
                     "without B6. b6-check-requests.jsonl.gz: one injected val-split B6 value per "
                     "validation-site request, for reporting only.")
        extra_manifest.update({"b6_locations": dict(b6_locations.most_common()),
                               "b6_location_tables": {t: B6_LOCATIONS[t] for t, _, _ in b6_on}})
    if args.val_from_train or args.test_from:
        notes.append(f"Bigger validation set: {args.val_from_train}% of the train-split sites "
                     f"(second keyed hash, key {VAL_MOVE_KEY.decode()}) are validation sites. "
                     "Validation sample: the rule of v5 (uniform over the requests of all "
                     "validation sites), with --eval-normal/--eval-attack/--eval-swap requests. "
                     "test-requests.jsonl.gz is copied byte for byte from --test-from (sha256 "
                     "checked against its manifest).")
        extra_manifest["val_from_train"] = {
            "share": args.val_from_train, "moved_sites": len(moved),
            "sites": {k: len(v) for k, v in sites.items()},
            "requests": {k: counts[f"requests_{k}"] for k, _ in SPLITS},
            "test_copy": test_copy}

    cf.write_manifest(
        out_dir, script=Path(__file__),
        inputs=[LEGIT_FIELDS, VALUES] + ([B4_VALUES] if b4_on else [])
        + ([B5_VALUES] if b5_on else []) + ([B6_VALUES] if b6_on else []),
        counts=dict(counts),
        labels=dict(labels), attack_types=dict(types),
        decoding="values as in the inputs (one decoding pass); features decode more later",
        notes=["Sites and attack-value skeletons are split 80/10/10 by a keyed BLAKE2b hash.",
               "Training normal fields: header fields of option --train-headers; at most --max-cookies "
               "cookies and --max-json JSON leaves per request; exact copies removed.",
               "Attack values: label 1 only, at most 4,096 characters; label-0 values are "
               "training normal fields.",
               "val/test requests: normal (untouched), attack (one injected field), swap (one "
               "field replaced by a normal value from another site).",
               "v3 normal fields (origins url-value, swap, base64-decoded) come from training "
               "sites only and use their own random generator; val/test are as in "
               "training-set-v2.",
               "Step B1 normal fields (origins url-http, header-std; off by default) use a third "
               "random generator and are put in at random places after the other rows are in "
               "their final order; without them the rows are those of training-set-v3."] + notes,
        extra={"args": vars(args), "train_attack_locations": dict(attack_locations.most_common()),
               "origins": dict(origins.most_common()),
               "path_rule": {"version": pr.RULE_VERSION,
                             "train_requests_matched": dict(rule_hits.most_common())},
               "sites": {k: sorted(v) for k, v in sites.items() if k != "train"},
               **extra_manifest})


if __name__ == "__main__":
    main()
