"""Step 9: find training data that also appears in a test set, and take it out of training.

Training data:  attack-values-v1 (values), openappsec-legit-v1 (requests),
                openappsec-legit-fields-v1 (fields)
Test sets:      <source>-v1 (requests) and <source>-fields-v1 (fields) for TEST_SOURCES

Checks (all on exact text, compared with 16-byte BLAKE2b digests or exact strings):
1. Attack values: a training value that is equal to the value of any test-set field, of any
   label, is removed. The test labels of each match are reported (1, null, 0).
2. Normal requests: an open-appsec request equal to a test request (method, request_target,
   headers in order, body) is excluded. Matches without headers are only counted: requests
   such as "GET /" are in every data set, and an attack can be in a header.
3. Normal fields: an open-appsec field whose value is equal to a test field with label 1 is
   excluded. Fields are not compared with label 0 or null test fields: common values such as
   "keep-alive" appear in every data set and do not tell the model anything about a test attack.

Output: data/processed/common/overlap-v1/
    attack-values.jsonl             training attack values after removal (use this file)
    removed-values.jsonl            each removed value with its test-set matches
    openappsec-legit-excluded.jsonl sample_ids and field_ids to leave out of training
    manifest.json                   counts and the source-by-test-set match table

Run from the repository root:
    .venv/bin/python -I scripts/check_overlap.py [--force]
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402

TEST_SOURCES = ["csic-2010", "srbh-2020", "ecml-pkdd-2007", "modsec-wp", "atrdf", "modsec-logs"]
OUT_DIR = cf.COMMON_DIR / "overlap-v1"
VALUES = cf.COMMON_DIR / "attack-values-v1" / "values.jsonl"
LEGIT_REQUESTS = cf.COMMON_DIR / "openappsec-legit-v1" / "requests.jsonl.gz"
LEGIT_FIELDS = cf.COMMON_DIR / "openappsec-legit-fields-v1" / "fields.jsonl.gz"


def digest(text: str) -> bytes:
    return hashlib.blake2b(cf.to_bytes(text), digest_size=16).digest()


def request_digest(req, with_headers=True) -> bytes:
    parts = [req["method"], req["request_target"], req["body"]]
    if with_headers:
        parts += [f"{n}\n{v}" for n, v in req["headers"]]
    return digest("\0".join(parts))


def bits_to_names(mask: int) -> list[str]:
    return [s for i, s in enumerate(TEST_SOURCES) if mask >> i & 1]


def scan_test_sets(value_index, inputs, progress=print):
    """One pass over every test set. Returns the matches and the digest tables."""
    value_matches = collections.defaultdict(collections.Counter)  # value index -> (src, label)
    attack_field_digests: dict[bytes, int] = {}  # label-1 test field value -> source bit mask
    request_digests: dict[bytes, int] = {}  # test request -> source bit mask
    line_digests: set[bytes] = set()  # test request without headers
    counts = collections.Counter()
    for bit, source in enumerate(TEST_SOURCES):
        fields = cf.COMMON_DIR / f"{source}-fields-v1" / "fields.jsonl.gz"
        requests = cf.COMMON_DIR / f"{source}-v1" / "requests.jsonl.gz"
        inputs += [fields, requests]
        for f in cf.read_jsonl(fields):
            counts[f"test_fields:{source}"] += 1
            i = value_index.get(f["value"])
            if i is not None:
                value_matches[i][(source, str(f["label"]))] += 1
            if f["label"] == 1:
                d = digest(f["value"])
                attack_field_digests[d] = attack_field_digests.get(d, 0) | 1 << bit
        for r in cf.read_jsonl(requests):
            counts[f"test_requests:{source}"] += 1
            d = request_digest(r)
            request_digests[d] = request_digests.get(d, 0) | 1 << bit
            line_digests.add(request_digest(r, with_headers=False))
        progress(f"  scanned {source}: {counts[f'test_fields:{source}']:,} fields, "
                 f"{counts[f'test_requests:{source}']:,} requests")
    return value_matches, attack_field_digests, request_digests, line_digests, counts


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--force", action="store_true", help="replace an existing output folder")
    args = ap.parse_args()
    for p in [VALUES, LEGIT_REQUESTS, LEGIT_FIELDS] + [
            cf.COMMON_DIR / f"{s}{x}" for s in TEST_SOURCES
            for x in ("-v1/requests.jsonl.gz", "-fields-v1/fields.jsonl.gz")]:
        if not p.exists():
            sys.exit(f"missing {cf.rel(p)}")
    out_dir = cf.prepare_output_dir(OUT_DIR, args.force)
    inputs = [VALUES, LEGIT_REQUESTS, LEGIT_FIELDS]

    values = list(cf.read_jsonl(VALUES))
    value_index = {v["value"]: i for i, v in enumerate(values)}
    print(f"{len(values):,} training values")
    value_matches, attack_digests, request_digests, line_digests, counts = \
        scan_test_sets(value_index, inputs)

    # 1. Attack values
    table = collections.Counter()  # "training source -> test source" for removed values
    by_test_label = collections.Counter()
    kept_labels, removed_labels = collections.Counter(), collections.Counter()
    examples = []
    with cf.JsonlWriter(out_dir / "attack-values.jsonl", cf.validate_value) as kept, \
            cf.JsonlWriter(out_dir / "removed-values.jsonl", lambda r: None) as removed:
        for i, v in enumerate(values):
            m = value_matches.get(i)
            if not m:
                kept.write(v)
                kept_labels[v["label"]] += 1
                continue
            removed_labels[v["label"]] += 1
            test_sources = sorted({s for s, _ in m}, key=TEST_SOURCES.index)
            for train_src in v["meta"].get("sources", [v["source"]]):
                for test_src in test_sources:
                    table[f"{train_src} -> {test_src}"] += 1
            for test_label in {lab for _, lab in m}:
                by_test_label[f"training {v['label']} / test {test_label}"] += 1
            removed.write({"value_id": v["value_id"], "label": v["label"],
                           "attack_type": v["attack_type"], "sources": v["meta"].get("sources"),
                           "value": v["value"],
                           "matches": [{"test_source": s, "test_label": lab, "fields": n}
                                       for (s, lab), n in sorted(m.items())]})
            if len(examples) < 25:
                examples.append({"value": v["value"][:120], "label": v["label"],
                                 "test_sources": test_sources})
    counts["values_read"] = len(values)
    counts["values_removed"] = removed.count
    counts["values_kept"] = kept.count
    print(f"values: {removed.count:,} removed, {kept.count:,} kept")

    # 2 and 3. open-appsec requests and fields
    excluded_req, excluded_fields = collections.Counter(), collections.Counter()
    with cf.JsonlWriter(out_dir / "openappsec-legit-excluded.jsonl", lambda r: None) as ex:
        for r in cf.read_jsonl(LEGIT_REQUESTS):
            counts["legit_requests_read"] += 1
            if request_digest(r, with_headers=False) in line_digests:
                counts["legit_requests_same_without_headers_not_excluded"] += 1
            mask = request_digests.get(request_digest(r))
            if mask:
                names = bits_to_names(mask)
                excluded_req.update(names)
                ex.write({"sample_id": r["sample_id"], "reason": "same request in test set",
                          "test_sources": names})
        print(f"requests: {ex.count:,} matches")
        n = 0
        for n, f in enumerate(cf.read_jsonl(LEGIT_FIELDS), 1):
            mask = attack_digests.get(digest(f["value"]))
            if mask:
                names = bits_to_names(mask)
                excluded_fields[f["location"]] += 1
                ex.write({"field_id": f["field_id"], "reason": "value of a label-1 test field",
                          "location": f["location"], "value": f["value"][:200],
                          "test_sources": names})
            if n % 10_000_000 == 0:
                print(f"  {n:,} fields", flush=True)
        counts["legit_fields_read"] = n
    counts["legit_requests_excluded"] = ex.count - sum(excluded_fields.values())
    counts["legit_fields_excluded"] = sum(excluded_fields.values())
    counts["test_label1_field_values_distinct"] = len(attack_digests)
    counts["test_requests_distinct"] = len(request_digests)

    cf.write_manifest(
        out_dir, script=Path(__file__), inputs=inputs, counts=dict(counts),
        labels=dict(kept_labels), decoding="exact text after the one decoding pass of each source",
        notes=["labels = labels of the kept training values.",
               "Requests are compared on method, request_target, headers and body.",
               "Normal fields are compared only with label-1 test fields (see the script)."],
        extra={"removed_value_labels": {str(k): v for k, v in removed_labels.items()},
               "removed_values_by_labels": dict(by_test_label.most_common()),
               "removed_values_training_source_to_test_source": dict(table.most_common()),
               "excluded_requests_per_test_source": dict(excluded_req),
               "excluded_fields_per_location": dict(excluded_fields.most_common()),
               "removed_value_examples": examples})
    print(json.dumps({k: v for k, v in counts.items()}, indent=2))
    print(json.dumps(dict(table.most_common()), indent=2))


if __name__ == "__main__":
    main()
