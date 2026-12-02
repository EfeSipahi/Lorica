"""Step 6: merge the attack-value sources into one deduplicated file.

Input:  data/processed/common/<source>-v1/values.jsonl for the six attack-value sources
Output: data/processed/common/attack-values-v1/values.jsonl + manifest.json

- Deduplication key: the exact `value` string. The first occurrence (in SOURCES order) is kept.
  meta.sources lists every source that had the value; meta.copies counts all copies.
- A value labeled 0 in one source and 1 in another is a label conflict: it is left out and
  listed in the manifest. `null` means "no label", so null + 1 gives 1 and null + 0 gives 0.
- Different attack types for one value: the first one is kept, all go in meta.attack_types_seen.

Run from the repository root:
    .venv/bin/python -I scripts/merge_attack_values.py [--force]
"""

from __future__ import annotations

import argparse
import collections
import itertools
import json
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402
from convert_attack_values import flags_for  # noqa: E402

SOURCES = ["openappsec-malicious", "modsec-learn", "httpparams", "gotestwaf", "seclists",
           "payloadsallthethings"]
OUT_DIR = cf.COMMON_DIR / "attack-values-v1"


def merge(inputs):
    merged: dict[str, dict] = {}
    labels_seen = collections.defaultdict(set)
    types_seen = collections.defaultdict(set)
    sources_seen = collections.defaultdict(set)
    copies = collections.Counter()
    read = collections.Counter()
    for source, path in inputs:
        for rec in cf.read_jsonl(path):
            read[source] += 1
            v = rec["value"]
            copies[v] += 1
            labels_seen[v].add(rec["label"])
            sources_seen[v].add(source)
            if rec["attack_type"]:
                types_seen[v].add(rec["attack_type"])
            if v not in merged:
                merged[v] = rec
    return merged, labels_seen, types_seen, sources_seen, copies, read


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--force", action="store_true", help="replace an existing output folder")
    args = ap.parse_args()

    inputs = [(s, cf.COMMON_DIR / f"{s}-v1" / "values.jsonl") for s in SOURCES]
    for _, p in inputs:
        if not p.exists():
            sys.exit(f"missing {cf.rel(p)}: run convert_attack_values.py first")
    out_dir = cf.prepare_output_dir(OUT_DIR, args.force)
    merged, labels_seen, types_seen, sources_seen, copies, read = merge(inputs)

    conflicts = []
    labels, types, flags, first_source = (collections.Counter() for _ in range(4))
    lengths = []
    with cf.JsonlWriter(out_dir / "values.jsonl", cf.validate_value) as writer:
        for value, rec in merged.items():
            seen = labels_seen[value] - {None}
            if seen == {0, 1}:
                conflicts.append({"value": value[:200], "sources": sorted(sources_seen[value])})
                continue
            label = seen.pop() if seen else None
            meta = dict(rec["meta"])
            meta["sources"] = sorted(sources_seen[value], key=SOURCES.index)
            meta["copies"] = copies[value]
            if len(types_seen[value]) > 1:
                meta["attack_types_seen"] = sorted(types_seen[value])
            attack_type = rec["attack_type"] if label == 1 else None
            if label == 1 and attack_type is None:
                attack_type = sorted(types_seen[value])[0]
            if label != rec["label"]:
                meta["label_from_other_source"] = True
            if label is not None:
                meta.pop("excluded_reason", None)
            meta.pop("flags", None)
            if flags_for(value, label, attack_type):
                meta["flags"] = flags_for(value, label, attack_type)
            out = cf.make_value(value_id=rec["value_id"], source=rec["source"],
                                source_file=rec["source_file"], value=value, label=label,
                                attack_type=attack_type, meta=meta)
            writer.write(out)
            labels[label] += 1
            if attack_type:
                types[attack_type] += 1
            flags.update(meta.get("flags", []))
            first_source[rec["source"]] += 1
            if label == 1:
                lengths.append(len(value))

    overlap = {}
    for a, b in itertools.combinations(SOURCES, 2):
        n = sum(1 for s in sources_seen.values() if a in s and b in s)
        if n:
            overlap[f"{a} & {b}"] = n
    lengths.sort()
    q = statistics.quantiles(lengths, n=100) if len(lengths) > 1 else []
    counts = {
        "read": sum(read.values()), "read_per_source": dict(read),
        "distinct_values": len(merged), "label_conflicts_removed": len(conflicts),
        "written": sum(labels.values()), "kept_per_first_source": dict(first_source),
    }
    cf.write_manifest(
        out_dir, script=Path(__file__), inputs=[p for _, p in inputs], counts=counts,
        labels=dict(labels), attack_types=dict(types), decoding="as in each source folder",
        notes=["attack_types counts label-1 values only.",
               "Type balance is not changed here; it is handled when training data is sampled."],
        extra={"flags": dict(flags), "shared_values_between_sources": overlap,
               "attack_value_length": {"min": lengths[0], "p5": q[4], "median": q[49],
                                       "p95": q[94], "p99": q[98], "max": lengths[-1]}
               if q else {},
               "label_conflicts": conflicts})
    print(json.dumps({**counts, "labels": {str(k): v for k, v in labels.items()},
                      "types": dict(types), "flags": dict(flags), "overlap": overlap},
                     indent=2))


if __name__ == "__main__":
    main()
