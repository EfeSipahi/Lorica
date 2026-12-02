"""Step 3: convert open-appsec legitimate requests to request records.

Input:  data/raw/open-appsec/legitimate.zip (692 JSON files, one per site)
Output: data/processed/common/openappsec-legit-v1/requests.jsonl.gz + manifest.json

Each site file is a JSON array of {method, url, headers, data}. The files are read straight from
the zip and parsed incrementally, because the largest one is 734 MB. Nothing is removed:
duplicates are only counted.

Run from the repository root:
    .venv/bin/python -I scripts/convert_openappsec_legit.py [--force] [--limit-files N]
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import sys
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402

SOURCE = "openappsec-legit"
INPUT = cf.RAW_DIR / "open-appsec" / "legitimate.zip"
OUT_DIR = cf.COMMON_DIR / "openappsec-legit-v1"


def reduce_target(url: str):
    """Return (request_target, original_target or None)."""
    if url.startswith(("http://", "https://")):
        parts = urlsplit(url)
        target = parts.path or "/"
        if parts.query:
            target += "?" + parts.query
        return target, url
    return url, None


def convert(out_dir: Path, limit_files: int | None = None):
    counts = collections.Counter()
    per_site = {}
    methods = collections.Counter()
    body_kinds = collections.Counter()
    seen_full, seen_no_headers = set(), set()
    notes = []

    with zipfile.ZipFile(INPUT) as zf, \
            cf.JsonlWriter(out_dir / "requests.jsonl.gz", cf.validate_request) as writer:
        infos = sorted((i for i in zf.infolist() if not i.is_dir()), key=lambda i: i.filename)
        if limit_files:
            infos = infos[:limit_files]
        for n_file, info in enumerate(infos, 1):
            site = Path(info.filename).stem
            site_count = 0
            with zf.open(info) as fh:
                for index, item in enumerate(cf.iter_json_array(cf.text_stream(fh))):
                    counts["read"] += 1
                    target, original = reduce_target(item["url"])
                    if not target.startswith("/"):
                        counts["skipped_target_not_origin_form"] += 1
                        continue
                    headers = list(item["headers"].items())
                    body = item["data"] if item["data"] is not None else ""
                    meta = {"original_target": original} if original else {}
                    if original:
                        counts["absolute_target_reduced"] += 1
                    rec = cf.make_request(
                        sample_id=f"{SOURCE}:{site}:{index}", source=SOURCE, group=site,
                        method=item["method"].upper(), request_target=target, headers=headers,
                        body=body, label=0, label_name="legitimate", meta=meta)
                    writer.write(rec)
                    site_count += 1
                    methods[rec["method"]] += 1
                    counts["with_query"] += "?" in target
                    kind = cf.body_kind(cf.header_value(headers, "content-type"), body)
                    body_kinds[kind] += 1
                    key_nh = json.dumps([rec["method"], target, body]).encode("utf-8", "surrogatepass")
                    key_full = json.dumps([rec["method"], target, rec["headers"], body]).encode(
                        "utf-8", "surrogatepass")
                    seen_no_headers.add(hashlib.blake2b(key_nh, digest_size=16).digest())
                    seen_full.add(hashlib.blake2b(key_full, digest_size=16).digest())
            per_site[site] = site_count
            if n_file % 50 == 0:
                print(f"{n_file}/{len(infos)} files, {writer.count:,} requests", flush=True)
        counts["written"] = writer.count

    counts["exact_duplicates"] = counts["written"] - len(seen_full)
    counts["duplicates_ignoring_headers"] = counts["written"] - len(seen_no_headers)
    counts["sites"] = len(per_site)
    notes.append("Duplicates are counted, not removed.")
    notes.append("group = site file name; one site per file.")
    if limit_files:
        notes.append(f"Partial run: first {limit_files} files only.")
    return counts, per_site, methods, body_kinds, notes


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out-dir", type=Path, default=OUT_DIR)
    ap.add_argument("--force", action="store_true", help="replace an existing output folder")
    ap.add_argument("--limit-files", type=int, help="convert only the first N site files (test)")
    args = ap.parse_args()

    out_dir = cf.prepare_output_dir(args.out_dir, args.force)
    counts, per_site, methods, body_kinds, notes = convert(out_dir, args.limit_files)
    cf.write_manifest(
        out_dir, script=Path(__file__), inputs=[INPUT], counts=dict(counts),
        labels={0: counts["written"]}, decoding="UTF-8 JSON, read from the zip",
        notes=notes,
        extra={"methods": dict(methods.most_common()), "body_kinds": dict(body_kinds.most_common()),
               "requests_per_site": per_site})
    print(json.dumps(dict(counts), indent=2))


if __name__ == "__main__":
    main()
