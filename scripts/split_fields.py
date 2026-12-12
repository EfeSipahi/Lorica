"""Step 4: split request records into field records.

Each field is one input of the request that an application reads: the path, each query
parameter, each form parameter, each JSON leaf value, each cookie pair and each header. The
Referer is parsed like a URL. The rules are in docs/common-format.md, "Field records".

Input:  a request file, e.g. data/processed/common/openappsec-legit-v1/requests.jsonl.gz
Output: data/processed/common/<source>-fields-v1/fields.jsonl.gz + manifest.json

Run from the repository root:
    .venv/bin/python -I scripts/split_fields.py data/processed/common/<source>-v1/requests.jsonl.gz
"""

from __future__ import annotations

import argparse
import collections
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402

_URL_WITH_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://")


class Splitter:
    """Turn one request record into its field records. Keeps counts for the manifest."""

    def __init__(self):
        self.locations = collections.Counter()
        self.skipped_empty = collections.Counter()
        self.stats = collections.Counter()

    # -- helpers -----------------------------------------------------------------------------

    def _emit(self, out, location, name, raw, value, value_enc, extra_meta=None):
        if value == "":
            self.skipped_empty[location] += 1
            return
        meta = {}
        if value_enc != "utf-8":
            meta["encoding"] = value_enc
        if extra_meta:
            meta.update(extra_meta)
        out.append((location, name, raw, value, meta))

    def _pairs(self, out, text, location, enc, sep="&", decode=cf.form_decode, strip=False):
        for part in text.split(sep):
            if strip:
                part = part.strip()
            if part == "":
                continue
            if "=" in part:
                raw_name, _, raw_val = part.partition("=")
                name, _ = decode(raw_name, enc)
            else:
                # A part without '=' is kept whole: it can itself hold an attack (?<script>…).
                name, raw_val = None, part
                self.stats[f"{location}_part_without_equals"] += 1
            value, value_enc = decode(raw_val, enc)
            self._emit(out, location, name, raw_val, value, value_enc)

    def _json_leaves(self, out, doc):
        stack = [("", doc)]
        leaves = []
        while stack:
            path, node = stack.pop()
            if isinstance(node, dict):
                for k, v in node.items():
                    stack.append((f"{path}.{k}" if path else str(k), v))
            elif isinstance(node, list):
                for i, v in enumerate(node):
                    stack.append((f"{path}[{i}]", v))
            else:
                leaves.append((path, node))
        leaves.reverse()  # document order
        for path, node in leaves:
            if node is None:
                self.skipped_empty["body-json"] += 1
                continue
            text = node if isinstance(node, str) else json.dumps(node)
            raw = json.dumps(node, ensure_ascii=False)
            self._emit(out, "body-json", path or None, raw, text, "utf-8")

    def _referer(self, out, value, enc):
        if _URL_WITH_SCHEME.match(value):
            try:
                parts = urlsplit(value)
            except ValueError:
                parts = None
            if parts is not None:
                self.stats["referer_url"] += 1
                self._emit(out, "referer-host", None, parts.netloc, parts.netloc, "utf-8")
                path_val, path_enc = cf.percent_decode(parts.path, enc)
                self._emit(out, "referer-path", None, parts.path, path_val, path_enc)
                if parts.query:
                    self._pairs(out, parts.query, "referer-query", enc)
                if parts.fragment:
                    self.stats["referer_fragment_ignored"] += 1
                return
        self.stats["referer_not_url"] += 1
        self._emit(out, "referer", None, value, value, "utf-8")

    # -- main --------------------------------------------------------------------------------

    def split(self, req):
        enc = req["meta"].get("encoding", "utf-8")
        out = []

        target = req["request_target"]
        path, _, query = target.partition("?")
        path_val, path_enc = cf.percent_decode(path, enc)
        self._emit(out, "path", None, path, path_val, path_enc)
        if query:
            self._pairs(out, query, "query", enc)

        body = req["body"]
        kind = cf.body_kind(cf.header_value(req["headers"], "content-type"), body)
        self.stats[f"body_{kind}"] += 1
        if kind == "form":
            self._pairs(out, body, "body-form", enc)
        elif kind == "json":
            self._json_leaves(out, json.loads(body))
        elif kind == "raw":
            self._emit(out, "body-raw", None, body, body, "utf-8")

        for name, value in req["headers"]:
            lname = name.lower()
            if lname == "cookie":
                self._pairs(out, value, "cookie", enc, sep=";", decode=cf.percent_decode, strip=True)
            elif lname == "referer":
                self._referer(out, value, enc)
            else:
                self._emit(out, "header", name, value, value, "utf-8")

        return self._records(req, out)

    def _attack_positions(self, specs, out):
        """Indexes of the fields that the attack_fields specs point to.

        A spec that matches more than one field (a repeated parameter name, or a name in the
        query and in the body) does not show which field holds the attack. Its fields keep
        label null.
        """
        positions = set()
        for spec in specs:
            found = [i for i, (location, name, raw, value, _) in enumerate(out)
                     if _matches(spec, location, name, raw, value)]
            if len(found) > 1:
                self.stats["attack_field_specs_matching_several_fields"] += 1
                continue
            positions.update(found)
        return positions

    def _records(self, req, out):
        specs = req["meta"].get("attack_fields") or []
        positions = self._attack_positions(specs, out) if req["label"] == 1 else set()
        records = []
        matched = 0
        for n, (location, name, raw, value, meta) in enumerate(out):
            if req["label"] == 0:
                label = 0
            else:
                label = 1 if n in positions else None
                matched += label == 1
            records.append({
                "field_id": f"{req['sample_id']}#{n}",
                "sample_id": req["sample_id"],
                "source": req["source"],
                "group": req["group"],
                "location": location,
                "name": name,
                "raw": raw,
                "value": value,
                "label": label,
                "request_label": req["label"],
                "meta": meta,
            })
            self.locations[location] += 1
        if specs:
            self.stats["requests_with_attack_fields"] += 1
            if matched == 0:
                self.stats["requests_attack_fields_not_found"] += 1
        return records


def _matches(spec, location, name, raw, value):
    """An attack_fields spec matches a field when every key it gives matches.

    Names are compared without letter case: CRS logs can write a header name in another case.
    """
    if "location" in spec:
        locs = spec["location"] if isinstance(spec["location"], list) else [spec["location"]]
        if location not in locs:
            return False
    if "name" in spec and (spec["name"] or "").casefold() != (name or "").casefold():
        return False
    if "contains" in spec and spec["contains"] not in value and spec["contains"] not in raw:
        return False
    return True


def default_out_dir(input_path: Path) -> Path:
    folder = input_path.resolve().parent.name
    base = re.sub(r"-v\d+$", "", folder)
    return cf.COMMON_DIR / f"{base}-fields-v1"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("input", type=Path, help="requests.jsonl or requests.jsonl.gz")
    ap.add_argument("--out-dir", type=Path)
    ap.add_argument("--force", action="store_true", help="replace an existing output folder")
    args = ap.parse_args()

    out_dir = cf.prepare_output_dir(args.out_dir or default_out_dir(args.input), args.force)
    splitter = Splitter()
    labels = collections.Counter()
    per_request = collections.Counter()
    n_req = 0
    with cf.JsonlWriter(out_dir / "fields.jsonl.gz", cf.validate_field) as writer:
        for req in cf.read_jsonl(args.input):
            n_req += 1
            records = splitter.split(req)
            per_request[min(len(records), 100)] += 1
            for rec in records:
                labels[rec["label"]] += 1
                writer.write(rec)
            if n_req % 100_000 == 0:
                print(f"{n_req:,} requests, {writer.count:,} fields", flush=True)
        n_fields = writer.count

    counts = {"requests": n_req, "fields": n_fields, **dict(splitter.stats)}
    cf.write_manifest(
        out_dir, script=Path(__file__), inputs=[args.input], counts=counts, labels=dict(labels),
        decoding="One decoding pass per field, as a server does it (see docs/common-format.md)",
        notes=["Empty values are skipped and counted in skipped_empty.",
               "fields_per_request: key 100 means 100 or more."],
        extra={"locations": dict(splitter.locations.most_common()),
               "skipped_empty": dict(splitter.skipped_empty.most_common()),
               "fields_per_request": {str(k): v for k, v in sorted(per_request.items())}})
    print(json.dumps(counts, indent=2))


if __name__ == "__main__":
    main()
