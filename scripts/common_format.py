"""Shared code for the common data format.

The format is described in docs/common-format.md. Every converter and the splitter use this
module to build records, validate them, write JSON Lines files and write manifest.json.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import platform
import re
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote_to_bytes

REPO_ROOT = Path(__file__).resolve().parents[1]
RAW_DIR = REPO_ROOT / "data" / "raw"
COMMON_DIR = REPO_ROOT / "data" / "processed" / "common"

ATTACK_TYPES = frozenset({
    "sqli", "nosqli", "xss", "cmdi", "path-traversal", "ssti", "ssi", "xxe", "ldapi",
    "xpathi", "crlf", "log4shell", "ssrf", "open-redirect", "other",
})

LOCATIONS = frozenset({
    "path", "query", "body-form", "body-json", "body-raw", "cookie", "header",
    "referer-host", "referer-path", "referer-query", "referer",
})

REQUEST_KEYS = ("sample_id", "source", "group", "method", "request_target", "http_version",
                "headers", "body", "label", "label_name", "attack_types", "meta")
VALUE_KEYS = ("value_id", "source", "source_file", "value", "label", "attack_type", "meta")
FIELD_KEYS = ("field_id", "sample_id", "source", "group", "location", "name", "raw", "value",
              "label", "request_label", "meta")


# Absolute-form target (scheme://host/...). Converters reduce these to path and query.
_ABSOLUTE_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://")


class FormatError(ValueError):
    """A record does not match docs/common-format.md."""


# ---------------------------------------------------------------------------
# Record builders: they fix the key order given in the format document.

def make_request(*, sample_id, source, method, request_target, headers, body, label,
                 label_name, group=None, http_version=None, attack_types=(), meta=None):
    rec = {
        "sample_id": sample_id,
        "source": source,
        "group": group,
        "method": method,
        "request_target": request_target,
        "http_version": http_version,
        "headers": [[n, v] for n, v in headers],
        "body": body,
        "label": label,
        "label_name": label_name,
        "attack_types": sorted(set(attack_types)),
        "meta": dict(meta or {}),
    }
    validate_request(rec)
    return rec


def make_value(*, value_id, source, source_file, value, label, attack_type, meta=None):
    rec = {
        "value_id": value_id,
        "source": source,
        "source_file": source_file,
        "value": value,
        "label": label,
        "attack_type": attack_type,
        "meta": dict(meta or {}),
    }
    validate_value(rec)
    return rec


def make_field(*, field_id, sample_id, source, group, location, name, raw, value, label,
               request_label, meta=None):
    rec = {
        "field_id": field_id,
        "sample_id": sample_id,
        "source": source,
        "group": group,
        "location": location,
        "name": name,
        "raw": raw,
        "value": value,
        "label": label,
        "request_label": request_label,
        "meta": dict(meta or {}),
    }
    validate_field(rec)
    return rec


# ---------------------------------------------------------------------------
# Validators

def _require(cond, msg):
    if not cond:
        raise FormatError(msg)


def _check_keys(rec, keys, kind):
    _require(isinstance(rec, dict), f"{kind}: record is not an object")
    _require(tuple(rec) == keys, f"{kind}: keys must be {keys}, got {tuple(rec)}")


def _is_str(x):
    return isinstance(x, str)


def _is_label(x, allow_null=False):
    if x is None:
        return allow_null
    return type(x) is int and x in (0, 1)


def validate_request(rec):
    _check_keys(rec, REQUEST_KEYS, "request")
    sid = rec["sample_id"]
    _require(_is_str(sid) and sid.count(":") >= 2, f"request: bad sample_id {sid!r}")
    _require(_is_str(rec["source"]) and rec["source"], f"{sid}: source must be text")
    _require(rec["group"] is None or (_is_str(rec["group"]) and rec["group"]),
             f"{sid}: group must be text or null")
    m = rec["method"]
    _require(_is_str(m) and m and m == m.upper(), f"{sid}: method must be upper case")
    t = rec["request_target"]
    _require(_is_str(t) and t != "" and not _ABSOLUTE_URL.match(t),
             f"{sid}: request_target must be non-empty, with no scheme or host, got {t[:60]!r}")
    _require(rec["http_version"] is None or _is_str(rec["http_version"]),
             f"{sid}: http_version must be text or null")
    h = rec["headers"]
    _require(isinstance(h, list), f"{sid}: headers must be a list")
    for pair in h:
        _require(isinstance(pair, list) and len(pair) == 2 and all(map(_is_str, pair)),
                 f"{sid}: each header must be [name, value] text")
    _require(_is_str(rec["body"]), f"{sid}: body must be text")
    _require(_is_label(rec["label"]), f"{sid}: label must be 0 or 1")
    _require(_is_str(rec["label_name"]) and rec["label_name"], f"{sid}: label_name must be text")
    at = rec["attack_types"]
    _require(isinstance(at, list) and all(a in ATTACK_TYPES for a in at),
             f"{sid}: attack_types must come from the vocabulary, got {at}")
    _require(rec["label"] == 1 or not at, f"{sid}: a normal request has no attack_types")
    _require(isinstance(rec["meta"], dict), f"{sid}: meta must be an object")


def validate_value(rec):
    _check_keys(rec, VALUE_KEYS, "value")
    vid = rec["value_id"]
    _require(_is_str(vid) and vid.count(":") >= 2, f"value: bad value_id {vid!r}")
    _require(_is_str(rec["source"]) and rec["source"], f"{vid}: source must be text")
    _require(_is_str(rec["source_file"]) and rec["source_file"], f"{vid}: source_file must be text")
    _require(_is_str(rec["value"]) and rec["value"] != "", f"{vid}: value must be non-empty text")
    _require(_is_label(rec["label"], allow_null=True), f"{vid}: label must be 0, 1 or null")
    at = rec["attack_type"]
    if rec["label"] == 1:
        _require(at in ATTACK_TYPES, f"{vid}: attack value needs a type, got {at!r}")
    else:
        _require(at is None, f"{vid}: only attack values have a type")
    _require(isinstance(rec["meta"], dict), f"{vid}: meta must be an object")


def validate_field(rec):
    _check_keys(rec, FIELD_KEYS, "field")
    fid = rec["field_id"]
    _require(_is_str(fid) and "#" in fid, f"field: bad field_id {fid!r}")
    _require(fid.rsplit("#", 1)[0] == rec["sample_id"], f"{fid}: field_id must start with sample_id")
    _require(_is_str(rec["source"]) and rec["source"], f"{fid}: source must be text")
    _require(rec["group"] is None or _is_str(rec["group"]), f"{fid}: group must be text or null")
    _require(rec["location"] in LOCATIONS, f"{fid}: unknown location {rec['location']!r}")
    _require(rec["name"] is None or _is_str(rec["name"]), f"{fid}: name must be text or null")
    _require(_is_str(rec["raw"]) and _is_str(rec["value"]), f"{fid}: raw and value must be text")
    _require(rec["value"] != "", f"{fid}: empty values are skipped, not written")
    _require(_is_label(rec["label"], allow_null=True), f"{fid}: label must be 0, 1 or null")
    _require(_is_label(rec["request_label"]), f"{fid}: request_label must be 0 or 1")
    if rec["request_label"] == 0:
        _require(rec["label"] == 0, f"{fid}: every field of a normal request has label 0")
    _require(isinstance(rec["meta"], dict), f"{fid}: meta must be an object")


# ---------------------------------------------------------------------------
# Text decoding

def decode_bytes(data: bytes) -> tuple[str, str]:
    """Decode as UTF-8; when that fails, as Latin-1 (every byte maps to one character)."""
    try:
        return data.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return data.decode("latin-1"), "latin-1"


def to_bytes(text: str, encoding: str = "utf-8") -> bytes:
    """Undo the decoding of a record: give back the bytes the text was read from."""
    return text.encode(encoding, errors="surrogatepass")


def percent_decode(text: str, encoding: str = "utf-8") -> tuple[str, str]:
    """One percent-decoding pass, as for a URL path. '+' stays '+'."""
    return decode_bytes(unquote_to_bytes(to_bytes(text, encoding)))


def form_decode(text: str, encoding: str = "utf-8") -> tuple[str, str]:
    """One application/x-www-form-urlencoded decoding pass: '+' is a space."""
    return decode_bytes(unquote_to_bytes(to_bytes(text, encoding).replace(b"+", b" ")))


# ---------------------------------------------------------------------------
# Body kind: one rule for the converters' counts and for the splitter.

_WHITESPACE = re.compile(r"\s")
_TRY_JSON_TYPES = ("", "text/plain")


def header_value(headers, name: str):
    """First value of a header (case-insensitive), or None."""
    name = name.lower()
    for n, v in headers:
        if n.lower() == name:
            return v
    return None


def _looks_like_form(body: str) -> bool:
    """name=value[&...] with no whitespace. Linear time (a regex here can backtrack badly)."""
    if _WHITESPACE.search(body):
        return False
    first = body.split("&", 1)[0]
    return "=" in first and not first.startswith("=")


def body_kind(content_type, body: str) -> str:
    """Return 'empty', 'form', 'json' or 'raw' for a request body.

    Form and JSON content types decide directly. A missing Content-Type or text/plain (often
    used by browser beacons that send JSON) is tried as JSON, then as a form. JSON means an
    object or an array; a bare string or number stays raw.
    """
    if body == "":
        return "empty"
    ct = (content_type or "").split(";", 1)[0].strip().lower()
    if ct == "application/x-www-form-urlencoded":
        return "form"
    if "json" in ct or ct in _TRY_JSON_TYPES:
        try:
            parsed = json.loads(body)
        except ValueError:
            parsed = None
        if isinstance(parsed, (dict, list)):
            return "json"
    if ct in _TRY_JSON_TYPES and _looks_like_form(body):
        return "form"
    return "raw"


# ---------------------------------------------------------------------------
# Files

class _OwnedGzipFile(gzip.GzipFile):
    """A GzipFile that also closes the file object it writes to."""

    def __init__(self, path: Path):
        self._raw = open(path, "wb")
        # filename="" and mtime=0: no file name and no time in the header, so the same data
        # gives the same .gz bytes on every run with the same zlib.
        super().__init__(filename="", mode="wb", fileobj=self._raw, compresslevel=3, mtime=0)

    def close(self):
        try:
            super().close()
        finally:
            self._raw.close()


def open_text(path: Path, mode: str = "rt"):
    path = Path(path)
    if path.suffix == ".gz":
        if "w" in mode:
            return io.TextIOWrapper(_OwnedGzipFile(path), encoding="utf-8", newline="\n")
        return gzip.open(path, mode, encoding="utf-8")
    return open(path, mode, encoding="utf-8", newline="\n" if "w" in mode else None)


def read_jsonl(path: Path):
    with open_text(path) as fh:
        for line in fh:
            if line.strip():
                yield json.loads(line)


# SHA-256 of the uncompressed text of each .gz file that JsonlWriter wrote in this process.
# write_manifest uses it, so it does not have to read the file again.
_CONTENT_SHA256: dict[Path, str] = {}


class JsonlWriter:
    """Write validated records, one JSON object per line (.gz paths are compressed)."""

    def __init__(self, path: Path, validator):
        self.path = Path(path)
        self.validator = validator
        self.count = 0
        self._fh = None
        self._hash = None

    def __enter__(self):
        self._fh = open_text(self.path, "wt")
        self._hash = hashlib.sha256()
        return self

    def write(self, rec):
        self.validator(rec)
        line = json.dumps(rec, ensure_ascii=True, separators=(",", ":")) + "\n"
        self._fh.write(line)
        self._hash.update(line.encode("ascii"))
        self.count += 1

    def __exit__(self, exc_type, *exc):
        self._fh.close()
        if exc_type is None:
            _CONTENT_SHA256[self.path.resolve()] = self._hash.hexdigest()
        return False


def iter_json_array(fh, chunk_size: int = 1 << 22):
    """Yield the items of a top-level JSON array from a text stream without loading it whole."""
    decoder = json.JSONDecoder()
    buf, pos, eof = "", 0, False

    def fill():
        nonlocal buf, pos, eof
        chunk = fh.read(chunk_size)
        if not chunk:
            eof = True
        buf = buf[pos:] + chunk
        pos = 0

    def skip(chars):
        nonlocal pos
        while True:
            while pos < len(buf) and buf[pos] in chars:
                pos += 1
            if pos < len(buf) or eof:
                return
            fill()

    fill()
    skip(" \t\r\n﻿")
    if pos >= len(buf) or buf[pos] != "[":
        raise ValueError("input is not a JSON array")
    pos += 1
    while True:
        skip(" \t\r\n,")
        if pos >= len(buf):
            raise ValueError("JSON array is not closed")
        if buf[pos] == "]":
            return
        while True:
            try:
                item, end = decoder.raw_decode(buf, pos)
            except json.JSONDecodeError:
                if eof:
                    raise
                fill()
                continue
            # A number or literal can be cut at the end of the buffer: read more to be sure.
            if end == len(buf) and not eof:
                fill()
                continue
            break
        pos = end
        yield item


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def sha256_gz_content(path: Path) -> str:
    """SHA-256 of the uncompressed bytes of a .gz file.

    The compressed bytes depend on the zlib build (Fedora uses zlib-ng), so manifests compare
    this value, not only the file hash.
    """
    path = Path(path)
    if path.resolve() in _CONTENT_SHA256:
        return _CONTENT_SHA256[path.resolve()]
    h = hashlib.sha256()
    with gzip.open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="surrogatepass")).hexdigest()


def rel(path: Path) -> str:
    """Path relative to the repository root, for manifests (no /home/... paths)."""
    path = Path(path).resolve()
    try:
        return path.relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return path.name


def prepare_output_dir(out_dir: Path, force: bool) -> Path:
    """Create a new output folder. An existing one is replaced only with force."""
    out_dir = Path(out_dir).resolve()
    if out_dir.exists():
        if not force:
            sys.exit(f"{rel(out_dir)} already exists. Use --force to replace it.")
        if COMMON_DIR.resolve() not in out_dir.parents:
            sys.exit(f"refusing to delete {out_dir}: it is not under {rel(COMMON_DIR)}")
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)
    return out_dir


def _output_entry(p: Path) -> dict:
    entry = {"path": p.name, "bytes": p.stat().st_size, "sha256": sha256_file(p)}
    if p.suffix == ".gz":
        entry["content_sha256"] = sha256_gz_content(p)
    return entry


def write_manifest(out_dir: Path, *, script: Path, inputs, counts: dict, labels: dict | None = None,
                   attack_types: dict | None = None, decoding: str = "", notes=(), extra=None):
    manifest = {
        "script": rel(script),
        "script_sha256": sha256_file(script),
        "helper_sha256": sha256_file(Path(__file__)),
        "inputs": [
            {"path": rel(p), "bytes": Path(p).stat().st_size, "sha256": sha256_file(p)}
            for p in inputs
        ],
        "outputs": [_output_entry(p) for p in sorted(Path(out_dir).iterdir())
                    if p.name != "manifest.json"],
        "counts": counts,
        "labels": {str(k): v for k, v in sorted((labels or {}).items(), key=lambda kv: str(kv[0]))},
        "attack_types": dict(sorted((attack_types or {}).items())),
        "decoding": decoding,
        "notes": list(notes),
        "python": platform.python_version(),
        "created_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
    }
    if extra:
        manifest.update(extra)
    with open(Path(out_dir) / "manifest.json", "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    return manifest


def text_stream(binary_fh) -> io.TextIOWrapper:
    """Wrap a binary file object (for example a zip member) as UTF-8 text."""
    return io.TextIOWrapper(binary_fh, encoding="utf-8")
