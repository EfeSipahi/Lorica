"""Step 5: convert the attack-value sources to value records.

Sources (data/raw/<folder>):  openappsec-malicious, modsec-learn, httpparams, gotestwaf,
seclists, payloadsallthethings. Each one goes to data/processed/common/<source>-v1/values.jsonl.

`value` is the payload as it reaches the application, after the server's own single decoding:
- open-appsec and modsec-learn ship `p=<form-encoded>`: unwrapped and form-decoded once.
- SecLists and PayloadsAllTheThings lists are made to be pasted into a URL: percent-decoded once
  ('+' stays '+'). The original line is kept in meta.raw when decoding changed it.
- HttpParams, GoTestWAF and big-list-of-naughty-strings hold plain strings: kept as they are.

Values that should not be used yet get label null and meta.excluded_reason. Review markers go
in meta.flags. The choices are listed in docs/attack-values-review.md.

Run from the repository root:
    .venv/bin/python -I scripts/convert_attack_values.py --source all [--force]
"""

from __future__ import annotations

import argparse
import collections
import csv
import json
import re
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402

RAW = cf.RAW_DIR

# ---------------------------------------------------------------------------------------------
# Type maps

OPENAPPSEC_TYPES = {"cmdexe": "cmdi", "log4shell": "log4shell", "shellshock": "cmdi",
                    "sqli": "sqli", "traversal": "path-traversal", "xss": "xss", "xxe": "xxe"}

SECLISTS_RULES = [  # (path or folder prefix, label, type, excluded_reason). First match wins.
    ("big-list-of-naughty-strings.txt", "sections", None, None),
    ("fuzz-Bo0oM.txt", None, None,
     "file paths that scanners probe (forced browsing); not values that carry an injection"),
    ("JSON.Fuzzing.txt", None, None, "JSON structure probes, not attacks"),
    ("Metacharacters.fuzzdb.txt", None, None,
     "single characters and numbers; too weak to label as attacks"),
    ("Databases/SQLi/NoSQL.txt", 1, "nosqli", None),
    ("Databases/", 1, "sqli", None),
    ("LFI/", 1, "path-traversal", None),
    ("XSS/", 1, "xss", None),
    ("URI-XSS.fuzzdb.txt", 1, "xss", None),
    ("HTML5sec-Injections-Jhaddix.txt", 1, "xss", None),
    ("command-injection-commix.txt", 1, "cmdi", None),
    ("UnixAttacks.fuzzdb.txt", 1, "other", None),
    ("Windows-Attacks.fuzzdb.txt", 1, "other", None),
    ("FormatString-Jhaddix.txt", 1, "other", None),
    ("LDAP.Fuzzing.txt", 1, "ldapi", None),
    ("template-engines-expression.txt", 1, "ssti", None),
    ("template-engines-identification.txt", 1, "ssti", None),
    ("SSI-Injection-Jhaddix.txt", 1, "ssi", None),
    ("XML-FUZZ.txt", 1, "xxe", None),
    ("XXE-Fuzzing.txt", 1, "xxe", None),
    ("login_bypass.txt", 1, "sqli", None),
]

PATT_FOLDERS = {
    "Command Injection": "cmdi", "Directory Traversal": "path-traversal",
    "File Inclusion": "path-traversal", "LDAP Injection": "ldapi", "NoSQL Injection": "nosqli",
    "Open Redirect": "open-redirect", "SQL Injection": "sqli",
    "Server Side Template Injection": "ssti", "XSS Injection": "xss", "XXE Injection": "xxe",
}
PATT_EXCLUDED = {
    "LDAP Injection/Intruder/LDAP_attributes.txt": "LDAP attribute names, not attacks",
    "XSS Injection/Intruders/jsonp_endpoint.txt":
        "JSONP endpoint URLs for CSP bypass, not parameter values",
    "File Inclusion/Intruders/php-filter-iconv.txt":
        "parts of PHP filter chains; not attacks on their own",
    "XSS Injection/Intruders/port_swigger_xss_cheatsheet_event_handlers.txt":
        "event handler names alone; not attacks",
    "XSS Injection/Intruders/0xcela_event_handlers.txt": "event handler names alone; not attacks",
}
# SecLists files with a section of weak values: lines after this heading get no label.
SECLISTS_WEAK_SECTIONS = {
    "XML-FUZZ.txt": ("## Element and Attrib Values",
                     "fuzz values for XML elements and attributes; mostly not attacks"),
}

# big-list-of-naughty-strings: label per section. 0 = benign, a type = attack, None = excluded.
BLNS_SECTIONS = {
    "Reserved Strings": 0, "Numeric Strings": 0, "Special Characters": None,
    "Unicode Symbols": 0, "Unicode Subscript/Superscript/Accents": 0, "Quotation Marks": None,
    "Two-Byte Characters": 0, "Changing length when lowercased": 0, "Japanese Emoticons": 0,
    "Emoji": 0, "Regional Indicator Symbols": 0, "Unicode Numbers": 0,
    "Right-To-Left Strings": 0, "Trick Unicode": 0, "Zalgo Text": 0, "Unicode Upsidedown": 0,
    "Unicode font": 0, "Script Injection": "xss", "SQL Injection": "sqli",
    "Server Code Injection": "cmdi", "Command Injection (Ruby)": "cmdi",
    "XXE Injection (XML)": "xxe", "Unwanted Interpolation": None,
    "File Inclusion": "path-traversal", "Known CVEs and Vulnerabilities": "cmdi",
    "MSDOS/Windows Special Filenames": 0, "IRC specific strings": None,
    "Scunthorpe Problem": 0, "Human injection": 0, "Is this a comment?": 0,
    "Terminal escape codes": None, "iOS Vulnerabilities": None, "LLM prompt injection": None,
}
BLNS_EXCLUDED_REASON = {
    "Special Characters": "punctuation probes; same characters as injection probes",
    "Quotation Marks": "quote probes; same characters as injection probes",
    "Unwanted Interpolation": "format-string and variable probes; not clearly attack or benign",
    "IRC specific strings": "IRC client strings; not web input",
    "Terminal escape codes": "terminal escape codes; not web injection",
    "iOS Vulnerabilities": "client-side rendering crashes; not web injection",
    "LLM prompt injection": "prompt injection is outside the project scope",
}

_XSS_SIGN = re.compile(r"[<>]|javascript:|alert|\bon\w+\s*=", re.I)
_ATTACK_CHARS = set("<>'\";`$(){}|&/\\")
# A plain file path (/etc/passwd, C:\\boot.ini, etc/hosts) with no traversal or encoding tricks.
_BARE_PATH = re.compile(r"(?:[A-Za-z]:)?[\w.\-\\/ ~$]+", re.ASCII)
# A comment line: one or more '#', whitespace, then prose (no characters that payloads use).
_COMMENT = re.compile(r"#+[ \t]+[^<>'=;|&$`{}%\\]*")
# Templates that a tool user must fill in (HttpParams, PayloadsAllTheThings Traversal.txt).
_FILE_PLACEHOLDER = re.compile(r"\{file\}", re.I)


def gotestwaf_type(t: str | None) -> str:
    t = (t or "").lower()
    for key, typ in (("nosql", "nosqli"), ("sql", "sqli"), ("xss", "xss"), ("rce", "cmdi"),
                     ("shell", "cmdi"), ("rawrequest", "cmdi"), ("lfi", "path-traversal"),
                     ("path traversal", "path-traversal"), ("xxe", "xxe"), ("xml", "xxe"),
                     ("crlf", "crlf"), ("ldap", "ldapi"), ("sst", "ssti"), ("ss injection", "ssi"),
                     ("ss-include", "ssi")):
        if key in t:
            return typ
    return "other"


def flags_for(value: str, label, attack_type) -> list[str]:
    """Review markers for values that stay in the data (training may filter on them)."""
    if label == 1 and attack_type == "path-traversal" and ".." not in value \
            and _BARE_PATH.fullmatch(value):
        return ["bare-path"]
    return []


def exclusion_for(value: str, label) -> str | None:
    """Reasons that take the label away from an attack value, whatever its source."""
    if label != 1:
        return None
    if len(value.strip()) <= 2:
        return "too short to carry an attack on its own"
    if _FILE_PLACEHOLDER.search(value):
        return "template with an unfilled {file} placeholder"
    return None


# ---------------------------------------------------------------------------------------------
# Readers. Each yields (source_file, index, value, label, attack_type, meta) and fills `stats`.

def read_openappsec_malicious(stats):
    path = RAW / "open-appsec" / "malicious.zip"
    with zipfile.ZipFile(path) as zf:
        for info in sorted(zf.infolist(), key=lambda i: i.filename):
            if info.is_dir():
                continue
            stem = Path(info.filename).stem
            seen = {}
            with zf.open(info) as fh:
                for index, item in enumerate(cf.iter_json_array(cf.text_stream(fh))):
                    stats["records"] += 1
                    if item["method"] == "GET" and item["url"].startswith("/?p="):
                        raw, side = item["url"][len("/?p="):], "GET"
                    elif item["method"] == "POST" and item["data"].startswith("p="):
                        raw, side = item["data"][len("p="):], "POST"
                    else:
                        stats["skipped_unexpected_shape"] += 1
                        continue
                    if raw in seen:
                        seen[raw].add(side)
                        stats[f"repeat_{side}"] += 1
                        continue
                    seen[raw] = {side}
                    if "&" in raw:
                        stats["raw_with_unencoded_ampersand"] += 1
                    value, enc = cf.form_decode(raw)
                    meta = {"source_type": stem, "raw": raw}
                    if enc != "utf-8":
                        meta["encoding"] = enc
                    yield info.filename, index, value, 1, OPENAPPSEC_TYPES[stem], meta
            for sides in seen.values():
                stats["pairs_" + "+".join(sorted(sides))] += 1
    stats.inputs.append(path)


def read_modsec_learn(stats):
    for sub in ("sqli_kaggle", "sqlmap"):
        path = RAW / "modsec-learn-dataset" / sub / "sqli_parsed.json"
        stats.inputs.append(path)
        with open(path, encoding="utf-8") as fh:
            items = json.load(fh)
        for index, item in enumerate(items):
            stats["records"] += 1
            if not item.startswith("p="):
                stats["skipped_no_p_prefix"] += 1
                continue
            value, enc = cf.form_decode(item[2:])
            meta = {"source_type": sub, "raw": item[2:]}
            if enc != "utf-8":
                meta["encoding"] = enc
            yield f"{sub}/sqli_parsed.json", index, value, 1, "sqli", meta


def read_httpparams(stats):
    path = RAW / "httpparams" / "payload_full.csv"
    stats.inputs.append(path)
    types = {"sqli": "sqli", "xss": "xss", "path-traversal": "path-traversal", "cmdi": "cmdi"}
    with open(path, newline="", encoding="utf-8") as fh:
        for index, row in enumerate(csv.DictReader(fh)):
            stats["records"] += 1
            if row["label"] != "anom":
                stats["skipped_norm_rows_copied_from_csic"] += 1
                continue
            yield ("payload_full.csv", index, row["payload"], 1, types[row["attack_type"]],
                   {"source_type": row["attack_type"]})


def read_gotestwaf(stats):
    import yaml
    root = RAW / "gotestwaf"
    for path in sorted(root.rglob("*.yml")):
        stats.inputs.append(path)
        rel = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8")
        if "\\'" in text:
            stats["yaml_fixed_backslash_quote"] += text.count("\\'")
            text = text.replace("\\'", "'")
        index = 0
        for doc in yaml.safe_load_all(text):
            if not doc:
                continue
            is_benign = rel.startswith("false-pos/")
            typ = None if is_benign else gotestwaf_type(doc.get("type"))
            base_meta = {"source_type": doc.get("type"), "encoder": doc.get("encoder"),
                         "placeholder": doc.get("placeholder")}
            raw_request = any(isinstance(p, dict) and "RawRequest" in p
                              for p in doc.get("placeholder") or [])
            for payload in doc.get("payload") or []:
                stats["records"] += 1
                value = str(payload)
                meta = dict(base_meta)
                if raw_request and "=" in value:
                    name, _, raw_val = value.partition("=")
                    value, enc = cf.form_decode(raw_val)
                    meta.update({"raw": str(payload), "raw_request_param": name})
                yield rel, index, value, 0 if is_benign else 1, typ, meta
                index += 1


def _read_lines(path: Path):
    """Yield (line_number, text) without line endings; each line decoded on its own."""
    for number, raw in enumerate(path.read_bytes().split(b"\n"), 1):
        text, enc = cf.decode_bytes(raw.rstrip(b"\r"))
        yield number, text, enc


def _line_values(path, rel, label, typ, reason, stats, source_type):
    weak = SECLISTS_WEAK_SECTIONS.get(rel) if source_type == rel else None
    for number, line, enc in _read_lines(path):
        stats["lines"] += 1
        if weak and line.strip() == weak[0]:
            label, typ, reason = None, None, weak[1]
        if line == "":
            stats["skipped_empty_lines"] += 1
            continue
        if _COMMENT.fullmatch(line):
            stats["skipped_comment_lines"] += 1
            stats.comments.append(f"{rel}:{number}: {line[:100]}")
            continue
        value, venc = cf.percent_decode(line, enc)
        if value == "":
            stats["skipped_empty_after_decoding"] += 1
            continue
        meta = {"source_type": source_type}
        if value != line:
            meta["raw"] = line
        if "latin-1" in (enc, venc):
            meta["encoding"] = "latin-1"
        if reason:
            meta["excluded_reason"] = reason
        yield rel, number, value, label, typ, meta


def _blns_values(path, rel, stats):
    lines = list(_read_lines(path))
    section = None
    for i, (number, line, enc) in enumerate(lines):
        stats["lines"] += 1
        if line.startswith("#"):
            nxt = lines[i + 1][1] if i + 1 < len(lines) else ""
            if nxt.strip() == "#":
                section = line.lstrip("#").strip()
                if section not in BLNS_SECTIONS:
                    raise SystemExit(f"unknown section in {rel}: {section!r}")
            stats["skipped_comment_lines"] += 1
            continue
        if line == "":
            stats["skipped_empty_lines"] += 1
            continue
        rule = BLNS_SECTIONS[section]
        meta = {"source_type": f"blns:{section}"}
        if enc != "utf-8":
            meta["encoding"] = enc
        if rule == 0:
            label, typ = 0, None
        elif rule is None:
            label, typ = None, None
            meta["excluded_reason"] = BLNS_EXCLUDED_REASON[section]
        else:
            strong = _XSS_SIGN.search(line) if rule == "xss" else _ATTACK_CHARS & set(line)
            if strong:
                label, typ = 1, rule
            else:
                label, typ = None, None
                meta["excluded_reason"] = "in an attack section, but no attack characters"
        yield rel, number, line, label, typ, meta


def read_seclists(stats):
    root = RAW / "seclists"
    for path in sorted(root.rglob("*.txt")):
        rel = path.relative_to(root).as_posix()
        rule = next((r for r in SECLISTS_RULES if rel == r[0] or
                     (r[0].endswith("/") and rel.startswith(r[0]))), None)
        if rule is None:
            raise SystemExit(f"no rule for seclists/{rel}")
        stats.inputs.append(path)
        _, label, typ, reason = rule
        if label == "sections":
            yield from _blns_values(path, rel, stats)
        else:
            yield from _line_values(path, rel, label, typ, reason, stats, source_type=rule[0])


def read_payloadsallthethings(stats):
    root = RAW / "payloadsallthethings"
    paths = [p for p in sorted(root.rglob("*")) if p.is_file()
             and p.parent.name in ("Intruder", "Intruders")]
    for path in paths:
        rel = path.relative_to(root).as_posix()
        folder = rel.split("/", 1)[0]
        stats.inputs.append(path)
        reason = PATT_EXCLUDED.get(rel)
        label, typ = (None, None) if reason else (1, PATT_FOLDERS[folder])
        yield from _line_values(path, rel, label, typ, reason, stats, source_type=folder)


READERS = {
    "openappsec-malicious": read_openappsec_malicious,
    "modsec-learn": read_modsec_learn,
    "httpparams": read_httpparams,
    "gotestwaf": read_gotestwaf,
    "seclists": read_seclists,
    "payloadsallthethings": read_payloadsallthethings,
}

DECODING = {
    "openappsec-malicious": "p= unwrapped, form-decoded once ('+' is a space)",
    "modsec-learn": "p= unwrapped, form-decoded once ('+' is a space)",
    "httpparams": "none: values are already decoded",
    "gotestwaf": "none (plain YAML strings); RawRequest bodies: value after '=' form-decoded once",
    "seclists": "each line percent-decoded once ('+' stays); big-list-of-naughty-strings: none",
    "payloadsallthethings": "each line percent-decoded once ('+' stays)",
}


class Stats(collections.Counter):
    def __init__(self):
        super().__init__()
        self.inputs = []
        self.comments = []


def convert(source: str, out_dir: Path):
    stats = Stats()
    labels, types, flags, per_file = (collections.Counter() for _ in range(4))
    with cf.JsonlWriter(out_dir / "values.jsonl", cf.validate_value) as writer:
        for source_file, index, value, label, typ, meta in READERS[source](stats):
            if value == "":
                stats["skipped_empty_values"] += 1
                continue
            reason = exclusion_for(value, label)
            if reason:
                label, typ = None, None
                meta["excluded_reason"] = reason
                stats["excluded: " + reason] += 1
            f = flags_for(value, label, typ)
            if f:
                meta["flags"] = f
                flags.update(f)
            writer.write(cf.make_value(value_id=f"{source}:{source_file}:{index}", source=source,
                                       source_file=source_file, value=value, label=label,
                                       attack_type=typ, meta=meta))
            labels[label] += 1
            if typ:
                types[typ] += 1
            per_file[f"{source_file} | label {label}"] += 1
        stats["written"] = writer.count
    counts = {k: v for k, v in stats.items()}
    notes = []
    if stats.comments:
        notes.append("Comment lines that were skipped: see skipped_comment_lines_list.")
    cf.write_manifest(out_dir, script=Path(__file__), inputs=stats.inputs, counts=counts,
                      labels=dict(labels), attack_types=dict(types), decoding=DECODING[source],
                      notes=notes,
                      extra={"flags": dict(flags), "per_file": dict(sorted(per_file.items())),
                             "skipped_comment_lines_list": stats.comments})
    return counts, labels, types, flags


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--source", required=True, choices=[*READERS, "all"])
    ap.add_argument("--force", action="store_true", help="replace existing output folders")
    args = ap.parse_args()
    for source in (READERS if args.source == "all" else [args.source]):
        out_dir = cf.prepare_output_dir(cf.COMMON_DIR / f"{source}-v1", args.force)
        counts, labels, types, flags = convert(source, out_dir)
        print(f"== {source}: {counts.get('written', 0):,} values; labels "
              f"{ {str(k): v for k, v in labels.items()} }; types {dict(types)}; flags {dict(flags)}")


if __name__ == "__main__":
    main()
