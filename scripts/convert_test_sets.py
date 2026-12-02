"""Step 8: convert the test sets to request records.

Sources: csic-2010, srbh-2020, ecml-pkdd-2007, modsec-wp, atrdf, modsec-logs.
Each one goes to data/processed/common/<source>-v1/requests.jsonl.gz + manifest.json.

Where a source shows where the attack is (ECML/PKDD attackIntervall, the CRS rule targets in
the ModSecurity logs), the request gets meta.attack_fields. The splitter (split_fields.py) uses
it to give label 1 to the matching fields.

Run from the repository root:
    .venv/bin/python -I scripts/convert_test_sets.py --source all [--force]
"""

from __future__ import annotations

import argparse
import collections
import csv
import json
import re
import subprocess
import sys
import zipfile
from pathlib import Path
from urllib.parse import urlsplit
from xml.etree import ElementTree

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402

RAW = cf.RAW_DIR


def reduce_target(url: str):
    """Absolute URL -> (path?query, original). Relative targets stay as they are."""
    if re.match(r"[A-Za-z][A-Za-z0-9+.-]*://", url):
        parts = urlsplit(url)
        target = (parts.path or "/") + ("?" + parts.query if parts.query else "")
        return target, url
    return url, None


class Stats(collections.Counter):
    def __init__(self):
        super().__init__()
        self.inputs = []
        self.extra = {}


# ---------------------------------------------------------------------------------------------
# CSIC 2010

CSIC_FILES = [("normalTrafficTraining.txt", 0, "normal"), ("normalTrafficTest.txt", 0, "normal"),
              ("anomalousTrafficTest.txt", 1, "anomalous")]
_CSIC_START = re.compile(rb"^([A-Z]+) (\S+) (HTTP/1\.[01])$", re.M)


def read_csic(stats):
    for name, label, label_name in CSIC_FILES:
        path = RAW / "csic-2010" / name
        stats.inputs.append(path)
        data = path.read_bytes().replace(b"\r\n", b"\n")
        starts = list(_CSIC_START.finditer(data))
        stats[f"requests_{name}"] = len(starts)
        for index, m in enumerate(starts):
            end = starts[index + 1].start() if index + 1 < len(starts) else len(data)
            block = data[m.end():end]
            head, _, body = block.lstrip(b"\n").partition(b"\n\n")
            text, enc = cf.decode_bytes(m.group(2))
            headers = []
            for line in head.split(b"\n"):
                if not line.strip():
                    continue
                hname, sep, hval = line.partition(b":")
                if not sep:
                    stats["header_lines_without_colon"] += 1
                    continue
                n, e1 = cf.decode_bytes(hname)
                v, e2 = cf.decode_bytes(hval.strip())
                headers.append((n, v))
                enc = "latin-1" if "latin-1" in (enc, e1, e2) else enc
            body = body.rstrip(b"\n")
            body_text, e3 = cf.decode_bytes(body)
            enc = "latin-1" if e3 == "latin-1" else enc
            target, original = reduce_target(text)
            meta = {"original_target": original} if original else {}
            if enc != "utf-8":
                meta["encoding"] = enc
            clen = cf.header_value(headers, "content-length")
            if clen is not None and clen.isdigit() and int(clen) != len(body):
                meta["content_length_mismatch"] = True
                stats["content_length_mismatch"] += 1
            yield cf.make_request(
                sample_id=f"csic-2010:{Path(name).stem}:{index}", source="csic-2010",
                method=m.group(1).decode(), request_target=target,
                http_version=m.group(3).decode(), headers=headers, body=body_text, label=label,
                label_name=label_name, meta=meta)


# ---------------------------------------------------------------------------------------------
# SR-BH 2020 (+ X-WAD label fixes as metadata)

SRBH_HEADERS = [("request_user_agent", "User-Agent"), ("request_referer", "Referer"),
                ("request_host", "Host"), ("request_origin", "Origin"),
                ("request_cookie", "Cookie"), ("request_content_type", "Content-Type"),
                ("request_accept", "Accept"), ("request_accept_language", "Accept-Language"),
                ("request_accept_encoding", "Accept-Encoding"), ("request_do_not_track", "DNT"),
                ("request_connection", "Connection")]
SRBH_CAPEC = {
    "272 - Protocol Manipulation": "other", "242 - Code Injection": "cmdi",
    "88 - OS Command Injection": "cmdi", "126 - Path Traversal": "path-traversal",
    "66 - SQL Injection": "sqli", "16 - Dictionary-based Password Attack": "other",
    "310 - Scanning for Vulnerable Software": "other", "153 - Input Data Manipulation": "other",
    "248 - Command Injection": "cmdi", "274 - HTTP Verb Tampering": "other",
    "194 - Fake the Source of Data": "other", "34 - HTTP Response Splitting": "crlf",
    "33 - HTTP Request Smuggling": "other",
}


def read_srbh(stats):
    path = RAW / "sr-bh-2020" / "data_capec_multilabel.csv"
    xwad_path = RAW / "sr-bh-2020" / "mislabeled_indexes.csv"
    stats.inputs += [path, xwad_path]
    with open(xwad_path, newline="", encoding="utf-8") as fh:
        # X-WAD counts data rows from 1: with "- 1", 100% of its indexes fall on normal rows,
        # as they must (it only relabels normal rows). Without it, only 72% do.
        xwad = {int(row["original_index"]) - 1 for row in csv.DictReader(fh)}
    csv.field_size_limit(sys.maxsize)
    xwad_on_normal = 0
    with open(path, newline="", encoding="utf-8", errors="surrogateescape") as fh:
        for index, row in enumerate(csv.DictReader(fh)):
            normal = row["000 - Normal"] == "1"
            active = [c for c in SRBH_CAPEC if row[c] == "1"]
            if normal and active:
                stats["normal_and_attack_flags_both_set"] += 1
            if not normal and not active:
                stats["no_flag_set"] += 1
            label = 0 if normal else 1
            in_xwad = index in xwad
            xwad_on_normal += in_xwad and normal
            method = row["request_http_method"].strip().upper()
            target, original = reduce_target(row["request_http_request"])
            if not method or not target:
                stats["skipped_bad_request_line"] += 1
                continue
            texts = [row[c] for c, _ in SRBH_HEADERS] + [row["request_body"], target]
            enc = "utf-8"
            if any("\udc80" <= ch <= "\udcff" for t in texts for ch in t):
                # Undecodable bytes: re-read this row's text as Latin-1 (reversible).
                fix = lambda t: t.encode("utf-8", "surrogateescape").decode("latin-1")  # noqa: E731
                texts = [fix(t) for t in texts]
                enc = "latin-1"
                stats["rows_read_as_latin1"] += 1
            headers = [(h, v) for (_, h), v in zip(SRBH_HEADERS, texts[:-2]) if v != ""]
            meta = {"original_index": index, "capec": active, "xwad_mislabeled": in_xwad}
            if original:
                meta["original_target"] = original
            if enc != "utf-8":
                meta["encoding"] = enc
            yield cf.make_request(
                sample_id=f"srbh-2020:data_capec_multilabel:{index}", source="srbh-2020",
                method=method, request_target=texts[-1],
                http_version=row["request_http_protocol"] or None, headers=headers,
                body=texts[-2], label=label,
                label_name="000 - Normal" if normal else "; ".join(active) or "anomalous",
                attack_types=[SRBH_CAPEC[c] for c in active] if label else [], meta=meta)
    stats["xwad_indexes"] = len(xwad)
    stats["xwad_indexes_on_normal_rows"] = xwad_on_normal


# ---------------------------------------------------------------------------------------------
# ECML/PKDD 2007

ECML_TYPES = {"XSS": "xss", "SqlInjection": "sqli", "LdapInjection": "ldapi",
              "XPathInjection": "xpathi", "PathTransversal": "path-traversal",
              "OsCommanding": "cmdi", "SSI": "ssi"}
_NS = "{http://www.example.org/ECMLPKDD}"


def _spans(text, sep, strip=False):
    """(start, end, part) for each part of text split on sep, with character offsets."""
    pos = 0
    for part in text.split(sep):
        start = pos
        pos += len(part) + len(sep)
        if strip:
            lead = len(part) - len(part.lstrip())
            start += lead
            part = part.strip()
        yield start, start + len(part), part


def _overlapping_names(text, sep, s, e, strip=False):
    names = []
    for start, end, part in _spans(text, sep, strip):
        if part and start < e and end > s:
            raw_name = part.partition("=")[0] if "=" in part else None
            names.append(cf.form_decode(raw_name)[0] if raw_name is not None else None)
    return names


def ecml_attack_fields(intervals, query, body, header_text):
    """attack_fields specs from ECML/PKDD attackIntervall values.

    A spec must point to the fields that hold the attack. An interval with no positions covers
    a whole part; when that part has more than one field, no spec is made, and the fields keep
    label null (position not known).
    """
    specs = []
    for iv in intervals:
        part, _, rest = iv.partition(":")
        m = re.search(r"(\d+)-(\d+)$", rest)
        whole = m is None
        if m:
            s, e = int(m.group(1)) - 1, int(m.group(2))
        else:  # no positions: the whole part
            s, e = 0, 10 ** 9
            m = re.search(r"$", rest)
        if part == "uri":
            specs.append({"location": "path"})
        elif part == "query":
            names = _overlapping_names(query, "&", s, e)
            if not whole or len(names) == 1:
                specs += [{"location": "query", "name": n} for n in names]
        elif part == "body":
            names = _overlapping_names(body, "&", s, e) if "=" in body else []
            if not names:
                specs.append({"location": "body-raw"})
            elif not whole or len(names) == 1:
                specs += [{"location": "body-form", "name": n} for n in names]
        elif part == "headers":
            hname = rest[:m.start()].rstrip(":")
            value = next((v for n, v in header_text if n.lower() == hname.lower()), "")
            if hname.lower() == "cookie":
                names = _overlapping_names(value, ";", s, e, strip=True)
                if not whole or len(names) == 1:
                    specs += [{"location": "cookie", "name": n} for n in names]
            elif hname.lower() == "referer":
                specs.append({"location": "referer"})  # only a Referer that is not a URL
            else:
                specs.append({"location": "header", "name": hname})
    return specs


def read_ecml(stats):
    path = RAW / "ecml-pkdd-2007" / "learning_dataset_xml.zip"
    stats.inputs.append(path)
    with zipfile.ZipFile(path) as zf, zf.open("learning_dataset.xml") as fh:
        for _, elem in ElementTree.iterparse(fh, events=("end",)):
            if elem.tag != _NS + "sample":
                continue
            get = lambda p: (elem.findtext(p, default="", namespaces=None) or "")  # noqa: E731
            sid = elem.get("id")
            typ = get(f"{_NS}class/{_NS}type")
            intervals = [x.text or "" for x in elem.iter(_NS + "attackIntervall")]
            req = elem.find(_NS + "request")
            rget = lambda t: (req.findtext(_NS + t) or "")  # noqa: E731
            uri, query = rget("uri"), rget("query")
            headers = []
            for line in rget("headers").replace("\r\n", "\n").split("\n"):
                if not line.strip():
                    continue
                n, sep, v = line.partition(":")
                if not sep:
                    stats["header_lines_without_colon"] += 1
                    continue
                headers.append((n, v[1:] if v.startswith(" ") else v))
            body = rget("body")
            target = uri + ("?" + query if query else "")
            if not target:
                stats["skipped_empty_target"] += 1
                elem.clear()
                continue
            label = 0 if typ == "Valid" else 1
            meta = {
                "in_context": get(f"{_NS}class/{_NS}inContext") == "TRUE",
                "req_context": {c.tag.replace(_NS, ""): c.text
                                for c in elem.find(_NS + "reqContext")},
            }
            if label:
                meta["attack_intervals"] = intervals
                meta["attack_fields"] = ecml_attack_fields(intervals, query, body, headers)
                stats["attack_fields_specs"] += len(meta["attack_fields"])
            yield cf.make_request(
                sample_id=f"ecml-pkdd-2007:learning_dataset:{sid}", source="ecml-pkdd-2007",
                method=rget("method").upper(), request_target=target,
                http_version=rget("protocol") or None, headers=headers, body=body, label=label,
                label_name=typ, attack_types=[ECML_TYPES[typ]] if label else [], meta=meta)
            elem.clear()


# ---------------------------------------------------------------------------------------------
# ModSec-WP (one record per transaction; the xlsx has one row per CRS message)

MODSEC_WP_TYPES = {"rce": "cmdi", "fileinclusion-ldf": "path-traversal", "xss": "xss",
                   "sqli": "sqli", "bruteforce": "other"}


def read_modsec_wp(stats):
    import openpyxl
    path = RAW / "modsec-wp" / "combined_final_dataset_augmented.xlsx"
    stats.inputs.append(path)
    wb = openpyxl.load_workbook(path, read_only=True)
    rows = wb["Sheet1"].iter_rows(values_only=True)
    header = next(rows)
    ix = {h: i for i, h in enumerate(header)}
    order, groups = [], {}
    request_cols = ["request_line_method", "request_line_url", "request_line_protocol",
                    "request_host", "request_useragent", "request_body", "label"]
    for row in rows:
        if all(v is None for v in row):
            continue
        stats["rows"] += 1
        tid = row[ix["transaction_id"]]
        key = tuple("" if row[ix[c]] is None else str(row[ix[c]]) for c in request_cols)
        if tid not in groups:
            order.append(tid)
            groups[tid] = {"key": key, "rules": [], "rows": 0}
        elif groups[tid]["key"] != key:
            stats["rows_differing_from_first_row_of_transaction"] += 1
        g = groups[tid]
        g["rows"] += 1
        rule = row[ix["message_rule_id"]]
        if rule not in (None, "-", "") and str(rule) not in g["rules"]:
            g["rules"].append(str(rule))
    stats["transactions"] = len(order)
    for index, tid in enumerate(order):
        g = groups[tid]
        method, url, proto, host, ua, body, lab = g["key"]
        target, original = reduce_target(url)
        if not method or not target:
            stats["skipped_bad_request_line"] += 1
            continue
        headers = [(n, v) for n, v in (("Host", host), ("User-Agent", ua)) if v]
        label = 0 if lab == "normal" else 1
        meta = {"transaction_id": tid, "rows": g["rows"], "crs_rule_ids": g["rules"]}
        if original:
            meta["original_target"] = original
        yield cf.make_request(
            sample_id=f"modsec-wp:combined_final_dataset_augmented:{index}", source="modsec-wp",
            method=method.upper(), request_target=target, http_version=proto or None,
            headers=headers, body=body, label=label, label_name=lab,
            attack_types=[MODSEC_WP_TYPES[lab]] if label else [], meta=meta)


# ---------------------------------------------------------------------------------------------
# ATRDF (training files only: the validation files have no labels)

ATRDF_TYPES = {"Directory Traversal": "path-traversal", "Cookie Injection": "other",
               "LOG4J": "log4shell", "RCE": "cmdi", "Log Forging": "crlf",
               "SQL Injection": "sqli", "XSS": "xss"}


def read_atrdf(stats):
    for n in (1, 2, 3, 4):
        path = RAW / "atrdf" / f"dataset_{n}_train.7z"
        stats.inputs.append(path)
        proc = subprocess.Popen(["7z", "x", "-so", str(path)], stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL)
        for index, item in enumerate(cf.iter_json_array(cf.text_stream(proc.stdout))):
            req = item["request"]
            tag = req.get("Attack_Tag")
            if tag is not None and tag not in ATRDF_TYPES:
                ATRDF_TYPES[tag] = "other"
                stats[f"unknown_tag_{tag}"] += 1
            target, original = reduce_target(req["url"])
            headers = [(k, v if isinstance(v, str) else json.dumps(v))
                       for k, v in (req.get("headers") or {}).items()]
            body = req.get("body")
            body = body if isinstance(body, str) else ("" if body is None else json.dumps(body))
            meta = {"dataset": n}
            if original:
                meta["original_target"] = original
            yield cf.make_request(
                sample_id=f"atrdf:dataset_{n}_train:{index}", source="atrdf",
                method=req["method"].upper(), request_target=target, headers=headers, body=body,
                label=1 if tag else 0, label_name=tag or "normal",
                attack_types=[ATRDF_TYPES[tag]] if tag else [], meta=meta)
        if proc.wait() != 0:
            raise SystemExit(f"7z failed on {path}")


# ---------------------------------------------------------------------------------------------
# 30-day ModSecurity audit logs (data/raw/owasp): attacks only

CRS_INJECTION_TAGS = {"attack-lfi": "path-traversal", "attack-rce": "cmdi",
                      "attack-injection-php": "cmdi", "attack-injection-java": "cmdi",
                      "attack-injection-generic": "other", "attack-sqli": "sqli",
                      "attack-xss": "xss", "attack-rfi": "other", "attack-fixation": "other"}
# The anonymizer puts a letter before some IDs (--Ab2818f23-A--) to keep them unique.
_BOUNDARY = re.compile(rb"^--([0-9A-Za-z]+)-([A-Z])--$")
# Rule 930130 finds access to restricted files (/.env, /.git/, wp-config.php): a file probe,
# not a path traversal. The other attack-lfi rules (930100/110/120) are traversal.
CRS_RULE_TYPES = {"930130": "other"}
_TARGET = re.compile(r"\b(?:at|within) (ARGS|ARGS_GET|ARGS_POST|REQUEST_COOKIES|REQUEST_HEADERS|"
                     r"REQUEST_FILENAME|REQUEST_BASENAME|REQUEST_URI|REQUEST_URI_RAW|"
                     r"REQUEST_BODY|XML)(?::(\S*?))?(?=\.? \[|: |\.?$)")


def modsec_json_names(body):
    """Map ModSecurity 2.9 JSON argument names to the splitter's JSON key paths.

    ModSecurity names an array element after its array: data[0].filter[0].value in the
    splitter is data.data.filter.filter.value in the log.
    """
    try:
        doc = json.loads(body)
    except ValueError:
        return {}
    names = collections.defaultdict(list)
    stack = [("", "", None, doc)]
    while stack:
        ours, theirs, key, node = stack.pop()
        if isinstance(node, dict):
            for k, v in node.items():
                stack.append((f"{ours}.{k}" if ours else str(k),
                              f"{theirs}.{k}" if theirs else str(k), str(k), v))
        elif isinstance(node, list):
            if key is None:
                continue  # top-level array: the log naming is not known
            for i, v in enumerate(node):
                stack.append((f"{ours}[{i}]", f"{theirs}.{key}", key, v))
        elif node is not None and ours:
            names[theirs].append(ours)
    return names


def crs_attack_fields(messages, body="", target="/"):
    """attack_fields specs from the targets of CRS injection messages.

    A spec must point to the fields that hold the attack. A target that covers several fields
    (the full URI with a query, the full Cookie header, a JSON name shared by several array
    items) gives no spec; those fields keep label null. The skipped targets are counted.
    """
    specs, unmapped = [], collections.Counter()
    json_names = None
    for msg in messages:
        if not any(f'[tag "{t}"]' in msg for t in CRS_INJECTION_TAGS):
            continue
        for coll, name in _TARGET.findall(msg):
            if coll in ("ARGS", "ARGS_GET", "ARGS_POST"):
                locs = {"ARGS": ["query", "body-form", "body-json"], "ARGS_GET": ["query"],
                        "ARGS_POST": ["body-form", "body-json"]}[coll]
                specs.append({"location": locs, "name": name})
                # JSON arguments: the log writes them with or without a "json." prefix.
                key = name[5:] if name.startswith("json.") else name
                if json_names is None:
                    json_names = modsec_json_names(body) if body.lstrip()[:1] in "{[" else {}
                ours = json_names.get(key, [key] if name.startswith("json.") else [])
                if len(ours) == 1:
                    specs.append({"location": "body-json", "name": ours[0]})
                elif ours:
                    unmapped["ARGS (JSON name of several array items)"] += 1
            elif coll == "REQUEST_COOKIES":
                specs.append({"location": "cookie", "name": name})
            elif coll == "REQUEST_HEADERS":
                if not name:
                    unmapped["REQUEST_HEADERS (no name)"] += 1
                elif name.lower() == "cookie":
                    unmapped["REQUEST_HEADERS:Cookie (whole header)"] += 1
                elif name.lower() == "referer":
                    specs.append({"location": "referer"})  # only a Referer that is not a URL
                else:
                    specs.append({"location": "header", "name": name})
            elif coll in ("REQUEST_FILENAME", "REQUEST_BASENAME"):
                specs.append({"location": "path"})
            elif coll in ("REQUEST_URI", "REQUEST_URI_RAW"):
                if "?" in target:
                    unmapped["REQUEST_URI (path and query)"] += 1
                else:
                    specs.append({"location": "path"})
            else:  # REQUEST_BODY, XML: one field only when the body is raw
                specs.append({"location": "body-raw"})
    unique = []
    for s in specs:
        if s not in unique:
            unique.append(s)
    return unique, unmapped


def crs_types(messages):
    """Attack types from the injection messages: by rule ID first, else by tag."""
    types = []
    for msg in messages:
        tags = [t for t in CRS_INJECTION_TAGS if f'[tag "{t}"]' in msg]
        if not tags:
            continue
        rule = re.search(r'\[id "(\d+)"\]', msg)
        found = ([CRS_RULE_TYPES[rule.group(1)]] if rule and rule.group(1) in CRS_RULE_TYPES
                 else [CRS_INJECTION_TAGS[t] for t in tags])
        types += [t for t in found if t not in types]
    return types


def _modsec_transactions(path):
    current, section = None, None
    with open(path, "rb") as fh:
        for line in fh:
            line = line.rstrip(b"\r\n")
            m = _BOUNDARY.match(line)
            if m:
                section = m.group(2).decode()
                if section == "A":
                    if current:
                        yield current
                    current = collections.defaultdict(list)
                continue
            if current is not None and section:
                current[section].append(line)
    if current:
        yield current


def read_modsec_logs(stats):
    root = RAW / "owasp"
    for path in sorted(root.glob("*/modsec_audit.anon.log")):
        stats.inputs.append(path)
        day = path.parent.name
        for index, tr in enumerate(_modsec_transactions(path)):
            stats["transactions"] += 1
            messages = [cf.decode_bytes(l)[0] for l in tr.get("H", []) if l.startswith(b"Message:")]
            tags = {t for msg in messages for t in CRS_INJECTION_TAGS if f'[tag "{t}"]' in msg}
            if not tags:
                stats["skipped_no_injection_tag"] += 1
                continue
            b_lines = [l for l in tr.get("B", [])]
            while b_lines and not b_lines[-1].strip():
                b_lines.pop()
            if not b_lines:
                stats["skipped_no_request_section"] += 1
                continue
            raw_text, enc = cf.decode_bytes(b"\n".join(b_lines))
            body_text, e2 = cf.decode_bytes(b"\n".join(tr.get("C", [])).rstrip(b"\n"))
            enc = "latin-1" if "latin-1" in (enc, e2) else "utf-8"
            req_line, *header_lines = raw_text.split("\n")
            parts = req_line.split(" ")
            if len(parts) < 3:
                stats["skipped_bad_request_line"] += 1
                continue
            method, version, url = parts[0], parts[-1], " ".join(parts[1:-1])
            target, original = reduce_target(url)
            if not target:
                stats["skipped_empty_target"] += 1
                continue
            headers = []
            for hl in header_lines:
                n, sep, v = hl.partition(":")
                if sep:
                    headers.append((n, v.strip()))
            specs, unmapped = crs_attack_fields(messages, body_text, target)
            for k, v in unmapped.items():
                stats["unmapped_target: " + k] += v
            clen = cf.header_value(headers, "content-length")
            if not body_text and clen and clen.strip().isdigit() and int(clen) > 0:
                # The log has no C section for this body (often multipart): the attack text
                # can be missing from the record.
                meta_extra = {"body_not_logged": True}
                stats["body_not_logged"] += 1
            else:
                meta_extra = {}
            rule_ids = sorted({m.group(1) for msg in messages
                               for m in re.finditer(r'\[id "(\d+)"\]', msg)})
            meta = {"day": day, "crs_rule_ids": rule_ids, "crs_tags": sorted(tags),
                    "attack_fields": specs, **meta_extra}
            if original:
                meta["original_target"] = original
            if enc != "utf-8":
                meta["encoding"] = enc
            yield cf.make_request(
                sample_id=f"modsec-logs:{day}:{index}", source="modsec-logs", method=method,
                request_target=target, http_version=version, headers=headers, body=body_text,
                label=1, label_name="crs:" + ",".join(sorted(tags)),
                attack_types=crs_types(messages), meta=meta)


READERS = {
    "csic-2010": (read_csic, "Request blocks split on the request line; CRLF normalized to LF; "
                             "UTF-8, else Latin-1 per request"),
    "srbh-2020": (read_srbh, "CSV as UTF-8; rows with undecodable bytes read as Latin-1"),
    "ecml-pkdd-2007": (read_ecml, "XML (UTF-8) read from the zip"),
    "modsec-wp": (read_modsec_wp, "xlsx cells as text"),
    "atrdf": (read_atrdf, "JSON (UTF-8) streamed from 7z"),
    "modsec-logs": (read_modsec_logs, "audit log sections B, C, H; UTF-8, else Latin-1"),
}
NOTES = {
    "csic-2010": ["CSIC has no attack types: attack_types is empty for anomalous requests."],
    "srbh-2020": ["label = 1 - '000 - Normal'. X-WAD indexes are in meta.xwad_mislabeled; the "
                  "label is not changed. original_index = 0-based data row; X-WAD's own index is "
                  "this number + 1."],
    "ecml-pkdd-2007": ["meta.attack_fields comes from attackIntervall (positions in the raw part)."],
    "modsec-wp": ["One record per transaction_id; meta.rows = rows collapsed; "
                  "meta.crs_rule_ids = rules from all rows."],
    "atrdf": ["Only dataset_N_train files: the val files have no Attack_Tag."],
    "modsec-logs": ["Only transactions with a CRS injection tag (label 1). Others are skipped: "
                    "their label is not known. meta.attack_fields comes from the rule targets.",
                    "Labels come from CRS 3.2.3 detections, not from a manual review: some can be "
                    "false positives.",
                    "Rule 930130 (restricted file access, e.g. /.env) has type 'other'."],
}


def convert(source, out_dir):
    reader, decoding = READERS[source]
    stats = Stats()
    labels, types, methods = (collections.Counter() for _ in range(3))
    with cf.JsonlWriter(out_dir / "requests.jsonl.gz", cf.validate_request) as writer:
        for rec in reader(stats):
            writer.write(rec)
            labels[rec["label"]] += 1
            types.update(rec["attack_types"])
            methods[rec["method"]] += 1
            if writer.count % 100_000 == 0:
                print(f"  {source}: {writer.count:,}", flush=True)
        stats["written"] = writer.count
    cf.write_manifest(out_dir, script=Path(__file__), inputs=stats.inputs, counts=dict(stats),
                      labels=dict(labels), attack_types=dict(types), decoding=decoding,
                      notes=NOTES[source], extra={"methods": dict(methods.most_common(15))})
    return stats, labels, types


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--source", required=True, choices=[*READERS, "all"])
    ap.add_argument("--force", action="store_true", help="replace existing output folders")
    args = ap.parse_args()
    for source in (READERS if args.source == "all" else [args.source]):
        out_dir = cf.prepare_output_dir(cf.COMMON_DIR / f"{source}-v1", args.force)
        stats, labels, types = convert(source, out_dir)
        print(f"== {source}: {stats['written']:,} requests; labels "
              f"{ {str(k): v for k, v in labels.items()} }; types {dict(types)}")
        print("   " + json.dumps({k: v for k, v in stats.items() if k != "written"}))


if __name__ == "__main__":
    main()
