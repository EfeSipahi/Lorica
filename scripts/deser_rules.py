"""Deserialization rule: a field value that holds a serialized object, found by the structure of
its format, not by class or function names.

Step B4 showed that the value model learns names (`builtins.eval`), not the format. This rule is
reported beside the model, as the sensitive-path rule is (model alone, rule alone, model OR rule).
It parses only statically: no deserializer runs, and no object is made. Python pickles are read
with pickletools.genops, which only lists the opcodes.

Decodings (as the model uses them): the value itself; up to two passes of percent and HTML
decoding; the bytes behind percent codes; the base64 tokens (the B64_MAX_TOKENS longest of 16 or
more characters, model_features._decode_b64); hex tokens of 16 or more digits that start like a
binary format. Text checks also run on the decoded bytes (as Latin-1 text).

Formats and checks (one alarm is enough):
    pickle   protocol 2-5 header (0x80 0x02-0x05), or protocol 0/1 text that starts with a
             GLOBAL or INST line. Alarm when the opcodes have a global lookup (GLOBAL,
             STACK_GLOBAL, INST) AND a call or build (REDUCE, INST, OBJ, NEWOBJ, NEWOBJ_EX, BUILD),
             whatever the names are. Plain data (lists, dicts, numbers, text) gives no alarm.
    java     stream magic aced0005 (base64 rO0AB) followed by TC_OBJECT and a class descriptor
             (TC_CLASSDESC with a printable class name, or TC_PROXYCLASSDESC).
    php      O:<n>:"<class>":<k>:{ where the class name has n bytes and is a valid name.
    dotnet   the BinaryFormatter header record (base64 AAEAAAD/////, version 1.0), or a JSON
             "$type" with a .NET type name (with a dot).
    node     the node-serialize function marker _$$ND_FUNC$$_.
Data with a format header that cannot be read to its end (truncated or malformed) gives no alarm;
it is counted as "not parsed".

Evaluation (main): validation first (normal requests: the false alarms of the rule), then the
injected test and the six test sets: rule alone, model alone, model OR rule, and model OR rule OR
path rule, at the validation threshold of the model (option C). The test sets never set anything.
--method request uses the threshold of the method "request" of the same model (1% of the normal
validation requests) in place of the main threshold of the model.

Output: data/processed/model/<name>/manifest.json (default deser-rule-v1)

Run from the repository root (after evaluate_model.py --model baseline-v4):
    .venv/bin/python -I scripts/deser_rules.py [--model baseline-v4] [--force]
    .venv/bin/python -I scripts/deser_rules.py --method request --name deser-rule-v1-request
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import html
import pickletools
import re
import sys
import time
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common_format as cf  # noqa: E402
import model_features as mf  # noqa: E402

RULE_VERSION = 1
MIN_CHARS = 10        # shorter values cannot hold any of the formats
MAX_BYTES = 65536     # longer decoded data is cut (and is then usually "not parsed")

PICKLE_GLOBAL_OPS = frozenset({"GLOBAL", "STACK_GLOBAL", "INST"})
PICKLE_CALL_OPS = frozenset({"REDUCE", "INST", "OBJ", "NEWOBJ", "NEWOBJ_EX", "BUILD"})
_PICKLE0 = re.compile(rb"(?:^|[\n(])[ci][A-Za-z_][\w.]*\n[A-Za-z_][\w.]*\n")
JAVA_MAGIC = b"\xac\xed\x00\x05"
_JAVA_NAME = re.compile(rb"[\x21-\x7e]+")
DOTNET_HEADER = b"\x00\x01\x00\x00\x00\xff\xff\xff\xff\x01\x00\x00\x00\x00\x00\x00\x00"
_PHP_START = re.compile(r'O:(\d{1,5}):"')
_PHP_NAME = re.compile(r"[A-Za-z_\\\x80-￿][A-Za-z0-9_\\\x80-￿]*")
_PHP_AFTER = re.compile(r'":\d{1,5}:\{')
_DOTNET_TYPE = re.compile(r'"\$type"\s*:\s*"([^"]{1,512})"')
_DOTNET_NAME = re.compile(r"[A-Za-z_][\w`+\[\]]*(?:\.[A-Za-z_][\w`+\[\]]*)+(?:\s*,.*)?")
NODE_MARKER = "_$$ND_FUNC$$_"
_HEX = re.compile(r"(?:0x)?([0-9A-Fa-f]{16,})")
_HEX_STARTS = ("aced0005", "8002", "8003", "8004", "8005", "0001000000ffffffff")


def _pickle(b: bytes):
    """("pickle", outcome, check) or None. outcome: alarm, no-object or not-parsed."""
    if len(b) >= 2 and b[0] == 0x80 and 2 <= b[1] <= 5:
        kind = f"protocol-{b[1]}"
    elif b[:1] in (b"c", b"i", b"(") and _PICKLE0.search(b[:512]) and b.rstrip()[-1:] == b".":
        kind = "protocol-0"
    else:
        return None
    ops = set()
    try:
        for op, _arg, _pos in pickletools.genops(b[:MAX_BYTES]):
            ops.add(op.name)
            if op.name == "STOP":
                break
        else:
            return ("pickle", "not-parsed", kind)
    except Exception:  # noqa: BLE001  any malformed or truncated data
        return ("pickle", "not-parsed", kind)
    if ops & PICKLE_GLOBAL_OPS and ops & PICKLE_CALL_OPS:
        return ("pickle", "alarm", f"{kind} global+call")
    return ("pickle", "no-object", kind)


def _java(b: bytes):
    if not b.startswith(JAVA_MAGIC):
        return None
    if len(b) < 6:
        return ("java", "not-parsed", "header")
    if b[4] != 0x73:  # not TC_OBJECT: a string, block data or array, not an object
        return ("java", "no-object", f"first 0x{b[4]:02x}")
    if b[5] == 0x7D:
        return ("java", "alarm", "object proxy-classdesc")
    if b[5] != 0x72 or len(b) < 8:
        return ("java", "not-parsed", "object")
    n = int.from_bytes(b[6:8], "big")
    name = b[8:8 + n]
    if n == 0 or len(name) < n or not _JAVA_NAME.fullmatch(name):
        return ("java", "not-parsed", "classdesc")
    return ("java", "alarm", "object classdesc")


def _dotnet_binary(b: bytes):
    if b.startswith(DOTNET_HEADER):
        return ("dotnet", "alarm", "binaryformatter header")
    if b.startswith(DOTNET_HEADER[:9]):
        return ("dotnet", "not-parsed", "binaryformatter header")
    return None


def check_bytes(b: bytes):
    return _pickle(b) or _java(b) or _dotnet_binary(b)


def check_text(t: str):
    """Text formats: PHP object, JSON $type, node-serialize function."""
    out = []
    if "O:" in t:
        for m in _PHP_START.finditer(t):
            n = int(m.group(1))
            name = t[m.end():m.end() + n]
            if (n and len(name.encode("utf-8", "surrogatepass")) == n and _PHP_NAME.fullmatch(name)
                    and _PHP_AFTER.match(t, m.end() + n)):
                out.append(("php", "alarm", "object"))
                break
    if "$type" in t:
        m = _DOTNET_TYPE.search(t)
        if m and _DOTNET_NAME.fullmatch(m.group(1).strip()):
            out.append(("dotnet", "alarm", "json $type"))
    if NODE_MARKER in t:
        out.append(("node", "alarm", "function marker"))
    return out


def _text_forms(value: str):
    forms = [("raw", value)]
    text = value
    for _ in range(mf.EXTRA_DECODE_PASSES):
        before = text
        if mf._PERCENT.search(text):
            text = urllib.parse.unquote(mf._unquote_u(text), errors="replace")
        if mf._ENTITY.search(text):
            text = html.unescape(text)
        if text == before:
            break
        forms.append(("url", text))
    return forms


def _byte_forms(value: str, texts):
    out = []
    try:
        out.append(("raw", value.encode("latin-1")))
    except UnicodeEncodeError:
        out.append(("raw", value.encode("utf-8", "surrogatepass")))
    if "%" in value:
        out.append(("url-bytes", urllib.parse.unquote_to_bytes(value)))
    seen, seen_hex = set(), set()
    for _, text in texts:
        if len(text) < 16:
            continue
        tokens = sorted(set(mf._B64_TOKEN.findall(text)), key=lambda s: (-len(s), s))
        for token in tokens[:mf.B64_MAX_TOKENS]:
            if token in seen:
                continue
            seen.add(token)
            raw = mf._decode_b64(token)
            if raw:
                out.append(("base64", raw))
        for m in _HEX.finditer(text):
            h = m.group(1)
            if len(h) % 2 == 0 and h[:18].lower().startswith(_HEX_STARTS) and h not in seen_hex:
                seen_hex.add(h)
                out.append(("hex", bytes.fromhex(h[:2 * MAX_BYTES])))
    return out


def scan(value: str):
    """All format observations of a value: [(format, outcome, check, decoding), ...]."""
    if not value or len(value) < MIN_CHARS:
        return []
    texts = _text_forms(value)
    obs = []
    for dec, text in texts:
        obs += [o + (dec,) for o in check_text(text)]
    for dec, b in _byte_forms(value, texts):
        hit = check_bytes(b)
        if hit:
            obs.append(hit + (dec,))
        if dec in ("base64", "hex"):
            obs += [o + (dec,) for o in check_text(b.decode("latin-1"))]
    return obs


def match(value: str):
    """(format, check, decoding) of the first alarm of a value, or None."""
    for fmt, outcome, check, dec in scan(value):
        if outcome == "alarm":
            return fmt, check, dec
    return None


def request_scan(fields):
    """(alarm, observations) of a request. alarm: (location, name, format, check, decoding) of
    the first field with an alarm, or None. observations: set of (format, outcome) of all
    fields. fields: [location, name, value, ...] lists."""
    alarm, seen = None, set()
    for f in fields:
        for fmt, outcome, check, dec in scan(f[2]):
            seen.add((fmt, outcome))
            if outcome == "alarm" and alarm is None:
                alarm = (f[0], f[1], fmt, check, dec)
    return alarm, seen


# ---------------------------------------------------------------------------
# Evaluation

def _rates(labels, model, rule, path):
    import numpy as np
    labels, model, rule, path = (np.asarray(x, dtype=bool) for x in (labels, model, rule, path))
    out = {}
    for name, m in (("rule", rule), ("model", model), ("model_or_rule", model | rule),
                    ("model_or_rule_or_path", model | rule | path)):
        out[name] = {"detection": _rate(m[labels]), "false_alarms": _rate(m[~labels])}
    return out


def _rate(mask):
    return round(float(mask.mean()), 4) if len(mask) else None


def _per_type(labels, types, model, rule):
    by = collections.defaultdict(lambda: [0, 0, 0, 0])
    for lab, ty, m, r in zip(labels, types, model, rule):
        if lab:
            for name in ty or ("(none)",):
                row = by[name]
                row[0] += 1
                row[1] += m
                row[2] += r
                row[3] += m or r
    return {k: {"n": v[0], "model": round(v[1] / v[0], 4), "rule": round(v[2] / v[0], 4),
                "model_or_rule": round(v[3] / v[0], 4)} for k, v in sorted(by.items())}


def _summary_counts(rows):
    """rows: (label, alarm, observations). Counts of alarms by format/check/decoding/location
    and of all observations, per label."""
    alarms, obs = collections.Counter(), collections.Counter()
    for lab, alarm, seen in rows:
        if alarm:
            loc, _name, fmt, check, dec = alarm
            alarms[f"label {lab}: {fmt} / {check} / {dec} / {loc}"] += 1
        for fmt, outcome in seen:
            obs[f"label {lab}: {fmt} {outcome}"] += 1
    return dict(alarms.most_common(30)), dict(sorted(obs.items()))


def _requests_result(records, scores, threshold, kinds=("normal", "attack", "swap")):
    """Validation or injected test: records with kind and fields; scores[i] = option C score."""
    import path_rules as pr
    rows, by_kind = [], collections.defaultdict(lambda: collections.Counter())
    normal_names = collections.Counter()
    for r, s in zip(records, scores):
        alarm, seen = request_scan(r["fields"])
        path = pr.request_match(r["fields"]) is not None
        model = bool(s > threshold)
        k = by_kind[r["kind"]]
        k["n"] += 1
        k["rule"] += alarm is not None
        k["model"] += model
        k["model_or_rule"] += model or alarm is not None
        k["model_or_rule_or_path"] += model or alarm is not None or path
        rows.append((r["label"], alarm, seen))
        if alarm and r["kind"] != "attack":
            site = r.get("site") or r["request_id"].split(":")[1]
            normal_names[f"{r['kind']}: {site} / {alarm[0]} {alarm[1]} / {alarm[2]} {alarm[3]}"] += 1
    out = {kind: {key: (round(v / c["n"], 4) if key != "n" else v) for key, v in c.items()}
           for kind, c in by_kind.items() if kind in kinds}
    alarms, obs = _summary_counts(rows)
    return {"by_kind": out, "alarms": alarms, "observations": obs,
            "non_attack_alarms_by_site_field": dict(normal_names.most_common(20))}


def evaluate_source(source, model_name, threshold):
    """Rule, model and path rule on one test set (the model scores come from evaluate_model.py)."""
    import evaluate_model as em
    t0 = time.time()
    info = em.load_request_info(source)
    scores = {r["sample_id"]: (r["score_C"], r["path_rule"] is not None)
              for r in cf.read_jsonl(mf.MODEL_DIR / model_name / "eval" / f"scores-{source}.jsonl.gz")}
    rule, seen_by = {}, {}
    for sid, fields in em.iter_requests(cf.COMMON_DIR / f"{source}-fields-v1" / "fields.jsonl.gz"):
        alarm, seen = request_scan(fields)
        if alarm:
            rule[sid] = alarm
        if seen:
            seen_by[sid] = seen
    variants = {"original": lambda sid: True}
    if source == "srbh-2020":
        variants["x-wad"] = lambda sid: True
    if source == "modsec-logs":
        variants = {"body logged": lambda sid: not info[sid][3]}
    results = {}
    for name, keep in variants.items():
        sel = [sid for sid in info if keep(sid)]
        labels = [info[s][0] for s in sel]
        types = [info[s][1] for s in sel]
        if name == "x-wad":
            labels = [1 if info[s][2] else info[s][0] for s in sel]
            types = [("x-wad",) if info[s][2] else info[s][1] for s in sel]
        model = [bool(scores[s][0] > threshold) for s in sel]
        r_hit = [s in rule for s in sel]
        path = [scores[s][1] for s in sel]
        alarms, obs = _summary_counts([(lab, rule.get(s), seen_by.get(s, ()))
                                       for lab, s in zip(labels, sel)])
        results[name] = {"requests": {"normal": labels.count(0), "attack": labels.count(1)},
                         **_rates([lab == 1 for lab in labels], model, r_hit, path),
                         "per_attack_type": _per_type(labels, types, model, r_hit),
                         "alarms": alarms, "observations": obs}
    results["seconds"] = round(time.time() - t0)
    return source, results


def main():
    import joblib
    import numpy as np

    import evaluate_model as em
    import train_model as tm

    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--model", default="baseline-v4", help="model folder (after evaluate_model.py)")
    ap.add_argument("--name", default="deser-rule-v1", help="output folder")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--force", action="store_true", help="replace an existing output folder")
    ap.add_argument("--method", choices=["distinct", "request"], default=None,
                    help="threshold method (default: the main threshold of the model)")
    args = ap.parse_args()
    model_dir = mf.MODEL_DIR / args.model
    bundle = joblib.load(model_dir / "model.joblib")  # only files made by train_model.py here
    method = args.method or bundle.get("threshold_method", "distinct")
    threshold = (bundle["thresholds"]["C"] if args.method is None
                 else bundle["thresholds_by_method"][args.method]["C"])
    settings = em.bundle_settings(bundle)
    set_dir = mf.MODEL_DIR / bundle["training_set"]
    out_dir = mf.prepare_model_dir(mf.MODEL_DIR / args.name, args.force)
    t0 = time.time()
    results = {}

    val = list(cf.read_jsonl(set_dir / "val-requests.jsonl.gz"))
    val_scores = {r["request_id"]: r["score_C"]
                  for r in cf.read_jsonl(model_dir / "val-scores.jsonl.gz")}
    results["validation"] = _requests_result(val, [val_scores[r["request_id"]] for r in val],
                                             threshold)
    del val
    print(f"validation: {results['validation']['by_kind']}", flush=True)

    test = list(cf.read_jsonl(set_dir / "test-requests.jsonl.gz"))
    with mf.ParallelTransform(args.workers, settings["norm_version"],
                              settings["feature_version"]) as pt:
        best, _, _ = tm.score_requests(bundle["model"], pt, [r["fields"] for r in test],
                                       settings["min_chars"],
                                       decode_base64=settings["decode_base64"],
                                       version=settings["norm_version"])
    results["injected-test"] = _requests_result(test, np.asarray(best["C"]), threshold)
    del test
    print(f"injected test: {results['injected-test']['by_kind']}", flush=True)

    inputs = [model_dir / "model.joblib", model_dir / "val-scores.jsonl.gz",
              set_dir / "val-requests.jsonl.gz", set_dir / "test-requests.jsonl.gz"]
    with concurrent.futures.ProcessPoolExecutor(args.workers) as ex:
        futures = [ex.submit(evaluate_source, s, args.model, threshold) for s in em.TEST_SOURCES]
        for fut in concurrent.futures.as_completed(futures):
            source, res = fut.result()
            results[source] = res
            print(f"{source}: {res['seconds']} s", flush=True)
    for s in em.TEST_SOURCES:
        inputs += [cf.COMMON_DIR / f"{s}-v1" / "requests.jsonl.gz",
                   cf.COMMON_DIR / f"{s}-fields-v1" / "fields.jsonl.gz",
                   model_dir / "eval" / f"scores-{s}.jsonl.gz"]
    results = {k: results[k] for k in ["validation", "injected-test"] + em.TEST_SOURCES}
    cf.write_manifest(
        out_dir, script=Path(__file__), inputs=inputs + [Path(mf.__file__)],
        counts={"sources": len(em.TEST_SOURCES)},
        notes=["Rule: a field value holds a serialized object (pickle with a global lookup and "
               "a call or build opcode, Java object stream, PHP object, .NET BinaryFormatter "
               "header or JSON $type, node-serialize function). Static parsing only.",
               f"Model: {args.model}, option C, validation threshold ({threshold:.4f}, "
               f"method {method}). "
               "model_or_rule_or_path adds the sensitive-path rule.",
               "observations: requests with a field of the format, by outcome (alarm, no-object, "
               "not-parsed). alarms: the first alarm field of each request.",
               "Test sets never set a threshold or a choice of the rule."],
        extra={"rule_version": RULE_VERSION, "model": args.model, "threshold_method": method,
               "threshold_C": threshold,
               "results": results, "seconds": round(time.time() - t0)})
    print(f"wrote {cf.rel(out_dir / 'manifest.json')} in {time.time() - t0:.0f}s")


if __name__ == "__main__":
    main()
