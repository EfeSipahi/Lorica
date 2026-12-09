"""A stricter Java branch for the deserialization rule (night plan, step 2), judged without the
test sets.

The rule (deser_rules.py) gives an alarm for every Java object stream. Most of its injected-test
false alarms come from one site's real Java cookie. The test set must not set the fix, so this
script looks only at data that is not a test set:

    normal traffic  all requests of the open-appsec sites that are NOT test-split sites (train and
                    validation sites; the rule is not trained, so all of them are fair evidence
                    for its false alarms)
    attacks         the B4 deserialization check set (training-set-v3-b4/b4-check-requests,
                    generated samples, val split)

Variant "plain-data": a Java stream gives an alarm only when one of its class names is outside a
short list of plain JDK data classes (boxed numbers, String, the common collections, Date,
BigInteger/BigDecimal, primitive and String arrays). Gadget containers such as PriorityQueue are
not on the list. A stream with no readable class name keeps its alarm. The other formats do not
change.

Decision rule (set before the run): keep "plain-data" only if (1) the normal traffic has Java
streams that the rule flags and the variant clears some of them (lower false alarms), and (2) the
detection of the B4 deserialization check set does not fall. With no Java stream in the normal
traffic there is no evidence, and the rule does not change.

Output: data/processed/model/<name>/manifest.json (default deser-strict-v1)

Run from the repository root:
    .venv/bin/python -I scripts/deser_strict.py [--force]
"""

from __future__ import annotations

import argparse
import collections
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_training_set as bts  # noqa: E402
import common_format as cf  # noqa: E402
import deser_rules as ds  # noqa: E402
import model_features as mf  # noqa: E402

PLAIN_DATA = frozenset({
    "java.lang.String", "java.lang.Integer", "java.lang.Long", "java.lang.Short",
    "java.lang.Byte", "java.lang.Boolean", "java.lang.Character", "java.lang.Double",
    "java.lang.Float", "java.lang.Number", "java.lang.Enum",
    "java.util.ArrayList", "java.util.LinkedList", "java.util.HashMap", "java.util.LinkedHashMap",
    "java.util.TreeMap", "java.util.HashSet", "java.util.LinkedHashSet", "java.util.TreeSet",
    "java.util.Date", "java.util.Locale", "java.util.UUID", "java.math.BigInteger",
    "java.math.BigDecimal", "[B", "[C", "[I", "[J", "[Z", "[Ljava.lang.String;",
    "[Ljava.lang.Object;"})
_CLASSDESC = re.compile(rb"\x72\x00([\x01-\xff])")
CHECK_SET = mf.MODEL_DIR / "training-set-v3-b4" / "b4-check-requests.jsonl.gz"


def java_classes(b: bytes):
    """Class names of the TC_CLASSDESC records of a Java stream (a static byte scan)."""
    names = []
    for m in _CLASSDESC.finditer(b):
        n = m.group(1)[0]
        name = b[m.end():m.end() + n]
        if len(name) == n and ds._JAVA_NAME.fullmatch(name):
            names.append(name.decode("ascii"))
    return names


def field_verdicts(value):
    """(rule alarm, plain-data alarm, java class names) of one field value."""
    rule = ds.match(value) is not None
    if not rule:
        return False, False, []
    texts = ds._text_forms(value)
    other, classes, java = False, [], False
    for dec, b in ds._byte_forms(value, texts):
        hit = ds.check_bytes(b)
        if hit and hit[1] == "alarm":
            if hit[0] == "java":
                java = True
                classes += java_classes(b)
            else:
                other = True
    for _, t in texts:
        if any(o[1] == "alarm" for o in ds.check_text(t)):
            other = True
    for dec, b in ds._byte_forms(value, texts):
        if dec in ("base64", "hex") and any(o[1] == "alarm"
                                            for o in ds.check_text(b.decode("latin-1"))):
            other = True
    if not java:
        return True, True, []
    strict = other or not classes or any(c not in PLAIN_DATA for c in classes)
    return True, strict, classes


def request_verdicts(fields):
    rule = strict = False
    hits = []
    for f in fields:
        r, s, classes = field_verdicts(f[2])
        if r:
            rule = True
            strict = strict or s
            hits.append((f[0], f[1], classes))
    return rule, strict, hits


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--name", default="deser-strict-v1", help="output folder")
    ap.add_argument("--force", action="store_true", help="replace an existing output folder")
    args = ap.parse_args()
    for p in (bts.LEGIT_FIELDS, CHECK_SET):
        if not p.exists():
            sys.exit(f"missing {cf.rel(p)}")
    out_dir = mf.prepare_model_dir(mf.MODEL_DIR / args.name, args.force)
    t0 = time.time()
    n = collections.Counter()
    by_site, classes_seen = collections.Counter(), collections.Counter()
    examples = {}
    for sid, site, fields in bts.iter_requests(bts.LEGIT_FIELDS):
        split = bts.split_of(site)
        if split == "test":
            continue
        n[f"requests_{split}"] += 1
        rule, strict, hits = request_verdicts(fields)
        if rule:
            n[f"rule_{split}"] += 1
            n[f"plain_data_{split}"] += strict
            for loc, name, cls in hits:
                key = f"{split}: {site} / {loc} {name} / {'java' if cls else 'other'}"
                by_site[key] += 1
                for c in cls:
                    classes_seen[c] += 1
                examples.setdefault(key, sorted(set(cls))[:12])
    normal = {}
    for split in ("train", "val"):
        req = n[f"requests_{split}"]
        normal[split] = {"requests": req, "rule_alarms": n[f"rule_{split}"],
                         "plain_data_alarms": n[f"plain_data_{split}"],
                         "rule_rate": round(n[f"rule_{split}"] / req, 6) if req else None,
                         "plain_data_rate": round(n[f"plain_data_{split}"] / req, 6) if req else None}
    print(f"normal traffic: {normal} ({time.time() - t0:.0f} s)", flush=True)
    det = collections.Counter()
    for r in cf.read_jsonl(CHECK_SET):
        if r["attack_type"] != "deserialization":
            continue
        rule, strict, _ = request_verdicts(r["fields"])
        det["n"] += 1
        det["rule"] += rule
        det["plain_data"] += strict
    check = {"requests": det["n"], "rule_detection": round(det["rule"] / det["n"], 4),
             "plain_data_detection": round(det["plain_data"] / det["n"], 4)}
    print(f"B4 deserialization check set: {check}", flush=True)
    fewer = sum(normal[s]["rule_alarms"] - normal[s]["plain_data_alarms"] for s in normal)
    has_java = any("/ java" in k for k in by_site)
    keep = has_java and fewer > 0 and check["plain_data_detection"] >= check["rule_detection"]
    decision = {"java_streams_in_normal_traffic": has_java, "alarms_cleared": fewer,
                "check_set_detection_kept": check["plain_data_detection"] >= check["rule_detection"],
                "keep_plain_data": keep}
    print(decision, flush=True)
    cf.write_manifest(
        out_dir, script=Path(__file__), inputs=[bts.LEGIT_FIELDS, CHECK_SET, Path(ds.__file__)],
        counts=dict(n),
        notes=["Normal traffic: all requests of the non-test open-appsec sites (train and "
               "validation split). The test-split sites are skipped.",
               "plain-data: a Java stream gives an alarm only with a class name outside the "
               "plain JDK data list (or with no readable class name); other formats unchanged.",
               "Decision rule set before the run; the test sets are not read."],
        extra={"plain_data_classes": sorted(PLAIN_DATA), "normal_traffic": normal,
               "alarms_by_site_field": dict(by_site.most_common(40)),
               "class_names": dict(classes_seen.most_common(40)),
               "class_examples": examples, "b4_deser_check_set": check, "decision": decision,
               "seconds": round(time.time() - t0)})


if __name__ == "__main__":
    main()
