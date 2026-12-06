"""Tests for step B4 of docs/improvement-plan.md: the inert attack samples (deserialization, cmdi,
log4shell), their labeling and overlap removal, and the new training rows (origins b4-deser,
b4-cmdi, b4-log4shell)."""

import base64
import binascii
import json
import pickletools
import re
import sys
import tempfile
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

import numpy as np

import attack_samples as asm
import build_training_set as bts
import check_overlap as co
import check_set_scores as css
import common_format as cf
import model_features as mf
from test_step_b1 import B1_ORIGINS, _fixture

B4_ORIGINS = {"b4-deser", "b4-cmdi", "b4-log4shell"}
N = 600
_HOST = re.compile(r"[a-z][a-z0-9+.-]*://([^/:?#\s'\"}`]+)", re.I)
_IPV4 = re.compile(r"(?<![\d.])(?<!Version=)(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
# Programs and strings that must never be in a sample (after the obfuscation is removed).
_DENY = re.compile(r"\b(rm|wget|curl|nc|ncat|netcat|bash|sh|zsh|python\d?|perl|php|ruby|"
                   r"powershell|cmd|telnet|ping|nslookup|cat|chmod|chown|mkfifo|kill|"
                   r"shutdown|reboot|base64|xargs|exec|eval|system|passthru|popen|"
                   r"child_process|require|process|runtime)\b|/dev/tcp|/etc/(passwd|shadow)",
                   re.I)
# Test-set forms that the generator must not copy (ATRDF log4shell: ldaphttps://, /uploads/*.exe).
_TEST_FORMS = ("ldaphttps", "/uploads/", ".exe")


def _decoded(value):
    return urllib.parse.unquote(urllib.parse.unquote(value))


def _reserved(host):
    host = host.lower().rstrip(".")
    if _IPV4.fullmatch(host):
        return host.rsplit(".", 1)[0] in asm.DOC_NETS
    labels = host.split(".")
    return (host in asm.RESERVED_DOMAINS or labels[-1] in asm.RESERVED_TLDS
            or ".".join(labels[-2:]) in asm.RESERVED_DOMAINS)


def _b64_bytes(value):
    text = urllib.parse.unquote(value)
    try:
        if "-" in text or "_" in text:
            return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
        return base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None


def _deobfuscate_cmdi(value):
    v = _decoded(value)
    for a, b in (("${IFS}", " "), ("$IFS$9", " "), ("$@", ""), ("\\", ""), ("'", ""), ('"', "")):
        v = v.replace(a, b)
    return re.sub(r"\{(\w+),([^}]*)\}", r"\1 \2", v)


class GeneratorTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.values = {k: asm.generate(k, N, 2026) for k in asm.KINDS}

    def test_deterministic_and_distinct(self):
        for kind in asm.KINDS:
            a = self.values[kind]
            self.assertEqual(a, asm.generate(kind, N, 2026))
            self.assertNotEqual(a, asm.generate(kind, N, 2027))
            self.assertEqual(len(a), N)
            self.assertEqual(len({bts.skeleton(v) for v, _ in a}), N)
            self.assertTrue(all(3 <= len(v.strip()) and len(v) <= asm.MAX_CHARS for v, _ in a))

    def test_reads_no_file(self):
        with mock.patch("builtins.open", side_effect=AssertionError("no file reads")):
            for kind in asm.KINDS:
                asm.generate(kind, 50, 1)

    def test_only_reserved_hosts(self):
        for kind in asm.KINDS:
            for value, _ in self.values[kind]:
                texts = [_decoded(value)]
                raw = _b64_bytes(value)
                if raw:
                    texts.append(raw.decode("latin-1"))
                for text in texts:
                    text = re.sub(r"\$\{[^{}]*\}\.", "", text)  # a lookup before the host
                    for h in _HOST.findall(text):
                        self.assertTrue(_reserved(h), (kind, h, value[:200]))
                    for ip in _IPV4.findall(text):
                        self.assertTrue(_reserved(ip), (kind, ip, value[:200]))

    def test_cmdi_only_harmless_commands(self):
        allowed = set(asm.COMMANDS)
        for value, _ in self.values["cmdi"]:
            v = _deobfuscate_cmdi(value)
            self.assertIsNone(_DENY.search(v), value)
            # every command after a separator is one of the harmless ones
            for part in re.split(r"[;|&\n\r`]|\$\(|\)", v)[1:]:
                words = part.split()
                if not words or words[0].startswith("#"):
                    continue
                name = words[0].rsplit("/", 1)[-1].rstrip("#")
                self.assertIn(name, allowed, value)
                if name == "uname":
                    self.assertEqual([w.rstrip("#") for w in words[1:2]], ["-a"], value)

    def test_log4shell_syntax(self):
        protos = set(asm.PROTOCOLS)
        for value, _ in self.values["log4shell"]:
            v = _decoded(value)
            for _ in range(3):  # resolve the documented one-character obfuscations
                v = re.sub(r"\$\{(?:::-|lower:|upper:|env:\w+:-|date:')([^{}$']*)'?\}", r"\1", v)
            self.assertIn("${", v)
            for proto in re.findall(r"([a-z]+)://", v):
                self.assertTrue(proto in protos or proto in ("http", "https"), value)
            self.assertRegex(v, r"\$\{jndi:[a-z]+://")

    def test_deserialization_markers_and_no_call_opcodes(self):
        markers = 0
        for value, form in self.values["deserialization"]:
            v = _decoded(value)
            self.assertIsNone(re.search(r"child_process|require\(|exec\(|system\(|Process|cmd\b|"
                                        r"powershell|/bin/", v), value)
            if form == "java-base64":
                self.assertTrue(urllib.parse.unquote(value).startswith("rO0AB"), value)
            elif form == "java-hex":
                self.assertTrue(value.lower().startswith("aced0005"))
            elif form == "dotnet-binary":
                self.assertTrue(_b64_bytes(value).startswith(b"\x00\x01\x00\x00\x00\xff\xff"))
            elif form in ("pickle-4", "pickle-2"):
                raw = _b64_bytes(value)
                self.assertTrue(raw.startswith(b"\x80\x04\x95" if form == "pickle-4"
                                               else b"\x80\x02"))
                self._no_call_opcodes(raw)
            elif form == "pickle-0":
                raw = _b64_bytes(value) if not v.startswith("c") else v.encode()
                self._no_call_opcodes(raw)
            elif form == "php-text":
                self.assertRegex(value, r'O:\d+:"[^"]+":\d+:\{')
            elif form.startswith("node"):
                text = v if form == "node" else _b64_bytes(value).decode()
                self.assertIn("_$$ND_", text)
            markers += 1
        self.assertEqual(markers, N)

    def _no_call_opcodes(self, raw):
        """Static disassembly (pickletools runs nothing): no opcode that calls or builds."""
        names = []
        try:
            for op, _, _ in pickletools.genops(raw):
                names.append(op.name)
        except Exception:  # the random filler ends the parse
            pass
        self.assertTrue(names)
        self.assertFalse({"REDUCE", "BUILD", "INST", "OBJ", "NEWOBJ", "NEWOBJ_EX"} & set(names))

    def test_no_test_set_forms(self):
        for kind in asm.KINDS:
            for value, _ in self.values[kind]:
                low = _decoded(value).lower()
                for form in _TEST_FORMS:
                    self.assertNotIn(form, low, value)


class LabelRulesTest(unittest.TestCase):
    def test_rules(self):
        self.assertEqual(asm.label_issue("   "), ("empty", None))
        self.assertEqual(asm.label_issue("# a heading"), ("comment line", None))
        self.assertEqual(asm.label_issue("x" * 4097)[0], "longer than 4,096 characters")
        self.assertEqual(asm.label_issue(";i"), (None, "too short to carry an attack on its own"))
        self.assertEqual(asm.label_issue(";cat {file}")[1],
                         "template with an unfilled {file} placeholder")
        self.assertEqual(asm.label_issue(";id"), (None, None))
        self.assertEqual(asm.label_issue("#;id"), (None, None))  # payload characters: kept


def _write_jsonl_gz(path, rows):
    with cf.JsonlWriter(path, lambda r: None) as w:
        for r in rows:
            w.write(r)


class OverlapTest(unittest.TestCase):
    """main(): copies of attack values and values that a test-set field has (same text or same
    skeleton) are removed; the rest is split by skeleton."""

    def test_removal(self):
        made = {k: asm.generate(k, 40, 7) for k in asm.KINDS}
        cmdi = [v for v, _ in made["cmdi"]]
        log4 = [v for v, _ in made["log4shell"]]
        digits = next(v for v in log4 if re.search(r"\d", v))
        variant = re.sub(r"\d", lambda m: str((int(m.group()) + 1) % 10), digits)
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            attack_values = tmp / "attack-values.jsonl"
            attack_values.write_text(json.dumps({"value": cmdi[0]}) + "\n", encoding="utf-8")
            for i, src in enumerate(co.TEST_SOURCES):
                (tmp / f"{src}-fields-v1").mkdir()
                (tmp / f"{src}-v1").mkdir()
                fields = [{"value": "plain", "label": 0}]
                if i == 0:
                    fields += [{"value": cmdi[1], "label": 1}, {"value": variant, "label": 0}]
                _write_jsonl_gz(tmp / f"{src}-fields-v1" / "fields.jsonl.gz", fields)
                _write_jsonl_gz(tmp / f"{src}-v1" / "requests.jsonl.gz",
                                [{"method": "GET", "request_target": "/", "body": "",
                                  "headers": []}])
            argv = ["attack_samples.py", "--deserialization", "40", "--cmdi", "40",
                    "--log4shell", "40", "--seed", "7"]
            with mock.patch.object(cf, "COMMON_DIR", tmp), \
                    mock.patch.object(asm, "OUT_DIR", tmp / "b4"), \
                    mock.patch.object(asm, "ATTACK_VALUES", attack_values), \
                    mock.patch.object(sys, "argv", argv), mock.patch("builtins.print"):
                asm.main()
            kept = list(cf.read_jsonl(tmp / "b4" / "values.jsonl"))
            removed = list(cf.read_jsonl(tmp / "b4" / "removed-values.jsonl"))
            manifest = json.loads((tmp / "b4" / "manifest.json").read_text(encoding="utf-8"))
        kept_values = {r["value"] for r in kept}
        self.assertNotIn(cmdi[0], kept_values)  # an attack value already
        self.assertNotIn(cmdi[1], kept_values)  # a test field, same text
        self.assertNotIn(digits, kept_values)  # a test field, same skeleton
        self.assertEqual(len(kept) + len(removed), 120)
        c = manifest["counts"]
        self.assertEqual(c["cmdi_removed_already_attack_value"], 1)
        self.assertEqual(c["cmdi_removed_test_overlap_exact"], 1)
        self.assertEqual(c["log4shell_removed_test_overlap_skeleton"], 1)
        for r in kept:
            cf.validate_value(r)
            self.assertEqual(r["meta"]["split"], bts.split_of(bts.skeleton(r["value"])))
            self.assertEqual(r["attack_type"], "other" if r["meta"]["b4_type"] ==
                             "deserialization" else r["meta"]["b4_type"])


class BuildWithB4Test(unittest.TestCase):
    """With the B4 origins removed, the training rows are exactly those of the build without B4
    (B1 included), and the validation and test requests are the same."""

    def test_rows_are_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            fpath, vpath = _fixture(tmp)
            b4_path = tmp / "b4-values.jsonl"
            recs = []
            for kind in asm.KINDS:
                for i, (value, form) in enumerate(asm.generate(kind, 80, 3)):
                    recs.append({"value_id": f"b4-samples:{kind}:{i}", "value": value,
                                 "label": 1, "meta": {"b4_type": kind, "form": form,
                                                      "split": bts.split_of(bts.skeleton(value))}})
            b4_path.write_text("".join(json.dumps(r) + "\n" for r in recs), encoding="utf-8")
            model_dir = tmp / "model"
            small = ["--eval-normal", "5", "--eval-attack", "3", "--eval-swap", "3",
                     "--http-urls", "40", "--header-values", "60"]

            def build(name, *extra):
                argv = ["build_training_set.py", "--name", name, *small, *extra]
                with mock.patch.object(bts, "LEGIT_FIELDS", fpath), \
                        mock.patch.object(bts, "VALUES", vpath), \
                        mock.patch.object(bts, "B4_VALUES", b4_path), \
                        mock.patch.object(mf, "MODEL_DIR", model_dir), \
                        mock.patch.object(sys, "argv", argv), \
                        mock.patch("builtins.print"):
                    bts.main()
                return model_dir / name

            b1 = build("b1")
            b4 = build("b4", "--b4-deser", "30", "--b4-cmdi", "1000", "--b4-log4shell", "20")
            rows_b1 = list(cf.read_jsonl(b1 / "train-fields.jsonl.gz"))
            rows_b4 = list(cf.read_jsonl(b4 / "train-fields.jsonl.gz"))
            self.assertEqual([r for r in rows_b4 if r["origin"] not in B4_ORIGINS], rows_b1)
            self.assertFalse(B4_ORIGINS & {r["origin"] for r in rows_b1})
            self.assertTrue(B1_ORIGINS <= {r["origin"] for r in rows_b1})
            for split in ("val", "test"):
                self.assertEqual(list(cf.read_jsonl(b1 / f"{split}-requests.jsonl.gz")),
                                 list(cf.read_jsonl(b4 / f"{split}-requests.jsonl.gz")))
            self.assertFalse((b1 / "b4-check-requests.jsonl.gz").exists())

            new = [r for r in rows_b4 if r["origin"] in B4_ORIGINS]
            self.assertTrue(all(r["label"] == 1 for r in new))
            train_ids = {r["value_id"] for r in recs if r["meta"]["split"] == "train"}
            self.assertTrue({r["value_id"] for r in new} <= train_ids)
            by_origin = {o: [r for r in new if r["origin"] == o] for o in B4_ORIGINS}
            self.assertEqual({r["attack_type"] for r in by_origin["b4-deser"]}, {"deserialization"})
            self.assertEqual({r["attack_type"] for r in by_origin["b4-cmdi"]}, {"cmdi"})
            # at most the given number of values; each value --copies (2) times
            self.assertLessEqual(len({r["value_id"] for r in by_origin["b4-log4shell"]}), 20)
            self.assertLessEqual(len({r["value_id"] for r in by_origin["b4-deser"]}), 30)
            self.assertEqual(len(by_origin["b4-log4shell"]),
                             2 * len({r["value_id"] for r in by_origin["b4-log4shell"]}))
            self.assertLessEqual({r["location"] for r in by_origin["b4-deser"]},
                                 set(bts.B4_LOCATIONS["deserialization"]))
            self.assertLessEqual({r["location"] for r in by_origin["b4-log4shell"]},
                                 set(bts.LOCATION_WEIGHTS["log4shell"]))
            # a base64 deserialization sample also gives its readable text
            decoded = [r for r in by_origin["b4-deser"]
                       if r["value"] not in {x["value"] for x in recs}]
            self.assertTrue(decoded)
            self.assertTrue(all(any(mf.base64_text(x["value"]) == r["value"] for x in recs
                                    if x["value_id"] == r["value_id"]) for r in decoded))
            # the B4 rows are spread over the file
            pos = [i for i, r in enumerate(rows_b4) if r["origin"] in B4_ORIGINS]
            self.assertLess(pos[0], len(rows_b4) // 4)
            self.assertGreater(pos[-1], 3 * len(rows_b4) // 4)
            # the check set: the val-split values, one request each
            check = list(cf.read_jsonl(b4 / "b4-check-requests.jsonl.gz"))
            val_ids = [r["value_id"] for r in recs if r["meta"]["split"] == "val"]
            self.assertEqual(sorted(r["value_id"] for r in check), sorted(val_ids))
            for r in check:
                v = next(x["value"] for x in recs if x["value_id"] == r["value_id"])
                self.assertTrue(any(f[2] == v or f[2].endswith(v) for f in r["fields"]))
            again = build("b4-again", "--b4-deser", "30", "--b4-cmdi", "1000",
                          "--b4-log4shell", "20")
            self.assertEqual(list(cf.read_jsonl(again / "train-fields.jsonl.gz")), rows_b4)


class CheckSetTest(unittest.TestCase):
    def test_detection_by_type(self):
        best = {"B": np.array([0.5, 2.0, 3.0, -1.0]), "C": np.array([1.5, 2.0, 3.0, -1.0])}
        th = {m: {"B": 1.0, "C": 1.0} for m in ("request", "distinct")}
        groups = {"cmdi": np.array([0, 1]), "log4shell": np.array([2, 3]),
                  "all": np.arange(4)}
        out = css.detection_by_type(best, th, groups)
        self.assertEqual(out["distinct"]["C"], {"cmdi": 1.0, "log4shell": 0.5, "all": 0.75})
        self.assertEqual(out["request"]["B"], {"cmdi": 0.5, "log4shell": 0.5, "all": 0.5})


if __name__ == "__main__":
    unittest.main()
