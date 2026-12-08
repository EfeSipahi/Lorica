"""Tests for step B6 of docs/improvement-plan.md: normalization 3 (line breaks kept), the B6
attack values (CRLF, SQL with words, out-of-band commands, template injection) and the new
training rows (origins b6-crlf, b6-sqli, b6-cmd, b6-ssti)."""

import json
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import attack_samples as asm
import b6_samples as b6
import build_training_set as bts
import common_format as cf
import model_features as mf
import seed_runs as sr
import train_model as tm
from test_step_b1 import _fixture

B6_ORIGINS = {"b6-crlf", "b6-sqli", "b6-cmd", "b6-ssti"}
N = 400
_HOST = re.compile(r"(?:https?://|\s|\$IFS\$9|\$\{IFS\}|`|\(|'|\"|^)([a-z0-9-]+(?:\.[a-z0-9-]+)+)",
                   re.I)


def _reserved(host):
    host = host.lower().rstrip(".")
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        return host.rsplit(".", 1)[0] in asm.DOC_NETS
    labels = host.split(".")
    return labels[-1] in asm.RESERVED_TLDS or ".".join(labels[-2:]) in asm.RESERVED_DOMAINS


class NormalizationTest(unittest.TestCase):
    def test_version_3_keeps_line_breaks(self):
        self.assertEqual(mf.normalize("a%0d%0aSet-Cookie: x=1", 3), "a\nset-cookie: x=1")
        self.assertEqual(mf.normalize("a \r\n\t b", 3), "a\nb")
        self.assertEqual(mf.normalize("a \t b", 3), "a b")
        self.assertEqual(mf.normalize("a+b", 3), "a b")

    def test_versions_1_and_2_do_not_change(self):
        self.assertEqual(mf.normalize("a%0d%0aSet-Cookie: x=1", 2), "a set-cookie: x=1")
        self.assertEqual(mf.normalize("a+b\nc", 1), "a+b c")

    def test_line_break_changes_the_features(self):
        a = mf.transform([("query", "x\ny")], 3, 2)
        b = mf.transform([("query", "x y")], 3, 2)
        self.assertGreater((a != b).nnz, 0)
        same = mf.transform([("query", "x\ny")], 2, 2) != mf.transform([("query", "x y")], 2, 2)
        self.assertEqual(same.nnz, 0)


class GeneratorTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.values = {k: b6.generate(k, N, 2026) for k in b6.KINDS}

    def test_deterministic_and_distinct(self):
        for kind in b6.KINDS:
            a = self.values[kind]
            self.assertEqual(a, b6.generate(kind, N, 2026))
            self.assertNotEqual(a, b6.generate(kind, N, 2027))
            self.assertEqual(len(a), N)
            self.assertEqual(len({bts.skeleton(v) for v, _ in a}), N)

    def test_reads_no_file(self):
        with mock.patch("builtins.open", side_effect=AssertionError("no file reads")):
            for kind in b6.KINDS:
                b6.generate(kind, 30, 1)

    def test_crlf_has_a_line_break(self):
        for v, _ in self.values["crlf"]:
            self.assertIn("\n", mf.normalize(v, 3), v)

    def test_only_reserved_hosts(self):
        files = ("txt", "png", "pdf", "log")
        for kind in ("crlf", "cmd-oob"):
            for v, form in self.values[kind]:
                if "encoded" in form:
                    continue
                for h in _HOST.findall(v):
                    if h.rsplit(".", 1)[-1].lower() in files:
                        continue
                    if re.search(r"[a-z]", h.split(".")[-1], re.I) or h.count(".") == 3:
                        self.assertTrue(_reserved(h), (kind, v, h))

    def test_only_harmless_tools(self):
        for v, form in self.values["cmd-oob"]:
            if "encoded" in form:
                continue
            self.assertTrue(re.search(r"wget|curl|nslookup|dig|ping", v), v)
            self.assertIsNone(re.search(r"\b(rm|bash|sh|nc|python|perl|chmod)\b", v), v)

    def test_forms(self):
        forms = {k: {f.split("+")[0] for _, f in self.values[k]} for k in b6.KINDS}
        self.assertEqual(forms["crlf"], {"header", "log", "response"})
        self.assertEqual(forms["sqli-word"], {"word-tautology", "probe", "union-repeat"})
        self.assertEqual(forms["cmd-oob"], {"backticks", "substitution", "separator"})
        self.assertEqual(forms["ssti"], {"arithmetic", "jinja", "engine"})


class BuildWithB6Test(unittest.TestCase):
    """With the B6 origins removed, the training rows are exactly those of the build without B6,
    and the validation and test requests are the same."""

    def test_rows_are_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            fpath, vpath = _fixture(tmp)
            b6_path = tmp / "b6-values.jsonl"
            recs = []
            for kind in b6.KINDS:
                for i, (value, form) in enumerate(b6.generate(kind, 60, 3)):
                    recs.append({"value_id": f"b6-samples:{kind}:{i}", "value": value,
                                 "label": 1, "attack_type": b6.ATTACK_TYPE[kind],
                                 "meta": {"b6_type": kind, "form": form,
                                          "split": bts.split_of(bts.skeleton(value))}})
            b6_path.write_text("".join(json.dumps(r) + "\n" for r in recs), encoding="utf-8")
            model_dir = tmp / "model"
            small = ["--eval-normal", "5", "--eval-attack", "3", "--eval-swap", "3",
                     "--http-urls", "40", "--header-values", "60"]

            def build(name, *extra):
                argv = ["build_training_set.py", "--name", name, *small, *extra]
                with mock.patch.object(bts, "LEGIT_FIELDS", fpath), \
                        mock.patch.object(bts, "VALUES", vpath), \
                        mock.patch.object(bts, "B6_VALUES", b6_path), \
                        mock.patch.object(mf, "MODEL_DIR", model_dir), \
                        mock.patch.object(sys, "argv", argv), \
                        mock.patch("builtins.print"):
                    bts.main()
                return model_dir / name

            base = build("base")
            new_set = build("b6", "--b6-crlf", "1000", "--b6-sqli", "1000", "--b6-cmd", "1000",
                            "--b6-ssti", "10")
            rows_base = list(cf.read_jsonl(base / "train-fields.jsonl.gz"))
            rows_b6 = list(cf.read_jsonl(new_set / "train-fields.jsonl.gz"))
            self.assertEqual([r for r in rows_b6 if r["origin"] not in B6_ORIGINS], rows_base)
            for split in ("val", "test"):
                self.assertEqual(list(cf.read_jsonl(base / f"{split}-requests.jsonl.gz")),
                                 list(cf.read_jsonl(new_set / f"{split}-requests.jsonl.gz")))
            self.assertFalse((base / "b6-check-requests.jsonl.gz").exists())
            new = [r for r in rows_b6 if r["origin"] in B6_ORIGINS]
            self.assertTrue(new and all(r["label"] == 1 for r in new))
            train_ids = {r["value_id"] for r in recs if r["meta"]["split"] == "train"}
            self.assertTrue({r["value_id"] for r in new} <= train_ids)
            ssti_ids = {r["value_id"] for r in new if r["origin"] == "b6-ssti"}
            self.assertLessEqual(len(ssti_ids), 10)
            check = list(cf.read_jsonl(new_set / "b6-check-requests.jsonl.gz"))
            val_ids = [r["value_id"] for r in recs if r["meta"]["split"] == "val"]
            self.assertEqual(sorted(r["value_id"] for r in check), sorted(val_ids))
            self.assertTrue(all(r["kind"] == "attack" and r["label"] == 1 for r in check))


class PresetTest(unittest.TestCase):
    def test_v6_presets(self):
        self.assertEqual(bts.VERSIONS["v6"]["name"], "training-set-v6")
        self.assertEqual({k: v for k, v in bts.VERSIONS["v6"].items()
                          if not k.startswith("b6_") and k != "name"},
                         {k: v for k, v in bts.VERSIONS["v5"].items() if k != "name"})
        self.assertEqual(tm.VERSIONS["v6"]["norm_version"], 3)
        self.assertEqual(sr.PRESETS["v6"]["norm_version"], 3)
        self.assertEqual(sr.PRESETS["v6"]["set"], "training-set-v6")
        self.assertEqual({k: v for k, v in sr.PRESETS["v6"].items()
                          if k not in ("set", "norm_version", "baseline")},
                         {k: v for k, v in sr.PRESETS["v5"].items()
                          if k not in ("set", "norm_version", "baseline")})


if __name__ == "__main__":
    unittest.main()
