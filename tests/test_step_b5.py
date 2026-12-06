"""Tests for step B5 of docs/improvement-plan.md: the normal values (User-Agents, header
directives, accented text, apostrophes and backslashes), their overlap removal, and the new
training rows (origins b5-ua, b5-headers, b5-text, b5-quote)."""

import json
import re
import sys
import tempfile
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

import build_training_set as bts
import check_overlap as co
import common_format as cf
import header_values as hv
import model_features as mf
import normal_values as nv
from test_step_b1 import _fixture
from test_step_b4 import _write_jsonl_gz

B5_ORIGINS = {"b5-ua", "b5-headers", "b5-text", "b5-quote"}
N = 800
_URL_HOST = re.compile(r"[a-z][a-z0-9+.-]*://([^/:?#\s;)\"',]+)", re.I)
_UNC_HOST = re.compile(r"^\\\\+([^\\]+)")
_IP_AFTER = re.compile(r"(?:://|for=\"?|by=\"?|^)(\d{1,3}(?:\.\d{1,3}){3})(?=[:/\";,)\s]|$)")


def _reserved(host):
    host = host.lower().rstrip(".")
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        return host.rsplit(".", 1)[0] in nv.DOC_NETS
    labels = host.split(".")
    return (host in nv.DOMAINS or labels[-1] in nv.TLDS
            or ".".join(labels[-2:]) in nv.DOMAINS)


class GeneratorTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.values = {k: nv.generate(k, N, 2026) for k in nv.KINDS}

    def test_deterministic_and_distinct(self):
        for kind in nv.KINDS:
            a = self.values[kind]
            self.assertEqual(a, nv.generate(kind, N, 2026))
            self.assertNotEqual(a, nv.generate(kind, N, 2027))
            self.assertEqual(len(a), N)
            self.assertEqual(len({v for v, _, _ in a}), N)
            per = {}
            for v, form, _ in a:
                per[bts.skeleton(v)] = per.get(bts.skeleton(v), 0) + 1
            self.assertLessEqual(max(per.values()), nv.SKELETON_CAP[kind])
            self.assertTrue(all(3 <= len(v.strip()) and len(v) <= nv.MAX_CHARS for v, _, _ in a))

    def test_reads_no_file(self):
        with mock.patch("builtins.open", side_effect=AssertionError("no file reads")):
            for kind in ("ua", "text", "quote"):
                nv.generate(kind, 50, 1)

    def test_no_scanner_agents(self):
        for kind in nv.KINDS:
            for value, _, _ in self.values[kind]:
                self.assertFalse(nv.forbidden(value), value)
        self.assertTrue(nv.forbidden("sqlmap/1.8.3#stable"))
        self.assertTrue(nv.forbidden("Mozilla/5.00 (Nikto/2.1.6)"))

    def test_only_reserved_hosts(self):
        for kind in nv.KINDS:
            for value, _, name in self.values[kind]:
                text = urllib.parse.unquote(value)
                hosts = _URL_HOST.findall(text) + _UNC_HOST.findall(text) + _IP_AFTER.findall(text)
                if name in ("X-Forwarded-Host", "Alt-Used"):  # host-only header values
                    hosts += [h.split(":")[0] for h in re.findall(r"^[\w.-]+\.[a-z]+(?::\d+)?$",
                                                                     text)]
                for h in hosts:
                    self.assertTrue(_reserved(h), (kind, h, value))

    def test_forms(self):
        names = {h for _, _, h in self.values["ua"]}
        self.assertEqual(names, {"User-Agent"})
        headers = {h for _, _, h in self.values["headers"]}
        self.assertTrue({"Pragma", "Cache-Control", "Forwarded", "Sec-CH-UA"} <= headers)
        b1 = {v for v, _ in hv.generate(50000, 2026)}
        self.assertFalse(b1 & {v for v, _, _ in self.values["headers"]})
        for value, form, _ in self.values["text"]:
            what, enc = form.split(":")
            if enc == "utf8":
                self.assertTrue(any(ord(c) > 127 for c in value), value)
            else:
                self.assertTrue(value.isascii() and "%" in value, value)
                raw = urllib.parse.unquote_to_bytes(value.replace("+", " "))
                text = raw.decode("utf-8" if enc == "percent-utf8" else "latin-1")
                self.assertTrue(any(ord(c) > 127 for c in text), value)
        for value, form, _ in self.values["quote"]:
            self.assertTrue("'" in value or "\\" in value, value)
            self.assertEqual(form.split("-")[0] in ("apostrophe", "backslash"), True)
        forms = {f for _, f, _ in self.values["ua"]}
        self.assertTrue({"firefox", "chrome", "ie", "konqueror", "crawler", "wordpress",
                         "android-webview", "ios-safari"} <= forms)


class OverlapTest(unittest.TestCase):
    """main(): values that are attack values and values that a test-set field has (same text or
    same skeleton) are removed; the rest is split by skeleton."""

    def test_removal(self):
        made = {k: nv.generate(k, 30, 7) for k in nv.KINDS}
        ua = [v for v, _, _ in made["ua"]]
        quote = [v for v, _, _ in made["quote"]]
        digits = next(v for v in ua[2:] if re.search(r"\d", v))
        variant = re.sub(r"\d", lambda m: str((int(m.group()) + 1) % 10), digits)
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            attack_values = tmp / "attack-values.jsonl"
            attack_values.write_text(json.dumps({"value": quote[0], "label": 1}) + "\n"
                                     + json.dumps({"value": quote[1], "label": 0}) + "\n",
                                     encoding="utf-8")
            b4_values = tmp / "b4.jsonl"
            b4_values.write_text(json.dumps({"value": ua[0]}) + "\n", encoding="utf-8")
            for i, src in enumerate(co.TEST_SOURCES):
                (tmp / f"{src}-fields-v1").mkdir()
                (tmp / f"{src}-v1").mkdir()
                fields = [{"value": "plain", "label": 0}]
                if i == 0:
                    fields += [{"value": ua[1], "label": 0}, {"value": variant, "label": 1}]
                _write_jsonl_gz(tmp / f"{src}-fields-v1" / "fields.jsonl.gz", fields)
                _write_jsonl_gz(tmp / f"{src}-v1" / "requests.jsonl.gz",
                                [{"method": "GET", "request_target": "/", "body": "",
                                  "headers": []}])
            argv = ["normal_values.py", "--ua", "30", "--headers", "30", "--text", "30",
                    "--quote", "30", "--seed", "7"]
            with mock.patch.object(cf, "COMMON_DIR", tmp), \
                    mock.patch.object(nv, "OUT_DIR", tmp / "b5"), \
                    mock.patch.object(nv, "ATTACK_VALUES", attack_values), \
                    mock.patch.object(nv, "B4_VALUES", b4_values), \
                    mock.patch.object(sys, "argv", argv), mock.patch("builtins.print"):
                nv.main()
            kept = list(cf.read_jsonl(tmp / "b5" / "values.jsonl"))
            removed = list(cf.read_jsonl(tmp / "b5" / "removed-values.jsonl"))
            manifest = json.loads((tmp / "b5" / "manifest.json").read_text(encoding="utf-8"))
        kept_values = {r["value"] for r in kept}
        self.assertNotIn(quote[0], kept_values)  # a label-1 attack value
        self.assertIn(quote[1], kept_values)  # a label-0 value of overlap-v1 is no attack
        self.assertNotIn(ua[0], kept_values)  # a B4 value
        self.assertNotIn(ua[1], kept_values)  # a test field, same text
        self.assertNotIn(digits, kept_values)  # a test field, same skeleton
        self.assertEqual(len(kept) + len(removed), 120)
        c = manifest["counts"]
        self.assertEqual(c["quote_removed_attack_value_exact"], 1)
        self.assertEqual(c["ua_removed_attack_value_exact"], 1)
        self.assertEqual(c["ua_removed_test_overlap_exact"], 1)
        self.assertGreaterEqual(c["ua_removed_test_overlap_skeleton"], 1)
        for r in kept:
            cf.validate_value(r)
            self.assertEqual(r["label"], 0)
            self.assertEqual(r["meta"]["split"], bts.split_of(bts.skeleton(r["value"])))


class BuildWithB5Test(unittest.TestCase):
    """With the B5 origins removed, the training rows are exactly those of the build without B5,
    and the validation and test requests are the same."""

    def test_rows_are_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            fpath, vpath = _fixture(tmp)
            b5_path = tmp / "b5-values.jsonl"
            recs = []
            for kind in nv.KINDS:
                for i, (value, form, name) in enumerate(nv.generate(kind, 60, 3)):
                    meta = {"b5_type": kind, "form": form,
                            "split": bts.split_of(bts.skeleton(value))}
                    if name:
                        meta["header"] = name
                    recs.append({"value_id": f"b5-samples:{kind}:{i}", "value": value,
                                 "label": 0, "attack_type": None, "meta": meta})
            b5_path.write_text("".join(json.dumps(r) + "\n" for r in recs), encoding="utf-8")
            model_dir = tmp / "model"
            small = ["--eval-normal", "5", "--eval-attack", "3", "--eval-swap", "3",
                     "--http-urls", "40", "--header-values", "60"]

            def build(name, *extra):
                argv = ["build_training_set.py", "--name", name, *small, *extra]
                with mock.patch.object(bts, "LEGIT_FIELDS", fpath), \
                        mock.patch.object(bts, "VALUES", vpath), \
                        mock.patch.object(bts, "B5_VALUES", b5_path), \
                        mock.patch.object(mf, "MODEL_DIR", model_dir), \
                        mock.patch.object(sys, "argv", argv), \
                        mock.patch("builtins.print"):
                    bts.main()
                return model_dir / name

            base = build("base")
            b5 = build("b5", "--b5-ua", "1000", "--b5-headers", "1000", "--b5-text", "20",
                       "--b5-quote", "1000")
            rows_base = list(cf.read_jsonl(base / "train-fields.jsonl.gz"))
            rows_b5 = list(cf.read_jsonl(b5 / "train-fields.jsonl.gz"))
            self.assertEqual([r for r in rows_b5 if r["origin"] not in B5_ORIGINS], rows_base)
            for split in ("val", "test"):
                self.assertEqual(list(cf.read_jsonl(base / f"{split}-requests.jsonl.gz")),
                                 list(cf.read_jsonl(b5 / f"{split}-requests.jsonl.gz")))
            self.assertFalse((base / "b5-check-requests.jsonl.gz").exists())

            new = [r for r in rows_b5 if r["origin"] in B5_ORIGINS]
            self.assertTrue(new and all(r["label"] == 0 for r in new))
            train_ids = {r["value_id"] for r in recs if r["meta"]["split"] == "train"}
            self.assertTrue({r["value_id"] for r in new} <= train_ids)
            by_origin = {o: [r for r in new if r["origin"] == o] for o in B5_ORIGINS}
            self.assertEqual({r["location"] for r in by_origin["b5-ua"]}, {"header"})
            self.assertLessEqual(len(by_origin["b5-text"]), 20)
            self.assertLessEqual({r["location"] for r in by_origin["b5-quote"]},
                                 set(bts.B5_LOCATIONS["quote"]))
            # each train-split value once, unless it is already a training field
            self.assertEqual(len(new), len({(r["location"], r["value"]) for r in new}))
            # the check set: the val-split values, one normal request each
            check = list(cf.read_jsonl(b5 / "b5-check-requests.jsonl.gz"))
            val_ids = [r["value_id"] for r in recs if r["meta"]["split"] == "val"]
            self.assertEqual(sorted(r["value_id"] for r in check), sorted(val_ids))
            for r in check:
                self.assertEqual((r["kind"], r["label"]), ("normal", 0))
                v = next(x for x in recs if x["value_id"] == r["value_id"])
                self.assertTrue(any(f[2] == v["value"] for f in r["fields"]))
                if v["meta"].get("header"):
                    self.assertEqual(r["injected"]["name"], v["meta"]["header"])
            again = build("b5-again", "--b5-ua", "1000", "--b5-headers", "1000", "--b5-text",
                          "20", "--b5-quote", "1000")
            self.assertEqual(list(cf.read_jsonl(again / "train-fields.jsonl.gz")), rows_b5)

    def test_v5_training_and_preset(self):
        import seed_runs as sr
        import train_model as tm
        self.assertEqual(tm.VERSIONS["v5"], dict(tm.VERSIONS["v4"], set="training-set-v5",
                                                 name="baseline-v5"))
        self.assertEqual(sr.PRESETS["v5"], dict(sr.PRESETS["v4"], set="training-set-v5",
                                                baseline="baseline-v5"))

    def test_v5_is_v4_with_b5(self):
        v4, v5 = bts.VERSIONS["v4"], bts.VERSIONS["v5"]
        self.assertEqual({k: v for k, v in v5.items() if not k.startswith("b5_")},
                         dict(v4, name="training-set-v5"))
        self.assertEqual({k for k in v5 if k.startswith("b5_")},
                         {key for _, _, key in bts.B5_ORIGINS})


if __name__ == "__main__":
    unittest.main()
