import io
import json
import tempfile
import unittest
from pathlib import Path

import common_format as cf


def good_request(**over):
    kw = dict(sample_id="src:file:0", source="src", method="GET", request_target="/a?b=1",
              headers=[("Host", "x")], body="", label=0, label_name="normal")
    kw.update(over)
    return cf.make_request(**kw)


class RequestTests(unittest.TestCase):
    def test_key_order_and_defaults(self):
        rec = good_request()
        self.assertEqual(tuple(rec), cf.REQUEST_KEYS)
        self.assertIsNone(rec["group"])
        self.assertEqual(rec["headers"], [["Host", "x"]])
        self.assertEqual(rec["attack_types"], [])

    def test_rejects_bad_records(self):
        with self.assertRaises(cf.FormatError):
            good_request(method="get")
        with self.assertRaises(cf.FormatError):
            good_request(request_target="http://host/a")
        with self.assertRaises(cf.FormatError):
            good_request(request_target="")
        with self.assertRaises(cf.FormatError):
            good_request(label=2)
        with self.assertRaises(cf.FormatError):
            good_request(label=True)
        with self.assertRaises(cf.FormatError):
            good_request(label=1, attack_types=["unknown"])
        with self.assertRaises(cf.FormatError):
            good_request(label=0, attack_types=["sqli"])

    def test_scheme_inside_target_is_allowed(self):
        # Relative targets are kept: in ECML/PKDD a broken target is part of the attack.
        for t in ("/r?u=http://x/", "/a;oref=https://x/b", "*", "..%c0%af../winnt/cmd.exe"):
            self.assertEqual(good_request(request_target=t)["request_target"], t)


class ValueTests(unittest.TestCase):
    def test_attack_and_benign(self):
        a = cf.make_value(value_id="s:f:1", source="s", source_file="f", value="' or 1=1",
                          label=1, attack_type="sqli")
        self.assertEqual(tuple(a), cf.VALUE_KEYS)
        cf.make_value(value_id="s:f:2", source="s", source_file="f", value="hello",
                      label=0, attack_type=None)
        cf.make_value(value_id="s:f:3", source="s", source_file="f", value="?",
                      label=None, attack_type=None)

    def test_rejects(self):
        with self.assertRaises(cf.FormatError):
            cf.make_value(value_id="s:f:1", source="s", source_file="f", value="",
                          label=1, attack_type="sqli")
        with self.assertRaises(cf.FormatError):
            cf.make_value(value_id="s:f:1", source="s", source_file="f", value="x",
                          label=1, attack_type=None)
        with self.assertRaises(cf.FormatError):
            cf.make_value(value_id="s:f:1", source="s", source_file="f", value="x",
                          label=0, attack_type="xss")


class FieldTests(unittest.TestCase):
    def kw(self, **over):
        kw = dict(field_id="s:f:0#0", sample_id="s:f:0", source="s", group=None,
                  location="query", name="id", raw="1", value="1", label=0, request_label=0)
        kw.update(over)
        return kw

    def test_good(self):
        rec = cf.make_field(**self.kw())
        self.assertEqual(tuple(rec), cf.FIELD_KEYS)

    def test_rejects(self):
        for over in (dict(location="nowhere"), dict(value=""), dict(field_id="x:y:z#0"),
                     dict(label=None), dict(label=1)):
            with self.subTest(over=over), self.assertRaises(cf.FormatError):
                cf.make_field(**self.kw(**over))
        cf.make_field(**self.kw(label=None, request_label=1))


class DecodeTests(unittest.TestCase):
    def test_form_decode(self):
        self.assertEqual(cf.form_decode("a+b%2B%27"), ("a b+'", "utf-8"))

    def test_percent_decode_keeps_plus(self):
        self.assertEqual(cf.percent_decode("/a+b%20c"), ("/a+b c", "utf-8"))

    def test_latin1_fallback(self):
        self.assertEqual(cf.form_decode("arca%EDsta"), ("arcaísta", "latin-1"))

    def test_latin1_source_text(self):
        # Text that was read as Latin-1 goes back to its own bytes before decoding.
        self.assertEqual(cf.form_decode("í%ED", encoding="latin-1"), ("íí", "latin-1"))

    def test_double_encoding_keeps_second_layer(self):
        self.assertEqual(cf.form_decode("%2527"), ("%27", "utf-8"))


class JsonArrayTests(unittest.TestCase):
    def test_small_chunks(self):
        items = [{"a": i, "s": "x" * i, "n": [1, 2.5, None]} for i in range(50)] + [7, "z"]
        text = " \n" + json.dumps(items)
        for size in (1, 3, 17, 1000):
            with self.subTest(size=size):
                got = list(cf.iter_json_array(io.StringIO(text), chunk_size=size))
                self.assertEqual(got, items)

    def test_number_at_buffer_end(self):
        got = list(cf.iter_json_array(io.StringIO("[12345, 678]"), chunk_size=3))
        self.assertEqual(got, [12345, 678])

    def test_empty_and_broken(self):
        self.assertEqual(list(cf.iter_json_array(io.StringIO("[]"))), [])
        with self.assertRaises(ValueError):
            list(cf.iter_json_array(io.StringIO('{"a": 1}')))
        with self.assertRaises(ValueError):
            list(cf.iter_json_array(io.StringIO('[{"a": 1}, {"b": ')))


class FileTests(unittest.TestCase):
    def test_writer_round_trip_gz(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "r.jsonl.gz"
            rec = good_request(body="café \ud800")
            with cf.JsonlWriter(path, cf.validate_request) as w:
                w.write(rec)
            self.assertEqual(list(cf.read_jsonl(path)), [rec])

    def test_writer_validates(self):
        with tempfile.TemporaryDirectory() as tmp:
            with cf.JsonlWriter(Path(tmp) / "v.jsonl", cf.validate_value) as w:
                with self.assertRaises(cf.FormatError):
                    w.write({"value_id": "bad"})

    def test_manifest(self):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as tmp_in:
            out = Path(tmp)
            src = Path(tmp_in) / "in.txt"
            src.write_text("abc")
            (out / "values.jsonl").write_text("{}\n")
            m = cf.write_manifest(out, script=Path(cf.__file__), inputs=[src],
                                  counts={"read": 1}, labels={1: 3, None: 1})
            saved = json.loads((out / "manifest.json").read_text())
            self.assertEqual(saved["counts"], {"read": 1})
            self.assertEqual(saved["labels"], {"1": 3, "None": 1})
            self.assertEqual(saved["inputs"][0]["sha256"], cf.sha256_text("abc"))
            self.assertEqual([o["path"] for o in m["outputs"]], ["values.jsonl"])

    def test_gzip_output_is_deterministic_and_has_content_hash(self):
        recs = [{"a": i, "t": "é"} for i in range(50)]
        digests = []
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("one", "two"):
                out = Path(tmp) / name
                out.mkdir()
                with cf.JsonlWriter(out / "x.jsonl.gz", lambda r: None) as w:
                    for r in recs:
                        w.write(r)
                digests.append(cf.sha256_file(out / "x.jsonl.gz"))
                m = cf.write_manifest(out, script=Path(cf.__file__), inputs=[], counts={})
                entry = m["outputs"][0]
                cf._CONTENT_SHA256.clear()  # the fallback (reading the file) must agree
                self.assertEqual(entry["content_sha256"], cf.sha256_gz_content(out / "x.jsonl.gz"))
                self.assertEqual(entry["content_sha256"], cf.sha256_text(
                    "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in recs)))
        self.assertEqual(digests[0], digests[1])



class BodyKindTests(unittest.TestCase):
    def test_kinds(self):
        bk = cf.body_kind
        self.assertEqual(bk(None, ""), "empty")
        self.assertEqual(bk("application/x-www-form-urlencoded; charset=UTF-8", "a=1"), "form")
        self.assertEqual(bk("application/json", '{"a": 1}'), "json")
        self.assertEqual(bk("application/json", "not json"), "raw")
        self.assertEqual(bk("text/plain;charset=UTF-8", '[1, 2]'), "json")
        self.assertEqual(bk(None, "a=1&b=x%20y"), "form")
        self.assertEqual(bk(None, '"just a string"'), "raw")
        self.assertEqual(bk("multipart/form-data; boundary=x", "--x\r\n"), "raw")
        self.assertEqual(bk("application/xml", "<a/>"), "raw")
        self.assertEqual(bk(None, "hello world"), "raw")

    def test_header_value(self):
        self.assertEqual(cf.header_value([["Content-Type", "a"], ["content-type", "b"]],
                                         "CONTENT-TYPE"), "a")
        self.assertIsNone(cf.header_value([], "x"))


class BodyKindSpeedTests(unittest.TestCase):
    def test_long_non_form_body_is_fast(self):
        import time
        body = "&".join(f"k{i}=v{i}x" for i in range(5000)) + " end"
        start = time.perf_counter()
        self.assertEqual(cf.body_kind(None, body), "raw")
        self.assertLess(time.perf_counter() - start, 0.5)

if __name__ == "__main__":
    unittest.main()
