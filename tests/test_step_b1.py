"""Tests for step B1 of docs/improvement-plan.md: http:// URL variants and standard header values
as new normal training fields (origins url-http and header-std)."""

import base64
import json
import random
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import build_training_set as bts
import common_format as cf
import header_values as hv
import model_features as mf

B1_ORIGINS = {"url-http", "header-std"}


class InsertRowsTest(unittest.TestCase):
    def test_old_order_stays(self):
        rows = list(range(1000))
        new = [f"n{i}" for i in range(300)]
        out = bts.insert_rows(rows, new, random.Random(5))
        self.assertEqual(len(out), 1300)
        self.assertEqual([x for x in out if isinstance(x, int)], rows)
        self.assertEqual([x for x in out if isinstance(x, str)], new)
        self.assertNotEqual(out[:300], new)  # not all at the start
        self.assertNotEqual(out[-300:], new)  # not all at the end

    def test_empty(self):
        self.assertEqual(bts.insert_rows([1, 2], [], random.Random(1)), [1, 2])
        self.assertEqual(bts.insert_rows([], ["a"], random.Random(1)), ["a"])


class HttpVariantTest(unittest.TestCase):
    def test_url_parts(self):
        self.assertEqual(bts.url_parts("https://www.example.com/a/b?x=1#top"),
                         ("www.example.com", "/a/b", "?x=1"))
        self.assertEqual(bts.url_parts("//cdn.example.org"), ("cdn.example.org", "", ""))
        self.assertIsNone(bts.url_parts("/relative/path"))

    def test_variants(self):
        rng = random.Random(3)
        urls = ["https://www.example.com/shop/item?id=4", "https://example.org",
                "https://192.0.2.7/admin/", "https://cdn.example.net/a.js"]
        out = [bts.http_variant(rng, u, ["/p/q", "/r"], ["?a=1"]) for u in urls * 200]
        self.assertTrue(all(v.startswith(("http://", "http%3A%2F%2F")) for v in out))
        plain = [v for v in out if v.startswith("http://")]
        self.assertTrue(any(v.startswith("http://www.example.org") for v in plain))
        self.assertTrue(any(v.startswith("http://example.com") for v in plain))
        self.assertFalse(any("www.192" in v for v in out))  # no www. before an IP address
        self.assertFalse(any("www.cdn." in v for v in out))  # nor before a subdomain
        self.assertTrue(any("?" in v for v in plain))
        self.assertTrue(any(v.endswith("/p/q") for v in plain))
        again = [bts.http_variant(random.Random(3), u, ["/p/q", "/r"], ["?a=1"]) for u in urls]
        self.assertEqual(again, [bts.http_variant(random.Random(3), u, ["/p/q", "/r"], ["?a=1"])
                                 for u in urls])

    def test_bare_domain(self):
        self.assertTrue(bts.bare_domain("example.com"))
        self.assertTrue(bts.bare_domain("example.co.uk:8080"))
        self.assertFalse(bts.bare_domain("shop.example.com"))
        self.assertFalse(bts.bare_domain("192.0.2.7"))

    def test_not_a_url(self):
        self.assertIsNone(bts.http_variant(random.Random(1), "hello", [], []))


class HeaderValuesTest(unittest.TestCase):
    def test_fixed_and_distinct(self):
        a = hv.generate(3000, 2026)
        self.assertEqual(a, hv.generate(3000, 2026))
        self.assertNotEqual(a, hv.generate(3000, 2027))
        values = [v for v, _ in a]
        self.assertEqual(len(values), 3000)
        self.assertEqual(len(set(values)), 3000)
        self.assertTrue(all(c >= 1 for _, c in a))
        self.assertTrue(all(len(v.strip()) >= 3 for v in values))

    def test_standard_forms(self):
        values = {v for v, _ in hv.generate(5000, 2026)}
        self.assertIn('$Version="1"', values)  # RFC 2965 Cookie2
        self.assertIn("100-continue", values)
        self.assertTrue(any(v.startswith('W/"') for v in values))  # weak ETag
        self.assertTrue(any(v.endswith(" GMT") for v in values))  # HTTP-date
        self.assertTrue(any(";q=0." in v for v in values))  # q-values
        self.assertTrue(any(v.startswith("bytes=") for v in values))
        self.assertTrue(any(v.startswith("Digest username=") for v in values))
        basic = [v for v in values if v.startswith("Basic ")]
        self.assertTrue(basic)
        self.assertIn(b":", base64.b64decode(basic[0][6:]))

    def test_reads_no_file(self):
        with mock.patch("builtins.open", side_effect=AssertionError("no file reads")):
            hv.generate(500, 1)


def _fixture(folder: Path):
    """A small fields file (60 sites) and attack-values file in the input formats."""
    fields = []
    for k in range(60):
        site = f"site-{k}.example"
        for j in range(6):
            sid = f"{site}#{j}"
            b64 = base64.b64encode(f"readable text number {k} {j}".encode()).decode()
            for loc, name, value in (
                    ("path", None, f"/shop/item{j}/page{k}"),
                    ("query", "id", str(j * 7 + k)),
                    ("query", "next", f"https://{site}/back/{j}?r={k}"),
                    ("cookie", "sess", f"abc{k}x{j}yz"),
                    ("cookie", "data", b64),
                    ("header", "User-Agent", f"Mozilla/5.0 test {k}"),
                    ("header", "Accept", "text/html"),
                    ("referer-host", None, site),
                    ("referer-path", None, f"/from/{j}")):
                fields.append({"sample_id": sid, "group": site, "location": loc, "name": name,
                               "value": value})
    values = []
    for i in range(80):
        word = "".join(chr(97 + (i // 26 ** p) % 26) for p in range(3))  # distinct skeletons
        kind, text = (("sqli", f"' or {word}=1-- {word}") if i % 2 else
                      ("xss", f"<script>alert('{word}')</script>"))
        values.append({"value_id": f"v{i}", "value": text, "label": 1, "attack_type": kind,
                       "meta": {}})
    for i in range(5):
        values.append({"value_id": f"b{i}", "value": f"plain words {i}", "label": 0,
                       "attack_type": None, "meta": {}})
    fpath, vpath = folder / "fields.jsonl", folder / "attack-values.jsonl"
    fpath.write_text("".join(json.dumps(r) + "\n" for r in fields), encoding="utf-8")
    vpath.write_text("".join(json.dumps(r) + "\n" for r in values), encoding="utf-8")
    return fpath, vpath


class BuildWithoutB1Test(unittest.TestCase):
    """With the two B1 origins removed, the training rows are exactly those of the build without
    B1, in the same order, and the validation and test requests are the same."""

    def test_rows_are_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            fpath, vpath = _fixture(tmp)
            model_dir = tmp / "model"
            small = ["--eval-normal", "5", "--eval-attack", "3", "--eval-swap", "3"]

            def build(name, *extra):
                argv = ["build_training_set.py", "--name", name, *small, *extra]
                with mock.patch.object(bts, "LEGIT_FIELDS", fpath), \
                        mock.patch.object(bts, "VALUES", vpath), \
                        mock.patch.object(mf, "MODEL_DIR", model_dir), \
                        mock.patch.object(sys, "argv", argv), \
                        mock.patch("builtins.print"):
                    bts.main()
                return model_dir / name

            plain = build("plain")
            b1 = build("b1", "--http-urls", "40", "--header-values", "60")
            rows_plain = list(cf.read_jsonl(plain / "train-fields.jsonl.gz"))
            rows_b1 = list(cf.read_jsonl(b1 / "train-fields.jsonl.gz"))
            self.assertEqual({r["origin"] for r in rows_plain} & B1_ORIGINS, set())
            new = [r for r in rows_b1 if r["origin"] in B1_ORIGINS]
            self.assertEqual([r for r in rows_b1 if r["origin"] not in B1_ORIGINS], rows_plain)
            self.assertEqual(sum(r["origin"] == "url-http" for r in new), 40)
            self.assertEqual(sum(r["origin"] == "header-std" for r in new), 60)
            self.assertTrue(all(r["label"] == 0 for r in new))
            self.assertTrue(all(r["location"] == "header" for r in new
                                if r["origin"] == "header-std"))
            self.assertTrue(all(r["value"].startswith(("http://", "http%3A"))
                                for r in new if r["origin"] == "url-http"))
            # the new rows are spread over the file, not at one end
            pos = [i for i, r in enumerate(rows_b1) if r["origin"] in B1_ORIGINS]
            self.assertLess(pos[0], len(rows_b1) // 4)
            self.assertGreater(pos[-1], 3 * len(rows_b1) // 4)
            # no (location, value) is in the file two times because of B1
            pairs = [(r["location"], r["value"]) for r in rows_plain if r["origin"] == "openappsec"]
            self.assertFalse(set(pairs) & {(r["location"], r["value"]) for r in new})
            for split in ("val", "test"):
                self.assertEqual(list(cf.read_jsonl(plain / f"{split}-requests.jsonl.gz")),
                                 list(cf.read_jsonl(b1 / f"{split}-requests.jsonl.gz")))


if __name__ == "__main__":
    unittest.main()
