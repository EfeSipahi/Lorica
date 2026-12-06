"""Tests for the deserialization rule (scripts/deser_rules.py). The fixtures are harmless standard
objects (a date, an ordered dict), plain data, the inert B4 samples, random bytes and normal
values. No deserializer runs: the rule and the tests only parse statically."""

import base64
import collections
import datetime
import pickle
import random
import struct
import unittest
import urllib.parse

import attack_samples as asm
import deser_rules as dr


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def java_stream(name: bytes) -> bytes:
    """A minimal object stream: magic, TC_OBJECT, TC_CLASSDESC with a class name, no fields."""
    return (dr.JAVA_MAGIC + b"\x73\x72" + struct.pack(">H", len(name)) + name + bytes(8) +
            b"\x02\x00\x00\x78\x70")


class PickleTest(unittest.TestCase):
    def test_objects_fire_in_every_protocol(self):
        for obj in (datetime.date(2020, 1, 1), collections.OrderedDict(a=1, b=2)):
            for proto in range(pickle.HIGHEST_PROTOCOL + 1):
                raw = pickle.dumps(obj, protocol=proto)
                with self.subTest(obj=type(obj).__name__, proto=proto):
                    hit = dr.match(b64(raw))
                    self.assertIsNotNone(hit)
                    self.assertEqual(hit[0], "pickle")
                    self.assertIn("global+call", hit[1])

    def test_plain_data_does_not_fire(self):
        # (bytes are not plain data in protocols 0-2: they are pickled with a global and a call)
        for obj in ([1, 2, 3], {"a": 1, "b": [True, None]}, 42, "some text", (1.5, "xy")):
            for proto in range(pickle.HIGHEST_PROTOCOL + 1):
                raw = pickle.dumps(obj, protocol=proto)
                with self.subTest(obj=obj, proto=proto):
                    self.assertIsNone(dr.match(b64(raw)))
                    hit = dr.check_bytes(raw)
                    self.assertTrue(hit is None or hit[1] == "no-object")

    def test_other_decodings(self):
        raw = pickle.dumps(datetime.date(2020, 1, 1), protocol=4)
        self.assertEqual(dr.match(raw.hex())[2], "hex")
        self.assertEqual(dr.match("0x" + raw.hex().upper())[2], "hex")
        self.assertEqual(dr.match(urllib.parse.quote(b64(raw), safe=""))[0], "pickle")
        self.assertEqual(dr.match(urllib.parse.quote_from_bytes(raw))[2], "url-bytes")
        text = pickle.dumps(datetime.date(2020, 1, 1), protocol=0).decode("latin-1")
        self.assertEqual(dr.match(text)[2], "raw")
        self.assertEqual(dr.match("session=" + b64(raw) + "; path=/")[0], "pickle")

    def test_truncated_and_malformed(self):
        raw = pickle.dumps(datetime.date(2020, 1, 1), protocol=4)
        for cut in (3, len(raw) // 2, len(raw) - 1):
            obs = dr.scan(b64(raw[:cut]) + "AAAA")
            self.assertTrue(all(o[1] != "alarm" for o in obs))
        self.assertEqual(dr.scan(b64(raw[:len(raw) // 2]))[0][:2], ("pickle", "not-parsed"))
        for junk in (b"\x80\x04\xff\xff\xff\xff\xff", b"\x80\x05", b"\x80\x02c\nos"):
            self.assertIsNone(dr.match(b64(junk + bytes(16))))


class OtherFormatsTest(unittest.TestCase):
    def test_java(self):
        raw = java_stream(b"java.util.Date")
        self.assertEqual(dr.match(b64(raw))[:2], ("java", "object classdesc"))
        self.assertEqual(dr.match(raw.hex())[0], "java")
        string_only = dr.JAVA_MAGIC + b"\x74\x00\x05hello"
        self.assertEqual(dr.check_bytes(string_only)[1], "no-object")
        self.assertIsNone(dr.match(b64(string_only + bytes(12))))
        self.assertEqual(dr.check_bytes(dr.JAVA_MAGIC + b"\x73")[1], "not-parsed")
        self.assertEqual(dr.check_bytes(dr.JAVA_MAGIC + b"\x73\x72\x00\x40ab")[1], "not-parsed")

    def test_php(self):
        self.assertEqual(dr.match('O:8:"stdClass":0:{}')[0], "php")
        self.assertEqual(dr.match('a:1:{i:0;O:8:"stdClass":1:{s:1:"a";i:1;}}')[0], "php")
        self.assertEqual(dr.match(urllib.parse.quote('O:8:"stdClass":0:{}', safe=""))[0], "php")
        self.assertEqual(dr.match(b64(b'O:8:"stdClass":0:{}'))[0], "php")
        self.assertIsNone(dr.match('O:5:"stdClass":0:{}'))   # length does not agree
        self.assertIsNone(dr.match('O:3:"a b":0:{} and more'))  # not a class name
        self.assertIsNone(dr.match('a:2:{i:0;s:1:"x";i:1;i:5;}'))  # an array, no object

    def test_dotnet_and_node(self):
        self.assertEqual(dr.match(b64(dr.DOTNET_HEADER + b"\x0c\x02\x00\x00\x00"))[0], "dotnet")
        self.assertEqual(dr.check_bytes(dr.DOTNET_HEADER[:9] + b"\x02\x00")[1], "not-parsed")
        self.assertEqual(dr.match('{"$type":"System.Collections.Generic.List`1, mscorlib"}')[1],
                         "json $type")
        self.assertIsNone(dr.match('{"$type":"Customer","name":"x"}'))  # no namespace
        self.assertEqual(dr.match('{"a":"_$$ND_FUNC$$_function(){return 1}"}')[0], "node")


class NoAlarmTest(unittest.TestCase):
    def test_random_bytes_and_normal_values(self):
        rng = random.Random(7)
        for _ in range(300):
            raw = rng.randbytes(rng.randint(12, 200))
            self.assertIsNone(dr.match(b64(raw)))
            self.assertIsNone(dr.match(raw.hex()))
        normal = ["GA1.2.1234567890.1700000000", "en-US,en;q=0.9", "/static/js/app.min.js",
                  "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlLXZhbHVlLWhlcmU",
                  "d41d8cd98f00b204e9800998ecf8427e", "Time O: 12, done.",
                  '{"items":[1,2,3],"type":"list"}', "c\nnot a pickle\n.", "",
                  "(note) see\nmore text."]
        for value in normal:
            self.assertIsNone(dr.match(value), value)

    def test_request_scan(self):
        raw = pickle.dumps(datetime.date(2020, 1, 1), protocol=4)
        fields = [["path", None, "/a/b"], ["cookie", "s", b64(raw)], ["query", "q", "x"]]
        alarm, seen = dr.request_scan(fields)
        self.assertEqual(alarm[:3], ("cookie", "s", "pickle"))
        self.assertIn(("pickle", "alarm"), seen)
        self.assertEqual(dr.request_scan([["query", "q", "hello world"]]), (None, set()))


class InertSamplesTest(unittest.TestCase):
    def test_b4_samples(self):
        """The inert B4 samples: the formats with an object structure fire; the pickle samples
        have no call opcode, so they do not fire; the node samples with _$$ND_CC$$_ do not."""
        got = collections.defaultdict(collections.Counter)
        for value, form in asm.generate("deserialization", 300, 2026):
            hit = dr.match(value)
            got[form][hit[0] if hit else None] += 1
        for form in ("java-base64", "java-hex"):
            self.assertEqual(set(got[form]), {"java"}, form)
        for form in ("php-text", "php-base64", "php-encoded"):
            self.assertEqual(set(got[form]), {"php"}, form)
        for form in ("dotnet-binary", "dotnet-json"):
            self.assertEqual(set(got[form]), {"dotnet"}, form)
        for form in ("pickle-0", "pickle-2", "pickle-4"):
            self.assertEqual(set(got[form]), {None}, form)
        self.assertGreater(got["node"]["node"] + got["node-base64"]["node"], 0)


if __name__ == "__main__":
    unittest.main()
