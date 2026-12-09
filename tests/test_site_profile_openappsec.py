"""Tests of the raw-level attack placement of site_profile_openappsec.py."""

import random
import unittest

import site_profile_openappsec as so


def rec(target="/a/b?x=1&y=2", headers=None, body="", ctype=None):
    h = [["Host", "example.test"]] + (headers or [])
    if ctype:
        h.append(["Content-Type", ctype])
    return {"sample_id": "s:site:0", "group": "site", "method": "GET", "request_target": target,
            "headers": h, "body": body, "meta": {}, "label": 0}


class PlaceRawTest(unittest.TestCase):
    def test_query_replace_is_encoded(self):
        new, info = so.place_raw(rec(), "query", "' or 1=1--", random.Random(1))
        self.assertEqual(info["location"], "query")
        self.assertIn("%27%20or%201%3D1--", new["request_target"])
        self.assertTrue(new["request_target"].startswith("/a/b?"))

    def test_query_added_when_no_query(self):
        new, info = so.place_raw(rec("/a/b"), "body-json", "<script>", random.Random(1))
        self.assertEqual(info.get("mode"), "add")
        self.assertRegex(new["request_target"], r"^/a/b\?\w+=%3Cscript%3E$")

    def test_hard_appends_to_cookie(self):
        r = rec("/a", headers=[["Cookie", "sid=abc; lang=en"]])
        new, info = so.place_raw(r, "query", "<x>", random.Random(3), append=True)
        self.assertEqual(info["location"], "cookie")
        cookie = [h[1] for h in new["headers"] if h[0] == "Cookie"][0]
        self.assertTrue("sid=abc%3Cx%3E" in cookie or "lang=en%3Cx%3E" in cookie)
        self.assertEqual(r["headers"][1][1], "sid=abc; lang=en")  # the input is not changed

    def test_hard_needs_a_parameter(self):
        self.assertEqual(so.place_raw(rec("/a"), "query", "x", random.Random(1), append=True),
                         (None, None))

    def test_header_and_form(self):
        new, info = so.place_raw(rec(), "header", "() { :; }; id", random.Random(2))
        self.assertEqual(info["location"], "header")
        self.assertIn(["" + info["name"], "() { :; }; id"], new["headers"])
        r = rec("/f", body="a=1&b=2", ctype="application/x-www-form-urlencoded")
        new, info = so.place_raw(r, "body-form", "../../etc/passwd", random.Random(2))
        self.assertEqual(info["location"], "body-form")
        self.assertIn("..%2F..%2Fetc%2Fpasswd", new["body"])


if __name__ == "__main__":
    unittest.main()
