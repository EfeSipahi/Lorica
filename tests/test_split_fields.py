import unittest

import common_format as cf
from split_fields import Splitter


def request(target="/", headers=(), body="", label=0, meta=None, **kw):
    return cf.make_request(sample_id="t:f:0", source="t", method="POST" if body else "GET",
                           request_target=target, headers=list(headers), body=body, label=label,
                           label_name="x", attack_types=["sqli"] if label else [], meta=meta, **kw)


def simple(records):
    return [(r["location"], r["name"], r["value"]) for r in records]


class SplitTests(unittest.TestCase):
    def test_document_example(self):
        recs = Splitter().split(request("/wp-login.php?redirect_to=%2Fwp-admin%2F&id=1&name=efe"))
        self.assertEqual(simple(recs), [
            ("path", None, "/wp-login.php"),
            ("query", "redirect_to", "/wp-admin/"),
            ("query", "id", "1"),
            ("query", "name", "efe"),
        ])
        self.assertEqual(recs[1]["raw"], "%2Fwp-admin%2F")
        self.assertEqual(recs[1]["field_id"], "t:f:0#1")
        for r in recs:
            cf.validate_field(r)

    def test_path_is_one_field_and_plus_stays(self):
        recs = Splitter().split(request("/a/../../etc/passwd+x%20y"))
        self.assertEqual(simple(recs), [("path", None, "/a/../../etc/passwd+x y")])

    def test_empty_values_and_part_without_equals(self):
        s = Splitter()
        recs = s.split(request("/p?a=&b=2&&<script>"))
        self.assertEqual(simple(recs), [("path", None, "/p"), ("query", "b", "2"),
                                        ("query", None, "<script>")])
        self.assertEqual(s.skipped_empty["query"], 1)

    def test_form_body(self):
        recs = Splitter().split(request(
            "/login", headers=[("Content-Type", "application/x-www-form-urlencoded")],
            body="log=admin%27+OR+%271%27%3D%271&pwd=test"))
        self.assertIn(("body-form", "log", "admin' OR '1'='1"), simple(recs))
        self.assertIn(("body-form", "pwd", "test"), simple(recs))

    def test_json_body(self):
        recs = Splitter().split(request(
            "/api", headers=[("Content-Type", "application/json")],
            body='{"user": {"name": "efe", "tags": ["a", 7]}, "ok": true, "x": null, "e": ""}'))
        body = [x for x in simple(recs) if x[0] == "body-json"]
        self.assertEqual(body, [("body-json", "user.name", "efe"),
                                ("body-json", "user.tags[0]", "a"),
                                ("body-json", "user.tags[1]", "7"),
                                ("body-json", "ok", "true")])

    def test_raw_body(self):
        recs = Splitter().split(request("/x", headers=[("Content-Type", "application/xml")],
                                        body="<a>1</a>"))
        self.assertIn(("body-raw", None, "<a>1</a>"), simple(recs))

    def test_headers_cookie_and_referer(self):
        recs = Splitter().split(request("/", headers=[
            ("Host", "site.com"),
            ("Cookie", "sid=abc; theme=dark%20blue; flag"),
            ("Referer", "https://shop.example.com/search?q=shoes&page=2&sort=price"),
            ("User-Agent", "Mozilla/5.0"),
        ]))
        self.assertEqual(simple(recs)[1:], [
            ("header", "Host", "site.com"),
            ("cookie", "sid", "abc"),
            ("cookie", "theme", "dark blue"),
            ("cookie", None, "flag"),
            ("referer-host", None, "shop.example.com"),
            ("referer-path", None, "/search"),
            ("referer-query", "q", "shoes"),
            ("referer-query", "page", "2"),
            ("referer-query", "sort", "price"),
            ("header", "User-Agent", "Mozilla/5.0"),
        ])

    def test_referer_not_url(self):
        recs = Splitter().split(request("/", headers=[("Referer", "' OR 1=1--")]))
        self.assertEqual(simple(recs)[1:], [("referer", None, "' OR 1=1--")])

    def test_referer_bad_url_falls_back(self):
        recs = Splitter().split(request("/", headers=[("referer", "http://[broken/x")]))
        self.assertEqual(simple(recs)[1:], [("referer", None, "http://[broken/x")])

    def test_two_referers(self):
        recs = Splitter().split(request("/", headers=[("Referer", "http://a/"), ("Referer", "x")]))
        self.assertEqual([r["location"] for r in recs][1:],
                         ["referer-host", "referer-path", "referer"])

    def test_url_in_parameter_stays_one_field(self):
        recs = Splitter().split(request("/r?u=https%3A%2F%2Fsite.com%2F%3Fa%3D1%26b%3D2"))
        self.assertEqual(simple(recs)[1:], [("query", "u", "https://site.com/?a=1&b=2")])


class LabelTests(unittest.TestCase):
    def test_normal_request_fields_are_zero(self):
        recs = Splitter().split(request("/?a=1"))
        self.assertEqual({r["label"] for r in recs}, {0})

    def test_attack_without_position_is_null(self):
        recs = Splitter().split(request("/?a=1", label=1))
        self.assertEqual({r["label"] for r in recs}, {None})

    def test_attack_fields(self):
        s = Splitter()
        recs = s.split(request("/?a=1&b=%27+or+1%3D1", label=1,
                               meta={"attack_fields": [{"location": "query", "name": "b"}]}))
        self.assertEqual([r["label"] for r in recs], [None, None, 1])
        recs = s.split(request("/", headers=[("user-agent", "x")], label=1,
                               meta={"attack_fields": [{"location": "header",
                                                        "name": "User-Agent"}]}))
        self.assertEqual([r["label"] for r in recs], [None, 1])
        recs = s.split(request("/?a=1&b=2", label=1,
                               meta={"attack_fields": [{"contains": "zzz"}]}))
        self.assertEqual(s.stats["requests_attack_fields_not_found"], 1)

    def test_spec_matching_several_fields_gives_null(self):
        # CRS says only "ARGS:id": it does not show which of the two id fields is the attack.
        s = Splitter()
        recs = s.split(request("/?id=91&id=..%2Fetc%2Fpasswd&x=1", label=1,
                               meta={"attack_fields": [{"location": "query", "name": "id"},
                                                       {"location": "query", "name": "x"}]}))
        self.assertEqual([r["label"] for r in recs], [None, None, None, 1])
        self.assertEqual(s.stats["attack_field_specs_matching_several_fields"], 1)


class EncodingTests(unittest.TestCase):
    def test_latin1_request(self):
        recs = Splitter().split(request("/a?n=arca%EDsta&m=í", meta={"encoding": "latin-1"}))
        self.assertEqual(simple(recs)[1:], [("query", "n", "arcaísta"), ("query", "m", "í")])
        self.assertEqual(recs[1]["meta"], {"encoding": "latin-1"})

    def test_invalid_utf8_percent_bytes(self):
        recs = Splitter().split(request("/?n=%FF"))
        self.assertEqual(recs[1]["value"], "ÿ")
        self.assertEqual(recs[1]["meta"], {"encoding": "latin-1"})


if __name__ == "__main__":
    unittest.main()
