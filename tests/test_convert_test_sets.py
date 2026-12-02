import tempfile
import unittest
from pathlib import Path

import convert_test_sets as ts
from split_fields import Splitter

import common_format as cf


class ReduceTargetTests(unittest.TestCase):
    def test_absolute_and_relative(self):
        self.assertEqual(ts.reduce_target("http://localhost:8080/a/b.jsp?x=1"),
                         ("/a/b.jsp?x=1", "http://localhost:8080/a/b.jsp?x=1"))
        self.assertEqual(ts.reduce_target("http://h"), ("/", "http://h"))
        self.assertEqual(ts.reduce_target("/p?u=http://x/"), ("/p?u=http://x/", None))
        # ECML/PKDD: a broken relative target is part of the attack and stays as it is.
        self.assertEqual(ts.reduce_target("..%c0%af../cmd.exe"), ("..%c0%af../cmd.exe", None))


class EcmlTests(unittest.TestCase):
    def test_query_interval_gives_the_overlapping_parameter(self):
        self.assertEqual(ts.ecml_attack_fields(["query:5-7"], "a=1&b=%27x", "", []),
                         [{"location": "query", "name": "b"}])

    def test_interval_without_positions_means_the_whole_part(self):
        # A whole part with one field gives that field; with several fields, no spec (null).
        self.assertEqual(ts.ecml_attack_fields(["uri", "query"], "a=1", "", []),
                         [{"location": "path"}, {"location": "query", "name": "a"}])
        self.assertEqual(ts.ecml_attack_fields(["uri", "query"], "a=1&b=2", "", []),
                         [{"location": "path"}])

    def test_cookie_and_other_headers(self):
        headers = [("Cookie", "aa=1; bbbbbbbbbbbbb=<!--#exec-->; c=3"), ("User-Agent", "x")]
        self.assertEqual(ts.ecml_attack_fields(["headers:Cookie:20-30"], "", "", headers),
                         [{"location": "cookie", "name": "bbbbbbbbbbbbb"}])
        self.assertEqual(ts.ecml_attack_fields(["headers:User-Agent:1-1"], "", "", headers),
                         [{"location": "header", "name": "User-Agent"}])

    def test_body_without_form_shape(self):
        self.assertEqual(ts.ecml_attack_fields(["body:1-3"], "", "<x/>", []),
                         [{"location": "body-raw"}])


class CrsTests(unittest.TestCase):
    def msg(self, target, tag="attack-sqli", rule="942100"):
        return (f'Message: Warning. Pattern match "x" at {target}. [file "f"] [id "{rule}"] '
                f'[tag "{tag}"]')

    def test_args_and_empty_name(self):
        specs, _ = ts.crs_attack_fields([self.msg("ARGS:id"), self.msg("ARGS:")])
        self.assertEqual(specs, [{"location": ["query", "body-form", "body-json"], "name": "id"},
                                 {"location": ["query", "body-form", "body-json"], "name": ""}])

    def test_targets_that_cover_several_fields_give_no_spec(self):
        msgs = [self.msg("REQUEST_URI"), self.msg("REQUEST_HEADERS:Cookie")]
        specs, skipped = ts.crs_attack_fields(msgs, "", "/a?x=1&y=2")
        self.assertEqual(specs, [])
        self.assertEqual(sum(skipped.values()), 2)
        specs, _ = ts.crs_attack_fields([self.msg("REQUEST_URI")], "", "/a/../../etc")
        self.assertEqual(specs, [{"location": "path"}])
        body = '{"d": [{"v": "1"}, {"v": "x"}]}'  # d.d.v is both d[0].v and d[1].v
        specs, _ = ts.crs_attack_fields([self.msg("ARGS:d.d.v")], body)
        self.assertNotIn("body-json", [s["location"] for s in specs])

    def test_messages_without_injection_tag_are_ignored(self):
        specs, _ = ts.crs_attack_fields([self.msg("REQUEST_HEADERS:Host", "attack-protocol")])
        self.assertEqual(specs, [])

    def test_json_names_use_modsecurity_array_naming(self):
        body = '{"data": [{"filter": [{"value": "x", "n": null}]}], "a": {"b": 1}}'
        self.assertEqual(dict(ts.modsec_json_names(body)),
                         {"data.data.filter.filter.value": ["data[0].filter[0].value"],
                          "a.b": ["a.b"]})
        specs, _ = ts.crs_attack_fields([self.msg("ARGS:data.data.filter.filter.value")], body)
        self.assertIn({"location": "body-json", "name": "data[0].filter[0].value"}, specs)

    def test_split_finds_the_crs_field(self):
        specs, _ = ts.crs_attack_fields([self.msg("ARGS:id"), self.msg("REQUEST_FILENAME")])
        req = cf.make_request(sample_id="t:f:0", source="t", method="GET",
                              request_target="/x?id=1%27&p=2", headers=[], body="", label=1,
                              label_name="x", attack_types=["sqli"],
                              meta={"attack_fields": specs})
        self.assertEqual([(r["location"], r["label"]) for r in Splitter().split(req)],
                         [("path", 1), ("query", 1), ("query", None)])

    def test_rule_930130_is_other(self):
        self.assertEqual(ts.crs_types([self.msg("REQUEST_FILENAME", "attack-lfi", "930130")]),
                         ["other"])
        self.assertEqual(ts.crs_types([self.msg("REQUEST_FILENAME", "attack-lfi", "930110")]),
                         ["path-traversal"])

    def test_boundaries_with_letter_prefix(self):
        log = (b"--ab12cd34-A--\n[x]\n--ab12cd34-B--\nGET / HTTP/1.1\nHost: a\n\n"
               b"--ab12cd34-Z--\n\n--Aab12cd34-A--\n[y]\n--Aab12cd34-B--\nGET /2 HTTP/1.1\n\n"
               b"--Aab12cd34-Z--\n")
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "modsec_audit.anon.log"
            p.write_bytes(log)
            trs = list(ts._modsec_transactions(p))
        self.assertEqual(len(trs), 2)
        self.assertEqual(trs[1]["B"][0], b"GET /2 HTTP/1.1")


if __name__ == "__main__":
    unittest.main()
