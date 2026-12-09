"""Tests for the pure parts of the open-appsec comparison (no network, no docker)."""

import gzip
import json
import tempfile
import unittest
from pathlib import Path

import numpy as np

import compare_openappsec as co


def record(**kw):
    rec = {"method": "GET", "request_target": "/a?b=1", "headers": [["Host", "example.org"]],
           "body": "", "meta": {}}
    rec.update(kw)
    return rec


def event(sid, conf, score=500, name="Web Request", itype="SQL Injection",
          time="2026-12-04T10:00:00.000"):
    return json.dumps({"eventTime": time, "eventName": name, "eventData": {
        "httpSourceId": str(sid), "eventConfidence": conf, "waapFinalScore": score,
        "waapIncidentType": itype, "learnedIndicators": ""}})


class BuildRequestTest(unittest.TestCase):
    def test_request_line_id_and_framing(self):
        raw, changes = co.build_request(record(headers=[
            ["Host", "example.org"], ["Content-Length", "999"], ["Connection", "keep-alive"],
            ["User-Agent", "x"]], method="POST", body="a=1"), 1000007)
        head, body = raw.split(b"\r\n\r\n", 1)
        lines = head.split(b"\r\n")
        self.assertEqual(lines[0], b"POST /a?b=1 HTTP/1.1")
        self.assertIn(b"Content-Length: 3", lines)
        self.assertNotIn(b"Content-Length: 999", lines)
        self.assertNotIn(b"Connection: keep-alive", lines)
        self.assertIn(b"X-Lorica-Id: 1000007", lines)
        self.assertIn(b"Connection: close", lines)
        self.assertEqual(body, b"a=1")
        self.assertEqual(changes, [])

    def test_host_added_and_second_host_dropped(self):
        raw, changes = co.build_request(record(headers=[]), 1)
        self.assertIn(b"\r\nHost: lorica.test\r\n", raw)
        self.assertEqual(changes, ["host_added"])
        raw, changes = co.build_request(record(headers=[["Host", "a"], ["host", "b"]]), 1)
        self.assertNotIn(b"host: b", raw)
        self.assertEqual(changes, ["dropped_second_host"])

    def test_target_escaping_keeps_visible_ascii(self):
        raw, changes = co.build_request(record(request_target="/a b?q=<x>&r=é"), 1)
        self.assertTrue(raw.startswith(b"GET /a%20b?q=<x>&r=%C3%A9 HTTP/1.1\r\n"))
        self.assertEqual(changes, ["target_escaped"])

    def test_latin1_record_gives_back_the_bytes(self):
        raw, _ = co.build_request(record(method="POST", body="café",
                                         meta={"encoding": "latin-1"}), 1)
        self.assertTrue(raw.endswith(b"\r\n\r\ncaf\xe9"))
        self.assertIn(b"Content-Length: 4", raw)

    def test_header_control_chars_and_bad_names(self):
        raw, changes = co.build_request(record(headers=[
            ["Host", "h"], ["X-A", "1\r\nInjected: 2"], ["Bad Name", "v"],
            ["Expect", "100-continue"]]), 1)
        self.assertIn(b"X-A: 1  Injected: 2", raw)
        self.assertNotIn(b"Bad Name", raw)
        self.assertNotIn(b"Expect", raw)
        self.assertEqual(changes, ["header_control_chars", "dropped_bad_header_name",
                                   "dropped_expect"])

    def test_host_port_out_of_range_and_kept_headers(self):
        raw, changes = co.build_request(record(headers=[
            ["Host", "www.myht.net:66896"], ["TE", "x<script>"], ["Expect", "abc"]]), 1)
        self.assertIn(b"Host: www.myht.net\r\n", raw)
        self.assertIn(b"TE: x<script>", raw)   # can hold a payload, NGINX accepts it
        self.assertIn(b"Expect: abc", raw)     # only "100-continue" is dropped
        self.assertEqual(changes, ["host_port_out_of_range"])
        raw, changes = co.build_request(record(headers=[["Host", "a.org:8080"]]), 1)
        self.assertIn(b"Host: a.org:8080", raw)
        self.assertEqual(changes, [])

    def test_get_without_body_has_no_content_length(self):
        raw, _ = co.build_request(record(), 1)
        self.assertNotIn(b"Content-Length", raw)

    def test_parse_status(self):
        self.assertEqual(co.parse_status(b"HTTP/1.1 200 OK\r\n"), 200)
        self.assertIsNone(co.parse_status(b""))


class EventsTest(unittest.TestCase):
    def test_keeps_highest_confidence_and_filters(self):
        lines = ["Uncompressing...", event(5, "Medium", 300), event(5, "Very High", 900),
                 event(5, "High", 950), event(6, "Low"), event(7, "High"),
                 event(8, "High", name="Policy Loaded"), "{not json", event("abc", "High")]
        got, names = co.parse_events(lines, wanted_ids={5, 6, 8})
        self.assertEqual(sorted(got), [5, 6])
        self.assertEqual(got[5]["eventConfidence"], "Very High")
        self.assertEqual(got[5]["events"], 3)
        self.assertEqual(names["Web Request"], 6)

    def test_events_before_the_replay_are_ignored(self):
        lines = [event(5, "High", time="2026-12-04T09:59:59.999"),
                 event(6, "High", time="2026-12-04T10:00:00.000")]
        got, _ = co.parse_events(lines, since="2026-12-04T10:00:00.000")
        self.assertEqual(sorted(got), [6])

    def test_conf_rank(self):
        self.assertEqual(co.conf_rank(None), 0)
        self.assertEqual(co.conf_rank("Low"), 1)
        self.assertEqual(co.conf_rank("Very High"), 4)
        self.assertEqual(co.conf_rank("Strange"), 1)


class LogFilesTest(unittest.TestCase):
    def write_logs(self, d):
        name = "cp-nano-http-transaction-handler.log"
        with gzip.open(d / f"{name}1.0.gz", "wt") as fh:
            fh.write(event(1, "High", time="2026-12-04T10:00:01.000") + "\n")
        (d / f"{name}1").write_text(event(2, "Medium", time="2026-12-04T10:05:00.000") + "\n")
        (d / f"{name}2").write_text(event(3, "High", time="2026-12-04T10:02:00.000") + "\n")
        (d / f"{name}1.dbg").write_text("debug, not an event\n")

    def test_reads_rotated_gz_parts(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            self.write_logs(d)
            events, info = co.collect_events(d, {1, 2, 3}, "2026-12-04T10:00:00.000")
            self.assertEqual(sorted(events), [1, 2, 3])
            self.assertEqual(len(info["handler_log_files"]), 3)

    def test_coverage_uses_the_latest_instance_start(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            self.write_logs(d)
            # instance 1 starts at 10:00:01, instance 2 at 10:02:00
            self.assertEqual(co.oldest_event_time(d), "2026-12-04T10:02:00.000")
            _, info = co.collect_events(d, {1}, "2026-12-04T10:01:00.000")
            self.assertFalse(info["logs_cover_replay"])
            _, info = co.collect_events(d, {1}, "2026-12-04T10:03:00.000")
            self.assertTrue(info["logs_cover_replay"])

    def test_coverage_skips_a_blank_first_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            self.write_logs(d)
            name = "cp-nano-http-transaction-handler.log"
            (d / f"{name}2").write_text("\n" + event(3, "High", time="2026-12-04T10:02:00.000") + "\n")
            self.assertEqual(co.oldest_event_time(d), "2026-12-04T10:02:00.000")


class SamplingTest(unittest.TestCase):
    def test_sample_is_fixed_and_sorted(self):
        ids = [f"s:{i}" for i in range(1000)]
        a = co.sample_ids(ids, 50, "seed")
        self.assertEqual(a, co.sample_ids(list(reversed(ids)), 50, "seed"))
        self.assertEqual(a, sorted(a))
        self.assertEqual(len(set(a)), 50)
        self.assertNotEqual(a, co.sample_ids(ids, 50, "other"))
        self.assertEqual(co.sample_ids(ids[:10], 50, "seed"), sorted(ids[:10]))

    def test_modsec_logs_filter(self):
        keep = co.keep_for_sample
        self.assertTrue(keep("modsec-logs", {"label": 1, "meta": {}}))
        self.assertFalse(keep("modsec-logs", {"label": 1, "meta": {"body_not_logged": True}}))
        self.assertTrue(keep("srbh-2020", {"label": 0, "meta": {"xwad_mislabeled": True}}))


class MetricsTest(unittest.TestCase):
    def test_threshold_for_count(self):
        s = [0.1, 0.5, 0.9, 0.3]
        self.assertEqual(co.threshold_for_count(s, 0), 0.9)
        self.assertEqual(co.threshold_for_count(s, 1), 0.5)
        self.assertEqual(sum(np.asarray(s) > co.threshold_for_count(s, 2)), 2)
        self.assertEqual(co.threshold_for_count(s, 4), -np.inf)

    def rows(self):
        # 4 normal (one flagged Medium by open-appsec), 4 attacks.
        spec = [(0, 0, 0.1), (0, 2, 0.2), (0, 0, 0.3), (0, 0, 0.9),
                (1, 4, 0.95), (1, 3, 0.5), (1, 0, 0.8), (1, 1, 0.05)]
        return [{"label": lab, "attack_types": ["sqli"] if lab else [], "oas_rank": rk,
                 "oas_type": "SQL Injection" if rk else None, "score_B": s, "score_C": s}
                for lab, rk, s in spec]

    def test_levels_and_matched_detection(self):
        res = co.evaluate(self.rows(), {"B": 0.85, "C": 0.85})
        oas = res["openappsec"]
        self.assertEqual(oas["Low"], {"detection": 0.75, "false_alarms": 0.25,
                                      "false_alarm_count": 1})
        self.assertEqual(oas["High"]["detection"], 0.5)
        self.assertEqual(oas["High"]["false_alarms"], 0.0)
        ours = res["ours"]["B"]
        self.assertEqual(ours["detection"], 0.25)       # only 0.95 > 0.85
        self.assertEqual(ours["false_alarms"], 0.25)    # 0.9 > 0.85
        # One false alarm allowed (open-appsec Low): threshold 0.3 -> 0.95, 0.5, 0.8 found.
        self.assertEqual(ours["detection_at_openappsec_false_alarms"]["Low"], 0.75)
        # No false alarm allowed (High): threshold 0.9 -> only 0.95.
        self.assertEqual(ours["detection_at_openappsec_false_alarms"]["High"], 0.25)
        overlap = res["overlap_B_vs_openappsec_High"]["same_false_alarms"]
        self.assertEqual(overlap, {"both": 1, "only_openappsec": 1, "only_ours": 0,
                                   "neither": 2, "either": 0.5})
        self.assertEqual(res["per_attack_type"]["sqli"]["openappsec_any"], 0.75)
        self.assertEqual(res["openappsec_incident_types"]["false_alarms"], {"SQL Injection": 1})

    def test_model_or_rule(self):
        rows = self.rows()
        self.assertNotIn("C_or_rule", co.evaluate(rows, {"B": 0.85, "C": 0.85})["ours"])
        for r, hit in zip(rows, (None, "dotenv", None, None, None, None, "vcs", None)):
            r["rule"] = hit or ""
        res = co.evaluate(rows, {"B": 0.85, "C": 0.85})
        # model: attack 0.95 only; rule: one normal and one attack (0.8)
        self.assertEqual(res["ours"]["C_or_rule"], {"detection": 0.5, "false_alarms": 0.5,
                                                    "rule_detection": 0.25,
                                                    "rule_false_alarms": 0.25})
        self.assertEqual(res["per_attack_type"]["sqli"]["ours_C_or_rule_validation"], 0.5)

    def test_attacks_only_set(self):
        rows = [r for r in self.rows() if r["label"] == 1]
        res = co.evaluate(rows, {"B": 0.85, "C": 0.85})
        self.assertIsNone(res["openappsec"]["Low"]["false_alarms"])
        self.assertNotIn("roc_auc", res["ours"]["B"])
        self.assertEqual(list(res["overlap_B_vs_openappsec_High"]), ["validation_threshold"])

    def test_evaluate_all_leaves_out_undelivered_and_adds_xwad(self):
        replay = [
            {"lorica_id": 1, "sample_id": "a", "source": "srbh-2020", "label": 0, "xwad": True,
             "attack_types": [], "status": 200, "error": None, "changes": []},
            {"lorica_id": 2, "sample_id": "b", "source": "srbh-2020", "label": 1, "xwad": False,
             "attack_types": ["sqli"], "status": 200, "error": None, "changes": []},
            {"lorica_id": 3, "sample_id": "c", "source": "srbh-2020", "label": 0, "xwad": False,
             "attack_types": [], "status": 200, "error": None, "changes": []},
            {"lorica_id": 4, "sample_id": "d", "source": "srbh-2020", "label": 1, "xwad": False,
             "attack_types": ["sqli"], "status": 400, "error": None,
             "changes": ["target_escaped"]},
        ]
        events = {1: {"eventConfidence": "High", "waapIncidentType": "XSS"}}
        scores = {k: {"B": v, "C": v} for k, v in zip("abcd", (0.9, 0.8, 0.1, 0.7))}
        res = co.evaluate_all(replay, events, scores, {"B": 0.5, "C": 0.5})["srbh-2020"]
        self.assertEqual((res["sent"], res["delivered"]), (4, 3))
        self.assertEqual(res["not_delivered"], {"400": 1})
        self.assertEqual(res["changes"], {"target_escaped": 1})
        self.assertEqual(res["original"]["requests"], {"normal": 2, "attack": 1})
        self.assertEqual(res["x-wad"]["requests"], {"normal": 1, "attack": 2})
        self.assertEqual(res["x-wad"]["openappsec"]["High"]["detection"], 0.5)
        self.assertIn("x-wad", res["x-wad"]["per_attack_type"])


class RuleResultsTest(unittest.TestCase):
    def test_rule_or_model_at_validation_and_matched_false_alarms(self):
        labels = np.array([0, 0, 0, 0, 1, 1, 1, 1], dtype=np.int8)
        scores = np.array([0.1, 0.5, 0.9, 0.2, 0.95, 0.3, 0.8, 0.1])
        rule = np.array([False, False, False, True, False, True, False, False])
        res = co.rule_results(rule, scores, 0.85, labels, {"High": 1, "Very High": 0, "Low": 2})
        self.assertEqual(res["detection"], 0.5)        # 0.95 and the rule
        self.assertEqual(res["false_alarms"], 0.5)     # 0.9 and the rule
        self.assertEqual(res["rule_detection"], 0.25)
        at = res["detection_at_openappsec_false_alarms"]
        self.assertIsNone(at["Very High"])             # the rule alone has 1 false alarm
        self.assertEqual(at["High"], 0.5)              # threshold above all normal scores
        self.assertEqual(at["Low"], 0.75)              # one more normal alarm allowed: 0.9

    def test_evaluate_without_deser_has_no_new_keys(self):
        rows = [{"label": lab, "attack_types": [], "oas_rank": 0, "oas_type": None,
                 "score_B": sc, "score_C": sc, "rule": None}
                for lab, sc in ((0, 0.1), (0, 0.2), (1, 0.9), (1, 0.3))]
        res = co.evaluate(rows, {"B": 0.5, "C": 0.5})
        self.assertNotIn("C_or_deser", res["ours"])
        rows = [dict(r, deser=(i == 3)) for i, r in enumerate(rows)]
        res = co.evaluate(rows, {"B": 0.5, "C": 0.5})
        self.assertEqual(res["ours"]["C_or_deser"]["detection"], 1.0)
        self.assertEqual(res["per_attack_type"]["(none)"]["deser_rule"], 0.5)


if __name__ == "__main__":
    unittest.main()
