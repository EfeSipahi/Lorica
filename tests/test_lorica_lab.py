"""Tests of ui/lab_core.py (the logic of the Lorica Lab UI)."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ui"))
import lab_core as lc  # noqa: E402

NEEDS_V6 = pytest.mark.skipif(not lc.V6_PATH.exists(), reason="baseline-v6 model is missing")


def test_parse_raw_and_back():
    rec = lc.parse_raw("POST /a?b=1 HTTP/1.1\nHost: x.example.com\nCookie: c=d\n\nu=1&p=2")
    assert rec["method"] == "POST" and rec["request_target"] == "/a?b=1"
    assert rec["headers"] == [["Host", "x.example.com"], ["Cookie", "c=d"]]
    assert rec["body"] == "u=1&p=2"
    assert lc.parse_raw(lc.to_raw(rec))["headers"] == rec["headers"]


@pytest.mark.parametrize("text", ["", "GET\n", "GET / HTTP/1.1\nno colon here\n"])
def test_parse_raw_errors(text):
    with pytest.raises(ValueError):
        lc.parse_raw(text)


def test_md_table_and_percent():
    rows = lc.md_table(lc.ROOT / "docs" / "final-results.md", "## 2.")
    assert rows[0][0] == "Set" and len(rows) > 5
    assert lc.first_percent("%92,7 / %0,47") == 92.7
    assert lc.first_percent("98.8% / 1.85%") == 98.8


@NEEDS_V6
def test_examples_and_explanation():
    sc = {"v6": lc.load_scorers()["v6"]}
    want = {"normal": False, "admin": True, "sqli": True, "xss": True, "traversal": True,
            "cmdi": True, "log4shell": True, "env": True, "deser": True}
    for key, alarm in want.items():
        a = lc.analyze(lc.parse_raw(lc.EXAMPLES[lc.EXAMPLE_KEYS[key]]), sc)
        assert a.main_alarm == alarm, key
    a = lc.analyze(lc.parse_raw(lc.EXAMPLES[lc.EXAMPLE_KEYS["env"]]), sc)
    assert a.path_rule is not None
    a = lc.analyze(lc.parse_raw(lc.EXAMPLES[lc.EXAMPLE_KEYS["deser"]]), sc)
    assert a.deser_rule is not None and not a.model_alarm("v6")
    ex = lc.explain("query", "1' OR '1'='1' -- ", sc["v6"])
    assert ex is not None
    assert ex.ngram_part + ex.other_part + ex.intercept == pytest.approx(ex.score, abs=1e-4)
    assert ex.grams[0][2] > 0
