"""Tests of src/fusion/lorica_text.py (the Lorica text modes of the fusion evaluation)."""
from __future__ import annotations

import json

import numpy as np
import pytest

from src.fusion.lorica_text import JOINT_DIR, RULE_MARGIN, LoricaTextScorer
from src.fusion.text_scorer import ROOT, EFETextScorer

V6 = ROOT / "data" / "processed" / "model" / "baseline-v6" / "model.joblib"
NEEDS_V6 = pytest.mark.skipif(not V6.exists(), reason="baseline-v6 model is missing")
NEEDS_JOINT = pytest.mark.skipif(not (JOINT_DIR / "models.joblib").exists(),
                                 reason="tuna-combo-v6 models.joblib is missing")

REQUESTS = [
    [["path", None, "/index.php"], ["query", "id", "42"]],
    [["path", None, "/search"], ["query", "q", "1' OR '1'='1' --"]],
    [["path", None, "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"]],
    [["path", None, "/products/list"], ["query", "page", "2"], ["header", "user-agent", "Mozilla/5.0"]],
]


@NEEDS_V6
def test_v6_mode_equals_efe_scorer():
    base = EFETextScorer(V6)
    lorica = LoricaTextScorer(V6, mode="v6")
    got = lorica.batch_margins(REQUESTS)
    want = [base.score_fields(r)["text_score"] for r in REQUESTS]
    assert np.allclose(got, want)
    assert lorica.threshold == base.threshold


@NEEDS_V6
def test_rules_raise_only_rule_requests():
    plain = LoricaTextScorer(V6, mode="v6").batch_margins(REQUESTS)
    ruled = LoricaTextScorer(V6, mode="v6-rules")
    got = ruled.batch_margins(REQUESTS)
    assert got[2] >= RULE_MARGIN  # phpunit path rule
    keep = [0, 1, 3]
    assert np.allclose(got[keep], plain[keep])
    assert ruled.rule_counts["path"] == 1


@NEEDS_V6
@NEEDS_JOINT
def test_joint_mode_threshold_and_scores():
    joint = LoricaTextScorer(V6, mode="joint-rules")
    manifest = json.loads((JOINT_DIR / "manifest.json").read_text(encoding="utf-8"))
    assert joint.threshold == pytest.approx(manifest["thresholds"]["2026"]["mean_logit"])
    got = joint.batch_margins(REQUESTS)
    assert np.all(np.isfinite(got))
    assert got[2] >= RULE_MARGIN
    assert got[1] > got[0]  # the SQL injection scores above the plain request


def test_unknown_mode():
    with pytest.raises(ValueError):
        LoricaTextScorer(V6, mode="cnn")


@NEEDS_V6
@NEEDS_JOINT
def test_tuna_mode_has_no_rules():
    tuna = LoricaTextScorer(V6, mode="tuna")
    manifest = json.loads((JOINT_DIR / "manifest.json").read_text(encoding="utf-8"))
    assert tuna.threshold == pytest.approx(manifest["thresholds"]["2026"]["cnn"])
    got = tuna.batch_margins(REQUESTS)
    assert np.all(np.isfinite(got)) and np.all(got < RULE_MARGIN)
    assert tuna.rule_counts["requests"] == 0


@NEEDS_V6
@NEEDS_JOINT
def test_joint_mode_is_joint_rules_without_rules():
    alone = LoricaTextScorer(V6, mode="joint").batch_margins(REQUESTS)
    ruled = LoricaTextScorer(V6, mode="joint-rules").batch_margins(REQUESTS)
    keep = [0, 1, 3]
    assert np.allclose(alone[keep], ruled[keep])
    assert alone[2] < RULE_MARGIN <= ruled[2]
