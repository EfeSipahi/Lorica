"""Tests for the flow + HTTP fusion layer."""
from __future__ import annotations

import gzip
import json
from pathlib import Path

import joblib
import numpy as np
import pytest
from sklearn.linear_model import SGDClassifier

from src.fusion.fusion_scorer import FusionScorer, noisy_or
from src.fusion.text_scorer import (
    EFETextScorer,
    _model_entry,
    _settings,
    fit_isotonic,
    read_val_scores,
)

class FakeFlow:
    def score_one(self, record):
        return {
            "attack_probability": 0.4,
            "attack_label": 0,
            "threshold": 0.5,
            "model_version": "fake-flow",
        }


class FakeText:
    def __init__(self, probability: float):
        self.probability = probability

    def score_request(self, request):
        return {
            "text_score": 1.0,
            "text_attack_probability": self.probability,
            "text_label": int(self.probability >= 0.5),
            "text_threshold": 0.8,
            "text_model_version": "fake-text",
        }


def test_noisy_or():
    assert noisy_or(0.0, 0.0) == 0.0
    assert noisy_or(0.4, 0.5) == pytest.approx(0.7)
    assert noisy_or(1.0, 0.0) == 1.0


def test_fusion_event_contract():
    scorer = FusionScorer(FakeFlow(), FakeText(0.5))
    event = scorer.score_event({"flow_id": "f1"}, {"request": "x"})
    assert event["flow_id"] == "f1"
    assert event["flow_attack_probability"] == 0.4
    assert event["text_attack_probability"] == 0.5
    assert event["fused_attack_probability"] == pytest.approx(0.7)
    assert event["fused_label"] == 1
    for key in (
        "flow_label",
        "flow_threshold",
        "flow_model_version",
        "text_label",
        "text_threshold",
        "text_model_version",
    ):
        assert key in event


def test_fusion_without_text_request_falls_back_to_flow():
    scorer = FusionScorer(FakeFlow(), FakeText(0.9))
    event = scorer.score_event({"flow_id": "f2"})
    assert event["text_attack_probability"] == 0.0
    assert event["fused_attack_probability"] == pytest.approx(0.4)
    assert event["fused_label"] == 0


def test_score_flow_requests_takes_max_by_default():
    scorer = FusionScorer(FakeFlow(), FakeText(0.6))
    event = scorer.score_flow_requests(
        {"flow_id": "f3"},
        [{"request": "a"}, {"request": "b"}],
    )
    assert event["text_requests"] == 2
    assert event["text_attack_probability"] == pytest.approx(0.6)
    assert event["fused_attack_probability"] == pytest.approx(0.76)


def test_fit_isotonic_is_monotone():
    calibrator = fit_isotonic([-1.0, 0.0, 1.0, 2.0], [0, 0, 1, 1])
    low = float(calibrator.predict([-1.0])[0])
    high = float(calibrator.predict([2.0])[0])
    assert low <= high
    assert 0.0 <= low <= 1.0
    assert 0.0 <= high <= 1.0


def test_read_val_scores(tmp_path):
    path = tmp_path / "val-scores.jsonl.gz"
    with gzip.open(path, "wt", encoding="utf-8") as handle:
        handle.write(json.dumps({"label": 0, "score_C": 0.1}) + "\n")
        handle.write(json.dumps({"label": 1, "score_C": 2.0}) + "\n")
        handle.write(json.dumps({"label": 0, "score_C": -float("inf")}) + "\n")
    scores, labels = read_val_scores(path, option="C")
    assert scores == [0.1, 2.0]
    assert labels == [0, 1]


def test_bundle_settings_and_seed_selection():
    bundle = {
        "settings": {
            "min_chars": 3,
            "norm_version": 3,
            "feature_version": 2,
            "decode_base64": True,
        },
        "models": [
            {"seed": 2027, "model": "m27", "thresholds": {"C": 2.0}},
            {"seed": 2026, "model": "m26", "thresholds": {"C": 1.0}},
        ],
    }
    settings = _settings(bundle)
    assert settings["min_chars"] == 3
    assert settings["norm_version"] == 3
    assert settings["feature_version"] == 2
    assert settings["decode_base64"] is True
    entry = _model_entry(bundle, 2026)
    assert entry["model"] == "m26"
    assert entry["thresholds"]["C"] == 1.0


def test_missing_efe_model_is_reported(tmp_path):
    with pytest.raises(FileNotFoundError, match="EFE model not found"):
        EFETextScorer(tmp_path / "missing.joblib")


def test_efe_text_scorer_toy_bundle(tmp_path):
    from src.fusion.text_scorer import _efe

    mf, _, _ = _efe()
    pairs = [
        ("query", "hello"),
        ("query", "' OR 1=1--"),
        ("path", "/index.html"),
        ("path", "/../../etc/passwd"),
    ]
    X = mf.transform(pairs, version=3, feature_version=2)
    y = np.array([0, 1, 0, 1])
    model = SGDClassifier(loss="log_loss", random_state=0)
    model.partial_fit(X, y, classes=np.array([0, 1]))

    model_path = tmp_path / "model.joblib"
    joblib.dump(
        {
            "model": model,
            "thresholds": {"A": 0.0, "B": 0.0, "C": 0.0},
            "min_chars": 0,
            "norm_version": 3,
            "feature_version": 2,
            "decode_base64": False,
        },
        model_path,
    )
    val_path = tmp_path / "val-scores.jsonl.gz"
    with gzip.open(val_path, "wt", encoding="utf-8") as handle:
        handle.write(json.dumps({"label": 0, "score_C": 0.0}) + "\n")
        handle.write(json.dumps({"label": 1, "score_C": 1.0}) + "\n")

    scorer = EFETextScorer(
        model_path, header_option="C", seed=None, val_scores_path=val_path
    )
    request = {
        "sample_id": "toy:1",
        "source": "toy",
        "method": "GET",
        "request_target": "/?q=hello",
        "http_version": "1.1",
        "headers": [],
        "body": "",
        "meta": {},
    }
    result = scorer.score_request(request)
    assert result["text_model_version"] == model_path.parent.name
    assert result["text_header_option"] == "C"
    assert result["text_label"] in (0, 1)
    assert result["text_attack_probability"] is not None
    assert 0.0 <= result["text_attack_probability"] <= 1.0

