"""Fuse a flow attack probability with an EFE text attack probability."""
from __future__ import annotations

from typing import Any

import numpy as np


def noisy_or(p_flow: float, p_text: float) -> float:
    """Independent-evidence fusion: 1 - (1 - p_flow)(1 - p_text)."""
    return float(1.0 - (1.0 - float(p_flow)) * (1.0 - float(p_text)))


class FusionScorer:
    """Score one completed flow and one HTTP request together."""

    def __init__(
        self,
        flow_scorer: Any,
        text_scorer: Any,
        *,
        rule: str = "noisy_or",
        threshold: float | None = None,
    ):
        if rule != "noisy_or":
            raise ValueError(f"Unsupported fusion rule: {rule}")
        self.flow_scorer = flow_scorer
        self.text_scorer = text_scorer
        self.rule = rule
        self.threshold = 0.5 if threshold is None else float(threshold)

    def score_event(
        self,
        flow_record: dict[str, Any],
        request_record: dict[str, Any] | None = None,
        *,
        flow_id: str | None = None,
        timestamp: str | None = None,
    ) -> dict[str, Any]:
        flow = self.flow_scorer.score_one(flow_record)
        if request_record is None:
            text = {
                "text_score": None,
                "text_attack_probability": 0.0,
                "text_label": 0,
                "text_threshold": None,
                "text_model_version": None,
            }
        else:
            text = self.text_scorer.score_request(request_record)

        p_text = text.get("text_attack_probability")
        p_text = 0.0 if p_text is None else float(p_text)
        p_flow = float(flow["attack_probability"])
        p_fused = noisy_or(p_flow, p_text)
        return {
            "flow_id": flow_id if flow_id is not None else flow_record.get("flow_id"),
            "timestamp": (
                timestamp if timestamp is not None else flow_record.get("timestamp")
            ),
            "flow_attack_probability": p_flow,
            "flow_label": int(flow["attack_label"]),
            "flow_threshold": float(flow["threshold"]),
            "flow_model_version": flow["model_version"],
            "text_score": text.get("text_score"),
            "text_attack_probability": p_text,
            "text_label": int(text.get("text_label", 0)),
            "text_threshold": text.get("text_threshold"),
            "text_model_version": text.get("text_model_version"),
            "fused_attack_probability": p_fused,
            "fused_label": int(p_fused >= self.threshold),
        }

    def score_flow_requests(
        self,
        flow_record: dict[str, Any],
        request_records: list[dict[str, Any]],
        *,
        flow_id: str | None = None,
        timestamp: str | None = None,
        aggregate: str = "max",
    ) -> dict[str, Any]:
        """Score a completed flow and all HTTP requests seen inside it.

        The text score of a flow is the maximum (default) or mean request
        probability.  A flow may contain many requests; max is the detection
        default.
        """
        if not request_records:
            return self.score_event(
                flow_record, None, flow_id=flow_id, timestamp=timestamp
            )
        results = [self.text_scorer.score_request(request) for request in request_records]
        probabilities = [
            float(result["text_attack_probability"] or 0.0) for result in results
        ]
        p_text = (
            float(np.max(probabilities)) if aggregate == "max" else float(np.mean(probabilities))
        )
        best_index = int(np.argmax(probabilities))
        text = dict(results[best_index])
        text["text_attack_probability"] = p_text

        flow = self.flow_scorer.score_one(flow_record)
        p_flow = float(flow["attack_probability"])
        p_fused = noisy_or(p_flow, p_text)
        return {
            "flow_id": flow_id if flow_id is not None else flow_record.get("flow_id"),
            "timestamp": (
                timestamp if timestamp is not None else flow_record.get("timestamp")
            ),
            "flow_attack_probability": p_flow,
            "flow_label": int(flow["attack_label"]),
            "flow_threshold": float(flow["threshold"]),
            "flow_model_version": flow["model_version"],
            "text_score": text.get("text_score"),
            "text_attack_probability": p_text,
            "text_label": int(text.get("text_label", 0)),
            "text_threshold": text.get("text_threshold"),
            "text_model_version": text.get("text_model_version"),
            "text_requests": len(request_records),
            "fused_attack_probability": p_fused,
            "fused_label": int(p_fused >= self.threshold),
        }
