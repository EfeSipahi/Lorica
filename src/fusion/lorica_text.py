"""Lorica HTTP text scorers for the fusion evaluation (EFE+YİĞİT+TUNA branch).

EFETextScorer (Yiğit, text_scorer.py) scores a request with baseline-v6 alone. This module adds
the rest of the Lorica HTTP layer on top of it, so that the flow models of Yiğit, the EFE model
and rules, and Tuna's hand-feature model can be evaluated together:

  v6           baseline-v6 alone (the same numbers as EFETextScorer)
  v6-rules     baseline-v6 OR path rule OR deserialization rule (the EFE main system)
  joint-rules  joint model of plan B OR path rule OR deserialization rule. The joint model is the
               mean of the two log-odds of each field: baseline-v6 and Tuna's hand-feature model
               (data/processed/model/tuna-combo-v6, the model of the same seed); the request score
               is the highest field score (option C), with the validation threshold of
               combine "mean_logit" in the tuna-combo-v6 manifest.
  joint        the joint model alone, without the rules (for the Lorica Lab UI)
  tuna         Tuna's hand-feature model alone (the same seed), no rules, with its validation
               threshold in the manifest (the counterpart of v6 alone).

A request where a rule fires gets at least RULE_MARGIN, far above every threshold, so its fixed
alarm fires and the calibration sees it as a sure alarm. The rules and the joint score are the
ones of scripts/combine_scores.py and scripts/tuna_combo.py.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Sequence

import joblib
import numpy as np

from .text_scorer import ROOT, EFETextScorer, _efe

MODES = ("v6", "v6-rules", "joint-rules", "tuna", "joint")
RULE_MARGIN = 1000.0
JOINT_DIR = ROOT / "data" / "processed" / "model" / "tuna-combo-v6"
JOINT_COMBO = "mean_logit"
COMBO = {"joint-rules": JOINT_COMBO, "joint": JOINT_COMBO, "tuna": "cnn"}  # manifest names ("cnn" = Tuna's model)


def rule_hits(field_lists: Sequence[Sequence[Sequence[Any]]]) -> tuple[np.ndarray, np.ndarray]:
    """(path, deser): boolean arrays, as combine_scores.rules."""
    import deser_rules as dr  # type: ignore
    import path_rules as pr  # type: ignore

    path = np.array([pr.request_match(f) is not None for f in field_lists], dtype=bool)
    deser = np.array([dr.request_scan(f)[0] is not None for f in field_lists], dtype=bool)
    return path, deser


class LoricaTextScorer(EFETextScorer):
    """EFETextScorer with the EFE rules and the joint model (see the module text)."""

    def __init__(self, model_path, *, mode: str = "v6", joint_dir: str | Path = JOINT_DIR, **kw):
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}, not {mode!r}")
        super().__init__(model_path, **kw)
        self.mode = mode
        self.rules = mode.endswith("-rules")
        # A copy with the mode in it, so that a margin cache of one mode never serves another.
        self.settings = dict(self.settings, mode=mode)
        self.rule_counts = {"requests": 0, "path": 0, "deser": 0, "either": 0}
        self.boost = None
        if mode in COMBO:
            joint_dir = Path(joint_dir)
            manifest = json.loads((joint_dir / "manifest.json").read_text(encoding="utf-8"))
            thresholds = manifest["thresholds"][str(self.seed)]
            # The v6 part of the joint model must be this v6 model: same threshold.
            if abs(float(thresholds["v4"]) - float(self.thresholds[self.header_option])) > 1e-9:
                raise ValueError("the v6 model is not the v6 part of the joint model")
            bundle = joblib.load(joint_dir / "models.joblib")
            by_seed = {int(entry["seed"]): entry["model"] for entry in bundle["models"]}
            if self.seed not in by_seed:
                raise ValueError(f"seed {self.seed} is not in {joint_dir}")
            self.boost = by_seed[self.seed]
            self.threshold = float(thresholds[COMBO[mode]])
            self.joint_dir = joint_dir

    def batch_margins(self, field_lists: Sequence[Sequence[Sequence[Any]]]) -> np.ndarray:
        """Request scores of some requests (field lists of [location, name, value])."""
        _, tm, _ = _efe()
        s = self.settings
        if self.boost is None:
            best, _, _ = tm.score_requests(
                self.model, self._transform(), field_lists, s["min_chars"],
                decode_base64=s["decode_base64"], version=s["norm_version"])
        else:
            import hand_features_tuna as hf  # type: ignore

            table = tm.FieldTable(field_lists, s["min_chars"], s["decode_base64"],
                                  s["norm_version"])
            field = np.empty(0)
            if len(table.pairs):
                field = self.boost.decision_function(hf.matrix(table.pairs))
                if self.mode.startswith("joint"):
                    s6 = self.model.decision_function(self._transform()(table.pairs))
                    field = (s6 + field) / 2
            best, _ = table.request_scores(field)
        scores = np.asarray(best[self.header_option], dtype=np.float64)
        if self.rules:
            path, deser = rule_hits(field_lists)
            either = path | deser
            self.rule_counts["requests"] += len(field_lists)
            self.rule_counts["path"] += int(path.sum())
            self.rule_counts["deser"] += int(deser.sum())
            self.rule_counts["either"] += int(either.sum())
            scores = np.where(either, np.maximum(scores, RULE_MARGIN), scores)
        return scores

    def metadata(self) -> dict[str, Any]:
        out = super().metadata()
        out["mode"] = self.mode
        if self.boost is not None:
            out["joint_model"] = str(self.joint_dir.relative_to(ROOT))
            out["joint_combo"] = COMBO[self.mode]
            out["threshold"] = self.threshold
        return out
