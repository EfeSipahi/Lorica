"""Adapter for the EFE HTTP value model.

The EFE branch scores fields of the form ``(location, name, value)``.  A request
score is the highest field score for a header option (C by default), and the
validation threshold is a margin, not a probability.  This module loads an EFE
bundle, scores a request, and calibrates the request margin to a probability.
"""
from __future__ import annotations

import gzip
import json
import sys
from pathlib import Path
from typing import Any, Iterable, Sequence

import joblib
import numpy as np
from sklearn.isotonic import IsotonicRegression

ROOT = Path(__file__).resolve().parents[2]
EFE_SCRIPTS = ROOT / "scripts"
if str(EFE_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(EFE_SCRIPTS))


def _efe():
    """Import the EFE helper modules after scripts/ is on sys.path."""
    import model_features as mf  # type: ignore
    import train_model as tm  # type: ignore
    from split_fields import Splitter  # type: ignore

    return mf, tm, Splitter


def _settings(bundle: dict[str, Any]) -> dict[str, Any]:
    """Scoring settings for both a single-model bundle and a seed bundle."""
    settings = bundle.get("settings") or {}
    return {
        "min_chars": int(settings.get("min_chars", bundle.get("min_chars", 0))),
        "norm_version": int(settings.get("norm_version", bundle.get("norm_version", 1))),
        "feature_version": int(
            settings.get("feature_version", bundle.get("feature_version", 1))
        ),
        "decode_base64": bool(
            settings.get("decode_base64", bundle.get("decode_base64", False))
        ),
        "drop_features": settings.get("drop_features"),
    }


def _model_entry(bundle: dict[str, Any], seed: int | None) -> dict[str, Any]:
    """Return the selected model entry from a single or seed bundle."""
    if "models" in bundle:
        entries = bundle["models"]
        if not entries:
            raise ValueError("EFE seed bundle has no models")
        if seed is not None:
            for entry in entries:
                if int(entry["seed"]) == int(seed):
                    return entry
            raise ValueError(f"Seed {seed} is not in the EFE bundle")
        return entries[0]
    return {
        "seed": seed,
        "model": bundle["model"],
        "thresholds": bundle["thresholds"],
    }


def fit_isotonic(
    scores: Sequence[float],
    labels: Sequence[int],
) -> IsotonicRegression:
    """Fit the request-margin to probability calibration."""
    x = np.asarray(scores, dtype=np.float64)
    y = np.asarray(labels, dtype=np.float64)
    finite = np.isfinite(x)
    x, y = x[finite], y[finite]
    if len(x) == 0 or len(np.unique(y)) < 2:
        raise ValueError("Need finite scores from both classes to fit calibration")
    calibrator = IsotonicRegression(out_of_bounds="clip", y_min=0.0, y_max=1.0)
    calibrator.fit(x, y)
    return calibrator


def read_val_scores(
    path: str | Path,
    *,
    option: str = "C",
) -> tuple[list[float], list[int]]:
    """Read ``val-scores.jsonl.gz`` and return (score, label) pairs."""
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"Validation score file not found: {path}")
    scores: list[float] = []
    labels: list[int] = []
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            record = json.loads(line)
            label = record.get("label")
            score = record.get(f"score_{option}")
            if label in (0, 1) and score is not None:
                value = float(score)
                if np.isfinite(value):
                    scores.append(value)
                    labels.append(int(label))
    return scores, labels


class EFETextScorer:
    """Score an HTTP request with an EFE bundle.

    ``model_path`` is either ``data/processed/model/baseline-v6/model.joblib`` or
    a seed bundle such as ``data/processed/model/seeds-v6/models.joblib``.
    """

    def __init__(
        self,
        model_path: str | Path,
        *,
        header_option: str = "C",
        seed: int | None = 2026,
        val_scores_path: str | Path | None = None,
        calibrator_path: str | Path | None = None,
    ):
        self.model_path = Path(model_path)
        if not self.model_path.exists():
            raise FileNotFoundError(
                f"EFE model not found: {self.model_path}. "
                "Copy the EFE .joblib artifact from the EFE workspace."
            )
        self.bundle = joblib.load(self.model_path)
        self.settings = _settings(self.bundle)
        entry = _model_entry(self.bundle, seed)
        self.model = entry["model"]
        self.thresholds = entry["thresholds"]
        self.seed = entry.get("seed")
        self.header_option = header_option.upper()
        self.threshold = float(self.thresholds[self.header_option])
        self.calibrator = self._load_calibrator(
            val_scores_path=val_scores_path,
            calibrator_path=calibrator_path,
        )

    def _load_calibrator(
        self,
        *,
        val_scores_path: str | Path | None,
        calibrator_path: str | Path | None,
    ) -> IsotonicRegression | None:
        if calibrator_path is not None:
            path = Path(calibrator_path)
            if path.exists():
                return joblib.load(path)
        if val_scores_path is None:
            return None
        path = Path(val_scores_path)
        if not path.exists():
            return None
        scores, labels = read_val_scores(path, option=self.header_option)
        return fit_isotonic(scores, labels)

    def save_calibrator(self, path: str | Path) -> Path:
        if self.calibrator is None:
            raise ValueError("No calibrator is fitted")
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self.calibrator, path)
        return path

    def _transform(self) -> Any:
        mf, _, _ = _efe()
        norm_version = self.settings["norm_version"]
        feature_version = self.settings["feature_version"]
        drop_features = self.settings["drop_features"]

        def transform(pairs: Iterable[tuple[str, str]]) -> Any:
            X = mf.transform(
                list(pairs),
                version=norm_version,
                feature_version=feature_version,
            )
            if drop_features:
                import feature_cache as fc  # type: ignore

                return fc.drop_columns(X, drop_features, feature_version)
            return X

        return transform

    def score_fields(self, fields: Sequence[Sequence[Any]]) -> dict[str, Any]:
        """Score one request given its field records.

        Each field is ``[location, name, value]``; extra elements are ignored.
        """
        _, tm, _ = _efe()
        pairs = [[f[0], f[1], f[2]] for f in fields]
        if not pairs:
            return self._empty_result()
        best, _, _ = tm.score_requests(
            self.model,
            self._transform(),
            [pairs],
            self.settings["min_chars"],
            decode_base64=self.settings["decode_base64"],
            version=self.settings["norm_version"],
        )
        raw = float(best[self.header_option][0])
        return self._result(raw)

    def score_request(self, request: dict[str, Any]) -> dict[str, Any]:
        """Split a common-format request record and score it."""
        _, _, Splitter = _efe()
        prepared = dict(request)
        # The splitter uses the label only for attack-field bookkeeping; a live
        # request has no label, so score it as an unlabeled normal request.
        prepared.setdefault("label", 0)
        prepared.setdefault("meta", {})
        prepared.setdefault("group", None)
        fields = Splitter().split(prepared)
        # Splitter returns field records; EFE wants (location, name, value).
        slim = [(field["location"], field["name"], field["value"]) for field in fields]
        return self.score_fields(slim)

    def _empty_result(self) -> dict[str, Any]:
        return {
            "text_score": None,
            "text_attack_probability": 0.0,
            "text_label": 0,
            "text_threshold": self.threshold,
            "text_model_version": self.model_path.parent.name,
            "text_seed": self.seed,
            "text_header_option": self.header_option,
        }

    def _result(self, raw: float) -> dict[str, Any]:
        if not np.isfinite(raw):
            return self._empty_result()
        probability = (
            float(self.calibrator.predict([raw])[0])
            if self.calibrator is not None
            else None
        )
        return {
            "text_score": raw,
            "text_attack_probability": probability,
            "text_label": int(raw > self.threshold),
            "text_threshold": self.threshold,
            "text_model_version": self.model_path.parent.name,
            "text_seed": self.seed,
            "text_header_option": self.header_option,
        }

    def metadata(self) -> dict[str, Any]:
        return {
            "model_path": str(self.model_path),
            "model_version": self.model_path.parent.name,
            "seed": self.seed,
            "header_option": self.header_option,
            "threshold": self.threshold,
            "calibrated": self.calibrator is not None,
            "settings": self.settings,
        }
