"""Production inference predictor for SafeWeb AI.

Loads a pre-trained model artifact (Random Forest RC11 by default) once and runs
the exact deterministic pipeline:
  Input Validation -> URL Parsing -> Feature Extraction -> Feature Validation
  -> Model Prediction -> Risk Interpretation -> Local Feature Explanation
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from src.features.extended import NAMES, extended

from src.features.config import FEATURE_NAMES
from src.features.url_extractor import (
    extract_features_from_parsed,
    features_to_vector,
)
from src.features.url_parser import URLValidationError, parse_url, validate_url
from src.models.explainer import URLExplainer
from src.utils.config import (
    RC11_KEYS,
    DEMO_MODEL_PATH,
    LABEL_BENIGN,
    LABEL_PHISHING,
    RISK_HIGH_THRESHOLD,
    RISK_LOW_THRESHOLD,
    SCIENTIFIC_DISCLAIMER,
)


class ModelLoadError(RuntimeError):
    """Raised when a model artifact is missing, unreadable, or invalid."""


def map_probability_to_risk_level(probability: float) -> str:
    """Map a probability estimate to the display risk tier."""
    if probability < RISK_LOW_THRESHOLD:
        return "Low"
    if probability < RISK_HIGH_THRESHOLD:
        return "Medium"
    return "High"


class PhishingPredictor:
    """Loads a saved model bundle and predicts phishing probability with local explanations."""

    def __init__(self, model_path: Path = DEMO_MODEL_PATH) -> None:
        self.model_path = Path(model_path)
        self.bundle: dict[str, Any] | None = None
        self.explainer: URLExplainer | None = None
        self.load()

    def load(self) -> None:
        """Load and validate the saved joblib model bundle."""
        if not self.model_path.exists() or not self.model_path.is_file():
            raise ModelLoadError("Trained model artifact is not available.")
        try:
            self.threshold = 0.5
            self.evaluation = {}
            self.deep_threshold = None
            rc11 = self.model_path.parent.name in RC11_KEYS
            if rc11 or self.model_path == DEMO_MODEL_PATH or (
                self.model_path.name == "random_forest.joblib"
                and self.model_path.parent.name in {f"1.1.0-rc{i}" for i in range(5, 11)}
            ):
                report = json.loads(self.model_path.with_name("tuned.json").read_text(encoding="utf8"))
                if hashlib.sha256(self.model_path.read_bytes()).hexdigest() != report["model_sha256"]:
                    raise ValueError("Evaluation and model differ")
                self.threshold = float(report["threshold"])
                if not RISK_LOW_THRESHOLD <= self.threshold < RISK_HIGH_THRESHOLD:
                    raise ValueError("Inconsistent risk thresholds")
                self.deep_threshold = report.get("deep_threshold")
                if self.deep_threshold is not None and not RISK_LOW_THRESHOLD <= self.deep_threshold < RISK_HIGH_THRESHOLD:
                    raise ValueError("Inconsistent deep link threshold")
                self.evaluation = report["test"]
            bundle = joblib.load(self.model_path)
            if rc11 and (bundle["model_key"] != self.model_path.parent.name or
                         bundle["model_version"] != "1.1.0-rc11"):
                raise ValueError("Unexpected RC11 model")
        except Exception as exc:
            raise ModelLoadError("Failed to deserialize trained model artifact.") from exc

        required_keys = {
            "model_key",
            "model_name",
            "model_version",
            "feature_names",
            "predictor",
            "base_pipeline",
        }
        if not isinstance(bundle, dict) or not required_keys.issubset(bundle.keys()):
            raise ModelLoadError("Model artifact structure is incomplete or corrupted.")

        expected = NAMES if rc11 or bundle["model_key"] in {"forest_rc6", "forest_rc7", "forest_rc8", "forest_rc9", "forest_rc10"} else FEATURE_NAMES
        if tuple(bundle["feature_names"]) != expected:
            raise ModelLoadError("Model feature schema does not match current extractor schema.")

        self.bundle = bundle
        self.explainer = URLExplainer(bundle)

    @property
    def is_loaded(self) -> bool:
        return self.bundle is not None and self.explainer is not None

    @property
    def model_name(self) -> str:
        return str(self.bundle["model_name"]) if self.bundle else "unknown"

    @property
    def model_key(self) -> str:
        return str(self.bundle["model_key"]) if self.bundle else "unknown"

    @property
    def model_version(self) -> str:
        return str(self.bundle["model_version"]) if self.bundle else "unknown"

    @property
    def probability_calibrated(self) -> bool:
        return bool(self.bundle.get("probability_calibrated", False)) if self.bundle else False

    @property
    def calibration_method(self) -> str:
        return str(self.bundle.get("calibration_method", "unknown")) if self.bundle else "unknown"

    def _prepare(self, url):
        cleaned = validate_url(url)
        parsed = parse_url(cleaned, strict=True)
        if tuple(self.bundle["feature_names"]) == NAMES:
            features = extended(parsed)
            vector = np.array([[features[k] for k in NAMES]], dtype=float)
        else:
            features = extract_features_from_parsed(parsed)
            vector = features_to_vector(features)
        return cleaned, parsed, features, vector

    def threshold_for(self, features):
        if self.deep_threshold is not None and features["path_length"] > 0:
            if self.model_key == "forest_rc8" or features["has_https"]:
                return self.deep_threshold
        return self.threshold

    def _scores(self, vectors):
        model = self.bundle["predictor"]
        scores = model.decision_function(vectors) if self.model_key == "svm_rc11" else model.predict_proba(vectors)[:, 1]
        if "calibration" in self.bundle:
            scores = self.bundle["calibration"].predict(scores)
        return np.clip(scores, 0, 1)

    def predict_batch(self, urls: list[str]) -> list[dict]:
        """One vectorized inference. No SHAP or persistence for CSV rows."""
        rows, indices, vectors = [], [], []
        for i, url in enumerate(urls):
            row = dict(row=i + 1, url=url, prediction_label=None, probability=None, risk_level=None)
            rows.append(row)
            try:
                _, _, features, vector = self._prepare(url)
                row["decision_threshold"] = self.threshold_for(features)
            except (URLValidationError, UnicodeError):
                row["error"] = "INVALID_URL"
                continue
            indices.append(i)
            vectors.append(vector)
        if vectors:
            for i, score in zip(indices, self._scores(np.vstack(vectors)), strict=True):
                rows[i].update(probability=round(float(score), 6),
                               prediction_label=LABEL_PHISHING if score >= rows[i]["decision_threshold"] else LABEL_BENIGN,
                               risk_level=map_probability_to_risk_level(score))
        return rows

    def predict_url(self, url: str, *, include_explanation: bool = True) -> dict[str, Any]:
        """Run full offline URL analysis, prediction, risk mapping, and optional local explanation."""
        if not self.is_loaded or self.bundle is None or self.explainer is None:
            raise ModelLoadError("Model is not loaded.")

        cleaned_url, parsed, features, vector = self._prepare(url)
        prob_phishing = float(self._scores(vector)[0])
        threshold = self.threshold_for(features)
        prediction_label = LABEL_PHISHING if prob_phishing >= threshold else LABEL_BENIGN

        # 5. Risk Interpretation
        risk_level = map_probability_to_risk_level(prob_phishing)

        # 6. Local Feature Explanation (optional for fast multi-model score comparisons)
        explanation = (
            self.explainer.explain_local(vector, features, top_k=8)
            if include_explanation
            else None
        )

        return {
            "url": cleaned_url,
            "canonical_url": parsed.canonical_url,
            "prediction_label": prediction_label,
            "decision_threshold": threshold,
            "probability": round(prob_phishing, 6),
            "probability_calibrated": self.probability_calibrated,
            "calibration_method": self.calibration_method,
            "risk_level": risk_level,
            "model_name": self.model_name,
            "model_version": self.model_version,
            "feature_explanation": explanation,
            "extracted_features": features,
            "analysis_timestamp": datetime.now(timezone.utc).isoformat(),
            "disclaimer": SCIENTIFIC_DISCLAIMER,
        }
