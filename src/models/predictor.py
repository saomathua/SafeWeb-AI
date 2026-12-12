"""Production inference predictor for SafeWeb AI.

Loads a pre-trained model artifact (`artifacts/best_model.joblib`) once and runs
the exact deterministic pipeline:
  Input Validation -> URL Parsing -> Feature Extraction -> Feature Validation
  -> Model Prediction -> Risk Interpretation -> Local Feature Explanation
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib

from src.features.config import FEATURE_NAMES
from src.features.url_extractor import (
    extract_features_from_parsed,
    features_to_vector,
    validate_feature_dict,
)
from src.features.url_parser import parse_url, validate_url
from src.models.explainer import URLExplainer
from src.utils.config import (
    BEST_MODEL_PATH,
    LABEL_BENIGN,
    LABEL_PHISHING,
    RISK_HIGH_THRESHOLD,
    RISK_LOW_THRESHOLD,
    SCIENTIFIC_DISCLAIMER,
)


class ModelLoadError(RuntimeError):
    """Raised when a model artifact is missing, unreadable, or invalid."""


def map_probability_to_risk_level(probability: float) -> str:
    """Map calibrated P(Phishing | URL) to an interpretable risk tier."""
    if probability < RISK_LOW_THRESHOLD:
        return "Low"
    if probability < RISK_HIGH_THRESHOLD:
        return "Medium"
    return "High"


class PhishingPredictor:
    """Loads a saved model bundle and predicts phishing probability with local explanations."""

    def __init__(self, model_path: Path = BEST_MODEL_PATH) -> None:
        self.model_path = Path(model_path)
        self.bundle: dict[str, Any] | None = None
        self.explainer: URLExplainer | None = None
        self.load()

    def load(self) -> None:
        """Load and validate the saved joblib model bundle."""
        if not self.model_path.exists() or not self.model_path.is_file():
            raise ModelLoadError("Trained model artifact is not available.")
        try:
            bundle = joblib.load(self.model_path)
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

        if tuple(bundle["feature_names"]) != FEATURE_NAMES:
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

    def predict_url(self, url: str) -> dict[str, Any]:
        """Run full offline URL analysis, prediction, risk mapping, and local explanation."""
        if not self.is_loaded or self.bundle is None or self.explainer is None:
            raise ModelLoadError("Model is not loaded.")

        # 1. Strict Input Validation (raises URLValidationError on unsafe/invalid URL)
        cleaned_url = validate_url(url)

        # 2. Offline URL Parsing & RFC-3986 Canonicalization
        parsed = parse_url(cleaned_url, strict=True)

        # 3. Unified Feature Extraction & Schema Validation
        features = extract_features_from_parsed(parsed)
        validate_feature_dict(features)
        vector = features_to_vector(features)

        # 4. Model Prediction (trained artifact, never retrained on request)
        predictor = self.bundle["predictor"]
        prob_phishing = float(predictor.predict_proba(vector)[0, 1])
        prob_phishing = max(0.0, min(1.0, prob_phishing))
        prediction_label = LABEL_PHISHING if prob_phishing >= 0.5 else LABEL_BENIGN

        # 5. Risk Interpretation
        risk_level = map_probability_to_risk_level(prob_phishing)

        # 6. Local Feature Explanation
        explanation = self.explainer.explain_local(vector, features, top_k=8)

        return {
            "url": cleaned_url,
            "canonical_url": parsed.canonical_url,
            "prediction_label": prediction_label,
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
