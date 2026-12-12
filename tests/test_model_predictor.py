"""Unit and integration tests for model loading, prediction, and explainability."""

from __future__ import annotations

from pathlib import Path

import joblib
import pytest

from src.features.config import FEATURE_NAMES
from src.features.url_parser import URLValidationError
from src.models.predictor import (
    ModelLoadError,
    PhishingPredictor,
    map_probability_to_risk_level,
)
from src.utils.config import BEST_MODEL_PATH


def test_risk_level_mapping_boundaries() -> None:
    assert map_probability_to_risk_level(0.0) == "Low"
    assert map_probability_to_risk_level(0.299) == "Low"
    assert map_probability_to_risk_level(0.30) == "Medium"
    assert map_probability_to_risk_level(0.699) == "Medium"
    assert map_probability_to_risk_level(0.70) == "High"
    assert map_probability_to_risk_level(1.0) == "High"


def test_model_missing_raises_model_load_error(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.joblib"
    with pytest.raises(ModelLoadError, match="not available"):
        PhishingPredictor(model_path=missing)


def test_corrupted_model_artifact_raises_model_load_error(tmp_path: Path) -> None:
    corrupt = tmp_path / "corrupt.joblib"
    corrupt.write_text("not a valid joblib archive", encoding="utf-8")
    with pytest.raises(ModelLoadError, match="Failed to deserialize"):
        PhishingPredictor(model_path=corrupt)


def test_incomplete_model_bundle_rejected(tmp_path: Path) -> None:
    bad_bundle = tmp_path / "incomplete.joblib"
    joblib.dump({"model_name": "incomplete"}, bad_bundle)
    with pytest.raises(ModelLoadError, match="incomplete"):
        PhishingPredictor(model_path=bad_bundle)


def test_real_trained_model_load_and_predict() -> None:
    assert BEST_MODEL_PATH.exists(), "Expected trained best_model.joblib artifact."
    predictor = PhishingPredictor(model_path=BEST_MODEL_PATH)
    assert predictor.is_loaded

    res_benign = predictor.predict_url("https://www.google.com")
    assert res_benign["prediction_label"] in ("Benign", "Phishing")
    assert 0.0 <= res_benign["probability"] <= 1.0
    assert res_benign["risk_level"] in ("Low", "Medium", "High")
    assert res_benign["prediction_label"] == "Benign"
    assert tuple(res_benign["extracted_features"].keys()) == FEATURE_NAMES
    assert res_benign["feature_explanation"]["scope"] == "local_instance"
    assert len(res_benign["feature_explanation"]["top_contributors"]) > 0
    assert "cannot guarantee" in res_benign["disclaimer"].lower()

    res_phish = predictor.predict_url(
        "http://192.168.1.50:8080/paypal-verify-login?redirect=http://evil.tk"
    )
    assert res_phish["prediction_label"] == "Phishing"
    assert res_phish["probability"] >= 0.70
    assert res_phish["risk_level"] == "High"
    assert len(res_phish["feature_explanation"]["notable_signals"]) >= 3


def test_predictor_rejects_malicious_scheme() -> None:
    predictor = PhishingPredictor(model_path=BEST_MODEL_PATH)
    with pytest.raises(URLValidationError):
        predictor.predict_url("javascript:alert(1)")
