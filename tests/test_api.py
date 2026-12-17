"""API and end-to-end integration tests for SafeWeb AI FastAPI backend."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api.database import DatabaseError
from api.main import create_app
from src.utils.config import (
    BEST_MODEL_PATH,
    EVALUATION_SUMMARY_PATH,
    MAX_URL_LENGTH,
    MODEL_METADATA_PATH,
)


@pytest.fixture()
def client(tmp_path: Path):
    db_path = tmp_path / "api_test_history.db"
    app = create_app(
        model_path=BEST_MODEL_PATH,
        db_path=db_path,
        metadata_path=MODEL_METADATA_PATH,
        evaluation_path=EVALUATION_SUMMARY_PATH,
    )
    with TestClient(app) as tc:
        yield tc


def test_health_endpoint_ok_and_security_headers(client: TestClient) -> None:
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["model_loaded"] is True
    assert data["database_ok"] is True
    assert data["model_version"] == "1.0.0"

    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("Referrer-Policy") == "no-referrer"


@pytest.mark.parametrize(
    "url",
    [
        "https://www.google.com",
        "example.com/login",
        "http://192.168.1.10/admin",
        "https://münchen.de/konto",
        "https://xn--pypal-4ve.com/verify",
        "http://bank.com@evil-login.xyz/account",
        "http://example.xyz:8080/update?redirect=http://evil.tk&x=1%202",
    ],
)
def test_scan_endpoint_diverse_valid_urls(client: TestClient, url: str) -> None:
    resp = client.post("/api/v1/scan", json={"url": url})
    assert resp.status_code == 200
    body = resp.json()
    assert body["scan_id"] is None
    assert body["prediction_label"] in ("Benign", "Phishing")
    assert 0.0 <= body["probability"] <= 1.0
    assert body["risk_level"] in ("Low", "Medium", "High")
    assert body["model_name"]
    assert body["model_version"] == "1.0.0"
    assert len(body["extracted_features"]) == 27
    assert body["feature_explanation"]["scope"] == "local_instance"
    assert body["analysis_timestamp"]


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "data:text/html,<script>alert(1)</script>",
        "http://example.com/bad\r\nheader",
        "https://example.com/" + "x" * (MAX_URL_LENGTH + 5),
        "not_a_valid_url",
        "http://example.com:99999/test",
    ],
)
def test_scan_endpoint_rejects_invalid_and_unsafe_urls(
    client: TestClient, bad_url: str
) -> None:
    resp = client.post("/api/v1/scan", json={"url": bad_url})
    assert resp.status_code in (400, 422)
    text = resp.text
    # Ensure no Python stack trace or local Windows file paths are leaked
    assert "Traceback" not in text
    assert "d:\\" not in text.lower()
    assert "c:\\" not in text.lower()


def test_e2e_scan_persists_to_history_and_filters(client: TestClient) -> None:
    r1 = client.post("/api/v1/scan", json={"save_history": True, "url": "https://www.google.com"})
    r2 = client.post(
        "/api/v1/scan",
        json={"save_history": True, "url": "http://paypal-verify-login.xyz/account/update"},
    )
    assert r1.status_code == 200 and r2.status_code == 200

    hist = client.get("/api/v1/history", params={"limit": 10})
    assert hist.status_code == 200
    payload = hist.json()
    assert payload["total"] == 2
    assert len(payload["items"]) == 2

    hist_phish = client.get("/api/v1/history", params={"label": "Phishing"})
    assert hist_phish.status_code == 200
    assert hist_phish.json()["total"] >= 1

    hist_search = client.get("/api/v1/history", params={"search": "paypal"})
    assert hist_search.status_code == 200
    assert hist_search.json()["total"] == 1
    assert "paypal" in hist_search.json()["items"][0]["url"]


def test_models_endpoint_returns_real_evaluation_comparison(client: TestClient) -> None:
    resp = client.get("/api/v1/models")
    assert resp.status_code == 200
    data = resp.json()
    assert data["active_model"]["model_name"]
    assert len(data["comparison"]) == 4
    model_keys = {m["model_key"] for m in data["comparison"]}
    assert model_keys == {"logistic_regression", "decision_tree", "random_forest", "svm"}
    assert "permutation_val" in data["global_feature_importance"]


@pytest.mark.parametrize(
    "model_key,expected_name",
    [
        ("decision_tree", "Decision Tree"),
        ("random_forest", "Random Forest"),
        ("logistic_regression", "Logistic Regression"),
        ("svm", "Support Vector Machine (LinearSVC)"),
    ],
)
def test_scan_supports_selecting_any_of_4_trained_models(
    client: TestClient, model_key: str, expected_name: str
) -> None:
    resp = client.post(
        "/api/v1/scan",
        json={"url": "https://youtube.com", "model_key": model_key},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["model_name"] == expected_name
    assert body["prediction_label"] == "Benign"
    assert len(body["feature_explanation"]["top_contributors"]) > 0


def test_missing_model_returns_503_without_leaking_paths(tmp_path: Path) -> None:
    app = create_app(
        model_path=tmp_path / "missing_model.joblib",
        db_path=tmp_path / "hist.db",
        metadata_path=tmp_path / "missing_meta.json",
        evaluation_path=tmp_path / "missing_eval.json",
    )
    with TestClient(app) as tc:
        h = tc.get("/api/v1/health")
        assert h.status_code == 200
        assert h.json()["status"] == "degraded"
        assert h.json()["model_loaded"] is False

        s = tc.post("/api/v1/scan", json={"url": "https://example.com"})
        assert s.status_code == 503
        assert s.json()["error_code"] == "MODEL_UNAVAILABLE"
        assert str(tmp_path) not in s.text
        assert "Traceback" not in s.text


def test_scan_without_history_skips_storage(client: TestClient, monkeypatch) -> None:
    payload = {"url": "https://example.com/private?ref=demo"}
    saved = client.post("/api/v1/scan", json={**payload, "save_history": True}).json()
    assert saved["scan_id"] is not None
    before = client.get("/api/v1/history").json()

    def unexpected_write(_result):
        pytest.fail("Opted-out scan attempted to write history")

    monkeypatch.setattr(client.app.state.safeweb.repo, "insert_scan", unexpected_write)
    resp = client.post("/api/v1/scan", json={**payload, "save_history": False})
    assert resp.status_code == 200
    result = resp.json()
    assert result["scan_id"] is None
    for key in ("probability", "prediction_label", "extracted_features"):
        assert result[key] == saved[key]
    assert client.get("/api/v1/history").json() == before


def test_invalid_history_choice_does_not_save(client: TestClient) -> None:
    resp = client.post("/api/v1/scan", json={"url": "example.com", "save_history": "false"})
    assert resp.status_code == 422
    assert client.get("/api/v1/history").json()["total"] == 0


def test_database_failure_returns_sanitized_500(client: TestClient, monkeypatch) -> None:
    def _boom(_result, **kwargs):
        raise DatabaseError("simulated disk I/O error at /secret/path")

    monkeypatch.setattr(client.app.state.safeweb.repo, "insert_scan", _boom)
    resp = client.post("/api/v1/scan", json={"url": "https://www.google.com", "save_history": True})
    assert resp.status_code == 500
    body = resp.json()
    assert body["error_code"] == "STORAGE_ERROR"
    assert "/secret/path" not in resp.text
    assert "Traceback" not in resp.text
