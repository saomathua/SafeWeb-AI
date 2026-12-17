"""Security verification tests enforcing Part 10 requirements for SafeWeb AI."""

from __future__ import annotations

import ast
import socket
import urllib.request
from pathlib import Path

from fastapi.testclient import TestClient

from api.main import create_app
from src.models.predictor import PhishingPredictor
from src.utils.config import BEST_MODEL_PATH, PROJECT_ROOT


def test_zero_outbound_network_calls_during_prediction(monkeypatch) -> None:
    """Guarantee URL parsing, feature extraction, and ML prediction NEVER touch the network."""

    def _forbid_network(*args, **kwargs):
        raise RuntimeError("SECURITY VIOLATION: Outbound network call attempted!")

    monkeypatch.setattr(socket, "create_connection", _forbid_network)
    monkeypatch.setattr(socket, "getaddrinfo", _forbid_network)
    monkeypatch.setattr(urllib.request, "urlopen", _forbid_network)

    predictor = PhishingPredictor(model_path=BEST_MODEL_PATH)
    res = predictor.predict_url(
        "http://verify-login.secure-bank.xyz:8080/update?redirect=http://evil.tk"
    )
    assert res["prediction_label"] == "Phishing"
    assert res["risk_level"] == "High"


def test_path_traversal_and_xss_payload_urls_handled_safely(tmp_path: Path) -> None:
    """Path traversal or HTML/XSS chars in URL strings must not access files or crash."""
    app = create_app(model_path=BEST_MODEL_PATH, db_path=tmp_path / "sec_test.db")
    with TestClient(app) as client:
        for payload_url in [
            "http://example.com/../../../../etc/passwd",
            "https://example.com/?q=<script>alert(1)</script>",
            "http://example.com/page?cmd=$(whoami);id",
        ]:
            resp = client.post("/api/v1/scan", json={"url": payload_url})
            assert resp.status_code == 200
            body = resp.json()
            assert body["prediction_label"] in ("Benign", "Phishing")
            assert "Traceback" not in resp.text


def test_static_codebase_security_audit() -> None:
    """AST-level audit verifying zero unsafe HTML rendering, eval/exec, or shell execution."""
    runtime_dirs = [
        PROJECT_ROOT / "src" / "features",
        PROJECT_ROOT / "src" / "models",
        PROJECT_ROOT / "api",
        PROJECT_ROOT / "frontend",
    ]
    for folder in runtime_dirs:
        for py_file in folder.rglob("*.py"):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            rel = py_file.relative_to(PROJECT_ROOT)
            for node in ast.walk(tree):
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    names = (
                        [a.name for a in node.names]
                        if isinstance(node, ast.Import)
                        else ([node.module] if node.module else [])
                    )
                    for mod in names:
                        assert mod != "subprocess", f"Forbidden subprocess import in {rel}"
                elif isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name):
                        assert node.func.id not in {"eval", "exec"}, (
                            f"Forbidden builtin '{node.func.id}' call in {rel}"
                        )
                    elif isinstance(node.func, ast.Attribute):
                        assert node.func.attr not in {"system", "popen"}, (
                            f"Forbidden shell call '.{node.func.attr}()' in {rel}"
                        )
                    for kw in node.keywords:
                        if kw.arg == "unsafe_allow_html":
                            assert not (
                                isinstance(kw.value, ast.Constant) and kw.value.value is True
                            ), f"Forbidden unsafe_allow_html=True in {rel}"
                        if kw.arg == "shell":
                            assert not (
                                isinstance(kw.value, ast.Constant) and kw.value.value is True
                            ), f"Forbidden shell=True in {rel}"
