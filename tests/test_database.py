"""Unit tests for SQLite scan history persistence and failure handling."""

from __future__ import annotations

from pathlib import Path

import pytest

from api.database import DatabaseError, ScanHistoryRepository


def _sample_record(url: str, label: str, prob: float, risk: str) -> dict:
    return {
        "url": url,
        "canonical_url": url,
        "prediction_label": label,
        "probability": prob,
        "risk_level": risk,
        "model_name": "Decision Tree",
        "model_version": "1.0.0",
        "feature_explanation": {"scope": "local_instance", "top_contributors": []},
        "extracted_features": {"url_length": len(url)},
        "analysis_timestamp": "2026-12-05T08:00:00+00:00",
    }


def test_database_crud_filtering_and_sqli_safety(tmp_path: Path) -> None:
    db_file = tmp_path / "test_history.db"
    repo = ScanHistoryRepository(db_path=db_file)
    repo.init_db()
    assert repo.health_check() is True

    id1 = repo.insert_scan(_sample_record("https://google.com", "Benign", 0.02, "Low"))
    id2 = repo.insert_scan(
        _sample_record("http://paypal-login.xyz/verify", "Phishing", 0.96, "High")
    )
    id3 = repo.insert_scan(
        _sample_record("https://weird_100%_site.info/a", "Phishing", 0.58, "Medium")
    )
    assert id1 < id2 < id3

    all_rows = repo.list_history(limit=10, offset=0)
    assert all_rows["total"] == 3
    assert [r["id"] for r in all_rows["items"]] == [id3, id2, id1]

    # Filter by label
    phish_only = repo.list_history(label="Phishing")
    assert phish_only["total"] == 2
    assert all(r["prediction_label"] == "Phishing" for r in phish_only["items"])

    # Filter by risk
    high_only = repo.list_history(risk_level="High")
    assert high_only["total"] == 1
    assert high_only["items"][0]["id"] == id2

    # LIKE wildcard escaping (% and _ treated as literals)
    pct_search = repo.list_history(search="100%")
    assert pct_search["total"] == 1
    assert pct_search["items"][0]["id"] == id3

    # SQL injection attempt treated purely as literal parameter
    sqli_search = repo.list_history(search="' OR 1=1 --")
    assert sqli_search["total"] == 0


def test_database_error_raised_cleanly_on_invalid_path(tmp_path: Path) -> None:
    # Pointing sqlite3 to an existing directory triggers sqlite3.OperationalError -> DatabaseError
    bad_repo = ScanHistoryRepository(db_path=tmp_path)
    assert bad_repo.health_check() is False
    with pytest.raises(DatabaseError):
        bad_repo.init_db()


def test_database_error_on_corrupted_db_file(tmp_path: Path) -> None:
    corrupt_db = tmp_path / "corrupt.db"
    corrupt_db.write_bytes(b"NOT A SQLITE DATABASE HEADER" * 20)
    repo = ScanHistoryRepository(db_path=corrupt_db)
    assert repo.health_check() is False
    with pytest.raises(DatabaseError):
        repo.insert_scan(_sample_record("https://example.com", "Benign", 0.1, "Low"))
