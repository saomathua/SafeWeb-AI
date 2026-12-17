"""Offline integrity checks for the RC11 weighting ablation and 2026-12 blind dataset."""

from __future__ import annotations

import hashlib
import json

import pandas as pd

from src.features.url_parser import parse_url, validate_url
from src.utils.config import DATA_DIR, FIGURES_DIR, METRICS_DIR

PROSPECTIVE_CSV = DATA_DIR / "prospective-2026-12.csv"
PROSPECTIVE_JSON = DATA_DIR / "prospective-2026-12.json"
REFERENCE_CSV = DATA_DIR / "reference-v1.csv"
ABLATION_JSON = METRICS_DIR / "rc11_weighting_ablation.json"
BLIND_JSON = METRICS_DIR / "prospective_blind_2026_12.json"


def _sha256(path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_prospective_snapshot_integrity_and_zero_reference_overlap() -> None:
    audit = json.loads(PROSPECTIVE_JSON.read_text(encoding="utf-8"))
    assert _sha256(PROSPECTIVE_CSV) == audit["snapshot_sha256"]

    df = pd.read_csv(PROSPECTIVE_CSV, keep_default_na=False)
    assert len(df) == audit["total_rows"] == 800
    assert df["registered_domain"].nunique() == 800
    assert int((df["is_phishing"] == 0).sum()) == 400
    assert int((df["is_phishing"] == 1).sum()) == 400
    assert set(df["slice"].unique()) == {
        "benign_root_https",
        "benign_deep_https",
        "phishing_https",
        "phishing_http",
    }

    ref_domains = set(pd.read_csv(REFERENCE_CSV, usecols=["registered_domain"])["registered_domain"])
    assert not (set(df["registered_domain"]) & ref_domains)

    # Verify every URL in the frozen blind set passes strict offline parser validation
    for row in df.itertuples():
        parsed = parse_url(validate_url(row.url), strict=True)
        assert parsed.registered_domain == row.registered_domain


def test_weighting_ablation_and_blind_reports_consistent() -> None:
    audit = json.loads(PROSPECTIVE_JSON.read_text(encoding="utf-8"))
    ablation = json.loads(ABLATION_JSON.read_text(encoding="utf-8"))
    blind = json.loads(BLIND_JSON.read_text(encoding="utf-8"))

    assert ablation["protocol"]["blind_sha256"] == audit["snapshot_sha256"]
    assert ablation["protocol"]["reproduces_frozen_forest_rc11"] is True
    assert set(ablation["arms"]) == {"uniform", "class_weight_balanced", "rc11_https_2p5"}
    for arm in ablation["arms"].values():
        assert sum(arm["pooled"]["confusion_matrix"].values()) == 165016
        assert sum(arm["prospective_blind"]["overall"]["confusion_matrix"].values()) == 800

    assert blind["dataset"]["snapshot_sha256"] == audit["snapshot_sha256"]
    assert len(blind["frozen_models"]) == 6
    by_key = {item["model_key"]: item for item in blind["frozen_models"]}
    assert by_key["forest_rc11"]["overall"]["mcc"] == ablation["arms"]["rc11_https_2p5"]["prospective_blind"]["overall"]["mcc"]
    assert (FIGURES_DIR / "eval_rc11_weighting_ablation.png").is_file()
    assert (FIGURES_DIR / "eval_prospective_blind.png").is_file()
