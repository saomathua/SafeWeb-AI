"""Centralized configuration and path constants for SafeWeb AI."""

from __future__ import annotations

import os
from pathlib import Path

# Project paths
PROJECT_ROOT: Path = Path(__file__).resolve().parents[2]
DATA_DIR: Path = PROJECT_ROOT / "data"
DATA_RAW_DIR: Path = DATA_DIR / "raw"
DATA_PROCESSED_DIR: Path = DATA_DIR / "processed"
ARTIFACTS_DIR: Path = PROJECT_ROOT / "artifacts"
REPORTS_DIR: Path = PROJECT_ROOT / "reports"
FIGURES_DIR: Path = REPORTS_DIR / "figures"
METRICS_DIR: Path = REPORTS_DIR / "metrics"
DOCS_DIR: Path = PROJECT_ROOT / "docs"

# Dataset constants (Official UCI ML Repository - ID 967)
UCI_DATASET_ID: int = 967
UCI_METADATA_URL: str = "https://archive.ics.uci.edu/api/dataset?id=967"
UCI_DATA_CSV_URL: str = "https://archive.ics.uci.edu/static/public/967/data.csv"
RAW_DATASET_PATH: Path = DATA_RAW_DIR / "PhiUSIIL_Phishing_URL_Dataset.csv"
UCI_METADATA_PATH: Path = DATA_RAW_DIR / "uci_metadata.json"

# Processed data artifacts
CLEAN_DATA_PATH: Path = DATA_PROCESSED_DIR / "clean_urls.csv"
SPLIT_SUMMARY_PATH: Path = DATA_PROCESSED_DIR / "split_summary.json"
TRAIN_FEATURES_PATH: Path = DATA_PROCESSED_DIR / "train_features.csv"
VAL_FEATURES_PATH: Path = DATA_PROCESSED_DIR / "val_features.csv"
TEST_FEATURES_PATH: Path = DATA_PROCESSED_DIR / "test_features.csv"

# Model & runtime artifacts
RC11_KEYS = ("forest_rc11", "tree_rc11", "lr_rc11", "svm_rc11")
DEMO_MODEL_PATH = PROJECT_ROOT / "experiments" / "1.1.0-rc11" / "forest_rc11" / "model.joblib"
BEST_MODEL_PATH: Path = ARTIFACTS_DIR / "best_model.joblib"
MODEL_METADATA_PATH: Path = ARTIFACTS_DIR / "model_metadata.json"
FEATURE_SCHEMA_PATH: Path = ARTIFACTS_DIR / "feature_schema.json"
EXPERIMENT_CONFIG_PATH: Path = ARTIFACTS_DIR / "experiment_config.json"
EVALUATION_SUMMARY_PATH: Path = METRICS_DIR / "evaluation_summary.json"
DB_PATH: Path = Path(os.environ.get("SAFEWEB_DB_PATH", ARTIFACTS_DIR / "scan_history.db"))

# Reproducibility
RANDOM_SEED: int = 42

# Security & input validation bounds
MAX_URL_LENGTH: int = 2048
MIN_URL_LENGTH: int = 4
DISALLOWED_SCHEMES: frozenset[str] = frozenset(
    {"javascript", "data", "file", "vbscript", "blob", "about", "chrome", "mailto", "tel"}
)
ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})

# Risk level thresholds applied to calibrated P(Phishing | URL)
RISK_LOW_THRESHOLD: float = 0.30
RISK_HIGH_THRESHOLD: float = 0.70

# Canonical labels
LABEL_BENIGN: str = "Benign"
LABEL_PHISHING: str = "Phishing"

# Scientific disclaimer (never claim absolute safety)
SCIENTIFIC_DISCLAIMER: str = (
    "This result is a statistical prediction based solely on lexical and structural "
    "URL features. It does not inspect webpage content, TLS certificates, or live "
    "domain reputation, and cannot guarantee that any website is completely safe."
)
