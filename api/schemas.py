"""Pydantic v2 request and response schemas for the SafeWeb AI REST API."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from src.utils.config import MAX_URL_LENGTH


class ScanRequest(BaseModel):
    """Input payload for POST /api/v1/scan."""

    save_history: bool = Field(
        default=True, strict=True,
        description="Set false to skip SQLite storage for this scan.",
    )
    url: str = Field(
        ...,
        min_length=1,
        max_length=MAX_URL_LENGTH + 64,
        description="URL string to analyze offline (never fetched or executed).",
        examples=["https://www.example.com"],
    )
    model_key: Literal["decision_tree", "random_forest", "logistic_regression", "svm"] | None = Field(
        default=None,
        description="Optional model identifier; omits or null to use the default deployment model.",
    )


class FeatureContributionItem(BaseModel):
    feature: str
    value: float
    contribution: float
    direction: Literal[
        "increases_phishing_score",
        "decreases_phishing_score",
        "neutral",
    ]


class NotableSignalItem(BaseModel):
    signal: str
    severity: Literal["low", "medium", "high"]
    detail: str


class FeatureExplanationSchema(BaseModel):
    scope: Literal["local_instance"]
    method: str
    base_value: float
    top_contributors: list[FeatureContributionItem]
    notable_signals: list[NotableSignalItem]
    interpretation_note: str


class ScanResponse(BaseModel):
    """Standardized response for POST /api/v1/scan (Part 8.4 specification)."""

    scan_id: int | None = None
    url: str
    canonical_url: str
    prediction_label: Literal["Benign", "Phishing"]
    probability: float = Field(..., ge=0.0, le=1.0)
    probability_calibrated: bool
    calibration_method: str
    risk_level: Literal["Low", "Medium", "High"]
    model_name: str
    model_version: str
    feature_explanation: FeatureExplanationSchema
    extracted_features: dict[str, int | float]
    analysis_timestamp: str
    disclaimer: str


class HistoryItemSchema(BaseModel):
    id: int
    url: str
    canonical_url: str
    prediction_label: Literal["Benign", "Phishing"]
    probability: float
    risk_level: Literal["Low", "Medium", "High"]
    model_name: str
    model_version: str
    feature_explanation: dict[str, Any]
    extracted_features: dict[str, int | float]
    analysis_timestamp: str


class HistoryResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[HistoryItemSchema]


class ModelsResponse(BaseModel):
    active_model: dict[str, Any]
    comparison: list[dict[str, Any]]
    global_feature_importance: dict[str, Any]
    ablation_summary: dict[str, Any] | None = None
    error_analysis: dict[str, Any] | None = None


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    model_loaded: bool
    model_name: str | None = None
    model_version: str | None = None
    available_models: list[dict[str, str]] = Field(default_factory=list)
    database_ok: bool
    timestamp: str


class ErrorResponse(BaseModel):
    detail: str
    error_code: str
