"""FastAPI application for SafeWeb AI Phishing URL Detection System.

Endpoints (Part 8.4):
- POST /api/v1/scan
- GET  /api/v1/history
- GET  /api/v1/models
- GET  /api/v1/health

Security controls (Part 10):
- Strict offline input validation (URLValidationError -> HTTP 400).
- Zero outbound HTTP/DNS calls to submitted URLs; zero shell invocation.
- Parameterized SQLite queries only.
- Centralized sanitized exception handlers (never expose stack traces or file paths).
- Defensive HTTP response security headers.
"""

from __future__ import annotations

import json
import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Query, Request
from fastapi.responses import JSONResponse

from api.database import DatabaseError, ScanHistoryRepository
from api.schemas import (
    HealthResponse,
    HistoryResponse,
    ModelsResponse,
    ScanRequest,
    ScanResponse,
)
from src.features.url_parser import URLValidationError
from src.models.predictor import ModelLoadError, PhishingPredictor
from src.utils.config import (
    BEST_MODEL_PATH,
    DB_PATH,
    EVALUATION_SUMMARY_PATH,
    MODEL_METADATA_PATH,
)

logger = logging.getLogger("safeweb.api")


class AppState:
    """Container for runtime dependencies (injectable for clean unit/integration tests)."""

    def __init__(
        self,
        model_path: Path = BEST_MODEL_PATH,
        db_path: Path = DB_PATH,
        metadata_path: Path = MODEL_METADATA_PATH,
        evaluation_path: Path = EVALUATION_SUMMARY_PATH,
    ) -> None:
        self.model_path = Path(model_path)
        self.db_path = Path(db_path)
        self.metadata_path = Path(metadata_path)
        self.evaluation_path = Path(evaluation_path)
        self.predictor: PhishingPredictor | None = None
        self.predictors: dict[str, PhishingPredictor] = {}
        self.repo: ScanHistoryRepository = ScanHistoryRepository(self.db_path)
        self.startup_error: str | None = None

    def initialize(self) -> None:
        """Initialize SQLite database and load pre-trained ML model artifacts."""
        try:
            self.repo.init_db()
        except DatabaseError as exc:
            logger.error("Database initialization failed: %s", exc)
            self.startup_error = "database_unavailable"

        try:
            self.predictor = PhishingPredictor(model_path=self.model_path)
            self.predictors[self.predictor.model_key] = self.predictor
        except ModelLoadError as exc:
            logger.error("Model load failed: %s", exc)
            self.predictor = None
            self.startup_error = "model_unavailable"

        # Preload companion trained models from sibling `models/` directory when present
        models_dir = self.model_path.parent / "models"
        if models_dir.is_dir():
            for key in ("decision_tree", "random_forest", "logistic_regression", "svm"):
                if key in self.predictors:
                    continue
                candidate = models_dir / f"{key}.joblib"
                if candidate.is_file():
                    try:
                        self.predictors[key] = PhishingPredictor(model_path=candidate)
                    except ModelLoadError as exc:
                        logger.warning("Optional model '%s' failed to load: %s", key, exc)


def create_app(
    model_path: Path = BEST_MODEL_PATH,
    db_path: Path = DB_PATH,
    metadata_path: Path = MODEL_METADATA_PATH,
    evaluation_path: Path = EVALUATION_SUMMARY_PATH,
) -> FastAPI:
    """Application factory supporting clean dependency overrides in pytest."""
    state = AppState(
        model_path=model_path,
        db_path=db_path,
        metadata_path=metadata_path,
        evaluation_path=evaluation_path,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        state.initialize()
        yield

    app = FastAPI(
        title="SafeWeb AI — Phishing URL Detection API",
        version="1.0.0",
        description=(
            "Offline Machine Learning REST API for lexical & structural phishing URL "
            "detection with calibrated probability estimation and local explainability."
        ),
        lifespan=lifespan,
    )
    app.state.safeweb = state

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(URLValidationError)
    async def handle_url_validation_error(_request: Request, exc: URLValidationError):
        return JSONResponse(
            status_code=400,
            content={"detail": str(exc), "error_code": "INVALID_URL"},
        )

    @app.exception_handler(ModelLoadError)
    async def handle_model_error(_request: Request, exc: ModelLoadError):
        logger.error("Model inference unavailable: %s", exc)
        return JSONResponse(
            status_code=503,
            content={
                "detail": "Prediction service is currently unavailable. Please verify trained model artifacts.",
                "error_code": "MODEL_UNAVAILABLE",
            },
        )

    @app.exception_handler(DatabaseError)
    async def handle_db_error(_request: Request, exc: DatabaseError):
        logger.error("Database failure: %s", exc)
        return JSONResponse(
            status_code=500,
            content={
                "detail": "A storage error occurred while processing the request.",
                "error_code": "STORAGE_ERROR",
            },
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(_request: Request, exc: Exception):
        logger.exception("Unhandled API exception: %s", exc)
        return JSONResponse(
            status_code=500,
            content={
                "detail": "An internal processing error occurred.",
                "error_code": "INTERNAL_ERROR",
            },
        )

    @app.get("/api/v1/health", response_model=HealthResponse, tags=["System"])
    def health_check() -> HealthResponse:
        model_ok = state.predictor is not None and state.predictor.is_loaded
        db_ok = state.repo.health_check()
        avail = [
            {
                "model_key": key,
                "model_name": pred.model_name,
                "model_version": pred.model_version,
                "is_default": "true" if (state.predictor and key == state.predictor.model_key) else "false",
            }
            for key, pred in state.predictors.items()
            if pred.is_loaded
        ]
        return HealthResponse(
            status="ok" if (model_ok and db_ok) else "degraded",
            model_loaded=model_ok,
            model_name=state.predictor.model_name if model_ok and state.predictor else None,
            model_version=state.predictor.model_version if model_ok and state.predictor else None,
            available_models=avail,
            database_ok=db_ok,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

    @app.post("/api/v1/scan", response_model=ScanResponse, tags=["Detection"])
    def scan_url(payload: ScanRequest) -> ScanResponse:
        if payload.model_key is not None:
            chosen = state.predictors.get(payload.model_key)
            if chosen is None or not chosen.is_loaded:
                raise ModelLoadError(f"Requested model '{payload.model_key}' is not available.")
        else:
            if state.predictor is None or not state.predictor.is_loaded:
                raise ModelLoadError("Trained model is not loaded.")
            chosen = state.predictor

        result = chosen.predict_url(payload.url)
        response = ScanResponse(**result)
        if payload.save_history:
            response.scan_id = state.repo.insert_scan(result)
        return response

    @app.get("/api/v1/history", response_model=HistoryResponse, tags=["History"])
    def get_history(
        limit: int = Query(default=50, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        label: str | None = Query(default=None, pattern="^(Benign|Phishing)$"),
        risk_level: str | None = Query(default=None, pattern="^(Low|Medium|High)$"),
        search: str | None = Query(default=None, max_length=200),
    ) -> HistoryResponse:
        data = state.repo.list_history(
            limit=limit,
            offset=offset,
            label=label,
            risk_level=risk_level,
            search=search,
        )
        return HistoryResponse(**data)

    @app.get("/api/v1/models", response_model=ModelsResponse, tags=["Models"])
    def get_models_info() -> ModelsResponse:
        active_meta: dict[str, Any] = {}
        if state.metadata_path.exists():
            active_meta = json.loads(state.metadata_path.read_text(encoding="utf-8"))
        elif state.predictor is not None and state.predictor.is_loaded:
            active_meta = {
                "model_key": state.predictor.model_key,
                "model_name": state.predictor.model_name,
                "model_version": state.predictor.model_version,
                "probability_calibrated": state.predictor.probability_calibrated,
            }
        else:
            raise ModelLoadError("Model metadata is unavailable.")

        comparison: list[dict[str, Any]] = []
        global_imp: dict[str, Any] = {}
        ablation: dict[str, Any] | None = None
        err_analysis: dict[str, Any] | None = None

        if state.evaluation_path.exists():
            ev = json.loads(state.evaluation_path.read_text(encoding="utf-8"))
            for key, info in ev.get("models", {}).items():
                comparison.append(
                    {
                        "model_key": key,
                        "model_name": info["model_name"],
                        "selected": key == ev.get("selected_model_key"),
                        "calibration_method": info["calibration_method"],
                        "probability_calibrated": info["probability_calibrated"],
                        "train_time_sec": info["train_time_sec"],
                        "inference_time_ms": info["inference_time_ms"],
                        "val_metrics": info["val_metrics"],
                        "test_metrics": info["test_metrics"],
                    }
                )
            global_imp = ev.get("global_feature_importance", {})
            ablation = ev.get("artifact_ablation_study")
            err_analysis = ev.get("error_analysis_selected_model")

        return ModelsResponse(
            active_model=active_meta,
            comparison=comparison,
            global_feature_importance=global_imp,
            ablation_summary=ablation,
            error_analysis=err_analysis,
        )

    return app


app = create_app()
