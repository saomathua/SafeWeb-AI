"""FastAPI application for SafeWeb AI Phishing URL Detection System.

Endpoints:
- POST   /api/v1/scan
- POST   /api/v1/scan/batch
- GET    /api/v1/history
- DELETE /api/v1/history/{scan_id}
- DELETE /api/v1/history
- GET    /api/v1/models
- GET    /api/v1/health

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
from threading import Lock
from typing import Any

from fastapi import FastAPI, Query, Request, Path as PathParam
from fastapi.responses import JSONResponse

from api.database import DatabaseError, ScanHistoryRepository
from api.schemas import (
    BatchRequest,
    BatchResponse,
    HealthResponse,
    HistoryResponse,
    ModelsResponse,
    ScanRequest,
    ScanResponse,
)
from src.features.url_parser import URLValidationError, parse_url
from src.models.predictor import ModelLoadError, PhishingPredictor
from src.utils.config import (
    RC11_KEYS,
    BEST_MODEL_PATH,
    DEMO_MODEL_PATH,
    DB_PATH,
    EVALUATION_SUMMARY_PATH,
    MODEL_METADATA_PATH,
)

logger = logging.getLogger("safeweb.api")


LEGACY_BASELINE_SPECS: dict[str, tuple[str, str]] = {
    "decision_tree": ("Decision Tree", "1.0.0"),
    "random_forest": ("Random Forest", "1.0.0"),
    "logistic_regression": ("Logistic Regression", "1.0.0"),
    "svm": ("Support Vector Machine (LinearSVC)", "1.0.0"),
}


class AppState:
    """Container for runtime dependencies (injectable for clean unit/integration tests)."""

    def __init__(
        self,
        model_path: Path = DEMO_MODEL_PATH,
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
        self._lazy_models: dict[str, tuple[Path, dict[str, str]]] = {}
        self._model_lock = Lock()
        self.repo: ScanHistoryRepository = ScanHistoryRepository(self.db_path)
        self.startup_error: str | None = None

    def initialize(self) -> None:
        """Initialize SQLite database, preload primary models, and register lazy legacy models."""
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

        # Preload active RC11 peers; defer heavy legacy research models until first requested.
        root = BEST_MODEL_PATH.parent if self.model_path == DEMO_MODEL_PATH else self.model_path.parent
        if self.model_path == DEMO_MODEL_PATH:
            release = DEMO_MODEL_PATH.parent.parent
            for key in RC11_KEYS:
                path = release / key / "model.joblib"
                if path == self.model_path:
                    continue
                try:
                    self.predictors[key] = PhishingPredictor(path)
                except ModelLoadError as exc:
                    logger.warning("Optional model '%s' failed to load: %s", key, exc)
            for version in (10, 5):
                key = f"forest_rc{version}"
                path = release.parent / f"1.1.0-rc{version}" / "random_forest.joblib"
                if path.is_file() and path.with_name("tuned.json").is_file():
                    self._lazy_models[key] = (
                        path,
                        {
                            "model_key": key,
                            "model_name": "Random Forest",
                            "model_version": f"1.1.0-rc{version}",
                        },
                    )
        models_dir = root / "models"
        if models_dir.is_dir():
            for key, (name, version) in LEGACY_BASELINE_SPECS.items():
                if key in self.predictors or key in self._lazy_models:
                    continue
                candidate = models_dir / f"{key}.joblib"
                if candidate.is_file():
                    self._lazy_models[key] = (
                        candidate,
                        {
                            "model_key": key,
                            "model_name": name,
                            "model_version": version,
                        },
                    )

    def get_predictor(self, model_key: str) -> PhishingPredictor:
        """Return an already-loaded predictor or lazily load a registered legacy model."""
        chosen = self.predictors.get(model_key)
        if chosen is not None and chosen.is_loaded:
            return chosen
        spec = self._lazy_models.get(model_key)
        if spec is None:
            raise ModelLoadError(f"Requested model '{model_key}' is not available.")
        path, _ = spec
        with self._model_lock:
            chosen = self.predictors.get(model_key)
            if chosen is None or not chosen.is_loaded:
                chosen = PhishingPredictor(model_path=path)
                self.predictors[model_key] = chosen
        return chosen

    def available_models_summary(self) -> list[dict[str, str]]:
        """List all loaded and lazy-registered models for GET /api/v1/health."""
        default_key = self.predictor.model_key if self.predictor and self.predictor.is_loaded else None
        avail: list[dict[str, str]] = []
        seen: set[str] = set()
        for key, pred in self.predictors.items():
            if pred.is_loaded:
                seen.add(key)
                avail.append(
                    {
                        "model_key": key,
                        "model_name": pred.model_name,
                        "model_version": pred.model_version,
                        "is_default": "true" if key == default_key else "false",
                    }
                )
        for key, (_, meta) in self._lazy_models.items():
            if key in seen:
                continue
            avail.append(
                {
                    **meta,
                    "is_default": "true" if key == default_key else "false",
                }
            )
        return avail


def create_app(
    model_path: Path = DEMO_MODEL_PATH,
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
        version="1.1.0-rc11",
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
        return HealthResponse(
            status="ok" if (model_ok and db_ok) else "degraded",
            model_loaded=model_ok,
            model_name=state.predictor.model_name if model_ok and state.predictor else None,
            model_version=state.predictor.model_version if model_ok and state.predictor else None,
            available_models=state.available_models_summary(),
            database_ok=db_ok,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

    @app.post(
        "/api/v1/scan/batch",
        response_model=BatchResponse,
        response_model_exclude_unset=True,
        tags=["Detection"],
    )
    def scan_batch(payload: BatchRequest) -> dict[str, Any]:
        model = state.predictor
        if model is None or not model.is_loaded:
            raise ModelLoadError("Trained model is not loaded.")
        return {
            "model_version": model.model_version,
            "model_name": model.model_name,
            "default_threshold": model.threshold,
            "items": model.predict_batch(payload.urls),
        }

    @app.post("/api/v1/scan", response_model=ScanResponse, tags=["Detection"])
    def scan_url(payload: ScanRequest) -> ScanResponse:
        if payload.model_key is not None:
            chosen = state.get_predictor(payload.model_key)
        else:
            if state.predictor is None or not state.predictor.is_loaded:
                raise ModelLoadError("Trained model is not loaded.")
            chosen = state.predictor

        need_explanation = payload.include_explanation or payload.save_history
        result = chosen.predict_url(payload.url, include_explanation=need_explanation)
        response = ScanResponse(**result)
        if payload.save_history:
            record = result.copy()
            if not payload.save_full_url:
                host = parse_url(result["url"], strict=True).registered_domain
                record.update(url=host, canonical_url=host)
            response.scan_id = state.repo.insert_scan(record, retention_days=30)
        return response

    @app.delete("/api/v1/history/{scan_id}", tags=["History"])
    def delete_scan(scan_id: int = PathParam(gt=0, le=2**63 - 1)) -> dict[str, int]:
        return {"deleted": state.repo.delete_history(scan_id)}

    @app.delete("/api/v1/history", tags=["History"])
    def clear_history(confirm: str = Query(pattern="^DELETE$")) -> dict[str, int]:
        return {"deleted": state.repo.delete_history()}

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
        if state.predictor and state.predictor.evaluation:
            pred = state.predictor
            active_meta = dict(model_key=pred.model_key, model_name=pred.model_name,
                               model_version=pred.model_version, threshold=pred.threshold,
                               deep_threshold=pred.deep_threshold, calibration_method=pred.calibration_method,
                               probability_calibrated=pred.probability_calibrated,
                               test_metrics=pred.evaluation["phi"], datasets=pred.evaluation)
        elif state.metadata_path.exists():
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
                        "selected": key == active_meta.get("model_key"),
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
