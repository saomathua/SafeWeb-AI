FROM python:3.12.14-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 MPLBACKEND=Agg SAFEWEB_DB_PATH=/app/state/scan_history.db
WORKDIR /app
COPY requirements.lock .
RUN pip install --no-cache-dir -r requirements.lock && pip check
RUN useradd --create-home --uid 10001 safeweb && mkdir state && chown safeweb state
COPY src src
COPY api api
COPY frontend frontend
COPY .streamlit/config.toml .streamlit/config.toml
COPY artifacts/best_model.joblib artifacts/model_metadata.json artifacts/
COPY artifacts/models/*.joblib artifacts/models/
COPY reports/metrics/evaluation_summary.json reports/metrics/
COPY reports/figures/*.png reports/figures/
COPY experiments/1.1.0-rc3/metrics.json experiments/1.1.0-rc3/
COPY experiments/1.1.0-rc4/*.json experiments/1.1.0-rc4/
COPY experiments/1.1.0-rc5/ experiments/1.1.0-rc5/
COPY experiments/1.1.0-rc9/tuned.json experiments/1.1.0-rc9/
COPY experiments/1.1.0-rc10/ experiments/1.1.0-rc10/
COPY experiments/1.1.0-rc11/ experiments/1.1.0-rc11/
USER safeweb
CMD ["python","-m","uvicorn","api.main:app","--host","0.0.0.0","--port","8000"]

FROM runtime AS test
COPY tests tests
COPY data/reference-v1.csv data/prospective-2026-12.csv data/prospective-2026-12.json data/
COPY reports/metrics/rc11_weighting_ablation.json reports/metrics/prospective_blind_2026_12.json reports/metrics/
COPY experiments/1.1.0-rc1 experiments/1.1.0-rc1
COPY experiments/1.1.0-rc3 experiments/1.1.0-rc3
COPY experiments/1.1.0-rc4/forest.joblib experiments/1.1.0-rc4/
CMD ["python","-m","pytest","-q","-p","no:cacheprovider"]

FROM runtime AS app
