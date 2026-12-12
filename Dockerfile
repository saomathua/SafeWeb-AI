FROM python:3.12.14-slim AS deps
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 MPLBACKEND=Agg SAFEWEB_DB_PATH=/app/state/scan_history.db
WORKDIR /app
COPY requirements.lock .
RUN pip install --no-cache-dir -r requirements.lock && pip check
RUN useradd --create-home --uid 10001 safeweb && mkdir state && chown safeweb state
COPY src src
FROM deps AS train
RUN OMP_NUM_THREADS=2 OPENBLAS_NUM_THREADS=2 python -m src.models.rebuild
FROM deps AS runtime
COPY api api
COPY frontend frontend
COPY .streamlit/config.toml .streamlit/config.toml
COPY --from=train /app/artifacts/ artifacts/
COPY artifacts/model_metadata.json artifacts/
COPY reports/metrics/evaluation_summary.json reports/metrics/

COPY experiments/1.1.0-rc3/metrics.json experiments/1.1.0-rc3/
COPY experiments/1.1.0-rc4/*.json experiments/1.1.0-rc4/
USER safeweb
CMD ["python","-m","uvicorn","api.main:app","--host","0.0.0.0","--port","8000"]

FROM runtime AS test
COPY tests tests
COPY data/reference-v1.csv data/
COPY experiments/1.1.0-rc1 experiments/1.1.0-rc1
COPY experiments/1.1.0-rc3 experiments/1.1.0-rc3

CMD ["python","-m","pytest","-q","-p","no:cacheprovider"]

FROM runtime AS app
