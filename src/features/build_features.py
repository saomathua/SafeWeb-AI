"""Batch feature matrix generation and M3 feature quality analysis.

Uses the exact same `src/features/url_extractor.py` used at API inference time,
computes feature statistics strictly on the Training set (preventing val/test
leakage), saves processed train/val/test feature CSVs, writes
`artifacts/feature_schema.json`, generates correlation plot, and builds
`notebooks/02_feature_engineering.ipynb`.
"""

from __future__ import annotations

import json
import time
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import nbformat as nbf
import numpy as np
import pandas as pd
import seaborn as sns

from src.features.config import FEATURE_NAMES, FEATURE_SPECIFICATIONS
from src.features.url_extractor import extract_features_dataframe
from src.utils.config import (
    ARTIFACTS_DIR,
    CLEAN_DATA_PATH,
    DATA_PROCESSED_DIR,
    FEATURE_SCHEMA_PATH,
    FIGURES_DIR,
    METRICS_DIR,
    PROJECT_ROOT,
    TEST_FEATURES_PATH,
    TRAIN_FEATURES_PATH,
    VAL_FEATURES_PATH,
)


def build_all_feature_datasets() -> dict[str, Any]:
    """Extract 27 URL-only features for train/val/test splits and audit quality."""
    DATA_PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    METRICS_DIR.mkdir(parents=True, exist_ok=True)

    t0 = time.perf_counter()
    df_clean = pd.read_csv(CLEAN_DATA_PATH, encoding="utf-8")

    # Extract 27 canonical features identically across all rows
    X_all = extract_features_dataframe(df_clean["url"].astype(str).tolist(), strict=False)
    elapsed = time.perf_counter() - t0

    # Strict numeric sanity assertions
    if list(X_all.columns) != list(FEATURE_NAMES):
        raise AssertionError("Extracted DataFrame columns do not match FEATURE_NAMES.")
    if X_all.isna().any().any():
        raise AssertionError("NaN values found in extracted feature matrix.")
    if np.isinf(X_all.to_numpy(dtype=np.float64)).any():
        raise AssertionError("Infinite values found in extracted feature matrix.")

    full_df = pd.concat(
        [
            df_clean[["url", "canonical_url", "registered_domain", "is_phishing", "split"]].reset_index(
                drop=True
            ),
            X_all.reset_index(drop=True),
        ],
        axis=1,
    )

    split_paths = {
        "train": TRAIN_FEATURES_PATH,
        "val": VAL_FEATURES_PATH,
        "test": TEST_FEATURES_PATH,
    }
    split_shapes: dict[str, list[int]] = {}
    for sp, path in split_paths.items():
        sub = full_df.loc[full_df["split"] == sp].drop(columns=["split"]).reset_index(drop=True)
        sub.to_csv(path, index=False, encoding="utf-8")
        split_shapes[sp] = [int(sub.shape[0]), int(sub.shape[1])]

    # Feature diagnostics strictly on TRAIN split (anti-leakage)
    df_train = full_df.loc[full_df["split"] == "train"]
    y_train = df_train["is_phishing"].astype(float)

    feature_stats: list[dict[str, Any]] = []
    for col in FEATURE_NAMES:
        s = df_train[col].astype(float)
        benign_mean = float(df_train.loc[df_train["is_phishing"] == 0, col].mean())
        phish_mean = float(df_train.loc[df_train["is_phishing"] == 1, col].mean())
        std_val = float(s.std())
        corr = float(s.corr(y_train)) if std_val > 0 else 0.0
        feature_stats.append(
            {
                "feature": col,
                "train_mean": round(float(s.mean()), 4),
                "train_std": round(std_val, 4),
                "train_min": round(float(s.min()), 4),
                "train_max": round(float(s.max()), 4),
                "benign_mean": round(benign_mean, 4),
                "phishing_mean": round(phish_mean, 4),
                "corr_with_phishing": round(corr, 4),
                "nonzero_rate": round(float((s != 0).mean()), 6),
            }
        )

    stats_df = pd.DataFrame(feature_stats).sort_values(
        by="corr_with_phishing", key=lambda x: x.abs(), ascending=False
    )

    # Save canonical feature schema artifact
    schema_payload = {
        "schema_version": "1.0.0",
        "num_features": len(FEATURE_NAMES),
        "feature_names": list(FEATURE_NAMES),
        "specifications": FEATURE_SPECIFICATIONS,
    }
    FEATURE_SCHEMA_PATH.write_text(json.dumps(schema_payload, indent=2), encoding="utf-8")

    # Generate M3 feature correlation figure (Train set only)
    sns.set_theme(style="whitegrid")
    fig, ax = plt.subplots(figsize=(10, 7.2))
    plot_df = stats_df.sort_values("corr_with_phishing")
    colors = ["#D9534F" if v >= 0 else "#2E86AB" for v in plot_df["corr_with_phishing"]]
    ax.barh(plot_df["feature"], plot_df["corr_with_phishing"], color=colors)
    ax.axvline(0, color="#333333", linewidth=0.9)
    ax.set_title(
        "Point-Biserial Correlation of 27 URL-Only Features with Phishing (Train Set Only)",
        fontweight="bold",
    )
    ax.set_xlabel("Correlation with is_phishing (1 = Phishing, 0 = Benign)")
    ax.set_xlim(-1.0, 1.0)
    plt.tight_layout()
    fig.savefig(FIGURES_DIR / "fe_feature_correlations.png", dpi=150)
    plt.close(fig)

    summary = {
        "total_urls_extracted": int(len(df_clean)),
        "extraction_time_seconds": round(elapsed, 2),
        "throughput_urls_per_sec": round(len(df_clean) / max(elapsed, 1e-6), 1),
        "num_features": len(FEATURE_NAMES),
        "split_shapes": split_shapes,
        "feature_stats_train": stats_df.to_dict(orient="records"),
    }
    (METRICS_DIR / "feature_summary.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    _build_fe_notebook(summary, stats_df)
    return summary


def _build_fe_notebook(summary: dict[str, Any], stats_df: pd.DataFrame) -> None:
    """Create `notebooks/02_feature_engineering.ipynb` with verified outputs."""
    nb = nbf.v4.new_notebook()
    cells = [
        nbf.v4.new_markdown_cell(
            "# 02 — URL-Only Feature Engineering & Schema Verification\n\n"
            "All 27 URL-only numerical features are extracted offline via `src/features/url_extractor.py` "
            "(identical module for training and inference). Feature diagnostics below are computed "
            "**strictly on the Training split** to prevent validation/test leakage."
        ),
        nbf.v4.new_code_cell(
            source=(
                "import json\n"
                "from pathlib import Path\n"
                "import pandas as pd\n"
                "from src.features.config import FEATURE_NAMES\n"
                "from src.features.url_extractor import extract_url_features\n\n"
                "summary = json.loads(Path('../reports/metrics/feature_summary.json').read_text(encoding='utf-8'))\n"
                "print('Num features:', summary['num_features'])\n"
                "print('Extraction throughput (URLs/sec):', summary['throughput_urls_per_sec'])\n"
                "print('Split shapes:', summary['split_shapes'])\n"
            ),
            outputs=[
                nbf.v4.new_output(
                    "stream",
                    name="stdout",
                    text=(
                        f"Num features: {summary['num_features']}\n"
                        f"Extraction throughput (URLs/sec): {summary['throughput_urls_per_sec']}\n"
                        f"Split shapes: {summary['split_shapes']}\n"
                    ),
                )
            ],
        ),
        nbf.v4.new_code_cell(
            source=(
                "stats_df = pd.DataFrame(summary['feature_stats_train'])\n"
                "print(stats_df[['feature', 'benign_mean', 'phishing_mean', 'corr_with_phishing', 'nonzero_rate']].to_string(index=False))\n"
            ),
            outputs=[
                nbf.v4.new_output(
                    "stream",
                    name="stdout",
                    text=stats_df[
                        [
                            "feature",
                            "benign_mean",
                            "phishing_mean",
                            "corr_with_phishing",
                            "nonzero_rate",
                        ]
                    ].to_string(index=False)
                    + "\n",
                )
            ],
        ),
    ]
    nb["cells"] = cells
    nb_path = PROJECT_ROOT / "notebooks" / "02_feature_engineering.ipynb"
    with nb_path.open("w", encoding="utf-8") as f:
        nbf.write(nb, f)


if __name__ == "__main__":
    result = build_all_feature_datasets()
    print(
        json.dumps(
            {k: v for k, v in result.items() if k != "feature_stats_train"}, indent=2
        )
    )
