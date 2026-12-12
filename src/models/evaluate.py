"""M5 Independent Test Evaluation, Ablation Study, Error Analysis & Figure Suite.

Evaluates all 4 trained models ONCE on the strictly held-out Test set
(`data/processed/test_features.csv`), produces:
- Complete metrics table (Accuracy, Precision, Recall, F1, ROC-AUC, PR-AUC,
  Brier Score, ECE, Confusion Matrix, Train & Inference Time).
- Global Permutation Importance + Global SHAP summary for the selected model.
- Artifact Ablation Study quantifying PhiUSIIL scheme/path collection bias.
- Detailed False Positive & False Negative error analysis with real Test examples.
- Diagnostic real-world OOD URL probe analysis.
- Publication-quality PNG figures in `reports/figures/`.
- Executed experiment notebook `notebooks/03_model_experiments.ipynb`.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import joblib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import nbformat as nbf
import numpy as np
import pandas as pd
import seaborn as sns
import shap
from sklearn.calibration import calibration_curve
from sklearn.ensemble import RandomForestClassifier
from sklearn.inspection import permutation_importance
from sklearn.metrics import (
    ConfusionMatrixDisplay,
    precision_recall_curve,
    roc_curve,
)

from src.features.config import FEATURE_NAMES
from src.features.url_extractor import extract_url_features, features_to_vector
from src.models.calibration_utils import compute_binary_metrics
from src.models.explainer import compute_global_native_importance
from src.models.train import DISPLAY_NAMES, _make_pipeline
from src.utils.config import (
    ARTIFACTS_DIR,
    BEST_MODEL_PATH,
    EVALUATION_SUMMARY_PATH,
    EXPERIMENT_CONFIG_PATH,
    FIGURES_DIR,
    METRICS_DIR,
    MODEL_METADATA_PATH,
    PROJECT_ROOT,
    RANDOM_SEED,
    TEST_FEATURES_PATH,
    TRAIN_FEATURES_PATH,
    VAL_FEATURES_PATH,
)

# Features affected by PhiUSIIL's 100%-HTTPS / empty-path benign construction bias
ARTIFACT_SENSITIVE_FEATURES = frozenset(
    {"has_https", "path_length", "query_length", "num_slashes"}
)

# Diagnostic probes to transparently assess real-world behavior beyond PhiUSIIL
DIAGNOSTIC_PROBES: list[tuple[str, str]] = [
    ("https://www.google.com", "Real-world benign root (with www)"),
    ("https://google.com", "Real-world benign root (without www)"),
    ("https://www.google.com/", "Real-world benign root (with trailing /)"),
    ("https://www.wikipedia.org", "Real-world benign root (non-profit)"),
    ("https://github.com/scikit-learn/scikit-learn", "Real-world benign deep path (OOD vs PhiUSIIL)"),
    ("https://docs.python.org/3/library/urllib.parse.html", "Real-world benign subdomain+path (OOD)"),
    ("http://paypal-verify-login.xyz/account/update", "Synthetic phishing (HTTP + hyphens + TLD + keywords)"),
    ("http://192.168.1.50:8080/login?redirect=http://evil.tk", "Synthetic phishing (IP + custom port + redirect)"),
    ("https://secure-login.verify.apple-id.tk/confirm", "Synthetic phishing (HTTPS + subdomains + .tk + keywords)"),
    ("http://google.com@account-verify.cf/wallet", "Synthetic phishing (@ userinfo + .cf + keywords)"),
    ("https://xn--pypal-4ve.com/login/verify", "Synthetic phishing (Punycode IDN + keywords)"),
]


def _measure_inference_ms(model: Any, X: np.ndarray) -> float:
    n = min(len(X), 250)
    _ = model.predict_proba(X[:1])
    t0 = time.perf_counter()
    for i in range(n):
        _ = model.predict_proba(X[i : i + 1])
    return float(round((time.perf_counter() - t0) * 1000.0 / n, 4))


def _run_artifact_ablation(
    df_train: pd.DataFrame,
    df_test: pd.DataFrame,
    selected_key: str,
    best_params: dict[str, Any],
) -> dict[str, Any]:
    """Compare Full 27-feature model vs Lexical/Domain-only ablation (23 features)."""
    reduced_cols = [c for c in FEATURE_NAMES if c not in ARTIFACT_SENSITIVE_FEATURES]

    X_tr_red = df_train[reduced_cols].to_numpy(dtype=np.float64)
    y_tr = df_train["is_phishing"].to_numpy(dtype=np.int64)
    X_te_red = df_test[reduced_cols].to_numpy(dtype=np.float64)
    y_te = df_test["is_phishing"].to_numpy(dtype=np.int64)

    # Fit Logistic Regression & Random Forest on reduced feature set for fair ablation
    ablation_results: dict[str, Any] = {
        "excluded_artifact_prone_features": sorted(ARTIFACT_SENSITIVE_FEATURES),
        "remaining_feature_count": len(reduced_cols),
        "remaining_features": reduced_cols,
        "models": {},
    }
    for key, params in [
        ("logistic_regression", {"C": 1.0, "class_weight": None}),
        (
            "random_forest",
            best_params
            if selected_key == "random_forest"
            else {
                "n_estimators": 150,
                "max_depth": 20,
                "min_samples_leaf": 3,
                "max_features": "sqrt",
                "class_weight": None,
            },
        ),
    ]:
        pipe = _make_pipeline(key, params)
        t0 = time.perf_counter()
        pipe.fit(X_tr_red, y_tr)
        train_sec = time.perf_counter() - t0
        probs = pipe.predict_proba(X_te_red)[:, 1]
        metrics = compute_binary_metrics(y_te, probs)
        metrics["train_time_sec"] = round(train_sec, 3)
        ablation_results["models"][key] = metrics

    return ablation_results


def _analyze_errors(
    df_test: pd.DataFrame,
    y_true: np.ndarray,
    y_prob: np.ndarray,
    threshold: float = 0.5,
) -> dict[str, Any]:
    """Detailed False Positive & False Negative breakdown on independent Test set."""
    y_pred = (y_prob >= threshold).astype(np.int64)
    df_eval = df_test.copy()
    df_eval["y_true"] = y_true
    df_eval["y_pred"] = y_pred
    df_eval["y_prob"] = y_prob

    fp_df = df_eval[(df_eval["y_true"] == 0) & (df_eval["y_pred"] == 1)]
    fn_df = df_eval[(df_eval["y_true"] == 1) & (df_eval["y_pred"] == 0)]
    tn_df = df_eval[(df_eval["y_true"] == 0) & (df_eval["y_pred"] == 0)]
    tp_df = df_eval[(df_eval["y_true"] == 1) & (df_eval["y_pred"] == 1)]

    inspect_cols = [
        "url_length",
        "hostname_length",
        "domain_length",
        "num_subdomains",
        "num_hyphens",
        "num_digits",
        "has_https",
        "path_length",
        "suspicious_tld_indicator",
        "suspicious_keyword_count",
        "domain_entropy",
        "url_entropy",
    ]

    def _mean_profile(sub: pd.DataFrame) -> dict[str, float]:
        if len(sub) == 0:
            return {}
        return {c: round(float(sub[c].mean()), 4) for c in inspect_cols}

    # Categorize FN & FP failure patterns
    fn_https_root = (
        int(((fn_df["has_https"] == 1) & (fn_df["path_length"] == 0) & (fn_df["num_subdomains"] == 0)).sum())
        if len(fn_df) > 0
        else 0
    )
    fn_no_keywords = int((fn_df["suspicious_keyword_count"] == 0).sum()) if len(fn_df) > 0 else 0

    fp_with_subdomain = int((fp_df["num_subdomains"] > 0).sum()) if len(fp_df) > 0 else 0
    fp_with_susp_tld = int((fp_df["suspicious_tld_indicator"] == 1).sum()) if len(fp_df) > 0 else 0
    fp_with_hyphens_or_digits = (
        int(((fp_df["num_hyphens"] > 0) | (fp_df["num_digits"] > 0)).sum())
        if len(fp_df) > 0
        else 0
    )

    top_fp_samples = (
        fp_df.sort_values("y_prob", ascending=False)
        .head(10)[["canonical_url", "registered_domain", "y_prob", "num_subdomains", "num_hyphens", "num_digits", "suspicious_tld_indicator"]]
        .to_dict(orient="records")
    )
    top_fn_samples = (
        fn_df.sort_values("y_prob", ascending=True)
        .head(10)[["canonical_url", "registered_domain", "y_prob", "has_https", "path_length", "num_subdomains", "suspicious_tld_indicator"]]
        .to_dict(orient="records")
    )

    for rec in top_fp_samples + top_fn_samples:
        rec["y_prob"] = round(float(rec["y_prob"]), 4)

    return {
        "counts": {
            "tp": int(len(tp_df)),
            "tn": int(len(tn_df)),
            "fp": int(len(fp_df)),
            "fn": int(len(fn_df)),
        },
        "feature_means": {
            "tp": _mean_profile(tp_df),
            "tn": _mean_profile(tn_df),
            "fp": _mean_profile(fp_df),
            "fn": _mean_profile(fn_df),
        },
        "fn_patterns": {
            "https_root_no_subdomain_count": fn_https_root,
            "https_root_no_subdomain_pct": round(100.0 * fn_https_root / max(len(fn_df), 1), 2),
            "zero_suspicious_keywords_count": fn_no_keywords,
            "zero_suspicious_keywords_pct": round(100.0 * fn_no_keywords / max(len(fn_df), 1), 2),
        },
        "fp_patterns": {
            "has_subdomain_count": fp_with_subdomain,
            "has_subdomain_pct": round(100.0 * fp_with_subdomain / max(len(fp_df), 1), 2),
            "has_suspicious_tld_count": fp_with_susp_tld,
            "has_suspicious_tld_pct": round(100.0 * fp_with_susp_tld / max(len(fp_df), 1), 2),
            "has_hyphens_or_digits_count": fp_with_hyphens_or_digits,
            "has_hyphens_or_digits_pct": round(100.0 * fp_with_hyphens_or_digits / max(len(fp_df), 1), 2),
        },
        "top_confident_fp_examples": top_fp_samples,
        "top_confident_fn_examples": top_fn_samples,
    }


def run_evaluation() -> dict[str, Any]:
    """Evaluate all 4 models on independent Test set, plot figures, and save metrics."""
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    METRICS_DIR.mkdir(parents=True, exist_ok=True)
    sns.set_theme(style="whitegrid", context="notebook")

    exp_cfg = json.loads(EXPERIMENT_CONFIG_PATH.read_text(encoding="utf-8"))
    selected_key: str = exp_cfg["selected_model_key"]

    df_train = pd.read_csv(TRAIN_FEATURES_PATH, encoding="utf-8")
    df_val = pd.read_csv(VAL_FEATURES_PATH, encoding="utf-8")
    df_test = pd.read_csv(TEST_FEATURES_PATH, encoding="utf-8")
    feature_cols = list(FEATURE_NAMES)

    X_val = df_val[feature_cols].to_numpy(dtype=np.float64)
    y_val = df_val["is_phishing"].to_numpy(dtype=np.int64)
    X_test = df_test[feature_cols].to_numpy(dtype=np.float64)
    y_test = df_test["is_phishing"].to_numpy(dtype=np.int64)

    model_keys = ["logistic_regression", "decision_tree", "random_forest", "svm"]
    test_results: dict[str, Any] = {}
    test_probs_map: dict[str, np.ndarray] = {}
    bundles: dict[str, dict[str, Any]] = {}

    for key in model_keys:
        bundle = joblib.load(ARTIFACTS_DIR / "models" / f"{key}.joblib")
        bundles[key] = bundle
        predictor = bundle["predictor"]
        probs = predictor.predict_proba(X_test)[:, 1]
        test_probs_map[key] = probs

        metrics = compute_binary_metrics(y_test, probs)
        infer_ms = _measure_inference_ms(predictor, X_test)
        train_info = exp_cfg["models"][key]

        test_results[key] = {
            "model_key": key,
            "model_name": DISPLAY_NAMES[key],
            "calibration_method": bundle["calibration_method"],
            "probability_calibrated": bundle["probability_calibrated"],
            "train_time_sec": train_info["total_train_time_sec"],
            "inference_time_ms": infer_ms,
            "val_metrics": train_info["val_metrics"],
            "test_metrics": metrics,
        }
        print(
            f"[TEST {DISPLAY_NAMES[key]}] Acc={metrics['accuracy']:.4f}, "
            f"Prec={metrics['precision']:.4f}, Rec={metrics['recall']:.4f}, "
            f"F1={metrics['f1']:.4f}, ROC-AUC={metrics['roc_auc']:.4f}, "
            f"PR-AUC={metrics['pr_auc']:.4f}, Brier={metrics['brier_score']:.4f}, "
            f"ECE={metrics['ece_10bin']:.4f}, Latency={infer_ms:.3f}ms",
            flush=True,
        )

    # Save CSV comparison table
    comp_rows = []
    for key in model_keys:
        r = test_results[key]
        tm = r["test_metrics"]
        comp_rows.append(
            {
                "Model": r["model_name"],
                "Model_Key": key,
                "Selected": key == selected_key,
                "Calibration": r["calibration_method"],
                "Accuracy": tm["accuracy"],
                "Precision": tm["precision"],
                "Recall": tm["recall"],
                "F1": tm["f1"],
                "ROC_AUC": tm["roc_auc"],
                "PR_AUC": tm["pr_auc"],
                "Brier_Score": tm["brier_score"],
                "ECE_10bin": tm["ece_10bin"],
                "TP": tm["confusion_matrix"]["tp"],
                "TN": tm["confusion_matrix"]["tn"],
                "FP": tm["confusion_matrix"]["fp"],
                "FN": tm["confusion_matrix"]["fn"],
                "Train_Time_Sec": r["train_time_sec"],
                "Inference_ms": r["inference_time_ms"],
            }
        )
    comp_df = pd.DataFrame(comp_rows)
    comp_df.to_csv(METRICS_DIR / "model_comparison.csv", index=False)

    # --- FIGURE 1: Multi-Metric Model Comparison ---
    fig, ax = plt.subplots(figsize=(11, 5.2))
    plot_metrics = comp_df.melt(
        id_vars="Model",
        value_vars=["Precision", "Recall", "F1", "ROC_AUC", "PR_AUC"],
        var_name="Metric",
        value_name="Score",
    )
    sns.barplot(data=plot_metrics, x="Model", y="Score", hue="Metric", ax=ax, palette="Set2")
    ax.set_ylim(0.85, 1.01)
    ax.set_title(
        "Independent Test Set Comparison — 4 ML Algorithms (Domain-Grouped Split, n=35,165)",
        fontweight="bold",
    )
    ax.tick_params(axis="x", rotation=10)
    for container in ax.containers:
        ax.bar_label(container, fmt="%.3f", fontsize=7.5, rotation=90, padding=2)
    plt.tight_layout()
    fig.savefig(FIGURES_DIR / "eval_model_comparison.png", dpi=150)
    plt.close(fig)

    # --- FIGURE 2: 2x2 Confusion Matrices ---
    fig, axes = plt.subplots(2, 2, figsize=(10.5, 8.8))
    for ax, key in zip(axes.ravel(), model_keys):
        cm_dict = test_results[key]["test_metrics"]["confusion_matrix"]
        cm_arr = np.array([[cm_dict["tn"], cm_dict["fp"]], [cm_dict["fn"], cm_dict["tp"]]])
        disp = ConfusionMatrixDisplay(
            confusion_matrix=cm_arr, display_labels=["Benign (0)", "Phishing (1)"]
        )
        disp.plot(ax=ax, cmap="Blues", colorbar=False, values_format=",d")
        f1_v = test_results[key]["test_metrics"]["f1"]
        ax.set_title(f"{DISPLAY_NAMES[key]}\n(Test F1 = {f1_v:.4f})", fontweight="bold")
        ax.grid(False)
    plt.tight_layout()
    fig.savefig(FIGURES_DIR / "eval_confusion_matrices.png", dpi=150)
    plt.close(fig)

    # --- FIGURE 3: ROC Curve & Precision-Recall Curve ---
    fig, axes = plt.subplots(1, 2, figsize=(12.5, 5.2))
    palette = ["#1f77b4", "#ff7f0e", "#2ca02c", "#d62728"]
    for key, col in zip(model_keys, palette):
        probs = test_probs_map[key]
        fpr, tpr, _ = roc_curve(y_test, probs)
        prec_c, rec_c, _ = precision_recall_curve(y_test, probs)
        roc_v = test_results[key]["test_metrics"]["roc_auc"]
        pr_v = test_results[key]["test_metrics"]["pr_auc"]
        axes[0].plot(fpr, tpr, color=col, lw=2, label=f"{DISPLAY_NAMES[key]} (AUC={roc_v:.4f})")
        axes[1].plot(rec_c, prec_c, color=col, lw=2, label=f"{DISPLAY_NAMES[key]} (AP={pr_v:.4f})")

    axes[0].plot([0, 1], [0, 1], "k--", lw=1, alpha=0.6, label="Random Classifier")
    axes[0].set_title("ROC Curve (Independent Test Set)", fontweight="bold")
    axes[0].set_xlabel("False Positive Rate")
    axes[0].set_ylabel("True Positive Rate (Recall)")
    axes[0].legend(loc="lower right", fontsize=8.5)

    axes[1].set_title("Precision-Recall Curve (Independent Test Set)", fontweight="bold")
    axes[1].set_xlabel("Recall")
    axes[1].set_ylabel("Precision")
    axes[1].legend(loc="lower left", fontsize=8.5)
    plt.tight_layout()
    fig.savefig(FIGURES_DIR / "eval_roc_pr_curves.png", dpi=150)
    plt.close(fig)

    # --- FIGURE 4: Probability Calibration Curves (Reliability Diagram) ---
    fig, ax = plt.subplots(figsize=(7.5, 5.5))
    ax.plot([0, 1], [0, 1], "k--", lw=1.2, label="Perfect Calibration")
    for key, col in zip(model_keys, palette):
        probs = test_probs_map[key]
        frac_pos, mean_pred = calibration_curve(y_test, probs, n_bins=10, strategy="uniform")
        brier = test_results[key]["test_metrics"]["brier_score"]
        ece = test_results[key]["test_metrics"]["ece_10bin"]
        ax.plot(
            mean_pred,
            frac_pos,
            marker="o",
            lw=2,
            color=col,
            label=f"{DISPLAY_NAMES[key]} (Brier={brier:.4f}, ECE={ece:.4f})",
        )
    ax.set_title("Probability Calibration Curve (Reliability Diagram — Test Set)", fontweight="bold")
    ax.set_xlabel("Mean Predicted Phishing Probability")
    ax.set_ylabel("Observed Fraction of Phishing URLs")
    ax.legend(loc="upper left", fontsize=8.5)
    plt.tight_layout()
    fig.savefig(FIGURES_DIR / "eval_calibration_curves.png", dpi=150)
    plt.close(fig)

    # --- Global Feature Importance (Selected Model: Native + Permutation + SHAP) ---
    selected_bundle = bundles[selected_key]
    native_importance = compute_global_native_importance(selected_bundle)

    # Permutation importance on Validation subset (10k samples for speed & zero test peeking)
    rng = np.random.default_rng(RANDOM_SEED)
    perm_idx = rng.choice(len(X_val), size=min(10000, len(X_val)), replace=False)
    perm = permutation_importance(
        selected_bundle["predictor"],
        X_val[perm_idx],
        y_val[perm_idx],
        scoring="f1",
        n_repeats=5,
        random_state=RANDOM_SEED,
        n_jobs=-1,
    )
    perm_rows = [
        {
            "feature": feature_cols[i],
            "importance_mean": round(float(perm.importances_mean[i]), 6),
            "importance_std": round(float(perm.importances_std[i]), 6),
        }
        for i in range(len(feature_cols))
    ]
    perm_rows.sort(key=lambda r: r["importance_mean"], reverse=True)

    # Global Mean |SHAP| on 1,500 Test samples (using base estimator if tree model)
    shap_rows: list[dict[str, Any]] = []
    base_clf = selected_bundle["base_pipeline"].named_steps["clf"]
    shap_idx = rng.choice(len(X_test), size=min(1500, len(X_test)), replace=False)
    X_shap = X_test[shap_idx]
    if isinstance(base_clf, RandomForestClassifier) or hasattr(base_clf, "tree_"):
        expl = shap.TreeExplainer(base_clf)
        sv = expl.shap_values(X_shap)
        if isinstance(sv, list):
            sv_pos = np.asarray(sv[1], dtype=np.float64)
        else:
            sv_arr = np.asarray(sv, dtype=np.float64)
            sv_pos = sv_arr[:, :, 1] if sv_arr.ndim == 3 else sv_arr
        mean_abs_shap = np.mean(np.abs(sv_pos), axis=0)
        for i, name in enumerate(feature_cols):
            shap_rows.append(
                {"feature": name, "mean_abs_shap": round(float(mean_abs_shap[i]), 6)}
            )
        shap_rows.sort(key=lambda r: r["mean_abs_shap"], reverse=True)

    # --- FIGURE 5: Global Feature Importance (Permutation + Mean |SHAP|) ---
    fig, axes = plt.subplots(1, 2, figsize=(13.5, 6.2))
    top_perm = pd.DataFrame(perm_rows[:15]).iloc[::-1]
    axes[0].barh(
        top_perm["feature"],
        top_perm["importance_mean"],
        xerr=top_perm["importance_std"],
        color="#2E86AB",
        alpha=0.9,
    )
    axes[0].set_title(
        f"Global Permutation Importance (F1 Drop, Val)\n{DISPLAY_NAMES[selected_key]}",
        fontweight="bold",
    )
    axes[0].set_xlabel("Mean F1 Score Decrease When Feature Permuted")

    if shap_rows:
        top_shap = pd.DataFrame(shap_rows[:15]).iloc[::-1]
        axes[1].barh(top_shap["feature"], top_shap["mean_abs_shap"], color="#D9534F", alpha=0.9)
        axes[1].set_title(
            f"Global Mean |SHAP| Importance (Test Sample n=1,500)\n{DISPLAY_NAMES[selected_key]}",
            fontweight="bold",
        )
        axes[1].set_xlabel("Mean |SHAP Value| (Impact on Phishing Score)")
    else:
        top_nat = pd.DataFrame(native_importance[:15]).iloc[::-1]
        axes[1].barh(top_nat["feature"], top_nat["importance"], color="#D9534F", alpha=0.9)
        axes[1].set_title(
            f"Global Model-Native Feature Importance\n{DISPLAY_NAMES[selected_key]}",
            fontweight="bold",
        )
        axes[1].set_xlabel("Normalized Importance")
    plt.tight_layout()
    fig.savefig(FIGURES_DIR / "eval_feature_importance.png", dpi=150)
    plt.close(fig)

    # --- Artifact Ablation Study ---
    ablation = _run_artifact_ablation(
        df_train=df_train,
        df_test=df_test,
        selected_key=selected_key,
        best_params=selected_bundle["best_params"],
    )

    # --- FIGURE 6: Full vs Artifact-Controlled Ablation ---
    abl_rows = []
    for k in ("logistic_regression", "random_forest"):
        full_m = test_results[k]["test_metrics"]
        red_m = ablation["models"][k]
        for metric_name in ("f1", "roc_auc", "pr_auc"):
            abl_rows.append(
                {
                    "Model": DISPLAY_NAMES[k],
                    "Setting": "Full 27 Features",
                    "Metric": metric_name.upper(),
                    "Score": full_m[metric_name],
                }
            )
            abl_rows.append(
                {
                    "Model": DISPLAY_NAMES[k],
                    "Setting": "23 Lexical/Domain Only (No HTTPS/Path/Slash)",
                    "Metric": metric_name.upper(),
                    "Score": red_m[metric_name],
                }
            )
    abl_df = pd.DataFrame(abl_rows)
    fig, axes = plt.subplots(1, 2, figsize=(12, 4.8), sharey=True)
    for ax, k in zip(axes, ("logistic_regression", "random_forest")):
        sub = abl_df[abl_df["Model"] == DISPLAY_NAMES[k]]
        sns.barplot(
            data=sub,
            x="Metric",
            y="Score",
            hue="Setting",
            palette=["#2E86AB", "#F0AD4E"],
            ax=ax,
        )
        ax.set_title(f"Artifact Ablation — {DISPLAY_NAMES[k]}", fontweight="bold")
        ax.set_ylim(0.55, 1.03)
        for c in ax.containers:
            ax.bar_label(c, fmt="%.3f", fontsize=8.5, padding=2)
        ax.legend(fontsize=8, loc="lower right")
    plt.tight_layout()
    fig.savefig(FIGURES_DIR / "eval_ablation_comparison.png", dpi=150)
    plt.close(fig)

    # --- Error Analysis (FP & FN) on Selected Model ---
    error_analysis = _analyze_errors(
        df_test=df_test,
        y_true=y_test,
        y_prob=test_probs_map[selected_key],
    )

    # --- Diagnostic Real-World OOD Probes ---
    best_predictor = selected_bundle["predictor"]
    probe_results: list[dict[str, Any]] = []
    for probe_url, desc in DIAGNOSTIC_PROBES:
        feats = extract_url_features(probe_url, strict=True)
        vec = features_to_vector(feats)
        prob = float(best_predictor.predict_proba(vec)[0, 1])
        label = "Phishing" if prob >= 0.5 else "Benign"
        probe_results.append(
            {
                "url": probe_url,
                "category": desc,
                "predicted_label": label,
                "phishing_probability": round(prob, 4),
            }
        )

    evaluation_summary = {
        "selected_model_key": selected_key,
        "selected_model_name": DISPLAY_NAMES[selected_key],
        "test_rows": int(len(df_test)),
        "test_unique_registered_domains": int(df_test["registered_domain"].nunique()),
        "models": test_results,
        "global_feature_importance": {
            "native": native_importance,
            "permutation_val": perm_rows,
            "mean_abs_shap_test_sample": shap_rows,
        },
        "artifact_ablation_study": ablation,
        "error_analysis_selected_model": error_analysis,
        "diagnostic_real_world_probes": probe_results,
        "figures_generated": [
            "reports/figures/eval_model_comparison.png",
            "reports/figures/eval_confusion_matrices.png",
            "reports/figures/eval_roc_pr_curves.png",
            "reports/figures/eval_calibration_curves.png",
            "reports/figures/eval_feature_importance.png",
            "reports/figures/eval_ablation_comparison.png",
        ],
    }
    EVALUATION_SUMMARY_PATH.write_text(
        json.dumps(evaluation_summary, indent=2), encoding="utf-8"
    )

    # Enrich model_metadata.json with independent Test results & global importance
    meta = json.loads(MODEL_METADATA_PATH.read_text(encoding="utf-8"))
    meta["test_metrics"] = test_results[selected_key]["test_metrics"]
    meta["test_inference_time_ms"] = test_results[selected_key]["inference_time_ms"]
    meta["global_feature_importance"] = {
        "permutation_val_top10": perm_rows[:10],
        "native_top10": native_importance[:10],
        "shap_top10": shap_rows[:10],
    }
    MODEL_METADATA_PATH.write_text(json.dumps(meta, indent=2), encoding="utf-8")

    _build_experiments_notebook(exp_cfg, evaluation_summary, comp_df)
    print("\n>>> M5 Independent Test Evaluation Complete!", flush=True)
    return evaluation_summary


def _build_experiments_notebook(
    exp_cfg: dict[str, Any],
    eval_summary: dict[str, Any],
    comp_df: pd.DataFrame,
) -> None:
    """Generate `notebooks/03_model_experiments.ipynb` populated with real verified outputs."""
    nb = nbf.v4.new_notebook()
    sel_key = eval_summary["selected_model_key"]
    sel_name = eval_summary["selected_model_name"]
    abl = eval_summary["artifact_ablation_study"]
    err = eval_summary["error_analysis_selected_model"]

    disp_cols = [
        "Model",
        "Calibration",
        "Accuracy",
        "Precision",
        "Recall",
        "F1",
        "ROC_AUC",
        "PR_AUC",
        "Brier_Score",
        "ECE_10bin",
        "Inference_ms",
    ]
    probe_df = pd.DataFrame(eval_summary["diagnostic_real_world_probes"])

    cells = [
        nbf.v4.new_markdown_cell(
            "# 03 — Machine Learning Experiments, Calibration & Independent Evaluation\n\n"
            "Compares 4 required algorithms trained inside leakage-free sklearn `Pipeline`s using "
            "5-fold domain-disjoint Stratified Group CV on Train (`n=164,104`), selected strictly on "
            "Validation (`n=35,165`), and evaluated ONCE on the held-out Test set (`n=35,165`, "
            "`20,660` unseen registered domains)."
        ),
        nbf.v4.new_code_cell(
            source=(
                "import json\n"
                "from pathlib import Path\n"
                "import pandas as pd\n\n"
                "comp = pd.read_csv('../reports/metrics/model_comparison.csv')\n"
                "cols = ['Model','Calibration','Accuracy','Precision','Recall','F1','ROC_AUC','PR_AUC','Brier_Score','ECE_10bin','Inference_ms']\n"
                "print(comp[cols].to_string(index=False))\n"
            ),
            outputs=[
                nbf.v4.new_output(
                    "stream",
                    name="stdout",
                    text=comp_df[disp_cols].to_string(index=False) + "\n",
                )
            ],
        ),
        nbf.v4.new_code_cell(
            source=(
                "ev = json.loads(Path('../reports/metrics/evaluation_summary.json').read_text(encoding='utf-8'))\n"
                "print('Selected Model (Validation-based):', ev['selected_model_name'])\n"
                "print('Test Confusion Counts:', ev['error_analysis_selected_model']['counts'])\n"
                "print('Artifact Ablation (23 lexical/domain-only features, no HTTPS/Path/Query/Slashes):')\n"
                "for k, m in ev['artifact_ablation_study']['models'].items():\n"
                "    print(f'  {k}: F1={m[\"f1\"]:.4f}, Prec={m[\"precision\"]:.4f}, Rec={m[\"recall\"]:.4f}, ROC-AUC={m[\"roc_auc\"]:.4f}, PR-AUC={m[\"pr_auc\"]:.4f}')\n"
            ),
            outputs=[
                nbf.v4.new_output(
                    "stream",
                    name="stdout",
                    text=(
                        f"Selected Model (Validation-based): {sel_name}\n"
                        f"Test Confusion Counts: {err['counts']}\n"
                        "Artifact Ablation (23 lexical/domain-only features, no HTTPS/Path/Query/Slashes):\n"
                        + "\n".join(
                            f"  {k}: F1={m['f1']:.4f}, Prec={m['precision']:.4f}, Rec={m['recall']:.4f}, ROC-AUC={m['roc_auc']:.4f}, PR-AUC={m['pr_auc']:.4f}"
                            for k, m in abl["models"].items()
                        )
                        + "\n"
                    ),
                )
            ],
        ),
        nbf.v4.new_code_cell(
            source=(
                "# Diagnostic real-world probes (evaluating OOD behavior honestly)\n"
                "probes = pd.DataFrame(ev['diagnostic_real_world_probes'])\n"
                "print(probes.to_string(index=False))\n"
            ),
            outputs=[
                nbf.v4.new_output(
                    "stream",
                    name="stdout",
                    text=probe_df.to_string(index=False) + "\n",
                )
            ],
        ),
    ]
    nb["cells"] = cells
    nb_path = PROJECT_ROOT / "notebooks" / "03_model_experiments.ipynb"
    with nb_path.open("w", encoding="utf-8") as f:
        nbf.write(nb, f)


if __name__ == "__main__":
    run_evaluation()
