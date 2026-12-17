"""Model explainability module (Global & Local feature attributions) for SafeWeb AI.

Distinguishes strictly between:
- Global feature importance (model-level behavior across a dataset).
- Local feature contribution (how each feature shifted the score of ONE specific URL).

Uses SHAP TreeExplainer for tree-based models (Random Forest, Decision Tree) and
exact standardized linear attribution for linear models (Logistic Regression, LinearSVC),
avoiding forced or incompatible explainers.
"""

from __future__ import annotations

from threading import Lock
from typing import Any

import numpy as np
import shap
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC
from sklearn.tree import DecisionTreeClassifier

from src.features.config import FEATURE_NAMES

EXPLANATION_NOTE: str = (
    "Contributions explain the base estimator before any calibration. They shift its "
    "statistical score for the input URL. A large positive contribution reflects learned "
    "association with phishing patterns in training data and is not direct proof of malicious intent."
)


def build_notable_signals(features: dict[str, int | float]) -> list[dict[str, str]]:
    """Produce factual, scientifically neutral observations from extracted URL features."""
    signals: list[dict[str, str]] = []

    if features.get("has_ip_address", 0) == 1:
        signals.append(
            {
                "signal": "IP Address Host",
                "severity": "high",
                "detail": "URL uses a numeric/encoded IP address instead of a registered domain name.",
            }
        )
    if features.get("has_at_symbol", 0) == 1:
        signals.append(
            {
                "signal": "'@' Userinfo Symbol Detected",
                "severity": "high",
                "detail": "Contains '@' which can obscure the actual destination host.",
            }
        )
    if features.get("has_punycode", 0) == 1:
        signals.append(
            {
                "signal": "IDN / Punycode Domain",
                "severity": "medium",
                "detail": "Hostname contains non-ASCII or 'xn--' Punycode labels (verify against homograph spoofing).",
            }
        )
    if features.get("has_suspicious_redirect_pattern", 0) == 1:
        signals.append(
            {
                "signal": "Redirect Pattern Observed",
                "severity": "high",
                "detail": "Contains '//' beyond scheme, an embedded URL, or redirect query parameters.",
            }
        )
    if features.get("has_custom_port", 0) == 1:
        signals.append(
            {
                "signal": "Non-Standard Port",
                "severity": "medium",
                "detail": "Explicit non-default port detected in URL authority.",
            }
        )
    if features.get("suspicious_tld_indicator", 0) == 1:
        signals.append(
            {
                "signal": "Higher-Abuse TLD Category",
                "severity": "medium",
                "detail": "Top-level domain appears on static list of frequently abused TLDs (not conclusive alone).",
            }
        )
    if features.get("has_https", 1) == 0:
        signals.append(
            {
                "signal": "No Explicit HTTPS Scheme",
                "severity": "medium",
                "detail": "URL uses HTTP or omits scheme; note that HTTPS alone never guarantees safety.",
            }
        )
    kw_count = int(features.get("suspicious_keyword_count", 0))
    if kw_count > 0:
        signals.append(
            {
                "signal": f"Sensitive Lure Keywords ({kw_count})",
                "severity": "medium" if kw_count == 1 else "high",
                "detail": (
                    f"Matched {kw_count} keyword(s) from the configured security-lure list "
                    "(common in both legitimate auth pages and phishing lures)."
                ),
            }
        )
    if int(features.get("num_subdomains", 0)) >= 2:
        signals.append(
            {
                "signal": f"Deep Subdomain Nesting ({int(features['num_subdomains'])})",
                "severity": "medium",
                "detail": "Multiple subdomain levels precede the registered domain.",
            }
        )
    if features.get("has_encoded_characters", 0) == 1:
        signals.append(
            {
                "signal": "Percent-Encoded Characters",
                "severity": "low",
                "detail": "URL contains %XX percent-encoding sequences.",
            }
        )
    if float(features.get("url_length", 0)) > 75:
        signals.append(
            {
                "signal": f"Extended URL Length ({int(features['url_length'])} chars)",
                "severity": "low",
                "detail": "URL length exceeds typical root domain length (length alone is not proof of phishing).",
            }
        )

    return signals


class URLExplainer:
    """Computes local per-URL feature attributions compatible with the loaded model bundle."""

    def __init__(self, bundle: dict[str, Any]) -> None:
        self.model_key: str = bundle["model_key"]
        self.feature_names: list[str] = list(bundle.get("feature_names", FEATURE_NAMES))
        self.base_pipeline: Pipeline = bundle["base_pipeline"]
        self.clf = self.base_pipeline.named_steps["clf"]
        self.scaler = self.base_pipeline.named_steps.get("scaler")
        self._is_tree: bool = isinstance(self.clf, (RandomForestClassifier, DecisionTreeClassifier))
        self._tree_explainer: shap.TreeExplainer | None = None
        self._explainer_lock = Lock()

        if self._is_tree:
            self.method_name = "SHAP TreeExplainer (base tree model)"
        elif isinstance(self.clf, (LogisticRegression, LinearSVC)):
            self.method_name = "Standardized Linear Attribution (exact linear SHAP)"
        else:
            self.method_name = "Feature Value Profile (model-agnostic fallback)"

    def _get_tree_explainer(self) -> shap.TreeExplainer:
        """Lazily initialize SHAP TreeExplainer on first local explanation request."""
        if self._tree_explainer is None:
            with self._explainer_lock:
                if self._tree_explainer is None:
                    self._tree_explainer = shap.TreeExplainer(self.clf)
        return self._tree_explainer

    def explain_local(
        self,
        vector: np.ndarray,
        features: dict[str, int | float],
        top_k: int = 8,
    ) -> dict[str, Any]:
        """Compute local feature contributions for a single (1, 27) feature vector."""
        x_row = np.asarray(vector, dtype=np.float64).reshape(1, -1)
        base_value = 0.0
        contributions = np.zeros(len(self.feature_names), dtype=np.float64)

        if self._is_tree:
            tree_explainer = self._get_tree_explainer()
            shap_vals = tree_explainer.shap_values(x_row)
            # Handle shap output shapes across versions:
            # - ndarray (1, n_features, 2) -> take [0, :, 1]
            # - list of 2 arrays [(1, n_features), (1, n_features)] -> take [1][0]
            if isinstance(shap_vals, list):
                contributions = np.asarray(shap_vals[1], dtype=np.float64).reshape(-1)
            else:
                arr = np.asarray(shap_vals, dtype=np.float64)
                if arr.ndim == 3:
                    contributions = arr[0, :, 1]
                elif arr.ndim == 2:
                    contributions = arr[0]
                else:
                    contributions = arr.reshape(-1)

            exp_val = tree_explainer.expected_value
            if isinstance(exp_val, (list, np.ndarray)):
                ev_arr = np.asarray(exp_val, dtype=np.float64).reshape(-1)
                base_value = float(ev_arr[1] if len(ev_arr) > 1 else ev_arr[0])
            else:
                base_value = float(exp_val)

        elif isinstance(self.clf, (LogisticRegression, LinearSVC)):
            z = self.scaler.transform(x_row)[0] if self.scaler is not None else x_row[0]
            weights = np.asarray(self.clf.coef_, dtype=np.float64).reshape(-1)
            contributions = weights * z
            intercept = np.asarray(self.clf.intercept_, dtype=np.float64).reshape(-1)
            base_value = float(intercept[0])

        items: list[dict[str, Any]] = []
        for idx, name in enumerate(self.feature_names):
            c_val = float(contributions[idx])
            items.append(
                {
                    "feature": name,
                    "value": float(features[name]),
                    "contribution": round(c_val, 6),
                    "direction": (
                        "increases_phishing_score"
                        if c_val > 1e-6
                        else ("decreases_phishing_score" if c_val < -1e-6 else "neutral")
                    ),
                }
            )

        items.sort(key=lambda d: abs(d["contribution"]), reverse=True)
        return {
            "scope": "local_instance",
            "method": self.method_name,
            "score_space": ("tree_probability" if self._is_tree
                            else "log_odds" if isinstance(self.clf, LogisticRegression) else "margin"),
            "base_score": round(float(base_value + contributions.sum()), 6),
            "base_value": round(base_value, 6),
            "top_contributors": items[:top_k],
            "notable_signals": build_notable_signals(features),
            "interpretation_note": EXPLANATION_NOTE,
        }


def compute_global_native_importance(bundle: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract normalized global feature importance directly from a trained model bundle."""
    feature_names: list[str] = list(bundle.get("feature_names", FEATURE_NAMES))
    base_pipeline: Pipeline = bundle["base_pipeline"]
    clf = base_pipeline.named_steps["clf"]

    if hasattr(clf, "feature_importances_"):
        raw_imp = np.asarray(clf.feature_importances_, dtype=np.float64)
        source = "Gini / Mean Decrease in Impurity"
    elif hasattr(clf, "coef_"):
        raw_imp = np.abs(np.asarray(clf.coef_, dtype=np.float64).reshape(-1))
        source = "Absolute Standardized Coefficient |w|"
    else:
        raw_imp = np.zeros(len(feature_names), dtype=np.float64)
        source = "unavailable"

    total = float(raw_imp.sum())
    norm_imp = raw_imp / total if total > 0 else raw_imp

    rows = [
        {
            "feature": feature_names[i],
            "importance": round(float(norm_imp[i]), 6),
            "raw_value": round(float(raw_imp[i]), 6),
            "source": source,
        }
        for i in range(len(feature_names))
    ]
    rows.sort(key=lambda r: r["importance"], reverse=True)
    return rows
