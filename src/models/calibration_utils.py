"""Probability calibration and classification metric utilities for SafeWeb AI."""

from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    log_loss,
    precision_score,
    recall_score,
    roc_auc_score,
)


def expected_calibration_error(
    y_true: np.ndarray, y_prob: np.ndarray, n_bins: int = 10
) -> float:
    """Compute Expected Calibration Error (ECE) using uniform probability bins."""
    y_true_arr = np.asarray(y_true, dtype=np.float64)
    y_prob_arr = np.clip(np.asarray(y_prob, dtype=np.float64), 0.0, 1.0)
    bin_edges = np.linspace(0.0, 1.0, n_bins + 1)
    n = len(y_true_arr)
    if n == 0:
        return 0.0

    ece = 0.0
    for i in range(n_bins):
        low, high = bin_edges[i], bin_edges[i + 1]
        if i == n_bins - 1:
            mask = (y_prob_arr >= low) & (y_prob_arr <= high)
        else:
            mask = (y_prob_arr >= low) & (y_prob_arr < high)
        cnt = int(mask.sum())
        if cnt > 0:
            avg_conf = float(y_prob_arr[mask].mean())
            avg_acc = float(y_true_arr[mask].mean())
            ece += (cnt / n) * abs(avg_acc - avg_conf)
    return float(round(ece, 6))


def compute_binary_metrics(
    y_true: np.ndarray,
    y_prob: np.ndarray,
    threshold: float = 0.5,
) -> dict[str, Any]:
    """Compute complete suite of binary classification & calibration metrics."""
    y_true_arr = np.asarray(y_true, dtype=np.int64)
    y_prob_arr = np.clip(np.asarray(y_prob, dtype=np.float64), 0.0, 1.0)
    y_pred = (y_prob_arr >= threshold).astype(np.int64)

    tn, fp, fn, tp = confusion_matrix(y_true_arr, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / max(fp + tn, 1))
    fnr = float(fn / max(fn + tp, 1))

    return {
        "accuracy": float(round(accuracy_score(y_true_arr, y_pred), 6)),
        "precision": float(round(precision_score(y_true_arr, y_pred, zero_division=0), 6)),
        "recall": float(round(recall_score(y_true_arr, y_pred, zero_division=0), 6)),
        "f1": float(round(f1_score(y_true_arr, y_pred, zero_division=0), 6)),
        "roc_auc": float(round(roc_auc_score(y_true_arr, y_prob_arr), 6)),
        "pr_auc": float(round(average_precision_score(y_true_arr, y_prob_arr), 6)),
        "brier_score": float(round(brier_score_loss(y_true_arr, y_prob_arr), 6)),
        "log_loss": float(round(log_loss(y_true_arr, y_prob_arr, labels=[0, 1]), 6)),
        "ece_10bin": expected_calibration_error(y_true_arr, y_prob_arr, n_bins=10),
        "threshold": float(threshold),
        "confusion_matrix": {
            "tn": int(tn),
            "fp": int(fp),
            "fn": int(fn),
            "tp": int(tp),
        },
        "fpr": float(round(fpr, 6)),
        "fnr": float(round(fnr, 6)),
    }
