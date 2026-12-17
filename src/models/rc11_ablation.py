"""Controlled 3-way weighting ablation for RC11 + blind prospective temporal evaluation.

1. Weighting Ablation (frozen RC11 data, domain splits, seed=42, RF config, isotonic
   calibration, and validation threshold search held strictly constant):
   - uniform:               sample_weight = 1.0, class_weight = None
   - class_weight_balanced: sample_weight = None, class_weight = "balanced"
   - rc11_https_2p5:        sample_weight = 2.5 on 23,821 PhiUSIIL+EdgePhish HTTPS phishing rows

2. Blind Prospective Temporal Evaluation (data/prospective-2026-12.csv):
   - Evaluates all 3 weighting arms, all 4 frozen RC11 models, and legacy baselines
     (forest_rc5, decision_tree 1.0.0) on 800 unseen-domain URLs collected after
     RC11 freeze (zero domain overlap), with per-slice breakdown:
     benign_root_https, benign_deep_https, phishing_https, phishing_http.
"""

from __future__ import annotations

import json
from pathlib import Path
from time import perf_counter
from typing import Any

import joblib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.isotonic import IsotonicRegression
from sklearn.metrics import balanced_accuracy_score, matthews_corrcoef
from sklearn.pipeline import Pipeline
from threadpoolctl import threadpool_limits

from src.data.prospective import AUDIT_PATH as PROSPECTIVE_AUDIT, SNAPSHOT as PROSPECTIVE_CSV, sha256_file
from src.features.extended import NAMES as EXTENDED_NAMES, extended
from src.features.url_extractor import extract_features_from_parsed
from src.features.url_parser import parse_url
from src.models import rc10 as base
from src.models import rc11
from src.models.predictor import PhishingPredictor
from src.utils.config import BEST_MODEL_PATH, FIGURES_DIR, METRICS_DIR, PROJECT_ROOT

ABLATION_JSON: Path = METRICS_DIR / "rc11_weighting_ablation.json"
BLIND_JSON: Path = METRICS_DIR / "prospective_blind_2026_12.json"
ABLATION_FIG: Path = FIGURES_DIR / "eval_rc11_weighting_ablation.png"
BLIND_FIG: Path = FIGURES_DIR / "eval_prospective_blind.png"


def _evaluate_frame(
    frame: pd.DataFrame,
    scores: np.ndarray,
    threshold: float,
    deep_threshold: float | None,
) -> dict[str, Any]:
    eff_deep = threshold if deep_threshold is None else deep_threshold
    result = base.measure(frame, scores, threshold, eff_deep)
    pred = scores >= np.where(base.deep_https(frame), eff_deep, threshold)
    y = frame["is_phishing"].to_numpy(dtype=int)
    result.update(
        mcc=float(matthews_corrcoef(y, pred)),
        balanced_accuracy=float(balanced_accuracy_score(y, pred)),
    )
    return result


def _slice_breakdown(
    frame: pd.DataFrame,
    scores: np.ndarray,
    threshold: float,
    deep_threshold: float | None,
) -> dict[str, dict[str, Any]]:
    eff_deep = threshold if deep_threshold is None else deep_threshold
    pred = (scores >= np.where(base.deep_https(frame), eff_deep, threshold)).astype(int)
    out: dict[str, dict[str, Any]] = {}
    for slc, grp in frame.groupby("slice"):
        idx = grp.index.to_numpy()
        slc_pred = pred[idx]
        slc_scores = scores[idx]
        n = int(len(grp))
        is_phish = int(grp["is_phishing"].iloc[0]) == 1
        alerts = int(slc_pred.sum())
        if is_phish:
            out[str(slc)] = {
                "count": n,
                "detected_tp": alerts,
                "missed_fn": n - alerts,
                "recall": round(alerts / max(n, 1), 6),
                "mean_score": round(float(slc_scores.mean()), 6),
            }
        else:
            out[str(slc)] = {
                "count": n,
                "false_alarms_fp": alerts,
                "correct_tn": n - alerts,
                "fpr": round(alerts / max(n, 1), 6),
                "mean_score": round(float(slc_scores.mean()), 6),
            }
    return out


def load_prospective_features() -> tuple[pd.DataFrame, dict[str, Any]]:
    audit = json.loads(PROSPECTIVE_AUDIT.read_text(encoding="utf-8"))
    if sha256_file(PROSPECTIVE_CSV) != audit["snapshot_sha256"]:
        raise ValueError("Prospective snapshot SHA-256 mismatch")
    raw = pd.read_csv(PROSPECTIVE_CSV, keep_default_na=False)
    rows = []
    for row in raw.itertuples():
        parsed = parse_url(row.url, strict=True)
        feats = extended(parsed)
        rows.append(
            {
                "url": row.url,
                "registered_domain": parsed.registered_domain,
                "is_phishing": int(row.is_phishing),
                "source": row.source,
                "slice": row.slice,
                **feats,
            }
        )
    df = pd.DataFrame(rows).reset_index(drop=True)
    return df, audit


def evaluate_frozen_model_on_blind(
    label: str,
    model_path: Path,
    blind_df: pd.DataFrame,
) -> dict[str, Any]:
    pred = PhishingPredictor(model_path=model_path)
    if tuple(pred.bundle["feature_names"]) == EXTENDED_NAMES:
        x = blind_df[list(EXTENDED_NAMES)].to_numpy(dtype=float)
    else:
        feat_names = list(pred.bundle["feature_names"])
        rows = [extract_features_from_parsed(parse_url(u, strict=True)) for u in blind_df["url"]]
        x = np.array([[r[k] for k in feat_names] for r in rows], dtype=float)
    scores = pred._scores(x)
    overall = _evaluate_frame(blind_df, scores, pred.threshold, pred.deep_threshold)
    slices = _slice_breakdown(blind_df, scores, pred.threshold, pred.deep_threshold)
    return {
        "label": label,
        "model_key": pred.model_key,
        "model_name": pred.model_name,
        "model_version": pred.model_version,
        "num_features": len(pred.bundle["feature_names"]),
        "threshold": pred.threshold,
        "deep_threshold": pred.deep_threshold,
        "overall": overall,
        "slices": slices,
    }


def _plot_ablation(ablation_report: dict[str, Any]) -> None:
    arms = [
        ("uniform", "Trọng số đều (1.0)"),
        ("class_weight_balanced", 'class_weight="balanced"'),
        ("rc11_https_2p5", "RC11 (HTTPS phish 2.5×)"),
    ]
    sources = [
        ("phi", "PhiUSIIL"),
        ("edge", "EdgePhish"),
        ("phresh", "PhreshPhish"),
        ("prospective_blind", "Tập mù 12/2026"),
    ]
    metrics_cfg = [
        ("mcc", "MCC"),
        ("balanced_accuracy", "Balanced Accuracy"),
        ("pr_auc", "PR-AUC"),
    ]
    colors = ["#4A7FD1", "#E09132", "#0E8F74"]

    fig, axes = plt.subplots(1, 3, figsize=(15, 4.8), dpi=160)
    x = np.arange(len(sources))
    width = 0.25

    for ax, (m_key, m_title) in zip(axes, metrics_cfg):
        for idx, (arm_key, arm_label) in enumerate(arms):
            vals = []
            for s_key, _ in sources:
                if s_key == "prospective_blind":
                    vals.append(ablation_report["arms"][arm_key]["prospective_blind"]["overall"][m_key])
                else:
                    vals.append(ablation_report["arms"][arm_key]["test"][s_key][m_key])
            bars = ax.bar(x + (idx - 1) * width, vals, width, label=arm_label, color=colors[idx])
            for bar, val in zip(bars, vals):
                ax.text(
                    bar.get_x() + bar.get_width() / 2,
                    val + 0.008,
                    f"{val:.3f}",
                    ha="center",
                    va="bottom",
                    fontsize=7.5,
                    rotation=90,
                )
        ax.set_title(m_title, fontweight="bold")
        ax.set_xticks(x)
        ax.set_xticklabels([lbl for _, lbl in sources], rotation=15, ha="right")
        ax.set_ylim(0.0, 1.12)
        ax.grid(axis="y", linestyle="--", alpha=0.4)

    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", ncol=3, frameon=False, bbox_to_anchor=(0.5, 1.02))
    fig.suptitle(
        "So sánh 3 phương án đặt trọng số trên cùng dữ liệu & cấu hình Random Forest RC11",
        fontweight="bold",
        y=1.08,
    )
    plt.tight_layout()
    fig.savefig(ABLATION_FIG, dpi=160, bbox_inches="tight")
    plt.close(fig)


def _plot_blind(blind_report: dict[str, Any]) -> None:
    entries = blind_report["frozen_models"]
    names = [e["label"] for e in entries]
    mcc = [e["overall"]["mcc"] for e in entries]
    deep_fpr = [e["slices"]["benign_deep_https"]["fpr"] for e in entries]
    phish_https_rec = [e["slices"]["phishing_https"]["recall"] for e in entries]

    fig, axes = plt.subplots(1, 3, figsize=(15, 4.8), dpi=160)
    y = np.arange(len(names))
    bar_colors = ["#0E8F74" if e["model_key"] == "forest_rc11" else "#4A7FD1" for e in entries]

    panels = [
        (axes[0], mcc, "MCC tổng (cao hơn tốt hơn)", (0.0, 1.05)),
        (axes[1], deep_fpr, "FPR trên Benign HTTPS đường dẫn sâu (thấp hơn tốt hơn)", (0.0, 1.12)),
        (axes[2], phish_https_rec, "Recall trên Phishing HTTPS (cao hơn tốt hơn)", (0.0, 1.12)),
    ]
    for ax, vals, title, ylim in panels:
        bars = ax.barh(y, vals, color=bar_colors)
        ax.set_yticks(y)
        ax.set_yticklabels(names if ax is axes[0] else [""] * len(names))
        ax.invert_yaxis()
        ax.set_xlim(*ylim)
        ax.set_title(title, fontsize=10, fontweight="bold")
        ax.grid(axis="x", linestyle="--", alpha=0.4)
        for bar, val in zip(bars, vals):
            ax.text(val + 0.015, bar.get_y() + bar.get_height() / 2, f"{val:.3f}", va="center", fontsize=8.5)

    fig.suptitle(
        "Đánh giá mù theo thời gian trên 800 URL miền mới hoàn toàn (12/2026)",
        fontweight="bold",
        y=1.03,
    )
    plt.tight_layout()
    fig.savefig(BLIND_FIG, dpi=160, bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    METRICS_DIR.mkdir(parents=True, exist_ok=True)
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)

    print("1/3 Loading blind prospective temporal dataset...", flush=True)
    blind_df, blind_audit = load_prospective_features()
    print(f"Blind set loaded: {len(blind_df)} URLs ({blind_audit['slice_counts']})", flush=True)

    print("2/3 Loading frozen RC11 dataset and verifying domain disjointness...", flush=True)
    x, y, rc11_weights, cal, val, test = rc11.dataset()
    x_blind = base.inputs(blind_df)

    # Double-check zero overlap between blind domains and RC11 splits
    prior_domains = set(cal.registered_domain) | set(val.registered_domain) | set(test.registered_domain)
    if set(blind_df.registered_domain) & prior_domains:
        raise ValueError("Domain overlap between blind prospective set and RC11 splits!")

    arms_config = [
        (
            "uniform",
            "Trọng số đều (1.0)",
            None,
            np.ones(len(x), dtype=float),
        ),
        (
            "class_weight_balanced",
            'class_weight="balanced"',
            "balanced",
            None,
        ),
        (
            "rc11_https_2p5",
            "Trọng số RC11 (2.5× HTTPS phishing nguồn cũ)",
            None,
            rc11_weights,
        ),
    ]

    arm_results: dict[str, Any] = {}
    for arm_key, arm_desc, class_weight, sample_weight in arms_config:
        print(f"Training ablation arm: {arm_key}...", flush=True)
        clf = RandomForestClassifier(
            n_estimators=105,
            max_depth=24,
            min_samples_leaf=3,
            class_weight=class_weight,
            random_state=42,
            n_jobs=4,
        )
        model = Pipeline([("clf", clf)])
        t0 = perf_counter()
        if sample_weight is not None:
            model.fit(x, y, clf__sample_weight=sample_weight)
            eff_pos_share = float(sample_weight[y == 1].sum() / sample_weight.sum())
        else:
            model.fit(x, y)
            eff_pos_share = 0.5
        fit_sec = perf_counter() - t0

        iso = IsotonicRegression(out_of_bounds="clip").fit(
            model.predict_proba(base.inputs(cal))[:, 1],
            cal["is_phishing"].to_numpy(),
        )
        val_scores = iso.predict(model.predict_proba(base.inputs(val))[:, 1])
        val_eval_df = val.assign(score=val_scores)
        threshold, deep_threshold = base.select(val_eval_df)

        test_scores = iso.predict(model.predict_proba(base.inputs(test))[:, 1])
        test_eval_df = test.assign(score=test_scores)
        blind_scores = iso.predict(model.predict_proba(x_blind)[:, 1])

        per_source_test = {
            str(src): _evaluate_frame(grp, grp["score"].to_numpy(), threshold, deep_threshold)
            for src, grp in test_eval_df.groupby("source")
        }
        pooled_test = _evaluate_frame(test_eval_df, test_scores, threshold, deep_threshold)
        blind_overall = _evaluate_frame(blind_df, blind_scores, threshold, deep_threshold)
        blind_slices = _slice_breakdown(blind_df, blind_scores, threshold, deep_threshold)

        arm_results[arm_key] = {
            "description": arm_desc,
            "class_weight": class_weight,
            "effective_phishing_weight_share": round(eff_pos_share, 6),
            "fit_seconds": round(fit_sec, 2),
            "threshold": threshold,
            "deep_threshold": deep_threshold,
            "test": per_source_test,
            "pooled": pooled_test,
            "prospective_blind": {
                "overall": blind_overall,
                "slices": blind_slices,
            },
        }
        print(
            f"  {arm_key}: thr=({deep_threshold:.2f}/{threshold:.2f}) | "
            f"pooled MCC={pooled_test['mcc']:.4f} | blind MCC={blind_overall['mcc']:.4f}",
            flush=True,
        )

    # Reproducibility check: rc11_https_2p5 must reproduce frozen forest_rc11/tuned.json
    frozen_rc11 = json.loads(
        (PROJECT_ROOT / "experiments" / "1.1.0-rc11" / "forest_rc11" / "tuned.json").read_text(encoding="utf-8")
    )
    repro = arm_results["rc11_https_2p5"]
    if (
        repro["threshold"] != frozen_rc11["threshold"]
        or repro["deep_threshold"] != frozen_rc11["deep_threshold"]
        or abs(repro["pooled"]["mcc"] - frozen_rc11["pooled"]["mcc"]) > 1e-9
    ):
        raise AssertionError("rc11_https_2p5 arm did not reproduce frozen forest_rc11 exactly!")
    print("Reproducibility check PASSED: rc11_https_2p5 matches frozen forest_rc11 exactly.", flush=True)

    ablation_report = {
        "protocol": {
            "train_rows": int(len(x)),
            "calibration_rows": int(len(cal)),
            "validation_rows": int(len(val)),
            "test_rows": int(len(test)),
            "blind_rows": int(len(blind_df)),
            "blind_sha256": blind_audit["snapshot_sha256"],
            "model_config": {
                "algorithm": "RandomForestClassifier",
                "n_estimators": 105,
                "max_depth": 24,
                "min_samples_leaf": 3,
                "random_state": 42,
                "calibration": "isotonic_group_holdout",
                "threshold_selection": "rc10_validation_grid_search",
            },
            "reproduces_frozen_forest_rc11": True,
        },
        "arms": arm_results,
    }
    ABLATION_JSON.write_text(json.dumps(ablation_report, indent=2) + "\n", encoding="utf-8")

    print("3/3 Evaluating frozen RC11 models & legacy baselines on blind prospective set...", flush=True)
    frozen_specs = [
        ("Random Forest RC11", PROJECT_ROOT / "experiments/1.1.0-rc11/forest_rc11/model.joblib"),
        ("Decision Tree RC11", PROJECT_ROOT / "experiments/1.1.0-rc11/tree_rc11/model.joblib"),
        ("Logistic Regression RC11", PROJECT_ROOT / "experiments/1.1.0-rc11/lr_rc11/model.joblib"),
        ("LinearSVC RC11", PROJECT_ROOT / "experiments/1.1.0-rc11/svm_rc11/model.joblib"),
        ("Random Forest RC5", PROJECT_ROOT / "experiments/1.1.0-rc5/random_forest.joblib"),
        ("Decision Tree 1.0.0", BEST_MODEL_PATH),
    ]
    frozen_evals = [
        evaluate_frozen_model_on_blind(lbl, path, blind_df)
        for lbl, path in frozen_specs
    ]
    for entry in frozen_evals:
        ov = entry["overall"]
        sl = entry["slices"]
        print(
            f"  {entry['label']:24s} | F1={ov['f1']:.4f} | BalAcc={ov['balanced_accuracy']:.4f} | "
            f"MCC={ov['mcc']:.4f} | PR-AUC={ov['pr_auc']:.4f} | "
            f"DeepBenignFPR={sl['benign_deep_https']['fpr']:.4f} | "
            f"PhishHTTPSRec={sl['phishing_https']['recall']:.4f}",
            flush=True,
        )

    blind_report = {
        "dataset": blind_audit,
        "frozen_models": frozen_evals,
        "weighting_ablation_blind": {
            k: {
                "description": v["description"],
                "threshold": v["threshold"],
                "deep_threshold": v["deep_threshold"],
                **v["prospective_blind"],
            }
            for k, v in arm_results.items()
        },
    }
    BLIND_JSON.write_text(json.dumps(blind_report, indent=2) + "\n", encoding="utf-8")

    _plot_ablation(ablation_report)
    _plot_blind(blind_report)
    print(f"Saved reports: {ABLATION_JSON}, {BLIND_JSON}")
    print(f"Saved figures: {ABLATION_FIG}, {BLIND_FIG}")


if __name__ == "__main__":
    with threadpool_limits(limits=1, user_api="blas"):
        main()
