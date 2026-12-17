"""Data cleaning, deduplication, and domain-grouped splitting for SafeWeb AI.

Key anti-leakage guarantees:
1. Raw dataset (`data/raw/PhiUSIIL_Phishing_URL_Dataset.csv`) is read-only.
2. Only `URL` and `label` columns are loaded; all 53 precomputed/HTML/target-derived
   columns in PhiUSIIL are discarded to prevent webpage-content and target leakage.
3. Label mapping is explicitly verified and standardized:
   - PhiUSIIL raw `label == 1` -> Benign (`is_phishing = 0`)
   - PhiUSIIL raw `label == 0` -> Phishing (`is_phishing = 1`)
4. Exact & canonical URL deduplication and conflict elimination are performed BEFORE
   splitting.
5. Group-based stratified splitting on `registered_domain` guarantees ZERO URL overlap
   and ZERO registered-domain overlap across Train (~70%), Validation (~15%), and
   Test (~15%) sets, with balanced class proportions.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from src.features.url_parser import parse_url
from src.utils.config import (
    CLEAN_DATA_PATH,
    DATA_PROCESSED_DIR,
    MAX_URL_LENGTH,
    RANDOM_SEED,
    RAW_DATASET_PATH,
    SPLIT_SUMMARY_PATH,
)


def load_raw_urls_and_labels(raw_path: Path = RAW_DATASET_PATH) -> pd.DataFrame:
    """Load strictly `URL` and `label` columns from the immutable raw CSV."""
    if not raw_path.exists():
        raise FileNotFoundError(
            f"Raw dataset not found at {raw_path}. Run `python -m src.data.download_dataset` first."
        )
    return pd.read_csv(
        raw_path,
        usecols=["URL", "label"],
        encoding="utf-8-sig",
        dtype={"URL": "string"},
    )


def clean_and_deduplicate(df_raw: pd.DataFrame) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Clean raw URLs, standardize target labels, remove duplicates and label conflicts."""
    report: dict[str, Any] = {
        "raw_row_count": int(len(df_raw)),
    }

    unique_raw_labels = sorted(df_raw["label"].dropna().unique().tolist())
    if unique_raw_labels != [0, 1]:
        raise ValueError(
            f"Unexpected raw label values: {unique_raw_labels}. Expected [0, 1]."
        )

    raw_label_counts = df_raw["label"].value_counts().to_dict()
    report["raw_label_counts"] = {str(k): int(v) for k, v in raw_label_counts.items()}

    df = df_raw.copy()
    df["URL"] = df["URL"].fillna("").astype(str).str.strip()
    null_or_empty_mask = df["URL"].eq("")
    report["null_or_empty_urls_dropped"] = int(null_or_empty_mask.sum())
    df = df.loc[~null_or_empty_mask].copy()

    # Canonicalize target: raw 1 = Legitimate/Benign -> 0; raw 0 = Phishing -> 1
    df["is_phishing"] = (1 - df["label"].astype(int)).astype(int)
    report["canonical_label_mapping"] = {
        "raw_1_legitimate": 0,
        "raw_0_phishing": 1,
    }

    # Exact raw URL duplicate & conflict check
    exact_conflicts_series = df.groupby("URL")["is_phishing"].nunique()
    exact_conflict_urls = set(exact_conflicts_series[exact_conflicts_series > 1].index)
    report["exact_url_label_conflicts_dropped"] = int(
        df["URL"].isin(exact_conflict_urls).sum()
    )
    if exact_conflict_urls:
        df = df.loc[~df["URL"].isin(exact_conflict_urls)].copy()

    before_exact_dedup = len(df)
    df = df.drop_duplicates(subset=["URL"], keep="first").copy()
    report["exact_duplicate_urls_dropped"] = int(before_exact_dedup - len(df))

    report["urls_exceeding_max_api_length_2048"] = int(
        (df["URL"].str.len() > MAX_URL_LENGTH).sum()
    )

    canonical_urls: list[str] = []
    registered_domains: list[str] = []
    hostnames: list[str] = []
    explicit_schemes: list[str] = []
    has_paths: list[bool] = []
    has_queries: list[bool] = []

    for raw_url in df["URL"].tolist():
        parsed = parse_url(raw_url, strict=False)
        canonical_urls.append(parsed.canonical_url)
        registered_domains.append(parsed.registered_domain or parsed.hostname or "")
        hostnames.append(parsed.hostname)
        explicit_schemes.append(parsed.explicit_scheme)
        has_paths.append(len(parsed.path) > 0)
        has_queries.append(len(parsed.query) > 0)

    df["canonical_url"] = canonical_urls
    df["registered_domain"] = registered_domains
    df["hostname"] = hostnames
    df["explicit_scheme"] = explicit_schemes
    df["has_non_root_path"] = has_paths
    df["has_query"] = has_queries

    malformed_mask = df["registered_domain"].eq("")
    report["malformed_empty_host_dropped"] = int(malformed_mask.sum())
    df = df.loc[~malformed_mask].copy()

    # Deduplicate after canonicalization (e.g. root trailing '/' and 'www.' equivalence)
    canon_conflicts_series = df.groupby("canonical_url")["is_phishing"].nunique()
    canon_conflict_urls = set(canon_conflicts_series[canon_conflicts_series > 1].index)
    report["canonical_url_label_conflicts_dropped"] = int(
        df["canonical_url"].isin(canon_conflict_urls).sum()
    )
    if canon_conflict_urls:
        df = df.loc[~df["canonical_url"].isin(canon_conflict_urls)].copy()

    before_canon_dedup = len(df)
    df = df.drop_duplicates(subset=["canonical_url"], keep="first").copy()
    report["canonical_duplicate_urls_dropped"] = int(before_canon_dedup - len(df))

    df = df.rename(columns={"URL": "url"}).reset_index(drop=True)
    report["clean_row_count"] = int(len(df))
    report["clean_class_counts"] = {
        "benign_0": int((df["is_phishing"] == 0).sum()),
        "phishing_1": int((df["is_phishing"] == 1).sum()),
    }
    report["clean_phishing_rate"] = float(round(df["is_phishing"].mean(), 6))
    report["unique_registered_domains"] = int(df["registered_domain"].nunique())

    dom_label_nunique = df.groupby("registered_domain")["is_phishing"].nunique()
    mixed_domains = dom_label_nunique[dom_label_nunique > 1].index.tolist()
    report["mixed_label_registered_domains_count"] = int(len(mixed_domains))
    report["mixed_label_registered_domains_sample"] = mixed_domains[:20]

    report["top_15_domains_overall"] = [
        {"domain": d, "count": int(c)}
        for d, c in Counter(df["registered_domain"]).most_common(15)
    ]
    report["top_15_domains_phishing"] = [
        {"domain": d, "count": int(c)}
        for d, c in Counter(
            df.loc[df["is_phishing"] == 1, "registered_domain"]
        ).most_common(15)
    ]

    return df, report


def assign_stratified_group_bins(
    y: np.ndarray,
    groups: np.ndarray,
    proportions: tuple[float, ...],
    random_state: int = RANDOM_SEED,
) -> np.ndarray:
    """Fast O(G log G) deterministic stratified group bin assignment.

    Assigns each unique group atomically to one of `len(proportions)` bins so that:
    - Zero groups ever span multiple bins (strict group isolation).
    - Bin sizes and per-class counts match `proportions` as closely as possible.
    """
    n_bins = len(proportions)
    prop_arr = np.asarray(proportions, dtype=np.float64)
    if not np.isclose(prop_arr.sum(), 1.0):
        raise ValueError(f"Proportions must sum to 1.0, got {prop_arr.sum()}")

    y_arr = np.asarray(y, dtype=np.int64)
    grp_codes, _ = pd.factorize(groups, sort=False)
    n_groups = int(grp_codes.max()) + 1

    grp_total = np.bincount(grp_codes, minlength=n_groups)
    grp_pos = np.bincount(grp_codes, weights=y_arr, minlength=n_groups).astype(np.int64)
    grp_neg = grp_total - grp_pos

    total_pos = max(int(y_arr.sum()), 1)
    total_neg = max(int(len(y_arr) - y_arr.sum()), 1)
    target_pos = prop_arr * total_pos
    target_neg = prop_arr * total_neg

    # Deterministic random tie-breaker, largest groups placed first (LPT balancing)
    rng = np.random.default_rng(random_state)
    rand_keys = rng.random(n_groups)
    order = np.lexsort((rand_keys, -grp_total))

    cur_pos = np.zeros(n_bins, dtype=np.float64)
    cur_neg = np.zeros(n_bins, dtype=np.float64)
    group_to_bin = np.empty(n_groups, dtype=np.int64)

    for g in order:
        gp = float(grp_pos[g])
        gn = float(grp_neg[g])
        best_b = 0
        best_delta = float("inf")
        for b in range(n_bins):
            tp = max(target_pos[b], 1.0)
            tn = max(target_neg[b], 1.0)
            old_p = (cur_pos[b] - tp) / tp
            new_p = (cur_pos[b] + gp - tp) / tp
            old_n = (cur_neg[b] - tn) / tn
            new_n = (cur_neg[b] + gn - tn) / tn
            # Marginal change in squared relative class-count error for bin b
            delta = (new_p * new_p - old_p * old_p) + (new_n * new_n - old_n * old_n)
            if delta < best_delta:
                best_delta = delta
                best_b = b
        group_to_bin[g] = best_b
        cur_pos[best_b] += gp
        cur_neg[best_b] += gn

    return group_to_bin[grp_codes]


def build_stratified_group_cv_splits(
    y: np.ndarray,
    groups: np.ndarray,
    n_splits: int = 5,
    random_state: int = RANDOM_SEED,
) -> list[tuple[np.ndarray, np.ndarray]]:
    """Build deterministic domain-disjoint stratified K-fold CV index pairs."""
    proportions = tuple([1.0 / n_splits] * n_splits)
    fold_ids = assign_stratified_group_bins(
        y=y, groups=groups, proportions=proportions, random_state=random_state
    )
    all_idx = np.arange(len(y))
    splits: list[tuple[np.ndarray, np.ndarray]] = []
    for k in range(n_splits):
        val_mask = fold_ids == k
        splits.append((all_idx[~val_mask], all_idx[val_mask]))
    return splits


def stratified_group_train_val_test_split(
    df: pd.DataFrame,
    group_col: str = "registered_domain",
    target_col: str = "is_phishing",
    random_state: int = RANDOM_SEED,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Assign ~70% train / ~15% val / ~15% test with strict zero registered-domain overlap."""
    bin_ids = assign_stratified_group_bins(
        y=df[target_col].to_numpy(),
        groups=df[group_col].to_numpy(),
        proportions=(0.70, 0.15, 0.15),
        random_state=random_state,
    )
    bin_names = np.array(["train", "val", "test"])
    out = df.copy()
    out["split"] = bin_names[bin_ids]

    # Strict anti-leakage assertions
    splits = {name: out.loc[out["split"] == name] for name in ("train", "val", "test")}
    url_sets = {name: set(sub["canonical_url"]) for name, sub in splits.items()}
    dom_sets = {name: set(sub[group_col]) for name, sub in splits.items()}

    url_overlaps = {
        "train_val": len(url_sets["train"] & url_sets["val"]),
        "train_test": len(url_sets["train"] & url_sets["test"]),
        "val_test": len(url_sets["val"] & url_sets["test"]),
    }
    domain_overlaps = {
        "train_val": len(dom_sets["train"] & dom_sets["val"]),
        "train_test": len(dom_sets["train"] & dom_sets["test"]),
        "val_test": len(dom_sets["val"] & dom_sets["test"]),
    }

    if any(v != 0 for v in url_overlaps.values()):
        raise AssertionError(f"URL leakage detected across splits: {url_overlaps}")
    if any(v != 0 for v in domain_overlaps.values()):
        raise AssertionError(
            f"Registered domain leakage detected across splits: {domain_overlaps}"
        )

    total = len(out)
    split_stats: dict[str, Any] = {
        "method": "Deterministic LPT Stratified Group Split (70/15/15) by registered_domain",
        "group_unit": group_col,
        "random_seed": random_state,
        "url_overlaps": url_overlaps,
        "registered_domain_overlaps": domain_overlaps,
        "splits": {},
    }
    for name in ("train", "val", "test"):
        sub = splits[name]
        n = len(sub)
        n_phish = int((sub[target_col] == 1).sum())
        n_benign = int((sub[target_col] == 0).sum())
        split_stats["splits"][name] = {
            "rows": n,
            "proportion": float(round(n / total, 6)),
            "benign_0": n_benign,
            "phishing_1": n_phish,
            "phishing_rate": float(round(n_phish / n, 6)) if n else 0.0,
            "unique_registered_domains": int(sub[group_col].nunique()),
        }

    return out, split_stats


def run_preprocessing(
    raw_path: Path = RAW_DATASET_PATH,
    output_csv: Path = CLEAN_DATA_PATH,
    summary_json: Path = SPLIT_SUMMARY_PATH,
) -> dict[str, Any]:
    """Execute end-to-end preprocessing and save processed artifacts."""
    DATA_PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    df_raw = load_raw_urls_and_labels(raw_path)
    df_clean, clean_report = clean_and_deduplicate(df_raw)
    df_split, split_report = stratified_group_train_val_test_split(df_clean)

    cols_to_save = ["url", "canonical_url", "is_phishing", "registered_domain", "split"]
    df_split[cols_to_save].to_csv(output_csv, index=False, encoding="utf-8")

    full_summary = {
        "cleaning": clean_report,
        "splitting": split_report,
        "output_csv": str(output_csv),
    }
    summary_json.write_text(json.dumps(full_summary, indent=2), encoding="utf-8")
    return full_summary


if __name__ == "__main__":
    summary = run_preprocessing()
    print(json.dumps(summary, indent=2))
