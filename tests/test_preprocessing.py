"""Unit tests for M2 data preprocessing and domain-grouped splitting."""

from __future__ import annotations

import pandas as pd
import pytest

from src.data.preprocess import (
    clean_and_deduplicate,
    stratified_group_train_val_test_split,
)


def _make_synthetic_raw_df() -> pd.DataFrame:
    """Build a synthetic PhiUSIIL-formatted DataFrame with 60 unique domains."""
    rows: list[dict[str, object]] = []
    # 30 benign domains (raw label = 1), 2 URLs each
    for i in range(30):
        rows.append({"URL": f"https://www.benign{i}.com", "label": 1})
        rows.append({"URL": f"https://www.benign{i}.com/about", "label": 1})
    # 30 phishing domains (raw label = 0), 2 URLs each
    for i in range(30):
        rows.append({"URL": f"http://phish{i}.xyz/login", "label": 0})
        rows.append({"URL": f"http://sub.phish{i}.xyz/verify", "label": 0})

    # Add exact duplicate, canonical duplicate (www + trailing slash), null, and label conflict
    rows.append({"URL": "https://www.benign0.com", "label": 1})  # exact dup
    rows.append({"URL": "https://benign0.com/", "label": 1})  # canonical dup
    rows.append({"URL": "", "label": 0})  # empty URL
    rows.append({"URL": "https://conflict.example.org", "label": 1})
    rows.append({"URL": "https://conflict.example.org", "label": 0})
    return pd.DataFrame(rows)


def test_clean_and_deduplicate_standardizes_labels_and_removes_duplicates() -> None:
    raw = _make_synthetic_raw_df()
    clean, report = clean_and_deduplicate(raw)

    assert report["raw_row_count"] == len(raw)
    assert report["null_or_empty_urls_dropped"] == 1
    assert report["exact_url_label_conflicts_dropped"] == 2
    assert report["exact_duplicate_urls_dropped"] == 1
    assert report["canonical_duplicate_urls_dropped"] == 1
    assert len(clean) == 120
    # Verify label inversion: raw 1 -> benign (0), raw 0 -> phishing (1)
    assert (clean["is_phishing"] == 0).sum() == 60
    assert (clean["is_phishing"] == 1).sum() == 60
    assert "https://conflict.example.org" not in set(clean["url"])


def test_clean_rejects_unexpected_labels() -> None:
    bad = pd.DataFrame({"URL": ["https://a.com", "https://b.com"], "label": [0, 2]})
    with pytest.raises(ValueError, match="Unexpected raw label values"):
        clean_and_deduplicate(bad)


def test_stratified_group_split_zero_domain_and_url_overlap() -> None:
    raw = _make_synthetic_raw_df()
    clean, _ = clean_and_deduplicate(raw)
    split_df, stats = stratified_group_train_val_test_split(clean, random_state=42)

    assert set(split_df["split"].unique()) == {"train", "val", "test"}
    assert stats["url_overlaps"] == {"train_val": 0, "train_test": 0, "val_test": 0}
    assert stats["registered_domain_overlaps"] == {
        "train_val": 0,
        "train_test": 0,
        "val_test": 0,
    }

    # Double-check independently
    train_d = set(split_df.loc[split_df["split"] == "train", "registered_domain"])
    val_d = set(split_df.loc[split_df["split"] == "val", "registered_domain"])
    test_d = set(split_df.loc[split_df["split"] == "test", "registered_domain"])
    assert train_d.isdisjoint(val_d)
    assert train_d.isdisjoint(test_d)
    assert val_d.isdisjoint(test_d)
