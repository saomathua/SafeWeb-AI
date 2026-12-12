"""Offline import of Zenodo 19371661. No submitted URL is contacted."""
import hashlib
import json
import pandas as pd
from src.data.preprocess import stratified_group_train_val_test_split
from src.data.reference_urls import SNAPSHOT
from src.features.url_parser import parse_url, validate_url
from src.features.url_extractor import extract_features_from_parsed
from src.models.challenger import sha
from src.utils.config import DATA_RAW_DIR, DATA_PROCESSED_DIR, TRAIN_FEATURES_PATH, VAL_FEATURES_PATH, TEST_FEATURES_PATH

RAW = DATA_RAW_DIR / "balanced_urls.csv"
FEATURES = DATA_PROCESSED_DIR / "edgephish-v1.csv"
AUDIT = DATA_PROCESSED_DIR / "edgephish-v1.json"
MD5 = "ef52aea834e5057c0f77ff9065322fa4"


def clean(frame, blocked):
    stats = dict(raw=len(frame), invalid=0, overlap=0)
    rows = []
    for row in frame.itertuples():
        label = {"phishing": 1, "legitimate": 0}[row.label]
        try:
            p = parse_url(validate_url(row.url), strict=True)
        except (ValueError, UnicodeError):
            stats["invalid"] += 1
            continue
        if p.registered_domain in blocked:
            stats["overlap"] += 1
            continue
        rows.append(dict(canonical_url=p.canonical_url, registered_domain=p.registered_domain,
                         is_phishing=label, **extract_features_from_parsed(p)))
    df = pd.DataFrame(rows)
    conflicts = df.groupby("canonical_url").is_phishing.transform("nunique") > 1
    stats["conflicting_rows"] = int(conflicts.sum())
    df = df[~conflicts]
    unique = df.drop_duplicates("canonical_url").reset_index(drop=True)
    stats.update(duplicates=len(df)-len(unique), kept=len(unique))
    return unique, stats


def main():
    if hashlib.md5(RAW.read_bytes()).hexdigest() != MD5:
        raise ValueError("Unexpected EdgePhish release")
    blocked = set()
    for path in (TRAIN_FEATURES_PATH, VAL_FEATURES_PATH, TEST_FEATURES_PATH, SNAPSHOT):
        blocked.update(pd.read_csv(path, usecols=["registered_domain"]).registered_domain)
    df, stats = clean(pd.read_csv(RAW, keep_default_na=False), blocked)
    print(stats, flush=True)
    split, detail = stratified_group_train_val_test_split(df)
    split.drop(columns="canonical_url").to_csv(FEATURES, index=False, mode="x", lineterminator="\n")
    stats.update(doi="10.5281/zenodo.19371661", sha256=sha(RAW), features_sha256=sha(FEATURES),
                 split=detail)
    AUDIT.write_text(json.dumps(stats, indent=2), encoding="utf8")


if __name__ == "__main__":
    main()
