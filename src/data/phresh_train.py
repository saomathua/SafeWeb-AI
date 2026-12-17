"""Acquire the separate public training split, then drop all known and held-out domains."""
from concurrent.futures import ThreadPoolExecutor

import pandas as pd

from src.data.phresh import DEST, shard
from src.features.url_parser import parse_url, validate_url
from src.models.rc6 import CACHE, SNAPSHOT, extended

TRAIN = DEST.with_name("phresh-train.csv")
EXTRA = CACHE.with_name("phresh-extra.csv")


def fetch(i):
    return shard(i, "train")


def main():
    if not TRAIN.exists():
        with ThreadPoolExecutor(max_workers=3) as pool:
            full = pd.concat(pool.map(fetch, range(56)))
        if len(full) != 498255:
            raise ValueError("Unexpected number of training examples")
        full.to_csv(TRAIN, index=False, lineterminator=chr(10))
    excluded = set()
    for path in (CACHE, SNAPSHOT):
        excluded.update(pd.read_csv(path, usecols=["registered_domain"]).registered_domain)
    for url in pd.read_csv(DEST, keep_default_na=False).url:
        try:
            excluded.add(parse_url(validate_url(url), strict=True).registered_domain)
        except ValueError:
            continue
    rows = []
    for item in pd.read_csv(TRAIN, keep_default_na=False).itertuples():
        try:
            p = parse_url(validate_url(item.url), strict=True)
        except ValueError:
            continue
        if p.registered_domain in excluded:
            continue
        rows.append(dict(registered_domain=p.registered_domain, canonical=p.canonical_url,
                         is_phishing={"phish": 1, "benign": 0}[item.label], **extended(p)))
    df = pd.DataFrame(rows)
    conflicts = df.groupby("canonical").is_phishing.transform("nunique") > 1
    df = df[~conflicts].drop_duplicates("canonical").drop(columns="canonical")
    print(df.is_phishing.value_counts())
    df.to_csv(EXTRA, index=False, lineterminator=chr(10))


if __name__ == "__main__":
    main()
