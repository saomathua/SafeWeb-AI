"""Rebuild the original splits with RC6 features, retaining no raw URLs in the cache."""
import hashlib
import json
import pandas as pd
from src.data.edgephish import RAW, MD5, FEATURES, SNAPSHOT
from src.features.extended import extended, NAMES
from src.features.url_parser import parse_url, validate_url
from src.models.rc5 import OUT, PROJECT_ROOT, sha
from src.utils.config import CLEAN_DATA_PATH

CACHE = FEATURES.parent / "extended.csv"


def main():
    frozen = json.loads((OUT / "metrics.json").read_text())
    for name, digest in frozen["inputs"].items():
        if sha(PROJECT_ROOT / name) != digest:
            raise ValueError("Input changed")
    if hashlib.md5(RAW.read_bytes()).hexdigest() != MD5:
        raise ValueError("Unexpected EdgePhish input")
    blocked = set(pd.read_csv(SNAPSHOT).registered_domain)
    outputs = []
    for key, path in [("phi", CLEAN_DATA_PATH), ("edge", RAW)]:
        rows, seen = [], set()
        for r in pd.read_csv(path, keep_default_na=False).itertuples():
            try:
                p = parse_url(validate_url(r.url), strict=True) if key == "edge" else parse_url(r.url)
            except ValueError:
                if key == "phi":
                    raise
                continue
            if key == "edge":
                if p.registered_domain in blocked or p.canonical_url in seen:
                    continue
                seen.add(p.canonical_url)
                y = {"legitimate": 0, "phishing": 1}[r.label]
            else:
                y = r.is_phishing
            rows.append(dict(source=key, registered_domain=p.registered_domain,
                             is_phishing=y, **extended(p)))
        df = pd.DataFrame(rows)
        del rows
        if key == "phi":
            blocked.update(df.registered_domain)
            expected = pd.concat([pd.read_csv(PROJECT_ROOT / f"data/processed/{s}_features.csv").assign(split=s)
                                  for s in ("train", "val", "test")])
        else:
            expected = pd.read_csv(FEATURES)
        df["split"] = df.registered_domain.map(expected.groupby("registered_domain").split.first())
        cols = ["registered_domain", "is_phishing", "split", *NAMES[:27]]
        for frame in (df, expected):
            if frame.split.isna().any():
                raise ValueError("Unknown split")
        pd.testing.assert_frame_equal(df[cols].sort_values(cols).reset_index(drop=True),
                                      expected[cols].sort_values(cols).reset_index(drop=True),
                                      check_dtype=False, check_exact=False, atol=1e-6)
        outputs.append(df)
        print(key, len(df), flush=True)
    pd.concat(outputs).to_csv(CACHE, index=False)


if __name__ == "__main__":
    main()
