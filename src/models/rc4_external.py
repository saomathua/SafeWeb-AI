"""External HTTPS-only assessment, never used for fitting or model selection."""
import csv
import hashlib
import json
from collections import Counter
import joblib
import pandas as pd
from src.models.rc4 import OUT, RC3, neutral, sha, PROJECT_ROOT
from src.models.challenger import matrix, SNAPSHOT
from src.features.url_parser import parse_url, validate_url
from src.features.url_extractor import extract_features_from_parsed


def collect(rows, blocked):
    counts = Counter()
    seen, domains, features = set(), set(), []
    for row in rows:
        if not any(row):
            counts["blank"] += 1
            continue
        if not row[0] or any(row[1:]):
            counts["ambiguous"] += 1
            continue
        try:
            p = parse_url(validate_url(row[0]), strict=True)
        except ValueError:
            counts["invalid"] += 1
            continue
        if p.explicit_scheme != "https":
            counts["other_protocol"] += 1
        elif p.registered_domain in blocked:
            counts["overlap"] += 1
        elif p.canonical_url in seen:
            counts["duplicate"] += 1
        else:
            seen.add(p.canonical_url)
            domains.add(p.registered_domain)
            features.append(extract_features_from_parsed(p))
    return pd.DataFrame(features), dict(counts, kept=len(features), domains=len(domains))


def main():
    path = PROJECT_ROOT / "data/raw/Phishing URLs Fix.csv"
    if hashlib.md5(path.read_bytes()).hexdigest() != "16744cb5bcfdc226be80c887897fe41d":
        raise ValueError("External dataset mismatch")
    m = json.loads((OUT / "metrics.json").read_text())
    blocked = set()
    for f, digest in m["inputs"].items():
        if f.endswith(".csv"):
            if sha(PROJECT_ROOT / f) != digest:
                raise ValueError("Snapshot mismatch")
            blocked.update(pd.read_csv(PROJECT_ROOT / f, usecols=["registered_domain"]).registered_domain)
    with path.open(encoding="ascii", newline="") as stream:
        df, stats = collect(csv.reader(stream, delimiter=";"), blocked)
    if df.empty:
        raise ValueError("No eligible rows")
    rc3 = joblib.load(RC3 / "random_forest.joblib")["predictor"]
    rc4 = joblib.load(OUT / "forest.joblib")
    p = rc4["calibration"].predict(rc4["forest"].predict_proba(neutral(df))[:, 1])
    stats.update(doi="10.5281/zenodo.22054210", sha256=sha(path),
                 rc3=int(sum(rc3.predict_proba(matrix(df))[:, 1] >= .5)),
                 rc4_default=int(sum(p >= .5)), rc4_tuned=int(sum(p >= rc4["threshold"])))
    print(stats)
    (OUT / "external.json").write_text(json.dumps(stats, indent=2), encoding="utf8")


if __name__ == "__main__":
    main()
