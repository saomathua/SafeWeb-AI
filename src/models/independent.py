"""Audit a frozen model on held-out PhreshPhish domains, without network access."""
import json
import pandas as pd
import joblib

from src.data.phresh import DEST, REVISION
from src.features.url_parser import parse_url, validate_url
from src.models.rc9 import OUT as RC9
from src.models.rc10 import OUT, measure, EXTRA
from src.models.rc6 import CACHE, SNAPSHOT, PREVIOUS, extended, inputs, sha


def prepare():
    blocked = set()
    for path in (CACHE, SNAPSHOT):
        blocked.update(pd.read_csv(path, usecols=["registered_domain"]).registered_domain)
    stats = dict(revision=REVISION, sha256=sha(DEST), overlap=0, invalid=0)
    raw = pd.read_csv(DEST, keep_default_na=False)
    stats["rows"] = len(raw)
    rows = []
    for row in raw.itertuples():
        try:
            p = parse_url(validate_url(row.url), strict=True)
        except ValueError:
            stats["invalid"] += 1
            continue
        if p.registered_domain in blocked:
            stats["overlap"] += 1
            continue
        rows.append(dict(registered_domain=p.registered_domain, canonical=p.canonical_url,
                         is_phishing={"phish": 1, "benign": 0}[row.label], **extended(p)))
    df = pd.DataFrame(rows)
    conflict = df.groupby("canonical").is_phishing.transform("nunique") > 1
    df = df[~conflict].drop_duplicates("canonical")
    stats.update(kept=len(df), domains=df.registered_domain.nunique(), conflicts=int(conflict.sum()),
                 phishing=int(df.is_phishing.sum()), duplicates=len(rows)-len(df)-int(conflict.sum()))
    return df, stats


def main():
    df, report = prepare()
    old = json.loads((RC9 / "independent.json").read_text())
    if report["sha256"] != old["sha256"]:
        raise ValueError("Independent sample changed")
    if set(df.registered_domain) & set(pd.read_csv(EXTRA, usecols=["registered_domain"]).registered_domain):
        raise ValueError("PhreshPhish domain overlap")
    report.update({key: old[key] for key in [PREVIOUS.name, RC9.name]})
    path = OUT / "random_forest.joblib"
    frozen = json.loads((OUT / "tuned.json").read_text())
    if sha(path) != frozen["model_sha256"] or sha(EXTRA) != frozen["extra_sha256"]:
        raise ValueError("Unexpected input")
    bundle = joblib.load(path)
    x = inputs(df)
    p = bundle["calibration"].predict(bundle["predictor"].predict_proba(x)[:, 1])
    report[OUT.name] = measure(df, p, frozen["threshold"], frozen["deep_threshold"])
    (OUT / "independent.json").write_text(json.dumps(report, indent=2), encoding="utf8")


if __name__ == "__main__":
    main()
