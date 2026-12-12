"""Offline protocol-neutral Random Forest. Only validation drives calibration and threshold."""
import json
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.isotonic import IsotonicRegression
from sklearn.model_selection import GroupShuffleSplit
from src.models.challenger import (COLS, PROJECT_ROOT, sha, TRAIN_FEATURES_PATH,
                                   VAL_FEATURES_PATH, TEST_FEATURES_PATH)
from src.models.multisource import OUT as RC3, disjoint
from src.data.edgephish import FEATURES
from src.models.calibration_utils import compute_binary_metrics

OUT = PROJECT_ROOT / "experiments" / "1.1.0-rc4"
NAMES = [c for c in COLS if c not in ("has_https", "url_entropy")]


def neutral(frame):
    x = frame[NAMES].copy()
    x["url_length"] -= frame.has_https
    return x.to_numpy(dtype=float)


def choose(y, p):
    # Minimize the larger of the two class error rates. Prefer fewer false alarms on ties.
    def cost(t):
        fp = (p[y == 0] >= t).mean()
        fn = (p[y == 1] < t).mean()
        return max(fp, fn), fp, abs(t - .5)
    return float(min(np.arange(5, 96) / 100, key=cost))


def fit(train, val):
    model = RandomForestClassifier(n_estimators=140, max_depth=22, min_samples_leaf=3,
                                   random_state=42, n_jobs=4)
    model.fit(neutral(train), train.is_phishing)
    cal, tune = next(GroupShuffleSplit(1, test_size=.5, random_state=42).split(
        val, groups=val.registered_domain))
    p = model.predict_proba(neutral(val))[:, 1]
    y = val.is_phishing.to_numpy()
    iso = IsotonicRegression(out_of_bounds="clip").fit(p[cal], y[cal])
    q = iso.predict(p[tune])
    threshold = choose(y[tune], q)
    stats = dict(calibration_rows=len(cal), tuning_rows=len(tune),
                 raw=compute_binary_metrics(y[tune], p[tune]),
                 calibrated=compute_binary_metrics(y[tune], q, threshold))
    return dict(forest=model, calibration=iso, threshold=threshold, features=NAMES), stats


def evaluate(bundle, df):
    raw = bundle["forest"].predict_proba(neutral(df))[:, 1]
    p = bundle["calibration"].predict(raw)
    y = df.is_phishing.to_numpy()
    https = df.has_https.to_numpy() == 1
    return dict(raw=compute_binary_metrics(y, raw), default=compute_binary_metrics(y, p),
                tuned=compute_binary_metrics(y, p, bundle["threshold"]),
                https=compute_binary_metrics(y[https], p[https], bundle["threshold"]))


def main():
    files = [TRAIN_FEATURES_PATH, VAL_FEATURES_PATH, TEST_FEATURES_PATH, FEATURES]
    previous = json.loads((RC3 / "metrics.json").read_text())
    for path in files:
        if sha(path) != previous["inputs"][path.relative_to(PROJECT_ROOT).as_posix()]:
            raise ValueError("Changed input")
    train, val, test, edge = map(pd.read_csv, files)
    et, ev, es = [edge[edge.split == k] for k in ("train", "val", "test")]
    disjoint([train, val, test, et, ev, es])
    OUT.mkdir(parents=True, exist_ok=False)
    bundle, stats = fit(pd.concat([train, et]), pd.concat([val, ev], ignore_index=True))
    dest = OUT / "forest.joblib"
    joblib.dump(bundle, dest, compress=3)
    loaded = joblib.load(dest)
    report = dict(version=OUT.name, inputs=previous["inputs"], script_sha256=sha(Path(__file__)),
                  model_sha256=sha(dest), threshold=loaded["threshold"], validation=stats,
                  phi=evaluate(loaded, test), edge=evaluate(loaded, es))
    (OUT / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf8")


if __name__ == "__main__":
    main()
