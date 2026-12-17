"""Fit RC6 on train only. Calibrate and choose threshold on disjoint validation domains."""
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.isotonic import IsotonicRegression
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline

from src.data.extended import CACHE
from src.features.extended import NAMES, extended
from src.features.url_parser import parse_url
from src.models.rc5 import OUT as PREVIOUS, SNAPSHOT, augment, disjoint, check_reference, sha
from src.models.rc5_threshold import metrics

OUT = PREVIOUS.parent / "1.1.0-rc6"


def inputs(frame):
    return frame[list(NAMES)].to_numpy(dtype=float)


def features(urls):
    return pd.DataFrame(extended(parse_url(url, strict=True)) for url in urls)


def training_rows(train, ref):
    phi = train[train.source == "phi"]
    urls = list(ref[ref.split == "train"].url)
    for i, (url, host) in enumerate(augment(phi)):
        urls.append(url)
        if i % 6 == 0:
            section = ["docs", "developer", "manual", "help", "wiki"][(i // 6) % 5]
            path = ["", "/guide/", "/v2/api/index.html", "/3/reference/types.html"][(i // 30) % 4]
            urls.append(f"https://{section}.{host}{path}")
    added = features(urls)
    x = np.vstack([inputs(train), inputs(added)])
    y = np.r_[train.is_phishing.to_numpy(), np.zeros(len(added), dtype=int)]
    return x, y


def evaluate(model, iso, frame, t):
    raw = model.predict_proba(inputs(frame))[:, 1]
    result = metrics(frame, iso.predict(raw), t)
    result["raw"] = metrics(frame, raw, .5)
    return result


def fit_experiment(destination, extra_https=False):
    df = pd.read_csv(CACHE)
    ref = pd.read_csv(SNAPSHOT)
    parts = {(s, k): group for (s, k), group in df.groupby(["source", "split"])}
    check_reference(ref, disjoint(list(parts.values())))
    train = df[df.split == "train"]
    fit, cal = next(GroupShuffleSplit(n_splits=1, test_size=.12, random_state=42).split(
        train, groups=train.registered_domain))
    calibration = train.iloc[cal]
    x, y = training_rows(train.iloc[fit], ref)
    if extra_https:
        # Counterfactual protocol augmentation on training positives only.
        # Add the other protocol to the feature view without changing the domain or label.
        idx = np.flatnonzero((y == 1) & (x[:, NAMES.index("has_https")] == 0))
        idx = np.random.default_rng(42).choice(idx, size=18000, replace=False)
        copy = x[idx].copy()
        copy[:, NAMES.index("has_https")] = 1
        copy[:, NAMES.index("url_length")] += 1
        x = np.vstack([x, copy])
        y = np.r_[y, np.ones(len(copy), dtype=int)]
    weights = np.where((y == 1) & (x[:, NAMES.index("has_https")] == 1), 2.5, 1.)
    if extra_https:
        weights[-len(copy):] = .7
    model = Pipeline([("clf", RandomForestClassifier(
        n_estimators=120, max_depth=25, min_samples_leaf=2, random_state=42, n_jobs=4))])
    model.fit(x, y, clf__sample_weight=weights)
    val = df[df.split == "val"]
    iso = IsotonicRegression(out_of_bounds="clip").fit(
        model.predict_proba(inputs(calibration))[:, 1], calibration.is_phishing.to_numpy())
    tune = val.copy()
    tune["score"] = iso.predict(model.predict_proba(inputs(val))[:, 1])
    candidates = []
    for i in range(30, 70):
        t = i / 100
        results = {key: metrics(f, f.score.to_numpy(), t) for key, f in tune.groupby("source")}
        if all(m["fpr"] <= .15 and m["recall"] >= (.92 if extra_https else .90) and m["https_recall"] >= (.91 if extra_https else .80)
               for m in results.values()):
            candidates.append((sum(m["f1"] for m in results.values()), -abs(t-.5), t, results))
    if not candidates:
        raise ValueError("Validation gates failed")
    _, _, threshold, validation = max(candidates)
    print("Selected", threshold, validation, flush=True)
    destination.mkdir(exist_ok=False)
    path = destination / "random_forest.joblib"
    joblib.dump(dict(model_key="forest_" + destination.name.split("-")[-1], model_name="Random Forest", model_version=destination.name,
                     base_pipeline=model, predictor=model, feature_names=NAMES, calibration=iso,
                     probability_calibrated=True, calibration_method="isotonic_group_holdout"),
                path, compress=3)
    test = {s: evaluate(model, iso, parts[s, "test"], threshold) for s in ["phi", "edge"]}
    held = features(ref[ref.split == "holdout"].url)
    alerts = iso.predict(model.predict_proba(inputs(held))[:, 1]) >= threshold
    report = dict(threshold=threshold, model_sha256=sha(path), script_sha256=sha(Path(__file__)),
                  cache_sha256=sha(CACHE), train_rows=len(y), calibration_rows=len(cal),
                  validation=validation, test=test, reference=dict(rows=len(held), alerts=int(alerts.sum())))
    (destination / "tuned.json").write_text(json.dumps(report, indent=2), encoding="utf8")


if __name__ == "__main__":
    fit_experiment(OUT)
