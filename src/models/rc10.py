"""Three-source model. No test rows used for training, calibration or threshold search."""
import json
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline
from sklearn.isotonic import IsotonicRegression
from sklearn.model_selection import GroupShuffleSplit

from src.data.phresh_train import EXTRA, TRAIN
from src.models.rc6 import (OUT as RC6, CACHE, inputs, sha, SNAPSHOT, training_rows,
                             disjoint, check_reference, NAMES, features, metrics)
from src.models.rc9 import deep_https

OUT = RC6.parent / "1.1.0-rc10"


def partition(frame, size, seed):
    a, b = next(GroupShuffleSplit(n_splits=1, test_size=size, random_state=seed).split(
        frame, groups=frame.registered_domain))
    return frame.iloc[a], frame.iloc[b]


def select(val):
    grid = np.arange(30, 70) / 100
    quality = np.zeros((len(grid), len(grid)))
    penalty = np.zeros_like(quality)
    for source, frame in val.groupby("source"):
        def count(subset):
            mask = deep_https(subset)
            left = np.searchsorted(np.sort(subset[~mask].score), grid)
            right = np.searchsorted(np.sort(subset[mask].score), grid)
            return len(subset) - left[:, None] - right[None, :]
        pos, neg = frame[frame.is_phishing == 1], frame[frame.is_phishing == 0]
        https = pos[pos.has_https == 1]
        tp, fp = count(pos), count(neg)
        quality += 2 * tp / (len(pos) + tp + fp)
        if source != "phresh":
            penalty += np.maximum(0, fp/len(neg) - .14)
            penalty += np.maximum(0, .92 - tp/len(pos))
            penalty += np.maximum(0, .91 - count(https)/len(https))
    i, j = np.unravel_index(np.argmax(quality - 5 * penalty), quality.shape)
    return float(grid[i]), float(grid[j])


def measure(frame, p, threshold, deep_threshold):
    result = metrics(frame, p, threshold)
    decisions = p >= np.where(deep_https(frame), deep_threshold, threshold)
    binary = metrics(frame, decisions.astype(float), .5)
    for key in ("accuracy", "precision", "recall", "f1", "confusion_matrix", "fpr", "fnr", "https_recall"):
        result[key] = binary[key]
    result["deep_threshold"] = deep_threshold
    return result


def main():
    data = pd.read_csv(CACHE)
    ref = pd.read_csv(SNAPSHOT)
    extra = pd.read_csv(EXTRA).assign(source="phresh")
    additional, held = partition(extra, .15, 91)
    old, oldcal = partition(data[data.split == "train"], .12, 42)
    new, newcal = partition(additional, .12, 42)
    fit = pd.concat([old, new], ignore_index=True)
    cal = pd.concat([oldcal, newcal], ignore_index=True)
    val = pd.concat([data[data.split == "val"], held], ignore_index=True)
    test = data[data.split == "test"]
    check_reference(ref, disjoint([fit, cal, val, test]))
    x, y = training_rows(fit, ref)
    weights = np.ones(len(x))
    weights[:len(old)] = np.where((old.is_phishing == 1) & (old.has_https == 1), 2.5, 1.)
    model = Pipeline([("clf", RandomForestClassifier(
        n_estimators=105, max_depth=24, min_samples_leaf=3, random_state=42, n_jobs=4))])
    model.fit(x, y, clf__sample_weight=weights)
    iso = IsotonicRegression(out_of_bounds="clip").fit(
        model.predict_proba(inputs(cal))[:, 1], cal.is_phishing.to_numpy())

    def scores(frame):
        return iso.predict(model.predict_proba(inputs(frame))[:, 1])

    val["score"] = scores(val)
    threshold, deep = select(val)
    OUT.mkdir(exist_ok=False)
    path = OUT / "random_forest.joblib"
    joblib.dump(dict(model_key="forest_rc10", model_name="Random Forest", model_version=OUT.name,
                     base_pipeline=model, predictor=model, feature_names=NAMES, calibration=iso,
                     probability_calibrated=True, calibration_method="isotonic_group_holdout"), path, compress=3)
    validation = {s: measure(f, f.score.to_numpy(), threshold, deep) for s,f in val.groupby("source")}
    results = {s: measure(f, scores(f), threshold, deep) for s,f in test.groupby("source")}
    held_ref = features(ref[ref.split == "holdout"].url)
    alarms = scores(held_ref) >= np.where(deep_https(held_ref), deep, threshold)
    report = dict(threshold=threshold, deep_threshold=deep, model_sha256=sha(path),
                  train_sha256=sha(TRAIN), cache_sha256=sha(CACHE), extra_sha256=sha(EXTRA),
                  script_sha256=sha(Path(__file__)), train_rows=len(x), calibration_rows=len(cal),
                  extra_rows=len(extra), extra_fit=len(new), extra_cal=len(newcal), extra_val=len(held),
                  validation=validation, test=results, reference=dict(rows=len(held_ref), alerts=int(alarms.sum())))
    (OUT / "tuned.json").write_text(json.dumps(report, indent=2), encoding="utf8")


if __name__ == "__main__":
    main()
