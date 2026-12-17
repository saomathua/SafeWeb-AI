"""Retrain all four algorithms with the frozen RC10 inputs and selection rule."""
import json
from pathlib import Path
from time import perf_counter

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import balanced_accuracy_score, matthews_corrcoef
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC
from sklearn.tree import DecisionTreeClassifier
from threadpoolctl import threadpool_limits

from src.models import rc10 as base
from src.models.independent import prepare

OUT = base.OUT.parent / "1.1.0-rc11"


def dataset():
    frozen = json.loads((base.OUT / "tuned.json").read_text())
    for path, field in [(base.CACHE, "cache_sha256"), (base.EXTRA, "extra_sha256"),
                        (base.TRAIN, "train_sha256")]:
        if base.sha(path) != frozen[field]:
            raise ValueError(f"Changed input: {path}")
    ref_hash = json.loads((OUT.parent / "1.1.0-rc5/metrics.json").read_text())["inputs"]["data/reference-v1.csv"]
    if base.sha(base.SNAPSHOT) != ref_hash:
        raise ValueError("Reference changed")
    data = pd.read_csv(base.CACHE)
    ref = pd.read_csv(base.SNAPSHOT)
    extra = pd.read_csv(base.EXTRA).assign(source="phresh")
    additional, held = base.partition(extra, .15, 91)
    old, oldcal = base.partition(data[data.split == "train"], .12, 42)
    new, newcal = base.partition(additional, .12, 42)
    fit = pd.concat([old, new], ignore_index=True)
    cal = pd.concat([oldcal, newcal], ignore_index=True)
    val = pd.concat([data[data.split == "val"], held], ignore_index=True)
    phresh, audit = prepare()
    if audit["sha256"] != json.loads((base.OUT / "independent.json").read_text())["sha256"]:
        raise ValueError("PhreshPhish test changed")
    test = pd.concat([data[data.split == "test"], phresh.assign(source="phresh")], ignore_index=True)
    base.check_reference(ref, base.disjoint([fit, cal, val, test]))
    x, y = base.training_rows(fit, ref)
    weights = np.ones(len(x))
    weights[:len(old)] = np.where((old.is_phishing == 1) & (old.has_https == 1), 2.5, 1.)
    if (x.shape, len(cal), len(val), len(test)) != ((475989, 35), 60289, 103942, 165016):
        raise ValueError("Unexpected split sizes")
    return x, y, weights, cal, val, test


def main():
    print("Checking data and domain splits", flush=True)
    x, y, weights, cal, val, test = dataset()
    OUT.mkdir(exist_ok=False)
    models = [
        ("tree_rc11", "Decision Tree", DecisionTreeClassifier(max_depth=24, min_samples_leaf=3, random_state=42)),
        ("lr_rc11", "Logistic Regression", LogisticRegression(max_iter=1000, solver="newton-cholesky", random_state=42)),
        ("svm_rc11", "Support Vector Machine (LinearSVC)", LinearSVC(dual=False, max_iter=5000, random_state=42)),
        ("forest_rc11", "Random Forest", RandomForestClassifier(n_estimators=105, max_depth=24,
                                                               min_samples_leaf=3, random_state=42, n_jobs=4)),
    ]
    for key, name, clf in models:
        print("Training", key, flush=True)
        steps = [("scaler", StandardScaler())] if hasattr(clf, "decision_function") else []
        model = Pipeline(steps + [("clf", clf)])
        start = perf_counter()
        model.fit(x, y, clf__sample_weight=weights)
        duration = perf_counter() - start

        def raw(vectors):
            if isinstance(clf, LinearSVC):
                return model.decision_function(vectors)
            return model.predict_proba(vectors)[:, 1]

        iso = IsotonicRegression(out_of_bounds="clip").fit(raw(base.inputs(cal)), cal.is_phishing)
        val["score"] = iso.predict(raw(base.inputs(val)))
        threshold, deep = base.select(val)
        test["score"] = iso.predict(raw(base.inputs(test)))

        def evaluate(frame):
            p = frame.score.to_numpy()
            result = base.measure(frame, p, threshold, deep)
            pred = p >= np.where(base.deep_https(frame), deep, threshold)
            result.update(mcc=float(matthews_corrcoef(frame.is_phishing, pred)),
                          balanced_accuracy=float(balanced_accuracy_score(frame.is_phishing, pred)))
            return result

        path = OUT / key
        path.mkdir()
        artifact = path / "model.joblib"
        joblib.dump(dict(model_key=key, model_name=name, model_version=OUT.name,
                         base_pipeline=model, predictor=model, feature_names=base.NAMES, calibration=iso,
                         probability_calibrated=True, calibration_method="isotonic_group_holdout"), artifact, compress=3)
        timings = []
        for row in base.inputs(test.sample(55, random_state=42)):
            start = perf_counter()
            iso.predict(raw(row.reshape(1, -1)))
            timings.append((perf_counter() - start) * 1000)
        report = dict(model_key=key, model_name=name, model_sha256=base.sha(artifact),
                      threshold=threshold, deep_threshold=deep, train_rows=len(x), calibration_rows=len(cal),
                      validation_rows=len(val), test_rows=len(test), fit_seconds=duration,
                      median_ms=float(np.median(timings[5:])), params=clf.get_params(),
                      validation={s: evaluate(f) for s, f in val.groupby("source")},
                      test={s: evaluate(f) for s, f in test.groupby("source")}, pooled=evaluate(test))
        (path / "tuned.json").write_text(json.dumps(report, indent=2), encoding="utf8")
        print(key, report["pooled"]["f1"], flush=True)


if __name__ == "__main__":
    with threadpool_limits(limits=1, user_api="blas"):
        main()

