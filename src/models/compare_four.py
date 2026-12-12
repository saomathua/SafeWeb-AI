"""Frozen RC2 comparison on the RC1 dataset. No production writes."""
import json
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from sklearn.base import clone
from sklearn.calibration import CalibratedClassifierCV
from threadpoolctl import threadpool_limits

from src.models.challenger import (
    SNAPSHOT, TRAIN_FEATURES_PATH, VAL_FEATURES_PATH, TEST_FEATURES_PATH, PROJECT_ROOT,
    BEST_MODEL_PATH, OUT as RC1, augment, build_stratified_group_cv_splits,
    check_reference, evaluate, extract_features_dataframe, matrix, sha,
)

VERSION = "1.1.0-rc2"
OUT = PROJECT_ROOT / "experiments" / VERSION
KEYS = ("decision_tree", "logistic_regression", "svm", "random_forest")


def prepare(train, val, test, ref):
    domains = [set(f.registered_domain) for f in (train, val, test)]
    if sum(map(len, domains)) != len(set.union(*domains)):
        raise ValueError("PhiUSIIL split overlap")
    check_reference(ref, set.union(*domains))
    extra = ref[ref.split == "train"]
    held = ref[ref.split == "holdout"]
    urls, groups = zip(*augment(train))
    added = extract_features_dataframe([*urls, *extra.url], strict=True)
    x = np.vstack([matrix(train), matrix(added)])
    y = np.r_[train.is_phishing.to_numpy(), np.zeros(len(added), dtype=int)]
    g = np.array([*train.registered_domain, *groups, *extra.registered_domain], dtype=object)
    folds = build_stratified_group_cv_splits(y, g)
    for tr, va in folds:
        if set(g[tr]) & set(g[va]):
            raise ValueError("Calibration domain leakage")
    return x, y, folds, extract_features_dataframe(held.url, strict=True)


def retrain(original, x, y, folds):
    key = original["model_key"]
    pipe = clone(original["base_pipeline"])
    if key == "random_forest":
        pipe.set_params(clf__n_jobs=4)
    pipe.fit(x, y)
    method = {"decision_tree": "isotonic", "svm": "sigmoid"}.get(key)
    predictor = pipe
    if method:
        predictor = CalibratedClassifierCV(clone(pipe), method=method, cv=folds, n_jobs=1)
        predictor.fit(x, y)
    return dict(original, base_pipeline=pipe, predictor=predictor, model_version=VERSION,
                probability_calibrated=bool(method),
                calibration_method=f"{method}_cv5_group" if method else "none")


def main():
    paths = [TRAIN_FEATURES_PATH, VAL_FEATURES_PATH, TEST_FEATURES_PATH, SNAPSHOT]
    rc1 = json.loads((RC1 / "metrics.json").read_text())
    for f in paths:
        if sha(f) != rc1["inputs"][f.relative_to(PROJECT_ROOT).as_posix()]:
            raise ValueError(f"Snapshot changed: {f.name}")
    OUT.mkdir(parents=True, exist_ok=False)
    train, val, test, ref = map(pd.read_csv, paths)
    x, y, folds, external = prepare(train, val, test, ref)
    report = dict(version=VERSION, train_rows=len(y), positive_rows=int(y.sum()),
                  inputs={f.relative_to(PROJECT_ROOT).as_posix(): sha(f) for f in
                          paths + [Path(__file__).resolve(), PROJECT_ROOT / "src/models/challenger.py",
                                   PROJECT_ROOT / "requirements.lock"]}, models={})
    for key in KEYS:
        print("Training", key, flush=True)
        source = BEST_MODEL_PATH.parent / "models" / (key + ".joblib")
        original = joblib.load(source)
        if original["model_key"] != key:
            raise ValueError("Model identity mismatch")
        candidate = retrain(original, x, y, folds)
        path = OUT / source.name
        joblib.dump(candidate, path, compress=3)
        reloaded = joblib.load(path)
        np.testing.assert_allclose(reloaded["predictor"].predict_proba(x[:64]),
                                   candidate["predictor"].predict_proba(x[:64]))
        report["models"][key] = dict(original_sha256=sha(source), sha256=sha(path),
            original=evaluate(original, val, test, external),
            candidate=evaluate(reloaded, val, test, external))
        (OUT / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf8")


if __name__ == "__main__":
    with threadpool_limits(limits=2):
        main()
