"""Train a separate multi-source forest and audit frozen validation gates offline."""
import csv
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline

from src.data.edgephish import FEATURES
from src.models.challenger import (
    COLS, PROJECT_ROOT, SNAPSHOT, TRAIN_FEATURES_PATH, VAL_FEATURES_PATH,
    TEST_FEATURES_PATH, augment, check_reference, extract_features_dataframe, matrix, sha,
)
from src.models.multisource import OUT as RC3, disjoint, scores
from src.models.rc4_external import collect

VERSION = "1.1.0-rc5"
OUT = PROJECT_ROOT / "experiments" / VERSION


def passes(metrics):
    return (metrics["fpr"] <= .15 and metrics["recall"] >= .90
            and metrics["https_recall"] >= .70)


def measure(model, frame):
    result = scores(model, frame)
    subset = frame[(frame.is_phishing == 1) & (frame.has_https == 1)]
    result["https_count"] = len(subset)
    result["https_recall"] = float(np.mean(model.predict(matrix(subset)) == 1))
    return result


def main():
    files = [TRAIN_FEATURES_PATH, VAL_FEATURES_PATH, TEST_FEATURES_PATH, FEATURES, SNAPSHOT]
    inputs = {p.relative_to(PROJECT_ROOT).as_posix(): sha(p) for p in files}
    frozen = json.loads((RC3 / "metrics.json").read_text())["inputs"]
    if any(frozen[k] != v for k, v in inputs.items()):
        raise ValueError("Input changed")
    train, val, test, edge, ref = map(pd.read_csv, files)
    et, ev, es = [edge[edge.split == k] for k in ("train", "val", "test")]
    blocked = disjoint([train, val, test, et, ev, es])
    check_reference(ref, blocked)
    blocked.update(ref.registered_domain)
    external = PROJECT_ROOT / "data/raw/Phishing URLs Fix.csv"
    if sha(external) != json.loads((RC3.parent / "1.1.0-rc4/external.json").read_text())["sha256"]:
        raise ValueError("External input changed")
    with external.open(encoding="ascii", newline="") as stream:
        ext, audit = collect(csv.reader(stream, delimiter=";"), blocked)
    extra = ref[ref.split == "train"]
    held = extract_features_dataframe(ref[ref.split == "holdout"].url, strict=True)
    added = extract_features_dataframe([*(url for url, _ in augment(train)), *extra.url], strict=True)
    data = pd.concat([train, et], ignore_index=True)
    x = np.vstack([matrix(data), matrix(added)])
    y = np.r_[data.is_phishing.to_numpy(), np.zeros(len(added), dtype=int)]
    weights = np.where((y == 1) & (x[:, COLS.index("has_https")] == 1), 2., 1.)
    model = Pipeline([("clf", RandomForestClassifier(
        n_estimators=100, max_depth=22, min_samples_leaf=3, random_state=42, n_jobs=4))])
    model.fit(x, y, clf__sample_weight=weights)
    validation = {k: measure(model, df) for k, df in [("phi", val), ("edge", ev)]}
    eligible = all(passes(m) for m in validation.values())
    print("Validation", validation, eligible, flush=True)
    OUT.mkdir(parents=True, exist_ok=False)
    path = OUT / "random_forest.joblib"
    joblib.dump(dict(model_key="forest_rc5", model_name="Random Forest", model_version=VERSION,
                     predictor=model, base_pipeline=model, feature_names=COLS,
                     probability_calibrated=False, calibration_method="none"), path, compress=3)
    report = dict(version=VERSION, inputs=inputs, script_sha256=sha(Path(__file__)),
                  model_sha256=sha(path), added_rows=len(added), training_rows=len(y),
                  validation=validation, eligible=eligible, threshold=.5, external=audit,
                  reference_rows=len(held), external_sha256=sha(external), comparison={})
    for key, candidate in [("baseline", PROJECT_ROOT / "artifacts/best_model.joblib"),
                           ("rc3", RC3 / path.name), ("rc5", path)]:
        pred = joblib.load(candidate)["predictor"]
        report["comparison"][key] = dict(
            sha256=sha(candidate), phi=measure(pred, test), edge=measure(pred, es),
            reference_alerts=int(pred.predict(matrix(held)).sum()),
            external_alerts=int(pred.predict(matrix(ext)).sum()))
    (OUT / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf8")


if __name__ == "__main__":
    main()
