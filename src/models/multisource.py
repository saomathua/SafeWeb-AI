"""RC3 uses only publisher labels. Select by the lower of two validation F1 scores."""
import json
from pathlib import Path

import joblib
import pandas as pd
from threadpoolctl import threadpool_limits

from src.data.edgephish import AUDIT, FEATURES
from src.models.calibration_utils import compute_binary_metrics
from src.models.challenger import (
    TRAIN_FEATURES_PATH, VAL_FEATURES_PATH, TEST_FEATURES_PATH, PROJECT_ROOT,
    BEST_MODEL_PATH, SNAPSHOT, build_stratified_group_cv_splits, extract_features_dataframe,
    matrix, sha, check_reference,
)
from src.models.compare_four import KEYS, OUT as RC2, retrain

VERSION = "1.1.0-rc3"
OUT = PROJECT_ROOT / "experiments" / VERSION


def disjoint(frames):
    used = set()
    for frame in frames:
        group = set(frame.registered_domain)
        if not group or used & group or set(frame.is_phishing) != {0, 1}:
            raise ValueError("Domain leakage or missing class")
        used.update(group)
    return used


def scores(model, frame):
    return compute_binary_metrics(frame.is_phishing, model.predict_proba(matrix(frame))[:, 1])


def main():
    files = [TRAIN_FEATURES_PATH, VAL_FEATURES_PATH, TEST_FEATURES_PATH, FEATURES, SNAPSHOT]
    audit = json.loads(AUDIT.read_text())
    rc2 = json.loads((RC2 / "metrics.json").read_text())
    if sha(FEATURES) != audit["features_sha256"]:
        raise ValueError("EdgePhish snapshot changed")
    for f in files[:3] + [SNAPSHOT]:
        if sha(f) != rc2["inputs"][f.relative_to(PROJECT_ROOT).as_posix()]:
            raise ValueError("Input changed")
    train, val, test, edge, ref = map(pd.read_csv, files)
    etrain, eval_, etest = [edge[edge.split == name] for name in ("train", "val", "test")]
    check_reference(ref, disjoint([train, val, test, etrain, eval_, etest]))
    data = pd.concat([train, etrain], ignore_index=True)
    x, y, g = matrix(data), data.is_phishing.to_numpy(), data.registered_domain.to_numpy()
    folds = build_stratified_group_cv_splits(y, g)
    for tr, va in folds:
        if set(g[tr]) & set(g[va]):
            raise ValueError("Calibration overlap")
    OUT.mkdir(parents=True, exist_ok=False)
    report = dict(version=VERSION, edge_audit=audit, train_rows=len(y),
                  phishing_rows=int(y.sum()), models={}, threshold=0.5,
                  inputs={p.relative_to(PROJECT_ROOT).as_posix(): sha(p) for p in files + [
                      Path(__file__).resolve(), PROJECT_ROOT / "src/data/edgephish.py",
                      PROJECT_ROOT / "src/models/compare_four.py", PROJECT_ROOT / "requirements.lock"]})
    for key in KEYS:
        print("Training", key, flush=True)
        path = BEST_MODEL_PATH.parent / "models" / (key + ".joblib")
        if sha(path) != rc2["models"][key]["original_sha256"]:
            raise ValueError("Baseline changed")
        model = retrain(joblib.load(path), x, y, folds)
        model["model_version"] = VERSION
        dest = OUT / path.name
        joblib.dump(model, dest, compress=3)
        predictor = joblib.load(dest)["predictor"]
        report["models"][key] = dict(sha256=sha(dest), phi_val=scores(predictor, val),
                                     edge_val=scores(predictor, eval_))
    report["selection"] = max(KEYS, key=lambda k: min(report["models"][k][s]["f1"]
                                                      for s in ("phi_val", "edge_val")))
    print("Selected on validation", report["selection"], flush=True)
    refs = matrix(extract_features_dataframe(ref[ref.split == "holdout"].url, strict=True))
    for key in KEYS:
        entry = report["models"][key]
        for name, folder in [("original", BEST_MODEL_PATH.parent / "models"), ("rc2", RC2), ("rc3", OUT)]:
            path = folder / (key + ".joblib")
            if name == "rc2" and sha(path) != rc2["models"][key]["sha256"]:
                raise ValueError("RC2 changed")
            predictor = joblib.load(path)["predictor"]
            entry[name] = dict(phi=scores(predictor, test), edge=scores(predictor, etest),
                               reference_alerts=int((predictor.predict_proba(refs)[:, 1] >= .5).sum()))
    (OUT / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf8")


if __name__ == "__main__":
    with threadpool_limits(limits=2):
        main()
