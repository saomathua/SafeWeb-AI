"""Choose a cutoff using validation only, then report the reused test sets."""
import csv
import json
import joblib
import pandas as pd

from src.models.rc5 import (SNAPSHOT, collect, extract_features_dataframe, OUT, FEATURES, PROJECT_ROOT, VAL_FEATURES_PATH, TEST_FEATURES_PATH,
                            passes, matrix, sha)
from src.models.calibration_utils import compute_binary_metrics


def metrics(frame, p, threshold):
    y = frame.is_phishing.to_numpy()
    https = (y == 1) & (frame.has_https.to_numpy() == 1)
    result = compute_binary_metrics(y, p, threshold)
    result.update(https_count=int(https.sum()), https_recall=float((p[https] >= threshold).mean()))
    return result


def main():
    report = json.loads((OUT / "metrics.json").read_text())
    path = OUT / "random_forest.joblib"
    if sha(path) != report["model_sha256"]:
        raise ValueError("Model changed")
    for name, digest in report["inputs"].items():
        if sha(PROJECT_ROOT / name) != digest:
            raise ValueError("Input changed")
    model = joblib.load(path)["predictor"]
    edge = pd.read_csv(FEATURES)
    frames = dict(phi=pd.read_csv(VAL_FEATURES_PATH), edge=edge[edge.split == "val"])
    probabilities = {k: model.predict_proba(matrix(f))[:, 1] for k, f in frames.items()}
    # Largest cutoff satisfying the gates with a two-point validation recall margin.
    for threshold in range(50, 29, -1):
        t = threshold / 100
        val = {k: metrics(f, probabilities[k], t) for k, f in frames.items()}
        if all(passes(m) and m["recall"] >= .92 for m in val.values()):
            break
    else:
        raise RuntimeError("No qualifying threshold")
    test = dict(phi=pd.read_csv(TEST_FEATURES_PATH), edge=edge[edge.split == "test"])
    result = dict(threshold=t, validation=val, model_sha256=sha(path),
                  test={k: metrics(f, model.predict_proba(matrix(f))[:, 1], t)
                        for k, f in test.items()})
    blocked = set()
    for name in report["inputs"]:
        blocked.update(pd.read_csv(PROJECT_ROOT / name, usecols=["registered_domain"]).registered_domain)
    external = PROJECT_ROOT / "data/raw/Phishing URLs Fix.csv"
    if sha(external) != report["external_sha256"]:
        raise ValueError("External snapshot changed")
    with external.open(encoding="ascii", newline="") as stream:
        ext, _ = collect(csv.reader(stream, delimiter=";"), blocked)
    ref = pd.read_csv(SNAPSHOT)
    held = extract_features_dataframe(ref[ref.split == "holdout"].url, strict=True)
    for name, df in [("reference", held), ("external", ext)]:
        alerts = model.predict_proba(matrix(df))[:, 1] >= t
        result[name] = dict(rows=len(df), alerts=int(alerts.sum()))
    (OUT / "tuned.json").write_text(json.dumps(result, indent=2), encoding="utf8")


if __name__ == "__main__":
    main()
