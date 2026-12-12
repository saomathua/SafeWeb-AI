"""Post-selection diagnostic on protocol and path slices. Does not tune models."""
import json
import joblib
import pandas as pd
from src.data.edgephish import FEATURES
from src.models.multisource import OUT, KEYS, matrix, sha
from src.models.calibration_utils import compute_binary_metrics


def main():
    report = json.loads((OUT / "metrics.json").read_text())
    if sha(FEATURES) != report["edge_audit"]["features_sha256"]:
        raise ValueError("Input changed")
    frame = pd.read_csv(FEATURES)
    frame = frame[frame.split == "test"]
    masks = {"https": frame.has_https == 1, "http": frame.has_https == 0,
             "path": frame.path_length > 0, "query": frame.query_length > 0}
    tables = {}
    for key in KEYS:
        path = OUT / (key + ".joblib")
        if sha(path) != report["models"][key]["sha256"]:
            raise ValueError("Model changed")
        p = joblib.load(path)["predictor"].predict_proba(matrix(frame))[:, 1]
        tables[key] = {k: compute_binary_metrics(frame.is_phishing[mask], p[mask])
                       for k, mask in masks.items()}
    (OUT / "slices.json").write_text(json.dumps(tables, indent=2), encoding="utf8")


if __name__ == "__main__":
    main()
