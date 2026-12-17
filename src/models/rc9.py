"""RC9 gives HTTPS deep links their own validation threshold."""
import json
from pathlib import Path
import joblib
import numpy as np
import pandas as pd

from src.models.rc6 import OUT as RC6, CACHE, inputs, metrics, sha, features, SNAPSHOT

OUT = RC6.parent / "1.1.0-rc9"


def deep_https(frame):
    return (frame.path_length > 0) & (frame.has_https == 1)


def main():
    report = json.loads((RC6 / "tuned.json").read_text())
    path = RC6 / "random_forest.joblib"
    if sha(path) != report["model_sha256"] or sha(CACHE) != report["cache_sha256"]:
        raise ValueError("RC6 inputs changed")
    bundle = joblib.load(path)
    forest = bundle["predictor"]
    data = pd.read_csv(CACHE)
    def scores(frame):
        raw = forest.predict_proba(inputs(frame))[:, 1]
        return bundle["calibration"].predict(raw)

    val = data[data.split == "val"].copy()
    val["score"] = scores(val)
    groups = list(val.groupby("source"))
    grid = np.arange(30, 70) / 100
    ok = np.ones((40,40), dtype=bool)
    quality = np.zeros((40,40))
    for _, f in groups:
        def count(subset):
            a, b = (subset[~deep_https(subset)], subset[deep_https(subset)])
            left = np.searchsorted(np.sort(a.score), grid)
            right = np.searchsorted(np.sort(b.score), grid)
            return len(subset) - left[:, None] - right[None, :]
        pos, neg = f[f.is_phishing == 1], f[f.is_phishing == 0]
        https = pos[pos.has_https == 1]
        tp, fp = count(pos), count(neg)
        quality += 2 * tp / (len(pos) + tp + fp)
        ok &= (fp <= .14 * len(neg)) & (tp >= .92 * len(pos)) & (count(https) >= .91 * len(https))
    if not ok.any():
        raise ValueError("No qualifying operating point")
    i, j = np.unravel_index(np.argmax(np.where(ok, quality, -1)), ok.shape)
    threshold, deep_threshold = float(grid[i]), float(grid[j])
    print(threshold, deep_threshold, flush=True)
    def measure(f):
        p = scores(f)
        result = metrics(f, p, threshold)
        decisions = p >= np.where(deep_https(f), deep_threshold, threshold)
        binary = metrics(f, decisions.astype(float), .5)
        for key in ("accuracy", "precision", "recall", "f1", "confusion_matrix", "fpr", "fnr", "https_recall"):
            result[key] = binary[key]
        result["deep_threshold"] = deep_threshold
        return result
    validation = {s: measure(f) for s,f in groups}
    test = {s: measure(f) for s,f in data[data.split == "test"].groupby("source")}
    ref = pd.read_csv(SNAPSHOT)
    held = features(ref[ref.split == "holdout"].url)
    OUT.mkdir(exist_ok=False)
    dest = OUT / path.name
    bundle.update(model_key="forest_rc9", model_version=OUT.name)
    joblib.dump(bundle, dest, compress=3)
    report.update(policy_sha256=sha(Path(__file__)), deep_threshold=deep_threshold, validation=validation, test=test, threshold=threshold,
                  model_sha256=sha(dest), parent_sha256=sha(path),
                  reference=dict(rows=len(held), alerts=int((scores(held) >= np.where(deep_https(held), deep_threshold, threshold)).sum())))
    (OUT / "tuned.json").write_text(json.dumps(report, indent=2), encoding="utf8")


if __name__ == "__main__":
    main()
