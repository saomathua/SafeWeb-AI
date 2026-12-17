"""Reproducible offline Decision Tree experiment. Never changes the active bundle."""
import hashlib
import json
import random
import joblib
import numpy as np
import pandas as pd
from sklearn.base import clone
from sklearn.calibration import CalibratedClassifierCV

from src.data.preprocess import build_stratified_group_cv_splits
from src.data.reference_urls import SNAPSHOT
from src.features.config import FEATURE_NAMES
from src.features.url_extractor import extract_features_dataframe
from src.features.url_parser import parse_url
from src.models.calibration_utils import compute_binary_metrics
from src.utils.config import (PROJECT_ROOT, BEST_MODEL_PATH, TRAIN_FEATURES_PATH,
                              VAL_FEATURES_PATH, TEST_FEATURES_PATH, RANDOM_SEED)

VERSION = "1.1.0-rc1"
OUT = PROJECT_ROOT / "experiments" / VERSION
COLS = list(FEATURE_NAMES)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_reference(ref, blocked):
    domains = set()
    keys = set()
    for row in ref.itertuples():
        p = parse_url(row.url, strict=True)
        if p.registered_domain != row.registered_domain or p.canonical_url in keys:
            raise ValueError("Invalid reference domain or duplicate canonical URL")
        domains.add(p.registered_domain)
        keys.add(p.canonical_url)
    a = set(ref.loc[ref.split == "train", "registered_domain"])
    b = set(ref.loc[ref.split == "holdout", "registered_domain"])
    if not a or not b or a & b or domains & blocked or set(ref.split) != {"train", "holdout"}:
        raise ValueError("Reference split missing or overlapping domains")


def augment(train, count=24000):
    rng = random.Random(RANDOM_SEED)
    hosts = train.loc[train.is_phishing == 0, "registered_domain"].drop_duplicates()
    words = "help guide news blog about topics docs research events archive support search products store contact article data services projects index category".split()
    for host in hosts.sample(n=count, random_state=RANDOM_SEED):
        parts = rng.choices(words, k=rng.randint(1, 4))
        if rng.random() < .5:
            parts[-1] += rng.choice([".html", "/", "-" + str(rng.randrange(10000)), ".php"])
        query = rng.choice(["", "", "", "?page=" + str(rng.randrange(1, 100)),
                            "?q=" + rng.choice(words) + "&lang=en", "?id=" + str(rng.randrange(100000))])
        yield "https://" + host + "/" + "/".join(parts) + query, host


def matrix(frame):
    return frame[COLS].to_numpy(dtype=float)


def fit(train, extra):
    synthetic = list(augment(train))
    urls, groups = zip(*synthetic)
    added = extract_features_dataframe([*urls, *extra.url], strict=True)
    x = np.vstack([matrix(train), matrix(added)])
    y = np.r_[train.is_phishing.to_numpy(), np.zeros(len(added), dtype=int)]
    g = np.array([*train.registered_domain, *groups, *extra.registered_domain], dtype=object)
    folds = build_stratified_group_cv_splits(y, g)
    for tr, va in folds:
        if set(g[tr]) & set(g[va]):
            raise ValueError("Calibration domain leakage")
    base = joblib.load(BEST_MODEL_PATH)
    tree = clone(base["base_pipeline"])
    model = CalibratedClassifierCV(clone(tree), method="isotonic", cv=folds, n_jobs=1)
    model.fit(x, y)
    tree.fit(x, y)
    bundle = dict(base, predictor=model, base_pipeline=tree, model_version=VERSION,
                  calibration_method="isotonic_cv5_group", probability_calibrated=True)
    return base, bundle, len(synthetic)


def evaluate(bundle, val, test, external):
    predictor = bundle["predictor"]
    result = {}
    for name, frame in [("validation", val), ("test", test)]:
        result[name] = compute_binary_metrics(frame.is_phishing, predictor.predict_proba(matrix(frame))[:, 1])
    prob = predictor.predict_proba(matrix(external))[:, 1]
    for key, subset in [("reference", np.ones(len(prob), dtype=bool)),
                        ("with_query", external.query_length.to_numpy() > 0),
                        ("without_query", external.query_length.to_numpy() == 0)]:
        p = prob[subset]
        if len(p):
            result[key] = dict(n=len(p), alerts=int(sum(p >= .5)), rate=float(np.mean(p >= .5)),
                               mean_score=float(p.mean()), assumed_brier=float(np.mean(p**2)))
    return result


def main():
    files = [TRAIN_FEATURES_PATH, VAL_FEATURES_PATH, TEST_FEATURES_PATH, SNAPSHOT,
             BEST_MODEL_PATH, PROJECT_ROOT / "requirements.lock", PROJECT_ROOT / "src/models/challenger.py"]
    hashes = {f.relative_to(PROJECT_ROOT).as_posix(): sha(f) for f in files}
    train, val, test, ref = map(pd.read_csv, files[:4])
    domains = [set(df.registered_domain) for df in (train, val, test)]
    blocked = set.union(*domains)
    if sum(map(len, domains)) != len(blocked):
        raise ValueError("PhiUSIIL split overlap")
    check_reference(ref, blocked)
    extra = ref[ref.split == "train"]
    held = ref[ref.split == "holdout"]
    base, candidate, n = fit(train, extra)
    external = extract_features_dataframe(held.url, strict=True)
    report = dict(version=VERSION, inputs=hashes, synthetic_train=n, reference_train=len(extra),
                  reference_domains=held.registered_domain.nunique(), original_train=len(train),
                  threshold=.5, reference_labels="presumed benign only, not independently verified")
    for bundle in [base, candidate]:
        report[bundle["model_version"]] = evaluate(bundle, val, test, external)
        print(bundle["model_version"], report[bundle["model_version"]]["reference"], flush=True)
    OUT.mkdir(parents=True, exist_ok=False)
    path = OUT / "decision_tree.joblib"
    joblib.dump(candidate, path, compress=3)
    report["model_sha256"] = sha(path)
    (OUT / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf8")


if __name__ == "__main__":
    main()
