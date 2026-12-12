"""Rebuild production bundles from the pinned UCI dataset, without using test examples."""
from pathlib import Path
import shutil
from urllib.request import urlretrieve
import joblib
import pandas as pd
from src.data.preprocess import run_preprocessing, build_stratified_group_cv_splits
from src.features.url_extractor import extract_features_dataframe
from src.models.challenger import COLS, matrix, sha
from src.models.compare_four import retrain
from src.models.train import DISPLAY_NAMES, _make_pipeline
from src.utils.config import RAW_DATASET_PATH, UCI_DATA_CSV_URL, CLEAN_DATA_PATH, BEST_MODEL_PATH


def main():
    RAW_DATASET_PATH.parent.mkdir(exist_ok=True, parents=True)
    if not RAW_DATASET_PATH.exists():
        urlretrieve(UCI_DATA_CSV_URL, RAW_DATASET_PATH)
    if sha(RAW_DATASET_PATH) != "a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6":
        raise ValueError("Unexpected UCI data")
    run_preprocessing()
    frame = pd.read_csv(CLEAN_DATA_PATH)
    train = frame[frame.split == "train"]
    assert len(train) == 164104
    x = matrix(extract_features_dataframe(train.url))
    y = train.is_phishing.to_numpy()
    folds = build_stratified_group_cv_splits(y, train.registered_domain.to_numpy())
    folder = BEST_MODEL_PATH.parent / "models"
    folder.mkdir(exist_ok=True, parents=True)
    for key, params in {
        "decision_tree": dict(max_depth=8, min_samples_leaf=20, class_weight=None),
        "logistic_regression": dict(C=1.0, class_weight=None),
        "svm": dict(C=1.0, class_weight="balanced"),
        "random_forest": dict(n_estimators=200, max_depth=20, min_samples_leaf=2,
                              max_features="sqrt", class_weight=None),
    }.items():
        print("Rebuilding", key, flush=True)
        base = dict(model_key=key, model_name=DISPLAY_NAMES[key], feature_names=COLS,
                    best_params=params, random_seed=42, base_pipeline=_make_pipeline(key, params))
        bundle = retrain(base, x, y, folds)
        bundle.update(model_version="1.0.0", build_origin="UCI rebuild")
        joblib.dump(bundle, folder / (key + ".joblib"), compress=3)
    shutil.copyfile(folder / "decision_tree.joblib", BEST_MODEL_PATH)


if __name__ == "__main__":
    main()
