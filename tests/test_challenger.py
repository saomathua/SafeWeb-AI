import json
import pandas as pd
import pytest
from src.models.challenger import OUT, SNAPSHOT, VERSION, augment, check_reference, sha
from src.models.predictor import PhishingPredictor
from src.utils.config import BEST_MODEL_PATH


def test_versioned_candidate_matches_manifest():
    report = json.loads((OUT / "metrics.json").read_text(encoding="utf8"))
    path = OUT / "decision_tree.joblib"
    if not path.exists():
        pytest.skip("Requires archived RC1 and the exact original Windows model")
    assert report["model_sha256"] == sha(path)
    assert report["inputs"]["artifacts/best_model.joblib"] == sha(BEST_MODEL_PATH)
    assert report["inputs"]["data/reference-v1.csv"] == sha(SNAPSHOT)
    model = PhishingPredictor(path)
    assert model.model_version == VERSION == report["version"]
    result = model.predict_url("https://example.com/docs/help?q=demo")
    assert 0 <= result["probability"] <= 1
    assert result["feature_explanation"]["top_contributors"]


def test_reference_split_and_overlap_detection():
    ref = pd.read_csv(SNAPSHOT)
    check_reference(ref, set())
    with pytest.raises(ValueError):
        check_reference(ref, {ref.registered_domain.iloc[0]})
    with pytest.raises(ValueError):
        check_reference(pd.concat([ref, ref.iloc[:1]]), set())
    assert len(ref[ref.split == "holdout"]) == 200


def test_augmentation_only_uses_training_negatives():
    df = pd.DataFrame({"is_phishing": [0, 1], "registered_domain": ["example.org", "example.com"]})
    rows = list(augment(df, count=1))
    assert rows == list(augment(df, count=1))
    assert rows[0][1] == "example.org"
    assert rows[0][0].startswith("https://example.org/")
