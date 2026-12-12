import json
import pandas as pd
import pytest

from src.data.edgephish import clean
from src.models.multisource import disjoint, OUT, KEYS, VERSION, sha
from src.models.predictor import PhishingPredictor


def test_source_cleaning():
    frame = pd.DataFrame([
        ("https://example.org", "legitimate"), ("https://www.example.org/", "phishing"),
        ("https://example.com/docs", "legitimate"), ("https://example.com/docs", "legitimate"),
        ("https://sub.example.net/", "phishing"), ("", "legitimate"),
    ], columns=["url", "label"])
    df, stats = clean(frame, {"example.net"})
    assert stats == dict(raw=6, invalid=1, overlap=1, conflicting_rows=2, duplicates=1, kept=1)
    assert df.is_phishing.tolist() == [0]
    with pytest.raises(KeyError):
        clean(frame.assign(label="unknown"), set())


def test_source_split_guard():
    frame = pd.DataFrame(dict(registered_domain=["a.org", "b.org"], is_phishing=[0, 1]))
    assert disjoint([frame]) == {"a.org", "b.org"}
    with pytest.raises(ValueError):
        disjoint([frame, frame])
    with pytest.raises(ValueError):
        disjoint([frame.iloc[:1]])


@pytest.mark.parametrize("key", KEYS)
def test_multisource_bundles(key):
    report = json.loads((OUT / "metrics.json").read_text())
    path = OUT / (key + ".joblib")
    if not path.exists():
        pytest.skip("Requires archived Windows RC3 models")
    assert sha(path) == report["models"][key]["sha256"]
    predictor = PhishingPredictor(path)
    assert predictor.model_version == VERSION and predictor.model_key == key
    result = predictor.predict_url("https://example.org/docs/page?q=test")
    assert 0 <= result["probability"] <= 1
    assert result["feature_explanation"]["top_contributors"]
    for dataset, n in [("edge", 43617), ("phi", 35165)]:
        metrics = report["models"][key]["rc3"][dataset]
        assert sum(metrics["confusion_matrix"].values()) == n
