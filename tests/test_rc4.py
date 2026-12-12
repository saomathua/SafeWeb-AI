import numpy as np
from streamlit.testing.v1 import AppTest
from src.features.url_extractor import extract_features_dataframe
from src.models.rc4 import neutral, choose
from src.models.rc4_external import collect


def test_http_https_same_input():
    frame = extract_features_dataframe(["http://example.org/a?b=2", "https://example.org/a?b=2"], strict=True)
    a, b = neutral(frame)
    np.testing.assert_array_equal(a, b)


def test_threshold_on_separable_data():
    assert choose(np.array([0, 1]), np.array([.1, .9])) == .5


def test_cleaning_independent_https_only():
    df, stats = collect([["https://example.com/a"], ["https://example.com/a"],
        ["http://example.net/a"], ["https://a.example.org/"], [""],
        ["https://example.net/","unexpected"]], {"example.org"})
    assert len(df) == 1
    assert all(stats[k] == 1 for k in ("duplicate","other_protocol","overlap","ambiguous","blank"))


def test_dashboard_switch():
    ui = AppTest.from_string("from frontend.app import render_version_comparison\nrender_version_comparison()",default_timeout=20)
    ui.run()
    assert not ui.exception and len(ui.dataframe[0].value) == 5
    assert ui.metric[2].value == "279/385"
    ui.radio[0].set_value("PhiUSIIL").run()
    assert not ui.exception and ui.dataframe[0].value.iloc[-1]["Bỏ sót"] == 1002
