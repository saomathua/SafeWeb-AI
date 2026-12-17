"""Offline deployment checks with an isolated, disposable history database."""
import json
import sqlite3

import pytest
from fastapi.testclient import TestClient

from api.main import create_app
from src.models.rc5 import passes, sha
from src.models.rc10 import OUT


@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    path = tmp_path_factory.mktemp("rc11") / "test.db"
    with TestClient(create_app(db_path=path)) as client:
        yield client


def test_report_and_quality_gates():
    report = json.loads((OUT / "tuned.json").read_text())
    assert report["model_sha256"] == sha(OUT / "random_forest.joblib")
    for source, n in [("phi", 35165), ("edge", 43617)]:
        assert passes(report["validation"][source])
        metrics = report["test"][source]
        assert sum(metrics["confusion_matrix"].values()) == n
        assert passes(metrics)
        assert metrics["threshold"] == report["threshold"]
        assert metrics["deep_threshold"] == report["deep_threshold"]
    assert report["test"]["phi"]["f1"] > .957949
    assert report["test"]["edge"]["https_recall"] > .8255
    external = json.loads((OUT / "independent.json").read_text())
    assert external["kept"] == 86234
    assert external["1.1.0-rc10"]["f1"] > external["1.1.0-rc5"]["f1"]
    assert external["1.1.0-rc10"]["ece_10bin"] < external["1.1.0-rc5"]["ece_10bin"]


@pytest.mark.parametrize("key,space", [
    ("forest_rc11", "tree_probability"), ("tree_rc11", "tree_probability"),
    ("lr_rc11", "log_odds"), ("svm_rc11", "margin"),
])
def test_common_training_release(demo, key, space):
    report = json.loads((OUT.parent / "1.1.0-rc11" / key / "tuned.json").read_text())
    assert report["train_rows"] == 475989
    assert sum(report["pooled"]["confusion_matrix"].values()) == 165016
    for url, cutoff in [("https://example.com/about", "deep_threshold"), ("http://example.com", "threshold")]:
        response = demo.post("/api/v1/scan", json={"url": url, "model_key": key})
        assert response.status_code == 200
        item = response.json()
        assert item["model_version"] == "1.1.0-rc11" and item["model_name"] == report["model_name"]
        assert len(item["extracted_features"]) == 35 and item["scan_id"] is None
        assert item["decision_threshold"] == report[cutoff]
        assert item["feature_explanation"]["score_space"] == space
        assert item["probability_calibrated"] and 0 <= item["probability"] <= 1


def test_default_and_legacy_models(demo):
    active = demo.get("/api/v1/models").json()["active_model"]
    assert active["model_key"] == "forest_rc11"
    models = demo.get("/api/v1/health").json()["available_models"]
    assert len(models) == 10
    assert [m["model_key"] for m in models if m["is_default"] == "true"] == ["forest_rc11"]
    for version in (5, 10):
        old = demo.post("/api/v1/scan", json={"url": "https://example.com", "model_key": f"forest_rc{version}"})
        assert old.json()["model_version"] == f"1.1.0-rc{version}"
    assert active["model_version"] == "1.1.0-rc11"
    assert .30 <= active["deep_threshold"] < .70 and .30 <= active["threshold"] < .70
    for url in ["https://example.com/about", "https://github.com/python/cpython",
                "https://www.google.com/search?q=python", "https://docs.python.org/",
                "https://docs.python.org/3/library/index.html"]:
        data = demo.post("/api/v1/scan", json={"url": url}).json()
        assert data["model_version"] == active["model_version"]
        assert data["prediction_label"] == "Benign"
        assert data["scan_id"] is None
        assert data["decision_threshold"] == (active["threshold"] if url.endswith("/") else active["deep_threshold"])
        assert data["probability_calibrated"] and len(data["extracted_features"]) == 35
        iso = demo.app.state.safeweb.predictor.bundle["calibration"]
        base = data["feature_explanation"]["base_score"]
        assert iso.predict([base])[0] == pytest.approx(data["probability"], abs=2e-5)
    for key, space in [("decision_tree", "tree_probability"), ("logistic_regression", "log_odds"),
                       ("svm", "margin")]:
        item = demo.post("/api/v1/scan", json={"url": url, "model_key": key}).json()
        assert item["feature_explanation"]["score_space"] == space
        assert item["decision_threshold"] == .5


def test_private_history_lifecycle(demo):
    route = "/api/v1/history"
    payload = dict(url="https://docs.example.org/private?token=secret#fragment")
    resp = demo.post("/api/v1/scan", json=payload).json()
    assert demo.get(route).json()["total"] == 0
    payload["save_history"] = True
    saved = demo.post("/api/v1/scan", json=payload).json()
    assert saved["url"] == resp["url"]
    row = demo.get(route).json()["items"][0]
    assert row["url"] == row["canonical_url"] == "example.org"
    assert "secret" not in str(row)
    payload["save_full_url"] = True
    demo.post("/api/v1/scan", json=payload).raise_for_status()
    assert demo.get(route).json()["items"][0]["url"] == payload["url"]
    assert demo.delete(route).status_code == 422
    assert demo.delete(route + "/" + str(row["id"])).json()["deleted"] == 1
    assert demo.delete(route + "?confirm=DELETE").json()["deleted"] == 1
    demo.post("/api/v1/scan", json=payload).raise_for_status()
    with sqlite3.connect(demo.app.state.safeweb.db_path) as db:
        remaining = db.execute("SELECT expires_at - unixepoch() FROM scan_history").fetchone()[0]
        assert 29 * 86400 < remaining <= 30 * 86400
        db.execute("UPDATE scan_history SET expires_at = 0")
    assert demo.get(route).json()["total"] == 0


def test_streamlit_with_local_api(demo, monkeypatch):
    from streamlit.testing.v1 import AppTest
    from frontend import app

    def get(path, params=None):
        return demo.get(path, params=params).json(), None

    def post(path, payload):
        response = demo.post(path, json=payload)
        response.raise_for_status()
        return response.json(), None

    monkeypatch.setattr(app, "api_get", get)
    monkeypatch.setattr(app, "api_post", post)
    ui = AppTest.from_string("from frontend.app import main\nmain()", default_timeout=45)
    ui.run()
    assert not ui.exception
    ui.text_input(key="scanner_url_text").set_value("https://example.com/about")
    ui.button[0].click().run()
    assert not ui.exception
    assert ui.session_state["latest_scan"]["model_version"] == "1.1.0-rc11"
    next(b for b in ui.button if "So sánh" in b.label).click().run()
    assert not ui.exception
    assert any("Ngưỡng" in table.value and len(table.value) == 4 for table in ui.dataframe)
    next(b for b in ui.button if b.label == "Xem phân tích").click().run()
    assert not ui.exception and ui.session_state["analysis_request"] == 1
    next(b for b in ui.button if b.label == "Xem phân tích").click().run()
    assert not ui.exception and ui.session_state["analysis_request"] == 2
    assert any("Đóng góp" in entry.value for entry in ui.markdown)
    assert demo.get("/api/v1/history").json()["total"] == 0
    assert any("không được lưu" in msg.value for msg in ui.info)
    ui.checkbox(key="save_scan").check().run()
    next(b for b in ui.button if b.label == "Phân tích URL").click().run()
    assert not ui.exception
    saved = demo.get("/api/v1/history").json()["items"][0]
    assert saved["id"] == ui.session_state["latest_scan"]["scan_id"]
    history = next(t.value for t in ui.dataframe if "Thời điểm kiểm tra" in t.value)
    assert history.iloc[0]["Thời điểm kiểm tra"] == app.format_vn_timestamp(
        saved["analysis_timestamp"], milliseconds=True
    )


def test_batch_and_private_pdf(demo):
    from frontend.exports import csv_results, pdf_report, read_urls

    data = "url,note\r\nhttps://example.com/about,ok\r\n=1+1,invalid\r\n,empty\r\n"
    urls = read_urls(data.encode("utf-8-sig"))
    path = "/api/v1/scan/batch"
    before = demo.get("/api/v1/history").json()
    batch = demo.post(path, json={"urls": urls}).json()
    assert batch["model_version"] == "1.1.0-rc11"
    rows = batch["items"]
    assert [item["row"] for item in rows] == [1, 2, 3]
    assert all(item["error"] == "INVALID_URL" for item in rows[1:])
    single = demo.post("/api/v1/scan", json={"url": urls[0]}).json()
    for key in ["probability", "prediction_label", "risk_level"]:
        assert rows[0][key] == single[key]
    assert demo.get("/api/v1/history").json() == before
    assert demo.post(path, json={"urls": ["example.org"] * 501}).status_code == 422
    assert b"'=1+1" in csv_results(rows)
    assert pdf_report(single, {}).startswith(b"%PDF")
    for bad in [b"url", b"no_header\nx", b"url,url\nx,y", b"url\n" + b"x\n"*501,
                b"url\nmissing,comma", b"url\n" + bytes([255])]:
        with pytest.raises(ValueError):
            read_urls(bad)


def test_csv_interactions(demo, monkeypatch):
    from streamlit.testing.v1 import AppTest
    from frontend import app

    def submit(path, payload):
        assert path == "/api/v1/scan/batch"
        return demo.post(path, json=payload).json(), None

    monkeypatch.setattr(app, "api_post", submit)
    ui = AppTest.from_string("from frontend.app import render_batch_tab\nrender_batch_tab()", default_timeout=20)
    ui.run()
    ui.get("file_uploader")[0].upload("test.csv", b"url\nhttps://example.com/about\ninvalid url", "text/csv").run()
    ui.button[0].click().run()
    assert not ui.exception and len(ui.dataframe[0].value) == 2
    assert ui.dataframe[0].value.iloc[1]["Kết quả"] == "URL không hợp lệ"
    ui.get("file_uploader")[0].clear().run()
    assert not ui.exception and not ui.dataframe


def test_batch_limit_and_order(demo):
    urls = ["https://example.com/about", "https://example.com", "http://example.com/about",
            "https://example.com/" + "a" * 2100] * 125
    response = demo.post("/api/v1/scan/batch", json={"urls": urls})
    assert response.status_code == 200
    rows = response.json()["items"]
    assert [item["url"] for item in rows] == urls
    assert rows[-1]["error"] == "INVALID_URL"
    assert "error" not in rows[0]
    assert "decision_threshold" not in rows[-1]
    assert demo.post("/api/v1/scan/batch", json={"urls": ["https://example.com/" + "a" * 9000]}).status_code == 422
    for item in rows[:3]:
        single = demo.post("/api/v1/scan", json={"url": item["url"]}).json()
        for key in ("probability", "prediction_label", "decision_threshold"):
            assert single[key] == item[key]


def test_lazy_loading_and_optional_explanation(tmp_path):
    app = create_app(db_path=tmp_path / "lazy.db")
    with TestClient(app) as client:
        state = app.state.safeweb
        # Only the 4 active RC11 models are preloaded; 6 legacy models remain lazy.
        assert set(state.predictors) == {"forest_rc11", "tree_rc11", "lr_rc11", "svm_rc11"}
        assert state.predictor.explainer._tree_explainer is None
        avail = client.get("/api/v1/health").json()["available_models"]
        assert len(avail) == 10

        url = "https://example.com/about"
        fast = client.post(
            "/api/v1/scan",
            json={"url": url, "include_explanation": False},
        )
        assert fast.status_code == 200
        fast_body = fast.json()
        assert fast_body["feature_explanation"] is None
        assert state.predictor.explainer._tree_explainer is None

        # Legacy model loads lazily on demand and stays explanation-free when skipped.
        legacy = client.post(
            "/api/v1/scan",
            json={"url": url, "model_key": "forest_rc10", "include_explanation": False},
        )
        assert legacy.status_code == 200
        assert legacy.json()["model_version"] == "1.1.0-rc10"
        assert legacy.json()["feature_explanation"] is None
        assert "forest_rc10" in state.predictors
        assert state.predictors["forest_rc10"].explainer._tree_explainer is None

        # Persisting history always guarantees a complete explanation record.
        saved = client.post(
            "/api/v1/scan",
            json={"url": url, "save_history": True, "include_explanation": False},
        )
        assert saved.status_code == 200
        saved_body = saved.json()
        assert saved_body["feature_explanation"] is not None
        assert saved_body["probability"] == fast_body["probability"]
        assert saved_body["prediction_label"] == fast_body["prediction_label"]
        assert saved_body["decision_threshold"] == fast_body["decision_threshold"]
        assert state.predictor.explainer._tree_explainer is not None
