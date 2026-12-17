"""Offline Streamlit interaction tests."""

from streamlit.testing.v1 import AppTest

from frontend import app


def test_rc11_picker_and_isolated_research(monkeypatch):
    requests = []

    def scan(path, payload):
        requests.append(payload)
        return dict(url=payload["url"], model_name=payload["model_key"], model_version="test",
                    decision_threshold=.5, probability=.1, prediction_label="Benign"), None

    monkeypatch.setattr(app, "api_post", scan)
    ui = AppTest.from_string(
        "from frontend.app import render_scanner_tab, render_research\n"
        "render_scanner_tab()\nrender_research()"
    ).run()
    assert not ui.exception and not ui.radio
    picker = ui.selectbox(key="scan_model_rc11")
    assert picker.options == ["Random Forest · Mặc định", "Decision Tree",
                              "Logistic Regression", "SVM (LinearSVC)"]
    assert picker.value == "Random Forest"
    ui.text_input(key="research_url").set_value("https://example.com/about")
    ui.multiselect(key="research_models").set_value(list(app.RESEARCH_MODELS))
    next(b for b in ui.button if b.label == "Chạy đối chiếu").click().run()
    assert not ui.exception and len(ui.dataframe[0].value) == 6
    assert {r["model_key"] for r in requests} == {
        "forest_rc10", "forest_rc5", "decision_tree", "random_forest", "logistic_regression", "svm"
    }
    assert all(r["save_history"] is False for r in requests)
    assert all(r["include_explanation"] is False for r in requests)
    assert "latest_scan" not in ui.session_state
    assert ui.selectbox(key="scan_model_rc11").value == "Random Forest"


def test_history_vietnam_time():
    assert app.format_vn_timestamp("2026-12-05T09:37:20.460161+00:00", milliseconds=True) == (
        "05/12/2026 16:37:20.460 (GMT+7)"
    )
    for stamp in ("2026-12-12T17:00:00Z", "2026-12-13T00:00:00+07:00"):
        assert app.format_vn_timestamp(stamp) == "13/12/2026 00:00:00 (GMT+7)"


def test_failed_submission_clears_previous_result(monkeypatch):
    def failed_scan(path, payload):
        assert path == "/api/v1/scan"
        assert payload["save_history"] is False
        return None, "offline"

    monkeypatch.setattr(app, "api_post", failed_scan)
    ui = AppTest.from_string("from frontend.app import render_scanner_tab\nrender_scanner_tab()")
    ui.run()
    assert not ui.exception
    ui.session_state["latest_scan"] = {"url": "https://previous.example"}
    assert not ui.checkbox[0].value and not ui.checkbox[1].value
    ui.text_input[0].set_value("https://example.com")
    ui.button[0].click().run()
    assert not ui.exception
    assert "offline" in ui.error[0].value
    assert "latest_scan" not in ui.session_state


def test_history_page_resets_when_filter_changes(monkeypatch):
    offsets = []

    def history(path, params):
        offsets.append(params["offset"])
        return {"total": 101, "items": []}, None

    monkeypatch.setattr(app, "api_get", history)
    ui = AppTest.from_string("from frontend.app import render_history_tab\nrender_history_tab()")
    ui.run()
    next(b for b in ui.button if b.label == "Trang sau").click().run()
    next(b for b in ui.button if b.label == "Làm mới lịch sử").click().run()
    ui.text_input[0].set_value("example").run()
    assert not ui.exception
    assert offsets == [0, 50, 50, 0]


def test_example_replaces_unsent_draft(monkeypatch):
    submissions = []

    def record(path, payload):
        submissions.append(payload["url"])
        return None, "offline"

    monkeypatch.setattr(app, "api_post", record)
    ui = AppTest.from_string("from frontend.app import render_scanner_tab\nrender_scanner_tab()")
    ui.run()
    for draft in ["https://example.com/about", "invalid url"]:
        previous_key = ui.text_input[0].key
        ui.text_input[0].set_value(draft)
        ui.pills[0].set_value("Giả mạo PayPal").run()
        assert not ui.exception
        assert ui.text_input[0].key != previous_key
        assert ui.text_input[0].value == app.DEMO_CHIPS["Giả mạo PayPal"]
        ui.button[0].click().run()
        assert submissions[-1] == app.DEMO_CHIPS["Giả mạo PayPal"]


def test_mismatched_response_is_not_presented(monkeypatch):
    monkeypatch.setattr(app, "api_post", lambda *_: ({"url": "https://previous.example"}, None))
    ui = AppTest.from_string("from frontend.app import render_scanner_tab\nrender_scanner_tab()").run()
    ui.text_input[0].set_value("https://example.com")
    ui.button[0].click().run()
    assert not ui.exception
    assert "không khớp" in ui.error[0].value
    assert "latest_scan" not in ui.session_state


def test_extended_binary_features_formatted_consistently():
    assert app.format_feature_value("doc_section", 1) == "Có (1)"
    assert app.format_feature_value("doc_section", 0) == "Không (0)"
    assert app.format_feature_value("file_page", 1) == "Có (1)"
    assert app.format_feature_value("file_page", 0) == "Không (0)"


def test_pdf_report_truncates_oversized_hostname():
    from frontend.exports import pdf_report

    long_host = ".".join(["a" * 50] * 8) + ".example.com"
    scan = {
        "url": f"https://{long_host}/secret?token=123",
        "prediction_label": "Benign",
        "probability": 0.12,
        "decision_threshold": 0.34,
        "model_name": "Random Forest",
        "model_version": "1.1.0-rc11",
        "analysis_timestamp": "2026-12-17T02:00:00+00:00",
        "feature_explanation": {
            "score_space": "tree_probability",
            "top_contributors": [
                {"feature": "url_length", "value": 420.0, "contribution": 0.05}
            ],
        },
    }
    pdf_bytes = pdf_report(scan, {"url_length": "Độ dài URL"})
    assert pdf_bytes.startswith(b"%PDF")
    assert b"token=123" not in pdf_bytes


def test_cached_pdf_avoids_redundant_renders(monkeypatch):
    calls = 0

    def fake_pdf(scan, names):
        nonlocal calls
        calls += 1
        return b"%PDF-mock"

    monkeypatch.setattr(app, "pdf_report", fake_pdf)
    app._cached_pdf_bytes.clear()
    scan = {
        "url": "https://example.com/about",
        "prediction_label": "Benign",
        "probability": 0.2047,
        "decision_threshold": 0.34,
        "model_name": "Random Forest",
        "model_version": "1.1.0-rc11",
        "analysis_timestamp": "2026-12-17T03:00:00+00:00",
        "feature_explanation": {"score_space": "tree_probability", "top_contributors": []},
    }
    first = app.build_scan_pdf(scan)
    second = app.build_scan_pdf(scan)
    assert first == second == b"%PDF-mock"
    assert calls == 1
