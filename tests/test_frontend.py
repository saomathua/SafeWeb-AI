"""Offline Streamlit interaction tests."""

from streamlit.testing.v1 import AppTest

from frontend import app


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
    ui.checkbox[0].uncheck()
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
    ui.button[1].click().run()
    ui.text_input[0].set_value("example").run()
    assert not ui.exception
    assert offsets == [0, 50, 0]
