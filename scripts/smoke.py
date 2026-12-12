"""Verify the running SafeWeb stack without writing scan history."""
import json
import urllib.request


def request(url, payload=None):
    data = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=25) as resp:
        return resp.read()


def main():
    base = "http://127.0.0.1:8000/api/v1/"
    assert request("http://127.0.0.1:8501/_stcore/health").strip() == b"ok"
    health = json.loads(request(base + "health"))
    assert health["database_ok"] and health["model_loaded"]
    before = json.loads(request(base + "history?limit=1"))["total"]
    for key in ("decision_tree", "random_forest", "logistic_regression", "svm"):
        body = json.loads(request(base + "scan", {
            "url": "https://example.org/docs?page=2", "model_key": key, "save_history": False}))
        assert body["scan_id"] is None and len(body["extracted_features"]) == 27
        assert 0 <= body["probability"] <= 1 and body["feature_explanation"]["top_contributors"]
        print(key, "OK")
    assert json.loads(request(base + "history?limit=1"))["total"] == before


if __name__ == "__main__":
    main()
