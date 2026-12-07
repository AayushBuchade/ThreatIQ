"""Gemini retry bounds and separation of synthetic demo rows from risk."""

import json


def _ingest(client, **extra):
    payload = {"event_type": "auth.login.failed", "severity": "critical", "message": "observed login"}
    payload.update(extra)
    response = client.post("/api/v1/events/ingest", json=payload)
    assert response.status_code == 202
    return response.json()


def _ok(event_id, score):
    class Response:
        status_code = 200

        def json(self):
            return {"candidates": [{"content": {"parts": [{"text": json.dumps({
                "summary": f"{event_id} is stored with threat score {score}.",
                "findings": [{"statement": f"Stored threat score {score}.", "event_ids": [event_id]}],
            })}]}}]}

    return Response()


def _status(code):
    class Response:
        status_code = code

        def json(self):
            return {}

    return Response()


def test_demo_rows_are_excluded_from_the_risk_index(client):
    observed = _ingest(client)
    demo = client.post("/api/v1/operations/demo-lab")
    assert demo.status_code == 200
    risk = client.get("/api/v1/operations/risk").json()
    assert risk["stored_events"] == 1
    assert risk["by_severity"]["critical"] == 1
    assert risk["by_severity"]["high"] == 0
    assert risk["synthetic_events"] == 2
    assert risk["synthetic_by_severity"]["high"] == 1
    assert risk["synthetic_by_severity"]["medium"] == 1
    assert "excluded from this index" in risk["basis"]
    assert observed["event_id"] not in demo.json()["event_ids"]


def test_gemini_retries_429_on_the_same_model(client, monkeypatch):
    monkeypatch.setattr("backend.app.services.gemini_copilot.settings.GEMINI_API_KEY", "gemini-test-key")
    monkeypatch.setattr("backend.app.services.gemini_copilot.settings.GEMINI_MAX_RETRIES", 1)
    monkeypatch.setattr("backend.app.services.gemini_copilot.settings.GEMINI_FALLBACK_MODEL", "")
    created = _ingest(client, severity="low", message="retry login")
    event_id = created["event_id"]
    urls = []

    def post(url, headers=None, json=None, timeout=None):
        urls.append(url)
        if len(urls) == 1:
            return _status(429)
        return _ok(event_id, created["threat_score"])

    monkeypatch.setattr("backend.app.services.gemini_copilot.httpx.post", post)
    body = client.post("/api/v1/operations/copilot/events", json={"event_ids": [event_id]}).json()
    assert body["source"] == "gemini"
    assert len(urls) == 2
    assert urls[0] == urls[1]
    assert "gemini-2.0-flash-lite" not in urls[0]


def test_gemini_uses_the_fallback_model_after_bounded_503s(client, monkeypatch):
    monkeypatch.setattr("backend.app.services.gemini_copilot.settings.GEMINI_API_KEY", "gemini-test-key")
    monkeypatch.setattr("backend.app.services.gemini_copilot.settings.GEMINI_MODEL", "gemini-2.0-flash")
    monkeypatch.setattr("backend.app.services.gemini_copilot.settings.GEMINI_FALLBACK_MODEL", "gemini-2.0-flash-lite")
    monkeypatch.setattr("backend.app.services.gemini_copilot.settings.GEMINI_MAX_RETRIES", 1)
    created = _ingest(client, severity="low", message="fallback login")
    event_id = created["event_id"]
    urls = []

    def post(url, headers=None, json=None, timeout=None):
        urls.append(url)
        if "flash-lite" in url:
            return _ok(event_id, created["threat_score"])
        return _status(503)

    monkeypatch.setattr("backend.app.services.gemini_copilot.httpx.post", post)
    body = client.post("/api/v1/operations/copilot/events", json={"event_ids": [event_id]}).json()
    assert body["source"] == "gemini"
    assert len(urls) == 3
    assert urls[-1].endswith("/gemini-2.0-flash-lite:generateContent")
    assert all(item.endswith("/gemini-2.0-flash:generateContent") for item in urls[:-1])


def test_gemini_stops_when_every_attempt_is_rate_limited(client, monkeypatch):
    monkeypatch.setattr("backend.app.services.gemini_copilot.settings.GEMINI_API_KEY", "gemini-test-key")
    monkeypatch.setattr("backend.app.services.gemini_copilot.settings.GEMINI_MAX_RETRIES", 1)
    monkeypatch.setattr("backend.app.services.gemini_copilot.settings.GEMINI_FALLBACK_MODEL", "gemini-2.0-flash-lite")
    created = _ingest(client, severity="low", message="limited login")
    urls = []

    def post(url, headers=None, json=None, timeout=None):
        urls.append(url)
        return _status(429)

    monkeypatch.setattr("backend.app.services.gemini_copilot.httpx.post", post)
    body = client.post("/api/v1/operations/copilot/events", json={"event_ids": [created["event_id"]]}).json()
    assert len(urls) == 4
    assert body["source"] == "local"
    assert body["status"] == "rate_limited"
    assert "rate limit" in body["detail"].lower()


def test_briefing_does_not_retry_a_non_retryable_status(client, monkeypatch):
    monkeypatch.setattr("backend.app.services.operations.settings.GEMINI_API_KEY", "gemini-test-key")
    monkeypatch.setattr("backend.app.services.gemini_copilot.settings.GEMINI_API_KEY", "gemini-test-key")
    monkeypatch.setattr("backend.app.services.gemini_copilot.settings.GEMINI_MAX_RETRIES", 1)
    urls = []

    def post(url, headers=None, json=None, timeout=None):
        urls.append(url)
        return _status(400)

    monkeypatch.setattr("backend.app.services.operations.httpx.post", post)
    body = client.get("/api/v1/operations/overview").json()
    assert len(urls) == 1
    assert body["briefing"]["status"] == "error"
    assert body["briefing"]["text"] is None
    assert "400" in body["briefing"]["detail"]
