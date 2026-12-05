"""Investigation links, labeled demo rows, API access, and malformed Gemini output."""

from backend.app.core.security import api_access_failure


def test_correlation_uses_only_shared_stored_addresses(client):
    first = client.post("/api/v1/events/ingest", json={
        "event_type": "auth.login.failed",
        "severity": "high",
        "message": "mailbox login",
        "source_ip": "198.51.100.20",
        "destination_ip": "198.51.100.10",
    })
    second = client.post("/api/v1/events/ingest", json={
        "event_type": "network.port_scan",
        "severity": "medium",
        "message": "scan from same source",
        "source_ip": "198.51.100.20",
    })
    other = client.post("/api/v1/events/ingest", json={
        "event_type": "auth.login.failed",
        "severity": "low",
        "message": "different source",
        "source_ip": "198.51.100.77",
    })
    body = client.get(f"/api/v1/operations/correlation/{first.json()['event_id']}").json()
    related = {item["event_id"] for item in body["related_events"]}
    assert second.json()["event_id"] in related
    assert other.json()["event_id"] not in related
    assert "No tactic was inferred" in body["basis"]
    missing = client.get("/api/v1/operations/correlation/tiq-doesnotexist")
    assert missing.status_code == 404


def test_demo_lab_is_labeled_and_not_duplicated(client):
    first = client.post("/api/v1/operations/demo-lab")
    assert first.status_code == 200
    body = first.json()
    assert body["created"] is True
    assert body["dataset"] == "synthetic_demo"
    assert "not observed detections" in body["basis"]
    second = client.post("/api/v1/operations/demo-lab").json()
    assert second["created"] is False
    assert second["event_ids"] == body["event_ids"]
    risk = client.get("/api/v1/operations/risk").json()
    assert risk["synthetic_events"] == len(body["event_ids"])
    explained = client.get(f"/api/v1/operations/explain/{body['event_ids'][0]}").json()
    assert explained["message"].startswith("[synthetic demo]")


def test_api_key_rejects_missing_and_accepts_the_configured_key(client, monkeypatch):
    monkeypatch.setattr("backend.app.core.security.settings.ENVIRONMENT", "development")
    monkeypatch.setattr("backend.app.core.security.settings.API_ACCESS_TOKEN", "local-test-key")
    denied = client.get("/api/v1/health")
    assert denied.status_code == 401
    allowed = client.get("/api/v1/health", headers={"X-API-Key": "local-test-key"})
    assert allowed.status_code == 200
    oversized = api_access_failure("/api/v1/health", "POST", {}, "2000000")
    assert oversized.status_code == 413
    malformed = api_access_failure("/api/v1/health\x00", "GET", {}, None)
    assert malformed.status_code == 400


def test_malformed_gemini_response_uses_local_fallback(client, monkeypatch):
    monkeypatch.setattr("backend.app.services.gemini_copilot.settings.GEMINI_API_KEY", "gemini-test-key")
    created = client.post("/api/v1/events/ingest", json={
        "event_type": "auth.login.failed",
        "severity": "low",
        "message": "malformed model response",
    })
    event_id = created.json()["event_id"]

    class Response:
        status_code = 200

        def json(self):
            return {"candidates": "not-a-list"}

    monkeypatch.setattr("backend.app.services.gemini_copilot.httpx.post", lambda *args, **kwargs: Response())
    body = client.post("/api/v1/operations/copilot/events", json={"event_ids": [event_id]}).json()
    assert body["source"] == "local"
    assert body["model_called"] is True
    assert "malformed" in body["detail"].lower() or "no candidates" in body["detail"].lower()
    assert event_id in body["citations"]
    assert created.json()["threat_score"] == body["evidence"][0]["stored_threat_score"]
