"""Incident workflow, inventory risk, CEF ingest, and grounded copilot search."""

def test_cef_event_is_stored(client):
    raw = "CEF:0|ThreatIQ|Mail|1.0|phishing|Phishing message|8|src=198.51.100.8 dst=203.0.113.9 msg=Suspicious login link"
    response = client.post("/api/v1/events/cef", json={"message": raw})
    assert response.status_code == 201
    body = response.json()
    assert body["severity"] == "high"
    assert body["source_ip"] == "198.51.100.8"
    assert body["attributes"]["cef_name"] == "Phishing message"


def test_incident_links_a_real_event_and_risk_counts_it(client):
    created = client.post("/api/v1/events/ingest", json={
        "event_type": "auth.login.failed",
        "severity": "critical",
        "message": "repeated mailbox login failure",
        "source_ip": "198.51.100.20",
        "destination_ip": "10.0.0.8",
    })
    event_id = created.json()["event_id"]
    missing = client.post("/api/v1/operations/incidents", json={
        "title": "Missing",
        "severity": "high",
        "event_ids": ["tiq-does-not-exist"],
    })
    assert missing.status_code == 422
    incident = client.post("/api/v1/operations/incidents", json={
        "title": "Mailbox failures",
        "severity": "critical",
        "summary": "Opened from live monitoring",
        "event_ids": [event_id],
    })
    assert incident.status_code == 201
    incident_id = incident.json()["incident_id"]
    updated = client.post(f"/api/v1/operations/incidents/{incident_id}/status", json={"status": "investigating"})
    assert updated.json()["status"] == "investigating"
    risk = client.get("/api/v1/operations/risk").json()
    assert risk["by_severity"]["critical"] >= 1
    assert risk["open_incidents"] == 1
    assert "not a breach prediction" in risk["basis"]
    paths = client.get("/api/v1/operations/paths").json()
    assert any(edge["source_ip"] == "198.51.100.20" for edge in paths["edges"])
    answer = client.post("/api/v1/operations/copilot", json={"question": "mailbox login failure"}).json()
    assert any(item["event_id"] == event_id for item in answer["events"])
    assert "not a model prediction" in answer["answer"]
    empty = client.post("/api/v1/operations/copilot", json={"question": "zzzz-unmatched-token"}).json()
    assert empty["events"] == []
    assert "No answer was generated" in empty["answer"]


def test_simulation_uses_the_seed_and_rejects_bad_bounds(client):
    payload = {"trials": 200, "loss_low": 10, "loss_high": 20, "annual_events": 2, "seed": 7}
    first = client.post("/api/v1/operations/simulate", json=payload).json()
    second = client.post("/api/v1/operations/simulate", json=payload).json()
    assert first == second
    assert "not an observed loss" in first["basis"]
    assert 20 <= first["min"] <= first["max"] <= 40
    rejected = client.post("/api/v1/operations/simulate", json={**payload, "loss_high": 5})
    assert rejected.status_code == 422


def test_assumptions_do_not_echo_secrets(client):
    body = client.get("/api/v1/operations/assumptions").json()
    names = {item["name"] for item in body["checks"]}
    assert "sklearn_pin" in names
    assert "virustotal_key" in names
    blob = str(body)
    assert "apiKey" not in blob
    assert "x-apikey" not in blob


def test_overview_uses_stored_counts_and_skips_gemini_without_a_key(client, monkeypatch):
    monkeypatch.setattr("backend.app.services.operations.settings.GEMINI_API_KEY", "")
    calls = []
    monkeypatch.setattr("backend.app.services.operations.httpx.post", lambda *args, **kwargs: calls.append(args) or (_ for _ in ()).throw(AssertionError("Gemini was called")))
    created = client.post("/api/v1/events/ingest", json={
        "event_type": "auth.login.failed",
        "severity": "high",
        "message": "overview alert",
    })
    assert created.status_code == 202
    overview = client.get("/api/v1/operations/overview")
    assert overview.status_code == 200
    body = overview.json()
    assert body["distribution"]["high"] >= 1
    assert len(body["activity"]) == 7
    assert sum(item["count"] for item in body["activity"]) >= 1
    assert any(item["event_id"] == created.json()["event_id"] for item in body["alerts"])
    assert body["briefing"]["status"] == "unavailable"
    assert body["briefing"]["text"] is None
    assert calls == []


def test_overview_briefing_uses_mocked_gemini(client, monkeypatch):
    monkeypatch.setattr("backend.app.services.operations.settings.GEMINI_API_KEY", "gemini-test-key")

    class Response:
        status_code = 200

        def json(self):
            return {"candidates": [{"content": {"parts": [{"text": "Two high alerts are stored."}]}}]}

    def post(url, headers=None, json=None, timeout=None):
        assert headers["x-goog-api-key"] == "gemini-test-key"
        assert "gemini-test-key" not in url
        assert "overview alert" not in str(json)
        return Response()

    monkeypatch.setattr("backend.app.services.operations.httpx.post", post)
    client.post("/api/v1/events/ingest", json={
        "event_type": "auth.login.failed",
        "severity": "high",
        "message": "overview alert",
    })
    body = client.get("/api/v1/operations/overview").json()
    assert body["briefing"]["status"] == "ok"
    assert body["briefing"]["text"] == "Two high alerts are stored."
    assert "gemini-test-key" not in str(body)
