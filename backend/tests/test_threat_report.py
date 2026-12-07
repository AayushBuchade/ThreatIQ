"""Explanation report, stored token evidence, and Gemini JSON diagnostics."""

import json as jsonlib


PHISHING = (
    "URGENT: Your account has been suspended. "
    "Click here to verify your password at http://secure-login.example/update"
)


def _ingest(client, message, **extra):
    payload = {"event_type": "auth.login.failed", "severity": "high", "message": message, "source_ip": "203.0.113.10"}
    payload.update(extra)
    response = client.post("/api/v1/events/ingest", json=payload)
    assert response.status_code == 202
    return response.json()


def test_explain_report_uses_stored_fields_and_leaves_gaps(client):
    created = _ingest(client, "mailbox login from the test console")
    body = client.get(f"/api/v1/operations/explain/{created['event_id']}").json()
    report = body["report"]
    assert body["stored_threat_score"] == created["threat_score"]
    assert report["threat_classification"]["event_type"] == "auth.login.failed"
    assert report["threat_classification"]["prediction"] is None
    assert "No ATT&CK technique" in report["threat_classification"]["basis"]
    assert report["potential_impact"]["status"] == "missing"
    assert body["token_evidence"]["status"] == "unavailable"
    assert body["token_evidence"]["contributions"] == []
    assert any(item["label"] == "source_ip" and item["value"] == "203.0.113.10" for item in report["verified_evidence"])
    assert any("203.0.113.10" in item["action"] for item in report["recommended_actions"])
    joined = jsonlib.dumps(report)
    assert "ransomware" not in joined.lower()
    assert "credential theft" not in joined.lower()


def test_new_email_analysis_persists_token_contributions(client):
    recorded = client.post("/api/v1/email/analyze", json={
        "subject": "Account notice",
        "sender": "alerts@example.test",
        "body": PHISHING,
        "record": True,
    })
    assert recorded.status_code == 200
    saved = recorded.json()
    assert saved["token_contributions"]
    explained = client.get(f"/api/v1/operations/explain/{saved['event_id']}").json()
    assert explained["token_evidence"]["status"] == "stored"
    assert explained["token_evidence"]["contributions"][0]["token"] == saved["token_contributions"][0]["token"]
    assert explained["stored_attributes"]["phishing_probability"] == saved["phishing_probability"]
    assert "not recomputed" in explained["token_evidence"]["detail"]


def test_old_email_event_without_tokens_stays_unavailable(client):
    created = _ingest(
        client,
        "older recorded phishing preview",
        event_type="email.phishing.analysis",
        severity="low",
        attributes={"prediction": "phishing", "phishing_probability": 0.25},
    )
    body = client.get(f"/api/v1/operations/explain/{created['event_id']}").json()
    assert body["token_evidence"]["status"] == "unavailable"
    assert "not stored" in body["token_evidence"]["detail"]
    assert "were not recomputed" in body["token_evidence"]["detail"]
    assert body["stored_attributes"]["phishing_probability"] == 0.25


def test_truncated_gemini_json_reports_finish_reason(client, monkeypatch):
    monkeypatch.setattr("backend.app.services.gemini_copilot.settings.GEMINI_API_KEY", "gemini-test-key")
    created = _ingest(client, "truncated model text", severity="low")
    seen = {}

    class Response:
        status_code = 200

        def json(self):
            return {"candidates": [{"finishReason": "MAX_TOKENS", "content": {"parts": [{"text": '{"summary":'}]}}]}

    def post(url, headers=None, json=None, timeout=None):
        seen["config"] = json["generationConfig"]
        return Response()

    monkeypatch.setattr("backend.app.services.gemini_copilot.httpx.post", post)
    body = client.post("/api/v1/operations/copilot/events", json={"event_ids": [created["event_id"]]}).json()
    assert seen["config"]["maxOutputTokens"] == 512
    assert seen["config"]["responseMimeType"] == "application/json"
    assert seen["config"]["responseSchema"]["required"] == ["summary", "findings"]
    assert body["source"] == "local"
    assert body["model_called"] is True
    assert "finishReason=MAX_TOKENS" in body["detail"]
    assert "no usable JSON" in body["detail"]
    assert f"Stored threat score {created['threat_score']}" in body["summary"]
    assert body["report"]["recommended_actions"]
    assert created["event_id"] in body["citations"]
