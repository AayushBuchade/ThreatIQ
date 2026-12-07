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


def test_simple_report_does_not_treat_a_model_label_as_confirmed(client):
    recorded = client.post("/api/v1/email/analyze", json={
        "subject": "Account notice",
        "sender": "alerts@example.test",
        "body": PHISHING,
        "record": True,
    })
    assert recorded.status_code == 200
    saved = recorded.json()
    simple = saved["simple"]["records"][0]
    assert simple["tone"] == "caution"
    assert "not confirmation" in simple["verdict"].lower()
    assert "Account notice" in simple["about"]
    assert any(item["result"] == "not_verified" for item in simple["authentication"])
    assert [item["check"] for item in simple["authentication"]] == ["SPF", "DKIM", "DMARC"]
    assert "not confirmed" in simple["possible_consequences"].lower()
    assert "Confirmed impact: none" in simple["confirmed_impact"]
    assert simple["recommendations"][0]["priority"] == 1
    explained = client.get(f"/api/v1/operations/explain/{saved['event_id']}").json()
    explained_simple = explained["report"]["simple"]["records"][0]
    assert "not confirmation" in explained_simple["verdict"].lower()
    assert explained_simple["authentication"][0]["result"] == "not_verified"
    assert "confirmed phishing" not in jsonlib.dumps(explained["report"]["simple"]).lower()


def test_prompt_includes_email_context_without_inventing_authentication(client, monkeypatch):
    monkeypatch.setattr("backend.app.services.gemini_copilot.settings.GEMINI_API_KEY", "gemini-test-key")
    created = _ingest(
        client,
        "Please review the account notice",
        event_type="email.phishing.analysis",
        severity="low",
        attributes={
            "subject": "Account notice",
            "sender": "alerts@example.test",
            "prediction": "legitimate",
            "phishing_probability": 0.2,
            "suspicious_urls": [{"defanged": "hxxp://example[.]test/login", "reason": "stored url"}],
        },
    )
    seen = {}

    class Response:
        status_code = 200

        def json(self):
            return {"candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": jsonlib.dumps({
                "summary": "The stored message is an account notice. The model label is an estimate, not confirmation.",
                "findings": [{"statement": "The stored message is an account notice.", "event_ids": [created["event_id"]]}],
            })}]}}]}

    def post(url, headers=None, json=None, timeout=None):
        seen["prompt"] = json["contents"][0]["parts"][0]["text"]
        return Response()

    monkeypatch.setattr("backend.app.services.gemini_copilot.httpx.post", post)
    body = client.post("/api/v1/operations/copilot/events", json={"event_ids": [created["event_id"]]}).json()
    assert "Account notice" in seen["prompt"]
    assert "alerts@example.test" in seen["prompt"]
    assert "hxxp://example[.]test/login" in seen["prompt"]
    assert "not confirmation" in seen["prompt"]
    assert "Do not invent SPF" in seen["prompt"]
    assert body["source"] == "gemini"
    assert "not confirmation" in body["summary"].lower()
    local = client.post("/api/v1/operations/copilot/events", json={
        "event_ids": [created["event_id"]],
        "use_gemini": False,
    }).json()
    assert local["source"] == "local"
    assert f"Stored threat score {created['threat_score']}" in local["summary"]
    assert "not confirmation" in local["summary"].lower()
    assert local["report"]["simple"]["records"][0]["authentication"][0]["result"] == "not_verified"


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
