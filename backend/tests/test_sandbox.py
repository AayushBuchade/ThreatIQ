"""Sandbox status reports configuration only. No sample is executed."""

from fastapi.testclient import TestClient


def test_sandbox_status_is_not_configured(client: TestClient):
    response = client.get("/api/v1/sandbox/status")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "not_configured"
    assert body["configured"] is False
    assert body["provider"] == "virtualbox"
    assert "executed" in body["detail"].lower()
    assert "analysis" not in body
