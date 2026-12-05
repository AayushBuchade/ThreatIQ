"""Reputation lookups use mocked providers and never invent a score."""

import httpx
import pytest

from backend.app.services.phishguard.classifier import analyze_email


class _Response:
    def __init__(self, status_code, payload):
        self.status_code = status_code
        self._payload = payload

    def json(self):
        return self._payload


def _patch_client(monkeypatch, handler):
    calls = []

    class Client:
        def __init__(self, *args, **kwargs):
            calls.append({"timeout": kwargs.get("timeout")})

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url, headers=None, params=None):
            calls.append({"url": url, "headers": headers or {}, "params": params or {}})
            return handler(url, headers or {}, params or {})

    monkeypatch.setattr("backend.app.services.threat_intel.httpx.Client", Client)
    return calls


def _clear_keys(monkeypatch):
    monkeypatch.setattr("backend.app.services.threat_intel.settings.VIRUSTOTAL_API_KEY", "")
    monkeypatch.setattr("backend.app.services.threat_intel.settings.ABUSEIPDB_API_KEY", "")


def test_missing_keys_are_unavailable_and_make_no_request(client, monkeypatch):
    calls = _patch_client(monkeypatch, lambda *args: pytest.fail("provider was called"))
    _clear_keys(monkeypatch)
    response = client.post("/api/v1/threat-intel/lookup", json={"url": "http://phish.xyz/login"})
    assert response.status_code == 200
    body = response.json()
    providers = {item["source"]: item for item in body["providers"]}
    assert providers["virustotal"]["status"] == "unavailable"
    assert providers["virustotal"].get("malicious") is None
    assert providers["local_heuristics"]["status"] == "evaluated"
    assert providers["local_heuristics"]["findings"]
    assert calls == []
    assert "phish.xyz" not in body["indicator"] or "hxxp" in body["indicator"]
    assert body["alters_ml_probability"] is False


def test_virustotal_result_is_cached(client, monkeypatch):
    monkeypatch.setattr("backend.app.services.threat_intel.settings.VIRUSTOTAL_API_KEY", "vt-test-key")
    monkeypatch.setattr("backend.app.services.threat_intel.settings.ABUSEIPDB_API_KEY", "")

    def handler(url, headers, params):
        assert headers["x-apikey"] == "vt-test-key"
        assert "vt-test-key" not in url
        return _Response(200, {
            "data": {"attributes": {"last_analysis_stats": {
                "malicious": 4, "suspicious": 1, "harmless": 20, "undetected": 3,
            }}}
        })

    calls = _patch_client(monkeypatch, handler)
    first = client.post("/api/v1/threat-intel/lookup", json={"url": "https://example.com/a"})
    second = client.post("/api/v1/threat-intel/lookup", json={"url": "https://example.com/a"})
    assert first.status_code == 200
    assert first.json()["providers"][1]["malicious"] == 4
    assert first.json()["providers"][1]["cached"] is False
    assert second.json()["providers"][1]["cached"] is True
    assert second.json()["providers"][1]["malicious"] == 4
    assert len([item for item in calls if "url" in item]) == 1


def test_rate_limit_does_not_invent_a_score(client, monkeypatch):
    monkeypatch.setattr("backend.app.services.threat_intel.settings.VIRUSTOTAL_API_KEY", "vt-test-key")

    def handler(url, headers, params):
        return _Response(429, {"error": "quota"})

    calls = _patch_client(monkeypatch, handler)
    first = client.post("/api/v1/threat-intel/lookup", json={"url": "https://example.com/limited"})
    second = client.post("/api/v1/threat-intel/lookup", json={"url": "https://example.com/limited"})
    provider = first.json()["providers"][1]
    assert provider["status"] == "rate_limited"
    assert provider.get("malicious") is None
    assert second.json()["providers"][1]["status"] == "rate_limited"
    assert second.json()["providers"][1]["cached"] is True
    assert len([item for item in calls if "url" in item]) == 1


def test_timeout_returns_error_without_a_score(client, monkeypatch):
    monkeypatch.setattr("backend.app.services.threat_intel.settings.VIRUSTOTAL_API_KEY", "vt-test-key")

    def handler(url, headers, params):
        raise httpx.TimeoutException("timed out")

    _patch_client(monkeypatch, handler)
    response = client.post("/api/v1/threat-intel/lookup", json={"url": "https://example.com/slow"})
    provider = response.json()["providers"][1]
    assert provider["status"] == "error"
    assert "timed out" in provider["detail"].lower()
    assert provider.get("malicious") is None


@pytest.mark.parametrize("ip_value", ["10.1.1.1", "203.0.113.10", "198.51.100.10", "192.0.2.1"])
def test_non_global_ip_is_not_sent_to_abuseipdb(client, monkeypatch, ip_value):
    """Private and documentation ranges, including TEST-NET-3, are not global."""
    calls = _patch_client(monkeypatch, lambda *args: pytest.fail("provider was called"))
    monkeypatch.setattr("backend.app.services.threat_intel.settings.ABUSEIPDB_API_KEY", "abuse-test-key")
    response = client.post("/api/v1/threat-intel/lookup", json={"ip": ip_value})
    assert response.status_code == 200
    providers = {item["source"]: item for item in response.json()["providers"]}
    assert providers["abuseipdb"]["status"] == "not_applicable"
    assert providers["abuseipdb"].get("abuse_confidence_score") is None
    assert calls == []


def test_public_ip_uses_mocked_abuseipdb_and_records_once(client, db_session, monkeypatch):
    monkeypatch.setattr("backend.app.services.threat_intel.settings.ABUSEIPDB_API_KEY", "abuse-test-key")

    def handler(url, headers, params):
        assert params["ipAddress"] == "8.8.8.8"
        assert "SECRET-EMAIL" not in url
        assert headers["Key"] == "abuse-test-key"
        return _Response(200, {"data": {"abuseConfidenceScore": 80, "totalReports": 12, "countryCode": "ZZ"}})

    calls = _patch_client(monkeypatch, handler)
    payload = {"ip": "8.8.8.8", "record": True}
    first = client.post("/api/v1/threat-intel/lookup", json=payload)
    second = client.post("/api/v1/threat-intel/lookup", json=payload)
    assert first.json()["providers"][2]["abuse_confidence_score"] == 80
    assert first.json()["providers"][2]["cached"] is False
    assert first.json()["recorded"] is True
    assert second.json()["providers"][2]["cached"] is True
    assert second.json()["providers"][2]["abuse_confidence_score"] == 80
    assert second.json()["duplicate"] is True
    assert second.json()["event_id"] == first.json()["event_id"]
    assert len([item for item in calls if "url" in item]) == 1
    from backend.app.models.security_event import SecurityEvent
    from sqlalchemy import select
    stored = db_session.execute(
        select(SecurityEvent).where(SecurityEvent.event_id == first.json()["event_id"])
    ).scalar_one()
    assert stored.threat_score == 0.0
    assert "abuse-test-key" not in str(stored.attributes)


def test_email_evidence_does_not_change_probability_or_send_the_body(client, monkeypatch):
    monkeypatch.setattr("backend.app.services.threat_intel.settings.VIRUSTOTAL_API_KEY", "vt-test-key")
    secret = "SECRET-BODY-TOKEN-DO-NOT-SEND"

    def handler(url, headers, params):
        blob = f"{url} {params}"
        assert secret not in blob
        return _Response(200, {
            "data": {"attributes": {"last_analysis_stats": {
                "malicious": 1, "suspicious": 0, "harmless": 1, "undetected": 0,
            }}}
        })

    _patch_client(monkeypatch, handler)
    body = f"{secret} review http://evil.xyz/pay"
    direct = analyze_email("", "", body)
    response = client.post("/api/v1/email/analyze", json={"body": body})
    payload = response.json()
    assert payload["phishing_probability"] == direct["phishing_probability"]
    assert payload["threat_intelligence"]["alters_ml_probability"] is False
    assert payload["threat_intelligence"]["indicators"]
    assert payload["threat_intelligence"]["indicators"][0]["providers"][1]["malicious"] == 1
