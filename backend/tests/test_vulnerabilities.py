"""NVD CVE integration uses a mocked provider and never invents a CVSS value."""

import httpx
import pytest


class _Response:
    def __init__(self, status_code, payload):
        self.status_code = status_code
        self._payload = payload

    def json(self):
        return self._payload


def _cve_payload(cve_id, base_score=None, severity="HIGH", vector=None):
    metrics = {}
    if base_score is not None:
        metrics["cvssMetricV31"] = [{
            "type": "Primary",
            "cvssData": {
                "version": "3.1",
                "baseScore": base_score,
                "baseSeverity": severity,
                "vectorString": vector or "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "exploitabilityScore": 3.9,
                "impactScore": 5.9,
            },
        }]
    return {
        "totalResults": 1,
        "vulnerabilities": [{
            "cve": {
                "id": cve_id,
                "published": "2021-12-10T10:15:09.143",
                "lastModified": "2024-11-01T12:00:00.000",
                "descriptions": [{"lang": "en", "value": f"Description for {cve_id}."}],
                "metrics": metrics,
                "weaknesses": [{"description": [{"lang": "en", "value": "CWE-502"}]}],
                "references": [{"url": f"https://nvd.nist.gov/vuln/detail/{cve_id}"}],
            }
        }],
    }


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

    monkeypatch.setattr("backend.app.services.vulnerability.httpx.Client", Client)
    return calls


def _clear_key(monkeypatch):
    monkeypatch.setattr("backend.app.services.vulnerability.settings.NVD_API_KEY", "")


def _requests(calls):
    return [item for item in calls if "url" in item]


def test_lookup_without_key_uses_nvd_and_asset_weight(client, monkeypatch):
    _clear_key(monkeypatch)

    def handler(url, headers, params):
        assert "apiKey" not in headers
        assert params["cveId"] == "CVE-2021-44228"
        assert url == "https://services.nvd.nist.gov/rest/json/cves/2.0"
        return _Response(200, _cve_payload("CVE-2021-44228", 10.0, "CRITICAL"))

    calls = _patch_client(monkeypatch, handler)
    response = client.post(
        "/api/v1/vulnerabilities/lookup",
        json={"cve_id": "cve-2021-44228", "asset_criticality": "critical"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["cve_id"] == "CVE-2021-44228"
    assert body["cvss"]["version"] == "3.1"
    assert body["cvss"]["base_score"] == 10.0
    assert body["cvss"]["base_severity"] == "CRITICAL"
    assert body["weaknesses"] == ["CWE-502"]
    assert body["risk"]["risk_score"] == 100.0
    assert body["risk"]["risk_band"] == "critical"
    assert body["risk"]["asset_weight"] == 1.0
    assert any("x 1.00 x 10 = 100.0" in line for line in body["risk"]["explanation"])
    assert body["cached"] is False
    assert len(_requests(calls)) == 1


def test_optional_api_key_is_sent_only_as_a_header(client, monkeypatch):
    monkeypatch.setattr("backend.app.services.vulnerability.settings.NVD_API_KEY", "nvd-test-key")

    def handler(url, headers, params):
        assert headers["apiKey"] == "nvd-test-key"
        assert "nvd-test-key" not in url
        return _Response(200, _cve_payload("CVE-2024-0001", 5.0, "MEDIUM"))

    _patch_client(monkeypatch, handler)
    response = client.post(
        "/api/v1/vulnerabilities/lookup",
        json={"cve_id": "CVE-2024-0001", "asset_criticality": "low"},
    )
    body = response.json()
    assert response.status_code == 200
    assert body["risk"]["risk_score"] == 20.0
    assert body["risk"]["risk_band"] == "low"
    assert "nvd-test-key" not in response.text


def test_successful_lookup_is_cached(client, monkeypatch):
    _clear_key(monkeypatch)
    _patch_client(
        monkeypatch,
        lambda *args: _Response(200, _cve_payload("CVE-2024-0002", 7.5, "HIGH")),
    )
    payload = {"cve_id": "CVE-2024-0002", "asset_criticality": "high"}
    first = client.post("/api/v1/vulnerabilities/lookup", json=payload)
    second = client.post("/api/v1/vulnerabilities/lookup", json=payload)
    assert first.json()["cached"] is False
    assert second.json()["cached"] is True
    assert second.json()["cvss"]["base_score"] == 7.5
    assert second.json()["risk"]["risk_score"] == 60.0


def test_rate_limit_returns_no_cvss_and_is_cached(client, monkeypatch):
    _clear_key(monkeypatch)
    calls = _patch_client(monkeypatch, lambda *args: _Response(429, {"error": "quota"}))
    payload = {"cve_id": "CVE-2024-0003", "asset_criticality": "critical"}
    first = client.post("/api/v1/vulnerabilities/lookup", json=payload)
    second = client.post("/api/v1/vulnerabilities/lookup", json=payload)
    body = first.json()
    assert body["status"] == "rate_limited"
    assert body["cvss"] is None
    assert body["risk"]["risk_score"] is None
    assert body["risk"]["risk_band"] == "unscored"
    assert second.json()["cached"] is True
    assert len(_requests(calls)) == 1


def test_timeout_returns_error_without_a_score(client, monkeypatch):
    _clear_key(monkeypatch)

    def handler(*args):
        raise httpx.TimeoutException("timed out")

    _patch_client(monkeypatch, handler)
    response = client.post(
        "/api/v1/vulnerabilities/lookup",
        json={"cve_id": "CVE-2024-0004", "asset_criticality": "high"},
    )
    body = response.json()
    assert response.status_code == 200
    assert body["status"] == "error"
    assert "timed out" in body["detail"].lower()
    assert body["cvss"] is None
    assert body["risk"]["risk_score"] is None


def test_empty_nvd_result_is_unknown_and_unscored(client, monkeypatch):
    _clear_key(monkeypatch)
    _patch_client(
        monkeypatch,
        lambda *args: _Response(200, {"totalResults": 0, "vulnerabilities": []}),
    )
    response = client.post(
        "/api/v1/vulnerabilities/lookup",
        json={"cve_id": "CVE-2099-99999", "asset_criticality": "high"},
    )
    body = response.json()
    assert body["status"] == "unknown"
    assert body["cvss"] is None
    assert body["risk"]["risk_score"] is None


def test_invalid_cve_is_rejected_without_a_provider_call(client, monkeypatch):
    calls = _patch_client(monkeypatch, lambda *args: pytest.fail("NVD was called"))
    response = client.post(
        "/api/v1/vulnerabilities/lookup",
        json={"cve_id": "not-a-cve", "asset_criticality": "high"},
    )
    assert response.status_code == 422
    assert calls == []


def test_prioritize_ranks_by_cvss_and_asset_criticality(client, monkeypatch):
    _clear_key(monkeypatch)
    scores = {
        "CVE-2024-1000": 9.8,
        "CVE-2024-2000": 9.8,
        "CVE-2024-3000": None,
    }

    def handler(url, headers, params):
        cve_id = params["cveId"]
        return _Response(200, _cve_payload(cve_id, scores[cve_id]))

    calls = _patch_client(monkeypatch, handler)
    response = client.post(
        "/api/v1/vulnerabilities/prioritize",
        json={"items": [
            {"cve_id": "CVE-2024-2000", "asset_criticality": "medium"},
            {"cve_id": "CVE-2024-3000", "asset_criticality": "high"},
            {"cve_id": "CVE-2024-1000", "asset_criticality": "critical"},
            {"cve_id": "CVE-2024-1000", "asset_criticality": "critical"},
        ]},
    )
    assert response.status_code == 200
    body = response.json()
    assert [item["cve_id"] for item in body["items"]] == [
        "CVE-2024-1000",
        "CVE-2024-2000",
        "CVE-2024-3000",
    ]
    assert [item["rank"] for item in body["items"]] == [1, 2, 3]
    assert body["items"][0]["risk"]["risk_score"] == 98.0
    assert body["items"][1]["risk"]["risk_score"] == 58.8
    assert body["items"][2]["cvss"] is None
    assert body["items"][2]["risk"]["risk_score"] is None
    assert body["scored"] == 2
    assert body["unscored"] == 1
    assert len(_requests(calls)) == 3


def test_prioritize_rejects_too_many_items(client):
    response = client.post(
        "/api/v1/vulnerabilities/prioritize",
        json={"items": [
            {"cve_id": f"CVE-2024-{1000 + index}", "asset_criticality": "high"}
            for index in range(26)
        ]},
    )
    assert response.status_code == 422
