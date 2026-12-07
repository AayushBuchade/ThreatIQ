"""SPF, DKIM, and DMARC use original evidence. Header claims are not treated as proof."""

import json

from backend.app.services.email_auth import authenticate, domains_align, organizational_domain
from backend.app.services.phishguard.classifier import analyze_email

_BODY = "Hello team, the weekly notes are attached for review."


def _checks(result):
    return {item["check"]: item for item in result["checks"]}


def _quiet_dns(monkeypatch, records=None):
    def dns_txt(name):
        return list(records or [])

    monkeypatch.setattr("backend.app.services.email_auth._dns_txt", dns_txt)
    return dns_txt


def test_forged_authentication_results_are_not_a_pass(monkeypatch):
    _quiet_dns(monkeypatch, ["v=DMARC1; p=reject"])

    def fail_if_called(*_args, **_kwargs):
        raise AssertionError("independent DNS check was not allowed")

    monkeypatch.setattr("backend.app.services.email_auth._spf_check", fail_if_called)
    monkeypatch.setattr("backend.app.services.email_auth._dkim_verify", fail_if_called)
    headers = "\n".join([
        "From: Person <user@example.com>",
        "Reply-To: other@evil.test",
        "Return-Path: <bounce@example.com>",
        "Authentication-Results: evil.example; spf=pass smtp.mailfrom=bounce@example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com",
        "Received: from somewhere [203.0.113.10] by evil.example",
        "DKIM-Signature: v=1; d=example.com; s=selector; b=abc",
    ])
    result = authenticate(header_text=headers)
    checks = _checks(result)
    assert checks["SPF"]["result"] == "unverified"
    assert checks["SPF"]["header_claim"]["trusted"] is False
    assert checks["DKIM"]["result"] == "unverified"
    assert checks["DMARC"]["result"] == "unverified"
    assert "pass" not in {item["result"] for item in result["checks"]}
    assert "different Reply-To" in result["sender_summary"]
    assert result["received"][0]["ip"] == "203.0.113.10"


def test_operator_ip_runs_spf_and_does_not_change_the_model_score(client, monkeypatch):
    _quiet_dns(monkeypatch, ["v=DMARC1; p=none; aspf=r"])
    monkeypatch.setattr(
        "backend.app.services.email_auth._spf_check",
        lambda ip, sender, helo: ("pass", "mocked SPF"),
    )
    plain = client.post("/api/v1/email/analyze", json={
        "subject": "Weekly notes",
        "sender": "user@mail.example.com",
        "body": _BODY,
    })
    with_headers = client.post("/api/v1/email/analyze", json={
        "subject": "Weekly notes",
        "sender": "user@mail.example.com",
        "body": _BODY,
        "client_ip": "203.0.113.10",
        "raw_headers": "From: User <user@mail.example.com>\nReturn-Path: <bounce@example.com>\n",
    })
    assert plain.status_code == 200
    assert with_headers.status_code == 200
    first = plain.json()
    second = with_headers.json()
    assert first["phishing_probability"] == second["phishing_probability"]
    spf = next(item for item in second["authentication"]["checks"] if item["check"] == "SPF")
    assert spf["result"] == "pass"
    assert spf["source"] == "conditional"
    assert spf["provenance"] == "conditional"
    assert "not observed as a verified SMTP session" in spf["explanation"]
    simple = next(item for item in second["simple"]["records"][0]["authentication"] if item["check"] == "SPF")
    assert simple["result"] == "pass"
    assert "mocked SPF" in simple["detail"]


def test_invalid_client_ip_is_rejected(client):
    response = client.post("/api/v1/email/analyze", json={
        "subject": "Weekly notes",
        "sender": "user@example.com",
        "body": _BODY,
        "client_ip": "not-an-ip",
    })
    assert response.status_code == 422


def test_relaxed_and_strict_alignment():
    assert domains_align("mail.example.com", "example.com", "r") is True
    assert domains_align("mail.example.com", "example.com", "s") is False
    assert domains_align("bank.co.uk", "evil.co.uk", "r") is False
    assert domains_align("a.github.io", "b.github.io", "r") is False
    assert domains_align("a.github.io", "a.github.io", "r") is True
    assert organizational_domain("co.uk") == ""


def test_eml_skips_attachments_and_keeps_the_same_probability(client, monkeypatch):
    _quiet_dns(monkeypatch, [])

    def fail_if_called(*_args, **_kwargs):
        raise AssertionError("the attachment must not be verified or executed")

    monkeypatch.setattr("backend.app.services.email_auth._dkim_verify", fail_if_called)
    eml = (
        "From: Ann <ann@example.com>\r\n"
        "Subject: Weekly notes\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: multipart/mixed; boundary=bound\r\n"
        "\r\n"
        "--bound\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "\r\n"
        f"{_BODY}\r\n"
        "--bound\r\n"
        "Content-Type: application/octet-stream\r\n"
        "Content-Disposition: attachment; filename=\"payload.exe\"\r\n"
        "\r\n"
        "MZ SECRET-PAYLOAD\r\n"
        "--bound--\r\n"
    ).encode()
    uploaded = client.post(
        "/api/v1/email/analyze/eml",
        files={"file": ("message.eml", eml, "message/rfc822")},
    )
    assert uploaded.status_code == 200
    body = uploaded.json()
    direct = analyze_email("Weekly notes", "ann@example.com", _BODY)
    assert body["phishing_probability"] == direct["phishing_probability"]
    assert body["authentication"]["attachments_ignored"] >= 1
    assert "SECRET-PAYLOAD" not in json.dumps(body)
    assert "payload.exe" not in json.dumps(body["authentication"])


def test_original_bytes_can_verify_dkim_and_header_only_cannot(monkeypatch):
    _quiet_dns(monkeypatch, ["v=DMARC1; p=reject; adkim=r"])
    seen = {"called": False}

    def verify(raw):
        seen["called"] = True
        assert b"Hello team" in raw
        return True, "example.com", None

    monkeypatch.setattr("backend.app.services.email_auth._dkim_verify", verify)
    raw = (
        "From: Ann <ann@example.com>\r\n"
        "DKIM-Signature: v=1; d=example.com; s=selector; b=abc\r\n"
        "Subject: Weekly notes\r\n"
        "\r\n"
        f"{_BODY}\r\n"
    ).encode()
    result = authenticate(raw=raw)
    dkim = _checks(result)["DKIM"]
    assert seen["called"] is True
    assert dkim["result"] == "pass"
    assert dkim["domain"] == "example.com"
    assert _checks(result)["DMARC"]["result"] == "pass"
    assert "No message was rejected" in _checks(result)["DMARC"]["explanation"]

    seen["called"] = False
    headers = "From: Ann <ann@example.com>\nDKIM-Signature: v=1; d=example.com; s=selector; b=abc"
    pasted = authenticate(header_text=headers)
    assert seen["called"] is False
    assert _checks(pasted)["DKIM"]["result"] == "unverified"
    assert "original body was not supplied" in _checks(pasted)["DKIM"]["explanation"]


def test_allowlisted_receiver_name_is_not_provenance(monkeypatch):
    _quiet_dns(monkeypatch, ["v=DMARC1; p=reject"])
    monkeypatch.setattr("backend.app.services.email_auth.settings.AUTH_TRUSTED_RECEIVERS", "mx.example.com")

    def fail_if_called(*_args, **_kwargs):
        raise AssertionError("a Received header must not supply the SPF client address")

    monkeypatch.setattr("backend.app.services.email_auth._spf_check", fail_if_called)
    headers = "\n".join([
        "Return-Path: <bounce@example.com>",
        "From: Ann <ann@example.com>",
        "Authentication-Results: evil.example; dkim=fail",
        "Authentication-Results: mx.example.com; spf=pass; dkim=pass header.d=example.com; dmarc=pass",
        "Received: from somewhere [203.0.113.10] by mx.example.com",
    ])
    result = authenticate(header_text=headers)
    checks = _checks(result)
    assert checks["DKIM"]["result"] == "unverified"
    assert checks["SPF"]["result"] == "unverified"
    assert checks["DMARC"]["result"] == "unverified"
    assert checks["DKIM"]["header_claim"]["trusted"] is False
    assert checks["DKIM"]["header_claim"]["allowlisted"] is True
    assert "not verified provenance" in checks["DKIM"]["explanation"]
    assert "pass" not in {item["result"] for item in result["checks"]}


def test_dmarc_fail_unknown_and_dns_error_are_distinct(monkeypatch):
    monkeypatch.setattr(
        "backend.app.services.email_auth._dns_txt",
        lambda name: ["v=DMARC1; p=reject; adkim=s"],
    )

    def verify(_raw):
        return True, "other.com", None

    raw = (
        "From: Ann <ann@example.com>\r\n"
        "Return-Path: <bounce@other.com>\r\n"
        "DKIM-Signature: v=1; d=other.com; s=selector; b=abc\r\n"
        "\r\n"
        "Hello\r\n"
    ).encode()
    failed = authenticate(
        raw=raw,
        client_ip="203.0.113.10",
        dkim_verify=verify,
        spf_check=lambda ip, sender, helo: ("pass", "aligned with a different domain"),
        dns_txt=lambda name: ["v=DMARC1; p=reject; adkim=r"],
    )
    assert _checks(failed)["DMARC"]["result"] == "fail"
    assert "No message was rejected" in _checks(failed)["DMARC"]["explanation"]
    incomplete = authenticate(raw=raw, dkim_verify=verify, dns_txt=lambda name: ["v=DMARC1; p=reject; adkim=r"])
    assert _checks(incomplete)["DMARC"]["result"] == "unknown"
    assert "incomplete" in _checks(incomplete)["DMARC"]["explanation"]

    missing = authenticate(header_text="From: Ann <ann@example.com>\n", dns_txt=lambda name: [])
    assert _checks(missing)["DMARC"]["result"] == "unknown"
    assert _checks(missing)["DMARC"]["result"] != "fail"

    errored = authenticate(header_text="From: Ann <ann@example.com>\n", dns_txt=lambda name: (_ for _ in ()).throw(OSError("dns")))
    assert _checks(errored)["DMARC"]["result"] == "unknown"
    assert "could not be retrieved" in _checks(errored)["DMARC"]["explanation"]


def test_recorded_authentication_reaches_explain_and_gemini(client, monkeypatch):
    _quiet_dns(monkeypatch, ["v=DMARC1; p=none; aspf=r"])
    monkeypatch.setattr(
        "backend.app.services.email_auth._spf_check",
        lambda ip, sender, helo: ("pass", "mocked SPF"),
    )
    saved = client.post("/api/v1/email/analyze", json={
        "subject": "Weekly notes",
        "sender": "user@mail.example.com",
        "body": _BODY + " Please file this copy.",
        "record": True,
        "client_ip": "203.0.113.10",
        "raw_headers": "From: User <user@mail.example.com>\nReturn-Path: <bounce@example.com>\n",
    })
    assert saved.status_code == 200
    event_id = saved.json()["event_id"]
    explained = client.get(f"/api/v1/operations/explain/{event_id}").json()
    simple = explained["report"]["simple"]["records"][0]["authentication"]
    assert simple[0]["result"] == "pass"
    stored = explained["stored_attributes"]["email_authentication"]["checks"]
    assert stored[0]["source"] == "conditional"
    monkeypatch.setattr("backend.app.services.gemini_copilot.settings.GEMINI_API_KEY", "gemini-test-key")
    seen = {}

    class Response:
        status_code = 200

        def json(self):
            return {"candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": json.dumps({
                "summary": "The stored message is weekly notes. Authentication was already stored.",
                "findings": [{"statement": "The stored message is weekly notes.", "event_ids": [event_id]}],
            })}]}}]}

    def post(url, headers=None, json=None, timeout=None):
        seen["prompt"] = json["contents"][0]["parts"][0]["text"]
        return Response()

    monkeypatch.setattr("backend.app.services.gemini_copilot.httpx.post", post)
    copilot = client.post("/api/v1/operations/copilot/events", json={"event_ids": [event_id]}).json()
    assert "email_authentication" in seen["prompt"]
    assert '"result": "pass"' in seen["prompt"]
    assert "Do not invent SPF" in seen["prompt"]
    assert copilot["source"] == "gemini"


def test_multiple_signatures_and_conditional_spf_do_not_overclaim(monkeypatch):
    _quiet_dns(monkeypatch, ["v=DMARC1; p=reject; adkim=r; aspf=r"])

    def verify(_raw):
        return [(True, "other.com", None), (True, "example.com", None)]

    raw = (
        "From: Ann <ann@example.com>\r\n"
        "DKIM-Signature: v=1; d=other.com; s=one; b=abc\r\n"
        "DKIM-Signature: v=1; d=example.com; s=two; b=def\r\n"
        "\r\n"
        "Hello team\r\n"
    ).encode()
    aligned = authenticate(raw=raw, dkim_verify=verify)
    assert _checks(aligned)["DKIM"]["result"] == "pass"
    assert [item["domain"] for item in _checks(aligned)["DKIM"]["signatures"]] == ["other.com", "example.com"]
    assert _checks(aligned)["DMARC"]["result"] == "pass"

    def unfinished(_raw):
        return [(None, "example.com", "Timeout"), (False, "other.com", None)]

    uncertain = authenticate(raw=raw, dkim_verify=unfinished)
    assert _checks(uncertain)["DKIM"]["result"] == "unknown"
    assert _checks(uncertain)["DMARC"]["result"] == "unknown"
    assert _checks(uncertain)["DMARC"]["result"] != "fail"

    conditional = authenticate(
        header_text="From: User <user@mail.example.com>\nReturn-Path: <bounce@example.com>\n",
        client_ip="203.0.113.10",
        spf_check=lambda ip, sender, helo: ("pass", "conditional alignment"),
        dns_txt=lambda name: ["v=DMARC1; p=reject; aspf=r"],
    )
    assert _checks(conditional)["SPF"]["source"] == "conditional"
    assert _checks(conditional)["DMARC"]["result"] == "unknown"
    assert "conditional" in _checks(conditional)["DMARC"]["explanation"]


def test_later_authentication_attaches_only_to_the_same_message(client, monkeypatch):
    _quiet_dns(monkeypatch, ["v=DMARC1; p=none; aspf=r"])
    monkeypatch.setattr(
        "backend.app.services.email_auth._spf_check",
        lambda ip, sender, helo: ("pass", "same message"),
    )
    body = _BODY + " File this under the same message."
    first = client.post("/api/v1/email/analyze", json={
        "subject": "Weekly notes",
        "sender": "user@mail.example.com",
        "body": body,
        "record": True,
    })
    assert first.status_code == 200
    original = first.json()
    second = client.post("/api/v1/email/analyze", json={
        "subject": "Weekly notes",
        "sender": "user@mail.example.com",
        "body": body,
        "record": True,
        "client_ip": "203.0.113.10",
        "raw_headers": "From: User <user@mail.example.com>\nReturn-Path: <bounce@example.com>\n",
    })
    assert second.status_code == 200
    attached = second.json()
    assert attached["duplicate"] is True
    assert attached["event_id"] == original["event_id"]
    assert attached["phishing_probability"] == original["phishing_probability"]
    explained = client.get(f"/api/v1/operations/explain/{original['event_id']}").json()
    assert explained["stored_attributes"]["phishing_probability"] == original["phishing_probability"]
    assert explained["stored_attributes"]["email_authentication"]["checks"][0]["result"] == "pass"
    assert explained["stored_attributes"]["email_authentication"]["from"]["address"] == "user@mail.example.com"

    mismatched = client.post("/api/v1/email/analyze", json={
        "subject": "Weekly notes",
        "sender": "user@mail.example.com",
        "body": body,
        "record": True,
        "client_ip": "203.0.113.10",
        "raw_headers": "From: Other <other@evil.test>\nReturn-Path: <bounce@evil.test>\n",
    })
    assert mismatched.json()["event_id"] == original["event_id"]
    kept = client.get(f"/api/v1/operations/explain/{original['event_id']}").json()
    assert kept["stored_attributes"]["email_authentication"]["from"]["address"] == "user@mail.example.com"
    assert kept["stored_threat_score"] == explained["stored_threat_score"]

    other = client.post("/api/v1/email/analyze", json={
        "subject": "Different notes",
        "sender": "other@evil.test",
        "body": body + " A different message.",
        "record": True,
        "client_ip": "198.51.100.10",
        "raw_headers": "From: Other <other@evil.test>\nReturn-Path: <bounce@evil.test>\n",
    })
    assert other.status_code == 200
    assert other.json()["event_id"] != original["event_id"]
    untouched = client.get(f"/api/v1/operations/explain/{original['event_id']}").json()
    assert untouched["stored_attributes"]["email_authentication"]["from"]["address"] == "user@mail.example.com"
    assert untouched["stored_attributes"]["phishing_probability"] == original["phishing_probability"]
