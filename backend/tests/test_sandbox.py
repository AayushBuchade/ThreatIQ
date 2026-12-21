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
    assert body["configured"] is False
    assert isinstance(body["available"], bool)
    assert "version" in body


def test_sandbox_status_reports_an_installed_version(client: TestClient, monkeypatch):
    monkeypatch.setattr("backend.app.api.v1.endpoints.sandbox.find_vboxmanage", lambda: "VBoxManage")

    def fake_run(command, capture_output=False, text=False, timeout=None, check=False):
        assert command == ["VBoxManage", "--version"]
        assert timeout == 3.0
        return type("Result", (), {"returncode": 0, "stdout": "7.0.20r163906\n"})()

    monkeypatch.setattr("backend.app.api.v1.endpoints.sandbox.subprocess.run", fake_run)
    body = client.get("/api/v1/sandbox/status").json()
    assert body["available"] is True
    assert body["version"] == "7.0.20r163906"
    assert body["status"] == "not_configured"
    assert body["configured"] is False
    assert "analysis" not in body


def test_sandbox_status_reports_a_missing_install(client: TestClient, monkeypatch):
    monkeypatch.setattr("backend.app.api.v1.endpoints.sandbox.find_vboxmanage", lambda: None)
    body = client.get("/api/v1/sandbox/status").json()
    assert body["available"] is False
    assert body["version"] is None
    assert body["configured"] is False
    assert "not found" in body["detail"].lower()


def test_sandbox_status_timeout_does_not_claim_a_version(client: TestClient, monkeypatch):
    import subprocess

    monkeypatch.setattr("backend.app.api.v1.endpoints.sandbox.find_vboxmanage", lambda: "VBoxManage")

    def slow_run(*_args, **_kwargs):
        raise subprocess.TimeoutExpired(cmd=["VBoxManage", "--version"], timeout=3.0)

    monkeypatch.setattr("backend.app.api.v1.endpoints.sandbox.subprocess.run", slow_run)
    body = client.get("/api/v1/sandbox/status").json()
    assert body["available"] is False
    assert body["version"] is None
    assert body["configured"] is False
    assert "timed out" in body["detail"].lower()


def test_sandbox_vms_missing_virtualbox_lists_nothing(client: TestClient, monkeypatch):
    monkeypatch.setattr("backend.app.api.v1.endpoints.sandbox.find_vboxmanage", lambda: None)
    body = client.get("/api/v1/sandbox/vms").json()
    assert body["available"] is False
    assert body["vms"] == []
    assert "not found" in body["detail"].lower()


def test_sandbox_vms_returns_names_uuids_and_running_status(client: TestClient, monkeypatch):
    monkeypatch.setattr("backend.app.api.v1.endpoints.sandbox.find_vboxmanage", lambda: "VBoxManage")

    def fake_run(command, capture_output=False, text=False, timeout=None, check=False):
        assert command[0] == "VBoxManage"
        assert command[1] == "list"
        assert timeout == 3.0
        if command[2] == "vms":
            stdout = '"Lab One" {11111111-1111-1111-1111-111111111111}\n"Lab Two" {22222222-2222-2222-2222-222222222222}\n'
        else:
            assert command[2] == "runningvms"
            stdout = '"Lab Two" {22222222-2222-2222-2222-222222222222}\n'
        return type("Result", (), {"returncode": 0, "stdout": stdout, "stderr": ""})()

    monkeypatch.setattr("backend.app.api.v1.endpoints.sandbox.subprocess.run", fake_run)
    body = client.get("/api/v1/sandbox/vms").json()
    assert body["available"] is True
    assert body["vms"] == [
        {"name": "Lab One", "uuid": "11111111-1111-1111-1111-111111111111", "running": False},
        {"name": "Lab Two", "uuid": "22222222-2222-2222-2222-222222222222", "running": True},
    ]


def test_sandbox_vms_command_failure_lists_nothing(client: TestClient, monkeypatch):
    monkeypatch.setattr("backend.app.api.v1.endpoints.sandbox.find_vboxmanage", lambda: "VBoxManage")

    def failed_run(*_args, **_kwargs):
        return type("Result", (), {"returncode": 1, "stdout": "", "stderr": "VBoxManage error"})()

    monkeypatch.setattr("backend.app.api.v1.endpoints.sandbox.subprocess.run", failed_run)
    body = client.get("/api/v1/sandbox/vms").json()
    assert body["vms"] == []
    assert "failed" in body["detail"].lower()
    assert "VBoxManage error" in body["detail"]


_ISOLATED = """
nic1="none"
nic2="none"
clipboard="disabled"
draganddrop="disabled"
USB="off"
"""

_OPEN = """
nic1="nat"
clipboard="bidirectional"
draganddrop="hosttoguest"
USB="on"
SharedFolderNameMachineMapping1="hostshare"
"""


def _isolation_run(stdout, returncode=0):
    def fake_run(command, capture_output=False, text=False, timeout=None, check=False):
        assert command[1:] == ["showvminfo", "11111111-1111-1111-1111-111111111111", "--machinereadable"]
        assert timeout == 3.0
        return type("Result", (), {"returncode": returncode, "stdout": stdout, "stderr": "showvminfo failed"})()

    return fake_run


def test_isolation_passes_only_when_features_are_off(client: TestClient, monkeypatch):
    monkeypatch.setattr("backend.app.api.v1.endpoints.sandbox.find_vboxmanage", lambda: "VBoxManage")
    monkeypatch.setattr("backend.app.api.v1.endpoints.sandbox.subprocess.run", _isolation_run(_ISOLATED))
    body = client.get("/api/v1/sandbox/vms/11111111-1111-1111-1111-111111111111/isolation").json()
    assert {item["check"]: item["result"] for item in body["checks"]} == {
        "network": "pass",
        "shared_folders": "pass",
        "clipboard": "pass",
        "drag_and_drop": "pass",
        "usb": "pass",
    }


def test_isolation_fails_open_features_and_marks_missing_fields_unknown(client: TestClient, monkeypatch):
    monkeypatch.setattr("backend.app.api.v1.endpoints.sandbox.find_vboxmanage", lambda: "VBoxManage")
    monkeypatch.setattr("backend.app.api.v1.endpoints.sandbox.subprocess.run", _isolation_run(_OPEN))
    results = {item["check"]: item["result"] for item in client.get(
        "/api/v1/sandbox/vms/11111111-1111-1111-1111-111111111111/isolation"
    ).json()["checks"]}
    assert results["network"] == "fail"
    assert results["shared_folders"] == "fail"
    assert results["clipboard"] == "fail"
    assert results["drag_and_drop"] == "fail"
    assert results["usb"] == "fail"

    monkeypatch.setattr("backend.app.api.v1.endpoints.sandbox.subprocess.run", _isolation_run('nic1="none"\n'))
    missing = {item["check"]: item["result"] for item in client.get(
        "/api/v1/sandbox/vms/11111111-1111-1111-1111-111111111111/isolation"
    ).json()["checks"]}
    assert missing["network"] == "pass"
    assert missing["clipboard"] == "unknown"
    assert missing["drag_and_drop"] == "unknown"
    assert missing["usb"] == "unknown"
    assert "pass" not in {missing["clipboard"], missing["drag_and_drop"], missing["usb"]}


def test_isolation_command_failure_is_unknown(client: TestClient, monkeypatch):
    monkeypatch.setattr("backend.app.api.v1.endpoints.sandbox.find_vboxmanage", lambda: "VBoxManage")
    monkeypatch.setattr("backend.app.api.v1.endpoints.sandbox.subprocess.run", _isolation_run("", returncode=1))
    body = client.get("/api/v1/sandbox/vms/11111111-1111-1111-1111-111111111111/isolation").json()
    assert body["checks"]
    assert all(item["result"] == "unknown" for item in body["checks"])
    assert "pass" not in {item["result"] for item in body["checks"]}



