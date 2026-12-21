"""Sandbox configuration status. No sample is executed."""

import re
import shutil
import subprocess
from pathlib import Path

from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel

router = APIRouter()

_WINDOWS_VBOXMANAGE = Path(r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe")
_VERSION_TIMEOUT_SECONDS = 3.0


class SandboxStatusResponse(BaseModel):
    status: str
    configured: bool
    provider: str
    available: bool
    version: str | None
    detail: str


class SandboxVm(BaseModel):
    name: str
    uuid: str
    running: bool


class SandboxVmsResponse(BaseModel):
    available: bool
    vms: list[SandboxVm]
    detail: str


_VM_LINE = re.compile(r'^"(.*)"\s+\{([0-9a-fA-F-]{36})\}\s*$')
_UUID = re.compile(r"^[0-9a-fA-F-]{36}$")
_INFO_LINE = re.compile(r"^([^=]+)=(.*)$")
_CHECKS = ("network", "shared_folders", "clipboard", "drag_and_drop", "usb")


class SandboxCheck(BaseModel):
    check: str
    result: str
    detail: str


class SandboxIsolationResponse(BaseModel):
    uuid: str
    checks: list[SandboxCheck]
    detail: str


def find_vboxmanage() -> str | None:
    """Locate VBoxManage on PATH or at the standard Windows install path."""
    found = shutil.which("VBoxManage") or shutil.which("VBoxManage.exe")
    if found:
        return found
    if _WINDOWS_VBOXMANAGE.is_file():
        return str(_WINDOWS_VBOXMANAGE)
    return None


def read_vbox_version(binary: str) -> str | None:
    """Read the VirtualBox version. This does not start or modify a VM."""
    completed = subprocess.run(
        [binary, "--version"],
        capture_output=True,
        text=True,
        timeout=_VERSION_TIMEOUT_SECONDS,
        check=False,
    )
    if completed.returncode != 0:
        return None
    version = (completed.stdout or "").strip().splitlines()
    return version[0].strip() if version and version[0].strip() else None


@router.get("/sandbox/status", response_model=SandboxStatusResponse, tags=["Sandbox"])
def sandbox_status() -> SandboxStatusResponse:
    """Report VirtualBox availability separately from sandbox readiness."""
    binary = find_vboxmanage()
    available = False
    version = None
    detail = "VirtualBox was not found. The sandbox is not configured. No sample was executed."
    if binary:
        try:
            version = read_vbox_version(binary)
        except subprocess.TimeoutExpired:
            detail = "The VirtualBox version check timed out. The sandbox is not configured. No sample was executed."
        else:
            if version:
                available = True
                detail = f"VirtualBox {version} is available. The sandbox is not configured. No sample was executed."
            else:
                detail = "VBoxManage was found but did not return a version. The sandbox is not configured. No sample was executed."
    return SandboxStatusResponse(
        status="not_configured",
        configured=False,
        provider="virtualbox",
        available=available,
        version=version,
        detail=detail,
    )


def _run_vbox(binary: str, *args: str) -> str:
    completed = subprocess.run(
        [binary, *args],
        capture_output=True,
        text=True,
        timeout=_VERSION_TIMEOUT_SECONDS,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError((completed.stderr or completed.stdout or "VBoxManage failed").strip())
    return completed.stdout or ""


def parse_vm_list(output: str) -> list[dict]:
    found = []
    for line in output.splitlines():
        match = _VM_LINE.match(line.strip())
        if not match:
            continue
        found.append({"name": match.group(1).replace('\\"', '"'), "uuid": match.group(2).lower()})
    return found


@router.get("/sandbox/vms", response_model=SandboxVmsResponse, tags=["Sandbox"])
def sandbox_vms() -> SandboxVmsResponse:
    """List registered VMs and whether each one is running. No VM is started."""
    binary = find_vboxmanage()
    if not binary:
        return SandboxVmsResponse(
            available=False,
            vms=[],
            detail="VirtualBox was not found. No virtual machines were listed.",
        )
    try:
        registered = parse_vm_list(_run_vbox(binary, "list", "vms"))
        running = {item["uuid"] for item in parse_vm_list(_run_vbox(binary, "list", "runningvms"))}
    except subprocess.TimeoutExpired:
        return SandboxVmsResponse(
            available=True,
            vms=[],
            detail="The VirtualBox VM list timed out. No virtual machines were listed.",
        )
    except RuntimeError as exc:
        return SandboxVmsResponse(
            available=True,
            vms=[],
            detail=f"The VirtualBox VM list failed: {exc}. No virtual machines were listed.",
        )
    vms = [
        SandboxVm(name=item["name"], uuid=item["uuid"], running=item["uuid"] in running)
        for item in registered
    ]
    detail = "No virtual machines were discovered." if not vms else "Virtual machines were listed. No sample was executed."
    return SandboxVmsResponse(available=True, vms=vms, detail=detail)


def parse_machinereadable(output: str) -> dict[str, str]:
    parsed = {}
    for line in output.splitlines():
        match = _INFO_LINE.match(line.strip())
        if not match:
            continue
        value = match.group(2).strip()
        if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
            value = value[1:-1]
        parsed[match.group(1).strip()] = value
    return parsed


def _check(name: str, result: str, detail: str) -> SandboxCheck:
    return SandboxCheck(check=name, result=result, detail=detail)


def isolation_checks(info: dict[str, str]) -> list[SandboxCheck]:
    """Pass only when the machine-readable fields show the feature is off."""
    nics = {key: value for key, value in info.items() if re.fullmatch(r"nic\d+", key)}
    if not nics:
        network = _check("network", "unknown", "No network adapter fields were returned.")
    elif any(value.lower() != "none" for value in nics.values()):
        network = _check("network", "fail", "At least one network adapter is not set to none.")
    else:
        network = _check("network", "pass", "Every reported network adapter is set to none.")

    shared = [key for key in info if key.startswith("SharedFolderName")]
    if not info:
        folders = _check("shared_folders", "unknown", "No machine information was returned.")
    elif shared:
        folders = _check("shared_folders", "fail", "At least one shared folder is configured.")
    else:
        folders = _check("shared_folders", "pass", "No shared folder fields were returned.")

    def flag(name: str, key: str, safe: str) -> SandboxCheck:
        if key not in info:
            return _check(name, "unknown", f"{key} was not returned.")
        if info[key].lower() == safe:
            return _check(name, "pass", f"{key} is {safe}.")
        return _check(name, "fail", f"{key} is {info[key]}.")

    usb_filters = [key for key in info if key.startswith("USBFilter")]
    if "USB" not in info and not usb_filters:
        usb = _check("usb", "unknown", "USB was not returned.")
    elif usb_filters or info.get("USB", "").lower() != "off":
        usb = _check("usb", "fail", "USB passthrough is enabled or a USB filter is present.")
    else:
        usb = _check("usb", "pass", "USB is off and no USB filter was returned.")

    return [
        network,
        folders,
        flag("clipboard", "clipboard", "disabled"),
        flag("drag_and_drop", "draganddrop", "disabled"),
        usb,
    ]


def unknown_checks(detail: str) -> list[SandboxCheck]:
    return [_check(name, "unknown", detail) for name in _CHECKS]


@router.get("/sandbox/vms/{uuid}/isolation", response_model=SandboxIsolationResponse, tags=["Sandbox"])
def sandbox_isolation(uuid: str) -> SandboxIsolationResponse:
    """Read isolation settings for one VM. This does not change the VM."""
    if not _UUID.fullmatch(uuid):
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="VM UUID is invalid.")
    binary = find_vboxmanage()
    if not binary:
        detail = "VirtualBox was not found. Isolation checks are unknown."
        return SandboxIsolationResponse(uuid=uuid.lower(), checks=unknown_checks(detail), detail=detail)
    try:
        output = _run_vbox(binary, "showvminfo", uuid, "--machinereadable")
    except subprocess.TimeoutExpired:
        detail = "The VirtualBox isolation check timed out. Isolation checks are unknown."
        return SandboxIsolationResponse(uuid=uuid.lower(), checks=unknown_checks(detail), detail=detail)
    except RuntimeError as exc:
        detail = f"The VirtualBox isolation check failed: {exc}. Isolation checks are unknown."
        return SandboxIsolationResponse(uuid=uuid.lower(), checks=unknown_checks(detail), detail=detail)
    info = parse_machinereadable(output)
    if not info:
        detail = "showvminfo returned no machine-readable fields. Isolation checks are unknown."
        return SandboxIsolationResponse(uuid=uuid.lower(), checks=unknown_checks(detail), detail=detail)
    return SandboxIsolationResponse(
        uuid=uuid.lower(),
        checks=isolation_checks(info),
        detail="Isolation was read from showvminfo. No VM setting was changed.",
    )
