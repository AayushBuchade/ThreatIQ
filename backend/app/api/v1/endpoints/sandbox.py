"""Sandbox configuration status. No sample is executed."""

import re
import shutil
import subprocess
from pathlib import Path

from fastapi import APIRouter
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
