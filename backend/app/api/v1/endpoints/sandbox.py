"""Sandbox configuration status. No sample is executed."""

from fastapi import APIRouter
from pydantic import BaseModel

router = APIRouter()


class SandboxStatusResponse(BaseModel):
    status: str
    configured: bool
    provider: str
    detail: str


@router.get("/sandbox/status", response_model=SandboxStatusResponse, tags=["Sandbox"])
def sandbox_status() -> SandboxStatusResponse:
    """Report whether a sandbox provider is configured. This does not start a VM."""
    return SandboxStatusResponse(
        status="not_configured",
        configured=False,
        provider="virtualbox",
        detail="VirtualBox is not configured. No sample was executed.",
    )
