"""NVD CVE lookup with CVSS and asset-criticality risk ranking."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.app.core.logging import logger
from backend.app.db.session import get_db
from backend.app.schemas.vulnerability import (
    PrioritizeRequest,
    PrioritizeResponse,
    VulnerabilityLookupRequest,
    VulnerabilityReport,
)
from backend.app.services.vulnerability import (
    VulnerabilityError,
    assess_cve,
    prioritize,
)

router = APIRouter()


@router.post(
    "/vulnerabilities/lookup",
    response_model=VulnerabilityReport,
    tags=["Vulnerabilities"],
)
def lookup_vulnerability(
    payload: VulnerabilityLookupRequest,
    db: Session = Depends(get_db),
) -> VulnerabilityReport:
    """Return one NVD CVE and its asset-weighted risk score."""
    try:
        report = assess_cve(db, payload.cve_id, payload.asset_criticality)
    except VulnerabilityError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    except Exception as exc:
        logger.error(f"Vulnerability lookup failed: {exc}")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Vulnerability lookup failed. No CVSS value was returned.",
        ) from exc
    return VulnerabilityReport(**report)


@router.post(
    "/vulnerabilities/prioritize",
    response_model=PrioritizeResponse,
    tags=["Vulnerabilities"],
)
def prioritize_vulnerabilities(
    payload: PrioritizeRequest,
    db: Session = Depends(get_db),
) -> PrioritizeResponse:
    """Rank up to 25 CVEs by CVSS base score and caller-supplied asset criticality."""
    try:
        result = prioritize(
            db,
            [(item.cve_id, item.asset_criticality) for item in payload.items],
        )
    except VulnerabilityError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    except Exception as exc:
        logger.error(f"Vulnerability prioritization failed: {exc}")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Vulnerability prioritization failed. No CVSS value was returned.",
        ) from exc
    return PrioritizeResponse(
        items=[VulnerabilityReport(**item) for item in result["items"]],
        scored=result["scored"],
        unscored=result["unscored"],
        detail=result["detail"],
    )
