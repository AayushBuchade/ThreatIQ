"""URL and IP reputation lookups. Email content is not accepted."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.app.core.logging import logger
from backend.app.db.session import get_db
from backend.app.schemas.threat_intel import ThreatIntelLookupRequest, ThreatIntelLookupResponse
from backend.app.services.threat_intel import IndicatorError, lookup_ip, lookup_url, record_lookup

router = APIRouter()


@router.post(
    "/threat-intel/lookup",
    response_model=ThreatIntelLookupResponse,
    tags=["Threat Intelligence"],
)
def lookup_indicator(
    payload: ThreatIntelLookupRequest,
    db: Session = Depends(get_db),
) -> ThreatIntelLookupResponse:
    """Look up one URL or one IP. Does not change any phishing probability."""
    try:
        if payload.url.strip():
            report = lookup_url(db, payload.url)
        else:
            report = lookup_ip(db, payload.ip)
    except IndicatorError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    except Exception as exc:
        logger.error(f"Threat intelligence lookup failed: {exc}")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Threat intelligence lookup failed. No reputation was returned.",
        ) from exc

    recorded = False
    duplicate = False
    event_id = None
    record_error = None
    if payload.record:
        try:
            event, duplicate = record_lookup(db, report)
            recorded = not duplicate
            event_id = event.event_id
        except Exception as exc:
            logger.error(f"Threat intelligence lookup could not be recorded: {exc}")
            record_error = "Lookup was completed but could not be recorded."

    return ThreatIntelLookupResponse(
        **report,
        recorded=recorded,
        duplicate=duplicate,
        event_id=event_id,
        record_error=record_error,
    )
