"""Validated email analysis using the local PHISHGUARD classifier."""

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from sqlalchemy.orm import Session

from backend.app.core.logging import logger
from backend.app.db.session import get_db
from backend.app.schemas.email_analysis import EmailAnalysisRequest, EmailAnalysisResponse
from backend.app.services.email_auth import authenticate
from backend.app.services.gemini_copilot import build_simple_report, sanitize_text
from backend.app.services.phishguard.classifier import (
    PhishguardUnavailable,
    analyze_email,
    record_analysis,
)
from backend.app.services.threat_intel import evidence_for_text

router = APIRouter()
_MAX_EML_BYTES = 1_000_000


@router.post(
    "/email/analyze",
    response_model=EmailAnalysisResponse,
    tags=["Email"],
)
def analyze_email_endpoint(
    payload: EmailAnalysisRequest,
    db: Session = Depends(get_db),
) -> EmailAnalysisResponse:
    """Score one email. Recording uses the existing event pipeline and skips duplicates."""
    authentication = None
    if payload.raw_headers.strip() or payload.client_ip:
        authentication = _public_auth(authenticate(header_text=payload.raw_headers, client_ip=payload.client_ip or None))
    return _response_for_text(
        payload.subject,
        payload.sender,
        payload.body,
        record=payload.record,
        authentication=authentication,
        db=db,
    )


def _public_auth(auth: dict) -> dict:
    """Drop message text from the authentication object. The classifier already scored the form body."""
    return {key: value for key, value in auth.items() if key not in {"body", "subject", "raw"}}


def _response_for_text(
    subject: str,
    sender: str,
    body: str,
    *,
    record: bool,
    authentication: dict | None,
    db: Session,
) -> EmailAnalysisResponse:
    try:
        result = analyze_email(subject, sender, body)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    except PhishguardUnavailable as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
    probability = result["phishing_probability"]
    intelligence = evidence_for_text(db, "\n".join((subject, sender, body)))
    result["phishing_probability"] = probability
    if authentication:
        result["authentication"] = authentication
    recorded = False
    duplicate = False
    event_id = None
    record_error = None
    if record:
        try:
            event, duplicate = record_analysis(db, subject, sender, body, result)
            recorded = not duplicate
            event_id = event.event_id
        except Exception as exc:
            logger.error(f"PHISHGUARD analysis could not be recorded: {exc}")
            record_error = "Analysis was computed but could not be recorded."
    preview = sanitize_text(body.strip().replace("\n", " "), 240)
    simple = build_simple_report([{
        "event_type": "email.phishing.analysis",
        "severity": "high" if result["prediction"] == "phishing" else "low",
        "stored_threat_score": round(float(probability) * 100.0, 2),
        "message": preview or sanitize_text(subject, 200) or "Email analysis",
        "subject": sanitize_text(subject, 200),
        "sender": sanitize_text(sender, 200),
        "prediction": result["prediction"],
        "phishing_probability": probability,
        "token_contributions": result.get("token_contributions") or [],
        "suspicious_urls": result.get("suspicious_urls") or [],
        "email_authentication": authentication,
    }])
    return EmailAnalysisResponse(
        prediction=result["prediction"],
        predicted_class=result["predicted_class"],
        phishing_probability=probability,
        model_version=result["model_version"],
        model_name=result["model_name"],
        sklearn_version=result["sklearn_version"],
        artifact_sha256=result["artifact_sha256"],
        token_contributions=result["token_contributions"],
        suspicious_urls=result.get("suspicious_urls") or [],
        attribution_note=result["attribution_note"],
        threat_intelligence=intelligence,
        recorded=recorded,
        duplicate=duplicate,
        event_id=event_id,
        record_error=record_error,
        simple=simple,
        authentication=authentication,
    )


@router.post("/email/analyze/eml", response_model=EmailAnalysisResponse, tags=["Email"])
async def analyze_eml_endpoint(
    file: UploadFile = File(...),
    record: bool = Query(default=False),
    client_ip: str = Query(default=""),
    db: Session = Depends(get_db),
) -> EmailAnalysisResponse:
    """Score an original .eml file. Attachments are counted and not opened or executed."""
    raw = await file.read()
    if len(raw) > _MAX_EML_BYTES:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="The message is larger than 1 MB.")
    if client_ip:
        try:
            import ipaddress
            ipaddress.ip_address(client_ip)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="client_ip must be an IP address") from exc
    auth = authenticate(raw=raw, client_ip=client_ip or None)
    subject = auth.pop("subject", "") or ""
    body = auth.pop("body", "") or ""
    sender = (auth.get("from") or {}).get("address") or ""
    if not body.strip():
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="No text body remained after skipping attachments.")
    return _response_for_text(subject, sender, body, record=record, authentication=_public_auth(auth), db=db)
