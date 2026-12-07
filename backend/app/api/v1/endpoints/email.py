"""Validated email analysis using the local PHISHGUARD classifier."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.app.core.logging import logger
from backend.app.db.session import get_db
from backend.app.schemas.email_analysis import EmailAnalysisRequest, EmailAnalysisResponse
from backend.app.services.gemini_copilot import build_simple_report, sanitize_text
from backend.app.services.phishguard.classifier import (
    PhishguardUnavailable,
    analyze_email,
    record_analysis,
)
from backend.app.services.threat_intel import evidence_for_text

router = APIRouter()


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
    try:
        result = analyze_email(payload.subject, payload.sender, payload.body)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    except PhishguardUnavailable as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc

    probability = result["phishing_probability"]
    intelligence = evidence_for_text(
        db, "\n".join((payload.subject, payload.sender, payload.body))
    )
    result["phishing_probability"] = probability

    recorded = False
    duplicate = False
    event_id = None
    record_error = None
    if payload.record:
        try:
            event, duplicate = record_analysis(
                db, payload.subject, payload.sender, payload.body, result
            )
            recorded = not duplicate
            event_id = event.event_id
        except Exception as exc:
            logger.error(f"PHISHGUARD analysis could not be recorded: {exc}")
            record_error = "Analysis was computed but could not be recorded."

    preview = sanitize_text(payload.body.strip().replace("\n", " "), 240)
    simple = build_simple_report([{
        "event_type": "email.phishing.analysis",
        "severity": "high" if result["prediction"] == "phishing" else "low",
        "stored_threat_score": round(float(result["phishing_probability"]) * 100.0, 2),
        "message": preview or sanitize_text(payload.subject, 200) or "Email analysis",
        "subject": sanitize_text(payload.subject, 200),
        "sender": sanitize_text(payload.sender, 200),
        "prediction": result["prediction"],
        "phishing_probability": result["phishing_probability"],
        "token_contributions": result.get("token_contributions") or [],
        "suspicious_urls": result.get("suspicious_urls") or [],
    }])
    return EmailAnalysisResponse(
        prediction=result["prediction"],
        predicted_class=result["predicted_class"],
        phishing_probability=result["phishing_probability"],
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
    )
