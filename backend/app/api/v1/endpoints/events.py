"""
Security Event Ingestion & Integration Test Endpoints
"""

from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from backend.app.db.session import get_db
from backend.app.schemas.security_event import (
    SecurityEventCreate,
    SecurityEventResponse,
    TestPingResponse,
    RecentEventsResponse,
    EventSummaryResponse,
    AnomalyAssessmentResponse,
    AnomalyEvaluationResponse,
)
from backend.app.core.cef import CefError, parse_cef
from backend.app.services.anomaly_detector import assess_event, evaluate_labeled_events
from backend.app.services.event_pipeline import EventPipelineService

router = APIRouter()


@router.post(
    "/events/test-ping",
    response_model=TestPingResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["Events"]
)
def test_ping_event(
    event_in: SecurityEventCreate,
    db: Session = Depends(get_db)
) -> TestPingResponse:
    """
    Executes a verified frontend -> backend -> database integration test.
    Validates input schema, writes to PostgreSQL/SQLite, commits, and returns verified record with latency.
    """
    saved_event, roundtrip_ms = EventPipelineService.ingest_event(
        db=db,
        event_in=event_in,
        threat_score=15.0 if event_in.severity == "low" else (50.0 if event_in.severity == "medium" else 85.0)
    )

    return TestPingResponse(
        success=True,
        event_id=saved_event.event_id,
        db_roundtrip_ms=roundtrip_ms,
        persisted_event=SecurityEventResponse.model_validate(saved_event),
        message="Full-stack integration verified: payload persisted and queried from database."
    )


@router.post(
    "/events/ingest",
    response_model=SecurityEventResponse,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["Events"]
)
def ingest_event(
    event_in: SecurityEventCreate,
    db: Session = Depends(get_db)
) -> SecurityEventResponse:
    """Standard event ingestion endpoint."""
    saved_event, _ = EventPipelineService.ingest_event(db=db, event_in=event_in)
    return SecurityEventResponse.model_validate(saved_event)


class CefIngestRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=8000)


@router.post("/events/cef", response_model=SecurityEventResponse, status_code=status.HTTP_201_CREATED, tags=["Events"])
def ingest_cef(payload: CefIngestRequest, db: Session = Depends(get_db)) -> SecurityEventResponse:
    """Parse one CEF record and store it through the existing pipeline."""
    try:
        parsed = parse_cef(payload.message)
    except CefError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    saved, _latency = EventPipelineService.ingest_event(db, SecurityEventCreate(**parsed))
    return SecurityEventResponse.model_validate(saved)


@router.get(
    "/events/summary",
    response_model=EventSummaryResponse,
    tags=["Events"]
)
def get_event_summary(
    db: Session = Depends(get_db),
    severity: Optional[str] = Query(default=None, description="Filter by exact severity (low/medium/high/critical)"),
    event_type: Optional[str] = Query(default=None, description="Filter by event_type substring (case-insensitive)"),
    source_ip: Optional[str] = Query(default=None, description="Filter by exact source IP address"),
    q: Optional[str] = Query(default=None, description="Search id, type, message, and IP fields"),
) -> EventSummaryResponse:
    """Returns full stored counts. Not limited to the recent-events page."""
    summary = EventPipelineService.get_event_summary(
        db=db,
        severity=severity,
        event_type=event_type,
        source_ip=source_ip,
        q=q,
    )
    return EventSummaryResponse.model_validate(summary)


@router.get(
    "/events/recent",
    response_model=RecentEventsResponse,
    tags=["Events"]
)
def get_recent_events(
    db: Session = Depends(get_db),
    limit: int = Query(default=15, ge=1, le=100, description="Number of events to return (1–100)"),
    severity: Optional[str] = Query(default=None, description="Filter by exact severity (low/medium/high/critical)"),
    event_type: Optional[str] = Query(default=None, description="Filter by event_type substring (case-insensitive)"),
    source_ip: Optional[str] = Query(default=None, description="Filter by exact source IP address"),
    q: Optional[str] = Query(default=None, description="Search id, type, message, and IP fields"),
) -> RecentEventsResponse:
    """Returns a recent page. `total` is the page length, not the stored inventory."""
    events = EventPipelineService.get_recent_events(
        db=db,
        limit=limit,
        severity=severity,
        event_type=event_type,
        source_ip=source_ip,
        q=q,
    )
    return RecentEventsResponse(
        total=len(events),
        events=[SecurityEventResponse.model_validate(e) for e in events]
    )


@router.get(
    "/events/anomaly-evaluation",
    response_model=AnomalyEvaluationResponse,
    tags=["Events"],
)
def get_anomaly_evaluation(db: Session = Depends(get_db)) -> AnomalyEvaluationResponse:
    """Calculate precision, recall, F1, and a confusion matrix only for supplied labels."""
    try:
        result = evaluate_labeled_events(db)
    except Exception:
        result = {
            "status": "error",
            "evaluated": False,
            "precision": None,
            "recall": None,
            "f1": None,
            "confusion_matrix": None,
            "detail": "Labeled evaluation failed. Metrics were not calculated.",
        }
    return AnomalyEvaluationResponse.model_validate(result)


@router.get(
    "/events/{event_id}/anomaly",
    response_model=AnomalyAssessmentResponse,
    tags=["Events"],
)
def get_event_anomaly(
    event_id: str,
    db: Session = Depends(get_db),
) -> AnomalyAssessmentResponse:
    """Score one stored event with Isolation Forest. Does not change the row."""
    assessment = assess_event(db, event_id)
    if assessment is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
    return AnomalyAssessmentResponse.model_validate(assessment)
