"""Incident, risk, path, copilot, and simulation workflows."""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.app.db.session import get_db
from backend.app.services.gemini_copilot import analyze_events, summarize_incident
from backend.app.services.operations import (
    OperationsError,
    assumption_checks,
    attack_paths,
    command_overview,
    copilot_answer,
    correlate_event,
    create_incident,
    explain_event,
    inventory_risk,
    list_incidents,
    seed_demo_lab,
    simulate_loss,
    update_incident_status,
)

router = APIRouter()


class IncidentCreate(BaseModel):
    title: str = Field(..., min_length=1, max_length=200)
    severity: str
    summary: str = ""
    event_ids: list[str] = Field(default_factory=list)


class IncidentStatusUpdate(BaseModel):
    status: str


class CopilotTurn(BaseModel):
    role: str
    text: str = Field(..., max_length=500)


class CopilotRequest(BaseModel):
    question: str = Field(..., min_length=1, max_length=500)
    event_ids: list[str] = Field(default_factory=list, max_length=8)
    history: list[CopilotTurn] = Field(default_factory=list, max_length=6)
    use_gemini: bool = False


class EventAnalysisRequest(BaseModel):
    event_ids: list[str] = Field(..., min_length=1, max_length=8)
    question: str = Field(default="", max_length=500)
    history: list[CopilotTurn] = Field(default_factory=list, max_length=6)
    use_gemini: bool = True


class IncidentSummaryRequest(BaseModel):
    question: str = Field(default="", max_length=500)
    use_gemini: bool = True


class SimulationRequest(BaseModel):
    trials: int = 1000
    loss_low: float
    loss_high: float
    annual_events: float
    seed: int = 42


def _error(exc: OperationsError) -> HTTPException:
    return HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc))


@router.get("/operations/overview")
def get_overview(db: Session = Depends(get_db)) -> dict:
    return command_overview(db)


@router.get("/operations/risk")
def get_risk(db: Session = Depends(get_db)) -> dict:
    return inventory_risk(db)


@router.get("/operations/paths")
def get_paths(db: Session = Depends(get_db)) -> dict:
    return attack_paths(db)


@router.get("/operations/correlation/{event_id}")
def get_correlation(event_id: str, db: Session = Depends(get_db)) -> dict:
    result = correlate_event(db, event_id)
    if result is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
    return result


@router.post("/operations/demo-lab")
def post_demo_lab(db: Session = Depends(get_db)) -> dict:
    return seed_demo_lab(db)


@router.get("/operations/assumptions")
def get_assumptions() -> dict:
    return {"checks": assumption_checks()}


@router.get("/operations/incidents")
def get_incidents(status_filter: Optional[str] = Query(default=None, alias="status"), db: Session = Depends(get_db)) -> dict:
    return {"incidents": list_incidents(db, status_filter)}


@router.post("/operations/incidents", status_code=status.HTTP_201_CREATED)
def post_incident(payload: IncidentCreate, db: Session = Depends(get_db)) -> dict:
    try:
        return create_incident(db, payload.title, payload.severity, payload.summary, payload.event_ids)
    except OperationsError as exc:
        raise _error(exc) from exc


@router.post("/operations/incidents/{incident_id}/status")
def post_incident_status(incident_id: str, payload: IncidentStatusUpdate, db: Session = Depends(get_db)) -> dict:
    try:
        updated = update_incident_status(db, incident_id, payload.status)
    except OperationsError as exc:
        raise _error(exc) from exc
    if updated is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    return updated


@router.post("/operations/incidents/{incident_id}/summary")
def post_incident_summary(incident_id: str, payload: IncidentSummaryRequest, db: Session = Depends(get_db)) -> dict:
    result = summarize_incident(db, incident_id, payload.question, payload.use_gemini)
    if result is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    return result


@router.post("/operations/copilot/events")
def post_event_analysis(payload: EventAnalysisRequest, db: Session = Depends(get_db)) -> dict:
    return analyze_events(
        db,
        payload.event_ids,
        payload.question,
        [turn.model_dump() for turn in payload.history],
        payload.use_gemini,
    )


@router.get("/operations/explain/{event_id}")
def get_explanation(event_id: str, db: Session = Depends(get_db)) -> dict:
    result = explain_event(db, event_id)
    if result is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
    return result


@router.post("/operations/copilot")
def post_copilot(payload: CopilotRequest, db: Session = Depends(get_db)) -> dict:
    return copilot_answer(
        db,
        payload.question,
        payload.event_ids,
        [turn.model_dump() for turn in payload.history],
        payload.use_gemini,
    )


@router.post("/operations/simulate")
def post_simulation(payload: SimulationRequest) -> dict:
    try:
        return simulate_loss(payload.trials, payload.loss_low, payload.loss_high, payload.annual_events, payload.seed)
    except OperationsError as exc:
        raise _error(exc) from exc
