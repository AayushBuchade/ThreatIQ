"""Workflows over stored events. No generated predictions."""

from __future__ import annotations

import json
import random
import re
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone

import httpx
import sklearn
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.core.logging import logger
from backend.app.models.incident import Incident
from backend.app.models.security_event import SecurityEvent
from backend.app.services.anomaly_detector import assess_event
from backend.app.services.gemini_copilot import analyze_events, post_gemini, report_for_row
from backend.app.services.phishguard.classifier import EXPECTED_SHA256, MODEL_PATH

STATUSES = {"new", "investigating", "remediated", "closed"}
SEVERITIES = {"low", "medium", "high", "critical"}
INDEX_BASIS = (
    "Inventory index = min(100, critical*25 + high*10 + medium*3 + open incidents*5). "
    "It counts stored rows. It is not a breach prediction."
)
_WORD = re.compile(r"[a-z0-9]{4,}")


class OperationsError(ValueError):
    pass


def _incident_dict(row: Incident) -> dict:
    return {
        "incident_id": row.incident_id,
        "title": row.title,
        "status": row.status,
        "severity": row.severity,
        "summary": row.summary,
        "event_ids": list(row.event_ids or []),
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    }


def create_incident(db: Session, title: str, severity: str, summary: str, event_ids: list[str]) -> dict:
    cleaned = []
    for event_id in event_ids:
        value = event_id.strip()
        if value and value not in cleaned:
            cleaned.append(value)
    if not cleaned:
        raise OperationsError("Link at least one stored event.")
    if len(cleaned) > 20:
        raise OperationsError("An incident can link at most 20 events.")
    found = db.execute(select(SecurityEvent.event_id).where(SecurityEvent.event_id.in_(cleaned))).scalars().all()
    missing = [item for item in cleaned if item not in set(found)]
    if missing:
        raise OperationsError("One or more event IDs are not stored.")
    label = severity.strip().lower()
    if label not in SEVERITIES:
        raise OperationsError("Severity must be low, medium, high, or critical.")
    row = Incident(
        incident_id=f"inc-{uuid.uuid4().hex[:12]}",
        title=title.strip()[:200],
        status="new",
        severity=label,
        summary=summary.strip()[:4000],
        event_ids=cleaned,
    )
    if not row.title:
        raise OperationsError("Title is required.")
    db.add(row)
    db.commit()
    db.refresh(row)
    return _incident_dict(row)


def list_incidents(db: Session, status: str | None = None) -> list[dict]:
    stmt = select(Incident).order_by(Incident.id.desc())
    if status:
        stmt = stmt.where(func.lower(Incident.status) == status.strip().lower())
    return [_incident_dict(row) for row in db.execute(stmt).scalars()]


def update_incident_status(db: Session, incident_id: str, status: str) -> dict | None:
    label = status.strip().lower()
    if label not in STATUSES:
        raise OperationsError("Status must be new, investigating, remediated, or closed.")
    row = db.execute(select(Incident).where(Incident.incident_id == incident_id)).scalar_one_or_none()
    if row is None:
        return None
    row.status = label
    db.commit()
    db.refresh(row)
    return _incident_dict(row)


def _is_synthetic(attributes) -> bool:
    return isinstance(attributes, dict) and attributes.get("dataset") == "synthetic_demo"


def inventory_risk(db: Session) -> dict:
    observed = {"low": 0, "medium": 0, "high": 0, "critical": 0}
    demo = {"low": 0, "medium": 0, "high": 0, "critical": 0}
    rows = db.execute(select(SecurityEvent.severity, SecurityEvent.attributes)).all()
    for severity, attributes in rows:
        key = (severity or "").lower()
        bucket = demo if _is_synthetic(attributes) else observed
        if key in bucket:
            bucket[key] += 1
    open_incidents = db.execute(
        select(func.count()).select_from(Incident).where(Incident.status.in_(["new", "investigating"]))
    ).scalar_one()
    index = min(
        100,
        observed["critical"] * 25 + observed["high"] * 10 + observed["medium"] * 3 + int(open_incidents) * 5,
    )
    return {
        "inventory_index": index,
        "basis": INDEX_BASIS + " Synthetic demo rows are excluded from this index.",
        "by_severity": observed,
        "open_incidents": int(open_incidents),
        "stored_events": sum(observed.values()),
        "synthetic_events": sum(demo.values()),
        "synthetic_by_severity": demo,
    }


DEMO_BASIS = (
    "These rows are labeled synthetic_demo and were written by the Demo Lab. "
    "They are not observed detections."
)
DEMO_EVENTS = (
    {
        "event_type": "auth.login.failed",
        "severity": "high",
        "source_ip": "198.51.100.50",
        "destination_ip": "198.51.100.10",
        "message": "[synthetic demo] Repeated mailbox login failures. This row is not an observed incident.",
        "attributes": {"dataset": "synthetic_demo"},
    },
    {
        "event_type": "network.port_scan",
        "severity": "medium",
        "source_ip": "198.51.100.50",
        "destination_ip": "198.51.100.10",
        "message": "[synthetic demo] Port scan from the same documentation address. This row is not an observed incident.",
        "attributes": {"dataset": "synthetic_demo"},
    },
)


def seed_demo_lab(db: Session) -> dict:
    from backend.app.schemas.security_event import SecurityEventCreate
    from backend.app.services.event_pipeline import EventPipelineService

    existing = []
    rows = db.execute(select(SecurityEvent).order_by(SecurityEvent.id.asc())).scalars()
    for row in rows:
        attributes = row.attributes if isinstance(row.attributes, dict) else {}
        if attributes.get("dataset") == "synthetic_demo":
            existing.append(row.event_id)
    if len(existing) >= len(DEMO_EVENTS):
        return {"dataset": "synthetic_demo", "created": False, "event_ids": existing, "basis": DEMO_BASIS}
    created = list(existing)
    for spec in DEMO_EVENTS[len(existing):]:
        saved, _latency = EventPipelineService.ingest_event(db, SecurityEventCreate(**spec))
        created.append(saved.event_id)
    return {"dataset": "synthetic_demo", "created": True, "event_ids": created, "basis": DEMO_BASIS}


def _event_brief(row: SecurityEvent) -> dict:
    attributes = row.attributes if isinstance(row.attributes, dict) else {}
    return {
        "event_id": row.event_id,
        "event_type": row.event_type,
        "severity": row.severity,
        "source_ip": row.source_ip,
        "destination_ip": row.destination_ip,
        "message": (row.message or "")[:160],
        "dataset": attributes.get("dataset") if attributes.get("dataset") == "synthetic_demo" else None,
    }


def correlate_event(db: Session, event_id: str) -> dict | None:
    event = db.execute(select(SecurityEvent).where(SecurityEvent.event_id == event_id)).scalar_one_or_none()
    if event is None:
        return None
    related: list[SecurityEvent] = []
    seen = {event.event_id}

    def add(rows) -> None:
        for row in rows:
            if row.event_id in seen or len(related) >= 8:
                continue
            seen.add(row.event_id)
            related.append(row)

    if event.source_ip:
        add(db.execute(
            select(SecurityEvent).where(SecurityEvent.source_ip == event.source_ip).order_by(SecurityEvent.id.desc()).limit(8)
        ).scalars())
    if event.destination_ip and len(related) < 8:
        add(db.execute(
            select(SecurityEvent).where(SecurityEvent.destination_ip == event.destination_ip).order_by(SecurityEvent.id.desc()).limit(8)
        ).scalars())
    incidents = []
    for incident in list_incidents(db):
        if event.event_id in (incident.get("event_ids") or []):
            incidents.append({
                "incident_id": incident["incident_id"],
                "title": incident["title"],
                "status": incident["status"],
                "severity": incident["severity"],
            })
    return {
        "basis": "Related rows share a stored source IP, destination IP, or incident link. No tactic was inferred.",
        "event_id": event.event_id,
        "related_events": [_event_brief(row) for row in related],
        "incidents": incidents,
    }


def attack_paths(db: Session, limit: int = 40) -> dict:
    rows = db.execute(
        select(SecurityEvent.source_ip, SecurityEvent.destination_ip, SecurityEvent.event_type, SecurityEvent.severity)
        .order_by(SecurityEvent.id.desc())
        .limit(500)
    ).all()
    edges = Counter()
    for source, dest, event_type, severity in rows:
        if not source:
            continue
        edges[(source, dest or "", event_type, severity)] += 1
    items = [
        {"source_ip": source, "destination_ip": dest or None, "event_type": event_type, "severity": severity, "count": count}
        for (source, dest, event_type, severity), count in edges.most_common(limit)
    ]
    return {
        "basis": "Edges are counts of stored events that have a source IP. No ATT&CK path was inferred.",
        "edges": items,
    }


def _token_evidence(event_type: str, attributes: dict) -> dict:
    raw = attributes.get("token_contributions")
    usable = isinstance(raw, list) and any(isinstance(item, dict) and "token" in item and "contribution" in item for item in raw)
    if usable:
        return {
            "status": "stored",
            "contributions": raw[:8],
            "detail": "Token contributions were stored with the original email analysis. They were not recomputed.",
        }
    if event_type == "email.phishing.analysis":
        detail = "Original token contributions were not stored for this event. They are unavailable and were not recomputed."
    else:
        detail = "No token contributions are stored for this event. They were not computed here."
    return {"status": "unavailable", "contributions": [], "detail": detail}


def explain_event(db: Session, event_id: str) -> dict | None:
    event = db.execute(select(SecurityEvent).where(SecurityEvent.event_id == event_id)).scalar_one_or_none()
    if event is None:
        return None
    attributes = event.attributes if isinstance(event.attributes, dict) else {}
    anomaly = assess_event(db, event_id)
    correlation = correlate_event(db, event_id)
    _stored, report = report_for_row(event)
    if anomaly:
        evaluated = bool(anomaly.get("evaluated"))
        report["anomaly_assessment"] = {
            "status": anomaly.get("status"),
            "evaluated": evaluated,
            "model_score": anomaly.get("model_score"),
            "detail": anomaly.get("detail"),
            "label": "assessment" if evaluated else "missing",
        }
    if correlation:
        related = correlation.get("related_events") or []
        incidents = correlation.get("incidents") or []
        report["related_events"] = {
            "status": "confirmed" if related or incidents else "missing",
            "basis": correlation.get("basis"),
            "events": related,
            "incidents": incidents,
        }
    stored_keys = ("prediction", "phishing_probability", "model_version", "suspicious_urls", "providers", "token_contributions", "email_authentication")
    return {
        "event_id": event.event_id,
        "event_type": event.event_type,
        "severity": event.severity,
        "stored_threat_score": event.threat_score,
        "message": event.message,
        "stored_attributes": {key: attributes.get(key) for key in stored_keys if key in attributes},
        "token_evidence": _token_evidence(event.event_type, attributes),
        "report": report,
        "anomaly": anomaly,
        "note": (
            "Token weights are returned by email analysis and are not recomputed from the stored preview. "
            "Anomaly deviations are statistical z-scores, not SHAP. LIME is not run."
        ),
    }


def copilot_answer(
    db: Session,
    question: str,
    event_ids: list[str] | None = None,
    history: list[dict] | None = None,
    use_gemini: bool = False,
) -> dict:
    words = list(dict.fromkeys(_WORD.findall(question.lower())))[:8]
    if not words:
        return {"answer": "No searchable terms were found. No answer was generated.", "events": [], "incidents": []}
    events = []
    for row in db.execute(select(SecurityEvent).order_by(SecurityEvent.id.desc()).limit(200)).scalars():
        blob = f"{row.event_type} {row.message} {row.event_id}".lower()
        if any(word in blob for word in words):
            events.append({"event_id": row.event_id, "event_type": row.event_type, "severity": row.severity, "message": row.message[:180]})
        if len(events) >= 8:
            break
    incidents = []
    for row in db.execute(select(Incident).order_by(Incident.id.desc()).limit(100)).scalars():
        blob = f"{row.title} {row.summary} {row.incident_id}".lower()
        if any(word in blob for word in words):
            incidents.append({"incident_id": row.incident_id, "title": row.title, "status": row.status, "severity": row.severity})
        if len(incidents) >= 8:
            break
    if not events and not incidents:
        answer = "No stored events or incidents match those terms. No answer was generated."
    else:
        answer = (
            f"Found {len(events)} stored event(s) and {len(incidents)} incident(s). "
            "This list is a database search, not a model prediction."
        )
    result = {"answer": answer, "events": events, "incidents": incidents}
    if use_gemini:
        selected = list(event_ids or []) or [item["event_id"] for item in events]
        result["analysis"] = analyze_events(db, selected, question, history, True)
    return result


def assumption_checks() -> list[dict]:
    checks = []
    model_ok = MODEL_PATH.is_file()
    checks.append({
        "name": "phishing_model_present",
        "status": "pass" if model_ok else "fail",
        "detail": "PHISHGUARD model file is present." if model_ok else "PHISHGUARD model file is missing.",
    })
    version_ok = sklearn.__version__ == "1.7.2"
    checks.append({
        "name": "sklearn_pin",
        "status": "pass" if version_ok else "fail",
        "detail": f"Installed scikit-learn is {sklearn.__version__}. The artifact pin is 1.7.2.",
    })
    checks.append({
        "name": "destructive_actions_disabled",
        "status": "pass" if not settings.ALLOW_DESTRUCTIVE_ACTIONS else "fail",
        "detail": "Automated destructive actions are disabled." if not settings.ALLOW_DESTRUCTIVE_ACTIONS else "ALLOW_DESTRUCTIVE_ACTIONS is true.",
    })
    for name, configured in (
        ("virustotal_key", bool((settings.VIRUSTOTAL_API_KEY or "").strip())),
        ("abuseipdb_key", bool((settings.ABUSEIPDB_API_KEY or "").strip())),
        ("nvd_key", bool((getattr(settings, "NVD_API_KEY", "") or "").strip())),
    ):
        checks.append({
            "name": name,
            "status": "pass" if configured else "unavailable",
            "detail": "Configured." if configured else "Not configured. Lookups that need this key stay unavailable.",
        })
    checks.append({
        "name": "model_sha256_constant",
        "status": "pass" if EXPECTED_SHA256.get("best_model.joblib") else "fail",
        "detail": "Expected model hash is configured. The hash value is not a secret.",
    })
    gemini_ready = bool((settings.GEMINI_API_KEY or "").strip())
    checks.append({
        "name": "gemini_briefing",
        "status": "pass" if gemini_ready else "unavailable",
        "detail": (
            "Gemini briefing is configured."
            if gemini_ready
            else "Gemini API key is not configured. The overview shows no generated briefing."
        ),
    })
    return checks


def simulate_loss(trials: int, loss_low: float, loss_high: float, annual_events: float, seed: int) -> dict:
    if trials < 100 or trials > 5000:
        raise OperationsError("Trials must be between 100 and 5000.")
    if loss_low < 0 or loss_high < loss_low:
        raise OperationsError("Loss bounds must be non-negative and ordered.")
    if annual_events < 0:
        raise OperationsError("Annual events cannot be negative.")
    rng = random.Random(seed)
    samples = [rng.uniform(loss_low, loss_high) * annual_events for _ in range(trials)]
    ordered = sorted(samples)
    def percentile(rank: float) -> float:
        index = min(len(ordered) - 1, max(0, int(round(rank * (len(ordered) - 1)))))
        return round(ordered[index], 2)
    return {
        "basis": "Uniform loss per event times the supplied annual event count. This is not an observed loss.",
        "trials": trials,
        "seed": seed,
        "mean": round(sum(samples) / len(samples), 2),
        "p50": percentile(0.50),
        "p90": percentile(0.90),
        "min": round(ordered[0], 2),
        "max": round(ordered[-1], 2),
    }


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _activity(db: Session) -> list[dict]:
    today = _now().date()
    start = today - timedelta(days=6)
    counts = {start + timedelta(days=offset): 0 for offset in range(7)}
    rows = db.execute(select(SecurityEvent.created_at)).scalars().all()
    for created_at in rows:
        if created_at is None:
            continue
        day = created_at.date() if created_at.tzinfo is None else created_at.astimezone(timezone.utc).date()
        if day in counts:
            counts[day] += 1
    return [{"day": day.isoformat(), "count": count} for day, count in counts.items()]


def _recent_alerts(db: Session, limit: int = 8) -> list[dict]:
    rows = db.execute(select(SecurityEvent).order_by(SecurityEvent.id.desc()).limit(limit)).scalars()
    alerts = []
    for row in rows:
        alerts.append({
            "event_id": row.event_id,
            "event_type": row.event_type,
            "severity": row.severity,
            "message": (row.message or "")[:160],
            "source_ip": row.source_ip,
            "created_at": row.created_at,
        })
    return alerts


def gemini_briefing(facts: dict) -> dict:
    key = (settings.GEMINI_API_KEY or "").strip()
    if not key:
        return {
            "status": "unavailable",
            "text": None,
            "detail": "Gemini API key is not configured. No briefing was generated.",
        }
    prompt = (
        "Write a short SOC briefing of at most 4 sentences using only the JSON facts. "
        "Do not invent events, scores, or recommendations that are not supported by the facts.\n"
        + json.dumps(facts)
    )
    response, failure = post_gemini(httpx.post, prompt, json_mode=False)
    if failure or response is None:
        status_name = "rate_limited" if failure and "rate limit" in failure else "error"
        detail = (failure or "Gemini request failed.").replace("No model text was returned.", "No briefing was generated.")
        return {"status": status_name, "text": None, "detail": detail}
    try:
        parts = response.json()["candidates"][0]["content"]["parts"]
        text = " ".join(part.get("text", "") for part in parts).strip()
    except Exception:
        logger.error("Gemini briefing response could not be read")
        text = ""
    if not text:
        return {"status": "error", "text": None, "detail": "Gemini returned no briefing text."}
    return {"status": "ok", "text": text, "detail": "Briefing generated from stored counts and titles."}


def command_overview(db: Session) -> dict:
    risk = inventory_risk(db)
    alerts = _recent_alerts(db)
    incidents = list_incidents(db)[:6]
    facts = {
        "inventory_index": risk["inventory_index"],
        "by_severity": risk["by_severity"],
        "open_incidents": risk["open_incidents"],
        "recent_alert_types": [item["event_type"] for item in alerts],
        "incident_titles": [item["title"] for item in incidents],
    }
    return {
        "risk": risk,
        "activity": _activity(db),
        "distribution": risk["by_severity"],
        "alerts": alerts,
        "incidents": incidents,
        "briefing": gemini_briefing(facts),
    }
