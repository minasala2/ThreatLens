"""Incidents page endpoints (Phase 8): list, detail with linked alerts, status, notes, re-run."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import get_session, utcnow
from app.models.incident import INCIDENT_STATUSES, Incident, IncidentAlert
from app.routers.alerts import alert_out, incident_ids_for
from app.schemas.incident import IncidentDetail, IncidentPage, IncidentStatusIn, NoteIn, RebuildOut
from app.services import correlation

router = APIRouter(tags=["incidents"])


def alert_counts(session: Session, incident_ids: list[int]) -> dict[int, int]:
    if not incident_ids:
        return {}
    rows = session.execute(select(IncidentAlert.incident_id, func.count()).where(
        IncidentAlert.incident_id.in_(incident_ids)).group_by(IncidentAlert.incident_id))
    return dict(rows.all())


def brief(incident: Incident, count: int) -> dict[str, Any]:
    return {c: getattr(incident, c) for c in (
        "id", "rule", "incident_type", "title", "host_ip", "severity", "combined_score", "status",
        "first_seen", "last_seen", "created_at", "updated_at")} | {"alert_count": count}


def list_briefs(session: Session, query: Any) -> list[dict[str, Any]]:
    rows = list(session.scalars(query))
    counts = alert_counts(session, [i.id for i in rows])
    return [brief(i, counts.get(i.id, 0)) for i in rows]


@router.get("/incidents", response_model=IncidentPage)
def list_incidents(status: str | None = None, page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=500),
                   session: Session = Depends(get_session)) -> dict[str, Any]:
    if status is not None and status not in INCIDENT_STATUSES:
        raise HTTPException(status_code=422, detail=f"Unknown status '{status}'. Use one of: {', '.join(INCIDENT_STATUSES)}.")
    query = select(Incident)
    if status:
        query = query.where(Incident.status == status)
    total = session.scalar(select(func.count()).select_from(query.subquery())) or 0
    query = query.order_by(Incident.first_seen.desc(), Incident.id.desc()).offset((page - 1) * size).limit(size)
    return {"total": total, "page": page, "size": size, "items": list_briefs(session, query)}


def _get(session: Session, incident_id: int) -> Incident:
    incident = session.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found.")
    return incident


def detail(session: Session, incident: Incident) -> dict[str, Any]:
    members = correlation.linked_alerts(session, incident)  # event-time order
    roles = dict(session.execute(select(IncidentAlert.alert_id, IncidentAlert.role)
                                 .where(IncidentAlert.incident_id == incident.id)).all())
    links = incident_ids_for(session, [a.id for a in members])
    settings = get_settings()
    return brief(incident, len(members)) | {
        "score_parts": incident.score_parts or [], "notes": incident.notes or [],
        "alerts": [alert_out(a, links[a.id]) | {"role": roles[a.id]} for a in members],
        "window_minutes": settings.corr_r1_window_minutes, "corr_mode": settings.corr_mode,
        "half_life_minutes": settings.corr_half_life_minutes, "rule_only_cap": settings.corr_rule_only_score_cap,
    }


# Declared before /incidents/{incident_id} so "rebuild" is never read as an id.
@router.post("/incidents/rebuild", response_model=RebuildOut)
def rebuild_incidents(session: Session = Depends(get_session)) -> dict[str, int]:
    """Re-run correlation over every alert. Safe to press any time: existing incidents keep
    their status and notes; incidents that no longer hold are removed."""
    return correlation.rebuild(session)


@router.get("/incidents/{incident_id}", response_model=IncidentDetail)
def get_incident(incident_id: int, session: Session = Depends(get_session)) -> dict[str, Any]:
    return detail(session, _get(session, incident_id))


def _add_note(incident: Incident, text: str, auto: bool) -> None:
    note = {"at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "text": text, "auto": auto}
    incident.notes = [*(incident.notes or []), note]  # new list so SQLAlchemy sees the JSON change
    incident.updated_at = utcnow()


@router.patch("/incidents/{incident_id}", response_model=IncidentDetail)
def set_incident_status(incident_id: int, body: IncidentStatusIn, session: Session = Depends(get_session)) -> dict[str, Any]:
    incident = _get(session, incident_id)
    if body.status != incident.status:
        _add_note(incident, f"Status changed from {incident.status} to {body.status}.", auto=True)
        incident.status = body.status
        session.commit()
    return detail(session, incident)


@router.post("/incidents/{incident_id}/notes", response_model=IncidentDetail)
def add_note(incident_id: int, body: NoteIn, session: Session = Depends(get_session)) -> dict[str, Any]:
    incident = _get(session, incident_id)
    text = body.text.strip()
    if not text:
        raise HTTPException(status_code=422, detail="The note is empty.")
    _add_note(incident, text, auto=False)
    session.commit()
    return detail(session, incident)
