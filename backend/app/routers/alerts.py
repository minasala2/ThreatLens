"""Alerts page endpoints (Phase 8): filtered, paginated list; detail; status change.

Hackathon scope: one alert at a time (no bulk actions). Time filters use the EVENT clock: an
alert matches [start, end] if its span [first_seen, last_seen] overlaps it.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import get_session
from app.models.incident import Incident, IncidentAlert
from app.models.scan import ALERT_SOURCES, SEVERITIES, Alert
from app.schemas.incident import AlertDetail, AlertPage, AlertStatusIn, IncidentBrief
from app.schemas.scan import AlertOut
from app.services import correlation

router = APIRouter(tags=["alerts"])


def incident_ids_for(session: Session, alert_ids: list[int]) -> dict[int, list[int]]:
    """alert id -> ids of the incidents it belongs to (one query for a whole page)."""
    out: dict[int, list[int]] = defaultdict(list)
    if alert_ids:
        rows = session.execute(select(IncidentAlert.alert_id, IncidentAlert.incident_id)
                               .where(IncidentAlert.alert_id.in_(alert_ids)))
        for alert_id, incident_id in rows:
            out[alert_id].append(incident_id)
    return out


def alert_out(alert: Alert, incident_ids: list[int]) -> dict[str, Any]:
    return {**AlertOut.model_validate(alert).model_dump(), "incident_ids": sorted(incident_ids)}


def _check(value: str | None, allowed: tuple[str, ...], name: str) -> None:
    if value is not None and value not in allowed:
        raise HTTPException(status_code=422, detail=f"Unknown {name} '{value}'. Use one of: {', '.join(allowed)}.")


@router.get("/alerts", response_model=AlertPage)
def list_alerts(
    severity: str | None = None, source: str | None = None, alert_type: str | None = None,
    status: str | None = None, host_ip: str | None = None,
    start: datetime | None = None, end: datetime | None = None,
    page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=500),
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    _check(severity, SEVERITIES, "severity")
    _check(source, ALERT_SOURCES, "source")
    _check(status, ("new", "acknowledged", "resolved", "false_positive"), "status")
    query = select(Alert)
    for column, value in ((Alert.severity, severity), (Alert.source, source), (Alert.alert_type, alert_type),
                          (Alert.status, status), (Alert.host_ip, host_ip)):
        if value:
            query = query.where(column == value)
    # Event-clock filters arrive without a time zone, like the stored event times.
    if start is not None:
        query = query.where(func.coalesce(Alert.last_seen, Alert.event_time) >= start.replace(tzinfo=None))
    if end is not None:
        query = query.where(Alert.event_time <= end.replace(tzinfo=None))
    total = session.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = list(session.scalars(query.order_by(Alert.event_time.desc(), Alert.id.desc())
                                .offset((page - 1) * size).limit(size)))
    links = incident_ids_for(session, [a.id for a in rows])
    return {"total": total, "page": page, "size": size, "items": [alert_out(a, links[a.id]) for a in rows]}


def _get(session: Session, alert_id: int) -> Alert:
    alert = session.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found.")
    return alert


def alert_detail(session: Session, alert: Alert) -> dict[str, Any]:
    incidents = list(session.scalars(select(Incident).join(IncidentAlert)
                                     .where(IncidentAlert.alert_id == alert.id).order_by(Incident.id)))
    return {**alert_out(alert, [i.id for i in incidents]),
            "incidents": [IncidentBrief.model_validate(i).model_dump() for i in incidents]}


@router.get("/alerts/{alert_id}", response_model=AlertDetail)
def get_alert(alert_id: int, session: Session = Depends(get_session)) -> dict[str, Any]:
    return alert_detail(session, _get(session, alert_id))


@router.patch("/alerts/{alert_id}", response_model=AlertDetail)
def set_alert_status(alert_id: int, body: AlertStatusIn, session: Session = Depends(get_session)) -> dict[str, Any]:
    """Acknowledge / resolve / mark false positive (or back to new).

    Marking (or un-marking) a FALSE POSITIVE re-runs correlation for the alert's host: a false
    alert must not keep an incident alive (live-dns). Other status changes leave incidents alone:
    an analyst decides an incident's status separately."""
    alert = _get(session, alert_id)
    was_false = alert.status == correlation.FALSE_POSITIVE
    alert.status = body.status
    session.commit()
    if alert.host_ip and was_false != (body.status == correlation.FALSE_POSITIVE):
        what = "marked false positive" if body.status == correlation.FALSE_POSITIVE else "no longer a false positive"
        correlation.recorrelate_host(session, alert.host_ip, f"Alert #{alert.id} {what}")
    return alert_detail(session, alert)
