"""Dashboard summary (Phase 8): one request for the KPI cards, the chart and the lists.

"Last 24 h" is measured on the DATA clock: the demo replays 2017 events, so the wall clock's
last 24 hours would always be empty. data_now = the latest alert's last_seen.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import get_session
from app.models.incident import Incident
from app.models.model_record import SLOT_NETWORK, SLOT_URL, ModelRecord
from app.models.scan import Alert, ScanResult
from app.routers.incidents import list_briefs
from app.schemas.incident import DashboardSummary

router = APIRouter(tags=["dashboard"])

LATEST_INCIDENTS = 5


def model_status(session: Session, slot: str) -> dict[str, Any]:
    model = session.scalar(select(ModelRecord).where(ModelRecord.slot == slot, ModelRecord.is_active.is_(True)))
    if model is None:
        return {"slot": slot, "model_id": None, "name": None, "test_macro_f1": None}
    return {"slot": slot, "model_id": model.id, "name": model.name,
            "test_macro_f1": (model.metrics_summary or {}).get("test_macro_f1")}


@router.get("/dashboard/summary", response_model=DashboardSummary)
def summary(session: Session = Depends(get_session)) -> dict[str, Any]:
    seen = func.coalesce(Alert.last_seen, Alert.event_time)
    data_now = session.scalar(select(func.max(seen)))
    last_24h = 0
    if data_now is not None:
        last_24h = session.scalar(select(func.count()).select_from(Alert).where(
            seen >= data_now - timedelta(hours=24))) or 0
    by_type = session.execute(select(Alert.source, Alert.alert_type, func.count())
                              .group_by(Alert.source, Alert.alert_type).order_by(func.count().desc()))
    latest = select(Incident).order_by(Incident.first_seen.desc(), Incident.id.desc()).limit(LATEST_INCIDENTS)
    return {
        "open_incidents": session.scalar(select(func.count()).select_from(Incident).where(
            Incident.status.in_(("open", "investigating")))) or 0,
        "data_now": data_now,
        "alerts_last_24h": last_24h,
        "alerts_total": session.scalar(select(func.count()).select_from(Alert)) or 0,
        "phishing_scans": session.scalar(select(func.count()).select_from(ScanResult)) or 0,
        "alerts_by_type": [{"source": s, "alert_type": t, "count": n} for s, t, n in by_type],
        "latest_incidents": list_briefs(session, latest),
        "models": [model_status(session, SLOT_URL), model_status(session, SLOT_NETWORK)],
    }
