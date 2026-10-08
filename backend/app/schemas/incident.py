"""Alerts page, Incidents page and Dashboard schemas (Phase 8)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.common import UtcDatetime
from app.schemas.scan import AlertOut

AlertStatus = Literal["new", "acknowledged", "resolved", "false_positive"]
IncidentStatus = Literal["open", "investigating", "resolved", "false_positive"]


class AlertPage(BaseModel):
    total: int
    page: int
    size: int
    items: list[AlertOut]


class AlertStatusIn(BaseModel):
    status: AlertStatus


class IncidentBrief(BaseModel):
    """An incident as a row in a list (and on the Alerts drawer / Dashboard)."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    rule: str
    incident_type: str
    title: str
    host_ip: str | None
    severity: str
    combined_score: float
    status: str
    first_seen: datetime | None  # event clock (dataset time), no time zone
    last_seen: datetime | None
    created_at: UtcDatetime
    updated_at: UtcDatetime
    alert_count: int = 0


class AlertDetail(AlertOut):
    incidents: list[IncidentBrief] = []


class ScorePart(BaseModel):
    alert_id: int
    alert_type: str
    source: str
    raw: float
    used: float
    note: str | None


class IncidentAlertOut(AlertOut):
    role: str  # "phishing" | "network"


class IncidentDetail(IncidentBrief):
    score_parts: list[ScorePart]
    notes: list[dict[str, Any]]
    alerts: list[IncidentAlertOut]  # in event-time order
    window_minutes: int
    rule_only_cap: float


class IncidentPage(BaseModel):
    total: int
    page: int
    size: int
    items: list[IncidentBrief]


class IncidentStatusIn(BaseModel):
    status: IncidentStatus


class NoteIn(BaseModel):
    text: str = Field(min_length=1, max_length=2000)


class RebuildOut(BaseModel):
    alerts_processed: int
    incidents: int
    created: int
    removed: int


class ModelStatus(BaseModel):
    slot: str
    model_id: int | None
    name: str | None
    test_macro_f1: float | None


class TypeCount(BaseModel):
    source: str
    alert_type: str
    count: int


class DashboardSummary(BaseModel):
    open_incidents: int  # open + investigating
    data_now: datetime | None  # latest alert event time = "now" on the dataset's clock
    alerts_last_24h: int  # alerts active in the 24 h of DATA time before data_now
    alerts_total: int
    phishing_scans: int
    alerts_by_type: list[TypeCount]
    latest_incidents: list[IncidentBrief]
    models: list[ModelStatus]
