"""Request and response shapes of the Phishing Scanner and the (read-only) alert list."""

from __future__ import annotations

import ipaddress
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.schemas.common import UtcDatetime


class ScanUrlIn(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    # The machine that clicked or received the link (Phase 8 correlates on it). Optional.
    host_ip: str | None = None
    # When it happened. Naive local time, stored as typed (no time-zone conversion). Default: now.
    event_time: datetime | None = None

    @field_validator("host_ip")
    @classmethod
    def _valid_ip(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        try:
            return str(ipaddress.ip_address(value.strip()))
        except ValueError:
            raise ValueError(f"'{value.strip()}' is not an IPv4 or IPv6 address (example: 192.168.10.8)") from None


class ReasonOut(BaseModel):
    feature: str
    value: float
    contribution: float
    direction: str  # "phishing" | "legitimate"
    strength: str  # "strong" | "moderate" | "slight"
    sentence: str


class ScanOut(BaseModel):
    id: int
    kind: str
    url: str
    hostname: str
    probability: float
    verdict: str  # the model alone
    final_verdict: str  # after OpenPhish and the well-known-domain allowlist (6b)
    final_basis: str  # model | intel | allowlist | org (organisation trusted list)
    reputation: dict[str, Any] | None
    threshold: float
    safe_cutoff: float
    reasons: list[ReasonOut]
    explanation_note: str | None
    notes: list[str]
    intel: dict[str, dict[str, Any]]
    disagreement: str | None
    model_id: int | None
    model_name: str
    latency_ms: float
    host_ip: str | None
    event_time: datetime  # naive on purpose: the event's own clock, shown exactly as stored
    alert_id: int | None
    alert_hits: int | None  # clicks counted on that alert (6b dedup)
    created_at: UtcDatetime


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    source: str
    alert_type: str
    severity: str
    score: float
    title: str
    explanation: list[str]
    host_ip: str | None
    src_ip: str | None
    dst_ip: str | None
    event_time: datetime
    evidence: dict[str, Any]
    scan_id: int | None
    model_id: int | None
    status: str
    hit_count: int
    first_seen: datetime | None
    last_seen: datetime | None
    incident_id: int | None  # unused since Phase 8; see incident_ids
    created_at: UtcDatetime
    incident_ids: list[int] = []  # Phase 8: filled by the alerts router (incident_alerts table)


class ResetIn(BaseModel):
    confirm: str  # must be exactly "DELETE"


class ResetOut(BaseModel):
    scans_deleted: int
    alerts_deleted: int
    analyses_deleted: int = 0
