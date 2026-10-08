"""Incident (BUILD_PLAN Appendix A): alerts that together tell one story about one host.

An alert can belong to more than one incident (a later rule such as R4 could reuse a scan
alert), so the link lives in its own table `incident_alerts` instead of `alerts.incident_id`.
That old column (added in Phase 6) stays unused.

`corr_key` makes correlation idempotent: the same evidence always produces the same key, and
the database refuses a second incident with that key. Status and notes belong to the analyst;
correlation recomputes scores and times but never touches them.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Float, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base, utcnow

INCIDENT_STATUSES = ("open", "investigating", "resolved", "false_positive")
# Hackathon: only R1. The `rule` column is kept so R4 (scan_then_attack) can be added later.
RULE_R1 = "R1"
TYPE_POSSIBLE_COMPROMISE = "possible_compromise"


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    rule: Mapped[str] = mapped_column(String(10), index=True)  # "R1"
    incident_type: Mapped[str] = mapped_column(String(40), index=True)  # "possible_compromise"
    corr_key: Mapped[str] = mapped_column(String(120), unique=True)  # e.g. "R1:192.168.10.8:12"
    host_ip: Mapped[str | None] = mapped_column(String(45), nullable=True, index=True)
    title: Mapped[str] = mapped_column(String(300), default="")
    severity: Mapped[str] = mapped_column(String(10), index=True, default="high")
    combined_score: Mapped[float] = mapped_column(Float, default=0.0)
    # [{alert_id, alert_type, raw, used, note}]: how combined_score was computed, for the GUI.
    score_parts: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    # Event clock (the dataset's naive time), like alerts.first_seen / last_seen.
    first_seen: Mapped[datetime | None] = mapped_column(nullable=True, index=True)
    last_seen: Mapped[datetime | None] = mapped_column(nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="open", index=True)
    # [{at (UTC ISO text), text, auto}]: analyst notes and automatic history lines.
    notes: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(default=utcnow, index=True)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)


class IncidentAlert(Base):
    """One alert inside one incident. Deleting either side deletes the link (CASCADE)."""

    __tablename__ = "incident_alerts"

    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True)
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True, index=True)
    role: Mapped[str] = mapped_column(String(20))  # "phishing" | "network"
    added_at: Mapped[datetime] = mapped_column(default=utcnow)
