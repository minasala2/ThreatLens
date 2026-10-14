"""ScanResult and Alert (BUILD_PLAN Appendix A), built in Phase 6 and designed for Phases 7-8.

Two different clocks on purpose:
* `created_at` is when Threatifier stored the row (UTC wall clock, like every other table).
* `event_time` is when the thing HAPPENED (the click, the flow). It is stored exactly as given,
  with no time-zone conversion, so a replayed CIC-IDS2017 event typed as "2017-07-07 15:20"
  lines up with the dataset's own naive timestamps. Phase 8 correlates on event_time only.

Alert is shared by every detector: the phishing scanner (source "phishing") and the network
analyzer (Phase 7: "ids-ml" for the model, "ids-rule" for the rules; "ids-anomaly" is reserved).
Phase 8 treats every source starting with "ids" as a network alert and matches a phishing alert's
`host_ip` against a network alert's `host_ip` (originator role only) inside a time window, hence the
(host_ip, event_time) index. Incident links live in `incident_alerts` (app/models/incident.py).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base, utcnow

ALERT_SOURCES = ("phishing", "ids-ml", "ids-anomaly", "ids-rule")
SEVERITIES = ("low", "medium", "high", "critical")
ALERT_STATUSES = ("new", "acknowledged", "resolved", "false_positive")
VERDICTS = ("Safe", "Suspicious", "Phishing")


class ScanResult(Base):
    __tablename__ = "scan_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(10), default="url")  # "email" comes after the hackathon
    url: Mapped[str] = mapped_column(Text)  # as typed (max 2,048 chars); never fetched
    input_hash: Mapped[str] = mapped_column(String(64), index=True)  # sha256 of the typed text
    hostname: Mapped[str] = mapped_column(String(255), index=True)  # what the model actually scored
    probability: Mapped[float] = mapped_column(Float)  # P(phishing)
    verdict: Mapped[str] = mapped_column(String(12), index=True)  # the MODEL ALONE
    # Phase 6b: what the user is told after OpenPhish and the well-known-domain allowlist.
    final_verdict: Mapped[str | None] = mapped_column(String(40), nullable=True)
    final_basis: Mapped[str | None] = mapped_column(String(10), nullable=True)  # model | intel | allowlist
    reputation: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    threshold_used: Mapped[float] = mapped_column(Float)
    safe_cutoff: Mapped[float] = mapped_column(Float)
    reasons: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    intel: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    model_id: Mapped[int | None] = mapped_column(Integer, nullable=True)  # no FK: history outlives models
    model_name: Mapped[str] = mapped_column(String(255), default="")
    latency_ms: Mapped[float] = mapped_column(Float)
    host_ip: Mapped[str | None] = mapped_column(String(45), nullable=True, index=True)
    event_time: Mapped[datetime] = mapped_column(index=True)
    alert_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow, index=True)


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (Index("ix_alerts_host_time", "host_ip", "event_time"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source: Mapped[str] = mapped_column(String(20), index=True)  # one of ALERT_SOURCES
    # phishing_url | ML class (DoS/DDoS, BruteForce, PortScan) | rule name (port_scan, brute_force)
    alert_type: Mapped[str] = mapped_column(String(40), index=True)
    severity: Mapped[str] = mapped_column(String(10), index=True)
    score: Mapped[float] = mapped_column(Float)  # 0-1
    title: Mapped[str] = mapped_column(String(300))
    explanation: Mapped[list[str]] = mapped_column(JSON, default=list)  # plain-language reasons
    host_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)  # the machine involved
    src_ip: Mapped[str | None] = mapped_column(String(45), nullable=True, index=True)  # network alerts
    dst_ip: Mapped[str | None] = mapped_column(String(45), nullable=True, index=True)
    event_time: Mapped[datetime] = mapped_column(index=True)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    # One alert per scan at most: the unique key makes a duplicate impossible in the database.
    scan_id: Mapped[int | None] = mapped_column(
        ForeignKey("scan_results.id", ondelete="SET NULL"), nullable=True, unique=True
    )
    model_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="new", index=True)
    # Phase 6b dedup: repeat clicks (same source + host_ip + hostname within 1 h) update this
    # alert instead of creating a new one. first/last_seen use the EVENT clock, like event_time.
    hit_count: Mapped[int] = mapped_column(Integer, default=1)
    first_seen: Mapped[datetime | None] = mapped_column(nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(nullable=True)
    # UNUSED since Phase 8: an alert can be in several incidents, so links live in the
    # incident_alerts table. Kept because SQLite cannot drop a column without rebuilding the table.
    incident_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow, index=True)
