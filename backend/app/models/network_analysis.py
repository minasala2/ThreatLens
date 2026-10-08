"""NetworkAnalysis (Phase 7): one run of the Network Analyzer over a flow file.

Only the SUMMARY lives in SQLite (counts, metrics, rule summary, chart data). The per-flow
results (one row per flow: who, when, predicted class, confidence, rule hits) go to
`data/analyses/<id>/flows.parquet`: the CIC test split alone is 658,513 rows, which would make
the database slow and huge, and the GUI only ever needs one page of them at a time.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Boolean, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base, utcnow

ANALYSIS_SOURCES = ("upload", "test_split", "scenario")


class NetworkAnalysis(Base):
    __tablename__ = "network_analyses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source: Mapped[str] = mapped_column(String(20))  # one of ANALYSIS_SOURCES
    source_name: Mapped[str] = mapped_column(String(300))  # file name or "dataset #2 v1-clean test split"
    status: Mapped[str] = mapped_column(String(20), default="queued")  # queued | running | done | failed
    job_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    model_id: Mapped[int | None] = mapped_column(Integer, nullable=True)  # no FK: history outlives models
    model_name: Mapped[str] = mapped_column(String(255), default="")
    create_alerts: Mapped[bool] = mapped_column(Boolean, default=False)
    rows_total: Mapped[int] = mapped_column(Integer, default=0)
    rows_scored: Mapped[int] = mapped_column(Integer, default=0)
    rows_not_scored: Mapped[int] = mapped_column(Integer, default=0)  # Infinity/NaN rows
    rows_flagged: Mapped[int] = mapped_column(Integer, default=0)  # non-Benign OR a rule hit
    # Evaluation (only when the input has labels): per-class P/R/F1, macro-F1, confusion matrix.
    metrics: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    rule_summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    # Chart data: class counts, timeline, top sources, alerts created/extended.
    summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    results_path: Mapped[str | None] = mapped_column(String(500), nullable=True)
    error: Mapped[str | None] = mapped_column(String(2000), nullable=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow, index=True)
