"""Request and response shapes of the Network Analyzer (Phase 7)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from app.schemas.common import UtcDatetime


class AnalysisIn(BaseModel):
    source: Literal["upload", "test_split", "scenario"]
    upload_id: str | None = None  # source "upload": a finished chunked upload
    # None = the default for the source: OFF for the test split (an evaluation must not flood
    # the alert table), ON for the scenario and for uploaded files.
    create_alerts: bool | None = None


class AnalysisStarted(BaseModel):
    analysis_id: int
    job_id: int


class AnalysisSummaryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    source: str
    source_name: str
    status: str
    job_id: int | None
    model_id: int | None
    model_name: str
    create_alerts: bool
    rows_total: int
    rows_scored: int
    rows_not_scored: int
    rows_flagged: int
    error: str | None
    created_at: UtcDatetime


class AnalysisOut(AnalysisSummaryOut):
    metrics: dict[str, Any] | None
    rule_summary: dict[str, Any]
    summary: dict[str, Any]


class FlowOut(BaseModel):
    row: int
    time: datetime  # naive: the dataset's own clock
    src: str
    sport: int
    dst: str
    dport: int
    proto: int
    duration: float | None
    pred: str | None
    conf: float | None
    rule_hits: str
    orig_label: str | None
    flagged: bool


class FlowPage(BaseModel):
    total: int
    page: int
    size: int
    rows: list[FlowOut]


class ScenarioStarted(BaseModel):
    job_id: int
