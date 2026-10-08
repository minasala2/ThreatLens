"""Request and response shapes of the Model Registry API."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class RegisterIn(BaseModel):
    run_id: int
    name: str | None = Field(default=None, max_length=255)


class RegisterStartedOut(BaseModel):
    job_id: int
    run_id: int


class EligibleRunOut(BaseModel):
    run_id: int
    experiment_id: int
    experiment_name: str
    task: str
    algorithm: str
    algorithm_label: str
    variant: str
    slot: str
    test_macro_f1: float | None
    size_bytes: int | None
    finished_at: datetime | None


class ModelOut(BaseModel):
    id: int
    name: str
    task: str
    slot: str
    run_id: int | None
    algorithm: str | None
    algorithm_label: str | None
    variant: str | None
    feature_set_id: int | None
    n_features: int
    test_macro_f1: float | None
    validation_macro_f1: float | None
    threshold: float | None
    threshold_phase4: float | None
    threshold_source: str | None
    size_bytes: int
    is_active: bool
    activated_at: datetime | None
    created_at: datetime
    metrics_summary: dict[str, Any]


class ModelDetailOut(ModelOut):
    feature_names: list[str]
    classes: list[str]
    card: str


class ActivatedOut(BaseModel):
    model: ModelOut
    smoke_rows_checked: int


class CurvePoint(BaseModel):
    threshold: float
    precision: float
    recall: float
    fpr: float
    f1: float


class ThresholdCurveOut(BaseModel):
    model_id: int
    split: str
    rows: int
    positives: int
    negatives: int
    phase4_threshold: float
    current_threshold: float | None
    points: list[CurvePoint]


class ThresholdIn(BaseModel):
    threshold: float


class ThresholdSavedOut(BaseModel):
    model: ModelOut
    point: CurvePoint


class PredictIn(BaseModel):
    columns: list[str]
    rows: list[list[Any]]


class PredictionRow(BaseModel):
    row: int
    label: str | None
    score: float | None
    probabilities: dict[str, float] | None
    skipped: str | None


class PredictOut(BaseModel):
    model_id: int
    model_name: str
    slot: str
    classes: list[str]
    threshold: float | None
    scored: int
    skipped: int
    results: list[PredictionRow]
