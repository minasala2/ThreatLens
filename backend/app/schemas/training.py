"""Request/response shapes of the Training Studio (mirrored in frontend/src/api/types.ts)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

AlgorithmId = Literal["logreg", "random_forest", "xgboost", "isolation_forest"]


class ExperimentIn(BaseModel):
    feature_set_id: int
    algorithms: list[AlgorithmId] = Field(min_length=1)
    imbalance: Literal["class_weights", "none"] = "class_weights"
    # Network only: keep at most this many Benign rows in the FIT part (None = no cap).
    benign_cap: int | None = Field(300_000, ge=1_000)
    seed: int = Field(42, ge=0, le=2**31 - 1)
    # URL only: also train every algorithm without subdomain_count.
    ablation: bool = True
    # Isolation Forest only: alarm above this percentile of the validation Benign scores.
    anomaly_percentile: float = Field(99.0, ge=90.0, le=99.99)
    name: str | None = Field(None, max_length=200)

    @field_validator("algorithms")
    @classmethod
    def _unique(cls, value: list[str]) -> list[str]:
        if len(set(value)) != len(value):
            raise ValueError("each algorithm can be chosen once")
        return value


class ExperimentStartedOut(BaseModel):
    experiment_id: int
    job_id: int


class RunSummaryOut(BaseModel):
    id: int
    experiment_id: int
    algorithm: str
    algorithm_label: str
    kind: str  # "classifier" or "anomaly"
    variant: str
    n_features: int
    status: str
    progress: int
    macro_f1: float | None
    threshold: float | None
    error: str | None
    created_at: datetime
    finished_at: datetime | None


class RunOut(RunSummaryOut):
    task: str
    experiment_name: str
    feature_set_id: int
    classes: list[str]
    feature_names: list[str]
    params: dict[str, Any]
    metrics: dict[str, Any]
    durations: dict[str, Any]
    artifacts_path: str | None
    job_id: int | None
    settings: dict[str, Any]


class AblationRowOut(BaseModel):
    algorithm: str
    algorithm_label: str
    with_feature: float | None
    without_feature: float | None
    drop: float | None  # macro-F1 with - without (positive = the feature helps)


class ExperimentSummaryOut(BaseModel):
    id: int
    name: str
    task: str
    feature_set_id: int
    feature_set_tag: str
    dataset_name: str
    settings: dict[str, Any]
    job_id: int | None
    job_status: str | None
    created_at: datetime
    runs: list[RunSummaryOut]


class ExperimentOut(ExperimentSummaryOut):
    report: dict[str, Any]
    ablation: list[AblationRowOut]


class AlgorithmOut(BaseModel):
    id: str
    label: str
    description: str
    scaled: bool
    params: dict[str, Any]
    kind: str
    tasks: list[str]


class TrainableFeatureSetOut(BaseModel):
    id: int
    tag: str
    task: str
    dataset_id: int
    dataset_name: str
    version_tag: str
    n_features: int
    classes: list[str]
    has_extra_test: bool
    ablation_available: bool


class TrainingOptionsOut(BaseModel):
    algorithms: list[AlgorithmOut]
    feature_sets: list[TrainableFeatureSetOut]
    defaults: dict[str, Any]
