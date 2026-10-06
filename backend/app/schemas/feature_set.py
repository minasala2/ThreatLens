"""API shapes for the Features page. The TypeScript mirror is frontend/src/api/types.ts."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel


class FeatureSourceOut(BaseModel):
    """A cleaned version a feature set can be built from."""

    version_id: int
    version_tag: str
    dataset_id: int
    dataset_name: str
    dataset_type: str
    task: str
    row_counts: dict[str, int]
    created_at: datetime
    feature_sets: int


class FeatureSetIn(BaseModel):
    version_id: int
    # phishing_url only: another phishing-URL dataset used as an extra test set (e.g. OpenPhish).
    extra_test_dataset_id: int | None = None


class FeatureSetStartedOut(BaseModel):
    version_id: int
    job_id: int


class FeatureSetSummaryOut(BaseModel):
    id: int
    tag: str
    task: str
    dataset_version_id: int
    version_tag: str
    dataset_id: int
    dataset_name: str
    n_features: int
    live_compatible: bool
    job_id: int | None
    created_at: datetime


class FeatureSetOut(FeatureSetSummaryOut):
    feature_names: list[str]
    config: dict[str, Any]
    report: dict[str, Any]
    paths: dict[str, str]
