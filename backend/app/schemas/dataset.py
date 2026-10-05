"""API shapes for the Dataset Hub. The TypeScript mirror is frontend/src/api/types.ts."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.common import UtcDatetime

DatasetType = Literal["network_flow", "phishing_url", "phishing_text", "unknown"]


class DatasetVersionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    dataset_id: int
    tag: str
    parent_version_id: int | None
    recipe: dict[str, Any] | None = None
    split_strategy: str | None
    seed: int | None
    row_counts: dict[str, int]
    columns: list[str]
    size_bytes: int
    report: dict[str, Any] | None
    created_at: UtcDatetime
    # The file paths and the (large) profile are left out on purpose: the profile has its own
    # endpoint, and the browser has no use for server file paths.


class DatasetSummary(BaseModel):
    """One row of the Datasets table."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    type: str
    preset: str | None
    label_column: str | None
    source: str
    status: str
    confirmed: bool
    error: str | None
    job_id: int | None
    rows: int | None = None
    size_bytes: int | None = None
    version_count: int = 0
    created_at: UtcDatetime
    updated_at: UtcDatetime


class DatasetOut(DatasetSummary):
    """Full dataset detail (provenance, detection, versions)."""

    provenance: dict[str, Any]
    detection: dict[str, Any]
    columns: list[str] = Field(default_factory=list)
    versions: list[DatasetVersionOut] = Field(default_factory=list)


class DatasetPatch(BaseModel):
    """Fields the user may change. Anything else in the request is rejected."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=255)
    type: DatasetType | None = None
    label_column: str | None = None
    preset: str | None = None
    confirmed: bool | None = None


class RegisterPathIn(BaseModel):
    path: str = Field(min_length=1)
    name: str | None = Field(default=None, max_length=255)


class ImportIn(BaseModel):
    limit: int | None = Field(default=None, ge=1, le=1_000_000)
    name: str | None = Field(default=None, max_length=255)


class BuildPhishingIn(BaseModel):
    phishing_dataset_ids: list[int] = Field(min_length=1)
    benign_dataset_id: int
    ratio: float = Field(default=1.0, gt=0, le=10)
    seed: int = 42
    name: str | None = Field(default=None, max_length=255)


class StartedOut(BaseModel):
    """Answer of every 'start something' endpoint: the new dataset and the job doing the work."""

    dataset_id: int
    job_id: int


class PreviewOut(BaseModel):
    columns: list[str]
    rows: list[list[Any]]
    offset: int
    total_rows: int


class PresetOut(BaseModel):
    id: str
    name: str
    type: str
    label_column: str
    notes: str


class SourceOut(BaseModel):
    id: str
    name: str
    label: str
    key: str
    key_configured: bool
    description: str
    licence: str
    default_limit: int | None
    max_limit: int | None


class UploadInitIn(BaseModel):
    filename: str = Field(min_length=1, max_length=500)
    size_bytes: int = Field(gt=0)


class UploadInitOut(BaseModel):
    upload_id: str
    filename: str
    size_bytes: int
    chunk_bytes: int
    total_chunks: int


class UploadChunkOut(BaseModel):
    received: int
    total_chunks: int


class UploadCompleteIn(BaseModel):
    name: str | None = Field(default=None, max_length=255)
