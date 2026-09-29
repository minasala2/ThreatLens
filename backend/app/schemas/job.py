from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.common import UtcDatetime


class JobSummary(BaseModel):
    """A job without its (possibly long) log text; used in job lists."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    type: str
    status: str
    progress: int
    message: str
    params: dict[str, Any]
    result: dict[str, Any] | None
    error: str | None
    created_at: UtcDatetime
    started_at: UtcDatetime | None
    finished_at: UtcDatetime | None


class JobOut(JobSummary):
    """A single job including its log lines."""

    logs: str


class DemoJobIn(BaseModel):
    """Options for the demo job. The GUI uses the default of 20 seconds; tests use less."""

    seconds: int = Field(default=20, ge=1, le=120)
