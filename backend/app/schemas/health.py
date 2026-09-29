from pydantic import BaseModel

from app.schemas.common import UtcDatetime


class HealthOut(BaseModel):
    """Reply of GET /api/health: tells the GUI the backend and database are alive."""

    status: str  # "ok" or "degraded"
    version: str
    db: str  # "ok" or "error: ..."
    time: UtcDatetime
