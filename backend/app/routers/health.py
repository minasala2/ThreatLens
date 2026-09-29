from fastapi import APIRouter

from app.config import get_settings
from app.db import check_db, utcnow
from app.schemas.health import HealthOut

router = APIRouter(tags=["system"])


@router.get("/health", response_model=HealthOut)
def health() -> HealthOut:
    """The GUI calls this every 10 s. Any reply at all means 'backend is alive'."""
    db_status = check_db()
    return HealthOut(
        status="ok" if db_status == "ok" else "degraded",
        version=get_settings().version,
        db=db_status,
        time=utcnow(),
    )
