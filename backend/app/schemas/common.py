"""Schemas shared by several routers."""

from datetime import datetime, timezone
from typing import Annotated

from pydantic import AfterValidator


def _as_utc(value: datetime) -> datetime:
    # SQLite forgets the time zone when it stores a datetime. We always store UTC, so we
    # re-attach it; the JSON then ends in "+00:00" and the browser converts to local time.
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


UtcDatetime = Annotated[datetime, AfterValidator(_as_utc)]
