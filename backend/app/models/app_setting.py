"""Key/value application settings stored in the local database (e.g. API keys).

Why the database and not code? Secrets must never be in source code or git. The DB file lives
in the git-ignored `backend/data/` folder. The API never sends a stored key back to the browser.
"""

from datetime import datetime

from sqlalchemy import String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base, utcnow


class AppSetting(Base):
    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(100), primary_key=True)
    value: Mapped[str] = mapped_column(Text)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)
