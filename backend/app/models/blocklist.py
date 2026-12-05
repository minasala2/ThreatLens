"""Blocked websites and email addresses (supervisor request, 2026-12-05).

A person adds an entry with one click (never the model on its own). Websites are enforced by the
Windows hosts file (services/blocklist.py); email addresses are checked when an email is pasted.
"""

from datetime import datetime

from sqlalchemy import Boolean, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base, utcnow

BLOCK_KINDS = ("site", "email")


class BlockedItem(Base):
    __tablename__ = "blocked_items"
    __table_args__ = (UniqueConstraint("kind", "value", name="uq_blocked_kind_value"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(10), index=True)  # "site" | "email"
    value: Mapped[str] = mapped_column(String(320), index=True)  # example.com | someone@example.com
    reason: Mapped[str] = mapped_column(Text, default="")
    added_from: Mapped[str] = mapped_column(String(20), default="manual")  # manual | check | alert
    enforced: Mapped[bool] = mapped_column(Boolean, default=False)  # site written into the hosts file
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    last_attempt_at: Mapped[datetime | None] = mapped_column(nullable=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
