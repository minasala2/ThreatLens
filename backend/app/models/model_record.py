"""ModelRecord (BUILD_PLAN Appendix A): a trained run promoted into the registry.

Registering COPIES the run's bundle into `backend/data/models/registry/run-<run id>/` and adds
the files inference needs (smoke rows, the URL tld_risk tables, the validation curve, a model
card). The copy is what Phases 6-8 load, so the registered model cannot change if run folders do.

Activation slots: one active model per slot. The partial unique index below makes "two active
models in one slot" impossible in the database itself, not only in our Python code.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Boolean, ForeignKey, Index, Integer, String, text
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base, utcnow

SLOT_NETWORK = "network_supervised"
SLOT_ANOMALY = "network_anomaly"
SLOT_URL = "phishing_url"
SLOTS = (SLOT_NETWORK, SLOT_ANOMALY, SLOT_URL)


class ModelRecord(Base):
    __tablename__ = "models"
    __table_args__ = (
        Index("uq_models_one_active_per_slot", "slot", unique=True, sqlite_where=text("is_active = 1")),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255))
    task: Mapped[str] = mapped_column(String(30), index=True)  # "network" | "phishing_url"
    slot: Mapped[str] = mapped_column(String(40), index=True)
    # SET NULL: deleting the dataset deletes its runs, but the registry keeps its own bundle copy.
    run_id: Mapped[int | None] = mapped_column(ForeignKey("runs.id", ondelete="SET NULL"), nullable=True, unique=True)
    bundle_path: Mapped[str] = mapped_column(String(500))
    # "metadata" is a reserved attribute name on SQLAlchemy models, so the attribute is `meta`.
    meta: Mapped[dict[str, Any]] = mapped_column("metadata", JSON, default=dict)
    metrics_summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    is_active: Mapped[bool] = mapped_column(Boolean, default=False)
    activated_at: Mapped[datetime | None] = mapped_column(nullable=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
