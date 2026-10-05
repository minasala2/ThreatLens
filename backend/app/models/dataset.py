"""Dataset metadata and versions (BUILD_PLAN Appendix A).

Only *metadata* lives in SQLite. The rows themselves are stored as parquet files under
`backend/data/datasets/<dataset_id>/`, one file per version (`v0-raw.parquet`, later
`v1-clean/...`). The original file the user registered is never moved or changed.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Boolean, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base, utcnow

# Allowed values for Dataset.type. "unknown" means detection was unsure and the user must pick.
DATASET_TYPES = ("network_flow", "phishing_url", "phishing_text", "unknown")

# Allowed values for Dataset.status, in the order a dataset normally goes through them.
DS_QUEUED, DS_INGESTING, DS_PROFILING, DS_CLEANING, DS_READY, DS_FAILED, DS_CANCELLED = (
    "queued",
    "ingesting",
    "profiling",
    "cleaning",
    "ready",
    "failed",
    "cancelled",
)
DS_BUSY_STATUSES = {DS_QUEUED, DS_INGESTING, DS_PROFILING, DS_CLEANING}

# Tag of the untouched copy made by the Dataset Hub. Cleaned versions are "v1-clean", "v2-clean", ...
RAW_TAG = "v0-raw"


class Dataset(Base):
    __tablename__ = "datasets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255), index=True)
    type: Mapped[str] = mapped_column(String(30), default="unknown", index=True)
    preset: Mapped[str | None] = mapped_column(String(50), nullable=True)
    label_column: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # Where the data came from: "upload", "local_path", "openphish", "tranco", "built", ...
    source: Mapped[str] = mapped_column(String(50), default="upload", index=True)
    status: Mapped[str] = mapped_column(String(20), default=DS_QUEUED, index=True)
    # False until the user has confirmed the detected type / preset / label column in the GUI.
    confirmed: Mapped[bool] = mapped_column(Boolean, default=False)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    # The most recent job that worked on this dataset, so the GUI can show its progress.
    job_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # What the automatic detector guessed, and why (shown in the confirmation panel).
    detection: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    provenance: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)

    versions: Mapped[list[DatasetVersion]] = relationship(
        back_populates="dataset",
        cascade="all, delete-orphan",
        order_by="DatasetVersion.id",
    )

    @property
    def raw_version(self) -> DatasetVersion | None:
        """The v0-raw version. Profile, preview and row counts always describe the raw data,
        even after the Cleaning Studio has added newer (cleaned) versions."""
        raws = [v for v in self.versions if v.tag == RAW_TAG]
        return raws[-1] if raws else None


class DatasetVersion(Base):
    __tablename__ = "dataset_versions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    dataset_id: Mapped[int] = mapped_column(ForeignKey("datasets.id", ondelete="CASCADE"), index=True)
    tag: Mapped[str] = mapped_column(String(50), index=True)  # "v0-raw", "v1-clean", ...
    parent_version_id: Mapped[int | None] = mapped_column(
        ForeignKey("dataset_versions.id"), nullable=True
    )
    # The next four are filled in by the Cleaning Studio (Phase 2); v0-raw leaves them empty.
    recipe: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    split_strategy: Mapped[str | None] = mapped_column(String(50), nullable=True)
    seed: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # {"raw": ".../v0-raw.parquet"} now; {"train": ..., "val": ..., "test": ...} after cleaning.
    paths: Mapped[dict[str, str]] = mapped_column(JSON, default=dict)
    # Notes from the job that created this version (encoding used, files read, warnings).
    report: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    row_counts: Mapped[dict[str, int]] = mapped_column(JSON, default=dict)
    columns: Mapped[list[str]] = mapped_column(JSON, default=list)
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    profile: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)

    dataset: Mapped[Dataset] = relationship(back_populates="versions")
