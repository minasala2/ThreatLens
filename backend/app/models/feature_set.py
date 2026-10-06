"""FeatureSet (BUILD_PLAN Appendix A): the exact, ordered model inputs for one cleaned version.

Phases 4 (training), 7 (network analyzer) and 8 (dashboard) read `feature_names` from here, so
every phase uses exactly the same columns in exactly the same order. A feature set is never
edited: building again creates a new tag (fs1, fs2, ...).

Network feature sets only store the column list (the values stay in the cleaned version's
train/test files). URL feature sets also store computed feature files (`paths`).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Boolean, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base, utcnow

FEATURE_TASKS = ("network", "phishing_url", "phishing_text")

# Dataset type -> feature task.
TASK_FOR_DATASET_TYPE = {"network_flow": "network", "phishing_url": "phishing_url"}


class FeatureSet(Base):
    __tablename__ = "feature_sets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # Deleting a dataset deletes its versions, and the database then deletes their feature sets.
    dataset_version_id: Mapped[int] = mapped_column(
        ForeignKey("dataset_versions.id", ondelete="CASCADE"), index=True
    )
    tag: Mapped[str] = mapped_column(String(20))  # "fs1", "fs2", ... per dataset version
    task: Mapped[str] = mapped_column(String(30), index=True)
    # The model inputs, in order. Inference must refuse input that does not have exactly these.
    feature_names: Mapped[list[str]] = mapped_column(JSON, default=list)
    # How the set was made: options, fitted values (e.g. the TLD risk table), extractor version.
    config: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    # What the GUI shows: excluded features with reasons, per-class stats, checks, warnings.
    report: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    # Computed feature files {"train": ..., "test": ..., "extra_test": ...}; empty for network.
    paths: Mapped[dict[str, str]] = mapped_column(JSON, default=dict)
    live_compatible: Mapped[bool] = mapped_column(Boolean, default=False)
    job_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
