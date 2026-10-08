"""Experiment and Run (BUILD_PLAN Appendix A): one training session and the models it produced.

An Experiment is "train these algorithms on this feature set with these settings". Each
algorithm (and, for URLs, each ablation variant) becomes one Run. One background job trains the
runs one after another, so two big models never compete for the laptop's memory.

The trained model of a run lives in `backend/data/models/runs/<run id>/` (git-ignored):
`model.joblib` (the whole sklearn Pipeline) and `metadata.json` (features, classes, threshold,
seed, metrics). Phase 5 registers a run from those two files without retraining.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base, utcnow

# Run statuses mirror job statuses so the GUI can reuse the same badge.
RUN_QUEUED, RUN_RUNNING, RUN_SUCCEEDED, RUN_FAILED, RUN_CANCELLED = (
    "queued", "running", "succeeded", "failed", "cancelled",
)

# Ablation variants. "all" = every feature of the feature set.
VARIANT_ALL = "all"
VARIANT_NO_SUBDOMAIN = "without_subdomain_count"


class Experiment(Base):
    __tablename__ = "experiments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255))
    # Deleting a dataset deletes its versions -> feature sets -> experiments -> runs (database cascade).
    feature_set_id: Mapped[int] = mapped_column(ForeignKey("feature_sets.id", ondelete="CASCADE"), index=True)
    task: Mapped[str] = mapped_column(String(30), index=True)
    # What the user chose in the form: algorithms, imbalance, benign cap, seed, ablation.
    settings: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    # Filled by the job: rows per class in fit / validation / test, cap details, leakage checks.
    report: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    job_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class Run(Base):
    __tablename__ = "runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    experiment_id: Mapped[int] = mapped_column(ForeignKey("experiments.id", ondelete="CASCADE"), index=True)
    algorithm: Mapped[str] = mapped_column(String(30))  # "logreg", "random_forest", "xgboost"
    variant: Mapped[str] = mapped_column(String(40), default=VARIANT_ALL)
    # The exact model inputs of THIS run, in order (an ablation run has one feature fewer).
    feature_names: Mapped[list[str]] = mapped_column(JSON, default=list)
    params: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)  # hyperparameters actually used
    status: Mapped[str] = mapped_column(String(20), default=RUN_QUEUED, index=True)
    progress: Mapped[int] = mapped_column(Integer, default=0)
    # Test metrics (computed once), validation summary, feature importance, timings, size.
    metrics: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    threshold: Mapped[float | None] = mapped_column(Float, nullable=True)  # binary tasks only
    durations: Mapped[dict[str, float]] = mapped_column(JSON, default=dict)
    artifacts_path: Mapped[str | None] = mapped_column(String(500), nullable=True)
    job_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(nullable=True)
