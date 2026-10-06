"""Features page endpoints: list buildable versions, start a feature-set job, read feature sets."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_session
from app.jobs import runner
from app.models.dataset import RAW_TAG, Dataset, DatasetVersion
from app.models.feature_set import TASK_FOR_DATASET_TYPE, FeatureSet
from app.models.job import QUEUED, RUNNING, Job
from app.schemas.feature_set import (
    FeatureSetIn,
    FeatureSetOut,
    FeatureSetStartedOut,
    FeatureSetSummaryOut,
    FeatureSourceOut,
)

router = APIRouter(prefix="/feature-sets", tags=["features"])
JOB_TYPE = "build_feature_set"


def _summary(fs: FeatureSet, version: DatasetVersion, ds: Dataset) -> dict[str, Any]:
    return {"id": fs.id, "tag": fs.tag, "task": fs.task, "dataset_version_id": version.id,
            "version_tag": version.tag, "dataset_id": ds.id, "dataset_name": ds.name,
            "n_features": len(fs.feature_names), "live_compatible": fs.live_compatible,
            "job_id": fs.job_id, "created_at": fs.created_at}


@router.get("/sources", response_model=list[FeatureSourceOut])
def list_sources(session: Session = Depends(get_session)) -> list[dict[str, Any]]:
    """Cleaned versions of network-flow and phishing-URL datasets, newest first."""
    rows = session.execute(
        select(DatasetVersion, Dataset).join(Dataset, Dataset.id == DatasetVersion.dataset_id)
        .where(DatasetVersion.tag != RAW_TAG).order_by(DatasetVersion.id.desc())
    ).all()
    counts: dict[int, int] = {}
    for (vid,) in session.execute(select(FeatureSet.dataset_version_id)).all():
        counts[vid] = counts.get(vid, 0) + 1
    return [
        {"version_id": v.id, "version_tag": v.tag, "dataset_id": d.id, "dataset_name": d.name,
         "dataset_type": d.type, "task": TASK_FOR_DATASET_TYPE[d.type], "row_counts": v.row_counts,
         "created_at": v.created_at, "feature_sets": counts.get(v.id, 0)}
        for v, d in rows if d.type in TASK_FOR_DATASET_TYPE
    ]


@router.post("", response_model=FeatureSetStartedOut, status_code=201)
def start_feature_set(body: FeatureSetIn, session: Session = Depends(get_session)) -> FeatureSetStartedOut:
    version = session.get(DatasetVersion, body.version_id)
    if version is None:
        raise HTTPException(status_code=404, detail=f"Dataset version {body.version_id} not found.")
    if version.tag == RAW_TAG:
        raise HTTPException(status_code=400, detail="Features are built from a cleaned version. Run the Cleaning Studio first.")
    ds = session.get(Dataset, version.dataset_id)
    assert ds is not None
    task = TASK_FOR_DATASET_TYPE.get(ds.type)
    if task is None:
        raise HTTPException(status_code=400, detail=f"Feature sets for {ds.type} datasets are not available yet.")
    if body.extra_test_dataset_id is not None:
        if task != "phishing_url":
            raise HTTPException(status_code=400, detail="An extra test set is only used for phishing-URL feature sets.")
        extra = session.get(Dataset, body.extra_test_dataset_id)
        if extra is None or extra.type != "phishing_url":
            raise HTTPException(status_code=400, detail="The extra test set must be a phishing-URL dataset.")
        if extra.id == ds.id:
            raise HTTPException(status_code=400, detail="The extra test set must be a different dataset.")
    active = session.scalars(select(Job).where(Job.type == JOB_TYPE, Job.status.in_([QUEUED, RUNNING]))).all()
    if any(int(j.params.get("version_id", -1)) == version.id for j in active):
        raise HTTPException(status_code=409, detail="A feature set is already being built for this version.")
    params: dict[str, Any] = {"version_id": version.id}
    if body.extra_test_dataset_id is not None:
        params["extra_test_dataset_id"] = body.extra_test_dataset_id
    job = runner.submit(JOB_TYPE, params)
    return FeatureSetStartedOut(version_id=version.id, job_id=job.id)


@router.get("", response_model=list[FeatureSetSummaryOut])
def list_feature_sets(version_id: int | None = Query(None), session: Session = Depends(get_session)) -> list[dict[str, Any]]:
    query = (select(FeatureSet, DatasetVersion, Dataset)
             .join(DatasetVersion, DatasetVersion.id == FeatureSet.dataset_version_id)
             .join(Dataset, Dataset.id == DatasetVersion.dataset_id).order_by(FeatureSet.id.desc()))
    if version_id is not None:
        query = query.where(FeatureSet.dataset_version_id == version_id)
    return [_summary(fs, v, d) for fs, v, d in session.execute(query).all()]


@router.get("/{feature_set_id}", response_model=FeatureSetOut)
def get_feature_set(feature_set_id: int, session: Session = Depends(get_session)) -> dict[str, Any]:
    fs = session.get(FeatureSet, feature_set_id)
    if fs is None:
        raise HTTPException(status_code=404, detail=f"Feature set {feature_set_id} not found.")
    version = session.get(DatasetVersion, fs.dataset_version_id)
    assert version is not None
    ds = session.get(Dataset, version.dataset_id)
    assert ds is not None
    return {**_summary(fs, version, ds), "feature_names": fs.feature_names, "config": fs.config,
            "report": fs.report, "paths": fs.paths}
