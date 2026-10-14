"""Dataset Hub endpoints: list, detail, preview, profile, edit, delete, register, import, build."""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import get_session
from app.jobs import runner
from app.jobs.datasets import dataset_dir
from app.jobs.training import run_dir
from app.models.dataset import DS_BUSY_STATUSES, DS_QUEUED, DS_READY, Dataset, DatasetVersion
from app.models.experiment import Experiment, Run
from app.models.feature_set import FeatureSet
from app.models.job import QUEUED, RUNNING, Job
from app.schemas.dataset import (
    BuildPhishingIn,
    DatasetOut,
    DatasetPatch,
    DatasetSummary,
    ImportIn,
    PresetOut,
    PreviewOut,
    RegisterPathIn,
    SourceOut,
    StartedOut,
)
from app.services.presets import PRESET_IDS, PRESETS
from app.services.profile import read_preview
from app.services.secrets import get_key
from app.services.sources import MISSING_KEY_MESSAGES, SOURCES
from app.services.uploads import delete_upload

router = APIRouter(prefix="/datasets", tags=["datasets"])


# ----- helpers -------------------------------------------------------------------------------------
def _get_or_404(session: Session, dataset_id: int) -> Dataset:
    ds = session.get(Dataset, dataset_id)
    if ds is None:
        raise HTTPException(status_code=404, detail=f"Dataset {dataset_id} not found.")
    return ds


def _raw(ds: Dataset) -> DatasetVersion | None:
    return ds.raw_version


def _summary_fields(ds: Dataset) -> dict[str, Any]:
    latest = _raw(ds)
    return {
        "rows": latest.row_counts.get("raw") if latest else None,
        "size_bytes": latest.size_bytes if latest else None,
        "version_count": len(ds.versions),
    }


def _to_out(ds: Dataset) -> DatasetOut:
    latest = _raw(ds)
    return DatasetOut.model_validate(
        {
            **{c.name: getattr(ds, c.name) for c in Dataset.__table__.columns},
            **_summary_fields(ds),
            "columns": latest.columns if latest else [],
            "versions": list(reversed(ds.versions)),
        }
    )


def _create_and_start(
    session: Session, *, name: str, source: str, provenance: dict[str, Any], job_type: str, params: dict[str, Any]
) -> StartedOut:
    """Create the dataset row first (so the GUI shows it at once), then start its job."""
    ds = Dataset(name=name, source=source, provenance=provenance)
    session.add(ds)
    session.commit()
    job = runner.submit(job_type, {**params, "dataset_id": ds.id})
    ds.job_id = job.id
    session.commit()
    return StartedOut(dataset_id=ds.id, job_id=job.id)


def _start_job(session: Session, ds: Dataset, job_type: str) -> int:
    """Mark the dataset queued *before* submitting, so a fast job cannot be overwritten."""
    ds.status = DS_QUEUED
    session.commit()
    job = runner.submit(job_type, {"dataset_id": ds.id})
    ds.job_id = job.id
    session.commit()
    return job.id


# ----- read ----------------------------------------------------------------------------------------
@router.get("", response_model=list[DatasetSummary])
def list_datasets(session: Session = Depends(get_session)) -> list[DatasetSummary]:
    datasets = session.scalars(select(Dataset).order_by(Dataset.id.desc())).all()
    return [
        DatasetSummary.model_validate(
            {**{c.name: getattr(ds, c.name) for c in Dataset.__table__.columns}, **_summary_fields(ds)}
        )
        for ds in datasets
    ]


@router.get("/presets", response_model=list[PresetOut])
def list_presets() -> list[dict[str, Any]]:
    return list(PRESETS)


@router.get("/sources", response_model=list[SourceOut])
def list_sources() -> list[SourceOut]:
    return [
        SourceOut(**{k: v for k, v in info.items() if k != "public_url"}, key_configured=bool(get_key(sid)))
        for sid, info in SOURCES.items()
    ]


@router.get("/{dataset_id}", response_model=DatasetOut)
def get_dataset(dataset_id: int, session: Session = Depends(get_session)) -> DatasetOut:
    return _to_out(_get_or_404(session, dataset_id))


@router.get("/{dataset_id}/profile")
def get_profile(dataset_id: int, session: Session = Depends(get_session)) -> dict[str, Any]:
    ds = _get_or_404(session, dataset_id)
    latest = _raw(ds)
    if latest is None or latest.profile is None:
        raise HTTPException(status_code=409, detail="This dataset has not been profiled yet.")
    return {"version_id": latest.id, "tag": latest.tag, "label_column": ds.label_column, **latest.profile}


@router.get("/{dataset_id}/preview", response_model=PreviewOut)
def get_preview(
    dataset_id: int,
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=1000),
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    ds = _get_or_404(session, dataset_id)
    latest = _raw(ds)
    if latest is None:
        raise HTTPException(status_code=409, detail="This dataset has no data yet.")
    return read_preview(Path(latest.paths["raw"]), offset, limit)


# ----- edit / delete -------------------------------------------------------------------------------
@router.patch("/{dataset_id}", response_model=DatasetOut)
def update_dataset(dataset_id: int, changes: DatasetPatch, session: Session = Depends(get_session)) -> DatasetOut:
    ds = _get_or_404(session, dataset_id)
    data = changes.model_dump(exclude_unset=True)
    latest = _raw(ds)
    if "label_column" in data and data["label_column"] is not None:
        if latest is None or data["label_column"] not in latest.columns:
            raise HTTPException(status_code=400, detail=f"Column '{data['label_column']}' does not exist in this dataset.")
    if data.get("preset") is not None and data["preset"] not in PRESET_IDS:
        raise HTTPException(status_code=400, detail=f"Unknown preset '{data['preset']}'.")
    if data.get("confirmed") and (data.get("type", ds.type) == "unknown"):
        raise HTTPException(status_code=400, detail="Choose the dataset type before confirming.")
    label_changed = "label_column" in data and data["label_column"] != ds.label_column
    for key, value in data.items():
        setattr(ds, key, value)
    session.commit()
    # Label counts depend on the label column, so re-profile when it changes.
    if label_changed and latest is not None and ds.status == DS_READY:
        _start_job(session, ds, "profile_dataset")
    session.refresh(ds)
    return _to_out(ds)


@router.delete("/{dataset_id}", status_code=204)
def delete_dataset(dataset_id: int, session: Session = Depends(get_session)) -> None:
    """Delete the dataset record and the files Threatifier created. Registered originals stay."""
    ds = _get_or_404(session, dataset_id)
    if ds.status in DS_BUSY_STATUSES:
        raise HTTPException(status_code=409, detail="A job is still working on this dataset. Cancel it first.")
    # Experiments hang off this dataset's feature sets; the database deletes their rows with it,
    # but the trained model files must be removed by us, and never while a run is training.
    experiments = session.scalars(
        select(Experiment).join(FeatureSet, FeatureSet.id == Experiment.feature_set_id)
        .join(DatasetVersion, DatasetVersion.id == FeatureSet.dataset_version_id)
        .where(DatasetVersion.dataset_id == ds.id)
    ).all()
    job_ids = [e.job_id for e in experiments if e.job_id]
    if job_ids and session.scalars(select(Job).where(Job.id.in_(job_ids), Job.status.in_([QUEUED, RUNNING]))).first():
        raise HTTPException(status_code=409, detail="A model is training on this dataset. Cancel the experiment first.")
    run_ids = session.scalars(select(Run.id).where(Run.experiment_id.in_([e.id for e in experiments]))).all()
    data_root = get_settings().data_dir.resolve()
    folder = dataset_dir(ds.id).resolve()
    if folder.is_relative_to(data_root):  # never delete anything outside backend/data/
        shutil.rmtree(folder, ignore_errors=True)
    upload_id = (ds.provenance or {}).get("upload_id")
    if upload_id:
        delete_upload(upload_id)
    # A cleaned version points at its parent (v0-raw). SQLAlchemy may delete the parent first,
    # which the foreign key refuses, so unlink the versions before deleting them.
    for version in ds.versions:
        version.parent_version_id = None
    session.flush()
    session.delete(ds)
    session.commit()
    for run_id in run_ids:
        shutil.rmtree(run_dir(run_id), ignore_errors=True)


@router.post("/{dataset_id}/profile", response_model=StartedOut, status_code=201)
def start_profile(dataset_id: int, session: Session = Depends(get_session)) -> StartedOut:
    ds = _get_or_404(session, dataset_id)
    if ds.status in DS_BUSY_STATUSES:
        raise HTTPException(status_code=409, detail="A job is already working on this dataset.")
    if not ds.versions:
        raise HTTPException(status_code=409, detail="This dataset has no data to profile.")
    job_id = _start_job(session, ds, "profile_dataset")
    return StartedOut(dataset_id=ds.id, job_id=job_id)


# ----- create ---------------------------------------------------------------------------------------
@router.post("/register-path", response_model=StartedOut, status_code=201)
def register_path(body: RegisterPathIn, session: Session = Depends(get_session)) -> StartedOut:
    """Use a file or folder that is already on this computer. Nothing is moved or copied."""
    path = Path(body.path.strip().strip('"')).expanduser()
    if not path.exists():
        raise HTTPException(status_code=400, detail=f"Path not found: {path}")
    if not os.access(path, os.R_OK):
        raise HTTPException(status_code=400, detail=f"Threatifier has no permission to read: {path}")
    if path.is_file() and path.suffix.lower() not in {".csv", ".parquet", ".zip", ".eml"}:
        raise HTTPException(status_code=400, detail="Choose a .csv, .parquet, .zip or .eml file, or a folder.")
    path = path.resolve()
    return _create_and_start(
        session,
        name=body.name or path.stem or path.name,
        source="local_path",
        provenance={
            "origin": "local_path",
            "original_path": str(path),
            "is_folder": path.is_dir(),
            "note": "Original left in place; Threatifier only stores a parquet copy of the data.",
        },
        job_type="ingest_dataset",
        params={"path": str(path)},
    )


@router.post("/import/{source}", response_model=StartedOut, status_code=201)
def import_from_source(source: str, body: ImportIn | None = None, session: Session = Depends(get_session)) -> StartedOut:
    if source not in SOURCES:
        raise HTTPException(status_code=404, detail=f"Unknown source '{source}'. Choose one of: {', '.join(SOURCES)}.")
    info = SOURCES[source]
    # Fail fast with instructions instead of starting a job that cannot succeed.
    if info["key"] == "required" and not get_key(source):
        raise HTTPException(status_code=400, detail=MISSING_KEY_MESSAGES[source])
    body = body or ImportIn()
    limit = body.limit or info["default_limit"]
    if limit and info["max_limit"] and limit > info["max_limit"]:
        raise HTTPException(status_code=400, detail=f"{info['name']} allows at most {info['max_limit']:,} rows.")
    default_name = f"{info['name']}" + (f" top {limit:,}" if source == "tranco" else "")
    return _create_and_start(
        session,
        name=body.name or default_name,
        source=source,
        provenance={"origin": "import", "source": source},
        job_type="import_source",
        params={"source": source, "limit": limit},
    )


@router.post("/build-phishing-urls", response_model=StartedOut, status_code=201)
def build_phishing(body: BuildPhishingIn, session: Session = Depends(get_session)) -> StartedOut:
    ids = [*body.phishing_dataset_ids, body.benign_dataset_id]
    found = {ds.id: ds for ds in session.scalars(select(Dataset).where(Dataset.id.in_(ids)))}
    for i in ids:
        ds = found.get(i)
        if ds is None:
            raise HTTPException(status_code=400, detail=f"Dataset {i} not found.")
        if ds.status != DS_READY:
            raise HTTPException(status_code=400, detail=f"Dataset '{ds.name}' is not ready yet.")
        if ds.type != "phishing_url":
            raise HTTPException(status_code=400, detail=f"Dataset '{ds.name}' is not a URL dataset.")
    if body.benign_dataset_id in body.phishing_dataset_ids:
        raise HTTPException(status_code=400, detail="The benign dataset cannot also be a phishing source.")
    if any(found[i].source == "urlhaus" for i in body.phishing_dataset_ids):
        raise HTTPException(
            status_code=400,
            detail="URLhaus contains malware URLs, not phishing, so it is excluded from phishing datasets.",
        )
    count = session.scalar(select(func.count()).select_from(Dataset).where(Dataset.source == "built")) or 0
    return _create_and_start(
        session,
        name=body.name or f"Phishing URLs {count + 1}",
        source="built",
        provenance={"origin": "build-phishing-urls", "ratio": body.ratio, "seed": body.seed},
        job_type="build_phishing_urls",
        params=body.model_dump(exclude={"name"}),
    )
