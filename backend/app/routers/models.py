"""Model Registry endpoints: register a run, list models, activate, threshold tuner, predict.

Phases 6-8 call `app.ml.inference` directly; POST /models/predict/{slot} exposes the same
function over HTTP (for testing and for the optional mobile app later).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_session
from app.jobs import runner
from app.ml import bundle, inference
from app.models.experiment import Run
from app.models.job import QUEUED, RUNNING, Job
from app.models.model_record import SLOTS, ModelRecord
from app.schemas.model_registry import (
    ActivatedOut,
    EligibleRunOut,
    ModelDetailOut,
    ModelOut,
    PredictIn,
    PredictOut,
    RegisterIn,
    RegisterStartedOut,
    ThresholdCurveOut,
    ThresholdIn,
    ThresholdSavedOut,
)
from app.services import registry
from app.services.registry import RegistryError

router = APIRouter(tags=["models"])


def model_out(record: ModelRecord) -> dict[str, Any]:
    meta, summary = record.meta or {}, record.metrics_summary or {}
    return {
        "id": record.id, "name": record.name, "task": record.task, "slot": record.slot, "run_id": record.run_id,
        "algorithm": meta.get("algorithm"), "algorithm_label": meta.get("algorithm_label"), "variant": meta.get("variant"),
        "feature_set_id": meta.get("feature_set_id"), "n_features": len(meta.get("feature_names", [])),
        "test_macro_f1": summary.get("test_macro_f1"), "validation_macro_f1": summary.get("validation_macro_f1"),
        "threshold": meta.get("threshold"), "threshold_phase4": meta.get("threshold_phase4"),
        "threshold_source": meta.get("threshold_source"), "size_bytes": record.size_bytes,
        "is_active": record.is_active, "activated_at": record.activated_at, "created_at": record.created_at,
        "metrics_summary": summary,
    }


def _get(session: Session, model_id: int) -> ModelRecord:
    record = session.get(ModelRecord, model_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Model {model_id} not found.")
    return record


@router.get("/models", response_model=list[ModelOut])
def list_models(session: Session = Depends(get_session)) -> list[dict[str, Any]]:
    return [model_out(r) for r in session.scalars(select(ModelRecord).order_by(ModelRecord.id.desc())).all()]


@router.get("/models/eligible-runs", response_model=list[EligibleRunOut])
def list_eligible_runs(session: Session = Depends(get_session)) -> list[dict[str, Any]]:
    return registry.eligible_runs(session)


@router.get("/models/active", response_model=dict[str, ModelOut | None])
def active_models(session: Session = Depends(get_session)) -> dict[str, Any]:
    active = {r.slot: model_out(r) for r in session.scalars(select(ModelRecord).where(ModelRecord.is_active.is_(True)))}
    return {slot: active.get(slot) for slot in SLOTS}


@router.post("/models", response_model=RegisterStartedOut, status_code=202)
def register(body: RegisterIn, session: Session = Depends(get_session)) -> RegisterStartedOut:
    try:
        registry.check_registrable(session, session.get(Run, body.run_id), body.run_id)
    except RegistryError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    pending = session.scalars(select(Job).where(Job.type == registry.JOB_TYPE, Job.status.in_([QUEUED, RUNNING]))).all()
    if any((j.params or {}).get("run_id") == body.run_id for j in pending):
        raise HTTPException(status_code=409, detail=f"Run #{body.run_id} is already being registered.")
    job = runner.submit(registry.JOB_TYPE, {"run_id": body.run_id, "name": body.name})
    return RegisterStartedOut(job_id=job.id, run_id=body.run_id)


@router.get("/models/{model_id}", response_model=ModelDetailOut)
def get_model(model_id: int, session: Session = Depends(get_session)) -> dict[str, Any]:
    record = _get(session, model_id)
    card_path = Path(record.bundle_path) / bundle.CARD_FILE
    card = card_path.read_text(encoding="utf-8") if card_path.exists() else "(model card missing)"
    meta = record.meta or {}
    return {**model_out(record), "feature_names": meta.get("feature_names", []), "classes": meta.get("classes", []),
            "card": card}


@router.post("/models/{model_id}/activate", response_model=ActivatedOut)
def activate(model_id: int, session: Session = Depends(get_session)) -> dict[str, Any]:
    _get(session, model_id)
    try:
        checked = registry.activate(model_id)
    except RegistryError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    session.expire_all()
    return {"model": model_out(_get(session, model_id)), "smoke_rows_checked": checked}


@router.get("/models/{model_id}/threshold-curve", response_model=ThresholdCurveOut)
def threshold_curve(model_id: int, session: Session = Depends(get_session)) -> dict[str, Any]:
    record = _get(session, model_id)
    try:
        curve = registry.read_curve(record)
    except RegistryError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {**curve, "model_id": record.id, "current_threshold": (record.meta or {}).get("threshold")}


@router.put("/models/{model_id}/threshold", response_model=ThresholdSavedOut)
def save_threshold(model_id: int, body: ThresholdIn, session: Session = Depends(get_session)) -> dict[str, Any]:
    _get(session, model_id)
    try:
        point = registry.save_threshold(model_id, body.threshold)
    except RegistryError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    session.expire_all()
    return {"model": model_out(_get(session, model_id)), "point": point}


@router.post("/models/predict/{slot}", response_model=PredictOut)
def predict(slot: str, body: PredictIn) -> dict[str, Any]:
    if slot not in SLOTS:
        raise HTTPException(status_code=404, detail=f"Unknown slot '{slot}'. Slots: {', '.join(SLOTS)}.")
    try:
        return inference.predict(slot, body.columns, body.rows)
    except inference.NoActiveModel as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:  # SchemaMismatch, bad numbers, too many rows
        raise HTTPException(status_code=422, detail=str(exc)) from exc
