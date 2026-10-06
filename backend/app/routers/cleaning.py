"""Cleaning Studio endpoints: list the recipes that fit a dataset, start a cleaning job."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.db import get_session
from app.jobs import runner
from app.models.dataset import DS_BUSY_STATUSES, DS_QUEUED, DS_READY, Dataset
from app.schemas.cleaning import CleaningRunIn, RecipeOut
from app.schemas.dataset import StartedOut
from app.services.cleaning.recipes import RECIPES, recipes_for

router = APIRouter(prefix="/cleaning", tags=["cleaning"])


def _get_or_404(session: Session, dataset_id: int) -> Dataset:
    ds = session.get(Dataset, dataset_id)
    if ds is None:
        raise HTTPException(status_code=404, detail=f"Dataset {dataset_id} not found.")
    return ds


@router.get("/recipes", response_model=list[RecipeOut])
def list_recipes(dataset_id: int = Query(...), session: Session = Depends(get_session)) -> list[dict[str, Any]]:
    """Recipes that fit this dataset's type; the one made for its preset is marked recommended."""
    ds = _get_or_404(session, dataset_id)
    raw = ds.raw_version
    return recipes_for(ds.type, ds.preset, raw.columns if raw is not None else None)


@router.post("/run", response_model=StartedOut, status_code=201)
def run_cleaning(body: CleaningRunIn, session: Session = Depends(get_session)) -> StartedOut:
    ds = _get_or_404(session, body.dataset_id)
    recipe = RECIPES.get(body.recipe_id)
    if recipe is None:
        raise HTTPException(status_code=400, detail=f"Unknown recipe '{body.recipe_id}'.")
    if recipe["kind"] != ds.type:
        raise HTTPException(status_code=400, detail=f"Recipe '{recipe['name']}' is for {recipe['kind']} data, "
                                                    f"but this dataset is {ds.type}.")
    if ds.status in DS_BUSY_STATUSES:
        raise HTTPException(status_code=409, detail="A job is already working on this dataset.")
    if ds.status != DS_READY or ds.raw_version is None:
        raise HTTPException(status_code=409, detail="This dataset is not ready yet.")
    ds.status = DS_QUEUED  # before submitting, so a second click is refused at once
    session.commit()
    job = runner.submit("clean_dataset", {"dataset_id": ds.id, "recipe_id": recipe["id"]})
    ds.job_id = job.id
    session.commit()
    return StartedOut(dataset_id=ds.id, job_id=job.id)
