"""Training Studio endpoints: options, start an experiment, read experiments and runs, compare.

Cancel uses the generic POST /api/jobs/{id}/cancel with the experiment's job id.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_session
from app.jobs import runner
from app.jobs.training import JOB_TYPE
from app.ml.algorithms import ALGORITHMS, ANOMALY
from app.ml.data import DEFAULT_BENIGN_CAP, VAL_FRACTION
from app.models.dataset import Dataset, DatasetVersion
from app.models.experiment import VARIANT_ALL, VARIANT_NO_SUBDOMAIN, Experiment, Run
from app.models.feature_set import FeatureSet
from app.models.job import QUEUED, RUNNING, Job
from app.schemas.training import (
    ExperimentIn,
    ExperimentOut,
    ExperimentStartedOut,
    ExperimentSummaryOut,
    RunOut,
    TrainingOptionsOut,
)

router = APIRouter(tags=["training"])
TRAINABLE_TASKS = ("network", "phishing_url")
TASK_LABELS = {"network": "Network", "phishing_url": "URL"}


def _ablation_features(fs: FeatureSet) -> list[str] | None:
    return ((fs.config or {}).get("ablations") or {}).get(VARIANT_NO_SUBDOMAIN)


# ----- options ------------------------------------------------------------------------------
@router.get("/training/options", response_model=TrainingOptionsOut)
def training_options(session: Session = Depends(get_session)) -> dict[str, Any]:
    rows = session.execute(
        select(FeatureSet, DatasetVersion, Dataset)
        .join(DatasetVersion, DatasetVersion.id == FeatureSet.dataset_version_id)
        .join(Dataset, Dataset.id == DatasetVersion.dataset_id)
        .where(FeatureSet.task.in_(TRAINABLE_TASKS)).order_by(FeatureSet.id.desc())
    ).all()
    return {
        "algorithms": [{**vars(a), "tasks": list(a.tasks)} for a in ALGORITHMS.values()],
        "feature_sets": [
            {"id": fs.id, "tag": fs.tag, "task": fs.task, "dataset_id": d.id, "dataset_name": d.name,
             "version_tag": v.tag, "n_features": len(fs.feature_names), "classes": fs.config.get("classes", []),
             "has_extra_test": "extra_test" in (fs.paths or {}), "ablation_available": bool(_ablation_features(fs))}
            for fs, v, d in rows
        ],
        "defaults": {"benign_cap": DEFAULT_BENIGN_CAP, "seed": 42, "imbalance": "class_weights",
                     "validation_fraction": VAL_FRACTION, "anomaly_percentile": 99.0},
    }


# ----- start --------------------------------------------------------------------------------
@router.post("/experiments", response_model=ExperimentStartedOut, status_code=201)
def start_experiment(body: ExperimentIn, session: Session = Depends(get_session)) -> ExperimentStartedOut:
    fs = session.get(FeatureSet, body.feature_set_id)
    if fs is None:
        raise HTTPException(status_code=404, detail=f"Feature set {body.feature_set_id} not found.")
    if fs.task not in TRAINABLE_TASKS:
        raise HTTPException(status_code=400, detail=f"Training for {fs.task} feature sets is not available in hackathon mode.")
    # One training job at a time: two big models at once could run a student laptop out of memory.
    if session.scalars(select(Job).where(Job.type == JOB_TYPE, Job.status.in_([QUEUED, RUNNING]))).first():
        raise HTTPException(status_code=409, detail="Another experiment is still training. Wait for it or cancel it first.")

    wrong = [ALGORITHMS[a].label for a in body.algorithms if fs.task not in ALGORITHMS[a].tasks]
    if wrong:
        raise HTTPException(status_code=400, detail=f"{', '.join(wrong)} cannot be trained on a {TASK_LABELS[fs.task]} feature set.")
    if any(ALGORITHMS[a].kind == ANOMALY for a in body.algorithms) and "Benign" not in (fs.config or {}).get("classes", []):
        raise HTTPException(status_code=400, detail="An anomaly detector needs a 'Benign' class to learn normal traffic from.")

    network = fs.task == "network"
    ablation_features = _ablation_features(fs)
    ablation = (not network) and body.ablation and bool(ablation_features)
    settings = {"algorithms": list(body.algorithms), "imbalance": body.imbalance, "seed": body.seed,
                "benign_cap": body.benign_cap if network else None, "ablation": ablation,
                "validation_fraction": VAL_FRACTION,
                "anomaly_percentile": body.anomaly_percentile if any(ALGORITHMS[a].kind == ANOMALY for a in body.algorithms) else None}
    name = body.name or (f"{TASK_LABELS[fs.task]} fs #{fs.id}: " + ", ".join(ALGORITHMS[a].label for a in body.algorithms))
    exp = Experiment(name=name, feature_set_id=fs.id, task=fs.task, settings=settings, report={})
    session.add(exp)
    session.flush()
    runs = []
    for algorithm in body.algorithms:
        runs.append(Run(experiment_id=exp.id, algorithm=algorithm, variant=VARIANT_ALL, feature_names=list(fs.feature_names)))
        if ablation:
            runs.append(Run(experiment_id=exp.id, algorithm=algorithm, variant=VARIANT_NO_SUBDOMAIN,
                            feature_names=list(ablation_features or [])))
    session.add_all(runs)
    session.commit()

    job = runner.submit(JOB_TYPE, {"experiment_id": exp.id})
    exp.job_id = job.id
    for run in runs:
        run.job_id = job.id
    session.commit()
    return ExperimentStartedOut(experiment_id=exp.id, job_id=job.id)


# ----- read ---------------------------------------------------------------------------------
@router.get("/experiments", response_model=list[ExperimentSummaryOut])
def list_experiments(session: Session = Depends(get_session)) -> list[dict[str, Any]]:
    exps = session.scalars(select(Experiment).order_by(Experiment.id.desc())).all()
    return [_experiment_summary(session, e) for e in exps]


@router.get("/experiments/{experiment_id}", response_model=ExperimentOut)
def get_experiment(experiment_id: int, session: Session = Depends(get_session)) -> dict[str, Any]:
    exp = session.get(Experiment, experiment_id)
    if exp is None:
        raise HTTPException(status_code=404, detail=f"Experiment {experiment_id} not found.")
    summary = _experiment_summary(session, exp)
    return {**summary, "report": exp.report or {}, "ablation": _ablation_table(summary["runs"]) if exp.settings.get("ablation") else []}


@router.get("/runs/compare", response_model=list[RunOut])
def compare_runs(ids: str = Query(..., description="2-4 run ids, comma separated"),
                 session: Session = Depends(get_session)) -> list[dict[str, Any]]:
    try:
        run_ids = list(dict.fromkeys(int(x) for x in ids.split(",") if x.strip()))
    except ValueError:
        raise HTTPException(status_code=400, detail="ids must be run numbers separated by commas, e.g. 1,2,3.")
    if not 2 <= len(run_ids) <= 4:
        raise HTTPException(status_code=400, detail="Choose between 2 and 4 runs to compare.")
    runs = [_run_out(session, _get_run(session, rid)) for rid in run_ids]
    if len({r["task"] for r in runs}) > 1:
        raise HTTPException(status_code=400, detail="Only runs of the same task (network or URL) can be compared.")
    if len({r["kind"] for r in runs}) > 1:
        raise HTTPException(status_code=400, detail="An anomaly detector (Benign vs Attack) cannot be compared with a "
                                                    "4-class model: their macro-F1 scores measure different questions.")
    unfinished = [r["id"] for r in runs if r["status"] != "succeeded"]
    if unfinished:
        raise HTTPException(status_code=400, detail=f"Run(s) {unfinished} have no results yet.")
    return runs


@router.get("/runs/{run_id}", response_model=RunOut)
def get_run(run_id: int, session: Session = Depends(get_session)) -> dict[str, Any]:
    return _run_out(session, _get_run(session, run_id))


# ----- helpers ------------------------------------------------------------------------------
def _get_run(session: Session, run_id: int) -> Run:
    run = session.get(Run, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail=f"Run {run_id} not found.")
    return run


def _run_summary(run: Run) -> dict[str, Any]:
    test = (run.metrics or {}).get("test") or {}
    return {"id": run.id, "experiment_id": run.experiment_id, "algorithm": run.algorithm,
            "algorithm_label": ALGORITHMS[run.algorithm].label, "kind": ALGORITHMS[run.algorithm].kind,
            "variant": run.variant,
            "n_features": len(run.feature_names), "status": run.status, "progress": run.progress,
            "macro_f1": test.get("macro_f1"), "threshold": run.threshold, "error": run.error,
            "created_at": run.created_at, "finished_at": run.finished_at}


def _run_out(session: Session, run: Run) -> dict[str, Any]:
    exp = session.get(Experiment, run.experiment_id)
    assert exp is not None
    fs = session.get(FeatureSet, exp.feature_set_id)
    # An anomaly run answers Benign/Attack, so its classes come from its own confusion matrix.
    confusion = ((run.metrics or {}).get("test") or {}).get("confusion") or {}
    classes = confusion.get("labels") or list((fs.config if fs else {}).get("classes", []))
    return {**_run_summary(run), "task": exp.task, "experiment_name": exp.name, "feature_set_id": exp.feature_set_id,
            "classes": classes, "feature_names": run.feature_names,
            "params": run.params or {}, "metrics": run.metrics or {}, "durations": run.durations or {},
            "artifacts_path": run.artifacts_path, "job_id": run.job_id, "settings": exp.settings}


def _experiment_summary(session: Session, exp: Experiment) -> dict[str, Any]:
    fs = session.get(FeatureSet, exp.feature_set_id)
    version = session.get(DatasetVersion, fs.dataset_version_id) if fs else None
    ds = session.get(Dataset, version.dataset_id) if version else None
    job = session.get(Job, exp.job_id) if exp.job_id else None
    runs = session.scalars(select(Run).where(Run.experiment_id == exp.id).order_by(Run.id)).all()
    return {"id": exp.id, "name": exp.name, "task": exp.task, "feature_set_id": exp.feature_set_id,
            "feature_set_tag": fs.tag if fs else "?", "dataset_name": ds.name if ds else "?",
            "settings": exp.settings, "job_id": exp.job_id, "job_status": job.status if job else None,
            "created_at": exp.created_at, "runs": [_run_summary(r) for r in runs]}


def _ablation_table(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Per algorithm: macro-F1 with and without subdomain_count, and the drop."""
    rows = []
    for algorithm in dict.fromkeys(r["algorithm"] for r in runs):
        with_f = next((r["macro_f1"] for r in runs if r["algorithm"] == algorithm and r["variant"] == VARIANT_ALL), None)
        without = next((r["macro_f1"] for r in runs if r["algorithm"] == algorithm and r["variant"] == VARIANT_NO_SUBDOMAIN), None)
        drop = round(with_f - without, 6) if with_f is not None and without is not None else None
        rows.append({"algorithm": algorithm, "algorithm_label": ALGORITHMS[algorithm].label,
                     "with_feature": with_f, "without_feature": without, "drop": drop})
    return rows
