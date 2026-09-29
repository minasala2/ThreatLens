from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.db import get_session
from app.jobs import runner
from app.models.job import Job
from app.schemas.job import DemoJobIn, JobOut, JobSummary

router = APIRouter(prefix="/jobs", tags=["jobs"])


@router.get("", response_model=list[JobSummary])
def list_jobs(limit: int = Query(default=20, ge=1, le=200)) -> list[Job]:
    """Most recent jobs first (without logs, to keep the list light)."""
    return runner.list_jobs(limit)


@router.post("/demo", response_model=JobOut, status_code=201)
def start_demo_job(body: DemoJobIn | None = None) -> Job:
    """Start the demo job. Returns at once; the job keeps running in the background."""
    params = (body or DemoJobIn()).model_dump()
    return runner.submit("demo", params)


@router.get("/{job_id}", response_model=JobOut)
def get_job(job_id: int, session: Session = Depends(get_session)) -> Job:
    job = session.get(Job, job_id)
    if job is None:
        raise HTTPException(status_code=404, detail=f"Job {job_id} not found.")
    return job


@router.post("/{job_id}/cancel", response_model=JobOut)
def cancel_job(job_id: int) -> Job:
    """Ask a job to stop. A running job stops at its next checkpoint (within ~1 s)."""
    try:
        job = runner.cancel(job_id)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if job is None:
        raise HTTPException(status_code=404, detail=f"Job {job_id} not found.")
    return job
