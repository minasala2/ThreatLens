"""A small in-process background job runner.

Why jobs? Cleaning a dataset or training a model can take minutes. An HTTP request that takes
minutes would time out and freeze the page, so instead the API:
  1. creates a row in the `jobs` table (status "queued") and answers immediately with its id;
  2. runs the work on a background thread (at most `job_workers` at the same time);
  3. the work reports progress by writing to that row; the GUI polls GET /api/jobs/{id}.

Cancelling is *cooperative*: we cannot safely kill a thread, so we set a flag and the job
checks it (via `ctx.sleep()` or `ctx.check_cancelled()`) and stops itself cleanly.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from sqlalchemy import select, update

from app.db import SessionLocal, utcnow
from app.models.job import CANCELLED, FAILED, FINISHED_STATUSES, QUEUED, RUNNING, SUCCEEDED, Job

logger = logging.getLogger("threatifier.jobs")

# Keep at most this many characters of log text per job so the row never grows unbounded.
MAX_LOG_CHARS = 200_000


class JobCancelled(Exception):
    """Raised inside a job when the user pressed Cancel."""


class JobContext:
    """Handed to every job function so it can report progress and notice cancellation."""

    def __init__(self, job_id: int, cancel_event: threading.Event) -> None:
        self.job_id = job_id
        self._cancel_event = cancel_event

    def update(self, progress: int | None = None, message: str | None = None) -> None:
        """Save progress (0-100) and/or a short status message for the GUI."""
        values: dict[str, Any] = {}
        if progress is not None:
            values["progress"] = max(0, min(100, int(progress)))
        if message is not None:
            values["message"] = message[:500]
        if values:
            with SessionLocal() as session:
                session.execute(update(Job).where(Job.id == self.job_id).values(**values))
                session.commit()

    def log(self, line: str) -> None:
        """Append one timestamped line to the job's log (shown in the GUI log panel)."""
        stamp = utcnow().strftime("%H:%M:%S")
        with SessionLocal() as session:
            job = session.get(Job, self.job_id)
            if job is None:
                return
            job.logs = ((job.logs or "") + f"[{stamp}] {line}\n")[-MAX_LOG_CHARS:]
            session.commit()

    def is_cancelled(self) -> bool:
        return self._cancel_event.is_set()

    def check_cancelled(self) -> None:
        """Call this regularly inside long loops; it stops the job if Cancel was pressed."""
        if self._cancel_event.is_set():
            raise JobCancelled()

    def sleep(self, seconds: float) -> None:
        """Wait, but wake up immediately (and stop) if the job is cancelled."""
        if self._cancel_event.wait(seconds):
            raise JobCancelled()


# A job function receives the context and the job's params, and returns a JSON-able result.
JobHandler = Callable[[JobContext, dict[str, Any]], dict[str, Any] | None]


class JobRunner:
    """Owns the thread pool, the registry of job types and the cancel flags."""

    def __init__(self, max_workers: int) -> None:
        self._max_workers = max_workers
        self._executor: ThreadPoolExecutor | None = None
        self._handlers: dict[str, JobHandler] = {}
        self._cancel_events: dict[int, threading.Event] = {}
        # Guards status changes so "cancel" and "start running" cannot interleave badly.
        self._lock = threading.Lock()

    # ----- setup -----------------------------------------------------------------------
    def register(self, job_type: str, handler: JobHandler) -> None:
        self._handlers[job_type] = handler

    def start(self) -> None:
        if self._executor is None:
            self._executor = ThreadPoolExecutor(
                max_workers=self._max_workers, thread_name_prefix="job"
            )

    def shutdown(self) -> None:
        """Ask running jobs to stop and release the threads (called when the server stops)."""
        for event in self._cancel_events.values():
            event.set()
        if self._executor is not None:
            self._executor.shutdown(wait=False, cancel_futures=True)
            self._executor = None

    def mark_stale_jobs(self) -> int:
        """After a restart no thread is running any job, so 'running'/'queued' rows are lies.

        Mark them failed so the GUI does not show a progress bar stuck forever.
        """
        with SessionLocal() as session:
            result = session.execute(
                update(Job)
                .where(Job.status.in_([QUEUED, RUNNING]))
                .values(
                    status=FAILED,
                    error="The server restarted while this job was running.",
                    message="Interrupted by server restart",
                    finished_at=utcnow(),
                )
            )
            session.commit()
            count = result.rowcount or 0
        if count:
            logger.warning("Marked %d stale job(s) as failed after restart", count)
        return count

    # ----- public actions --------------------------------------------------------------
    def submit(self, job_type: str, params: dict[str, Any] | None = None) -> Job:
        """Create a queued job row and schedule it on the thread pool."""
        if job_type not in self._handlers:
            raise ValueError(f"Unknown job type '{job_type}'")
        self.start()
        with SessionLocal() as session:
            job = Job(type=job_type, status=QUEUED, params=params or {}, message="Queued")
            session.add(job)
            session.commit()
            session.refresh(job)
        self._cancel_events[job.id] = threading.Event()
        assert self._executor is not None
        self._executor.submit(self._run, job.id)
        logger.info("Job %d (%s) queued", job.id, job_type)
        return job

    def cancel(self, job_id: int) -> Job | None:
        """Request cancellation. Returns the updated job, or None if it does not exist.

        Raises ValueError if the job has already finished.
        """
        with self._lock, SessionLocal() as session:
            job = session.get(Job, job_id)
            if job is None:
                return None
            if job.status in FINISHED_STATUSES:
                raise ValueError(f"Job {job_id} has already finished ({job.status}).")
            if job.status == QUEUED:
                # Not started yet: cancel right away; _run() will see it and skip.
                job.status = CANCELLED
                job.message = "Cancelled before it started"
                job.finished_at = utcnow()
            else:
                job.message = "Cancelling..."
            session.commit()
            event = self._cancel_events.get(job_id)
            if event is not None:
                event.set()
            return job

    # ----- worker thread ---------------------------------------------------------------
    def _run(self, job_id: int) -> None:
        """Executed on a pool thread: runs the handler and records the outcome."""
        cancel_event = self._cancel_events.setdefault(job_id, threading.Event())
        with self._lock, SessionLocal() as session:
            job = session.get(Job, job_id)
            if job is None or job.status != QUEUED:
                return  # cancelled while waiting in the queue
            job.status = RUNNING
            job.started_at = utcnow()
            job.message = "Running"
            job_type, params = job.type, dict(job.params or {})
            session.commit()

        ctx = JobContext(job_id, cancel_event)
        try:
            result = self._handlers[job_type](ctx, params)
            self._finish(job_id, SUCCEEDED, message="Finished", progress=100, result=result)
            logger.info("Job %d (%s) succeeded", job_id, job_type)
        except JobCancelled:
            ctx.log("Job cancelled by user.")
            self._finish(job_id, CANCELLED, message="Cancelled by user")
            logger.info("Job %d (%s) cancelled", job_id, job_type)
        except Exception as exc:  # any bug in a job must not kill the worker thread
            logger.exception("Job %d (%s) failed", job_id, job_type)
            ctx.log(f"ERROR: {exc}")
            self._finish(job_id, FAILED, message="Failed", error=str(exc) or type(exc).__name__)
        finally:
            self._cancel_events.pop(job_id, None)

    def _finish(self, job_id: int, status: str, **values: Any) -> None:
        with SessionLocal() as session:
            session.execute(
                update(Job)
                .where(Job.id == job_id)
                .values(status=status, finished_at=utcnow(), **values)
            )
            session.commit()

    # ----- queries ---------------------------------------------------------------------
    @staticmethod
    def list_jobs(limit: int = 20) -> list[Job]:
        with SessionLocal() as session:
            return list(session.scalars(select(Job).order_by(Job.id.desc()).limit(limit)))
