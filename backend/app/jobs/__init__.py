"""Background jobs. `runner` is the single shared JobRunner used by the whole app."""

from app.config import get_settings
from app.jobs.demo import run_demo_job
from app.jobs.runner import JobCancelled, JobContext, JobRunner

runner = JobRunner(max_workers=get_settings().job_workers)

# Register every job type here. Later phases add e.g. "clean_dataset", "train_model".
runner.register("demo", run_demo_job)

__all__ = ["JobCancelled", "JobContext", "JobRunner", "runner"]
