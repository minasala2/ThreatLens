"""Background jobs. `runner` is the single shared JobRunner used by the whole app."""

from app.config import get_settings
from app.jobs.cleaning import clean_dataset
from app.jobs.datasets import build_phishing_urls, import_source, ingest_dataset, profile_dataset
from app.jobs.demo import run_demo_job
from app.jobs.features import build_feature_set
from app.jobs.runner import JobCancelled, JobContext, JobRunner
from app.jobs.training import train_experiment
from app.services.registry import JOB_TYPE as REGISTER_JOB, register_model
from app.services import network_analyzer, scenario_export

runner = JobRunner(max_workers=get_settings().job_workers)

# Register every job type here. Later phases add e.g. "clean_dataset", "train_model".
runner.register("demo", run_demo_job)
runner.register("ingest_dataset", ingest_dataset)
runner.register("profile_dataset", profile_dataset)
runner.register("import_source", import_source)
runner.register("build_phishing_urls", build_phishing_urls)
runner.register("clean_dataset", clean_dataset)
runner.register("build_feature_set", build_feature_set)
runner.register("train_experiment", train_experiment)
runner.register(REGISTER_JOB, register_model)
runner.register(network_analyzer.JOB_TYPE, network_analyzer.run_analysis)
runner.register(scenario_export.JOB_TYPE, scenario_export.export_scenario)

__all__ = ["JobCancelled", "JobContext", "JobRunner", "runner"]
