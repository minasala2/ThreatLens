"""Background job of the Training Studio: train every run of one experiment, one after another.

The order inside a run is the leakage guarantee, so it is written out here:

  1. fit      the Pipeline on the fit rows (capped Benign, every attack row)
  2. validate predict validation; binary tasks pick the F1-best threshold HERE
  3. freeze   from now on nothing about the model or the threshold changes
  4. test     the test split is read (first time in the whole job) and scored ONCE
  5. save     model.joblib + metadata.json, metrics into the runs table

Isolation Forest (anomaly) runs follow the same five steps, with two differences: step 1 uses only
the Benign fit rows, and step 2 sets the alarm threshold at a percentile of the validation Benign
scores (a false-alarm budget) instead of maximising F1.

Runs share the loaded fit/validation data. The test split is read when the first run reaches
step 4 and is then kept for the next runs; it never goes back into any fit or threshold.
"""

from __future__ import annotations

import platform
import shutil
import time
from pathlib import Path
from typing import Any, Callable

import numpy as np
import pandas as pd
import pyarrow.parquet as pq
import sklearn
import xgboost
from sklearn.metrics import f1_score
from sklearn.pipeline import Pipeline

from app.config import get_settings
from app.db import SessionLocal, utcnow
from app.jobs.runner import JobCancelled, JobContext
from app.ml import algorithms, bundle
from app.ml import data as mldata
from app.ml import metrics as mlmetrics
from app.models.dataset import Dataset, DatasetVersion
from app.models.experiment import (
    RUN_CANCELLED,
    RUN_FAILED,
    RUN_QUEUED,
    RUN_RUNNING,
    RUN_SUCCEEDED,
    Experiment,
    Run,
)
from app.models.feature_set import FeatureSet
from app.services.cleaning import leakage

JOB_TYPE = "train_experiment"
LOAD_SHARE = 10  # % of the job bar used for loading data; the runs share the rest


def runs_dir() -> Path:
    return get_settings().data_dir / "models" / "runs"


def run_dir(run_id: int) -> Path:
    return runs_dir() / str(run_id)


def train_experiment(ctx: JobContext, params: dict[str, Any]) -> dict[str, Any]:
    info = _experiment_info(int(params["experiment_id"]))
    settings = info["settings"]
    ctx.log(f"Experiment #{info['experiment_id']}: {info['task']} on feature set #{info['feature_set_id']} "
            f"({len(info['features'])} features), {len(info['runs'])} run(s), seed {settings['seed']}")
    try:
        data = _load_training_data(ctx, info)
    except BaseException:
        _close_runs([r["id"] for r in info["runs"]], RUN_CANCELLED if ctx.is_cancelled() else RUN_FAILED)
        raise
    _save_report(info["experiment_id"], data.report)
    for name, counts in data.report["rows"].items():
        ctx.log(f"  {name}: " + ", ".join(f"{c} {n:,}" for c, n in counts.items()))

    test_cache: dict[str, mldata.TestData] = {}

    def get_test() -> mldata.TestData:
        """Read the test split once, the first time a FROZEN model needs it."""
        if "test" not in test_cache:
            ctx.log("Reading the test split (first use; it is not sampled)")
            test_cache["test"] = mldata.load_test(info["task"], info["test_path"], info["features"], info["classes"],
                                                  info["extra_path"], info["extra_name"])
            _record_test_rows(info, test_cache["test"])
        return test_cache["test"]

    n = len(info["runs"])
    outcomes: dict[int, str] = {}
    for i, run in enumerate(info["runs"]):
        start = LOAD_SHARE + (100 - LOAD_SHARE) * i / n
        span = (100 - LOAD_SHARE) / n
        label = f"{algorithms.ALGORITHMS[run['algorithm']].label} ({run['variant']})"
        try:
            ctx.check_cancelled()
            ctx.log(f"--- Run #{run['id']} {i + 1}/{n}: {label}")
            train = _train_anomaly_run if algorithms.is_anomaly(run["algorithm"]) else _train_run
            train(ctx, info, run, data, get_test, lambda f, m: _report(ctx, run["id"], start, span, f, m))
            outcomes[run["id"]] = RUN_SUCCEEDED
        except JobCancelled:
            _close_runs([r["id"] for r in info["runs"][i:]], RUN_CANCELLED)
            raise
        except Exception as exc:  # one broken run must not stop the others
            ctx.log(f"Run #{run['id']} failed: {exc}")
            shutil.rmtree(run_dir(run["id"]), ignore_errors=True)
            _set_run(run["id"], status=RUN_FAILED, error=str(exc) or type(exc).__name__, finished_at=utcnow())
            outcomes[run["id"]] = RUN_FAILED
    if not any(s == RUN_SUCCEEDED for s in outcomes.values()):
        raise RuntimeError("Every run failed; see the log.")
    return {"experiment_id": info["experiment_id"], "runs": outcomes}


# ----- one run ------------------------------------------------------------------------------
def _train_run(ctx: JobContext, info: dict[str, Any], run: dict[str, Any], data: mldata.TrainData,
               get_test: Callable[[], mldata.TestData], report: Callable[[float, str], None]) -> None:
    settings = info["settings"]
    algorithm, features = run["algorithm"], run["feature_names"]
    class_weights = settings["imbalance"] == "class_weights"
    classes = info["classes"]
    binary = len(classes) == 2
    _set_run(run["id"], status=RUN_RUNNING, progress=0)

    # 1. fit
    pipeline = algorithms.build_pipeline(algorithm, settings["seed"], class_weights)
    X_fit, X_val = data.X_fit[features], data.X_val[features]
    report(0.0, f"Training on {len(X_fit):,} rows x {len(features)} features")
    t0 = time.perf_counter()
    algorithms.fit_pipeline(pipeline, algorithm, X_fit, data.y_fit, class_weights,
                            lambda f: report(0.75 * f, f"Training {int(100 * f)} %"), ctx.check_cancelled)
    train_s = time.perf_counter() - t0
    ctx.log(f"Trained in {train_s:.1f} s")

    # 2. validate (+ threshold for binary tasks)
    report(0.78, "Scoring validation")
    val_proba = pipeline.predict_proba(X_val)
    threshold, threshold_f1 = None, None
    if binary:
        threshold, threshold_f1 = mlmetrics.choose_threshold(data.y_val, val_proba[:, 1])
        val_pred = mlmetrics.predict_with_threshold(val_proba[:, 1], threshold)
        ctx.log(f"Threshold chosen on validation: {threshold:.4f} (validation F1 {threshold_f1:.4f})")
    else:
        val_pred = val_proba.argmax(axis=1)
    val_metrics = mlmetrics.classification_metrics(data.y_val, val_pred, val_proba, classes)
    fit_macro_f1 = _macro_f1(pipeline, X_fit, data.y_fit, threshold)
    ctx.log(f"Macro-F1 fit {fit_macro_f1:.4f} / validation {val_metrics['macro_f1']:.4f}")
    ctx.check_cancelled()

    # 3. frozen. 4. test, once.
    report(0.85, "Scoring the test split (once)")
    test = get_test()
    X_test = test.X[features]
    t0 = time.perf_counter()
    test_proba = pipeline.predict_proba(X_test)
    test_s = time.perf_counter() - t0
    test_pred = (mlmetrics.predict_with_threshold(test_proba[:, 1], threshold) if binary
                 else test_proba.argmax(axis=1))
    test_metrics = mlmetrics.classification_metrics(test.y, test_pred, test_proba, classes, curves=True)
    ctx.log(f"Test macro-F1 {test_metrics['macro_f1']:.4f} on {len(test.y):,} rows; per class: "
            + ", ".join(f"{c['class']} F1 {c['f1']:.3f} (n={c['support']:,})" for c in test_metrics["per_class"]))
    extra = _extra_test(pipeline, test, features, threshold, classes)
    if extra:
        ctx.log(f"Extra test '{extra['name']}': recall {extra['recall']:.4f} on {extra['rows']} hosts (indicative)")
    ctx.check_cancelled()

    # 5. save
    run_metrics: dict[str, Any] = {
        "test": test_metrics,
        "validation": val_metrics,
        "fit_macro_f1": fit_macro_f1,
        "threshold_validation_f1": threshold_f1,
        "extra_test": extra,
        "feature_importance": mlmetrics.feature_importance(pipeline, algorithm, features),
    }
    _save_run(ctx, info, run, pipeline, run_metrics, threshold, train_s, test_s, len(test.y), report)


def _train_anomaly_run(ctx: JobContext, info: dict[str, Any], run: dict[str, Any], data: mldata.TrainData,
                       get_test: Callable[[], mldata.TestData], report: Callable[[float, str], None]) -> None:
    """Isolation Forest: learn Benign only, alarm above a percentile of validation Benign scores.

    Its answer is binary (Benign / Attack), so its metrics use those two classes; the detection
    rate per ORIGINAL attack class shows which attacks look unusual and which look normal.
    """
    settings = info["settings"]
    algorithm, features, classes = run["algorithm"], run["feature_names"], info["classes"]
    percentile = float(settings.get("anomaly_percentile") or algorithms.DEFAULT_ANOMALY_PERCENTILE)
    benign = classes.index(mldata.MAJORITY_CLASS)
    binary = [mldata.MAJORITY_CLASS, "Attack"]
    _set_run(run["id"], status=RUN_RUNNING, progress=0)

    # 1. fit on Benign fit rows only (the model never sees an attack)
    pipeline = algorithms.build_pipeline(algorithm, settings["seed"], class_weights=False)
    X_fit = data.X_fit.loc[data.y_fit == benign, features]
    report(0.0, f"Training on {len(X_fit):,} Benign rows x {len(features)} features (attacks are not used)")
    t0 = time.perf_counter()
    algorithms.fit_pipeline(pipeline, algorithm, X_fit, np.zeros(len(X_fit), dtype="int64"), False,
                            lambda f: report(0.75 * f, f"Training {int(100 * f)} %"), ctx.check_cancelled)
    train_s = time.perf_counter() - t0
    ctx.log(f"Trained in {train_s:.1f} s")

    # 2. validate: threshold = percentile of the validation BENIGN scores (false-alarm budget)
    report(0.78, "Scoring validation")
    val_scores = algorithms.anomaly_scores(pipeline, data.X_val[features])
    threshold = float(np.percentile(val_scores[data.y_val == benign], percentile))
    y_val = (data.y_val != benign).astype("int64")
    val_flag = (val_scores >= threshold).astype("int64")
    val_metrics = mlmetrics.classification_metrics(y_val, val_flag, _two_columns(val_scores), binary)
    ctx.log(f"Threshold = {percentile:g}th percentile of validation Benign scores = {threshold:.4f}; "
            f"validation attack-vs-benign macro-F1 {val_metrics['macro_f1']:.4f}")
    ctx.check_cancelled()

    # 3. frozen. 4. test, once.
    report(0.85, "Scoring the test split (once)")
    test = get_test()
    t0 = time.perf_counter()
    test_scores = algorithms.anomaly_scores(pipeline, test.X[features])
    test_s = time.perf_counter() - t0
    test_flag = (test_scores >= threshold).astype("int64")
    test_metrics = mlmetrics.classification_metrics((test.y != benign).astype("int64"), test_flag,
                                                    _two_columns(test_scores), binary, curves=True)
    detection = mlmetrics.detection_by_class(test.y, test_flag, classes)
    ctx.log(f"Test attack-vs-benign macro-F1 {test_metrics['macro_f1']:.4f}; flagged share per class: "
            + ", ".join(f"{d['class']} {d['rate']:.3f} (n={d['rows']:,})" for d in detection if d["rate"] is not None))
    ctx.check_cancelled()

    # 5. save
    run_metrics: dict[str, Any] = {
        "test": test_metrics,
        "validation": val_metrics,
        "fit_macro_f1": None,  # the fit rows are all Benign: there is nothing to score
        "threshold_validation_f1": None,
        "threshold_rule": f"{percentile:g}th percentile of validation Benign anomaly scores",
        "detection_by_class": detection,
        "extra_test": None,
        "feature_importance": [],
    }
    _save_run(ctx, info, run, pipeline, run_metrics, threshold, train_s, test_s, len(test.y), report,
              classes=binary, kind=algorithms.ANOMALY)


def _two_columns(scores: np.ndarray) -> np.ndarray:
    """An anomaly score as a [Benign, Attack] score pair, the shape the metric function expects."""
    return np.column_stack([-scores, scores])


def _save_run(ctx: JobContext, info: dict[str, Any], run: dict[str, Any], pipeline: Pipeline,
              run_metrics: dict[str, Any], threshold: float | None, train_s: float, test_s: float, test_rows: int,
              report: Callable[[float, str], None], classes: list[str] | None = None,
              kind: str = algorithms.CLASSIFIER) -> None:
    """Step 5 of every run: timings, model.joblib + metadata.json, and the runs table row."""
    report(0.95, "Saving the model")
    run_metrics["train_seconds"] = round(train_s, 2)
    run_metrics["inference_ms_per_1000"] = round(1000 * test_s / max(test_rows, 1) * 1000, 3)
    params = algorithms.used_params(pipeline)
    folder = run_dir(run["id"])
    t0 = time.perf_counter()
    metadata = _metadata(info, run, pipeline, params, threshold, run_metrics, classes or info["classes"], kind)
    size = bundle.save_bundle(folder, pipeline, metadata)
    run_metrics["model_size_bytes"] = size
    ctx.log(f"Saved {folder / bundle.MODEL_FILE} ({size / 1024**2:.1f} MB, joblib compress={bundle.COMPRESS})")
    _set_run(run["id"], status=RUN_SUCCEEDED, progress=100, metrics=run_metrics, threshold=threshold,
             params=params, artifacts_path=str(folder), finished_at=utcnow(),
             durations={"train_s": round(train_s, 2), "test_predict_s": round(test_s, 3),
                        "save_s": round(time.perf_counter() - t0, 2)})
    report(1.0, "Run finished")


def _macro_f1(pipeline: Pipeline, X: pd.DataFrame, y: np.ndarray, threshold: float | None) -> float:
    """Macro-F1 on the rows the model learned from: much higher than validation = overfitting."""
    proba = pipeline.predict_proba(X)
    pred = mlmetrics.predict_with_threshold(proba[:, 1], threshold) if threshold is not None else proba.argmax(axis=1)
    return round(float(f1_score(y, pred, average="macro", zero_division=0)), 6)


def _extra_test(pipeline: Any, test: mldata.TestData, features: list[str], threshold: float | None,
                classes: list[str]) -> dict[str, Any] | None:
    """Recall on the extra (phishing-only) set: indicative only, it has no legitimate hosts."""
    if test.extra_X is None or test.extra_y is None or len(test.extra_y) == 0:
        return None
    proba = pipeline.predict_proba(test.extra_X[features])[:, 1]
    pred = mlmetrics.predict_with_threshold(proba, threshold if threshold is not None else 0.5)
    positive = test.extra_y == 1
    caught = int((pred[positive] == 1).sum())
    return {"name": test.extra_name, "rows": int(positive.sum()), "caught": caught,
            "recall": round(caught / max(int(positive.sum()), 1), 6),
            "note": "indicative, phishing-only: precision cannot be measured on this set"}


def _metadata(info: dict[str, Any], run: dict[str, Any], pipeline: Pipeline, params: dict[str, Any],
              threshold: float | None, run_metrics: dict[str, Any], classes: list[str], kind: str) -> dict[str, Any]:
    settings = info["settings"]
    test = run_metrics["test"]
    anomaly = kind == algorithms.ANOMALY
    return {
        "run_id": run["id"],
        "experiment_id": info["experiment_id"],
        "task": info["task"],
        "kind": kind,  # "classifier" (predict_proba) or "anomaly" (score + threshold)
        "algorithm": run["algorithm"],
        "algorithm_label": algorithms.ALGORITHMS[run["algorithm"]].label,
        "variant": run["variant"],
        "feature_set_id": info["feature_set_id"],
        "feature_set_tag": info["feature_set_tag"],
        "dataset": info["dataset"],
        "feature_names": run["feature_names"],
        "n_features": len(run["feature_names"]),
        "classes": classes,
        "label_map": {c: i for i, c in enumerate(classes)},
        "positive_class": classes[1] if len(classes) == 2 else None,
        "threshold": threshold,
        "threshold_rule": run_metrics.get("threshold_rule")
        or ("F1-best on validation" if threshold is not None else "argmax (multiclass)"),
        "score": "anomaly score = -score_samples (higher = more unusual)" if anomaly else "predict_proba",
        "seed": settings["seed"],
        "imbalance": "not used (Benign-only training)" if anomaly else settings["imbalance"],
        "benign_cap": settings.get("benign_cap"),
        "params": params,
        "preprocessing": [name for name, _ in pipeline.steps[:-1]],  # e.g. ["imputer", "scaler"]
        "input_note": info["input_note"],
        "metrics": {"test": {k: test[k] for k in ("macro_f1", "weighted_f1", "accuracy", "pr_auc", "roc_auc", "per_class")},
                    "validation_macro_f1": run_metrics["validation"]["macro_f1"],
                    "extra_test": run_metrics.get("extra_test"),
                    "detection_by_class": run_metrics.get("detection_by_class")},
        "trained_at": utcnow().isoformat(),
        "versions": {"python": platform.python_version(), "scikit-learn": sklearn.__version__,
                     "xgboost": xgboost.__version__, "numpy": np.__version__, "pandas": pd.__version__},
    }


# ----- data ---------------------------------------------------------------------------------
def _load_training_data(ctx: JobContext, info: dict[str, Any]) -> mldata.TrainData:
    settings = info["settings"]

    def step(message: str) -> None:
        ctx.check_cancelled()
        ctx.log(message)
        ctx.update(message=message)

    ctx.update(progress=1)
    if info["task"] == "network":
        data = mldata.load_network(info["train_path"], info["features"], info["classes"], settings["seed"],
                                   settings.get("benign_cap"), step)
    else:
        data = mldata.load_url(info["train_path"], info["features"], info["classes"], settings["seed"], step)
    ctx.update(progress=LOAD_SHARE, message="Data ready")
    return data


def _record_test_rows(info: dict[str, Any], test: mldata.TestData) -> None:
    """Add the test class counts and the 'test was not sampled' check to the experiment report."""
    rows_in_file = pq.ParquetFile(info["test_path"]).metadata.num_rows
    with SessionLocal() as session:
        exp = session.get(Experiment, info["experiment_id"])
        if exp is None:
            return
        report = dict(exp.report or {})
        report["rows"] = {**report.get("rows", {}), "test": mldata.counts_by_class(test.y, info["classes"])}
        if test.extra_y is not None:
            report["rows"]["extra_test"] = mldata.counts_by_class(test.extra_y, info["classes"])
        report["checks"] = [*report.get("checks", []), leakage.check(
            "test_not_scored", "Test rows left out of the final evaluation", rows_in_file - len(test.y),
            "The test split is scored in full: never sampled, never used before the model is frozen.")]
        exp.report = report
        session.commit()


# ----- database helpers -----------------------------------------------------------------------
def _experiment_info(experiment_id: int) -> dict[str, Any]:
    """Everything the job needs, read once into plain values (no DB objects cross threads)."""
    with SessionLocal() as session:
        exp = session.get(Experiment, experiment_id)
        if exp is None:
            raise ValueError(f"Experiment {experiment_id} not found.")
        fs = session.get(FeatureSet, exp.feature_set_id)
        assert fs is not None
        version = session.get(DatasetVersion, fs.dataset_version_id)
        assert version is not None
        ds = session.get(Dataset, version.dataset_id)
        assert ds is not None
        runs = session.query(Run).filter(Run.experiment_id == exp.id, Run.status == RUN_QUEUED).order_by(Run.id).all()
        if fs.task == "network":
            train_path, test_path, extra_path = version.paths["train"], version.paths["test"], None
            input_note = "CICFlowMeter flow features, raw values (no scaling outside the Pipeline)"
        else:
            train_path, test_path = fs.paths["train"], fs.paths["test"]
            extra_path = fs.paths.get("extra_test")
            input_note = (f"hostname features (extractor {fs.config.get('extractor_version')}); tld_risk at inference "
                          f"comes from feature set #{fs.id}'s stored full-train table")
        extra_name = ((fs.report or {}).get("extra_test") or {}).get("name") if extra_path else None
        return {
            "experiment_id": exp.id, "task": fs.task, "settings": dict(exp.settings),
            "feature_set_id": fs.id, "feature_set_tag": fs.tag, "features": list(fs.feature_names),
            "classes": list(fs.config["classes"]),
            "dataset": {"id": ds.id, "name": ds.name, "version_id": version.id, "version_tag": version.tag},
            "train_path": train_path, "test_path": test_path, "extra_path": extra_path, "extra_name": extra_name,
            "input_note": input_note,
            "runs": [{"id": r.id, "algorithm": r.algorithm, "variant": r.variant, "feature_names": list(r.feature_names)}
                     for r in runs],
        }


def _report(ctx: JobContext, run_id: int, start: float, span: float, fraction: float, message: str) -> None:
    """Move both bars: the job's (whole experiment) and the run's own."""
    ctx.update(progress=int(start + span * fraction), message=f"Run #{run_id}: {message}")
    _set_run(run_id, progress=int(100 * fraction))


def _set_run(run_id: int, **values: Any) -> None:
    with SessionLocal() as session:
        run = session.get(Run, run_id)
        if run is None:
            return
        for key, value in values.items():
            setattr(run, key, value)
        session.commit()


def _close_runs(run_ids: list[int], status: str) -> None:
    """Mark unfinished runs cancelled/failed and delete any half-written model files."""
    with SessionLocal() as session:
        for run in session.query(Run).filter(Run.id.in_(run_ids)).all():
            if run.status in (RUN_QUEUED, RUN_RUNNING):
                run.status = status
                run.finished_at = utcnow()
                shutil.rmtree(run_dir(run.id), ignore_errors=True)
        session.commit()


def mark_stale_runs() -> int:
    """After a restart no job is training, so queued/running runs are marked failed (like jobs)."""
    with SessionLocal() as session:
        stale = session.query(Run).filter(Run.status.in_([RUN_QUEUED, RUN_RUNNING])).all()
        for run in stale:
            run.status, run.error, run.finished_at = RUN_FAILED, "The server restarted during training.", utcnow()
            shutil.rmtree(run_dir(run.id), ignore_errors=True)
        session.commit()
        return len(stale)


def _save_report(experiment_id: int, report: dict[str, Any]) -> None:
    with SessionLocal() as session:
        exp = session.get(Experiment, experiment_id)
        if exp is not None:
            exp.report = report
            session.commit()
