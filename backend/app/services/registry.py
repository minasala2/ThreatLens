"""Model Registry: promote a finished run to a registered model, activate it, tune its threshold.

Registering is a background job because it re-reads the test split (658,513 rows for CIC):

  1. copy      the run's model.joblib + metadata.json into registry/run-<id>/ (no retraining)
  2. tld       URL only: tld_risk.json = the full-train table (inference; it is what Phase 4's test
               scores were measured with) + the fit-only table rebuilt from the run's seed (the
               table validation and the threshold used; kept for the tuner only)
  3. features  URL only: features rebuilt from every test / extra-test HOST with that table must
               equal the stored Phase 4 feature files exactly, value for value
  4. test      the COPY re-scores the full test split; its confusion matrix must equal the run's
               stored one cell for cell. Nothing is chosen here (model and threshold are frozen);
               it only proves the copy is the same model fed the same features
  5. smoke     100 stratified test rows + their scores -> smoke_rows.parquet (checked at activation)
  6. curve     URL only: validation rebuilt with Phase 4's own loader; its macro-F1 at the stored
               threshold must equal the run's stored validation macro-F1; then the
               precision/recall/FPR curve is saved for the tuner. The tuner never sees test.
  7. card      MODEL_CARD.md, metadata.json extended, one row in the `models` table

Any failed check deletes the half-written folder and fails the job with the reason.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix, f1_score, roc_curve
from sqlalchemy import update

from app.config import get_settings
from app.db import SessionLocal, utcnow
from app.jobs.runner import JobContext
from app.ml import algorithms, bundle, inference
from app.ml import data as mldata
from app.models.dataset import Dataset, DatasetVersion
from app.models.experiment import RUN_SUCCEEDED, Experiment, Run
from app.models.feature_set import FeatureSet
from app.models.model_record import SLOT_ANOMALY, SLOT_NETWORK, SLOT_URL, ModelRecord
from app.services.features.tld_risk import apply_tld_risk, fit_tld_risk
from app.services.model_card import build_card

JOB_TYPE = "register_model"
SMOKE_ROWS = 100
SCORE_TOLERANCE = 1e-6
CURVE_POINTS = 400
# The two free-hosting groups that landed in the URL test split (Phase 4 known issue): all
# phishing, all caught. Test macro-F1 without them is the honest URL estimate.
FREE_HOSTING_GROUPS = ("web.app", "firebaseapp.com")
TLD_NOTE = ("Validation and the threshold used a tld_risk table fitted on the fit rows only (re-fit at training time); "
            "the test split and inference use the full-train table of the feature set. Unseen suffixes get the prior.")


class RegistryError(ValueError):
    """A run that cannot be registered, or a model that cannot be activated; the message says why."""


def registry_dir() -> Path:
    return get_settings().data_dir / "models" / "registry"


def slot_for(task: str, algorithm: str) -> str:
    if task == "network":
        return SLOT_ANOMALY if algorithms.is_anomaly(algorithm) else SLOT_NETWORK
    if task == "phishing_url":
        return SLOT_URL
    raise RegistryError(f"Task '{task}' has no activation slot in this version.")


# ----- eligibility ----------------------------------------------------------------------------
def check_registrable(session: Any, run: Run | None, run_id: int) -> None:
    """Refuse early (before a job starts) with a message the GUI can show."""
    if run is None:
        raise RegistryError(f"Run {run_id} not found.")
    if run.status != RUN_SUCCEEDED:
        raise RegistryError(f"Run #{run.id} is {run.status}; only succeeded runs can be registered.")
    if not run.artifacts_path or not (Path(run.artifacts_path) / bundle.MODEL_FILE).exists():
        raise RegistryError(f"Run #{run.id} has no saved model files.")
    if session.query(ModelRecord).filter(ModelRecord.run_id == run.id).first():
        raise RegistryError(f"Run #{run.id} is already registered.")
    exp = session.get(Experiment, run.experiment_id)
    slot_for(exp.task if exp else "", run.algorithm)


def eligible_runs(session: Any) -> list[dict[str, Any]]:
    registered = {r for (r,) in session.query(ModelRecord.run_id).all()}
    rows = (session.query(Run, Experiment).join(Experiment, Experiment.id == Run.experiment_id)
            .filter(Run.status == RUN_SUCCEEDED, Experiment.task.in_(("network", "phishing_url")))
            .order_by(Run.id.desc()).all())
    out = []
    for run, exp in rows:
        if run.id in registered or not run.artifacts_path:
            continue
        metrics = run.metrics or {}
        out.append({
            "run_id": run.id, "experiment_id": exp.id, "experiment_name": exp.name, "task": exp.task,
            "algorithm": run.algorithm, "algorithm_label": algorithms.ALGORITHMS[run.algorithm].label,
            "variant": run.variant, "slot": slot_for(exp.task, run.algorithm),
            "test_macro_f1": (metrics.get("test") or {}).get("macro_f1"),
            "size_bytes": metrics.get("model_size_bytes"), "finished_at": run.finished_at,
        })
    return out


# ----- the registration job -------------------------------------------------------------------
def register_model(ctx: JobContext, params: dict[str, Any]) -> dict[str, Any]:
    info = _run_info(int(params["run_id"]))
    folder = registry_dir() / f"run-{info['run_id']}"
    if folder.exists():  # left over from a failed attempt (the DB says it is not registered)
        shutil.rmtree(folder)
    try:
        return _register(ctx, info, folder, params.get("name"))
    except BaseException:
        shutil.rmtree(folder, ignore_errors=True)
        raise


def _register(ctx: JobContext, info: dict[str, Any], folder: Path, name: str | None) -> dict[str, Any]:
    def step(progress: int, message: str) -> None:
        ctx.check_cancelled()
        ctx.update(progress=progress, message=message)
        ctx.log(message)

    run_id, task = info["run_id"], info["task"]
    step(5, f"Copying the bundle of run #{run_id} (no retraining)")
    folder.mkdir(parents=True)
    for file in (bundle.MODEL_FILE, bundle.METADATA_FILE):
        shutil.copy2(Path(info["artifacts_path"]) / file, folder / file)
    pipeline, meta = bundle.load_bundle(folder)
    features: list[str] = meta["feature_names"]
    if meta.get("run_id") != run_id or features != info["feature_names"]:
        raise RegistryError("The bundle's metadata does not match the run (run id or feature list differ).")

    tld = None
    if task == "phishing_url":
        step(10, "Saving the tld_risk tables (full-train for inference, fit-only for the tuner)")
        tld = _tld_tables(info)
        (folder / bundle.TLD_FILE).write_text(json.dumps(tld, indent=2), encoding="utf-8")

    step(20, "Reading the full test split")
    test = mldata.load_test(task, info["test_path"], features, info["fs_classes"])
    if tld is not None:
        step(30, "Rebuilding URL features from the hosts with the bundle's table")
        _check_url_features(info, features, tld["inference"], ctx)

    step(45, f"Re-scoring {len(test.y):,} test rows with the copied model")
    y_true, y_pred, scores = _score_test(pipeline, meta, test, info["fs_classes"])
    stored = np.asarray(info["test_metrics"]["confusion"]["counts"])
    got = confusion_matrix(y_true, y_pred, labels=list(range(len(meta["classes"]))))
    if not np.array_equal(got, stored):
        raise RegistryError(f"The copied model does not reproduce run #{run_id}'s test confusion matrix "
                            f"(stored {stored.tolist()}, now {got.tolist()}). Registration stopped.")
    ctx.log(f"Confusion matrix reproduced exactly: {got.tolist()}")

    step(65, f"Saving {SMOKE_ROWS} stratified smoke-test rows")
    _write_smoke_rows(folder, test.X[features], y_true, scores, meta, int(meta.get("seed", 42)))

    summary = _metrics_summary(info, meta)
    if task == "phishing_url":
        step(75, "Rebuilding validation (fit-only tld table) for the threshold tuner")
        curve = _validation_curve(info, pipeline, meta, tld, ctx)
        (folder / bundle.CURVE_FILE).write_text(json.dumps(curve), encoding="utf-8")
        summary["test_macro_f1_without_free_hosting"] = _without_free_hosting(info, y_true, y_pred)

    step(90, "Writing metadata and the model card")
    slot = slot_for(task, info["algorithm"])
    meta = _registry_metadata(meta, info, slot, summary)
    with SessionLocal() as session:
        record = ModelRecord(name=name or _default_name(info), task=task, slot=slot, run_id=run_id,
                             bundle_path=str(folder), meta={}, metrics_summary=summary,
                             size_bytes=(folder / bundle.MODEL_FILE).stat().st_size)
        session.add(record)
        session.flush()
        meta["model_id"], meta["model_name"] = record.id, record.name
        _write_metadata(folder, meta)
        (folder / bundle.CARD_FILE).write_text(build_card(meta, summary), encoding="utf-8")
        record.meta = meta
        session.commit()
        model_id = record.id
    ctx.log(f"Registered as model #{model_id} in slot {slot}")
    return {"model_id": model_id, "slot": slot}


def _default_name(info: dict[str, Any]) -> str:
    task = "Network" if info["task"] == "network" else "URL"
    variant = " (no subdomain_count)" if info["variant"] == "without_subdomain_count" else ""
    return f"{task} {algorithms.ALGORITHMS[info['algorithm']].label}{variant} - run #{info['run_id']}"


# ----- steps ----------------------------------------------------------------------------------
def _tld_tables(info: dict[str, Any]) -> dict[str, Any]:
    full = (info["fs_config"] or {}).get("tld_risk")
    if not full or "table" not in full:
        raise RegistryError(f"Feature set #{info['feature_set_id']} has no stored tld_risk table.")
    train = pd.read_parquet(info["train_path"], columns=["tld", "_domain", "label"])
    is_val = mldata.url_validation_mask(train["_domain"], train["label"], info["seed"])
    fit = ~is_val
    fit_only = fit_tld_risk(train["tld"][fit], train["label"][fit].astype(str) == "phishing")
    keep = ("prior", "smoothing", "table", "rows")
    return {
        "inference": {k: full[k] for k in keep},
        "fit_only": fit_only,
        "note": TLD_NOTE,
    }


def _check_url_features(info: dict[str, Any], features: list[str], table: dict[str, Any], ctx: JobContext) -> None:
    """Rebuilt features == Phase 4's stored features, for every test and extra-test host."""
    for split in ("test", "extra_test"):
        path = info["test_path"] if split == "test" else info["extra_path"]
        if not path:
            continue
        stored = pd.read_parquet(path, columns=["host", *features])
        # Rebuild with the extractor the FEATURE SET used (old sets: host-v1), not today's default.
        version = (info["fs_config"] or {}).get("extractor_version") or "host-v1"
        rebuilt = inference.url_feature_frame(stored["host"], features, table, version)
        expected = stored[features].astype("float64").reset_index(drop=True)
        diff = ~np.isclose(rebuilt.to_numpy(), expected.to_numpy(), rtol=0, atol=1e-9)
        if diff.any():
            r, c = map(int, np.argwhere(diff)[0])
            raise RegistryError(f"URL features rebuilt from the {split} hosts differ from Phase 4's: host "
                                f"'{stored['host'].iloc[r]}', {features[c]} = {rebuilt.iat[r, c]} vs {expected.iat[r, c]} "
                                f"({int(diff.any(axis=1).sum())} rows differ).")
        ctx.log(f"URL features of {len(stored):,} {split} hosts rebuilt with the bundle's table: identical")


def _score_test(pipeline: Any, meta: dict[str, Any], test: mldata.TestData,
                fs_classes: list[str]) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """(true index, predicted index, scores) in the MODEL's class list (Benign/Attack for anomaly)."""
    labels, scores = bundle.predict(pipeline, meta, test.X)
    model_classes: list[str] = meta["classes"]
    y_pred = np.array([model_classes.index(c) for c in labels], dtype="int64")
    y_true = test.y
    if meta.get("kind") == "anomaly":  # Phase 4 scored the detector as Benign vs Attack
        y_true = (test.y != fs_classes.index("Benign")).astype("int64")
    return y_true, y_pred, np.asarray(scores, dtype="float64")


def _write_smoke_rows(folder: Path, X: pd.DataFrame, y_true: np.ndarray, scores: np.ndarray,
                      meta: dict[str, Any], seed: int) -> None:
    """Up to 100 rows, the same number from each true class (rare classes must be in the check)."""
    rng = np.random.default_rng(seed)
    classes = np.unique(y_true)
    per_class = SMOKE_ROWS // len(classes)
    picked = np.concatenate([
        rng.choice(np.flatnonzero(y_true == c), size=min(per_class, int((y_true == c).sum())), replace=False)
        for c in classes
    ])
    picked.sort()
    frame = X.iloc[picked].reset_index(drop=True).copy()
    for k in range(scores.shape[1]):
        frame[f"_score_{k}"] = scores[picked, k]
    frame["_true"] = y_true[picked]
    frame.to_parquet(folder / bundle.SMOKE_FILE, index=False)


def _validation_curve(info: dict[str, Any], pipeline: Any, meta: dict[str, Any], tld: dict[str, Any] | None,
                      ctx: JobContext) -> dict[str, Any]:
    features: list[str] = meta["feature_names"]
    data = mldata.load_url(info["train_path"], features, info["fs_classes"], info["seed"], ctx.log)
    if tld is not None and "tld_risk" in features:
        # The fit-only table we saved must give exactly the validation features Phase 4 used.
        val_hosts = _validation_tlds(info)
        ours = apply_tld_risk(val_hosts, tld["fit_only"]).astype("float32")
        if not np.array_equal(ours, data.X_val["tld_risk"].to_numpy()):
            raise RegistryError("The rebuilt fit-only tld_risk table does not reproduce Phase 4's validation features.")
    proba = pipeline.predict_proba(data.X_val[features])[:, 1]
    threshold = float(info["threshold"])
    pred = (proba >= threshold).astype("int64")
    macro = round(float(f1_score(data.y_val, pred, average="macro", zero_division=0)), 6)
    stored = info["validation_macro_f1"]
    if abs(macro - stored) > SCORE_TOLERANCE:
        raise RegistryError(f"Rebuilt validation macro-F1 {macro} differs from run #{info['run_id']}'s stored "
                            f"{stored}; the validation split was not reproduced, so the tuner would be wrong.")
    ctx.log(f"Validation rebuilt: {len(data.y_val):,} rows, macro-F1 {macro} = stored {stored}")
    return threshold_curve(data.y_val, proba, threshold)


def _validation_tlds(info: dict[str, Any]) -> pd.Series:
    train = pd.read_parquet(info["train_path"], columns=["tld", "_domain", "label"])
    is_val = mldata.url_validation_mask(train["_domain"], train["label"], info["seed"])
    return train["tld"][is_val].reset_index(drop=True)


def threshold_curve(y: np.ndarray, proba: np.ndarray, phase4_threshold: float) -> dict[str, Any]:
    """Precision / recall / FPR / F1 when "phishing" means score >= threshold, thinned for the slider.

    roc_curve gives every distinct threshold with its TPR (= recall) and FPR; precision follows
    from the counts. Points are sorted by threshold so a slider can walk through them.
    """
    positives, negatives = int((y == 1).sum()), int((y == 0).sum())
    fpr, tpr, thr = roc_curve(y, proba, drop_intermediate=False)
    keep = np.isfinite(thr)  # the first point (threshold = +inf) flags nothing
    fpr, tpr, thr = fpr[keep], tpr[keep], thr[keep]
    index = np.unique(np.linspace(0, len(thr) - 1, min(CURVE_POINTS, len(thr))).round().astype(int))
    at_phase4 = int(np.flatnonzero(thr >= phase4_threshold)[-1]) if (thr >= phase4_threshold).any() else 0
    index = np.unique(np.append(index, at_phase4))
    points = [_point(float(thr[i]), float(tpr[i]), float(fpr[i]), positives, negatives) for i in index]
    points.sort(key=lambda p: p["threshold"])
    return {"split": "validation", "rows": int(len(y)), "positives": positives, "negatives": negatives,
            "phase4_threshold": phase4_threshold, "points": points}


def _point(threshold: float, recall: float, fpr: float, positives: int, negatives: int) -> dict[str, float]:
    tp, fp = recall * positives, fpr * negatives
    precision = tp / (tp + fp) if tp + fp > 0 else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall > 0 else 0.0
    r = lambda v: round(v, 6)  # noqa: E731
    return {"threshold": threshold, "precision": r(precision), "recall": r(recall), "fpr": r(fpr), "f1": r(f1)}


def _without_free_hosting(info: dict[str, Any], y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, Any]:
    domains = pd.read_parquet(info["test_path"], columns=["_domain"])["_domain"].astype(str).to_numpy()
    keep = ~np.isin(domains, FREE_HOSTING_GROUPS)
    return {"groups_removed": list(FREE_HOSTING_GROUPS), "rows_removed": int((~keep).sum()),
            "macro_f1": round(float(f1_score(y_true[keep], y_pred[keep], average="macro", zero_division=0)), 6)}


def _metrics_summary(info: dict[str, Any], meta: dict[str, Any]) -> dict[str, Any]:
    test = info["test_metrics"]
    per_class = test.get("per_class", [])
    weakest = min(per_class, key=lambda c: c["precision"]) if per_class else None
    return {
        "test_macro_f1": test.get("macro_f1"),
        "validation_macro_f1": info["validation_macro_f1"],
        "per_class": [{k: c[k] for k in ("class", "precision", "recall", "f1", "support")} for c in per_class],
        "confusion": test.get("confusion", {}).get("counts"),
        "lowest_precision": weakest and {k: weakest[k] for k in ("class", "precision", "recall")},
        "extra_test": (meta.get("metrics") or {}).get("extra_test"),
        "detection_by_class": (meta.get("metrics") or {}).get("detection_by_class"),
        "threshold_phase4": info["threshold"],
    }


def _registry_metadata(meta: dict[str, Any], info: dict[str, Any], slot: str, summary: dict[str, Any]) -> dict[str, Any]:
    val = info["validation_metrics"]
    return {
        **meta,
        "source_run_id": info["run_id"],
        "slot": slot,
        "feature_set_id": info["feature_set_id"],
        "extractor_version": (info["fs_config"] or {}).get("extractor_version"),
        "threshold_phase4": meta.get("threshold"),
        "threshold_source": "Training: F1-best on validation" if meta.get("threshold") is not None else meta.get("threshold_rule"),
        "tld_risk_note": TLD_NOTE if info["task"] == "phishing_url" else None,
        "metrics": {**(meta.get("metrics") or {}),
                    "validation": {k: val.get(k) for k in ("macro_f1", "weighted_f1", "per_class", "rows") if k in val},
                    "test_macro_f1_without_free_hosting": summary.get("test_macro_f1_without_free_hosting")},
        "registered_at": utcnow().isoformat(),
        "registry_files": [bundle.MODEL_FILE, bundle.METADATA_FILE, bundle.CARD_FILE, bundle.SMOKE_FILE]
        + ([bundle.TLD_FILE, bundle.CURVE_FILE] if info["task"] == "phishing_url" else []),
    }


def _write_metadata(folder: Path, meta: dict[str, Any]) -> None:
    """Write via a temp file + rename so a crash never leaves half a metadata.json."""
    tmp = folder / (bundle.METADATA_FILE + ".tmp")
    tmp.write_text(json.dumps(meta, indent=2, default=str), encoding="utf-8")
    tmp.replace(folder / bundle.METADATA_FILE)


def _run_info(run_id: int) -> dict[str, Any]:
    """Everything the job needs, read once into plain values (no DB objects cross threads)."""
    with SessionLocal() as session:
        run = session.get(Run, run_id)
        check_registrable(session, run, run_id)
        assert run is not None
        exp = session.get(Experiment, run.experiment_id)
        fs = session.get(FeatureSet, exp.feature_set_id) if exp else None
        version = session.get(DatasetVersion, fs.dataset_version_id) if fs else None
        ds = session.get(Dataset, version.dataset_id) if version else None
        if exp is None or fs is None or version is None or ds is None:
            raise RegistryError(f"Run #{run_id}'s feature set or dataset no longer exists.")
        if fs.task == "network":
            train_path, test_path, extra_path = version.paths["train"], version.paths["test"], None
        else:
            train_path, test_path, extra_path = fs.paths["train"], fs.paths["test"], fs.paths.get("extra_test")
        metrics = run.metrics or {}
        return {
            "run_id": run.id, "task": fs.task, "algorithm": run.algorithm, "variant": run.variant,
            "feature_names": list(run.feature_names), "artifacts_path": run.artifacts_path,
            "threshold": run.threshold, "seed": int(exp.settings.get("seed", 42)),
            "feature_set_id": fs.id, "fs_config": dict(fs.config or {}), "fs_classes": list(fs.config["classes"]),
            "dataset": {"id": ds.id, "name": ds.name, "version_tag": version.tag},
            "train_path": train_path, "test_path": test_path, "extra_path": extra_path,
            "test_metrics": metrics.get("test") or {}, "validation_metrics": metrics.get("validation") or {},
            "validation_macro_f1": (metrics.get("validation") or {}).get("macro_f1"),
        }


# ----- activation -----------------------------------------------------------------------------
def smoke_test(folder: Path, pipeline: Any, meta: dict[str, Any]) -> int:
    """Re-score the saved smoke rows: scores within 1e-6 and the same labels, or raise."""
    path = folder / bundle.SMOKE_FILE
    if not path.exists():
        raise RegistryError("The bundle has no smoke-test rows; register the run again.")
    rows = pd.read_parquet(path)
    features: list[str] = meta["feature_names"]
    expected = rows[[c for c in rows.columns if c.startswith("_score_")]].to_numpy()
    labels, scores = bundle.predict(pipeline, meta, rows[features])
    scores = np.asarray(scores, dtype="float64")
    if scores.shape != expected.shape or not np.allclose(scores, expected, rtol=0, atol=SCORE_TOLERANCE):
        worst = float(np.abs(scores - expected).max()) if scores.shape == expected.shape else float("nan")
        raise RegistryError(f"Smoke test failed: the model's scores on the {len(rows)} saved test rows changed "
                            f"(largest difference {worst:.3g}). The model file may be damaged.")
    # Labels follow from the expected scores with the CURRENT threshold (the tuner may have moved it).
    want = _labels_from_scores(expected, meta)
    if list(labels) != want:
        bad = sum(a != b for a, b in zip(labels, want))
        raise RegistryError(f"Smoke test failed: {bad} of {len(rows)} saved test rows got a different label.")
    return len(rows)


def _labels_from_scores(scores: np.ndarray, meta: dict[str, Any]) -> list[str]:
    classes: list[str] = meta["classes"]
    threshold = meta.get("threshold")
    if meta.get("kind") == "anomaly":
        index = (scores[:, 1] >= threshold).astype(int)
    elif len(classes) == 2 and threshold is not None:
        index = (scores[:, 1] >= threshold).astype(int)
    else:
        index = scores.argmax(axis=1)
    return [classes[i] for i in index]


def activate(model_id: int) -> int:
    """Smoke-test the model, then make it the only active one in its slot. Returns smoke rows checked."""
    with SessionLocal() as session:
        record = session.get(ModelRecord, model_id)
        if record is None:
            raise LookupError(f"Model {model_id} not found.")
        folder, slot = Path(record.bundle_path), record.slot
    try:
        pipeline, meta, _ = inference.load_registered(folder)  # fresh from disk, not the cache
    except Exception as exc:
        raise RegistryError(f"Model #{model_id} cannot be loaded ({type(exc).__name__}: {exc}). Activation stopped.") from exc
    checked = smoke_test(folder, pipeline, meta)
    with SessionLocal() as session:
        # Switch the old one off first, so the "one active per slot" index never sees two.
        session.execute(update(ModelRecord).where(ModelRecord.slot == slot, ModelRecord.id != model_id)
                        .values(is_active=False))
        session.flush()
        record = session.get(ModelRecord, model_id)
        assert record is not None
        record.is_active, record.activated_at = True, utcnow()
        session.commit()
    inference.invalidate(slot)
    return checked


# ----- threshold tuner (phishing_url only) ----------------------------------------------------
def read_curve(record: ModelRecord) -> dict[str, Any]:
    if record.slot != SLOT_URL:
        raise RegistryError("The threshold tuner is available for phishing URL models only.")
    path = Path(record.bundle_path) / bundle.CURVE_FILE
    if not path.exists():
        raise RegistryError("This model has no validation curve; register the run again.")
    return json.loads(path.read_text(encoding="utf-8"))


def save_threshold(model_id: int, threshold: float) -> dict[str, Any]:
    if not 0.0 < threshold < 1.0:
        raise RegistryError("The threshold must be between 0 and 1.")
    with SessionLocal() as session:
        record = session.get(ModelRecord, model_id)
        if record is None:
            raise LookupError(f"Model {model_id} not found.")
        curve = read_curve(record)
        folder = Path(record.bundle_path)
        meta = json.loads((folder / bundle.METADATA_FILE).read_text(encoding="utf-8"))
        point = point_at(curve, threshold)
        meta["threshold"] = threshold
        meta["threshold_source"] = (f"tuned on validation ({utcnow().date().isoformat()}): precision {point['precision']:.3f}, "
                                    f"recall {point['recall']:.3f}, FPR {point['fpr']:.3f}")
        _write_metadata(folder, meta)
        (folder / bundle.CARD_FILE).write_text(build_card(meta, record.metrics_summary or {}), encoding="utf-8")
        record.meta = meta
        session.commit()
        slot = record.slot
    inference.invalidate(slot)
    return point


def point_at(curve: dict[str, Any], threshold: float) -> dict[str, float]:
    """The curve point a threshold behaves like: the lowest stored threshold that is >= it."""
    points = curve["points"]
    for p in points:
        if p["threshold"] >= threshold:
            return p
    return points[-1]
