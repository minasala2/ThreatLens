"""A trained model on disk: `model.joblib` (the whole Pipeline) + `metadata.json`.

The metadata is the model's contract. It records the exact feature list and order, the class
names, the decision threshold, the seed and the metrics, so Phase 5 can register the model and
Phases 6-7 can use it without retraining, and so inference can REFUSE input that does not fit
(one feature schema per model: a CIC-IDS2017 model must never silently score UNSW-NB15 columns).

joblib compress=3: a fully grown Random Forest is mostly repeated tree arrays, which compress
well; level 3 is a good size/speed trade-off (saving and loading stay a few seconds).
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.pipeline import Pipeline

MODEL_FILE = "model.joblib"
METADATA_FILE = "metadata.json"
# Extra files a REGISTERED bundle has (Phase 5), next to the two above.
CARD_FILE = "MODEL_CARD.md"
SMOKE_FILE = "smoke_rows.parquet"  # 100 test rows + the scores the model gave them at registration
TLD_FILE = "tld_risk.json"  # URL only: the full-train table (inference) + the fit-only table (tuner)
CURVE_FILE = "val_curve.json"  # URL only: precision / recall / FPR per threshold, on VALIDATION
COMPRESS = 3
BUNDLE_FORMAT = 1


def save_bundle(folder: Path, pipeline: Pipeline, metadata: dict[str, Any]) -> int:
    """Write both files; returns the model file size in bytes. A failure leaves no half bundle."""
    folder.mkdir(parents=True, exist_ok=True)
    try:
        joblib.dump(pipeline, folder / MODEL_FILE, compress=COMPRESS)
        size = (folder / MODEL_FILE).stat().st_size
        meta = {**metadata, "bundle_format": BUNDLE_FORMAT, "model_file": MODEL_FILE, "model_size_bytes": size}
        (folder / METADATA_FILE).write_text(json.dumps(meta, indent=2, default=_json_default), encoding="utf-8")
    except BaseException:
        shutil.rmtree(folder, ignore_errors=True)
        raise
    return size


def load_bundle(folder: Path) -> tuple[Pipeline, dict[str, Any]]:
    metadata = json.loads((folder / METADATA_FILE).read_text(encoding="utf-8"))
    return joblib.load(folder / MODEL_FILE), metadata


def check_input(frame: pd.DataFrame, metadata: dict[str, Any]) -> pd.DataFrame:
    """Return the model inputs in the model's order, or refuse with a readable message.

    Missing feature columns -> refuse (we never invent values for a feature the model relies on).
    Extra columns (a label, an IP address) are ignored: only the listed features reach the model.
    """
    features: list[str] = metadata["feature_names"]
    missing = [f for f in features if f not in frame.columns]
    if missing:
        shown = ", ".join(missing[:5]) + (" ..." if len(missing) > 5 else "")
        raise ValueError(
            f"This model needs {len(features)} features from feature set #{metadata.get('feature_set_id')}; "
            f"the input lacks {len(missing)}: {shown}. Use data with the same feature schema."
        )
    return frame[features].astype("float32")


def predict(pipeline: Pipeline, metadata: dict[str, Any], frame: pd.DataFrame) -> tuple[list[str], np.ndarray]:
    """Class names and scores for each row, using the stored threshold for binary models.

    Classifiers return predict_proba. Anomaly models (Isolation Forest) have no probabilities:
    they return [Benign, Attack] columns of the anomaly score, flagged when score >= threshold.
    """
    X = check_input(frame, metadata)
    classes: list[str] = metadata["classes"]
    threshold = metadata.get("threshold")
    if metadata.get("kind") == "anomaly":
        scores = -pipeline.score_samples(X)
        index = (scores >= threshold).astype(int)
        return [classes[i] for i in index], np.column_stack([-scores, scores])
    proba = pipeline.predict_proba(X)
    if len(classes) == 2 and threshold is not None:
        index = (proba[:, 1] >= threshold).astype(int)
    else:
        index = proba.argmax(axis=1)
    return [classes[i] for i in index], proba


def _json_default(value: Any) -> Any:
    if isinstance(value, (np.integer,)):
        return int(value)
    if isinstance(value, (np.floating,)):
        return float(value)
    raise TypeError(f"Not JSON serialisable: {type(value).__name__}")
