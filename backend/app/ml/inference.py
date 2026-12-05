"""Inference with the ACTIVE registered models: the one door Phases 6, 7 and 8 use.

Three promises, each one a rule from CLAUDE.md:

1. One feature schema per model. `predict` takes column names + rows and REFUSES input whose
   columns are not exactly the model's feature list in the model's order. We could silently
   re-order by name, but a caller that sends the wrong order usually built its features with the
   wrong code, and that bug is better found now than hidden.
2. Same cleaning as training. Phase 2 DROPPED rows with Infinity/NaN (CICFlowMeter writes
   Infinity for zero-duration flows), so the model never saw such values and its median imputer
   never filled them. A row like that is returned as "skipped" with the reason, never guessed.
3. Same features as training. URL hosts become features with the bundle's OWN tld_risk table
   (the full-train table Phase 4's test scores were measured with), never a table from elsewhere.

Models are loaded once and cached per slot. Every call asks the database which model is active
(one small query), so activating another model or saving a threshold reloads it automatically.
"""

from __future__ import annotations

import json
import math
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.pipeline import Pipeline

from app.db import SessionLocal
from app.ml import bundle
from app.models.model_record import ModelRecord
from app.services.cleaning.network import non_finite_rows
from app.services.features.tld_risk import apply_tld_risk
from app.services.features.url import EXTRACTOR_VERSION, extract_host_features

MAX_ROWS = 10_000  # per API request; Phase 7 scores big flow files with predict_frame


class SchemaMismatch(ValueError):
    """The input columns are not the model's feature list (missing, extra or out of order)."""


class NoActiveModel(LookupError):
    """Nothing is active in the requested slot yet."""


@dataclass
class LoadedModel:
    model_id: int
    name: str
    slot: str
    version_key: tuple[Any, ...]  # changes when the model or its threshold changes -> reload
    pipeline: Pipeline
    metadata: dict[str, Any]
    tld_risk: dict[str, Any] | None  # URL models only
    folder: Path | None = None  # registry folder (val_curve.json lives here)


_cache: dict[str, LoadedModel] = {}
_lock = threading.Lock()


# ----- schema ---------------------------------------------------------------------------------
def check_columns(columns: list[str], metadata: dict[str, Any]) -> None:
    """Refuse anything but the exact feature list in the exact order, with a readable reason."""
    expected: list[str] = metadata["feature_names"]
    if list(columns) == expected:
        return
    head = (f"This model needs exactly {len(expected)} columns (feature set #{metadata.get('feature_set_id')}, "
            f"in the stored order); the input has {len(columns)}.")
    missing = [c for c in expected if c not in columns]
    extra = [c for c in columns if c not in expected]
    duplicated = sorted({c for c in columns if list(columns).count(c) > 1})
    parts = []
    if missing:
        parts.append(f"Missing ({len(missing)}): {_short(missing)}.")
    if extra:
        parts.append(f"Extra ({len(extra)}): {_short(extra)}.")
    if duplicated:
        parts.append(f"Repeated: {_short(duplicated)}.")
    if not parts:  # same names, different order
        pos = next(i for i, (got, want) in enumerate(zip(columns, expected)) if got != want)
        parts.append(f"Same columns but in a different order: position {pos + 1} should be '{expected[pos]}', "
                     f"got '{columns[pos]}'.")
    raise SchemaMismatch(f"{head} {' '.join(parts)}")


def _short(names: list[str], limit: int = 8) -> str:
    return ", ".join(names[:limit]) + (f" ... (+{len(names) - limit})" if len(names) > limit else "")


def to_frame(columns: list[str], rows: list[list[Any]]) -> pd.DataFrame:
    """Rows -> float64 frame. "Infinity"/"NaN" text becomes inf/NaN (handled later); other text is refused."""
    if len(rows) > MAX_ROWS:
        raise ValueError(f"At most {MAX_ROWS:,} rows per request; got {len(rows):,}. Send them in chunks.")
    values = np.empty((len(rows), len(columns)), dtype="float64")
    for i, row in enumerate(rows):
        if len(row) != len(columns):
            raise ValueError(f"Row {i + 1} has {len(row)} values but there are {len(columns)} columns.")
        for j, value in enumerate(row):
            values[i, j] = _number(value, i, columns[j])
    return pd.DataFrame(values, columns=columns)


def _number(value: Any, row: int, column: str) -> float:
    if value is None:
        return math.nan
    try:
        return float(value)  # float() understands "Infinity", "-inf", "NaN"
    except (TypeError, ValueError):
        raise ValueError(f"Row {row + 1}, column '{column}': '{value}' is not a number.") from None


# ----- URL features ---------------------------------------------------------------------------
def url_feature_frame(hosts: list[str] | pd.Series, feature_names: list[str], tld_model: dict[str, Any],
                      extractor_version: str | None = None) -> pd.DataFrame:
    """Hostname features exactly as Phase 3 built them, in the model's order.

    The same extractor (`extract_host_features`) and the same lookup (`apply_tld_risk`) as the
    feature-set job, with the table passed in, so the scanner cannot drift from training.
    """
    # None = today's extractor. Callers scoring with a saved model pass the model's own version.
    frame = pd.DataFrame([extract_host_features(h, extractor_version or EXTRACTOR_VERSION) for h in hosts])
    frame["tld_risk"] = apply_tld_risk(frame["tld"], tld_model)
    return frame[feature_names].astype("float64").reset_index(drop=True)


def url_features(hosts: list[str]) -> tuple[list[str], list[list[float]]]:
    """For Phase 6: (columns, rows) for the ACTIVE URL model, ready for `predict(SLOT_URL, ...)`."""
    from app.models.model_record import SLOT_URL

    model = get_active(SLOT_URL)
    if model.tld_risk is None:
        raise RuntimeError(f"Model #{model.model_id} has no tld_risk table; register it again.")
    frame = url_feature_frame(hosts, model.metadata["feature_names"], model.tld_risk["inference"],
                              model.metadata.get("extractor_version") or "host-v1")
    return list(frame.columns), frame.to_numpy().tolist()


# ----- loading + cache ------------------------------------------------------------------------
def load_registered(folder: Path) -> tuple[Pipeline, dict[str, Any], dict[str, Any] | None]:
    pipeline, metadata = bundle.load_bundle(folder)
    tld_path = folder / bundle.TLD_FILE
    tld = json.loads(tld_path.read_text(encoding="utf-8")) if tld_path.exists() else None
    return pipeline, metadata, tld


def get_active(slot: str) -> LoadedModel:
    with SessionLocal() as session:
        record = session.query(ModelRecord).filter(ModelRecord.slot == slot, ModelRecord.is_active.is_(True)).first()
        if record is None:
            raise NoActiveModel(f"No model is active in slot '{slot}'. Activate one on the Models page.")
        key = (record.id, record.activated_at, (record.meta or {}).get("threshold"))
        model_id, name, folder = record.id, record.name, Path(record.bundle_path)
    with _lock:
        cached = _cache.get(slot)
        if cached is not None and cached.version_key == key:
            return cached
        pipeline, metadata, tld = load_registered(folder)
        loaded = LoadedModel(model_id, name, slot, key, pipeline, metadata, tld, folder)
        _cache[slot] = loaded
        return loaded


def invalidate(slot: str | None = None) -> None:
    """Forget cached models (all slots, or one). The next call loads from disk again."""
    with _lock:
        if slot is None:
            _cache.clear()
        else:
            _cache.pop(slot, None)


# ----- predict --------------------------------------------------------------------------------
def score_rows(pipeline: Pipeline, metadata: dict[str, Any], X: pd.DataFrame) -> list[dict[str, Any]]:
    """Label + score per row of an already-checked, finite frame (model order)."""
    if len(X) == 0:
        return []
    labels, proba = bundle.predict(pipeline, metadata, X)
    classes: list[str] = metadata["classes"]
    anomaly = metadata.get("kind") == "anomaly"
    out = []
    for i, label in enumerate(labels):
        if anomaly:
            out.append({"label": label, "score": float(proba[i, 1]), "probabilities": None})
            continue
        probs = {c: float(proba[i, k]) for k, c in enumerate(classes)}
        # Binary: the score is P(positive class) so it can be compared with the threshold.
        score = float(proba[i, 1]) if len(classes) == 2 else probs[label]
        out.append({"label": label, "score": score, "probabilities": probs})
    return out


def predict_with(model: LoadedModel, columns: list[str], rows: list[list[Any]]) -> dict[str, Any]:
    check_columns(columns, model.metadata)
    frame = to_frame(columns, rows)
    bad = non_finite_rows(frame, columns)  # the SAME function Phase 2 cleaning used
    scored = iter(score_rows(model.pipeline, model.metadata, frame[~bad]))
    results = []
    for i in range(len(frame)):
        if bad[i]:
            cols = [c for c in columns if not np.isfinite(frame.at[i, c])]
            results.append({"row": i, "label": None, "score": None, "probabilities": None,
                            "skipped": f"not scored: non-finite value (Infinity/NaN) in {_short(cols, 3)}; "
                                       "training dropped such rows, so the model has never seen them"})
        else:
            results.append({"row": i, **next(scored), "skipped": None})
    return {
        "model_id": model.model_id, "model_name": model.name, "slot": model.slot,
        "classes": model.metadata["classes"], "threshold": model.metadata.get("threshold"),
        "scored": int((~bad).sum()), "skipped": int(bad.sum()), "results": results,
    }


@dataclass
class FramePrediction:
    """Arrays, one entry per input row. Not-scored rows: label None, index -1, score/proba NaN."""

    labels: np.ndarray  # object: class name or None
    label_index: np.ndarray  # int: position in metadata["classes"], -1 = not scored
    scores: np.ndarray  # float: the same "score" predict_with returns
    proba: np.ndarray  # (rows, classes) float
    not_scored: np.ndarray  # bool


def predict_frame(model: LoadedModel, frame: pd.DataFrame) -> FramePrediction:
    """`predict_with` for big frames (Phase 7 analyses 658k flows): the SAME checks (exact
    column list in order, Infinity/NaN rows not scored) and the same scores, but numpy arrays
    instead of one dict per row. A test checks both give identical labels and scores."""
    columns = list(frame.columns)
    check_columns(columns, model.metadata)
    X = frame.astype("float64").reset_index(drop=True)
    bad = non_finite_rows(X, columns)
    classes: list[str] = model.metadata["classes"]
    n = len(X)
    labels = np.full(n, None, dtype=object)
    index = np.full(n, -1, dtype=np.int64)
    scores = np.full(n, np.nan)
    proba = np.full((n, len(classes)), np.nan)
    if (~bad).any():
        names, p = bundle.predict(model.pipeline, model.metadata, X[~bad])
        idx = np.array([classes.index(name) for name in names], dtype=np.int64)
        if model.metadata.get("kind") == "anomaly" or len(classes) == 2:
            row_scores = p[:, 1]
        else:
            row_scores = p[np.arange(len(idx)), idx]
        labels[~bad], index[~bad], scores[~bad], proba[~bad] = names, idx, row_scores, p
    return FramePrediction(labels, index, scores, proba, bad)


def predict(slot: str, columns: list[str], rows: list[list[Any]]) -> dict[str, Any]:
    """Score rows with the active model of `slot`. Raises NoActiveModel / SchemaMismatch / ValueError."""
    return predict_with(get_active(slot), columns, rows)
