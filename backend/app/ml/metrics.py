"""Honest metrics: per class first, averages second, accuracy last.

Why not accuracy alone? 85 % of the network test rows are Benign, so a model that answers
"Benign" for everything scores 85 % accuracy and catches nothing. Per-class recall shows that
immediately (PortScan recall 0.00), and macro-F1 (the plain average of the class F1 scores)
gives a 555-row PortScan class the same say as 558,731 Benign rows.

- precision: of the rows predicted as this class, the share that really are.
- recall:    of the rows that really are this class, the share the model found.
- F1:        2PR / (P + R), high only if both are high.
- support:   how many test rows of this class exist (a recall on 555 rows is less certain
             than one on 558,731 rows).
- PR-AUC:    area under the precision-recall curve (average precision), threshold-free.
- ROC-AUC:   one-vs-rest: the chance that a random row of the class gets a higher score than a
             random row of any other class. With 85 % Benign it looks high easily; PR-AUC is
             the stricter of the two for rare classes.
"""

from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_recall_fscore_support,
    roc_auc_score,
    roc_curve,
)

# Curves are thinned to at most this many points: enough for a smooth chart, small enough to
# store in the runs table (the full curve of 658,513 test rows has ~100,000 points).
CURVE_POINTS = 150
from sklearn.pipeline import Pipeline


def classification_metrics(y_true: np.ndarray, y_pred: np.ndarray, proba: np.ndarray,
                           classes: list[str], curves: bool = False) -> dict[str, Any]:
    """Everything the run page shows for one split. `proba` has one column per class
    (any score where higher = more likely that class works: AUCs only use the ranking).

    curves=True adds thinned ROC and PR curve points (test only; validation does not need them).
    """
    labels = list(range(len(classes)))
    p, r, f, s = precision_recall_fscore_support(y_true, y_pred, labels=labels, zero_division=0)
    counts = confusion_matrix(y_true, y_pred, labels=labels)
    row_sums = counts.sum(axis=1, keepdims=True)
    normalised = np.divide(counts, row_sums, out=np.zeros(counts.shape, dtype=float), where=row_sums > 0)
    pr_auc = {c: _average_precision(y_true == i, proba[:, i]) for i, c in enumerate(classes)}
    roc_auc = {c: _roc_auc(y_true == i, proba[:, i]) for i, c in enumerate(classes)}
    per_class = [
        {"class": c, "precision": _r(p[i]), "recall": _r(r[i]), "f1": _r(f[i]), "support": int(s[i]),
         "pr_auc": pr_auc[c], "roc_auc": roc_auc[c]}
        for i, c in enumerate(classes)
    ]
    out = {
        "per_class": per_class,
        "macro_f1": _r(f1_score(y_true, y_pred, labels=labels, average="macro", zero_division=0)),
        "weighted_f1": _r(f1_score(y_true, y_pred, labels=labels, average="weighted", zero_division=0)),
        "accuracy": _r(accuracy_score(y_true, y_pred)),
        "confusion": {"labels": classes, "counts": counts.tolist(),
                      "normalised": [[_r(v) for v in row] for row in normalised]},
        "rows": int(len(y_true)),
    }
    if len(classes) == 2:  # binary: the positive class (phishing / attack)
        out["pr_auc"], out["roc_auc"] = pr_auc[classes[1]], roc_auc[classes[1]]
    else:  # macro over the classes present in this split
        out["pr_auc"], out["roc_auc"] = _mean(pr_auc.values()), _mean(roc_auc.values())
    if curves:
        shown = classes[1:] if len(classes) == 2 else classes
        out["curves"] = {c: curve_points(y_true == classes.index(c), proba[:, classes.index(c)]) for c in shown}
    return out


def curve_points(is_class: np.ndarray, scores: np.ndarray) -> dict[str, list[list[float]]] | None:
    """Thinned ROC ([false-positive rate, true-positive rate]) and PR ([recall, precision]) points."""
    if not is_class.any() or is_class.all():
        return None  # a curve needs both positives and negatives
    fpr, tpr, _ = roc_curve(is_class, scores)
    precision, recall, _ = precision_recall_curve(is_class, scores)
    return {"roc": _thin(fpr, tpr), "pr": _thin(recall[::-1], precision[::-1])}


def detection_by_class(y_true: np.ndarray, flagged: np.ndarray, classes: list[str]) -> list[dict[str, Any]]:
    """Anomaly models: the share of each ORIGINAL class that was flagged.

    For an attack class this is its detection rate; for Benign it is the false-alarm rate.
    """
    rows = []
    for i, c in enumerate(classes):
        mask = y_true == i
        n, hit = int(mask.sum()), int(flagged[mask].sum())
        rows.append({"class": c, "rows": n, "flagged": hit, "rate": _r(hit / n) if n else None})
    return rows


def choose_threshold(y_val: np.ndarray, positive_proba: np.ndarray) -> tuple[float, float]:
    """The probability cut-off that gives the highest F1 for the positive class ON VALIDATION.

    Why not 0.5? With class weights and imbalance the probabilities are shifted; the best cut-off
    is an empirical question, answered on validation (never test, or the test score would be
    tuned to the test set and no longer an honest estimate). Ties -> the lowest threshold.
    """
    precision, recall, thresholds = precision_recall_curve(y_val, positive_proba)
    # The last (precision, recall) pair has no threshold, so drop it.
    p, r = precision[:-1], recall[:-1]
    f1 = np.divide(2 * p * r, p + r, out=np.zeros_like(p), where=(p + r) > 0)
    best = int(np.argmax(f1))
    return float(thresholds[best]), float(f1[best])


def predict_with_threshold(positive_proba: np.ndarray, threshold: float) -> np.ndarray:
    return (positive_proba >= threshold).astype("int64")


def feature_importance(pipeline: Pipeline, algorithm: str, features: list[str]) -> list[dict[str, Any]]:
    """How much each feature drives the model, scaled to sum to 1, largest first.

    Random Forest: mean decrease in impurity. XGBoost: total gain. Logistic Regression: mean
    absolute weight over the classes (comparable because the inputs are standardised).
    These are the models' own measures: quick, but they explain the model, not causality.
    """
    model = pipeline.named_steps["model"]
    if algorithm == "isolation_forest":
        return []  # no built-in importance; permutation importance is postponed (hackathon)
    if algorithm == "logreg":
        raw = np.abs(model.coef_).mean(axis=0)
    elif algorithm == "xgboost":
        gain = model.get_booster().get_score(importance_type="total_gain")
        raw = np.array([gain.get(f"f{i}", 0.0) for i in range(len(features))])
    else:
        raw = np.asarray(model.feature_importances_, dtype=float)
    total = float(raw.sum())
    share = raw / total if total > 0 else raw
    ranked = sorted(zip(features, share), key=lambda kv: -kv[1])
    return [{"feature": f, "importance": _r(float(v), 6)} for f, v in ranked]


def _thin(x: np.ndarray, y: np.ndarray) -> list[list[float]]:
    """Keep at most CURVE_POINTS evenly spaced points, always including the first and last."""
    keep = np.unique(np.linspace(0, len(x) - 1, min(len(x), CURVE_POINTS)).round().astype(int))
    return [[_r(x[i], 5), _r(y[i], 5)] for i in keep]


def _roc_auc(is_class: np.ndarray, scores: np.ndarray) -> float | None:
    if not is_class.any() or is_class.all():
        return None  # undefined without both positives and negatives
    return _r(float(roc_auc_score(is_class, scores)))


def _mean(values: Any) -> float | None:
    present = [v for v in values if v is not None]
    return _r(float(np.mean(present))) if present else None


def _average_precision(is_class: np.ndarray, scores: np.ndarray) -> float | None:
    if not is_class.any():
        return None  # no rows of this class: PR-AUC is undefined
    return _r(float(average_precision_score(is_class, scores)))


def _r(value: float, digits: int = 6) -> float:
    return round(float(value), digits)
