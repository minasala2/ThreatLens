"""The algorithms of the Training Studio, each wrapped in an sklearn Pipeline.

Why a Pipeline? The preprocessing (missing-value filling, scaling) is fitted together with the
model, on the training rows only, and is saved inside the same file. At inference the scanner
and analyzer call `pipeline.predict_proba(X)` and get exactly the same preprocessing; nobody can
forget a step or (worse) fit a scaler on the data being scored.

Hyperparameters are the Appendix D defaults (hackathon mode: no search, no manual form).

- Logistic Regression: a linear model. It multiplies each feature by a weight, so features
  with huge ranges (bytes/s up to 10^9) would dominate: it NEEDS a StandardScaler.
- Random Forest: 200 decision trees on random row/feature samples, majority vote. Trees only
  compare a feature with a threshold, so scaling changes nothing.
- XGBoost: 300 small trees built one after another, each fixing the previous ones' mistakes
  (gradient boosting). No scaling needed either.

- Isolation Forest (anomaly detector, network only): 200 random trees that try to ISOLATE each
  row with random cuts. Unusual rows are isolated after few cuts, so a short average path =
  anomalous. It is trained on Benign rows only and never sees an attack label, so it can in
  principle flag attacks it was never shown. It outputs a score, not a class.

Imbalance: "class weights" makes a mistake on a rare class (PortScan, 1,100 training rows) cost
as much in total as mistakes on Benign (300,000 rows): weight = n_rows / (n_classes * n_class_rows).
"""

from __future__ import annotations

import warnings
from dataclasses import dataclass
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.utils.class_weight import compute_sample_weight
from xgboost import XGBClassifier
from xgboost.callback import TrainingCallback

# Random Forest / Isolation Forest trees are added in batches of this size so progress and Cancel work mid-fit.
RF_BATCH = 20

CLASSIFIER, ANOMALY = "classifier", "anomaly"
ALL_TASKS = ("network", "phishing_url")


@dataclass(frozen=True)
class Algorithm:
    id: str
    label: str
    description: str
    scaled: bool
    params: dict[str, Any]
    kind: str = CLASSIFIER           # "anomaly" = trained on Benign only, outputs a score
    tasks: tuple[str, ...] = ALL_TASKS


ALGORITHMS: dict[str, Algorithm] = {
    "logreg": Algorithm(
        "logreg", "Logistic Regression",
        "Linear baseline. Needs scaled inputs (StandardScaler inside the Pipeline).",
        scaled=True, params={"C": 1.0, "max_iter": 2000},
    ),
    "random_forest": Algorithm(
        "random_forest", "Random Forest",
        "Main model: 200 trees, majority vote. Robust, no scaling needed.",
        scaled=False, params={"n_estimators": 200, "max_depth": None, "min_samples_leaf": 1},
    ),
    "xgboost": Algorithm(
        "xgboost", "XGBoost",
        "Comparison model: 300 boosted trees (depth 8, learning rate 0.1, hist).",
        scaled=False, params={"n_estimators": 300, "max_depth": 8, "learning_rate": 0.1, "tree_method": "hist"},
    ),
    "isolation_forest": Algorithm(
        "isolation_forest", "Isolation Forest",
        "Anomaly detector: learns Benign traffic only, flags what looks unusual. Network only.",
        scaled=False, params={"n_estimators": 200, "contamination": "auto"},
        kind=ANOMALY, tasks=("network",),
    ),
}

# Default cut-off for anomaly models: the 99th percentile of the validation Benign scores, so
# about 1 % of normal traffic raises an alarm (the false-alarm budget).
DEFAULT_ANOMALY_PERCENTILE = 99.0


def is_anomaly(algorithm: str) -> bool:
    return ALGORITHMS[algorithm].kind == ANOMALY


def build_pipeline(algorithm: str, seed: int, class_weights: bool) -> Pipeline:
    """imputer (+ scaler for Logistic Regression) + model, with the default hyperparameters."""
    algo = ALGORITHMS[algorithm]
    weight = "balanced" if class_weights else None
    if algorithm == "logreg":
        model: Any = LogisticRegression(**algo.params, class_weight=weight, random_state=seed)
    elif algorithm == "isolation_forest":
        # No labels, so no class weights. warm_start: batches of trees, like Random Forest.
        model = IsolationForest(**algo.params, n_jobs=-1, random_state=seed, warm_start=True)
    elif algorithm == "random_forest":
        # warm_start lets the job add trees in batches (progress + cancel). sklearn draws the
        # seeds of later trees so that the result equals one single fit with the same seed.
        model = RandomForestClassifier(**algo.params, class_weight=weight, n_jobs=-1,
                                       random_state=seed, warm_start=True)
    else:
        # XGBoost has no class_weight option; the weights are passed per row in fit (below).
        model = XGBClassifier(**algo.params, n_jobs=-1, random_state=seed)
    # The cleaned data has no missing values, but the scanner/analyzer input might; median is
    # learned on the training rows only and is robust to the extreme values in flow features.
    steps: list[tuple[str, Any]] = [("imputer", SimpleImputer(strategy="median"))]
    if algo.scaled:
        steps.append(("scaler", StandardScaler()))
    steps.append(("model", model))
    return Pipeline(steps)


def used_params(pipeline: Pipeline) -> dict[str, Any]:
    """The model's hyperparameters as plain JSON values (shown on the run page, stored in metadata)."""
    keep = ("C", "max_iter", "class_weight", "n_estimators", "max_depth", "min_samples_leaf",
            "learning_rate", "tree_method", "contamination", "random_state")
    params = pipeline.named_steps["model"].get_params()
    return {k: params[k] for k in keep if k in params}


def sample_weights(y: np.ndarray, class_weights: bool) -> np.ndarray | None:
    """Per-row weights for XGBoost ("balanced", the same formula sklearn uses for class_weight)."""
    return compute_sample_weight("balanced", y) if class_weights else None


def fit_pipeline(pipeline: Pipeline, algorithm: str, X: np.ndarray, y: np.ndarray, class_weights: bool,
                 on_progress: Any, check_cancelled: Any) -> None:
    """Fit preprocessing once, then the model, reporting progress (0-1) and honouring Cancel.

    Random Forest and Isolation Forest grow in batches of RF_BATCH trees; XGBoost reports after every tree through
    a callback; Logistic Regression has no hook, so Cancel takes effect when it finishes.
    """
    pre = pipeline[:-1]
    model = pipeline.named_steps["model"]
    Xt = pre.fit_transform(X)  # imputer (+ scaler) learned from the training rows only
    check_cancelled()
    if algorithm in ("random_forest", "isolation_forest"):
        total = model.n_estimators
        for n in range(RF_BATCH, total + RF_BATCH, RF_BATCH):
            model.set_params(n_estimators=min(n, total))
            with warnings.catch_warnings():
                # sklearn warns that 'balanced' weights + warm_start can differ if the data
                # changes between calls; here every call gets the same rows, so it is safe.
                warnings.filterwarnings("ignore", message=".*class_weight presets.*")
                model.fit(Xt, y)
            on_progress(min(n, total) / total)
            check_cancelled()
    elif algorithm == "xgboost":
        model.set_params(callbacks=[_XgbProgress(model.n_estimators, on_progress, check_cancelled)])
        try:
            model.fit(Xt, y, sample_weight=sample_weights(y, class_weights))
        finally:
            # The callback holds the job context (a thread Event), which cannot be saved to disk.
            model.set_params(callbacks=None)
        check_cancelled()
    else:
        model.fit(Xt, y)
        on_progress(1.0)


def anomaly_scores(pipeline: Pipeline, X: Any) -> np.ndarray:
    """Higher = more unusual. sklearn's score_samples is the opposite (lower = more abnormal)."""
    return -pipeline.score_samples(X)


class _XgbProgress(TrainingCallback):
    """XGBoost training callback: progress after each tree; stops early if Cancel was pressed.

    Stopping early leaves a half-trained model, so the caller calls check_cancelled() after fit,
    which raises and the half model is thrown away.
    """

    def __init__(self, total: int, on_progress: Any, check_cancelled: Any) -> None:
        super().__init__()
        self.total, self.on_progress, self.check_cancelled = total, on_progress, check_cancelled

    def after_iteration(self, model: Any, epoch: int, evals_log: Any) -> bool:
        if (epoch + 1) % 10 == 0:
            self.on_progress((epoch + 1) / self.total)
        try:
            self.check_cancelled()
        except Exception:
            return True  # True = stop training
        return False
