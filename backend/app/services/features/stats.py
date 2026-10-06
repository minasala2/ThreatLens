"""Small per-class summaries for the Features page (always computed on the TRAINING split)."""

from __future__ import annotations

import numpy as np
import pandas as pd


def class_stats(values: pd.Series, labels: pd.Series, classes: list[str]) -> dict[str, dict[str, float | int]]:
    """Per class: rows, mean, median and % of rows that are not zero."""
    frame = pd.DataFrame({"v": values.to_numpy(dtype="float64"), "c": labels.astype(str).to_numpy()})
    out: dict[str, dict[str, float | int]] = {}
    for name in classes:
        part = frame.loc[frame["c"] == name, "v"]
        if part.empty:
            out[name] = {"rows": 0, "mean": 0.0, "median": 0.0, "pct_nonzero": 0.0}
            continue
        out[name] = {"rows": int(len(part)), "mean": round(float(part.mean()), 4),
                     "median": round(float(part.median()), 4),
                     "pct_nonzero": round(float((part != 0).mean() * 100), 2)}
    return out


def best_single_threshold(values: pd.Series, positive: pd.Series, n_thresholds: int = 50) -> float:
    """Best balanced accuracy of ONE rule 'feature > t' (or '<= t') on its own.

    A shortcut detector: 0.5 = useless alone, 1.0 = this single feature separates the classes
    perfectly, which in a real-world problem usually means the dataset has a collection bias.
    Balanced accuracy = average of the recall on each class, so class imbalance cannot inflate it.
    """
    v = values.to_numpy(dtype="float64")
    y = positive.to_numpy(dtype=bool)
    if y.all() or (~y).all():
        return 0.5
    thresholds = np.unique(np.quantile(v, np.linspace(0, 1, n_thresholds + 1)))
    best = 0.5
    for t in thresholds:
        pred = v > t
        score = (pred[y].mean() + (~pred[~y]).mean()) / 2
        best = max(best, score, 1 - score)  # '<= t' scores exactly 1 - score
    return round(float(best), 4)
