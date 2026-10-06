"""TLD risk: how often hosts with a given ending (.com, .xyz, .co.uk) were phishing in TRAINING.

This is "target encoding": a number computed from the labels. Two leakage traps, two fixes:

1. Test labels must never be used -> the table is fitted on the training split only. Test rows,
   the extra test set and the Phase 6 scanner all look values up in that one stored table.
   An ending never seen in training gets the overall training phishing share (the prior).
2. A training row must not see its OWN label -> training rows get "out-of-fold" values: the
   training set is cut into 5 folds (by registered domain), and each fold is encoded with a
   table fitted on the other 4. Without this, a rare ending seen once as phishing would get a
   risk of ~1.0 on that very row, and the model would learn to trust tld_risk far too much.

Smoothing pulls rare endings towards the prior:  risk = (phishing + m * prior) / (rows + m).
With m = 10, an ending seen once as phishing gets (1 + 10*0.4) / 11 = 0.45, not 1.0.
"""

from __future__ import annotations

import zlib
from typing import Any

import numpy as np
import pandas as pd

SMOOTHING = 10.0
N_FOLDS = 5


def fit_tld_risk(tlds: pd.Series, is_phishing: pd.Series, smoothing: float = SMOOTHING) -> dict[str, Any]:
    """Fit the table on the rows given (call it with TRAINING rows only)."""
    y = is_phishing.astype(float).to_numpy()
    prior = float(y.mean()) if len(y) else 0.5
    grouped = pd.DataFrame({"t": tlds.astype(str).to_numpy(), "y": y}).groupby("t")["y"].agg(["sum", "count"])
    risk = (grouped["sum"] + smoothing * prior) / (grouped["count"] + smoothing)
    return {
        "prior": round(prior, 6),
        "smoothing": smoothing,
        "table": {str(t): round(float(r), 6) for t, r in risk.sort_index().items()},
        "rows": {str(t): int(n) for t, n in grouped["count"].sort_index().items()},
    }


def apply_tld_risk(tlds: pd.Series, model: dict[str, Any]) -> np.ndarray:
    """Look up each ending; endings not in the table get the prior."""
    return tlds.astype(str).map(model["table"]).fillna(model["prior"]).to_numpy(dtype="float64")


def fold_of(groups: pd.Series, n_folds: int = N_FOLDS) -> np.ndarray:
    """Fold number per row from its registered domain. crc32 is stable across runs and machines
    (Python's hash() is not), so the same data always gets the same folds."""
    return groups.astype(str).map(lambda g: zlib.crc32(g.encode("utf-8")) % n_folds).to_numpy()


def out_of_fold_tld_risk(tlds: pd.Series, is_phishing: pd.Series, groups: pd.Series,
                         n_folds: int = N_FOLDS, smoothing: float = SMOOTHING) -> np.ndarray:
    """TLD risk for TRAINING rows, each fold encoded by a table fitted on the other folds."""
    folds = fold_of(groups, n_folds)
    out = np.zeros(len(tlds), dtype="float64")
    for k in range(n_folds):
        held = folds == k
        if not held.any():
            continue
        model = fit_tld_risk(tlds[~held], is_phishing[~held], smoothing)
        out[held] = apply_tld_risk(tlds[held], model)
    return out
