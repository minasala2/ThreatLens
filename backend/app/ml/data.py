"""Training data for the Training Studio: fit / validation from TRAIN, test kept apart.

The three splits and what each is for:

- fit:        the rows the model learns from. The only rows the sample cap touches.
- validation: carved from TRAIN, never from test. Used to pick the URL decision threshold and to
              check for overfitting (fit vs validation scores). Never sampled.
- test:       loaded by `load_test()` only after the model and threshold are frozen, used once
              for the final metrics. Never sampled, never used for any decision.

How validation is carved (the same "no cheating" rules as the train/test split):

- network: temporal. Inside every original label x source file group, the LAST 15 % of train
  rows (by time) are validation. A random split would put near-copies of one attack minute in
  both fit and validation, and validation would measure memory, not detection.
- URL: by registered domain, per class (Phase 3's fill rule). A domain is wholly in fit or wholly
  in validation, so validation measures generalisation to unseen domains.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

import numpy as np
import pandas as pd

from app.services.cleaning import leakage
from app.services.cleaning.split import class_group_split, temporal_split
from app.services.features.tld_risk import apply_tld_risk, fit_tld_risk, out_of_fold_tld_risk

VAL_FRACTION = 0.15
DEFAULT_BENIGN_CAP = 300_000
MAJORITY_CLASS = "Benign"
NETWORK_META = ["_time", "_orig_label", "_source_file", "label"]


@dataclass
class TrainData:
    """Everything a run needs before the test set: features as float32 frames, labels as ints."""

    task: str
    classes: list[str]
    feature_names: list[str]
    X_fit: pd.DataFrame
    y_fit: np.ndarray
    X_val: pd.DataFrame
    y_val: np.ndarray
    report: dict[str, Any] = field(default_factory=dict)


@dataclass
class TestData:
    X: pd.DataFrame
    y: np.ndarray
    extra_X: pd.DataFrame | None = None  # URL only: e.g. OpenPhish (phishing-only)
    extra_y: np.ndarray | None = None
    extra_name: str | None = None


def encode_labels(labels: pd.Series, classes: list[str], split: str) -> np.ndarray:
    """Class names -> 0..k-1 in the feature set's class order. Unknown labels stop the job."""
    text = labels.astype(str)
    unknown = sorted(set(text.unique()) - set(classes))
    if unknown:
        raise ValueError(f"The {split} split has labels {unknown[:5]} that are not in the feature set's classes {classes}.")
    return text.map({c: i for i, c in enumerate(classes)}).to_numpy(dtype="int64")


def counts_by_class(y: np.ndarray, classes: list[str]) -> dict[str, int]:
    return {c: int((y == i).sum()) for i, c in enumerate(classes)}


# ----- sample cap -------------------------------------------------------------------------------
def cap_majority(labels: pd.Series, strata: pd.Series, majority: str, cap: int | None, seed: int) -> np.ndarray:
    """Keep at most `cap` rows of the majority class (True = keep); every other row is kept.

    The kept majority rows are spread over the strata (source files = days) in proportion to
    their size, so every day stays represented. Quotas use the largest-remainder rule, so they
    add up to exactly `cap`. Same seed -> same rows.
    """
    lab = labels.astype(str).to_numpy()
    st = strata.astype(str).to_numpy()
    keep = np.ones(len(lab), dtype=bool)
    major = np.flatnonzero(lab == majority)
    if cap is None or len(major) <= cap:
        return keep
    names, counts = np.unique(st[major], return_counts=True)  # names come back sorted
    exact = cap * counts / len(major)
    quota = np.floor(exact).astype(int)
    order = np.lexsort((names, -(exact - quota)))  # biggest remainder first, ties by name
    quota[order[: cap - int(quota.sum())]] += 1
    rng = np.random.default_rng(seed)
    keep[major] = False
    for name, q in zip(names, quota):
        rows = major[st[major] == name]  # ascending positions, so the draw is reproducible
        keep[rng.choice(rows, size=int(q), replace=False)] = True
    return keep


# ----- network ----------------------------------------------------------------------------------
def network_validation_mask(times: pd.Series, orig_labels: pd.Series, source_files: pd.Series) -> np.ndarray:
    """True = validation: the latest 15 % of each original label x source file group."""
    groups = orig_labels.astype(str) + " | " + source_files.astype(str)
    return ~temporal_split(times, groups, 1 - VAL_FRACTION)


def load_network(train_path: str, features: list[str], classes: list[str], seed: int, cap: int | None,
                 progress: Callable[[str], None]) -> TrainData:
    progress("Reading the training split")
    df = pd.read_parquet(train_path, columns=[*features, *NETWORK_META])
    groups = df["_orig_label"].astype(str) + " | " + df["_source_file"].astype(str)
    is_val = network_validation_mask(df["_time"], df["_orig_label"], df["_source_file"])
    order_violations = leakage.temporal_order_violations(df["_time"], groups, ~is_val)

    fit_all = df[~is_val]
    progress(f"Capping {MAJORITY_CLASS} in the fit part ({'no cap' if cap is None else f'{cap:,} rows'})")
    keep = cap_majority(fit_all["label"], fit_all["_source_file"], MAJORITY_CLASS, cap, seed)
    fit, val = fit_all[keep], df[is_val]
    y_fit_all = encode_labels(fit_all["label"], classes, "train")
    y_fit = y_fit_all[keep]
    y_val = encode_labels(val["label"], classes, "train (validation part)")
    attack_rows_dropped = int(((y_fit_all != classes.index(MAJORITY_CLASS)) & ~keep).sum()) if MAJORITY_CLASS in classes else 0

    report = {
        "validation": "temporal: last 15 % of each original label x source file group of TRAIN",
        "cap": {"class": MAJORITY_CLASS, "cap": cap, "seed": seed, "applies_to": "fit rows only",
                "stratified_by": "source file (day)", "before": int((y_fit_all == classes.index(MAJORITY_CLASS)).sum())
                if MAJORITY_CLASS in classes else 0, "after": int((y_fit == classes.index(MAJORITY_CLASS)).sum())
                if MAJORITY_CLASS in classes else 0},
        "rows": {"fit_before_cap": counts_by_class(y_fit_all, classes), "fit": counts_by_class(y_fit, classes),
                 "validation": counts_by_class(y_val, classes)},
        "checks": [
            leakage.check("val_before_fit", "Groups where a validation row is earlier than a fit row",
                          len(order_violations), "Validation must be the latest part of every group (temporal)."),
            leakage.check("cap_dropped_attacks", "Attack rows removed by the sample cap", attack_rows_dropped,
                          f"The cap only samples {MAJORITY_CLASS}; every attack row is kept."),
        ],
    }
    return TrainData("network", classes, features, _float32(fit, features), y_fit, _float32(val, features), y_val, report)


# ----- phishing URLs ----------------------------------------------------------------------------
def url_validation_mask(domains: pd.Series, labels: pd.Series, seed: int) -> np.ndarray:
    """True = validation: whole registered-domain groups, chosen per class (fill rule)."""
    return ~class_group_split(domains, labels, 1 - VAL_FRACTION, seed)


def refit_tld_risk(train: pd.DataFrame, is_val: np.ndarray) -> tuple[np.ndarray, dict[str, Any]]:
    """tld_risk recomputed so validation labels never reach the fit rows' features.

    Phase 3 gave every TRAIN row an out-of-fold value computed from the other train rows, which
    include rows that are now validation. Here: fit rows get out-of-fold values from fit rows
    only, validation rows are encoded with a table fitted on fit rows only.
    """
    fit = ~is_val
    y = train["label"].astype(str) == "phishing"
    values = np.zeros(len(train), dtype="float64")
    values[fit] = out_of_fold_tld_risk(train["tld"][fit], y[fit], train["_domain"][fit])
    table = fit_tld_risk(train["tld"][fit], y[fit])
    values[is_val] = apply_tld_risk(train["tld"][is_val], table)
    return values, table


def load_url(train_path: str, features: list[str], classes: list[str], seed: int,
             progress: Callable[[str], None]) -> TrainData:
    progress("Reading the URL training features")
    df = pd.read_parquet(train_path)
    is_val = url_validation_mask(df["_domain"], df["label"], seed)
    tld_note = "not a feature"
    if "tld_risk" in features:
        progress("Re-fitting tld_risk on the fit part only")
        df["tld_risk"], table = refit_tld_risk(df, is_val)
        tld_note = f"re-fitted on fit rows only ({sum(table['rows'].values()):,} rows); validation uses that table"
    fit, val = df[~is_val], df[is_val]
    y_fit = encode_labels(fit["label"], classes, "train")
    y_val = encode_labels(val["label"], classes, "train (validation part)")
    overlap = leakage.domain_overlap(fit["_domain"], val["_domain"])
    report = {
        "validation": "registered-domain groups of TRAIN, split per class (fill rule)",
        "cap": {"cap": None, "applies_to": "not used for URLs (small dataset)"},
        "tld_risk": tld_note,
        "rows": {"fit": counts_by_class(y_fit, classes), "validation": counts_by_class(y_val, classes)},
        "checks": [
            leakage.check("fit_val_domain_overlap", "Registered domains in both fit and validation", overlap,
                          "A domain is wholly in fit or wholly in validation."),
        ],
    }
    return TrainData("phishing_url", classes, features, _float32(fit, features), y_fit, _float32(val, features), y_val, report)


# ----- test (loaded only after the model and threshold are frozen) ----------------------------------
def load_test(task: str, test_path: str, features: list[str], classes: list[str],
              extra_path: str | None = None, extra_name: str | None = None) -> TestData:
    """The held-out test split, read in full (never sampled)."""
    columns = [*features, "label"]
    test = pd.read_parquet(test_path, columns=columns)
    out = TestData(_float32(test, features), encode_labels(test["label"], classes, "test"))
    if task == "phishing_url" and extra_path:
        extra = pd.read_parquet(extra_path, columns=columns)
        out.extra_X = _float32(extra, features)
        out.extra_y = encode_labels(extra["label"], classes, "extra test")
        out.extra_name = extra_name
    return out


def _float32(df: pd.DataFrame, features: list[str]) -> pd.DataFrame:
    """Model inputs in feature-set order as float32 (half the memory of float64, plenty precise)."""
    return df[features].astype("float32").reset_index(drop=True)
