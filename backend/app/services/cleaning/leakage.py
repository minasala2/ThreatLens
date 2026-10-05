"""Automatic leakage checks, shown in the GUI as green/red badges.

Leakage = information from the test set (or from "who/when" columns) sneaking into training,
which makes scores look better than the model really is.
"""

from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd


def check(check_id: str, name: str, value: int, explanation: str) -> dict[str, Any]:
    """One badge. Every check here passes only when its value is 0."""
    return {"id": check_id, "name": name, "value": int(value), "passed": int(value) == 0, "explanation": explanation}


def cross_split_duplicates(train_hashes: np.ndarray, test_hashes: np.ndarray) -> int:
    """Test rows whose exact feature values also appear in train (should be 0)."""
    return int(np.isin(test_hashes, np.unique(train_hashes)).sum())


def identifiers_in_features(feature_columns: list[str], identifier_columns: list[str]) -> list[str]:
    """Identifier or helper columns that ended up in the feature list (should be none)."""
    banned = set(identifier_columns) | {"_time", "_orig_label", "_source_file", "label", "_domain"}
    return [c for c in feature_columns if c in banned]


def temporal_order_violations(times: pd.Series, groups: pd.Series, is_train: np.ndarray) -> list[str]:
    """Groups where some training row is LATER than some test row (should be none).

    Equal times are allowed: most CIC files only have minute precision, so the boundary
    minute can appear on both sides.
    """
    frame = pd.DataFrame({"t": times.to_numpy(), "g": groups.to_numpy(), "train": is_train})
    last_train = frame[frame["train"]].groupby("g")["t"].max()
    first_test = frame[~frame["train"]].groupby("g")["t"].min()
    both = pd.concat([last_train, first_test], axis=1, keys=["last_train", "first_test"]).dropna()
    return sorted(both.index[both["last_train"] > both["first_test"]].astype(str))


def domain_overlap(train_domains: pd.Series, test_domains: pd.Series) -> int:
    """Registered domains present in both train and test (should be 0)."""
    return len(set(train_domains.dropna()) & set(test_domains.dropna()))
