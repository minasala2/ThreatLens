"""Network flow cleaning steps. Each function does one thing so it can be tested on its own.

The job (`app/jobs/cleaning.py`) runs them chunk by chunk, because CIC-IDS2017 has 3.1 M rows
and must fit on a student laptop.
"""

from __future__ import annotations

import re

import numpy as np
import pandas as pd

_SPACES = re.compile(r"\s+")
# pandas/Phase 1 renames a repeated header "X" to "X.1", "X.2", ...
_DUPLICATE_SUFFIX = re.compile(r"^(?P<base>.+)\.(\d+)$")
# Ways the dash in "Web Attack – Brute Force" shows up depending on how the CSV was decoded:
# en dash (cp1252 read correctly), raw \x96 byte, or the U+FFFD replacement character.
_BROKEN_DASHES = re.compile("[–—\x96�]")


def normalise_column_names(columns: list[str]) -> tuple[list[str], dict[str, str]]:
    """Strip and collapse whitespace. Returns the new names and {old: new} for changed names."""
    new = [_SPACES.sub(" ", str(c)).strip() for c in columns]
    return new, {old: n for old, n in zip(columns, new) if old != n}


def duplicate_columns(columns: list[str]) -> list[str]:
    """Columns like 'Fwd Header Length.1' whose base name also exists (a repeated header)."""
    present = set(columns)
    out = []
    for col in columns:
        match = _DUPLICATE_SUFFIX.match(col)
        if match and match.group("base") in present:
            out.append(col)
    return out


def drop_empty_rows(df: pd.DataFrame, ignore: list[str]) -> pd.DataFrame:
    """Drop rows where every value is missing (CIC Thursday-morning has 288,602 of them).

    `ignore` lists columns we added ourselves (e.g. `_source_file`), which are never empty.
    """
    cols = [c for c in df.columns if c not in ignore]
    return df[df[cols].notna().any(axis=1)]


def fix_label_text(labels: pd.Series) -> pd.Series:
    """'Web Attack – Brute Force' -> 'Web Attack - Brute Force'; strip and collapse spaces."""
    text = labels.astype("string")
    text = text.str.replace(_BROKEN_DASHES, "-", regex=True)
    return text.str.replace(_SPACES, " ", regex=True).str.strip()


def non_finite_rows(df: pd.DataFrame, feature_columns: list[str]) -> np.ndarray:
    """True where any feature is +inf, -inf or NaN.

    Same as "replace infinity with NaN, then drop rows with NaN in feature columns", in one pass.
    """
    values = df[feature_columns].to_numpy(dtype="float64", na_value=np.nan)
    return ~np.isfinite(values).all(axis=1)


def map_labels(original: pd.Series, label_map: dict[str, str]) -> pd.Series:
    """Original label -> target class. Labels missing from the map become 'exclude'."""
    return original.map(label_map).fillna("exclude").astype("string")


def feature_hash(df: pd.DataFrame, feature_columns: list[str]) -> np.ndarray:
    """One 64-bit fingerprint per row of feature values. Equal features -> equal hash.

    Used for deduplication and for the train/test overlap check without holding every row in RAM.
    """
    return pd.util.hash_pandas_object(df[feature_columns], index=False).to_numpy()
