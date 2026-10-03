"""Profile a parquet dataset: the "first look" numbers shown on the Dataset detail page.

The file is read in batches, so profiling a multi-GB dataset uses little memory. Missing,
infinity, min/max, empty rows and label counts use every row. Two statistics are bounded to
keep memory small, and the GUI says so: the duplicate rate uses the first `sample_rows` rows,
and unique counts stop at UNIQUE_CAP ("100,000+").
"""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import pyarrow.parquet as pq

from app.services.ingest import SOURCE_FILE_COLUMN, open_parquet

PREVIEW_ROWS = 100
MAX_LABELS = 200  # a "label" column with thousands of values is almost certainly not a label
# Identifier columns (CLAUDE.md: dropped before training). Two flows that differ only in these
# are the same flow for a model, so we also report duplicates with these columns ignored.
IDENTIFIER_COLUMNS = {
    "Flow ID", "Source IP", "Src IP", "Source Port", "Src Port", "Destination IP", "Dst IP",
    "Destination Port", "Dst Port", "Timestamp", SOURCE_FILE_COLUMN,
}


def json_safe(value: Any) -> Any:
    """Make a value storable as JSON: NaN -> None, inf -> "Infinity", numpy -> Python."""
    if value is None or value is pd.NA or value is pd.NaT:
        return None
    if isinstance(value, (np.integer,)):
        return int(value)
    if isinstance(value, (np.floating, float)):
        f = float(value)
        if math.isnan(f):
            return None
        if math.isinf(f):
            return "Infinity" if f > 0 else "-Infinity"
        return f
    if isinstance(value, (np.bool_, bool)):
        return bool(value)
    if isinstance(value, (str, int)):
        return value
    return str(value)


def frame_to_rows(df: pd.DataFrame) -> list[list[Any]]:
    """DataFrame -> list of JSON-safe rows (used for preview tables)."""
    return [[json_safe(v) for v in row] for row in df.itertuples(index=False, name=None)]


BATCH_ROWS = 100_000
UNIQUE_CAP = 100_000  # stop counting distinct values above this (the GUI shows "100,000+")


class _UniqueCounter:
    """Distinct values of one column, kept as 8-byte hashes and capped to bound memory."""

    def __init__(self) -> None:
        self.hashes = np.empty(0, dtype=np.uint64)
        self.capped = False

    def add(self, values: pd.Series) -> None:
        if self.capped:
            return
        new = pd.util.hash_array(values.dropna().to_numpy())
        self.hashes = np.unique(np.concatenate([self.hashes, np.unique(new)]))
        if len(self.hashes) > UNIQUE_CAP:
            self.capped, self.hashes = True, np.empty(0, dtype=np.uint64)  # free the memory

    @property
    def count(self) -> int:
        return UNIQUE_CAP if self.capped else int(len(self.hashes))


def _dup_rate(row_hashes: list[np.ndarray]) -> float:
    """Share of rows whose hash already appeared earlier (0.0 - 1.0)."""
    if not row_hashes:
        return 0.0
    allh = np.concatenate(row_hashes)
    return float(1 - len(np.unique(allh)) / len(allh)) if len(allh) else 0.0


def profile_parquet(
    path: Path,
    label_column: str | None,
    sample_rows: int,
    progress: Callable[[float], None] | None = None,
    cancel: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Compute the profile in one streaming pass over the file.

    Memory stays small: one batch of rows, one 8-byte hash per row for the duplicate check
    (up to `sample_rows` rows), and at most UNIQUE_CAP hashes per column for unique counts.
    """
    pf = open_parquet(path)
    schema = pf.schema_arrow
    columns = schema.names
    total_rows = pf.metadata.num_rows
    numeric = {c for c in columns if pd.api.types.is_numeric_dtype(schema.field(c).type.to_pandas_dtype())}
    data_cols = [c for c in columns if c != SOURCE_FILE_COLUMN]
    feature_cols = [c for c in columns if c not in IDENTIFIER_COLUMNS]

    missing = Counter[str]()
    infinite = Counter[str]()
    mins: dict[str, float] = {}
    maxs: dict[str, float] = {}
    uniques = {c: _UniqueCounter() for c in columns}
    labels = Counter[str]()
    hashes_all: list[np.ndarray] = []
    hashes_features: list[np.ndarray] = []
    hashed = 0
    empty_rows = 0
    first_rows: pd.DataFrame | None = None
    done = 0

    for batch in pf.iter_batches(batch_size=BATCH_ROWS, use_threads=False):
        if cancel:
            cancel()
        df = batch.to_pandas()
        if first_rows is None:
            first_rows = df.head(PREVIEW_ROWS)
        na = df.isna()
        # A row with nothing in any data column (CIC's WebAttacks file has ~288,000 of these).
        empty_rows += int(na[data_cols].all(axis=1).sum()) if data_cols else 0
        for col in columns:
            s = df[col]
            missing[col] += int(na[col].sum())
            uniques[col].add(s)
            if col in numeric:
                arr = s.to_numpy(dtype="float64", na_value=np.nan)
                infinite[col] += int(np.isinf(arr).sum())
                finite = arr[np.isfinite(arr)]
                if finite.size:
                    mins[col] = min(mins.get(col, math.inf), float(finite.min()))
                    maxs[col] = max(maxs.get(col, -math.inf), float(finite.max()))
        if label_column and label_column in df.columns:
            labels.update(df[label_column].astype("string").fillna("<missing>").value_counts().to_dict())
        if hashed < sample_rows:
            part = df.head(sample_rows - hashed)
            if data_cols:
                hashes_all.append(pd.util.hash_pandas_object(part[data_cols], index=False).to_numpy())
            if feature_cols:
                hashes_features.append(pd.util.hash_pandas_object(part[feature_cols], index=False).to_numpy())
            hashed += len(part)
        done += len(df)
        del df, na
        if progress:
            progress(done / max(total_rows, 1))

    column_stats = []
    for col in columns:
        column_stats.append(
            {
                "name": col,
                "dtype": str(schema.field(col).type),
                "missing": missing[col],
                "missing_pct": round(100 * missing[col] / total_rows, 3) if total_rows else 0.0,
                "infinite": infinite[col] if col in numeric else None,
                "unique": uniques[col].count,
                "unique_capped": uniques[col].capped,
                "min": json_safe(mins.get(col)),
                "max": json_safe(maxs.get(col)),
            }
        )

    label_info: dict[str, Any] | None = None
    if label_column and label_column in columns:
        if len(labels) > MAX_LABELS:
            label_info = {
                "column": label_column,
                "too_many": True,
                "distinct": len(labels),
                "counts": dict(labels.most_common(20)),
                "imbalance_ratio": None,
            }
        else:
            counts = dict(labels.most_common())
            # "<missing>" is not a class, so it does not count towards the imbalance ratio.
            real = [v for k, v in counts.items() if k != "<missing>" and v > 0]
            label_info = {
                "column": label_column,
                "too_many": False,
                "distinct": len([k for k in counts if k != "<missing>"]),
                "counts": counts,
                # largest class / smallest class: 1 = perfectly balanced, 1000 = very imbalanced
                "imbalance_ratio": round(max(real) / min(real), 2) if real else None,
            }

    head = first_rows if first_rows is not None else pd.DataFrame(columns=columns)
    return {
        "rows": total_rows,
        "columns": len(columns),
        "parquet_bytes": path.stat().st_size,
        "numeric_columns": len(numeric),
        "total_missing": int(sum(missing.values())),
        "total_infinite": int(sum(infinite.values())),
        "empty_rows": empty_rows,
        "duplicate_rate": round(_dup_rate(hashes_all), 5),
        "duplicate_rate_features": round(_dup_rate(hashes_features), 5),
        "sample_rows": hashed,
        "unique_cap": UNIQUE_CAP,
        "column_stats": column_stats,
        "labels": label_info,
        "head": {"columns": columns, "rows": frame_to_rows(head)},
    }


def read_preview(path: Path, offset: int, limit: int) -> dict[str, Any]:
    """Rows [offset, offset+limit) of a parquet file.

    Parquet stores how many rows each row group has, so we jump straight to the row groups
    that contain the wanted rows instead of decoding everything before them.
    """
    pf = open_parquet(path)
    total = pf.metadata.num_rows
    pieces: list[pd.DataFrame] = []
    start = 0  # first row number of the current row group
    for i in range(pf.num_row_groups):
        n = pf.metadata.row_group(i).num_rows
        end = start + n
        if end > offset and start < offset + limit:
            table = pf.read_row_group(i, use_threads=False)
            lo = max(offset - start, 0)
            hi = min(offset + limit - start, n)
            pieces.append(table.slice(lo, hi - lo).to_pandas())
        if end >= offset + limit:
            break
        start = end
    df = pd.concat(pieces, ignore_index=True) if pieces else pd.DataFrame(columns=pf.schema_arrow.names)
    return {"columns": pf.schema_arrow.names, "rows": frame_to_rows(df), "offset": offset, "total_rows": total}
