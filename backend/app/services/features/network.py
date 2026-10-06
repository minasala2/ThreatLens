"""Network feature selection, decided on the TRAINING split only.

Why train only? If we looked at the test split to decide which columns to drop, the test set
would have influenced the model, and its score would no longer be an honest estimate.

Three kinds of columns are removed, each with a written reason:
1. constant: one single value in every training row. It cannot tell classes apart.
2. near-constant: one value in >= 99.9 % of training rows. The few other rows are too rare to
   learn from and act like noise (in CIC-IDS2017 they are a few hundred Benign flows).
3. exact duplicates: a column identical to another column. CICFlowMeter writes some values
   twice (e.g. 'Subflow Fwd Packets' = 'Total Fwd Packets'); a copy adds nothing, and it splits
   the importance between two names, which makes the explanations confusing.

Identifier columns (Flow ID, IPs, ports, Timestamp) are never candidates, and the builder
refuses them even if someone passes them in.

No scaling: the planned models are trees (RandomForest, XGBoost), which only compare a value
with a threshold, so multiplying a column by a constant does not change any split.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from typing import Any

import numpy as np
import pandas as pd

NEAR_CONSTANT_SHARE = 0.999

# BUILD_PLAN Appendix E.3: the features a live/PCAP extractor can compute. Not used to select
# features in hackathon mode (live capture is cut), only to decide which name to KEEP when two
# columns are exact copies, so the kept name is the canonical one.
LIVE_CONTRACT = [
    "Flow Duration", "Total Fwd Packets", "Total Backward Packets", "Total Length of Fwd Packets",
    "Total Length of Bwd Packets", "Fwd Packet Length Max", "Fwd Packet Length Min",
    "Fwd Packet Length Mean", "Fwd Packet Length Std", "Bwd Packet Length Max",
    "Bwd Packet Length Min", "Bwd Packet Length Mean", "Bwd Packet Length Std", "Flow Bytes/s",
    "Flow Packets/s", "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
    "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min", "Bwd IAT Total",
    "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min", "FIN Flag Count",
    "SYN Flag Count", "RST Flag Count", "PSH Flag Count", "ACK Flag Count", "URG Flag Count",
    "Min Packet Length", "Max Packet Length", "Packet Length Mean", "Packet Length Std",
    "Packet Length Variance", "Down/Up Ratio", "Average Packet Size", "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
]

# Columns that are never features, whatever the caller asks for.
HELPER_COLUMNS = {"_time", "_orig_label", "_source_file", "label", "_domain"}

ColumnReader = Callable[[str], pd.Series]


def _fmt(value: Any) -> str:
    """Short text for a column value in a reason ('0', '1.5')."""
    if isinstance(value, (float, np.floating)) and float(value).is_integer():
        return str(int(value))
    return str(value)


def _column_digest(values: pd.Series) -> str:
    """Fingerprint of a whole column; equal fingerprints = identical columns."""
    as_float = values.astype("float64")  # float32 and float64 copies of the same numbers match
    row_hashes = pd.util.hash_pandas_object(as_float, index=False).to_numpy()
    return hashlib.sha1(row_hashes.tobytes()).hexdigest()


def select_network_features(
    read_column: ColumnReader,
    labels: pd.Series,
    candidates: list[str],
    identifiers: list[str],
    near_constant_share: float | None = NEAR_CONSTANT_SHARE,
    preferred: list[str] | None = None,
) -> tuple[list[str], list[dict[str, Any]]]:
    """Return (kept features in the original order, excluded features with reasons).

    `read_column(name)` returns one TRAINING column. `labels` are the training labels, used only
    to describe where the rare values of a near-constant column are.
    `near_constant_share=None` switches the near-constant rule off (only truly constant columns go).
    """
    preferred = LIVE_CONTRACT if preferred is None else preferred
    banned = set(identifiers) | HELPER_COLUMNS
    excluded: list[dict[str, Any]] = []
    survivors: list[str] = []
    digests: dict[str, str] = {}
    n_rows = len(labels)

    for name in candidates:
        if name in banned:
            excluded.append({"feature": name, "reason": "identifier",
                             "detail": "Identifier or helper column: it says who/when, not how the traffic behaves."})
            continue
        values = read_column(name)
        counts = values.value_counts(dropna=False)
        top_value, top_rows = counts.index[0], int(counts.iloc[0])
        if len(counts) == 1:
            excluded.append({"feature": name, "reason": "constant",
                             "detail": f"Always {_fmt(top_value)} in all {n_rows:,} training rows."})
            continue
        share = top_rows / n_rows
        if near_constant_share is not None and share >= near_constant_share:
            rare = labels[(values != top_value).to_numpy()].value_counts()
            by_class = ", ".join(f"{k} {int(v):,}" for k, v in rare.items())
            excluded.append({"feature": name, "reason": "near_constant",
                             "detail": f"{_fmt(top_value)} in {share:.4%} of training rows; only "
                                       f"{n_rows - top_rows:,} rows differ ({by_class})."})
            continue
        survivors.append(name)
        digests[name] = _column_digest(values)

    # Exact duplicates: keep one name per identical group (the canonical E.3 name if there is one).
    groups: dict[str, list[str]] = {}
    for name in survivors:
        groups.setdefault(digests[name], []).append(name)
    dropped_as_copy: set[str] = set()
    for members in groups.values():
        if len(members) < 2:
            continue
        keep = next((m for m in members if m in preferred), members[0])
        for other in members:
            if other != keep:
                dropped_as_copy.add(other)
                excluded.append({"feature": other, "reason": "duplicate",
                                 "detail": f"Identical to '{keep}' in every training row (kept '{keep}')."})
    kept = [name for name in survivors if name not in dropped_as_copy]
    return kept, excluded

