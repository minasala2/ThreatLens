"""Timestamp parsing for CIC-IDS2017 GeneratedLabelledFlows.

What the real files contain (checked on all 8 files, 2026-10-04):
- Monday:      `03/07/2017 08:55:58`  (dd/mm/yyyy, zero-padded, with seconds)
- other files: `4/7/2017 9:11`        (d/m/yyyy, minutes only)
- day first: 03/07/2017 is Monday 3 July 2017 (the capture week is 3-7 July 2017);
- a 12-hour clock WITHOUT AM/PM: afternoon flows say `2:19` for 14:19. No file has hour 6 or 7.

Rule: an hour below `pm_if_hour_below` (8) is afternoon, so add 12 hours. After the rule every
attack window matches the published CIC-IDS2017 schedule (e.g. SSH-Patator 14:09-15:11).
"""

from __future__ import annotations

import re
from typing import Any

import pandas as pd

_DIGIT = re.compile(r"\d")


def shape_of(text: str) -> str:
    """'4/7/2017 9:11' -> '9/9/9999 9:99'. Used to report which formats a file contains."""
    return _DIGIT.sub("9", text)


def parse_timestamps(
    raw: pd.Series, *, day_first: bool = True, pm_if_hour_below: int = 8
) -> tuple[pd.Series, dict[str, Any]]:
    """Parse CIC timestamp text into datetimes and apply the afternoon rule.

    Returns the parsed series and stats {"formats": {shape: rows}, "shifted_to_pm": n}.
    Raises ValueError (with examples) if any value cannot be parsed, because a silently wrong
    time would put rows in the wrong split.
    """
    text = raw.astype("string").str.strip()
    day, month = ("%d", "%m") if day_first else ("%m", "%d")
    with_seconds = text.str.count(":") == 2
    parsed = pd.Series(pd.NaT, index=text.index, dtype="datetime64[ns]")
    if with_seconds.any():
        parsed[with_seconds] = pd.to_datetime(
            text[with_seconds], format=f"{day}/{month}/%Y %H:%M:%S", errors="coerce"
        )
    if (~with_seconds).any():
        parsed[~with_seconds] = pd.to_datetime(
            text[~with_seconds], format=f"{day}/{month}/%Y %H:%M", errors="coerce"
        )

    bad = parsed.isna()
    if bad.any():
        examples = text[bad].head(3).tolist()
        raise ValueError(f"{int(bad.sum()):,} timestamp(s) could not be parsed, e.g. {examples}.")

    afternoon = parsed.dt.hour < pm_if_hour_below
    parsed = parsed + pd.to_timedelta(afternoon.astype("int64") * 12, unit="h")
    stats = {
        "formats": {k: int(v) for k, v in text.map(shape_of).value_counts().items()},
        "shifted_to_pm": int(afternoon.sum()),
    }
    return parsed, stats


def outside_hours(times: pd.Series, valid_hours: tuple[int, int]) -> pd.Series:
    """True for times outside [start, end) hours: a sign the afternoon rule does not fit."""
    start, end = valid_hours
    return (times.dt.hour < start) | (times.dt.hour >= end)
