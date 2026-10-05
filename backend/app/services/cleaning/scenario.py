"""Correlation scenario check: a read-only look at the held-out Infiltration rows (no model).

Question it answers for Phase 8: after the victim host was infected, did it behave in a way a
simple rule ("one source talks to many ports") would notice? If yes, an Infiltration-like
incident can be built by correlating that rule alert with the rare C2 connection.

The counts use the RAW data of the scenario file (before dedup), because a live sensor sees
every flow, not a deduplicated training set.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Any

import pandas as pd
import pyarrow.parquet as pq

from app.services.cleaning.timestamps import parse_timestamps

_COLUMNS = ["Source IP", "Destination IP", "Destination Port", "Timestamp", "Label", "_source_file"]


def _is_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _ip_counts(series: pd.Series) -> list[dict[str, Any]]:
    return [{"ip": str(ip), "rows": int(n), "internal": _is_private(str(ip))} for ip, n in series.value_counts().items()]


def scenario_check(
    holdout: pd.DataFrame,
    raw_path: Path,
    timestamp_rule: dict[str, Any],
    label_fixer: Any,
    window: tuple[int, int] = (14, 16),
) -> dict[str, Any]:
    """Summarise the held-out rows and the victim's own outgoing traffic in its file."""
    if holdout.empty or "Source IP" not in holdout.columns:
        return {"available": False, "reason": "No held-out rows with IP addresses."}

    times = holdout["_time"]
    result: dict[str, Any] = {
        "available": True,
        "rows": int(len(holdout)),
        "time_first": times.min().isoformat(),
        "time_last": times.max().isoformat(),
        "source_ips": _ip_counts(holdout["Source IP"]),
        "destination_ips": _ip_counts(holdout["Destination IP"]),
        "destination_ports": {str(int(p)): int(n) for p, n in holdout["Destination Port"].value_counts().items()},
        "window": f"{window[0]:02d}:00-{window[1]:02d}:00",
        "victims": [],
    }

    # The victim is the internal (private) address in the held-out rows; external ones are the attacker.
    ips = pd.concat([holdout["Source IP"], holdout["Destination IP"]])
    victims = [ip for ip in ips.value_counts().index if _is_private(str(ip))]
    files = sorted(holdout["_source_file"].unique())

    for victim in victims:
        flows = pq.read_table(
            raw_path, columns=_COLUMNS,
            filters=[("Source IP", "=", victim), ("_source_file", "in", files)],
        ).to_pandas()
        flows["_time"], _ = parse_timestamps(
            flows["Timestamp"], day_first=timestamp_rule["day_first"],
            pm_if_hour_below=timestamp_rule["pm_if_hour_below"],
        )
        hours = flows["_time"].dt.hour
        flows = flows[(hours >= window[0]) & (hours < window[1])]
        labels = label_fixer(flows["Label"]).fillna("<missing>")
        grouped = labels.where(labels.isin(["BENIGN", "PortScan", "Infiltration"]), "other")
        per_minute = flows.groupby(flows["_time"].dt.floor("min"))["Destination Port"].nunique()
        busiest = per_minute.idxmax() if len(per_minute) else None
        result["victims"].append({
            "ip": str(victim),
            "files": files,
            "flows_originated": int(len(flows)),
            "distinct_destination_ips": int(flows["Destination IP"].nunique()),
            "distinct_destination_ports": int(flows["Destination Port"].nunique()),
            "label_breakdown": {k: int((grouped == k).sum()) for k in ["BENIGN", "PortScan", "Infiltration", "other"]},
            "other_labels": {str(k): int(v) for k, v in labels[grouped == "other"].value_counts().items()},
            "max_distinct_ports_in_one_minute": int(per_minute.max()) if len(per_minute) else 0,
            "busiest_minute": busiest.isoformat() if busiest is not None else None,
        })
    return result
