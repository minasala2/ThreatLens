"""Demo scenario export (Phase 7): every v1-clean flow of the infiltration victim during the attack.

Selection: Source IP OR Destination IP = 192.168.10.8, Timestamp 2017-07-06 14:00 <= t < 16:00,
from the cleaned train + test + holdout_scenario files of the dataset the active network model
was trained on. The original label is kept.

Why this file matters for the demo: Phase 2 found the victim scanning the internal network
(up to hundreds of ports per minute), but CIC-IDS2017 labels those flows BENIGN. Most of them
landed in TRAIN, so the model was literally taught "this is normal". The model is expected to
miss the scan; the port-scan RULE is what catches it. Rows that were in train are NOT new data
for the model; the scenario is a correlation demo, not an evaluation.

Output (data/scenarios/): <name>.parquet (for the analyzer), <name>.csv (to download and upload
again through the GUI) and <name>.json (the report shown in the GUI).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pandas as pd
import pyarrow.parquet as pq

from app.config import get_settings
from app.db import SessionLocal
from app.ml import inference
from app.models.dataset import DatasetVersion
from app.models.feature_set import FeatureSet
from app.models.model_record import SLOT_NETWORK
from app.services import network_rules

if TYPE_CHECKING:  # type-only: importing app.jobs here would be circular (app.jobs registers this module)
    from app.jobs.runner import JobContext

JOB_TYPE = "scenario_export"
VICTIM = "192.168.10.8"
START, END = pd.Timestamp("2017-07-06 14:00"), pd.Timestamp("2017-07-06 16:00")
NAME = "infiltration-192.168.10.8"
SPLITS = ("train", "test", "holdout")
INTERNAL = ("_time", "label", "_orig_label", "_source_file")


def paths() -> dict[str, Path]:
    folder = get_settings().data_dir / "scenarios"
    return {"parquet": folder / f"{NAME}.parquet", "csv": folder / f"{NAME}.csv", "report": folder / f"{NAME}.json"}


def read_report() -> dict[str, Any] | None:
    path = paths()["report"]
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def _version_paths() -> tuple[dict[str, str], str]:
    model = inference.get_active(SLOT_NETWORK)
    with SessionLocal() as session:
        fs = session.get(FeatureSet, model.metadata.get("feature_set_id"))
        version = session.get(DatasetVersion, fs.dataset_version_id) if fs else None
        if version is None:
            raise ValueError("The active network model's cleaned dataset version was not found.")
        return dict(version.paths or {}), f"dataset #{version.dataset_id} {version.tag}"


def select_rows(frame: pd.DataFrame) -> pd.DataFrame:
    """The victim's flows (either direction) inside the scenario window."""
    victim = (frame["Source IP"] == VICTIM) | (frame["Destination IP"] == VICTIM)
    when = (frame["_time"] >= START) & (frame["_time"] < END)
    return frame[victim & when]


def export_scenario(ctx: JobContext, _params: dict[str, Any]) -> dict[str, Any]:
    version_paths, version_name = _version_paths()
    parts = []
    for i, split in enumerate(SPLITS):
        path = version_paths.get(split)
        if not path:
            ctx.log(f"{split}: no file in {version_name}, skipped.")
            continue
        found = 0
        for batch in pq.ParquetFile(path).iter_batches(batch_size=200_000):
            ctx.check_cancelled()
            part = select_rows(batch.to_pandas())
            found += len(part)
            parts.append(part.assign(_split=split))
        ctx.log(f"{split}: {found:,} flows of {VICTIM} between {START:%H:%M} and {END:%H:%M}.")
        ctx.update(10 + 25 * (i + 1), f"Read {split}")
    if not parts:
        raise ValueError("No flows matched the scenario.")
    flows = pd.concat(parts, ignore_index=True).sort_values("_time", kind="stable").reset_index(drop=True)

    files = paths()
    files["parquet"].parent.mkdir(parents=True, exist_ok=True)
    flows.to_parquet(files["parquet"], index=False)
    # CSV in the upload format: ISO Timestamp, original label as 'Label', internal columns dropped.
    csv = flows.drop(columns=[c for c in INTERNAL if c in flows.columns])
    csv["Timestamp"] = flows["_time"].dt.strftime("%Y-%m-%d %H:%M:%S")
    csv["Label"] = flows["_orig_label"]
    csv.to_csv(files["csv"], index=False)
    ctx.update(95, "Writing the report")

    report = build_report(flows, version_name)
    files["report"].write_text(json.dumps(report, indent=2), encoding="utf-8")
    ctx.log(f"Saved {len(flows):,} flows: {report['by_split']}.")
    return {"rows": len(flows), "by_split": report["by_split"]}


def build_report(flows: pd.DataFrame, version_name: str) -> dict[str, Any]:
    rule_input = pd.DataFrame({"src": flows["Source IP"].astype(str), "dst": flows["Destination IP"].astype(str),
                               "sport": pd.to_numeric(flows["Source Port"], errors="coerce").fillna(-1).astype(int),
                               "dport": pd.to_numeric(flows["Destination Port"], errors="coerce").fillna(-1).astype(int),
                               "time": flows["_time"]})
    scans = network_rules.port_scan_windows(rule_input)
    victim_scans = scans[scans["src"] == VICTIM]
    peak = victim_scans.loc[victim_scans["ports"].idxmax()] if len(victim_scans) else None
    table = flows.groupby(["_split", "_orig_label"]).size()
    train_share = float((flows["_split"] == "train").mean())
    return {
        "name": NAME, "source": version_name, "victim": VICTIM,
        "window": [START.strftime("%Y-%m-%d %H:%M"), END.strftime("%Y-%m-%d %H:%M")],
        "rows": int(len(flows)),
        "by_split": {k: int(v) for k, v in flows["_split"].value_counts().items()},
        "by_label": {k: int(v) for k, v in flows["_orig_label"].value_counts().items()},
        "by_split_label": [{"split": s, "label": lab, "rows": int(n)} for (s, lab), n in table.items()],
        "victim_as_source": int((flows["Source IP"] == VICTIM).sum()),
        "victim_as_destination": int((flows["Destination IP"] == VICTIM).sum()),
        "port_scan_windows": int(len(victim_scans)),
        "peak_ports_per_minute": int(peak["ports"]) if peak is not None else 0,
        "peak_minute": peak["window"].strftime("%H:%M") if peak is not None else None,
        "train_share": round(train_share, 4),
        "note": (f"{train_share:.0%} of these flows were in the TRAINING split labelled BENIGN, so the model was taught "
                 "that they are normal. Expect the model to miss the scan; the port-scan rule is what catches it. "
                 "Rows from train are not unseen data, so this file is a demo scenario, not an evaluation."),
        "files": {k: str(v) for k, v in paths().items()},
    }
