"""Dataset presets (BUILD_PLAN Appendix B).

A preset tells later phases how to treat a known dataset: which column is the label and what
its quirks are. Phase 1 only *suggests* a preset; the label mapping itself is applied by the
Cleaning Studio in Phase 2.
"""

from __future__ import annotations

from typing import TypedDict


class Preset(TypedDict):
    id: str
    name: str
    type: str
    label_column: str
    notes: str


PRESETS: list[Preset] = [
    {
        "id": "cic-ids2017-generated",
        "name": "CIC-IDS2017 (GeneratedLabelledFlows)",
        "type": "network_flow",
        "label_column": "Label",
        "notes": "Has Flow ID, IPs and Timestamp, so the temporal per-file split is possible. "
        "Header names have leading spaces; 'Fwd Header Length' appears twice; "
        "'Flow Bytes/s' and 'Flow Packets/s' contain Infinity.",
    },
    {
        "id": "cic-ids2017-ml",
        "name": "CIC-IDS2017 (MachineLearningCSV)",
        "type": "network_flow",
        "label_column": "Label",
        "notes": "No Timestamp or IP columns, so only a stratified random split is possible "
        "(the GUI shows a leakage warning).",
    },
    {
        "id": "cse-cic-ids2018",
        "name": "CSE-CIC-IDS2018",
        "type": "network_flow",
        "label_column": "Label",
        "notes": "Abbreviated column names (e.g. 'Tot Fwd Pkts'); one file repeats its header "
        "row inside the data. No dedicated PortScan label.",
    },
    {
        "id": "cic-ddos2019",
        "name": "CIC-DDoS2019",
        "type": "network_flow",
        "label_column": "Label",
        "notes": "Very large files; always use the row-sample cap. All non-BENIGN labels map to DoS/DDoS.",
    },
    {
        "id": "unsw-nb15",
        "name": "UNSW-NB15",
        "type": "network_flow",
        "label_column": "attack_cat",
        "notes": "Different feature schema from CIC: never mix with CIC data. "
        "Use the official training/testing files as given.",
    },
    {
        "id": "phishing-url",
        "name": "Phishing URL list",
        "type": "phishing_url",
        "label_column": "label",
        "notes": "Columns url, label (phishing|legitimate), source, collected_at. Split by domain.",
    },
    {
        "id": "phishing-email",
        "name": "Phishing e-mail",
        "type": "phishing_text",
        "label_column": "label",
        "notes": ".eml files or a CSV with text/body/subject and label. Stratified split after dedup.",
    },
]

PRESET_IDS = {p["id"] for p in PRESETS}


def get_preset(preset_id: str | None) -> Preset | None:
    return next((p for p in PRESETS if p["id"] == preset_id), None)
