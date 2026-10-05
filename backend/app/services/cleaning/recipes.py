"""Preset cleaning recipes (BUILD_PLAN Phase 2 + Appendix B).

A recipe is plain JSON-able data, so the exact recipe used is saved inside every cleaned
dataset version (reproducibility) and can be shown in the GUI and the report appendix.

Hackathon scope: presets only, no recipe editor. Change a preset here, not in the GUI.
"""

from __future__ import annotations

from typing import Any

EXCLUDE = "exclude"
HOLDOUT = "holdout"

# Network target classes, in the order the GUI shows them.
NETWORK_CLASSES = ["Benign", "DoS/DDoS", "BruteForce", "PortScan"]

# Columns that identify a flow (who, when) rather than describe its behaviour. A model that
# sees them learns "this IP / this minute was an attack", which does not transfer to a new
# network. They stay in the cleaned files (Phase 8 correlation needs them) but are never features.
CIC_IDENTIFIER_COLUMNS = [
    "Flow ID",
    "Source IP",
    "Source Port",
    "Destination IP",
    # Destination Port is excluded too: in CIC-IDS2017 each attack targets one service port
    # (21 for FTP-Patator, 22 for SSH-Patator, 80 for DoS), so the port alone "predicts" the
    # attack in this lab but not in the real world (shortcut learning).
    "Destination Port",
    "Timestamp",
]

CIC_IDS2017_RECIPE: dict[str, Any] = {
    "id": "cic-ids2017-generated",
    "name": "CIC-IDS2017 (GeneratedLabelledFlows)",
    "kind": "network_flow",
    "dataset_presets": ["cic-ids2017-generated"],
    "label_column": "Label",
    "identifier_columns": CIC_IDENTIFIER_COLUMNS,
    # Original label (after fixing its text) -> target class, "exclude" or "holdout".
    "label_map": {
        "BENIGN": "Benign",
        "DoS Hulk": "DoS/DDoS",
        "DoS GoldenEye": "DoS/DDoS",
        "DoS slowloris": "DoS/DDoS",
        "DoS Slowhttptest": "DoS/DDoS",
        "DDoS": "DoS/DDoS",
        "PortScan": "PortScan",
        "FTP-Patator": "BruteForce",
        "SSH-Patator": "BruteForce",
        "Web Attack - Brute Force": EXCLUDE,  # HTTP form brute force; out of scope for now
        "Web Attack - XSS": EXCLUDE,
        "Web Attack - Sql Injection": EXCLUDE,
        "Bot": EXCLUDE,
        "Heartbleed": EXCLUDE,
        # Never trained on, never dropped: kept aside as the Phase 8 correlation scenario.
        "Infiltration": HOLDOUT,
    },
    "timestamp": {
        "column": "Timestamp",
        "day_first": True,
        # The CIC files use a 12-hour clock without AM/PM. Capture ran ~08:40-17:10, and no
        # file contains hour 6 or 7, so hours 1-7 can only be afternoon (13:00-19:59).
        "pm_if_hour_below": 8,
        # Safety net: after the rule every time must fall inside the capture day.
        "valid_hours": [8, 18],
    },
    "split": {
        "strategy": "temporal_per_label_file",
        "train_fraction": 0.7,
    },
    "seed": 42,
}

PHISHING_URL_RECIPE: dict[str, Any] = {
    "id": "phishing-url",
    "name": "Phishing URLs",
    "kind": "phishing_url",
    "dataset_presets": ["phishing-url"],
    "url_column": "url",
    "label_column": "label",
    "labels": ["legitimate", "phishing"],
    "split": {"strategy": "group_by_domain", "train_fraction": 0.7},
    "seed": 42,
}

RECIPES: dict[str, dict[str, Any]] = {r["id"]: r for r in (CIC_IDS2017_RECIPE, PHISHING_URL_RECIPE)}


def recipes_for(dataset_type: str, dataset_preset: str | None) -> list[dict[str, Any]]:
    """Recipes that fit a dataset; ones made for its exact preset come first."""
    fitting = [r for r in RECIPES.values() if r["kind"] == dataset_type]
    return sorted(fitting, key=lambda r: dataset_preset not in r["dataset_presets"])
