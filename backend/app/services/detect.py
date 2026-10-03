"""Guess what kind of dataset a file is, from its column names and a few sample rows.

This is a set of readable rules, not machine learning: each rule that fires adds a plain
English reason, which the GUI shows in the confirmation panel. The user always has the last
word, so a wrong guess is cheap; that is why simple rules are good enough here.
"""

from __future__ import annotations

from typing import Any

import pandas as pd

# Columns that only appear in CICFlowMeter output (CIC-IDS2017 / CIC-DDoS2019 long names).
_CIC_LONG = {"Flow Duration", "Total Fwd Packets", "Total Backward Packets", "Flow Bytes/s"}
# CSE-CIC-IDS2018 uses abbreviated names for the same features.
_CIC_SHORT = {"Dst Port", "Tot Fwd Pkts", "Tot Bwd Pkts", "Flow Byts/s"}
_UNSW = {"attack_cat", "sbytes", "dbytes", "dur", "proto"}
_GENERIC_FLOW = {"Protocol", "Destination Port", "Dst Port", "Flow Duration", "proto", "dur"}
_IDENTIFIERS = {"Flow ID", "Source IP", "Destination IP", "Timestamp"}
_URL_COLUMNS = ("url", "URL", "Url", "link", "domain")
_TEXT_COLUMNS = ("text", "body", "subject", "email", "message", "Email Text", "content")
_LABEL_CANDIDATES = ("Label", "label", "attack_cat", "class", "Class", "status", "result", "type")


def _guess_label(columns: list[str], preferred: str | None = None) -> str | None:
    if preferred and preferred in columns:
        return preferred
    return next((c for c in _LABEL_CANDIDATES if c in columns), None)


def _looks_like_urls(values: pd.Series) -> bool:
    """Most non-empty values contain a dot and no spaces (true for URLs and bare domains)."""
    sample = values.dropna().astype(str).head(200)
    if sample.empty:
        return False
    hits = sample.str.contains(".", regex=False) & ~sample.str.contains(" ", regex=False)
    return bool(hits.mean() >= 0.8)


def detect_dataset(
    columns: list[str],
    sample: pd.DataFrame | None = None,
    file_suffixes: set[str] | None = None,
) -> dict[str, Any]:
    """Return {"type", "preset", "label_column", "confidence", "reasons"} for a dataset.

    `columns` must already have surrounding whitespace stripped (ingest does that).
    """
    cols = set(columns)
    suffixes = file_suffixes or set()
    reasons: list[str] = []

    def result(dtype: str, preset: str | None, label: str | None, confidence: str) -> dict[str, Any]:
        if label:
            reasons.append(f"Label column guessed as '{label}'.")
        else:
            reasons.append("No label column found; choose one before cleaning.")
        return {
            "type": dtype,
            "preset": preset,
            "label_column": label,
            "confidence": confidence,
            "reasons": reasons,
        }

    if ".eml" in suffixes:
        reasons.append("The files are .eml e-mails.")
        return result("phishing_text", "phishing-email", _guess_label(columns), "high")

    # --- network flows ---
    if len(_CIC_LONG & cols) >= 3:
        labels = set()
        if sample is not None and "Label" in sample.columns:
            labels = set(sample["Label"].dropna().astype(str).str.strip())
        if {"SimillarHTTP", "Inbound"} & cols or any(lbl.startswith("DrDoS_") for lbl in labels):
            reasons.append("CICFlowMeter columns plus 'SimillarHTTP'/'Inbound' or DrDoS_ labels: CIC-DDoS2019.")
            return result("network_flow", "cic-ddos2019", _guess_label(columns, "Label"), "high")
        if _IDENTIFIERS <= cols:
            reasons.append(
                "CICFlowMeter long column names with Flow ID, IPs and Timestamp: "
                "CIC-IDS2017 GeneratedLabelledFlows."
            )
            return result("network_flow", "cic-ids2017-generated", _guess_label(columns, "Label"), "high")
        reasons.append(
            "CICFlowMeter long column names without Timestamp/IP columns: CIC-IDS2017 MachineLearningCSV."
        )
        return result("network_flow", "cic-ids2017-ml", _guess_label(columns, "Label"), "high")

    if len(_CIC_SHORT & cols) >= 3:
        reasons.append("Abbreviated CICFlowMeter names (e.g. 'Tot Fwd Pkts'): CSE-CIC-IDS2018.")
        return result("network_flow", "cse-cic-ids2018", _guess_label(columns, "Label"), "high")

    if len(_UNSW & cols) >= 4:
        reasons.append("Columns such as 'attack_cat', 'sbytes', 'dur': UNSW-NB15.")
        return result("network_flow", "unsw-nb15", _guess_label(columns, "attack_cat"), "high")

    # --- phishing URLs / text ---
    url_col = next((c for c in _URL_COLUMNS if c in cols), None)
    if url_col is not None and (sample is None or _looks_like_urls(sample[url_col])):
        reasons.append(f"Column '{url_col}' contains web addresses.")
        return result("phishing_url", "phishing-url", _guess_label(columns), "medium")

    text_col = next((c for c in _TEXT_COLUMNS if c in cols), None)
    if text_col is not None:
        reasons.append(f"Column '{text_col}' holds free text such as e-mail bodies.")
        return result("phishing_text", "phishing-email", _guess_label(columns), "medium")

    if len(_GENERIC_FLOW & cols) >= 2:
        reasons.append("Looks like network flow data, but not a known dataset layout.")
        return result("network_flow", None, _guess_label(columns), "low")

    reasons.append("No rule matched the column names.")
    return result("unknown", None, _guess_label(columns), "low")
