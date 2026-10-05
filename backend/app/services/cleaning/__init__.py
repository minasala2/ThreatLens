"""Cleaning Studio (Phase 2): turn a raw dataset version into clean, leakage-safe train/test files.

Modules:
- `recipes`    the preset recipes (CIC-IDS2017 network flows, phishing URLs);
- `network`    small row/column steps for network flows (each one is unit-tested);
- `timestamps` CIC-IDS2017 timestamp parsing (12-hour clock without AM/PM);
- `split`      temporal-per-group and group-by-domain splits;
- `leakage`    the automatic leakage checks shown as badges;
- `urls`       the phishing URL recipe;
- `scenario`   read-only "correlation scenario check" on the held-out Infiltration rows.

Rule for the whole package: cleaning may only remove or rename data. Imputation and scaling
happen later, inside the training pipeline, fitted on the training split only.
"""
