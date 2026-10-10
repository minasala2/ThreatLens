"""MODEL_CARD.md: a one-page, honest description of a registered model.

Numbers come from the bundle's metadata and the registry's metrics summary (measured, not typed
in). The limitation texts are the known issues recorded in PROGRESS.md for these datasets; the
numbers inside them are filled from this model's own metrics where possible.
"""

from __future__ import annotations

from typing import Any

TASK_TEXT = {
    "network": "Classifies one network flow (CICFlowMeter features) as Benign, DoS/DDoS, BruteForce or PortScan.",
    "phishing_url": "Scores a URL's HOSTNAME as legitimate or phishing (path, query, scheme and 'www.' are ignored).",
}


def build_card(meta: dict[str, Any], summary: dict[str, Any]) -> str:
    anomaly = meta.get("kind") == "anomaly"
    lines = [
        f"# Model card: {meta.get('model_name') or meta.get('algorithm_label')}",
        "",
        "## What it detects",
        "Benign vs Attack anomaly detector (learned from Benign flows only)." if anomaly else TASK_TEXT.get(meta["task"], meta["task"]),
        "",
        "## Model",
        f"- Algorithm: {meta.get('algorithm_label')} ({meta.get('variant')}), seed {meta.get('seed')}, "
        f"imbalance: {meta.get('imbalance')}",
        f"- Source: run #{meta.get('source_run_id')}, feature set #{meta.get('feature_set_id')}"
        + (f", extractor {meta['extractor_version']}" if meta.get("extractor_version") else ""),
        f"- Inputs: {meta.get('n_features')} features, in this exact order (inference refuses any other order): "
        + ", ".join(f"`{f}`" for f in meta.get("feature_names", [])),
        f"- Classes: {', '.join(meta.get('classes', []))}",
        f"- Decision: {_decision(meta)}",
        f"- Libraries: " + ", ".join(f"{k} {v}" for k, v in (meta.get("versions") or {}).items()),
        "",
        "## Data",
        f"- Dataset #{(meta.get('dataset') or {}).get('id')} {(meta.get('dataset') or {}).get('name')}, "
        f"version {(meta.get('dataset') or {}).get('version_tag')}",
        "- Validation: carved from TRAIN (15 %); the test split was read once, after the model and threshold were frozen.",
    ]
    if meta.get("benign_cap"):
        lines.append(f"- Benign rows capped at {meta['benign_cap']:,} for fitting only (validation and test never sampled).")
    if meta.get("tld_risk_note"):
        lines.append(f"- tld_risk: {meta['tld_risk_note']}")
    lines += ["", "## Metrics (test split, measured once)", *_metric_lines(meta, summary), "", "## Known limitations",
              *[f"- {item}" for item in _limitations(meta, summary)], ""]
    return "\n".join(lines)


def _decision(meta: dict[str, Any]) -> str:
    threshold = meta.get("threshold")
    if threshold is None:
        return "highest-probability class (argmax)"
    text = f"{meta['classes'][1]} when score >= {threshold:.4f} ({meta.get('threshold_source')})"
    phase4 = meta.get("threshold_phase4")
    if phase4 is not None and abs(phase4 - threshold) > 1e-12:
        text += f"; training threshold was {phase4:.4f}"
    return text


def _metric_lines(meta: dict[str, Any], summary: dict[str, Any]) -> list[str]:
    phase4 = meta.get("threshold_phase4")
    at = f" at the training threshold {phase4:.4f}" if phase4 is not None else ""
    lines = [f"- Macro-F1: test **{_f(summary.get('test_macro_f1'))}**{at}, validation {_f(summary.get('validation_macro_f1'))}"]
    honest = summary.get("test_macro_f1_without_free_hosting")
    if honest:
        lines.append(f"- Test macro-F1 without the {' / '.join(honest['groups_removed'])} groups "
                     f"({honest['rows_removed']:,} rows): **{_f(honest['macro_f1'])}** (the honest estimate)")
    lines += ["", "| Class | Precision | Recall | F1 | Support |", "|---|---|---|---|---|"]
    for c in summary.get("per_class", []):
        lines.append(f"| {c['class']} | {_f(c['precision'])} | {_f(c['recall'])} | {_f(c['f1'])} | {c['support']:,} |")
    extra = summary.get("extra_test")
    if extra:
        lines += ["", f"- Extra test '{extra['name']}': {extra['caught']} of {extra['rows']} caught "
                      f"(recall {_f(extra['recall'])}), {extra['note']}."]
    if summary.get("confusion"):
        lines += ["", f"Confusion matrix (rows = true, columns = predicted, order {', '.join(meta['classes'])}): "
                      f"`{summary['confusion']}`"]
    return lines


def _limitations(meta: dict[str, Any], summary: dict[str, Any]) -> list[str]:
    items: list[str] = []
    if meta["task"] == "network":
        weak = summary.get("lowest_precision")
        if weak and weak["precision"] < 0.9:
            items.append(f"{weak['class']} precision is only {_f(weak['precision'])} (recall {_f(weak['recall'])}): "
                         f"many flows predicted {weak['class']} are really another class (mostly DoS/DDoS). "
                         "The Network Analyzer's rule-based port-scan detector complements it.")
        items += [
            "Per-flow model: a port scan or brute force is many small flows, each of which can look normal on its own.",
            "Trained on CIC-IDS2017 (2017 lab traffic); Benign test rows come from the same days as training, so "
            "real networks will score lower (dataset shift).",
            "CIC labels the infiltration victim's internal scan as BENIGN (label noise); Infiltration is not a class "
            "(36 rows, kept for the correlation demo scenario).",
            "Flows with Infinity/NaN values are not scored (training dropped them).",
            "Inputs must use CICFlowMeter's feature definitions; another flow tool's columns with the same names "
            "may mean something different.",
        ]
    else:
        honest = summary.get("test_macro_f1_without_free_hosting")
        if honest:
            items.append(f"Test macro-F1 {_f(summary.get('test_macro_f1'))} is inflated by easy free-hosting phishing "
                         f"({', '.join(honest['groups_removed'])}: all phishing, all caught). Without them it is "
                         f"{_f(honest['macro_f1'])}, the same as validation. Report both.")
        if "subdomain_count" in meta.get("feature_names", []):
            items.append("Uses subdomain_count: in PhiUSIIL 50 % of phishing hosts vs 2.9 % of legitimate ones have a "
                         "subdomain, so real legitimate subdomains (mail.google.com) may be flagged.")
        else:
            items.append("Trained WITHOUT subdomain_count to avoid PhiUSIIL's subdomain shortcut; host length and "
                         "dot count can still partly encode it.")
        items += [
            "Hostname only: a phishing page on a legitimate host (compromised site, shared hosting path) looks legitimate.",
            "PhiUSIIL legitimate URLs are home pages of registered domains; unusual legitimate hosts may be flagged.",
            "suspicious_keyword_count also counts a brand inside the real domain (paypal.com scores 1).",
        ]
        if summary.get("extra_test"):
            items.append("The extra test set is small and phishing-only: its recall is indicative, precision cannot be measured.")
    return items


def _f(value: Any) -> str:
    return "n/a" if value is None else f"{float(value):.3f}"
