"""Phishing URL recipe: normalise, validate, deduplicate, add the registered domain.

The registered domain (`paypal.co.uk` for `login.paypal.co.uk`) is what the domain-group split
uses. It comes from the Public Suffix List, which tldextract normally downloads on first use.
We force the copy bundled inside the tldextract package instead, so cleaning works offline,
gives the same answer on every machine, and never sends anything to the internet.
"""

from __future__ import annotations

import ipaddress
from typing import Any
from urllib.parse import urlsplit

import pandas as pd

from app.services.features.hosts import (  # OFFLINE_EXTRACTOR is re-exported for older imports
    OFFLINE_EXTRACTOR,
    is_valid_host,
    normalise_host,
    registered_domain_of_host,
)
from app.services.phishing_builder import normalise_url


def _host(url: str) -> str | None:
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


def is_valid_url(url: str | None) -> bool:
    """http/https with a host that is an IP address or has a dot (e.g. not 'http://localhost')."""
    if not url:
        return False
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        return False
    if parts.scheme not in ("http", "https") or not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return "." in host and " " not in host


def registered_domain(url: str) -> str:
    """'https://login.paypal.co.uk/x' -> 'paypal.co.uk'. IPs and unknown suffixes use the host."""
    host = _host(url) or ""
    result = OFFLINE_EXTRACTOR(host)
    return result.top_domain_under_public_suffix or host


def _step(rows_before: int, rows_after: int, step: str, label: str, **details: Any) -> dict[str, Any]:
    return {"step": step, "label": label, "rows_before": rows_before, "removed": rows_before - rows_after,
            "rows_after": rows_after, "details": details}


def clean_urls(df: pd.DataFrame, recipe: dict[str, Any]) -> tuple[pd.DataFrame, list[dict[str, Any]]]:
    """Run the URL steps. Returns the cleaned table (url, label, _domain, extra columns) and step stats."""
    url_col, label_col = recipe["url_column"], recipe["label_column"]
    allowed = set(recipe["labels"])
    steps: list[dict[str, Any]] = []
    out = df.rename(columns={url_col: "url", label_col: "label"}).copy()

    n = len(out)
    original = out["url"].astype("string")
    out["url"] = original.map(normalise_url, na_action="ignore")
    changed = int((out["url"].astype("string") != original).fillna(True).sum())
    steps.append(_step(n, n, "normalise", "Normalise URLs (trim, lower-case scheme/host, drop #fragment)", changed=changed))

    n = len(out)
    out = out[out["url"].map(is_valid_url)]
    steps.append(_step(n, len(out), "drop_invalid", "Drop invalid URLs (not http/https or no valid host)"))

    n = len(out)
    out["label"] = out["label"].astype("string").str.strip().str.lower()
    unknown = out.loc[~out["label"].isin(allowed), "label"].value_counts(dropna=False)
    out = out[out["label"].isin(allowed)]
    steps.append(_step(n, len(out), "drop_unknown_labels", "Drop rows with an unknown label",
                       unknown={str(k): int(v) for k, v in unknown.items()}))

    n = len(out)
    out = out.drop_duplicates(subset=["url", "label"], keep="first")
    steps.append(_step(n, len(out), "deduplicate", "Remove duplicate URLs"))

    n = len(out)
    labels_per_url = out.groupby("url")["label"].nunique()
    conflicting = labels_per_url.index[labels_per_url > 1]
    out = out[~out["url"].isin(conflicting)]
    steps.append(_step(n, len(out), "drop_conflicts", "Remove URLs labelled both phishing and legitimate",
                       urls=len(conflicting)))

    out = out.reset_index(drop=True)
    out["_domain"] = out["url"].map(registered_domain)
    steps.append(_step(len(out), len(out), "add_domain", "Add registered domain (offline Public Suffix List)",
                       domains=int(out["_domain"].nunique())))
    return out, steps


# ----- hostname-only recipe (PhiUSIIL) -----------------------------------------------------------
def map_label_values(labels: pd.Series, label_map: dict[str, str]) -> pd.Series:
    """Map raw label values with an EXPLICIT table, e.g. {'1': 'legitimate', '0': 'phishing'}.

    PhiUSIIL uses 1 = legitimate, the opposite of what many people assume, so we never guess.
    Any value not in the table stops the job instead of being silently dropped.
    """
    as_text = labels.astype("string").str.strip()
    mapped = as_text.map(label_map)
    unknown = as_text[mapped.isna()].value_counts(dropna=False)
    if len(unknown):
        shown = {str(k): int(v) for k, v in unknown.head(5).items()}
        raise ValueError(f"Label value(s) not in the recipe's label map {label_map}: {shown}. "
                         "Check that this is the dataset the recipe was written for.")
    return mapped.astype("string")


def clean_hosts(df: pd.DataFrame, recipe: dict[str, Any]) -> tuple[pd.DataFrame, list[dict[str, Any]]]:
    """Hostname-only URL cleaning. Returns (host, label, url_raw, _domain) and step stats.

    Only the URL and label columns are used. Deduplication and conflicts work on the HOST,
    because the host is all the model will see: two URLs on the same host are the same example.
    """
    steps: list[dict[str, Any]] = []
    out = pd.DataFrame({"url_raw": df[recipe["url_column"]].astype("string"),
                        "raw_label": df[recipe["label_column"]]})

    n = len(out)
    out["label"] = map_label_values(out.pop("raw_label"), recipe["label_map"])
    steps.append(_step(n, n, "map_labels", "Map labels with the recipe's explicit table",
                       label_map=recipe["label_map"], counts={str(k): int(v) for k, v in out["label"].value_counts().items()}))

    n = len(out)
    out["host"] = out["url_raw"].map(normalise_host, na_action="ignore")
    steps.append(_step(n, n, "normalise_host", "Keep only the hostname: drop scheme, a leading 'www.', path, query, port"))

    n = len(out)
    out = out[out["host"].map(is_valid_host)]
    steps.append(_step(n, len(out), "drop_invalid", "Drop rows without a valid host (IP or name with a dot)"))

    n = len(out)
    out = out.drop_duplicates(subset=["host", "label"], keep="first")
    steps.append(_step(n, len(out), "deduplicate", "Remove duplicate hosts (same host, same label)"))

    n = len(out)
    labels_per_host = out.groupby("host")["label"].nunique()
    conflicting = labels_per_host.index[labels_per_host > 1]
    out = out[~out["host"].isin(conflicting)]
    steps.append(_step(n, len(out), "drop_conflicts", "Remove hosts labelled both phishing and legitimate",
                       hosts=len(conflicting), examples=sorted(map(str, conflicting))[:10]))

    out = out.reset_index(drop=True)[["host", "label", "url_raw"]]
    out["_domain"] = out["host"].map(registered_domain_of_host)
    steps.append(_step(len(out), len(out), "add_domain", "Add registered domain (offline Public Suffix List)",
                       domains=int(out["_domain"].nunique())))
    return out, steps


def shortcut_table(urls: pd.Series, labels: pd.Series, host_only: bool) -> list[dict[str, Any]]:
    """Per class: % with a path, % with a query, % https, % www, median length.

    Run on the raw URLs (before) and on the cleaned hosts (after). After cleaning, no single
    simple signal like these should separate the classes.
    """
    rows = []
    for name in sorted(labels.dropna().unique()):
        part = urls[labels == name].astype("string").fillna("")
        if host_only:  # a cleaned host has no scheme, path or query by construction
            flags = {"path": 0.0, "query": 0.0, "https": 0.0, "www": float(part.str.startswith("www.").mean() * 100)}
        else:
            parsed = part.map(_url_flags)
            flags = {k: float(parsed.map(lambda f, k=k: f[k]).mean() * 100) for k in ("path", "query", "https", "www")}
        rows.append({"class": str(name), "rows": int(len(part)), "pct_path": round(flags["path"], 1),
                     "pct_query": round(flags["query"], 1), "pct_https": round(flags["https"], 1),
                     "pct_www": round(flags["www"], 1), "median_length": float(part.str.len().median())})
    return rows


def _url_flags(url: str) -> dict[str, bool]:
    text = url.strip()
    try:
        parts = urlsplit(text if "://" in text else "http://" + text)
        host = parts.hostname or ""
    except ValueError:
        return {"path": False, "query": False, "https": False, "www": False}
    return {"path": parts.path not in ("", "/"), "query": bool(parts.query),
            "https": text.lower().startswith("https://"), "www": host.startswith("www.")}
