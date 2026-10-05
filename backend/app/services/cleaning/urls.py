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
import tldextract

from app.services.phishing_builder import normalise_url

# suffix_list_urls=() -> never fetch the list; use the bundled snapshot.
# cache_dir=None      -> never write a cache file into the user's home folder.
OFFLINE_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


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
