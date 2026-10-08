"""Threat-intel lookups shown NEXT TO the model verdict (never instead of it).

Why both? A blocklist only knows URLs someone already reported (brand-new phishing is missed);
the model generalises to unseen hosts but can be wrong. Showing both, and saying so when they
disagree, is more honest than merging them into one number.

Hackathon scope: OpenPhish only, from the LOCAL copy imported in the Dataset Hub (newest ready
dataset with source "openphish"). Nothing is downloaded here and the scanned URL is never sent
anywhere. To refresh the feed, import OpenPhish again on the Datasets page. Other providers
answer "not_configured".

Match rule: the feed URL's hostname (same normalise_host as the model) equals the scanned host.
"""

from __future__ import annotations

import threading
from typing import Any

import pandas as pd
from sqlalchemy import select

from app.db import SessionLocal
from app.models.dataset import DS_READY, Dataset
from app.services.features.hosts import normalise_host

LISTED, NOT_LISTED, UNAVAILABLE, NOT_CONFIGURED = "listed", "not_listed", "unavailable", "not_configured"
OTHER_PROVIDERS = {
    "google_safe_browsing": "Google Safe Browsing",
    "phishtank": "PhishTank",
    "urlhaus": "URLhaus",
}

_cache: dict[str, Any] = {"dataset_id": None, "hosts": {}, "collected_at": None, "size": 0}
_lock = threading.Lock()


def _newest_feed() -> tuple[int, str, str | None] | None:
    """(dataset id, raw parquet path, download time) of the newest ready OpenPhish import."""
    with SessionLocal() as session:
        dataset = session.scalars(
            select(Dataset).where(Dataset.source == "openphish", Dataset.status == DS_READY)
            .order_by(Dataset.created_at.desc())
        ).first()
        if dataset is None:
            return None
        raw = next((v for v in dataset.versions if v.tag == "v0-raw"), None)
        if raw is None or "raw" not in (raw.paths or {}):
            return None
        return dataset.id, raw.paths["raw"], (dataset.provenance or {}).get("downloaded_at")


def _load(dataset_id: int, path: str, collected_at: str | None) -> None:
    """host -> first feed URL with that host. Loaded once per dataset id (300 rows, milliseconds)."""
    urls = pd.read_parquet(path, columns=["url"])["url"].dropna().astype(str)
    hosts: dict[str, str] = {}
    for url in urls:
        host = normalise_host(url)
        if host and host not in hosts:
            hosts[host] = url
    _cache.update(dataset_id=dataset_id, hosts=hosts, collected_at=collected_at, size=len(urls))


def openphish(host: str) -> dict[str, Any]:
    """{"status": listed|not_listed|unavailable, ...} for one normalised host."""
    base = {"provider": "openphish", "name": "OpenPhish (local feed copy)"}
    try:
        feed = _newest_feed()
        if feed is None:
            return {**base, "status": UNAVAILABLE,
                    "detail": "No OpenPhish feed imported. Import it on the Datasets page (Import from source)."}
        with _lock:
            if _cache["dataset_id"] != feed[0]:
                _load(*feed)
            matched = _cache["hosts"].get(host)
            info = {"feed_dataset_id": feed[0], "feed_collected_at": _cache["collected_at"], "feed_size": _cache["size"]}
    except Exception as exc:  # a broken feed file must not break the scan
        return {**base, "status": UNAVAILABLE, "detail": f"Could not read the local feed ({exc.__class__.__name__})."}
    if matched:
        return {**base, **info, "status": LISTED, "matched_url": matched,
                "detail": "This host is in the OpenPhish feed."}
    return {**base, **info, "status": NOT_LISTED, "matched_url": None,
            "detail": "Not in the local OpenPhish copy (a feed only knows URLs that were already reported)."}


def lookup(host: str) -> dict[str, dict[str, Any]]:
    """All providers for one host: OpenPhish from the local copy, the rest not configured."""
    out = {"openphish": openphish(host)}
    for key, name in OTHER_PROVIDERS.items():
        out[key] = {"provider": key, "name": name, "status": NOT_CONFIGURED,
                    "detail": "Live lookups are not part of the hackathon build."}
    return out


def reset_cache() -> None:
    with _lock:
        _cache.update(dataset_id=None, hosts={}, collected_at=None, size=0)
