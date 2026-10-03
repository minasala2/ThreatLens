"""Combine phishing URL sources with Tranco benign URLs into one labelled dataset.

Steps (each counted in the report so the numbers can go in the thesis):
1. normalise every URL so trivial differences (HTTP://Example.COM:80/#top) do not count as
   different URLs;
2. drop duplicates inside each class;
3. drop URLs that appear with *both* labels (a contradiction a model cannot learn);
4. sample benign URLs to reach the chosen ratio (default 1 benign per phishing URL).
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit, urlunsplit

import pandas as pd

OUTPUT_COLUMNS = ["url", "label", "source", "collected_at"]
DEFAULT_PORTS = {"http": "80", "https": "443"}

# Shown in the GUI and saved in provenance: honest about the main weakness of this recipe.
HOMEPAGE_BIAS_WARNING = (
    "Tranco provides only home-page addresses (https://domain/), while phishing URLs usually "
    "have long paths. A model can learn 'long path = phishing' instead of real phishing signs, "
    "so scores on this dataset will look better than in real use. Mention this in the report; "
    "adding benign URLs with paths (e.g. from a Kaggle/Mendeley dataset) reduces the bias."
)


def normalise_url(raw: str) -> str | None:
    """Lower-case scheme and host, drop default ports and #fragments, empty path -> "/".

    The path and query keep their case because servers treat them as case-sensitive.
    Returns None for empty input.
    """
    text = (raw or "").strip()
    if not text:
        return None
    if "://" not in text:
        text = "http://" + text
    try:
        parts = urlsplit(text)
        host = (parts.hostname or "").rstrip(".")
        port = parts.port
    except ValueError:  # malformed (e.g. a bad IPv6 literal): keep it as typed
        return text
    if not host:
        return text
    scheme = parts.scheme.lower()
    netloc = host
    if port is not None and str(port) != DEFAULT_PORTS.get(scheme):
        netloc = f"{host}:{port}"
    if parts.username:  # keep user@ because it is a classic phishing trick
        netloc = f"{parts.username}@{netloc}"
    return urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))


def _prepare(df: pd.DataFrame) -> pd.DataFrame:
    out = df[OUTPUT_COLUMNS].copy()
    out["url"] = out["url"].astype("string").map(normalise_url, na_action="ignore")
    return out.dropna(subset=["url"])


def build_dataset(
    phishing: list[pd.DataFrame],
    benign: pd.DataFrame,
    ratio: float,
    seed: int,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Return (dataset, stats). `ratio` = benign URLs per phishing URL."""
    phish = _prepare(pd.concat(phishing, ignore_index=True))
    phish = phish[phish["label"] == "phishing"]
    good = _prepare(benign)
    good = good[good["label"] == "legitimate"]
    stats: dict[str, Any] = {"phishing_in": int(len(phish)), "benign_in": int(len(good))}

    phish = phish.drop_duplicates(subset="url")
    good = good.drop_duplicates(subset="url")
    stats["phishing_after_dedup"] = int(len(phish))
    stats["benign_after_dedup"] = int(len(good))

    conflicts = set(phish["url"]) & set(good["url"])
    phish = phish[~phish["url"].isin(conflicts)]
    good = good[~good["url"].isin(conflicts)]
    stats["conflicting_removed"] = len(conflicts)

    if phish.empty:
        raise ValueError("No phishing URLs left after cleaning; import a phishing source first.")
    wanted = round(len(phish) * ratio)
    if wanted > len(good):
        stats["warning_short_benign"] = (
            f"Wanted {wanted:,} benign URLs for ratio {ratio} but only {len(good):,} are available; "
            "used all of them. Import a larger Tranco top-N to reach the ratio."
        )
        wanted = len(good)
    good = good.sample(n=wanted, random_state=seed) if wanted < len(good) else good

    result = pd.concat([phish, good], ignore_index=True).sample(frac=1.0, random_state=seed)
    stats["phishing_out"] = int((result["label"] == "phishing").sum())
    stats["benign_out"] = int((result["label"] == "legitimate").sum())
    stats["ratio_requested"] = ratio
    stats["seed"] = seed
    return result.reset_index(drop=True), stats
