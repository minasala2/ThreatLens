"""Well-known-domain allowlist (Phase 6b, hackathon decision). The model (#28) is NOT changed.

Why: model #28 flags real sites with a subdomain (mail.google.com 0.59, login.microsoftonline.com
0.98) because PhiUSIIL's legitimate URLs are almost all homepages. Retraining needs new data, so
for the hackathon a reputation layer sits AFTER the model:

    host's registered domain is in the Tranco top 10,000      -> "Safe (well-known domain)"
    ... unless it is a hosting platform where anyone can publish (config/hosting_platforms.txt)
    ... and never for an IP address.
    (OpenPhish listing beats the allowlist; that rule lives in scanner.py.)

ORGANISATION TRUSTED LIST (live-dns branch): config/org_trusted_domains.txt, checked FIRST
(before Tranco): local domains this organisation trusts and that Tranco under-ranks
(univsul.edu.iq, gov.krd, ...). A customer-configurable allowlist, NOT a model fix.

Registered domain uses the Public Suffix List WITH its private section (bundled snapshot, no
network). That section lists platforms such as web.app or github.io as suffixes, so for
'x.web.app' the registered domain is 'x.web.app' itself, which is not in Tranco. The model's
features still use the plain PSL (features/hosts.py) so training stays reproducible.

Tranco is a POPULARITY list, not a safety list: a popular domain can still host phishing
(Google Forms on docs.google.com). That limitation is shown in the GUI and recorded.
"""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

import pandas as pd
import tldextract
from sqlalchemy import select

from app.db import SessionLocal
from app.models.dataset import DS_READY, Dataset
from app.services.features.hosts import is_ip, normalise_host

TOP_N = 10_000
PLATFORMS_FILE = Path(__file__).resolve().parents[2] / "config" / "hosting_platforms.txt"
ORG_TRUSTED_FILE = Path(__file__).resolve().parents[2] / "config" / "org_trusted_domains.txt"

# include_psl_private_domains=True is the important difference from features/hosts.py.
PRIVATE_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)

_lock = threading.Lock()
_tranco: dict[str, Any] = {"dataset_id": None, "ranks": {}, "downloaded_at": None}


def registered_domain(host: str) -> str:
    """'mail.google.com' -> 'google.com'; 'x.web.app' -> 'x.web.app' (private PSL); IP -> itself."""
    if is_ip(host):
        return host
    return PRIVATE_EXTRACTOR(host).top_domain_under_public_suffix or host


def load_platforms(path: Path = PLATFORMS_FILE) -> dict[str, str]:
    """domain -> group letter ('a', 'b', 'c') from the config file."""
    out: dict[str, str] = {}
    group = "a"
    for line in path.read_text(encoding="utf-8").splitlines():
        text = line.split("#", 1)[0].strip()
        if not text:
            continue
        if text.startswith("["):
            group = text[1]
            continue
        out[text.lower()] = group
    return out


def load_org_trusted(path: Path = ORG_TRUSTED_FILE) -> set[str]:
    """The organisation's trusted domains (read every time: editing the file needs no restart)."""
    if not path.exists():
        return set()
    lines = (line.split("#", 1)[0].strip().lower() for line in path.read_text(encoding="utf-8").splitlines())
    return {line.rstrip(".") for line in lines if line}


def org_trusted_domain(host: str, org: set[str] | None = None) -> str | None:
    """The listed domain that covers `host` ('www2.univsul.edu.iq' -> 'univsul.edu.iq'), else None."""
    org = load_org_trusted() if org is None else org
    return next((d for d in sorted(org) if host == d or host.endswith("." + d)), None)


def _newest_tranco() -> tuple[int, str, str | None] | None:
    with SessionLocal() as session:
        dataset = session.scalars(
            select(Dataset).where(Dataset.source == "tranco", Dataset.status == DS_READY)
            .order_by(Dataset.created_at.desc())
        ).first()
        if dataset is None:
            return None
        raw = next((v for v in dataset.versions if v.tag == "v0-raw"), None)
        if raw is None or "raw" not in (raw.paths or {}):
            return None
        return dataset.id, raw.paths["raw"], (dataset.provenance or {}).get("downloaded_at")


def tranco_ranks(top_n: int = TOP_N) -> dict[str, Any]:
    """{"dataset_id", "downloaded_at", "ranks": {registered domain: best rank}} for the top N."""
    feed = _newest_tranco()
    if feed is None:
        return {"dataset_id": None, "ranks": {}, "downloaded_at": None}
    with _lock:
        if _tranco["dataset_id"] != feed[0]:
            df = pd.read_parquet(feed[1], columns=["url", "rank"])
            df = df[df["rank"] <= top_n]
            ranks: dict[str, int] = {}
            for url, rank in zip(df["url"], df["rank"]):
                host = normalise_host(url)
                if host:
                    domain = registered_domain(host)
                    ranks[domain] = min(ranks.get(domain, rank), int(rank))
            _tranco.update(dataset_id=feed[0], ranks=ranks, downloaded_at=feed[2])
        return dict(_tranco)


def check(host: str, platforms: dict[str, str] | None = None, ranks: dict[str, Any] | None = None,
          org: set[str] | None = None) -> dict[str, Any]:
    """Is this host trusted (organisation list, then well-known domain)? Returns trusted flag,
    status, reason and the evidence."""
    platforms = load_platforms() if platforms is None else platforms
    tranco = tranco_ranks() if ranks is None else ranks
    domain = registered_domain(host)
    base = {"registered_domain": domain, "tranco_dataset_id": tranco["dataset_id"],
            "tranco_downloaded_at": tranco["downloaded_at"], "tranco_rank": None, "top_n": TOP_N}
    if is_ip(host):
        return {**base, "trusted": False, "status": "ip", "detail": "IP addresses are never on the allowlist."}
    listed = org_trusted_domain(host, org)
    if listed is not None:
        return {**base, "trusted": True, "status": "org_trusted", "org_domain": listed,
                "detail": f"{listed} is on the organisation trusted list (config/org_trusted_domains.txt)."}
    if tranco["dataset_id"] is None:
        return {**base, "trusted": False, "status": "unavailable",
                "detail": "No Tranco list imported (Datasets page, Import from source), so no allowlist."}
    if domain in platforms:
        return {**base, "trusted": False, "status": "platform",
                "detail": f"{domain} is a hosting platform where anyone can publish, so popularity does not count."}
    rank = tranco["ranks"].get(domain)
    if rank is None:
        return {**base, "trusted": False, "status": "unknown", "detail": f"{domain} is not in the Tranco top {TOP_N:,}."}
    return {**base, "trusted": True, "status": "well_known", "tranco_rank": rank,
            "detail": f"{domain} is #{rank:,} in the Tranco list of popular sites (top {TOP_N:,})."}
