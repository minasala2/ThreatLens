"""URL scan pipeline: text -> hostname -> features -> active model -> verdict + reasons + intel.

Safety: the URL is treated as TEXT. It is never fetched, opened, resolved or sent anywhere.

Steps, each reusing the code training used (so the scanner cannot drift from training):
1. `normalise_host` (the PhiUSIIL recipe's function): scheme, one leading 'www.', path, query
   and port removed, international letters -> punycode.
2. `inference.url_feature_frame` with the ACTIVE model's own tld_risk table, then the strict
   `inference.predict_with` (refuses a column list that is not the model's).
3. Verdict bands. Safe < safe_cutoff <= Suspicious < threshold <= Phishing, where
   safe_cutoff = min(0.40, threshold) so the bands can never be inverted, and the threshold is
   read from the active model (the Models page threshold tuner changes it).
4. Reasons from XGBoost's own contributions (services/explain.py).
5. OpenPhish from the local feed copy (services/intel.py), reported side by side.
6. Store a ScanResult; create ONE Alert when the model says Phishing OR OpenPhish lists the host.
"""

from __future__ import annotations

import hashlib
import time
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from app.ml import inference
from app.models.model_record import SLOT_URL
from app.models.scan import Alert, ScanResult
from app.services import explain, intel
from app.services.features.hosts import is_ip, is_valid_host, normalise_host
from app.services.features.url import extract_host_features

SAFE_BELOW = 0.40
MAX_URL_LENGTH = 2048
EARLIEST_EVENT = datetime(2000, 1, 1)
SEVERITY_ORDER = ("low", "medium", "high", "critical")


class ScanInputError(ValueError):
    """The text cannot be scanned (no host, too long, bad time). Shown to the user as is."""


# ----- small rules (unit-tested one by one) ---------------------------------------------------
def bands(threshold: float) -> tuple[float, float]:
    """(safe_cutoff, threshold). If the tuner sets the threshold below 0.40 Suspicious is empty."""
    return min(SAFE_BELOW, threshold), threshold


def verdict_for(probability: float, threshold: float) -> str:
    safe_cutoff, _ = bands(threshold)
    if probability >= threshold:
        return "Phishing"
    return "Safe" if probability < safe_cutoff else "Suspicious"


def severity_for(score: float, minimum: str = "medium") -> str:
    """Appendix G bands (>= 0.9 critical, >= 0.75 high, >= 0.5 medium, else low), raised to `minimum`.

    Phishing alerts are at least medium (student decision B): with the threshold near 0.46 a
    real Phishing verdict would otherwise often be "low" and sink to the bottom of the list.
    """
    band = "critical" if score >= 0.9 else "high" if score >= 0.75 else "medium" if score >= 0.5 else "low"
    return max(band, minimum, key=SEVERITY_ORDER.index)


def alert_trigger(verdict: str, intel_status: str) -> str | None:
    """'model', 'intel', 'model+intel' or None (student decision A: either source raises an alert)."""
    by_model, by_intel = verdict == "Phishing", intel_status == intel.LISTED
    if by_model and by_intel:
        return "model+intel"
    return "model" if by_model else "intel" if by_intel else None


def clean_event_time(value: datetime | None) -> datetime:
    """Event time as given, no time-zone conversion (decision 1); default = server's local now.

    A time-zone suffix (e.g. 'Z') is dropped without shifting the clock, because CIC-IDS2017
    times are naive local times and Phase 8 compares them with these.
    """
    if value is None:
        return datetime.now().replace(microsecond=0)
    naive = value.replace(tzinfo=None)
    latest = datetime.now() + timedelta(days=1)
    if not EARLIEST_EVENT <= naive <= latest:
        raise ScanInputError(f"Event time {naive:%Y-%m-%d %H:%M} is outside 2000-01-01 .. tomorrow.")
    return naive


def host_of(url: str) -> str:
    text = url.strip()
    if not text:
        raise ScanInputError("Type a URL or a host name to scan.")
    if len(text) > MAX_URL_LENGTH:
        raise ScanInputError(f"The URL is {len(text):,} characters; at most {MAX_URL_LENGTH:,} are accepted.")
    host = normalise_host(text)
    if not is_valid_host(host):
        raise ScanInputError(
            f"Could not find a website host name in '{text[:80]}'. Enter something like "
            "https://example.com/login or an IP address (a single word such as 'localhost' is not enough)."
        )
    return host  # type: ignore[return-value]


def notes_for(url: str, host: str) -> list[str]:
    """Honest remarks shown under the result (what was ignored, what the model never saw)."""
    notes = []
    text = url.strip()
    try:
        parts = urlsplit(text if "://" in text else "http://" + text)
        has_rest = parts.path not in ("", "/") or bool(parts.query) or bool(parts.fragment)
    except ValueError:
        has_rest = False
    if has_rest:
        notes.append("Only the host name was scored. The path and query are ignored on purpose: in the "
                     "training data they separated the classes because of how the data was collected.")
    if is_ip(host) and ":" in host:
        notes.append("This is an IPv6 address. The training data had no IPv6 hosts, so treat this score with care.")
    elif is_ip(host):
        notes.append("This is an IP address. In the training data, IP-address hosts appeared only as phishing.")
    return notes


# ----- the pipeline ---------------------------------------------------------------------------
def scan_url(session: Session, url: str, host_ip: str | None = None, event_time: datetime | None = None) -> ScanResult:
    """Scan one URL, store the result (and an alert if needed), return the stored ScanResult."""
    started = time.perf_counter()
    host = host_of(url)
    when = clean_event_time(event_time)

    model = inference.get_active(SLOT_URL)  # NoActiveModel -> 409 in the router
    if model.tld_risk is None:
        raise RuntimeError(f"Model #{model.model_id} has no tld_risk table; register it again.")
    meta = model.metadata
    X = inference.url_feature_frame([host], meta["feature_names"], model.tld_risk["inference"])
    scored = inference.predict_with(model, list(X.columns), X.to_numpy().tolist())["results"][0]
    if scored["score"] is None:
        raise ScanInputError(f"The model could not score this host: {scored['skipped']}")
    probability = float(scored["score"])  # P(phishing): classes are [legitimate, phishing]
    threshold = float(meta["threshold"])
    verdict = verdict_for(probability, threshold)

    tld = extract_host_features(host)["tld"]
    explanation = explain.explain(model.pipeline, X, {"host": host, "tld": tld})
    lookups = intel.lookup(host)
    latency_ms = (time.perf_counter() - started) * 1000

    scan = ScanResult(
        kind="url", url=url.strip(), input_hash=hashlib.sha256(url.strip().encode("utf-8")).hexdigest(),
        hostname=host, probability=round(probability, 6), verdict=verdict, threshold_used=threshold,
        safe_cutoff=bands(threshold)[0],
        reasons=explanation["reasons"],
        intel={"providers": lookups, "explanation_note": explanation["note"], "bias": explanation.get("bias"),
               "notes": notes_for(url, host)},
        model_id=model.model_id, model_name=model.name, latency_ms=round(latency_ms, 1),
        host_ip=host_ip, event_time=when,
    )
    session.add(scan)
    session.flush()  # gives scan.id for the alert

    trigger = alert_trigger(verdict, lookups["openphish"]["status"])
    if trigger:
        alert = _phishing_alert(scan, trigger, lookups)
        session.add(alert)
        session.flush()
        scan.alert_id = alert.id
    session.commit()
    return scan


def _phishing_alert(scan: ScanResult, trigger: str, lookups: dict[str, Any]) -> Alert:
    who = {"model": "the model", "intel": "OpenPhish", "model+intel": "the model and OpenPhish"}[trigger]
    explanation = [r["sentence"] for r in scan.reasons if r["direction"] == "phishing"]
    if trigger == "intel":
        explanation.insert(0, f"OpenPhish lists this host, but the model said {scan.verdict} "
                              f"({scan.probability:.0%}). The two disagree.")
    return Alert(
        source="phishing", alert_type="phishing_url", severity=severity_for(scan.probability),
        score=scan.probability, title=f"Phishing link {scan.hostname} flagged by {who}",
        explanation=explanation, host_ip=scan.host_ip, src_ip=None, dst_ip=None, event_time=scan.event_time,
        evidence={"trigger": trigger, "url": scan.url, "hostname": scan.hostname, "verdict": scan.verdict,
                  "threshold": scan.threshold_used, "model_id": scan.model_id, "model_name": scan.model_name,
                  "openphish": lookups["openphish"]},
        scan_id=scan.id, model_id=scan.model_id, status="new",
    )
