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
6. Phase 6b reputation layer (model unchanged): OpenPhish listed -> "Phishing (OpenPhish listed)";
   else a well-known domain (services/reputation.py) -> "Safe (well-known domain)"; else the model.
   The model-alone verdict is always stored and shown next to the final one.
7. Store a ScanResult. Alert when OpenPhish lists the host OR the model says Phishing on a host
   that is not allowlisted. Repeat clicks (same host_ip + hostname within 1 h of an existing
   alert) update that alert (hit_count, first/last_seen) instead of creating another.
"""

from __future__ import annotations

import logging

import hashlib
import time
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

import pandas as pd
from sqlalchemy.orm import Session

from app.ml import inference
from app.models.model_record import SLOT_URL
from app.models.scan import Alert, ScanResult
from app.services import alerts, blocklist, correlation, explain, intel, reputation
from app.services.alerts import SEVERITY_ORDER
from app.services.features.hosts import is_ip, is_valid_host, normalise_host
from app.services.features.url import extract_host_features

logger = logging.getLogger(__name__)

SAFE_BELOW = 0.40
MAX_URL_LENGTH = 2048
EARLIEST_EVENT = datetime(2000, 1, 1)
DEDUP_WINDOW = timedelta(hours=1)
SAFE_WELL_KNOWN = "Safe (well-known domain)"
SAFE_ORG_TRUSTED = "Safe (organisation trusted list)"
PHISHING_LISTED = "Phishing (OpenPhish listed)"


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
    return alerts.higher_severity(alerts.severity_band(score), minimum)


def final_decision(verdict: str, intel_status: str, trusted: bool, org: bool = False) -> tuple[str, str]:
    """(final verdict, basis). Intel beats the allowlists; the allowlists beat the model (6b).
    org = the host is on the organisation trusted list (checked before the popularity list)."""
    if intel_status == intel.LISTED:
        return PHISHING_LISTED, "intel"
    if org:
        return SAFE_ORG_TRUSTED, "org"
    if trusted:
        return SAFE_WELL_KNOWN, "allowlist"
    return verdict, "model"


def alert_trigger(verdict: str, intel_status: str, trusted: bool = False) -> str | None:
    """'model', 'intel', 'model+intel' or None.

    Decision A: either source raises an alert. Decision 6b: a model "Phishing" on an allowlisted
    (well-known) domain does NOT raise one; an OpenPhish listing always does.
    """
    by_model, by_intel = verdict == "Phishing" and not trusted, intel_status == intel.LISTED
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
def score_host(host: str) -> tuple[inference.LoadedModel, pd.DataFrame, float, float, str]:
    """Model step only, nothing stored: (model, feature row, P(phishing), threshold, verdict).
    Used by scan_url and by live DNS mode for hosting-platform hosts (shown, never alerted)."""
    model = inference.get_active(SLOT_URL)  # NoActiveModel -> 409 in the router
    if model.tld_risk is None:
        raise RuntimeError(f"Model #{model.model_id} has no tld_risk table; register it again.")
    meta = model.metadata
    # The extractor the model was TRAINED with; models registered before host-v2 have no key and
    # were all trained with host-v1. Without this, a feature change silently shifts old models' scores.
    version = meta.get("extractor_version") or "host-v1"
    X = inference.url_feature_frame([host], meta["feature_names"], model.tld_risk["inference"], version)
    scored = inference.predict_with(model, list(X.columns), X.to_numpy().tolist())["results"][0]
    if scored["score"] is None:
        raise ScanInputError(f"The model could not score this host: {scored['skipped']}")
    probability = float(scored["score"])  # P(phishing): classes are [legitimate, phishing]
    threshold = float(meta["threshold"])
    return model, X, probability, threshold, verdict_for(probability, threshold)


def scan_url(session: Session, url: str, host_ip: str | None = None, event_time: datetime | None = None,
             kind: str = "url") -> ScanResult:
    """Scan one URL, store the result (and an alert if needed), return the stored ScanResult.
    kind "dns" = the host came from a live DNS query (live-dns branch), not from a person."""
    started = time.perf_counter()
    host = host_of(url)
    when = clean_event_time(event_time)
    model, X, probability, threshold, verdict = score_host(host)

    tld = extract_host_features(host)["tld"]
    explanation = explain.explain(model.pipeline, X, {"host": host, "tld": tld})
    lookups = intel.lookup(host)
    rep = reputation.check(host)
    intel_status = lookups["openphish"]["status"]
    final, basis = final_decision(verdict, intel_status, rep["trusted"], rep["status"] == "org_trusted")
    latency_ms = (time.perf_counter() - started) * 1000

    scan = ScanResult(
        kind=kind, url=url.strip(), input_hash=hashlib.sha256(url.strip().encode("utf-8")).hexdigest(),
        hostname=host, probability=round(probability, 6), verdict=verdict, threshold_used=threshold,
        final_verdict=final, final_basis=basis, reputation=rep,
        safe_cutoff=bands(threshold)[0],
        reasons=explanation["reasons"],
        intel={"providers": lookups, "explanation_note": explanation["note"], "bias": explanation.get("bias"),
               "notes": notes_for(url, host)},
        model_id=model.model_id, model_name=model.name, latency_ms=round(latency_ms, 1),
        host_ip=host_ip, event_time=when,
    )
    session.add(scan)
    session.flush()  # gives scan.id for the alert

    trigger = alert_trigger(verdict, intel_status, rep["trusted"])
    if trigger:
        alert = _matching_alert(session, scan)
        if alert is None:
            alert = _phishing_alert(scan, trigger, lookups)
            session.add(alert)
            session.flush()
        else:
            _add_hit(alert, scan, trigger)
        scan.alert_id = alert.id
    session.commit()
    # After the commit on purpose: the alert is saved even if correlation fails (Phase 8).
    if scan.alert_id is not None:
        correlation.safe_correlate(session, [scan.alert_id])
    try:  # automatic blocking only on strong evidence (services/blocklist.py); never breaks a scan
        blocklist.maybe_auto_block(session, scan, model.model_id, model.folder)
    except Exception:  # noqa: BLE001
        logger.exception("Automatic blocking failed for %s", scan.hostname)
    return scan


def merge_triggers(old: str, new: str) -> str:
    parts = set(old.split("+")) | set(new.split("+"))
    return "+".join(p for p in ("model", "intel") if p in parts)


def _matching_alert(session: Session, scan: ScanResult) -> Alert | None:
    """The newest phishing alert for the same host_ip + hostname whose [first_seen, last_seen]
    is within 1 hour of this event (a missing host_ip only matches a missing host_ip)."""
    return alerts.find_open_alert(
        session, source="phishing", alert_type="phishing_url", host_ip=scan.host_ip,
        start=scan.event_time, end=scan.event_time, window=DEDUP_WINDOW,
        same=lambda alert: (alert.evidence or {}).get("hostname") == scan.hostname,
    )


def _add_hit(alert: Alert, scan: ScanResult, trigger: str) -> None:
    """Repeat click: count it, widen the time span, keep the strongest score and severity."""
    alert.hit_count = (alert.hit_count or 1) + 1
    alerts.widen(alert, scan.event_time, scan.event_time)  # event_time stays the FIRST click
    alert.score = max(alert.score, scan.probability)
    alert.severity = alerts.higher_severity(alert.severity, severity_for(alert.score))
    evidence = dict(alert.evidence or {})  # new dict so SQLAlchemy sees the JSON change
    evidence["trigger"] = merge_triggers(evidence.get("trigger", trigger), trigger)
    evidence["scan_ids"] = [*evidence.get("scan_ids", [alert.scan_id]), scan.id]
    alert.evidence = evidence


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
                  "final_verdict": scan.final_verdict, "threshold": scan.threshold_used, "model_id": scan.model_id,
                  "model_name": scan.model_name, "openphish": lookups["openphish"], "scan_ids": [scan.id]},
        scan_id=scan.id, model_id=scan.model_id, status="new",
        hit_count=1, first_seen=scan.event_time, last_seen=scan.event_time,
    )
