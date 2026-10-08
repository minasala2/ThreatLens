"""Alert rules shared by every detector: severity bands and de-duplication.

Phase 6b wrote de-duplication for the phishing scanner (repeat clicks within 1 h update one
alert). Phase 7 needs the same idea for network alerts (flows within 5 minutes extend one
alert), so the logic lives here once and each detector passes its own window and its own
"is this the same thing?" test.

Times are EVENT times (when it happened, the dataset's own naive clock), never created_at.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.scan import Alert

SEVERITY_ORDER = ("low", "medium", "high", "critical")


def severity_band(score: float) -> str:
    """Appendix G: >= 0.9 critical, >= 0.75 high, >= 0.5 medium, otherwise low."""
    return "critical" if score >= 0.9 else "high" if score >= 0.75 else "medium" if score >= 0.5 else "low"


def higher_severity(*severities: str) -> str:
    return max(severities, key=SEVERITY_ORDER.index)


def lower_severity(*severities: str) -> str:
    return min(severities, key=SEVERITY_ORDER.index)


def find_open_alert(
    session: Session,
    *,
    source: str,
    alert_type: str,
    host_ip: str | None,
    start: datetime,
    end: datetime,
    window: timedelta,
    same: Callable[[Alert], bool] = lambda _alert: True,
) -> Alert | None:
    """The newest alert this event should EXTEND instead of creating a new one, or None.

    Match: same source, alert_type and host_ip (a missing host_ip only matches a missing one),
    `same(alert)` is true (e.g. same hostname, same src_ip), and the event [start, end] comes
    within `window` of the alert's [first_seen, last_seen].
    """
    query = select(Alert).where(Alert.source == source, Alert.alert_type == alert_type)
    query = query.where(Alert.host_ip.is_(None) if host_ip is None else Alert.host_ip == host_ip)
    for alert in session.scalars(query.order_by(Alert.id.desc())):
        if not same(alert):
            continue
        first = alert.first_seen or alert.event_time
        last = alert.last_seen or alert.event_time
        if first - window <= end and start <= last + window:
            return alert
    return None


def widen(alert: Alert, start: datetime, end: datetime) -> None:
    """Stretch the alert's time span to cover [start, end]; event_time stays the FIRST sighting
    because Phase 8 correlates from when something started."""
    alert.first_seen = min(alert.first_seen or alert.event_time, start)
    alert.last_seen = max(alert.last_seen or alert.event_time, end)
    alert.event_time = alert.first_seen
