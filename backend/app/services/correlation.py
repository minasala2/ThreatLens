"""Correlation (Phase 8, BUILD_PLAN Appendix G, hackathon version): R1 possible_compromise.

R1 links a phishing alert to the SAME host's own network activity that started after the click:
* same `host_ip` (Phase 7 maps every network alert to its HOME_NET machine);
* only network alerts with evidence.host_role == "originator": a host being attacked from
  outside is not evidence that it clicked a phishing link;
* the network alert starts AFTER the first click and at most `corr_r1_window_minutes` after the
  LAST click (repeat clicks are one deduplicated alert with first_seen / last_seen).

Times are EVENT times (first_seen / last_seen on the dataset's clock), never created_at, so the
order in which alerts are stored does not matter: a phishing alert looks FORWARD for network
alerts, a network alert looks BACK for phishing alerts, and both end in the same incident.

Idempotent: the incident key is "R1:<host>:<phishing alert id>". Running correlation twice, or
on an alert that was extended, updates that incident instead of making a new one.

Hackathon cuts (Appendix G): R2 attack_campaign (Phase 7's alert episodes already merge repeats
of the same thing), R3 brute_force_escalation (flows do not tell us whether a login worked),
R4 scan_then_attack (time). The `rule` column on Incident leaves room for them.
"""

from __future__ import annotations

import logging
import math
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import utcnow
from app.models.incident import RULE_R1, TYPE_POSSIBLE_COMPROMISE, Incident, IncidentAlert
from app.models.scan import Alert

logger = logging.getLogger("threatifier.correlation")

SCORE_CAP = 0.99  # Appendix G: the combined score never claims certainty
CRITICAL_AT = 0.9


# ----- small facts about one alert ------------------------------------------------------------
def start_of(alert: Alert) -> datetime:
    return alert.first_seen or alert.event_time


def end_of(alert: Alert) -> datetime:
    return alert.last_seen or alert.event_time


def is_phishing(alert: Alert) -> bool:
    return alert.source == "phishing"


def is_network(alert: Alert) -> bool:
    return alert.source.startswith("ids")


FALSE_POSITIVE = "false_positive"


def is_false_positive(alert: Alert) -> bool:
    """An analyst said this alert is wrong: it must not make or keep an incident (live-dns)."""
    return alert.status == FALSE_POSITIVE


def is_originator(alert: Alert) -> bool:
    return (alert.evidence or {}).get("host_role") == "originator"


def r1_window() -> timedelta:
    return timedelta(minutes=get_settings().corr_r1_window_minutes)


def r1_links(phish: Alert, net: Alert, window: timedelta) -> bool:
    """True if `net` is evidence that the host which clicked `phish` was compromised."""
    return (
        bool(phish.host_ip)
        and net.host_ip == phish.host_ip
        and is_network(net)
        and is_originator(net)
        and start_of(net) > start_of(phish)  # strictly after the click
        and start_of(net) - end_of(phish) <= window  # inclusive: exactly 120 min still links
    )


# ----- scoring --------------------------------------------------------------------------------
def counted_score(alert: Alert, cap: float) -> tuple[float, str | None]:
    """The score an alert contributes to an incident, and a note when it is not the raw score.

    Two kinds of alert are "at most medium", so they may not count as more than `cap` either:
    * a rule alert that ML did not confirm (Appendix G). Otherwise a rule far over its threshold
      (port scan 0.93) would decide "critical" on its own, whatever the other evidence says;
    * a small ML alert (fewer than `ml_small_alert_flows` flows, Friday polish): a handful of
      normal flows called DoS/DDoS with 0.9 confidence must not make an incident critical.
    """
    evidence = alert.evidence or {}
    if alert.score > cap:
        if alert.source == "ids-rule" and not evidence.get("confirmed_by_ml"):
            return cap, "rule only, not confirmed by ML"
        flows = evidence.get("flow_count")
        if alert.source == "ids-ml" and flows is not None and flows < get_settings().ml_small_alert_flows:
            return cap, f"only {flows} flows"
    return alert.score, None


def combined_score(scores: Iterable[float]) -> float:
    """Appendix G: 1 - product(1 - score_i), capped at 0.99. Independent signals add up:
    two 0.6 alerts give 0.84, more than either alone, but never 1.0."""
    return min(SCORE_CAP, 1 - math.prod(1 - s for s in scores))


def incident_severity(score: float) -> str:
    """R1 is high; critical when the combined score reaches 0.9."""
    return "critical" if score >= CRITICAL_AT else "high"


# ----- incidents ------------------------------------------------------------------------------
def _note(text: str) -> dict[str, Any]:
    return {"at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "text": text, "auto": True}


def linked_alerts(session: Session, incident: Incident) -> list[Alert]:
    query = select(Alert).join(IncidentAlert, IncidentAlert.alert_id == Alert.id).where(
        IncidentAlert.incident_id == incident.id)
    return sorted(session.scalars(query), key=lambda a: (start_of(a), a.id))


def recompute(session: Session, incident: Incident) -> None:
    """Scores, severity, title and time span from the linked alerts. Status and notes untouched."""
    members = linked_alerts(session, incident)
    if not members:
        return
    cap = get_settings().corr_rule_only_score_cap
    parts = []
    for alert in members:
        used, note = counted_score(alert, cap)
        parts.append({"alert_id": alert.id, "alert_type": alert.alert_type, "source": alert.source,
                      "raw": round(alert.score, 6), "used": round(used, 6), "note": note})
    score = combined_score(p["used"] for p in parts)
    incident.score_parts = parts
    incident.combined_score = round(score, 6)
    incident.severity = incident_severity(score)
    incident.first_seen = min(start_of(a) for a in members)
    incident.last_seen = max(end_of(a) for a in members)
    network = [a.alert_type for a in members if is_network(a)]
    incident.title = f"Possible compromise of {incident.host_ip}: phishing click, then {', '.join(dict.fromkeys(network))}"
    incident.updated_at = utcnow()


def _upsert_r1(session: Session, phish: Alert, nets: list[Alert], notes: bool) -> Incident:
    key = f"{RULE_R1}:{phish.host_ip}:{phish.id}"
    incident = session.scalar(select(Incident).where(Incident.corr_key == key))
    if incident is None:
        incident = Incident(rule=RULE_R1, incident_type=TYPE_POSSIBLE_COMPROMISE, corr_key=key,
                            host_ip=phish.host_ip, status="open", notes=[])
        session.add(incident)
        session.flush()
        notes = False  # a brand-new incident needs no "alert linked" history lines
    have = set(session.scalars(select(IncidentAlert.alert_id).where(IncidentAlert.incident_id == incident.id)))
    added = []
    for alert, role in [(phish, "phishing"), *((n, "network") for n in nets)]:
        if alert.id not in have:
            session.add(IncidentAlert(incident_id=incident.id, alert_id=alert.id, role=role))
            added.append(alert)
    session.flush()
    if notes and added:
        incident.notes = [*(incident.notes or []),
                          *(_note(f"Alert #{a.id} ({a.alert_type}) linked automatically.") for a in added)]
    recompute(session, incident)
    return incident


def correlate(session: Session, alert: Alert, notes: bool = True) -> list[Incident]:
    """Apply R1 to one new or extended alert. Returns the incidents it created or updated."""
    window = r1_window()
    touched: list[Incident] = []
    if is_false_positive(alert):
        return touched  # recorrelate_host removes it from incidents it was already in
    if is_phishing(alert) and alert.host_ip:
        # Look FORWARD: this host's own network alerts that start after the click.
        candidates = session.scalars(select(Alert).where(
            Alert.host_ip == alert.host_ip, Alert.source.like("ids%"), Alert.status != FALSE_POSITIVE,
            Alert.event_time > start_of(alert), Alert.event_time <= end_of(alert) + window))
        nets = [n for n in candidates if r1_links(alert, n, window)]
        if nets:
            touched.append(_upsert_r1(session, alert, nets, notes))
    elif is_network(alert) and is_originator(alert) and alert.host_ip:
        # Look BACK: phishing clicks on this host shortly before the activity started.
        candidates = session.scalars(select(Alert).where(
            Alert.host_ip == alert.host_ip, Alert.source == "phishing", Alert.status != FALSE_POSITIVE,
            Alert.event_time < start_of(alert)).order_by(Alert.id))
        for phish in candidates:
            if r1_links(phish, alert, window):
                touched.append(_upsert_r1(session, phish, [alert], notes))
    # An extended alert may already sit in incidents the search above did not reach: refresh them.
    seen = {i.id for i in touched}
    for incident in session.scalars(select(Incident).join(IncidentAlert).where(IncidentAlert.alert_id == alert.id)):
        if incident.id not in seen:
            recompute(session, incident)
            touched.append(incident)
    return touched


def safe_correlate(session: Session, alert_ids: Iterable[int]) -> bool:
    """Correlate alerts that are ALREADY COMMITTED. Never raises.

    Correlation must not block detection: if it fails, its own changes are rolled back, the
    alerts stay saved, the error is logged, and "Re-run correlation" can fix it later.
    """
    ids = list(alert_ids)
    if not ids:
        return True
    try:
        for alert_id in ids:
            alert = session.get(Alert, alert_id)
            if alert is not None:
                correlate(session, alert)
        session.commit()
        return True
    except Exception:
        session.rollback()
        logger.exception("Correlation failed for alerts %s; they are saved. Use 'Re-run correlation'.", ids)
        return False


def recorrelate_host(session: Session, host_ip: str, reason: str) -> dict[str, list[int]]:
    """Rebuild one host's incidents (after an alert of it was marked / unmarked false positive).

    Links of the host's incidents are dropped and R1 runs again over the host's alerts (false
    positives are skipped). An incident that no longer has a phishing AND a network alert is
    removed; one that lost only some alerts is updated (scores recomputed) and gets a note.
    Incidents whose key still matches keep their id, status and notes. Commits.
    """
    incidents = list(session.scalars(select(Incident).where(Incident.host_ip == host_ip)))
    before = {i.id: set(session.scalars(select(IncidentAlert.alert_id).where(IncidentAlert.incident_id == i.id)))
              for i in incidents}
    if before:
        session.execute(delete(IncidentAlert).where(IncidentAlert.incident_id.in_(before)))
        session.flush()
    alerts = sorted(session.scalars(select(Alert).where(Alert.host_ip == host_ip)), key=lambda a: (start_of(a), a.id))
    for alert in alerts:
        correlate(session, alert, notes=False)
    removed, updated = [], []
    for incident in incidents:
        now = set(session.scalars(select(IncidentAlert.alert_id).where(IncidentAlert.incident_id == incident.id)))
        if not now:
            session.delete(incident)
            removed.append(incident.id)
        elif now != before[incident.id]:
            gone, came = sorted(before[incident.id] - now), sorted(now - before[incident.id])
            text = f"{reason}: " + "; ".join(
                part for part in (f"alert(s) {', '.join(f'#{a}' for a in gone)} unlinked" if gone else "",
                                  f"alert(s) {', '.join(f'#{a}' for a in came)} linked" if came else "") if part)
            incident.notes = [*(incident.notes or []), _note(text)]
            recompute(session, incident)
            updated.append(incident.id)
    session.commit()
    after = set(session.scalars(select(Incident.id).where(Incident.host_ip == host_ip)))
    return {"removed": removed, "updated": updated, "created": sorted(after - set(before))}


def rebuild(session: Session) -> dict[str, int]:
    """Re-run correlation over ALL alerts (after a window change, a failure, or for the demo).

    Links are rebuilt from scratch; incidents whose key still matches keep their id, status and
    notes. Incidents left without alerts no longer hold under the current rules and are deleted.
    """
    before = set(session.scalars(select(Incident.id)))
    session.execute(delete(IncidentAlert))
    session.flush()
    alerts = sorted(session.scalars(select(Alert)), key=lambda a: (start_of(a), a.id))
    for alert in alerts:
        correlate(session, alert, notes=False)
    linked = set(session.scalars(select(IncidentAlert.incident_id)))
    stale = before - linked
    if stale:
        session.execute(delete(Incident).where(Incident.id.in_(stale)))
    session.commit()
    after = set(session.scalars(select(Incident.id)))
    return {"alerts_processed": len(alerts), "incidents": len(after),
            "created": len(after - before), "removed": len(stale)}
