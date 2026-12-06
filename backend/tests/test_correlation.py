"""Phase 8 correlation (R1 possible_compromise) and the alert / incident / dashboard APIs.

Alerts are written straight into the test database (no models needed), then correlated the same
way the scanner and the network analyzer do it. Times are the demo's: click 2017-07-06 14:15.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import delete, func, select

from app.db import SessionLocal
from app.models.incident import Incident, IncidentAlert
from app.models.scan import Alert
from app.services import correlation, network_alerts
from app.services.network_alerts import Episode

CLICK = datetime(2017, 7, 6, 14, 15)
HOST = "192.168.10.8"
DEMO_URL_SCORE = 0.5776  # dropbox-share-files.com on model #28
DEMO_SCAN_SCORE = 0.932065  # Phase 7 scenario port_scan rule alert


def _wipe(session) -> None:
    session.rollback()
    for table in (IncidentAlert, Incident, Alert):
        session.execute(delete(table))
    session.commit()


@pytest.fixture
def db(client) -> Iterator:  # `client` runs the app start-up, which creates the tables
    """An empty alerts/incidents table before AND after each test: the demo host's leftover
    alerts would otherwise be extended (deduplicated) by other test files' analyses."""
    with SessionLocal() as session:
        _wipe(session)
        yield session
        _wipe(session)


@pytest.fixture(autouse=True)
def fixed_window(settings, monkeypatch):
    """The tests below were written for the fixed 120-minute window and keep testing it (the
    "fixed" mode still exists for the experiment). Fading-mode tests switch it back on."""
    monkeypatch.setattr(settings, "corr_mode", "fixed")


def phishing(db, at: datetime = CLICK, host: str | None = HOST, score: float = DEMO_URL_SCORE) -> Alert:
    alert = Alert(source="phishing", alert_type="phishing_url", severity="medium", score=score,
                  title="Phishing link dropbox-share-files.com", explanation=[], host_ip=host,
                  event_time=at, first_seen=at, last_seen=at,
                  evidence={"hostname": "dropbox-share-files.com", "trigger": "model"})
    db.add(alert)
    db.commit()
    return alert


def network(db, start: datetime, minutes: int = 37, host: str = HOST, role: str = "originator",
            source: str = "ids-rule", alert_type: str = "port_scan", score: float = DEMO_SCAN_SCORE,
            confirmed: bool = False) -> Alert:
    alert = Alert(source=source, alert_type=alert_type, severity="medium", score=score, title=alert_type,
                  explanation=[], host_ip=host, src_ip=host if role == "originator" else "172.16.0.1",
                  event_time=start, first_seen=start, last_seen=start + timedelta(minutes=minutes),
                  evidence={"host_role": role, "confirmed_by_ml": confirmed, "flow_count": 100})
    db.add(alert)
    db.commit()
    return alert


def run(db, *alerts: Alert) -> None:
    """What the scanner / analyzer do after saving an alert."""
    assert correlation.safe_correlate(db, [a.id for a in alerts])


def incidents(db) -> list[Incident]:
    return list(db.scalars(select(Incident)))


# ----- the R1 window --------------------------------------------------------------------------
@pytest.mark.parametrize(("gap", "links"), [(119, True), (120, True), (121, False)])
def test_window_edges(db, gap: int, links: bool) -> None:
    phish = phishing(db)
    net = network(db, CLICK + timedelta(minutes=gap))
    run(db, phish, net)
    assert len(incidents(db)) == (1 if links else 0)


def test_window_is_configurable(db, settings, monkeypatch) -> None:
    """Window sensitivity for the demo pair (scan starts 52 minutes after the click)."""
    phish = phishing(db)
    net = network(db, datetime(2017, 7, 6, 15, 7))
    linked = {}
    for minutes in (10, 30, 60, 120):
        monkeypatch.setattr(settings, "corr_r1_window_minutes", minutes)
        correlation.rebuild(db)
        linked[minutes] = len(incidents(db)) == 1
    assert linked == {10: False, 30: False, 60: True, 120: True}
    assert phish.id and net.id


def test_network_alert_before_the_click_does_not_link(db) -> None:
    net = network(db, CLICK - timedelta(minutes=30))
    phish = phishing(db)
    run(db, net, phish)
    assert incidents(db) == []


def test_network_alert_in_the_same_minute_as_the_click_does_not_link(db) -> None:
    """'After' is strict: the activity must start after the click."""
    run(db, phishing(db), network(db, CLICK))
    assert incidents(db) == []


def test_host_being_attacked_does_not_link(db) -> None:
    """host_role 'target' = something attacked this host; that is not evidence it was phished."""
    run(db, phishing(db), network(db, CLICK + timedelta(minutes=20), role="target"))
    assert incidents(db) == []


def test_different_host_does_not_link(db) -> None:
    run(db, phishing(db), network(db, CLICK + timedelta(minutes=20), host="192.168.10.9"))
    assert incidents(db) == []


def test_phishing_alert_without_host_does_not_link(db) -> None:
    run(db, phishing(db, host=None), network(db, CLICK + timedelta(minutes=20)))
    assert incidents(db) == []


# ----- order independence, idempotency, extension ---------------------------------------------
def test_reversed_creation_order_gives_the_same_single_incident(db) -> None:
    net = network(db, datetime(2017, 7, 6, 15, 7))  # stored first
    run(db, net)
    assert incidents(db) == []  # nothing to link to yet
    phish = phishing(db)  # stored second, but happened earlier
    run(db, phish)
    [incident] = incidents(db)
    assert incident.corr_key == f"R1:{HOST}:{phish.id}"
    assert [a.id for a in correlation.linked_alerts(db, incident)] == [phish.id, net.id]  # event-time order


def test_reprocessing_never_duplicates(db) -> None:
    phish = phishing(db)
    net = network(db, datetime(2017, 7, 6, 15, 7))
    for _ in range(3):
        run(db, phish, net)
    correlation.rebuild(db)
    correlation.rebuild(db)
    assert len(incidents(db)) == 1
    assert db.scalar(select(func.count()).select_from(IncidentAlert)) == 2


def test_extension_updates_the_incident_and_keeps_analyst_work(db) -> None:
    phish = phishing(db)
    net = network(db, datetime(2017, 7, 6, 15, 7), confirmed=False)
    run(db, phish, net)
    [incident] = incidents(db)
    incident.status = "investigating"
    incident.notes = [{"at": "x", "text": "called the user", "auto": False}]
    db.commit()
    # The analyzer extends the scan alert: later end, now confirmed by ML.
    net.last_seen = datetime(2017, 7, 6, 16, 0)
    net.evidence = {**net.evidence, "confirmed_by_ml": True}
    db.commit()
    run(db, net)
    db.refresh(incident)
    assert len(incidents(db)) == 1
    assert incident.last_seen == datetime(2017, 7, 6, 16, 0)
    assert incident.combined_score == pytest.approx(1 - (1 - DEMO_URL_SCORE) * (1 - DEMO_SCAN_SCORE), abs=1e-6)
    assert incident.severity == "critical"
    assert incident.status == "investigating" and incident.notes[0]["text"] == "called the user"


def test_a_later_network_alert_is_added_to_the_existing_incident(db) -> None:
    phish = phishing(db)
    run(db, phish, network(db, datetime(2017, 7, 6, 15, 7)))
    later = network(db, datetime(2017, 7, 6, 15, 50), minutes=10, source="ids-ml", alert_type="DoS/DDoS", score=0.8)
    run(db, later)
    [incident] = incidents(db)
    assert len(correlation.linked_alerts(db, incident)) == 3
    assert any("linked automatically" in n["text"] for n in incident.notes)


def test_rebuild_removes_incidents_that_no_longer_hold_and_keeps_the_rest(db, settings, monkeypatch) -> None:
    keep_phish = phishing(db)
    network(db, CLICK + timedelta(minutes=5))
    other = phishing(db, host="192.168.10.9")
    network(db, CLICK + timedelta(minutes=52), host="192.168.10.9")
    correlation.rebuild(db)
    assert len(incidents(db)) == 2
    kept = db.scalar(select(Incident).where(Incident.corr_key == f"R1:{HOST}:{keep_phish.id}"))
    kept.status = "resolved"
    db.commit()
    monkeypatch.setattr(settings, "corr_r1_window_minutes", 10)
    out = correlation.rebuild(db)
    assert out["removed"] == 1 and out["incidents"] == 1
    [left] = incidents(db)
    assert left.id == kept.id and left.status == "resolved"
    assert other.id


# ----- scoring --------------------------------------------------------------------------------
def test_combined_score_maths() -> None:
    assert correlation.combined_score([0.5, 0.5]) == pytest.approx(0.75)
    assert correlation.combined_score([0.6]) == pytest.approx(0.6)
    assert correlation.combined_score([0.999, 0.999]) == 0.99  # Appendix G cap
    assert correlation.incident_severity(0.8999) == "high"
    assert correlation.incident_severity(0.9) == "critical"


def test_unconfirmed_rule_counts_at_most_the_cap_and_the_demo_is_high(db) -> None:
    phish = phishing(db)
    net = network(db, datetime(2017, 7, 6, 15, 7))
    run(db, phish, net)
    [incident] = incidents(db)
    parts = {p["alert_id"]: p for p in incident.score_parts}
    assert parts[net.id]["raw"] == pytest.approx(DEMO_SCAN_SCORE) and parts[net.id]["used"] == 0.74
    assert parts[net.id]["note"] == "rule only, not confirmed by ML"
    assert parts[phish.id]["used"] == pytest.approx(DEMO_URL_SCORE) and parts[phish.id]["note"] is None
    # 1 - (1 - 0.5776) * (1 - 0.74) = 0.8902 -> high. Critical would need a URL score >= 0.6154.
    assert incident.combined_score == pytest.approx(0.890176, abs=1e-6)
    assert incident.severity == "high"


def test_ml_confirmed_rule_and_ml_alerts_use_the_raw_score(db) -> None:
    confirmed = network(db, CLICK, confirmed=True)
    ml = network(db, CLICK, source="ids-ml", alert_type="PortScan", score=0.95)
    assert correlation.counted_score(confirmed, 0.74) == (DEMO_SCAN_SCORE, None)
    assert correlation.counted_score(ml, 0.74) == (0.95, None)


# ----- correlation never blocks detection -----------------------------------------------------
def _episode(flows: int = 25, offset_min: int = 30) -> Episode:
    """An ML DoS/DDoS episode from the demo host, severity set the way ml_episodes sets it."""
    start = CLICK + timedelta(minutes=offset_min)
    return Episode(source="ids-ml", alert_type="DoS/DDoS", src_ip=HOST, host_ip=HOST, host_role="originator",
                   dst_ip="192.168.10.50", first=start, last=start + timedelta(minutes=3), flow_count=flows,
                   port_counts={21: flows}, dst_counts={"192.168.10.50": flows}, mean_confidence=0.9,
                   score=0.9, severity=network_alerts.ml_severity(0.9, "DoS/DDoS", flows))


def test_failing_correlation_still_saves_the_alert_and_rerun_fixes_it(db, monkeypatch) -> None:
    phishing(db)

    def broken(*_args, **_kwargs):
        raise RuntimeError("simulated correlation bug")

    monkeypatch.setattr(correlation, "correlate", broken)
    out = network_alerts.save(db, [_episode(flows=25)], analysis_id=999, model_id=None)
    [alert_id] = out["created"]
    assert db.get(Alert, alert_id) is not None  # the alert is saved
    assert incidents(db) == []  # correlation failed quietly
    monkeypatch.undo()
    assert correlation.rebuild(db)["incidents"] == 1  # "Re-run correlation" repairs it


def test_saving_a_network_episode_correlates_automatically(db) -> None:
    phishing(db)
    network_alerts.save(db, [_episode(flows=25)], analysis_id=998, model_id=None)
    [incident] = incidents(db)
    assert incident.severity == "critical"  # 0.5776 and an ML 0.9 (25 flows): 1 - 0.4224 * 0.1 = 0.958


# ----- small ML alerts (Friday polish): at most medium, counted at most 0.74 -------------------
@pytest.mark.parametrize(("flows", "capped"), [(19, True), (20, False)])
def test_small_ml_alert_is_capped_below_20_flows(db, flows: int, capped: bool) -> None:
    ml = network(db, CLICK, source="ids-ml", alert_type="DoS/DDoS", score=0.95)
    ml.evidence = {**ml.evidence, "flow_count": flows}
    assert correlation.counted_score(ml, 0.74) == ((0.74, f"only {flows} flows") if capped else (0.95, None))
    assert network_alerts.ml_severity(0.95, "DoS/DDoS", flows) == ("medium" if capped else "critical")


def test_small_ml_alert_cap_beats_the_dos_floor_but_never_raises(db) -> None:
    assert network_alerts.ml_severity(0.55, "DoS/DDoS", 5) == "medium"  # floor "high" -> capped
    assert network_alerts.ml_severity(0.30, "PortScan", 5) == "low"  # the cap only lowers
    assert network_alerts.ml_severity(0.55, "DoS/DDoS", 20) == "high"  # floor applies again


def test_small_ml_alert_in_an_incident_counts_at_most_the_cap(db) -> None:
    phishing(db)
    network_alerts.save(db, [_episode(flows=9)], analysis_id=997, model_id=None)
    [incident] = incidents(db)
    [part] = [p for p in incident.score_parts if p["source"] == "ids-ml"]
    assert (part["raw"], part["used"], part["note"]) == (0.9, 0.74, "only 9 flows")
    assert incident.combined_score == pytest.approx(0.890176, abs=1e-6) and incident.severity == "high"


def test_a_small_ml_alert_that_grows_past_20_flows_is_uncapped(db) -> None:
    phishing(db)
    first = network_alerts.save(db, [_episode(flows=12)], analysis_id=996, model_id=None)["created"][0]
    assert db.get(Alert, first).severity == "medium"
    out = network_alerts.save(db, [_episode(flows=10, offset_min=35)], analysis_id=995, model_id=None)
    assert out["extended"] == [first]  # same alert, now 22 flows
    db.expire_all()
    alert = db.get(Alert, first)
    assert alert.evidence["flow_count"] == 22 and alert.severity == "critical"
    [incident] = incidents(db)
    assert incident.severity == "critical"  # counted with its raw 0.9 again


# ----- API ------------------------------------------------------------------------------------
def test_incident_and_alert_api(client, db) -> None:
    phish = phishing(db)
    net = network(db, datetime(2017, 7, 6, 15, 7))
    run(db, phish, net)
    [incident] = incidents(db)

    body = client.get(f"/api/incidents/{incident.id}").json()
    assert [a["role"] for a in body["alerts"]] == ["phishing", "network"]
    assert body["severity"] == "high" and body["window_minutes"] == 120 and body["rule_only_cap"] == 0.74
    assert client.get("/api/incidents", params={"status": "open"}).json()["total"] == 1

    body = client.patch(f"/api/incidents/{incident.id}", json={"status": "investigating"}).json()
    assert body["status"] == "investigating" and "open to investigating" in body["notes"][-1]["text"]
    body = client.post(f"/api/incidents/{incident.id}/notes", json={"text": "User confirmed the click."}).json()
    assert body["notes"][-1] == {**body["notes"][-1], "text": "User confirmed the click.", "auto": False}
    assert client.patch(f"/api/incidents/{incident.id}", json={"status": "closed"}).status_code == 422

    page = client.get("/api/alerts", params={"source": "ids-rule", "host_ip": HOST}).json()
    assert page["total"] == 1 and page["items"][0]["incident_ids"] == [incident.id]
    window = client.get("/api/alerts", params={"start": "2017-07-06T15:30:00", "end": "2017-07-06T15:40:00"}).json()
    assert [a["id"] for a in window["items"]] == [net.id]  # overlaps 15:07-15:44; the 14:15 click does not
    detail = client.patch(f"/api/alerts/{phish.id}", json={"status": "acknowledged"}).json()
    assert detail["status"] == "acknowledged" and detail["incidents"][0]["id"] == incident.id
    assert client.get("/api/alerts/999999").status_code == 404
    assert client.get("/api/alerts", params={"severity": "huge"}).status_code == 422

    summary = client.get("/api/dashboard/summary").json()
    assert summary["open_incidents"] == 1 and summary["alerts_last_24h"] == 2
    assert summary["data_now"].startswith("2017-07-06T15:44")
    assert {(t["alert_type"], t["count"]) for t in summary["alerts_by_type"]} == {("phishing_url", 1), ("port_scan", 1)}

    rebuilt = client.post("/api/incidents/rebuild").json()
    assert rebuilt["incidents"] == 1 and rebuilt["created"] == 0
    assert client.get(f"/api/incidents/{incident.id}").json()["status"] == "investigating"


# ----- false positives leave correlation (live-dns branch) ------------------------------------
def _incidents(db) -> list[Incident]:
    db.expire_all()
    return list(db.scalars(select(Incident).order_by(Incident.id)))


def _links(db, incident: Incident) -> set[int]:
    return set(db.scalars(select(IncidentAlert.alert_id).where(IncidentAlert.incident_id == incident.id)))


def test_marking_the_phishing_alert_false_positive_removes_the_incident(client, db) -> None:
    phish = phishing(db)
    scan = network(db, CLICK + timedelta(minutes=10))
    run(db, phish, scan)
    assert len(_incidents(db)) == 1
    assert client.patch(f"/api/alerts/{phish.id}", json={"status": "false_positive"}).status_code == 200
    assert _incidents(db) == []  # no phishing alert left: R1 no longer holds
    # A new network alert does not link to a false positive either.
    later = network(db, CLICK + timedelta(minutes=50), alert_type="BruteForce", source="ids-ml")
    run(db, later)
    assert _incidents(db) == []
    # Back to "new": the incident comes back with both network alerts.
    client.patch(f"/api/alerts/{phish.id}", json={"status": "new"})
    incidents = _incidents(db)
    assert len(incidents) == 1 and _links(db, incidents[0]) == {phish.id, scan.id, later.id}


def test_marking_one_of_two_network_alerts_false_positive_updates_the_incident(client, db) -> None:
    phish = phishing(db)
    scan = network(db, CLICK + timedelta(minutes=10))
    brute = network(db, CLICK + timedelta(minutes=30), alert_type="BruteForce", source="ids-ml", score=0.95)
    run(db, phish, scan, brute)
    [incident] = _incidents(db)
    score_before = incident.combined_score
    client.patch(f"/api/alerts/{brute.id}", json={"status": "false_positive"})
    [after] = _incidents(db)
    assert after.id == incident.id  # same incident, kept its id
    assert _links(db, after) == {phish.id, scan.id}
    assert after.combined_score < score_before and "BruteForce" not in after.title
    assert "marked false positive" in after.notes[-1]["text"] and f"#{brute.id} unlinked" in after.notes[-1]["text"]
    # Marking the LAST network alert false positive removes the incident.
    client.patch(f"/api/alerts/{scan.id}", json={"status": "false_positive"})
    assert _incidents(db) == []


# ----- fading correlation (default since 2026-12-06) and one host with several addresses -------------
def test_fading_mode_weights_the_click_by_time(db, settings, monkeypatch) -> None:
    monkeypatch.setattr(settings, "corr_mode", "fading")
    phish = phishing(db)
    net = network(db, datetime(2017, 7, 6, 15, 7))  # 52 min after the click
    run(db, phish, net)
    [incident] = incidents(db)
    weight = 0.5 ** (52 / settings.corr_half_life_minutes)
    parts = {p["alert_id"]: p for p in incident.score_parts}
    assert parts[phish.id]["used"] == pytest.approx(DEMO_URL_SCORE * weight, abs=1e-6)
    assert "faded" in parts[phish.id]["note"]
    assert incident.combined_score == pytest.approx(1 - (1 - DEMO_URL_SCORE * weight) * (1 - 0.74), abs=1e-6)
    assert incident.severity == "high"


@pytest.mark.parametrize(("gap", "links"), [(1, True), (150, True), (190, True), (210, False)])
def test_fading_mode_has_no_120_minute_cliff(db, settings, monkeypatch, gap: int, links: bool) -> None:
    """60-min half-life and 0.1 minimum weight: links up to about 199 minutes, fading all the way."""
    monkeypatch.setattr(settings, "corr_mode", "fading")
    phish = phishing(db)
    net = network(db, CLICK + timedelta(minutes=gap))
    run(db, phish, net)
    assert len(incidents(db)) == (1 if links else 0)


def test_a_click_soon_before_the_scan_counts_almost_fully(db, settings, monkeypatch) -> None:
    monkeypatch.setattr(settings, "corr_mode", "fading")
    phish = phishing(db)
    near = correlation.time_weight(phish, network(db, CLICK + timedelta(minutes=1)))
    far = correlation.time_weight(phish, network(db, CLICK + timedelta(minutes=180)))
    assert near > 0.98 and far == pytest.approx(0.125, abs=1e-3)


def test_wifi_click_and_lab_adapter_scan_are_one_host(db) -> None:
    """The website watch names the laptop by its Wi-Fi IP; the scan by its VirtualBox IP."""
    from app.models.app_setting import AppSetting

    phish = phishing(db, host="172.20.10.12")
    net = network(db, CLICK + timedelta(minutes=5), host="192.168.56.1")
    run(db, phish, net)
    assert incidents(db) == []  # without knowing they are one machine: no link
    correlation.save_local_ips(db, ["172.20.10.12", "192.168.56.1"])
    try:
        run(db, phish, net)
        [incident] = incidents(db)
        assert {a.id for a in correlation.linked_alerts(db, incident)} == {phish.id, net.id}
        other = phishing(db, host="192.168.10.9")  # another machine never joins
        assert correlation.same_host(db, other.host_ip) == {"192.168.10.9"}
    finally:
        db.execute(delete(AppSetting).where(AppSetting.key == correlation.LOCAL_IPS_KEY))
        db.commit()


def test_a_blocked_attempt_is_not_a_click(db) -> None:
    """Decision A: the blocklist stopped the visit, so a later scan does not make an incident."""
    blocked = phishing(db)
    blocked.alert_type = "blocked_site"
    db.commit()
    net = network(db, CLICK + timedelta(minutes=5))
    run(db, blocked, net)
    assert incidents(db) == []
    real = phishing(db, at=CLICK + timedelta(minutes=1))  # a real flagged click still links
    run(db, real)
    assert len(incidents(db)) == 1


def test_old_ips_are_remembered_for_a_week_then_forgotten(db) -> None:
    """Home Wi-Fi in the morning, another network at night: still one laptop, for 7 days."""
    import json as _json
    from app.models.app_setting import AppSetting

    try:
        correlation.save_local_ips(db, ["192.168.0.212", "192.168.56.1"])  # morning
        correlation.save_local_ips(db, ["10.217.3.74", "192.168.56.1"])  # evening, new network
        assert correlation.local_ips(db) == {"192.168.0.212", "10.217.3.74", "192.168.56.1"}
        assert correlation.same_host(db, "192.168.0.212") == correlation.local_ips(db)

        row = db.get(AppSetting, correlation.LOCAL_IPS_KEY)  # pretend the morning was 8 days ago
        data = _json.loads(row.value)
        data["192.168.0.212"] = (datetime.now(timezone.utc) - timedelta(days=8)).isoformat()
        row.value = _json.dumps(data)
        db.commit()
        assert "192.168.0.212" not in correlation.local_ips(db)
        assert correlation.same_host(db, "192.168.0.212") == {"192.168.0.212"}
        correlation.save_local_ips(db, ["10.217.3.74"])  # saving again drops the expired one
        assert "192.168.0.212" not in _json.loads(db.get(AppSetting, correlation.LOCAL_IPS_KEY).value)
    finally:
        db.execute(delete(AppSetting).where(AppSetting.key == correlation.LOCAL_IPS_KEY))
        db.commit()


def test_old_list_format_still_loads(db) -> None:
    from app.models.app_setting import AppSetting

    db.add(AppSetting(key=correlation.LOCAL_IPS_KEY, value='["172.20.10.12", "192.168.56.1"]'))
    db.commit()
    try:
        assert correlation.local_ips(db) == {"172.20.10.12", "192.168.56.1"}
    finally:
        db.execute(delete(AppSetting).where(AppSetting.key == correlation.LOCAL_IPS_KEY))
        db.commit()
