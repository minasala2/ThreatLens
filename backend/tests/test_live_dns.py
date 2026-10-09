"""live-dns: DNS query names -> the phishing scanner, without a network card.

`DnsWatcher.offer` is what the sniffer calls per query; `handle` is what the worker thread runs
per NEW name. Tests call both directly and drain the queue by hand.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from types import SimpleNamespace

from sqlalchemy import select

from app.models.scan import Alert, ScanResult
from app.services import live_dns
from tests.test_correlation import db  # noqa: F401 - fixture: empty alerts/incidents
from tests.test_registry import url_fs, url_model, url_runs  # noqa: F401 - fixtures: synthetic URL model
from tests.test_scanner import PHISH_LIKE

LAPTOP = "192.168.0.160"


def drain(watcher: live_dns.DnsWatcher) -> None:
    while not watcher._queue.empty():
        item = watcher._queue.get_nowait()
        if item is not None:
            watcher.handle(*item)


def test_each_name_is_scanned_once_and_local_names_never(monkeypatch) -> None:
    calls: list[str] = []

    def fake_scan(session, host, host_ip=None, event_time=None, kind="url"):
        calls.append(host)
        return SimpleNamespace(hostname=host, probability=0.1, final_verdict="Safe", alert_id=None, id=len(calls))

    monkeypatch.setattr(live_dns.scanner, "scan_url", fake_scan)
    monkeypatch.setattr(live_dns, "dns_tranco_ranks", lambda: {})  # nothing trusted
    watcher = live_dns.DnsWatcher()
    now = datetime.now()
    for name in ["shop-login.example.top.", "SHOP-LOGIN.example.top", "shop-login.example.top",  # same name 3x
                 "160.0.168.192.in-addr.arpa", "printer.local", "wpad", "_ldap._tcp.dc.example.top"]:
        watcher.offer(name, LAPTOP, now)
    drain(watcher)
    assert calls == ["shop-login.example.top"]
    status = watcher.status()["counts"]
    assert status["queries"] == 7 and status["names"] == 5 and status["scanned"] == 1 and status["skipped"] == 4


def test_allowlisted_host_is_not_scored(db, monkeypatch) -> None:  # noqa: F811
    def must_not_run(*_args, **_kwargs):
        raise AssertionError("an allowlisted host reached the model")

    monkeypatch.setattr(live_dns.scanner, "scan_url", must_not_run)
    monkeypatch.setattr(live_dns.scanner, "score_host", must_not_run)
    # ICANN domain, not the private-PSL one: fonts.googleapis.com -> googleapis.com.
    monkeypatch.setattr(live_dns, "dns_tranco_ranks", lambda: {"googleapis.com": 6})
    assert live_dns.triage("fonts.googleapis.com", ranks={"googleapis.com": 6}).action == "trusted"
    watcher = live_dns.DnsWatcher()
    watcher.handle("fonts.googleapis.com", LAPTOP, datetime.now())
    assert watcher.status()["counts"]["trusted"] == 1
    assert db.scalars(select(ScanResult).where(ScanResult.hostname == "fonts.googleapis.com")).first() is None


def test_phishing_host_gives_an_alert_with_host_ip_and_local_time(client, db, url_model, monkeypatch) -> None:  # noqa: F811
    client.post(f"/api/models/{url_model['id']}/activate")
    client.put(f"/api/models/{url_model['id']}/threshold", json={"threshold": 0.01})  # force Phishing
    monkeypatch.setattr(live_dns, "dns_tranco_ranks", lambda: {})
    try:
        watcher = live_dns.DnsWatcher()
        watcher.primary_ip = LAPTOP
        when = datetime.now().replace(microsecond=0)
        watcher.offer(PHISH_LIKE, "fe80::1", when)  # an IPv6 query maps to the laptop's IPv4
        drain(watcher)
    finally:
        client.put(f"/api/models/{url_model['id']}/threshold", json={"threshold": url_model["threshold_phase4"]})
    alerts = db.scalars(select(Alert).where(Alert.source == "phishing")).all()
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.host_ip == LAPTOP and alert.evidence["hostname"] == PHISH_LIKE
    assert alert.event_time == when and abs(alert.event_time - datetime.now()) < timedelta(minutes=1)  # local clock
    scan = db.get(ScanResult, alert.scan_id)
    assert scan.kind == "dns"
    flagged = watcher.status()["last_flagged"]
    assert flagged[0]["hostname"] == PHISH_LIKE and flagged[0]["alert_id"] == alert.id


def test_hosting_platform_is_listed_for_review_without_an_alert(client, db, url_model, monkeypatch) -> None:  # noqa: F811
    client.post(f"/api/models/{url_model['id']}/activate")
    client.put(f"/api/models/{url_model['id']}/threshold", json={"threshold": 0.01})  # force Phishing
    monkeypatch.setattr(live_dns, "dns_tranco_ranks", lambda: {"github.io": 50})  # popular, but a platform
    try:
        watcher = live_dns.DnsWatcher()
        watcher.handle("login-secure1.github.io", LAPTOP, datetime.now())
    finally:
        client.put(f"/api/models/{url_model['id']}/threshold", json={"threshold": url_model["threshold_phase4"]})
    status = watcher.status()
    assert status["counts"]["review"] == 1 and status["needs_review"][0]["hostname"] == "login-secure1.github.io"
    assert db.scalars(select(Alert)).first() is None


def test_platform_host_listed_by_openphish_does_alert(client, db, url_model, monkeypatch) -> None:  # noqa: F811
    """Intel beats every allowlist in DNS mode too, even for a hosting-platform host."""
    from app.services import intel

    host = "login-secure2.github.io"
    real_lookup = intel.lookup

    def fake_lookup(h: str):
        out = real_lookup(h)
        if h == host:
            out = {**out, "openphish": {**out["openphish"], "status": intel.LISTED, "detail": "test listing"}}
        return out

    client.post(f"/api/models/{url_model['id']}/activate")
    client.put(f"/api/models/{url_model['id']}/threshold", json={"threshold": 0.999})  # make the model as strict as possible
    monkeypatch.setattr(intel, "lookup", fake_lookup)
    monkeypatch.setattr(live_dns, "dns_tranco_ranks", lambda: {"github.io": 50})
    try:
        watcher = live_dns.DnsWatcher()
        watcher.handle(host, LAPTOP, datetime.now().replace(microsecond=0))
    finally:
        client.put(f"/api/models/{url_model['id']}/threshold", json={"threshold": url_model["threshold_phase4"]})
    alerts = db.scalars(select(Alert)).all()
    assert len(alerts) == 1 and "intel" in alerts[0].evidence["trigger"] and alerts[0].host_ip == LAPTOP
    assert db.get(ScanResult, alerts[0].scan_id).final_verdict == "Phishing (OpenPhish listed)"
    assert watcher.status()["counts"]["review"] == 0 and watcher.status()["counts"]["flagged"] == 1


def test_org_trusted_host_is_not_scored_in_dns_mode(monkeypatch) -> None:
    def must_not_run(*_args, **_kwargs):
        raise AssertionError("an organisation-trusted host reached the model")

    monkeypatch.setattr(live_dns.scanner, "scan_url", must_not_run)
    monkeypatch.setattr(live_dns.scanner, "score_host", must_not_run)
    assert live_dns.triage("www.univsul.edu.iq", ranks={}).reason == "organisation trusted list (univsul.edu.iq)"
    watcher = live_dns.DnsWatcher()
    watcher.handle("portal.univsul.edu.iq", LAPTOP, datetime.now())
    assert watcher.status()["counts"]["trusted"] == 1
