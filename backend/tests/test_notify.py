"""Desktop notifications (Gap 1): muting, wording, and that tests never pop up anything."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from app.services import notify


@pytest.fixture(autouse=True)
def clean() -> None:
    notify._last.clear()
    notify.sent.clear()


def test_never_shows_a_real_popup_in_tests() -> None:
    assert notify.enabled() is False


def test_same_event_is_muted_for_the_repeat_window() -> None:
    t0 = datetime(2026, 12, 7, 14, 0)
    assert notify.should_send("blocked:google.com", t0) is True
    assert notify.should_send("blocked:google.com", t0 + timedelta(minutes=3)) is False
    assert notify.should_send("blocked:evil.com", t0 + timedelta(minutes=3)) is True  # other site
    assert notify.should_send("blocked:google.com", t0 + timedelta(minutes=11)) is True


def test_blocked_visit_opens_the_blocked_page() -> None:
    notify.blocked_visit("google.com", "www.google.com")
    notify.blocked_visit("google.com", "www.google.com")  # repeat: muted
    assert len(notify.sent) == 1
    assert notify.sent[0]["url"].endswith("/blocked")
    assert "www.google.com" in notify.sent[0]["body"]


def test_flagged_site_wording_depends_on_auto_block() -> None:
    notify.flagged_site("dropbox-share-files.com", 0.578, auto_blocked=False)
    notify.flagged_site("paypa1-login.xyz", 0.97, auto_blocked=True)
    warn, blocked = notify.sent
    assert warn["title"] == "Possible phishing website" and "58%" in warn["body"]
    assert "passwords" in warn["body"] and warn["url"].endswith("/check")
    assert blocked["title"] == "Dangerous website blocked" and blocked["url"].endswith("/blocked")


def test_new_incident_opens_incidents() -> None:
    notify.new_incident("172.20.10.12", 7)
    assert notify.sent[0]["url"].endswith("/incidents") and "172.20.10.12" in notify.sent[0]["body"]
