"""Notification buttons (2026-12-13): one-time action links that block, mark not-a-threat, or test.

No real popup is shown in tests (notify.enabled() is False); the toast XML and its button links
are recorded in notify.sent, and the links are opened with the test client like a browser would.
"""

from __future__ import annotations

from xml.dom import minidom

import pytest
from sqlalchemy import delete, select

from app.models.blocklist import BlockedItem
from app.models.scan import Alert
from app.services import blocklist, notify
from tests.test_correlation import db, phishing  # noqa: F401 - `db` is a fixture


@pytest.fixture(autouse=True)
def clean(db) -> None:  # noqa: F811
    notify._last.clear()
    notify.sent.clear()
    notify._actions.clear()
    yield
    db.execute(delete(BlockedItem))
    db.commit()
    blocklist.sync_hosts(db)


def path(url: str) -> str:
    return url.split("8000", 1)[1]


def buttons() -> dict[str, str]:
    return dict(notify.sent[-1]["buttons"])


def test_flagged_site_has_block_not_a_threat_and_later_and_stays_on_screen() -> None:
    notify.flagged_site("evil-login.xyz", 0.58, auto_blocked=False, alert_id=7)
    b = buttons()
    assert list(b) == ["Block", "Not a threat", "Later"]
    assert b["Later"] == "dismiss" and "/api/notify/act/" in b["Block"]
    xml = notify.sent[-1]["xml"]
    assert "scenario='reminder'" in xml
    minidom.parseString(xml)  # valid XML


def test_block_button_blocks_the_site_once(client) -> None:
    notify.flagged_site("evil-login.xyz", 0.58, auto_blocked=False, alert_id=7)
    r = client.get(path(buttons()["Block"]))
    assert r.status_code == 200 and "is now blocked" in r.text
    assert "evil-login.xyz" in client.get("/api/blocklist").text
    again = client.get(path(buttons()["Block"]))  # the same button a second time
    assert again.status_code == 410 and "already been used" in again.text


def test_not_a_threat_button_marks_the_alert_false_positive(client, db) -> None:  # noqa: F811
    alert = phishing(db)
    notify.flagged_site("evil-login.xyz", 0.58, auto_blocked=False, alert_id=alert.id)
    r = client.get(path(buttons()["Not a threat"]))
    assert r.status_code == 200 and "not a threat" in r.text
    db.expire_all()
    assert db.get(Alert, alert.id).status == "false_positive"


def test_unknown_or_expired_tokens_do_nothing(client) -> None:
    assert client.get("/api/notify/act/made-up-token").status_code == 410
    url = notify.action_url("block", host="evil-login.xyz")
    token = url.rsplit("/", 1)[1]
    notify._actions[token].expires = notify._actions[token].expires.replace(year=2000)
    assert client.get(path(url)).status_code == 410
    assert "evil-login.xyz" not in client.get("/api/blocklist").text


def test_strange_names_cannot_break_the_toast() -> None:
    notify.flagged_site("x.com'/><evil a='", 0.9, auto_blocked=False, alert_id=1)
    minidom.parseString(notify.sent[-1]["xml"])  # still well-formed: the name is escaped


def test_test_endpoint_sends_a_test_notification(client) -> None:
    r = client.post("/api/notify/test")
    assert r.status_code == 200
    assert notify.sent[-1]["title"] == "Threatifier test notification"
    assert client.get(path(buttons()["Test button"])).status_code == 200


def test_the_windows_popup_path_runs_with_a_fake_powershell(monkeypatch, settings, tmp_path) -> None:
    """Runs the code that really shows a toast (normally skipped in tests), with Popen replaced.
    Found 2026-12-13: a wrong settings name crashed only this path, which no other test reaches."""
    calls = []
    monkeypatch.setattr(notify, "enabled", lambda: True)
    monkeypatch.setattr(notify.subprocess, "Popen", lambda args, **kw: calls.append((args, kw)))
    monkeypatch.setattr(settings, "data_dir", tmp_path)
    notify.test_notification()
    assert len(calls) == 1
    args, kw = calls[0]
    assert args[0] == "powershell" and "Threatifier test notification" in kw["env"]["TL_XML"]
    assert "show: Threatifier test notification" in (tmp_path / "logs" / "notify.log").read_text(encoding="utf-8")
