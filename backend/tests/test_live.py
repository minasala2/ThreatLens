"""live-lite: the port-scan rule on live SYN packets, without a network card.

Fake SYN rows go straight into live_capture.check_rows, the function the 60 s timer calls.
"""

from __future__ import annotations

import ast
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import func, select

from app.models.incident import Incident
from app.models.scan import Alert
from app.services import correlation, live_capture, live_dns
from tests.test_correlation import db, phishing  # noqa: F401 - `db` is a fixture

LAPTOP = "192.168.0.160"
HOME = live_capture.parse_live_home_net([f"{LAPTOP}/32"])


def syn_rows(ports: int, start: datetime) -> list[live_capture.Row]:
    """One SYN per destination port, laptop -> laptop (what `nmap -sT` on loopback shows)."""
    return [(start + timedelta(milliseconds=i), LAPTOP, 50_000 + i, LAPTOP, i + 1) for i in range(ports)]


def minute_start() -> datetime:
    """Local now, moved to the start of a minute so all rows fall in ONE 60 s window."""
    return datetime.now().replace(second=0, microsecond=0)


def test_60_ports_make_one_originator_alert_in_local_time(db) -> None:  # noqa: F811
    start = minute_start()
    result = live_capture.check_rows(db, syn_rows(60, start), HOME)
    assert len(result["created"]) == 1
    alerts = db.scalars(select(Alert)).all()
    assert len(alerts) == 1
    alert = alerts[0]
    assert (alert.source, alert.alert_type, alert.host_ip) == ("ids-rule", "port_scan", LAPTOP)
    assert alert.evidence["host_role"] == "originator" and alert.evidence["live"] is True
    # Local clock, like the phishing scanner (UTC would be hours off on a non-UTC laptop).
    assert abs(alert.event_time - start) < timedelta(seconds=1)
    assert alert.severity in ("low", "medium")  # rule only: capped


def test_scan_after_phishing_click_makes_one_r1_incident(db) -> None:  # noqa: F811
    start = minute_start()
    phish = phishing(db, at=start - timedelta(minutes=1), host=LAPTOP)
    assert correlation.safe_correlate(db, [phish.id])  # what the scanner does after its alert
    live_capture.check_rows(db, syn_rows(60, start), HOME)
    incidents = db.scalars(select(Incident)).all()
    assert len(incidents) == 1
    assert incidents[0].host_ip == LAPTOP and incidents[0].rule == correlation.RULE_R1


def test_40_ports_make_no_alert(db) -> None:  # noqa: F811
    result = live_capture.check_rows(db, syn_rows(40, minute_start()), HOME)
    assert result["windows_fired"] == 0 and result["created"] == []
    assert db.scalar(select(func.count()).select_from(Alert)) == 0


SEND_FUNCTIONS = {"send", "sendp", "sendpfast", "sr", "sr1", "srp", "srp1", "srloop", "srploop", "sndrcv",
                  "sr1flood", "srflood", "srpflood", "L3RawSocket", "L2Socket"}


@pytest.mark.parametrize("module", [live_capture, live_dns], ids=["live_capture", "live_dns"])
def test_live_module_uses_no_send_functions(module) -> None:
    """Safety: live mode only listens. No scapy send/raw-socket name may appear in the code."""
    source = Path(module.__file__).read_text(encoding="utf-8")
    names = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
        elif isinstance(node, ast.alias):
            names.add(node.name.split(".")[-1])
            if node.name.endswith("*") or node.name == "*":
                names.add("*")
    assert not names & SEND_FUNCTIONS, f"send functions used: {names & SEND_FUNCTIONS}"
    assert "*" not in names, "no star imports: they would bring send() into the module"


# ----- slow port scan in live mode (sat-polish) -----------------------------------------------
def _minute_batches(ports_per_minute: int, minutes: int, start: datetime) -> list[list[live_capture.Row]]:
    """One batch per 60 s check: `ports_per_minute` NEW ports each minute, laptop -> laptop."""
    batches, port = [], 1
    for m in range(minutes):
        batch = []
        for k in range(ports_per_minute):
            batch.append((start + timedelta(minutes=m, seconds=k * 60 / ports_per_minute), LAPTOP, 50_000 + port, LAPTOP, port))
            port += 1
        batches.append(batch)
    return batches


def test_live_slow_scan_120_ports_over_8_minutes_is_one_alert(db) -> None:  # noqa: F811
    state = live_capture.SlowState()
    start = minute_start() - timedelta(minutes=8)
    results = [live_capture.check_rows(db, batch, HOME, state) for batch in _minute_batches(15, 8, start)]
    assert all(r["windows_fired"] == 0 for r in results)  # 15 per minute: the fast rule stays quiet
    created = [a for r in results for a in r["created"]]
    assert len(created) == 1  # fires once (at > 100 ports), then the next check only extends
    assert any(r["extended"] == created for r in results)
    alert = db.get(Alert, created[0])
    assert alert.alert_type == "port_scan" and alert.host_ip == LAPTOP and alert.evidence["host_role"] == "originator"
    assert alert.evidence["rule"]["variant"] == "slow scan (10-min window)"
    assert alert.evidence["flow_count"] == 120  # every flow counted exactly once


def test_live_60_ports_over_10_minutes_is_no_alert(db) -> None:  # noqa: F811
    state = live_capture.SlowState()
    start = minute_start() - timedelta(minutes=10)
    results = [live_capture.check_rows(db, batch, HOME, state) for batch in _minute_batches(6, 10, start)]
    assert all(r["created"] == [] and r["extended"] == [] for r in results)
    assert db.scalar(select(func.count()).select_from(Alert)) == 0


def test_live_fast_scan_still_one_alert_with_slow_state(db) -> None:  # noqa: F811
    state = live_capture.SlowState()
    start = minute_start()
    first = live_capture.check_rows(db, syn_rows(60, start), HOME, state)
    later = live_capture.check_rows(db, [(start + timedelta(seconds=70), LAPTOP, 50_999, LAPTOP, 9999)], HOME, state)
    assert len(first["created"]) == 1 and later["created"] == [] and later["extended"] == []
    assert state.history[-1][4] == 9999 and all(r[4] != 1 for r in state.history)  # fast-scan SYNs not kept
