"""Live brute-force and SYN-flood rules (2026-12-07), without a network card.

Fake SYN rows go straight into live_capture.check_rows, the function the 60 s timer calls. The
rows imitate what the lab tools send:
* brute force: `nmap --script ssh-brute` / hydra = many new connections to port 22 from one source;
* DoS: `nping --tcp --flags syn --rate 2000` = thousands of SYNs to ONE port of one machine;
* DDoS: `hping3 -S --flood --rand-source` = the same, from hundreds of different addresses.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import select

from app.models.incident import Incident
from app.models.scan import Alert
from app.services import correlation, live_capture, notify
from tests.test_correlation import db, phishing  # noqa: F401 - `db` is a fixture

LAPTOP = "192.168.56.1"
KALI = "192.168.57.101"  # outside HOME_NET here, so the laptop is the TARGET of Kali's attacks
HOME = live_capture.parse_live_home_net([f"{LAPTOP}/32"])


def minute_start() -> datetime:
    """Local now at the start of a minute, so every row falls in ONE 60 s window."""
    return datetime.now().replace(second=0, microsecond=0)


def logins(n: int, start: datetime, src: str = KALI, dst: str = LAPTOP, port: int = 22) -> list[live_capture.Row]:
    """n new connections to one login port, 0.5 s apart (an SSH password guesser)."""
    return [(start + timedelta(milliseconds=500 * i), src, 40_000 + i, dst, port) for i in range(n)]


def flood(n: int, start: datetime, sources: int = 1, dst: str = LAPTOP, port: int = 80) -> list[live_capture.Row]:
    """n SYNs to one port, 10 ms apart, from `sources` different addresses."""
    return [(start + timedelta(milliseconds=10 * i), f"10.9.{(i % sources) // 250}.{(i % sources) % 250 + 1}",
             1024 + i % 60_000, dst, port) for i in range(n)]


def alerts_of(db, alert_type: str) -> list[Alert]:  # noqa: F811
    return list(db.scalars(select(Alert).where(Alert.alert_type == alert_type)))


# ----- brute force ----------------------------------------------------------------------------
def test_60_ssh_logins_in_a_minute_make_one_brute_force_alert(db) -> None:  # noqa: F811
    result = live_capture.check_rows(db, logins(60, minute_start()), HOME)
    assert result["brute_windows_fired"] == 1 and len(result["created"]) == 1
    [alert] = alerts_of(db, "brute_force")
    assert (alert.source, alert.src_ip, alert.host_ip) == ("ids-rule", KALI, LAPTOP)
    assert alert.evidence["host_role"] == "target"  # attacked, not compromised: no R1 from this
    assert alert.evidence["rule"]["peak"] == 60
    assert alert.severity in ("low", "medium")  # rule only: capped
    assert "Brute force from" in alert.title


def test_20_logins_are_normal_and_make_no_alert(db) -> None:  # noqa: F811
    result = live_capture.check_rows(db, logins(20, minute_start()), HOME)
    assert result["brute_windows_fired"] == 0 and result["created"] == []


def test_web_connections_are_not_brute_force(db) -> None:  # noqa: F811
    result = live_capture.check_rows(db, logins(60, minute_start(), port=443), HOME)
    assert result["brute_windows_fired"] == 0 and alerts_of(db, "brute_force") == []


def test_a_scanner_touching_port_22_is_one_scan_alert_not_two(db) -> None:  # noqa: F811
    start = minute_start()
    scan = [(start + timedelta(milliseconds=i), KALI, 50_000 + i, LAPTOP, i + 100) for i in range(80)]
    result = live_capture.check_rows(db, scan + logins(30, start), HOME)
    assert result["windows_fired"] == 1 and len(result["created"]) == 1
    assert alerts_of(db, "brute_force") == []
    [scan_alert] = alerts_of(db, "port_scan")
    assert scan_alert.evidence["during_scan"][0]["pattern"] == "brute_force"


def test_laptop_brute_forcing_after_a_phishing_click_is_an_incident(db) -> None:  # noqa: F811
    """The compromised-laptop story with a password attack instead of a scan."""
    start = minute_start()
    phish = phishing(db, at=start - timedelta(minutes=2), host=LAPTOP)
    assert correlation.safe_correlate(db, [phish.id])
    live_capture.check_rows(db, logins(60, start, src=LAPTOP, dst=KALI), HOME)
    [alert] = alerts_of(db, "brute_force")
    assert alert.host_ip == LAPTOP and alert.evidence["host_role"] == "originator"
    [incident] = db.scalars(select(Incident)).all()
    assert incident.host_ip == LAPTOP
    assert {a.id for a in correlation.linked_alerts(db, incident)} == {phish.id, alert.id}


# ----- SYN flood (DoS / DDoS) -----------------------------------------------------------------
def test_one_source_flood_is_one_dos_alert(db) -> None:  # noqa: F811
    result = live_capture.check_rows(db, flood(3000, minute_start()), HOME)
    assert result["flood_windows_fired"] == 1 and len(result["created"]) == 1
    [alert] = alerts_of(db, "syn_flood")
    assert alert.dst_ip == LAPTOP and alert.evidence["rule"]["sources"] == 1
    assert alert.evidence["rule"]["peak"] == 3000
    assert "(DoS)" in alert.title and alert.severity in ("low", "medium")


def test_spoofed_ddos_from_500_addresses_is_one_alert_not_500(db) -> None:  # noqa: F811
    result = live_capture.check_rows(db, flood(3000, minute_start(), sources=500), HOME)
    assert len(result["created"]) == 1
    [alert] = alerts_of(db, "syn_flood")
    assert alert.evidence["rule"]["sources"] == 500 and "(DDoS)" in alert.title


def test_flood_below_the_threshold_is_no_alert(db) -> None:  # noqa: F811
    result = live_capture.check_rows(db, flood(900, minute_start()), HOME)
    assert result["flood_windows_fired"] == 0 and result["created"] == []


def test_a_big_port_scan_is_not_a_flood(db) -> None:  # noqa: F811
    """nmap -p 1-1200 sends 1,200 SYNs to one machine too, but to 1,200 different ports."""
    start = minute_start()
    scan = [(start + timedelta(milliseconds=10 * i), KALI, 50_000 + i % 10_000, LAPTOP, i + 1) for i in range(1200)]
    result = live_capture.check_rows(db, scan, HOME)
    assert result["windows_fired"] == 1 and result["flood_windows_fired"] == 0
    assert alerts_of(db, "syn_flood") == [] and len(alerts_of(db, "port_scan")) == 1


def test_a_flood_that_continues_extends_the_same_alert_even_from_new_sources(db) -> None:  # noqa: F811
    start = minute_start()
    state = live_capture.SlowState()
    live_capture.check_rows(db, flood(3000, start, sources=50), HOME, state)
    second = [(t + timedelta(minutes=1), f"172.16.0.{i % 200 + 1}", sp, d, p)
              for i, (t, _s, sp, d, p) in enumerate(flood(3000, start))]
    result = live_capture.check_rows(db, second, HOME, state)
    assert result["created"] == [] and len(result["extended"]) == 1
    [alert] = alerts_of(db, "syn_flood")
    assert alert.evidence["flow_count"] == 6000
    assert state.history == []  # flood packets are not kept for the slow-scan rule


def test_new_network_alerts_raise_a_desktop_notification(db) -> None:  # noqa: F811
    notify._last.clear()
    notify.sent.clear()
    live_capture.check_rows(db, logins(60, minute_start()) + flood(3000, minute_start()), HOME)
    titles = {n["title"] for n in notify.sent}
    assert {"Password attack (brute force) detected", "Flood attack (DoS) detected"} <= titles
    assert all(n["url"].endswith("/alerts") for n in notify.sent)


def test_a_fast_password_attack_is_one_brute_force_alert_not_also_a_flood(db) -> None:  # noqa: F811
    """Live finding 2026-12-07: nmap ssh-brute against Kali made 2,106 SYNs a minute to port 22."""
    start = minute_start()
    rows = [(start + timedelta(milliseconds=25 * i), LAPTOP, 40_000 + i % 20_000, KALI, 22) for i in range(2100)]
    result = live_capture.check_rows(db, rows, HOME)
    assert result["flood_windows_fired"] == 1 and len(result["created"]) == 1
    assert alerts_of(db, "syn_flood") == []
    [brute] = alerts_of(db, "brute_force")
    assert brute.evidence["during_scan"][0]["pattern"] == "syn_flood"
    assert any("flood rate" in line for line in brute.explanation)


def test_a_ddos_on_the_ssh_port_is_still_a_flood(db) -> None:  # noqa: F811
    result = live_capture.check_rows(db, flood(3000, minute_start(), sources=300, port=22), HOME)
    assert len(alerts_of(db, "syn_flood")) == 1
    assert result["brute_windows_fired"] == 0  # 300 sources x 10 SYNs: each under 20/min
