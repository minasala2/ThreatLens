"""Simple mode (Phase 14): one-click protection choices, HOME_NET and the saved UI mode.

Pure choices are tested with fake adapter lists; the saved values use the test database.
Nothing here opens a network card.
"""

from __future__ import annotations

import pytest

from app.services import live_capture, protection
from app.services.live_capture import LiveError
from tests.test_correlation import db, phishing  # noqa: F401 - `db` is a fixture


def adapter(iface_id: str, description: str, ips: list[str], loopback: bool = False) -> dict:
    return {"id": iface_id, "name": description, "description": description, "ips": ips, "loopback": loopback}


LOOPBACK = adapter("\\Device\\NPF_Loopback", "Npcap Loopback Adapter", ["127.0.0.1"], loopback=True)
WIFI = adapter("\\Device\\NPF_{WIFI}", "Intel(R) Wi-Fi 6 AX201", ["192.168.0.160"])
HOST_ONLY = adapter("\\Device\\NPF_{HOSTONLY}", "VirtualBox Host-Only Ethernet Adapter", ["192.168.56.1"])


def test_auto_prefers_the_host_only_adapter() -> None:
    assert protection.auto_pick([LOOPBACK, WIFI, HOST_ONLY], "192.168.0.160") == HOST_ONLY


def test_auto_falls_back_to_the_default_route_adapter() -> None:
    assert protection.auto_pick([LOOPBACK, WIFI], "192.168.0.160") == WIFI


def test_loopback_is_never_chosen_automatically() -> None:
    assert protection.auto_pick([LOOPBACK], "127.0.0.1") is None


def test_saved_adapter_wins_when_it_still_exists() -> None:
    assert protection.pick_interface([LOOPBACK, WIFI, HOST_ONLY], WIFI["id"], "192.168.0.160") == WIFI


def test_missing_saved_adapter_falls_back_to_automatic() -> None:
    assert protection.pick_interface([LOOPBACK, WIFI, HOST_ONLY], "gone", "192.168.0.160") == HOST_ONLY


def test_no_usable_adapter_is_a_clear_error() -> None:
    with pytest.raises(LiveError, match="No network adapter"):
        protection.pick_interface([LOOPBACK], None, None)


def test_home_net_is_the_adapter_slash24_plus_laptop_ips() -> None:
    nets = protection.home_net_for(HOST_ONLY, ["192.168.0.160", "192.168.56.1"])
    assert nets == ["192.168.56.0/24", "192.168.0.160/32", "192.168.56.1/32"]
    # The derived list must be accepted by the existing live code.
    live_capture.parse_live_home_net(nets)


def test_home_net_skips_link_local_and_loopback() -> None:
    iface = adapter("x", "Adapter", ["169.254.10.10", "10.0.0.5", "127.0.0.1"])
    assert protection.home_net_for(iface, []) == ["10.0.0.0/24"]


def test_ui_mode_defaults_to_simple_and_round_trips(db) -> None:  # noqa: F811
    assert protection.get_ui_mode(db) == "simple"
    assert protection.set_ui_mode(db, "expert") == "expert"
    assert protection.get_ui_mode(db) == "expert"
    with pytest.raises(ValueError):
        protection.set_ui_mode(db, "nope")


def test_adapter_choice_can_be_saved_and_reset(db) -> None:  # noqa: F811
    assert protection.saved_adapter(db) is None
    protection.save_adapter(db, WIFI["id"])
    assert protection.saved_adapter(db) == WIFI["id"]
    protection.save_adapter(db, None)
    assert protection.saved_adapter(db) is None
