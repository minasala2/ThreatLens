"""One-click protection for Simple mode (docs/UI_SIMPLIFY_SPEC.md).

This module only CHOOSES settings: which network adapter to listen on, which HOME_NET to use,
and the UI mode. The capture itself is the existing live code (services/live_capture.py and
services/live_dns.py), so detection does not change.
"""

from __future__ import annotations

import ipaddress
from typing import Any

from sqlalchemy.orm import Session

from app.models.app_setting import AppSetting
from app.services.live_capture import LiveError

UI_MODE_KEY = "ui_mode"
ADAPTER_KEY = "protection_iface"
UI_MODES = ("simple", "expert")

Interface = dict[str, Any]  # one item from live_capture.list_interfaces()


# ----- saved values in app_settings ----------------------------------------------------------
def _get(session: Session, key: str) -> str | None:
    row = session.get(AppSetting, key)
    return row.value if row else None


def _put(session: Session, key: str, value: str | None) -> None:
    """Store a value, or remove the row when value is None (that means 'use the default')."""
    row = session.get(AppSetting, key)
    if value is None:
        if row is not None:
            session.delete(row)
    elif row is None:
        session.add(AppSetting(key=key, value=value))
    else:
        row.value = value
    session.commit()


def get_ui_mode(session: Session) -> str:
    value = _get(session, UI_MODE_KEY)
    return value if value in UI_MODES else "simple"  # Simple is the default for a new install


def set_ui_mode(session: Session, mode: str) -> str:
    if mode not in UI_MODES:
        raise ValueError(f"mode must be one of {UI_MODES}")
    _put(session, UI_MODE_KEY, mode)
    return mode


def saved_adapter(session: Session) -> str | None:
    return _get(session, ADAPTER_KEY)


def save_adapter(session: Session, iface_id: str | None) -> None:
    """None removes the saved choice, so the automatic choice is used again."""
    _put(session, ADAPTER_KEY, iface_id)


# ----- choosing the adapter and HOME_NET ------------------------------------------------------
def auto_pick(items: list[Interface], default_ip: str | None) -> Interface | None:
    """The adapter to watch when the user has not chosen one.

    1. The VirtualBox host-only adapter, if there is one (the lab: the laptop sees the VM traffic).
    2. Otherwise the adapter that holds the default-route IP (normal Wi-Fi use).
    The loopback adapter is never chosen automatically: it only sees traffic to this laptop itself.
    """
    usable = [i for i in items if not i["loopback"] and i["ips"]]
    host_only = next((i for i in usable if "host-only" in (i.get("description") or "").lower()), None)
    if host_only is not None:
        return host_only
    return next((i for i in usable if default_ip and default_ip in i["ips"]), None)


def pick_interface(items: list[Interface], saved_id: str | None, default_ip: str | None) -> Interface:
    """The saved adapter if it still exists, else the automatic choice. Raises LiveError if none."""
    if saved_id:
        saved = next((i for i in items if i["id"] == saved_id), None)
        if saved is not None:
            return saved
    chosen = auto_pick(items, default_ip)
    if chosen is None:
        raise LiveError("No network adapter with an IP address was found. Check that you are online, "
                        "or pick an adapter in Settings.")
    return chosen


def home_net_for(iface: Interface, laptop_ips: list[str]) -> list[str]:
    """HOME_NET = the chosen adapter's network as /24 (e.g. 192.168.56.0/24), plus this laptop's
    own IPs as /32. Link-local (169.254.x.x) and loopback addresses are skipped."""
    nets: list[str] = []
    for ip in iface["ips"]:
        if ip.startswith(("127.", "169.254.")):
            continue
        nets.append(str(ipaddress.ip_network(f"{ip}/24", strict=False)))
    nets.extend(f"{ip}/32" for ip in laptop_ips)
    return list(dict.fromkeys(nets))
