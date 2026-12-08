"""Browser block-list policy: the second blocking layer, next to the hosts file.

Why a second layer: the hosts file only affects NEW name lookups. A browser window that already
has an open connection to a site (or its own DNS cache) keeps reaching it for minutes; only a
fresh private window is blocked at once. Edge and Chrome also obey the 'URLBlocklist' policy,
the same mechanism companies use to block sites on work laptops. The browser checks it on every
page load, so a blocked site stops working in normal windows too, and the browser shows its own
"blocked" page instead of a connection error.

Where: HKEY_LOCAL_MACHINE (whole computer, every user and profile), which needs administrator
rights, like the hosts file. Values are numbered 1, 2, 3, ... and the browser reads them in that
order, so we rewrite the whole list each time. Entries that someone else put there (a school or
company policy) are kept; we only add and remove the ones we wrote, which we remember in the
app_settings table.

Windows only. On other systems, and in tests (THREATIFIER_HOSTS_FILE set), it does nothing.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from collections.abc import Iterable

from sqlalchemy.orm import Session

from app.models.app_setting import AppSetting

logger = logging.getLogger(__name__)

# Edge and Chrome read the same policy name from their own key.
POLICY_KEYS = (
    r"SOFTWARE\Policies\Microsoft\Edge\URLBlocklist",
    r"SOFTWARE\Policies\Google\Chrome\URLBlocklist",
)
OWNED_KEY = "browser_policy_owned"  # app_settings: the entries this app wrote


def merge_list(existing: list[str], owned_before: Iterable[str], ours: Iterable[str]) -> list[str]:
    """The new policy list: other people's entries first (unchanged order), then ours.

    `owned_before` are ALL the entries we have ever written: they are dropped unless still
    blocked, so unblocking a site removes it, also a leftover from an earlier failed run. An entry
    both we and someone else want appears once. (Trade-off: if a school later blocks a site we once
    blocked and then unblocked, we would remove the school's copy too; rare, and much safer than
    leaving a site stuck.)
    """
    owned = set(owned_before)
    ours_sorted = sorted(set(ours))
    kept = [e for e in existing if e not in owned and e not in ours_sorted]
    return kept + ours_sorted


def enabled() -> bool:
    return sys.platform == "win32" and not os.environ.get("THREATIFIER_HOSTS_FILE")


def _owned(session: Session) -> list[str]:
    row = session.get(AppSetting, OWNED_KEY)
    try:
        return list(json.loads(row.value)) if row else []
    except (ValueError, TypeError):
        return []


def _save_owned(session: Session, entries: list[str]) -> None:
    value = json.dumps(sorted(set(entries)))
    row = session.get(AppSetting, OWNED_KEY)
    if row is None:
        session.add(AppSetting(key=OWNED_KEY, value=value))
    else:
        row.value = value
    session.commit()


def _read_list(winreg, key_path: str) -> list[str]:  # type: ignore[no-untyped-def]
    """The current numbered values (1, 2, 3, ...) in order; [] if the key does not exist."""
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_READ)
    except FileNotFoundError:
        return []
    values: dict[int, str] = {}
    with key:
        index = 0
        while True:
            try:
                name, data, _kind = winreg.EnumValue(key, index)
            except OSError:
                break
            index += 1
            if name.isdigit() and isinstance(data, str):
                values[int(name)] = data
    return [values[n] for n in sorted(values)]


def _write_list(winreg, key_path: str, entries: list[str]) -> None:  # type: ignore[no-untyped-def]
    """Replace the numbered values with `entries` (1..n). Other value names are left alone."""
    key = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_ALL_ACCESS)
    with key:
        numbered: list[str] = []
        index = 0
        while True:
            try:
                name, _data, _kind = winreg.EnumValue(key, index)
            except OSError:
                break
            index += 1
            if name.isdigit():
                numbered.append(name)
        for name in numbered:
            winreg.DeleteValue(key, name)
        for number, entry in enumerate(entries, start=1):
            winreg.SetValueEx(key, str(number), 0, winreg.REG_SZ, entry)


def sync(session: Session, sites: list[str]) -> str | None:
    """Make Edge's and Chrome's block-list policy contain exactly our blocked sites.

    Returns None on success (or when this layer does not apply), else a message for the user.
    A failure here never undoes the hosts file: that layer still blocks new connections.
    """
    if not enabled():
        return None
    import winreg  # Windows-only module: imported here so the app still starts elsewhere

    # Never forget an entry we wrote (incident 2026-12-08: google.com stayed blocked in Chrome after
    # it was unblocked, because the app no longer counted that leftover entry as its own and left
    # it alone). The list only GROWS, and it is saved BEFORE the registry changes, so even a crash
    # or a failed write half-way cannot make us lose track of an entry.
    owned = sorted(set(_owned(session)) | set(sites))
    _save_owned(session, owned)
    try:
        for key_path in POLICY_KEYS:
            current = _read_list(winreg, key_path)
            _write_list(winreg, key_path, merge_list(current, owned, sites))
    except PermissionError:
        return NOT_ADMIN
    except OSError as exc:
        logger.warning("browser policy write failed: %s", exc)
        return f"Could not change the browser block list ({exc})."
    return None


NOT_ADMIN = ("Threatifier is not running as administrator, so it cannot change your browser's block list. "
             "Restart it with start-live-admin.bat (right-click, Run as administrator), or run "
             "emergency-unblock.bat.")


def stale_entries(session: Session, sites: list[str]) -> list[str]:
    """Entries WE wrote that are still in Edge's or Chrome's block list but are no longer blocked
    in Threatifier: sites the browser still blocks although the app says they are free. The
    Blocked page shows these in red until they are gone."""
    if not enabled():
        return []
    import winreg

    wanted = set(sites)
    owned = set(_owned(session))
    left: set[str] = set()
    for key_path in POLICY_KEYS:
        try:
            current = _read_list(winreg, key_path)
        except OSError:
            continue
        left |= {e for e in current if e in owned and e not in wanted}
    return sorted(left)


def is_admin() -> bool:
    """True when this process may change the hosts file and HKEY_LOCAL_MACHINE."""
    if sys.platform == "win32":
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except (AttributeError, OSError):
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0
