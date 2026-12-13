"""Desktop notifications: warn the person outside the dashboard, with buttons that act.

Why: the website watch and the blocklist work for every app on the laptop, but the warning popup
lived only inside the Threatifier browser tab. A Windows notification (the "toast" in the screen
corner, like an antivirus) appears whatever app is open. Since 2026-12-13 a flagged site comes
with the same three choices as the in-app popup: Block, Not a threat, Later. A phishing warning
stays on screen until the person chooses (toast scenario "reminder").

How the buttons work: each button opens a one-time address on this computer,
http://127.0.0.1:8000/api/notify/act/<token>. The backend does the action (block the site, or
mark the alert a false positive) and shows a short confirmation page. The token is random,
works once and expires after a day, so a web page cannot trigger it by guessing an address.

How the popup is drawn: a short PowerShell script calls the built-in Windows notification API, so
no extra Python package is needed. The whole toast XML is built and escaped here in Python and
passed in an environment variable; the script only loads it, so a strange website name cannot
change what the script does. PowerShell errors are appended to data/logs/notify.log.

Repeats are muted: the same event notifies at most once per `notify_repeat_minutes`.
Windows only. Off in tests (THREATIFIER_HOSTS_FILE set) and when `notify_desktop` is False.
"""

from __future__ import annotations

import logging
import os
import secrets
import subprocess
import sys
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta
from xml.sax.saxutils import escape, quoteattr

from app.config import get_settings

logger = logging.getLogger(__name__)

# Windows needs an "app id" to show a toast; PowerShell's own one is always registered.
APP_ID = r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe"

_SCRIPT = r"""
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] > $null
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml($env:TL_XML)
$toast = New-Object Windows.UI.Notifications.ToastNotification $xml
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($env:TL_APP).Show($toast)
"""

TOKEN_HOURS = 24
_last: dict[str, datetime] = {}
_lock = threading.Lock()
sent: list[dict] = []  # recent notifications (newest last), also used by tests


@dataclass
class PendingAction:
    action: str  # "block" | "not_threat" | "test"
    host: str | None
    alert_id: int | None
    expires: datetime


_actions: dict[str, PendingAction] = {}


def enabled() -> bool:
    return (sys.platform == "win32" and get_settings().notify_desktop
            and not os.environ.get("THREATIFIER_HOSTS_FILE"))


def should_send(key: str, now: datetime | None = None) -> bool:
    """True the first time `key` is seen, then again only after the repeat window."""
    now = now or datetime.now()
    window = timedelta(minutes=get_settings().notify_repeat_minutes)
    with _lock:
        last = _last.get(key)
        if last is not None and now - last < window:
            return False
        _last[key] = now
        return True


# ----- one-time action links -------------------------------------------------------------------
def action_url(action: str, host: str | None = None, alert_id: int | None = None) -> str:
    """A one-time link that performs `action` when opened (see routers/notify.py)."""
    token = secrets.token_urlsafe(18)
    now = datetime.now()
    with _lock:
        for old in [t for t, a in _actions.items() if a.expires < now]:
            del _actions[old]
        _actions[token] = PendingAction(action, host, alert_id, now + timedelta(hours=TOKEN_HOURS))
    return f"{get_settings().notify_api_url.rstrip('/')}/api/notify/act/{token}"


def take_action(token: str) -> PendingAction | None:
    """The action behind a token, removed so it can never run twice; None if unknown or expired."""
    with _lock:
        pending = _actions.pop(token, None)
    if pending is None or pending.expires < datetime.now():
        return None
    return pending


# ----- building and showing a toast ------------------------------------------------------------
def toast_xml(title: str, body: str, open_url: str, buttons: list[tuple[str, str]] | None = None,
              sticky: bool = False) -> str:
    """The toast as Windows XML. buttons: (label, url) pairs; url "dismiss" = close the toast."""
    actions = ""
    if buttons:
        parts = []
        for label, url in buttons:
            if url == "dismiss":
                parts.append(f"<action content={quoteattr(label)} activationType='system' arguments='dismiss'/>")
            else:
                parts.append(f"<action content={quoteattr(label)} activationType='protocol' arguments={quoteattr(url)}/>")
        actions = "<actions>" + "".join(parts) + "</actions>"
    scenario = " scenario='reminder'" if sticky and buttons else ""
    return (f"<toast activationType='protocol' launch={quoteattr(open_url)}{scenario}>"
            f"<visual><binding template='ToastGeneric'><text>{escape(title[:120])}</text>"
            f"<text>{escape(body[:300])}</text></binding></visual>{actions}</toast>")


def notify(key: str, title: str, body: str, page: str = "/dashboard",
           buttons: list[tuple[str, str]] | None = None, sticky: bool = False, mute: bool = True) -> bool:
    """Show one desktop notification (unless muted). Never raises: a failed popup must not stop
    detection. Returns True if it was sent (or would have been, when the layer is off)."""
    if mute and not should_send(key):
        return False
    open_url = get_settings().notify_open_url.rstrip("/") + page
    xml = toast_xml(title, body, open_url, buttons, sticky)
    with _lock:
        sent.append({"key": key, "title": title, "body": body, "url": open_url, "buttons": buttons or [], "xml": xml})
        del sent[:-50]
    if not enabled():
        return True
    env = {**os.environ, "TL_XML": xml, "TL_APP": APP_ID}
    try:
        log_dir = get_settings().log_dir
        log_dir.mkdir(parents=True, exist_ok=True)
        with open(log_dir / "notify.log", "a", encoding="utf-8") as log:  # child keeps its own handle
            log.write(f"{datetime.now():%Y-%m-%d %H:%M:%S} show: {title}\n")
            log.flush()
            subprocess.Popen(  # fire and forget: the scan must not wait for Windows to draw a popup
                ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", _SCRIPT],
                env=env, stdout=subprocess.DEVNULL, stderr=log,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
    except OSError as exc:
        logger.warning("desktop notification failed: %s", exc)
    return True


# ----- the events worth interrupting someone for -----------------------------------------------
def blocked_visit(site: str, name: str) -> None:
    notify(f"blocked:{site}", "Threatifier blocked a website",
           f"{name} is on your block list, so it was stopped.", "/blocked")


def flagged_site(host: str, score: float, auto_blocked: bool, alert_id: int | None = None) -> None:
    if auto_blocked:
        notify(f"flag:{host}", "Dangerous website blocked",
               f"{host} looks like phishing ({score:.0%}). Threatifier blocked it for you.", "/blocked")
        return
    buttons = [("Block", action_url("block", host=host, alert_id=alert_id))]
    if alert_id is not None:
        buttons.append(("Not a threat", action_url("not_threat", host=host, alert_id=alert_id)))
    buttons.append(("Later", "dismiss"))
    notify(f"flag:{host}", "Suspicious site flagged",
           f"{host} looks like phishing ({score:.0%}). Do not enter passwords or card details there.",
           "/check", buttons=buttons, sticky=True)


def new_incident(host: str, incident_id: int) -> None:
    notify(f"incident:{incident_id}", "Possible compromise on this computer",
           f"A phishing click on {host} was followed by suspicious network activity. Open Incidents.", "/incidents")


NETWORK_TITLES = {"port_scan": "Port scan detected", "brute_force": "Password attack (brute force) detected",
                  "syn_flood": "Flood attack (DoS) detected"}


def network_attack(alert_type: str, src: str, dst: str, title: str) -> None:
    """A new live network alert. Muted per attack type and source for the repeat window."""
    heading = NETWORK_TITLES.get(alert_type, "Network attack detected")
    key = f"net:{alert_type}:{dst if alert_type == 'syn_flood' else src}"
    notify(key, heading, title.replace(" (rule)", ""), "/alerts")


def test_notification() -> None:
    """The Settings / API test: a sticky toast with a working button and Later."""
    notify("test", "Threatifier test notification",
           "If you can read this, Windows notifications work. Click Test button to check the buttons.",
           "/dashboard", buttons=[("Test button", action_url("test")), ("Later", "dismiss")],
           sticky=True, mute=False)
