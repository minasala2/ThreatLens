"""Desktop notifications: warn the person outside the dashboard (Gap 1, 2026-12-07).

Why: the website watch and the blocklist work for every app on the laptop, but the warning popup
lived only inside the Threatifier browser tab. If that tab was not in front, nobody saw it. A
Windows notification (the "toast" in the screen corner, like an antivirus) appears whatever app
is open. Clicking it opens the matching Threatifier page.

How: a short PowerShell script calls the built-in Windows notification API, so no extra Python
package is needed. The title and message go in through environment variables, never pasted into
the script, so a strange website name cannot change what the script does.

Repeats are muted: the same event (e.g. the same blocked site) notifies at most once per
`notify_repeat_minutes`, so a page that looks a name up 20 times does not make 20 popups.

Windows only. Off in tests (THREATIFIER_HOSTS_FILE set) and when `notify_desktop` is False.
"""

from __future__ import annotations

import logging
import os
import subprocess
import sys
import threading
from datetime import datetime, timedelta

from app.config import get_settings

logger = logging.getLogger(__name__)

# Windows needs an "app id" to show a toast; PowerShell's own one is always registered.
APP_ID = r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe"

_SCRIPT = r"""
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] > $null
$t = [Security.SecurityElement]::Escape($env:TL_TITLE)
$b = [Security.SecurityElement]::Escape($env:TL_BODY)
$u = [Security.SecurityElement]::Escape($env:TL_URL)
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml("<toast activationType='protocol' launch='$u'><visual><binding template='ToastGeneric'><text>$t</text><text>$b</text></binding></visual></toast>")
$toast = New-Object Windows.UI.Notifications.ToastNotification $xml
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($env:TL_APP).Show($toast)
"""

_last: dict[str, datetime] = {}
_lock = threading.Lock()
sent: list[dict[str, str]] = []  # recent notifications (newest last), also used by tests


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


def notify(key: str, title: str, body: str, page: str = "/dashboard") -> bool:
    """Show one desktop notification (unless muted). Never raises: a failed popup must not stop
    detection. Returns True if it was sent (or would have been, when the layer is off)."""
    if not should_send(key):
        return False
    url = get_settings().notify_open_url.rstrip("/") + page
    with _lock:
        sent.append({"key": key, "title": title, "body": body, "url": url})
        del sent[:-50]
    if not enabled():
        return True
    env = {**os.environ, "TL_TITLE": title[:120], "TL_BODY": body[:300], "TL_URL": url, "TL_APP": APP_ID}
    try:
        subprocess.Popen(  # fire and forget: the scan must not wait for Windows to draw a popup
            ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", _SCRIPT],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except OSError as exc:
        logger.warning("desktop notification failed: %s", exc)
    return True


# ----- the three events worth interrupting someone for ----------------------------------------
def blocked_visit(site: str, name: str) -> None:
    notify(f"blocked:{site}", "Threatifier blocked a website",
           f"{name} is on your block list, so it was stopped.", "/blocked")


def flagged_site(host: str, score: float, auto_blocked: bool) -> None:
    if auto_blocked:
        notify(f"flag:{host}", "Dangerous website blocked",
               f"{host} looks like phishing ({score:.0%}). Threatifier blocked it for you.", "/blocked")
    else:
        notify(f"flag:{host}", "Possible phishing website",
               f"{host} looks like phishing ({score:.0%}). Do not enter passwords or card details there.", "/check")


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
