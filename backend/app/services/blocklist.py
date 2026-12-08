"""Blocklist: the user blocks a website or an email address; the app enforces and alerts.

Websites are blocked with the operating system's hosts file: each blocked name points to
127.0.0.1 (this computer), so the browser never reaches the real server. Only the part between
our two marker lines is ever changed; everything else in the hosts file is kept as it is.
Writing the hosts file needs administrator rights (start-live-admin.bat). A second layer
(browser_policy.py) puts the same sites in Edge's and Chrome's block-list policy, so a browser
window that already has an open connection to the site is blocked too, not only new windows. Without them the site
is still listed and still raises alerts (DNS watch, block listener), but it is not enforced.

An attempt to open a blocked site, or a pasted email that involves a blocked address, creates a
'phishing' alert (alert_type blocked_site / blocked_email), so the normal correlation applies.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import socket
import subprocess
import sys
import threading
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.app_setting import AppSetting
from app.models.blocklist import BlockedItem
from app.models.scan import Alert
from app.services import alerts, correlation

logger = logging.getLogger(__name__)

BEGIN = "# >>> Threatifier blocklist (managed automatically, do not edit) >>>"
END = "# <<< Threatifier blocklist <<<"
SINK_IP = "127.0.0.1"
ALERT_WINDOW = timedelta(minutes=10)  # repeat attempts within 10 min extend one alert
HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
EMAIL_RE = re.compile(r"^[\w.+-]+@([a-z0-9-]+\.)+[a-z]{2,63}$", re.I)
EMAIL_IN_TEXT = re.compile(r"[\w.+-]+@(?:[a-z0-9-]+\.)+[a-z]{2,63}", re.I)
PROTECTED = {"localhost"}  # never blocked: would break this app itself


class BlockError(ValueError):
    """A value that cannot be blocked, with a message for the user."""


# ----- normalising what the user typed ----------------------------------------------------
def normalize_site(value: str) -> str:
    """'https://www.Evil.com/login?x=1' -> 'evil.com'. Raises BlockError if it is not a name."""
    text = value.strip().lower()
    text = re.sub(r"^[a-z][a-z0-9+.-]*://", "", text)  # scheme
    text = text.split("/")[0].split("?")[0].split("#")[0]
    text = text.rsplit("@", 1)[-1].split(":")[0].rstrip(".")  # user@ and :port
    if text.startswith("www."):
        text = text[4:]
    try:
        ipaddress.ip_address(text)
        raise BlockError("An IP address cannot be blocked with the hosts file. Block the website name instead.")
    except ValueError as exc:
        if isinstance(exc, BlockError):
            raise
    if not HOST_RE.match(text):
        raise BlockError(f"'{value}' is not a website name (example: evil-site.com).")
    if text in PROTECTED or text.endswith(".localhost"):
        raise BlockError(f"'{text}' cannot be blocked: the app needs it.")
    return text


def normalize_email(value: str) -> str:
    text = value.strip().lower()
    if text.startswith("mailto:"):
        text = text[7:]
    if not EMAIL_RE.match(text):
        raise BlockError(f"'{value}' is not an email address (example: name@example.com).")
    return text


def normalize(kind: str, value: str) -> str:
    if kind == "site":
        return normalize_site(value)
    if kind == "email":
        return normalize_email(value)
    raise BlockError("kind must be 'site' or 'email'.")


# ----- in-memory copy for fast matching (DNS watch looks up every name) -------------------------
_lock = threading.Lock()
_sites: set[str] = set()
_emails: set[str] = set()


def refresh_cache(session: Session) -> None:
    items = session.scalars(select(BlockedItem)).all()
    with _lock:
        _sites.clear()
        _sites.update(i.value for i in items if i.kind == "site")
        _emails.clear()
        _emails.update(i.value for i in items if i.kind == "email")


def match_site(host: str) -> str | None:
    """The blocked entry that covers this host ('login.evil.com' is covered by 'evil.com')."""
    host = host.strip().lower().rstrip(".")
    with _lock:
        sites = set(_sites)
    parts = host.split(".")
    for i in range(len(parts) - 1):
        candidate = ".".join(parts[i:])
        if candidate in sites:
            return candidate
    return None


def emails_in(text: str) -> list[str]:
    """Blocked addresses that appear anywhere in the text (headers or body)."""
    with _lock:
        blocked = set(_emails)
    found = {m.lower() for m in EMAIL_IN_TEXT.findall(text or "")}
    return sorted(found & blocked)


# ----- the hosts file --------------------------------------------------------------------
def hosts_path() -> Path:
    """THREATIFIER_HOSTS_FILE if set (tests always set it), else the operating system's file."""
    override = os.environ.get("THREATIFIER_HOSTS_FILE")
    if override:
        return Path(override)
    if sys.platform == "win32":
        return Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / "etc" / "hosts"
    return Path("/etc/hosts")


def managed_lines(sites: list[str]) -> list[str]:
    lines = [BEGIN]
    for site in sorted(set(sites)):
        lines.append(f"{SINK_IP} {site}")
        lines.append(f"{SINK_IP} www.{site}")
    lines.append(END)
    return lines


def render_hosts(current: str, sites: list[str]) -> str:
    """The hosts file with our section replaced (or added, or removed when nothing is blocked).
    Every line outside our markers is kept exactly."""
    lines = current.splitlines()
    kept: list[str] = []
    inside = False
    for line in lines:
        if line.strip() == BEGIN:
            inside = True
            continue
        if line.strip() == END:
            inside = False
            continue
        if not inside:
            kept.append(line)
    while kept and not kept[-1].strip():
        kept.pop()
    if sites:
        kept += ["", *managed_lines(sites)]
    return "\n".join(kept) + "\n"


def write_hosts(sites: list[str]) -> str | None:
    """Write the hosts file. Returns None on success, or a message the user can act on."""
    path = hosts_path()
    try:
        current = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
        path.write_text(render_hosts(current, sites), encoding="utf-8")
    except PermissionError:
        return ("No permission to change the hosts file. Start the backend with start-live-admin.bat "
                "(right-click, Run as administrator) to really block sites.")
    except OSError as exc:
        return f"Could not write the hosts file ({exc})."
    _flush_dns()
    return None


def _flush_dns() -> None:
    """Forget cached answers so a newly blocked site stops working at once (Windows only)."""
    if sys.platform != "win32" or os.environ.get("THREATIFIER_HOSTS_FILE"):
        return
    try:
        subprocess.run(["ipconfig", "/flushdns"], capture_output=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        logger.warning("ipconfig /flushdns failed")


def sync_hosts(session: Session) -> str | None:
    """Make the hosts file match the database and record which sites are enforced."""
    sites = session.scalars(select(BlockedItem).where(BlockedItem.kind == "site")).all()
    values = [s.value for s in sites]
    error = write_hosts(values)
    for s in sites:
        s.enforced = error is None  # the hosts file is what blocks every app, so it decides
    session.commit()
    refresh_cache(session)
    # Second layer: Edge/Chrome policy, so windows with an open connection are blocked too. Run it
    # EVEN when the hosts file failed: an unblock must reach the browser whenever it can.
    from app.services import browser_policy

    policy_error = browser_policy.sync(session, values)
    if policy_error:
        logger.warning(policy_error)
    return error or policy_error


# ----- adding and removing ---------------------------------------------------------------
def add(session: Session, kind: str, value: str, reason: str = "", added_from: str = "manual") -> tuple[BlockedItem, str | None]:
    clean = normalize(kind, value)
    if kind == "site" and added_from != "auto" and clean in user_allowed(session):
        _forget_allowed(session, clean)  # the person now wants it blocked after all
    item = session.scalars(select(BlockedItem).where(BlockedItem.kind == kind, BlockedItem.value == clean)).first()
    if item is None:
        item = BlockedItem(kind=kind, value=clean, reason=reason.strip()[:500], added_from=added_from)
        session.add(item)
        session.commit()
    warning = sync_hosts(session) if kind == "site" else None
    if kind == "email":
        refresh_cache(session)
    session.refresh(item)
    return item, warning


def remove(session: Session, item: BlockedItem) -> str | None:
    kind = item.kind
    if kind == "site" and item.added_from == "auto":
        allow_site(session, item.value)  # the person overruled the automatic block: never redo it
    session.delete(item)
    session.commit()
    if kind == "site":
        return sync_hosts(session)
    refresh_cache(session)
    return None


# ----- attempts become alerts ------------------------------------------------------------
def primary_ip() -> str | None:
    """This computer's main IPv4 (the one with the default route). A UDP 'connect' only reads the
    routing table; no packet is sent."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))  # TEST-NET address: never reached
            return s.getsockname()[0]
    except OSError:
        return None


def record_attempt(session: Session, kind: str, value: str, via: str, host_ip: str | None = None,
                   when: datetime | None = None, detail: str = "") -> Alert | None:
    """Count the attempt on the blocked entry and raise (or extend) one alert."""
    item = session.scalars(select(BlockedItem).where(BlockedItem.kind == kind, BlockedItem.value == value)).first()
    if item is None:
        return None
    when = when or datetime.now()
    host_ip = host_ip or primary_ip()
    item.attempts += 1
    item.last_attempt_at = when
    alert_type = "blocked_site" if kind == "site" else "blocked_email"
    existing = alerts.find_open_alert(session, source="phishing", alert_type=alert_type, host_ip=host_ip,
                                      start=when, end=when, window=ALERT_WINDOW,
                                      same=lambda a: (a.evidence or {}).get("blocked") == value)
    if existing is not None:
        alerts.widen(existing, when, when)
        existing.hit_count = (existing.hit_count or 1) + 1
        session.commit()
        return existing
    what = f"blocked website {value}" if kind == "site" else f"blocked email address {value}"
    explanation = [f"{value} is on the blocklist" + (f": {item.reason}" if item.reason else "."),
                   f"Seen by: {via}." + (f" {detail}" if detail else "")]
    alert = Alert(source="phishing", alert_type=alert_type, severity="high", score=0.85,
                  title=f"Attempt to reach {what}", explanation=explanation, host_ip=host_ip,
                  src_ip=None, dst_ip=None, event_time=when,
                  evidence={"blocked": value, "kind": kind, "via": via, "blocked_item_id": item.id},
                  status="new", hit_count=1, first_seen=when, last_seen=when)
    session.add(alert)
    session.commit()
    correlation.safe_correlate(session, [alert.id])
    return alert


# ----- automatic blocking (decision A, 2026-12-05) -----------------------------------------
# Blocked without a click ONLY when the evidence is strong:
#   1. OpenPhish (a threat feed of confirmed phishing) lists the host, or
#   2. the URL model is near-certain: score >= the cut-off where the ACTIVE model reached
#      AUTO_PRECISION on its validation split (read from its val_curve.json).
# Never auto-blocked: hosts on the organisation or well-known trusted lists, and any site a person
# unblocked after an automatic block. Everything else stays alert-only (the popup offers a Block button).
AUTO_PRECISION = 0.99
USER_ALLOWED_KEY = "blocklist_user_allowed"
_cutoffs: dict[int, float | None] = {}


def auto_block_cutoff(model_id: int, folder: Path | None) -> float | None:
    """Lowest validation threshold with precision >= AUTO_PRECISION, or None (no curve: model
    scores never auto-block, only OpenPhish does)."""
    if model_id in _cutoffs:
        return _cutoffs[model_id]
    cutoff = None
    try:
        curve = json.loads((folder / "val_curve.json").read_text(encoding="utf-8")) if folder else None
        points = sorted(curve["points"], key=lambda p: p["threshold"]) if curve else []
        good = [p for p in points if p["precision"] >= AUTO_PRECISION and p["recall"] > 0]
        cutoff = float(good[0]["threshold"]) if good else None
    except (OSError, ValueError, KeyError, TypeError):
        cutoff = None
    _cutoffs[model_id] = cutoff
    return cutoff


def user_allowed(session: Session) -> set[str]:
    row = session.get(AppSetting, USER_ALLOWED_KEY)
    return set(json.loads(row.value)) if row else set()


def allow_site(session: Session, site: str) -> None:
    allowed = user_allowed(session) | {site}
    row = session.get(AppSetting, USER_ALLOWED_KEY)
    if row is None:
        session.add(AppSetting(key=USER_ALLOWED_KEY, value=json.dumps(sorted(allowed))))
    else:
        row.value = json.dumps(sorted(allowed))
    session.commit()


def auto_block_reason(final_basis: str | None, probability: float, cutoff: float | None) -> str | None:
    """Why this scan should be blocked without a click, or None (pure, so it is easy to test)."""
    if final_basis == "intel":
        return "Blocked automatically: OpenPhish lists this site as confirmed phishing."
    if final_basis == "model" and cutoff is not None and probability >= cutoff:
        return (f"Blocked automatically: the model is near-certain ({probability:.0%} phishing score, "
                f"cut-off {cutoff:.0%} = {AUTO_PRECISION:.0%} precision on validation).")
    return None


def maybe_auto_block(session: Session, scan: Any, model_id: int, folder: Path | None) -> BlockedItem | None:
    """Called after every scan (Check page and website watch). Returns the new block, if any."""
    reason = auto_block_reason(scan.final_basis, float(scan.probability), auto_block_cutoff(model_id, folder))
    if reason is None:
        return None
    try:
        site = normalize_site(scan.hostname)
    except BlockError:
        return None  # an IP or an odd name: the alert still stands
    if site in user_allowed(session):
        return None
    if session.scalars(select(BlockedItem).where(BlockedItem.kind == "site", BlockedItem.value == site)).first():
        return None
    item, warning = add(session, "site", site, reason=reason, added_from="auto")
    if scan.alert_id:
        alert = session.get(Alert, scan.alert_id)
        if alert is not None:
            note = reason if warning is None else f"{reason} Not enforced yet: {warning}"
            alert.explanation = [*alert.explanation, note]
            alert.evidence = {**(alert.evidence or {}), "auto_blocked": site, "blocked_item_id": item.id}
            session.commit()
    return item


def _forget_allowed(session: Session, site: str) -> None:
    row = session.get(AppSetting, USER_ALLOWED_KEY)
    if row is not None:
        row.value = json.dumps(sorted(user_allowed(session) - {site}))
        session.commit()
