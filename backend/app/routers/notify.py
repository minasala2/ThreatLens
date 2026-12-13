"""Notification buttons: the one-time links a Windows notification opens (services/notify.py).

GET /api/notify/act/{token}  does the button's action once and shows a small confirmation page.
POST /api/notify/test        shows a test notification (check that Windows shows Threatifier's popups).

A GET that changes something is normally a bad idea; here it is what a notification button can
open, and the token makes it safe: random, single-use, valid for a day, never shown to a web page.
"""

from __future__ import annotations

from html import escape

from fastapi import APIRouter, Depends
from fastapi.responses import HTMLResponse
from sqlalchemy.orm import Session

from app.db import get_session
from app.models.scan import Alert
from app.services import blocklist, correlation, notify

router = APIRouter(prefix="/notify", tags=["notify"])


def page(title: str, text: str, ok: bool = True) -> HTMLResponse:
    colour = "#16a34a" if ok else "#dc2626"
    mark = "&#10003;" if ok else "!"
    body = (f"<!doctype html><html><head><meta charset='utf-8'><title>Threatifier</title></head>"
            f"<body style='font-family:Segoe UI,Arial,sans-serif;background:#111827;color:#f3f4f6;"
            f"display:flex;align-items:center;justify-content:center;height:100vh;margin:0'>"
            f"<div style='max-width:480px;padding:32px;border:2px solid {colour};border-radius:12px'>"
            f"<div style='font-size:40px;color:{colour}'>{mark}</div>"
            f"<h1 style='font-size:22px;margin:8px 0'>{escape(title)}</h1>"
            f"<p style='font-size:15px;line-height:1.5'>{escape(text)}</p>"
            f"<p style='font-size:13px;color:#9ca3af'>You can close this tab.</p></div></body></html>")
    return HTMLResponse(body, status_code=200 if ok else 410)


@router.get("/act/{token}", response_class=HTMLResponse)
def act(token: str, session: Session = Depends(get_session)) -> HTMLResponse:
    pending = notify.take_action(token)
    if pending is None:
        return page("This button has already been used",
                    "Each notification button works once and expires after a day. Open Threatifier to do it there.",
                    ok=False)
    if pending.action == "test":
        return page("The notification button works", "Threatifier's Windows notifications and their buttons are working.")
    if pending.action == "block" and pending.host:
        try:
            item, warning = blocklist.add(session, "site", pending.host,
                                          reason="Blocked from a Windows notification", added_from="popup")
        except blocklist.BlockError as exc:
            return page("Could not block this site", str(exc), ok=False)
        if warning:
            return page(f"{item.value} is listed, but not blocked yet", warning, ok=False)
        return page(f"{item.value} is now blocked",
                    "It is blocked on this computer, in every browser and app. You can unblock it on the Blocked page.")
    if pending.action == "not_threat" and pending.alert_id is not None:
        alert = session.get(Alert, pending.alert_id)
        if alert is None:
            return page("That alert no longer exists", "Nothing was changed.", ok=False)
        if alert.status != correlation.FALSE_POSITIVE:
            alert.status = correlation.FALSE_POSITIVE
            session.commit()
            if alert.host_ip:  # same as marking it on the Alerts page: it leaves any incident
                correlation.recorrelate_host(session, alert.host_ip, f"Alert #{alert.id} marked false positive")
        return page(f"{pending.host or 'This site'} marked as not a threat",
                    "The alert is marked as a false alarm and will not count toward an incident.")
    return page("Unknown button", "Nothing was changed.", ok=False)


@router.post("/test")
def test() -> dict[str, object]:
    notify.test_notification()
    return {"sent": notify.enabled(),
            "note": "Look at the bottom-right corner of the screen. If nothing appears, see data/logs/notify.log."}
