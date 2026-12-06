"""One-click protection for Simple mode: Start / Stop / Status.

Start picks the adapter and HOME_NET (services/protection.py), starts the existing live capture,
then tries the website (DNS) watch. The DNS watch is optional: if it fails, protection stays on
and the reason is shown on Home.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import get_session
from app.models.incident import Incident
from app.routers import live
from app.services import correlation, live_capture, protection
from app.services.live_capture import LiveError

router = APIRouter(prefix="/protection", tags=["protection"])

# What the last successful Start chose, so Status can show it without listing adapters again.
_last: dict[str, Any] = {"adapter_name": None, "adapter_ip": None, "dns_error": None}


def _status(session: Session) -> dict[str, Any]:
    live_status = live.status_all()
    open_incidents = session.scalar(select(func.count()).select_from(Incident).where(Incident.status == "open")) or 0
    return {
        "protecting": bool(live_status["running"]),
        "adapter_name": _last["adapter_name"],
        "adapter_ip": _last["adapter_ip"],
        "dns_error": _last["dns_error"],
        "open_incidents": int(open_incidents),
        "live": live_status,
    }


@router.post("/start")
def start(session: Session = Depends(get_session)) -> dict[str, Any]:
    items = live._interfaces()  # 503 with a clear message if Npcap is missing
    default_ip = live_capture.default_route_ip()
    try:
        chosen = protection.pick_interface(items, protection.saved_adapter(session), default_ip)
        home_net = protection.home_net_for(chosen, live_capture.local_ips(items))
        live_capture.parse_live_home_net(home_net)
        live_capture.save_home_net(session, home_net)
        correlation.save_local_ips(session, live_capture.local_ips(items))  # one host, several IPs
        live_capture.capture.start(chosen["id"], home_net)
    except LiveError as exc:
        raise HTTPException(400, str(exc)) from None

    protection.save_adapter(session, chosen["id"])
    ip = next((ip for ip in chosen["ips"] if not ip.startswith(("127.", "169.254."))), None)
    _last.update(adapter_name=chosen["description"] or chosen["name"], adapter_ip=ip, dns_error=None)

    # Website watch: optional. A failure here must not stop the adapter we just started.
    dns_iface = live._default_iface(items)
    try:
        live._start_dns(dns_iface, items)
    except Exception as exc:  # noqa: BLE001 - any reason: show it, keep protection on
        _last["dns_error"] = str(exc) if isinstance(exc, LiveError) else "could not start the website watch"
    return _status(session)


@router.post("/stop")
def stop(session: Session = Depends(get_session)) -> dict[str, Any]:
    live.stop()
    _last["dns_error"] = None
    return _status(session)


@router.get("/status")
def status(session: Session = Depends(get_session)) -> dict[str, Any]:
    return _status(session)
