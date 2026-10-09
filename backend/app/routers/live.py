"""Live mode, rules only (live-lite branch). Listens on one interface; never sends packets."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.db import get_session
from app.services import live_capture
from app.services.live_capture import LiveError, capture

router = APIRouter(prefix="/live", tags=["live"])


class LiveStartIn(BaseModel):
    iface: str
    home_net: list[str]


def _interfaces() -> list[dict[str, Any]]:
    try:
        return live_capture.list_interfaces()
    except Exception as exc:  # noqa: BLE001 - scapy/Npcap missing or broken: say so plainly
        raise HTTPException(503, f"Cannot list network interfaces ({exc}). Is Npcap installed?") from None


@router.get("/interfaces")
def interfaces(session: Session = Depends(get_session)) -> dict[str, Any]:
    """Interfaces, this laptop's current IPs, and the HOME_NET to show (saved, else suggested)."""
    items = _interfaces()
    ips = live_capture.local_ips(items)
    suggested = [f"{ip}/32" for ip in ips]
    return {"interfaces": items, "local_ips": ips, "suggested_home_net": suggested,
            "home_net": live_capture.saved_home_net(session) or suggested}


@router.get("/status")
def status() -> dict[str, Any]:
    return capture.status()


@router.post("/start")
def start(body: LiveStartIn, session: Session = Depends(get_session)) -> dict[str, Any]:
    try:
        live_capture.parse_live_home_net(body.home_net)
        live_capture.save_home_net(session, body.home_net)
        capture.start(body.iface, body.home_net)
    except LiveError as exc:
        raise HTTPException(400, str(exc)) from None
    return capture.status()


@router.post("/stop")
def stop() -> dict[str, Any]:
    capture.stop()
    return capture.status()


@router.post("/check")
def check_now() -> dict[str, Any]:
    if not capture.running:
        raise HTTPException(400, "Live capture is not running.")
    capture.check()
    return capture.status()
