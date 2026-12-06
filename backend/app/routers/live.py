"""Live mode (live-lite + live-dns branches). Listens on interfaces; never sends packets.

Two independent sniffers: SYN packets on the chosen interface (port-scan rule, usually the
loopback adapter for the own-IP demo) and, optionally, DNS queries on the Wi-Fi interface
(hostnames go to the phishing scanner, services/live_dns.py).
"""

from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.db import get_session
from app.ml import inference
from app.models.model_record import SLOT_URL
from app.services import correlation, live_capture
from app.services.live_capture import LiveError, capture
from app.services.live_dns import watcher

router = APIRouter(prefix="/live", tags=["live"])


class LiveStartIn(BaseModel):
    iface: str
    home_net: list[str]
    watch_dns: bool = False
    dns_iface: str | None = None


def _interfaces() -> list[dict[str, Any]]:
    try:
        return live_capture.list_interfaces()
    except Exception as exc:  # noqa: BLE001 - scapy/Npcap missing or broken: say so plainly
        raise HTTPException(503, f"Cannot list network interfaces ({exc}). Is Npcap installed?") from None


def _default_iface(items: list[dict[str, Any]]) -> str | None:
    """The interface that holds the default-route IP (Wi-Fi): where DNS queries leave."""
    main = live_capture.default_route_ip()
    return next((i["id"] for i in items if main and main in i["ips"]), None)


@router.get("/interfaces")
def interfaces(session: Session = Depends(get_session)) -> dict[str, Any]:
    """Interfaces, this laptop's current IPs, and the HOME_NET to show (saved, else suggested)."""
    items = _interfaces()
    ips = live_capture.local_ips(items)
    suggested = [f"{ip}/32" for ip in ips]
    return {"interfaces": items, "local_ips": ips, "suggested_home_net": suggested,
            "home_net": live_capture.saved_home_net(session) or suggested,
            "default_dns_iface": _default_iface(items)}


def status_all() -> dict[str, Any]:
    return {**capture.status(), "dns": watcher.status()}


@router.get("/status")
def status() -> dict[str, Any]:
    return status_all()


def _start_dns(dns_iface: str | None, items: list[dict[str, Any]]) -> None:
    iface = dns_iface or _default_iface(items)
    if iface is None:
        raise LiveError("No interface has a default route (are you online?). Pick the Wi-Fi interface for DNS.")
    if iface not in {i["id"] for i in items}:
        raise LiveError(f"DNS interface {iface} was not found. Refresh the interface list.")
    try:
        inference.get_active(SLOT_URL)
    except Exception:  # noqa: BLE001 - NoActiveModel or a broken bundle: same advice
        raise LiveError("DNS watch needs an active URL model: activate one on the Models page.") from None
    ips = live_capture.local_ips(items)
    watcher.start(iface, ips[0] if ips else None)
    time.sleep(0.5)  # opening the adapter happens in scapy's thread; give it a moment to fail
    if not watcher.thread_alive():
        watcher.stop()
        raise LiveError(f"Could not open {iface} for DNS. If this is a permission error, start the backend with "
                        "start-live-admin.bat (right-click, Run as administrator).")


@router.post("/start")
def start(body: LiveStartIn, session: Session = Depends(get_session)) -> dict[str, Any]:
    try:
        live_capture.parse_live_home_net(body.home_net)
        live_capture.save_home_net(session, body.home_net)
        correlation.save_local_ips(session, live_capture.local_ips(_interfaces()))  # one host, several IPs
        capture.start(body.iface, body.home_net)
        if body.watch_dns:
            try:
                _start_dns(body.dns_iface, _interfaces())
            except Exception:
                capture.stop()  # all or nothing: a half-started live mode would confuse the demo
                raise
    except LiveError as exc:
        raise HTTPException(400, str(exc)) from None
    return status_all()


@router.post("/stop")
def stop() -> dict[str, Any]:
    watcher.stop()
    capture.stop()
    return status_all()


@router.post("/check")
def check_now() -> dict[str, Any]:
    if not capture.running:
        raise HTTPException(400, "Live capture is not running.")
    capture.check()
    return status_all()
