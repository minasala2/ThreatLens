"""Blocklist API: list, add, remove blocked websites and email addresses; check pasted email."""

from __future__ import annotations

from datetime import timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_session
from app.models.blocklist import BLOCK_KINDS, BlockedItem
from app.services import blocklist, browser_policy
from app.services.block_listener import listener

router = APIRouter(prefix="/blocklist", tags=["blocklist"])


class BlockIn(BaseModel):
    kind: str
    value: str = Field(min_length=3, max_length=2048)
    reason: str = Field(default="", max_length=500)
    added_from: str = Field(default="manual", max_length=20)


class CheckTextIn(BaseModel):
    text: str = Field(max_length=500_000)


def _out(item: BlockedItem) -> dict[str, Any]:
    return {"id": item.id, "kind": item.kind, "value": item.value, "reason": item.reason,
            "added_from": item.added_from, "enforced": item.enforced, "attempts": item.attempts,
            "last_attempt_at": item.last_attempt_at,
            # stored as naive UTC (utcnow): say so, or the page shows it 3 hours early
            "created_at": item.created_at.replace(tzinfo=timezone.utc) if item.created_at else None}


def _status(session: Session, items: list[BlockedItem]) -> dict[str, Any]:
    sites = [i.value for i in items if i.kind == "site"]
    return {"hosts_file": str(blocklist.hosts_path()), "listener": listener.status(),
            # The Blocked page shows a red banner when either is wrong (never again a silent stuck block).
            "admin": browser_policy.is_admin(),
            "stuck_in_browser": browser_policy.stale_entries(session, sites)}


@router.get("")
def list_blocked(session: Session = Depends(get_session)) -> dict[str, Any]:
    items = list(session.scalars(select(BlockedItem).order_by(BlockedItem.created_at.desc())).all())
    return {"items": [_out(i) for i in items], "status": _status(session, items)}


@router.post("/resync")
def resync(session: Session = Depends(get_session)) -> dict[str, Any]:
    """Make the hosts file and the browser block list match the list again (the "Fix now" button)."""
    warning = blocklist.sync_hosts(session)
    items = list(session.scalars(select(BlockedItem)).all())
    return {"warning": warning, "status": _status(session, items)}


@router.post("", status_code=201)
def add_blocked(body: BlockIn, session: Session = Depends(get_session)) -> dict[str, Any]:
    if body.kind not in BLOCK_KINDS:
        raise HTTPException(400, "kind must be 'site' or 'email'.")
    try:
        item, warning = blocklist.add(session, body.kind, body.value, body.reason, body.added_from)
    except blocklist.BlockError as exc:
        raise HTTPException(400, str(exc)) from None
    return {"item": _out(item), "warning": warning}


@router.delete("/{item_id}")
def remove_blocked(item_id: int, session: Session = Depends(get_session)) -> dict[str, Any]:
    item = session.get(BlockedItem, item_id)
    if item is None:
        raise HTTPException(404, f"Blocked item {item_id} not found.")
    warning = blocklist.remove(session, item)
    return {"removed": item_id, "warning": warning}


@router.post("/check-text")
def check_text(body: CheckTextIn, session: Session = Depends(get_session)) -> dict[str, Any]:
    """Pasted email: does it involve a blocked address? Each match raises (or extends) an alert."""
    matches = blocklist.emails_in(body.text)
    alert_ids = []
    for address in matches:
        alert = blocklist.record_attempt(session, "email", address, via="email checked on the Check page")
        if alert is not None:
            alert_ids.append(alert.id)
    return {"blocked_addresses": matches, "alert_ids": alert_ids}
