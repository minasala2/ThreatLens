"""Settings endpoints. Phase 1 only has API keys; Phase 9 adds users and app settings.

Keys are write-only: the API says *whether* a key is set, never what it is.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from sqlalchemy.orm import Session

from app.db import get_session
from app.routers import live
from app.schemas.common import UtcDatetime
from app.services import live_capture, protection
from app.services.secrets import KNOWN_KEYS, delete_key, key_status, set_key


router = APIRouter(prefix="/settings", tags=["settings"])


class ApiKeyOut(BaseModel):
    name: str
    label: str
    help: str
    signup_url: str
    configured: bool
    origin: str | None  # "settings" (saved here) or "env" (backend/.env)
    updated_at: UtcDatetime | None


class ApiKeyIn(BaseModel):
    value: str = Field(min_length=4, max_length=500)


def _out(name: str) -> ApiKeyOut:
    configured, origin, updated = key_status(name)
    return ApiKeyOut(**KNOWN_KEYS[name], configured=configured, origin=origin, updated_at=updated)


def _check(name: str) -> None:
    if name not in KNOWN_KEYS:
        raise HTTPException(status_code=404, detail=f"Unknown API key '{name}'.")


@router.get("/api-keys", response_model=list[ApiKeyOut])
def list_keys() -> list[ApiKeyOut]:
    return [_out(name) for name in KNOWN_KEYS]


@router.put("/api-keys/{name}", response_model=ApiKeyOut)
def save_key(name: str, body: ApiKeyIn) -> ApiKeyOut:
    _check(name)
    value = body.value.strip()
    if any(ch.isspace() for ch in value):
        raise HTTPException(status_code=400, detail="An API key cannot contain spaces.")
    set_key(name, value)
    return _out(name)


@router.delete("/api-keys/{name}", response_model=ApiKeyOut)
def remove_key(name: str) -> ApiKeyOut:
    _check(name)
    delete_key(name)
    return _out(name)


# ----- Simple / Expert mode (docs/UI_SIMPLIFY_SPEC.md) --------------------------------------------
class UiModeIn(BaseModel):
    mode: str


@router.get("/ui-mode")
def get_ui_mode(session: Session = Depends(get_session)) -> dict[str, str]:
    return {"mode": protection.get_ui_mode(session)}


@router.put("/ui-mode")
def put_ui_mode(body: UiModeIn, session: Session = Depends(get_session)) -> dict[str, str]:
    try:
        return {"mode": protection.set_ui_mode(session, body.mode)}
    except ValueError:
        raise HTTPException(400, "Mode must be 'simple' or 'expert'.") from None


# ----- network adapter for protection (Settings, Simple section) ----------------------------------
class AdapterIn(BaseModel):
    iface: str = Field(min_length=1, max_length=300)


def _adapter_view(session: Session) -> dict[str, Any]:
    items = live._interfaces()
    usable = [i for i in items if not i["loopback"] and i["ips"]]
    auto = protection.auto_pick(items, live_capture.default_route_ip())
    return {
        "saved": protection.saved_adapter(session),
        "automatic": auto["id"] if auto else None,
        "options": [{"id": i["id"], "name": i["description"] or i["name"], "ips": i["ips"], "loopback": i["loopback"]} for i in usable],
    }


@router.get("/protection-adapter")
def get_protection_adapter(session: Session = Depends(get_session)) -> dict[str, Any]:
    return _adapter_view(session)


@router.put("/protection-adapter")
def put_protection_adapter(body: AdapterIn, session: Session = Depends(get_session)) -> dict[str, Any]:
    items = live._interfaces()
    if body.iface not in {i["id"] for i in items}:
        raise HTTPException(400, "That adapter was not found. Refresh the page and try again.")
    protection.save_adapter(session, body.iface)
    return _adapter_view(session)


@router.delete("/protection-adapter")
def reset_protection_adapter(session: Session = Depends(get_session)) -> dict[str, Any]:
    protection.save_adapter(session, None)
    return _adapter_view(session)
