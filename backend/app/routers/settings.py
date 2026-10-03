"""Settings endpoints. Phase 1 only has API keys; Phase 9 adds users and app settings.

Keys are write-only: the API says *whether* a key is set, never what it is.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from app.schemas.common import UtcDatetime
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
