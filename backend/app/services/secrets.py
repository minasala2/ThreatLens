"""API keys for free data sources, entered in the Settings page.

Rules (CLAUDE.md "Secrets"): a key is stored only in the local DB (or backend/.env), it is
never returned to the browser, and it never appears in logs or job output. `redact()` is used
on every message that might contain a key, e.g. a download URL like .../data/<KEY>/....
"""

from __future__ import annotations

from datetime import datetime
from typing import TypedDict

from app.config import get_settings
from app.db import SessionLocal
from app.models.app_setting import AppSetting


class KeyInfo(TypedDict):
    name: str
    label: str
    help: str
    signup_url: str


# Keys the app knows about. The name is also the DB key (prefixed with "api_key.").
KNOWN_KEYS: dict[str, KeyInfo] = {
    "phishtank": {
        "name": "phishtank",
        "label": "PhishTank application key",
        "help": "Optional. PhishTank currently also serves its dump without a key, but may "
        "rate-limit anonymous downloads; a key avoids that.",
        "signup_url": "https://phishtank.org/api_register.php",
    },
    "urlhaus": {
        "name": "urlhaus",
        "label": "abuse.ch Auth-Key (URLhaus)",
        "help": "Required for URLhaus imports. Free: sign in at auth.abuse.ch and copy your Auth-Key.",
        "signup_url": "https://auth.abuse.ch/",
    },
}


def _db_key(name: str) -> str:
    return f"api_key.{name}"


def get_key(name: str) -> str | None:
    """The key saved in Settings, else the one in backend/.env, else None."""
    with SessionLocal() as session:
        row = session.get(AppSetting, _db_key(name))
        if row and row.value:
            return row.value
    env_value = getattr(get_settings(), f"{name}_{'app_key' if name == 'phishtank' else 'auth_key'}", "")
    return env_value or None


def key_status(name: str) -> tuple[bool, str | None, datetime | None]:
    """(configured?, where it comes from: "settings"/"env", when it was saved)."""
    with SessionLocal() as session:
        row = session.get(AppSetting, _db_key(name))
        if row and row.value:
            return True, "settings", row.updated_at
    if get_key(name):
        return True, "env", None
    return False, None, None


def set_key(name: str, value: str) -> None:
    with SessionLocal() as session:
        row = session.get(AppSetting, _db_key(name))
        if row is None:
            session.add(AppSetting(key=_db_key(name), value=value))
        else:
            row.value = value
        session.commit()


def delete_key(name: str) -> None:
    with SessionLocal() as session:
        row = session.get(AppSetting, _db_key(name))
        if row is not None:
            session.delete(row)
            session.commit()


def redact(text: str) -> str:
    """Replace every known key that appears in `text` with a placeholder."""
    for name in KNOWN_KEYS:
        key = get_key(name)
        if key and key in text:
            text = text.replace(key, f"<{name.upper()}_KEY>")
    return text
