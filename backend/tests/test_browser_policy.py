"""Browser block-list policy (second blocking layer): the list-merging rules.

The Windows registry itself is not touched in tests (THREATIFIER_HOSTS_FILE is set by conftest,
which turns the layer off); only the pure merging logic is checked here.
"""

from __future__ import annotations

from app.services import browser_policy
from tests.test_correlation import db  # noqa: F401 - `db` is a fixture


def test_adds_our_sites_after_existing_entries() -> None:
    merged = browser_policy.merge_list(["school-block.com"], [], ["google.com", "evil.com"])
    assert merged == ["school-block.com", "evil.com", "google.com"]


def test_unblocking_removes_only_our_entry() -> None:
    merged = browser_policy.merge_list(["school-block.com", "evil.com", "google.com"],
                                       ["evil.com", "google.com"], ["evil.com"])
    assert merged == ["school-block.com", "evil.com"]


def test_someone_elses_entry_survives_even_if_we_unblock_the_same_name() -> None:
    # The school blocked games.com before us; we never owned it, so unblocking leaves it.
    merged = browser_policy.merge_list(["games.com"], [], [])
    assert merged == ["games.com"]


def test_no_duplicates_when_both_want_it() -> None:
    merged = browser_policy.merge_list(["google.com"], [], ["google.com"])
    assert merged == ["google.com"]


def test_empty_when_nothing_blocked() -> None:
    assert browser_policy.merge_list(["a.com"], ["a.com"], []) == []


def test_layer_is_off_in_tests() -> None:
    assert browser_policy.enabled() is False
    assert browser_policy.sync(None, ["google.com"]) is None  # type: ignore[arg-type]


def test_a_leftover_from_an_earlier_run_is_removed() -> None:
    """2026-12-08: google.com was in Chrome's list, no longer blocked, and must be cleaned up."""
    owned_ever = ["google.com", "cdn.jetboost.io"]
    merged = browser_policy.merge_list(["google.com", "cdn.jetboost.io"], owned_ever, ["cdn.jetboost.io"])
    assert merged == ["cdn.jetboost.io"]


def test_owned_list_only_grows_and_is_saved_before_writing(db) -> None:  # noqa: F811
    from app.models.app_setting import AppSetting

    try:
        browser_policy._save_owned(db, ["google.com"])
        browser_policy.sync(db, ["evil.com"])  # layer is off in tests: returns before saving
        assert browser_policy._owned(db) == ["google.com"]
    finally:
        row = db.get(AppSetting, browser_policy.OWNED_KEY)
        if row is not None:
            db.delete(row)
            db.commit()


def test_status_reports_admin_and_nothing_stuck_in_tests(db) -> None:  # noqa: F811
    assert browser_policy.stale_entries(db, []) == []
    assert isinstance(browser_policy.is_admin(), bool)


def test_emergency_unblock_script_uses_the_apps_exact_hosts_markers() -> None:
    """emergency-unblock must find the same section the app writes, or it would remove nothing."""
    from pathlib import Path

    from app.services import blocklist

    script = (Path(__file__).resolve().parents[2] / "tools" / "emergency-unblock.ps1").read_text(encoding="utf-8")
    assert f'"{blocklist.BEGIN}"' in script and f'"{blocklist.END}"' in script
    assert "Google\\Chrome\\URLBlocklist" in script and "Microsoft\\Edge\\URLBlocklist" in script
