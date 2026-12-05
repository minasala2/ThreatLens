"""Blocklist: names are cleaned, the hosts file keeps everything outside our section, attempts
become alerts, and the API adds/removes entries. The hosts file used here is a temporary file
(conftest sets THREATIFIER_HOSTS_FILE): the real one is never touched by tests."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest
from sqlalchemy import delete, select

from app.models.blocklist import BlockedItem
from app.models.scan import Alert
from app.services import blocklist
from app.services.block_listener import host_from_http, sni_from_tls
from tests.test_correlation import db, phishing  # noqa: F401 - `db` is a fixture


# ----- pure functions ------------------------------------------------------------------------
@pytest.mark.parametrize("typed, clean", [
    ("evil.com", "evil.com"),
    ("https://www.Evil.com/login?x=1", "evil.com"),
    ("http://user@login.evil.co.uk:8080/a", "login.evil.co.uk"),
    ("evil.com.", "evil.com"),
])
def test_site_names_are_cleaned(typed: str, clean: str) -> None:
    assert blocklist.normalize_site(typed) == clean


@pytest.mark.parametrize("bad", ["192.168.1.5", "localhost", "not a site", "a.localhost", "http://"])
def test_bad_site_values_are_refused(bad: str) -> None:
    with pytest.raises(blocklist.BlockError):
        blocklist.normalize_site(bad)


def test_email_is_cleaned_and_checked() -> None:
    assert blocklist.normalize_email(" mailto:Boss@Evil.COM ") == "boss@evil.com"
    with pytest.raises(blocklist.BlockError):
        blocklist.normalize_email("not-an-email")


def test_hosts_file_keeps_other_lines_and_replaces_only_our_section() -> None:
    original = "127.0.0.1 localhost\n# my own note\n10.0.0.5 printer.lan\n"
    once = blocklist.render_hosts(original, ["evil.com"])
    assert once.startswith(original.rstrip("\n"))
    assert "127.0.0.1 evil.com" in once and "127.0.0.1 www.evil.com" in once
    twice = blocklist.render_hosts(once, ["evil.com", "bad.org"])
    assert twice.count(blocklist.BEGIN) == 1 and "127.0.0.1 bad.org" in twice
    cleared = blocklist.render_hosts(twice, [])
    assert blocklist.BEGIN not in cleared and "printer.lan" in cleared and "evil.com" not in cleared


def test_http_host_header_is_read() -> None:
    req = b"GET / HTTP/1.1\r\nHost: login.evil.com:80\r\nUser-Agent: x\r\n\r\n"
    assert host_from_http(req) == "login.evil.com"


def _client_hello(name: str) -> bytes:
    """A minimal TLS ClientHello with one server_name extension (enough for the parser)."""
    host = name.encode()
    sni = struct.pack(">HBH", len(host) + 3, 0, len(host)) + host
    ext = struct.pack(">HH", 0, len(sni)) + sni
    body = b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack(">H", len(ext)) + ext
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake


def test_tls_server_name_is_read() -> None:
    assert sni_from_tls(_client_hello("secure.evil.com")) == "secure.evil.com"
    assert sni_from_tls(b"GET / HTTP/1.1\r\n") is None


# ----- database and API ----------------------------------------------------------------------
@pytest.fixture
def clean_blocklist(db):  # noqa: F811
    db.execute(delete(BlockedItem))
    db.commit()
    blocklist.sync_hosts(db)
    yield db
    db.execute(delete(BlockedItem))
    db.commit()
    blocklist.sync_hosts(db)


def test_add_writes_hosts_and_subdomains_match(clean_blocklist) -> None:
    item, warning = blocklist.add(clean_blocklist, "site", "https://www.evil.com/x", reason="test")
    assert warning is None and item.enforced
    assert "127.0.0.1 evil.com" in Path(blocklist.hosts_path()).read_text()
    assert blocklist.match_site("login.evil.com") == "evil.com"
    assert blocklist.match_site("notevil.com") is None


def test_attempts_make_one_alert_then_extend_it(clean_blocklist) -> None:
    blocklist.add(clean_blocklist, "site", "evil.com")
    first = blocklist.record_attempt(clean_blocklist, "site", "evil.com", via="test", host_ip="10.0.0.9")
    second = blocklist.record_attempt(clean_blocklist, "site", "evil.com", via="test", host_ip="10.0.0.9")
    assert first is not None and second is not None and first.id == second.id
    assert second.hit_count == 2 and second.alert_type == "blocked_site" and second.source == "phishing"
    item = clean_blocklist.scalars(select(BlockedItem)).one()
    assert item.attempts == 2


def test_api_add_list_check_and_remove(client, clean_blocklist) -> None:
    r = client.post("/api/blocklist", json={"kind": "email", "value": "Boss@Evil.com"})
    assert r.status_code == 201
    item_id = r.json()["item"]["id"]
    assert client.get("/api/blocklist").json()["items"][0]["value"] == "boss@evil.com"
    hit = client.post("/api/blocklist/check-text", json={"text": "From: boss@evil.com\n\nPay now"}).json()
    assert hit["blocked_addresses"] == ["boss@evil.com"] and len(hit["alert_ids"]) == 1
    assert clean_blocklist.get(Alert, hit["alert_ids"][0]).alert_type == "blocked_email"
    assert client.post("/api/blocklist", json={"kind": "site", "value": "localhost"}).status_code == 400
    assert client.delete(f"/api/blocklist/{item_id}").status_code == 200
    assert client.get("/api/blocklist").json()["items"] == []


# ----- automatic blocking (decision A) -------------------------------------------------------
def test_auto_block_only_on_strong_evidence() -> None:
    assert blocklist.auto_block_reason("intel", 0.10, 0.94) is not None  # OpenPhish: always
    assert blocklist.auto_block_reason("model", 0.95, 0.94) is not None  # near-certain model
    assert blocklist.auto_block_reason("model", 0.80, 0.94) is None  # flagged, but not sure enough
    assert blocklist.auto_block_reason("model", 0.99, None) is None  # no validation curve: never
    assert blocklist.auto_block_reason("allowlist", 0.99, 0.94) is None  # trusted lists win
    assert blocklist.auto_block_reason("org", 0.99, 0.94) is None


def test_cutoff_is_the_99_percent_precision_point(tmp_path) -> None:
    import json

    points = [{"threshold": 0.5, "precision": 0.90, "recall": 0.8, "fpr": 0.05, "f1": 0.85},
              {"threshold": 0.9, "precision": 0.991, "recall": 0.4, "fpr": 0.003, "f1": 0.57},
              {"threshold": 0.97, "precision": 0.999, "recall": 0.3, "fpr": 0.001, "f1": 0.46}]
    (tmp_path / "val_curve.json").write_text(json.dumps({"points": points}))
    assert blocklist.auto_block_cutoff(990001, tmp_path) == 0.9
    assert blocklist.auto_block_cutoff(990002, None) is None


def test_auto_block_then_unblock_is_remembered(clean_blocklist) -> None:
    from types import SimpleNamespace

    from app.models.app_setting import AppSetting

    clean_blocklist.execute(delete(AppSetting).where(AppSetting.key == blocklist.USER_ALLOWED_KEY))
    clean_blocklist.commit()
    blocklist._cutoffs[990003] = 0.94
    scan = SimpleNamespace(final_basis="model", probability=0.97, hostname="login.auto-evil.com", alert_id=None)
    item = blocklist.maybe_auto_block(clean_blocklist, scan, 990003, None)
    assert item is not None and item.added_from == "auto" and item.value == "login.auto-evil.com"
    blocklist.remove(clean_blocklist, item)  # the person overrules it
    assert blocklist.maybe_auto_block(clean_blocklist, scan, 990003, None) is None  # not blocked again
    weak = SimpleNamespace(final_basis="model", probability=0.60, hostname="maybe-evil.com", alert_id=None)
    assert blocklist.maybe_auto_block(clean_blocklist, weak, 990003, None) is None
