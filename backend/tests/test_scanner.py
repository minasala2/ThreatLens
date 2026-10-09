"""Phishing Scanner: host normalisation, verdict bands, explanations that add up to the model's
score, OpenPhish side by side, alerts (model / intel / both, one per scan, severity >= medium),
host_ip + event_time storage (2017 replay times), IP-literal URLs, latency.

The API tests use the synthetic URL model that test_registry builds the real way (Phase 3
features, Phase 4 training job, Phase 5 registration). Tests marked `real_model` load the
student's registered model #28 directly and are skipped on a machine without it.
"""

from __future__ import annotations

import math
import time
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.config import get_settings
from app.db import SessionLocal
from app.ml import inference
from app.models.dataset import DS_READY, Dataset, DatasetVersion
from app.models.model_record import ModelRecord
from app.models.scan import Alert, ScanResult
from app.services import explain, intel, reputation, scanner
from app.services.features.hosts import normalise_host
from app.services.features.url import extract_host_features
from tests.test_registry import url_fs, url_model, url_runs  # noqa: F401  (pytest fixtures)

REAL_BUNDLE = Path(__file__).resolve().parents[1] / "data" / "models" / "registry" / "run-28"
real_model = pytest.mark.skipif(not REAL_BUNDLE.exists(), reason="registered model #28 not on this machine")

LEGIT_LIKE = "m0.tshop3.com"  # the synthetic model's legitimate shape
PHISH_LIKE = "acc42.m1.tsecure-login1.xyz"  # the synthetic model's phishing shape


# ----- normalisation --------------------------------------------------------------------------
@pytest.mark.parametrize("text", [
    "paypal.com", "https://paypal.com", "HTTPS://WWW.PayPal.com:443/login?x=1#top", "paypal.com/x/y",
    "www.paypal.com.", "http://user@www.paypal.com/", "  https://www.paypal.com/  ",
])
def test_scheme_www_path_query_and_port_give_the_same_host(text: str) -> None:
    assert scanner.host_of(text) == "paypal.com"


def test_only_one_www_is_removed_and_international_letters_become_punycode() -> None:
    assert scanner.host_of("www.www.example.com") == "www.example.com"
    assert scanner.host_of("https://pаypal.com/").startswith("xn--")  # Cyrillic 'а'


def test_ip_literal_urls_are_scored_not_rejected() -> None:
    assert scanner.host_of("http://185.23.4.10/login") == "185.23.4.10"
    assert scanner.host_of("http://[2001:db8::1]/x") == "2001:db8::1"
    # Normalising twice changes nothing (the feature extractor normalises the host again).
    assert normalise_host("2001:db8::1") == "2001:db8::1"
    assert extract_host_features("2001:db8::1")["host_length"] == 11


@pytest.mark.parametrize("text", ["", "   ", "localhost", "not a url", "http://", "x" * 2049])
def test_text_without_a_host_is_refused_with_a_message(text: str) -> None:
    with pytest.raises(scanner.ScanInputError):
        scanner.host_of(text)


# ----- small rules ----------------------------------------------------------------------------
def test_verdict_bands_follow_the_model_threshold() -> None:
    assert [scanner.verdict_for(p, 0.4643) for p in (0.10, 0.3999, 0.40, 0.4642, 0.4643, 0.99)] == \
        ["Safe", "Safe", "Suspicious", "Suspicious", "Phishing", "Phishing"]
    # Tuner below 0.40: Suspicious is empty, bands never inverted.
    assert scanner.bands(0.163) == (0.163, 0.163)
    assert [scanner.verdict_for(p, 0.163) for p in (0.16, 0.163, 0.3)] == ["Safe", "Phishing", "Phishing"]


def test_phishing_alert_severity_is_never_low() -> None:
    assert scanner.severity_for(0.47) == "medium"
    assert scanner.severity_for(0.10) == "medium"  # intel-only alert with a low model score
    assert scanner.severity_for(0.80) == "high"
    assert scanner.severity_for(0.95) == "critical"
    assert scanner.severity_for(0.10, minimum="low") == "low"  # the Appendix G band itself


def test_alert_trigger_names_who_raised_it() -> None:
    assert scanner.alert_trigger("Phishing", intel.LISTED) == "model+intel"
    assert scanner.alert_trigger("Phishing", intel.NOT_LISTED) == "model"
    assert scanner.alert_trigger("Safe", intel.LISTED) == "intel"
    assert scanner.alert_trigger("Suspicious", intel.UNAVAILABLE) is None


def test_event_time_is_kept_as_given_including_2017() -> None:
    assert scanner.clean_event_time(datetime(2017, 7, 7, 15, 20)) == datetime(2017, 7, 7, 15, 20)
    # A time-zone suffix is dropped WITHOUT shifting the clock (decision 1).
    assert scanner.clean_event_time(datetime(2017, 7, 7, 15, 20, tzinfo=timezone.utc)) == datetime(2017, 7, 7, 15, 20)
    assert abs((scanner.clean_event_time(None) - datetime.now()).total_seconds()) < 5
    for bad in (datetime(1999, 12, 31), datetime(2100, 1, 1)):
        with pytest.raises(scanner.ScanInputError):
            scanner.clean_event_time(bad)


def test_notes_say_the_path_was_ignored_and_flag_ipv6() -> None:
    assert any("path" in n for n in scanner.notes_for("https://a.com/login?x=1", "a.com"))
    assert scanner.notes_for("https://a.com/", "a.com") == []
    assert any("IPv6" in n for n in scanner.notes_for("http://[2001:db8::1]/", "2001:db8::1"))


# ----- explanations ---------------------------------------------------------------------------
def test_contributions_add_up_to_the_models_probability(client, url_model) -> None:
    client.post(f"/api/models/{url_model['id']}/activate")
    model = inference.get_active("phishing_url")
    for host in (LEGIT_LIKE, PHISH_LIKE, "185.23.4.10"):
        X = inference.url_feature_frame([host], model.metadata["feature_names"], model.tld_risk["inference"])
        values, bias = explain.contributions(model.pipeline, X)
        proba = model.pipeline.predict_proba(X.astype("float32"))[0, 1]
        assert explain.sigmoid(bias + values.sum()) == pytest.approx(proba, abs=1e-5)
        reasons = explain.explain(model.pipeline, X, {"host": host, "tld": "com"})["reasons"]
        assert len(reasons) == min(5, X.shape[1])
        assert all(r["sentence"] and r["direction"] == ("phishing" if r["contribution"] > 0 else "legitimate")
                   for r in reasons)


def test_sentences_never_call_an_ordinary_value_extreme() -> None:
    six = explain.sentence("longest_label_length", 6, True, {})
    assert "very long" not in six and "6 characters" in six
    assert "very long" in explain.sentence("longest_label_length", 30, True, {})
    assert "real websites" in explain.sentence("num_hyphens", 0, False, {})
    assert "75% of training websites" in explain.sentence("tld_risk", 0.75, True, {"tld": "xyz"})


# ----- API: verdict, threshold, alerts, storage -----------------------------------------------
def _scan(client, url: str, **extra):
    return client.post("/api/scan/url", json={"url": url, **extra})


def test_scan_shows_the_scored_host_reasons_intel_and_latency(client, url_model) -> None:
    client.post(f"/api/models/{url_model['id']}/activate")
    response = _scan(client, f"https://www.{LEGIT_LIKE}/account/login?id=7")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["hostname"] == LEGIT_LIKE
    assert body["threshold"] == pytest.approx(url_model["threshold"])
    assert len(body["reasons"]) == 5 and body["explanation_note"] is None
    assert set(body["intel"]) == {"openphish", "google_safe_browsing", "phishtank", "urlhaus"}
    assert body["intel"]["phishtank"]["status"] == "not_configured"
    assert any("path" in n for n in body["notes"])
    assert body["latency_ms"] > 0


def test_threshold_change_in_the_registry_changes_the_verdict_and_the_alert(client, url_model) -> None:
    client.post(f"/api/models/{url_model['id']}/activate")
    # A host whose score leaves room for a threshold on both sides of it.
    candidates = [PHISH_LIKE, LEGIT_LIKE, "m1.tshop7.net", "acc1.m0.tsecure-login4.com", "abc-def.example.top"]
    scores = {h: _scan(client, h).json()["probability"] for h in candidates}
    host, probability = next((h, p) for h, p in scores.items() if 0.02 < p < 0.98)
    try:
        client.put(f"/api/models/{url_model['id']}/threshold", json={"threshold": probability - 0.01})
        flagged = _scan(client, host).json()
        client.put(f"/api/models/{url_model['id']}/threshold", json={"threshold": probability + 0.01})
        passed = _scan(client, host).json()
    finally:
        client.put(f"/api/models/{url_model['id']}/threshold", json={"threshold": url_model["threshold_phase4"]})
    assert flagged["verdict"] == "Phishing" and flagged["alert_id"] is not None
    assert passed["verdict"] in ("Safe", "Suspicious") and passed["alert_id"] is None


def test_host_ip_and_2017_event_time_are_stored_and_one_alert_is_created(client, url_model) -> None:
    client.post(f"/api/models/{url_model['id']}/activate")
    client.put(f"/api/models/{url_model['id']}/threshold", json={"threshold": 0.01})  # force Phishing
    try:
        body = _scan(client, PHISH_LIKE, host_ip="192.168.10.8", event_time="2017-07-07T15:20:00").json()
    finally:
        client.put(f"/api/models/{url_model['id']}/threshold", json={"threshold": url_model["threshold_phase4"]})
    assert body["verdict"] == "Phishing"
    assert body["host_ip"] == "192.168.10.8" and body["event_time"] == "2017-07-07T15:20:00"
    with SessionLocal() as session:
        alerts = session.scalars(select(Alert).where(Alert.scan_id == body["id"])).all()
        assert len(alerts) == 1
        alert = alerts[0]
        assert alert.id == body["alert_id"] and alert.source == "phishing" and alert.alert_type == "phishing_url"
        assert alert.host_ip == "192.168.10.8" and alert.event_time == datetime(2017, 7, 7, 15, 20)
        assert alert.severity in ("medium", "high", "critical") and alert.status == "new"
        assert alert.evidence["trigger"] in ("model", "model+intel") and alert.evidence["url"] == PHISH_LIKE
        # The database itself refuses a second alert for the same scan.
        session.add(Alert(source="phishing", alert_type="phishing_url", severity="medium", score=0.5, title="dup",
                          event_time=alert.event_time, scan_id=body["id"]))
        with pytest.raises(IntegrityError):
            session.commit()
    listed = client.get("/api/alerts", params={"source": "phishing", "size": 500}).json()["items"]
    assert any(a["id"] == body["alert_id"] for a in listed)


def test_no_alert_when_neither_the_model_nor_intel_flags_it(client, url_model) -> None:
    client.post(f"/api/models/{url_model['id']}/activate")
    client.put(f"/api/models/{url_model['id']}/threshold", json={"threshold": 0.999})
    try:
        body = _scan(client, LEGIT_LIKE, host_ip="10.0.0.5").json()
    finally:
        client.put(f"/api/models/{url_model['id']}/threshold", json={"threshold": url_model["threshold_phase4"]})
    assert body["verdict"] != "Phishing" and body["alert_id"] is None
    assert body["host_ip"] == "10.0.0.5"
    assert abs((datetime.fromisoformat(body["event_time"]) - datetime.now()).total_seconds()) < 60


def _install_feed(urls: list[str]) -> int:
    """A fake 'imported' OpenPhish dataset, stored the way the Dataset Hub stores one."""
    folder = get_settings().data_dir / "synthetic" / "openphish"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"feed-{time.time_ns()}.parquet"
    pd.DataFrame({"url": urls, "label": "phishing"}).to_parquet(path)
    with SessionLocal() as session:
        ds = Dataset(name="OpenPhish test feed", type="phishing_url", source="openphish", status=DS_READY,
                     provenance={"downloaded_at": "2026-10-03T21:12:30+00:00"})
        ds.versions.append(DatasetVersion(tag="v0-raw", paths={"raw": str(path)}))
        session.add(ds)
        session.commit()
        return ds.id


def test_openphish_listing_is_shown_beside_a_safe_verdict_and_still_raises_an_alert(client, url_model) -> None:
    client.post(f"/api/models/{url_model['id']}/activate")
    _install_feed([f"https://{LEGIT_LIKE}/secure/verify.php", "http://other-bad.top/x"])
    client.put(f"/api/models/{url_model['id']}/threshold", json={"threshold": 0.999})
    try:
        body = _scan(client, f"www.{LEGIT_LIKE}", host_ip="10.0.0.9").json()
    finally:
        client.put(f"/api/models/{url_model['id']}/threshold", json={"threshold": url_model["threshold_phase4"]})
    op = body["intel"]["openphish"]
    assert op["status"] == "listed" and op["matched_url"].startswith(f"https://{LEGIT_LIKE}")
    assert op["feed_collected_at"] == "2026-10-03T21:12:30+00:00"
    assert body["verdict"] != "Phishing"  # intel never changes the model's verdict
    assert body["disagreement"] and "OpenPhish lists" in body["disagreement"]
    with SessionLocal() as session:
        alert = session.get(Alert, body["alert_id"])
        assert alert.evidence["trigger"] == "intel" and alert.severity in ("medium", "high", "critical")
        assert "disagree" in alert.explanation[0]
    other = _scan(client, "https://unrelated-host.org/").json()
    assert other["intel"]["openphish"]["status"] == "not_listed"


def test_openphish_is_unavailable_without_a_feed(monkeypatch) -> None:
    monkeypatch.setattr(intel, "_newest_feed", lambda: None)
    assert intel.openphish("example.com")["status"] == "unavailable"


def test_ip_literal_urls_are_scored_by_the_api(client, url_model) -> None:
    client.post(f"/api/models/{url_model['id']}/activate")
    for url, host in (("http://185.23.4.10/login", "185.23.4.10"), ("http://[2001:db8::1]/x", "2001:db8::1")):
        response = _scan(client, url)
        assert response.status_code == 200, response.text
        assert response.json()["hostname"] == host


def test_bad_input_and_no_active_model_give_readable_errors(client, url_model, monkeypatch) -> None:
    for body in ({"url": "localhost"}, {"url": "a.com", "host_ip": "999.1.1.1"},
                 {"url": "a.com", "event_time": "1990-01-01T00:00:00"}, {"url": ""}):
        response = client.post("/api/scan/url", json=body)
        assert response.status_code == 422 and response.json()["detail"], body

    def nothing_active(_slot: str):
        raise inference.NoActiveModel("No model is active in slot 'phishing_url'. Activate one on the Models page.")

    monkeypatch.setattr(inference, "get_active", nothing_active)
    response = _scan(client, "example.com")
    assert response.status_code == 409 and "Models page" in response.json()["detail"]


def test_history_lists_the_latest_scans_first(client, url_model) -> None:
    client.post(f"/api/models/{url_model['id']}/activate")
    ids = [_scan(client, f"h{i}.example.org").json()["id"] for i in range(3)]
    history = client.get("/api/scan/history", params={"limit": 2}).json()
    assert [h["id"] for h in history] == ids[::-1][:2]
    with SessionLocal() as session:
        assert session.get(ScanResult, ids[0]).hostname == "h0.example.org"


def test_a_warm_scan_takes_under_one_second(client, url_model) -> None:
    client.post(f"/api/models/{url_model['id']}/activate")
    _scan(client, "warm-up.example.com")
    started = time.perf_counter()
    body = _scan(client, "https://secure-login-check.example.xyz/").json()
    assert time.perf_counter() - started < 1.0 and body["latency_ms"] < 1000


# ----- the student's real model ---------------------------------------------------------------
@real_model
def test_real_model_google_is_safe_and_explanations_add_up() -> None:
    pipeline, meta, tld = inference.load_registered(REAL_BUNDLE)
    host = scanner.host_of("https://www.google.com/")
    X = inference.url_feature_frame([host], meta["feature_names"], tld["inference"])
    proba = float(pipeline.predict_proba(X.astype("float32"))[0, 1])
    assert host == "google.com"
    assert scanner.verdict_for(proba, meta["threshold"]) == "Safe"
    values, bias = explain.contributions(pipeline, X)
    assert math.isclose(explain.sigmoid(bias + values.sum()), proba, abs_tol=1e-5)


# ----- Phase 6b: well-known-domain allowlist ---------------------------------------------------
RANKS = {"dataset_id": 1, "downloaded_at": "2026-10-03", "ranks": {"google.com": 1, "microsoft.com": 5, "weebly.com": 900}}


def test_private_psl_makes_platform_subdomains_their_own_domain() -> None:
    assert reputation.registered_domain("mail.google.com") == "google.com"
    assert reputation.registered_domain("x.web.app") == "x.web.app"
    assert reputation.registered_domain("me.github.io") == "me.github.io"
    assert reputation.registered_domain("abc.weebly.com") == "weebly.com"  # not in the PSL -> config file
    assert reputation.registered_domain("185.23.4.10") == "185.23.4.10"


def test_platform_config_has_groups_and_leaves_google_out() -> None:
    platforms = reputation.load_platforms()
    assert platforms["web.app"] == "a" and platforms["weebly.com"] == "a"
    assert platforms["gitbook.io"] == "b" and platforms["windows.net"] == "c"
    assert "google.com" not in platforms  # known limitation, recorded in PROGRESS.md


def test_reputation_check_trusts_only_popular_non_platform_names() -> None:
    platforms = reputation.load_platforms()

    def check(host: str) -> dict:
        return reputation.check(host, platforms, RANKS)

    assert check("mail.google.com")["trusted"] and check("mail.google.com")["tranco_rank"] == 1
    assert check("docs.microsoft.com")["status"] == "well_known"
    assert check("abc.weebly.com")["status"] == "platform"
    assert check("x.web.app")["status"] == "unknown"  # private PSL: x.web.app is not in Tranco
    assert check("185.23.4.10")["status"] == "ip"
    assert check("secure-login.xyz")["status"] == "unknown"
    empty = {"dataset_id": None, "downloaded_at": None, "ranks": {}}
    assert reputation.check("mail.google.com", platforms, empty)["status"] == "unavailable"


def test_intel_beats_allowlist_beats_model() -> None:
    assert scanner.final_decision("Phishing", intel.LISTED, True) == (scanner.PHISHING_LISTED, "intel")
    assert scanner.final_decision("Phishing", intel.NOT_LISTED, True) == (scanner.SAFE_WELL_KNOWN, "allowlist")
    assert scanner.final_decision("Suspicious", intel.NOT_LISTED, False) == ("Suspicious", "model")
    assert scanner.alert_trigger("Phishing", intel.NOT_LISTED, trusted=True) is None
    assert scanner.alert_trigger("Safe", intel.LISTED, trusted=True) == "intel"
    assert scanner.merge_triggers("model", "intel") == "model+intel"


def _install_tranco(domains: list[str]) -> None:
    folder = get_settings().data_dir / "synthetic" / "tranco"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"tranco-{time.time_ns()}.parquet"
    pd.DataFrame({"url": [f"https://{d}/" for d in domains], "label": "legitimate",
                  "rank": range(1, len(domains) + 1)}).to_parquet(path)
    with SessionLocal() as session:
        ds = Dataset(name="Tranco test", type="phishing_url", source="tranco", status=DS_READY,
                     provenance={"downloaded_at": "2026-10-03T21:12:26+00:00"})
        ds.versions.append(DatasetVersion(tag="v0-raw", paths={"raw": str(path)}))
        session.add(ds)
        session.commit()


def _forced(client, url_model, threshold: float):
    """Activate the URL model with a given threshold; returns a function that restores it."""
    client.post(f"/api/models/{url_model['id']}/activate")
    client.put(f"/api/models/{url_model['id']}/threshold", json={"threshold": threshold})
    return lambda: client.put(f"/api/models/{url_model['id']}/threshold", json={"threshold": url_model["threshold_phase4"]})


def test_well_known_domain_is_safe_but_the_model_alone_is_still_shown(client, url_model) -> None:
    _install_tranco(["google.com", "microsoft.com", "weebly.com"])
    _install_feed([f"https://{LEGIT_LIKE}/x", "https://phish-form.google.com/viewform"])
    restore = _forced(client, url_model, 0.01)  # the model now says Phishing for everything
    try:
        trusted = _scan(client, "https://mail.google.com/", host_ip="10.1.1.1").json()
        listed = _scan(client, "https://phish-form.google.com/viewform", host_ip="10.1.1.1").json()
        platform = _scan(client, "https://abc.weebly.com/", host_ip="10.1.1.1").json()
    finally:
        restore()
    assert trusted["verdict"] == "Phishing" and trusted["final_verdict"] == "Safe (well-known domain)"
    assert trusted["final_basis"] == "allowlist" and trusted["alert_id"] is None
    assert trusted["reputation"]["registered_domain"] == "google.com" and trusted["reputation"]["tranco_rank"] == 1
    # OpenPhish beats the allowlist, and still raises the alert.
    assert listed["final_verdict"] == "Phishing (OpenPhish listed)" and listed["final_basis"] == "intel"
    assert listed["alert_id"] is not None
    # A platform subdomain is never cleared by popularity.
    assert platform["reputation"]["status"] == "platform" and platform["final_verdict"] == "Phishing"
    assert platform["alert_id"] is not None


# ----- Phase 6b: alert dedup -------------------------------------------------------------------
def _alert(alert_id: int) -> Alert:
    with SessionLocal() as session:
        return session.get(Alert, alert_id)


def test_repeat_clicks_within_one_hour_update_one_alert(client, url_model) -> None:
    restore = _forced(client, url_model, 0.01)
    host = "dedup-a.tsecure-login9.xyz"
    try:
        first = _scan(client, host, host_ip="10.2.2.2", event_time="2017-07-06T14:15:00").json()
        again = _scan(client, f"https://{host}/other/path", host_ip="10.2.2.2", event_time="2017-07-06T15:14:00").json()
        earlier = _scan(client, host, host_ip="10.2.2.2", event_time="2017-07-06T13:30:00").json()
        later = _scan(client, host, host_ip="10.2.2.2", event_time="2017-07-06T16:15:00").json()  # 61 min after last
        other_ip = _scan(client, host, host_ip="10.2.2.3", event_time="2017-07-06T14:16:00").json()
        other_host = _scan(client, "dedup-b.tsecure-login9.xyz", host_ip="10.2.2.2", event_time="2017-07-06T14:16:00").json()
    finally:
        restore()
    assert first["alert_id"] == again["alert_id"] == earlier["alert_id"]
    alert = _alert(first["alert_id"])
    assert alert.hit_count == 3
    assert alert.first_seen == datetime(2017, 7, 6, 13, 30) and alert.last_seen == datetime(2017, 7, 6, 15, 14)
    assert alert.event_time == alert.first_seen
    assert alert.evidence["scan_ids"] == [first["id"], again["id"], earlier["id"]]
    assert len({first["alert_id"], later["alert_id"], other_ip["alert_id"], other_host["alert_id"]}) == 4


def test_dedup_merges_the_trigger_and_keeps_the_highest_severity(client, url_model) -> None:
    _install_feed(["https://dedup-c.tshop5.com/login"])
    restore = _forced(client, url_model, 0.999)  # model says not Phishing -> intel-only alert
    try:
        intel_hit = _scan(client, "dedup-c.tshop5.com", host_ip="10.3.3.3", event_time="2017-07-06T14:15:00").json()
        client.put(f"/api/models/{url_model['id']}/threshold", json={"threshold": 0.01})
        both_hit = _scan(client, "dedup-c.tshop5.com", host_ip="10.3.3.3", event_time="2017-07-06T14:20:00").json()
    finally:
        restore()
    assert intel_hit["alert_id"] == both_hit["alert_id"]
    alert = _alert(intel_hit["alert_id"])
    assert alert.evidence["trigger"] == "model+intel" and alert.hit_count == 2
    assert scanner.SEVERITY_ORDER.index(alert.severity) >= scanner.SEVERITY_ORDER.index("medium")


# ----- Phase 6b: demo reset (keep LAST: it deletes every scan and alert) -----------------------
def test_reset_needs_confirmation_and_deletes_only_scans_and_alerts(client) -> None:
    with SessionLocal() as session:
        models_before = session.query(ModelRecord).count()
        datasets_before = session.query(Dataset).count()
        scans_before = session.query(ScanResult).count()
    assert scans_before > 0
    refused = client.post("/api/scan/reset", json={"confirm": "yes"})
    assert refused.status_code == 400 and "Nothing deleted" in refused.json()["detail"]
    done = client.post("/api/scan/reset", json={"confirm": "DELETE"}).json()
    assert done["scans_deleted"] == scans_before and done["alerts_deleted"] > 0
    with SessionLocal() as session:
        assert session.query(ScanResult).count() == 0 and session.query(Alert).count() == 0
        assert session.query(ModelRecord).count() == models_before
        assert session.query(Dataset).count() == datasets_before
    assert client.get("/api/scan/history").json() == []


# ----- organisation trusted list (live-dns branch) --------------------------------------------
def test_org_trusted_list_matches_the_domain_and_its_subdomains_only() -> None:
    org = {"univsul.edu.iq", "gov.krd"}
    assert reputation.org_trusted_domain("univsul.edu.iq", org) == "univsul.edu.iq"
    assert reputation.org_trusted_domain("portal.univsul.edu.iq", org) == "univsul.edu.iq"
    assert reputation.org_trusted_domain("univsul.edu.iq.evil.top", org) is None
    assert reputation.org_trusted_domain("fakeunivsul.edu.iq", org) is None
    rep = reputation.check("mail.gov.krd", platforms={}, ranks={"dataset_id": None, "ranks": {}, "downloaded_at": None}, org=org)
    assert rep["trusted"] and rep["status"] == "org_trusted"  # works without a Tranco list too
    assert scanner.final_decision("Phishing", intel.NOT_LISTED, True, org=True) == (scanner.SAFE_ORG_TRUSTED, "org")
    assert scanner.final_decision("Safe", intel.LISTED, True, org=True)[1] == "intel"  # OpenPhish still wins


def test_org_trusted_host_is_safe_with_the_model_alone_still_shown(client, url_model) -> None:
    client.post(f"/api/models/{url_model['id']}/activate")
    client.put(f"/api/models/{url_model['id']}/threshold", json={"threshold": 0.01})  # model says Phishing
    try:
        body = _scan(client, "https://portal.univsul.edu.iq/login", host_ip="10.0.0.7").json()
    finally:
        client.put(f"/api/models/{url_model['id']}/threshold", json={"threshold": url_model["threshold_phase4"]})
    assert body["final_verdict"] == "Safe (organisation trusted list)" and body["final_basis"] == "org"
    assert body["verdict"] == "Phishing"  # "Model alone" is kept
    assert body["alert_id"] is None
