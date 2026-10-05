"""Unit tests for every Cleaning Studio step, the splits and the leakage checks."""

import socket

import numpy as np
import pandas as pd
import pytest

from app.services.cleaning import leakage
from app.services.cleaning.network import (
    drop_empty_rows,
    duplicate_columns,
    feature_hash,
    fix_label_text,
    map_labels,
    non_finite_rows,
    normalise_column_names,
)
from app.services.cleaning.recipes import CIC_IDS2017_RECIPE, PHISHING_URL_RECIPE
from app.services.cleaning.split import group_split, temporal_split
from app.services.cleaning.timestamps import outside_hours, parse_timestamps

# ----- network steps -------------------------------------------------------------------------------


def test_normalise_column_names_keeps_rename_map() -> None:
    names, rename = normalise_column_names([" Flow ID", "Total  Fwd Packets", "Label"])
    assert names == ["Flow ID", "Total Fwd Packets", "Label"]
    assert rename == {" Flow ID": "Flow ID", "Total  Fwd Packets": "Total Fwd Packets"}


def test_duplicate_columns_only_when_base_exists() -> None:
    assert duplicate_columns(["Fwd Header Length", "Fwd Header Length.1", "Version.2"]) == ["Fwd Header Length.1"]


def test_drop_empty_rows_ignores_helper_columns() -> None:
    df = pd.DataFrame({"a": [1.0, None], "Label": ["BENIGN", None], "_source_file": ["x.csv", "x.csv"]})
    assert len(drop_empty_rows(df, ignore=["_source_file"])) == 1


@pytest.mark.parametrize("raw", ["Web Attack – Brute Force", "Web Attack \x96 Brute Force",
                                 "Web Attack � Brute Force", "  Web Attack  -  Brute Force "])
def test_fix_label_text(raw: str) -> None:
    assert fix_label_text(pd.Series([raw]))[0] == "Web Attack - Brute Force"


def test_non_finite_rows_catches_inf_and_nan() -> None:
    df = pd.DataFrame({"a": [1.0, np.inf, 3.0, 4.0], "b": [1.0, 2.0, np.nan, -np.inf]})
    assert non_finite_rows(df, ["a", "b"]).tolist() == [False, True, True, True]


def test_map_labels_unknown_becomes_exclude() -> None:
    mapped = map_labels(pd.Series(["FTP-Patator", "SSH-Patator", "Something new", "Infiltration"]),
                        CIC_IDS2017_RECIPE["label_map"])
    assert mapped.tolist() == ["BruteForce", "BruteForce", "exclude", "holdout"]


def test_feature_hash_ignores_identifiers() -> None:
    df = pd.DataFrame({"Source IP": ["1.1.1.1", "2.2.2.2"], "a": [1.0, 1.0], "b": [2.0, 2.0]})
    h = feature_hash(df, ["a", "b"])
    assert h[0] == h[1]


def test_recipe_never_uses_identifiers_as_features() -> None:
    ids = CIC_IDS2017_RECIPE["identifier_columns"]
    assert {"Flow ID", "Source IP", "Destination IP", "Source Port", "Destination Port", "Timestamp"} <= set(ids)


# ----- timestamps --------------------------------------------------------------------------------


def test_parse_timestamps_both_cic_formats_and_afternoon_rule() -> None:
    raw = pd.Series(["03/07/2017 08:55:58", "4/7/2017 9:11", "4/7/2017 12:59", "6/7/2017 2:19", "7/7/2017 5:02"])
    times, stats = parse_timestamps(raw, day_first=True, pm_if_hour_below=8)
    assert times.dt.strftime("%Y-%m-%d %H:%M").tolist() == [
        "2017-07-03 08:55", "2017-07-04 09:11", "2017-07-04 12:59", "2017-07-06 14:19", "2017-07-07 17:02"]
    assert stats["shifted_to_pm"] == 2
    assert stats["formats"] == {"99/99/9999 99:99:99": 1, "9/9/9999 9:99": 3, "9/9/9999 99:99": 1}


def test_parse_timestamps_refuses_garbage() -> None:
    with pytest.raises(ValueError, match="could not be parsed"):
        parse_timestamps(pd.Series(["4/7/2017 9:11", "yesterday"]))


def test_outside_hours() -> None:
    times = pd.to_datetime(pd.Series(["2017-07-04 07:59", "2017-07-04 08:00", "2017-07-04 17:59", "2017-07-04 18:00"]))
    assert outside_hours(times, (8, 18)).tolist() == [True, False, False, True]


# ----- splits ---------------------------------------------------------------------------------------


def test_temporal_split_per_group_puts_every_group_on_both_sides() -> None:
    # FTP in the morning, SSH in the afternoon: one class, two time windows.
    times = pd.Series(pd.date_range("2017-07-04 09:00", periods=10, freq="min").tolist()
                      + pd.date_range("2017-07-04 14:00", periods=10, freq="min").tolist())
    groups = pd.Series(["FTP"] * 10 + ["SSH"] * 10)
    is_train = temporal_split(times, groups, 0.7)
    for g in ("FTP", "SSH"):
        mask = (groups == g).to_numpy()
        assert is_train[mask].sum() == 7 and (~is_train[mask]).sum() == 3
        assert times[mask & is_train].max() < times[mask & ~is_train].min()
    assert leakage.temporal_order_violations(times, groups, is_train) == []


def test_temporal_split_works_on_unsorted_input_and_is_deterministic() -> None:
    rng = np.random.default_rng(0)
    times = pd.Series(pd.to_datetime("2017-07-04 09:00") + pd.to_timedelta(rng.integers(0, 50, 200), unit="min"))
    groups = pd.Series(rng.choice(["a", "b", "c"], 200))
    first = temporal_split(times, groups, 0.7)
    assert (first == temporal_split(times, groups, 0.7)).all()
    assert leakage.temporal_order_violations(times, groups, first) == []


def test_group_split_keeps_domains_whole_and_is_reproducible() -> None:
    domains = pd.Series([f"d{i % 37}.com" for i in range(500)])
    is_train = group_split(domains, 0.7, seed=42)
    assert leakage.domain_overlap(domains[is_train], domains[~is_train]) == 0
    assert 0.55 < is_train.mean() <= 0.7
    assert (is_train == group_split(domains, 0.7, seed=42)).all()


# ----- leakage checks -------------------------------------------------------------------------------


def test_leakage_checks_detect_problems() -> None:
    assert leakage.cross_split_duplicates(np.array([1, 2, 3], dtype="uint64"), np.array([3, 4], dtype="uint64")) == 1
    assert leakage.identifiers_in_features(["Flow Duration", "Source IP"], ["Source IP"]) == ["Source IP"]
    times = pd.Series(pd.to_datetime(["2017-07-04 10:00", "2017-07-04 09:00"]))
    assert leakage.temporal_order_violations(times, pd.Series(["g", "g"]), np.array([True, False])) == ["g"]
    assert leakage.domain_overlap(pd.Series(["a.com", "b.com"]), pd.Series(["b.com"])) == 1
    assert leakage.check("x", "X", 0, "")["passed"] and not leakage.check("x", "X", 2, "")["passed"]


# ----- URLs -------------------------------------------------------------------------------------------


def test_registered_domain_runs_fully_offline(monkeypatch) -> None:
    """Prove tldextract never touches the network: every socket connection now fails."""
    import tldextract

    from app.services.cleaning import urls

    def no_network(*_args, **_kwargs):
        raise AssertionError("tldextract tried to use the network")

    monkeypatch.setattr(socket.socket, "connect", no_network)
    monkeypatch.setattr(socket, "create_connection", no_network)
    assert urls.OFFLINE_EXTRACTOR.suffix_list_urls == ()
    # A brand-new extractor (nothing cached in memory) built the same way, with sockets blocked.
    fresh = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
    assert fresh("login.paypal.co.uk").top_domain_under_public_suffix == "paypal.co.uk"
    assert urls.registered_domain("https://a.b.example.com.br/x?y=1") == "example.com.br"
    assert urls.registered_domain("http://192.168.1.10/login") == "192.168.1.10"


@pytest.mark.parametrize("url,ok", [("https://example.com/", True), ("http://10.0.0.1/a", True),
                                    ("ftp://example.com/", False), ("http://localhost/", False), (None, False)])
def test_is_valid_url(url, ok) -> None:
    from app.services.cleaning.urls import is_valid_url

    assert is_valid_url(url) is ok


def test_clean_urls_steps() -> None:
    from app.services.cleaning.urls import clean_urls

    df = pd.DataFrame({
        "url": ["HTTPS://Example.com/#top", "https://example.com/", "ftp://x.com/", "http://bad.org/a",
                "http://bad.org/a", "http://evil.co.uk/login", "http://good.org/"],
        "label": ["legitimate", "legitimate", "phishing", "phishing", "legitimate", "Phishing ", "spam"],
    })
    clean, steps = clean_urls(df, PHISHING_URL_RECIPE)
    removed = {s["step"]: s["removed"] for s in steps}
    assert removed == {"normalise": 0, "drop_invalid": 1, "drop_unknown_labels": 1, "deduplicate": 1,
                       "drop_conflicts": 2, "add_domain": 0}
    assert sorted(clean["url"]) == ["http://evil.co.uk/login", "https://example.com/"]
    assert set(clean["_domain"]) == {"evil.co.uk", "example.com"}
