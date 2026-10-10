"""Network Analyzer (Phase 7): rules at their exact limits, HOME_NET host mapping, alert
aggregation (merge / no merge, brute force folded into a scan, re-run extends), severity,
predict_frame == predict_with, evaluation runs create no alerts, strict schema refusal, flow
pagination, CSV export and the demo reset.

The API tests use a small synthetic network model trained by the real Training Studio job
(fixtures from test_registry), so the whole path upload -> job -> results -> alerts is real.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

import numpy as np
import pandas as pd
import pytest

from app.db import SessionLocal
from app.ml import inference
from app.models.scan import Alert
from app.services import network_alerts, network_analyzer, network_rules
from app.services.network_alerts import Episode
from tests.test_registry import _activate, _wait, net_fs, net_models, net_runs  # noqa: F401  (pytest fixtures)
from tests.test_training import NET_CLASSES, NET_FEATURES, _network_frame

HOME = network_rules.parse_home_net(["192.168.10.0/24"])
T0 = pd.Timestamp("2017-07-06 15:00:00")


def _flows(src: str, ports: list[int], times: list[pd.Timestamp] | pd.Timestamp, sport: int = 40000,
           dst: str = "192.168.10.50") -> pd.DataFrame:
    times = times if isinstance(times, list) else [times] * len(ports)
    return pd.DataFrame({"src": src, "sport": sport, "dst": dst, "dport": ports, "time": times})


# ----- rules ----------------------------------------------------------------------------------
def test_port_scan_fires_above_50_distinct_ports_not_at_50() -> None:
    assert network_rules.port_scan_windows(_flows("10.0.0.1", list(range(1, 51)), T0)).empty
    fired = network_rules.port_scan_windows(_flows("10.0.0.1", list(range(1, 52)), T0))
    assert len(fired) == 1 and fired.loc[0, "ports"] == 51 and fired.loc[0, "window"] == T0


def test_port_scan_window_is_one_calendar_minute() -> None:
    inside = [T0] * 26 + [T0 + pd.Timedelta(seconds=59)] * 25  # 10:00:00 and 10:00:59: same minute
    assert len(network_rules.port_scan_windows(_flows("10.0.0.1", list(range(1, 52)), inside))) == 1
    split = [T0 + pd.Timedelta(seconds=59)] * 26 + [T0 + pd.Timedelta(seconds=60)] * 25  # crosses the minute
    assert network_rules.port_scan_windows(_flows("10.0.0.1", list(range(1, 52)), split)).empty


def test_port_scan_ignores_server_reply_flows() -> None:
    """A web server's replies (source port 443 -> client ephemeral ports) are not a scan."""
    replies = _flows("93.184.216.34", list(range(50000, 50200)), T0, sport=443)
    assert network_rules.port_scan_windows(replies).empty
    assert network_rules.flow_hits(replies, network_rules.port_scan_windows(replies),
                                   network_rules.brute_force_windows(replies)).eq("").all()


def test_brute_force_fires_above_20_flows_to_ftp_or_ssh() -> None:
    assert network_rules.brute_force_windows(_flows("172.16.0.1", [22] * 20, T0)).empty
    assert len(network_rules.brute_force_windows(_flows("172.16.0.1", [21] * 11 + [22] * 10, T0))) == 1
    assert network_rules.brute_force_windows(_flows("172.16.0.1", [23] * 40, T0)).empty  # telnet: not counted
    two = pd.concat([_flows("172.16.0.1", [22] * 15, T0), _flows("172.16.0.2", [22] * 15, T0)])
    assert network_rules.brute_force_windows(two).empty  # 15 + 15 from two sources: neither fires


def test_flow_hits_mark_only_the_flows_each_rule_counted() -> None:
    flows = pd.concat([_flows("192.168.10.8", list(range(1, 60)), T0), _flows("192.168.10.8", [21] * 25, T0),
                       _flows("192.168.10.9", [80], T0)], ignore_index=True)
    hits = network_rules.flow_hits(flows, network_rules.port_scan_windows(flows), network_rules.brute_force_windows(flows))
    assert hits[flows["dport"] == 21].eq("port_scan+brute_force").all()
    assert hits[(flows["src"] == "192.168.10.8") & ~flows["dport"].isin([21, 22])].eq("port_scan").all()
    assert hits[flows["dport"] == 22].eq("port_scan+brute_force").all()  # the scan's port-22 flow counts too
    assert hits[flows["src"] == "192.168.10.9"].eq("").all()


# ----- HOME_NET -------------------------------------------------------------------------------
def test_host_is_the_home_net_end_of_the_flow() -> None:
    assert network_rules.host_for("192.168.10.8", "205.174.165.73", HOME) == ("192.168.10.8", "originator")
    assert network_rules.host_for("162.125.4.1", "192.168.10.8", HOME) == ("192.168.10.8", "target")
    assert network_rules.host_for("8.8.8.8", "1.1.1.1", HOME) == ("8.8.8.8", "originator")
    # The CIC firewall/NAT is RFC1918 but NOT in HOME_NET: the attack maps to its victim.
    assert network_rules.host_for("172.16.0.1", "192.168.10.50", HOME) == ("192.168.10.50", "target")
    assert network_rules.host_for("192.168.10.8", "192.168.10.50", HOME) == ("192.168.10.8", "originator")


def test_bad_home_net_gives_a_readable_error() -> None:
    with pytest.raises(ValueError, match="HOME_NET has an invalid network"):
        network_rules.parse_home_net(["192.168.10.0/33"])


# ----- aggregation ----------------------------------------------------------------------------
def _flagged(rows: list[tuple[str, str, int, pd.Timestamp, str, float]]) -> pd.DataFrame:
    frame = pd.DataFrame(rows, columns=["src", "dst", "dport", "time", "pred", "conf"])
    frame["host"], frame["role"] = network_rules.hosts_for(frame["src"], frame["dst"], HOME)
    return frame


def test_merge_gap_exactly_5_minutes_extends_one_second_more_splits() -> None:
    times = pd.Series([T0, T0 + pd.Timedelta(minutes=5), T0 + pd.Timedelta(minutes=10, seconds=1)])
    assert network_alerts.chain_ids(times).tolist() == [0, 0, 1]


def test_ml_flows_merge_by_class_host_and_source_within_the_gap() -> None:
    flows = _flagged([
        ("172.16.0.1", "192.168.10.50", 80, T0, "DoS/DDoS", 0.9),
        ("172.16.0.1", "192.168.10.50", 80, T0 + pd.Timedelta(minutes=4), "DoS/DDoS", 0.7),
        ("172.16.0.1", "192.168.10.50", 443, T0 + pd.Timedelta(minutes=8), "DoS/DDoS", 0.8),  # 4 min later: same alert
        ("172.16.0.1", "192.168.10.50", 80, T0 + pd.Timedelta(minutes=20), "DoS/DDoS", 0.6),  # 12 min gap: new
        ("172.16.0.2", "192.168.10.50", 80, T0, "DoS/DDoS", 0.9),  # other source: new
        ("172.16.0.1", "192.168.10.50", 22, T0, "BruteForce", 0.9),  # other class: new
    ])
    eps = network_alerts.ml_episodes(flows)
    assert len(eps) == 4
    main = next(e for e in eps if e.src_ip == "172.16.0.1" and e.alert_type == "DoS/DDoS" and e.flow_count == 3)
    assert main.host_ip == "192.168.10.50" and main.host_role == "target"
    assert main.port_counts == {80: 2, 443: 1} and main.mean_confidence == pytest.approx(0.8)
    assert main.first == T0 and main.last == T0 + pd.Timedelta(minutes=8)


def _rule_episode(rule: str, src: str, start: pd.Timestamp, minutes: int) -> list[Episode]:
    parts = []
    for m in range(minutes):
        when = start + pd.Timedelta(minutes=m)
        ports = list(range(1, 61)) if rule == network_rules.PORT_SCAN else [21] * 25
        parts.append(_flows(src, ports, when))
    flows = pd.concat(parts, ignore_index=True)
    flows["host"], flows["role"] = network_rules.hosts_for(flows["src"], flows["dst"], HOME)
    windows = (network_rules.port_scan_windows(flows) if rule == network_rules.PORT_SCAN
               else network_rules.brute_force_windows(flows))
    return network_alerts.rule_episodes(rule, flows, windows)


def test_brute_force_during_a_scan_is_folded_in_otherwise_it_is_its_own_alert() -> None:
    scans = _rule_episode(network_rules.PORT_SCAN, "192.168.10.8", T0, 10)
    during = _rule_episode(network_rules.BRUTE_FORCE, "192.168.10.8", T0 + pd.Timedelta(minutes=3), 1)
    later = _rule_episode(network_rules.BRUTE_FORCE, "192.168.10.8", T0 + pd.Timedelta(minutes=40), 1)
    other = _rule_episode(network_rules.BRUTE_FORCE, "172.16.0.1", T0 + pd.Timedelta(minutes=3), 1)
    left = network_alerts.fold_brute_force_into_scans(scans, [*during, *later, *other])
    assert left == [*later, *other]
    folded = scans[0].during_scan
    assert len(folded) == 1 and folded[0]["flows"] == 25 and folded[0]["ports"] == [21]
    assert "repeated connections to port 21 during the scan (brute-force pattern)" in folded[0]["note"]


def test_severity_dos_at_least_high_rules_capped_at_medium_unless_ml_confirms() -> None:
    # 20 flows: not a "small" ML alert (those are capped at medium, see test_correlation.py).
    ml = network_alerts.ml_episodes(_flagged([("8.8.8.8", "192.168.10.50", 80, T0, "DoS/DDoS", 0.55)] * 20))
    assert ml[0].severity == "high"  # band says medium; DoS/DDoS floor is high
    scan = _rule_episode(network_rules.PORT_SCAN, "192.168.10.8", T0, 1)
    assert scan[0].score == pytest.approx(1 - 50 / 60, abs=1e-6)
    big = scan[0]
    big.score = 0.93  # a huge scan: the band alone would be critical
    network_alerts.rule_severity([big], [])
    assert big.severity == "medium" and not big.confirmed_by_ml
    confirm = network_alerts.ml_episodes(_flagged([("192.168.10.8", "192.168.10.50", 135, T0 + pd.Timedelta(minutes=2),
                                                    "PortScan", 0.95)] * 20))
    network_alerts.rule_severity([big], confirm)
    assert big.confirmed_by_ml and big.severity == "critical"


def _results(rows: list[tuple[str, str, int, pd.Timestamp, str]]) -> pd.DataFrame:
    """A minimal per-flow results frame like the analyzer builds (all scored with conf 0.9)."""
    frame = pd.DataFrame(rows, columns=["src", "dst", "dport", "time", "pred"])
    frame["sport"], frame["conf"] = 40000, 0.9
    scans, brute = network_rules.port_scan_windows(frame), network_rules.brute_force_windows(frame)
    frame["rule_hits"] = network_rules.flow_hits(frame, scans, brute)
    frame["flagged"] = (frame["pred"] != "Benign") | frame["rule_hits"].ne("")
    return frame


def _build(rows: list[tuple[str, str, int, pd.Timestamp, str]]) -> tuple[list[Episode], list[Episode]]:
    frame = _results(rows)
    return network_analyzer.build_episodes(frame, network_rules.port_scan_windows(frame),
                                           network_rules.brute_force_windows(frame), HOME, min_flows=5)


def test_ml_episode_needs_5_flows_to_become_an_alert() -> None:
    four = [("203.0.113.4", "192.168.10.50", 80, T0 + pd.Timedelta(seconds=i), "DoS/DDoS") for i in range(4)]
    five = [("203.0.113.5", "192.168.10.50", 80, T0 + pd.Timedelta(seconds=i), "DoS/DDoS") for i in range(5)]
    alerts, below = _build([*four, *five])
    assert [(e.src_ip, e.flow_count) for e in alerts] == [("203.0.113.5", 5)]
    assert [(e.src_ip, e.flow_count) for e in below] == [("203.0.113.4", 4)]


def test_rule_alert_is_not_confirmed_by_a_one_flow_ml_episode() -> None:
    scan = [("192.168.10.8", "192.168.10.50", p, T0, "Benign") for p in range(1000, 1060)]
    one = [("192.168.10.8", "192.168.10.9", 135, T0 + pd.Timedelta(minutes=1), "PortScan")]
    alerts, below = _build([*scan, *one])
    rule = next(e for e in alerts if e.source == "ids-rule")
    assert len(below) == 1 and not rule.confirmed_by_ml and rule.severity != "high"
    five = [("192.168.10.8", "192.168.10.9", 135 + i, T0 + pd.Timedelta(minutes=1), "PortScan") for i in range(5)]
    alerts, _ = _build([*scan, *five])
    assert next(e for e in alerts if e.source == "ids-rule").confirmed_by_ml


def _alerts_now() -> int:
    with SessionLocal() as session:
        return session.query(Alert).count()


def test_saving_twice_extends_the_alert_and_records_both_analysis_ids(client) -> None:
    def episode() -> Episode:
        return network_alerts.ml_episodes(_flagged([
            ("203.0.113.9", "192.168.10.77", 80, T0, "DoS/DDoS", 0.9),
            ("203.0.113.9", "192.168.10.77", 80, T0 + pd.Timedelta(minutes=1), "DoS/DDoS", 0.7)]))[0]

    with SessionLocal() as session:
        first = network_alerts.save(session, [episode()], analysis_id=101, model_id=None)
        again = network_alerts.save(session, [episode()], analysis_id=102, model_id=None)
        assert len(first["created"]) == 1 and again == {"created": [], "extended": first["created"]}
        alert = session.get(Alert, first["created"][0])
        assert alert.source == "ids-ml" and alert.host_ip == "192.168.10.77" and alert.src_ip == "203.0.113.9"
        assert alert.evidence["analysis_ids"] == [101, 102] and alert.evidence["flow_count"] == 4
        assert alert.evidence["host_role"] == "target" and alert.hit_count == 2
        assert alert.evidence["mean_confidence"] == pytest.approx(0.8)
        later = network_alerts.ml_episodes(_flagged([("203.0.113.9", "192.168.10.77", 80, T0 + pd.Timedelta(minutes=30),
                                                      "DoS/DDoS", 0.9)]))
        assert len(network_alerts.save(session, later, analysis_id=103, model_id=None)["created"]) == 1


# ----- predict_frame --------------------------------------------------------------------------
def test_predict_frame_matches_predict_with_on_200_rows_including_infinity(client, net_models) -> None:
    assert _activate(client, net_models["random_forest"]["id"]).status_code == 200
    model = inference.get_active("network_supervised")
    frame = _network_frame({"Benign": 80, "DoS/DDoS": 50, "BruteForce": 40, "PortScan": 30}, seed=77)[NET_FEATURES]
    frame = frame.sample(200, random_state=1).reset_index(drop=True)
    frame.iloc[[3, 50, 199], 2] = np.inf
    frame.iloc[7, 0] = np.nan
    fast = inference.predict_frame(model, frame)
    slow = inference.predict_with(model, NET_FEATURES, frame.astype(object).where(frame.notna(), None).values.tolist())
    assert fast.not_scored.sum() == slow["skipped"] == 4
    for i, r in enumerate(slow["results"]):
        assert fast.labels[i] == r["label"]
        if r["score"] is None:
            assert np.isnan(fast.scores[i]) and fast.label_index[i] == -1
        else:
            assert abs(fast.scores[i] - r["score"]) < 1e-9
    with pytest.raises(inference.SchemaMismatch, match="different order"):
        inference.predict_frame(model, frame[[NET_FEATURES[1], NET_FEATURES[0], *NET_FEATURES[2:]]])


# ----- the analysis through the API -----------------------------------------------------------
def _csv(flows: pd.DataFrame, drop: list[str] | None = None) -> bytes:
    return flows.drop(columns=drop or []).to_csv(index=False).encode("utf-8")


def _flow_file(seed: int = 9) -> pd.DataFrame:
    """Labelled flows of every class from external attackers to our servers, an Infinity row, and
    192.168.10.8 scanning 60 ports in one minute (flows the model calls Benign)."""
    base = _network_frame({"Benign": 60, "DoS/DDoS": 30, "BruteForce": 20, "PortScan": 10}, seed=seed)
    n = len(base)
    flows = pd.DataFrame({
        "Source IP": np.where(base["label"] == "Benign", "192.168.10.20", "172.16.0.1"),
        "Source Port": 40000 + np.arange(n), "Destination IP": "192.168.10.50",
        "Destination Port": np.where(base["label"] == "BruteForce", 22, 80), "Protocol": 6,
        "Timestamp": (T0 + pd.to_timedelta(np.arange(n), unit="s")).strftime("%Y-%m-%d %H:%M:%S"),
    })
    flows[NET_FEATURES] = base[NET_FEATURES].to_numpy()
    flows["label"] = base["label"]
    flows.loc[5, "Flow Bytes/s"] = np.inf
    scan = flows.iloc[:60].copy()
    scan["Source IP"], scan["Destination Port"], scan["label"] = "192.168.10.8", np.arange(1, 61), "Benign"
    scan["Timestamp"] = (T0 + pd.Timedelta(minutes=30)).strftime("%Y-%m-%d %H:%M:%S")
    scan[NET_FEATURES] = base[base["label"] == "Benign"][NET_FEATURES].to_numpy()[:60]
    return pd.concat([flows, scan], ignore_index=True)


def _upload(client, name: str, data: bytes) -> str:
    init = client.post("/api/uploads/init", json={"filename": name, "size_bytes": len(data)}).json()
    assert client.put(f"/api/uploads/{init['upload_id']}/chunk?index=0", content=data,
                      headers={"Content-Type": "application/octet-stream"}).status_code == 200
    return init["upload_id"]


def _analyse(client, data: bytes, **body: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    upload_id = _upload(client, "flows.csv", data)
    started = client.post("/api/network/analyses", json={"source": "upload", "upload_id": upload_id, **body})
    assert started.status_code == 202, started.text
    job = _wait(client, started.json()["job_id"])
    return job, client.get(f"/api/network/analyses/{started.json()['analysis_id']}").json()


def test_evaluation_run_creates_no_alerts_and_reports_metrics(client, net_models) -> None:
    assert _activate(client, net_models["random_forest"]["id"]).status_code == 200
    before = _alerts_now()
    job, analysis = _analyse(client, _csv(_flow_file()), create_alerts=False)
    assert job["status"] == "succeeded", job
    assert _alerts_now() == before
    assert analysis["status"] == "done" and analysis["rows_total"] == 180 and analysis["rows_not_scored"] == 1
    metrics = analysis["metrics"]
    assert metrics["evaluated_rows"] == 179 and 0 <= metrics["macro_f1"] <= 1
    assert [c["class"] for c in metrics["per_class"]] == NET_CLASSES and len(metrics["confusion"]["counts"]) == 4
    assert analysis["summary"]["alerts"]["enabled"] is False
    assert analysis["summary"]["alerts"]["episodes"]["by_type"].get("ids-rule:port_scan") == 1  # would have made it
    scan = analysis["rule_summary"]["port_scan"]
    assert scan["source_count"] == 1 and scan["sources"][0]["src"] == "192.168.10.8" and scan["sources"][0]["peak"] == 60


def test_with_alerts_on_the_scan_becomes_one_rule_alert_with_its_analysis_id(client, net_models) -> None:
    assert _activate(client, net_models["random_forest"]["id"]).status_code == 200
    job, analysis = _analyse(client, _csv(_flow_file(seed=10)), create_alerts=True)
    assert job["status"] == "succeeded", job
    created = analysis["summary"]["alerts"]["created"]
    assert created and job["result"]["alerts_created"] == len(created)
    alerts = [a for a in client.get("/api/alerts?size=500").json()["items"] if a["id"] in created]
    rule = [a for a in alerts if a["source"] == "ids-rule"]
    assert len(rule) == 1 and rule[0]["alert_type"] == "port_scan" and rule[0]["host_ip"] == "192.168.10.8"
    assert rule[0]["evidence"]["host_role"] == "originator" and rule[0]["evidence"]["analysis_ids"] == [analysis["id"]]
    for a in alerts:
        if a["source"] == "ids-ml":  # attacks from the CIC NAT 172.16.0.1 map to the victim as "target"
            assert a["host_ip"] == "192.168.10.50" and a["evidence"]["host_role"] == "target"
            assert a["src_ip"] in ("172.16.0.1", "192.168.10.20")


def test_an_upload_with_columns_in_any_order_gives_the_same_results(client, net_models) -> None:
    """Uploads accept any column order (and extra columns); the analyzer selects the model's
    features BY NAME in the stored order, so only the internal call into predict_frame is strict."""
    assert _activate(client, net_models["random_forest"]["id"]).status_code == 200
    flows = _flow_file(seed=13)
    flows["Comment"] = "extra column"
    shuffled = flows[list(reversed(flows.columns))]
    _, normal = _analyse(client, _csv(flows), create_alerts=False)
    job, reordered = _analyse(client, _csv(shuffled), create_alerts=False)
    assert job["status"] == "succeeded", job
    assert reordered["summary"]["class_counts"] == normal["summary"]["class_counts"]
    assert reordered["metrics"]["macro_f1"] == normal["metrics"]["macro_f1"]
    a = client.get(f"/api/network/analyses/{normal['id']}/flows", params={"flagged_only": False, "size": 500}).json()
    b = client.get(f"/api/network/analyses/{reordered['id']}/flows", params={"flagged_only": False, "size": 500}).json()
    assert [(r["pred"], r["conf"]) for r in a["rows"]] == [(r["pred"], r["conf"]) for r in b["rows"]]


def test_a_file_missing_a_model_feature_is_refused_with_the_column_name(client, net_models) -> None:
    assert _activate(client, net_models["random_forest"]["id"]).status_code == 200
    job, analysis = _analyse(client, _csv(_flow_file(), drop=["Init_Win_bytes_forward", "Source Port"]))
    assert job["status"] == "failed" and analysis["status"] == "failed"
    assert "missing 1 of the model's 5 feature columns: Init_Win_bytes_forward" in analysis["error"]
    assert "Source Port" in analysis["error"]


def test_flow_table_is_paginated_on_the_server_and_exports_flagged_only(client, net_models) -> None:
    assert _activate(client, net_models["random_forest"]["id"]).status_code == 200
    _, analysis = _analyse(client, _csv(_flow_file(seed=11)), create_alerts=False)
    url = f"/api/network/analyses/{analysis['id']}/flows"
    flagged = client.get(url, params={"size": 7}).json()
    assert flagged["total"] == analysis["rows_flagged"] and len(flagged["rows"]) == 7
    assert all(r["flagged"] for r in flagged["rows"])
    everything = client.get(url, params={"flagged_only": False, "page": 2, "size": 100}).json()
    assert everything["total"] == 180 and len(everything["rows"]) == 80
    row = next(r for r in client.get(url, params={"flagged_only": False, "size": 10}).json()["rows"] if r["row"] == 5)
    assert row["pred"] is None and row["conf"] is None  # the Infinity row: not scored
    rules = client.get(url, params={"rule": True, "size": 500}).json()
    assert rules["total"] == 60 and all(r["rule_hits"] == "port_scan" for r in rules["rows"])
    csv = client.get(f"/api/network/analyses/{analysis['id']}/export.csv")
    assert csv.status_code == 200 and csv.text.count("\n") == analysis["rows_flagged"] + 1


def test_labels_from_a_cic_csv_use_the_phase2_label_map() -> None:
    chunk = pd.DataFrame({"Label": ["BENIGN", "DoS Hulk", "SSH-Patator", "Infiltration", "Web Attack – XSS"]})
    target, original = network_analyzer.labels_of(chunk, NET_CLASSES)
    assert target.tolist()[:3] == ["Benign", "DoS/DDoS", "BruteForce"] and target.isna().tolist()[3:] == [True, True]
    assert original.tolist()[3] == "Infiltration"


def test_cic_text_and_iso_timestamps_both_parse() -> None:
    iso = network_analyzer.parse_times(pd.DataFrame({"Timestamp": ["2017-07-06 15:07:00"]}))
    cic = network_analyzer.parse_times(pd.DataFrame({"Timestamp": ["6/7/2017 3:07"]}))  # 12 h clock, no PM
    assert iso[0] == cic[0] == datetime(2017, 7, 6, 15, 7)


def test_scenario_and_test_split_need_their_files_and_reset_deletes_analyses(client, net_models, monkeypatch) -> None:
    assert _activate(client, net_models["random_forest"]["id"]).status_code == 200
    missing = client.post("/api/network/analyses", json={"source": "scenario"})
    assert missing.status_code == 400 and "Export demo scenario" in missing.json()["detail"]
    # The synthetic feature set's test split has features but no flow identifiers: refused by the job.
    test_split = client.post("/api/network/analyses", json={"source": "test_split"})
    assert test_split.status_code == 202
    job = _wait(client, test_split.json()["job_id"])
    assert job["status"] == "failed" and "missing flow identifier column(s): Source IP" in job["error"]
    _, analysis = _analyse(client, _csv(_flow_file(seed=12)), create_alerts=True)
    folder = network_analyzer.analysis_dir(analysis["id"])
    assert folder.exists()
    out = client.post("/api/scan/reset", json={"confirm": "DELETE"}).json()
    assert out["analyses_deleted"] >= 1 and out["alerts_deleted"] >= 1
    assert client.get("/api/network/analyses").json() == [] and not folder.exists()
    assert client.get(f"/api/network/analyses/{analysis['id']}").status_code == 404


# ----- slow port scan (sat-polish) ------------------------------------------------------------
SCANNER = "192.168.10.8"


def _spread(ports: int, minutes: float, start: pd.Timestamp = T0) -> list[tuple[str, str, int, pd.Timestamp, str]]:
    """`ports` distinct ports from SCANNER, evenly over `minutes` (all judged Benign by the model)."""
    step = pd.Timedelta(minutes=minutes) / ports
    return [(SCANNER, "192.168.10.50", 1000 + i, start + i * step, "Benign") for i in range(ports)]


def _build_with_slow(rows) -> tuple[list[Episode], pd.DataFrame, pd.DataFrame]:
    frame = pd.DataFrame(rows, columns=["src", "dst", "dport", "time", "pred"])
    frame["sport"], frame["conf"] = 40000, 0.9
    scans, brute, slow = network_analyzer.run_rules(frame)
    frame["flagged"] = (frame["pred"] != "Benign") | frame["rule_hits"].ne("")
    episodes, _ = network_analyzer.build_episodes(frame, scans, brute, HOME, 5, slow)
    return episodes, scans, slow


def test_slow_scan_60_ports_in_10_minutes_is_not_a_scan() -> None:
    episodes, scans, slow = _build_with_slow(_spread(60, 10))
    assert scans.empty and slow.empty and episodes == []


def test_slow_scan_120_ports_over_8_minutes_is_one_port_scan_alert() -> None:
    rows = _spread(120, 8)
    per_minute = pd.Series([r[3].floor("60s") for r in rows]).value_counts()
    assert per_minute.max() < 50  # the one-minute rule cannot see it
    episodes, scans, slow = _build_with_slow(rows)
    assert scans.empty and not slow.empty
    [ep] = episodes
    assert (ep.source, ep.alert_type, ep.src_ip, ep.host_role) == ("ids-rule", "port_scan", SCANNER, "originator")
    assert ep.rule["name"] == "slow_scan" and ep.rule["variant"] == "slow scan (10-min window)"
    assert ep.rule["peak"] == 120 and ep.severity in ("low", "medium")
    title, _ = network_alerts.describe(ep)
    assert title.startswith("Slow port scan from 192.168.10.8: 120 ports in 10 minutes")


def test_fast_scan_is_unchanged_and_not_reported_twice_by_the_slow_rule() -> None:
    fast = _spread(736, 0.9)  # the scenario's peak minute
    tail = _spread(45, 5, start=T0 + pd.Timedelta(minutes=2))  # quiet tail of the same scan
    episodes, scans, slow = _build_with_slow([*fast, *tail])
    assert len(scans) == 1 and slow.empty  # the slow rule never counts the fast scan's flows
    [ep] = episodes
    assert ep.rule["name"] == "port_scan" and ep.rule["peak"] == 736
