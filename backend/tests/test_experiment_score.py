"""Scoring of the comparison experiment (scripts/experiment.py): fake runs, known answers."""

from __future__ import annotations

import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location("experiment", Path(__file__).resolve().parents[1] / "scripts" / "experiment.py")
experiment = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(experiment)  # type: ignore[union-attr]

ATTACK = "2026-12-08T11:00:00+00:00"


def alert(source: str, alert_type: str, created: str, role: str | None = None, status: str = "new") -> dict:
    return {"source": source, "alert_type": alert_type, "created_at": created, "status": status,
            "evidence": {"host_role": role} if role else {}}


def run(scenario: str, alerts: list, incidents: list, attack: str = ATTACK) -> dict:
    return {"run": {"run": "Rx", "scenario": scenario, "attack_utc": attack}, "alerts": alerts, "incidents": incidents}


CLICK = alert("phishing", "phishing_url", "2026-12-08T10:55:00Z")
SCAN = alert("ids-rule", "port_scan", "2026-12-08T11:00:40Z", role="originator")
INCIDENT = {"created_at": "2026-12-08T11:00:45Z"}


def test_s1_found_by_all_three_with_times_from_the_attack() -> None:
    v = experiment.judge(run("S1", [CLICK, SCAN], [INCIDENT])["run"], [CLICK, SCAN], [INCIDENT])
    assert v["phishing-only"] == (True, -300.0)  # warned 5 min BEFORE the attack
    assert v["network-only"] == (True, 40.0)
    assert v["correlation"] == (True, 45.0)


def test_blocked_attempts_false_positives_and_target_alerts_do_not_count() -> None:
    blocked = alert("phishing", "blocked_site", "2026-12-08T10:55:00Z")
    fp = alert("phishing", "phishing_url", "2026-12-08T10:55:00Z", status="false_positive")
    attacked = alert("ids-rule", "syn_flood", "2026-12-08T11:00:40Z", role="target")
    v = experiment.judge(run("S3", [], [])["run"], [blocked, fp, attacked], [])
    assert v == {"phishing-only": (False, None), "network-only": (False, None), "correlation": (False, None)}


def test_score_counts_detections_and_false_alarms() -> None:
    runs = [
        run("S1", [CLICK, SCAN], [INCIDENT]),          # TP for all three
        run("S2", [CLICK], [], attack=""),              # phishing-only false alarm
        run("S3", [SCAN], []),                          # network-only false alarm
        run("S4", [], [], attack=""),                   # nothing
    ]
    s = experiment.score(runs)
    assert (s["correlation"]["TP"], s["correlation"]["FP"], s["correlation"]["TN"]) == (1, 0, 3)
    assert s["phishing-only"]["false_alarm_rate"] == 1 / 3
    assert s["network-only"]["false_alarm_rate"] == 1 / 3
    assert s["correlation"]["detection_rate"] == 1.0 and s["correlation"]["median_ttd_s"] == 45.0
