"""Cleaning Studio end to end: register a small CIC-like folder, run the preset, read the report.

The fake folder copies the real quirks: CIC header, cp1252 en dash in a web-attack label,
12-hour times without AM/PM, empty rows, Infinity, duplicates, a conflicting duplicate, and an
Infiltration victim that scans many ports.
"""

from pathlib import Path

import pandas as pd
import pytest

from tests.helpers import CIC_COLUMNS, CIC_HEADER

VICTIM, ATTACKER = "192.168.10.8", "205.174.165.73"


class FakeFlows:
    """Builds CIC rows; `uid` sets the feature values, so equal uid = duplicate features."""

    def __init__(self) -> None:
        self.lines: list[str] = []
        self.count = 0

    def add(self, uid: int, label: str, ts: str, *, src: str = "192.168.10.5", dst: str = "192.168.10.50",
            dport: int = 80, flow_bytes: str | None = None) -> None:
        self.count += 1
        values = []
        for col in CIC_COLUMNS:
            name = col.strip()
            value = {
                "Flow ID": f"{src}-{dst}-{40000 + self.count}-{dport}-6",
                "Source IP": src, "Destination IP": dst, "Source Port": str(40000 + self.count),
                "Destination Port": str(dport), "Timestamp": ts, "Label": label, "Protocol": "6",
                "Flow Duration": str(1000 + uid), "Total Fwd Packets": str(uid % 5 + 1),
                "Flow Bytes/s": flow_bytes or f"{uid}.5",
            }.get(name, "0")
            values.append(value)
        self.lines.append(",".join(values))

    def empty(self) -> None:
        self.lines.append("," * (len(CIC_COLUMNS) - 1))

    def write(self, path: Path) -> None:
        crlf = "\r\n"
        path.write_bytes((crlf.join([CIC_HEADER, *self.lines]) + crlf).encode("cp1252"))


@pytest.fixture
def cic_folder(settings) -> Path:
    folder = settings.data_dir.parent / "originals" / "cic_clean"
    folder.mkdir(parents=True, exist_ok=True)

    tue = FakeFlows()
    for i in range(20):  # benign all day: morning 9:00-9:19 and afternoon "1:00" = 13:00
        tue.add(100 + i, "BENIGN", f"4/7/2017 9:{i:02d}")
        tue.add(200 + i, "BENIGN", f"4/7/2017 1:{i:02d}")
    for i in range(20):
        tue.add(300 + i, "FTP-Patator", f"4/7/2017 9:{20 + i:02d}", dport=21)
        tue.add(400 + i, "SSH-Patator", f"4/7/2017 2:{i:02d}", dport=22)  # 14:00-14:19
    for i in range(3):
        tue.add(500 + i, "Web Attack – Brute Force", "4/7/2017 10:00")
        tue.add(300 + i, "FTP-Patator", "4/7/2017 10:30", dport=21)  # duplicates of FTP rows
    tue.add(600, "BENIGN", "4/7/2017 11:00", flow_bytes="Infinity")
    tue.add(601, "BENIGN", "4/7/2017 11:01", flow_bytes="-Infinity")
    tue.add(400, "BENIGN", "4/7/2017 3:00")  # same features as an SSH row -> conflicting duplicate
    tue.empty()
    tue.empty()
    tue.write(folder / "Tuesday-WorkingHours.pcap_ISCX.csv")

    thu = FakeFlows()
    for i in range(20):
        thu.add(700 + i, "BENIGN", f"6/7/2017 1:{i:02d}")
    for i, ts in enumerate(["2:19", "2:30", "3:04", "3:45"]):
        thu.add(800 + i, "Infiltration", f"6/7/2017 {ts}", src=VICTIM, dst=ATTACKER, dport=444,
                flow_bytes="Infinity" if i == 0 else None)  # an Infinity row must still be kept
    for i in range(30):  # the infected host scans the LAN: 30 ports in one minute (14:50)
        thu.add(900 + i, "BENIGN", "6/7/2017 2:50", src=VICTIM, dst=f"192.168.10.{i % 3 + 1}", dport=1000 + i)
    thu.add(950, "BENIGN", "6/7/2017 4:30", src=VICTIM, dport=443)  # 16:30, outside the 14-16 window
    thu.write(folder / "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv")
    return folder


def _run_clean(client, run_started, dataset_id: int, recipe_id: str = "cic-ids2017-generated") -> dict:
    started = client.post("/api/cleaning/run", json={"dataset_id": dataset_id, "recipe_id": recipe_id})
    assert started.status_code == 201, started.text
    job, ds = run_started(started.json(), timeout=60)
    assert job["status"] == "succeeded", job
    assert ds["status"] == "ready"
    return job


def test_cic_recipe_end_to_end(client, run_started, cic_folder, settings, monkeypatch) -> None:
    monkeypatch.setattr(settings, "ingest_chunk_rows", 10)  # many chunks, like the real 3 M rows
    started = client.post("/api/datasets/register-path", json={"path": str(cic_folder), "name": "cic-clean"})
    _, ds = run_started(started.json())
    assert ds["status"] == "ready" and ds["preset"] == "cic-ids2017-generated"
    raw_rows = ds["rows"]
    assert raw_rows == 146  # 91 Tuesday (incl. 2 empty) + 55 Thursday

    recipes = client.get("/api/cleaning/recipes", params={"dataset_id": ds["id"]}).json()
    assert recipes[0]["id"] == "cic-ids2017-generated" and recipes[0]["recommended"]

    job = _run_clean(client, run_started, ds["id"])
    detail = client.get(f"/api/datasets/{ds['id']}").json()
    version = detail["versions"][0]
    assert version["tag"] == "v1-clean" and version["split_strategy"] == "temporal_per_label_file"
    assert detail["rows"] == raw_rows  # the dataset still describes its raw data
    report = version["report"]

    steps = {s["step"]: s for s in report["steps"]}
    assert steps["drop_empty_rows"]["removed"] == 2
    assert steps["set_aside_holdout"]["removed"] == 4
    assert steps["drop_non_finite"]["removed"] == 2  # the Infiltration Infinity row is NOT here
    assert steps["map_labels"]["removed"] == 3
    assert steps["map_labels"]["details"]["excluded_by_label"] == {"Web Attack - Brute Force": 3}
    assert steps["drop_conflicts"]["removed"] == 2
    assert steps["deduplicate"]["removed"] == 3
    assert all(s["holdout_rows"] == 4 for s in report["steps"])  # hold-out count after every step
    assert report["steps"][-1]["rows_after"] == report["row_counts"]["train"] + report["row_counts"]["test"]

    # Timestamps: afternoon rule applied, files reported with their formats.
    files = {f["file"]: f for f in report["timestamps"]["files"]}
    tue = files["Tuesday-WorkingHours.pcap_ISCX.csv"]
    assert sum(f["rows"] for f in files.values()) == raw_rows - 2  # every non-empty row parsed once
    assert all(sum(f["formats"].values()) == f["rows"] for f in files.values())  # summed over chunks
    assert tue["first"].startswith("2017-07-04T09:00") and tue["last"].startswith("2017-07-04T15:00")

    # Split: both brute-force types on both sides, test later than train, no leakage.
    labels = {r["label"]: r for r in report["split"]["by_label"]}
    assert labels["FTP-Patator"]["train"] == 14 and labels["FTP-Patator"]["test"] == 6
    assert labels["SSH-Patator"]["train"] > 0 and labels["SSH-Patator"]["test"] > 0
    classes = {r["class"]: r for r in report["split"]["by_class"]}
    assert set(classes) == {"Benign", "DoS/DDoS", "BruteForce", "PortScan"}
    assert classes["PortScan"]["test"] == 0 and classes["PortScan"]["few_test_rows"]
    assert all(c["passed"] for c in report["leakage"]), report["leakage"]
    assert report["columns"]["identifier_columns"] == [
        "Flow ID", "Source IP", "Source Port", "Destination IP", "Destination Port", "Timestamp"]
    assert "Fwd Header Length.1" not in version["columns"]
    assert "Destination Port" not in report["columns"]["feature_columns"]

    # Hold-out file: all 4 Infiltration rows, identifiers kept for Phase 8.
    from app.db import SessionLocal
    from app.models.dataset import DatasetVersion

    with SessionLocal() as session:
        paths = session.get(DatasetVersion, version["id"]).paths
    holdout = pd.read_parquet(paths["holdout"])
    assert len(holdout) == 4 and set(holdout["Source IP"]) == {VICTIM}
    train = pd.read_parquet(paths["train"])
    assert {"Source IP", "Timestamp", "_time", "_orig_label", "label"} <= set(train.columns)
    assert set(train["label"]) <= {"Benign", "BruteForce", "DoS/DDoS", "PortScan"}

    # Correlation scenario check.
    scenario = report["scenario"]
    assert scenario["rows"] == 4 and scenario["non_finite_rows"] == 1
    assert scenario["time_first"].startswith("2017-07-06T14:19") and scenario["time_last"].startswith("2017-07-06T15:45")
    victim = scenario["victims"][0]
    assert victim["ip"] == VICTIM
    assert victim["flows_originated"] == 34  # 30 scan + 4 Infiltration; the 16:30 flow is outside
    assert victim["distinct_destination_ports"] == 31 and victim["distinct_destination_ips"] == 4
    assert victim["label_breakdown"] == {"BENIGN": 30, "PortScan": 0, "Infiltration": 4, "other": 0}
    assert victim["max_distinct_ports_in_one_minute"] == 30

    # Same recipe, same seed -> identical numbers (and a new version tag).
    _run_clean(client, run_started, ds["id"])
    again = client.get(f"/api/datasets/{ds['id']}").json()["versions"][0]
    assert again["tag"] == "v2-clean"
    assert again["row_counts"] == version["row_counts"]
    assert again["report"]["split"]["by_label"] == report["split"]["by_label"]

    # Preview and profile still read the raw data.
    assert client.get(f"/api/datasets/{ds['id']}/preview").status_code == 200


def test_url_recipe_has_no_domain_overlap(client, run_started, settings) -> None:
    rows = [{"url": f"https://sub{i}.site{i % 40}.com/login{i}", "label": "phishing" if i % 2 else "legitimate",
             "source": "test", "collected_at": "2026-10-04"} for i in range(400)]
    path = settings.data_dir.parent / "originals" / "urls.csv"
    path.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(rows).to_csv(path, index=False)
    _, ds = run_started(client.post("/api/datasets/register-path", json={"path": str(path)}).json())
    assert ds["type"] == "phishing_url"
    _run_clean(client, run_started, ds["id"], "phishing-url")
    report = client.get(f"/api/datasets/{ds['id']}").json()["versions"][0]["report"]
    checks = {c["id"]: c for c in report["leakage"]}
    assert checks["domain_overlap"]["passed"] and checks["domain_overlap"]["value"] == 0
    assert report["row_counts"]["train"] + report["row_counts"]["test"] == 400


def test_cleaning_refuses_wrong_recipe(client, run_started, settings) -> None:
    path = settings.data_dir.parent / "originals" / "urls2.csv"
    pd.DataFrame([{"url": "https://a.com/", "label": "phishing", "source": "t", "collected_at": "x"}]).to_csv(path, index=False)
    _, ds = run_started(client.post("/api/datasets/register-path", json={"path": str(path)}).json())
    bad = client.post("/api/cleaning/run", json={"dataset_id": ds["id"], "recipe_id": "cic-ids2017-generated"})
    assert bad.status_code == 400 and "phishing_url" in bad.json()["detail"]
    assert client.post("/api/cleaning/run", json={"dataset_id": ds["id"], "recipe_id": "nope"}).status_code == 400
