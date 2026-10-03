"""Dataset Hub API: register path (file + folder), chunked ingest, profile, preview, edit, delete."""

import threading
from pathlib import Path

import pyarrow.parquet as pq
import pytest

from app.db import SessionLocal
from app.jobs.datasets import dataset_dir, ingest_dataset, mark_stale_datasets
from app.jobs.runner import JobCancelled, JobContext
from app.models.dataset import Dataset
from tests.helpers import CIC_COLUMNS, write_cic_csv

LABELS = ["BENIGN", "BENIGN", "BENIGN", "FTP-Patator", "SSH-Patator", "BENIGN", "FTP-Patator"]


@pytest.fixture
def originals(settings) -> Path:
    """Files *outside* backend/data, like the student's real CIC folder."""
    folder = settings.data_dir.parent / "originals"
    folder.mkdir(exist_ok=True)
    return folder


def _register(client, path: Path, name: str | None = None) -> dict:
    response = client.post("/api/datasets/register-path", json={"path": str(path), "name": name})
    assert response.status_code == 201, response.text
    return response.json()


def test_register_real_cic_file_chunked(client, run_started, settings, monkeypatch, originals) -> None:
    monkeypatch.setattr(settings, "ingest_chunk_rows", 2)  # 7 rows -> 4 chunks, merged into one file
    csv_path = write_cic_csv(originals / "Tuesday-WorkingHours.pcap_ISCX.csv", LABELS)
    before = (csv_path.stat().st_size, csv_path.stat().st_mtime)

    job, ds = run_started(_register(client, csv_path, "CIC Tuesday"))
    assert job["status"] == "succeeded", job
    assert ds["status"] == "ready" and ds["confirmed"] is False
    assert (ds["type"], ds["preset"], ds["label_column"]) == ("network_flow", "cic-ids2017-generated", "Label")
    assert ds["rows"] == 7 and ds["version_count"] == 1
    assert ds["versions"][0]["tag"] == "v0-raw"
    assert ds["provenance"]["original_path"] == str(csv_path.resolve())

    # The original file was only read: same size, same modification time, still there.
    assert (csv_path.stat().st_size, csv_path.stat().st_mtime) == before

    raw_path = dataset_dir(ds["id"]) / "v0-raw.parquet"
    schema = pq.read_schema(raw_path)
    table = pq.read_table(raw_path).to_pandas()
    for col in ("Flow ID", "Source IP", "Destination IP", "Timestamp", "_source_file", "Fwd Header Length.1"):
        assert col in schema.names, col
    assert " Label" not in schema.names  # leading spaces stripped
    assert str(schema.field("Flow Bytes/s").type) == "float"  # downcast to float32
    assert str(schema.field("Timestamp").type) == "string"  # kept as original text
    assert table["Timestamp"].iloc[0] == "4/7/2017 8:54"
    assert set(table["_source_file"]) == {"Tuesday-WorkingHours.pcap_ISCX.csv"}

    profile = client.get(f"/api/datasets/{ds['id']}/profile").json()
    assert profile["rows"] == 7 and profile["columns"] == 86
    flow_bytes = next(c for c in profile["column_stats"] if c["name"] == "Flow Bytes/s")
    assert flow_bytes["infinite"] == 1 and flow_bytes["missing"] == 1
    assert profile["total_infinite"] >= 1
    assert profile["labels"]["counts"] == {"BENIGN": 4, "FTP-Patator": 2, "SSH-Patator": 1}
    assert profile["labels"]["imbalance_ratio"] == 4.0
    assert len(profile["head"]["rows"]) == 7
    assert "Infinity" in profile["head"]["rows"][1]  # JSON-safe, not a crash
    assert profile["parquet_bytes"] > 0
    assert 0.0 <= profile["duplicate_rate"] <= profile["duplicate_rate_features"] <= 1.0


def test_windows_1252_file_is_read_with_a_warning(client, run_started, originals) -> None:
    # The real Thursday CIC file has a cp1252 en dash inside 'Web Attack – Brute Force'.
    csv_path = write_cic_csv(originals / "thursday.csv", ["BENIGN", "Web Attack – Brute Force"], encoding="cp1252")
    job, ds = run_started(_register(client, csv_path))
    assert job["status"] == "succeeded", job
    assert any("cp1252" in w for w in ds["versions"][0]["report"]["warnings"])
    profile = client.get(f"/api/datasets/{ds['id']}/profile").json()
    assert "Web Attack – Brute Force" in profile["labels"]["counts"]


def test_register_folder_reads_every_file_without_copying(client, run_started, settings, originals) -> None:
    folder = originals / "TrafficLabelling"
    write_cic_csv(folder / "Monday.csv", ["BENIGN"] * 3)
    write_cic_csv(folder / "Tuesday.csv", ["BENIGN", "SSH-Patator"])
    job, ds = run_started(_register(client, folder, "CIC folder"))
    assert job["status"] == "succeeded", job
    assert ds["rows"] == 5 and ds["provenance"]["is_folder"] is True
    table = pq.read_table(dataset_dir(ds["id"]) / "v0-raw.parquet", columns=["_source_file"]).to_pandas()
    assert table["_source_file"].value_counts().to_dict() == {"Monday.csv": 3, "Tuesday.csv": 2}
    # No CSV copies anywhere in our data folder: only the parquet.
    assert not list(settings.data_dir.rglob("Monday.csv"))
    assert (folder / "Monday.csv").exists()


def test_folder_with_different_columns_is_refused(client, run_started, originals) -> None:
    folder = originals / "mixed"
    write_cic_csv(folder / "a.csv", ["BENIGN"])
    (folder / "b.csv").write_text("url,label\nhttp://x.example/,phishing\n", encoding="utf-8")
    job, ds = run_started(_register(client, folder))
    assert job["status"] == "failed"
    assert ds["status"] == "failed" and "different columns" in ds["error"]
    assert not dataset_dir(ds["id"]).exists()  # partial files removed


def test_register_path_is_validated_before_any_job(client, originals) -> None:
    missing = client.post("/api/datasets/register-path", json={"path": str(originals / "nope.csv")})
    assert missing.status_code == 400 and "not found" in missing.json()["detail"]
    bad = originals / "notes.txt"
    bad.write_text("hello")
    wrong_type = client.post("/api/datasets/register-path", json={"path": str(bad)})
    assert wrong_type.status_code == 400


def test_preview_patch_reprofile_and_delete(client, run_started, wait_for_job, originals) -> None:
    csv_path = write_cic_csv(originals / "edit.csv", LABELS)
    _, ds = run_started(_register(client, csv_path))
    did = ds["id"]

    page = client.get(f"/api/datasets/{did}/preview", params={"offset": 5, "limit": 10}).json()
    assert page["total_rows"] == 7 and page["offset"] == 5 and len(page["rows"]) == 2
    assert page["columns"][0] == "Flow ID"

    assert client.patch(f"/api/datasets/{did}", json={"label_column": "nope"}).status_code == 400
    assert client.patch(f"/api/datasets/{did}", json={"id": 99}).status_code == 422  # not editable
    assert client.patch(f"/api/datasets/{did}", json={"preset": "made-up"}).status_code == 400
    assert client.patch(f"/api/datasets/{did}", json={"type": "unknown", "confirmed": True}).status_code == 400

    # Changing the label column re-profiles so the label chart matches the new column.
    changed = client.patch(f"/api/datasets/{did}", json={"label_column": "Protocol", "name": "Renamed"}).json()
    assert changed["name"] == "Renamed" and changed["job_id"] != ds["job_id"]
    wait_for_job(changed["job_id"], lambda j: j["status"] == "succeeded")
    profile = client.get(f"/api/datasets/{did}/profile").json()
    assert profile["labels"]["column"] == "Protocol"

    confirmed = client.patch(f"/api/datasets/{did}", json={"label_column": "Label", "confirmed": True}).json()
    assert confirmed["confirmed"] is True
    wait_for_job(confirmed["job_id"], lambda j: j["status"] == "succeeded")

    assert client.delete(f"/api/datasets/{did}").status_code == 204
    assert client.get(f"/api/datasets/{did}").status_code == 404
    assert not dataset_dir(did).exists()
    assert csv_path.exists()  # the registered original is never deleted


def test_ingest_job_stops_when_cancelled(originals) -> None:
    csv_path = write_cic_csv(originals / "cancel.csv", LABELS)
    with SessionLocal() as session:
        ds = Dataset(name="to cancel", source="local_path", provenance={})
        session.add(ds)
        session.commit()
        did = ds.id
    cancelled = threading.Event()
    cancelled.set()  # as if the user pressed Cancel straight away
    with pytest.raises(JobCancelled):
        ingest_dataset(JobContext(job_id=0, cancel_event=cancelled), {"dataset_id": did, "path": str(csv_path)})
    with SessionLocal() as session:
        assert session.get(Dataset, did).status == "cancelled"
    assert not dataset_dir(did).exists()


def test_busy_datasets_are_marked_failed_after_a_restart() -> None:
    with SessionLocal() as session:
        ds = Dataset(name="stuck", source="upload", status="ingesting", provenance={})
        session.add(ds)
        session.commit()
        did = ds.id
    assert mark_stale_datasets() >= 1
    with SessionLocal() as session:
        stuck = session.get(Dataset, did)
        assert stuck.status == "failed" and "restarted" in stuck.error


def test_presets_endpoint(client) -> None:
    ids = {p["id"] for p in client.get("/api/datasets/presets").json()}
    assert {"cic-ids2017-generated", "unsw-nb15", "phishing-url"} <= ids


def test_empty_rows_are_counted_and_missing_labels_are_not_a_class(client, run_started, originals) -> None:
    # Like CIC's Thursday WebAttacks file: real rows followed by rows that are only commas.
    csv_path = write_cic_csv(originals / "webattacks.csv", ["BENIGN", "BENIGN", "Web Attack – XSS"])
    blank = "," * (len(CIC_COLUMNS) - 1)
    with csv_path.open("a", encoding="utf-8", newline="") as fh:
        fh.write((blank + "\r\n") * 4)
    job, ds = run_started(_register(client, csv_path))
    assert job["status"] == "succeeded", job
    profile = client.get(f"/api/datasets/{ds['id']}/profile").json()
    assert profile["rows"] == 7 and profile["empty_rows"] == 4  # kept in raw, reported, removed in Phase 2
    assert profile["labels"]["counts"]["<missing>"] == 4
    assert profile["labels"]["distinct"] == 2 and profile["labels"]["imbalance_ratio"] == 2.0
    stats = {c["name"]: c for c in profile["column_stats"]}
    assert stats["Source IP"]["unique"] == 1 and stats["Source IP"]["unique_capped"] is False
