"""Chunked uploads: happy path, validation, zip upload and zip-slip through the whole API."""

from pathlib import Path

import pyarrow.parquet as pq

from app.jobs.datasets import dataset_dir
from app.services.uploads import upload_dir
from tests.helpers import make_zip, write_cic_csv


def _upload(client, name: str, data: bytes) -> dict:
    """Send `data` the way the browser does: init, chunks in order, complete."""
    init = client.post("/api/uploads/init", json={"filename": name, "size_bytes": len(data)})
    assert init.status_code == 201, init.text
    meta = init.json()
    size = meta["chunk_bytes"]
    for i in range(meta["total_chunks"]):
        r = client.put(
            f"/api/uploads/{meta['upload_id']}/chunk",
            params={"index": i},
            content=data[i * size : (i + 1) * size],
            headers={"Content-Type": "application/octet-stream"},
        )
        assert r.status_code == 200, r.text
    done = client.post(f"/api/uploads/{meta['upload_id']}/complete", json={})
    assert done.status_code == 201, done.text
    return {**done.json(), "upload_id": meta["upload_id"], "total_chunks": meta["total_chunks"]}


def test_chunked_csv_upload_is_ingested(client, run_started, settings, monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(settings, "upload_chunk_bytes", 1000)  # force many chunks
    data = write_cic_csv(tmp_path / "Tuesday.csv", ["BENIGN", "FTP-Patator", "BENIGN"]).read_bytes()
    started = _upload(client, "Tuesday-WorkingHours.pcap_ISCX.csv", data)
    assert started["total_chunks"] > 1
    job, ds = run_started(started)
    assert job["status"] == "succeeded", job
    assert ds["source"] == "upload" and ds["rows"] == 3
    assert ds["preset"] == "cic-ids2017-generated"
    assert ds["provenance"]["original_filename"] == "Tuesday-WorkingHours.pcap_ISCX.csv"

    # Deleting the dataset also deletes the uploaded copy (it belongs to Threatifier).
    assert upload_dir(started["upload_id"]).exists()
    assert client.delete(f"/api/datasets/{ds['id']}").status_code == 204
    assert not upload_dir(started["upload_id"]).exists()


def test_zip_upload_with_csv_inside(client, run_started, tmp_path: Path) -> None:
    csv_bytes = write_cic_csv(tmp_path / "x.csv", ["BENIGN", "SSH-Patator"]).read_bytes()
    data = make_zip({"MachineData/Tuesday.csv": csv_bytes, "__MACOSX/._Tuesday.csv": b"junk"})
    job, ds = run_started(_upload(client, "cic.zip", data))
    assert job["status"] == "succeeded", job
    table = pq.read_table(dataset_dir(ds["id"]) / "v0-raw.parquet", columns=["_source_file"]).to_pandas()
    assert set(table["_source_file"]) == {"MachineData/Tuesday.csv"}
    assert not (dataset_dir(ds["id"]) / "_unzipped").exists()  # temporary copies removed


def test_zip_slip_upload_fails_safely(client, run_started, settings) -> None:
    data = make_zip({"ok.csv": b"a,b\n1,2\n", "../../escaped.csv": b"a,b\n1,2\n"})
    job, ds = run_started(_upload(client, "evil.zip", data))
    assert job["status"] == "failed"
    assert ds["status"] == "failed" and "unsafe path" in ds["error"]
    assert not list(settings.data_dir.parent.rglob("escaped.csv"))


def test_upload_validation(client, settings, monkeypatch) -> None:
    bad_type = client.post("/api/uploads/init", json={"filename": "malware.exe", "size_bytes": 10})
    assert bad_type.status_code == 400 and ".exe" in bad_type.json()["detail"]

    monkeypatch.setattr(settings, "max_upload_bytes", 100)
    too_big = client.post("/api/uploads/init", json={"filename": "big.csv", "size_bytes": 101})
    assert too_big.status_code == 400 and "limit" in too_big.json()["detail"]
    monkeypatch.undo()

    monkeypatch.setattr(settings, "upload_chunk_bytes", 4)
    meta = client.post("/api/uploads/init", json={"filename": "s.csv", "size_bytes": 10}).json()
    url = f"/api/uploads/{meta['upload_id']}/chunk"
    out_of_order = client.put(url, params={"index": 1}, content=b"abcd")
    assert out_of_order.status_code == 400 and "in order" in out_of_order.json()["detail"]
    wrong_size = client.put(url, params={"index": 0}, content=b"abc")
    assert wrong_size.status_code == 400
    assert client.put(url, params={"index": 0}, content=b"abcd").status_code == 200
    incomplete = client.post(f"/api/uploads/{meta['upload_id']}/complete", json={})
    assert incomplete.status_code == 400 and "incomplete" in incomplete.json()["detail"]

    assert client.delete(f"/api/uploads/{meta['upload_id']}").status_code == 204
    assert client.put("/api/uploads/..%2F..%2Fetc/chunk", params={"index": 0}, content=b"x").status_code in (400, 404)
    assert client.post(f"/api/uploads/{'0' * 32}/complete", json={}).status_code == 404
