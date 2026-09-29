"""Job lifecycle: queued -> running -> succeeded, cancel, errors and restart recovery."""

from fastapi.testclient import TestClient

from app.db import SessionLocal
from app.jobs import runner
from app.models.job import Job


def test_demo_job_runs_to_completion(client: TestClient, wait_for_job) -> None:
    response = client.post("/api/jobs/demo", json={"seconds": 2})
    assert response.status_code == 201
    job = response.json()
    assert job["status"] in {"queued", "running"}

    done = wait_for_job(job["id"], lambda j: j["status"] == "succeeded")

    assert done["progress"] == 100
    assert done["result"]["steps"] == 2
    assert "Step 2/2" in done["logs"]
    assert done["started_at"] and done["finished_at"]
    listed_ids = [j["id"] for j in client.get("/api/jobs").json()]
    assert job["id"] in listed_ids


def test_running_job_can_be_cancelled(client: TestClient, wait_for_job) -> None:
    job = client.post("/api/jobs/demo", json={"seconds": 30}).json()
    wait_for_job(job["id"], lambda j: j["status"] == "running")

    response = client.post(f"/api/jobs/{job['id']}/cancel")
    assert response.status_code == 200

    cancelled = wait_for_job(job["id"], lambda j: j["status"] == "cancelled", timeout=5)
    assert cancelled["progress"] < 100
    assert "cancelled" in cancelled["logs"].lower()

    # Cancelling a finished job is refused with a readable message.
    again = client.post(f"/api/jobs/{job['id']}/cancel")
    assert again.status_code == 409
    assert "already finished" in again.json()["detail"]


def test_missing_job_returns_404(client: TestClient) -> None:
    response = client.get("/api/jobs/999999")

    assert response.status_code == 404
    assert response.json() == {"detail": "Job 999999 not found."}


def test_invalid_input_returns_readable_detail(client: TestClient) -> None:
    response = client.post("/api/jobs/demo", json={"seconds": 0})

    assert response.status_code == 422
    assert isinstance(response.json()["detail"], str)


def test_stale_running_jobs_marked_failed_on_startup(client: TestClient) -> None:
    # Simulate a job that was "running" when the server crashed.
    with SessionLocal() as session:
        stale = Job(type="demo", status="running", params={}, progress=40)
        session.add(stale)
        session.commit()
        stale_id = stale.id

    runner.mark_stale_jobs()

    job = client.get(f"/api/jobs/{stale_id}").json()
    assert job["status"] == "failed"
    assert "restarted" in job["error"]
