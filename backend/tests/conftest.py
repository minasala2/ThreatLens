"""Test setup: every test run uses a fresh temporary data folder, never the real database."""

import os
import tempfile
import time
from collections.abc import Callable, Iterator
from typing import Any

import pytest

# Must happen BEFORE the app is imported, because settings are read at import time.
os.environ["THREATIFIER_DATA_DIR"] = tempfile.mkdtemp(prefix="threatifier-test-")
# Tests must NEVER write the real Windows hosts file or open ports 80/443 (blocklist feature).
os.environ["THREATIFIER_HOSTS_FILE"] = os.path.join(os.environ["THREATIFIER_DATA_DIR"], "hosts-test")
os.environ["THREATIFIER_BLOCK_LISTENER"] = "0"

from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402


@pytest.fixture(scope="session")
def client() -> Iterator[TestClient]:
    # "with" runs the app's startup code (create tables, start job runner) and shutdown code.
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def wait_for_job(client: TestClient) -> Callable[..., dict[str, Any]]:
    """Poll GET /api/jobs/{id} until `condition(job)` is true or the timeout passes."""

    def _wait(job_id: int, condition: Callable[[dict[str, Any]], bool], timeout: float = 10.0):
        deadline = time.monotonic() + timeout
        while True:
            job = client.get(f"/api/jobs/{job_id}").json()
            if condition(job):
                return job
            if time.monotonic() > deadline:
                raise AssertionError(f"Timed out waiting for job {job_id}; last state: {job}")
            time.sleep(0.2)

    return _wait


@pytest.fixture
def run_started(client: TestClient, wait_for_job: Callable[..., dict[str, Any]]):
    """Given a {"dataset_id", "job_id"} answer, wait for the job to finish; return (job, dataset)."""

    def _run(started: dict[str, Any], timeout: float = 30.0) -> tuple[dict[str, Any], dict[str, Any]]:
        job = wait_for_job(
            started["job_id"], lambda j: j["status"] in ("succeeded", "failed", "cancelled"), timeout
        )
        dataset = client.get(f"/api/datasets/{started['dataset_id']}").json()
        return job, dataset

    return _run


@pytest.fixture
def settings():
    """The live Settings object; tests change it with monkeypatch.setattr(settings, ...)."""
    from app.config import get_settings

    return get_settings()
