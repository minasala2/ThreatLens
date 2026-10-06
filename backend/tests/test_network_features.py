"""Network feature selection: train-only decisions, identifiers refused, reasons recorded."""

from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from app.db import SessionLocal
from app.models.dataset import Dataset, DatasetVersion
from app.services.features.network import select_network_features

IDS = ["Flow ID", "Source IP", "Source Port", "Destination IP", "Destination Port", "Timestamp"]


def _train_frame(n: int = 2000) -> pd.DataFrame:
    rng = np.random.default_rng(0)
    labels = np.array(["Benign"] * (n - 200) + ["DoS/DDoS"] * 200)
    df = pd.DataFrame({
        "Flow Duration": rng.integers(1, 10_000, n).astype("float64"),
        "Fwd Avg Bulk Rate": np.zeros(n),                         # constant
        "RST Flag Count": np.r_[np.ones(1), np.zeros(n - 1)],     # 1 rare row -> near-constant (99.95 %)
        "Fwd PSH Flags": (rng.random(n) < 0.3).astype("float32"),
        "Total Fwd Packets": rng.integers(1, 50, n).astype("float64"),
        "label": labels,
    })
    df["SYN Flag Count"] = df["Fwd PSH Flags"].astype("float64")  # exact copy (CICFlowMeter quirk)
    df["Subflow Fwd Packets"] = df["Total Fwd Packets"]            # exact copy
    df["Destination Port"] = rng.integers(1, 65535, n)              # identifier
    return df


CANDIDATES = ["Flow Duration", "Fwd Avg Bulk Rate", "RST Flag Count", "Fwd PSH Flags", "Total Fwd Packets",
              "SYN Flag Count", "Subflow Fwd Packets", "Destination Port"]


def _select(df: pd.DataFrame, **kwargs):
    return select_network_features(lambda c: df[c], df["label"], CANDIDATES, IDS, **kwargs)


def test_drops_constant_near_constant_duplicates_and_identifiers() -> None:
    kept, excluded = _select(_train_frame())
    reasons = {e["feature"]: e["reason"] for e in excluded}
    assert reasons == {
        "Fwd Avg Bulk Rate": "constant",
        "RST Flag Count": "near_constant",
        "Fwd PSH Flags": "duplicate",          # the E.3 name 'SYN Flag Count' is the one kept
        "Subflow Fwd Packets": "duplicate",
        "Destination Port": "identifier",
    }
    assert kept == ["Flow Duration", "Total Fwd Packets", "SYN Flag Count"]  # original order kept
    assert all(e["detail"] for e in excluded)  # every exclusion has a written reason


def test_identifiers_never_in_features_even_if_passed_in() -> None:
    df = _train_frame()
    for ident in IDS:
        df[ident] = np.arange(len(df))
    kept, _ = select_network_features(lambda c: df[c], df["label"], CANDIDATES + IDS, IDS)
    assert not set(kept) & set(IDS)
    kept, _ = select_network_features(lambda c: df[c], df["label"], ["Flow Duration", "label", "_time"], IDS)
    assert kept == ["Flow Duration"]


def test_near_constant_rule_can_be_switched_off() -> None:
    kept, excluded = _select(_train_frame(), near_constant_share=None)
    assert "RST Flag Count" in kept
    assert "Fwd Avg Bulk Rate" not in kept  # truly constant columns still go


def test_near_constant_detail_names_the_rare_classes() -> None:
    _, excluded = _select(_train_frame())
    detail = next(e["detail"] for e in excluded if e["feature"] == "RST Flag Count")
    assert "only 1 rows differ (Benign 1)" in detail


def test_same_input_gives_same_selection() -> None:
    assert _select(_train_frame()) == _select(_train_frame())


# ----- end to end through the API, on a hand-made cleaned version ----------------------------------
def _make_version(folder: Path, train: pd.DataFrame, test: pd.DataFrame, candidates: list[str]) -> int:
    folder.mkdir(parents=True, exist_ok=True)
    train.to_parquet(folder / "train.parquet", index=False)
    test.to_parquet(folder / "test.parquet", index=False)
    with SessionLocal() as session:
        ds = Dataset(name="net-fs-test", type="network_flow", preset="cic-ids2017-generated", label_column="Label",
                     status="ready", confirmed=True)
        session.add(ds)
        session.flush()
        raw = DatasetVersion(dataset_id=ds.id, tag="v0-raw", paths={"raw": str(folder / "train.parquet")})
        session.add(raw)
        session.flush()
        version = DatasetVersion(
            dataset_id=ds.id, tag="v1-clean", parent_version_id=raw.id,
            paths={"train": str(folder / "train.parquet"), "test": str(folder / "test.parquet")},
            report={"columns": {"feature_columns": candidates, "identifier_columns": IDS}},
            row_counts={"train": len(train), "test": len(test)},
        )
        session.add(version)
        session.commit()
        return version.id


def _build(client, run_started, version_id: int) -> dict:
    started = client.post("/api/feature-sets", json={"version_id": version_id})
    assert started.status_code == 201, started.text
    job, _ = run_started({"dataset_id": 0, **started.json()}, timeout=60)
    assert job["status"] == "succeeded", job
    return client.get(f"/api/feature-sets/{job['result']['feature_set_id']}").json()


def test_network_feature_set_is_decided_on_train_only(client, run_started, settings) -> None:
    train = _train_frame()
    test = _train_frame(600)
    folder = settings.data_dir / "datasets" / "netfs"
    candidates = [c for c in CANDIDATES if c != "Destination Port"]
    version_id = _make_version(folder, train, test, candidates)
    first = _build(client, run_started, version_id)
    assert first["task"] == "network" and first["tag"] == "fs1"
    assert first["feature_names"] == ["Flow Duration", "Total Fwd Packets", "SYN Flag Count"]
    assert all(c["passed"] for c in first["report"]["checks"])
    assert first["config"]["fitted_on"] == "train" and first["paths"] == {}

    # Make the TEST split very different (constant column now varies, copies now differ).
    # The selection must not change, because it only looks at train.
    test["Fwd Avg Bulk Rate"] = np.arange(len(test), dtype="float64")
    test["Subflow Fwd Packets"] = test["Total Fwd Packets"] + 1
    test.to_parquet(folder / "test.parquet", index=False)
    second = _build(client, run_started, version_id)
    assert second["tag"] == "fs2"
    assert second["feature_names"] == first["feature_names"]
    assert second["report"]["excluded"] == first["report"]["excluded"]
    assert second["report"]["stats"] == first["report"]["stats"]

    # The per-class stats are about the training rows.
    syn = next(s for s in first["report"]["stats"] if s["feature"] == "SYN Flag Count")
    assert syn["by_class"]["Benign"]["rows"] + syn["by_class"]["DoS/DDoS"]["rows"] == len(train)

    # Deleting the dataset deletes its versions and, through them, its feature sets.
    dataset_id = second["dataset_id"]
    assert client.delete(f"/api/datasets/{dataset_id}").status_code == 204
    assert client.get(f"/api/feature-sets/{first['id']}").status_code == 404
    assert all(s["dataset_id"] != dataset_id for s in client.get("/api/feature-sets").json())


@pytest.mark.parametrize("body, status", [({"version_id": 999_999}, 404)])
def test_feature_set_errors(client, body, status) -> None:
    assert client.post("/api/feature-sets", json=body).status_code == status
    assert client.get("/api/feature-sets/999999").status_code == 404
