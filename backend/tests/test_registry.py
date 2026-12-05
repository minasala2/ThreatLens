"""Model Registry: register (copy + checks), tld tables, activation smoke test, one active per
slot, restart, strict input schema, Infinity rows, threshold tuner on validation only.

Synthetic feature sets are trained with the real Training Studio job first, so the runs being
registered are exactly what Phase 4 produces. The URL feature set is built like Phase 3 builds
it (real hostname extractor, tld_risk fitted on train, out-of-fold for train rows).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import pytest
from sqlalchemy import update
from sqlalchemy.exc import IntegrityError

from app.config import get_settings
from app.db import SessionLocal
from app.ml import bundle, inference
from app.ml import data as mldata
from app.models.experiment import Experiment, Run
from app.models.model_record import ModelRecord
from app.services import registry
from app.services.features.tld_risk import apply_tld_risk, fit_tld_risk, out_of_fold_tld_risk
from app.services.features.url import EXTRACTOR_VERSION, extract_host_features
from tests.test_training import NET_CLASSES, NET_FEATURES, FINISHED, _network_frame, _register, _train

URL_FEATS = ["host_length", "num_dots", "num_digits", "digit_ratio", "subdomain_count", "tld_risk", "host_entropy"]
URL_FEATS_NO_SUB = [f for f in URL_FEATS if f != "subdomain_count"]


# ----- fixtures -------------------------------------------------------------------------------
def _hosts(n_domains: int, seed: int, prefix: str) -> pd.DataFrame:
    """Hosts whose shape depends on the class, over several suffixes (so tld_risk means something)."""
    rng = np.random.default_rng(seed)
    rows = []
    for d in range(n_domains):
        phishing = d % 5 < 2
        tld = ["xyz", "top", "com", "net"][rng.integers(0, 4)] if phishing else ["com", "org", "net"][rng.integers(0, 3)]
        domain = f"{prefix}{'secure-login' if phishing and d % 3 else 'shop'}{d}.{tld}"
        for h in range(1 + d % 3):
            host = f"{'acc' + str(rng.integers(10, 99)) + '.' if phishing and h else ''}{'www' if not phishing and h else 'm'}{h}.{domain}"
            rows.append({"host": host, "_domain": domain, "label": "phishing" if phishing else "legitimate"})
    return pd.DataFrame(rows)


def _url_features(df: pd.DataFrame) -> pd.DataFrame:
    feats = pd.DataFrame([extract_host_features(h) for h in df["host"]])
    return pd.concat([df.reset_index(drop=True), feats.drop(columns=["parse_error"])], axis=1)


@pytest.fixture(scope="module")
def url_fs(client) -> int:
    """A URL feature set built the Phase 3 way, with its full-train tld_risk table in the config."""
    train, test = _url_features(_hosts(450, 11, "t")), _url_features(_hosts(160, 12, "s"))
    y = train["label"] == "phishing"
    table = fit_tld_risk(train["tld"], y)
    train["tld_risk"] = out_of_fold_tld_risk(train["tld"], y, train["_domain"])
    test["tld_risk"] = apply_tld_risk(test["tld"], table)
    config = {"classes": ["legitimate", "phishing"], "extractor_version": EXTRACTOR_VERSION,  # what _url_features used
              "tld_risk": {**table, "folds": 5}, "ablations": {"without_subdomain_count": URL_FEATS_NO_SUB}}
    return _register("phishing_url", get_settings().data_dir / "synthetic" / "reg-url", {"train": train, "test": test},
                     URL_FEATS, config)


@pytest.fixture(scope="module")
def net_fs(client) -> int:
    train = _network_frame({"Benign": 1500, "DoS/DDoS": 400, "BruteForce": 150, "PortScan": 120}, seed=21)
    test = _network_frame({"Benign": 600, "DoS/DDoS": 160, "BruteForce": 60, "PortScan": 50}, seed=22, day_offset=1)
    return _register("network", get_settings().data_dir / "synthetic" / "reg-net", {"train": train, "test": test},
                     NET_FEATURES, {"classes": NET_CLASSES})


@pytest.fixture(scope="module")
def url_runs(client, url_fs) -> dict[str, int]:
    exp = _train_direct(client, {"feature_set_id": url_fs, "algorithms": ["xgboost"]})
    return {r["variant"]: r["id"] for r in exp["runs"]}


@pytest.fixture(scope="module")
def net_runs(client, net_fs) -> dict[str, int]:
    exp = _train_direct(client, {"feature_set_id": net_fs, "algorithms": ["random_forest", "xgboost"]})
    return {r["algorithm"]: r["id"] for r in exp["runs"]}


def _wait(client, job_id: int, timeout: float = 120) -> dict[str, Any]:
    import time

    deadline = time.monotonic() + timeout
    while True:
        job = client.get(f"/api/jobs/{job_id}").json()
        if job["status"] in FINISHED:
            return job
        assert time.monotonic() < deadline, f"job {job_id} timed out: {job}"
        time.sleep(0.2)


def _train_direct(client, body: dict[str, Any]) -> dict[str, Any]:
    job, exp = _train(client, lambda jid, cond, timeout: _wait(client, jid, timeout), body)
    assert job["status"] == "succeeded", job
    return exp


def _register_run(client, run_id: int) -> tuple[dict[str, Any], dict[str, Any] | None]:
    started = client.post("/api/models", json={"run_id": run_id})
    assert started.status_code == 202, started.text
    job = _wait(client, started.json()["job_id"])
    model = client.get(f"/api/models/{job['result']['model_id']}").json() if job["status"] == "succeeded" else None
    return job, model


@pytest.fixture(scope="module")
def url_model(client, url_runs) -> dict[str, Any]:
    job, model = _register_run(client, url_runs["without_subdomain_count"])
    assert job["status"] == "succeeded", job
    return model


@pytest.fixture(scope="module")
def net_models(client, net_runs) -> dict[str, dict[str, Any]]:
    out = {}
    for algorithm, run_id in net_runs.items():
        job, model = _register_run(client, run_id)
        assert job["status"] == "succeeded", job
        out[algorithm] = model
    return out


def _activate(client, model_id: int):
    return client.post(f"/api/models/{model_id}/activate")


# ----- registration ---------------------------------------------------------------------------
def test_register_copies_the_bundle_and_records_everything_inference_needs(client, url_model, url_fs, url_runs) -> None:
    folder = Path(get_settings().data_dir) / "models" / "registry" / f"run-{url_runs['without_subdomain_count']}"
    for name in (bundle.MODEL_FILE, bundle.METADATA_FILE, bundle.CARD_FILE, bundle.SMOKE_FILE, bundle.TLD_FILE, bundle.CURVE_FILE):
        assert (folder / name).exists(), name
    meta = json.loads((folder / bundle.METADATA_FILE).read_text(encoding="utf-8"))
    assert meta["source_run_id"] == url_runs["without_subdomain_count"]
    assert meta["feature_names"] == URL_FEATS_NO_SUB and meta["extractor_version"] == EXTRACTOR_VERSION
    assert meta["feature_set_id"] == url_fs and meta["threshold"] == meta["threshold_phase4"]
    assert "macro_f1" in meta["metrics"]["validation"] and "macro_f1" in meta["metrics"]["test"]
    assert "fit rows only" in meta["tld_risk_note"] and "full-train" in meta["tld_risk_note"]
    assert set(meta["versions"]) >= {"python", "scikit-learn", "xgboost"}
    assert url_model["slot"] == "phishing_url" and not url_model["is_active"]
    # The run's own folder is untouched: the registry works on a copy.
    with SessionLocal() as s:
        run = s.get(Run, url_runs["without_subdomain_count"])
        assert run is not None and Path(run.artifacts_path, bundle.METADATA_FILE).exists()
        assert "source_run_id" not in json.loads(Path(run.artifacts_path, bundle.METADATA_FILE).read_text(encoding="utf-8"))


def test_model_card_states_metrics_and_known_limitations(client, url_model, net_models) -> None:
    card = url_model["card"]
    assert "## Known limitations" in card and "subdomain_count" in card
    assert "fit rows only" in card and "full-train" in card
    assert "| phishing |" in card and "validation" in card
    assert "Infinity/NaN" in net_models["random_forest"]["card"]


def test_bundle_tld_table_rebuilds_phase4_features_for_the_same_hosts(client, url_model, url_fs) -> None:
    folder = _bundle(url_model["id"])
    tld = json.loads((folder / bundle.TLD_FILE).read_text(encoding="utf-8"))
    with SessionLocal() as s:
        from app.models.feature_set import FeatureSet

        fs = s.get(FeatureSet, url_fs)
        assert fs is not None
        stored_table, test_path = fs.config["tld_risk"], fs.paths["test"]
    assert tld["inference"]["table"] == stored_table["table"] and tld["inference"]["prior"] == stored_table["prior"]
    test = pd.read_parquet(test_path)
    rebuilt = inference.url_feature_frame(test["host"], URL_FEATS_NO_SUB, tld["inference"])
    np.testing.assert_array_equal(rebuilt.to_numpy(), test[URL_FEATS_NO_SUB].astype("float64").to_numpy())
    # Unseen suffix -> the prior; the fit-only table is a different (smaller) fit.
    unseen = inference.url_feature_frame(["brand-new.zzzunseen"], URL_FEATS_NO_SUB, tld["inference"])
    assert unseen["tld_risk"].iloc[0] == pytest.approx(tld["inference"]["prior"])
    assert sum(tld["fit_only"]["rows"].values()) < sum(tld["inference"]["rows"].values())


def _bundle(model_id: int) -> Path:
    with SessionLocal() as s:
        record = s.get(ModelRecord, model_id)
        assert record is not None
        return Path(record.bundle_path)


def test_registration_fails_when_the_stored_confusion_matrix_is_not_reproduced(client, net_fs) -> None:
    exp = _train_direct(client, {"feature_set_id": net_fs, "algorithms": ["random_forest"]})
    run_id = exp["runs"][0]["id"]
    with SessionLocal() as s:
        run = s.get(Run, run_id)
        assert run is not None
        metrics = json.loads(json.dumps(run.metrics))
        metrics["test"]["confusion"]["counts"][0][0] += 1  # pretend Phase 4 saw one more correct Benign
        run.metrics = metrics
        s.commit()
    job, model = _register_run(client, run_id)
    assert job["status"] == "failed" and "confusion matrix" in job["error"] and model is None
    assert not (get_settings().data_dir / "models" / "registry" / f"run-{run_id}").exists()
    with SessionLocal() as s:
        assert s.query(ModelRecord).filter(ModelRecord.run_id == run_id).first() is None


def test_register_refuses_unknown_failed_and_duplicate_runs(client, url_model, url_runs) -> None:
    assert client.post("/api/models", json={"run_id": 999_999}).json()["detail"] == "Run 999999 not found."
    dup = client.post("/api/models", json={"run_id": url_runs["without_subdomain_count"]})
    assert dup.status_code == 400 and "already registered" in dup.json()["detail"]
    with SessionLocal() as s:
        exp = s.query(Experiment).first()
        assert exp is not None
        failed = Run(experiment_id=exp.id, algorithm="xgboost", status="failed", feature_names=[])
        s.add(failed)
        s.commit()
        failed_id = failed.id
    bad = client.post("/api/models", json={"run_id": failed_id})
    assert bad.status_code == 400 and "only succeeded runs" in bad.json()["detail"]
    eligible = {r["run_id"] for r in client.get("/api/models/eligible-runs").json()}
    assert url_runs["without_subdomain_count"] not in eligible and failed_id not in eligible
    assert url_runs["all"] in eligible


# ----- activation -----------------------------------------------------------------------------
def test_activation_runs_the_smoke_test_and_keeps_one_active_per_slot(client, net_models) -> None:
    rf, xgb = net_models["random_forest"], net_models["xgboost"]
    first = _activate(client, rf["id"])
    assert first.status_code == 200 and first.json()["smoke_rows_checked"] == 100 and first.json()["model"]["is_active"]
    second = _activate(client, xgb["id"])
    assert second.status_code == 200
    active = client.get("/api/models/active").json()
    assert active["network_supervised"]["id"] == xgb["id"]
    assert not next(m for m in client.get("/api/models").json() if m["id"] == rf["id"])["is_active"]
    # The database itself refuses two active models in one slot.
    with SessionLocal() as s, pytest.raises(IntegrityError):
        s.execute(update(ModelRecord).where(ModelRecord.id == rf["id"]).values(is_active=True))
        s.commit()
    assert _activate(client, rf["id"]).status_code == 200  # back to RF for the next tests


def test_a_damaged_model_fails_activation_and_the_old_one_stays_active(client, net_models) -> None:
    rf, xgb = net_models["random_forest"], net_models["xgboost"]
    assert _activate(client, rf["id"]).status_code == 200
    smoke = _bundle(xgb["id"]) / bundle.SMOKE_FILE
    original = smoke.read_bytes()
    rows = pd.read_parquet(smoke)
    rows["_score_0"] += 0.01  # as if the model now scored the saved rows differently
    rows.to_parquet(smoke, index=False)
    try:
        bad = _activate(client, xgb["id"])
        assert bad.status_code == 409 and "Smoke test failed" in bad.json()["detail"]
    finally:
        smoke.write_bytes(original)
    model_file = _bundle(xgb["id"]) / bundle.MODEL_FILE
    saved = model_file.read_bytes()
    model_file.write_bytes(b"not a model")
    try:
        broken = _activate(client, xgb["id"])
        assert broken.status_code == 409 and "cannot be loaded" in broken.json()["detail"]
    finally:
        model_file.write_bytes(saved)
    assert client.get("/api/models/active").json()["network_supervised"]["id"] == rf["id"]


def test_active_model_survives_a_restart(client, net_models) -> None:
    rf = net_models["random_forest"]
    assert _activate(client, rf["id"]).status_code == 200
    inference.invalidate()  # a restart empties the in-memory cache; only the database remains
    loaded = inference.get_active("network_supervised")
    assert loaded.model_id == rf["id"] and loaded.metadata["feature_names"] == NET_FEATURES
    assert inference.get_active("network_supervised") is loaded  # second call: from the cache


# ----- predict --------------------------------------------------------------------------------
def _net_rows(n: int = 6) -> list[list[float]]:
    return _network_frame({"Benign": n // 2, "DoS/DDoS": n - n // 2}, seed=5)[NET_FEATURES].values.tolist()


def test_predict_refuses_missing_extra_and_misordered_columns(client, net_models) -> None:
    assert _activate(client, net_models["random_forest"]["id"]).status_code == 200
    url = "/api/models/predict/network_supervised"
    ok = client.post(url, json={"columns": NET_FEATURES, "rows": _net_rows()})
    assert ok.status_code == 200 and ok.json()["scored"] == 6
    assert {r["label"] for r in ok.json()["results"]} <= set(NET_CLASSES)
    missing = client.post(url, json={"columns": NET_FEATURES[:-1], "rows": [r[:-1] for r in _net_rows()]})
    assert missing.status_code == 422 and "Missing (1): Init_Win_bytes_forward" in missing.json()["detail"]
    extra = client.post(url, json={"columns": [*NET_FEATURES, "Source IP"], "rows": [[*r, 1] for r in _net_rows()]})
    assert extra.status_code == 422 and "Extra (1): Source IP" in extra.json()["detail"]
    swapped = [NET_FEATURES[1], NET_FEATURES[0], *NET_FEATURES[2:]]
    order = client.post(url, json={"columns": swapped, "rows": _net_rows()})
    assert order.status_code == 422 and "different order: position 1 should be 'Flow Duration'" in order.json()["detail"]
    text = client.post(url, json={"columns": NET_FEATURES, "rows": [["abc", 1, 2, 3, 4]]})
    assert text.status_code == 422 and "'abc' is not a number" in text.json()["detail"]


def test_network_rows_with_infinity_or_nan_are_skipped_not_guessed(client, net_models) -> None:
    assert _activate(client, net_models["random_forest"]["id"]).status_code == 200
    rows: list[list[Any]] = _net_rows(4)
    rows[1][2] = "Infinity"
    rows[2][0] = None
    out = client.post("/api/models/predict/network_supervised", json={"columns": NET_FEATURES, "rows": rows}).json()
    assert out["scored"] == 2 and out["skipped"] == 2
    assert out["results"][1]["label"] is None and "Flow Bytes/s" in out["results"][1]["skipped"]
    assert out["results"][2]["label"] is None and "Flow Duration" in out["results"][2]["skipped"]
    assert out["results"][0]["label"] in NET_CLASSES and out["results"][3]["label"] in NET_CLASSES


def test_predict_on_an_empty_slot_says_what_to_do(client) -> None:
    out = client.post("/api/models/predict/network_anomaly", json={"columns": [], "rows": []})
    assert out.status_code == 409 and "Activate one on the Models page" in out.json()["detail"]
    assert client.post("/api/models/predict/nope", json={"columns": [], "rows": []}).status_code == 404


# ----- threshold tuner ------------------------------------------------------------------------
def test_threshold_curve_comes_from_validation_only(client, url_model, url_fs, monkeypatch) -> None:
    def no_test(*_a: Any, **_k: Any) -> None:
        raise AssertionError("the tuner must never read the test split")

    monkeypatch.setattr(mldata, "load_test", no_test)
    monkeypatch.setattr(pd, "read_parquet", no_test)
    curve = client.get(f"/api/models/{url_model['id']}/threshold-curve").json()
    assert curve["split"] == "validation" and curve["phase4_threshold"] == url_model["threshold_phase4"]
    exp_report = client.get(f"/api/experiments/{_experiment_of(url_model['run_id'])}").json()["report"]
    assert curve["rows"] == sum(exp_report["rows"]["validation"].values())
    thresholds = [p["threshold"] for p in curve["points"]]
    assert thresholds == sorted(thresholds) and url_model["threshold_phase4"] in thresholds


def _experiment_of(run_id: int) -> int:
    with SessionLocal() as s:
        run = s.get(Run, run_id)
        assert run is not None
        return run.experiment_id


def test_saved_threshold_is_used_by_inference_and_the_card(client, url_model) -> None:
    assert _activate(client, url_model["id"]).status_code == 200
    columns, rows = inference.url_features(["m0.tshop3.com", "acc42.m1.tsecure-login1.xyz", "m2.tshop9.org"])
    assert columns == URL_FEATS_NO_SUB
    scores = [r["score"] for r in client.post("/api/models/predict/phishing_url",
                                                json={"columns": columns, "rows": rows}).json()["results"]]
    low, high = min(scores), max(scores)
    between = (low + high) / 2
    for threshold, expected in ((between, "phishing"), (min(high + 1e-6, 0.999999), "legitimate")):
        saved = client.put(f"/api/models/{url_model['id']}/threshold", json={"threshold": threshold})
        assert saved.status_code == 200 and saved.json()["model"]["threshold"] == threshold
        out = client.post("/api/models/predict/phishing_url", json={"columns": columns, "rows": rows}).json()
        top = max(out["results"], key=lambda r: r["score"])
        assert out["threshold"] == threshold and top["label"] == expected
    card = client.get(f"/api/models/{url_model['id']}").json()["card"]
    assert "tuned on validation" in card and "training threshold was" in card
    # The smoke test follows the CURRENT threshold, so re-activation still passes.
    assert _activate(client, url_model["id"]).status_code == 200
    client.put(f"/api/models/{url_model['id']}/threshold", json={"threshold": url_model["threshold_phase4"]})


def test_threshold_tuner_is_refused_for_network_models_and_bad_values(client, net_models, url_model) -> None:
    rf = net_models["random_forest"]["id"]
    assert client.get(f"/api/models/{rf}/threshold-curve").status_code == 400
    assert client.put(f"/api/models/{rf}/threshold", json={"threshold": 0.5}).status_code == 400
    assert client.put(f"/api/models/{url_model['id']}/threshold", json={"threshold": 1.5}).status_code == 400


def test_threshold_curve_numbers_match_a_direct_count() -> None:
    rng = np.random.default_rng(0)
    y = (rng.random(500) < 0.4).astype(int)
    p = np.clip(y * 0.3 + rng.random(500) * 0.7, 0, 1)
    curve = registry.threshold_curve(y, p, 0.5)
    for point in curve["points"][::40]:
        flagged = p >= point["threshold"]
        tp, fp = int((flagged & (y == 1)).sum()), int((flagged & (y == 0)).sum())
        assert point["recall"] == pytest.approx(tp / (y == 1).sum(), abs=1e-6)
        assert point["fpr"] == pytest.approx(fp / (y == 0).sum(), abs=1e-6)
        assert point["precision"] == pytest.approx(tp / (tp + fp), abs=1e-6)
