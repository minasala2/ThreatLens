"""Training Studio: splits, cap, tld_risk refit, metrics, bundle, API end to end, isolation, cancel.

Small synthetic feature sets are written straight into the test database, with the same columns
the real ones have (network: features + _time/_orig_label/_source_file/label; URL: host/_domain/
label/tld + features), so a full experiment trains in a few seconds.
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import pytest
from sklearn.metrics import f1_score

from app.config import get_settings
from app.db import SessionLocal
from app.ml import algorithms, bundle
from app.ml import data as mldata
from app.ml import metrics as mlmetrics
from app.models.dataset import Dataset, DatasetVersion
from app.models.feature_set import FeatureSet

NET_CLASSES = ["Benign", "DoS/DDoS", "BruteForce", "PortScan"]
NET_FEATURES = ["Flow Duration", "Total Fwd Packets", "Flow Bytes/s", "SYN Flag Count", "Init_Win_bytes_forward"]
URL_FEATURES = ["host_length", "num_dots", "digit_ratio", "subdomain_count", "tld_risk"]
FINISHED = ("succeeded", "failed", "cancelled")


# ----- synthetic data ---------------------------------------------------------------------------
def _network_frame(n_per_class: dict[str, int], seed: int, day_offset: int = 0) -> pd.DataFrame:
    """Overlapping class clusters (not perfectly separable), two source files, increasing times."""
    rng = np.random.default_rng(seed)
    parts = []
    for k, (cls, n) in enumerate(n_per_class.items()):
        centre = np.array([1.0, 2.0, 3.0, 0.5, 4.0]) * (k + 1)
        values = rng.normal(centre, 1.6, size=(n, len(NET_FEATURES)))
        frame = pd.DataFrame(values, columns=NET_FEATURES)
        frame["label"] = cls
        frame["_orig_label"] = cls.upper()
        frame["_source_file"] = np.where(np.arange(n) % 3 == 0, "Monday.csv", "Tuesday.csv")
        parts.append(frame)
    df = pd.concat(parts, ignore_index=True)
    df["_time"] = pd.Timestamp("2017-07-03 09:00") + pd.to_timedelta(day_offset * 86400 + np.arange(len(df)) * 7, unit="s")
    return df


def _url_frame(n_domains: int, seed: int, prefix: str) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    rows = []
    for d in range(n_domains):
        phishing = d % 5 < 2  # 40 % of domains phishing
        domain = f"{prefix}{d}.{'xyz' if phishing and d % 2 else 'com'}"
        for h in range(1 + d % 3):
            rows.append({
                "host": f"h{h}.{domain}", "_domain": domain, "label": "phishing" if phishing else "legitimate",
                "tld": domain.rsplit(".", 1)[1],
                "host_length": rng.normal(22 if phishing else 15, 4),
                "num_dots": rng.integers(2, 5) if phishing else rng.integers(1, 3),
                "digit_ratio": rng.random() * (0.3 if phishing else 0.1),
                "subdomain_count": int(rng.random() < (0.5 if phishing else 0.05)),
                "tld_risk": 0.5,  # overwritten by the refit for fit/validation rows
            })
    return pd.DataFrame(rows)


def _register(task: str, folder: Path, frames: dict[str, pd.DataFrame], features: list[str],
              config: dict[str, Any]) -> int:
    """Dataset + cleaned version + feature set rows pointing at parquet files. Returns the fs id."""
    folder.mkdir(parents=True, exist_ok=True)
    paths = {}
    for name, frame in frames.items():
        paths[name] = str(folder / f"{name}.parquet")
        frame.to_parquet(paths[name], index=False)
    with SessionLocal() as session:
        ds = Dataset(name=f"synthetic-{task}-{folder.name}", type="network_flow" if task == "network" else "phishing_url",
                     status="ready")
        session.add(ds)
        session.flush()
        version_paths = {k: v for k, v in paths.items() if task == "network"}
        version = DatasetVersion(dataset_id=ds.id, tag="v1-clean", paths=version_paths)
        session.add(version)
        session.flush()
        fs = FeatureSet(dataset_version_id=version.id, tag="fs1", task=task, feature_names=features, config=config,
                        report={"extra_test": {"name": "SyntheticPhish"}} if "extra_test" in frames else {},
                        paths={} if task == "network" else paths)
        session.add(fs)
        session.commit()
        return fs.id


@pytest.fixture(scope="module")
def network_fs(client) -> int:  # client: the app has started, so the tables exist
    counts_train = {"Benign": 1500, "DoS/DDoS": 400, "BruteForce": 150, "PortScan": 120}
    counts_test = {"Benign": 600, "DoS/DDoS": 160, "BruteForce": 60, "PortScan": 50}
    return _register("network", get_settings().data_dir / "synthetic" / "net", {
        "train": _network_frame(counts_train, seed=1), "test": _network_frame(counts_test, seed=2, day_offset=1)},
        NET_FEATURES, {"classes": NET_CLASSES})


@pytest.fixture(scope="module")
def url_fs(client) -> int:
    extra = _url_frame(30, seed=5, prefix="extra")
    extra = extra[extra["label"] == "phishing"]
    return _register("phishing_url", get_settings().data_dir / "synthetic" / "url", {
        "train": _url_frame(400, seed=3, prefix="t"), "test": _url_frame(150, seed=4, prefix="s"), "extra_test": extra},
        URL_FEATURES, {"classes": ["legitimate", "phishing"],
                       "ablations": {"without_subdomain_count": [f for f in URL_FEATURES if f != "subdomain_count"]}})


def _train(client, wait_for_job, body: dict[str, Any], timeout: float = 120) -> tuple[dict, dict]:
    started = client.post("/api/experiments", json=body)
    assert started.status_code == 201, started.text
    job = wait_for_job(started.json()["job_id"], lambda j: j["status"] in FINISHED, timeout)
    exp = client.get(f"/api/experiments/{started.json()['experiment_id']}").json()
    return job, exp


# ----- splits and cap ---------------------------------------------------------------------------
def test_cap_keeps_every_attack_and_exactly_cap_benign_spread_over_days() -> None:
    labels = pd.Series(["Benign"] * 900 + ["DoS/DDoS"] * 80 + ["PortScan"] * 20)
    strata = pd.Series(["Mon"] * 600 + ["Tue"] * 300 + ["Tue"] * 100)
    keep = mldata.cap_majority(labels, strata, "Benign", 300, seed=7)
    assert keep[900:].all()  # every attack row kept
    assert keep[:900].sum() == 300  # exactly the cap
    assert keep[:600].sum() == 200 and keep[600:900].sum() == 100  # in proportion to each day (2:1)
    assert (mldata.cap_majority(labels, strata, "Benign", 300, seed=7) == keep).all()  # same seed, same rows
    assert (mldata.cap_majority(labels, strata, "Benign", 300, seed=8) != keep).any()
    assert mldata.cap_majority(labels, strata, "Benign", 5000, seed=7).all()  # cap above the count: no sampling
    assert mldata.cap_majority(labels, strata, "Benign", None, seed=7).all()


def test_network_validation_is_the_latest_15_percent_of_each_group() -> None:
    df = _network_frame({"Benign": 400, "DoS/DDoS": 200}, seed=0)
    is_val = mldata.network_validation_mask(df["_time"], df["_orig_label"], df["_source_file"])
    for _, group in df.assign(val=is_val).groupby(["_orig_label", "_source_file"]):
        assert abs(group["val"].mean() - 0.15) < 0.02
        assert group.loc[group["val"], "_time"].min() >= group.loc[~group["val"], "_time"].max()


def test_url_validation_keeps_domains_whole_and_class_mix() -> None:
    df = _url_frame(400, seed=3, prefix="t")
    is_val = mldata.url_validation_mask(df["_domain"], df["label"], seed=42)
    assert not set(df.loc[is_val, "_domain"]) & set(df.loc[~is_val, "_domain"])
    for cls in ("legitimate", "phishing"):
        share = is_val[(df["label"] == cls).to_numpy()].mean()
        assert 0.10 < share < 0.20


def test_tld_risk_of_fit_rows_never_depends_on_validation_labels() -> None:
    df = _url_frame(400, seed=3, prefix="t")
    is_val = mldata.url_validation_mask(df["_domain"], df["label"], seed=42)
    before, _ = mldata.refit_tld_risk(df, is_val)
    flipped = df.copy()
    flipped.loc[is_val, "label"] = flipped.loc[is_val, "label"].map({"phishing": "legitimate", "legitimate": "phishing"})
    after, _ = mldata.refit_tld_risk(flipped, is_val)
    assert np.array_equal(before[~is_val], after[~is_val])  # fit features ignore validation labels
    assert np.array_equal(before[is_val], after[is_val])    # validation encoded with the fit-only table


# ----- metrics, threshold, pipelines --------------------------------------------------------------
def test_choose_threshold_maximises_f1_on_the_given_rows() -> None:
    y = np.array([0, 0, 0, 0, 1, 1, 1, 1])
    p = np.array([0.1, 0.2, 0.3, 0.65, 0.6, 0.7, 0.8, 0.9])
    threshold, f1 = mlmetrics.choose_threshold(y, p)
    assert threshold == pytest.approx(0.6) and f1 == pytest.approx(f1_score(y, p >= 0.6))


def test_classification_metrics_report_support_and_normalised_confusion() -> None:
    y = np.array([0] * 8 + [1] * 3 + [2] * 1)
    pred = np.array([0] * 7 + [1] + [1, 1, 0] + [2])
    proba = np.eye(3)[pred] * 0.8 + 0.2 / 3
    m = mlmetrics.classification_metrics(y, pred, proba, ["Benign", "DoS/DDoS", "PortScan"])
    assert [c["support"] for c in m["per_class"]] == [8, 3, 1]
    assert m["macro_f1"] == pytest.approx(f1_score(y, pred, average="macro"))
    assert m["weighted_f1"] == pytest.approx(f1_score(y, pred, average="weighted"))
    assert m["confusion"]["counts"][1] == [1, 2, 0]
    assert all(sum(row) == pytest.approx(1.0) for row in m["confusion"]["normalised"])
    assert m["pr_auc"] is not None and all(c["pr_auc"] is not None for c in m["per_class"])


def test_only_logistic_regression_is_scaled_and_class_weights_are_applied() -> None:
    lr = algorithms.build_pipeline("logreg", 1, class_weights=True)
    rf = algorithms.build_pipeline("random_forest", 1, class_weights=True)
    xgb = algorithms.build_pipeline("xgboost", 1, class_weights=True)
    assert [n for n, _ in lr.steps] == ["imputer", "scaler", "model"]
    assert [n for n, _ in rf.steps] == [n for n, _ in xgb.steps] == ["imputer", "model"]
    assert lr.named_steps["model"].class_weight == "balanced" and rf.named_steps["model"].class_weight == "balanced"
    assert algorithms.build_pipeline("random_forest", 1, class_weights=False).named_steps["model"].class_weight is None
    w = algorithms.sample_weights(np.array([0] * 90 + [1] * 10), class_weights=True)
    assert w[:90].sum() == pytest.approx(w[90:].sum())  # the rare class weighs as much in total


def test_random_forest_in_batches_equals_one_single_fit() -> None:
    """Growing the forest 20 trees at a time (for progress/cancel) must not change the model."""
    df = _network_frame({"Benign": 300, "DoS/DDoS": 100}, seed=9)
    X, y = df[NET_FEATURES], (df["label"] != "Benign").to_numpy().astype(int)
    batched = algorithms.build_pipeline("random_forest", 3, True)
    algorithms.fit_pipeline(batched, "random_forest", X, y, True, lambda f: None, lambda: None)
    single = algorithms.build_pipeline("random_forest", 3, True)
    single.set_params(model__warm_start=False).fit(X, y)
    assert np.array_equal(batched.predict_proba(X), single.predict_proba(X))


# ----- end to end -------------------------------------------------------------------------------
def test_network_experiment_trains_three_models_with_full_metrics(client, wait_for_job, network_fs, settings) -> None:
    job, exp = _train(client, wait_for_job, {"feature_set_id": network_fs, "algorithms": ["logreg", "random_forest", "xgboost"],
                                             "benign_cap": 1000, "seed": 42})
    assert job["status"] == "succeeded", job
    assert [r["status"] for r in exp["runs"]] == ["succeeded"] * 3
    report = exp["report"]
    assert report["cap"]["after"] == 1000 and report["rows"]["fit"]["PortScan"] == report["rows"]["fit_before_cap"]["PortScan"]
    assert report["rows"]["test"] == {"Benign": 600, "DoS/DDoS": 160, "BruteForce": 60, "PortScan": 50}  # never sampled
    assert all(c["passed"] for c in report["checks"]) and {c["id"] for c in report["checks"]} >= {
        "val_before_fit", "cap_dropped_attacks", "test_not_scored"}

    run = client.get(f"/api/runs/{exp['runs'][1]['id']}").json()  # Random Forest
    test = run["metrics"]["test"]
    assert [c["class"] for c in test["per_class"]] == NET_CLASSES
    assert sum(c["support"] for c in test["per_class"]) == 870
    for key in ("macro_f1", "weighted_f1", "accuracy", "pr_auc", "confusion"):
        assert test[key] is not None
    assert run["metrics"]["model_size_bytes"] > 0 and run["metrics"]["inference_ms_per_1000"] > 0
    assert run["metrics"]["feature_importance"][0]["feature"] in NET_FEATURES
    assert run["threshold"] is None  # multiclass: argmax, no threshold
    assert 0.5 <= test["roc_auc"] <= 1 and all(c["roc_auc"] is not None for c in test["per_class"])
    assert set(test["curves"]) == set(NET_CLASSES)  # one-vs-rest curve per class
    roc = test["curves"]["PortScan"]["roc"]
    assert len(roc) <= mlmetrics.CURVE_POINTS and roc[0] == [0.0, 0.0] and roc[-1] == [1.0, 1.0]
    assert "curves" not in run["metrics"]["validation"]  # only the test split stores curves

    folder = settings.data_dir / "models" / "runs" / str(run["id"])
    meta = json.loads((folder / "metadata.json").read_text(encoding="utf-8"))
    assert meta["feature_names"] == NET_FEATURES and meta["classes"] == NET_CLASSES and meta["seed"] == 42
    assert meta["feature_set_id"] == network_fs and meta["metrics"]["test"]["macro_f1"] == test["macro_f1"]


def test_url_experiment_ablation_threshold_and_extra_test(client, wait_for_job, url_fs) -> None:
    job, exp = _train(client, wait_for_job, {"feature_set_id": url_fs, "algorithms": ["logreg", "random_forest", "xgboost"]})
    assert job["status"] == "succeeded", job
    assert len(exp["runs"]) == 6 and all(r["status"] == "succeeded" for r in exp["runs"])
    without = [r for r in exp["runs"] if r["variant"] == "without_subdomain_count"]
    assert len(without) == 3 and all(r["n_features"] == len(URL_FEATURES) - 1 for r in without)
    assert [row["algorithm"] for row in exp["ablation"]] == ["logreg", "random_forest", "xgboost"]
    assert all(row["drop"] == pytest.approx(row["with_feature"] - row["without_feature"]) for row in exp["ablation"])
    assert exp["report"]["checks"][0]["id"] == "fit_val_domain_overlap" and exp["report"]["checks"][0]["passed"]

    run = client.get(f"/api/runs/{without[0]['id']}").json()
    assert "subdomain_count" not in run["feature_names"]
    assert 0 < run["threshold"] < 1
    extra = run["metrics"]["extra_test"]
    assert extra["name"] == "SyntheticPhish" and 0 <= extra["recall"] <= 1 and "indicative" in extra["note"]


def test_same_config_reproduces_metrics(client, wait_for_job, network_fs) -> None:
    body = {"feature_set_id": network_fs, "algorithms": ["logreg", "random_forest", "xgboost"], "benign_cap": 1000, "seed": 7}
    scores = []
    for _ in range(2):
        job, exp = _train(client, wait_for_job, body)
        assert job["status"] == "succeeded", job
        scores.append([r["macro_f1"] for r in exp["runs"]])
    assert np.allclose(scores[0], scores[1], atol=0.001), scores


def test_bundle_reloads_and_refuses_mismatched_input(client, wait_for_job, network_fs, settings) -> None:
    _, exp = _train(client, wait_for_job, {"feature_set_id": network_fs, "algorithms": ["xgboost"], "benign_cap": 1000})
    pipeline, meta = bundle.load_bundle(settings.data_dir / "models" / "runs" / str(exp["runs"][0]["id"]))
    rows = _network_frame({"Benign": 5, "PortScan": 5}, seed=11)
    shuffled = rows[["label", *reversed(NET_FEATURES)]]  # other order + an extra column: fine
    names, proba = bundle.predict(pipeline, meta, shuffled)
    assert len(names) == 10 and set(names) <= set(NET_CLASSES) and proba.shape == (10, 4)
    with pytest.raises(ValueError, match="lacks 1: SYN Flag Count"):
        bundle.check_input(rows.drop(columns=["SYN Flag Count"]), meta)


def test_test_split_is_read_once_and_only_after_the_threshold(client, wait_for_job, url_fs, monkeypatch) -> None:
    events: list[str] = []
    real_fit, real_threshold, real_load_test = algorithms.fit_pipeline, mlmetrics.choose_threshold, mldata.load_test

    def fit(*args, **kwargs):
        events.append("fit")
        return real_fit(*args, **kwargs)

    def threshold(y_val, proba):
        events.append(f"threshold:{len(y_val)}")
        return real_threshold(y_val, proba)

    def load_test(*args, **kwargs):
        events.append("load_test")
        return real_load_test(*args, **kwargs)

    monkeypatch.setattr(algorithms, "fit_pipeline", fit)
    monkeypatch.setattr(mlmetrics, "choose_threshold", threshold)
    monkeypatch.setattr(mldata, "load_test", load_test)
    job, exp = _train(client, wait_for_job, {"feature_set_id": url_fs, "algorithms": ["logreg", "random_forest"],
                                             "ablation": False})
    assert job["status"] == "succeeded", job
    n_val = sum(exp["report"]["rows"]["validation"].values())
    assert events == ["fit", f"threshold:{n_val}", "load_test", "fit", f"threshold:{n_val}"]


def test_cancel_stops_cleanly_and_blocks_a_second_experiment(client, wait_for_job, network_fs, settings, monkeypatch) -> None:
    started_fit = threading.Event()

    def slow_fit(pipeline, algorithm, X, y, class_weights, on_progress, check_cancelled):
        started_fit.set()
        while True:  # a "fit" that only ends when Cancel is pressed
            check_cancelled()
            time.sleep(0.05)

    monkeypatch.setattr(algorithms, "fit_pipeline", slow_fit)
    body = {"feature_set_id": network_fs, "algorithms": ["random_forest", "xgboost"], "benign_cap": 1000}
    started = client.post("/api/experiments", json=body).json()
    assert started_fit.wait(30)
    second = client.post("/api/experiments", json=body)
    assert second.status_code == 409 and "still training" in second.json()["detail"]

    assert client.post(f"/api/jobs/{started['job_id']}/cancel").status_code == 200
    job = wait_for_job(started["job_id"], lambda j: j["status"] in FINISHED, 30)
    assert job["status"] == "cancelled"
    exp = client.get(f"/api/experiments/{started['experiment_id']}").json()
    assert [r["status"] for r in exp["runs"]] == ["cancelled", "cancelled"]
    assert not any((settings.data_dir / "models" / "runs" / str(r["id"])).exists() for r in exp["runs"])


def test_compare_needs_two_to_four_finished_runs_of_one_task(client, wait_for_job, network_fs, url_fs) -> None:
    _, net = _train(client, wait_for_job, {"feature_set_id": network_fs, "algorithms": ["logreg", "xgboost"], "benign_cap": 1000})
    _, url = _train(client, wait_for_job, {"feature_set_id": url_fs, "algorithms": ["logreg"], "ablation": False})
    a, b = (r["id"] for r in net["runs"])
    ok = client.get(f"/api/runs/compare?ids={a},{b}")
    assert ok.status_code == 200 and [r["id"] for r in ok.json()] == [a, b]
    assert client.get(f"/api/runs/compare?ids={a}").status_code == 400
    assert client.get(f"/api/runs/compare?ids={a},{b},{a + 100},{a + 101},{a + 102}").status_code == 400
    mixed = client.get(f"/api/runs/compare?ids={a},{url['runs'][0]['id']}")
    assert mixed.status_code == 400 and "same task" in mixed.json()["detail"]


def test_bad_requests_are_refused_with_a_message(client, network_fs) -> None:
    assert client.post("/api/experiments", json={"feature_set_id": 99999, "algorithms": ["logreg"]}).status_code == 404
    r = client.post("/api/experiments", json={"feature_set_id": network_fs, "algorithms": []})
    assert r.status_code == 422 and "algorithms" in r.json()["detail"]
    r = client.post("/api/experiments", json={"feature_set_id": network_fs, "algorithms": ["svm"]})
    assert r.status_code == 422
    options = client.get("/api/training/options").json()
    assert {a["id"] for a in options["algorithms"]} == {"logreg", "random_forest", "xgboost", "isolation_forest"}
    assert next(a for a in options["algorithms"] if a["id"] == "isolation_forest")["tasks"] == ["network"]
    assert options["defaults"]["benign_cap"] == 300_000


def test_deleting_the_dataset_removes_experiments_and_model_files(client, wait_for_job, settings) -> None:
    fs_id = _register("network", settings.data_dir / "synthetic" / "net-delete", {
        "train": _network_frame({"Benign": 300, "DoS/DDoS": 80, "BruteForce": 40, "PortScan": 40}, seed=21),
        "test": _network_frame({"Benign": 100, "DoS/DDoS": 30, "BruteForce": 20, "PortScan": 20}, seed=22, day_offset=1)},
        NET_FEATURES, {"classes": NET_CLASSES})
    job, exp = _train(client, wait_for_job, {"feature_set_id": fs_id, "algorithms": ["logreg"], "benign_cap": None})
    assert job["status"] == "succeeded", job
    folder = settings.data_dir / "models" / "runs" / str(exp["runs"][0]["id"])
    assert folder.exists()
    with SessionLocal() as session:
        dataset_id = session.get(DatasetVersion, session.get(FeatureSet, fs_id).dataset_version_id).dataset_id
    assert client.delete(f"/api/datasets/{dataset_id}").status_code == 204
    assert not folder.exists()
    assert client.get(f"/api/experiments/{exp['id']}").status_code == 404


# ----- Isolation Forest (anomaly detector) ----------------------------------------------------
def test_curve_points_are_thinned_and_detection_rates_count_flags_per_class() -> None:
    rng = np.random.default_rng(0)
    y = rng.integers(0, 2, 10_000).astype(bool)
    pts = mlmetrics.curve_points(y, rng.random(10_000) + y)
    assert len(pts["roc"]) <= mlmetrics.CURVE_POINTS and len(pts["pr"]) <= mlmetrics.CURVE_POINTS
    assert mlmetrics.curve_points(np.ones(5, dtype=bool), np.arange(5.0)) is None  # one class only
    rows = mlmetrics.detection_by_class(np.array([0, 0, 1, 1, 1, 2]), np.array([0, 1, 1, 1, 0, 0]), ["B", "X", "Y"])
    assert [(r["class"], r["rows"], r["flagged"], r["rate"]) for r in rows] == [
        ("B", 2, 1, 0.5), ("X", 3, 2, pytest.approx(0.666667)), ("Y", 1, 0, 0.0)]


def test_isolation_forest_learns_benign_only_and_reports_detection_per_attack(
        client, wait_for_job, network_fs, settings, monkeypatch) -> None:
    seen: list[int] = []
    real_fit = algorithms.fit_pipeline

    def fit(pipeline, algorithm, X, y, *args, **kwargs):
        seen.append(len(X))
        return real_fit(pipeline, algorithm, X, y, *args, **kwargs)

    monkeypatch.setattr(algorithms, "fit_pipeline", fit)
    job, exp = _train(client, wait_for_job, {"feature_set_id": network_fs, "algorithms": ["isolation_forest"],
                                             "benign_cap": 1000, "anomaly_percentile": 95})
    assert job["status"] == "succeeded", job
    assert seen == [exp["report"]["rows"]["fit"]["Benign"]]  # Benign rows only, no attack row
    run = client.get(f"/api/runs/{exp['runs'][0]['id']}").json()
    assert run["kind"] == "anomaly" and run["classes"] == ["Benign", "Attack"]
    m = run["metrics"]
    assert "95th percentile" in m["threshold_rule"] and run["threshold"] is not None
    detection = {d["class"]: d for d in m["detection_by_class"]}
    assert set(detection) == set(NET_CLASSES) and detection["PortScan"]["rows"] == 50
    # the Benign "detection rate" is the false-alarm rate: near the 5 % budget chosen on validation
    assert detection["Benign"]["rate"] < 0.2
    assert m["test"]["confusion"]["labels"] == ["Benign", "Attack"] and "Attack" in m["test"]["curves"]
    assert m["feature_importance"] == [] and m["fit_macro_f1"] is None

    pipeline, meta = bundle.load_bundle(settings.data_dir / "models" / "runs" / str(run["id"]))
    assert meta["kind"] == "anomaly" and meta["classes"] == ["Benign", "Attack"]
    names, scores = bundle.predict(pipeline, meta, _network_frame({"Benign": 5, "PortScan": 5}, seed=12))
    assert set(names) <= {"Benign", "Attack"} and scores.shape == (10, 2)


def test_isolation_forest_is_refused_for_urls_and_not_compared_with_classifiers(
        client, wait_for_job, network_fs, url_fs) -> None:
    r = client.post("/api/experiments", json={"feature_set_id": url_fs, "algorithms": ["isolation_forest"]})
    assert r.status_code == 400 and "Isolation Forest" in r.json()["detail"]
    _, exp = _train(client, wait_for_job, {"feature_set_id": network_fs, "algorithms": ["xgboost", "isolation_forest"],
                                           "benign_cap": 1000})
    a, b = (r["id"] for r in exp["runs"])
    mixed = client.get(f"/api/runs/compare?ids={a},{b}")
    assert mixed.status_code == 400 and "anomaly" in mixed.json()["detail"]
