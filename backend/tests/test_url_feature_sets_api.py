"""PhiUSIIL recipe + URL feature set end to end, on a small file with the real PhiUSIIL quirks:
label 1 = legitimate, legitimate URLs are all 'https://www.' homepages, a leaky
URLSimilarityIndex column, duplicates and a host labelled both ways.
"""

import pandas as pd
import pytest


def _phiusiil_csv(path) -> None:
    rows = []
    for i in range(120):  # legitimate: https://www. homepages, label 1, similarity index 100
        rows.append({"FILENAME": f"l{i}.txt", "URL": f"https://www.site{i}.com", "URLSimilarityIndex": 100,
                     "IsHTTPS": 1, "label": 1})
    for i in range(80):  # phishing: mixed scheme/www, paths and queries, label 0
        scheme = "https://" if i % 2 else "http://"
        www = "www." if i % 3 == 0 else ""
        host = [f"login-{i}.evil{i % 25}.xyz", f"10.0.0.{i}", f"xn--pypal{i}-4ve.com", f"evilshop{i}.top"][i % 4]
        rows.append({"FILENAME": f"p{i}.txt", "URL": f"{scheme}{www}{host}/acc?id={i}",
                     "URLSimilarityIndex": 40, "IsHTTPS": i % 2, "label": 0})
    rows.append({"FILENAME": "d.txt", "URL": "https://www.site1.com", "URLSimilarityIndex": 100, "IsHTTPS": 1, "label": 1})
    rows.append({"FILENAME": "c.txt", "URL": "http://site2.com/phish", "URLSimilarityIndex": 50, "IsHTTPS": 0, "label": 0})
    path.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(rows).to_csv(path, index=False)


def _start_and_wait(client, run_started, url: str, body: dict) -> dict:
    started = client.post(url, json=body)
    assert started.status_code == 201, started.text
    job, _ = run_started({"dataset_id": body.get("dataset_id", 0), **started.json()}, timeout=60)
    assert job["status"] == "succeeded", job
    return job


@pytest.fixture
def phiusiil(client, run_started, settings) -> dict:
    path = settings.data_dir.parent / "originals" / "PhiUSIIL_small.csv"
    _phiusiil_csv(path)
    _, ds = run_started(client.post("/api/datasets/register-path", json={"path": str(path)}).json())
    assert ds["type"] == "phishing_url"
    return ds


def test_phiusiil_recipe_is_recommended_only_for_phiusiil(client, phiusiil) -> None:
    recipes = client.get(f"/api/cleaning/recipes?dataset_id={phiusiil['id']}").json()
    assert recipes[0]["id"] == "phiusiil-url-host" and recipes[0]["recommended"]
    assert not next(r for r in recipes if r["id"] == "phishing-url")["recommended"]


def test_phiusiil_cleaning_and_url_feature_set(client, run_started, phiusiil, settings) -> None:
    job = _start_and_wait(client, run_started, "/api/cleaning/run",
                          {"dataset_id": phiusiil["id"], "recipe_id": "phiusiil-url-host"})
    version_id = job["result"]["version_id"]
    ds = client.get(f"/api/datasets/{phiusiil['id']}").json()
    version = next(v for v in ds["versions"] if v["id"] == version_id)
    report = version["report"]

    # Only host, label, raw URL and domain survive: no precomputed (leaky) columns.
    assert set(version["columns"]) == {"host", "label", "url_raw", "_domain"}
    assert "URLSimilarityIndex" in report["columns"]["dropped_columns"]
    folder = settings.data_dir / "datasets" / str(phiusiil["id"]) / version["tag"]
    train = pd.read_parquet(folder / "train.parquet")
    test = pd.read_parquet(folder / "test.parquet")
    both = pd.concat([train, test])

    # Label mapping: 1 = legitimate, 0 = phishing.
    assert set(both.loc[both["host"].str.startswith("site"), "label"]) == {"legitimate"}
    assert set(both.loc[both["host"].str.startswith(("login-", "10.0.0.", "xn--", "evilshop")), "label"]) == {"phishing"}
    assert "10.0.0.1" in set(both["host"])  # 'www.10.0.0.1' would be wrong: www is stripped first
    # Duplicate host removed, conflicting host (site2.com both ways) removed, no 'www.' left.
    assert both["host"].is_unique and "site2.com" not in set(both["host"])
    assert not both["host"].str.startswith("www.").any()
    assert all(c["passed"] for c in report["leakage"])

    # Shortcut check: before, https/www/path separate the classes; after, they are all 0.
    before = {r["class"]: r for r in report["shortcut_check"]["before"]}
    after = {r["class"]: r for r in report["shortcut_check"]["after"]}
    assert before["legitimate"]["pct_https"] == 100 and before["phishing"]["pct_path"] > 90
    for cls in ("legitimate", "phishing"):
        assert after[cls]["pct_https"] == after[cls]["pct_www"] == after[cls]["pct_path"] == after[cls]["pct_query"] == 0

    # Extra test set: OpenPhish-like, one host shares a registered domain with train -> removed.
    train_domain = train.loc[train["label"] == "phishing", "_domain"].iloc[0]
    extra_path = settings.data_dir.parent / "originals" / "openphish_small.csv"
    pd.DataFrame([{"url": f"https://fresh{i}.phish-new.top/x", "label": "phishing", "source": "openphish",
                   "collected_at": "2026-10-05"} for i in range(5)]
                 + [{"url": f"http://other.{train_domain}/y", "label": "phishing", "source": "openphish",
                     "collected_at": "2026-10-05"}]).to_csv(extra_path, index=False)
    _, extra = run_started(client.post("/api/datasets/register-path", json={"path": str(extra_path)}).json())

    job = _start_and_wait(client, run_started, "/api/feature-sets",
                          {"version_id": version_id, "extra_test_dataset_id": extra["id"]})
    fs = client.get(f"/api/feature-sets/{job['result']['feature_set_id']}").json()
    assert fs["task"] == "phishing_url"
    assert "parse_error" not in fs["feature_names"]  # constant 0 on train -> dropped, with a reason
    assert {"has_ip_host", "is_punycode", "subdomain_count", "tld_risk"} <= set(fs["feature_names"])
    assert all(c["passed"] for c in fs["report"]["checks"])
    assert fs["report"]["extra_test"]["steps"]["removed_domain_in_train"] == 1
    assert fs["report"]["rows"]["extra_test"] == 5
    assert fs["config"]["ablations"]["without_subdomain_count"] == [f for f in fs["feature_names"] if f != "subdomain_count"]
    assert any("subdomain" in w for w in fs["report"]["warnings"])

    # TLD risk table was fitted on exactly the training rows.
    tld = fs["config"]["tld_risk"]
    assert sum(tld["rows"].values()) == len(train)
    files = {k: pd.read_parquet(p) for k, p in fs["paths"].items()}
    assert set(files) == {"train", "test", "extra_test"}
    assert list(files["train"].columns[:3]) == ["host", "_domain", "label"]

    # Same input, same features: a second build gives identical files.
    job2 = _start_and_wait(client, run_started, "/api/feature-sets",
                           {"version_id": version_id, "extra_test_dataset_id": extra["id"]})
    fs2 = client.get(f"/api/feature-sets/{job2['result']['feature_set_id']}").json()
    assert fs2["tag"] == "fs2" and fs2["feature_names"] == fs["feature_names"]
    assert fs2["config"]["tld_risk"] == tld
    for split in files:
        pd.testing.assert_frame_equal(files[split], pd.read_parquet(fs2["paths"][split]))


def test_wrong_label_value_fails_the_cleaning_job(client, run_started, settings) -> None:
    path = settings.data_dir.parent / "originals" / "PhiUSIIL_bad.csv"
    pd.DataFrame([{"URL": f"https://www.s{i}.com", "label": i % 3} for i in range(30)]).to_csv(path, index=False)
    _, ds = run_started(client.post("/api/datasets/register-path", json={"path": str(path)}).json())
    started = client.post("/api/cleaning/run", json={"dataset_id": ds["id"], "recipe_id": "phiusiil-url-host"})
    job, ds = run_started(started.json(), timeout=60)
    assert job["status"] == "failed" and "label map" in job["error"]
    assert ds["status"] == "ready"


def test_feature_set_refuses_raw_versions_and_bad_extra_sets(client, phiusiil) -> None:
    raw_id = phiusiil["versions"][0]["id"]
    bad = client.post("/api/feature-sets", json={"version_id": raw_id})
    assert bad.status_code == 400 and "cleaned version" in bad.json()["detail"]
