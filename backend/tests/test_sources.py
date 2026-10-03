"""Free-source imports and the phishing URL builder.

The internet is replaced by `fake_download`, which writes small realistic files, so the tests
run offline and never hit the real services. The code path is otherwise the real one.
"""

from pathlib import Path

import pytest

from app.services import sources
from app.services.phishing_builder import normalise_url
from app.services.sources import SourceError
from tests.helpers import make_zip

OPENPHISH = "http://login-paypa1.example/verify\nHTTP://Bank.Example:80/login#top\nhttps://shared.example/\n\n"
PHISHTANK = (
    "phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target\n"
    "1,http://bank.example/login,http://www.phishtank.com/x,2026-10-03T18:48:17+00:00,yes,2026-10-03T19:01:46+00:00,yes,Other\n"
    "2,https://mail-verify.example/a?u=1,http://www.phishtank.com/y,2026-10-03T18:40:41+00:00,yes,2026-10-03T18:51:13+00:00,yes,Other\n"
)
TRANCO = "".join(f"{i},site{i}.example\n" for i in range(1, 11)) + "11,shared.example\n"
URLHAUS = (
    "################################################################\n"
    "# abuse.ch URLhaus Database Dump (CSV - recent URLs)           #\n"
    "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n"
    '"1","2026-10-03 10:00:00","http://1.2.3.4/bin.sh","online","2026-10-03","malware_download","elf","https://urlhaus.abuse.ch/url/1/","x"\n'
)


@pytest.fixture
def calls(monkeypatch) -> list[str]:
    """Replace the real downloader; remember which URLs were requested."""
    seen: list[str] = []

    def fake_download(url: str, dest: Path, *, source: str, progress, cancel) -> dict:
        seen.append(url)
        if source == "phishtank" and "FORBIDDEN" in url:
            raise SourceError(sources.MISSING_KEY_MESSAGES["phishtank"])
        body = {
            "openphish": OPENPHISH.encode(),
            "phishtank": PHISHTANK.encode(),
            "tranco": make_zip({"top-1m.csv": TRANCO.encode()}),
            "urlhaus": URLHAUS.encode(),
        }[source]
        dest.write_bytes(body)
        progress(1.0)
        return {"bytes": len(body), "final_host": "test.local"}

    monkeypatch.setattr(sources, "download", fake_download)
    monkeypatch.setattr(sources, "_tranco_list_id", lambda: "TEST1")
    return seen


def _import(client, run_started, source: str, **body) -> dict:
    r = client.post(f"/api/datasets/import/{source}", json=body)
    assert r.status_code == 201, r.text
    job, ds = run_started(r.json())
    assert job["status"] == "succeeded", job
    return ds


def test_openphish_import_is_real_feed_data_with_provenance(client, run_started, calls) -> None:
    ds = _import(client, run_started, "openphish")
    assert calls == ["https://openphish.com/feed.txt"]
    assert ds["rows"] == 3  # blank lines ignored, nothing invented
    assert (ds["type"], ds["preset"], ds["label_column"]) == ("phishing_url", "phishing-url", "label")
    prov = ds["provenance"]
    assert prov["source"] == "openphish" and prov["row_count"] == 3
    assert prov["downloaded_at"] and "licence" in prov and prov["url"] == "https://openphish.com/feed.txt"
    preview = client.get(f"/api/datasets/{ds['id']}/preview").json()
    assert preview["columns"][:4] == ["url", "label", "source", "collected_at"]
    assert {row[1] for row in preview["rows"]} == {"phishing"}


def test_tranco_top_n(client, run_started, calls) -> None:
    ds = _import(client, run_started, "tranco", limit=5)
    assert ds["rows"] == 5 and ds["name"] == "Tranco top sites top 5"
    assert ds["provenance"]["tranco_list_id"] == "TEST1" and ds["provenance"]["top_n"] == 5
    rows = client.get(f"/api/datasets/{ds['id']}/preview").json()["rows"]
    assert rows[0][:2] == ["https://site1.example/", "legitimate"]


def test_tranco_limit_is_capped(client, calls) -> None:
    r = client.post("/api/datasets/import/tranco", json={"limit": 2_000_000})
    assert r.status_code == 422


def test_urlhaus_without_key_gives_instructions_not_a_crash(client, calls) -> None:
    client.delete("/api/settings/api-keys/urlhaus")
    r = client.post("/api/datasets/import/urlhaus", json={})
    assert r.status_code == 400
    assert "auth.abuse.ch" in r.json()["detail"] and "Settings" in r.json()["detail"]
    assert calls == []  # no job, no download attempted
    urlhaus = next(s for s in client.get("/api/datasets/sources").json() if s["id"] == "urlhaus")
    assert urlhaus["key"] == "required" and urlhaus["key_configured"] is False


def test_urlhaus_with_key_never_leaks_the_key(client, run_started, wait_for_job, calls) -> None:
    secret = "SECRETKEY12345"
    assert client.put("/api/settings/api-keys/urlhaus", json={"value": secret}).status_code == 200
    try:
        ds = _import(client, run_started, "urlhaus")
        assert secret in calls[0]  # the real request needs it...
        assert secret not in str(ds)  # ...but it is not stored in provenance or anywhere in the API
        job = client.get(f"/api/jobs/{ds['job_id']}").json()
        assert secret not in str(job)
        assert ds["provenance"]["warning"].startswith("MALWARE")
        assert client.get(f"/api/datasets/{ds['id']}/preview").json()["rows"][0][1] == "malicious_other"
    finally:
        client.delete("/api/settings/api-keys/urlhaus")


def test_phishtank_without_key_and_refused(client, run_started, calls, monkeypatch) -> None:
    ds = _import(client, run_started, "phishtank")
    assert calls[-1] == "https://data.phishtank.com/data/online-valid.csv"
    assert ds["rows"] == 2 and ds["provenance"]["used_key"] is False

    # If PhishTank refuses, the user gets the how-to-get-a-key message and the fallback.
    monkeypatch.setitem(sources.SOURCES["phishtank"], "public_url", "https://data.phishtank.com/FORBIDDEN")
    r = client.post("/api/datasets/import/phishtank", json={})
    job, failed = run_started(r.json())
    assert job["status"] == "failed"
    assert "Settings > API keys" in failed["error"] and "OpenPhish" in failed["error"]


def test_unknown_source(client) -> None:
    assert client.post("/api/datasets/import/kaggle", json={}).status_code == 404


def test_build_phishing_url_dataset(client, run_started, calls) -> None:
    openphish = _import(client, run_started, "openphish")
    phishtank = _import(client, run_started, "phishtank")
    tranco = _import(client, run_started, "tranco")
    r = client.post(
        "/api/datasets/build-phishing-urls",
        json={"phishing_dataset_ids": [openphish["id"], phishtank["id"]], "benign_dataset_id": tranco["id"], "ratio": 1},
    )
    assert r.status_code == 201, r.text
    job, ds = run_started(r.json())
    assert job["status"] == "succeeded", job
    stats = ds["provenance"]["stats"]
    # 3 OpenPhish + 2 PhishTank = 5; "HTTP://Bank.Example:80/login#top" == "http://bank.example/login"
    assert stats["phishing_in"] == 5 and stats["phishing_after_dedup"] == 4
    # https://shared.example/ is in both lists -> removed from both
    assert stats["conflicting_removed"] == 1
    assert stats["phishing_out"] == 3 and stats["benign_out"] == 3  # 1:1
    assert any("home-page" in w for w in ds["provenance"]["warnings"])
    assert {i["role"] for i in ds["provenance"]["built_from"]} == {"phishing", "benign"}

    preview = client.get(f"/api/datasets/{ds['id']}/preview").json()
    assert preview["columns"] == ["url", "label", "source", "collected_at"]
    labels = client.get(f"/api/datasets/{ds['id']}/profile").json()["labels"]
    assert labels["counts"] == {"phishing": 3, "legitimate": 3}  # the label chart shows both classes


def test_builder_rejects_wrong_inputs(client, run_started, calls) -> None:
    tranco = _import(client, run_started, "tranco")
    same = client.post(
        "/api/datasets/build-phishing-urls",
        json={"phishing_dataset_ids": [tranco["id"]], "benign_dataset_id": tranco["id"]},
    )
    assert same.status_code == 400
    missing = client.post(
        "/api/datasets/build-phishing-urls", json={"phishing_dataset_ids": [999999], "benign_dataset_id": tranco["id"]}
    )
    assert missing.status_code == 400 and "not found" in missing.json()["detail"]


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("HTTP://Example.COM:80/Path?Q=1#frag", "http://example.com/Path?Q=1"),
        ("https://example.com:443", "https://example.com/"),
        ("https://example.com:8443/a", "https://example.com:8443/a"),
        ("  example.com/login ", "http://example.com/login"),
        ("http://user@evil.example/", "http://user@evil.example/"),
        ("", None),
    ],
)
def test_normalise_url(raw: str, expected: str | None) -> None:
    assert normalise_url(raw) == expected
