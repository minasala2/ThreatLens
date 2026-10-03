"""Zip-slip and zip-bomb protection (acceptance criterion), plus .eml parsing."""

from pathlib import Path

import pytest

from app.services.archive import UnsafeArchiveError, parse_eml, safe_extract_zip
from app.services.uploads import UploadError, safe_filename, upload_dir
from tests.helpers import make_zip

LIMIT = 10 * 1024 * 1024
RATIO = 200


def _zip(tmp_path: Path, entries: dict[str, bytes]) -> Path:
    path = tmp_path / "in.zip"
    path.write_bytes(make_zip(entries))
    return path


@pytest.mark.parametrize(
    "evil_name",
    ["../evil.csv", "a/../../evil.csv", "/tmp/evil.csv", "C:/Windows/evil.csv", "..\\evil.csv", "C:evil.csv"],
)
def test_zip_slip_is_refused_and_nothing_is_written(tmp_path: Path, evil_name: str) -> None:
    archive = _zip(tmp_path, {"ok.csv": b"a,b\n1,2\n", evil_name: b"x,y\n1,2\n"})
    target = tmp_path / "work" / "out"
    with pytest.raises(UnsafeArchiveError, match="unsafe path"):
        safe_extract_zip(archive, target, LIMIT, RATIO)
    assert not target.exists()  # partial extraction was cleaned up
    assert not (tmp_path / "work" / "evil.csv").exists()
    assert not (tmp_path / "evil.csv").exists()


def test_zip_bomb_by_compression_ratio(tmp_path: Path) -> None:
    archive = _zip(tmp_path, {"bomb.csv": b"0" * (5 * 1024 * 1024)})  # 5 MB of zeros -> a few KB
    with pytest.raises(UnsafeArchiveError, match="zip bomb"):
        safe_extract_zip(archive, tmp_path / "out", LIMIT, RATIO)


def test_zip_bomb_by_total_size(tmp_path: Path) -> None:
    archive = _zip(tmp_path, {"a.csv": b"a,b\n" + b"1,2\n" * 1000})
    with pytest.raises(UnsafeArchiveError, match="limit"):
        safe_extract_zip(archive, tmp_path / "out", max_total_bytes=500, max_ratio=RATIO)
    assert not (tmp_path / "out").exists()


def test_nested_zip_is_refused(tmp_path: Path) -> None:
    archive = _zip(tmp_path, {"inner.zip": make_zip({"a.csv": b"a\n1\n"})})
    with pytest.raises(UnsafeArchiveError, match="zips inside zips"):
        safe_extract_zip(archive, tmp_path / "out", LIMIT, RATIO)


def test_normal_zip_extracts_data_files_and_skips_junk(tmp_path: Path) -> None:
    archive = _zip(
        tmp_path,
        {
            "day1/a.csv": b"a,b\n1,2\n",
            "b.eml": b"Subject: hi\n\nbody\n",
            "readme.txt": b"not data",
            "__MACOSX/day1/._a.csv": b"junk",
        },
    )
    files = safe_extract_zip(archive, tmp_path / "out", LIMIT, RATIO)
    names = sorted(p.relative_to((tmp_path / "out").resolve()).as_posix() for p in files)
    assert names == ["b.eml", "day1/a.csv"]


def test_zip_without_data_files(tmp_path: Path) -> None:
    archive = _zip(tmp_path, {"readme.txt": b"hello"})
    with pytest.raises(ValueError, match="no .csv"):
        safe_extract_zip(archive, tmp_path / "out", LIMIT, RATIO)


def test_not_a_zip(tmp_path: Path) -> None:
    fake = tmp_path / "fake.zip"
    fake.write_bytes(b"this is not a zip")
    with pytest.raises(ValueError, match="not a valid zip"):
        safe_extract_zip(fake, tmp_path / "out", LIMIT, RATIO)


def test_upload_names_and_ids_cannot_escape_the_upload_folder() -> None:
    assert safe_filename("../../app/main.csv") == "main.csv"
    assert safe_filename("C:\\Windows\\evil.csv") == "evil.csv"
    with pytest.raises(UploadError):
        upload_dir("../../etc")


def test_parse_eml_prefers_plain_text(tmp_path: Path) -> None:
    eml = tmp_path / "m.eml"
    eml.write_bytes(
        b"From: Bank <no-reply@bank.example>\nTo: you@example.com\nSubject: Verify your account\n"
        b"MIME-Version: 1.0\nContent-Type: multipart/alternative; boundary=XX\n\n"
        b"--XX\nContent-Type: text/plain; charset=utf-8\n\nPlease verify now.\n"
        b"--XX\nContent-Type: text/html; charset=utf-8\n\n<p>Please <b>verify</b></p>\n--XX--\n"
    )
    row = parse_eml(eml)
    assert row["subject"] == "Verify your account"
    assert row["body"] == "Please verify now."
    assert "bank.example" in row["from"]
