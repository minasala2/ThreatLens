"""Chunked uploads: the browser sends a big file as numbered 10 MB pieces.

Why chunks? One 300 MB HTTP request is fragile (a hiccup restarts everything) and the server
would hold it all in memory. With chunks each request is small, progress is easy to show, and
a failed piece can simply be sent again.

Each upload gets a folder `data/uploads/<upload_id>/` holding `meta.json` (what we expect and
what has arrived) and the file being assembled.
"""

from __future__ import annotations

import json
import re
import shutil
import threading
import uuid
from pathlib import Path
from typing import Any

from app.config import get_settings

ALLOWED_SUFFIXES = {".csv", ".parquet", ".zip", ".eml"}
_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_UNSAFE_CHARS = re.compile(r"[^A-Za-z0-9._()\- ]+")
_lock = threading.Lock()  # meta.json is read-modify-written; one request at a time


class UploadError(ValueError):
    """Bad upload request; the message is shown to the user."""


def safe_filename(name: str) -> str:
    """Keep only the last path part and harmless characters ("../../x.csv" -> "x.csv")."""
    base = Path(name.replace("\\", "/")).name
    cleaned = _UNSAFE_CHARS.sub("_", base).strip(" .")
    return cleaned[-150:] or "upload"


def upload_dir(upload_id: str) -> Path:
    # The id goes into a path, so it must be exactly 32 hex characters: no "..", no slashes.
    if not _ID_RE.match(upload_id):
        raise UploadError("Invalid upload id.")
    return get_settings().data_dir / "uploads" / upload_id


def _read_meta(upload_id: str) -> dict[str, Any]:
    meta_path = upload_dir(upload_id) / "meta.json"
    if not meta_path.exists():
        raise FileNotFoundError(f"Upload {upload_id} not found.")
    return json.loads(meta_path.read_text(encoding="utf-8"))


def _write_meta(upload_id: str, meta: dict[str, Any]) -> None:
    (upload_dir(upload_id) / "meta.json").write_text(json.dumps(meta), encoding="utf-8")


def file_path(upload_id: str, meta: dict[str, Any]) -> Path:
    return upload_dir(upload_id) / meta["filename"]


def init_upload(filename: str, size_bytes: int) -> dict[str, Any]:
    settings = get_settings()
    name = safe_filename(filename)
    suffix = Path(name).suffix.lower()
    if suffix not in ALLOWED_SUFFIXES:
        raise UploadError(f"'{suffix or name}' files are not accepted. Use .csv, .parquet, .zip or .eml.")
    if size_bytes <= 0:
        raise UploadError("The file is empty.")
    if size_bytes > settings.max_upload_bytes:
        raise UploadError(
            f"The file is {size_bytes / 1024**3:.2f} GB; the upload limit is "
            f"{settings.max_upload_bytes / 1024**3:.2f} GB. Use 'Local path' for bigger datasets."
        )
    chunk = settings.upload_chunk_bytes
    upload_id = uuid.uuid4().hex
    folder = upload_dir(upload_id)
    folder.mkdir(parents=True)
    meta = {
        "upload_id": upload_id,
        "filename": name,
        "size_bytes": size_bytes,
        "chunk_bytes": chunk,
        "total_chunks": -(-size_bytes // chunk),  # ceiling division
        "received": 0,  # chunks arrive in order, so a count is enough
        "completed": False,
    }
    (folder / name).touch()
    _write_meta(upload_id, meta)
    return meta


def write_chunk(upload_id: str, index: int, data: bytes) -> dict[str, Any]:
    with _lock:
        meta = _read_meta(upload_id)
        if meta["completed"]:
            raise UploadError("This upload is already complete.")
        if not 0 <= index < meta["total_chunks"]:
            raise UploadError(f"Chunk {index} is out of range (0-{meta['total_chunks'] - 1}).")
        if index > meta["received"]:
            raise UploadError(f"Chunk {index} arrived before chunk {meta['received']}; send them in order.")
        is_last = index == meta["total_chunks"] - 1
        expected = meta["size_bytes"] - index * meta["chunk_bytes"] if is_last else meta["chunk_bytes"]
        if len(data) != expected:
            raise UploadError(f"Chunk {index} has {len(data):,} bytes; expected {expected:,}.")
        # Writing at the chunk's own offset makes a re-sent chunk harmless.
        with file_path(upload_id, meta).open("r+b") as fh:
            fh.seek(index * meta["chunk_bytes"])
            fh.write(data)
        meta["received"] = max(meta["received"], index + 1)
        _write_meta(upload_id, meta)
        return meta


def complete_upload(upload_id: str) -> tuple[Path, dict[str, Any]]:
    with _lock:
        meta = _read_meta(upload_id)
        if meta["received"] != meta["total_chunks"]:
            raise UploadError(
                f"Only {meta['received']} of {meta['total_chunks']} chunks arrived; the upload is incomplete."
            )
        path = file_path(upload_id, meta)
        if path.stat().st_size != meta["size_bytes"]:
            raise UploadError("The assembled file has the wrong size; please upload it again.")
        meta["completed"] = True
        _write_meta(upload_id, meta)
        return path, meta


def delete_upload(upload_id: str) -> None:
    shutil.rmtree(upload_dir(upload_id), ignore_errors=True)
