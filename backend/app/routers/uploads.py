"""Chunked upload endpoints: init -> PUT chunk (repeated) -> complete (starts the ingest job)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from app.db import get_session
from app.jobs import runner
from app.models.dataset import Dataset
from app.schemas.dataset import StartedOut, UploadChunkOut, UploadCompleteIn, UploadInitIn, UploadInitOut
from app.services import uploads
from app.services.uploads import UploadError

router = APIRouter(prefix="/uploads", tags=["uploads"])


def _call(fn, *args):  # type: ignore[no-untyped-def]
    """Turn service errors into the API's {"detail": ...} answers."""
    try:
        return fn(*args)
    except UploadError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/init", response_model=UploadInitOut, status_code=201)
def init_upload(body: UploadInitIn) -> dict:
    return _call(uploads.init_upload, body.filename, body.size_bytes)


@router.put("/{upload_id}/chunk", response_model=UploadChunkOut)
async def put_chunk(upload_id: str, request: Request, index: int = Query(ge=0)) -> dict:
    # The body is the raw bytes of one chunk (Content-Type: application/octet-stream).
    data = await request.body()
    return _call(uploads.write_chunk, upload_id, index, data)


@router.post("/{upload_id}/complete", response_model=StartedOut, status_code=201)
def complete_upload(
    upload_id: str, body: UploadCompleteIn | None = None, session: Session = Depends(get_session)
) -> StartedOut:
    path, meta = _call(uploads.complete_upload, upload_id)
    name = (body.name if body else None) or path.stem
    ds = Dataset(
        name=name,
        source="upload",
        provenance={
            "origin": "upload",
            "upload_id": upload_id,
            "original_filename": meta["filename"],
            "size_bytes": meta["size_bytes"],
        },
    )
    session.add(ds)
    session.commit()
    job = runner.submit("ingest_dataset", {"dataset_id": ds.id, "path": str(path)})
    ds.job_id = job.id
    session.commit()
    return StartedOut(dataset_id=ds.id, job_id=job.id)


@router.delete("/{upload_id}", status_code=204)
def abort_upload(upload_id: str) -> None:
    """The user cancelled an upload that was still sending chunks."""
    _call(uploads.delete_upload, upload_id)
