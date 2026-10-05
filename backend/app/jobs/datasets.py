"""Background jobs of the Dataset Hub: ingest, profile, import from a source, build URL dataset.

Every job receives the id of a Dataset row that the API created *before* starting the job, so
the dataset appears in the GUI table immediately with status "queued", then "ingesting",
"profiling" and finally "ready" (or "failed"/"cancelled" with the reason).
"""

from __future__ import annotations

import shutil
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pandas as pd
from sqlalchemy import select, update

from app.config import get_settings
from app.db import SessionLocal, utcnow
from app.jobs.runner import JobCancelled, JobContext
from app.models.dataset import (
    DS_BUSY_STATUSES,
    DS_CANCELLED,
    DS_FAILED,
    DS_INGESTING,
    DS_PROFILING,
    DS_READY,
    RAW_TAG,
    Dataset,
    DatasetVersion,
)
from app.services.archive import safe_extract_zip
from app.services.detect import detect_dataset
from app.services.ingest import InputFile, downcast, ingest_files, list_input_files
from app.services.phishing_builder import HOMEPAGE_BIAS_WARNING, OUTPUT_COLUMNS, build_dataset
from app.services.profile import profile_parquet
from app.services.secrets import redact
from app.services.sources import SOURCES, fetch_source


# ----- small helpers --------------------------------------------------------------------------
def dataset_dir(dataset_id: int) -> Path:
    """Folder that holds every file *we* create for this dataset (safe to delete)."""
    return get_settings().data_dir / "datasets" / str(dataset_id)


def _update(dataset_id: int, **values: Any) -> None:
    with SessionLocal() as session:
        session.execute(update(Dataset).where(Dataset.id == dataset_id).values(**values))
        session.commit()


def _merge_provenance(dataset_id: int, extra: dict[str, Any]) -> None:
    with SessionLocal() as session:
        ds = session.get(Dataset, dataset_id)
        if ds is not None:
            ds.provenance = {**(ds.provenance or {}), **extra}  # new dict so SQLAlchemy saves it
            session.commit()


def mark_stale_datasets() -> int:
    """After a restart no job is running, so datasets stuck in a busy status have failed."""
    with SessionLocal() as session:
        result = session.execute(
            update(Dataset)
            .where(Dataset.status.in_(DS_BUSY_STATUSES))
            .values(status=DS_FAILED, error="The server restarted while this dataset was being processed.")
        )
        session.commit()
        return result.rowcount or 0


@contextmanager
def _tracked(ctx: JobContext, dataset_id: int, status: str, *, cleanup_on_error: bool) -> Iterator[None]:
    """Set the dataset's status while a job works on it, and record failure or cancellation.

    `cleanup_on_error` deletes our partial files (for ingest/import), never the user's originals.
    """
    _update(dataset_id, status=status, job_id=ctx.job_id, error=None)
    try:
        yield
    except JobCancelled:
        _update(dataset_id, status=DS_CANCELLED, error="Cancelled by user.")
        if cleanup_on_error:
            shutil.rmtree(dataset_dir(dataset_id), ignore_errors=True)
        raise
    except Exception as exc:
        _update(dataset_id, status=DS_FAILED, error=redact(str(exc)) or type(exc).__name__)
        if cleanup_on_error:
            shutil.rmtree(dataset_dir(dataset_id), ignore_errors=True)
        raise


def _scaled(ctx: JobContext, start: int, end: int):
    """A progress callback mapping 0-1 onto start-end %, writing to the DB at most every 1 %."""
    last = [-1]

    def report(fraction: float, message: str | None = None) -> None:
        pct = int(start + (end - start) * max(0.0, min(fraction, 1.0)))
        if pct != last[0]:
            last[0] = pct
            ctx.update(progress=pct, message=message)

    return report


def _save_raw_version(dataset_id: int, path: Path, columns: list[str], rows: int, report: dict[str, Any]) -> int:
    with SessionLocal() as session:
        version = DatasetVersion(
            dataset_id=dataset_id,
            tag=RAW_TAG,
            paths={"raw": str(path)},
            row_counts={"raw": rows},
            columns=columns,
            size_bytes=path.stat().st_size,
            report=report,
        )
        session.add(version)
        session.commit()
        return version.id


def _apply_detection(dataset_id: int, detection: dict[str, Any]) -> None:
    """Store the guess. Fields the user already chose (e.g. label column) are not overwritten."""
    with SessionLocal() as session:
        ds = session.get(Dataset, dataset_id)
        if ds is None:
            return
        ds.detection = detection
        if ds.type == "unknown":
            ds.type = detection["type"]
        ds.preset = ds.preset or detection["preset"]
        ds.label_column = ds.label_column or detection["label_column"]
        session.commit()


def _latest_version(session: Any, dataset_id: int) -> DatasetVersion | None:
    """The newest *raw* version (cleaned versions have train/test files, not a raw file)."""
    return session.scalars(
        select(DatasetVersion)
        .where(DatasetVersion.dataset_id == dataset_id, DatasetVersion.tag == RAW_TAG)
        .order_by(DatasetVersion.id.desc())
    ).first()


def _run_profile(ctx: JobContext, dataset_id: int, start: int, end: int) -> dict[str, Any]:
    """Profile the newest version and save the result on it."""
    with SessionLocal() as session:
        ds = session.get(Dataset, dataset_id)
        version = _latest_version(session, dataset_id)
        if ds is None or version is None:
            raise ValueError(f"Dataset {dataset_id} has no data to profile.")
        label_column = ds.label_column
        path = Path(version.paths["raw"])
        version_id = version.id
    _update(dataset_id, status=DS_PROFILING)
    progress = _scaled(ctx, start, end)
    ctx.log(f"Profiling {path.name} (label column: {label_column or 'none'})")
    profile = profile_parquet(
        path,
        label_column,
        get_settings().profile_sample_rows,
        progress=lambda f: progress(f, "Profiling"),
        cancel=ctx.check_cancelled,
    )
    with SessionLocal() as session:
        version = session.get(DatasetVersion, version_id)
        assert version is not None
        version.profile = profile
        version.size_bytes = path.stat().st_size
        session.commit()
    return profile


# ----- job: ingest a local file / folder / zip --------------------------------------------------
def ingest_dataset(ctx: JobContext, params: dict[str, Any]) -> dict[str, Any]:
    """Read the user's file(s) in chunks into `v0-raw.parquet`, detect the type, then profile.

    The original file or folder is only read, never moved or changed.
    """
    dataset_id = int(params["dataset_id"])
    source = Path(str(params["path"]))
    out_dir = dataset_dir(dataset_id)
    with _tracked(ctx, dataset_id, DS_INGESTING, cleanup_on_error=True):
        out_dir.mkdir(parents=True, exist_ok=True)
        unzip_dir = out_dir / "_unzipped"
        try:
            if source.is_file() and source.suffix.lower() == ".zip":
                ctx.update(progress=1, message="Checking and extracting the zip")
                settings = get_settings()
                extracted = safe_extract_zip(source, unzip_dir, settings.max_extract_bytes, settings.max_zip_ratio)
                files = [InputFile(p, p.relative_to(unzip_dir.resolve()).as_posix()) for p in extracted]
                ctx.log(f"Extracted {len(files)} data file(s) from {source.name}")
            else:
                files = list_input_files(source)
            ctx.log(f"Reading {len(files)} file(s), {get_settings().ingest_chunk_rows:,} rows per chunk")

            out_path = out_dir / f"{RAW_TAG}.parquet"
            result = ingest_files(
                files,
                out_path,
                chunk_rows=get_settings().ingest_chunk_rows,
                progress=_scaled(ctx, 2, 80),
                cancel=ctx.check_cancelled,
            )
        finally:
            shutil.rmtree(unzip_dir, ignore_errors=True)  # the zip itself is kept; copies are not

        for warning in result.warnings:
            ctx.log(f"WARNING: {warning}")
        suffixes = {f.path.suffix.lower() for f in files}
        detection = detect_dataset(result.columns, result.sample, suffixes)
        _apply_detection(dataset_id, detection)
        ctx.log(f"Detected: {detection['type']} / preset {detection['preset']} ({detection['confidence']})")
        report = {"files": result.files, "warnings": result.warnings, "chunk_rows": get_settings().ingest_chunk_rows}
        version_id = _save_raw_version(dataset_id, out_path, result.columns, result.row_count, report)
        _merge_provenance(dataset_id, {"row_count": result.row_count, "files": len(files), "ingested_at": utcnow().isoformat()})
        ctx.log(f"Saved {result.row_count:,} rows to {out_path.name}")

    with _tracked(ctx, dataset_id, DS_PROFILING, cleanup_on_error=False):
        _run_profile(ctx, dataset_id, 80, 100)
    _update(dataset_id, status=DS_READY)
    return {
        "dataset_id": dataset_id,
        "version_id": version_id,
        "rows": result.row_count,
        "columns": len(result.columns),
        "detection": detection,
        "warnings": result.warnings,
    }


# ----- job: re-profile ---------------------------------------------------------------------------
def profile_dataset(ctx: JobContext, params: dict[str, Any]) -> dict[str, Any]:
    """Re-run the profile, e.g. after the user picked a different label column."""
    dataset_id = int(params["dataset_id"])
    with _tracked(ctx, dataset_id, DS_PROFILING, cleanup_on_error=False):
        profile = _run_profile(ctx, dataset_id, 0, 100)
    _update(dataset_id, status=DS_READY)
    return {"dataset_id": dataset_id, "rows": profile["rows"], "labels": (profile["labels"] or {}).get("counts")}


# ----- job: import from a free online source ------------------------------------------------------
def _save_table(ctx: JobContext, dataset_id: int, df: pd.DataFrame, report: dict[str, Any]) -> int:
    """Write a small in-memory table as v0-raw, detect, and record the version."""
    out_path = dataset_dir(dataset_id) / f"{RAW_TAG}.parquet"
    downcast(df).to_parquet(out_path, index=False)
    columns = [str(c) for c in df.columns]
    _apply_detection(dataset_id, detect_dataset(columns, df.head(1000)))
    version_id = _save_raw_version(dataset_id, out_path, columns, len(df), report)
    ctx.log(f"Saved {len(df):,} rows to {out_path.name}")
    return version_id


def import_source(ctx: JobContext, params: dict[str, Any]) -> dict[str, Any]:
    dataset_id = int(params["dataset_id"])
    source = str(params["source"])
    limit = params.get("limit")
    out_dir = dataset_dir(dataset_id)
    with _tracked(ctx, dataset_id, DS_INGESTING, cleanup_on_error=True):
        out_dir.mkdir(parents=True, exist_ok=True)
        work = out_dir / "_download"
        try:
            ctx.log(f"Downloading {SOURCES[source]['public_url']}")
            df, provenance = fetch_source(
                source, work, limit=limit, progress=_scaled(ctx, 0, 70), cancel=ctx.check_cancelled
            )
        finally:
            shutil.rmtree(work, ignore_errors=True)
        ctx.update(progress=75, message="Saving")
        _merge_provenance(dataset_id, provenance)
        if provenance.get("warning"):
            ctx.log(f"WARNING: {provenance['warning']}")
        version_id = _save_table(ctx, dataset_id, df, {"source": source, "limit": limit})

    with _tracked(ctx, dataset_id, DS_PROFILING, cleanup_on_error=False):
        _run_profile(ctx, dataset_id, 80, 100)
    _update(dataset_id, status=DS_READY)
    return {"dataset_id": dataset_id, "version_id": version_id, "rows": len(df), "source": source}


# ----- job: build a labelled phishing URL dataset ------------------------------------------------
def _load_url_table(dataset_id: int) -> tuple[pd.DataFrame, dict[str, Any]]:
    with SessionLocal() as session:
        ds = session.get(Dataset, dataset_id)
        version = _latest_version(session, dataset_id) if ds else None
        if ds is None or version is None or ds.status != DS_READY:
            raise ValueError(f"Dataset {dataset_id} is missing or not ready.")
        missing = [c for c in OUTPUT_COLUMNS if c not in version.columns]
        if missing:
            raise ValueError(f"Dataset '{ds.name}' has no {missing} column(s); it is not a URL source.")
        summary = {
            "dataset_id": ds.id,
            "name": ds.name,
            "source": ds.source,
            "downloaded_at": (ds.provenance or {}).get("downloaded_at"),
            "rows": version.row_counts.get("raw"),
        }
        path = Path(version.paths["raw"])
    return pd.read_parquet(path, columns=OUTPUT_COLUMNS), summary


def build_phishing_urls(ctx: JobContext, params: dict[str, Any]) -> dict[str, Any]:
    dataset_id = int(params["dataset_id"])
    with _tracked(ctx, dataset_id, DS_INGESTING, cleanup_on_error=True):
        dataset_dir(dataset_id).mkdir(parents=True, exist_ok=True)
        phishing, inputs = [], []
        for pid in params["phishing_dataset_ids"]:
            ctx.check_cancelled()
            df, summary = _load_url_table(int(pid))
            phishing.append(df)
            inputs.append({**summary, "role": "phishing"})
        benign, summary = _load_url_table(int(params["benign_dataset_id"]))
        inputs.append({**summary, "role": "benign"})
        ctx.update(progress=30, message="Normalising and de-duplicating URLs")

        result, stats = build_dataset(phishing, benign, float(params["ratio"]), int(params["seed"]))
        for key, value in stats.items():
            ctx.log(f"{key}: {value}")
        warnings = [HOMEPAGE_BIAS_WARNING] if summary["source"] == "tranco" else []
        if "warning_short_benign" in stats:
            warnings.append(stats["warning_short_benign"])
        _merge_provenance(
            dataset_id,
            {"built_from": inputs, "stats": stats, "warnings": warnings, "built_at": utcnow().isoformat(),
             "row_count": int(len(result))},
        )
        ctx.update(progress=60, message="Saving")
        version_id = _save_table(ctx, dataset_id, result, {"stats": stats, "warnings": warnings})

    with _tracked(ctx, dataset_id, DS_PROFILING, cleanup_on_error=False):
        _run_profile(ctx, dataset_id, 70, 100)
    _update(dataset_id, status=DS_READY)
    return {"dataset_id": dataset_id, "version_id": version_id, "rows": int(len(result)), "stats": stats}
