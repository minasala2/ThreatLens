"""Threatifier API entry point.

Run from backend/:  python -m uvicorn app.main:app --reload --port 8000
Interactive API docs: http://localhost:8000/docs
"""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.config import get_settings
from app.db import init_db
from app.jobs import runner
from app.logging_config import setup_logging
from app.jobs.datasets import mark_stale_datasets
from app.jobs.training import mark_stale_runs
from app.services.ingest import configure_arrow
from app.db import SessionLocal
from app.services import blocklist
from app.services.block_listener import listener as block_listener
from app.routers import alerts, blocklist as blocklist_router, cleaning, dashboard, datasets, feature_sets, health, incidents, jobs, live, models, network, notify as notify_router, protection, scan, settings as settings_router, training, uploads

logger = logging.getLogger("threatifier")
settings = get_settings()


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Code that runs once when the server starts (before yield) and stops (after)."""
    setup_logging()
    configure_arrow()
    init_db()
    runner.mark_stale_jobs()
    mark_stale_datasets()
    mark_stale_runs()
    runner.start()
    with SessionLocal() as session:  # blocklist: re-apply the hosts file, then watch for attempts
        warning = blocklist.sync_hosts(session)
        if warning:
            logger.warning("Blocklist not enforced: %s", warning)
    block_listener.start()
    logger.info("Threatifier %s started. Data folder: %s", settings.version, settings.data_dir)
    yield
    block_listener.stop()
    live.watcher.stop()  # live-dns: release the adapters before exit
    live.capture.stop()
    runner.shutdown()
    logger.info("Threatifier stopped")


app = FastAPI(title="Threatifier API", version=settings.version, lifespan=lifespan)
app.state.settings = settings

# CORS: the browser only lets the frontend (port 5173) call this API (port 8000) if we allow it.
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.exception_handler(RequestValidationError)
async def validation_error(_request: Request, exc: RequestValidationError) -> JSONResponse:
    """Turn Pydantic's list of errors into one readable sentence: {"detail": "..."}."""
    parts = []
    for err in exc.errors():
        where = ".".join(str(p) for p in err.get("loc", []) if p != "body")
        parts.append(f"{where}: {err.get('msg')}" if where else str(err.get("msg")))
    return JSONResponse(status_code=422, content={"detail": "Invalid input. " + "; ".join(parts)})


@app.exception_handler(Exception)
async def unexpected_error(_request: Request, exc: Exception) -> JSONResponse:
    """Last safety net: log the full error, send the user a short message."""
    logger.exception("Unhandled error")
    return JSONResponse(
        status_code=500,
        content={"detail": f"Internal server error ({exc.__class__.__name__}). See the log."},
    )


app.include_router(health.router, prefix="/api")
app.include_router(jobs.router, prefix="/api")
app.include_router(datasets.router, prefix="/api")
app.include_router(cleaning.router, prefix="/api")
app.include_router(feature_sets.router, prefix="/api")
app.include_router(training.router, prefix="/api")
app.include_router(models.router, prefix="/api")
app.include_router(scan.router, prefix="/api")
app.include_router(network.router, prefix="/api")
app.include_router(live.router, prefix="/api")
app.include_router(alerts.router, prefix="/api")
app.include_router(incidents.router, prefix="/api")
app.include_router(dashboard.router, prefix="/api")
app.include_router(uploads.router, prefix="/api")
app.include_router(settings_router.router, prefix="/api")
app.include_router(protection.router, prefix="/api")
app.include_router(blocklist_router.router, prefix="/api")
app.include_router(notify_router.router, prefix="/api")
