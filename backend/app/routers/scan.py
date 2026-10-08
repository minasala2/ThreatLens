"""Phishing Scanner endpoints, plus a read-only alert list (the full Alerts page is Phase 8)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_session
from app.ml import inference
from app.models.scan import ALERT_SOURCES, Alert, ScanResult
from app.schemas.scan import AlertOut, ScanOut, ScanUrlIn
from app.services import intel, scanner

router = APIRouter(tags=["scanner"])


def disagreement(scan: ScanResult) -> str | None:
    """A sentence when the model and OpenPhish point different ways (shown, never hidden)."""
    status = (scan.intel or {}).get("providers", {}).get("openphish", {}).get("status")
    if status == intel.LISTED and scan.verdict != "Phishing":
        return (f"OpenPhish lists this host, but the model says {scan.verdict} ({scan.probability:.0%}). "
                "Blocklists know reported sites; the model only sees the address text.")
    if status == intel.NOT_LISTED and scan.verdict == "Phishing":
        return ("The model says Phishing, but the host is not in the local OpenPhish copy. New phishing sites "
                "are often not reported yet, and the model can also be wrong.")
    return None


def scan_out(scan: ScanResult) -> dict[str, Any]:
    extra = scan.intel or {}
    return {
        "id": scan.id, "kind": scan.kind, "url": scan.url, "hostname": scan.hostname,
        "probability": scan.probability, "verdict": scan.verdict, "threshold": scan.threshold_used,
        "safe_cutoff": scan.safe_cutoff, "reasons": scan.reasons or [],
        "explanation_note": extra.get("explanation_note"), "notes": extra.get("notes", []),
        "intel": extra.get("providers", {}), "disagreement": disagreement(scan),
        "model_id": scan.model_id, "model_name": scan.model_name, "latency_ms": scan.latency_ms,
        "host_ip": scan.host_ip, "event_time": scan.event_time, "alert_id": scan.alert_id,
        "created_at": scan.created_at,
    }


@router.post("/scan/url", response_model=ScanOut)
def scan_url(body: ScanUrlIn, session: Session = Depends(get_session)) -> dict[str, Any]:
    """Scan one URL as TEXT (never fetched). Stores the result; may create one alert."""
    try:
        scan = scanner.scan_url(session, body.url, body.host_ip, body.event_time)
    except inference.NoActiveModel as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:  # ScanInputError, SchemaMismatch
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return scan_out(scan)


@router.get("/scan/history", response_model=list[ScanOut])
def history(limit: int = Query(50, ge=1, le=500), session: Session = Depends(get_session)) -> list[dict[str, Any]]:
    rows = session.scalars(select(ScanResult).order_by(ScanResult.id.desc()).limit(limit)).all()
    return [scan_out(s) for s in rows]


@router.get("/scan/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: int, session: Session = Depends(get_session)) -> dict[str, Any]:
    scan = session.get(ScanResult, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found.")
    return scan_out(scan)


@router.get("/alerts", response_model=list[AlertOut])
def list_alerts(source: str | None = None, limit: int = Query(100, ge=1, le=1000),
                session: Session = Depends(get_session)) -> list[Alert]:
    if source is not None and source not in ALERT_SOURCES:
        raise HTTPException(status_code=422, detail=f"Unknown source '{source}'. Use one of: {', '.join(ALERT_SOURCES)}.")
    query = select(Alert).order_by(Alert.id.desc()).limit(limit)
    if source:
        query = query.where(Alert.source == source)
    return list(session.scalars(query).all())
