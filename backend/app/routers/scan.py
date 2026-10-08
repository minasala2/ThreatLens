"""Phishing Scanner endpoints, plus a read-only alert list (the full Alerts page is Phase 8)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.db import get_session
from app.ml import inference
from app.models.scan import ALERT_SOURCES, Alert, ScanResult
from app.schemas.scan import AlertOut, ResetIn, ResetOut, ScanOut, ScanUrlIn
from app.services import intel, network_analyzer, scanner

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


def alert_hits(session: Session, scans: list[ScanResult]) -> dict[int, int]:
    """alert id -> hit_count for the alerts these scans link to (one query)."""
    ids = {s.alert_id for s in scans if s.alert_id}
    if not ids:
        return {}
    return dict(session.execute(select(Alert.id, Alert.hit_count).where(Alert.id.in_(ids))).all())


def scan_out(scan: ScanResult, hits: dict[int, int] | None = None) -> dict[str, Any]:
    extra = scan.intel or {}
    return {
        "id": scan.id, "kind": scan.kind, "url": scan.url, "hostname": scan.hostname,
        "probability": scan.probability, "verdict": scan.verdict, "threshold": scan.threshold_used,
        # Scans stored before 6b have no final verdict: it was the model's verdict then.
        "final_verdict": scan.final_verdict or scan.verdict, "final_basis": scan.final_basis or "model",
        "reputation": scan.reputation,
        "safe_cutoff": scan.safe_cutoff, "reasons": scan.reasons or [],
        "explanation_note": extra.get("explanation_note"), "notes": extra.get("notes", []),
        "intel": extra.get("providers", {}), "disagreement": disagreement(scan),
        "model_id": scan.model_id, "model_name": scan.model_name, "latency_ms": scan.latency_ms,
        "host_ip": scan.host_ip, "event_time": scan.event_time, "alert_id": scan.alert_id,
        "alert_hits": (hits or {}).get(scan.alert_id) if scan.alert_id else None,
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
    return scan_out(scan, alert_hits(session, [scan]))


@router.get("/scan/history", response_model=list[ScanOut])
def history(limit: int = Query(50, ge=1, le=500), session: Session = Depends(get_session)) -> list[dict[str, Any]]:
    rows = session.scalars(select(ScanResult).order_by(ScanResult.id.desc()).limit(limit)).all()
    hits = alert_hits(session, list(rows))
    return [scan_out(s, hits) for s in rows]


@router.post("/scan/reset", response_model=ResetOut)
def reset_demo(body: ResetIn, session: Session = Depends(get_session)) -> dict[str, int]:
    """Demo hygiene: delete ALL scan history, ALL alerts and ALL network analyses (Phase 7, with
    their per-flow result files). Never models, datasets, the registry or the exported scenario.

    Alerts go first (they point at scans). Requires {"confirm": "DELETE"} so a stray click or a
    wrong request cannot wipe the history.
    """
    if body.confirm != "DELETE":
        raise HTTPException(status_code=400, detail='Nothing deleted. Type DELETE to confirm.')
    alerts = session.scalar(select(func.count()).select_from(Alert)) or 0
    scans = session.scalar(select(func.count()).select_from(ScanResult)) or 0
    session.execute(delete(Alert))
    session.execute(delete(ScanResult))
    analyses = network_analyzer.delete_all(session)
    session.commit()
    return {"scans_deleted": scans, "alerts_deleted": alerts, "analyses_deleted": analyses}


@router.get("/scan/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: int, session: Session = Depends(get_session)) -> dict[str, Any]:
    scan = session.get(ScanResult, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found.")
    return scan_out(scan, alert_hits(session, [scan]))


@router.get("/alerts", response_model=list[AlertOut])
def list_alerts(source: str | None = None, limit: int = Query(100, ge=1, le=1000),
                session: Session = Depends(get_session)) -> list[Alert]:
    if source is not None and source not in ALERT_SOURCES:
        raise HTTPException(status_code=422, detail=f"Unknown source '{source}'. Use one of: {', '.join(ALERT_SOURCES)}.")
    query = select(Alert).order_by(Alert.id.desc()).limit(limit)
    if source:
        query = query.where(Alert.source == source)
    return list(session.scalars(query).all())
