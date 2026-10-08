"""Network Analyzer API (Phase 7, Mode A: flow files only).

Never sends all flows to the browser: the flow table is paginated on the server and the
charts use the summary computed once at the end of the analysis.
"""

from __future__ import annotations

import io
import math
from pathlib import Path
from typing import Any

import pyarrow.compute as pc
import pyarrow.parquet as pq
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse, StreamingResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_session
from app.jobs import runner
from app.ml import inference
from app.models.model_record import SLOT_NETWORK
from app.models.network_analysis import NetworkAnalysis
from app.schemas.network import AnalysisIn, AnalysisOut, AnalysisStarted, AnalysisSummaryOut, FlowPage, ScenarioStarted
from app.services import network_analyzer, scenario_export, uploads
from app.services.network_analyzer import AnalysisInputError
from app.services.uploads import UploadError

router = APIRouter(prefix="/network", tags=["network"])
DEFAULT_ALERTS = {"test_split": False, "scenario": True, "upload": True}


@router.post("/analyses", response_model=AnalysisStarted, status_code=202)
def start_analysis(body: AnalysisIn, session: Session = Depends(get_session)) -> AnalysisStarted:
    try:
        model = inference.get_active(SLOT_NETWORK)
    except inference.NoActiveModel as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    params: dict[str, Any] = {}
    try:
        if body.source == "upload":
            if not body.upload_id:
                raise AnalysisInputError("Upload a flow file first (upload_id is missing).")
            path, meta = uploads.complete_upload(body.upload_id)
            if path.suffix.lower() not in (".csv", ".parquet"):
                uploads.delete_upload(body.upload_id)
                raise AnalysisInputError(f"'{path.suffix}' files cannot be analysed; upload a .csv flow file.")
            name, params["upload_id"] = meta["filename"], body.upload_id
        elif body.source == "test_split":
            path, name = network_analyzer.test_split_source(model, session)
        else:
            path = scenario_export.paths()["parquet"]
            if not path.exists():
                raise AnalysisInputError("The demo scenario has not been exported yet. Click 'Export demo scenario' first.")
            name = f"demo scenario {scenario_export.NAME}"
    except (AnalysisInputError, UploadError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="That upload was not found; upload the file again.") from exc

    create = DEFAULT_ALERTS[body.source] if body.create_alerts is None else body.create_alerts
    row = NetworkAnalysis(source=body.source, source_name=name, create_alerts=create,
                          model_id=model.model_id, model_name=model.name)
    session.add(row)
    session.commit()
    job = runner.submit(network_analyzer.JOB_TYPE, {**params, "analysis_id": row.id, "path": str(path),
                                                    "create_alerts": create})
    row.job_id = job.id
    session.commit()
    return AnalysisStarted(analysis_id=row.id, job_id=job.id)


@router.get("/analyses", response_model=list[AnalysisSummaryOut])
def list_analyses(limit: int = Query(30, ge=1, le=200), session: Session = Depends(get_session)) -> list[NetworkAnalysis]:
    return list(session.scalars(select(NetworkAnalysis).order_by(NetworkAnalysis.id.desc()).limit(limit)).all())


def _analysis(session: Session, analysis_id: int) -> NetworkAnalysis:
    row = session.get(NetworkAnalysis, analysis_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"Analysis {analysis_id} not found.")
    return row


@router.get("/analyses/{analysis_id}", response_model=AnalysisOut)
def get_analysis(analysis_id: int, session: Session = Depends(get_session)) -> NetworkAnalysis:
    return _analysis(session, analysis_id)


def _flows_table(row: NetworkAnalysis, flagged_only: bool, pred: str | None, rule: bool):
    if row.status != "done" or not row.results_path or not Path(row.results_path).exists():
        raise HTTPException(status_code=409, detail="This analysis has no results yet.")
    table = pq.read_table(row.results_path)
    mask = None
    if flagged_only:
        mask = pc.equal(table["flagged"], True)
    if pred:
        m = pc.equal(table["pred"], pred)
        mask = m if mask is None else pc.and_(mask, m)
    if rule:
        m = pc.not_equal(table["rule_hits"], "")
        mask = m if mask is None else pc.and_(mask, m)
    return table.filter(mask) if mask is not None else table


def _clean(value: Any) -> Any:
    return None if isinstance(value, float) and math.isnan(value) else value


@router.get("/analyses/{analysis_id}/flows", response_model=FlowPage)
def list_flows(analysis_id: int, flagged_only: bool = True, pred: str | None = None, rule: bool = False,
               page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=500),
               session: Session = Depends(get_session)) -> dict[str, Any]:
    table = _flows_table(_analysis(session, analysis_id), flagged_only, pred, rule)
    rows = table.slice((page - 1) * size, size).to_pylist()
    return {"total": table.num_rows, "page": page, "size": size,
            "rows": [{k: _clean(v) for k, v in r.items()} for r in rows]}


@router.get("/analyses/{analysis_id}/export.csv")
def export_flagged(analysis_id: int, session: Session = Depends(get_session)) -> StreamingResponse:
    """CSV of the FLAGGED flows only (non-Benign prediction or a rule hit)."""
    table = _flows_table(_analysis(session, analysis_id), True, None, False)
    buffer = io.StringIO()
    table.to_pandas().to_csv(buffer, index=False)
    buffer.seek(0)
    headers = {"Content-Disposition": f'attachment; filename="analysis-{analysis_id}-flagged.csv"'}
    return StreamingResponse(iter([buffer.getvalue()]), media_type="text/csv", headers=headers)


@router.get("/scenario")
def scenario_report() -> dict[str, Any]:
    return {"report": scenario_export.read_report()}


@router.post("/scenario/export", response_model=ScenarioStarted, status_code=202)
def start_scenario_export() -> ScenarioStarted:
    try:
        inference.get_active(SLOT_NETWORK)
    except inference.NoActiveModel as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return ScenarioStarted(job_id=runner.submit(scenario_export.JOB_TYPE, {}).id)


@router.get("/scenario/download.csv")
def download_scenario() -> FileResponse:
    path = scenario_export.paths()["csv"]
    if not path.exists():
        raise HTTPException(status_code=404, detail="Export the demo scenario first.")
    return FileResponse(path, media_type="text/csv", filename=path.name)
