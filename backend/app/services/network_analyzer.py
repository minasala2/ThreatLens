"""Network Analyzer, Mode A (Phase 7): flow file -> active model + rules -> results + alerts.

Steps of one analysis (a background job, the GUI polls it):
1. Read the flow file in chunks (100k rows) and check its columns ONCE up front: the 60 model
   features, the flow identifiers (who talked to whom) and a time column. A missing feature is
   refused with the list of what is missing; extra columns are ignored.
2. Score each chunk with the ACTIVE network model through `inference.predict_frame` (the same
   strict checks as Phase 5: exact feature list in the model's order, Infinity/NaN rows are
   "not scored", never guessed).
3. If the file has labels, evaluate: per-class P/R/F1, macro-F1, confusion matrix.
4. Run the rule detectors (services/network_rules.py) on the identifiers of ALL rows.
5. Save the per-flow results to data/analyses/<id>/flows.parquet and a summary to SQLite.
6. Only if "Create alerts" is on: group flagged flows into episodes and save alerts
   (services/network_alerts.py). Evaluation runs on the 658k-row test split must not flood the
   alert table, so the toggle is OFF by default there; we still report how many alerts it
   WOULD create, which shows the aggregation working.
"""

from __future__ import annotations

import logging
import shutil
from collections.abc import Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Any

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import SessionLocal
from app.ml import inference
from app.ml.metrics import classification_metrics
from app.models.dataset import DatasetVersion
from app.models.feature_set import FeatureSet
from app.models.model_record import SLOT_NETWORK
from app.models.network_analysis import NetworkAnalysis
from app.services import network_alerts, network_rules, uploads
from app.services.cleaning.network import fix_label_text, map_labels, normalise_column_names
from app.services.cleaning.recipes import CIC_IDS2017_RECIPE
from app.services.cleaning.timestamps import parse_timestamps

logger = logging.getLogger("threatifier.network")

if TYPE_CHECKING:  # type-only: importing app.jobs here would be circular (app.jobs registers this module)
    from app.jobs.runner import JobContext

JOB_TYPE = "network_analysis"
NEGATIVE = "Benign"
# Our name -> the CIC column. These identify a flow; they are never model features.
IDENTIFIERS = {"src": "Source IP", "sport": "Source Port", "dst": "Destination IP", "dport": "Destination Port",
               "proto": "Protocol"}
TIME_COLUMNS = ("_time", "Timestamp")  # cleaned files have a parsed _time; CSVs have Timestamp text
LABEL_COLUMNS = ("label", "_orig_label", "Label")
DURATION = "Flow Duration"
HOURLY_ABOVE = pd.Timedelta(hours=6)  # timeline buckets by hour when the data spans longer
TOP_SOURCES = 10


class AnalysisInputError(ValueError):
    """The file cannot be analysed (columns, times). Shown to the user as is."""


# ----- where things are -----------------------------------------------------------------------
def analysis_dir(analysis_id: int) -> Path:
    return get_settings().data_dir / "analyses" / str(analysis_id)


def test_split_source(model: inference.LoadedModel, session: Session) -> tuple[Path, str]:
    """The cleaned TEST split the active model was evaluated on in Phase 4."""
    fs = session.get(FeatureSet, model.metadata.get("feature_set_id"))
    version = session.get(DatasetVersion, fs.dataset_version_id) if fs else None
    path = (version.paths or {}).get("test") if version else None
    if not path or not Path(path).exists():
        raise AnalysisInputError("The active model's test split file was not found (was the dataset deleted?).")
    return Path(path), f"dataset #{version.dataset_id} {version.tag} test split"


# ----- reading --------------------------------------------------------------------------------
def required_columns(features: list[str]) -> list[str]:
    return [*IDENTIFIERS.values(), *features]


def check_schema(columns: list[str], features: list[str]) -> None:
    """Refuse a file that lacks a model feature, an identifier or a time column, saying which."""
    present = set(columns)
    missing_features = [f for f in features if f not in present]
    missing_ids = [c for c in IDENTIFIERS.values() if c not in present]
    problems = []
    if missing_features:
        shown = ", ".join(missing_features[:8]) + (f" ... (+{len(missing_features) - 8})" if len(missing_features) > 8 else "")
        problems.append(f"missing {len(missing_features)} of the model's {len(features)} feature columns: {shown}")
    if missing_ids:
        problems.append(f"missing flow identifier column(s): {', '.join(missing_ids)}")
    if not any(t in present for t in TIME_COLUMNS):
        problems.append("missing a time column ('Timestamp')")
    if problems:
        raise AnalysisInputError(
            "This file does not match the active model's schema (CIC-IDS2017 flow columns): " + "; ".join(problems)
            + ". Upload a flow CSV with the same columns as the training data.")


def _wanted(columns: list[str], features: list[str]) -> list[str]:
    keep = [*required_columns(features), *[c for c in (*TIME_COLUMNS, *LABEL_COLUMNS, DURATION) if c in columns]]
    return list(dict.fromkeys(c for c in keep if c in columns))


def iter_chunks(path: Path, features: list[str], chunk_rows: int) -> Iterator[pd.DataFrame]:
    """Chunks with stripped column names and only the columns we use. Checks the schema first."""
    if path.suffix.lower() == ".parquet":
        handle = pq.ParquetFile(path)
        names = handle.schema_arrow.names
        check_schema(names, features)
        for batch in handle.iter_batches(batch_size=chunk_rows, columns=_wanted(names, features)):
            yield batch.to_pandas()
        return
    if path.suffix.lower() != ".csv":
        raise AnalysisInputError(f"'{path.suffix}' files cannot be analysed; upload a .csv (or .parquet) flow file.")
    header = pd.read_csv(path, nrows=0, encoding="utf-8", encoding_errors="replace").columns.tolist()
    names, _ = normalise_column_names(header)
    check_schema(names, features)
    wanted = set(_wanted(names, features))
    use = [raw for raw, clean in zip(header, names) if clean in wanted]
    rename = dict(zip(header, names))
    for chunk in pd.read_csv(path, usecols=use, chunksize=chunk_rows, low_memory=False,
                             encoding="utf-8", encoding_errors="replace"):
        yield chunk.rename(columns=rename)


def parse_times(chunk: pd.DataFrame) -> pd.Series:
    """Parsed `_time` if present; else 'Timestamp' as ISO text, else CIC text (Phase 2 rule)."""
    if "_time" in chunk.columns:
        return pd.to_datetime(chunk["_time"])
    text = chunk["Timestamp"].astype("string").str.strip()
    try:
        return pd.to_datetime(text, format="ISO8601")
    except (ValueError, TypeError):
        pass
    try:
        return parse_timestamps(text)[0]
    except ValueError as exc:
        raise AnalysisInputError(f"Timestamp: {exc} Use ISO times (2017-07-06 15:07:00) or CIC text.") from None


def labels_of(chunk: pd.DataFrame, classes: list[str]) -> tuple[pd.Series | None, pd.Series | None]:
    """(true class or <NA> when out of scope, original label) or (None, None) without labels.

    Cleaned files have `label` (the target class) and `_orig_label`. A CIC CSV has `Label`
    (original text), mapped with the same Phase 2 recipe map. Infiltration, Bot, Web attacks map
    to no class here: those rows are predicted but not evaluated."""
    if "label" in chunk.columns:
        target = chunk["label"].astype("string")
        original = chunk["_orig_label"].astype("string") if "_orig_label" in chunk.columns else target
    elif "Label" in chunk.columns:
        original = fix_label_text(chunk["Label"])
        target = map_labels(original, CIC_IDS2017_RECIPE["label_map"])
    else:
        return None, None
    return target.where(target.isin(classes)), original


def _ports(values: pd.Series) -> np.ndarray:
    return pd.to_numeric(values, errors="coerce").fillna(-1).astype("int64").to_numpy()


def score_chunk(chunk: pd.DataFrame, model: inference.LoadedModel, offset: int) -> tuple[pd.DataFrame, np.ndarray]:
    """Per-flow results for one chunk (+ the class-probability matrix for evaluation)."""
    features: list[str] = model.metadata["feature_names"]
    classes: list[str] = model.metadata["classes"]
    pred = inference.predict_frame(model, chunk[features])
    true, original = labels_of(chunk, classes)
    n = len(chunk)
    out = pd.DataFrame({
        "row": np.arange(offset, offset + n, dtype=np.int64),
        "time": parse_times(chunk).to_numpy(),
        "src": chunk["Source IP"].astype(str).to_numpy(), "sport": _ports(chunk["Source Port"]),
        "dst": chunk["Destination IP"].astype(str).to_numpy(), "dport": _ports(chunk["Destination Port"]),
        "proto": _ports(chunk["Protocol"]),
        "duration": pd.to_numeric(chunk[DURATION], errors="coerce").to_numpy() if DURATION in chunk.columns else np.nan,
        "pred": pred.labels, "conf": pred.scores,
        "orig_label": original.to_numpy(dtype=object) if original is not None else np.full(n, None, dtype=object),
        "true": true.to_numpy(dtype=object, na_value=None) if true is not None else np.full(n, None, dtype=object),
    })
    return out, pred.proba


# ----- after scoring --------------------------------------------------------------------------
def evaluate(results: pd.DataFrame, proba: np.ndarray, classes: list[str]) -> dict[str, Any] | None:
    """Metrics on rows that have an in-scope label AND were scored. None without labels."""
    if results["orig_label"].isna().all():
        return None
    usable = results["true"].notna().to_numpy() & results["pred"].notna().to_numpy()
    out_of_scope = results.loc[results["true"].isna() & results["orig_label"].notna(), "orig_label"]
    info = {"evaluated_rows": int(usable.sum()),
            "out_of_scope_labels": {str(k): int(v) for k, v in out_of_scope.value_counts().items()},
            "not_scored_labelled": int((results["true"].notna() & results["pred"].isna()).sum())}
    if not usable.any():
        return {**info, "macro_f1": None, "note": "No row has a label the model knows (Benign, DoS/DDoS, BruteForce, PortScan)."}
    index = {c: i for i, c in enumerate(classes)}
    y_true = results.loc[usable, "true"].map(index).to_numpy(dtype=np.int64)
    y_pred = results.loc[usable, "pred"].map(index).to_numpy(dtype=np.int64)
    metrics = classification_metrics(y_true, y_pred, proba[usable], classes)
    present = sorted({classes[i] for i in np.unique(y_true)})
    metrics.update(info, classes_present=present)
    if len(present) < 2:
        metrics["note"] = (f"Only {present[0]} rows have usable labels, so macro-F1 over 4 classes is not meaningful "
                           "here; look at how many rows were flagged instead.")
    return metrics


def _by_label(frame: pd.DataFrame) -> dict[str, int]:
    return {str(k): int(v) for k, v in frame["orig_label"].value_counts().items()} if frame["orig_label"].notna().any() else {}


def run_rules(results: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """(scans, brute, slow) windows; also sets results["rule_hits"]. The slow-scan rule only sees
    flows the one-minute port-scan rule did not catch (sat-polish)."""
    settings = get_settings()
    scans = network_rules.port_scan_windows(results)
    brute = network_rules.brute_force_windows(results)
    slow, slow_hit = network_rules.slow_scan_windows(
        results, network_rules.scan_hit_mask(results, scans), settings.slow_scan_min_ports,
        pd.Timedelta(minutes=settings.slow_scan_window_minutes))
    results["rule_hits"] = network_rules.add_slow_hits(network_rules.flow_hits(results, scans, brute), slow_hit)
    return scans, brute, slow


def rule_summary(results: pd.DataFrame, scans: pd.DataFrame, brute: pd.DataFrame,
                 slow: pd.DataFrame | None = None) -> dict[str, Any]:
    def one(rule: str, windows: pd.DataFrame, measure: str, threshold: int) -> dict[str, Any]:
        hits = results[results["rule_hits"].str.contains(rule, regex=False)]
        sources = []
        for src, part in windows.groupby("src", sort=False):
            peak = part.loc[part[measure].idxmax()]
            sources.append({"src": str(src), "windows": int(len(part)), "peak": int(peak[measure]),
                            "peak_window": peak["window"].strftime("%Y-%m-%d %H:%M"),
                            "flows": int((hits["src"] == src).sum()),
                            "flows_by_label": _by_label(hits[hits["src"] == src])})
        sources.sort(key=lambda s: (-s["windows"], -s["peak"]))
        return {"threshold": threshold, "measure": measure, "windows": int(len(windows)), "sources": sources[:20],
                "source_count": len(sources), "flows": int(len(hits)), "flows_by_label": _by_label(hits)}

    settings = get_settings()
    slow_part = one(network_rules.SLOW_SCAN, slow if slow is not None else pd.DataFrame(columns=["src", "window", "ports", "flows"]),
                    "ports", settings.slow_scan_min_ports)
    return {
        "window_seconds": 60,
        network_rules.PORT_SCAN: one(network_rules.PORT_SCAN, scans, "ports", network_rules.PORT_SCAN_MIN_PORTS),
        network_rules.BRUTE_FORCE: one(network_rules.BRUTE_FORCE, brute, "flows", network_rules.BRUTE_FORCE_MIN_FLOWS),
        network_rules.SLOW_SCAN: {**slow_part, "window_minutes": settings.slow_scan_window_minutes},
        "notes": [
            f"Slow port scan: more than {settings.slow_scan_min_ports} ports from one source within a sliding "
            f"{settings.slow_scan_window_minutes}-minute window, on flows the one-minute rule did not catch: "
            f"{slow_part['source_count']} source(s), {slow_part['flows']:,} flows.",
            "Fixed one-minute windows: CIC-IDS2017 timestamps have minute resolution, so 30 s windows are impossible.",
            "Port scan ignores reply-direction flows (source port < 1024 to destination port >= 1024); a scanner "
            "sending from a low source port (nmap -g 53) would be missed.",
            "No SYN-flood rule: flows carry no per-packet SYN/SYN-ACK timing (DoS is left to the model).",
        ],
    }


def timeline(results: pd.DataFrame, classes: list[str]) -> dict[str, Any]:
    """Flows per minute (or hour) stacked by predicted class, plus rule-hit flows per bucket."""
    if results.empty:
        return {"bucket": "minute", "points": []}
    span = results["time"].max() - results["time"].min()
    bucket = "hour" if span > HOURLY_ABOVE else "minute"
    when = results["time"].dt.floor("h" if bucket == "hour" else "min")
    pred = results["pred"].fillna("Not scored")
    table = pd.crosstab(when, pred)
    rule = results["rule_hits"].ne("").groupby(when).sum()
    points = []
    for t, row in table.iterrows():
        point: dict[str, Any] = {"t": t.strftime("%Y-%m-%d %H:%M")}
        for c in [*classes, "Not scored"]:
            point[c] = int(row.get(c, 0))
        point["rule_hits"] = int(rule.get(t, 0))
        points.append(point)
    return {"bucket": bucket, "points": points}


def top_sources(results: pd.DataFrame) -> list[dict[str, Any]]:
    flagged = results[results["flagged"]]
    if flagged.empty:
        return []
    totals = results["src"].value_counts()
    out = []
    for src, n in flagged["src"].value_counts().head(TOP_SOURCES).items():
        part = flagged[flagged["src"] == src]
        out.append({"src": str(src), "flagged": int(n), "flows": int(totals[src]),
                    "classes": {str(k): int(v) for k, v in part["pred"].value_counts().items() if k != NEGATIVE},
                    "rule_hits": int(part["rule_hits"].ne("").sum())})
    return out


def build_episodes(results: pd.DataFrame, scans: pd.DataFrame, brute: pd.DataFrame, home: tuple,  # type: ignore[type-arg]
                   min_flows: int, slow: pd.DataFrame | None = None) -> tuple[list[network_alerts.Episode], list[network_alerts.Episode]]:
    """(episodes that become alerts, ML episodes below the minimum flow count).

    ML episodes need >= min_flows flows; rule episodes always count. Brute force during a scan
    is folded into the scan; severities are set (confirmation only by alert-worthy ML episodes)."""
    flagged = results[results["flagged"]].copy()
    hosts, roles = network_rules.hosts_for(flagged["src"], flagged["dst"], home)
    flagged["host"], flagged["role"] = hosts, roles
    ml = flagged[flagged["pred"].notna() & (flagged["pred"] != NEGATIVE)]
    ml_eps, below = network_alerts.split_by_minimum(network_alerts.ml_episodes(ml), min_flows)
    scan_eps = network_alerts.rule_episodes(network_rules.PORT_SCAN, flagged[flagged["rule_hits"].str.contains(
        network_rules.PORT_SCAN, regex=False)], scans)
    brute_eps = network_alerts.rule_episodes(network_rules.BRUTE_FORCE, flagged[flagged["rule_hits"].str.contains(
        network_rules.BRUTE_FORCE, regex=False)], brute)
    brute_eps = network_alerts.fold_brute_force_into_scans(scan_eps, brute_eps)
    slow_eps: list[network_alerts.Episode] = []
    if slow is not None and not slow.empty:
        slow_eps = network_alerts.rule_episodes(network_rules.SLOW_SCAN, flagged[flagged["rule_hits"].str.contains(
            network_rules.SLOW_SCAN, regex=False)], slow)
        slow_eps, _ = network_alerts.fold_slow_into_scans(scan_eps, slow_eps)
    rule_eps = [*scan_eps, *slow_eps, *brute_eps]
    network_alerts.rule_severity(rule_eps, ml_eps)
    return [*ml_eps, *rule_eps], below


def attack_coverage(results: pd.DataFrame, episodes: list[network_alerts.Episode],
                    below: list[network_alerts.Episode]) -> dict[str, Any] | None:
    """Labelled files only: per TRUE attack class, how many flows end up in no alert, and why.

    model_missed = the model said Benign and no rule fired (no alert can contain it);
    below_minimum = the model flagged it, but its episode had fewer flows than the alert minimum.
    """
    truth = results["true"]
    if truth.isna().all():
        return None
    covered = np.zeros(len(results), dtype=bool)
    for ep in episodes:
        covered[ep.rows] = True
    small = np.zeros(len(results), dtype=bool)
    for ep in below:
        small[ep.rows] = True
    out = {}
    for cls in sorted(set(truth.dropna()) - {NEGATIVE}):
        is_cls = (truth == cls).to_numpy()
        missed = is_cls & ~covered & ~small
        out[cls] = {"flows": int(is_cls.sum()), "in_alert": int((is_cls & covered).sum()),
                    "below_minimum": int((is_cls & small & ~covered).sum()), "model_missed": int(missed.sum())}
    return out


def _episode_counts(episodes: list[network_alerts.Episode], below: list[network_alerts.Episode],
                   min_flows: int) -> dict[str, Any]:
    counts: dict[str, int] = {}
    for ep in episodes:
        key = f"{ep.source}:{ep.alert_type}"
        counts[key] = counts.get(key, 0) + 1
    below_by_type: dict[str, int] = {}
    for ep in below:
        below_by_type[ep.alert_type] = below_by_type.get(ep.alert_type, 0) + 1
    return {"total": len(episodes), "by_type": counts,
            "brute_force_folded_into_scans": sum(len(ep.during_scan) for ep in episodes),
            "ml_min_flows": min_flows, "ml_below_minimum": len(below),
            "ml_below_minimum_flows": sum(ep.flow_count for ep in below), "ml_below_minimum_by_type": below_by_type}


def write_results(results: pd.DataFrame, path: Path) -> None:
    columns = ["row", "time", "src", "sport", "dst", "dport", "proto", "duration", "pred", "conf",
               "rule_hits", "orig_label", "flagged"]
    frame = results[columns].copy()
    for col in ("pred", "orig_label"):
        frame[col] = frame[col].astype("string")
    path.parent.mkdir(parents=True, exist_ok=True)
    pq.write_table(pa.Table.from_pandas(frame, preserve_index=False), path)


# ----- the job --------------------------------------------------------------------------------
def run_analysis(ctx: JobContext, params: dict[str, Any]) -> dict[str, Any]:
    analysis_id = int(params["analysis_id"])
    _set(analysis_id, status="running")
    try:
        result = _analyse(ctx, analysis_id, Path(params["path"]), bool(params.get("create_alerts")))
    except Exception as exc:
        _set(analysis_id, status="failed", error=str(exc)[:2000])
        raise
    finally:
        if params.get("upload_id"):  # the per-flow results are saved; the uploaded copy is not needed
            uploads.delete_upload(params["upload_id"])
    return result


def _set(analysis_id: int, **values: Any) -> None:
    with SessionLocal() as session:
        row = session.get(NetworkAnalysis, analysis_id)
        if row is None:
            return
        for key, value in values.items():
            setattr(row, key, value)
        session.commit()


def _analyse(ctx: JobContext, analysis_id: int, path: Path, create_alerts: bool) -> dict[str, Any]:
    settings = get_settings()
    model = inference.get_active(SLOT_NETWORK)
    classes: list[str] = model.metadata["classes"]
    features: list[str] = model.metadata["feature_names"]
    _set(analysis_id, model_id=model.model_id, model_name=model.name)
    size = path.stat().st_size
    ctx.log(f"Model #{model.model_id} {model.name}: {len(features)} features, classes {', '.join(classes)}.")
    ctx.log(f"Reading {path.name} ({size / 1024**2:.0f} MB) in chunks of {settings.ingest_chunk_rows:,} rows.")

    parts, probas, offset = [], [], 0
    for chunk in iter_chunks(path, features, settings.ingest_chunk_rows):
        ctx.check_cancelled()
        part, proba = score_chunk(chunk, model, offset)
        parts.append(part)
        probas.append(proba)
        offset += len(part)
        ctx.update(min(70, 5 + offset // 10_000), f"Scored {offset:,} flows")
    if not parts:
        raise AnalysisInputError("The file has no rows.")
    results = pd.concat(parts, ignore_index=True)
    proba = np.vstack(probas)
    del parts, probas
    scored = int(results["pred"].notna().sum())
    ctx.log(f"Scored {scored:,} of {len(results):,} flows; {len(results) - scored:,} not scored (Infinity/NaN).")

    ctx.update(75, "Evaluating against the labels (if any)")
    metrics = evaluate(results, proba, classes)
    del proba
    if metrics and metrics.get("macro_f1") is not None:
        ctx.log(f"Labels found: macro-F1 {metrics['macro_f1']:.6f} on {metrics['evaluated_rows']:,} rows.")

    ctx.update(80, "Running the rule detectors")
    scans, brute, slow = run_rules(results)
    results["flagged"] = (results["pred"].notna() & (results["pred"] != NEGATIVE)) | results["rule_hits"].ne("")
    rules = rule_summary(results, scans, brute, slow)
    ctx.log(f"Rules: port_scan fired in {len(scans)} window(s) ({rules['port_scan']['source_count']} source(s)); "
            f"brute_force in {len(brute)} window(s) ({rules['brute_force']['source_count']} source(s)); "
            f"slow scan from {rules['slow_scan']['source_count']} source(s).")

    ctx.update(85, "Grouping flagged flows into alerts")
    home = network_rules.parse_home_net(settings.home_net)
    episodes, below = build_episodes(results, scans, brute, home, settings.ml_alert_min_flows, slow)
    alerts_info: dict[str, Any] = {"enabled": create_alerts,
                                   "episodes": _episode_counts(episodes, below, settings.ml_alert_min_flows),
                                   "attack_coverage": attack_coverage(results, episodes, below),
                                   "home_net": settings.home_net, "created": [], "extended": []}
    ctx.log(f"{len(below)} ML episode(s) ({sum(e.flow_count for e in below):,} flows) are below the alert minimum "
            f"of {settings.ml_alert_min_flows} flows: flagged, but no alert.")
    if create_alerts:
        with SessionLocal() as session:
            alerts_info.update(network_alerts.save(session, episodes, analysis_id, model.model_id))
        ctx.log(f"Alerts: {len(alerts_info['created'])} created, {len(alerts_info['extended'])} extended.")
    else:
        ctx.log(f"Create alerts is OFF: no alerts saved (it would have made {len(episodes)}).")

    ctx.update(92, "Saving per-flow results")
    out_path = analysis_dir(analysis_id) / "flows.parquet"
    write_results(results, out_path)
    pred_counts = results["pred"].fillna("Not scored").value_counts()
    summary = {
        "class_counts": {c: int(pred_counts.get(c, 0)) for c in [*classes, "Not scored"]},
        "has_labels": metrics is not None,
        "label_counts": _by_label(results),
        "time_range": [results["time"].min().strftime("%Y-%m-%d %H:%M"), results["time"].max().strftime("%Y-%m-%d %H:%M")],
        "timeline": timeline(results, classes),
        "top_sources": top_sources(results),
        "alerts": alerts_info,
    }
    _set(analysis_id, status="done", rows_total=len(results), rows_scored=scored,
         rows_not_scored=len(results) - scored, rows_flagged=int(results["flagged"].sum()),
         metrics=metrics, rule_summary=rules, summary=summary, results_path=str(out_path))
    ctx.update(100, "Done")
    return {"analysis_id": analysis_id, "rows": len(results), "flagged": int(results["flagged"].sum()),
            "macro_f1": metrics.get("macro_f1") if metrics else None,
            "alerts_created": len(alerts_info["created"]), "alerts_extended": len(alerts_info["extended"])}


def delete_all(session: Session) -> int:
    """Demo reset: every analysis row and its results folder."""
    rows = session.query(NetworkAnalysis).all()
    for row in rows:
        shutil.rmtree(analysis_dir(row.id), ignore_errors=True)
        session.delete(row)
    return len(rows)
