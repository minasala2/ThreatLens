"""Turn flagged flows into a SMALL number of alerts (Phase 7 alert aggregation).

One alert per "episode": flows with the same key whose times are chained with gaps of at most
MERGE_GAP (5 minutes). A flow more than 5 minutes after the episode's last flow starts a new
one. Why 5 minutes and not 60 s: CIC times are per minute, so one quiet minute inside a scan
would already split it (60 s gave 10 alerts for ONE scan of 192.168.10.8; 5 minutes gives 1).

Keys:
* ML ("ids-ml"): predicted class + host_ip + src_ip. Only episodes with at least
  `ml_alert_min_flows` flows (default 5) become alerts; smaller ones stay visible as flagged
  flows and are counted in the analysis summary, so a single odd flow does not page anyone.
* Rules ("ids-rule"): rule + src_ip. host_ip is the most common HOME_NET host among the rule's
  flows, so a scan from outside that touches 200 of our machines is one alert, not 200.

Severity (Appendix G):
* ML: band of the mean confidence; DoS/DDoS at least "high".
* Rules: band of the rule score, but at most "medium" ... unless the model CONFIRMS it (an ML
  alert of the matching class from the same source overlapping in time; that ML episode must
  itself meet the minimum flow count), then at least the ML alert's severity. Rule score = 1 - threshold / peak (51 ports -> 0.02, 736 ports -> 0.93).

Brute force inside a scan: a brute_force episode overlapping (within the gap) a port_scan
episode of the SAME source is not a separate alert. A scanner probing port 21 forty times a
minute trips the brute-force rule too; the hit is attached to the scan's evidence instead.

Saving: each episode first looks for an open alert to extend (shared 6b de-duplication in
services/alerts.py), then creates a new one. Every alert stores the analysis ids it came from.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import numpy as np
import pandas as pd
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models.scan import Alert
from app.services import alerts, correlation
from app.services.network_rules import (
    BRUTE_FORCE,
    BRUTE_FORCE_MIN_FLOWS,
    BRUTE_FORCE_PORTS,
    PORT_SCAN,
    PORT_SCAN_MIN_PORTS,
    RULE_CLASS,
    SLOW_SCAN,
    SLOW_SCAN_VARIANT,
    SYN_FLOOD,
    SYN_FLOOD_MIN_SYNS,
)

MERGE_GAP = pd.Timedelta(minutes=5)
TOP_PORTS = 5
KEPT_PORTS = 20  # port counts kept in evidence so a later extension can add to them
THRESHOLDS = {PORT_SCAN: PORT_SCAN_MIN_PORTS, BRUTE_FORCE: BRUTE_FORCE_MIN_FLOWS, SYN_FLOOD: SYN_FLOOD_MIN_SYNS}


@dataclass
class Episode:
    source: str  # "ids-ml" | "ids-rule"
    alert_type: str  # ML class or rule name
    src_ip: str
    host_ip: str
    host_role: str
    dst_ip: str  # the most common destination
    first: datetime
    last: datetime
    flow_count: int
    port_counts: dict[int, int]
    dst_counts: dict[str, int]
    mean_confidence: float | None = None  # ML only
    rule: dict[str, Any] | None = None  # rule only: windows, peak, peak_window, threshold
    during_scan: list[dict[str, Any]] = field(default_factory=list)
    score: float = 0.0
    severity: str = "low"
    confirmed_by_ml: bool = False
    rows: np.ndarray | None = field(default=None, repr=False)  # result-row index of its flows (not saved)


# ----- grouping -------------------------------------------------------------------------------
def chain_ids(times: pd.Series, gap: pd.Timedelta = MERGE_GAP) -> np.ndarray:
    """Episode number per (sorted) time: a new episode starts when the gap to the previous
    flow is MORE than `gap`. Exactly `gap` still extends."""
    diffs = times.diff()
    return (diffs > gap).cumsum().to_numpy()


def _common(values: pd.Series) -> str:
    return str(values.value_counts().index[0])


def _episode_rows(flows: pd.DataFrame, keys: list[str], gap: pd.Timedelta) -> list[tuple[Any, pd.DataFrame]]:
    out = []
    for key, group in flows.sort_values("time", kind="stable").groupby(keys, sort=True, observed=True):
        for _, part in group.groupby(chain_ids(group["time"], gap), sort=True):
            out.append((key, part))
    return out


def _base(part: pd.DataFrame, source: str, alert_type: str, src: str) -> Episode:
    host = _common(part["host"])
    role = _common(part.loc[part["host"] == host, "role"])
    return Episode(
        source=source, alert_type=alert_type, src_ip=src, host_ip=host, host_role=role,
        dst_ip=_common(part["dst"]), first=part["time"].min().to_pydatetime(), last=part["time"].max().to_pydatetime(),
        flow_count=len(part), port_counts={int(p): int(c) for p, c in Counter(part["dport"].astype(int)).most_common(KEPT_PORTS)},
        dst_counts={str(d): int(c) for d, c in part["dst"].value_counts().head(TOP_PORTS).items()},
        rows=part.index.to_numpy(),
    )


def is_small_ml(flow_count: int) -> bool:
    """Fewer flows than `ml_small_alert_flows`: a few odd flows are a weak signal."""
    return flow_count < get_settings().ml_small_alert_flows


def ml_severity(score: float, alert_type: str, flow_count: int) -> str:
    """Appendix G band of the mean confidence, DoS/DDoS at least high, BUT a small ML alert is
    at most medium (Friday polish: the cap wins over the DoS floor)."""
    floor = "high" if alert_type == "DoS/DDoS" else "low"
    severity = alerts.higher_severity(alerts.severity_band(score), floor)
    return alerts.lower_severity(severity, "medium") if is_small_ml(flow_count) else severity


def ml_episodes(flagged: pd.DataFrame, gap: pd.Timedelta = MERGE_GAP) -> list[Episode]:
    """flagged: non-Benign ML flows with time, src, dst, dport, host, role, pred, conf."""
    episodes = []
    for (pred, _host, src), part in _episode_rows(flagged, ["pred", "host", "src"], gap):
        ep = _base(part, "ids-ml", str(pred), str(src))
        ep.mean_confidence = float(part["conf"].mean())
        ep.score = round(ep.mean_confidence, 6)
        ep.severity = ml_severity(ep.score, ep.alert_type, ep.flow_count)
        episodes.append(ep)
    return episodes


def rule_episodes(rule: str, hits: pd.DataFrame, windows: pd.DataFrame, gap: pd.Timedelta = MERGE_GAP) -> list[Episode]:
    """hits: flows of this rule (time, src, dst, dport, host, role); windows: its fired windows.
    A slow_scan episode becomes alert type PORT_SCAN, with rule name and variant in its evidence."""
    measure = "ports" if rule in (PORT_SCAN, SLOW_SCAN) else "flows"
    threshold = get_settings().slow_scan_min_ports if rule == SLOW_SCAN else THRESHOLDS[rule]
    episodes = []
    for src, part in _episode_rows(hits, ["src"], gap):
        src = src[0] if isinstance(src, tuple) else src
        ep = _base(part, "ids-rule", rule, str(src))
        start, end = pd.Timestamp(ep.first).floor("60s"), pd.Timestamp(ep.last)
        own = windows[(windows["src"] == src) & (windows["window"] >= start) & (windows["window"] <= end)]
        peak = own.loc[own[measure].idxmax()]
        ep.rule = {"name": rule, "measure": measure, "threshold": threshold, "windows": int(len(own)),
                   "peak": int(peak[measure]), "peak_window": peak["window"].strftime("%Y-%m-%d %H:%M")}
        if rule == SLOW_SCAN:
            ep.alert_type = PORT_SCAN
            ep.rule.update(variant=SLOW_SCAN_VARIANT, window_minutes=get_settings().slow_scan_window_minutes)
        ep.score = round(1 - threshold / ep.rule["peak"], 6)
        episodes.append(ep)
    return episodes


def flood_episodes(hits: pd.DataFrame, windows: pd.DataFrame, gap: pd.Timedelta = MERGE_GAP) -> list[Episode]:
    """syn_flood episodes, one per VICTIM (dst) and chain of minutes, whatever the sources.

    hits: flood flows (time, src, dst, dport, host, role); windows: syn_flood_windows output.
    src_ip is the most common source; the evidence keeps how many sources took part, which is
    what tells a DoS (one source) from a DDoS (many) apart."""
    episodes = []
    for dst, part in _episode_rows(hits, ["dst"], gap):
        dst = dst[0] if isinstance(dst, tuple) else dst
        ep = _base(part, "ids-rule", SYN_FLOOD, _common(part["src"]))
        start, end = pd.Timestamp(ep.first).floor("60s"), pd.Timestamp(ep.last)
        own = windows[(windows["dst"] == dst) & (windows["window"] >= start) & (windows["window"] <= end)]
        peak = own.loc[own["flows"].idxmax()]
        ep.rule = {"name": SYN_FLOOD, "measure": "flows", "threshold": SYN_FLOOD_MIN_SYNS, "windows": int(len(own)),
                   "peak": int(peak["flows"]), "peak_window": peak["window"].strftime("%Y-%m-%d %H:%M"),
                   "victim": str(dst), "sources": int(part["src"].nunique())}
        ep.score = round(1 - SYN_FLOOD_MIN_SYNS / ep.rule["peak"], 6)
        episodes.append(ep)
    return episodes


def split_by_minimum(ml_eps: list[Episode], min_flows: int) -> tuple[list[Episode], list[Episode]]:
    """(episodes that become alerts, episodes below the minimum flow count)."""
    return [e for e in ml_eps if e.flow_count >= min_flows], [e for e in ml_eps if e.flow_count < min_flows]


def _overlaps(a: Episode, b: Episode, gap: pd.Timedelta) -> bool:
    return a.first - gap <= b.last and b.first <= a.last + gap


def fold_brute_force_into_scans(scans: list[Episode], brutes: list[Episode],
                                gap: pd.Timedelta = MERGE_GAP) -> list[Episode]:
    """Attach brute-force episodes that happen DURING a scan from the same source to that scan.
    Returns the brute-force episodes that stay alerts of their own."""
    remaining = []
    for brute in brutes:
        scan = next((s for s in scans if s.src_ip == brute.src_ip and _overlaps(s, brute, gap)), None)
        if scan is None:
            remaining.append(brute)
            continue
        ports = "/".join(str(p) for p in sorted(brute.port_counts))
        scan.during_scan.append({
            "pattern": "brute_force", "ports": sorted(brute.port_counts), "flows": brute.flow_count,
            "windows": brute.rule["windows"], "peak_flows_per_minute": brute.rule["peak"],
            "first_seen": brute.first.isoformat(sep=" "), "last_seen": brute.last.isoformat(sep=" "),
            "note": f"repeated connections to port {ports} during the scan (brute-force pattern)",
        })
    return remaining


def fold_floods_into_brute_force(brutes: list[Episode], floods: list[Episode],
                                 gap: pd.Timedelta = MERGE_GAP) -> list[Episode]:
    """A "flood" from ONE source, only on login ports (21/22), during that source's brute-force
    episode IS the brute force: a password guesser retries refused connections so fast (sshd's
    MaxStartups) that it can pass 1,000 SYNs a minute. Found live 2026-12-07: nmap ssh-brute
    made 2,106 SYNs/min to port 22 and raised a brute_force AND a syn_flood alert. The flood is
    attached to the brute-force alert instead. Returns the floods that stay alerts of their own;
    a flood from many sources (DDoS) on port 22 stays a flood."""
    remaining = []
    for fl in floods:
        rule = fl.rule or {}
        login_only = set(fl.port_counts) <= set(BRUTE_FORCE_PORTS)
        brute = next((b for b in brutes if b.src_ip == fl.src_ip and b.dst_ip == fl.dst_ip and _overlaps(b, fl, gap)), None)
        if rule.get("sources", 0) != 1 or not login_only or brute is None:
            remaining.append(fl)
            continue
        brute.during_scan.append({
            "pattern": "syn_flood", "ports": sorted(fl.port_counts), "flows": fl.flow_count,
            "windows": rule["windows"], "peak_flows_per_minute": rule["peak"],
            "first_seen": fl.first.isoformat(sep=" "), "last_seen": fl.last.isoformat(sep=" "),
            "note": "the password attack ran at flood rate (over 1,000 connection attempts a minute)",
        })
    return remaining


def fold_slow_into_scans(scans: list[Episode], slows: list[Episode], gap: pd.Timedelta = MERGE_GAP) -> tuple[list[Episode], int]:
    """(slow episodes that stay, how many were folded). A slow-scan episode of the same source
    next to a one-minute scan is the same scan's quiet tail: the fast alert already covers it."""
    keep = [s for s in slows if not any(f.src_ip == s.src_ip and _overlaps(f, s, gap) for f in scans)]
    return keep, len(slows) - len(keep)


def rule_severity(rule_eps: list[Episode], ml_eps: list[Episode], gap: pd.Timedelta = MERGE_GAP) -> None:
    """Rule-only alerts are at most medium; an overlapping ML alert of the same class confirms.
    Pass only ML episodes that BECOME alerts (meet the minimum): a 1-flow episode confirms nothing."""
    for ep in rule_eps:
        ep.severity = alerts.lower_severity(alerts.severity_band(ep.score), "medium")
        wanted = RULE_CLASS[ep.alert_type]
        confirming = [m for m in ml_eps if m.alert_type == wanted and m.src_ip == ep.src_ip and _overlaps(m, ep, gap)]
        if confirming:
            ep.confirmed_by_ml = True
            ep.severity = alerts.higher_severity(ep.severity, "medium", *(m.severity for m in confirming))


# ----- wording --------------------------------------------------------------------------------
def _ports_text(port_counts: dict[int, int]) -> str:
    top = sorted(port_counts.items(), key=lambda kv: -kv[1])[:TOP_PORTS]
    return ", ".join(f"{p} ({c:,})" for p, c in top)


def _role_text(ep: Episode) -> str:
    if ep.host_role == "originator":
        return f"{ep.host_ip} is in HOME_NET and STARTED this traffic (originator)."
    return f"{ep.host_ip} is in HOME_NET and was the TARGET of this traffic; the source {ep.src_ip} is outside."


def describe(ep: Episode) -> tuple[str, list[str]]:
    """(title, explanation sentences) in plain language."""
    when = f"{ep.first:%Y-%m-%d %H:%M} to {ep.last:%H:%M}"
    if ep.source == "ids-ml":
        title = f"{ep.alert_type} traffic from {ep.src_ip} (model)"
        lines = [f"The model classified {ep.flow_count:,} flow(s) from {ep.src_ip} as {ep.alert_type}, "
                 f"mean confidence {ep.mean_confidence:.0%}, {when}.",
                 f"Top destination ports: {_ports_text(ep.port_counts)}."]
        if is_small_ml(ep.flow_count):
            lines.append(f"Only {ep.flow_count} flows (fewer than {get_settings().ml_small_alert_flows}): severity is "
                         "capped at medium, because a few odd flows are often a false positive.")
    else:
        rule = ep.rule or {}
        if rule.get("name") == SLOW_SCAN:
            title = f"Slow port scan from {ep.src_ip}: {rule['peak']:,} ports in {rule['window_minutes']} minutes (rule)"
            lines = [f"{ep.src_ip} reached {rule['peak']:,} distinct destination ports within {rule['window_minutes']} minutes "
                     f"(window ending {rule['peak_window']}), staying under the one-minute rule's {PORT_SCAN_MIN_PORTS} "
                     f"ports per minute; the {SLOW_SCAN_VARIANT} rule fires above {rule['threshold']} ports.",
                     f"{when}, {ep.flow_count:,} flows."]
        elif ep.alert_type == PORT_SCAN:
            title = f"Port scan from {ep.src_ip}: {rule['peak']:,} ports in one minute (rule)"
            lines = [f"{ep.src_ip} reached {rule['peak']:,} distinct destination ports in the minute starting "
                     f"{rule['peak_window']}; the rule fires above {rule['threshold']} ports per minute.",
                     f"The rule fired in {rule['windows']} one-minute window(s), {when}, {ep.flow_count:,} flows."]
        elif ep.alert_type == SYN_FLOOD:
            kind = "DDoS" if rule["sources"] > 1 else "DoS"
            title = f"SYN flood ({kind}) against {rule['victim']}: {rule['peak']:,} connection attempts in one minute (rule)"
            lines = [f"{rule['victim']} received {rule['peak']:,} connection attempts (SYN) in the minute starting "
                     f"{rule['peak_window']}, aimed at port(s) {_ports_text(ep.port_counts)}; the rule fires above "
                     f"{rule['threshold']:,} per minute to one machine on at most 10 ports.",
                     f"{rule['sources']:,} source address(es) took part"
                     + (f", most from {ep.src_ip}." if rule["sources"] > 1 else f": {ep.src_ip}.")
                     + f" {rule['windows']} one-minute window(s), {when}, {ep.flow_count:,} SYNs."]
        else:
            title = f"Brute force from {ep.src_ip}: {rule['peak']:,} login attempts in one minute (rule)"
            lines = [f"{ep.src_ip} opened {rule['peak']:,} connections to port 21/22 in the minute starting "
                     f"{rule['peak_window']}; the rule fires above {rule['threshold']} per minute.",
                     f"The rule fired in {rule['windows']} one-minute window(s), {when}, {ep.flow_count:,} flows."]
        for extra in ep.during_scan:
            lines.append(f"Also: {extra['note']}: {extra['flows']:,} flows in {extra['windows']} minute(s), "
                         f"up to {extra['peak_flows_per_minute']} per minute.")
        lines.append("Confirmed by the model (overlapping ML alert of the same class)." if ep.confirmed_by_ml
                     else "Rule only: severity is capped at medium until the model confirms it (Appendix G).")
    lines.append(_role_text(ep))
    return title, lines


# ----- saving ---------------------------------------------------------------------------------
def _evidence(ep: Episode, analysis_id: int | None, model_id: int | None) -> dict[str, Any]:
    top = sorted(ep.port_counts.items(), key=lambda kv: -kv[1])
    return {
        # analysis_id None = live capture (live-lite branch): no analysis row to point at.
        "analysis_ids": [] if analysis_id is None else [analysis_id], "live": analysis_id is None,
        "host_role": ep.host_role, "flow_count": ep.flow_count,
        "dst_port_counts": {str(p): c for p, c in top[:KEPT_PORTS]},
        "top_dst_ports": [{"port": p, "count": c} for p, c in top[:TOP_PORTS]],
        "dst_ips": ep.dst_counts, "mean_confidence": ep.mean_confidence, "rule": ep.rule,
        "during_scan": ep.during_scan, "confirmed_by_ml": ep.confirmed_by_ml, "model_id": model_id,
    }


def _extend(alert: Alert, ep: Episode, analysis_id: int | None) -> None:
    """Same thing seen again (or the next part of it): add counts, widen the time span."""
    ev = dict(alert.evidence or {})  # a new dict so SQLAlchemy notices the JSON change
    old_n = int(ev.get("flow_count", 0))
    counts = Counter({int(p): c for p, c in ev.get("dst_port_counts", {}).items()}) + Counter(ep.port_counts)
    top = counts.most_common(KEPT_PORTS)
    if ep.mean_confidence is not None and ev.get("mean_confidence") is not None:
        ev["mean_confidence"] = (ev["mean_confidence"] * old_n + ep.mean_confidence * ep.flow_count) / (old_n + ep.flow_count)
    ev["flow_count"] = old_n + ep.flow_count
    ev["dst_port_counts"] = {str(p): c for p, c in top}
    ev["top_dst_ports"] = [{"port": p, "count": c} for p, c in top[:TOP_PORTS]]
    if analysis_id is not None:
        ev["analysis_ids"] = sorted({*ev.get("analysis_ids", []), analysis_id})
    ev["during_scan"] = [*ev.get("during_scan", []), *ep.during_scan]
    ev["confirmed_by_ml"] = bool(ev.get("confirmed_by_ml")) or ep.confirmed_by_ml
    if ep.rule and ev.get("rule") and ep.rule["peak"] > ev["rule"]["peak"]:
        ev["rule"] = {**ep.rule, "windows": ev["rule"]["windows"] + ep.rule["windows"]}
    elif ep.rule and ev.get("rule"):
        ev["rule"] = {**ev["rule"], "windows": ev["rule"]["windows"] + ep.rule["windows"]}
    alert.evidence = ev
    alert.hit_count = (alert.hit_count or 1) + 1
    alerts.widen(alert, ep.first, ep.last)
    alert.score = max(alert.score, ep.score)
    if alert.source == "ids-ml":
        # Re-judged on the TOTAL flow count: a small alert that grows past the limit is uncapped.
        alert.severity = ml_severity(alert.score, alert.alert_type, ev["flow_count"])
    else:
        alert.severity = alerts.higher_severity(alert.severity, ep.severity)
    by = "live capture" if analysis_id is None else f"analysis #{analysis_id}"
    alert.explanation = [*alert.explanation, f"Extended by {by}: +{ep.flow_count:,} flows "
                                              f"({ep.first:%H:%M}-{ep.last:%H:%M})."]


def save(session: Session, episodes: list[Episode], analysis_id: int | None, model_id: int | None) -> dict[str, list[int]]:
    """Extend an open alert or create a new one per episode. Returns {"created": [...], "extended": [...]}.
    analysis_id None = the episodes come from live capture, not from a saved analysis."""
    created, extended = [], []
    for ep in episodes:
        existing = alerts.find_open_alert(
            session, source=ep.source, alert_type=ep.alert_type, host_ip=ep.host_ip,
            start=ep.first, end=ep.last, window=MERGE_GAP.to_pytimedelta(),
            # A flood is the same attack while it hits the same VICTIM, even when the sources change
            # (DDoS / spoofed addresses); everything else is the same while the SOURCE is the same.
            same=(lambda alert, dst=ep.dst_ip: alert.dst_ip == dst) if ep.alert_type == SYN_FLOOD
            else (lambda alert, src=ep.src_ip: alert.src_ip == src),
        )
        if existing is not None:
            _extend(existing, ep, analysis_id)
            extended.append(existing.id)
            continue
        title, lines = describe(ep)
        alert = Alert(
            source=ep.source, alert_type=ep.alert_type, severity=ep.severity, score=ep.score, title=title,
            explanation=lines, host_ip=ep.host_ip, src_ip=ep.src_ip, dst_ip=ep.dst_ip, event_time=ep.first,
            evidence=_evidence(ep, analysis_id, model_id), model_id=model_id if ep.source == "ids-ml" else None,
            status="new", hit_count=1, first_seen=ep.first, last_seen=ep.last,
        )
        session.add(alert)
        session.flush()  # gives alert.id; also makes it findable by the next episode
        created.append(alert.id)
    session.commit()
    # After the commit on purpose: the alerts are saved even if correlation fails (Phase 8).
    correlation.safe_correlate(session, [*created, *sorted(set(extended))])
    return {"created": created, "extended": sorted(set(extended))}
