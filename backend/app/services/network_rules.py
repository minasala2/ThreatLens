"""Rule-based detectors on flows (Phase 7): a baseline the ML model is compared with, and an
explanation a person can check by hand ("this source touched 736 ports in one minute").

Input: a frame with one row per flow and columns `src`, `sport`, `dst`, `dport`, `time`.

Windows are FIXED 60-second buckets (floor of the time to the minute), not sliding windows.
CIC-IDS2017 timestamps have MINUTE resolution ('6/7/2017 3:07'), so every flow of one minute
has the same time and a 30 s window would mean nothing. With second-resolution files the
fixed bucket is a simplification: a scan split across a minute boundary counts as two halves.

Rules (hackathon scope; SYN flood is cut, see PROGRESS.md):
* port_scan: one source reaches MORE THAN 50 distinct destination ports in one window.
  Flows that look like a server's REPLY (source port < 1024, destination port >= 1024) are
  ignored: CICFlowMeter sometimes records a flow from the server side, so its "destination
  port" is the client's random ephemeral port and one busy web server would look like a
  scanner (seen on 7 sources in the CIC test split). Known gap: a scanner that sends from a
  low source port (nmap -g 53) is ignored too.
* brute_force: one source opens MORE THAN 20 flows to destination port 21 (FTP) or 22 (SSH) in
  one window.
* slow_scan (sat-polish): one source reaches MORE THAN 100 distinct destination ports within a
  SLIDING 10-minute window (both configurable), counted only on non-reply flows that the
  one-minute port_scan rule did NOT already catch, so a fast scan is never reported twice.
  Sliding, not fixed buckets: a scan of 8 minutes would often be cut in half by a 10-minute
  bucket boundary. Its alerts use alert type "port_scan" (evidence: "slow scan (10-min window)").
* syn_flood (live DoS, 2026-12-07): ONE destination receives MORE THAN 1,000 connection attempts
  (SYNs, all sources together) in one window, aimed at AT MOST 10 distinct ports. Grouped by the
  destination, not the source, because a DDoS (or spoofed `--rand-source` flood) comes from many
  addresses at once. The port limit keeps a port scan out: `nmap -p 1-1000` also sends 1,000
  SYNs to one machine, but to 1,000 different ports; a flood hammers one service. Live only: the
  offline CIC analysis keeps its ML DoS class and the rules it had (no change to Phase 7 results).
  Limit: live capture only sees TCP SYNs, so UDP and ICMP floods are not detected.
"""

from __future__ import annotations

import ipaddress
from functools import lru_cache

import numpy as np
import pandas as pd

WINDOW = pd.Timedelta(seconds=60)
PORT_SCAN_MIN_PORTS = 50  # fires when distinct ports > this
BRUTE_FORCE_MIN_FLOWS = 20  # fires when flows > this
BRUTE_FORCE_PORTS = (21, 22)
SYN_FLOOD_MIN_SYNS = 1000  # fires when SYNs to one destination in one window > this
SYN_FLOOD_MAX_PORTS = 10  # ...and they hit at most this many distinct ports (else: a scan)
PORT_SCAN = "port_scan"
BRUTE_FORCE = "brute_force"
SLOW_SCAN = "slow_scan"  # rule name in rule_hits / evidence; its alerts are alert type PORT_SCAN
SLOW_SCAN_VARIANT = "slow scan (10-min window)"
SYN_FLOOD = "syn_flood"
RULE_CLASS = {PORT_SCAN: "PortScan", BRUTE_FORCE: "BruteForce", SYN_FLOOD: "DoS/DDoS"}  # the ML class each rule mirrors


def window_start(times: pd.Series) -> pd.Series:
    return times.dt.floor("60s")


def is_reply(sport: pd.Series, dport: pd.Series) -> pd.Series:
    """True for flows recorded from the server side (well-known source port -> ephemeral port)."""
    return (sport < 1024) & (dport >= 1024)


def port_scan_windows(flows: pd.DataFrame, min_ports: int = PORT_SCAN_MIN_PORTS) -> pd.DataFrame:
    """One row per (src, window) that fires: columns src, window, ports (distinct), flows."""
    use = flows[~is_reply(flows["sport"], flows["dport"])]
    grouped = use.assign(window=window_start(use["time"])).groupby(["src", "window"], observed=True)
    table = grouped.agg(ports=("dport", "nunique"), flows=("dport", "size")).reset_index()
    return table[table["ports"] > min_ports].reset_index(drop=True)


def brute_force_windows(flows: pd.DataFrame, min_flows: int = BRUTE_FORCE_MIN_FLOWS) -> pd.DataFrame:
    """One row per (src, window) that fires: columns src, window, flows, ports (distinct)."""
    use = flows[flows["dport"].isin(BRUTE_FORCE_PORTS)]
    grouped = use.assign(window=window_start(use["time"])).groupby(["src", "window"], observed=True)
    table = grouped.agg(flows=("dport", "size"), ports=("dport", "nunique")).reset_index()
    return table[table["flows"] > min_flows].reset_index(drop=True)


def syn_flood_windows(flows: pd.DataFrame, min_syns: int = SYN_FLOOD_MIN_SYNS,
                      max_ports: int = SYN_FLOOD_MAX_PORTS) -> pd.DataFrame:
    """One row per (dst, window) that fires: columns dst, window, flows (SYNs), sources (distinct
    source addresses), ports (distinct destination ports)."""
    grouped = flows.assign(window=window_start(flows["time"])).groupby(["dst", "window"], observed=True)
    table = grouped.agg(flows=("dport", "size"), sources=("src", "nunique"), ports=("dport", "nunique")).reset_index()
    return table[(table["flows"] > min_syns) & (table["ports"] <= max_ports)].reset_index(drop=True)


def flood_hit_mask(flows: pd.DataFrame, floods: pd.DataFrame) -> pd.Series:
    """Flows inside a (dst, window) that the syn_flood rule fired for."""
    key = pd.MultiIndex.from_arrays([flows["dst"], window_start(flows["time"])])
    return pd.Series(key.isin(pd.MultiIndex.from_frame(floods[["dst", "window"]])), index=flows.index)


def brute_hit_mask(flows: pd.DataFrame, brute: pd.DataFrame) -> pd.Series:
    """Flows the brute_force rule counted: port 21/22 inside a (src, window) that fired."""
    key = pd.MultiIndex.from_arrays([flows["src"], window_start(flows["time"])])
    hit = key.isin(pd.MultiIndex.from_frame(brute[["src", "window"]])) & flows["dport"].isin(BRUTE_FORCE_PORTS).to_numpy()
    return pd.Series(hit, index=flows.index)


def slow_scan_windows(flows: pd.DataFrame, exclude: pd.Series | None = None, min_ports: int = 100,
                      window: pd.Timedelta = pd.Timedelta(minutes=10)) -> tuple[pd.DataFrame, pd.Series]:
    """(windows, hits). Sliding window per source over non-reply flows not in `exclude`.

    windows: one row per (src, minute) in which a window ENDING then held > min_ports distinct
             ports; columns src, window (that minute), ports (the most seen), flows (in that window).
    hits:    boolean per flow of `flows`: the flow lies inside a window that fired.
    """
    hits = np.zeros(len(flows), dtype=bool)
    position = pd.Series(np.arange(len(flows)), index=flows.index)
    use = flows[~is_reply(flows["sport"], flows["dport"])]
    if exclude is not None:
        use = use[~exclude.reindex(use.index, fill_value=False).to_numpy()]
    # Cheap first cut: a source with <= min_ports distinct ports in the WHOLE input can never fire.
    wide = use.groupby("src", observed=True)["dport"].nunique()
    use = use[use["src"].isin(wide[wide > min_ports].index)]
    span = int(window.value)  # nanoseconds
    best: dict[tuple[str, int], tuple[int, int]] = {}  # (src, minute) -> (ports, flows)
    for src, part in use.sort_values("time", kind="stable").groupby("src", sort=False, observed=True):
        times = part["time"].to_numpy("datetime64[ns]").astype("int64")
        ports = part["dport"].to_numpy().astype("int64")
        inside = np.zeros(len(part) + 1, dtype=np.int64)  # +1 at a window start, -1 after its end
        counts: dict[int, int] = {}
        j = 0
        for i in range(len(part)):
            counts[ports[i]] = counts.get(ports[i], 0) + 1
            while times[j] <= times[i] - span:  # window = (t - 10 min, t]
                counts[ports[j]] -= 1
                if counts[ports[j]] == 0:
                    del counts[ports[j]]
                j += 1
            if len(counts) > min_ports:
                inside[j] += 1
                inside[i + 1] -= 1
                key = (str(src), int(times[i] // 60_000_000_000))
                if len(counts) > best.get(key, (0, 0))[0]:
                    best[key] = (len(counts), i - j + 1)
        marked = np.cumsum(inside[:-1]) > 0
        hits[position.loc[part.index[marked]].to_numpy()] = True
    rows = [(src, pd.Timestamp(minute * 60_000_000_000), p, f) for (src, minute), (p, f) in sorted(best.items())]
    windows = pd.DataFrame(rows, columns=["src", "window", "ports", "flows"])
    return windows, pd.Series(hits, index=flows.index)


def flow_hits(flows: pd.DataFrame, scans: pd.DataFrame, brute: pd.DataFrame) -> pd.Series:
    """Per flow: '', 'port_scan', 'brute_force' or 'port_scan+brute_force'.

    A flow belongs to a hit when its (src, window) fired AND it is the kind of flow the rule
    counted (not a reply for port_scan; port 21/22 for brute_force).
    """
    key = pd.MultiIndex.from_arrays([flows["src"], window_start(flows["time"])])
    in_scan = key.isin(pd.MultiIndex.from_frame(scans[["src", "window"]])) & ~is_reply(flows["sport"], flows["dport"]).to_numpy()
    in_brute = key.isin(pd.MultiIndex.from_frame(brute[["src", "window"]])) & flows["dport"].isin(BRUTE_FORCE_PORTS).to_numpy()
    out = np.where(in_scan & in_brute, f"{PORT_SCAN}+{BRUTE_FORCE}",
                   np.where(in_scan, PORT_SCAN, np.where(in_brute, BRUTE_FORCE, "")))
    return pd.Series(out, index=flows.index)


def scan_hit_mask(flows: pd.DataFrame, scans: pd.DataFrame) -> pd.Series:
    """Flows the ONE-MINUTE port_scan rule counted (the slow rule leaves these out)."""
    key = pd.MultiIndex.from_arrays([flows["src"], window_start(flows["time"])])
    hit = key.isin(pd.MultiIndex.from_frame(scans[["src", "window"]])) & ~is_reply(flows["sport"], flows["dport"]).to_numpy()
    return pd.Series(hit, index=flows.index)


def add_slow_hits(rule_hits: pd.Series, slow: pd.Series) -> pd.Series:
    """'' -> 'slow_scan', 'brute_force' -> 'brute_force+slow_scan' where the slow rule hit."""
    joined = np.where(rule_hits.eq(""), SLOW_SCAN, rule_hits + "+" + SLOW_SCAN)
    return pd.Series(np.where(slow.to_numpy(), joined, rule_hits.to_numpy()), index=rule_hits.index)


# ----- HOME_NET: which end of a flow is "our" machine -------------------------------------------
def parse_home_net(cidrs: list[str]) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    try:
        return tuple(ipaddress.ip_network(c.strip(), strict=False) for c in cidrs)
    except ValueError as exc:
        raise ValueError(f"HOME_NET has an invalid network ({exc}). Fix THREATIFIER_HOME_NET in backend/.env.") from None


@lru_cache(maxsize=200_000)
def _in_home(ip: str, home: tuple) -> bool:  # type: ignore[type-arg]
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address.version == net.version and address in net for net in home)


def host_for(src: str, dst: str, home: tuple) -> tuple[str, str]:  # type: ignore[type-arg]
    """(host_ip, host_role). The HOME_NET end of the flow: src if it is inside, else dst if it is
    inside, else src. Role "originator" = the host STARTED the activity (a sign it may be
    compromised); "target" = the activity was aimed AT it (a DoS hitting a host says nothing
    about whether that host clicked a phishing link). Phase 8 uses the role."""
    if _in_home(src, home):
        return src, "originator"
    if _in_home(dst, home):
        return dst, "target"
    return src, "originator"


def hosts_for(src: pd.Series, dst: pd.Series, home: tuple) -> tuple[np.ndarray, np.ndarray]:  # type: ignore[type-arg]
    pairs = [host_for(s, d, home) for s, d in zip(src.astype(str), dst.astype(str))]
    if not pairs:
        return np.array([], dtype=object), np.array([], dtype=object)
    hosts, roles = zip(*pairs)
    return np.array(hosts, dtype=object), np.array(roles, dtype=object)
