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
PORT_SCAN = "port_scan"
BRUTE_FORCE = "brute_force"
RULE_CLASS = {PORT_SCAN: "PortScan", BRUTE_FORCE: "BruteForce"}  # the ML class each rule mirrors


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


# ----- HOME_NET: which end of a flow is "our" machine -------------------------------------------
def parse_home_net(cidrs: list[str]) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    try:
        return tuple(ipaddress.ip_network(c.strip(), strict=False) for c in cidrs)
    except ValueError as exc:
        raise ValueError(f"HOME_NET has an invalid network ({exc}). Fix THREATLENS_HOME_NET in backend/.env.") from None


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
