"""Live mode, rules only (live-lite branch): listen on one interface and run the network rules.

Rules on live traffic (all in services/network_rules.py):
* port_scan (one minute) and slow_scan (10 minutes): PortScan class;
* brute_force: more than 20 connections a minute from one source to FTP/SSH (21/22): BruteForce
  class (added for live mode 2026-12-07; the rule existed for flow files since Phase 7);
* syn_flood: more than 1,000 SYNs a minute to one machine on at most 10 ports: DoS/DDoS class
  (live only, 2026-12-07).
So all three attack classes of the project scope are detected on real traffic, not only in files.

What it does
* Listens (never sends) on one interface with scapy + Npcap, keeping only TCP packets with SYN
  set and ACK not set: a connection attempt. Each one becomes a tiny "flow" row
  (time, src, sport, dst, dport), the same columns services/network_rules.py works on.
* Every 60 s the buffered rows go through the EXISTING rule + alert + correlation code:
  network_rules.port_scan_windows -> network_alerts.rule_episodes -> network_alerts.save
  (which de-duplicates and calls correlation), so a phishing click on the same host links.

Why no ML here: our models need the exact CICFlowMeter feature set (80+ flow statistics). A
quick live extractor would compute them differently, and the model would be judged on numbers it
never saw. The GUI says so: "Live mode: rules only. AI models run on flow files."

Clock: packet times are LOCAL naive datetimes, like the phishing scanner's event_time
(scanner.clean_event_time). UTC here would put the two clocks hours apart and break R1.

Windows: a scan of the laptop's OWN IP never reaches the Wi-Fi adapter; it goes through the
Npcap loopback adapter (\\Device\\NPF_Loopback). Spike 2026-10-09: 999 SYNs
192.168.0.160 -> 192.168.0.160 on loopback, 0 on Wi-Fi, for `nmap -sT -p 1-1000`.

SAFETY: this module only imports scapy's sniffing API. tests/test_live.py fails if a scapy
send function (send, sendp, sr, sr1, srp, ...) appears in this file.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import pandas as pd
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import SessionLocal
from app.models.app_setting import AppSetting
from app.services import network_alerts, network_rules

logger = logging.getLogger(__name__)

CHECK_EVERY_S = 60
# BPF: SYN set, ACK not set = the first packet of a TCP connection (replies are SYN+ACK).
SYN_ONLY_FILTER = "tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn"
MAX_BUFFER = 500_000  # rows kept between two checks; a laptop never needs more for the demo
HOME_NET_KEY = "live_home_net"
LOOPBACK_NAME = "\\Device\\NPF_Loopback"

Row = tuple[datetime, str, int, str, int]  # time, src, sport, dst, dport


class LiveError(Exception):
    """A problem the user can fix (bad HOME_NET, interface not found, no permission)."""


# ----- interfaces and HOME_NET ----------------------------------------------------------------
def list_interfaces() -> list[dict[str, Any]]:
    """Interfaces Npcap can open: id (what scapy opens), name, description, IPv4 addresses."""
    from scapy.all import conf  # lazy: scapy is slow to import and only live mode needs it

    out = []
    for iface in conf.ifaces.values():
        ips = [ip for ip in (iface.ips.get(4) or []) if not ip.startswith("169.254.")]
        out.append({"id": iface.network_name, "name": iface.name, "description": iface.description,
                    "ips": ips, "loopback": iface.network_name == LOOPBACK_NAME})
    # Loopback first: it is the one the own-IP demo needs; then interfaces that have an address.
    return sorted(out, key=lambda i: (not i["loopback"], not i["ips"], i["name"]))


def default_route_ip() -> str | None:
    """The IP this laptop uses to reach the internet (the Wi-Fi one), read from the routing
    table. Nothing is sent: scapy only looks the route up."""
    from scapy.all import conf

    try:
        ip = conf.route.route("0.0.0.0")[1]
    except Exception:  # noqa: BLE001 - no route (offline): fall back to interface order
        return None
    return None if ip in ("0.0.0.0", "") else ip


def local_ips(interfaces: list[dict[str, Any]] | None = None) -> list[str]:
    """This machine's real IPv4 addresses (no 127.x, no 169.254.x link-local), the default-route
    IP first, so the demo command does not pick the VirtualBox host-only adapter."""
    ips = [ip for i in (interfaces or list_interfaces()) for ip in i["ips"] if not ip.startswith("127.")]
    main = default_route_ip()
    return sorted(dict.fromkeys(ips), key=lambda ip: ip != main)


def parse_live_home_net(cidrs: list[str]) -> tuple:  # type: ignore[type-arg]
    cleaned = [c.strip() for c in cidrs if c.strip()]
    if not cleaned:
        raise LiveError("HOME_NET is empty. Add at least your laptop's IP, e.g. 192.168.0.160/32.")
    try:
        return tuple(ipaddress.ip_network(c, strict=False) for c in cleaned)
    except ValueError as exc:
        raise LiveError(f"HOME_NET has an invalid network ({exc}).") from None


def saved_home_net(session: Session) -> list[str] | None:
    row = session.get(AppSetting, HOME_NET_KEY)
    return json.loads(row.value) if row else None


def save_home_net(session: Session, cidrs: list[str]) -> None:
    value = json.dumps([c.strip() for c in cidrs if c.strip()])
    row = session.get(AppSetting, HOME_NET_KEY)
    if row is None:
        session.add(AppSetting(key=HOME_NET_KEY, value=value))
    else:
        row.value = value
    session.commit()


# ----- the rule check (pure enough to test without a network card) ---------------------------
@dataclass
class SlowState:
    """What the slow-scan rule remembers between 60 s checks (sat-polish).

    history:  SYN rows of the last 10 minutes that the one-minute rule did NOT catch;
    reported: per source, the newest flow time already put into an alert, so each check adds
              only NEW flows to the slow-scan alert instead of the whole window again.
    """
    history: list[Row] = field(default_factory=list)
    reported: dict[str, datetime] = field(default_factory=dict)


def _frame(rows: list[Row]) -> pd.DataFrame:
    flows = pd.DataFrame(rows, columns=["time", "src", "sport", "dst", "dport"])
    flows["time"] = pd.to_datetime(flows["time"])
    return flows


def _slow_episodes(flows: pd.DataFrame, state: SlowState, home: tuple) -> list[network_alerts.Episode]:  # type: ignore[type-arg]
    """Slow-scan episodes over the remembered history plus this batch's non-fast flows."""
    settings = get_settings()
    window = pd.Timedelta(minutes=settings.slow_scan_window_minutes)
    newest = flows["time"].max()
    state.history = [r for r in state.history if pd.Timestamp(r[0]) > newest - window]
    every = _frame(state.history) if state.history else flows.iloc[0:0]
    slow, hit = network_rules.slow_scan_windows(every, None, settings.slow_scan_min_ports, window)
    if slow.empty:
        return []
    hits = every[hit.to_numpy()].copy()
    already = pd.to_datetime(hits["src"].map(lambda s: pd.Timestamp(state.reported.get(s, pd.Timestamp.min))))
    hits = hits[hits["time"] > already]
    if hits.empty:
        return []
    hits["host"], hits["role"] = network_rules.hosts_for(hits["src"], hits["dst"], home)
    for src, part in hits.groupby("src"):
        state.reported[str(src)] = part["time"].max().to_pydatetime()
    return network_alerts.rule_episodes(network_rules.SLOW_SCAN, hits, slow)


def check_rows(session: Session, rows: list[Row], home: tuple, state: SlowState | None = None) -> dict[str, Any]:  # type: ignore[type-arg]
    """Run the port-scan rules on SYN rows and save alerts through the existing alert code.

    One-minute rule on this batch; slow rule (sat-polish) on the last 10 minutes of SYNs the
    one-minute rule did not catch. `state` carries that history from one check to the next
    (None = a fresh state: only this batch, as the tests use it)."""
    state = SlowState() if state is None else state
    result: dict[str, Any] = {"syn_packets": len(rows), "windows_fired": 0, "slow_windows_fired": 0,
                              "created": [], "extended": []}
    result.update(brute_windows_fired=0, flood_windows_fired=0)
    if not rows:
        return result
    flows = _frame(rows)
    scans = network_rules.port_scan_windows(flows)
    result["windows_fired"] = int(len(scans))
    fast = network_rules.scan_hit_mask(flows, scans) if not scans.empty else pd.Series(False, index=flows.index)
    floods = network_rules.syn_flood_windows(flows)
    result["flood_windows_fired"] = int(len(floods))
    flooded = network_rules.flood_hit_mask(flows, floods) if not floods.empty else pd.Series(False, index=flows.index)
    # The slow-scan memory skips flood packets: they are one port (never a scan) and can be 100,000s.
    keep = ~(fast.to_numpy() | flooded.to_numpy())
    state.history.extend(r for r, k in zip(rows, keep) if k)
    scan_eps: list[network_alerts.Episode] = []
    if not scans.empty:
        scan_eps = network_alerts.rule_episodes(network_rules.PORT_SCAN, _with_hosts(flows[fast.to_numpy()], home), scans)
    slow_eps = _slow_episodes(flows, state, home)
    result["slow_windows_fired"] = len(slow_eps)
    slow_eps, _ = network_alerts.fold_slow_into_scans(scan_eps, slow_eps)
    brute = network_rules.brute_force_windows(flows)
    result["brute_windows_fired"] = int(len(brute))
    brute_eps: list[network_alerts.Episode] = []
    if not brute.empty:
        hit = network_rules.brute_hit_mask(flows, brute).to_numpy()
        brute_eps = network_alerts.rule_episodes(network_rules.BRUTE_FORCE, _with_hosts(flows[hit], home), brute)
        # A scanner touching port 22 forty times is a scan, not a password attack (Phase 7 rule).
        brute_eps = network_alerts.fold_brute_force_into_scans([*scan_eps, *slow_eps], brute_eps)
    flood_eps: list[network_alerts.Episode] = []
    if not floods.empty:
        flood_eps = network_alerts.flood_episodes(_with_hosts(flows[flooded.to_numpy()], home), floods)
        flood_eps = network_alerts.fold_floods_into_brute_force(brute_eps, flood_eps)
    episodes = [*scan_eps, *slow_eps, *brute_eps, *flood_eps]
    if not episodes:
        return result
    network_alerts.rule_severity(episodes, [])  # no ML on live traffic: rule-only = at most medium
    saved = network_alerts.save(session, episodes, analysis_id=None, model_id=None)
    result.update(saved)
    _announce(session, saved["created"])
    return result


def _with_hosts(part: pd.DataFrame, home: tuple) -> pd.DataFrame:  # type: ignore[type-arg]
    """A copy of the rule's flows with the HOME_NET host and its role (originator / target)."""
    part = part.copy()
    part["host"], part["role"] = network_rules.hosts_for(part["src"], part["dst"], home)
    return part


def _announce(session: Session, alert_ids: list[int]) -> None:
    """A Windows popup for each NEW live network alert (Gap 1): the dashboard may be hidden."""
    from app.models.scan import Alert
    from app.services import notify

    for alert_id in alert_ids:
        alert = session.get(Alert, alert_id)
        if alert is not None:
            notify.network_attack(alert.alert_type, alert.src_ip or "?", alert.dst_ip or "?", alert.title)


# ----- the running capture --------------------------------------------------------------------
class LiveCapture:
    """One capture at a time. scapy calls `_on_packet` from its own thread, hence the lock."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._check_lock = threading.Lock()
        self._sniffer: Any = None
        self._timer: threading.Thread | None = None
        self._stop = threading.Event()
        self._buffer: list[Row] = []
        self._slow = SlowState()
        self._recent: deque[float] = deque(maxlen=200_000)  # arrival times, for packets/min
        self.iface: str | None = None
        self.home_net: list[str] = []
        self._home: tuple = ()  # type: ignore[type-arg]
        self.started_at: datetime | None = None
        self.total = 0
        self.dropped = 0
        self.last_check: datetime | None = None
        self.last_result: dict[str, Any] | None = None
        self.error: str | None = None

    @property
    def running(self) -> bool:
        return self._sniffer is not None

    def _on_packet(self, pkt: Any) -> None:
        from scapy.layers.inet import IP, TCP

        if IP not in pkt or TCP not in pkt:
            return
        row = (datetime.fromtimestamp(float(pkt.time)), pkt[IP].src, int(pkt[TCP].sport), pkt[IP].dst, int(pkt[TCP].dport))
        with self._lock:
            self.total += 1
            self._recent.append(time.monotonic())
            if len(self._buffer) < MAX_BUFFER:
                self._buffer.append(row)
            else:
                self.dropped += 1

    def start(self, iface: str, home_net: list[str]) -> None:
        from scapy.all import AsyncSniffer

        if self.running:
            raise LiveError("Live capture is already running. Stop it first.")
        home = parse_live_home_net(home_net)
        if iface not in {i["id"] for i in list_interfaces()}:
            raise LiveError(f"Interface {iface} was not found. Refresh the interface list.")
        sniffer = AsyncSniffer(iface=iface, filter=SYN_ONLY_FILTER, prn=self._on_packet, store=False)
        try:
            sniffer.start()
            time.sleep(0.5)  # opening the adapter happens in scapy's thread; give it a moment to fail
        except Exception as exc:  # noqa: BLE001 - any failure here is "could not open the adapter"
            raise LiveError(self._open_error(exc)) from None
        if not (sniffer.thread and sniffer.thread.is_alive()):
            raise LiveError(self._open_error(getattr(sniffer, "exception", None)))
        with self._lock:
            self._sniffer, self.iface, self.home_net, self._home = sniffer, iface, home_net, home
            self._buffer, self.total, self.dropped, self.error = [], 0, 0, None
            self._slow = SlowState()
            self._recent.clear()
            self.started_at, self.last_check, self.last_result = datetime.now(), None, None
        self._stop.clear()
        self._timer = threading.Thread(target=self._loop, name="live-rule-check", daemon=True)
        self._timer.start()
        logger.info("Live capture started on %s, HOME_NET %s", iface, home_net)

    @staticmethod
    def _open_error(exc: object) -> str:
        return (f"Could not open the interface ({exc or 'capture thread stopped'}). If this is a permission "
                "error, close the backend window and start the backend with start-live-admin.bat "
                "(right-click, Run as administrator).")

    def stop(self) -> None:
        self._stop.set()
        with self._lock:
            sniffer, self._sniffer = self._sniffer, None
        if sniffer is not None:
            try:
                sniffer.stop()
            except Exception:  # noqa: BLE001 - stopping a dead sniffer must not fail the request
                logger.exception("Stopping the sniffer failed")
            self.check()  # the last packets still get their rule check
            logger.info("Live capture stopped")

    def _loop(self) -> None:
        while not self._stop.wait(CHECK_EVERY_S):
            self.check()

    def check(self) -> dict[str, Any] | None:
        """Take the buffered rows and run the rule on them (also the "Check now" button)."""
        with self._check_lock:
            with self._lock:
                rows, self._buffer = self._buffer, []
                home = self._home
            if not home:
                return None
            try:
                with SessionLocal() as session:
                    result = check_rows(session, rows, home, self._slow)
                self.error = None
            except Exception as exc:  # noqa: BLE001 - keep listening; show the error in the GUI
                logger.exception("Live rule check failed")
                result = {"syn_packets": len(rows), "windows_fired": 0, "slow_windows_fired": 0, "created": [], "extended": []}
                self.error = f"Rule check failed: {exc}"
            self.last_check, self.last_result = datetime.now(), result
            return result

    def status(self) -> dict[str, Any]:
        now = time.monotonic()
        with self._lock:
            per_min = sum(1 for t in self._recent if now - t <= 60)
            return {
                "running": self.running, "iface": self.iface, "home_net": self.home_net,
                "started_at": self.started_at, "syn_packets_total": self.total, "syn_packets_last_minute": per_min,
                "buffered": len(self._buffer), "dropped": self.dropped, "last_check": self.last_check,
                "last_result": self.last_result, "error": self.error, "check_every_s": CHECK_EVERY_S,
            }


capture = LiveCapture()
