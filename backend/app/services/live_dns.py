"""Live DNS phishing watch (live-dns branch): score the hostnames this laptop looks up.

While live mode runs, a second sniffer listens for DNS QUERIES (UDP port 53) on the Wi-Fi
interface. Only the query NAME is used: no answer, no page content, no full URL, and nothing is
sent anywhere (the scanner's OpenPhish and Tranco lookups are local copies).

Each new name, once per session:
1. skip   - reverse lookups (.arpa), local names (.local, .lan, single label, wpad, _service),
            and anything the Phishing Scanner would refuse as a host;
2. trust  - the organisation trusted list (config/org_trusted_domains.txt), then the "DNS
            allowlist": the ICANN registered domain is in the full Tranco list (50k imported).
            Not scored, nothing stored ... unless OpenPhish lists the host (step 5);
3. review - a HOSTING PLATFORM (config/hosting_platforms.txt: anyone can publish there) is never
            trusted on popularity. The model scores it, and a Phishing verdict is listed in the
            panel as "needs review"; it does NOT create an alert ... unless OpenPhish lists it;
4. scan   - everything else goes through the unchanged scanner.scan_url (kind "dns"): model,
            threshold, OpenPhish, the normal allowlists, ScanResult, alert dedup, correlation;
5. intel  - OpenPhish beats every allowlist, as in the manual scanner: a trusted or platform host
            that the local OpenPhish copy lists goes through scan_url too (-> "Phishing
            (OpenPhish listed)" + alert).

Why the wider allowlist (student decision A1, spike 2026-10-09): with the Phishing Scanner's
allowlist alone, 16 of 19 unknown background names in 3 minutes of normal browsing were scored
Phishing (googleapis.com API hosts, CDNs, trackers) - higher than the demo host (0.58). The model
was trained on site HOMEPAGES; API/CDN hostnames are a distribution shift. The scanner's
allowlist uses the PRIVATE public-suffix list, where googleapis.com / azureedge.net /
fastly-edge.com are suffixes, so 'fonts.googleapis.com' is its own "domain" and never matches.
Here we use the plain ICANN registered domain (googleapis.com is Tranco #6). Cost: phishing on a
subdomain of a popular non-platform domain is missed in DNS mode.

The DNS rank table is built HERE, not with reputation.tranco_ranks(top_n=...): that function
caches by dataset only, so a different top_n would silently change the manual scanner's 10k list.
"""

from __future__ import annotations

import logging
import queue
import threading
from collections import deque
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import pandas as pd

from app.db import SessionLocal
from app.services import blocklist, intel, notify, reputation, scanner
from app.services.features.hosts import is_ip, normalise_host, split_host

logger = logging.getLogger(__name__)

DNS_FILTER = "udp dst port 53"  # queries only (answers come FROM port 53)
LOCAL_SUFFIXES = (".arpa", ".local", ".lan", ".home", ".internal", ".localdomain", ".corp")
LAST_FLAGGED = 10
MAX_QUEUE = 5_000  # names waiting for the scanner; more than this in a demo means something is wrong

_rank_lock = threading.Lock()
_dns_ranks: dict[str, Any] = {"dataset_id": None, "ranks": {}}


# ----- the decision for one name (pure enough to test and to dry-run) -------------------------
@dataclass
class Triage:
    action: str  # "skip" | "trusted" | "review" | "scan"
    host: str | None
    reason: str
    domain: str | None = None
    rank: int | None = None


def icann_domain(host: str) -> str:
    """'fonts.googleapis.com' -> 'googleapis.com' (plain ICANN suffix list, offline)."""
    if is_ip(host):
        return host
    _, domain, suffix = split_host(host)
    return f"{domain}.{suffix}" if domain and suffix else host


def dns_tranco_ranks() -> dict[str, int]:
    """ICANN registered domain -> best rank, over the WHOLE imported Tranco list."""
    feed = reputation._newest_tranco()  # same "newest ready Tranco dataset" as the scanner
    if feed is None:
        return {}
    with _rank_lock:
        if _dns_ranks["dataset_id"] != feed[0]:
            df = pd.read_parquet(feed[1], columns=["url", "rank"])
            ranks: dict[str, int] = {}
            for url, rank in zip(df["url"], df["rank"]):
                host = normalise_host(url)
                if host:
                    domain = icann_domain(host)
                    ranks[domain] = min(ranks.get(domain, int(rank)), int(rank))
            _dns_ranks.update(dataset_id=feed[0], ranks=ranks)
        return _dns_ranks["ranks"]


def skip_reason(name: str) -> str | None:
    if not name or "." not in name:
        return "local name (no dot)"
    if name.endswith(LOCAL_SUFFIXES):
        return "reverse or local name"
    first = name.split(".", 1)[0]
    if first == "wpad" or first.startswith("_"):
        return "service lookup"
    return None


def triage(name: str, ranks: dict[str, int] | None = None, platforms: dict[str, str] | None = None) -> Triage:
    """What DNS mode does with one query name. No model call, nothing stored."""
    name = name.strip().rstrip(".").lower()
    reason = skip_reason(name)
    if reason:
        return Triage("skip", None, reason)
    try:
        host = scanner.host_of(name)
    except scanner.ScanInputError:
        return Triage("skip", None, "not a website host")
    platforms = reputation.load_platforms() if platforms is None else platforms
    ranks = dns_tranco_ranks() if ranks is None else ranks
    domain = icann_domain(host)
    org = reputation.org_trusted_domain(host)
    if org is not None:
        return Triage("trusted", host, f"organisation trusted list ({org})", org)
    if domain in platforms or reputation.registered_domain(host) in platforms:
        return Triage("review", host, "hosting platform: never trusted on popularity", domain)
    rank = ranks.get(domain)
    if rank is not None and not is_ip(host):
        return Triage("trusted", host, f"{domain} is Tranco #{rank:,}", domain, rank)
    return Triage("scan", host, "unknown domain", domain)


# ----- the running watcher --------------------------------------------------------------------
class DnsWatcher:
    """Sniffer thread -> queue -> one worker thread that scores (the model is never run inside
    scapy's callback, so a slow scan cannot make the sniffer drop packets)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sniffer: Any = None
        self._worker: threading.Thread | None = None
        self._queue: queue.Queue[tuple[str, str, datetime] | None] = queue.Queue(maxsize=MAX_QUEUE)
        self._seen: set[str] = set()
        self.iface: str | None = None
        self.primary_ip: str | None = None
        self.counts = self._zero()
        self.flagged: deque[dict[str, Any]] = deque(maxlen=LAST_FLAGGED)
        self.review: deque[dict[str, Any]] = deque(maxlen=LAST_FLAGGED)
        self.error: str | None = None

    @staticmethod
    def _zero() -> dict[str, int]:
        return {"queries": 0, "names": 0, "skipped": 0, "trusted": 0, "scanned": 0, "flagged": 0,
                "review": 0, "dropped": 0}

    @property
    def running(self) -> bool:
        return self._sniffer is not None

    def host_ip_for(self, src: str) -> str:
        """The querying machine. An IPv6 source (ours: we only see our own queries on Wi-Fi) is
        mapped to the laptop's main IPv4 so it matches the nmap alert's host_ip."""
        return src if ":" not in src else (self.primary_ip or src)

    def offer(self, name: str, src: str, when: datetime) -> None:
        """Called for every query; only the FIRST sighting of a name is queued (session cache)."""
        name = name.strip().rstrip(".").lower()
        with self._lock:
            self.counts["queries"] += 1
            if name in self._seen:
                return
            self._seen.add(name)
            self.counts["names"] += 1
        try:
            self._queue.put_nowait((name, src, when))
        except queue.Full:
            with self._lock:
                self.counts["dropped"] += 1

    def _on_packet(self, pkt: Any) -> None:
        from scapy.layers.dns import DNS

        if DNS not in pkt or pkt[DNS].qr != 0 or pkt[DNS].qd is None:
            return
        qd = pkt[DNS].qd
        qd = qd[0] if isinstance(qd, list) else qd
        src = pkt.sprintf("%IP.src%") if pkt.haslayer("IP") else pkt.sprintf("%IPv6.src%")
        self.offer(qd.qname.decode("ascii", "replace"), src, datetime.fromtimestamp(float(pkt.time)))

    def handle(self, name: str, src: str, when: datetime) -> None:
        """Triage one new name and act on it (the worker's job; tests call it directly)."""
        blocked = blocklist.match_site(name)
        if blocked:  # on the user's blocklist: always an alert, whatever the model says
            with SessionLocal() as session:
                blocklist.record_attempt(session, "site", blocked, via="website watch (DNS)",
                                         host_ip=self.host_ip_for(src), when=when, detail=f"Name looked up: {name}.")
            notify.blocked_visit(blocked, name)  # a Windows popup: the dashboard tab may be hidden
            with self._lock:
                self.counts["blocked"] = self.counts.get("blocked", 0) + 1
            return
        t = triage(name)
        if t.action == "skip":
            with self._lock:
                self.counts["skipped"] += 1
            return
        # OpenPhish beats every allowlist (local feed copy: a set lookup, nothing sent).
        listed = t.action in ("trusted", "review") and intel.lookup(t.host)["openphish"]["status"] == intel.LISTED  # type: ignore[arg-type]
        if t.action == "trusted" and not listed:
            with self._lock:
                self.counts["trusted"] += 1
            return
        if t.action == "review" and not listed:
            _, _, probability, _, verdict = scanner.score_host(t.host)  # type: ignore[arg-type]
            if verdict == "Phishing":
                with self._lock:
                    self.counts["review"] += 1
                    self.review.appendleft({"hostname": t.host, "score": round(probability, 4), "verdict": verdict,
                                            "openphish_listed": False, "domain": t.domain, "at": when})
            return
        host_ip = self.host_ip_for(src)
        with SessionLocal() as session:
            scan = scanner.scan_url(session, t.host, host_ip=host_ip, event_time=when, kind="dns")  # type: ignore[arg-type]
            row = {"hostname": scan.hostname, "score": scan.probability, "verdict": scan.final_verdict,
                   "alert_id": scan.alert_id, "scan_id": scan.id, "at": when}
        if row["alert_id"] is not None:  # warn outside the dashboard too (Windows popup)
            notify.flagged_site(scan.hostname, float(scan.probability), bool(blocklist.match_site(scan.hostname)),
                                alert_id=row["alert_id"])
        with self._lock:
            self.counts["scanned"] += 1
            if row["alert_id"] is not None:
                self.counts["flagged"] += 1
                self.flagged.appendleft(row)

    def _work(self) -> None:
        while True:
            item = self._queue.get()
            if item is None:
                return
            try:
                self.handle(*item)
                self.error = None
            except Exception as exc:  # noqa: BLE001 - keep watching; show the problem in the GUI
                logger.exception("DNS scan of %s failed", item[0])
                self.error = f"Scan of {item[0]} failed: {exc}"

    def start(self, iface: str, primary_ip: str | None) -> None:
        from scapy.all import AsyncSniffer

        dns_tranco_ranks()  # build the 50k table now, not on the first query
        sniffer = AsyncSniffer(iface=iface, filter=DNS_FILTER, prn=self._on_packet, store=False)
        sniffer.start()
        with self._lock:
            self._sniffer, self.iface, self.primary_ip, self.error = sniffer, iface, primary_ip, None
            self._seen, self.counts = set(), self._zero()
            self.flagged.clear()
            self.review.clear()
        self._queue = queue.Queue(maxsize=MAX_QUEUE)
        self._worker = threading.Thread(target=self._work, name="live-dns-worker", daemon=True)
        self._worker.start()

    def thread_alive(self) -> bool:
        return bool(self._sniffer and self._sniffer.thread and self._sniffer.thread.is_alive())

    def stop(self) -> None:
        with self._lock:
            sniffer, self._sniffer = self._sniffer, None
        if sniffer is None:
            return
        try:
            sniffer.stop()
        except Exception:  # noqa: BLE001 - stopping a dead sniffer must not fail the request
            logger.exception("Stopping the DNS sniffer failed")
        self._queue.put(None)  # the worker finishes the names already queued, then exits

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {"running": self.running, "iface": self.iface, "host_ip": self.primary_ip,
                    "counts": dict(self.counts), "pending": self._queue.qsize(),
                    "last_flagged": list(self.flagged), "needs_review": list(self.review), "error": self.error}


watcher = DnsWatcher()
