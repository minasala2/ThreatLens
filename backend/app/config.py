"""Application settings.

Settings come from (highest priority first): environment variables, then `backend/.env`,
then the defaults below. Keeping configuration out of the code means secrets such as API
keys never end up in git.
"""

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

from app import __version__

# backend/ folder, found relative to this file so it works from any working directory.
BACKEND_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """All tunable settings. Environment variables use the THREATIFIER_ prefix."""

    model_config = SettingsConfigDict(
        env_file=BACKEND_DIR / ".env",
        env_prefix="THREATIFIER_",
        extra="ignore",
    )

    app_name: str = "Threatifier"
    version: str = __version__
    data_dir: Path = BACKEND_DIR / "data"
    log_level: str = "INFO"
    # The Vite dev server. Only these origins may call the API from a browser.
    cors_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]
    job_workers: int = 2

    # --- Dataset Hub (Phase 1) ---
    # Largest single upload we accept. Bigger datasets should use "Register local path".
    max_upload_bytes: int = 5 * 1024**3
    # The browser sends files in pieces this big, so one request never holds a whole file.
    upload_chunk_bytes: int = 10 * 1024**2
    # Zip-bomb guards: a zip may not expand beyond this many bytes in total, and no member may
    # be more than `max_zip_ratio` times bigger than its compressed size.
    max_extract_bytes: int = 20 * 1024**3
    max_zip_ratio: int = 200
    # Rows read from a CSV at a time. Lower = less RAM, higher = a bit faster.
    ingest_chunk_rows: int = 100_000
    # Rows checked for duplicates when profiling (one 8-byte hash per row: 5M rows = ~80 MB).
    profile_sample_rows: int = 5_000_000
    # Network timeout (seconds) for downloads from free data sources.
    download_timeout: int = 60
    # Optional API keys may also be given here (THREATIFIER_PHISHTANK_APP_KEY=... in backend/.env).
    # Keys saved in the Settings page (local DB) take priority.
    phishtank_app_key: str = ""
    urlhaus_auth_key: str = ""

    # --- Network Analyzer (Phase 7) ---
    # The network Threatifier protects, like Snort/Suricata's HOME_NET. An alert's host_ip is the
    # endpoint inside it. Default = the CIC-IDS2017 victim LAN; 172.16.0.1 (the CIC firewall/NAT
    # the attacks come through) is deliberately OUTSIDE, so attacks map to their victim.
    # Override in backend/.env, e.g. THREATIFIER_HOME_NET='["192.168.1.0/24", "10.0.0.0/8"]'.
    home_net: list[str] = ["192.168.10.0/24"]
    # An ML episode (same class + host + source, gaps <= 5 min) becomes an alert only with at
    # least this many flows. One odd flow is a weak signal; the flow stays visible as flagged.
    # Rule alerts are not affected (a rule already needs > 20 or > 50 flows per minute).
    ml_alert_min_flows: int = 5
    # A "small" ML alert (fewer flows than this) is at most "medium", and an incident counts it at
    # most corr_rule_only_score_cap. Phase 8's false-link check: 5-12 normal HTTPS flows from a
    # workstation, called DoS/DDoS, were rated high/critical and made critical incidents.
    ml_small_alert_flows: int = 20
    # Slow port scan (sat-polish): one source reaching MORE THAN this many distinct destination
    # ports within a SLIDING window of this many minutes, counted only on flows the one-minute
    # rule did not already catch. Catches `nmap --scan-delay` style scans that stay under
    # 50 ports per minute. Same alert type ("port_scan"), evidence "slow scan (10-min window)".
    slow_scan_min_ports: int = 100
    slow_scan_window_minutes: int = 10

    # --- Correlation (Phase 8) ---
    # R1 possible_compromise: a host's OWN network activity (host_role "originator") that starts
    # after a phishing click and at most this many minutes after it. Appendix G said 10 minutes;
    # attackers usually wait before scanning (the CIC victim's scan began 52 minutes after the
    # simulated click), so the hackathon default is 120. Change it, then press "Re-run correlation".
    corr_r1_window_minutes: int = 120
    # How R1 treats time (supervisor, Oct 19: no fixed window). "fading" (default): the phishing
    # evidence loses half its weight every corr_half_life_minutes after the click, so a scan 5
    # minutes later counts almost fully and one 3 hours later barely; below corr_min_weight it
    # no longer links (60 min and 0.1 -> about 3 h 20 min). "fixed": the old 120-minute cliff,
    # kept so the experiment can compare the two.
    corr_mode: str = "fading"
    corr_half_life_minutes: float = 60.0
    corr_min_weight: float = 0.1
    # One laptop, several IPs (Wi-Fi, lab adapter, a new network): an old IP still counts as
    # this laptop for this many days after it was last seen, then is forgotten (DHCP reuse).
    corr_local_ip_days: float = 7.0
    # Desktop notifications (Windows toast): warn outside the dashboard tab. The same event
    # notifies at most once per notify_repeat_minutes; clicking opens the dashboard page.
    notify_desktop: bool = True
    notify_repeat_minutes: float = 10.0
    notify_open_url: str = "http://localhost:5173"
    # Where a notification BUTTON sends its one-time action (this backend, never the frontend dev server).
    notify_api_url: str = "http://127.0.0.1:8000"
    # A rule-only alert not confirmed by ML is at most "medium" (Appendix G), so it also counts at
    # most this much in an incident's combined score. Without the cap the port-scan rule's 0.93
    # alone would push every incident to critical, whatever the phishing score.
    corr_rule_only_score_cap: float = 0.74

    def model_post_init(self, __context: object) -> None:
        # A relative data_dir (e.g. "data" in .env) is relative to backend/, not the shell's cwd.
        if not self.data_dir.is_absolute():
            self.data_dir = BACKEND_DIR / self.data_dir

    @property
    def db_path(self) -> Path:
        return self.data_dir / "threatifier.db"

    @property
    def log_dir(self) -> Path:
        return self.data_dir / "logs"

    def ensure_dirs(self) -> None:
        """Create the git-ignored data folders on first run."""
        for sub in ("uploads", "datasets", "models", "reports", "logs", "analyses", "scenarios"):
            (self.data_dir / sub).mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    """Return one shared Settings object (read once, reused everywhere)."""
    return Settings()
