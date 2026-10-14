"""Importers for free online data sources (BUILD_PLAN Appendix C).

Each importer downloads the *real* feed and returns a table with the columns
``url, label, source, collected_at`` (plus a few source-specific extras) and a provenance record:
where the data came from, when, how many rows, and the usage note. Nothing here invents rows.

Endpoints were checked on 2026-10-03:
* OpenPhish community feed redirects to github.com/openphish/public_feed (about 300 URLs).
* Tranco top-1m zip redirects to /download/daily/top-1m.csv.zip (about 10 MB); /top-1m-id gives the list ID.
* PhishTank online-valid.csv currently works without a key (it redirects to a signed CDN link).
* URLhaus exports need an abuse.ch Auth-Key in the URL; a wrong key returns HTTP 401.
"""

from __future__ import annotations

import io
import shutil
import urllib.error
import urllib.request
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TypedDict

import pandas as pd

from app.config import get_settings
from app.services.archive import safe_extract_zip
from app.services.secrets import get_key, redact

USER_AGENT = "Threatifier/0.1 (student research project; detection only)"
MAX_DOWNLOAD_BYTES = 500 * 1024 * 1024  # no feed we use is anywhere near this


class SourceError(ValueError):
    """A problem the user can fix (missing key, no internet...). The message is shown as is."""


class SourceInfo(TypedDict):
    id: str
    name: str
    label: str
    key: str  # "none" | "optional" | "required"
    description: str
    licence: str
    public_url: str
    default_limit: int | None
    max_limit: int | None


SOURCES: dict[str, SourceInfo] = {
    "openphish": {
        "id": "openphish",
        "name": "OpenPhish community feed",
        "label": "phishing",
        "key": "none",
        "description": "Phishing URLs seen in the last days. Free, no key, updated every 12 hours, "
        "but small (a few hundred URLs per download).",
        "licence": "OpenPhish Community Feed: free for non-commercial use; check openphish.com terms.",
        "public_url": "https://openphish.com/feed.txt",
        "default_limit": None,
        "max_limit": None,
    },
    "phishtank": {
        "id": "phishtank",
        "name": "PhishTank verified online",
        "label": "phishing",
        "key": "optional",
        "description": "Community-verified phishing URLs that are still online (tens of thousands). "
        "Updated hourly.",
        "licence": "PhishTank (Cisco Talos): free; attribution to PhishTank required.",
        "public_url": "https://data.phishtank.com/data/online-valid.csv",
        "default_limit": None,
        "max_limit": None,
    },
    "tranco": {
        "id": "tranco",
        "name": "Tranco top sites",
        "label": "legitimate",
        "key": "none",
        "description": "The most popular domains, turned into https://<domain>/ addresses labelled "
        "legitimate. Note: these are home pages only (see the warning in the builder).",
        "licence": "Tranco list: free for research; cite Le Pochat et al., NDSS 2019.",
        "public_url": "https://tranco-list.eu/top-1m.csv.zip",
        "default_limit": 50_000,
        "max_limit": 1_000_000,
    },
    "urlhaus": {
        "id": "urlhaus",
        "name": "URLhaus recent (abuse.ch)",
        "label": "malicious_other",
        "key": "required",
        "description": "MALWARE distribution URLs, not phishing. Useful for enrichment; excluded "
        "from phishing training by default.",
        "licence": "URLhaus by abuse.ch: CC0; contains live malware links, do not open them.",
        "public_url": "https://urlhaus-api.abuse.ch/v2/files/exports/<AUTH_KEY>/recent.csv",
        "default_limit": None,
        "max_limit": None,
    },
}

MISSING_KEY_MESSAGES = {
    "urlhaus": (
        "URLhaus needs a free abuse.ch Auth-Key. Get one: sign in at https://auth.abuse.ch/ "
        "(GitHub, Google or LinkedIn login), copy the Auth-Key, and paste it in Settings > API keys. "
        "Until then you can skip URLhaus: it is malware data and is not used for phishing training anyway."
    ),
    "phishtank": (
        "PhishTank refused the download without an application key. Register at "
        "https://phishtank.org/api_register.php and paste the key in Settings > API keys. "
        "Registration is sometimes closed; the fallback is OpenPhish plus a phishing URL CSV "
        "from Kaggle or Mendeley uploaded through the Upload tab."
    ),
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def download(
    url: str,
    dest: Path,
    *,
    source: str,
    progress: Callable[[float], None],
    cancel: Callable[[], None],
) -> dict[str, Any]:
    """Stream `url` to `dest` (following redirects). Returns {"bytes", "final_host"}.

    Errors become SourceError with a message that never contains an API key.
    """
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    timeout = get_settings().download_timeout
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp, dest.open("wb") as out:
            total = int(resp.headers.get("Content-Length") or 0)
            got = 0
            while block := resp.read(256 * 1024):
                cancel()
                got += len(block)
                if got > MAX_DOWNLOAD_BYTES:
                    raise SourceError(f"The {source} download is larger than expected; stopped for safety.")
                out.write(block)
                if total:
                    progress(got / total)
            return {"bytes": got, "final_host": urllib.request.urlparse(resp.geturl()).netloc}
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403) and source in MISSING_KEY_MESSAGES:
            hint = " The saved key was rejected; check it in Settings > API keys." if get_key(source) else ""
            raise SourceError(MISSING_KEY_MESSAGES[source] + hint) from None
        if exc.code in (429, 509):
            raise SourceError(f"{source} is rate-limiting downloads (HTTP {exc.code}). Try again later.") from None
        raise SourceError(f"{source} answered HTTP {exc.code} ({exc.reason}).") from None
    except urllib.error.URLError as exc:
        raise SourceError(
            f"Could not reach {source}: {redact(str(exc.reason))}. Check the internet connection."
        ) from None
    except TimeoutError:
        raise SourceError(f"{source} did not answer within {timeout} s. Try again later.") from None


def _url_frame(urls: pd.Series, label: str, source: str, collected_at: str) -> pd.DataFrame:
    urls = urls.astype("string").str.strip()
    urls = urls[urls.notna() & (urls != "")]
    # Keep the original row index so callers can copy extra columns for the same rows.
    return pd.DataFrame(
        {"url": urls, "label": label, "source": source, "collected_at": collected_at},
        index=urls.index,
    )


def fetch_source(
    source: str,
    work_dir: Path,
    *,
    limit: int | None,
    progress: Callable[[float, str], None],
    cancel: Callable[[], None],
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Download one source into `work_dir` and return (table, provenance)."""
    info = SOURCES[source]
    work_dir.mkdir(parents=True, exist_ok=True)
    collected_at = _now_iso()
    extra: dict[str, Any] = {}

    def dl(url: str, name: str) -> Path:
        dest = work_dir / name
        meta = download(url, dest, source=source, progress=lambda f: progress(f, f"Downloading {info['name']}"), cancel=cancel)
        extra["bytes_downloaded"] = meta["bytes"]
        extra["served_by"] = meta["final_host"]
        return dest

    if source == "openphish":
        path = dl(info["public_url"], "feed.txt")
        lines = pd.Series(path.read_text(encoding="utf-8", errors="replace").splitlines())
        df = _url_frame(lines, "phishing", source, collected_at)

    elif source == "phishtank":
        key = get_key("phishtank")
        url = f"https://data.phishtank.com/data/{key}/online-valid.csv" if key else info["public_url"]
        extra["used_key"] = bool(key)
        path = dl(url, "online-valid.csv")
        raw = pd.read_csv(path, dtype="string")
        if "url" not in raw.columns:
            raise SourceError("PhishTank sent a file without a 'url' column; the format may have changed.")
        df = _url_frame(raw["url"], "phishing", source, collected_at)
        for col in ("phish_id", "target", "submission_time", "verification_time"):
            if col in raw.columns:
                df[col] = raw.loc[df.index, col]

    elif source == "tranco":
        n = limit or info["default_limit"] or 50_000
        path = dl(info["public_url"], "top-1m.csv.zip")
        settings = get_settings()
        extracted = safe_extract_zip(path, work_dir / "unzipped", settings.max_extract_bytes, settings.max_zip_ratio)
        raw = pd.read_csv(extracted[0], header=None, names=["rank", "domain"], nrows=n, dtype={"domain": "string"})
        df = _url_frame("https://" + raw["domain"].str.strip().str.lower() + "/", "legitimate", source, collected_at)
        df["rank"] = raw.loc[df.index, "rank"]
        extra["top_n"] = n
        extra["tranco_list_id"] = _tranco_list_id()
        shutil.rmtree(work_dir / "unzipped", ignore_errors=True)

    elif source == "urlhaus":
        key = get_key("urlhaus")
        if not key:
            raise SourceError(MISSING_KEY_MESSAGES["urlhaus"])
        path = dl(f"https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv", "recent.csv")
        df = _parse_urlhaus(path, collected_at)
        extra["warning"] = "MALWARE URLs, not phishing. Excluded from phishing URL datasets."

    else:  # the router validates names, so this is a programming error
        raise SourceError(f"Unknown source '{source}'.")

    if limit and source != "tranco":
        df = df.head(limit)
    if df.empty:
        raise SourceError(f"{info['name']} returned no URLs. Try again later.")

    provenance = {
        "source": source,
        "name": info["name"],
        "url": info["public_url"],  # public form: never contains a key
        "downloaded_at": collected_at,
        "row_count": int(len(df)),
        "licence": info["licence"],
        **extra,
    }
    return df.reset_index(drop=True), provenance


def _tranco_list_id() -> str | None:
    """Tranco gives every daily list a short ID; citing it makes the experiment reproducible."""
    try:
        req = urllib.request.Request("https://tranco-list.eu/top-1m-id", headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=15) as resp:
            text = resp.read(64).decode("ascii", errors="ignore").strip()
            return text or None
    except Exception:  # the ID is nice to have, not essential
        return None


def _parse_urlhaus(path: Path, collected_at: str) -> pd.DataFrame:
    """URLhaus CSV: comment lines start with '#', and the header itself is a comment line."""
    raw = path.read_bytes()
    if raw[:2] == b"PK":  # sometimes served zipped
        import zipfile

        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            raw = zf.read(zf.namelist()[0])
    lines = raw.decode("utf-8", errors="replace").splitlines()
    header = next((ln.lstrip("# ").strip() for ln in lines if ln.startswith("# id,")), None)
    data = [ln for ln in lines if ln and not ln.startswith("#")]
    if header is None:
        raise SourceError("URLhaus sent an unexpected file format (no header line).")
    table = pd.read_csv(io.StringIO("\n".join([header, *data])), dtype="string")
    df = _url_frame(table["url"], "malicious_other", "urlhaus", collected_at)
    for col in ("threat", "tags", "dateadded", "url_status"):
        if col in table.columns:
            df[col] = table.loc[df.index, col]
    return df
