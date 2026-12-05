"""Download recent LEGITIMATE emails from public mailing-list archives (2025-2026).

Why: the old SpamAssassin ham is from 2002, so a model trained on it against modern phishing
learns the year, not the phishing (see data/models/email_run1_pipeline_test/RUN_NOTES.md).
Public mailing lists give real, modern, non-phishing mail from the same years as Phishing Pot.

Run on Windows from backend/ with the .venv active (needs normal internet, nothing to install):
    python scripts/fetch_modern_legit.py --out C:\\data\\modern_legit.csv

Output CSV: raw,label,source,year (label is always "legitimate").
Each message's copyright stays with its author: use for research, do not redistribute the CSV.

To stop the model learning "mailing list = legitimate", the script removes the list tag in the
subject ("[Help-bash] ...") and the usual list footer ("... mailing list", "unsubscribe" lines).
That does not remove every list style; say so in the report as a limitation.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import mailbox
import re
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import date
from email.message import Message
from pathlib import Path

MAX_CHARS = 60_000  # the phishing CSV is cut at 60 KB per email too; keep both the same
MONTH_NAMES = ["January", "February", "March", "April", "May", "June", "July",
               "August", "September", "October", "November", "December"]

# (kind, host or list, list name). gnu = lists.gnu.org mbox, ubuntu = pipermail .txt.gz,
# mm3 = Mailman 3 / HyperKitty export.
SOURCES = [
    ("gnu", "info-gnu"), ("gnu", "help-bash"), ("gnu", "bug-coreutils"), ("gnu", "help-gnu-emacs"),
    ("ubuntu", "ubuntu-users"), ("ubuntu", "ubuntu-announce"), ("ubuntu", "ubuntu-security-announce"),
    ("mm3", "mail.python.org|python-announce-list@python.org"),
    ("mm3", "lists.fedoraproject.org|devel-announce@lists.fedoraproject.org"),
]

LIST_TAG = re.compile(r"^\s*(re:\s*)?\[[^\]]{2,40}\]\s*", re.I)
FOOTER = re.compile(
    r"^(_{5,}|-{5,} ?next part ?-{5,}|.*mailing list.*|.*(un)?subscribe.*|.*listinfo.*|.*mailman.*|"
    r".*list archive.*|To post to this list.*)$",
    re.I | re.M,
)


def months(start: date, end: date) -> list[tuple[int, int]]:
    out, y, m = [], start.year, start.month
    while (y, m) <= (end.year, end.month):
        out.append((y, m))
        y, m = (y + 1, 1) if m == 12 else (y, m + 1)
    return out


def url_for(kind: str, name: str, y: int, m: int) -> tuple[str, bool]:
    """(url, gzipped?) for one list and month."""
    if kind == "gnu":
        return f"https://lists.gnu.org/archive/mbox/{name}/{y}-{m:02d}", False
    if kind == "ubuntu":
        return f"https://lists.ubuntu.com/archives/{name}/{y}-{MONTH_NAMES[m - 1]}.txt.gz", True
    host, lst = name.split("|")
    ny, nm = (y + 1, 1) if m == 12 else (y, m + 1)
    return (f"https://{host}/archives/list/{lst}/export/{lst}-{y}-{m:02d}.mbox.gz"
            f"?start={y}-{m:02d}-01&end={ny}-{nm:02d}-01"), True


def download(url: str, gz: bool) -> bytes | None:
    req = urllib.request.Request(url, headers={"User-Agent": "Threatifier-research/1.0 (student project)"})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            data = resp.read()
    except (urllib.error.URLError, TimeoutError) as exc:
        print(f"  skip {url}: {exc}")
        return None
    if gz:
        try:
            data = gzip.decompress(data)
        except OSError:
            pass  # some servers send it already decompressed
    return data


def clean_message(msg: Message) -> str | None:
    """The email as text, with list tags and footers removed. None if it has no usable body."""
    subject = LIST_TAG.sub("", str(msg.get("Subject", "") or ""))
    del msg["Subject"]
    msg["Subject"] = subject
    for header in [h for h in msg.keys() if h.lower().startswith("list-") or h.lower() in ("x-mailman-version", "precedence")]:
        del msg[header]
    raw = msg.as_string()
    head, _, body = raw.partition("\n\n")
    body = FOOTER.sub("", body)
    if len(body.strip()) < 40:
        return None
    return f"{head}\n\n{body}"[:MAX_CHARS]  # same cut as the phishing file


def year_of(msg: Message) -> int | None:
    from email.utils import parsedate_to_datetime
    try:
        return parsedate_to_datetime(str(msg.get("Date"))).year
    except Exception:  # noqa: BLE001
        return None


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--start", default="2025-01", help="first month, YYYY-MM")
    p.add_argument("--end", default=date.today().strftime("%Y-%m"), help="last month, YYYY-MM")
    p.add_argument("--max-per-list", type=int, default=600, help="cap so one busy list does not dominate")
    args = p.parse_args()

    start = date.fromisoformat(args.start + "-01")
    end = date.fromisoformat(args.end + "-01")
    rows: list[dict[str, object]] = []
    seen: set[str] = set()
    for kind, name in SOURCES:
        label = name.split("|")[-1]
        kept = 0
        print(f"{label}:")
        for y, m in months(start, end):
            if kept >= args.max_per_list:
                break
            url, gz = url_for(kind, name, y, m)
            data = download(url, gz)
            time.sleep(1)  # be polite to the archive servers
            if not data:
                continue
            with tempfile.NamedTemporaryFile(delete=False, suffix=".mbox") as tmp:
                tmp.write(data)
            box = mailbox.mbox(tmp.name)
            for msg in box:
                if kept >= args.max_per_list:
                    break
                text = clean_message(msg)
                if text is None or text in seen:
                    continue
                seen.add(text)
                rows.append({"raw": text, "label": "legitimate", "source": label, "year": year_of(msg) or y})
                kept += 1
            box.close()
            Path(tmp.name).unlink(missing_ok=True)
        print(f"  kept {kept}")

    csv.field_size_limit(2**31 - 1)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["raw", "label", "source", "year"])
        w.writeheader()
        w.writerows(rows)
    print(f"{len(rows)} legitimate emails written to {args.out}")
    if not rows:
        sys.exit("Nothing downloaded: check your internet connection.")


if __name__ == "__main__":
    main()
