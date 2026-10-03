"""Safe handling of uploaded archives and e-mail files.

Two classic attacks on "upload a zip" features:

* **Zip-slip**: a member is named like ``../../app/main.py`` or ``C:\\Windows\\x.dll``.
  Naive extraction writes *outside* the target folder and can overwrite code.
  Defence: compute the final path and refuse it unless it stays inside the target folder.
* **Zip bomb**: a tiny zip (a few KB) that expands to many GB and fills the disk.
  Defence: limit the total extracted size and the compression ratio, and count the bytes we
  actually write (the sizes stored in the zip header can lie).
"""

from __future__ import annotations

import email
import email.policy
import re
import shutil
import zipfile
from email.message import EmailMessage
from pathlib import Path, PurePosixPath, PureWindowsPath

# File types the Dataset Hub can read. Anything else inside a zip is skipped.
DATA_SUFFIXES = {".csv", ".parquet", ".eml"}
COPY_BLOCK = 1024 * 1024


class UnsafeArchiveError(ValueError):
    """The archive tried something dangerous (zip-slip or zip bomb); nothing is kept."""


def _is_unsafe_name(name: str) -> bool:
    """True if a member name is absolute or climbs out of the target folder.

    We check both Windows and POSIX rules because a zip made on one OS is opened on the other.
    """
    if not name or "\x00" in name:
        return True
    for pure in (PurePosixPath(name), PureWindowsPath(name)):
        if pure.is_absolute() or pure.drive or pure.anchor:
            return True
        if ".." in pure.parts:
            return True
    return False


def _is_junk(name: str) -> bool:
    """macOS adds __MACOSX/ and ._ files to zips; they are not data."""
    parts = PurePosixPath(name.replace("\\", "/")).parts
    return any(p == "__MACOSX" or p.startswith("._") for p in parts)


def safe_extract_zip(
    zip_path: Path,
    target_dir: Path,
    max_total_bytes: int,
    max_ratio: int,
) -> list[Path]:
    """Extract the data files of `zip_path` into `target_dir` and return their paths.

    Raises UnsafeArchiveError on zip-slip, zip bomb or nested zips. On any error the partly
    extracted folder is deleted, so nothing dangerous is left on disk.
    """
    target_dir.mkdir(parents=True, exist_ok=True)
    root = target_dir.resolve()
    extracted: list[Path] = []
    total = 0
    try:
        with zipfile.ZipFile(zip_path) as zf:
            members = [m for m in zf.infolist() if not m.is_dir() and not _is_junk(m.filename)]
            # 1) Check every name and declared size *before* writing anything.
            for member in members:
                if _is_unsafe_name(member.filename):
                    raise UnsafeArchiveError(
                        f"Refused: the zip contains an unsafe path '{member.filename}' "
                        "(it would be written outside the upload folder)."
                    )
                if member.filename.lower().endswith(".zip"):
                    raise UnsafeArchiveError("Refused: zips inside zips are not supported.")
                if member.compress_size > 0 and member.file_size / member.compress_size > max_ratio:
                    raise UnsafeArchiveError(
                        f"Refused: '{member.filename}' expands more than {max_ratio}x "
                        "(looks like a zip bomb)."
                    )
            declared = sum(m.file_size for m in members)
            if declared > max_total_bytes:
                raise UnsafeArchiveError(
                    f"Refused: the zip would expand to {declared:,} bytes, more than the "
                    f"{max_total_bytes:,} byte limit."
                )

            # 2) Extract, counting the real bytes because header sizes can be forged.
            for member in members:
                if Path(member.filename).suffix.lower() not in DATA_SUFFIXES:
                    continue
                dest = (root / member.filename).resolve()
                if not dest.is_relative_to(root):  # second line of defence
                    raise UnsafeArchiveError(f"Refused: unsafe path '{member.filename}'.")
                dest.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(member) as src, dest.open("wb") as out:
                    while block := src.read(COPY_BLOCK):
                        total += len(block)
                        if total > max_total_bytes:
                            raise UnsafeArchiveError(
                                f"Refused: the zip expanded beyond the {max_total_bytes:,} byte limit."
                            )
                        out.write(block)
                extracted.append(dest)
    except zipfile.BadZipFile as exc:
        shutil.rmtree(target_dir, ignore_errors=True)
        raise ValueError(f"'{zip_path.name}' is not a valid zip file.") from exc
    except Exception:
        shutil.rmtree(target_dir, ignore_errors=True)
        raise

    if not extracted:
        shutil.rmtree(target_dir, ignore_errors=True)
        raise ValueError("The zip contains no .csv, .parquet or .eml files.")
    return sorted(extracted)


_TAG_RE = re.compile(r"<[^>]+>")
_SPACE_RE = re.compile(r"\s+")


def _html_to_text(html: str) -> str:
    """Very small HTML-to-text: drop tags and collapse whitespace (good enough for features)."""
    return _SPACE_RE.sub(" ", _TAG_RE.sub(" ", html)).strip()


def parse_eml(path: Path) -> dict[str, str]:
    """Read one .eml file into a flat row: subject, sender, recipient, date and body text.

    Prefers the text/plain part; falls back to text/html with tags removed.
    """
    with path.open("rb") as fh:
        msg = email.message_from_binary_file(fh, policy=email.policy.default)
    body = ""
    if isinstance(msg, EmailMessage):
        part = msg.get_body(preferencelist=("plain", "html"))
        if part is not None:
            try:
                content = part.get_content()
            except (LookupError, UnicodeDecodeError):  # unknown or broken charset
                payload = part.get_payload(decode=True) or b""
                content = payload.decode("utf-8", errors="replace")
            body = _html_to_text(content) if part.get_content_type() == "text/html" else content
    return {
        "subject": str(msg.get("subject", "") or ""),
        "from": str(msg.get("from", "") or ""),
        "to": str(msg.get("to", "") or ""),
        "date": str(msg.get("date", "") or ""),
        "body": body.strip(),
    }
