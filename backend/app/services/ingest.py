"""Turn CSV / parquet / .eml files into one raw parquet file, chunk by chunk.

Why chunks? A CIC-IDS2017 day file is 175-290 MB of text and becomes several GB as Python
objects. Reading `chunk_rows` rows at a time keeps memory flat no matter how big the file is.

Why two steps (parts, then merge)? pandas guesses column types separately for every chunk:
a column can be whole numbers in chunk 1 and have decimals in chunk 3. A parquet file needs one
type per column, so we first write every chunk as its own small "part" file, then pick a common
type for each column (e.g. int16 + float32 -> float32) and merge the parts into one file.

Why downcast? float64 -> float32 and int64 -> the smallest int that fits halves the size in
memory and on disk; float32 still keeps ~7 significant digits, plenty for flow statistics.
"""

from __future__ import annotations

import codecs
import csv
import shutil
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

from app.services.archive import DATA_SUFFIXES, parse_eml

SOURCE_FILE_COLUMN = "_source_file"
# Never let pandas turn these into numbers or dates: Phase 2 needs their exact original text.
TEXT_COLUMNS = {"Flow ID", "Source IP", "Destination IP", "Timestamp", "Src IP", "Dst IP", "url", "URL"}
FLOAT32_MAX = float(np.finfo(np.float32).max)
EML_BATCH = 5_000

ProgressFn = Callable[[float, str], None]  # (fraction 0-1, message)
CancelFn = Callable[[], None]  # raises JobCancelled if the user pressed Cancel


@dataclass
class InputFile:
    path: Path
    display_name: str  # stored in _source_file, e.g. "Tuesday-WorkingHours.pcap_ISCX.csv"


@dataclass
class IngestResult:
    row_count: int
    columns: list[str]
    files: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    sample: pd.DataFrame | None = None  # first rows, for type detection


# ----- memory-friendly parquet reading ---------------------------------------------------------
def configure_arrow() -> None:
    """Use the operating system's allocator for pyarrow.

    pyarrow's default allocator keeps freed memory for reuse, so a long profiling pass looks
    like it uses 1.4 GB. The system allocator gives memory back: measured on all 8 CIC-IDS2017
    files, profiling peaks at ~340 MB instead. Called once when the server starts.
    """
    pa.set_memory_pool(pa.system_memory_pool())


def open_parquet(path: Path) -> pq.ParquetFile:
    """Open a parquet file for batch-by-batch reading without read-ahead.

    pre_buffer=True (the default) loads several row groups in advance: faster on network disks,
    but on a laptop it mostly doubles memory use.
    """
    return pq.ParquetFile(path, pre_buffer=False)


# ----- discovering files -------------------------------------------------------------------
def list_input_files(path: Path) -> list[InputFile]:
    """A single data file, or every data file inside a folder (sub-folders included)."""
    if path.is_file():
        if path.suffix.lower() not in DATA_SUFFIXES:
            raise ValueError(f"'{path.name}' is not a .csv, .parquet or .eml file.")
        return [InputFile(path, path.name)]
    files = sorted(p for p in path.rglob("*") if p.is_file() and p.suffix.lower() in DATA_SUFFIXES)
    if not files:
        raise ValueError(f"The folder '{path}' contains no .csv, .parquet or .eml files.")
    return [InputFile(p, p.relative_to(path).as_posix()) for p in files]


# ----- column names and encodings -----------------------------------------------------------
def normalise_columns(raw: list[str]) -> list[str]:
    """Strip spaces around names and make duplicates unique.

    CIC-IDS2017 headers look like ' Flow Duration' and contain 'Fwd Header Length' twice; the
    second copy becomes 'Fwd Header Length.1' (same convention as pandas).
    """
    seen: dict[str, int] = {}
    out: list[str] = []
    for name in raw:
        base = str(name).strip() or "unnamed"
        if base in seen:
            seen[base] += 1
            new = f"{base}.{seen[base]}"
        else:
            seen[base] = 0
            new = base
        out.append(new)
    return out


def detect_encoding(path: Path, cancel: CancelFn | None = None) -> str:
    """Return 'utf-8-sig' if the whole file is valid UTF-8, else 'cp1252'.

    We check the *whole* file (fast: ~0.5 s per 300 MB) because a bad byte can sit anywhere:
    in CIC-IDS2017 the non-UTF-8 dash in 'Web Attack - Brute Force' is deep inside the file.
    """
    decoder = codecs.getincrementaldecoder("utf-8")()
    with path.open("rb") as fh:
        while block := fh.read(8 * 1024 * 1024):
            if cancel:
                cancel()
            try:
                decoder.decode(block)
            except UnicodeDecodeError:
                return "cp1252"
    return "utf-8-sig"  # -sig also removes a byte-order mark if there is one


def read_header(file: InputFile) -> list[str]:
    """Normalised column names of a CSV or parquet file, without reading the data."""
    suffix = file.path.suffix.lower()
    if suffix == ".parquet":
        return normalise_columns(pq.read_schema(file.path).names)
    if suffix == ".eml":
        return ["subject", "from", "to", "date", "body"]
    with file.path.open("r", encoding="utf-8-sig", errors="replace", newline="") as fh:
        first = next(csv.reader(fh), None)
    if not first:
        raise ValueError(f"'{file.display_name}' is empty or has no header row.")
    return normalise_columns(first)


def check_same_schema(files: list[InputFile]) -> list[str]:
    """All files must share the same columns (BUILD_PLAN: one feature schema per dataset)."""
    kinds = {"eml" if f.path.suffix.lower() == ".eml" else "table" for f in files}
    if len(kinds) > 1:
        raise ValueError("Cannot mix .eml e-mails with CSV/parquet tables in one dataset.")
    first = read_header(files[0])
    for other in files[1:]:
        cols = read_header(other)
        if set(cols) != set(first):
            missing = sorted(set(first) - set(cols))[:5]
            extra = sorted(set(cols) - set(first))[:5]
            raise ValueError(
                f"'{other.display_name}' has different columns from '{files[0].display_name}' "
                f"(missing: {missing or '-'}, extra: {extra or '-'}). "
                "Datasets with different columns must be registered separately."
            )
    return first


# ----- per-chunk type handling ---------------------------------------------------------------
def downcast(df: pd.DataFrame) -> pd.DataFrame:
    """Shrink numeric columns and make text columns plain strings (pyarrow-friendly)."""
    for col in df.columns:
        s = df[col]
        if pd.api.types.is_bool_dtype(s):
            continue
        if pd.api.types.is_integer_dtype(s):
            df[col] = pd.to_numeric(s, downcast="integer")
        elif pd.api.types.is_float_dtype(s):
            finite = s.to_numpy(dtype="float64", na_value=np.nan)
            finite = finite[np.isfinite(finite)]
            if finite.size == 0 or np.abs(finite).max() < FLOAT32_MAX:
                df[col] = s.astype("float32")  # inf / -inf / NaN survive the cast
        else:
            # Mixed objects (e.g. numbers and text in one column) -> text, keeping missing as None.
            df[col] = s.astype("string")
    return df


def _unify_type(types: list[pa.DataType]) -> pa.DataType:
    """Pick one parquet type that can hold the values of every part."""
    real = [t for t in types if not pa.types.is_null(t)]
    if not real:
        return pa.string()
    if any(pa.types.is_string(t) or pa.types.is_large_string(t) for t in real):
        return pa.string()
    if all(pa.types.is_boolean(t) for t in real):
        return pa.bool_()
    if any(pa.types.is_boolean(t) for t in real):
        return pa.string()
    if all(pa.types.is_integer(t) for t in real):
        return max(real, key=lambda t: t.bit_width)
    # A mix of floats and ints: float32 only if it can hold every value exactly enough.
    small_ints = all(t.bit_width <= 16 for t in real if pa.types.is_integer(t))
    if small_ints and all(t != pa.float64() for t in real if pa.types.is_floating(t)):
        return pa.float32()
    return pa.float64()


def merge_parts(parts: list[Path], out_path: Path) -> pa.Schema:
    """Merge part files into `out_path` using one unified schema."""
    schemas = [pq.read_schema(p).remove_metadata() for p in parts]
    names = schemas[0].names
    unified = pa.schema(
        [pa.field(n, _unify_type([s.field(n).type for s in schemas])) for n in names]
    )
    with pq.ParquetWriter(out_path, unified, compression="snappy") as writer:
        for part in parts:
            table = pq.read_table(part).select(names)
            # safe=False allows widening like int16 -> float32; we never narrow here.
            writer.write_table(table.cast(unified, safe=False))
    return unified


# ----- readers that yield DataFrame chunks --------------------------------------------------
def _csv_chunks(file: InputFile, columns: list[str], chunk_rows: int, encoding: str, progress: ProgressFn):
    size = max(file.path.stat().st_size, 1)
    dtype = {c: "string" for c in columns if c in TEXT_COLUMNS}
    with file.path.open("rb") as fh:
        reader = pd.read_csv(
            fh,
            header=0,
            names=columns,  # our normalised names replace the raw header
            dtype=dtype,
            chunksize=chunk_rows,
            low_memory=False,
            encoding=encoding,
            encoding_errors="replace",
        )
        for chunk in reader:
            progress(min(fh.tell() / size, 1.0), f"Reading {file.display_name}")
            yield chunk


def _parquet_chunks(file: InputFile, columns: list[str], chunk_rows: int, progress: ProgressFn):
    pf = open_parquet(file.path)
    total = max(pf.metadata.num_rows, 1)
    done = 0
    for batch in pf.iter_batches(batch_size=chunk_rows, use_threads=False):
        df = batch.to_pandas()
        df.columns = columns
        done += len(df)
        progress(done / total, f"Reading {file.display_name}")
        yield df


# ----- main entry point ----------------------------------------------------------------------
def ingest_files(
    files: list[InputFile],
    out_path: Path,
    *,
    chunk_rows: int,
    progress: ProgressFn,
    cancel: CancelFn,
) -> IngestResult:
    """Read every input file in chunks and write a single raw parquet file to `out_path`.

    Original values are kept as they are (Timestamp text, IPs, Infinity...). Only column names
    are stripped and a `_source_file` column is added for the temporal split in Phase 2.
    """
    columns = check_same_schema(files)
    parts_dir = out_path.parent / "_parts"
    shutil.rmtree(parts_dir, ignore_errors=True)
    parts_dir.mkdir(parents=True)
    parts: list[Path] = []
    result = IngestResult(row_count=0, columns=[*columns, SOURCE_FILE_COLUMN])
    total_bytes = sum(f.path.stat().st_size for f in files) or 1
    done_bytes = 0

    def write_part(df: pd.DataFrame, source_name: str | None) -> None:
        # source_name=None: the rows already carry their own _source_file (e-mails).
        if source_name is not None:
            df[SOURCE_FILE_COLUMN] = source_name
        df = downcast(df)
        if result.sample is None:
            result.sample = df.head(1000).copy()
        part = parts_dir / f"part-{len(parts):05d}.parquet"
        df.to_parquet(part, index=False)
        parts.append(part)
        result.row_count += len(df)

    try:
        if files[0].path.suffix.lower() == ".eml":
            rows: list[dict[str, str]] = []
            for i, file in enumerate(files):
                cancel()
                rows.append({**parse_eml(file.path), SOURCE_FILE_COLUMN: file.display_name})
                if len(rows) >= EML_BATCH or i == len(files) - 1:
                    write_part(pd.DataFrame(rows), None)
                    rows = []
                    progress((i + 1) / len(files), f"Read {i + 1:,} of {len(files):,} e-mails")
            result.files = [{"name": f.display_name, "rows": 1} for f in files[:1000]]
            if len(files) > 1000:
                result.warnings.append(f"File list in the report is cut at 1,000 of {len(files):,} e-mails.")
        else:
            for file in files:
                file_rows = 0
                file_bytes = file.path.stat().st_size
                info: dict[str, Any] = {"name": file.display_name, "bytes": file_bytes}

                def file_progress(frac: float, msg: str, _base=done_bytes, _size=file_bytes) -> None:
                    progress((_base + frac * _size) / total_bytes, msg)

                if file.path.suffix.lower() == ".parquet":
                    chunks = _parquet_chunks(file, columns, chunk_rows, file_progress)
                else:
                    encoding = detect_encoding(file.path, cancel)
                    info["encoding"] = encoding
                    if encoding != "utf-8-sig":
                        result.warnings.append(
                            f"'{file.display_name}' is not valid UTF-8; read it as Windows-1252 (cp1252)."
                        )
                    chunks = _csv_chunks(file, columns, chunk_rows, encoding, file_progress)
                for chunk in chunks:
                    cancel()
                    file_rows += len(chunk)
                    write_part(chunk, file.display_name)
                info["rows"] = file_rows
                result.files.append(info)
                done_bytes += file_bytes

        if not parts:
            raise ValueError("No rows were found in the selected file(s).")
        progress(1.0, "Merging chunks into one parquet file")
        cancel()
        merge_parts(parts, out_path)
    finally:
        shutil.rmtree(parts_dir, ignore_errors=True)
    return result
