"""Background job of the Cleaning Studio: raw version -> new `vN-clean` version (train/test files).

Network flows are processed in two streaming passes so a 3 M-row dataset fits in laptop RAM:

  pass 1  read the raw parquet in chunks and apply the row steps (empty rows, label text,
          timestamps, hold-out, infinity, label mapping). Write the surviving rows to a work
          file and keep only a small index per row: feature hash, class, original label,
          source file, time (~40 bytes per row).
  global  on that index: remove conflicting duplicates, remove duplicates, split.
          Deduplication happens BEFORE the split, so no row can be in both train and test.
  pass 2  read the work file again and route each kept row to train.parquet or test.parquet.
          The leakage checks hash the rows actually written, not the index.
"""

from __future__ import annotations

import shutil
from collections import Counter, defaultdict
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

from app.config import get_settings
from app.db import SessionLocal, utcnow
from app.jobs.datasets import _scaled, _update, dataset_dir
from app.jobs.runner import JobContext
from app.models.dataset import DS_CLEANING, DS_READY, RAW_TAG, Dataset, DatasetVersion
from app.services.cleaning import leakage
from app.services.cleaning.network import (
    drop_empty_rows,
    duplicate_columns,
    feature_hash,
    fix_label_text,
    map_labels,
    non_finite_rows,
    normalise_column_names,
)
from app.services.cleaning.recipes import EXCLUDE, HOLDOUT, NETWORK_CLASSES, RECIPES
from app.services.cleaning.scenario import scenario_check
from app.services.cleaning.split import class_group_split, group_split, temporal_split
from app.services.cleaning.timestamps import outside_hours, parse_timestamps
from app.services.cleaning.urls import clean_hosts, clean_urls, map_label_values, shortcut_table
from app.services.ingest import open_parquet

MIN_TEST_ROWS = 10  # fewer test rows than this and per-class metrics are mostly noise
TRAIN, TEST = 1, 2  # values in the per-row split array (0 = removed)


# ----- bookkeeping ------------------------------------------------------------------------------
class StepLog:
    """Counts rows removed per step (summed over chunks) and the hold-out rows after each step."""

    def __init__(self, raw_rows: int) -> None:
        self.raw_rows = raw_rows
        self.order: list[tuple[str, str]] = []
        self.removed: Counter[str] = Counter()
        self.holdout: Counter[str] = Counter()
        self.details: dict[str, dict[str, Any]] = defaultdict(dict)

    def declare(self, step: str, label: str) -> None:
        if step not in {s for s, _ in self.order}:
            self.order.append((step, label))

    def add(self, step: str, removed: int, holdout: int) -> None:
        self.removed[step] += int(removed)
        self.holdout[step] += int(holdout)

    def table(self) -> list[dict[str, Any]]:
        rows, out = self.raw_rows, []
        for step, label in self.order:
            after = rows - self.removed[step]
            out.append({"step": step, "label": label, "rows_before": rows, "removed": self.removed[step],
                        "rows_after": after, "holdout_rows": self.holdout[step], "details": self.details.get(step, {})})
            rows = after
        return out


def _counts(series: pd.Series) -> dict[str, int]:
    return {str(k): int(v) for k, v in series.value_counts(dropna=False).items()}


def _add_counts(total: Counter[str], series: pd.Series) -> None:
    for key, value in series.value_counts(dropna=False).items():
        total[str(key)] += int(value)


# ----- job entry point -------------------------------------------------------------------------
@contextmanager
def _cleaning_status(dataset_id: int, out_dir: Path) -> Iterator[None]:
    """Show 'cleaning' while the job runs. A failed clean leaves the raw data usable, so the
    dataset always returns to 'ready'; only the half-written version folder is deleted."""
    _update(dataset_id, status=DS_CLEANING)
    try:
        yield
    except BaseException:
        shutil.rmtree(out_dir, ignore_errors=True)
        raise
    finally:
        _update(dataset_id, status=DS_READY)


def clean_dataset(ctx: JobContext, params: dict[str, Any]) -> dict[str, Any]:
    dataset_id = int(params["dataset_id"])
    recipe = RECIPES[str(params["recipe_id"])]
    with SessionLocal() as session:
        ds = session.get(Dataset, dataset_id)
        if ds is None or ds.raw_version is None:
            raise ValueError(f"Dataset {dataset_id} has no raw data.")
        raw = ds.raw_version
        raw_path, raw_rows, raw_id = Path(raw.paths["raw"]), int(raw.row_counts.get("raw", 0)), raw.id
        clean_count = sum(1 for v in ds.versions if v.tag != RAW_TAG)
        tag = f"v{clean_count + 1}-clean"
        provenance_warnings = list((ds.provenance or {}).get("warnings") or [])
    out_dir = dataset_dir(dataset_id) / tag
    ctx.log(f"Recipe '{recipe['name']}' on {raw_path.name} ({raw_rows:,} rows) -> {tag}")

    with _cleaning_status(dataset_id, out_dir):
        out_dir.mkdir(parents=True, exist_ok=True)
        if recipe["kind"] == "network_flow":
            files, report = _clean_network(ctx, raw_path, raw_rows, recipe, out_dir)
        else:
            files, report = _clean_urls(ctx, raw_path, recipe, out_dir)
            report["warnings"] = provenance_warnings + report["warnings"]
        report.update({"recipe_id": recipe["id"], "finished_at": utcnow().isoformat()})
        version_id = _save_version(dataset_id, raw_id, tag, recipe, files, report)

    ctx.log(f"Saved {tag}: " + ", ".join(f"{k} {v:,} rows" for k, v in report["row_counts"].items()))
    return {"dataset_id": dataset_id, "version_id": version_id, "tag": tag, "row_counts": report["row_counts"],
            "leakage_passed": all(c["passed"] for c in report["leakage"]), "warnings": report["warnings"]}


def _save_version(dataset_id: int, raw_id: int, tag: str, recipe: dict[str, Any],
                  files: dict[str, Path], report: dict[str, Any]) -> int:
    columns = pq.ParquetFile(files["train"]).schema_arrow.names
    with SessionLocal() as session:
        version = DatasetVersion(
            dataset_id=dataset_id,
            tag=tag,
            parent_version_id=raw_id,
            recipe=recipe,
            split_strategy=recipe["split"]["strategy"],
            seed=recipe["seed"],
            paths={k: str(p) for k, p in files.items()},
            report=report,
            row_counts=report["row_counts"],
            columns=columns,
            size_bytes=sum(p.stat().st_size for p in files.values()),
        )
        session.add(version)
        session.commit()
        return version.id


# ----- network flows ---------------------------------------------------------------------------
def _clean_network(ctx: JobContext, raw_path: Path, raw_rows: int, recipe: dict[str, Any],
                   out_dir: Path) -> tuple[dict[str, Path], dict[str, Any]]:
    pf = open_parquet(raw_path)
    raw_names = pf.schema_arrow.names
    names, rename_map = normalise_column_names(raw_names)
    dup_cols = duplicate_columns(names)
    label_col = recipe["label_column"]
    ts_rule = recipe["timestamp"]
    label_map = recipe["label_map"]
    ids = [c for c in recipe["identifier_columns"] if c in names]
    if label_col not in names:
        raise ValueError(f"This dataset has no '{label_col}' column, so the {recipe['name']} recipe does not fit.")
    if ts_rule["column"] not in names:
        raise ValueError(
            f"This dataset has no '{ts_rule['column']}' column, so the temporal split is impossible. "
            "It is probably the MachineLearningCSV version; this recipe needs GeneratedLabelledFlows."
        )
    schema_types = dict(zip(names, pf.schema_arrow.types))
    candidates = [c for c in names if c not in ids + dup_cols + [label_col, "_source_file"]]
    features = [c for c in candidates if pa.types.is_floating(schema_types[c]) or pa.types.is_integer(schema_types[c])]
    warnings = [f"Column '{c}' is not numeric and was left out of the features." for c in candidates if c not in features]
    out_cols = ids + features + ["_time", "_orig_label", "label", "_source_file"]

    log = StepLog(raw_rows)
    for step, label in [
        ("drop_empty_rows", "Drop fully empty rows"),
        ("normalise_columns", f"Normalise column names, drop duplicated column(s) {dup_cols}"),
        ("fix_label_text", "Fix label text (broken dashes, extra spaces)"),
        ("parse_timestamps", "Parse timestamps (day first; hours 1-7 are afternoon)"),
        ("set_aside_holdout", "Set aside hold-out rows (Infiltration) for the correlation scenario"),
        ("drop_non_finite", "Replace infinity with NaN, then drop rows with NaN in features"),
        ("map_labels", "Map labels to target classes; drop excluded labels"),
    ]:
        log.declare(step, label)

    holdout_labels = {k for k, v in label_map.items() if v == HOLDOUT}
    orig_counts: Counter[str] = Counter()
    nonfinite_by_label: Counter[str] = Counter()
    excluded_by_label: Counter[str] = Counter()
    file_stats: dict[str, dict[str, Any]] = {}
    dup_mismatch = 0
    holdout_parts: list[pd.DataFrame] = []
    index_parts: list[pd.DataFrame] = []
    work_path = out_dir / "_work.parquet"
    work_schema: pa.Schema | None = None
    writer: pq.ParquetWriter | None = None
    progress = _scaled(ctx, 0, 60)
    batch_rows = get_settings().ingest_chunk_rows
    seen = 0

    try:
        for batch in pf.iter_batches(batch_size=batch_rows):
            ctx.check_cancelled()
            df = batch.to_pandas()
            df.columns = names
            seen += len(df)

            n = len(df)
            df = drop_empty_rows(df, ignore=["_source_file"])
            log.add("drop_empty_rows", n - len(df), fix_label_text(df[label_col]).isin(holdout_labels).sum())

            for col in dup_cols:  # only drop a repeated column if it really is a copy
                base = col.rsplit(".", 1)[0]
                both = df[col].notna() & df[base].notna()
                dup_mismatch += int((df.loc[both, col] != df.loc[both, base]).sum())
            df = df.drop(columns=dup_cols)
            df["_orig_label"] = fix_label_text(df[label_col]).fillna("<missing>")
            df = df.drop(columns=[label_col])
            held_here = int(df["_orig_label"].isin(holdout_labels).sum())
            log.add("normalise_columns", 0, held_here)
            log.add("fix_label_text", 0, held_here)
            _add_counts(orig_counts, df["_orig_label"])

            df["_time"] = _parse_times_per_file(df, ts_rule, file_stats)
            log.add("parse_timestamps", 0, held_here)

            is_holdout = df["_orig_label"].isin(holdout_labels).to_numpy()
            holdout_parts.append(df[is_holdout])
            df = df[~is_holdout]
            log.add("set_aside_holdout", int(is_holdout.sum()), int(is_holdout.sum()))

            bad = non_finite_rows(df, features)
            _add_counts(nonfinite_by_label, df.loc[bad, "_orig_label"])
            df = df[~bad]
            log.add("drop_non_finite", int(bad.sum()), int(is_holdout.sum()))

            df["label"] = map_labels(df["_orig_label"], label_map)
            excluded = (df["label"] == EXCLUDE).to_numpy()
            _add_counts(excluded_by_label, df.loc[excluded, "_orig_label"])
            df = df[~excluded]
            log.add("map_labels", int(excluded.sum()), int(is_holdout.sum()))

            if len(df):
                table = pa.Table.from_pandas(df[out_cols], schema=work_schema, preserve_index=False)
                if writer is None:
                    work_schema = table.schema
                    writer = pq.ParquetWriter(work_path, work_schema)
                writer.write_table(table)
                index_parts.append(pd.DataFrame({
                    "h": feature_hash(df, features),
                    "target": df["label"].astype("category"),
                    "orig": df["_orig_label"].astype("category"),
                    "file": df["_source_file"].astype("category"),
                    "t": df["_time"].to_numpy(),
                }))
            progress(seen / max(raw_rows, 1), f"Cleaning rows ({seen:,} / {raw_rows:,})")
    finally:
        if writer is not None:
            writer.close()
    if writer is None:
        raise ValueError("No rows are left after cleaning. Check the label mapping and the dataset.")

    for stats in file_stats.values():
        stats["formats"] = dict(stats["formats"])  # Counter -> plain dict for JSON (after ALL chunks)
    log.details["normalise_columns"] = {"rename_map": rename_map, "dropped_columns": dup_cols,
                                        "duplicate_column_mismatches": dup_mismatch}
    if dup_mismatch:
        warnings.append(f"Dropped duplicate column(s) {dup_cols} differ from the original in {dup_mismatch:,} rows.")
    log.details["drop_non_finite"] = {"by_label": dict(nonfinite_by_label)}
    log.details["map_labels"] = {"excluded_by_label": dict(excluded_by_label)}
    holdout = pd.concat(holdout_parts, ignore_index=True)
    log.details["set_aside_holdout"] = {"labels": sorted(holdout_labels)}

    # ----- global steps on the small index ------------------------------------------------------
    ctx.update(progress=62, message="Removing duplicates and splitting")
    index = pd.concat(index_parts, ignore_index=True)
    del index_parts
    split_codes, split_info = _dedup_and_split(index, recipe, log, holdout_rows=len(holdout))
    ctx.check_cancelled()

    # ----- pass 2: write train / test -----------------------------------------------------------
    files = {"train": out_dir / "train.parquet", "test": out_dir / "test.parquet",
             "holdout": out_dir / "holdout_scenario.parquet"}
    hashes, counts = _write_splits(ctx, work_path, split_codes, features, files, batch_rows)
    work_path.unlink(missing_ok=True)

    holdout_out = holdout.copy()
    holdout_out["label"] = holdout_out["_orig_label"]
    holdout_out[out_cols].to_parquet(files["holdout"], index=False)
    holdout_nonfinite = int(non_finite_rows(holdout, features).sum()) if len(holdout) else 0
    holdout_hashes = feature_hash(holdout, features) if len(holdout) else np.array([], dtype="uint64")

    # ----- report ---------------------------------------------------------------------------------
    ctx.update(progress=92, message="Leakage checks and correlation scenario check")
    by_class, by_label, small = _split_tables(counts)
    for name in small:
        warnings.append(f"'{name}' has fewer than {MIN_TEST_ROWS} test rows; its test scores will be unreliable.")
    leak = [
        leakage.check("train_test_duplicates", "Identical feature rows in train and test",
                      leakage.cross_split_duplicates(hashes["train"], hashes["test"]),
                      "Test rows whose exact feature values also appear in train."),
        leakage.check("identifiers_in_features", "Identifier columns in the feature list",
                      len(leakage.identifiers_in_features(features, ids)),
                      "Flow ID, IPs, ports and Timestamp must never be model inputs."),
        leakage.check("temporal_order", "Groups where a training row is later than a test row",
                      len(split_info["order_violations"]),
                      "Inside each original label x file, test must come after train."),
    ]
    scenario = scenario_check(holdout, raw_path, ts_rule, fix_label_text)
    scenario["non_finite_rows"] = holdout_nonfinite
    scenario["identical_to_train_or_test_rows"] = int(
        np.isin(holdout_hashes, np.concatenate([hashes["train"], hashes["test"]])).sum()
    )
    ctx.log(f"Hold-out scenario rows: {len(holdout)}")

    report = {
        "kind": "network_flow",
        "steps": log.table(),
        "row_counts": {"train": counts["train_rows"], "test": counts["test_rows"], "holdout": int(len(holdout))},
        "columns": {
            "feature_columns": features,
            "identifier_columns": ids,
            "helper_columns": ["_time", "_orig_label", "_source_file"],
            "label_column": "label",
            "rename_map": rename_map,
            "dropped_columns": dup_cols,
            "note": "Phase 1 ingest already stripped spaces around column names (e.g. ' Label' -> 'Label') "
                    "and renamed the second 'Fwd Header Length' to 'Fwd Header Length.1'.",
        },
        "labels": [{"label": k, "rows": v, "target": label_map.get(k, EXCLUDE)}
                   for k, v in sorted(orig_counts.items(), key=lambda kv: -kv[1])],
        "timestamps": {"rule": f"day first; hours below {ts_rule['pm_if_hour_below']} are afternoon (+12 h); "
                               f"all times must fall in {ts_rule['valid_hours'][0]:02d}:00-{ts_rule['valid_hours'][1]:02d}:00",
                       "files": [{"file": f, **s} for f, s in sorted(file_stats.items(), key=lambda kv: kv[1]["first"])]},
        "conflicts": split_info["conflicts"],
        "split": {"strategy": recipe["split"]["strategy"], "train_fraction": recipe["split"]["train_fraction"],
                  "seed": recipe["seed"], "by_class": by_class, "by_label": by_label, "min_test_rows": MIN_TEST_ROWS},
        "leakage": leak,
        "scenario": scenario,
        "warnings": warnings,
    }
    return files, report


def _parse_times_per_file(df: pd.DataFrame, rule: dict[str, Any], stats: dict[str, dict[str, Any]]) -> pd.Series:
    """Parse each source file's timestamps and keep per-file stats for the report."""
    out = pd.Series(pd.NaT, index=df.index, dtype="datetime64[ns]")
    for file, rows in df.groupby("_source_file", sort=False).groups.items():
        try:
            times, info = parse_timestamps(df.loc[rows, rule["column"]], day_first=rule["day_first"],
                                           pm_if_hour_below=rule["pm_if_hour_below"])
        except ValueError as exc:
            raise ValueError(f"{file}: {exc}") from exc
        bad = outside_hours(times, tuple(rule["valid_hours"]))
        if bad.any():
            example = df.loc[rows, rule["column"]][bad].iloc[0]
            raise ValueError(
                f"{file}: {int(bad.sum()):,} time(s) fall outside {rule['valid_hours']} after the afternoon rule "
                f"(e.g. '{example}'). The 12-hour rule does not fit this file; check its timestamps."
            )
        out.loc[rows] = times
        s = stats.setdefault(str(file), {"formats": Counter(), "shifted_to_pm": 0, "rows": 0,
                                         "first": times.min().isoformat(), "last": times.max().isoformat()})
        s["formats"].update(info["formats"])
        s["shifted_to_pm"] += info["shifted_to_pm"]
        s["rows"] += len(times)
        s["first"] = min(s["first"], times.min().isoformat())
        s["last"] = max(s["last"], times.max().isoformat())
    return out


def _dedup_and_split(index: pd.DataFrame, recipe: dict[str, Any], log: StepLog,
                     holdout_rows: int) -> tuple[np.ndarray, dict[str, Any]]:
    """Return a per-row code (0 removed, 1 train, 2 test) for the rows in the work file."""
    # 1. Conflicting duplicates: identical features but different target classes. No model can
    #    get both right, and keeping one side would be an arbitrary choice, so drop them all.
    classes_per_hash = index.groupby("h")["target"].nunique()
    conflict_hashes = classes_per_hash.index[classes_per_hash > 1]
    in_conflict = index["h"].isin(conflict_hashes).to_numpy()
    conflicts = {"feature_patterns": int(len(conflict_hashes)), "rows": int(in_conflict.sum()),
                 "by_label": _counts(index.loc[in_conflict, "orig"].astype(str))}
    log.declare("drop_conflicts", "Remove conflicting duplicates (same features, different class)")
    log.add("drop_conflicts", int(in_conflict.sum()), holdout_rows)
    log.details["drop_conflicts"] = conflicts

    # 2. Exact duplicates on feature columns only (identifiers ignored), keeping the earliest copy.
    candidates = index[~in_conflict].sort_values("t", kind="mergesort")
    first_copy = ~candidates["h"].duplicated(keep="first").to_numpy()
    keep = np.zeros(len(index), dtype=bool)
    keep[candidates.index[first_copy]] = True
    removed_dups = candidates.index[~first_copy]
    log.declare("deduplicate", "Remove duplicate rows (feature columns only, before splitting)")
    log.add("deduplicate", len(removed_dups), holdout_rows)
    log.details["deduplicate"] = {"by_label": _counts(index.loc[removed_dups, "orig"].astype(str))}

    # 3. Temporal split per original label x source file.
    kept = index[keep]
    groups = kept["orig"].astype(str) + " | " + kept["file"].astype(str)
    is_train = temporal_split(kept["t"], groups, recipe["split"]["train_fraction"])
    codes = np.zeros(len(index), dtype=np.int8)
    codes[np.flatnonzero(keep)] = np.where(is_train, TRAIN, TEST)
    log.declare("split", f"Temporal split per original label x file ({recipe['split']['train_fraction']:.0%} train)")
    log.add("split", 0, holdout_rows)
    return codes, {"conflicts": conflicts,
                   "order_violations": leakage.temporal_order_violations(kept["t"], groups, is_train)}


def _write_splits(ctx: JobContext, work_path: Path, codes: np.ndarray, features: list[str],
                  files: dict[str, Path], batch_rows: int) -> tuple[dict[str, np.ndarray], dict[str, Any]]:
    """Copy kept rows from the work file into train/test, hashing and counting what is written."""
    work = pq.ParquetFile(work_path)
    writers = {name: pq.ParquetWriter(files[name], work.schema_arrow) for name in ("train", "test")}
    hashes: dict[str, list[np.ndarray]] = {"train": [], "test": []}
    per_label: Counter[tuple[str, str, str, str]] = Counter()
    offset, total = 0, len(codes)
    progress = _scaled(ctx, 70, 90)
    try:
        for batch in work.iter_batches(batch_size=batch_rows):
            ctx.check_cancelled()
            chunk_codes = codes[offset:offset + batch.num_rows]
            offset += batch.num_rows
            df = batch.to_pandas()
            for name, code in (("train", TRAIN), ("test", TEST)):
                part = df[chunk_codes == code]
                if part.empty:
                    continue
                writers[name].write_table(pa.Table.from_pandas(part, schema=work.schema_arrow, preserve_index=False))
                hashes[name].append(feature_hash(part, features))
                grouped = part.groupby(["label", "_orig_label", "_source_file"], observed=True).size()
                for (target, orig, file), n in grouped.items():
                    per_label[(name, str(target), str(orig), str(file))] += int(n)
            progress(offset / max(total, 1), f"Writing train/test ({offset:,} / {total:,})")
    finally:
        for writer in writers.values():
            writer.close()
    joined = {k: np.concatenate(v) if v else np.array([], dtype="uint64") for k, v in hashes.items()}
    counts = {"per_label": per_label, "train_rows": int(len(joined["train"])), "test_rows": int(len(joined["test"]))}
    return joined, counts


def _split_tables(counts: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Rows per class and per original label x file in train/test, and names with too few test rows."""
    by_class: dict[str, Counter[str]] = {c: Counter() for c in NETWORK_CLASSES}
    by_label: dict[tuple[str, str, str], Counter[str]] = defaultdict(Counter)
    for (split, target, orig, file), n in counts["per_label"].items():
        by_class.setdefault(target, Counter())[split] += n
        by_label[(target, orig, file)][split] += n
    class_rows = [{"class": c, "train": v["train"], "test": v["test"], "few_test_rows": v["test"] < MIN_TEST_ROWS}
                  for c, v in by_class.items()]
    label_rows = [{"class": t, "label": o, "file": f, "train": v["train"], "test": v["test"],
                   "few_test_rows": v["test"] < MIN_TEST_ROWS}
                  for (t, o, f), v in sorted(by_label.items())]
    small = [r["class"] for r in class_rows if r["few_test_rows"]]
    small += [f"{r['label']} ({r['file']})" for r in label_rows if r["few_test_rows"]]
    return class_rows, label_rows, small


# ----- phishing URLs ---------------------------------------------------------------------------
def _clean_urls(ctx: JobContext, raw_path: Path, recipe: dict[str, Any],
                out_dir: Path) -> tuple[dict[str, Path], dict[str, Any]]:
    columns = pq.ParquetFile(raw_path).schema_arrow.names
    needed = [recipe["url_column"], recipe["label_column"]]
    missing = [c for c in needed if c not in columns]
    if missing:
        raise ValueError(f"This dataset has no {missing} column(s), so the URL recipe does not fit.")
    host_only = bool(recipe.get("host_only"))
    # Host-only recipes read ONLY the URL and label columns: precomputed columns such as
    # PhiUSIIL's URLSimilarityIndex leak the label, so they never even enter memory.
    raw = pd.read_parquet(raw_path, columns=needed if host_only else None)
    ctx.update(progress=10, message="Normalising and validating URLs")
    if host_only:
        before = shortcut_table(raw[recipe["url_column"]],
                                map_label_values(raw[recipe["label_column"]], recipe["label_map"]), host_only=False)
        clean, steps = clean_hosts(raw, recipe)
        key = "host"
    else:
        clean, steps = clean_urls(raw, recipe)
        key = "url"
    if clean.empty:
        raise ValueError("No valid URLs are left after cleaning.")
    train_fraction = recipe["split"]["train_fraction"]
    if recipe["split"]["strategy"] == "group_by_domain_per_class":
        is_train = class_group_split(clean["_domain"], clean["label"], train_fraction, recipe["seed"])
        split_text = "Split grouped by registered domain, separately per class"
    else:
        is_train = group_split(clean["_domain"], train_fraction, recipe["seed"])
        split_text = "Split grouped by registered domain"
    train, test = clean[is_train], clean[~is_train]
    steps.append({"step": "split", "label": f"{split_text} ({train_fraction:.0%} train, seed {recipe['seed']})",
                  "rows_before": len(clean), "removed": 0, "rows_after": len(clean), "details": {}})

    files = {"train": out_dir / "train.parquet", "test": out_dir / "test.parquet"}
    train.to_parquet(files["train"], index=False)
    test.to_parquet(files["test"], index=False)

    warnings: list[str] = []
    by_class = []
    for name in recipe["labels"]:
        n_train, n_test = int((train["label"] == name).sum()), int((test["label"] == name).sum())
        by_class.append({"class": name, "train": n_train, "test": n_test, "few_test_rows": n_test < MIN_TEST_ROWS})
        if n_test < MIN_TEST_ROWS:
            warnings.append(f"'{name}' has fewer than {MIN_TEST_ROWS} test rows; its test scores will be unreliable.")
    leak = [
        leakage.check("domain_overlap", "Registered domains in both train and test",
                      leakage.domain_overlap(train["_domain"], test["_domain"]),
                      "A domain seen in training must not appear in the test set."),
        leakage.check("train_test_duplicates", f"Identical {'hosts' if host_only else 'URLs'} in train and test",
                      int(test[key].isin(set(train[key])).sum()), "The same example must not be on both sides."),
    ]
    report = {
        "kind": "phishing_url",
        "steps": steps,
        "row_counts": {"train": int(len(train)), "test": int(len(test))},
        "columns": {"feature_columns": [key], "identifier_columns": [],
                    "helper_columns": ["_domain", "url_raw"] if host_only else ["_domain"],
                    "label_column": "label", "rename_map": {}, "dropped_columns": [c for c in columns if c not in needed]
                    if host_only else []},
        "split": {"strategy": recipe["split"]["strategy"], "train_fraction": train_fraction,
                  "seed": recipe["seed"], "by_class": by_class, "by_label": [], "min_test_rows": MIN_TEST_ROWS,
                  "domains": {"train": int(train["_domain"].nunique()), "test": int(test["_domain"].nunique())}},
        "leakage": leak,
        "warnings": warnings,
    }
    if host_only:
        report["shortcut_check"] = {"before": before,
                                    "after": shortcut_table(clean["host"], clean["label"], host_only=True)}
        report["label_map"] = recipe["label_map"]
    return files, report
