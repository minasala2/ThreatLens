"""Background job of the Features page: cleaned version -> FeatureSet (fs1, fs2, ...).

network       choose columns on the training split (constant, near-constant, exact copies out).
              Only the column list is saved; the values stay in the cleaned train/test files.
phishing_url  compute hostname features for train, test and an optional extra test set, and
              fit the TLD risk table on train. The feature files are saved next to the version.

Everything that is LEARNED (which columns to drop, the TLD risk table) is fitted on the training
split only. The network job does not even open the test file except to check its columns exist.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pandas as pd
import pyarrow.parquet as pq

from app.db import SessionLocal, utcnow
from app.jobs.datasets import _scaled, dataset_dir
from app.jobs.runner import JobContext
from app.models.dataset import RAW_TAG, Dataset, DatasetVersion
from app.models.feature_set import TASK_FOR_DATASET_TYPE, FeatureSet
from app.services.cleaning import leakage
from app.services.cleaning.recipes import NETWORK_CLASSES
from app.services.features.hosts import is_valid_host, normalise_host, registered_domain_of_host
from app.services.features.network import NEAR_CONSTANT_SHARE, select_network_features
from app.services.features.stats import best_single_threshold, class_stats
from app.services.features.tld_risk import N_FOLDS, SMOOTHING, apply_tld_risk, fit_tld_risk, out_of_fold_tld_risk
from app.services.features.url import (
    EXTRACTOR_VERSION,
    FEATURE_DESCRIPTIONS,
    FEATURE_NAMES,
    FORBIDDEN_URL_INPUTS,
    LEXICAL_FEATURES,
    SUSPICIOUS_KEYWORDS,
    extract_host_features,
)

URL_CLASSES = ["legitimate", "phishing"]
SHORTCUT_WARN_AT = 0.9  # one feature alone this good = probably a dataset artifact, not a pattern


def build_feature_set(ctx: JobContext, params: dict[str, Any]) -> dict[str, Any]:
    version_id = int(params["version_id"])
    with SessionLocal() as session:
        version = session.get(DatasetVersion, version_id)
        if version is None or version.tag == RAW_TAG:
            raise ValueError(f"Version {version_id} is not a cleaned version.")
        ds = session.get(Dataset, version.dataset_id)
        assert ds is not None
        task = TASK_FOR_DATASET_TYPE.get(ds.type)
        if task is None:
            raise ValueError(f"Feature sets for {ds.type} datasets are not available in this version.")
        existing = session.query(FeatureSet).filter(FeatureSet.dataset_version_id == version_id).count()
        tag = f"fs{existing + 1}"
        source = {"version_id": version_id, "version_tag": version.tag, "dataset_id": ds.id, "dataset_name": ds.name,
                  "paths": dict(version.paths), "report": dict(version.report or {})}

    ctx.log(f"Building {task} feature set {tag} from #{source['dataset_id']} {source['version_tag']}")
    out_dir = dataset_dir(source["dataset_id"]) / "feature_sets" / f"v{version_id}-{tag}"
    try:
        if task == "network":
            features, config, report, paths = _build_network(ctx, source)
        else:
            out_dir.mkdir(parents=True, exist_ok=True)
            features, config, report, paths = _build_url(ctx, source, out_dir, params.get("extra_test_dataset_id"))
    except BaseException:
        shutil.rmtree(out_dir, ignore_errors=True)
        raise
    report["finished_at"] = utcnow().isoformat()

    with SessionLocal() as session:
        fs = FeatureSet(dataset_version_id=version_id, tag=tag, task=task, feature_names=features, config=config,
                        report=report, paths={k: str(p) for k, p in paths.items()}, live_compatible=False,
                        job_id=ctx.job_id)
        session.add(fs)
        session.commit()
        fs_id = fs.id
    ctx.log(f"Saved feature set #{fs_id} ({tag}): {len(features)} features")
    return {"feature_set_id": fs_id, "tag": tag, "task": task, "n_features": len(features),
            "warnings": report["warnings"]}


# ----- network ---------------------------------------------------------------------------------
def _build_network(ctx: JobContext, source: dict[str, Any]) -> tuple[list[str], dict, dict, dict]:
    columns = source["report"].get("columns") or {}
    candidates: list[str] = list(columns.get("feature_columns") or [])
    identifiers: list[str] = list(columns.get("identifier_columns") or [])
    if not candidates:
        raise ValueError("This version's cleaning report has no feature column list.")
    train_path, test_path = Path(source["paths"]["train"]), Path(source["paths"]["test"])
    # The test file is opened for its column NAMES only, never its values.
    test_columns = set(pq.read_schema(test_path).names)
    missing = [c for c in candidates if c not in test_columns]
    if missing:
        raise ValueError(f"The test file lacks feature column(s) {missing[:5]}; rebuild the cleaned version.")

    train = pq.ParquetFile(train_path)
    labels = train.read(columns=["label"]).column(0).to_pandas().astype(str)
    n_train = len(labels)
    progress = _scaled(ctx, 2, 60)
    done = [0]

    def read_column(name: str) -> pd.Series:
        ctx.check_cancelled()
        done[0] += 1
        progress(done[0] / len(candidates), f"Checking column {done[0]} / {len(candidates)} on train")
        return _read_column(train, name)

    kept, excluded = select_network_features(read_column, labels, candidates, identifiers)

    classes = [c for c in NETWORK_CLASSES if (labels == c).any()]
    stats_progress = _scaled(ctx, 60, 98)
    stats = []
    for i, name in enumerate(kept, start=1):
        ctx.check_cancelled()
        stats.append({"feature": name, "by_class": class_stats(_read_column(train, name), labels, classes)})
        stats_progress(i / len(kept), f"Per-class statistics {i} / {len(kept)}")

    reason_counts = pd.Series([e["reason"] for e in excluded], dtype="object").value_counts().to_dict()
    config = {
        "source": {k: source[k] for k in ("version_id", "version_tag", "dataset_id", "dataset_name")},
        "candidate_columns": candidates,
        "identifier_columns": identifiers,
        "label_column": "label",
        "classes": classes,
        "fitted_on": "train",
        "near_constant_share": NEAR_CONSTANT_SHARE,
        "scaling": "none: tree models (RandomForest, XGBoost) only compare values with thresholds",
        "planned_models": ["RandomForest", "XGBoost"],
        "live_compatible": "not built: a live/PCAP-compatible feature subset is future work",
    }
    report = {
        "kind": "network",
        "rows": {"train": n_train},
        "n_candidates": len(candidates),
        "n_features": len(kept),
        "excluded": excluded,
        "excluded_counts": {str(k): int(v) for k, v in reason_counts.items()},
        "classes": classes,
        "stats": stats,
        "checks": [
            leakage.check("identifiers_in_features", "Identifier columns in the feature list",
                          len(leakage.identifiers_in_features(kept, identifiers)),
                          "Flow ID, IPs, ports and Timestamp must never be model inputs."),
            leakage.check("test_values_read", "Test values used to choose features", 0,
                          "Columns were chosen on the training split; the test file was opened for its column names only."),
        ],
        "warnings": [],
    }
    return kept, config, report, {}


def _read_column(train: pq.ParquetFile, name: str) -> pd.Series:
    """One column of the training file (one at a time keeps 1.5 M rows x 77 columns out of RAM)."""
    return train.read(columns=[name]).column(0).to_pandas()


# ----- phishing URLs ---------------------------------------------------------------------------
def _host_frame(hosts: pd.Series) -> pd.DataFrame:
    """Lexical features for every host, one row each (tld_risk is added later)."""
    return pd.DataFrame([extract_host_features(h) for h in hosts], index=hosts.index,
                        columns=["tld", *LEXICAL_FEATURES])


def _build_url(ctx: JobContext, source: dict[str, Any], out_dir: Path,
               extra_dataset_id: int | None) -> tuple[list[str], dict, dict, dict]:
    train = pd.read_parquet(source["paths"]["train"])
    test = pd.read_parquet(source["paths"]["test"])
    host_col = "host" if "host" in train.columns else "url"
    for name, part in (("train", train), ("test", test)):
        odd = sorted(set(part["label"].astype(str)) - set(URL_CLASSES))
        if odd:
            raise ValueError(f"The {name} split has labels {odd}; expected only {URL_CLASSES}.")
    warnings: list[str] = []
    if host_col == "url":
        warnings.append("This version keeps full URLs; features still use the hostname only.")

    ctx.update(progress=5, message=f"Hostname features for {len(train):,} training rows")
    feats = {"train": _host_frame(train[host_col])}
    ctx.check_cancelled()
    ctx.update(progress=35, message=f"Hostname features for {len(test):,} test rows")
    feats["test"] = _host_frame(test[host_col])
    ctx.check_cancelled()

    # TLD risk: fitted on train only. Train rows get out-of-fold values; test uses the full table.
    ctx.update(progress=55, message="Fitting TLD risk on the training split")
    y_train = train["label"].astype(str) == "phishing"
    tld_model = fit_tld_risk(feats["train"]["tld"], y_train)
    feats["train"]["tld_risk"] = out_of_fold_tld_risk(feats["train"]["tld"], y_train, train["_domain"])
    feats["test"]["tld_risk"] = apply_tld_risk(feats["test"]["tld"], tld_model)
    frames = {name: _with_meta(feats[name], part, host_col) for name, part in (("train", train), ("test", test))}

    extra_info: dict[str, Any] | None = None
    if extra_dataset_id is not None:
        ctx.update(progress=65, message="Extra test set")
        extra, extra_info = _extra_test(int(extra_dataset_id), set(train["_domain"].astype(str)), tld_model)
        frames["extra_test"] = extra
        warnings.extend(extra_info.pop("warnings"))

    # Constant columns are dropped (decided on train). The near-constant rule is OFF here: rare
    # flags like has_ip_host or is_punycode are hand-designed phishing signs (Appendix E.1), not noise.
    kept, excluded = select_network_features(lambda c: frames["train"][c], frames["train"]["label"],
                                             FEATURE_NAMES, identifiers=[], near_constant_share=None, preferred=[])

    ctx.update(progress=80, message="Per-class statistics and shortcut check")
    labels = frames["train"]["label"]
    positive = labels == "phishing"
    stats = []
    for name in kept:
        best = best_single_threshold(frames["train"][name], positive)
        stats.append({"feature": name, "by_class": class_stats(frames["train"][name], labels, URL_CLASSES),
                      "best_single_threshold": best})
        if best >= SHORTCUT_WARN_AT:
            warnings.append(f"'{name}' alone reaches {best:.2f} balanced accuracy on train: check for a collection shortcut.")
    warnings.append(_subdomain_warning(frames["train"]))

    paths = {name: out_dir / f"features_{name}.parquet" for name in frames}
    for name, frame in frames.items():
        frame.to_parquet(paths[name], index=False)

    top_tlds = sorted(tld_model["rows"].items(), key=lambda kv: -kv[1])[:25]
    config = {
        "source": {k: source[k] for k in ("version_id", "version_tag", "dataset_id", "dataset_name")},
        "extractor_version": EXTRACTOR_VERSION,
        "input": "hostname only (scheme, leading 'www.', path, query and port removed)",
        "label_column": "label",
        "classes": URL_CLASSES,
        "positive_class": "phishing",
        "suspicious_keywords": list(SUSPICIOUS_KEYWORDS),
        "fitted_on": "train",
        "tld_risk": {**tld_model, "folds": N_FOLDS,
                     "encoding": f"train rows: {N_FOLDS}-fold out-of-fold (folds by registered domain); "
                                 "test, extra test and the scanner: the full-train table below; "
                                 f"unseen endings: prior. Smoothing m = {SMOOTHING:g}."},
        "scaling": "none: tree models (RandomForest, XGBoost) only compare values with thresholds",
        "planned_models": ["RandomForest", "XGBoost"],
        # Phase 4 trains with and without subdomain_count and reports the difference (student decision).
        "ablations": {"without_subdomain_count": [f for f in kept if f != "subdomain_count"]},
        "descriptions": {f: FEATURE_DESCRIPTIONS[f] for f in FEATURE_NAMES},
    }
    report = {
        "kind": "phishing_url",
        "rows": {name: int(len(frame)) for name, frame in frames.items()},
        "rows_by_class": {name: {str(k): int(v) for k, v in frame["label"].value_counts().items()}
                          for name, frame in frames.items()},
        "n_candidates": len(FEATURE_NAMES),
        "n_features": len(kept),
        "excluded": excluded,
        "classes": URL_CLASSES,
        "stats": stats,
        "tld_top": [{"tld": t, "train_rows": n, "risk": tld_model["table"][t]} for t, n in top_tlds],
        "extra_test": extra_info,
        "checks": [
            leakage.check("domain_overlap", "Registered domains in both train and test",
                          leakage.domain_overlap(frames["train"]["_domain"], frames["test"]["_domain"]),
                          "A domain seen in training must not appear in the test set."),
            leakage.check("tld_fit_rows", "Rows outside train used to fit the TLD risk",
                          sum(tld_model["rows"].values()) - len(train),
                          "The TLD risk table is fitted on exactly the training rows."),
            leakage.check("forbidden_inputs", "Path / query / https / www / precomputed columns in the features",
                          len([f for f in kept if f in FORBIDDEN_URL_INPUTS or f not in FEATURE_NAMES]),
                          "Only hostname features are allowed (PhiUSIIL collection shortcuts)."),
        ],
        "warnings": warnings,
    }
    if extra_info is not None:
        report["checks"].append(leakage.check(
            "extra_test_domain_overlap", "Extra test domains also in train",
            int(frames["extra_test"]["_domain"].isin(set(frames["train"]["_domain"])).sum()),
            "Extra test URLs whose registered domain is in train were removed."))
    return kept, config, report, paths


def _with_meta(features: pd.DataFrame, part: pd.DataFrame, host_col: str) -> pd.DataFrame:
    """Feature table with the host, domain and label in front (they are never model inputs)."""
    meta = pd.DataFrame({"host": part[host_col].astype(str).to_numpy(), "_domain": part["_domain"].astype(str).to_numpy(),
                         "label": part["label"].astype(str).to_numpy()})
    return pd.concat([meta, features.reset_index(drop=True)[["tld", *FEATURE_NAMES]]], axis=1)


def _extra_test(dataset_id: int, train_domains: set[str], tld_model: dict[str, Any]) -> tuple[pd.DataFrame, dict[str, Any]]:
    """A separate test set from another source (e.g. OpenPhish), cleaned the same way.

    Hosts whose registered domain is in the training split are removed: the model must not get
    credit for recognising a domain it has already seen.
    """
    with SessionLocal() as session:
        ds = session.get(Dataset, dataset_id)
        if ds is None or ds.raw_version is None or ds.type != "phishing_url":
            raise ValueError(f"Extra test dataset {dataset_id} is not a phishing-URL dataset with data.")
        name, raw_path = ds.name, ds.raw_version.paths["raw"]
        url_col, label_col = "url", ds.label_column or "label"
    raw = pd.read_parquet(raw_path)
    if url_col not in raw.columns or label_col not in raw.columns:
        raise ValueError(f"Extra test dataset '{name}' needs 'url' and '{label_col}' columns.")
    steps = {"raw_rows": int(len(raw))}
    df = pd.DataFrame({"host": raw[url_col].map(normalise_host), "label": raw[label_col].astype(str).str.strip().str.lower()})
    df = df[df["label"].isin(URL_CLASSES) & df["host"].map(is_valid_host)]
    steps["valid_rows"] = int(len(df))
    df = df.drop_duplicates(subset=["host"], keep="first")
    steps["unique_hosts"] = int(len(df))
    df["_domain"] = df["host"].map(registered_domain_of_host)
    in_train = df["_domain"].isin(train_domains)
    steps["removed_domain_in_train"] = int(in_train.sum())
    df = df[~in_train].reset_index(drop=True)
    steps["kept"] = int(len(df))

    feats = _host_frame(df["host"])
    feats["tld_risk"] = apply_tld_risk(feats["tld"], tld_model)
    frame = _with_meta(feats, df, "host")
    classes = sorted(frame["label"].unique())
    warnings = []
    if classes == ["phishing"]:
        warnings.append(f"Extra test set '{name}' is phishing-only: only recall (share of phishing caught) can be measured.")
    if len(frame) < 50:
        warnings.append(f"Extra test set '{name}' has only {len(frame)} hosts after cleaning; treat its recall as indicative.")
    info = {"dataset_id": dataset_id, "name": name, "steps": steps, "classes": classes,
            "metric": "recall only" if classes == ["phishing"] else "all metrics", "warnings": warnings}
    return frame, info


def _subdomain_warning(train: pd.DataFrame) -> str:
    """The known PhiUSIIL bias, with the numbers from THIS training split."""
    share = train.groupby("label")["subdomain_count"].apply(lambda s: float((s > 0).mean() * 100))
    best = best_single_threshold(train["subdomain_count"], train["label"] == "phishing")
    return (f"Known limitation: {share.get('legitimate', 0):.1f}% of legitimate vs {share.get('phishing', 0):.1f}% of "
            f"phishing training hosts have a subdomain (alone: {best:.2f} balanced accuracy). PhiUSIIL's legitimate "
            "URLs are homepages, so real legitimate subdomains (mail.google.com) may be flagged. "
            "Training compares models with and without subdomain_count.")
