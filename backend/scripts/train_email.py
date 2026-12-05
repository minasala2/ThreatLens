"""Train the email phishing model from a labelled CSV, and report honest metrics.

Usage (from backend/):
    python scripts/train_email.py path/to/emails.csv --out data/models/email_v1

The CSV needs two columns: `raw` (the whole email text, headers included) and `label`
(`legitimate` or `phishing`). Keeps the rules of ThreatLens:
- duplicates are removed BEFORE splitting (the same email in train and test would inflate scores);
- the split is stratified (same share of each class everywhere) and fixed by a seed;
- the TF-IDF vocabulary and the number scaler are fitted on the TRAINING split only;
- the decision threshold is chosen on the VALIDATION split, never on the test split;
- every class gets precision, recall and F1, and the confusion matrix is written out.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from scipy.sparse import hstack
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, f1_score, precision_recall_fscore_support
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # so `app` imports from backend/
from app.services.email_features import EMAIL_FEATURE_NAMES, email_text, extract_email_features, feature_vector  # noqa: E402

SEED = 42
CLASSES = ("legitimate", "phishing")
LABEL_MAP = {"legitimate": 0, "phishing": 1}
MIN_PER_CLASS = 200  # below this the metrics are too noisy to show as results


def read_rows(path: Path) -> list[dict[str, str]]:
    csv.field_size_limit(2**31 - 1)  # real emails can be longer than the default 128 KB limit
    with path.open(newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        if not reader.fieldnames or "raw" not in reader.fieldnames or "label" not in reader.fieldnames:
            raise SystemExit("The CSV needs the columns `raw` and `label`.")
        return list(reader)


def clean(rows: list[dict[str, str]]) -> tuple[list[str], list[int], dict[str, int]]:
    """Drop unknown labels and exact duplicates. Returns texts, labels and the counts of what was dropped."""
    seen: set[str] = set()
    texts: list[str] = []
    labels: list[int] = []
    dropped = {"unknown_label": 0, "empty": 0, "duplicate": 0}
    for row in rows:
        label = (row.get("label") or "").strip().lower()
        raw = row.get("raw") or ""
        if label not in LABEL_MAP:
            dropped["unknown_label"] += 1
            continue
        if not raw.strip():
            dropped["empty"] += 1
            continue
        key = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        if key in seen:
            dropped["duplicate"] += 1
            continue
        seen.add(key)
        texts.append(raw)
        labels.append(LABEL_MAP[label])
    return texts, labels, dropped


def numbers(raws: list[str]) -> np.ndarray:
    return np.array([feature_vector(extract_email_features(r)) for r in raws], dtype=float)


def best_threshold(y_true: np.ndarray, scores: np.ndarray) -> float:
    """The cut-off that gives the best phishing F1 on the validation split."""
    # Among equally good cut-offs, prefer the one nearest 0.5: a cut-off at the edge of a
    # perfectly separated validation set would be fragile on new mail.
    candidates = []
    for t in np.linspace(0.05, 0.95, 91):
        f1 = f1_score(y_true, (scores >= t).astype(int), pos_label=1, zero_division=0)
        candidates.append((f1, -abs(t - 0.5), float(round(t, 4))))
    return max(candidates)[2]


def class_report(y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, Any]:
    precision, recall, f1, support = precision_recall_fscore_support(y_true, y_pred, labels=[0, 1], zero_division=0)
    per_class = [
        {"class": name, "precision": float(precision[i]), "recall": float(recall[i]), "f1": float(f1[i]), "support": int(support[i])}
        for i, name in enumerate(CLASSES)
    ]
    return {
        "per_class": per_class,
        "macro_f1": float(f1_score(y_true, y_pred, average="macro", zero_division=0)),
        "confusion_matrix": confusion_matrix(y_true, y_pred, labels=[0, 1]).tolist(),  # rows = true, cols = predicted
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("csv", type=Path)
    parser.add_argument("--out", type=Path, required=True, help="folder for the model and the reports")
    parser.add_argument("--sample", type=int, default=0, help="optional cap on rows (stratified), 0 = all")
    args = parser.parse_args()

    texts, labels, dropped = clean(read_rows(args.csv))
    y = np.array(labels)
    if args.sample and len(texts) > args.sample:
        keep, _ = train_test_split(np.arange(len(texts)), train_size=args.sample, stratify=y, random_state=SEED)
        texts = [texts[i] for i in keep]
        y = y[keep]
    counts = {name: int((y == idx).sum()) for name, idx in LABEL_MAP.items()}
    print(f"rows after cleaning: {len(texts)} {counts}; dropped: {dropped}")
    if min(counts.values()) < MIN_PER_CLASS:
        print(f"WARNING: fewer than {MIN_PER_CLASS} emails in a class. Treat the scores as a first look, not a result.")

    idx = np.arange(len(texts))
    train_idx, rest_idx = train_test_split(idx, test_size=0.30, stratify=y, random_state=SEED)
    val_idx, test_idx = train_test_split(rest_idx, test_size=0.50, stratify=y[rest_idx], random_state=SEED)
    split = {"train": train_idx, "validation": val_idx, "test": test_idx}

    # Everything that is learned from data is fitted on the training split only.
    tr_text = [email_text(texts[i]) for i in train_idx]
    vectorizer = TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=30_000, sublinear_tf=True)
    scaler = StandardScaler()
    num_all = numbers(texts)
    scaler.fit(num_all[train_idx])
    vectorizer.fit(tr_text)

    def design(indices: np.ndarray) -> Any:
        text_part = vectorizer.transform([email_text(texts[i]) for i in indices])
        num_part = scaler.transform(num_all[indices])
        return hstack([text_part, num_part]).tocsr()

    model = LogisticRegression(class_weight="balanced", max_iter=2000, random_state=SEED)
    model.fit(design(train_idx), y[train_idx])

    val_scores = model.predict_proba(design(val_idx))[:, 1]
    threshold = best_threshold(y[val_idx], val_scores)  # chosen on validation only
    results: dict[str, Any] = {}
    for name, indices in (("validation", val_idx), ("test", test_idx)):
        scores = model.predict_proba(design(indices))[:, 1]
        results[name] = class_report(y[indices], (scores >= threshold).astype(int))
        results[name]["rows"] = int(len(indices))

    args.out.mkdir(parents=True, exist_ok=True)
    bundle = {"model": model, "vectorizer": vectorizer, "scaler": scaler,
              "feature_names": list(EMAIL_FEATURE_NAMES), "label_map": LABEL_MAP, "threshold": threshold}
    joblib.dump(bundle, args.out / "model.joblib")
    metadata = {
        "task": "phishing_email",
        "algorithm": "logistic_regression + tfidf(1-2 words) + numeric features",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "source_csv": args.csv.name,
        "rows_after_cleaning": len(texts),
        "rows_per_class": counts,
        "dropped": dropped,
        "split": {name: int(len(v)) for name, v in split.items()},
        "seed": SEED,
        "threshold": threshold,
        "threshold_rule": "F1-best on validation",
        "feature_names": list(EMAIL_FEATURE_NAMES),
        "label_map": LABEL_MAP,
        "fitted_on": "train split only (TF-IDF vocabulary, number scaler)",
        "metrics": results,
        "versions": {"numpy": np.__version__},
    }
    (args.out / "metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    test = results["test"]
    print(f"threshold {threshold} (validation); TEST macro-F1 {test['macro_f1']:.3f}")
    for row in test["per_class"]:
        print(f"  {row['class']:<11} precision {row['precision']:.3f}  recall {row['recall']:.3f}  f1 {row['f1']:.3f}  n={row['support']}")
    print(f"  confusion matrix (rows = true legitimate/phishing): {test['confusion_matrix']}")
    print(f"saved to {args.out}")


if __name__ == "__main__":
    main()
