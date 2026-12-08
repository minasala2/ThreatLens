"""Generalization test for the network model (Chapter 4): does it work on traffic it never saw?

Why: the usual random split puts flows of the SAME attack run in train and test, so the model
only has to recognise "more of the same" (near-perfect scores, misleading). Here the test set is
a different DAY, a different attack TOOL, or an attack CLASS the model was never trained on.

Data: CIC-IDS2017 MachineLearningCVE day files (*.pcap_ISCX.csv, optionally .gz). To keep it
laptop-sized, every attack row is kept and one in six BENIGN rows (the same sample in every
experiment, so it cancels out in comparisons; rates are reported, not counts).

Same settings as Threatifier's Random Forest (backend/app/ml/algorithms.py): 200 trees,
class_weight="balanced", median imputation fitted on the training rows only, Flow ID, IPs, ports and
Timestamp dropped (identifiers/shortcuts, CIC_IDENTIFIER_COLUMNS in recipes.py), duplicates removed before splitting, training capped at
300,000 rows (stratified).

Experiments
  E0  random 70/30 split over all days            -> the optimistic number papers often report
  E1  new day + unseen DoS tool: train Mon-Wed (DoS = Hulk, GoldenEye, slowloris, Slowhttptest),
      test Friday afternoon (DDoS = LOIC, a tool never seen) and Friday's normal traffic
  E2  the reverse: train on Friday's LOIC DDoS only, test Wednesday's four DoS tools
  E3  unseen CLASS: the E1 model (never saw PortScan) on Friday's port scan: flagged as ANY attack?

Usage:  python generalization_test.py <folder with the day files> [--out results.json]
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import classification_report, confusion_matrix, f1_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

SEED = 42
CAP = 300_000
LABELS = {
    "BENIGN": "Benign", "DoS Hulk": "DoS/DDoS", "DoS GoldenEye": "DoS/DDoS", "DoS slowloris": "DoS/DDoS",
    "DoS Slowhttptest": "DoS/DDoS", "DDoS": "DoS/DDoS", "PortScan": "PortScan",
    "FTP-Patator": "BruteForce", "SSH-Patator": "BruteForce",
}
# Identifiers and shortcut features, exactly the app's CIC_IDENTIFIER_COLUMNS (recipes.py)
DROP = ["Flow ID", "Source IP", "Source Port", "Destination IP", "Destination Port", "Timestamp"]
FILES = {"mon": "Monday", "tue": "Tuesday", "wed": "Wednesday", "ddos": "DDos", "ps": "PortScan"}


def load(folder: Path) -> dict[str, pd.DataFrame]:
    out = {}
    for key, word in FILES.items():
        path = next(p for p in sorted(folder.iterdir()) if word.lower() in p.name.lower() or p.name.startswith(key + "."))
        df = pd.read_csv(path, low_memory=False)
        df.columns = [c.strip() for c in df.columns]
        df["orig"] = df["Label"].astype(str).str.strip().str.replace("�", "-", regex=False)
        df["y"] = df["orig"].map(LABELS)
        df = df[df["y"].notna()].drop(columns=["Label"] + [c for c in DROP if c in df.columns])
        out[key] = df
        print(f"{key}: {len(df):,} rows {df['orig'].value_counts().to_dict()}")
    return out


def features(df: pd.DataFrame) -> pd.DataFrame:
    x = df.drop(columns=["y", "orig"]).apply(pd.to_numeric, errors="coerce")
    return x.replace([np.inf, -np.inf], np.nan)


def dedup(df: pd.DataFrame) -> pd.DataFrame:
    return df.drop_duplicates(subset=[c for c in df.columns if c != "orig"])


def cap(df: pd.DataFrame) -> pd.DataFrame:
    if len(df) <= CAP:
        return df
    return df.groupby("y", group_keys=False).sample(frac=CAP / len(df), random_state=SEED)


def model() -> Pipeline:
    return Pipeline([("impute", SimpleImputer(strategy="median")),
                     ("rf", RandomForestClassifier(n_estimators=200, class_weight="balanced", n_jobs=-1, random_state=SEED))])


def fit(train: pd.DataFrame) -> Pipeline:
    train = cap(dedup(train))
    t = time.time()
    m = model().fit(features(train), train["y"])
    print(f"   trained on {len(train):,} rows in {time.time() - t:.0f}s, classes {sorted(train['y'].unique())}")
    return m


def report(m: Pipeline, test: pd.DataFrame) -> dict:
    test = dedup(test)
    pred = m.predict(features(test))
    labels = sorted(set(test["y"]) | set(pred))
    rep = classification_report(test["y"], pred, labels=labels, output_dict=True, zero_division=0)
    known = [c for c in labels if c in set(m.classes_) and c in set(test["y"])]
    return {
        "rows": int(len(test)),
        "macro_f1_known_classes": round(float(f1_score(test["y"], pred, labels=known, average="macro", zero_division=0)), 4),
        "per_class": {c: {k: round(float(v), 4) for k, v in rep[c].items()} for c in labels if c in rep},
        "confusion": {"labels": labels, "matrix": confusion_matrix(test["y"], pred, labels=labels).tolist()},
        "by_original_label": {
            o: {"rows": int((test["orig"] == o).sum()),
                "predicted": pd.Series(pred[(test["orig"] == o).to_numpy()]).value_counts().to_dict()}
            for o in sorted(test["orig"].unique())},
        "_pred": pred, "_test": test,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("folder", type=Path)
    ap.add_argument("--out", type=Path, default=Path("generalization_results.json"))
    args = ap.parse_args()
    d = load(args.folder)
    res: dict = {}

    print("\nE0 random split (all days, all 4 classes)")
    allx = dedup(pd.concat(d.values(), ignore_index=True))
    tr, te = train_test_split(allx, test_size=0.3, stratify=allx["y"], random_state=SEED)
    res["E0_random_split"] = report(fit(tr), te)

    print("\nE1 train Mon-Wed, test Friday DDoS (LOIC, unseen tool) + Friday normal traffic")
    m1 = fit(pd.concat([d["mon"], d["tue"], d["wed"]], ignore_index=True))
    res["E1_new_day_unseen_dos_tool"] = report(m1, d["ddos"])

    print("\nE2 train Mon+Tue + Friday LOIC DDoS, test Wednesday's four DoS tools + Wednesday normal")
    m2 = fit(pd.concat([d["mon"], d["tue"], d["ddos"]], ignore_index=True))
    res["E2_reverse_unseen_dos_tools"] = report(m2, d["wed"])

    print("\nE3 the E1 model (no PortScan class) on Friday's port scan")
    r3 = report(m1, d["ps"])
    scan = r3["_test"]["orig"].eq("PortScan").to_numpy()
    benign = ~scan
    r3["portscan_flagged_as_any_attack"] = round(float((r3["_pred"][scan] != "Benign").mean()), 4)
    r3["normal_flagged_as_attack"] = round(float((r3["_pred"][benign] != "Benign").mean()), 4)
    res["E3_unseen_class_portscan"] = r3

    for r in res.values():
        r.pop("_pred", None), r.pop("_test", None)
    args.out.write_text(json.dumps(res, indent=2))
    print(f"\nSaved {args.out}")
    for name, r in res.items():
        print(f"\n== {name}: macro-F1 (classes the model knows) {r['macro_f1_known_classes']}")
        for o, v in r["by_original_label"].items():
            print(f"   {o:20s} {v['rows']:7,d} rows -> {v['predicted']}")
    print(f"\nE3 port scans flagged as some attack: {res['E3_unseen_class_portscan']['portscan_flagged_as_any_attack']:.1%}, "
          f"normal Friday traffic flagged: {res['E3_unseen_class_portscan']['normal_flagged_as_attack']:.2%}")


if __name__ == "__main__":
    main()
