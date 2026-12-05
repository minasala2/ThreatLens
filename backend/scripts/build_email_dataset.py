"""Combine a legitimate CSV and a phishing CSV into one balanced training file.

    python scripts/build_email_dataset.py C:\\data\\modern_legit.csv data\\datasets\\email\\phishing_pot_2025_2026.csv C:\\data\\emails_2026.csv

Both inputs need the columns raw,label (source and year are kept if present). The larger class is
randomly down-sampled (seed 42) to the size of the smaller one, so neither class dominates.
"""

from __future__ import annotations

import csv
import random
import sys
from pathlib import Path

csv.field_size_limit(2**31 - 1)


def read(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def main() -> None:
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    legit, phish, out = (Path(a) for a in sys.argv[1:])
    a, b = read(legit), read(phish)
    n = min(len(a), len(b))
    rng = random.Random(42)
    a, b = rng.sample(a, n), rng.sample(b, n)
    fields = ["raw", "label", "source", "year"]
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(a + b)
    print(f"{n} legitimate + {n} phishing = {2 * n} rows -> {out}")


if __name__ == "__main__":
    main()
