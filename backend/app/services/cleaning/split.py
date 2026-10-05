"""Train/test splits that do not cheat.

Why not a random split? Flows from one attack minute are near-copies of each other. A random
split puts copies on both sides, so the test set measures memory, not detection.

- `temporal_split`: inside every group (an original attack label in one source file), the
  earliest 70 % of rows go to train and the latest 30 % to test. Grouping by the *original*
  label matters: BruteForce is FTP-Patator in the morning plus SSH-Patator in the afternoon,
  so splitting BruteForce as one block would put all FTP in train and almost all SSH in test.
- `group_split`: every registered domain goes wholly to train or wholly to test, so the URL
  model cannot score well just by recognising a domain it saw in training.
"""

from __future__ import annotations

import numpy as np
import pandas as pd


def temporal_split(times: pd.Series, groups: pd.Series, train_fraction: float) -> np.ndarray:
    """Return a boolean array: True = train. Ties in time keep their original row order."""
    frame = pd.DataFrame(
        {"t": times.to_numpy(), "g": groups.to_numpy(), "pos": np.arange(len(times))}
    )
    # mergesort is stable, and "pos" makes the order fully deterministic for equal times.
    frame = frame.sort_values(["g", "t", "pos"], kind="mergesort")
    rank = frame.groupby("g", sort=False).cumcount().to_numpy()
    size = frame.groupby("g", sort=False)["g"].transform("size").to_numpy()
    is_train_sorted = rank < np.floor(size * train_fraction)
    out = np.zeros(len(frame), dtype=bool)
    out[frame["pos"].to_numpy()] = is_train_sorted
    return out


def group_split(groups: pd.Series, train_fraction: float, seed: int) -> np.ndarray:
    """Return True = train, keeping every group on one side.

    Groups are shuffled with a fixed seed, then added to train until it holds
    `train_fraction` of the rows. Same seed -> same split.
    """
    sizes = groups.value_counts(sort=False)
    names = np.array(sorted(sizes.index.astype(str)))  # sorted first so the shuffle is reproducible
    rng = np.random.default_rng(seed)
    rng.shuffle(names)
    target = train_fraction * len(groups)
    cumulative = sizes.reindex(names).cumsum().to_numpy()
    train_groups = set(names[cumulative <= target])
    return groups.astype(str).isin(train_groups).to_numpy()
