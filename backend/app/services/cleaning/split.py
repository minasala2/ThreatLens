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



def fill_group_split(groups: pd.Series, train_fraction: float, seed: int) -> np.ndarray:
    """Return True = train, keeping every group on one side, getting as close to the target as possible.

    Groups are shuffled with a fixed seed. Each group goes to train if it still fits under the
    target; a group that does not fit is skipped (-> test) and filling continues with the next
    ones. `group_split` instead stops at the first group that crosses the target, so one huge
    group (e.g. 'web.app', 5,527 hosts) can push many small groups into test.
    """
    sizes = groups.astype(str).value_counts(sort=False)
    names = np.array(sorted(sizes.index))
    rng = np.random.default_rng(seed)
    rng.shuffle(names)
    target = train_fraction * len(groups)
    train_groups, total = set(), 0
    for name in names:
        size = int(sizes[name])
        if total + size <= target:
            train_groups.add(name)
            total += size
    return groups.astype(str).isin(train_groups).to_numpy()


def class_group_split(groups: pd.Series, classes: pd.Series, train_fraction: float, seed: int) -> np.ndarray:
    """Group split run separately inside each class, so train and test keep the same class mix.

    Why: a plain group split on PhiUSIIL put 40.3 % phishing in train and 34.2 % in test (seed 42),
    because big phishing groups such as 'web.app' (5,527 hosts) land wholly on one side.

    A group that holds both classes (rare: 62 domains in PhiUSIIL) is assigned to its majority
    class (ties -> alphabetically first), so it still goes wholly to one side and never leaks.
    """
    frame = pd.DataFrame({"g": groups.astype(str).to_numpy(), "c": classes.astype(str).to_numpy()})
    counts = frame.groupby(["g", "c"]).size().reset_index(name="n")
    counts = counts.sort_values(["g", "n", "c"], ascending=[True, False, True], kind="mergesort")
    owner = counts.drop_duplicates("g").set_index("g")["c"]
    frame["owner"] = frame["g"].map(owner)
    is_train = np.zeros(len(frame), dtype=bool)
    for name in sorted(frame["owner"].unique()):
        rows = np.flatnonzero((frame["owner"] == name).to_numpy())
        is_train[rows] = fill_group_split(frame["g"].iloc[rows], train_fraction, seed)
    return is_train
