"""BETH pooled and re-split: all rows of the three official files, split 60/20/20 stratified on the evil label.

The official split is unusable for evaluating a threat model: labelled_training/validation have evil=0 for every
row (attacks only exist in the test file). Here the 1,141,078 rows are pooled and, within each evil class, a fixed
seeded permutation assigns 60% train / 20% val / 20% test. Same alerts and truth as adapters/beth.py.
Caveat: events of one host/process are spread across splits (random row split), which is optimistic compared with
a split by host; the report must say so.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

from scripts.fulldata.adapters import beth

SEED = 2026
CODES = ("train", "val", "test")


def split_codes(raw_dir) -> np.ndarray:
    ev = np.concatenate([pd.read_csv(Path(raw_dir) / beth.DATASET / name, usecols=["evil"])["evil"].to_numpy()
                         for name in beth.FILES.values()])
    codes = np.zeros(len(ev), dtype=np.uint8)
    rng = np.random.RandomState(SEED)
    for label in np.unique(ev):
        idx = rng.permutation(np.flatnonzero(ev == label))
        a, b = int(round(0.6 * len(idx))), int(round(0.8 * len(idx)))
        codes[idx[a:b]], codes[idx[b:]] = 1, 2
    return codes


def iter_alerts(raw_dir, splits=None):
    codes = split_codes(raw_dir)
    for i, a in enumerate(beth.iter_alerts(raw_dir)):
        s = CODES[codes[i]]
        if splits and s not in splits:
            continue
        a["_truth"]["split"] = s
        yield a
