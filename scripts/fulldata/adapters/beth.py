"""BETH (peytonjoyce/beth-dataset): every kernel event row becomes one R-EDR-PROC alert.

Uses the dataset's own files: labelled_training -> train, labelled_validation -> val, labelled_testing -> test.
Truth: evil=1 -> TP/C5; sus=1,evil=0 -> FP (the rule fires on a suspicious-looking but benign event); else BTP.
The timestamp is seconds since boot per host, mapped onto a fixed 14-day period (label-free).
"""

from __future__ import annotations

import datetime as dt
from pathlib import Path

import pandas as pd

from scripts.fulldata.common import num, edr_alert, with_truth

DATASET = "beth"
FILES = {"train": "labelled_training_data.csv", "val": "labelled_validation_data.csv",
         "test": "labelled_testing_data.csv"}
WANTED = {"timestamp": "ts", "processname": "process", "hostname": "host", "eventname": "event", "args": "args",
          "sus": "sus", "evil": "evil"}
START = dt.datetime(2026, 11, 2)  # a Monday


def iter_alerts(raw_dir, splits=None, chunksize=100_000):
    for split, name in FILES.items():
        if splits and split not in splits:
            continue
        path = Path(raw_dir) / DATASET / name
        head = pd.read_csv(path, nrows=0)
        mapping = {c: WANTED[c.lower()] for c in head.columns if c.lower() in WANTED}
        row = 0
        for df in pd.read_csv(path, usecols=list(mapping), chunksize=chunksize, low_memory=False):
            df = df.rename(columns=mapping)
            for r in df.to_dict("records"):
                sus, evil = int(num(r.get("sus"))), int(num(r.get("evil")))
                t = START + dt.timedelta(seconds=int(num(r.get("ts"))) % (14 * 86400))
                a = edr_alert((DATASET, split, row), t, str(r.get("host", "")), str(r.get("process", "")).strip(),
                              str(r.get("event", "")).strip(), "" if pd.isna(r.get("args")) else str(r.get("args")))
                disp = "TP" if evil == 1 else "FP" if sus == 1 else "BTP"
                yield with_truth(a, evil == 1, "C5", split, disposition=disp)
                row += 1
