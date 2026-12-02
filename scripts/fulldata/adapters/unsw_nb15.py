"""UNSW-NB15 (Mouwiya/UNSW-NB15 parquet shards, 2,280,090 flows): every row becomes one alert.

Chronological split on the real flow start time (Stime): first 60% train, next 20% validation, last 20% test.
The two UNSW-NB15_training-set/testing-set style CSVs are partitions of the same flows without timestamps, so
they are not used (that would double-count rows and they cannot be ordered in time).
Source and destination IPs are NOT used (the benign generator IPs would leak the label); entities are hashed.
"""

from __future__ import annotations

import datetime as dt
from pathlib import Path

import numpy as np
import pyarrow.parquet as pq

from scripts.fulldata.common import attack_category, net_alert, num, with_truth

DATASET = "unsw_nb15"
COLS = ["dsport", "proto", "service", "dur", "sbytes", "dbytes", "Spkts", "Dpkts", "Stime", "attack_cat", "label"]
BATCH = 50_000


def files(raw_dir: Path):
    return sorted((Path(raw_dir) / DATASET).glob("*.parquet"))


def cutoffs(raw_dir: Path) -> tuple[int, int]:
    """Stime values at the 60% and 80% marks (a cheap pass reading one column)."""
    parts = [pq.read_table(f, columns=["Stime"])["Stime"].to_numpy() for f in files(raw_dir)]
    st = np.concatenate(parts)
    return int(np.quantile(st, 0.6)), int(np.quantile(st, 0.8))


def iter_alerts(raw_dir, splits=None):
    c1, c2 = cutoffs(raw_dir)
    for fi, f in enumerate(files(raw_dir)):
        pf = pq.ParquetFile(f)
        row = 0
        for batch in pf.iter_batches(batch_size=BATCH, columns=COLS):
            cols = batch.to_pydict()
            for i in range(batch.num_rows):
                stime = int(cols["Stime"][i] or 0)
                split = "train" if stime <= c1 else "val" if stime <= c2 else "test"
                if splits and split not in splits:
                    row += 1
                    continue
                cat = str(cols["attack_cat"][i] or "Normal").strip()
                attack = int(num(cols["label"][i])) == 1
                svc = str(cols["service"][i] or "-").strip()
                svc = None if svc in ("-", "", "nan") else svc
                port = cols["dsport"][i]
                try:
                    port = int(port)
                except (TypeError, ValueError):
                    try:
                        port = int(str(port), 16)
                    except (TypeError, ValueError):
                        port = None
                if port is not None and not 0 <= port <= 65535:
                    port = None
                dur = num(cols["dur"][i])
                sp, dp = num(cols["Spkts"][i]), num(cols["Dpkts"][i])
                pk = int(sp + dp)
                t = dt.datetime.fromtimestamp(stime, dt.timezone.utc).replace(tzinfo=None)
                a = net_alert((DATASET, f"f{fi}", row), t, str(cols["proto"][i] or "tcp"), svc, port, pk,
                              int(num(cols["sbytes"][i])), int(num(cols["dbytes"][i])), dur,
                              pk / dur if dur > 0 else float(pk))
                yield with_truth(a, attack, attack_category(cat) if attack else "B2", split)
                row += 1
