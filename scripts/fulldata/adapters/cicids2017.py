"""CICIDS2017 (c01dsnap/CIC-IDS2017, the 8 labelled flow CSVs): every flow row becomes one alert.

Split by capture day: Monday-Wednesday train, Thursday validation, Friday test.
The CSVs carry no IPs or timestamps, so entities come from a hash of (file, row) and the time is a hashed
time of day on the real capture date (label-free).
"""

from __future__ import annotations

import datetime as dt
from pathlib import Path

import pandas as pd

from scripts.fulldata.common import RowHash, attack_category, net_alert, num, with_truth

DATASET = "cicids2017"
DAY = {"monday": ("train", dt.date(2017, 7, 3)), "tuesday": ("train", dt.date(2017, 7, 4)),
       "wednesday": ("train", dt.date(2017, 7, 5)), "thursday": ("val", dt.date(2017, 7, 6)),
       "friday": ("test", dt.date(2017, 7, 7))}
WANTED = {"destination port": "port", "flow duration": "dur_us", "total fwd packets": "fpk",
          "total backward packets": "bpk", "total length of fwd packets": "fby", "total length of bwd packets": "bby",
          "flow packets/s": "rate", "label": "label", "protocol": "proto"}
UDP_PORTS = {53, 67, 68, 123, 137, 138, 161, 1900, 5353}


def files(raw_dir: Path):
    return sorted((Path(raw_dir) / DATASET).glob("*.csv"))


def split_of(path: Path):
    day = path.name.split("-")[0].lower()
    if day not in DAY:
        raise ValueError(f"unexpected CICIDS2017 file name {path.name}")
    return DAY[day]


def iter_alerts(raw_dir, splits=None, chunksize=100_000):
    for fi, path in enumerate(files(raw_dir)):
        split, date = split_of(path)
        if splits and split not in splits:
            continue
        head = pd.read_csv(path, nrows=0, encoding="latin-1")
        mapping = {c: WANTED[c.strip().lower()] for c in head.columns if c.strip().lower() in WANTED}
        base = dt.datetime.combine(date, dt.time(8), tzinfo=dt.timezone.utc).replace(tzinfo=None)
        row = 0
        for df in pd.read_csv(path, usecols=list(mapping), chunksize=chunksize, low_memory=False,
                              encoding="latin-1"):
            df = df.rename(columns=mapping)
            recs = df.to_dict("records")
            for r in recs:
                label = " ".join(str(r["label"]).replace("�", "-").replace("\x96", "-").split())
                attack = label != "BENIGN"
                port = int(num(r.get("port"), -1))
                port = port if port >= 0 else None
                if "proto" in r:
                    proto = {6: "tcp", 17: "udp", 1: "icmp"}.get(int(num(r["proto"], 6)), "tcp")
                else:
                    proto = "udp" if port in UDP_PORTS else "tcp"
                t = base + dt.timedelta(seconds=RowHash(path.name, row, "t").u(0) * 9 * 3600 // 65536)
                pk = int(num(r.get("fpk")) + num(r.get("bpk")))
                a = net_alert((DATASET, f"f{fi}", row), t, proto,
                              {80: "http", 443: "https", 22: "ssh", 21: "ftp", 53: "dns", 25: "smtp"}.get(port),
                              port, pk, int(num(r.get("fby"))), int(num(r.get("bby"))), num(r.get("dur_us")) / 1e6,
                              num(r.get("rate")))
                yield with_truth(a, attack, attack_category(label) if attack else "B2", split)
                row += 1
