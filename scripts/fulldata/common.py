"""Shared pieces of the fulldata harness: label-free alert mapping, metrics, samplers, SQLite writer.

Alert contract: every adapter yields a SocAlert-compatible dict plus
    "_truth": {"disposition": "TP|FP|BTP", "category": "C1..", "split": "train|val|test"}
The alert itself never carries the label: rule, hosts, IPs, time and wording are derived from the raw row's
features and a hash of its identity only (see net_alert / edr_alert).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import math
import random
import sqlite3
from collections import defaultdict
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INVENTORY = ROOT / "data" / "poc" / "asset_inventory.yaml"
SPLITS = ("train", "val", "test")
THREAT_SIDE = ("TP", "needs_investigation")

RULES = {
    "R-NET-SCAN": ("Port scan detected", "network_ids"),
    "R-NET-BRUTE": ("Brute force against a network service", "network_ids"),
    "R-NET-EXPLOIT": ("Possible exploit or web attack", "network_ids"),
    "R-NET-DOS": ("Possible denial of service", "network_ids"),
    "R-NET-C2": ("Suspicious outbound communication", "network_ids"),
    "R-NET-MALWARE": ("Malware traffic pattern", "network_ids"),
    "R-EDR-PROC": ("Suspicious process execution", "edr"),
}

# Raw label -> taxonomy category (same mapping as the builders in scripts/build_poc_alerts.py).
_CAT_EXACT = {"Reconnaissance": "C1", "Analysis": "C1", "PortScan": "C1", "FTP-Patator": "C2", "SSH-Patator": "C2",
              "Exploits": "C4", "Shellcode": "C4", "Fuzzers": "C4", "Generic": "C4", "Heartbleed": "C4",
              "Infiltration": "C4", "DoS": "C7", "DDoS": "C7", "Backdoor": "C5", "Backdoors": "C5", "Worms": "C5",
              "Bot": "C6"}


def attack_category(label: str) -> str:
    label = " ".join(str(label).replace("�", "-").split())
    if label in _CAT_EXACT:
        return _CAT_EXACT[label]
    if label.startswith("Web Attack"):
        return "C4"
    if label.startswith("DoS"):
        return "C7"
    return "C4"  # unknown attack family: treated as exploitation


# --------------------------------------------------------------------------- label-free entity mapping

class RowHash:
    """Deterministic pseudo-random numbers from a row identity (never from its label)."""

    def __init__(self, *key):
        self.d = hashlib.blake2b("|".join(map(str, key)).encode(), digest_size=32).digest()

    def u(self, i: int) -> int:
        return int.from_bytes(self.d[2 * i:2 * i + 2], "big")

    def pick(self, seq, i: int):
        return seq[self.u(i) % len(seq)]

    def frac(self, i: int) -> float:
        return self.u(i) / 65536.0


EXTERNAL_POOL = [f"198.51.100.{i}" for i in range(1, 255) if i != 77] + \
                [f"203.0.113.{i}" for i in range(1, 255) if i != 50]  # .77 pentester, .50 backup provider
ACTOR_HOSTS = {"scanner-01", "ws-eng-201", "dev-lab-02", "backup-01"}  # never a random actor: no accidental B1
INTERNAL_SOURCE_SHARE = 0.25


class Entities:
    def __init__(self, inv):
        self.inv = inv
        h = inv.hosts
        servers = inv.by_role("web_server", "application_server", "mail_server")
        self.victims = {
            "R-NET-SCAN": [x for x in h if x != "scanner-01"],
            "R-NET-BRUTE": servers + ["dc-01", "db-prod-01", "dev-lab-01", "dev-lab-02", "ws-eng-201", "ws-eng-202"],
            "R-NET-EXPLOIT": servers + ["db-prod-01", "dev-lab-01", "test-vm-01"],
            "R-NET-DOS": inv.by_role("web_server", "mail_server") + ["app-prod-01", "dc-01", "dev-lab-02"],
            "R-NET-MALWARE": inv.workstations() + ["dev-lab-01", "test-vm-01", "app-prod-01", "web-prod-02"],
        }
        self.endpoints = inv.workstations() + ["dev-lab-01", "test-vm-01", "app-prod-01", "web-prod-02"]
        self.internal_src = [x for x in inv.workstations() + inv.by_role("lab_machine", "test_vm")
                             if x not in ACTOR_HOSTS]
        self.out_src = [x for x in self.endpoints if x not in ACTOR_HOSTS]


@lru_cache
def entities() -> Entities:
    from backend.triage.inventory import Inventory
    return Entities(Inventory(INVENTORY))


def num(x, default=0.0) -> float:
    try:
        v = float(x)
    except (TypeError, ValueError):
        return default
    return default if math.isnan(v) or math.isinf(v) else v


def net_rule(port, pkts, bytes_out, bytes_in, dur, rate) -> str:
    """Label-free detection rule from flow shape, like a loose network IDS. Every flow fires exactly one rule."""
    if port in (21, 22, 23, 3389, 5900):
        return "R-NET-BRUTE"
    if rate >= 1000 and pkts >= 10:
        return "R-NET-DOS"
    if pkts <= 3 and bytes_out + bytes_in <= 300:
        return "R-NET-SCAN"
    if port in (80, 443, 8000, 8080, 8443):
        return "R-NET-EXPLOIT"
    if bytes_out >= 50_000 and bytes_out > 4 * bytes_in:
        return "R-NET-C2"
    return "R-NET-MALWARE"


def iso(t: dt.datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def net_alert(key: tuple, t: dt.datetime, proto: str, service, port, pkts, bytes_out, bytes_in, dur, rate) -> dict:
    ent, rh = entities(), RowHash(*key)
    inv = ent.inv
    rule = net_rule(port, pkts, bytes_out, bytes_in, dur, rate)
    if rule == "R-NET-C2":
        host = rh.pick(ent.out_src, 0)
        src, dst = inv.ip(host), rh.pick(EXTERNAL_POOL, 1)
    else:
        host = rh.pick(ent.victims[rule], 0)
        dst = inv.ip(host)
        cand = rh.pick(ent.internal_src, 2)
        src = inv.ip(cand) if rh.frac(3) < INTERNAL_SOURCE_SHARE and cand != host else rh.pick(EXTERNAL_POOL, 1)
    svc = service or (f"port {port}" if port else "an unknown service")
    name, system = RULES[rule]
    desc = (f"{name}: {src} -> {host} ({dst}) over {proto}/{svc}: {pkts} packets, "
            f"{bytes_out} bytes out, {bytes_in} bytes in, {dur:.3f}s.")
    a = {"alert_id": "FD-" + "-".join(map(str, key)), "timestamp": iso(t), "rule_id": rule, "rule_name": name,
         "source_system": system, "description": desc, "src_ip": src, "dst_ip": dst, "dst_port": port,
         "protocol": proto, "service": service, "host": host,
         "observables": {"packets": int(pkts), "bytes_out": int(bytes_out), "bytes_in": int(bytes_in),
                         "duration_s": round(dur, 3), "packet_rate": round(rate, 1)}}
    return {k: v for k, v in a.items() if v is not None}


def edr_alert(key: tuple, t: dt.datetime, host_name: str, process: str, event: str, args: str) -> dict:
    ent = entities()
    host = RowHash("host", host_name).pick(ent.endpoints, 0)
    user = ent.inv.owner(host) or "lab.tester"
    name, system = RULES["R-EDR-PROC"]
    a = {"alert_id": "FD-" + "-".join(map(str, key)), "timestamp": iso(t), "rule_id": "R-EDR-PROC", "rule_name": name,
         "source_system": system,
         "description": f"{process} ran on {host} as {user} ({event}): {args[:120] or '(none)'}",
         "host": host, "user": user, "process": process, "command_line": args[:160],
         "observables": {"event": event}}
    return {k: v for k, v in a.items() if v not in (None, "")}


def with_truth(alert: dict, attack: bool, category: str, split: str, disposition: str | None = None) -> dict:
    d = disposition or ("TP" if attack else "BTP")
    alert["_truth"] = {"disposition": d, "category": category if (attack or d == "FP") else "B2", "split": split}
    return alert


# --------------------------------------------------------------------------- metrics

def metrics_from_counts(tp, fp, tn, fn) -> dict:
    n = tp + fp + tn + fn
    div = lambda a, b: a / b if b else 0.0  # noqa: E731
    prec, rec, spec = div(tp, tp + fp), div(tp, tp + fn), div(tn, tn + fp)
    den = math.sqrt(float(tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    return {"n": n, "tp": tp, "fp": fp, "tn": tn, "fn": fn, "accuracy": div(tp + tn, n), "precision": prec,
            "recall": rec, "specificity": spec, "f1": div(2 * prec * rec, prec + rec), "fpr": div(fp, fp + tn),
            "fnr": div(fn, fn + tp), "balanced_accuracy": (rec + spec) / 2,
            "mcc": (tp * tn - fp * fn) / den if den else 0.0}


class SplitAcc:
    """Confusion counts (threat = TP truth; predicted threat unless triage closes it as benign) for one split."""

    def __init__(self, sample_cap=1500, seed=7):
        self.c = {"tp": 0, "fp": 0, "tn": 0, "fn": 0}
        self.s = {"tp": 0, "fp": 0, "tn": 0, "fn": 0}  # model-only argmax (no rules, no dismiss cutoff)
        self.threats = self.cat_ok = 0
        self.rng = random.Random(seed)
        self.cap = sample_cap // 4
        self.strata: dict[str, list] = defaultdict(list)
        self.seen: dict[str, int] = defaultdict(int)

    def add(self, alert, truth, pred_disp, pred_cat, severity, argmax_disp=None):
        y = truth["disposition"] == "TP"
        p = pred_disp in THREAT_SIDE
        k = ("tp" if p else "fn") if y else ("fp" if p else "tn")
        self.c[k] += 1
        if argmax_disp is not None:
            q = argmax_disp in THREAT_SIDE
            self.s[("tp" if q else "fn") if y else ("fp" if q else "tn")] += 1
        if y:
            self.threats += 1
            self.cat_ok += pred_cat == truth["category"]
        self.seen[k] += 1
        n, bucket = self.seen[k], self.strata[k]
        if len(bucket) < self.cap:
            bucket.append((alert["alert_id"], truth["disposition"], truth["category"], pred_disp, pred_cat,
                           severity, alert))
        else:
            j = self.rng.randrange(n)
            if j < self.cap:
                bucket[j] = (alert["alert_id"], truth["disposition"], truth["category"], pred_disp, pred_cat,
                             severity, alert)

    def result(self) -> dict:
        m = metrics_from_counts(**self.c)
        m["category_accuracy_on_threats"] = self.cat_ok / self.threats if self.threats else None
        return m

    def samples(self):
        return [r for b in self.strata.values() for r in b]


class StratSampler:
    """Uniform sample of ~max_total items balanced across strata (rare strata kept whole), in one pass."""

    def __init__(self, max_total: int, seed=11):
        self.max_total, self.rng = max_total, random.Random(seed)
        self.items: dict[object, list] = defaultdict(list)
        self.seen: dict[object, int] = defaultdict(int)
        self.cap = float("inf")
        self.total = 0

    def add(self, stratum, item):
        self.seen[stratum] += 1
        b = self.items[stratum]
        if len(b) < self.cap:
            b.append(item)
            self.total += 1
        else:
            j = self.rng.randrange(self.seen[stratum])
            if j < self.cap:
                b[j] = item
        if self.total > 1.5 * self.max_total:
            self._shrink()

    def _shrink(self):
        lens = [len(b) for b in self.items.values()]
        lo, hi = 1, max(lens)
        while lo < hi:  # largest per-stratum cap whose total fits in max_total
            mid = (lo + hi + 1) // 2
            if sum(min(n, mid) for n in lens) <= self.max_total:
                lo = mid
            else:
                hi = mid - 1
        self.cap = lo
        for b in self.items.values():
            if len(b) > lo:
                self.rng.shuffle(b)
                del b[lo:]
        self.total = sum(len(b) for b in self.items.values())

    def all(self):
        if self.total > self.max_total:
            self._shrink()
        out = [x for b in self.items.values() for x in b]
        self.rng.shuffle(out)
        return out


# --------------------------------------------------------------------------- sqlite

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs(dataset TEXT, split TEXT, n INT, tp INT, fp INT, tn INT, fn INT, accuracy REAL,
  precision REAL, recall REAL, specificity REAL, f1 REAL, fpr REAL, fnr REAL, balanced_accuracy REAL, mcc REAL,
  category_accuracy_on_threats REAL, trained_on_n INT, notes TEXT, created_at TEXT, PRIMARY KEY(dataset, split));
CREATE TABLE IF NOT EXISTS sample_alerts(dataset TEXT, split TEXT, alert_id TEXT, truth_disposition TEXT,
  truth_category TEXT, pred_disposition TEXT, pred_category TEXT, severity TEXT, alert_json TEXT,
  PRIMARY KEY(dataset, split, alert_id));
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
"""
RUN_COLS = ["dataset", "split", "n", "tp", "fp", "tn", "fn", "accuracy", "precision", "recall", "specificity", "f1",
            "fpr", "fnr", "balanced_accuracy", "mcc", "category_accuracy_on_threats", "trained_on_n", "notes",
            "created_at"]


def connect(path) -> sqlite3.Connection:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(path), timeout=60)
    con.executescript(SCHEMA)
    return con


def write_run(con, dataset, split, m: dict, trained_on_n: int, notes: dict, samples):
    row = {**m, "dataset": dataset, "split": split, "trained_on_n": trained_on_n,
           "notes": json.dumps(notes, sort_keys=True),
           "created_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    con.execute(f"INSERT OR REPLACE INTO runs({','.join(RUN_COLS)}) VALUES({','.join('?' * len(RUN_COLS))})",
                [row[c] for c in RUN_COLS])
    con.execute("DELETE FROM sample_alerts WHERE dataset=? AND split=?", (dataset, split))
    con.executemany("INSERT OR REPLACE INTO sample_alerts VALUES(?,?,?,?,?,?,?,?,?)",
                    [(dataset, split, aid, td, tc, pd_, pc, sev, json.dumps(al, sort_keys=True))
                     for aid, td, tc, pd_, pc, sev, al in samples])
    con.commit()


def set_meta(con, **kv):
    con.executemany("INSERT OR REPLACE INTO meta VALUES(?,?)",
                    [(k, v if isinstance(v, str) else json.dumps(v, sort_keys=True)) for k, v in kv.items()])
    con.commit()
