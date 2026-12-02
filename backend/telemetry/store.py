"""Telemetry store for the Log-Correlation agent: network, authentication and endpoint events.

The PoC has no live SIEM, so the store is a *replay* of the normalised events behind the PoC alert set
(all splits, as a SIEM history would hold). Only observable fields are loaded: ground-truth labels are
never read. Each event gets a stable evidence id (EV-xxxx) that reports must cite.

This is honest by construction: events that share an IP, host or account with the alert are the real
neighbours in that history. Nothing is fabricated at query time.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

from backend.config import get_settings

SOURCE_OF = {"network_ids": "network", "auth_monitor": "auth", "edr": "endpoint"}
SOURCES = ("network", "auth", "endpoint")


def _ts(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(timezone.utc)


def evidence_id(alert_id: str) -> str:
    return "EV-" + alert_id.split("-")[-1][:8].upper()


class TelemetryStore:
    def __init__(self, data_dir: Path):
        self._lock = threading.Lock()
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            CREATE TABLE events(evidence_id TEXT PRIMARY KEY, ts TEXT, epoch REAL, source TEXT, rule_id TEXT, rule_name TEXT,
                                src_ip TEXT, dst_ip TEXT, dst_port INTEGER, host TEXT, user TEXT, process TEXT, summary TEXT);
            CREATE INDEX i_src ON events(src_ip); CREATE INDEX i_dst ON events(dst_ip);
            CREATE INDEX i_host ON events(host); CREATE INDEX i_user ON events(user); CREATE INDEX i_ep ON events(epoch);
        """)
        n = 0
        for split in ("train", "val", "test"):
            f = data_dir / f"alerts_{split}.jsonl"
            if not f.exists():
                continue
            for line in f.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    self._add(json.loads(line))
                    n += 1
        self.db.commit()
        self.count = n

    def _add(self, a: dict[str, Any]) -> None:
        users = a.get("users") or ([a["user"]] if a.get("user") else [])
        t = _ts(a["timestamp"])
        self.db.execute("INSERT OR IGNORE INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", (
            evidence_id(a["alert_id"]), a["timestamp"], t.timestamp(), SOURCE_OF.get(a.get("source_system"), "network"),
            a.get("rule_id"), a.get("rule_name"), a.get("src_ip"), a.get("dst_ip"), a.get("dst_port"), a.get("host"),
            ",".join(users) or None, a.get("process"), (a.get("description") or "")[:240]))

    # -------------------------------------------------------------------------- queries

    def query(self, *, source: str | None = None, ip: str | None = None, host: str | None = None,
              user: str | None = None, process: str | None = None, around: str | None = None,
              hours_before: float = 24, hours_after: float = 24, limit: int = 25) -> list[dict[str, Any]]:
        """Events matching ANY of the given entities (ip matches src or dst), inside the time window, oldest first."""
        where, params = [], []
        ents = []
        if ip:
            ents.append("(src_ip=? OR dst_ip=?)")
            params += [ip, ip]
        if host:
            ents.append("host=?")
            params.append(host)
        if user:
            ents.append("(user=? OR user LIKE ? OR user LIKE ? OR user LIKE ?)")
            params += [user, f"{user},%", f"%,{user}", f"%,{user},%"]
        if process:
            ents.append("process=?")
            params.append(process)
        if not ents:
            return []
        where.append("(" + " OR ".join(ents) + ")")
        if source:
            if source not in SOURCES:
                raise ValueError(f"source must be one of {SOURCES}")
            where.append("source=?")
            params.append(source)
        if around:
            t = _ts(around)
            where.append("epoch BETWEEN ? AND ?")
            params += [(t - timedelta(hours=hours_before)).timestamp(), (t + timedelta(hours=hours_after)).timestamp()]
        limit = max(1, min(int(limit), 50))
        with self._lock:
            rows = self.db.execute(f"SELECT * FROM events WHERE {' AND '.join(where)} ORDER BY epoch ASC LIMIT ?",
                                   params + [limit]).fetchall()
        return [dict(r) for r in rows]

    def ingest(self, alert: dict[str, Any]) -> str:
        """Add one live alert's event (the ingestion layer). Returns its evidence id. Observable fields only."""
        with self._lock:
            self._add(alert)
            self.db.commit()
        return evidence_id(alert["alert_id"])

    def get(self, ev_id: str) -> dict[str, Any] | None:
        with self._lock:
            r = self.db.execute("SELECT * FROM events WHERE evidence_id=?", (ev_id,)).fetchone()
        return dict(r) if r else None


@lru_cache
def get_store() -> TelemetryStore:
    return TelemetryStore(get_settings().path(get_settings().poc_data_dir))
