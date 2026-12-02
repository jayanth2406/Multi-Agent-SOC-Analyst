"""Reputation cache, committed snapshot replay and per-provider rate limits for the live IOC feeds.

Free-tier limits (VirusTotal: 4 lookups/min, 500/day; OTX: generous but polite) make live lookups unsuitable for a demo.
Order of lookup in `providers.lookup_ioc`:
  1. snapshot  - data/intel/live_snapshot.sqlite (real responses collected once by scripts/collect_live_intel.py, committed)
  2. cache     - STATE_DIR/intel_cache.sqlite (24 h TTL for answers fetched at run time)
  3. live call - only if a key is set AND the provider's rate budget allows; otherwise status "rate_limited"/"quota_exhausted"
Only the reputation result is stored (never the API key).
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

from backend.config import get_settings

SNAPSHOT_REL = "data/intel/live_snapshot.sqlite"
TTL_S = 24 * 3600
LIMITS = {"virustotal": (4, 480), "otx": (30, 5000), "abuseipdb": (10, 900)}   # (per minute, per day) with safety margin
_SCHEMA = "CREATE TABLE IF NOT EXISTS verdicts (provider TEXT, value TEXT, ts REAL, body TEXT, PRIMARY KEY (provider, value))"
_lock = threading.Lock()


def _connect(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(path, timeout=10)
    c.execute(_SCHEMA)
    return c


def _cache_path() -> Path:
    return get_settings().path(get_settings().state_dir) / "intel_cache.sqlite"


def snapshot_path() -> Path:
    return get_settings().path(SNAPSHOT_REL)


def snapshot_get(provider: str, value: str) -> dict[str, Any] | None:
    p = snapshot_path()
    if not p.exists():
        return None
    with sqlite3.connect(f"file:{p.as_posix()}?mode=ro", uri=True) as c:
        row = c.execute("SELECT body FROM verdicts WHERE provider=? AND value=?", (provider, value.lower())).fetchone()
    return {**json.loads(row[0]), "source": "snapshot"} if row else None


def cache_get(provider: str, value: str) -> dict[str, Any] | None:
    with _lock, _connect(_cache_path()) as c:
        row = c.execute("SELECT ts, body FROM verdicts WHERE provider=? AND value=?", (provider, value.lower())).fetchone()
    if row and time.time() - row[0] < TTL_S:
        return {**json.loads(row[1]), "source": "cache"}
    return None


def cache_put(provider: str, value: str, body: dict[str, Any], path: Path | None = None) -> None:
    with _lock, _connect(path or _cache_path()) as c:
        c.execute("INSERT OR REPLACE INTO verdicts VALUES (?,?,?,?)", (provider, value.lower(), time.time(), json.dumps(body)))


class Budget:
    """Sliding per-minute window plus a per-day counter, per provider (in-process)."""

    def __init__(self) -> None:
        self.stamps: dict[str, deque[float]] = {}
        self.day: dict[str, list[float]] = {}

    def try_acquire(self, provider: str) -> str | None:
        """None when a call may go ahead (and is counted); otherwise 'rate_limited' or 'quota_exhausted'."""
        per_min, per_day = LIMITS.get(provider, (4, 400))
        now = time.time()
        with _lock:
            dq = self.stamps.setdefault(provider, deque())
            while dq and now - dq[0] >= 60:
                dq.popleft()
            d = self.day.setdefault(provider, [])
            d[:] = [t for t in d if now - t < 86400]
            if len(d) >= per_day:
                return "quota_exhausted"
            if len(dq) >= per_min:
                return "rate_limited"
            dq.append(now)
            d.append(now)
        return None

    def wait_seconds(self, provider: str) -> float:
        per_min, _ = LIMITS.get(provider, (4, 400))
        with _lock:
            dq = self.stamps.get(provider)
            if not dq or len(dq) < per_min:
                return 0.0
            return max(0.0, 60 - (time.time() - dq[0]) + 0.1)


BUDGET = Budget()
