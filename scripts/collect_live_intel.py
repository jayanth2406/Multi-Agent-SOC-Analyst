"""Collect REAL threat-intel answers once, so demos can replay them offline (no live API hassle, no rate limits).

  uv run python scripts/collect_live_intel.py --otx-pulses 25 --vt-max 450

1. OTX: recent public pulses -> their indicators (IPs, domains, hashes) = known-bad IOCs, with pulse name/tags/ATT&CK ids.
2. Adds a small list of well-known benign controls (public DNS, big sites) so the replay has clean examples too.
3. OTX /general reputation for every IOC, VirusTotal reputation for as many as the free quota allows (4/min, 500/day;
   the script paces itself and stops at --vt-max). Re-running resumes: values already stored are skipped.

Output: data/intel/live_snapshot.sqlite  (tables: verdicts = what lookup_ioc replays, iocs = the IOC list + provenance).
Keys come from the app settings (locals/.env or env vars); they are used in-process and never printed or stored.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from backend.config import get_settings  # noqa: E402
from backend.intel import providers as P  # noqa: E402
from backend.intel.cache import cache_put, snapshot_path  # noqa: E402

BENIGN = ["8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222", "google.com", "microsoft.com", "github.com", "cloudflare.com",
          "wikipedia.org", "amazon.com", "apple.com", "python.org", "mozilla.org", "ubuntu.com", "debian.org", "openai.com"]
OTX_KINDS = {"IPv4": "ip", "domain": "domain", "hostname": "domain", "FileHash-SHA256": "sha256"}


def collect_iocs(key: str, pulses: int) -> list[dict]:
    out: dict[str, dict] = {}
    page = 1
    got = 0
    while got < pulses:
        r = httpx.get("https://otx.alienvault.com/api/v1/pulses/activity", params={"limit": 10, "page": page},
                      headers={"X-OTX-API-KEY": key}, timeout=30)
        r.raise_for_status()
        res = r.json().get("results", [])
        if not res:
            break
        for pu in res:
            got += 1
            for ind in pu.get("indicators", []):
                t = OTX_KINDS.get(ind.get("type"))
                v = (ind.get("indicator") or "").strip().lower()
                if not t or not v or v in out:
                    continue
                if t == "ip" and not P.is_public_ip(v):
                    continue
                out[v] = {"value": v, "type": t, "label": "malicious", "pulse": pu.get("name", "")[:120],
                          "tags": json.dumps((pu.get("tags") or [])[:8]),
                          "attack_ids": json.dumps([a.get("id") for a in (pu.get("attack_ids") or [])][:8]),
                          "adversary": pu.get("adversary") or ""}
        page += 1
        time.sleep(1.0)
    return list(out.values())


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--otx-pulses", type=int, default=25)
    ap.add_argument("--per-type", type=int, default=150, help="max IOCs kept per type (ip/domain/sha256)")
    ap.add_argument("--vt-max", type=int, default=450)
    a = ap.parse_args()
    s = get_settings()
    if not s.otx_api_key:
        sys.exit("OTX key not configured (OTX_API_KEY)")
    snap = snapshot_path()
    snap.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(snap)
    c.execute("CREATE TABLE IF NOT EXISTS verdicts (provider TEXT, value TEXT, ts REAL, body TEXT, PRIMARY KEY (provider, value))")
    c.execute("CREATE TABLE IF NOT EXISTS iocs (value TEXT PRIMARY KEY, type TEXT, label TEXT, pulse TEXT, tags TEXT, attack_ids TEXT, adversary TEXT)")
    have = {r[0] for r in c.execute("SELECT value FROM iocs")}
    if not have:
        iocs = collect_iocs(s.otx_api_key.get_secret_value(), a.otx_pulses)
        keep, per = [], {}
        for i in iocs:
            if per.get(i["type"], 0) < a.per_type:
                per[i["type"]] = per.get(i["type"], 0) + 1
                keep.append(i)
        for b in BENIGN:
            keep.append({"value": b, "type": P.ioc_type(b), "label": "benign", "pulse": "control", "tags": "[]", "attack_ids": "[]", "adversary": ""})
        c.executemany("INSERT OR IGNORE INTO iocs VALUES (:value,:type,:label,:pulse,:tags,:attack_ids,:adversary)", keep)
        c.commit()
    rows = c.execute("SELECT value, type, label FROM iocs ORDER BY label DESC, type").fetchall()
    print(f"IOCs: {len(rows)}", flush=True)

    done = {(p, v) for p, v in c.execute("SELECT provider, value FROM verdicts")}
    vt_used = 0
    otx_key = s.otx_api_key.get_secret_value()
    vt_key = s.virustotal_api_key.get_secret_value() if s.virustotal_api_key else None
    for n, (value, t, label) in enumerate(rows, 1):
        for name, fn, key in (("otx", P._otx, otx_key), ("virustotal", P._virustotal, vt_key)):
            if not key or (name, value) in done or (name == "virustotal" and vt_used >= a.vt_max):
                continue
            try:
                body = fn(value, t, key)
            except Exception as e:
                body = {"provider": name, "status": "error", "detail": type(e).__name__}
            if body.get("status") == "ok":
                c.execute("INSERT OR REPLACE INTO verdicts VALUES (?,?,?,?)", (name, value, time.time(), json.dumps(body)))
                c.commit()
            if name == "virustotal":
                vt_used += 1
                time.sleep(15.5)          # 4 lookups/min
            else:
                time.sleep(0.5)
        if n % 10 == 0:
            print(f"{n}/{len(rows)}  vt_used={vt_used}", flush=True)
    print("verdicts:", c.execute("SELECT provider, COUNT(*) FROM verdicts GROUP BY provider").fetchall())
    c.close()


if __name__ == "__main__":
    main()
