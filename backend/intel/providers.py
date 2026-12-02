"""Threat-intelligence lookups: MITRE ATT&CK (official STIX data) and optional public IOC feeds.

Honesty rules:
  * Internal / RFC1918 / reserved addresses NEVER leave the network (privacy guard, FR-TI privacy).
  * A feed without an API key reports status "not_configured". It never invents a verdict.
  * Documentation-range and private addresses have no public reputation: status "no_public_reputation".
"""

from __future__ import annotations

import ipaddress
import json
import re
from functools import lru_cache
from typing import Any

import httpx

from backend.config import get_settings
from backend.intel.cache import BUDGET, cache_get, cache_put, snapshot_get


def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    return ip.is_global


def ioc_type(value: str) -> str:
    v = value.strip()
    try:
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    if re.fullmatch(r"[a-fA-F0-9]{64}", v):
        return "sha256"
    if re.fullmatch(r"[a-fA-F0-9]{40}", v):
        return "sha1"
    if re.fullmatch(r"[a-fA-F0-9]{32}", v):
        return "md5"
    if re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z]{2,24}", v, re.I):
        return "domain"
    return "other"


# ------------------------------------------------------------------------------------------- IOC feeds

def lookup_ioc(value: str) -> dict[str, Any]:
    """Reputation of one IOC from every configured feed. Always returns a verdict list with explicit statuses."""
    s = get_settings()
    t = ioc_type(value)
    out: dict[str, Any] = {"value": value, "type": t, "internal": False, "verdicts": []}
    if t == "ip" and not is_public_ip(value):
        out["internal"] = True
        out["verdicts"].append({"provider": "privacy_guard", "status": "no_public_reputation",
                                "detail": "private, reserved or documentation address: not sent to any external feed"})
        return out
    if t == "other":
        out["verdicts"].append({"provider": "none", "status": "unsupported_ioc_type", "detail": ""})
        return out
    feeds = [("abuseipdb", s.abuseipdb_api_key, {"ip"}, _abuseipdb), ("virustotal", s.virustotal_api_key,
             {"ip", "domain", "sha256", "sha1", "md5"}, _virustotal), ("otx", s.otx_api_key,
             {"ip", "domain", "sha256", "sha1", "md5"}, _otx)]
    for name, key, kinds, fn in feeds:
        if t not in kinds:
            continue
        hit = snapshot_get(name, value) or cache_get(name, value)
        if hit:
            out["verdicts"].append(hit)
            continue
        if not key:
            out["verdicts"].append({"provider": name, "status": "not_configured", "detail": "no API key set and not in the snapshot"})
            continue
        blocked = BUDGET.try_acquire(name)
        if blocked:
            out["verdicts"].append({"provider": name, "status": blocked, "detail": "free-tier budget; retry later"})
            continue
        try:
            v = fn(value, t, key.get_secret_value())
            cache_put(name, value, v)
            out["verdicts"].append(v)
        except Exception as e:
            out["verdicts"].append({"provider": name, "status": "error", "detail": type(e).__name__})
    return out


def _abuseipdb(value: str, t: str, key: str) -> dict[str, Any]:
    r = httpx.get("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": value, "maxAgeInDays": 90},
                  headers={"Key": key, "Accept": "application/json"}, timeout=15)
    r.raise_for_status()
    d = r.json()["data"]
    score = d.get("abuseConfidenceScore", 0)
    return {"provider": "abuseipdb", "status": "ok", "score": score / 100,
            "verdict": "malicious" if score >= 75 else "suspicious" if score >= 25 else "clean",
            "detail": f"{d.get('totalReports', 0)} reports, country {d.get('countryCode')}"}


def _virustotal(value: str, t: str, key: str) -> dict[str, Any]:
    path = {"ip": "ip_addresses", "domain": "domains"}.get(t, "files")
    r = httpx.get(f"https://www.virustotal.com/api/v3/{path}/{value}", headers={"x-apikey": key}, timeout=20)
    if r.status_code == 404:
        return {"provider": "virustotal", "status": "ok", "verdict": "unknown", "score": 0.0, "detail": "not found"}
    r.raise_for_status()
    st = r.json()["data"]["attributes"].get("last_analysis_stats", {})
    bad, total = st.get("malicious", 0) + st.get("suspicious", 0), max(sum(st.values()), 1)
    return {"provider": "virustotal", "status": "ok", "score": round(bad / total, 3),
            "verdict": "malicious" if st.get("malicious", 0) >= 3 else "suspicious" if bad else "clean",
            "detail": f"{st.get('malicious', 0)} malicious / {total} engines"}


def _otx(value: str, t: str, key: str) -> dict[str, Any]:
    kind = {"ip": "IPv4", "domain": "domain"}.get(t, "file")
    r = httpx.get(f"https://otx.alienvault.com/api/v1/indicators/{kind}/{value}/general",
                  headers={"X-OTX-API-KEY": key}, timeout=20)
    r.raise_for_status()
    n = r.json().get("pulse_info", {}).get("count", 0)
    return {"provider": "otx", "status": "ok", "score": min(n / 10, 1.0),
            "verdict": "suspicious" if n else "unknown", "detail": f"{n} pulses"}


# ------------------------------------------------------------------------------------------- MITRE

@lru_cache
def _catalog() -> dict[str, dict[str, Any]]:
    p = get_settings().path(get_settings().mitre_catalog_path)
    if not p.exists():
        return {}
    data = json.loads(p.read_text(encoding="utf-8"))
    return {t["id"]: t for t in data["techniques"]}


def mitre_get(technique_id: str) -> dict[str, Any] | None:
    return _catalog().get(technique_id.strip().upper())


def mitre_search(query: str, limit: int = 6) -> list[dict[str, Any]]:
    """Keyword search over technique names and descriptions (real ATT&CK data), best matches first."""
    words = [w for w in re.findall(r"[a-z0-9]+", query.lower()) if len(w) > 2]
    scored = []
    for t in _catalog().values():
        name, desc = t["name"].lower(), t["description"].lower()
        sc = sum(3 * (w in name) + (w in desc) for w in words) + (0.1 if not t["sub"] else 0)
        if sc > 0.1:
            scored.append((sc, t))
    scored.sort(key=lambda x: -x[0])
    return [{"id": t["id"], "name": t["name"], "tactics": t["tactics"], "description": t["description"][:220]}
            for _, t in scored[:limit]]


# Fallback mapping, used only when the LLM is unavailable. Every id is validated against the catalog at use.
CATEGORY_TECHNIQUES = {
    "C1": ["T1046"], "C2": ["T1110"], "C3": ["T1021", "T1078"], "C4": ["T1190"], "C5": ["T1059"],
    "C6": ["T1071"], "C7": ["T1498"],
}
