"""Local ATT&CK references and opt-in, reputation-only lookup tools."""

from functools import lru_cache
import ipaddress
import json
import logging
import math
import re

import httpx
from langchain_core.tools import tool

from backend.config import get_settings, project_path

logger = logging.getLogger(__name__)
HASH_PATTERN = re.compile(r"(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})", re.IGNORECASE)
LOCAL_NETWORKS = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))


def is_public_ip(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return address.is_global and not address.is_multicast and not address.is_reserved


@tool
def lookup_ip_reputation_tool(ip: str) -> str:
    """Look up a public IPv4 or IPv6 address with AbuseIPDB when enabled."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return json.dumps({"verdict": "unknown", "provider": "invalid_ip", "score": 0})
    if not is_public_ip(address):
        scoped = address.ipv4_mapped if isinstance(address, ipaddress.IPv6Address) else None
        internal = any((scoped or address) in network for network in LOCAL_NETWORKS)
        return json.dumps({
            "is_internal": internal, "verdict": "internal_asset" if internal else "non_public",
            "provider": "non_public_address", "score": 0,
        })

    settings = get_settings()
    if not settings.threat_intel_live or not settings.abuseipdb_api_key:
        return json.dumps({"verdict": "unknown", "provider": "offline", "score": 0})
    data = _lookup(
        "AbuseIPDB", "https://api.abuseipdb.com/api/v2/check",
        headers={"Key": settings.abuseipdb_api_key, "Accept": "application/json"},
        params={"ipAddress": str(address), "maxAgeInDays": 90},
    )
    try:
        score = float(data["data"]["abuseConfidenceScore"]) / 100
        if not math.isfinite(score) or not 0 <= score <= 1:
            raise ValueError("Invalid reputation score.")
        reports = int(data["data"]["totalReports"])
    except (TypeError, KeyError, ValueError):
        return json.dumps({"verdict": "unknown", "provider": "AbuseIPDB_unavailable", "score": 0})
    verdict = "malicious" if score >= 0.8 else "suspicious" if score > 0 else "no_reports"
    return json.dumps({"verdict": verdict, "provider": "AbuseIPDB", "score": score, "reports": reports})


@tool
def lookup_file_hash_tool(sha256: str) -> str:
    """Look up an MD5, SHA-1 or SHA-256 digest with VirusTotal when enabled."""
    if not HASH_PATTERN.fullmatch(sha256):
        return json.dumps({"verdict": "unknown", "provider": "invalid_hash", "score": 0})
    settings = get_settings()
    if not settings.threat_intel_live or not settings.virustotal_api_key:
        return json.dumps({"verdict": "unknown", "provider": "offline", "score": 0})
    data = _lookup(
        "VirusTotal", f"https://www.virustotal.com/api/v3/files/{sha256.lower()}",
        headers={"x-apikey": settings.virustotal_api_key},
    )
    try:
        stats = data["data"]["attributes"]["last_analysis_stats"]
        positives = int(stats["malicious"])
    except (TypeError, KeyError, ValueError):
        return json.dumps({"verdict": "unknown", "provider": "VirusTotal_unavailable", "score": 0})
    score = min(1.0, max(0.0, positives / 10))
    verdict = "malicious" if positives >= 5 else "suspicious" if positives else "no_detections"
    return json.dumps({"verdict": verdict, "provider": "VirusTotal", "score": score, "detections": positives})


def _lookup(provider: str, url: str, **kwargs) -> dict:
    try:
        response = httpx.get(url, timeout=5, **kwargs)
        response.raise_for_status()
        return response.json()
    except (httpx.HTTPError, ValueError) as error:
        logger.info("%s lookup unavailable (%s)", provider, type(error).__name__)
        return {}


@lru_cache(maxsize=1)
def mitre_catalog() -> tuple[dict, ...]:
    return tuple(json.loads(project_path("data/mitre_attack_catalog.json").read_text(encoding="utf-8")))


@tool
def search_mitre_attack_tool(keyword: str, tactic: str | None = None) -> str:
    """Search the bundled ATT&CK reference subset by ID, name, or keyword."""
    query = keyword.casefold().strip()
    if not query:
        return "[]"
    return json.dumps([
        technique for technique in mitre_catalog()
        if (not tactic or tactic.casefold() in technique["tactic"].casefold())
        and query in " ".join([
            technique["technique_id"], technique["name"], technique["description"],
            *technique.get("subtechniques", []),
        ]).casefold()
    ])
