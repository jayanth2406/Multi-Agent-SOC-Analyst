"""Versioned alert, telemetry, and intelligence inputs for the decision model."""

from dataclasses import dataclass
import ipaddress
import json
import math
import re

from backend.agents.log_correlation import CorrelationResult
from backend.agents.threat_intel import ThreatIntelResult
from backend.agents.triage import extract_iocs, observed_alert
from backend.models.schemas import Alert
from backend.tools.threat_intel_tools import is_public_ip

FEATURE_VERSION = 1
MAX_TOKENS = 160


@dataclass(frozen=True)
class EvidenceSignals:
    auth_events: int = 0
    auth_failures: int = 0
    auth_successes: int = 0
    network_events: int = 0
    endpoint_events: int = 0
    endpoint_detections: int = 0
    reputation_known: int = 0
    highest_reputation: float = 0
    mitre_candidates: int = 0
    correlation_available: bool = False
    intel_available: bool = False

    @classmethod
    def from_findings(
        cls, correlation: CorrelationResult | None, intel: ThreatIntelResult | None
    ) -> "EvidenceSignals":
        events = correlation.timeline if correlation else []
        return cls(
            auth_events=sum(event.source_type == "auth" for event in events),
            auth_failures=sum(event.source_type == "auth" and event.action == "LOGON_FAILURE" for event in events),
            auth_successes=sum(event.source_type == "auth" and event.action == "LOGON_SUCCESS" for event in events),
            network_events=sum(event.source_type == "network" for event in events),
            endpoint_events=sum(event.source_type == "endpoint" for event in events),
            endpoint_detections=sum(
                event.source_type == "endpoint" and event.match_basis != "host_context"
                and event.action.upper() in {"MALWARE_DETECTED", "MALWARE_BLOCKED"}
                for event in events
            ),
            reputation_known=sum(item.provider in {"VirusTotal", "AbuseIPDB"} for item in intel.enriched_iocs) if intel else 0,
            highest_reputation=intel.highest_threat_score if intel else 0,
            mitre_candidates=len(intel.mitre_attack_mappings) if intel else 0,
            correlation_available=correlation is not None,
            intel_available=intel is not None,
        )


def _numeric(value, maximum: float) -> float:
    try:
        value = float(value)
    except (ValueError, TypeError):
        return 0
    return math.log1p(max(0, min(value, maximum))) / math.log1p(maximum) if math.isfinite(value) else 0


def _scope(ip: str | None) -> str:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return "missing"
    return "public" if is_public_ip(address) else "non public"


def decision_inputs(alert: Alert, signals: EvidenceSignals | None = None) -> tuple[str, list[float]]:
    observed = observed_alert(alert)
    metadata = observed["metadata"]
    description = observed["description"]
    for token in sorted(extract_iocs(alert), key=len, reverse=True):
        description = re.sub(rf"(?<!\w){re.escape(token)}(?!\w)", " entity ", description, flags=re.IGNORECASE)
    context = {
        key: metadata[key] for key in ("process", "file_name") if key in metadata
    }
    text = f"Event {alert.event_type}. {description} Process context {json.dumps(context, ensure_ascii=True)}"
    signals = signals or EvidenceSignals()
    numeric = [
        _numeric(alert.failed_attempts, 1000), float(alert.failed_attempts is not None),
        _numeric(metadata.get("ports_contacted", metadata.get("unique_ports")), 1000),
        _numeric(metadata.get("destination_port"), 65535),
        float(metadata.get("login_success_after_failures") is True),
        float(metadata.get("approved_activity") is True), float(bool(metadata.get("change_ticket"))),
        float(_scope(alert.source_ip) == "public"), float(_scope(alert.destination_ip) == "public"),
        float(bool(alert.source_ip)), float(bool(alert.destination_ip)), float(bool(alert.host)), float(bool(alert.user)),
        float(any(field in metadata for field in ("hash", "file_hash", "sha1", "sha256", "md5"))),
        _numeric(signals.auth_events, 30), _numeric(signals.auth_failures, 30),
        _numeric(signals.auth_successes, 30), _numeric(signals.network_events, 30),
        _numeric(signals.endpoint_events, 30), _numeric(signals.endpoint_detections, 30),
        _numeric(signals.reputation_known, 20), signals.highest_reputation,
        _numeric(signals.mitre_candidates, 10), float(signals.correlation_available), float(signals.intel_available),
    ]
    return text, numeric
