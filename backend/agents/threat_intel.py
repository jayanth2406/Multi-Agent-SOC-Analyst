"""Enrich observed IOCs and identify possible ATT&CK techniques."""

import ipaddress
import json

from pydantic import BaseModel, ConfigDict, Field

from backend.agents.log_correlation import CorrelationResult
from backend.models.schemas import Alert
from backend.tools.threat_intel_tools import (
    HASH_PATTERN,
    lookup_file_hash_tool,
    lookup_ip_reputation_tool,
    mitre_catalog,
)


class MitreTechnique(BaseModel):
    technique_id: str
    technique_name: str
    tactic: str
    evidence: str
    subtechniques: list[str] = Field(default_factory=list)


class EnrichedIOC(BaseModel):
    ioc_value: str
    ioc_type: str
    is_internal: bool
    reputation_score: float
    verdict: str
    provider: str


class ThreatIntelResult(BaseModel):
    alert_id: str
    enriched_iocs: list[EnrichedIOC]
    mitre_attack_mappings: list[MitreTechnique]
    highest_threat_score: float
    threat_summary: str


class IntelAssessment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    summary: str
    applicable_technique_ids: list[str]


class ThreatIntelligenceAgent:
    def investigate(
        self, alert: Alert, extracted_iocs: list[str], correlation: CorrelationResult | None = None
    ) -> ThreatIntelResult:
        enriched = [self._enrich(ioc) for ioc in dict.fromkeys(extracted_iocs)]
        candidates = self.behavioral_candidates(alert, correlation)
        mappings = [
            MitreTechnique(
                technique_id=technique["technique_id"],
                technique_name=technique["name"],
                tactic=technique["tactic"],
                evidence=candidates[technique["technique_id"]],
                subtechniques=technique.get("subtechniques", []),
            )
            for technique in mitre_catalog()
            if technique["technique_id"] in candidates
        ]
        unknown = sum(item.verdict == "unknown" for item in enriched)
        return ThreatIntelResult(
            alert_id=alert.alert_id,
            enriched_iocs=enriched,
            mitre_attack_mappings=mappings,
            highest_threat_score=max((item.reputation_score for item in enriched), default=0),
            threat_summary=(
                f"Examined {len(enriched)} indicators. Reputation is unknown for {unknown}. "
                f"Identified {len(mappings)} candidate ATT&CK techniques."
            ),
        )

    @staticmethod
    def _enrich(ioc: str) -> EnrichedIOC:
        try:
            address = ipaddress.ip_address(ioc)
        except ValueError:
            address = None
        if address is not None:
            kind = f"ipv{address.version}"
            data = json.loads(lookup_ip_reputation_tool.invoke({"ip": ioc}))
        elif HASH_PATTERN.fullmatch(ioc):
            kind = {32: "md5", 40: "sha1", 64: "sha256"}[len(ioc)]
            data = json.loads(lookup_file_hash_tool.invoke({"sha256": ioc}))
        else:
            kind = "identity_or_host"
            data = {"is_internal": True, "verdict": "internal_asset", "provider": "alert_context", "score": 0}
        return EnrichedIOC(
            ioc_value=ioc, ioc_type=kind, is_internal=data.get("is_internal", False),
            reputation_score=data["score"], verdict=data["verdict"], provider=data["provider"],
        )

    @staticmethod
    def behavioral_candidates(alert: Alert, correlation: CorrelationResult | None = None) -> dict[str, str]:
        text = f"{alert.event_type} {alert.description}".casefold()
        indicators = correlation.suspicious_indicators_found if correlation else []
        if correlation and "change_authorizations" in correlation.covered_log_sources:
            return {}
        matches = {}
        if (alert.failed_attempts or 0) >= 5 or any(
            word in text for word in ("brute force", "password spray", "repeated failed")
        ) or "repeated_auth_failures" in indicators:
            matches["T1110"] = "Repeated authentication failures or a password-guessing pattern."
        if any(word in text for word in ("port scan", "many ports", "network service discovery", "network_scan")):
            matches["T1046"] = "Alert describes multi-port or service discovery behavior."
        if any(word in text for word in ("powershell", "cmd.exe", "scripting engine", "script interpreter")):
            matches["T1059"] = "Alert describes invocation of a command or scripting interpreter."
        if any(word in text for word in ("beacon", "command-and-control", "periodic egress")):
            matches["T1071"] = "Alert describes possible command-and-control traffic."
        if any(word in text for word in ("off-hours login", "unusual login", "unfamiliar login")):
            matches["T1078"] = "Alert describes potentially anomalous account use."
        if "phishing" in text:
            matches["T1566"] = "Alert describes a suspected phishing event."
        if any(word in text for word in ("credential dumping", "lsass")):
            matches["T1003"] = "Alert describes a possible credential access event."
        return matches


threat_intel_agent = ThreatIntelligenceAgent()
